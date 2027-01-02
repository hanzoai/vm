mod assets;
mod boot;
mod checkpoint;
mod cli;
mod config;
mod measure;
mod qemu;
mod resize;
mod signal;
mod stamp;
mod stdio;
#[cfg(unix)]
mod zap_control;
mod zt;

use std::process;
use std::sync::Arc;

use anyhow::Result;
use clap::Parser;

use vm::{default_data_dir, VmState};

use cli::{CheckpointCommands, Cli, Commands};
use config::load_config;

/// Raise the soft `RLIMIT_NOFILE` limit up to `min(1_048_576, hard_limit)` so
/// the in-process `VirtioFsBackend` never hits `EMFILE` when launched from
/// default 1024-fd shells.
#[cfg(unix)]
fn raise_nofile_limit() {
    const TARGET_NOFILE: libc::rlim_t = 1_048_576;
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return;
    }
    let desired = if lim.rlim_max == libc::RLIM_INFINITY {
        TARGET_NOFILE
    } else {
        lim.rlim_max.min(TARGET_NOFILE)
    };
    if lim.rlim_cur < desired {
        lim.rlim_cur = desired;
        unsafe {
            libc::setrlimit(libc::RLIMIT_NOFILE, &lim);
        }
    }
}

fn main() -> Result<()> {
    #[cfg(unix)]
    raise_nofile_limit();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Capabilities => {
            #[cfg(target_os = "linux")]
            let exclusive_guest_cid = vm::VirtualMachine::EXCLUSIVE_GUEST_CID;
            #[cfg(not(target_os = "linux"))]
            let exclusive_guest_cid = false;
            // Every connection to a guest, on every backend and both vsock
            // ports, opens with the per-run token and a guest that does not
            // acknowledge it is refused (vm_proto::auth). The same binary
            // boots only disks stamped as holding a guest of the generation
            // named in `guest_image` (stamp), so `guest_auth` covers the
            // image it installs and every checkpoint or disk it boots.
            println!(
                "{}",
                serde_json::json!({
                    "exclusive_guest_cid": exclusive_guest_cid,
                    "guest_auth": true,
                    "guest_image": vm_proto::auth::GUEST_AUTH,
                    "gpu": vm::detect_host_gpu_capability(),
                })
            );
        }
        Commands::GpuInfo { json } => {
            let cap = vm::detect_host_gpu_capability();
            if json {
                println!("{}", serde_json::to_string_pretty(&cap)?);
            } else {
                println!("Hypervisor:           {}", cap.hypervisor);
                println!("GPU backend:          {}", cap.backend);
                if !cap.available_backends.is_empty() {
                    println!(
                        "Available backends:   {}",
                        cap.available_backends.join(", ")
                    );
                }
                println!("Bridge mode:          {}", cap.bridge_mode);
                println!("Host bridge endpoint: {}", cap.default_host_endpoint);
                println!("Guest vsock bridge:   vsock://2:{}", cap.vsock_port);
                if cap.vfio_devices.is_empty() {
                    println!("VFIO-PCI available:   no");
                } else {
                    println!(
                        "VFIO-PCI available:   yes ({})",
                        cap.vfio_devices.join(", ")
                    );
                }
            }
        }
        Commands::Run {
            vm,
            from,
            persist,
            restore,
            console,
            stdio,
            command,
        } => {
            if let Some(ref snap_dir) = restore {
                let code = if stdio {
                    stdio::run_stdio_restored(snap_dir)?
                } else {
                    let cmd = if !command.is_empty() {
                        command
                    } else {
                        vec!["/bin/sh".to_string()]
                    };
                    boot::trace_boot("restore start");
                    let sb = vm::Sandbox::from_snapshot(snap_dir)?;
                    sb.wait_ready()?;
                    boot::trace_boot("guest vsock ready");
                    let mut out = std::io::stdout();
                    let mut err = std::io::stderr();
                    let code = sb.exec(&cmd, &mut out, &mut err)?;
                    boot::trace_boot("command done");
                    let _ = sb.stop();
                    boot::trace_boot("vm stopped");
                    code
                };
                process::exit(code);
            }
            let cfg = load_config(vm.config.as_deref())?;

            // Command resolution: CLI args > config > default /bin/sh
            let command = if !command.is_empty() {
                command
            } else if let Some(cfg_cmd) = cfg.command.clone() {
                cfg_cmd
            } else {
                vec!["/bin/sh".to_string()]
            };

            let plan = boot::plan(&vm, &cfg, from.as_deref())?;
            if let Some(cross_target) =
                qemu::resolve_cross_arch(vm.arch.as_deref(), qemu::TargetArch::host())?
            {
                let cmdline = plan.command_line.clone().unwrap_or_else(|| {
                    if plan.guest_os == vm::GuestOs::Os2 {
                        "serial_debug pci=none root=lun1:0:0 init=/init graphics_subsystem_mode=off"
                            .to_string()
                    } else if cross_target == qemu::TargetArch::Aarch64 {
                        "console=ttyAMA0 root=/dev/vda rw".to_string()
                    } else {
                        "console=ttyS0 root=/dev/vda rw".to_string()
                    }
                });
                let code = qemu::run(&qemu::QemuConfig {
                    target: cross_target,
                    cpus: plan.cpus,
                    memory_mb: plan.memory,
                    kernel: plan.kernel_path,
                    rootfs: plan.source_rootfs,
                    initrd: plan.initrd_path,
                    cmdline,
                    read_only_rootfs: plan.no_copy_rootfs && plan.guest_os == vm::GuestOs::Linux,
                    enable_net: plan.proxy_config.is_some() || plan.net_tap.is_some(),
                })?;
                process::exit(code);
            }
            let use_console = console || plan.guest_os == vm::GuestOs::Os2;
            // What is about to be booted, stated before it is. Taken here,
            // where the source images are still the only thing that exists,
            // and only where something reads it: the stdio wire reports it to
            // whatever is driving the vm. A command run in a vm and thrown
            // away has nobody to tell.
            let launch = if stdio {
                Some(measure::launch(&plan, use_console, &mut measure::cache(false))?)
            } else {
                None
            };
            let prepared =
                boot::prepare_vm_with_persist(plan, !stdio && !use_console, persist.as_deref())?;

            let result = if let Some(launch) = &launch {
                stdio::run_stdio(&prepared, launch)
            } else if use_console {
                run_console(&prepared)
            } else {
                boot::run_command(&prepared, &command).map(|r| r.exit_code)
            };

            // Never delete a persistent named disk or the shared source image;
            // only clean ephemeral per-run working copies.
            if !prepared.persist && prepared.work_rootfs != prepared.plan.source_rootfs {
                let _ = std::fs::remove_file(&prepared.work_rootfs);
            }
            let _ = std::fs::remove_dir_all(&prepared.instance_dir);
            drop(prepared);
            boot::trace_boot("instance dir removed");
            process::exit(result?);
        }
        Commands::Measure {
            vm,
            from,
            recompute,
        } => {
            let cfg = load_config(vm.config.as_deref())?;
            let plan = boot::plan(&vm, &cfg, from.as_deref())?;
            let mut cache = measure::cache(recompute);
            println!("{}", measure::document(&plan, false, &mut cache)?);
        }
        Commands::Init { force } => {
            let data_dir = default_data_dir();
            if force {
                let _ = std::fs::remove_file(format!("{}/VERSION", data_dir));
            }
            if assets::assets_ready(&data_dir) {
                eprintln!(
                    "hanzo-vm: OS image already up to date ({})",
                    assets::CURRENT_VERSION
                );
            } else {
                assets::download_os_image(&data_dir)?;
            }
        }
        Commands::Upgrade => {
            let data_dir = default_data_dir();
            assets::upgrade(&data_dir)?;
        }
        Commands::Prune => {
            let data_dir = default_data_dir();
            let instances_dir = format!("{}/instances", data_dir);
            let entries = match std::fs::read_dir(&instances_dir) {
                Ok(entries) => entries,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    eprintln!("hanzo-vm: no orphaned instances found");
                    return Ok(());
                }
                Err(e) => return Err(e.into()),
            };

            let mut removed = 0u32;
            for entry in entries {
                let entry = entry?;
                let name = entry.file_name();
                let Some(pid) = name.to_str().and_then(|s| s.parse::<i32>().ok()) else {
                    continue;
                };
                // Check if the process is still running
                let alive = unsafe { libc::kill(pid, 0) } == 0;
                if !alive {
                    std::fs::remove_dir_all(entry.path())?;
                    removed += 1;
                }
            }

            // Throwaway work disks of crashed runs may live on tmpfs.
            #[cfg(target_os = "linux")]
            if let Ok(entries) = std::fs::read_dir(boot::tmpfs_dir()) {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let Some(pid) = name
                        .to_str()
                        .and_then(|s| s.strip_suffix(".ext4"))
                        .and_then(|s| s.parse::<i32>().ok())
                    else {
                        continue;
                    };
                    if unsafe { libc::kill(pid, 0) } != 0 {
                        let _ = std::fs::remove_file(entry.path());
                        removed += 1;
                    }
                }
            }

            if removed == 0 {
                eprintln!("hanzo-vm: no orphaned instances found");
            } else {
                eprintln!("hanzo-vm: removed {} orphaned instance(s)", removed);
            }
        }
        Commands::Checkpoint { action } => match action {
            CheckpointCommands::Create {
                name,
                vm,
                from,
                command,
            } => {
                let exit_code = checkpoint::create(name, &vm, from.as_deref(), command)?;
                process::exit(exit_code);
            }
            CheckpointCommands::List => checkpoint::list()?,
            CheckpointCommands::Delete { name } => checkpoint::delete(&name)?,
            CheckpointCommands::Push {
                name,
                owner,
                workload,
                disk,
                snapshot_dir,
                image_digest,
                holder,
                credential_epoch,
                concurrency,
                json,
            } => checkpoint::push(checkpoint::PushArgs {
                name,
                owner,
                workload,
                disk,
                snapshot_dir,
                image_digest,
                holder,
                credential_epoch,
                concurrency,
                json,
            })?,
            CheckpointCommands::Pull {
                name,
                owner,
                workload,
                restore_dir,
                image_digest,
                holder,
                credential_epoch,
                concurrency,
                json,
            } => checkpoint::pull(checkpoint::PullArgs {
                name,
                owner,
                workload,
                restore_dir,
                image_digest,
                holder,
                credential_epoch,
                concurrency,
                json,
            })?,
        },
        Commands::Resize {
            checkpoint,
            image,
            disk_mb,
        } => {
            resize::run(checkpoint.as_deref(), image.as_deref(), disk_mb)?;
        }
    }

    Ok(())
}

/// Run the VM in raw serial console mode (for debugging).
fn run_console(prepared: &boot::PreparedVm) -> Result<i32> {
    anyhow::ensure!(!prepared.use_cas, "console mode requires a direct disk");
    eprintln!("hanzo-vm: kernel={}", prepared.kernel_path);
    eprintln!("hanzo-vm: rootfs={} (work copy)", prepared.work_rootfs);
    eprintln!(
        "hanzo-vm: booting VM ({}cpus, {}MB RAM, {}MB disk)...",
        prepared.cpus, prepared.memory, prepared.disk_size
    );

    let sandbox = Arc::new(boot::build_sandbox(prepared, true, None, None)?);
    eprintln!("hanzo-vm: VM created and validated successfully");

    let state_rx = sandbox.state_channel();

    eprintln!("hanzo-vm: starting VM...");
    sandbox.start()?;
    let _sigterm = signal::ShutdownGuard::install(sandbox.clone(), None);
    eprintln!("hanzo-vm: VM started");

    eprintln!("hanzo-vm: running in console mode (Ctrl+C to stop)");
    let mut exit_code = 0;
    loop {
        match state_rx.recv() {
            Ok(VmState::Stopped) => {
                eprintln!("hanzo-vm: VM stopped");
                break;
            }
            Ok(VmState::Error) => {
                eprintln!("hanzo-vm: VM encountered an error");
                exit_code = 1;
                break;
            }
            Ok(_) => continue,
            Err(_) => break,
        }
    }

    Ok(exit_code)
}
