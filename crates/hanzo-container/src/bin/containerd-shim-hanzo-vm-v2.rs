//! `containerd-shim-hanzo-vm-v2`: containerd Runtime v2 shim (`io.containerd.hanzo-vm.v2`)
//! translating upstream k3s containerd `ttrpc` v1 Task RPCs directly into `hanzo-container`'s
//! native ZAP `TaskService` / `RuntimeManager`.

#![deny(unsafe_code)]

use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};

use hanzo_container::shim::{
    derive_shim_socket_path, derive_shim_zap_socket_path, encode_delete_response,
    parse_shim_args, resolve_sandbox_id, serve_dual_shim, wait_for_unix_socket, ShimBridge,
    ShimCliArgs, ShimContext, TtrpcClient,
};
use hanzo_container::{
    current_capabilities, ExitOutcome, RuntimeConfig, RuntimeManager, TaskService, VmAssets,
};

fn main() -> Result<()> {
    let cli = parse_shim_args(std::env::args())?;

    if cli.version {
        println!(
            "containerd-shim-hanzo-vm-v2 {} ({})",
            env!("CARGO_PKG_VERSION"),
            hanzo_container::RUNTIME_TYPE
        );
        return Ok(());
    }

    let filter = if cli.debug { "debug" } else { "warn" };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(filter)),
        )
        .with_writer(std::io::stderr)
        .init();

    match cli.command.as_str() {
        "start" => cmd_start(&cli),
        "delete" => cmd_delete(&cli),
        "serve" | "" => cmd_serve(&cli),
        other => bail!("unsupported containerd-shim-hanzo-vm-v2 command '{other}'"),
    }
}

fn cmd_start(cli: &ShimCliArgs) -> Result<()> {
    if cli.id.is_empty() {
        bail!("-id is required for start");
    }
    let sandbox_id = resolve_sandbox_id(cli.bundle.as_deref(), &cli.id);
    let sock_path = derive_shim_socket_path(&cli.state_dir, &cli.namespace, &sandbox_id);

    // If a shim daemon for this Pod Sandbox is already listening, return its address
    // immediately so all workload containers in the Pod attach to the same microVM.
    if std::os::unix::net::UnixStream::connect(&sock_path).is_err() {
        std::fs::create_dir_all(&cli.state_dir)
            .with_context(|| format!("creating shim state dir {}", cli.state_dir.display()))?;
        let exe = std::env::current_exe().context("locating containerd-shim-hanzo-vm-v2 binary")?;
        let mut cmd = Command::new(exe);
        cmd.arg("-namespace")
            .arg(&cli.namespace)
            .arg("-id")
            .arg(&sandbox_id)
            .arg("-address")
            .arg(&cli.address)
            .arg("-state-dir")
            .arg(&cli.state_dir)
            .arg("-socket")
            .arg(&sock_path);
        if !cli.publish_binary.is_empty() {
            cmd.arg("-publish-binary").arg(&cli.publish_binary);
        }
        if let Some(ref b) = cli.bundle {
            cmd.arg("-bundle").arg(b);
        }
        if cli.debug {
            cmd.arg("-debug");
        }
        if cli.simulate {
            cmd.arg("-simulate");
        }
        cmd.arg("serve")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let _child = cmd
            .spawn()
            .context("spawning containerd-shim-hanzo-vm-v2 serve daemon")?;
        wait_for_unix_socket(&sock_path, Duration::from_secs(5))?;
    }

    // containerd Runtime v2 `start` contract: print `unix://<path>` to stdout.
    print!("unix://{}", sock_path.display());
    let _ = std::io::stdout().flush();
    Ok(())
}

fn cmd_delete(cli: &ShimCliArgs) -> Result<()> {
    if cli.id.is_empty() {
        bail!("-id is required for delete");
    }
    let sandbox_id = resolve_sandbox_id(cli.bundle.as_deref(), &cli.id);
    let sock_path = derive_shim_socket_path(&cli.state_dir, &cli.namespace, &sandbox_id);

    let mut response_bytes = encode_delete_response(&ExitOutcome {
        pid: 0,
        exit_status: 128 + 9,
        exited_at_unix_ns: 0,
    });

    if let Ok(mut client) = TtrpcClient::connect(&sock_path) {
        let mut kill_req = Vec::new();
        encode_str_field(1, &cli.id, &mut kill_req);
        encode_u32_field(3, 9, &mut kill_req);
        encode_bool_field(4, true, &mut kill_req);
        let _ = client.call("containerd.task.v2.Task", "Kill", kill_req);

        let mut del_req = Vec::new();
        encode_str_field(1, &cli.id, &mut del_req);
        if let Ok(resp) = client.call("containerd.task.v2.Task", "Delete", del_req) {
            if resp.status.is_none() && !resp.payload.is_empty() {
                response_bytes = resp.payload;
            }
        }

        if sandbox_id == cli.id {
            let mut shut_req = Vec::new();
            encode_str_field(1, &cli.id, &mut shut_req);
            encode_bool_field(2, true, &mut shut_req);
            let _ = client.call("containerd.task.v2.Task", "Shutdown", shut_req);
        }
    }

    // containerd Runtime v2 `delete` contract: write protobuf DeleteResponse bytes to stdout.
    std::io::stdout().write_all(&response_bytes)?;
    std::io::stdout().flush()?;
    Ok(())
}

fn cmd_serve(cli: &ShimCliArgs) -> Result<()> {
    let sandbox_id = if cli.id.is_empty() {
        "default".to_string()
    } else {
        resolve_sandbox_id(cli.bundle.as_deref(), &cli.id)
    };
    let ttrpc_sock = cli
        .socket
        .clone()
        .unwrap_or_else(|| derive_shim_socket_path(&cli.state_dir, &cli.namespace, &sandbox_id));
    let zap_sock = derive_shim_zap_socket_path(&cli.state_dir, &cli.namespace, &sandbox_id);

    let caps = current_capabilities();
    let use_linux_process =
        cfg!(target_os = "linux") && !cli.simulate && !caps.virtualization_supported;
    let cfg = if cli.simulate {
        RuntimeConfig {
            assets: VmAssets {
                kernel_path: cli.state_dir.join("sim-Image"),
                rootfs_image_path: cli.state_dir.join("sim-rootfs.ext4"),
                initrd_path: None,
                nbd_uri: None,
                verbose_console: false,
            },
            digest_cache_path: None,
            ..Default::default()
        }
    } else if use_linux_process {
        RuntimeConfig {
            digest_cache_path: None,
            ..Default::default()
        }
    } else {
        RuntimeConfig::default()
    };

    let rt = if cli.simulate {
        Arc::new(RuntimeManager::simulated(cfg))
    } else if use_linux_process {
        Arc::new(RuntimeManager::linux_process(cfg))
    } else {
        Arc::new(RuntimeManager::native(cfg))
    };
    let service = Arc::new(TaskService::with_state_dir(rt, cli.state_dir.clone()));
    let bridge = Arc::new(ShimBridge::new(
        service,
        ShimContext {
            namespace: cli.namespace.clone(),
            address: cli.address.clone(),
            publish_binary: cli.publish_binary.clone(),
        },
    ));

    serve_dual_shim(&ttrpc_sock, Some(&zap_sock), bridge)
}

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn encode_str_field(field: u32, s: &str, out: &mut Vec<u8>) {
    if !s.is_empty() {
        encode_varint(((field as u64) << 3) | 2, out);
        encode_varint(s.len() as u64, out);
        out.extend_from_slice(s.as_bytes());
    }
}

fn encode_u32_field(field: u32, v: u32, out: &mut Vec<u8>) {
    if v != 0 {
        encode_varint((field as u64) << 3, out);
        encode_varint(v as u64, out);
    }
}

fn encode_bool_field(field: u32, v: bool, out: &mut Vec<u8>) {
    if v {
        encode_varint((field as u64) << 3, out);
        out.push(1);
    }
}
