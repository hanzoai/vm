use std::net::Ipv4Addr;
use std::path::PathBuf;

use clap::Parser;

use crate::resize::parse_size_mb;

#[derive(clap::Args)]
pub(crate) struct VmArgs {
    /// Target guest CPU architecture (`amd64` or `arm64`); same-arch uses native hypervisor, cross-arch uses QEMU TCG
    #[arg(long, value_name = "ARCH")]
    pub arch: Option<String>,

    /// Guest operating system profile (`linux` or `os2`; default: linux)
    #[arg(long, value_name = "GUEST")]
    pub guest: Option<String>,

    /// Override the guest kernel command line verbatim
    #[arg(long, value_name = "CMDLINE")]
    pub cmdline: Option<String>,

    /// Number of CPU cores
    #[arg(long)]
    pub cpus: Option<usize>,

    /// Enable nested hardware virtualization (KVM inside guest, x86_64 Linux)
    #[arg(long)]
    pub nested_virt: bool,

    /// Pin each vCPU thread to a distinct allowed host CPU (Linux KVM)
    #[arg(long = "pin-cpus")]
    pub pin_cpus: bool,

    /// Keep guest memory in RAM: the host never swaps it (Linux KVM)
    #[arg(long = "lock-memory")]
    pub lock_memory: bool,

    /// Memory size (e.g. 8GiB, 4096MiB, or plain MiB integer 4096)
    #[arg(long, value_parser = parse_size_mb)]
    pub memory: Option<u64>,

    /// Rootfs disk size (e.g. 32GiB, 8192MiB, or plain MiB integer; default: 4096)
    #[arg(long, value_parser = parse_size_mb)]
    pub disk_size: Option<u64>,

    /// Attach a secondary raw disk image or block device as /dev/vdb, /dev/vdc, ... (PATH[:ro|:rw][:direct|:cached][:discard|:nodiscard], repeatable; default rw + auto direct + discard)
    #[arg(
        long = "disk",
        value_name = "PATH[:ro|:rw][:direct|:cached][:discard|:nodiscard]"
    )]
    pub disk: Vec<String>,

    /// Mount the base rootfs image directly read-only without copying it per instance
    #[arg(long)]
    pub no_copy_rootfs: bool,

    /// Mount the rootfs read-only with a writable tmpfs overlayfs in the guest (automatic for SquashFS/EROFS)
    #[arg(long = "immutable-rootfs")]
    pub immutable_rootfs: bool,

    /// Path to kernel
    #[arg(long, env = "HANZO_VM_KERNEL")]
    pub kernel: Option<String>,

    /// Path to rootfs image
    #[arg(long, env = "HANZO_VM_ROOTFS")]
    pub rootfs: Option<String>,

    /// Path to initramfs (for loading VirtIO modules)
    #[arg(long, env = "HANZO_VM_INITRD")]
    pub initrd: Option<String>,

    /// Allow network access to the public internet (not the host or its LAN)
    #[arg(long)]
    pub allow_net: bool,

    /// Guest network CIDR for vm-proxy (default: 100.64.250.0/24; gateway .1, guest .2)
    #[arg(long = "guest-cidr", value_name = "CIDR")]
    pub guest_cidr: Option<String>,

    /// Attach a host TAP interface directly for L2/L3 networking (IFACE[:MAC])
    #[arg(long = "net-tap", value_name = "IFACE[:MAC]")]
    pub net_tap: Option<String>,

    /// IPv4 DNS resolver to use for guest queries (default: 8.8.8.8)
    #[arg(long, value_name = "IP")]
    pub dns_resolver: Option<Ipv4Addr>,

    /// Allow mounts to write to host filesystem (required for :rw mounts)
    #[arg(long)]
    pub allow_host_writes: bool,

    /// Allow --mount host paths outside the current working directory (still refuses /)
    #[arg(long)]
    pub allow_absolute_mounts: bool,

    /// Forward a host port to a guest port (HOST:GUEST, e.g. 8080:80)
    #[arg(short = 'p', long = "port", value_name = "HOST:GUEST")]
    pub port: Vec<String>,

    /// Mount a host directory or VFS socket into the VM (HOST:GUEST[:ro|:rw][:direct|:writeback|:nocache|:cache=...] or vfs+unix:SOCKET:GUEST[:ro|:rw])
    #[arg(
        long = "mount",
        value_name = "HOST:GUEST[:ro|:rw][:direct|:writeback]"
    )]
    pub mount: Vec<String>,

    /// Expose a named host directory over virtio-fs (TAG:HOST_PATH[:ro|:rw][:direct|:writeback], repeatable)
    #[arg(
        long = "share",
        value_name = "TAG:HOST_PATH[:ro|:rw][:direct|:writeback]"
    )]
    pub share: Vec<String>,

    /// Inject a secret via proxy (NAME=ENV_VAR@host1,host2)
    #[arg(long = "secret", value_name = "NAME=ENV@HOSTS")]
    pub secret: Vec<String>,

    /// Restrict network to specific hosts or IPv4 addresses (repeatable); only
    /// an entry naming a private or loopback address opens one unless --public-only is set
    #[arg(long = "allow-host", value_name = "PATTERN")]
    pub allow_host: Vec<String>,

    /// Refuse loopback, private, link-local (metadata), CGNAT, reserved, and host
    /// IPs even when matched by an exact --allow-host name or IP literal
    #[arg(long = "public-only")]
    pub public_only: bool,

    /// Expose a host port to the guest via host.vm.internal (HOST:GUEST or PORT)
    #[arg(long = "expose-host", value_name = "HOST:GUEST", hide = true)]
    pub expose_host: Vec<String>,

    /// Enable strict Hanzo Zero Trust dark-network mode (zero raw egress, zero DNS tunneling)
    #[arg(long)]
    pub zt: bool,

    /// Path to host-side Zero Trust enrolled identity JSON (never mounted into guest)
    #[arg(long = "zt-identity", value_name = "PATH")]
    pub zt_identity: Option<PathBuf>,

    /// Zero Trust controller URL when authenticating via Hanzo IAM (--zt-token-command)
    #[arg(long = "zt-controller", value_name = "URL")]
    pub zt_controller: Option<String>,

    /// Host-side command printing a Hanzo IAM access token (never exposed to guest)
    #[arg(long = "zt-token-command", value_name = "CMD")]
    pub zt_token_command: Option<String>,

    /// Map a Zero Trust service into the guest (DOMAIN[:PORT][=HOST:PORT], repeatable)
    #[arg(long = "zt-service", value_name = "SPEC")]
    pub zt_service: Vec<String>,

    /// Path to config file (default: ./vm.json)
    #[arg(long)]
    pub config: Option<String>,

    /// Native OS GPU acceleration mode (auto, none, metal, cuda, rocm, vulkan, wgpu, vfio)
    #[arg(long = "gpu", value_name = "MODE")]
    pub gpu: Option<vm::GpuMode>,

    /// Host loopback port for the GPU vsock bridge (strictly 127.0.0.1, default: 3690)
    #[arg(long = "gpu-bridge-port", value_name = "PORT")]
    pub gpu_bridge_port: Option<u16>,

    /// Show verbose output (kernel boot, init messages)
    #[arg(short = 'v', long)]
    pub verbose: bool,
}

#[derive(Parser)]
#[command(name = "hanzo-vm", about = "Hanzo microVM", version)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(clap::Subcommand)]
pub(crate) enum Commands {
    /// Print backend capabilities as JSON without opening a VM or loading a config
    Capabilities,

    /// Print detected native OS GPU backend, hypervisor, bridge mode, and VFIO availability
    GpuInfo {
        /// Emit machine-readable JSON on stdout
        #[arg(long)]
        json: bool,
    },

    /// Boot a VM and run a command inside it
    Run {
        #[command(flatten)]
        vm: VmArgs,

        /// Start from a named checkpoint instead of the base image
        #[arg(long)]
        from: Option<String>,

        /// Use a persistent named disk under `~/.hanzo/vm/disks/<NAME>.ext4` (created once, kept across restarts)
        #[arg(long)]
        persist: Option<String>,

        /// Restore a live memory+device snapshot directory (x86_64) instead of cold booting
        #[arg(long)]
        restore: Option<PathBuf>,

        /// Attach to raw serial console instead of running a command
        #[arg(long)]
        console: bool,

        /// Run in stdio mode (JSON-lines protocol over stdin/stdout)
        #[arg(long, hide = true)]
        stdio: bool,

        /// Command and arguments to run inside the VM
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },

    /// Print what a boot would be: the measurement of its kernel, command
    /// line, root image and shape, without booting anything
    Measure {
        #[command(flatten)]
        vm: VmArgs,

        /// Measure a named checkpoint instead of the base image
        #[arg(long)]
        from: Option<String>,

        /// Read every image again instead of trusting remembered digests
        #[arg(long)]
        recompute: bool,
    },

    /// Download or update OS image assets
    Init {
        /// Force re-download even if assets exist
        #[arg(long)]
        force: bool,
    },

    /// Upgrade hanzo-vm to the latest release (CLI + OS image)
    Upgrade,

    /// Manage disk checkpoints
    Checkpoint {
        #[command(subcommand)]
        action: CheckpointCommands,
    },

    /// Resize a raw ext4 disk image or checkpoint offline
    Resize {
        /// Checkpoint name under `~/.hanzo/vm/checkpoints/<name>.ext4`
        #[arg(long, conflicts_with = "image")]
        checkpoint: Option<String>,

        /// Explicit path to a raw `.ext4` disk image (defaults to base `rootfs.ext4`)
        #[arg(long, conflicts_with = "checkpoint")]
        image: Option<PathBuf>,

        /// Target disk size (e.g. 32GiB, 16GiB, or plain MiB integer)
        #[arg(long = "disk", visible_alias = "disk-size", alias = "size", value_parser = parse_size_mb)]
        disk_mb: u64,
    },

    /// Remove leftover instance data from crashed VMs
    Prune,
}

#[derive(clap::Subcommand)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum CheckpointCommands {
    /// Run a command and save the resulting disk state as a checkpoint
    Create {
        /// Checkpoint name
        name: String,

        #[command(flatten)]
        vm: VmArgs,

        /// Start from an existing checkpoint instead of the base image
        #[arg(long)]
        from: Option<String>,

        /// Command and arguments to run inside the VM
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },

    /// List all checkpoints
    List,

    /// Delete a checkpoint
    Delete {
        /// Checkpoint name
        name: String,
    },

    /// Push a verified, encrypted portable checkpoint (or full suspend snapshot) to native S3
    Push {
        /// Checkpoint name
        name: String,

        /// Owner / tenant identifier bound into the sealed manifest and Quasar authority
        #[arg(long, env = "HANZO_VM_OWNER", default_value = "default")]
        owner: String,

        /// Workload identifier in Quasar (defaults to checkpoint name)
        #[arg(long)]
        workload: Option<String>,

        /// Explicit source .ext4 disk path (defaults to ~/.hanzo/vm/checkpoints/<name>.ext4)
        #[arg(long)]
        disk: Option<PathBuf>,

        /// Optional paused Cloud Hypervisor snapshot directory for portable FullSuspend
        #[arg(long)]
        snapshot_dir: Option<PathBuf>,

        /// Image measurement digest bound into the sealed manifest
        #[arg(long)]
        image_digest: Option<String>,

        /// Host/holder identifier recorded in Quasar fencing round
        #[arg(long)]
        holder: Option<String>,

        /// Monotonic credential epoch (stale epochs are rejected by Quasar)
        #[arg(long, env = "HANZO_VM_CREDENTIAL_EPOCH", default_value_t = 1)]
        credential_epoch: u64,

        /// Bounded concurrent chunk upload worker count (1..=64)
        #[arg(long)]
        concurrency: Option<usize>,

        /// Emit machine-readable JSON statistics on stdout
        #[arg(long)]
        json: bool,
    },

    /// Pull and verify a portable checkpoint from native S3, fencing the prior writer in Quasar
    Pull {
        /// Local checkpoint name to materialize
        name: String,

        /// Expected owner / tenant identifier bound in the sealed manifest
        #[arg(long, env = "HANZO_VM_OWNER", default_value = "default")]
        owner: String,

        /// Workload identifier in Quasar (defaults to checkpoint name)
        #[arg(long)]
        workload: Option<String>,

        /// Target directory to materialize a FullSuspend snapshot (for `hanzo-vm run --restore`)
        #[arg(long)]
        restore_dir: Option<PathBuf>,

        /// Optional expected image digest to enforce during manifest verification
        #[arg(long)]
        image_digest: Option<String>,

        /// Host/holder identifier recorded in the new Quasar fencing round
        #[arg(long)]
        holder: Option<String>,

        /// Monotonic credential epoch (stale epochs are rejected by Quasar)
        #[arg(long, env = "HANZO_VM_CREDENTIAL_EPOCH", default_value_t = 1)]
        credential_epoch: u64,

        /// Bounded concurrent chunk download worker count (1..=64)
        #[arg(long)]
        concurrency: Option<usize>,

        /// Emit machine-readable JSON statistics on stdout
        #[arg(long)]
        json: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_command_tree_is_valid_and_parses_units_and_resize() {
        Cli::command().debug_assert();
        assert!(matches!(
            Cli::try_parse_from(["hanzo-vm", "capabilities"])
                .unwrap()
                .command,
            Commands::Capabilities
        ));

        let run = Cli::try_parse_from([
            "hanzo-vm",
            "run",
            "--cpus",
            "8",
            "--memory",
            "8GiB",
            "--disk-size",
            "32GiB",
            "uname",
            "-a",
        ])
        .expect("run with human units parses");
        match run.command {
            Commands::Run { vm, command, .. } => {
                assert_eq!(vm.cpus, Some(8));
                assert_eq!(vm.memory, Some(8192));
                assert_eq!(vm.disk_size, Some(32768));
                assert_eq!(command, ["uname", "-a"]);
            }
            _ => panic!("expected Run"),
        }

        let resize = Cli::try_parse_from([
            "hanzo-vm",
            "resize",
            "--checkpoint",
            "k3s",
            "--disk",
            "64GiB",
        ])
        .expect("resize parses");
        match resize.command {
            Commands::Resize {
                checkpoint,
                image,
                disk_mb,
            } => {
                assert_eq!(checkpoint.as_deref(), Some("k3s"));
                assert!(image.is_none());
                assert_eq!(disk_mb, 65536);
            }
            _ => panic!("expected Resize"),
        }
    }

    #[test]
    fn cli_parses_zero_trust_flags() {
        let run = Cli::try_parse_from([
            "hanzo-vm",
            "run",
            "--zt",
            "--zt-identity",
            "/tmp/agent.json",
            "--zt-controller",
            "https://zt-api.hanzo.ai",
            "--zt-token-command",
            "hanzo auth token",
            "--zt-service",
            "api.myorg.zt",
            "--zt-service",
            "db.myorg.zt:5432=127.0.0.1:19000",
            "curl",
            "https://api.myorg.zt",
        ])
        .expect("run with zero-trust flags parses");

        match run.command {
            Commands::Run { vm, command, .. } => {
                assert!(vm.zt);
                assert!(!vm.allow_net);
                assert_eq!(vm.zt_identity, Some(PathBuf::from("/tmp/agent.json")));
                assert_eq!(vm.zt_controller.as_deref(), Some("https://zt-api.hanzo.ai"));
                assert_eq!(vm.zt_token_command.as_deref(), Some("hanzo auth token"));
                assert_eq!(
                    vm.zt_service,
                    vec![
                        "api.myorg.zt".to_string(),
                        "db.myorg.zt:5432=127.0.0.1:19000".to_string()
                    ]
                );
                assert_eq!(command, ["curl", "https://api.myorg.zt"]);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn cli_parses_portable_checkpoint_push_and_pull() {
        let push = Cli::try_parse_from([
            "hanzo-vm",
            "checkpoint",
            "push",
            "snap1",
            "--owner",
            "org-a",
            "--workload",
            "wl-1",
            "--snapshot-dir",
            "/tmp/snap",
            "--credential-epoch",
            "3",
            "--concurrency",
            "8",
            "--json",
        ])
        .expect("checkpoint push parses");
        match push.command {
            Commands::Checkpoint {
                action:
                    CheckpointCommands::Push {
                        name,
                        owner,
                        workload,
                        snapshot_dir,
                        credential_epoch,
                        concurrency,
                        json,
                        ..
                    },
            } => {
                assert_eq!(name, "snap1");
                assert_eq!(owner, "org-a");
                assert_eq!(workload.as_deref(), Some("wl-1"));
                assert_eq!(snapshot_dir, Some(PathBuf::from("/tmp/snap")));
                assert_eq!(credential_epoch, 3);
                assert_eq!(concurrency, Some(8));
                assert!(json);
            }
            _ => panic!("expected Checkpoint Push"),
        }

        let pull = Cli::try_parse_from([
            "hanzo-vm",
            "checkpoint",
            "pull",
            "snap1",
            "--owner",
            "org-a",
            "--restore-dir",
            "/tmp/restore",
            "--credential-epoch",
            "4",
            "--json",
        ])
        .expect("checkpoint pull parses");
        match pull.command {
            Commands::Checkpoint {
                action:
                    CheckpointCommands::Pull {
                        name,
                        owner,
                        restore_dir,
                        credential_epoch,
                        json,
                        ..
                    },
            } => {
                assert_eq!(name, "snap1");
                assert_eq!(owner, "org-a");
                assert_eq!(restore_dir, Some(PathBuf::from("/tmp/restore")));
                assert_eq!(credential_epoch, 4);
                assert!(json);
            }
            _ => panic!("expected Checkpoint Pull"),
        }
    }

    #[test]
    fn cli_parses_stage3_system_vm_flags() {
        let parsed_imm = Cli::try_parse_from([
            "hanzo-vm",
            "run",
            "--immutable-rootfs",
            "true",
        ])
        .expect("immutable-rootfs parses");
        match parsed_imm.command {
            Commands::Run { vm, .. } => assert!(vm.immutable_rootfs),
            _ => panic!("expected Run"),
        }

        let run = Cli::try_parse_from([
            "hanzo-vm",
            "run",
            "--no-copy-rootfs",
            "--allow-absolute-mounts",
            "--nested-virt",
            "--guest-cidr",
            "172.28.40.0/24",
            "--net-tap",
            "tap-k3s0:02:aa:bb:cc:dd:ee",
            "--disk",
            "/var/lib/hanzo/k3s.raw:rw",
            "--disk",
            "/dev/nvme0n1p3:ro",
            "/sbin/init",
        ])
        .expect("stage3 flags parse");
        match run.command {
            Commands::Run { vm, command, .. } => {
                assert!(vm.no_copy_rootfs);
                assert!(vm.allow_absolute_mounts);
                assert!(vm.nested_virt);
                assert_eq!(vm.guest_cidr.as_deref(), Some("172.28.40.0/24"));
                assert_eq!(vm.net_tap.as_deref(), Some("tap-k3s0:02:aa:bb:cc:dd:ee"));
                assert_eq!(
                    vm.disk,
                    vec![
                        "/var/lib/hanzo/k3s.raw:rw".to_string(),
                        "/dev/nvme0n1p3:ro".to_string(),
                    ]
                );
                assert_eq!(command, ["/sbin/init"]);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn cli_parses_mount_cache_and_disk_options() {
        let parsed = Cli::try_parse_from([
            "hanzo-vm",
            "run",
            "--mount",
            "./logs:/var/log/app:rw:nocache",
            "--share",
            "workspace:./repo:rw:writeback",
            "--share",
            "cache:/var/cache/hanzo-vfs:ro:writeback",
            "--disk",
            "/var/lib/hanzo/sql.raw:rw:direct:discard",
            "true",
        ])
        .expect("mount cache, share, and disk options parse");
        match parsed.command {
            Commands::Run { vm, .. } => {
                assert_eq!(vm.mount, vec!["./logs:/var/log/app:rw:nocache".to_string()]);
                assert_eq!(
                    vm.share,
                    vec![
                        "workspace:./repo:rw:writeback".to_string(),
                        "cache:/var/cache/hanzo-vfs:ro:writeback".to_string(),
                    ]
                );
                assert_eq!(
                    vm.disk,
                    vec!["/var/lib/hanzo/sql.raw:rw:direct:discard".to_string()]
                );
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn cli_parses_gpu_flags_and_gpu_info_subcommand() {
        for (raw, expected) in [
            ("auto", vm::GpuMode::Auto),
            ("metal", vm::GpuMode::Metal),
            ("none", vm::GpuMode::None),
            ("cuda", vm::GpuMode::Cuda),
            ("rocm", vm::GpuMode::Rocm),
            ("vulkan", vm::GpuMode::Vulkan),
            ("wgpu", vm::GpuMode::Wgpu),
            ("vfio", vm::GpuMode::Vfio),
        ] {
            let parsed = Cli::try_parse_from([
                "hanzo-vm",
                "run",
                "--gpu",
                raw,
                "--gpu-bridge-port",
                "4690",
                "true",
            ])
            .expect("gpu flag parses");
            match parsed.command {
                Commands::Run { vm, .. } => {
                    assert_eq!(vm.gpu, Some(expected));
                    assert_eq!(vm.gpu_bridge_port, Some(4690));
                }
                _ => panic!("expected Run"),
            }
        }

        // Invalid GPU mode rejected at CLI parse time
        assert!(Cli::try_parse_from(["hanzo-vm", "run", "--gpu", "opencl", "true"]).is_err());

        // Checkpoint create also inherits --gpu and --gpu-bridge-port via VmArgs
        let create = Cli::try_parse_from([
            "hanzo-vm",
            "checkpoint",
            "create",
            "gpu-base",
            "--gpu",
            "auto",
            "--gpu-bridge-port",
            "3690",
            "true",
        ])
        .expect("checkpoint create with --gpu parses");
        match create.command {
            Commands::Checkpoint {
                action: CheckpointCommands::Create { name, vm, .. },
            } => {
                assert_eq!(name, "gpu-base");
                assert_eq!(vm.gpu, Some(vm::GpuMode::Auto));
                assert_eq!(vm.gpu_bridge_port, Some(3690));
            }
            _ => panic!("expected Checkpoint Create"),
        }

        // gpu-info subcommand (plain and --json)
        assert!(matches!(
            Cli::try_parse_from(["hanzo-vm", "gpu-info"])
                .unwrap()
                .command,
            Commands::GpuInfo { json: false }
        ));
        assert!(matches!(
            Cli::try_parse_from(["hanzo-vm", "gpu-info", "--json"])
                .unwrap()
                .command,
            Commands::GpuInfo { json: true }
        ));
    }
}
