use std::net::Ipv4Addr;
use std::path::PathBuf;

use clap::Parser;

use crate::resize::parse_size_mb;

#[derive(clap::Args)]
pub(crate) struct VmArgs {
    /// Number of CPU cores
    #[arg(long)]
    pub cpus: Option<usize>,

    /// Memory size (e.g. 8GiB, 4096MiB, or plain MiB integer 4096)
    #[arg(long, value_parser = parse_size_mb)]
    pub memory: Option<u64>,

    /// Disk size (e.g. 32GiB, 8192MiB, or plain MiB integer; default: 4096)
    #[arg(long, alias = "disk", value_parser = parse_size_mb)]
    pub disk_size: Option<u64>,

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

    /// IPv4 DNS resolver to use for guest queries (default: 8.8.8.8)
    #[arg(long, value_name = "IP")]
    pub dns_resolver: Option<Ipv4Addr>,

    /// Allow mounts to write to host filesystem (required for :rw mounts)
    #[arg(long)]
    pub allow_host_writes: bool,

    /// Forward a host port to a guest port (HOST:GUEST, e.g. 8080:80)
    #[arg(short = 'p', long = "port", value_name = "HOST:GUEST")]
    pub port: Vec<String>,

    /// Mount a host directory into the VM (HOST:GUEST[:ro|:rw], default ro)
    #[arg(long = "mount", value_name = "HOST:GUEST[:ro|:rw]")]
    pub mount: Vec<String>,

    /// Hold --mount host paths inside DIR instead of the current directory.
    /// DIR is absolute and canonical; "/" is allowed here and nowhere else.
    /// Only the command line sets it, never a config file.
    #[arg(long = "mount-root", value_name = "DIR")]
    pub mount_root: Option<PathBuf>,

    /// Inject a secret via proxy (NAME=ENV_VAR@host1,host2)
    #[arg(long = "secret", value_name = "NAME=ENV@HOSTS")]
    pub secret: Vec<String>,

    /// Restrict network to specific hosts or IPv4 addresses (repeatable); only
    /// an entry naming a private or loopback address opens one
    #[arg(long = "allow-host", value_name = "PATTERN")]
    pub allow_host: Vec<String>,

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

    /// Put the guest on a pre-created TAP as its only NIC:
    /// tap=IFACE,mac=AA:BB:CC:DD:EE:FF,ip=A.B.C.D/N,gw=A.B.C.D[,dns=A.B.C.D].
    /// Not combinable with --allow-net, --zt*, --secret, --allow-host,
    /// --dns-resolver or --expose-host.
    #[arg(long, value_name = "SPEC")]
    pub net: Option<String>,

    /// Attach a host file or block device as an extra disk (/dev/vdb, /dev/vdc,
    /// ... in flag order), written in place; PATH:ro attaches it read-only
    #[arg(long, value_name = "PATH[:ro]")]
    pub attach: Vec<String>,

    /// Path to config file (default: ./vm.json)
    #[arg(long)]
    pub config: Option<String>,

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

        /// Restore a live memory+device snapshot directory (x86_64) instead of
        /// cold booting. The snapshot brings the devices it was taken with, so
        /// --attach, --net and --persist are refused beside it.
        #[arg(long, conflicts_with_all = ["attach", "net", "persist"])]
        restore: Option<PathBuf>,

        /// Attach to raw serial console instead of running a command
        #[arg(long)]
        console: bool,

        /// Run in stdio mode (JSON-lines protocol over stdin/stdout)
        #[arg(long, hide = true)]
        stdio: bool,

        /// On SIGTERM or SIGINT, wait this long for the command to finish
        /// before stopping the VM (exit 0 if it did, 143 if not)
        #[arg(
            long,
            value_name = "SECS",
            default_value_t = 60,
            value_parser = clap::value_parser!(u64).range(0..=86_400)
        )]
        stop_timeout: u64,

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
            "hanzo-vm", "run", "--cpus", "8", "--memory", "8GiB", "--disk", "32GiB", "uname", "-a",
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
    fn cli_parses_net_attach_and_stop_timeout() {
        let run = Cli::try_parse_from([
            "hanzo-vm",
            "run",
            "--net",
            "tap=hvtap0,mac=02:00:00:00:00:01,ip=10.1.2.3/24,gw=10.1.2.1,dns=10.1.2.2",
            "--attach",
            "/var/lib/a.img",
            "--attach",
            "/dev/vg/data:ro",
            "--stop-timeout",
            "90",
            "--",
            "k3s",
            "agent",
        ])
        .expect("run with --net, --attach and --stop-timeout parses");
        match run.command {
            Commands::Run {
                vm,
                stop_timeout,
                command,
                ..
            } => {
                assert_eq!(
                    vm.net.as_deref(),
                    Some(
                        "tap=hvtap0,mac=02:00:00:00:00:01,ip=10.1.2.3/24,gw=10.1.2.1,dns=10.1.2.2"
                    )
                );
                assert_eq!(vm.attach, ["/var/lib/a.img", "/dev/vg/data:ro"]);
                assert_eq!(stop_timeout, 90);
                assert_eq!(command, ["k3s", "agent"]);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn stop_timeout_defaults_to_a_minute_and_takes_zero() {
        for (argv, want) in [
            (vec!["hanzo-vm", "run", "true"], 60),
            (vec!["hanzo-vm", "run", "--stop-timeout", "0", "true"], 0),
            (
                vec!["hanzo-vm", "run", "--stop-timeout", "86400", "true"],
                86_400,
            ),
        ] {
            match Cli::try_parse_from(argv).unwrap().command {
                Commands::Run { stop_timeout, .. } => assert_eq!(stop_timeout, want),
                _ => panic!("expected Run"),
            }
        }
        for bad in ["-1", "86401", "soon", ""] {
            assert!(
                Cli::try_parse_from(["hanzo-vm", "run", "--stop-timeout", bad, "true"]).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_restore_refuses_the_devices_it_would_drop() {
        let spec = "tap=hvtap0,mac=02:00:00:00:00:01,ip=10.0.0.5/24,gw=10.0.0.1";
        for extra in [
            ["--attach", "/var/lib/a.img"],
            ["--net", spec],
            ["--persist", "disk0"],
        ] {
            let mut argv = vec!["hanzo-vm", "run", "--restore", "/snap"];
            argv.extend(extra);
            let Err(err) = Cli::try_parse_from(argv) else {
                panic!("{extra:?} was accepted");
            };
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::ArgumentConflict,
                "{extra:?}"
            );
        }
        Cli::try_parse_from(["hanzo-vm", "run", "--restore", "/snap", "true"])
            .expect("a restore alone parses");
    }

    #[test]
    fn a_launch_without_net_or_attach_asks_for_neither() {
        match Cli::try_parse_from(["hanzo-vm", "run", "true"])
            .unwrap()
            .command
        {
            Commands::Run { vm, .. } => assert!(vm.net.is_none() && vm.attach.is_empty()),
            _ => panic!("expected Run"),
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
}
