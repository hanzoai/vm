//! `hanzo-container` CLI: native binary ZAP microVM runtime (`hanzo-vm`),
//! HIP-1146 bundle validator, capabilities reporter, and benchmark runner.
//!
//! Strictly 100% native binary ZAP (`zap-v1` over `zap+unix://`, `zap+vsock://`,
//! and PQ TLS 1.3 `MLKEM1024` `zap+tcp://`).

#![deny(unsafe_code)]

#[cfg(panic = "abort")]
compile_error!("build with --profile runtime: a panic must fail one request, not the runtime");

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use serde::Serialize;

use hanzo_container::{
    bind_tcp_socket, bind_unix_socket, current_capabilities, derive_socket_path,
    format_zap_tcp_address, format_zap_unix_address, load_pq_tls_server_config,
    parse_zap_unix_address, serve_zap_tcp_listener, serve_zap_unix_listener, CheckpointParams,
    CreateParams, ExitOutcome, OciSpec, RestoreParams, RuntimeConfig, RuntimeManager,
    SecurityPolicy, StdioSpec, TaskRpcRequest, TaskService, VmAssets, VmPlan, ZapUnixClient,
    ZAP_UNIX_TRANSPORT, ZAP_VSOCK_TRANSPORT, ZAP_WIRE_PROTOCOL,
};

#[derive(Debug, Parser)]
#[command(
    name = "hanzo-container",
    version,
    disable_version_flag = true,
    about = "Native Hanzo microVM container runtime over binary ZAP (hanzo-vm)"
)]
struct Cli {
    /// Print runtime version and exit (supports both -v and --version for containerd v2).
    #[arg(short = 'v', long = "version", global = true)]
    version: bool,

    /// containerd namespace (e.g. k8s.io).
    #[arg(long, default_value = "k8s.io", global = true)]
    namespace: String,

    /// Container or Pod Sandbox identifier.
    #[arg(long, default_value = "", global = true)]
    id: String,

    /// Control-plane socket address.
    #[arg(long, default_value = "/run/containerd/containerd.sock", global = true)]
    address: String,

    /// Path to containerd binary for event publishing (containerd v2 contract).
    #[arg(long = "publish-binary", default_value = "", global = true)]
    publish_binary: String,

    /// Path to OCI bundle directory containing config.json.
    #[arg(long, global = true)]
    bundle: Option<PathBuf>,

    /// Enable verbose debug logging.
    #[arg(long, global = true)]
    debug: bool,

    /// Directory where runtime Unix sockets and metadata are stored.
    #[arg(
        long = "state-dir",
        env = "HANZO_CONTAINER_STATE_DIR",
        default_value = "/tmp/hanzo-container",
        global = true
    )]
    state_dir: PathBuf,

    /// Use in-memory simulated hypervisor (for non-KVM validation & CI tests).
    #[arg(long, global = true)]
    simulate: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// containerd Runtime v2 bootstrap: start native ZAP (`zap+unix://`) server and print its address.
    Start {
        /// Skip spawning the background daemon and only print the derived `zap+unix://` address.
        #[arg(long)]
        dry_run: bool,
    },
    /// containerd Runtime v2 cleanup: stop/delete orphaned container state and print exit JSON.
    Delete,
    /// Run the native ZAP (`zap-v1` / `zap+unix://` / `zap+tcp://`) Task RPC server directly in the foreground.
    Serve {
        /// Acknowledge ownership on the bootstrap process's private socket.
        #[arg(long, hide = true, requires = "socket", conflicts_with = "listen")]
        notify_ready: bool,
        /// Optional explicit Unix socket path override (default `/run/hanzo/vm.sock` when no `--id` or `--listen` is set).
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Optional TCP listen address for `zap+tcp://` (e.g. `0.0.0.0:9654`).
        #[arg(long)]
        listen: Option<String>,
        /// PEM certificate chain path for mandatory mutual TLS 1.3 ML-KEM-1024 on `--listen`.
        #[arg(long)]
        tls_cert: Option<PathBuf>,
        /// PEM private key path for mandatory mutual TLS 1.3 ML-KEM-1024 on `--listen`.
        #[arg(long)]
        tls_key: Option<PathBuf>,
        /// PEM client CA bundle path for mandatory mutual TLS 1.3 ML-KEM-1024 on `--listen`.
        #[arg(long)]
        tls_client_ca: Option<PathBuf>,
        /// Give a microVM only to pods annotated `hanzo.ai/kernel: own` (a node that is itself a guest).
        #[arg(long)]
        split: bool,
    },
    /// Emit machine-readable HIP-1146 capability and backend matrix JSON.
    Capabilities,
    /// Run reproducible runtime pipeline micro-benchmarks and emit JSON timings.
    Benchmark {
        /// Number of measured iterations (after 3 warm-up runs).
        #[arg(long, default_value_t = 25)]
        iterations: usize,
    },
    /// Validate an OCI bundle against HIP-1146 policy and print the translated VmPlan JSON.
    Validate {
        /// Path to OCI bundle directory (overrides --bundle).
        bundle_path: Option<PathBuf>,
    },
    /// Pre-pull an OCI image into `--state-dir`/cri/images (for warm node cutovers).
    Pull {
        /// OCI image reference (e.g. `oci.hanzo.ai/hanzoai/kv:9.2.2@sha256:...`).
        image: String,
    },
    /// Kubelet CredentialProvider (`credentialprovider.kubelet.k8s.io/v1`) for `oci.hanzo.ai/*`
    /// backed by native Hanzo IAM over Pure-PQ ZAP (zero static PATs, zero imagePullSecrets).
    #[command(name = "oci-cred-provider")]
    OciCredProvider {
        /// Emit the `hanzo-cloud-iam-v1` sentinel username for the K3s exclusive-RegistryToken adapter.
        #[arg(long, env = "HANZO_OCI_CLOUD_IAM_MARKER")]
        cloud_iam_marker: bool,
    },
    /// Internal safe chroot + chdir + uid/gid/groups exec trampoline (zero unsafe).
    #[command(name = "__chroot-exec", hide = true)]
    ChrootExec {
        rootfs: PathBuf,
        cwd: String,
        uid: u32,
        gid: u32,
        extra_gids: String,
        #[arg(last = true, required = true)]
        argv: Vec<String>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    if cli.version {
        println!(
            "hanzo-container {} ({})",
            env!("CARGO_PKG_VERSION"),
            hanzo_container::RUNTIME_TYPE
        );
        return Ok(());
    }

    if let Some(Commands::ChrootExec {
        ref rootfs,
        ref cwd,
        uid,
        gid,
        ref extra_gids,
        ref argv,
    }) = cli.command
    {
        return cmd_chroot_exec(rootfs, cwd, uid, gid, extra_gids, argv);
    }

    let filter = if cli.debug { "debug" } else { "warn" };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(filter)),
        )
        .with_writer(std::io::stderr)
        .init();

    match cli.command {
        Some(Commands::Capabilities) => {
            let caps = current_capabilities();
            println!("{}", serde_json::to_string_pretty(&caps)?);
        }
        Some(Commands::Validate { bundle_path }) => {
            let bundle = bundle_path
                .or(cli.bundle)
                .context("provide a bundle path via positional arg or --bundle")?;
            let id = if cli.id.is_empty() {
                "validate-sandbox".to_string()
            } else {
                cli.id.clone()
            };
            let plan = VmPlan::from_bundle_dir(&id, &bundle, &SecurityPolicy::hip1146_strict())?;
            println!("{}", serde_json::to_string_pretty(&plan)?);
        }
        Some(Commands::Start { dry_run }) => {
            cmd_start(&cli, dry_run)?;
        }
        Some(Commands::Delete) => {
            cmd_delete(&cli)?;
        }
        Some(Commands::Serve {
            ref socket,
            ref listen,
            ref tls_cert,
            ref tls_key,
            ref tls_client_ca,
            split,
            ..
        }) => {
            cmd_serve(
                &cli,
                socket.clone(),
                listen.clone(),
                tls_cert.clone(),
                tls_key.clone(),
                tls_client_ca.clone(),
                split,
            )?;
        }
        Some(Commands::Benchmark { iterations }) => {
            let report = run_benchmark(iterations.max(1))?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Some(Commands::Pull { image }) => {
            let store = hanzo_container::cri::ImageStore::open(cli.state_dir.join("cri/images"));
            let res = store.pull(
                hanzo_container::cri::CriImageSpec {
                    image,
                    annotations: std::collections::BTreeMap::new(),
                },
                None,
                None,
            )?;
            println!("{}", res.image_ref);
        }
        Some(Commands::OciCredProvider { cloud_iam_marker }) => {
            hanzo_container::cri::cred_provider::run_from_stdio(
                hanzo_container::CredentialProviderOptions { cloud_iam_marker },
            )?;
        }
        Some(Commands::ChrootExec { .. }) => unreachable!("handled before tracing init"),
        None => {
            // Default containerd runtime v2 invocation without subcommand enters serve mode
            // when `--id` is set, otherwise prints usage guidance.
            if !cli.id.is_empty() {
                cmd_serve(&cli, None, None, None, None, None, false)?;
            } else {
                bail!(
                    "no subcommand specified (use --help, capabilities, benchmark, validate, start, delete, or serve)"
                );
            }
        }
    }

    Ok(())
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn set_supplementary_groups(gids: &[u32]) -> std::io::Result<()> {
    let (len, ptr) = if gids.is_empty() {
        (0, std::ptr::null())
    } else {
        (gids.len(), gids.as_ptr())
    };
    // SAFETY: single-threaded __chroot-exec trampoline; ptr is valid for len gid_t items (or null when len == 0).
    let rc = unsafe { libc::setgroups(len as _, ptr) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn cmd_chroot_exec(
    rootfs: &std::path::Path,
    cwd: &str,
    uid: u32,
    gid: u32,
    extra_gids: &str,
    argv: &[String],
) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::chroot;
        use std::os::unix::process::CommandExt;

        let program = argv.first().context("__chroot-exec requires argv")?;
        #[cfg(target_os = "linux")]
        hanzo_container::checks::before_chroot(rootfs, argv, uid, gid)?;
        chroot(rootfs).with_context(|| format!("chroot {}", rootfs.display()))?;
        let target_cwd = if cwd.is_empty() { "/" } else { cwd };
        std::env::set_current_dir(target_cwd)
            .or_else(|_| std::env::set_current_dir("/"))
            .with_context(|| format!("chdir {target_cwd}"))?;

        let mut cmd = Command::new(program);
        cmd.args(&argv[1..]);

        let parsed_gids: Vec<u32> = if extra_gids == "-" || extra_gids.trim().is_empty() {
            Vec::new()
        } else {
            extra_gids
                .split(',')
                .filter_map(|s| s.trim().parse::<u32>().ok())
                .collect()
        };
        if uid != 0 || gid != 0 || !parsed_gids.is_empty() {
            set_supplementary_groups(&parsed_gids).context("setgroups")?;
            cmd.uid(uid).gid(gid);
        }
        let err = cmd.exec();
        bail!("exec {:?} failed: {err}", program);
    }
    #[cfg(not(unix))]
    {
        let _ = (rootfs, cwd, uid, gid, extra_gids, argv);
        bail!("__chroot-exec is only supported on Unix");
    }
}

fn cmd_start(cli: &Cli, dry_run: bool) -> Result<()> {
    let id = if cli.id.is_empty() {
        bail!("--id is required for `start`");
    } else {
        cli.id.as_str()
    };
    let sock_path = derive_socket_path(&cli.state_dir, &cli.namespace, id);
    let addr = format_zap_unix_address(&sock_path);

    if !dry_run {
        std::fs::create_dir_all(&cli.state_dir)?;
        let exe = std::env::current_exe().context("locating current hanzo-container executable")?;
        let mut cmd = Command::new(exe);
        cmd.arg("--namespace")
            .arg(&cli.namespace)
            .arg("--id")
            .arg(id)
            .arg("--address")
            .arg(&cli.address)
            .arg("--state-dir")
            .arg(&cli.state_dir);
        if !cli.publish_binary.is_empty() {
            cmd.arg("--publish-binary").arg(&cli.publish_binary);
        }
        if let Some(ref b) = cli.bundle {
            cmd.arg("--bundle").arg(b);
        }
        if cli.debug {
            cmd.arg("--debug");
        }
        if cli.simulate {
            cmd.arg("--simulate");
        }
        // A connection to this path could belong to a different process.
        // Only the child that claimed it can acknowledge this start.
        let (mut ready, notify) = UnixStream::pair()?;
        // Only `start` waits on its child; a new owner may first spend 30 s ending
        // what a dead one left. A supervisor runs `serve` directly.
        ready.set_read_timeout(Some(std::time::Duration::from_secs(35)))?;
        let _child = cmd
            .arg("serve")
            .arg("--socket")
            .arg(&sock_path)
            .arg("--notify-ready")
            .stdin(Stdio::null())
            .stdout(Stdio::from(OwnedFd::from(notify)))
            .stderr(Stdio::null())
            .spawn()
            .context("spawning hanzo-container serve daemon")?;
        drop(cmd);
        let mut ack = [0];
        ready
            .read_exact(&mut ack)
            .with_context(|| format!("runtime failed to claim {}", sock_path.display()))?;
        if ack != [1] {
            bail!("invalid runtime startup acknowledgement");
        }
    }

    // containerd Runtime v2 start contract: print the socket address to stdout.
    print!("{addr}");
    Ok(())
}

fn cmd_delete(cli: &Cli) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    use hanzo_container::{RpcCode, TaskRpcResult, TaskStatus};

    let id = if cli.id.is_empty() {
        bail!("--id is required for `delete`");
    } else {
        cli.id.as_str()
    };
    let sock_path = derive_socket_path(&cli.state_dir, &cli.namespace, id);
    let owner = sock_path.with_extension("sock.owner");
    let metadata = |path: &std::path::Path| match path.symlink_metadata() {
        Ok(meta) => Ok(Some(meta)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    };

    let outcome = if let Some(socket) = metadata(&sock_path)? {
        if !socket.file_type().is_socket() {
            bail!("refusing non-socket runtime path {}", sock_path.display());
        }
        let claim = owner.symlink_metadata().context("missing runtime owner")?;
        if !claim.is_file() {
            bail!("invalid runtime owner {}", owner.display());
        }
        let mut client = ZapUnixClient::connect(&sock_path)?;
        client.set_timeout(std::time::Duration::from_secs(30))?;
        let mut call = |req: TaskRpcRequest| -> Result<TaskRpcResult> {
            let op = req.opcode();
            let reply = client
                .call(&req)
                .with_context(|| format!("{op:?} unconfirmed for {id}"))?;
            if reply.code != RpcCode::Ok || reply.error.is_some() {
                bail!("{op:?} failed for {id} ({:?})", reply.code);
            }
            reply
                .result
                .with_context(|| format!("missing {op:?} result"))
        };

        let TaskRpcResult::Pids { processes } = call(TaskRpcRequest::Pids { id: id.into() })?
        else {
            bail!("invalid process list for {id}");
        };
        let main = processes
            .iter()
            .find(|p| p.exec_id.is_empty())
            .context("missing main process")?;
        if processes.iter().any(|p| p.status == TaskStatus::Unknown) {
            bail!("unknown process state for {id}");
        }
        // A replacement may have won the pathname before connect. All
        // destructive calls stay on this one connection to the same owner.
        for (path, original) in [(&sock_path, socket), (&owner, claim)] {
            let current = path.symlink_metadata()?;
            if (current.dev(), current.ino()) != (original.dev(), original.ino()) {
                bail!("runtime ownership changed for {id}");
            }
        }
        for process in &processes {
            if matches!(process.status, TaskStatus::Created | TaskStatus::Stopped) {
                continue;
            }
            let TaskRpcResult::Empty = call(TaskRpcRequest::Kill {
                id: id.into(),
                exec_id: process.exec_id.clone(),
                signal: 9,
                all: false,
            })?
            else {
                bail!("invalid kill acknowledgement for {id}");
            };
            let TaskRpcResult::Exit(exit) = call(TaskRpcRequest::Wait {
                id: id.into(),
                exec_id: process.exec_id.clone(),
            })?
            else {
                bail!("missing exit acknowledgement for {id}");
            };
            if exit.pid != process.pid {
                bail!("process changed while waiting for {id}");
            }
        }
        let TaskRpcResult::Exit(exit) = call(TaskRpcRequest::Delete {
            id: id.into(),
            exec_id: String::new(),
        })?
        else {
            bail!("missing delete acknowledgement for {id}");
        };
        if exit.pid != main.pid {
            bail!("process changed while deleting {id}");
        }
        let TaskRpcResult::Empty = call(TaskRpcRequest::Shutdown {
            id: id.into(),
            now: false,
        })?
        else {
            bail!("missing shutdown acknowledgement for {id}");
        };
        exit
    } else {
        ExitOutcome {
            pid: 0,
            exit_status: 0,
            exited_at_unix_ns: 0,
        }
    };

    if metadata(&owner)?.is_some() || metadata(&sock_path)?.is_some() {
        bail!("runtime ownership still present for {id}, cleanup unconfirmed");
    }
    println!("{}", serde_json::to_string(&outcome)?);
    Ok(())
}

fn cmd_serve(
    cli: &Cli,
    socket_override: Option<PathBuf>,
    listen_addr: Option<String>,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    tls_client_ca: Option<PathBuf>,
    split: bool,
) -> Result<()> {
    let sock_path: Option<PathBuf> = match socket_override {
        Some(p) => {
            let s = p.to_string_lossy();
            if s.starts_with("zap+unix://") {
                Some(parse_zap_unix_address(&s)?)
            } else {
                Some(p)
            }
        }
        None if listen_addr.is_some() && cli.id.is_empty() => None,
        None => {
            let id = if cli.id.is_empty() {
                "default"
            } else {
                cli.id.as_str()
            };
            Some(derive_socket_path(&cli.state_dir, &cli.namespace, id))
        }
    };

    let tcp_tls = if listen_addr.is_some() {
        let cert = tls_cert.as_deref().context(
            "--listen requires --tls-cert, --tls-key, and --tls-client-ca (mutual Pure-PQ TLS 1.3 ML-KEM-1024; plaintext and unauthenticated zap+tcp are disabled)",
        )?;
        let key = tls_key.as_deref().context(
            "--listen requires --tls-cert, --tls-key, and --tls-client-ca (mutual Pure-PQ TLS 1.3 ML-KEM-1024; plaintext and unauthenticated zap+tcp are disabled)",
        )?;
        let client_ca = tls_client_ca.as_deref().context(
            "--listen requires --tls-client-ca (mandatory mutual Pure-PQ TLS 1.3 ML-KEM-1024; unauthenticated server-only zap+tcp is disabled)",
        )?;
        Some(load_pq_tls_server_config(
            cert,
            key,
            Some(client_ca),
        )?)
    } else {
        None
    };

    let caps = current_capabilities();
    let use_linux_process = cfg!(target_os = "linux") && !cli.simulate && !caps.virtualization_supported;
    // Claim first: a losing start must never initialize CRI or reclaim another
    // owner's CNI records, and workloads are recorded under the claim.
    let unix = sock_path.as_deref().map(bind_unix_socket).transpose()?;
    let mut cfg = if cli.simulate {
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
    cfg.tasks = unix.as_ref().map(|listener| listener.tasks().to_owned());
    let rt = if cli.simulate {
        Arc::new(RuntimeManager::simulated(cfg))
    } else if use_linux_process {
        tracing::info!(
            "KVM hardware virtualization unavailable on host/guest; using Linux namespace/chroot container backend"
        );
        Arc::new(RuntimeManager::linux_process(cfg))
    } else if split {
        Arc::new(RuntimeManager::split(cfg))
    } else {
        Arc::new(RuntimeManager::native(cfg))
    };
    if unix.as_ref().is_some_and(|listener| listener.inherited()) {
        hanzo_container::cri::sweep_bundles(&cli.state_dir);
    }
    let tcp = listen_addr.as_deref().map(bind_tcp_socket).transpose()?;
    let service = Arc::new(TaskService::with_state_dir(rt, cli.state_dir.clone()));
    let unix = if matches!(
        cli.command,
        Some(Commands::Serve {
            notify_ready: true,
            ..
        })
    ) {
        // The runtime belongs to the guest, not the launching controller's
        // process group. The claim is released only by an idle ZAP shutdown.
        rustix::process::setsid().context("detaching guest runtime from controller")?;
        unix.map(|listener| {
            listener.on_ready(|| {
                let mut notify = std::io::stdout().lock();
                notify.write_all(&[1])?;
                notify.flush()
            })
        })
    } else {
        unix
    };
    // CNI records are host-wide. A vanished daemon can leave live processes
    // in a namespace, so claiming one socket never authorizes eviction.
    match (sock_path.zip(unix), listen_addr.zip(tcp), tcp_tls) {
        (Some((sock, unix_listener)), Some((addr, tcp_listener)), Some(tls_cfg)) => {
            tracing::info!(
                "hanzo-container ZAP server ({ZAP_WIRE_PROTOCOL}) listening on {} and {} (TLS 1.3 ML-KEM-1024)",
                format_zap_unix_address(&sock),
                format_zap_tcp_address(&addr)
            );
            let tcp_svc = Arc::clone(&service);
            let tcp_handle = std::thread::Builder::new()
                .name("hc-zap-tcp".into())
                .spawn(move || serve_zap_tcp_listener(tcp_listener, tls_cfg, tcp_svc))?;
            let unix_res = serve_zap_unix_listener(unix_listener, service);
            let _ = tcp_handle.join();
            unix_res
        }
        (Some((sock, listener)), None, None) => {
            tracing::info!(
                "hanzo-container ZAP server ({ZAP_WIRE_PROTOCOL}) listening on {}",
                format_zap_unix_address(&sock)
            );
            serve_zap_unix_listener(listener, service)
        }
        (None, Some((addr, listener)), Some(tls_cfg)) => {
            tracing::info!(
                "hanzo-container ZAP server ({ZAP_WIRE_PROTOCOL}) listening on {} (TLS 1.3 ML-KEM-1024)",
                format_zap_tcp_address(&addr)
            );
            serve_zap_tcp_listener(listener, tls_cfg, service)
        }
        _ => bail!("serve requires --socket or --listen"),
    }
}

// ---------------------------------------------------------------------------
// Built-in micro-benchmark (`hanzo-container benchmark`)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct LatencyStats {
    count: usize,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    min_ms: f64,
    max_ms: f64,
}

#[derive(Debug, Serialize)]
struct MicroLatencyStats {
    count: usize,
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
    min_us: f64,
    max_us: f64,
    ops_per_sec: f64,
}

#[derive(Debug, Serialize)]
struct BenchmarkReport {
    runtime: String,
    version: String,
    protocol: String,
    transport: String,
    guest_transport: String,
    vmm_backend: String,
    arch: String,
    iterations: usize,
    oci_translate_and_validate: LatencyStats,
    measured_boot_sha384: LatencyStats,
    sealed_checkpoint_roundtrip: LatencyStats,
    simulated_pod_lifecycle: LatencyStats,
    zap_unix_rpc_roundtrip: MicroLatencyStats,
    zap_unix_connect_and_rpc: MicroLatencyStats,
    vm_proto_frame_roundtrip: MicroLatencyStats,
    capabilities: hanzo_container::RuntimeCapabilities,
}

fn run_benchmark(iterations: usize) -> Result<BenchmarkReport> {
    let caps = current_capabilities();
    let tmp = std::env::temp_dir().join(format!("hc-bench-{}", std::process::id()));
    std::fs::create_dir_all(tmp.join("bundle/rootfs"))?;
    let kernel = tmp.join("Image");
    let rootfs = tmp.join("rootfs.ext4");
    std::fs::write(&kernel, vec![0x55u8; 64 * 1024])?;
    std::fs::write(&rootfs, vec![0xAAu8; 128 * 1024])?;

    let spec = benchmark_oci_spec();
    let spec_bytes = serde_json::to_vec(&spec)?;
    std::fs::write(tmp.join("bundle/config.json"), &spec_bytes)?;

    let assets = VmAssets {
        kernel_path: kernel,
        rootfs_image_path: rootfs,
        initrd_path: None,
        nbd_uri: None,
        verbose_console: false,
    };
    let policy = SecurityPolicy::hip1146_strict();

    let warmups = 3usize;

    // 1. OCI parse + HIP-1146 validation
    let mut oci_samples = Vec::with_capacity(iterations);
    for i in 0..(warmups + iterations) {
        let t0 = Instant::now();
        let _plan =
            VmPlan::from_oci_spec("bench-sb", &tmp.join("bundle"), &spec, &spec_bytes, &policy)?;
        let elapsed = t0.elapsed().as_secs_f64() * 1000.0;
        if i >= warmups {
            oci_samples.push(elapsed);
        }
    }

    // 2. vm-measure SHA-384 extend-only measurement
    let plan = VmPlan::from_oci_spec("bench-sb", &tmp.join("bundle"), &spec, &spec_bytes, &policy)?;
    let mut measure_samples = Vec::with_capacity(iterations);
    for i in 0..(warmups + iterations) {
        let mut cache = vm_measure::Cache::none();
        let t0 = Instant::now();
        let _m = plan.measure(&assets, &mut cache)?;
        let elapsed = t0.elapsed().as_secs_f64() * 1000.0;
        if i >= warmups {
            measure_samples.push(elapsed);
        }
    }

    // 3. Full simulated sandbox create -> start -> checkpoint (AES-256-GCM seal) -> restore -> kill -> delete
    let mut ckpt_samples = Vec::with_capacity(iterations);
    let mut lifecycle_samples = Vec::with_capacity(iterations);
    for i in 0..(warmups + iterations) {
        let cfg = RuntimeConfig {
            assets: assets.clone(),
            digest_cache_path: None,
            ..Default::default()
        };
        let rt = RuntimeManager::simulated(cfg);
        let sb_id = format!("bench-sb-{i}");
        let ckpt_dir = tmp.join(format!("ckpt-{i}"));

        let t_life = Instant::now();
        rt.create(CreateParams {
            id: sb_id.clone(),
            bundle: tmp.join("bundle"),
            stdio: StdioSpec::default(),
            restore_snapshot_dir: None,
            restore_checkpoint_path: None,
            sealing_key: None,
        })?;
        rt.start(&sb_id, "")?;

        let t_ckpt = Instant::now();
        rt.checkpoint(CheckpointParams {
            id: sb_id.clone(),
            checkpoint_dir: ckpt_dir.clone(),
            owner: "bench-org".into(),
            sealing_key: Some("bench-seal-key-0123456789".into()),
            include_memory: true,
        })?;
        rt.restore(RestoreParams {
            id: sb_id.clone(),
            checkpoint_dir: ckpt_dir.clone(),
            owner: "bench-org".into(),
            sealing_key: Some("bench-seal-key-0123456789".into()),
        })?;
        let ckpt_ms = t_ckpt.elapsed().as_secs_f64() * 1000.0;

        rt.kill(&sb_id, "", 9, true)?;
        rt.delete(&sb_id, "")?;
        let life_ms = t_life.elapsed().as_secs_f64() * 1000.0;
        let _ = std::fs::remove_dir_all(&ckpt_dir);

        if i >= warmups {
            ckpt_samples.push(ckpt_ms);
            lifecycle_samples.push(life_ms);
        }
    }

    // 4. Native ZAP1 Unix RPC roundtrip latency & throughput (persistent connection)
    let rpc_iters = (iterations * 40).max(100);
    let zap_sock = tmp.join("bench-zap.sock");
    let zap_listener = bind_unix_socket(&zap_sock)?;
    let bench_rt = Arc::new(RuntimeManager::simulated(RuntimeConfig {
        assets: assets.clone(),
        digest_cache_path: None,
        ..Default::default()
    }));
    let bench_svc = Arc::new(TaskService::with_state_dir(bench_rt, tmp.join("zap-state")));
    let srv_svc = Arc::clone(&bench_svc);
    let zap_server = std::thread::spawn(move || serve_zap_unix_listener(zap_listener, srv_svc));

    let mut zap_client = ZapUnixClient::connect(&zap_sock)?;
    let rpc_req = TaskRpcRequest::CriVersion {
        version: hanzo_container::CRI_API_VERSION.into(),
    };
    for _ in 0..20 {
        let _ = zap_client.call(&rpc_req)?;
    }
    let mut rpc_samples_us = Vec::with_capacity(rpc_iters);
    let rpc_total_t0 = Instant::now();
    for _ in 0..rpc_iters {
        let t0 = Instant::now();
        let resp = zap_client.call(&rpc_req)?;
        let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        if resp.code != hanzo_container::RpcCode::Ok {
            bail!("benchmark ZAP RPC failed: {:?}", resp.error);
        }
        rpc_samples_us.push(elapsed_us);
    }
    let rpc_total_secs = rpc_total_t0.elapsed().as_secs_f64();

    // 5. Native ZAP1 Unix fresh connect + accept + single RPC latency
    let mut conn_samples_us = Vec::with_capacity(iterations);
    let conn_total_t0 = Instant::now();
    for i in 0..(warmups + iterations) {
        let t0 = Instant::now();
        let mut c = ZapUnixClient::connect(&zap_sock)?;
        let resp = c.call(&rpc_req)?;
        let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        if resp.code != hanzo_container::RpcCode::Ok {
            bail!("benchmark ZAP connect+RPC failed: {:?}", resp.error);
        }
        if i >= warmups {
            conn_samples_us.push(elapsed_us);
        }
    }
    let conn_total_secs = conn_total_t0.elapsed().as_secs_f64();

    let _ = zap_client.call(&TaskRpcRequest::Shutdown {
        id: String::new(),
        now: true,
    });
    drop(zap_client);
    let _ = zap_server.join();

    // 6. vm-proto ZAP1 frame write+read roundtrip over Unix socketpair
    let (mut sock_a, mut sock_b) = std::os::unix::net::UnixStream::pair()?;
    let frame_payload = [0xABu8; 256];
    let frame_iters = rpc_iters;
    let echo = std::thread::spawn(move || {
        while let Ok(Some((mt, flags, req_id, data))) =
            vm_proto::frame::read_zap_frame(&mut sock_b, vm_proto::frame::MAX_FRAME)
        {
            if vm_proto::frame::write_zap_frame(&mut sock_b, mt, flags, req_id, &data).is_err() {
                break;
            }
        }
    });
    for _ in 0..20 {
        vm_proto::frame::write_zap_frame(
            &mut sock_a,
            vm_proto::frame::STDOUT,
            0,
            1,
            &frame_payload,
        )?;
        let _ = vm_proto::frame::read_zap_frame(&mut sock_a, vm_proto::frame::MAX_FRAME)?;
    }
    let mut frame_samples_us = Vec::with_capacity(frame_iters);
    let frame_total_t0 = Instant::now();
    for seq in 0..frame_iters {
        let t0 = Instant::now();
        vm_proto::frame::write_zap_frame(
            &mut sock_a,
            vm_proto::frame::STDOUT,
            0,
            seq as u32,
            &frame_payload,
        )?;
        let _ = vm_proto::frame::read_zap_frame(&mut sock_a, vm_proto::frame::MAX_FRAME)?;
        frame_samples_us.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
    }
    let frame_total_secs = frame_total_t0.elapsed().as_secs_f64();
    drop(sock_a);
    let _ = echo.join();

    let _ = std::fs::remove_dir_all(&tmp);

    Ok(BenchmarkReport {
        runtime: hanzo_container::RUNTIME_TYPE.into(),
        version: env!("CARGO_PKG_VERSION").into(),
        protocol: ZAP_WIRE_PROTOCOL.into(),
        transport: ZAP_UNIX_TRANSPORT.into(),
        guest_transport: ZAP_VSOCK_TRANSPORT.into(),
        vmm_backend: caps.vmm_backend.to_string(),
        arch: caps.arch.clone(),
        iterations,
        oci_translate_and_validate: summarize_ms(&oci_samples),
        measured_boot_sha384: summarize_ms(&measure_samples),
        sealed_checkpoint_roundtrip: summarize_ms(&ckpt_samples),
        simulated_pod_lifecycle: summarize_ms(&lifecycle_samples),
        zap_unix_rpc_roundtrip: summarize_us(&rpc_samples_us, rpc_total_secs),
        zap_unix_connect_and_rpc: summarize_us(&conn_samples_us, conn_total_secs),
        vm_proto_frame_roundtrip: summarize_us(&frame_samples_us, frame_total_secs),
        capabilities: caps,
    })
}

fn benchmark_oci_spec() -> OciSpec {
    use hanzo_container::oci::*;
    let mut annotations = BTreeMap::new();
    annotations.insert(CRI_CONTAINER_TYPE.into(), "sandbox".into());
    annotations.insert(CRI_SANDBOX_NAME.into(), "bench-pod".into());
    annotations.insert(CRI_SANDBOX_NAMESPACE.into(), "bench".into());
    OciSpec {
        oci_version: "1.1.0".into(),
        hostname: Some("bench-pod".into()),
        root: Some(OciRoot {
            path: "rootfs".into(),
            readonly: true,
        }),
        process: Some(OciProcess {
            args: vec!["/pause".into()],
            cwd: "/".into(),
            no_new_privileges: true,
            ..Default::default()
        }),
        linux: Some(OciLinux {
            resources: Some(OciResources {
                cpu: Some(OciCpu {
                    quota: Some(200_000),
                    period: Some(100_000),
                    ..Default::default()
                }),
                memory: Some(OciMemory {
                    limit: Some(1024 * 1024 * 1024),
                    ..Default::default()
                }),
            }),
            namespaces: vec![
                OciNamespace {
                    ns_type: "pid".into(),
                    path: None,
                },
                OciNamespace {
                    ns_type: "ipc".into(),
                    path: None,
                },
                OciNamespace {
                    ns_type: "network".into(),
                    path: Some("/var/run/netns/cni-bench".into()),
                },
            ],
            ..Default::default()
        }),
        annotations,
        ..Default::default()
    }
}

fn summarize_ms(samples: &[f64]) -> LatencyStats {
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    LatencyStats {
        count: sorted.len(),
        p50_ms: nearest_rank(&sorted, 50.0),
        p95_ms: nearest_rank(&sorted, 95.0),
        p99_ms: nearest_rank(&sorted, 99.0),
        min_ms: *sorted.first().unwrap_or(&0.0),
        max_ms: *sorted.last().unwrap_or(&0.0),
    }
}

fn summarize_us(samples: &[f64], total_secs: f64) -> MicroLatencyStats {
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let ops_per_sec = if total_secs > 0.0 {
        sorted.len() as f64 / total_secs
    } else {
        0.0
    };
    MicroLatencyStats {
        count: sorted.len(),
        p50_us: nearest_rank(&sorted, 50.0),
        p95_us: nearest_rank(&sorted, 95.0),
        p99_us: nearest_rank(&sorted, 99.0),
        min_us: *sorted.first().unwrap_or(&0.0),
        max_us: *sorted.last().unwrap_or(&0.0),
        ops_per_sec,
    }
}

fn nearest_rank(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((pct / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[idx.saturating_sub(1).min(sorted.len() - 1)]
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    #[test]
    fn parses_containerd_runtime_v2_cli_flags_and_subcommands() {
        let cli = Cli::try_parse_from([
            "hanzo-container",
            "--namespace",
            "k8s.io",
            "--id",
            "pod-abc",
            "--address",
            "/run/k3s/containerd/containerd.sock",
            "--publish-binary",
            "/usr/local/bin/containerd",
            "--bundle",
            "/run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io/pod-abc",
            "--debug",
            "start",
            "--dry-run",
        ])
        .unwrap();
        assert_eq!(cli.namespace, "k8s.io");
        assert_eq!(cli.id, "pod-abc");
        assert!(cli.debug);
        assert!(matches!(
            cli.command,
            Some(Commands::Start { dry_run: true })
        ));

        let cap_cli = Cli::try_parse_from(["hanzo-container", "capabilities"]).unwrap();
        assert!(matches!(cap_cli.command, Some(Commands::Capabilities)));

        let bench_cli =
            Cli::try_parse_from(["hanzo-container", "benchmark", "--iterations", "5"]).unwrap();
        assert!(matches!(
            bench_cli.command,
            Some(Commands::Benchmark { iterations: 5 })
        ));

        let ver_cli = Cli::try_parse_from(["hanzo-container", "--version"]).unwrap();
        assert!(ver_cli.version);

        let pull_cli = Cli::try_parse_from([
            "hanzo-container",
            "--state-dir",
            "/tmp/test",
            "pull",
            "oci.hanzo.ai/hanzoai/kv:9.2.2",
        ])
        .unwrap();
        assert!(matches!(
            pull_cli.command,
            Some(Commands::Pull { image }) if image == "oci.hanzo.ai/hanzoai/kv:9.2.2"
        ));

        let cred_cli = Cli::try_parse_from(["hanzo-container", "oci-cred-provider"]).unwrap();
        assert!(matches!(
            cred_cli.command,
            Some(Commands::OciCredProvider {
                cloud_iam_marker: false,
            })
        ));

        let cred_marker_cli =
            Cli::try_parse_from(["hanzo-container", "oci-cred-provider", "--cloud-iam-marker"])
                .unwrap();
        assert!(matches!(
            cred_marker_cli.command,
            Some(Commands::OciCredProvider {
                cloud_iam_marker: true,
            })
        ));

        let serve_cli = Cli::try_parse_from([
            "hanzo-container",
            "serve",
            "--socket",
            "/run/hanzo/vm.sock",
            "--listen",
            "0.0.0.0:9654",
            "--tls-cert",
            "/etc/hanzo/tls.crt",
            "--tls-key",
            "/etc/hanzo/tls.key",
        ])
        .unwrap();
        assert!(matches!(
            serve_cli.command,
            Some(Commands::Serve {
                socket: Some(_),
                listen: Some(_),
                tls_cert: Some(_),
                tls_key: Some(_),
                tls_client_ca: None,
                split: false,
                notify_ready: false,
            })
        ));
    }

    #[test]
    fn builtin_benchmark_runs_cleanly() {
        let report = run_benchmark(3).unwrap();
        assert_eq!(report.runtime, "hanzo-vm");
        assert_eq!(report.protocol, "zap-v1");
        assert_eq!(report.transport, "zap+unix");
        assert_eq!(report.guest_transport, "zap+vsock");
        assert_eq!(report.iterations, 3);
        assert_eq!(report.oci_translate_and_validate.count, 3);
        assert_eq!(report.measured_boot_sha384.count, 3);
        assert_eq!(report.sealed_checkpoint_roundtrip.count, 3);
        assert_eq!(report.simulated_pod_lifecycle.count, 3);
    }
}
