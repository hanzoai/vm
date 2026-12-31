//! Static on-demand `ssh-worker` microVM binary for hardware-isolated Git-only Pure-PQ SSH.
//!
//! Enforces `mlkem768x25519-sha256` SSH KEX, Hanzo IAM user certificate verification,
//! Pure-PQ mTLS 1.3 ZAP (`MLKEM1024` + `ML-DSA-65/87`) authorization against `cloud`,
//! ephemeral per-op `git-worker` dispatch, scrubbed process env, and clean `--idle-timeout` exit.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::PrivateKeyDer;

use ssh_worker::cert::{IamCertVerifier, SshPublicKey};
use ssh_worker::server::{
    scrub_process_env, serve_tcp_with_idle_timeout, DEFAULT_IDLE_TIMEOUT, DEFAULT_MAX_CONNECTIONS,
};
use ssh_worker::ssh::{HostKey, SshWorkerConfig};
use ssh_worker::zap::{
    build_pure_pq_client_config, CloudZapAuthorizer, GitWorkerZapDispatcher, PqTlsBundle,
    ZapTarget, DEFAULT_PQ_TLS_DIR, DEFAULT_SSH_VSOCK_PORT, DEFAULT_ZAP_SERVER_NAME,
};

enum ListenTarget {
    Tcp(String),
    #[cfg(unix)]
    Unix(PathBuf),
    #[cfg(target_os = "linux")]
    Vsock {
        port: u32,
        host_only: bool,
    },
}

struct CliArgs {
    listen: ListenTarget,
    host_key_path: Option<PathBuf>,
    user_ca_paths: Vec<PathBuf>,
    cloud_zap_addr: String,
    git_worker_addr: String,
    pq_tls_dir: PathBuf,
    zap_server_name: String,
    idle_timeout: Duration,
    max_connections: usize,
    single_shot: bool,
}

fn usage() {
    eprintln!(
        "ssh-worker {}\n\
         Usage: ssh-worker [OPTIONS]\n\
         \n\
         Options:\n\
           --listen <ADDR>           TCP listen address inside microVM (default: 127.0.0.1:2222)\n\
           --unix <PATH>             Unix domain socket listen path\n\
           --vsock-port <PORT>       Linux AF_VSOCK listen port (default when set: {})\n\
           --allow-any-cid           Allow non-host AF_VSOCK CIDs (dev/testing only)\n\
           --host-key <PATH>         PKCS#8 PEM Ed25519 host key (ephemeral if omitted)\n\
           --user-ca <PATH>          Hanzo IAM User CA authorized_keys file (repeatable)\n\
           --cloud-zap-addr <ADDR>   Pure-PQ ZAP cloud authorize endpoint (default: zap+pq://cloud.zt:9653)\n\
           --git-worker-addr <ADDR>  Ephemeral git-worker endpoint (default: vsock://2:5252)\n\
           --pq-tls-dir <DIR>        Pure-PQ mTLS 1.3 cert dir (default: {})\n\
           --zap-server-name <SNI>   Pure-PQ ZAP TLS SNI (default: {})\n\
           --idle-timeout <SECS>     Clean exit after idle seconds (default: {})\n\
           --max-connections <N>     Max concurrent SSH sessions (default: {})\n\
           --single-shot             Serve one SSH connection and exit\n\
           -V, --version             Print version\n\
           -h, --help                Print help",
        env!("CARGO_PKG_VERSION"),
        DEFAULT_SSH_VSOCK_PORT,
        DEFAULT_PQ_TLS_DIR,
        DEFAULT_ZAP_SERVER_NAME,
        DEFAULT_IDLE_TIMEOUT.as_secs(),
        DEFAULT_MAX_CONNECTIONS,
    );
}

fn parse_args() -> Result<Option<CliArgs>, String> {
    let mut args = env::args().skip(1);
    let mut tcp_addr: Option<String> = None;
    let mut unix_path: Option<PathBuf> = None;
    let mut vsock_port: Option<u32> = None;
    let mut host_only = true;
    let mut host_key_path: Option<PathBuf> = None;
    let mut user_ca_paths: Vec<PathBuf> = Vec::new();
    let mut cloud_zap_addr = "zap+pq://cloud.zt:9653".to_string();
    let mut git_worker_addr = "vsock://2:5252".to_string();
    let mut pq_tls_dir = PathBuf::from(DEFAULT_PQ_TLS_DIR);
    let mut zap_server_name = DEFAULT_ZAP_SERVER_NAME.to_string();
    let mut idle_timeout = DEFAULT_IDLE_TIMEOUT;
    let mut max_connections = DEFAULT_MAX_CONNECTIONS;
    let mut single_shot = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                usage();
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("ssh-worker {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--listen" => {
                tcp_addr = Some(next_val(&mut args, "--listen")?);
            }
            "--unix" => {
                unix_path = Some(PathBuf::from(next_val(&mut args, "--unix")?));
            }
            "--vsock-port" => {
                let raw = next_val(&mut args, "--vsock-port")?;
                let p = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --vsock-port: {raw}"))?;
                vsock_port = Some(p);
            }
            "--allow-any-cid" => {
                host_only = false;
            }
            "--host-key" => {
                host_key_path = Some(PathBuf::from(next_val(&mut args, "--host-key")?));
            }
            "--user-ca" => {
                user_ca_paths.push(PathBuf::from(next_val(&mut args, "--user-ca")?));
            }
            "--cloud-zap-addr" => {
                cloud_zap_addr = next_val(&mut args, "--cloud-zap-addr")?;
            }
            "--git-worker-addr" => {
                git_worker_addr = next_val(&mut args, "--git-worker-addr")?;
            }
            "--pq-tls-dir" => {
                pq_tls_dir = PathBuf::from(next_val(&mut args, "--pq-tls-dir")?);
            }
            "--zap-server-name" => {
                zap_server_name = next_val(&mut args, "--zap-server-name")?;
            }
            "--idle-timeout" => {
                let raw = next_val(&mut args, "--idle-timeout")?;
                let secs = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --idle-timeout: {raw}"))?;
                idle_timeout = Duration::from_secs(secs.max(1));
            }
            "--max-connections" => {
                let raw = next_val(&mut args, "--max-connections")?;
                let n = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --max-connections: {raw}"))?;
                max_connections = n.max(1);
            }
            "--single-shot" => {
                single_shot = true;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    let listen = if let Some(path) = unix_path {
        #[cfg(unix)]
        {
            let _ = (vsock_port, host_only, tcp_addr);
            ListenTarget::Unix(path)
        }
        #[cfg(not(unix))]
        {
            let _ = (path, vsock_port, host_only, tcp_addr);
            return Err("--unix requires a Unix platform".to_string());
        }
    } else if let Some(port) = vsock_port {
        #[cfg(target_os = "linux")]
        {
            let _ = tcp_addr;
            ListenTarget::Vsock { port, host_only }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (port, host_only, tcp_addr);
            return Err("--vsock-port requires Linux".to_string());
        }
    } else {
        let _ = host_only;
        ListenTarget::Tcp(tcp_addr.unwrap_or_else(|| "127.0.0.1:2222".to_string()))
    };

    Ok(Some(CliArgs {
        listen,
        host_key_path,
        user_ca_paths,
        cloud_zap_addr,
        git_worker_addr,
        pq_tls_dir,
        zap_server_name,
        idle_timeout,
        max_connections,
        single_shot,
    }))
}

fn next_val(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("{flag} requires a value"))
}

fn load_host_key(path: Option<&Path>) -> io::Result<HostKey> {
    let Some(p) = path else {
        return HostKey::generate_ed25519();
    };
    let key = PrivateKeyDer::from_pem_file(p)
        .map_err(|e| io::Error::other(format!("load host key {}: {e}", p.display())))?;
    HostKey::from_pkcs8_ed25519(key.secret_der())
}

fn load_user_cas(paths: &[PathBuf]) -> io::Result<Vec<SshPublicKey>> {
    let mut keys = Vec::new();
    for p in paths {
        let content = fs::read_to_string(p)?;
        let parsed = SshPublicKey::parse_authorized_keys(&content)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.message))?;
        keys.extend(parsed);
    }
    Ok(keys)
}

fn run(cli: CliArgs) -> io::Result<()> {
    // Load explicit CLI-referenced material first, then scrub inherited process env immediately.
    let host_key = Arc::new(load_host_key(cli.host_key_path.as_deref())?);
    let user_cas = load_user_cas(&cli.user_ca_paths)?;
    let cloud_target = ZapTarget::parse(&cli.cloud_zap_addr)?;
    let worker_target = ZapTarget::parse(&cli.git_worker_addr)?;

    let needs_pq_tls = matches!(cloud_target, ZapTarget::PurePqTcp(_))
        || matches!(worker_target, ZapTarget::PurePqTcp(_));
    let tls_config = if needs_pq_tls {
        let bundle = PqTlsBundle::from_dir(&cli.pq_tls_dir)?;
        Some(build_pure_pq_client_config(&bundle)?)
    } else {
        None
    };

    // Zero host, KMS, database, or IAM private-key credentials may remain in env.
    scrub_process_env();

    let authorizer = Arc::new(CloudZapAuthorizer::new(
        cloud_target,
        cli.zap_server_name.clone(),
        tls_config.clone(),
    )?);
    let dispatcher = Arc::new(GitWorkerZapDispatcher::new(
        worker_target,
        cli.zap_server_name,
        tls_config,
    )?);

    let cfg = Arc::new(SshWorkerConfig {
        host_key,
        cert_verifier: Arc::new(IamCertVerifier::new(user_cas)),
        authorizer,
        dispatcher,
        clock: SshWorkerConfig::system_clock(),
    });
    let stop = Arc::new(AtomicBool::new(false));

    match cli.listen {
        ListenTarget::Tcp(addr) => {
            let ln = TcpListener::bind(&addr)?;
            serve_tcp_with_idle_timeout(
                ln,
                cfg,
                cli.idle_timeout,
                cli.max_connections,
                cli.single_shot,
                stop,
            )
        }
        #[cfg(unix)]
        ListenTarget::Unix(path) => {
            if path.exists() {
                let _ = fs::remove_file(&path);
            }
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent)?;
            }
            let ln = std::os::unix::net::UnixListener::bind(&path)?;
            let res = ssh_worker::server::serve_unix_with_idle_timeout(
                ln,
                cfg,
                cli.idle_timeout,
                cli.max_connections,
                cli.single_shot,
                stop,
            );
            let _ = fs::remove_file(&path);
            res
        }
        #[cfg(target_os = "linux")]
        ListenTarget::Vsock { port, host_only } => {
            let listener = git_worker::vsock::linux_vsock::VsockListener::bind(port, host_only)?;
            loop {
                let (stream, _peer_cid) = listener.accept()?;
                if cli.single_shot {
                    let reader = stream.try_clone()?;
                    let _ = ssh_worker::ssh::serve_ssh_connection(reader, stream, &cfg);
                    return Ok(());
                }
                let cfg_clone = Arc::clone(&cfg);
                let _ = std::thread::Builder::new()
                    .name("ssh-worker-vsock".into())
                    .spawn(move || {
                        if let Ok(reader) = stream.try_clone() {
                            let _ =
                                ssh_worker::ssh::serve_ssh_connection(reader, stream, &cfg_clone);
                        }
                    });
            }
        }
    }
}

fn main() -> ExitCode {
    match parse_args() {
        Ok(None) => ExitCode::SUCCESS,
        Ok(Some(cli)) => match run(cli) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("ssh-worker: {e}");
                ExitCode::FAILURE
            }
        },
        Err(msg) => {
            eprintln!("ssh-worker: {msg}");
            ExitCode::FAILURE
        }
    }
}
