//! Static on-demand `git-worker` sandbox binary speaking Pure Native Binary ZAP v2
//! (`0x82`/`0x83`/`0x84`) over `AF_VSOCK` (default port `5252`) or a Unix domain socket.

use std::env;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use git_worker::exec::{serve_connection, WorkerConfig};
use git_worker::protocol::DEFAULT_VSOCK_PORT;

enum ListenMode {
    #[cfg(target_os = "linux")]
    Vsock { port: u32, host_only: bool },
    #[cfg(unix)]
    Unix(PathBuf),
}

struct CliArgs {
    mode: ListenMode,
    config: WorkerConfig,
}

fn usage() {
    eprintln!(
        "git-worker {}\n\
         Usage: git-worker [OPTIONS]\n\
         \n\
         Options:\n\
           --vsock-port <PORT>   Listen on Linux AF_VSOCK port (default: {})\n\
           --unix <PATH>         Listen on Unix domain socket (local testing)\n\
           --single-shot         Handle one request/connection and exit\n\
           --allow-any-cid       Allow non-host AF_VSOCK CIDs (dev/testing only)\n\
           --git-bin <PATH>      Path to git binary (default: git)\n\
           --scratch-root <DIR>  Root directory for scratch repos (default: /tmp)\n\
           -V, --version         Print version\n\
           -h, --help            Print help",
        env!("CARGO_PKG_VERSION"),
        DEFAULT_VSOCK_PORT
    );
}

fn parse_args() -> Result<Option<CliArgs>, String> {
    let mut args = env::args().skip(1);
    let mut vsock_port = DEFAULT_VSOCK_PORT;
    let mut host_only = true;
    let mut unix_path: Option<PathBuf> = None;
    let mut config = WorkerConfig::default();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                usage();
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("git-worker {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--single-shot" => {
                config.single_shot = true;
            }
            "--allow-any-cid" => {
                host_only = false;
            }
            "--vsock-port" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--vsock-port requires a value".to_string())?;
                vsock_port = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --vsock-port: {raw}"))?;
            }
            "--unix" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--unix requires a path".to_string())?;
                unix_path = Some(PathBuf::from(raw));
            }
            "--git-bin" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--git-bin requires a path".to_string())?;
                config.git_bin = PathBuf::from(raw);
            }
            "--scratch-root" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--scratch-root requires a directory".to_string())?;
                config.scratch_root = PathBuf::from(raw);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    let mode = if let Some(path) = unix_path {
        #[cfg(unix)]
        {
            let _ = (vsock_port, host_only);
            ListenMode::Unix(path)
        }
        #[cfg(not(unix))]
        {
            let _ = (path, vsock_port, host_only);
            return Err("--unix is only supported on Unix platforms".to_string());
        }
    } else {
        #[cfg(target_os = "linux")]
        {
            ListenMode::Vsock {
                port: vsock_port,
                host_only,
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (vsock_port, host_only);
            return Err(
                "AF_VSOCK requires Linux; pass --unix <path> for local testing on this OS"
                    .to_string(),
            );
        }
    };

    Ok(Some(CliArgs { mode, config }))
}

fn run(cli: CliArgs) -> io::Result<()> {
    match cli.mode {
        #[cfg(target_os = "linux")]
        ListenMode::Vsock { port, host_only } => {
            let listener = git_worker::vsock::linux_vsock::VsockListener::bind(port, host_only)?;
            loop {
                let (stream, _peer_cid) = listener.accept()?;
                if cli.config.single_shot {
                    let mut reader = stream.try_clone()?;
                    let mut writer = stream;
                    serve_connection(&mut reader, &mut writer, &cli.config)?;
                    return Ok(());
                }
                let cfg = cli.config.clone();
                let _ = std::thread::Builder::new()
                    .name("git-worker-conn".into())
                    .spawn(move || {
                        if let Ok(mut reader) = stream.try_clone() {
                            let mut writer = stream;
                            let _ = serve_connection(&mut reader, &mut writer, &cfg);
                        }
                    });
            }
        }
        #[cfg(unix)]
        ListenMode::Unix(path) => {
            let listener = git_worker::vsock::unix_socket::BoundUnixListener::bind(path)?;
            loop {
                let stream = listener.accept()?;
                if cli.config.single_shot {
                    let mut reader = stream.try_clone()?;
                    let mut writer = stream;
                    serve_connection(&mut reader, &mut writer, &cli.config)?;
                    return Ok(());
                }
                let cfg = cli.config.clone();
                let _ = std::thread::Builder::new()
                    .name("git-worker-conn".into())
                    .spawn(move || {
                        if let Ok(mut reader) = stream.try_clone() {
                            let mut writer = stream;
                            let _ = serve_connection(&mut reader, &mut writer, &cfg);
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
                eprintln!("git-worker: {e}");
                ExitCode::FAILURE
            }
        },
        Err(msg) => {
            eprintln!("git-worker: {msg}");
            ExitCode::FAILURE
        }
    }
}
