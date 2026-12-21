use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use base64::Engine;
use serde::{Deserialize, Serialize};

use vm::Sandbox;
use vm_proto::{frame, WatchEvent};

use crate::boot::{self, PreparedVm};
use crate::stop;

const BASE64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

mod method {
    pub const EXEC: &str = "exec";
    pub const SPAWN: &str = "spawn";
    pub const KILL: &str = "kill";
    pub const INPUT: &str = "input";
    pub const WATCH: &str = "watch";
    pub const READ_FILE: &str = "read_file";
    pub const WRITE_FILE: &str = "write_file";
    pub const CHECKPOINT: &str = "checkpoint";
    pub const MKDIR: &str = "mkdir";
    pub const READ_DIR: &str = "read_dir";
    pub const STAT: &str = "stat";
    pub const REMOVE: &str = "remove";
    pub const RENAME: &str = "rename";
    pub const COPY: &str = "copy";
    pub const CHMOD: &str = "chmod";
    pub const ATTEST: &str = "attest";
    pub const PAUSE: &str = "pause";
    pub const RESUME: &str = "resume";
    pub const SNAPSHOT: &str = "snapshot";
    pub const STATE: &str = "state";
}

// JSON-RPC 2.0 error codes
const PARSE_ERROR: i32 = -32700;
const METHOD_NOT_FOUND: i32 = -32601;
const INVALID_PARAMS: i32 = -32602;
const SERVER_ERROR: i32 = -32000;

// --- JSON-RPC 2.0 types ---

#[derive(Deserialize)]
struct JsonRpcRequest {
    #[serde(default)]
    id: serde_json::Value,
    method: String,
    #[serde(default)]
    params: serde_json::Value,
}

#[derive(Serialize)]
struct JsonRpcNotification<P: Serialize> {
    jsonrpc: &'static str,
    method: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    params: Option<P>,
}

#[derive(Serialize)]
struct JsonRpcResult<T: Serialize> {
    jsonrpc: &'static str,
    id: serde_json::Value,
    result: T,
}

#[derive(Serialize)]
struct JsonRpcErrorResp {
    jsonrpc: &'static str,
    id: serde_json::Value,
    error: RpcError,
}

#[derive(Serialize)]
struct RpcError {
    code: i32,
    message: String,
}

// --- Result payloads ---

#[derive(Serialize)]
struct ExecResultPayload {
    stdout: String,
    stderr: String,
    exit_code: i32,
}

#[derive(Serialize)]
struct SpawnResultPayload {
    pid: String,
}

#[derive(Serialize)]
struct ReadFileResultPayload {
    content: String,
}

#[derive(Serialize)]
struct EmptyResult {}

// --- Notification payloads ---

#[derive(Serialize)]
struct OutputParams {
    pid: String,
    stream: String,
    data: String,
}

#[derive(Serialize)]
struct ExitParams {
    pid: String,
    code: i32,
}

#[derive(Serialize)]
struct FileChangeParams {
    path: String,
    event: String,
}

// --- Param types ---

#[derive(Deserialize)]
struct ExecParams {
    argv: Vec<String>,
}

#[derive(Deserialize)]
struct SpawnParams {
    argv: Vec<String>,
    #[serde(default)]
    env: HashMap<String, String>,
    cwd: Option<String>,
}

#[derive(Deserialize)]
struct KillParams {
    pid: String,
}

#[derive(Deserialize)]
struct InputParams {
    pid: String,
    data: String,
}

#[derive(Deserialize)]
struct WatchParams {
    path: String,
    #[serde(default = "default_true")]
    recursive: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct ReadFileParams {
    path: String,
}

#[derive(Deserialize)]
struct WriteFileParams {
    path: String,
    content: String,
}

#[derive(Deserialize)]
struct CheckpointParams {
    name: String,
}

#[derive(Deserialize)]
struct SnapshotParams {
    dir: String,
}

#[derive(Serialize)]
struct StateResultPayload {
    state: &'static str,
    can_pause: bool,
    can_resume: bool,
}

/// The 64 bytes a hardware report is taken over, in the hex a measurement
/// document carries them in — `Measurement::bind_hex`.
#[derive(Deserialize)]
struct AttestParams {
    bind: String,
}

#[derive(Deserialize)]
struct MkdirParams {
    path: String,
    #[serde(default = "default_true")]
    recursive: bool,
}

#[derive(Deserialize)]
struct ReadDirParams {
    path: String,
}

#[derive(Deserialize)]
struct StatParams {
    path: String,
}

#[derive(Deserialize)]
struct RemoveParams {
    path: String,
    #[serde(default)]
    recursive: bool,
}

#[derive(Deserialize)]
struct RenameParams {
    old_path: String,
    new_path: String,
}

#[derive(Deserialize)]
struct CopyParams {
    src: String,
    dst: String,
    #[serde(default)]
    recursive: bool,
}

#[derive(Deserialize)]
struct ChmodParams {
    path: String,
    mode: u32,
}

#[derive(Serialize)]
struct DirEntryPayload {
    name: String,
    #[serde(rename = "type")]
    entry_type: String,
    size: u64,
}

#[derive(Serialize)]
struct ReadDirResultPayload {
    entries: Vec<DirEntryPayload>,
}

#[derive(Serialize)]
struct StatResultPayload {
    size: u64,
    mode: u32,
    mtime: u64,
    is_dir: bool,
    is_file: bool,
    is_symlink: bool,
}

// --- Events from background threads ---

enum Event {
    Output {
        pid: String,
        stream: &'static str,
        data: Vec<u8>,
    },
    Exit {
        pid: String,
        code: i32,
    },
    FileChange {
        path: String,
        event: String,
    },
}

// --- Process handle for stdin/kill ---

enum ProcessInput {
    Stdin(Vec<u8>),
    Kill,
}

struct ProcessHandle {
    input_tx: std::sync::mpsc::Sender<ProcessInput>,
}

// --- What the main loop waits on ---

/// Everything the main loop reacts to arrives on one channel, so that a stop
/// request is heard while it waits for the driver's next line.
enum Input {
    Line(String),
    /// Stdin ended: the driver has left.
    Closed,
    /// SIGTERM or SIGINT.
    Signal,
    /// A spawned process ended.
    Exited,
}

impl From<stop::Signal> for Input {
    fn from(_: stop::Signal) -> Input {
        Input::Signal
    }
}

/// Tells the main loop a spawned process has ended, however its thread leaves.
struct Ended(std::sync::mpsc::Sender<Input>);

impl Drop for Ended {
    fn drop(&mut self) {
        let _ = self.0.send(Input::Exited);
    }
}

/// Ask every spawned process to finish and wait for the ones still running,
/// as long as `timeout` allows. `alive` counts them; the phase says how it
/// ended. A second stop request, or the timeout, leaves the rest to the VM
/// stop that follows.
fn drain(
    processes: &HashMap<String, ProcessHandle>,
    mut alive: usize,
    inputs: &std::sync::mpsc::Receiver<Input>,
    timeout: std::time::Duration,
) -> stop::Phase {
    use std::sync::mpsc::RecvTimeoutError;

    let mut first = Some(stop::Event::Signal);
    stop::drive(
        stop::Phase::Live,
        timeout,
        |wait| {
            if let Some(event) = first.take() {
                return event;
            }
            let begun = std::time::Instant::now();
            loop {
                if alive == 0 {
                    return stop::Event::Exited;
                }
                let left = wait.map(|w| w.saturating_sub(begun.elapsed()));
                let input = match left {
                    None => inputs.recv().map_err(|_| RecvTimeoutError::Disconnected),
                    Some(left) => inputs.recv_timeout(left),
                };
                match input {
                    Ok(Input::Signal) => return stop::Event::Signal,
                    Ok(Input::Exited) => alive = alive.saturating_sub(1),
                    // Nobody is served while the VM is being stopped.
                    Ok(Input::Line(_) | Input::Closed) => {}
                    Err(RecvTimeoutError::Timeout) => return stop::Event::Tick,
                    Err(RecvTimeoutError::Disconnected) => return stop::Event::Exited,
                }
            }
        },
        |action| match action {
            stop::Action::Terminate => {
                eprintln!("hanzo-vm: stop requested; asking the running processes to finish");
                for handle in processes.values() {
                    let _ = handle.input_tx.send(ProcessInput::Kill);
                }
            }
            stop::Action::Abandon => {
                eprintln!("hanzo-vm: processes still running; stopping the VM under them");
            }
            stop::Action::Nothing => {}
        },
    )
}

// --- Shared writer ---

type SharedWriter = Arc<Mutex<io::Stdout>>;

fn send_json_shared(w: &SharedWriter, value: &impl Serialize) -> Result<()> {
    let line = serde_json::to_string(value)?;
    let mut out = w.lock().unwrap();
    writeln!(out, "{}", line)?;
    out.flush()?;
    Ok(())
}

fn send_result_shared<T: Serialize>(
    w: &SharedWriter,
    id: serde_json::Value,
    result: T,
) -> Result<()> {
    send_json_shared(
        w,
        &JsonRpcResult {
            jsonrpc: "2.0",
            id,
            result,
        },
    )
}

fn send_error_shared(
    w: &SharedWriter,
    id: serde_json::Value,
    code: i32,
    message: String,
) -> Result<()> {
    send_json_shared(
        w,
        &JsonRpcErrorResp {
            jsonrpc: "2.0",
            id,
            error: RpcError { code, message },
        },
    )
}

pub(crate) fn run_stdio(
    prepared: &PreparedVm,
    launch: &vm_measure::Log,
    watch: Option<&stop::Watch>,
) -> Result<i32> {
    let out: SharedWriter = Arc::new(Mutex::new(io::stdout()));

    // Set up proxy networking if --allow-net or --zt
    let (vm_fd, proxy_handle, _zt_guard) = boot::start_networking(prepared)?;

    let nbd_handle = boot::start_nbd(prepared)?;
    let nbd_uri = nbd_handle.as_ref().map(|h| h.uri());

    let sandbox = Arc::new(boot::build_sandbox(
        prepared,
        false,
        vm_fd,
        nbd_uri.as_deref(),
    )?);
    sandbox.start()?;
    boot::stop_early(watch, &sandbox);
    boot::require_net(prepared, &sandbox)?;

    // Inject CA cert and secret placeholders when MITM is needed
    let secret_env: HashMap<String, String> = if let Some(ref handle) = proxy_handle {
        if !handle.placeholders.is_empty() {
            sandbox.write_file(
                "/usr/local/share/ca-certificates/vm-proxy.crt",
                &handle.ca_cert_pem,
            )?;
            sandbox.exec(
                &["update-ca-certificates", "--fresh"],
                &mut io::sink(),
                &mut io::sink(),
            )?;
        }
        handle.placeholders.clone()
    } else {
        HashMap::new()
    };

    let _fwd = if !prepared.forwards.is_empty() {
        Some(sandbox.start_port_forwarding(&prepared.forwards)?)
    } else {
        None
    };

    serve_stdio_loop(
        sandbox,
        out,
        Some(prepared),
        secret_env,
        Some(launch),
        watch,
    )
}

pub(crate) fn run_stdio_restored(snap_dir: &std::path::Path) -> Result<i32> {
    let out: SharedWriter = Arc::new(Mutex::new(io::stdout()));
    let sandbox = Arc::new(Sandbox::from_snapshot(snap_dir)?);
    serve_stdio_loop(sandbox, out, None, HashMap::new(), None, None)
}

fn serve_stdio_loop(
    sandbox: Arc<Sandbox>,
    out: SharedWriter,
    prepared: Option<&PreparedVm>,
    secret_env: HashMap<String, String>,
    launch: Option<&vm_measure::Log>,
    watch: Option<&stop::Watch>,
) -> Result<i32> {
    // Event channel: background threads -> main loop
    let (event_tx, event_rx) = std::sync::mpsc::channel::<Event>();

    // What was booted, before anything is said about it running.
    if let Some(launch) = launch {
        send_json_shared(
            &out,
            &JsonRpcNotification {
                jsonrpc: "2.0",
                method: "measurement",
                params: Some(launch),
            },
        )?;
    }

    // `ready` says the guest answers, not that the VMM started. The two are
    // the same on an idle host and seconds apart on a busy one, and a driver
    // that believed the second spent its first request's whole connect budget
    // discovering the difference.
    sandbox.wait_ready()?;

    // Send ready notification
    send_json_shared(
        &out,
        &JsonRpcNotification::<()> {
            jsonrpc: "2.0",
            method: "ready",
            params: None,
        },
    )?;

    let mut pid_counter: u64 = 0;
    let mut processes: HashMap<String, ProcessHandle> = HashMap::new();

    // Spawn a thread to drain events and write notifications to stdout.
    // This ensures we never block the main stdin-reading loop.
    let out_for_events = out.clone();
    let _event_thread = std::thread::spawn(move || {
        for event in event_rx {
            let res = match event {
                Event::Output { pid, stream, data } => send_json_shared(
                    &out_for_events,
                    &JsonRpcNotification {
                        jsonrpc: "2.0",
                        method: "output",
                        params: Some(OutputParams {
                            pid,
                            stream: stream.to_string(),
                            data: BASE64.encode(&data),
                        }),
                    },
                ),
                Event::Exit { pid, code } => send_json_shared(
                    &out_for_events,
                    &JsonRpcNotification {
                        jsonrpc: "2.0",
                        method: "exit",
                        params: Some(ExitParams { pid, code }),
                    },
                ),
                Event::FileChange { path, event } => send_json_shared(
                    &out_for_events,
                    &JsonRpcNotification {
                        jsonrpc: "2.0",
                        method: "file_change",
                        params: Some(FileChangeParams { path, event }),
                    },
                ),
            };
            if res.is_err() {
                break;
            }
        }
    });

    // The driver's lines are read on a thread of their own, one at a time: it
    // reads the next only once the last has been dealt with, so a driver that
    // writes faster than requests are served waits in its pipe as it always
    // did. Stop requests and the end of spawned processes join the lines on
    // the same channel.
    let (input_tx, input_rx) = std::sync::mpsc::channel::<Input>();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let lines = input_tx.clone();
    std::thread::spawn(move || {
        let stdin = io::stdin();
        let mut reader = stdin.lock();
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => {
                    let _ = lines.send(Input::Closed);
                    return;
                }
                Ok(_) => {}
            }
            if lines.send(Input::Line(line)).is_err() || done_rx.recv().is_err() {
                return;
            }
        }
    });
    if let Some(watch) = watch {
        watch.forward(input_tx.clone());
    }

    let mut status = 0;
    let mut alive = 0usize;
    let mut owed = false;
    loop {
        if std::mem::take(&mut owed) {
            let _ = done_tx.send(());
        }
        let line = match input_rx.recv() {
            Ok(Input::Line(line)) => {
                owed = true;
                line
            }
            Ok(Input::Closed) | Err(_) => break, // EOF
            Ok(Input::Exited) => {
                alive = alive.saturating_sub(1);
                continue;
            }
            Ok(Input::Signal) => {
                let timeout = watch.map_or(std::time::Duration::ZERO, |w| w.timeout());
                status = drain(&processes, alive, &input_rx, timeout).status(0);
                break;
            }
        };

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                send_error_shared(
                    &out,
                    serde_json::Value::Null,
                    PARSE_ERROR,
                    format!("parse error: {}", e),
                )?;
                continue;
            }
        };

        match req.method.as_str() {
            method::EXEC => {
                let params: ExecParams = match serde_json::from_value(req.params) {
                    Ok(p) => p,
                    Err(e) => {
                        send_error_shared(
                            &out,
                            req.id,
                            INVALID_PARAMS,
                            format!("invalid params: {}", e),
                        )?;
                        continue;
                    }
                };
                handle_exec(&sandbox, req.id, &params.argv, &secret_env, &out)?;
            }

            method::SPAWN => {
                let params: SpawnParams = match serde_json::from_value(req.params) {
                    Ok(p) => p,
                    Err(e) => {
                        send_error_shared(
                            &out,
                            req.id,
                            INVALID_PARAMS,
                            format!("invalid params: {}", e),
                        )?;
                        continue;
                    }
                };

                pid_counter += 1;
                let pid = format!("p{}", pid_counter);

                // Channel for sending stdin/kill to the process
                let (stdin_tx, stdin_rx) = std::sync::mpsc::channel::<ProcessInput>();
                processes.insert(pid.clone(), ProcessHandle { input_tx: stdin_tx });
                alive += 1;
                let ended = Ended(input_tx.clone());

                let sb = sandbox.clone();
                let tx = event_tx.clone();
                let pid_clone = pid.clone();
                let mut spawn_env = secret_env.clone();
                spawn_env.extend(params.env);

                std::thread::spawn(move || {
                    let argv: Vec<&str> = params.argv.iter().map(|s| s.as_str()).collect();
                    let stream = match sb.open_exec(&argv, &spawn_env, params.cwd.as_deref()) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("hanzo-vm: spawn failed: {}", e);
                            let _ = tx.send(Event::Exit {
                                pid: pid_clone,
                                code: 1,
                            });
                            return;
                        }
                    };

                    let mut vsock_reader = match stream.try_clone() {
                        Ok(r) => r,
                        Err(_) => return,
                    };
                    let mut vsock_writer = stream;

                    // Thread: forward stdin/kill from SDK to vsock.
                    // Returns vsock_writer so it isn't dropped before the read
                    // loop finishes — on Apple vsock, dropping the original fd
                    // closes the entire connection even if a dup'd reader exists.
                    let input_thread = std::thread::spawn(move || -> std::net::TcpStream {
                        for msg in stdin_rx {
                            match msg {
                                ProcessInput::Stdin(data) => {
                                    if frame::write_frame(&mut vsock_writer, frame::STDIN, &data)
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                                ProcessInput::Kill => {
                                    let _ = frame::write_frame(&mut vsock_writer, frame::KILL, &[]);
                                    break;
                                }
                            }
                        }
                        vsock_writer
                    });

                    // Read vsock frames -> send events
                    let pid_for_read = pid_clone.clone();
                    loop {
                        match frame::read_frame(&mut vsock_reader) {
                            Ok(Some((frame::STDOUT, data))) => {
                                let _ = tx.send(Event::Output {
                                    pid: pid_for_read.clone(),
                                    stream: "stdout",
                                    data,
                                });
                            }
                            Ok(Some((frame::STDERR, data))) => {
                                let _ = tx.send(Event::Output {
                                    pid: pid_for_read.clone(),
                                    stream: "stderr",
                                    data,
                                });
                            }
                            Ok(Some((frame::EXIT, data))) => {
                                let code = frame::parse_exit_code(&data).unwrap_or(0);
                                let _ = tx.send(Event::Exit {
                                    pid: pid_for_read.clone(),
                                    code,
                                });
                                break;
                            }
                            Ok(Some((frame::ERROR, data))) => {
                                let _ = tx.send(Event::Output {
                                    pid: pid_for_read.clone(),
                                    stream: "stderr",
                                    data,
                                });
                                let _ = tx.send(Event::Exit {
                                    pid: pid_for_read.clone(),
                                    code: 1,
                                });
                                break;
                            }
                            _ => {
                                let _ = tx.send(Event::Exit {
                                    pid: pid_for_read.clone(),
                                    code: 1,
                                });
                                break;
                            }
                        }
                    }

                    // The process is over: say so before waiting for the writer,
                    // which lives as long as its handle does.
                    drop(ended);
                    let _ = input_thread.join();
                });

                send_result_shared(&out, req.id, SpawnResultPayload { pid })?;
            }

            method::KILL => {
                let params: KillParams = match serde_json::from_value(req.params) {
                    Ok(p) => p,
                    Err(e) => {
                        send_error_shared(
                            &out,
                            req.id,
                            INVALID_PARAMS,
                            format!("invalid params: {}", e),
                        )?;
                        continue;
                    }
                };
                if let Some(handle) = processes.get(&params.pid) {
                    let _ = handle.input_tx.send(ProcessInput::Kill);
                }
                send_result_shared(&out, req.id, EmptyResult {})?;
            }

            method::INPUT => {
                // Fire-and-forget notification (may have no id)
                let params: InputParams = match serde_json::from_value(req.params) {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                if let Some(handle) = processes.get(&params.pid) {
                    if let Ok(data) = BASE64.decode(&params.data) {
                        let _ = handle.input_tx.send(ProcessInput::Stdin(data));
                    }
                }
            }

            method::WATCH => {
                let params: WatchParams = match serde_json::from_value(req.params) {
                    Ok(p) => p,
                    Err(e) => {
                        send_error_shared(
                            &out,
                            req.id,
                            INVALID_PARAMS,
                            format!("invalid params: {}", e),
                        )?;
                        continue;
                    }
                };

                let sb = sandbox.clone();
                let tx = event_tx.clone();
                let path = params.path.clone();
                let recursive = params.recursive;

                std::thread::spawn(move || {
                    let stream = match sb.open_watch(&path, recursive) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("hanzo-vm: watch failed: {}", e);
                            return;
                        }
                    };
                    let mut reader = stream;
                    while let Ok(Some((frame::WATCH_EVENT, data))) = frame::read_frame(&mut reader)
                    {
                        if let Some(evt) = WatchEvent::decode(&data) {
                            let _ = tx.send(Event::FileChange {
                                path: evt.path,
                                event: evt.kind.to_string(),
                            });
                        }
                    }
                });

                send_result_shared(&out, req.id, EmptyResult {})?;
            }

            method::READ_FILE => {
                let params: ReadFileParams = match serde_json::from_value(req.params) {
                    Ok(p) => p,
                    Err(e) => {
                        send_error_shared(
                            &out,
                            req.id,
                            INVALID_PARAMS,
                            format!("invalid params: {}", e),
                        )?;
                        continue;
                    }
                };
                handle_read_file(&sandbox, req.id, &params.path, &out)?;
            }

            method::WRITE_FILE => {
                let params: WriteFileParams = match serde_json::from_value(req.params) {
                    Ok(p) => p,
                    Err(e) => {
                        send_error_shared(
                            &out,
                            req.id,
                            INVALID_PARAMS,
                            format!("invalid params: {}", e),
                        )?;
                        continue;
                    }
                };
                handle_write_file(&sandbox, req.id, &params.path, &params.content, &out)?;
            }

            method::CHECKPOINT => {
                let params: CheckpointParams = match serde_json::from_value(req.params) {
                    Ok(p) => p,
                    Err(e) => {
                        send_error_shared(
                            &out,
                            req.id,
                            INVALID_PARAMS,
                            format!("invalid params: {}", e),
                        )?;
                        continue;
                    }
                };
                match prepared {
                    Some(p) => handle_checkpoint(&sandbox, p, req.id, &params.name, &out)?,
                    None => send_error_shared(
                        &out,
                        req.id,
                        SERVER_ERROR,
                        "disk checkpoint requires a booted rootfs (use snapshot for restored VMs)"
                            .into(),
                    )?,
                }
                return Ok(stop(&sandbox, event_tx));
            }

            // What the guest's platform will sign for. The bind covers the
            // whole measurement, so the caller asks once the chain is
            // complete — the vm has no opinion about when that is.
            method::ATTEST => {
                let bind = serde_json::from_value::<AttestParams>(req.params)
                    .map_err(anyhow::Error::from)
                    .and_then(|p| vm_measure::Measurement::parse_bind(&p.bind));
                match bind {
                    Ok(bind) => match sandbox.attest(&bind) {
                        Ok(status) => send_result_shared(&out, req.id, status)?,
                        Err(e) => send_error_shared(&out, req.id, SERVER_ERROR, format!("{e}"))?,
                    },
                    Err(e) => {
                        send_error_shared(&out, req.id, INVALID_PARAMS, format!("{e}"))?;
                    }
                }
            }

            method::MKDIR => {
                let params: MkdirParams = match serde_json::from_value(req.params) {
                    Ok(p) => p,
                    Err(e) => {
                        send_error_shared(
                            &out,
                            req.id,
                            INVALID_PARAMS,
                            format!("invalid params: {}", e),
                        )?;
                        continue;
                    }
                };
                match sandbox.mkdir(&params.path, params.recursive) {
                    Ok(()) => send_result_shared(&out, req.id, EmptyResult {})?,
                    Err(e) => send_error_shared(&out, req.id, SERVER_ERROR, format!("{}", e))?,
                }
            }

            method::READ_DIR => {
                let params: ReadDirParams = match serde_json::from_value(req.params) {
                    Ok(p) => p,
                    Err(e) => {
                        send_error_shared(
                            &out,
                            req.id,
                            INVALID_PARAMS,
                            format!("invalid params: {}", e),
                        )?;
                        continue;
                    }
                };
                match sandbox.read_dir(&params.path) {
                    Ok(resp) => {
                        let entries: Vec<DirEntryPayload> = resp
                            .entries
                            .into_iter()
                            .map(|e| DirEntryPayload {
                                name: e.name,
                                entry_type: e.entry_type,
                                size: e.size,
                            })
                            .collect();
                        send_result_shared(&out, req.id, ReadDirResultPayload { entries })?;
                    }
                    Err(e) => send_error_shared(&out, req.id, SERVER_ERROR, format!("{}", e))?,
                }
            }

            method::STAT => {
                let params: StatParams = match serde_json::from_value(req.params) {
                    Ok(p) => p,
                    Err(e) => {
                        send_error_shared(
                            &out,
                            req.id,
                            INVALID_PARAMS,
                            format!("invalid params: {}", e),
                        )?;
                        continue;
                    }
                };
                match sandbox.stat(&params.path) {
                    Ok(resp) => {
                        send_result_shared(
                            &out,
                            req.id,
                            StatResultPayload {
                                size: resp.size,
                                mode: resp.mode,
                                mtime: resp.mtime,
                                is_dir: resp.is_dir,
                                is_file: resp.is_file,
                                is_symlink: resp.is_symlink,
                            },
                        )?;
                    }
                    Err(e) => send_error_shared(&out, req.id, SERVER_ERROR, format!("{}", e))?,
                }
            }

            method::REMOVE => {
                let params: RemoveParams = match serde_json::from_value(req.params) {
                    Ok(p) => p,
                    Err(e) => {
                        send_error_shared(
                            &out,
                            req.id,
                            INVALID_PARAMS,
                            format!("invalid params: {}", e),
                        )?;
                        continue;
                    }
                };
                match sandbox.remove(&params.path, params.recursive) {
                    Ok(()) => send_result_shared(&out, req.id, EmptyResult {})?,
                    Err(e) => send_error_shared(&out, req.id, SERVER_ERROR, format!("{}", e))?,
                }
            }

            method::RENAME => {
                let params: RenameParams = match serde_json::from_value(req.params) {
                    Ok(p) => p,
                    Err(e) => {
                        send_error_shared(
                            &out,
                            req.id,
                            INVALID_PARAMS,
                            format!("invalid params: {}", e),
                        )?;
                        continue;
                    }
                };
                match sandbox.rename(&params.old_path, &params.new_path) {
                    Ok(()) => send_result_shared(&out, req.id, EmptyResult {})?,
                    Err(e) => send_error_shared(&out, req.id, SERVER_ERROR, format!("{}", e))?,
                }
            }

            method::COPY => {
                let params: CopyParams = match serde_json::from_value(req.params) {
                    Ok(p) => p,
                    Err(e) => {
                        send_error_shared(
                            &out,
                            req.id,
                            INVALID_PARAMS,
                            format!("invalid params: {}", e),
                        )?;
                        continue;
                    }
                };
                match sandbox.copy(&params.src, &params.dst, params.recursive) {
                    Ok(()) => send_result_shared(&out, req.id, EmptyResult {})?,
                    Err(e) => send_error_shared(&out, req.id, SERVER_ERROR, format!("{}", e))?,
                }
            }

            method::CHMOD => {
                let params: ChmodParams = match serde_json::from_value(req.params) {
                    Ok(p) => p,
                    Err(e) => {
                        send_error_shared(
                            &out,
                            req.id,
                            INVALID_PARAMS,
                            format!("invalid params: {}", e),
                        )?;
                        continue;
                    }
                };
                match sandbox.chmod(&params.path, params.mode) {
                    Ok(()) => send_result_shared(&out, req.id, EmptyResult {})?,
                    Err(e) => send_error_shared(&out, req.id, SERVER_ERROR, format!("{}", e))?,
                }
            }

            method::PAUSE => match sandbox.pause() {
                Ok(()) => send_result_shared(&out, req.id, EmptyResult {})?,
                Err(e) => send_error_shared(&out, req.id, SERVER_ERROR, format!("{}", e))?,
            },

            method::RESUME => match sandbox.resume() {
                Ok(()) => send_result_shared(&out, req.id, EmptyResult {})?,
                Err(e) => send_error_shared(&out, req.id, SERVER_ERROR, format!("{}", e))?,
            },

            method::SNAPSHOT => {
                let params: SnapshotParams = match serde_json::from_value(req.params) {
                    Ok(p) => p,
                    Err(e) => {
                        send_error_shared(
                            &out,
                            req.id,
                            INVALID_PARAMS,
                            format!("invalid params: {}", e),
                        )?;
                        continue;
                    }
                };
                match sandbox.snapshot(std::path::Path::new(&params.dir)) {
                    Ok(()) => send_result_shared(&out, req.id, EmptyResult {})?,
                    Err(e) => send_error_shared(&out, req.id, SERVER_ERROR, format!("{}", e))?,
                }
            }

            method::STATE => {
                let st = match sandbox.state() {
                    vm::VmState::Running => "running",
                    vm::VmState::Paused => "paused",
                    vm::VmState::Stopped => "stopped",
                    vm::VmState::Error => "error",
                    _ => "unknown",
                };
                send_result_shared(
                    &out,
                    req.id,
                    StateResultPayload {
                        state: st,
                        can_pause: sandbox.can_pause(),
                        can_resume: sandbox.can_resume(),
                    },
                )?;
            }

            _ => {
                send_error_shared(
                    &out,
                    req.id,
                    METHOD_NOT_FOUND,
                    format!("method not found: {}", req.method),
                )?;
            }
        }
    }

    if prepared.is_some_and(|p| p.sync_before_stop) && sandbox.state() == vm::VmState::Running {
        let _ = sandbox.exec(&["sync"], &mut io::sink(), &mut io::sink());
    }
    stop(&sandbox, event_tx);
    if let Some(prepared) = prepared {
        boot::keep_disks(prepared)?;
    }
    Ok(status)
}

/// Stop the vm and go.
///
/// The threads narrating a spawned process are parked on vsock reads, and
/// stopping the vm does not reliably wake every one of them. Waiting for them
/// is how a vm outlived the supervisor that had already let go of it: the
/// process sat in a join for as long as the machine was up, still holding the
/// forwarded ports, so the next `hanzo up` could not bind them. There is also
/// nobody left to narrate to — EOF on stdin IS the driver leaving.
fn stop(sandbox: &Sandbox, event_tx: std::sync::mpsc::Sender<Event>) {
    let _ = sandbox.stop();
    drop(event_tx);
}

fn handle_exec(
    sandbox: &Sandbox,
    id: serde_json::Value,
    argv: &[String],
    env: &HashMap<String, String>,
    out: &SharedWriter,
) -> Result<()> {
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();

    let exit_code = match sandbox.exec_with_env(argv, env, &mut stdout_buf, &mut stderr_buf) {
        Ok(code) => code,
        Err(e) => {
            return send_error_shared(out, id, SERVER_ERROR, format!("exec failed: {}", e));
        }
    };

    send_result_shared(
        out,
        id,
        ExecResultPayload {
            stdout: String::from_utf8_lossy(&stdout_buf).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_buf).into_owned(),
            exit_code,
        },
    )
}

fn handle_read_file(
    sandbox: &Sandbox,
    id: serde_json::Value,
    path: &str,
    out: &SharedWriter,
) -> Result<()> {
    match sandbox.read_file(path) {
        Ok(data) => send_result_shared(
            out,
            id,
            ReadFileResultPayload {
                content: BASE64.encode(&data),
            },
        ),
        Err(e) => send_error_shared(out, id, SERVER_ERROR, format!("{}", e)),
    }
}

fn handle_write_file(
    sandbox: &Sandbox,
    id: serde_json::Value,
    path: &str,
    content: &str,
    out: &SharedWriter,
) -> Result<()> {
    let data = match BASE64.decode(content) {
        Ok(d) => d,
        Err(e) => {
            return send_error_shared(out, id, INVALID_PARAMS, format!("invalid base64: {}", e));
        }
    };

    match sandbox.write_file(path, &data) {
        Ok(()) => send_result_shared(out, id, EmptyResult {}),
        Err(e) => send_error_shared(out, id, SERVER_ERROR, format!("{}", e)),
    }
}

fn handle_checkpoint(
    sandbox: &Sandbox,
    prepared: &PreparedVm,
    id: serde_json::Value,
    name: &str,
    out: &SharedWriter,
) -> Result<()> {
    let mut discard_out = Vec::new();
    let mut discard_err = Vec::new();
    if let Err(e) = sandbox.exec(&["sync"], &mut discard_out, &mut discard_err) {
        return send_error_shared(
            out,
            id,
            SERVER_ERROR,
            format!("checkpoint sync failed: {}", e),
        );
    }

    if let Err(msg) = vm::validate_checkpoint_name(name) {
        return send_error_shared(out, id, SERVER_ERROR, msg);
    }

    let data_dir = vm::default_data_dir();
    let checkpoints_dir = format!("{}/checkpoints", data_dir);
    let checkpoint_path = format!("{}/{}.ext4", checkpoints_dir, name);

    if let Err(e) = std::fs::create_dir_all(&checkpoints_dir) {
        return send_error_shared(
            out,
            id,
            SERVER_ERROR,
            format!("failed to create checkpoints dir: {}", e),
        );
    }

    // A checkpoint of the same name is replaced: a clone never writes over a file.
    let _ = std::fs::remove_file(&checkpoint_path);
    if let Err(e) = boot::clone_file(&prepared.work_rootfs, &checkpoint_path) {
        return send_error_shared(
            out,
            id,
            SERVER_ERROR,
            format!("checkpoint clone failed: {}", e),
        );
    }

    // The booted disk came from a stamped source, and the checkpoint holds its guest.
    if let Err(e) = crate::stamp::grant(&checkpoint_path) {
        return send_error_shared(out, id, SERVER_ERROR, format!("{:#}", e));
    }

    send_result_shared(out, id, EmptyResult {})
}
