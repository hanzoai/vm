//! Canonical Zero-Copy Native ZAP (`ZAP\0` v2) control server over `HANZO_VM_ZAP_SOCKET` (`zap+unix://`).
//!
//! Zero HTTP verbs, zero URL paths, zero headers, zero JSON, zero base64, and zero
//! intermediate struct serialization/deserialization:
//! - Incoming frames are read into pooled reusable `Vec<u8>` slabs and accessed in-place
//!   via `ZapMessage<'_>` / `ZapObject<'_>` / `ZapTextList<'_>` (`0` `Vec<String>` allocations).
//! - `OP_PING_REQ`, `OP_SPAWN_RESP`, `OP_WAIT_RESP`, `OP_KILL_RESP`, `OP_ACK_RESP`, and
//!   `OP_SHUTDOWN_RESP` emit fixed 24- or 32-byte stack frames (`0` heap allocations).
//! - `OP_EXEC_REQ` hands the pooled slab directly to a pre-warmed worker thread, iterates
//!   `ZapTextIter<'_>` straight into `Sandbox::exec_iter_with_env`, and streams `STDOUT`
//!   chunks straight into the `ZAP\0` v2 response buffer tail (`ExecRespDirectWriter`).

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use vm::{Sandbox, VmState};
use vm_proto::frame;
use vm_proto::zap::{
    self, ExecRespDirectWriter, WsZapRead, ZapMessage, ZapTextIter, MAX_CONTROL_SIZE,
    OP_CHECKPOINT_REQ, OP_EXEC_REQ, OP_KILL_REQ, OP_PAUSE_REQ, OP_PING_REQ, OP_RESUME_REQ,
    OP_SHUTDOWN_REQ, OP_SNAPSHOT_REQ, OP_SPAWN_REQ, OP_WAIT_REQ, VM_CAP_CAN_PAUSE,
    VM_CAP_CAN_RESUME, VM_CAP_HEALTHY, VM_STATE_ERROR, VM_STATE_PAUSED, VM_STATE_RUNNING,
    VM_STATE_STOPPED, VM_STATE_UNKNOWN, WS_OP_PONG,
};

pub const ENV_ZAP_SOCKET: &str = "HANZO_VM_ZAP_SOCKET";

const MAX_CONCURRENT_CONNS: usize = 64;
const WORKER_THREADS: usize = 4;
const WORKER_QUEUE_CAP: usize = 64;
const SLAB_POOL_CAP: usize = 32;
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

pub trait ZapBackend: Send + Sync + 'static {
    /// Return `(state, cap_flags)` in O(1) with zero heap allocations.
    fn ping_status(&self) -> (u8, u16);

    /// Stream guest `stdout` and `stderr` directly into caller writers without
    /// allocating an intermediate `Vec<String>` for `argv`.
    fn exec_stream(
        &self,
        argv: ZapTextIter<'_>,
        stdout: &mut dyn Write,
        stderr: &mut Vec<u8>,
    ) -> std::result::Result<i32, String>;

    /// Spawn a background guest process and return its numeric `pid` handle.
    fn spawn_bg(&self, argv: ZapTextIter<'_>) -> std::result::Result<u32, String>;

    /// Wait up to `timeout` (`None` = until exit or server stop) for background `pid`.
    /// Returns `Ok(Some(exit_code))` if exited, `Ok(None)` if still running.
    fn wait_bg(
        &self,
        pid: u32,
        nonblocking: bool,
        timeout: Option<Duration>,
        stop: &AtomicBool,
    ) -> std::result::Result<Option<i32>, String>;

    /// Deliver `KILL` to a spawned background guest process.
    fn kill_bg(&self, pid: u32) -> std::result::Result<bool, String>;

    fn pause_vm(&self) -> std::result::Result<(), String> {
        Err("pause unsupported".into())
    }

    fn resume_vm(&self) -> std::result::Result<(), String> {
        Err("resume unsupported".into())
    }

    fn snapshot_vm(&self, _dir: &Path) -> std::result::Result<(), String> {
        Err("snapshot unsupported".into())
    }

    fn checkpoint_vm(&self, _name: &str) -> std::result::Result<(), String> {
        Err("checkpoint unsupported".into())
    }
}

struct SpawnedProc {
    kill_tx: Mutex<Option<mpsc::Sender<()>>>,
    exit_state: Mutex<Option<i32>>,
    exit_cv: Condvar,
}

struct SandboxZapBackend {
    sandbox: Arc<Sandbox>,
    env: HashMap<String, String>,
    work_rootfs: Option<String>,
    next_pid: AtomicU32,
    procs: Mutex<HashMap<u32, Arc<SpawnedProc>>>,
}

impl SandboxZapBackend {
    fn new(
        sandbox: Arc<Sandbox>,
        env: HashMap<String, String>,
        work_rootfs: Option<String>,
    ) -> Self {
        Self {
            sandbox,
            env,
            work_rootfs,
            next_pid: AtomicU32::new(1),
            procs: Mutex::new(HashMap::new()),
        }
    }
}

impl ZapBackend for SandboxZapBackend {
    fn ping_status(&self) -> (u8, u16) {
        let (state, healthy) = match self.sandbox.state() {
            VmState::Running => (VM_STATE_RUNNING, true),
            VmState::Paused => (VM_STATE_PAUSED, false),
            VmState::Stopped => (VM_STATE_STOPPED, false),
            VmState::Error => (VM_STATE_ERROR, false),
            _ => (VM_STATE_UNKNOWN, false),
        };
        let mut caps = 0u16;
        if healthy {
            caps |= VM_CAP_HEALTHY;
        }
        if self.sandbox.can_pause() {
            caps |= VM_CAP_CAN_PAUSE;
        }
        if self.sandbox.can_resume() {
            caps |= VM_CAP_CAN_RESUME;
        }
        (state, caps)
    }

    fn exec_stream(
        &self,
        argv: ZapTextIter<'_>,
        stdout: &mut dyn Write,
        stderr: &mut Vec<u8>,
    ) -> std::result::Result<i32, String> {
        let mut out_proxy = WriteAdapter(stdout);
        self.sandbox
            .exec_iter_with_env(argv, &self.env, &mut out_proxy, stderr)
            .map_err(|e| format!("exec failed: {e}"))
    }

    fn spawn_bg(&self, argv: ZapTextIter<'_>) -> std::result::Result<u32, String> {
        let stream = self
            .sandbox
            .open_exec_iter(argv, &self.env, None)
            .map_err(|e| format!("spawn failed: {e}"))?;
        let mut vsock_reader = stream
            .try_clone()
            .map_err(|e| format!("clone vsock stream: {e}"))?;
        let mut vsock_writer = stream;

        let pid = self.next_pid.fetch_add(1, Ordering::Relaxed);
        let (kill_tx, kill_rx) = mpsc::channel::<()>();
        let proc_entry = Arc::new(SpawnedProc {
            kill_tx: Mutex::new(Some(kill_tx)),
            exit_state: Mutex::new(None),
            exit_cv: Condvar::new(),
        });
        self.procs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(pid, proc_entry.clone());

        let killer = thread::spawn(move || {
            if kill_rx.recv().is_ok() {
                let _ = frame::write_frame(&mut vsock_writer, frame::KILL, &[]);
            }
            vsock_writer
        });

        thread::spawn(move || {
            let mut buf = Vec::with_capacity(4096);
            let code: i32;
            loop {
                match frame::read_zap_frame_into(&mut vsock_reader, frame::MAX_FRAME, &mut buf) {
                    Ok(Some((frame::STDOUT | frame::STDERR, _, _))) => {}
                    Ok(Some((frame::EXIT, _, _))) => {
                        code = frame::parse_exit_code(&buf).unwrap_or(0);
                        break;
                    }
                    Ok(Some((frame::ERROR, _, _))) => {
                        code = 1;
                        break;
                    }
                    _ => {
                        code = 1;
                        break;
                    }
                }
            }
            // Drop kill sender so `killer` exits cleanly and releases `vsock_writer`.
            let _ = proc_entry
                .kill_tx
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            let _ = killer.join();
            {
                let mut st = proc_entry
                    .exit_state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                *st = Some(code);
            }
            proc_entry.exit_cv.notify_all();
        });

        Ok(pid)
    }

    fn wait_bg(
        &self,
        pid: u32,
        nonblocking: bool,
        timeout: Option<Duration>,
        stop: &AtomicBool,
    ) -> std::result::Result<Option<i32>, String> {
        let entry = self
            .procs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pid)
            .cloned()
            .ok_or_else(|| format!("unknown spawned pid {pid}"))?;

        let mut guard = entry.exit_state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(code) = *guard {
            return Ok(Some(code));
        }
        if nonblocking {
            return Ok(None);
        }
        let deadline = timeout.map(|d| Instant::now() + d);
        let step = Duration::from_millis(50);
        while guard.is_none() && !stop.load(Ordering::Acquire) {
            let wait_dur = match deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return Ok(None);
                    }
                    (dl - now).min(step)
                }
                None => step,
            };
            let (g, _) = entry
                .exit_cv
                .wait_timeout(guard, wait_dur)
                .unwrap_or_else(|e| e.into_inner());
            guard = g;
        }
        Ok(*guard)
    }

    fn kill_bg(&self, pid: u32) -> std::result::Result<bool, String> {
        let entry = self
            .procs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pid)
            .cloned()
            .ok_or_else(|| format!("unknown spawned pid {pid}"))?;
        let tx = entry
            .kill_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(tx) = tx {
            let _ = tx.send(());
            Ok(true)
        } else {
            // Already exited.
            Ok(true)
        }
    }

    fn pause_vm(&self) -> std::result::Result<(), String> {
        self.sandbox.pause().map_err(|e| e.to_string())
    }

    fn resume_vm(&self) -> std::result::Result<(), String> {
        self.sandbox.resume().map_err(|e| e.to_string())
    }

    fn snapshot_vm(&self, dir: &Path) -> std::result::Result<(), String> {
        self.sandbox.snapshot(dir).map_err(|e| e.to_string())
    }

    fn checkpoint_vm(&self, name: &str) -> std::result::Result<(), String> {
        let Some(ref work_rootfs) = self.work_rootfs else {
            return Err("checkpoint unavailable on restored snapshot VM".into());
        };
        vm::validate_checkpoint_name(name)?;
        self.sandbox
            .exec(&["sync"], &mut io::sink(), &mut io::sink())
            .map_err(|e| format!("checkpoint sync failed: {e}"))?;
        let data_dir = vm::default_data_dir();
        let checkpoints_dir = format!("{data_dir}/checkpoints");
        let checkpoint_path = format!("{checkpoints_dir}/{name}.ext4");
        std::fs::create_dir_all(&checkpoints_dir)
            .map_err(|e| format!("create checkpoints dir: {e}"))?;
        let _ = std::fs::remove_file(&checkpoint_path);
        crate::boot::clone_file(work_rootfs, &checkpoint_path)
            .map_err(|e| format!("checkpoint clone failed: {e}"))?;
        crate::stamp::grant(&checkpoint_path).map_err(|e| format!("{e:#}"))?;
        Ok(())
    }
}

struct WriteAdapter<'a>(&'a mut dyn Write);

impl Write for WriteAdapter<'_> {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// Pooled `Vec<u8>` slab list to keep steady-state zero-copy request reads allocation-free.
struct SlabPool {
    slabs: Mutex<Vec<Vec<u8>>>,
}

impl SlabPool {
    fn new() -> Self {
        Self {
            slabs: Mutex::new(Vec::with_capacity(SLAB_POOL_CAP)),
        }
    }

    #[inline]
    fn take(&self) -> Vec<u8> {
        self.slabs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(512))
    }

    #[inline]
    fn give(&self, mut buf: Vec<u8>) {
        if buf.capacity() > 256 * 1024 {
            return;
        }
        buf.clear();
        let mut guard = self.slabs.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() < SLAB_POOL_CAP {
            guard.push(buf);
        }
    }
}

#[derive(Clone)]
struct ConnWriter {
    stream: Arc<Mutex<UnixStream>>,
    is_ws: bool,
}

impl ConnWriter {
    #[inline]
    fn send(&self, payload: &[u8]) -> bool {
        let Ok(mut w) = self.stream.lock() else {
            return false;
        };
        if self.is_ws {
            zap::ws_write_server_bin(&mut *w, payload).is_ok()
        } else {
            w.write_all(payload).and_then(|()| w.flush()).is_ok()
        }
    }

    #[inline]
    fn send_pong(&self, payload: &[u8]) -> bool {
        let Ok(mut w) = self.stream.lock() else {
            return false;
        };
        zap::ws_write_server_frame(&mut *w, 0x80 | WS_OP_PONG, payload).is_ok()
    }
}

enum WorkerJob {
    Exec {
        req_id: u32,
        req_slab: Vec<u8>,
        writer: ConnWriter,
    },
    Wait {
        req_id: u32,
        pid: u32,
        nonblocking: bool,
        timeout: Option<Duration>,
        writer: ConnWriter,
    },
}

pub struct ZapControlServer {
    sock_path: PathBuf,
    stop: Arc<AtomicBool>,
    task_tx: Option<mpsc::SyncSender<WorkerJob>>,
    accept_thread: Option<JoinHandle<()>>,
    workers: Vec<JoinHandle<()>>,
}

impl ZapControlServer {
    pub fn start_from_env(
        sandbox: Arc<Sandbox>,
        secret_env: HashMap<String, String>,
        work_rootfs: Option<String>,
        shutdown_tx: mpsc::Sender<Option<String>>,
    ) -> Result<Option<Self>> {
        let Some(raw) = std::env::var_os(ENV_ZAP_SOCKET) else {
            return Ok(None);
        };
        if raw.is_empty() {
            return Ok(None);
        }
        let path = PathBuf::from(raw);
        let backend = Arc::new(SandboxZapBackend::new(sandbox, secret_env, work_rootfs));
        Self::bind(path, backend, shutdown_tx).map(Some)
    }

    pub fn bind(
        sock_path: PathBuf,
        backend: Arc<dyn ZapBackend>,
        shutdown_tx: mpsc::Sender<Option<String>>,
    ) -> Result<Self> {
        if let Some(parent) = sock_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("create ZAP socket directory {}", parent.display()))?;
            }
        }
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path)
            .with_context(|| format!("bind native ZAP control socket {}", sock_path.display()))?;
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod 0600 {}", sock_path.display()))?;

        let stop = Arc::new(AtomicBool::new(false));
        let slab_pool = Arc::new(SlabPool::new());
        let (task_tx, task_rx) = mpsc::sync_channel::<WorkerJob>(WORKER_QUEUE_CAP);
        let shared_rx = Arc::new(Mutex::new(task_rx));
        let mut workers = Vec::with_capacity(WORKER_THREADS);

        for idx in 0..WORKER_THREADS {
            let rx = shared_rx.clone();
            let worker_backend = backend.clone();
            let pool = slab_pool.clone();
            let worker_stop = stop.clone();
            let handle = thread::Builder::new()
                .name(format!("hanzo-vm-zap-worker-{idx}"))
                .spawn(move || {
                    let mut resp_slab = Vec::with_capacity(4096);
                    let mut stderr_slab = Vec::with_capacity(512);
                    loop {
                        let job = {
                            let Ok(guard) = rx.lock() else { break };
                            match guard.recv() {
                                Ok(j) => j,
                                Err(_) => break,
                            }
                        };
                        match job {
                            WorkerJob::Exec {
                                req_id,
                                req_slab,
                                writer,
                            } => {
                                stderr_slab.clear();
                                // Zero-copy view straight over `req_slab` (0 Vec<String> allocs).
                                let parsed = ZapMessage::parse(&req_slab).and_then(|m| {
                                    let list = m.root().text_list_at(8)?;
                                    list.iter_valid()
                                });
                                match parsed {
                                    Ok(argv_iter) => {
                                        let mut direct =
                                            ExecRespDirectWriter::begin(req_id, &mut resp_slab);
                                        match worker_backend.exec_stream(
                                            argv_iter,
                                            &mut direct,
                                            &mut stderr_slab,
                                        ) {
                                            Ok(code) => direct.finish_ok(code, &stderr_slab),
                                            Err(err) => direct.finish_err(&err),
                                        }
                                    }
                                    Err(e) => {
                                        zap::encode_err_resp_into(
                                            req_id,
                                            400,
                                            &format!("invalid OP_EXEC_REQ: {e}"),
                                            &mut resp_slab,
                                        );
                                    }
                                }
                                pool.give(req_slab);
                                let _ = writer.send(&resp_slab);
                            }
                            WorkerJob::Wait {
                                req_id,
                                pid,
                                nonblocking,
                                timeout,
                                writer,
                            } => match worker_backend.wait_bg(
                                pid,
                                nonblocking,
                                timeout,
                                &worker_stop,
                            ) {
                                Ok(Some(code)) => {
                                    let frame = zap::encode_wait_resp(req_id, pid, true, code);
                                    let _ = writer.send(&frame);
                                }
                                Ok(None) => {
                                    let frame = zap::encode_wait_resp(req_id, pid, false, 0);
                                    let _ = writer.send(&frame);
                                }
                                Err(err) => {
                                    zap::encode_err_resp_into(req_id, 404, &err, &mut resp_slab);
                                    let _ = writer.send(&resp_slab);
                                }
                            },
                        }
                    }
                })
                .context("spawn native ZAP worker")?;
            workers.push(handle);
        }

        let stop_flag = stop.clone();
        let active = Arc::new(AtomicUsize::new(0));
        let accept_tx = task_tx.clone();
        let accept_pool = slab_pool;

        let accept_thread = thread::Builder::new()
            .name("hanzo-vm-zap-accept".into())
            .spawn(move || {
                for incoming in listener.incoming() {
                    if stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let stream = match incoming {
                        Ok(s) => s,
                        Err(_) => {
                            if stop_flag.load(Ordering::Acquire) {
                                break;
                            }
                            continue;
                        }
                    };
                    if active.fetch_add(1, Ordering::AcqRel) >= MAX_CONCURRENT_CONNS {
                        active.fetch_sub(1, Ordering::AcqRel);
                        let mut stream = stream;
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let mut err_buf = Vec::with_capacity(96);
                        zap::encode_err_resp_into(
                            0,
                            503,
                            "too many concurrent native ZAP connections",
                            &mut err_buf,
                        );
                        let _ = stream.write_all(&err_buf);
                        continue;
                    }
                    let conn_backend = backend.clone();
                    let conn_tx = accept_tx.clone();
                    let conn_shutdown = shutdown_tx.clone();
                    let conn_stop = stop_flag.clone();
                    let conn_active = active.clone();
                    let conn_pool = accept_pool.clone();
                    let _ = thread::Builder::new()
                        .name("hanzo-vm-zap-conn".into())
                        .spawn(move || {
                            serve_connection(
                                stream,
                                &*conn_backend,
                                &conn_tx,
                                &conn_pool,
                                &conn_shutdown,
                                &conn_stop,
                            );
                            conn_active.fetch_sub(1, Ordering::AcqRel);
                        });
                }
            })
            .context("spawn native ZAP accept thread")?;

        Ok(Self {
            sock_path,
            stop,
            task_tx: Some(task_tx),
            accept_thread: Some(accept_thread),
            workers,
        })
    }
}

impl Drop for ZapControlServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        drop(self.task_tx.take());
        let _ = UnixStream::connect(&self.sock_path);
        let _ = std::fs::remove_file(&self.sock_path);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

fn write_err(
    writer: &ConnWriter,
    req_id: u32,
    code: u16,
    msg: &str,
    scratch: &mut Vec<u8>,
) -> bool {
    zap::encode_err_resp_into(req_id, code, msg, scratch);
    writer.send(scratch)
}

fn write_stack(writer: &ConnWriter, bytes: &[u8]) -> bool {
    writer.send(bytes)
}

fn serve_connection(
    stream: UnixStream,
    backend: &dyn ZapBackend,
    task_tx: &mpsc::SyncSender<WorkerJob>,
    pool: &SlabPool,
    shutdown_tx: &mpsc::Sender<Option<String>>,
    stop_flag: &AtomicBool,
) {
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
    let Ok(mut handshake_writer) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::with_capacity(64 * 1024, stream);

    // Auto-detect Binary WebSocket (`GET /... Upgrade: websocket` -> `OP_BIN` frames)
    // vs raw self-framed `ZAP\0` v2 stream from the first buffered byte (`'G'` vs `'Z'`).
    let first_byte = match reader.fill_buf() {
        Ok(b) if !b.is_empty() => b[0],
        _ => return,
    };
    let is_ws = if first_byte == b'G' {
        if zap::ws_server_accept(&mut reader, &mut handshake_writer).is_err() {
            return;
        }
        true
    } else {
        false
    };

    let writer = ConnWriter {
        stream: Arc::new(Mutex::new(handshake_writer)),
        is_ws,
    };
    let mut slab = pool.take();
    let mut err_scratch = Vec::with_capacity(128);

    while !stop_flag.load(Ordering::Acquire) {
        if is_ws {
            match zap::ws_read_zap_into(&mut reader, MAX_CONTROL_SIZE, &mut slab) {
                Ok(WsZapRead::Message) => {}
                Ok(WsZapRead::Ping) => {
                    if !writer.send_pong(&slab) {
                        break;
                    }
                    continue;
                }
                Ok(WsZapRead::Closed) => break,
                Err(e) => {
                    let _ = write_err(
                        &writer,
                        0,
                        400,
                        &format!("invalid ZAP WebSocket frame: {e}"),
                        &mut err_scratch,
                    );
                    break;
                }
            }
        } else {
            match zap::read_zap_into(&mut reader, MAX_CONTROL_SIZE, &mut slab) {
                Ok(true) => {}
                Ok(false) => break,
                Err(e) => {
                    let _ = write_err(
                        &writer,
                        0,
                        400,
                        &format!("invalid ZAP v2 message: {e}"),
                        &mut err_scratch,
                    );
                    break;
                }
            }
        }

        let Ok(msg) = ZapMessage::parse(&slab) else {
            break;
        };
        let req_id = msg.req_id();

        match msg.op() {
            OP_PING_REQ => {
                // Zero-allocation 24-byte stack fastpath (<3µs).
                let (state, caps) = backend.ping_status();
                let resp = zap::encode_ping_resp(req_id, state, caps);
                if !write_stack(&writer, &resp) {
                    break;
                }
            }
            OP_EXEC_REQ => {
                let argv_check = msg.root().text_list_at(8).and_then(|l| {
                    let _ = l.iter_valid()?;
                    Ok(l.len())
                });
                match argv_check {
                    Ok(0) => {
                        if !write_err(
                            &writer,
                            req_id,
                            400,
                            "argv must not be empty",
                            &mut err_scratch,
                        ) {
                            break;
                        }
                    }
                    Ok(_) => {
                        // Zero-copy buffer handoff to worker pool (0 String allocations).
                        let req_slab = std::mem::replace(&mut slab, pool.take());
                        let job = WorkerJob::Exec {
                            req_id,
                            req_slab,
                            writer: writer.clone(),
                        };
                        if let Err(mpsc::TrySendError::Full(rejected))
                        | Err(mpsc::TrySendError::Disconnected(rejected)) = task_tx.try_send(job)
                        {
                            if let WorkerJob::Exec { req_slab, .. } = rejected {
                                pool.give(req_slab);
                            }
                            if !write_err(
                                &writer,
                                req_id,
                                503,
                                "native ZAP worker queue full",
                                &mut err_scratch,
                            ) {
                                break;
                            }
                        }
                    }
                    Err(e) => {
                        if !write_err(
                            &writer,
                            req_id,
                            400,
                            &format!("invalid OP_EXEC_REQ: {e}"),
                            &mut err_scratch,
                        ) {
                            break;
                        }
                    }
                }
            }
            OP_SPAWN_REQ => {
                let argv_res = msg.root().text_list_at(8).and_then(|l| l.iter_valid());
                match argv_res {
                    Ok(iter) if iter.len() == 0 => {
                        if !write_err(
                            &writer,
                            req_id,
                            400,
                            "argv must not be empty",
                            &mut err_scratch,
                        ) {
                            break;
                        }
                    }
                    Ok(iter) => match backend.spawn_bg(iter) {
                        Ok(pid) => {
                            let resp = zap::encode_spawn_resp(req_id, pid);
                            if !write_stack(&writer, &resp) {
                                break;
                            }
                        }
                        Err(err) => {
                            if !write_err(&writer, req_id, 500, &err, &mut err_scratch) {
                                break;
                            }
                        }
                    },
                    Err(e) => {
                        if !write_err(
                            &writer,
                            req_id,
                            400,
                            &format!("invalid OP_SPAWN_REQ: {e}"),
                            &mut err_scratch,
                        ) {
                            break;
                        }
                    }
                }
            }
            OP_WAIT_REQ => {
                let nonblocking = msg.sub() != 0;
                let pid = msg.root().u32_at(8);
                let timeout_ms = msg.root().u32_at(12);
                let timeout = if timeout_ms > 0 {
                    Some(Duration::from_millis(timeout_ms as u64))
                } else {
                    None
                };
                if nonblocking {
                    match backend.wait_bg(pid, true, None, stop_flag) {
                        Ok(Some(code)) => {
                            let resp = zap::encode_wait_resp(req_id, pid, true, code);
                            if !write_stack(&writer, &resp) {
                                break;
                            }
                        }
                        Ok(None) => {
                            let resp = zap::encode_wait_resp(req_id, pid, false, 0);
                            if !write_stack(&writer, &resp) {
                                break;
                            }
                        }
                        Err(err) => {
                            if !write_err(&writer, req_id, 404, &err, &mut err_scratch) {
                                break;
                            }
                        }
                    }
                } else {
                    let job = WorkerJob::Wait {
                        req_id,
                        pid,
                        nonblocking: false,
                        timeout,
                        writer: writer.clone(),
                    };
                    if task_tx.try_send(job).is_err()
                        && !write_err(
                            &writer,
                            req_id,
                            503,
                            "native ZAP wait queue full",
                            &mut err_scratch,
                        )
                    {
                        break;
                    }
                }
            }
            OP_KILL_REQ => {
                let pid = msg.root().u32_at(8);
                match backend.kill_bg(pid) {
                    Ok(ok) => {
                        let resp = zap::encode_kill_resp(req_id, pid, ok);
                        if !write_stack(&writer, &resp) {
                            break;
                        }
                    }
                    Err(err) => {
                        if !write_err(&writer, req_id, 404, &err, &mut err_scratch) {
                            break;
                        }
                    }
                }
            }
            OP_PAUSE_REQ => match backend.pause_vm() {
                Ok(()) => {
                    if !write_stack(&writer, &zap::encode_ack_resp(req_id)) {
                        break;
                    }
                }
                Err(err) => {
                    if !write_err(&writer, req_id, 500, &err, &mut err_scratch) {
                        break;
                    }
                }
            },
            OP_RESUME_REQ => match backend.resume_vm() {
                Ok(()) => {
                    if !write_stack(&writer, &zap::encode_ack_resp(req_id)) {
                        break;
                    }
                }
                Err(err) => {
                    if !write_err(&writer, req_id, 500, &err, &mut err_scratch) {
                        break;
                    }
                }
            },
            OP_SNAPSHOT_REQ => match msg.root().text_at(8) {
                Ok(dir) if !dir.is_empty() => match backend.snapshot_vm(Path::new(dir)) {
                    Ok(()) => {
                        if !write_stack(&writer, &zap::encode_ack_resp(req_id)) {
                            break;
                        }
                    }
                    Err(err) => {
                        if !write_err(&writer, req_id, 500, &err, &mut err_scratch) {
                            break;
                        }
                    }
                },
                _ => {
                    if !write_err(
                        &writer,
                        req_id,
                        400,
                        "snapshot dir required",
                        &mut err_scratch,
                    ) {
                        break;
                    }
                }
            },
            OP_CHECKPOINT_REQ => match msg.root().text_at(8) {
                Ok(name) if !name.is_empty() => match backend.checkpoint_vm(name) {
                    Ok(()) => {
                        if !write_stack(&writer, &zap::encode_ack_resp(req_id)) {
                            break;
                        }
                    }
                    Err(err) => {
                        if !write_err(&writer, req_id, 500, &err, &mut err_scratch) {
                            break;
                        }
                    }
                },
                _ => {
                    if !write_err(
                        &writer,
                        req_id,
                        400,
                        "checkpoint name required",
                        &mut err_scratch,
                    ) {
                        break;
                    }
                }
            },
            OP_SHUTDOWN_REQ => {
                let _ = write_stack(&writer, &zap::encode_shutdown_resp(req_id));
                stop_flag.store(true, Ordering::Release);
                let _ = shutdown_tx.send(None);
                break;
            }
            other => {
                if !write_err(
                    &writer,
                    req_id,
                    404,
                    &format!("unknown native ZAP opcode 0x{other:02x}"),
                    &mut err_scratch,
                ) {
                    break;
                }
            }
        }
    }

    pool.give(slab);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use std::sync::Barrier;
    use vm_proto::zap::{
        OP_ACK_RESP, OP_ERR_RESP, OP_EXEC_RESP, OP_KILL_RESP, OP_PING_RESP, OP_SHUTDOWN_RESP,
        OP_SPAWN_RESP, OP_WAIT_RESP,
    };

    struct FakeBackend {
        healthy: AtomicBool,
        paused: AtomicBool,
        slow_gate: Option<Arc<(Barrier, Barrier)>>,
        spawn_exit: Mutex<Option<i32>>,
        spawn_cv: Condvar,
    }

    impl FakeBackend {
        fn new(slow_gate: Option<Arc<(Barrier, Barrier)>>) -> Self {
            Self {
                healthy: AtomicBool::new(true),
                paused: AtomicBool::new(false),
                slow_gate,
                spawn_exit: Mutex::new(None),
                spawn_cv: Condvar::new(),
            }
        }
    }

    impl ZapBackend for FakeBackend {
        fn ping_status(&self) -> (u8, u16) {
            if self.paused.load(Ordering::Acquire) {
                (VM_STATE_PAUSED, VM_CAP_CAN_RESUME)
            } else if self.healthy.load(Ordering::Acquire) {
                (VM_STATE_RUNNING, VM_CAP_HEALTHY | VM_CAP_CAN_PAUSE)
            } else {
                (VM_STATE_STOPPED, 0)
            }
        }

        fn exec_stream(
            &self,
            mut argv: ZapTextIter<'_>,
            stdout: &mut dyn Write,
            _stderr: &mut Vec<u8>,
        ) -> std::result::Result<i32, String> {
            let Some(first) = argv.next() else {
                return Err("empty argv".into());
            };
            if first == "slow" {
                if let Some(ref gates) = self.slow_gate {
                    gates.0.wait();
                    gates.1.wait();
                }
            }
            if first == "fail" {
                return Err("exec failed: boom".into());
            }
            stdout.write_all(first.as_bytes()).unwrap();
            for rest in argv {
                stdout.write_all(b" ").unwrap();
                stdout.write_all(rest.as_bytes()).unwrap();
            }
            Ok(0)
        }

        fn spawn_bg(&self, mut argv: ZapTextIter<'_>) -> std::result::Result<u32, String> {
            if argv.next().is_none() {
                return Err("empty spawn".into());
            }
            *self.spawn_exit.lock().unwrap() = None;
            Ok(77)
        }

        fn wait_bg(
            &self,
            pid: u32,
            nonblocking: bool,
            _timeout: Option<Duration>,
            stop: &AtomicBool,
        ) -> std::result::Result<Option<i32>, String> {
            if pid != 77 {
                return Err("no such pid".into());
            }
            let mut g = self.spawn_exit.lock().unwrap();
            if g.is_some() || nonblocking {
                return Ok(*g);
            }
            while g.is_none() && !stop.load(Ordering::Acquire) {
                let (ng, _) = self
                    .spawn_cv
                    .wait_timeout(g, Duration::from_millis(20))
                    .unwrap();
                g = ng;
            }
            Ok(*g)
        }

        fn kill_bg(&self, pid: u32) -> std::result::Result<bool, String> {
            if pid != 77 {
                return Err("no such pid".into());
            }
            *self.spawn_exit.lock().unwrap() = Some(143);
            self.spawn_cv.notify_all();
            Ok(true)
        }

        fn pause_vm(&self) -> std::result::Result<(), String> {
            self.paused.store(true, Ordering::Release);
            Ok(())
        }

        fn resume_vm(&self) -> std::result::Result<(), String> {
            self.paused.store(false, Ordering::Release);
            Ok(())
        }
    }

    #[test]
    fn persistent_stream_handles_zero_copy_ping_exec_spawn_wait_kill_pause_and_shutdown() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("vm.zap.sock");
        let backend = Arc::new(FakeBackend::new(None));
        let (tx, rx) = mpsc::channel();
        let srv = ZapControlServer::bind(sock.clone(), backend.clone(), tx).unwrap();

        let mode = std::fs::metadata(&sock).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let mut conn = UnixStream::connect(&sock).unwrap();
        let mut req_buf = Vec::new();
        let mut resp_buf = Vec::new();

        // 1. OP_PING_REQ -> 24B zero-copy OP_PING_RESP
        conn.write_all(&zap::encode_ping_req(11)).unwrap();
        assert!(zap::read_zap_into(&mut conn, MAX_CONTROL_SIZE, &mut resp_buf).unwrap());
        let ping = ZapMessage::parse(&resp_buf).unwrap();
        assert_eq!((ping.op(), ping.req_id()), (OP_PING_RESP, 11));
        assert_eq!(ping.sub(), VM_STATE_RUNNING);
        assert_ne!(ping.code() & VM_CAP_HEALTHY, 0);

        // 2. OP_EXEC_REQ -> zero-copy streamed OP_EXEC_RESP
        let argv = ["echo", "zero-copy-zap-v2"];
        zap::encode_argv_req_into(OP_EXEC_REQ, 12, argv.iter().copied(), &mut req_buf);
        conn.write_all(&req_buf).unwrap();
        assert!(zap::read_zap_into(&mut conn, MAX_CONTROL_SIZE, &mut resp_buf).unwrap());
        let exec = ZapMessage::parse(&resp_buf).unwrap();
        assert_eq!(
            (exec.op(), exec.sub(), exec.req_id()),
            (OP_EXEC_RESP, 1, 12)
        );
        assert_eq!(exec.root().i32_at(8), 0);
        assert_eq!(exec.root().bytes_at(16).unwrap(), b"echo zero-copy-zap-v2");
        assert!(exec.root().bytes_at(24).unwrap().is_empty());

        // 3. Empty argv -> OP_ERR_RESP (400)
        let empty: [&str; 0] = [];
        zap::encode_argv_req_into(OP_EXEC_REQ, 13, empty.iter().copied(), &mut req_buf);
        conn.write_all(&req_buf).unwrap();
        assert!(zap::read_zap_into(&mut conn, MAX_CONTROL_SIZE, &mut resp_buf).unwrap());
        let err = ZapMessage::parse(&resp_buf).unwrap();
        assert_eq!((err.op(), err.code(), err.req_id()), (OP_ERR_RESP, 400, 13));

        // 4. OP_SPAWN_REQ -> OP_WAIT_REQ (blocking on worker) + OP_KILL_REQ on same stream!
        let boot = ["/bin/sh", "-lc", "k3s server"];
        zap::encode_argv_req_into(OP_SPAWN_REQ, 14, boot.iter().copied(), &mut req_buf);
        conn.write_all(&req_buf).unwrap();
        assert!(zap::read_zap_into(&mut conn, MAX_CONTROL_SIZE, &mut resp_buf).unwrap());
        let sp = ZapMessage::parse(&resp_buf).unwrap();
        assert_eq!((sp.op(), sp.sub(), sp.req_id()), (OP_SPAWN_RESP, 1, 14));
        let pid = sp.root().u32_at(8);
        assert_eq!(pid, 77);

        // Start blocking wait (req_id=15), then send OP_KILL_REQ (req_id=16) over same socket!
        conn.write_all(&zap::encode_wait_req(15, pid, false, 0))
            .unwrap();
        conn.write_all(&zap::encode_kill_req(16, pid)).unwrap();

        let mut saw_kill = false;
        let mut saw_wait = false;
        for _ in 0..2 {
            assert!(zap::read_zap_into(&mut conn, MAX_CONTROL_SIZE, &mut resp_buf).unwrap());
            let m = ZapMessage::parse(&resp_buf).unwrap();
            match m.op() {
                OP_KILL_RESP => {
                    assert_eq!(m.req_id(), 16);
                    assert_eq!(m.sub(), 1);
                    saw_kill = true;
                }
                OP_WAIT_RESP => {
                    assert_eq!(m.req_id(), 15);
                    assert_eq!(m.sub(), 1);
                    assert_eq!(m.root().i32_at(12), 143);
                    saw_wait = true;
                }
                other => panic!("unexpected op 0x{other:02x}"),
            }
        }
        assert!(saw_kill && saw_wait);

        // 5. OP_PAUSE_REQ / OP_RESUME_REQ -> OP_ACK_RESP
        conn.write_all(&zap::encode_simple_req(OP_PAUSE_REQ, 17))
            .unwrap();
        assert!(zap::read_zap_into(&mut conn, MAX_CONTROL_SIZE, &mut resp_buf).unwrap());
        assert_eq!(ZapMessage::parse(&resp_buf).unwrap().op(), OP_ACK_RESP);

        conn.write_all(&zap::encode_simple_req(OP_RESUME_REQ, 18))
            .unwrap();
        assert!(zap::read_zap_into(&mut conn, MAX_CONTROL_SIZE, &mut resp_buf).unwrap());
        assert_eq!(ZapMessage::parse(&resp_buf).unwrap().op(), OP_ACK_RESP);

        // 6. OP_SHUTDOWN_REQ -> 24B OP_SHUTDOWN_RESP
        conn.write_all(&zap::encode_shutdown_req(19)).unwrap();
        assert!(zap::read_zap_into(&mut conn, MAX_CONTROL_SIZE, &mut resp_buf).unwrap());
        let shut = ZapMessage::parse(&resp_buf).unwrap();
        assert_eq!(
            (shut.op(), shut.sub(), shut.req_id()),
            (OP_SHUTDOWN_RESP, 1, 19)
        );
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), None);

        drop(conn);
        drop(srv);
        assert!(!sock.exists());
    }

    #[test]
    fn multiplexed_ping_answers_immediately_while_exec_runs_on_same_stream() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("vm.zap.sock");
        let gates = Arc::new((Barrier::new(2), Barrier::new(2)));
        let backend = Arc::new(FakeBackend::new(Some(gates.clone())));
        let (tx, _rx) = mpsc::channel();
        let _srv = ZapControlServer::bind(sock.clone(), backend, tx).unwrap();

        let mut conn = UnixStream::connect(&sock).unwrap();
        let mut req_buf = Vec::new();
        let mut resp_buf = Vec::new();

        let argv = ["slow", "work"];
        zap::encode_argv_req_into(OP_EXEC_REQ, 101, argv.iter().copied(), &mut req_buf);
        conn.write_all(&req_buf).unwrap();
        gates.0.wait();

        conn.write_all(&zap::encode_ping_req(102)).unwrap();
        assert!(zap::read_zap_into(&mut conn, MAX_CONTROL_SIZE, &mut resp_buf).unwrap());
        let m1 = ZapMessage::parse(&resp_buf).unwrap();
        assert_eq!((m1.op(), m1.req_id()), (OP_PING_RESP, 102));

        gates.1.wait();
        assert!(zap::read_zap_into(&mut conn, MAX_CONTROL_SIZE, &mut resp_buf).unwrap());
        let m2 = ZapMessage::parse(&resp_buf).unwrap();
        assert_eq!((m2.op(), m2.req_id()), (OP_EXEC_RESP, 101));
    }

    #[test]
    fn zero_copy_native_zap_v2_microbench_5k_roundtrips() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("vm.zap.sock");
        let backend = Arc::new(FakeBackend::new(None));
        let (tx, _rx) = mpsc::channel();
        let _srv = ZapControlServer::bind(sock.clone(), backend, tx).unwrap();

        let mut conn = UnixStream::connect(&sock).unwrap();
        let mut reader = BufReader::with_capacity(64 * 1024, conn.try_clone().unwrap());
        zap::ws_client_handshake(&mut reader, &mut conn, "localhost", "/zap", [0x5A; 16]).unwrap();
        let mut req_buf = Vec::with_capacity(128);
        let mut ws_scratch = Vec::with_capacity(160);
        let mut resp_buf = Vec::with_capacity(128);
        let mask = [0xA5, 0x5A, 0xC3, 0x3C];

        // Warmup over Binary WebSocket
        for i in 0..100u32 {
            zap::ws_write_client_bin(&mut conn, &zap::encode_ping_req(i), mask, &mut ws_scratch)
                .unwrap();
            assert!(matches!(
                zap::ws_read_zap_into(&mut reader, MAX_CONTROL_SIZE, &mut resp_buf).unwrap(),
                WsZapRead::Message
            ));
        }

        let iters = 5_000usize;
        let mut ping_ns = Vec::with_capacity(iters);
        let t_ping = Instant::now();
        for i in 0..iters {
            let t0 = Instant::now();
            zap::ws_write_client_bin(
                &mut conn,
                &zap::encode_ping_req(i as u32 + 1),
                mask,
                &mut ws_scratch,
            )
            .unwrap();
            assert!(matches!(
                zap::ws_read_zap_into(&mut reader, MAX_CONTROL_SIZE, &mut resp_buf).unwrap(),
                WsZapRead::Message
            ));
            let view = ZapMessage::parse(&resp_buf).unwrap();
            assert_eq!(view.op(), OP_PING_RESP);
            ping_ns.push(t0.elapsed().as_nanos() as u64);
        }
        let ping_s = t_ping.elapsed().as_secs_f64();
        ping_ns.sort_unstable();

        let argv = ["/bin/echo", "hello-zero-copy-zap-ws"];
        zap::encode_argv_req_into(OP_EXEC_REQ, 1, argv.iter().copied(), &mut req_buf);
        let mut exec_ns = Vec::with_capacity(iters);
        let t_exec = Instant::now();
        for i in 0..iters {
            let id = (i as u32) + 1;
            req_buf[20..24].copy_from_slice(&id.to_le_bytes());
            let t0 = Instant::now();
            zap::ws_write_client_bin(&mut conn, &req_buf, mask, &mut ws_scratch).unwrap();
            assert!(matches!(
                zap::ws_read_zap_into(&mut reader, MAX_CONTROL_SIZE, &mut resp_buf).unwrap(),
                WsZapRead::Message
            ));
            let view = ZapMessage::parse(&resp_buf).unwrap();
            assert_eq!(view.op(), OP_EXEC_RESP);
            assert_eq!(
                view.root().bytes_at(16).unwrap(),
                b"/bin/echo hello-zero-copy-zap-ws"
            );
            exec_ns.push(t0.elapsed().as_nanos() as u64);
        }
        let exec_s = t_exec.elapsed().as_secs_f64();
        exec_ns.sort_unstable();

        eprintln!(
            "BENCH_ZAP_WS_V2_PING iters={} p50={:.2}us p99={:.2}us rps={:.0}",
            iters,
            ping_ns[iters / 2] as f64 / 1000.0,
            ping_ns[iters * 99 / 100] as f64 / 1000.0,
            iters as f64 / ping_s
        );
        eprintln!(
            "BENCH_ZAP_WS_V2_EXEC iters={} p50={:.2}us p99={:.2}us rps={:.0}",
            iters,
            exec_ns[iters / 2] as f64 / 1000.0,
            exec_ns[iters * 99 / 100] as f64 / 1000.0,
            iters as f64 / exec_s
        );
    }
}
