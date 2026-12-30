//! Host-side Pure Native Binary ZAP v2 (`0x82`/`0x83`/`0x84`) client and warm-pool
//! `AF_VSOCK` dispatcher shared by `hanzo-vm` and `cloud/apps/git`.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::io::{self, Read, Write};
#[cfg(target_os = "linux")]
use std::net::TcpStream;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::protocol::{
    decode_op_response, decode_stream_frame, encode_op_request, encode_stream_frame,
    read_zap_frame, write_zap_frame, GitWorkerRequest, GitWorkerResponse, ZapMessageView,
    EDGE_FLAG_STREAMING, MSG_TYPE_OP_RESPONSE, MSG_TYPE_STREAM_FRAME, STREAM_CHUNK_SIZE,
    STREAM_FLAG_ARTIFACT, STREAM_FLAG_CANCEL, STREAM_FLAG_DATA, STREAM_FLAG_END,
};
#[cfg(target_os = "linux")]
use crate::vsock::linux_vsock;
#[cfg(unix)]
use crate::vsock::unix_socket;

static NEXT_STREAM_ID: AtomicU64 = AtomicU64::new(1);

/// Transport endpoint for a `git-worker` guest sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerEndpoint {
    #[cfg(target_os = "linux")]
    Vsock { cid: u32, port: u32 },
    #[cfg(unix)]
    Unix(PathBuf),
}

/// Active duplex connection to a `git-worker` sandbox.
pub enum WorkerConn {
    #[cfg(target_os = "linux")]
    Vsock(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl WorkerConn {
    /// Connect to a `git-worker` over `AF_VSOCK` (Linux) or Unix domain socket.
    pub fn connect(endpoint: &WorkerEndpoint, timeout: Duration) -> io::Result<Self> {
        match endpoint {
            #[cfg(target_os = "linux")]
            WorkerEndpoint::Vsock { cid, port } => {
                let stream = linux_vsock::connect_vsock(*cid, *port, timeout)?;
                let _ = stream.set_read_timeout(None);
                let _ = stream.set_write_timeout(None);
                Ok(Self::Vsock(stream))
            }
            #[cfg(unix)]
            WorkerEndpoint::Unix(path) => {
                let _ = timeout;
                let stream = unix_socket::connect_unix(path)?;
                Ok(Self::Unix(stream))
            }
        }
    }

    /// Execute one Git operation over this connection, streaming stdin and stdout zero-copy.
    pub fn execute<In, Out, Art>(
        &mut self,
        req: &GitWorkerRequest,
        stdin: Option<In>,
        stdout: Out,
        on_artifact: Art,
    ) -> io::Result<GitWorkerResponse>
    where
        In: Read + Send,
        Out: Write,
        Art: FnMut(&str, &[u8], bool) -> io::Result<()>,
    {
        match self {
            #[cfg(target_os = "linux")]
            Self::Vsock(stream) => {
                let mut writer = stream.try_clone()?;
                execute_on_streams(stream, &mut writer, req, stdin, stdout, on_artifact)
            }
            #[cfg(unix)]
            Self::Unix(stream) => {
                let mut writer = stream.try_clone()?;
                execute_on_streams(stream, &mut writer, req, stdin, stdout, on_artifact)
            }
        }
    }
}

/// Execute one ZAP v2 (`0x82`/`0x83`/`0x84`) Git operation on an arbitrary split duplex transport.
///
/// - Sends `0x82 OpRequest` carrying `GitWorkerRequest`.
/// - When `stdin` is `Some` (or `req.has_stdin()`), streams stdin chunks concurrently in
///   `0x84 StreamFrame`s terminated by `STREAM_FLAG_END`.
/// - Receives worker->host `0x84 StreamFrame`s, routing stdout bytes straight to `stdout`
///   and `STREAM_FLAG_ARTIFACT` chunks to `on_artifact(filename, bytes, is_eof)`.
/// - Returns the decoded final `0x83 OpResponse` (`GitWorkerResponse`).
pub fn execute_on_streams<R, W, In, Out, Art>(
    reader: &mut R,
    writer: &mut W,
    req: &GitWorkerRequest,
    stdin: Option<In>,
    mut stdout: Out,
    mut on_artifact: Art,
) -> io::Result<GitWorkerResponse>
where
    R: Read,
    W: Write + Send,
    In: Read + Send,
    Out: Write,
    Art: FnMut(&str, &[u8], bool) -> io::Result<()>,
{
    let stream_id = format!("gw-{}", NEXT_STREAM_ID.fetch_add(1, Ordering::Relaxed));
    let payload = req.encode()?;
    let send_stdin = req.has_stdin() || stdin.is_some();
    let edge_flags = if send_stdin { EDGE_FLAG_STREAMING } else { 0 };

    let op_frame = encode_op_request(edge_flags, req.op.as_op_id(), &stream_id, &[], &payload);
    let mut wbuf = Vec::with_capacity(op_frame.len() + 4);
    write_zap_frame(writer, &mut wbuf, &op_frame)?;

    let mut resp: Option<GitWorkerResponse> = None;
    let mut read_err: Option<io::Error> = None;
    let mut write_err: Option<io::Error> = None;

    std::thread::scope(|scope| {
        let stdin_task = if send_stdin {
            let sid = stream_id.clone();
            Some(scope.spawn(move || -> io::Result<()> {
                let mut swbuf = Vec::with_capacity(STREAM_CHUNK_SIZE + 128);
                let mut seq: u64 = 0;
                if let Some(mut src) = stdin {
                    let mut chunk = vec![0u8; STREAM_CHUNK_SIZE];
                    loop {
                        let n = src.read(&mut chunk)?;
                        if n == 0 {
                            break;
                        }
                        let sf = encode_stream_frame(&sid, seq, STREAM_FLAG_DATA, &chunk[..n]);
                        seq += 1;
                        write_zap_frame(writer, &mut swbuf, &sf)?;
                    }
                }
                let eof = encode_stream_frame(&sid, seq, STREAM_FLAG_END, &[]);
                write_zap_frame(writer, &mut swbuf, &eof)
            }))
        } else {
            None
        };

        let mut rbuf = Vec::with_capacity(STREAM_CHUNK_SIZE + 128);
        let art_prefix = format!("{stream_id}:");
        loop {
            match read_zap_frame(reader, &mut rbuf) {
                Ok(false) => {
                    read_err = Some(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "git-worker: connection closed before OpResponse",
                    ));
                    break;
                }
                Err(e) => {
                    read_err = Some(e);
                    break;
                }
                Ok(true) => {}
            }

            let msg = match ZapMessageView::parse(&rbuf) {
                Ok(m) => m,
                Err(e) => {
                    read_err = Some(e);
                    break;
                }
            };

            match msg.msg_type() {
                MSG_TYPE_STREAM_FRAME => {
                    let sf = match decode_stream_frame(&rbuf) {
                        Ok(f) => f,
                        Err(e) => {
                            read_err = Some(e);
                            break;
                        }
                    };
                    if sf.flags & STREAM_FLAG_CANCEL != 0 {
                        read_err = Some(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "git-worker: stream cancelled by worker",
                        ));
                        break;
                    }
                    if sf.flags & STREAM_FLAG_ARTIFACT != 0 {
                        let name = sf
                            .stream_id
                            .strip_prefix(&art_prefix)
                            .unwrap_or(sf.stream_id);
                        let is_eof = sf.flags & STREAM_FLAG_END != 0;
                        if let Err(e) = on_artifact(name, sf.data, is_eof) {
                            read_err = Some(e);
                            break;
                        }
                    } else if !sf.data.is_empty() {
                        if let Err(e) = stdout.write_all(sf.data) {
                            read_err = Some(e);
                            break;
                        }
                    }
                }
                MSG_TYPE_OP_RESPONSE => {
                    let op_resp = match decode_op_response(&rbuf) {
                        Ok(r) => r,
                        Err(e) => {
                            read_err = Some(e);
                            break;
                        }
                    };
                    match GitWorkerResponse::decode(op_resp.payload) {
                        Ok(r) => {
                            resp = Some(r);
                        }
                        Err(e) => {
                            read_err = Some(e);
                        }
                    }
                    break;
                }
                _ => {
                    read_err = Some(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "git-worker: unexpected ZAP message type",
                    ));
                    break;
                }
            }
        }

        if let Some(handle) = stdin_task {
            if let Ok(Err(e)) = handle.join() {
                write_err = Some(e);
            }
        }
    });

    if let Some(e) = read_err {
        return Err(e);
    }
    if let Some(e) = write_err {
        return Err(e);
    }
    stdout.flush()?;
    resp.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "git-worker: missing OpResponse",
        )
    })
}

// ---------------------------------------------------------------------------
// Host warm-pool vsock dispatcher (zero idle RAM by default; optional 0..N warm)
// ---------------------------------------------------------------------------

/// Factory hook for spawning and tearing down ephemeral `git-worker` microVMs.
pub trait WorkerFactory: Send + Sync {
    fn spawn(&self) -> io::Result<WorkerEndpoint>;
    fn destroy(&self, endpoint: &WorkerEndpoint);
}

/// Configuration for [`WarmPoolDispatcher`].
#[derive(Debug, Clone)]
pub struct WarmPoolConfig {
    /// Maximum idle warm workers retained (`0` = pure on-demand, zero idle RAM).
    pub max_idle: usize,
    /// Evict idle workers older than this duration.
    pub idle_ttl: Duration,
    /// `AF_VSOCK` connect timeout per dispatch attempt.
    pub connect_timeout: Duration,
}

impl Default for WarmPoolConfig {
    fn default() -> Self {
        Self {
            max_idle: 0,
            idle_ttl: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(2),
        }
    }
}

struct PooledWorker {
    endpoint: WorkerEndpoint,
    conn: Option<WorkerConn>,
    last_used: Instant,
}

/// Host-side warm-pool vsock dispatcher for on-demand `git-worker` sandboxes.
///
/// With `max_idle = 0` (default), zero microVMs remain resident when idle: each
/// dispatch boots an isolated worker, runs the ZAP v2 exchange over `AF_VSOCK`,
/// and destroys the sandbox immediately on completion. With `max_idle > 0`, healthy
/// persistent connections are reused up to `idle_ttl` and evicted cleanly on error.
pub struct WarmPoolDispatcher<F: WorkerFactory> {
    factory: Arc<F>,
    config: WarmPoolConfig,
    idle: Mutex<VecDeque<PooledWorker>>,
}

impl<F: WorkerFactory> WarmPoolDispatcher<F> {
    pub fn new(factory: F, config: WarmPoolConfig) -> Self {
        Self {
            factory: Arc::new(factory),
            config,
            idle: Mutex::new(VecDeque::new()),
        }
    }

    /// Number of currently warm idle workers in the pool.
    pub fn idle_count(&self) -> usize {
        self.idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Evict idle workers whose age exceeds `idle_ttl`, returning how many were destroyed.
    pub fn reap_expired(&self) -> usize {
        let now = Instant::now();
        let mut expired = Vec::new();
        {
            let mut guard = self
                .idle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while let Some(front) = guard.front() {
                if now.duration_since(front.last_used) >= self.config.idle_ttl {
                    if let Some(w) = guard.pop_front() {
                        expired.push(w);
                    }
                } else {
                    break;
                }
            }
        }
        let count = expired.len();
        for w in expired {
            drop(w.conn);
            self.factory.destroy(&w.endpoint);
        }
        count
    }

    /// Drain and destroy all warm idle workers immediately.
    pub fn drain_all(&self) {
        let drained: Vec<PooledWorker> = {
            let mut guard = self
                .idle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.drain(..).collect()
        };
        for w in drained {
            drop(w.conn);
            self.factory.destroy(&w.endpoint);
        }
    }

    /// Acquire a warm worker (or spawn a fresh one), execute `req` over ZAP v2,
    /// and return the worker to the pool if healthy and `max_idle > 0`, else destroy it.
    pub fn dispatch<In, Out, Art>(
        &self,
        req: &GitWorkerRequest,
        stdin: Option<In>,
        stdout: Out,
        on_artifact: Art,
    ) -> io::Result<GitWorkerResponse>
    where
        In: Read + Send,
        Out: Write,
        Art: FnMut(&str, &[u8], bool) -> io::Result<()>,
    {
        let _ = self.reap_expired();

        let (endpoint, mut conn) = self.acquire()?;
        let result = conn.execute(req, stdin, stdout, on_artifact);

        let keep_warm = result.is_ok() && !req.single_shot() && self.config.max_idle > 0;
        if keep_warm {
            self.release(endpoint, conn);
        } else {
            drop(conn);
            self.factory.destroy(&endpoint);
        }

        result
    }

    fn acquire(&self) -> io::Result<(WorkerEndpoint, WorkerConn)> {
        loop {
            let popped = {
                let mut guard = self
                    .idle
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.pop_back()
            };
            let Some(mut w) = popped else {
                break;
            };
            if Instant::now().duration_since(w.last_used) >= self.config.idle_ttl {
                drop(w.conn);
                self.factory.destroy(&w.endpoint);
                continue;
            }
            if let Some(conn) = w.conn.take() {
                return Ok((w.endpoint, conn));
            }
            match WorkerConn::connect(&w.endpoint, self.config.connect_timeout) {
                Ok(conn) => return Ok((w.endpoint, conn)),
                Err(_) => {
                    self.factory.destroy(&w.endpoint);
                }
            }
        }

        let endpoint = self.factory.spawn()?;
        match WorkerConn::connect(&endpoint, self.config.connect_timeout) {
            Ok(conn) => Ok((endpoint, conn)),
            Err(e) => {
                self.factory.destroy(&endpoint);
                Err(e)
            }
        }
    }

    fn release(&self, endpoint: WorkerEndpoint, conn: WorkerConn) {
        let evicted = {
            let mut guard = self
                .idle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.config.max_idle == 0 {
                Some(PooledWorker {
                    endpoint,
                    conn: Some(conn),
                    last_used: Instant::now(),
                })
            } else {
                let old = if guard.len() >= self.config.max_idle {
                    guard.pop_front()
                } else {
                    None
                };
                guard.push_back(PooledWorker {
                    endpoint,
                    conn: Some(conn),
                    last_used: Instant::now(),
                });
                old
            }
        };
        if let Some(w) = evicted {
            drop(w.conn);
            self.factory.destroy(&w.endpoint);
        }
    }
}

impl<F: WorkerFactory> Drop for WarmPoolDispatcher<F> {
    fn drop(&mut self) {
        self.drain_all();
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::exec::{serve_connection, WorkerConfig};
    use crate::protocol::{GitOp, REQ_FLAG_ADVERTISE_REFS, REQ_FLAG_STATELESS_RPC};
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn end_to_end_advertise_refs_over_unix_pair() {
        let (client_sock, server_sock) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            let mut r = server_sock.try_clone().unwrap();
            let mut w = server_sock;
            let cfg = WorkerConfig {
                single_shot: true,
                ..WorkerConfig::default()
            };
            serve_connection(&mut r, &mut w, &cfg).unwrap();
        });

        let mut conn = WorkerConn::Unix(client_sock);
        let req = GitWorkerRequest {
            op: GitOp::UploadPack,
            flags: REQ_FLAG_STATELESS_RPC | REQ_FLAG_ADVERTISE_REFS,
            repo_key: "hanzoai/vm".into(),
            refs_blob: Vec::new(),
            s3_endpoint: String::new(),
            pack_manifest: Vec::new(),
        };
        let mut stdout = Vec::new();
        let resp = conn
            .execute::<io::Empty, _, _>(&req, None, &mut stdout, |_, _, _| Ok(()))
            .unwrap();
        server.join().unwrap();

        assert_eq!(resp.exit_code, 0);
        assert!(resp.updated_refs.is_empty());
        assert!(resp.pack_artifacts.is_empty());
    }

    struct StubFactory {
        sock_path: PathBuf,
        spawns: Arc<AtomicUsize>,
        destroys: Arc<AtomicUsize>,
    }

    impl WorkerFactory for StubFactory {
        fn spawn(&self) -> io::Result<WorkerEndpoint> {
            self.spawns.fetch_add(1, Ordering::Relaxed);
            Ok(WorkerEndpoint::Unix(self.sock_path.clone()))
        }

        fn destroy(&self, _endpoint: &WorkerEndpoint) {
            self.destroys.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn warm_pool_reuses_and_drains_workers() {
        let sock_path =
            std::env::temp_dir().join(format!("git-worker-pool-test-{}.sock", std::process::id()));
        let listener = unix_socket::BoundUnixListener::bind(&sock_path).unwrap();
        let server = std::thread::spawn(move || {
            let stream = listener.accept().unwrap();
            let mut r = stream.try_clone().unwrap();
            let mut w = stream;
            serve_connection(&mut r, &mut w, &WorkerConfig::default()).unwrap();
        });

        let spawns = Arc::new(AtomicUsize::new(0));
        let destroys = Arc::new(AtomicUsize::new(0));
        let pool = WarmPoolDispatcher::new(
            StubFactory {
                sock_path,
                spawns: Arc::clone(&spawns),
                destroys: Arc::clone(&destroys),
            },
            WarmPoolConfig {
                max_idle: 1,
                idle_ttl: Duration::from_secs(60),
                connect_timeout: Duration::from_secs(2),
            },
        );

        let req = GitWorkerRequest {
            op: GitOp::UploadPack,
            flags: REQ_FLAG_STATELESS_RPC | REQ_FLAG_ADVERTISE_REFS,
            repo_key: "hanzoai/vm".into(),
            refs_blob: Vec::new(),
            s3_endpoint: String::new(),
            pack_manifest: Vec::new(),
        };

        for _ in 0..2 {
            let mut out = Vec::new();
            let resp = pool
                .dispatch::<io::Empty, _, _>(&req, None, &mut out, |_, _, _| Ok(()))
                .unwrap();
            assert_eq!(resp.exit_code, 0);
        }
        assert_eq!(spawns.load(Ordering::Relaxed), 1);
        assert_eq!(pool.idle_count(), 1);
        drop(pool);
        assert_eq!(destroys.load(Ordering::Relaxed), 1);
        server.join().unwrap();
    }
}
