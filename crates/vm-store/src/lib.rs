mod backend;
pub mod cas;
mod s3;
mod nbd;

pub use backend::FlatFileBackend;
pub use cas::{CasBackend, ChunkIndex, ChunkStore, LocalChunkStore};
pub use s3::{S3ChunkStore, S3Config, Tiered};
pub use nbd::NbdBackend;

#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::path::Path;
#[cfg(unix)]
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;
#[cfg(windows)]
use std::sync::Mutex;

use anyhow::{Context, Result};
use tracing::{debug, info, warn};

/// Handle to a running NBD server. Dropping it shuts the server down.
pub struct NbdHandle {
    socket_path: String,
    #[cfg(windows)]
    listen_addr: std::net::SocketAddr,
    shutdown: Option<std::sync::mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
    /// CAS backend reference for saving checkpoints. None for flat file mode.
    cas_backend: Option<Arc<CasBackend>>,
    /// Raw fd of the active client connection, or -1 if idle (Unix).
    #[cfg(unix)]
    active_fd: Arc<AtomicI32>,
    /// Active TCP stream on Windows so Drop can shut it down.
    #[cfg(windows)]
    active_stream: Arc<Mutex<Option<std::net::TcpStream>>>,
}

impl NbdHandle {
    /// NBD URI for VZNetworkBlockDeviceStorageDeviceAttachment.
    pub fn uri(&self) -> String {
        #[cfg(unix)]
        {
            format!("nbd+unix:///export?socket={}", self.socket_path)
        }
        #[cfg(windows)]
        {
            let _ = &self.socket_path;
            format!("nbd://{}/export", self.listen_addr)
        }
    }

    /// Save the current disk state as a checkpoint index. Only works with CAS backend.
    pub fn save_checkpoint(&self, index_path: &str) -> Result<()> {
        let backend = self
            .cas_backend
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("save_checkpoint requires CAS backend"))?;
        backend.save_index(index_path)
    }
}

impl Drop for NbdHandle {
    fn drop(&mut self) {
        // Flush CAS backend before shutdown
        if let Some(ref backend) = self.cas_backend {
            let _ = backend.flush();
        }
        // Signal the accept loop to stop
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        #[cfg(unix)]
        {
            // Interrupt any active client read by shutting down the socket
            let fd = self.active_fd.load(Ordering::Acquire);
            if fd >= 0 {
                unsafe {
                    libc::shutdown(fd, libc::SHUT_RDWR);
                }
            }
            // Unblock accept() with a dummy connection
            let _ = std::os::unix::net::UnixStream::connect(&self.socket_path);
        }
        #[cfg(windows)]
        {
            if let Ok(mut guard) = self.active_stream.lock() {
                if let Some(s) = guard.take() {
                    let _ = s.shutdown(std::net::Shutdown::Both);
                }
            }
            let _ = std::net::TcpStream::connect(self.listen_addr);
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

#[cfg(unix)]
fn start_nbd_with_backend(
    backend: Arc<dyn NbdBackend>,
    socket_path: &str,
    cas_backend: Option<Arc<CasBackend>>,
) -> Result<NbdHandle> {
    let _ = std::fs::remove_file(socket_path);
    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("failed to bind NBD socket: {}", socket_path))?;
    // Blocking accept — shutdown unblocks via dummy connect in Drop
    let (shutdown_tx, shutdown_rx) = std::sync::mpsc::channel::<()>();
    let socket_path_owned = socket_path.to_string();
    let active_fd = Arc::new(AtomicI32::new(-1));
    let active_fd_thread = active_fd.clone();

    let thread = std::thread::Builder::new()
        .name("vm-nbd".into())
        .spawn(move || {
            info!("NBD server listening on {}", socket_path_owned);
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if shutdown_rx.try_recv().is_ok() {
                            debug!("NBD server shutting down");
                            break;
                        }
                        use std::os::unix::io::AsRawFd;
                        let fd = stream.as_raw_fd();
                        active_fd_thread.store(fd, Ordering::Release);
                        info!("NBD client connected");
                        if let Err(e) = nbd::handle_client(stream, backend.clone()) {
                            warn!("NBD client session ended: {}", e);
                        }
                        active_fd_thread.store(-1, Ordering::Release);
                        debug!("NBD client disconnected, waiting for reconnect...");
                    }
                    Err(e) => {
                        if shutdown_rx.try_recv().is_ok() {
                            break;
                        }
                        warn!("NBD accept error: {}", e);
                    }
                }
            }
            info!("NBD server stopped");
        })?;

    Ok(NbdHandle {
        socket_path: socket_path.to_string(),
        shutdown: Some(shutdown_tx),
        thread: Some(thread),
        cas_backend,
        active_fd,
    })
}

#[cfg(windows)]
fn start_nbd_with_backend(
    backend: Arc<dyn NbdBackend>,
    socket_path: &str,
    cas_backend: Option<Arc<CasBackend>>,
) -> Result<NbdHandle> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .context("failed to bind local TCP NBD server")?;
    let listen_addr = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = std::sync::mpsc::channel::<()>();
    let active_stream: Arc<Mutex<Option<std::net::TcpStream>>> = Arc::new(Mutex::new(None));
    let active_stream_thread = active_stream.clone();

    let thread = std::thread::Builder::new()
        .name("vm-nbd".into())
        .spawn(move || {
            info!("NBD server listening on {}", listen_addr);
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if shutdown_rx.try_recv().is_ok() {
                            debug!("NBD server shutting down");
                            break;
                        }
                        if let Ok(cloned) = stream.try_clone() {
                            if let Ok(mut guard) = active_stream_thread.lock() {
                                *guard = Some(cloned);
                            }
                        }
                        info!("NBD client connected");
                        if let Err(e) = nbd::handle_client(stream, backend.clone()) {
                            warn!("NBD client session ended: {}", e);
                        }
                        if let Ok(mut guard) = active_stream_thread.lock() {
                            *guard = None;
                        }
                        debug!("NBD client disconnected, waiting for reconnect...");
                    }
                    Err(e) => {
                        if shutdown_rx.try_recv().is_ok() {
                            break;
                        }
                        warn!("NBD accept error: {}", e);
                    }
                }
            }
            info!("NBD server stopped");
        })?;

    Ok(NbdHandle {
        socket_path: socket_path.to_string(),
        listen_addr,
        shutdown: Some(shutdown_tx),
        thread: Some(thread),
        cas_backend,
        active_stream,
    })
}

/// Start an NBD server backed by the content-addressable chunk store.
/// Chunks are loaded lazily from the flat file on first access — no upfront ingestion.
pub fn start_cas_nbd_server(
    rootfs_path: &str,
    cas_dir: &str,
    index_path: &str,
    socket_path: &str,
    disk_size: u64,
) -> Result<NbdHandle> {
    // Local always. An archive in front of it only when this host has one
    // configured — a vm that never archives must not fail to start because
    // nobody set an endpoint, and a chunk is content-addressed either way.
    let local = Box::new(LocalChunkStore::open(cas_dir)?);
    let store: Box<dyn ChunkStore> = match S3ChunkStore::from_env() {
        Some(remote) => {
            info!("chunk archive configured; local cache in front of it");
            Box::new(Tiered::new(local, Box::new(remote)))
        }
        None => local,
    };

    let (index, fallback, source_idx) = if Path::new(index_path).exists() {
        info!("loading CAS index from {}", index_path);
        let idx = ChunkIndex::load(index_path)?;
        // If the index has a fallback_path, open it and validate disk_size
        let fb = idx
            .fallback_path
            .as_ref()
            .and_then(|p| FlatFileBackend::open(p).ok());
        if let Some(ref fb) = fb {
            anyhow::ensure!(
                fb.size() <= idx.disk_size(),
                "fallback file size ({}) exceeds index disk_size ({}); index may be corrupt",
                fb.size(),
                idx.disk_size(),
            );
        }
        (idx, fb, Some(index_path.to_string()))
    } else {
        // No index yet — create empty index with fallback to flat file for lazy ingestion
        let fb = FlatFileBackend::open(rootfs_path).with_context(|| {
            format!("failed to open rootfs for lazy ingestion: {}", rootfs_path)
        })?;
        let disk_size = fb.size();
        info!("CAS: lazy mode, {} MB rootfs", disk_size / (1024 * 1024));
        (ChunkIndex::new(disk_size), Some(fb), None)
    };

    let mut backend = if let Some(fb) = fallback {
        CasBackend::with_fallback(store, index, fb)
    } else {
        CasBackend::new(store, index)
    };
    backend.source_index_path = source_idx;
    if disk_size > 0 {
        backend.set_disk_size(disk_size);
    }
    let cas = Arc::new(backend);
    start_nbd_with_backend(cas.clone(), socket_path, Some(cas))
}
