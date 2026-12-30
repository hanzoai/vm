mod backend;
pub mod cache;
pub mod cas;
#[cfg(test)]
mod cas_tests;
pub mod gc;
pub mod journal;
mod nbd;
pub mod portable;
pub mod quasar;
mod s3;
#[cfg(test)]
mod s3_tests;

pub use backend::FlatFileBackend;
pub use cache::{CacheStats, CachingChunkStore, VerifiedChunkCache, DEFAULT_CACHE_BYTES};
pub use cas::{
    compute_disk_root, configured_upload_concurrency, CasBackend, ChunkIndex, ChunkStore,
    LocalChunkStore, DEFAULT_MAX_DIRTY_CHUNKS,
};
pub use gc::{
    collect_referenced_hashes, gc_local_chunks, gc_local_chunks_at, gc_s3_chunks, gc_s3_chunks_at,
    GcOptions, GcReport,
};
pub use journal::{ChunkJournal, JournalRecord};
pub use nbd::NbdBackend;
pub use portable::{
    publish_portable, restore_portable, seal_manifest, unseal_manifest, CompatSpec,
    ManifestBindings, PortableManifest, PortableStats, PublishRequest, RestoreRequest,
    RestoreResult, SealedManifestEnvelope, SealingKey,
};
pub use quasar::{
    CertifiedGeneration, FencingToken, HttpQuasarAuthority, InMemoryQuasarAuthority,
    QuasarAuthority, S3QuasarAuthority, SuspendKind,
};
pub use s3::{S3ChunkStore, S3Config, S3ObjectInfo, Tiered};

use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;

use anyhow::{Context, Result};
use tracing::{debug, info, warn};

/// Parse the archive policy even when the caller would otherwise choose a
/// direct disk. A required archive must never silently become a local clone.
pub fn archive_required() -> Result<bool> {
    parse_archive_mode(std::env::var_os("HANZO_VM_S3_WRITE_MODE").as_deref())
}

fn parse_archive_mode(mode: Option<&std::ffi::OsStr>) -> Result<bool> {
    match mode {
        None => Ok(false),
        Some(v) if v == "best-effort" => Ok(false),
        Some(v) if v == "required" => Ok(true),
        _ => anyhow::bail!("HANZO_VM_S3_WRITE_MODE must be best-effort or required"),
    }
}

/// Handle to a running NBD server. Dropping it shuts the server down.
pub struct NbdHandle {
    socket_path: String,
    shutdown: Option<std::sync::mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
    /// CAS backend reference for saving checkpoints. None for flat file mode.
    cas_backend: Option<Arc<CasBackend>>,
    /// Raw fd of the active client connection, or -1 if idle.
    /// Used by Drop to interrupt blocking reads via `libc::shutdown()`.
    active_fd: Arc<AtomicI32>,
}

impl NbdHandle {
    /// NBD URI for VZNetworkBlockDeviceStorageDeviceAttachment.
    pub fn uri(&self) -> String {
        format!("nbd+unix:///export?socket={}", self.socket_path)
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
        // Interrupt any active client read by shutting down the socket
        let fd = self.active_fd.load(Ordering::Acquire);
        if fd >= 0 {
            unsafe {
                libc::shutdown(fd, libc::SHUT_RDWR);
            }
        }
        // Unblock accept() with a dummy connection
        let _ = std::os::unix::net::UnixStream::connect(&self.socket_path);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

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
                        // No read timeout — shutdown interrupts via libc::shutdown()
                        // on the fd, which makes blocking reads return immediately.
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

/// Open an in-process `CasBackend` with verified-once LRU caching and optional
/// crash-safe local WAL journal. Shared by both macOS NBD and direct in-process
/// Linux `virtio-blk` / `vhost-user-blk` attachment (`hanzoai_vm-S3-DISKS.md` §4).
pub fn open_cas_backend(
    rootfs_path: &str,
    cas_dir: &str,
    index_path: &str,
    disk_size: u64,
    journal_path: Option<&Path>,
) -> Result<Arc<CasBackend>> {
    // Local always. An archive in front of it only when this host has one
    // configured — a vm that never archives must not fail to start because
    // nobody set an endpoint, and a chunk is content-addressed either way.
    let require_archive = archive_required()?;
    let local = Box::new(LocalChunkStore::open(cas_dir)?);
    let raw_store: Box<dyn ChunkStore> = match S3ChunkStore::from_env() {
        Some(remote) if require_archive => Box::new(Tiered::required(local, Box::new(remote))),
        Some(remote) => {
            info!("chunk archive configured; local cache in front of it");
            Box::new(Tiered::new(local, Box::new(remote)))
        }
        None if require_archive => anyhow::bail!("required chunk archive has no S3 endpoint"),
        None => local,
    };
    let store: Box<dyn ChunkStore> =
        Box::new(CachingChunkStore::new(raw_store, DEFAULT_CACHE_BYTES));

    let (index, fallback, source_idx) = if Path::new(index_path).try_exists()? {
        info!("loading CAS index from {}", index_path);
        let idx = ChunkIndex::load(index_path)?;
        let fb = idx
            .fallback_path
            .as_ref()
            .map(|p| {
                FlatFileBackend::open(p)
                    .with_context(|| format!("cannot open checkpoint backing file {p}"))
            })
            .transpose()?;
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
        anyhow::ensure!(
            rootfs_path != index_path,
            "checkpoint index missing: {index_path}"
        );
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
    backend.parents()?;
    backend.source_index_path = source_idx;
    if disk_size > 0 {
        backend.set_disk_size(disk_size);
    }
    if let Some(jpath) = journal_path {
        backend = backend.with_journal(jpath, require_archive)?;
    }
    Ok(Arc::new(backend))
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
    let cas = open_cas_backend(rootfs_path, cas_dir, index_path, disk_size, None)?;
    start_nbd_with_backend(cas.clone(), socket_path, Some(cas))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_policy_is_explicit_and_rejects_invalid_modes() {
        use std::ffi::OsStr;
        assert!(!parse_archive_mode(None).unwrap());
        assert!(!parse_archive_mode(Some(OsStr::new("best-effort"))).unwrap());
        assert!(parse_archive_mode(Some(OsStr::new("required"))).unwrap());
        assert!(parse_archive_mode(Some(OsStr::new("require"))).is_err());
    }

    #[test]
    fn missing_backing_file_fails_before_serving() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_str().unwrap();
        let path = format!("{dir}/missing.idx");
        let socket = format!("{dir}/nbd.sock");
        let mut index = ChunkIndex::new(4096);
        index.fallback_path = Some(format!("{dir}/missing.ext4"));
        index.save(&path).unwrap();
        let result = start_cas_nbd_server(&path, dir, &path, &socket, 0);
        assert!(result.is_err());
        assert!(!Path::new(&socket).exists());
    }
}
