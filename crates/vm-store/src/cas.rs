use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, RwLock};

use anyhow::{Context, Result};

pub const CHUNK_SIZE: usize = 64 * 1024; // 64KB
pub const DEFAULT_UPLOAD_CONCURRENCY: usize = 8;
pub const MAX_UPLOAD_CONCURRENCY: usize = 64;

pub fn configured_upload_concurrency() -> usize {
    std::env::var("HANZO_VM_S3_CONCURRENCY")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| n.clamp(1, MAX_UPLOAD_CONCURRENCY))
        .unwrap_or(DEFAULT_UPLOAD_CONCURRENCY)
}

/// Trait for content-addressable chunk storage backends.
/// Implement this for S3, SSH, or any other remote storage.
pub trait ChunkStore: Send + Sync {
    /// Store a chunk, returning its blake3 hash hex string.
    fn put(&self, data: &[u8]) -> Result<String>;
    /// Cache an existing backing-file chunk without requiring an archive write.
    fn cache(&self, data: &[u8]) -> Result<String> {
        self.put(data)
    }
    /// Verify length bound and BLAKE3 before returning bytes. None means absent.
    fn get(&self, hash: &str) -> Result<Option<Vec<u8>>>;
}

pub(crate) fn validate_hash(hash: &str) -> Result<()> {
    anyhow::ensure!(
        hash.len() == 64
            && hash
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "invalid chunk hash"
    );
    Ok(())
}

/// The final chunk may be short. Its expected length depends on the disk geometry.
pub(crate) fn read_verified(reader: impl Read, hash: &str) -> Result<Vec<u8>> {
    let mut data = Vec::with_capacity(CHUNK_SIZE + 1);
    reader
        .take((CHUNK_SIZE + 1) as u64)
        .read_to_end(&mut data)?;
    anyhow::ensure!(
        (1..=CHUNK_SIZE).contains(&data.len()),
        "invalid chunk length for {hash}"
    );
    anyhow::ensure!(
        blake3::hash(&data).to_hex().as_str() == hash,
        "chunk digest mismatch for {hash}"
    );
    Ok(data)
}

/// Local filesystem chunk store — chunks stored as files named by hash.
pub struct LocalChunkStore {
    chunks_dir: PathBuf,
}

impl LocalChunkStore {
    pub fn open(cas_dir: &str) -> Result<Self> {
        let chunks_dir = Path::new(cas_dir).join("chunks");
        fs::create_dir_all(&chunks_dir)
            .with_context(|| format!("failed to create chunks dir: {}", chunks_dir.display()))?;
        Ok(LocalChunkStore { chunks_dir })
    }

    fn chunk_path(&self, hash: &str) -> PathBuf {
        self.chunks_dir.join(hash)
    }
}

impl ChunkStore for LocalChunkStore {
    fn put(&self, data: &[u8]) -> Result<String> {
        anyhow::ensure!((1..=CHUNK_SIZE).contains(&data.len()), "invalid chunk size");
        let hash = blake3::hash(data);
        let hex = hash.to_hex().to_string();
        let path = self.chunk_path(&hex);
        // Never expose a partially written chunk to a concurrent reader or
        // leave a truncated file in the dedup path after a failed write.
        // Fsync both the chunk file and directory entry for crash durability.
        if self.get(&hex)?.is_none() {
            let mut tmp = tempfile::NamedTempFile::new_in(&self.chunks_dir)?;
            tmp.write_all(data)?;
            tmp.as_file().sync_all()?;
            match tmp.persist_noclobber(&path) {
                Ok(_) => {
                    fs::File::open(&self.chunks_dir)?.sync_all()?;
                }
                Err(err) => {
                    if err.error.kind() != std::io::ErrorKind::AlreadyExists {
                        return Err(err.error.into());
                    }
                    anyhow::ensure!(
                        self.get(&hex)?.is_some(),
                        "chunk disappeared during deduplication"
                    );
                }
            }
        }
        Ok(hex)
    }

    fn get(&self, hash: &str) -> Result<Option<Vec<u8>>> {
        validate_hash(hash)?;
        let path = self.chunk_path(hash);
        match fs::File::open(&path) {
            Ok(file) => read_verified(file, hash).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("failed to read chunk {}", hash)),
        }
    }
}

/// Index mapping chunk positions to hashes. One index per disk image / checkpoint.
/// ZERO entries mean "ask parent" — enables delta-only checkpoints.
pub struct ChunkIndex {
    hashes: Vec<String>,
    disk_size: u64,
    /// Path to parent index. On read, ZERO entries resolve through the parent chain.
    pub parent_path: Option<String>,
    /// Path to the flat rootfs file at the bottom of the chain (for lazy ingestion).
    pub fallback_path: Option<String>,
}

const ZERO_CHUNK_HASH: &str = "ZERO";

impl ChunkIndex {
    pub fn new(disk_size: u64) -> Self {
        let num_chunks = disk_size.div_ceil(CHUNK_SIZE as u64) as usize;
        ChunkIndex {
            hashes: vec![ZERO_CHUNK_HASH.to_string(); num_chunks],
            disk_size,
            parent_path: None,
            fallback_path: None,
        }
    }

    pub fn disk_size(&self) -> u64 {
        self.disk_size
    }

    pub fn num_chunks(&self) -> usize {
        self.hashes.len()
    }

    pub fn get_hash(&self, chunk_idx: usize) -> Option<&str> {
        self.hashes.get(chunk_idx).map(|s| s.as_str())
    }

    pub fn hashes(&self) -> &[String] {
        &self.hashes
    }

    /// Deterministic BLAKE3 root digest binding disk size and exact ordered chunk table.
    pub fn disk_root(&self) -> String {
        compute_disk_root(self.disk_size, &self.hashes)
    }

    pub fn set_hash(&mut self, chunk_idx: usize, hash: String) {
        if chunk_idx < self.hashes.len() {
            self.hashes[chunk_idx] = hash;
        }
    }

    /// Save index to a file.
    pub fn save(&self, path: &str) -> Result<()> {
        self.save_to(path, true)
    }

    fn save_to(&self, path: &str, replace: bool) -> Result<()> {
        let parent = Path::new(path)
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        let mut f = std::io::BufWriter::with_capacity(CHUNK_SIZE, tmp.as_file_mut());
        // Header: disk_size, num_chunks, parent_path, fallback_path
        f.write_all(&self.disk_size.to_le_bytes())?;
        f.write_all(&(self.hashes.len() as u64).to_le_bytes())?;
        let parent_bytes = self.parent_path.as_deref().unwrap_or("").as_bytes();
        f.write_all(&(parent_bytes.len() as u32).to_le_bytes())?;
        f.write_all(parent_bytes)?;
        let fallback_bytes = self.fallback_path.as_deref().unwrap_or("").as_bytes();
        f.write_all(&(fallback_bytes.len() as u32).to_le_bytes())?;
        f.write_all(fallback_bytes)?;
        // Chunk hashes
        for hash in &self.hashes {
            let bytes = hash.as_bytes();
            f.write_all(&(bytes.len() as u32).to_le_bytes())?;
            f.write_all(bytes)?;
        }
        f.flush()?;
        drop(f);
        tmp.as_file().sync_all()?;
        if replace {
            tmp.persist(path)?;
        } else {
            tmp.persist_noclobber(path)?;
        }
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    }

    /// Load index from a file.
    pub fn load(path: &str) -> Result<Self> {
        let file =
            fs::File::open(path).with_context(|| format!("failed to open index: {}", path))?;
        let mut f = std::io::BufReader::with_capacity(CHUNK_SIZE, file);
        let mut buf8 = [0u8; 8];
        f.read_exact(&mut buf8)?;
        let disk_size = u64::from_le_bytes(buf8);
        f.read_exact(&mut buf8)?;
        let num_chunks = u64::from_le_bytes(buf8) as usize;

        let expected_chunks = disk_size.div_ceil(CHUNK_SIZE as u64) as usize;
        anyhow::ensure!(
            num_chunks == expected_chunks,
            "index {}: chunk count {} does not match disk_size {} (expected {})",
            path,
            num_chunks,
            disk_size,
            expected_chunks,
        );

        // Parent path
        let mut buf4 = [0u8; 4];
        f.read_exact(&mut buf4)?;
        let parent_len = u32::from_le_bytes(buf4) as usize;
        anyhow::ensure!(parent_len <= 4096, "invalid parent path length");
        let parent_path = if parent_len > 0 {
            let mut parent_bytes = vec![0u8; parent_len];
            f.read_exact(&mut parent_bytes)?;
            Some(String::from_utf8(parent_bytes)?)
        } else {
            None
        };

        f.read_exact(&mut buf4)?;
        let fallback_len = u32::from_le_bytes(buf4) as usize;
        anyhow::ensure!(fallback_len <= 4096, "invalid fallback path length");
        let fallback_path = if fallback_len > 0 {
            let mut fallback_bytes = vec![0u8; fallback_len];
            f.read_exact(&mut fallback_bytes)?;
            Some(String::from_utf8(fallback_bytes)?)
        } else {
            None
        };

        anyhow::ensure!(
            num_chunks as u64 <= f.get_ref().metadata()?.len() / 8,
            "truncated chunk index"
        );
        let mut hashes = Vec::with_capacity(num_chunks);
        for _ in 0..num_chunks {
            f.read_exact(&mut buf4)?;
            let len = u32::from_le_bytes(buf4) as usize;
            anyhow::ensure!(
                len == ZERO_CHUNK_HASH.len() || len == 64,
                "invalid chunk hash length"
            );
            let mut hash_bytes = vec![0u8; len];
            f.read_exact(&mut hash_bytes)?;
            let hash = String::from_utf8(hash_bytes)?;
            if hash != ZERO_CHUNK_HASH {
                validate_hash(&hash)?;
            }
            hashes.push(hash);
        }

        Ok(ChunkIndex {
            hashes,
            disk_size,
            parent_path,
            fallback_path,
        })
    }

    /// Validate that the given backing store size does not exceed disk_size.
    /// The virtual disk may be larger than the flat file (sparse expansion is valid).
    pub fn check_size_against_backend(&self, backend_size: u64, label: &str) -> Result<()> {
        anyhow::ensure!(
            backend_size <= self.disk_size,
            "{} size ({}) exceeds index disk_size ({})",
            label,
            backend_size,
            self.disk_size,
        );
        Ok(())
    }
}

/// Compute a deterministic BLAKE3 root digest over disk geometry and every chunk hash.
pub fn compute_disk_root(disk_size: u64, hashes: &[String]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"hanzo-vm-disk-root-v1\0");
    hasher.update(&disk_size.to_le_bytes());
    hasher.update(&(hashes.len() as u64).to_le_bytes());
    for h in hashes {
        hasher.update(&(h.len() as u32).to_le_bytes());
        hasher.update(h.as_bytes());
    }
    hasher.finalize().to_hex().to_string()
}

/// CAS-backed storage backend for the NBD server.
pub struct CasBackend {
    store: Box<dyn ChunkStore>,
    index: RwLock<ChunkIndex>,
    /// Dirty chunks tagged with a monotonic write sequence so concurrent writes
    /// arriving while a flush is doing remote I/O are never dropped or blocked.
    dirty: RwLock<HashMap<usize, (u64, Vec<u8>)>>,
    write_seq: AtomicU64,
    max_concurrency: usize,
    /// Preserve the infallible constructors, but never serve an incomplete chain.
    parents: Result<Vec<ChunkIndex>>,
    /// Optional flat file for lazy ingestion at the bottom of the chain.
    fallback: Option<crate::backend::FlatFileBackend>,
    /// The index path we booted from (becomes the parent when saving a checkpoint).
    pub source_index_path: Option<String>,
}

impl CasBackend {
    pub fn new(store: Box<dyn ChunkStore>, index: ChunkIndex) -> Self {
        // Load the parent chain upfront (typically 0-3 levels)
        let parents = Self::load_parent_chain(&index, None);
        CasBackend {
            store,
            index: RwLock::new(index),
            dirty: RwLock::new(HashMap::new()),
            write_seq: AtomicU64::new(0),
            max_concurrency: configured_upload_concurrency(),
            parents,
            fallback: None,
            source_index_path: None,
        }
    }

    pub fn with_fallback(
        store: Box<dyn ChunkStore>,
        index: ChunkIndex,
        fallback: crate::backend::FlatFileBackend,
    ) -> Self {
        let parents = Self::load_parent_chain(&index, Some(&fallback));
        CasBackend {
            store,
            index: RwLock::new(index),
            dirty: RwLock::new(HashMap::new()),
            write_seq: AtomicU64::new(0),
            max_concurrency: configured_upload_concurrency(),
            parents,
            fallback: Some(fallback),
            source_index_path: None,
        }
    }

    pub fn with_concurrency(mut self, max_concurrency: usize) -> Self {
        self.max_concurrency = max_concurrency.clamp(1, MAX_UPLOAD_CONCURRENCY);
        self
    }

    pub fn dirty_count(&self) -> usize {
        self.dirty.read().unwrap().len()
    }

    fn load_parent_chain(
        index: &ChunkIndex,
        fallback: Option<&crate::FlatFileBackend>,
    ) -> Result<Vec<ChunkIndex>> {
        let mut chain = Vec::new();
        let mut seen = HashSet::new();
        let mut current = index;
        loop {
            if let Some(path) = &current.fallback_path {
                anyhow::ensure!(
                    fallback.map(|fb| fb.path()) == Some(path.as_str()),
                    "missing or inconsistent checkpoint backing file {path}"
                );
            }
            let Some(path) = &current.parent_path else {
                break;
            };
            anyhow::ensure!(
                seen.insert(path.clone()),
                "checkpoint parent cycle at {path}"
            );
            let parent = ChunkIndex::load(path)
                .with_context(|| format!("cannot load checkpoint parent {path}"))?;
            anyhow::ensure!(
                parent.disk_size() <= current.disk_size(),
                "parent disk exceeds child"
            );
            chain.push(parent);
            current = chain.last().unwrap();
        }
        Ok(chain)
    }

    pub(crate) fn parents(&self) -> std::io::Result<&[ChunkIndex]> {
        self.parents
            .as_deref()
            .map_err(|e| std::io::Error::other(format!("{e:#}")))
    }

    pub fn size(&self) -> u64 {
        self.index.read().unwrap().disk_size()
    }

    /// Extend the virtual disk size. The index grows to cover the new size;
    /// new chunks default to ZERO (sparse).
    pub fn set_disk_size(&mut self, new_size: u64) {
        let mut index = self.index.write().unwrap();
        if new_size > index.disk_size() {
            let new_num_chunks = new_size.div_ceil(CHUNK_SIZE as u64) as usize;
            while index.num_chunks() < new_num_chunks {
                index.hashes.push(ZERO_CHUNK_HASH.to_string());
            }
            index.disk_size = new_size;
        }
    }

    fn check_extent(&self, offset: u64, len: usize) -> std::io::Result<()> {
        if offset
            .checked_add(len as u64)
            .is_none_or(|end| end > self.size())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "request outside disk",
            ));
        }
        Ok(())
    }

    pub fn read(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.check_extent(offset, buf.len())?;
        let mut pos = 0usize;
        let mut file_offset = offset;

        while pos < buf.len() {
            let chunk_idx = (file_offset / CHUNK_SIZE as u64) as usize;
            let offset_in_chunk = (file_offset % CHUNK_SIZE as u64) as usize;
            let remaining_in_chunk = CHUNK_SIZE - offset_in_chunk;
            let to_read = remaining_in_chunk.min(buf.len() - pos);

            let chunk_data = self.read_chunk(chunk_idx)?;
            buf[pos..pos + to_read]
                .copy_from_slice(&chunk_data[offset_in_chunk..offset_in_chunk + to_read]);
            pos += to_read;
            file_offset += to_read as u64;
        }

        Ok(buf.len())
    }

    pub fn write(&self, offset: u64, data: &[u8]) -> std::io::Result<usize> {
        self.check_extent(offset, data.len())?;
        self.parents()?;
        let mut pos = 0usize;
        let mut file_offset = offset;

        while pos < data.len() {
            let chunk_idx = (file_offset / CHUNK_SIZE as u64) as usize;
            let offset_in_chunk = (file_offset % CHUNK_SIZE as u64) as usize;
            let remaining_in_chunk = CHUNK_SIZE - offset_in_chunk;
            let to_write = remaining_in_chunk.min(data.len() - pos);

            // An aligned complete overwrite needs no backing read or S3 GET.
            let chunk_data = if to_write == CHUNK_SIZE {
                data[pos..pos + to_write].to_vec()
            } else {
                let mut chunk = self.read_chunk(chunk_idx)?;
                chunk[offset_in_chunk..offset_in_chunk + to_write]
                    .copy_from_slice(&data[pos..pos + to_write]);
                chunk
            };

            let seq = self.write_seq.fetch_add(1, Ordering::AcqRel) + 1;
            self.dirty
                .write()
                .unwrap()
                .insert(chunk_idx, (seq, chunk_data));

            pos += to_write;
            file_offset += to_write as u64;
        }

        Ok(data.len())
    }

    /// Flush dirty chunks with bounded concurrency without holding global locks
    /// across remote I/O. Concurrent writes arriving mid-flush remain in `dirty`
    /// with a higher sequence number, and any failed chunk stays dirty for retry.
    pub fn flush(&self) -> std::io::Result<()> {
        self.parents()?;

        // Snapshot dirty entries under a brief read lock, then release all locks
        // before performing remote/store I/O.
        let snapshot: Vec<(usize, u64, Vec<u8>)> = {
            let dirty = self.dirty.read().unwrap();
            if dirty.is_empty() {
                return Ok(());
            }
            dirty
                .iter()
                .map(|(&idx, (seq, data))| (idx, *seq, data.clone()))
                .collect()
        };

        let workers = self.max_concurrency.min(snapshot.len()).max(1);
        let cursor = AtomicUsize::new(0);
        let outcomes: Mutex<Vec<(usize, u64, Result<String>)>> =
            Mutex::new(Vec::with_capacity(snapshot.len()));

        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| loop {
                    let pos = cursor.fetch_add(1, Ordering::Relaxed);
                    if pos >= snapshot.len() {
                        break;
                    }
                    let (chunk_idx, seq, ref data) = snapshot[pos];
                    let res = self.store.put(data);
                    outcomes.lock().unwrap().push((chunk_idx, seq, res));
                });
            }
        });

        let outcomes = outcomes.into_inner().unwrap();
        let mut first_err: Option<String> = None;

        // Apply acknowledged uploads under brief write locks. Never drop a chunk
        // whose sequence advanced due to a concurrent write, and never drop any
        // chunk whose store put failed.
        let mut dirty = self.dirty.write().unwrap();
        let mut index = self.index.write().unwrap();
        for (chunk_idx, seq, res) in outcomes {
            match res {
                Ok(hash) => {
                    let is_current = dirty
                        .get(&chunk_idx)
                        .is_some_and(|(cur_seq, _)| *cur_seq == seq);
                    if is_current {
                        dirty.remove(&chunk_idx);
                        index.set_hash(chunk_idx, hash);
                    }
                }
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err.to_string());
                    }
                }
            }
        }

        if let Some(msg) = first_err {
            return Err(std::io::Error::other(msg));
        }
        Ok(())
    }

    /// Publish a new local checkpoint after a successful flush. The index
    /// covers the disk geometry. ZERO entries still inherit parent content.
    pub fn save_index(&self, path: &str) -> Result<()> {
        loop {
            self.flush().map_err(|e| anyhow::anyhow!(e))?;
            if self.dirty.read().unwrap().is_empty() {
                break;
            }
        }
        let mut index = self.index.write().unwrap();
        index.parent_path = self.source_index_path.clone();
        // Propagate fallback path so the chain can always resolve to the flat file
        if index.fallback_path.is_none() {
            if let Some(ref fb) = self.fallback {
                index.fallback_path = Some(fb.path().to_string());
            }
        }
        index.save_to(path, false)
    }

    fn read_chunk(&self, chunk_idx: usize) -> std::io::Result<Vec<u8>> {
        let parents = self.parents()?;
        // 1. Check dirty map
        if let Some((_, data)) = self.dirty.read().unwrap().get(&chunk_idx) {
            return Ok(data.clone());
        }

        // 2. Check current index
        let (hash, disk_size) = {
            let index = self.index.read().unwrap();
            (
                index
                    .get_hash(chunk_idx)
                    .unwrap_or(ZERO_CHUNK_HASH)
                    .to_string(),
                index.disk_size(),
            )
        };
        if hash != ZERO_CHUNK_HASH {
            return self.fetch_chunk(&hash, chunk_idx, disk_size);
        }

        // 3. Walk parent chain
        for parent in parents {
            let parent_hash = parent.get_hash(chunk_idx).unwrap_or(ZERO_CHUNK_HASH);
            if parent_hash != ZERO_CHUNK_HASH {
                return self.fetch_chunk(parent_hash, chunk_idx, parent.disk_size());
            }
        }

        // 4. Fallback to flat file (lazy ingestion at the bottom of the chain)
        if let Some(ref fb) = self.fallback {
            let offset = chunk_idx as u64 * CHUNK_SIZE as u64;
            if offset < fb.size() {
                let read_len = CHUNK_SIZE.min((fb.size() - offset) as usize);
                let mut buf = vec![0u8; CHUNK_SIZE];
                if fb.read(offset, &mut buf[..read_len])? != read_len {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "short backing file read",
                    ));
                }

                // Rely on the backing file's page cache. A read must never
                // publish a cache-only reference into a future checkpoint.
                return Ok(buf);
            }
        }

        // 5. Truly zero
        Ok(vec![0u8; CHUNK_SIZE])
    }

    fn fetch_chunk(
        &self,
        hash: &str,
        chunk_idx: usize,
        disk_size: u64,
    ) -> std::io::Result<Vec<u8>> {
        let mut data = self
            .store
            .get(hash)
            .map_err(std::io::Error::other)?
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("missing chunk {hash}"),
                )
            })?;
        let offset = chunk_idx as u64 * CHUNK_SIZE as u64;
        let required = disk_size.saturating_sub(offset).min(CHUNK_SIZE as u64) as usize;
        // Older indexes can contain a short final chunk from a lazy flat file,
        // even when the virtual disk was subsequently expanded.
        let backing_tail = self
            .fallback
            .as_ref()
            .map(|fb| fb.size().saturating_sub(offset));
        if data.is_empty()
            || data.len() > CHUNK_SIZE
            || (data.len() != CHUNK_SIZE
                && data.len() != required
                && Some(data.len() as u64) != backing_tail)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid length for chunk {hash}"),
            ));
        }
        data.resize(CHUNK_SIZE, 0);
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_backing_never_becomes_a_checkpoint_dependency_on_the_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        fs::write(&root, b"base").unwrap();
        let local = LocalChunkStore::open(tmp.path().to_str().unwrap()).unwrap();
        let backing = crate::FlatFileBackend::open(root.to_str().unwrap()).unwrap();
        let backend = CasBackend::with_fallback(Box::new(local), ChunkIndex::new(4), backing);
        let mut buf = [0; 4];
        backend.read(0, &mut buf).unwrap();
        assert_eq!(&buf, b"base");
        assert_eq!(fs::read_dir(tmp.path().join("chunks")).unwrap().count(), 0);
        let dest = tmp.path().join("saved.idx");
        let path = dest.to_str().unwrap();
        backend.save_index(path).unwrap();
        assert_eq!(
            ChunkIndex::load(path).unwrap().get_hash(0),
            Some(ZERO_CHUNK_HASH)
        );
        backend.write(0, b"edit").unwrap();
        assert!(backend.save_index(path).is_err());
        assert_eq!(
            ChunkIndex::load(path).unwrap().get_hash(0),
            Some(ZERO_CHUNK_HASH)
        );
    }

    #[test]
    fn aligned_overwrite_skips_remote_fetch_but_partial_writes_require_it() {
        struct NoRemote;
        impl ChunkStore for NoRemote {
            fn put(&self, _: &[u8]) -> Result<String> {
                panic!("unexpected put")
            }
            fn get(&self, _: &str) -> Result<Option<Vec<u8>>> {
                anyhow::bail!("offline")
            }
        }
        let mut index = ChunkIndex::new(CHUNK_SIZE as u64);
        index.set_hash(0, "a".repeat(64));
        let backend = CasBackend::new(Box::new(NoRemote), index);
        assert!(backend.write(1, &[1]).is_err());
        backend.write(0, &vec![7; CHUNK_SIZE]).unwrap();
        let mut buf = [0; 8];
        backend.read(7, &mut buf).unwrap();
        assert_eq!(buf, [7; 8]);
    }

    #[test]
    fn verified_reads_reject_corruption_and_stop_after_one_extra_byte() {
        let hash = blake3::hash(b"abc").to_hex().to_string();
        assert!(read_verified(&b"abd"[..], &hash).is_err());
        let mut stream = std::io::repeat(1).take((CHUNK_SIZE * 2) as u64);
        assert!(read_verified(&mut stream, &hash).is_err());
        assert_eq!(stream.limit(), (CHUNK_SIZE - 1) as u64);
    }

    #[test]
    fn referenced_chunks_never_turn_into_sparse_holes() {
        let tmp = tempfile::tempdir().unwrap();
        let store = LocalChunkStore::open(tmp.path().to_str().unwrap()).unwrap();
        let hash = store.put(b"short").unwrap();
        let path = store.chunk_path(&hash);
        let mut index = ChunkIndex::new(CHUNK_SIZE as u64);
        index.set_hash(0, hash);
        let backend = CasBackend::new(Box::new(store), index);
        let mut buf = [0xff; 4];
        assert!(backend.read(u64::MAX, &mut buf).is_err());
        assert!(backend.write(CHUNK_SIZE as u64 - 1, &[1, 2]).is_err());
        assert!(backend.read(0, &mut buf).is_err()); // hash matches, wrong extent length
        fs::write(&path, vec![1; CHUNK_SIZE]).unwrap();
        assert!(backend.read(0, &mut buf).is_err()); // correct length, wrong digest
        fs::remove_file(path).unwrap();
        assert_eq!(
            backend.read(0, &mut buf).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        assert_eq!(buf, [0xff; 4]);
    }

    #[test]
    fn incomplete_or_cyclic_backing_chain_blocks_read_and_save() {
        let tmp = tempfile::tempdir().unwrap();
        let parent = tmp.path().join("parent.idx");
        let dst = tmp.path().join("child.idx");
        let mut index = ChunkIndex::new(CHUNK_SIZE as u64);
        index.parent_path = Some(parent.display().to_string());
        for cycle in [false, true] {
            if cycle {
                index.save(parent.to_str().unwrap()).unwrap();
            }
            let store = LocalChunkStore::open(tmp.path().to_str().unwrap()).unwrap();
            let mut child = ChunkIndex::new(CHUNK_SIZE as u64);
            child.parent_path = index.parent_path.clone();
            let backend = CasBackend::new(Box::new(store), child);
            assert!(backend.read(0, &mut [0]).is_err());
            assert!(backend.save_index(dst.to_str().unwrap()).is_err());
            assert!(!dst.exists());
        }
    }

    #[test]
    fn expanded_disk_preserves_a_short_backing_tail_but_rejects_truncation() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("backing");
        fs::write(&file, b"abc").unwrap();
        let store = LocalChunkStore::open(tmp.path().to_str().unwrap()).unwrap();
        let backing = crate::FlatFileBackend::open(file.to_str().unwrap()).unwrap();
        let mut index = ChunkIndex::new(CHUNK_SIZE as u64);
        index.set_hash(0, store.put(b"abc").unwrap());
        let backend = CasBackend::with_fallback(Box::new(store), index, backing);
        let mut buf = [0; 4];
        backend.read(0, &mut buf).unwrap();
        assert_eq!(&buf, b"abc\0");
        let store = LocalChunkStore::open(tmp.path().to_str().unwrap()).unwrap();
        let backing = crate::FlatFileBackend::open(file.to_str().unwrap()).unwrap();
        let backend = CasBackend::with_fallback(Box::new(store), ChunkIndex::new(4), backing);
        fs::write(&file, b"a").unwrap();
        assert_eq!(
            backend.read(0, &mut buf).unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn test_chunk_store_put_get() {
        let tmp = tempfile::tempdir().unwrap();
        let store = LocalChunkStore::open(tmp.path().to_str().unwrap()).unwrap();

        let data = b"hello world";
        let hash = store.put(data).unwrap();
        let retrieved = store.get(&hash).unwrap().unwrap();
        assert_eq!(retrieved, data);
    }

    #[test]
    fn test_chunk_store_dedup() {
        let tmp = tempfile::tempdir().unwrap();
        let store = LocalChunkStore::open(tmp.path().to_str().unwrap()).unwrap();

        let data = b"same content";
        let h1 = store.put(data).unwrap();
        let h2 = store.put(data).unwrap();
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_index_save_load() {
        let tmp = tempfile::tempdir().unwrap();
        let idx_path = tmp.path().join("test.idx");

        let mut index = ChunkIndex::new(1024 * 1024);
        let a = blake3::hash(b"a").to_hex().to_string();
        let b = blake3::hash(b"b").to_hex().to_string();
        index.set_hash(0, a.clone());
        index.set_hash(5, b.clone());
        index.save(idx_path.to_str().unwrap()).unwrap();

        let loaded = ChunkIndex::load(idx_path.to_str().unwrap()).unwrap();
        assert_eq!(loaded.disk_size(), 1024 * 1024);
        assert_eq!(loaded.get_hash(0).unwrap(), a);
        assert_eq!(loaded.get_hash(5).unwrap(), b);
        assert_eq!(loaded.get_hash(1).unwrap(), ZERO_CHUNK_HASH);
    }

    #[test]
    fn test_cas_backend_read_write() {
        let tmp = tempfile::tempdir().unwrap();
        let store = LocalChunkStore::open(tmp.path().to_str().unwrap()).unwrap();
        let index = ChunkIndex::new(256 * 1024); // 256KB = 4 chunks
        let backend = CasBackend::new(Box::new(store), index);

        // Write some data
        let data = b"hello from CAS";
        backend.write(100, data).unwrap();

        // Read it back
        let mut buf = vec![0u8; data.len()];
        backend.read(100, &mut buf).unwrap();
        assert_eq!(&buf, data);

        // Flush and read again (now from chunk store, not dirty map)
        backend.flush().unwrap();
        let mut buf2 = vec![0u8; data.len()];
        backend.read(100, &mut buf2).unwrap();
        assert_eq!(&buf2, data);
    }

    #[test]
    fn test_cas_backend_cross_chunk_write() {
        let tmp = tempfile::tempdir().unwrap();
        let store = LocalChunkStore::open(tmp.path().to_str().unwrap()).unwrap();
        let index = ChunkIndex::new(256 * 1024);
        let backend = CasBackend::new(Box::new(store), index);

        // Write across chunk boundary (chunk 0 ends at 65536)
        let offset = CHUNK_SIZE as u64 - 4;
        let data = b"crosschunk";
        backend.write(offset, data).unwrap();

        let mut buf = vec![0u8; data.len()];
        backend.read(offset, &mut buf).unwrap();
        assert_eq!(&buf, data);
    }

    #[test]
    fn test_load_rejects_mismatched_chunk_count() {
        let tmp = tempfile::tempdir().unwrap();
        let idx_path = tmp.path().join("bad.idx");

        // Write an index with disk_size=64KB (1 chunk) but num_chunks=100
        let mut f = fs::File::create(&idx_path).unwrap();
        f.write_all(&(CHUNK_SIZE as u64).to_le_bytes()).unwrap(); // disk_size
        f.write_all(&100u64.to_le_bytes()).unwrap(); // num_chunks (should be 1)
        f.write_all(&0u32.to_le_bytes()).unwrap(); // parent_path len
        f.write_all(&0u32.to_le_bytes()).unwrap(); // fallback_path len
        drop(f);

        match ChunkIndex::load(idx_path.to_str().unwrap()) {
            Err(e) => assert!(e.to_string().contains("chunk count")),
            Ok(_) => panic!("expected load to fail for mismatched chunk count"),
        }
    }

    #[test]
    fn test_check_size_against_backend() {
        let index = ChunkIndex::new(4 * 1024 * 1024); // 4MB virtual disk

        // flat file == virtual disk: ok
        assert!(index
            .check_size_against_backend(4 * 1024 * 1024, "test")
            .is_ok());
        // flat file < virtual disk: ok (sparse expansion — the normal case)
        assert!(index
            .check_size_against_backend(1024 * 1024, "test")
            .is_ok());
        // flat file > virtual disk: corrupt — must fail
        match index.check_size_against_backend(8 * 1024 * 1024, "test") {
            Err(e) => assert!(e.to_string().contains("exceeds")),
            Ok(_) => panic!("expected size check to fail when flat file exceeds virtual disk"),
        }
    }

    #[test]
    fn concurrent_flush_releases_locks_bounds_parallelism_and_preserves_concurrent_writes() {
        use std::sync::{Arc, Barrier};
        use std::time::Duration;

        struct BoundedSlowStore {
            local: LocalChunkStore,
            in_flight: AtomicUsize,
            max_seen: AtomicUsize,
            barrier: Option<Arc<Barrier>>,
            delay: Duration,
        }

        impl ChunkStore for BoundedSlowStore {
            fn put(&self, data: &[u8]) -> Result<String> {
                let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                self.max_seen.fetch_max(cur, Ordering::SeqCst);
                if let Some(ref b) = self.barrier {
                    // Only synchronize on the first wave to test lock-free concurrent write.
                    if cur == 1 {
                        b.wait();
                    }
                }
                std::thread::sleep(self.delay);
                let res = self.local.put(data);
                self.in_flight.fetch_sub(1, Ordering::SeqCst);
                res
            }

            fn get(&self, hash: &str) -> Result<Option<Vec<u8>>> {
                self.local.get(hash)
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let store = Arc::new(BoundedSlowStore {
            local: LocalChunkStore::open(tmp.path().to_str().unwrap()).unwrap(),
            in_flight: AtomicUsize::new(0),
            max_seen: AtomicUsize::new(0),
            barrier: None,
            delay: Duration::from_millis(15),
        });

        struct ArcStore(Arc<BoundedSlowStore>);
        impl ChunkStore for ArcStore {
            fn put(&self, data: &[u8]) -> Result<String> {
                self.0.put(data)
            }
            fn get(&self, hash: &str) -> Result<Option<Vec<u8>>> {
                self.0.get(hash)
            }
        }

        let num_chunks = 12usize;
        let backend = Arc::new(
            CasBackend::new(
                Box::new(ArcStore(store.clone())),
                ChunkIndex::new((num_chunks * CHUNK_SIZE) as u64),
            )
            .with_concurrency(4),
        );

        for i in 0..num_chunks {
            backend
                .write((i * CHUNK_SIZE) as u64, &[i as u8; 16])
                .unwrap();
        }

        // Launch flush in a thread and perform a concurrent write to chunk 0 while flush is in flight.
        let b_flush = backend.clone();
        let handle = std::thread::spawn(move || b_flush.flush());
        // Wait until at least one upload is in flight so we prove write() is not blocked by global lock.
        while store.in_flight.load(Ordering::SeqCst) == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        backend.write(0, b"CONCURRENT-WRITE").unwrap();
        handle.join().unwrap().unwrap();

        // Bound respected: never exceeded 4 concurrent uploads, and actually used concurrency (>1).
        let peak = store.max_seen.load(Ordering::SeqCst);
        assert!(
            (2..=4).contains(&peak),
            "expected bounded concurrency in 2..=4, got {peak}"
        );

        // Concurrent write to chunk 0 was preserved (not clobbered by in-flight flush of older data).
        let mut check = [0u8; 16];
        backend.read(0, &mut check).unwrap();
        assert_eq!(&check, b"CONCURRENT-WRITE");

        // Final save_index flushes any remaining concurrent write cleanly.
        let idx_path = tmp.path().join("concurrent.idx");
        backend.save_index(idx_path.to_str().unwrap()).unwrap();
        assert_eq!(backend.dirty_count(), 0);
        let reloaded = CasBackend::new(
            Box::new(LocalChunkStore::open(tmp.path().to_str().unwrap()).unwrap()),
            ChunkIndex::load(idx_path.to_str().unwrap()).unwrap(),
        );
        let mut persisted = [0u8; 16];
        reloaded.read(0, &mut persisted).unwrap();
        assert_eq!(&persisted, b"CONCURRENT-WRITE");
    }

    #[test]
    fn partial_out_of_order_failure_preserves_unacknowledged_chunks_for_retry() {
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;

        struct FlakyStore {
            local: LocalChunkStore,
            fail_marker: u8,
            failing: Arc<AtomicBool>,
        }
        impl ChunkStore for FlakyStore {
            fn put(&self, data: &[u8]) -> Result<String> {
                if self.failing.load(Ordering::SeqCst) && data[0] == self.fail_marker {
                    anyhow::bail!("simulated remote failure for chunk");
                }
                self.local.put(data)
            }
            fn get(&self, hash: &str) -> Result<Option<Vec<u8>>> {
                self.local.get(hash)
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let failing = Arc::new(AtomicBool::new(true));
        let store = FlakyStore {
            local: LocalChunkStore::open(tmp.path().to_str().unwrap()).unwrap(),
            fail_marker: 3,
            failing: failing.clone(),
        };
        let backend = CasBackend::new(Box::new(store), ChunkIndex::new((6 * CHUNK_SIZE) as u64))
            .with_concurrency(4);
        for i in 0..6u8 {
            backend
                .write((i as usize * CHUNK_SIZE) as u64, &[i; 32])
                .unwrap();
        }
        // First flush fails on chunk 3, leaving chunk 3 dirty while acknowledged chunks persist.
        assert!(backend.flush().is_err());
        assert_eq!(backend.dirty_count(), 1);
        let mut buf = [0u8; 32];
        backend.read((3 * CHUNK_SIZE) as u64, &mut buf).unwrap();
        assert_eq!(buf, [3u8; 32]);

        // Recover remote store and retry save_index.
        failing.store(false, Ordering::SeqCst);
        let idx = tmp.path().join("retried.idx");
        backend.save_index(idx.to_str().unwrap()).unwrap();
        assert_eq!(backend.dirty_count(), 0);
        let loaded = ChunkIndex::load(idx.to_str().unwrap()).unwrap();
        assert!(!loaded.disk_root().is_empty());
        let restored = CasBackend::new(
            Box::new(LocalChunkStore::open(tmp.path().to_str().unwrap()).unwrap()),
            loaded,
        );
        for i in 0..6u8 {
            restored
                .read((i as usize * CHUNK_SIZE) as u64, &mut buf)
                .unwrap();
            assert_eq!(buf, [i; 32]);
        }
    }
}
