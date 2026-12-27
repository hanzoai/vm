use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};

use crate::journal::ChunkJournal;
use crate::quasar::{CertifiedGeneration, FencingToken, QuasarAuthority, SuspendKind};
use crate::s3::S3ChunkStore;

pub const CHUNK_SIZE: usize = 64 * 1024; // 64KB
pub const DEFAULT_UPLOAD_CONCURRENCY: usize = 8;
pub const MAX_UPLOAD_CONCURRENCY: usize = 64;
/// Default upper bound on in-memory dirty chunks (1024 x 64 KiB = 64 MiB).
/// Past this bound, `write()` drains dirty chunks before admitting more.
pub const DEFAULT_MAX_DIRTY_CHUNKS: usize = 1024;

pub fn configured_upload_concurrency() -> usize {
    DEFAULT_UPLOAD_CONCURRENCY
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

    pub(crate) fn chunk_path(&self, hash: &str) -> PathBuf {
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

pub(crate) const ZERO_CHUNK_HASH: &str = "ZERO";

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

    /// Serialize index to binary format (used for atomic file save and S3 generations).
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(64 + self.hashes.len() * 12);
        self.write_to(&mut out)?;
        Ok(out)
    }

    fn write_to(&self, f: &mut impl Write) -> Result<()> {
        f.write_all(&self.disk_size.to_le_bytes())?;
        f.write_all(&(self.hashes.len() as u64).to_le_bytes())?;
        let parent_bytes = self.parent_path.as_deref().unwrap_or("").as_bytes();
        f.write_all(&(parent_bytes.len() as u32).to_le_bytes())?;
        f.write_all(parent_bytes)?;
        let fallback_bytes = self.fallback_path.as_deref().unwrap_or("").as_bytes();
        f.write_all(&(fallback_bytes.len() as u32).to_le_bytes())?;
        f.write_all(fallback_bytes)?;
        for hash in &self.hashes {
            let bytes = hash.as_bytes();
            f.write_all(&(bytes.len() as u32).to_le_bytes())?;
            f.write_all(bytes)?;
        }
        Ok(())
    }

    /// Deserialize an index from bytes previously produced by `to_bytes`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Self::read_from(&mut Cursor::new(bytes), bytes.len() as u64, "<memory>")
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
        self.write_to(&mut f)?;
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
        let file_len = file.metadata()?.len();
        let mut f = std::io::BufReader::with_capacity(CHUNK_SIZE, file);
        Self::read_from(&mut f, file_len, path)
    }

    fn read_from(f: &mut impl Read, total_len: u64, label: &str) -> Result<Self> {
        let mut buf8 = [0u8; 8];
        f.read_exact(&mut buf8)?;
        let disk_size = u64::from_le_bytes(buf8);
        f.read_exact(&mut buf8)?;
        let num_chunks = u64::from_le_bytes(buf8) as usize;

        let expected_chunks = disk_size.div_ceil(CHUNK_SIZE as u64) as usize;
        anyhow::ensure!(
            num_chunks == expected_chunks,
            "index {}: chunk count {} does not match disk_size {} (expected {})",
            label,
            num_chunks,
            disk_size,
            expected_chunks,
        );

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

        anyhow::ensure!(num_chunks as u64 <= total_len / 8, "truncated chunk index");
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

/// CAS-backed storage backend for NBD and direct in-process Linux virtio-blk.
pub struct CasBackend {
    store: Box<dyn ChunkStore>,
    index: RwLock<ChunkIndex>,
    /// Dirty chunks tagged with a monotonic write sequence so concurrent writes
    /// arriving while a flush is doing remote I/O are never dropped or blocked.
    dirty: RwLock<HashMap<usize, (u64, Vec<u8>)>>,
    write_seq: AtomicU64,
    max_concurrency: usize,
    max_dirty_chunks: usize,
    /// Optional crash-safe local WAL journal per disk (`hanzoai_vm-S3-DISKS.md`).
    journal: Option<Mutex<ChunkJournal>>,
    require_remote_on_flush: bool,
    /// Preserve the infallible constructors, but never serve an incomplete chain.
    parents: Result<Vec<ChunkIndex>>,
    /// Optional flat file for lazy ingestion at the bottom of the chain.
    fallback: Option<crate::backend::FlatFileBackend>,
    /// The index path we booted from (becomes the parent when saving a checkpoint).
    pub source_index_path: Option<String>,
}

impl CasBackend {
    pub fn new(store: Box<dyn ChunkStore>, index: ChunkIndex) -> Self {
        let parents = Self::load_parent_chain(&index, None);
        CasBackend {
            store,
            index: RwLock::new(index),
            dirty: RwLock::new(HashMap::new()),
            write_seq: AtomicU64::new(0),
            max_concurrency: configured_upload_concurrency(),
            max_dirty_chunks: DEFAULT_MAX_DIRTY_CHUNKS,
            journal: None,
            require_remote_on_flush: false,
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
            max_dirty_chunks: DEFAULT_MAX_DIRTY_CHUNKS,
            journal: None,
            require_remote_on_flush: false,
            parents,
            fallback: Some(fallback),
            source_index_path: None,
        }
    }

    pub fn with_concurrency(mut self, max_concurrency: usize) -> Self {
        self.max_concurrency = max_concurrency.clamp(1, MAX_UPLOAD_CONCURRENCY);
        self
    }

    pub fn with_max_dirty_chunks(mut self, max_dirty_chunks: usize) -> Self {
        self.max_dirty_chunks = max_dirty_chunks.max(1);
        self
    }

    /// Attach a crash-safe local WAL journal and replay any uncommitted records
    /// left by a prior crash or power cut.
    ///
    /// - When `require_remote_on_flush` is `false` (default): guest `flush()`
    ///   appends dirty chunks to the local journal with one `fdatasync` and
    ///   returns OK immediately; `sync_to_store()` / `publish_running_generation()`
    ///   upload chunks asynchronously or at generation publish time and trim the WAL.
    /// - When `require_remote_on_flush` is `true` (`required` mode): guest `flush()`
    ///   journals locally AND waits for `ChunkStore` (S3) confirmation.
    pub fn with_journal(mut self, path: &Path, require_remote_on_flush: bool) -> Result<Self> {
        let (journal, replayed) = ChunkJournal::open(path)?;
        let num_chunks = self.index.read().unwrap().num_chunks();
        let mut max_seq = journal.flushed_seq();
        {
            let mut dirty = self.dirty.write().unwrap();
            for rec in replayed {
                if rec.chunk_idx < num_chunks {
                    let mut chunk = rec.data;
                    chunk.resize(CHUNK_SIZE, 0);
                    dirty.insert(rec.chunk_idx, (rec.seq, chunk));
                    max_seq = max_seq.max(rec.seq);
                }
            }
        }
        self.write_seq.store(max_seq, Ordering::Release);
        self.journal = Some(Mutex::new(journal));
        self.require_remote_on_flush = require_remote_on_flush;
        Ok(self)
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

            // Enforce upper bound on dirty in-memory chunks before admitting new ones.
            let over_bound = {
                let dirty = self.dirty.read().unwrap();
                !dirty.contains_key(&chunk_idx) && dirty.len() >= self.max_dirty_chunks
            };
            if over_bound {
                self.sync_to_store()?;
            }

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

    /// Persist all unjournaled dirty chunks into the local WAL with one fdatasync.
    fn flush_to_journal(&self) -> std::io::Result<()> {
        let Some(ref journal_mutex) = self.journal else {
            return Ok(());
        };
        let mut journal = journal_mutex.lock().unwrap();
        let flushed_seq = journal.flushed_seq();
        let mut pending: Vec<(u64, usize, Vec<u8>)> = {
            let dirty = self.dirty.read().unwrap();
            dirty
                .iter()
                .filter(|(_, (seq, _))| *seq > flushed_seq)
                .map(|(&idx, (seq, data))| (*seq, idx, data.clone()))
                .collect()
        };
        if pending.is_empty() {
            return Ok(());
        }
        pending.sort_by_key(|(seq, _, _)| *seq);
        let refs: Vec<(u64, usize, &[u8])> = pending
            .iter()
            .map(|(seq, idx, data)| (*seq, *idx, data.as_slice()))
            .collect();
        journal.append_batch(&refs).map_err(std::io::Error::other)?;
        Ok(())
    }

    /// Guest `FLUSH` handler (`hanzoai_vm-S3-DISKS.md`):
    /// - With a local journal in default mode: appends unjournaled dirty chunks
    ///   in one batch + one `fdatasync`, then returns OK.
    /// - In `required` mode or without a journal: uploads dirty chunks to the
    ///   configured `ChunkStore` (S3) before returning OK.
    pub fn flush(&self) -> std::io::Result<()> {
        self.parents()?;
        if self.journal.is_some() {
            self.flush_to_journal()?;
            if !self.require_remote_on_flush {
                return Ok(());
            }
        }
        self.sync_to_store()
    }

    /// Upload dirty chunks to `self.store` with bounded concurrency without holding
    /// global locks across remote I/O, then trim the local WAL journal through the
    /// acknowledged sequence. Concurrent writes arriving mid-sync stay dirty.
    pub fn sync_to_store(&self) -> std::io::Result<()> {
        self.parents()?;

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
        let mut max_published_seq = 0u64;

        let remaining_for_trim: Vec<(u64, usize, Vec<u8>)> = {
            let mut dirty = self.dirty.write().unwrap();
            let mut index = self.index.write().unwrap();
            for (chunk_idx, seq, res) in outcomes {
                match res {
                    Ok(hash) => {
                        max_published_seq = max_published_seq.max(seq);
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
            if first_err.is_none() && self.journal.is_some() {
                dirty
                    .iter()
                    .map(|(&idx, (seq, data))| (*seq, idx, data.clone()))
                    .collect()
            } else {
                Vec::new()
            }
        };

        if let Some(msg) = first_err {
            return Err(std::io::Error::other(msg));
        }

        if let Some(ref journal_mutex) = self.journal {
            let mut journal = journal_mutex.lock().unwrap();
            journal
                .trim(max_published_seq, &remaining_for_trim)
                .map_err(std::io::Error::other)?;
        }
        Ok(())
    }

    /// Publish a running fenced generation to S3 (`hanzoai_vm-S3-DISKS.md` §2-3):
    /// 1. Verify our `FencingToken` is still the active round (deposed writer stops).
    /// 2. Upload dirty chunks to the store and trim the WAL.
    /// 3. Write the generation index conditionally with `If-None-Match: *`.
    /// 4. Certify the generation head under `authority` (enforcing monotonic round).
    pub fn publish_running_generation(
        &self,
        s3: &S3ChunkStore,
        token: &FencingToken,
        authority: &dyn QuasarAuthority,
    ) -> Result<CertifiedGeneration> {
        authority.verify_fencing(token)?;
        loop {
            self.sync_to_store().map_err(|e| anyhow::anyhow!(e))?;
            if self.dirty.read().unwrap().is_empty() {
                break;
            }
        }
        let (index_bytes, disk_root) = {
            let idx = self.index.read().unwrap();
            (idx.to_bytes()?, idx.disk_root())
        };
        let prev = authority.head(&token.owner, &token.workload_id)?;
        let generation = prev.as_ref().map_or(1, |c| c.generation + 1);
        let parent_manifest_digest = prev.map(|c| c.manifest_digest);
        let index_digest = blake3::hash(&index_bytes).to_hex().to_string();
        let gen_key = format!(
            "generations/{}/{}/g{generation:016}-{index_digest}.idx",
            token.owner, token.workload_id
        );
        // Conditional PUT (`If-None-Match: *`): never overwrite an existing generation index.
        let _ = s3.put_object_if_absent(&gen_key, &index_bytes)?;

        let cert = CertifiedGeneration {
            owner: token.owner.clone(),
            workload_id: token.workload_id.clone(),
            generation,
            round: token.round,
            manifest_digest: index_digest,
            parent_manifest_digest,
            disk_root,
            kind: SuspendKind::DiskOnly,
            holder_id: token.holder_id.clone(),
            credential_epoch: token.credential_epoch,
            certified_at_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        };
        authority.certify_generation(token, cert)
    }

    /// Publish a new local checkpoint after a successful store sync. The index
    /// covers the disk geometry. ZERO entries still inherit parent content.
    pub fn save_index(&self, path: &str) -> Result<()> {
        loop {
            self.sync_to_store().map_err(|e| anyhow::anyhow!(e))?;
            if self.dirty.read().unwrap().is_empty() {
                break;
            }
        }
        let mut index = self.index.write().unwrap();
        index.parent_path = self.source_index_path.clone();
        if index.fallback_path.is_none() {
            if let Some(ref fb) = self.fallback {
                index.fallback_path = Some(fb.path().to_string());
            }
        }
        index.save_to(path, false)
    }

    fn read_chunk(&self, chunk_idx: usize) -> std::io::Result<Vec<u8>> {
        let parents = self.parents()?;
        if let Some((_, data)) = self.dirty.read().unwrap().get(&chunk_idx) {
            return Ok(data.clone());
        }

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

        for parent in parents {
            let parent_hash = parent.get_hash(chunk_idx).unwrap_or(ZERO_CHUNK_HASH);
            if parent_hash != ZERO_CHUNK_HASH {
                return self.fetch_chunk(parent_hash, chunk_idx, parent.disk_size());
            }
        }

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
                return Ok(buf);
            }
        }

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
