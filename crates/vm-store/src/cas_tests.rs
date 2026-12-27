use std::fs;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;

use crate::cas::{
    read_verified, CasBackend, ChunkIndex, ChunkStore, LocalChunkStore, CHUNK_SIZE, ZERO_CHUNK_HASH,
};
use crate::quasar::{InMemoryQuasarAuthority, QuasarAuthority};
use crate::s3::{S3ChunkStore, S3Config};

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
    assert!(backend.read(0, &mut buf).is_err());
    fs::write(&path, vec![1; CHUNK_SIZE]).unwrap();
    assert!(backend.read(0, &mut buf).is_err());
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

    let roundtrip = ChunkIndex::from_bytes(&loaded.to_bytes().unwrap()).unwrap();
    assert_eq!(roundtrip.disk_root(), loaded.disk_root());
}

#[test]
fn test_cas_backend_read_write() {
    let tmp = tempfile::tempdir().unwrap();
    let store = LocalChunkStore::open(tmp.path().to_str().unwrap()).unwrap();
    let index = ChunkIndex::new(256 * 1024);
    let backend = CasBackend::new(Box::new(store), index);

    let data = b"hello from CAS";
    backend.write(100, data).unwrap();

    let mut buf = vec![0u8; data.len()];
    backend.read(100, &mut buf).unwrap();
    assert_eq!(&buf, data);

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

    let mut f = fs::File::create(&idx_path).unwrap();
    f.write_all(&(CHUNK_SIZE as u64).to_le_bytes()).unwrap();
    f.write_all(&100u64.to_le_bytes()).unwrap();
    f.write_all(&0u32.to_le_bytes()).unwrap();
    f.write_all(&0u32.to_le_bytes()).unwrap();
    drop(f);

    match ChunkIndex::load(idx_path.to_str().unwrap()) {
        Err(e) => assert!(e.to_string().contains("chunk count")),
        Ok(_) => panic!("expected load to fail for mismatched chunk count"),
    }
}

#[test]
fn test_check_size_against_backend() {
    let index = ChunkIndex::new(4 * 1024 * 1024);
    assert!(index
        .check_size_against_backend(4 * 1024 * 1024, "test")
        .is_ok());
    assert!(index
        .check_size_against_backend(1024 * 1024, "test")
        .is_ok());
    match index.check_size_against_backend(8 * 1024 * 1024, "test") {
        Err(e) => assert!(e.to_string().contains("exceeds")),
        Ok(_) => panic!("expected size check to fail when flat file exceeds virtual disk"),
    }
}

#[test]
fn concurrent_flush_releases_locks_bounds_parallelism_and_preserves_concurrent_writes() {
    struct BoundedSlowStore {
        local: LocalChunkStore,
        in_flight: AtomicUsize,
        max_seen: AtomicUsize,
        delay: Duration,
    }

    impl ChunkStore for BoundedSlowStore {
        fn put(&self, data: &[u8]) -> Result<String> {
            let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_seen.fetch_max(cur, Ordering::SeqCst);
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

    let b_flush = backend.clone();
    let handle = std::thread::spawn(move || b_flush.flush());
    while store.in_flight.load(Ordering::SeqCst) == 0 {
        std::thread::sleep(Duration::from_millis(1));
    }
    backend.write(0, b"CONCURRENT-WRITE").unwrap();
    handle.join().unwrap().unwrap();

    let peak = store.max_seen.load(Ordering::SeqCst);
    assert!(
        (2..=4).contains(&peak),
        "expected bounded concurrency in 2..=4, got {peak}"
    );

    let mut check = [0u8; 16];
    backend.read(0, &mut check).unwrap();
    assert_eq!(&check, b"CONCURRENT-WRITE");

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
    assert!(backend.flush().is_err());
    assert_eq!(backend.dirty_count(), 1);
    let mut buf = [0u8; 32];
    backend.read((3 * CHUNK_SIZE) as u64, &mut buf).unwrap();
    assert_eq!(buf, [3u8; 32]);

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

#[test]
fn journaled_flush_survives_abrupt_crash_and_trims_after_sync() {
    let tmp = tempfile::tempdir().unwrap();
    let wal_path = tmp.path().join("disk.wal");

    // Simulate S3 being offline in best-effort mode: FLUSH commits to local WAL
    // and returns OK, then the process crashes before any checkpoint is saved.
    {
        struct OfflineStore;
        impl ChunkStore for OfflineStore {
            fn put(&self, _: &[u8]) -> Result<String> {
                anyhow::bail!("S3 offline")
            }
            fn get(&self, _: &str) -> Result<Option<Vec<u8>>> {
                Ok(None)
            }
        }
        let backend = CasBackend::new(
            Box::new(OfflineStore),
            ChunkIndex::new((4 * CHUNK_SIZE) as u64),
        )
        .with_journal(&wal_path, false)
        .unwrap();
        backend.write(0, b"survives-power-cut").unwrap();
        backend
            .write(CHUNK_SIZE as u64 + 128, b"second-block")
            .unwrap();
        // Local-confirmed flush succeeds even while S3 is down.
        backend.flush().unwrap();
        assert_eq!(backend.dirty_count(), 2);
        // Drop without save_index to simulate abrupt crash / power cut.
    }

    // Reopen with journal on restart: every flushed write is replayed intact!
    let local = LocalChunkStore::open(tmp.path().to_str().unwrap()).unwrap();
    let recovered = CasBackend::new(Box::new(local), ChunkIndex::new((4 * CHUNK_SIZE) as u64))
        .with_journal(&wal_path, false)
        .unwrap();
    assert_eq!(recovered.dirty_count(), 2);
    let mut b1 = [0u8; 18];
    recovered.read(0, &mut b1).unwrap();
    assert_eq!(&b1, b"survives-power-cut");
    let mut b2 = [0u8; 12];
    recovered.read(CHUNK_SIZE as u64 + 128, &mut b2).unwrap();
    assert_eq!(&b2, b"second-block");

    // Once store is back, sync_to_store uploads chunks and trims the WAL back to 8-byte header.
    recovered.sync_to_store().unwrap();
    assert_eq!(recovered.dirty_count(), 0);
    assert_eq!(fs::metadata(&wal_path).unwrap().len(), 8);
}

#[test]
fn dirty_window_bound_drains_automatically_on_write_burst() {
    let tmp = tempfile::tempdir().unwrap();
    let local = LocalChunkStore::open(tmp.path().to_str().unwrap()).unwrap();
    let backend = CasBackend::new(Box::new(local), ChunkIndex::new((16 * CHUNK_SIZE) as u64))
        .with_max_dirty_chunks(4);

    for i in 0..10usize {
        backend
            .write((i * CHUNK_SIZE) as u64, &[i as u8; 64])
            .unwrap();
        assert!(
            backend.dirty_count() <= 4,
            "dirty count {} exceeded max_dirty_chunks 4",
            backend.dirty_count()
        );
    }

    for i in 0..10usize {
        let mut buf = [0u8; 64];
        backend.read((i * CHUNK_SIZE) as u64, &mut buf).unwrap();
        assert_eq!(buf, [i as u8; 64]);
    }
}

#[test]
fn deposed_running_writer_is_fenced_before_publishing_generation() {
    let tmp = tempfile::tempdir().unwrap();
    let local = LocalChunkStore::open(tmp.path().to_str().unwrap()).unwrap();
    let backend = CasBackend::new(Box::new(local), ChunkIndex::new((2 * CHUNK_SIZE) as u64));
    backend.write(0, b"stale-writer-data").unwrap();

    let authority = InMemoryQuasarAuthority::default();
    let tok1 = authority
        .acquire_round("org", "vm-1", 1, "host-a", 1)
        .unwrap();
    // Host B takes over at round 2 -> Host A's token is now fenced!
    let _tok2 = authority
        .acquire_round("org", "vm-1", 2, "host-b", 1)
        .unwrap();

    let dummy_s3 = S3ChunkStore::new(S3Config {
        endpoint: "http://127.0.0.1:1".into(),
        bucket: "vm".into(),
        region: "us-east-1".into(),
        access_key: "k".into(),
        secret_key: "s".into(),
        prefix: "chunks".into(),
    });
    // Fencing check fails BEFORE any S3 upload is attempted.
    let err = backend
        .publish_running_generation(&dummy_s3, &tok1, &authority)
        .unwrap_err();
    assert!(err.to_string().contains("fenced"), "unexpected err: {err}");
    assert_eq!(backend.dirty_count(), 1);
}
