//! Bounded verified-once LRU chunk cache (`hanzoai_vm-S3-DISKS.md` §5).
//!
//! Without a verified-once cache, every 4 KiB guest read re-opens the 64 KiB
//! chunk file and recomputes BLAKE3 over all 64 KiB. Caching immutable
//! content-addressed chunks after their first BLAKE3 verification eliminates
//! repeated hashing and disk syscalls while keeping memory strictly bounded.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use anyhow::Result;

use crate::cas::ChunkStore;

/// Default verified-once memory cache budget: 64 MiB (1024 x 64 KiB chunks).
pub const DEFAULT_CACHE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheStats {
    pub entries: usize,
    pub bytes: usize,
    pub max_bytes: usize,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
}

struct CacheEntry {
    data: Arc<[u8]>,
    last_used: u64,
}

struct CacheInner {
    map: HashMap<String, CacheEntry>,
    used_bytes: usize,
    max_bytes: usize,
    clock: u64,
    hits: u64,
    misses: u64,
    evictions: u64,
}

/// Thread-safe byte-bounded LRU cache of BLAKE3-verified immutable chunks.
#[derive(Clone)]
pub struct VerifiedChunkCache {
    inner: Arc<Mutex<CacheInner>>,
}

impl VerifiedChunkCache {
    pub fn new(max_bytes: usize) -> Self {
        VerifiedChunkCache {
            inner: Arc::new(Mutex::new(CacheInner {
                map: HashMap::new(),
                used_bytes: 0,
                max_bytes: max_bytes.max(1),
                clock: 0,
                hits: 0,
                misses: 0,
                evictions: 0,
            })),
        }
    }

    pub fn get(&self, hash: &str) -> Option<Arc<[u8]>> {
        let mut guard = self.inner.lock().unwrap();
        let next_tick = guard.clock.wrapping_add(1);
        guard.clock = next_tick;
        if let Some(entry) = guard.map.get_mut(hash) {
            entry.last_used = next_tick;
            let data = entry.data.clone();
            guard.hits += 1;
            return Some(data);
        }
        guard.misses += 1;
        None
    }

    pub fn insert(&self, hash: String, data: Arc<[u8]>) {
        let size = data.len();
        let mut guard = self.inner.lock().unwrap();
        if size > guard.max_bytes {
            return;
        }
        let next_tick = guard.clock.wrapping_add(1);
        guard.clock = next_tick;
        if let Some(prev) = guard.map.insert(
            hash,
            CacheEntry {
                data,
                last_used: next_tick,
            },
        ) {
            guard.used_bytes = guard.used_bytes.saturating_sub(prev.data.len());
        }
        guard.used_bytes += size;

        while guard.used_bytes > guard.max_bytes && guard.map.len() > 1 {
            let victim = guard
                .map
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| k.clone());
            let Some(key) = victim else {
                break;
            };
            if let Some(removed) = guard.map.remove(&key) {
                guard.used_bytes = guard.used_bytes.saturating_sub(removed.data.len());
                guard.evictions += 1;
            }
        }
    }

    pub fn stats(&self) -> CacheStats {
        let g = self.inner.lock().unwrap();
        CacheStats {
            entries: g.map.len(),
            bytes: g.used_bytes,
            max_bytes: g.max_bytes,
            hits: g.hits,
            misses: g.misses,
            evictions: g.evictions,
        }
    }
}

impl Default for VerifiedChunkCache {
    fn default() -> Self {
        Self::new(DEFAULT_CACHE_BYTES)
    }
}

/// Wraps any `ChunkStore` with a verified-once LRU cache so each content-addressed
/// chunk is read and BLAKE3-verified at most once while resident.
pub struct CachingChunkStore {
    inner: Box<dyn ChunkStore>,
    cache: VerifiedChunkCache,
}

impl CachingChunkStore {
    pub fn new(inner: Box<dyn ChunkStore>, max_bytes: usize) -> Self {
        CachingChunkStore {
            inner,
            cache: VerifiedChunkCache::new(max_bytes),
        }
    }

    pub fn cache_stats(&self) -> CacheStats {
        self.cache.stats()
    }
}

impl ChunkStore for CachingChunkStore {
    fn put(&self, data: &[u8]) -> Result<String> {
        let hash = self.inner.put(data)?;
        self.cache.insert(hash.clone(), Arc::from(data));
        Ok(hash)
    }

    fn cache(&self, data: &[u8]) -> Result<String> {
        let hash = self.inner.cache(data)?;
        self.cache.insert(hash.clone(), Arc::from(data));
        Ok(hash)
    }

    fn get(&self, hash: &str) -> Result<Option<Vec<u8>>> {
        if let Some(hit) = self.cache.get(hash) {
            return Ok(Some(hit.to_vec()));
        }
        match self.inner.get(hash)? {
            Some(bytes) => {
                self.cache
                    .insert(hash.to_string(), Arc::from(bytes.as_slice()));
                Ok(Some(bytes))
            }
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingStore {
        inner: crate::LocalChunkStore,
        gets: Arc<AtomicUsize>,
    }

    impl ChunkStore for CountingStore {
        fn put(&self, data: &[u8]) -> Result<String> {
            self.inner.put(data)
        }
        fn get(&self, hash: &str) -> Result<Option<Vec<u8>>> {
            self.gets.fetch_add(1, Ordering::SeqCst);
            self.inner.get(hash)
        }
    }

    #[test]
    fn verified_once_cache_avoids_repeated_reads_and_bounds_memory() {
        let tmp = tempfile::tempdir().unwrap();
        let gets = Arc::new(AtomicUsize::new(0));
        let local = crate::LocalChunkStore::open(tmp.path().to_str().unwrap()).unwrap();
        let h1 = local.put(&vec![1u8; 4096]).unwrap();
        let h2 = local.put(&vec![2u8; 4096]).unwrap();
        let h3 = local.put(&vec![3u8; 4096]).unwrap();

        let store = CachingChunkStore::new(
            Box::new(CountingStore {
                inner: local,
                gets: gets.clone(),
            }),
            8192, // room for exactly 2 x 4 KiB chunks
        );

        // First read misses and verifies once; next 5 reads hit cache with zero backing I/O.
        for _ in 0..6 {
            assert_eq!(store.get(&h1).unwrap().unwrap(), vec![1u8; 4096]);
        }
        assert_eq!(gets.load(Ordering::SeqCst), 1);

        // Inserting h2 fills cache (8 KiB); inserting h3 evicts LRU h2 (h1 was touched more recently? No, h2 was just inserted!).
        assert_eq!(store.get(&h2).unwrap().unwrap(), vec![2u8; 4096]);
        // Touch h1 so h2 becomes LRU.
        assert_eq!(store.get(&h1).unwrap().unwrap(), vec![1u8; 4096]);
        assert_eq!(store.get(&h3).unwrap().unwrap(), vec![3u8; 4096]);

        let st = store.cache_stats();
        assert_eq!(st.entries, 2);
        assert_eq!(st.bytes, 8192);
        assert_eq!(st.evictions, 1);
        assert_eq!(gets.load(Ordering::SeqCst), 3);

        // h1 is still cached; h2 was evicted and fetches again.
        assert_eq!(store.get(&h1).unwrap().unwrap(), vec![1u8; 4096]);
        assert_eq!(gets.load(Ordering::SeqCst), 3);
        assert_eq!(store.get(&h2).unwrap().unwrap(), vec![2u8; 4096]);
        assert_eq!(gets.load(Ordering::SeqCst), 4);
    }
}
