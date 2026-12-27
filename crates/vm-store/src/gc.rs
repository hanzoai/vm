//! Online mark-and-sweep chunk garbage collection (`hanzoai_vm-S3-DISKS.md` §6).
//!
//! Reclaims unreferenced local CAS chunks and S3 bucket chunks that are no
//! longer named by any active `ChunkIndex` (or its parent chain) AND are older
//! than a configurable grace period so concurrent uploads survive safely.

use std::collections::HashSet;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};

use crate::cas::{validate_hash, ChunkIndex};
use crate::s3::S3ChunkStore;

const DEFAULT_MIN_AGE: Duration = Duration::from_secs(3600);
// S3 LastModified has 1-second granularity; always pad cutoff by 1s.
const CLOCK_GRANULARITY_PAD: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcOptions {
    /// Minimum age an unreferenced chunk must reach before deletion so in-flight
    /// uploads survive. Defaults to 1 hour.
    pub min_age: Duration,
    /// When true, compute reclaimable counts/bytes without deleting any chunk.
    pub dry_run: bool,
}

impl Default for GcOptions {
    fn default() -> Self {
        GcOptions {
            min_age: DEFAULT_MIN_AGE,
            dry_run: false,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GcReport {
    pub scanned: usize,
    pub marked: usize,
    pub deleted: usize,
    pub reclaimed_bytes: u64,
    pub kept_grace: usize,
    pub skipped_unknown: usize,
}

/// Walk `index_paths` and every reachable `parent_path` to build the complete
/// set of live 64-char BLAKE3 chunk hashes that GC must preserve.
pub fn collect_referenced_hashes(index_paths: &[&Path]) -> Result<HashSet<String>> {
    let mut live = HashSet::new();
    let mut visited_indexes = HashSet::new();

    for &root_path in index_paths {
        let mut next = Some(root_path.to_string_lossy().into_owned());
        while let Some(path) = next {
            if !visited_indexes.insert(path.clone()) {
                break;
            }
            let idx =
                ChunkIndex::load(&path).with_context(|| format!("gc mark: load index {path}"))?;
            for h in idx.hashes() {
                if validate_hash(h).is_ok() {
                    live.insert(h.clone());
                }
            }
            next = idx.parent_path;
        }
    }
    Ok(live)
}

/// Mark-and-sweep unreferenced chunk files under `{cas_dir}/chunks/`.
pub fn gc_local_chunks(
    cas_dir: &Path,
    live_hashes: &HashSet<String>,
    opts: GcOptions,
) -> Result<GcReport> {
    gc_local_chunks_at(cas_dir, live_hashes, opts, SystemTime::now())
}

/// Deterministic clock entry point for local chunk mark-and-sweep GC.
pub fn gc_local_chunks_at(
    cas_dir: &Path,
    live_hashes: &HashSet<String>,
    opts: GcOptions,
    now: SystemTime,
) -> Result<GcReport> {
    let chunks_dir = cas_dir.join("chunks");
    if !chunks_dir.try_exists()? {
        return Ok(GcReport {
            marked: live_hashes.len(),
            ..Default::default()
        });
    }

    let cutoff = now
        .checked_sub(opts.min_age + CLOCK_GRANULARITY_PAD)
        .unwrap_or(UNIX_EPOCH);
    let mut report = GcReport {
        marked: live_hashes.len(),
        ..Default::default()
    };

    for entry in std::fs::read_dir(&chunks_dir)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if !file_type.is_file() {
            continue;
        }
        report.scanned += 1;
        let name = entry.file_name();
        let Some(hash) = name.to_str() else {
            report.skipped_unknown += 1;
            continue;
        };
        if validate_hash(hash).is_err() {
            report.skipped_unknown += 1;
            continue;
        }
        if live_hashes.contains(hash) {
            continue;
        }
        let meta = entry.metadata()?;
        let modified = meta.modified().unwrap_or(now);
        if modified >= cutoff {
            report.kept_grace += 1;
            continue;
        }
        if !opts.dry_run {
            std::fs::remove_file(entry.path())
                .with_context(|| format!("gc delete local chunk {hash}"))?;
        }
        report.deleted += 1;
        report.reclaimed_bytes += meta.len();
    }

    Ok(report)
}

/// Mark-and-sweep unreferenced chunk objects in S3 under `{prefix}/`.
///
/// Only objects whose relative key is a valid 64-char lowercase hex BLAKE3
/// chunk hash are eligible — manifests, indexes, and Quasar fencing objects
/// under subdirectories are strictly untouched.
pub fn gc_s3_chunks(
    s3: &S3ChunkStore,
    live_hashes: &HashSet<String>,
    opts: GcOptions,
) -> Result<GcReport> {
    gc_s3_chunks_at(s3, live_hashes, opts, SystemTime::now())
}

pub fn gc_s3_chunks_at(
    s3: &S3ChunkStore,
    live_hashes: &HashSet<String>,
    opts: GcOptions,
    now: SystemTime,
) -> Result<GcReport> {
    let objects = s3.list_objects("")?;
    let now_secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let grace_secs = (opts.min_age + CLOCK_GRANULARITY_PAD).as_secs();
    let cutoff_secs = now_secs.saturating_sub(grace_secs);

    let mut report = GcReport {
        marked: live_hashes.len(),
        ..Default::default()
    };

    for obj in objects {
        report.scanned += 1;
        // Only bare 64-hex chunk keys are eligible; never touch sub-prefixes
        // like `manifests/`, `quasar/`, or `generations/`.
        if obj.rel_key.contains('/') || validate_hash(&obj.rel_key).is_err() {
            report.skipped_unknown += 1;
            continue;
        }
        if live_hashes.contains(&obj.rel_key) {
            continue;
        }
        let Some(mod_secs) = obj.last_modified_unix_secs else {
            report.kept_grace += 1;
            continue;
        };
        if mod_secs >= cutoff_secs {
            report.kept_grace += 1;
            continue;
        }
        if !opts.dry_run {
            s3.delete_object(&obj.rel_key)?;
        }
        report.deleted += 1;
        report.reclaimed_bytes += obj.size;
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cas::{ChunkStore, LocalChunkStore, CHUNK_SIZE};

    #[test]
    fn local_gc_reclaims_unreferenced_expired_chunks_and_spares_live_and_grace() {
        let tmp = tempfile::tempdir().unwrap();
        let store = LocalChunkStore::open(tmp.path().to_str().unwrap()).unwrap();
        let h_live = store.put(b"live-chunk").unwrap();
        let h_parent = store.put(b"parent-chunk").unwrap();
        let h_dead = store.put(b"orphan-chunk").unwrap();
        // Unknown non-hash file in chunks/ must never be deleted.
        std::fs::write(tmp.path().join("chunks").join("README.tmp"), b"keep").unwrap();

        let parent_path = tmp.path().join("parent.idx");
        let mut parent = ChunkIndex::new(CHUNK_SIZE as u64);
        parent.set_hash(0, h_parent.clone());
        parent.save(parent_path.to_str().unwrap()).unwrap();

        let child_path = tmp.path().join("child.idx");
        let mut child = ChunkIndex::new((2 * CHUNK_SIZE) as u64);
        child.parent_path = Some(parent_path.to_string_lossy().into_owned());
        child.set_hash(1, h_live.clone());
        child.save(child_path.to_str().unwrap()).unwrap();

        let live = collect_referenced_hashes(&[child_path.as_path()]).unwrap();
        assert!(live.contains(&h_live));
        assert!(live.contains(&h_parent));
        assert!(!live.contains(&h_dead));

        // Within grace window -> dead chunk is spared.
        let now = SystemTime::now();
        let early = gc_local_chunks_at(
            tmp.path(),
            &live,
            GcOptions {
                min_age: Duration::from_secs(600),
                dry_run: false,
            },
            now,
        )
        .unwrap();
        assert_eq!(early.deleted, 0);
        assert_eq!(early.kept_grace, 1);
        assert_eq!(early.skipped_unknown, 1);

        // Past grace window -> dry_run reports 1, then real sweep deletes only h_dead.
        let future = now + Duration::from_secs(700);
        let dry = gc_local_chunks_at(
            tmp.path(),
            &live,
            GcOptions {
                min_age: Duration::from_secs(600),
                dry_run: true,
            },
            future,
        )
        .unwrap();
        assert_eq!(dry.deleted, 1);
        assert_eq!(dry.reclaimed_bytes, b"orphan-chunk".len() as u64);
        assert!(store.get(&h_dead).unwrap().is_some());

        let swept = gc_local_chunks_at(
            tmp.path(),
            &live,
            GcOptions {
                min_age: Duration::from_secs(600),
                dry_run: false,
            },
            future,
        )
        .unwrap();
        assert_eq!(swept.deleted, 1);
        assert!(store.get(&h_dead).unwrap().is_none());
        assert!(store.get(&h_live).unwrap().is_some());
        assert!(store.get(&h_parent).unwrap().is_some());
        assert!(tmp.path().join("chunks").join("README.tmp").exists());
    }
}
