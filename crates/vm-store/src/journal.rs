//! Crash-safe append-only local WAL journal per CAS disk (`hanzoai_vm-S3-DISKS.md`).
//!
//! Each guest `FLUSH` appends all unjournaled dirty chunks in one contiguous
//! write followed by a single `fdatasync` (`File::sync_data`), then returns OK.
//! On restart after a crash or power cut, valid records are replayed in sequence
//! order and any torn tail record is cleanly truncated away.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::cas::CHUNK_SIZE;

const JOURNAL_MAGIC: &[u8; 4] = b"HVWJ";
const JOURNAL_VERSION: u32 = 1;
const HEADER_LEN: u64 = 8;
// seq (8) + chunk_idx (8) + data_len (4) + blake3_tag (8)
const RECORD_HEADER_LEN: usize = 8 + 8 + 4 + 8;

/// One replayed chunk mutation from the local disk journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalRecord {
    pub seq: u64,
    pub chunk_idx: usize,
    pub data: Vec<u8>,
}

/// Append-only per-disk WAL journal backed by a single local file.
pub struct ChunkJournal {
    path: PathBuf,
    file: File,
    flushed_seq: u64,
    len: u64,
}

impl ChunkJournal {
    /// Open or create the journal at `path`, replaying every valid record in
    /// order and truncating any torn/corrupt tail left by an abrupt power cut.
    pub fn open(path: &Path) -> Result<(Self, Vec<JournalRecord>)> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let existed = path.try_exists()?;
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)
            .with_context(|| format!("open chunk journal {}", path.display()))?;

        let raw_len = file.metadata()?.len();
        if raw_len == 0 {
            let mut hdr = [0u8; 8];
            hdr[..4].copy_from_slice(JOURNAL_MAGIC);
            hdr[4..8].copy_from_slice(&JOURNAL_VERSION.to_le_bytes());
            file.write_all(&hdr)?;
            file.sync_all()?;
            if !existed {
                if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    let _ = File::open(parent).and_then(|d| d.sync_all());
                }
            }
            return Ok((
                ChunkJournal {
                    path: path.to_path_buf(),
                    file,
                    flushed_seq: 0,
                    len: HEADER_LEN,
                },
                Vec::new(),
            ));
        }

        if raw_len < HEADER_LEN {
            bail!(
                "corrupt chunk journal {}: header truncated ({raw_len} bytes)",
                path.display()
            );
        }

        let mut hdr = [0u8; 8];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut hdr)?;
        if &hdr[..4] != JOURNAL_MAGIC {
            bail!("corrupt chunk journal {}: invalid magic", path.display());
        }
        let version = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        if version != JOURNAL_VERSION {
            bail!(
                "unsupported chunk journal {} version {version}",
                path.display()
            );
        }

        let mut records = Vec::new();
        let mut valid_pos = HEADER_LEN;
        let mut max_seq = 0u64;
        let mut rec_hdr = [0u8; RECORD_HEADER_LEN];

        while valid_pos < raw_len {
            if raw_len - valid_pos < RECORD_HEADER_LEN as u64 {
                break; // torn record header at tail
            }
            file.seek(SeekFrom::Start(valid_pos))?;
            if file.read_exact(&mut rec_hdr).is_err() {
                break;
            }
            let seq = u64::from_le_bytes(rec_hdr[0..8].try_into().unwrap());
            let chunk_idx = u64::from_le_bytes(rec_hdr[8..16].try_into().unwrap()) as usize;
            let data_len = u32::from_le_bytes(rec_hdr[16..20].try_into().unwrap()) as usize;
            let stored_tag: [u8; 8] = rec_hdr[20..28].try_into().unwrap();

            if data_len == 0 || data_len > CHUNK_SIZE {
                break; // torn or invalid record length
            }
            let next_pos = match valid_pos.checked_add((RECORD_HEADER_LEN + data_len) as u64) {
                Some(p) if p <= raw_len => p,
                _ => break, // torn record body
            };
            let mut data = vec![0u8; data_len];
            if file.read_exact(&mut data).is_err() {
                break;
            }
            if record_tag(seq, chunk_idx as u64, data_len as u32, &data) != stored_tag {
                break; // torn/corrupt payload checksum at tail
            }
            valid_pos = next_pos;
            max_seq = max_seq.max(seq);
            records.push(JournalRecord {
                seq,
                chunk_idx,
                data,
            });
        }

        // Truncate any torn tail so subsequent appends start on a clean frame boundary.
        if valid_pos < raw_len {
            file.set_len(valid_pos)?;
            file.sync_data()?;
        }
        file.seek(SeekFrom::Start(valid_pos))?;

        Ok((
            ChunkJournal {
                path: path.to_path_buf(),
                file,
                flushed_seq: max_seq,
                len: valid_pos,
            },
            records,
        ))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn flushed_seq(&self) -> u64 {
        self.flushed_seq
    }

    pub fn size_bytes(&self) -> u64 {
        self.len
    }

    /// Append a batch of dirty chunks in one contiguous write + one `fdatasync`.
    pub fn append_batch(&mut self, records: &[(u64, usize, &[u8])]) -> Result<u64> {
        if records.is_empty() {
            return Ok(self.flushed_seq);
        }
        let total_bytes: usize = records
            .iter()
            .map(|(_, _, data)| RECORD_HEADER_LEN + data.len())
            .sum();
        let mut buf = Vec::with_capacity(total_bytes);
        let mut max_seq = self.flushed_seq;

        for &(seq, chunk_idx, data) in records {
            anyhow::ensure!(
                (1..=CHUNK_SIZE).contains(&data.len()),
                "invalid journal chunk length {}",
                data.len()
            );
            let idx_u64 = chunk_idx as u64;
            let len_u32 = data.len() as u32;
            let tag = record_tag(seq, idx_u64, len_u32, data);
            buf.extend_from_slice(&seq.to_le_bytes());
            buf.extend_from_slice(&idx_u64.to_le_bytes());
            buf.extend_from_slice(&len_u32.to_le_bytes());
            buf.extend_from_slice(&tag);
            buf.extend_from_slice(data);
            max_seq = max_seq.max(seq);
        }

        self.file.seek(SeekFrom::Start(self.len))?;
        self.file.write_all(&buf)?;
        self.file.sync_data()?;
        self.len += buf.len() as u64;
        self.flushed_seq = max_seq;
        Ok(self.flushed_seq)
    }

    /// Trim records already published into a generation. If no newer unjournaled
    /// dirty chunks remain, rewinds straight back to the 8-byte header.
    pub fn trim(&mut self, published_seq: u64, remaining: &[(u64, usize, Vec<u8>)]) -> Result<()> {
        let kept: Vec<(u64, usize, &[u8])> = remaining
            .iter()
            .filter(|(seq, _, _)| *seq > published_seq)
            .map(|(seq, idx, data)| (*seq, *idx, data.as_slice()))
            .collect();

        if kept.is_empty() {
            self.file.set_len(HEADER_LEN)?;
            self.file.seek(SeekFrom::Start(HEADER_LEN))?;
            self.file.sync_data()?;
            self.len = HEADER_LEN;
            return Ok(());
        }

        // Write surviving newer records into a sibling temp file, fsync, and
        // atomically replace so a crash mid-trim never loses newer records.
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        let mut hdr = [0u8; 8];
        hdr[..4].copy_from_slice(JOURNAL_MAGIC);
        hdr[4..8].copy_from_slice(&JOURNAL_VERSION.to_le_bytes());
        tmp.write_all(&hdr)?;
        let mut new_len = HEADER_LEN;
        let mut max_seq = published_seq;
        for (seq, idx, data) in kept {
            let idx_u64 = idx as u64;
            let len_u32 = data.len() as u32;
            let tag = record_tag(seq, idx_u64, len_u32, data);
            tmp.write_all(&seq.to_le_bytes())?;
            tmp.write_all(&idx_u64.to_le_bytes())?;
            tmp.write_all(&len_u32.to_le_bytes())?;
            tmp.write_all(&tag)?;
            tmp.write_all(data)?;
            new_len += (RECORD_HEADER_LEN + data.len()) as u64;
            max_seq = max_seq.max(seq);
        }
        tmp.as_file().sync_all()?;
        let new_file = tmp.persist(&self.path)?;
        let _ = File::open(parent).and_then(|d| d.sync_all());
        self.file = OpenOptions::new().read(true).write(true).open(&self.path)?;
        drop(new_file);
        self.file.seek(SeekFrom::Start(new_len))?;
        self.len = new_len;
        self.flushed_seq = max_seq;
        Ok(())
    }
}

fn record_tag(seq: u64, chunk_idx: u64, data_len: u32, data: &[u8]) -> [u8; 8] {
    let mut h = blake3::Hasher::new();
    h.update(b"hanzo-vm-wal-v1\0");
    h.update(&seq.to_le_bytes());
    h.update(&chunk_idx.to_le_bytes());
    h.update(&data_len.to_le_bytes());
    h.update(data);
    let digest = h.finalize();
    digest.as_bytes()[..8].try_into().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_appends_replays_truncates_torn_tail_and_trims() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("disk.wal");

        {
            let (mut j, replayed) = ChunkJournal::open(&path).unwrap();
            assert!(replayed.is_empty());
            j.append_batch(&[(1, 0, b"first-chunk"), (2, 3, b"second-chunk")])
                .unwrap();
            assert_eq!(j.flushed_seq(), 2);
        }

        // Simulate a torn power-cut tail appended after the last fdatasync.
        {
            let mut f = OpenOptions::new().append(true).open(&path).unwrap();
            f.write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02]).unwrap();
        }

        // Reopen replays both intact records and truncates the torn tail.
        let (mut j, replayed) = ChunkJournal::open(&path).unwrap();
        assert_eq!(replayed.len(), 2);
        assert_eq!(replayed[0].seq, 1);
        assert_eq!(replayed[0].chunk_idx, 0);
        assert_eq!(replayed[0].data, b"first-chunk");
        assert_eq!(replayed[1].seq, 2);
        assert_eq!(replayed[1].chunk_idx, 3);
        assert_eq!(replayed[1].data, b"second-chunk");

        // Subsequent append after torn-tail truncation succeeds cleanly.
        j.append_batch(&[(3, 5, b"third-chunk")]).unwrap();
        drop(j);

        let (mut j2, replayed2) = ChunkJournal::open(&path).unwrap();
        assert_eq!(replayed2.len(), 3);
        assert_eq!(replayed2[2].data, b"third-chunk");

        // Trim published seq <= 2 while keeping seq 3 intact.
        j2.trim(2, &[(3, 5, b"third-chunk".to_vec())]).unwrap();
        drop(j2);

        let (mut j3, replayed3) = ChunkJournal::open(&path).unwrap();
        assert_eq!(replayed3.len(), 1);
        assert_eq!(replayed3[0].seq, 3);

        // Full trim leaves an empty valid journal.
        j3.trim(3, &[]).unwrap();
        assert_eq!(j3.size_bytes(), HEADER_LEN);
        drop(j3);
        let (_, replayed4) = ChunkJournal::open(&path).unwrap();
        assert!(replayed4.is_empty());
    }
}
