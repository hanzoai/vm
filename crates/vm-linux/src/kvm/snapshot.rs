//! Native KVM live snapshot and restore format.
//!
//! Layout inside a snapshot directory (mode `0700`, all files mode `0600`):
//! - `config.json`: machine geometry, disks, mounts, and `payload.cmdline`
//!   (compatible with `vm-store` portable S3 sanitize/rebind and `sandbox` token rekey).
//! - `state.json`: architecture KVM + interrupt-controller + vCPU + virtio-mmio state.
//! - `memory-ranges`: sparse guest RAM regions concatenated in `arch::ram_regions` order.
//! - `disk-<idx>.cow`: optional raw dirty 4 KiB CoW pages for ephemeral disks.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use serde::{Deserialize, Serialize};
use vm_memory::{Address, Bytes, GuestAddress, GuestMemory, GuestMemoryMmap, GuestMemoryRegion};

use crate::error::VzError;

pub const SNAPSHOT_FORMAT_VERSION: u32 = 1;
const PAGE_SIZE: usize = 4096;
const CHUNK_PAGES: usize = 1024; // 4 MiB write runs

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotPayload {
    pub cmdline: String,
    pub kernel: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initrd: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotDisk {
    pub path: String,
    pub read_only: bool,
    pub ephemeral: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotMount {
    pub tag: String,
    pub host_path: String,
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub direct_io: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotConfig {
    pub format_version: u32,
    pub arch: String,
    pub cpus: usize,
    pub memory_bytes: u64,
    #[serde(default)]
    pub nested_virt: bool,
    pub payload: SnapshotPayload,
    #[serde(default)]
    pub disks: Vec<SnapshotDisk>,
    #[serde(default)]
    pub fs: Vec<SnapshotMount>,
    #[serde(default)]
    pub has_vsock: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub balloon: Option<super::balloon::BalloonConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_tap: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_mac: Option<[u8; 6]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirtioQueueSnapshot {
    pub max_size: u16,
    pub size: u16,
    pub ready: bool,
    pub desc_addr: u64,
    pub avail_addr: u64,
    pub used_addr: u64,
    pub last_avail_idx: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirtioMmioSnapshot {
    pub device_id: u32,
    pub dev_features_sel: u32,
    pub drv_features: u64,
    pub drv_features_sel: u32,
    pub queue_sel: u32,
    pub status: u32,
    pub activated: bool,
    pub irq_bits: u32,
    pub queues: Vec<VirtioQueueSnapshot>,
    #[serde(default)]
    pub vhost_bases: Vec<u32>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SnapshotState {
    pub arch: super::arch::ArchSnapshot,
    pub virtio: Vec<VirtioMmioSnapshot>,
}

/// Create `dir` (and parents) with mode `0700`.
pub fn ensure_private_dir(dir: &Path) -> Result<(), VzError> {
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| VzError::new(format!("snapshot parent {}: {e}", parent.display())))?;
    }
    if dir.exists() {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| VzError::new(format!("chmod {}: {e}", dir.display())))?;
    } else {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|e| VzError::new(format!("create {}: {e}", dir.display())))?;
    }
    Ok(())
}

pub fn create_private_file(path: &Path) -> io::Result<File> {
    let f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    Ok(f)
}

pub fn write_private_json<T: Serialize>(path: &Path, value: &T) -> Result<(), VzError> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| VzError::new(format!("serialize {}: {e}", path.display())))?;
    let mut f = create_private_file(path)
        .map_err(|e| VzError::new(format!("open {}: {e}", path.display())))?;
    f.write_all(&bytes)
        .map_err(|e| VzError::new(format!("write {}: {e}", path.display())))?;
    f.sync_data()
        .map_err(|e| VzError::new(format!("sync {}: {e}", path.display())))
}

/// Dump all guest RAM regions sparsely to `path` (skipping all-zero 4 KiB pages).
pub fn write_guest_memory(mem: &GuestMemoryMmap, path: &Path) -> Result<(), VzError> {
    let mut file = create_private_file(path)
        .map_err(|e| VzError::new(format!("open {}: {e}", path.display())))?;
    let mut file_off: u64 = 0;
    let mut buf = vec![0u8; PAGE_SIZE * CHUNK_PAGES];

    for region in mem.iter() {
        let base = region.start_addr().raw_value();
        let len = region.len() as usize;
        let mut reg_off = 0usize;
        while reg_off < len {
            let chunk = (len - reg_off).min(buf.len());
            mem.read_slice(&mut buf[..chunk], GuestAddress(base + reg_off as u64))
                .map_err(|e| VzError::new(format!("read guest memory: {e}")))?;

            // Walk 4 KiB pages, coalescing contiguous non-zero runs.
            let mut pos = 0usize;
            while pos < chunk {
                let page_end = (pos + PAGE_SIZE).min(chunk);
                if is_all_zero(&buf[pos..page_end]) {
                    pos = page_end;
                    continue;
                }
                let run_start = pos;
                pos = page_end;
                while pos < chunk {
                    let next_end = (pos + PAGE_SIZE).min(chunk);
                    if is_all_zero(&buf[pos..next_end]) {
                        break;
                    }
                    pos = next_end;
                }
                file.seek(SeekFrom::Start(file_off + run_start as u64))
                    .map_err(|e| VzError::new(format!("seek memory-ranges: {e}")))?;
                file.write_all(&buf[run_start..pos])
                    .map_err(|e| VzError::new(format!("write memory-ranges: {e}")))?;
            }

            file_off += chunk as u64;
            reg_off += chunk;
        }
    }

    file.set_len(file_off)
        .map_err(|e| VzError::new(format!("set_len memory-ranges: {e}")))?;
    file.sync_data()
        .map_err(|e| VzError::new(format!("sync memory-ranges: {e}")))
}

/// Restore guest RAM regions from `path`, skipping sparse holes (`SEEK_DATA`/`SEEK_HOLE`)
/// so untouched zero pages stay unallocated in host memory.
pub fn read_guest_memory(mem: &GuestMemoryMmap, path: &Path) -> Result<(), VzError> {
    let mut file = File::open(path)
        .map_err(|e| VzError::new(format!("open {}: {e}", path.display())))?;
    let expected: u64 = mem.iter().map(|r| r.len()).sum();
    let actual = file
        .metadata()
        .map_err(|e| VzError::new(format!("stat {}: {e}", path.display())))?
        .len();
    if actual != expected {
        return Err(VzError::new(format!(
            "memory-ranges size mismatch: expected {} bytes, got {}",
            expected, actual
        )));
    }

    // Build sorted (file_start, file_end, guest_base) table for regions.
    let mut spans: Vec<(u64, u64, u64)> = Vec::new();
    let mut off = 0u64;
    for region in mem.iter() {
        let len = region.len();
        spans.push((off, off + len, region.start_addr().raw_value()));
        off += len;
    }

    let mut buf = vec![0u8; PAGE_SIZE * CHUNK_PAGES];
    let mut pos = 0u64;
    while pos < expected {
        let data_start = match seek_data(&file, pos) {
            Some(off) if off < expected => off,
            _ => break,
        };
        let data_end = seek_hole(&file, data_start)
            .unwrap_or(expected)
            .min(expected);
        file.seek(SeekFrom::Start(data_start))
            .map_err(|e| VzError::new(format!("seek memory-ranges: {e}")))?;

        let mut cur = data_start;
        while cur < data_end {
            let step = ((data_end - cur) as usize).min(buf.len());
            file.read_exact(&mut buf[..step])
                .map_err(|e| VzError::new(format!("read memory-ranges: {e}")))?;
            write_across_regions(mem, &spans, cur, &buf[..step])?;
            cur += step as u64;
        }
        pos = data_end;
    }
    Ok(())
}

fn write_across_regions(
    mem: &GuestMemoryMmap,
    spans: &[(u64, u64, u64)],
    mut file_off: u64,
    mut data: &[u8],
) -> Result<(), VzError> {
    while !data.is_empty() {
        let &(start, end, guest_base) = spans
            .iter()
            .find(|&&(s, e, _)| file_off >= s && file_off < e)
            .ok_or_else(|| VzError::new("memory-ranges offset outside guest regions"))?;
        let take = ((end - file_off) as usize).min(data.len());
        let guest_addr = guest_base + (file_off - start);
        mem.write_slice(&data[..take], GuestAddress(guest_addr))
            .map_err(|e| VzError::new(format!("write guest memory: {e}")))?;
        file_off += take as u64;
        data = &data[take..];
    }
    Ok(())
}

fn seek_data(file: &File, offset: u64) -> Option<u64> {
    use std::os::fd::AsRawFd;
    let r = unsafe { libc::lseek(file.as_raw_fd(), offset as libc::off_t, libc::SEEK_DATA) };
    if r < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENXIO) {
            return None;
        }
        // Fallback when filesystem doesn't support SEEK_DATA: treat entire range as data.
        return Some(offset);
    }
    Some(r as u64)
}

fn seek_hole(file: &File, offset: u64) -> Option<u64> {
    use std::os::fd::AsRawFd;
    let r = unsafe { libc::lseek(file.as_raw_fd(), offset as libc::off_t, libc::SEEK_HOLE) };
    if r < 0 {
        return None;
    }
    Some(r as u64)
}

fn is_all_zero(slice: &[u8]) -> bool {
    let (prefix, middle, suffix) = unsafe { slice.align_to::<u64>() };
    prefix.iter().all(|&b| b == 0)
        && middle.iter().all(|&w| w == 0)
        && suffix.iter().all(|&b| b == 0)
}

/// Copy any POD KVM C struct into a byte vector for serialization.
#[cfg(target_arch = "x86_64")]
pub fn pod_to_bytes<T>(val: &T) -> Vec<u8> {
    let size = std::mem::size_of::<T>();
    let mut out = vec![0u8; size];
    unsafe {
        std::ptr::copy_nonoverlapping(val as *const T as *const u8, out.as_mut_ptr(), size);
    }
    out
}

/// Reconstruct a POD KVM C struct from a byte slice, checking exact length.
#[cfg(target_arch = "x86_64")]
pub fn pod_from_bytes<T>(bytes: &[u8], label: &str) -> Result<T, VzError> {
    let size = std::mem::size_of::<T>();
    if bytes.len() != size {
        return Err(VzError::new(format!(
            "snapshot {label}: expected {size} bytes, got {}",
            bytes.len()
        )));
    }
    let mut val = std::mem::MaybeUninit::<T>::zeroed();
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), val.as_mut_ptr() as *mut u8, size);
        Ok(val.assume_init())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_guest_memory_roundtrips_across_split_regions() {
        let regions = vec![(GuestAddress(0), 64 * 1024), (GuestAddress(0x1_0000_0000), 64 * 1024)];
        let src = GuestMemoryMmap::<()>::from_ranges(&regions).unwrap();
        src.write_slice(b"low-region-sentinel", GuestAddress(4096 + 17))
            .unwrap();
        src.write_slice(b"high-region-sentinel", GuestAddress(0x1_0000_0000 + 8192 + 5))
            .unwrap();

        let dir = std::env::temp_dir().join(format!("hanzo-vm-snap-test-{}", std::process::id()));
        ensure_private_dir(&dir).unwrap();
        let mem_path = dir.join("memory-ranges");
        write_guest_memory(&src, &mem_path).unwrap();

        let dst = GuestMemoryMmap::<()>::from_ranges(&regions).unwrap();
        read_guest_memory(&dst, &mem_path).unwrap();

        let mut lo = [0u8; 19];
        dst.read_slice(&mut lo, GuestAddress(4096 + 17)).unwrap();
        assert_eq!(&lo, b"low-region-sentinel");

        let mut hi = [0u8; 20];
        dst.read_slice(&mut hi, GuestAddress(0x1_0000_0000 + 8192 + 5))
            .unwrap();
        assert_eq!(&hi, b"high-region-sentinel");

        // Untouched page remains zero.
        let mut z = [0xffu8; 32];
        dst.read_slice(&mut z, GuestAddress(16384)).unwrap();
        assert!(z.iter().all(|&b| b == 0));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_config_schema_matches_sandbox_and_portable_store() {
        let cfg = SnapshotConfig {
            format_version: SNAPSHOT_FORMAT_VERSION,
            arch: std::env::consts::ARCH.to_string(),
            cpus: 2,
            memory_bytes: 1 << 30,
            nested_virt: false,
            payload: SnapshotPayload {
                cmdline: "root=/dev/vda rw hanzo.token=deadbeef".into(),
                kernel: "/boot/vmlinux".into(),
                initrd: None,
            },
            disks: vec![SnapshotDisk {
                path: "/var/lib/hanzo/rootfs.ext4".into(),
                read_only: false,
                ephemeral: true,
            }],
            fs: vec![],
            has_vsock: true,
            balloon: None,
            network_tap: None,
            network_mac: None,
        };
        let val: serde_json::Value = serde_json::to_value(&cfg).unwrap();
        assert_eq!(
            val["payload"]["cmdline"].as_str(),
            Some("root=/dev/vda rw hanzo.token=deadbeef")
        );
        assert_eq!(
            val["disks"][0]["path"].as_str(),
            Some("/var/lib/hanzo/rootfs.ext4")
        );
        assert!(val["fs"].as_array().unwrap().is_empty());
        assert!(val.get("vsock").is_none());
        assert!(val.get("balloon").is_none());
    }

    #[test]
    fn snapshot_config_persists_balloon_and_defaults_legacy_json() {
        let balloon = super::super::balloon::BalloonConfig {
            size_bytes: 8 * 1024 * 1024,
            deflate_on_oom: true,
            free_page_reporting: false,
        };
        let cfg = SnapshotConfig {
            format_version: SNAPSHOT_FORMAT_VERSION,
            arch: std::env::consts::ARCH.to_string(),
            cpus: 1,
            memory_bytes: 256 << 20,
            nested_virt: false,
            payload: SnapshotPayload {
                cmdline: "console=ttyS0".into(),
                kernel: "/boot/vmlinux".into(),
                initrd: None,
            },
            disks: vec![],
            fs: vec![],
            has_vsock: false,
            balloon: Some(balloon),
            network_tap: None,
            network_mac: None,
        };
        let json = serde_json::to_vec(&cfg).unwrap();
        let roundtrip: SnapshotConfig = serde_json::from_slice(&json).unwrap();
        assert_eq!(roundtrip.balloon, Some(balloon));

        let mut legacy: serde_json::Value = serde_json::from_slice(&json).unwrap();
        legacy.as_object_mut().unwrap().remove("balloon");
        let parsed_legacy: SnapshotConfig = serde_json::from_value(legacy).unwrap();
        assert_eq!(parsed_legacy.balloon, None);
    }
}
