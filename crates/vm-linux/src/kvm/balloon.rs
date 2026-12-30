//! Minimal in-process virtio-balloon device (VirtIO 1.1 §5.5).
//!
//! Supports standard page inflate/deflate and `VIRTIO_BALLOON_F_REPORTING`
//! (free page reporting) so guest Linux kernels continuously return freed pages
//! to the host via `madvise(MADV_DONTNEED)` without inflating the balloon or
//! running any background polling threads.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;

use kvm_ioctls::VmFd;
use serde::{Deserialize, Serialize};
use vm_memory::{Bytes, GuestAddress, GuestMemory, GuestMemoryMmap};

use super::devices::{
    avail_idx, avail_ring_entry, write_used, IrqState, VirtioBackend, VirtioQueueState,
};

const VIRTIO_ID_BALLOON: u32 = 5;
const VIRTIO_F_VERSION_1: u64 = 1 << 32;
const VIRTIO_BALLOON_F_DEFLATE_ON_OOM: u64 = 1 << 2;
const VIRTIO_BALLOON_F_REPORTING: u64 = 1 << 5;

const VRING_DESC_F_NEXT: u16 = 1;
const BALLOON_PAGE_SHIFT: u64 = 12;
const BALLOON_PAGE_SIZE: u64 = 1 << BALLOON_PAGE_SHIFT; // 4 KiB per VirtIO §5.5

const INFLATE_QUEUE: u16 = 0;
const DEFLATE_QUEUE: u16 = 1;
const REPORTING_QUEUE: u16 = 2;

/// `MADV_DONTNEED` for locked memory (`mman-common.h`); the `libc` crate does not name it.
const MADV_DONTNEED_LOCKED: libc::c_int = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BalloonConfig {
    pub size_bytes: u64,
    pub deflate_on_oom: bool,
    pub free_page_reporting: bool,
}

impl Default for BalloonConfig {
    fn default() -> Self {
        BalloonConfig {
            size_bytes: 0,
            deflate_on_oom: true,
            free_page_reporting: true,
        }
    }
}

/// Snapshot of host-side memory reclamation performed by the balloon device.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BalloonStats {
    pub target_pages: u32,
    pub actual_pages: u32,
    pub inflated_pages: u64,
    pub deflated_pages: u64,
    pub reported_bytes: u64,
}

pub struct BalloonBackend {
    target_pages: AtomicU32,
    actual_pages: AtomicU32,
    deflate_on_oom: bool,
    free_page_reporting: bool,
    inflated_pages: AtomicU64,
    deflated_pages: AtomicU64,
    reported_bytes: AtomicU64,
}

impl BalloonBackend {
    pub fn new(cfg: BalloonConfig) -> Self {
        let target_pages = (cfg.size_bytes / BALLOON_PAGE_SIZE).min(u32::MAX as u64) as u32;
        BalloonBackend {
            target_pages: AtomicU32::new(target_pages),
            actual_pages: AtomicU32::new(0),
            deflate_on_oom: cfg.deflate_on_oom,
            free_page_reporting: cfg.free_page_reporting,
            inflated_pages: AtomicU64::new(0),
            deflated_pages: AtomicU64::new(0),
            reported_bytes: AtomicU64::new(0),
        }
    }

    #[allow(dead_code)]
    pub fn stats(&self) -> BalloonStats {
        BalloonStats {
            target_pages: self.target_pages.load(Ordering::Relaxed),
            actual_pages: self.actual_pages.load(Ordering::Relaxed),
            inflated_pages: self.inflated_pages.load(Ordering::Relaxed),
            deflated_pages: self.deflated_pages.load(Ordering::Relaxed),
            reported_bytes: self.reported_bytes.load(Ordering::Relaxed),
        }
    }

    /// Reclaim a guest physical range back to the host OS via `MADV_DONTNEED`.
    /// Returns the number of host-page-aligned bytes advised, or 0 if out of bounds.
    fn reclaim_guest_range(mem: &GuestMemoryMmap, gpa: u64, len: u64) -> u64 {
        let host_page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if host_page <= 0 {
            return 0;
        }
        let page_size = host_page as u64;
        let end = match gpa.checked_add(len) {
            Some(e) => e,
            None => return 0,
        };
        let aligned_start = (gpa + page_size - 1) & !(page_size - 1);
        let aligned_end = end & !(page_size - 1);
        if aligned_end <= aligned_start {
            return 0;
        }
        let aligned_len = (aligned_end - aligned_start) as usize;
        if !mem.check_range(GuestAddress(aligned_start), aligned_len) {
            return 0;
        }
        let Ok(hva) = mem.get_host_address(GuestAddress(aligned_start)) else {
            return 0;
        };
        if !(hva as usize).is_multiple_of(page_size as usize) {
            return 0;
        }
        // `MADV_DONTNEED` refuses locked memory; `MADV_DONTNEED_LOCKED` takes both kinds, from
        // Linux 5.18. An older kernel refuses it and still frees unlocked memory.
        let advise =
            |advice| unsafe { libc::madvise(hva as *mut libc::c_void, aligned_len, advice) == 0 };
        if advise(MADV_DONTNEED_LOCKED) || advise(libc::MADV_DONTNEED) {
            aligned_len as u64
        } else {
            0
        }
    }

    fn process_pfn_chain(
        &self,
        mem: &GuestMemoryMmap,
        desc_addr: u64,
        head: u16,
        max_descs: u16,
        inflate: bool,
    ) {
        let mut idx = head;
        for _ in 0..max_descs {
            let off = idx as u64 * 16;
            let addr: u64 = mem.read_obj(GuestAddress(desc_addr + off)).unwrap_or(0);
            let len: u32 = mem.read_obj(GuestAddress(desc_addr + off + 8)).unwrap_or(0);
            let flags: u16 = mem
                .read_obj(GuestAddress(desc_addr + off + 12))
                .unwrap_or(0);
            let next: u16 = mem
                .read_obj(GuestAddress(desc_addr + off + 14))
                .unwrap_or(0);

            let count = (len as usize) / 4;
            let mut buf = vec![0u8; count * 4];
            if count > 0 && mem.read_slice(&mut buf, GuestAddress(addr)).is_ok() {
                for chunk in buf.as_chunks::<4>().0 {
                    let pfn = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as u64;
                    if inflate {
                        let gpa = pfn << BALLOON_PAGE_SHIFT;
                        if Self::reclaim_guest_range(mem, gpa, BALLOON_PAGE_SIZE) > 0 {
                            self.inflated_pages.fetch_add(1, Ordering::Relaxed);
                        }
                    } else {
                        self.deflated_pages.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }

            if flags & VRING_DESC_F_NEXT == 0 {
                break;
            }
            idx = next;
        }
    }

    fn process_reporting_chain(
        &self,
        mem: &GuestMemoryMmap,
        desc_addr: u64,
        head: u16,
        max_descs: u16,
    ) {
        let mut idx = head;
        for _ in 0..max_descs {
            let off = idx as u64 * 16;
            let addr: u64 = mem.read_obj(GuestAddress(desc_addr + off)).unwrap_or(0);
            let len: u32 = mem.read_obj(GuestAddress(desc_addr + off + 8)).unwrap_or(0);
            let flags: u16 = mem
                .read_obj(GuestAddress(desc_addr + off + 12))
                .unwrap_or(0);
            let next: u16 = mem
                .read_obj(GuestAddress(desc_addr + off + 14))
                .unwrap_or(0);

            if len > 0 {
                let reclaimed = Self::reclaim_guest_range(mem, addr, len as u64);
                if reclaimed > 0 {
                    let prev = self.reported_bytes.fetch_add(reclaimed, Ordering::Relaxed);
                    // Trim retained host glibc heap arenas every 64 MiB of guest reclaim.
                    #[cfg(target_env = "gnu")]
                    if (prev >> 26) != (prev.wrapping_add(reclaimed) >> 26) {
                        unsafe {
                            libc::malloc_trim(0);
                        }
                    }
                    #[cfg(not(target_env = "gnu"))]
                    let _ = prev;
                }
            }

            if flags & VRING_DESC_F_NEXT == 0 {
                break;
            }
            idx = next;
        }
    }
}

impl VirtioBackend for BalloonBackend {
    fn device_id(&self) -> u32 {
        VIRTIO_ID_BALLOON
    }

    fn device_features(&self) -> u64 {
        let mut features = VIRTIO_F_VERSION_1;
        if self.deflate_on_oom {
            features |= VIRTIO_BALLOON_F_DEFLATE_ON_OOM;
        }
        if self.free_page_reporting {
            features |= VIRTIO_BALLOON_F_REPORTING;
        }
        features
    }

    fn queue_count(&self) -> usize {
        if self.free_page_reporting {
            3 // inflateq (0), deflateq (1), reporting_vq (2)
        } else {
            2 // inflateq (0), deflateq (1)
        }
    }

    fn queue_max_size(&self) -> u16 {
        128
    }

    fn config_read(&self, offset: u64) -> u32 {
        match offset {
            0 => self.target_pages.load(Ordering::Relaxed),
            4 => self.actual_pages.load(Ordering::Relaxed),
            _ => 0,
        }
    }

    fn config_write(&mut self, offset: u64, val: u32) {
        if offset == 4 {
            self.actual_pages.store(val, Ordering::Relaxed);
        }
    }

    fn activate(
        &mut self,
        _queues: &[VirtioQueueState],
        _mem: &GuestMemoryMmap,
        _vm_fd: &Arc<VmFd>,
        _irq: u32,
        _irq_state: Arc<IrqState>,
    ) {
    }

    fn process_queue(
        &mut self,
        queue_idx: u16,
        queues: &mut [VirtioQueueState],
        mem: &GuestMemoryMmap,
        _vm_fd: &Arc<VmFd>,
        _irq: u32,
    ) -> bool {
        let Some(q) = queues.get_mut(queue_idx as usize) else {
            return false;
        };
        if !q.ready || q.size == 0 {
            return false;
        }
        let mut processed = false;
        while q.last_avail_idx != avail_idx(mem, q.avail_addr) {
            let head = avail_ring_entry(mem, q.avail_addr, q.size, q.last_avail_idx);
            match queue_idx {
                INFLATE_QUEUE => self.process_pfn_chain(mem, q.desc_addr, head, q.size, true),
                DEFLATE_QUEUE => self.process_pfn_chain(mem, q.desc_addr, head, q.size, false),
                REPORTING_QUEUE if self.free_page_reporting => {
                    self.process_reporting_chain(mem, q.desc_addr, head, q.size);
                }
                _ => {}
            }
            write_used(mem, q.used_addr, q.size, q.last_avail_idx, head as u32, 0);
            q.last_avail_idx = q.last_avail_idx.wrapping_add(1);
            processed = true;
        }
        processed
    }

    fn reset(&mut self) {
        self.actual_pages.store(0, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_mem(size: usize) -> GuestMemoryMmap {
        GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), size)]).unwrap()
    }

    fn write_desc(
        mem: &GuestMemoryMmap,
        desc_table: u64,
        idx: u16,
        addr: u64,
        len: u32,
        flags: u16,
        next: u16,
    ) {
        let off = desc_table + idx as u64 * 16;
        mem.write_obj(addr, GuestAddress(off)).unwrap();
        mem.write_obj(len, GuestAddress(off + 8)).unwrap();
        mem.write_obj(flags, GuestAddress(off + 12)).unwrap();
        mem.write_obj(next, GuestAddress(off + 14)).unwrap();
    }

    #[test]
    fn balloon_advertises_free_page_reporting_and_config() {
        let mut b = BalloonBackend::new(BalloonConfig {
            size_bytes: 8 * 1024 * 1024,
            deflate_on_oom: true,
            free_page_reporting: true,
        });
        assert_eq!(b.device_id(), VIRTIO_ID_BALLOON);
        assert_eq!(b.queue_count(), 3);
        let f = b.device_features();
        assert_ne!(f & VIRTIO_F_VERSION_1, 0);
        assert_ne!(f & VIRTIO_BALLOON_F_DEFLATE_ON_OOM, 0);
        assert_ne!(f & VIRTIO_BALLOON_F_REPORTING, 0);
        assert_eq!(b.config_read(0), 2048); // 8 MiB / 4 KiB
        b.config_write(4, 1024);
        assert_eq!(b.config_read(4), 1024);
        b.reset();
        assert_eq!(b.config_read(4), 0);
    }

    #[test]
    fn free_page_reporting_reclaims_aligned_guest_pages_and_ignores_oob() {
        let mem = test_mem(1024 * 1024); // 1 MiB
        let b = BalloonBackend::new(BalloonConfig::default());

        // Dirty two 64 KiB ranges at 256 KiB and 512 KiB, then report them free.
        let dirty = vec![0x5Au8; 65536];
        mem.write_slice(&dirty, GuestAddress(256 * 1024)).unwrap();
        mem.write_slice(&dirty, GuestAddress(512 * 1024)).unwrap();

        let desc_addr = 0x1000;
        write_desc(&mem, desc_addr, 0, 256 * 1024, 65536, VRING_DESC_F_NEXT, 1);
        // Descriptor 1 is out-of-bounds and must be safely ignored.
        write_desc(
            &mem,
            desc_addr,
            1,
            8 * 1024 * 1024,
            65536,
            VRING_DESC_F_NEXT,
            2,
        );
        write_desc(&mem, desc_addr, 2, 512 * 1024, 65536, 0, 0);

        b.process_reporting_chain(&mem, desc_addr, 0, 16);
        assert_eq!(b.stats().reported_bytes, 131_072);

        // After MADV_DONTNEED on anonymous mmap, reading back returns zero pages.
        let mut check = [0xFFu8; 64];
        mem.read_slice(&mut check, GuestAddress(256 * 1024))
            .unwrap();
        assert_eq!(check, [0u8; 64]);
        mem.read_slice(&mut check, GuestAddress(512 * 1024))
            .unwrap();
        assert_eq!(check, [0u8; 64]);
    }

    #[test]
    fn free_page_reporting_reclaims_locked_guest_pages() {
        let mem = test_mem(1024 * 1024);
        let base = mem.get_host_address(GuestAddress(0)).unwrap();
        crate::kvm::lock_on_fault(base, 1024 * 1024).unwrap();
        let b = BalloonBackend::new(BalloonConfig::default());
        mem.write_slice(&[0x5Au8; 65536], GuestAddress(256 * 1024))
            .unwrap();
        write_desc(&mem, 0x1000, 0, 256 * 1024, 65536, 0, 0);

        b.process_reporting_chain(&mem, 0x1000, 0, 16);

        assert_eq!(b.stats().reported_bytes, 65536);
        let mut check = [0xFFu8; 64];
        mem.read_slice(&mut check, GuestAddress(256 * 1024))
            .unwrap();
        assert_eq!(check, [0u8; 64]);
    }

    #[test]
    fn inflate_and_deflate_pfn_chains_reclaim_and_account_pages() {
        let mem = test_mem(1024 * 1024);
        let b = BalloonBackend::new(BalloonConfig::default());
        let host_page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;

        // Place PFNs at guest addr 0x2000 pointing to a page-aligned guest address.
        let target_gpa = 256 * 1024u64;
        let pfn = (target_gpa >> BALLOON_PAGE_SHIFT) as u32;
        mem.write_obj(pfn, GuestAddress(0x2000)).unwrap();
        let desc_addr = 0x1000;
        write_desc(&mem, desc_addr, 0, 0x2000, 4, 0, 0);

        b.process_pfn_chain(&mem, desc_addr, 0, 16, true);
        if host_page <= BALLOON_PAGE_SIZE {
            assert_eq!(b.stats().inflated_pages, 1);
        }
        b.process_pfn_chain(&mem, desc_addr, 0, 16, false);
        assert_eq!(b.stats().deflated_pages, 1);
    }
}
