//! Virtio memory balloon backend (device ID 5) with free-page reporting.
//!
//! Advertises `VIRTIO_BALLOON_F_DEFLATE_ON_OOM` and `VIRTIO_BALLOON_F_REPORTING`
//! so the Linux `virtio_balloon` / `page_reporting` driver returns idle guest
//! pages to the host via `madvise(MADV_DONTNEED)` without forcing a static
//! balloon target (`num_pages == 0`).

use std::sync::Arc;

use kvm_ioctls::VmFd;
use vm_memory::{Address, Bytes, GuestAddress, GuestMemory, GuestMemoryMmap, GuestMemoryRegion};

use super::devices::{avail_idx, avail_ring_entry, write_used, IrqState, VirtioBackend, VirtioQueueState};

const VIRTIO_ID_BALLOON: u32 = 5;
const VIRTIO_BALLOON_F_DEFLATE_ON_OOM: u64 = 1 << 2;
const VIRTIO_BALLOON_F_REPORTING: u64 = 1 << 5;
const VIRTIO_F_VERSION_1: u64 = 1 << 32;

const QUEUE_INFLATE: u16 = 0;
const QUEUE_DEFLATE: u16 = 1;
const QUEUE_REPORTING: u16 = 2;
const QUEUE_COUNT: usize = 3;
const QUEUE_MAX_SIZE: u16 = 128;

const VRING_DESC_F_NEXT: u16 = 1;
const BALLOON_PAGE_SIZE: u64 = 4096;

#[derive(Clone, Copy)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

fn read_desc(mem: &GuestMemoryMmap, desc_addr: u64, idx: u16) -> Desc {
    let off = idx as u64 * 16;
    Desc {
        addr: mem.read_obj(GuestAddress(desc_addr + off)).unwrap_or(0),
        len: mem.read_obj(GuestAddress(desc_addr + off + 8)).unwrap_or(0),
        flags: mem.read_obj(GuestAddress(desc_addr + off + 12)).unwrap_or(0),
        next: mem.read_obj(GuestAddress(desc_addr + off + 14)).unwrap_or(0),
    }
}

fn host_page_size() -> usize {
    let sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if sz > 0 { sz as usize } else { 4096 }
}

/// Advise the host kernel that `[gpa, gpa + len)` is no longer needed.
/// Aligns strictly inward to host page boundaries and stays within a single
/// guest memory region so adjacent live pages are never touched.
pub(crate) fn discard_guest_range(mem: &GuestMemoryMmap, gpa: u64, len: u64) -> usize {
    if len == 0 {
        return 0;
    }
    let Some(end_gpa) = gpa.checked_add(len) else {
        return 0;
    };
    let Some(region) = mem.find_region(GuestAddress(gpa)) else {
        return 0;
    };
    let region_end = region.start_addr().raw_value().saturating_add(region.len());
    if end_gpa > region_end {
        return 0;
    }
    let Ok(host_ptr) = mem.get_host_address(GuestAddress(gpa)) else {
        return 0;
    };

    let ps = host_page_size();
    let mask = ps - 1;
    let raw_start = host_ptr as usize;
    let Some(raw_end) = raw_start.checked_add(len as usize) else {
        return 0;
    };
    let aligned_start = (raw_start.saturating_add(mask)) & !mask;
    let aligned_end = raw_end & !mask;
    if aligned_end <= aligned_start {
        return 0;
    }
    let discard_len = aligned_end - aligned_start;
    let rc = unsafe {
        libc::madvise(
            aligned_start as *mut libc::c_void,
            discard_len,
            libc::MADV_DONTNEED,
        )
    };
    if rc == 0 { discard_len } else { 0 }
}

pub struct VirtioBalloonBackend {
    num_pages: u32,
    actual: u32,
    reclaimed_bytes: u64,
}

impl VirtioBalloonBackend {
    pub fn new() -> Self {
        Self {
            num_pages: 0,
            actual: 0,
            reclaimed_bytes: 0,
        }
    }

    fn process_inflate(&mut self, q: &mut VirtioQueueState, mem: &GuestMemoryMmap) -> bool {
        if !q.ready || q.size == 0 {
            return false;
        }
        let avail = avail_idx(mem, q.avail_addr);
        if q.last_avail_idx == avail {
            return false;
        }
        let head = avail_ring_entry(mem, q.avail_addr, q.size, q.last_avail_idx);
        let mut idx = head;
        let mut steps = 0u16;
        loop {
            let d = read_desc(mem, q.desc_addr, idx);
            let pfn_count = (d.len as usize) / 4;
            for i in 0..pfn_count {
                if let Ok(pfn) = mem.read_obj::<u32>(GuestAddress(d.addr + (i as u64) * 4)) {
                    let gpa = (pfn as u64) * BALLOON_PAGE_SIZE;
                    self.reclaimed_bytes = self
                        .reclaimed_bytes
                        .saturating_add(discard_guest_range(mem, gpa, BALLOON_PAGE_SIZE) as u64);
                }
            }
            steps += 1;
            if (d.flags & VRING_DESC_F_NEXT) == 0 || steps >= q.size {
                break;
            }
            idx = d.next;
        }
        let used_idx = mem
            .read_obj::<u16>(GuestAddress(q.used_addr + 2))
            .unwrap_or(0);
        write_used(mem, q.used_addr, q.size, used_idx, head as u32, 0);
        q.last_avail_idx = q.last_avail_idx.wrapping_add(1);
        true
    }

    fn process_deflate(&mut self, q: &mut VirtioQueueState, mem: &GuestMemoryMmap) -> bool {
        if !q.ready || q.size == 0 {
            return false;
        }
        let avail = avail_idx(mem, q.avail_addr);
        if q.last_avail_idx == avail {
            return false;
        }
        let head = avail_ring_entry(mem, q.avail_addr, q.size, q.last_avail_idx);
        let used_idx = mem
            .read_obj::<u16>(GuestAddress(q.used_addr + 2))
            .unwrap_or(0);
        write_used(mem, q.used_addr, q.size, used_idx, head as u32, 0);
        q.last_avail_idx = q.last_avail_idx.wrapping_add(1);
        true
    }

    fn process_reporting(&mut self, q: &mut VirtioQueueState, mem: &GuestMemoryMmap) -> bool {
        if !q.ready || q.size == 0 {
            return false;
        }
        let avail = avail_idx(mem, q.avail_addr);
        if q.last_avail_idx == avail {
            return false;
        }
        let head = avail_ring_entry(mem, q.avail_addr, q.size, q.last_avail_idx);
        let mut idx = head;
        let mut steps = 0u16;
        loop {
            let d = read_desc(mem, q.desc_addr, idx);
            if d.len > 0 {
                self.reclaimed_bytes = self
                    .reclaimed_bytes
                    .saturating_add(discard_guest_range(mem, d.addr, d.len as u64) as u64);
            }
            steps += 1;
            if (d.flags & VRING_DESC_F_NEXT) == 0 || steps >= q.size {
                break;
            }
            idx = d.next;
        }
        let used_idx = mem
            .read_obj::<u16>(GuestAddress(q.used_addr + 2))
            .unwrap_or(0);
        write_used(mem, q.used_addr, q.size, used_idx, head as u32, 0);
        q.last_avail_idx = q.last_avail_idx.wrapping_add(1);
        true
    }
}

impl VirtioBackend for VirtioBalloonBackend {
    fn device_id(&self) -> u32 {
        VIRTIO_ID_BALLOON
    }

    fn device_features(&self) -> u64 {
        VIRTIO_F_VERSION_1 | VIRTIO_BALLOON_F_DEFLATE_ON_OOM | VIRTIO_BALLOON_F_REPORTING
    }

    fn queue_count(&self) -> usize {
        QUEUE_COUNT
    }

    fn queue_max_size(&self) -> u16 {
        QUEUE_MAX_SIZE
    }

    fn config_read(&self, offset: u64) -> u32 {
        match offset {
            0 => self.num_pages,
            4 => self.actual,
            _ => 0,
        }
    }

    fn config_write(&mut self, offset: u64, value: u32) {
        if offset == 4 {
            self.actual = value;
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
        match queue_idx {
            QUEUE_INFLATE => self.process_inflate(q, mem),
            QUEUE_DEFLATE => self.process_deflate(q, mem),
            QUEUE_REPORTING => self.process_reporting(q, mem),
            _ => false,
        }
    }

    fn reset(&mut self) {
        self.num_pages = 0;
        self.actual = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_mem(size: usize) -> GuestMemoryMmap {
        GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0x4000_0000), size)]).unwrap()
    }

    fn write_desc_entry(mem: &GuestMemoryMmap, desc_addr: u64, idx: u16, addr: u64, len: u32, flags: u16, next: u16) {
        let off = desc_addr + (idx as u64) * 16;
        mem.write_obj(addr, GuestAddress(off)).unwrap();
        mem.write_obj(len, GuestAddress(off + 8)).unwrap();
        mem.write_obj(flags, GuestAddress(off + 12)).unwrap();
        mem.write_obj(next, GuestAddress(off + 14)).unwrap();
    }

    #[test]
    fn balloon_advertises_reporting_and_three_queues() {
        let mut b = VirtioBalloonBackend::new();
        assert_eq!(b.device_id(), 5);
        assert_eq!(b.queue_count(), 3);
        let feat = b.device_features();
        assert_ne!(feat & VIRTIO_F_VERSION_1, 0);
        assert_ne!(feat & VIRTIO_BALLOON_F_DEFLATE_ON_OOM, 0);
        assert_ne!(feat & VIRTIO_BALLOON_F_REPORTING, 0);
        assert_eq!(b.config_read(0), 0);
        b.config_write(4, 42);
        assert_eq!(b.config_read(4), 42);
        b.reset();
        assert_eq!(b.config_read(4), 0);
    }

    #[test]
    fn reporting_vq_madvise_dontneed_zeroes_reported_pages_only() {
        let ps = host_page_size();
        let mem = test_mem(ps * 8);
        let base = 0x4000_0000u64;

        // Place rings in page 0; fill pages 2, 3, 4 with 0xAA.
        let desc_addr = base;
        let avail_addr = base + 0x200;
        let used_addr = base + 0x400;

        let p2 = base + (ps * 2) as u64;
        let p3 = base + (ps * 3) as u64;
        let p4 = base + (ps * 4) as u64;
        let fill = vec![0xAAu8; ps];
        mem.write_slice(&fill, GuestAddress(p2)).unwrap();
        mem.write_slice(&fill, GuestAddress(p3)).unwrap();
        mem.write_slice(&fill, GuestAddress(p4)).unwrap();

        // Chain reporting pages 2 and 3; leave page 4 untouched.
        write_desc_entry(&mem, desc_addr, 0, p2, ps as u32, VRING_DESC_F_NEXT, 1);
        write_desc_entry(&mem, desc_addr, 1, p3, ps as u32, 0, 0);
        mem.write_obj::<u16>(0, GuestAddress(avail_addr + 4)).unwrap();
        mem.write_obj::<u16>(1, GuestAddress(avail_addr + 2)).unwrap();

        let mut q = VirtioQueueState::new(QUEUE_MAX_SIZE);
        q.size = 16;
        q.ready = true;
        q.desc_addr = desc_addr;
        q.avail_addr = avail_addr;
        q.used_addr = used_addr;

        let mut b = VirtioBalloonBackend::new();
        assert!(b.process_reporting(&mut q, &mem));
        assert!(!b.process_reporting(&mut q, &mem));
        assert_eq!(q.last_avail_idx, 1);
        assert_eq!(mem.read_obj::<u16>(GuestAddress(used_addr + 2)).unwrap(), 1);
        assert_eq!(b.reclaimed_bytes, (ps * 2) as u64);

        let mut buf = vec![0xFFu8; ps];
        mem.read_slice(&mut buf, GuestAddress(p2)).unwrap();
        assert!(buf.iter().all(|&x| x == 0), "page 2 should be zeroed by MADV_DONTNEED");
        mem.read_slice(&mut buf, GuestAddress(p3)).unwrap();
        assert!(buf.iter().all(|&x| x == 0), "page 3 should be zeroed by MADV_DONTNEED");
        mem.read_slice(&mut buf, GuestAddress(p4)).unwrap();
        assert!(buf.iter().all(|&x| x == 0xAA), "page 4 must remain intact");
    }

    #[test]
    fn discard_guest_range_rejects_out_of_bounds_and_subpage() {
        let ps = host_page_size();
        let mem = test_mem(ps * 4);
        assert_eq!(discard_guest_range(&mem, 0x9000_0000, ps as u64), 0);
        assert_eq!(discard_guest_range(&mem, 0x4000_0000, 0), 0);
        assert_eq!(discard_guest_range(&mem, 0x4000_0000 + 16, (ps - 32) as u64), 0);
        assert_eq!(discard_guest_range(&mem, 0x4000_0000 + (ps * 3) as u64, (ps * 2) as u64), 0);
    }
}
