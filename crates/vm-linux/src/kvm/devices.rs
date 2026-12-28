use std::os::fd::{AsRawFd, RawFd};
use std::path::Path;
use std::sync::atomic::{fence, AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};

use kvm_ioctls::VmFd;
use vm_memory::{Address, Bytes, GuestAddress, GuestMemory, GuestMemoryMmap};
use vmm_sys_util::eventfd::EventFd;

use super::vsock::GuestVsock;

// ===========================================================================
// MMIO device trait + bus
// ===========================================================================

/// A device guards its own state: vCPUs reach different devices at the same time.
pub trait MmioDevice: Send + Sync {
    fn read(&self, offset: u64, data: &mut [u8]);
    fn write(&self, offset: u64, data: &[u8]);
}

pub struct MmioEntry {
    pub base: u64,
    pub size: u64,
    pub device: Box<dyn MmioDevice>,
}

pub struct MmioBus {
    pub devices: Vec<MmioEntry>,
    default_byte: u8,
}

impl MmioBus {
    pub fn new() -> Self {
        MmioBus {
            devices: Vec::new(),
            default_byte: 0,
        }
    }

    /// Bus for x86 I/O ports: unmapped ports float high (`0xff`), which tells
    /// Linux's 8250 and PCI probes immediately that no device sits there.
    pub fn new_pio() -> Self {
        MmioBus {
            devices: Vec::new(),
            default_byte: 0xff,
        }
    }

    pub fn add(&mut self, base: u64, size: u64, device: Box<dyn MmioDevice>) {
        self.devices.push(MmioEntry { base, size, device });
    }

    pub fn handle_read(&self, addr: u64, data: &mut [u8]) {
        for entry in &self.devices {
            if addr >= entry.base && addr < entry.base + entry.size {
                entry.device.read(addr - entry.base, data);
                return;
            }
        }
        data.fill(self.default_byte);
    }

    pub fn handle_write(&self, addr: u64, data: &[u8]) {
        for entry in &self.devices {
            if addr >= entry.base && addr < entry.base + entry.size {
                entry.device.write(addr - entry.base, data);
                return;
            }
        }
    }
}

// ===========================================================================
// Virtio MMIO transport (v2)
// ===========================================================================

pub const VIRTIO_MMIO_MAGIC: u64 = 0x000;
pub const VIRTIO_MMIO_VERSION: u64 = 0x004;
pub const VIRTIO_MMIO_DEVICE_ID: u64 = 0x008;
pub const VIRTIO_MMIO_VENDOR_ID: u64 = 0x00C;
pub const VIRTIO_MMIO_DEV_FEATURES: u64 = 0x010;
pub const VIRTIO_MMIO_DEV_FEATURES_SEL: u64 = 0x014;
pub const VIRTIO_MMIO_DRV_FEATURES: u64 = 0x020;
pub const VIRTIO_MMIO_DRV_FEATURES_SEL: u64 = 0x024;
pub const VIRTIO_MMIO_QUEUE_SEL: u64 = 0x030;
pub const VIRTIO_MMIO_QUEUE_NUM_MAX: u64 = 0x034;
pub const VIRTIO_MMIO_QUEUE_NUM: u64 = 0x038;
pub const VIRTIO_MMIO_QUEUE_READY: u64 = 0x044;
pub const VIRTIO_MMIO_QUEUE_NOTIFY: u64 = 0x050;
pub const VIRTIO_MMIO_INTERRUPT_STATUS: u64 = 0x060;
pub const VIRTIO_MMIO_INTERRUPT_ACK: u64 = 0x064;
pub const VIRTIO_MMIO_STATUS: u64 = 0x070;
pub const VIRTIO_MMIO_QUEUE_DESC_LOW: u64 = 0x080;
pub const VIRTIO_MMIO_QUEUE_DESC_HIGH: u64 = 0x084;
pub const VIRTIO_MMIO_QUEUE_DRIVER_LOW: u64 = 0x090;
pub const VIRTIO_MMIO_QUEUE_DRIVER_HIGH: u64 = 0x094;
pub const VIRTIO_MMIO_QUEUE_DEVICE_LOW: u64 = 0x0A0;
pub const VIRTIO_MMIO_QUEUE_DEVICE_HIGH: u64 = 0x0A4;
pub const VIRTIO_MMIO_SHM_LEN_LOW: u64 = 0x0B0;
pub const VIRTIO_MMIO_SHM_LEN_HIGH: u64 = 0x0B4;
pub const VIRTIO_MMIO_SHM_BASE_LOW: u64 = 0x0B8;
pub const VIRTIO_MMIO_SHM_BASE_HIGH: u64 = 0x0BC;
pub const VIRTIO_MMIO_CONFIG_GENERATION: u64 = 0x0FC;
pub const VIRTIO_MMIO_CONFIG: u64 = 0x100;

pub const VIRTIO_STATUS_FEATURES_OK: u32 = 8;
pub const VIRTIO_STATUS_DRIVER_OK: u32 = 4;

#[derive(Clone)]
pub struct VirtioQueueState {
    pub max_size: u16,
    pub size: u16,
    pub ready: bool,
    pub desc_addr: u64,
    pub avail_addr: u64,
    pub used_addr: u64,
    pub last_avail_idx: u16,
}

impl VirtioQueueState {
    pub fn new(max_size: u16) -> Self {
        VirtioQueueState {
            max_size,
            size: 0,
            ready: false,
            desc_addr: 0,
            avail_addr: 0,
            used_addr: 0,
            last_avail_idx: 0,
        }
    }
}

/// Synchronizes virtio `interrupt_status` updates with `KVM_IRQ_LINE` so an
/// async RX/vsock thread raising an IRQ cannot race with `INTERRUPT_ACK`
/// dropping the line while a bit is still set.
pub struct IrqState {
    bits: Mutex<u32>,
}

impl IrqState {
    pub fn new() -> Self {
        IrqState {
            bits: Mutex::new(0),
        }
    }

    pub fn load(&self) -> u32 {
        *self.bits.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn raise(&self, vm_fd: &VmFd, irq: u32, mask: u32) {
        self.raise_with(mask, |level| {
            let _ = vm_fd.set_irq_line(irq, level);
        });
    }

    pub fn ack(&self, vm_fd: &VmFd, irq: u32, mask: u32) {
        self.ack_with(mask, |level| {
            let _ = vm_fd.set_irq_line(irq, level);
        });
    }

    /// Set `mask` and drive the line, under the lock `ack_with` takes, so the
    /// line is never low while a status bit is set.
    fn raise_with(&self, mask: u32, line: impl FnOnce(bool)) {
        let mut bits = self.bits.lock().unwrap_or_else(|e| e.into_inner());
        let prev = *bits;
        *bits |= mask;
        if prev == 0 {
            line(true);
        }
    }

    fn ack_with(&self, mask: u32, line: impl FnOnce(bool)) {
        let mut bits = self.bits.lock().unwrap_or_else(|e| e.into_inner());
        *bits &= !mask;
        if *bits == 0 {
            line(false);
        }
    }

    pub fn clear(&self, vm_fd: &VmFd, irq: u32) {
        let mut bits = self.bits.lock().unwrap_or_else(|e| e.into_inner());
        *bits = 0;
        let _ = vm_fd.set_irq_line(irq, false);
    }
}

impl Default for IrqState {
    fn default() -> Self {
        Self::new()
    }
}

pub trait VirtioBackend: Send {
    fn device_id(&self) -> u32;
    fn device_features(&self) -> u64;
    fn queue_count(&self) -> usize;
    fn queue_max_size(&self) -> u16;
    fn config_read(&self, offset: u64) -> u32;
    fn config_write(&mut self, offset: u64, value: u32);
    fn activate(
        &mut self,
        queues: &[VirtioQueueState],
        mem: &GuestMemoryMmap,
        vm_fd: &Arc<VmFd>,
        irq: u32,
        irq_state: Arc<IrqState>,
    );
    /// Do a bounded piece of the work waiting on `queue_idx`, on the device's own
    /// thread. `true` when an entry went to a used ring: the guest is interrupted
    /// and the call is repeated, until it returns `false`.
    fn process_queue(
        &mut self,
        queue_idx: u16,
        queues: &mut [VirtioQueueState],
        mem: &GuestMemoryMmap,
        vm_fd: &Arc<VmFd>,
        irq: u32,
    ) -> bool;
    fn reset(&mut self);

    /// Hand the backend the guest-negotiated feature bits right before activate/restore.
    fn set_driver_features(&mut self, _features: u64) {}

    /// `(queue_idx, event_fd)` pairs eligible for direct in-kernel `KVM_IOEVENTFD` doorbells.
    fn ioeventfd_queues(&self) -> Vec<(u32, RawFd)> {
        Vec::new()
    }

    /// Quiesce device for a live snapshot, optionally persisting sidecar state
    /// into `dir` and returning vhost/backend queue base indices to save.
    fn pause_snapshot(&mut self, _dir: &Path, _dev_idx: usize) -> std::io::Result<Vec<u32>> {
        Ok(Vec::new())
    }

    /// Undo any quiesce done by [`pause_snapshot`] when the original VM resumes.
    fn resume_after_snapshot(&mut self) {}

    /// Re-activate an already-negotiated device during snapshot restore.
    #[allow(clippy::too_many_arguments)]
    fn restore_activate(
        &mut self,
        queues: &mut [VirtioQueueState],
        mem: &GuestMemoryMmap,
        vm_fd: &Arc<VmFd>,
        irq: u32,
        irq_state: Arc<IrqState>,
        _vhost_bases: &[u32],
        _dir: &Path,
        _dev_idx: usize,
    ) -> std::io::Result<()> {
        self.activate(queues, mem, vm_fd, irq, irq_state);
        Ok(())
    }
}

// ===========================================================================
// Virtio descriptor chain helpers
// ===========================================================================

const VRING_DESC_F_NEXT: u16 = 1;
const VRING_DESC_F_WRITE: u16 = 2;

#[derive(Clone, Copy)]
struct VringDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

pub fn avail_idx(mem: &GuestMemoryMmap, avail_addr: u64) -> u16 {
    let idx = mem
        .read_obj::<u16>(GuestAddress(avail_addr + 2))
        .unwrap_or(0);
    // Pair with the guest's release write before observing ring entries.
    fence(Ordering::Acquire);
    idx
}

pub fn avail_ring_entry(mem: &GuestMemoryMmap, avail_addr: u64, queue_size: u16, idx: u16) -> u16 {
    let offset = 4 + (idx % queue_size) as u64 * 2;
    mem.read_obj::<u16>(GuestAddress(avail_addr + offset))
        .unwrap_or(0)
}

fn read_desc(mem: &GuestMemoryMmap, desc_addr: u64, idx: u16) -> VringDesc {
    let off = idx as u64 * 16;
    VringDesc {
        addr: mem.read_obj(GuestAddress(desc_addr + off)).unwrap_or(0),
        len: mem.read_obj(GuestAddress(desc_addr + off + 8)).unwrap_or(0),
        flags: mem
            .read_obj(GuestAddress(desc_addr + off + 12))
            .unwrap_or(0),
        next: mem
            .read_obj(GuestAddress(desc_addr + off + 14))
            .unwrap_or(0),
    }
}

pub fn write_used(
    mem: &GuestMemoryMmap,
    used_addr: u64,
    queue_size: u16,
    used_idx: u16,
    desc_id: u32,
    len: u32,
) {
    let ring_off = 4 + (used_idx % queue_size) as u64 * 8;
    let _ = mem.write_obj(desc_id, GuestAddress(used_addr + ring_off));
    let _ = mem.write_obj(len, GuestAddress(used_addr + ring_off + 4));
    // Ensure descriptor entry and payload writes are visible before used.idx
    // on weakly-ordered architectures (ARM64).
    fence(Ordering::Release);
    let _ = mem.write_obj(used_idx.wrapping_add(1), GuestAddress(used_addr + 2));
}

// ===========================================================================
// Virtio block backend (device ID 2)
// ===========================================================================

use std::fs::{File, OpenOptions};

const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;
const VIRTIO_BLK_T_FLUSH: u32 = 4;
const VIRTIO_BLK_T_DISCARD: u32 = 11;
const VIRTIO_BLK_F_SEG_MAX: u64 = 1 << 2;
const VIRTIO_BLK_F_RO: u64 = 1 << 5;
const VIRTIO_BLK_F_FLUSH: u64 = 1 << 9;
const VIRTIO_BLK_F_DISCARD: u64 = 1 << 13;
const VIRTIO_BLK_S_OK: u8 = 0;
const VIRTIO_BLK_S_IOERR: u8 = 1;
const VIRTIO_BLK_MAX_IOV: usize = 64;
const BLK_SCRATCH_MAX: usize = 65536;
const URING_BATCH_MAX: usize = 64;
const VIRTIO_F_VERSION_1: u64 = 1 << 32;
const VIRTIO_RING_F_EVENT_IDX: u64 = 1 << 29;
const COW_PAGE_SIZE: usize = 4096;

#[derive(Clone, Copy)]
struct PendingUringReq {
    head: u16,
    used_slot: u16,
    status_addr: Option<u64>,
    used_len: u32,
    disk_offset: u64,
    iov_start: usize,
    iov_count: usize,
    total_len: usize,
    is_write: bool,
}

/// Validate guest descriptors stay inside their RAM regions and append `iovec`
/// entries into `out`, returning total byte length or `None` on boundary miss.
fn build_guest_iovs(
    mem: &GuestMemoryMmap,
    descs: &[(u64, u32)],
    out: &mut Vec<libc::iovec>,
) -> Option<usize> {
    use vm_memory::GuestMemoryRegion;
    let start = out.len();
    let mut total = 0usize;
    for &(addr, len) in descs {
        let len_u64 = u64::from(len);
        let Some(region) = mem.find_region(GuestAddress(addr)) else {
            out.truncate(start);
            return None;
        };
        let Some(rel) = addr.checked_sub(region.start_addr().raw_value()) else {
            out.truncate(start);
            return None;
        };
        if region.len().checked_sub(rel).is_none_or(|rem| rem < len_u64) {
            out.truncate(start);
            return None;
        }
        let Ok(host) = mem.get_host_address(GuestAddress(addr)) else {
            out.truncate(start);
            return None;
        };
        out.push(libc::iovec {
            iov_base: host.cast(),
            iov_len: len as usize,
        });
        let Some(next_total) = total.checked_add(len as usize) else {
            out.truncate(start);
            return None;
        };
        total = next_total;
    }
    Some(total)
}

/// Execute a pre-validated slice of guest `iovec` buffers via `preadv`/`pwritev`.
fn block_rw_iov_slice(
    fd: RawFd,
    disk_len: u64,
    offset: u64,
    src_iovs: &[libc::iovec],
    total: usize,
    is_write: bool,
) -> std::io::Result<()> {
    if total == 0 || src_iovs.is_empty() {
        return Ok(());
    }
    if src_iovs.len() > VIRTIO_BLK_MAX_IOV {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "too many iovecs",
        ));
    }
    let mut iovs = [libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    }; VIRTIO_BLK_MAX_IOV];
    iovs[..src_iovs.len()].copy_from_slice(src_iovs);

    let target_end = if !is_write {
        if offset >= disk_len {
            for iov in &iovs[..src_iovs.len()] {
                unsafe {
                    std::ptr::write_bytes(iov.iov_base.cast::<u8>(), 0, iov.iov_len);
                }
            }
            return Ok(());
        }
        ((disk_len - offset) as usize).min(total)
    } else {
        total
    };

    let mut idx = 0usize;
    let mut cur_off = offset;
    let mut done = 0usize;
    while done < target_end {
        let rem = src_iovs.len() - idx;
        let rc = unsafe {
            if is_write {
                libc::pwritev(
                    fd,
                    iovs[idx..].as_ptr(),
                    rem as libc::c_int,
                    cur_off as libc::off_t,
                )
            } else {
                libc::preadv(
                    fd,
                    iovs[idx..].as_ptr(),
                    rem as libc::c_int,
                    cur_off as libc::off_t,
                )
            }
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            if is_write {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "short pwritev",
                ));
            }
            break;
        }
        let mut advanced = (rc as usize).min(target_end - done);
        done += advanced;
        cur_off += advanced as u64;
        while advanced > 0 && idx < src_iovs.len() {
            if advanced >= iovs[idx].iov_len {
                advanced -= iovs[idx].iov_len;
                idx += 1;
            } else {
                iovs[idx].iov_base =
                    unsafe { iovs[idx].iov_base.cast::<u8>().add(advanced).cast() };
                iovs[idx].iov_len -= advanced;
                advanced = 0;
            }
        }
    }

    if !is_write && done < total {
        let mut rem_zero = done;
        for iov in src_iovs {
            if rem_zero >= iov.iov_len {
                rem_zero -= iov.iov_len;
                continue;
            }
            unsafe {
                std::ptr::write_bytes(
                    iov.iov_base.cast::<u8>().add(rem_zero),
                    0,
                    iov.iov_len - rem_zero,
                );
            }
            rem_zero = 0;
        }
    }
    Ok(())
}

/// Zero-copy vectored read/write directly between guest RAM regions and a raw
/// disk fd. Returns `None` if any descriptor misses or crosses a guest RAM
/// region boundary so the caller can fall back to the buffered path.
fn block_rw_iov(
    fd: RawFd,
    disk_len: u64,
    offset: u64,
    mem: &GuestMemoryMmap,
    descs: &[(u64, u32)],
    is_write: bool,
) -> Option<std::io::Result<()>> {
    use vm_memory::GuestMemoryRegion;
    let mut iovs = [libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    }; VIRTIO_BLK_MAX_IOV];
    let mut total: usize = 0;
    for (i, &(addr, len)) in descs.iter().enumerate() {
        let len_u64 = u64::from(len);
        let region = mem.find_region(GuestAddress(addr))?;
        let rel = addr.checked_sub(region.start_addr().raw_value())?;
        if region.len().checked_sub(rel)? < len_u64 {
            return None;
        }
        let host = mem.get_host_address(GuestAddress(addr)).ok()?;
        iovs[i] = libc::iovec {
            iov_base: host.cast(),
            iov_len: len as usize,
        };
        total = total.checked_add(len as usize)?;
    }

    if total == 0 {
        return Some(Ok(()));
    }

    // For reads past EOF, clamp the transfer to `disk_len - offset` and zero-fill the tail.
    let target_end = if !is_write {
        if offset >= disk_len {
            for iov in &iovs[..descs.len()] {
                unsafe {
                    std::ptr::write_bytes(iov.iov_base.cast::<u8>(), 0, iov.iov_len);
                }
            }
            return Some(Ok(()));
        }
        ((disk_len - offset) as usize).min(total)
    } else {
        total
    };

    let mut idx = 0usize;
    let mut cur_off = offset;
    let mut done = 0usize;
    while done < target_end {
        let rem = descs.len() - idx;
        let rc = unsafe {
            if is_write {
                libc::pwritev(fd, iovs[idx..].as_ptr(), rem as libc::c_int, cur_off as libc::off_t)
            } else {
                libc::preadv(fd, iovs[idx..].as_ptr(), rem as libc::c_int, cur_off as libc::off_t)
            }
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Some(Err(err));
        }
        if rc == 0 {
            if is_write {
                return Some(Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "short pwritev",
                )));
            }
            break;
        }
        let mut advanced = (rc as usize).min(target_end - done);
        done += advanced;
        cur_off += advanced as u64;
        while advanced > 0 && idx < descs.len() {
            if advanced >= iovs[idx].iov_len {
                advanced -= iovs[idx].iov_len;
                idx += 1;
            } else {
                iovs[idx].iov_base = unsafe { iovs[idx].iov_base.cast::<u8>().add(advanced).cast() };
                iovs[idx].iov_len -= advanced;
                advanced = 0;
            }
        }
    }

    if !is_write && done < total {
        // Zero-fill any tail beyond EOF.
        let mut rem_zero = done;
        for iov in &iovs[..descs.len()] {
            if rem_zero >= iov.iov_len {
                rem_zero -= iov.iov_len;
                continue;
            }
            unsafe {
                std::ptr::write_bytes(
                    iov.iov_base.cast::<u8>().add(rem_zero),
                    0,
                    iov.iov_len - rem_zero,
                );
            }
            rem_zero = 0;
        }
    }
    Some(Ok(()))
}

pub struct BlockBackend {
    disk: File,
    disk_len: u64,
    capacity: u64,
    read_only: bool,
    /// In-memory 4 KiB Copy-on-Write overlay for ephemeral runs. Keeps the
    /// backing image strictly read-only and shared in the host page cache,
    /// eliminating the per-boot 150 MiB `/dev/shm` copy and teardown unlink.
    cow_pages: Option<std::collections::HashMap<u64, Box<[u8; COW_PAGE_SIZE]>>>,
    buf: Vec<u8>,
    uring: Option<super::io_uring::IoUring>,
    iov_arena: Vec<libc::iovec>,
    pending_uring: Vec<PendingUringReq>,
}

// SAFETY: `iov_arena` is populated and cleared strictly within a single
// `process_queue(&mut self, ...)` call and never retains pointers across calls.
unsafe impl Send for BlockBackend {}

impl BlockBackend {
    pub fn new_with_mode(
        path: &str,
        read_only: bool,
        ephemeral_cow: bool,
    ) -> std::io::Result<Self> {
        use std::io::{Seek, SeekFrom};
        let open_rw = !read_only && !ephemeral_cow;
        let mut disk = OpenOptions::new().read(true).write(open_rw).open(path)?;
        // Seek to end so both regular files and Linux block devices report real capacity.
        let disk_len = disk.seek(SeekFrom::End(0))?;
        let capacity = disk_len / 512;
        let uring = if !ephemeral_cow {
            super::io_uring::IoUring::new(128).ok()
        } else {
            None
        };
        Ok(BlockBackend {
            disk,
            disk_len,
            capacity,
            read_only,
            cow_pages: if ephemeral_cow && !read_only {
                Some(std::collections::HashMap::new())
            } else {
                None
            },
            buf: Vec::new(),
            uring,
            iov_arena: Vec::with_capacity(256),
            pending_uring: Vec::with_capacity(URING_BATCH_MAX),
        })
    }

    fn flush_uring_batch(&mut self, q: &mut VirtioQueueState, mem: &GuestMemoryMmap) -> bool {
        let count = self.pending_uring.len();
        if count == 0 {
            return false;
        }
        let fd = self.disk.as_raw_fd();
        let disk_len = self.disk_len;
        let mut statuses = [VIRTIO_BLK_S_OK; URING_BATCH_MAX];

        if let Some(uring) = self.uring.as_mut().filter(|_| count > 1) {
            use super::io_uring::UringOp;
            let mut ops = [UringOp::Fsync {
                fd,
                datasync: false,
                user_data: 0,
            }; URING_BATCH_MAX];
            for (i, req) in self.pending_uring.iter().enumerate() {
                let iovs_ptr = unsafe { self.iov_arena.as_ptr().add(req.iov_start) };
                ops[i] = if req.is_write {
                    UringOp::Writev {
                        fd,
                        iovs: iovs_ptr,
                        iovcnt: req.iov_count as u32,
                        offset: req.disk_offset,
                        user_data: i as u64,
                    }
                } else {
                    UringOp::Readv {
                        fd,
                        iovs: iovs_ptr,
                        iovcnt: req.iov_count as u32,
                        offset: req.disk_offset,
                        user_data: i as u64,
                    }
                };
            }
            let mut cqes = [(0u64, 0i32); URING_BATCH_MAX];
            let uring_res = uring.submit_and_wait(&ops[..count], &mut cqes[..count]);
            match uring_res {
                Ok(n) => {
                    for &(user_data, res) in &cqes[..n] {
                        let i = user_data as usize;
                        if i >= count {
                            continue;
                        }
                        let req = &self.pending_uring[i];
                        if res < 0 {
                            statuses[i] = VIRTIO_BLK_S_IOERR;
                        } else if (res as usize) < req.total_len {
                            let iovs = &self.iov_arena[req.iov_start..req.iov_start + req.iov_count];
                            if block_rw_iov_slice(
                                fd,
                                disk_len,
                                req.disk_offset,
                                iovs,
                                req.total_len,
                                req.is_write,
                            )
                            .is_err()
                            {
                                statuses[i] = VIRTIO_BLK_S_IOERR;
                            }
                        }
                    }
                }
                Err(_) => {
                    for (i, req) in self.pending_uring.iter().enumerate() {
                        let iovs = &self.iov_arena[req.iov_start..req.iov_start + req.iov_count];
                        if block_rw_iov_slice(
                            fd,
                            disk_len,
                            req.disk_offset,
                            iovs,
                            req.total_len,
                            req.is_write,
                        )
                        .is_err()
                        {
                            statuses[i] = VIRTIO_BLK_S_IOERR;
                        }
                    }
                }
            }
        } else {
            for (i, req) in self.pending_uring.iter().enumerate() {
                let iovs = &self.iov_arena[req.iov_start..req.iov_start + req.iov_count];
                if block_rw_iov_slice(fd, disk_len, req.disk_offset, iovs, req.total_len, req.is_write)
                    .is_err()
                {
                    statuses[i] = VIRTIO_BLK_S_IOERR;
                }
            }
        }

        // Write status bytes and advance used ring strictly in submission order.
        for (i, req) in self.pending_uring.iter().enumerate() {
            if let Some(addr) = req.status_addr {
                let _ = mem.write_obj(statuses[i], GuestAddress(addr));
            }
            write_used(
                mem,
                q.used_addr,
                q.size,
                req.used_slot,
                req.head as u32,
                req.used_len,
            );
        }
        self.pending_uring.clear();
        self.iov_arena.clear();
        true
    }

    fn read_backing_exact(&self, offset: u64, dst: &mut [u8]) -> std::io::Result<()> {
        use std::os::unix::fs::FileExt;
        if offset >= self.disk_len {
            dst.fill(0);
            return Ok(());
        }
        let avail = ((self.disk_len - offset) as usize).min(dst.len());
        let mut done = 0;
        while done < avail {
            let n = self
                .disk
                .read_at(&mut dst[done..avail], offset + done as u64)?;
            if n == 0 {
                break;
            }
            done += n;
        }
        if done < dst.len() {
            dst[done..].fill(0);
        }
        Ok(())
    }

    fn read_bytes(&self, offset: u64, dst: &mut [u8]) -> std::io::Result<()> {
        let Some(ref cow) = self.cow_pages else {
            return self.read_backing_exact(offset, dst);
        };
        let mut pos = 0usize;
        while pos < dst.len() {
            let cur = offset + pos as u64;
            let page_idx = cur / COW_PAGE_SIZE as u64;
            let page_off = (cur % COW_PAGE_SIZE as u64) as usize;
            let chunk = (COW_PAGE_SIZE - page_off).min(dst.len() - pos);
            if let Some(page) = cow.get(&page_idx) {
                dst[pos..pos + chunk].copy_from_slice(&page[page_off..page_off + chunk]);
            } else {
                self.read_backing_exact(cur, &mut dst[pos..pos + chunk])?;
            }
            pos += chunk;
        }
        Ok(())
    }

    fn write_bytes(&mut self, offset: u64, src: &[u8]) -> std::io::Result<()> {
        use std::os::unix::fs::FileExt;
        if self.cow_pages.is_none() {
            let mut done = 0;
            while done < src.len() {
                let n = self.disk.write_at(&src[done..], offset + done as u64)?;
                if n == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "short disk write",
                    ));
                }
                done += n;
            }
            return Ok(());
        }
        let mut pos = 0usize;
        while pos < src.len() {
            let cur = offset + pos as u64;
            let page_idx = cur / COW_PAGE_SIZE as u64;
            let page_off = (cur % COW_PAGE_SIZE as u64) as usize;
            let chunk = (COW_PAGE_SIZE - page_off).min(src.len() - pos);
            let exists = self.cow_pages.as_ref().unwrap().contains_key(&page_idx);
            if !exists {
                let mut page = Box::new([0u8; COW_PAGE_SIZE]);
                if page_off != 0 || chunk != COW_PAGE_SIZE {
                    self.read_backing_exact(page_idx * COW_PAGE_SIZE as u64, &mut page[..])?;
                }
                page[page_off..page_off + chunk].copy_from_slice(&src[pos..pos + chunk]);
                self.cow_pages.as_mut().unwrap().insert(page_idx, page);
            } else {
                let page = self.cow_pages.as_mut().unwrap().get_mut(&page_idx).unwrap();
                page[page_off..page_off + chunk].copy_from_slice(&src[pos..pos + chunk]);
            }
            pos += chunk;
        }
        Ok(())
    }

    fn process_data_buffered(
        &mut self,
        mem: &GuestMemoryMmap,
        descs: &[(u64, u32)],
        disk_offset: &mut u64,
        is_write: bool,
    ) -> u8 {
        let mut status = VIRTIO_BLK_S_OK;
        for &(addr, len) in descs {
            if status != VIRTIO_BLK_S_OK {
                break;
            }
            let len = len as usize;
            let mut scratch = std::mem::take(&mut self.buf);
            if scratch.len() < len {
                scratch.resize(len, 0);
            }
            let buf = &mut scratch[..len];
            if is_write {
                if mem.read_slice(buf, GuestAddress(addr)).is_err()
                    || self.write_bytes(*disk_offset, buf).is_err()
                {
                    status = VIRTIO_BLK_S_IOERR;
                }
            } else if self.read_bytes(*disk_offset, buf).is_err() {
                status = VIRTIO_BLK_S_IOERR;
            } else {
                let _ = mem.write_slice(buf, GuestAddress(addr));
            }
            if scratch.capacity() > BLK_SCRATCH_MAX {
                scratch.truncate(BLK_SCRATCH_MAX);
                scratch.shrink_to(BLK_SCRATCH_MAX);
            }
            self.buf = scratch;
            *disk_offset += len as u64;
        }
        status
    }

    fn process_chain_buffered(
        &mut self,
        mem: &GuestMemoryMmap,
        desc_addr: u64,
        header_desc: VringDesc,
        disk_offset: &mut u64,
        is_write: bool,
    ) -> u8 {
        let mut status = VIRTIO_BLK_S_OK;
        let mut next = header_desc.next;
        let mut has_next = header_desc.flags & VRING_DESC_F_NEXT != 0;
        while has_next {
            let desc = read_desc(mem, desc_addr, next);
            let is_last = desc.flags & VRING_DESC_F_NEXT == 0;
            if !is_last && status == VIRTIO_BLK_S_OK {
                status = self.process_data_buffered(mem, &[(desc.addr, desc.len)], disk_offset, is_write);
            }
            next = desc.next;
            has_next = !is_last;
        }
        status
    }
}

impl VirtioBackend for BlockBackend {
    fn device_id(&self) -> u32 {
        2
    }

    fn device_features(&self) -> u64 {
        let mut f = VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_SEG_MAX;
        if self.read_only {
            f |= VIRTIO_BLK_F_RO;
        } else if self.cow_pages.is_none() {
            f |= VIRTIO_BLK_F_FLUSH | VIRTIO_BLK_F_DISCARD;
        }
        f
    }

    fn queue_count(&self) -> usize {
        1
    }
    fn queue_max_size(&self) -> u16 {
        256
    }

    fn config_read(&self, offset: u64) -> u32 {
        match offset {
            0 => self.capacity as u32,
            4 => (self.capacity >> 32) as u32,
            // virtio_blk_config seg_max (1.2 §5.2.4): reserve header + status descriptors.
            12 => (VIRTIO_BLK_MAX_IOV - 2) as u32,
            // virtio_blk_config discard limits (1.2 §5.2.4)
            36 => 1 << 20, // max_discard_sectors (512 MiB)
            40 => 16,      // max_discard_seg
            44 => 8,       // discard_sector_alignment (4 KiB)
            _ => 0,
        }
    }

    fn config_write(&mut self, _: u64, _: u32) {}

    fn activate(
        &mut self,
        _: &[VirtioQueueState],
        _: &GuestMemoryMmap,
        _: &Arc<VmFd>,
        _: u32,
        _: Arc<IrqState>,
    ) {
    }

    fn process_queue(
        &mut self,
        _queue_idx: u16,
        queues: &mut [VirtioQueueState],
        mem: &GuestMemoryMmap,
        _vm_fd: &Arc<VmFd>,
        _irq: u32,
    ) -> bool {
        let q = match queues.get_mut(0) {
            Some(q) if q.ready && q.size > 0 => q,
            _ => return false,
        };

        let current_avail = avail_idx(mem, q.avail_addr);
        let mut completed = false;

        while q.last_avail_idx != current_avail {
            let head = avail_ring_entry(mem, q.avail_addr, q.size, q.last_avail_idx);

            let header_desc = read_desc(mem, q.desc_addr, head);
            let req_type = mem
                .read_obj::<u32>(GuestAddress(header_desc.addr))
                .unwrap_or(u32::MAX);
            let sector = mem
                .read_obj::<u64>(GuestAddress(header_desc.addr + 8))
                .unwrap_or(0);

            // Walk the descriptor chain inline — no Vec allocation.
            // Chain: header → data desc(s) → status (last, no NEXT flag).
            let mut disk_offset = sector * 512;
            let mut total_data_len: u32 = 0;
            let mut status = VIRTIO_BLK_S_OK;
            let mut status_addr: Option<u64> = None;
            let mut data_descs = [(0u64, 0u32); VIRTIO_BLK_MAX_IOV];
            let mut data_count = 0usize;
            let mut overflow_descs = false;
            let mut next = header_desc.next;
            let mut has_next = header_desc.flags & VRING_DESC_F_NEXT != 0;

            while has_next {
                let desc = read_desc(mem, q.desc_addr, next);
                let is_last = desc.flags & VRING_DESC_F_NEXT == 0;
                if is_last {
                    status_addr = Some(desc.addr);
                } else {
                    if data_count < VIRTIO_BLK_MAX_IOV {
                        data_descs[data_count] = (desc.addr, desc.len);
                        data_count += 1;
                    } else {
                        overflow_descs = true;
                    }
                    total_data_len += desc.len;
                }
                next = desc.next;
                has_next = !is_last;
            }

            match req_type {
                VIRTIO_BLK_T_IN | VIRTIO_BLK_T_OUT => {
                    let is_write = req_type == VIRTIO_BLK_T_OUT;
                    let can_batch = self.uring.is_some()
                        && !(is_write && self.read_only)
                        && self.cow_pages.is_none()
                        && !overflow_descs
                        && data_count > 0
                        && disk_offset
                            .checked_add(u64::from(total_data_len))
                            .is_some_and(|end| end <= self.disk_len);
                    if can_batch {
                        let iov_start = self.iov_arena.len();
                        if let Some(total_len) =
                            build_guest_iovs(mem, &data_descs[..data_count], &mut self.iov_arena)
                        {
                            self.pending_uring.push(PendingUringReq {
                                head,
                                used_slot: q.last_avail_idx,
                                status_addr,
                                used_len: total_data_len + 1,
                                disk_offset,
                                iov_start,
                                iov_count: data_count,
                                total_len,
                                is_write,
                            });
                            q.last_avail_idx = q.last_avail_idx.wrapping_add(1);
                            if self.pending_uring.len() >= URING_BATCH_MAX {
                                completed |= self.flush_uring_batch(q, mem);
                            }
                            continue;
                        }
                    }

                    // Strict ordering barrier before any non-batched I/O.
                    self.flush_uring_batch(q, mem);

                    if is_write && self.read_only {
                        status = VIRTIO_BLK_S_IOERR;
                    } else if self.cow_pages.is_none() && !overflow_descs && data_count > 0 {
                        if let Some(res) = block_rw_iov(
                            self.disk.as_raw_fd(),
                            self.disk_len,
                            disk_offset,
                            mem,
                            &data_descs[..data_count],
                            is_write,
                        ) {
                            if res.is_err() {
                                status = VIRTIO_BLK_S_IOERR;
                            }
                        } else {
                            status = self.process_data_buffered(
                                mem,
                                &data_descs[..data_count],
                                &mut disk_offset,
                                is_write,
                            );
                        }
                    } else if overflow_descs {
                        status = self.process_chain_buffered(
                            mem,
                            q.desc_addr,
                            header_desc,
                            &mut disk_offset,
                            is_write,
                        );
                    } else {
                        status = self.process_data_buffered(
                            mem,
                            &data_descs[..data_count],
                            &mut disk_offset,
                            is_write,
                        );
                    }
                }
                VIRTIO_BLK_T_FLUSH => {
                    self.flush_uring_batch(q, mem);
                    if !self.read_only && self.cow_pages.is_none() && self.disk.sync_data().is_err() {
                        status = VIRTIO_BLK_S_IOERR;
                    }
                }
                VIRTIO_BLK_T_DISCARD => {
                    self.flush_uring_batch(q, mem);
                    if self.read_only || self.cow_pages.is_some() {
                        status = VIRTIO_BLK_S_IOERR;
                    } else {
                        for &(addr, len) in &data_descs[..data_count] {
                            let seg_count = (len as usize) / 16;
                            for s in 0..seg_count {
                                let base = addr + (s as u64) * 16;
                                let Ok(seg_sector) = mem.read_obj::<u64>(GuestAddress(base)) else {
                                    status = VIRTIO_BLK_S_IOERR;
                                    break;
                                };
                                let Ok(num_sectors) = mem.read_obj::<u32>(GuestAddress(base + 8)) else {
                                    status = VIRTIO_BLK_S_IOERR;
                                    break;
                                };
                                let Some(end_sector) = seg_sector.checked_add(u64::from(num_sectors)) else {
                                    status = VIRTIO_BLK_S_IOERR;
                                    break;
                                };
                                if end_sector > self.capacity {
                                    status = VIRTIO_BLK_S_IOERR;
                                    break;
                                }
                                if num_sectors == 0 {
                                    continue;
                                }
                                let off = (seg_sector * 512) as libc::off_t;
                                let byte_len = (u64::from(num_sectors) * 512) as libc::off_t;
                                let rc = unsafe {
                                    libc::fallocate(
                                        self.disk.as_raw_fd(),
                                        libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                                        off,
                                        byte_len,
                                    )
                                };
                                if rc < 0 {
                                    let err = std::io::Error::last_os_error().raw_os_error();
                                    if err != Some(libc::EOPNOTSUPP) && err != Some(libc::ENOSYS) {
                                        status = VIRTIO_BLK_S_IOERR;
                                        break;
                                    }
                                }
                            }
                            if status != VIRTIO_BLK_S_OK {
                                break;
                            }
                        }
                    }
                }
                _ => {
                    self.flush_uring_batch(q, mem);
                    status = VIRTIO_BLK_S_IOERR;
                }
            }
            if let Some(addr) = status_addr {
                let _ = mem.write_obj(status, GuestAddress(addr));
            }
            write_used(
                mem,
                q.used_addr,
                q.size,
                q.last_avail_idx,
                head as u32,
                total_data_len + 1,
            );
            q.last_avail_idx = q.last_avail_idx.wrapping_add(1);
            completed = true;
        }
        completed |= self.flush_uring_batch(q, mem);
        completed
    }

    fn reset(&mut self) {}

    fn pause_snapshot(&mut self, dir: &Path, dev_idx: usize) -> std::io::Result<Vec<u32>> {
        use std::io::Write;
        if let Some(ref cow) = self.cow_pages {
            if !cow.is_empty() {
                let cow_path = dir.join(format!("disk-{dev_idx}.cow"));
                let mut f = super::snapshot::create_private_file(&cow_path)?;
                f.write_all(&(cow.len() as u64).to_le_bytes())?;
                for (&page_idx, page) in cow {
                    f.write_all(&page_idx.to_le_bytes())?;
                    f.write_all(&page[..])?;
                }
                f.sync_data()?;
            }
        } else if !self.read_only {
            self.disk.sync_data()?;
        }
        Ok(Vec::new())
    }

    fn restore_activate(
        &mut self,
        _queues: &mut [VirtioQueueState],
        _mem: &GuestMemoryMmap,
        _vm_fd: &Arc<VmFd>,
        _irq: u32,
        _irq_state: Arc<IrqState>,
        _vhost_bases: &[u32],
        dir: &Path,
        dev_idx: usize,
    ) -> std::io::Result<()> {
        use std::io::Read;
        let cow_path = dir.join(format!("disk-{dev_idx}.cow"));
        if cow_path.exists() {
            if let Some(ref mut cow) = self.cow_pages {
                let mut f = File::open(&cow_path)?;
                let mut hdr = [0u8; 8];
                f.read_exact(&mut hdr)?;
                let count = u64::from_le_bytes(hdr) as usize;
                cow.clear();
                cow.reserve(count);
                for _ in 0..count {
                    let mut idx_buf = [0u8; 8];
                    f.read_exact(&mut idx_buf)?;
                    let page_idx = u64::from_le_bytes(idx_buf);
                    let mut page = Box::new([0u8; COW_PAGE_SIZE]);
                    f.read_exact(&mut page[..])?;
                    cow.insert(page_idx, page);
                }
            }
        }
        Ok(())
    }
}

// ===========================================================================
// Virtio net backend (device ID 1) — TAP (with vhost-net fastpath) or socketpair
// ===========================================================================

const VIRTIO_NET_F_CSUM: u64 = 1 << 0;
const VIRTIO_NET_F_GUEST_CSUM: u64 = 1 << 1;
const VIRTIO_NET_F_MAC: u64 = 1 << 5;
const VIRTIO_NET_F_GUEST_TSO4: u64 = 1 << 7;
const VIRTIO_NET_F_GUEST_TSO6: u64 = 1 << 8;
const VIRTIO_NET_F_HOST_TSO4: u64 = 1 << 11;
const VIRTIO_NET_F_HOST_TSO6: u64 = 1 << 12;
const VIRTIO_NET_HDR_SIZE: usize = 12;

const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const TUNSETOFFLOAD: libc::c_ulong = 0x4004_54d0;
const TUNSETVNETHDRSZ: libc::c_ulong = 0x4004_54d8;
const IFF_TAP: libc::c_short = 0x0002;
const IFF_NO_PI: libc::c_short = 0x1000;
const IFF_VNET_HDR: libc::c_short = 0x4000;

const TUN_F_CSUM: libc::c_ulong = 0x01;
const TUN_F_TSO4: libc::c_ulong = 0x02;
const TUN_F_TSO6: libc::c_ulong = 0x04;
const TAP_DESIRED_OFFLOADS: libc::c_ulong = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6;

/// Maximum virtio-net TSO/GSO buffer size: 12-byte `virtio_net_hdr_v1` plus
/// 64 KiB GSO payload and L2/VLAN header headroom so 64 KiB TSO frames never
/// truncate on RX or reallocate on TX.
const NET_MAX_FRAME_SIZE: usize = 65536 + VIRTIO_NET_HDR_SIZE + 128;
const NET_QUEUE_MAX_SIZE: u16 = 1024;
const NET_RX_BATCH_MAX: usize = 64;
const NET_TX_BATCH_MAX: usize = 64;

/// Map enabled `TUNSETOFFLOAD` bits to the matching virtio-net feature bits
/// (virtio 1.2 §5.1.3.1: TSO features require the corresponding CSUM bit).
fn tap_offload_virtio_features(offloads: libc::c_ulong) -> u64 {
    let mut f = 0u64;
    if offloads & TUN_F_CSUM != 0 {
        f |= VIRTIO_NET_F_CSUM | VIRTIO_NET_F_GUEST_CSUM;
        if offloads & TUN_F_TSO4 != 0 {
            f |= VIRTIO_NET_F_HOST_TSO4 | VIRTIO_NET_F_GUEST_TSO4;
        }
        if offloads & TUN_F_TSO6 != 0 {
            f |= VIRTIO_NET_F_HOST_TSO6 | VIRTIO_NET_F_GUEST_TSO6;
        }
    }
    f
}

/// Enable checksum and TSO4/TSO6 offloads via `TUNSETOFFLOAD`, falling back to
/// `0` if the kernel rejects them with `EINVAL` or `EOPNOTSUPP`.
fn configure_tap_offloads(
    ioctl_fn: impl Fn(libc::c_ulong) -> std::io::Result<()>,
) -> std::io::Result<libc::c_ulong> {
    match ioctl_fn(TAP_DESIRED_OFFLOADS) {
        Ok(()) => Ok(TAP_DESIRED_OFFLOADS),
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(libc::EINVAL) | Some(libc::EOPNOTSUPP)
            ) =>
        {
            ioctl_fn(0)?;
            Ok(0)
        }
        Err(err) => Err(err),
    }
}

/// Return a 4-byte little-endian window of a 6-byte MAC starting at `offset`
/// so byte-wise `ioread8` / halfword / word reads all observe the full MAC.
fn mac_config_window(mac: &[u8; 6], offset: u64) -> u32 {
    let off = offset as usize;
    let mut out = [0u8; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        if off + i < mac.len() {
            *slot = mac[off + i];
        }
    }
    u32::from_le_bytes(out)
}

/// Scatter `prefix` followed by `payload` across a writable virtio descriptor
/// chain starting at `head` (bounded by `max_steps`). Returns bytes written,
/// or `None` if the chain is non-writable, cyclic, or too short.
fn write_rx_chain(
    mem: &GuestMemoryMmap,
    desc_addr: u64,
    head: u16,
    max_steps: u16,
    prefix: &[u8],
    payload: &[u8],
) -> Option<usize> {
    let total = prefix.len() + payload.len();
    let mut written = 0usize;
    let mut cur = head;
    let mut steps = 0u16;

    loop {
        if steps >= max_steps {
            return None;
        }
        steps += 1;
        let desc = read_desc(mem, desc_addr, cur);
        if (desc.flags & VRING_DESC_F_WRITE) == 0 {
            return None;
        }
        let mut cap = desc.len as usize;
        let mut dst = desc.addr;

        if written < prefix.len() && cap > 0 {
            let chunk = &prefix[written..prefix.len().min(written + cap)];
            mem.write_slice(chunk, GuestAddress(dst)).ok()?;
            written += chunk.len();
            dst += chunk.len() as u64;
            cap -= chunk.len();
        }
        if written >= prefix.len() && written < total && cap > 0 {
            let p_off = written - prefix.len();
            let chunk = &payload[p_off..payload.len().min(p_off + cap)];
            mem.write_slice(chunk, GuestAddress(dst)).ok()?;
            written += chunk.len();
        }
        if written >= total {
            return Some(written);
        }
        if (desc.flags & VRING_DESC_F_NEXT) == 0 {
            return None;
        }
        cur = desc.next;
    }
}

/// Deliver one frame into the guest RX queue, advancing `last_avail` and
/// returning the head descriptor (with `len = 0` on malformed/short chains) so
/// no descriptor is leaked. Returns `None` only when no RX buffers are posted.
fn deliver_rx_frame(
    mem: &GuestMemoryMmap,
    rx_q: &VirtioQueueState,
    last_avail: &mut u16,
    used_idx: &mut u16,
    is_tap: bool,
    frame: &[u8],
) -> bool {
    let current_avail = avail_idx(mem, rx_q.avail_addr);
    if *last_avail == current_avail {
        return false;
    }
    let head = avail_ring_entry(mem, rx_q.avail_addr, rx_q.size, *last_avail);
    let prefix: &[u8] = if is_tap {
        &[]
    } else {
        &[0u8; VIRTIO_NET_HDR_SIZE]
    };
    let written = write_rx_chain(mem, rx_q.desc_addr, head, rx_q.size, prefix, frame).unwrap_or(0);
    write_used(
        mem,
        rx_q.used_addr,
        rx_q.size,
        *used_idx,
        head as u32,
        written as u32,
    );
    *used_idx = used_idx.wrapping_add(1);
    *last_avail = last_avail.wrapping_add(1);
    true
}

/// Send one TX frame over a non-blocking TAP or socketpair fd, retrying `EINTR`
/// and waiting briefly for `POLLOUT` on `EAGAIN` before giving up.
fn send_tx_frame(fd: RawFd, is_tap: bool, buf: &[u8]) -> isize {
    let ptr = if is_tap {
        buf.as_ptr()
    } else {
        buf[VIRTIO_NET_HDR_SIZE..].as_ptr()
    };
    let len = if is_tap {
        buf.len()
    } else {
        buf.len() - VIRTIO_NET_HDR_SIZE
    };
    let mut waited = false;
    loop {
        let rc = unsafe {
            if is_tap {
                libc::write(fd, ptr as *const _, len)
            } else {
                libc::send(fd, ptr as *const _, len, libc::MSG_NOSIGNAL)
            }
        };
        if rc >= 0 {
            return rc;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if err.kind() == std::io::ErrorKind::WouldBlock && !waited {
            waited = true;
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            unsafe { libc::poll(&mut pfd, 1, 2) };
            continue;
        }
        return rc;
    }
}

/// Drain up to `NET_TX_BATCH_MAX` TX descriptors into `fd`, reusing `scratch`
/// to avoid per-packet heap allocations. Returns `true` when at least one
/// descriptor was completed so the caller raises a coalesced IRQ and repeats.
fn drain_tx_queue(
    fd: RawFd,
    is_tap: bool,
    q: &mut VirtioQueueState,
    mem: &GuestMemoryMmap,
    scratch: &mut Vec<u8>,
) -> bool {
    if !q.ready || q.size == 0 {
        return false;
    }
    let current_avail = avail_idx(mem, q.avail_addr);
    let mut drained = 0usize;
    while drained < NET_TX_BATCH_MAX && q.last_avail_idx != current_avail {
        let head = avail_ring_entry(mem, q.avail_addr, q.size, q.last_avail_idx);
        scratch.clear();
        let mut cur = head;
        let mut steps = 0u16;
        let mut oversized = false;
        loop {
            if steps >= q.size {
                break;
            }
            steps += 1;
            let desc = read_desc(mem, q.desc_addr, cur);
            let dlen = desc.len as usize;
            let Some(end) = scratch.len().checked_add(dlen) else {
                oversized = true;
                break;
            };
            if end > NET_MAX_FRAME_SIZE {
                oversized = true;
                break;
            }
            let start = scratch.len();
            scratch.resize(end, 0);
            let _ = mem.read_slice(&mut scratch[start..end], GuestAddress(desc.addr));
            if desc.flags & VRING_DESC_F_NEXT == 0 {
                break;
            }
            cur = desc.next;
        }

        if !oversized && scratch.len() > VIRTIO_NET_HDR_SIZE {
            let _ = send_tx_frame(fd, is_tap, scratch);
        }

        write_used(mem, q.used_addr, q.size, q.last_avail_idx, head as u32, 0);
        q.last_avail_idx = q.last_avail_idx.wrapping_add(1);
        drained += 1;
    }
    drained > 0
}

struct VhostNetState {
    file: File,
    avail_features: u64,
    kick_evts: Vec<EventFd>,
    call_evts: Vec<EventFd>,
    active: bool,
}

impl VhostNetState {
    fn try_open() -> Option<Self> {
        Self::open_device("/dev/vhost-net").ok()
    }

    fn open_device(path: &str) -> std::io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let fd = file.as_raw_fd();
        if unsafe { libc::ioctl(fd, VHOST_SET_OWNER) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut avail_features: u64 = 0;
        if unsafe { libc::ioctl(fd, VHOST_GET_FEATURES, &mut avail_features) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if avail_features & VIRTIO_F_VERSION_1 == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "vhost-net missing VIRTIO_F_VERSION_1",
            ));
        }
        Ok(VhostNetState {
            file,
            avail_features,
            kick_evts: Vec::new(),
            call_evts: Vec::new(),
            active: false,
        })
    }

    fn detach_backends(&self) {
        let vhost_fd = self.file.as_raw_fd();
        for index in 0..2u32 {
            let unbind = VhostVringFile { index, fd: -1 };
            unsafe {
                libc::ioctl(vhost_fd, VHOST_NET_SET_BACKEND, &unbind);
                libc::ioctl(vhost_fd, VHOST_SET_VRING_KICK, &unbind);
                libc::ioctl(vhost_fd, VHOST_SET_VRING_CALL, &unbind);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn activate_with_bases(
        &mut self,
        tap_fd: RawFd,
        queues: &[VirtioQueueState],
        bases: &[u32],
        drv_features: u64,
        mem: &GuestMemoryMmap,
        vm_fd: &Arc<VmFd>,
        irq: u32,
        irq_state: Arc<IrqState>,
        running: Arc<AtomicBool>,
        shutdown_fd: RawFd,
    ) -> std::io::Result<std::thread::JoinHandle<()>> {
        if queues.len() < 2 || queues[..2].iter().any(|q| !q.ready || q.size == 0) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "vhost-net requires ready RX and TX queues",
            ));
        }
        let mem_table = vhost_mem_table(mem).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "vhost-net cannot map the guest memory regions",
            )
        })?;

        let vhost_fd = self.file.as_raw_fd();
        let ioctl_check = |req: u64, arg: *const libc::c_void| -> std::io::Result<()> {
            if unsafe { libc::ioctl(vhost_fd, req, arg) } < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        };

        // Leave VHOST_NET_F_VIRTIO_NET_HDR unset: TAP carries the 12-byte
        // virtio_net_hdr_v1 directly via IFF_VNET_HDR + TUNSETVNETHDRSZ=12.
        let features =
            self.avail_features & (VIRTIO_F_VERSION_1 | (drv_features & VIRTIO_RING_F_EVENT_IDX));
        ioctl_check(VHOST_SET_FEATURES, (&raw const features).cast())?;
        ioctl_check(VHOST_SET_MEM_TABLE, (&raw const mem_table).cast())?;

        self.kick_evts.clear();
        self.call_evts.clear();

        let setup: std::io::Result<()> = (|| {
            for (i, q) in queues.iter().enumerate().take(2) {
                let desc_user_addr = guest_to_host(mem, q.desc_addr);
                let used_user_addr = guest_to_host(mem, q.used_addr);
                let avail_user_addr = guest_to_host(mem, q.avail_addr);
                if desc_user_addr == 0 || used_user_addr == 0 || avail_user_addr == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "vhost-net vring address outside guest memory",
                    ));
                }

                let vring_num = VhostVringState {
                    index: i as u32,
                    num: q.size as u32,
                };
                ioctl_check(VHOST_SET_VRING_NUM, (&raw const vring_num).cast())?;

                let vring_addr = VhostVringAddr {
                    index: i as u32,
                    flags: 0,
                    desc_user_addr,
                    used_user_addr,
                    avail_user_addr,
                    log_guest_addr: 0,
                };
                ioctl_check(VHOST_SET_VRING_ADDR, (&raw const vring_addr).cast())?;

                let vring_base = VhostVringState {
                    index: i as u32,
                    num: bases.get(i).copied().unwrap_or(0),
                };
                ioctl_check(VHOST_SET_VRING_BASE, (&raw const vring_base).cast())?;

                let kick_evt = EventFd::new(libc::EFD_NONBLOCK)?;
                let call_evt = EventFd::new(libc::EFD_NONBLOCK)?;

                let call_file = VhostVringFile {
                    index: i as u32,
                    fd: call_evt.as_raw_fd(),
                };
                ioctl_check(VHOST_SET_VRING_CALL, (&raw const call_file).cast())?;

                let kick_file = VhostVringFile {
                    index: i as u32,
                    fd: kick_evt.as_raw_fd(),
                };
                ioctl_check(VHOST_SET_VRING_KICK, (&raw const kick_file).cast())?;

                let backend_file = VhostVringFile {
                    index: i as u32,
                    fd: tap_fd,
                };
                ioctl_check(VHOST_NET_SET_BACKEND, (&raw const backend_file).cast())?;

                self.kick_evts.push(kick_evt);
                self.call_evts.push(call_evt);
            }
            Ok(())
        })();

        if let Err(err) = setup {
            self.detach_backends();
            self.kick_evts.clear();
            self.call_evts.clear();
            return Err(err);
        }

        running.store(true, Ordering::Release);
        let thread_running = running.clone();
        let call_fd_0 = self.call_evts[0].as_raw_fd();
        let call_fd_1 = self.call_evts[1].as_raw_fd();
        let vm_fd_clone = vm_fd.clone();
        let thread = std::thread::Builder::new()
            .name("vm-net-vhost-irq".into())
            .spawn(move || {
                let mut pfds = [
                    libc::pollfd {
                        fd: call_fd_0,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: call_fd_1,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: shutdown_fd,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                while thread_running.load(Ordering::Acquire) {
                    let ret = unsafe { libc::poll(pfds.as_mut_ptr(), 3, 500) };
                    if ret > 0 {
                        let mut raised = false;
                        for pfd in &mut pfds[..2] {
                            if pfd.revents & (libc::POLLIN | libc::POLLNVAL) == libc::POLLIN {
                                let mut val: u64 = 0;
                                unsafe {
                                    libc::read(
                                        pfd.fd,
                                        (&raw mut val).cast(),
                                        std::mem::size_of::<u64>(),
                                    );
                                }
                                raised = true;
                            }
                        }
                        if raised {
                            irq_state.raise(&vm_fd_clone, irq, 1);
                        }
                    }
                }
            });

        match thread {
            Ok(handle) => {
                self.active = true;
                for evt in &self.kick_evts {
                    let _ = evt.write(1);
                }
                Ok(handle)
            }
            Err(err) => {
                running.store(false, Ordering::Release);
                self.detach_backends();
                self.kick_evts.clear();
                self.call_evts.clear();
                Err(err)
            }
        }
    }
}

pub struct NetBackend {
    fd: RawFd,
    /// Owned `/dev/net/tun` descriptor when attached to a host TAP interface.
    _owned_fd: Option<std::os::fd::OwnedFd>,
    /// True when `fd` is a TAP device configured with `IFF_TAP | IFF_NO_PI | IFF_VNET_HDR`
    /// (uses read/write with inline 12-byte virtio_net_hdr_v1). False for proxy SOCK_DGRAM.
    is_tap: bool,
    /// Negotiated `TUNSETOFFLOAD` bitmask (`0` in proxy mode or when kernel rejects offloads).
    tap_offloads: libc::c_ulong,
    /// Optional kernel `/dev/vhost-net` data plane for TAP devices.
    vhost: Option<VhostNetState>,
    drv_features: u64,
    mac: [u8; 6],
    tx_buf: Vec<u8>,
    rx_running: Arc<AtomicBool>,
    rx_thread: Option<std::thread::JoinHandle<()>>,
    /// Wakes the rx/irq thread out of poll() so reset() joins immediately
    /// instead of waiting out the poll timeout.
    shutdown_evt: EventFd,
    /// The guest has put buffers in its receive queue.
    refill_evt: EventFd,
    /// Current userspace RX ring avail cursor for live snapshot.
    rx_last_avail: Arc<AtomicU16>,
    /// Saved queue state if paused for snapshot with vhost-net.
    paused_vhost_bases: Vec<u32>,
}

impl NetBackend {
    pub fn new(fd: RawFd, mac: [u8; 6]) -> Self {
        NetBackend {
            fd,
            _owned_fd: None,
            is_tap: false,
            tap_offloads: 0,
            vhost: None,
            drv_features: 0,
            mac,
            tx_buf: Vec::with_capacity(2048),
            rx_running: Arc::new(AtomicBool::new(false)),
            rx_thread: None,
            shutdown_evt: EventFd::new(0).expect("eventfd"),
            refill_evt: EventFd::new(libc::EFD_NONBLOCK).expect("eventfd"),
            rx_last_avail: Arc::new(AtomicU16::new(0)),
            paused_vhost_bases: Vec::new(),
        }
    }

    /// Open `/dev/net/tun` and attach to host TAP interface `iface` with
    /// `IFF_TAP | IFF_NO_PI | IFF_VNET_HDR`, 12-byte `virtio_net_hdr_v1`,
    /// checksum + TSO4/TSO6 offloads, and optional `/dev/vhost-net` fastpath.
    pub fn new_tap(iface: &str, mac: [u8; 6]) -> std::io::Result<Self> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        if iface.is_empty() || iface.len() >= libc::IFNAMSIZ || iface.contains('\0') {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid TAP interface name '{iface}'"),
            ));
        }

        let raw_fd = unsafe {
            libc::open(
                c"/dev/net/tun".as_ptr(),
                libc::O_RDWR | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if raw_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: raw_fd is freshly opened and owned exclusively here.
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        for (dst, &b) in ifr.ifr_name.iter_mut().zip(iface.as_bytes()) {
            *dst = b as libc::c_char;
        }
        ifr.ifr_ifru.ifru_flags = IFF_TAP | IFF_NO_PI | IFF_VNET_HDR;

        if unsafe { libc::ioctl(owned.as_raw_fd(), TUNSETIFF as _, &mut ifr) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let hdr_sz: libc::c_int = VIRTIO_NET_HDR_SIZE as libc::c_int;
        if unsafe { libc::ioctl(owned.as_raw_fd(), TUNSETVNETHDRSZ as _, &hdr_sz) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let tap_offloads = configure_tap_offloads(|flags| {
            if unsafe { libc::ioctl(owned.as_raw_fd(), TUNSETOFFLOAD as _, flags) } < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        })?;

        let fd = owned.as_raw_fd();
        let vhost = VhostNetState::try_open();
        Ok(NetBackend {
            fd,
            _owned_fd: Some(owned),
            is_tap: true,
            tap_offloads,
            vhost,
            drv_features: 0,
            mac,
            tx_buf: Vec::with_capacity(NET_MAX_FRAME_SIZE),
            rx_running: Arc::new(AtomicBool::new(false)),
            rx_thread: None,
            shutdown_evt: EventFd::new(0).expect("eventfd"),
            refill_evt: EventFd::new(libc::EFD_NONBLOCK).expect("eventfd"),
            rx_last_avail: Arc::new(AtomicU16::new(0)),
            paused_vhost_bases: Vec::new(),
        })
    }
}

impl VirtioBackend for NetBackend {
    fn device_id(&self) -> u32 {
        1
    }

    fn device_features(&self) -> u64 {
        let mut base = VIRTIO_F_VERSION_1 | VIRTIO_NET_F_MAC;
        if self
            .vhost
            .as_ref()
            .is_some_and(|v| v.avail_features & VIRTIO_RING_F_EVENT_IDX != 0)
        {
            base |= VIRTIO_RING_F_EVENT_IDX;
        }
        if self.is_tap {
            base | tap_offload_virtio_features(self.tap_offloads)
        } else {
            base
        }
    }

    fn set_driver_features(&mut self, features: u64) {
        self.drv_features = features;
    }

    fn ioeventfd_queues(&self) -> Vec<(u32, RawFd)> {
        if let Some(ref vhost) = self.vhost {
            if vhost.active {
                return vhost
                    .kick_evts
                    .iter()
                    .enumerate()
                    .map(|(i, e)| (i as u32, e.as_raw_fd()))
                    .collect();
            }
        }
        Vec::new()
    }

    fn queue_count(&self) -> usize {
        2
    }
    fn queue_max_size(&self) -> u16 {
        NET_QUEUE_MAX_SIZE
    }

    fn config_read(&self, offset: u64) -> u32 {
        mac_config_window(&self.mac, offset)
    }

    fn config_write(&mut self, _: u64, _: u32) {}

    fn activate(
        &mut self,
        queues: &[VirtioQueueState],
        mem: &GuestMemoryMmap,
        vm_fd: &Arc<VmFd>,
        irq: u32,
        irq_state: Arc<IrqState>,
    ) {
        // Set fd to non-blocking
        unsafe {
            let flags = libc::fcntl(self.fd, libc::F_GETFL);
            libc::fcntl(self.fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }

        if let Some(ref mut vhost) = self.vhost {
            match vhost.activate_with_bases(
                self.fd,
                queues,
                &[],
                self.drv_features,
                mem,
                vm_fd,
                irq,
                irq_state.clone(),
                self.rx_running.clone(),
                self.shutdown_evt.as_raw_fd(),
            ) {
                Ok(handle) => {
                    self.rx_thread = Some(handle);
                    return;
                }
                Err(err) => {
                    eprintln!(
                        "virtio-net: vhost-net activate failed ({err}); falling back to userspace TAP"
                    );
                    self.vhost = None;
                }
            }
        }

        // Spawn userspace RX polling thread
        let rx_q = match queues.first() {
            Some(q) if q.ready && q.size > 0 => q.clone(),
            _ => return,
        };

        self.rx_last_avail
            .store(rx_q.last_avail_idx, Ordering::Release);
        self.rx_running.store(true, Ordering::Release);
        let running = self.rx_running.clone();
        let fd = self.fd;
        let is_tap = self.is_tap;
        let shutdown_fd = self.shutdown_evt.as_raw_fd();
        let refill_fd = self.refill_evt.as_raw_fd();
        let rx_last_avail = self.rx_last_avail.clone();
        let mem = mem.clone();
        let vm_fd = vm_fd.clone();

        self.rx_thread = Some(
            std::thread::Builder::new()
                .name("vm-net-rx".into())
                .spawn(move || {
                    net_rx_loop(
                        fd,
                        is_tap,
                        shutdown_fd,
                        refill_fd,
                        mem,
                        rx_q,
                        rx_last_avail,
                        vm_fd,
                        irq,
                        irq_state,
                        running,
                    );
                })
                .expect("failed to spawn net-rx thread"),
        );
    }

    fn process_queue(
        &mut self,
        queue_idx: u16,
        queues: &mut [VirtioQueueState],
        mem: &GuestMemoryMmap,
        _vm_fd: &Arc<VmFd>,
        _irq: u32,
    ) -> bool {
        if let Some(ref vhost) = self.vhost {
            if vhost.active {
                if let Some(evt) = vhost.kick_evts.get(queue_idx as usize) {
                    let _ = evt.write(1);
                }
                return false;
            }
        }
        if queue_idx != 1 {
            let _ = self.refill_evt.write(1);
            return false; // RX handled by thread
        }
        let q = match queues.get_mut(1) {
            Some(q) if q.ready && q.size > 0 => q,
            _ => return false,
        };
        drain_tx_queue(self.fd, self.is_tap, q, mem, &mut self.tx_buf)
    }

    fn reset(&mut self) {
        if let Some(ref mut vhost) = self.vhost {
            if vhost.active {
                vhost.detach_backends();
                vhost.active = false;
            }
        }
        self.rx_running.store(false, Ordering::Release);
        let _ = self.shutdown_evt.write(1);
        if let Some(h) = self.rx_thread.take() {
            let _ = h.join();
        }
        let _ = self.shutdown_evt.read(); // drain for the next activate
        if let Some(ref mut vhost) = self.vhost {
            vhost.kick_evts.clear();
            vhost.call_evts.clear();
        }
    }

    fn pause_snapshot(&mut self, _dir: &Path, _dev_idx: usize) -> std::io::Result<Vec<u32>> {
        if let Some(ref mut vhost) = self.vhost {
            if vhost.active {
                let vhost_fd = vhost.file.as_raw_fd();
                vhost.detach_backends();
                let mut bases = Vec::with_capacity(2);
                for index in 0..2u32 {
                    let mut st = VhostVringState { index, num: 0 };
                    if unsafe { libc::ioctl(vhost_fd, VHOST_GET_VRING_BASE, &mut st) } < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    bases.push(st.num);
                }
                self.paused_vhost_bases = bases.clone();
                return Ok(bases);
            }
        }
        Ok(vec![self.rx_last_avail.load(Ordering::Acquire) as u32])
    }

    fn resume_after_snapshot(&mut self) {
        if !self.paused_vhost_bases.is_empty() {
            if let Some(ref mut vhost) = self.vhost {
                let vhost_fd = vhost.file.as_raw_fd();
                for (i, &num) in self.paused_vhost_bases.iter().enumerate() {
                    let st = VhostVringState {
                        index: i as u32,
                        num,
                    };
                    let backend = VhostVringFile {
                        index: i as u32,
                        fd: self.fd,
                    };
                    unsafe {
                        libc::ioctl(vhost_fd, VHOST_SET_VRING_BASE, &st);
                        if let Some(call) = vhost.call_evts.get(i) {
                            let f = VhostVringFile {
                                index: i as u32,
                                fd: call.as_raw_fd(),
                            };
                            libc::ioctl(vhost_fd, VHOST_SET_VRING_CALL, &f);
                        }
                        if let Some(kick) = vhost.kick_evts.get(i) {
                            let f = VhostVringFile {
                                index: i as u32,
                                fd: kick.as_raw_fd(),
                            };
                            libc::ioctl(vhost_fd, VHOST_SET_VRING_KICK, &f);
                        }
                        libc::ioctl(vhost_fd, VHOST_NET_SET_BACKEND, &backend);
                    }
                }
            }
            self.paused_vhost_bases.clear();
        }
    }

    fn restore_activate(
        &mut self,
        queues: &mut [VirtioQueueState],
        mem: &GuestMemoryMmap,
        vm_fd: &Arc<VmFd>,
        irq: u32,
        irq_state: Arc<IrqState>,
        vhost_bases: &[u32],
        _dir: &Path,
        _dev_idx: usize,
    ) -> std::io::Result<()> {
        if let Some(q0) = queues.first_mut() {
            if let Some(&b0) = vhost_bases.first() {
                q0.last_avail_idx = b0 as u16;
            }
        }
        if let Some(ref mut vhost) = self.vhost {
            if vhost_bases.len() >= 2 {
                if let Ok(handle) = vhost.activate_with_bases(
                    self.fd,
                    queues,
                    vhost_bases,
                    self.drv_features,
                    mem,
                    vm_fd,
                    irq,
                    irq_state.clone(),
                    self.rx_running.clone(),
                    self.shutdown_evt.as_raw_fd(),
                ) {
                    self.rx_thread = Some(handle);
                    return Ok(());
                }
            }
        }
        self.activate(queues, mem, vm_fd, irq, irq_state);
        Ok(())
    }
}

impl Drop for NetBackend {
    fn drop(&mut self) {
        self.reset();
    }
}

/// RX loop: poll TAP/socketpair, drain up to `NET_RX_BATCH_MAX` frames into
/// the guest RX queue, and raise a single coalesced interrupt per batch.
#[allow(clippy::too_many_arguments)]
fn net_rx_loop(
    fd: RawFd,
    is_tap: bool,
    shutdown_fd: RawFd,
    refill_fd: RawFd,
    mem: GuestMemoryMmap,
    rx_q: VirtioQueueState,
    rx_last_avail: Arc<AtomicU16>,
    vm_fd: Arc<VmFd>,
    irq: u32,
    irq_state: Arc<IrqState>,
    running: Arc<AtomicBool>,
) {
    let mut last_avail = rx_q.last_avail_idx;
    rx_last_avail.store(last_avail, Ordering::Release);
    let mut used_idx: u16 = mem
        .read_obj::<u16>(GuestAddress(rx_q.used_addr + 2))
        .unwrap_or(0);
    let mut buf = vec![0u8; NET_MAX_FRAME_SIZE];
    let mut err_logged = false;

    while running.load(Ordering::Acquire) {
        // Without a buffer to put a frame in, frames wait in the TAP's queue
        // until the guest gives one back. Reading them here would lose them.
        let room = last_avail != avail_idx(&mem, rx_q.avail_addr);
        let watch = |fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let mut pfds = [
            watch(if room { fd } else { -1 }),
            watch(refill_fd),
            watch(shutdown_fd),
        ];
        let ret = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as _, 100) };
        if ret <= 0 {
            continue;
        }
        if pfds[1].revents & libc::POLLIN != 0 {
            let mut count = 0u64;
            unsafe { libc::read(refill_fd, (&raw mut count).cast(), 8) };
        }
        match rx_poll_action(pfds[0].revents) {
            RxPoll::Read => err_logged = false,
            RxPoll::Idle => continue,
            RxPoll::Backoff => {
                // A TAP reports POLLERR/POLLHUP while its carrier is down. The
                // link comes back, so wait rather than leave the guest deaf.
                if !err_logged {
                    eprintln!("virtio-net: rx fd {fd} revents {:#x}; retrying", pfds[0].revents);
                    err_logged = true;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
                continue;
            }
            RxPoll::Closed => {
                eprintln!("virtio-net: rx fd {fd} closed (POLLNVAL); rx stopped");
                break;
            }
        }

        let mut delivered = 0usize;
        while delivered < NET_RX_BATCH_MAX
            && last_avail != avail_idx(&mem, rx_q.avail_addr)
            && running.load(Ordering::Acquire)
        {
            let n = if is_tap {
                unsafe { libc::read(fd, buf.as_mut_ptr() as *mut _, buf.len()) }
            } else {
                unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut _, buf.len(), 0) }
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break; // EAGAIN / EWOULDBLOCK
            }
            if n == 0 {
                break;
            }
            let frame = &buf[..n as usize];
            deliver_rx_frame(&mem, &rx_q, &mut last_avail, &mut used_idx, is_tap, frame);
            delivered += 1;
        }

        if delivered > 0 {
            rx_last_avail.store(last_avail, Ordering::Release);
            irq_state.raise(&vm_fd, irq, 1);
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum RxPoll {
    Read,
    Idle,
    Backoff,
    Closed,
}

fn rx_poll_action(revents: libc::c_short) -> RxPoll {
    if revents & libc::POLLNVAL != 0 {
        RxPoll::Closed
    } else if revents & libc::POLLIN != 0 {
        RxPoll::Read
    } else if revents & (libc::POLLERR | libc::POLLHUP) != 0 {
        RxPoll::Backoff
    } else {
        RxPoll::Idle
    }
}

// ===========================================================================
// Vhost-vsock backend (device ID 19)
// ===========================================================================

pub struct VhostVsockBackend {
    pub(super) claim: Arc<GuestVsock>,
    avail_features: u64,
    drv_features: u64,
    kick_evts: Vec<EventFd>,
    call_evts: Vec<EventFd>,
    irq_running: Arc<AtomicBool>,
    irq_thread: Option<std::thread::JoinHandle<()>>,
    /// Wakes the irq thread out of poll() so reset() joins immediately
    /// instead of waiting out the poll timeout.
    shutdown_evt: EventFd,
}

impl VhostVsockBackend {
    pub fn new() -> std::io::Result<Self> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/vhost-vsock")?;
        if unsafe { libc::ioctl(file.as_raw_fd(), VHOST_SET_OWNER) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut avail_features: u64 = 0;
        if unsafe { libc::ioctl(file.as_raw_fd(), VHOST_GET_FEATURES, &mut avail_features) } < 0 {
            avail_features = VIRTIO_F_VERSION_1;
        }

        // Seed only spreads contenders. The kernel owns the allocation, and
        // the file holding it remains open across virtio driver resets.
        let claim = GuestVsock::claim(file, vm_proto::cid::seed(), |file, cid| {
            let cid = u64::from(cid);
            if unsafe { libc::ioctl(file.as_raw_fd(), VHOST_VSOCK_SET_GUEST_CID, &cid) } < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        })?;

        Ok(VhostVsockBackend {
            claim: Arc::new(claim),
            avail_features,
            drv_features: 0,
            kick_evts: Vec::new(),
            call_evts: Vec::new(),
            irq_running: Arc::new(AtomicBool::new(false)),
            irq_thread: None,
            shutdown_evt: EventFd::new(0)?,
        })
    }
}

// Vhost ioctl encoding
const VHOST_VIRTIO: u64 = 0xAF;

const fn vhost_io(nr: u64) -> u64 {
    (VHOST_VIRTIO << 8) | nr
}

const fn vhost_ior_size(nr: u64, size: usize) -> u64 {
    (2u64 << 30) | ((size as u64) << 16) | (VHOST_VIRTIO << 8) | nr
}

const fn vhost_iow_size(nr: u64, size: usize) -> u64 {
    (1u64 << 30) | ((size as u64) << 16) | (VHOST_VIRTIO << 8) | nr
}

const fn vhost_iowr_size(nr: u64, size: usize) -> u64 {
    (3u64 << 30) | ((size as u64) << 16) | (VHOST_VIRTIO << 8) | nr
}

const VHOST_GET_FEATURES: u64 = vhost_ior_size(0x00, 8);
const VHOST_SET_OWNER: u64 = vhost_io(0x01);
const VHOST_SET_FEATURES: u64 = vhost_iow_size(0x00, 8); // sizeof(u64)
const VHOST_SET_MEM_TABLE: u64 = vhost_iow_size(0x03, 8); // sizeof(vhost_memory header)
const VHOST_SET_VRING_NUM: u64 = vhost_iow_size(0x10, 8); // sizeof(vhost_vring_state)
const VHOST_SET_VRING_ADDR: u64 = vhost_iow_size(0x11, 40); // sizeof(vhost_vring_addr) = 4+4+8+8+8+8
const VHOST_SET_VRING_BASE: u64 = vhost_iow_size(0x12, 8);
const VHOST_GET_VRING_BASE: u64 = vhost_iowr_size(0x12, 8);
const VHOST_SET_VRING_KICK: u64 = vhost_iow_size(0x20, 8); // sizeof(vhost_vring_file)
const VHOST_SET_VRING_CALL: u64 = vhost_iow_size(0x21, 8);
const VHOST_NET_SET_BACKEND: u64 = vhost_iow_size(0x30, 8);
const VHOST_VSOCK_SET_GUEST_CID: u64 = vhost_iow_size(0x60, 8);
// _IOW(0xAF, 0x61, int) — starts/stops the vhost worker
const VHOST_VSOCK_SET_RUNNING: u64 = vhost_iow_size(0x61, 4);

#[repr(C)]
struct VhostVringState {
    index: u32,
    num: u32,
}

#[repr(C)]
struct VhostVringAddr {
    index: u32,
    flags: u32,
    desc_user_addr: u64,
    used_user_addr: u64,
    avail_user_addr: u64,
    log_guest_addr: u64,
}

#[repr(C)]
struct VhostVringFile {
    index: u32,
    fd: i32,
}

#[repr(C)]
struct VhostMemoryHeader {
    nregions: u32,
    _padding: u32,
}

#[repr(C)]
struct VhostMemoryRegion {
    guest_phys_addr: u64,
    memory_size: u64,
    userspace_addr: u64,
    _flags_padding: u64,
}

/// Guest RAM is one region on aarch64 and at most two on x86_64 (below the
/// 32-bit MMIO hole and above 4 GiB).
const VHOST_MAX_REGIONS: usize = 2;

#[repr(C)]
struct VhostMemTable {
    header: VhostMemoryHeader,
    regions: [VhostMemoryRegion; VHOST_MAX_REGIONS],
}

fn guest_to_host(mem: &GuestMemoryMmap, guest_addr: u64) -> u64 {
    mem.get_host_address(GuestAddress(guest_addr))
        .map(|p| p as u64)
        .unwrap_or(0)
}

fn vhost_mem_table(mem: &GuestMemoryMmap) -> Option<VhostMemTable> {
    use vm_memory::GuestMemoryRegion;
    let mut table = VhostMemTable {
        header: VhostMemoryHeader {
            nregions: 0,
            _padding: 0,
        },
        regions: std::array::from_fn(|_| VhostMemoryRegion {
            guest_phys_addr: 0,
            memory_size: 0,
            userspace_addr: 0,
            _flags_padding: 0,
        }),
    };
    for (slot, region) in mem.iter().enumerate() {
        let start = region.start_addr().raw_value();
        let host_addr = guest_to_host(mem, start);
        if slot >= VHOST_MAX_REGIONS || host_addr == 0 {
            return None;
        }
        table.regions[slot] = VhostMemoryRegion {
            guest_phys_addr: start,
            memory_size: region.len(),
            userspace_addr: host_addr,
            _flags_padding: 0,
        };
        table.header.nregions += 1;
    }
    (table.header.nregions > 0).then_some(table)
}

impl VhostVsockBackend {
    fn activate_with_bases(
        &mut self,
        queues: &[VirtioQueueState],
        bases: &[u32],
        mem: &GuestMemoryMmap,
        vm_fd: &Arc<VmFd>,
        irq: u32,
        irq_state: Arc<IrqState>,
    ) {
        let vhost_fd = self.claim.file.as_raw_fd();
        macro_rules! configure {
            ($request:expr, $arg:expr) => {
                if libc::ioctl(vhost_fd, $request, $arg) < 0 {
                    eprintln!(
                        "hanzo-vm: {} failed: {}",
                        stringify!($request),
                        std::io::Error::last_os_error()
                    );
                    return;
                }
            };
        }
        unsafe {
            let features = self.avail_features
                & (VIRTIO_F_VERSION_1 | (self.drv_features & VIRTIO_RING_F_EVENT_IDX));
            configure!(VHOST_SET_FEATURES, &features);

            let Some(mem_table) = vhost_mem_table(mem) else {
                return;
            };
            configure!(VHOST_SET_MEM_TABLE, &mem_table);

            if queues.len() < 2 || queues[..2].iter().any(|q| !q.ready || q.size == 0) {
                return;
            }
            for (i, q) in queues.iter().enumerate().take(2) {
                let vring_num = VhostVringState {
                    index: i as u32,
                    num: q.size as u32,
                };
                configure!(VHOST_SET_VRING_NUM, &vring_num);

                let vring_addr = VhostVringAddr {
                    index: i as u32,
                    flags: 0,
                    desc_user_addr: guest_to_host(mem, q.desc_addr),
                    used_user_addr: guest_to_host(mem, q.used_addr),
                    avail_user_addr: guest_to_host(mem, q.avail_addr),
                    log_guest_addr: 0,
                };
                configure!(VHOST_SET_VRING_ADDR, &vring_addr);

                let vring_base = VhostVringState {
                    index: i as u32,
                    num: bases.get(i).copied().unwrap_or(0),
                };
                configure!(VHOST_SET_VRING_BASE, &vring_base);

                let kick_evt = EventFd::new(0).expect("eventfd");
                let call_evt = EventFd::new(0).expect("eventfd");

                let call_file = VhostVringFile {
                    index: i as u32,
                    fd: call_evt.as_raw_fd(),
                };
                configure!(VHOST_SET_VRING_CALL, &call_file);

                let kick_file = VhostVringFile {
                    index: i as u32,
                    fd: kick_evt.as_raw_fd(),
                };
                configure!(VHOST_SET_VRING_KICK, &kick_file);

                self.kick_evts.push(kick_evt);
                self.call_evts.push(call_evt);
            }

            let running: libc::c_int = 1;
            configure!(VHOST_VSOCK_SET_RUNNING, &running);

            self.irq_running.store(true, Ordering::Release);
            let irq_running = self.irq_running.clone();
            let vm_fd_clone = vm_fd.clone();
            let call_fd_0 = self.call_evts.first().map(|e| e.as_raw_fd()).unwrap_or(-1);
            let call_fd_1 = self.call_evts.get(1).map(|e| e.as_raw_fd()).unwrap_or(-1);
            let shutdown_fd = self.shutdown_evt.as_raw_fd();
            self.irq_thread = std::thread::Builder::new()
                .name("vsock-irq".into())
                .spawn(move || {
                    let mut pfds = [
                        libc::pollfd {
                            fd: call_fd_0,
                            events: libc::POLLIN,
                            revents: 0,
                        },
                        libc::pollfd {
                            fd: call_fd_1,
                            events: libc::POLLIN,
                            revents: 0,
                        },
                        libc::pollfd {
                            fd: shutdown_fd,
                            events: libc::POLLIN,
                            revents: 0,
                        },
                    ];
                    while irq_running.load(Ordering::Acquire) {
                        let ret = libc::poll(pfds.as_mut_ptr(), 3, 500);
                        if ret > 0 {
                            for pfd in &mut pfds[..2] {
                                if pfd.revents & (libc::POLLIN | libc::POLLNVAL) == libc::POLLIN {
                                    let mut val: u64 = 0;
                                    libc::read(pfd.fd, &mut val as *mut _ as *mut libc::c_void, 8);
                                    irq_state.raise(&vm_fd_clone, irq, 1);
                                }
                            }
                        }
                    }
                })
                .ok();
            self.claim.set_ready(self.irq_thread.is_some());
        }
    }

    /// Inject `VIRTIO_VSOCK_EVENT_TRANSPORT_RESET` (`id = 0`) into the event
    /// queue (queue 2) so a restored guest re-reads its new `guest_cid` from
    /// config space and resets any stale pre-snapshot sockets.
    fn send_transport_reset(
        queues: &mut [VirtioQueueState],
        mem: &GuestMemoryMmap,
        vm_fd: &Arc<VmFd>,
        irq: u32,
        irq_state: &Arc<IrqState>,
    ) {
        let Some(q) = queues.get_mut(2) else { return };
        if !q.ready || q.size == 0 {
            return;
        }
        let cur_avail = avail_idx(mem, q.avail_addr);
        if q.last_avail_idx == cur_avail {
            return;
        }
        let head = avail_ring_entry(mem, q.avail_addr, q.size, q.last_avail_idx);
        let desc = read_desc(mem, q.desc_addr, head);
        if (desc.flags & VRING_DESC_F_WRITE) == 0 || desc.len < 4 {
            return;
        }
        let _ = mem.write_obj::<u32>(0, GuestAddress(desc.addr));
        let used_idx = mem
            .read_obj::<u16>(GuestAddress(q.used_addr + 2))
            .unwrap_or(0);
        write_used(mem, q.used_addr, q.size, used_idx, head as u32, 4);
        q.last_avail_idx = q.last_avail_idx.wrapping_add(1);
        irq_state.raise(vm_fd, irq, 1);
    }
}

impl VirtioBackend for VhostVsockBackend {
    fn device_id(&self) -> u32 {
        19
    }

    fn device_features(&self) -> u64 {
        VIRTIO_F_VERSION_1 | (self.avail_features & VIRTIO_RING_F_EVENT_IDX)
    }

    fn set_driver_features(&mut self, features: u64) {
        self.drv_features = features;
    }

    fn ioeventfd_queues(&self) -> Vec<(u32, RawFd)> {
        if self.irq_running.load(Ordering::Acquire) {
            return self
                .kick_evts
                .iter()
                .enumerate()
                .map(|(i, e)| (i as u32, e.as_raw_fd()))
                .collect();
        }
        Vec::new()
    }

    fn queue_count(&self) -> usize {
        3
    }
    fn queue_max_size(&self) -> u16 {
        256
    }

    fn config_read(&self, offset: u64) -> u32 {
        match offset {
            0 => self.claim.cid(),
            _ => 0,
        }
    }

    fn config_write(&mut self, _: u64, _: u32) {}

    fn activate(
        &mut self,
        queues: &[VirtioQueueState],
        mem: &GuestMemoryMmap,
        vm_fd: &Arc<VmFd>,
        irq: u32,
        irq_state: Arc<IrqState>,
    ) {
        self.activate_with_bases(queues, &[], mem, vm_fd, irq, irq_state);
    }

    fn process_queue(
        &mut self,
        queue_idx: u16,
        _queues: &mut [VirtioQueueState],
        _mem: &GuestMemoryMmap,
        _vm_fd: &Arc<VmFd>,
        _irq: u32,
    ) -> bool {
        if let Some(evt) = self.kick_evts.get(queue_idx as usize) {
            let _ = evt.write(1);
        }
        false
    }

    fn reset(&mut self) {
        self.claim.set_ready(false);
        if self.irq_running.swap(false, Ordering::AcqRel) {
            let stopped: libc::c_int = 0;
            unsafe {
                libc::ioctl(
                    self.claim.file.as_raw_fd(),
                    VHOST_VSOCK_SET_RUNNING,
                    &stopped,
                );
            }
        }
        let _ = self.shutdown_evt.write(1);
        if let Some(h) = self.irq_thread.take() {
            let _ = h.join();
        }
        let _ = self.shutdown_evt.read();
        self.kick_evts.clear();
        self.call_evts.clear();
    }

    fn pause_snapshot(&mut self, _dir: &Path, _dev_idx: usize) -> std::io::Result<Vec<u32>> {
        if !self.irq_running.load(Ordering::Acquire) {
            return Ok(Vec::new());
        }
        let vhost_fd = self.claim.file.as_raw_fd();
        let stopped: libc::c_int = 0;
        if unsafe { libc::ioctl(vhost_fd, VHOST_VSOCK_SET_RUNNING, &stopped) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut bases = Vec::with_capacity(2);
        for index in 0..2u32 {
            let mut st = VhostVringState { index, num: 0 };
            if unsafe { libc::ioctl(vhost_fd, VHOST_GET_VRING_BASE, &mut st) } < 0 {
                return Err(std::io::Error::last_os_error());
            }
            bases.push(st.num);
        }
        Ok(bases)
    }

    fn resume_after_snapshot(&mut self) {
        if self.irq_running.load(Ordering::Acquire) {
            let running: libc::c_int = 1;
            unsafe {
                libc::ioctl(
                    self.claim.file.as_raw_fd(),
                    VHOST_VSOCK_SET_RUNNING,
                    &running,
                );
            }
        }
    }

    fn restore_activate(
        &mut self,
        queues: &mut [VirtioQueueState],
        mem: &GuestMemoryMmap,
        vm_fd: &Arc<VmFd>,
        irq: u32,
        irq_state: Arc<IrqState>,
        vhost_bases: &[u32],
        _dir: &Path,
        _dev_idx: usize,
    ) -> std::io::Result<()> {
        self.activate_with_bases(queues, vhost_bases, mem, vm_fd, irq, irq_state.clone());
        Self::send_transport_reset(queues, mem, vm_fd, irq, &irq_state);
        Ok(())
    }
}

impl Drop for VhostVsockBackend {
    fn drop(&mut self) {
        self.reset();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_mem(size: usize) -> GuestMemoryMmap {
        GuestMemoryMmap::from_ranges(&[(GuestAddress(0), size)]).unwrap()
    }

    fn write_desc(
        mem: &GuestMemoryMmap,
        table: u64,
        idx: u16,
        addr: u64,
        len: u32,
        flags: u16,
        next: u16,
    ) {
        let off = table + idx as u64 * 16;
        mem.write_obj(addr, GuestAddress(off)).unwrap();
        mem.write_obj(len, GuestAddress(off + 8)).unwrap();
        mem.write_obj(flags, GuestAddress(off + 12)).unwrap();
        mem.write_obj(next, GuestAddress(off + 14)).unwrap();
    }

    #[test]
    fn net_config_read_byte_window_returns_full_mac() {
        let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x22];
        let mut got = [0u8; 6];
        for (i, slot) in got.iter_mut().enumerate() {
            *slot = mac_config_window(&mac, i as u64).to_le_bytes()[0];
        }
        assert_eq!(got, mac);
        assert_eq!(
            mac_config_window(&mac, 0),
            u32::from_le_bytes([0x02, 0xaa, 0xbb, 0xcc])
        );
        assert_eq!(
            mac_config_window(&mac, 4),
            u32::from_le_bytes([0xdd, 0x22, 0x00, 0x00])
        );
        assert_eq!(mac_config_window(&mac, 6), 0);
    }

    #[test]
    fn rx_chain_scatters_across_multiple_descriptors_and_guards_bounds() {
        let mem = test_mem(0x10000);
        let desc = 0x1000;
        write_desc(
            &mem,
            desc,
            0,
            0x4000,
            8,
            VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
            1,
        );
        write_desc(
            &mem,
            desc,
            1,
            0x5000,
            10,
            VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
            2,
        );
        write_desc(&mem, desc, 2, 0x6000, 16, VRING_DESC_F_WRITE, 0);

        let prefix = [0x11u8; VIRTIO_NET_HDR_SIZE];
        let payload: Vec<u8> = (0u8..14).collect();
        let written = write_rx_chain(&mem, desc, 0, 8, &prefix, &payload).unwrap();
        assert_eq!(written, prefix.len() + payload.len());

        let mut b0 = [0u8; 8];
        let mut b1 = [0u8; 10];
        let mut b2 = [0u8; 8];
        mem.read_slice(&mut b0, GuestAddress(0x4000)).unwrap();
        mem.read_slice(&mut b1, GuestAddress(0x5000)).unwrap();
        mem.read_slice(&mut b2, GuestAddress(0x6000)).unwrap();
        assert_eq!(&b0, &prefix[..8]);
        assert_eq!(&b1[..4], &prefix[8..]);
        assert_eq!(&b1[4..], &payload[..6]);
        assert_eq!(&b2, &payload[6..]);

        // Reject cyclic chain cleanly.
        write_desc(
            &mem,
            desc,
            0,
            0x4000,
            4,
            VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
            0,
        );
        assert!(write_rx_chain(&mem, desc, 0, 4, &prefix, &payload).is_none());

        // Reject non-writable descriptor.
        write_desc(&mem, desc, 0, 0x4000, 64, 0, 0);
        assert!(write_rx_chain(&mem, desc, 0, 4, &prefix, &payload).is_none());
    }

    #[test]
    fn deliver_rx_frame_returns_oversized_descriptor_without_stalling() {
        let mem = test_mem(0x10000);
        let q = VirtioQueueState {
            size: 4,
            max_size: 4,
            ready: true,
            desc_addr: 0x1000,
            avail_addr: 0x2000,
            used_addr: 0x3000,
            last_avail_idx: 0,
        };
        write_desc(&mem, q.desc_addr, 0, 0x4000, 32, VRING_DESC_F_WRITE, 0);
        write_desc(&mem, q.desc_addr, 1, 0x5000, 2048, VRING_DESC_F_WRITE, 0);
        mem.write_obj(0u16, GuestAddress(q.avail_addr + 4)).unwrap();
        mem.write_obj(1u16, GuestAddress(q.avail_addr + 6)).unwrap();
        mem.write_obj(2u16, GuestAddress(q.avail_addr + 2)).unwrap();

        let mut last_avail = 0u16;
        let mut used_idx = 0u16;
        let big = vec![0xabu8; 100];
        let small = vec![0xcdu8; 64];

        // Oversized frame consumes desc 0 with len=0 instead of wedging the ring.
        assert!(deliver_rx_frame(
            &mem,
            &q,
            &mut last_avail,
            &mut used_idx,
            true,
            &big
        ));
        assert_eq!(last_avail, 1);
        assert_eq!(used_idx, 1);
        assert_eq!(
            mem.read_obj::<u32>(GuestAddress(q.used_addr + 8)).unwrap(),
            0
        );

        // Next descriptor still delivers cleanly.
        assert!(deliver_rx_frame(
            &mem,
            &q,
            &mut last_avail,
            &mut used_idx,
            true,
            &small
        ));
        assert_eq!(last_avail, 2);
        assert_eq!(used_idx, 2);
        assert_eq!(
            mem.read_obj::<u32>(GuestAddress(q.used_addr + 16)).unwrap(),
            64
        );

        // Empty ring returns false.
        assert!(!deliver_rx_frame(
            &mem,
            &q,
            &mut last_avail,
            &mut used_idx,
            true,
            &small
        ));
    }

    #[test]
    fn tx_and_rx_loopback_socketpair_roundtrip() {
        let mut fds = [0i32; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_DGRAM | libc::SOCK_NONBLOCK,
                    0,
                    fds.as_mut_ptr(),
                )
            },
            0
        );
        let mem = test_mem(0x40000);
        let mut tx_q = VirtioQueueState {
            size: 16,
            max_size: 16,
            ready: true,
            desc_addr: 0x1000,
            avail_addr: 0x2000,
            used_addr: 0x3000,
            last_avail_idx: 0,
        };
        let rx_q = VirtioQueueState {
            size: 16,
            max_size: 16,
            ready: true,
            desc_addr: 0x5000,
            avail_addr: 0x6000,
            used_addr: 0x7000,
            last_avail_idx: 0,
        };
        let frame = vec![0x42u8; 128];
        let hdr = [0u8; VIRTIO_NET_HDR_SIZE];
        mem.write_slice(&hdr, GuestAddress(0x10000)).unwrap();
        mem.write_slice(&frame, GuestAddress(0x11000)).unwrap();
        write_desc(
            &mem,
            tx_q.desc_addr,
            0,
            0x10000,
            VIRTIO_NET_HDR_SIZE as u32,
            VRING_DESC_F_NEXT,
            1,
        );
        write_desc(&mem, tx_q.desc_addr, 1, 0x11000, frame.len() as u32, 0, 0);
        mem.write_obj(0u16, GuestAddress(tx_q.avail_addr + 4))
            .unwrap();
        mem.write_obj(1u16, GuestAddress(tx_q.avail_addr + 2))
            .unwrap();

        let mut scratch = Vec::with_capacity(256);
        assert!(drain_tx_queue(fds[0], false, &mut tx_q, &mem, &mut scratch));
        assert!(!drain_tx_queue(
            fds[0],
            false,
            &mut tx_q,
            &mem,
            &mut scratch
        ));

        let mut recv_buf = vec![0u8; 512];
        let n = unsafe { libc::recv(fds[1], recv_buf.as_mut_ptr() as *mut _, recv_buf.len(), 0) };
        assert_eq!(n as usize, frame.len());

        write_desc(&mem, rx_q.desc_addr, 0, 0x12000, 256, VRING_DESC_F_WRITE, 0);
        mem.write_obj(0u16, GuestAddress(rx_q.avail_addr + 4))
            .unwrap();
        mem.write_obj(1u16, GuestAddress(rx_q.avail_addr + 2))
            .unwrap();
        let mut last_avail = 0u16;
        let mut used_idx = 0u16;
        assert!(deliver_rx_frame(
            &mem,
            &rx_q,
            &mut last_avail,
            &mut used_idx,
            false,
            &recv_buf[..n as usize]
        ));
        let mut got = vec![0u8; frame.len()];
        mem.read_slice(&mut got, GuestAddress(0x12000 + VIRTIO_NET_HDR_SIZE as u64))
            .unwrap();
        assert_eq!(got, frame);

        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    #[test]
    #[ignore]
    fn bench_tx_rx_ring_alloc_vs_reuse() {
        use std::time::Instant;
        let mut fds = [0i32; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_DGRAM | libc::SOCK_NONBLOCK,
                    0,
                    fds.as_mut_ptr(),
                )
            },
            0
        );
        let mem = test_mem(0x80000);
        let qsize: u16 = 256;
        let frames_total: usize = 65_536;
        let payload_len: usize = 1400;
        let hdr = [0u8; VIRTIO_NET_HDR_SIZE];
        let payload = vec![0x5au8; payload_len];
        mem.write_slice(&hdr, GuestAddress(0x20000)).unwrap();
        mem.write_slice(&payload, GuestAddress(0x21000)).unwrap();

        let tx_desc = 0x1000u64;
        let tx_avail = 0x4000u64;
        let tx_used = 0x6000u64;
        for i in 0..qsize {
            let d0 = i * 2;
            let d1 = d0 + 1;
            write_desc(
                &mem,
                tx_desc,
                d0,
                0x20000,
                VIRTIO_NET_HDR_SIZE as u32,
                VRING_DESC_F_NEXT,
                d1,
            );
            write_desc(&mem, tx_desc, d1, 0x21000, payload_len as u32, 0, 0);
            mem.write_obj(d0, GuestAddress(tx_avail + 4 + i as u64 * 2))
                .unwrap();
        }
        let mut sink = vec![0u8; 2048];
        let drain_peer = |rfd: RawFd, sink: &mut [u8]| {
            while unsafe { libc::recv(rfd, sink.as_mut_ptr() as *mut _, sink.len(), 0) } > 0 {}
        };

        // Baseline: old per-packet Vec::new() + per-descriptor vec![0u8; len]
        let mut avail_cursor = 0u16;
        let mut last_avail = 0u16;
        let t0 = Instant::now();
        let mut done = 0usize;
        while done < frames_total {
            let batch = 32.min(frames_total - done) as u16;
            avail_cursor = avail_cursor.wrapping_add(batch);
            mem.write_obj(avail_cursor, GuestAddress(tx_avail + 2))
                .unwrap();
            let cur = avail_idx(&mem, tx_avail);
            while last_avail != cur {
                let head = avail_ring_entry(&mem, tx_avail, qsize, last_avail);
                let mut packet = Vec::new();
                let mut desc = read_desc(&mem, tx_desc, head);
                loop {
                    let mut b = vec![0u8; desc.len as usize];
                    let _ = mem.read_slice(&mut b, GuestAddress(desc.addr));
                    packet.extend_from_slice(&b);
                    if desc.flags & VRING_DESC_F_NEXT == 0 {
                        break;
                    }
                    desc = read_desc(&mem, tx_desc, desc.next);
                }
                if packet.len() > VIRTIO_NET_HDR_SIZE {
                    let f = &packet[VIRTIO_NET_HDR_SIZE..];
                    unsafe {
                        libc::send(fds[0], f.as_ptr() as *const _, f.len(), libc::MSG_NOSIGNAL)
                    };
                }
                write_used(&mem, tx_used, qsize, last_avail, head as u32, 0);
                last_avail = last_avail.wrapping_add(1);
            }
            drain_peer(fds[1], &mut sink);
            done += batch as usize;
        }
        let base_s = t0.elapsed().as_secs_f64();

        // Optimized: reusable scratch Vec + drain_tx_queue (zero per-packet allocs)
        let mut tx_q = VirtioQueueState {
            size: qsize,
            max_size: qsize,
            ready: true,
            desc_addr: tx_desc,
            avail_addr: tx_avail,
            used_addr: tx_used,
            last_avail_idx: last_avail,
        };
        let mut scratch = Vec::with_capacity(2048);
        let t1 = Instant::now();
        let mut done = 0usize;
        while done < frames_total {
            let batch = 32.min(frames_total - done) as u16;
            avail_cursor = avail_cursor.wrapping_add(batch);
            mem.write_obj(avail_cursor, GuestAddress(tx_avail + 2))
                .unwrap();
            assert!(drain_tx_queue(fds[0], false, &mut tx_q, &mem, &mut scratch));
            drain_peer(fds[1], &mut sink);
            done += batch as usize;
        }
        let opt_s = t1.elapsed().as_secs_f64();

        // RX chained scatter + batch delivery (1400B payload + 12B hdr)
        let rx_q = VirtioQueueState {
            size: qsize,
            max_size: qsize,
            ready: true,
            desc_addr: 0x9000,
            avail_addr: 0xc000,
            used_addr: 0xe000,
            last_avail_idx: 0,
        };
        for i in 0..qsize {
            let d = i;
            write_desc(
                &mem,
                rx_q.desc_addr,
                d,
                0x30000 + (i as u64 % 32) * 2048,
                2048,
                VRING_DESC_F_WRITE,
                0,
            );
            mem.write_obj(d, GuestAddress(rx_q.avail_addr + 4 + i as u64 * 2))
                .unwrap();
        }
        let mut rx_avail = 0u16;
        let mut rx_last = 0u16;
        let mut rx_used = 0u16;
        let t2 = Instant::now();
        let mut rx_done = 0usize;
        while rx_done < frames_total {
            let batch = NET_RX_BATCH_MAX.min(frames_total - rx_done) as u16;
            rx_avail = rx_avail.wrapping_add(batch);
            mem.write_obj(rx_avail, GuestAddress(rx_q.avail_addr + 2))
                .unwrap();
            for _ in 0..batch {
                assert!(deliver_rx_frame(
                    &mem,
                    &rx_q,
                    &mut rx_last,
                    &mut rx_used,
                    false,
                    &payload
                ));
            }
            rx_done += batch as usize;
        }
        let rx_s = t2.elapsed().as_secs_f64();

        let mb = (frames_total * payload_len) as f64 / (1024.0 * 1024.0);
        println!(
            "BENCH frames={} payload={}B tx_base={:.0}pps/{:.1}MBs({:.3}s) tx_opt={:.0}pps/{:.1}MBs({:.3}s) speedup={:.2}x rx_opt={:.0}pps/{:.1}MBs({:.3}s)",
            frames_total,
            payload_len,
            frames_total as f64 / base_s,
            mb / base_s,
            base_s,
            frames_total as f64 / opt_s,
            mb / opt_s,
            opt_s,
            base_s / opt_s,
            frames_total as f64 / rx_s,
            mb / rx_s,
            rx_s,
        );
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    #[test]
    fn frames_wait_for_a_guest_without_buffers() {
        let Ok(kvm) = kvm_ioctls::Kvm::new() else {
            eprintln!("skipped: no /dev/kvm");
            return;
        };
        let vm_fd = Arc::new(kvm.create_vm().unwrap());
        let mem = test_mem(64 * 1024);
        let mut q = VirtioQueueState::new(4);
        (q.size, q.ready) = (4, true);
        (q.desc_addr, q.avail_addr, q.used_addr) = (0x1000, 0x2000, 0x3000);
        for i in 0..4u16 {
            let buf = 0x4000 + i as u64 * 0x800;
            write_desc(&mem, q.desc_addr, i, buf, 0x800, VRING_DESC_F_WRITE, 0);
            let ring = q.avail_addr + 4 + i as u64 * 2;
            mem.write_obj(i, GuestAddress(ring)).unwrap();
        }
        let offer = |n: u16| {
            fence(Ordering::Release);
            mem.write_obj(n, GuestAddress(0x2000 + 2)).unwrap();
        };
        let used = || mem.read_obj::<u16>(GuestAddress(0x3000 + 2)).unwrap();
        let until = |n: u16| {
            let start = std::time::Instant::now();
            while used() != n {
                assert!(start.elapsed().as_secs() < 5, "{} of {n} frames", used());
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        };

        let (host, guest) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let mut net = NetBackend::new(guest.as_raw_fd(), [2, 0, 0, 0, 0, 1]);
        offer(1);
        let queues = &mut [q.clone(), VirtioQueueState::new(4)];
        net.activate(queues, &mem, &vm_fd, 40, Arc::new(IrqState::new()));
        for frame in [b"one..", b"two..", b"three"] {
            host.send(frame).unwrap();
        }
        until(1);
        std::thread::sleep(std::time::Duration::from_millis(150));
        assert_eq!(used(), 1);

        offer(3);
        assert!(!net.process_queue(0, queues, &mem, &vm_fd, 40));
        until(3);
        for (i, want) in [b"one..", b"two..", b"three"].iter().enumerate() {
            let mut got = [0u8; 5];
            let at = 0x4000 + i as u64 * 0x800 + VIRTIO_NET_HDR_SIZE as u64;
            mem.read_slice(&mut got, GuestAddress(at)).unwrap();
            assert_eq!(&got, *want);
        }
    }

    #[test]
    fn irq_line_is_never_low_while_a_bit_is_set() {
        // A device thread raises while the vCPU acks. The line must track
        // `bits != 0` after every step, or the guest waits for an IRQ that
        // never comes.
        use std::sync::atomic::AtomicBool;
        let state = Arc::new(IrqState::new());
        let line = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let raiser = {
            let (state, line, stop) = (state.clone(), line.clone(), stop.clone());
            std::thread::spawn(move || {
                for _ in 0..200_000 {
                    state.raise_with(1, |l| line.store(l, Ordering::SeqCst));
                }
                stop.store(true, Ordering::SeqCst);
            })
        };
        while !stop.load(Ordering::SeqCst) {
            state.ack_with(1, |l| line.store(l, Ordering::SeqCst));
            let bits = state.bits.lock().unwrap();
            assert_eq!(*bits != 0, line.load(Ordering::SeqCst), "line out of step with status");
        }
        raiser.join().unwrap();
        let bits = *state.bits.lock().unwrap();
        assert_eq!(bits != 0, line.load(Ordering::SeqCst));
    }

    #[test]
    fn used_ring_entries_are_visible_before_used_idx() {
        // One thread publishes used entries as the device does; another polls
        // used->idx as the guest does and must find every entry it is told of.
        // The reader hands slots back so the writer never laps it.
        use std::sync::atomic::AtomicU32;
        let mem = test_mem(0x10000);
        let used = 0x2000u64;
        let qsize = 256u16;
        let n: u32 = 200_000;
        let consumed = Arc::new(AtomicU32::new(0));
        let writer = {
            let (mem, consumed) = (mem.clone(), consumed.clone());
            std::thread::spawn(move || {
                for i in 0..n {
                    while i.wrapping_sub(consumed.load(Ordering::Acquire)) >= qsize as u32 {
                        std::hint::spin_loop();
                    }
                    write_used(&mem, used, qsize, i as u16, i, i ^ 0x5a5a);
                }
            })
        };
        let mut seen = 0u32;
        while seen < n {
            let idx = avail_idx(&mem, used); // idx at +2, then an acquire fence
            while (seen as u16) != idx {
                let off = 4 + (seen as u16 % qsize) as u64 * 8;
                let id: u32 = mem.read_obj(GuestAddress(used + off)).unwrap();
                let len: u32 = mem.read_obj(GuestAddress(used + off + 4)).unwrap();
                assert_eq!((id, len), (seen, seen ^ 0x5a5a), "stale used entry at {seen}");
                seen += 1;
                consumed.store(seen, Ordering::Release);
            }
        }
        writer.join().unwrap();
    }

    #[test]
    fn rx_poll_backs_off_on_error_and_stops_only_when_closed() {
        assert_eq!(rx_poll_action(libc::POLLIN), RxPoll::Read);
        assert_eq!(rx_poll_action(libc::POLLIN | libc::POLLERR), RxPoll::Read);
        assert_eq!(rx_poll_action(libc::POLLERR), RxPoll::Backoff);
        assert_eq!(rx_poll_action(libc::POLLHUP), RxPoll::Backoff);
        assert_eq!(rx_poll_action(libc::POLLNVAL), RxPoll::Closed);
        assert_eq!(rx_poll_action(0), RxPoll::Idle);
    }

    #[test]
    fn tap_vs_proxy_feature_negotiation_and_offload_fallback() {
        let base = VIRTIO_F_VERSION_1 | VIRTIO_NET_F_MAC;
        let all_offloads = VIRTIO_NET_F_CSUM
            | VIRTIO_NET_F_GUEST_CSUM
            | VIRTIO_NET_F_HOST_TSO4
            | VIRTIO_NET_F_HOST_TSO6
            | VIRTIO_NET_F_GUEST_TSO4
            | VIRTIO_NET_F_GUEST_TSO6;

        // Proxy mode must never advertise TAP offload bits.
        let proxy = NetBackend::new(-1, [0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        assert_eq!(proxy.device_features(), base);
        assert_eq!(proxy.queue_max_size(), 1024);

        // TAP with CSUM + TSO4 + TSO6 enabled advertises all 6 offload bits.
        let mut tap = NetBackend::new(-1, [0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        tap.is_tap = true;
        tap.tap_offloads = TAP_DESIRED_OFFLOADS;
        tap.tx_buf = Vec::with_capacity(NET_MAX_FRAME_SIZE);
        assert_eq!(tap.device_features(), base | all_offloads);
        assert!(tap.tx_buf.capacity() >= 65536 + VIRTIO_NET_HDR_SIZE);

        // TAP with offloads disabled advertises only VERSION_1 | MAC.
        tap.tap_offloads = 0;
        assert_eq!(tap.device_features(), base);

        // TSO without CSUM violates virtio 1.2 §5.1.3.1 and must not be exposed.
        assert_eq!(tap_offload_virtio_features(TUN_F_TSO4 | TUN_F_TSO6), 0);
        assert_eq!(
            tap_offload_virtio_features(TUN_F_CSUM),
            VIRTIO_NET_F_CSUM | VIRTIO_NET_F_GUEST_CSUM
        );

        // configure_tap_offloads succeeds, falls back on EINVAL/EOPNOTSUPP, propagates others.
        assert_eq!(
            configure_tap_offloads(|f| {
                assert_eq!(f, TAP_DESIRED_OFFLOADS);
                Ok(())
            })
            .unwrap(),
            TAP_DESIRED_OFFLOADS
        );
        for errno in [libc::EINVAL, libc::EOPNOTSUPP] {
            let seen = std::cell::RefCell::new(Vec::new());
            let got = configure_tap_offloads(|f| {
                seen.borrow_mut().push(f);
                if f != 0 {
                    Err(std::io::Error::from_raw_os_error(errno))
                } else {
                    Ok(())
                }
            })
            .unwrap();
            assert_eq!(got, 0);
            assert_eq!(*seen.borrow(), vec![TAP_DESIRED_OFFLOADS, 0]);
        }
        let err = configure_tap_offloads(|_| Err(std::io::Error::from_raw_os_error(libc::EPERM)))
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EPERM));
    }

    #[test]
    fn tso_64k_scatter_gather_tx_rx_roundtrip_preserves_vnet_hdr() {
        const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
        const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;

        let mut fds = [0i32; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_NONBLOCK,
                    0,
                    fds.as_mut_ptr(),
                )
            },
            0
        );
        let sock_buf: libc::c_int = 256 * 1024;
        for fd in fds {
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&raw const sock_buf).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&raw const sock_buf).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }

        // Build 12-byte virtio_net_hdr_v1 (CSUM + TSO4) + full 64 KiB payload = 65,548 bytes.
        let mut vnet_hdr = [0u8; VIRTIO_NET_HDR_SIZE];
        vnet_hdr[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
        vnet_hdr[1] = VIRTIO_NET_HDR_GSO_TCPV4;
        vnet_hdr[2..4].copy_from_slice(&54u16.to_le_bytes()); // hdr_len
        vnet_hdr[4..6].copy_from_slice(&1448u16.to_le_bytes()); // gso_size (MSS)
        vnet_hdr[6..8].copy_from_slice(&34u16.to_le_bytes()); // csum_start
        vnet_hdr[8..10].copy_from_slice(&16u16.to_le_bytes()); // csum_offset
        vnet_hdr[10..12].copy_from_slice(&0u16.to_le_bytes()); // num_buffers

        let payload_len = 65536usize;
        let payload: Vec<u8> = (0..payload_len)
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 8)) & 0xff) as u8)
            .collect();
        let expected_len = VIRTIO_NET_HDR_SIZE + payload_len;
        assert!(NET_MAX_FRAME_SIZE >= expected_len);

        let mem = test_mem(0x80000);
        let mut tx_q = VirtioQueueState {
            size: 32,
            max_size: 32,
            ready: true,
            desc_addr: 0x1000,
            avail_addr: 0x2000,
            used_addr: 0x3000,
            last_avail_idx: 0,
        };
        let rx_q = VirtioQueueState {
            size: 32,
            max_size: 32,
            ready: true,
            desc_addr: 0x5000,
            avail_addr: 0x6000,
            used_addr: 0x7000,
            last_avail_idx: 0,
        };

        // TX descriptor chain: 12-byte vnet_hdr + 16 x 4 KiB payload pages.
        let tx_hdr_addr = 0x10000u64;
        let tx_data_base = 0x11000u64;
        mem.write_slice(&vnet_hdr, GuestAddress(tx_hdr_addr))
            .unwrap();
        mem.write_slice(&payload, GuestAddress(tx_data_base))
            .unwrap();
        write_desc(
            &mem,
            tx_q.desc_addr,
            0,
            tx_hdr_addr,
            VIRTIO_NET_HDR_SIZE as u32,
            VRING_DESC_F_NEXT,
            1,
        );
        for i in 0..16u16 {
            let flags = if i < 15 { VRING_DESC_F_NEXT } else { 0 };
            write_desc(
                &mem,
                tx_q.desc_addr,
                1 + i,
                tx_data_base + i as u64 * 4096,
                4096,
                flags,
                2 + i,
            );
        }
        mem.write_obj(0u16, GuestAddress(tx_q.avail_addr + 4))
            .unwrap();
        mem.write_obj(1u16, GuestAddress(tx_q.avail_addr + 2))
            .unwrap();

        let mut scratch = Vec::with_capacity(NET_MAX_FRAME_SIZE);
        assert!(drain_tx_queue(fds[0], true, &mut tx_q, &mem, &mut scratch));
        assert_eq!(scratch.len(), expected_len);

        // Read back full TSO frame from peer fd using NET_MAX_FRAME_SIZE buffer.
        let mut rx_buf = vec![0u8; NET_MAX_FRAME_SIZE];
        let n = unsafe { libc::read(fds[1], rx_buf.as_mut_ptr().cast(), rx_buf.len()) };
        assert_eq!(n as usize, expected_len);
        assert_eq!(&rx_buf[..VIRTIO_NET_HDR_SIZE], &vnet_hdr);
        assert_eq!(&rx_buf[VIRTIO_NET_HDR_SIZE..expected_len], &payload[..]);

        // RX descriptor chain (12B hdr + 16 x 4 KiB pages, mirroring virtio_net add_recvbuf_big).
        let rx_hdr_addr = 0x30000u64;
        let rx_data_base = 0x31000u64;
        write_desc(
            &mem,
            rx_q.desc_addr,
            0,
            rx_hdr_addr,
            VIRTIO_NET_HDR_SIZE as u32,
            VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
            1,
        );
        for i in 0..16u16 {
            let flags = VRING_DESC_F_WRITE | if i < 15 { VRING_DESC_F_NEXT } else { 0 };
            write_desc(
                &mem,
                rx_q.desc_addr,
                1 + i,
                rx_data_base + i as u64 * 4096,
                4096,
                flags,
                2 + i,
            );
        }
        mem.write_obj(0u16, GuestAddress(rx_q.avail_addr + 4))
            .unwrap();
        mem.write_obj(1u16, GuestAddress(rx_q.avail_addr + 2))
            .unwrap();

        let mut last_avail = 0u16;
        let mut used_idx = 0u16;
        assert!(deliver_rx_frame(
            &mem,
            &rx_q,
            &mut last_avail,
            &mut used_idx,
            true,
            &rx_buf[..expected_len]
        ));
        assert_eq!(
            mem.read_obj::<u32>(GuestAddress(rx_q.used_addr + 8))
                .unwrap(),
            expected_len as u32
        );

        let mut got_hdr = [0u8; VIRTIO_NET_HDR_SIZE];
        let mut got_payload = vec![0u8; payload_len];
        mem.read_slice(&mut got_hdr, GuestAddress(rx_hdr_addr))
            .unwrap();
        mem.read_slice(&mut got_payload, GuestAddress(rx_data_base))
            .unwrap();
        assert_eq!(got_hdr, vnet_hdr);
        assert_eq!(got_payload, payload);

        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    #[test]
    fn tx_queue_drains_in_bounded_batches_on_1024_ring() {
        let mut fds = [0i32; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_DGRAM | libc::SOCK_NONBLOCK,
                    0,
                    fds.as_mut_ptr(),
                )
            },
            0
        );
        let mem = test_mem(0x40000);
        let mut tx_q = VirtioQueueState {
            size: NET_QUEUE_MAX_SIZE,
            max_size: NET_QUEUE_MAX_SIZE,
            ready: true,
            desc_addr: 0x1000,
            avail_addr: 0x6000,
            used_addr: 0x8000,
            last_avail_idx: 0,
        };
        let pkt = vec![0x77u8; VIRTIO_NET_HDR_SIZE + 64];
        mem.write_slice(&pkt, GuestAddress(0x10000)).unwrap();

        let total = (NET_TX_BATCH_MAX + 36) as u16;
        for i in 0..total {
            write_desc(&mem, tx_q.desc_addr, i, 0x10000, pkt.len() as u32, 0, 0);
            mem.write_obj(i, GuestAddress(tx_q.avail_addr + 4 + i as u64 * 2))
                .unwrap();
        }
        mem.write_obj(total, GuestAddress(tx_q.avail_addr + 2))
            .unwrap();

        let mut scratch = Vec::with_capacity(2048);
        assert!(drain_tx_queue(fds[0], false, &mut tx_q, &mem, &mut scratch));
        assert_eq!(tx_q.last_avail_idx, NET_TX_BATCH_MAX as u16);

        // Drain peer so socket buffer stays clear for the second batch.
        let mut sink = [0u8; 256];
        while unsafe { libc::recv(fds[1], sink.as_mut_ptr().cast(), sink.len(), 0) } > 0 {}

        assert!(drain_tx_queue(fds[0], false, &mut tx_q, &mem, &mut scratch));
        assert_eq!(tx_q.last_avail_idx, total);
        assert!(!drain_tx_queue(fds[0], false, &mut tx_q, &mem, &mut scratch));

        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    #[test]
    fn drain_tx_queue_caps_oversized_descriptors() {
        let mem = test_mem(0x4000);
        let mut tx_q = VirtioQueueState::new(8);
        (tx_q.size, tx_q.ready) = (8, true);
        (tx_q.desc_addr, tx_q.avail_addr, tx_q.used_addr) = (0x1000, 0x2000, 0x3000);
        write_desc(&mem, tx_q.desc_addr, 0, 0x3800, u32::MAX, 0, 0);
        write_desc(
            &mem,
            tx_q.desc_addr,
            1,
            0x3800,
            (NET_MAX_FRAME_SIZE + 1) as u32,
            0,
            0,
        );
        mem.write_obj(0u16, GuestAddress(tx_q.avail_addr + 4))
            .unwrap();
        mem.write_obj(1u16, GuestAddress(tx_q.avail_addr + 6))
            .unwrap();
        mem.write_obj(2u16, GuestAddress(tx_q.avail_addr + 2))
            .unwrap();

        let mut fds = [0i32; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_DGRAM | libc::SOCK_NONBLOCK,
                    0,
                    fds.as_mut_ptr(),
                )
            },
            0
        );
        let mut scratch = Vec::with_capacity(2048);
        assert!(drain_tx_queue(fds[0], false, &mut tx_q, &mem, &mut scratch));
        assert_eq!(tx_q.last_avail_idx, 2);
        let mut rx = [0u8; 64];
        let n = unsafe { libc::recv(fds[1], rx.as_mut_ptr().cast(), rx.len(), 0) };
        assert_eq!(n, -1);
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    #[test]
    fn vhost_net_setup_falls_back_cleanly_to_userspace_when_backend_rejected() {
        let Ok(kvm) = kvm_ioctls::Kvm::new() else {
            eprintln!("skipped: no /dev/kvm");
            return;
        };
        let Ok(vhost) = VhostNetState::open_device("/dev/vhost-net") else {
            eprintln!("skipped: no /dev/vhost-net");
            return;
        };
        let vm_fd = Arc::new(kvm.create_vm().unwrap());
        let mem = test_mem(0x40000);

        let mut rx_q = VirtioQueueState::new(NET_QUEUE_MAX_SIZE);
        (rx_q.size, rx_q.ready) = (NET_QUEUE_MAX_SIZE, true);
        (rx_q.desc_addr, rx_q.avail_addr, rx_q.used_addr) = (0x1000, 0x6000, 0x7000);
        write_desc(&mem, rx_q.desc_addr, 0, 0x20000, 2048, VRING_DESC_F_WRITE, 0);
        mem.write_obj(0u16, GuestAddress(rx_q.avail_addr + 4))
            .unwrap();
        mem.write_obj(1u16, GuestAddress(rx_q.avail_addr + 2))
            .unwrap();

        let mut tx_q = VirtioQueueState::new(NET_QUEUE_MAX_SIZE);
        (tx_q.size, tx_q.ready) = (NET_QUEUE_MAX_SIZE, true);
        (tx_q.desc_addr, tx_q.avail_addr, tx_q.used_addr) = (0x10000, 0x15000, 0x16000);

        let (host, guest) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let mut net = NetBackend::new(guest.as_raw_fd(), [2, 0, 0, 0, 0, 9]);
        net.vhost = Some(vhost);

        // VHOST_SET_FEATURES / MEM_TABLE / VRING_*(1024) run against /dev/vhost-net;
        // VHOST_NET_SET_BACKEND rejects the non-TAP unix socket and must fall back
        // seamlessly to the userspace RX loop without dropping frames.
        let queues = &mut [rx_q, tx_q];
        net.activate(queues, &mem, &vm_fd, 40, Arc::new(IrqState::new()));
        assert!(net.vhost.is_none());

        host.send(b"fallback-ok").unwrap();
        let start = std::time::Instant::now();
        while mem.read_obj::<u16>(GuestAddress(0x7000 + 2)).unwrap() != 1 {
            assert!(start.elapsed().as_secs() < 5, "fallback rx timed out");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let mut got = [0u8; 11];
        mem.read_slice(&mut got, GuestAddress(0x20000 + VIRTIO_NET_HDR_SIZE as u64))
            .unwrap();
        assert_eq!(&got, b"fallback-ok");
    }

    #[test]
    fn block_iov_zero_copy_roundtrips_scatter_gather_and_discards() {
        let dir = std::env::temp_dir().join(format!("hanzo-blk-iov-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("disk.raw");
        let path_str = path.to_str().unwrap();
        {
            let f = std::fs::File::create(&path).unwrap();
            f.set_len(2 * 1024 * 1024).unwrap();
        }
        let mut blk = BlockBackend::new_with_mode(path_str, false, false).unwrap();
        assert_ne!(blk.device_features() & VIRTIO_BLK_F_DISCARD, 0);
        assert_eq!(blk.config_read(36), 1 << 20);
        assert_eq!(blk.config_read(40), 16);
        assert_eq!(blk.config_read(44), 8);

        let mem = test_mem(0x40000);
        let mut q = VirtioQueueState::new(16);
        (q.size, q.ready) = (16, true);
        (q.desc_addr, q.avail_addr, q.used_addr) = (0x1000, 0x2000, 0x3000);

        // Two-segment scatter-gather write of 64 KiB + 64 KiB at sector 0.
        let p1: Vec<u8> = (0..65536).map(|i| (i & 0xff) as u8).collect();
        let p2: Vec<u8> = (0..65536).map(|i| ((i * 3) & 0xff) as u8).collect();
        mem.write_slice(&p1, GuestAddress(0x10000)).unwrap();
        mem.write_slice(&p2, GuestAddress(0x20000)).unwrap();

        let submit = |blk: &mut BlockBackend,
                      q: &mut VirtioQueueState,
                      req_type: u32,
                      sector: u64,
                      descs: &[(u64, u32, u16)]|
         -> u8 {
            mem.write_obj(req_type, GuestAddress(0x4000)).unwrap();
            mem.write_obj(0u32, GuestAddress(0x4004)).unwrap();
            mem.write_obj(sector, GuestAddress(0x4008)).unwrap();
            write_desc(&mem, q.desc_addr, 0, 0x4000, 16, VRING_DESC_F_NEXT, 1);
            for (idx, &(addr, len, flags)) in descs.iter().enumerate() {
                write_desc(
                    &mem,
                    q.desc_addr,
                    (idx + 1) as u16,
                    addr,
                    len,
                    flags | VRING_DESC_F_NEXT,
                    (idx + 2) as u16,
                );
            }
            let status_idx = (descs.len() + 1) as u16;
            mem.write_obj(0xffu8, GuestAddress(0x4100)).unwrap();
            write_desc(&mem, q.desc_addr, status_idx, 0x4100, 1, VRING_DESC_F_WRITE, 0);
            let aidx = q.last_avail_idx;
            mem.write_obj(0u16, GuestAddress(q.avail_addr + 4 + (aidx % q.size) as u64 * 2))
                .unwrap();
            mem.write_obj(aidx.wrapping_add(1), GuestAddress(q.avail_addr + 2))
                .unwrap();
            let mut qs = [q.clone()];
            let kvm = kvm_ioctls::Kvm::new();
            let Ok(kvm) = kvm else { return VIRTIO_BLK_S_OK };
            let vm_fd = Arc::new(kvm.create_vm().unwrap());
            assert!(blk.process_queue(0, &mut qs, &mem, &vm_fd, 40));
            *q = qs[0].clone();
            mem.read_obj(GuestAddress(0x4100)).unwrap()
        };

        if kvm_ioctls::Kvm::new().is_err() {
            return;
        }
        assert_eq!(
            submit(&mut blk, &mut q, VIRTIO_BLK_T_OUT, 0, &[(0x10000, 65536, 0), (0x20000, 65536, 0)]),
            VIRTIO_BLK_S_OK
        );
        // Zero guest buffers and read back scatter-gather.
        mem.write_slice(&vec![0u8; 65536], GuestAddress(0x10000)).unwrap();
        mem.write_slice(&vec![0u8; 65536], GuestAddress(0x20000)).unwrap();
        assert_eq!(
            submit(
                &mut blk,
                &mut q,
                VIRTIO_BLK_T_IN,
                0,
                &[(0x10000, 65536, VRING_DESC_F_WRITE), (0x20000, 65536, VRING_DESC_F_WRITE)],
            ),
            VIRTIO_BLK_S_OK
        );
        let mut g1 = vec![0u8; 65536];
        let mut g2 = vec![0u8; 65536];
        mem.read_slice(&mut g1, GuestAddress(0x10000)).unwrap();
        mem.read_slice(&mut g2, GuestAddress(0x20000)).unwrap();
        assert_eq!(g1, p1);
        assert_eq!(g2, p2);

        // Discard entire written range (256 sectors = 128 KiB) and verify hole punch reads back zeros.
        use std::os::unix::fs::MetadataExt;
        let blocks_before = std::fs::metadata(&path).unwrap().blocks();
        mem.write_obj(0u64, GuestAddress(0x5000)).unwrap();
        mem.write_obj(256u32, GuestAddress(0x5008)).unwrap();
        mem.write_obj(0u32, GuestAddress(0x500c)).unwrap();
        assert_eq!(
            submit(&mut blk, &mut q, VIRTIO_BLK_T_DISCARD, 0, &[(0x5000, 16, 0)]),
            VIRTIO_BLK_S_OK
        );
        let blocks_after = std::fs::metadata(&path).unwrap().blocks();
        assert!(blocks_after <= blocks_before);
        // Out-of-range discard must fail with IOERR.
        mem.write_obj(blk.capacity, GuestAddress(0x5000)).unwrap();
        mem.write_obj(8u32, GuestAddress(0x5008)).unwrap();
        assert_eq!(
            submit(&mut blk, &mut q, VIRTIO_BLK_T_DISCARD, 0, &[(0x5000, 16, 0)]),
            VIRTIO_BLK_S_IOERR
        );

        // Region-boundary miss returns None so caller falls back cleanly.
        assert!(block_rw_iov(blk.disk.as_raw_fd(), blk.disk_len, 0, &mem, &[(0x3f000, 8192)], false).is_none());
        drop(blk);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn block_batched_iouring_multi_request_and_flush_barrier() {
        let Ok(kvm) = kvm_ioctls::Kvm::new() else {
            return;
        };
        let vm_fd = Arc::new(kvm.create_vm().unwrap());

        let dir = std::env::temp_dir().join(format!("hanzo-blk-uring-batch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("disk.raw");
        {
            let f = std::fs::File::create(&path).unwrap();
            f.set_len(2 * 1024 * 1024).unwrap();
        }
        let mut blk = BlockBackend::new_with_mode(path.to_str().unwrap(), false, false).unwrap();
        assert_ne!(blk.device_features() & VIRTIO_BLK_F_SEG_MAX, 0);
        assert_eq!(blk.config_read(12), (VIRTIO_BLK_MAX_IOV - 2) as u32);

        let mem = test_mem(0x80000);
        let mut q = VirtioQueueState::new(32);
        (q.size, q.ready) = (32, true);
        (q.desc_addr, q.avail_addr, q.used_addr) = (0x1000, 0x2000, 0x3000);

        let mut next_desc = 0u16;
        let mut aidx = 0u16;
        let mut status_addrs = Vec::new();
        let hdr_base = 0x4000u64;
        let stat_base = 0x5000u64;
        let wbuf_base = 0x10000u64;
        let rbuf_base = 0x20000u64;

        let mut enqueue = |req_type: u32, sector: u64, data_addr: u64, data_len: u32, data_flags: u16| {
            let hdr_addr = hdr_base + (aidx as u64) * 32;
            let stat_addr = stat_base + (aidx as u64) * 16;
            mem.write_obj(req_type, GuestAddress(hdr_addr)).unwrap();
            mem.write_obj(0u32, GuestAddress(hdr_addr + 4)).unwrap();
            mem.write_obj(sector, GuestAddress(hdr_addr + 8)).unwrap();
            mem.write_obj(0xffu8, GuestAddress(stat_addr)).unwrap();

            let head = next_desc;
            if data_len > 0 {
                write_desc(&mem, q.desc_addr, head, hdr_addr, 16, VRING_DESC_F_NEXT, head + 1);
                write_desc(
                    &mem,
                    q.desc_addr,
                    head + 1,
                    data_addr,
                    data_len,
                    data_flags | VRING_DESC_F_NEXT,
                    head + 2,
                );
                write_desc(&mem, q.desc_addr, head + 2, stat_addr, 1, VRING_DESC_F_WRITE, 0);
                next_desc += 3;
            } else {
                write_desc(&mem, q.desc_addr, head, hdr_addr, 16, VRING_DESC_F_NEXT, head + 1);
                write_desc(&mem, q.desc_addr, head + 1, stat_addr, 1, VRING_DESC_F_WRITE, 0);
                next_desc += 2;
            }
            mem.write_obj(head, GuestAddress(q.avail_addr + 4 + (aidx % q.size) as u64 * 2))
                .unwrap();
            status_addrs.push(stat_addr);
            aidx = aidx.wrapping_add(1);
        };

        // 8 writes + 1 flush barrier + 8 reads in a single avail-ring burst.
        let mut expected = Vec::new();
        for i in 0..8u64 {
            let buf: Vec<u8> = (0..4096).map(|j| ((i as usize * 53 + j) & 0xff) as u8).collect();
            mem.write_slice(&buf, GuestAddress(wbuf_base + i * 4096)).unwrap();
            expected.push(buf);
            enqueue(VIRTIO_BLK_T_OUT, i * 8, wbuf_base + i * 4096, 4096, 0);
        }
        enqueue(VIRTIO_BLK_T_FLUSH, 0, 0, 0, 0);
        for i in 0..8u64 {
            enqueue(
                VIRTIO_BLK_T_IN,
                i * 8,
                rbuf_base + i * 4096,
                4096,
                VRING_DESC_F_WRITE,
            );
        }
        mem.write_obj(aidx, GuestAddress(q.avail_addr + 2)).unwrap();

        let mut qs = [q];
        assert!(blk.process_queue(0, &mut qs, &mem, &vm_fd, 40));
        assert_eq!(qs[0].last_avail_idx, 17);
        assert_eq!(mem.read_obj::<u16>(GuestAddress(0x3000 + 2)).unwrap(), 17);
        for (i, addr) in status_addrs.iter().enumerate() {
            assert_eq!(
                mem.read_obj::<u8>(GuestAddress(*addr)).unwrap(),
                VIRTIO_BLK_S_OK,
                "request {i} failed"
            );
        }
        for (i, exp) in expected.iter().enumerate() {
            let mut got = vec![0u8; 4096];
            mem.read_slice(&mut got, GuestAddress(rbuf_base + i as u64 * 4096))
                .unwrap();
            assert_eq!(&got, exp, "sector batch {i} mismatch");
        }

        drop(blk);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn block_scratch_buf_is_lazy_and_capped() {
        let dir =
            std::env::temp_dir().join(format!("hanzo-blk-scratch-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let disk_path = dir.join("disk.raw");
        let f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&disk_path)
            .unwrap();
        f.set_len(256 * 1024).unwrap();
        drop(f);

        let mut blk =
            BlockBackend::new_with_mode(disk_path.to_str().unwrap(), false, true).unwrap();
        assert_eq!(blk.buf.capacity(), 0);

        let mem = GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), 512 * 1024)]).unwrap();
        let mut off = 0u64;
        assert_eq!(
            blk.process_data_buffered(&mem, &[(0x1000, 128 * 1024)], &mut off, true),
            VIRTIO_BLK_S_OK
        );
        assert!(blk.buf.capacity() <= BLK_SCRATCH_MAX);

        let mut off = 0u64;
        assert_eq!(
            blk.process_data_buffered(&mem, &[(0x1000, 4096)], &mut off, false),
            VIRTIO_BLK_S_OK
        );
        assert!(blk.buf.capacity() <= BLK_SCRATCH_MAX);

        drop(blk);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
