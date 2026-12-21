use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;

use kvm_ioctls::VmFd;
use vm_memory::{Address, Bytes, GuestAddress, GuestMemory, GuestMemoryMmap};
use vmm_sys_util::eventfd::EventFd;

use super::layout;
use super::vsock::GuestVsock;

// ===========================================================================
// MMIO device trait + bus
// ===========================================================================

pub trait MmioDevice: Send {
    fn read(&mut self, offset: u64, data: &mut [u8]);
    fn write(&mut self, offset: u64, data: &[u8]);
}

pub struct MmioEntry {
    pub base: u64,
    pub size: u64,
    pub device: Box<dyn MmioDevice>,
}

pub struct MmioBus {
    pub devices: Vec<MmioEntry>,
}

impl MmioBus {
    pub fn new() -> Self {
        MmioBus {
            devices: Vec::new(),
        }
    }

    pub fn add(&mut self, base: u64, size: u64, device: Box<dyn MmioDevice>) {
        self.devices.push(MmioEntry { base, size, device });
    }

    pub fn handle_read(&mut self, addr: u64, data: &mut [u8]) {
        for entry in &mut self.devices {
            if addr >= entry.base && addr < entry.base + entry.size {
                entry.device.read(addr - entry.base, data);
                return;
            }
        }
        for b in data.iter_mut() {
            *b = 0;
        }
    }

    pub fn handle_write(&mut self, addr: u64, data: &[u8]) {
        for entry in &mut self.devices {
            if addr >= entry.base && addr < entry.base + entry.size {
                entry.device.write(addr - entry.base, data);
                return;
            }
        }
    }
}

// ===========================================================================
// PL011 UART (minimal — transmit + basic RX for console mode)
// ===========================================================================

const UARTDR: u64 = 0x000;
const UARTFR: u64 = 0x018;
const UARTIBRD: u64 = 0x024;
const UARTFBRD: u64 = 0x028;
const UARTLCR_H: u64 = 0x02C;
const UARTCR: u64 = 0x030;
const UARTIMSC: u64 = 0x038;
const UARTICR: u64 = 0x048;

const UARTPERIPHID0: u64 = 0xFE0;
const UARTPERIPHID1: u64 = 0xFE4;
const UARTPERIPHID2: u64 = 0xFE8;
const UARTPERIPHID3: u64 = 0xFEC;
const UARTPCELLID0: u64 = 0xFF0;
const UARTPCELLID1: u64 = 0xFF4;
const UARTPCELLID2: u64 = 0xFF8;
const UARTPCELLID3: u64 = 0xFFC;

const UARTFR_TXFE: u32 = 1 << 7;
const UARTFR_RXFE: u32 = 1 << 4;

pub struct Pl011 {
    write_fd: Option<RawFd>,
    #[allow(dead_code)]
    read_fd: Option<RawFd>,
    lcr: u32,
    cr: u32,
    imsc: u32,
    ibrd: u32,
    fbrd: u32,
}

impl Pl011 {
    pub fn new(write_fd: Option<RawFd>, read_fd: Option<RawFd>) -> Self {
        Pl011 {
            write_fd,
            read_fd,
            lcr: 0,
            cr: 0x0300,
            imsc: 0,
            ibrd: 0,
            fbrd: 0,
        }
    }

    fn read_u32(&self, offset: u64) -> u32 {
        match offset {
            UARTDR => 0,
            UARTFR => UARTFR_TXFE | UARTFR_RXFE,
            UARTIBRD => self.ibrd,
            UARTFBRD => self.fbrd,
            UARTLCR_H => self.lcr,
            UARTCR => self.cr,
            UARTIMSC => self.imsc,
            UARTPERIPHID0 => 0x11,
            UARTPERIPHID1 => 0x10,
            UARTPERIPHID2 => 0x34,
            UARTPERIPHID3 => 0x00,
            UARTPCELLID0 => 0x0D,
            UARTPCELLID1 => 0xF0,
            UARTPCELLID2 => 0x05,
            UARTPCELLID3 => 0xB1,
            _ => 0,
        }
    }

    fn write_u32(&mut self, offset: u64, val: u32) {
        match offset {
            UARTDR => {
                if let Some(fd) = self.write_fd {
                    let byte = (val & 0xFF) as u8;
                    unsafe {
                        libc::write(fd, &byte as *const u8 as *const libc::c_void, 1);
                    }
                }
            }
            UARTIBRD => self.ibrd = val,
            UARTFBRD => self.fbrd = val,
            UARTLCR_H => self.lcr = val,
            UARTCR => self.cr = val,
            UARTIMSC => self.imsc = val,
            UARTICR => {}
            _ => {}
        }
    }
}

impl MmioDevice for Pl011 {
    fn read(&mut self, offset: u64, data: &mut [u8]) {
        let val = self.read_u32(offset);
        let len = data.len().min(4);
        data[..len].copy_from_slice(&val.to_le_bytes()[..len]);
    }

    fn write(&mut self, offset: u64, data: &[u8]) {
        let mut bytes = [0u8; 4];
        let len = data.len().min(4);
        bytes[..len].copy_from_slice(&data[..len]);
        self.write_u32(offset, u32::from_le_bytes(bytes));
    }
}

// ===========================================================================
// PL031 RTC (read-only wall clock from host, no alarm/IRQ support)
// ===========================================================================

const RTCDR: u64 = 0x000; // Data register: seconds since Unix epoch
const RTCMR: u64 = 0x004; // Match register
const RTCLR: u64 = 0x008; // Load register
const RTCCR: u64 = 0x00C; // Control register (bit 0: enable)
const RTCIMSC: u64 = 0x010; // Interrupt mask
const RTCRIS: u64 = 0x014; // Raw interrupt status
const RTCMIS: u64 = 0x018; // Masked interrupt status
const RTCICR: u64 = 0x01C; // Interrupt clear

const RTCPERIPHID0: u64 = 0xFE0;
const RTCPERIPHID1: u64 = 0xFE4;
const RTCPERIPHID2: u64 = 0xFE8;
const RTCPERIPHID3: u64 = 0xFEC;
const RTCPCELLID0: u64 = 0xFF0;
const RTCPCELLID1: u64 = 0xFF4;
const RTCPCELLID2: u64 = 0xFF8;
const RTCPCELLID3: u64 = 0xFFC;

pub struct Pl031 {
    mr: u32,
    cr: u32,
    imsc: u32,
}

impl Pl031 {
    pub fn new() -> Self {
        Pl031 {
            mr: 0,
            cr: 1, // enabled
            imsc: 0,
        }
    }

    fn now_unix(&self) -> u32 {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0)
    }
}

impl MmioDevice for Pl031 {
    fn read(&mut self, offset: u64, data: &mut [u8]) {
        let val: u32 = match offset {
            RTCDR => self.now_unix(),
            RTCMR => self.mr,
            RTCLR => self.now_unix(),
            RTCCR => self.cr,
            RTCIMSC => self.imsc,
            RTCRIS => 0,
            RTCMIS => 0,
            // PrimeCell ID: PL031, revision 1
            RTCPERIPHID0 => 0x31,
            RTCPERIPHID1 => 0x10,
            RTCPERIPHID2 => 0x04,
            RTCPERIPHID3 => 0x00,
            RTCPCELLID0 => 0x0D,
            RTCPCELLID1 => 0xF0,
            RTCPCELLID2 => 0x05,
            RTCPCELLID3 => 0xB1,
            _ => 0,
        };
        let len = data.len().min(4);
        data[..len].copy_from_slice(&val.to_le_bytes()[..len]);
    }

    fn write(&mut self, offset: u64, data: &[u8]) {
        let mut bytes = [0u8; 4];
        let len = data.len().min(4);
        bytes[..len].copy_from_slice(&data[..len]);
        let val = u32::from_le_bytes(bytes);
        match offset {
            RTCMR => self.mr = val,
            RTCLR => {} // guest attempts to set time - ignore, host clock is authoritative
            RTCCR => self.cr = val & 1,
            RTCIMSC => self.imsc = val & 1,
            RTCICR => {}
            _ => {}
        }
    }
}

// ===========================================================================
// Virtio MMIO transport (v2)
// ===========================================================================

const VIRTIO_MMIO_MAGIC: u64 = 0x000;
const VIRTIO_MMIO_VERSION: u64 = 0x004;
const VIRTIO_MMIO_DEVICE_ID: u64 = 0x008;
const VIRTIO_MMIO_VENDOR_ID: u64 = 0x00C;
const VIRTIO_MMIO_DEV_FEATURES: u64 = 0x010;
const VIRTIO_MMIO_DEV_FEATURES_SEL: u64 = 0x014;
const VIRTIO_MMIO_DRV_FEATURES: u64 = 0x020;
const VIRTIO_MMIO_DRV_FEATURES_SEL: u64 = 0x024;
const VIRTIO_MMIO_QUEUE_SEL: u64 = 0x030;
const VIRTIO_MMIO_QUEUE_NUM_MAX: u64 = 0x034;
const VIRTIO_MMIO_QUEUE_NUM: u64 = 0x038;
const VIRTIO_MMIO_QUEUE_READY: u64 = 0x044;
const VIRTIO_MMIO_QUEUE_NOTIFY: u64 = 0x050;
const VIRTIO_MMIO_INTERRUPT_STATUS: u64 = 0x060;
const VIRTIO_MMIO_INTERRUPT_ACK: u64 = 0x064;
const VIRTIO_MMIO_STATUS: u64 = 0x070;
const VIRTIO_MMIO_QUEUE_DESC_LOW: u64 = 0x080;
const VIRTIO_MMIO_QUEUE_DESC_HIGH: u64 = 0x084;
const VIRTIO_MMIO_QUEUE_DRIVER_LOW: u64 = 0x090;
const VIRTIO_MMIO_QUEUE_DRIVER_HIGH: u64 = 0x094;
const VIRTIO_MMIO_QUEUE_DEVICE_LOW: u64 = 0x0A0;
const VIRTIO_MMIO_QUEUE_DEVICE_HIGH: u64 = 0x0A4;
const VIRTIO_MMIO_CONFIG_GENERATION: u64 = 0x0FC;
const VIRTIO_MMIO_CONFIG: u64 = 0x100;

const VIRTIO_STATUS_FEATURES_OK: u32 = 8;
const VIRTIO_STATUS_DRIVER_OK: u32 = 4;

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
    /// Whether the size the driver wrote is one a ring can have: a power of
    /// two, at least one and at most the device's maximum. Ring indices are
    /// taken modulo it, so a size of zero is a division by zero.
    pub fn sized(&self) -> bool {
        self.size != 0 && self.size <= self.max_size && self.size.is_power_of_two()
    }

    /// Whether the device may take buffers from this queue: the driver made
    /// it ready, and a ring of its size can exist.
    pub fn usable(&self) -> bool {
        self.ready && self.sized()
    }

    /// The driver writes QUEUE_NUM. A ring cannot be resized under the device,
    /// so once the queue is ready the write is ignored.
    fn set_size(&mut self, size: u32) {
        if !self.ready {
            self.size = size as u16;
        }
    }

    /// The driver writes QUEUE_READY. Only a 1 for a ring that can exist makes
    /// the queue ready.
    fn set_ready(&mut self, value: u32) {
        self.ready = value == 1 && self.sized();
    }

    /// What a device reset leaves: nothing the driver set.
    fn clear(&mut self) {
        *self = VirtioQueueState::new(self.max_size);
    }

    fn new(max_size: u16) -> Self {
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
        interrupt_status: Arc<AtomicU32>,
    );
    fn process_queue(
        &mut self,
        queue_idx: u16,
        queues: &mut [VirtioQueueState],
        mem: &GuestMemoryMmap,
        vm_fd: &Arc<VmFd>,
        irq: u32,
    );
    fn reset(&mut self);
}

pub struct VirtioMmioDevice {
    backend: Box<dyn VirtioBackend>,
    queues: Vec<VirtioQueueState>,
    dev_features_sel: u32,
    drv_features: u64,
    drv_features_sel: u32,
    queue_sel: u32,
    status: u32,
    interrupt_status: Arc<AtomicU32>,
    vm_fd: Arc<VmFd>,
    mem: GuestMemoryMmap,
    irq: u32,
    activated: bool,
}

impl VirtioMmioDevice {
    pub fn new(
        backend: Box<dyn VirtioBackend>,
        spi: u32,
        vm_fd: Arc<VmFd>,
        mem: GuestMemoryMmap,
    ) -> Self {
        let queue_count = backend.queue_count();
        let queue_max = backend.queue_max_size();
        let queues = (0..queue_count)
            .map(|_| VirtioQueueState::new(queue_max))
            .collect();

        VirtioMmioDevice {
            backend,
            queues,
            dev_features_sel: 0,
            drv_features: 0,
            drv_features_sel: 0,
            queue_sel: 0,
            status: 0,
            interrupt_status: Arc::new(AtomicU32::new(0)),
            vm_fd,
            mem,
            // KVM_IRQ_LINE on ARM: SPI N maps to intid N+32
            irq: layout::spi_to_irq(spi),
            activated: false,
        }
    }

    fn selected_queue(&self) -> Option<&VirtioQueueState> {
        self.queues.get(self.queue_sel as usize)
    }

    fn selected_queue_mut(&mut self) -> Option<&mut VirtioQueueState> {
        self.queues.get_mut(self.queue_sel as usize)
    }
}

impl MmioDevice for VirtioMmioDevice {
    fn read(&mut self, offset: u64, data: &mut [u8]) {
        let val: u32 = match offset {
            VIRTIO_MMIO_MAGIC => 0x7472_6976,
            VIRTIO_MMIO_VERSION => 2,
            VIRTIO_MMIO_DEVICE_ID => self.backend.device_id(),
            VIRTIO_MMIO_VENDOR_ID => 0x554D_4551,
            VIRTIO_MMIO_DEV_FEATURES => {
                let features = self.backend.device_features();
                if self.dev_features_sel == 0 {
                    features as u32
                } else {
                    (features >> 32) as u32
                }
            }
            VIRTIO_MMIO_QUEUE_NUM_MAX => self.selected_queue().map_or(0, |q| q.max_size as u32),
            VIRTIO_MMIO_QUEUE_READY => self.selected_queue().map_or(0, |q| q.ready as u32),
            VIRTIO_MMIO_INTERRUPT_STATUS => self.interrupt_status.load(Ordering::Acquire),
            VIRTIO_MMIO_STATUS => self.status,
            VIRTIO_MMIO_CONFIG_GENERATION => 0,
            o if o >= VIRTIO_MMIO_CONFIG => self.backend.config_read(o - VIRTIO_MMIO_CONFIG),
            _ => 0,
        };
        let len = data.len().min(4);
        data[..len].copy_from_slice(&val.to_le_bytes()[..len]);
    }

    fn write(&mut self, offset: u64, data: &[u8]) {
        let mut bytes = [0u8; 4];
        let len = data.len().min(4);
        bytes[..len].copy_from_slice(&data[..len]);
        let val = u32::from_le_bytes(bytes);

        match offset {
            VIRTIO_MMIO_DEV_FEATURES_SEL => self.dev_features_sel = val,
            VIRTIO_MMIO_DRV_FEATURES => {
                if self.drv_features_sel == 0 {
                    self.drv_features = (self.drv_features & 0xFFFF_FFFF_0000_0000) | val as u64;
                } else {
                    self.drv_features =
                        (self.drv_features & 0x0000_0000_FFFF_FFFF) | ((val as u64) << 32);
                }
            }
            VIRTIO_MMIO_DRV_FEATURES_SEL => self.drv_features_sel = val,
            VIRTIO_MMIO_QUEUE_SEL => self.queue_sel = val,
            VIRTIO_MMIO_QUEUE_NUM => {
                if let Some(q) = self.selected_queue_mut() {
                    q.set_size(val);
                }
            }
            VIRTIO_MMIO_QUEUE_READY => {
                if let Some(q) = self.selected_queue_mut() {
                    q.set_ready(val);
                }
            }
            VIRTIO_MMIO_QUEUE_NOTIFY => {
                self.backend.process_queue(
                    val as u16,
                    &mut self.queues,
                    &self.mem,
                    &self.vm_fd,
                    self.irq,
                );
                self.interrupt_status.fetch_or(1, Ordering::Release);
                let _ = self.vm_fd.set_irq_line(self.irq, true);
            }
            VIRTIO_MMIO_INTERRUPT_ACK => {
                self.interrupt_status.fetch_and(!val, Ordering::AcqRel);
                if self.interrupt_status.load(Ordering::Acquire) == 0 {
                    let _ = self.vm_fd.set_irq_line(self.irq, false);
                }
            }
            VIRTIO_MMIO_STATUS => {
                self.status = val;
                if val == 0 {
                    self.backend.reset();
                    self.activated = false;
                    self.interrupt_status.store(0, Ordering::Release);
                    for q in &mut self.queues {
                        q.clear();
                    }
                }
                if !self.activated
                    && (val & VIRTIO_STATUS_DRIVER_OK) != 0
                    && (val & VIRTIO_STATUS_FEATURES_OK) != 0
                {
                    self.activated = true;
                    self.backend.activate(
                        &self.queues,
                        &self.mem,
                        &self.vm_fd,
                        self.irq,
                        self.interrupt_status.clone(),
                    );
                }
            }
            VIRTIO_MMIO_QUEUE_DESC_LOW => {
                if let Some(q) = self.selected_queue_mut() {
                    q.desc_addr = (q.desc_addr & !0xFFFF_FFFF) | val as u64;
                }
            }
            VIRTIO_MMIO_QUEUE_DESC_HIGH => {
                if let Some(q) = self.selected_queue_mut() {
                    q.desc_addr = (q.desc_addr & 0xFFFF_FFFF) | ((val as u64) << 32);
                }
            }
            VIRTIO_MMIO_QUEUE_DRIVER_LOW => {
                if let Some(q) = self.selected_queue_mut() {
                    q.avail_addr = (q.avail_addr & !0xFFFF_FFFF) | val as u64;
                }
            }
            VIRTIO_MMIO_QUEUE_DRIVER_HIGH => {
                if let Some(q) = self.selected_queue_mut() {
                    q.avail_addr = (q.avail_addr & 0xFFFF_FFFF) | ((val as u64) << 32);
                }
            }
            VIRTIO_MMIO_QUEUE_DEVICE_LOW => {
                if let Some(q) = self.selected_queue_mut() {
                    q.used_addr = (q.used_addr & !0xFFFF_FFFF) | val as u64;
                }
            }
            VIRTIO_MMIO_QUEUE_DEVICE_HIGH => {
                if let Some(q) = self.selected_queue_mut() {
                    q.used_addr = (q.used_addr & 0xFFFF_FFFF) | ((val as u64) << 32);
                }
            }
            o if o >= VIRTIO_MMIO_CONFIG => {
                self.backend.config_write(o - VIRTIO_MMIO_CONFIG, val);
            }
            _ => {}
        }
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
    mem.read_obj::<u16>(GuestAddress(avail_addr + 2))
        .unwrap_or(0)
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
    let _ = mem.write_obj(used_idx.wrapping_add(1), GuestAddress(used_addr + 2));
}

// ===========================================================================
// Virtio block backend (device ID 2)
// ===========================================================================

use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom};

/// The most one data descriptor of a block request may carry. Linux merges
/// contiguous pages into one segment up to its request limit (1.25 MiB by
/// default); this is far above that and far below what a guest could ask the
/// host to allocate.
const MAX_BLOCK_IO: usize = 16 << 20;

const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;
const VIRTIO_BLK_T_FLUSH: u32 = 4;
const VIRTIO_BLK_S_OK: u8 = 0;
const VIRTIO_BLK_S_IOERR: u8 = 1;
const VIRTIO_BLK_S_UNSUPP: u8 = 2;
const VIRTIO_BLK_F_RO: u64 = 1 << 5;
const VIRTIO_BLK_F_FLUSH: u64 = 1 << 9;
const VIRTIO_F_VERSION_1: u64 = 1 << 32;
const COW_PAGE_SIZE: usize = 4096;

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
}

impl BlockBackend {
    pub fn new_with_mode(
        path: &str,
        read_only: bool,
        ephemeral_cow: bool,
    ) -> std::io::Result<Self> {
        let open_rw = !read_only && !ephemeral_cow;
        let disk = OpenOptions::new().read(true).write(open_rw).open(path)?;
        // A block device has no length in its metadata; seeking to the end
        // is the size of a file and of a device alike.
        let disk_len = (&disk).seek(SeekFrom::End(0))?;
        let capacity = disk_len / 512;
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
            buf: vec![0u8; 65536],
        })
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
}

impl BlockBackend {
    /// Whether a guest write is a write to the file, which the host must be
    /// asked to make durable. A read-only disk has no writes, and the in-memory
    /// overlay of an ephemeral run has nothing to make durable.
    fn durable(&self) -> bool {
        !self.read_only && self.cow_pages.is_none()
    }

    /// The host side of VIRTIO_BLK_T_FLUSH: every write the guest has been
    /// told completed is on the device when this returns Ok.
    fn flush(&self) -> std::io::Result<()> {
        if self.durable() {
            self.disk.sync_data()
        } else {
            Ok(())
        }
    }

    /// Serve every request the guest has queued.
    ///
    /// The guest is not trusted. A transfer that would run past the end of
    /// the disk, whose offset does not fit, or whose data descriptor is
    /// bigger than `MAX_BLOCK_IO` is an IOERR; a chain longer than the queue
    /// (a loop) is cut off.
    fn drain(&mut self, q: &mut VirtioQueueState, mem: &GuestMemoryMmap) {
        let current_avail = avail_idx(mem, q.avail_addr);

        while q.last_avail_idx != current_avail {
            let head = avail_ring_entry(mem, q.avail_addr, q.size, q.last_avail_idx);

            let header_desc = read_desc(mem, q.desc_addr, head);
            let req_type = mem
                .read_obj::<u32>(GuestAddress(header_desc.addr))
                .unwrap_or(u32::MAX);
            let sector = mem
                .read_obj::<u64>(GuestAddress(header_desc.addr.wrapping_add(8)))
                .unwrap_or(0);

            // Walk the descriptor chain inline — no Vec allocation.
            // Chain: header → data desc(s) → status (last, no NEXT flag).
            // A flush has no data descriptor; any type this device does not
            // serve is answered UNSUPP, which is not a failed transfer.
            let transfer = matches!(req_type, VIRTIO_BLK_T_IN | VIRTIO_BLK_T_OUT);
            let mut disk_offset = sector.checked_mul(512);
            let mut total_data_len: u32 = 0;
            let mut status = match req_type {
                VIRTIO_BLK_T_IN | VIRTIO_BLK_T_OUT => VIRTIO_BLK_S_OK,
                VIRTIO_BLK_T_FLUSH => match self.flush() {
                    Ok(()) => VIRTIO_BLK_S_OK,
                    Err(_) => VIRTIO_BLK_S_IOERR,
                },
                _ => VIRTIO_BLK_S_UNSUPP,
            };
            let mut status_addr: Option<u64> = None;
            let mut next = header_desc.next;
            let mut has_next = header_desc.flags & VRING_DESC_F_NEXT != 0;
            let mut walked = 0u16;

            while has_next {
                walked += 1;
                if walked > q.size {
                    // A chain cannot be longer than the queue: this one loops.
                    status = VIRTIO_BLK_S_IOERR;
                    break;
                }
                let desc = read_desc(mem, q.desc_addr, next);
                let is_last = desc.flags & VRING_DESC_F_NEXT == 0;

                if is_last {
                    status_addr = Some(desc.addr);
                } else if transfer && status == VIRTIO_BLK_S_OK {
                    let len = desc.len as usize;
                    let span = disk_offset
                        .and_then(|at| at.checked_add(u64::from(desc.len)).map(|end| (at, end)));
                    match span {
                        Some((at, end)) if len <= MAX_BLOCK_IO && end <= self.capacity * 512 => {
                            let mut scratch = std::mem::take(&mut self.buf);
                            if scratch.len() < len {
                                scratch.resize(len, 0);
                            }
                            let buf = &mut scratch[..len];

                            match req_type {
                                VIRTIO_BLK_T_IN => {
                                    if self.read_bytes(at, buf).is_err() {
                                        status = VIRTIO_BLK_S_IOERR;
                                    } else {
                                        let _ = mem.write_slice(buf, GuestAddress(desc.addr));
                                    }
                                }
                                VIRTIO_BLK_T_OUT if !self.read_only => {
                                    if mem.read_slice(buf, GuestAddress(desc.addr)).is_err()
                                        || self.write_bytes(at, buf).is_err()
                                    {
                                        status = VIRTIO_BLK_S_IOERR;
                                    }
                                }
                                _ => {
                                    status = VIRTIO_BLK_S_IOERR;
                                }
                            }
                            self.buf = scratch;
                            disk_offset = Some(end);
                        }
                        _ => status = VIRTIO_BLK_S_IOERR,
                    }
                    match total_data_len.checked_add(desc.len) {
                        Some(total) => total_data_len = total,
                        None => status = VIRTIO_BLK_S_IOERR,
                    }
                }

                next = desc.next;
                has_next = !is_last;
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
                total_data_len.saturating_add(1),
            );
            q.last_avail_idx = q.last_avail_idx.wrapping_add(1);
        }
    }
}

impl VirtioBackend for BlockBackend {
    fn device_id(&self) -> u32 {
        2
    }

    fn device_features(&self) -> u64 {
        let mut f = VIRTIO_F_VERSION_1;
        if self.read_only {
            f |= VIRTIO_BLK_F_RO;
        }
        if self.durable() {
            f |= VIRTIO_BLK_F_FLUSH;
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
        _: Arc<AtomicU32>,
    ) {
    }

    fn process_queue(
        &mut self,
        _queue_idx: u16,
        queues: &mut [VirtioQueueState],
        mem: &GuestMemoryMmap,
        _vm_fd: &Arc<VmFd>,
        _irq: u32,
    ) {
        if let Some(q) = queues.get_mut(0).filter(|q| q.usable()) {
            self.drain(q, mem);
        }
    }

    fn reset(&mut self) {}
}

// ===========================================================================
// Virtio net backend (device ID 1) — socketpair with RX polling thread
// ===========================================================================

const VIRTIO_NET_F_MAC: u64 = 1 << 5;
const VIRTIO_NET_HDR_SIZE: usize = 12;
/// The largest packet a guest may send: a frame of 65535 bytes behind its header.
const MAX_NET_PACKET: usize = VIRTIO_NET_HDR_SIZE + 65535;

pub struct NetBackend {
    fd: RawFd,
    mac: [u8; 6],
    rx_running: Arc<AtomicBool>,
    rx_thread: Option<std::thread::JoinHandle<()>>,
    /// Wakes the rx thread out of poll() so reset() joins immediately
    /// instead of waiting out the poll timeout.
    shutdown_evt: EventFd,
}

impl NetBackend {
    pub fn new(fd: RawFd, mac: [u8; 6]) -> Self {
        NetBackend {
            fd,
            mac,
            rx_running: Arc::new(AtomicBool::new(false)),
            rx_thread: None,
            shutdown_evt: EventFd::new(0).expect("eventfd"),
        }
    }

    /// Guest to host: send every frame the guest has queued, one write each.
    /// The descriptor is a socketpair end or a TAP, so frames move with
    /// `write` and `read`, which both take; `send` and `recv` would not.
    ///
    /// The guest is not trusted. A chain longer than the queue (a loop) or a
    /// packet bigger than the largest an interface carries is dropped, and so
    /// is a frame whose source address is not the guest's own: the NIC speaks
    /// for one address, and on a TAP that is what keeps it from speaking for
    /// another host's.
    fn transmit(&mut self, q: &mut VirtioQueueState, mem: &GuestMemoryMmap) {
        let current_avail = avail_idx(mem, q.avail_addr);
        while q.last_avail_idx != current_avail {
            let head = avail_ring_entry(mem, q.avail_addr, q.size, q.last_avail_idx);

            let mut packet = Vec::new();
            let mut desc = read_desc(mem, q.desc_addr, head);
            let mut walked = 0u16;
            let mut sound = true;
            loop {
                walked += 1;
                let len = desc.len as usize;
                if walked > q.size || packet.len() + len > MAX_NET_PACKET {
                    sound = false;
                    break;
                }
                let at = packet.len();
                packet.resize(at + len, 0);
                let _ = mem.read_slice(&mut packet[at..], GuestAddress(desc.addr));
                if desc.flags & VRING_DESC_F_NEXT == 0 {
                    break;
                }
                desc = read_desc(mem, q.desc_addr, desc.next);
            }

            // Skip virtio-net header, send raw Ethernet frame. A full host
            // queue drops the frame, as a NIC would.
            if sound && packet.len() > VIRTIO_NET_HDR_SIZE {
                let frame = &packet[VIRTIO_NET_HDR_SIZE..];
                if frame.len() >= 14 && frame[6..12] == self.mac {
                    emit(self.fd, frame);
                }
            }

            write_used(mem, q.used_addr, q.size, q.last_avail_idx, head as u32, 0);
            q.last_avail_idx = q.last_avail_idx.wrapping_add(1);
        }
    }
}

impl VirtioBackend for NetBackend {
    fn device_id(&self) -> u32 {
        1
    }

    fn device_features(&self) -> u64 {
        VIRTIO_F_VERSION_1 | VIRTIO_NET_F_MAC
    }

    fn queue_count(&self) -> usize {
        2
    }
    fn queue_max_size(&self) -> u16 {
        256
    }

    fn config_read(&self, offset: u64) -> u32 {
        match offset {
            0 => u32::from_le_bytes([self.mac[0], self.mac[1], self.mac[2], self.mac[3]]),
            4 => u16::from_le_bytes([self.mac[4], self.mac[5]]) as u32,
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
        interrupt_status: Arc<AtomicU32>,
    ) {
        // Set fd to non-blocking
        unsafe {
            let flags = libc::fcntl(self.fd, libc::F_GETFL);
            libc::fcntl(self.fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }

        // Spawn RX polling thread
        let rx_q = match queues.first() {
            Some(q) if q.usable() => q.clone(),
            _ => return,
        };

        self.rx_running.store(true, Ordering::Release);
        let running = self.rx_running.clone();
        let fd = self.fd;
        let shutdown_fd = self.shutdown_evt.as_raw_fd();
        let mem = mem.clone();
        let vm_fd = vm_fd.clone();

        self.rx_thread = Some(
            std::thread::Builder::new()
                .name("vm-net-rx".into())
                .spawn(move || {
                    net_rx_loop(
                        fd,
                        shutdown_fd,
                        mem,
                        rx_q,
                        vm_fd,
                        irq,
                        interrupt_status,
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
    ) {
        if queue_idx != 1 {
            return; // RX handled by thread
        }
        if let Some(q) = queues.get_mut(1).filter(|q| q.usable()) {
            self.transmit(q, mem);
        }
    }

    fn reset(&mut self) {
        self.rx_running.store(false, Ordering::Release);
        let _ = self.shutdown_evt.write(1);
        if let Some(h) = self.rx_thread.take() {
            let _ = h.join();
        }
        let _ = self.shutdown_evt.read(); // drain for the next activate
    }
}

impl Drop for NetBackend {
    fn drop(&mut self) {
        self.reset();
    }
}

/// Put one frame on `fd`. A socket takes `send`, which never raises SIGPIPE; a
/// TAP or a pipe is not a socket and takes `write`.
fn emit(fd: RawFd, frame: &[u8]) {
    // SAFETY: `frame` is a valid buffer of the length given.
    let sent = unsafe {
        libc::send(
            fd,
            frame.as_ptr() as *const _,
            frame.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    if sent < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOTSOCK) {
        // SAFETY: as above.
        unsafe { libc::write(fd, frame.as_ptr() as *const _, frame.len()) };
    }
}

/// Read one frame from `fd`: a datagram from a socketpair, a whole Ethernet
/// frame from a TAP. `None` when nothing is waiting.
fn read_frame(fd: RawFd, buf: &mut [u8]) -> Option<usize> {
    let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut _, buf.len()) };
    (n > 0).then_some(n as usize)
}

/// Host to guest: put `frame`, behind a zeroed virtio-net header, in the next
/// buffer the guest has posted. A frame that arrives with no buffer posted, or
/// one too big for it, is dropped. True when the guest has something to read.
fn deliver(
    mem: &GuestMemoryMmap,
    rx_q: &VirtioQueueState,
    last_avail: &mut u16,
    used_idx: &mut u16,
    frame: &[u8],
) -> bool {
    // Check for available RX descriptors
    let current_avail = avail_idx(mem, rx_q.avail_addr);
    if *last_avail == current_avail {
        return false; // drop frame — no buffers
    }

    let head = avail_ring_entry(mem, rx_q.avail_addr, rx_q.size, *last_avail);
    let desc = read_desc(mem, rx_q.desc_addr, head);

    let total = VIRTIO_NET_HDR_SIZE + frame.len();
    if (desc.flags & VRING_DESC_F_WRITE) == 0 || (desc.len as usize) < total {
        return false;
    }
    // Write virtio-net header (zeros) + frame
    let header = [0u8; VIRTIO_NET_HDR_SIZE];
    let _ = mem.write_slice(&header, GuestAddress(desc.addr));
    let _ = mem.write_slice(
        frame,
        GuestAddress(desc.addr.wrapping_add(VIRTIO_NET_HDR_SIZE as u64)),
    );

    write_used(
        mem,
        rx_q.used_addr,
        rx_q.size,
        *used_idx,
        head as u32,
        total as u32,
    );
    *used_idx = used_idx.wrapping_add(1);
    *last_avail = last_avail.wrapping_add(1);
    true
}

/// RX loop: poll the descriptor → push frames into guest RX queue → inject interrupt.
#[allow(clippy::too_many_arguments)]
fn net_rx_loop(
    fd: RawFd,
    shutdown_fd: RawFd,
    mem: GuestMemoryMmap,
    rx_q: VirtioQueueState,
    vm_fd: Arc<VmFd>,
    irq: u32,
    interrupt_status: Arc<AtomicU32>,
    running: Arc<AtomicBool>,
) {
    let mut last_avail = rx_q.last_avail_idx;
    let mut used_idx: u16 = 0;
    let mut buf = vec![0u8; 65535];

    while running.load(Ordering::Acquire) {
        let mut pfds = [
            libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: shutdown_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let ret = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 100) };
        if ret > 0 && pfds[0].revents & libc::POLLIN == 0 {
            // The interface is gone (a TAP deleted or detached): poll would
            // report it at once, forever, so the loop ends instead of spinning.
            let gone = libc::POLLERR | libc::POLLHUP | libc::POLLNVAL;
            if pfds[0].revents & gone != 0 {
                eprintln!("hanzo-vm: network device closed; the guest receives nothing more");
                return;
            }
        }
        if ret <= 0 || pfds[0].revents & libc::POLLIN == 0 {
            continue; // timeout, or the shutdown eventfd woke us
        }

        let Some(n) = read_frame(fd, &mut buf) else {
            continue;
        };
        if deliver(&mem, &rx_q, &mut last_avail, &mut used_idx, &buf[..n]) {
            // Signal the guest
            interrupt_status.fetch_or(1, Ordering::Release);
            let _ = vm_fd.set_irq_line(irq, true);
        }
    }
}

// ===========================================================================
// Vhost-vsock backend (device ID 19)
// ===========================================================================

pub struct VhostVsockBackend {
    pub(super) claim: Arc<GuestVsock>,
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

const fn vhost_iow_size(nr: u64, size: usize) -> u64 {
    (1u64 << 30) | ((size as u64) << 16) | (VHOST_VIRTIO << 8) | nr
}

const VHOST_SET_OWNER: u64 = vhost_io(0x01);
const VHOST_SET_FEATURES: u64 = vhost_iow_size(0x00, 8); // sizeof(u64)
const VHOST_SET_MEM_TABLE: u64 = vhost_iow_size(0x03, 8); // sizeof(vhost_memory header)
const VHOST_SET_VRING_NUM: u64 = vhost_iow_size(0x10, 8); // sizeof(vhost_vring_state)
const VHOST_SET_VRING_ADDR: u64 = vhost_iow_size(0x11, 40); // sizeof(vhost_vring_addr) = 4+4+8+8+8+8
const VHOST_SET_VRING_BASE: u64 = vhost_iow_size(0x12, 8);
const VHOST_SET_VRING_KICK: u64 = vhost_iow_size(0x20, 8); // sizeof(vhost_vring_file)
const VHOST_SET_VRING_CALL: u64 = vhost_iow_size(0x21, 8);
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

#[repr(C)]
struct VhostMemTable {
    header: VhostMemoryHeader,
    region: VhostMemoryRegion,
}

fn guest_to_host(mem: &GuestMemoryMmap, guest_addr: u64) -> u64 {
    mem.get_host_address(GuestAddress(guest_addr))
        .map(|p| p as u64)
        .unwrap_or(0)
}

impl VirtioBackend for VhostVsockBackend {
    fn device_id(&self) -> u32 {
        19
    }

    fn device_features(&self) -> u64 {
        VIRTIO_F_VERSION_1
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
        _interrupt_status: Arc<AtomicU32>,
    ) {
        let vhost_fd = self.claim.file.as_raw_fd();
        // A partially programmed queue must not become a client endpoint.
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
            // Negotiate features — get supported, intersect, set
            // _IOR(VHOST_VIRTIO, 0, u64): dir=read<<30, size=8<<16, type<<8, nr=0.
            let get_features: u64 = (2u64 << 30) | (8u64 << 16) | (VHOST_VIRTIO << 8);
            let mut avail_features: u64 = 0;
            configure!(get_features, &mut avail_features);
            let features = avail_features & VIRTIO_F_VERSION_1;
            configure!(VHOST_SET_FEATURES, &features);

            // Memory table
            let host_addr = guest_to_host(mem, layout::DRAM_BASE);
            let region = mem.find_region(GuestAddress(layout::DRAM_BASE));
            if let Some(region) = region {
                use vm_memory::GuestMemoryRegion;
                let mem_table = VhostMemTable {
                    header: VhostMemoryHeader {
                        nregions: 1,
                        _padding: 0,
                    },
                    region: VhostMemoryRegion {
                        guest_phys_addr: region.start_addr().raw_value(),
                        memory_size: region.len(),
                        userspace_addr: host_addr,
                        _flags_padding: 0,
                    },
                };
                configure!(VHOST_SET_MEM_TABLE, &mem_table);
            } else {
                return;
            }

            // Set up vrings — only RX (0) and TX (1)
            if queues.len() < 2 || queues[..2].iter().any(|q| !q.usable()) {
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
                    num: 0,
                };
                configure!(VHOST_SET_VRING_BASE, &vring_base);

                let kick_evt = EventFd::new(0).expect("eventfd");
                let call_evt = EventFd::new(0).expect("eventfd");

                let call_file = VhostVringFile {
                    index: i as u32,
                    fd: call_evt.as_raw_fd(),
                };
                configure!(VHOST_SET_VRING_CALL, &call_file);

                // KICK last — starts the vhost data plane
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

            // Can't use KVM_IRQFD because we need to set InterruptStatus
            // BEFORE the interrupt reaches the guest.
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
                                    _interrupt_status.fetch_or(1, Ordering::Release);
                                    let _ = vm_fd_clone.set_irq_line(irq, true);
                                }
                            }
                            // shutdown_evt readable → the flag flipped;
                            // the loop condition exits on the next check.
                        }
                    }
                })
                .ok();
            self.claim.set_ready(self.irq_thread.is_some());
        }
    }

    fn process_queue(
        &mut self,
        queue_idx: u16,
        _queues: &mut [VirtioQueueState],
        _mem: &GuestMemoryMmap,
        _vm_fd: &Arc<VmFd>,
        _irq: u32,
    ) {
        // Signal the kick eventfd so the vhost kernel module processes the queue.
        if let Some(evt) = self.kick_evts.get(queue_idx as usize) {
            let _ = evt.write(1);
        }
    }

    fn reset(&mut self) {
        self.claim.set_ready(false);
        if self.irq_running.swap(false, Ordering::AcqRel) {
            let stopped: libc::c_int = 0;
            // Stop queue processing without releasing (and racing to reclaim)
            // the guest address. Closing the device on drop releases it.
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
        let _ = self.shutdown_evt.read(); // drain for the next activate
        self.kick_evts.clear();
        self.call_evts.clear();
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
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    const DESC: u64 = 0x1000;
    const AVAIL: u64 = 0x2000;
    const USED: u64 = 0x3000;
    const HEADERS: u64 = 0x4000;
    const DATA: u64 = 0x5000;
    const STATUS: u64 = 0x6000;

    fn memory() -> GuestMemoryMmap {
        GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap()
    }

    fn queue() -> VirtioQueueState {
        VirtioQueueState {
            max_size: 16,
            size: 16,
            ready: true,
            desc_addr: DESC,
            avail_addr: AVAIL,
            used_addr: USED,
            last_avail_idx: 0,
        }
    }

    fn desc(mem: &GuestMemoryMmap, i: u16, addr: u64, len: u32, flags: u16, next: u16) {
        let at = DESC + i as u64 * 16;
        mem.write_obj(addr, GuestAddress(at)).unwrap();
        mem.write_obj(len, GuestAddress(at + 8)).unwrap();
        mem.write_obj(flags, GuestAddress(at + 12)).unwrap();
        mem.write_obj(next, GuestAddress(at + 14)).unwrap();
    }

    /// Make descriptor chain `head` the `n`th (from zero) the guest has posted.
    fn post(mem: &GuestMemoryMmap, n: u16, head: u16) {
        mem.write_obj(head, GuestAddress(AVAIL + 4 + (n % 16) as u64 * 2))
            .unwrap();
        mem.write_obj(n + 1, GuestAddress(AVAIL + 2)).unwrap();
    }

    fn used_idx(mem: &GuestMemoryMmap) -> u16 {
        mem.read_obj(GuestAddress(USED + 2)).unwrap()
    }

    fn used_len(mem: &GuestMemoryMmap, n: u64) -> u32 {
        mem.read_obj(GuestAddress(USED + 4 + n * 8 + 4)).unwrap()
    }

    /// Post a block request as the guest driver does and return the status
    /// the device wrote for it. `data` is a buffer the device reads from
    /// (OUT) or writes to (IN); a flush has none.
    fn request(
        mem: &GuestMemoryMmap,
        blk: &mut BlockBackend,
        q: &mut VirtioQueueState,
        n: u16,
        req_type: u32,
        sector: u64,
        data: Option<&[u8]>,
    ) -> u8 {
        request_claiming(mem, blk, q, n, req_type, sector, data, None)
    }

    /// As `request`, with the data descriptor claiming `claim` bytes whatever
    /// buffer is behind it, as a guest that lies would.
    #[allow(clippy::too_many_arguments)]
    fn request_claiming(
        mem: &GuestMemoryMmap,
        blk: &mut BlockBackend,
        q: &mut VirtioQueueState,
        n: u16,
        req_type: u32,
        sector: u64,
        data: Option<&[u8]>,
        claim: Option<u32>,
    ) -> u8 {
        let header = HEADERS + n as u64 * 0x20;
        let status = STATUS + n as u64;
        mem.write_obj(req_type, GuestAddress(header)).unwrap();
        mem.write_obj(0u32, GuestAddress(header + 4)).unwrap();
        mem.write_obj(sector, GuestAddress(header + 8)).unwrap();
        mem.write_obj(0xffu8, GuestAddress(status)).unwrap();
        let first = n * 3;
        match data {
            Some(bytes) => {
                let dir = if req_type == VIRTIO_BLK_T_IN {
                    VRING_DESC_F_WRITE
                } else {
                    0
                };
                let at = DATA + n as u64 * 0x1000;
                if req_type == VIRTIO_BLK_T_OUT {
                    mem.write_slice(bytes, GuestAddress(at)).unwrap();
                }
                desc(mem, first, header, 16, VRING_DESC_F_NEXT, first + 1);
                desc(
                    mem,
                    first + 1,
                    at,
                    claim.unwrap_or(bytes.len() as u32),
                    VRING_DESC_F_NEXT | dir,
                    first + 2,
                );
            }
            None => desc(mem, first, header, 16, VRING_DESC_F_NEXT, first + 2),
        }
        desc(mem, first + 2, status, 1, VRING_DESC_F_WRITE, 0);
        post(mem, n, first);
        blk.drain(q, mem);
        mem.read_obj(GuestAddress(status)).unwrap()
    }

    fn scratch(name: &str, len: u64) -> String {
        let path =
            std::env::temp_dir().join(format!("vm-linux-blk-{}-{}", std::process::id(), name));
        let file = File::create(&path).unwrap();
        file.set_len(len).unwrap();
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn a_disk_that_takes_writes_negotiates_flush() {
        let path = scratch("features", 1 << 20);
        let rw = BlockBackend::new_with_mode(&path, false, false).unwrap();
        assert_ne!(rw.device_features() & VIRTIO_BLK_F_FLUSH, 0);
        assert_ne!(rw.device_features() & VIRTIO_F_VERSION_1, 0);
        assert_eq!(rw.device_features() & VIRTIO_BLK_F_RO, 0);

        let ro = BlockBackend::new_with_mode(&path, true, false).unwrap();
        assert_eq!(ro.device_features() & VIRTIO_BLK_F_FLUSH, 0);
        assert_ne!(ro.device_features() & VIRTIO_BLK_F_RO, 0);

        // The in-memory overlay of a throwaway run has nothing to make durable.
        let cow = BlockBackend::new_with_mode(&path, false, true).unwrap();
        assert_eq!(cow.device_features() & VIRTIO_BLK_F_FLUSH, 0);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_flush_after_a_write_is_served_and_the_write_is_in_the_file() {
        let path = scratch("flush", 1 << 20);
        let mut blk = BlockBackend::new_with_mode(&path, false, false).unwrap();
        let (mem, mut q) = (memory(), queue());
        let pattern: Vec<u8> = (0..512).map(|i| (i % 251) as u8).collect();

        let wrote = request(
            &mem,
            &mut blk,
            &mut q,
            0,
            VIRTIO_BLK_T_OUT,
            2,
            Some(&pattern),
        );
        let flushed = request(&mem, &mut blk, &mut q, 1, VIRTIO_BLK_T_FLUSH, 0, None);
        assert_eq!((wrote, flushed), (VIRTIO_BLK_S_OK, VIRTIO_BLK_S_OK));
        assert_eq!(used_idx(&mem), 2);
        assert_eq!(used_len(&mem, 1), 1, "a flush returns only its status byte");

        let on_disk = std::fs::read(&path).unwrap();
        assert_eq!(&on_disk[1024..1536], &pattern[..]);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_flush_that_cannot_sync_is_an_io_error() {
        // fsync of /dev/null is EINVAL: the flush reaches the syscall and its
        // failure is the guest's, never a success.
        let mut blk = BlockBackend::new_with_mode("/dev/null", false, false).unwrap();
        let (mem, mut q) = (memory(), queue());
        let status = request(&mem, &mut blk, &mut q, 0, VIRTIO_BLK_T_FLUSH, 0, None);
        assert_eq!(status, VIRTIO_BLK_S_IOERR);
    }

    #[test]
    fn a_flush_on_a_disk_with_nothing_to_sync_succeeds() {
        let path = scratch("ro-flush", 1 << 20);
        let (mem, mut q) = (memory(), queue());
        for (read_only, cow) in [(true, false), (false, true)] {
            let mut blk = BlockBackend::new_with_mode(&path, read_only, cow).unwrap();
            let status = request(&mem, &mut blk, &mut q, 0, VIRTIO_BLK_T_FLUSH, 0, None);
            assert_eq!(status, VIRTIO_BLK_S_OK);
            q.last_avail_idx = 0;
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn requests_the_device_does_not_serve_are_unsupported_not_failed() {
        let path = scratch("unsupp", 1 << 20);
        let mut blk = BlockBackend::new_with_mode(&path, false, false).unwrap();
        let (mem, mut q) = (memory(), queue());
        // GET_ID (8), DISCARD (11), WRITE_ZEROES (13) and a type no spec has.
        for (n, kind) in [8u32, 11, 13, 99].into_iter().enumerate() {
            let id = [0u8; 20];
            let status = request(&mem, &mut blk, &mut q, n as u16, kind, 0, Some(&id));
            assert_eq!(status, VIRTIO_BLK_S_UNSUPP, "type {kind}");
        }
        assert_eq!(used_idx(&mem), 4);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_write_to_a_read_only_disk_is_still_an_io_error() {
        let path = scratch("ro-write", 1 << 20);
        let mut blk = BlockBackend::new_with_mode(&path, true, false).unwrap();
        let (mem, mut q) = (memory(), queue());
        let status = request(
            &mem,
            &mut blk,
            &mut q,
            0,
            VIRTIO_BLK_T_OUT,
            0,
            Some(&[7u8; 512]),
        );
        assert_eq!(status, VIRTIO_BLK_S_IOERR);
        assert!(std::fs::read(&path).unwrap().iter().all(|&b| b == 0));
        std::fs::remove_file(path).unwrap();
    }

    /// A pair of descriptors with the frame semantics a socketpair has.
    fn socketpair() -> (OwnedFd, OwnedFd) {
        let mut fds = [0; 2];
        let r = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
        assert_eq!(r, 0);
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    /// A pipe: its ends answer `read` and `write` and nothing else.
    fn pipe() -> (OwnedFd, OwnedFd) {
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    fn nonblocking(fd: &OwnedFd) {
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) };
    }

    fn ethernet(fill: u8, len: usize) -> Vec<u8> {
        let mut frame = vec![fill; len];
        frame[..6].copy_from_slice(&[0xff; 6]);
        frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
        frame[12..14].copy_from_slice(&[0x08, 0x00]);
        frame
    }

    /// The guest posts `frame` behind its virtio-net header in two
    /// descriptors, as the Linux driver does, and the backend transmits.
    fn guest_sends(net: &mut NetBackend, mem: &GuestMemoryMmap, frame: &[u8]) {
        let mut q = queue();
        mem.write_slice(&[0u8; VIRTIO_NET_HDR_SIZE], GuestAddress(DATA))
            .unwrap();
        mem.write_slice(frame, GuestAddress(DATA + 0x100)).unwrap();
        desc(
            mem,
            0,
            DATA,
            VIRTIO_NET_HDR_SIZE as u32,
            VRING_DESC_F_NEXT,
            1,
        );
        desc(mem, 1, DATA + 0x100, frame.len() as u32, 0, 0);
        post(mem, 0, 0);
        net.transmit(&mut q, mem);
        assert_eq!(used_idx(mem), 1);
    }

    /// The guest has one 2 KiB buffer posted for receive.
    fn rx_ring(mem: &GuestMemoryMmap, len: u32) -> VirtioQueueState {
        desc(mem, 0, DATA, len, VRING_DESC_F_WRITE, 0);
        post(mem, 0, 0);
        queue()
    }

    fn received(mem: &GuestMemoryMmap, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        mem.read_slice(&mut out, GuestAddress(DATA)).unwrap();
        out
    }

    #[test]
    fn frames_move_over_a_socketpair_both_ways() {
        let (vm_end, host_end) = socketpair();
        nonblocking(&vm_end);
        nonblocking(&host_end);
        let mut net = NetBackend::new(vm_end.as_raw_fd(), [2, 0, 0, 0, 0, 1]);
        let mem = memory();

        let out = ethernet(0xaa, 64);
        guest_sends(&mut net, &mem, &out);
        let mut got = [0u8; 2048];
        let n = read_frame(host_end.as_raw_fd(), &mut got).expect("the frame reached the peer");
        assert_eq!(&got[..n], &out[..], "no virtio-net header on the wire");

        let inbound = ethernet(0xbb, 90);
        let r = unsafe {
            libc::write(
                host_end.as_raw_fd(),
                inbound.as_ptr() as *const _,
                inbound.len(),
            )
        };
        assert_eq!(r as usize, inbound.len());
        let n = read_frame(vm_end.as_raw_fd(), &mut got).expect("the frame was read");
        assert_eq!(n, inbound.len());
        let rx = rx_ring(&mem, 2048);
        let (mut last, mut used) = (0u16, 0u16);
        assert!(deliver(&mem, &rx, &mut last, &mut used, &got[..n]));
        assert_eq!((last, used), (1, 1));
        assert_eq!(used_idx(&mem), 1);
        assert_eq!(
            used_len(&mem, 0) as usize,
            VIRTIO_NET_HDR_SIZE + inbound.len()
        );
        let seen = received(&mem, VIRTIO_NET_HDR_SIZE + inbound.len());
        assert_eq!(&seen[..VIRTIO_NET_HDR_SIZE], &[0u8; VIRTIO_NET_HDR_SIZE]);
        assert_eq!(&seen[VIRTIO_NET_HDR_SIZE..], &inbound[..]);
    }

    #[test]
    fn frames_move_over_pipes_which_know_only_read_and_write() {
        // A TAP is read and written like a file, not sent to and received
        // from like a socket. One pipe per direction stands in for it.
        let (tx_read, tx_write) = pipe();
        let (rx_read, rx_write) = pipe();
        nonblocking(&tx_read);
        nonblocking(&rx_read);
        let mut net = NetBackend::new(tx_write.as_raw_fd(), [2, 0, 0, 0, 0, 1]);
        let mem = memory();

        let out = ethernet(0xcc, 128);
        guest_sends(&mut net, &mem, &out);
        let mut got = [0u8; 2048];
        let n = read_frame(tx_read.as_raw_fd(), &mut got).expect("the frame reached the pipe");
        assert_eq!(&got[..n], &out[..]);

        let inbound = ethernet(0xdd, 60);
        let r = unsafe {
            libc::write(
                rx_write.as_raw_fd(),
                inbound.as_ptr() as *const _,
                inbound.len(),
            )
        };
        assert_eq!(r as usize, inbound.len());
        let n = read_frame(rx_read.as_raw_fd(), &mut got).expect("the frame was read");
        let rx = rx_ring(&mem, 2048);
        let (mut last, mut used) = (0u16, 0u16);
        assert!(deliver(&mem, &rx, &mut last, &mut used, &got[..n]));
        let seen = received(&mem, VIRTIO_NET_HDR_SIZE + inbound.len());
        assert_eq!(&seen[VIRTIO_NET_HDR_SIZE..], &inbound[..]);
    }

    #[test]
    fn nothing_waiting_reads_as_none() {
        let (r, _w) = pipe();
        nonblocking(&r);
        assert_eq!(read_frame(r.as_raw_fd(), &mut [0u8; 64]), None);
        let (a, _b) = socketpair();
        nonblocking(&a);
        assert_eq!(read_frame(a.as_raw_fd(), &mut [0u8; 64]), None);
    }

    #[test]
    fn a_frame_with_nowhere_to_go_is_dropped_and_consumes_nothing() {
        let mem = memory();
        let frame = ethernet(0xee, 100);

        // No buffer posted.
        let empty = queue();
        let (mut last, mut used) = (0u16, 0u16);
        assert!(!deliver(&mem, &empty, &mut last, &mut used, &frame));
        assert_eq!((last, used), (0, 0));

        // A buffer too small for header and frame.
        let small = rx_ring(&mem, 100);
        assert!(!deliver(&mem, &small, &mut last, &mut used, &frame));
        assert_eq!((last, used), (0, 0));
        assert_eq!(used_idx(&mem), 0);
    }

    #[test]
    fn capacity_is_the_size_of_the_file_in_sectors() {
        // A block device reports no length in its metadata, so the size is
        // found by seeking to the end, which is what this checks on a file.
        let path = scratch("capacity", (3 << 20) + 700);
        let blk = BlockBackend::new_with_mode(&path, false, false).unwrap();
        assert_eq!(blk.disk_len, (3 << 20) + 700);
        assert_eq!(blk.capacity, (3 << 20) / 512 + 1);
        assert_eq!(blk.config_read(0), blk.capacity as u32);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_transfer_past_the_end_of_the_disk_is_an_io_error_and_changes_nothing() {
        let path = scratch("bounds", 1 << 20);
        let sectors = (1u64 << 20) / 512;
        let mut blk = BlockBackend::new_with_mode(&path, false, false).unwrap();
        let (mem, mut q) = (memory(), queue());
        let chunk = [0xa5u8; 1024];

        // The last two sectors fit; one sector further does not.
        let ok = request(
            &mem,
            &mut blk,
            &mut q,
            0,
            VIRTIO_BLK_T_OUT,
            sectors - 2,
            Some(&chunk),
        );
        let straddle = request(
            &mem,
            &mut blk,
            &mut q,
            1,
            VIRTIO_BLK_T_OUT,
            sectors - 1,
            Some(&chunk),
        );
        let beyond = request(
            &mem,
            &mut blk,
            &mut q,
            2,
            VIRTIO_BLK_T_OUT,
            sectors,
            Some(&chunk),
        );
        let read_past = request(
            &mem,
            &mut blk,
            &mut q,
            3,
            VIRTIO_BLK_T_IN,
            sectors - 1,
            Some(&chunk),
        );
        assert_eq!(
            (ok, straddle, beyond, read_past),
            (
                VIRTIO_BLK_S_OK,
                VIRTIO_BLK_S_IOERR,
                VIRTIO_BLK_S_IOERR,
                VIRTIO_BLK_S_IOERR
            )
        );
        let on_disk = std::fs::read(&path).unwrap();
        assert_eq!(on_disk.len(), 1 << 20, "the file did not grow");
        assert_eq!(&on_disk[(1 << 20) - 1024..], &chunk[..]);
        assert!(on_disk[..(1 << 20) - 1024].iter().all(|&b| b == 0));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_sector_number_that_overflows_is_an_io_error() {
        let path = scratch("overflow", 1 << 20);
        let mut blk = BlockBackend::new_with_mode(&path, false, false).unwrap();
        let (mem, mut q) = (memory(), queue());
        for (n, sector) in [u64::MAX / 512 + 1, u64::MAX, u64::MAX / 512]
            .into_iter()
            .enumerate()
        {
            let status = request(
                &mem,
                &mut blk,
                &mut q,
                n as u16,
                VIRTIO_BLK_T_IN,
                sector,
                Some(&[0u8; 512]),
            );
            assert_eq!(status, VIRTIO_BLK_S_IOERR, "sector {sector}");
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_data_descriptor_bigger_than_any_request_is_an_io_error_and_allocates_nothing() {
        let path = scratch("oversize", 1 << 20);
        let mut blk = BlockBackend::new_with_mode(&path, false, false).unwrap();
        let (mem, mut q) = (memory(), queue());
        let before = blk.buf.len();
        // Claims 4 GiB - 1 behind a 512-byte buffer.
        let status = request_claiming(
            &mem,
            &mut blk,
            &mut q,
            0,
            VIRTIO_BLK_T_IN,
            0,
            Some(&[0u8; 512]),
            Some(u32::MAX),
        );
        assert_eq!(status, VIRTIO_BLK_S_IOERR);
        assert_eq!(blk.buf.len(), before);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_descriptor_chain_that_loops_ends_instead_of_hanging() {
        let path = scratch("loop", 1 << 20);
        let mut blk = BlockBackend::new_with_mode(&path, false, false).unwrap();
        let (mem, mut q) = (memory(), queue());
        mem.write_obj(VIRTIO_BLK_T_IN, GuestAddress(HEADERS))
            .unwrap();
        mem.write_obj(0u64, GuestAddress(HEADERS + 8)).unwrap();
        // Descriptor 0 chains to itself, so no status descriptor is ever reached.
        desc(&mem, 0, HEADERS, 16, VRING_DESC_F_NEXT, 0);
        post(&mem, 0, 0);
        blk.drain(&mut q, &mem);
        assert_eq!(used_idx(&mem), 1, "the request was completed");
        assert_eq!(q.last_avail_idx, 1);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_ring_has_a_size_a_ring_can_have() {
        let sized = |size| VirtioQueueState { size, ..queue() }.sized();
        assert!(!sized(0), "zero is a division by zero");
        assert!(!sized(3) && !sized(12) && !sized(17));
        assert!(!sized(32), "above the device's maximum of 16");
        assert!(sized(1) && sized(2) && sized(8) && sized(16));
    }

    #[test]
    fn a_ring_cannot_be_resized_once_it_is_ready() {
        let path = scratch("resize", 1 << 20);
        let mut blk = BlockBackend::new_with_mode(&path, false, false).unwrap();
        let (mem, mut q) = (memory(), queue());
        // The driver readies a valid queue, writes QUEUE_NUM = 0, and notifies.
        q.set_size(0);
        assert_eq!(q.size, 16, "the write is ignored while the queue is ready");
        assert!(q.usable());
        let status = request(
            &mem,
            &mut blk,
            &mut q,
            0,
            VIRTIO_BLK_T_IN,
            0,
            Some(&[0u8; 512]),
        );
        assert_eq!(status, VIRTIO_BLK_S_OK);
        // Whatever state a queue is in, the device takes nothing from one that
        // is not ready or has no ring to take it from.
        assert!(!VirtioQueueState { size: 0, ..queue() }.usable());
        assert!(!VirtioQueueState {
            ready: false,
            ..queue()
        }
        .usable());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_queue_is_ready_only_for_a_ring_that_can_exist() {
        let mut q = VirtioQueueState::new(16);
        q.set_size(3);
        q.set_ready(1);
        assert!(!q.ready, "three is not a ring size");
        q.set_size(8);
        q.set_ready(2);
        assert!(!q.ready, "only a 1 readies it");
        q.set_ready(1);
        assert!(q.usable());
        q.set_ready(0);
        assert!(!q.ready);
        q.set_size(32);
        q.set_ready(1);
        assert!(!q.ready, "above the device's maximum");
    }

    #[test]
    fn a_reset_leaves_a_queue_as_new() {
        let mut q = queue();
        q.last_avail_idx = 9;
        q.clear();
        assert!(!q.ready && !q.usable());
        assert_eq!((q.size, q.last_avail_idx, q.desc_addr), (0, 0, 0));
        assert_eq!(q.max_size, 16, "the device's own maximum stays");
    }

    #[test]
    fn a_frame_from_another_address_never_leaves_the_guest() {
        let (vm_end, host_end) = socketpair();
        nonblocking(&vm_end);
        nonblocking(&host_end);
        let mut net = NetBackend::new(vm_end.as_raw_fd(), [2, 0, 0, 0, 0, 1]);
        let mem = memory();

        let mut spoofed = ethernet(0x11, 64);
        spoofed[6..12].copy_from_slice(&[0x02, 0xde, 0xad, 0xbe, 0xef, 0x01]);
        guest_sends(&mut net, &mem, &spoofed);
        let mut got = [0u8; 2048];
        assert_eq!(read_frame(host_end.as_raw_fd(), &mut got), None);

        // Too short to carry a source address at all.
        guest_sends(&mut net, &mem, &[0x22u8; 10]);
        assert_eq!(read_frame(host_end.as_raw_fd(), &mut got), None);

        // Its own address goes through.
        let own = ethernet(0x33, 64);
        guest_sends(&mut net, &mem, &own);
        let n = read_frame(host_end.as_raw_fd(), &mut got).expect("the guest's own frame");
        assert_eq!(&got[..n], &own[..]);
    }

    #[test]
    fn a_packet_too_big_or_a_chain_that_loops_is_dropped() {
        let (vm_end, host_end) = socketpair();
        nonblocking(&vm_end);
        nonblocking(&host_end);
        let mut net = NetBackend::new(vm_end.as_raw_fd(), [2, 0, 0, 0, 0, 1]);
        let mem = memory();
        let mut got = [0u8; 2048];

        // One descriptor claiming more than any packet can be.
        let mut q = queue();
        desc(&mem, 0, DATA, (MAX_NET_PACKET + 1) as u32, 0, 0);
        post(&mem, 0, 0);
        net.transmit(&mut q, &mem);
        assert_eq!(used_idx(&mem), 1);
        assert_eq!(read_frame(host_end.as_raw_fd(), &mut got), None);

        // A descriptor that chains to itself.
        let mut q = queue();
        desc(&mem, 0, DATA, 16, VRING_DESC_F_NEXT, 0);
        post(&mem, 0, 0);
        net.transmit(&mut q, &mem);
        assert_eq!(read_frame(host_end.as_raw_fd(), &mut got), None);
    }
}
