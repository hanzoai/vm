use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{fence, AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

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

    pub fn clear(&self, vm_fd: &VmFd, irq: u32) {
        let mut bits = self.bits.lock().unwrap_or_else(|e| e.into_inner());
        *bits = 0;
        let _ = vm_fd.set_irq_line(irq, false);
    }

    /// Set `mask` and drive the line high, under the same lock as `ack_with`,
    /// so the line is never low while a status bit is set.
    fn raise_with(&self, mask: u32, line: impl FnOnce(bool)) {
        let mut bits = self.bits.lock().unwrap_or_else(|e| e.into_inner());
        *bits |= mask;
        line(true);
    }

    fn ack_with(&self, mask: u32, line: impl FnOnce(bool)) {
        let mut bits = self.bits.lock().unwrap_or_else(|e| e.into_inner());
        *bits &= !mask;
        if *bits == 0 {
            line(false);
        }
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
    /// Process newly available descriptors on `queue_idx`. Returns `true` when
    /// at least one entry was pushed to a used ring and the guest needs an IRQ.
    fn process_queue(
        &mut self,
        queue_idx: u16,
        queues: &mut [VirtioQueueState],
        mem: &GuestMemoryMmap,
        vm_fd: &Arc<VmFd>,
        irq: u32,
    ) -> bool;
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
    irq_state: Arc<IrqState>,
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
            irq_state: Arc::new(IrqState::new()),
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
            VIRTIO_MMIO_INTERRUPT_STATUS => self.irq_state.load(),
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
                    q.size = val as u16;
                }
            }
            VIRTIO_MMIO_QUEUE_READY => {
                if let Some(q) = self.selected_queue_mut() {
                    q.ready = val == 1;
                }
            }
            VIRTIO_MMIO_QUEUE_NOTIFY => {
                if self.backend.process_queue(
                    val as u16,
                    &mut self.queues,
                    &self.mem,
                    &self.vm_fd,
                    self.irq,
                ) {
                    self.irq_state.raise(&self.vm_fd, self.irq, 1);
                }
            }
            VIRTIO_MMIO_INTERRUPT_ACK => {
                self.irq_state.ack(&self.vm_fd, self.irq, val);
            }
            VIRTIO_MMIO_STATUS => {
                self.status = val;
                if val == 0 {
                    self.backend.reset();
                    self.activated = false;
                    for q in self.queues.iter_mut() {
                        *q = VirtioQueueState::new(q.max_size);
                    }
                    self.queue_sel = 0;
                    self.drv_features = 0;
                    self.irq_state.clear(&self.vm_fd, self.irq);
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
                        self.irq_state.clone(),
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
const VIRTIO_BLK_S_OK: u8 = 0;
const VIRTIO_BLK_S_IOERR: u8 = 1;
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
        use std::io::{Seek, SeekFrom};
        let open_rw = !read_only && !ephemeral_cow;
        let mut disk = OpenOptions::new().read(true).write(open_rw).open(path)?;
        // Seek to end so both regular files and Linux block devices report real capacity.
        let disk_len = disk.seek(SeekFrom::End(0))?;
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

impl VirtioBackend for BlockBackend {
    fn device_id(&self) -> u32 {
        2
    }

    fn device_features(&self) -> u64 {
        let mut f = VIRTIO_F_VERSION_1;
        if self.read_only {
            f |= 1 << 5; // VIRTIO_BLK_F_RO
        } else if self.cow_pages.is_none() {
            f |= 1 << 9; // VIRTIO_BLK_F_FLUSH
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
            let mut next = header_desc.next;
            let mut has_next = header_desc.flags & VRING_DESC_F_NEXT != 0;

            while has_next {
                let desc = read_desc(mem, q.desc_addr, next);
                let is_last = desc.flags & VRING_DESC_F_NEXT == 0;

                if is_last {
                    status_addr = Some(desc.addr);
                } else if status == VIRTIO_BLK_S_OK {
                    let len = desc.len as usize;
                    let mut scratch = std::mem::take(&mut self.buf);
                    if scratch.len() < len {
                        scratch.resize(len, 0);
                    }
                    let buf = &mut scratch[..len];

                    match req_type {
                        VIRTIO_BLK_T_IN => {
                            if self.read_bytes(disk_offset, buf).is_err() {
                                status = VIRTIO_BLK_S_IOERR;
                            } else {
                                let _ = mem.write_slice(buf, GuestAddress(desc.addr));
                            }
                        }
                        VIRTIO_BLK_T_OUT if !self.read_only => {
                            if mem.read_slice(buf, GuestAddress(desc.addr)).is_err()
                                || self.write_bytes(disk_offset, buf).is_err()
                            {
                                status = VIRTIO_BLK_S_IOERR;
                            }
                        }
                        _ => {
                            status = VIRTIO_BLK_S_IOERR;
                        }
                    }
                    self.buf = scratch;
                    disk_offset += len as u64;
                    total_data_len += desc.len;
                }

                next = desc.next;
                has_next = !is_last;
            }

            const VIRTIO_BLK_T_FLUSH: u32 = 4;
            if req_type == VIRTIO_BLK_T_FLUSH
                && !self.read_only
                && self.cow_pages.is_none()
                && self.disk.sync_data().is_err()
            {
                status = VIRTIO_BLK_S_IOERR;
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
        completed
    }

    fn reset(&mut self) {}
}

// ===========================================================================
// Virtio net backend (device ID 1) — socketpair with RX polling thread
// ===========================================================================

const VIRTIO_NET_F_MAC: u64 = 1 << 5;
const VIRTIO_NET_HDR_SIZE: usize = 12;
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const TUNSETOFFLOAD: libc::c_ulong = 0x4004_54d0;
const TUNSETVNETHDRSZ: libc::c_ulong = 0x4004_54d8;
const IFF_TAP: libc::c_short = 0x0002;
const IFF_NO_PI: libc::c_short = 0x1000;
const IFF_VNET_HDR: libc::c_short = 0x4000;

const NET_QUEUE_MAX_SIZE: u16 = 1024;
const NET_RX_BATCH_MAX: usize = 64;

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

/// Drain TX descriptors into `fd`, reusing `scratch` to avoid per-packet heap
/// allocations. Returns `true` when at least one descriptor was completed.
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
    let mut completed = false;
    while q.last_avail_idx != current_avail {
        let head = avail_ring_entry(mem, q.avail_addr, q.size, q.last_avail_idx);
        scratch.clear();
        let mut cur = head;
        let mut steps = 0u16;
        loop {
            if steps >= q.size {
                break;
            }
            steps += 1;
            let desc = read_desc(mem, q.desc_addr, cur);
            let start = scratch.len();
            let dlen = desc.len as usize;
            scratch.resize(start + dlen, 0);
            let _ = mem.read_slice(&mut scratch[start..start + dlen], GuestAddress(desc.addr));
            if desc.flags & VRING_DESC_F_NEXT == 0 {
                break;
            }
            cur = desc.next;
        }

        if scratch.len() > VIRTIO_NET_HDR_SIZE {
            let _ = send_tx_frame(fd, is_tap, scratch);
        }

        write_used(mem, q.used_addr, q.size, q.last_avail_idx, head as u32, 0);
        q.last_avail_idx = q.last_avail_idx.wrapping_add(1);
        completed = true;
    }
    completed
}

pub struct NetBackend {
    fd: RawFd,
    /// Owned `/dev/net/tun` descriptor when attached to a host TAP interface.
    _owned_fd: Option<std::os::fd::OwnedFd>,
    /// True when `fd` is a TAP device configured with `IFF_TAP | IFF_NO_PI | IFF_VNET_HDR`
    /// (uses read/write with inline 12-byte virtio_net_hdr_v1). False for proxy SOCK_DGRAM.
    is_tap: bool,
    mac: [u8; 6],
    tx_buf: Vec<u8>,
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
            _owned_fd: None,
            is_tap: false,
            mac,
            tx_buf: Vec::with_capacity(2048),
            rx_running: Arc::new(AtomicBool::new(false)),
            rx_thread: None,
            shutdown_evt: EventFd::new(0).expect("eventfd"),
        }
    }

    /// Open `/dev/net/tun` and attach to host TAP interface `iface` with
    /// `IFF_TAP | IFF_NO_PI | IFF_VNET_HDR` and 12-byte `virtio_net_hdr_v1`.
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
        // No offload features negotiated in device_features(); keep offloads disabled.
        if unsafe { libc::ioctl(owned.as_raw_fd(), TUNSETOFFLOAD as _, 0 as libc::c_ulong) } < 0 {
            return Err(std::io::Error::last_os_error());
        }

        let fd = owned.as_raw_fd();
        Ok(NetBackend {
            fd,
            _owned_fd: Some(owned),
            is_tap: true,
            mac,
            tx_buf: Vec::with_capacity(2048),
            rx_running: Arc::new(AtomicBool::new(false)),
            rx_thread: None,
            shutdown_evt: EventFd::new(0).expect("eventfd"),
        })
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

        // Spawn RX polling thread
        let rx_q = match queues.first() {
            Some(q) if q.ready && q.size > 0 => q.clone(),
            _ => return,
        };

        self.rx_running.store(true, Ordering::Release);
        let running = self.rx_running.clone();
        let fd = self.fd;
        let is_tap = self.is_tap;
        let shutdown_fd = self.shutdown_evt.as_raw_fd();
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
                        mem,
                        rx_q,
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
        if queue_idx != 1 {
            return false; // RX handled by thread
        }
        let q = match queues.get_mut(1) {
            Some(q) if q.ready && q.size > 0 => q,
            _ => return false,
        };
        drain_tx_queue(self.fd, self.is_tap, q, mem, &mut self.tx_buf)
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

/// RX loop: poll TAP/socketpair, drain up to `NET_RX_BATCH_MAX` frames into
/// the guest RX queue, and raise a single coalesced interrupt per batch.
#[allow(clippy::too_many_arguments)]
fn net_rx_loop(
    fd: RawFd,
    is_tap: bool,
    shutdown_fd: RawFd,
    mem: GuestMemoryMmap,
    rx_q: VirtioQueueState,
    vm_fd: Arc<VmFd>,
    irq: u32,
    irq_state: Arc<IrqState>,
    running: Arc<AtomicBool>,
) {
    let mut last_avail = rx_q.last_avail_idx;
    let mut used_idx: u16 = mem
        .read_obj::<u16>(GuestAddress(rx_q.used_addr + 2))
        .unwrap_or(0);
    let mut buf = vec![0u8; 65535];
    let mut err_logged = false;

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
        if ret <= 0 {
            continue;
        }
        match rx_poll_action(pfds[0].revents) {
            RxPoll::Read => {}
            RxPoll::Idle => continue, // shutdown eventfd woke us
            RxPoll::Backoff => {
                // A TAP reports POLLERR/POLLHUP while its carrier is down; the
                // link comes back, so wait instead of leaving the guest deaf.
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
        err_logged = false;

        let mut delivered = 0usize;
        let mut overflowed = false;
        while delivered < NET_RX_BATCH_MAX && running.load(Ordering::Acquire) {
            if avail_idx(&mem, rx_q.avail_addr) == last_avail {
                overflowed = true;
                break;
            }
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
            if deliver_rx_frame(&mem, &rx_q, &mut last_avail, &mut used_idx, is_tap, frame) {
                delivered += 1;
            } else {
                overflowed = true;
                break;
            }
        }

        // Raise only for new used entries: an IRQ with nothing used reads as
        // IRQ_NONE in the guest, and enough of those make note_interrupt()
        // disable the line for good.
        if delivered > 0 {
            irq_state.raise(&vm_fd, irq, 1);
        }
        if overflowed && delivered == 0 {
            // Guest ring is full: the frame stays in the TAP queue until the
            // guest posts buffers. Yield instead of spinning on POLLIN.
            std::thread::sleep(std::time::Duration::from_micros(200));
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
        irq_state: Arc<IrqState>,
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
                                    irq_state.raise(&vm_fd_clone, irq, 1);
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
    ) -> bool {
        // Signal the kick eventfd so the vhost kernel module processes the queue.
        if let Some(evt) = self.kick_evts.get(queue_idx as usize) {
            let _ = evt.write(1);
        }
        false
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

    fn test_mem(size: usize) -> GuestMemoryMmap {
        GuestMemoryMmap::from_ranges(&[(GuestAddress(0), size)]).unwrap()
    }

    fn write_desc(mem: &GuestMemoryMmap, table: u64, idx: u16, addr: u64, len: u32, flags: u16, next: u16) {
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
        for i in 0..6 {
            got[i] = mac_config_window(&mac, i as u64).to_le_bytes()[0];
        }
        assert_eq!(got, mac);
        assert_eq!(mac_config_window(&mac, 0), u32::from_le_bytes([0x02, 0xaa, 0xbb, 0xcc]));
        assert_eq!(mac_config_window(&mac, 4), u32::from_le_bytes([0xdd, 0x22, 0x00, 0x00]));
        assert_eq!(mac_config_window(&mac, 6), 0);
    }

    #[test]
    fn rx_chain_scatters_across_multiple_descriptors_and_guards_bounds() {
        let mem = test_mem(0x10000);
        let desc = 0x1000;
        write_desc(&mem, desc, 0, 0x4000, 8, VRING_DESC_F_WRITE | VRING_DESC_F_NEXT, 1);
        write_desc(&mem, desc, 1, 0x5000, 10, VRING_DESC_F_WRITE | VRING_DESC_F_NEXT, 2);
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
        write_desc(&mem, desc, 0, 0x4000, 4, VRING_DESC_F_WRITE | VRING_DESC_F_NEXT, 0);
        assert!(write_rx_chain(&mem, desc, 0, 4, &prefix, &payload).is_none());

        // Reject non-writable descriptor.
        write_desc(&mem, desc, 0, 0x4000, 64, 0, 0);
        assert!(write_rx_chain(&mem, desc, 0, 4, &prefix, &payload).is_none());
    }

    #[test]
    fn deliver_rx_frame_returns_oversized_descriptor_without_stalling() {
        let mem = test_mem(0x10000);
        let q = VirtioQueueState {
            max_size: NET_QUEUE_MAX_SIZE,
            size: 4,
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
        assert!(deliver_rx_frame(&mem, &q, &mut last_avail, &mut used_idx, true, &big));
        assert_eq!(last_avail, 1);
        assert_eq!(used_idx, 1);
        assert_eq!(mem.read_obj::<u32>(GuestAddress(q.used_addr + 8)).unwrap(), 0);

        // Next descriptor still delivers cleanly.
        assert!(deliver_rx_frame(&mem, &q, &mut last_avail, &mut used_idx, true, &small));
        assert_eq!(last_avail, 2);
        assert_eq!(used_idx, 2);
        assert_eq!(mem.read_obj::<u32>(GuestAddress(q.used_addr + 16)).unwrap(), 64);

        // Empty ring returns false.
        assert!(!deliver_rx_frame(&mem, &q, &mut last_avail, &mut used_idx, true, &small));
    }

    #[test]
    fn tx_and_rx_loopback_socketpair_roundtrip() {
        let mut fds = [0i32; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK, 0, fds.as_mut_ptr()) },
            0
        );
        let mem = test_mem(0x40000);
        let mut tx_q = VirtioQueueState {
            max_size: NET_QUEUE_MAX_SIZE,
            size: 16,
            ready: true,
            desc_addr: 0x1000,
            avail_addr: 0x2000,
            used_addr: 0x3000,
            last_avail_idx: 0,
        };
        let rx_q = VirtioQueueState {
            max_size: NET_QUEUE_MAX_SIZE,
            size: 16,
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
        write_desc(&mem, tx_q.desc_addr, 0, 0x10000, VIRTIO_NET_HDR_SIZE as u32, VRING_DESC_F_NEXT, 1);
        write_desc(&mem, tx_q.desc_addr, 1, 0x11000, frame.len() as u32, 0, 0);
        mem.write_obj(0u16, GuestAddress(tx_q.avail_addr + 4)).unwrap();
        mem.write_obj(1u16, GuestAddress(tx_q.avail_addr + 2)).unwrap();

        let mut scratch = Vec::with_capacity(256);
        assert!(drain_tx_queue(fds[0], false, &mut tx_q, &mem, &mut scratch));
        assert!(!drain_tx_queue(fds[0], false, &mut tx_q, &mem, &mut scratch));

        let mut recv_buf = vec![0u8; 512];
        let n = unsafe { libc::recv(fds[1], recv_buf.as_mut_ptr() as *mut _, recv_buf.len(), 0) };
        assert_eq!(n as usize, frame.len());

        write_desc(&mem, rx_q.desc_addr, 0, 0x12000, 256, VRING_DESC_F_WRITE, 0);
        mem.write_obj(0u16, GuestAddress(rx_q.avail_addr + 4)).unwrap();
        mem.write_obj(1u16, GuestAddress(rx_q.avail_addr + 2)).unwrap();
        let mut last_avail = 0u16;
        let mut used_idx = 0u16;
        assert!(deliver_rx_frame(&mem, &rx_q, &mut last_avail, &mut used_idx, false, &recv_buf[..n as usize]));
        let mut got = vec![0u8; frame.len()];
        mem.read_slice(&mut got, GuestAddress(0x12000 + VIRTIO_NET_HDR_SIZE as u64)).unwrap();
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
            write_desc(&mem, tx_desc, d0, 0x20000, VIRTIO_NET_HDR_SIZE as u32, VRING_DESC_F_NEXT, d1);
            write_desc(&mem, tx_desc, d1, 0x21000, payload_len as u32, 0, 0);
            mem.write_obj(d0, GuestAddress(tx_avail + 4 + i as u64 * 2)).unwrap();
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
            mem.write_obj(avail_cursor, GuestAddress(tx_avail + 2)).unwrap();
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
                    unsafe { libc::send(fds[0], f.as_ptr() as *const _, f.len(), libc::MSG_NOSIGNAL) };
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
            max_size: NET_QUEUE_MAX_SIZE,
            size: qsize,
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
            mem.write_obj(avail_cursor, GuestAddress(tx_avail + 2)).unwrap();
            assert!(drain_tx_queue(fds[0], false, &mut tx_q, &mem, &mut scratch));
            drain_peer(fds[1], &mut sink);
            done += batch as usize;
        }
        let opt_s = t1.elapsed().as_secs_f64();

        // RX chained scatter + batch delivery (1400B payload + 12B hdr)
        let rx_q = VirtioQueueState {
            max_size: NET_QUEUE_MAX_SIZE,
            size: qsize,
            ready: true,
            desc_addr: 0x9000,
            avail_addr: 0xc000,
            used_addr: 0xe000,
            last_avail_idx: 0,
        };
        for i in 0..qsize {
            let d = i;
            write_desc(&mem, rx_q.desc_addr, d, 0x30000 + (i as u64 % 32) * 2048, 2048, VRING_DESC_F_WRITE, 0);
            mem.write_obj(d, GuestAddress(rx_q.avail_addr + 4 + i as u64 * 2)).unwrap();
        }
        let mut rx_avail = 0u16;
        let mut rx_last = 0u16;
        let mut rx_used = 0u16;
        let t2 = Instant::now();
        let mut rx_done = 0usize;
        while rx_done < frames_total {
            let batch = NET_RX_BATCH_MAX.min(frames_total - rx_done) as u16;
            rx_avail = rx_avail.wrapping_add(batch);
            mem.write_obj(rx_avail, GuestAddress(rx_q.avail_addr + 2)).unwrap();
            for _ in 0..batch {
                assert!(deliver_rx_frame(&mem, &rx_q, &mut rx_last, &mut rx_used, false, &payload));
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
    fn irq_line_is_never_low_while_a_bit_is_set() {
        // A device thread raises while the vCPU acks; with the old unlocked
        // fetch_or/fetch_and the ack could lower the line after a raise and
        // strand the guest. Under the lock the line tracks `bits != 0`.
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
        // One thread publishes used entries like the device; another polls
        // used->idx like the guest and must find every entry it is told of.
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
}
