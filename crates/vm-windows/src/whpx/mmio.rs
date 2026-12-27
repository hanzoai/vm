//! Virtio-MMIO v2 transport and MMIO/PIO bus dispatch (platform-neutral).

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

// ---------------------------------------------------------------------------
// Guest RAM trait (allows zero-copy slice backing & WHPX-mapped buffers)
// ---------------------------------------------------------------------------

pub trait GuestMemory: Send + Sync {
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn read(&self, gpa: u64, dst: &mut [u8]) -> Result<(), String>;
    fn write(&self, gpa: u64, src: &[u8]) -> Result<(), String>;

    fn read_u16(&self, gpa: u64) -> Result<u16, String> {
        let mut buf = [0u8; 2];
        self.read(gpa, &mut buf)?;
        Ok(u16::from_le_bytes(buf))
    }

    fn read_u32(&self, gpa: u64) -> Result<u32, String> {
        let mut buf = [0u8; 4];
        self.read(gpa, &mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn read_u64(&self, gpa: u64) -> Result<u64, String> {
        let mut buf = [0u8; 8];
        self.read(gpa, &mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn write_u16(&self, gpa: u64, val: u16) -> Result<(), String> {
        self.write(gpa, &val.to_le_bytes())
    }

    fn write_u32(&self, gpa: u64, val: u32) -> Result<(), String> {
        self.write(gpa, &val.to_le_bytes())
    }
}

/// Simple `Mutex<Vec<u8>>`-backed guest memory for tests and portable helpers.
#[derive(Default)]
pub struct VecGuestMemory {
    data: Mutex<Vec<u8>>,
}

impl VecGuestMemory {
    pub fn new(size: usize) -> Self {
        Self {
            data: Mutex::new(vec![0u8; size]),
        }
    }

    pub fn from_vec(data: Vec<u8>) -> Self {
        Self {
            data: Mutex::new(data),
        }
    }
}

impl GuestMemory for VecGuestMemory {
    fn len(&self) -> usize {
        lock(&self.data).len()
    }

    fn read(&self, gpa: u64, dst: &mut [u8]) -> Result<(), String> {
        let buf = lock(&self.data);
        let start = usize::try_from(gpa).map_err(|_| format!("GPA 0x{gpa:x} out of range"))?;
        let end = start
            .checked_add(dst.len())
            .ok_or_else(|| "guest read overflow".to_string())?;
        if end > buf.len() {
            return Err(format!(
                "guest read [0x{start:x}..0x{end:x}] exceeds RAM (0x{:x})",
                buf.len()
            ));
        }
        dst.copy_from_slice(&buf[start..end]);
        Ok(())
    }

    fn write(&self, gpa: u64, src: &[u8]) -> Result<(), String> {
        let mut buf = lock(&self.data);
        let start = usize::try_from(gpa).map_err(|_| format!("GPA 0x{gpa:x} out of range"))?;
        let end = start
            .checked_add(src.len())
            .ok_or_else(|| "guest write overflow".to_string())?;
        if end > buf.len() {
            return Err(format!(
                "guest write [0x{start:x}..0x{end:x}] exceeds RAM (0x{:x})",
                buf.len()
            ));
        }
        buf[start..end].copy_from_slice(src);
        Ok(())
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---------------------------------------------------------------------------
// MMIO / PIO bus
// ---------------------------------------------------------------------------

pub trait MmioDevice: Send + Sync {
    fn read(&self, offset: u64, data: &mut [u8]);
    fn write(&self, offset: u64, data: &[u8]);
}

pub struct MmioEntry {
    pub base: u64,
    pub size: u64,
    pub device: Arc<dyn MmioDevice>,
}

pub struct MmioBus {
    devices: Vec<MmioEntry>,
    default_byte: u8,
}

impl MmioBus {
    pub fn new() -> Self {
        Self {
            devices: Vec::new(),
            default_byte: 0,
        }
    }

    /// Bus for x86 I/O ports: unmapped reads float high (`0xff`).
    pub fn new_pio() -> Self {
        Self {
            devices: Vec::new(),
            default_byte: 0xff,
        }
    }

    pub fn add(&mut self, base: u64, size: u64, device: Arc<dyn MmioDevice>) {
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

impl Default for MmioBus {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Virtio-MMIO v2 constants & descriptor helpers
// ---------------------------------------------------------------------------

pub const VIRTIO_MMIO_MAGIC_VALUE: u32 = 0x7472_6976; // "virt"
pub const VIRTIO_MMIO_VERSION_V2: u32 = 2;
pub const VIRTIO_MMIO_VENDOR_ID_HANZO: u32 = 0x484e_5a4f; // "HNZO"

pub const VIRTIO_MMIO_MAGIC: u64 = 0x000;
pub const VIRTIO_MMIO_VERSION: u64 = 0x004;
pub const VIRTIO_MMIO_DEVICE_ID: u64 = 0x008;
pub const VIRTIO_MMIO_VENDOR_ID: u64 = 0x00c;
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
pub const VIRTIO_MMIO_QUEUE_DEVICE_LOW: u64 = 0x0a0;
pub const VIRTIO_MMIO_QUEUE_DEVICE_HIGH: u64 = 0x0a4;
pub const VIRTIO_MMIO_CONFIG_GENERATION: u64 = 0x0fc;
pub const VIRTIO_MMIO_CONFIG: u64 = 0x100;

pub const VIRTIO_F_VERSION_1: u64 = 1 << 32;
pub const VIRTIO_INT_VRING: u32 = 1 << 0;
pub const VIRTIO_INT_CONFIG: u32 = 1 << 1;

pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;

#[derive(Debug, Clone, Copy)]
pub struct VirtioDesc {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

impl VirtioDesc {
    #[inline]
    pub fn is_writable(self) -> bool {
        (self.flags & VRING_DESC_F_WRITE) != 0
    }

    #[inline]
    pub fn has_next(self) -> bool {
        (self.flags & VRING_DESC_F_NEXT) != 0
    }
}

#[derive(Debug, Clone)]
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
        Self {
            max_size,
            size: 0,
            ready: false,
            desc_addr: 0,
            avail_addr: 0,
            used_addr: 0,
            last_avail_idx: 0,
        }
    }

    pub fn pop_avail(&mut self, mem: &dyn GuestMemory) -> Option<u16> {
        if !self.ready || self.size == 0 {
            return None;
        }
        let avail_idx = mem.read_u16(self.avail_addr + 2).ok()?;
        if avail_idx == self.last_avail_idx {
            return None;
        }
        let ring_slot = (self.last_avail_idx % self.size) as u64;
        let head = mem.read_u16(self.avail_addr + 4 + ring_slot * 2).ok()?;
        self.last_avail_idx = self.last_avail_idx.wrapping_add(1);
        Some(head)
    }

    pub fn walk_chain(&self, mem: &dyn GuestMemory, head: u16) -> Vec<VirtioDesc> {
        let mut chain = Vec::new();
        if self.size == 0 {
            return chain;
        }
        let mut idx = head;
        for _ in 0..self.size {
            if idx >= self.size {
                break;
            }
            let base = self.desc_addr + (idx as u64) * 16;
            let Ok(addr) = mem.read_u64(base) else {
                break;
            };
            let Ok(len) = mem.read_u32(base + 8) else {
                break;
            };
            let Ok(flags) = mem.read_u16(base + 12) else {
                break;
            };
            let Ok(next) = mem.read_u16(base + 14) else {
                break;
            };
            let desc = VirtioDesc {
                addr,
                len,
                flags,
                next,
            };
            chain.push(desc);
            if !desc.has_next() {
                break;
            }
            idx = next;
        }
        chain
    }

    pub fn push_used(&self, mem: &dyn GuestMemory, head: u16, written: u32) -> Result<(), String> {
        if !self.ready || self.size == 0 {
            return Ok(());
        }
        let used_idx = mem.read_u16(self.used_addr + 2)?;
        let slot = (used_idx % self.size) as u64;
        let elem_addr = self.used_addr + 4 + slot * 8;
        mem.write_u32(elem_addr, head as u32)?;
        mem.write_u32(elem_addr + 4, written)?;
        std::sync::atomic::fence(Ordering::Release);
        mem.write_u16(self.used_addr + 2, used_idx.wrapping_add(1))?;
        Ok(())
    }
}

pub trait VirtioBackend: Send + Sync {
    fn device_id(&self) -> u32;
    fn features(&self) -> u64;
    fn queue_max_sizes(&self) -> &[u16];
    fn config_read(&self, offset: u64, data: &mut [u8]);
    fn config_write(&self, _offset: u64, _data: &[u8]) {}
    /// Process available descriptors on `queue_idx`. Returns `true` if any
    /// used-ring entries were pushed and an interrupt should be raised.
    fn process_queue(
        &self,
        queue_idx: usize,
        queue: &mut VirtioQueueState,
        mem: &dyn GuestMemory,
    ) -> bool;
    fn reset(&self) {}
}

pub type IrqCallback = Arc<dyn Fn(u32) + Send + Sync>;

struct InnerState {
    queues: Vec<VirtioQueueState>,
    dev_features_sel: u32,
    drv_features: u64,
    drv_features_sel: u32,
    queue_sel: u32,
    status: u32,
}

pub struct VirtioMmioDevice {
    backend: Arc<dyn VirtioBackend>,
    mem: Arc<dyn GuestMemory>,
    irq: u32,
    irq_cb: Option<IrqCallback>,
    interrupt_status: AtomicU32,
    config_gen: AtomicU32,
    state: Mutex<InnerState>,
}

impl VirtioMmioDevice {
    pub fn new(
        backend: Arc<dyn VirtioBackend>,
        mem: Arc<dyn GuestMemory>,
        irq: u32,
        irq_cb: Option<IrqCallback>,
    ) -> Self {
        let queues = backend
            .queue_max_sizes()
            .iter()
            .map(|&max_size| VirtioQueueState::new(max_size))
            .collect();
        Self {
            backend,
            mem,
            irq,
            irq_cb,
            interrupt_status: AtomicU32::new(0),
            config_gen: AtomicU32::new(0),
            state: Mutex::new(InnerState {
                queues,
                dev_features_sel: 0,
                drv_features: 0,
                drv_features_sel: 0,
                queue_sel: 0,
                status: 0,
            }),
        }
    }

    pub fn irq(&self) -> u32 {
        self.irq
    }

    pub fn interrupt_status(&self) -> u32 {
        self.interrupt_status.load(Ordering::Acquire)
    }

    pub fn raise_interrupt(&self, mask: u32) {
        self.interrupt_status.fetch_or(mask, Ordering::Release);
        if let Some(ref cb) = self.irq_cb {
            cb(self.irq);
        }
    }

    fn read_u32(&self, offset: u64) -> u32 {
        let st = lock(&self.state);
        match offset {
            VIRTIO_MMIO_MAGIC => VIRTIO_MMIO_MAGIC_VALUE,
            VIRTIO_MMIO_VERSION => VIRTIO_MMIO_VERSION_V2,
            VIRTIO_MMIO_DEVICE_ID => self.backend.device_id(),
            VIRTIO_MMIO_VENDOR_ID => VIRTIO_MMIO_VENDOR_ID_HANZO,
            VIRTIO_MMIO_DEV_FEATURES => {
                let features = self.backend.features() | VIRTIO_F_VERSION_1;
                if st.dev_features_sel == 0 {
                    features as u32
                } else if st.dev_features_sel == 1 {
                    (features >> 32) as u32
                } else {
                    0
                }
            }
            VIRTIO_MMIO_QUEUE_NUM_MAX => st
                .queues
                .get(st.queue_sel as usize)
                .map_or(0, |q| q.max_size as u32),
            VIRTIO_MMIO_QUEUE_READY => st
                .queues
                .get(st.queue_sel as usize)
                .map_or(0, |q| u32::from(q.ready)),
            VIRTIO_MMIO_INTERRUPT_STATUS => self.interrupt_status.load(Ordering::Acquire),
            VIRTIO_MMIO_STATUS => st.status,
            VIRTIO_MMIO_CONFIG_GENERATION => self.config_gen.load(Ordering::Acquire),
            _ => 0,
        }
    }

    fn write_u32(&self, offset: u64, val: u32) {
        match offset {
            VIRTIO_MMIO_DEV_FEATURES_SEL => lock(&self.state).dev_features_sel = val,
            VIRTIO_MMIO_DRV_FEATURES => {
                let mut st = lock(&self.state);
                if st.drv_features_sel == 0 {
                    st.drv_features = (st.drv_features & !0xffff_ffff) | (val as u64);
                } else if st.drv_features_sel == 1 {
                    st.drv_features = (st.drv_features & 0xffff_ffff) | ((val as u64) << 32);
                }
            }
            VIRTIO_MMIO_DRV_FEATURES_SEL => lock(&self.state).drv_features_sel = val,
            VIRTIO_MMIO_QUEUE_SEL => lock(&self.state).queue_sel = val,
            VIRTIO_MMIO_QUEUE_NUM => {
                let mut st = lock(&self.state);
                let sel = st.queue_sel as usize;
                if let Some(q) = st.queues.get_mut(sel) {
                    q.size = (val as u16).min(q.max_size);
                }
            }
            VIRTIO_MMIO_QUEUE_READY => {
                let mut st = lock(&self.state);
                let sel = st.queue_sel as usize;
                if let Some(q) = st.queues.get_mut(sel) {
                    q.ready = val != 0;
                }
            }
            VIRTIO_MMIO_QUEUE_NOTIFY => {
                let idx = val as usize;
                let raised = {
                    let mut st = lock(&self.state);
                    match st.queues.get_mut(idx) {
                        Some(q) => self.backend.process_queue(idx, q, self.mem.as_ref()),
                        None => false,
                    }
                };
                if raised {
                    self.raise_interrupt(VIRTIO_INT_VRING);
                }
            }
            VIRTIO_MMIO_INTERRUPT_ACK => {
                self.interrupt_status.fetch_and(!val, Ordering::Release);
            }
            VIRTIO_MMIO_STATUS => {
                if val == 0 {
                    let mut st = lock(&self.state);
                    st.status = 0;
                    st.dev_features_sel = 0;
                    st.drv_features = 0;
                    st.drv_features_sel = 0;
                    st.queue_sel = 0;
                    for q in &mut st.queues {
                        *q = VirtioQueueState::new(q.max_size);
                    }
                    self.interrupt_status.store(0, Ordering::Release);
                    self.backend.reset();
                } else {
                    lock(&self.state).status = val;
                }
            }
            VIRTIO_MMIO_QUEUE_DESC_LOW => set_low(&mut lock(&self.state), |q| &mut q.desc_addr, val),
            VIRTIO_MMIO_QUEUE_DESC_HIGH => {
                set_high(&mut lock(&self.state), |q| &mut q.desc_addr, val)
            }
            VIRTIO_MMIO_QUEUE_DRIVER_LOW => {
                set_low(&mut lock(&self.state), |q| &mut q.avail_addr, val)
            }
            VIRTIO_MMIO_QUEUE_DRIVER_HIGH => {
                set_high(&mut lock(&self.state), |q| &mut q.avail_addr, val)
            }
            VIRTIO_MMIO_QUEUE_DEVICE_LOW => {
                set_low(&mut lock(&self.state), |q| &mut q.used_addr, val)
            }
            VIRTIO_MMIO_QUEUE_DEVICE_HIGH => {
                set_high(&mut lock(&self.state), |q| &mut q.used_addr, val)
            }
            _ => {}
        }
    }
}

fn set_low(st: &mut InnerState, field: impl FnOnce(&mut VirtioQueueState) -> &mut u64, val: u32) {
    let sel = st.queue_sel as usize;
    if let Some(q) = st.queues.get_mut(sel) {
        let f = field(q);
        *f = (*f & !0xffff_ffff) | (val as u64);
    }
}

fn set_high(st: &mut InnerState, field: impl FnOnce(&mut VirtioQueueState) -> &mut u64, val: u32) {
    let sel = st.queue_sel as usize;
    if let Some(q) = st.queues.get_mut(sel) {
        let f = field(q);
        *f = (*f & 0xffff_ffff) | ((val as u64) << 32);
    }
}

impl MmioDevice for VirtioMmioDevice {
    fn read(&self, offset: u64, data: &mut [u8]) {
        if offset >= VIRTIO_MMIO_CONFIG {
            self.backend.config_read(offset - VIRTIO_MMIO_CONFIG, data);
            return;
        }
        let val = self.read_u32(offset).to_le_bytes();
        let n = data.len().min(4);
        data[..n].copy_from_slice(&val[..n]);
        if data.len() > 4 {
            data[4..].fill(0);
        }
    }

    fn write(&self, offset: u64, data: &[u8]) {
        if offset >= VIRTIO_MMIO_CONFIG {
            self.backend.config_write(offset - VIRTIO_MMIO_CONFIG, data);
            return;
        }
        let mut buf = [0u8; 4];
        let n = data.len().min(4);
        buf[..n].copy_from_slice(&data[..n]);
        self.write_u32(offset, u32::from_le_bytes(buf));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;

    struct DummyBackend;
    impl VirtioBackend for DummyBackend {
        fn device_id(&self) -> u32 {
            4
        }
        fn features(&self) -> u64 {
            0
        }
        fn queue_max_sizes(&self) -> &[u16] {
            &[8]
        }
        fn config_read(&self, _offset: u64, data: &mut [u8]) {
            data.fill(0x5a);
        }
        fn process_queue(
            &self,
            _queue_idx: usize,
            queue: &mut VirtioQueueState,
            mem: &dyn GuestMemory,
        ) -> bool {
            let Some(head) = queue.pop_avail(mem) else {
                return false;
            };
            let chain = queue.walk_chain(mem, head);
            if let Some(d) = chain.first() {
                let _ = mem.write(d.addr, b"OK");
                let _ = queue.push_used(mem, head, 2);
                return true;
            }
            false
        }
    }

    #[test]
    fn virtio_mmio_v2_handshake_notify_and_reset() {
        let mem = Arc::new(VecGuestMemory::new(0x10_000));
        let irq_hits = Arc::new(AtomicU32::new(0));
        let hits = irq_hits.clone();
        let dev = Arc::new(VirtioMmioDevice::new(
            Arc::new(DummyBackend),
            mem.clone(),
            5,
            Some(Arc::new(move |irq| {
                assert_eq!(irq, 5);
                hits.fetch_add(1, Ordering::SeqCst);
            })),
        ));

        let mut bus = MmioBus::new();
        bus.add(0xd000_0000, 0x1000, dev.clone());

        let mut buf = [0u8; 4];
        bus.handle_read(0xd000_0000 + VIRTIO_MMIO_MAGIC, &mut buf);
        assert_eq!(u32::from_le_bytes(buf), VIRTIO_MMIO_MAGIC_VALUE);
        bus.handle_read(0xd000_0000 + VIRTIO_MMIO_VERSION, &mut buf);
        assert_eq!(u32::from_le_bytes(buf), 2);
        bus.handle_read(0xd000_0000 + VIRTIO_MMIO_DEVICE_ID, &mut buf);
        assert_eq!(u32::from_le_bytes(buf), 4);

        // Configure queue 0 at desc=0x1000, avail=0x2000, used=0x3000, size=8.
        let desc = 0x1000u64;
        let avail = 0x2000u64;
        let used = 0x3000u64;
        let data_gpa = 0x4000u64;
        mem.write(desc, &data_gpa.to_le_bytes()).unwrap();
        mem.write_u32(desc + 8, 16).unwrap();
        mem.write_u16(desc + 12, VRING_DESC_F_WRITE).unwrap();
        mem.write_u16(avail + 4, 0).unwrap();
        mem.write_u16(avail + 2, 1).unwrap();

        bus.handle_write(0xd000_0000 + VIRTIO_MMIO_QUEUE_SEL, &0u32.to_le_bytes());
        bus.handle_write(0xd000_0000 + VIRTIO_MMIO_QUEUE_NUM, &8u32.to_le_bytes());
        bus.handle_write(0xd000_0000 + VIRTIO_MMIO_QUEUE_DESC_LOW, &(desc as u32).to_le_bytes());
        bus.handle_write(0xd000_0000 + VIRTIO_MMIO_QUEUE_DRIVER_LOW, &(avail as u32).to_le_bytes());
        bus.handle_write(0xd000_0000 + VIRTIO_MMIO_QUEUE_DEVICE_LOW, &(used as u32).to_le_bytes());
        bus.handle_write(0xd000_0000 + VIRTIO_MMIO_QUEUE_READY, &1u32.to_le_bytes());
        bus.handle_write(0xd000_0000 + VIRTIO_MMIO_QUEUE_NOTIFY, &0u32.to_le_bytes());

        let mut out = [0u8; 2];
        mem.read(data_gpa, &mut out).unwrap();
        assert_eq!(&out, b"OK");
        assert_eq!(mem.read_u16(used + 2).unwrap(), 1);
        assert_eq!(mem.read_u32(used + 4).unwrap(), 0);
        assert_eq!(mem.read_u32(used + 8).unwrap(), 2);
        assert_eq!(irq_hits.load(Ordering::SeqCst), 1);
        assert_eq!(dev.interrupt_status(), VIRTIO_INT_VRING);

        // Ack clears interrupt status; status=0 resets device.
        bus.handle_write(0xd000_0000 + VIRTIO_MMIO_INTERRUPT_ACK, &VIRTIO_INT_VRING.to_le_bytes());
        assert_eq!(dev.interrupt_status(), 0);
        bus.handle_write(0xd000_0000 + VIRTIO_MMIO_STATUS, &0u32.to_le_bytes());
        bus.handle_read(0xd000_0000 + VIRTIO_MMIO_QUEUE_READY, &mut buf);
        assert_eq!(u32::from_le_bytes(buf), 0);
    }
}
