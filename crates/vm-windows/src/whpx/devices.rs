//! Platform-neutral device backends for WHPX: virtio-blk, virtio-console,
//! virtio-rng, and x86 COM1 8250 serial UART.

use std::collections::hash_map::RandomState;
use std::collections::VecDeque;
use std::fs::File;
use std::hash::BuildHasher;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::{Arc, Mutex, PoisonError};

use crate::whpx::mmio::{GuestMemory, MmioDevice, VirtioBackend, VirtioQueueState};

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---------------------------------------------------------------------------
// Virtio-blk (device id 2)
// ---------------------------------------------------------------------------

pub const VIRTIO_ID_BLOCK: u32 = 2;
pub const VIRTIO_BLK_F_RO: u64 = 1 << 5;
pub const VIRTIO_BLK_F_FLUSH: u64 = 1 << 9;

pub const VIRTIO_BLK_T_IN: u32 = 0;
pub const VIRTIO_BLK_T_OUT: u32 = 1;
pub const VIRTIO_BLK_T_FLUSH: u32 = 4;
pub const VIRTIO_BLK_T_GET_ID: u32 = 8;

pub const VIRTIO_BLK_S_OK: u8 = 0;
pub const VIRTIO_BLK_S_IOERR: u8 = 1;
pub const VIRTIO_BLK_S_UNSUPP: u8 = 2;

const BLOCK_QUEUES: [u16; 1] = [128];

enum DiskBacking {
    File(File),
    Memory(Vec<u8>),
}

impl DiskBacking {
    fn len(&self) -> u64 {
        match self {
            DiskBacking::File(f) => f.metadata().map(|m| m.len()).unwrap_or(0),
            DiskBacking::Memory(v) => v.len() as u64,
        }
    }

    fn read_at(&mut self, offset: u64, dst: &mut [u8]) -> std::io::Result<()> {
        match self {
            DiskBacking::File(f) => {
                f.seek(SeekFrom::Start(offset))?;
                f.read_exact(dst)
            }
            DiskBacking::Memory(v) => {
                let start = usize::try_from(offset)
                    .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "offset"))?;
                let end = start.checked_add(dst.len()).ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "overflow")
                })?;
                if end > v.len() {
                    return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
                }
                dst.copy_from_slice(&v[start..end]);
                Ok(())
            }
        }
    }

    fn write_at(&mut self, offset: u64, src: &[u8]) -> std::io::Result<()> {
        match self {
            DiskBacking::File(f) => {
                f.seek(SeekFrom::Start(offset))?;
                f.write_all(src)
            }
            DiskBacking::Memory(v) => {
                let start = usize::try_from(offset)
                    .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "offset"))?;
                let end = start.checked_add(src.len()).ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "overflow")
                })?;
                if end > v.len() {
                    return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
                }
                v[start..end].copy_from_slice(src);
                Ok(())
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            DiskBacking::File(f) => f.sync_data(),
            DiskBacking::Memory(_) => Ok(()),
        }
    }
}

pub struct BlockBackend {
    backing: Mutex<DiskBacking>,
    sectors: u64,
    read_only: bool,
    disk_id: [u8; 20],
}

impl BlockBackend {
    pub fn from_file(file: File, read_only: bool, id: &str) -> std::io::Result<Self> {
        let len = file.metadata()?.len();
        Ok(Self::new_inner(DiskBacking::File(file), len, read_only, id))
    }

    pub fn from_memory(data: Vec<u8>, read_only: bool, id: &str) -> Self {
        let len = data.len() as u64;
        Self::new_inner(DiskBacking::Memory(data), len, read_only, id)
    }

    fn new_inner(backing: DiskBacking, len: u64, read_only: bool, id: &str) -> Self {
        let mut disk_id = [0u8; 20];
        let bytes = id.as_bytes();
        let n = bytes.len().min(20);
        disk_id[..n].copy_from_slice(&bytes[..n]);
        Self {
            backing: Mutex::new(backing),
            sectors: len / 512,
            read_only,
            disk_id,
        }
    }

    pub fn capacity_bytes(&self) -> u64 {
        lock(&self.backing).len()
    }
}

impl VirtioBackend for BlockBackend {
    fn device_id(&self) -> u32 {
        VIRTIO_ID_BLOCK
    }

    fn features(&self) -> u64 {
        let mut f = VIRTIO_BLK_F_FLUSH;
        if self.read_only {
            f |= VIRTIO_BLK_F_RO;
        }
        f
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &BLOCK_QUEUES
    }

    fn config_read(&self, offset: u64, data: &mut [u8]) {
        // virtio_blk_config: first 8 bytes are capacity in 512-byte sectors.
        let cap = self.sectors.to_le_bytes();
        for (i, b) in data.iter_mut().enumerate() {
            let pos = offset as usize + i;
            *b = if pos < 8 { cap[pos] } else { 0 };
        }
    }

    fn process_queue(
        &self,
        queue_idx: usize,
        queue: &mut VirtioQueueState,
        mem: &dyn GuestMemory,
    ) -> bool {
        if queue_idx != 0 {
            return false;
        }
        let mut raised = false;
        while let Some(head) = queue.pop_avail(mem) {
            let chain = queue.walk_chain(mem, head);
            if chain.len() < 2 {
                let _ = queue.push_used(mem, head, 0);
                raised = true;
                continue;
            }
            let hdr_desc = chain[0];
            let status_desc = chain[chain.len() - 1];
            let data_descs = &chain[1..chain.len() - 1];

            let mut hdr = [0u8; 16];
            if hdr_desc.len < 16 || mem.read(hdr_desc.addr, &mut hdr).is_err() {
                let _ = mem.write(status_desc.addr, &[VIRTIO_BLK_S_IOERR]);
                let _ = queue.push_used(mem, head, 1);
                raised = true;
                continue;
            }
            let req_type = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
            let sector = u64::from_le_bytes([
                hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
            ]);
            let mut offset = sector.saturating_mul(512);
            let mut written = 0u32;

            let status = match req_type {
                VIRTIO_BLK_T_IN => {
                    let mut backing = lock(&self.backing);
                    let mut ok = true;
                    for d in data_descs {
                        let mut buf = vec![0u8; d.len as usize];
                        if backing.read_at(offset, &mut buf).is_err()
                            || mem.write(d.addr, &buf).is_err()
                        {
                            ok = false;
                            break;
                        }
                        offset = offset.saturating_add(d.len as u64);
                        written = written.saturating_add(d.len);
                    }
                    if ok {
                        VIRTIO_BLK_S_OK
                    } else {
                        VIRTIO_BLK_S_IOERR
                    }
                }
                VIRTIO_BLK_T_OUT => {
                    if self.read_only {
                        VIRTIO_BLK_S_IOERR
                    } else {
                        let mut backing = lock(&self.backing);
                        let mut ok = true;
                        for d in data_descs {
                            let mut buf = vec![0u8; d.len as usize];
                            if mem.read(d.addr, &mut buf).is_err()
                                || backing.write_at(offset, &buf).is_err()
                            {
                                ok = false;
                                break;
                            }
                            offset = offset.saturating_add(d.len as u64);
                        }
                        if ok {
                            VIRTIO_BLK_S_OK
                        } else {
                            VIRTIO_BLK_S_IOERR
                        }
                    }
                }
                VIRTIO_BLK_T_FLUSH => {
                    if lock(&self.backing).flush().is_ok() {
                        VIRTIO_BLK_S_OK
                    } else {
                        VIRTIO_BLK_S_IOERR
                    }
                }
                VIRTIO_BLK_T_GET_ID => {
                    if let Some(d) = data_descs.first() {
                        let n = (d.len as usize).min(self.disk_id.len());
                        if mem.write(d.addr, &self.disk_id[..n]).is_ok() {
                            written = n as u32;
                            VIRTIO_BLK_S_OK
                        } else {
                            VIRTIO_BLK_S_IOERR
                        }
                    } else {
                        VIRTIO_BLK_S_IOERR
                    }
                }
                _ => VIRTIO_BLK_S_UNSUPP,
            };

            let _ = mem.write(status_desc.addr, &[status]);
            written = written.saturating_add(1);
            let _ = queue.push_used(mem, head, written);
            raised = true;
        }
        raised
    }
}

// ---------------------------------------------------------------------------
// Virtio-console (device id 3)
// ---------------------------------------------------------------------------

pub const VIRTIO_ID_CONSOLE: u32 = 3;
const CONSOLE_QUEUES: [u16; 2] = [64, 64]; // 0 = RX, 1 = TX

pub type ByteSink = Arc<dyn Fn(&[u8]) + Send + Sync>;

pub struct ConsoleBackend {
    rx: Mutex<VecDeque<u8>>,
    tx_sink: Option<ByteSink>,
}

impl ConsoleBackend {
    pub fn new(tx_sink: Option<ByteSink>) -> Self {
        Self {
            rx: Mutex::new(VecDeque::new()),
            tx_sink,
        }
    }

    pub fn push_input(&self, bytes: &[u8]) {
        lock(&self.rx).extend(bytes);
    }
}

impl VirtioBackend for ConsoleBackend {
    fn device_id(&self) -> u32 {
        VIRTIO_ID_CONSOLE
    }

    fn features(&self) -> u64 {
        0
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &CONSOLE_QUEUES
    }

    fn config_read(&self, _offset: u64, data: &mut [u8]) {
        data.fill(0);
    }

    fn process_queue(
        &self,
        queue_idx: usize,
        queue: &mut VirtioQueueState,
        mem: &dyn GuestMemory,
    ) -> bool {
        let mut raised = false;
        match queue_idx {
            // RX queue: deliver pending host bytes to guest.
            0 => {
                while !lock(&self.rx).is_empty() {
                    let Some(head) = queue.pop_avail(mem) else {
                        break;
                    };
                    let chain = queue.walk_chain(mem, head);
                    let mut written = 0u32;
                    for d in &chain {
                        if !d.is_writable() || d.len == 0 {
                            continue;
                        }
                        let mut rx = lock(&self.rx);
                        let n = rx.len().min(d.len as usize);
                        if n == 0 {
                            break;
                        }
                        let chunk: Vec<u8> = rx.drain(..n).collect();
                        drop(rx);
                        if mem.write(d.addr, &chunk).is_ok() {
                            written = written.saturating_add(n as u32);
                        }
                    }
                    let _ = queue.push_used(mem, head, written);
                    raised = true;
                }
            }
            // TX queue: forward guest output to host sink.
            1 => {
                while let Some(head) = queue.pop_avail(mem) {
                    let chain = queue.walk_chain(mem, head);
                    for d in &chain {
                        if d.is_writable() || d.len == 0 {
                            continue;
                        }
                        let mut buf = vec![0u8; d.len as usize];
                        if mem.read(d.addr, &mut buf).is_ok() {
                            if let Some(ref sink) = self.tx_sink {
                                sink(&buf);
                            }
                        }
                    }
                    let _ = queue.push_used(mem, head, 0);
                    raised = true;
                }
            }
            _ => {}
        }
        raised
    }
}

// ---------------------------------------------------------------------------
// Virtio-rng (device id 4)
// ---------------------------------------------------------------------------

pub const VIRTIO_ID_RNG: u32 = 4;
const RNG_QUEUES: [u16; 1] = [64];

pub struct EntropyBackend {
    state: Mutex<u64>,
}

impl EntropyBackend {
    pub fn new() -> Self {
        let seed = RandomState::new().hash_one(std::time::Instant::now());
        Self::with_seed(seed ^ 0xd1b5_4a32_d192_ed03)
    }

    pub fn with_seed(seed: u64) -> Self {
        Self {
            state: Mutex::new(seed),
        }
    }

    fn fill(&self, dst: &mut [u8]) {
        let mut st = lock(&self.state);
        for chunk in dst.chunks_mut(8) {
            // SplitMix64 seeded from OS RandomState (zero external deps).
            *st = st.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = *st;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            let out = (z ^ (z >> 31)).to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&out[..n]);
        }
    }
}

impl Default for EntropyBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtioBackend for EntropyBackend {
    fn device_id(&self) -> u32 {
        VIRTIO_ID_RNG
    }

    fn features(&self) -> u64 {
        0
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &RNG_QUEUES
    }

    fn config_read(&self, _offset: u64, data: &mut [u8]) {
        data.fill(0);
    }

    fn process_queue(
        &self,
        queue_idx: usize,
        queue: &mut VirtioQueueState,
        mem: &dyn GuestMemory,
    ) -> bool {
        if queue_idx != 0 {
            return false;
        }
        let mut raised = false;
        while let Some(head) = queue.pop_avail(mem) {
            let chain = queue.walk_chain(mem, head);
            let mut written = 0u32;
            for d in &chain {
                if !d.is_writable() || d.len == 0 {
                    continue;
                }
                let mut buf = vec![0u8; d.len as usize];
                self.fill(&mut buf);
                if mem.write(d.addr, &buf).is_ok() {
                    written = written.saturating_add(d.len);
                }
            }
            let _ = queue.push_used(mem, head, written);
            raised = true;
        }
        raised
    }
}

// ---------------------------------------------------------------------------
// x86 COM1 8250 UART (PIO 0x3f8..=0x3ff, IRQ 4)
// ---------------------------------------------------------------------------

pub const COM1_BASE: u64 = 0x3f8;
pub const COM1_SIZE: u64 = 8;
pub const COM1_IRQ: u32 = 4;

const UART_LSR_DATA_READY: u8 = 0x01;
const UART_LSR_EMPTY_THR: u8 = 0x20;
const UART_LSR_EMPTY_TSR: u8 = 0x40;
const UART_LCR_DLAB: u8 = 0x80;
const UART_IIR_NO_INT: u8 = 0x01;
const UART_IIR_THRI: u8 = 0x02;
const UART_IIR_RDI: u8 = 0x04;
const UART_IER_RDI: u8 = 0x01;
const UART_IER_THRI: u8 = 0x02;

struct SerialState {
    rx: VecDeque<u8>,
    ier: u8,
    lcr: u8,
    mcr: u8,
    scr: u8,
    dll: u8,
    dlm: u8,
    thr_empty_int: bool,
}

pub struct Serial8250 {
    state: Mutex<SerialState>,
    tx_sink: Option<ByteSink>,
}

impl Serial8250 {
    pub fn new(tx_sink: Option<ByteSink>) -> Self {
        Self {
            state: Mutex::new(SerialState {
                rx: VecDeque::new(),
                ier: 0,
                lcr: 0x03, // 8N1
                mcr: 0,
                scr: 0,
                dll: 0,
                dlm: 0,
                thr_empty_int: false,
            }),
            tx_sink,
        }
    }

    pub fn push_input(&self, bytes: &[u8]) {
        lock(&self.state).rx.extend(bytes);
    }

    pub fn irq_pending(&self) -> bool {
        let st = lock(&self.state);
        (!st.rx.is_empty() && (st.ier & UART_IER_RDI) != 0)
            || (st.thr_empty_int && (st.ier & UART_IER_THRI) != 0)
    }
}

impl MmioDevice for Serial8250 {
    fn read(&self, offset: u64, data: &mut [u8]) {
        if data.is_empty() {
            return;
        }
        let mut st = lock(&self.state);
        let dlab = (st.lcr & UART_LCR_DLAB) != 0;
        let byte = match offset {
            0 if dlab => st.dll,
            0 => st.rx.pop_front().unwrap_or(0),
            1 if dlab => st.dlm,
            1 => st.ier,
            2 => {
                if !st.rx.is_empty() && (st.ier & UART_IER_RDI) != 0 {
                    UART_IIR_RDI
                } else if st.thr_empty_int && (st.ier & UART_IER_THRI) != 0 {
                    st.thr_empty_int = false;
                    UART_IIR_THRI
                } else {
                    UART_IIR_NO_INT
                }
            }
            3 => st.lcr,
            4 => st.mcr,
            5 => {
                let mut lsr = UART_LSR_EMPTY_THR | UART_LSR_EMPTY_TSR;
                if !st.rx.is_empty() {
                    lsr |= UART_LSR_DATA_READY;
                }
                lsr
            }
            6 => 0xb0, // CTS | DSR | CD
            7 => st.scr,
            _ => 0,
        };
        data[0] = byte;
        if data.len() > 1 {
            data[1..].fill(0);
        }
    }

    fn write(&self, offset: u64, data: &[u8]) {
        let Some(&val) = data.first() else {
            return;
        };
        let mut emit = None;
        {
            let mut st = lock(&self.state);
            let dlab = (st.lcr & UART_LCR_DLAB) != 0;
            match offset {
                0 if dlab => st.dll = val,
                0 => {
                    emit = Some(val);
                    if (st.ier & UART_IER_THRI) != 0 {
                        st.thr_empty_int = true;
                    }
                }
                1 if dlab => st.dlm = val,
                1 => {
                    st.ier = val;
                    if (val & UART_IER_THRI) != 0 {
                        st.thr_empty_int = true;
                    }
                }
                3 => st.lcr = val,
                4 => st.mcr = val,
                7 => st.scr = val,
                _ => {}
            }
        }
        if let (Some(byte), Some(ref sink)) = (emit, &self.tx_sink) {
            sink(&[byte]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::whpx::mmio::{VecGuestMemory, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};

    fn put_desc(mem: &dyn GuestMemory, desc_base: u64, idx: u16, addr: u64, len: u32, flags: u16, next: u16) {
        let base = desc_base + (idx as u64) * 16;
        mem.write(base, &addr.to_le_bytes()).unwrap();
        mem.write_u32(base + 8, len).unwrap();
        mem.write_u16(base + 12, flags).unwrap();
        mem.write_u16(base + 14, next).unwrap();
    }

    #[test]
    fn block_backend_reads_writes_and_reports_id() {
        let mem = VecGuestMemory::new(0x10_000);
        let blk = BlockBackend::from_memory(vec![0u8; 4096], false, "hanzo-disk0");
        assert_eq!(blk.device_id(), VIRTIO_ID_BLOCK);

        let mut cfg = [0u8; 8];
        blk.config_read(0, &mut cfg);
        assert_eq!(u64::from_le_bytes(cfg), 8); // 4096 / 512

        let mut q = VirtioQueueState::new(16);
        q.size = 16;
        q.ready = true;
        q.desc_addr = 0x1000;
        q.avail_addr = 0x2000;
        q.used_addr = 0x3000;

        // Write sector 1.
        let mut hdr = [0u8; 16];
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_OUT.to_le_bytes());
        hdr[8..16].copy_from_slice(&1u64.to_le_bytes());
        mem.write(0x4000, &hdr).unwrap();
        let payload = [0x42u8; 512];
        mem.write(0x5000, &payload).unwrap();
        put_desc(&mem, q.desc_addr, 0, 0x4000, 16, VRING_DESC_F_NEXT, 1);
        put_desc(&mem, q.desc_addr, 1, 0x5000, 512, VRING_DESC_F_NEXT, 2);
        put_desc(&mem, q.desc_addr, 2, 0x6000, 1, VRING_DESC_F_WRITE, 0);
        mem.write_u16(q.avail_addr + 4, 0).unwrap();
        mem.write_u16(q.avail_addr + 2, 1).unwrap();
        assert!(blk.process_queue(0, &mut q, &mem));
        let mut status = [0xffu8; 1];
        mem.read(0x6000, &mut status).unwrap();
        assert_eq!(status[0], VIRTIO_BLK_S_OK);

        // Read sector 1 back into 0x7000.
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_IN.to_le_bytes());
        mem.write(0x4000, &hdr).unwrap();
        put_desc(&mem, q.desc_addr, 1, 0x7000, 512, VRING_DESC_F_NEXT | VRING_DESC_F_WRITE, 2);
        mem.write_u16(q.avail_addr + 6, 0).unwrap();
        mem.write_u16(q.avail_addr + 2, 2).unwrap();
        assert!(blk.process_queue(0, &mut q, &mem));
        let mut read_back = [0u8; 512];
        mem.read(0x7000, &mut read_back).unwrap();
        assert_eq!(read_back, payload);

        // GET_ID.
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_GET_ID.to_le_bytes());
        mem.write(0x4000, &hdr).unwrap();
        put_desc(&mem, q.desc_addr, 1, 0x8000, 20, VRING_DESC_F_NEXT | VRING_DESC_F_WRITE, 2);
        mem.write_u16(q.avail_addr + 8, 0).unwrap();
        mem.write_u16(q.avail_addr + 2, 3).unwrap();
        assert!(blk.process_queue(0, &mut q, &mem));
        let mut id_out = [0u8; 11];
        mem.read(0x8000, &mut id_out).unwrap();
        assert_eq!(&id_out, b"hanzo-disk0");
    }

    #[test]
    fn console_entropy_and_serial8250_work() {
        let mem = VecGuestMemory::new(0x10_000);
        let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
        let cap_sink = captured.clone();
        let console = ConsoleBackend::new(Some(Arc::new(move |bytes| {
            lock(&cap_sink).extend_from_slice(bytes);
        })));

        // TX queue.
        let mut tx = VirtioQueueState::new(8);
        tx.size = 8;
        tx.ready = true;
        tx.desc_addr = 0x1000;
        tx.avail_addr = 0x2000;
        tx.used_addr = 0x3000;
        mem.write(0x4000, b"hi").unwrap();
        put_desc(&mem, tx.desc_addr, 0, 0x4000, 2, 0, 0);
        mem.write_u16(tx.avail_addr + 4, 0).unwrap();
        mem.write_u16(tx.avail_addr + 2, 1).unwrap();
        assert!(console.process_queue(1, &mut tx, &mem));
        assert_eq!(&*lock(&captured), b"hi");

        // RX queue.
        console.push_input(b"yo");
        let mut rx = VirtioQueueState::new(8);
        rx.size = 8;
        rx.ready = true;
        rx.desc_addr = 0x5000;
        rx.avail_addr = 0x6000;
        rx.used_addr = 0x7000;
        put_desc(&mem, rx.desc_addr, 0, 0x8000, 16, VRING_DESC_F_WRITE, 0);
        mem.write_u16(rx.avail_addr + 4, 0).unwrap();
        mem.write_u16(rx.avail_addr + 2, 1).unwrap();
        assert!(console.process_queue(0, &mut rx, &mem));
        let mut rx_out = [0u8; 2];
        mem.read(0x8000, &mut rx_out).unwrap();
        assert_eq!(&rx_out, b"yo");

        // Entropy.
        let rng = EntropyBackend::with_seed(12345);
        put_desc(&mem, rx.desc_addr, 1, 0x9000, 32, VRING_DESC_F_WRITE, 0);
        mem.write_u16(rx.avail_addr + 6, 1).unwrap();
        mem.write_u16(rx.avail_addr + 2, 2).unwrap();
        assert!(rng.process_queue(0, &mut rx, &mem));
        let mut rand_buf = [0u8; 32];
        mem.read(0x9000, &mut rand_buf).unwrap();
        assert!(rand_buf.iter().any(|&b| b != 0));

        // Serial8250.
        let uart_out = Arc::new(Mutex::new(Vec::<u8>::new()));
        let uart_sink = uart_out.clone();
        let uart = Serial8250::new(Some(Arc::new(move |b| lock(&uart_sink).extend_from_slice(b))));
        uart.write(0, b"A");
        uart.write(0, b"B");
        assert_eq!(&*lock(&uart_out), b"AB");
        uart.write(1, &[UART_IER_RDI]);
        uart.push_input(b"x");
        assert!(uart.irq_pending());
        let mut ch = [0u8; 1];
        uart.read(0, &mut ch);
        assert_eq!(ch[0], b'x');
        assert!(!uart.irq_pending());
    }
}
