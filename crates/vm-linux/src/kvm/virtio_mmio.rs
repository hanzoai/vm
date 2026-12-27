//! A virtio device behind MMIO registers.
//!
//! A vCPU that touches a device must get back to its guest at once: while it is
//! here it takes no interrupts and runs nothing. So a queue notification only
//! wakes the device's own thread, which does the work, and the two interrupt
//! registers are answered without the lock that work holds.

use std::os::fd::RawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

use kvm_ioctls::VmFd;
use vm_memory::GuestMemoryMmap;

use super::devices::*;
use super::snapshot::{VirtioMmioSnapshot, VirtioQueueSnapshot};

/// `_IOW(KVMIO, 0x79, struct kvm_ioeventfd)`.
const KVM_IOEVENTFD: libc::c_ulong =
    (1u64 << 30) | ((std::mem::size_of::<KvmIoeventfd>() as u64) << 16) | (0xae << 8) | 0x79;
const KVM_IOEVENTFD_FLAG_DATAMATCH: u32 = 1 << 0;
const KVM_IOEVENTFD_FLAG_DEASSIGN: u32 = 1 << 2;

#[repr(C)]
struct KvmIoeventfd {
    datamatch: u64,
    addr: u64,
    len: u32,
    fd: i32,
    flags: u32,
    pad: [u8; 36],
}

fn ioeventfd_ctl(vm_fd: &VmFd, addr: u64, queue_idx: u32, event_fd: RawFd, assign: bool) -> bool {
    use std::os::fd::AsRawFd;
    let mut flags = KVM_IOEVENTFD_FLAG_DATAMATCH;
    if !assign {
        flags |= KVM_IOEVENTFD_FLAG_DEASSIGN;
    }
    let req = KvmIoeventfd {
        datamatch: u64::from(queue_idx),
        addr,
        len: 4,
        fd: event_fd,
        flags,
        pad: [0u8; 36],
    };
    unsafe { libc::ioctl(vm_fd.as_raw_fd(), KVM_IOEVENTFD as _, &req) == 0 }
}

/// Registers, queues and backend: everything the device's work needs.
struct State {
    backend: Box<dyn VirtioBackend>,
    queues: Vec<VirtioQueueState>,
    mem: GuestMemoryMmap,
    vm_fd: Arc<VmFd>,
    mmio_base: u64,
    irq: u32,
    irq_state: Arc<IrqState>,
    kick: Arc<Kick>,
    registered_ioeventfds: Vec<(u32, RawFd)>,
    dev_features_sel: u32,
    drv_features: u64,
    drv_features_sel: u32,
    queue_sel: u32,
    status: u32,
    activated: bool,
}

/// Queues the guest has notified and the device thread has not looked at yet.
/// Uses an `eventfd` so KVM can ring the worker doorbell directly via
/// `KVM_IOEVENTFD` without bouncing through userspace `MMIO_WRITE` exits.
struct Kick {
    efd: RawFd,
    pending: AtomicU64,
    ioeventfd_mask: AtomicU64,
    stop: AtomicBool,
    fallback_pending: Mutex<(u64, bool)>,
    fallback_wake: Condvar,
}

impl Kick {
    fn new() -> Self {
        let efd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
        Self {
            efd,
            pending: AtomicU64::new(0),
            ioeventfd_mask: AtomicU64::new(0),
            stop: AtomicBool::new(false),
            fallback_pending: Mutex::new((0, false)),
            fallback_wake: Condvar::new(),
        }
    }

    fn signal_efd(&self) {
        let one: u64 = 1;
        loop {
            let rc = unsafe { libc::write(self.efd, (&raw const one).cast(), 8) };
            if rc >= 0 {
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
    }

    fn notify(&self, queue: u32) {
        let bit = 1u64.checked_shl(queue).unwrap_or(0);
        if self.efd >= 0 {
            self.pending.fetch_or(bit, Ordering::Release);
            self.signal_efd();
        } else {
            lock(&self.fallback_pending).0 |= bit;
            self.fallback_wake.notify_one();
        }
    }

    fn stop(&self) {
        if self.efd >= 0 {
            self.stop.store(true, Ordering::Release);
            self.signal_efd();
        } else {
            lock(&self.fallback_pending).1 = true;
            self.fallback_wake.notify_one();
        }
    }

    /// The queues notified since the last call; `None` once stopped.
    fn wait(&self) -> Option<u64> {
        if self.efd >= 0 {
            loop {
                if self.stop.load(Ordering::Acquire) {
                    return None;
                }
                let mut val: u64 = 0;
                let rc = unsafe { libc::read(self.efd, (&raw mut val).cast(), 8) };
                if rc < 0 {
                    if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return None;
                }
                if self.stop.load(Ordering::Acquire) {
                    return None;
                }
                let bits = self.pending.swap(0, Ordering::AcqRel)
                    | self.ioeventfd_mask.load(Ordering::Acquire);
                if bits != 0 {
                    return Some(bits);
                }
            }
        }
        let mut p = self
            .fallback_wake
            .wait_while(lock(&self.fallback_pending), |p| p.0 == 0 && !p.1)
            .unwrap_or_else(PoisonError::into_inner);
        (!p.1).then(|| std::mem::take(&mut p.0))
    }
}

impl Drop for Kick {
    fn drop(&mut self) {
        if self.efd >= 0 {
            unsafe {
                libc::close(self.efd);
            }
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub struct VirtioMmioDevice {
    state: Arc<Mutex<State>>,
    irq_state: Arc<IrqState>,
    vm_fd: Arc<VmFd>,
    irq: u32,
    kick: Arc<Kick>,
    worker: Option<JoinHandle<()>>,
}

impl VirtioMmioDevice {
    pub fn new(
        backend: Box<dyn VirtioBackend>,
        mmio_base: u64,
        irq: u32,
        vm_fd: Arc<VmFd>,
        mem: GuestMemoryMmap,
    ) -> std::io::Result<Self> {
        let irq_state = Arc::new(IrqState::new());
        let kick = Arc::new(Kick::new());
        let state = Arc::new(Mutex::new(State {
            queues: fresh_queues(&*backend),
            backend,
            mem,
            vm_fd: vm_fd.clone(),
            mmio_base,
            irq,
            irq_state: irq_state.clone(),
            kick: kick.clone(),
            registered_ioeventfds: Vec::new(),
            dev_features_sel: 0,
            drv_features: 0,
            drv_features_sel: 0,
            queue_sel: 0,
            status: 0,
            activated: false,
        }));
        let worker = std::thread::Builder::new()
            .name(format!("virtio-{}", irq & 0xffff))
            .spawn({
                let (state, kick) = (state.clone(), kick.clone());
                move || run(&state, &kick)
            })?;
        Ok(VirtioMmioDevice {
            state,
            irq_state,
            vm_fd,
            irq,
            kick,
            worker: Some(worker),
        })
    }

    /// Snapshot this virtio-mmio transport and its backend while all vCPUs are parked.
    pub fn snapshot_state(&self, dir: &Path, dev_idx: usize) -> std::io::Result<VirtioMmioSnapshot> {
        let mut st = lock(&self.state);
        let vhost_bases = st.backend.pause_snapshot(dir, dev_idx)?;
        Ok(VirtioMmioSnapshot {
            device_id: st.backend.device_id(),
            dev_features_sel: st.dev_features_sel,
            drv_features: st.drv_features,
            drv_features_sel: st.drv_features_sel,
            queue_sel: st.queue_sel,
            status: st.status,
            activated: st.activated,
            irq_bits: self.irq_state.load(),
            queues: st
                .queues
                .iter()
                .map(|q| VirtioQueueSnapshot {
                    max_size: q.max_size,
                    size: q.size,
                    ready: q.ready,
                    desc_addr: q.desc_addr,
                    avail_addr: q.avail_addr,
                    used_addr: q.used_addr,
                    last_avail_idx: q.last_avail_idx,
                })
                .collect(),
            vhost_bases,
        })
    }

    pub fn resume_after_snapshot(&self) {
        lock(&self.state).backend.resume_after_snapshot();
    }

    /// Restore transport registers, queues, IRQ line state, and backend worker.
    pub fn restore_state(
        &self,
        snap: &VirtioMmioSnapshot,
        dir: &Path,
        dev_idx: usize,
    ) -> std::io::Result<()> {
        let mut st = lock(&self.state);
        if st.backend.device_id() != snap.device_id {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "virtio device {dev_idx} id mismatch: expected {}, got {}",
                    snap.device_id,
                    st.backend.device_id()
                ),
            ));
        }
        st.dev_features_sel = snap.dev_features_sel;
        st.drv_features = snap.drv_features;
        st.drv_features_sel = snap.drv_features_sel;
        st.queue_sel = snap.queue_sel;
        st.status = snap.status;
        st.activated = snap.activated;
        st.queues = snap
            .queues
            .iter()
            .map(|q| VirtioQueueState {
                max_size: q.max_size,
                size: q.size,
                ready: q.ready,
                desc_addr: q.desc_addr,
                avail_addr: q.avail_addr,
                used_addr: q.used_addr,
                last_avail_idx: q.last_avail_idx,
            })
            .collect();

        if snap.irq_bits != 0 {
            self.irq_state.raise(&self.vm_fd, self.irq, snap.irq_bits);
        }

        if snap.activated {
            let mem = st.mem.clone();
            let vm_fd = st.vm_fd.clone();
            let irq = st.irq;
            let irq_state = st.irq_state.clone();
            let mut queues = st.queues.clone();
            let drv_features = st.drv_features;
            st.backend.set_driver_features(drv_features);
            st.backend.restore_activate(
                &mut queues,
                &mem,
                &vm_fd,
                irq,
                irq_state,
                &snap.vhost_bases,
                dir,
                dev_idx,
            )?;
            st.queues = queues;
            st.register_ioeventfds();
        }
        Ok(())
    }
}

impl Drop for VirtioMmioDevice {
    fn drop(&mut self) {
        lock(&self.state).unregister_ioeventfds();
        self.kick.stop();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn fresh_queues(backend: &dyn VirtioBackend) -> Vec<VirtioQueueState> {
    (0..backend.queue_count())
        .map(|_| VirtioQueueState::new(backend.queue_max_size()))
        .collect()
}

/// The device's thread. A backend does a bounded piece of work per call; the
/// guest hears of each piece, and the registers are free between two of them.
fn run(state: &Mutex<State>, kick: &Kick) {
    while let Some(queues) = kick.wait() {
        for queue in (0..64u16).filter(|q| queues & (1 << q) != 0) {
            while lock(state).process(queue) {}
        }
    }
}

impl State {
    fn process(&mut self, queue: u16) -> bool {
        let done =
            self.backend
                .process_queue(queue, &mut self.queues, &self.mem, &self.vm_fd, self.irq);
        if done {
            self.irq_state.raise(&self.vm_fd, self.irq, 1);
        }
        done
    }

    fn queue(&mut self) -> Option<&mut VirtioQueueState> {
        self.queues.get_mut(self.queue_sel as usize)
    }

    fn read(&mut self, offset: u64) -> u32 {
        match offset {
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
            VIRTIO_MMIO_QUEUE_NUM_MAX => self.queue().map_or(0, |q| q.max_size as u32),
            VIRTIO_MMIO_QUEUE_READY => self.queue().map_or(0, |q| q.ready as u32),
            VIRTIO_MMIO_STATUS => self.status,
            // Virtio 1.2 §4.2.2: -1 indicates no shared memory region for SHM_SEL.
            VIRTIO_MMIO_SHM_LEN_LOW | VIRTIO_MMIO_SHM_LEN_HIGH => u32::MAX,
            VIRTIO_MMIO_SHM_BASE_LOW | VIRTIO_MMIO_SHM_BASE_HIGH => 0,
            VIRTIO_MMIO_CONFIG_GENERATION => 0,
            o if o >= VIRTIO_MMIO_CONFIG => self.backend.config_read(o - VIRTIO_MMIO_CONFIG),
            _ => 0,
        }
    }

    fn write(&mut self, offset: u64, val: u32) {
        match offset {
            VIRTIO_MMIO_DEV_FEATURES_SEL => self.dev_features_sel = val,
            VIRTIO_MMIO_DRV_FEATURES => {
                if self.drv_features_sel == 0 {
                    set_low(&mut self.drv_features, val);
                } else {
                    set_high(&mut self.drv_features, val);
                }
            }
            VIRTIO_MMIO_DRV_FEATURES_SEL => self.drv_features_sel = val,
            VIRTIO_MMIO_QUEUE_SEL => self.queue_sel = val,
            VIRTIO_MMIO_STATUS => self.set_status(val),
            o if o >= VIRTIO_MMIO_CONFIG => self.backend.config_write(o - VIRTIO_MMIO_CONFIG, val),
            _ => {
                let Some(q) = self.queue() else { return };
                match offset {
                    VIRTIO_MMIO_QUEUE_NUM => q.size = val as u16,
                    VIRTIO_MMIO_QUEUE_READY => q.ready = val == 1,
                    VIRTIO_MMIO_QUEUE_DESC_LOW => set_low(&mut q.desc_addr, val),
                    VIRTIO_MMIO_QUEUE_DESC_HIGH => set_high(&mut q.desc_addr, val),
                    VIRTIO_MMIO_QUEUE_DRIVER_LOW => set_low(&mut q.avail_addr, val),
                    VIRTIO_MMIO_QUEUE_DRIVER_HIGH => set_high(&mut q.avail_addr, val),
                    VIRTIO_MMIO_QUEUE_DEVICE_LOW => set_low(&mut q.used_addr, val),
                    VIRTIO_MMIO_QUEUE_DEVICE_HIGH => set_high(&mut q.used_addr, val),
                    _ => {}
                }
            }
        }
    }

    fn register_ioeventfds(&mut self) {
        self.unregister_ioeventfds();
        let notify_addr = self.mmio_base + VIRTIO_MMIO_QUEUE_NOTIFY;
        let backend_fds = self.backend.ioeventfd_queues();
        if !backend_fds.is_empty() {
            for (qidx, fd) in backend_fds {
                if ioeventfd_ctl(&self.vm_fd, notify_addr, qidx, fd, true) {
                    self.registered_ioeventfds.push((qidx, fd));
                }
            }
        } else if self.kick.efd >= 0 && self.queues.len() <= 8 {
            let mut mask = 0u64;
            for qidx in 0..self.queues.len() as u32 {
                if ioeventfd_ctl(&self.vm_fd, notify_addr, qidx, self.kick.efd, true) {
                    self.registered_ioeventfds.push((qidx, self.kick.efd));
                    mask |= 1u64 << qidx;
                }
            }
            self.kick.ioeventfd_mask.store(mask, Ordering::Release);
        }
    }

    fn unregister_ioeventfds(&mut self) {
        self.kick.ioeventfd_mask.store(0, Ordering::Release);
        let notify_addr = self.mmio_base + VIRTIO_MMIO_QUEUE_NOTIFY;
        for (qidx, fd) in self.registered_ioeventfds.drain(..) {
            ioeventfd_ctl(&self.vm_fd, notify_addr, qidx, fd, false);
        }
    }

    fn set_status(&mut self, val: u32) {
        self.status = val;
        if val == 0 {
            // Unregister ioeventfds before reset() closes the underlying eventfds.
            self.unregister_ioeventfds();
            // A reset device has no queues (virtio 1.2, 4.2.2.1); what the last
            // driver set up points into memory that is no longer its own.
            self.backend.reset();
            self.queues = fresh_queues(&*self.backend);
            self.activated = false;
            self.irq_state.clear(&self.vm_fd, self.irq);
        }
        let ready = VIRTIO_STATUS_DRIVER_OK | VIRTIO_STATUS_FEATURES_OK;
        if !self.activated && val & ready == ready {
            self.activated = true;
            self.backend.set_driver_features(self.drv_features);
            self.backend.activate(
                &self.queues,
                &self.mem,
                &self.vm_fd,
                self.irq,
                self.irq_state.clone(),
            );
            self.register_ioeventfds();
        }
    }
}

fn set_low(addr: &mut u64, val: u32) {
    *addr = (*addr & !0xFFFF_FFFF) | val as u64;
}

fn set_high(addr: &mut u64, val: u32) {
    *addr = (*addr & 0xFFFF_FFFF) | ((val as u64) << 32);
}

impl MmioDevice for Arc<VirtioMmioDevice> {
    fn read(&self, offset: u64, data: &mut [u8]) {
        (**self).read(offset, data);
    }

    fn write(&self, offset: u64, data: &[u8]) {
        (**self).write(offset, data);
    }
}

impl MmioDevice for VirtioMmioDevice {
    fn read(&self, offset: u64, data: &mut [u8]) {
        let val = match offset {
            VIRTIO_MMIO_INTERRUPT_STATUS => self.irq_state.load(),
            _ => lock(&self.state).read(offset),
        };
        let len = data.len().min(4);
        data[..len].copy_from_slice(&val.to_le_bytes()[..len]);
    }

    fn write(&self, offset: u64, data: &[u8]) {
        let mut bytes = [0u8; 4];
        let len = data.len().min(4);
        bytes[..len].copy_from_slice(&data[..len]);
        let val = u32::from_le_bytes(bytes);
        match offset {
            VIRTIO_MMIO_QUEUE_NOTIFY => self.kick.notify(val),
            VIRTIO_MMIO_INTERRUPT_ACK => self.irq_state.ack(&self.vm_fd, self.irq, val),
            _ => lock(&self.state).write(offset, val),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::{Duration, Instant};

    /// Work that takes a while, as a write to a busy disk does.
    struct Slow {
        started: Arc<AtomicU32>,
        left: u32,
    }

    impl VirtioBackend for Slow {
        fn device_id(&self) -> u32 {
            2
        }
        fn device_features(&self) -> u64 {
            0
        }
        fn queue_count(&self) -> usize {
            1
        }
        fn queue_max_size(&self) -> u16 {
            16
        }
        fn config_read(&self, _: u64) -> u32 {
            0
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
            _: u16,
            _: &mut [VirtioQueueState],
            _: &GuestMemoryMmap,
            _: &Arc<VmFd>,
            _: u32,
        ) -> bool {
            if self.left == 0 {
                return false;
            }
            self.left -= 1;
            self.started.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(300));
            true
        }
        fn reset(&mut self) {}
    }

    fn device(left: u32) -> Option<(VirtioMmioDevice, Arc<AtomicU32>)> {
        let Ok(kvm) = kvm_ioctls::Kvm::new() else {
            eprintln!("skipped: no /dev/kvm");
            return None;
        };
        let vm = Arc::new(kvm.create_vm().unwrap());
        let mem = GuestMemoryMmap::from_ranges(&[(vm_memory::GuestAddress(0), 4096)]).unwrap();
        let started = Arc::new(AtomicU32::new(0));
        let slow = Slow {
            started: started.clone(),
            left,
        };
        let dev = VirtioMmioDevice::new(Box::new(slow), 0x0a00_0000, 40, vm, mem).unwrap();
        Some((dev, started))
    }

    fn read(dev: &VirtioMmioDevice, offset: u64) -> u32 {
        let mut b = [0u8; 4];
        dev.read(offset, &mut b);
        u32::from_le_bytes(b)
    }

    fn until(what: &str, f: impl Fn() -> bool) {
        let start = Instant::now();
        while !f() {
            assert!(start.elapsed() < Duration::from_secs(10), "never: {what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn a_vcpu_never_waits_for_device_work() {
        let Some((dev, started)) = device(2) else {
            return;
        };
        let start = Instant::now();
        dev.write(VIRTIO_MMIO_QUEUE_NOTIFY, &0u32.to_le_bytes());
        assert!(
            start.elapsed() < Duration::from_millis(100),
            "notify waited"
        );

        // The first piece is done and announced while the second one runs.
        until("second piece", || started.load(Ordering::SeqCst) == 2);
        let start = Instant::now();
        assert_eq!(read(&dev, VIRTIO_MMIO_INTERRUPT_STATUS), 1);
        dev.write(VIRTIO_MMIO_INTERRUPT_ACK, &1u32.to_le_bytes());
        assert_eq!(read(&dev, VIRTIO_MMIO_INTERRUPT_STATUS), 0);
        dev.write(VIRTIO_MMIO_QUEUE_NOTIFY, &0u32.to_le_bytes());
        assert!(start.elapsed() < Duration::from_millis(100), "ack waited");

        until("second interrupt", || {
            read(&dev, VIRTIO_MMIO_INTERRUPT_STATUS) == 1
        });
    }

    #[test]
    fn a_reset_device_has_no_queues_and_no_interrupt() {
        let Some((dev, _)) = device(1) else { return };
        assert_eq!(read(&dev, VIRTIO_MMIO_SHM_LEN_LOW), u32::MAX);
        assert_eq!(read(&dev, VIRTIO_MMIO_SHM_LEN_HIGH), u32::MAX);
        dev.write(VIRTIO_MMIO_QUEUE_READY, &1u32.to_le_bytes());
        assert_eq!(read(&dev, VIRTIO_MMIO_QUEUE_READY), 1);
        dev.write(VIRTIO_MMIO_QUEUE_NOTIFY, &0u32.to_le_bytes());
        until("interrupt", || {
            read(&dev, VIRTIO_MMIO_INTERRUPT_STATUS) == 1
        });
        dev.write(VIRTIO_MMIO_STATUS, &0u32.to_le_bytes());
        assert_eq!(read(&dev, VIRTIO_MMIO_QUEUE_READY), 0);
        assert_eq!(read(&dev, VIRTIO_MMIO_INTERRUPT_STATUS), 0);
    }

    #[test]
    fn kvm_ioeventfd_abi_size_is_64_bytes() {
        assert_eq!(std::mem::size_of::<KvmIoeventfd>(), 64);
    }

    #[test]
    fn kick_eventfd_wake_mask_and_stop() {
        let kick = Arc::new(Kick::new());
        assert!(kick.efd >= 0);
        let waiter = {
            let k = kick.clone();
            std::thread::spawn(move || (k.wait(), k.wait()))
        };
        kick.notify(2);
        std::thread::sleep(Duration::from_millis(5));
        kick.stop();
        let (first, second) = waiter.join().unwrap();
        assert_eq!(first, Some(1 << 2));
        assert_eq!(second, None);
    }
}
