pub mod devices;
pub mod layout;
pub mod virtio_fs;
mod virtio_mmio;
mod vsock;

#[cfg(target_arch = "aarch64")]
#[path = "aarch64.rs"]
mod arch;
#[cfg(target_arch = "x86_64")]
#[path = "x86_64/mod.rs"]
mod arch;

pub use self::arch::CONSOLE_DEVICE;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use std::os::unix::thread::JoinHandleExt;

use kvm_ioctls::{Kvm, VcpuFd, VmFd};
use vm_memory::{Address, GuestMemory, GuestMemoryMmap, GuestMemoryRegion};

use self::devices::*;
use self::virtio_mmio::VirtioMmioDevice;
use crate::error::VzError;

// ===========================================================================
// VM creation
// ===========================================================================

struct PauseState {
    requested: bool,
    parked: usize,
}

pub struct KvmVm {
    #[allow(dead_code)]
    pub kvm: Kvm,
    #[allow(dead_code)]
    pub vm_fd: Arc<VmFd>,
    #[allow(dead_code)]
    pub mem: GuestMemoryMmap,
    pub bus: Arc<MmioBus>,
    /// x86 I/O ports; empty on aarch64.
    pub pio: Arc<MmioBus>,
    pub vcpus: Vec<VcpuFd>,
    pub vcpu_threads: Vec<std::thread::JoinHandle<()>>,
    pub running: Arc<AtomicBool>,
    pause_flag: Arc<AtomicBool>,
    pause_sync: Arc<(Mutex<PauseState>, Condvar)>,
    pub(crate) vsock: Option<Arc<vsock::GuestVsock>>,
    _platform: arch::Platform,
}

#[derive(Debug, Clone)]
pub struct VmDiskConfig {
    pub path: String,
    pub read_only: bool,
    pub ephemeral: bool,
}

pub struct VmCreateConfig {
    pub cpu_count: usize,
    pub memory_bytes: u64,
    pub kernel_path: String,
    pub initrd_path: Option<String>,
    pub command_line: String,
    pub serial_write_fd: Option<i32>,
    pub serial_read_fd: Option<i32>,
    pub disks: Vec<VmDiskConfig>,
    pub network_fd: Option<i32>,
    pub network_tap: Option<String>,
    pub network_mac: Option<[u8; 6]>,
    pub has_vsock: bool,
    /// Virtio-fs mounts: (tag, host_path, read_only).
    pub mounts: Vec<(String, String, bool)>,
    /// Expose hardware virtualization (VMX/SVM) to the guest. x86_64 only.
    #[allow(dead_code)]
    pub nested_virt: bool,
}

impl KvmVm {
    pub fn create(config: VmCreateConfig) -> Result<Self, VzError> {
        let kvm =
            Kvm::new().map_err(|e| VzError::new(format!("failed to open /dev/kvm: {}", e)))?;
        let vm_fd = kvm
            .create_vm()
            .map_err(|e| VzError::new(format!("failed to create VM: {}", e)))?;
        let vm_fd = Arc::new(vm_fd);

        let mem = GuestMemoryMmap::<()>::from_ranges(&arch::ram_regions(config.memory_bytes))
            .map_err(|e| VzError::new(format!("failed to create guest memory: {}", e)))?;
        for (slot, region) in mem.iter().enumerate() {
            let start = region.start_addr();
            let host_addr = mem
                .get_host_address(start)
                .map_err(|e| VzError::new(format!("failed to get host address: {}", e)))?;
            let mem_region = kvm_bindings::kvm_userspace_memory_region {
                slot: slot as u32,
                guest_phys_addr: start.raw_value(),
                memory_size: region.len(),
                userspace_addr: host_addr as u64,
                flags: 0,
            };
            unsafe {
                vm_fd
                    .set_user_memory_region(mem_region)
                    .map_err(|e| VzError::new(format!("KVM_SET_USER_MEMORY_REGION: {}", e)))?;
            }
        }

        arch::create_irqchip(&vm_fd)?;

        let running = Arc::new(AtomicBool::new(false));
        let mut bus = MmioBus::new();
        let mut pio = MmioBus::new_pio();
        arch::add_devices(
            &vm_fd,
            &mut bus,
            &mut pio,
            config.serial_write_fd,
            config.serial_read_fd,
            &running,
        );

        // Virtio devices, in the order the guest names them: block devices
        // (/dev/vda, /dev/vdb, ...), vsock, one virtio-fs per mount, net.
        let mut backends: Vec<Box<dyn VirtioBackend>> = Vec::new();
        for disk in &config.disks {
            let blk = BlockBackend::new_with_mode(&disk.path, disk.read_only, disk.ephemeral)
                .map_err(|e| VzError::new(format!("failed to open disk '{}': {}", disk.path, e)))?;
            backends.push(Box::new(blk));
        }

        // Claim the address before any vCPU or client can observe it.
        let vsock = if config.has_vsock {
            let backend = VhostVsockBackend::new()
                .map_err(|e| VzError::new(format!("failed to claim vhost-vsock: {e}")))?;
            let claim = backend.claim.clone();
            backends.push(Box::new(backend));
            Some(claim)
        } else {
            None
        };

        // Virtio-fs mounts (one device per mount). The files of whoever runs the
        // VM are the guest's own, as with virtiofsd under vm-ch.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let owner = vm_proto::owner::Owner::of(uid, gid).unwrap_or_default();
        for (tag, host_path, read_only) in &config.mounts {
            let fs = virtio_fs::VirtioFsBackend::new(tag, host_path, *read_only, owner).map_err(
                |e| {
                    VzError::new(format!(
                        "failed to set up virtio-fs for tag '{}': {}",
                        tag, e
                    ))
                },
            )?;
            backends.push(Box::new(fs));
        }

        let mac = config
            .network_mac
            .unwrap_or([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        if let Some(ref tap_iface) = config.network_tap {
            let net = NetBackend::new_tap(tap_iface, mac).map_err(|e| {
                VzError::new(format!(
                    "failed to attach TAP interface '{}': {}",
                    tap_iface, e
                ))
            })?;
            backends.push(Box::new(net));
        } else if let Some(net_fd) = config.network_fd {
            backends.push(Box::new(NetBackend::new(net_fd, mac)));
        }

        if backends.len() > arch::VIRTIO_MAX as usize {
            return Err(VzError::new(format!(
                "{} virtio devices requested, at most {} fit",
                backends.len(),
                arch::VIRTIO_MAX
            )));
        }
        let virtio_count = backends.len() as u32;
        for (i, backend) in backends.into_iter().enumerate() {
            let (base, irq) = arch::virtio_slot(i as u32);
            bus.add(
                base,
                layout::VIRTIO_MMIO_SIZE,
                virtio_device(VirtioMmioDevice::new(
                    backend,
                    irq,
                    vm_fd.clone(),
                    mem.clone(),
                ))?,
            );
        }

        let mut vcpus = Vec::with_capacity(config.cpu_count);
        for i in 0..config.cpu_count {
            vcpus.push(
                vm_fd
                    .create_vcpu(i as u64)
                    .map_err(|e| VzError::new(format!("KVM_CREATE_VCPU({}): {}", i, e)))?,
            );
        }

        let platform = arch::boot(&kvm, &vm_fd, &mem, &vcpus, &config, virtio_count)?;

        Ok(KvmVm {
            kvm,
            vm_fd,
            mem,
            bus: Arc::new(bus),
            pio: Arc::new(pio),
            vcpus,
            vcpu_threads: Vec::new(),
            running,
            pause_flag: Arc::new(AtomicBool::new(false)),
            pause_sync: Arc::new((
                Mutex::new(PauseState {
                    requested: false,
                    parked: 0,
                }),
                Condvar::new(),
            )),
            vsock,
            _platform: platform,
        })
    }

    pub fn start(&mut self) -> Result<(), VzError> {
        self.running.store(true, Ordering::Release);

        let vcpus = std::mem::take(&mut self.vcpus);
        for vcpu in vcpus {
            let bus = self.bus.clone();
            let pio = self.pio.clone();
            let running = self.running.clone();
            let pause_flag = self.pause_flag.clone();
            let pause_sync = self.pause_sync.clone();

            self.vcpu_threads.push(
                std::thread::Builder::new()
                    .name("vm-vcpu".into())
                    .spawn(move || {
                        vcpu_run_loop(vcpu, bus, pio, running, pause_flag, pause_sync)
                    })
                    .map_err(|e| VzError::new(format!("failed to spawn vCPU: {}", e)))?,
            );
        }
        Ok(())
    }

    /// Park every vCPU thread out of KVM_RUN without tearing down memory or devices.
    pub fn pause(&mut self) -> Result<(), VzError> {
        if !self.running.load(Ordering::Acquire) {
            return Err(VzError::new("VM is not running"));
        }
        let total = self.vcpu_threads.len();
        {
            let (lock, _) = &*self.pause_sync;
            let mut st = lock.lock().unwrap();
            if st.requested && st.parked == total {
                return Ok(());
            }
            st.requested = true;
        }
        self.pause_flag.store(true, Ordering::Release);
        for handle in &self.vcpu_threads {
            unsafe {
                libc::pthread_kill(handle.as_pthread_t() as libc::pthread_t, libc::SIGRTMIN());
            }
        }
        let (lock, cvar) = &*self.pause_sync;
        let mut st = lock.lock().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while st.parked < total && self.running.load(Ordering::Acquire) {
            let rem = deadline.saturating_duration_since(std::time::Instant::now());
            if rem.is_zero() {
                return Err(VzError::new("timed out waiting for vCPUs to pause"));
            }
            let (next, _) = cvar.wait_timeout(st, rem).unwrap();
            st = next;
        }
        Ok(())
    }

    /// Unpark paused vCPU threads so guest execution continues immediately.
    pub fn resume(&mut self) -> Result<(), VzError> {
        if !self.running.load(Ordering::Acquire) {
            return Err(VzError::new("VM is not running"));
        }
        self.pause_flag.store(false, Ordering::Release);
        let (lock, cvar) = &*self.pause_sync;
        let mut st = lock.lock().unwrap();
        st.requested = false;
        cvar.notify_all();
        Ok(())
    }

    pub fn stop(&mut self) {
        self.running.store(false, Ordering::Release);
        self.pause_flag.store(false, Ordering::Release);
        {
            let (lock, cvar) = &*self.pause_sync;
            let mut st = lock.lock().unwrap();
            st.requested = false;
            cvar.notify_all();
        }
        // Send a signal to unblock KVM_RUN on each vCPU thread
        for handle in &self.vcpu_threads {
            unsafe {
                libc::pthread_kill(handle.as_pthread_t() as libc::pthread_t, libc::SIGRTMIN());
            }
        }
        for handle in self.vcpu_threads.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for KvmVm {
    fn drop(&mut self) {
        self.stop();
    }
}

fn virtio_device(
    device: std::io::Result<VirtioMmioDevice>,
) -> Result<Box<dyn MmioDevice>, VzError> {
    match device {
        Ok(device) => Ok(Box::new(device)),
        Err(e) => Err(VzError::new(format!("failed to start a device: {e}"))),
    }
}

// ===========================================================================
// vCPU run loop
// ===========================================================================

fn vcpu_run_loop(
    mut vcpu: VcpuFd,
    bus: Arc<MmioBus>,
    pio: Arc<MmioBus>,
    running: Arc<AtomicBool>,
    pause_flag: Arc<AtomicBool>,
    pause_sync: Arc<(Mutex<PauseState>, Condvar)>,
) {
    // Install empty handler for SIGRTMIN so KVM_RUN returns EINTR on pause/stop
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = empty_signal_handler as *const () as usize;
        sa.sa_flags = libc::SA_SIGINFO;
        libc::sigaction(libc::SIGRTMIN(), &sa, std::ptr::null_mut());
    }

    while running.load(Ordering::Acquire) {
        if pause_flag.load(Ordering::Acquire) {
            let (lock, cvar) = &*pause_sync;
            let mut st = lock.lock().unwrap();
            if st.requested && running.load(Ordering::Acquire) {
                st.parked += 1;
                cvar.notify_all();
                while st.requested && running.load(Ordering::Acquire) {
                    st = cvar.wait(st).unwrap();
                }
                st.parked -= 1;
                continue;
            }
        }
        match vcpu.run() {
            Ok(exit_reason) => {
                use kvm_ioctls::VcpuExit;
                match exit_reason {
                    VcpuExit::MmioRead(addr, data) => {
                        // data is &mut [u8] — write device response directly
                        bus.handle_read(addr, data);
                    }
                    VcpuExit::MmioWrite(addr, data) => {
                        bus.handle_write(addr, data);
                    }
                    VcpuExit::IoIn(port, data) => {
                        pio.handle_read(port as u64, data);
                    }
                    VcpuExit::IoOut(port, data) => {
                        pio.handle_write(port as u64, data);
                    }
                    VcpuExit::SystemEvent(..) | VcpuExit::Shutdown => {
                        running.store(false, Ordering::Release);
                        return;
                    }
                    VcpuExit::Hlt => {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    VcpuExit::InternalError => {
                        eprintln!("hanzo-vm: KVM internal error");
                        running.store(false, Ordering::Release);
                        return;
                    }
                    _ => {} // other exits — continue
                }
            }
            Err(e) => {
                if e.errno() != libc::EAGAIN && e.errno() != libc::EINTR {
                    eprintln!("hanzo-vm: KVM_RUN error: {}", e);
                    running.store(false, Ordering::Release);
                    return;
                }
                // EINTR from our signal → check running flag and loop
            }
        }
    }
}

extern "C" fn empty_signal_handler(_: libc::c_int, _: *mut libc::siginfo_t, _: *mut libc::c_void) {
    // Empty — just used to interrupt KVM_RUN
}
