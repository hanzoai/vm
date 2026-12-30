pub mod balloon;
pub mod devices;
mod io_uring;
pub mod layout;
pub mod snapshot;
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

use std::path::Path;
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
    capture_gen: u64,
    captured: Vec<Option<Result<arch::VcpuSnapshot, VzError>>>,
}

pub struct KvmVm {
    pub kvm: Arc<Kvm>,
    pub vm_fd: Arc<VmFd>,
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
    virtio_devices: Vec<Arc<VirtioMmioDevice>>,
    platform: arch::Platform,
    config: VmCreateConfig,
}

#[derive(Debug, Clone)]
pub struct VmDiskConfig {
    pub path: String,
    pub read_only: bool,
    pub ephemeral: bool,
}

#[derive(Clone)]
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
    /// Virtio-fs mounts: (tag, host_path, read_only, cache_mode).
    pub mounts: Vec<(String, String, bool, virtio_fs::VirtioFsCacheMode)>,
    /// Expose hardware virtualization (VMX/SVM) to the guest. x86_64 only.
    #[allow(dead_code)]
    pub nested_virt: bool,
    /// Optional virtio-balloon device for `MADV_DONTNEED` free-page reclaim.
    pub balloon: Option<balloon::BalloonConfig>,
    /// Pin each vCPU thread to a distinct allowed host CPU.
    pub pin_cpus: bool,
    /// Keep guest memory in RAM: the host never swaps it.
    pub lock_memory: bool,
}

/// Default Linux `page_reporting.page_reporting_order` when virtio-balloon free-page
/// reporting is active. Order 2 = 16 KiB (vs Linux's default pageblock order 9 = 2 MiB),
/// reclaiming >99% of fragmented free guest pages via `MADV_DONTNEED` without firing on
/// every 4 KiB slab/page-table release.
const BALLOON_PAGE_REPORTING_ORDER: u32 = 2;

/// Decide whether KVM guest RAM should request 2 MiB transparent huge pages.
///
/// When virtio-balloon free-page reporting is enabled, guest RAM must stay 4 KiB-granular
/// (`MADV_NOHUGEPAGE`) so sparse allocations do not fault in 2 MiB host pages and
/// `khugepaged` never re-collapses reclaimed holes back into 2 MiB THPs.
fn should_hint_hugepages(hint_hugepages: bool, balloon: Option<&balloon::BalloonConfig>) -> bool {
    hint_hugepages && !balloon.is_some_and(|b| b.free_page_reporting)
}

/// Lock a guest RAM mapping so that each page stays in RAM from its first touch. Pages the
/// guest never touches take no memory.
fn lock_on_fault(addr: *mut u8, len: usize) -> Result<(), VzError> {
    let rc = unsafe { libc::mlock2(addr as *const libc::c_void, len, libc::MLOCK_ONFAULT) };
    if rc != 0 {
        return Err(VzError::new(format!(
            "cannot lock {len} bytes of guest memory (check RLIMIT_MEMLOCK): {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Append fine-grained `page_reporting.page_reporting_order` when balloon free-page
/// reporting is enabled and the caller has not already specified one.
fn augment_balloon_cmdline(cmdline: &str, balloon: Option<&balloon::BalloonConfig>) -> String {
    if !balloon.is_some_and(|b| b.free_page_reporting)
        || cmdline.contains("page_reporting.page_reporting_order=")
    {
        return cmdline.to_string();
    }
    if cmdline.is_empty() {
        format!("page_reporting.page_reporting_order={BALLOON_PAGE_REPORTING_ORDER}")
    } else {
        format!("{cmdline} page_reporting.page_reporting_order={BALLOON_PAGE_REPORTING_ORDER}")
    }
}

impl KvmVm {
    pub fn create(mut config: VmCreateConfig) -> Result<Self, VzError> {
        config.command_line =
            augment_balloon_cmdline(&config.command_line, config.balloon.as_ref());
        let mut vm = Self::setup_shell(config, true)?;
        let virtio_count = vm.virtio_devices.len() as u32;
        arch::boot(
            &vm.kvm,
            &vm.vm_fd,
            &vm.mem,
            &vm.vcpus,
            &vm.config,
            virtio_count,
            &mut vm.platform,
        )?;
        Ok(vm)
    }

    fn create_config_from_snapshot(snap_cfg: snapshot::SnapshotConfig) -> VmCreateConfig {
        VmCreateConfig {
            cpu_count: snap_cfg.cpus,
            memory_bytes: snap_cfg.memory_bytes,
            kernel_path: snap_cfg.payload.kernel,
            initrd_path: snap_cfg.payload.initrd,
            command_line: snap_cfg.payload.cmdline,
            serial_write_fd: None,
            serial_read_fd: None,
            disks: snap_cfg
                .disks
                .into_iter()
                .map(|d| VmDiskConfig {
                    path: d.path,
                    read_only: d.read_only,
                    ephemeral: d.ephemeral,
                })
                .collect(),
            network_fd: None,
            network_tap: snap_cfg.network_tap,
            network_mac: snap_cfg.network_mac,
            has_vsock: snap_cfg.has_vsock,
            mounts: snap_cfg
                .fs
                .into_iter()
                .map(|m| (m.tag, m.host_path, m.read_only, m.cache_mode))
                .collect(),
            nested_virt: snap_cfg.nested_virt,
            balloon: snap_cfg.balloon,
            pin_cpus: false,
            lock_memory: false,
        }
    }

    fn snapshot_config(&self) -> snapshot::SnapshotConfig {
        snapshot::SnapshotConfig {
            format_version: snapshot::SNAPSHOT_FORMAT_VERSION,
            arch: std::env::consts::ARCH.to_string(),
            cpus: self.config.cpu_count,
            memory_bytes: self.config.memory_bytes,
            nested_virt: self.config.nested_virt,
            payload: snapshot::SnapshotPayload {
                cmdline: self.config.command_line.clone(),
                kernel: self.config.kernel_path.clone(),
                initrd: self.config.initrd_path.clone(),
            },
            disks: self
                .config
                .disks
                .iter()
                .map(|d| snapshot::SnapshotDisk {
                    path: d.path.clone(),
                    read_only: d.read_only,
                    ephemeral: d.ephemeral,
                })
                .collect(),
            fs: self
                .config
                .mounts
                .iter()
                .map(|(tag, host_path, read_only, cache_mode)| snapshot::SnapshotMount {
                    tag: tag.clone(),
                    host_path: host_path.clone(),
                    read_only: *read_only,
                    cache_mode: *cache_mode,
                })
                .collect(),
            has_vsock: self.config.has_vsock,
            balloon: self.config.balloon,
            network_tap: self.config.network_tap.clone(),
            network_mac: self.config.network_mac,
        }
    }

    /// Restore a VM from a native snapshot directory created by [`Self::snapshot`].
    pub fn from_snapshot(dir: &Path) -> Result<Self, VzError> {
        let cfg_bytes = std::fs::read(dir.join("config.json"))
            .map_err(|e| VzError::new(format!("read snapshot config.json: {e}")))?;
        let snap_cfg: snapshot::SnapshotConfig = serde_json::from_slice(&cfg_bytes)
            .map_err(|e| VzError::new(format!("parse snapshot config.json: {e}")))?;
        if snap_cfg.format_version != snapshot::SNAPSHOT_FORMAT_VERSION {
            return Err(VzError::new(format!(
                "unsupported snapshot format_version {}",
                snap_cfg.format_version
            )));
        }
        if snap_cfg.arch != std::env::consts::ARCH {
            return Err(VzError::new(format!(
                "snapshot arch '{}' does not match host '{}'",
                snap_cfg.arch,
                std::env::consts::ARCH
            )));
        }

        let state_bytes = std::fs::read(dir.join("state.json"))
            .map_err(|e| VzError::new(format!("read snapshot state.json: {e}")))?;
        let snap_state: snapshot::SnapshotState = serde_json::from_slice(&state_bytes)
            .map_err(|e| VzError::new(format!("parse snapshot state.json: {e}")))?;

        let create_config = Self::create_config_from_snapshot(snap_cfg);

        // Skip MADV_HUGEPAGE on snapshot restore so sparse holes restored by
        // read_guest_memory stay 4 KiB-granular instead of expanding to 2 MiB THPs.
        let mut vm = Self::setup_shell(create_config, false)?;
        snapshot::read_guest_memory(&vm.mem, &dir.join("memory-ranges"))?;

        arch::restore(
            &vm.kvm,
            &vm.vm_fd,
            &vm.vcpus,
            vm.config.nested_virt,
            &snap_state.arch,
            &mut vm.platform,
        )?;

        if vm.virtio_devices.len() != snap_state.virtio.len() {
            return Err(VzError::new(format!(
                "snapshot virtio device count mismatch: expected {}, got {}",
                snap_state.virtio.len(),
                vm.virtio_devices.len()
            )));
        }
        for (idx, (dev, dev_snap)) in vm
            .virtio_devices
            .iter()
            .zip(snap_state.virtio.iter())
            .enumerate()
        {
            dev.restore_state(dev_snap, dir, idx)
                .map_err(|e| VzError::new(format!("restore virtio device {idx}: {e}")))?;
        }
        Ok(vm)
    }

    fn setup_shell(config: VmCreateConfig, hint_hugepages: bool) -> Result<Self, VzError> {
        let kvm = Arc::new(
            Kvm::new().map_err(|e| VzError::new(format!("failed to open /dev/kvm: {}", e)))?,
        );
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
            let use_hugepages = should_hint_hugepages(hint_hugepages, config.balloon.as_ref());
            // When free-page reporting is active or restoring a sparse snapshot, enforce
            // 4 KiB granularity (MADV_NOHUGEPAGE) so host RSS tracks active guest pages
            // closely and khugepaged never re-collapses reclaimed holes into 2 MiB THPs.
            let advice = if use_hugepages {
                libc::MADV_HUGEPAGE
            } else {
                libc::MADV_NOHUGEPAGE
            };
            unsafe {
                let _ = libc::madvise(host_addr as *mut libc::c_void, region.len() as usize, advice);
            }
            if config.lock_memory {
                lock_on_fault(host_addr, region.len() as usize)?;
            }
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
        let platform = arch::add_devices(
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
        // VM are mapped to the guest's default owner.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let owner = vm_proto::owner::Owner::of(uid, gid).unwrap_or_default();
        for (tag, host_path, read_only, cache_mode) in &config.mounts {
            let fs = virtio_fs::VirtioFsBackend::new(tag, host_path, *read_only, owner)
                .map(|fs| fs.with_cache_mode(*cache_mode))
                .map_err(|e| {
                    VzError::new(format!(
                        "failed to set up virtio-fs for tag '{}': {}",
                        tag, e
                    ))
                })?;
            backends.push(Box::new(fs));
        }

        // Virtio memory balloon (free-page reporting + inflate/deflate MADV_DONTNEED reclaim)
        if let Some(balloon_cfg) = config.balloon {
            backends.push(Box::new(balloon::BalloonBackend::new(balloon_cfg)));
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
        let mut virtio_devices = Vec::with_capacity(backends.len());
        for (i, backend) in backends.into_iter().enumerate() {
            let (base, irq) = arch::virtio_slot(i as u32);
            let dev = Arc::new(
                VirtioMmioDevice::new(backend, base, irq, vm_fd.clone(), mem.clone())
                    .map_err(|e| VzError::new(format!("failed to start a device: {e}")))?,
            );
            bus.add(base, layout::VIRTIO_MMIO_SIZE, Box::new(dev.clone()));
            virtio_devices.push(dev);
        }

        let mut vcpus = Vec::with_capacity(config.cpu_count);
        for i in 0..config.cpu_count {
            vcpus.push(
                vm_fd
                    .create_vcpu(i as u64)
                    .map_err(|e| VzError::new(format!("KVM_CREATE_VCPU({}): {}", i, e)))?,
            );
        }

        let cpu_count = config.cpu_count;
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
                    capture_gen: 0,
                    captured: (0..cpu_count).map(|_| None).collect(),
                }),
                Condvar::new(),
            )),
            vsock,
            virtio_devices,
            platform,
            config,
        })
    }

    pub fn start(&mut self) -> Result<(), VzError> {
        self.running.store(true, Ordering::Release);
        let host_cpus = if self.config.pin_cpus {
            allowed_host_cpus()
        } else {
            Vec::new()
        };

        let vcpus = std::mem::take(&mut self.vcpus);
        for (id, vcpu) in vcpus.into_iter().enumerate() {
            let kvm = self.kvm.clone();
            let bus = self.bus.clone();
            let pio = self.pio.clone();
            let running = self.running.clone();
            let pause_flag = self.pause_flag.clone();
            let pause_sync = self.pause_sync.clone();
            let pin_cpu = if host_cpus.is_empty() {
                None
            } else {
                Some(host_cpus[id % host_cpus.len()])
            };

            self.vcpu_threads.push(
                std::thread::Builder::new()
                    .name(format!("vm-vcpu-{id}"))
                    .spawn(move || {
                        vcpu_run_loop(
                            id,
                            pin_cpu,
                            kvm,
                            vcpu,
                            bus,
                            pio,
                            running,
                            pause_flag,
                            pause_sync,
                        )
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
        for dev in &self.virtio_devices {
            dev.resume_after_snapshot();
        }
        self.pause_flag.store(false, Ordering::Release);
        let (lock, cvar) = &*self.pause_sync;
        let mut st = lock.lock().unwrap();
        st.requested = false;
        cvar.notify_all();
        Ok(())
    }

    /// Snapshot guest RAM, vCPUs, interrupt controller, and virtio devices to `dir`.
    /// Pauses the VM if not already paused, and leaves it paused on return.
    pub fn snapshot(&mut self, dir: &Path) -> Result<(), VzError> {
        snapshot::ensure_private_dir(dir)?;
        self.pause()?;

        let vcpu_snaps = self.capture_vcpus()?;
        let arch_snap = arch::save_arch(&self.vm_fd, &self.platform, vcpu_snaps)?;

        let mut virtio_snaps = Vec::with_capacity(self.virtio_devices.len());
        for (idx, dev) in self.virtio_devices.iter().enumerate() {
            virtio_snaps.push(
                dev.snapshot_state(dir, idx)
                    .map_err(|e| VzError::new(format!("snapshot virtio device {idx}: {e}")))?,
            );
        }

        snapshot::write_guest_memory(&self.mem, &dir.join("memory-ranges"))?;

        let snap_cfg = self.snapshot_config();
        let snap_state = snapshot::SnapshotState {
            arch: arch_snap,
            virtio: virtio_snaps,
        };
        snapshot::write_private_json(&dir.join("state.json"), &snap_state)?;
        snapshot::write_private_json(&dir.join("config.json"), &snap_cfg)?;
        Ok(())
    }

    fn capture_vcpus(&self) -> Result<Vec<arch::VcpuSnapshot>, VzError> {
        let total = self.vcpu_threads.len();
        let (lock, cvar) = &*self.pause_sync;
        let mut st = lock.lock().unwrap();
        st.captured.fill(None);
        st.capture_gen = st.capture_gen.wrapping_add(1);
        cvar.notify_all();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while st.captured.iter().take(total).any(Option::is_none) {
            let rem = deadline.saturating_duration_since(std::time::Instant::now());
            if rem.is_zero() {
                return Err(VzError::new("timed out capturing paused vCPU state"));
            }
            let (next, _) = cvar.wait_timeout(st, rem).unwrap();
            st = next;
        }

        let mut out = Vec::with_capacity(total);
        for slot in st.captured.iter_mut().take(total) {
            out.push(slot.take().unwrap()?);
        }
        Ok(out)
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

// ===========================================================================
// vCPU run loop
// ===========================================================================

fn allowed_host_cpus() -> Vec<usize> {
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set)
    };
    if rc != 0 {
        return Vec::new();
    }
    let mut cpus = Vec::new();
    for cpu in 0..libc::CPU_SETSIZE as usize {
        if unsafe { libc::CPU_ISSET(cpu, &set) } {
            cpus.push(cpu);
        }
    }
    cpus
}

fn pin_current_thread(cpu: usize) -> bool {
    if cpu >= libc::CPU_SETSIZE as usize {
        return false;
    }
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::CPU_ZERO(&mut set);
        libc::CPU_SET(cpu, &mut set);
        libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) == 0
    }
}

#[allow(clippy::too_many_arguments)]
fn vcpu_run_loop(
    id: usize,
    pin_cpu: Option<usize>,
    kvm: Arc<Kvm>,
    mut vcpu: VcpuFd,
    bus: Arc<MmioBus>,
    pio: Arc<MmioBus>,
    running: Arc<AtomicBool>,
    pause_flag: Arc<AtomicBool>,
    pause_sync: Arc<(Mutex<PauseState>, Condvar)>,
) {
    if let Some(cpu) = pin_cpu {
        let _ = pin_current_thread(cpu);
    }
    // Install empty handler for SIGRTMIN so KVM_RUN returns EINTR on pause/stop
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = empty_signal_handler as *const () as usize;
        sa.sa_flags = libc::SA_SIGINFO;
        libc::sigaction(libc::SIGRTMIN(), &sa, std::ptr::null_mut());
    }

    let mut seen_capture_gen = 0u64;
    while running.load(Ordering::Acquire) {
        if pause_flag.load(Ordering::Acquire) {
            let (lock, cvar) = &*pause_sync;
            let mut st = lock.lock().unwrap();
            if st.requested && running.load(Ordering::Acquire) {
                st.parked += 1;
                cvar.notify_all();
                while st.requested && running.load(Ordering::Acquire) {
                    if st.capture_gen != seen_capture_gen {
                        seen_capture_gen = st.capture_gen;
                        drop(st);
                        let res = arch::save_vcpu(&kvm, &vcpu);
                        st = lock.lock().unwrap();
                        if let Some(slot) = st.captured.get_mut(id) {
                            *slot = Some(res);
                        }
                        cvar.notify_all();
                        continue;
                    }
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

/// Read-only `mmap(2)` view of a host file for zero-copy kernel loading.
pub(crate) struct MmapFile {
    ptr: *mut libc::c_void,
    len: usize,
}

impl MmapFile {
    pub(crate) fn open(path: &str) -> std::io::Result<Self> {
        use std::os::fd::AsRawFd;
        let file = std::fs::File::open(path)?;
        let len = usize::try_from(file.metadata()?.len())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "file too large"))?;
        if len == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "kernel file is empty",
            ));
        }
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        unsafe {
            let _ = libc::madvise(ptr, len, libc::MADV_SEQUENTIAL);
        }
        Ok(Self { ptr, len })
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr as *const u8, self.len) }
    }
}

impl Drop for MmapFile {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.ptr, self.len);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_host_cpus_and_pin_thread() {
        let cpus = allowed_host_cpus();
        assert!(!cpus.is_empty(), "expected at least one allowed host CPU");
        let target = cpus[0];
        let pinned = std::thread::spawn(move || {
            assert!(pin_current_thread(target));
            let after = allowed_host_cpus();
            after == vec![target]
        })
        .join()
        .unwrap();
        assert!(pinned, "thread affinity should narrow to target CPU");
    }

    #[test]
    fn snapshot_preserves_balloon_device_slot_and_config() {
        if Kvm::new().is_err() {
            eprintln!("skipped: no /dev/kvm");
            return;
        }
        let balloon = balloon::BalloonConfig {
            size_bytes: 8 * 1024 * 1024,
            deflate_on_oom: true,
            free_page_reporting: true,
        };
        let cfg = VmCreateConfig {
            cpu_count: 1,
            memory_bytes: 16 * 1024 * 1024,
            kernel_path: String::new(),
            initrd_path: None,
            command_line: "console=ttyS0".into(),
            serial_write_fd: None,
            serial_read_fd: None,
            disks: Vec::new(),
            network_fd: None,
            network_tap: None,
            network_mac: None,
            has_vsock: false,
            mounts: Vec::new(),
            nested_virt: false,
            balloon: Some(balloon),
            pin_cpus: false,
            lock_memory: false,
        };

        let dir =
            std::env::temp_dir().join(format!("hanzo-vm-balloon-snap-{}", std::process::id()));
        snapshot::ensure_private_dir(&dir).unwrap();

        let src = KvmVm::setup_shell(cfg, true).unwrap();
        assert_eq!(src.virtio_devices.len(), 1);
        let snap_cfg = src.snapshot_config();
        let virtio_snaps: Vec<_> = src
            .virtio_devices
            .iter()
            .enumerate()
            .map(|(i, dev)| dev.snapshot_state(&dir, i).unwrap())
            .collect();
        snapshot::write_private_json(&dir.join("config.json"), &snap_cfg).unwrap();
        snapshot::write_guest_memory(&src.mem, &dir.join("memory-ranges")).unwrap();
        drop(src);

        let raw_cfg = std::fs::read(dir.join("config.json")).unwrap();
        let parsed_cfg: snapshot::SnapshotConfig = serde_json::from_slice(&raw_cfg).unwrap();
        let restore_cfg = KvmVm::create_config_from_snapshot(parsed_cfg);
        assert_eq!(restore_cfg.balloon, Some(balloon));

        let dst = KvmVm::setup_shell(restore_cfg, false).unwrap();
        assert_eq!(dst.virtio_devices.len(), virtio_snaps.len());
        snapshot::read_guest_memory(&dst.mem, &dir.join("memory-ranges")).unwrap();
        for (i, (dev, snap)) in dst.virtio_devices.iter().zip(virtio_snaps.iter()).enumerate() {
            dev.restore_state(snap, &dir, i).unwrap();
        }

        let mut dev_id = [0u8; 4];
        dst.virtio_devices[0].read(VIRTIO_MMIO_DEVICE_ID, &mut dev_id);
        assert_eq!(u32::from_le_bytes(dev_id), 5); // VIRTIO_ID_BALLOON

        let mut target_pages = [0u8; 4];
        dst.virtio_devices[0].read(VIRTIO_MMIO_CONFIG, &mut target_pages);
        assert_eq!(u32::from_le_bytes(target_pages), 2048); // 8 MiB / 4 KiB

        drop(dst);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn locked_memory_is_resident_only_once_touched() {
        use vm_memory::{Bytes, GuestAddress, GuestMemory, GuestMemoryMmap};
        let len = 1024 * 1024;
        let mem = GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), len)]).unwrap();
        let base = mem.get_host_address(GuestAddress(0)).unwrap();
        lock_on_fault(base, len).unwrap();
        mem.write_obj(1u8, GuestAddress(0)).unwrap();

        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let head = format!("{:x}-", base as usize);
        let region = smaps.split_once(&format!("\n{head}")).unwrap().1;
        let field = |name: &str| {
            let line = region.lines().find(|l| l.starts_with(name)).unwrap();
            line[name.len()..].trim().to_string()
        };
        assert!(field("VmFlags:").split(' ').any(|f| f == "lo"));
        assert_ne!(field("Rss:"), "1024 kB");
    }

    #[test]
    fn free_page_reporting_disables_hugepages_and_sets_reporting_order() {
        let reporting = balloon::BalloonConfig::default();
        assert!(!should_hint_hugepages(true, Some(&reporting)));
        assert!(!should_hint_hugepages(false, Some(&reporting)));

        let no_reporting = balloon::BalloonConfig {
            free_page_reporting: false,
            ..balloon::BalloonConfig::default()
        };
        assert!(should_hint_hugepages(true, Some(&no_reporting)));
        assert!(should_hint_hugepages(true, None));
        assert!(!should_hint_hugepages(false, None));

        assert_eq!(
            augment_balloon_cmdline("root=/dev/vda quiet", Some(&reporting)),
            "root=/dev/vda quiet page_reporting.page_reporting_order=2"
        );
        assert_eq!(
            augment_balloon_cmdline(
                "root=/dev/vda page_reporting.page_reporting_order=0",
                Some(&reporting)
            ),
            "root=/dev/vda page_reporting.page_reporting_order=0"
        );
        assert_eq!(
            augment_balloon_cmdline("root=/dev/vda quiet", Some(&no_reporting)),
            "root=/dev/vda quiet"
        );
        assert_eq!(
            augment_balloon_cmdline("root=/dev/vda quiet", None),
            "root=/dev/vda quiet"
        );
    }
}
