//! Windows Hypervisor Platform (WHPX) partition and vCPU execution loop.
//!
//! On Windows, creates a WHPX partition via `WinHvPlatform.dll`, maps guest RAM
//! around the MMIO hole, loads the Linux x86_64 kernel into long mode, registers
//! COM1 8250 UART and virtio-mmio v2 devices, and drives `WHvRunVirtualProcessor`.
//! On non-Windows hosts, provides a clean stub returning a descriptive error so
//! cross-platform compilation and unit tests succeed everywhere.

#[cfg(not(target_os = "windows"))]
use std::sync::atomic::AtomicBool;
#[cfg(not(target_os = "windows"))]
use std::sync::Arc;

#[cfg(not(target_os = "windows"))]
use crate::error::Result;

#[derive(Debug, Clone)]
pub struct WhpxDiskConfig {
    pub path: String,
    pub read_only: bool,
    pub ephemeral: bool,
}

#[derive(Debug, Clone)]
pub struct WhpxConfig {
    pub cpu_count: usize,
    pub memory_bytes: u64,
    pub kernel_path: String,
    pub initrd_path: Option<String>,
    pub command_line: String,
    pub serial_read_fd: Option<i32>,
    pub serial_write_fd: Option<i32>,
    pub disks: Vec<WhpxDiskConfig>,
    pub network_fd: Option<i32>,
    pub network_tap: Option<String>,
    pub network_mac: Option<[u8; 6]>,
    pub has_vsock: bool,
    pub has_entropy: bool,
    pub mounts: Vec<(String, String, bool)>,
    pub nested_virt: bool,
    pub pin_cpus: bool,
}

// ---------------------------------------------------------------------------
// Non-Windows stub
// ---------------------------------------------------------------------------

#[cfg(not(target_os = "windows"))]
pub struct WhpxVm {
    running: Arc<AtomicBool>,
}

#[cfg(not(target_os = "windows"))]
impl WhpxVm {
    pub fn supported() -> bool {
        false
    }

    pub fn create(_config: WhpxConfig) -> Result<Self> {
        Err(crate::error::VzError::new(
            "Windows Hypervisor Platform (WHPX) requires a Windows host",
        ))
    }

    pub fn start(&mut self) -> Result<()> {
        Err(crate::error::VzError::new(
            "Windows Hypervisor Platform (WHPX) requires a Windows host",
        ))
    }

    pub fn pause(&mut self) -> Result<()> {
        Err(crate::error::VzError::new(
            "Windows Hypervisor Platform (WHPX) requires a Windows host",
        ))
    }

    pub fn resume(&mut self) -> Result<()> {
        Err(crate::error::VzError::new(
            "Windows Hypervisor Platform (WHPX) requires a Windows host",
        ))
    }

    pub fn stop(&mut self) {
        self.running
            .store(false, std::sync::atomic::Ordering::Release);
    }

    pub fn running_flag(&self) -> Arc<AtomicBool> {
        self.running.clone()
    }
}

// ---------------------------------------------------------------------------
// Windows WHPX implementation
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
mod imp {
    use std::alloc::{alloc_zeroed, dealloc, Layout};
    use std::ffi::c_void;
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::ptr::NonNull;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::thread::JoinHandle;

    use super::WhpxConfig;
    use crate::error::{Result, VzError};
    use crate::whpx::boot;
    use crate::whpx::devices::{
        BlockBackend, ByteSink, ConsoleBackend, EntropyBackend, Serial8250, COM1_BASE, COM1_IRQ,
        COM1_SIZE,
    };
    use crate::whpx::ffi::*;
    use crate::whpx::mmio::{GuestMemory, IrqCallback, MmioBus, VirtioMmioDevice};

    const PAGE_SIZE: usize = 4096;

    /// Raw page-aligned guest RAM buffer mapped into WHPX via `WHvMapGpaRange`.
    struct PageAlignedRam {
        ptr: NonNull<u8>,
        layout: Layout,
        len: usize,
    }

    unsafe impl Send for PageAlignedRam {}
    unsafe impl Sync for PageAlignedRam {}

    impl PageAlignedRam {
        fn new(size: usize) -> Result<Self> {
            let aligned = size.div_ceil(PAGE_SIZE).saturating_mul(PAGE_SIZE).max(PAGE_SIZE);
            let layout = Layout::from_size_align(aligned, PAGE_SIZE)
                .map_err(|e| VzError::new(format!("invalid RAM layout: {e}")))?;
            let raw = unsafe { alloc_zeroed(layout) };
            let ptr = NonNull::new(raw)
                .ok_or_else(|| VzError::new(format!("failed to allocate {aligned} bytes of RAM")))?;
            Ok(Self {
                ptr,
                layout,
                len: aligned,
            })
        }

        fn as_ptr(&self) -> *const u8 {
            self.ptr.as_ptr()
        }

        unsafe fn as_mut_slice(&mut self) -> &mut [u8] {
            std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len)
        }
    }

    impl Drop for PageAlignedRam {
        fn drop(&mut self) {
            unsafe { dealloc(self.ptr.as_ptr(), self.layout) };
        }
    }

    impl GuestMemory for PageAlignedRam {
        fn len(&self) -> usize {
            self.len
        }

        fn read(&self, gpa: u64, dst: &mut [u8]) -> std::result::Result<(), String> {
            let start = usize::try_from(gpa).map_err(|_| format!("GPA 0x{gpa:x} out of range"))?;
            let end = start
                .checked_add(dst.len())
                .ok_or_else(|| "guest read overflow".to_string())?;
            if end > self.len {
                return Err(format!(
                    "guest read [0x{start:x}..0x{end:x}] exceeds RAM (0x{:x})",
                    self.len
                ));
            }
            unsafe {
                std::ptr::copy_nonoverlapping(self.ptr.as_ptr().add(start), dst.as_mut_ptr(), dst.len());
            }
            Ok(())
        }

        fn write(&self, gpa: u64, src: &[u8]) -> std::result::Result<(), String> {
            let start = usize::try_from(gpa).map_err(|_| format!("GPA 0x{gpa:x} out of range"))?;
            let end = start
                .checked_add(src.len())
                .ok_or_else(|| "guest write overflow".to_string())?;
            if end > self.len {
                return Err(format!(
                    "guest write [0x{start:x}..0x{end:x}] exceeds RAM (0x{:x})",
                    self.len
                ));
            }
            unsafe {
                std::ptr::copy_nonoverlapping(src.as_ptr(), self.ptr.as_ptr().add(start), src.len());
            }
            Ok(())
        }
    }

    /// Thread-safe handle wrapper for `WHV_PARTITION_HANDLE`.
    #[derive(Clone, Copy)]
    struct PartitionHandle(WHV_PARTITION_HANDLE);
    unsafe impl Send for PartitionHandle {}
    unsafe impl Sync for PartitionHandle {}

    struct PauseGate {
        state: Mutex<bool>,
        cv: Condvar,
    }

    impl PauseGate {
        fn new() -> Self {
            Self {
                state: Mutex::new(false),
                cv: Condvar::new(),
            }
        }

        fn set_paused(&self, paused: bool) {
            let mut g = self.state.lock().unwrap();
            *g = paused;
            if !paused {
                self.cv.notify_all();
            }
        }

        fn wait_while_paused(&self, running: &AtomicBool) {
            let mut g = self.state.lock().unwrap();
            while *g && running.load(Ordering::Acquire) {
                g = self.cv.wait(g).unwrap();
            }
        }
    }

    fn hr_err(op: &str, hr: HRESULT) -> VzError {
        VzError::new(format!("{op} failed (HRESULT 0x{:08x})", hr as u32))
    }

    pub struct WhpxVm {
        partition: PartitionHandle,
        cpu_count: u32,
        entry_addr: u64,
        mmio_bus: Arc<MmioBus>,
        pio_bus: Arc<MmioBus>,
        serial: Arc<Serial8250>,
        _ram: Arc<PageAlignedRam>,
        running: Arc<AtomicBool>,
        pause_gate: Arc<PauseGate>,
        vcpus: Vec<JoinHandle<()>>,
        vps_created: u32,
        low_end: u64,
        high_len: u64,
    }

    impl WhpxVm {
        pub fn supported() -> bool {
            let mut cap = WHV_CAPABILITY { raw: [0; 3] };
            let mut written: u32 = 0;
            let hr = unsafe {
                WHvGetCapability(
                    WHV_CAPABILITY_CODE::HypervisorPresent,
                    (&raw mut cap).cast::<c_void>(),
                    std::mem::size_of::<BOOL>() as u32,
                    &mut written,
                )
            };
            succeeded(hr) && unsafe { cap.hypervisor_present != 0 }
        }

        pub fn create(config: WhpxConfig) -> Result<Self> {
            if !Self::supported() {
                return Err(VzError::new(
                    "WHPX hypervisor is not present on this Windows host",
                ));
            }
            if config.cpu_count == 0 {
                return Err(VzError::new("CPU count must be > 0"));
            }
            let cpu_count = u32::try_from(config.cpu_count)
                .map_err(|_| VzError::new("CPU count exceeds u32"))?;

            let mut raw_part: WHV_PARTITION_HANDLE = std::ptr::null_mut();
            let hr = unsafe { WHvCreatePartition(&mut raw_part) };
            if !succeeded(hr) {
                return Err(hr_err("WHvCreatePartition", hr));
            }
            let partition = PartitionHandle(raw_part);

            // Ensure partition is cleaned up if any setup step fails.
            let setup_res = Self::setup_partition(partition, cpu_count, config.nested_virt);
            if let Err(e) = setup_res {
                unsafe { WHvDeletePartition(partition.0) };
                return Err(e);
            }

            let mem_bytes = config.memory_bytes.min(usize::MAX as u64);
            let mut ram = match PageAlignedRam::new(mem_bytes as usize) {
                Ok(r) => r,
                Err(e) => {
                    unsafe { WHvDeletePartition(partition.0) };
                    return Err(e);
                }
            };

            let low_end = (ram.len as u64).min(boot::MMIO_HOLE_START);
            let high_len = (ram.len as u64).saturating_sub(low_end);

            let map_res = (|| -> Result<()> {
                let hr = unsafe {
                    WHvMapGpaRange(
                        partition.0,
                        ram.as_ptr().cast::<c_void>(),
                        0,
                        low_end,
                        WHV_MAP_GPA_RANGE_FLAG_RWX,
                    )
                };
                if !succeeded(hr) {
                    return Err(hr_err("WHvMapGpaRange(low)", hr));
                }
                if high_len > 0 {
                    let hr = unsafe {
                        WHvMapGpaRange(
                            partition.0,
                            ram.as_ptr().add(low_end as usize).cast::<c_void>(),
                            boot::HIGH_RAM_START,
                            high_len,
                            WHV_MAP_GPA_RANGE_FLAG_RWX,
                        )
                    };
                    if !succeeded(hr) {
                        return Err(hr_err("WHvMapGpaRange(high)", hr));
                    }
                }
                Ok(())
            })();
            if let Err(e) = map_res {
                unsafe { WHvDeletePartition(partition.0) };
                return Err(e);
            }

            // Load kernel, initrd, cmdline, GDT, identity page tables, zero page.
            let kernel_bytes = fs::read(&config.kernel_path)
                .map_err(|e| VzError::new(format!("read kernel '{}': {e}", config.kernel_path)))?;
            let ram_len = ram.len as u64;
            let entry_addr = {
                let slice = unsafe { ram.as_mut_slice() };
                let loaded = boot::load_kernel(slice, &kernel_bytes, low_end)
                    .map_err(VzError::new)?;
                let cmdline_len =
                    boot::write_cmdline(slice, &config.command_line).map_err(VzError::new)?;
                let initrd = if let Some(ref path) = config.initrd_path {
                    let bytes = fs::read(path)
                        .map_err(|e| VzError::new(format!("read initrd '{path}': {e}")))?;
                    Some(
                        boot::load_initrd(
                            slice,
                            &bytes,
                            low_end,
                            loaded.end_addr,
                            loaded.initrd_addr_max,
                        )
                        .map_err(VzError::new)?,
                    )
                } else {
                    None
                };
                boot::write_gdt(slice).map_err(VzError::new)?;
                boot::write_page_tables(slice).map_err(VzError::new)?;
                let bp = boot::build_boot_params(
                    ram_len,
                    cmdline_len,
                    initrd,
                    0,
                    loaded.bzimage_header.as_ref(),
                );
                boot::write_bytes(slice, boot::ZERO_PAGE, &bp).map_err(VzError::new)?;
                loaded.entry_addr
            };

            let ram_arc = Arc::new(ram);
            let irq_cb: IrqCallback = Arc::new(move |irq| {
                let part = partition;
                let intr = WHV_INTERRUPT_CONTROL::fixed(irq.saturating_add(32) as u8, 0);
                unsafe {
                    let _ = WHvRequestInterrupt(
                        part.0,
                        &intr,
                        std::mem::size_of::<WHV_INTERRUPT_CONTROL>() as u32,
                    );
                }
            });

            let console_sink: ByteSink = Arc::new(|bytes: &[u8]| {
                let mut out = std::io::stdout().lock();
                let _ = out.write_all(bytes);
                let _ = out.flush();
            });
            let serial = Arc::new(Serial8250::new(Some(console_sink.clone())));
            let mut pio_bus = MmioBus::new_pio();
            pio_bus.add(COM1_BASE, COM1_SIZE, serial.clone());

            let mut mmio_bus = MmioBus::new();
            let mut slot = 0u64;
            let mut next_slot = || {
                let base = boot::VIRTIO_MMIO_BASE + slot * boot::VIRTIO_MMIO_STRIDE;
                let irq = boot::VIRTIO_MMIO_IRQ_BASE + slot as u32;
                slot += 1;
                (base, irq)
            };

            for (idx, disk) in config.disks.iter().enumerate() {
                let file = OpenOptions::new()
                    .read(true)
                    .write(!disk.read_only)
                    .open(&disk.path)
                    .map_err(|e| VzError::new(format!("open disk '{}': {e}", disk.path)))?;
                let id = format!("hanzo-blk{idx}");
                let backend = BlockBackend::from_file(file, disk.read_only, &id)
                    .map_err(|e| VzError::new(format!("stat disk '{}': {e}", disk.path)))?;
                let (base, irq) = next_slot();
                mmio_bus.add(
                    base,
                    boot::VIRTIO_MMIO_STRIDE,
                    Arc::new(VirtioMmioDevice::new(
                        Arc::new(backend),
                        ram_arc.clone(),
                        irq,
                        Some(irq_cb.clone()),
                    )),
                );
            }

            let (con_base, con_irq) = next_slot();
            mmio_bus.add(
                con_base,
                boot::VIRTIO_MMIO_STRIDE,
                Arc::new(VirtioMmioDevice::new(
                    Arc::new(ConsoleBackend::new(Some(console_sink))),
                    ram_arc.clone(),
                    con_irq,
                    Some(irq_cb.clone()),
                )),
            );

            if config.has_entropy {
                let (rng_base, rng_irq) = next_slot();
                mmio_bus.add(
                    rng_base,
                    boot::VIRTIO_MMIO_STRIDE,
                    Arc::new(VirtioMmioDevice::new(
                        Arc::new(EntropyBackend::new()),
                        ram_arc.clone(),
                        rng_irq,
                        Some(irq_cb),
                    )),
                );
            }

            Ok(Self {
                partition,
                cpu_count,
                entry_addr,
                mmio_bus: Arc::new(mmio_bus),
                pio_bus: Arc::new(pio_bus),
                serial,
                _ram: ram_arc,
                running: Arc::new(AtomicBool::new(false)),
                pause_gate: Arc::new(PauseGate::new()),
                vcpus: Vec::new(),
                vps_created: 0,
                low_end,
                high_len,
            })
        }

        fn setup_partition(
            partition: PartitionHandle,
            cpu_count: u32,
            nested_virt: bool,
        ) -> Result<()> {
            let hr = unsafe {
                WHvSetPartitionProperty(
                    partition.0,
                    WHV_PARTITION_PROPERTY_CODE::ProcessorCount,
                    (&raw const cpu_count).cast::<c_void>(),
                    std::mem::size_of::<u32>() as u32,
                )
            };
            if !succeeded(hr) {
                return Err(hr_err("WHvSetPartitionProperty(ProcessorCount)", hr));
            }

            let exits = WHV_EXTENDED_VM_EXIT_CPUID | WHV_EXTENDED_VM_EXIT_MSR;
            let hr = unsafe {
                WHvSetPartitionProperty(
                    partition.0,
                    WHV_PARTITION_PROPERTY_CODE::ExtendedVmExits,
                    (&raw const exits).cast::<c_void>(),
                    std::mem::size_of::<u64>() as u32,
                )
            };
            if !succeeded(hr) {
                return Err(hr_err("WHvSetPartitionProperty(ExtendedVmExits)", hr));
            }

            let lapic = WHV_X64_LOCAL_APIC_EMULATION_MODE::XApic as u32;
            let _ = unsafe {
                WHvSetPartitionProperty(
                    partition.0,
                    WHV_PARTITION_PROPERTY_CODE::LocalApicEmulationMode,
                    (&raw const lapic).cast::<c_void>(),
                    std::mem::size_of::<u32>() as u32,
                )
            };

            if nested_virt {
                let enabled: BOOL = 1;
                let _ = unsafe {
                    WHvSetPartitionProperty(
                        partition.0,
                        WHV_PARTITION_PROPERTY_CODE::NestedVirtualization,
                        (&raw const enabled).cast::<c_void>(),
                        std::mem::size_of::<BOOL>() as u32,
                    )
                };
            }

            let hr = unsafe { WHvSetupPartition(partition.0) };
            if !succeeded(hr) {
                return Err(hr_err("WHvSetupPartition", hr));
            }
            Ok(())
        }

        fn init_vcpu_regs(partition: PartitionHandle, vp_index: u32, entry_addr: u64) -> Result<()> {
            let cs = boot::segment(1);
            let ds = boot::segment(2);
            let tr = boot::segment(3);
            let gdtr = WHV_X64_TABLE_REGISTER {
                pad: [0; 3],
                limit: (boot::GDT.len() * 8 - 1) as u16,
                base: boot::GDT_ADDR,
            };
            let idtr = WHV_X64_TABLE_REGISTER {
                pad: [0; 3],
                limit: 0,
                base: boot::IDT_ADDR,
            };
            let names = [
                WHV_REGISTER_NAME::Cs,
                WHV_REGISTER_NAME::Ds,
                WHV_REGISTER_NAME::Es,
                WHV_REGISTER_NAME::Fs,
                WHV_REGISTER_NAME::Gs,
                WHV_REGISTER_NAME::Ss,
                WHV_REGISTER_NAME::Tr,
                WHV_REGISTER_NAME::Gdtr,
                WHV_REGISTER_NAME::Idtr,
                WHV_REGISTER_NAME::Cr0,
                WHV_REGISTER_NAME::Cr3,
                WHV_REGISTER_NAME::Cr4,
                WHV_REGISTER_NAME::Efer,
                WHV_REGISTER_NAME::Rip,
                WHV_REGISTER_NAME::Rsp,
                WHV_REGISTER_NAME::Rsi,
                WHV_REGISTER_NAME::Rflags,
            ];
            let values = [
                WHV_REGISTER_VALUE::segment(cs),
                WHV_REGISTER_VALUE::segment(ds),
                WHV_REGISTER_VALUE::segment(ds),
                WHV_REGISTER_VALUE::segment(ds),
                WHV_REGISTER_VALUE::segment(ds),
                WHV_REGISTER_VALUE::segment(ds),
                WHV_REGISTER_VALUE::segment(tr),
                WHV_REGISTER_VALUE::table(gdtr),
                WHV_REGISTER_VALUE::table(idtr),
                WHV_REGISTER_VALUE::u64(boot::CR0_PE | boot::CR0_PG),
                WHV_REGISTER_VALUE::u64(boot::PML4_ADDR),
                WHV_REGISTER_VALUE::u64(boot::CR4_PAE),
                WHV_REGISTER_VALUE::u64(boot::EFER_LME | boot::EFER_LMA),
                WHV_REGISTER_VALUE::u64(entry_addr),
                WHV_REGISTER_VALUE::u64(boot::STACK),
                WHV_REGISTER_VALUE::u64(boot::ZERO_PAGE),
                WHV_REGISTER_VALUE::u64(0x2),
            ];
            let hr = unsafe {
                WHvSetVirtualProcessorRegisters(
                    partition.0,
                    vp_index,
                    names.as_ptr(),
                    names.len() as u32,
                    values.as_ptr(),
                )
            };
            if !succeeded(hr) {
                return Err(hr_err("WHvSetVirtualProcessorRegisters", hr));
            }
            Ok(())
        }

        pub fn start(&mut self) -> Result<()> {
            if self.running.load(Ordering::Acquire) {
                return Ok(());
            }
            for vp in 0..self.cpu_count {
                let hr = unsafe { WHvCreateVirtualProcessor(self.partition.0, vp, 0) };
                if !succeeded(hr) {
                    return Err(hr_err("WHvCreateVirtualProcessor", hr));
                }
                self.vps_created += 1;
                if vp == 0 {
                    Self::init_vcpu_regs(self.partition, vp, self.entry_addr)?;
                }
            }

            self.running.store(true, Ordering::Release);
            for vp in 0..self.cpu_count {
                let partition = self.partition;
                let running = self.running.clone();
                let pause_gate = self.pause_gate.clone();
                let mmio_bus = self.mmio_bus.clone();
                let pio_bus = self.pio_bus.clone();
                let serial = self.serial.clone();
                let handle = std::thread::Builder::new()
                    .name(format!("hanzo-whpx-vcpu-{vp}"))
                    .spawn(move || {
                        run_vcpu_loop(partition, vp, running, pause_gate, mmio_bus, pio_bus, serial)
                    })
                    .map_err(|e| VzError::new(format!("spawn vCPU {vp} thread: {e}")))?;
                self.vcpus.push(handle);
            }
            Ok(())
        }

        pub fn pause(&mut self) -> Result<()> {
            self.pause_gate.set_paused(true);
            for vp in 0..self.vps_created {
                unsafe {
                    let _ = WHvCancelRunVirtualProcessor(self.partition.0, vp, 0);
                }
            }
            Ok(())
        }

        pub fn resume(&mut self) -> Result<()> {
            self.pause_gate.set_paused(false);
            Ok(())
        }

        pub fn stop(&mut self) {
            self.running.store(false, Ordering::Release);
            self.pause_gate.set_paused(false);
            for vp in 0..self.vps_created {
                unsafe {
                    let _ = WHvCancelRunVirtualProcessor(self.partition.0, vp, 0);
                }
            }
            for handle in self.vcpus.drain(..) {
                let _ = handle.join();
            }
        }

        pub fn running_flag(&self) -> Arc<AtomicBool> {
            self.running.clone()
        }
    }

    impl Drop for WhpxVm {
        fn drop(&mut self) {
            self.stop();
            for vp in 0..self.vps_created {
                unsafe {
                    let _ = WHvDeleteVirtualProcessor(self.partition.0, vp);
                }
            }
            unsafe {
                let _ = WHvUnmapGpaRange(self.partition.0, 0, self.low_end);
                if self.high_len > 0 {
                    let _ = WHvUnmapGpaRange(self.partition.0, boot::HIGH_RAM_START, self.high_len);
                }
                let _ = WHvDeletePartition(self.partition.0);
            }
        }
    }

    fn set_reg(part: PartitionHandle, vp: u32, name: WHV_REGISTER_NAME, val: u64) {
        let rv = WHV_REGISTER_VALUE::u64(val);
        unsafe {
            let _ = WHvSetVirtualProcessorRegisters(part.0, vp, &name, 1, &rv);
        }
    }

    fn run_vcpu_loop(
        partition: PartitionHandle,
        vp_index: u32,
        running: Arc<AtomicBool>,
        pause_gate: Arc<PauseGate>,
        mmio_bus: Arc<MmioBus>,
        pio_bus: Arc<MmioBus>,
        serial: Arc<Serial8250>,
    ) {
        let mut exit = WHV_RUN_VP_EXIT_CONTEXT::default();
        while running.load(Ordering::Acquire) {
            pause_gate.wait_while_paused(&running);
            if !running.load(Ordering::Acquire) {
                break;
            }
            let hr = unsafe {
                WHvRunVirtualProcessor(
                    partition.0,
                    vp_index,
                    (&raw mut exit).cast::<c_void>(),
                    std::mem::size_of::<WHV_RUN_VP_EXIT_CONTEXT>() as u32,
                )
            };
            if !succeeded(hr) {
                running.store(false, Ordering::Release);
                break;
            }

            let next_rip = exit
                .vp_context
                .rip
                .wrapping_add(exit.vp_context.instruction_length() as u64);

            match exit.exit_reason {
                WHV_RUN_VP_EXIT_REASON::X64IoPortAccess => {
                    let io = unsafe { exit.u.io_port };
                    let size = io.access_size().clamp(1, 8);
                    let mut buf = [0u8; 8];
                    if io.is_write() {
                        buf.copy_from_slice(&io.rax.to_le_bytes());
                        pio_bus.handle_write(io.port_number as u64, &buf[..size]);
                        if serial.irq_pending() {
                            let intr = WHV_INTERRUPT_CONTROL::fixed((COM1_IRQ + 32) as u8, 0);
                            unsafe {
                                let _ = WHvRequestInterrupt(
                                    partition.0,
                                    &intr,
                                    std::mem::size_of::<WHV_INTERRUPT_CONTROL>() as u32,
                                );
                            }
                        }
                    } else {
                        pio_bus.handle_read(io.port_number as u64, &mut buf[..size]);
                        let mask = if size == 8 {
                            u64::MAX
                        } else {
                            (1u64 << (size * 8)) - 1
                        };
                        let rax = (io.rax & !mask) | u64::from_le_bytes(buf);
                        set_reg(partition, vp_index, WHV_REGISTER_NAME::Rax, rax);
                    }
                    set_reg(partition, vp_index, WHV_REGISTER_NAME::Rip, next_rip);
                }
                WHV_RUN_VP_EXIT_REASON::MemoryAccess => {
                    let mem = unsafe { exit.u.memory_access };
                    let mut buf = [0u8; 8];
                    if mem.access_type() == WHV_MEMORY_ACCESS_TYPE_WRITE {
                        let mut val = WHV_REGISTER_VALUE::default();
                        let rax_name = WHV_REGISTER_NAME::Rax;
                        unsafe {
                            let _ = WHvGetVirtualProcessorRegisters(
                                partition.0,
                                vp_index,
                                &rax_name,
                                1,
                                &mut val,
                            );
                            buf.copy_from_slice(&val.reg64.to_le_bytes());
                        }
                        mmio_bus.handle_write(mem.gpa, &buf[..4]);
                    } else if mem.access_type() == WHV_MEMORY_ACCESS_TYPE_READ {
                        mmio_bus.handle_read(mem.gpa, &mut buf[..4]);
                        set_reg(
                            partition,
                            vp_index,
                            WHV_REGISTER_NAME::Rax,
                            u64::from_le_bytes(buf),
                        );
                    }
                    set_reg(partition, vp_index, WHV_REGISTER_NAME::Rip, next_rip);
                }
                WHV_RUN_VP_EXIT_REASON::X64Cpuid => {
                    let cpuid = unsafe { exit.u.cpuid_access };
                    let names = [
                        WHV_REGISTER_NAME::Rax,
                        WHV_REGISTER_NAME::Rbx,
                        WHV_REGISTER_NAME::Rcx,
                        WHV_REGISTER_NAME::Rdx,
                        WHV_REGISTER_NAME::Rip,
                    ];
                    let values = [
                        WHV_REGISTER_VALUE::u64(cpuid.default_result_rax),
                        WHV_REGISTER_VALUE::u64(cpuid.default_result_rbx),
                        WHV_REGISTER_VALUE::u64(cpuid.default_result_rcx),
                        WHV_REGISTER_VALUE::u64(cpuid.default_result_rdx),
                        WHV_REGISTER_VALUE::u64(next_rip),
                    ];
                    unsafe {
                        let _ = WHvSetVirtualProcessorRegisters(
                            partition.0,
                            vp_index,
                            names.as_ptr(),
                            names.len() as u32,
                            values.as_ptr(),
                        );
                    }
                }
                WHV_RUN_VP_EXIT_REASON::X64MsrAccess => {
                    let msr = unsafe { exit.u.msr_access };
                    if !msr.is_write() {
                        set_reg(partition, vp_index, WHV_REGISTER_NAME::Rax, 0);
                        set_reg(partition, vp_index, WHV_REGISTER_NAME::Rdx, 0);
                    }
                    set_reg(partition, vp_index, WHV_REGISTER_NAME::Rip, next_rip);
                }
                WHV_RUN_VP_EXIT_REASON::X64Halt => {
                    if !running.load(Ordering::Acquire) {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                WHV_RUN_VP_EXIT_REASON::Canceled => {
                    continue;
                }
                WHV_RUN_VP_EXIT_REASON::UnrecoverableException
                | WHV_RUN_VP_EXIT_REASON::InvalidVpRegisterValue
                | WHV_RUN_VP_EXIT_REASON::UnsupportedFeature => {
                    running.store(false, Ordering::Release);
                    break;
                }
                _ => {
                    set_reg(partition, vp_index, WHV_REGISTER_NAME::Rip, next_rip);
                }
            }
        }
    }
}

#[cfg(target_os = "windows")]
pub use imp::WhpxVm;
