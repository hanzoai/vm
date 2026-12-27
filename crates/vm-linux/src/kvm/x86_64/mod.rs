//! x86_64 machine: in-kernel LAPIC/IOAPIC/PIT, 8250 console at 0x3f8,
//! virtio-mmio devices named on the kernel command line, CPUs and interrupt
//! routing in an MP table, and ACPI for power-off and reset. Supports both
//! `vmlinux` ELF64 and compressed `bzImage` entered in 64-bit long mode
//! through the Linux boot protocol.

mod acpi;
mod boot;
mod bzimage;
mod cpu;
mod legacy;
mod mptable;
mod snapshot;

pub type ArchSnapshot = snapshot::X86Snapshot;
pub type VcpuSnapshot = snapshot::X86VcpuSnapshot;

use std::fs::File;
use std::io::Read;
use std::os::fd::RawFd;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use kvm_ioctls::{Kvm, VcpuFd, VmFd};
use linux_loader::loader::{elf::Elf, KernelLoader};
use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

use super::devices::MmioBus;
use super::layout::VIRTIO_MMIO_SIZE;
use super::VmCreateConfig;
use crate::error::VzError;

/// Kernel console device name (8250 UART at 0x3f8).
pub const CONSOLE_DEVICE: &str = "ttyS0";

/// RAM above this address moves above 4 GiB, leaving the 32-bit MMIO hole.
pub const MMIO_HOLE_START: u64 = 0xC000_0000;
pub const HIGH_RAM_START: u64 = 1 << 32;

pub const VIRTIO_MMIO_BASE: u64 = 0xD000_0000;

/// Legacy IOAPIC pins free for `virtio_mmio.device` under ACPI MADT:
/// all ISA IRQs 1..15 except 2 (PIT/cascade), 4 (COM1), and 9 (ACPI SCI).
const VIRTIO_IRQS: [u32; 12] = [5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 3, 1];
pub const VIRTIO_MAX: u32 = VIRTIO_IRQS.len() as u32;

/// `COMMAND_LINE_SIZE` on x86, terminator included.
const CMDLINE_MAX: usize = 2048;

/// Machine handles retained for live snapshot/restore.
pub struct Platform {
    uart: Arc<Mutex<legacy::Uart>>,
}

/// Guest RAM: below the MMIO hole, and the rest from 4 GiB.
pub fn ram_regions(memory_bytes: u64) -> Vec<(GuestAddress, usize)> {
    let low = memory_bytes.min(MMIO_HOLE_START);
    let mut regions = vec![(GuestAddress(0), low as usize)];
    if memory_bytes > low {
        regions.push((GuestAddress(HIGH_RAM_START), (memory_bytes - low) as usize));
    }
    regions
}

/// Base address and IOAPIC pin of virtio-mmio device `i`.
pub fn virtio_slot(i: u32) -> (u64, u32) {
    (
        VIRTIO_MMIO_BASE + i as u64 * VIRTIO_MMIO_SIZE,
        VIRTIO_IRQS[i as usize],
    )
}

/// The in-kernel LAPICs, IOAPIC, PIC and PIT. Must precede the vCPUs.
pub fn create_irqchip(vm_fd: &VmFd) -> Result<(), VzError> {
    vm_fd
        .set_tss_address(0xfffb_d000)
        .map_err(|e| VzError::new(format!("KVM_SET_TSS_ADDR: {e}")))?;
    vm_fd
        .set_identity_map_address(0xfffb_c000)
        .map_err(|e| VzError::new(format!("KVM_SET_IDENTITY_MAP_ADDR: {e}")))?;
    vm_fd
        .create_irq_chip()
        .map_err(|e| VzError::new(format!("KVM_CREATE_IRQCHIP: {e}")))?;
    let pit = kvm_bindings::kvm_pit_config {
        flags: kvm_bindings::KVM_PIT_SPEAKER_DUMMY,
        ..Default::default()
    };
    vm_fd
        .create_pit2(pit)
        .map_err(|e| VzError::new(format!("KVM_CREATE_PIT2: {e}")))
}

pub fn add_devices(
    vm_fd: &Arc<VmFd>,
    _mmio: &mut MmioBus,
    pio: &mut MmioBus,
    serial_write_fd: Option<RawFd>,
    serial_read_fd: Option<RawFd>,
    running: &Arc<AtomicBool>,
) -> Platform {
    let uart = Arc::new(Mutex::new(legacy::Uart::new(
        serial_write_fd,
        serial_read_fd,
        vm_fd.clone(),
    )));
    pio.add(legacy::COM1, 8, Box::new(uart.clone()));
    pio.add(
        acpi::PM_BASE,
        acpi::PM_LEN,
        Box::new(legacy::PowerPorts::new(running.clone())),
    );
    pio.add(
        legacy::I8042_COMMAND,
        1,
        Box::new(legacy::PowerPorts::new(running.clone())),
    );
    Platform { uart }
}

/// Load the kernel and initrd, write the boot tables, set up the vCPUs.
pub fn boot(
    kvm: &Kvm,
    _vm_fd: &VmFd,
    mem: &GuestMemoryMmap,
    vcpus: &[VcpuFd],
    config: &VmCreateConfig,
    virtio_count: u32,
    _platform: &mut Platform,
) -> Result<(), VzError> {
    let kernel_map = super::MmapFile::open(&config.kernel_path)
        .map_err(|e| VzError::new(format!("failed to open kernel: {}", e)))?;
    let low_end = config.memory_bytes.min(MMIO_HOLE_START);

    let (entry_addr, kernel_end, initrd_ceiling, bz_header) =
        if bzimage::is_bzimage(kernel_map.as_slice()) {
            let loaded = bzimage::load_bzimage(kernel_map.as_slice(), low_end, |gpa, slice| {
                mem.write_slice(slice, GuestAddress(gpa))
                    .map_err(|e| format!("failed to write bzImage at {gpa:#x}: {e}"))
            })
            .map_err(VzError::new)?;
            (
                loaded.entry_addr,
                loaded.end_addr,
                low_end.min(loaded.initrd_addr_max.saturating_add(1)),
                Some(loaded.header),
            )
        } else {
            let mut kernel_cursor = std::io::Cursor::new(kernel_map.as_slice());
            let kernel = Elf::load(
                mem,
                None,
                &mut kernel_cursor,
                Some(GuestAddress(boot::HIMEM_START)),
            )
            .map_err(|e| {
                VzError::new(format!(
                    "failed to load kernel (vmlinux ELF or bzImage): {}",
                    e
                ))
            })?;
            (kernel.kernel_load.0, kernel.kernel_end, low_end, None)
        };

    let mut initrd = None;
    if let Some(ref initrd_path) = config.initrd_path {
        let mut data = Vec::new();
        File::open(initrd_path)
            .and_then(|mut f| f.read_to_end(&mut data))
            .map_err(|e| VzError::new(format!("failed to read initrd: {}", e)))?;
        let addr = initrd_ceiling.saturating_sub(data.len() as u64) & !0xfff;
        if addr < kernel_end {
            return Err(VzError::new("initrd does not fit in guest memory"));
        }
        mem.write_slice(&data, GuestAddress(addr))
            .map_err(|e| VzError::new(format!("failed to write initrd: {}", e)))?;
        initrd = Some((addr, data.len() as u64));
    }

    let cmdline = command_line(&config.command_line, virtio_count, initrd.is_some())?;
    mem.write_slice(cmdline.as_bytes(), GuestAddress(boot::CMDLINE_ADDR))
        .and_then(|_| {
            mem.write_slice(
                &[0],
                GuestAddress(boot::CMDLINE_ADDR + cmdline.len() as u64),
            )
        })
        .map_err(|e| VzError::new(format!("failed to write command line: {}", e)))?;

    let params = boot::boot_params_with_bzimage(
        config.memory_bytes,
        cmdline.len(),
        initrd,
        acpi::RSDP_ADDR,
        bz_header.as_ref(),
    );
    boot::write_boot_params(mem, &params)?;
    boot::write_page_tables(mem)?;
    boot::write_gdt(mem)?;

    let cpus = vcpus.len();
    let mp = mptable::mptable(mptable::MPTABLE_ADDR, cpus);
    mem.write_slice(&mp, GuestAddress(mptable::MPTABLE_ADDR))
        .map_err(|e| VzError::new(format!("failed to write MP table: {e}")))?;
    let tables = acpi::tables(acpi::RSDP_ADDR, cpus);
    mem.write_slice(&tables, GuestAddress(acpi::RSDP_ADDR))
        .map_err(|e| VzError::new(format!("failed to write ACPI tables: {e}")))?;

    let supported = kvm
        .get_supported_cpuid(kvm_bindings::KVM_MAX_CPUID_ENTRIES)
        .map_err(|e| VzError::new(format!("KVM_GET_SUPPORTED_CPUID: {e}")))?;
    for (id, vcpu) in vcpus.iter().enumerate() {
        cpu::configure(vcpu, &supported, id, cpus, config.nested_virt)?;
    }
    if let Some(bsp) = vcpus.first() {
        cpu::enter_long_mode(bsp, entry_addr)?;
    }
    Ok(())
}

pub fn save_vcpu(kvm: &Kvm, vcpu: &VcpuFd) -> Result<VcpuSnapshot, VzError> {
    snapshot::save_vcpu(kvm, vcpu)
}

pub fn save_arch(
    vm_fd: &VmFd,
    platform: &Platform,
    vcpus: Vec<VcpuSnapshot>,
) -> Result<ArchSnapshot, VzError> {
    let vm = snapshot::save_vm(vm_fd, &platform.uart)?;
    Ok(snapshot::X86Snapshot { vm, vcpus })
}

pub fn restore(
    kvm: &Kvm,
    vm_fd: &VmFd,
    vcpus: &[VcpuFd],
    nested_virt: bool,
    snap: &ArchSnapshot,
    platform: &mut Platform,
) -> Result<(), VzError> {
    snapshot::restore_vm_and_vcpus(kvm, vm_fd, vcpus, nested_virt, snap, &platform.uart)
}

/// The command line the guest is handed, with each virtio-mmio device named
/// on it: x86 has no device tree to describe them in.
fn command_line(base: &str, virtio_count: u32, has_initrd: bool) -> Result<String, VzError> {
    let mut cmdline = base.to_string();
    cmdline.push_str(
        " pci=off no_timer_check tsc=reliable clocksource=kvm-clock \
         i8042.noaux i8042.nomux i8042.nopnp i8042.dumbkbd reboot=k panic=1",
    );
    let has_console = base.split_whitespace().any(|w| w.starts_with("console="));
    cmdline.push_str(if has_console {
        " 8250.nr_uarts=1"
    } else {
        " 8250.nr_uarts=0"
    });
    if !has_initrd {
        cmdline.push_str(" noinitrd");
    }
    for i in 0..virtio_count {
        let (addr, irq) = virtio_slot(i);
        cmdline.push_str(&format!(
            " virtio_mmio.device={}@{:#x}:{}",
            VIRTIO_MMIO_SIZE, addr, irq
        ));
    }
    if cmdline.len() >= CMDLINE_MAX {
        return Err(VzError::new(format!(
            "kernel command line is {} bytes, x86 takes at most {}",
            cmdline.len(),
            CMDLINE_MAX - 1
        )));
    }
    Ok(cmdline)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ram_splits_around_the_mmio_hole() {
        assert_eq!(ram_regions(1 << 30), vec![(GuestAddress(0), 1 << 30)]);
        let big = 18u64 << 30;
        assert_eq!(
            ram_regions(big),
            vec![
                (GuestAddress(0), MMIO_HOLE_START as usize),
                (
                    GuestAddress(HIGH_RAM_START),
                    (big - MMIO_HOLE_START) as usize
                ),
            ]
        );
    }

    #[test]
    fn virtio_slots_avoid_the_sci_and_stay_in_the_hole() {
        let (last_base, _) = virtio_slot(VIRTIO_MAX - 1);
        assert!(last_base + VIRTIO_MMIO_SIZE <= 0xFEC0_0000);
        for i in 0..VIRTIO_MAX {
            let (_, irq) = virtio_slot(i);
            assert!((1..16).contains(&irq) && irq != 2 && irq != 4 && irq != acpi::SCI_IRQ);
        }
    }

    #[test]
    fn command_line_names_every_device() {
        let line = command_line("console=ttyS0", 2, false).unwrap();
        assert!(line.starts_with("console=ttyS0 pci=off no_timer_check "));
        assert!(line.contains(" 8250.nr_uarts=1"));
        assert!(line.contains(" noinitrd"));
        assert!(line
            .ends_with("virtio_mmio.device=512@0xd0000000:5 virtio_mmio.device=512@0xd0000200:6"));
        let headless = command_line("root=/dev/vda", 1, true).unwrap();
        assert!(headless.contains(" 8250.nr_uarts=0"));
        assert!(!headless.contains("noinitrd"));
        assert!(command_line(&"x".repeat(CMDLINE_MAX), 0, false).is_err());
    }
}
