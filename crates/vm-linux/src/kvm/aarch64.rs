//! aarch64 machine: GIC-v3, PL011 console, PL031 clock, virtio-mmio devices
//! described in a device tree, PE `Image` kernel.

use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use kvm_bindings::{
    kvm_device_type_KVM_DEV_TYPE_ARM_VGIC_V3, kvm_mp_state, KVM_DEV_ARM_VGIC_GRP_ADDR,
    KVM_DEV_ARM_VGIC_GRP_CPU_SYSREGS, KVM_DEV_ARM_VGIC_GRP_CTRL, KVM_DEV_ARM_VGIC_GRP_DIST_REGS,
    KVM_DEV_ARM_VGIC_GRP_REDIST_REGS, KVM_REG_SIZE_MASK, KVM_REG_SIZE_SHIFT,
};
use kvm_ioctls::{DeviceFd, Kvm, VcpuFd, VmFd};
use linux_loader::loader::{pe::PE, KernelLoader};
use serde::{Deserialize, Serialize};
use vm_memory::{Address, Bytes, GuestAddress, GuestMemoryMmap};

use super::devices::{MmioBus, MmioDevice};
use super::VmCreateConfig;
use crate::error::VzError;

/// Kernel console device name (PL011 UART).
pub const CONSOLE_DEVICE: &str = "ttyAMA0";

// Below DRAM_BASE is MMIO space for devices.
// DRAM starts at 1 GiB and extends for the configured memory size.
pub const DRAM_BASE: u64 = 0x4000_0000; // 1 GiB

// GIC v3
pub const GIC_DIST_BASE: u64 = 0x0800_0000;
pub const GIC_DIST_SIZE: u64 = 0x1_0000;
pub const GIC_REDIST_BASE: u64 = 0x080A_0000;
pub const GIC_REDIST_SIZE_PER_CPU: u64 = 0x2_0000;

// PL011 UART
pub const UART_BASE: u64 = 0x0900_0000;
pub const UART_SIZE: u64 = 0x1000;
pub const UART_SPI: u32 = 1;

// PL031 RTC - provides wall clock at boot so guests start with correct time
// (required for TLS cert validation; without it the guest clock sits at Unix epoch).
pub const RTC_BASE: u64 = 0x0901_0000;
pub const RTC_SIZE: u64 = 0x1000;

// Virtio MMIO devices
pub const VIRTIO_MMIO_BASE: u64 = 0x0a00_0000;
use super::layout::VIRTIO_MMIO_SIZE;
pub const VIRTIO_MMIO_GAP: u64 = 0x200;
pub const VIRTIO_SPI_BASE: u32 = 16;
/// The GIC is configured with 128 interrupts: 32 private, 96 shared.
pub const VIRTIO_MAX: u32 = 96 - VIRTIO_SPI_BASE;

// IRQ helpers
pub const SPI_OFFSET: u32 = 32;

// KVM ARM IRQ encoding for KVM_IRQ_LINE:
//   bits[24..27] = type (0=CPU/SGI, 1=SPI, 2=PPI)
//   bits[0..9]   = intid (for SPI: SPI_number + 32)
const KVM_ARM_IRQ_TYPE_SPI: u32 = 1 << 24;

pub const fn spi_to_irq(spi: u32) -> u32 {
    KVM_ARM_IRQ_TYPE_SPI | (spi + SPI_OFFSET)
}

// FDT is placed at the top of RAM, page-aligned.
pub const FDT_MAX_SIZE: u64 = 0x20_0000;

// KVM register encoding for aarch64
pub const fn arm64_core_reg(offset_bytes: u64) -> u64 {
    0x6030_0000_0010_0000u64 | (offset_bytes / 4)
}

pub const REG_X0: u64 = arm64_core_reg(0);
pub const REG_PC: u64 = arm64_core_reg(256);
pub const REG_PSTATE: u64 = arm64_core_reg(264);

/// EL1h with DAIF masked
pub const PSTATE_FAULT_BITS_64: u64 = 0x3c5;

pub const KVM_ARM_VCPU_PSCI_0_2: u32 = 2;
pub const KVM_ARM_VCPU_POWER_OFF: u32 = 0;

/// What the machine keeps alive for as long as it runs.
pub struct Platform {
    gic: Option<DeviceFd>,
    pl011: Arc<Mutex<Pl011>>,
    pl031: Arc<Mutex<Pl031>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pl011Snapshot {
    pub lcr: u32,
    pub cr: u32,
    pub imsc: u32,
    pub ibrd: u32,
    pub fbrd: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pl031Snapshot {
    pub mr: u32,
    pub cr: u32,
    pub imsc: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VcpuSnapshot {
    pub mp_state: u32,
    pub mpidr: u64,
    pub regs: Vec<(u64, Vec<u8>)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GicV3Snapshot {
    pub dist_u32: Vec<(u32, u32)>,
    pub dist_irouter: Vec<(u32, u64)>,
    pub dist_ctlr: u32,
    pub redist_u32: Vec<(u64, Vec<(u32, u32)>)>,
    pub redist_u64: Vec<(u64, Vec<(u32, u64)>)>,
    pub cpu_sysregs: Vec<(u64, Vec<(u32, u64)>)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchSnapshot {
    pub gic: GicV3Snapshot,
    pub pl011: Pl011Snapshot,
    pub pl031: Pl031Snapshot,
    pub vcpus: Vec<VcpuSnapshot>,
}

/// Guest RAM: one region at `DRAM_BASE`.
pub fn ram_regions(memory_bytes: u64) -> Vec<(GuestAddress, usize)> {
    vec![(GuestAddress(DRAM_BASE), memory_bytes as usize)]
}

/// Base address and `KVM_IRQ_LINE` number of virtio-mmio device `i`.
pub fn virtio_slot(i: u32) -> (u64, u32) {
    (
        VIRTIO_MMIO_BASE + i as u64 * VIRTIO_MMIO_GAP,
        spi_to_irq(VIRTIO_SPI_BASE + i),
    )
}

/// The GIC is created after the vCPUs, in [`boot`].
pub fn create_irqchip(_vm_fd: &VmFd) -> Result<(), VzError> {
    Ok(())
}

pub fn add_devices(
    _vm_fd: &Arc<VmFd>,
    mmio: &mut MmioBus,
    _pio: &mut MmioBus,
    serial_write_fd: Option<RawFd>,
    serial_read_fd: Option<RawFd>,
    _running: &Arc<AtomicBool>,
) -> Platform {
    let pl011 = Arc::new(Mutex::new(Pl011::new(serial_write_fd, serial_read_fd)));
    let pl031 = Arc::new(Mutex::new(Pl031::new()));
    mmio.add(UART_BASE, UART_SIZE, Box::new(pl011.clone()));
    // PL031 RTC - needed so the guest boots with the host wall clock
    // (otherwise TLS certs are "not yet valid" since 1970-01-01).
    mmio.add(RTC_BASE, RTC_SIZE, Box::new(pl031.clone()));
    Platform {
        gic: None,
        pl011,
        pl031,
    }
}

/// Load the kernel and initrd, create the GIC, point the boot vCPU at the
/// kernel with the device tree in x0.
pub fn boot(
    _kvm: &Kvm,
    vm_fd: &VmFd,
    mem: &GuestMemoryMmap,
    vcpus: &[VcpuFd],
    config: &VmCreateConfig,
    virtio_count: u32,
    platform: &mut Platform,
) -> Result<(), VzError> {
    let kernel_map = super::MmapFile::open(&config.kernel_path)
        .map_err(|e| VzError::new(format!("failed to open kernel: {}", e)))?;
    let mut kernel_cursor = std::io::Cursor::new(kernel_map.as_slice());
    // kernel_offset must be 2MB-aligned. The PE loader adds text_offset
    // from the image header internally, so pass DRAM_BASE (1 GiB aligned).
    let kernel_result = PE::load(mem, Some(GuestAddress(DRAM_BASE)), &mut kernel_cursor, None)
        .map_err(|e| VzError::new(format!("failed to load kernel: {}", e)))?;
    let entry_addr = kernel_result.kernel_load.raw_value();

    let mut initrd_addr: Option<u64> = None;
    let mut initrd_size: u64 = 0;
    if let Some(ref initrd_path) = config.initrd_path {
        let mut initrd_data = Vec::new();
        File::open(initrd_path)
            .and_then(|mut f| f.read_to_end(&mut initrd_data))
            .map_err(|e| VzError::new(format!("failed to read initrd: {}", e)))?;
        // Place after FDT reservation, page-aligned
        let load_addr = DRAM_BASE + config.memory_bytes
            - FDT_MAX_SIZE
            - ((initrd_data.len() as u64 + 0xFFF) & !0xFFF);
        mem.write_slice(&initrd_data, GuestAddress(load_addr))
            .map_err(|e| VzError::new(format!("failed to write initrd: {}", e)))?;
        initrd_addr = Some(load_addr);
        initrd_size = initrd_data.len() as u64;
    }

    let gic = create_gic(vm_fd, vcpus.len() as u64)?;
    for (i, vcpu) in vcpus.iter().enumerate() {
        init_vcpu(vm_fd, vcpu, i, entry_addr)?;
    }

    let fdt_data = generate_fdt(
        vcpus.len(),
        config.memory_bytes,
        &config.command_line,
        initrd_addr,
        initrd_size,
        virtio_count,
    )?;
    let fdt_addr = DRAM_BASE + config.memory_bytes - FDT_MAX_SIZE;
    mem.write_slice(&fdt_data, GuestAddress(fdt_addr))
        .map_err(|e| VzError::new(format!("failed to write FDT: {}", e)))?;
    if let Some(vcpu) = vcpus.first() {
        set_reg(vcpu, REG_X0, fdt_addr)?;
    }
    platform.gic = Some(gic);
    Ok(())
}

const REG_MPIDR_EL1: u64 = 0x6030_0000_0013_c005;
const REG_CNTV_CVAL_EL0: u64 = 0x6030_0000_0013_df02;
const REG_CNTV_CTL_EL0: u64 = 0x6030_0000_0013_df01;
const GIC_NR_IRQS: u32 = 128;

const fn arm64_sysreg(op0: u32, op1: u32, crn: u32, crm: u32, op2: u32) -> u32 {
    (op0 << 14) | (op1 << 11) | (crn << 7) | (crm << 3) | op2
}

const GIC_CPU_SYSREGS: [u32; 9] = [
    arm64_sysreg(3, 0, 12, 12, 5), // ICC_SRE_EL1
    arm64_sysreg(3, 0, 4, 6, 0),   // ICC_PMR_EL1
    arm64_sysreg(3, 0, 12, 8, 3),  // ICC_BPR0_EL1
    arm64_sysreg(3, 0, 12, 12, 3), // ICC_BPR1_EL1
    arm64_sysreg(3, 0, 12, 12, 4), // ICC_CTLR_EL1
    arm64_sysreg(3, 0, 12, 12, 6), // ICC_IGRPEN0_EL1
    arm64_sysreg(3, 0, 12, 12, 7), // ICC_IGRPEN1_EL1
    arm64_sysreg(3, 0, 12, 8, 4),  // ICC_AP0R0_EL1
    arm64_sysreg(3, 0, 12, 9, 0),  // ICC_AP1R0_EL1
];

fn mpidr_to_vgic_attr(mpidr: u64) -> u64 {
    (((mpidr & 0xff_0000_0000) >> 8) | (mpidr & 0x00ff_ffff)) << 32
}

fn reg_size_bytes(reg_id: u64) -> usize {
    let shift = ((reg_id & KVM_REG_SIZE_MASK) >> KVM_REG_SIZE_SHIFT) as u32;
    1usize.checked_shl(shift).unwrap_or(8)
}

fn get_vcpu_reg_list(vcpu: &VcpuFd) -> Result<Vec<u64>, VzError> {
    // _IOWR(0xAE, 0xb0, struct kvm_reg_list { __u64 n; __u64 reg[]; })
    const KVM_GET_REG_LIST: libc::c_ulong = (3u64 << 30) | (8u64 << 16) | (0xae << 8) | 0xb0;
    let mut buf = vec![0u64; 1];
    let ret = unsafe { libc::ioctl(vcpu.as_raw_fd(), KVM_GET_REG_LIST as _, buf.as_mut_ptr()) };
    if ret < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::E2BIG) {
            return Err(VzError::new(format!("KVM_GET_REG_LIST(probe): {err}")));
        }
    }
    let count = buf[0] as usize;
    buf.resize(1 + count, 0);
    buf[0] = count as u64;
    let ret = unsafe { libc::ioctl(vcpu.as_raw_fd(), KVM_GET_REG_LIST as _, buf.as_mut_ptr()) };
    if ret < 0 {
        return Err(VzError::new(format!(
            "KVM_GET_REG_LIST({count}): {}",
            std::io::Error::last_os_error()
        )));
    }
    let actual = (buf[0] as usize).min(count);
    Ok(buf[1..1 + actual].to_vec())
}

pub fn save_vcpu(_kvm: &Kvm, vcpu: &VcpuFd) -> Result<VcpuSnapshot, VzError> {
    let mp_state = vcpu
        .get_mp_state()
        .map_err(|e| VzError::new(format!("KVM_GET_MP_STATE: {e}")))?
        .mp_state;
    let mut mpidr_bytes = [0u8; 8];
    vcpu.get_one_reg(REG_MPIDR_EL1, &mut mpidr_bytes)
        .map_err(|e| VzError::new(format!("KVM_GET_ONE_REG(MPIDR_EL1): {e}")))?;
    let mpidr = u64::from_le_bytes(mpidr_bytes);

    let reg_ids = get_vcpu_reg_list(vcpu)?;
    let mut regs = Vec::with_capacity(reg_ids.len());
    for reg_id in reg_ids {
        let size = reg_size_bytes(reg_id);
        let mut buf = vec![0u8; size];
        if vcpu.get_one_reg(reg_id, &mut buf).is_ok() {
            regs.push((reg_id, buf));
        }
    }
    Ok(VcpuSnapshot {
        mp_state,
        mpidr,
        regs,
    })
}

pub fn save_arch(
    _vm_fd: &VmFd,
    platform: &Platform,
    vcpus: Vec<VcpuSnapshot>,
) -> Result<ArchSnapshot, VzError> {
    let gic = platform
        .gic
        .as_ref()
        .ok_or_else(|| VzError::new("GICv3 not initialized"))?;
    let mpidrs: Vec<u64> = vcpus.iter().map(|v| v.mpidr).collect();
    let gic_snap = save_gic(gic, &mpidrs)?;
    let pl011 = {
        let u = platform.pl011.lock().unwrap();
        Pl011Snapshot {
            lcr: u.lcr,
            cr: u.cr,
            imsc: u.imsc,
            ibrd: u.ibrd,
            fbrd: u.fbrd,
        }
    };
    let pl031 = {
        let r = platform.pl031.lock().unwrap();
        Pl031Snapshot {
            mr: r.mr,
            cr: r.cr,
            imsc: r.imsc,
        }
    };
    Ok(ArchSnapshot {
        gic: gic_snap,
        pl011,
        pl031,
        vcpus,
    })
}

pub fn restore(
    _kvm: &Kvm,
    vm_fd: &VmFd,
    vcpus: &[VcpuFd],
    _nested_virt: bool,
    snap: &ArchSnapshot,
    platform: &mut Platform,
) -> Result<(), VzError> {
    if vcpus.len() != snap.vcpus.len() {
        return Err(VzError::new(format!(
            "snapshot vCPU count mismatch: expected {}, got {}",
            snap.vcpus.len(),
            vcpus.len()
        )));
    }

    // 1. Initialize every vCPU with PSCI_0_2 (without POWER_OFF; MP_STATE restores it).
    for (id, vcpu) in vcpus.iter().enumerate() {
        let mut kvi = kvm_bindings::kvm_vcpu_init::default();
        vm_fd
            .get_preferred_target(&mut kvi)
            .map_err(|e| VzError::new(format!("KVM_ARM_PREFERRED_TARGET: {e}")))?;
        kvi.features[0] |= 1 << KVM_ARM_VCPU_PSCI_0_2;
        vcpu.vcpu_init(&kvi)
            .map_err(|e| VzError::new(format!("KVM_ARM_VCPU_INIT({id}): {e}")))?;
    }

    // 2. Create and restore GICv3.
    let gic = create_gic(vm_fd, vcpus.len() as u64)?;
    restore_gic(&gic, &snap.gic)?;
    platform.gic = Some(gic);

    // 3. Restore PL011 and PL031 device registers.
    {
        let mut u = platform.pl011.lock().unwrap();
        u.lcr = snap.pl011.lcr;
        u.cr = snap.pl011.cr;
        u.imsc = snap.pl011.imsc;
        u.ibrd = snap.pl011.ibrd;
        u.fbrd = snap.pl011.fbrd;
    }
    {
        let mut r = platform.pl031.lock().unwrap();
        r.mr = snap.pl031.mr;
        r.cr = snap.pl031.cr;
        r.imsc = snap.pl031.imsc;
    }

    // 4. Restore vCPU registers (deferring timer CVAL/CTL until after CNT) and MP state.
    for (id, (vcpu, vs)) in vcpus.iter().zip(snap.vcpus.iter()).enumerate() {
        let mut deferred_timer: Vec<(u64, &[u8])> = Vec::new();
        for (reg_id, bytes) in &vs.regs {
            if *reg_id == REG_CNTV_CVAL_EL0 || *reg_id == REG_CNTV_CTL_EL0 {
                deferred_timer.push((*reg_id, bytes.as_slice()));
                continue;
            }
            // Ignore immutable ID/read-only registers that KVM rejects.
            let _ = vcpu.set_one_reg(*reg_id, bytes);
        }
        for (reg_id, bytes) in deferred_timer {
            let _ = vcpu.set_one_reg(reg_id, bytes);
        }
        vcpu.set_mp_state(kvm_mp_state {
            mp_state: vs.mp_state,
        })
        .map_err(|e| VzError::new(format!("KVM_SET_MP_STATE({id}): {e}")))?;
    }

    Ok(())
}

fn gic_get_u32(gic: &DeviceFd, group: u32, attr: u64) -> Result<u32, VzError> {
    let mut val: u32 = 0;
    let mut da = kvm_bindings::kvm_device_attr {
        group,
        attr,
        addr: &mut val as *mut u32 as u64,
        flags: 0,
    };
    gic.get_device_attr(&mut da)
        .map_err(|e| VzError::new(format!("GIC get(grp={group}, attr={attr:#x}): {e}")))?;
    Ok(val)
}

fn gic_set_u32(gic: &DeviceFd, group: u32, attr: u64, val: u32) -> Result<(), VzError> {
    let da = kvm_bindings::kvm_device_attr {
        group,
        attr,
        addr: &val as *const u32 as u64,
        flags: 0,
    };
    gic.set_device_attr(&da)
        .map_err(|e| VzError::new(format!("GIC set(grp={group}, attr={attr:#x}): {e}")))
}

fn gic_get_u64(gic: &DeviceFd, group: u32, attr: u64) -> Result<u64, VzError> {
    let mut val: u64 = 0;
    let mut da = kvm_bindings::kvm_device_attr {
        group,
        attr,
        addr: &mut val as *mut u64 as u64,
        flags: 0,
    };
    gic.get_device_attr(&mut da)
        .map_err(|e| VzError::new(format!("GIC get64(grp={group}, attr={attr:#x}): {e}")))?;
    Ok(val)
}

fn gic_set_u64(gic: &DeviceFd, group: u32, attr: u64, val: u64) -> Result<(), VzError> {
    let da = kvm_bindings::kvm_device_attr {
        group,
        attr,
        addr: &val as *const u64 as u64,
        flags: 0,
    };
    gic.set_device_attr(&da)
        .map_err(|e| VzError::new(format!("GIC set64(grp={group}, attr={attr:#x}): {e}")))
}

fn save_gic(gic: &DeviceFd, mpidrs: &[u64]) -> Result<GicV3Snapshot, VzError> {
    let dist_ctlr = gic_get_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, 0x0000)?;
    let mut dist_u32 = Vec::new();
    dist_u32.push((0x0010, gic_get_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, 0x0010)?));
    for base in [0x0080u32, 0x0100, 0x0200, 0x0300] {
        for word in 1..(GIC_NR_IRQS / 32) {
            let off = base + word * 4;
            dist_u32.push((off, gic_get_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64)?));
        }
    }
    for off in (0x0420u32..0x0400 + GIC_NR_IRQS).step_by(4) {
        dist_u32.push((off, gic_get_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64)?));
    }
    for off in (0x0c08u32..0x0c00 + (GIC_NR_IRQS / 4)).step_by(4) {
        dist_u32.push((off, gic_get_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64)?));
    }
    let mut dist_irouter = Vec::new();
    for spi in 32..GIC_NR_IRQS {
        let off = 0x6000 + spi * 8;
        dist_irouter.push((off, gic_get_u64(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64)?));
    }

    let mut redist_u32 = Vec::with_capacity(mpidrs.len());
    let mut redist_u64 = Vec::with_capacity(mpidrs.len());
    let mut cpu_sysregs = Vec::with_capacity(mpidrs.len());
    for &mpidr in mpidrs {
        let hi = mpidr_to_vgic_attr(mpidr);
        let mut r32 = Vec::new();
        for off in [
            0x0000u32, 0x0010, 0x0014, 0x10080, 0x10100, 0x10200, 0x10300, 0x10c00, 0x10c04,
        ] {
            r32.push((off, gic_get_u32(gic, KVM_DEV_ARM_VGIC_GRP_REDIST_REGS, hi | off as u64)?));
        }
        for off in (0x10400u32..0x10420).step_by(4) {
            r32.push((off, gic_get_u32(gic, KVM_DEV_ARM_VGIC_GRP_REDIST_REGS, hi | off as u64)?));
        }
        redist_u32.push((mpidr, r32));

        let mut r64 = Vec::new();
        for off in [0x0070u32, 0x0078] {
            r64.push((off, gic_get_u64(gic, KVM_DEV_ARM_VGIC_GRP_REDIST_REGS, hi | off as u64)?));
        }
        redist_u64.push((mpidr, r64));

        let mut sys = Vec::new();
        for &sr in &GIC_CPU_SYSREGS {
            if let Ok(v) = gic_get_u64(gic, KVM_DEV_ARM_VGIC_GRP_CPU_SYSREGS, hi | sr as u64) {
                sys.push((sr, v));
            }
        }
        cpu_sysregs.push((mpidr, sys));
    }

    Ok(GicV3Snapshot {
        dist_u32,
        dist_irouter,
        dist_ctlr,
        redist_u32,
        redist_u64,
        cpu_sysregs,
    })
}

fn restore_gic(gic: &DeviceFd, snap: &GicV3Snapshot) -> Result<(), VzError> {
    for &(off, val) in &snap.dist_u32 {
        gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64, val)?;
    }
    for &(off, val) in &snap.dist_irouter {
        gic_set_u64(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64, val)?;
    }
    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, 0x0000, snap.dist_ctlr)?;

    for (mpidr, regs) in &snap.redist_u64 {
        let hi = mpidr_to_vgic_attr(*mpidr);
        for &(off, val) in regs {
            gic_set_u64(gic, KVM_DEV_ARM_VGIC_GRP_REDIST_REGS, hi | off as u64, val)?;
        }
    }
    for (mpidr, regs) in &snap.redist_u32 {
        let hi = mpidr_to_vgic_attr(*mpidr);
        for &(off, val) in regs {
            gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_REDIST_REGS, hi | off as u64, val)?;
        }
    }
    for (mpidr, regs) in &snap.cpu_sysregs {
        let hi = mpidr_to_vgic_attr(*mpidr);
        for &(sr, val) in regs {
            let _ = gic_set_u64(gic, KVM_DEV_ARM_VGIC_GRP_CPU_SYSREGS, hi | sr as u64, val);
        }
    }
    Ok(())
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

impl MmioDevice for Arc<Mutex<Pl011>> {
    fn read(&self, offset: u64, data: &mut [u8]) {
        let val = self.lock().unwrap().read_u32(offset);
        let len = data.len().min(4);
        data[..len].copy_from_slice(&val.to_le_bytes()[..len]);
    }

    fn write(&self, offset: u64, data: &[u8]) {
        let mut bytes = [0u8; 4];
        let len = data.len().min(4);
        bytes[..len].copy_from_slice(&data[..len]);
        self.lock()
            .unwrap()
            .write_u32(offset, u32::from_le_bytes(bytes));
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

impl MmioDevice for Arc<Mutex<Pl031>> {
    fn read(&self, offset: u64, data: &mut [u8]) {
        let rtc = self.lock().unwrap();
        let val: u32 = match offset {
            RTCDR => rtc.now_unix(),
            RTCMR => rtc.mr,
            RTCLR => rtc.now_unix(),
            RTCCR => rtc.cr,
            RTCIMSC => rtc.imsc,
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

    fn write(&self, offset: u64, data: &[u8]) {
        let mut bytes = [0u8; 4];
        let len = data.len().min(4);
        bytes[..len].copy_from_slice(&data[..len]);
        let val = u32::from_le_bytes(bytes);
        let mut rtc = self.lock().unwrap();
        match offset {
            RTCMR => rtc.mr = val,
            RTCLR => {} // guest attempts to set time - ignore, host clock is authoritative
            RTCCR => rtc.cr = val & 1,
            RTCIMSC => rtc.imsc = val & 1,
            RTCICR => {}
            _ => {}
        }
    }
}

// ===========================================================================
// GIC-v3
// ===========================================================================

fn create_gic(vm_fd: &VmFd, _vcpu_count: u64) -> Result<DeviceFd, VzError> {
    // Call KVM_CREATE_DEVICE directly with a mutable pointer: kvm-ioctls 0.18
    // passes `&device` via `ioctl_with_ref`, allowing LLVM LTO to fold
    // `gic_device.fd` back to 0.
    const KVM_CREATE_DEVICE: libc::c_ulong =
        (3u64 << 30) | ((std::mem::size_of::<kvm_bindings::kvm_create_device>() as u64) << 16)
            | (0xae << 8)
            | 0xe0;
    let mut gic_device = kvm_bindings::kvm_create_device {
        type_: kvm_device_type_KVM_DEV_TYPE_ARM_VGIC_V3,
        fd: 0,
        flags: 0,
    };
    let ret = unsafe { libc::ioctl(vm_fd.as_raw_fd(), KVM_CREATE_DEVICE as _, &mut gic_device) };
    if ret < 0 {
        return Err(VzError::new(format!(
            "KVM_CREATE_DEVICE(GIC): {}",
            std::io::Error::last_os_error()
        )));
    }
    let gic_fd = unsafe { DeviceFd::from_raw_fd(gic_device.fd as RawFd) };

    let dist_addr: u64 = GIC_DIST_BASE;
    gic_fd
        .set_device_attr(&kvm_bindings::kvm_device_attr {
            group: KVM_DEV_ARM_VGIC_GRP_ADDR,
            attr: kvm_bindings::KVM_VGIC_V3_ADDR_TYPE_DIST as u64,
            addr: &dist_addr as *const u64 as u64,
            flags: 0,
        })
        .map_err(|e| VzError::new(format!("GIC set dist addr: {}", e)))?;

    let redist_addr: u64 = GIC_REDIST_BASE;
    gic_fd
        .set_device_attr(&kvm_bindings::kvm_device_attr {
            group: KVM_DEV_ARM_VGIC_GRP_ADDR,
            attr: kvm_bindings::KVM_VGIC_V3_ADDR_TYPE_REDIST as u64,
            addr: &redist_addr as *const u64 as u64,
            flags: 0,
        })
        .map_err(|e| VzError::new(format!("GIC set redist addr: {}", e)))?;

    // Configure the number of IRQs (SPIs + SGIs + PPIs).
    // Must be at least 64 (32 SGI/PPI + 32 SPI minimum).
    // We use 128 to have room for our devices (SPI 16-23 = IRQ 48-55).
    let nr_irqs: u32 = 128;
    gic_fd
        .set_device_attr(&kvm_bindings::kvm_device_attr {
            group: kvm_bindings::KVM_DEV_ARM_VGIC_GRP_NR_IRQS,
            attr: 0,
            addr: &nr_irqs as *const u32 as u64,
            flags: 0,
        })
        .map_err(|e| VzError::new(format!("GIC set nr_irqs: {}", e)))?;

    gic_fd
        .set_device_attr(&kvm_bindings::kvm_device_attr {
            group: KVM_DEV_ARM_VGIC_GRP_CTRL,
            attr: kvm_bindings::KVM_DEV_ARM_VGIC_CTRL_INIT as u64,
            addr: 0,
            flags: 0,
        })
        .map_err(|e| VzError::new(format!("GIC init: {}", e)))?;

    Ok(gic_fd)
}

// ===========================================================================
// vCPU init
// ===========================================================================

fn init_vcpu(vm_fd: &VmFd, vcpu: &VcpuFd, cpu_id: usize, entry_addr: u64) -> Result<(), VzError> {
    let mut kvi = kvm_bindings::kvm_vcpu_init::default();
    vm_fd
        .get_preferred_target(&mut kvi)
        .map_err(|e| VzError::new(format!("KVM_ARM_PREFERRED_TARGET: {}", e)))?;

    kvi.features[0] |= 1 << KVM_ARM_VCPU_PSCI_0_2;
    if cpu_id > 0 {
        kvi.features[0] |= 1 << KVM_ARM_VCPU_POWER_OFF;
    }

    vcpu.vcpu_init(&kvi)
        .map_err(|e| VzError::new(format!("KVM_ARM_VCPU_INIT({}): {}", cpu_id, e)))?;

    if cpu_id == 0 {
        set_reg(vcpu, REG_PC, entry_addr)?;
        set_reg(vcpu, REG_PSTATE, PSTATE_FAULT_BITS_64)?;
    }
    Ok(())
}

fn set_reg(vcpu: &VcpuFd, reg_id: u64, value: u64) -> Result<(), VzError> {
    vcpu.set_one_reg(reg_id, &value.to_le_bytes())
        .map_err(|e| VzError::new(format!("KVM_SET_ONE_REG(0x{:x}): {}", reg_id, e)))?;
    Ok(())
}

// ===========================================================================
// FDT
// ===========================================================================

fn generate_fdt(
    cpu_count: usize,
    mem_size: u64,
    cmdline: &str,
    initrd_addr: Option<u64>,
    initrd_size: u64,
    virtio_device_count: u32,
) -> Result<Vec<u8>, VzError> {
    use vm_fdt::FdtWriter;

    let mut fdt = FdtWriter::new().map_err(|e| VzError::new(format!("FdtWriter::new: {}", e)))?;

    let root = fdt.begin_node("").unwrap();
    fdt.property_string("compatible", "linux,dummy-virt")
        .unwrap();
    fdt.property_u32("#address-cells", 2).unwrap();
    fdt.property_u32("#size-cells", 2).unwrap();
    fdt.property_u32("interrupt-parent", 1).unwrap();

    // /chosen
    let chosen = fdt.begin_node("chosen").unwrap();
    let mut bootargs = cmdline.to_string();
    if !cmdline.contains("pci=") {
        if !bootargs.is_empty() {
            bootargs.push(' ');
        }
        bootargs.push_str("pci=off");
    }
    if initrd_addr.is_none() && !cmdline.contains("noinitrd") && !cmdline.contains("serial_debug") {
        if !bootargs.is_empty() {
            bootargs.push(' ');
        }
        bootargs.push_str("noinitrd");
    }
    fdt.property_string("bootargs", &bootargs).unwrap();
    fdt.property_string("stdout-path", "/pl011@9000000")
        .unwrap();
    if let Some(addr) = initrd_addr {
        fdt.property_u64("linux,initrd-start", addr).unwrap();
        fdt.property_u64("linux,initrd-end", addr + initrd_size)
            .unwrap();
    }
    fdt.end_node(chosen).unwrap();

    // /memory
    let mem_node = fdt.begin_node(&format!("memory@{:x}", DRAM_BASE)).unwrap();
    fdt.property_string("device_type", "memory").unwrap();
    fdt.property_array_u64("reg", &[DRAM_BASE, mem_size])
        .unwrap();
    fdt.end_node(mem_node).unwrap();

    // /cpus
    let cpus = fdt.begin_node("cpus").unwrap();
    fdt.property_u32("#address-cells", 1).unwrap();
    fdt.property_u32("#size-cells", 0).unwrap();
    for i in 0..cpu_count {
        let cpu = fdt.begin_node(&format!("cpu@{}", i)).unwrap();
        fdt.property_string("device_type", "cpu").unwrap();
        fdt.property_string("compatible", "arm,arm-v8").unwrap();
        fdt.property_string("enable-method", "psci").unwrap();
        fdt.property_u32("reg", i as u32).unwrap();
        fdt.end_node(cpu).unwrap();
    }
    fdt.end_node(cpus).unwrap();

    // /psci
    let psci = fdt.begin_node("psci").unwrap();
    fdt.property_string_list(
        "compatible",
        vec!["arm,psci-1.0".into(), "arm,psci-0.2".into()],
    )
    .unwrap();
    fdt.property_string("method", "hvc").unwrap();
    fdt.end_node(psci).unwrap();

    // /intc (GIC-v3)
    let redist_size = cpu_count as u64 * GIC_REDIST_SIZE_PER_CPU;
    let gic = fdt
        .begin_node(&format!("intc@{:x}", GIC_DIST_BASE))
        .unwrap();
    fdt.property_string("compatible", "arm,gic-v3").unwrap();
    fdt.property_u32("#interrupt-cells", 3).unwrap();
    fdt.property_null("interrupt-controller").unwrap();
    fdt.property_u32("phandle", 1).unwrap();
    fdt.property_array_u64(
        "reg",
        &[GIC_DIST_BASE, GIC_DIST_SIZE, GIC_REDIST_BASE, redist_size],
    )
    .unwrap();
    fdt.end_node(gic).unwrap();

    // /timer
    let timer = fdt.begin_node("timer").unwrap();
    fdt.property_string("compatible", "arm,armv8-timer")
        .unwrap();
    fdt.property_null("always-on").unwrap();
    fdt.property_array_u32(
        "interrupts",
        &[
            1, 13, 8, // secure phys
            1, 14, 8, // non-secure phys
            1, 11, 8, // virtual
            1, 10, 8, // hypervisor
        ],
    )
    .unwrap();
    fdt.end_node(timer).unwrap();

    // /pclk (fixed clock for PL011)
    let pclk = fdt.begin_node("pclk").unwrap();
    fdt.property_string("compatible", "fixed-clock").unwrap();
    fdt.property_u32("#clock-cells", 0).unwrap();
    fdt.property_u32("clock-frequency", 24_000_000).unwrap();
    fdt.property_u32("phandle", 2).unwrap();
    fdt.end_node(pclk).unwrap();

    // /pl011
    let uart = fdt.begin_node(&format!("pl011@{:x}", UART_BASE)).unwrap();
    fdt.property_string_list(
        "compatible",
        vec!["arm,pl011".into(), "arm,primecell".into()],
    )
    .unwrap();
    fdt.property_array_u64("reg", &[UART_BASE, UART_SIZE])
        .unwrap();
    fdt.property_array_u32("interrupts", &[0, UART_SPI, 4])
        .unwrap();
    fdt.property_string_list("clock-names", vec!["uartclk".into(), "apb_pclk".into()])
        .unwrap();
    fdt.property_array_u32("clocks", &[2, 2]).unwrap();
    fdt.end_node(uart).unwrap();

    // /pl031 RTC (no IRQ — we only expose the data register, no alarm)
    let rtc = fdt.begin_node(&format!("pl031@{:x}", RTC_BASE)).unwrap();
    fdt.property_string_list(
        "compatible",
        vec!["arm,pl031".into(), "arm,primecell".into()],
    )
    .unwrap();
    fdt.property_array_u64("reg", &[RTC_BASE, RTC_SIZE])
        .unwrap();
    fdt.property_string("clock-names", "apb_pclk").unwrap();
    fdt.property_u32("clocks", 2).unwrap();
    fdt.end_node(rtc).unwrap();

    // Virtio MMIO devices
    for i in 0..virtio_device_count {
        let base = VIRTIO_MMIO_BASE + (i as u64) * VIRTIO_MMIO_GAP;
        let spi = VIRTIO_SPI_BASE + i;
        let node = fdt.begin_node(&format!("virtio_mmio@{:x}", base)).unwrap();
        fdt.property_string("compatible", "virtio,mmio").unwrap();
        fdt.property_array_u64("reg", &[base, VIRTIO_MMIO_SIZE])
            .unwrap();
        fdt.property_array_u32("interrupts", &[0, spi, 4]).unwrap(); // SPI, level-high
        fdt.end_node(node).unwrap();
    }

    fdt.end_node(root).unwrap();
    fdt.finish()
        .map_err(|e| VzError::new(format!("FDT finish: {}", e)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_fdt_preserves_os2_pci_none_and_defaults_linux_pci_off() {
        let os2_fdt = generate_fdt(
            1,
            512 * 1024 * 1024,
            "serial_debug pci=none root=lun1:0:0 init=/init",
            None,
            0,
            2,
        )
        .unwrap();
        let os2_s = String::from_utf8_lossy(&os2_fdt);
        assert!(os2_s.contains("serial_debug pci=none root=lun1:0:0 init=/init"));
        assert!(!os2_s.contains("pci=off"));
        assert!(!os2_s.contains("noinitrd"));

        let linux_fdt = generate_fdt(2, 512 * 1024 * 1024, "console=ttyAMA0 root=/dev/vda", None, 0, 2)
            .unwrap();
        let linux_s = String::from_utf8_lossy(&linux_fdt);
        assert!(linux_s.contains("console=ttyAMA0 root=/dev/vda pci=off noinitrd"));
    }
}

