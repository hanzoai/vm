//! x86_64 KVM VM and vCPU live snapshot/restore.

use std::sync::{Arc, Mutex};

use kvm_bindings::{
    kvm_clock_data, kvm_debugregs, kvm_irqchip, kvm_lapic_state, kvm_mp_state, kvm_msr_entry,
    kvm_pit_state2, kvm_regs, kvm_sregs, kvm_vcpu_events, kvm_xcrs, kvm_xsave, Msrs,
    KVM_IRQCHIP_IOAPIC, KVM_IRQCHIP_PIC_MASTER, KVM_IRQCHIP_PIC_SLAVE, KVM_MAX_CPUID_ENTRIES,
};
use kvm_ioctls::{Kvm, VcpuFd, VmFd};
use serde::{Deserialize, Serialize};

use super::cpu;
use super::legacy::{Uart, UartSnapshot};
use crate::error::VzError;
use crate::kvm::snapshot::{pod_from_bytes, pod_to_bytes};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct X86VcpuSnapshot {
    pub regs: Vec<u8>,
    pub sregs: Vec<u8>,
    pub lapic: Vec<u8>,
    pub mp_state: u32,
    pub vcpu_events: Vec<u8>,
    pub xcrs: Vec<u8>,
    pub xsave: Vec<u8>,
    pub debug_regs: Vec<u8>,
    pub msrs: Vec<(u32, u64)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct X86VmSnapshot {
    pub pic_master: Vec<u8>,
    pub pic_slave: Vec<u8>,
    pub ioapic: Vec<u8>,
    pub pit2: Vec<u8>,
    pub clock_ns: u64,
    pub uart: UartSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct X86Snapshot {
    pub vm: X86VmSnapshot,
    pub vcpus: Vec<X86VcpuSnapshot>,
}

/// Capture one paused x86_64 vCPU's architectural and KVM state.
pub fn save_vcpu(kvm: &Kvm, vcpu: &VcpuFd) -> Result<X86VcpuSnapshot, VzError> {
    let regs = vcpu
        .get_regs()
        .map_err(|e| VzError::new(format!("KVM_GET_REGS: {e}")))?;
    let sregs = vcpu
        .get_sregs()
        .map_err(|e| VzError::new(format!("KVM_GET_SREGS: {e}")))?;
    let lapic = vcpu
        .get_lapic()
        .map_err(|e| VzError::new(format!("KVM_GET_LAPIC: {e}")))?;
    let mp_state = vcpu
        .get_mp_state()
        .map_err(|e| VzError::new(format!("KVM_GET_MP_STATE: {e}")))?;
    let vcpu_events = vcpu
        .get_vcpu_events()
        .map_err(|e| VzError::new(format!("KVM_GET_VCPU_EVENTS: {e}")))?;
    let xcrs = vcpu
        .get_xcrs()
        .map_err(|e| VzError::new(format!("KVM_GET_XCRS: {e}")))?;
    let xsave = vcpu
        .get_xsave()
        .map_err(|e| VzError::new(format!("KVM_GET_XSAVE: {e}")))?;
    let debug_regs = vcpu
        .get_debug_regs()
        .map_err(|e| VzError::new(format!("KVM_GET_DEBUGREGS: {e}")))?;
    let msrs = read_all_msrs(kvm, vcpu)?;

    Ok(X86VcpuSnapshot {
        regs: pod_to_bytes(&regs),
        sregs: pod_to_bytes(&sregs),
        lapic: pod_to_bytes(&lapic),
        mp_state: mp_state.mp_state,
        vcpu_events: pod_to_bytes(&vcpu_events),
        xcrs: pod_to_bytes(&xcrs),
        xsave: pod_to_bytes(&xsave),
        debug_regs: pod_to_bytes(&debug_regs),
        msrs,
    })
}

/// Capture VM-level irqchip, PIT2, kvmclock, and COM1 UART state.
pub fn save_vm(vm_fd: &VmFd, uart: &Arc<Mutex<Uart>>) -> Result<X86VmSnapshot, VzError> {
    let pic_master = get_irqchip(vm_fd, KVM_IRQCHIP_PIC_MASTER)?;
    let pic_slave = get_irqchip(vm_fd, KVM_IRQCHIP_PIC_SLAVE)?;
    let ioapic = get_irqchip(vm_fd, KVM_IRQCHIP_IOAPIC)?;
    let pit2 = vm_fd
        .get_pit2()
        .map_err(|e| VzError::new(format!("KVM_GET_PIT2: {e}")))?;
    let clock = vm_fd
        .get_clock()
        .map_err(|e| VzError::new(format!("KVM_GET_CLOCK: {e}")))?;
    let uart_snap = uart.lock().unwrap().snapshot_state();

    Ok(X86VmSnapshot {
        pic_master: pod_to_bytes(&pic_master),
        pic_slave: pod_to_bytes(&pic_slave),
        ioapic: pod_to_bytes(&ioapic),
        pit2: pod_to_bytes(&pit2),
        clock_ns: clock.clock,
        uart: uart_snap,
    })
}

/// Restore VM-level irqchip/PIT2/kvmclock/UART and every vCPU in canonical KVM order.
pub fn restore_vm_and_vcpus(
    kvm: &Kvm,
    vm_fd: &VmFd,
    vcpus: &[VcpuFd],
    nested_virt: bool,
    snap: &X86Snapshot,
    uart: &Arc<Mutex<Uart>>,
) -> Result<(), VzError> {
    if vcpus.len() != snap.vcpus.len() {
        return Err(VzError::new(format!(
            "snapshot vCPU count mismatch: expected {}, got {}",
            snap.vcpus.len(),
            vcpus.len()
        )));
    }

    let pic_master: kvm_irqchip = pod_from_bytes(&snap.vm.pic_master, "pic_master")?;
    let pic_slave: kvm_irqchip = pod_from_bytes(&snap.vm.pic_slave, "pic_slave")?;
    let ioapic: kvm_irqchip = pod_from_bytes(&snap.vm.ioapic, "ioapic")?;
    let pit2: kvm_pit_state2 = pod_from_bytes(&snap.vm.pit2, "pit2")?;

    vm_fd
        .set_irqchip(&pic_master)
        .map_err(|e| VzError::new(format!("KVM_SET_IRQCHIP(PIC_MASTER): {e}")))?;
    vm_fd
        .set_irqchip(&pic_slave)
        .map_err(|e| VzError::new(format!("KVM_SET_IRQCHIP(PIC_SLAVE): {e}")))?;
    vm_fd
        .set_irqchip(&ioapic)
        .map_err(|e| VzError::new(format!("KVM_SET_IRQCHIP(IOAPIC): {e}")))?;
    vm_fd
        .set_pit2(&pit2)
        .map_err(|e| VzError::new(format!("KVM_SET_PIT2: {e}")))?;
    let clock = kvm_clock_data {
        clock: snap.vm.clock_ns,
        flags: 0,
        ..Default::default()
    };
    vm_fd
        .set_clock(&clock)
        .map_err(|e| VzError::new(format!("KVM_SET_CLOCK: {e}")))?;

    uart.lock().unwrap().restore_state(&snap.vm.uart);

    let supported = kvm
        .get_supported_cpuid(KVM_MAX_CPUID_ENTRIES)
        .map_err(|e| VzError::new(format!("KVM_GET_SUPPORTED_CPUID: {e}")))?;
    let count = vcpus.len();

    for (id, (vcpu, vs)) in vcpus.iter().zip(snap.vcpus.iter()).enumerate() {
        // 1. CPUID first (gates XCR0/XSAVE/x2APIC/nested MSRs).
        let mut cpuid = supported.clone();
        cpu::patch_cpuid(cpuid.as_mut_slice(), id as u32, count as u32, nested_virt);
        vcpu.set_cpuid2(&cpuid)
            .map_err(|e| VzError::new(format!("KVM_SET_CPUID2({id}): {e}")))?;

        // 2. sregs (sets CR0/CR3/CR4.OSXSAVE/EFER/GDT/IDT/segments).
        let sregs: kvm_sregs = pod_from_bytes(&vs.sregs, "sregs")?;
        vcpu.set_sregs(&sregs)
            .map_err(|e| VzError::new(format!("KVM_SET_SREGS({id}): {e}")))?;

        // 3. XCRs before XSAVE.
        let xcrs: kvm_xcrs = pod_from_bytes(&vs.xcrs, "xcrs")?;
        vcpu.set_xcrs(&xcrs)
            .map_err(|e| VzError::new(format!("KVM_SET_XCRS({id}): {e}")))?;

        let xsave: kvm_xsave = pod_from_bytes(&vs.xsave, "xsave")?;
        vcpu.set_xsave(&xsave)
            .map_err(|e| VzError::new(format!("KVM_SET_XSAVE({id}): {e}")))?;

        // 4. GPRs + debug registers.
        let regs: kvm_regs = pod_from_bytes(&vs.regs, "regs")?;
        vcpu.set_regs(&regs)
            .map_err(|e| VzError::new(format!("KVM_SET_REGS({id}): {e}")))?;

        let debug_regs: kvm_debugregs = pod_from_bytes(&vs.debug_regs, "debug_regs")?;
        vcpu.set_debug_regs(&debug_regs)
            .map_err(|e| VzError::new(format!("KVM_SET_DEBUGREGS({id}): {e}")))?;

        // 5. MSRs before LAPIC (MSR_IA32_APICBASE enables x2APIC mode).
        write_msrs_best_effort(vcpu, &vs.msrs);

        // 6. LAPIC, pending events, and finally MP state.
        let lapic: kvm_lapic_state = pod_from_bytes(&vs.lapic, "lapic")?;
        vcpu.set_lapic(&lapic)
            .map_err(|e| VzError::new(format!("KVM_SET_LAPIC({id}): {e}")))?;

        let events: kvm_vcpu_events = pod_from_bytes(&vs.vcpu_events, "vcpu_events")?;
        vcpu.set_vcpu_events(&events)
            .map_err(|e| VzError::new(format!("KVM_SET_VCPU_EVENTS({id}): {e}")))?;

        vcpu.set_mp_state(kvm_mp_state {
            mp_state: vs.mp_state,
        })
        .map_err(|e| VzError::new(format!("KVM_SET_MP_STATE({id}): {e}")))?;
    }

    Ok(())
}

fn get_irqchip(vm_fd: &VmFd, chip_id: u32) -> Result<kvm_irqchip, VzError> {
    let mut chip = kvm_irqchip {
        chip_id,
        ..Default::default()
    };
    vm_fd
        .get_irqchip(&mut chip)
        .map_err(|e| VzError::new(format!("KVM_GET_IRQCHIP({chip_id}): {e}")))?;
    Ok(chip)
}

/// Read every readable MSR listed by `KVM_GET_MSR_INDEX_LIST`.
/// KVM stops at the first unreadable MSR in a batch, so we advance past any
/// unsupported index and continue with the remainder.
fn read_all_msrs(kvm: &Kvm, vcpu: &VcpuFd) -> Result<Vec<(u32, u64)>, VzError> {
    let list = kvm
        .get_msr_index_list()
        .map_err(|e| VzError::new(format!("KVM_GET_MSR_INDEX_LIST: {e}")))?;
    let indices = list.as_slice();
    let mut out = Vec::with_capacity(indices.len());
    let mut pos = 0;

    while pos < indices.len() {
        let entries: Vec<kvm_msr_entry> = indices[pos..]
            .iter()
            .map(|&index| kvm_msr_entry {
                index,
                ..Default::default()
            })
            .collect();
        let mut msrs =
            Msrs::from_entries(&entries).map_err(|e| VzError::new(format!("Msrs: {e:?}")))?;
        match vcpu.get_msrs(&mut msrs) {
            Ok(n) => {
                for entry in &msrs.as_slice()[..n] {
                    out.push((entry.index, entry.data));
                }
                if n == entries.len() {
                    break;
                }
                // Index `pos + n` failed; skip it and continue.
                pos += n + 1;
            }
            Err(_) => {
                pos += 1;
            }
        }
    }
    Ok(out)
}

/// Restore MSRs, skipping any read-only or host-filtered MSR that KVM rejects.
fn write_msrs_best_effort(vcpu: &VcpuFd, saved: &[(u32, u64)]) {
    let mut pos = 0;
    while pos < saved.len() {
        let entries: Vec<kvm_msr_entry> = saved[pos..]
            .iter()
            .map(|&(index, data)| kvm_msr_entry {
                index,
                data,
                ..Default::default()
            })
            .collect();
        let Ok(msrs) = Msrs::from_entries(&entries) else {
            break;
        };
        match vcpu.set_msrs(&msrs) {
            Ok(n) if n == entries.len() => break,
            Ok(n) => pos += n + 1,
            Err(_) => pos += 1,
        }
    }
}
