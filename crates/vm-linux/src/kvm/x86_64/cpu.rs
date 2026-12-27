//! vCPU state: CPUID, MSRs and LAPIC on every vCPU; registers for 64-bit
//! entry on the boot vCPU. The others wait in the in-kernel LAPIC for the
//! kernel's INIT/SIPI.

use kvm_bindings::{kvm_fpu, kvm_msr_entry, kvm_regs, CpuId, Msrs};
use kvm_ioctls::VcpuFd;

use super::boot;
use crate::error::VzError;

const MSRS: [(u32, u64); 10] = [
    (0x174, 0),         // IA32_SYSENTER_CS
    (0x175, 0),         // IA32_SYSENTER_ESP
    (0x176, 0),         // IA32_SYSENTER_EIP
    (0xc000_0081, 0),   // STAR
    (0xc000_0082, 0),   // LSTAR
    (0xc000_0083, 0),   // CSTAR
    (0xc000_0084, 0),   // SYSCALL_MASK
    (0xc000_0102, 0),   // KERNEL_GS_BASE
    (0x1a0, 1),         // IA32_MISC_ENABLE: fast strings
    (0x2ff, 1 << 11 | 6), // MTRR_DEF_TYPE: MTRRs on, write-back
];

const APIC_LVT0: usize = 0x350;
const APIC_LVT1: usize = 0x360;
const APIC_MODE_NMI: u32 = 4;
const APIC_MODE_EXTINT: u32 = 7;

pub fn configure(
    vcpu: &VcpuFd,
    supported: &CpuId,
    id: usize,
    count: usize,
    nested: bool,
) -> Result<(), VzError> {
    let mut cpuid = supported.clone();
    patch_cpuid(cpuid.as_mut_slice(), id as u32, count as u32, nested);
    vcpu.set_cpuid2(&cpuid)
        .map_err(|e| VzError::new(format!("KVM_SET_CPUID2: {e}")))?;

    let entries: Vec<kvm_msr_entry> = MSRS
        .iter()
        .map(|&(index, data)| kvm_msr_entry {
            index,
            data,
            ..Default::default()
        })
        .collect();
    let msrs = Msrs::from_entries(&entries)
        .map_err(|e| VzError::new(format!("MSR list: {e:?}")))?;
    let set = vcpu
        .set_msrs(&msrs)
        .map_err(|e| VzError::new(format!("KVM_SET_MSRS: {e}")))?;
    if set != entries.len() {
        return Err(VzError::new(format!(
            "KVM_SET_MSRS set {set} of {} MSRs",
            entries.len()
        )));
    }

    // Virtual wire mode: LINT0 takes the PIC's ExtINT, LINT1 the NMI.
    let mut lapic = vcpu
        .get_lapic()
        .map_err(|e| VzError::new(format!("KVM_GET_LAPIC: {e}")))?;
    set_lvt(&mut lapic.regs, APIC_LVT0, APIC_MODE_EXTINT);
    set_lvt(&mut lapic.regs, APIC_LVT1, APIC_MODE_NMI);
    vcpu.set_lapic(&lapic)
        .map_err(|e| VzError::new(format!("KVM_SET_LAPIC: {e}")))
}

/// Point the boot vCPU at `entry` in 64-bit mode with the zero page in rsi.
pub fn enter_long_mode(vcpu: &VcpuFd, entry: u64) -> Result<(), VzError> {
    let mut sregs = vcpu
        .get_sregs()
        .map_err(|e| VzError::new(format!("KVM_GET_SREGS: {e}")))?;
    sregs.gdt.base = boot::GDT_ADDR;
    sregs.gdt.limit = (boot::GDT.len() * 8 - 1) as u16;
    sregs.idt.base = boot::IDT_ADDR;
    sregs.idt.limit = 7;
    sregs.cs = boot::segment(1);
    sregs.ds = boot::segment(2);
    sregs.es = sregs.ds;
    sregs.fs = sregs.ds;
    sregs.gs = sregs.ds;
    sregs.ss = sregs.ds;
    sregs.tr = boot::segment(3);
    sregs.cr3 = boot::PML4_ADDR;
    sregs.cr4 |= 1 << 5; // PAE
    sregs.cr0 |= 1 | 1 << 31; // PE, PG
    sregs.efer |= 1 << 8 | 1 << 10; // LME, LMA
    vcpu.set_sregs(&sregs)
        .map_err(|e| VzError::new(format!("KVM_SET_SREGS: {e}")))?;

    let fpu = kvm_fpu {
        fcw: 0x37f,
        mxcsr: 0x1f80,
        ..Default::default()
    };
    vcpu.set_fpu(&fpu)
        .map_err(|e| VzError::new(format!("KVM_SET_FPU: {e}")))?;

    let regs = kvm_regs {
        rflags: 2,
        rip: entry,
        rsp: boot::STACK,
        rbp: boot::STACK,
        rsi: boot::ZERO_PAGE,
        ..Default::default()
    };
    vcpu.set_regs(&regs)
        .map_err(|e| VzError::new(format!("KVM_SET_REGS: {e}")))
}

fn set_lvt(regs: &mut [std::os::raw::c_char; 1024], offset: usize, mode: u32) {
    let mut word = [0u8; 4];
    for (i, b) in word.iter_mut().enumerate() {
        *b = regs[offset + i] as u8;
    }
    let value = (u32::from_le_bytes(word) & !0x700) | mode << 8;
    for (i, b) in value.to_le_bytes().iter().enumerate() {
        regs[offset + i] = *b as std::os::raw::c_char;
    }
}

/// The host's CPUID as KVM offers it, with this vCPU's APIC ID, a topology of
/// `count` single-threaded cores in one package, and VMX/SVM only if nested.
pub fn patch_cpuid(entries: &mut [kvm_bindings::kvm_cpuid_entry2], id: u32, count: u32, nested: bool) {
    let core_bits = 32 - count.saturating_sub(1).leading_zeros();
    for e in entries {
        match e.function {
            0x1 => {
                e.ebx = (e.ebx & 0xffff) | (count & 0xff) << 16 | id << 24;
                e.ecx |= 1 << 31; // hypervisor
                if count > 1 {
                    e.edx |= 1 << 28; // HTT: the package holds several APIC IDs
                }
                if !nested {
                    e.ecx &= !(1 << 5); // VMX
                }
            }
            0xb | 0x1f => {
                (e.eax, e.ebx, e.ecx) = match e.index {
                    0 => (0, 1, 1 << 8),
                    1 => (core_bits, count, 2 << 8 | 1),
                    n => (0, 0, n & 0xff),
                };
                e.edx = id;
            }
            0x8000_0001 if !nested => e.ecx &= !(1 << 2), // SVM
            0x8000_0008 => e.ecx = (e.ecx & !0xf0ff) | core_bits << 12 | (count - 1) & 0xff,
            0x8000_001e => {
                e.eax = id;
                e.ebx = id & 0xff;
                e.ecx = 0;
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kvm_bindings::kvm_cpuid_entry2;

    fn leaf(function: u32, index: u32) -> kvm_cpuid_entry2 {
        kvm_cpuid_entry2 {
            function,
            index,
            ebx: 0xdead_0000 | 0x0800,
            ecx: 1 << 5 | 1 << 2,
            ..Default::default()
        }
    }

    #[test]
    fn cpuid_carries_apic_id_and_topology() {
        let mut e = [
            leaf(1, 0),
            leaf(0xb, 0),
            leaf(0xb, 1),
            leaf(0xb, 2),
            leaf(0x8000_0001, 0),
            leaf(0x8000_001e, 0),
        ];
        patch_cpuid(&mut e, 3, 12, false);
        assert_eq!(e[0].ebx >> 24, 3);
        assert_eq!(e[0].ebx >> 16 & 0xff, 12);
        assert_eq!(e[0].ebx & 0xffff, 0x0800);
        assert_eq!(e[0].ecx & (1 << 5), 0);
        assert_ne!(e[0].ecx & (1 << 31), 0);
        assert_eq!((e[1].eax, e[1].ebx, e[1].ecx >> 8 & 0xff, e[1].edx), (0, 1, 1, 3));
        assert_eq!((e[2].eax, e[2].ebx, e[2].ecx >> 8 & 0xff), (4, 12, 2));
        assert_eq!(e[3].ecx >> 8 & 0xff, 0);
        assert_eq!(e[4].ecx & (1 << 2), 0);
        assert_eq!(e[5].eax, 3);
    }

    #[test]
    fn nested_keeps_vmx_and_svm() {
        let mut e = [leaf(1, 0), leaf(0x8000_0001, 0)];
        patch_cpuid(&mut e, 0, 1, true);
        assert_ne!(e[0].ecx & (1 << 5), 0);
        assert_ne!(e[1].ecx & (1 << 2), 0);
        assert_eq!(e[0].edx & (1 << 28), 0);
    }

    #[test]
    fn lvt_mode_replaces_only_the_delivery_bits() {
        let mut regs = [0 as std::os::raw::c_char; 1024];
        regs[APIC_LVT0] = 0x10;
        regs[APIC_LVT0 + 2] = 0x01; // mask bit 16
        set_lvt(&mut regs, APIC_LVT0, APIC_MODE_EXTINT);
        assert_eq!(regs[APIC_LVT0] as u8, 0x10);
        assert_eq!(regs[APIC_LVT0 + 1] as u8, 0x07);
        assert_eq!(regs[APIC_LVT0 + 2] as u8, 0x01);
    }
}
