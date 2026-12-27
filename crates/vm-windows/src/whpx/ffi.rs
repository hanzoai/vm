//! Zero-dependency FFI definitions and bindings for `WinHvPlatform.dll`.
//!
//! All `#[repr(C)]` structures, enums, and constants compile on every target
//! so ABI layout assertions run in CI on Linux as well as Windows.

#![allow(non_camel_case_types, non_snake_case, dead_code)]

use std::ffi::c_void;

pub type HRESULT = i32;
pub type BOOL = i32;
pub type WHV_PARTITION_HANDLE = *mut c_void;

pub const S_OK: HRESULT = 0;

#[inline]
pub const fn succeeded(hr: HRESULT) -> bool {
    hr >= 0
}

// ---------------------------------------------------------------------------
// Capability codes & structures
// ---------------------------------------------------------------------------

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WHV_CAPABILITY_CODE {
    HypervisorPresent = 0x0000_0000,
    Features = 0x0000_0001,
    ExtendedVmExits = 0x0000_0002,
    ExceptionExitBitmap = 0x0000_0003,
    X64MsrExitBitmap = 0x0000_0004,
    GpaRangePopulateFlags = 0x0000_0005,
    SchedulerFeatures = 0x0000_0006,
    ProcessorVendor = 0x0000_1000,
    ProcessorFeatures = 0x0000_1001,
    ProcessorClFlushSize = 0x0000_1002,
    ProcessorXsaveFeatures = 0x0000_1003,
    ProcessorClockFrequency = 0x0000_1004,
    InterruptClockFrequency = 0x0000_1005,
    ProcessorFeaturesBanks = 0x0000_1006,
    ProcessorFrequencyCap = 0x0000_1007,
    SyntheticProcessorFeaturesBanks = 0x0000_1008,
    ProcessorPerfmonFeatures = 0x0000_1009,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union WHV_CAPABILITY {
    pub hypervisor_present: BOOL,
    pub features: u64,
    pub extended_vm_exits: u64,
    pub exception_exit_bitmap: u64,
    pub x64_msr_exit_bitmap: u64,
    pub processor_vendor: u32,
    pub processor_features: u64,
    pub processor_cl_flush_size: u8,
    pub processor_clock_frequency: u64,
    pub interrupt_clock_frequency: u64,
    pub raw: [u64; 3],
}

// ---------------------------------------------------------------------------
// Partition property codes & values
// ---------------------------------------------------------------------------

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WHV_PARTITION_PROPERTY_CODE {
    ExtendedVmExits = 0x0000_0001,
    ExceptionExitBitmap = 0x0000_0002,
    SeparateSecurityDomain = 0x0000_0003,
    NestedVirtualization = 0x0000_0004,
    X64MsrExitBitmap = 0x0000_0005,
    PrimaryNumaNode = 0x0000_0006,
    CpuReserve = 0x0000_0007,
    CpuCap = 0x0000_0008,
    CpuWeight = 0x0000_0009,
    CpuGroupId = 0x0000_000A,
    ProcessorFrequencyCap = 0x0000_000B,
    AllowDeviceAssignment = 0x0000_000C,
    DisableSmt = 0x0000_000D,
    ProcessorFeatures = 0x0000_1001,
    ProcessorClFlushSize = 0x0000_1002,
    CpuidExitList = 0x0000_1003,
    CpuidResultList = 0x0000_1004,
    LocalApicEmulationMode = 0x0000_1005,
    ProcessorXsaveFeatures = 0x0000_1006,
    ProcessorClockFrequency = 0x0000_1007,
    InterruptClockFrequency = 0x0000_1008,
    ApicRemoteReadSupport = 0x0000_1009,
    ProcessorFeaturesBanks = 0x0000_100A,
    ReferenceTime = 0x0000_100B,
    SyntheticProcessorFeaturesBanks = 0x0000_100C,
    CpuidResultList2 = 0x0000_100D,
    ProcessorPerfmonFeatures = 0x0000_100E,
    MsrActionList = 0x0000_100F,
    UnimplementedMsrAction = 0x0000_1010,
    ProcessorCount = 0x0000_1FFF,
}

pub const WHV_EXTENDED_VM_EXIT_CPUID: u64 = 1 << 0;
pub const WHV_EXTENDED_VM_EXIT_MSR: u64 = 1 << 1;
pub const WHV_EXTENDED_VM_EXIT_EXCEPTION: u64 = 1 << 2;
pub const WHV_EXTENDED_VM_EXIT_RDTSC: u64 = 1 << 3;
pub const WHV_EXTENDED_VM_EXIT_APIC_SMI_TRAP: u64 = 1 << 4;
pub const WHV_EXTENDED_VM_EXIT_HYPERCALL: u64 = 1 << 5;
pub const WHV_EXTENDED_VM_EXIT_APIC_INIT_SIPI_TRAP: u64 = 1 << 6;
pub const WHV_EXTENDED_VM_EXIT_APIC_WRITE_LINT0: u64 = 1 << 7;

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WHV_X64_LOCAL_APIC_EMULATION_MODE {
    None = 0,
    XApic = 1,
    X2Apic = 2,
}

pub const WHV_MAP_GPA_RANGE_FLAG_NONE: u32 = 0x0;
pub const WHV_MAP_GPA_RANGE_FLAG_READ: u32 = 0x1;
pub const WHV_MAP_GPA_RANGE_FLAG_WRITE: u32 = 0x2;
pub const WHV_MAP_GPA_RANGE_FLAG_EXECUTE: u32 = 0x4;
pub const WHV_MAP_GPA_RANGE_FLAG_TRACK_DIRTY_PAGES: u32 = 0x8;

pub const WHV_MAP_GPA_RANGE_FLAG_RWX: u32 =
    WHV_MAP_GPA_RANGE_FLAG_READ | WHV_MAP_GPA_RANGE_FLAG_WRITE | WHV_MAP_GPA_RANGE_FLAG_EXECUTE;

// ---------------------------------------------------------------------------
// Register names & values (x64)
// ---------------------------------------------------------------------------

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WHV_REGISTER_NAME {
    Rax = 0x0000_0000,
    Rcx = 0x0000_0001,
    Rdx = 0x0000_0002,
    Rbx = 0x0000_0003,
    Rsp = 0x0000_0004,
    Rbp = 0x0000_0005,
    Rsi = 0x0000_0006,
    Rdi = 0x0000_0007,
    R8 = 0x0000_0008,
    R9 = 0x0000_0009,
    R10 = 0x0000_000A,
    R11 = 0x0000_000B,
    R12 = 0x0000_000C,
    R13 = 0x0000_000D,
    R14 = 0x0000_000E,
    R15 = 0x0000_000F,
    Rip = 0x0000_0010,
    Rflags = 0x0000_0011,
    Es = 0x0000_0012,
    Cs = 0x0000_0013,
    Ss = 0x0000_0014,
    Ds = 0x0000_0015,
    Fs = 0x0000_0016,
    Gs = 0x0000_0017,
    Ldtr = 0x0000_0018,
    Tr = 0x0000_0019,
    Idtr = 0x0000_001A,
    Gdtr = 0x0000_001B,
    Cr0 = 0x0000_001C,
    Cr2 = 0x0000_001D,
    Cr3 = 0x0000_001E,
    Cr4 = 0x0000_001F,
    Cr8 = 0x0000_0020,
    Dr0 = 0x0000_0021,
    Dr1 = 0x0000_0022,
    Dr2 = 0x0000_0023,
    Dr3 = 0x0000_0024,
    Dr6 = 0x0000_0025,
    Dr7 = 0x0000_0026,
    Xcr0 = 0x0000_0027,
    Efer = 0x0000_2001,
    KernelGsBase = 0x0000_2002,
    ApicBase = 0x0000_2003,
    Pat = 0x0000_2004,
    SysenterCs = 0x0000_2005,
    SysenterEip = 0x0000_2006,
    SysenterEsp = 0x0000_2007,
    Star = 0x0000_2008,
    Lstar = 0x0000_2009,
    Cstar = 0x0000_200A,
    Sfmask = 0x0000_200B,
    PendingInterruption = 0x8000_0000,
    InterruptState = 0x8000_0001,
    InternalActivityState = 0x8000_0002,
    DeliverabilityNotifications = 0x8000_0004,
}

#[repr(C, align(16))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WHV_UINT128 {
    pub low64: u64,
    pub high64: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WHV_X64_SEGMENT_REGISTER {
    pub base: u64,
    pub limit: u32,
    pub selector: u16,
    pub attributes: u16,
}

impl WHV_X64_SEGMENT_REGISTER {
    /// Pack x86 descriptor attributes into WHPX's 16-bit bitfield format:
    /// `[3:0]=type, [4]=S, [6:5]=DPL, [7]=P, [11:8]=0, [12]=AVL, [13]=L, [14]=D/B, [15]=G`.
    pub const fn from_gdt_entry(selector: u16, entry: u64) -> Self {
        let base = ((entry >> 32) & 0xff00_0000) | ((entry >> 16) & 0x00ff_ffff);
        let raw_limit = (((entry >> 32) & 0x000f_0000) | (entry & 0xffff)) as u32;
        let g = ((entry >> 55) & 1) as u16;
        let limit = if g != 0 {
            (raw_limit << 12) | 0xfff
        } else {
            raw_limit
        };
        let seg_type = ((entry >> 40) & 0x0f) as u16;
        let s = ((entry >> 44) & 1) as u16;
        let dpl = ((entry >> 45) & 0x03) as u16;
        let p = ((entry >> 47) & 1) as u16;
        let avl = ((entry >> 52) & 1) as u16;
        let l = ((entry >> 53) & 1) as u16;
        let db = ((entry >> 54) & 1) as u16;
        let attributes = seg_type
            | (s << 4)
            | (dpl << 5)
            | (p << 7)
            | (avl << 12)
            | (l << 13)
            | (db << 14)
            | (g << 15);
        Self {
            base,
            limit,
            selector,
            attributes,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WHV_X64_TABLE_REGISTER {
    pub pad: [u16; 3],
    pub limit: u16,
    pub base: u64,
}

#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub union WHV_REGISTER_VALUE {
    pub reg128: WHV_UINT128,
    pub reg64: u64,
    pub reg32: u32,
    pub reg16: u16,
    pub reg8: u8,
    pub segment: WHV_X64_SEGMENT_REGISTER,
    pub table: WHV_X64_TABLE_REGISTER,
}

impl Default for WHV_REGISTER_VALUE {
    fn default() -> Self {
        Self {
            reg128: WHV_UINT128::default(),
        }
    }
}

impl WHV_REGISTER_VALUE {
    #[inline]
    pub const fn u64(value: u64) -> Self {
        Self { reg64: value }
    }

    #[inline]
    pub const fn segment(seg: WHV_X64_SEGMENT_REGISTER) -> Self {
        Self { segment: seg }
    }

    #[inline]
    pub const fn table(tbl: WHV_X64_TABLE_REGISTER) -> Self {
        Self { table: tbl }
    }
}

// ---------------------------------------------------------------------------
// VP exit reasons & exit contexts
// ---------------------------------------------------------------------------

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WHV_RUN_VP_EXIT_REASON {
    None = 0x0000_0000,
    MemoryAccess = 0x0000_0001,
    X64IoPortAccess = 0x0000_0002,
    UnrecoverableException = 0x0000_0004,
    InvalidVpRegisterValue = 0x0000_0005,
    UnsupportedFeature = 0x0000_0006,
    X64InterruptWindow = 0x0000_0007,
    X64Halt = 0x0000_0008,
    X64ApicEoi = 0x0000_0009,
    SynicSintDeliverable = 0x0000_000A,
    X64MsrAccess = 0x0000_1000,
    X64Cpuid = 0x0000_1001,
    Exception = 0x0000_1002,
    X64Rdtsc = 0x0000_1003,
    X64ApicSmiTrap = 0x0000_1004,
    Hypercall = 0x0000_1005,
    X64ApicInitSipiTrap = 0x0000_1006,
    Canceled = 0x0000_2001,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct WHV_VP_EXIT_CONTEXT {
    pub execution_state: u16,
    pub instruction_length_and_cr8: u8,
    pub reserved: u8,
    pub reserved2: u32,
    pub cs: WHV_X64_SEGMENT_REGISTER,
    pub rip: u64,
    pub rflags: u64,
}

impl WHV_VP_EXIT_CONTEXT {
    #[inline]
    pub const fn instruction_length(&self) -> u8 {
        self.instruction_length_and_cr8 & 0x0f
    }
}

pub const WHV_MEMORY_ACCESS_TYPE_READ: u32 = 0;
pub const WHV_MEMORY_ACCESS_TYPE_WRITE: u32 = 1;
pub const WHV_MEMORY_ACCESS_TYPE_EXECUTE: u32 = 2;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct WHV_MEMORY_ACCESS_CONTEXT {
    pub instruction_byte_count: u8,
    pub reserved: [u8; 3],
    pub instruction_bytes: [u8; 16],
    pub access_info: u32,
    pub gpa: u64,
    pub gva: u64,
}

impl WHV_MEMORY_ACCESS_CONTEXT {
    #[inline]
    pub const fn access_type(&self) -> u32 {
        self.access_info & 0x03
    }

    #[inline]
    pub const fn gpa_unmapped(&self) -> bool {
        (self.access_info & (1 << 2)) != 0
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct WHV_X64_IO_PORT_ACCESS_CONTEXT {
    pub instruction_byte_count: u8,
    pub reserved: [u8; 3],
    pub instruction_bytes: [u8; 16],
    pub access_info: u32,
    pub port_number: u16,
    pub reserved2: [u16; 3],
    pub rax: u64,
    pub rcx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub ds: WHV_X64_SEGMENT_REGISTER,
    pub es: WHV_X64_SEGMENT_REGISTER,
}

impl WHV_X64_IO_PORT_ACCESS_CONTEXT {
    #[inline]
    pub const fn is_write(&self) -> bool {
        (self.access_info & 1) != 0
    }

    #[inline]
    pub const fn access_size(&self) -> usize {
        ((self.access_info >> 1) & 0x07) as usize
    }

    #[inline]
    pub const fn string_op(&self) -> bool {
        (self.access_info & (1 << 4)) != 0
    }

    #[inline]
    pub const fn rep_prefix(&self) -> bool {
        (self.access_info & (1 << 5)) != 0
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct WHV_X64_MSR_ACCESS_CONTEXT {
    pub access_info: u32,
    pub msr_number: u32,
    pub rax: u64,
    pub rdx: u64,
}

impl WHV_X64_MSR_ACCESS_CONTEXT {
    #[inline]
    pub const fn is_write(&self) -> bool {
        (self.access_info & 1) != 0
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct WHV_X64_CPUID_ACCESS_CONTEXT {
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rbx: u64,
    pub default_result_rax: u64,
    pub default_result_rcx: u64,
    pub default_result_rdx: u64,
    pub default_result_rbx: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct WHV_RUN_VP_CANCELED_CONTEXT {
    pub cancel_reason: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union WHV_RUN_VP_EXIT_CONTEXT_UNION {
    pub memory_access: WHV_MEMORY_ACCESS_CONTEXT,
    pub io_port: WHV_X64_IO_PORT_ACCESS_CONTEXT,
    pub msr_access: WHV_X64_MSR_ACCESS_CONTEXT,
    pub cpuid_access: WHV_X64_CPUID_ACCESS_CONTEXT,
    pub cancel_reason: WHV_RUN_VP_CANCELED_CONTEXT,
    pub pad: [u8; 192],
}

impl Default for WHV_RUN_VP_EXIT_CONTEXT_UNION {
    fn default() -> Self {
        Self { pad: [0u8; 192] }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WHV_RUN_VP_EXIT_CONTEXT {
    pub exit_reason: WHV_RUN_VP_EXIT_REASON,
    pub reserved: u32,
    pub vp_context: WHV_VP_EXIT_CONTEXT,
    pub u: WHV_RUN_VP_EXIT_CONTEXT_UNION,
}

impl Default for WHV_RUN_VP_EXIT_CONTEXT {
    fn default() -> Self {
        Self {
            exit_reason: WHV_RUN_VP_EXIT_REASON::None,
            reserved: 0,
            vp_context: WHV_VP_EXIT_CONTEXT::default(),
            u: WHV_RUN_VP_EXIT_CONTEXT_UNION::default(),
        }
    }
}

// ---------------------------------------------------------------------------
// Interrupt injection
// ---------------------------------------------------------------------------

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WHV_INTERRUPT_TYPE {
    Fixed = 0,
    LowestPriority = 1,
    Nmi = 4,
    Init = 5,
    Sipi = 6,
    LocalInt1 = 9,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WHV_INTERRUPT_CONTROL {
    pub type_and_flags: u64,
    pub destination: u32,
    pub vector: u32,
}

impl WHV_INTERRUPT_CONTROL {
    /// Construct a fixed edge-triggered physical-destination interrupt.
    pub const fn fixed(vector: u8, destination_apic_id: u32) -> Self {
        Self {
            type_and_flags: WHV_INTERRUPT_TYPE::Fixed as u64,
            destination: destination_apic_id,
            vector: vector as u32,
        }
    }
}

// ---------------------------------------------------------------------------
// Native WinHvPlatform.dll bindings (Windows only)
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
#[link(name = "WinHvPlatform")]
extern "system" {
    pub fn WHvGetCapability(
        CapabilityCode: WHV_CAPABILITY_CODE,
        CapabilityBuffer: *mut c_void,
        CapabilityBufferSizeInBytes: u32,
        WrittenSizeInBytes: *mut u32,
    ) -> HRESULT;

    pub fn WHvCreatePartition(Partition: *mut WHV_PARTITION_HANDLE) -> HRESULT;

    pub fn WHvSetPartitionProperty(
        Partition: WHV_PARTITION_HANDLE,
        PropertyCode: WHV_PARTITION_PROPERTY_CODE,
        PropertyBuffer: *const c_void,
        PropertyBufferSizeInBytes: u32,
    ) -> HRESULT;

    pub fn WHvSetupPartition(Partition: WHV_PARTITION_HANDLE) -> HRESULT;

    pub fn WHvDeletePartition(Partition: WHV_PARTITION_HANDLE) -> HRESULT;

    pub fn WHvMapGpaRange(
        Partition: WHV_PARTITION_HANDLE,
        SourceAddress: *const c_void,
        GuestAddress: u64,
        SizeInBytes: u64,
        Flags: u32,
    ) -> HRESULT;

    pub fn WHvUnmapGpaRange(
        Partition: WHV_PARTITION_HANDLE,
        GuestAddress: u64,
        SizeInBytes: u64,
    ) -> HRESULT;

    pub fn WHvCreateVirtualProcessor(
        Partition: WHV_PARTITION_HANDLE,
        VpIndex: u32,
        Flags: u32,
    ) -> HRESULT;

    pub fn WHvDeleteVirtualProcessor(Partition: WHV_PARTITION_HANDLE, VpIndex: u32) -> HRESULT;

    pub fn WHvSetVirtualProcessorRegisters(
        Partition: WHV_PARTITION_HANDLE,
        VpIndex: u32,
        RegisterNames: *const WHV_REGISTER_NAME,
        RegisterCount: u32,
        RegisterValues: *const WHV_REGISTER_VALUE,
    ) -> HRESULT;

    pub fn WHvGetVirtualProcessorRegisters(
        Partition: WHV_PARTITION_HANDLE,
        VpIndex: u32,
        RegisterNames: *const WHV_REGISTER_NAME,
        RegisterCount: u32,
        RegisterValues: *mut WHV_REGISTER_VALUE,
    ) -> HRESULT;

    pub fn WHvRunVirtualProcessor(
        Partition: WHV_PARTITION_HANDLE,
        VpIndex: u32,
        ExitContext: *mut c_void,
        ExitContextSizeInBytes: u32,
    ) -> HRESULT;

    pub fn WHvCancelRunVirtualProcessor(
        Partition: WHV_PARTITION_HANDLE,
        VpIndex: u32,
        Flags: u32,
    ) -> HRESULT;

    pub fn WHvRequestInterrupt(
        Partition: WHV_PARTITION_HANDLE,
        Interrupt: *const WHV_INTERRUPT_CONTROL,
        InterruptControlSize: u32,
    ) -> HRESULT;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    #[test]
    fn whpx_abi_struct_layouts_match_winhvplatform_defs() {
        assert_eq!(size_of::<WHV_UINT128>(), 16);
        assert_eq!(align_of::<WHV_UINT128>(), 16);
        assert_eq!(size_of::<WHV_X64_SEGMENT_REGISTER>(), 16);
        assert_eq!(size_of::<WHV_X64_TABLE_REGISTER>(), 16);
        assert_eq!(size_of::<WHV_REGISTER_VALUE>(), 16);
        assert_eq!(align_of::<WHV_REGISTER_VALUE>(), 16);
        assert_eq!(size_of::<WHV_VP_EXIT_CONTEXT>(), 40);
        assert_eq!(size_of::<WHV_MEMORY_ACCESS_CONTEXT>(), 40);
        assert_eq!(offset_of!(WHV_MEMORY_ACCESS_CONTEXT, access_info), 20);
        assert_eq!(offset_of!(WHV_MEMORY_ACCESS_CONTEXT, gpa), 24);
        assert_eq!(offset_of!(WHV_MEMORY_ACCESS_CONTEXT, gva), 32);
        assert_eq!(size_of::<WHV_X64_IO_PORT_ACCESS_CONTEXT>(), 96);
        assert_eq!(offset_of!(WHV_X64_IO_PORT_ACCESS_CONTEXT, port_number), 24);
        assert_eq!(offset_of!(WHV_X64_IO_PORT_ACCESS_CONTEXT, rax), 32);
        assert_eq!(size_of::<WHV_X64_MSR_ACCESS_CONTEXT>(), 24);
        assert_eq!(size_of::<WHV_X64_CPUID_ACCESS_CONTEXT>(), 64);
        assert_eq!(size_of::<WHV_INTERRUPT_CONTROL>(), 16);
        assert_eq!(size_of::<WHV_RUN_VP_EXIT_CONTEXT>(), 240);
        assert_eq!(offset_of!(WHV_RUN_VP_EXIT_CONTEXT, vp_context), 8);
        assert_eq!(offset_of!(WHV_RUN_VP_EXIT_CONTEXT, u), 48);
    }

    #[test]
    fn whpx_register_and_exit_enum_values_match_spec() {
        assert_eq!(WHV_REGISTER_NAME::Rax as u32, 0);
        assert_eq!(WHV_REGISTER_NAME::Rip as u32, 16);
        assert_eq!(WHV_REGISTER_NAME::Rflags as u32, 17);
        assert_eq!(WHV_REGISTER_NAME::Gdtr as u32, 27);
        assert_eq!(WHV_REGISTER_NAME::Cr0 as u32, 28);
        assert_eq!(WHV_REGISTER_NAME::Cr3 as u32, 30);
        assert_eq!(WHV_REGISTER_NAME::Cr4 as u32, 31);
        assert_eq!(WHV_REGISTER_NAME::Efer as u32, 0x2001);
        assert_eq!(WHV_RUN_VP_EXIT_REASON::MemoryAccess as u32, 1);
        assert_eq!(WHV_RUN_VP_EXIT_REASON::X64IoPortAccess as u32, 2);
        assert_eq!(WHV_RUN_VP_EXIT_REASON::X64Halt as u32, 8);
        assert_eq!(WHV_RUN_VP_EXIT_REASON::X64MsrAccess as u32, 0x1000);
        assert_eq!(WHV_RUN_VP_EXIT_REASON::X64Cpuid as u32, 0x1001);
        assert_eq!(WHV_RUN_VP_EXIT_REASON::Canceled as u32, 0x2001);
    }

    #[test]
    fn segment_register_decodes_64bit_code_descriptor() {
        let cs_entry = crate::whpx::boot::GDT[1];
        let cs = WHV_X64_SEGMENT_REGISTER::from_gdt_entry(0x08, cs_entry);
        assert_eq!(cs.selector, 0x08);
        assert_eq!(cs.base, 0);
        assert_eq!(cs.limit, 0xffff_ffff);
        // type=0xb, S=1, DPL=0, P=1, L=1, D/B=0, G=1 -> 0xA09B
        assert_eq!(cs.attributes, 0xA09B);
    }
}
