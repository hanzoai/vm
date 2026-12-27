//! Linux x86 boot protocol: the zero page, the e820 map, and the GDT and
//! identity page tables the kernel's 64-bit entry point expects.
//! See Documentation/arch/x86/boot.rst.

use linux_loader::loader::bootparam::{boot_e820_entry, boot_params};
use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

use super::{HIGH_RAM_START, MMIO_HOLE_START};
use crate::error::VzError;

pub const GDT_ADDR: u64 = 0x500;
pub const IDT_ADDR: u64 = 0x520;
pub const ZERO_PAGE: u64 = 0x7000;
pub const STACK: u64 = 0x8ff0;
pub const PML4_ADDR: u64 = 0x9000;
const PDPT_ADDR: u64 = 0xa000;
const PD_ADDR: u64 = 0xb000;
pub const CMDLINE_ADDR: u64 = 0x20000;
/// The top of conventional memory; the extended BIOS data area follows.
pub const EBDA_START: u64 = 0x9fc00;
pub const HIMEM_START: u64 = 0x10_0000;

const E820_RAM: u32 = 1;
const KERNEL_BOOT_FLAG_MAGIC: u16 = 0xaa55;
const KERNEL_HDR_MAGIC: u32 = 0x5372_6448; // "HdrS"
const KERNEL_HDR_VERSION: u16 = 0x020f;
const KERNEL_LOADER_OTHER: u8 = 0xff;
const KERNEL_MIN_ALIGNMENT: u32 = 0x100_0000;

/// Null, 64-bit code, data, TSS: selectors 0x00, 0x08, 0x10, 0x18.
pub const GDT: [u64; 4] = [
    gdt_entry(0, 0, 0),
    gdt_entry(0xa09b, 0, 0xfffff),
    gdt_entry(0xc093, 0, 0xfffff),
    gdt_entry(0x808b, 0, 0xfffff),
];

pub const fn gdt_entry(flags: u16, base: u32, limit: u32) -> u64 {
    ((base as u64 & 0xff00_0000) << 32)
        | ((flags as u64 & 0xf0ff) << 40)
        | ((limit as u64 & 0x000f_0000) << 32)
        | ((base as u64 & 0x00ff_ffff) << 16)
        | (limit as u64 & 0xffff)
}

/// The KVM view of GDT entry `index`.
pub fn segment(index: usize) -> kvm_bindings::kvm_segment {
    let e = GDT[index];
    let bit = |n: u32| ((e >> n) & 1) as u8;
    let g = bit(55);
    let limit = (((e >> 32) & 0x000f_0000) | (e & 0xffff)) as u32;
    let present = bit(47);
    kvm_bindings::kvm_segment {
        base: ((e >> 32) & 0xff00_0000) | ((e >> 16) & 0x00ff_ffff),
        limit: if g == 1 { (limit << 12) | 0xfff } else { limit },
        selector: (index * 8) as u16,
        type_: ((e >> 40) & 0xf) as u8,
        present,
        dpl: ((e >> 45) & 3) as u8,
        db: bit(54),
        s: bit(44),
        l: bit(53),
        g,
        avl: bit(52),
        unusable: (present == 0) as u8,
        padding: 0,
    }
}

/// RAM as the guest sees it: conventional memory, everything from 1 MiB to
/// the MMIO hole, and what is left above 4 GiB.
pub fn e820(memory_bytes: u64) -> Vec<(u64, u64)> {
    let low_end = memory_bytes.min(MMIO_HOLE_START);
    let mut map = vec![(0, EBDA_START), (HIMEM_START, low_end - HIMEM_START)];
    if memory_bytes > low_end {
        map.push((HIGH_RAM_START, memory_bytes - low_end));
    }
    map
}

#[cfg(test)]
pub fn boot_params(
    memory_bytes: u64,
    cmdline_len: usize,
    initrd: Option<(u64, u64)>,
    rsdp: u64,
) -> boot_params {
    boot_params_with_bzimage(memory_bytes, cmdline_len, initrd, rsdp, None)
}

pub fn boot_params_with_bzimage(
    memory_bytes: u64,
    cmdline_len: usize,
    initrd: Option<(u64, u64)>,
    rsdp: u64,
    bz_hdr: Option<&super::bzimage::BzImageHeader>,
) -> boot_params {
    let mut params = boot_params::default();
    if let Some(h) = bz_hdr {
        params.hdr.setup_sects = h.setup_sects;
        params.hdr.boot_flag = h.boot_flag;
        params.hdr.jump = h.jump;
        params.hdr.header = h.header;
        params.hdr.version = h.version;
        params.hdr.loadflags = h.loadflags | 0x01 | 0x40 | 0x80; // LOADED_HIGH | KEEP_SEGMENTS | CAN_USE_HEAP
        params.hdr.heap_end_ptr = 0xfe00;
        params.hdr.code32_start = h.code32_start;
        params.hdr.initrd_addr_max = h.initrd_addr_max;
        params.hdr.kernel_alignment = h.kernel_alignment;
        params.hdr.relocatable_kernel = h.relocatable_kernel;
        params.hdr.min_alignment = h.min_alignment;
        params.hdr.xloadflags = h.xloadflags;
        params.hdr.payload_offset = h.payload_offset;
        params.hdr.payload_length = h.payload_length;
        params.hdr.pref_address = h.pref_address;
        params.hdr.init_size = h.init_size;
    } else {
        params.hdr.boot_flag = KERNEL_BOOT_FLAG_MAGIC;
        params.hdr.header = KERNEL_HDR_MAGIC;
        params.hdr.version = KERNEL_HDR_VERSION;
        params.hdr.kernel_alignment = KERNEL_MIN_ALIGNMENT;
    }
    params.hdr.type_of_loader = KERNEL_LOADER_OTHER;
    params.hdr.cmd_line_ptr = CMDLINE_ADDR as u32;
    params.hdr.cmdline_size = cmdline_len as u32;
    if let Some((addr, size)) = initrd {
        params.hdr.ramdisk_image = addr as u32;
        params.hdr.ramdisk_size = size as u32;
    }
    params.acpi_rsdp_addr = rsdp;
    let map = e820(memory_bytes);
    for (i, &(addr, size)) in map.iter().enumerate() {
        params.e820_table[i] = boot_e820_entry {
            addr,
            size,
            type_: E820_RAM,
        };
    }
    params.e820_entries = map.len() as u8;
    params
}

pub fn write_boot_params(mem: &GuestMemoryMmap, params: &boot_params) -> Result<(), VzError> {
    mem.write_obj(*params, GuestAddress(ZERO_PAGE))
        .map_err(|e| VzError::new(format!("failed to write the zero page: {e}")))
}

/// Identity-map the first GiB with 2 MiB pages: enough for the kernel's
/// entry code, which builds its own tables.
pub fn write_page_tables(mem: &GuestMemoryMmap) -> Result<(), VzError> {
    let err = |e| VzError::new(format!("failed to write page tables: {e}"));
    mem.write_obj(PDPT_ADDR | 0x03, GuestAddress(PML4_ADDR))
        .map_err(err)?;
    mem.write_obj(PD_ADDR | 0x03, GuestAddress(PDPT_ADDR))
        .map_err(err)?;
    let mut pd = [0u8; 512 * 8];
    for i in 0..512u64 {
        let entry = ((i << 21) | 0x83).to_le_bytes();
        let off = i as usize * 8;
        pd[off..off + 8].copy_from_slice(&entry);
    }
    mem.write_slice(&pd, GuestAddress(PD_ADDR)).map_err(err)?;
    Ok(())
}

pub fn write_gdt(mem: &GuestMemoryMmap) -> Result<(), VzError> {
    let err = |e| VzError::new(format!("failed to write the GDT: {e}"));
    for (i, entry) in GDT.iter().enumerate() {
        mem.write_obj(*entry, GuestAddress(GDT_ADDR + i as u64 * 8))
            .map_err(err)?;
    }
    mem.write_obj(0u64, GuestAddress(IDT_ADDR)).map_err(err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_segment_is_64_bit_flat() {
        let cs = segment(1);
        assert_eq!(
            (cs.selector, cs.type_, cs.l, cs.db, cs.s, cs.present, cs.g),
            (0x08, 0xb, 1, 0, 1, 1, 1)
        );
        assert_eq!((cs.base, cs.limit), (0, 0xffff_ffff));
        let ds = segment(2);
        assert_eq!((ds.selector, ds.type_, ds.l, ds.db), (0x10, 0x3, 0, 1));
        let tr = segment(3);
        assert_eq!((tr.selector, tr.type_, tr.s), (0x18, 0xb, 0));
        assert_eq!(segment(0).unusable, 1);
    }

    #[test]
    fn e820_leaves_the_bios_area_and_mmio_hole_out() {
        assert_eq!(
            e820(1 << 30),
            vec![(0, EBDA_START), (HIMEM_START, (1 << 30) - HIMEM_START)]
        );
        let map = e820(8 << 30);
        assert_eq!(map[1], (HIMEM_START, MMIO_HOLE_START - HIMEM_START));
        assert_eq!(map[2], (HIGH_RAM_START, (8 << 30) - MMIO_HOLE_START));
        let total: u64 = map.iter().map(|&(_, size)| size).sum();
        assert_eq!(total, (8 << 30) - (HIMEM_START - EBDA_START));
    }

    #[test]
    fn zero_page_points_at_cmdline_initrd_and_rsdp() {
        let p = boot_params(2 << 30, 100, Some((0x7000_0000, 4096)), 0xe0000);
        let hdr = p.hdr;
        assert_eq!({ hdr.boot_flag }, 0xaa55);
        assert_eq!({ hdr.header }, KERNEL_HDR_MAGIC);
        assert_eq!({ hdr.cmd_line_ptr }, CMDLINE_ADDR as u32);
        assert_eq!({ hdr.cmdline_size }, 100);
        assert_eq!(
            ({ hdr.ramdisk_image }, { hdr.ramdisk_size }),
            (0x7000_0000, 4096)
        );
        assert_eq!({ p.acpi_rsdp_addr }, 0xe0000);
        assert_eq!(p.e820_entries, 2);
    }

    #[test]
    fn zero_page_preserves_bzimage_setup_header_fields() {
        let hdr = super::super::bzimage::BzImageHeader {
            setup_sects: 8,
            boot_flag: KERNEL_BOOT_FLAG_MAGIC,
            jump: 0x64eb,
            header: KERNEL_HDR_MAGIC,
            version: 0x020f,
            loadflags: 0x01,
            code32_start: 0x0020_0000,
            initrd_addr_max: 0x37ff_ffff,
            kernel_alignment: 0x0020_0000,
            relocatable_kernel: 1,
            min_alignment: 21,
            xloadflags: super::super::bzimage::XLF_KERNEL_64,
            cmdline_size: 2048,
            payload_offset: 0x26c,
            payload_length: 0x40_0000,
            pref_address: 0x0100_0000,
            init_size: 0x0200_0000,
        };
        let p =
            boot_params_with_bzimage(2 << 30, 128, Some((0x3000_0000, 8192)), 0xe0000, Some(&hdr));
        let got = p.hdr;
        assert_eq!(got.setup_sects, 8);
        assert_eq!({ got.code32_start }, 0x0020_0000);
        assert_eq!({ got.initrd_addr_max }, 0x37ff_ffff);
        assert_eq!({ got.init_size }, 0x0200_0000);
        assert_eq!({ got.heap_end_ptr }, 0xfe00);
        assert_eq!(got.loadflags & 0xc1, 0xc1);
        assert_eq!(got.type_of_loader, KERNEL_LOADER_OTHER);
    }

    #[test]
    fn page_tables_identity_map_the_first_gib() {
        let mem = GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), 1 << 20)]).unwrap();
        write_page_tables(&mem).unwrap();
        let pml4: u64 = mem.read_obj(GuestAddress(PML4_ADDR)).unwrap();
        assert_eq!(pml4, PDPT_ADDR | 3);
        let pd_last: u64 = mem.read_obj(GuestAddress(PD_ADDR + 511 * 8)).unwrap();
        assert_eq!(pd_last, (511 << 21) | 0x83);
    }
}
