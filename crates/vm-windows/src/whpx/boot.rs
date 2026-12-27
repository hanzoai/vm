//! Platform-neutral x86_64 long-mode boot setup for WHPX.
//!
//! Writes the 64-bit GDT, 2 MiB identity page tables, Linux `boot_params` zero
//! page, E820 memory map, kernel command line, and loads ELF64 (`vmlinux`) or
//! 64-bit `bzImage` kernels directly into guest physical memory.

use crate::whpx::ffi::WHV_X64_SEGMENT_REGISTER;

/// Guest physical memory layout matching `vm-linux` x86_64.
pub const GDT_ADDR: u64 = 0x500;
pub const IDT_ADDR: u64 = 0x520;
pub const ZERO_PAGE: u64 = 0x7000;
pub const STACK: u64 = 0x8ff0;
pub const PML4_ADDR: u64 = 0x9000;
pub const PDPT_ADDR: u64 = 0xa000;
pub const PD_ADDR: u64 = 0xb000;
pub const CMDLINE_ADDR: u64 = 0x20000;
pub const EBDA_START: u64 = 0x9fc00;
pub const HIMEM_START: u64 = 0x10_0000;
pub const MMIO_HOLE_START: u64 = 0xc000_0000; // 3 GiB
pub const HIGH_RAM_START: u64 = 0x1_0000_0000; // 4 GiB

/// Virtio-MMIO device slot base and spacing on WHPX.
pub const VIRTIO_MMIO_BASE: u64 = 0xd000_0000;
pub const VIRTIO_MMIO_STRIDE: u64 = 0x1000;
pub const VIRTIO_MMIO_IRQ_BASE: u32 = 5;

/// Linux zero-page (`struct boot_params`) byte offsets.
pub const ZERO_PAGE_SIZE: usize = 4096;
pub const BP_ACPI_RSDP_ADDR: usize = 0x070;
pub const BP_E820_ENTRIES: usize = 0x1e8;
pub const BP_SETUP_SECTS: usize = 0x1f1;
pub const BP_BOOT_FLAG: usize = 0x1fe;
pub const BP_JUMP: usize = 0x200;
pub const BP_HEADER: usize = 0x202;
pub const BP_VERSION: usize = 0x206;
pub const BP_TYPE_OF_LOADER: usize = 0x210;
pub const BP_LOADFLAGS: usize = 0x211;
pub const BP_CODE32_START: usize = 0x214;
pub const BP_RAMDISK_IMAGE: usize = 0x218;
pub const BP_RAMDISK_SIZE: usize = 0x21c;
pub const BP_HEAP_END_PTR: usize = 0x224;
pub const BP_CMD_LINE_PTR: usize = 0x228;
pub const BP_INITRD_ADDR_MAX: usize = 0x22c;
pub const BP_KERNEL_ALIGNMENT: usize = 0x230;
pub const BP_RELOCATABLE_KERNEL: usize = 0x234;
pub const BP_MIN_ALIGNMENT: usize = 0x235;
pub const BP_XLOADFLAGS: usize = 0x236;
pub const BP_CMDLINE_SIZE: usize = 0x238;
pub const BP_PAYLOAD_OFFSET: usize = 0x248;
pub const BP_PAYLOAD_LENGTH: usize = 0x24c;
pub const BP_PREF_ADDRESS: usize = 0x258;
pub const BP_INIT_SIZE: usize = 0x260;
pub const BP_E820_TABLE: usize = 0x2d0;
pub const E820_ENTRY_SIZE: usize = 20;
pub const E820_RAM: u32 = 1;

pub const BOOT_FLAG_MAGIC: u16 = 0xaa55;
pub const HEADER_MAGIC_HDRS: u32 = 0x5372_6448; // "HdrS"
pub const KERNEL_HDR_VERSION: u16 = 0x020f;
pub const KERNEL_LOADER_OTHER: u8 = 0xff;
pub const KERNEL_MIN_ALIGNMENT: u32 = 0x0100_0000;
pub const XLF_KERNEL_64: u16 = 1 << 0;
pub const DEFAULT_INITRD_ADDR_MAX: u64 = 0x37ff_ffff;
pub const BZIMAGE_ENTRY64_OFFSET: u64 = 0x200;

/// Control register / EFER constants for 64-bit long mode entry.
pub const CR0_PE: u64 = 1 << 0;
pub const CR0_PG: u64 = 1 << 31;
pub const CR4_PAE: u64 = 1 << 5;
pub const EFER_LME: u64 = 1 << 8;
pub const EFER_LMA: u64 = 1 << 10;

/// Null, 64-bit code, data, TSS: selectors `0x00`, `0x08`, `0x10`, `0x18`.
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

pub const fn segment(index: usize) -> WHV_X64_SEGMENT_REGISTER {
    WHV_X64_SEGMENT_REGISTER::from_gdt_entry((index * 8) as u16, GDT[index])
}

/// Guest physical memory map: conventional RAM, 1 MiB to MMIO hole, and high
/// RAM above 4 GiB if guest memory exceeds 3 GiB.
pub fn e820(memory_bytes: u64) -> Vec<(u64, u64)> {
    let low_end = memory_bytes.min(MMIO_HOLE_START);
    let mut map = Vec::with_capacity(3);
    if low_end > 0 {
        map.push((0, low_end.min(EBDA_START)));
    }
    if low_end > HIMEM_START {
        map.push((HIMEM_START, low_end - HIMEM_START));
    }
    if memory_bytes > low_end {
        map.push((HIGH_RAM_START, memory_bytes - low_end));
    }
    map
}

/// Build the 4 KiB Linux `boot_params` zero page.
pub fn build_boot_params(
    memory_bytes: u64,
    cmdline_len: usize,
    initrd: Option<(u64, u64)>,
    rsdp: u64,
    bz_hdr: Option<&BzImageHeader>,
) -> [u8; ZERO_PAGE_SIZE] {
    let mut bp = [0u8; ZERO_PAGE_SIZE];
    if let Some(h) = bz_hdr {
        bp[BP_SETUP_SECTS] = h.setup_sects;
        put_u16(&mut bp, BP_BOOT_FLAG, h.boot_flag);
        put_u16(&mut bp, BP_JUMP, h.jump);
        put_u32(&mut bp, BP_HEADER, h.header);
        put_u16(&mut bp, BP_VERSION, h.version);
        bp[BP_LOADFLAGS] = h.loadflags | 0x01 | 0x40 | 0x80; // LOADED_HIGH | KEEP_SEGMENTS | CAN_USE_HEAP
        put_u16(&mut bp, BP_HEAP_END_PTR, 0xfe00);
        put_u32(&mut bp, BP_CODE32_START, h.code32_start);
        put_u32(&mut bp, BP_INITRD_ADDR_MAX, h.initrd_addr_max);
        put_u32(&mut bp, BP_KERNEL_ALIGNMENT, h.kernel_alignment);
        bp[BP_RELOCATABLE_KERNEL] = h.relocatable_kernel;
        bp[BP_MIN_ALIGNMENT] = h.min_alignment;
        put_u16(&mut bp, BP_XLOADFLAGS, h.xloadflags);
        put_u32(&mut bp, BP_PAYLOAD_OFFSET, h.payload_offset);
        put_u32(&mut bp, BP_PAYLOAD_LENGTH, h.payload_length);
        put_u64(&mut bp, BP_PREF_ADDRESS, h.pref_address);
        put_u32(&mut bp, BP_INIT_SIZE, h.init_size);
    } else {
        put_u16(&mut bp, BP_BOOT_FLAG, BOOT_FLAG_MAGIC);
        put_u32(&mut bp, BP_HEADER, HEADER_MAGIC_HDRS);
        put_u16(&mut bp, BP_VERSION, KERNEL_HDR_VERSION);
        put_u32(&mut bp, BP_KERNEL_ALIGNMENT, KERNEL_MIN_ALIGNMENT);
    }
    bp[BP_TYPE_OF_LOADER] = KERNEL_LOADER_OTHER;
    put_u32(&mut bp, BP_CMD_LINE_PTR, CMDLINE_ADDR as u32);
    put_u32(&mut bp, BP_CMDLINE_SIZE, cmdline_len as u32);
    if let Some((addr, size)) = initrd {
        put_u32(&mut bp, BP_RAMDISK_IMAGE, addr as u32);
        put_u32(&mut bp, BP_RAMDISK_SIZE, size as u32);
    }
    put_u64(&mut bp, BP_ACPI_RSDP_ADDR, rsdp);

    let map = e820(memory_bytes);
    bp[BP_E820_ENTRIES] = map.len() as u8;
    for (i, &(addr, size)) in map.iter().enumerate() {
        let off = BP_E820_TABLE + i * E820_ENTRY_SIZE;
        put_u64(&mut bp, off, addr);
        put_u64(&mut bp, off + 8, size);
        put_u32(&mut bp, off + 16, E820_RAM);
    }
    bp
}

/// Write the 64-bit GDT and empty IDT marker into guest RAM.
pub fn write_gdt(mem: &mut [u8]) -> Result<(), String> {
    for (i, &entry) in GDT.iter().enumerate() {
        write_bytes(mem, GDT_ADDR + (i as u64) * 8, &entry.to_le_bytes())?;
    }
    write_bytes(mem, IDT_ADDR, &0u64.to_le_bytes())
}

/// Write identity-mapped 2 MiB page tables covering the first 1 GiB.
pub fn write_page_tables(mem: &mut [u8]) -> Result<(), String> {
    write_bytes(mem, PML4_ADDR, &(PDPT_ADDR | 0x03).to_le_bytes())?;
    write_bytes(mem, PDPT_ADDR, &(PD_ADDR | 0x03).to_le_bytes())?;
    let mut pd = [0u8; 512 * 8];
    for i in 0..512u64 {
        let entry = ((i << 21) | 0x83).to_le_bytes();
        let off = (i as usize) * 8;
        pd[off..off + 8].copy_from_slice(&entry);
    }
    write_bytes(mem, PD_ADDR, &pd)
}

/// Write the NUL-terminated kernel command line at `CMDLINE_ADDR`.
pub fn write_cmdline(mem: &mut [u8], cmdline: &str) -> Result<usize, String> {
    let bytes = cmdline.as_bytes();
    write_bytes(mem, CMDLINE_ADDR, bytes)?;
    write_bytes(mem, CMDLINE_ADDR + bytes.len() as u64, &[0])?;
    Ok(bytes.len())
}

/// Place an initrd below `initrd_max` and `low_mem_end`, 4 KiB aligned.
pub fn load_initrd(
    mem: &mut [u8],
    initrd: &[u8],
    low_mem_end: u64,
    kernel_end: u64,
    initrd_max: u64,
) -> Result<(u64, u64), String> {
    let cap = low_mem_end.min(initrd_max + 1);
    let len = initrd.len() as u64;
    if len > cap {
        return Err("initrd exceeds available low RAM".into());
    }
    let addr = (cap - len) & !0xfffu64;
    if addr < kernel_end {
        return Err(format!(
            "initrd at 0x{addr:x} overlaps kernel ending at 0x{kernel_end:x}"
        ));
    }
    write_bytes(mem, addr, initrd)?;
    Ok((addr, len))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadedKernel {
    pub entry_addr: u64,
    pub end_addr: u64,
    pub initrd_addr_max: u64,
    pub bzimage_header: Option<BzImageHeader>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BzImageHeader {
    pub setup_sects: u8,
    pub boot_flag: u16,
    pub jump: u16,
    pub header: u32,
    pub version: u16,
    pub loadflags: u8,
    pub code32_start: u32,
    pub initrd_addr_max: u32,
    pub kernel_alignment: u32,
    pub relocatable_kernel: u8,
    pub min_alignment: u8,
    pub xloadflags: u16,
    pub cmdline_size: u32,
    pub payload_offset: u32,
    pub payload_length: u32,
    pub pref_address: u64,
    pub init_size: u32,
}

pub fn is_elf64(image: &[u8]) -> bool {
    image.len() >= 64
        && &image[0..4] == b"\x7fELF"
        && image[4] == 2 // ELFCLASS64
        && image[5] == 1 // ELFDATA2LSB
}

pub fn is_bzimage(image: &[u8]) -> bool {
    image.len() >= BP_INIT_SIZE + 4
        && get_u16(image, BP_BOOT_FLAG) == BOOT_FLAG_MAGIC
        && get_u32(image, BP_HEADER) == HEADER_MAGIC_HDRS
}

/// Auto-detect and load either a Linux ELF64 `vmlinux` or a 64-bit `bzImage`.
pub fn load_kernel(mem: &mut [u8], image: &[u8], low_mem_end: u64) -> Result<LoadedKernel, String> {
    if is_elf64(image) {
        load_elf64(mem, image, low_mem_end)
    } else if is_bzimage(image) {
        load_bzimage(mem, image, low_mem_end)
    } else {
        Err("unsupported kernel format (expected ELF64 vmlinux or x86_64 bzImage)".into())
    }
}

/// Load `PT_LOAD` segments from a little-endian ELF64 image.
pub fn load_elf64(mem: &mut [u8], image: &[u8], low_mem_end: u64) -> Result<LoadedKernel, String> {
    if !is_elf64(image) {
        return Err("invalid ELF64 header".into());
    }
    let e_entry = get_u64(image, 24);
    let e_phoff = get_u64(image, 32) as usize;
    let e_phentsize = get_u16(image, 54) as usize;
    let e_phnum = get_u16(image, 56) as usize;
    if e_phentsize < 56 {
        return Err(format!("invalid ELF64 phentsize {e_phentsize}"));
    }

    let mut max_end = HIMEM_START;
    let mut loaded_any = false;
    for i in 0..e_phnum {
        let off = e_phoff
            .checked_add(i * e_phentsize)
            .ok_or_else(|| "ELF64 program header offset overflow".to_string())?;
        if off + 56 > image.len() {
            return Err("ELF64 program header out of bounds".into());
        }
        let p_type = get_u32(image, off);
        if p_type != 1 {
            // PT_LOAD
            continue;
        }
        let p_offset = get_u64(image, off + 8) as usize;
        let p_paddr = get_u64(image, off + 24);
        let p_filesz = get_u64(image, off + 32) as usize;
        let p_memsz = get_u64(image, off + 40);
        let src_end = p_offset
            .checked_add(p_filesz)
            .ok_or_else(|| "ELF64 segment file overflow".to_string())?;
        if src_end > image.len() {
            return Err("ELF64 segment extends past end of file".into());
        }
        let dst_end = p_paddr
            .checked_add(p_memsz)
            .ok_or_else(|| "ELF64 segment memory overflow".to_string())?;
        if dst_end > low_mem_end {
            return Err(format!(
                "ELF64 segment ends at 0x{dst_end:x}, exceeding low RAM 0x{low_mem_end:x}"
            ));
        }
        if p_filesz > 0 {
            write_bytes(mem, p_paddr, &image[p_offset..src_end])?;
        }
        if p_memsz > p_filesz as u64 {
            let zero_start = (p_paddr + p_filesz as u64) as usize;
            let zero_end = dst_end as usize;
            if zero_end > mem.len() {
                return Err("ELF64 BSS exceeds guest RAM buffer".into());
            }
            mem[zero_start..zero_end].fill(0);
        }
        if dst_end > max_end {
            max_end = dst_end;
        }
        loaded_any = true;
    }

    if !loaded_any {
        return Err("ELF64 image contains no PT_LOAD segments".into());
    }

    Ok(LoadedKernel {
        entry_addr: e_entry,
        end_addr: max_end,
        initrd_addr_max: DEFAULT_INITRD_ADDR_MAX,
        bzimage_header: None,
    })
}

/// Load a Linux x86_64 `bzImage` using the 64-bit boot protocol.
pub fn load_bzimage(
    mem: &mut [u8],
    image: &[u8],
    low_mem_end: u64,
) -> Result<LoadedKernel, String> {
    if !is_bzimage(image) {
        return Err("not a valid Linux x86_64 bzImage".into());
    }
    let version = get_u16(image, BP_VERSION);
    if version < 0x0202 {
        return Err(format!("bzImage protocol 0x{version:04x} < 0x0202"));
    }
    let xloadflags = get_u16(image, BP_XLOADFLAGS);
    if version >= 0x020c && (xloadflags & XLF_KERNEL_64) == 0 {
        return Err("bzImage does not set XLF_KERNEL_64".into());
    }
    let raw_setup_sects = image[BP_SETUP_SECTS];
    let setup_sects = if raw_setup_sects == 0 {
        4usize
    } else {
        raw_setup_sects as usize
    };
    let payload_off = (setup_sects + 1) * 512;
    if payload_off >= image.len() {
        return Err("bzImage truncated before protected-mode payload".into());
    }
    let payload = &image[payload_off..];
    if payload.len() < BZIMAGE_ENTRY64_OFFSET as usize {
        return Err("bzImage protected-mode payload smaller than 0x200 bytes".into());
    }
    let relocatable = image[BP_RELOCATABLE_KERNEL];
    let alignment = get_u32(image, BP_KERNEL_ALIGNMENT) as u64;
    let mut load_addr = (get_u32(image, BP_CODE32_START) as u64).max(HIMEM_START);
    if relocatable != 0 && alignment.is_power_of_two() && !load_addr.is_multiple_of(alignment) {
        load_addr = (load_addr + alignment - 1) & !(alignment - 1);
    }
    let init_size = if version >= 0x020a {
        get_u32(image, BP_INIT_SIZE)
    } else {
        0
    };
    let reserved_len = (init_size as u64).max(payload.len() as u64);
    let end_addr = load_addr
        .checked_add(reserved_len)
        .ok_or_else(|| "bzImage load address overflow".to_string())?;
    if end_addr > low_mem_end {
        return Err(format!(
            "bzImage end 0x{end_addr:x} exceeds low RAM 0x{low_mem_end:x}"
        ));
    }
    write_bytes(mem, load_addr, payload)?;

    let raw_initrd_max = get_u32(image, BP_INITRD_ADDR_MAX);
    let initrd_addr_max = if raw_initrd_max == 0 {
        DEFAULT_INITRD_ADDR_MAX
    } else {
        raw_initrd_max as u64
    };
    let header = BzImageHeader {
        setup_sects: raw_setup_sects,
        boot_flag: BOOT_FLAG_MAGIC,
        jump: get_u16(image, BP_JUMP),
        header: HEADER_MAGIC_HDRS,
        version,
        loadflags: image[BP_LOADFLAGS],
        code32_start: load_addr as u32,
        initrd_addr_max: initrd_addr_max as u32,
        kernel_alignment: get_u32(image, BP_KERNEL_ALIGNMENT),
        relocatable_kernel: relocatable,
        min_alignment: image[BP_MIN_ALIGNMENT],
        xloadflags,
        cmdline_size: get_u32(image, BP_CMDLINE_SIZE),
        payload_offset: get_u32(image, BP_PAYLOAD_OFFSET),
        payload_length: get_u32(image, BP_PAYLOAD_LENGTH),
        pref_address: get_u64(image, BP_PREF_ADDRESS),
        init_size,
    };

    Ok(LoadedKernel {
        entry_addr: load_addr + BZIMAGE_ENTRY64_OFFSET,
        end_addr,
        initrd_addr_max,
        bzimage_header: Some(header),
    })
}

pub fn write_bytes(mem: &mut [u8], gpa: u64, data: &[u8]) -> Result<(), String> {
    let start = usize::try_from(gpa).map_err(|_| format!("GPA 0x{gpa:x} out of range"))?;
    let end = start
        .checked_add(data.len())
        .ok_or_else(|| "guest memory write overflow".to_string())?;
    if end > mem.len() {
        return Err(format!(
            "guest write [0x{start:x}..0x{end:x}] exceeds RAM buffer (0x{:x})",
            mem.len()
        ));
    }
    mem[start..end].copy_from_slice(data);
    Ok(())
}

#[inline]
fn put_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
#[inline]
fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
#[inline]
fn put_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
#[inline]
fn get_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}
#[inline]
fn get_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}
#[inline]
fn get_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_elf64(entry: u64, paddr: u64, payload: &[u8], bss: u64) -> Vec<u8> {
        let mut elf = vec![0u8; 64 + 56 + payload.len()];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // 64-bit
        elf[5] = 1; // LE
        put_u64(&mut elf, 24, entry);
        put_u64(&mut elf, 32, 64); // e_phoff
        put_u16(&mut elf, 54, 56); // e_phentsize
        put_u16(&mut elf, 56, 1); // e_phnum

        let ph = 64;
        put_u32(&mut elf, ph, 1); // PT_LOAD
        put_u64(&mut elf, ph + 8, 120); // p_offset
        put_u64(&mut elf, ph + 24, paddr);
        put_u64(&mut elf, ph + 32, payload.len() as u64);
        put_u64(&mut elf, ph + 40, payload.len() as u64 + bss);
        elf[120..].copy_from_slice(payload);
        elf
    }

    fn synthetic_bzimage(setup_sects: u8, code32_start: u32, payload_len: usize) -> Vec<u8> {
        let sects = if setup_sects == 0 {
            4
        } else {
            setup_sects as usize
        };
        let payload_off = (sects + 1) * 512;
        let mut img = vec![0u8; payload_off + payload_len];
        img[BP_SETUP_SECTS] = setup_sects;
        put_u16(&mut img, BP_BOOT_FLAG, BOOT_FLAG_MAGIC);
        put_u32(&mut img, BP_HEADER, HEADER_MAGIC_HDRS);
        put_u16(&mut img, BP_VERSION, 0x020f);
        put_u32(&mut img, BP_CODE32_START, code32_start);
        put_u32(&mut img, BP_INITRD_ADDR_MAX, 0x37ff_ffff);
        put_u32(&mut img, BP_KERNEL_ALIGNMENT, 0x0020_0000);
        put_u16(&mut img, BP_XLOADFLAGS, XLF_KERNEL_64);
        put_u32(&mut img, BP_INIT_SIZE, (payload_len * 2) as u32);
        img[payload_off + 0x200] = 0xfa; // cli
        img[payload_off + 0x201] = 0xf4; // hlt
        img
    }

    #[test]
    fn gdt_page_tables_and_e820_are_valid() {
        let mut mem = vec![0u8; 1 << 20];
        write_gdt(&mut mem).unwrap();
        write_page_tables(&mut mem).unwrap();

        let cs = segment(1);
        assert_eq!((cs.selector, cs.attributes, cs.limit), (0x08, 0xA09B, u32::MAX));
        assert_eq!(get_u64(&mem, GDT_ADDR as usize + 8), GDT[1]);
        assert_eq!(get_u64(&mem, PML4_ADDR as usize), PDPT_ADDR | 0x03);
        assert_eq!(get_u64(&mem, PDPT_ADDR as usize), PD_ADDR | 0x03);
        assert_eq!(get_u64(&mem, PD_ADDR as usize + 511 * 8), (511 << 21) | 0x83);

        let map = e820(8 << 30);
        assert_eq!(map.len(), 3);
        assert_eq!(map[0], (0, EBDA_START));
        assert_eq!(map[1], (HIMEM_START, MMIO_HOLE_START - HIMEM_START));
        assert_eq!(map[2], (HIGH_RAM_START, (8 << 30) - MMIO_HOLE_START));
    }

    #[test]
    fn builds_zero_page_and_loads_cmdline_and_initrd() {
        let mut mem = vec![0u8; 4 << 20];
        let cmdline = "console=ttyS0 root=/dev/vda quiet";
        let len = write_cmdline(&mut mem, cmdline).unwrap();
        let initrd = vec![0xab; 4096];
        let (ird_addr, ird_len) =
            load_initrd(&mut mem, &initrd, 4 << 20, 0x20_0000, DEFAULT_INITRD_ADDR_MAX).unwrap();
        assert_eq!(ird_addr & 0xfff, 0);
        assert_eq!(ird_len, 4096);

        let bp = build_boot_params(4 << 20, len, Some((ird_addr, ird_len)), 0xe0000, None);
        write_bytes(&mut mem, ZERO_PAGE, &bp).unwrap();
        assert_eq!(get_u16(&bp, BP_BOOT_FLAG), BOOT_FLAG_MAGIC);
        assert_eq!(get_u32(&bp, BP_HEADER), HEADER_MAGIC_HDRS);
        assert_eq!(get_u32(&bp, BP_CMD_LINE_PTR), CMDLINE_ADDR as u32);
        assert_eq!(get_u32(&bp, BP_CMDLINE_SIZE), cmdline.len() as u32);
        assert_eq!(get_u32(&bp, BP_RAMDISK_IMAGE), ird_addr as u32);
        assert_eq!(get_u32(&bp, BP_RAMDISK_SIZE), 4096);
        assert_eq!(get_u64(&bp, BP_ACPI_RSDP_ADDR), 0xe0000);
        assert_eq!(bp[BP_E820_ENTRIES], 2);
        assert_eq!(&mem[CMDLINE_ADDR as usize..CMDLINE_ADDR as usize + len], cmdline.as_bytes());
    }

    #[test]
    fn loads_elf64_and_zeroes_bss() {
        let mut mem = vec![0xeeu8; 4 << 20];
        let elf = synthetic_elf64(0x10_0040, 0x10_0000, &[0x90, 0xc3, 0x55], 64);
        let loaded = load_kernel(&mut mem, &elf, 4 << 20).unwrap();
        assert_eq!(loaded.entry_addr, 0x10_0040);
        assert_eq!(loaded.end_addr, 0x10_0000 + 67);
        assert!(loaded.bzimage_header.is_none());
        assert_eq!(&mem[0x10_0000..0x10_0003], &[0x90, 0xc3, 0x55]);
        assert!(mem[0x10_0003..0x10_0043].iter().all(|&b| b == 0));
    }

    #[test]
    fn loads_bzimage_with_64bit_entry() {
        let mut mem = vec![0u8; 4 << 20];
        let bz = synthetic_bzimage(0, 0x10_0000, 4096);
        let loaded = load_kernel(&mut mem, &bz, 4 << 20).unwrap();
        assert_eq!(loaded.entry_addr, 0x10_0200);
        assert_eq!(loaded.end_addr, 0x10_0000 + 8192);
        assert!(loaded.bzimage_header.is_some());
        assert_eq!(mem[0x10_0200], 0xfa);
        assert_eq!(mem[0x10_0201], 0xf4);
    }
}
