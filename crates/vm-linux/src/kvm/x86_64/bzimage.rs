//! Linux x86_64 `bzImage` 64-bit boot protocol loader.
//!
//! Complements the `vmlinux` ELF64 fast path in `x86_64/mod.rs` so standard
//! compressed Linux `bzImage` kernels boot directly in 64-bit long mode via
//! `startup_64` (`code32_start + 0x200`) with preserved `setup_header` fields
//! and `initrd_addr_max` clamping.

/// Minimum guest load address above the legacy 1 MiB BIOS/VGA hole.
pub const HIMEM_START: u64 = 0x10_0000;

/// Offsets inside a Linux `bzImage` file / `struct boot_params`.
pub const OFF_SETUP_SECTS: usize = 0x1F1;
pub const OFF_BOOT_FLAG: usize = 0x1FE;
pub const OFF_JUMP: usize = 0x200;
pub const OFF_HEADER_MAGIC: usize = 0x202;
pub const OFF_VERSION: usize = 0x206;
pub const OFF_LOADFLAGS: usize = 0x211;
pub const OFF_CODE32_START: usize = 0x214;
pub const OFF_INITRD_ADDR_MAX: usize = 0x22C;
pub const OFF_KERNEL_ALIGNMENT: usize = 0x230;
pub const OFF_RELOCATABLE_KERNEL: usize = 0x234;
pub const OFF_MIN_ALIGNMENT: usize = 0x235;
pub const OFF_XLOADFLAGS: usize = 0x236;
pub const OFF_CMDLINE_SIZE: usize = 0x238;
pub const OFF_PAYLOAD_OFFSET: usize = 0x248;
pub const OFF_PAYLOAD_LENGTH: usize = 0x24C;
pub const OFF_PREF_ADDRESS: usize = 0x258;
pub const OFF_INIT_SIZE: usize = 0x260;

pub const BOOT_FLAG_MAGIC: u16 = 0xAA55;
pub const HEADER_MAGIC_HDRS: u32 = 0x5372_6448; // "HdrS"
pub const XLF_KERNEL_64: u16 = 1 << 0;
pub const DEFAULT_INITRD_ADDR_MAX: u64 = 0x37FF_FFFF;

/// Per Documentation/arch/x86/boot.rst ("64-BIT BOOT PROTOCOL"), `startup_64`
/// resides at offset `+0x200` from the loaded protected-mode kernel base.
pub const BZIMAGE_ENTRY64_OFFSET: u64 = 0x200;

/// Parsed `bzImage` setup header fields copied into `boot_params.hdr`.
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

/// Result of parsing and loading a `bzImage` into guest physical memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadedBzImage {
    /// Physical 64-bit entry address (`load_addr + 0x200`).
    pub entry_addr: u64,
    /// Physical address where the protected-mode payload was written.
    pub load_addr: u64,
    /// End of guest RAM reserved for the kernel (including decompression `init_size`).
    pub end_addr: u64,
    /// Maximum physical address permitted for initrd placement.
    pub initrd_addr_max: u64,
    /// Parsed setup header fields for `boot_params`.
    pub header: BzImageHeader,
}

/// Returns `true` when `image` carries the Linux x86 `bzImage` boot signature
/// (`boot_flag == 0xAA55` at `0x1FE` and `"HdrS"` magic at `0x202`).
pub fn is_bzimage(image: &[u8]) -> bool {
    image.len() >= OFF_INIT_SIZE + 4
        && read_u16(image, OFF_BOOT_FLAG) == BOOT_FLAG_MAGIC
        && read_u32(image, OFF_HEADER_MAGIC) == HEADER_MAGIC_HDRS
}

/// Parse a `bzImage` and copy its protected-mode payload into guest memory via
/// `write_guest(gpa, bytes)`.
pub fn load_bzimage<F>(
    image: &[u8],
    low_mem_end: u64,
    mut write_guest: F,
) -> Result<LoadedBzImage, String>
where
    F: FnMut(u64, &[u8]) -> Result<(), String>,
{
    if !is_bzimage(image) {
        return Err("not a valid Linux x86_64 bzImage (missing 0xAA55 / HdrS signature)".into());
    }

    let version = read_u16(image, OFF_VERSION);
    if version < 0x0202 {
        return Err(format!(
            "bzImage boot protocol 0x{version:04x} is too old (need >= 0x0202)"
        ));
    }

    let xloadflags = read_u16(image, OFF_XLOADFLAGS);
    if version >= 0x020c && (xloadflags & XLF_KERNEL_64) == 0 {
        return Err("bzImage does not advertise 64-bit boot protocol (XLF_KERNEL_64=0)".into());
    }

    let raw_setup_sects = image[OFF_SETUP_SECTS];
    let setup_sects = if raw_setup_sects == 0 {
        4usize
    } else {
        raw_setup_sects as usize
    };
    let payload_off = (setup_sects + 1) * 512;
    if payload_off >= image.len() {
        return Err(format!(
            "bzImage truncated: setup size {payload_off} >= file size {}",
            image.len()
        ));
    }

    let payload = &image[payload_off..];
    if payload.len() < BZIMAGE_ENTRY64_OFFSET as usize {
        return Err(format!(
            "bzImage protected-mode payload too small ({} bytes)",
            payload.len()
        ));
    }

    let raw_code32_start = read_u32(image, OFF_CODE32_START) as u64;
    let relocatable = image[OFF_RELOCATABLE_KERNEL];
    let alignment = read_u32(image, OFF_KERNEL_ALIGNMENT) as u64;
    let mut load_addr = raw_code32_start.max(HIMEM_START);
    if relocatable != 0
        && alignment.is_power_of_two()
        && alignment > 0
        && !load_addr.is_multiple_of(alignment)
    {
        load_addr = (load_addr + alignment - 1) & !(alignment - 1);
    }

    let init_size = if version >= 0x020a {
        read_u32(image, OFF_INIT_SIZE)
    } else {
        0
    };
    let reserved_len = (init_size as u64).max(payload.len() as u64);
    let end_addr = load_addr
        .checked_add(reserved_len)
        .ok_or_else(|| "bzImage load address overflow".to_string())?;
    if end_addr > low_mem_end {
        return Err(format!(
            "bzImage (load=0x{load_addr:x}, reserved={reserved_len} bytes) exceeds low RAM (0x{low_mem_end:x})"
        ));
    }

    write_guest(load_addr, payload)?;

    let raw_initrd_max = read_u32(image, OFF_INITRD_ADDR_MAX);
    let initrd_addr_max = if raw_initrd_max == 0 {
        DEFAULT_INITRD_ADDR_MAX
    } else {
        raw_initrd_max as u64
    };

    let header = BzImageHeader {
        setup_sects: raw_setup_sects,
        boot_flag: BOOT_FLAG_MAGIC,
        jump: read_u16(image, OFF_JUMP),
        header: HEADER_MAGIC_HDRS,
        version,
        loadflags: image[OFF_LOADFLAGS],
        code32_start: load_addr as u32,
        initrd_addr_max: if raw_initrd_max == 0 {
            DEFAULT_INITRD_ADDR_MAX as u32
        } else {
            raw_initrd_max
        },
        kernel_alignment: read_u32(image, OFF_KERNEL_ALIGNMENT),
        relocatable_kernel: relocatable,
        min_alignment: image[OFF_MIN_ALIGNMENT],
        xloadflags,
        cmdline_size: read_u32(image, OFF_CMDLINE_SIZE),
        payload_offset: read_u32(image, OFF_PAYLOAD_OFFSET),
        payload_length: read_u32(image, OFF_PAYLOAD_LENGTH),
        pref_address: read_u64(image, OFF_PREF_ADDRESS),
        init_size,
    };

    Ok(LoadedBzImage {
        entry_addr: load_addr + BZIMAGE_ENTRY64_OFFSET,
        load_addr,
        end_addr,
        initrd_addr_max,
        header,
    })
}

fn read_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64(buf: &[u8], off: usize) -> u64 {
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

    fn synthetic_bzimage(
        setup_sects: u8,
        code32_start: u32,
        initrd_max: u32,
        xloadflags: u16,
        payload_len: usize,
    ) -> Vec<u8> {
        let sects = if setup_sects == 0 {
            4usize
        } else {
            setup_sects as usize
        };
        let payload_off = (sects + 1) * 512;
        let mut img = vec![0u8; payload_off + payload_len];
        img[OFF_SETUP_SECTS] = setup_sects;
        img[OFF_BOOT_FLAG..OFF_BOOT_FLAG + 2].copy_from_slice(&BOOT_FLAG_MAGIC.to_le_bytes());
        img[OFF_HEADER_MAGIC..OFF_HEADER_MAGIC + 4]
            .copy_from_slice(&HEADER_MAGIC_HDRS.to_le_bytes());
        img[OFF_VERSION..OFF_VERSION + 2].copy_from_slice(&0x020Fu16.to_le_bytes());
        img[OFF_CODE32_START..OFF_CODE32_START + 4].copy_from_slice(&code32_start.to_le_bytes());
        img[OFF_INITRD_ADDR_MAX..OFF_INITRD_ADDR_MAX + 4]
            .copy_from_slice(&initrd_max.to_le_bytes());
        img[OFF_KERNEL_ALIGNMENT..OFF_KERNEL_ALIGNMENT + 4]
            .copy_from_slice(&(0x0020_0000u32).to_le_bytes());
        img[OFF_XLOADFLAGS..OFF_XLOADFLAGS + 2].copy_from_slice(&xloadflags.to_le_bytes());
        img[OFF_INIT_SIZE..OFF_INIT_SIZE + 4]
            .copy_from_slice(&((payload_len as u32) * 2).to_le_bytes());
        // Marker instructions at startup_64 (+0x200)
        img[payload_off + 0x200] = 0x90;
        img[payload_off + 0x201] = 0xC3;
        img
    }

    #[test]
    fn loads_bzimage_with_zero_setup_sects_default_and_64bit_entry() {
        let img = synthetic_bzimage(0, 0x0010_0000, 0x37FF_FFFF, XLF_KERNEL_64, 4096);
        assert!(is_bzimage(&img));

        let mut writes = Vec::new();
        let loaded = load_bzimage(&img, 512 * 1024 * 1024, |gpa, bytes| {
            writes.push((gpa, bytes.to_vec()));
            Ok(())
        })
        .unwrap();

        assert_eq!(loaded.load_addr, 0x0010_0000);
        assert_eq!(loaded.entry_addr, 0x0010_0200);
        assert_eq!(loaded.end_addr, 0x0010_0000 + 8192);
        assert_eq!(loaded.initrd_addr_max, 0x37FF_FFFF);
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].0, 0x0010_0000);
        assert_eq!(writes[0].1[0x200], 0x90);
        assert_eq!(writes[0].1[0x201], 0xC3);
    }

    #[test]
    fn relocatable_bzimage_respects_alignment_and_rejects_non_64bit() {
        let mut img = synthetic_bzimage(6, 0x0010_0000, 0, XLF_KERNEL_64, 2048);
        img[OFF_RELOCATABLE_KERNEL] = 1;
        let loaded = load_bzimage(&img, 512 * 1024 * 1024, |_, _| Ok(())).unwrap();
        // 0x10_0000 rounded up to 2 MiB alignment = 0x20_0000
        assert_eq!(loaded.load_addr, 0x0020_0000);
        assert_eq!(loaded.entry_addr, 0x0020_0200);
        assert_eq!(loaded.initrd_addr_max, DEFAULT_INITRD_ADDR_MAX);

        let non64 = synthetic_bzimage(4, 0x0010_0000, 0x37FF_FFFF, 0, 2048);
        assert!(load_bzimage(&non64, 512 * 1024 * 1024, |_, _| Ok(())).is_err());
        assert!(!is_bzimage(b"\x7fELFnot-a-bzimage"));
    }
}
