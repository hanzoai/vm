//! Minimal ACPI tables for x86_64: RSDP, XSDT, classic FADT (keeping legacy
//! ISA IRQs active), DSDT (`\_S5` for power-off), and MADT (`APIC`) for SMP
//! CPUs and the IOAPIC.

/// Guest physical address of the RSDP in the BIOS area (0xE0000..0xFFFFF).
pub const RSDP_ADDR: u64 = 0x000e_0000;

/// ACPI I/O port block:
/// +0..4 = PM1a_EVT_BLK, +4..6 = PM1a_CNT_BLK, +8 = RESET_REG.
pub const PM_BASE: u64 = 0x0600;
pub const PM_LEN: u64 = 16;

pub const PM1A_CNT_OFFSET: u64 = 4;
pub const RESET_OFFSET: u64 = 8;

/// ACPI SCI IRQ (kept out of the virtio-mmio IRQ list).
pub const SCI_IRQ: u32 = 9;

/// Byte written to `RESET_REG` (`PM_BASE + RESET_OFFSET`) to request a reset.
pub const RESET_VALUE: u8 = 0x0f;

/// `SLP_EN` bit (bit 13) in `PM1a_CNT_BLK`.
pub const PM1_SLP_EN: u16 = 1 << 13;

const LAPIC_ADDR: u32 = 0xfee0_0000;
const IOAPIC_ADDR: u32 = 0xfec0_0000;

const FADT_PWR_BUTTON: u32 = 1 << 4;
const FADT_SLP_BUTTON: u32 = 1 << 5;
const FADT_RESET_REG_SUP: u32 = 1 << 10;

const HEADER_LEN: usize = 36;
const RSDP_LEN: usize = 36;
const FADT_LEN: usize = 276;

/// `Name (_S5, Package (0x04) { 0x05, 0x05, 0x00, 0x00 })` in AML.
const DSDT_S5_AML: [u8; 14] = [
    0x08, // NameOp
    b'_', b'S', b'5', b'_', // NameSeg "_S5_"
    0x12, // PackageOp
    0x08, // PkgLength (8 bytes including this byte)
    0x04, // NumElements = 4
    0x0a, 0x05, // ByteConst 5 (SLP_TYPa)
    0x0a, 0x05, // ByteConst 5 (SLP_TYPb)
    0x00, // ZeroOp
    0x00, // ZeroOp
];

/// Build contiguous ACPI tables starting at `rsdp_addr` for `cpus` vCPUs.
pub fn tables(rsdp_addr: u64, cpus: usize) -> Vec<u8> {
    let rsdp_padded = align8(RSDP_LEN);
    let xsdt_len = HEADER_LEN + 2 * 8;
    let xsdt_padded = align8(xsdt_len);
    let fadt_padded = align8(FADT_LEN);
    let dsdt_len = HEADER_LEN + DSDT_S5_AML.len();
    let dsdt_padded = align8(dsdt_len);

    let xsdt_addr = rsdp_addr + rsdp_padded as u64;
    let fadt_addr = xsdt_addr + xsdt_padded as u64;
    let dsdt_addr = fadt_addr + fadt_padded as u64;
    let madt_addr = dsdt_addr + dsdt_padded as u64;

    let rsdp = build_rsdp(xsdt_addr);
    let xsdt = build_xsdt(&[fadt_addr, madt_addr]);
    let fadt = build_fadt(dsdt_addr);
    let dsdt = build_dsdt();
    let madt = build_madt(cpus);

    let mut out =
        Vec::with_capacity(rsdp_padded + xsdt_padded + fadt_padded + dsdt_padded + madt.len());
    push_aligned(&mut out, &rsdp);
    push_aligned(&mut out, &xsdt);
    push_aligned(&mut out, &fadt);
    push_aligned(&mut out, &dsdt);
    out.extend_from_slice(&madt);
    out
}

fn align8(n: usize) -> usize {
    (n + 7) & !7
}

fn push_aligned(dst: &mut Vec<u8>, src: &[u8]) {
    dst.extend_from_slice(src);
    dst.resize(align8(dst.len()), 0);
}

fn checksum(bytes: &[u8]) -> u8 {
    let sum: u8 = bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    0u8.wrapping_sub(sum)
}

fn write_header(buf: &mut [u8], sig: &[u8; 4], rev: u8) {
    let len = buf.len() as u32;
    buf[0..4].copy_from_slice(sig);
    buf[4..8].copy_from_slice(&len.to_le_bytes());
    buf[8] = rev;
    buf[9] = 0;
    buf[10..16].copy_from_slice(b"HANZO ");
    buf[16..24].copy_from_slice(b"HANZOVM ");
    buf[24..28].copy_from_slice(&1u32.to_le_bytes());
    buf[28..32].copy_from_slice(b"HNZ ");
    buf[32..36].copy_from_slice(&1u32.to_le_bytes());
}

fn finish_table(buf: &mut [u8]) {
    buf[9] = 0;
    buf[9] = checksum(buf);
}

fn write_gas_io(dst: &mut [u8], bit_width: u8, access_size: u8, port: u64) {
    dst[0] = 1; // System I/O
    dst[1] = bit_width;
    dst[2] = 0; // bit offset
    dst[3] = access_size;
    dst[4..12].copy_from_slice(&port.to_le_bytes());
}

fn build_rsdp(xsdt_addr: u64) -> [u8; RSDP_LEN] {
    let mut buf = [0u8; RSDP_LEN];
    buf[0..8].copy_from_slice(b"RSD PTR ");
    buf[9..15].copy_from_slice(b"HANZO ");
    buf[15] = 2;
    buf[20..24].copy_from_slice(&(RSDP_LEN as u32).to_le_bytes());
    buf[24..32].copy_from_slice(&xsdt_addr.to_le_bytes());
    buf[8] = checksum(&buf[0..20]);
    buf[32] = checksum(&buf);
    buf
}

fn build_xsdt(entries: &[u64]) -> Vec<u8> {
    let mut buf = vec![0u8; HEADER_LEN + entries.len() * 8];
    write_header(&mut buf, b"XSDT", 1);
    for (i, &addr) in entries.iter().enumerate() {
        let off = HEADER_LEN + i * 8;
        buf[off..off + 8].copy_from_slice(&addr.to_le_bytes());
    }
    finish_table(&mut buf);
    buf
}

fn build_fadt(dsdt_addr: u64) -> Vec<u8> {
    let mut buf = vec![0u8; FADT_LEN];
    write_header(&mut buf, b"FACP", 6);
    buf[40..44].copy_from_slice(&(dsdt_addr as u32).to_le_bytes());
    buf[46..48].copy_from_slice(&(SCI_IRQ as u16).to_le_bytes());
    // PM1a_EVT_BLK (offset 56) & PM1a_CNT_BLK (offset 64)
    buf[56..60].copy_from_slice(&(PM_BASE as u32).to_le_bytes());
    buf[64..68].copy_from_slice(&((PM_BASE + PM1A_CNT_OFFSET) as u32).to_le_bytes());
    buf[88] = 4; // PM1_EVT_LEN
    buf[89] = 2; // PM1_CNT_LEN
    let flags = FADT_PWR_BUTTON | FADT_SLP_BUTTON | FADT_RESET_REG_SUP;
    buf[112..116].copy_from_slice(&flags.to_le_bytes());
    write_gas_io(&mut buf[116..128], 8, 1, PM_BASE + RESET_OFFSET);
    buf[128] = RESET_VALUE;
    buf[131] = 3; // ACPI 6.3 minor revision
    buf[140..148].copy_from_slice(&dsdt_addr.to_le_bytes());
    write_gas_io(&mut buf[148..160], 32, 2, PM_BASE);
    write_gas_io(&mut buf[172..184], 16, 2, PM_BASE + PM1A_CNT_OFFSET);
    finish_table(&mut buf);
    buf
}

fn build_dsdt() -> Vec<u8> {
    let mut buf = vec![0u8; HEADER_LEN + DSDT_S5_AML.len()];
    write_header(&mut buf, b"DSDT", 2);
    buf[HEADER_LEN..].copy_from_slice(&DSDT_S5_AML);
    finish_table(&mut buf);
    buf
}

fn build_madt(cpus: usize) -> Vec<u8> {
    let mut buf = Vec::with_capacity(44 + cpus * 8 + 12 + 10);
    buf.resize(44, 0);
    buf[36..40].copy_from_slice(&LAPIC_ADDR.to_le_bytes());
    buf[40..44].copy_from_slice(&1u32.to_le_bytes()); // PCAT_COMPAT

    // Processor Local APIC entries (type 0, length 8).
    for id in 0..cpus {
        let apic_id = id as u8;
        buf.extend_from_slice(&[0, 8, apic_id, apic_id, 1, 0, 0, 0]);
    }

    // I/O APIC entry (type 1, length 12).
    let ioapic_id = cpus.max(1) as u8;
    buf.extend_from_slice(&[1, 12, ioapic_id, 0]);
    buf.extend_from_slice(&IOAPIC_ADDR.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // GSI base 0

    // Interrupt Source Override: ISA IRQ 0 (PIT) -> GSI 2 (type 2, length 10).
    buf.extend_from_slice(&[2, 10, 0, 0, 2, 0, 0, 0, 0, 0]);

    write_header(&mut buf, b"APIC", 4);
    finish_table(&mut buf);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sum(slice: &[u8]) -> u8 {
        slice.iter().fold(0u8, |a, &b| a.wrapping_add(b))
    }

    #[test]
    fn rsdp_xsdt_fadt_dsdt_madt_checksums_and_pointers_are_valid() {
        let blob = tables(RSDP_ADDR, 8);
        assert_eq!(&blob[0..8], b"RSD PTR ");
        assert_eq!(sum(&blob[0..20]), 0);
        assert_eq!(sum(&blob[0..RSDP_LEN]), 0);

        let xsdt_addr = u64::from_le_bytes(blob[24..32].try_into().unwrap());
        let xsdt_off = (xsdt_addr - RSDP_ADDR) as usize;
        assert_eq!(&blob[xsdt_off..xsdt_off + 4], b"XSDT");
        let xsdt_len =
            u32::from_le_bytes(blob[xsdt_off + 4..xsdt_off + 8].try_into().unwrap()) as usize;
        assert_eq!(sum(&blob[xsdt_off..xsdt_off + xsdt_len]), 0);

        let fadt_addr = u64::from_le_bytes(blob[xsdt_off + 36..xsdt_off + 44].try_into().unwrap());
        let madt_addr = u64::from_le_bytes(blob[xsdt_off + 44..xsdt_off + 52].try_into().unwrap());

        let fadt_off = (fadt_addr - RSDP_ADDR) as usize;
        assert_eq!(&blob[fadt_off..fadt_off + 4], b"FACP");
        assert_eq!(sum(&blob[fadt_off..fadt_off + FADT_LEN]), 0);

        let dsdt_addr =
            u64::from_le_bytes(blob[fadt_off + 140..fadt_off + 148].try_into().unwrap());
        let dsdt_off = (dsdt_addr - RSDP_ADDR) as usize;
        assert_eq!(&blob[dsdt_off..dsdt_off + 4], b"DSDT");
        let dsdt_len =
            u32::from_le_bytes(blob[dsdt_off + 4..dsdt_off + 8].try_into().unwrap()) as usize;
        assert_eq!(sum(&blob[dsdt_off..dsdt_off + dsdt_len]), 0);

        let madt_off = (madt_addr - RSDP_ADDR) as usize;
        assert_eq!(&blob[madt_off..madt_off + 4], b"APIC");
        let madt_len =
            u32::from_le_bytes(blob[madt_off + 4..madt_off + 8].try_into().unwrap()) as usize;
        assert_eq!(madt_off + madt_len, blob.len());
        assert_eq!(sum(&blob[madt_off..madt_off + madt_len]), 0);
        assert_eq!(madt_len, 44 + 8 * 8 + 12 + 10);
    }
}
