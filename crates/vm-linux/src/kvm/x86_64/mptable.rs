//! Intel MultiProcessor Specification 1.4 table: fallback CPU and IOAPIC
//! topology when ACPI is disabled (`acpi=off`).

/// Base address at the start of the EBDA, where Linux scans for `_MP_`.
pub const MPTABLE_ADDR: u64 = 0x9fc00;

const LAPIC_ADDR: u32 = 0xfee0_0000;
const IOAPIC_ADDR: u32 = 0xfec0_0000;

const MPF_LEN: usize = 16;
const MPC_HEADER_LEN: usize = 44;

const ENTRY_PROCESSOR: u8 = 0;
const ENTRY_BUS: u8 = 1;
const ENTRY_IOAPIC: u8 = 2;
const ENTRY_IOINT: u8 = 3;
const ENTRY_LINT: u8 = 4;

fn checksum(bytes: &[u8]) -> u8 {
    let sum: u8 = bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    0u8.wrapping_sub(sum)
}

/// Build an MP Floating Pointer immediately followed by its MP Configuration Table.
pub fn mptable(base_addr: u64, cpus: usize) -> Vec<u8> {
    let ioapic_id = cpus.max(1) as u8;
    let mut entries = Vec::new();
    let mut entry_count: u16 = 0;

    // 0: Processor entries (20 bytes each).
    for id in 0..cpus {
        let mut proc_entry = [0u8; 20];
        proc_entry[0] = ENTRY_PROCESSOR;
        proc_entry[1] = id as u8; // local APIC ID
        proc_entry[2] = 0x14; // integrated APIC version
        proc_entry[3] = 0x01 | if id == 0 { 0x02 } else { 0 }; // EN | BP
        proc_entry[4..8].copy_from_slice(&0x0600u32.to_le_bytes()); // family 6
        proc_entry[8..12].copy_from_slice(&0x0201u32.to_le_bytes()); // FPU | APIC
        entries.extend_from_slice(&proc_entry);
        entry_count += 1;
    }

    // 1: ISA bus 0 (8 bytes).
    entries.extend_from_slice(&[ENTRY_BUS, 0, b'I', b'S', b'A', b' ', b' ', b' ']);
    entry_count += 1;

    // 2: IOAPIC (8 bytes).
    entries.extend_from_slice(&[ENTRY_IOAPIC, ioapic_id, 0x11, 0x01]);
    entries.extend_from_slice(&IOAPIC_ADDR.to_le_bytes());
    entry_count += 1;

    // 3: I/O interrupt assignments for all 24 IOAPIC pins (IRQ 0 -> pin 2).
    for irq in 0u8..24 {
        if irq == 2 {
            continue;
        }
        let pin = if irq == 0 { 2 } else { irq };
        entries.extend_from_slice(&[
            ENTRY_IOINT,
            0, // INT
            0, // flags: conforms to bus
            0,
            0,         // source bus 0 (ISA)
            irq,       // source bus IRQ
            ioapic_id, // destination IOAPIC ID
            pin,       // destination IOAPIC INTIN#
        ]);
        entry_count += 1;
    }

    // 4: Local interrupt assignments (LINT0 = ExtINT, LINT1 = NMI).
    entries.extend_from_slice(&[ENTRY_LINT, 3, 0, 0, 0, 0, 0xff, 0]);
    entries.extend_from_slice(&[ENTRY_LINT, 1, 0, 0, 0, 0, 0xff, 1]);
    entry_count += 2;

    let table_len = (MPC_HEADER_LEN + entries.len()) as u16;
    let mut table = vec![0u8; MPC_HEADER_LEN];
    table[0..4].copy_from_slice(b"PCMP");
    table[4..6].copy_from_slice(&table_len.to_le_bytes());
    table[6] = 4; // spec rev 1.4
    table[8..16].copy_from_slice(b"HANZO   ");
    table[16..28].copy_from_slice(b"HANZOVM     ");
    table[34..36].copy_from_slice(&entry_count.to_le_bytes());
    table[36..40].copy_from_slice(&LAPIC_ADDR.to_le_bytes());
    table.extend_from_slice(&entries);
    table[7] = checksum(&table);

    let mut mpf = [0u8; MPF_LEN];
    mpf[0..4].copy_from_slice(b"_MP_");
    mpf[4..8].copy_from_slice(&((base_addr + MPF_LEN as u64) as u32).to_le_bytes());
    mpf[8] = 1; // 16 bytes
    mpf[9] = 4; // spec rev 1.4
    mpf[10] = checksum(&mpf);

    let mut out = Vec::with_capacity(MPF_LEN + table.len());
    out.extend_from_slice(&mpf);
    out.extend_from_slice(&table);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sum(slice: &[u8]) -> u8 {
        slice.iter().fold(0u8, |a, &b| a.wrapping_add(b))
    }

    #[test]
    fn mptable_has_valid_signatures_and_checksums() {
        let blob = mptable(MPTABLE_ADDR, 12);
        assert_eq!(&blob[0..4], b"_MP_");
        assert_eq!(sum(&blob[0..MPF_LEN]), 0);
        let phys = u32::from_le_bytes(blob[4..8].try_into().unwrap()) as u64;
        assert_eq!(phys, MPTABLE_ADDR + MPF_LEN as u64);

        let tbl = &blob[MPF_LEN..];
        assert_eq!(&tbl[0..4], b"PCMP");
        let len = u16::from_le_bytes(tbl[4..6].try_into().unwrap()) as usize;
        assert_eq!(len, tbl.len());
        assert_eq!(sum(tbl), 0);
        // 12 CPUs + 1 bus + 1 IOAPIC + 23 IOINT + 2 LINT = 39 entries
        assert_eq!(u16::from_le_bytes(tbl[34..36].try_into().unwrap()), 39);
        assert!(blob.len() <= 1024);
    }
}
