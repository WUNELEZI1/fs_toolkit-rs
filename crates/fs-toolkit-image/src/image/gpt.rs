//! GPT (GUID Partition Table) parsing and generation, aligned with the UEFI 2.x specification, with zero external dependencies.
//!
//! Layout:
//! - LBA0 = protective MBR
//! - LBA1 = GPT header (including the partition table CRC and header CRC)
//! - LBA2..=LBA33 = partition entry array (typically 128 entries x 128 bytes)
//! - one backup header + backup partition table at the end
//!
//! Common partition type GUID values:
//! - EFI System:   C12A7328-F81F-11D2-BA4B-00A0C93EC93B
//! - Linux fs:     0FC63DAF-8483-4772-8E79-3D69D8477DE4
//! - Android:      96E22DE6-B1BE-4F7D-A47D-6D6C6E1B4F4E (example; use the vendor value in practice)

use fs_toolkit_base::crc32::Crc32;
use fs_toolkit_base::error::{Error, Result};

pub const GPT_MAGIC: &[u8; 8] = b"EFI PART";
pub const SECTOR_SIZE: u64 = 512;
pub const HEADER_SIZE: u32 = 92;
pub const ENTRY_SIZE: u32 = 128;
pub const DEFAULT_ENTRY_COUNT: u32 = 128;

/// A GPT partition entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GptEntry {
    /// Partition type GUID (16 bytes, mixed-endian representation).
    pub type_guid: [u8; 16],
    /// Unique partition GUID.
    pub unique_guid: [u8; 16],
    pub first_lba: u64,
    pub last_lba: u64,
    /// Attribute bits (the lower 32 bits are commonly used; bit0=required, bit2=bootable).
    pub attributes: u64,
    /// Partition name (UTF-16LE, up to 36 characters).
    pub name: String,
}

impl GptEntry {
    pub fn sectors(&self) -> u64 {
        self.last_lba
            .saturating_sub(self.first_lba)
            .saturating_add(1)
    }

    pub fn bytes(&self) -> u64 {
        self.sectors() * SECTOR_SIZE
    }
}

/// A GPT table (logical offsets are in bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GptTable {
    pub sector_size: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub entries: Vec<GptEntry>,
}

fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().expect("slice len >= 4"))
}

fn u64le(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().expect("slice len >= 8"))
}

/// Probe the sector size: the GPT header is at LBA1; try 512 / 4096 to see where the magic appears.
fn detect_sector_size(data: &[u8]) -> Result<u64> {
    for ss in [SECTOR_SIZE, 4096] {
        let off = ss as usize;
        if data.len() >= off + 8 && &data[off..off + 8] == GPT_MAGIC {
            return Ok(ss);
        }
    }
    Err(Error::msg(
        "GPT header magic mismatch (LBA1 is not a 512/4096-byte sector)",
    ))
}

/// Parse a GPT: read the primary GPT from disk image bytes (sector size auto-detected).
pub fn parse(data: &[u8]) -> Result<GptTable> {
    let sector_size = detect_sector_size(data)?;
    let ss = sector_size as usize;
    let hdr = &data[ss..ss * 2];
    let header_size = u32le(hdr, 12) as usize;
    if header_size < HEADER_SIZE as usize {
        return Err(Error::msg(format!(
            "GPT header size too small: {header_size}"
        )));
    }
    let num_entries = u32le(hdr, 80) as usize;
    let entry_size = u32le(hdr, 84) as usize;
    let table_lba = u64le(hdr, 72);
    let first_usable = u64le(hdr, 40);
    let last_usable = u64le(hdr, 48);

    if entry_size < 128 {
        return Err(Error::msg(format!(
            "GPT entry size too small: {entry_size}"
        )));
    }
    let table_off = (table_lba * sector_size) as usize;
    let table_bytes = num_entries
        .checked_mul(entry_size)
        .ok_or_else(|| Error::msg("GPT table size overflow"))?;
    if table_off + table_bytes > data.len() {
        return Err(Error::msg("GPT partition table out of bounds"));
    }

    // header CRC32 (computed with the header_crc32 field temporarily zeroed).
    let header_crc = u32le(hdr, 16);
    let mut hdr_copy = hdr[..HEADER_SIZE as usize].to_vec();
    hdr_copy[16..20].fill(0);
    let mut crc = Crc32::new();
    crc.feed(&hdr_copy);
    if crc.finalize() != header_crc {
        return Err(Error::msg("GPT header CRC32 check failed"));
    }

    // Partition table CRC32.
    let table_crc = u32le(hdr, 88);
    let mut crc2 = Crc32::new();
    crc2.feed(&data[table_off..table_off + table_bytes]);
    if crc2.finalize() != table_crc {
        return Err(Error::msg("GPT partition table CRC32 check failed"));
    }

    let mut entries = Vec::new();
    for i in 0..num_entries {
        let e = &data[table_off + i * entry_size..table_off + (i + 1) * entry_size];
        // All zeros means unused.
        if e.iter().all(|&b| b == 0) {
            continue;
        }
        let mut name = String::new();
        for c in e[56..128].chunks_exact(2) {
            let ch = u16::from_le_bytes([c[0], c[1]]);
            if ch == 0 {
                break;
            }
            name.push(char::from_u32(ch as u32).unwrap_or('\u{FFFD}'));
        }
        let mut type_guid = [0u8; 16];
        let mut unique_guid = [0u8; 16];
        type_guid.copy_from_slice(&e[0..16]);
        unique_guid.copy_from_slice(&e[16..32]);
        entries.push(GptEntry {
            type_guid,
            unique_guid,
            first_lba: u64le(e, 32),
            last_lba: u64le(e, 40),
            attributes: u64le(e, 48),
            name,
        });
    }

    Ok(GptTable {
        sector_size,
        first_usable_lba: first_usable,
        last_usable_lba: last_usable,
        entries,
    })
}

/// Common GUID: Linux filesystem (commonly used for Android partitions).
pub const GUID_LINUX_FS: [u8; 16] = [
    0xAF, 0x3D, 0x63, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4,
];

/// Common GUID: EFI System.
pub const GUID_EFI: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

fn put_u32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

/// Generate a minimal GPT (primary header + partition table + backup header/table) and write it to `out`.
///
/// `disk_sectors` = total number of LBAs on the disk; partition entries are placed in `entries` order.
pub fn build(entries: &[GptEntry], disk_sectors: u64, sector_size: u64) -> Result<Vec<u8>> {
    if sector_size != 512 {
        return Err(Error::msg(
            "GPT generator currently only supports 512-byte sectors",
        ));
    }
    let ss = sector_size as usize;
    let entry_count = DEFAULT_ENTRY_COUNT as usize;
    let table_sectors = (entry_count * ENTRY_SIZE as usize).div_ceil(ss);
    // The GPT image covers the whole disk: the primary table at the head, the backup table/header at the end of the disk.
    let mut img = vec![0u8; (disk_sectors as usize) * ss];

    // Protective MBR.
    img[0x1BE] = 0x00;
    img[0x1BE + 4] = 0xEE;
    put_u32(&mut img, 0x1BE + 8, 1);
    put_u32(
        &mut img,
        0x1BE + 12,
        (disk_sectors - 1).min(u32::MAX as u64) as u32,
    );
    img[510] = 0x55;
    img[511] = 0xAA;

    let table_lba = 2u64;
    let backup_table_lba = disk_sectors - 1 - table_sectors as u64;
    let first_usable = 2 + table_sectors as u64;
    let last_usable = backup_table_lba - 1;

    // Write partition table entries.
    for (i, e) in entries.iter().enumerate() {
        if i >= entry_count {
            break;
        }
        let off = (table_lba as usize * ss) + i * ENTRY_SIZE as usize;
        let ent = &mut img[off..off + ENTRY_SIZE as usize];
        ent[0..16].copy_from_slice(&e.type_guid);
        ent[16..32].copy_from_slice(&e.unique_guid);
        put_u64(ent, 32, e.first_lba);
        put_u64(ent, 40, e.last_lba);
        put_u64(ent, 48, e.attributes);
        for (j, ch) in e.name.chars().take(36).enumerate() {
            let c = (ch as u16).to_le_bytes();
            ent[56 + j * 2..58 + j * 2].copy_from_slice(&c);
        }
    }
    // Backup partition table.
    let table_off = table_lba as usize * ss;
    let table_bytes = entry_count * ENTRY_SIZE as usize;
    let backup_off = backup_table_lba as usize * ss;
    img.copy_within(table_off..table_off + table_bytes, backup_off);

    // Header CRC: fill all fields except the CRC field first, then backfill after computing.
    let fill_header =
        |buf: &mut [u8], is_backup: bool, self_lba: u64, alt_lba: u64, part_lba: u64| {
            buf[0..8].copy_from_slice(GPT_MAGIC);
            put_u32(buf, 8, 0x0001_0000); // revision 1.0
            put_u32(buf, 12, HEADER_SIZE);
            put_u32(buf, 16, 0); // CRC placeholder
            put_u32(buf, 20, 0);
            put_u64(buf, 24, self_lba);
            put_u64(buf, 32, alt_lba);
            put_u64(buf, 40, first_usable);
            put_u64(buf, 48, last_usable);
            let mut guid = [0u8; 16];
            guid[0] = if is_backup { 0x02 } else { 0x01 };
            buf[56..72].copy_from_slice(&guid);
            put_u64(buf, 72, part_lba);
            put_u32(buf, 80, entry_count as u32);
            put_u32(buf, 84, ENTRY_SIZE);
            let mut crc = Crc32::new();
            crc.feed(&buf[..HEADER_SIZE as usize]);
            put_u32(buf, 16, crc.finalize());
        };

    // Write the partition table CRC into the header.
    let mut crc = Crc32::new();
    crc.feed(&img[table_off..table_off + table_bytes]);
    let table_crc = crc.finalize();

    let prim = &mut img[ss..ss * 2];
    fill_header(prim, false, 1, disk_sectors - 1, table_lba);
    put_u32(prim, 88, table_crc);
    // Backfill the header CRC (including the table_crc field).
    prim[16..20].fill(0);
    let mut crc = Crc32::new();
    crc.feed(&prim[..HEADER_SIZE as usize]);
    put_u32(prim, 16, crc.finalize());

    let bak_off = (disk_sectors - 1) as usize * ss;
    let bak = &mut img[bak_off..bak_off + ss];
    fill_header(bak, true, disk_sectors - 1, 1, backup_table_lba);
    put_u32(bak, 88, table_crc);
    bak[16..20].fill(0);
    let mut crc = Crc32::new();
    crc.feed(&bak[..HEADER_SIZE as usize]);
    put_u32(bak, 16, crc.finalize());

    Ok(img)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry(name: &str, first: u64, last: u64) -> GptEntry {
        GptEntry {
            type_guid: GUID_LINUX_FS,
            unique_guid: [0x42; 16],
            first_lba: first,
            last_lba: last,
            attributes: 0,
            name: name.to_string(),
        }
    }

    #[test]
    fn gpt_build_parse_roundtrip() {
        let disk_sectors = 4096u64;
        let img = build(
            &[
                sample_entry("system_a", 100, 1000),
                sample_entry("vendor_a", 1001, 2000),
            ],
            disk_sectors,
            SECTOR_SIZE,
        )
        .unwrap();
        let parsed = parse(&img).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.entries[0].name, "system_a");
        assert_eq!(parsed.entries[0].first_lba, 100);
        assert_eq!(parsed.entries[1].name, "vendor_a");
        assert_eq!(parsed.entries[1].bytes(), 1000 * SECTOR_SIZE);
    }

    #[test]
    fn gpt_rejects_bad_magic() {
        let mut img = vec![0u8; SECTOR_SIZE as usize * 40];
        img[SECTOR_SIZE as usize..SECTOR_SIZE as usize + 8].copy_from_slice(b"BADMAGIC");
        assert!(parse(&img).is_err());
    }
}
