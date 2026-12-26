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

/// Detailed GPT integrity report from [`verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GptValidation {
    pub sector_size: u64,
    /// Protective MBR: 0x55AA signature, single 0xEE partition starting at LBA1 covering the disk.
    pub protective_mbr_ok: bool,
    pub primary_header_magic_ok: bool,
    pub primary_header_crc_ok: bool,
    pub primary_entries_crc_ok: bool,
    pub entry_bounds_ok: bool,
    pub backup_present: bool,
    pub backup_header_crc_ok: bool,
    pub backup_entries_crc_ok: bool,
    pub backup_entries_match: bool,
    pub errors: Vec<String>,
}

impl GptValidation {
    pub fn is_valid(&self) -> bool {
        self.protective_mbr_ok
            && self.primary_header_magic_ok
            && self.primary_header_crc_ok
            && self.primary_entries_crc_ok
            && self.entry_bounds_ok
            && self.backup_present
            && self.backup_header_crc_ok
            && self.backup_entries_crc_ok
            && self.backup_entries_match
            && self.errors.is_empty()
    }
}

fn crc32_bytes(bytes: &[u8]) -> u32 {
    let mut c = Crc32::new();
    c.feed(bytes);
    c.finalize()
}

/// Validate protective MBR, primary GPT header/entries and backup GPT header/entries.
///
/// Returns a granular report (never panics). Fails with `Err` only when no GPT header magic
/// can be found at LBA1 for 512/4096-byte sectors.
pub fn verify(data: &[u8]) -> Result<GptValidation> {
    let sector_size = detect_sector_size(data)?;
    let ss = sector_size as usize;
    let disk_sectors = data.len() as u64 / sector_size;
    let mut errors = Vec::new();

    // Protective MBR (always located at byte 0, 512-byte structure).
    let mut protective_mbr_ok = false;
    if data.len() < 512 {
        errors.push("image shorter than protective MBR".into());
    } else {
        let sig_ok = data[510] == 0x55 && data[511] == 0xAA;
        let rec = &data[0x1BE..0x1BE + 16];
        let status = rec[0];
        let ptype = rec[4];
        let start_lba = u32le(rec, 8) as u64;
        let size = u32le(rec, 12) as u64;
        let expect_size = disk_sectors.saturating_sub(1).min(u32::MAX as u64);
        let fields_ok = (status == 0x00 || status == 0x80)
            && ptype == 0xEE
            && start_lba == 1
            && size == expect_size;
        protective_mbr_ok = sig_ok && fields_ok;
        if !protective_mbr_ok {
            errors.push(format!(
                "protective MBR invalid (sig={sig_ok}, status={status:#x}, type={ptype:#x}, start={start_lba}, size={size})"
            ));
        }
    }

    // Primary header at LBA1.
    let mut primary_header_magic_ok = false;
    let mut primary_header_crc_ok = false;
    let mut primary_entries_crc_ok = false;
    let mut entry_bounds_ok = false;
    let mut primary_alt_lba = 0u64;
    let mut primary_entries_bytes: Vec<u8> = Vec::new();
    let mut primary_num_entries = 0u64;
    let mut primary_entry_size = 0u64;

    let hdr_off = ss;
    if data.len() < hdr_off + HEADER_SIZE as usize {
        errors.push("primary GPT header truncated".into());
    } else if &data[hdr_off..hdr_off + 8] != GPT_MAGIC {
        errors.push("primary GPT header magic mismatch".into());
    } else {
        primary_header_magic_ok = true;
        let hdr = &data[hdr_off..];
        let header_size = u32le(hdr, 12) as usize;
        if header_size < HEADER_SIZE as usize || header_size > ss {
            errors.push(format!("primary GPT header_size {header_size} invalid"));
        } else {
            let stored_crc = u32le(hdr, 16);
            let mut copy = hdr[..header_size].to_vec();
            copy[16..20].fill(0);
            primary_header_crc_ok = crc32_bytes(&copy) == stored_crc;
            if !primary_header_crc_ok {
                errors.push("primary GPT header CRC32 mismatch".into());
            }
            let primary_alt_lba_val = u64le(hdr, 32);
            primary_alt_lba = primary_alt_lba_val;
            let primary_first_usable = u64le(hdr, 40);
            let primary_last_usable = u64le(hdr, 48);
            let primary_table_lba = u64le(hdr, 72);
            primary_num_entries = u32le(hdr, 80) as u64;
            primary_entry_size = u32le(hdr, 84) as u64;
            let entries_crc_stored = u32le(hdr, 88);
            let table_bytes = primary_num_entries
                .checked_mul(primary_entry_size)
                .and_then(|v| usize::try_from(v).ok());
            let table_off = usize::try_from(primary_table_lba.saturating_mul(sector_size)).ok();
            match (table_bytes, table_off) {
                (Some(tb), Some(to)) if primary_entry_size >= 128 && to + tb <= data.len() => {
                    primary_entries_bytes = data[to..to + tb].to_vec();
                    primary_entries_crc_ok =
                        crc32_bytes(&primary_entries_bytes) == entries_crc_stored;
                    if !primary_entries_crc_ok {
                        errors.push("primary GPT entries CRC32 mismatch".into());
                    }
                    // Bound sanity for non-empty entries.
                    let mut bounds_ok = primary_first_usable <= primary_last_usable
                        && primary_last_usable < disk_sectors;
                    if bounds_ok && primary_entry_size >= 128 {
                        for e in primary_entries_bytes.chunks_exact(primary_entry_size as usize) {
                            if e.iter().all(|&b| b == 0) {
                                continue;
                            }
                            let first = u64le(e, 32);
                            let last = u64le(e, 40);
                            if first > last
                                || first < primary_first_usable
                                || last > primary_last_usable
                            {
                                bounds_ok = false;
                                break;
                            }
                        }
                    }
                    entry_bounds_ok = bounds_ok;
                    if !bounds_ok {
                        errors.push("GPT partition entry bounds invalid".into());
                    }
                }
                _ => errors.push("primary GPT partition table out of bounds".into()),
            }
        }
    }

    // Backup header at alternate_lba.
    let mut backup_present = false;
    let mut backup_header_crc_ok = false;
    let mut backup_entries_crc_ok = false;
    let mut backup_entries_match = false;
    if primary_alt_lba == 0 || primary_alt_lba >= disk_sectors {
        errors.push("backup GPT header LBA out of range".into());
    } else {
        let boff = usize::try_from(primary_alt_lba * sector_size).unwrap_or(usize::MAX);
        if data.len() < boff + HEADER_SIZE as usize || &data[boff..boff + 8] != GPT_MAGIC {
            errors.push("backup GPT header missing or bad magic".into());
        } else {
            backup_present = true;
            let bh = &data[boff..];
            let header_size = u32le(bh, 12) as usize;
            if header_size < HEADER_SIZE as usize || header_size > ss {
                errors.push(format!("backup GPT header_size {header_size} invalid"));
            } else {
                let stored = u32le(bh, 16);
                let mut copy = bh[..header_size].to_vec();
                copy[16..20].fill(0);
                backup_header_crc_ok = crc32_bytes(&copy) == stored;
                if !backup_header_crc_ok {
                    errors.push("backup GPT header CRC32 mismatch".into());
                }
                if u64le(bh, 24) != primary_alt_lba || u64le(bh, 32) != 1 {
                    errors.push("backup GPT self/alternate LBA fields mismatch".into());
                }
                let b_table_lba = u64le(bh, 72);
                let b_num = u32le(bh, 80) as u64;
                let b_esz = u32le(bh, 84) as u64;
                let b_crc_stored = u32le(bh, 88);
                let tb = b_num
                    .checked_mul(b_esz)
                    .and_then(|v| usize::try_from(v).ok());
                let to = usize::try_from(b_table_lba.saturating_mul(sector_size)).ok();
                match (tb, to) {
                    (Some(tb), Some(to)) if b_esz >= 128 && to + tb <= data.len() => {
                        let b_entries = &data[to..to + tb];
                        backup_entries_crc_ok = crc32_bytes(b_entries) == b_crc_stored;
                        if !backup_entries_crc_ok {
                            errors.push("backup GPT entries CRC32 mismatch".into());
                        }
                        backup_entries_match = b_num == primary_num_entries
                            && b_esz == primary_entry_size
                            && b_entries == primary_entries_bytes.as_slice();
                        if !backup_entries_match {
                            errors.push("backup GPT entries differ from primary".into());
                        }
                    }
                    _ => errors.push("backup GPT partition table out of bounds".into()),
                }
            }
        }
    }

    Ok(GptValidation {
        sector_size,
        protective_mbr_ok,
        primary_header_magic_ok,
        primary_header_crc_ok,
        primary_entries_crc_ok,
        entry_bounds_ok,
        backup_present,
        backup_header_crc_ok,
        backup_entries_crc_ok,
        backup_entries_match,
        errors,
    })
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

    #[test]
    fn gpt_verify_full_and_corruptions() {
        let disk_sectors = 4096u64;
        let img = build(
            &[sample_entry("system_a", 100, 1000)],
            disk_sectors,
            SECTOR_SIZE,
        )
        .unwrap();
        let ok = verify(&img).unwrap();
        assert!(ok.is_valid(), "errors: {:?}", ok.errors);
        // corrupt protective MBR type byte
        let mut bad_mbr = img.clone();
        bad_mbr[0x1BE + 4] = 0x83;
        let v = verify(&bad_mbr).unwrap();
        assert!(!v.protective_mbr_ok);
        assert!(v.primary_header_crc_ok && v.backup_header_crc_ok);
        // corrupt primary header CRC field
        let mut bad_hdr = img.clone();
        bad_hdr[SECTOR_SIZE as usize + 16] ^= 0xFF;
        let v = verify(&bad_hdr).unwrap();
        assert!(!v.primary_header_crc_ok);
        // corrupt primary entries array (LBA2)
        let mut bad_entries = img.clone();
        bad_entries[(2 * SECTOR_SIZE) as usize + 40] ^= 0x01;
        let v = verify(&bad_entries).unwrap();
        assert!(!v.primary_entries_crc_ok);
        assert!(v.backup_entries_crc_ok);
        assert!(!v.backup_entries_match);
        // corrupt backup header magic
        let mut bad_backup = img.clone();
        let boff = ((disk_sectors - 1) * SECTOR_SIZE) as usize;
        bad_backup[boff] ^= 0x01;
        let v = verify(&bad_backup).unwrap();
        assert!(v.primary_header_crc_ok && v.primary_entries_crc_ok);
        assert!(!v.backup_present);
        assert!(!v.is_valid());
    }
}
