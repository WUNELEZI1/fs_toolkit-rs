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
    /// Stored / calculated CRC32 of the primary header (CRC field zeroed for the calculation).
    pub primary_header_crc_stored: u32,
    pub primary_header_crc_calculated: u32,
    /// Stored / calculated CRC32 of the primary partition entry array.
    pub primary_entries_crc_stored: u32,
    pub primary_entries_crc_calculated: u32,
    pub entry_bounds_ok: bool,
    pub backup_present: bool,
    pub backup_header_crc_ok: bool,
    pub backup_entries_crc_ok: bool,
    pub backup_header_crc_stored: u32,
    pub backup_header_crc_calculated: u32,
    pub backup_entries_crc_stored: u32,
    pub backup_entries_crc_calculated: u32,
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

/// Conventional primary GPT CRC report (stored vs calculated), matching the mtkclient
/// `GptCrcReport` shape. Also available as [`GptValidation::crc_report`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GptCrcReport {
    pub stored_header_crc32: u32,
    pub calculated_header_crc32: u32,
    pub stored_partition_entries_crc32: u32,
    pub calculated_partition_entries_crc32: u32,
}

impl GptCrcReport {
    pub fn header_ok(&self) -> bool {
        self.stored_header_crc32 == self.calculated_header_crc32
    }
    pub fn partition_entries_ok(&self) -> bool {
        self.stored_partition_entries_crc32 == self.calculated_partition_entries_crc32
    }
}

impl GptValidation {
    /// Primary header/entries stored-vs-calculated CRC32 values.
    pub fn crc_report(&self) -> GptCrcReport {
        GptCrcReport {
            stored_header_crc32: self.primary_header_crc_stored,
            calculated_header_crc32: self.primary_header_crc_calculated,
            stored_partition_entries_crc32: self.primary_entries_crc_stored,
            calculated_partition_entries_crc32: self.primary_entries_crc_calculated,
        }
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
    let mut primary_header_crc_stored = 0u32;
    let mut primary_header_crc_calculated = 0u32;
    let mut primary_entries_crc_stored = 0u32;
    let mut primary_entries_crc_calculated = 0u32;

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
            primary_header_crc_stored = stored_crc;
            primary_header_crc_calculated = crc32_bytes(&copy);
            primary_header_crc_ok = primary_header_crc_calculated == stored_crc;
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
                    primary_entries_crc_stored = entries_crc_stored;
                    primary_entries_crc_calculated = crc32_bytes(&primary_entries_bytes);
                    primary_entries_crc_ok = primary_entries_crc_calculated == entries_crc_stored;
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
    let mut backup_header_crc_stored = 0u32;
    let mut backup_header_crc_calculated = 0u32;
    let mut backup_entries_crc_stored = 0u32;
    let mut backup_entries_crc_calculated = 0u32;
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
                backup_header_crc_stored = stored;
                backup_header_crc_calculated = crc32_bytes(&copy);
                backup_header_crc_ok = backup_header_crc_calculated == stored;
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
                        backup_entries_crc_stored = b_crc_stored;
                        backup_entries_crc_calculated = crc32_bytes(b_entries);
                        backup_entries_crc_ok = backup_entries_crc_calculated == b_crc_stored;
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
        primary_header_crc_stored,
        primary_header_crc_calculated,
        primary_entries_crc_stored,
        primary_entries_crc_calculated,
        entry_bounds_ok,
        backup_present,
        backup_header_crc_ok,
        backup_entries_crc_ok,
        backup_header_crc_stored,
        backup_header_crc_calculated,
        backup_entries_crc_stored,
        backup_entries_crc_calculated,
        backup_entries_match,
        errors,
    })
}

/// Recompute the primary GPT partition-entry CRC32 and header CRC32 in place.
///
/// The sector size (512 or 4096) is detected from the `EFI PART` magic at LBA1. The
/// partition-entry array is located through the header's entry count/size and
/// `partition_entry_lba`; its CRC32 is written at header offset 88, then the header CRC field
/// (offset 16) is zeroed, the header CRC32 is computed over `header_size` bytes and written back.
///
/// Returns a report whose stored and calculated values are equal on success. Fails with
/// `ErrorKind::Length` when the header or entry array lies outside `data`, and
/// `ErrorKind::BadMagic` / `ErrorKind::Invalid` for a missing header or malformed geometry.
pub fn recompute_crc(data: &mut [u8]) -> Result<GptCrcReport> {
    let sector_size = detect_sector_size(data)?;
    let ss = sector_size as usize;
    let hdr_off = ss;
    if data.len() < hdr_off + HEADER_SIZE as usize {
        return Err(Error::kind(
            "GPT header truncated",
            fs_toolkit_base::error::ErrorKind::Length,
        ));
    }
    if &data[hdr_off..hdr_off + 8] != GPT_MAGIC {
        return Err(Error::kind(
            "GPT header magic mismatch",
            fs_toolkit_base::error::ErrorKind::BadMagic,
        ));
    }
    let header_size = u32le(data, hdr_off + 12) as usize;
    if header_size < HEADER_SIZE as usize || header_size > ss {
        return Err(Error::kind(
            format!("GPT header_size {header_size} invalid for sector size {ss}"),
            fs_toolkit_base::error::ErrorKind::Invalid,
        ));
    }
    let table_lba = u64le(data, hdr_off + 72);
    let num_entries = u32le(data, hdr_off + 80);
    let entry_size = u32le(data, hdr_off + 84);
    if entry_size < ENTRY_SIZE {
        return Err(Error::kind(
            format!("GPT entry size too small: {entry_size}"),
            fs_toolkit_base::error::ErrorKind::Invalid,
        ));
    }
    if num_entries == 0 {
        return Err(Error::kind(
            "GPT partition entry count is zero",
            fs_toolkit_base::error::ErrorKind::Invalid,
        ));
    }
    let table_off = table_lba
        .checked_mul(sector_size)
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| {
            Error::kind(
                "GPT partition table offset overflow",
                fs_toolkit_base::error::ErrorKind::Length,
            )
        })?;
    let table_bytes = (num_entries as usize)
        .checked_mul(entry_size as usize)
        .ok_or_else(|| {
            Error::kind(
                "GPT partition table size overflow",
                fs_toolkit_base::error::ErrorKind::Length,
            )
        })?;
    let table_end = table_off.checked_add(table_bytes).ok_or_else(|| {
        Error::kind(
            "GPT partition table range overflow",
            fs_toolkit_base::error::ErrorKind::Length,
        )
    })?;
    if table_end > data.len() {
        return Err(Error::kind(
            format!(
                "GPT partition table out of bounds: end={table_end}, data length={}",
                data.len()
            ),
            fs_toolkit_base::error::ErrorKind::Length,
        ));
    }

    let entries_crc = crc32_bytes(&data[table_off..table_end]);
    data[hdr_off + 88..hdr_off + 92].copy_from_slice(&entries_crc.to_le_bytes());
    data[hdr_off + 16..hdr_off + 20].fill(0);
    let header_crc = crc32_bytes(&data[hdr_off..hdr_off + header_size]);
    data[hdr_off + 16..hdr_off + 20].copy_from_slice(&header_crc.to_le_bytes());

    Ok(GptCrcReport {
        stored_header_crc32: header_crc,
        calculated_header_crc32: header_crc,
        stored_partition_entries_crc32: entries_crc,
        calculated_partition_entries_crc32: entries_crc,
    })
}

// ---------------------------------------------------------------------------
// MTK SP Flash Tool scatter generation
// ---------------------------------------------------------------------------

const SCATTER_SEPARATOR: &str = "################################################fs-toolkit################################################";

/// One partition block in an MTK SP Flash Tool scatter file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScatterPartition {
    pub index: usize,
    pub name: String,
    pub file_name: String,
    pub is_download: bool,
    /// SP Flash Tool `type` field (`SV5_BL_BIN`, `NORMAL_ROM`, `EXT4`, ...).
    pub partition_type: String,
    pub linear_start_addr: u64,
    pub physical_start_addr: u64,
    pub partition_size: u64,
    pub region: String,
    pub storage: String,
    pub boundary_check: bool,
    pub is_reserved: bool,
    pub operation_type: String,
    pub is_upgradable: bool,
    pub empty_boot_needed: bool,
    pub reserve: u8,
}

impl ScatterPartition {
    fn render(&self) -> String {
        format!(
            "- partition_index: SYS{}\n\
             partition_name: {}\n\
             file_name: {}\n\
             is_download: {}\n\
             type: {}\n\
             linear_start_addr: 0x{:X}\n\
             physical_start_addr: 0x{:X}\n\
             partition_size: 0x{:X}\n\
             region: {}\n\
             storage: {}\n\
             boundary_check: {}\n\
             is_reserved: {}\n\
             operation_type: {}\n\
             is_upgradable: {}\n\
             empty_boot_needed: {}\n\
             reserve: 0x{:02X}\n",
            self.index,
            self.name.to_lowercase(),
            self.file_name,
            self.is_download,
            self.partition_type,
            self.linear_start_addr,
            self.physical_start_addr,
            self.partition_size,
            self.region,
            self.storage,
            self.boundary_check,
            self.is_reserved,
            self.operation_type,
            self.is_upgradable,
            self.empty_boot_needed,
            self.reserve
        )
    }
}

/// General section of a scatter file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScatterGeneral {
    pub config_version: String,
    pub platform: String,
    pub project: String,
    pub storage: String,
    pub boot_channel: String,
    pub block_size: u32,
    pub check_bootloaders_consistency: bool,
}

impl Default for ScatterGeneral {
    fn default() -> Self {
        Self {
            config_version: "V1.1.2".into(),
            platform: "MT6768".into(),
            project: "fs-toolkit".into(),
            storage: "EMMC".into(),
            boot_channel: "MSDC_0".into(),
            block_size: 0x200,
            check_bootloaders_consistency: false,
        }
    }
}

/// Caller-supplied layout parameters for [`scatter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScatterLayout {
    pub platform: String,
    pub project: String,
    pub storage: String,
    pub boot_channel: String,
    pub block_size: u32,
    pub config_version: String,
    /// Include the common `preloader` block at index 0 in `EMMC_BOOT1_BOOT2`.
    pub include_preloader: bool,
    pub preloader_size: u64,
    pub check_bootloaders_consistency: bool,
}

impl Default for ScatterLayout {
    fn default() -> Self {
        Self {
            platform: "MT6768".into(),
            project: "fs-toolkit".into(),
            storage: "EMMC".into(),
            boot_channel: "MSDC_0".into(),
            block_size: 0x200,
            config_version: "V1.1.2".into(),
            include_preloader: true,
            preloader_size: 0x40_0000,
            check_bootloaders_consistency: false,
        }
    }
}

/// Parsed/generated scatter file: general settings + preloader header + partitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScatterFile {
    pub general: ScatterGeneral,
    /// Common preloader block (index 0), if included.
    pub preloader: Option<ScatterPartition>,
    /// Partitions from GPT in table order (indices continue after the preloader).
    pub partitions: Vec<ScatterPartition>,
}

impl ScatterFile {
    /// Partition layout `(name, start_addr, size, partition_index)` in scatter order.
    pub fn partition_info(&self) -> Vec<(String, u64, u64, usize)> {
        self.partitions
            .iter()
            .map(|p| {
                (
                    p.name.clone(),
                    p.linear_start_addr,
                    p.partition_size,
                    p.index,
                )
            })
            .collect()
    }

    /// Look up a partition by name (case-insensitive).
    pub fn get(&self, name: &str) -> Option<&ScatterPartition> {
        self.partitions
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
    }

    /// Render the complete YAML-style scatter text.
    pub fn to_text(&self) -> String {
        let mut lines: Vec<String> = Vec::new();
        lines.push(SCATTER_SEPARATOR.to_string());
        lines.push("#".to_string());
        lines.push("#  General Setting".to_string());
        lines.push("#".to_string());
        lines.push(SCATTER_SEPARATOR.to_string());
        lines.push("- general: MTK_PLATFORM_CFG".to_string());
        lines.push("  info:".to_string());
        lines.push(format!(
            "  - config_version: {}",
            self.general.config_version
        ));
        lines.push(format!("    platform: {}", self.general.platform));
        lines.push(format!("    project: {}", self.general.project));
        lines.push(format!("    storage: {}", self.general.storage));
        lines.push(format!("    boot_channel: {}", self.general.boot_channel));
        lines.push(format!("    block_size: 0x{:X}", self.general.block_size));
        lines.push(format!(
            "    check_bootloaders_consistency: {}",
            self.general.check_bootloaders_consistency
        ));
        lines.push(String::new());
        lines.push(SCATTER_SEPARATOR.to_string());
        lines.push("#".to_string());
        lines.push("#  Layout Setting".to_string());
        lines.push("#".to_string());
        lines.push(SCATTER_SEPARATOR.to_string());
        lines.push(String::new());
        if let Some(p) = &self.preloader {
            lines.push(p.render());
            lines.push(String::new());
        }
        for p in &self.partitions {
            lines.push(p.render());
            lines.push(String::new());
        }
        lines.join("\n")
    }

    /// Write the rendered scatter text to `path`.
    pub fn write_to(&self, path: impl AsRef<std::path::Path>) -> Result<()> {
        std::fs::write(path.as_ref(), self.to_text())
            .map_err(|e| Error::os(format!("write scatter file: {e}"), 0))
    }
}

fn scatter_fs_type(name: &str) -> &'static str {
    match name.to_ascii_lowercase().as_str() {
        "system" | "system_ext" | "system_other" | "vendor" | "product" | "odm" | "userdata"
        | "cache" | "metadata" | "persist" | "cust" | "version" => "EXT4",
        _ => "NORMAL_ROM",
    }
}

/// Generate an MTK SP Flash Tool scatter description from GPT bytes.
///
/// Mirrors the mtkclient `partition_table.rs` layout: common preloader block at SYS0 in
/// `EMMC_BOOT1_BOOT2`, then every GPT entry in table order with `linear_start_addr` /
/// `physical_start_addr` = byte offset, `partition_size` = bytes. Filesystem-like partitions get
/// type `EXT4`; special partitions get `PROTECTED` / `RESERVED` operation types.
pub fn scatter(gpt_bytes: &[u8], layout: &ScatterLayout) -> Result<ScatterFile> {
    let table = parse(gpt_bytes)?;
    let sector = table.sector_size;
    let mut partitions = Vec::with_capacity(table.entries.len());
    let base_idx = usize::from(layout.include_preloader);
    for (i, e) in table.entries.iter().enumerate() {
        let start = e
            .first_lba
            .checked_mul(sector)
            .ok_or_else(|| Error::msg("scatter: partition start address overflow"))?;
        let sectors = e.sectors();
        let size = sectors
            .checked_mul(sector)
            .ok_or_else(|| Error::msg("scatter: partition size overflow"))?;
        let lower = e.name.to_ascii_lowercase();
        let (op_type, upgradable) = match lower.as_str() {
            "nvcfg" | "nvdata" | "protect1" | "protect2" | "proinfo" => ("PROTECTED", false),
            "flashinfo" => ("RESERVED", false),
            "preloader" => ("BOOTLOADERS", true),
            _ => ("UPDATE", true),
        };
        partitions.push(ScatterPartition {
            index: base_idx + i,
            name: e.name.clone(),
            file_name: "NONE".into(),
            is_download: false,
            partition_type: if lower == "preloader" {
                "SV5_BL_BIN".into()
            } else {
                scatter_fs_type(&e.name).into()
            },
            linear_start_addr: start,
            physical_start_addr: start,
            partition_size: size,
            region: if lower == "preloader" {
                "EMMC_BOOT1_BOOT2".into()
            } else {
                "EMMC_USER".into()
            },
            storage: "HW_STORAGE_EMMC".into(),
            boundary_check: false,
            is_reserved: lower == "flashinfo",
            operation_type: op_type.into(),
            is_upgradable: upgradable,
            empty_boot_needed: false,
            reserve: 0,
        });
    }
    let preloader = layout.include_preloader.then(|| ScatterPartition {
        index: 0,
        name: "preloader".into(),
        file_name: "NONE".into(),
        is_download: false,
        partition_type: "SV5_BL_BIN".into(),
        linear_start_addr: 0,
        physical_start_addr: 0,
        partition_size: layout.preloader_size,
        region: "EMMC_BOOT1_BOOT2".into(),
        storage: "HW_STORAGE_EMMC".into(),
        boundary_check: false,
        is_reserved: false,
        operation_type: "BOOTLOADERS".into(),
        is_upgradable: true,
        empty_boot_needed: false,
        reserve: 0,
    });
    Ok(ScatterFile {
        general: ScatterGeneral {
            config_version: layout.config_version.clone(),
            platform: layout.platform.clone(),
            project: layout.project.clone(),
            storage: layout.storage.clone(),
            boot_channel: layout.boot_channel.clone(),
            block_size: layout.block_size,
            check_bootloaders_consistency: layout.check_bootloaders_consistency,
        },
        preloader,
        partitions,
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

    #[test]
    fn scatter_generation_layout_and_render() {
        let disk_sectors = 4096u64;
        let img = build(
            &[
                sample_entry("boot_a", 100, 200),
                sample_entry("nvdata", 300, 400),
                sample_entry("flashinfo", 500, 510),
            ],
            disk_sectors,
            SECTOR_SIZE,
        )
        .unwrap();
        let layout = ScatterLayout {
            platform: "MT6771".into(),
            project: "test".into(),
            ..ScatterLayout::default()
        };
        let sf = scatter(&img, &layout).unwrap();
        assert_eq!(sf.general.platform, "MT6771");
        assert_eq!(sf.general.block_size, 0x200);
        let pre = sf.preloader.as_ref().unwrap();
        assert_eq!(pre.index, 0);
        assert_eq!(pre.name, "preloader");
        assert_eq!(pre.region, "EMMC_BOOT1_BOOT2");
        assert_eq!(sf.partitions.len(), 3);
        assert_eq!(sf.partitions[0].index, 1);
        assert_eq!(sf.partitions[0].name, "boot_a");
        assert_eq!(sf.partitions[0].linear_start_addr, 100 * 512);
        assert_eq!(sf.partitions[0].physical_start_addr, 100 * 512);
        assert_eq!(sf.partitions[0].partition_size, 101 * 512);
        assert_eq!(sf.partitions[0].partition_type, "NORMAL_ROM");
        assert_eq!(sf.partitions[1].operation_type, "PROTECTED");
        assert!(!sf.partitions[1].is_upgradable);
        assert_eq!(sf.partitions[2].operation_type, "RESERVED");
        assert!(sf.partitions[2].is_reserved);
        let text = sf.to_text();
        assert!(text.contains("- general: MTK_PLATFORM_CFG"));
        assert!(text.contains("platform: MT6771"));
        assert!(text.contains("- partition_index: SYS0"));
        assert!(text.contains("partition_name: boot_a"));
        assert!(text.contains("linear_start_addr: 0xC800"));
        assert!(text.contains("operation_type: PROTECTED"));
        assert!(sf.get("BOOT_A").is_some());
        assert_eq!(
            sf.partition_info()[0],
            ("boot_a".into(), 51200, 101 * 512, 1)
        );
        // without preloader
        let sf2 = scatter(
            &img,
            &ScatterLayout {
                include_preloader: false,
                ..layout
            },
        )
        .unwrap();
        assert!(sf2.preloader.is_none());
        assert_eq!(sf2.partitions[0].index, 0);
    }

    #[test]
    fn scatter_rejects_non_gpt() {
        assert!(scatter(&[0u8; 2048], &ScatterLayout::default()).is_err());
    }
}
