//! In-place GPT CRC32 repair kept separate from the main GPT parser.

use fs_toolkit_base::crc32::Crc32;
use fs_toolkit_base::error::{Error, ErrorKind, Result};

use super::gpt::{ENTRY_SIZE, GPT_MAGIC, HEADER_SIZE, SECTOR_SIZE};

fn crc32_bytes(bytes: &[u8]) -> u32 {
    let mut c = Crc32::new();
    c.feed(bytes);
    c.finalize()
}

fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().expect("len=4"))
}

fn u64le(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().expect("len=8"))
}

fn detect_header_base(data: &[u8]) -> Result<usize> {
    for ss in [SECTOR_SIZE as usize, 4096usize] {
        if data.len() >= ss + 8 && &data[ss..ss + 8] == GPT_MAGIC {
            return Ok(ss);
        }
    }
    Err(Error::kind(
        "GPT header magic mismatch (LBA1 is not a 512/4096-byte sector)",
        ErrorKind::BadMagic,
    ))
}

/// Recompute the primary GPT partition-entry CRC32 and header CRC32 in place.
///
/// The sector size (512 or 4096) is detected from the `EFI PART` magic at LBA1. The
/// partition-entry array is located through the header's entry count/size and
/// `partition_entry_lba`; its CRC32 is written at header offset 88, then the header CRC field
/// (offset 16) is zeroed, the header CRC32 is computed over `header_size` bytes and written back.
///
/// Matches the `recompute_gpt_crc` helper used when writing a GPT back to a device. Fails with
/// `ErrorKind::Length` when the header or entry array lies outside `data`, and
/// `ErrorKind::BadMagic` / `ErrorKind::Invalid` for a missing header or malformed geometry.
pub fn recompute_crc(data: &mut [u8]) -> Result<()> {
    let ss = detect_header_base(data)?;
    let hdr_off = ss;
    if data.len() < hdr_off + HEADER_SIZE as usize {
        return Err(Error::kind("GPT header truncated", ErrorKind::Length));
    }
    if &data[hdr_off..hdr_off + 8] != GPT_MAGIC {
        return Err(Error::kind(
            "GPT header magic mismatch",
            ErrorKind::BadMagic,
        ));
    }
    let header_size = u32le(data, hdr_off + 12) as usize;
    if header_size < HEADER_SIZE as usize || header_size > ss {
        return Err(Error::kind(
            format!("GPT header_size {header_size} invalid for sector size {ss}"),
            ErrorKind::Invalid,
        ));
    }
    let table_lba = u64le(data, hdr_off + 72);
    let num_entries = u32le(data, hdr_off + 80);
    let entry_size = u32le(data, hdr_off + 84);
    if entry_size < ENTRY_SIZE {
        return Err(Error::kind(
            format!("GPT entry size too small: {entry_size}"),
            ErrorKind::Invalid,
        ));
    }
    if num_entries == 0 {
        return Err(Error::kind(
            "GPT partition entry count is zero",
            ErrorKind::Invalid,
        ));
    }
    let table_off = table_lba
        .checked_mul(ss as u64)
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| Error::kind("GPT partition table offset overflow", ErrorKind::Length))?;
    let table_bytes = (num_entries as usize)
        .checked_mul(entry_size as usize)
        .ok_or_else(|| Error::kind("GPT partition table size overflow", ErrorKind::Length))?;
    let table_end = table_off
        .checked_add(table_bytes)
        .ok_or_else(|| Error::kind("GPT partition table range overflow", ErrorKind::Length))?;
    if table_end > data.len() {
        return Err(Error::kind(
            format!(
                "GPT partition table out of bounds: end={table_end}, data length={}",
                data.len()
            ),
            ErrorKind::Length,
        ));
    }

    let entries_crc = crc32_bytes(&data[table_off..table_end]);
    data[hdr_off + 88..hdr_off + 92].copy_from_slice(&entries_crc.to_le_bytes());
    data[hdr_off + 16..hdr_off + 20].fill(0);
    let header_crc = crc32_bytes(&data[hdr_off..hdr_off + header_size]);
    data[hdr_off + 16..hdr_off + 20].copy_from_slice(&header_crc.to_le_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::gpt::{self, GptEntry};

    fn mk(name: &str, first: u64, last: u64) -> GptEntry {
        GptEntry {
            type_guid: gpt::GUID_LINUX_FS,
            unique_guid: [0x5A; 16],
            first_lba: first,
            last_lba: last,
            attributes: 0,
            name: name.into(),
        }
    }

    #[test]
    fn parse_at_exposes_raw_header_fields_and_nonzero_base() {
        let img = gpt::build(&[mk("boot_a", 100, 199), mk("system", 200, 399)], 4096, 512).unwrap();
        let table = gpt::parse(&img).unwrap();
        let table2 = gpt::parse_at(&img, 512).unwrap();
        assert_eq!(table, table2);
        assert_eq!(table.base_offset, 512);
        assert_eq!(table.sector_size, 512);
        assert_eq!(table.header_size, gpt::HEADER_SIZE);
        assert_eq!(
            table.header_crc32,
            u32::from_le_bytes(img[512 + 16..512 + 20].try_into().unwrap())
        );
        assert_eq!(table.num_part_entries, gpt::DEFAULT_ENTRY_COUNT);
        assert_eq!(table.part_entry_size, gpt::ENTRY_SIZE);
        assert_eq!(table.part_entry_start_lba, 2);
        assert_eq!(
            table.entries_crc32,
            u32::from_le_bytes(img[512 + 88..512 + 92].try_into().unwrap())
        );
        assert_eq!(table.first_usable_lba, 34);
        assert_eq!(table.last_usable_lba, 4096 - 1 - 32 - 1);
        assert_eq!(table.entries.len(), 2);

        // Relocate the same header to a non-standard offset (entries stay at LBA 2 = 1024).
        let mut relocated = vec![0u8; 18_192];
        relocated[1024..1024 + 128 * 128].copy_from_slice(&img[1024..1024 + 128 * 128]);
        relocated[18_000..18_000 + 92].copy_from_slice(&img[512..512 + 92]);
        let t3 = gpt::parse_at(&relocated, 18_000).unwrap();
        assert_eq!(t3.base_offset, 18_000);
        assert_eq!(t3.sector_size, 512);
        assert_eq!(t3.entries.len(), 2);
        assert_eq!(t3.entries[0].name, "boot_a");
        assert_eq!(t3.entries[1].name, "system");
    }

    #[test]
    fn parse_at_rejects_truncated_and_corrupt_inputs() {
        let img = gpt::build(&[mk("boot", 100, 199)], 4096, 512).unwrap();
        // base offset outside buffer / header truncated
        assert_eq!(
            gpt::parse_at(&img[..520], 512).unwrap_err().error_kind(),
            ErrorKind::Length
        );
        assert_eq!(
            gpt::parse_at(&img, 4096).unwrap_err().error_kind(),
            ErrorKind::BadMagic
        );
        // corrupt header CRC
        let mut bad = img.clone();
        bad[512 + 16] ^= 0xFF;
        assert_eq!(
            gpt::parse_at(&bad, 512).unwrap_err().error_kind(),
            ErrorKind::Crc
        );
        // corrupt entries CRC
        let mut bad = img.clone();
        bad[512 + 88] ^= 0xFF;
        assert_eq!(
            gpt::parse_at(&bad, 512).unwrap_err().error_kind(),
            ErrorKind::Crc
        );
        // table LBA out of range
        let mut bad = img.clone();
        let huge = 100_000u64.to_le_bytes();
        bad[512 + 72..512 + 80].copy_from_slice(&huge);
        assert_eq!(
            gpt::parse_at(&bad, 512).unwrap_err().error_kind(),
            ErrorKind::Length
        );
    }

    #[test]
    fn recompute_crc_repairs_header_and_entries_and_verify_passes() {
        let mut img =
            gpt::build(&[mk("boot_a", 100, 199), mk("system", 200, 399)], 4096, 512).unwrap();
        let orig = gpt::parse(&img).unwrap();
        img[512 + 16] ^= 0xFF;
        img[512 + 88] ^= 0xFF;
        assert!(!gpt::verify(&img).unwrap().primary_header_crc_ok);
        assert!(!gpt::verify(&img).unwrap().primary_entries_crc_ok);

        recompute_crc(&mut img).unwrap();
        let repaired = gpt::parse(&img).unwrap();
        assert_eq!(repaired.header_crc32, orig.header_crc32);
        assert_eq!(repaired.entries_crc32, orig.entries_crc32);
        let v = gpt::verify(&img).unwrap();
        assert!(v.is_valid(), "{:?}", v.errors);
        assert!(v.primary_header_crc_ok && v.primary_entries_crc_ok);

        // idempotent
        recompute_crc(&mut img).unwrap();
        assert_eq!(gpt::verify(&img).unwrap(), v);

        // errors: truncated data, missing magic, table out of bounds
        assert!(recompute_crc(&mut img[..600]).is_err());
        assert_eq!(
            recompute_crc(&mut [0u8; 512]).unwrap_err().error_kind(),
            ErrorKind::BadMagic
        );
        let mut bad_table = img.clone();
        bad_table[512 + 72..512 + 80].copy_from_slice(&3_000_000u64.to_le_bytes());
        assert_eq!(
            recompute_crc(&mut bad_table).unwrap_err().error_kind(),
            ErrorKind::Length
        );
    }
}
