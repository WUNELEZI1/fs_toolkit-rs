//! MTK AllInOne / legacy Download Agent (DA) header parsing (pure data processing).
//!
//! No USB or protocol code: parses the DA file header, locates the DA matching a target
//! `hw_code`, and returns its region table (`buf_offset` / `len` / `start_addr` / `sig_len`).

use fs_toolkit_base::error::{Error, ErrorKind, Result};

/// Maximum accepted DA file size.
pub const MAX_DA_SIZE: usize = 128 * 1024 * 1024;
/// Maximum number of DA entries in an AllInOne header.
pub const MAX_DA_COUNT: usize = 128;
/// Maximum region entries per DA header.
pub const MAX_DA_REGIONS: usize = 64;
/// Region entry size in bytes (20-byte record, `buf_offset,len,start_addr,?,sig_len`).
pub const DA_REGION_SIZE: usize = 20;
/// Legacy DA magic (`0x5644415F` = "_ADV" in little-endian? DA V6 marker).
pub const DA_MAGIC_V6: u32 = 0x5644_415F;

/// One region table entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaRegion {
    /// Offset of the region payload within the DA file.
    pub buf_offset: u32,
    /// Size of the region payload in bytes.
    pub len: u32,
    /// Target load address.
    pub start_addr: u32,
    /// Signature length appended to the region.
    pub sig_len: u32,
}

/// Parsed DA header information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaHeader {
    /// DA magic (u16 for AllInOne entries, u32 for legacy format).
    pub magic: u32,
    /// Selected DA's hw_code.
    pub hw_code: u16,
    /// True when the header string `MTK_DA_v6` is present (or legacy magic matches).
    pub is_v6: bool,
    /// True for AllInOne container format.
    pub all_in_one: bool,
    /// True when the old 0xD8 layout (`0xDADA` marker) is used.
    pub old_loader: bool,
    /// Index of the selected DA entry in the AllInOne table.
    pub da_index: usize,
    /// Total DA entries advertised by the container.
    pub da_count: usize,
    /// Whether the selected entry matched the requested hw_code.
    pub matched_hw_code: bool,
    pub sw_version: u16,
    pub page_size: u16,
    pub entry_region_index: u16,
    pub entry_region_count: u16,
    pub regions: Vec<DaRegion>,
    /// Non-fatal parse notes (e.g. hw_code mismatch, fallback DA chosen).
    pub warnings: Vec<String>,
}

/// Parse a region table starting at `region_start` inside `header`.
pub fn parse_da_regions(
    header: &[u8],
    region_start: usize,
    entry_region_count: u16,
) -> Result<Vec<DaRegion>> {
    let count = entry_region_count as usize;
    if count > MAX_DA_REGIONS {
        return Err(Error::kind(
            format!("DA region count {count} exceeds limit {MAX_DA_REGIONS}"),
            ErrorKind::Length,
        ));
    }
    let bytes = count
        .checked_mul(DA_REGION_SIZE)
        .ok_or_else(|| Error::kind("DA region table overflow", ErrorKind::Length))?;
    let end = region_start
        .checked_add(bytes)
        .ok_or_else(|| Error::kind("DA region offset overflow", ErrorKind::Length))?;
    if end > header.len() {
        return Err(Error::kind(
            format!(
                "DA region table {region_start}+{bytes} exceeds header length {}",
                header.len()
            ),
            ErrorKind::Length,
        ));
    }
    let mut regions = Vec::with_capacity(count);
    for j in 0..count {
        let o = region_start + j * DA_REGION_SIZE;
        regions.push(DaRegion {
            buf_offset: u32::from_le_bytes(header[o..o + 4].try_into().expect("len=4")),
            len: u32::from_le_bytes(header[o + 4..o + 8].try_into().expect("len=4")),
            start_addr: u32::from_le_bytes(header[o + 8..o + 12].try_into().expect("len=4")),
            sig_len: u32::from_le_bytes(header[o + 16..o + 20].try_into().expect("len=4")),
        });
    }
    Ok(regions)
}

struct ParsedEntry {
    magic: u16,
    hw_code: u16,
    sw_version: u16,
    page_size: u16,
    entry_region_index: u16,
    entry_region_count: u16,
    regions: Vec<DaRegion>,
}

fn parse_entry(da_header: &[u8], old_ldr: bool) -> Result<ParsedEntry> {
    let magic = u16::from_le_bytes(da_header[0..2].try_into().expect("len=2"));
    let hw_code = u16::from_le_bytes(da_header[2..4].try_into().expect("len=2"));
    let (sw_version, page_size, entry_region_index, entry_region_count, region_start) = if old_ldr {
        (
            0u16,
            u16::from_le_bytes(da_header[8..10].try_into().expect("len=2")),
            u16::from_le_bytes(da_header[12..14].try_into().expect("len=2")),
            u16::from_le_bytes(da_header[14..16].try_into().expect("len=2")),
            16usize,
        )
    } else {
        (
            u16::from_le_bytes(da_header[8..10].try_into().expect("len=2")),
            u16::from_le_bytes(da_header[12..14].try_into().expect("len=2")),
            u16::from_le_bytes(da_header[16..18].try_into().expect("len=2")),
            u16::from_le_bytes(da_header[18..20].try_into().expect("len=2")),
            20usize,
        )
    };
    let regions = parse_da_regions(da_header, region_start, entry_region_count)?;
    Ok(ParsedEntry {
        magic,
        hw_code,
        sw_version,
        page_size,
        entry_region_index,
        entry_region_count,
        regions,
    })
}

fn validate_regions(
    regions: &[DaRegion],
    file_len: usize,
    warnings: &mut Vec<String>,
) -> Result<()> {
    for (i, r) in regions.iter().enumerate() {
        let end = (r.buf_offset as u64)
            .checked_add(r.len as u64)
            .and_then(|v| v.checked_add(r.sig_len as u64))
            .ok_or_else(|| Error::kind("DA region range overflow", ErrorKind::Length))?;
        if end > file_len as u64 {
            return Err(Error::kind(
                format!(
                    "DA region {i}: buf_offset=0x{:X} len=0x{:X} sig_len=0x{:X} exceeds file size 0x{file_len:X}",
                    r.buf_offset, r.len, r.sig_len
                ),
                ErrorKind::Length,
            ));
        }
        if r.len == 0 {
            warnings.push(format!("DA region {i} has zero length"));
        }
    }
    Ok(())
}

/// Parse an MTK DA file header and select the DA matching `target_hw_code`.
///
/// Supports AllInOne containers (`MTK_DA_v6` string, old `0xD8`/`0xDADA` layout and the newer
/// `0xDC` layout) and the legacy single-DA layout. Falls back to the first valid DA with a
/// non-zero hw_code when no exact match exists (recorded in `warnings`).
pub fn parse_da_header(da_data: &[u8], target_hw_code: u16) -> Result<DaHeader> {
    if da_data.len() > MAX_DA_SIZE {
        return Err(Error::kind(
            format!("DA file too large: {} > {MAX_DA_SIZE}", da_data.len()),
            ErrorKind::Length,
        ));
    }
    if da_data.len() < 0x6C {
        return Err(Error::kind(
            format!("DA file too small for a header: {} < 108", da_data.len()),
            ErrorKind::Length,
        ));
    }
    let header = &da_data[..0x68];
    let is_allinone = header.contains(&0x4D) && header.contains(&0x54) && header.contains(&0x4B);
    let mut warnings = Vec::new();
    if is_allinone {
        let count_da = u32::from_le_bytes(da_data[0x68..0x6C].try_into().expect("len=4")) as usize;
        if count_da > MAX_DA_COUNT {
            return Err(Error::kind(
                format!("AllInOne DA count {count_da} exceeds limit {MAX_DA_COUNT}"),
                ErrorKind::Length,
            ));
        }
        let is_v6 = header.windows(9).any(|w| w == b"MTK_DA_v6");
        let old_ldr = da_data.len() > 0x6C + 0xD8 + 1
            && da_data[0x6C + 0xD8..0x6C + 0xD8 + 2] == [0xDA, 0xDA];
        let entry_len = if old_ldr { 0xD8usize } else { 0xDCusize };
        let mut fallback: Option<(usize, ParsedEntry)> = None;
        for i in 0..count_da {
            let da_offset =
                0x6Cusize
                    .checked_add(i.checked_mul(entry_len).ok_or_else(|| {
                        Error::kind("AllInOne DA offset overflow", ErrorKind::Length)
                    })?)
                    .ok_or_else(|| Error::kind("AllInOne DA offset overflow", ErrorKind::Length))?;
            if da_offset + entry_len > da_data.len() {
                warnings.push(format!(
                    "DA entry {i} at 0x{da_offset:X} truncated; stopping scan"
                ));
                break;
            }
            let entry = &da_data[da_offset..da_offset + entry_len];
            let parsed = parse_entry(entry, old_ldr)?;
            if parsed.hw_code == target_hw_code {
                let mut regions = parsed.regions;
                validate_regions(&regions, da_data.len(), &mut warnings)?;
                return Ok(DaHeader {
                    magic: parsed.magic as u32,
                    hw_code: parsed.hw_code,
                    is_v6,
                    all_in_one: true,
                    old_loader: old_ldr,
                    da_index: i,
                    da_count: count_da,
                    matched_hw_code: true,
                    sw_version: parsed.sw_version,
                    page_size: parsed.page_size,
                    entry_region_index: parsed.entry_region_index,
                    entry_region_count: parsed.entry_region_count,
                    regions: std::mem::take(&mut regions),
                    warnings,
                });
            }
            if fallback.is_none() && parsed.hw_code != 0 {
                fallback = Some((i, parsed));
            }
        }
        if let Some((i, parsed)) = fallback {
            warnings.push(format!(
                "no DA matched hw_code 0x{target_hw_code:04X}; using first valid DA {i} (hw_code 0x{:04X})",
                parsed.hw_code
            ));
            let mut regions = parsed.regions;
            if regions.is_empty() {
                let d1 = DaRegion {
                    buf_offset: 0x376C,
                    len: 0x270,
                    start_addr: 0x200000,
                    sig_len: 0,
                };
                let d2 = DaRegion {
                    buf_offset: 0x39E4,
                    len: 0xE660,
                    start_addr: 0x8000_0000,
                    sig_len: 0x100,
                };
                warnings.push(
                    "fallback DA has no region table; using default Stage1/Stage2 regions".into(),
                );
                regions = vec![d1, d2];
            }
            validate_regions(&regions, da_data.len(), &mut warnings)?;
            return Ok(DaHeader {
                magic: 0,
                hw_code: parsed.hw_code,
                is_v6,
                all_in_one: true,
                old_loader: old_ldr,
                da_index: i,
                da_count: count_da,
                matched_hw_code: false,
                sw_version: parsed.sw_version,
                page_size: parsed.page_size,
                entry_region_index: parsed.entry_region_index,
                entry_region_count: parsed.entry_region_count,
                regions,
                warnings,
            });
        }
        return Err(Error::kind(
            "no valid DA configuration found in the AllInOne DA",
            ErrorKind::Invalid,
        ));
    }

    // Legacy DA format.
    let magic = u32::from_le_bytes(da_data[0..4].try_into().expect("len=4"));
    let hw_code = u16::from_le_bytes(da_data[4..6].try_into().expect("len=2"));
    if hw_code != target_hw_code {
        warnings.push(format!(
            "DA hw_code 0x{hw_code:04X} does not match target 0x{target_hw_code:04X}"
        ));
    }
    let entry_region_count = u16::from_le_bytes(da_data[16..18].try_into().expect("len=2"));
    let is_v6 = magic == DA_MAGIC_V6;
    let regions = parse_da_regions(da_data, 0x6C, entry_region_count)?;
    validate_regions(&regions, da_data.len(), &mut warnings)?;
    Ok(DaHeader {
        magic,
        hw_code,
        is_v6,
        all_in_one: false,
        old_loader: false,
        da_index: 0,
        da_count: 1,
        matched_hw_code: hw_code == target_hw_code,
        sw_version: 0,
        page_size: 0,
        entry_region_index: 0,
        entry_region_count,
        regions,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_entry(buf: &mut [u8], hw: u16, regions: &[(u32, u32, u32, u32)], old: bool) {
        buf[..2].copy_from_slice(&0x1000u16.to_le_bytes()); // magic
        buf[2..4].copy_from_slice(&hw.to_le_bytes());
        let (page_off, count_off, region_start) = if old { (8, 14, 16) } else { (12, 18, 20) };
        buf[page_off..page_off + 2].copy_from_slice(&0x200u16.to_le_bytes());
        buf[count_off..count_off + 2].copy_from_slice(&(regions.len() as u16).to_le_bytes());
        for (j, (off, len, addr, sig)) in regions.iter().enumerate() {
            let o = region_start + j * 20;
            buf[o..o + 4].copy_from_slice(&off.to_le_bytes());
            buf[o + 4..o + 8].copy_from_slice(&len.to_le_bytes());
            buf[o + 8..o + 12].copy_from_slice(&addr.to_le_bytes());
            buf[o + 16..o + 20].copy_from_slice(&sig.to_le_bytes());
        }
    }

    #[test]
    fn parses_allinone_and_selects_hw_code() {
        let mut data = vec![0u8; 0x14000];
        data[..15].copy_from_slice(b"MTK_AllInOne_DA");
        data[0x20..0x29].copy_from_slice(b"MTK_DA_v6");
        data[0x68..0x6C].copy_from_slice(&2u32.to_le_bytes());
        let entry_len = 0xDCusize;
        let e0 = &mut data[0x6C..0x6C + entry_len];
        put_entry(e0, 0x0707, &[], false);
        let e1 = &mut data[0x6C + entry_len..0x6C + 2 * entry_len];
        put_entry(e1, 0x6768, &[(0x800, 0x100, 0x200000, 0x20)], false);
        let h = parse_da_header(&data, 0x6768).unwrap();
        assert!(h.all_in_one, "all_in_one");
        assert!(h.is_v6, "is_v6");
        assert!(
            h.matched_hw_code,
            "matched hw={:04X} idx={} warnings={:?}",
            h.hw_code, h.da_index, h.warnings
        );
        assert_eq!(h.da_index, 1);
        assert_eq!(h.da_count, 2);
        assert_eq!(h.hw_code, 0x6768);
        assert_eq!(h.page_size, 0x200);
        assert_eq!(h.regions.len(), 1);
        assert_eq!(h.regions[0].buf_offset, 0x800);
        assert_eq!(h.regions[0].len, 0x100);
        assert_eq!(h.regions[0].start_addr, 0x200000);
        assert_eq!(h.regions[0].sig_len, 0x20);
        // mismatch falls back to first valid DA with warning
        let fb = parse_da_header(&data, 0x1234).unwrap();
        assert!(!fb.matched_hw_code);
        assert_eq!(fb.da_index, 0);
        assert!(!fb.warnings.is_empty());
        // region out of bounds -> Length error
        let e1 = &mut data[0x6C + entry_len..0x6C + 2 * entry_len];
        put_entry(e1, 0x6768, &[(0xFFFF_FF00, 0x100, 0, 0)], false);
        assert_eq!(
            parse_da_header(&data, 0x6768).unwrap_err().error_kind(),
            ErrorKind::Length
        );
    }

    #[test]
    fn parses_legacy_and_rejects_bad_limits() {
        let mut data = vec![0u8; 0x200];
        data[..4].copy_from_slice(&DA_MAGIC_V6.to_le_bytes());
        data[4..6].copy_from_slice(&0x0707u16.to_le_bytes());
        data[16..18].copy_from_slice(&1u16.to_le_bytes());
        data[0x6C..0x6C + 4].copy_from_slice(&0x80u32.to_le_bytes());
        data[0x6C + 4..0x6C + 8].copy_from_slice(&0x10u32.to_le_bytes());
        data[0x6C + 8..0x6C + 12].copy_from_slice(&0x4000_0000u32.to_le_bytes());
        let h = parse_da_header(&data, 0x0707).unwrap();
        assert!(!h.all_in_one && h.is_v6 && h.matched_hw_code);
        assert_eq!(h.regions.len(), 1);
        assert_eq!(h.regions[0].buf_offset, 0x80);
        assert_eq!(
            parse_da_header(&[0u8; 10], 1).unwrap_err().error_kind(),
            ErrorKind::Length
        );
        assert_eq!(
            parse_da_header(&vec![0u8; MAX_DA_SIZE + 1], 1)
                .unwrap_err()
                .error_kind(),
            ErrorKind::Length
        );
        // truncated region table
        let mut bad = data.clone();
        bad[16..18].copy_from_slice(&99u16.to_le_bytes());
        assert!(parse_da_header(&bad, 0x0707).is_err());
    }
}
