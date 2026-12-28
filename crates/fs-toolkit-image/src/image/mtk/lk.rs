//! MediaTek LK (Little Kernel) image header parsing and generic signature patching.
//!
//! - [`parse_header`] understands the `0x58881688` / `0x58891689` MTK image header chain
//!   (512-byte headers, `lk` payload, optional `cert2` partition, extended 64-bit sizes).
//! - [`LkRule`] + [`scan_rules`] + [`apply_patch`] implement the reusable "replace the first
//!   occurrence of each signature with Thumb `movs r0,#0; bx lr`" behavior; the project-specific
//!   default rule table stays in the caller.

use fs_toolkit_base::error::{Error, ErrorKind, Result};

/// Refuse to treat unexpectedly large files as LK images.
pub const MAX_LK_SIZE: usize = 32 * 1024 * 1024;
/// MTK image-header magic used by LK partition chains.
pub const MTK_HEADER_MAGIC: u32 = 0x5888_1688;
/// Extended MTK image-header magic (64-bit sizes/addresses, 512-byte header).
pub const MTK_EXT_HEADER_MAGIC: u32 = 0x5889_1689;
/// MTK image header size.
pub const MTK_IMAGE_HEADER_SIZE: usize = 512;
/// Three-instruction Thumb return: `movs r0, #0; bx lr`.
pub const LK_REPLACEMENT: [u8; 4] = [0x00, 0x20, 0x70, 0x47];
const MAX_CHAIN_PARTITIONS: usize = 32;

/// Validated MTK LK image header details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LkHeaderInfo {
    pub name: String,
    pub data_offset: usize,
    pub data_size: usize,
    pub load_addr: u64,
    pub extended: bool,
    pub has_cert2: bool,
}

/// A single byte-signature patch rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LkRule {
    pub category: String,
    pub needle: Vec<u8>,
    pub summary: String,
}

impl LkRule {
    pub fn new(
        category: impl Into<String>,
        needle: impl Into<Vec<u8>>,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            category: category.into(),
            needle: needle.into(),
            summary: summary.into(),
        }
    }
}

/// One signature hit from [`scan_rules`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LkMatch {
    pub rule_index: usize,
    pub category: String,
    pub summary: String,
    pub offset: usize,
}

/// Result of one rule during [`apply_patch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LkRuleOutcome {
    pub rule_index: usize,
    pub category: String,
    pub summary: String,
    /// Offset of the first match (None = not found, nothing written).
    pub offset: Option<usize>,
}

/// Result of patching an LK image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LkPatchResult {
    pub original: Vec<u8>,
    pub patched: Vec<u8>,
    pub outcomes: Vec<LkRuleOutcome>,
    pub header: Option<LkHeaderInfo>,
    pub warnings: Vec<String>,
}

impl LkPatchResult {
    pub fn applied_count(&self) -> usize {
        self.outcomes.iter().filter(|o| o.offset.is_some()).count()
    }
    pub fn changed(&self) -> bool {
        self.applied_count() > 0
    }
}

fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    data.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn cstr_name(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_string()
}

/// Parse the MTK `ImageHeader` chain when present.
///
/// Returns `Ok(None)` for raw LK dumps without the MTK header. A present but malformed/truncated
/// header chain is rejected so callers never patch a truncated image or scan certificates as code.
pub fn parse_header(input: &[u8]) -> Result<Option<LkHeaderInfo>> {
    if input.len() > MAX_LK_SIZE {
        return Err(Error::kind(
            format!("LK image too large: {} > {MAX_LK_SIZE}", input.len()),
            ErrorKind::Length,
        ));
    }
    if input.len() < 4 || read_u32(input, 0) != Some(MTK_HEADER_MAGIC) {
        return Ok(None);
    }
    if input.len() < MTK_IMAGE_HEADER_SIZE {
        return Err(Error::kind(
            "truncated MTK LK header (smaller than 512 bytes)",
            ErrorKind::Length,
        ));
    }
    let mut offset = 0usize;
    let mut first: Option<LkHeaderInfo> = None;
    let mut has_cert2 = false;
    let mut count = 0usize;
    while offset + MTK_IMAGE_HEADER_SIZE <= input.len() && count < MAX_CHAIN_PARTITIONS {
        if read_u32(input, offset) != Some(MTK_HEADER_MAGIC) {
            break;
        }
        let name = cstr_name(&input[offset + 8..offset + 40]);
        if name.is_empty() || !name.is_ascii() {
            return Err(Error::kind(
                format!("invalid MTK header name at offset 0x{offset:X}"),
                ErrorKind::Invalid,
            ));
        }
        let dsize_lo = u64::from(read_u32(input, offset + 4).unwrap_or(0));
        let extended = read_u32(input, offset + 48) == Some(MTK_EXT_HEADER_MAGIC);
        let (data_size, load_addr, hdr_size) = if extended {
            let dsize_hi = u64::from(read_u32(input, offset + 72).unwrap_or(0));
            let maddr = u64::from(read_u32(input, offset + 40).unwrap_or(0));
            let maddr_hi = u64::from(read_u32(input, offset + 76).unwrap_or(0));
            let hs = read_u32(input, offset + 52).unwrap_or(0) as usize;
            if !(MTK_IMAGE_HEADER_SIZE..=65536).contains(&hs) {
                return Err(Error::kind(
                    format!("invalid extended MTK header size: {hs}"),
                    ErrorKind::Length,
                ));
            }
            (dsize_lo | (dsize_hi << 32), maddr | (maddr_hi << 32), hs)
        } else {
            let maddr = u64::from(read_u32(input, offset + 40).unwrap_or(0));
            (dsize_lo, maddr, MTK_IMAGE_HEADER_SIZE)
        };
        let data_offset = offset
            .checked_add(hdr_size)
            .ok_or_else(|| Error::kind("MTK header offset overflow", ErrorKind::Length))?;
        let size = usize::try_from(data_size).map_err(|_| {
            Error::kind("MTK partition data size overflows usize", ErrorKind::Length)
        })?;
        let end = data_offset
            .checked_add(size)
            .ok_or_else(|| Error::kind("MTK partition end offset overflow", ErrorKind::Length))?;
        if end > input.len() {
            return Err(Error::kind(
                format!(
                    "MTK partition '{name}' declares {size} bytes at 0x{data_offset:X}, beyond image size {}",
                    input.len()
                ),
                ErrorKind::Length,
            ));
        }
        if name.starts_with("cert2") {
            has_cert2 = true;
        }
        if count == 0 {
            if !name.eq_ignore_ascii_case("lk") {
                return Err(Error::kind(
                    format!("first MTK partition is '{name}', expected 'lk'"),
                    ErrorKind::BadMagic,
                ));
            }
            first = Some(LkHeaderInfo {
                name: name.clone(),
                data_offset,
                data_size: size,
                load_addr,
                extended,
                has_cert2: false,
            });
        }
        let align = if extended {
            read_u32(input, offset + 68).unwrap_or(8).clamp(1, 4096) as usize
        } else {
            8
        };
        let next = if end.is_multiple_of(align) {
            end
        } else {
            end + (align - end % align)
        };
        count += 1;
        if extended && read_u32(input, offset + 64) == Some(1) {
            break;
        }
        if next <= offset || next > input.len() {
            break;
        }
        offset = next;
    }
    let mut info = first.ok_or_else(|| {
        Error::kind(
            "MTK header present but no lk partition found",
            ErrorKind::Invalid,
        )
    })?;
    info.has_cert2 = has_cert2;
    Ok(Some(info))
}

fn find_first(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Scan `data` for the first occurrence of every rule signature.
pub fn scan_rules(data: &[u8], rules: &[LkRule]) -> Vec<LkMatch> {
    let mut out = Vec::new();
    for (i, rule) in rules.iter().enumerate() {
        if let Some(offset) = find_first(data, &rule.needle) {
            out.push(LkMatch {
                rule_index: i,
                category: rule.category.clone(),
                summary: rule.summary.clone(),
                offset,
            });
        }
    }
    out
}

/// Apply patch rules: only the **first** occurrence of each matched rule is overwritten with
/// [`LK_REPLACEMENT`]; unmatched rules write nothing and produce a warning.
///
/// `matched_only = true` restricts the search to the `lk` payload identified by the MTK header
/// and refuses raw files without a header (no changes, warning). `matched_only = false` allows
/// raw-mode scanning of the whole file when no MTK header is present.
pub fn apply_patch(data: &[u8], rules: &[LkRule], matched_only: bool) -> Result<LkPatchResult> {
    if data.is_empty() {
        return Err(Error::kind("LK image is empty", ErrorKind::Length));
    }
    if data.len() > MAX_LK_SIZE {
        return Err(Error::kind(
            format!("LK image too large: {} > {MAX_LK_SIZE}", data.len()),
            ErrorKind::Length,
        ));
    }
    let header = parse_header(data)?;
    let mut warnings = Vec::new();
    let (scan_start, scan_end) = match &header {
        Some(h) => (h.data_offset, h.data_offset + h.data_size),
        None => {
            if matched_only {
                warnings.push(
                    "no MTK LK header (0x58881688) at offset 0; matched_only set, no bytes changed"
                        .into(),
                );
                return Ok(LkPatchResult {
                    original: data.to_vec(),
                    patched: data.to_vec(),
                    outcomes: rules
                        .iter()
                        .enumerate()
                        .map(|(i, r)| LkRuleOutcome {
                            rule_index: i,
                            category: r.category.clone(),
                            summary: r.summary.clone(),
                            offset: None,
                        })
                        .collect(),
                    header: None,
                    warnings,
                });
            }
            warnings
                .push("no MTK LK header at offset 0; scanning the whole file in raw mode".into());
            (0, data.len())
        }
    };
    if scan_end > data.len() || scan_start > scan_end {
        return Err(Error::kind(
            "LK header payload range invalid",
            ErrorKind::Length,
        ));
    }
    let mut patched = data.to_vec();
    let mut outcomes = Vec::with_capacity(rules.len());
    for (i, rule) in rules.iter().enumerate() {
        if rule.needle.len() < LK_REPLACEMENT.len() {
            return Err(Error::kind(
                format!(
                    "rule {} ({}) signature shorter than {} bytes",
                    i,
                    rule.category,
                    LK_REPLACEMENT.len()
                ),
                ErrorKind::Invalid,
            ));
        }
        let offset =
            find_first(&data[scan_start..scan_end], &rule.needle).map(|off| off + scan_start);
        if let Some(off) = offset {
            patched[off..off + LK_REPLACEMENT.len()].copy_from_slice(&LK_REPLACEMENT);
        } else {
            warnings.push(format!(
                "rule {} ({}) did not match; nothing written",
                i, rule.category
            ));
        }
        outcomes.push(LkRuleOutcome {
            rule_index: i,
            category: rule.category.clone(),
            summary: rule.summary.clone(),
            offset,
        });
    }
    if header.as_ref().is_some_and(|h| h.has_cert2) {
        warnings.push(
            "LK image carries cert2; byte patches invalidate cert2 (SBC-enforcing devices may need cert bypass)"
                .into(),
        );
    }
    Ok(LkPatchResult {
        original: data.to_vec(),
        patched,
        outcomes,
        header,
        warnings,
    })
}

/// Verify that a patch result changed only the matched first-occurrence prefixes and matches
/// a fresh replay over `result.original`.
pub fn verify_patch(result: &LkPatchResult, rules: &[LkRule]) -> Result<()> {
    if result.outcomes.len() != rules.len() {
        return Err(Error::msg(
            "LK patch outcome count does not match rule table",
        ));
    }
    let mut expected = result.original.clone();
    for (outcome, rule) in result.outcomes.iter().zip(rules) {
        let Some(off) = outcome.offset else { continue };
        if off + rule.needle.len() > result.original.len()
            || &result.original[off..off + rule.needle.len()] != rule.needle.as_slice()
            || off + LK_REPLACEMENT.len() > result.patched.len()
            || result.patched[off..off + LK_REPLACEMENT.len()] != LK_REPLACEMENT
        {
            return Err(Error::msg(format!(
                "LK patch verification failed for {} at 0x{off:X}",
                rule.category
            )));
        }
        expected[off..off + LK_REPLACEMENT.len()].copy_from_slice(&LK_REPLACEMENT);
    }
    if expected != result.patched {
        return Err(Error::msg(
            "LK patch changed bytes outside matched signatures",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULE_A: &[u8] = &[0x30, 0xb5, 0x83, 0xb0, 0x02, 0xab, 0x00, 0x22];
    const RULE_B: &[u8] = &[0xf0, 0xb5, 0x00, 0x24, 0x89, 0xb0];

    fn rules() -> Vec<LkRule> {
        vec![
            LkRule::new("dm_verity", RULE_A, "skip dm-verity warning"),
            LkRule::new("red_state", RULE_B, "skip red-state warning"),
        ]
    }

    fn push_header(out: &mut Vec<u8>, name: &str, data: &[u8], ext: bool) {
        let mut hdr = vec![0u8; MTK_IMAGE_HEADER_SIZE];
        hdr[0..4].copy_from_slice(&MTK_HEADER_MAGIC.to_le_bytes());
        hdr[4..8].copy_from_slice(&(data.len() as u32).to_le_bytes());
        hdr[8..8 + name.len()].copy_from_slice(name.as_bytes());
        hdr[40..44].copy_from_slice(&0x4C40_0000u32.to_le_bytes());
        if ext {
            hdr[48..52].copy_from_slice(&MTK_EXT_HEADER_MAGIC.to_le_bytes());
            hdr[52..56].copy_from_slice(&(MTK_IMAGE_HEADER_SIZE as u32).to_le_bytes());
            hdr[68..72].copy_from_slice(&8u32.to_le_bytes());
        }
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        while !out.len().is_multiple_of(8) {
            out.push(0);
        }
    }

    #[test]
    fn parses_chain_and_limits_scan_to_lk_payload() {
        let mut lk_data = vec![0xAAu8; 128];
        lk_data[32..32 + RULE_A.len()].copy_from_slice(RULE_A);
        lk_data[80..80 + RULE_A.len()].copy_from_slice(RULE_A);
        let mut img = Vec::new();
        push_header(&mut img, "lk", &lk_data, false);
        let mut cert = vec![0x55u8; 64];
        cert[8..8 + RULE_B.len()].copy_from_slice(RULE_B);
        push_header(&mut img, "cert2", &cert, false);

        let h = parse_header(&img).unwrap().unwrap();
        assert_eq!(h.name, "lk");
        assert_eq!(h.data_offset, MTK_IMAGE_HEADER_SIZE);
        assert_eq!(h.data_size, lk_data.len());
        assert!(h.has_cert2);
        assert_eq!(h.load_addr, 0x4C40_0000);

        let res = apply_patch(&img, &rules(), false).unwrap();
        assert_eq!(res.outcomes[0].offset, Some(MTK_IMAGE_HEADER_SIZE + 32));
        assert_eq!(res.outcomes[1].offset, None);
        // first occurrence replaced only; second occurrence untouched
        assert_eq!(
            &res.patched[MTK_IMAGE_HEADER_SIZE + 32..MTK_IMAGE_HEADER_SIZE + 36],
            &LK_REPLACEMENT
        );
        assert_eq!(
            &res.patched[MTK_IMAGE_HEADER_SIZE + 80..MTK_IMAGE_HEADER_SIZE + 80 + RULE_A.len()],
            RULE_A
        );
        assert_eq!(res.outcomes[1].offset, None);
        assert!(res.warnings.iter().any(|w| w.contains("did not match")));
        assert!(res.warnings.iter().any(|w| w.contains("cert2")));
        verify_patch(&res, &rules()).unwrap();
        // scan_rules sees both first occurrences in whole file (including cert2)
        let matches = scan_rules(&img, &rules());
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].offset, MTK_IMAGE_HEADER_SIZE + 32);
        assert_eq!(matches[1].category, "red_state");
    }

    #[test]
    fn extended_header_raw_mode_and_rejections() {
        let mut data = vec![0x11u8; 96];
        data[10..10 + RULE_A.len()].copy_from_slice(RULE_A);
        let mut img = Vec::new();
        push_header(&mut img, "lk", &data, true);
        let h = parse_header(&img).unwrap().unwrap();
        assert!(h.extended);
        // matched_only refuses raw images (no header)
        let res = apply_patch(&data, &rules(), true).unwrap();
        assert!(!res.changed());
        assert!(res.warnings.iter().any(|w| w.contains("matched_only")));
        // raw mode patches whole file
        let res = apply_patch(&data, &rules(), false).unwrap();
        assert_eq!(res.outcomes[0].offset, Some(10));
        assert!(res.changed());
        verify_patch(&res, &rules()).unwrap();

        // rejections
        assert!(apply_patch(&[], &rules(), false).is_err());
        let mut truncated = vec![0u8; MTK_IMAGE_HEADER_SIZE + 16];
        truncated[0..4].copy_from_slice(&MTK_HEADER_MAGIC.to_le_bytes());
        truncated[4..8].copy_from_slice(&1000u32.to_le_bytes());
        truncated[8..10].copy_from_slice(b"lk");
        assert!(apply_patch(&truncated, &rules(), false).is_err());
        let mut wrong = Vec::new();
        push_header(&mut wrong, "dtbo", &[0xAA; 64], false);
        assert_eq!(
            parse_header(&wrong).unwrap_err().error_kind(),
            ErrorKind::BadMagic
        );
        // rules shorter than 4 bytes rejected
        let bad_rules = vec![LkRule::new("x", vec![1, 2], "bad")];
        assert!(apply_patch(&img, &bad_rules, false).is_err());
    }
}
