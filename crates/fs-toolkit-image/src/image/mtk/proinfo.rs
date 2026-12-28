//! MTK `proinfo` partition parser.
//!
//! Two strategies, matching mtkclient-rs:
//! 1. If the buffer starts with ASCII `PROINFO`, parse `version(u32) + count(u32)` followed by
//!    `{ name[32], offset(u32), length(u32) }` block records.
//! 2. Otherwise scan heuristically for printable 32-byte names followed by plausible
//!    offset/length pairs. Heuristic hits are kept in a separate `scan` field and never mixed
//!    into the deterministic `blocks` table.

use fs_toolkit_base::error::{Error, ErrorKind, Result};

/// Maximum accepted proinfo partition size.
pub const MAX_PROINFO_SIZE: usize = 4 * 1024 * 1024;
/// Maximum deterministic block records accepted from the `PROINFO` header.
pub const MAX_PROINFO_ENTRIES: usize = 128;
/// Maximum heuristic scan hits retained.
pub const MAX_PROINFO_SCAN_HITS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProInfoBlock {
    pub name: String,
    pub offset: u32,
    pub length: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProInfo {
    pub magic: Option<String>,
    pub version: Option<u32>,
    /// Deterministic records from the `PROINFO` header (empty when no magic).
    pub blocks: Vec<ProInfoBlock>,
    /// Heuristic candidates (only filled when no `PROINFO` magic is present).
    pub scan: Vec<ProInfoBlock>,
}

/// Parse a proinfo image.
pub fn parse(buf: &[u8]) -> Result<ProInfo> {
    if buf.len() > MAX_PROINFO_SIZE {
        return Err(Error::kind(
            format!("proinfo too large: {} > {MAX_PROINFO_SIZE}", buf.len()),
            ErrorKind::Length,
        ));
    }
    let mut info = ProInfo {
        magic: None,
        version: None,
        blocks: Vec::new(),
        scan: Vec::new(),
    };
    if buf.len() >= 16 && &buf[0..7] == b"PROINFO" {
        info.magic = Some("PROINFO".into());
        info.version = Some(u32::from_le_bytes(buf[8..12].try_into().expect("len=4")));
        let count = u32::from_le_bytes(buf[12..16].try_into().expect("len=4")) as usize;
        let mut p = 16usize;
        for _ in 0..count.min(MAX_PROINFO_ENTRIES) {
            if p + 40 > buf.len() {
                break;
            }
            let raw_name = &buf[p..p + 32];
            let nlen = raw_name.iter().position(|&b| b == 0).unwrap_or(32);
            let name = String::from_utf8_lossy(&raw_name[..nlen]).to_string();
            let offset = u32::from_le_bytes(buf[p + 32..p + 36].try_into().expect("len=4"));
            let length = u32::from_le_bytes(buf[p + 36..p + 40].try_into().expect("len=4"));
            if offset as usize <= buf.len() && length < 0x1_0000 && length > 0 {
                info.blocks.push(ProInfoBlock {
                    name,
                    offset,
                    length,
                });
            }
            p += 40;
        }
    } else {
        let mut p = 0usize;
        while p + 40 <= buf.len() && info.scan.len() < MAX_PROINFO_SCAN_HITS {
            let nb = &buf[p..p + 32];
            let printable = nb
                .iter()
                .all(|&b| b == 0 || b.is_ascii_graphic() || b == b' ')
                && !nb.iter().all(|&b| b == 0);
            if printable {
                let offset = u32::from_le_bytes(buf[p + 32..p + 36].try_into().expect("len=4"));
                let length = u32::from_le_bytes(buf[p + 36..p + 40].try_into().expect("len=4"));
                if offset.is_multiple_of(4)
                    && offset as usize <= buf.len()
                    && length < 0x4000
                    && length > 0
                    && offset != 0
                {
                    let nlen = nb.iter().position(|&b| b == 0).unwrap_or(32);
                    info.scan.push(ProInfoBlock {
                        name: String::from_utf8_lossy(&nb[..nlen]).to_string(),
                        offset,
                        length,
                    });
                }
            }
            p += 4;
        }
    }
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(name: &str, offset: u32, length: u32) -> [u8; 40] {
        let mut b = [0u8; 40];
        b[..name.len()].copy_from_slice(name.as_bytes());
        b[32..36].copy_from_slice(&offset.to_le_bytes());
        b[36..40].copy_from_slice(&length.to_le_bytes());
        b
    }

    #[test]
    fn parses_magic_table() {
        let mut data = vec![0u8; 16];
        data[..7].copy_from_slice(b"PROINFO");
        data[8..12].copy_from_slice(&3u32.to_le_bytes());
        data[12..16].copy_from_slice(&2u32.to_le_bytes());
        data.extend_from_slice(&block("proinfo", 0, 64));
        data.extend_from_slice(&block("md1img", 64, 1024));
        let info = parse(&data).unwrap();
        assert_eq!(info.magic.as_deref(), Some("PROINFO"));
        assert_eq!(info.version, Some(3));
        assert_eq!(info.blocks.len(), 2);
        assert_eq!(info.blocks[0].name, "proinfo");
        assert_eq!(info.blocks[1].length, 1024);
        assert_eq!(info.blocks[1].offset, 64);
        assert!(info.scan.is_empty());
    }

    #[test]
    fn heuristic_scan_is_separate_and_bounded() {
        let mut data = vec![0u8; 16];
        data.extend_from_slice(&block("preloader", 0x20, 0x18));
        let info = parse(&data).unwrap();
        assert!(info.blocks.is_empty());
        assert_eq!(info.scan.len(), 1);
        assert_eq!(info.scan[0].name, "preloader");
        assert_eq!(info.scan[0].offset, 0x20);
        // oversized and truncated inputs never panic
        assert_eq!(
            parse(&vec![0u8; MAX_PROINFO_SIZE + 1])
                .unwrap_err()
                .error_kind(),
            ErrorKind::Length
        );
        let mut trunc = vec![0u8; 16];
        trunc[..7].copy_from_slice(b"PROINFO");
        trunc[12..16].copy_from_slice(&99u32.to_le_bytes());
        assert!(parse(&trunc).unwrap().blocks.is_empty());
    }
}
