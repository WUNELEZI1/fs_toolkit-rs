//! MediaTek preloader fingerprint / metadata extraction.
//!
//! Extracts `MTK_BLOADER_INFO_vNN`, board name, build project/time strings and image name
//! from a preloader binary, and computes the full SHA-256 digest. Known ZPD one-to-one
//! fingerprint tables intentionally stay in mtkclient; this module only provides the
//! reusable parsing and digest.

use fs_toolkit_base::error::{Error, ErrorKind, Result};
use fs_toolkit_crypto::sha256;

/// Maximum accepted preloader image size.
pub const MAX_PRELOADER_SIZE: usize = 64 * 1024 * 1024;
/// Maximum number of `MMM\x01` container sections walked.
pub const MAX_PRELOADER_SECTIONS: usize = 64;

/// Best-effort parsed `MMM\x01` section header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreloaderSection {
    pub offset: usize,
    pub size: usize,
    /// First 8 payload bytes (ASCII tag such as `FILE_INFO` when printable).
    pub tag: String,
}

/// Extracted build metadata from a MediaTek preloader image.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PreloaderInfo {
    pub bloader_info: Option<String>,
    pub image_name: Option<String>,
    pub board: Option<String>,
    pub build_time: Option<String>,
    pub build_project: Option<String>,
    /// Full-image SHA-256 digest.
    pub sha256: [u8; 32],
    /// Best-effort `MMM\x01` section list.
    pub sections: Vec<PreloaderSection>,
}

impl PreloaderInfo {
    pub fn sha256_hex(&self) -> String {
        self.sha256.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Fingerprint payload suitable for caller-side tables/lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreloaderFingerprint {
    pub sha256: [u8; 32],
    pub bloader_info: Option<String>,
    pub image_name: Option<String>,
    pub board: Option<String>,
    pub project: Option<String>,
    pub build_time: Option<String>,
}

impl PreloaderFingerprint {
    pub fn sha256_hex(&self) -> String {
        self.sha256.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Whether the bytes look like a MediaTek preloader image.
pub fn looks_like(bytes: &[u8]) -> bool {
    bytes.starts_with(b"MMM\x01") || find_bytes(bytes, b"MTK_BLOADER_INFO_v").is_some()
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn cstr_at(data: &[u8], start: usize, max: usize) -> Option<String> {
    let end_limit = start.checked_add(max)?.min(data.len());
    let slice = data.get(start..end_limit)?;
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    if end == 0 {
        return None;
    }
    let s = String::from_utf8_lossy(&slice[..end]).trim().to_string();
    if s.is_empty() || !s.is_ascii() {
        None
    } else {
        Some(s)
    }
}

fn ascii_strings(data: &[u8], min: usize) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, &b) in data.iter().enumerate() {
        if (0x20..0x7f).contains(&b) {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take()
            && i - s >= min
        {
            out.push(std::str::from_utf8(&data[s..i]).unwrap_or(""));
        }
    }
    if let Some(s) = start
        && data.len() - s >= min
    {
        out.push(std::str::from_utf8(&data[s..]).unwrap_or(""));
    }
    out
}

fn is_build_time(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 15
        && b[8] == b'-'
        && b[..8].iter().all(|c| c.is_ascii_digit())
        && b[9..].iter().all(|c| c.is_ascii_digit())
        && (s.starts_with("20") || s.starts_with("19"))
}

fn extract_project(s: &str) -> Option<String> {
    let marker = "/workspace/";
    let start = s.find(marker)? + marker.len();
    let rest = &s[start..];
    let end = rest.find('/')?;
    let name = &rest[..end];
    if !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        Some(name.to_string())
    } else {
        None
    }
}

fn is_board_token(s: &str) -> bool {
    let s = s.trim();
    s.len() >= 8
        && s.len() <= 48
        && (s.starts_with("tb878")
            || s.starts_with("k69v")
            || s.starts_with("tb876")
            || s.starts_with("mt87"))
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && s.contains('_')
}

fn find_board_substr(s: &str) -> Option<&str> {
    for prefix in ["tb8788p1_64_", "tb8786p1_64_", "k69v1_64_", "tb8768p1_64_"] {
        if let Some(pos) = s.find(prefix) {
            let rest = &s[pos..];
            let end = rest
                .find(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'))
                .unwrap_or(rest.len());
            return Some(&rest[..end]);
        }
    }
    None
}

fn parse_sections(data: &[u8]) -> Vec<PreloaderSection> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while out.len() < MAX_PRELOADER_SECTIONS && off + 8 <= data.len() {
        if &data[off..off + 4] != b"MMM\x01" {
            break;
        }
        let size = u32::from_le_bytes(data[off + 4..off + 8].try_into().expect("len=4")) as usize;
        if size < 8 || off.checked_add(size).is_none_or(|e| e > data.len()) {
            break;
        }
        let payload = &data[off + 8..off + size];
        let tag_raw = &payload[..payload.len().min(8)];
        let tag = if !tag_raw.is_empty() && tag_raw.iter().all(|&b| b == 0 || b.is_ascii_graphic())
        {
            tag_raw
                .iter()
                .take_while(|&&b| b != 0)
                .map(|&b| b as char)
                .collect::<String>()
        } else {
            String::new()
        };
        out.push(PreloaderSection {
            offset: off,
            size,
            tag,
        });
        off += size;
    }
    out
}

/// Inspect a MediaTek preloader image and extract build metadata + SHA-256.
pub fn inspect(data: &[u8]) -> Result<PreloaderInfo> {
    if data.len() > MAX_PRELOADER_SIZE {
        return Err(Error::kind(
            format!("preloader too large: {} > {MAX_PRELOADER_SIZE}", data.len()),
            ErrorKind::Length,
        ));
    }
    if data.is_empty() {
        return Err(Error::kind("preloader image is empty", ErrorKind::Length));
    }
    if !looks_like(data) {
        return Err(Error::kind(
            "not a MediaTek preloader image (missing MMM\\x01 / MTK_BLOADER_INFO_v)",
            ErrorKind::BadMagic,
        ));
    }
    let mut info = PreloaderInfo {
        sha256: sha256::digest(data),
        sections: parse_sections(data),
        ..PreloaderInfo::default()
    };
    if let Some(pos) = find_bytes(data, b"MTK_BLOADER_INFO_v")
        && let Some(v) = cstr_at(data, pos, 32)
    {
        // The image name follows the NUL-padded info string.
        let mut p = pos + v.len();
        while data.get(p) == Some(&0) {
            p += 1;
        }
        info.bloader_info = Some(v);
        if let Some(name) = cstr_at(data, p, 64)
            && name.ends_with(".bin")
            && name.len() >= 8
        {
            info.image_name = Some(name);
        }
    }
    let scan_len = data.len().min(4 * 1024 * 1024);
    let strings = ascii_strings(&data[..scan_len], 6);
    for s in &strings {
        if info.build_time.is_none() && is_build_time(s) {
            info.build_time = Some((*s).to_string());
        }
        if info.build_project.is_none() {
            info.build_project = extract_project(s);
        }
        if info.board.is_none() && is_board_token(s) {
            info.board = Some((*s).to_string());
        }
        if info.build_time.is_some() && info.build_project.is_some() && info.board.is_some() {
            break;
        }
    }
    if info.board.is_none() {
        for s in &strings {
            if let Some(tok) = find_board_substr(s) {
                info.board = Some(tok.to_string());
                break;
            }
        }
    }
    if info.image_name.is_none() {
        for s in &strings {
            let base = s.rsplit('/').next().unwrap_or(s);
            if base.starts_with("preloader") && base.ends_with(".bin") && base.len() <= 80 {
                info.image_name = Some(base.to_string());
                break;
            }
        }
    }
    Ok(info)
}

/// Extract a comparable fingerprint from a preloader image (no model table lookup).
pub fn extract_fingerprint(data: &[u8]) -> Result<PreloaderFingerprint> {
    let info = inspect(data)?;
    Ok(PreloaderFingerprint {
        sha256: info.sha256,
        bloader_info: info.bloader_info,
        image_name: info.image_name,
        board: info.board,
        project: info.build_project,
        build_time: info.build_time,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_preloader() -> Vec<u8> {
        let mut d = b"MMM\x01\x38\x00\x00\x00FILE_INFO".to_vec();
        d.extend_from_slice(&[0u8; 48]);
        d.extend_from_slice(
            b"/home/homework/jenkins/workspace/Hera_release/zpd_mt8788_android12/vendor/preloader/platform/mt6768/src/core/main.c\0",
        );
        d.extend_from_slice(b"20251027-125300\0");
        d.extend_from_slice(b"k69v1_64_k419\0");
        d.extend_from_slice(b"MTK_BLOADER_INFO_v40\0");
        d.extend_from_slice(b"preloader_k69v1_64_k419.bin\0");
        d
    }

    #[test]
    fn extracts_metadata_and_sha256() {
        let data = fake_preloader();
        let info = inspect(&data).unwrap();
        assert_eq!(info.bloader_info.as_deref(), Some("MTK_BLOADER_INFO_v40"));
        assert_eq!(
            info.image_name.as_deref(),
            Some("preloader_k69v1_64_k419.bin")
        );
        assert_eq!(info.board.as_deref(), Some("k69v1_64_k419"));
        assert_eq!(info.build_time.as_deref(), Some("20251027-125300"));
        assert_eq!(info.build_project.as_deref(), Some("Hera_release"));
        assert_eq!(info.sha256, sha256::digest(&data));
        // MMM header size in fixture (0x38) is smaller than header+padding (56), so the first
        // section walk ends early; sections never panic on inconsistent data.
        assert!(info.sections.len() <= 1);
        let fp = extract_fingerprint(&data).unwrap();
        assert_eq!(fp.sha256, info.sha256);
        assert_eq!(fp.project.as_deref(), Some("Hera_release"));
    }

    #[test]
    fn magic_and_limits() {
        assert!(looks_like(&fake_preloader()));
        assert!(looks_like(b"xxxxMTK_BLOADER_INFO_v36xxxx"));
        assert!(!looks_like(b"ANDROID!"));
        assert_eq!(inspect(b"").unwrap_err().error_kind(), ErrorKind::Length);
        assert_eq!(
            inspect(b"ANDROID!xxxx").unwrap_err().error_kind(),
            ErrorKind::BadMagic
        );
        assert_eq!(
            inspect(&vec![0u8; MAX_PRELOADER_SIZE + 1])
                .unwrap_err()
                .error_kind(),
            ErrorKind::Length
        );
    }
}
