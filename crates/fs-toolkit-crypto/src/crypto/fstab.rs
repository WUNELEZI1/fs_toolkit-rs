//! Android `fstab.*` parsing and encryption triage.
//!
//! Classifies `fileencryption=` (FBE), `metadata_encryption=` (dm-default-key) and legacy
//! `forceencrypt=` options. Malformed lines and unknown tokens are recorded as warnings instead
//! of aborting the whole table. Classification only — no key is derived here.

use fs_toolkit_base::error::{Error, ErrorKind, Result};

/// Hard cap on a single fstab file.
pub const MAX_FSTAB_BYTES: usize = 512 * 1024;
/// Hard cap on the number of fstab entries exposed.
pub const MAX_FSTAB_ENTRIES: usize = 4096;

/// FBE policy details extracted from a `fileencryption=` option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FbeInfo {
    /// Raw option value, preserved verbatim.
    pub raw: String,
    /// Contents cipher, e.g. `aes-256-xts` or `adiantum`.
    pub contents_cipher: Option<String>,
    /// Filename cipher, e.g. `aes-256-cts`.
    pub filename_cipher: Option<String>,
    /// Policy version: 1 or 2 when explicitly tagged (`v1` / `v2`).
    pub version: Option<u8>,
    /// True when `inlinecrypt` / `inlinecrypt_optimized` / `ice` is requested.
    pub inlinecrypt: bool,
    /// Key directory override (`keydirectory=...` fstab option, if present).
    pub keydirectory: Option<String>,
    /// Unknown colon-separated tokens preserved for diagnostics.
    pub unknown_tokens: Vec<String>,
}

/// Metadata-encryption (dm-default-key) details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataEncryptionInfo {
    pub raw: String,
    /// `wrappedkey` — the key is wrapped by Keymaster/KeyMint.
    pub wrapped_key: bool,
    /// `ice` — inline crypto engine path.
    pub ice: bool,
}

/// One parsed fstab line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FstabEntry {
    pub source: String,
    pub mount_point: String,
    pub fs_type: String,
    pub options: String,
    pub fbe: Option<FbeInfo>,
    pub metadata_encryption: Option<MetadataEncryptionInfo>,
    pub forceencrypt: Option<String>,
}

/// Aggregated triage across all parsed fstab entries.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Triage {
    pub entries: Vec<FstabEntry>,
    pub has_fbe: bool,
    pub has_metadata_encryption: bool,
    pub has_inlinecrypt: bool,
    pub has_legacy_forceencrypt: bool,
    /// Non-fatal parse issues (malformed lines, unknown mode tokens, ...).
    pub warnings: Vec<String>,
}

fn parse_fbe(raw: &str) -> FbeInfo {
    let lower = raw.to_ascii_lowercase();
    let mut contents = None;
    let mut filename = None;
    let mut unknown = Vec::new();
    for token in lower.split(':') {
        let t = token.trim();
        if t.is_empty() {
            continue;
        }
        if t.contains("xts") || t.contains("adiantum") || t.contains("hctr2") || t.contains("cbc") {
            contents = Some(t.to_string());
        } else if t.contains("cts") {
            filename = Some(t.to_string());
        } else if t == "v1"
            || t == "v2"
            || t.contains("inlinecrypt")
            || t.contains("ice")
            || t.contains("wrappedkey")
        {
            // flags / policy version tokens
        } else {
            unknown.push(t.to_string());
        }
    }
    let version = if lower.contains("v2") {
        Some(2)
    } else if lower.contains("v1") {
        Some(1)
    } else {
        None
    };
    let inlinecrypt = lower.contains("inlinecrypt") || lower.contains("ice");
    FbeInfo {
        raw: raw.to_string(),
        contents_cipher: contents,
        filename_cipher: filename,
        version,
        inlinecrypt,
        keydirectory: None,
        unknown_tokens: unknown,
    }
}

fn parse_metadata_encryption(raw: &str) -> MetadataEncryptionInfo {
    let lower = raw.to_ascii_lowercase();
    MetadataEncryptionInfo {
        raw: raw.to_string(),
        wrapped_key: lower.contains("wrappedkey"),
        ice: lower.contains("ice"),
    }
}

fn option_value<'a>(options: &'a str, key: &str) -> Option<&'a str> {
    for part in options.split(',') {
        let p = part.trim();
        if let Some(rest) = p.strip_prefix(key)
            && let Some(value) = rest.strip_prefix('=')
        {
            return Some(value);
        }
    }
    None
}

/// Parse a raw fstab file into a [`Triage`] report.
pub fn parse_fstab(data: &[u8]) -> Result<Triage> {
    if data.len() > MAX_FSTAB_BYTES {
        return Err(Error::kind(
            format!("fstab too large: {} > {MAX_FSTAB_BYTES}", data.len()),
            ErrorKind::Length,
        ));
    }
    let text = std::str::from_utf8(data)
        .map_err(|e| Error::kind(format!("fstab is not valid UTF-8: {e}"), ErrorKind::Invalid))?;
    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    for (lineno, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if entries.len() >= MAX_FSTAB_ENTRIES {
            return Err(Error::kind(
                format!("fstab exceeds {MAX_FSTAB_ENTRIES} entries"),
                ErrorKind::Length,
            ));
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            warnings.push(format!(
                "line {}: expected at least 4 fields, got {}",
                lineno + 1,
                fields.len()
            ));
            continue;
        }
        let (source, mount_point, fs_type, options) = (fields[0], fields[1], fields[2], fields[3]);
        if fields.len() > 6 {
            warnings.push(format!(
                "line {}: unexpected trailing fields ignored",
                lineno + 1
            ));
        }
        let keydirectory = option_value(options, "keydirectory").map(str::to_string);
        let mut fbe = option_value(options, "fileencryption").map(parse_fbe);
        if let Some(f) = fbe.as_mut() {
            if f.keydirectory.is_none() {
                f.keydirectory = keydirectory.clone();
            }
            if !f.unknown_tokens.is_empty() {
                warnings.push(format!(
                    "line {}: unknown fileencryption tokens: {}",
                    lineno + 1,
                    f.unknown_tokens.join(",")
                ));
            }
        }
        let metadata_encryption =
            option_value(options, "metadata_encryption").map(parse_metadata_encryption);
        let forceencrypt = option_value(options, "forceencrypt").map(str::to_string);
        entries.push(FstabEntry {
            source: source.to_string(),
            mount_point: mount_point.to_string(),
            fs_type: fs_type.to_string(),
            options: options.to_string(),
            fbe,
            metadata_encryption,
            forceencrypt,
        });
    }
    let has_fbe = entries.iter().any(|e| e.fbe.is_some());
    let has_metadata_encryption = entries.iter().any(|e| e.metadata_encryption.is_some());
    let has_inlinecrypt = entries.iter().any(|e| {
        e.fbe.as_ref().is_some_and(|f| f.inlinecrypt)
            || e.metadata_encryption.as_ref().is_some_and(|m| m.ice)
    });
    let has_legacy_forceencrypt = entries.iter().any(|e| e.forceencrypt.is_some());
    Ok(Triage {
        entries,
        has_fbe,
        has_metadata_encryption,
        has_inlinecrypt,
        has_legacy_forceencrypt,
        warnings,
    })
}

/// Find a file whose basename is `fstab` / `fstab.*` in `(name, data)` pairs and parse it.
///
/// This enables callers with decoded ramdisk entries (e.g. cpio) to reuse the fstab triage
/// without making the crypto crate depend on the archive crate.
pub fn triage_from_files(files: &[(String, Vec<u8>)]) -> Result<Option<Triage>> {
    for (name, data) in files {
        let base = name.rsplit('/').next().unwrap_or(name);
        if base == "fstab" || base.starts_with("fstab.") {
            return Ok(Some(parse_fstab(data)?));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fbe_and_metadata_encryption() {
        let fstab = b"\n# comment\n/dev/block/by-name/userdata /data f2fs rw,lazytime,fileencryption=aes-256-xts:aes-256-cts:v2+inlinecrypt_optimized,wrappedkey,keydirectory=/metadata/vold/metadata_encryption wait,check\n/dev/block/by-name/metadata /metadata ext4 ro,metadata_encryption=aes-256-xts:wrappedkey wait\n/dev/block/by-name/cache /cache ext4 rw,forceencrypt=footer wait\n";
        let t = parse_fstab(fstab).unwrap();
        assert_eq!(t.entries.len(), 3);
        assert!(
            t.has_fbe
                && t.has_metadata_encryption
                && t.has_inlinecrypt
                && t.has_legacy_forceencrypt
        );
        let fbe = t.entries[0].fbe.as_ref().unwrap();
        assert_eq!(fbe.contents_cipher.as_deref(), Some("aes-256-xts"));
        assert_eq!(fbe.filename_cipher.as_deref(), Some("aes-256-cts"));
        assert_eq!(fbe.version, Some(2));
        assert!(fbe.inlinecrypt);
        assert_eq!(
            fbe.keydirectory.as_deref(),
            Some("/metadata/vold/metadata_encryption")
        );
        assert!(fbe.unknown_tokens.is_empty());
        let me = t.entries[1].metadata_encryption.as_ref().unwrap();
        assert!(me.wrapped_key);
        assert_eq!(t.entries[2].forceencrypt.as_deref(), Some("footer"));
    }

    #[test]
    fn malformed_lines_and_unknown_tokens_warn_not_abort() {
        let t = parse_fstab(
            b"only three fields\n/dev/a /b ext4 fileencryption=aes-256-xts:weirdtoken\n",
        )
        .unwrap();
        assert_eq!(t.entries.len(), 1);
        assert_eq!(t.warnings.len(), 2);
        assert!(t.warnings[0].contains("line 1"));
        assert!(t.warnings[1].contains("weirdtoken"));
        assert!(parse_fstab(&vec![0u8; MAX_FSTAB_BYTES + 1]).is_err());
        assert!(parse_fstab(&[0xFF, 0xFE]).is_err());
        let files = vec![(
            "etc/fstab.qcom".to_string(),
            b"/dev/x /data f2fs fileencryption=aes-256-xts:v2".to_vec(),
        )];
        assert!(triage_from_files(&files).unwrap().is_some());
    }
}
