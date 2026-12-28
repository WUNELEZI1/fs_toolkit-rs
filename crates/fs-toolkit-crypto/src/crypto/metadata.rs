//! Android metadata-encryption key directory parsing (`/metadata/vold/metadata_encryption/key/`).
//!
//! Files:
//! - `encrypted_key`: `nonce[12] || AES-256-GCM ciphertext || tag[16]`; plaintext is the 64-byte
//!   dm-crypt AES-256-XTS key.
//! - `keymaster_key_blob`: AOSP Keymaster blob (magic `pKMblob\0`) wrapping the KEK.
//! - `secdiscardable`: random seed used to derive the Keymaster AppID.
//! - `stretching`: `nopassword` or a stretched-password blob.
//! - `version`: optional single-byte format version.
//!
//! This module is **structural triage only**: it validates file shapes and reports what an
//! unwrap would require. It never derives, unwraps, fabricates or prints key material; the KEK
//! lives in the caller's TEE/KeyMint backend.

use std::path::Path;

use fs_toolkit_base::error::{Error, ErrorKind, Result};

/// AOSP Keymaster KeyBlob magic: ASCII `pKMblob\0`.
pub const KM_BLOB_MAGIC: &[u8; 8] = b"pKMblob\0";
/// GCM nonce length prepended to `encrypted_key`.
pub const GCM_NONCE_LEN: usize = 12;
/// GCM authentication tag length appended to `encrypted_key`.
pub const GCM_TAG_LEN: usize = 16;
/// Plaintext dm-crypt XTS key = two AES-256 keys = 64 bytes.
pub const XTS_PLAINTEXT_LEN: usize = 64;
/// Largest accepted `encrypted_key` (nonce + generous ciphertext + tag).
pub const MAX_ENCRYPTED_KEY: usize = 4096;
/// Largest accepted Keymaster blob.
pub const MAX_KM_BLOB: usize = 64 * 1024;
/// Largest accepted secdiscardable seed.
pub const MAX_SECDISCARDABLE: usize = 1024 * 1024;

/// Result of parsing `encrypted_key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedKeyInfo {
    pub nonce: [u8; GCM_NONCE_LEN],
    pub ciphertext_len: usize,
    /// Whether the ciphertext length matches the expected 64-byte XTS key + tag.
    pub looks_like_xts_key: bool,
}

/// Result of parsing `keymaster_key_blob`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KmBlobInfo {
    pub version: u16,
    pub blob_len: usize,
    /// True when the standard AOSP `pKMblob\0` magic is present.
    pub standard_magic: bool,
}

/// Password-stretching mode inferred from the `stretching` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StretchMode {
    NoPassword,
    Stretched,
    Unknown,
}

/// Complete triage of one metadata key directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataKeyInfo {
    pub encrypted_key: EncryptedKeyInfo,
    pub km_blob: KmBlobInfo,
    pub secdiscardable_len: usize,
    pub stretch_mode: StretchMode,
    pub format_version: Option<u8>,
    /// All structural checks passed and the layout looks like stock AOSP.
    pub structurally_valid: bool,
}

/// Parse the `encrypted_key` file: 12-byte nonce + ciphertext + 16-byte tag.
pub fn parse_encrypted_key(data: &[u8]) -> Result<EncryptedKeyInfo> {
    if data.len() > MAX_ENCRYPTED_KEY {
        return Err(Error::kind(
            format!(
                "encrypted_key too large: {} > {MAX_ENCRYPTED_KEY}",
                data.len()
            ),
            ErrorKind::Length,
        ));
    }
    let min = GCM_NONCE_LEN + 16 + GCM_TAG_LEN;
    if data.len() < min {
        return Err(Error::kind(
            format!("encrypted_key too short: {} < {min}", data.len()),
            ErrorKind::Length,
        ));
    }
    let mut nonce = [0u8; GCM_NONCE_LEN];
    nonce.copy_from_slice(&data[..GCM_NONCE_LEN]);
    let ciphertext_len = data.len() - GCM_NONCE_LEN - GCM_TAG_LEN;
    Ok(EncryptedKeyInfo {
        nonce,
        ciphertext_len,
        looks_like_xts_key: ciphertext_len == XTS_PLAINTEXT_LEN,
    })
}

/// Parse the AOSP Keymaster KeyBlob header.
pub fn parse_keymaster_blob(data: &[u8]) -> Result<KmBlobInfo> {
    if data.len() > MAX_KM_BLOB {
        return Err(Error::kind(
            format!(
                "keymaster_key_blob too large: {} > {MAX_KM_BLOB}",
                data.len()
            ),
            ErrorKind::Length,
        ));
    }
    if data.len() < KM_BLOB_MAGIC.len() + 2 {
        return Err(Error::kind(
            format!("keymaster_key_blob too short: {} < 10", data.len()),
            ErrorKind::Length,
        ));
    }
    let standard_magic = &data[..8] == KM_BLOB_MAGIC;
    let version = if standard_magic {
        u16::from_le_bytes([data[8], data[9]])
    } else {
        0
    };
    Ok(KmBlobInfo {
        version,
        blob_len: data.len(),
        standard_magic,
    })
}

/// Classify the `stretching` file content.
pub fn parse_stretching(data: &[u8]) -> StretchMode {
    if data == b"nopassword" {
        StretchMode::NoPassword
    } else if data.is_empty() {
        StretchMode::Unknown
    } else {
        StretchMode::Stretched
    }
}

/// Triage a whole metadata key directory from individual file contents.
pub fn analyze_metadata_keys(
    encrypted_key: &[u8],
    km_blob: &[u8],
    secdiscardable: &[u8],
    stretching: &[u8],
    version: Option<u8>,
) -> Result<MetadataKeyInfo> {
    if secdiscardable.len() > MAX_SECDISCARDABLE {
        return Err(Error::kind(
            format!(
                "secdiscardable too large: {} > {MAX_SECDISCARDABLE}",
                secdiscardable.len()
            ),
            ErrorKind::Length,
        ));
    }
    let ek = parse_encrypted_key(encrypted_key)?;
    let km = parse_keymaster_blob(km_blob)?;
    let stretch = parse_stretching(stretching);
    let structurally_valid = km.standard_magic && ek.looks_like_xts_key;
    Ok(MetadataKeyInfo {
        encrypted_key: ek,
        km_blob: km,
        secdiscardable_len: secdiscardable.len(),
        stretch_mode: stretch,
        format_version: version,
        structurally_valid,
    })
}

fn read_limited(path: &Path, max: usize) -> Result<Vec<u8>> {
    let meta = std::fs::metadata(path)
        .map_err(|e| Error::os(format!("metadata key file {}: {e}", path.display()), 0))?;
    if meta.len() > max as u64 {
        return Err(Error::kind(
            format!(
                "metadata key file {} too large: {}",
                path.display(),
                meta.len()
            ),
            ErrorKind::Length,
        ));
    }
    std::fs::read(path).map_err(|e| Error::os(format!("read {}: {e}", path.display()), 0))
}

/// Inspect a metadata key directory on disk (`encrypted_key`, `keymaster_key_blob`,
/// `secdiscardable`, `stretching`, optional `version`). Only structural information is
/// returned; key bytes are never exposed or derived.
pub fn inspect_metadata_key_dir(dir: impl AsRef<Path>) -> Result<MetadataKeyInfo> {
    let dir = dir.as_ref();
    let encrypted_key = read_limited(&dir.join("encrypted_key"), MAX_ENCRYPTED_KEY)?;
    let km_blob = read_limited(&dir.join("keymaster_key_blob"), MAX_KM_BLOB)?;
    let secdiscardable = match std::fs::metadata(dir.join("secdiscardable")) {
        Ok(_) => read_limited(&dir.join("secdiscardable"), MAX_SECDISCARDABLE)?,
        Err(_) => Vec::new(),
    };
    let stretching = match std::fs::metadata(dir.join("stretching")) {
        Ok(_) => read_limited(&dir.join("stretching"), 64 * 1024)?,
        Err(_) => Vec::new(),
    };
    let version = match std::fs::metadata(dir.join("version")) {
        Ok(_) => {
            let v = read_limited(&dir.join("version"), 16)?;
            if v.len() != 1 {
                return Err(Error::kind(
                    format!("version file must be exactly 1 byte, got {}", v.len()),
                    ErrorKind::Length,
                ));
            }
            Some(v[0])
        }
        Err(_) => None,
    };
    analyze_metadata_keys(
        &encrypted_key,
        &km_blob,
        &secdiscardable,
        &stretching,
        version,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    const REAL_EK: &str = "c39f6463ee6c5f07a979cae488fcc9dd13f7310f0dcc639bb111c6ff7a8bc645b75ef6a2a481f71945bd77d33ebe21d58a3681486238b55523fdc9d9ac7c3440f25cfc1753d53315e5ca2ba7ec3c042605819062afddff27de8f3c7c";
    const REAL_KM: &str = "704b4d626c6f62000020000000f7e3bd9e57b801b1d46dfab38def12be63297e0c6377dc55171f03f8c2b3793e00000000000000000000000000000c000000610000000200001020000000030000300001000001000020000000000100002001000000040000202000000006000020010000000800003080000000f701007001be02001000000000c1020030c0d40100c2020030a7160300bd020060c88549e725010000757aad1f520e123b";

    #[test]
    fn real_device_blobs_parse() {
        let ek = parse_encrypted_key(&hex(REAL_EK)).unwrap();
        assert_eq!(ek.ciphertext_len, 64);
        assert!(ek.looks_like_xts_key);
        assert_eq!(
            ek.nonce,
            [
                0xc3, 0x9f, 0x64, 0x63, 0xee, 0x6c, 0x5f, 0x07, 0xa9, 0x79, 0xca, 0xe4
            ]
        );
        let km = parse_keymaster_blob(&hex(REAL_KM)).unwrap();
        assert!(km.standard_magic);
        assert_eq!(km.version, 0x2000);
        assert_eq!(km.blob_len, hex(REAL_KM).len());

        let info = analyze_metadata_keys(
            &hex(REAL_EK),
            &hex(REAL_KM),
            &[0xAB; 16384],
            b"nopassword",
            Some(1),
        )
        .unwrap();
        assert!(info.structurally_valid);
        assert_eq!(info.secdiscardable_len, 16384);
        assert_eq!(info.stretch_mode, StretchMode::NoPassword);
        assert_eq!(info.format_version, Some(1));
    }

    #[test]
    fn rejections_and_flags() {
        assert!(parse_encrypted_key(&hex(REAL_EK)[..20]).is_err());
        assert!(parse_keymaster_blob(&vec![0u8; MAX_KM_BLOB + 1]).is_err());
        let mut blob = hex(REAL_KM);
        blob[0] = 0xFF;
        assert!(!parse_keymaster_blob(&blob).unwrap().standard_magic);
        assert_eq!(parse_stretching(b""), StretchMode::Unknown);
        assert_eq!(parse_stretching(b"abc"), StretchMode::Stretched);
        // 60-byte encrypted_key = 12 nonce + 32 ct + 16 tag: valid shape, not an XTS key
        let short_ct = vec![0u8; 60];
        let ek = parse_encrypted_key(&short_ct).unwrap();
        assert_eq!(ek.ciphertext_len, 32);
        assert!(!ek.looks_like_xts_key);
        assert!(analyze_metadata_keys(&short_ct, &hex(REAL_KM), &[], b"", None).is_ok());
    }

    #[test]
    fn inspect_directory_and_limits() {
        let dir = std::env::temp_dir().join(format!("fstool-metadata-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("encrypted_key"), hex(REAL_EK)).unwrap();
        std::fs::write(dir.join("keymaster_key_blob"), hex(REAL_KM)).unwrap();
        std::fs::write(dir.join("secdiscardable"), [0xCD; 100]).unwrap();
        std::fs::write(dir.join("stretching"), b"nopassword").unwrap();
        std::fs::write(dir.join("version"), [2u8]).unwrap();
        let info = inspect_metadata_key_dir(&dir).unwrap();
        assert!(info.structurally_valid);
        assert_eq!(info.format_version, Some(2));
        assert_eq!(info.secdiscardable_len, 100);
        // missing required file -> error
        std::fs::remove_file(dir.join("encrypted_key")).unwrap();
        assert!(inspect_metadata_key_dir(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
