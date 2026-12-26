//! fscrypt (FBE) policy context parsing -- **parse only, no cryptography**.
//!
//! Responsibility boundary: this crate only hands the raw on-disk bytes to the caller as-is;
//! AES / HKDF / CTS(CbcCs3) / XTS are all done on the mtkclient-rs side with mature crates.
//!
//! fscrypt policy is attached to the target inode as extended attribute `c` (name index **9**),
//! whose value is the binary policy context:
//!
//! ```text
//! v1 (28 bytes, on-disk context version = FSCRYPT_CONTEXT_V1 = 1)
//!   version(1)=1 | contents_mode(1) | filenames_mode(1) | flags(1)
//!   master_key_descriptor(8) | nonce(16)
//!
//! v2 (40 bytes, on-disk context version = FSCRYPT_CONTEXT_V2 = 2)
//!   version(1)=2 | contents_mode(1) | filenames_mode(1) | flags(1)
//!   reserved(4) | master_key_identifier(16) | nonce(16)
//! ```
//!
//! note the two distinct version constant sets (very easy to confuse):
//! - userspace ioctl `fscrypt_policy_v1`: version = `FSCRYPT_POLICY_V1` = **0**;
//! - on-disk xattr `fscrypt_context_v1`: version = `FSCRYPT_CONTEXT_V1` = **1**.
//!
//! this file parses the on-disk context, so v1's version byte is 1.
//!
//! For both v1 and v2 the nonce is `FSCRYPT_FILE_NONCE_SIZE` = **16** bytes;
//! v1's key field is an 8-byte descriptor, v2's is a 16-byte identifier.

use fs_toolkit_base::error::{Error, Result};

/// fscrypt policy extended attribute name (plaintext name, no prefix).
pub const FSCRYPT_XATTR_NAME: &str = "c";
/// fscrypt policy extended attribute name index (ext4 `e_name_index`).
pub const FSCRYPT_XATTR_INDEX: u8 = 9;

/// v1 policy context length.
pub const FSCRYPT_CONTEXT_V1_LEN: usize = 28;
/// v2 policy context length.
pub const FSCRYPT_CONTEXT_V2_LEN: usize = 40;

/// `flags` bit definitions (consistent with Android fscrypt).
pub const FSCRYPT_FLAG_PAD_4: u8 = 0x00;
pub const FSCRYPT_FLAG_PAD_8: u8 = 0x01;
pub const FSCRYPT_FLAG_PAD_16: u8 = 0x02;
/// DIRECT_KEY: per-mode key, keysetup uses context 3, not supported by this toolchain (kernel FSCRYPT_POLICY_FLAG_DIRECT_KEY).
pub const FSCRYPT_FLAG_DIRECT_KEY: u8 = 0x04;
/// IV uses inode number + logical block number (64-bit).
pub const FSCRYPT_FLAG_IV_INO_LBLK_64: u8 = 0x08;
/// IV uses inode number + logical block number (32-bit, requires SipHash-2-4 on top).
pub const FSCRYPT_FLAG_IV_INO_LBLK_32: u8 = 0x10;

/// A parsed fscrypt policy context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FscryptContext {
    /// 1 or 2.
    pub version: u8,
    /// contents encryption mode (1=AES-256-XTS etc.).
    pub contents_mode: u8,
    /// filenames encryption mode (1=AES-256-CTS etc.).
    pub filenames_mode: u8,
    /// raw flags byte.
    pub flags: u8,
    /// master key identifier (16 bytes); for v1 the 8-byte descriptor goes in the low 8 bytes, high 8 bytes zero-filled.
    pub master_key_identifier: [u8; 16],
    /// nonce: 16 bytes for both v1/v2 (FSCRYPT_FILE_NONCE_SIZE).
    pub nonce: Vec<u8>,
}

impl FscryptContext {
    /// whether it is a per-mode key (requires fs_uuid in HKDF derivation).
    pub fn is_per_mode(&self) -> bool {
        self.flags & (FSCRYPT_FLAG_IV_INO_LBLK_64 | FSCRYPT_FLAG_IV_INO_LBLK_32) != 0
    }

    /// whether the IV uses 64-bit inode+block number.
    pub fn iv_ino_lblk_64(&self) -> bool {
        self.flags & FSCRYPT_FLAG_IV_INO_LBLK_64 != 0
    }

    /// whether the IV uses 32-bit inode+block number (requires SipHash-2-4 on top).
    pub fn iv_ino_lblk_32(&self) -> bool {
        self.flags & FSCRYPT_FLAG_IV_INO_LBLK_32 != 0
    }

    /// whether DIRECT_KEY is used (kernel `FSCRYPT_POLICY_FLAG_DIRECT_KEY`, not supported by this toolchain).
    pub fn direct_key(&self) -> bool {
        self.flags & FSCRYPT_FLAG_DIRECT_KEY != 0
    }
}

/// Parse raw bytes of an fscrypt policy context.
pub fn parse_context(bytes: &[u8]) -> Result<FscryptContext> {
    if bytes.is_empty() {
        return Err(Error::msg("fscrypt context is empty"));
    }
    let version = bytes[0];
    match version {
        1 => {
            // on-disk context v1: 4B header + 8B master_key_descriptor + 16B nonce = 28B.
            // aligns with kernel struct fscrypt_context_v1 (FSCRYPT_FILE_NONCE_SIZE = 16).
            if bytes.len() < FSCRYPT_CONTEXT_V1_LEN {
                return Err(Error::msg(format!(
                    "fscrypt v1 context too short ({} < {FSCRYPT_CONTEXT_V1_LEN})",
                    bytes.len()
                )));
            }
            let mut key_id = [0u8; 16];
            // descriptor is only 8 bytes, goes in the low 8 bytes of identifier, high 8 bytes stay 0.
            key_id[..8].copy_from_slice(&bytes[4..12]);
            Ok(FscryptContext {
                version,
                contents_mode: bytes[1],
                filenames_mode: bytes[2],
                flags: bytes[3],
                master_key_identifier: key_id,
                nonce: bytes[12..28].to_vec(), // 16B nonce
            })
        }
        2 => {
            if bytes.len() < FSCRYPT_CONTEXT_V2_LEN {
                return Err(Error::msg(format!(
                    "fscrypt v2 context too short ({} < {FSCRYPT_CONTEXT_V2_LEN})",
                    bytes.len()
                )));
            }
            let mut key_id = [0u8; 16];
            key_id.copy_from_slice(&bytes[8..24]);
            Ok(FscryptContext {
                version,
                contents_mode: bytes[1],
                filenames_mode: bytes[2],
                flags: bytes[3],
                master_key_identifier: key_id,
                nonce: bytes[24..40].to_vec(),
            })
        }
        other => Err(Error::msg(format!(
            "unsupported fscrypt context version: {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v1() -> Vec<u8> {
        // align with kernel struct fscrypt_context_v1: version=1 + 4B header + 8B descriptor + 16B nonce
        let mut v = vec![1u8]; // version = FSCRYPT_CONTEXT_V1
        v.push(1); // contents_mode = AES-256-XTS
        v.push(4); // filenames_mode = AES-256-CTS (kernel FSCRYPT_MODE_AES_256_CTS = 4)
        v.push(0); // flags
        v.extend_from_slice(&[0x11u8; 8]); // master_key_descriptor (8B)
        v.extend_from_slice(&[0x22u8; 16]); // nonce (FSCRYPT_FILE_NONCE_SIZE = 16)
        v
    }

    fn v2() -> Vec<u8> {
        let mut v = vec![2u8]; // version = FSCRYPT_CONTEXT_V2
        v.push(1); // contents_mode
        v.push(4); // filenames_mode = AES-256-CTS (kernel FSCRYPT_MODE_AES_256_CTS = 4)
        v.push(0x08); // flags = IV_INO_LBLK_64
        v.extend_from_slice(&[0u8; 4]); // reserved
        v.extend_from_slice(&[0x33u8; 16]); // master key id
        v.extend_from_slice(&[0x44u8; 16]); // nonce (16B)
        v
    }

    #[test]
    fn xattr_name_and_index_are_locked() {
        assert_eq!(FSCRYPT_XATTR_NAME, "c");
        assert_eq!(FSCRYPT_XATTR_INDEX, 9);
    }

    #[test]
    fn parse_v1_context() {
        let c = parse_context(&v1()).unwrap();
        assert_eq!(c.version, 1); // on-disk context v1's version is 1, not 0
        assert_eq!(c.contents_mode, 1);
        assert_eq!(c.filenames_mode, 4); // AES-256-CTS
        assert_eq!(c.flags, 0);
        // descriptor's 8 bytes go in the low 8 bytes, high 8 bytes zero-filled
        let mut expect_id = [0u8; 16];
        expect_id[..8].copy_from_slice(&[0x11u8; 8]);
        assert_eq!(c.master_key_identifier, expect_id);
        assert_eq!(c.nonce, vec![0x22u8; 16]); // 16B nonce
        assert!(!c.is_per_mode());
        assert!(!c.direct_key());
    }

    #[test]
    fn parse_v2_context() {
        let c = parse_context(&v2()).unwrap();
        assert_eq!(c.version, 2);
        assert_eq!(c.filenames_mode, 4); // AES-256-CTS
        assert_eq!(c.master_key_identifier, [0x33u8; 16]);
        assert_eq!(c.nonce.len(), 16);
        assert!(c.is_per_mode());
        assert!(c.iv_ino_lblk_64());
        assert!(!c.iv_ino_lblk_32());
        assert!(!c.direct_key());
    }

    #[test]
    fn direct_key_flag_is_recognized() {
        // 0x04 is the kernel FSCRYPT_POLICY_FLAG_DIRECT_KEY, not "UNIQUE_IDENTIFIER".
        let mut v = v2();
        v[3] = FSCRYPT_FLAG_DIRECT_KEY;
        let c = parse_context(&v).unwrap();
        assert!(c.direct_key());
        assert_eq!(c.flags, 0x04);
    }

    #[test]
    fn truncated_and_unknown_version_rejected() {
        assert!(parse_context(&[]).is_err());
        assert!(parse_context(&[1u8; 10]).is_err());
        assert!(parse_context(&[2u8; 20]).is_err());
        assert!(parse_context(&[9u8; 40]).is_err());
    }
}
