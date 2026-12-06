//! fscrypt（FBE）policy context 解析 —— **只解析，不做密码学**。
//!
//! 职责边界：本仓只负责把磁盘上的原始字节原封不动交给调用方；
//! AES / HKDF / CTS(CbcCs3) / XTS 全部由 mtkclient-rs 侧用成熟 crate 完成。
//!
//! fscrypt policy 以扩展属性 `c`（name index **9**）挂在目标 inode 上，
//! 值是 policy context 二进制：
//!
//! ```text
//! v1（28 字节）
//!   version(1)=1 | contents_mode(1) | filenames_mode(1) | flags(1)
//!   master_key_identifier(16) | nonce(8)
//!
//! v2（40 字节）
//!   version(1)=2 | contents_mode(1) | filenames_mode(1) | flags(1)
//!   reserved(4) | master_key_identifier(16) | nonce(16)
//! ```
//!
//! v1 的 nonce 只有 8 字节；v2 才有 16 字节 nonce 与 per-mode key 所需 flags。

use crate::error::{Error, Result};

/// fscrypt policy 的扩展属性名（明文名，无前缀）。
pub const FSCRYPT_XATTR_NAME: &str = "c";
/// fscrypt policy 的扩展属性 name index（ext4 `e_name_index`）。
pub const FSCRYPT_XATTR_INDEX: u8 = 9;

/// v1 policy context 长度。
pub const FSCRYPT_CONTEXT_V1_LEN: usize = 28;
/// v2 policy context 长度。
pub const FSCRYPT_CONTEXT_V2_LEN: usize = 40;

/// `flags` 位定义（与 Android fscrypt 一致）。
pub const FSCRYPT_FLAG_PAD_4: u8 = 0x00;
pub const FSCRYPT_FLAG_PAD_8: u8 = 0x01;
pub const FSCRYPT_FLAG_PAD_16: u8 = 0x02;
pub const FSCRYPT_FLAG_UNIQUE_IDENTIFIER: u8 = 0x04;
/// IV 使用 inode 号 + 逻辑块号（64 位）。
pub const FSCRYPT_FLAG_IV_INO_LBLK_64: u8 = 0x08;
/// IV 使用 inode 号 + 逻辑块号（32 位，需叠加 SipHash-2-4）。
pub const FSCRYPT_FLAG_IV_INO_LBLK_32: u8 = 0x10;

/// 已解析的 fscrypt policy context。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FscryptContext {
    /// 1 或 2。
    pub version: u8,
    /// 内容加密模式（1=AES-256-XTS 等）。
    pub contents_mode: u8,
    /// 文件名加密模式（1=AES-256-CTS 等）。
    pub filenames_mode: u8,
    /// 原始 flags 字节。
    pub flags: u8,
    /// master key 标识（16 字节）。
    pub master_key_identifier: [u8; 16],
    /// nonce：v1 为 8 字节，v2 为 16 字节。
    pub nonce: Vec<u8>,
}

impl FscryptContext {
    /// 是否为 per-mode key（需要 fs_uuid 参与 HKDF 派生）。
    pub fn is_per_mode(&self) -> bool {
        self.flags & (FSCRYPT_FLAG_IV_INO_LBLK_64 | FSCRYPT_FLAG_IV_INO_LBLK_32) != 0
    }

    /// IV 是否使用 64 位 inode+块号。
    pub fn iv_ino_lblk_64(&self) -> bool {
        self.flags & FSCRYPT_FLAG_IV_INO_LBLK_64 != 0
    }

    /// IV 是否使用 32 位 inode+块号（需叠加 SipHash-2-4）。
    pub fn iv_ino_lblk_32(&self) -> bool {
        self.flags & FSCRYPT_FLAG_IV_INO_LBLK_32 != 0
    }

    /// 唯一标识模式（`UNIQUE_IDENTIFIER` flag）。
    pub fn unique_identifier(&self) -> bool {
        self.flags & FSCRYPT_FLAG_UNIQUE_IDENTIFIER != 0
    }
}

/// 解析 fscrypt policy context 原始字节。
pub fn parse_context(bytes: &[u8]) -> Result<FscryptContext> {
    if bytes.is_empty() {
        return Err(Error::msg("fscrypt context 为空"));
    }
    let version = bytes[0];
    match version {
        1 => {
            if bytes.len() < FSCRYPT_CONTEXT_V1_LEN {
                return Err(Error::msg(format!(
                    "fscrypt v1 context 长度不足（{} < {FSCRYPT_CONTEXT_V1_LEN}）",
                    bytes.len()
                )));
            }
            let mut key_id = [0u8; 16];
            key_id.copy_from_slice(&bytes[4..20]);
            Ok(FscryptContext {
                version,
                contents_mode: bytes[1],
                filenames_mode: bytes[2],
                flags: bytes[3],
                master_key_identifier: key_id,
                nonce: bytes[20..28].to_vec(),
            })
        }
        2 => {
            if bytes.len() < FSCRYPT_CONTEXT_V2_LEN {
                return Err(Error::msg(format!(
                    "fscrypt v2 context 长度不足（{} < {FSCRYPT_CONTEXT_V2_LEN}）",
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
        other => Err(Error::msg(format!("不支持的 fscrypt context 版本: {other}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v1() -> Vec<u8> {
        let mut v = vec![1u8]; // version
        v.push(1); // contents_mode = AES-256-XTS
        v.push(1); // filenames_mode = AES-256-CTS
        v.push(0); // flags
        v.extend_from_slice(&[0x11u8; 16]); // master key id
        v.extend_from_slice(&[0x22u8; 8]); // nonce (8B)
        v
    }

    fn v2() -> Vec<u8> {
        let mut v = vec![2u8]; // version
        v.push(1); // contents_mode
        v.push(1); // filenames_mode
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
        assert_eq!(c.version, 1);
        assert_eq!(c.contents_mode, 1);
        assert_eq!(c.filenames_mode, 1);
        assert_eq!(c.flags, 0);
        assert_eq!(c.master_key_identifier, [0x11u8; 16]);
        assert_eq!(c.nonce.len(), 8);
        assert!(!c.is_per_mode());
    }

    #[test]
    fn parse_v2_context() {
        let c = parse_context(&v2()).unwrap();
        assert_eq!(c.version, 2);
        assert_eq!(c.master_key_identifier, [0x33u8; 16]);
        assert_eq!(c.nonce.len(), 16);
        assert!(c.is_per_mode());
        assert!(c.iv_ino_lblk_64());
        assert!(!c.iv_ino_lblk_32());
    }

    #[test]
    fn truncated_and_unknown_version_rejected() {
        assert!(parse_context(&[]).is_err());
        assert!(parse_context(&[1u8; 10]).is_err());
        assert!(parse_context(&[2u8; 20]).is_err());
        assert!(parse_context(&[9u8; 40]).is_err());
    }
}
