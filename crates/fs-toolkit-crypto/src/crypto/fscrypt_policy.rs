//! fscrypt (FBE) policy parsing and ext4 xattr location helpers.
//!
//! This is the single in-tree implementation of the on-disk `fscrypt_context` format
//! (v1 = 28 bytes, v2 = 40 bytes). It only parses bytes + locates the policy inside an
//! ext4 inode / xattr block; key derivation and decryption live in
//! [`crate::crypto::fscrypt`] and [`crate::crypto::fscrypt_io`].
//!
//! v1 (28 bytes, on-disk context version = `FSCRYPT_CONTEXT_V1` = 1):
//! `version(1) contents_mode(1) filenames_mode(1) flags(1) master_key_descriptor(8) nonce(16)`
//!
//! v2 (40 bytes, on-disk context version = `FSCRYPT_CONTEXT_V2` = 2):
//! `version(1) contents_mode(1) filenames_mode(1) flags(1) log2_data_unit_size(1) reserved(3)
//!  key_identifier(16) nonce(16)`

use fs_toolkit_base::error::{Error, ErrorKind, Result};

/// fscrypt policy extended attribute name (plaintext name, no prefix).
pub const FSCRYPT_XATTR_NAME: &str = "c";
/// fscrypt policy extended attribute name index (ext4 `e_name_index`).
pub const FSCRYPT_XATTR_INDEX: u8 = 9;
/// ext4 xattr magic (`0xEA020000` little-endian).
pub const XATTR_IBODY_MAGIC: u32 = 0xEA02_0000;

/// v1 policy context length.
pub const FSCRYPT_CONTEXT_V1_LEN: usize = 28;
/// v2 policy context length.
pub const FSCRYPT_CONTEXT_V2_LEN: usize = 40;
/// Alias used by the fscrypt mapping (`POLICY_V1_LEN`).
pub const POLICY_V1_LEN: usize = FSCRYPT_CONTEXT_V1_LEN;
/// Alias used by the fscrypt mapping (`POLICY_V2_LEN`).
pub const POLICY_V2_LEN: usize = FSCRYPT_CONTEXT_V2_LEN;

/// `flags` bit definitions (consistent with Android fscrypt).
pub const FSCRYPT_FLAG_PAD_4: u8 = 0x00;
pub const FSCRYPT_FLAG_PAD_8: u8 = 0x01;
pub const FSCRYPT_FLAG_PAD_16: u8 = 0x02;
pub const FSCRYPT_FLAG_PAD_32: u8 = 0x03;
/// Padding mask (`pad = 4 << (flags & 3)`).
pub const FSCRYPT_FLAG_PAD_MASK: u8 = 0x03;
/// Alias `FLAG_PAD_MASK`.
pub const FLAG_PAD_MASK: u8 = FSCRYPT_FLAG_PAD_MASK;
/// DIRECT_KEY: per-mode key (context 3); unsupported for decryption in this crate.
pub const FSCRYPT_FLAG_DIRECT_KEY: u8 = 0x04;
/// Alias `FLAG_DIRECT_KEY`.
pub const FLAG_DIRECT_KEY: u8 = FSCRYPT_FLAG_DIRECT_KEY;
/// IV uses 64-bit inode number + logical block number.
pub const FSCRYPT_FLAG_IV_INO_LBLK_64: u8 = 0x08;
/// Alias `FLAG_IV_INO_LBLK_64`.
pub const FLAG_IV_INO_LBLK_64: u8 = FSCRYPT_FLAG_IV_INO_LBLK_64;
/// IV uses 32-bit inode number + logical block number (SipHash-2-4).
pub const FSCRYPT_FLAG_IV_INO_LBLK_32: u8 = 0x10;
/// Alias `FLAG_IV_INO_LBLK_32`.
pub const FLAG_IV_INO_LBLK_32: u8 = FSCRYPT_FLAG_IV_INO_LBLK_32;
/// Mask of all known flag bits.
pub const FSCRYPT_FLAG_KNOWN_MASK: u8 = 0x1F;
/// All flags byte is used by newer kernels for this marker (`PAD_32` is 0x02? kept separate).
///
/// Contents mode: AES-256-XTS (the only one supported by the decryption chain).
pub const MODE_AES_256_XTS: u8 = 1;
/// Filenames mode: AES-256-CTS (the only one supported by the decryption chain).
pub const MODE_AES_256_CTS: u8 = 4;
/// Legacy AES-128-CBC contents mode (not supported for decryption).
pub const MODE_AES_128_CBC: u8 = 5;
/// Legacy AES-128-CTS filenames mode (not supported for decryption).
pub const MODE_AES_128_CTS: u8 = 6;
/// Adiantum contents mode (not supported here).
pub const MODE_ADIANTUM: u8 = 9;
/// AES-256-HCTR2 contents mode (not supported here).
pub const MODE_AES_256_HCTR2: u8 = 10;

/// `i_extra_isize` offset in an ext4 inode.
pub const INODE_EXTRA_ISIZE_OFF: usize = 0x80;
/// `i_file_acl_lo` offset in an ext4 inode.
pub const INODE_FILE_ACL_LO_OFF: usize = 0x68;
const XATTR_ENTRY_HDR: usize = 16;
const MAX_XATTR_REGION: usize = 4096;

/// A parsed fscrypt policy context (unified v1/v2 representation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FscryptPolicy {
    /// 1 or 2 (on-disk context version, not the userspace ioctl policy version).
    pub version: u8,
    /// contents encryption mode (`MODE_AES_256_XTS` = 1).
    pub contents_mode: u8,
    /// filenames encryption mode (`MODE_AES_256_CTS` = 4).
    pub filenames_mode: u8,
    /// raw flags byte.
    pub flags: u8,
    /// v2 only: log2 of the data unit size (v1 is fixed at 4096 -> 12).
    pub log2_data_unit_size: u8,
    /// 16-byte key identifier (v1: 8-byte descriptor left-aligned, high 8 bytes zero).
    pub key_identifier: [u8; 16],
    /// 16-byte per-file nonce.
    pub nonce: [u8; 16],
}

/// Backward-compatible name for the unified policy type.
pub type FscryptContext = FscryptPolicy;

fn known_mode(mode: u8) -> bool {
    (1..=12).contains(&mode)
}

impl FscryptPolicy {
    /// True for a v2 policy (40-byte context).
    pub fn is_v2(&self) -> bool {
        self.version == 2
    }

    /// Contents data unit size in bytes (`1 << log2_data_unit_size`, fixed 4096 for v1).
    pub fn data_unit_size(&self) -> Result<u32> {
        self.data_unit_size_checked()
    }

    fn data_unit_size_checked(&self) -> Result<u32> {
        if !self.is_v2() {
            return Ok(4096);
        }
        if self.log2_data_unit_size > 20 {
            return Err(Error::kind(
                format!(
                    "fscrypt log2_data_unit_size out of range: {}",
                    self.log2_data_unit_size
                ),
                ErrorKind::Invalid,
            ));
        }
        Ok(1u32 << self.log2_data_unit_size)
    }

    /// Filename padding in bytes: `4 << (flags & 0x03)` (4..=32).
    pub fn filename_pad(&self) -> u8 {
        4u8 << (self.flags & FSCRYPT_FLAG_PAD_MASK)
    }

    /// Whether DIRECT_KEY is used.
    pub fn direct_key(&self) -> bool {
        self.flags & FSCRYPT_FLAG_DIRECT_KEY != 0
    }

    /// Whether IV_INO_LBLK_64 is used.
    pub fn iv_ino_lblk_64(&self) -> bool {
        self.flags & FSCRYPT_FLAG_IV_INO_LBLK_64 != 0
    }

    /// Whether IV_INO_LBLK_32 is used.
    pub fn iv_ino_lblk_32(&self) -> bool {
        self.flags & FSCRYPT_FLAG_IV_INO_LBLK_32 != 0
    }

    /// Whether it uses a per-mode key (requires the filesystem UUID for derivation).
    pub fn is_per_mode(&self) -> bool {
        self.iv_ino_lblk_64() || self.iv_ino_lblk_32()
    }

    /// Alias field accessor name used by older callers: 16-byte key identifier.
    pub fn master_key_identifier(&self) -> &[u8; 16] {
        &self.key_identifier
    }

    /// Gate for the decryption chain: only v2 + AES-256-XTS contents + AES-256-CTS
    /// filenames + supported flags (no DIRECT_KEY, IV_INO_LBLK flags not both set) pass.
    pub fn ensure_supported(&self) -> Result<()> {
        if self.version != 2 {
            return Err(Error::kind(
                format!(
                    "unsupported fscrypt policy version {} (only v2 is decryptable; v1 uses an 8-byte descriptor not derivable from supplied keys)",
                    self.version
                ),
                ErrorKind::Unsupported,
            ));
        }
        if self.contents_mode != MODE_AES_256_XTS {
            return Err(Error::kind(
                format!(
                    "unsupported fscrypt contents mode {} (expected AES-256-XTS={MODE_AES_256_XTS})",
                    self.contents_mode
                ),
                ErrorKind::Unsupported,
            ));
        }
        if self.filenames_mode != MODE_AES_256_CTS {
            return Err(Error::kind(
                format!(
                    "unsupported fscrypt filenames mode {} (expected AES-256-CTS={MODE_AES_256_CTS})",
                    self.filenames_mode
                ),
                ErrorKind::Unsupported,
            ));
        }
        if self.direct_key() {
            return Err(Error::kind(
                format!(
                    "unsupported fscrypt flags 0x{:02x} (DIRECT_KEY not supported)",
                    self.flags
                ),
                ErrorKind::Unsupported,
            ));
        }
        if self.iv_ino_lblk_64() && self.iv_ino_lblk_32() {
            return Err(Error::kind(
                format!(
                    "invalid fscrypt flags 0x{:02x}: IV_INO_LBLK_64 and IV_INO_LBLK_32 are mutually exclusive",
                    self.flags
                ),
                ErrorKind::Invalid,
            ));
        }
        self.data_unit_size_checked()?;
        Ok(())
    }
}

/// Parse raw bytes of an on-disk `fscrypt_context` value.
///
/// Strict checks: exactly 28 or 40 bytes; version byte must agree with the length
/// (v1=1, v2=2); mode numbers must be known kernel mode values; unknown flag bits
/// are rejected.
pub fn parse_policy(value: &[u8]) -> Result<FscryptPolicy> {
    match value.len() {
        POLICY_V1_LEN => {
            if value[0] != 1 {
                return Err(Error::kind(
                    format!(
                        "v1 policy length but version byte = {} (expected FSCRYPT_CONTEXT_V1=1)",
                        value[0]
                    ),
                    ErrorKind::Invalid,
                ));
            }
            let mut key_identifier = [0u8; 16];
            key_identifier[..8].copy_from_slice(&value[4..12]);
            let mut nonce = [0u8; 16];
            nonce.copy_from_slice(&value[12..28]);
            let flags = value[3];
            if flags & !FSCRYPT_FLAG_KNOWN_MASK != 0 {
                return Err(Error::kind(
                    format!("unknown fscrypt flags 0x{flags:02x}"),
                    ErrorKind::Invalid,
                ));
            }
            if !known_mode(value[1]) || !known_mode(value[2]) {
                return Err(Error::kind(
                    format!(
                        "unknown fscrypt mode contents={} filenames={}",
                        value[1], value[2]
                    ),
                    ErrorKind::Invalid,
                ));
            }
            Ok(FscryptPolicy {
                version: 1,
                contents_mode: value[1],
                filenames_mode: value[2],
                flags,
                log2_data_unit_size: 0,
                key_identifier,
                nonce,
            })
        }
        POLICY_V2_LEN => {
            if value[0] != 2 {
                return Err(Error::kind(
                    format!("v2 policy length but version byte = {}", value[0]),
                    ErrorKind::Invalid,
                ));
            }
            let flags = value[3];
            if flags & !FSCRYPT_FLAG_KNOWN_MASK != 0 {
                return Err(Error::kind(
                    format!("unknown fscrypt flags 0x{flags:02x}"),
                    ErrorKind::Invalid,
                ));
            }
            if !known_mode(value[1]) || !known_mode(value[2]) {
                return Err(Error::kind(
                    format!(
                        "unknown fscrypt mode contents={} filenames={}",
                        value[1], value[2]
                    ),
                    ErrorKind::Invalid,
                ));
            }
            let mut key_identifier = [0u8; 16];
            key_identifier.copy_from_slice(&value[8..24]);
            let mut nonce = [0u8; 16];
            nonce.copy_from_slice(&value[24..40]);
            Ok(FscryptPolicy {
                version: 2,
                contents_mode: value[1],
                filenames_mode: value[2],
                flags,
                log2_data_unit_size: value[4],
                key_identifier,
                nonce,
            })
        }
        n => Err(Error::kind(
            format!(
                "fscrypt_context length mismatch: got {n}, expected {POLICY_V1_LEN} or {POLICY_V2_LEN}"
            ),
            ErrorKind::Length,
        )),
    }
}

/// Backward-compatible alias of [`parse_policy`].
pub fn parse_context(bytes: &[u8]) -> Result<FscryptPolicy> {
    parse_policy(bytes)
}

fn find_fscrypt_value(entries: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut pos = 0usize;
    while pos + XATTR_ENTRY_HDR <= entries.len() {
        let name_len = entries[pos] as usize;
        let name_index = entries[pos + 1];
        let value_offs =
            u16::from_le_bytes(entries[pos + 2..pos + 4].try_into().expect("len=4")) as usize;
        let value_inum = u32::from_le_bytes(entries[pos + 4..pos + 8].try_into().expect("len=4"));
        let value_size =
            u32::from_le_bytes(entries[pos + 8..pos + 12].try_into().expect("len=4")) as usize;
        if name_len == 0 && value_offs == 0 && value_size == 0 {
            break;
        }
        let name_start = pos + XATTR_ENTRY_HDR;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or_else(|| Error::kind("xattr name length overflow", ErrorKind::Length))?;
        if name_end > entries.len() {
            return Err(Error::kind("xattr name overruns region", ErrorKind::Length));
        }
        if name_index == FSCRYPT_XATTR_INDEX
            && &entries[name_start..name_end] == FSCRYPT_XATTR_NAME.as_bytes()
        {
            if value_inum != 0 {
                return Err(Error::kind(
                    format!("fscrypt xattr has e_value_inum={value_inum} (unsupported)"),
                    ErrorKind::Unsupported,
                ));
            }
            let base = entries;
            let vend = value_offs
                .checked_add(value_size)
                .ok_or_else(|| Error::kind("xattr value offset overflow", ErrorKind::Length))?;
            if vend > base.len() {
                return Err(Error::kind(
                    "xattr value overruns region",
                    ErrorKind::Length,
                ));
            }
            return Ok(Some(base[value_offs..vend].to_vec()));
        }
        pos = (name_end + 3) & !3;
    }
    Ok(None)
}

/// Extract and parse the `"c"` policy from an inline xattr region (`region` starts at
/// the 4-byte `0xEA020000` magic; `e_value_offs` is relative to `IFIRST = region[4..]`).
pub fn find_inline_policy(region: &[u8]) -> Result<Option<FscryptPolicy>> {
    if region.len() < 4 {
        return Err(Error::kind(
            "xattr region shorter than magic",
            ErrorKind::Length,
        ));
    }
    if region.len() > MAX_XATTR_REGION {
        return Err(Error::kind(
            format!("xattr region too large: {}", region.len()),
            ErrorKind::Length,
        ));
    }
    let magic = u32::from_le_bytes(region[..4].try_into().expect("len=4"));
    if magic == 0 {
        return Ok(None);
    }
    if magic != XATTR_IBODY_MAGIC {
        return Err(Error::kind(
            format!("xattr ibody magic mismatch: 0x{magic:08X}"),
            ErrorKind::BadMagic,
        ));
    }
    match find_fscrypt_value(&region[4..])? {
        Some(v) => Ok(Some(parse_policy(&v)?)),
        None => Ok(None),
    }
}

/// Read the fscrypt policy from an ext4 inode's inline xattr (ibody) area.
///
/// Returns `Ok(None)` for 128-byte inodes or inodes without inline fscrypt policy;
/// callers should then try the external xattr block (`i_file_acl_lo`).
pub fn policy_from_inode_inline(inode_raw: &[u8]) -> Result<Option<FscryptPolicy>> {
    if inode_raw.len() < INODE_EXTRA_ISIZE_OFF + 2 {
        return Ok(None);
    }
    let extra = u16::from_le_bytes(
        inode_raw[INODE_EXTRA_ISIZE_OFF..INODE_EXTRA_ISIZE_OFF + 2]
            .try_into()
            .expect("len=2"),
    ) as usize;
    let start = 128usize
        .checked_add(extra)
        .ok_or_else(|| Error::kind("xattr start overflow", ErrorKind::Length))?;
    if start >= inode_raw.len() {
        return Ok(None);
    }
    find_inline_policy(&inode_raw[start..])
}

/// Read the fscrypt policy from an external ext4 xattr block (entries start at 16;
/// `e_value_offs` is relative to the block start).
pub fn policy_from_xattr_block(block: &[u8]) -> Result<Option<FscryptPolicy>> {
    if block.len() < 8 {
        return Err(Error::kind("xattr block too short", ErrorKind::Length));
    }
    if block.len() > MAX_XATTR_REGION {
        return Err(Error::kind(
            format!("xattr block too large: {}", block.len()),
            ErrorKind::Length,
        ));
    }
    let magic = u32::from_le_bytes(block[..4].try_into().expect("len=4"));
    if magic != XATTR_IBODY_MAGIC {
        return Err(Error::kind(
            format!("xattr block magic mismatch: 0x{magic:08X}"),
            ErrorKind::BadMagic,
        ));
    }
    let entries = &block[16..];
    // e_value_offs in external blocks is relative to the block start, not to entries.
    let mut pos = 0usize;
    while pos + XATTR_ENTRY_HDR <= entries.len() {
        let name_len = entries[pos] as usize;
        let name_index = entries[pos + 1];
        let value_offs =
            u16::from_le_bytes(entries[pos + 2..pos + 4].try_into().expect("len=4")) as usize;
        let value_inum = u32::from_le_bytes(entries[pos + 4..pos + 8].try_into().expect("len=4"));
        let value_size =
            u32::from_le_bytes(entries[pos + 8..pos + 12].try_into().expect("len=4")) as usize;
        if name_len == 0 && value_offs == 0 && value_size == 0 {
            break;
        }
        let name_start = 16 + pos + XATTR_ENTRY_HDR;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or_else(|| Error::kind("xattr name length overflow", ErrorKind::Length))?;
        if name_end > block.len() {
            return Err(Error::kind("xattr name overruns block", ErrorKind::Length));
        }
        if name_index == FSCRYPT_XATTR_INDEX
            && &block[name_start..name_end] == FSCRYPT_XATTR_NAME.as_bytes()
        {
            if value_inum != 0 {
                return Err(Error::kind(
                    format!("fscrypt xattr has e_value_inum={value_inum} (unsupported)"),
                    ErrorKind::Unsupported,
                ));
            }
            let vend = value_offs
                .checked_add(value_size)
                .ok_or_else(|| Error::kind("xattr value offset overflow", ErrorKind::Length))?;
            if vend > block.len() {
                return Err(Error::kind("xattr value overruns block", ErrorKind::Length));
            }
            return Ok(Some(parse_policy(&block[value_offs..vend])?));
        }
        pos = (pos + XATTR_ENTRY_HDR + name_len + 3) & !3;
    }
    Ok(None)
}

/// External xattr block number from `i_file_acl_lo` (offset 0x68). Returns `None` when zero.
pub fn inode_external_xattr_block(inode_raw: &[u8]) -> Result<Option<u32>> {
    if inode_raw.len() < INODE_FILE_ACL_LO_OFF + 4 {
        return Err(Error::kind(
            "inode too short for i_file_acl_lo",
            ErrorKind::Length,
        ));
    }
    let b = u32::from_le_bytes(
        inode_raw[INODE_FILE_ACL_LO_OFF..INODE_FILE_ACL_LO_OFF + 4]
            .try_into()
            .expect("len=4"),
    );
    Ok((b != 0).then_some(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v2(
        contents: u8,
        filenames: u8,
        flags: u8,
        log2: u8,
        id: [u8; 16],
        nonce: [u8; 16],
    ) -> Vec<u8> {
        let mut v = vec![2, contents, filenames, flags, log2, 0, 0, 0];
        v.extend_from_slice(&id);
        v.extend_from_slice(&nonce);
        v
    }

    fn v1(contents: u8, filenames: u8, flags: u8, desc: [u8; 8], nonce: [u8; 16]) -> Vec<u8> {
        let mut v = vec![1, contents, filenames, flags];
        v.extend_from_slice(&desc);
        v.extend_from_slice(&nonce);
        v
    }

    #[test]
    fn parses_v2_and_predicates() {
        let id = [0xAB; 16];
        let nonce = [0x11; 16];
        let p = parse_policy(&v2(1, 4, 0x02, 12, id, nonce)).unwrap();
        assert_eq!(p.version, 2);
        assert_eq!(p.key_identifier, id);
        assert_eq!(p.nonce, nonce);
        assert_eq!(p.log2_data_unit_size, 12);
        assert_eq!(p.data_unit_size().unwrap(), 4096);
        assert_eq!(p.filename_pad(), 16);
        assert!(!p.direct_key());
        assert!(p.ensure_supported().is_ok());
    }

    #[test]
    fn parses_v1_and_rejects_v1_for_decryption() {
        let desc = [0xCD; 8];
        let p = parse_policy(&v1(1, 4, 0, desc, [0x22; 16])).unwrap();
        assert_eq!(p.version, 1);
        assert_eq!(&p.key_identifier[..8], &desc);
        assert_eq!(&p.key_identifier[8..], &[0u8; 8]);
        assert_eq!(p.data_unit_size().unwrap(), 4096);
        assert_eq!(p.filename_pad(), 4);
        assert!(p.ensure_supported().is_err());
        // legacy fixture mode values 1/1 still parse (mode enum is known)
        assert!(parse_policy(&v1(1, 1, 0, desc, [0x22; 16])).is_ok());
    }

    #[test]
    fn rejects_bad_length_version_mode_flags() {
        for n in [0usize, 1, 27, 29, 39, 41, 100] {
            assert!(parse_policy(&vec![0u8; n]).is_err());
        }
        let mut p = v2(1, 4, 0, 12, [0; 16], [0; 16]);
        p[0] = 1;
        assert!(parse_policy(&p).is_err());
        let mut p = v1(1, 4, 0, [0; 8], [0; 16]);
        p[0] = 0;
        assert!(parse_policy(&p).is_err());
        assert!(parse_policy(&v2(0, 4, 0, 12, [0; 16], [0; 16])).is_err());
        assert!(parse_policy(&v2(1, 99, 0, 12, [0; 16], [0; 16])).is_err());
        let mut p = v2(1, 4, 0x40, 12, [0; 16], [0; 16]);
        assert!(parse_policy(&p).is_err());
        p[3] = 0;
        p[4] = 21;
        assert!(parse_policy(&p).is_ok());
        assert!(parse_policy(&p).unwrap().data_unit_size().is_err());
    }

    #[test]
    fn ensure_supported_rejects_unsupported_combinations() {
        assert!(
            parse_policy(&v2(9, 4, 0, 12, [0; 16], [0; 16]))
                .unwrap()
                .ensure_supported()
                .is_err()
        );
        assert!(
            parse_policy(&v2(1, 6, 0, 12, [0; 16], [0; 16]))
                .unwrap()
                .ensure_supported()
                .is_err()
        );
        assert!(
            parse_policy(&v2(1, 4, FLAG_DIRECT_KEY, 12, [0; 16], [0; 16]))
                .unwrap()
                .ensure_supported()
                .is_err()
        );
        assert!(
            parse_policy(&v2(
                1,
                4,
                FLAG_IV_INO_LBLK_64 | FLAG_IV_INO_LBLK_32,
                12,
                [0; 16],
                [0; 16]
            ))
            .unwrap()
            .ensure_supported()
            .is_err()
        );
        assert!(
            parse_policy(&v2(1, 4, FLAG_IV_INO_LBLK_64, 12, [0; 16], [0; 16]))
                .unwrap()
                .ensure_supported()
                .is_ok()
        );
        assert!(
            parse_policy(&v2(1, 4, FLAG_IV_INO_LBLK_32, 12, [0; 16], [0; 16]))
                .unwrap()
                .ensure_supported()
                .is_ok()
        );
    }

    fn xattr_entry(value: &[u8]) -> Vec<u8> {
        let mut e = vec![0u8; XATTR_ENTRY_HDR];
        e[0] = 1;
        e[1] = FSCRYPT_XATTR_INDEX;
        e[8..12].copy_from_slice(&(value.len() as u32).to_le_bytes());
        e.extend_from_slice(b"c");
        e.resize(XATTR_ENTRY_HDR + 4, 0);
        e
    }

    #[test]
    fn inline_and_external_xattr_policy() {
        let policy_val = v2(1, 4, 0x02, 12, [0xAA; 16], [0xBB; 16]);
        let entry = xattr_entry(&policy_val);
        let value_offs = entry.len();
        let mut ifirst = entry.clone();
        ifirst[2..4].copy_from_slice(&(value_offs as u16).to_le_bytes());
        ifirst.extend_from_slice(&policy_val);
        let extra = 12usize;
        let mut inode = vec![0u8; 128 + extra + 4 + ifirst.len()];
        inode[INODE_EXTRA_ISIZE_OFF..INODE_EXTRA_ISIZE_OFF + 2]
            .copy_from_slice(&(extra as u16).to_le_bytes());
        let region_start = 128 + extra;
        inode[region_start..region_start + 4].copy_from_slice(&XATTR_IBODY_MAGIC.to_le_bytes());
        inode[region_start + 4..].copy_from_slice(&ifirst);
        let p = policy_from_inode_inline(&inode).unwrap().unwrap();
        assert_eq!(p.key_identifier, [0xAA; 16]);
        assert_eq!(p.nonce, [0xBB; 16]);

        // inode 128 bytes -> no inline policy (Ok(None))
        assert!(policy_from_inode_inline(&[0u8; 128]).unwrap().is_none());

        // external block
        let policy_val = v2(1, 4, 0, 12, [0xCC; 16], [0xDD; 16]);
        let mut entry = xattr_entry(&policy_val);
        let value_offs = 16usize + entry.len();
        entry[2..4].copy_from_slice(&(value_offs as u16).to_le_bytes());
        let mut block = vec![0u8; value_offs + policy_val.len()];
        block[..4].copy_from_slice(&XATTR_IBODY_MAGIC.to_le_bytes());
        block[16..16 + entry.len()].copy_from_slice(&entry);
        block[value_offs..].copy_from_slice(&policy_val);
        let p = policy_from_xattr_block(&block).unwrap().unwrap();
        assert_eq!(p.key_identifier, [0xCC; 16]);
        assert_eq!(p.nonce, [0xDD; 16]);

        // e_value_inum != 0 rejected
        entry[4..8].copy_from_slice(&7u32.to_le_bytes());
        let mut block2 = block.clone();
        block2[16..16 + entry.len()].copy_from_slice(&entry);
        assert!(policy_from_xattr_block(&block2).is_err());

        // external block number
        let mut ino = vec![0u8; 256];
        ino[INODE_FILE_ACL_LO_OFF..INODE_FILE_ACL_LO_OFF + 4]
            .copy_from_slice(&1234u32.to_le_bytes());
        assert_eq!(inode_external_xattr_block(&ino).unwrap(), Some(1234));
        assert_eq!(inode_external_xattr_block(&vec![0u8; 256]).unwrap(), None);
    }

    #[test]
    fn bad_magic_and_oversize_rejected() {
        let mut region = vec![0u8; 32];
        region[..4].copy_from_slice(&0xDEADBEEFu32.to_le_bytes());
        assert!(find_inline_policy(&region).is_err());
        assert!(find_inline_policy(&vec![0u8; MAX_XATTR_REGION + 1]).is_err());
    }
}
