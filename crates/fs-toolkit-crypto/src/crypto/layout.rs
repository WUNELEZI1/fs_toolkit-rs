//! Identify the filesystem and fscrypt feature flags on a raw `userdata` superblock sample.
//!
//! Recognised layouts:
//! - ext4: magic `0xEF53` at byte `1024 + 0x38`; `feature_incompat` at `1024 + 0x60`,
//!   `INCOMPAT_ENCRYPT` = bit 6 (`0x40`).
//! - f2fs: magic `0xF2F52010` at byte `1024`; `feature` at `1024 + 0x884`,
//!   `F2FS_FEATURE_ENCRYPT` = bit 3 (`0x8`).
//!
//! Only a bounded superblock sample is inspected; the whole userdata partition is never read.

use fs_toolkit_base::error::{Error, ErrorKind, Result};

const EXT4_MAGIC: u16 = 0xEF53;
const EXT4_SB_OFFSET: usize = 1024;
const EXT4_MAGIC_OFF: usize = 0x38;
const EXT4_FEATURE_INCOMPAT_OFF: usize = 0x60;
const EXT4_INCOMPAT_ENCRYPT: u32 = 0x40;

const F2FS_MAGIC: u32 = 0xF2F5_2010;
const F2FS_SB_OFFSET: usize = 1024;
const F2FS_MAGIC_OFF: usize = 0x000;
const F2FS_FEATURE_OFF: usize = 0x884;
const F2FS_FEATURE_ENCRYPT: u32 = 0x8;

/// Minimum bytes needed to reach either magic.
pub const MIN_MAGIC_BYTES: usize = 1082;
/// Maximum accepted superblock sample size (1 MiB).
pub const MAX_SB_SAMPLE: usize = 1024 * 1024;

/// Filesystem family recognised on a userdata image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsKind {
    Ext4,
    F2fs,
    /// Not a recognised filesystem superblock (possibly dm-default-key encrypted).
    Unknown,
}

impl FsKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ext4 => "ext4",
            Self::F2fs => "f2fs",
            Self::Unknown => "unknown",
        }
    }
}

/// Result of inspecting a raw userdata superblock sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutInfo {
    pub kind: FsKind,
    /// Filesystem-level encryption feature flag set in the superblock.
    pub fscrypt_feature: bool,
    /// Little-endian magic value read at the expected offset (for diagnostics).
    pub magic: u32,
    /// Human-readable note.
    pub note: String,
}

fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let s = data.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let s = data.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Inspect the first bytes of a userdata image (superblock sample).
pub fn inspect_userdata(data: &[u8]) -> Result<LayoutInfo> {
    if data.len() > MAX_SB_SAMPLE {
        return Err(Error::kind(
            format!(
                "userdata superblock sample too large: {} > {MAX_SB_SAMPLE}",
                data.len()
            ),
            ErrorKind::Length,
        ));
    }
    if data.len() < MIN_MAGIC_BYTES {
        return Err(Error::kind(
            format!(
                "insufficient userdata sample: need >= {MIN_MAGIC_BYTES} bytes, got {}",
                data.len()
            ),
            ErrorKind::Length,
        ));
    }
    if let Some(magic) = read_u16_le(data, EXT4_SB_OFFSET + EXT4_MAGIC_OFF)
        && magic == EXT4_MAGIC
    {
        let feat = read_u32_le(data, EXT4_SB_OFFSET + EXT4_FEATURE_INCOMPAT_OFF)
            .ok_or_else(|| Error::kind("ext4 feature fields out of bounds", ErrorKind::Length))?;
        return Ok(LayoutInfo {
            kind: FsKind::Ext4,
            fscrypt_feature: feat & EXT4_INCOMPAT_ENCRYPT != 0,
            magic: magic as u32,
            note: format!("ext4 superblock, feature_incompat=0x{feat:08X}"),
        });
    }
    if let Some(magic) = read_u32_le(data, F2FS_SB_OFFSET + F2FS_MAGIC_OFF)
        && magic == F2FS_MAGIC
    {
        let feat = read_u32_le(data, F2FS_SB_OFFSET + F2FS_FEATURE_OFF)
            .ok_or_else(|| Error::kind("f2fs feature fields out of bounds", ErrorKind::Length))?;
        return Ok(LayoutInfo {
            kind: FsKind::F2fs,
            fscrypt_feature: feat & F2FS_FEATURE_ENCRYPT != 0,
            magic,
            note: format!("f2fs superblock, feature=0x{feat:08X}"),
        });
    }
    let hint = read_u32_le(data, 0).unwrap_or(0);
    Ok(LayoutInfo {
        kind: FsKind::Unknown,
        fscrypt_feature: false,
        magic: hint,
        note: "Unrecognized superblock (possibly encrypted by dm-default-key or vendor-specific)"
            .into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_ext4_and_f2fs_encryption_flags() {
        let mut ext4 = vec![0u8; 4096];
        ext4[0x438..0x43A].copy_from_slice(&EXT4_MAGIC.to_le_bytes());
        ext4[0x460..0x464].copy_from_slice(&0x40u32.to_le_bytes());
        let info = inspect_userdata(&ext4).unwrap();
        assert_eq!(info.kind, FsKind::Ext4);
        assert!(info.fscrypt_feature);
        assert_eq!(info.magic, EXT4_MAGIC as u32);

        let mut f2fs = vec![0u8; 4096];
        f2fs[1024..1028].copy_from_slice(&F2FS_MAGIC.to_le_bytes());
        f2fs[1024 + 0x884..1024 + 0x888].copy_from_slice(&0x8u32.to_le_bytes());
        let info = inspect_userdata(&f2fs).unwrap();
        assert_eq!(info.kind, FsKind::F2fs);
        assert!(info.fscrypt_feature);

        let raw = vec![0u8; 4096];
        let info = inspect_userdata(&raw).unwrap();
        assert_eq!(info.kind, FsKind::Unknown);
        assert!(!info.fscrypt_feature);

        assert_eq!(
            inspect_userdata(&[0u8; 100]).unwrap_err().error_kind(),
            ErrorKind::Length
        );
        assert!(inspect_userdata(&vec![0u8; MAX_SB_SAMPLE + 1]).is_err());
    }
}
