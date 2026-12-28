//! Pure image pre-flight classification (`probe`).
//!
//! Answers "what kind of image is this, and is its header structurally sane?" before any
//! destructive flash. Reads only a caller-supplied header slice (no files, no IO). An
//! unrecognised magic is always classified as [`ImageKind::Raw`] — never guessed as a
//! specific filesystem — and a truncated/corrupt recognised header is reported in
//! [`ImageProbe::header_error`] rather than silently accepted.

use super::bootimg;
use super::gpt;

/// Image kind inferred from leading magic bytes / superblock markers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageKind {
    /// Android sparse container (`0xED26FF3A`).
    Sparse,
    /// Android boot / recovery / init_boot image (`ANDROID!`).
    Boot,
    /// GPT protected MBR / EFI header (`EFI PART` at LBA1 or offset 0).
    Gpt,
    /// ext4 superblock magic (`0xEF53` at offset `0x438`).
    Ext4,
    /// erofs superblock magic.
    Erofs,
    /// f2fs superblock magic (`0xF2F52010`).
    F2fs,
    /// No recognised magic — opaque raw partition image.
    Raw,
}

impl ImageKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sparse => "sparse",
            Self::Boot => "boot",
            Self::Gpt => "gpt",
            Self::Ext4 => "ext4",
            Self::Erofs => "erofs",
            Self::F2fs => "f2fs",
            Self::Raw => "raw",
        }
    }

    /// True when this kind has a verifiable structural header checked by `probe`.
    pub const fn has_checked_header(self) -> bool {
        matches!(self, Self::Sparse | Self::Boot | Self::Gpt)
    }
}

/// Structural verdict for one image header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageProbe {
    pub kind: ImageKind,
    /// Header-level error, if any. `None` means the header looks structurally sane.
    pub header_error: Option<String>,
    /// Human-readable detail (declared sizes / counts) for reports.
    pub detail: String,
}

impl ImageProbe {
    pub fn is_ok(&self) -> bool {
        self.header_error.is_none()
    }
}

/// Compatibility alias for callers using the mtkclient name.
pub type ImageCheck = ImageProbe;

const SPARSE_MAGIC: u32 = 0xED26_FF3A;
const SPARSE_HEADER_SIZE: usize = 28;
const EXT4_MAGIC: u16 = 0xEF53;
const EROFS_MAGIC_LEGACY: u32 = 0xE852_2D01;
const EROFS_MAGIC_V1: u32 = 0xE0F5_E1E2;
const F2FS_MAGIC: u32 = 0xF2F5_2010;

fn le_u16(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn le_u32(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Classify an image from its header bytes and validate the header if recognised.
pub fn probe(header: &[u8]) -> ImageProbe {
    if header.is_empty() {
        return ImageProbe {
            kind: ImageKind::Raw,
            header_error: Some("image is empty".into()),
            detail: "0 bytes".into(),
        };
    }

    // Android sparse magic at offset 0.
    if le_u32(header, 0) == Some(SPARSE_MAGIC) {
        return probe_sparse(header);
    }

    // Boot / recovery magic is the 8-byte "ANDROID!" at offset 0.
    if header.len() >= 8 && &header[..8] == b"ANDROID!" {
        return probe_boot(header);
    }

    // erofs: standard superblock magic at offset 1024 (+1024..+1028), plus the legacy
    // offset-0 marker used by earlier tooling.
    if le_u32(header, 0) == Some(EROFS_MAGIC_LEGACY)
        || le_u32(header, 1024) == Some(EROFS_MAGIC_V1)
        || le_u32(header, 0) == Some(EROFS_MAGIC_V1)
    {
        return ImageProbe {
            kind: ImageKind::Erofs,
            header_error: None,
            detail: "erofs superblock magic".into(),
        };
    }

    // f2fs: standard superblock at offset 1024; also accept offset 0 for header-slice callers.
    if le_u32(header, 1024) == Some(F2FS_MAGIC) || le_u32(header, 0) == Some(F2FS_MAGIC) {
        return ImageProbe {
            kind: ImageKind::F2fs,
            header_error: None,
            detail: "f2fs superblock magic 0xF2F52010".into(),
        };
    }

    // ext4 magic at 0x438 (superblock starts at 1024).
    if le_u16(header, 0x438) == Some(EXT4_MAGIC) {
        return ImageProbe {
            kind: ImageKind::Ext4,
            header_error: None,
            detail: "ext4 superblock magic 0xEF53 @0x438".into(),
        };
    }

    // GPT header at LBA1 (normally byte 512) or offset 0.
    if header.get(512..520) == Some(b"EFI PART") || header.get(0..8) == Some(b"EFI PART") {
        return probe_gpt(header);
    }

    ImageProbe {
        kind: ImageKind::Raw,
        header_error: None,
        detail: format!(
            "unrecognized magic; treating as raw image ({} byte header)",
            header.len()
        ),
    }
}

/// Alias of [`probe`] matching the mtkclient `check_header` name.
pub fn check_header(header: &[u8]) -> ImageProbe {
    probe(header)
}

fn probe_sparse(header: &[u8]) -> ImageProbe {
    if header.len() < SPARSE_HEADER_SIZE {
        return ImageProbe {
            kind: ImageKind::Sparse,
            header_error: Some("sparse header shorter than 28 bytes".into()),
            detail: format!("only {} bytes", header.len()),
        };
    }
    let major = le_u16(header, 4).unwrap_or(0);
    let minor = le_u16(header, 6).unwrap_or(0);
    let file_hdr_sz = le_u16(header, 8).unwrap_or(0) as u32;
    let chunk_hdr_sz = le_u16(header, 10).unwrap_or(0) as u32;
    let blk_sz = le_u32(header, 12).unwrap_or(0);
    let total_blk = le_u32(header, 16).unwrap_or(0);
    let total_chunks = le_u32(header, 20).unwrap_or(0);
    let mut errors = Vec::new();
    if file_hdr_sz < 28 {
        errors.push(format!("file_hdr_sz={file_hdr_sz} < 28"));
    }
    if chunk_hdr_sz < 12 {
        errors.push(format!("chunk_hdr_sz={chunk_hdr_sz} < 12"));
    }
    if !matches!(
        blk_sz,
        0 | 512 | 1024 | 2048 | 4096 | 8192 | 16384 | 32768 | 65536
    ) {
        errors.push(format!("blk_sz={blk_sz} is not a supported power of two"));
    }
    ImageProbe {
        kind: ImageKind::Sparse,
        header_error: (!errors.is_empty()).then(|| errors.join("; ")),
        detail: format!(
            "sparse v{major}.{minor} blk_sz={blk_sz} total_blk={total_blk} total_chunks={total_chunks} file_hdr_sz={file_hdr_sz}"
        ),
    }
}

fn probe_boot(header: &[u8]) -> ImageProbe {
    // Use the real boot header parser for structural validation; this catches truncated
    // headers and invalid page sizes while sharing one source of truth with bootimg.
    match bootimg::parse_header(header) {
        Ok(h) => ImageProbe {
            kind: ImageKind::Boot,
            header_error: None,
            detail: format!(
                "boot v{} page_size={} kernel={}B ramdisk={}B cmdline={:?}",
                h.version.as_u32(),
                h.page_size,
                h.kernel.size,
                h.ramdisk.size,
                h.cmdline
            ),
        },
        Err(e) => ImageProbe {
            kind: ImageKind::Boot,
            header_error: Some(e.message().to_string()),
            detail: "missing or invalid Android boot header".into(),
        },
    }
}

fn probe_gpt(header: &[u8]) -> ImageProbe {
    let off = if header.get(512..520) == Some(b"EFI PART") {
        512
    } else {
        0
    };
    if header.len() < off + gpt::HEADER_SIZE as usize {
        return ImageProbe {
            kind: ImageKind::Gpt,
            header_error: Some("GPT header shorter than 92 bytes".into()),
            detail: format!("magic @{off}, only {} bytes", header.len()),
        };
    }
    let revision = le_u32(header, off + 8).unwrap_or(0);
    let header_size = le_u32(header, off + 12).unwrap_or(0);
    let num_entries = le_u32(header, off + 80).unwrap_or(0);
    let entry_size = le_u32(header, off + 84).unwrap_or(0);
    let mut errors = Vec::new();
    if header_size < gpt::HEADER_SIZE {
        errors.push(format!("header_size={header_size} < 92"));
    }
    if num_entries == 0 || num_entries > 1024 {
        errors.push(format!("num_entries={num_entries} out of bounds"));
    }
    if entry_size != 0 && entry_size < gpt::ENTRY_SIZE {
        errors.push(format!("entry_size={entry_size} < 128"));
    }
    ImageProbe {
        kind: ImageKind::Gpt,
        header_error: (!errors.is_empty()).then(|| errors.join("; ")),
        detail: format!(
            "GPT rev=0x{revision:08X} header_size={header_size} num_entries={num_entries} entry_size={entry_size}"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sparse_header(blk_sz: u32) -> Vec<u8> {
        let mut h = vec![0u8; 32];
        h[..4].copy_from_slice(&SPARSE_MAGIC.to_le_bytes());
        h[4..6].copy_from_slice(&28u16.to_le_bytes());
        h[8..10].copy_from_slice(&28u16.to_le_bytes());
        h[10..12].copy_from_slice(&12u16.to_le_bytes());
        h[12..16].copy_from_slice(&blk_sz.to_le_bytes());
        h
    }

    #[test]
    fn detects_all_known_kinds() {
        assert_eq!(probe(&sparse_header(4096)).kind, ImageKind::Sparse);
        assert_eq!(probe(b"ANDROID!xxxx").kind, ImageKind::Boot);
        let mut erofs = vec![0u8; 1100];
        erofs[1024..1028].copy_from_slice(&EROFS_MAGIC_V1.to_le_bytes());
        assert_eq!(probe(&erofs).kind, ImageKind::Erofs);
        let mut f2fs = vec![0u8; 1100];
        f2fs[1024..1028].copy_from_slice(&F2FS_MAGIC.to_le_bytes());
        assert_eq!(probe(&f2fs).kind, ImageKind::F2fs);
        let mut ext4 = vec![0u8; 0x440];
        ext4[0x438..0x43A].copy_from_slice(&EXT4_MAGIC.to_le_bytes());
        assert_eq!(probe(&ext4).kind, ImageKind::Ext4);
        assert_eq!(probe(b"unknown data").kind, ImageKind::Raw);
    }

    #[test]
    fn detects_gpt_at_lba1() {
        let mut h = vec![0u8; 512 + 100];
        h[512..520].copy_from_slice(b"EFI PART");
        h[524..528].copy_from_slice(&92u32.to_le_bytes());
        h[592..596].copy_from_slice(&128u32.to_le_bytes());
        h[596..600].copy_from_slice(&128u32.to_le_bytes());
        let c = probe(&h);
        assert_eq!(c.kind, ImageKind::Gpt);
        assert!(c.header_error.is_none(), "{c:?}");
    }

    #[test]
    fn rejects_corrupt_headers_and_empty() {
        let c = probe(&sparse_header(7));
        assert_eq!(c.kind, ImageKind::Sparse);
        assert!(c.header_error.is_some());
        let mut b = b"ANDROID!".to_vec();
        b.extend_from_slice(&[0u8; 600]);
        let c = probe(&b);
        assert_eq!(c.kind, ImageKind::Boot);
        assert!(c.header_error.is_some());
        let c = probe(&[]);
        assert_eq!(c.kind, ImageKind::Raw);
        assert!(c.header_error.is_some());
        let c = probe(&[0x3A, 0xFF, 0x26, 0xED]);
        assert_eq!(c.kind, ImageKind::Sparse);
        assert!(c.header_error.is_some());
        let c = probe(b"opaque partition payload");
        assert_eq!(c.kind, ImageKind::Raw);
        assert!(c.header_error.is_none());
        assert!(!c.kind.has_checked_header());
    }

    #[test]
    fn valid_boot_header_passes() {
        let mut h = vec![0u8; 2048];
        h[..8].copy_from_slice(b"ANDROID!");
        h[8..12].copy_from_slice(&4096u32.to_le_bytes());
        h[16..20].copy_from_slice(&2048u32.to_le_bytes());
        h[36..40].copy_from_slice(&2048u32.to_le_bytes());
        h[40..44].copy_from_slice(&0u32.to_le_bytes());
        let c = probe(&h);
        assert_eq!(c.kind, ImageKind::Boot);
        assert!(c.header_error.is_none(), "{c:?}");
    }
}
