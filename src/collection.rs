//! Unified filesystem capability facade -- the single zero-coupling entry point for external projects.
//!
//! # Design goals
//!
//! External projects (such as mtkclient-rs and later ones) only need to depend on this crate's [`FsCollection`]:
//! - **bytes boundary**: all methods take `&[u8]` in and return owned data out, exposing no internal superblock /
//!   extent / inode structures, and requiring no understanding of the `RandomRead` abstraction.
//! - **stable error codes**: errors are classified structurally via [`ErrorKind`]; messages are for humans only.
//! - **capability list**: [`FsCollection::capabilities`] returns a stable token list, so callers
//!   can probe capabilities and degrade without string-matching error messages.
//! - **zero third-party dependencies**: consistent with the rest of the crate.
//!
//! No cryptography is implemented here: fscrypt AES/HKDF/CTS/XTS is the caller's responsibility;
//! this collection only hands out raw on-disk bytes (raw name / context / data units) as-is.
//!
//! # Example
//!
//! ```no_run
//! use fs_toolkit::collection::FsCollection;
//!
//! let bytes = std::fs::read("userdata.img").unwrap();
//! let c = FsCollection::new();
//! let kind = c.detect(&bytes);
//! for e in c.list_dir(&bytes, "").unwrap() {
//!     println!("{} {}", e.inode, e.name);
//! }
//! ```

use crate::api::{self, FsImage, FsKind, Overlay};
use crate::compress;
use crate::crypto::{fscrypt_policy, rsa};
use crate::error::{Error, ErrorKind, Result};
use crate::image::{bootimg, gpt, payload, sparse, superimg, vboot};
use crate::io::{MemImage, RandomRead};
use crate::traits::{DataUnit, EntryKind, FsReader};

/// Stable token for a compression codec (bytes boundary, decoupled from concrete crate-internal types).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionCodec {
    Lz4Frame,
    Gzip,
    Deflate,
    Xz,
    Bzip2,
    Zstd,
    Brotli,
}

impl CompressionCodec {
    pub fn token(self) -> &'static str {
        match self {
            Self::Lz4Frame => "lz4",
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
            Self::Xz => "xz",
            Self::Bzip2 => "bzip2",
            Self::Zstd => "zstd",
            Self::Brotli => "brotli",
        }
    }

    pub fn from_token(s: &str) -> Option<Self> {
        Some(match s.to_ascii_lowercase().as_str() {
            "lz4" | "lz4-frame" => Self::Lz4Frame,
            "gzip" | "gz" => Self::Gzip,
            "deflate" => Self::Deflate,
            "xz" | "lzma" => Self::Xz,
            "bzip2" | "bz2" => Self::Bzip2,
            "zstd" | "zst" => Self::Zstd,
            "brotli" | "br" => Self::Brotli,
            _ => return None,
        })
    }
}

/// Stable capability token (unchanged across versions, for capability probing/degradation).
pub const CAPABILITIES: &[&str] = &[
    "detect",
    "detect_checked",
    "list_dir",
    "walk_tree",
    "stat_entry",
    "read_file",
    "read_xattr",
    "raw_name_by_inode",
    "xattr_by_inode",
    "read_by_inode",
    "fscrypt_context_by_inode",
    "fs_uuid",
    "read_inode_data_units",
    "build_fs_image",
    "format_fs_image",
    "parse_vendor_boot",
    "verify_signature",
    "expand_sparse",
    "parse_gpt",
    "write_gpt",
    "build_super_metadata",
    "parse_bootimg",
    "extract_ota_payload",
    "compress",
    "decompress",
    "decompress_codec",
    "parse_fscrypt_context",
];

/// Bytes-boundary directory entry DTO: does not expose implementation details such as the internal `Entry` BTreeMap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionEntry {
    pub name: String,
    /// `d_name` raw bytes (input to fscrypt CTS ciphertext, never lossy).
    pub name_raw: Vec<u8>,
    pub path: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    pub mode: u16,
    pub inode: u64,
}

impl From<crate::traits::Entry> for CollectionEntry {
    fn from(e: crate::traits::Entry) -> Self {
        Self {
            name: e.name,
            name_raw: e.name_raw,
            path: e.path,
            is_dir: matches!(e.kind, EntryKind::Dir),
            is_symlink: matches!(e.kind, EntryKind::Symlink),
            size: e.size,
            mode: e.mode,
            inode: e.inode,
        }
    }
}

/// Serialize to compact JSON (portable export at the bytes boundary, no serde needed).
impl CollectionEntry {
    pub fn to_json_bytes(&self) -> Vec<u8> {
        let mut s = String::from("{");
        s.push_str(&format!("\"name\":{}", json_str(&self.name)));
        s.push_str(&format!(
            ",\"name_raw_hex\":{}",
            json_str(&hex(&self.name_raw))
        ));
        s.push_str(&format!(",\"path\":{}", json_str(&self.path)));
        s.push_str(&format!(",\"is_dir\":{}", self.is_dir));
        s.push_str(&format!(",\"is_symlink\":{}", self.is_symlink));
        s.push_str(&format!(",\"size\":{}", self.size));
        s.push_str(&format!(",\"mode\":{}", self.mode));
        s.push_str(&format!(",\"inode\":{}", self.inode));
        s.push('}');
        s.into_bytes()
    }
}

/// Unified filesystem capability collection. Zero-sized handle; all capabilities are instance methods.
#[derive(Debug, Clone, Copy, Default)]
pub struct FsCollection;

impl FsCollection {
    pub fn new() -> Self {
        Self
    }

    /// Stable capability list.
    pub fn capabilities(&self) -> &'static [&'static str] {
        CAPABILITIES
    }

    fn image(bytes: &[u8]) -> MemImage<&[u8]> {
        MemImage::new(bytes)
    }

    // ── detection ──────────────────────────────────────────────────────────────

    /// Detect image type; return `FsKind::Unknown` if unrecognized, without erroring.
    ///
    /// This is the lenient form kept for backward compatibility. It cannot distinguish
    /// "unrecognized format" from "truncated / damaged image". Flashing tools that must
    /// refuse damaged input should use [`FsCollection::detect_checked`] instead.
    pub fn detect(&self, bytes: &[u8]) -> FsKind {
        self.detect_checked(bytes).unwrap_or(FsKind::Unknown)
    }

    /// Detect image type with structured errors.
    ///
    /// Unlike [`FsCollection::detect`], this never collapses an I/O or parse failure into
    /// `Unknown`: unrecognized magic yields `ErrorKind::Unrecognized`, while a truncated or
    /// otherwise unreadable image yields a non-`Unrecognized` error. Use this in write/erase
    /// paths where mistaking a damaged image for an unknown one could lead to a wrong-partition
    /// operation.
    pub fn detect_checked(&self, bytes: &[u8]) -> Result<FsKind> {
        let mut io = Self::image(bytes);
        api::detect(&mut io)
    }

    // ── read-only FS capabilities ──────────────────────────────────────────────

    pub fn list_dir(&self, bytes: &[u8], path: &str) -> Result<Vec<CollectionEntry>> {
        let mut io = Self::image(bytes);
        let img = FsImage::detect(&mut io)?;
        Ok(img
            .list(&mut io, path)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    pub fn walk_tree(&self, bytes: &[u8]) -> Result<Vec<CollectionEntry>> {
        let mut io = Self::image(bytes);
        let img = FsImage::detect(&mut io)?;
        Ok(img.walk(&mut io)?.into_iter().map(Into::into).collect())
    }

    pub fn stat_entry(&self, bytes: &[u8], path: &str) -> Result<CollectionEntry> {
        let mut io = Self::image(bytes);
        let img = FsImage::detect(&mut io)?;
        Ok(img.stat(&mut io, path)?.into())
    }

    pub fn read_file(&self, bytes: &[u8], path: &str) -> Result<Vec<u8>> {
        let mut io = Self::image(bytes);
        let img = FsImage::detect(&mut io)?;
        img.read(&mut io, path)
    }

    pub fn read_xattr(&self, bytes: &[u8], path: &str, name: &str) -> Result<Option<Vec<u8>>> {
        let mut io = Self::image(bytes);
        let img = FsImage::detect(&mut io)?;
        img.xattr(&mut io, path, name)
    }

    // ── by-inode capabilities (bypassing fscrypt ciphertext paths) ─────────────

    fn with_by_inode<T>(
        &self,
        bytes: &[u8],
        f: impl FnOnce(&mut dyn FsReader) -> Result<T>,
    ) -> Result<T> {
        let mut io = Self::image(bytes);
        let kind = api::detect(&mut io)?;
        match kind {
            FsKind::Ext4 => f(&mut crate::fs::ext4::Ext4Reader::open(&mut io)?),
            FsKind::F2fs => f(&mut crate::fs::f2fs::F2fsReader::open(&mut io)?),
            FsKind::Erofs => f(&mut crate::fs::erofs::ErofsReader::open(&mut io)?),
            FsKind::Sparse | FsKind::Unknown => Err(Error::kind(
                "by-inode requires a linear filesystem image (not sparse / unknown)",
                ErrorKind::Unsupported,
            )),
        }
    }

    pub fn raw_name_by_inode(&self, bytes: &[u8], inode: u64) -> Result<Vec<u8>> {
        self.with_by_inode(bytes, |r| r.raw_name(inode))
    }

    pub fn xattr_by_inode(&self, bytes: &[u8], inode: u64, name: &str) -> Result<Option<Vec<u8>>> {
        self.with_by_inode(bytes, |r| r.xattr_by_inode(inode, name))
    }

    pub fn read_by_inode(&self, bytes: &[u8], inode: u64) -> Result<Vec<u8>> {
        self.with_by_inode(bytes, |r| r.read_by_inode(inode))
    }

    pub fn fscrypt_context_by_inode(&self, bytes: &[u8], inode: u64) -> Result<Option<Vec<u8>>> {
        self.with_by_inode(bytes, |r| r.fscrypt_context_by_inode(inode))
    }

    pub fn fs_uuid(&self, bytes: &[u8]) -> Result<[u8; 16]> {
        self.with_by_inode(bytes, |r| r.fs_uuid())
    }

    pub fn read_inode_data_units(&self, bytes: &[u8], inode: u64) -> Result<Vec<DataUnit>> {
        self.with_by_inode(bytes, |r| r.read_inode_data_units(inode))
    }

    // ── write side ──────────────────────────────────────────────────────────────

    /// Build a new image from a baseline image + overlay spec (read-modify-rebuild).
    /// See [`overlay_from_bytes`] for the spec format. Total size is taken from the baseline image length.
    pub fn build_fs_image(&self, seed: &[u8], spec: &[u8]) -> Result<Vec<u8>> {
        let mut io = Self::image(seed);
        let img = FsImage::detect(&mut io)?;
        let overlay = overlay_from_bytes(spec)?;
        let total = io.size();
        let mut out = Vec::new();
        img.commit(&mut io, &overlay, total, &mut out)?;
        Ok(out)
    }

    /// Produce a freshly formatted (empty) image of `kind` with target size `total_size`.
    ///
    /// Supported today: `F2fs` — emits a valid minimal f2fs structure prefix (SB/CP/SIT/NAT/SSA/
    /// root inode/root dir, ~16 MiB); the remainder is zero-filled by the flashing layer, which
    /// keeps large partitions from being materialised in memory. `ext4` / `erofs` / `sparse` /
    /// `unknown` return `ErrorKind::Unsupported` explicitly rather than a bogus image.
    pub fn format_fs_image(&self, kind: FsKind, total_size: u64) -> Result<Vec<u8>> {
        match kind {
            FsKind::F2fs => {
                use crate::traits::FsEraser;
                let mut eraser = crate::fs::f2fs::F2fsEraser;
                let mut out = Vec::new();
                eraser.format(total_size, &mut out)?;
                Ok(out)
            }
            other => Err(Error::kind(
                format!(
                    "format_fs_image not implemented for {}; use build_fs_image with an empty overlay",
                    other.as_str()
                ),
                ErrorKind::Unsupported,
            )),
        }
    }

    // ── image / container layer ────────────────────────────────────────────────

    /// Expand an Android sparse image into a linear image. DONT_CARE is zero-filled, FILL repeats a 4-byte LE pattern.
    pub fn expand_sparse(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        let sp = sparse::SparseImage::parse(bytes).map_err(|e| Error::msg(e.to_string()))?;
        // a CRC chunk must be verified first: otherwise a truncated/bit-flipped sparse image would silently expand into wrong data.
        sp.verify_crc()
            .map_err(|e| Error::kind(format!("sparse CRC check failed: {e}"), ErrorKind::Crc))?;
        let total =
            usize::try_from(sp.expanded_size()).map_err(|_| Error::msg("sparse size overflow"))?;
        let mut out = vec![0u8; total];
        let mut pos = 0usize;
        for chunk in sp.chunks() {
            match chunk {
                sparse::SparseChunk::Raw(data) => {
                    if pos + data.len() > total {
                        return Err(Error::kind(
                            "sparse RAW chunk out of bounds",
                            ErrorKind::Length,
                        ));
                    }
                    out[pos..pos + data.len()].copy_from_slice(data);
                    pos += data.len();
                }
                sparse::SparseChunk::Fill { value, bytes } => {
                    let n = usize::try_from(bytes).map_err(|_| Error::msg("FILL size overflow"))?;
                    if pos + n > total {
                        return Err(Error::kind(
                            "sparse FILL chunk out of bounds",
                            ErrorKind::Length,
                        ));
                    }
                    let w = value.to_le_bytes();
                    for slot in out[pos..pos + n].chunks_mut(4) {
                        let k = slot.len().min(4);
                        slot.copy_from_slice(&w[..k]);
                    }
                    pos += n;
                }
                sparse::SparseChunk::DontCare(bytes) => {
                    let n = usize::try_from(bytes)
                        .map_err(|_| Error::msg("DONT_CARE size overflow"))?;
                    if pos + n > total {
                        return Err(Error::kind(
                            "sparse DONT_CARE chunk out of bounds",
                            ErrorKind::Length,
                        ));
                    }
                    pos += n; // out is already all-zero
                }
                sparse::SparseChunk::Crc(_) => {}
            }
        }
        Ok(out)
    }

    pub fn parse_gpt(&self, bytes: &[u8]) -> Result<Vec<gpt::GptEntry>> {
        Ok(gpt::parse(bytes)?.entries)
    }

    pub fn write_gpt(
        &self,
        entries: &[gpt::GptEntry],
        disk_sectors: u64,
        sector_size: u64,
    ) -> Result<Vec<u8>> {
        gpt::build(entries, disk_sectors, sector_size)
    }

    pub fn parse_vendor_boot(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        let mut io = Self::image(bytes);
        let h = vboot::open(&mut io)?;
        Ok(vendor_boot_to_json(&h))
    }

    pub fn parse_bootimg_header(&self, bytes: &[u8]) -> Result<bootimg::BootHeader> {
        let mut io = Self::image(bytes);
        bootimg::open(&mut io)
    }

    pub fn extract_ota_payload(
        &self,
        payload_bytes: &[u8],
        data: &[u8],
        partition: &str,
    ) -> Result<Vec<u8>> {
        let mut pio = Self::image(payload_bytes);
        let p = payload::Payload::parse(&mut pio)?;
        let mut dio = Self::image(data);
        p.extract(&mut dio, partition)
    }

    pub fn build_super_metadata(
        &self,
        spec: &superimg::LpMetadataSpec,
        total_size: u64,
    ) -> Result<Vec<u8>> {
        Ok(superimg::build_super(spec, total_size)?.0)
    }

    // ── compression / crypto helpers ───────────────────────────────────────────

    /// Compress by a stable codec token. Supports `lz4` / `gzip` / `deflate` / `xz` / `bzip2` / `zstd`.
    ///
    /// Tokens match [`CompressionCodec`]; unknown tokens return `ErrorKind::Unsupported`.
    pub fn compress(&self, codec: &str, bytes: &[u8]) -> Result<Vec<u8>> {
        let c = CompressionCodec::from_token(codec).ok_or_else(|| {
            Error::kind(
                format!("unknown compression codec: {codec}"),
                ErrorKind::Unsupported,
            )
        })?;
        match c {
            CompressionCodec::Lz4Frame => Ok(compress::lz4_frame_compress(bytes)),
            CompressionCodec::Gzip => Ok(compress::gzip_compress(bytes)),
            CompressionCodec::Deflate => Ok(zlib_wrap(bytes)),
            CompressionCodec::Xz => compress::xz_compress(bytes),
            CompressionCodec::Bzip2 => compress::bzip2_compress(bytes),
            CompressionCodec::Zstd => compress::zstd_compress(bytes),
            CompressionCodec::Brotli => Err(Error::kind(
                "brotli encoding is not provided (decoder only)",
                ErrorKind::Unsupported,
            )),
        }
    }

    /// Decompress (auto-detected by magic), bytes boundary.
    pub fn decompress(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        compress::decompress_auto(bytes)
    }

    /// Decompress with an explicit codec token (required for magic-less formats like brotli).
    pub fn decompress_codec(&self, codec: &str, bytes: &[u8]) -> Result<Vec<u8>> {
        let c = CompressionCodec::from_token(codec).ok_or_else(|| {
            Error::kind(
                format!("unknown compression codec: {codec}"),
                ErrorKind::Unsupported,
            )
        })?;
        match c {
            CompressionCodec::Brotli => compress::brotli::decompress(bytes),
            _ => self.decompress(bytes),
        }
    }

    /// Parse an fscrypt context into JSON bytes (parse only, no decryption).
    pub fn parse_fscrypt_context(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        let c = fscrypt_policy::parse_context(bytes)?;
        let mut s = String::from("{");
        s.push_str(&format!("\"version\":{},", c.version));
        s.push_str(&format!("\"contents_mode\":{},", c.contents_mode));
        s.push_str(&format!("\"filenames_mode\":{},", c.filenames_mode));
        s.push_str(&format!("\"flags\":{},", c.flags));
        s.push_str(&format!(
            "\"master_key_identifier_hex\":{},",
            json_str(&hex(&c.master_key_identifier))
        ));
        s.push_str(&format!("\"nonce_hex\":{}", json_str(&hex(&c.nonce))));
        s.push('}');
        Ok(s.into_bytes())
    }

    /// PKCS#1 v1.5 / SHA-256 signature verification (X.509 DER cert -> SPKI -> modulus/exponent).
    pub fn verify_signature(&self, data: &[u8], sig: &[u8], cert: &[u8]) -> Result<()> {
        let spki = rsa::extract_spki_from_cert(cert)?;
        let (modulus, exponent) = rsa::parse_rsa_public_key_der(&spki)?;
        rsa::verify_pkcs1_sha256(data, sig, &modulus, &exponent)
    }
}

/// Parse a stable overlay spec byte stream into an `Overlay`.
///
/// Format: UTF-8 text, one operation per line:
/// - `PUT <path> <hex>`: add/replace file contents (hex encoded)
/// - `DELETE <path>`: delete
/// - `MKDIR <path>`: create directory
/// - blank lines and lines starting with `#` are ignored.
pub fn overlay_from_bytes(spec: &[u8]) -> Result<Overlay> {
    let text = std::str::from_utf8(spec)
        .map_err(|_| Error::kind("overlay spec is not UTF-8", ErrorKind::Invalid))?;
    let mut ov = Overlay::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(3, ' ');
        let op = parts.next().unwrap_or("");
        let path = parts.next().ok_or_else(|| {
            Error::kind(
                format!("overlay spec line {} missing path", i + 1),
                ErrorKind::Invalid,
            )
        })?;
        match op {
            "PUT" => {
                let hex_s = parts.next().ok_or_else(|| {
                    Error::kind(
                        format!("overlay spec line {} missing hex", i + 1),
                        ErrorKind::Invalid,
                    )
                })?;
                let data = unhex(hex_s).ok_or_else(|| {
                    Error::kind(
                        format!("overlay spec line {} invalid hex", i + 1),
                        ErrorKind::Invalid,
                    )
                })?;
                ov.put(path, data);
            }
            "DELETE" => {
                ov.delete(path);
            }
            "MKDIR" => {
                ov.mkdir(path);
            }
            other => {
                return Err(Error::kind(
                    format!("overlay spec unknown operation: {other}"),
                    ErrorKind::Invalid,
                ));
            }
        }
    }
    Ok(ov)
}

/// vendor_boot header -> compact JSON bytes.
fn vendor_boot_to_json(h: &vboot::VendorBootHeader) -> Vec<u8> {
    let parts = |p: &vboot::Part| format!("{{\"offset\":{},\"size\":{}}}", p.offset, p.size);
    let mut s = String::from("{");
    s.push_str(&format!("\"version\":{},", h.version));
    s.push_str(&format!("\"page_size\":{},", h.page_size));
    s.push_str(&format!("\"header_size\":{},", h.header_size));
    s.push_str(&format!("\"name\":{},", json_str(&h.name)));
    s.push_str(&format!("\"cmdline\":{},", json_str(&h.cmdline)));
    s.push_str(&format!("\"dtb_addr\":{},", h.dtb_addr));
    s.push_str(&format!("\"vendor_ramdisk\":{},", parts(&h.vendor_ramdisk)));
    s.push_str(&format!("\"dtb\":{},", parts(&h.dtb)));
    s.push_str(&format!("\"table\":{},", parts(&h.table)));
    s.push_str(&format!("\"bootconfig\":{}", parts(&h.bootconfig)));
    s.push('}');
    s.into_bytes()
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn hex(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 0xF) as usize] as char);
    }
    s
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

/// Wrap raw DEFLATE in a zlib container (RFC 1950) so `decompress` can auto-detect it.
fn zlib_wrap(data: &[u8]) -> Vec<u8> {
    let raw = compress::deflate_compress(data);
    let mut a = 1u32;
    let mut b = 0u32;
    for &x in data {
        a = (a + x as u32) % 65521;
        b = (b + a) % 65521;
    }
    let adler = (b << 16) | a;
    let mut out = Vec::with_capacity(raw.len() + 6);
    out.extend_from_slice(&[0x78, 0x9C]); // CMF=0x78, FLG=0x9C (FCHECK valid, default level)
    out.extend_from_slice(&raw);
    out.extend_from_slice(&adler.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_are_stable_and_unique() {
        let caps = FsCollection::new().capabilities();
        assert!(caps.len() >= 25);
        let mut seen = std::collections::BTreeSet::new();
        for c in caps {
            assert!(seen.insert(*c), "duplicate token: {c}");
        }
    }

    #[test]
    fn detect_unknown_never_errors() {
        let c = FsCollection::new();
        assert_eq!(c.detect(&[]), FsKind::Unknown);
        assert_eq!(c.detect(&[0u8; 4096]), FsKind::Unknown);
        assert_eq!(FsKind::from_token("EXT4"), FsKind::Ext4);
        assert_eq!(FsKind::from_token("???"), FsKind::Unknown);
    }

    #[test]
    fn detect_checked_distinguishes_unknown_from_damaged() {
        let c = FsCollection::new();
        // Well-formed length but unrecognized magic -> Unrecognized (not silently Unknown).
        let e = c.detect_checked(&[0u8; 4096]).unwrap_err();
        assert_eq!(e.error_kind(), ErrorKind::Unrecognized);
        // Truncated image: too short to read the superblock at offset 1024 -> IO/Length error,
        // must NOT be collapsed into Unrecognized.
        let e = c.detect_checked(&[0u8; 16]).unwrap_err();
        assert_ne!(e.error_kind(), ErrorKind::Unrecognized);
        // Lenient detect still returns Unknown for both (backward compatible).
        assert_eq!(c.detect(&[0u8; 4096]), FsKind::Unknown);
        assert_eq!(c.detect(&[0u8; 16]), FsKind::Unknown);
    }

    #[test]
    fn format_fs_image_contract() {
        let c = FsCollection::new();
        // f2fs: a real, non-empty structure prefix is produced.
        let img = c.format_fs_image(FsKind::F2fs, 64 * 1024 * 1024).unwrap();
        assert!(!img.is_empty(), "f2fs format must emit structure bytes");
        assert_eq!(
            c.detect(&img),
            FsKind::F2fs,
            "formatted image must be detectable"
        );
        // Everything else: explicit Unsupported, never a bogus image.
        for k in [FsKind::Ext4, FsKind::Erofs, FsKind::Sparse, FsKind::Unknown] {
            let e = c.format_fs_image(k, 64 * 1024 * 1024).unwrap_err();
            assert_eq!(e.error_kind(), ErrorKind::Unsupported, "{:?}", k);
        }
    }

    #[test]
    fn overlay_from_bytes_parses_all_ops() {
        let spec = b"# comment\nPUT /a/b.txt 68656c6c6f\nMKDIR /d\nDELETE /old\n";
        let ov = overlay_from_bytes(spec).unwrap();
        assert_eq!(ov.summary(), (1, 1, 1, 0));
        assert!(overlay_from_bytes(b"PUT /x zz").is_err());
        assert!(overlay_from_bytes(b"WHAT /x").is_err());
    }

    #[test]
    fn collection_entry_json_roundtrip_shape() {
        let e = CollectionEntry {
            name: "a\"b".into(),
            name_raw: vec![0xFF, 0xFE],
            path: "/a".into(),
            is_dir: false,
            is_symlink: false,
            size: 3,
            mode: 0o100644,
            inode: 42,
        };
        let j = String::from_utf8(e.to_json_bytes()).unwrap();
        assert!(j.contains("a\\\"b"), "escaped quote: {j}");
        assert!(j.contains("\"name_raw_hex\":\"fffe\""));
        assert!(j.contains("\"inode\":42"));
    }

    #[test]
    fn fscrypt_context_json_shape() {
        let c = FsCollection::new();
        let mut v = vec![2u8, 1, 4, 0];
        v.extend_from_slice(&[0u8; 4]);
        v.extend_from_slice(&[0x11u8; 16]);
        v.extend_from_slice(&[0x22u8; 16]);
        let j = String::from_utf8(c.parse_fscrypt_context(&v).unwrap()).unwrap();
        assert!(j.contains("\"version\":2"));
        assert!(j.contains("\"filenames_mode\":4"));
    }

    #[test]
    fn compress_codec_tokens_roundtrip() {
        for c in [
            CompressionCodec::Lz4Frame,
            CompressionCodec::Gzip,
            CompressionCodec::Deflate,
            CompressionCodec::Xz,
            CompressionCodec::Bzip2,
            CompressionCodec::Zstd,
        ] {
            assert_eq!(CompressionCodec::from_token(c.token()), Some(c));
        }
        assert_eq!(CompressionCodec::from_token("???"), None);
    }

    #[test]
    fn facade_compress_decompress_bzip2() {
        let c = FsCollection::new();
        let data = b"facade bzip2 roundtrip ".repeat(100);
        let z = c.compress("bzip2", &data).unwrap();
        assert_eq!(&z[0..3], b"BZh");
        assert_eq!(c.decompress(&z).unwrap(), data);
        assert!(c.compress("??", &data).is_err());
    }

    #[test]
    fn expand_sparse_detects_corrupted_payload() {
        // regression: a tampered sparse image with a CRC chunk must be rejected, not silently expanded into wrong data.
        use crate::image::sparse::SparseImage;
        let raw = b"0123456789ABCDEF".repeat(64); // 1024 bytes, non-zero and non-uniform -> RAW chunk
        let mut sparse = Vec::new();
        SparseImage::write(&raw, 4096, &mut sparse).unwrap();

        let c = FsCollection::new();
        let expanded = c.expand_sparse(&sparse).unwrap();
        assert_eq!(
            &expanded[..raw.len()],
            &raw[..],
            "valid sparse should expand correctly"
        );

        // tamper with one data byte (after the 28-byte sparse header + 12-byte chunk header comes RAW data).
        let mut bad = sparse.clone();
        bad[40] ^= 0xFF;
        assert!(
            c.expand_sparse(&bad).is_err(),
            "CRC mismatch must be rejected"
        );
    }
}
