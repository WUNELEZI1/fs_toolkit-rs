//! Android boot / recovery image parsing, unpacking and packing (v0~v4), zero external dependencies.
//!
//! References AOSP `system/tools/mkbootimg/include/bootimg/bootimg.h` and `mkbootimg.py`.
//! Parses only headers and partition slice offsets, no whole-image residency; ramdisk decompression goes through
//! [`fs_toolkit_archive::compress::decompress_auto`], cpio parsing through [`fs_toolkit_archive::archive::cpio`].
//!
//! Layout essentials:
//! - v0~v2: header 1632/1648/1660 bytes, padded to `page_size`; kernel / ramdisk / second
//!   / recovery_dtbo / dtb aligned to pages in order.
//! - v3/v4: header 1580/1584 bytes, page size fixed at 4096; kernel / ramdisk / signature
//!   aligned to pages in order; no second / dtb / dtbo (dtb moved into vendor_boot).
//! - v3/v4's `page_size` is not in the header, `header_version` is at 40, cmdline is 1536 bytes.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use fs_toolkit_base::error::{Error, Result};
use fs_toolkit_base::io::RandomRead;

pub use super::boot_os::{compose_boot_os_version, encode_os_patch_level, encode_os_version};

const BOOT_MAGIC: &[u8; 8] = b"ANDROID!";
const BOOT_NAME_SIZE: usize = 16;
const BOOT_ARGS_SIZE: usize = 512;
const BOOT_EXTRA_ARGS_SIZE: usize = 1024;
const V3_CMDLINE_SIZE: usize = BOOT_ARGS_SIZE + BOOT_EXTRA_ARGS_SIZE; // 1536

const V0_HEADER_SIZE: u32 = 1632;
const V3_HEADER_SIZE: u32 = 1580;
const V4_HEADER_SIZE: u32 = 1584;
const V3_PAGE_SIZE: u32 = 4096;

/// header version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    V0,
    V1,
    V2,
    V3,
    V4,
}

impl Version {
    pub fn from_u32(v: u32) -> Result<Self> {
        Ok(match v {
            0 => Self::V0,
            1 => Self::V1,
            2 => Self::V2,
            3 => Self::V3,
            4 => Self::V4,
            _ => return Err(Error::msg(format!("unknown boot header version {v}"))),
        })
    }

    pub fn as_u32(self) -> u32 {
        match self {
            Self::V0 => 0,
            Self::V1 => 1,
            Self::V2 => 2,
            Self::V3 => 3,
            Self::V4 => 4,
        }
    }

    fn is_legacy(self) -> bool {
        matches!(self, Self::V0 | Self::V1 | Self::V2)
    }

    pub fn default_header_size(self) -> u32 {
        match self {
            Self::V0 => V0_HEADER_SIZE,
            Self::V1 => 1648,
            Self::V2 => 1660,
            Self::V3 => V3_HEADER_SIZE,
            Self::V4 => V4_HEADER_SIZE,
        }
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            match self {
                Self::V0 => "v0",
                Self::V1 => "v1",
                Self::V2 => "v2",
                Self::V3 => "v3",
                Self::V4 => "v4",
            }
        )
    }
}

/// a partition's location within the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Part {
    pub offset: u64,
    pub size: u64,
}

/// boot image header parse result.
#[derive(Debug, Clone)]
pub struct BootHeader {
    pub version: Version,
    pub page_size: u32,
    pub header_size: u32,
    pub kernel: Part,
    pub ramdisk: Part,
    pub second: Part,
    pub dtb: Part,
    pub dtbo: Part,
    /// v4's AVB signature partition.
    pub signature: Part,
    pub name: String,
    pub cmdline: String,
    pub extra_cmdline: String,
    pub os_version: u32,
    pub kernel_addr: u32,
    pub ramdisk_addr: u32,
    pub second_addr: u32,
    pub tags_addr: u32,
    pub dtb_addr: u64,
    pub recovery_dtbo_offset: u64,
    /// the 8 u32 image ids of v0~v2; empty for v3/v4.
    pub id: [u32; 8],
    /// v3/v4's `reserved[4]`.
    pub reserved: [u32; 4],
}

/// Get raw bytes by partition name: kernel / ramdisk / second / dtb / dtbo / signature.
pub const PART_NAMES: [&str; 6] = ["kernel", "ramdisk", "second", "dtb", "dtbo", "signature"];

fn align_up(x: u64, a: u64) -> u64 {
    if a == 0 {
        return x;
    }
    x.div_ceil(a) * a
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).trim().to_string()
}

fn rd32(buf: &[u8], off: usize) -> Result<u32> {
    buf.get(off..off + 4)
        .map(|s| u32::from_le_bytes(s.try_into().expect("len=4")))
        .ok_or_else(|| Error::msg(format!("boot header out-of-bounds read @{}", off)))
}

fn rd64(buf: &[u8], off: usize) -> Result<u64> {
    buf.get(off..off + 8)
        .map(|s| u64::from_le_bytes(s.try_into().expect("len=8")))
        .ok_or_else(|| Error::msg(format!("boot header out-of-bounds read @{}", off)))
}

/// Parse the boot header from the first 4096 bytes (page size, partition offsets).
pub fn parse_header(buf: &[u8]) -> Result<BootHeader> {
    if buf.len() < 48 {
        return Err(Error::msg("boot image header smaller than 48 bytes"));
    }
    if &buf[0..8] != BOOT_MAGIC {
        return Err(Error::msg(format!("boot magic error: {:02X?}", &buf[0..8])));
    }
    let version = Version::from_u32(rd32(buf, 40)?)?;
    if version.is_legacy() {
        parse_legacy(buf, version)
    } else {
        parse_modern(buf, version)
    }
}

fn parse_legacy(buf: &[u8], version: Version) -> Result<BootHeader> {
    let page_size = rd32(buf, 36)?;
    if page_size == 0 || !page_size.is_power_of_two() {
        return Err(Error::msg(format!("invalid page_size: {page_size}")));
    }
    let header_size = if version == Version::V0 {
        V0_HEADER_SIZE
    } else {
        rd32(buf, 1644)?
    };
    let ps = page_size as u64;
    let kernel_size = rd32(buf, 8)? as u64;
    let ramdisk_size = rd32(buf, 16)? as u64;
    let second_size = rd32(buf, 24)? as u64;

    let kernel_off = ps;
    let ramdisk_off = kernel_off + align_up(kernel_size, ps);
    let second_off = ramdisk_off + align_up(ramdisk_size, ps);
    let mut cur = second_off + align_up(second_size, ps);

    let (dtbo, dtb) = if version == Version::V0 {
        (Part::default(), Part::default())
    } else {
        let dtbo_size = rd32(buf, 1632)? as u64;
        let dtbo_offset_field = rd64(buf, 1636)?;
        let dtbo_off = if dtbo_size == 0 {
            0
        } else if dtbo_offset_field != 0 {
            // prefer in-header offsets (written by mkbootimg), otherwise use sequential layout.
            dtbo_offset_field
        } else {
            align_up(cur, ps)
        };
        if dtbo_size > 0 {
            cur = align_up(cur, ps) + align_up(dtbo_size, ps);
        }
        let dtb_size = if version == Version::V2 {
            rd32(buf, 1648)? as u64
        } else {
            0
        };
        let dtb_off = if dtb_size > 0 { align_up(cur, ps) } else { 0 };
        (
            Part {
                offset: dtbo_off,
                size: dtbo_size,
            },
            Part {
                offset: dtb_off,
                size: dtb_size,
            },
        )
    };

    let mut id = [0u32; 8];
    for (i, slot) in id.iter_mut().enumerate() {
        *slot = rd32(buf, 576 + i * 4)?;
    }

    Ok(BootHeader {
        version,
        page_size,
        header_size,
        kernel: Part {
            offset: kernel_off,
            size: kernel_size,
        },
        ramdisk: Part {
            offset: ramdisk_off,
            size: ramdisk_size,
        },
        second: Part {
            offset: second_off,
            size: second_size,
        },
        dtb,
        dtbo,
        signature: Part::default(),
        name: cstr(&buf[48..64]),
        cmdline: cstr(&buf[64..64 + BOOT_ARGS_SIZE]),
        extra_cmdline: cstr(&buf[608..608 + BOOT_EXTRA_ARGS_SIZE]),
        os_version: rd32(buf, 44)?,
        kernel_addr: rd32(buf, 12)?,
        ramdisk_addr: rd32(buf, 20)?,
        second_addr: rd32(buf, 28)?,
        tags_addr: rd32(buf, 32)?,
        dtb_addr: if version == Version::V2 {
            rd64(buf, 1652)?
        } else {
            0
        },
        recovery_dtbo_offset: if version == Version::V0 {
            0
        } else {
            rd64(buf, 1636)?
        },
        id,
        reserved: [0; 4],
    })
}

fn parse_modern(buf: &[u8], version: Version) -> Result<BootHeader> {
    // v3/v4: page size fixed at 4096, no page_size field in the header.
    let page_size = V3_PAGE_SIZE;
    let header_size = rd32(buf, 20)?;
    let ps = page_size as u64;
    let kernel_size = rd32(buf, 8)? as u64;
    let ramdisk_size = rd32(buf, 12)? as u64;

    let kernel_off = ps;
    let ramdisk_off = kernel_off + align_up(kernel_size, ps);
    let mut cur = ramdisk_off + align_up(ramdisk_size, ps);

    let signature_size = if version == Version::V4 {
        rd32(buf, 1580)?
    } else {
        0
    };
    let signature = if signature_size > 0 {
        let off = align_up(cur, ps);
        cur = off + align_up(signature_size as u64, ps);
        Part {
            offset: off,
            size: signature_size as u64,
        }
    } else {
        Part::default()
    };
    let _ = cur;

    let mut reserved = [0u32; 4];
    for (i, slot) in reserved.iter_mut().enumerate() {
        *slot = rd32(buf, 24 + i * 4)?;
    }

    Ok(BootHeader {
        version,
        page_size,
        header_size,
        kernel: Part {
            offset: kernel_off,
            size: kernel_size,
        },
        ramdisk: Part {
            offset: ramdisk_off,
            size: ramdisk_size,
        },
        second: Part::default(),
        dtb: Part::default(),
        dtbo: Part::default(),
        signature,
        name: String::new(),
        cmdline: cstr(&buf[44..44 + V3_CMDLINE_SIZE]),
        extra_cmdline: String::new(),
        os_version: rd32(buf, 16)?,
        kernel_addr: 0,
        ramdisk_addr: 0,
        second_addr: 0,
        tags_addr: 0,
        dtb_addr: 0,
        recovery_dtbo_offset: 0,
        id: [0; 8],
        reserved,
    })
}

/// Open a boot image: read the first 4096 bytes to parse the header.
pub fn open<R: RandomRead + ?Sized>(io: &mut R) -> Result<BootHeader> {
    let head = io.read_at(0, 4096)?;
    parse_header(&head)
}

fn part_of(h: &BootHeader, name: &str) -> Result<Part> {
    Ok(match name {
        "kernel" => h.kernel,
        "ramdisk" => h.ramdisk,
        "second" => h.second,
        "dtb" => h.dtb,
        "dtbo" => h.dtbo,
        "signature" => h.signature,
        _ => return Err(Error::msg(format!("unknown boot partition: {name}"))),
    })
}

/// Get raw bytes by partition name.
pub fn part<R: RandomRead + ?Sized>(io: &mut R, h: &BootHeader, name: &str) -> Result<Vec<u8>> {
    let p = part_of(h, name)?;
    if p.size == 0 {
        return Ok(Vec::new());
    }
    io.read_at(p.offset, p.size)
}

/// Extract the decompressed CPIO bytes of the ramdisk, regardless of whether the ramdisk
/// was stored compressed (gzip / lz4 / lz4-legacy / xz / zstd) or as raw (uncompressed) CPIO.
pub fn ramdisk_cpio_bytes<R: RandomRead + ?Sized>(io: &mut R, h: &BootHeader) -> Result<Vec<u8>> {
    let raw = part(io, h, "ramdisk")?;
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let unpacked = fs_toolkit_archive::compress::decompress_auto(&raw)?;
    if unpacked.len() < 6
        || (&unpacked[..6] != fs_toolkit_archive::archive::cpio::NEWC_MAGIC
            && &unpacked[..6] != fs_toolkit_archive::archive::cpio::CRC_MAGIC)
    {
        return Err(Error::msg("ramdisk is not a CPIO archive"));
    }
    Ok(unpacked)
}

/// Extract the ramdisk's cpio entries: read the ramdisk partition -> auto-decompress -> parse newc.
pub fn ramdisk_cpio<R: RandomRead + ?Sized>(
    io: &mut R,
    h: &BootHeader,
) -> Result<Vec<fs_toolkit_archive::archive::cpio::CpioEntry>> {
    let unpacked = ramdisk_cpio_bytes(io, h)?;
    if unpacked.is_empty() {
        return Ok(Vec::new());
    }
    fs_toolkit_archive::archive::cpio::parse(&unpacked)
}

fn detect_format(raw: &[u8]) -> &'static str {
    if raw.len() >= 2 && raw[0] == 0x1F && raw[1] == 0x8B {
        return "gzip";
    }
    if raw.len() >= 4 {
        let m = u32::from_le_bytes(raw[0..4].try_into().expect("len=4"));
        if m == 0x184C_2102 {
            return "lz4-legacy";
        }
        if m == 0x184D_2204 {
            return "lz4-frame";
        }
        if raw[0..4] == [0xFD, 0x37, 0x7A, 0x58] {
            return "xz";
        }
        // zstd frame magic 0xFD2FB528 (LE byte order 28 B5 2F FD)
        if raw[0..4] == [0x28, 0xB5, 0x2F, 0xFD] {
            return "zstd";
        }
    }
    "raw"
}

/// Detect the ramdisk compression format (read the first few bytes of the ramdisk).
pub fn ramdisk_format<R: RandomRead + ?Sized>(io: &mut R, h: &BootHeader) -> Result<&'static str> {
    if h.ramdisk.size == 0 {
        return Ok("none");
    }
    let head = io.read_at(h.ramdisk.offset, 6)?;
    Ok(detect_format(&head))
}

/// Determine boot / recovery from the cpio entries.
pub fn classify(entries: &[fs_toolkit_archive::archive::cpio::CpioEntry]) -> &'static str {
    for e in entries {
        let n = e.name.as_str();
        if n == "recovery.fstab"
            || n.ends_with("/recovery.fstab")
            || n == "etc/recovery.fstab"
            || n == "sbin/recovery"
            || n == "init.recovery.rc"
        {
            return "recovery";
        }
    }
    "boot"
}

// ---------------------------------------------------------------------------
// unpack / pack
// ---------------------------------------------------------------------------

const MANIFEST: &str = "boot.manifest";

/// Unpack a boot image to a directory:
/// - `kernel` / `ramdisk` / `second` / `dtb` / `dtbo` / `signature`: raw bytes (written only if present)
/// - `ramdisk.cpio`: the decompressed ramdisk cpio (written only for compressed formats)
/// - `boot.manifest`: header fields (basis for repack)
pub fn unpack<R: RandomRead + ?Sized>(io: &mut R, dir: &Path) -> Result<BootHeader> {
    let h = open(io)?;
    fs::create_dir_all(dir)?;

    for name in PART_NAMES {
        let p = part_of(&h, name)?;
        if p.size > 0 {
            let data = io.read_at(p.offset, p.size)?;
            fs::write(dir.join(name), data)?;
        }
    }

    let mut m = BTreeMap::new();
    m.insert("version".to_string(), h.version.as_u32().to_string());
    m.insert("page_size".to_string(), h.page_size.to_string());
    m.insert("header_size".to_string(), h.header_size.to_string());
    m.insert("name".to_string(), h.name.clone());
    m.insert("cmdline".to_string(), h.cmdline.clone());
    m.insert("extra_cmdline".to_string(), h.extra_cmdline.clone());
    m.insert("os_version".to_string(), h.os_version.to_string());
    m.insert("kernel_addr".to_string(), h.kernel_addr.to_string());
    m.insert("ramdisk_addr".to_string(), h.ramdisk_addr.to_string());
    m.insert("second_addr".to_string(), h.second_addr.to_string());
    m.insert("tags_addr".to_string(), h.tags_addr.to_string());
    m.insert("dtb_addr".to_string(), h.dtb_addr.to_string());
    m.insert(
        "recovery_dtbo_offset".to_string(),
        h.recovery_dtbo_offset.to_string(),
    );
    m.insert(
        "id".to_string(),
        h.id.iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join(","),
    );
    m.insert(
        "reserved".to_string(),
        h.reserved
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join(","),
    );

    if h.ramdisk.size > 0 {
        let raw = part(io, &h, "ramdisk")?;
        let fmt = detect_format(&raw);
        m.insert("ramdisk_format".to_string(), fmt.to_string());
        // Write ramdisk.cpio whenever the ramdisk (compressed or raw) decodes to a CPIO archive.
        if let Ok(cpio) = fs_toolkit_archive::compress::decompress_auto(&raw) {
            if cpio.len() >= 6
                && (&cpio[..6] == fs_toolkit_archive::archive::cpio::NEWC_MAGIC
                    || &cpio[..6] == fs_toolkit_archive::archive::cpio::CRC_MAGIC)
            {
                fs::write(dir.join("ramdisk.cpio"), cpio)?;
            }
        }
    }

    let mut text = String::new();
    for (k, v) in &m {
        text.push_str(k);
        text.push('=');
        text.push_str(v);
        text.push('\n');
    }
    fs::write(dir.join(MANIFEST), text)?;
    Ok(h)
}

fn read_manifest(path: &Path) -> Result<BTreeMap<String, String>> {
    let text = fs::read_to_string(path)
        .map_err(|e| Error::msg(format!("failed to read {}: {e}", path.display())))?;
    let mut m = BTreeMap::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            m.insert(k.to_string(), v.to_string());
        }
    }
    Ok(m)
}

fn mget<T: std::str::FromStr>(m: &BTreeMap<String, String>, key: &str, default: T) -> Result<T> {
    match m.get(key) {
        Some(v) if !v.is_empty() => v
            .parse::<T>()
            .map_err(|_| Error::msg(format!("manifest field {key} invalid: {v}"))),
        _ => Ok(default),
    }
}

fn read_opt(path: &PathBuf) -> Vec<u8> {
    fs::read(path).unwrap_or_default()
}

/// Ramdisk compression selection for explicit packing (`pack_from_parts`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RamdiskCompression {
    /// Use `BootParts::ramdisk` bytes verbatim (already compressed or intentionally raw).
    #[default]
    Keep,
    /// Store CPIO bytes without compression.
    Raw,
    Gzip,
    Lz4Frame,
    Lz4Legacy,
    Xz,
    Zstd,
}

impl RamdiskCompression {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Keep => "keep",
            Self::Raw => "raw",
            Self::Gzip => "gzip",
            Self::Lz4Frame => "lz4-frame",
            Self::Lz4Legacy => "lz4-legacy",
            Self::Xz => "xz",
            Self::Zstd => "zstd",
        }
    }

    pub fn from_name(name: &str) -> Result<Self> {
        Ok(match name {
            "keep" | "none" | "" => Self::Keep,
            "raw" => Self::Raw,
            "gzip" => Self::Gzip,
            "lz4-frame" => Self::Lz4Frame,
            "lz4-legacy" => Self::Lz4Legacy,
            "xz" => Self::Xz,
            "zstd" => Self::Zstd,
            other => {
                return Err(Error::msg(format!(
                    "unsupported ramdisk compression: {other}"
                )));
            }
        })
    }
}

/// Detect the compression format of a ramdisk blob (`gzip` / `lz4-frame` / `lz4-legacy` /
/// `xz` / `zstd` / `raw`).
pub fn detect_compression_name(raw: &[u8]) -> &'static str {
    detect_format(raw)
}

/// Compress uncompressed CPIO bytes with the named format.
pub fn compress_cpio(cpio: &[u8], fmt: &str) -> Result<Vec<u8>> {
    compress_ramdisk(cpio, fmt)
}

/// Recompress the ramdisk. Supports gzip / lz4-frame / lz4-legacy / xz / zstd / raw.
fn compress_ramdisk(cpio: &[u8], fmt: &str) -> Result<Vec<u8>> {
    match fmt {
        "gzip" => Ok(fs_toolkit_archive::compress::gzip_compress(cpio)),
        "lz4-frame" => Ok(fs_toolkit_archive::compress::lz4_frame_compress(cpio)),
        "lz4-legacy" => Ok(fs_toolkit_archive::compress::lz4_legacy_compress(cpio)),
        "xz" => fs_toolkit_archive::compress::xz_compress(cpio),
        "zstd" => fs_toolkit_archive::compress::zstd_compress(cpio),
        "raw" | "none" | "" => Ok(cpio.to_vec()),
        other => Err(Error::msg(format!(
            "ramdisk's original format {other} cannot be recompressed; you can keep the original ramdisk file, or change the manifest's ramdisk_format=gzip / lz4-frame"
        ))),
    }
}

/// Pack a directory into a boot image. Rules:
/// - if `ramdisk.cpio` exists and is newer than `ramdisk` (or `ramdisk` doesn't exist), recompress the cpio per the manifest's
///   `ramdisk_format`; otherwise use `ramdisk`'s raw bytes directly.
/// - other partition files are written if present, treated as empty if missing.
/// - header fields come from `boot.manifest`, with version defaults when missing.
pub fn repack(dir: &Path, out_path: &Path) -> Result<()> {
    let m = read_manifest(&dir.join(MANIFEST))?;
    let version = Version::from_u32(mget::<u32>(&m, "version", 0)?)?;
    let page_size = mget::<u32>(
        &m,
        "page_size",
        if version.is_legacy() { 2048 } else { 4096 },
    )?;
    if page_size == 0 || !page_size.is_power_of_two() {
        return Err(Error::msg(format!("invalid page_size: {page_size}")));
    }

    let kernel = read_opt(&dir.join("kernel"));
    let second = read_opt(&dir.join("second"));
    let dtb = read_opt(&dir.join("dtb"));
    let dtbo = read_opt(&dir.join("dtbo"));
    let signature = read_opt(&dir.join("signature"));

    let ramdisk_path = dir.join("ramdisk");
    let cpio_path = dir.join("ramdisk.cpio");
    let ramdisk = if cpio_path.exists() {
        let use_cpio = if ramdisk_path.exists() {
            let cpio_m = fs::metadata(&cpio_path).and_then(|x| x.modified()).ok();
            let raw_m = fs::metadata(&ramdisk_path).and_then(|x| x.modified()).ok();
            match (cpio_m, raw_m) {
                (Some(a), Some(b)) => a > b,
                (Some(_), None) => true,
                _ => false,
            }
        } else {
            true
        };
        if use_cpio {
            let fmt = m
                .get("ramdisk_format")
                .map(String::as_str)
                .unwrap_or("gzip");
            compress_ramdisk(&fs::read(&cpio_path)?, fmt)?
        } else {
            fs::read(&ramdisk_path)?
        }
    } else {
        read_opt(&ramdisk_path)
    };

    let mut hdr = BootHeader {
        version,
        page_size,
        header_size: mget::<u32>(&m, "header_size", version.default_header_size())?,
        kernel: Part::default(),
        ramdisk: Part::default(),
        second: Part::default(),
        dtb: Part::default(),
        dtbo: Part::default(),
        signature: Part::default(),
        name: m.get("name").cloned().unwrap_or_default(),
        cmdline: m.get("cmdline").cloned().unwrap_or_default(),
        extra_cmdline: m.get("extra_cmdline").cloned().unwrap_or_default(),
        os_version: mget::<u32>(&m, "os_version", 0)?,
        kernel_addr: mget::<u32>(&m, "kernel_addr", 0)?,
        ramdisk_addr: mget::<u32>(&m, "ramdisk_addr", 0)?,
        second_addr: mget::<u32>(&m, "second_addr", 0)?,
        tags_addr: mget::<u32>(&m, "tags_addr", 0)?,
        dtb_addr: mget::<u64>(&m, "dtb_addr", 0)?,
        recovery_dtbo_offset: mget::<u64>(&m, "recovery_dtbo_offset", 0)?,
        id: [0; 8],
        reserved: [0; 4],
    };
    if let Some(v) = m.get("id") {
        for (i, s) in v.split(',').take(8).enumerate() {
            hdr.id[i] = s.trim().parse::<u32>()?;
        }
    }
    if let Some(v) = m.get("reserved") {
        for (i, s) in v.split(',').take(4).enumerate() {
            hdr.reserved[i] = s.trim().parse::<u32>()?;
        }
    }

    let img = build_image(&hdr, &kernel, &ramdisk, &second, &dtbo, &dtb, &signature)?;
    fs::write(out_path, &img)?;
    Ok(())
}

/// In-memory boot image parts for [`pack_from_parts`].
///
/// When `PackOptions::ramdisk_compression` is a compression format (or `Raw`), `ramdisk`
/// must contain **uncompressed CPIO bytes**; when it is `Keep`, `ramdisk` is written verbatim
/// (already compressed or raw).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BootParts {
    pub kernel: Vec<u8>,
    pub ramdisk: Vec<u8>,
    pub second: Vec<u8>,
    pub dtb: Vec<u8>,
    pub dtbo: Vec<u8>,
    pub signature: Vec<u8>,
}

impl BootParts {
    /// Read every existing part from an image as raw bytes.
    pub fn from_image<R: RandomRead + ?Sized>(io: &mut R, h: &BootHeader) -> Result<Self> {
        Ok(Self {
            kernel: part(io, h, "kernel")?,
            ramdisk: part(io, h, "ramdisk")?,
            second: part(io, h, "second")?,
            dtb: part(io, h, "dtb")?,
            dtbo: part(io, h, "dtbo")?,
            signature: part(io, h, "signature")?,
        })
    }

    /// Build parts with only the ramdisk set (raw CPIO bytes), e.g. for init_boot v4.
    pub fn from_ramdisk_cpio(cpio: impl Into<Vec<u8>>) -> Self {
        Self {
            ramdisk: cpio.into(),
            ..Self::default()
        }
    }
}

/// Explicit packing controls for [`pack_from_parts`]; no filesystem mtimes involved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackOptions {
    /// Compression applied to `BootParts::ramdisk` (which holds CPIO bytes unless `Keep`).
    pub ramdisk_compression: RamdiskCompression,
    /// Keep boot v4 `signature` section (default true). When false the signature is dropped.
    pub keep_signature: bool,
    /// Keep `BootHeader::header_size` instead of resetting to the version default.
    pub preserve_header_size: bool,
    /// Zero the v0-v2 legacy `id` field in the serialized header.
    pub clear_boot_id: bool,
    /// Zero the v3/v4 `reserved[4]` field in the serialized header.
    pub zero_reserved: bool,
    /// Optional upper bound for the final image size in bytes.
    pub max_output_size: Option<usize>,
    /// Drop the trailing page padding after the last non-empty section (section start
    /// offsets stay page-aligned exactly as produced by `build_image`).
    pub trim_trailing_padding: bool,
}

impl Default for PackOptions {
    fn default() -> Self {
        Self {
            ramdisk_compression: RamdiskCompression::Keep,
            keep_signature: true,
            preserve_header_size: false,
            clear_boot_id: false,
            zero_reserved: false,
            max_output_size: None,
            trim_trailing_padding: false,
        }
    }
}

/// Explicitly pack a boot / init_boot image from a header and in-memory parts.
///
/// Unlike [`repack`], this never inspects file modification times: every byte that ends up in
/// the image is supplied by the caller. Header size fields for kernel/ramdisk/second/dtbo/dtb/
/// signature are always recomputed from the actual part lengths. Section layout is the standard
/// page-aligned layout produced by [`build_image`] (deterministic; trailing page padding is
/// preserved unless `PackOptions::trim_trailing_padding` is set).
///
/// For `init_boot` v4, pass an empty `kernel` and the ramdisk in `parts.ramdisk`.
pub fn pack_from_parts(h: &BootHeader, parts: &BootParts, opts: &PackOptions) -> Result<Vec<u8>> {
    let mut hdr = h.clone();
    let page_size = if h.version.is_legacy() {
        if h.page_size == 0 || !h.page_size.is_power_of_two() {
            return Err(Error::msg(format!("invalid page_size: {}", h.page_size)));
        }
        h.page_size
    } else {
        if h.page_size != 0 && h.page_size != V3_PAGE_SIZE {
            return Err(Error::msg(
                "boot v3/v4 images require page_size 4096 (not stored in header)",
            ));
        }
        V3_PAGE_SIZE
    };
    hdr.page_size = page_size;
    if !opts.preserve_header_size || h.header_size == 0 {
        hdr.header_size = h.version.default_header_size();
    }
    if hdr.header_size as usize > page_size as usize {
        return Err(Error::msg(format!(
            "header_size {} exceeds page_size {page_size}",
            hdr.header_size
        )));
    }
    if opts.clear_boot_id {
        hdr.id = [0; 8];
    }
    if opts.zero_reserved {
        hdr.reserved = [0; 4];
    }

    let ramdisk = match opts.ramdisk_compression {
        RamdiskCompression::Keep => parts.ramdisk.clone(),
        RamdiskCompression::Raw => parts.ramdisk.clone(),
        other => compress_cpio(&parts.ramdisk, other.as_str())?,
    };
    let signature: &[u8] = if opts.keep_signature && h.version == Version::V4 {
        &parts.signature
    } else {
        &[]
    };

    // Pre-check output size bound before allocating the final buffer.
    let ps = page_size as u64;
    let header_len = align_up(hdr.version.default_header_size() as u64, ps) as usize;
    let mut estimate = header_len;
    let mut push_len = |len: usize| {
        if len > 0 {
            estimate = estimate.saturating_add(align_up(len as u64, ps) as usize);
        }
    };
    push_len(parts.kernel.len());
    push_len(ramdisk.len());
    if h.version.is_legacy() {
        push_len(parts.second.len());
        if !matches!(h.version, Version::V0) {
            push_len(parts.dtbo.len());
        }
        if h.version == Version::V2 {
            push_len(parts.dtb.len());
        }
    } else if h.version == Version::V4 {
        push_len(signature.len());
    }
    if let Some(limit) = opts.max_output_size {
        if estimate > limit {
            return Err(Error::msg(format!(
                "packed boot image size {estimate} exceeds max_output_size {limit}"
            )));
        }
    }

    let mut img = build_image(
        &hdr,
        &parts.kernel,
        &ramdisk,
        &parts.second,
        &parts.dtbo,
        &parts.dtb,
        signature,
    )?;

    if opts.trim_trailing_padding {
        let mut cur = header_len;
        let mut last_end = cur;
        let mut mark = |len: usize| {
            if len > 0 {
                last_end = cur + len;
                cur += align_up(len as u64, ps) as usize;
            }
        };
        mark(parts.kernel.len());
        mark(ramdisk.len());
        if h.version.is_legacy() {
            mark(parts.second.len());
            if !matches!(h.version, Version::V0) {
                mark(parts.dtbo.len());
            }
            if h.version == Version::V2 {
                mark(parts.dtb.len());
            }
        } else if h.version == Version::V4 {
            mark(signature.len());
        }
        img.truncate(last_end);
    }
    if let Some(limit) = opts.max_output_size {
        if img.len() > limit {
            return Err(Error::msg(format!(
                "packed boot image size {} exceeds max_output_size {limit}",
                img.len()
            )));
        }
    }
    Ok(img)
}

/// Build the complete image bytes according to the version's layout.
pub fn build_image(
    h: &BootHeader,
    kernel: &[u8],
    ramdisk: &[u8],
    second: &[u8],
    dtbo: &[u8],
    dtb: &[u8],
    signature: &[u8],
) -> Result<Vec<u8>> {
    let ps = h.page_size as u64;
    if ps == 0 || !h.page_size.is_power_of_two() {
        return Err(Error::msg(format!("invalid page_size: {}", h.page_size)));
    }
    let mut out: Vec<u8> = Vec::new();

    // header (reserve the maximum size first, then truncate/pad by version)
    let mut hb = vec![0u8; h.version.default_header_size() as usize];
    hb[0..8].copy_from_slice(BOOT_MAGIC);
    if h.version.is_legacy() {
        put32(&mut hb, 8, kernel.len() as u32);
        put32(&mut hb, 12, h.kernel_addr);
        put32(&mut hb, 16, ramdisk.len() as u32);
        put32(&mut hb, 20, h.ramdisk_addr);
        put32(&mut hb, 24, second.len() as u32);
        put32(&mut hb, 28, h.second_addr);
        put32(&mut hb, 32, h.tags_addr);
        put32(&mut hb, 36, h.page_size);
        put32(&mut hb, 40, h.version.as_u32());
        put32(&mut hb, 44, h.os_version);
        put_cstr(&mut hb, 48, BOOT_NAME_SIZE, &h.name);
        put_cstr(&mut hb, 64, BOOT_ARGS_SIZE, &h.cmdline);
        for (i, v) in h.id.iter().enumerate() {
            put32(&mut hb, 576 + i * 4, *v);
        }
        put_cstr(&mut hb, 608, BOOT_EXTRA_ARGS_SIZE, &h.extra_cmdline);
        if !matches!(h.version, Version::V0) {
            put32(&mut hb, 1632, dtbo.len() as u32);
            put64(&mut hb, 1636, 0); // offset decided by the layout, write 0 so the parser computes it sequentially
            put32(&mut hb, 1644, h.header_size);
        }
        if h.version == Version::V2 {
            put32(&mut hb, 1648, dtb.len() as u32);
            put64(&mut hb, 1652, h.dtb_addr);
        }
    } else {
        put32(&mut hb, 8, kernel.len() as u32);
        put32(&mut hb, 12, ramdisk.len() as u32);
        put32(&mut hb, 16, h.os_version);
        put32(&mut hb, 20, h.header_size);
        for (i, v) in h.reserved.iter().enumerate() {
            put32(&mut hb, 24 + i * 4, *v);
        }
        put32(&mut hb, 40, h.version.as_u32());
        put_cstr(&mut hb, 44, V3_CMDLINE_SIZE, &h.cmdline);
        if h.version == Version::V4 {
            put32(&mut hb, 1580, signature.len() as u32);
        }
    }
    out.extend_from_slice(&hb);
    // the header itself must first be padded to page_size, so the kernel starts after the first page.
    let head_pad = align_up(out.len() as u64, ps) as usize - out.len();
    out.resize(out.len() + head_pad, 0);

    let push_padded = |out: &mut Vec<u8>, data: &[u8]| {
        out.extend_from_slice(data);
        let pad = align_up(out.len() as u64, ps) as usize - out.len();
        out.resize(out.len() + pad, 0);
    };
    push_padded(&mut out, kernel);
    push_padded(&mut out, ramdisk);
    if h.version.is_legacy() {
        push_padded(&mut out, second);
        if !matches!(h.version, Version::V0) {
            push_padded(&mut out, dtbo);
        }
        if h.version == Version::V2 {
            push_padded(&mut out, dtb);
        }
    } else if h.version == Version::V4 {
        push_padded(&mut out, signature);
    }
    Ok(out)
}

fn put32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn put_cstr(buf: &mut [u8], off: usize, size: usize, s: &str) {
    let b = s.as_bytes();
    let n = b.len().min(size.saturating_sub(1));
    buf[off..off + n].copy_from_slice(&b[..n]);
    // the rest stays 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use fs_toolkit_archive::archive::cpio::CpioEntry;
    use fs_toolkit_base::io::MemImage;

    fn make_boot(ramdisk: &[u8]) -> Vec<u8> {
        let ps = 2048usize;
        let mut img = vec![0u8; ps * 32];
        img[0..8].copy_from_slice(BOOT_MAGIC);
        img[8..12].copy_from_slice(&(64u32).to_le_bytes()); // kernel_size
        img[16..20].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
        img[20..24].copy_from_slice(&(ps as u32).to_le_bytes()); // header_size
        img[24..28].copy_from_slice(&0u32.to_le_bytes()); // second_size
        img[36..40].copy_from_slice(&(ps as u32).to_le_bytes());
        img[40..44].copy_from_slice(&0u32.to_le_bytes()); // v0
        img[48..55].copy_from_slice(b"test\0\0\0");
        img[64..76].copy_from_slice(b"console=tty\0");
        img[ps..ps + 64].fill(0xAA); // kernel
        let roff = ps + ps; // ramdisk starts at the second page
        img[roff..roff + ramdisk.len()].copy_from_slice(ramdisk);
        img
    }

    #[test]
    fn parse_v0_header_and_parts() {
        let cpio = fs_toolkit_archive::archive::cpio::build(&[CpioEntry::file(
            "init",
            b"#!/bin/sh\n".to_vec(),
        )])
        .unwrap();
        let img = make_boot(&cpio);
        let mut io = MemImage::new(&img);
        let h = open(&mut io).unwrap();
        assert_eq!(h.version, Version::V0);
        assert_eq!(h.page_size, 2048);
        assert_eq!(h.name, "test");
        assert_eq!(h.cmdline, "console=tty");
        let kernel = part(&mut io, &h, "kernel").unwrap();
        assert_eq!(kernel.len(), 64);
        assert!(kernel.iter().all(|&b| b == 0xAA));
        assert_eq!(ramdisk_format(&mut io, &h).unwrap(), "raw");
    }

    #[test]
    fn ramdisk_cpio_parse_and_classify() {
        let cpio = fs_toolkit_archive::archive::cpio::build(&[
            CpioEntry::file("init", b"x".to_vec()),
            CpioEntry::file("etc/recovery.fstab", b"y".to_vec()),
        ])
        .unwrap();
        let img = make_boot(&cpio);
        let mut io = MemImage::new(&img);
        let h = open(&mut io).unwrap();
        let entries = ramdisk_cpio(&mut io, &h).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(classify(&entries), "recovery");
    }

    #[test]
    fn gzip_ramdisk() {
        let cpio =
            fs_toolkit_archive::archive::cpio::build(&[CpioEntry::file("init", b"ok".to_vec())])
                .unwrap();
        let gz = fs_toolkit_archive::compress::gzip_compress(&cpio);
        let img = make_boot(&gz);
        let mut io = MemImage::new(&img);
        let h = open(&mut io).unwrap();
        assert_eq!(ramdisk_format(&mut io, &h).unwrap(), "gzip");
        let entries = ramdisk_cpio(&mut io, &h).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "init");
    }

    #[test]
    fn lz4_frame_ramdisk() {
        let cpio = fs_toolkit_archive::archive::cpio::build(&[
            CpioEntry::file("init", b"ok".to_vec()),
            CpioEntry::file("fstab", b"/dev/root / ext4 ro\n".repeat(20)),
        ])
        .unwrap();
        let lz4 = fs_toolkit_archive::compress::lz4_frame_compress(&cpio);
        let img = make_boot(&lz4);
        let mut io = MemImage::new(&img);
        let h = open(&mut io).unwrap();
        assert_eq!(ramdisk_format(&mut io, &h).unwrap(), "lz4-frame");
        let entries = ramdisk_cpio(&mut io, &h).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "init");
    }

    #[test]
    fn unpack_repack_roundtrip_lz4_frame() {
        let cpio = fs_toolkit_archive::archive::cpio::build(&[CpioEntry::file(
            "init",
            b"echo lz4 ramdisk\n".repeat(64),
        )])
        .unwrap();
        let img = make_boot(&fs_toolkit_archive::compress::lz4_frame_compress(&cpio));
        let mut io = MemImage::new(&img);
        let dir = std::env::temp_dir().join(format!("fstool-boot-lz4-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        unpack(&mut io, &dir).unwrap();
        // delete the original ramdisk -> repack must recompress from ramdisk.cpio in the manifest's format
        fs::remove_file(dir.join("ramdisk")).unwrap();

        let out = dir.join("repacked.img");
        repack(&dir, &out).unwrap();
        let bytes = fs::read(&out).unwrap();
        let mut io2 = MemImage::new(bytes);
        let h2 = open(&mut io2).unwrap();
        assert_eq!(ramdisk_format(&mut io2, &h2).unwrap(), "lz4-frame");
        let entries = ramdisk_cpio(&mut io2, &h2).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "init");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reject_bad_magic() {
        let img = vec![0u8; 4096];
        let mut io = MemImage::new(&img);
        assert!(open(&mut io).is_err());
    }

    #[test]
    fn v3_header_uses_fixed_page_size_and_cmdline() {
        let mut buf = vec![0u8; 4096];
        buf[0..8].copy_from_slice(BOOT_MAGIC);
        buf[8..12].copy_from_slice(&4096u32.to_le_bytes()); // kernel_size
        buf[12..16].copy_from_slice(&2048u32.to_le_bytes()); // ramdisk_size
        buf[16..20].copy_from_slice(&(12u32 << 11 | 7u32 << 7 | 30u32).to_le_bytes()); // os_version
        buf[20..24].copy_from_slice(&1580u32.to_le_bytes()); // header_size
        buf[40..44].copy_from_slice(&3u32.to_le_bytes()); // v3
        let cmd = b"console=ttyMSM0 androidboot.hardware=qcom";
        buf[44..44 + cmd.len()].copy_from_slice(cmd);
        let h = parse_header(&buf).unwrap();
        assert_eq!(h.version, Version::V3);
        assert_eq!(h.page_size, 4096);
        assert_eq!(h.header_size, 1580);
        assert_eq!(h.cmdline, String::from_utf8_lossy(cmd));
        assert_eq!(h.kernel.offset, 4096);
        assert_eq!(h.ramdisk.offset, 4096 + 4096);
        assert_eq!(h.ramdisk.size, 2048);
        assert_eq!(h.signature.size, 0);
    }

    #[test]
    fn v4_signature_layout() {
        let mut buf = vec![0u8; 4096];
        buf[0..8].copy_from_slice(BOOT_MAGIC);
        buf[8..12].copy_from_slice(&4096u32.to_le_bytes());
        buf[12..16].copy_from_slice(&2048u32.to_le_bytes());
        buf[20..24].copy_from_slice(&1584u32.to_le_bytes());
        buf[40..44].copy_from_slice(&4u32.to_le_bytes());
        buf[1580..1584].copy_from_slice(&4096u32.to_le_bytes()); // signature_size
        let h = parse_header(&buf).unwrap();
        assert_eq!(h.version, Version::V4);
        assert_eq!(h.signature.size, 4096);
        // ramdisk starts at 4096 and occupies 1 page (2048->4096); signature is aligned to another page
        assert_eq!(h.signature.offset, 4096 + 4096 + 4096);
    }

    #[test]
    fn unpack_repack_roundtrip_v0() {
        let cpio =
            fs_toolkit_archive::archive::cpio::build(&[CpioEntry::file("init", b"hello".to_vec())])
                .unwrap();
        let gz = fs_toolkit_archive::compress::gzip_compress(&cpio);
        let img = make_boot(&gz);
        let mut io = MemImage::new(&img);
        let dir = std::env::temp_dir().join(format!("fstool-boot-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        unpack(&mut io, &dir).unwrap();
        assert!(dir.join("kernel").exists());
        assert!(dir.join("ramdisk").exists());
        assert!(dir.join("ramdisk.cpio").exists());
        assert!(dir.join(MANIFEST).exists());

        let out = dir.join("repacked.img");
        repack(&dir, &out).unwrap();
        let bytes = fs::read(&out).unwrap();
        let mut io2 = MemImage::new(bytes);
        let h2 = open(&mut io2).unwrap();
        assert_eq!(h2.version, Version::V0);
        assert_eq!(h2.cmdline, "console=tty");
        let kernel = part(&mut io2, &h2, "kernel").unwrap();
        assert!(kernel.iter().all(|&b| b == 0xAA));
        let entries = ramdisk_cpio(&mut io2, &h2).unwrap();
        assert_eq!(entries[0].name, "init");
        let _ = fs::remove_dir_all(&dir);
    }

    fn hdr_for(version: Version, page_size: u32) -> BootHeader {
        BootHeader {
            version,
            page_size,
            header_size: version.default_header_size(),
            kernel: Part::default(),
            ramdisk: Part::default(),
            second: Part::default(),
            dtb: Part::default(),
            dtbo: Part::default(),
            signature: Part::default(),
            name: "testboot".into(),
            cmdline: "console=ttyMSM0".into(),
            extra_cmdline: "".into(),
            os_version: 0x1E00_0000,
            kernel_addr: 0x8000,
            ramdisk_addr: 0x1000000,
            second_addr: 0xf00000,
            tags_addr: 0x100,
            dtb_addr: 0x1f00000,
            recovery_dtbo_offset: 0,
            id: [7; 8],
            reserved: [5; 4],
        }
    }

    fn cpio_of(name: &str, body: &[u8]) -> Vec<u8> {
        fs_toolkit_archive::archive::cpio::build(&[CpioEntry::file(name, body.to_vec())]).unwrap()
    }

    #[test]
    fn pack_from_parts_v0_v1_v2_layout_and_dtbo_dtb_offsets() {
        let cpio = cpio_of("init", b"#!/system/bin/sh\necho hi\n");
        for version in [Version::V0, Version::V1, Version::V2] {
            let h = hdr_for(version, 2048);
            let parts = BootParts {
                kernel: vec![0xAA; 5000],
                ramdisk: cpio.clone(),
                second: vec![0xBB; 100],
                dtbo: if version == Version::V0 {
                    vec![]
                } else {
                    vec![0xCC; 300]
                },
                dtb: if version == Version::V2 {
                    vec![0xDD; 700]
                } else {
                    vec![]
                },
                signature: vec![],
            };
            let opts = PackOptions {
                ramdisk_compression: RamdiskCompression::Gzip,
                ..PackOptions::default()
            };
            let img = pack_from_parts(&h, &parts, &opts).unwrap();
            let h2 = parse_header(&img).unwrap();
            assert_eq!(h2.version, version);
            assert_eq!(h2.kernel.size, 5000);
            assert_eq!(h2.second.size, 100);
            assert_eq!(h2.kernel.offset, 2048);
            assert_eq!(h2.ramdisk.offset, 2048 + align_up(5000, 2048));
            assert_eq!(
                h2.second.offset,
                h2.ramdisk.offset + align_up(h2.ramdisk.size, 2048)
            );
            if version != Version::V0 {
                assert_eq!(h2.dtbo.size, 300);
                assert_eq!(h2.dtbo.offset, h2.second.offset + align_up(100, 2048));
            }
            if version == Version::V2 {
                assert_eq!(h2.dtb.size, 700);
                assert_eq!(h2.dtb.offset, h2.dtbo.offset + align_up(300, 2048));
                assert_eq!(h2.dtb_addr, 0x1f00000);
            }
            // extract via unified API regardless of gzip compression
            let mut io = MemImage::new(&img);
            let raw = part(&mut io, &h2, "ramdisk").unwrap();
            assert_eq!(detect_compression_name(&raw), "gzip");
            let cpio_back = ramdisk_cpio_bytes(&mut io, &h2).unwrap();
            let entries = fs_toolkit_archive::archive::cpio::parse(&cpio_back).unwrap();
            assert_eq!(entries[0].name, "init");
            assert_eq!(entries[0].data, b"#!/system/bin/sh\necho hi\n");
        }
    }

    #[test]
    fn pack_from_parts_init_boot_v4_page_and_signature_policy() {
        let cpio = cpio_of("init", b"init");
        let mut h = hdr_for(Version::V4, 0);
        h.cmdline = "androidboot.hardware=qcom".into();
        let mut parts = BootParts::from_ramdisk_cpio(cpio.clone());
        parts.signature = vec![0x5A; 256];
        let opts = PackOptions {
            ramdisk_compression: RamdiskCompression::Lz4Frame,
            keep_signature: true,
            ..PackOptions::default()
        };
        let img = pack_from_parts(&h, &parts, &opts).unwrap();
        assert_eq!(img.len() % 4096, 0);
        let h2 = parse_header(&img).unwrap();
        assert_eq!(h2.version, Version::V4);
        assert_eq!(h2.page_size, 4096);
        assert_eq!(h2.header_size, 1584);
        assert_eq!(h2.kernel.size, 0);
        assert_eq!(h2.kernel.offset, 4096);
        assert_eq!(h2.ramdisk.offset, 4096);
        assert_eq!(h2.signature.size, 256);
        assert_eq!(
            h2.signature.offset,
            h2.ramdisk.offset + align_up(h2.ramdisk.size, 4096)
        );
        assert_eq!(h2.cmdline, "androidboot.hardware=qcom");

        // keep_signature=false drops signature
        let opts_drop = PackOptions {
            keep_signature: false,
            ..opts.clone()
        };
        let img2 = pack_from_parts(&h, &parts, &opts_drop).unwrap();
        let h3 = parse_header(&img2).unwrap();
        assert_eq!(h3.signature.size, 0);
        assert_eq!(h3.ramdisk.offset, 4096);
        // trim_trailing_padding keeps offsets but shortens final padding
        let opts_trim = PackOptions {
            trim_trailing_padding: true,
            ..opts.clone()
        };
        let img3 = pack_from_parts(&h, &parts, &opts_trim).unwrap();
        assert!(img3.len() < img.len());
        assert_eq!(img3.len(), h2.signature.offset as usize + 256);
        // max_output_size limit rejected before packing
        let mut opts_small = opts.clone();
        opts_small.max_output_size = Some(1024);
        let err = pack_from_parts(&h, &parts, &opts_small).unwrap_err();
        assert!(err.to_string().contains("exceeds max_output_size"));

        // raw uncompressed CPIO is readable via ramdisk_cpio_bytes too
        let opts_raw = PackOptions {
            ramdisk_compression: RamdiskCompression::Raw,
            ..PackOptions::default()
        };
        let img4 = pack_from_parts(&h, &BootParts::from_ramdisk_cpio(cpio), &opts_raw).unwrap();
        let mut io = MemImage::new(&img4);
        let h4 = parse_header(&img4).unwrap();
        assert_eq!(
            detect_compression_name(&part(&mut io, &h4, "ramdisk").unwrap()),
            "raw"
        );
        assert_eq!(
            ramdisk_cpio_bytes(&mut io, &h4).unwrap(),
            cpio_of("init", b"init")
        );
        assert_eq!(ramdisk_cpio(&mut io, &h4).unwrap()[0].name, "init");
    }

    #[test]
    fn pack_from_parts_rejects_modern_page_size_and_header_overflow() {
        let h = hdr_for(Version::V4, 2048);
        assert!(pack_from_parts(&h, &BootParts::default(), &PackOptions::default()).is_err());
        let mut h2 = hdr_for(Version::V3, 4096);
        h2.header_size = 8192;
        let opts_preserve = PackOptions {
            preserve_header_size: true,
            ..PackOptions::default()
        };
        assert!(pack_from_parts(&h2, &BootParts::default(), &opts_preserve).is_err());
    }

    #[test]
    fn pack_from_parts_can_clear_id_and_zero_reserved() {
        let h = hdr_for(Version::V2, 2048);
        let opts = PackOptions {
            clear_boot_id: true,
            ..PackOptions::default()
        };
        let img = pack_from_parts(&h, &BootParts::default(), &opts).unwrap();
        let h2 = parse_header(&img).unwrap();
        assert_eq!(h2.id, [0; 8]);
        assert_eq!(h2.reserved, [0; 4]);
        let h3 = hdr_for(Version::V4, 4096);
        let opts3 = PackOptions {
            zero_reserved: true,
            ..PackOptions::default()
        };
        let img3 = pack_from_parts(&h3, &BootParts::default(), &opts3).unwrap();
        assert_eq!(parse_header(&img3).unwrap().reserved, [0; 4]);
    }
}
