//! Android vendor_boot image parsing, unpacking, and packing (v3/v4), with zero external dependencies.
//!
//! Reference: AOSP `system/tools/mkbootimg/include/bootimg/bootimg.h`:
//! - magic `"VNDRBOOT"`，`header_version`@8、`page_size`@12、
//!   `vendor_ramdisk_size`@24, `cmdline`@28 (2048 bytes), `tags_addr`@2076,
//!   `name`@2080、`header_size`@2096、`dtb_size`@2100、`dtb_addr`@2104。
//! - v4 adds `vendor_ramdisk_table_size`@2112, `entry_num`@2116,
//!   `entry_size`@2120、`bootconfig_size`@2124。
//! - Layout: header (padded to page_size) -> vendor_ramdisk -> dtb -> (v4) table ->
//!   (v4) bootconfig, with each section page-aligned.
//!
//! vendor_ramdisk table entry (v4, 108 bytes): size/offset/type/`name[32]`/`board_id[16]`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use fs_toolkit_base::error::{Error, Result};
use fs_toolkit_base::io::RandomRead;

pub const VENDOR_BOOT_MAGIC: &[u8; 8] = b"VNDRBOOT";
const ARGS_SIZE: usize = 2048;
const NAME_SIZE: usize = 16;
const V3_HEADER_SIZE: u32 = 2112;
const V4_HEADER_SIZE: u32 = 2128;
const TABLE_ENTRY_SIZE: u32 = 108;

/// vendor_ramdisk table entry type (AOSP `vendor_ramdisk_table_entry_v4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RamdiskType {
    None,
    Platform,
    Recovery,
    Dlkm,
    Unknown(u32),
}

impl RamdiskType {
    fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::None,
            1 => Self::Platform,
            2 => Self::Recovery,
            3 => Self::Dlkm,
            n => Self::Unknown(n),
        }
    }

    pub fn as_u32(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Platform => 1,
            Self::Recovery => 2,
            Self::Dlkm => 3,
            Self::Unknown(n) => n,
        }
    }

    pub fn name(self) -> String {
        match self {
            Self::None => "none".to_string(),
            Self::Platform => "platform".to_string(),
            Self::Recovery => "recovery".to_string(),
            Self::Dlkm => "dlkm".to_string(),
            Self::Unknown(n) => format!("unknown({n})"),
        }
    }
}

/// A vendor_ramdisk fragment.
#[derive(Debug, Clone)]
pub struct RamdiskEntry {
    pub size: u32,
    pub offset: u32,
    pub ty: RamdiskType,
    pub name: String,
    pub board_id: [u32; 16],
}

impl RamdiskEntry {
    fn parse(buf: &[u8]) -> Result<Self> {
        if buf.len() < TABLE_ENTRY_SIZE as usize {
            return Err(Error::msg("short read of vendor_ramdisk_table_entry"));
        }
        let rd32 = |o: usize| u32::from_le_bytes(buf[o..o + 4].try_into().expect("len=4"));
        let mut board_id = [0u32; 16];
        for (i, v) in board_id.iter_mut().enumerate() {
            *v = rd32(44 + i * 4);
        }
        let name_end = buf[12..44].iter().position(|&c| c == 0).unwrap_or(32);
        Ok(Self {
            size: rd32(0),
            offset: rd32(4),
            ty: RamdiskType::from_u32(rd32(8)),
            name: String::from_utf8_lossy(&buf[12..12 + name_end]).into_owned(),
            board_id,
        })
    }

    pub fn write(&self, out: &mut [u8]) {
        out[0..4].copy_from_slice(&self.size.to_le_bytes());
        out[4..8].copy_from_slice(&self.offset.to_le_bytes());
        out[8..12].copy_from_slice(&self.ty.as_u32().to_le_bytes());
        let nb = self.name.as_bytes();
        let n = nb.len().min(31);
        out[12..12 + n].copy_from_slice(&nb[..n]);
        for (i, v) in self.board_id.iter().enumerate() {
            out[44 + i * 4..48 + i * 4].copy_from_slice(&v.to_le_bytes());
        }
    }
}

/// a partition's location within the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Part {
    pub offset: u64,
    pub size: u64,
}

/// The parsed vendor_boot header.
#[derive(Debug, Clone)]
pub struct VendorBootHeader {
    pub version: u32,
    pub page_size: u32,
    pub header_size: u32,
    pub kernel_addr: u32,
    pub ramdisk_addr: u32,
    pub tags_addr: u32,
    pub dtb_addr: u64,
    pub name: String,
    pub cmdline: String,
    pub vendor_ramdisk: Part,
    pub dtb: Part,
    pub table: Part,
    pub bootconfig: Part,
    pub table_entry_num: u32,
    pub table_entry_size: u32,
}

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
        .ok_or_else(|| Error::msg(format!("vendor_boot header out of bounds @{off}")))
}

fn rd64(buf: &[u8], off: usize) -> Result<u64> {
    buf.get(off..off + 8)
        .map(|s| u64::from_le_bytes(s.try_into().expect("len=8")))
        .ok_or_else(|| Error::msg(format!("vendor_boot header out of bounds @{off}")))
}

/// Parse the vendor_boot header (at least 2128 bytes).
pub fn parse_header(buf: &[u8]) -> Result<VendorBootHeader> {
    if buf.len() < V3_HEADER_SIZE as usize {
        return Err(Error::msg("vendor_boot header is smaller than 2112 bytes"));
    }
    if &buf[0..8] != VENDOR_BOOT_MAGIC {
        return Err(Error::msg(format!(
            "wrong vendor_boot magic: {:02X?}",
            &buf[0..8]
        )));
    }
    let version = rd32(buf, 8)?;
    if !(3..=4).contains(&version) {
        return Err(Error::msg(format!("unknown vendor_boot version {version}")));
    }
    let page_size = rd32(buf, 12)?;
    if page_size == 0 || !page_size.is_power_of_two() {
        return Err(Error::msg(format!("invalid page_size: {page_size}")));
    }
    let ps = page_size as u64;
    let vendor_ramdisk_size = rd32(buf, 24)? as u64;
    let header_size = rd32(buf, 2096)?;
    let dtb_size = rd32(buf, 2100)? as u64;

    let vendor_ramdisk_off = ps;
    let dtb_off = align_up(vendor_ramdisk_off + vendor_ramdisk_size, ps);
    let mut cur = align_up(dtb_off + dtb_size, ps);

    let (table, bootconfig, table_entry_num, table_entry_size) = if version == 4 {
        if buf.len() < V4_HEADER_SIZE as usize {
            return Err(Error::msg(
                "vendor_boot v4 header is smaller than 2128 bytes",
            ));
        }
        let table_size = rd32(buf, 2112)? as u64;
        let num = rd32(buf, 2116)?;
        let entry_size = rd32(buf, 2120)?;
        let bootconfig_size = rd32(buf, 2124)? as u64;
        let table_off = cur;
        cur = align_up(table_off + table_size, ps);
        let bootconfig_off = cur;
        (
            Part {
                offset: table_off,
                size: table_size,
            },
            Part {
                offset: bootconfig_off,
                size: bootconfig_size,
            },
            num,
            entry_size,
        )
    } else {
        (Part::default(), Part::default(), 0, 0)
    };

    Ok(VendorBootHeader {
        version,
        page_size,
        header_size,
        kernel_addr: rd32(buf, 16)?,
        ramdisk_addr: rd32(buf, 20)?,
        tags_addr: rd32(buf, 2076)?,
        dtb_addr: rd64(buf, 2104)?,
        name: cstr(&buf[2080..2080 + NAME_SIZE]),
        cmdline: cstr(&buf[28..28 + ARGS_SIZE]),
        vendor_ramdisk: Part {
            offset: vendor_ramdisk_off,
            size: vendor_ramdisk_size,
        },
        dtb: Part {
            offset: dtb_off,
            size: dtb_size,
        },
        table,
        bootconfig,
        table_entry_num,
        table_entry_size,
    })
}

/// Open a vendor_boot image.
pub fn open<R: RandomRead + ?Sized>(io: &mut R) -> Result<VendorBootHeader> {
    let head = io.read_at(0, 4096)?;
    parse_header(&head)
}

pub const PART_NAMES: [&str; 4] = [
    "vendor_ramdisk",
    "dtb",
    "vendor_ramdisk_table",
    "bootconfig",
];

fn part_of(h: &VendorBootHeader, name: &str) -> Result<Part> {
    Ok(match name {
        "vendor_ramdisk" => h.vendor_ramdisk,
        "dtb" => h.dtb,
        "vendor_ramdisk_table" => h.table,
        "bootconfig" => h.bootconfig,
        _ => return Err(Error::msg(format!("unknown vendor_boot partition: {name}"))),
    })
}

/// Get raw partition bytes by name.
pub fn part<R: RandomRead + ?Sized>(
    io: &mut R,
    h: &VendorBootHeader,
    name: &str,
) -> Result<Vec<u8>> {
    let p = part_of(h, name)?;
    if p.size == 0 {
        return Ok(Vec::new());
    }
    io.read_at(p.offset, p.size)
}

/// Parse the v4 vendor_ramdisk table.
pub fn ramdisk_table<R: RandomRead + ?Sized>(
    io: &mut R,
    h: &VendorBootHeader,
) -> Result<Vec<RamdiskEntry>> {
    if h.table.size == 0 || h.table_entry_num == 0 {
        return Ok(Vec::new());
    }
    let raw = io.read_at(h.table.offset, h.table.size)?;
    let esz = if h.table_entry_size == 0 {
        TABLE_ENTRY_SIZE
    } else {
        h.table_entry_size
    } as usize;
    let mut out = Vec::new();
    for i in 0..h.table_entry_num as usize {
        let start = i * esz;
        if start + esz > raw.len() {
            return Err(Error::msg("vendor_ramdisk table entry out of bounds"));
        }
        out.push(RamdiskEntry::parse(&raw[start..start + esz])?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// v4 fragment-level parsing / editing / repacking, bootconfig, explicit pack
// ---------------------------------------------------------------------------

use super::bootimg::{compress_cpio, detect_compression_name};

/// A v4 `vendor_ramdisk` fragment with its compression format and lazy CPIO helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VendorRamdiskFragment {
    pub name: String,
    pub ty: RamdiskType,
    pub board_id: [u32; 16],
    /// Compression format name: `raw`, `gzip`, `lz4-frame`, `lz4-legacy`, `xz`, `zstd`.
    pub format: String,
    /// On-disk fragment bytes (compressed or raw CPIO).
    pub raw: Vec<u8>,
}

impl VendorRamdiskFragment {
    /// Return the decompressed CPIO bytes of this fragment.
    pub fn cpio_bytes(&self) -> Result<Vec<u8>> {
        if self.raw.is_empty() {
            return Ok(Vec::new());
        }
        let unpacked = fs_toolkit_archive::compress::decompress_auto(&self.raw)?;
        if unpacked.len() < 6
            || (&unpacked[..6] != fs_toolkit_archive::archive::cpio::NEWC_MAGIC
                && &unpacked[..6] != fs_toolkit_archive::archive::cpio::CRC_MAGIC)
        {
            return Err(Error::msg(format!(
                "vendor_ramdisk fragment '{}' is not a CPIO archive",
                self.name
            )));
        }
        Ok(unpacked)
    }

    /// Parse the fragment's CPIO entries.
    pub fn parse_cpio(&self) -> Result<Vec<fs_toolkit_archive::archive::cpio::CpioEntry>> {
        let bytes = self.cpio_bytes()?;
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        fs_toolkit_archive::archive::cpio::parse(&bytes)
    }

    /// Create a fragment from CPIO entries using the given compression format name
    /// (`raw`, `gzip`, `lz4-frame`, `lz4-legacy`, `xz`, `zstd`).
    pub fn from_cpio(
        entries: &[fs_toolkit_archive::archive::cpio::CpioEntry],
        name: impl Into<String>,
        ty: RamdiskType,
        board_id: [u32; 16],
        format: &str,
    ) -> Result<Self> {
        let cpio = fs_toolkit_archive::archive::cpio::build(entries)?;
        let compressed = if format == "raw" {
            cpio
        } else {
            compress_cpio(&cpio, format)?
        };
        if compressed.len() > u32::MAX as usize {
            return Err(Error::msg("vendor_ramdisk fragment exceeds u32 size"));
        }
        Ok(Self {
            name: name.into(),
            ty,
            board_id,
            format: format.to_string(),
            raw: compressed,
        })
    }

    /// Replace the fragment contents by re-serializing `entries` and recompressing with the
    /// fragment's original `format` (keeps name/type/board_id).
    pub fn replace_cpio(
        &mut self,
        entries: &[fs_toolkit_archive::archive::cpio::CpioEntry],
    ) -> Result<()> {
        let cpio = fs_toolkit_archive::archive::cpio::build(entries)?;
        let compressed = if self.format == "raw" {
            cpio
        } else {
            compress_cpio(&cpio, &self.format)?
        };
        if compressed.len() > u32::MAX as usize {
            return Err(Error::msg("vendor_ramdisk fragment exceeds u32 size"));
        }
        self.raw = compressed;
        Ok(())
    }

    /// Replace the fragment bytes verbatim (format is re-detected from the new bytes).
    pub fn replace_raw(&mut self, raw: Vec<u8>) {
        self.format = detect_compression_name(&raw).to_string();
        self.raw = raw;
    }
}

/// Unpack every v4 `vendor_ramdisk` fragment according to `vendor_ramdisk_table`.
///
/// Rejects `vendor_boot` v3 explicitly (v3 has a single monolithic `vendor_ramdisk` and no
/// table/bootconfig; use [`part`] instead).
pub fn unpack_ramdisk_fragments<R: RandomRead + ?Sized>(
    io: &mut R,
    h: &VendorBootHeader,
) -> Result<Vec<VendorRamdiskFragment>> {
    if h.version != 4 {
        return Err(Error::msg(
            "vendor_boot v3 has no ramdisk table / fragments; only v4 is fragment-editable",
        ));
    }
    let entries = ramdisk_table(io, h)?;
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let vr = part(io, h, "vendor_ramdisk")?;
    let mut out = Vec::with_capacity(entries.len());
    for e in entries {
        let start = e.offset as usize;
        let len = e.size as usize;
        let end = start
            .checked_add(len)
            .ok_or_else(|| Error::msg("vendor_ramdisk fragment offset overflow"))?;
        if end > vr.len() {
            return Err(Error::msg(format!(
                "vendor_ramdisk fragment '{}' out of bounds ({start}+{len} > {})",
                e.name,
                vr.len()
            )));
        }
        let raw = vr[start..end].to_vec();
        let format = detect_compression_name(&raw).to_string();
        out.push(VendorRamdiskFragment {
            name: e.name,
            ty: e.ty,
            board_id: e.board_id,
            format,
            raw,
        });
    }
    Ok(out)
}

/// Concatenate fragment payloads (each fragment start 4-byte aligned with zero padding) and
/// rebuild a `vendor_ramdisk_table` matching the new offsets/sizes.
///
/// Returns `(vendor_ramdisk_bytes, table_bytes)`. `table_entry_size` of 0 uses 108 (v4 default).
pub fn build_vendor_ramdisk_and_table(
    fragments: &[VendorRamdiskFragment],
    table_entry_size: u32,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let esz = if table_entry_size == 0 {
        TABLE_ENTRY_SIZE
    } else {
        table_entry_size
    };
    if !(TABLE_ENTRY_SIZE..=4096).contains(&esz) {
        return Err(Error::msg(format!(
            "invalid vendor_ramdisk_table entry size {esz}"
        )));
    }
    let mut vr: Vec<u8> = Vec::new();
    let mut table = vec![0u8; esz as usize * fragments.len()];
    for (i, f) in fragments.iter().enumerate() {
        let offset = align_up(vr.len() as u64, 4) as usize;
        vr.resize(offset, 0);
        if f.raw.len() > u32::MAX as usize || offset > u32::MAX as usize {
            return Err(Error::msg("vendor_ramdisk exceeds 32-bit table limits"));
        }
        vr.extend_from_slice(&f.raw);
        let entry = RamdiskEntry {
            size: f.raw.len() as u32,
            offset: offset as u32,
            ty: f.ty,
            name: f.name.clone(),
            board_id: f.board_id,
        };
        let start = i * esz as usize;
        entry.write(&mut table[start..start + esz as usize]);
    }
    Ok((vr, table))
}

/// Explicitly pack a vendor_boot v3/v4 image from in-memory parts (no filesystem mtimes).
///
/// - v3: `ramdisk_table` and `bootconfig` must be empty (rejected otherwise).
/// - v4: `ramdisk_table` bytes are written as-is; header `vendor_ramdisk_table_size`,
///   `entry_num`, `entry_size` and `bootconfig_size` are recomputed. Build the table with
///   [`build_vendor_ramdisk_and_table`] after editing fragments.
pub fn pack_from_parts(
    h: &VendorBootHeader,
    vendor_ramdisk: &[u8],
    dtb: &[u8],
    ramdisk_table: &[u8],
    bootconfig: &[u8],
) -> Result<Vec<u8>> {
    if !(3..=4).contains(&h.version) {
        return Err(Error::msg(format!(
            "unsupported vendor_boot version {}",
            h.version
        )));
    }
    let page_size = h.page_size;
    if page_size == 0 || !page_size.is_power_of_two() {
        return Err(Error::msg(format!("invalid page_size: {page_size}")));
    }
    let min_hdr = if h.version == 4 {
        V4_HEADER_SIZE
    } else {
        V3_HEADER_SIZE
    };
    let header_size = if h.header_size == 0 {
        min_hdr
    } else {
        h.header_size
    };
    if header_size < min_hdr || header_size as usize > page_size as usize || header_size > 4096 {
        return Err(Error::msg(format!(
            "invalid vendor_boot header_size {header_size} (min {min_hdr}, max {})",
            page_size.min(4096)
        )));
    }
    if vendor_ramdisk.len() > u32::MAX as usize
        || dtb.len() > u32::MAX as usize
        || ramdisk_table.len() > u32::MAX as usize
        || bootconfig.len() > u32::MAX as usize
    {
        return Err(Error::msg("vendor_boot part exceeds 32-bit size field"));
    }
    if h.version == 3 && (!ramdisk_table.is_empty() || !bootconfig.is_empty()) {
        return Err(Error::msg(
            "vendor_boot v3 does not support vendor_ramdisk_table or bootconfig",
        ));
    }
    let entry_size = if h.table_entry_size == 0 {
        TABLE_ENTRY_SIZE
    } else {
        h.table_entry_size
    };
    let entry_num = if h.version == 4 && !ramdisk_table.is_empty() {
        if entry_size < TABLE_ENTRY_SIZE || entry_size as usize > 4096 {
            return Err(Error::msg(format!(
                "invalid vendor_ramdisk_table entry size {entry_size}"
            )));
        }
        if !ramdisk_table.len().is_multiple_of(entry_size as usize) {
            return Err(Error::msg(
                "vendor_ramdisk_table size is not a multiple of entry_size",
            ));
        }
        (ramdisk_table.len() / entry_size as usize) as u32
    } else {
        0
    };

    let ps = page_size as u64;
    let hdr_len = align_up(header_size as u64, ps) as usize;
    let mut hdr = vec![0u8; hdr_len];
    hdr[0..8].copy_from_slice(VENDOR_BOOT_MAGIC);
    hdr[8..12].copy_from_slice(&h.version.to_le_bytes());
    hdr[12..16].copy_from_slice(&page_size.to_le_bytes());
    hdr[16..20].copy_from_slice(&h.kernel_addr.to_le_bytes());
    hdr[20..24].copy_from_slice(&h.ramdisk_addr.to_le_bytes());
    hdr[24..28].copy_from_slice(&(vendor_ramdisk.len() as u32).to_le_bytes());
    let cb = h.cmdline.as_bytes();
    let cn = cb.len().min(ARGS_SIZE - 1);
    hdr[28..28 + cn].copy_from_slice(&cb[..cn]);
    hdr[2076..2080].copy_from_slice(&h.tags_addr.to_le_bytes());
    let nb = h.name.as_bytes();
    let nn = nb.len().min(NAME_SIZE - 1);
    hdr[2080..2080 + nn].copy_from_slice(&nb[..nn]);
    hdr[2096..2100].copy_from_slice(&header_size.to_le_bytes());
    hdr[2100..2104].copy_from_slice(&(dtb.len() as u32).to_le_bytes());
    hdr[2104..2112].copy_from_slice(&h.dtb_addr.to_le_bytes());
    if h.version == 4 {
        hdr[2112..2116].copy_from_slice(&(ramdisk_table.len() as u32).to_le_bytes());
        hdr[2116..2120].copy_from_slice(&entry_num.to_le_bytes());
        hdr[2120..2124].copy_from_slice(&entry_size.to_le_bytes());
        hdr[2124..2128].copy_from_slice(&(bootconfig.len() as u32).to_le_bytes());
    }
    let mut out = hdr;
    let push_padded = |out: &mut Vec<u8>, data: &[u8]| {
        out.extend_from_slice(data);
        out.resize(align_up(out.len() as u64, ps) as usize, 0);
    };
    push_padded(&mut out, vendor_ramdisk);
    push_padded(&mut out, dtb);
    if h.version == 4 {
        push_padded(&mut out, ramdisk_table);
        push_padded(&mut out, bootconfig);
    }
    Ok(out)
}

/// Editable key/value view over a `vendor_boot` v4 `bootconfig` block.
///
/// Accepts both newline-separated text (`key=value\n`, as written by `mkbootimg --bootconfig`)
/// and NUL-separated parameters (`key=value\0`). Comments (`# ...`) and blank lines are
/// preserved; duplicate keys resolve to the last occurrence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootConfig {
    lines: Vec<String>,
    sep: u8,
    trailing_sep: bool,
}

impl BootConfig {
    /// Parse bootconfig bytes (must be valid UTF-8).
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let text =
            std::str::from_utf8(bytes).map_err(|_| Error::msg("bootconfig is not valid UTF-8"))?;
        if bytes.is_empty() {
            return Ok(Self {
                lines: Vec::new(),
                sep: b'\n',
                trailing_sep: true,
            });
        }
        let sep = if bytes.contains(&b'\n') { b'\n' } else { 0 };
        let mut lines: Vec<String> = Vec::new();
        let mut trailing_sep = false;
        for raw in text.split(sep as char) {
            lines.push(raw.strip_suffix('\r').unwrap_or(raw).to_string());
        }
        if lines.last().is_some_and(|s| s.is_empty()) {
            lines.pop();
            trailing_sep = true;
        }
        Ok(Self {
            lines,
            sep,
            trailing_sep,
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Self::parse(bytes)
    }

    fn validate_key(key: &str) -> Result<()> {
        if key.is_empty()
            || key.contains('=')
            || key.contains('\n')
            || key.contains('\r')
            || key.contains('\0')
            || key.trim() != key
        {
            return Err(Error::msg("invalid bootconfig key"));
        }
        Ok(())
    }

    fn validate_value(value: &str) -> Result<()> {
        if value.contains('\n') || value.contains('\r') || value.contains('\0') {
            return Err(Error::msg("bootconfig value must be a single line"));
        }
        Ok(())
    }

    /// Look up a key (last occurrence wins).
    pub fn get(&self, key: &str) -> Option<&str> {
        for line in self.lines.iter().rev() {
            let l = line.trim();
            if l.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = l.split_once('=') {
                if k.trim() == key {
                    return Some(v.trim());
                }
            }
        }
        None
    }

    /// All values for a key in file order.
    pub fn get_all(&self, key: &str) -> Vec<&str> {
        let mut out = Vec::new();
        for line in &self.lines {
            let l = line.trim();
            if l.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = l.split_once('=') {
                if k.trim() == key {
                    out.push(v.trim());
                }
            }
        }
        out
    }

    /// All keys in file order (deduplicated, keeping first occurrence order).
    pub fn keys(&self) -> Vec<&str> {
        let mut out = Vec::new();
        for line in &self.lines {
            let l = line.trim();
            if l.starts_with('#') {
                continue;
            }
            if let Some((k, _)) = l.split_once('=') {
                let k = k.trim();
                if !out.contains(&k) {
                    out.push(k);
                }
            }
        }
        out
    }

    /// Set `key=value`: updates the last matching assignment in place, or appends a new line.
    pub fn set(&mut self, key: &str, value: &str) -> Result<()> {
        Self::validate_key(key)?;
        Self::validate_value(value)?;
        let new_line = format!("{key}={value}");
        if let Some(pos) = self.lines.iter().rposition(|line| {
            let l = line.trim();
            !l.starts_with('#') && l.split_once('=').is_some_and(|(k, _)| k.trim() == key)
        }) {
            self.lines[pos] = new_line;
        } else {
            self.lines.push(new_line);
            self.trailing_sep = true;
        }
        Ok(())
    }

    /// Remove all assignments for `key`; returns how many lines were removed.
    pub fn remove(&mut self, key: &str) -> usize {
        let before = self.lines.len();
        self.lines.retain(|line| {
            let l = line.trim();
            l.starts_with('#') || !l.split_once('=').is_some_and(|(k, _)| k.trim() == key)
        });
        before - self.lines.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lines.iter().all(|l| l.trim().is_empty())
    }

    /// Serialize back to bytes preserving separator style and trailing separator behavior.
    pub fn to_bytes(&self) -> Vec<u8> {
        if self.lines.is_empty() {
            return Vec::new();
        }
        let mut out = self
            .lines
            .join(&(self.sep as char).to_string())
            .into_bytes();
        if self.trailing_sep {
            out.push(self.sep);
        }
        out
    }
}

const MANIFEST: &str = "vendor_boot.manifest";

/// Unpack vendor_boot into a directory: raw bytes of each partition + manifest; for v4, also split out fragments per table entry.
pub fn unpack<R: RandomRead + ?Sized>(io: &mut R, dir: &Path) -> Result<VendorBootHeader> {
    let h = open(io)?;
    fs::create_dir_all(dir)?;
    for name in PART_NAMES {
        let p = part_of(&h, name)?;
        if p.size > 0 {
            fs::write(dir.join(name), io.read_at(p.offset, p.size)?)?;
        }
    }
    if h.version == 4 && h.table.size > 0 {
        let table = ramdisk_table(io, &h)?;
        let vr = part(io, &h, "vendor_ramdisk")?;
        for (i, e) in table.iter().enumerate() {
            let start = e.offset as usize;
            let len = e.size as usize;
            if start + len > vr.len() {
                continue;
            }
            let label = if e.name.is_empty() {
                format!("{i}")
            } else {
                e.name.clone()
            };
            fs::write(
                dir.join(format!("ramdisk_{label}")),
                &vr[start..start + len],
            )?;
        }
    }

    let mut m = BTreeMap::new();
    m.insert("magic", "VNDRBOOT".to_string());
    m.insert("version", h.version.to_string());
    m.insert("page_size", h.page_size.to_string());
    m.insert("header_size", h.header_size.to_string());
    m.insert("kernel_addr", h.kernel_addr.to_string());
    m.insert("ramdisk_addr", h.ramdisk_addr.to_string());
    m.insert("tags_addr", h.tags_addr.to_string());
    m.insert("dtb_addr", h.dtb_addr.to_string());
    m.insert("name", h.name.clone());
    m.insert("cmdline", h.cmdline.clone());
    m.insert("table_entry_num", h.table_entry_num.to_string());
    m.insert("table_entry_size", h.table_entry_size.to_string());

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

/// Repack vendor_boot from an unpacked directory.
pub fn repack(dir: &Path, out_path: &Path) -> Result<()> {
    let m = read_manifest(&dir.join(MANIFEST))?;
    let version = mget::<u32>(&m, "version", 4)?;
    if !(3..=4).contains(&version) {
        return Err(Error::msg(format!(
            "unsupported vendor_boot version {version}"
        )));
    }
    let page_size = mget::<u32>(&m, "page_size", 4096)?;
    if page_size == 0 || !page_size.is_power_of_two() {
        return Err(Error::msg(format!("invalid page_size: {page_size}")));
    }
    let vendor_ramdisk = read_opt(&dir.join("vendor_ramdisk"));
    let dtb = read_opt(&dir.join("dtb"));
    let table_raw = read_opt(&dir.join("vendor_ramdisk_table"));
    let bootconfig = read_opt(&dir.join("bootconfig"));

    let table_entry_num = if table_raw.is_empty() {
        0
    } else {
        mget::<u32>(&m, "table_entry_num", 0)?
    };
    let table_entry_size = mget::<u32>(
        &m,
        "table_entry_size",
        if table_raw.is_empty() {
            0
        } else {
            TABLE_ENTRY_SIZE
        },
    )?;

    let ps = page_size as u64;
    let mut hdr = vec![
        0u8;
        if version == 4 {
            V4_HEADER_SIZE as usize
        } else {
            V3_HEADER_SIZE as usize
        }
    ];
    hdr[0..8].copy_from_slice(VENDOR_BOOT_MAGIC);
    hdr[8..12].copy_from_slice(&version.to_le_bytes());
    hdr[12..16].copy_from_slice(&page_size.to_le_bytes());
    hdr[16..20].copy_from_slice(&mget::<u32>(&m, "kernel_addr", 0)?.to_le_bytes());
    hdr[20..24].copy_from_slice(&mget::<u32>(&m, "ramdisk_addr", 0)?.to_le_bytes());
    hdr[24..28].copy_from_slice(&(vendor_ramdisk.len() as u32).to_le_bytes());
    let cmd = m.get("cmdline").cloned().unwrap_or_default();
    let cb = cmd.as_bytes();
    let cn = cb.len().min(ARGS_SIZE - 1);
    hdr[28..28 + cn].copy_from_slice(&cb[..cn]);
    hdr[2076..2080].copy_from_slice(&mget::<u32>(&m, "tags_addr", 0)?.to_le_bytes());
    let nm = m.get("name").cloned().unwrap_or_default();
    let nb = nm.as_bytes();
    let nn = nb.len().min(NAME_SIZE - 1);
    hdr[2080..2080 + nn].copy_from_slice(&nb[..nn]);
    hdr[2096..2100].copy_from_slice(&mget::<u32>(&m, "header_size", V3_HEADER_SIZE)?.to_le_bytes());
    hdr[2100..2104].copy_from_slice(&(dtb.len() as u32).to_le_bytes());
    hdr[2104..2112].copy_from_slice(&mget::<u64>(&m, "dtb_addr", 0)?.to_le_bytes());
    if version == 4 {
        hdr[2112..2116].copy_from_slice(&(table_raw.len() as u32).to_le_bytes());
        hdr[2116..2120].copy_from_slice(&table_entry_num.to_le_bytes());
        hdr[2120..2124].copy_from_slice(&table_entry_size.to_le_bytes());
        hdr[2124..2128].copy_from_slice(&(bootconfig.len() as u32).to_le_bytes());
    }

    let mut out = hdr;
    out.resize(align_up(out.len() as u64, ps) as usize, 0);
    let push_padded = |out: &mut Vec<u8>, data: &[u8]| {
        out.extend_from_slice(data);
        out.resize(align_up(out.len() as u64, ps) as usize, 0);
    };
    push_padded(&mut out, &vendor_ramdisk);
    push_padded(&mut out, &dtb);
    if version == 4 {
        push_padded(&mut out, &table_raw);
        push_padded(&mut out, &bootconfig);
    }
    fs::write(out_path, &out)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fs_toolkit_base::io::MemImage;

    fn make_vboot(version: u32, vr: &[u8], dtb: &[u8], table: &[u8], bootconfig: &[u8]) -> Vec<u8> {
        let ps = 4096usize;
        let mut hdr = vec![0u8; if version == 4 { 2128 } else { 2112 }];
        hdr[0..8].copy_from_slice(VENDOR_BOOT_MAGIC);
        hdr[8..12].copy_from_slice(&version.to_le_bytes());
        hdr[12..16].copy_from_slice(&(ps as u32).to_le_bytes());
        hdr[16..20].copy_from_slice(&0x8000u32.to_le_bytes());
        hdr[20..24].copy_from_slice(&0x1000000u32.to_le_bytes());
        hdr[24..28].copy_from_slice(&(vr.len() as u32).to_le_bytes());
        hdr[28..28 + 20].copy_from_slice(b"console=ttyMSM0\x00\x00\x00\x00\x00");
        hdr[2076..2080].copy_from_slice(&0x100u32.to_le_bytes());
        hdr[2080..2084].copy_from_slice(b"vndr");
        hdr[2096..2100]
            .copy_from_slice(&if version == 4 { 2128u32 } else { 2112u32 }.to_le_bytes());
        hdr[2100..2104].copy_from_slice(&(dtb.len() as u32).to_le_bytes());
        hdr[2104..2112].copy_from_slice(&0x1F00000u64.to_le_bytes());
        if version == 4 {
            hdr[2112..2116].copy_from_slice(&(table.len() as u32).to_le_bytes());
            hdr[2116..2120].copy_from_slice(&1u32.to_le_bytes());
            hdr[2120..2124].copy_from_slice(&TABLE_ENTRY_SIZE.to_le_bytes());
            hdr[2124..2128].copy_from_slice(&(bootconfig.len() as u32).to_le_bytes());
        }
        let pad = |b: &[u8]| {
            let mut v = b.to_vec();
            v.resize(align_up(v.len() as u64, ps as u64) as usize, 0);
            v
        };
        let mut img = pad(&hdr);
        img.extend(pad(vr));
        img.extend(pad(dtb));
        if version == 4 {
            img.extend(pad(table));
            img.extend(pad(bootconfig));
        }
        img
    }

    #[test]
    fn parse_v3_and_parts() {
        let vr = vec![0xAA; 300];
        let dtb = vec![0xBB; 100];
        let img = make_vboot(3, &vr, &dtb, &[], &[]);
        let mut io = MemImage::new(&img);
        let h = open(&mut io).unwrap();
        assert_eq!(h.version, 3);
        assert_eq!(h.page_size, 4096);
        assert_eq!(h.vendor_ramdisk.offset, 4096);
        assert_eq!(h.vendor_ramdisk.size, 300);
        assert_eq!(h.dtb.offset, 8192);
        assert_eq!(part(&mut io, &h, "vendor_ramdisk").unwrap(), vr);
        assert_eq!(part(&mut io, &h, "dtb").unwrap(), dtb);
        assert_eq!(h.cmdline, "console=ttyMSM0");
    }

    #[test]
    fn parse_v4_table_and_bootconfig() {
        let vr = vec![0x11; 512];
        let dtb = vec![0x22; 64];
        let mut table = vec![0u8; TABLE_ENTRY_SIZE as usize];
        let entry = RamdiskEntry {
            size: 128,
            offset: 0,
            ty: RamdiskType::Platform,
            name: "platform".to_string(),
            board_id: [0; 16],
        };
        entry.write(&mut table);
        let bc = b"androidboot.foo=1";
        let img = make_vboot(4, &vr, &dtb, &table, bc);
        let mut io = MemImage::new(&img);
        let h = open(&mut io).unwrap();
        assert_eq!(h.version, 4);
        assert_eq!(h.table.size, TABLE_ENTRY_SIZE as u64);
        assert_eq!(h.bootconfig.size, bc.len() as u64);
        let entries = ramdisk_table(&mut io, &h).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "platform");
        assert_eq!(entries[0].ty, RamdiskType::Platform);
        assert_eq!(entries[0].size, 128);
        assert_eq!(part(&mut io, &h, "bootconfig").unwrap(), bc);
    }

    #[test]
    fn unpack_repack_roundtrip_v4() {
        let vr = vec![0x33; 700];
        let dtb = vec![0x44; 200];
        let mut table = vec![0u8; TABLE_ENTRY_SIZE as usize];
        RamdiskEntry {
            size: 700,
            offset: 0,
            ty: RamdiskType::Dlkm,
            name: "dlkm".to_string(),
            board_id: [7; 16],
        }
        .write(&mut table);
        let bc = b"androidboot.test=ok";
        let img = make_vboot(4, &vr, &dtb, &table, bc);
        let mut io = MemImage::new(&img);
        let dir = std::env::temp_dir().join(format!("fstool-vboot-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        unpack(&mut io, &dir).unwrap();
        assert!(dir.join("vendor_ramdisk").exists());
        assert!(dir.join("dtb").exists());
        assert!(dir.join("vendor_ramdisk_table").exists());
        assert!(dir.join("bootconfig").exists());
        assert!(dir.join("ramdisk_dlkm").exists());

        let out = dir.join("repacked.img");
        repack(&dir, &out).unwrap();
        let bytes = fs::read(&out).unwrap();
        let mut io2 = MemImage::new(bytes);
        let h2 = open(&mut io2).unwrap();
        assert_eq!(h2.version, 4);
        assert_eq!(part(&mut io2, &h2, "vendor_ramdisk").unwrap(), vr);
        assert_eq!(part(&mut io2, &h2, "dtb").unwrap(), dtb);
        assert_eq!(part(&mut io2, &h2, "bootconfig").unwrap(), bc);
        let e2 = ramdisk_table(&mut io2, &h2).unwrap();
        assert_eq!(e2[0].name, "dlkm");
        assert_eq!(e2[0].board_id[15], 7);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reject_bad_magic() {
        let img = vec![0u8; 4096];
        let mut io = MemImage::new(&img);
        assert!(open(&mut io).is_err());
    }

    fn sample_v4_with_fragments() -> (Vec<u8>, Vec<Vec<u8>>) {
        use fs_toolkit_archive::archive::cpio::{self, CpioEntry};
        let c1 = cpio::build(&[
            CpioEntry::file("init", b"#!/system/bin/sh\n".to_vec()),
            CpioEntry::dir("etc"),
            CpioEntry::file("etc/fstab", b"system / ext4 ro\n".to_vec()),
        ])
        .unwrap();
        let c2 = cpio::build(&[CpioEntry::file("vendor_mod.ko", vec![0x7F; 1024])]).unwrap();
        let c3 = cpio::build(&[CpioEntry::file("recovery_only", b"1".to_vec())]).unwrap();
        let f1 = compress_cpio(&c1, "gzip").unwrap();
        let f2 = compress_cpio(&c2, "lz4-frame").unwrap();
        let f3 = c3.clone(); // raw cpio
        let frags = vec![
            VendorRamdiskFragment {
                name: "platform".into(),
                ty: RamdiskType::Platform,
                board_id: [1; 16],
                format: "gzip".into(),
                raw: f1.clone(),
            },
            VendorRamdiskFragment {
                name: "dlkm".into(),
                ty: RamdiskType::Dlkm,
                board_id: [2; 16],
                format: "lz4-frame".into(),
                raw: f2.clone(),
            },
            VendorRamdiskFragment {
                name: "recovery".into(),
                ty: RamdiskType::Recovery,
                board_id: [3; 16],
                format: "raw".into(),
                raw: f3.clone(),
            },
        ];
        let (vr, table) = build_vendor_ramdisk_and_table(&frags, 0).unwrap();
        let dtb = vec![0xD0; 256];
        let bc = b"androidboot.hardware=qcom\nandroidboot.serialno=ABC123\n";
        let h = VendorBootHeader {
            version: 4,
            page_size: 4096,
            header_size: V4_HEADER_SIZE,
            kernel_addr: 0x8000,
            ramdisk_addr: 0x1000000,
            tags_addr: 0x100,
            dtb_addr: 0x1F00000,
            name: "vndr".into(),
            cmdline: "console=ttyMSM0".into(),
            vendor_ramdisk: Part::default(),
            dtb: Part::default(),
            table: Part::default(),
            bootconfig: Part::default(),
            table_entry_num: 0,
            table_entry_size: 0,
        };
        let img = pack_from_parts(&h, &vr, &dtb, &table, bc).unwrap();
        (img, vec![f1, f2, f3])
    }

    #[test]
    fn v4_fragment_edit_rebuild_table_and_pack() {
        use fs_toolkit_archive::archive::cpio::CpioEditor;
        let (img, orig_raw) = sample_v4_with_fragments();
        let mut io = MemImage::new(&img);
        let h = open(&mut io).unwrap();
        assert_eq!(h.table_entry_num, 3);
        let frags = unpack_ramdisk_fragments(&mut io, &h).unwrap();
        assert_eq!(frags.len(), 3);
        assert_eq!(frags[0].format, "gzip");
        assert_eq!(frags[1].format, "lz4-frame");
        assert_eq!(frags[2].format, "raw");
        assert_eq!(frags[0].raw, orig_raw[0]);
        assert_eq!(frags[1].raw, orig_raw[1]);
        assert_eq!(frags[2].raw, orig_raw[2]);
        let entries = frags[0].parse_cpio().unwrap();
        assert_eq!(entries.len(), 3);

        // Edit platform fragment in place with CpioEditor, preserving gzip format.
        let mut frags = frags;
        let cpio = frags[0].cpio_bytes().unwrap();
        let mut ed = CpioEditor::from_bytes(&cpio).unwrap();
        ed.add_file("adb_enable", b"1".to_vec()).unwrap();
        ed.append_text_once("init", "# adb", "\nsetprop service.adb.tcp.port 5555\n")
            .unwrap();
        frags[0].replace_cpio(ed.entries()).unwrap();
        assert_eq!(frags[0].format, "gzip");
        assert!(
            frags[0]
                .parse_cpio()
                .unwrap()
                .iter()
                .any(|e| e.name == "adb_enable")
        );
        assert_eq!(frags[0].name, "platform");
        assert_eq!(frags[0].board_id, [1; 16]);

        // Rebuild table + vendor_ramdisk, edit bootconfig, pack v4 again.
        let (vr, table) = build_vendor_ramdisk_and_table(&frags, 0).unwrap();
        let mut bc = BootConfig::parse(&part(&mut io, &h, "bootconfig").unwrap()).unwrap();
        assert_eq!(bc.get("androidboot.serialno"), Some("ABC123"));
        bc.set("androidboot.adb_port", "5555").unwrap();
        bc.set("androidboot.serialno", "NEW999").unwrap();
        let bc_bytes = bc.to_bytes();
        let mut h2 = h.clone();
        h2.table_entry_num = 3;
        h2.table_entry_size = TABLE_ENTRY_SIZE;
        let dtb = part(&mut io, &h, "dtb").unwrap();
        let img2 = pack_from_parts(&h2, &vr, &dtb, &table, &bc_bytes).unwrap();
        let mut io2 = MemImage::new(&img2);
        let h2 = open(&mut io2).unwrap();
        assert_eq!(h2.table_entry_num, 3);
        assert_eq!(h2.table_entry_size, TABLE_ENTRY_SIZE);
        let frags2 = unpack_ramdisk_fragments(&mut io2, &h2).unwrap();
        assert_eq!(frags2.len(), 3);
        assert_eq!(frags2[0].format, "gzip");
        assert_eq!(frags2[1].format, "lz4-frame");
        assert_eq!(frags2[2].format, "raw");
        let e2 = frags2[0].parse_cpio().unwrap();
        assert_eq!(
            e2.iter().find(|e| e.name == "adb_enable").unwrap().data,
            b"1"
        );
        assert!(
            String::from_utf8_lossy(&e2.iter().find(|e| e.name == "init").unwrap().data)
                .contains("service.adb.tcp.port 5555")
        );
        let bc2 = BootConfig::parse(&part(&mut io2, &h2, "bootconfig").unwrap()).unwrap();
        assert_eq!(bc2.get("androidboot.serialno"), Some("NEW999"));
        assert_eq!(bc2.get("androidboot.adb_port"), Some("5555"));
        // table entry offsets/sizes updated and consistent
        for (e, f) in ramdisk_table(&mut io2, &h2).unwrap().iter().zip(&frags2) {
            assert_eq!(e.size as usize, f.raw.len());
            assert_eq!(e.offset % 4, 0);
        }
    }

    #[test]
    fn v3_rejected_explicitly_for_fragments_and_v4_fields() {
        let img = make_vboot(3, &[1, 2, 3], &[4, 5], &[], &[]);
        let mut io = MemImage::new(&img);
        let h = open(&mut io).unwrap();
        let err = unpack_ramdisk_fragments(&mut io, &h).unwrap_err();
        assert!(err.to_string().contains("v3"));
        let hdr = VendorBootHeader {
            version: 3,
            page_size: 4096,
            header_size: V3_HEADER_SIZE,
            kernel_addr: 0,
            ramdisk_addr: 0,
            tags_addr: 0,
            dtb_addr: 0,
            name: String::new(),
            cmdline: String::new(),
            vendor_ramdisk: Part::default(),
            dtb: Part::default(),
            table: Part::default(),
            bootconfig: Part::default(),
            table_entry_num: 0,
            table_entry_size: 0,
        };
        assert!(pack_from_parts(&hdr, &[1], &[2], &[0u8; 108], &[]).is_err());
        assert!(pack_from_parts(&hdr, &[1], &[2], &[], b"k=v\n").is_err());
        let ok = pack_from_parts(&hdr, &[1, 2, 3], &[4, 5], &[], &[]).unwrap();
        let mut io2 = MemImage::new(&ok);
        let h2 = open(&mut io2).unwrap();
        assert_eq!(h2.version, 3);
        assert_eq!(
            part(&mut io2, &h2, "vendor_ramdisk").unwrap(),
            vec![1, 2, 3]
        );
        assert_eq!(part(&mut io2, &h2, "dtb").unwrap(), vec![4, 5]);
    }

    #[test]
    fn bootconfig_parse_query_set_remove() {
        let bc = BootConfig::parse(
            b"# comment\nandroidboot.foo=1\nandroidboot.bar = hello\nfoo=dup\nfoo=last\n",
        )
        .unwrap();
        assert_eq!(bc.get("androidboot.foo"), Some("1"));
        assert_eq!(bc.get("androidboot.bar"), Some("hello"));
        assert_eq!(bc.get("foo"), Some("last"));
        assert_eq!(bc.get_all("foo"), vec!["dup", "last"]);
        assert_eq!(bc.keys(), vec!["androidboot.foo", "androidboot.bar", "foo"]);
        let mut bc = bc;
        bc.set("androidboot.tcp", "5555").unwrap();
        bc.set("foo", "replaced").unwrap();
        assert_eq!(bc.get("foo"), Some("replaced"));
        assert_eq!(bc.remove("foo"), 2);
        assert_eq!(bc.get("foo"), None);
        let out = bc.to_bytes();
        assert!(out.starts_with(b"# comment\n"));
        assert!(out.ends_with(b"\n"));
        assert!(String::from_utf8_lossy(&out).contains("androidboot.tcp=5555"));

        // NUL-separated format roundtrip
        let nul = BootConfig::parse(b"a=1\0b=2\0").unwrap();
        assert_eq!(nul.get("b"), Some("2"));
        assert_eq!(nul.to_bytes(), b"a=1\0b=2\0");
        // invalid inputs rejected
        assert!(BootConfig::parse(&[0xFF, 0xFE]).is_err());
        let mut bad = BootConfig::parse(b"").unwrap();
        assert!(bad.set("a=b", "1").is_err());
        assert!(bad.set("a", "x\ny").is_err());
    }
}
