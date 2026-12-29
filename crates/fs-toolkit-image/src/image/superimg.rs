//! Android super dynamic partitions (LP metadata) parsing, aligned with AOSP liblp, with zero external dependencies.
//!
//! super.img layout:
//! - LBA 0x8 (offset 0x1000): geometry (including geometry magic + logical block size)
//! - offset 0x3000: header ("0PLA"), containing TableDescriptors for the partition table / extent table
//! - partition table entry: `name[36]` + attributes + first_extent_index + num_extents
//! - extent table entry: num_sectors + target_type + target_data (= sector offset) + target_source
//!
//! Supports two geometry magics (the AOSP standard `gDla` and a variant used by some MTK devices),
//! consistent with the behavior of mtkclient-rs fs_shell's LpTranslator.

use super::sha256;

pub use super::superimg_ops::pack_partitions;
use fs_toolkit_base::error::{Error, Result};
use fs_toolkit_base::io::RandomRead;

pub const LP_GEOMETRY_MAGIC: u32 = 0x674C_4164; // "dLAg" LE = "gDla"
pub const LP_GEOMETRY_MAGIC_ALT: u32 = 0x616C_4467;
pub const LP_HEADER_MAGIC: u32 = 0x414C_5030; // "0PLA"
pub const LP_ATTR_READONLY: u32 = 0x0000_0001;
pub const LP_ATTR_SLOT_SUFFIXED: u32 = 0x0000_0002;

// Authoritative constants from AOSP metadata_format.h
pub const LP_METADATA_GEOMETRY_MAGIC: u32 = 0x616c_4467; // "gDla"
pub const LP_METADATA_HEADER_MAGIC: u32 = 0x414c_5030; // "0PLA"
pub const LP_METADATA_GEOMETRY_SIZE: usize = 4096;
pub const LP_METADATA_HEADER_SIZE: usize = 256; // v1.2 extended header
pub const LP_METADATA_MAJOR_VERSION: u16 = 10;
pub const LP_METADATA_MINOR_VERSION: u16 = 2;
pub const LP_PARTITION_RESERVED_BYTES: usize = 4096;
pub const LP_TARGET_TYPE_LINEAR: u32 = 0;
pub const LP_TARGET_TYPE_ZERO: u32 = 1;

/// Sentinel `phys_offset` in [`LpExtent`] denoting a `LP_TARGET_TYPE_ZERO` extent
/// (logical bytes read as zeros, no backing storage).
pub const LP_ZERO_TARGET_SENTINEL: u64 = u64::MAX;
/// Fixed sector unit used by LP extent tables (AOSP `LP_SECTOR_SIZE`).
pub const LP_SECTOR_SIZE: u64 = 512;
/// Maximum entries accepted per LP table when parsing hostile images.
pub const LP_MAX_PARTITIONS: usize = 4096;
pub const LP_MAX_EXTENTS: usize = 65536;
pub const LP_MAX_GROUPS: usize = 1024;
pub const LP_MAX_BLOCK_DEVICES: usize = 64;

/// Physical extent mapping of a logical partition (`phys_offset == LP_ZERO_TARGET_SENTINEL`
/// denotes a zero-filled target).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LpExtent {
    pub phys_offset: u64,
    pub size: u64,
}

/// An LP logical partition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LpPartition {
    pub name: String,
    pub attributes: u32,
    pub first_extent_index: u32,
    pub num_extents: u32,
    /// Index into [`SuperMetadata::groups`] (0 when the entry table predates group_index).
    pub group_index: u32,
}

impl LpPartition {
    /// Whether this partition name is meant to carry a slot suffix (`_a` / `_b`).
    pub fn is_slot_suffixed(&self) -> bool {
        self.attributes & LP_ATTR_SLOT_SUFFIXED != 0
    }
}

/// A translated logical-range segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LpSegment {
    /// Backed by `len` bytes at `phys_offset` in the super image.
    Data { phys_offset: u64, len: u64 },
    /// `len` logical bytes that read as zeros.
    Zero { len: u64 },
}

/// Logical-to-physical offset translator (a partition view inside super).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LpTranslator {
    pub extents: Vec<LpExtent>,
    pub total_size: u64,
}

impl LpTranslator {
    /// Identity mapping for a standalone partition (logical = physical).
    pub fn identity(size: u64) -> Self {
        Self {
            extents: vec![LpExtent {
                phys_offset: 0,
                size,
            }],
            total_size: size,
        }
    }

    /// Build a translator from an ordered extent list.
    pub fn from_extents(extents: Vec<LpExtent>) -> Self {
        let total_size = extents.iter().map(|e| e.size).sum();
        Self {
            extents,
            total_size,
        }
    }

    /// A single logical offset -> a physical offset in super (does not cross extents).
    pub fn logical_to_abs(&self, logical: u64) -> Result<u64> {
        let mut acc = 0u64;
        for ext in &self.extents {
            if logical < acc + ext.size {
                if ext.phys_offset == LP_ZERO_TARGET_SENTINEL {
                    return Err(Error::msg(format!(
                        "LP logical offset 0x{logical:X} maps to a ZERO extent (no physical address)"
                    )));
                }
                return Ok(ext.phys_offset + (logical - acc));
            }
            acc += ext.size;
        }
        Err(Error::msg(format!(
            "LP offset 0x{logical:X} out of bounds (total 0x{:X})",
            self.total_size
        )))
    }

    /// Translate a logical range into ordered segments (Data / Zero), possibly crossing extents.
    pub fn map_range(&self, mut pos: u64, mut remaining: u64) -> Result<Vec<LpSegment>> {
        if pos.saturating_add(remaining) > self.total_size {
            return Err(Error::msg(format!(
                "LP range 0x{pos:X}+0x{remaining:X} exceeds total 0x{:X}",
                self.total_size
            )));
        }
        let mut out = Vec::new();
        let mut acc = 0u64;
        for ext in &self.extents {
            if remaining == 0 {
                break;
            }
            let ext_end = acc + ext.size;
            if pos < ext_end {
                let start = pos - acc;
                let n = remaining.min(ext.size - start);
                if ext.phys_offset == LP_ZERO_TARGET_SENTINEL {
                    out.push(LpSegment::Zero { len: n });
                } else {
                    out.push(LpSegment::Data {
                        phys_offset: ext.phys_offset + start,
                        len: n,
                    });
                }
                pos += n;
                remaining -= n;
            }
            acc = ext_end;
        }
        if remaining != 0 {
            return Err(Error::msg("LP range exceeds the extent coverage"));
        }
        Ok(out)
    }

    /// A contiguous logical range -> one or more `(physical offset, length)` segments.
    ///
    /// Returns an error when the range includes a ZERO extent (use [`LpTranslator::map_range`]
    /// or [`LpImage`] to read zero-backed ranges).
    pub fn translate_range(&self, pos: u64, remaining: u64) -> Result<Vec<(u64, u64)>> {
        let segs = self.map_range(pos, remaining)?;
        let mut out = Vec::with_capacity(segs.len());
        for s in segs {
            match s {
                LpSegment::Data { phys_offset, len } => out.push((phys_offset, len)),
                LpSegment::Zero { .. } => {
                    return Err(Error::msg(
                        "LP range crosses a ZERO extent (no physical range)",
                    ));
                }
            }
        }
        Ok(out)
    }
}

/// Parsed LP geometry (first geometry block found before the metadata header).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LpGeometry {
    /// Absolute offset of the geometry block in the image.
    pub offset: u64,
    pub magic: u32,
    pub struct_size: u32,
    pub metadata_max_size: u32,
    pub metadata_slot_count: u32,
    pub logical_block_size: u32,
}

/// Parsed LP metadata header fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LpHeaderInfo {
    pub offset: u64,
    pub major_version: u16,
    pub minor_version: u16,
    pub header_size: u32,
    pub tables_size: u32,
    pub flags: u32,
}

/// Parsed extent table entry (complete on-disk fields plus byte mapping).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LpMetadataExtent {
    pub num_sectors: u64,
    pub target_type: u32,
    pub target_data: u64,
    pub target_source: u32,
    /// Byte offset in the super image for LINEAR targets (0 for ZERO targets).
    pub phys_offset: u64,
    /// Byte length (`num_sectors * 512`).
    pub size: u64,
}

impl LpMetadataExtent {
    pub fn is_zero(&self) -> bool {
        self.target_type == LP_TARGET_TYPE_ZERO
    }
}

/// Parsed group table entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LpGroup {
    pub name: String,
    pub flags: u32,
    pub maximum_size: u64,
}

/// Parsed block-device table entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LpBlockDevice {
    pub first_logical_sector: u64,
    pub alignment: u32,
    pub alignment_offset: u32,
    pub size: u64,
    pub partition_name: String,
}

/// Complete LP metadata view (geometry + header + all four tables).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuperMetadata {
    pub geometry: Option<LpGeometry>,
    pub header: LpHeaderInfo,
    pub partitions: Vec<LpPartition>,
    pub extents: Vec<LpMetadataExtent>,
    pub groups: Vec<LpGroup>,
    pub block_devices: Vec<LpBlockDevice>,
    /// Geometry `logical_block_size` (defaults to 512 when geometry is absent).
    pub block_size: u32,
    /// LP extent sector unit (always 512, AOSP `LP_SECTOR_SIZE`).
    pub sector_size: u32,
}

impl SuperMetadata {
    /// Find a partition by exact name.
    pub fn partition(&self, name: &str) -> Option<&LpPartition> {
        self.partitions.iter().find(|p| p.name == name)
    }

    /// Lookup by exact name, then `name_a` / `name_b` fallback (mtkclient `find_partition_smart`).
    pub fn partition_smart(&self, name: &str) -> Option<&LpPartition> {
        self.partition(name)
            .or_else(|| self.partition(&format!("{name}_a")))
            .or_else(|| self.partition(&format!("{name}_b")))
    }

    /// Build the translator for a partition.
    pub fn translator_for(&self, p: &LpPartition) -> Result<LpTranslator> {
        let start = p.first_extent_index as usize;
        let end = start
            .checked_add(p.num_extents as usize)
            .ok_or_else(|| Error::msg("LP partition extent index overflow"))?;
        if end > self.extents.len() {
            return Err(Error::msg(format!(
                "LP partition {} extents {start}..{end} exceed table length {}",
                p.name,
                self.extents.len()
            )));
        }
        let extents = self.extents[start..end]
            .iter()
            .map(|e| LpExtent {
                phys_offset: if e.is_zero() {
                    LP_ZERO_TARGET_SENTINEL
                } else {
                    e.phys_offset
                },
                size: e.size,
            })
            .collect();
        Ok(LpTranslator::from_extents(extents))
    }

    /// Translator for a named partition.
    pub fn translator(&self, name: &str) -> Option<LpTranslator> {
        let p = self.partition_smart(name)?;
        self.translator_for(p).ok()
    }

    /// Reference-compatible lookup: `(first extent physical byte offset, total byte size)`.
    pub fn find_partition(&self, name: &str) -> Option<(u64, u64)> {
        let p = self.partition(name)?;
        let start = p.first_extent_index as usize;
        let end = start + p.num_extents as usize;
        let slice = self.extents.get(start..end)?;
        let total: u64 = slice.iter().map(|e| e.size).sum();
        let first = slice.first().map(|e| e.phys_offset).unwrap_or(0);
        Some((first, total))
    }

    /// Smart lookup including slot suffix fallback, returning `(matched_name, phys_offset, size)`.
    pub fn find_partition_smart(&self, name: &str) -> Option<(String, u64, u64)> {
        let p = self.partition_smart(name)?;
        let (off, size) = self.find_partition(&p.name)?;
        Some((p.name.clone(), off, size))
    }

    /// Resolve a bare partition name to an existing A/B-suffixed LP partition name.
    ///
    /// - already suffixed (`_a`/`_b`) → None;
    /// - bare name exists → None;
    /// - `name_a` / `name_b` exists → suffix chosen from `slot` (defaults to `a` when both exist).
    pub fn resolve_partition_name(&self, name: &str, slot: Option<char>) -> Option<String> {
        if name.ends_with("_a") || name.ends_with("_b") {
            return None;
        }
        if let Some(p) = self.partition(name) {
            if p.is_slot_suffixed() {
                let suffix = match slot {
                    Some('b') => 'b',
                    _ => 'a',
                };
                return Some(format!("{name}_{suffix}"));
            }
            return None;
        }
        let has_a = self.partition(&format!("{name}_a")).is_some();
        let has_b = self.partition(&format!("{name}_b")).is_some();
        match (slot, has_a, has_b) {
            (_, false, false) => None,
            (Some('b'), _, true) => Some(format!("{name}_b")),
            (Some('a'), true, _) => Some(format!("{name}_a")),
            (None, true, false) => Some(format!("{name}_a")),
            (None, false, true) => Some(format!("{name}_b")),
            (None, true, true) => Some(format!("{name}_a")),
            _ => None,
        }
    }
}

fn lpu16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(b[o..o + 2].try_into().expect("len=2"))
}
fn lpu32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().expect("len=4"))
}
fn lpu64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().expect("len=8"))
}

fn parse_geometry_at(buf: &[u8], offset: usize) -> Option<LpGeometry> {
    if buf.len() < offset + 52 {
        return None;
    }
    let magic = lpu32(buf, offset);
    if magic != LP_GEOMETRY_MAGIC && magic != LP_GEOMETRY_MAGIC_ALT {
        return None;
    }
    let raw_block = lpu32(buf, offset + 48);
    Some(LpGeometry {
        offset: offset as u64,
        magic,
        struct_size: lpu32(buf, offset + 4),
        metadata_max_size: lpu32(buf, offset + 40),
        metadata_slot_count: lpu32(buf, offset + 44),
        logical_block_size: if raw_block.is_power_of_two() && (512..=65536).contains(&raw_block) {
            raw_block
        } else {
            512
        },
    })
}

fn find_header_magic(head: &[u8]) -> Option<usize> {
    // aligned scan first, then byte-wise fallback
    let limit = head.len().saturating_sub(128).min(0x80000);
    let mut off = 0usize;
    while off < limit {
        if lpu32(head, off) == LP_HEADER_MAGIC {
            return Some(off);
        }
        off += 512;
    }
    let mut off = 0usize;
    while off < limit {
        if lpu32(head, off) == LP_HEADER_MAGIC {
            return Some(off);
        }
        off += 1;
    }
    None
}

fn read_td(header: &[u8], off: usize) -> (u32, u32, u32) {
    (
        lpu32(header, off),
        lpu32(header, off + 4),
        lpu32(header, off + 8),
    )
}

fn read_table<R: RandomRead + ?Sized>(
    io: &mut R,
    offset: u64,
    count: u32,
    entry_size: u32,
    limit: usize,
    min_entry: u32,
) -> Result<Vec<u8>> {
    if count as usize > limit {
        return Err(Error::kind(
            format!("LP table count {count} exceeds limit {limit}"),
            fs_toolkit_base::error::ErrorKind::Length,
        ));
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    if entry_size < min_entry || entry_size > 4096 {
        return Err(Error::kind(
            format!("LP table entry_size {entry_size} invalid (min {min_entry})"),
            fs_toolkit_base::error::ErrorKind::Invalid,
        ));
    }
    let total = (count as u64)
        .checked_mul(entry_size as u64)
        .ok_or_else(|| Error::msg("LP table size overflow"))?;
    let end = offset
        .checked_add(total)
        .ok_or_else(|| Error::msg("LP table offset overflow"))?;
    if end > io.size() {
        return Err(Error::kind(
            format!(
                "LP table 0x{offset:X}+0x{total:X} exceeds image size 0x{:X}",
                io.size()
            ),
            fs_toolkit_base::error::ErrorKind::Length,
        ));
    }
    let data = io.read_at(offset, total)?;
    if data.len() as u64 != total {
        return Err(Error::kind(
            "LP table short read",
            fs_toolkit_base::error::ErrorKind::Length,
        ));
    }
    Ok(data)
}

/// Parse complete LP metadata from a super image or standalone metadata partition.
pub fn parse<R: RandomRead + ?Sized>(io: &mut R) -> Result<SuperMetadata> {
    let size = io.size();
    if size < 128 {
        return Err(Error::kind(
            "image too small contain LP metadata",
            fs_toolkit_base::error::ErrorKind::Length,
        ));
    }

    // 1) Locate the header: standard offset 0x3000, else scan the first 512 KiB.
    let mut header_offset: u64 = 0x3000;
    let header_buf: Vec<u8>;
    let mut geometry: Option<LpGeometry> = None;

    // Try geometry at the standard offset first.
    if size >= 0x1000 + 52 {
        let geo = io.read_at(0x1000, 52)?;
        geometry = parse_geometry_at(&geo, 0);
    }

    let hdr_at_3000 = if size >= 0x3000 + 128 {
        let b = io.read_at(0x3000, 4096.min(size - 0x3000))?;
        if b.len() >= 128 && lpu32(&b, 0) == LP_HEADER_MAGIC {
            Some(b)
        } else {
            None
        }
    } else {
        None
    };
    if let Some(b) = hdr_at_3000 {
        header_buf = b;
    } else {
        let scan_len = size.min(0x80000) as usize;
        let head = io.read_at(0, scan_len as u64)?;
        let off = find_header_magic(&head).ok_or_else(|| {
            Error::kind(
                format!("LP header magic 0x{LP_HEADER_MAGIC:08X} not found"),
                fs_toolkit_base::error::ErrorKind::BadMagic,
            )
        })?;
        header_offset = off as u64;
        let need = (size - header_offset).min(4096) as usize;
        header_buf = io.read_at(header_offset, need as u64)?;
        if geometry.is_none() {
            // scan backwards from header for geometry
            let geo_start = off.saturating_sub(0x40000);
            for g in (geo_start..off).rev().step_by(512) {
                if let Some(geo) = parse_geometry_at(&head, g) {
                    geometry = Some(geo);
                    break;
                }
            }
            if geometry.is_none() {
                // byte-wise scan
                for g in (geo_start..off).rev() {
                    if g + 52 <= head.len() {
                        if let Some(geo) = parse_geometry_at(&head, g) {
                            geometry = Some(geo);
                            break;
                        }
                    }
                }
            }
        }
    }
    if header_buf.len() < 128 {
        return Err(Error::kind(
            "LP header shorter than 128 bytes",
            fs_toolkit_base::error::ErrorKind::Length,
        ));
    }
    let header = LpHeaderInfo {
        offset: header_offset,
        major_version: lpu16(&header_buf, 4),
        minor_version: lpu16(&header_buf, 6),
        header_size: lpu32(&header_buf, 8),
        tables_size: lpu32(&header_buf, 44),
        flags: if header_buf.len() >= 132 {
            lpu32(&header_buf, 128)
        } else {
            0
        },
    };
    if header.header_size < 128 || header.header_size > 4096 {
        return Err(Error::kind(
            format!("LP header_size {} invalid", header.header_size),
            fs_toolkit_base::error::ErrorKind::Invalid,
        ));
    }
    let tables_base = header_offset + header.header_size as u64;
    let (p_off, p_cnt, p_esz) = read_td(&header_buf, 80);
    let (e_off, e_cnt, e_esz) = read_td(&header_buf, 92);
    let (g_off, g_cnt, g_esz) = read_td(&header_buf, 104);
    let (b_off, b_cnt, b_esz) = read_td(&header_buf, 116);

    // 2) Parse partitions
    let p_data = read_table(
        io,
        tables_base + p_off as u64,
        p_cnt,
        p_esz,
        LP_MAX_PARTITIONS,
        48,
    )?;
    let mut partitions = Vec::with_capacity(p_cnt as usize);
    for i in 0..p_cnt as usize {
        let o = i * p_esz as usize;
        let raw_name = &p_data[o..o + 36];
        let namelen = raw_name.iter().position(|&b| b == 0).unwrap_or(36);
        let name = String::from_utf8_lossy(&raw_name[..namelen]).to_string();
        let attributes = lpu32(&p_data, o + 36);
        let first_extent_index = lpu32(&p_data, o + 40);
        let num_extents = lpu32(&p_data, o + 44);
        let group_index = if p_esz >= 52 {
            lpu32(&p_data, o + 48)
        } else {
            0
        };
        if !name.is_empty() {
            partitions.push(LpPartition {
                name,
                attributes,
                first_extent_index,
                num_extents,
                group_index,
            });
        }
    }

    // 3) Parse extents
    let e_data = read_table(
        io,
        tables_base + e_off as u64,
        e_cnt,
        e_esz,
        LP_MAX_EXTENTS,
        24,
    )?;
    let mut extents = Vec::with_capacity(e_cnt as usize);
    for i in 0..e_cnt as usize {
        let o = i * e_esz as usize;
        let num_sectors = lpu64(&e_data, o);
        let target_type = lpu32(&e_data, o + 8);
        let target_data = lpu64(&e_data, o + 12);
        let target_source = lpu32(&e_data, o + 20);
        let size = num_sectors
            .checked_mul(LP_SECTOR_SIZE)
            .ok_or_else(|| Error::msg("LP extent size overflow"))?;
        let phys_offset = if target_type == LP_TARGET_TYPE_ZERO {
            0
        } else {
            target_data
                .checked_mul(LP_SECTOR_SIZE)
                .ok_or_else(|| Error::msg("LP extent offset overflow"))?
        };
        extents.push(LpMetadataExtent {
            num_sectors,
            target_type,
            target_data,
            target_source,
            phys_offset,
            size,
        });
    }

    // 4) Parse groups
    let g_data = read_table(
        io,
        tables_base + g_off as u64,
        g_cnt,
        g_esz,
        LP_MAX_GROUPS,
        48,
    )?;
    let mut groups = Vec::with_capacity(g_cnt as usize);
    for i in 0..g_cnt as usize {
        let o = i * g_esz as usize;
        let raw_name = &g_data[o..o + 36];
        let namelen = raw_name.iter().position(|&b| b == 0).unwrap_or(36);
        groups.push(LpGroup {
            name: String::from_utf8_lossy(&raw_name[..namelen]).to_string(),
            flags: lpu32(&g_data, o + 36),
            maximum_size: lpu64(&g_data, o + 40),
        });
    }

    // 5) Parse block devices
    let b_data = read_table(
        io,
        tables_base + b_off as u64,
        b_cnt,
        b_esz,
        LP_MAX_BLOCK_DEVICES,
        60,
    )?;
    let mut block_devices = Vec::with_capacity(b_cnt as usize);
    for i in 0..b_cnt as usize {
        let o = i * b_esz as usize;
        let raw_name = &b_data[o + 24..o + 60];
        let namelen = raw_name.iter().position(|&b| b == 0).unwrap_or(36);
        block_devices.push(LpBlockDevice {
            first_logical_sector: lpu64(&b_data, o),
            alignment: lpu32(&b_data, o + 8),
            alignment_offset: lpu32(&b_data, o + 12),
            size: lpu64(&b_data, o + 16),
            partition_name: String::from_utf8_lossy(&raw_name[..namelen]).to_string(),
        });
    }

    // 6) Validate partition extent references
    for p in &partitions {
        let end = (p.first_extent_index as usize)
            .checked_add(p.num_extents as usize)
            .ok_or_else(|| Error::msg("LP partition extent overflow"))?;
        if end > extents.len() {
            return Err(Error::kind(
                format!(
                    "LP partition {} extent index out of bounds ({}..{} > {})",
                    p.name,
                    p.first_extent_index,
                    end,
                    extents.len()
                ),
                fs_toolkit_base::error::ErrorKind::Length,
            ));
        }
    }

    let block_size = geometry
        .as_ref()
        .map(|g| g.logical_block_size)
        .unwrap_or(512);
    Ok(SuperMetadata {
        geometry,
        header,
        partitions,
        extents,
        groups,
        block_devices,
        block_size,
        sector_size: LP_SECTOR_SIZE as u32,
    })
}

/// Random-access adapter that exposes one logical partition of a super image through
/// [`RandomRead`], translating logical offsets across its extents and returning zeros for
/// `LP_TARGET_TYPE_ZERO` extents.
pub struct LpImage<R> {
    inner: R,
    translator: LpTranslator,
}

impl<R: RandomRead> LpImage<R> {
    /// Wrap an existing super/device reader with a precomputed translator.
    pub fn new(inner: R, translator: LpTranslator) -> Self {
        Self { inner, translator }
    }

    /// Parse the LP metadata from `inner` and open partition `name` (exact or `_a`/`_b` smart).
    pub fn open(mut inner: R, name: &str) -> Result<Self> {
        let meta = parse(&mut inner)?;
        let p = meta.partition_smart(name).ok_or_else(|| {
            Error::kind(
                format!("LP partition '{name}' not found in super metadata"),
                fs_toolkit_base::error::ErrorKind::Invalid,
            )
        })?;
        let translator = meta.translator_for(p)?;
        Ok(Self { inner, translator })
    }

    /// Access the underlying translator.
    pub fn translator(&self) -> &LpTranslator {
        &self.translator
    }

    /// Borrow the wrapped reader.
    pub fn inner(&self) -> &R {
        &self.inner
    }

    /// Consume the adapter and return the wrapped reader.
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: RandomRead> RandomRead for LpImage<R> {
    fn read_at(&mut self, offset: u64, len: u64) -> Result<Vec<u8>> {
        if len == 0 {
            if offset > self.translator.total_size {
                return Err(Error::kind(
                    "LP read past end",
                    fs_toolkit_base::error::ErrorKind::Length,
                ));
            }
            return Ok(Vec::new());
        }
        let end = offset
            .checked_add(len)
            .ok_or_else(|| Error::msg("LP read range overflow"))?;
        if end > self.translator.total_size {
            return Err(Error::kind(
                format!(
                    "LP read out of bounds: offset=0x{offset:X} len=0x{len:X} size=0x{:X}",
                    self.translator.total_size
                ),
                fs_toolkit_base::error::ErrorKind::Length,
            ));
        }
        let segs = self.translator.map_range(offset, len)?;
        let mut out = Vec::with_capacity(len as usize);
        for seg in segs {
            match seg {
                LpSegment::Data { phys_offset, len } => {
                    let phys_end = phys_offset.checked_add(len).ok_or_else(|| {
                        Error::kind(
                            "LP physical range overflow",
                            fs_toolkit_base::error::ErrorKind::Length,
                        )
                    })?;
                    if phys_end > self.inner.size() {
                        return Err(Error::kind(
                            format!(
                                "LP backing read 0x{phys_offset:X}+0x{len:X} exceeds backing size 0x{:X}",
                                self.inner.size()
                            ),
                            fs_toolkit_base::error::ErrorKind::Length,
                        ));
                    }
                    let bytes = self.inner.read_at(phys_offset, len)?;
                    if bytes.len() as u64 != len {
                        return Err(Error::kind(
                            "LP backing read returned short data",
                            fs_toolkit_base::error::ErrorKind::Length,
                        ));
                    }
                    out.extend_from_slice(&bytes);
                }
                LpSegment::Zero { len } => {
                    out.resize(out.len() + len as usize, 0);
                }
            }
        }
        Ok(out)
    }

    fn size(&self) -> u64 {
        self.translator.total_size
    }
}

/// Extract one logical partition from a super/metadata image into a contiguous byte vector.
///
/// Every extent is bounds-checked against the image; an out-of-range extent returns
/// `ErrorKind::Length` (never a truncated image).
pub fn unpack_partition(super_bytes: &[u8], name: &str) -> Result<Vec<u8>> {
    let mut io = fs_toolkit_base::io::MemImage::new(super_bytes);
    let meta = parse(&mut io)?;
    let p = meta.partition_smart(name).ok_or_else(|| {
        Error::kind(
            format!("no LP partition named '{name}'"),
            fs_toolkit_base::error::ErrorKind::Invalid,
        )
    })?;
    let mut out = Vec::new();
    let start = p.first_extent_index as usize;
    let end = start + p.num_extents as usize;
    for (i, ext) in meta.extents[start..end].iter().enumerate() {
        let idx = start + i;
        if ext.is_zero() {
            out.resize(out.len() + ext.size as usize, 0);
            continue;
        }
        let ext_end = ext.phys_offset.checked_add(ext.size).ok_or_else(|| {
            Error::kind(
                "LP extent overflow",
                fs_toolkit_base::error::ErrorKind::Length,
            )
        })?;
        if ext_end > super_bytes.len() as u64 {
            return Err(Error::kind(
                format!(
                    "partition {name}: extent {idx} at 0x{:X}+0x{:X} exceeds image 0x{:X}",
                    ext.phys_offset,
                    ext.size,
                    super_bytes.len()
                ),
                fs_toolkit_base::error::ErrorKind::Length,
            ));
        }
        out.extend_from_slice(&super_bytes[ext.phys_offset as usize..ext_end as usize]);
    }
    Ok(out)
}

/// Write `image` back into the existing extents of partition `name` (metadata/layout unchanged).
///
/// - Payloads larger than the total extent capacity fail with `ErrorKind::Length` (never truncated).
/// - Short payloads zero-fill the remainder of every extent so stale bytes cannot leak.
/// - The input slice is untouched; a new image buffer is returned.
pub fn pack_partition(super_bytes: &[u8], name: &str, image: &[u8]) -> Result<Vec<u8>> {
    let mut io = fs_toolkit_base::io::MemImage::new(super_bytes);
    let meta = parse(&mut io)?;
    let p = meta.partition_smart(name).ok_or_else(|| {
        Error::kind(
            format!("no LP partition named '{name}'"),
            fs_toolkit_base::error::ErrorKind::Invalid,
        )
    })?;
    let start = p.first_extent_index as usize;
    let end = start + p.num_extents as usize;
    let slice = &meta.extents[start..end];
    let mut layout: Vec<(Option<(usize, usize)>, u64)> = Vec::with_capacity(slice.len());
    let mut capacity = 0u64;
    for (i, ext) in slice.iter().enumerate() {
        let total_len = ext.size;
        if ext.is_zero() {
            layout.push((None, total_len));
            capacity = capacity.checked_add(total_len).ok_or_else(|| {
                Error::kind(
                    "LP capacity overflow",
                    fs_toolkit_base::error::ErrorKind::Length,
                )
            })?;
            continue;
        }
        let ext_end = ext.phys_offset.checked_add(ext.size).ok_or_else(|| {
            Error::kind(
                "LP extent overflow",
                fs_toolkit_base::error::ErrorKind::Length,
            )
        })?;
        if ext_end > super_bytes.len() as u64 {
            return Err(Error::kind(
                format!(
                    "partition {name}: extent {} at 0x{:X}+0x{:X} exceeds image 0x{:X}",
                    start + i,
                    ext.phys_offset,
                    ext.size,
                    super_bytes.len()
                ),
                fs_toolkit_base::error::ErrorKind::Length,
            ));
        }
        layout.push((
            Some((ext.phys_offset as usize, ext.size as usize)),
            total_len,
        ));
        capacity = capacity.checked_add(total_len).ok_or_else(|| {
            Error::kind(
                "LP capacity overflow",
                fs_toolkit_base::error::ErrorKind::Length,
            )
        })?;
    }
    if image.len() as u64 > capacity {
        return Err(Error::kind(
            format!(
                "partition {name}: replacement is {} bytes but extent capacity is {capacity}",
                image.len()
            ),
            fs_toolkit_base::error::ErrorKind::Length,
        ));
    }
    let mut out = super_bytes.to_vec();
    let mut written = 0usize;
    for (backing, total_len) in layout {
        if let Some((offset, length)) = backing {
            let remaining = image.len().saturating_sub(written);
            let take = remaining.min(length);
            out[offset..offset + take].copy_from_slice(&image[written..written + take]);
            out[offset + take..offset + length].fill(0);
            written += take;
        } else {
            // ZERO extent: no backing storage. Consume payload bytes logically; non-zero
            // bytes cannot be represented in a ZERO extent, so reject them explicitly.
            let remaining = image.len().saturating_sub(written);
            let take = remaining.min(total_len as usize);
            if image[written..written + take].iter().any(|&b| b != 0) {
                return Err(Error::kind(
                    format!("partition {name}: payload has non-zero bytes inside a ZERO extent"),
                    fs_toolkit_base::error::ErrorKind::Unsupported,
                ));
            }
            written += take;
        }
    }
    Ok(out)
}

/// Resolve a bare partition name against a GPT table (A/B slot fallback, mtkclient `slot::resolve_slot_name`).
///
/// - Already suffixed (`_a` / `_b`) → `None` (caller uses the name as is);
/// - bare name exists → `None` (non-A/B partition);
/// - `name_a` / `name_b` exist → return the suffix matching `slot` (default `a` when both exist
///   and no slot hint is available; the only existing variant otherwise).
pub fn resolve_slot_name(
    gpt: &super::gpt::GptTable,
    name: &str,
    slot: Option<char>,
) -> Option<String> {
    if name.ends_with("_a") || name.ends_with("_b") {
        return None;
    }
    if gpt.entries.iter().any(|e| e.name == name) {
        return None;
    }
    let has_a = gpt.entries.iter().any(|e| e.name == format!("{name}_a"));
    let has_b = gpt.entries.iter().any(|e| e.name == format!("{name}_b"));
    match (slot, has_a, has_b) {
        (_, false, false) => None,
        (Some('b'), _, true) => Some(format!("{name}_b")),
        (Some('a'), true, _) => Some(format!("{name}_a")),
        (None, true, false) => Some(format!("{name}_a")),
        (None, false, true) => Some(format!("{name}_b")),
        (None, true, true) => Some(format!("{name}_a")),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Complete LP metadata write side (aligned with AOSP liblp metadata_format.h)
// ---------------------------------------------------------------------------

/// Partition description to be written (write-side input).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LpPartitionSpec {
    pub name: String,
    pub attributes: u32,
    pub group_index: u32,
    /// Physical extents of this partition (offset/size in bytes).
    pub extents: Vec<LpExtent>,
}

/// Group description to be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LpGroupSpec {
    pub name: String,
    pub maximum_size: u64,
}

/// (name, start offset, end offset) of each partition in the image after building.
pub type LpPlaced = (String, u64, u64);

/// Block device description to be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LpBlockDeviceSpec {
    pub first_logical_sector: u64,
    pub alignment: u32,
    pub alignment_offset: u32,
    pub size: u64,
    pub partition_name: String,
}

/// All inputs required to generate complete LP metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LpMetadataSpec {
    pub partitions: Vec<LpPartitionSpec>,
    pub groups: Vec<LpGroupSpec>,
    pub block_devices: Vec<LpBlockDeviceSpec>,
    /// Logical block size (typically 4096).
    pub logical_block_size: u32,
    /// Maximum space for a single metadata copy (must be a multiple of 512, typically 1 MiB).
    pub metadata_max_size: u32,
    /// Number of metadata slots (A/B=2, non-A/B=1).
    pub metadata_slot_count: u32,
}

fn put_u32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_u16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

/// Construct LpMetadataGeometry (52 valid bytes; SHA256 covers the whole struct with the checksum field zeroed).
fn build_geometry(spec: &LpMetadataSpec) -> Result<Vec<u8>> {
    let mut g = vec![0u8; LP_METADATA_GEOMETRY_SIZE];
    put_u32(&mut g, 0, LP_METADATA_GEOMETRY_MAGIC);
    put_u32(&mut g, 4, 52); // struct_size
    // checksum @8..40, keep at 0
    put_u32(&mut g, 40, spec.metadata_max_size);
    put_u32(&mut g, 44, spec.metadata_slot_count);
    put_u32(&mut g, 48, spec.logical_block_size);
    let sum = sha256::digest(&g[..52]);
    g[8..40].copy_from_slice(&sum);
    Ok(g)
}

/// Construct a single metadata copy: header(256) + tables, including header/tables SHA256.
fn build_metadata_copy(spec: &LpMetadataSpec) -> Result<Vec<u8>> {
    // Entry sizes: partition 52 / extent 24 / group 48 / blockdev 64.
    const PART_ESIZE: u32 = 52;
    const EXT_ESIZE: u32 = 24;
    const GROUP_ESIZE: u32 = 48;
    const BD_ESIZE: u32 = 64;

    let npart = spec.partitions.len() as u32;
    let next_count: u32 = spec.partitions.iter().map(|p| p.extents.len() as u32).sum();
    let ngroup = spec.groups.len() as u32;
    let nbd = spec.block_devices.len() as u32;

    let part_off = 0u32;
    let ext_off = part_off + npart * PART_ESIZE;
    let group_off = ext_off + next_count * EXT_ESIZE;
    let bd_off = group_off + ngroup * GROUP_ESIZE;
    let tables_size = bd_off + nbd * BD_ESIZE;

    let mut out = vec![0u8; LP_METADATA_HEADER_SIZE + tables_size as usize];
    // ---- tables ----
    let mut next_idx = 0u32;
    for (pi, p) in spec.partitions.iter().enumerate() {
        let o = LP_METADATA_HEADER_SIZE + (part_off + pi as u32 * PART_ESIZE) as usize;
        let name = p.name.as_bytes();
        if name.len() > 36 {
            return Err(Error::msg(format!(
                "LP partition name too long: {}",
                p.name
            )));
        }
        out[o..o + name.len()].copy_from_slice(name);
        put_u32(&mut out, o + 36, p.attributes);
        put_u32(&mut out, o + 40, next_idx);
        put_u32(&mut out, o + 44, p.extents.len() as u32);
        put_u32(&mut out, o + 48, p.group_index);
        for ext in &p.extents {
            let eo = LP_METADATA_HEADER_SIZE + (ext_off + next_idx * EXT_ESIZE) as usize;
            put_u64(&mut out, eo, ext.size / 512);
            put_u32(&mut out, eo + 8, LP_TARGET_TYPE_LINEAR);
            put_u64(&mut out, eo + 12, ext.phys_offset / 512);
            put_u32(&mut out, eo + 20, 0); // target_source
            next_idx += 1;
        }
    }
    for (gi, g) in spec.groups.iter().enumerate() {
        let o = LP_METADATA_HEADER_SIZE + (group_off + gi as u32 * GROUP_ESIZE) as usize;
        let name = g.name.as_bytes();
        if name.len() > 36 {
            return Err(Error::msg(format!("LP group name too long: {}", g.name)));
        }
        out[o..o + name.len()].copy_from_slice(name);
        put_u64(&mut out, o + 40, g.maximum_size);
    }
    for (bi, bd) in spec.block_devices.iter().enumerate() {
        let o = LP_METADATA_HEADER_SIZE + (bd_off + bi as u32 * BD_ESIZE) as usize;
        put_u64(&mut out, o, bd.first_logical_sector);
        put_u32(&mut out, o + 8, bd.alignment);
        put_u32(&mut out, o + 12, bd.alignment_offset);
        put_u64(&mut out, o + 16, bd.size);
        let name = bd.partition_name.as_bytes();
        if name.len() > 36 {
            return Err(Error::msg(format!(
                "LP blockdev name too long: {}",
                bd.partition_name
            )));
        }
        out[o + 24..o + 24 + name.len()].copy_from_slice(name);
    }
    let tables_sum = sha256::digest(&out[LP_METADATA_HEADER_SIZE..]);

    // ---- header ----
    put_u32(&mut out, 0, LP_METADATA_HEADER_MAGIC);
    put_u16(&mut out, 4, LP_METADATA_MAJOR_VERSION);
    put_u16(&mut out, 6, LP_METADATA_MINOR_VERSION);
    put_u32(&mut out, 8, LP_METADATA_HEADER_SIZE as u32);
    // header_checksum @12..44, keep at 0 first
    put_u32(&mut out, 44, tables_size);
    out[48..80].copy_from_slice(&tables_sum);
    // descriptor offset is relative to the end of the header (i.e., the start of tables)
    put_u32(&mut out, 80, part_off);
    put_u32(&mut out, 84, npart);
    put_u32(&mut out, 88, PART_ESIZE);
    put_u32(&mut out, 92, ext_off);
    put_u32(&mut out, 96, next_count);
    put_u32(&mut out, 100, EXT_ESIZE);
    put_u32(&mut out, 104, group_off);
    put_u32(&mut out, 108, ngroup);
    put_u32(&mut out, 112, GROUP_ESIZE);
    put_u32(&mut out, 116, bd_off);
    put_u32(&mut out, 120, nbd);
    put_u32(&mut out, 124, BD_ESIZE);
    let header_sum = sha256::digest(&out[..LP_METADATA_HEADER_SIZE]);
    out[12..44].copy_from_slice(&header_sum);
    Ok(out)
}

/// Generate a complete super.img: geometry (primary/backup) + metadata (primary/backup per slot) + logical partition data.
///
/// Returns (image bytes, each partition name -> the physical offset range of its data in the image).
/// Partition data is placed directly at the corresponding image offsets according to the extents' phys_offset/size in the spec.
pub fn build_super(spec: &LpMetadataSpec, total_size: u64) -> Result<(Vec<u8>, Vec<LpPlaced>)> {
    if spec.logical_block_size == 0 || !spec.logical_block_size.is_multiple_of(512) {
        return Err(Error::msg(
            "LP logical_block_size must be a nonzero multiple of 512",
        ));
    }
    if !spec.metadata_max_size.is_multiple_of(512) || spec.metadata_max_size == 0 {
        return Err(Error::msg(
            "LP metadata_max_size must be a nonzero multiple of 512",
        ));
    }
    if spec.metadata_slot_count == 0 {
        return Err(Error::msg("LP metadata_slot_count must not be 0"));
    }
    let geo = build_geometry(spec)?;
    let meta = build_metadata_copy(spec)?;
    if meta.len() > spec.metadata_max_size as usize {
        return Err(Error::msg(format!(
            "LP metadata {} bytes exceeds the limit {}",
            meta.len(),
            spec.metadata_max_size
        )));
    }
    let mut img = vec![0u8; total_size as usize];
    // geometry primary @0x1000, backup @0x2000
    img[0x1000..0x1000 + LP_METADATA_GEOMETRY_SIZE].copy_from_slice(&geo);
    img[0x2000..0x2000 + LP_METADATA_GEOMETRY_SIZE].copy_from_slice(&geo);
    // metadata layout (authoritative formula from AOSP utility.cpp):
    //   primary(slot) = 0x1000 + 2*0x1000 + max*slot
    //   backup(slot)  = 0x1000 + 2*0x1000 + max*slot_count + max*slot
    // i.e., all primaries are laid out contiguously first, then all backups contiguously (not interleaved).
    let meta_base = LP_PARTITION_RESERVED_BYTES + 2 * LP_METADATA_GEOMETRY_SIZE;
    let slots = spec.metadata_slot_count as usize;
    let max = spec.metadata_max_size as usize;
    let backup_base = meta_base + max * slots;
    for slot in 0..slots {
        let primary = meta_base + slot * max;
        let backup = backup_base + slot * max;
        if primary + meta.len() > img.len() || backup + meta.len() > img.len() {
            return Err(Error::msg("LP metadata exceeds the image capacity"));
        }
        img[primary..primary + meta.len()].copy_from_slice(&meta);
        img[backup..backup + meta.len()].copy_from_slice(&meta);
    }
    // Partition data: written directly at the extents' phys_offset/size.
    let mut placed = Vec::new();
    for p in &spec.partitions {
        let mut start = u64::MAX;
        let mut end = 0u64;
        for ext in &p.extents {
            let off = ext.phys_offset as usize;
            let len = ext.size as usize;
            if off.checked_add(len).is_none_or(|e| e > img.len()) {
                return Err(Error::msg(format!(
                    "LP partition {} extent exceeds the image",
                    p.name
                )));
            }
            // Extent content is filled by the caller via data in the spec (left as zeros here; build_super_with_data fills it).
            start = start.min(ext.phys_offset);
            end = end.max(ext.phys_offset + ext.size);
        }
        if start != u64::MAX {
            placed.push((p.name.clone(), start, end));
        }
    }
    Ok((img, placed))
}

/// Same as [`build_super`], but writes each partition's data to its physical mapped location in extent order.
/// The byte count of each partition in `data` must equal the total size of its extents.
pub fn build_super_with_data(
    spec: &LpMetadataSpec,
    total_size: u64,
    data: &[(&str, &[u8])],
) -> Result<(Vec<u8>, Vec<LpPlaced>)> {
    let (mut img, placed) = build_super(spec, total_size)?;
    for (name, bytes) in data {
        let p = spec
            .partitions
            .iter()
            .find(|p| p.name == *name)
            .ok_or_else(|| {
                Error::msg(format!("LP data references an unknown partition: {name}"))
            })?;
        let total: u64 = p.extents.iter().map(|e| e.size).sum();
        if total != bytes.len() as u64 {
            return Err(Error::msg(format!(
                "LP partition {name} data is {} bytes != total extent size {} bytes",
                bytes.len(),
                total
            )));
        }
        let mut pos = 0usize;
        for ext in &p.extents {
            let off = ext.phys_offset as usize;
            let len = ext.size as usize;
            img[off..off + len].copy_from_slice(&bytes[pos..pos + len]);
            pos += len;
        }
    }
    Ok((img, placed))
}

/// Legacy API compatibility: keep a placeholder function, but return a clear hint to use build_super instead.
pub fn build_super_stub() -> Result<Vec<u8>> {
    Err(Error::msg(
        "please use build_super(&LpMetadataSpec, total_size) to generate a complete super image",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fs_toolkit_base::error::ErrorKind;
    use fs_toolkit_base::io::MemImage;

    fn put_u32(b: &mut [u8], o: usize, v: u32) {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u64(b: &mut [u8], o: usize, v: u64) {
        b[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn sample_super() -> Vec<u8> {
        let mut img = vec![0u8; 0x8000];
        // geometry
        put_u32(&mut img, 0x1000, LP_GEOMETRY_MAGIC);
        put_u32(&mut img, 0x1000 + 48, 4096);
        // header @ 0x3000
        put_u32(&mut img, 0x3000, LP_HEADER_MAGIC);
        put_u32(&mut img, 0x3000 + 8, 256); // header_size
        // partition table descriptor @ 80
        put_u32(&mut img, 0x3000 + 80, 0); // offset
        put_u32(&mut img, 0x3000 + 84, 1); // count
        put_u32(&mut img, 0x3000 + 88, 64); // entry size
        // extent table descriptor @ 92 (offset immediately follows the 64-byte partition table entry)
        put_u32(&mut img, 0x3000 + 92, 64);
        put_u32(&mut img, 0x3000 + 96, 1);
        put_u32(&mut img, 0x3000 + 100, 24);
        // tables_base = 0x3000 + 256
        let tbase = 0x3000 + 256;
        img[tbase..tbase + 7].copy_from_slice(b"system\0");
        put_u32(&mut img, tbase + 40, 0); // first extent index
        put_u32(&mut img, tbase + 44, 1); // num extents
        // extent: 100 sectors @ physical sector 2048
        put_u64(&mut img, tbase + 64, 100);
        put_u64(&mut img, tbase + 64 + 12, 2048);
        img
    }

    #[test]
    fn parse_super_and_translate() {
        let mut io = MemImage::new(sample_super());
        let meta = parse(&mut io).unwrap();
        assert_eq!(meta.partitions.len(), 1);
        assert_eq!(meta.partitions[0].name, "system");
        assert_eq!(meta.extents.len(), 1);
        assert_eq!(meta.extents[0].phys_offset, 2048 * 512);
        assert_eq!(meta.block_size, 4096);
        assert!(meta.geometry.is_some());
        let tr = meta.translator_for(&meta.partitions[0]).unwrap();
        assert_eq!(tr.logical_to_abs(0).unwrap(), 2048 * 512);
        assert_eq!(tr.total_size, 100 * 512);
        assert_eq!(meta.find_partition("system"), Some((2048 * 512, 100 * 512)));
    }

    #[test]
    fn identity_translator() {
        let tr = LpTranslator::identity(4096);
        assert_eq!(tr.logical_to_abs(100).unwrap(), 100);
        assert_eq!(tr.translate_range(10, 20).unwrap(), vec![(10, 20)]);
    }

    fn sample_spec() -> LpMetadataSpec {
        LpMetadataSpec {
            partitions: vec![
                LpPartitionSpec {
                    name: "system".into(),
                    attributes: 0,
                    group_index: 0,
                    extents: vec![
                        LpExtent {
                            phys_offset: 2 * 1024 * 1024,
                            size: 4096,
                        },
                        LpExtent {
                            phys_offset: 4 * 1024 * 1024,
                            size: 4096,
                        },
                    ],
                },
                LpPartitionSpec {
                    name: "vendor".into(),
                    attributes: LP_ATTR_READONLY,
                    group_index: 0,
                    extents: vec![LpExtent {
                        phys_offset: 6 * 1024 * 1024,
                        size: 8192,
                    }],
                },
            ],
            groups: vec![LpGroupSpec {
                name: "qti_dynamic_partitions".into(),
                maximum_size: 0,
            }],
            block_devices: vec![LpBlockDeviceSpec {
                first_logical_sector: 12288,
                alignment: 1 << 20,
                alignment_offset: 0,
                size: 64 * 1024 * 1024,
                partition_name: "super".into(),
            }],
            logical_block_size: 4096,
            metadata_max_size: 1024 * 1024,
            metadata_slot_count: 2,
        }
    }

    #[test]
    fn build_super_then_parse_roundtrip() {
        let spec = sample_spec();
        let sys_data = [0x11u8; 8192];
        let ven_data = [0x22u8; 8192];
        let (img, placed) = build_super_with_data(
            &spec,
            64 * 1024 * 1024,
            &[("system", &sys_data), ("vendor", &ven_data)],
        )
        .unwrap();
        assert_eq!(placed.len(), 2);
        // Official geometry magic and SHA256 verification
        assert_eq!(
            u32::from_le_bytes(img[0x1000..0x1004].try_into().unwrap()),
            LP_METADATA_GEOMETRY_MAGIC
        );
        let mut g = img[0x1000..0x1000 + 52].to_vec();
        g[8..40].fill(0);
        let expect_sum = sha256::digest(&g);
        assert_eq!(&img[0x1000 + 8..0x1000 + 40], &expect_sum);
        // Read back with the existing parse (including the slot0 primary copy @0x3000 in primary/backup metadata)
        let mut io = MemImage::new(&img);
        let meta = parse(&mut io).unwrap();
        assert_eq!(meta.partitions.len(), 2);
        assert_eq!(meta.partitions[0].name, "system");
        assert_eq!(meta.partitions[1].name, "vendor");
        assert_eq!(meta.partitions[1].attributes, LP_ATTR_READONLY);
        assert_eq!(meta.extents.len(), 3);
        assert_eq!(meta.extents[0].phys_offset, 2 * 1024 * 1024);
        assert_eq!(meta.groups.len(), 1);
        assert_eq!(meta.groups[0].name, "qti_dynamic_partitions");
        assert_eq!(meta.block_devices.len(), 1);
        assert_eq!(meta.block_devices[0].first_logical_sector, 12288);
        assert_eq!(
            meta.translator_for(&meta.partitions[0]).unwrap().total_size,
            8192
        );
        assert_eq!(
            meta.translator_for(&meta.partitions[1]).unwrap().total_size,
            8192
        );
        // Data lands at the correct physical location
        assert_eq!(
            &img[2 * 1024 * 1024..2 * 1024 * 1024 + 4096],
            &sys_data[..4096]
        );
        assert_eq!(&img[6 * 1024 * 1024..6 * 1024 * 1024 + 8192], &ven_data);
    }

    #[test]
    fn build_super_metadata_slots_layout() {
        // AOSP utility.cpp：primary(slot)=0x3000+max*slot，
        // backup(slot) = 0x3000 + max*slot_count + max*slot (contiguous, not interleaved).
        let spec = sample_spec(); // slot_count=2, max=1MiB
        let (img, _) = build_super(&spec, 64 * 1024 * 1024).unwrap();
        let base = 0x3000usize;
        let max = spec.metadata_max_size as usize;
        let backup_base = base + max * 2;
        for slot in 0..2 {
            for off in [base + slot * max, backup_base + slot * max] {
                assert_eq!(
                    u32::from_le_bytes(img[off..off + 4].try_into().unwrap()),
                    LP_METADATA_HEADER_MAGIC,
                    "slot {slot} @0x{off:X} should have the header magic"
                );
            }
        }
    }

    #[test]
    fn build_super_rejects_oversized_metadata() {
        let mut spec = sample_spec();
        spec.metadata_max_size = 512; // too small to fit header+tables
        assert!(build_super(&spec, 64 * 1024 * 1024).is_err());
    }

    #[test]
    fn lp_image_unpack_pack_and_zero_extent() {
        let spec = sample_spec();
        let sys_data: Vec<u8> = (0..8192).map(|i| (i * 13 + 7) as u8).collect();
        let ven_data = [0x44u8; 8192];
        let (img, _) = build_super_with_data(
            &spec,
            64 * 1024 * 1024,
            &[("system", &sys_data), ("vendor", &ven_data)],
        )
        .unwrap();
        // unpackPartition stitches extents in order
        let got = unpack_partition(&img, "system").unwrap();
        assert_eq!(got, sys_data);
        assert_eq!(unpack_partition(&img, "vendor").unwrap(), ven_data);
        assert_eq!(
            unpack_partition(&img, "missing").unwrap_err().error_kind(),
            ErrorKind::Invalid
        );

        // LpImage over MemImage reads across the two extents
        let mut lp = LpImage::open(MemImage::new(&img), "system").unwrap();
        assert_eq!(lp.size(), 8192);
        let mid = lp.read_at(1000, 6000).unwrap();
        assert_eq!(mid, &sys_data[1000..7000]);
        assert!(lp.read_at(8000, 500).is_err());
        // ext4 reader can consume LpImage via the normal RandomRead interface
        let mut lp2 = LpImage::open(MemImage::new(&img), "vendor").unwrap();
        assert_eq!(lp2.read_at(0, 16).unwrap(), vec![0x44u8; 16]);

        // packPartition: short replacement zero-fills remaining extents, input untouched
        let before = img.clone();
        let small = vec![0xABu8; 100];
        let packed = pack_partition(&img, "system", &small).unwrap();
        assert_eq!(img, before);
        assert_eq!(&packed[2 * 1024 * 1024..2 * 1024 * 1024 + 100], &small[..]);
        assert!(
            packed[2 * 1024 * 1024 + 100..2 * 1024 * 1024 + 4096]
                .iter()
                .all(|&b| b == 0)
        );
        assert!(
            packed[4 * 1024 * 1024..4 * 1024 * 1024 + 4096]
                .iter()
                .all(|&b| b == 0)
        );
        let back = unpack_partition(&packed, "system").unwrap();
        assert_eq!(&back[..100], &small[..]);
        assert!(back[100..].iter().all(|&b| b == 0));
        // vendor untouched
        assert_eq!(unpack_partition(&packed, "vendor").unwrap(), ven_data);
        // oversized replacement -> Length error, never truncated
        let too_big = vec![0u8; 8193];
        assert_eq!(
            pack_partition(&img, "system", &too_big)
                .unwrap_err()
                .error_kind(),
            ErrorKind::Length
        );
        // out-of-bounds extent -> Length error
        let mut io = MemImage::new(img.clone());
        let mut meta = parse(&mut io).unwrap();
        meta.extents[0].phys_offset = 64 * 1024 * 1024; // beyond image
        let mut bad = img.clone();
        // rewrite target_data in place: locate extents table is complex; instead craft via LpImage
        let tr = meta.translator_for(&meta.partitions[0]).unwrap();
        let mut lpi = LpImage::new(MemImage::new(&bad), tr);
        assert_eq!(
            lpi.read_at(0, 16).unwrap_err().error_kind(),
            ErrorKind::Length
        );
        let _ = &mut bad;

        // ZERO extent translator semantics
        let tr = LpTranslator::from_extents(vec![
            LpExtent {
                phys_offset: 0,
                size: 4,
            },
            LpExtent {
                phys_offset: LP_ZERO_TARGET_SENTINEL,
                size: 4,
            },
        ]);
        assert!(tr.logical_to_abs(5).is_err());
        assert!(tr.translate_range(2, 4).is_err());
        assert_eq!(
            tr.map_range(2, 4).unwrap(),
            vec![
                LpSegment::Data {
                    phys_offset: 2,
                    len: 2
                },
                LpSegment::Zero { len: 2 }
            ]
        );
        let mut zi = LpImage::new(MemImage::new(vec![1u8, 2, 3, 4]), tr);
        assert_eq!(zi.read_at(0, 8).unwrap(), vec![1, 2, 3, 4, 0, 0, 0, 0]);
        assert!(zi.read_at(0, 9).is_err());
    }

    #[test]
    fn superimg_parse_rejects_truncated_and_huge_tables() {
        let data = sample_super();
        // truncated table area
        assert!(parse(&mut MemImage::new(&data[..0x3100])).is_err());
        // huge partition count
        let mut bad = data.clone();
        put_u32(&mut bad, 0x3000 + 84, 0x7FFF_FFFF);
        assert!(parse(&mut MemImage::new(&bad)).is_err());
        // invalid header size
        let mut bad = data.clone();
        put_u32(&mut bad, 0x3000 + 8, 4);
        assert!(parse(&mut MemImage::new(&bad)).is_err());
        // empty data
        assert!(parse(&mut MemImage::new(Vec::<u8>::new())).is_err());
    }

    #[test]
    fn resolve_slot_names_against_gpt() {
        use super::super::gpt::{GUID_LINUX_FS, GptEntry, SECTOR_SIZE, build};
        let mk = |name: &str, first: u64| GptEntry {
            type_guid: GUID_LINUX_FS,
            unique_guid: [0x11; 16],
            first_lba: first,
            last_lba: first + 9,
            attributes: 0,
            name: name.into(),
        };
        let img = build(
            &[
                mk("misc", 100),
                mk("boot_a", 200),
                mk("boot_b", 300),
                mk("vendor_a", 400),
            ],
            4096,
            SECTOR_SIZE,
        )
        .unwrap();
        let table = super::super::gpt::parse(&img).unwrap();
        assert_eq!(
            resolve_slot_name(&table, "boot", Some('a')).as_deref(),
            Some("boot_a")
        );
        assert_eq!(
            resolve_slot_name(&table, "boot", Some('b')).as_deref(),
            Some("boot_b")
        );
        assert_eq!(
            resolve_slot_name(&table, "boot", None).as_deref(),
            Some("boot_a")
        );
        assert_eq!(resolve_slot_name(&table, "vendor", Some('b')), None);
        assert_eq!(
            resolve_slot_name(&table, "vendor", Some('a')).as_deref(),
            Some("vendor_a")
        );
        assert_eq!(resolve_slot_name(&table, "misc", Some('a')), None);
        assert_eq!(resolve_slot_name(&table, "boot_a", Some('a')), None);
        assert_eq!(resolve_slot_name(&table, "nope", Some('a')), None);
    }
}
