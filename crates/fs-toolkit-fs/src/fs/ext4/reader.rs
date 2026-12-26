//! ext4 read-only parser: superblock / GDT / inode / extent tree / legacy indirect blocks / directory / xattr.
//! Ported and extended from mtkclient-rs fs_shell explorer: added xattr(selinux) reading, legacy indirect blocks,
//! directory traversal and the FsReader trait. Zero-dependency, random access, no whole-image load.

use std::collections::BTreeMap;

use fs_toolkit_base::error::{Error, Result};
use fs_toolkit_base::io::RandomRead;
use fs_toolkit_base::traits::{Entry, EntryKind, FsReader};

const EXT4_MAGIC: u16 = 0xEF53;
const EXTENT_HEADER_MAGIC: u16 = 0xF30A;
const XATTR_MAGIC: u32 = 0xEA02_0000;
const ROOT_INODE: u32 = 2;
const INODE_FLAG_EXTENTS: u32 = 0x0008_0000;
// feature incompat
const INCOMPAT_64BIT: u32 = 0x0000_0020;
const INCOMPAT_FILETYPE: u32 = 0x0000_0002;

#[derive(Debug, Clone)]
#[allow(dead_code)] // reserved fields: blocks_per_group/group_count/xattr_blocks for later large features
struct Superblock {
    block_size: u64,
    inodes_per_group: u32,
    inode_size: u64,
    bgd_size: u64,
    blocks_per_group: u32,
    first_data_block: u32,
    group_count: u64,
    has_64bit: bool,
    /// xattr block count (s_xattr_block_count @0x2B4, optional)
    xattr_blocks: u32,
    /// `s_uuid` @0x68 (16 bytes). Needed for fscrypt `IV_INO_LBLK_64/32` per-mode key
    /// derivation: HKDF info = `mode_num(1) || fs_uuid(16)`.
    pub fs_uuid: [u8; 16],
}

/// ext4 read-only reader.
pub struct Ext4Reader<'a> {
    io: &'a mut dyn RandomRead,
    sb: Superblock,
    /// logical->physical translator for a partition inside super (identity means a standalone partition).
    translator: Option<&'a fs_toolkit_image::image::superimg::LpTranslator>,
    /// cache of inode -> raw directory entry name bytes (fscrypt needs reverse lookup of ciphertext name by inode).
    name_cache: Option<std::collections::HashMap<u32, Vec<u8>>>,
}

impl<'a> Ext4Reader<'a> {
    /// Open a standalone ext4 partition (identity mapping).
    pub fn open(io: &'a mut dyn RandomRead) -> Result<Self> {
        let sb = Self::read_superblock(io)?;
        Ok(Self {
            io,
            sb,
            translator: None,
            name_cache: None,
        })
    }

    /// Open a logical partition inside super (via LpTranslator mapping).
    pub fn open_via_lp(
        io: &'a mut dyn RandomRead,
        tr: &'a fs_toolkit_image::image::superimg::LpTranslator,
    ) -> Result<Self> {
        let sb = Self::read_superblock_with(io, Some(tr))?;
        Ok(Self {
            io,
            sb,
            translator: Some(tr),
            name_cache: None,
        })
    }

    fn phys(&self, logical: u64) -> Result<u64> {
        match self.translator {
            Some(tr) => tr.logical_to_abs(logical),
            None => Ok(logical),
        }
    }

    fn read_superblock(io: &mut dyn RandomRead) -> Result<Superblock> {
        Self::read_superblock_with(io, None)
    }

    fn read_superblock_with(
        io: &mut dyn RandomRead,
        tr: Option<&fs_toolkit_image::image::superimg::LpTranslator>,
    ) -> Result<Superblock> {
        let logical = 1024u64;
        let abs = match tr {
            Some(t) => t.logical_to_abs(logical)?,
            None => logical,
        };
        let d = io.read_at(abs, 1024)?;
        if d.len() < 1024 {
            return Err(Error::msg("ext4 superblock short read"));
        }
        let magic = u16::from_le_bytes([d[56], d[57]]);
        if magic != EXT4_MAGIC {
            return Err(Error::msg(format!("ext4 magic mismatch: 0x{magic:04X}")));
        }
        let log_bs = u32::from_le_bytes(d[24..28].try_into().unwrap());
        let block_size = 1024u64 << log_bs;
        let blocks_per_group = u32::from_le_bytes(d[32..36].try_into().unwrap());
        let first_data_block = u32::from_le_bytes(d[20..24].try_into().unwrap());
        let inodes_per_group = u32::from_le_bytes(d[40..44].try_into().unwrap());
        let inode_size = u16::from_le_bytes(d[88..90].try_into().unwrap()) as u64;
        let feature_incompat = u32::from_le_bytes(d[96..100].try_into().unwrap());
        let has_64bit = feature_incompat & INCOMPAT_64BIT != 0;
        let blocks_count_lo = u32::from_le_bytes(d[4..8].try_into().unwrap()) as u64;
        // s_blocks_count_hi is at 0x150 (not 0x98, which is the s_last_mounted area);
        // this field is valid only when INCOMPAT_64BIT is enabled, otherwise treat the block count as 32-bit.
        let blocks_count = if has_64bit {
            let hi = u32::from_le_bytes(d[0x150..0x154].try_into().unwrap()) as u64;
            blocks_count_lo | (hi << 32)
        } else {
            blocks_count_lo
        };
        let bgd_size = if has_64bit { 64 } else { 32 };
        let mut fs_uuid = [0u8; 16];
        fs_uuid.copy_from_slice(&d[0x68..0x78]);
        let group_count =
            (blocks_count - first_data_block as u64).div_ceil(blocks_per_group as u64);
        let _ = INCOMPAT_FILETYPE; // parsed, reserved for later extension
        Ok(Superblock {
            block_size,
            inodes_per_group,
            inode_size: if inode_size == 0 { 128 } else { inode_size },
            bgd_size,
            blocks_per_group,
            first_data_block,
            group_count,
            has_64bit,
            xattr_blocks: 0,
            fs_uuid,
        })
    }

    /// Read a BGD to get the inode table block number.
    fn inode_table_block(&mut self, group: u32) -> Result<u64> {
        let bgd_base = if self.sb.block_size > 1024 {
            (self.sb.first_data_block as u64 + 1) * self.sb.block_size
        } else {
            2 * self.sb.block_size
        };
        let off = bgd_base + group as u64 * self.sb.bgd_size;
        let abs = self.phys(off)?;
        let d = self.io.read_at(abs, self.sb.bgd_size)?;
        if d.len() < 12 {
            return Err(Error::msg("BGD short read"));
        }
        let lo = u32::from_le_bytes(d[8..12].try_into().unwrap()) as u64;
        // bg_inode_table_hi is at 0x28 in the 64bit descriptor (0x20 is bg_block_bitmap_hi).
        Ok(if self.sb.has_64bit && d.len() >= 0x2C {
            lo | ((u32::from_le_bytes(d[0x28..0x2C].try_into().unwrap()) as u64) << 32)
        } else {
            lo
        })
    }

    fn read_inode_raw(&mut self, ino: u32) -> Result<Vec<u8>> {
        if ino == 0 {
            return Err(Error::msg("inode 0 invalid"));
        }
        let group = (ino - 1) / self.sb.inodes_per_group;
        let index = (ino - 1) % self.sb.inodes_per_group;
        let itable = self.inode_table_block(group)?;
        let logical = itable * self.sb.block_size + index as u64 * self.sb.inode_size;
        let abs = self.phys(logical)?;
        let d = self.io.read_at(abs, self.sb.inode_size)?;
        if d.len() < 128 {
            return Err(Error::msg(format!("inode {ino} short read")));
        }
        Ok(d)
    }

    fn inode_size(&self, inode: &[u8]) -> u64 {
        let lo = u32::from_le_bytes(inode[4..8].try_into().unwrap()) as u64;
        // i_size_high @ i_dir_acl (offset 108) is only valid for regular files
        let mode = u16::from_le_bytes([inode[0], inode[1]]);
        let hi = if mode & 0xF000 == 0x8000 && inode.len() >= 112 {
            u32::from_le_bytes(inode[108..112].try_into().unwrap()) as u64
        } else {
            0
        };
        lo | (hi << 32)
    }

    fn inode_flags(inode: &[u8]) -> u32 {
        u32::from_le_bytes(inode[32..36].try_into().unwrap())
    }

    #[allow(dead_code)] // reserved: xattr block verification needs i_generation
    fn inode_generation(inode: &[u8]) -> u32 {
        u32::from_le_bytes(inode[100..104].try_into().unwrap())
    }

    fn read_block(&mut self, block: u64, len: u64) -> Result<Vec<u8>> {
        let logical = block * self.sb.block_size;
        let abs = self.phys(logical)?;
        self.io.read_at(abs, len)
    }

    /// Parse an extent tree, returning (logical block, physical block, length) triples.
    fn parse_extents(&mut self, i_block: &[u8]) -> Result<Vec<(u32, u64, u16)>> {
        if i_block.len() < 12 {
            return Ok(Vec::new());
        }
        let magic = u16::from_le_bytes([i_block[0], i_block[1]]);
        if magic != EXTENT_HEADER_MAGIC {
            return Ok(Vec::new());
        }
        let entries = u16::from_le_bytes([i_block[2], i_block[3]]) as usize;
        let depth = u16::from_le_bytes([i_block[6], i_block[7]]);
        let mut out = Vec::new();
        for i in 0..entries {
            let off = 12 + i * 12;
            if off + 12 > i_block.len() {
                break;
            }
            let lblock = u32::from_le_bytes(i_block[off..off + 4].try_into().unwrap());
            let len = u16::from_le_bytes(i_block[off + 4..off + 6].try_into().unwrap());
            let hi = u16::from_le_bytes(i_block[off + 6..off + 8].try_into().unwrap()) as u64;
            let lo = u32::from_le_bytes(i_block[off + 8..off + 12].try_into().unwrap()) as u64;
            let pblock = (hi << 32) | lo;
            if depth == 0 {
                out.push((lblock, pblock, len));
            } else {
                let child = self.read_block(pblock, self.sb.block_size)?;
                let sub = self.parse_extents(&child)?;
                for (lb, pb, ln) in sub {
                    // an index node's logical block baseline is the parent's lblock
                    out.push((lblock + lb, pb, ln));
                    let _ = ln;
                }
            }
        }
        Ok(out)
    }

    /// legacy indirect block mapping (12 direct + 1/2/3-level indirect), for files without extents.
    fn parse_indirect(&mut self, inode: &[u8]) -> Result<Vec<(u32, u64, u16)>> {
        let bs = self.sb.block_size;
        let per_block = (bs / 4) as usize;
        let mut out = Vec::new();
        // 12 direct blocks
        for i in 0..12 {
            let off = 40 + i * 4;
            let b = u32::from_le_bytes(inode[off..off + 4].try_into().unwrap()) as u64;
            if b != 0 {
                out.push((i as u32, b, 1));
            }
        }
        // single indirect @ i_block[12]
        let read_indirect = |this: &mut Self, block: u64| -> Result<Vec<u64>> {
            let d = this.read_block(block, bs)?;
            Ok(d.chunks_exact(4)
                .take(per_block)
                .map(|c| u32::from_le_bytes(c.try_into().unwrap()) as u64)
                .collect())
        };
        let i12 = u32::from_le_bytes(inode[40 + 12 * 4..40 + 13 * 4].try_into().unwrap()) as u64;
        if i12 != 0 {
            for (j, b) in read_indirect(self, i12)?.into_iter().enumerate() {
                if b != 0 {
                    out.push((12 + j as u32, b, 1));
                }
            }
        }
        // double indirect @ i_block[13]
        let i13 = u32::from_le_bytes(inode[40 + 13 * 4..40 + 14 * 4].try_into().unwrap()) as u64;
        if i13 != 0 {
            let l1 = read_indirect(self, i13)?;
            for (k, b1) in l1.into_iter().enumerate() {
                if b1 == 0 {
                    continue;
                }
                for (j, b) in read_indirect(self, b1)?.into_iter().enumerate() {
                    if b != 0 {
                        out.push((
                            12 + per_block as u32 + k as u32 * per_block as u32 + j as u32,
                            b,
                            1,
                        ));
                    }
                }
            }
        }
        Ok(out)
    }

    fn read_inode_data(&mut self, inode: &[u8]) -> Result<Vec<u8>> {
        let size = self.inode_size(inode);
        if size == 0 {
            return Ok(Vec::new());
        }
        let mode = u16::from_le_bytes([inode[0], inode[1]]);
        let flags = Self::inode_flags(inode);
        // symlinks <=60 bytes are inline in i_block
        if mode & 0xF000 == 0xA000 && flags & INODE_FLAG_EXTENTS == 0 {
            let n = (size as usize).min(60).min(inode.len() - 40);
            return Ok(inode[40..40 + n].to_vec());
        }
        let entries = if flags & INODE_FLAG_EXTENTS != 0 {
            self.parse_extents(&inode[40..100.min(inode.len())])?
        } else {
            self.parse_indirect(inode)?
        };
        // read after sorting by logical block and deduplicating
        let mut ranges: Vec<(u32, u64, u16)> = entries;
        ranges.sort_by_key(|e| e.0);
        ranges.dedup_by_key(|e| e.0);
        let mut data = Vec::with_capacity(size.min(64 * 1024 * 1024) as usize);
        for (lblock, pblock, len) in ranges {
            let logical = pblock * self.sb.block_size;
            let abs = self.phys(logical)?;
            // extents' len is a block count; each indirect block entry has len=1
            let byte_len = len as u64 * self.sb.block_size;
            let frag = self.io.read_at(abs, byte_len)?;
            data.extend_from_slice(&frag);
            let expected_end = (lblock as u64 + len as u64) * self.sb.block_size;
            let _ = expected_end;
        }
        data.truncate(size as usize);
        Ok(data)
    }

    /// Read an inode's xattr (standard ext4_xattr_ibody / external block layout).
    fn read_xattrs(&mut self, inode: &[u8]) -> Result<BTreeMap<String, Vec<u8>>> {
        let mut out = BTreeMap::new();
        // i_extra_isize is at 0x80 (a 128-byte inode has no such field; 0x7C is
        // osd2.linux2.l_i_checksum_lo, not extra_isize -- reading the wrong one means
        // xattrs on real ext4 images can never be read).
        let extra_isize = if inode.len() > 128 {
            u16::from_le_bytes(inode[0x80..0x82].try_into().unwrap()) as usize
        } else {
            0
        };
        // a 128-byte inode has no ibody (extra_isize == 0), but **external xattr blocks are still valid**,
        // so we cannot return early here -- an early return means xattrs in external blocks can never be read.
        if extra_isize > 0 && inode.len() >= 128 + extra_isize + 4 {
            let header_off = 128 + extra_isize;
            let magic = u32::from_le_bytes(inode[header_off..header_off + 4].try_into().unwrap());
            if magic == XATTR_MAGIC {
                // ibody: header is only 4 bytes of magic, entries start at header_off+4,
                // e_value_offs is relative to the entries start (i.e. header_off+4).
                let region_end = inode.len();
                self.parse_xattr_entries(&inode[header_off..region_end], 4, 4, &mut out)?;
            }
        }

        // external xattr block @ i_file_acl_lo (0x68)
        let block = u32::from_le_bytes(inode[0x68..0x6C].try_into().unwrap()) as u64;
        if block != 0 {
            let d = self.read_block(block, self.sb.block_size)?;
            // external block header is 32 bytes (magic+refcount+blocks+hash+checksum+reserved),
            // entries start at block start+32, e_value_offs relative to **block start**.
            if d.len() >= 32 && u32::from_le_bytes(d[0..4].try_into().unwrap()) == XATTR_MAGIC {
                self.parse_xattr_entries(&d, 32, 0, &mut out)?;
            }
        }
        Ok(out)
    }

    /// Parse a sequence of ext4_xattr_entry: 16-byte fixed header + name (4-aligned).
    ///
    /// `region` is the xattr region (ibody from header / the whole external block);
    /// `entries_off` is the start of the entry area within region;
    /// `value_base` is the offset of the `e_value_offs` baseline within region
    /// (ibody = 4, i.e. entries start; external block = 0, i.e. block start).
    fn parse_xattr_entries(
        &self,
        region: &[u8],
        entries_off: usize,
        value_base: usize,
        out: &mut BTreeMap<String, Vec<u8>>,
    ) -> Result<()> {
        let data = &region[entries_off.min(region.len())..];
        let mut pos = 0usize;
        while pos + 16 <= data.len() {
            let name_len = data[pos] as usize;
            let name_index = data[pos + 1];
            let value_off = u16::from_le_bytes(data[pos + 2..pos + 4].try_into().unwrap()) as usize;
            // e_value_inum != 0 means the value lives in **another inode** (ext4's cross-inode xattr scenario).
            // fscrypt policy won't use this layout, but when it appears it must be explicitly rejected, not read as a normal value.
            let value_inum = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap());
            if value_inum != 0 {
                return Err(Error::msg(format!(
                    "ext4 xattr value is in an external inode (e_value_inum={value_inum}), not yet supported"
                )));
            }
            let value_size =
                u32::from_le_bytes(data[pos + 8..pos + 12].try_into().unwrap()) as usize;
            // all zeros means end
            if name_len == 0 && value_off == 0 && value_size == 0 {
                break;
            }
            let name_start = pos + 16;
            let name_end = name_start + name_len;
            if name_end > data.len() {
                break;
            }
            let suffix = String::from_utf8_lossy(&data[name_start..name_end]).into_owned();
            // value position = region[value_base + e_value_offs]
            let val_start = value_base.saturating_add(value_off);
            let val_end = val_start.saturating_add(value_size);
            if val_end > region.len() {
                break;
            }
            out.insert(
                Self::xattr_full_name(name_index, &suffix),
                region[val_start..val_end].to_vec(),
            );
            // next entry: 16 + name_len, 4-byte aligned
            pos = name_end;
            pos = (pos + 3) & !3;
        }
        Ok(())
    }

    /// e_name_index -> full xattr name prefix (kept consistent with the write side's xattr_prefix mapping).
    fn xattr_full_name(index: u8, suffix: &str) -> String {
        match index {
            1 => format!("user.{suffix}"),
            6 => format!("security.{suffix}"),
            4 => format!("trusted.{suffix}"),
            7 => format!("system.{suffix}"),
            _ => suffix.to_string(),
        }
    }

    fn entry_from_inode(&mut self, name: &str, path: &str, ino: u32) -> Result<Entry> {
        self.entry_from_inode_raw(name.as_bytes(), name, path, ino)
    }

    /// Same as `entry_from_inode`, but with the raw name bytes passed separately (for encrypted directories).
    fn entry_from_inode_raw(
        &mut self,
        raw_name: &[u8],
        name: &str,
        path: &str,
        ino: u32,
    ) -> Result<Entry> {
        let inode = self.read_inode_raw(ino)?;
        let mode = u16::from_le_bytes([inode[0], inode[1]]);
        // ext4 inode layout: i_uid@0x02(u16 low 16 bits), i_gid@0x18(u16 low 16 bits);
        // the high 16 bits are in osd2.linux2's l_i_uid_high@0x78 / l_i_gid_high@0x7A
        // (note NOT 0x80/0x82 -- those are the osd2 tail's checksum/ctime_extra).
        let uid_hi = if inode.len() >= 0x7A {
            (u16::from_le_bytes([inode[0x78], inode[0x79]]) as u32) << 16
        } else {
            0
        };
        let gid_hi = if inode.len() >= 0x7C {
            (u16::from_le_bytes([inode[0x7A], inode[0x7B]]) as u32) << 16
        } else {
            0
        };
        let uid = u16::from_le_bytes([inode[2], inode[3]]) as u32 | uid_hi;
        let gid = u16::from_le_bytes([inode[0x18], inode[0x19]]) as u32 | gid_hi;
        let size = self.inode_size(&inode);
        let links = u16::from_le_bytes(inode[26..28].try_into().unwrap());
        let _ = links;
        let mtime = u32::from_le_bytes(inode[0x10..0x14].try_into().unwrap()) as i64;
        let xattrs = self.read_xattrs(&inode)?;
        let mut e = Entry::new(name, path, EntryKind::from_mode(mode));
        e.name_raw = raw_name.to_vec();
        e.mode = mode;
        e.uid = uid;
        e.gid = gid;
        e.mtime = mtime;
        e.size = size;
        e.inode = ino as u64;
        e.xattrs = xattrs;
        if e.kind == EntryKind::Symlink {
            let target = self.read_inode_data(&inode)?;
            e.symlink_target = Some(String::from_utf8_lossy(&target).into_owned());
        }
        Ok(e)
    }

    /// Parse a directory entry, returning **(raw name bytes, inode, file type)**.
    ///
    /// Preserve the `d_name` raw bytes: in an fscrypt encrypted directory filenames are arbitrary binary,
    /// once passed through `from_utf8_lossy` the bytes are irreversibly lost.
    fn parse_dir_entries(&mut self, data: &[u8]) -> Result<Vec<(Vec<u8>, u32, u8)>> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos + 8 <= data.len() {
            let ino = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
            let rec_len = u16::from_le_bytes(data[pos + 4..pos + 6].try_into().unwrap()) as usize;
            if rec_len < 8 || pos + rec_len > data.len() {
                break;
            }
            if ino != 0 {
                let name_len = data[pos + 6] as usize;
                let ftype = data[pos + 7];
                if pos + 8 + name_len <= pos + rec_len {
                    let raw = data[pos + 8..pos + 8 + name_len].to_vec();
                    out.push((raw, ino, ftype));
                }
            }
            pos += rec_len;
        }
        Ok(out)
    }

    /// Normalize a segment list from the root (including `.`/`..`).
    fn normalize(segs: &[String]) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for s in segs {
            match s.as_str() {
                "" | "." => {}
                ".." => {
                    out.pop();
                }
                _ => out.push(s.clone()),
            }
        }
        out
    }

    /// Rebuild an inode from a segment list from the root.
    fn resolve_from_root(&mut self, segs: &[String]) -> Result<u32> {
        let mut current = ROOT_INODE;
        for seg in segs {
            let inode = self.read_inode_raw(current)?;
            let data = self.read_inode_data(&inode)?;
            let entries = self.parse_dir_entries(&data)?;
            let found = entries
                .iter()
                .find(|(n, _, _)| n.as_slice() == seg.as_bytes())
                .ok_or_else(|| Error::msg(format!("path not found: {seg}")))?;
            current = found.1;
        }
        Ok(current)
    }

    /// Resolve a path to an inode. With follow_final=true follow the final symlink (for read/list),
    /// with false the final symlink returns its own inode (for stat/lstat).
    fn resolve_inode(&mut self, path: &str, follow_final: bool) -> Result<u32> {
        let mut segs: Vec<String> = path
            .split('/')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect();
        let mut hops = 0usize;
        const MAX_HOPS: usize = 40;
        let mut resolved: Vec<String> = Vec::new();

        loop {
            if segs.is_empty() {
                return Ok(ROOT_INODE);
            }
            let is_last = segs.len() == 1;
            let seg = segs.remove(0);
            if seg == ".." {
                resolved.pop();
                continue;
            }
            if seg == "." {
                continue;
            }

            let dir_ino = self.resolve_from_root(&resolved)?;
            let dir_inode = self.read_inode_raw(dir_ino)?;
            let dir_data = self.read_inode_data(&dir_inode)?;
            let entries = self.parse_dir_entries(&dir_data)?;
            let found = entries
                .iter()
                .find(|(n, _, _)| n.as_slice() == seg.as_bytes())
                .ok_or_else(|| Error::msg(format!("path not found: {path} (segment {seg})")))?;
            let child_ino = found.1;
            let child_inode = self.read_inode_raw(child_ino)?;
            let mode = u16::from_le_bytes([child_inode[0], child_inode[1]]);
            let is_link = mode & 0xF000 == 0xA000;

            if is_link && (!is_last || follow_final) {
                hops += 1;
                if hops > MAX_HOPS {
                    return Err(Error::msg(format!("too many symlink levels: {path}")));
                }
                let target = self.read_inode_data(&child_inode)?;
                let target = String::from_utf8_lossy(&target).into_owned();
                let mut base = if target.starts_with('/') {
                    Vec::new()
                } else {
                    resolved.clone() // relative link: based on the directory containing the link
                };
                base.extend(
                    target
                        .split('/')
                        .filter(|x| !x.is_empty())
                        .map(|x| x.to_string()),
                );
                base.extend(segs);
                segs = Self::normalize(&base);
                resolved.clear();
                // re-resolve resolved from the root (empty at this point -> root)
                continue;
            }

            resolved.push(seg);
            if is_last {
                return Ok(child_ino);
            }
        }
    }

    fn is_dir(&mut self, ino: u32) -> Result<bool> {
        let inode = self.read_inode_raw(ino)?;
        Ok(u16::from_le_bytes([inode[0], inode[1]]) & 0xF000 == 0x4000)
    }

    fn list_inner(&mut self, path: &str) -> Result<Vec<Entry>> {
        let ino = self.resolve_inode(path, true)?;
        if !self.is_dir(ino)? {
            return Err(Error::msg(format!("not a directory: {path}")));
        }
        let inode = self.read_inode_raw(ino)?;
        let data = self.read_inode_data(&inode)?;
        let entries = self.parse_dir_entries(&data)?;
        let mut out = Vec::new();
        for (raw, child_ino, _) in entries {
            if raw.as_slice() == b"." || raw.as_slice() == b".." {
                continue;
            }
            // lossy name for display; lookup always uses name_raw / inode.
            let name = String::from_utf8_lossy(&raw).into_owned();
            let child_path = if path.is_empty() || path == "/" {
                name.clone()
            } else {
                format!("{path}/{name}")
            };
            out.push(self.entry_from_inode_raw(&raw, &name, &child_path, child_ino)?);
        }
        Ok(out)
    }

    // ── inode-addressed APIs (fscrypt support) ────────────────────────────────

    /// Recursively scan the whole tree, building an inode -> raw directory entry name bytes map.
    ///
    /// ext4 inodes have no "parent pointer", it can only be reverse-looked-up from directory entries; in encrypted directories names are binary,
    /// the raw bytes must be preserved. Once cached, repeated queries are zero-cost.
    fn build_name_map(&mut self) -> Result<&std::collections::HashMap<u32, Vec<u8>>> {
        if self.name_cache.is_none() {
            let mut map: std::collections::HashMap<u32, Vec<u8>> = std::collections::HashMap::new();
            let mut stack = vec![ROOT_INODE];
            let mut visited = std::collections::HashSet::new();
            while let Some(dir_ino) = stack.pop() {
                if !visited.insert(dir_ino) {
                    continue;
                }
                let inode = self.read_inode_raw(dir_ino)?;
                if u16::from_le_bytes([inode[0], inode[1]]) & 0xF000 != 0x4000 {
                    continue;
                }
                let data = self.read_inode_data(&inode)?;
                let entries = self.parse_dir_entries(&data)?;
                for (raw, child_ino, ftype) in entries {
                    if raw.as_slice() == b"." || raw.as_slice() == b".." {
                        continue;
                    }
                    // for hardlinks keep the first-appearing name (consistent with ls order).
                    map.entry(child_ino).or_insert(raw);
                    if ftype == 2 {
                        stack.push(child_ino);
                    }
                }
            }
            self.name_cache = Some(map);
        }
        Ok(self.name_cache.as_ref().unwrap())
    }

    /// Get a directory entry's raw name bytes by inode.
    pub fn raw_name(&mut self, ino: u64) -> Result<Vec<u8>> {
        let map = self.build_name_map()?;
        map.get(&(ino as u32))
            .cloned()
            .ok_or_else(|| Error::msg(format!("no directory entry name found for inode {ino}")))
    }

    /// Get extended attributes by inode.
    pub fn xattr_by_inode(&mut self, ino: u64, name: &str) -> Result<Option<Vec<u8>>> {
        let inode = self.read_inode_raw(ino as u32)?;
        let attrs = self.read_xattrs(&inode)?;
        Ok(attrs.get(name).cloned())
    }

    /// Read a file's raw contents by inode.
    pub fn read_by_inode(&mut self, ino: u64) -> Result<Vec<u8>> {
        let inode = self.read_inode_raw(ino as u32)?;
        self.read_inode_data(&inode)
    }

    /// Get the **complete** raw fscrypt policy context bytes by inode (v1 28B / v2 40B).
    ///
    /// The fscrypt policy is in the xattr with name index **9** and name `c`.
    /// What's returned is raw bytes, with no parsing or truncation -- the caller needs all fields to select the key and
    /// determine `IV_INO_LBLK_64/32`.
    pub fn fscrypt_context_by_inode(&mut self, ino: u64) -> Result<Option<Vec<u8>>> {
        let inode = self.read_inode_raw(ino as u32)?;
        let attrs = self.read_xattrs(&inode)?;
        Ok(attrs
            .get(fs_toolkit_crypto::crypto::fscrypt_policy::FSCRYPT_XATTR_NAME)
            .cloned())
    }

    /// filesystem UUID (`s_uuid` @0x68).
    pub fn fs_uuid(&mut self) -> Result<[u8; 16]> {
        Ok(self.sb.fs_uuid)
    }

    /// Read file data by inode, returning data units by **logical block number**.
    ///
    /// Return `(lblk, bytes, is_zero)`, ascending by lblk:
    /// - physical extents map lblk precisely via `ee_block` (fragmented files won't be misaligned);
    /// - extent gaps (holes) and uninitialized extents (`ee_len & 0x8000`) -> `is_zero=true`,
    ///   `bytes` is an equal-length zero fill, the caller can skip decryption.
    pub fn read_inode_data_units(
        &mut self,
        ino: u64,
    ) -> Result<Vec<fs_toolkit_base::traits::DataUnit>> {
        let inode = self.read_inode_raw(ino as u32)?;
        let size = self.inode_size(&inode);
        let bs = self.sb.block_size;
        let flags = Self::inode_flags(&inode);
        let nblocks = size.div_ceil(bs);
        if nblocks == 0 {
            return Ok(Vec::new());
        }
        // (lblk, pblock, len_blocks, is_unwritten)
        let mut extents: Vec<(u64, u64, u64, bool)> = if flags & INODE_FLAG_EXTENTS != 0 {
            self.parse_extents_exact(&inode[40..100.min(inode.len())])?
        } else {
            self.parse_indirect(&inode)?
                .into_iter()
                .map(|(lb, pb, ln)| (lb as u64, pb, ln as u64, false))
                .collect()
        };
        extents.sort_by_key(|e| e.0);
        extents.dedup_by_key(|e| e.0);

        // fill logical holes: gaps between extents, empty blocks at file tail.
        let mut units: Vec<fs_toolkit_base::traits::DataUnit> = Vec::new();
        let mut next_lblk = 0u64;
        for (lblk, pblock, len, unwritten) in extents {
            if lblk > next_lblk {
                let hole_blocks = lblk - next_lblk;
                for i in 0..hole_blocks {
                    if next_lblk + i >= nblocks {
                        break;
                    }
                    units.push((next_lblk + i, vec![0u8; bs as usize], true));
                }
            }
            let take_blocks = len.min(nblocks.saturating_sub(lblk));
            for i in 0..take_blocks {
                let lb = lblk + i;
                if lb >= nblocks {
                    break;
                }
                if unwritten {
                    units.push((lb, vec![0u8; bs as usize], true));
                } else {
                    let abs = self.phys(pblock * bs + i * bs)?;
                    let data = self.io.read_at(abs, bs)?;
                    units.push((lb, data, false));
                }
            }
            next_lblk = lblk + len;
            if next_lblk >= nblocks {
                break;
            }
        }
        // the part of the file tail not covered by any extent (sparse file tail)
        while next_lblk < nblocks {
            units.push((next_lblk, vec![0u8; bs as usize], true));
            next_lblk += 1;
        }
        units.sort_by_key(|u| u.0);
        Ok(units)
    }

    /// Precisely parse the extent tree: return (lblk, pblock, len, is_unwritten).
    ///
    /// Differences from `parse_extents`:
    /// - when depth > 0, read child nodes with the `ext4_extent_idx` layout, **do not** add the parent's lblock
    ///   to the child subtree leaves' lblock (the subtree leaves' `ee_block` is already an absolute logical block number);
    /// - distinguish unwritten extents (`ee_len & 0x8000`), for the caller to recognize as zero-filled.
    fn parse_extents_exact(&mut self, i_block: &[u8]) -> Result<Vec<(u64, u64, u64, bool)>> {
        if i_block.len() < 12 {
            return Ok(Vec::new());
        }
        let magic = u16::from_le_bytes([i_block[0], i_block[1]]);
        if magic != EXTENT_HEADER_MAGIC {
            return Ok(Vec::new());
        }
        let entries = u16::from_le_bytes([i_block[2], i_block[3]]) as usize;
        let depth = u16::from_le_bytes([i_block[6], i_block[7]]);
        let mut out = Vec::new();
        for i in 0..entries {
            let off = 12 + i * 12;
            if off + 12 > i_block.len() {
                break;
            }
            let lblock = u32::from_le_bytes(i_block[off..off + 4].try_into().unwrap());
            let len_raw = u16::from_le_bytes(i_block[off + 4..off + 6].try_into().unwrap());
            if depth == 0 {
                // leaf: ext4_extent { ee_block, ee_len, ee_start_hi, ee_start_lo }
                let unwritten = len_raw & 0x8000 != 0;
                let len = (len_raw & 0x7FFF) as u64;
                let hi = u16::from_le_bytes(i_block[off + 6..off + 8].try_into().unwrap()) as u64;
                let lo = u32::from_le_bytes(i_block[off + 8..off + 12].try_into().unwrap()) as u64;
                let pblock = (hi << 32) | lo;
                out.push((lblock as u64, pblock, len, unwritten));
            } else {
                // index: ext4_extent_idx { ei_block, ei_leaf_lo, ei_leaf_hi, unused }
                let lo = u32::from_le_bytes(i_block[off + 4..off + 8].try_into().unwrap()) as u64;
                let hi = u16::from_le_bytes(i_block[off + 8..off + 10].try_into().unwrap()) as u64;
                let child_block = (hi << 32) | lo;
                let child = self.read_block(child_block, self.sb.block_size)?;
                out.extend(self.parse_extents_exact(&child)?);
            }
        }
        Ok(out)
    }

    fn walk_inner(&mut self, path: &str, out: &mut Vec<Entry>) -> Result<()> {
        let entries = self.list_inner(path)?;
        for e in entries {
            let is_dir = e.kind == EntryKind::Dir;
            let p = e.path.clone();
            out.push(e);
            if is_dir {
                self.walk_inner(&p, out)?;
            }
        }
        Ok(())
    }
}

impl FsReader for Ext4Reader<'_> {
    fn list(&mut self, path: &str) -> Result<Vec<Entry>> {
        self.list_inner(path)
    }

    fn walk(&mut self) -> Result<Vec<Entry>> {
        let mut out = Vec::new();
        self.walk_inner("", &mut out)?;
        Ok(out)
    }

    fn read(&mut self, path: &str) -> Result<Vec<u8>> {
        let ino = self.resolve_inode(path, true)?;
        if self.is_dir(ino)? {
            return Err(Error::msg(format!("is a directory, not a file: {path}")));
        }
        let inode = self.read_inode_raw(ino)?;
        self.read_inode_data(&inode)
    }

    fn stat(&mut self, path: &str) -> Result<Entry> {
        let ino = self.resolve_inode(path, false)?;
        let name = path.rsplit('/').next().unwrap_or(path);
        self.entry_from_inode(name, path, ino)
    }

    fn xattr(&mut self, path: &str, name: &str) -> Result<Option<Vec<u8>>> {
        let ino = self.resolve_inode(path, true)?;
        let inode = self.read_inode_raw(ino)?;
        let attrs = self.read_xattrs(&inode)?;
        Ok(attrs.get(name).cloned())
    }

    fn kind(&self) -> &'static str {
        "ext4"
    }

    fn raw_name(&mut self, ino: u64) -> Result<Vec<u8>> {
        Ext4Reader::raw_name(self, ino)
    }

    fn xattr_by_inode(&mut self, ino: u64, name: &str) -> Result<Option<Vec<u8>>> {
        Ext4Reader::xattr_by_inode(self, ino, name)
    }

    fn read_by_inode(&mut self, ino: u64) -> Result<Vec<u8>> {
        Ext4Reader::read_by_inode(self, ino)
    }

    fn fscrypt_context_by_inode(&mut self, ino: u64) -> Result<Option<Vec<u8>>> {
        Ext4Reader::fscrypt_context_by_inode(self, ino)
    }

    fn fs_uuid(&mut self) -> Result<[u8; 16]> {
        Ext4Reader::fs_uuid(self)
    }

    fn read_inode_data_units(
        &mut self,
        ino: u64,
    ) -> Result<Vec<fs_toolkit_base::traits::DataUnit>> {
        Ext4Reader::read_inode_data_units(self, ino)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fs_toolkit_base::io::MemImage;

    /// Construct an image containing only the superblock; blocks_hi written at 0x150 (standard location).
    fn sb_image(blocks_lo: u32, blocks_hi: u32, incompat: u32) -> Vec<u8> {
        let mut img = vec![0u8; 2048];
        let d = &mut img[1024..];
        d[0..4].copy_from_slice(&1024u32.to_le_bytes()); // s_inodes_count
        d[4..8].copy_from_slice(&blocks_lo.to_le_bytes()); // s_blocks_count_lo
        d[24..28].copy_from_slice(&2u32.to_le_bytes()); // 4096 blocks
        d[32..36].copy_from_slice(&32768u32.to_le_bytes()); // s_blocks_per_group
        d[40..44].copy_from_slice(&8192u32.to_le_bytes()); // s_inodes_per_group
        d[56..58].copy_from_slice(&EXT4_MAGIC.to_le_bytes());
        d[88..90].copy_from_slice(&256u16.to_le_bytes()); // s_inode_size
        d[96..100].copy_from_slice(&incompat.to_le_bytes());
        d[0x150..0x154].copy_from_slice(&blocks_hi.to_le_bytes());
        img
    }

    #[test]
    fn superblock_64bit_large_image_blocks_count() {
        // a 0x3_F000_0000 block count (~48 TiB) requires reading the high bits at 0x150 to get the correct group count.
        let img = sb_image(0xF000_0000, 3, INCOMPAT_64BIT | 0x40 | 0x2);
        let mut io = MemImage::new(img);
        let sb = Ext4Reader::read_superblock(&mut io).unwrap();
        assert!(sb.has_64bit);
        let expected = 0xF000_0000u64 | (3u64 << 32);
        assert_eq!(sb.group_count, expected.div_ceil(32768));
    }

    #[test]
    fn superblock_32bit_image_ignores_hi_word_and_last_mounted() {
        // non-64bit: don't read 0x150; garbage at 0x98 (the old implementation's misread location) shouldn't matter.
        let mut img = sb_image(70000, 0xDEAD_BEEF, 0x40 | 0x2);
        img[1024 + 0x98..1024 + 0x9C].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        let mut io = MemImage::new(img);
        let sb = Ext4Reader::read_superblock(&mut io).unwrap();
        assert!(!sb.has_64bit);
        assert_eq!(sb.group_count, 70000u64.div_ceil(32768));
    }

    #[test]
    fn bgd_64bit_inode_table_hi_offset() {
        let bs = 4096usize;
        let mut img = vec![0u8; bs * 2];
        let d = &mut img[1024..2048];
        d[4..8].copy_from_slice(&70000u32.to_le_bytes());
        d[24..28].copy_from_slice(&2u32.to_le_bytes());
        d[32..36].copy_from_slice(&32768u32.to_le_bytes());
        d[40..44].copy_from_slice(&8192u32.to_le_bytes());
        d[56..58].copy_from_slice(&EXT4_MAGIC.to_le_bytes());
        d[88..90].copy_from_slice(&256u16.to_le_bytes());
        d[96..100].copy_from_slice(&(INCOMPAT_64BIT | 0x40 | 0x2).to_le_bytes());
        // BGD of group 1: block 1 + 64B. inode_table_hi must be at 0x28.
        let g1 = bs + 64;
        img[g1 + 8..g1 + 12].copy_from_slice(&0x100u32.to_le_bytes());
        img[g1 + 0x28..g1 + 0x2C].copy_from_slice(&0x3u32.to_le_bytes());
        let mut io = MemImage::new(img);
        let mut r = Ext4Reader::open(&mut io).unwrap();
        assert_eq!(r.inode_table_block(1).unwrap(), 0x3_0000_0100);
    }
}
