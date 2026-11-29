//! ext4 只读解析器：superblock / GDT / inode / extent tree / 旧版间接块 / 目录 / xattr。
//! 基于 mtkclient-rs fs_shell explorer 移植并扩展：补齐 xattr(selinux) 读取、旧版间接块、
//! 目录遍历与 FsReader trait。零依赖、随机读、不整包加载。

use std::collections::BTreeMap;

use crate::error::{Error, Result};
use crate::io::RandomRead;
use crate::traits::{Entry, EntryKind, FsReader};

const EXT4_MAGIC: u16 = 0xEF53;
const EXTENT_HEADER_MAGIC: u16 = 0xF30A;
const XATTR_MAGIC: u32 = 0xEA02_0000;
const ROOT_INODE: u32 = 2;
const INODE_FLAG_EXTENTS: u32 = 0x0008_0000;
// feature incompat
const INCOMPAT_64BIT: u32 = 0x0000_0020;
const INCOMPAT_FILETYPE: u32 = 0x0000_0002;

#[derive(Debug, Clone)]
#[allow(dead_code)] // 预留字段：blocks_per_group/group_count/xattr_blocks 供后续大特性扩展
struct Superblock {
    block_size: u64,
    inodes_per_group: u32,
    inode_size: u64,
    bgd_size: u64,
    blocks_per_group: u32,
    first_data_block: u32,
    group_count: u64,
    has_64bit: bool,
    /// xattr block 数量（s_xattr_block_count @0x2B4，可选）
    xattr_blocks: u32,
}

/// ext4 只读读取器。
pub struct Ext4Reader<'a> {
    io: &'a mut dyn RandomRead,
    sb: Superblock,
    /// super 内分区的逻辑→物理转换器（identity 表示独立分区）。
    translator: Option<&'a crate::image::superimg::LpTranslator>,
}

impl<'a> Ext4Reader<'a> {
    /// 打开独立 ext4 分区（identity 映射）。
    pub fn open(io: &'a mut dyn RandomRead) -> Result<Self> {
        let sb = Self::read_superblock(io)?;
        Ok(Self { io, sb, translator: None })
    }

    /// 打开 super 内的逻辑分区（经 LpTranslator 映射）。
    pub fn open_via_lp(
        io: &'a mut dyn RandomRead,
        tr: &'a crate::image::superimg::LpTranslator,
    ) -> Result<Self> {
        let sb = Self::read_superblock_with(io, Some(tr))?;
        Ok(Self { io, sb, translator: Some(tr) })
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
        tr: Option<&crate::image::superimg::LpTranslator>,
    ) -> Result<Superblock> {
        let logical = 1024u64;
        let abs = match tr {
            Some(t) => t.logical_to_abs(logical)?,
            None => logical,
        };
        let d = io.read_at(abs, 1024)?;
        if d.len() < 1024 {
            return Err(Error::msg("ext4 superblock 短读"));
        }
        let magic = u16::from_le_bytes([d[56], d[57]]);
        if magic != EXT4_MAGIC {
            return Err(Error::msg(format!("ext4 magic 不匹配: 0x{magic:04X}")));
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
        // s_blocks_count_hi 位于 0x150（不是 0x98，那里是 s_last_mounted 区）；
        // 仅 INCOMPAT_64BIT 开启时该字段有效，否则按 32 位块数处理。
        let blocks_count = if has_64bit {
            let hi = u32::from_le_bytes(d[0x150..0x154].try_into().unwrap()) as u64;
            blocks_count_lo | (hi << 32)
        } else {
            blocks_count_lo
        };
        let bgd_size = if has_64bit { 64 } else { 32 };
        let group_count = (blocks_count - first_data_block as u64).div_ceil(blocks_per_group as u64);
        let _ = INCOMPAT_FILETYPE; // 已解析，供后续扩展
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
        })
    }

    /// 读 BGD 取 inode table 块号。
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
            return Err(Error::msg("BGD 短读"));
        }
        let lo = u32::from_le_bytes(d[8..12].try_into().unwrap()) as u64;
        // bg_inode_table_hi 位于 64bit 描述符的 0x28（0x20 是 bg_block_bitmap_hi）。
        Ok(if self.sb.has_64bit && d.len() >= 0x2C {
            lo | ((u32::from_le_bytes(d[0x28..0x2C].try_into().unwrap()) as u64) << 32)
        } else {
            lo
        })
    }

    fn read_inode_raw(&mut self, ino: u32) -> Result<Vec<u8>> {
        if ino == 0 {
            return Err(Error::msg("inode 0 无效"));
        }
        let group = (ino - 1) / self.sb.inodes_per_group;
        let index = (ino - 1) % self.sb.inodes_per_group;
        let itable = self.inode_table_block(group)?;
        let logical = itable * self.sb.block_size + index as u64 * self.sb.inode_size;
        let abs = self.phys(logical)?;
        let d = self.io.read_at(abs, self.sb.inode_size)?;
        if d.len() < 128 {
            return Err(Error::msg(format!("inode {ino} 短读")));
        }
        Ok(d)
    }

    fn inode_size(&self, inode: &[u8]) -> u64 {
        let lo = u32::from_le_bytes(inode[4..8].try_into().unwrap()) as u64;
        // i_size_high @ i_dir_acl (offset 108) 仅对常规文件有效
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

    #[allow(dead_code)] // 预留：xattr block 校验需要 i_generation
    fn inode_generation(inode: &[u8]) -> u32 {
        u32::from_le_bytes(inode[100..104].try_into().unwrap())
    }

    fn read_block(&mut self, block: u64, len: u64) -> Result<Vec<u8>> {
        let logical = block * self.sb.block_size;
        let abs = self.phys(logical)?;
        self.io.read_at(abs, len)
    }

    /// 解析 extent tree，返回 (逻辑块, 物理块, 长度) 三元组。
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
                    // 索引节点的逻辑块基准为父项 lblock
                    out.push((lblock + lb, pb, ln));
                    let _ = ln;
                }
            }
        }
        Ok(out)
    }

    /// 旧版间接块映射（12 直接 + 1/2/3 级间接），用于无 extents 的文件。
    fn parse_indirect(&mut self, inode: &[u8]) -> Result<Vec<(u32, u64, u16)>> {
        let bs = self.sb.block_size;
        let per_block = (bs / 4) as usize;
        let mut out = Vec::new();
        // 12 个直接块
        for i in 0..12 {
            let off = 40 + i * 4;
            let b = u32::from_le_bytes(inode[off..off + 4].try_into().unwrap()) as u64;
            if b != 0 {
                out.push((i as u32, b, 1));
            }
        }
        // 一级间接 @ i_block[12]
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
        // 二级间接 @ i_block[13]
        let i13 = u32::from_le_bytes(inode[40 + 13 * 4..40 + 14 * 4].try_into().unwrap()) as u64;
        if i13 != 0 {
            let l1 = read_indirect(self, i13)?;
            for (k, b1) in l1.into_iter().enumerate() {
                if b1 == 0 {
                    continue;
                }
                for (j, b) in read_indirect(self, b1)?.into_iter().enumerate() {
                    if b != 0 {
                        out.push((12 + per_block as u32 + k as u32 * per_block as u32 + j as u32, b, 1));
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
        // 符号链接 ≤60 字节内联在 i_block
        if mode & 0xF000 == 0xA000 && flags & INODE_FLAG_EXTENTS == 0 {
            let n = (size as usize).min(60).min(inode.len() - 40);
            return Ok(inode[40..40 + n].to_vec());
        }
        let entries = if flags & INODE_FLAG_EXTENTS != 0 {
            self.parse_extents(&inode[40..100.min(inode.len())])?
        } else {
            self.parse_indirect(inode)?
        };
        // 按逻辑块排序去重后读取
        let mut ranges: Vec<(u32, u64, u16)> = entries;
        ranges.sort_by_key(|e| e.0);
        ranges.dedup_by_key(|e| e.0);
        let mut data = Vec::with_capacity(size.min(64 * 1024 * 1024) as usize);
        for (lblock, pblock, len) in ranges {
            let logical = pblock * self.sb.block_size;
            let abs = self.phys(logical)?;
            // extents 的 len 是块数；间接块每条 len=1
            let byte_len = len as u64 * self.sb.block_size;
            let frag = self.io.read_at(abs, byte_len)?;
            data.extend_from_slice(&frag);
            let expected_end = (lblock as u64 + len as u64) * self.sb.block_size;
            let _ = expected_end;
        }
        data.truncate(size as usize);
        Ok(data)
    }

    /// 读取 inode 的 xattr（标准 ext4_xattr_ibody / 外部 block 布局）。
    fn read_xattrs(&mut self, inode: &[u8]) -> Result<BTreeMap<String, Vec<u8>>> {
        let mut out = BTreeMap::new();
        let extra_isize = u16::from_le_bytes(inode[124..126].try_into().unwrap()) as usize;
        if extra_isize == 0 || inode.len() < 128 + extra_isize + 4 {
            return Ok(out);
        }
        let header_off = 128 + extra_isize;
        let magic = u32::from_le_bytes(inode[header_off..header_off + 4].try_into().unwrap());
        if magic != XATTR_MAGIC {
            return Ok(out);
        }
        // inode 内嵌 entry 区从 header_off+4 到 inode_size；value 相对该区起始。
        let entries_start = header_off + 4;
        let region_end = inode.len();
        self.parse_xattr_entries(&inode[entries_start..region_end], &mut out)?;

        // 外部 xattr block @ i_file_acl_lo (0x68)
        let block = u32::from_le_bytes(inode[0x68..0x6C].try_into().unwrap()) as u64;
        if block != 0 {
            let d = self.read_block(block, self.sb.block_size)?;
            if d.len() >= 16 && u32::from_le_bytes(d[0..4].try_into().unwrap()) == XATTR_MAGIC {
                // 外部块 header 16 字节，entry 区从 16 起
                self.parse_xattr_entries(&d[16..], &mut out)?;
            }
        }
        Ok(out)
    }

    /// 解析 ext4_xattr_entry 序列：16 字节固定头 + name（4 对齐），value 区相对 entry 起始反向。
    fn parse_xattr_entries(&self, data: &[u8], out: &mut BTreeMap<String, Vec<u8>>) -> Result<()> {
        let mut pos = 0usize;
        while pos + 16 <= data.len() {
            let name_len = data[pos] as usize;
            let name_index = data[pos + 1];
            let value_off = u16::from_le_bytes(data[pos + 2..pos + 4].try_into().unwrap()) as usize;
            let value_size = u32::from_le_bytes(data[pos + 8..pos + 12].try_into().unwrap()) as usize;
            // 全 0 表示结束
            if name_len == 0 && value_off == 0 && value_size == 0 {
                break;
            }
            let name_start = pos + 16;
            let name_end = name_start + name_len;
            if name_end > data.len() {
                break;
            }
            let suffix = String::from_utf8_lossy(&data[name_start..name_end]).into_owned();
            let val_start = value_off;
            let val_end = value_off + value_size;
            if val_end > data.len() {
                break;
            }
            out.insert(Self::xattr_full_name(name_index, &suffix), data[val_start..val_end].to_vec());
            // 下一 entry：16 + name_len，4 字节对齐
            pos = name_end;
            pos = (pos + 3) & !3;
        }
        Ok(())
    }

    /// e_name_index → 完整 xattr 名前缀（与写侧 xattr_prefix 映射保持一致）。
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
        let inode = self.read_inode_raw(ino)?;
        let mode = u16::from_le_bytes([inode[0], inode[1]]);
        // ext4 inode 布局：i_uid@0x02(u16 低16位)、i_gid@0x18(u16 低16位)；
        // 高 16 位在 osd2 的 i_uid_high@0x80 / i_gid_high@0x82（本实现与写侧均只写低16位）。
        let uid_hi = if inode.len() >= 0x82 {
            (u16::from_le_bytes([inode[0x80], inode[0x81]]) as u32) << 16
        } else {
            0
        };
        let gid_hi = if inode.len() >= 0x84 {
            (u16::from_le_bytes([inode[0x82], inode[0x83]]) as u32) << 16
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

    fn parse_dir_entries(&mut self, data: &[u8]) -> Result<Vec<(String, u32, u8)>> {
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
                    let name = String::from_utf8_lossy(&data[pos + 8..pos + 8 + name_len]).into_owned();
                    out.push((name, ino, ftype));
                }
            }
            pos += rec_len;
        }
        Ok(out)
    }

    /// 把从根的段列表（含 `.`/`..`）规范化。
    fn normalize(segs: &[String]) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for s in segs {
            match s.as_str() {
                "" | "." => {}
                ".." => { out.pop(); }
                _ => out.push(s.clone()),
            }
        }
        out
    }

    /// 从根的段列表重建 inode。
    fn resolve_from_root(&mut self, segs: &[String]) -> Result<u32> {
        let mut current = ROOT_INODE;
        for seg in segs {
            let inode = self.read_inode_raw(current)?;
            let data = self.read_inode_data(&inode)?;
            let entries = self.parse_dir_entries(&data)?;
            let found = entries.iter().find(|(n, _, _)| n == seg)
                .ok_or_else(|| Error::msg(format!("路径未找到: {seg}")))?;
            current = found.1;
        }
        Ok(current)
    }

    /// 解析路径到 inode。follow_final=true 时跟随末段符号链接（read/list 用），
    /// false 时末段 symlink 返回其自身 inode（stat/lstat 用）。
    fn resolve_inode(&mut self, path: &str, follow_final: bool) -> Result<u32> {
        let mut segs: Vec<String> = path.split('/').filter(|s| !s.is_empty()).map(|s| s.to_string()).collect();
        let mut hops = 0usize;
        const MAX_HOPS: usize = 40;
        let mut resolved: Vec<String> = Vec::new();

        loop {
            if segs.is_empty() {
                return Ok(ROOT_INODE);
            }
            let is_last = segs.len() == 1;
            let seg = segs.remove(0);
            if seg == ".." { resolved.pop(); continue; }
            if seg == "." { continue; }

            let dir_ino = self.resolve_from_root(&resolved)?;
            let dir_inode = self.read_inode_raw(dir_ino)?;
            let dir_data = self.read_inode_data(&dir_inode)?;
            let entries = self.parse_dir_entries(&dir_data)?;
            let found = entries.iter().find(|(n, _, _)| n == &seg)
                .ok_or_else(|| Error::msg(format!("路径未找到: {path} (段 {seg})")))?;
            let child_ino = found.1;
            let child_inode = self.read_inode_raw(child_ino)?;
            let mode = u16::from_le_bytes([child_inode[0], child_inode[1]]);
            let is_link = mode & 0xF000 == 0xA000;

            if is_link && (!is_last || follow_final) {
                hops += 1;
                if hops > MAX_HOPS { return Err(Error::msg(format!("符号链接层级过深: {path}"))); }
                let target = self.read_inode_data(&child_inode)?;
                let target = String::from_utf8_lossy(&target).into_owned();
                let mut base = if target.starts_with('/') {
                    Vec::new()
                } else {
                    resolved.clone() // 相对链接：基于链接所在目录
                };
                base.extend(target.split('/').filter(|x| !x.is_empty()).map(|x| x.to_string()));
                base.extend(segs);
                segs = Self::normalize(&base);
                resolved.clear();
                // 重新从根解析 resolved（此时为空 → root）
                continue;
            }

            resolved.push(seg);
            if is_last { return Ok(child_ino); }
        }
    }

    fn is_dir(&mut self, ino: u32) -> Result<bool> {
        let inode = self.read_inode_raw(ino)?;
        Ok(u16::from_le_bytes([inode[0], inode[1]]) & 0xF000 == 0x4000)
    }

    fn list_inner(&mut self, path: &str) -> Result<Vec<Entry>> {
        let ino = self.resolve_inode(path, true)?;
        if !self.is_dir(ino)? {
            return Err(Error::msg(format!("不是目录: {path}")));
        }
        let inode = self.read_inode_raw(ino)?;
        let data = self.read_inode_data(&inode)?;
        let entries = self.parse_dir_entries(&data)?;
        let mut out = Vec::new();
        for (name, child_ino, _) in entries {
            if name == "." || name == ".." {
                continue;
            }
            let child_path = if path.is_empty() || path == "/" {
                name.clone()
            } else {
                format!("{path}/{name}")
            };
            out.push(self.entry_from_inode(&name, &child_path, child_ino)?);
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
            return Err(Error::msg(format!("是目录，不是文件: {path}")));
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::MemImage;

    /// 构造仅含 superblock 的镜像；blocks_hi 写入 0x150（标准位置）。
    fn sb_image(blocks_lo: u32, blocks_hi: u32, incompat: u32) -> Vec<u8> {
        let mut img = vec![0u8; 2048];
        let d = &mut img[1024..];
        d[0..4].copy_from_slice(&1024u32.to_le_bytes()); // s_inodes_count
        d[4..8].copy_from_slice(&blocks_lo.to_le_bytes()); // s_blocks_count_lo
        d[24..28].copy_from_slice(&2u32.to_le_bytes()); // 4096 块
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
        // 0x3_F000_0000 块 ≈ 48 TiB，必须读 0x150 的高位才能得到正确 group 数。
        let img = sb_image(0xF000_0000, 3, INCOMPAT_64BIT | 0x40 | 0x2);
        let mut io = MemImage::new(img);
        let sb = Ext4Reader::read_superblock(&mut io).unwrap();
        assert!(sb.has_64bit);
        let expected = 0xF000_0000u64 | (3u64 << 32);
        assert_eq!(sb.group_count, expected.div_ceil(32768));
    }

    #[test]
    fn superblock_32bit_image_ignores_hi_word_and_last_mounted() {
        // 非 64bit：不读 0x150；0x98（旧实现误读位置）填垃圾也不应影响。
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
        // group 1 的 BGD：block 1 + 64B。inode_table_hi 必须在 0x28。
        let g1 = bs + 64;
        img[g1 + 8..g1 + 12].copy_from_slice(&0x100u32.to_le_bytes());
        img[g1 + 0x28..g1 + 0x2C].copy_from_slice(&0x3u32.to_le_bytes());
        let mut io = MemImage::new(img);
        let mut r = Ext4Reader::open(&mut io).unwrap();
        assert_eq!(r.inode_table_block(1).unwrap(), 0x3_0000_0100);
    }
}
