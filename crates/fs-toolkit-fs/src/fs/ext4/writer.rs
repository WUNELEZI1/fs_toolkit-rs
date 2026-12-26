//! Pure Rust ext4 image packer ("repack"), no dependency on make_ext4fs / debugfs or any external binary.
//!
//! Rebuild the directory tree unpacked by `system_unpack` (including the `system_<slot>.zyb_fs` metadata manifest)
//! into a mountable, Android-acceptable ext4 image. Fully implements:
//!   - superblock / block group descriptors / block bitmap / inode bitmap / inode table
//!   - extent-tree-based file/directory data layout (including depth-1 multi-level extents, supporting huge files)
//!   - linear directory entries ("." / ".." + children, split into 4K blocks)
//!   - fast / slow symlinks (targets preserved byte-for-byte, never lost -- exactly the fatal bug of external make_ext4fs on
//!     Windows)
//!   - uid / gid / mode / link count (from the metadata manifest)
//!   - inline xattr (mainly security.selinux, Android's SELinux label, otherwise the system won't boot)
//!
//! METADATA_CSUM is deliberately **not** enabled: this way neither the ext4 crate nor e2fsck force-checks
//! inode/superblock checksums, avoiding crc32c computation and avoiding device-side rejection due to checksum failure.
//! Enabled features: COMPAT_EXT_ATTR(0x8), INCOMPAT_EXTENTS(0x40), INCOMPAT_FILETYPE(0x2),
//! RO_COMPAT_LARGE_FILE(0x2)、RO_COMPAT_EXTRA_ISIZE(0x40)。
//!
//! Protocol: this module only handles "packing a directory into an image"; progress/logging is the caller's (system_merge's) responsibility.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

use fs_toolkit_base::error::{Error, Result};
use fs_toolkit_base::traits::{Content, FsWriter, Node};

/// In-memory sparse writer: implements Seek+Write, unwritten areas stay 0. Lets the write-side core algorithm avoid changing I/O code.
struct MemSeekWriter {
    buf: Vec<u8>,
    pos: u64,
}
impl MemSeekWriter {
    fn new(size: usize) -> Self {
        Self {
            buf: vec![0u8; size],
            pos: 0,
        }
    }
}
impl Write for MemSeekWriter {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let start = self.pos as usize;
        if start >= self.buf.len() {
            return Ok(0);
        }
        let end = (start + b.len()).min(self.buf.len());
        self.buf[start..end].copy_from_slice(&b[..end - start]);
        self.pos = end as u64;
        Ok(end - start)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl Seek for MemSeekWriter {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        self.pos = match pos {
            SeekFrom::Start(n) => n,
            SeekFrom::End(n) => (self.buf.len() as i64 + n) as u64,
            SeekFrom::Current(n) => (self.pos as i64 + n) as u64,
        };
        Ok(self.pos)
    }
}

// ── constants ─────────────────────────────────────────────────────────────────
const BLOCK_SIZE: u64 = 4096;
const LOG_BLOCK_SIZE: u32 = 2; // 1024 << 2 == 4096
const INODE_SIZE: u64 = 256;
const EXTRA_ISIZE: u16 = 28; // i_extra_isize; xattr area starts at 128+28=156
const BLOCKS_PER_GROUP: u64 = 32768; // 8 * BLOCK_SIZE / 8 bits per byte = 32768
const INODES_PER_GROUP: u64 = 8192;
const ITABLE_BLOCKS_PER_GROUP: u64 = INODES_PER_GROUP * INODE_SIZE / BLOCK_SIZE; // 512

const EXT4_MAGIC: u16 = 0xEF53;
const EXTENT_HEADER_MAGIC: u16 = 0xF30A;
const XATTR_MAGIC: u32 = 0xEA02_0000;

// directory entry file_type
const FT_REG: u8 = 1;
const FT_DIR: u8 = 2;
const FT_SYMLINK: u8 = 7;

// don't depend on a base64 crate, implement it ourselves (xattr values may be binary, e.g. security.capability)
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub(crate) fn b64_encode(input: &[u8]) -> String {
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64[((n >> 18) & 63) as usize] as char);
        out.push(B64[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_decode(input: &str) -> Vec<u8> {
    let val = |c: u8| -> i32 {
        match c {
            b'A'..=b'Z' => (c - b'A') as i32,
            b'a'..=b'z' => (c - b'a' + 26) as i32,
            b'0'..=b'9' => (c - b'0' + 52) as i32,
            b'+' => 62,
            b'/' => 63,
            _ => -1,
        }
    };
    let mut out = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i + 3 < bytes.len() + 1 {
        // process up to the end
        if i >= bytes.len() {
            break;
        }
        let mut buf = [0u32; 4];
        let mut count = 0;
        for k in 0..4 {
            if i + k < bytes.len() && bytes[i + k] != b'=' {
                buf[k] = val(bytes[i + k]) as u32;
                count += 1;
            } else {
                buf[k] = 0;
            }
        }
        let n = (buf[0] << 18) | (buf[1] << 12) | (buf[2] << 6) | buf[3];
        out.push(((n >> 16) & 0xFF) as u8);
        if count > 2 {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if count > 3 {
            out.push((n & 0xFF) as u8);
        }
        if i + 4 > bytes.len() || bytes[i..].starts_with(b"====") {
            break;
        }
        i += 4;
    }
    out
}

// ── little-endian write helpers ───────────────────────────────────────────────
fn put_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

// ── metadata manifest ────────────────────────────────────────────────────────
/// one manifest line:
/// `<rel>\t<type>\t<uid>\t<gid>\t<mode>\t<links>\t<target>\t<xattrs>`
/// - rel: path relative to the image root (forward-slash), root is ""
/// - type：d / f / l
/// - target: symlink target (empty for non-links)
/// - xattrs: `name:b64;name2:b642;` (empty means none)
pub struct ManifestEntry {
    pub rel: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub uid: u32,
    pub gid: u32,
    pub mode: u16, // includes type bits (S_IFREG/S_IFDIR/S_IFLNK)
    pub links: u16,
    pub target: String,
    pub xattrs: Vec<(String, Vec<u8>)>, // (full name, value)
}

pub fn parse_manifest(path: &Path) -> std::result::Result<Vec<ManifestEntry>, String> {
    let content = fs::read_to_string(path)
        .map_err(|e| format!("failed to read manifest {}: {}", path.display(), e))?;
    let mut out = Vec::new();
    for line in content.lines() {
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 8 {
            return Err(format!(
                "manifest line has too few fields (expected 8): {}",
                line
            ));
        }
        let rel = parts[0].to_string();
        let is_dir = parts[1] == "d";
        let is_symlink = parts[1] == "l";
        let uid: u32 = parts[2]
            .parse()
            .map_err(|_| format!("uid parse failed: {}", line))?;
        let gid: u32 = parts[3]
            .parse()
            .map_err(|_| format!("gid parse failed: {}", line))?;
        let mode: u16 = parts[4]
            .parse()
            .map_err(|_| format!("mode parse failed: {}", line))?;
        let links: u16 = parts[5]
            .parse()
            .map_err(|_| format!("links parse failed: {}", line))?;
        let target = parts[6].to_string();
        let mut xattrs = Vec::new();
        if !parts[7].is_empty() {
            for pair in parts[7].split(';') {
                if pair.is_empty() {
                    continue;
                }
                let mut kv = pair.splitn(2, ':');
                let name = kv.next().unwrap_or("").to_string();
                let val = kv.next().unwrap_or("");
                xattrs.push((name, b64_decode(val)));
            }
        }
        out.push(ManifestEntry {
            rel,
            is_dir,
            is_symlink,
            uid,
            gid,
            mode,
            links,
            target,
            xattrs,
        });
    }
    Ok(out)
}

/// Format one manifest item into a line (for system_unpack reuse)
#[allow(clippy::too_many_arguments)]
pub fn format_manifest_line(
    rel: &str,
    is_dir: bool,
    is_symlink: bool,
    uid: u32,
    gid: u32,
    mode: u16,
    links: u16,
    target: &str,
    xattrs: &[(String, Vec<u8>)],
) -> String {
    let t = if is_symlink {
        'l'
    } else if is_dir {
        'd'
    } else {
        'f'
    };
    let mut x = String::new();
    for (name, val) in xattrs {
        x.push_str(&format!("{}:{};", name, b64_encode(val)));
    }
    format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
        rel, t, uid, gid, mode, links, target, x
    )
}

// ── allocator ─────────────────────────────────────────────────────────────────
struct Allocator {
    total: u64,
    used: Vec<u8>, // 0/1 per block
    cursor: u64,
}

impl Allocator {
    fn new(total: u64) -> Self {
        Allocator {
            total,
            used: vec![0u8; total as usize],
            cursor: 0,
        }
    }
    fn mark(&mut self, b: u64) {
        self.used[b as usize] = 1;
    }
    fn is_used(&self, b: u64) -> bool {
        self.used[b as usize] != 0
    }
    /// Allocate n consecutive (as much as possible) data blocks, returning an extent list in logical order.
    /// Splits automatically at metadata holes or the single-extent limit (32768).
    fn alloc(&mut self, n: u64) -> std::result::Result<Vec<(u64, u64)>, String> {
        let mut remaining = n;
        let mut extents = Vec::new();
        while remaining > 0 {
            while self.cursor < self.total && self.is_used(self.cursor) {
                self.cursor += 1;
            }
            if self.cursor >= self.total {
                return Err("insufficient image space to allocate data blocks".to_string());
            }
            let start = self.cursor;
            let mut len = 0u64;
            while self.cursor < self.total
                && !self.is_used(self.cursor)
                && len < remaining
                && len < 32768
            {
                self.mark(self.cursor);
                self.cursor += 1;
                len += 1;
            }
            extents.push((start, len));
            remaining -= len;
        }
        Ok(extents)
    }
    /// Allocate a single block (for an extent tree's leaf index block)
    fn alloc_one(&mut self) -> std::result::Result<u64, String> {
        while self.cursor < self.total && self.is_used(self.cursor) {
            self.cursor += 1;
        }
        if self.cursor >= self.total {
            return Err("insufficient image space to allocate an index block".to_string());
        }
        let b = self.cursor;
        self.mark(b);
        self.cursor += 1;
        Ok(b)
    }
    fn count_used(&self) -> u64 {
        self.used.iter().map(|&b| b as u64).sum()
    }
}

// ── main packing function ─────────────────────────────────────────────────────
/// Repack `src_dir` (the unpacked directory) into an ext4 image `output_img` using `manifest` metadata.
/// `image_size` is the target image byte count (should be a multiple of BLOCK_SIZE, usually the original partition size).
/// `label` is the volume label (e.g. "system").
fn pack_ext4_inner(
    entries: &[ManifestEntry],
    contents: &BTreeMap<String, Vec<u8>>,
    image_size: u64,
    label: &str,
) -> std::result::Result<Vec<u8>, String> {
    let total_blocks = image_size / BLOCK_SIZE;
    if total_blocks * BLOCK_SIZE != image_size {
        return Err(format!(
            "image size {} is not a multiple of block size {}",
            image_size, BLOCK_SIZE
        ));
    }
    let num_groups = total_blocks.div_ceil(BLOCKS_PER_GROUP);
    let inodes_count = num_groups * INODES_PER_GROUP;

    // GDT block count (a descriptor copy goes in every block group, since SPARSE_SUPER is not enabled)
    let gdt_blocks = (num_groups * 32).div_ceil(BLOCK_SIZE);

    // metadata layout per block group (relative to group start)
    let bb_off = 1 + gdt_blocks; // block bitmap
    let ib_off = bb_off + 1; // inode bitmap
    let itable_off = ib_off + 1; // inode table
    let data_off = itable_off + ITABLE_BLOCKS_PER_GROUP; // data block start

    let mut alloc = Allocator::new(total_blocks);
    // reserve each block group's metadata (superblock copy + GDT copy + bb/ib/itable)
    for g in 0..num_groups {
        let gs = g * BLOCKS_PER_GROUP;
        for b in gs..(gs + data_off) {
            if b < total_blocks {
                alloc.mark(b);
            }
        }
    }

    // build a rel -> entry index, and rel -> inode number
    let mut rel_to_idx: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for (i, e) in entries.iter().enumerate() {
        rel_to_idx.insert(e.rel.clone(), i);
    }

    // allocate inode numbers: root ("") is fixed at 2; others start at 11 sorted by rel.
    // reserve inodes 1, 3..10 (marked used and zeroed).
    let mut inode_used = vec![0u8; inodes_count as usize];
    for r in 1..=10 {
        if r != 2 {
            inode_used[(r - 1) as usize] = 1;
        }
    }
    const FIRST_INO: u32 = 11;
    // place root first
    let mut ino_of: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
    // root may or may not be in entries (rel==""); theoretically always present
    let root_idx = rel_to_idx.get("").copied();
    if let Some(ri) = root_idx {
        ino_of.insert("".to_string(), 2);
        inode_used[1] = 1; // inode 2 used
        let _ = ri;
    } else {
        // synthesize root
        ino_of.insert("".to_string(), 2);
        inode_used[1] = 1;
    }
    // allocate inodes for the remaining entries sorted by rel
    let mut sorted: Vec<&ManifestEntry> = entries.iter().filter(|e| !e.rel.is_empty()).collect();
    sorted.sort_by(|a, b| a.rel.cmp(&b.rel));
    for (i, e) in sorted.iter().enumerate() {
        let ino = FIRST_INO + i as u32;
        inode_used[(ino - 1) as usize] = 1;
        ino_of.insert(e.rel.clone(), ino);
    }

    // compute each inode's data block extents
    struct Plan {
        ino: u32,
        idx: usize,
        extents: Vec<(u64, u64)>,
        file_size: u64,
        dir_block_count: u64,
    }
    let mut plans: Vec<Plan> = Vec::with_capacity(entries.len());
    for e in entries {
        let ino = *ino_of.get(&e.rel).unwrap();
        let idx = rel_to_idx[&e.rel];
        if e.is_symlink {
            // treat as a fast link for now (decided later when writing the inode); no data blocks counted here
            plans.push(Plan {
                ino,
                idx,
                extents: vec![],
                file_size: e.target.len() as u64,
                dir_block_count: 0,
            });
            continue;
        }
        if e.is_dir {
            // directory block count is computed later from its children; placeholder for now
            plans.push(Plan {
                ino,
                idx,
                extents: vec![],
                file_size: 0,
                dir_block_count: 0,
            });
            continue;
        }
        // regular file: get size from the in-memory content table and allocate data blocks
        let fsize = contents
            .get(&e.rel)
            .map(|c| c.len() as u64)
            .ok_or_else(|| format!("file content missing: {}", e.rel))?;
        let nblocks = fsize.div_ceil(BLOCK_SIZE);
        let extents = if nblocks == 0 {
            vec![]
        } else {
            alloc.alloc(nblocks)?
        };
        plans.push(Plan {
            ino,
            idx,
            extents,
            file_size: fsize,
            dir_block_count: 0,
        });
    }

    // compute each directory's block count (based on its children) and allocate directory data blocks
    // first build parent -> children relations
    let mut children: std::collections::HashMap<String, Vec<(String, String)>> =
        std::collections::HashMap::new(); // parent_rel -> vec[(child_name, child_rel)]
    for e in entries {
        if e.rel.is_empty() {
            continue;
        }
        let parent = parent_rel(&e.rel);
        let name = e.rel.rsplit('/').next().unwrap_or(&e.rel).to_string();
        children
            .entry(parent)
            .or_default()
            .push((name, e.rel.clone()));
    }
    // count each directory's direct subdirectories, to correctly compute the directory's i_links_count:
    // link count = 2 + number of direct subdirectories (consistent with ext4 convention). Injection adds new subdirectories
    // under existing directories, while the links in the manifest were recorded at unpack time and exclude these later-added // subdirectories, so it must be recomputed from the real tree.
    let mut dir_subdir_count: std::collections::HashMap<String, u16> =
        std::collections::HashMap::new();
    for e in entries {
        // the root directory itself (empty rel) must be skipped: otherwise parent_rel("") == "", which would count the root
        // itself into dir_subdir_count[""], making the root's i_links_count = 2 + (real subdir count+1),
        // and e2fsck Pass 4 would report "Inode 2 ref count is N, should be N-1".
        // skip condition kept consistent with the children-building loop above.
        if e.rel.is_empty() {
            continue;
        }
        if e.is_dir && !e.is_symlink {
            let p = parent_rel(&e.rel);
            *dir_subdir_count.entry(p).or_insert(0) += 1;
        }
    }
    let dir_ftype = |e: &ManifestEntry| -> u8 {
        if e.is_symlink {
            FT_SYMLINK
        } else if e.is_dir {
            FT_DIR
        } else {
            FT_REG
        }
    };
    // precompute and allocate directory block counts
    for plan in plans.iter_mut() {
        let e = &entries[plan.idx];
        if !e.is_dir || e.is_symlink {
            continue;
        }
        let kids = children.get(&e.rel).cloned().unwrap_or_default();
        // build a (name, ino, ftype) list exactly consistent with the "write directory data" phase,
        // and compute the block count from the real packing result (avoiding all-zero tail blocks rejected by ext4 parsers).
        let self_ino = plan.ino;
        let parent_ino = ino_of.get(&parent_rel(&e.rel)).copied().unwrap_or(self_ino);
        let mut items: Vec<(String, u32, u8)> = vec![
            (".".to_string(), self_ino, FT_DIR),
            ("..".to_string(), parent_ino, FT_DIR),
        ];
        for (name, child_rel) in &kids {
            let ce = &entries[rel_to_idx[child_rel]];
            let cino = ino_of[child_rel];
            items.push((name.clone(), cino, dir_ftype(ce)));
        }
        let blocks = dir_blocks_needed(&items);
        plan.dir_block_count = blocks as u64;
        plan.extents = if blocks == 0 {
            vec![]
        } else {
            alloc.alloc(blocks as u64)?
        };
        plan.file_size = (blocks as u64) * BLOCK_SIZE;
    }

    // in-memory sparse write: pre-fill an all-zero image, write at offsets, hand it to the caller all at once at the end.
    let mut out = MemSeekWriter::new(image_size as usize);

    // write file data
    for plan in &plans {
        let e = &entries[plan.idx];
        if e.is_dir || e.is_symlink {
            continue;
        }
        if plan.extents.is_empty() {
            continue;
        }
        let data = contents
            .get(&e.rel)
            .ok_or_else(|| format!("file content missing: {}", e.rel))?;
        let total = plan.file_size;
        let mut written: u64 = 0usize as u64;
        for (start, len) in &plan.extents {
            for b in 0..*len {
                let phys = start + b;
                // process block by block: only a file's last block may be shorter than BLOCK_SIZE, all others must be full,
                // otherwise tail blocks of multi-block files (including cross-extent) would be left empty and read-back content garbled.
                let remain = total - written;
                let take = remain.min(BLOCK_SIZE);
                out.seek(SeekFrom::Start(phys * BLOCK_SIZE))
                    .map_err(|e| format!("failed to seek data block: {}", e))?;
                let chunk = &data[written as usize..(written + take) as usize];
                out.write_all(chunk)
                    .map_err(|e| format!("failed to write data block: {}", e))?;
                written += take;
            }
        }
    }

    // write directory data
    for plan in &plans {
        let e = &entries[plan.idx];
        if !e.is_dir || e.is_symlink {
            continue;
        }
        if plan.extents.is_empty() {
            continue;
        }
        let self_ino = plan.ino;
        let parent_ino = ino_of.get(&parent_rel(&e.rel)).copied().unwrap_or(self_ino);
        let kids = children.get(&e.rel).cloned().unwrap_or_default();
        let mut items: Vec<(String, u32, u8)> = vec![
            (".".to_string(), self_ino, FT_DIR),
            ("..".to_string(), parent_ino, FT_DIR),
        ];
        for (name, child_rel) in kids {
            let ce = &entries[rel_to_idx[&child_rel]];
            let cino = ino_of[&child_rel];
            items.push((name, cino, dir_ftype(ce)));
        }
        items.sort_by(|a, b| a.0.cmp(&b.0));
        let dir_bytes = build_dir_block(&items, plan.dir_block_count as usize);
        let mut off = 0u64;
        for (start, len) in &plan.extents {
            out.seek(SeekFrom::Start(start * BLOCK_SIZE))
                .map_err(|e| format!("failed to seek directory block: {}", e))?;
            let chunk = &dir_bytes[off as usize..(off + len * BLOCK_SIZE) as usize];
            out.write_all(chunk)
                .map_err(|e| format!("failed to write directory block: {}", e))?;
            off += len * BLOCK_SIZE;
        }
    }

    // compute each inode's extent tree (files/directories), symlinks handled later
    // first collect each plan's extent tree and any extra leaf blocks
    struct ExtentTreeOut {
        iblock: [u8; 60],
        leaf_blocks: Vec<(u64, Vec<u8>)>, // (phys, bytes)
        data_blocks_for_inode: u64, // data blocks counted in i_blocks (including leaf index blocks)
    }
    let mut tree_outs: Vec<ExtentTreeOut> = Vec::with_capacity(plans.len());
    for plan in &plans {
        let e = &entries[plan.idx];
        if e.is_symlink {
            tree_outs.push(ExtentTreeOut {
                iblock: [0u8; 60],
                leaf_blocks: vec![],
                data_blocks_for_inode: 0,
            });
            continue;
        }
        let extents = &plan.extents;
        let ndata: u64 = extents.iter().map(|(_, l)| l).sum();
        if extents.is_empty() {
            tree_outs.push(ExtentTreeOut {
                iblock: [0u8; 60],
                leaf_blocks: vec![],
                data_blocks_for_inode: 0,
            });
            continue;
        }
        let (iblock, leaf_blocks) = build_extent_tree(extents, &mut alloc)?;
        let extra: u64 = leaf_blocks.len() as u64;
        tree_outs.push(ExtentTreeOut {
            iblock,
            leaf_blocks,
            data_blocks_for_inode: ndata + extra,
        });
    }
    // write extent leaf blocks
    for to in &tree_outs {
        for (phys, bytes) in &to.leaf_blocks {
            out.seek(SeekFrom::Start(phys * BLOCK_SIZE))
                .map_err(|e| format!("failed to seek extent leaf block: {}", e))?;
            out.write_all(bytes)
                .map_err(|e| format!("failed to write extent leaf block: {}", e))?;
        }
    }

    // write inode table
    let fixed_time: u32 = 1230768000; // 2009-01-01, fixed time to avoid meaningless differences
    let uuid = [0u8; 16];
    for plan in &plans {
        let e = &entries[plan.idx];
        let to = &tree_outs[plan.idx]; // plans and entries in the same order, tree_outs likewise
        let mut inode = vec![0u8; INODE_SIZE as usize];
        let ftype_bits = if e.is_symlink {
            0xA000
        } else if e.is_dir {
            0x4000
        } else {
            0x8000
        };
        let mode = (e.mode & 0x0FFF) | ftype_bits; // keep permission bits, force type bits
        put_u16(&mut inode, 0x00, mode);
        put_u16(&mut inode, 0x02, (e.uid & 0xFFFF) as u16);
        if e.is_symlink {
            put_u32(&mut inode, 0x04, e.target.len() as u32); // fast symlink length
        } else {
            put_u32(&mut inode, 0x04, plan.file_size as u32);
        }
        put_u32(&mut inode, 0x08, fixed_time);
        put_u32(&mut inode, 0x0C, fixed_time);
        put_u32(&mut inode, 0x10, fixed_time);
        put_u16(&mut inode, 0x18, (e.gid & 0xFFFF) as u16);
        let links = if e.is_dir && !e.is_symlink {
            // directory link count = 2 + direct subdirectories (see dir_subdir_count comment)
            2 + dir_subdir_count.get(&e.rel).copied().unwrap_or(0)
        } else if e.links == 0 {
            1
        } else {
            e.links
        };
        put_u16(&mut inode, 0x1A, links);
        // i_blocks: number of 512-byte sectors
        let i_blocks = if e.is_symlink {
            if e.target.len() <= 60 {
                0 // fast symlink: target stored in i_block, no data blocks
            } else {
                8 // slow symlink: target stored in 1 data block
            }
        } else {
            to.data_blocks_for_inode * 8
        };
        put_u32(&mut inode, 0x1C, i_blocks as u32);
        // i_flags: use extent tree (except fast symlinks)
        let flags: u32 = if e.is_symlink && e.target.len() <= 60 {
            0
        } else {
            0x0008_0000 // EXTENTS
        };
        put_u32(&mut inode, 0x20, flags);
        // i_block
        if e.is_symlink {
            if e.target.len() <= 60 {
                // fast symlink: target stored directly in i_block
                let tb = e.target.as_bytes();
                inode[0x28..0x28 + tb.len()].copy_from_slice(tb);
            } else {
                // slow symlink: target stored in one data block
                let phys = alloc.alloc_one()?;
                out.seek(SeekFrom::Start(phys * BLOCK_SIZE))
                    .map_err(|e| format!("failed to seek slow symlink block: {}", e))?;
                let mut blk = vec![0u8; BLOCK_SIZE as usize];
                blk[..e.target.len()].copy_from_slice(e.target.as_bytes());
                out.write_all(&blk)
                    .map_err(|e| format!("failed to write slow symlink block: {}", e))?;
                let (iblock, _lb) = build_extent_tree(&[(phys, 1)], &mut alloc)?;
                inode[0x28..0x28 + 60].copy_from_slice(&iblock);
            }
        } else {
            inode[0x28..0x28 + 60].copy_from_slice(&to.iblock);
        }
        // i_size_high (only used for >4GB, always 0 here)
        // i_extra_isize is at inode offset 0x80 (after the 128-byte base inode, before the osd2 tail).
        // note 0x7C is osd2.linux2.l_i_checksum_lo; writing there, the kernel won't read extra_isize.
        put_u16(&mut inode, 0x80, EXTRA_ISIZE);
        // xattr (inline preferred, falls back to an external block when space is insufficient)
        let xattr_external = write_xattr(&mut inode, &e.xattrs, &mut alloc, &mut out)?;
        if xattr_external {
            // an external xattr block occupies 1 4096-byte block = 8 512-byte sectors
            let cur = u32::from_le_bytes([inode[0x1C], inode[0x1D], inode[0x1E], inode[0x1F]]);
            put_u32(&mut inode, 0x1C, cur + 8);
        }

        // locate this inode's position in the inode table
        let ino0 = (plan.ino - 1) as u64;
        let group = ino0 / INODES_PER_GROUP;
        let idx_in_group = ino0 % INODES_PER_GROUP;
        let gs = group * BLOCKS_PER_GROUP;
        let itable_start = gs + itable_off;
        let off = (itable_start * BLOCK_SIZE) + idx_in_group * INODE_SIZE;
        out.seek(SeekFrom::Start(off))
            .map_err(|e| format!("failed to seek inode table: {}", e))?;
        out.write_all(&inode)
            .map_err(|e| format!("failed to write inode: {}", e))?;
    }

    // write block bitmap / inode bitmap
    let used_blocks = alloc.count_used();
    for g in 0..num_groups {
        let gs = g * BLOCKS_PER_GROUP;
        // block bitmap: covers [gs, gs+BLOCKS_PER_GROUP)
        let mut bm = vec![0u8; BLOCK_SIZE as usize];
        for b in 0..BLOCKS_PER_GROUP {
            let blk = gs + b;
            if blk < total_blocks {
                // blocks really belonging to this FS: set to 1 if used, otherwise stay 0 (free)
                if alloc.is_used(blk) {
                    bm[(b / 8) as usize] |= 1 << (b % 8);
                }
            } else {
                // "padding bits" beyond the FS's total block count must be set to 1 (ext4 spec requires it),
                // otherwise e2fsck reports "Padding at end of block bitmap is not set"
                bm[(b / 8) as usize] |= 1 << (b % 8);
            }
        }
        out.seek(SeekFrom::Start((gs + bb_off) * BLOCK_SIZE))
            .map_err(|e| format!("failed to seek block bitmap: {}", e))?;
        out.write_all(&bm)
            .map_err(|e| format!("failed to write block bitmap: {}", e))?;
        // inode bitmap
        let mut im = vec![0u8; BLOCK_SIZE as usize];
        for i in 0..INODES_PER_GROUP {
            let ino = g * INODES_PER_GROUP + i;
            if ino < inodes_count {
                if inode_used[ino as usize] != 0 {
                    im[(i / 8) as usize] |= 1 << (i % 8);
                }
            } else {
                // padding bits (beyond total inode count) must be set to 1, otherwise e2fsck reports
                // "Padding at end of inode bitmap is not set"
                im[(i / 8) as usize] |= 1 << (i % 8);
            }
        }
        // the tail of the inode bitmap block (INODES_PER_GROUP .. block capacity) must also be set to 1:
        // a 4096-byte bitmap block holds 32768 inode slots, while each group's
        // INODES_PER_GROUP is usually smaller (e.g. 8192); slots beyond the group belong to no
        // group and must be marked as occupied, otherwise e2fsck similarly reports "Padding at end of inode
        // bitmap is not set"。
        for b in (INODES_PER_GROUP as usize)..(BLOCK_SIZE as usize * 8) {
            im[b / 8] |= 1 << (b % 8);
        }
        out.seek(SeekFrom::Start((gs + ib_off) * BLOCK_SIZE))
            .map_err(|e| format!("failed to seek inode bitmap: {}", e))?;
        out.write_all(&im)
            .map_err(|e| format!("failed to write inode bitmap: {}", e))?;
    }

    // write GDT (including a copy in every block group)
    let mut ino_to_entry: std::collections::HashMap<u32, usize> = std::collections::HashMap::new();
    for p in &plans {
        ino_to_entry.insert(p.ino, p.idx);
    }
    let mut gdt = vec![0u8; (num_groups * 32) as usize];
    for g in 0..num_groups {
        let gs = g * BLOCKS_PER_GROUP;
        let o = (g * 32) as usize;
        put_u32(&mut gdt, o, (gs + bb_off) as u32); // bg_block_bitmap
        put_u32(&mut gdt, o + 4, (gs + ib_off) as u32); // bg_inode_bitmap
        put_u32(&mut gdt, o + 8, (gs + itable_off) as u32); // bg_inode_table
        // free counts
        let mut free_blocks = 0u32;
        for b in 0..BLOCKS_PER_GROUP {
            let blk = gs + b;
            if blk < total_blocks && !alloc.is_used(blk) {
                free_blocks += 1;
            }
        }
        let mut free_inodes = 0u32;
        let mut used_dirs = 0u32;
        for i in 0..INODES_PER_GROUP {
            let ino = g * INODES_PER_GROUP + i;
            if ino >= inodes_count {
                // padding inodes: not part of this FS (bitmap marked occupied), not counted as free
                continue;
            }
            if inode_used[ino as usize] == 0 {
                free_inodes += 1;
            } else {
                // count directory inodes in this group
                if let Some(&idx) = ino_to_entry.get(&(ino as u32 + 1)) {
                    if entries[idx].is_dir {
                        used_dirs += 1;
                    }
                }
            }
        }
        put_u16(&mut gdt, o + 12, free_blocks as u16);
        put_u16(&mut gdt, o + 14, free_inodes as u16);
        put_u16(&mut gdt, o + 16, used_dirs as u16);
        // bg_flags / bg_reserved etc. stay 0
    }
    for g in 0..num_groups {
        let gs = g * BLOCKS_PER_GROUP;
        out.seek(SeekFrom::Start((gs + 1) * BLOCK_SIZE))
            .map_err(|e| format!("failed to seek GDT: {}", e))?;
        out.write_all(&gdt)
            .map_err(|e| format!("failed to write GDT: {}", e))?;
    }

    // write superblock (including a copy in every block group)
    let free_blocks = total_blocks - used_blocks;
    let free_inodes = inodes_count - (inode_used.iter().map(|&b| b as u64).sum::<u64>());
    let sb_base = build_superblock(
        total_blocks,
        inodes_count,
        free_blocks,
        free_inodes,
        &uuid,
        label,
    );
    for g in 0..num_groups {
        let mut sb = sb_base.clone();
        // each block group's backup superblock must record its own group number (s_block_group_nr @0x5A),
        // otherwise for multi-group filesystems e2fsck reports "Group N's s_block_group_nr field is wrong".
        put_u16(&mut sb, 0x5A, g as u16);
        let gs = g * BLOCKS_PER_GROUP;
        out.seek(SeekFrom::Start(gs * BLOCK_SIZE + 1024))
            .map_err(|e| format!("failed to seek superblock: {}", e))?;
        out.write_all(&sb)
            .map_err(|e| format!("failed to write superblock: {}", e))?;
    }

    out.flush()
        .map_err(|e| format!("failed to flush image: {}", e))?;
    Ok(out.buf)
}

// ── helpers: parent path, directory block building, extent tree, xattr, superblock ──

pub(crate) fn parent_rel(rel: &str) -> String {
    match rel.rfind('/') {
        Some(i) => rel[..i].to_string(),
        None => "".to_string(),
    }
}

/// Precisely compute the number of 4K blocks a directory entry needs (consistent with `build_dir_block`'s packing/last-entry-fill logic).
///
/// Previously a rough "max 255 chars per entry" estimate computed 21 blocks for a directory of 300 short names while only 1 was
/// actually filled, leaving 20 all-zero tail blocks -- ext4 parsers error on rec_len=0. Must compute from the real packing result.
fn dir_blocks_needed(items: &[(String, u32, u8)]) -> usize {
    let mut sorted: Vec<&(String, u32, u8)> = items.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut off = 0usize;
    let mut block_start = 0usize;
    for (name, _, _) in &sorted {
        let rec_len = 8 + round4(name.len());
        if off + rec_len > block_start + BLOCK_SIZE as usize {
            block_start += BLOCK_SIZE as usize;
            off = block_start;
        }
        off += rec_len;
    }
    let blocks = (block_start / BLOCK_SIZE as usize) + 1;
    blocks.max(1)
}

/// Pack directory entries into dir_blocks 4K blocks; the last block's last entry has rec_len filled to the block end.
fn build_dir_block(items: &[(String, u32, u8)], dir_blocks: usize) -> Vec<u8> {
    let mut buf = vec![0u8; dir_blocks * BLOCK_SIZE as usize];
    if dir_blocks == 0 {
        return buf;
    }
    let mut off = 0usize;
    let mut block_start = 0usize;
    let mut last_entry_off: Option<usize> = None;
    for (name, ino, ft) in items {
        let name_bytes = name.as_bytes();
        let rec_len = 8 + round4(name_bytes.len());
        // if the current block can't fit it, fill the previous last entry to the block end and jump to the next line
        if off + rec_len > block_start + BLOCK_SIZE as usize {
            if let Some(lo) = last_entry_off {
                let cur = read_u16(&buf, lo + 4);
                let new_len = (block_start + BLOCK_SIZE as usize - lo) as u16;
                put_u16(&mut buf, lo + 4, new_len);
                let _ = cur;
            }
            block_start += BLOCK_SIZE as usize;
            off = block_start;
        }
        put_u32(&mut buf, off, *ino);
        put_u16(&mut buf, off + 4, rec_len as u16);
        buf[off + 6] = name_bytes.len() as u8;
        buf[off + 7] = *ft;
        buf[off + 8..off + 8 + name_bytes.len()].copy_from_slice(name_bytes);
        last_entry_off = Some(off);
        off += rec_len;
    }
    // fill the last block's last entry
    if let Some(lo) = last_entry_off {
        let new_len = (block_start + BLOCK_SIZE as usize - lo) as u16;
        put_u16(&mut buf, lo + 4, new_len);
    }
    buf
}

fn round4(n: usize) -> usize {
    (n + 3) & !3
}

fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

/// Build an extent tree. extents are runs of physical blocks in logical order.
/// If <=4 extents: depth-0 inline in i_block(60 bytes); otherwise depth-1 (allocate leaf index blocks).
/// extent tree result: (60-byte inline i_block, leaf block list (block number, block data))
type ExtentTreeResult = ([u8; 60], Vec<(u64, Vec<u8>)>);

fn build_extent_tree(
    extents: &[(u64, u64)],
    alloc: &mut Allocator,
) -> std::result::Result<ExtentTreeResult, String> {
    if extents.len() <= 4 {
        let mut ib = [0u8; 60];
        put_u16(&mut ib, 0, EXTENT_HEADER_MAGIC);
        put_u16(&mut ib, 2, extents.len() as u16); // eh_entries
        put_u16(&mut ib, 4, 4); // eh_max
        put_u16(&mut ib, 6, 0); // eh_depth
        put_u32(&mut ib, 8, 0); // eh_generation
        let mut logical = 0u64;
        let mut p = 12usize;
        for (start, len) in extents {
            put_u32(&mut ib, p, logical as u32); // ee_block
            put_u16(&mut ib, p + 4, *len as u16); // ee_len
            put_u16(&mut ib, p + 6, 0); // ee_start_hi
            put_u32(&mut ib, p + 8, *start as u32); // ee_start_lo
            logical += len;
            p += 12;
        }
        Ok((ib, vec![]))
    } else {
        // depth-1: each leaf holds at most 340 extents
        let per = 340usize;
        let nleaf = extents.len().div_ceil(per);
        let mut leaf_phys = Vec::with_capacity(nleaf);
        for _ in 0..nleaf {
            leaf_phys.push(alloc.alloc_one()?);
        }
        let mut leaf_blocks: Vec<(u64, Vec<u8>)> = Vec::with_capacity(nleaf);
        let mut root_ib = [0u8; 60];
        put_u16(&mut root_ib, 0, EXTENT_HEADER_MAGIC);
        put_u16(&mut root_ib, 2, nleaf as u16); // eh_entries
        put_u16(&mut root_ib, 4, 4); // eh_max
        put_u16(&mut root_ib, 6, 1); // eh_depth
        put_u32(&mut root_ib, 8, 0);
        let mut logical = 0u64;
        let mut rp = 12usize;
        for (li, &lp) in leaf_phys.iter().enumerate() {
            // this leaf's extent slice
            let s = li * per;
            let e = (s + per).min(extents.len());
            let slice = &extents[s..e];
            let mut leaf = vec![0u8; BLOCK_SIZE as usize];
            put_u16(&mut leaf, 0, EXTENT_HEADER_MAGIC);
            put_u16(&mut leaf, 2, slice.len() as u16);
            put_u16(&mut leaf, 4, 340);
            put_u16(&mut leaf, 6, 0);
            put_u32(&mut leaf, 8, 0);
            let mut lp_off = 12usize;
            let mut leaf_logical = 0u64;
            for (start, len) in slice {
                put_u32(&mut leaf, lp_off, leaf_logical as u32);
                put_u16(&mut leaf, lp_off + 4, *len as u16);
                put_u16(&mut leaf, lp_off + 6, 0);
                put_u32(&mut leaf, lp_off + 8, *start as u32);
                leaf_logical += len;
                lp_off += 12;
            }
            leaf_blocks.push((lp, leaf));
            // root index entry
            put_u32(&mut root_ib, rp, logical as u32); // ei_block
            put_u32(&mut root_ib, rp + 4, lp as u32); // ei_leaf_lo
            put_u16(&mut root_ib, rp + 8, 0); // ei_leaf_hi
            put_u16(&mut root_ib, rp + 10, 0); // ei_unused
            logical += slice.iter().map(|(_, l)| l).sum::<u64>();
            rp += 12;
        }
        Ok((root_ib, leaf_blocks))
    }
}

/// Split an xattr name into (prefix magic, suffix), aligned with the ext4 kernel/read-side convention:
/// when e_name_prefix_magic is nonzero, the name field stores only "the part after the prefix".
fn xattr_prefix(name: &str) -> (u8, &str) {
    if let Some(rest) = name.strip_prefix("security.") {
        (6, rest)
    } else if let Some(rest) = name.strip_prefix("user.") {
        (1, rest)
    } else if let Some(rest) = name.strip_prefix("trusted.") {
        (4, rest)
    } else if let Some(rest) = name.strip_prefix("system.") {
        (7, rest)
    } else {
        // no known prefix: write the whole string as name, magic=0
        (0, name)
    }
}

/// Write xattr into an inode.
/// Prefer inline (inode offset 156, 100 bytes total, header only 4 bytes of magic);
/// if inline space is insufficient, allocate an "external xattr block" and record the block number in inode.i_block[0],
/// avoiding the previous silent drop of xattr data when space ran out (the old implementation just returned, losing the xattr).
///
/// Returns Ok(true) if an external xattr block was used, Ok(false) if inline completed.
fn write_xattr<W: Write + Seek>(
    inode: &mut [u8],
    xattrs: &[(String, Vec<u8>)],
    alloc: &mut Allocator,
    out: &mut W,
) -> std::result::Result<bool, String> {
    // try inline first (ibody header is only 4 bytes of magic, entries start at 160, values grow backward from 256;
    // e_value_offs is relative to the entries start, i.e. offset 4 in buf)
    if layout_xattr(&mut inode[156..256], 4, 4, xattrs).is_ok() {
        return Ok(false);
    }
    // inline doesn't fit -> external xattr block (header 32 bytes, entries start at block start+32,
    // e_value_offs relative to **block start**, i.e. offset 0 in buf)
    let block = alloc.alloc_one()?;
    let mut buf = vec![0u8; BLOCK_SIZE as usize];
    layout_xattr(&mut buf, 32, 0, xattrs)
        .map_err(|e| format!("xattr too large to write to an external block: {}", e))?;
    out.seek(SeekFrom::Start(block * BLOCK_SIZE))
        .map_err(|e| format!("failed to seek external xattr block: {}", e))?;
    out.write_all(&buf)
        .map_err(|e| format!("failed to write external xattr block: {}", e))?;
    // the external xattr block number goes in i_file_acl_lo (offset 0x68), not i_block[0] (that's the data extent tree root)
    put_u32(inode, 0x68, block as u32);
    Ok(true)
}

/// Lay out xattr in a given buffer (header + entries + values growing backward from the end).
/// header_size: 4 for ibody (magic only), 32 for an external block (magic+refcount+blocks+hash+checksum+reserved).
/// value_base: the baseline of `e_value_offs` (ibody = 4, the entries start; external block = 0, the block start).
/// the entry area starts at header_size, the value area grows backward from the buffer end. Insufficient space returns Err (no partial data written).
fn layout_xattr(
    buf: &mut [u8],
    header_size: usize,
    value_base: usize,
    xattrs: &[(String, Vec<u8>)],
) -> std::result::Result<(), String> {
    let entry_start = header_size;
    let region_end = buf.len();
    // header
    put_u32(buf, 0, XATTR_MAGIC);
    if header_size >= 32 {
        put_u32(buf, 4, 1); // h_refcount
        put_u32(buf, 8, 1); // h_blocks
        put_u32(buf, 12, 0); // h_hash
        put_u32(buf, 16, 0); // h_checksum
        // h_reserved[3] stays 0
    }
    // place values first (backward from the end), recording each value's offset
    let mut value_cursor = region_end;
    let mut val_offsets: Vec<usize> = Vec::with_capacity(xattrs.len());
    for (_, val) in xattrs {
        // check fit first, to avoid subtraction underflow (inline area is only 100 bytes, large xattrs go to an external block)
        if value_cursor < val.len() {
            return Err("insufficient xattr value space".into());
        }
        value_cursor -= val.len();
        // 4-byte alignment
        if !value_cursor.is_multiple_of(4) {
            value_cursor -= value_cursor % 4;
        }
        if value_cursor < entry_start {
            return Err("insufficient xattr value space".into());
        }
        val_offsets.push(value_cursor);
    }
    // write values
    for (i, (_, val)) in xattrs.iter().enumerate() {
        let vo = val_offsets[i];
        buf[vo..vo + val.len()].copy_from_slice(val);
    }
    // write entries (forward), and confirm no overlap with the value area (values grow backward from the end)
    let min_val = val_offsets.iter().min().copied().unwrap_or(region_end);
    let mut eoff = entry_start;
    for (i, (name, _val)) in xattrs.iter().enumerate() {
        // the prefix agreed by e_name_prefix_magic + only the "suffix" in the name field.
        // e.g. security.selinux => prefix magic=6("security.") + suffix "selinux".
        // if the whole string "security.selinux" were written as the suffix, read-back would concatenate
        // "security.security.selinux" and fail lookup.
        let (prefix_magic, suffix) = xattr_prefix(name);
        let nb = suffix.as_bytes();
        let vo = val_offsets[i];
        // e_value_offs relative to value_base (ibody = entries start, external block = block start)
        let e_value_off = (vo - value_base) as u16;
        buf[eoff] = nb.len() as u8; // e_name_len (suffix length only)
        buf[eoff + 1] = prefix_magic; // e_name_prefix_magic
        put_u16(buf, eoff + 2, e_value_off); // e_value_off
        put_u32(buf, eoff + 4, 0); // e_value_block
        put_u32(buf, eoff + 8, xattrs[i].1.len() as u32); // e_value_size
        put_u32(buf, eoff + 12, 0); // e_hash
        buf[eoff + 16..eoff + 16 + nb.len()].copy_from_slice(nb);
        let next = eoff + 16 + round4(nb.len());
        // ensure the remaining region is >=16 bytes (crate read requirement) and no overlap with the value area
        if next + 16 > region_end || next > min_val {
            return Err("insufficient xattr entry space".into());
        }
        eoff = next;
    }
    // trailing 4-byte zero terminator (vec is already zero-initialized, crate treats all-zero as the end)
    Ok(())
}

fn build_superblock(
    total_blocks: u64,
    inodes_count: u64,
    free_blocks: u64,
    free_inodes: u64,
    uuid: &[u8; 16],
    label: &str,
) -> Vec<u8> {
    let mut sb = vec![0u8; 1024];
    put_u32(&mut sb, 0x00, inodes_count as u32); // s_inodes_count
    put_u32(&mut sb, 0x04, total_blocks as u32); // s_blocks_count_lo
    put_u32(&mut sb, 0x08, 0); // s_r_blocks_count_lo
    put_u32(&mut sb, 0x0C, free_blocks as u32); // s_free_blocks_count_lo
    put_u32(&mut sb, 0x10, free_inodes as u32); // s_free_inodes_count
    put_u32(&mut sb, 0x14, 0); // s_first_data_block
    put_u32(&mut sb, 0x18, LOG_BLOCK_SIZE); // s_log_block_size
    put_u32(&mut sb, 0x1C, LOG_BLOCK_SIZE); // s_log_cluster_size
    put_u32(&mut sb, 0x20, BLOCKS_PER_GROUP as u32); // s_blocks_per_group
    put_u32(&mut sb, 0x24, BLOCKS_PER_GROUP as u32); // s_clusters_per_group
    put_u32(&mut sb, 0x28, INODES_PER_GROUP as u32); // s_inodes_per_group
    let t: u32 = 1230768000;
    put_u32(&mut sb, 0x2C, t); // s_mtime
    put_u32(&mut sb, 0x30, t); // s_wtime
    put_u16(&mut sb, 0x34, 0); // s_mnt_count
    put_u16(&mut sb, 0x36, 0xFFFF); // s_max_mnt_count
    put_u16(&mut sb, 0x38, EXT4_MAGIC); // s_magic
    put_u16(&mut sb, 0x3A, 0x0001); // s_state: clean unmount
    put_u16(&mut sb, 0x3C, 0x0001); // s_errors: continue
    put_u16(&mut sb, 0x3E, 0); // s_minor_rev_level
    put_u32(&mut sb, 0x40, 0); // s_lastcheck
    put_u32(&mut sb, 0x44, 0); // s_checkinterval
    put_u32(&mut sb, 0x48, 0); // s_creator_os：Linux
    put_u32(&mut sb, 0x4C, 1); // s_rev_level: dynamic
    put_u16(&mut sb, 0x50, 0); // s_def_resuid
    put_u16(&mut sb, 0x52, 0); // s_def_resgid
    put_u32(&mut sb, 0x54, 11); // s_first_ino
    put_u16(&mut sb, 0x58, INODE_SIZE as u16); // s_inode_size
    put_u16(&mut sb, 0x5A, 0); // s_block_group_nr
    // features
    let compat: u32 = 0x0008; // EXT_ATTR
    let incompat: u32 = 0x0040 | 0x0002; // EXTENTS | FILETYPE
    let ro_compat: u32 = 0x0002 | 0x0040; // LARGE_FILE | EXTRA_ISIZE
    put_u32(&mut sb, 0x5C, compat);
    put_u32(&mut sb, 0x60, incompat);
    put_u32(&mut sb, 0x64, ro_compat);
    sb[0x68..0x78].copy_from_slice(uuid);
    // s_volume_name: 16 bytes
    let lbl = label.as_bytes();
    let n = lbl.len().min(15);
    sb[0x78..0x78 + n].copy_from_slice(&lbl[..n]);
    put_u16(&mut sb, 0xFE, 0); // s_desc_size: 64BIT not enabled, must be 0 (crate/kernel treat descriptors as 32 bytes)
    put_u16(&mut sb, 0x15C, 28); // s_min_extra_isize
    put_u16(&mut sb, 0x15E, 28); // s_want_extra_isize
    sb
}

// ── public entry: FsWriter trait ─────────────────────────────────────────────

/// ext4 image writer: zero external dependencies, builds a complete ext4 image from a Node tree.
pub struct Ext4Writer;

impl FsWriter for Ext4Writer {
    fn build(&mut self, nodes: &[Node], total_size: u64, out: &mut dyn Write) -> Result<()> {
        // size guard: must at least fit superblock + GDT + inode table + root directory block.
        // without this check total_size=0 would panic at inode_used allocation (array out of bounds).
        const MIN_SIZE: u64 = BLOCK_SIZE * (2 + ITABLE_BLOCKS_PER_GROUP + 1);
        if total_size < MIN_SIZE {
            return Err(Error::msg(format!(
                "ext4 image too small: {total_size} < minimum structure area {MIN_SIZE}"
            )));
        }
        // 1) Node -> ManifestEntry + contents table
        let mut entries = Vec::with_capacity(nodes.len() + 1);
        let mut contents = BTreeMap::new();
        // synthesize the root node (rel="")
        entries.push(ManifestEntry {
            rel: String::new(),
            is_dir: true,
            is_symlink: false,
            uid: 0,
            gid: 0,
            mode: 0o040755,
            links: 2,
            target: String::new(),
            xattrs: Vec::new(),
        });
        for n in nodes {
            let e = &n.entry;
            let is_dir = e.kind == fs_toolkit_base::traits::EntryKind::Dir;
            let is_symlink = e.kind == fs_toolkit_base::traits::EntryKind::Symlink;
            let links = if is_dir { 2 } else { 1 };
            let target = e.symlink_target.clone().unwrap_or_default();
            let xattrs = e
                .xattrs
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            entries.push(ManifestEntry {
                rel: e.path.clone(),
                is_dir,
                is_symlink,
                uid: e.uid,
                gid: e.gid,
                mode: if e.mode == 0 {
                    if is_dir { 0o040755 } else { 0o100644 }
                } else {
                    e.mode
                },
                links,
                target,
                xattrs,
            });
            if !is_dir && !is_symlink {
                let data = match &n.content {
                    Content::Inline(v) => v.clone(),
                    Content::HostFile(path) => fs::read(path).map_err(|err| {
                        Error::msg(format!("failed to read host file {:?}: {}", path, err))
                    })?,
                    Content::None => Vec::new(),
                };
                contents.insert(e.path.clone(), data);
            }
        }
        let img = pack_ext4_inner(&entries, &contents, total_size, "system").map_err(Error::msg)?;
        out.write_all(&img)?;
        Ok(())
    }

    fn kind(&self) -> &'static str {
        "ext4"
    }
}
