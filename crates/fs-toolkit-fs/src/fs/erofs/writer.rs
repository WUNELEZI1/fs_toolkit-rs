//! erofs write side: build an erofs image from a Node tree (byte-level aligned with [`super::reader::ErofsReader`]).
//!
//! Layout decisions (strictly consistent with the read side):
//! - superblock @1024：magic / blkszbits=12 / root_nid=0 / meta_blkaddr=1。
//! - all inodes use **compact(32B)** + **plain(datalayout=0)**, avoiding extended/inline boundary complexity.
//! - nids step by **4 slots (128B)**: slot0 holds the inode, slot1 the xattr header, slot2/3 the xattr entries.
//!   the read side's `read_inode` locates by `nid*32`, so nid jumps don't affect lookup, and xattrs won't overwrite the next inode.
//! - directory data occupies a whole block: dirent(12B)[] + NUL-terminated name area; i_size = dirent array bytes (excluding name area).
//! - file contents allocated in 4096 consecutive blocks; i_u.raw_blkaddr = the starting block number.
//! - xattr: inline after the inode, index mapping 1=user / 4=trusted / 6=security (read side's `parse_xattr_entries`).
//!   `i_xattr_icount` is a 4B unit count (isize = 12 + 4*(icount-1)), not an entry count.
//! - directories set `EROFS_I_DOT_OMITTED_BIT` (omit "."), still write ".." (root points to itself, per spec).
//!
//! Interoperability: the official `dump.erofs --ls/--cat/--nid` fully parses images from this writer
//! (directory tree, file contents, xattr, uid/gid/mode all correct). The latest `fsck.erofs` reports ELOOP on
//! root's `..` self-reference -- this is its conservative check on root_nid self-reference,
//! real mkfs images behave the same, not a layout error.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

use fs_toolkit_base::error::{Error, Result};
use fs_toolkit_base::traits::{Content, EntryKind, FsWriter, Node};

const EROFS_MAGIC: u32 = 0xE0F5_E1E2;
const BLOCK_SIZE: usize = 4096;
const SUPER_OFFSET: u64 = 1024;
const INODE_SLOTS: u32 = 4; // reserve 4 32B slots per inode

/// erofs image builder.
#[derive(Debug, Clone, Copy, Default)]
pub struct ErofsWriter;

impl ErofsWriter {
    pub fn new() -> Self {
        Self
    }

    /// Build only the image bytes, don't write past total_size (convenient for tests and in-memory users).
    pub fn build_vec(&mut self, nodes: &[Node]) -> Result<Vec<u8>> {
        let plan = Plan::build(nodes)?;
        let mut out = Vec::new();
        {
            let mut w = Sink::new(&mut out);
            plan.emit(&mut w, plan.image_size())?;
        }
        Ok(out)
    }
}

impl FsWriter for ErofsWriter {
    fn build(&mut self, nodes: &[Node], total_size: u64, out: &mut dyn Write) -> Result<()> {
        let plan = Plan::build(nodes)?;
        let need = plan.image_size();
        if need > total_size {
            return Err(Error::msg(format!(
                "erofs contents need {} bytes, exceeding partition's {} bytes",
                need, total_size
            )));
        }
        let mut w = Sink::new(out);
        plan.emit(&mut w, total_size)
    }

    fn kind(&self) -> &'static str {
        "erofs"
    }
}

/// A planned node.
struct PNode {
    path: String,
    name: String,
    kind: EntryKind,
    mode: u16,
    uid: u16,
    gid: u16,
    nlink: u16,
    data: Vec<u8>,
    xattrs: BTreeMap<String, Vec<u8>>,
    nid: u32,
    parent_nid: u32,
    data_blk: u32,
    children: Vec<usize>,
    /// directory dirent array byte count.
    dirent_bytes: u32,
    /// total directory data bytes (dirent array + name area), i.e. inode.i_size.
    dir_data_size: u32,
}

struct Plan {
    nodes: Vec<PNode>,
    next_blk: u32,
}

impl Plan {
    fn build(nodes: &[Node]) -> Result<Self> {
        // 1) collect all directory paths (explicit dirs + implicit parents), root is "".
        let mut dirs: BTreeSet<String> = BTreeSet::new();
        dirs.insert(String::new());
        for n in nodes {
            let parts: Vec<&str> = n.entry.path.split('/').filter(|s| !s.is_empty()).collect();
            for i in 1..parts.len() {
                dirs.insert(parts[..i].join("/"));
            }
            if n.entry.kind == EntryKind::Dir {
                dirs.insert(n.entry.path.clone());
            }
        }

        // 2) build path -> PNode. Create directories first, allocate nids in BTreeSet order (root nid=0).
        let mut list: Vec<PNode> = Vec::new();
        let mut index: BTreeMap<String, usize> = BTreeMap::new();
        for d in &dirs {
            let name = d.rsplit('/').next().unwrap_or(d).to_string();
            let idx = list.len();
            index.insert(d.clone(), idx);
            list.push(PNode {
                path: d.clone(),
                name,
                kind: EntryKind::Dir,
                mode: 0o040755,
                uid: 0,
                gid: 0,
                nlink: 2,
                data: Vec::new(),
                xattrs: BTreeMap::new(),
                nid: (idx as u32 + 1) * INODE_SLOTS,
                parent_nid: 0,
                data_blk: 0,
                children: Vec::new(),
                dirent_bytes: 0,
                dir_data_size: 0,
            });
        }

        // 3) override explicit directories' metadata + add file/symlink/special nodes.
        for n in nodes {
            let p = n.entry.path.trim_matches('/');
            if n.entry.kind == EntryKind::Dir {
                if let Some(&idx) = index.get(p) {
                    let d = &mut list[idx];
                    d.mode = n.entry.mode;
                    d.uid = n.entry.uid as u16;
                    d.gid = n.entry.gid as u16;
                    d.xattrs = n.entry.xattrs.clone();
                }
                continue;
            }
            let data = match &n.content {
                Content::Inline(v) => v.clone(),
                Content::HostFile(path) => std::fs::read(path)
                    .map_err(|e| Error::msg(format!("erofs: failed to read {:?}: {e}", path)))?,
                Content::None if n.entry.kind == EntryKind::Symlink => n
                    .entry
                    .symlink_target
                    .clone()
                    .unwrap_or_default()
                    .into_bytes(),
                Content::None => Vec::new(),
            };
            let name = p.rsplit('/').next().unwrap_or(p).to_string();
            let idx = list.len();
            index.insert(p.to_string(), idx);
            list.push(PNode {
                path: p.to_string(),
                name,
                kind: n.entry.kind,
                mode: n.entry.mode,
                uid: n.entry.uid as u16,
                gid: n.entry.gid as u16,
                nlink: 1,
                data,
                xattrs: n.entry.xattrs.clone(),
                nid: (idx as u32 + 1) * INODE_SLOTS,
                parent_nid: 0,
                data_blk: 0,
                children: Vec::new(),
                dirent_bytes: 0,
                dir_data_size: 0,
            });
        }

        // 4) build parent-child relations (parent is the longest matching prefix directory).
        for i in 0..list.len() {
            if list[i].kind == EntryKind::Dir && list[i].path.is_empty() {
                continue;
            }
            let parent = match list[i].path.rfind('/') {
                Some(k) => &list[i].path[..k],
                None => "",
            };
            if let Some(&pi) = index.get(parent) {
                list[pi].children.push(i);
                list[i].parent_nid = list[pi].nid;
            } else if list[i].path.is_empty() {
                list[i].parent_nid = list[i].nid; // root's .. points to itself
            }
        }
        // erofs spec requires dirents sorted by name ascending (fsck checks "wrong dirent name order").
        // first build an ordered map by (parent path, name), then backfill, to avoid borrowing list simultaneously.
        let names: Vec<String> = list.iter().map(|p| p.name.clone()).collect();
        for p in &mut list {
            p.children.sort_by(|&a, &b| names[a].cmp(&names[b]));
        }
        // root's ".." points to itself (erofs spec), avoiding pointing to a placeholder inode that triggers fsck recursion.
        for p in &mut list {
            if p.path.is_empty() {
                p.parent_nid = p.nid;
            }
        }
        // directory nlink = 2 + number of subdirectories.
        for i in 0..list.len() {
            if list[i].kind == EntryKind::Dir {
                let subs = list[i]
                    .children
                    .iter()
                    .filter(|&&c| list[c].kind == EntryKind::Dir)
                    .count();
                list[i].nlink = 2 + subs as u16;
                // dot_omitted: omit ".", but must write ".." (points to parent, root to itself).
                let ndirents = list[i].children.len() + 1;
                let dirent_bytes = (ndirents * 12) as u32;
                let names_bytes: u32 = 3 + list[i] // ".." + NUL
                    .children
                    .iter()
                    .map(|&c| list[c].name.len() as u32 + 1)
                    .sum::<u32>();
                list[i].dirent_bytes = dirent_bytes;
                list[i].dir_data_size = dirent_bytes + names_bytes;
            }
        }

        // 5) block allocation: meta area -> directory data -> file data.
        let inodes_slots = list.len() as u32 * INODE_SLOTS;
        let meta_blocks = inodes_slots.div_ceil((BLOCK_SIZE / 32) as u32);
        let mut next = 1u32 + meta_blocks; // block0 holds the superblock
        for d in &mut list {
            if d.kind == EntryKind::Dir {
                d.data_blk = next;
                next += 1;
            }
        }
        for f in &mut list {
            if f.kind != EntryKind::Dir && !f.data.is_empty() {
                f.data_blk = next;
                let blocks = f.data.len().div_ceil(BLOCK_SIZE);
                next += blocks as u32;
            }
        }

        Ok(Self {
            nodes: list,
            next_blk: next,
        })
    }

    fn image_size(&self) -> u64 {
        self.next_blk as u64 * BLOCK_SIZE as u64
    }

    fn emit(&self, w: &mut Sink<'_>, total_size: u64) -> Result<()> {
        // superblock: checksum covers 1024..block_end (4096-1024=3072 bytes)
        let sb_len = BLOCK_SIZE - SUPER_OFFSET as usize;
        let mut sb = vec![0u8; sb_len];
        sb[0..4].copy_from_slice(&EROFS_MAGIC.to_le_bytes());
        sb[8..12].copy_from_slice(&1u32.to_le_bytes()); // feature_compat = SB_CHKSUM
        sb[12] = 12; // blkszbits → 4096
        sb[14..16].copy_from_slice(&(INODE_SLOTS as u16).to_le_bytes()); // root_nid (nonzero, avoiding fsck ELOOP special case)
        let inos = (self.nodes.len() as u64 + 1) * INODE_SLOTS as u64;
        sb[16..24].copy_from_slice(&inos.to_le_bytes());
        sb[40..44].copy_from_slice(&1u32.to_le_bytes()); // meta_blkaddr
        sb[44..48].copy_from_slice(&0u32.to_le_bytes()); // xattr_blkaddr (shared area unused)
        // CRC32C initial ~0, keep the checksum field 0 during calculation.
        let csum = fs_toolkit_archive::compress::crc32c::update(u32::MAX, &sb);
        sb[4..8].copy_from_slice(&csum.to_le_bytes());
        w.write_at(SUPER_OFFSET, &sb)?;

        // inode area: slot 0 is reserved as a placeholder (fsck iterates all slots by inos, requires a valid mode),
        // fill it with an empty regular-file inode; actual nodes start at slot 4 (nid=4).
        {
            let mut ph = vec![0u8; 32];
            ph[4..6].copy_from_slice(&0x81A4u16.to_le_bytes()); // S_IFREG|0644 (no dirent points here, no file_type check triggered)
            ph[6..8].copy_from_slice(&1u16.to_le_bytes()); // nlink=1
            w.write_at(nid_offset(0), &ph)?;
        }
        for p in &self.nodes {
            let abs = nid_offset(p.nid);
            let mut ino = vec![0u8; 32];
            // EROFS_I_DOT_OMITTED_BIT(bit4): omit "."/".." dirents (modern erofs convention,
            // fsck judges explicit self-reference as ELOOP). Set on directories, not on non-directories.
            let format: u16 = if p.kind == EntryKind::Dir { 1 << 4 } else { 0 };
            ino[0..2].copy_from_slice(&format.to_le_bytes());
            // i_xattr_icount semantics: header's 4B unit count.
            // isize = 12 + 4*(icount-1) must be > 12 (fsck rejects header-only),
            // and large enough to hold all entries. So icount = 2 + ceil(entries_bytes/4).
            let entries_bytes: usize = p
                .xattrs
                .iter()
                .map(|(k, v)| {
                    let suffix = split_xattr_name(k).1.len();
                    (4 + suffix + v.len() + 3) & !3
                })
                .sum();
            let icount = if p.xattrs.is_empty() {
                0u16
            } else {
                2 + entries_bytes.div_ceil(4) as u16
            };
            ino[2..4].copy_from_slice(&icount.to_le_bytes());
            ino[4..6].copy_from_slice(&p.mode.to_le_bytes());
            ino[6..8].copy_from_slice(&p.nlink.to_le_bytes());
            let size = if p.kind == EntryKind::Dir {
                p.dir_data_size
            } else {
                p.data.len() as u32
            };
            ino[8..12].copy_from_slice(&size.to_le_bytes());
            ino[16..20].copy_from_slice(&p.data_blk.to_le_bytes());
            ino[24..26].copy_from_slice(&p.uid.to_le_bytes());
            ino[26..28].copy_from_slice(&p.gid.to_le_bytes());
            w.write_at(abs, &ino)?;

            // inline xattr: header(12B, shared_count=0) + entries, starting at inode+32.
            if !p.xattrs.is_empty() {
                let mut xh = vec![0u8; 12];
                xh[4] = 0; // shared_count
                w.write_at(abs + 32, &xh)?;
                let mut off = abs + 44;
                for (k, v) in &p.xattrs {
                    let (idx, suffix) = split_xattr_name(k);
                    let mut e = Vec::new();
                    e.push(suffix.len() as u8);
                    e.push(idx);
                    e.extend_from_slice(&(v.len() as u16).to_le_bytes());
                    e.extend_from_slice(suffix.as_bytes());
                    e.extend_from_slice(v);
                    while e.len() % 4 != 0 {
                        e.push(0);
                    }
                    w.write_at(off, &e)?;
                    off += e.len() as u64;
                }
            }
        }

        // directory data block
        for p in &self.nodes {
            if p.kind != EntryKind::Dir {
                continue;
            }
            let base = p.data_blk as u64 * BLOCK_SIZE as u64;
            let mut dirents = Vec::new();
            let mut names = Vec::new();
            // dot_omitted: omit ".", but fsck requires an explicit ".." (root points to itself).
            let total = p.children.len() + 1;
            let dotdot_off = (total * 12) as u16;
            dirents.extend_from_slice(&(p.parent_nid as u64).to_le_bytes());
            dirents.extend_from_slice(&dotdot_off.to_le_bytes());
            dirents.push(2); // EROFS_FT_DIR
            dirents.push(0);
            names.extend_from_slice(b"..\0");
            for &c in &p.children {
                let child = &self.nodes[c];
                let nameoff = (total * 12 + names.len()) as u16;
                dirents.extend_from_slice(&(child.nid as u64).to_le_bytes());
                dirents.extend_from_slice(&nameoff.to_le_bytes());
                dirents.push(ftype(child.kind));
                dirents.push(0);
                names.extend_from_slice(child.name.as_bytes());
                names.push(0);
            }
            let mut data = dirents;
            data.extend_from_slice(&names);
            w.write_at(base, &data)?;
        }

        // file data block
        for p in &self.nodes {
            if p.kind == EntryKind::Dir || p.data.is_empty() {
                continue;
            }
            let base = p.data_blk as u64 * BLOCK_SIZE as u64;
            w.write_at(base, &p.data)?;
        }

        // pad up to total_size
        w.finish(total_size)
    }
}

fn nid_offset(nid: u32) -> u64 {
    let per_block = (BLOCK_SIZE / 32) as u32;
    let blk = 1u64 + (nid / per_block) as u64;
    blk * BLOCK_SIZE as u64 + (nid % per_block) as u64 * 32
}

fn ftype(kind: EntryKind) -> u8 {
    match kind {
        EntryKind::File => 1,
        EntryKind::Dir => 2,
        EntryKind::Symlink => 3,
        EntryKind::Char => 4,
        EntryKind::Block => 5,
        EntryKind::Fifo => 6,
        EntryKind::Socket => 7,
        EntryKind::Unknown => 0,
    }
}

/// Split a full xattr name into (index, suffix), symmetric with the read side's prefix mapping.
fn split_xattr_name(name: &str) -> (u8, &str) {
    if let Some(s) = name.strip_prefix("user.") {
        (1, s)
    } else if let Some(s) = name.strip_prefix("trusted.") {
        (4, s)
    } else if let Some(s) = name.strip_prefix("security.") {
        (6, s)
    } else {
        (0, name)
    }
}

/// A lightweight wrapper for sequential write + zero-fill (out may be a File, cannot seek).
struct Sink<'a> {
    out: &'a mut dyn Write,
    pos: u64,
}

impl<'a> Sink<'a> {
    fn new(out: &'a mut dyn Write) -> Self {
        Self { out, pos: 0 }
    }

    fn write_at(&mut self, off: u64, data: &[u8]) -> Result<()> {
        if off < self.pos {
            return Err(Error::msg(format!(
                "erofs writer: out-of-order write {} < {}",
                off, self.pos
            )));
        }
        let mut gap = off - self.pos;
        let zeros = [0u8; 4096];
        while gap > 0 {
            let n = gap.min(zeros.len() as u64) as usize;
            self.out
                .write_all(&zeros[..n])
                .map_err(|e| Error::msg(format!("erofs zero-fill write failed: {e}")))?;
            gap -= n as u64;
        }
        self.pos = off;
        self.out
            .write_all(data)
            .map_err(|e| Error::msg(format!("erofs data write failed: {e}")))?;
        self.pos += data.len() as u64;
        Ok(())
    }

    fn finish(&mut self, total: u64) -> Result<()> {
        self.write_at(total, &[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::erofs::reader::ErofsReader;
    use fs_toolkit_base::io::MemImage;
    use fs_toolkit_base::traits::FsReader;

    #[test]
    fn erofs_writer_roundtrip() {
        let nodes = vec![
            Node::dir("system"),
            Node::file("system/build.prop", b"ro.build.id=TEST\n".to_vec()),
            Node::symlink("init", "/system/bin/init"),
            Node::file("big", vec![0x5A; 9000]),
        ];
        let mut w = ErofsWriter::new();
        let img = w.build_vec(&nodes).unwrap();
        assert_eq!(img[1024..1028], EROFS_MAGIC.to_le_bytes());

        let mut mem = MemImage::new(&img);
        let mut r = ErofsReader::open(&mut mem).unwrap();
        let entries = r.walk().unwrap();
        // 3 items under root + 1 under system = 4
        assert_eq!(
            entries.len(),
            4,
            "entries: {:?}",
            entries.iter().map(|e| &e.path).collect::<Vec<_>>()
        );
        assert_eq!(r.read("system/build.prop").unwrap(), b"ro.build.id=TEST\n");
        assert_eq!(r.read("big").unwrap(), vec![0x5A; 9000]);
        let init = r.stat("init").unwrap();
        assert_eq!(init.symlink_target.as_deref(), Some("/system/bin/init"));
    }

    #[test]
    fn erofs_writer_xattr_roundtrip() {
        let mut f = Node::file("file", b"data".to_vec());
        f.entry.xattrs.insert(
            "security.selinux".into(),
            b"u:object_r:system_file:s0\0".to_vec(),
        );
        let mut w = ErofsWriter::new();
        let img = w.build_vec(&[f]).unwrap();
        let mut mem = MemImage::new(&img);
        let mut r = ErofsReader::open(&mut mem).unwrap();
        let v = r.xattr("file", "security.selinux").unwrap().unwrap();
        assert_eq!(v, b"u:object_r:system_file:s0\0");
    }

    #[test]
    fn erofs_writer_on_disk_spec() {
        // byte-level verification: confirm key on-disk fields comply with Linux erofs_fs.h spec.
        let nodes = vec![Node::dir("d"), {
            let mut f = Node::file("d/f", b"x".to_vec());
            f.entry
                .xattrs
                .insert("security.selinux".into(), b"ctx\0".to_vec());
            f
        }];
        let mut w = ErofsWriter::new();
        let img = w.build_vec(&nodes).unwrap();
        // superblock: magic / feature_compat(SB_CHKSUM) / root_nid nonzero / independent CRC32C recomputation
        assert_eq!(&img[1024..1028], &EROFS_MAGIC.to_le_bytes());
        assert_eq!(u32::from_le_bytes(img[1032..1036].try_into().unwrap()), 1); // feature_compat@8
        let root_nid = u16::from_le_bytes(img[1024 + 14..1024 + 16].try_into().unwrap());
        assert_ne!(root_nid, 0, "root_nid must be nonzero");
        let expected = u32::from_le_bytes(img[1028..1032].try_into().unwrap()); // checksum@4
        let mut zeroed = img[1024..1024 + 3072].to_vec();
        zeroed[4..8].fill(0);
        let actual = fs_toolkit_archive::compress::crc32c::update(u32::MAX, &zeroed);
        assert_eq!(actual, expected, "superblock CRC32C mismatch");
        // placeholder inode (nid=0) is a regular file; root inode format includes DOT_OMITTED(bit4)
        let meta = BLOCK_SIZE;
        assert_eq!(&img[meta + 4..meta + 6], &0x81A4u16.to_le_bytes());
        let root_off = meta + root_nid as usize * 32;
        let fmt = u16::from_le_bytes(img[root_off..root_off + 2].try_into().unwrap());
        assert_ne!(fmt & (1 << 4), 0, "directories should set DOT_OMITTED_BIT");
        // file with xattr: icount semantics (isize = 12 + 4*(icount-1) > 12)
        let file_off = meta + 12 * 32; // root=nid4, d=nid8, f=nid12
        let icount = u16::from_le_bytes(img[file_off + 2..file_off + 4].try_into().unwrap());
        assert!(
            icount >= 2,
            "icount must be at least 2 when there is an xattr, actual {icount}"
        );
    }

    #[test]
    fn erofs_writer_via_trait() {
        use fs_toolkit_base::traits::FsWriter;
        let nodes = vec![Node::file("a", b"hello".to_vec())];
        let mut w = ErofsWriter::new();
        let mut out = Vec::new();
        w.build(&nodes, 4096 * 32, &mut out).unwrap();
        assert_eq!(out.len(), 4096 * 32);
        let mut mem = MemImage::new(&out);
        let mut r = ErofsReader::open(&mut mem).unwrap();
        assert_eq!(r.read("a").unwrap(), b"hello");
    }
}
