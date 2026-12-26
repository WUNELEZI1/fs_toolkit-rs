//! f2fs read-only parser (dual-copy checkpoint selection / NAT / node / inode / dentry).
//!
//! on-disk aligned with Linux f2fs_fs.h and the fastboot-rs minimal generator:
//! - superblock @ 1024，magic 0xF2F52010
//! - two checkpoints at cp_blkaddr (one segment apart), pick the one with the larger checkpoint_ver
//! - NAT: 455 entries per block, 9B each (version@0, ino@1, blkaddr@5): ino -> node block address
//! - node block: inode at the block start (i_mode@0, i_size@0x10, i_addr@0x168), footer at 0xFE8
//! - directory data block: dentry bitmap(27B) + entries(214x11B) + filenames(214x8B)
//!
//! zero-dependency, random access. The write side (in-place allocation/GC) is very complex; this reader provides stable read-only capability.

use std::collections::BTreeMap;

use fs_toolkit_base::error::{Error, Result};
use fs_toolkit_base::io::RandomRead;
use fs_toolkit_base::traits::{Entry, EntryKind, FsReader};

const F2FS_MAGIC: u32 = 0xF2F5_2010;
const SUPER_OFFSET: u64 = 1024;
const BLOCK_SIZE: u64 = 4096;
const BLOCKS_PER_SEG: u32 = 512;
const NAT_ENTRY_PER_BLOCK: u32 = 455;
const NAT_ENTRY_SIZE: usize = 9;

// superblock field offsets (relative to SB_OFFSET)
const SB_CP_BLKADDR: usize = 0x04C;
const SB_NAT_BLKADDR: usize = 0x054;
const SB_MAIN_BLKADDR: usize = 0x05C;
const SB_ROOT_INO: usize = 0x060;

// checkpoint
const CP_VERSION: usize = 0x000;

// inode fields
const INODE_I_MODE: usize = 0x000;
const INODE_I_UID: usize = 0x004;
const INODE_I_GID: usize = 0x008;
const INODE_I_SIZE: usize = 0x010;
const INODE_I_ADDR: usize = 0x168;
const INODE_I_NID: usize = 0xFD4;
const NODE_FOOTER: usize = 0xFE8;
const INODE_ADDRS: usize = 923; // DEF_ADDRS_PER_INODE
const NODE_ADDRS: usize = 1018; // ADDRS_PER_BLOCK / NIDS_PER_BLOCK

// dentry
const DENTRY_BITMAP: usize = 0x000;
const DENTRY_ENTRIES: usize = 0x01E;
const DENTRY_FILENAMES: usize = 0x950;
const DENTRY_SLOTS: usize = 214;
const DENTRY_ENTRY_SIZE: usize = 11;

#[derive(Debug, Clone)]
#[allow(dead_code)] // main_blkaddr reserved
struct Superblock {
    cp_blkaddr: u64,
    nat_blkaddr: u64,
    main_blkaddr: u64,
    root_ino: u32,
}

#[derive(Debug, Clone)]
#[allow(dead_code)] // block reserved
struct Inode {
    nid: u32,
    mode: u16,
    uid: u32,
    gid: u32,
    size: u64,
    addrs: Vec<u32>,
    i_nids: [u32; 5],
    block: u64,
}

/// f2fs read-only reader.
pub struct F2fsReader<'a> {
    io: &'a mut dyn RandomRead,
    sb: Superblock,
}

impl<'a> F2fsReader<'a> {
    pub fn open(io: &'a mut dyn RandomRead) -> Result<Self> {
        let sb = Self::read_super(io)?;
        Ok(Self { io, sb })
    }

    fn read_super(io: &mut dyn RandomRead) -> Result<Superblock> {
        let d = io.read_at(SUPER_OFFSET, 0x100)?;
        if d.len() < 0x64 {
            return Err(Error::msg("f2fs superblock short read"));
        }
        let magic = u32::from_le_bytes(d[0..4].try_into().unwrap());
        if magic != F2FS_MAGIC {
            return Err(Error::msg(format!("f2fs magic mismatch: 0x{magic:08X}")));
        }
        let cp = u32::from_le_bytes(d[SB_CP_BLKADDR..SB_CP_BLKADDR + 4].try_into().unwrap()) as u64;
        let nat =
            u32::from_le_bytes(d[SB_NAT_BLKADDR..SB_NAT_BLKADDR + 4].try_into().unwrap()) as u64;
        let main =
            u32::from_le_bytes(d[SB_MAIN_BLKADDR..SB_MAIN_BLKADDR + 4].try_into().unwrap()) as u64;
        let root = u32::from_le_bytes(d[SB_ROOT_INO..SB_ROOT_INO + 4].try_into().unwrap());
        Ok(Superblock {
            cp_blkaddr: cp,
            nat_blkaddr: nat,
            main_blkaddr: main,
            root_ino: root,
        })
    }

    fn read_block(&mut self, blk: u64) -> Result<Vec<u8>> {
        self.io.read_at(blk * BLOCK_SIZE, BLOCK_SIZE)
    }

    /// dual-copy checkpoint selection: cp_blkaddr and cp_blkaddr+512, pick the one with the larger version.
    #[allow(dead_code)] // reserved: needed by the write side's recovery; the read-only path doesn't change state
    fn active_checkpoint(&mut self) -> Result<Vec<u8>> {
        let a = self.read_block(self.sb.cp_blkaddr)?;
        let b = self.read_block(self.sb.cp_blkaddr + BLOCKS_PER_SEG as u64)?;
        let va = if a.len() >= 8 {
            u64::from_le_bytes(a[CP_VERSION..CP_VERSION + 8].try_into().unwrap())
        } else {
            0
        };
        let vb = if b.len() >= 8 {
            u64::from_le_bytes(b[CP_VERSION..CP_VERSION + 8].try_into().unwrap())
        } else {
            0
        };
        Ok(if vb > va { b } else { a })
    }

    /// NAT lookup: nid -> node physical block address.
    fn nat_lookup(&mut self, nid: u32) -> Result<u64> {
        let idx = nid as usize;
        let blk = self.sb.nat_blkaddr + (idx / NAT_ENTRY_PER_BLOCK as usize) as u64;
        let off = (idx % NAT_ENTRY_PER_BLOCK as usize) * NAT_ENTRY_SIZE;
        let d = self.read_block(blk)?;
        if off + NAT_ENTRY_SIZE > d.len() {
            return Err(Error::msg("NAT entry out of bounds"));
        }
        let ino = u32::from_le_bytes(d[off + 1..off + 5].try_into().unwrap());
        let blkaddr = u32::from_le_bytes(d[off + 5..off + 9].try_into().unwrap());
        // a NAT ino is the inode node's own nid; for indirect/direct nodes it's the owner inode's nid.
        // only reject empty entries, no strong ino==nid check (indirect nodes don't satisfy that equality).
        if ino == 0 {
            return Err(Error::msg(format!("nid {nid} NAT ino is empty")));
        }
        if blkaddr == 0 || blkaddr == u32::MAX {
            return Err(Error::msg(format!("nid {nid} has no valid block address")));
        }
        Ok(blkaddr as u64)
    }

    /// Read an inode (node block).
    fn read_inode(&mut self, nid: u32) -> Result<Inode> {
        let blk = self.nat_lookup(nid)?;
        let d = self.read_block(blk)?;
        if d.len() < BLOCK_SIZE as usize {
            return Err(Error::msg("node block short read"));
        }
        let mode = u16::from_le_bytes([d[INODE_I_MODE], d[INODE_I_MODE + 1]]);
        let uid = u32::from_le_bytes(d[INODE_I_UID..INODE_I_UID + 4].try_into().unwrap());
        let gid = u32::from_le_bytes(d[INODE_I_GID..INODE_I_GID + 4].try_into().unwrap());
        let size = u64::from_le_bytes(d[INODE_I_SIZE..INODE_I_SIZE + 8].try_into().unwrap());
        // i_addr direct block array: DEF_ADDRS_PER_INODE(923) entries starting at 0x168.
        let mut addrs = Vec::new();
        for i in 0..INODE_ADDRS {
            let off = INODE_I_ADDR + i * 4;
            let a = u32::from_le_bytes(d[off..off + 4].try_into().unwrap());
            if a == 0 || a == u32::MAX {
                break;
            }
            addrs.push(a);
        }
        // i_nid[0..5]：direct(2) / indirect(2) / double-indirect(1)。
        let mut i_nids = [0u32; 5];
        for (i, v) in i_nids.iter_mut().enumerate() {
            let off = INODE_I_NID + i * 4;
            *v = u32::from_le_bytes(d[off..off + 4].try_into().unwrap());
        }
        Ok(Inode {
            nid,
            mode,
            uid,
            gid,
            size,
            addrs,
            i_nids,
            block: blk,
        })
    }

    /// Read an indirect node block's addr/nid array (starting at the block start, footer at 0xFE8).
    fn read_node_addrs(&mut self, nid: u32) -> Result<Vec<u32>> {
        let blk = self.nat_lookup(nid)?;
        let d = self.read_block(blk)?;
        if d.len() < NODE_FOOTER {
            return Err(Error::msg("indirect node block short read"));
        }
        let mut out = Vec::with_capacity(NODE_ADDRS);
        for i in 0..NODE_ADDRS {
            let a = u32::from_le_bytes(d[i * 4..i * 4 + 4].try_into().unwrap());
            if a == 0 || a == u32::MAX {
                break;
            }
            out.push(a);
        }
        Ok(out)
    }

    /// Expand an inode's address tree into a data block sequence per f2fs rules, until need blocks are covered.
    /// 923 direct blocks -> i_nid[0..2] direct -> i_nid[2..4] indirect -> i_nid[4] double-indirect.
    fn collect_addrs(&mut self, inode: &Inode, need: usize) -> Result<Vec<u32>> {
        let mut out = inode.addrs.clone();
        if out.len() >= need {
            out.truncate(need);
            return Ok(out);
        }
        // direct node: each holds up to NODE_ADDRS data block addresses.
        for &nid in &inode.i_nids[0..2] {
            if nid == 0 || nid == u32::MAX || out.len() >= need {
                continue;
            }
            for a in self.read_node_addrs(nid)? {
                out.push(a);
                if out.len() >= need {
                    break;
                }
            }
        }
        // indirect node: each holds the nids of NODE_ADDRS direct nodes.
        if out.len() < need {
            for &nid in &inode.i_nids[2..4] {
                if nid == 0 || nid == u32::MAX || out.len() >= need {
                    continue;
                }
                for d_nid in self.read_node_addrs(nid)? {
                    for a in self.read_node_addrs(d_nid)? {
                        out.push(a);
                        if out.len() >= need {
                            break;
                        }
                    }
                    if out.len() >= need {
                        break;
                    }
                }
            }
        }
        // double-indirect node: holds the nids of NODE_ADDRS indirect nodes.
        if out.len() < need {
            let nid = inode.i_nids[4];
            if nid != 0 && nid != u32::MAX {
                for ind_nid in self.read_node_addrs(nid)? {
                    for d_nid in self.read_node_addrs(ind_nid)? {
                        for a in self.read_node_addrs(d_nid)? {
                            out.push(a);
                            if out.len() >= need {
                                break;
                            }
                        }
                        if out.len() >= need {
                            break;
                        }
                    }
                    if out.len() >= need {
                        break;
                    }
                }
            }
        }
        out.truncate(need);
        Ok(out)
    }

    fn is_dir(inode: &Inode) -> bool {
        inode.mode & 0xF000 == 0x4000
    }

    #[allow(dead_code)] // reserved: symlink path resolution
    fn is_symlink(inode: &Inode) -> bool {
        inode.mode & 0xF000 == 0xA000
    }

    /// Read inode data (by i_addr direct blocks, truncated to size).
    fn read_file_data(&mut self, inode: &Inode) -> Result<Vec<u8>> {
        if inode.size == 0 || Self::is_dir(inode) {
            // directory data is handled by read_dir_data
            if Self::is_dir(inode) {
                return self.read_dir_data(inode);
            }
            return Ok(Vec::new());
        }
        let need = (inode.size as usize).div_ceil(BLOCK_SIZE as usize);
        let addrs = self.collect_addrs(inode, need)?;
        let mut out = Vec::with_capacity(inode.size.min(1 << 20) as usize);
        for &blk in &addrs {
            let d = self.read_block(blk as u64)?;
            out.extend_from_slice(&d);
            if out.len() >= inode.size as usize {
                break;
            }
        }
        out.truncate(inode.size as usize);
        Ok(out)
    }

    fn read_dir_data(&mut self, inode: &Inode) -> Result<Vec<u8>> {
        let blk = inode
            .addrs
            .first()
            .copied()
            .ok_or_else(|| Error::msg("directory has no data block"))?;
        self.read_block(blk as u64)
    }

    fn parse_dentry(&mut self, data: &[u8], _inode: &Inode) -> Result<Vec<(Vec<u8>, u32, u8)>> {
        if data.len() < DENTRY_FILENAMES + DENTRY_SLOTS * 8 {
            return Err(Error::msg("directory data block too short"));
        }
        let bitmap = &data[DENTRY_BITMAP..DENTRY_BITMAP + 27];
        let mut out = Vec::new();
        let mut slot = 0usize;
        while slot < DENTRY_SLOTS {
            if bitmap[slot / 8] & (1 << (slot % 8)) == 0 {
                slot += 1;
                continue;
            }
            let eoff = DENTRY_ENTRIES + slot * DENTRY_ENTRY_SIZE;
            let ino = u32::from_le_bytes(data[eoff + 4..eoff + 8].try_into().unwrap());
            let name_len =
                u16::from_le_bytes(data[eoff + 8..eoff + 10].try_into().unwrap()) as usize;
            let ftype = data[eoff + 10];
            if name_len == 0 || name_len > 255 {
                slot += 1;
                continue;
            }
            let nslots = name_len.div_ceil(8);
            let noff = DENTRY_FILENAMES + slot * 8;
            if slot + nslots > DENTRY_SLOTS || noff + name_len > data.len() {
                slot += 1;
                continue;
            }
            // preserve raw bytes: in an fscrypt encrypted directory filenames are arbitrary binary.
            let name = data[noff..noff + name_len].to_vec();
            out.push((name, ino, ftype));
            // subsequent filename slots of a long filename belong to the same dentry, not parsed as independent entries.
            slot += nslots;
        }
        Ok(out)
    }

    fn entry_from_inode(&mut self, name: &str, path: &str, inode: &Inode) -> Result<Entry> {
        let kind = match inode.mode & 0xF000 {
            0x8000 => EntryKind::File,
            0x4000 => EntryKind::Dir,
            0xA000 => EntryKind::Symlink,
            0x6000 => EntryKind::Block,
            0x2000 => EntryKind::Char,
            0x1000 => EntryKind::Fifo,
            0xC000 => EntryKind::Socket,
            _ => EntryKind::Unknown,
        };
        let mut e = Entry::new(name, path, kind);
        e.mode = inode.mode;
        e.uid = inode.uid;
        e.gid = inode.gid;
        e.size = inode.size;
        e.inode = inode.nid as u64;
        e.xattrs = BTreeMap::new(); // f2fs xattrs need a separate xattr node, not parsed by this reader yet
        if kind == EntryKind::Symlink {
            let target = self.read_file_data(inode)?;
            e.symlink_target = Some(String::from_utf8_lossy(&target).into_owned());
        }
        Ok(e)
    }

    fn resolve_nid(&mut self, path: &str) -> Result<u32> {
        let mut current = self.sb.root_ino;
        for seg in path.split('/').filter(|s| !s.is_empty()) {
            let inode = self.read_inode(current)?;
            let data = self.read_dir_data(&inode)?;
            let entries = self.parse_dentry(&data, &inode)?;
            let found = entries
                .iter()
                .find(|(n, _, _)| n.as_slice() == seg.as_bytes())
                .ok_or_else(|| Error::msg(format!("f2fs path not found: {path} ({seg})")))?;
            current = found.1;
        }
        Ok(current)
    }

    fn list_inner(&mut self, path: &str) -> Result<Vec<Entry>> {
        let nid = self.resolve_nid(path)?;
        let inode = self.read_inode(nid)?;
        if !Self::is_dir(&inode) {
            return Err(Error::msg(format!("not a directory: {path}")));
        }
        let data = self.read_dir_data(&inode)?;
        let entries = self.parse_dentry(&data, &inode)?;
        let mut out = Vec::new();
        // skip "." and ".."
        for (raw, child_nid, _) in entries {
            if raw.as_slice() == b"." || raw.as_slice() == b".." {
                continue;
            }
            let name = String::from_utf8_lossy(&raw).into_owned();
            let child_path = if path.is_empty() || path == "/" {
                name.clone()
            } else {
                format!("{path}/{name}")
            };
            let child = self.read_inode(child_nid)?;
            let mut e = self.entry_from_inode(&name, &child_path, &child)?;
            e.name_raw = raw;
            out.push(e);
        }
        Ok(out)
    }

    fn walk_inner(&mut self, path: &str, out: &mut Vec<Entry>) -> Result<()> {
        for e in self.list_inner(path)? {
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

impl FsReader for F2fsReader<'_> {
    fn list(&mut self, path: &str) -> Result<Vec<Entry>> {
        self.list_inner(path)
    }
    fn walk(&mut self) -> Result<Vec<Entry>> {
        let mut out = Vec::new();
        self.walk_inner("", &mut out)?;
        Ok(out)
    }
    fn read(&mut self, path: &str) -> Result<Vec<u8>> {
        let nid = self.resolve_nid(path)?;
        let inode = self.read_inode(nid)?;
        if Self::is_dir(&inode) {
            return Err(Error::msg(format!("is a directory: {path}")));
        }
        self.read_file_data(&inode)
    }
    fn stat(&mut self, path: &str) -> Result<Entry> {
        let nid = self.resolve_nid(path)?;
        let inode = self.read_inode(nid)?;
        let name = path.rsplit('/').next().unwrap_or(path);
        self.entry_from_inode(name, path, &inode)
    }
    fn xattr(&mut self, _path: &str, _name: &str) -> Result<Option<Vec<u8>>> {
        // f2fs xattrs are stored in a separate xattr node (i_xattr_nid), not parsed by this reader yet, returns None
        Ok(None)
    }
    fn kind(&self) -> &'static str {
        "f2fs"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::f2fs::create_minimal_f2fs;
    use fs_toolkit_base::io::MemImage;

    #[test]
    fn f2fs_read_super_and_root() {
        // build a sample with the in-house generator: only the root directory (. and ..)
        let img = create_minimal_f2fs(128 * 1024 * 1024);
        let mut mem = MemImage::new(&img);
        let r = F2fsReader::open(&mut mem).expect("open f2fs");
        assert_eq!(r.sb.root_ino, 3);
        assert_eq!(r.sb.main_blkaddr, 4096);
    }

    #[test]
    fn f2fs_bad_magic() {
        let mut img = vec![0u8; 4096 * 2];
        img[1024..1028].copy_from_slice(&0x1234u32.to_le_bytes());
        let mut mem = MemImage::new(&img);
        assert!(F2fsReader::open(&mut mem).is_err());
    }
}
