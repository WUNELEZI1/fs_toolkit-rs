//! erofs read-only parser (common in newer AOSP Android system partitions).
//!
//! On-disk structures align with Linux `include/linux/erofs_fs.h`:
//! - superblock @ 0x400，magic=0xE0F5E1E2
//! - inodes indexed by nid, located in the meta_blkaddr area; compact=32B / extended=64B
//! - i_format: bit0=version(0 compact/1 extended), bit1..3=datalayout
//!   (0=plain, 1=compressed legacy, 2=inline, 3=compressed)
//! - directory entries erofs_dirent(12B) + name area (nameoff relative to the directory data start)
//! - xattr: inline in the inode header + shared xattr area; index 6 = security.*
//!
//! file contents: plain/inline fully supported; legacy compression (LZ4) decompressed per cluster;
//! modern compression (layout 3 / compact index) supports HEAD1/PLAIN + deflate/lz4,
//! single pcluster (including big_pcluster), verified against real mkfs.erofs -zdeflate images.
//! limitations: SHIFTED / INTERLACED pcluster compression and multi-device chunk maps report clear errors.
//! Zero-dependency, random access, no whole-image load.

use std::collections::BTreeMap;

use fs_toolkit_archive::compress::lz4;
use fs_toolkit_base::error::{Error, Result};
use fs_toolkit_base::io::RandomRead;
use fs_toolkit_base::traits::{Entry, EntryKind, FsReader};

/// erofs directory entry: (display name, raw name bytes, inode, file type)
type DirEntry = (String, Vec<u8>, u64, u8);

const EROFS_MAGIC: u32 = 0xE0F5_E1E2;
/// Z_EROFS_ADVISE_EXTENTS: extent metadata for COMPRESSED_FULL inodes.
const Z_EROFS_ADVISE_EXTENTS: u16 = 0x0001;
const Z_EROFS_EXTENT_PLEN_PARTIAL: u32 = 1 << 27;
const Z_EROFS_EXTENT_PLEN_MASK: u32 = (1 << 21) - 1;
const SUPER_OFFSET: u64 = 1024;

#[derive(Debug, Clone)]
#[allow(dead_code)] // inos/xattr_blkaddr reserved for the shared xattr area
struct Superblock {
    block_size: u64,
    blkszbits: u8,
    root_nid: u16,
    inos: u64,
    meta_blkaddr: u64,
    xattr_blkaddr: u64,
    feature_incompat: u32,
    /// bitmap of compression algorithms available to the superblock (Z_EROFS_COMPRESSION_*).
    available_compr_algs: u16,
    /// the packed inode holding fragment data (0 means no fragment feature).
    packed_nid: u64,
}

#[derive(Debug, Clone)]
#[allow(dead_code)] // nlink/raw reserved
struct Inode {
    nid: u64,
    mode: u16,
    size: u64,
    nlink: u16,
    uid: u32,
    gid: u32,
    version: u8, // 0 compact, 1 extended
    datalayout: u8,
    xattr_icount: u16,
    /// the i_u union for compact/extended (plain=blkaddr, compressed=compressed_blocks)
    iu: u32,
    /// full block count of a compressed inode: iu(low) | (i_nb.blocks_hi << 32).
    compressed_blocks: u64,
    raw: Vec<u8>,
}

/// decode result for a single lcn (multi-lcluster engine).
#[derive(Debug, Clone, Copy)]
struct LCluster {
    typ: u8,           // 0=PLAIN 1=HEAD1 2=NONHEAD 3=HEAD2
    clusterofs: usize, // data start within HEAD; NONHEAD is 1<<lclusterbits
    pblk: u32,         // physical block number of HEAD
    cblkcnt: u32,      // compressed block count parsed from CBLKCNT (0=unspecified)
}

/// fragment info: how data is stored.
#[derive(Debug, Clone, Copy)]
enum Fragment {
    /// no fragment, decompress normally.
    None,
    /// the whole file is stored in the packed inode; value is the offset within packed.
    Whole(u64),
    /// only the tail pcluster is in the packed inode; value is the offset within packed.
    Tail(u64),
}

/// erofs read-only reader.
pub struct ErofsReader<'a> {
    io: &'a mut dyn RandomRead,
    sb: Superblock,
    /// the full decompressed data of the packed inode (fragment files are sliced from here), loaded lazily.
    packed_cache: Option<Vec<u8>>,
}

impl<'a> ErofsReader<'a> {
    pub fn open(io: &'a mut dyn RandomRead) -> Result<Self> {
        let sb = Self::read_super(io)?;
        Ok(Self {
            io,
            sb,
            packed_cache: None,
        })
    }

    /// read inode data directly by nid (for debugging: export packed inodes and other pathless nodes).
    pub fn read_nid(&mut self, nid: u64) -> Result<Vec<u8>> {
        let inode = self.read_inode(nid)?;
        self.read_file_data(&inode)
    }

    fn read_super(io: &mut dyn RandomRead) -> Result<Superblock> {
        // first read the 128B header to get magic / feature_compat / blkszbits.
        let head = io.read_at(SUPER_OFFSET, 128)?;
        if head.len() < 0x56 {
            return Err(Error::msg("erofs superblock short read"));
        }
        let magic = u32::from_le_bytes(head[0..4].try_into().unwrap());
        if magic != EROFS_MAGIC {
            return Err(Error::msg(format!("erofs magic mismatch: 0x{magic:08X}")));
        }
        let blkszbits = head[12];
        if !(9..=20).contains(&blkszbits) {
            return Err(Error::msg(format!("erofs blkszbits invalid: {blkszbits}")));
        }
        let block_size = 1u64 << blkszbits;

        // feature_compat bit0 = SB_CHKSUM: CRC32C covers 1024..block_end (block_size-1024 bytes).
        let feature_compat = u32::from_le_bytes(head[8..12].try_into().unwrap());
        if feature_compat & 1 != 0 {
            let checksum_len = block_size - SUPER_OFFSET;
            let d = io.read_at(SUPER_OFFSET, checksum_len)?;
            let expected = u32::from_le_bytes(d[4..8].try_into().unwrap());
            let mut zeroed = d;
            zeroed[4..8].fill(0);
            let actual = fs_toolkit_archive::compress::crc32c::update(u32::MAX, &zeroed);
            if actual != expected {
                return Err(Error::msg(format!(
                    "erofs superblock checksum error (actual 0x{actual:08X}, expected 0x{expected:08X})"
                )));
            }
        }

        let root_nid = u16::from_le_bytes(head[14..16].try_into().unwrap());
        let inos = u64::from_le_bytes(head[16..24].try_into().unwrap());
        let meta_blkaddr = u32::from_le_bytes(head[40..44].try_into().unwrap()) as u64;
        let xattr_blkaddr = u32::from_le_bytes(head[44..48].try_into().unwrap()) as u64;
        let feature_incompat = u32::from_le_bytes(head[0x50..0x54].try_into().unwrap());
        let available_compr_algs = u16::from_le_bytes(head[0x54..0x56].try_into().unwrap());
        // packed_nid @ 0x60 (96): with the fragment feature, points to the packed inode holding fragment data.
        let packed_nid = u64::from_le_bytes(head[0x60..0x68].try_into().unwrap());
        Ok(Superblock {
            block_size,
            blkszbits,
            root_nid,
            inos,
            meta_blkaddr,
            xattr_blkaddr,
            feature_incompat,
            available_compr_algs,
            packed_nid,
        })
    }

    /// Locate an inode's physical offset by nid and read it.
    fn read_inode(&mut self, nid: u64) -> Result<Inode> {
        // compute as compact(32B) first; the version bit determines the actual size, but the inode start depends only on nid and inodes-per-block.
        // erofs: inodes are laid out in fixed slots, nid starts at 0; each block holds block_size/32 compact inodes.
        // an extended inode occupies 2 slots (64B), but its start is still aligned to slot*32.
        let slot_size = 32u64;
        let per_block = self.sb.block_size / slot_size;
        let blk = self.sb.meta_blkaddr + nid / per_block;
        let off = (nid % per_block) * slot_size;
        let abs = blk * self.sb.block_size + off;
        // read 32 bytes first to get i_format and determine the version.
        let head = self.io.read_at(abs, 32)?;
        if head.len() < 32 {
            return Err(Error::msg(format!("erofs inode {nid} short read")));
        }
        let format = u16::from_le_bytes([head[0], head[1]]);
        let version = (format & 1) as u8;
        let datalayout = ((format >> 1) & 0x7) as u8;
        let inode_size = if version == 1 { 64usize } else { 32usize };
        let raw = if inode_size == 64 {
            let mut r = head;
            r.extend_from_slice(&self.io.read_at(abs + 32, 32)?);
            r
        } else {
            head
        };

        let xattr_icount = u16::from_le_bytes(raw[2..4].try_into().unwrap());
        let mode = u16::from_le_bytes(raw[4..6].try_into().unwrap());
        let (size, uid, gid, iu) = if version == 0 {
            let size = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as u64;
            let iu = u32::from_le_bytes(raw[16..20].try_into().unwrap());
            let uid = u16::from_le_bytes(raw[24..26].try_into().unwrap()) as u32;
            let gid = u16::from_le_bytes(raw[26..28].try_into().unwrap()) as u32;
            (size, uid, gid, iu)
        } else {
            let size = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            let iu = u32::from_le_bytes(raw[16..20].try_into().unwrap());
            let uid = u32::from_le_bytes(raw[24..28].try_into().unwrap());
            let gid = u32::from_le_bytes(raw[28..32].try_into().unwrap());
            (size, uid, gid, iu)
        };
        // EROFS_I_NLINK_1_BIT(bit4): when set on a non-directory compact inode, nlink is implicitly 1,
        // and i_nb is interpreted as blocks_hi; when unset, i_nb is the actual nlink.
        let nlink_1_bit = format & (1 << 4) != 0;
        let nb = u16::from_le_bytes(raw[6..8].try_into().unwrap());
        let nlink = if version == 0 {
            if nlink_1_bit && mode & 0xF000 != 0x4000 {
                1
            } else {
                nb
            }
        } else {
            u32::from_le_bytes(raw[52..56].try_into().unwrap()) as u16
        };
        // compressed inode block count = iu(low) | (i_nb.blocks_hi << 32),
        // i_nb is blocks_hi only when i_format bit4 is set; otherwise the count is just iu.
        let compressed_blocks = if datalayout == 3 {
            if nlink_1_bit && version == 0 {
                iu as u64 | ((nb as u64) << 32)
            } else {
                iu as u64
            }
        } else {
            0
        };
        Ok(Inode {
            nid,
            mode,
            size,
            nlink,
            uid,
            gid,
            version,
            datalayout,
            xattr_icount,
            iu,
            compressed_blocks,
            raw,
        })
    }

    fn read_block(&mut self, blkaddr: u64) -> Result<Vec<u8>> {
        self.io
            .read_at(blkaddr * self.sb.block_size, self.sb.block_size)
    }

    /// Parse an inode's `z_erofs_map_header` (immediately after inode metadata, 8 bytes).
    ///
    /// - top bit of the header is 1 -> the whole file is in the packed inode, remaining 63 bits are the offset;
    /// - `h_advise` bit5 (FRAGMENT_PCLUSTER) -> only the tail pcluster is in the packed inode,
    ///   offset taken from `h_fragmentoff` (low 32 bits of header).
    fn fragment_info(&mut self, inode: &Inode) -> Result<Fragment> {
        let hdr_off = self.inode_abs_offset(inode)
            + self.inode_ondisk_size(inode) as u64
            + self.inline_xattr_bytes(inode) as u64;
        let raw = self.io.read_at(hdr_off, 8)?;
        if raw.len() != 8 {
            return Err(Error::msg("erofs map header short read"));
        }
        let v = u64::from_le_bytes(raw[..8].try_into().unwrap());
        if v >> 63 != 0 {
            return Ok(Fragment::Whole(v & !(1u64 << 63)));
        }
        let advise = u16::from_le_bytes([raw[4], raw[5]]);
        const FRAGMENT_PCLUSTER: u16 = 0x0020;
        if advise & FRAGMENT_PCLUSTER != 0 {
            // under compact index (layout3) fragmentoff is 32 bits;
            // under full index (layout1) the high 32 bits come from m.pblk, very rare on real devices, handled here as 32 bits.
            let frag_off = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as u64;
            return Ok(Fragment::Tail(frag_off));
        }
        Ok(Fragment::None)
    }

    /// the inode's absolute byte offset within the image.
    fn inode_abs_offset(&self, inode: &Inode) -> u64 {
        let per_block = self.sb.block_size / 32;
        let blk = self.sb.meta_blkaddr + inode.nid / per_block;
        blk * self.sb.block_size + (inode.nid % per_block) * 32
    }

    /// Slice fragment file contents from the decompressed packed inode data.
    fn read_fragment(&mut self, frag_off: u64, size: usize) -> Result<Vec<u8>> {
        let packed = self.packed_bytes()?;
        let start =
            usize::try_from(frag_off).map_err(|_| Error::msg("fragment offset overflow"))?;
        let end = start
            .checked_add(size)
            .ok_or_else(|| Error::msg("fragment range overflow"))?;
        if end > packed.len() {
            return Err(Error::msg(format!(
                "erofs fragment out of bounds: off={start} len={size} packed={}",
                packed.len()
            )));
        }
        Ok(packed[start..end].to_vec())
    }

    /// Lazily load the full data of the packed inode (it is a normal compressed/flat inode, no self-reference).
    fn packed_bytes(&mut self) -> Result<Vec<u8>> {
        if let Some(v) = &self.packed_cache {
            return Ok(v.clone());
        }
        if self.sb.packed_nid == 0 {
            return Err(Error::msg("erofs fragment: superblock has no packed_nid"));
        }
        let inode = self.read_inode(self.sb.packed_nid)?;
        let data = self.read_file_data(&inode)?;
        self.packed_cache = Some(data.clone());
        Ok(data)
    }

    /// Read a file's raw contents.
    fn read_file_data(&mut self, inode: &Inode) -> Result<Vec<u8>> {
        let size = inode.size as usize;
        // fragment: data is stored in the packed inode. Only compressed layouts (1/3) have a map header;
        // layout4's inode is immediately followed by a chunk index array, cannot be parsed as a map header.
        let mut frag_tail: Option<u64> = None;
        if inode.datalayout == 1 || inode.datalayout == 3 {
            match self.fragment_info(inode)? {
                Fragment::Whole(off) => return self.read_fragment(off, size),
                Fragment::Tail(off) => frag_tail = Some(off),
                Fragment::None => {}
            }
        }
        match inode.datalayout {
            0 => {
                // FLAT_PLAIN: i_u.blkaddr points to the data block start, nblocks consecutive blocks (uncompressed)
                let nblocks = size.div_ceil(self.sb.block_size as usize);
                let mut out = Vec::with_capacity(size);
                for b in 0..nblocks {
                    let blk = self.read_block(inode.iu as u64 + b as u64)?;
                    out.extend_from_slice(&blk);
                }
                out.truncate(size);
                Ok(out)
            }
            1 => {
                // COMPRESSED_FULL: modern full index (with map_header) uses a fixed-length index;
                // older VLE (no map_header) falls back to the decompressed index.
                if frag_tail.is_some() {
                    return Err(Error::msg(
                        "erofs fragment: tail fragment in full index not yet supported",
                    ));
                }
                if self.sb.feature_incompat & 0x1 != 0 {
                    let (advise, _, _) = self.z_map_header(inode)?;
                    if advise & Z_EROFS_ADVISE_EXTENTS != 0 {
                        self.read_compressed_extents(inode, size, advise)
                    } else {
                        self.read_compressed_full_index(inode, size)
                    }
                } else {
                    self.read_compressed_legacy(inode, size)
                }
            }
            2 => {
                // FLAT_INLINE (tailpacking): read the first nblocks-1 full blocks from i_u.blkaddr
                // consecutively; the sub-block tail is read from after the inode header (including inline xattr).
                // align with erofs-utils data.c: __erofs_map_blocks tailpacking branch:
                //   pos = (nblocks - 1) * block_size
                //   la < pos  -> pa = blkaddr*block_size + la (main data area)
                //   la >= pos → pa = inode_pos + inode_isize + xattr_isize + blkoff(la)
                // for a small file with nblocks=1 the main data area is 0, everything goes to the tail (old behavior).
                let bs = self.sb.block_size as usize;
                let nblocks = size.div_ceil(bs);
                let main_blocks = nblocks.saturating_sub(1);
                let main_bytes = main_blocks * bs;
                let mut out = Vec::with_capacity(size);
                for b in 0..main_blocks {
                    out.extend_from_slice(&self.read_block(inode.iu as u64 + b as u64)?);
                }
                let ino_off = {
                    let per_block = self.sb.block_size / 32;
                    let blk = self.sb.meta_blkaddr + inode.nid / per_block;
                    blk * self.sb.block_size + (inode.nid % per_block) * 32
                };
                let header_len = self.inode_ondisk_size(inode) + self.inline_xattr_bytes(inode);
                let tail_len = size - main_bytes.min(size);
                if tail_len > 0 {
                    let d = self
                        .io
                        .read_at(ino_off + header_len as u64, tail_len as u64)?;
                    out.extend_from_slice(&d);
                }
                out.truncate(size);
                Ok(out)
            }
            3 => self.read_compressed_modern(inode, size, frag_tail),
            4 => self.read_chunk_based(inode, size),
            _ => Err(Error::msg(format!(
                "erofs unknown datalayout {}",
                inode.datalayout
            ))),
        }
    }

    /// chunk-based layout (datalayout=4): the file is split into fixed-size chunks, each mapped to
    /// an independent physical block; blkaddr=0 means a sparse hole (all zeros).
    ///
    /// on-disk（Linux `erofs_fs.h`）：
    /// - `i_u.chunk_info.format`: low 5 bits are the chunkbits **increment** (chunkbits = blkszbits + value),
    ///   bit5 = INDEXES. With INDEXES each chunk uses an 8-byte index
    ///   (`startblk_hi/advise:u16, device_id:u16, blkaddr:u32`); without INDEXES it is a
    ///   compact 4-byte blkaddr array.
    /// - the index/array immediately follows the inode metadata (inode_isize + xattr_isize).
    fn read_chunk_based(&mut self, inode: &Inode, size: usize) -> Result<Vec<u8>> {
        const CHUNK_FORMAT_BLKBITS_MASK: u32 = 0x1F;
        const CHUNK_FORMAT_INDEXES: u32 = 0x20;

        let format = inode.iu & 0xFFFF;
        let blkszbits = self.sb.block_size.trailing_zeros();
        let chunkbits = blkszbits + (format & CHUNK_FORMAT_BLKBITS_MASK);
        if chunkbits > 30 {
            return Err(Error::msg(format!(
                "erofs chunk-based: invalid chunkbits {chunkbits}"
            )));
        }
        let chunk_size = 1usize << chunkbits;
        let nchunks = size.div_ceil(chunk_size);
        // with INDEXES -> 8-byte index; otherwise a 4-byte blkaddr array.
        let has_indexes = format & CHUNK_FORMAT_INDEXES != 0;
        let entry_size = if has_indexes { 8u64 } else { 4u64 };

        // array start = inode position + inode structure size + inline xattr
        let per_block = self.sb.block_size / 32;
        let ino_off = self.sb.meta_blkaddr * self.sb.block_size
            + (inode.nid / per_block) * self.sb.block_size
            + (inode.nid % per_block) * 32;
        let idx_off =
            ino_off + self.inode_ondisk_size(inode) as u64 + self.inline_xattr_bytes(inode) as u64;

        let mut out = Vec::with_capacity(size);
        for i in 0..nchunks {
            let raw = self
                .io
                .read_at(idx_off + (i as u64) * entry_size, entry_size)?;
            if raw.len() != entry_size as usize {
                return Err(Error::msg("erofs chunk index short read"));
            }
            let device_id = u16::from_le_bytes([raw[2], raw[3]]);
            let blkaddr = if has_indexes {
                u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]])
            } else {
                u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])
            };
            let take = chunk_size.min(size - i * chunk_size);
            if blkaddr == 0 {
                // sparse hole
                out.resize(out.len() + take, 0);
                continue;
            }
            if device_id != 0 {
                return Err(Error::msg(format!(
                    "erofs chunk-based: multi-device chunk (device_id={device_id}) not supported"
                )));
            }
            let pa = blkaddr as u64 * self.sb.block_size;
            let data = self.io.read_at(pa, take as u64)?;
            if data.len() != take {
                return Err(Error::msg("erofs chunk data short read"));
            }
            out.extend_from_slice(&data);
        }
        out.truncate(size);
        Ok(out)
    }

    fn inode_ondisk_size(&self, inode: &Inode) -> usize {
        if inode.version == 1 { 64 } else { 32 }
    }

    fn inline_xattr_bytes(&self, inode: &Inode) -> usize {
        // erofs_xattr_ibody_size = 12 + 4*(icount-1), 0 when icount=0.
        if inode.xattr_icount == 0 {
            0
        } else {
            12 + 4 * (inode.xattr_icount as usize - 1)
        }
    }

    // ---- modern compression (layout 3 / EROFS_INODE_COMPRESSED_*) ----
    //
    // on-disk: after the inode (skipping inline xattr) an 8-byte map_header:
    //   h_fragmentoff/extents_lo[0..4], h_advise[4..6], h_algorithmtype[6], h_clusterbits[7]
    // then the lcluster index. This implementation supports compact index (ADVISE without EXTENTS bit):
    //   4B-per-record compact encoding, decode_compactedbits(lobits, encodebits*i) yields
    //   (lo, type)：type 0=PLAIN, 1=HEAD1, 2=NONHEAD, 3=HEAD2。
    // the data of each HEAD lcluster at the physical block pointed to by pblk, after skipping trailing 0 padding
    // (z_erofs_fixup_insize), a raw deflate/lz4 stream.
    // limitations: single lcluster (file <= cluster size), no packed/fragment/interlaced;
    //   out-of-range reports a clear error, never silently giving wrong data.

    /// Parse a compressed file's map_header, returning (advise, lclusterbits, alg_index).
    fn z_map_header(&mut self, inode: &Inode) -> Result<(u16, u32, u8)> {
        let per_block = self.sb.block_size / 32;
        let ino_off = self.sb.meta_blkaddr * self.sb.block_size
            + (inode.nid / per_block) * self.sb.block_size
            + (inode.nid % per_block) * 32;
        let header_end =
            ino_off + self.inode_ondisk_size(inode) as u64 + self.inline_xattr_bytes(inode) as u64;
        let pos = (header_end + 7) & !7; // round_up(..., 8)
        let d = self.io.read_at(pos, 8)?;
        if d.len() < 8 {
            return Err(Error::msg("erofs map_header short read"));
        }
        let advise = u16::from_le_bytes([d[4], d[5]]);
        let alg_type = d[6];
        let clusterbits = d[7];
        // bit7 (packed inode) not supported
        if clusterbits & 0x80 != 0 {
            return Err(Error::msg("erofs layout3: packed inode not supported"));
        }
        let lclusterbits = self.sb.blkszbits as u32 + (clusterbits & 0xF) as u32;
        Ok((advise, lclusterbits, alg_type & 0xF))
    }

    // ---- generic multi-lcluster engine (aligned with kernel lib/zmap.c) ----
    //
    // an erofs compressed file consists of several logical clusters (lcn), each with logical length
    // 1<<lclusterbits. The index records each lcn's type:
    //   PLAIN(0)/HEAD1(1)/HEAD2(3): start of a new pcluster, with clusterofs and pblk;
    //   NONHEAD(2): belongs to a preceding HEAD's pcluster, delta[0] is the distance to the HEAD.
    // one pcluster after decompression covers several lcns (more for big pcluster).

    fn decode_compactedbits(lobits: u32, data: &[u8], pos: usize) -> (u32, u8) {
        // get_unaligned_le32(data + pos/8) >> (pos&7)
        let byte = pos / 8;
        let word = if byte + 4 <= data.len() {
            u32::from_le_bytes(data[byte..byte + 4].try_into().unwrap())
        } else {
            // pad with 0 when the tail is shorter than 4B (aligned with le32 unaligned read semantics)
            let mut b = [0u8; 4];
            for (i, &v) in data.get(byte..).unwrap_or(&[]).iter().enumerate().take(4) {
                b[i] = v;
            }
            u32::from_le_bytes(b)
        };
        let w = word >> (pos & 7);
        let lo = w & ((1u32 << lobits) - 1);
        let typ = ((w >> lobits) & 3) as u8;
        (lo, typ)
    }

    /// Load the lcn-th record of the compact index.
    fn load_compact_lcn(
        &mut self,
        inode: &Inode,
        advise: u16,
        lclusterbits: u32,
        lcn: usize,
    ) -> Result<LCluster> {
        const COMPACTED_2B: u16 = 0x1;
        const BIG_PCLUSTER_1: u16 = 0x2;
        const D0_CBLKCNT: u32 = 1 << 11;
        let totalidx = (inode.size as usize).div_ceil(1usize << lclusterbits);
        if lcn >= totalidx || lclusterbits > 14 {
            return Err(Error::msg(
                "erofs compact index: lcn out of bounds or lclusterbits too large",
            ));
        }
        let per_block = self.sb.block_size / 32;
        let ino_off = self.sb.meta_blkaddr * self.sb.block_size
            + (inode.nid / per_block) * self.sb.block_size
            + (inode.nid % per_block) * 32;
        let header_end =
            ino_off + self.inode_ondisk_size(inode) as u64 + self.inline_xattr_bytes(inode) as u64;
        let ebase = ((header_end + 7) & !7) + 8;
        let c4init = (((32 - ebase % 32) / 4) & 7) as usize;
        let c2b = if advise & COMPACTED_2B != 0 && c4init < totalidx {
            (totalidx - c4init) / 16 * 16
        } else {
            0
        };

        // locate pos / amortizedshift / effective lcn
        let mut pos = ebase as usize;
        let mut amortizedshift: u32 = 2;
        let mut lc = lcn;
        if lc >= c4init {
            pos += c4init * 4;
            lc -= c4init;
            if lc < c2b {
                amortizedshift = 1;
            } else {
                pos += c2b * 2;
                lc -= c2b;
            }
        }
        pos += lc * (1 << amortizedshift) as usize;

        let unit = 1u32 << amortizedshift;
        let vcnt: u32 = if unit == 4 && lclusterbits <= 14 {
            2
        } else if unit == 2 && lclusterbits <= 12 {
            16
        } else {
            return Err(Error::msg(
                "erofs compact index: amortizedshift/lclusterbits combo not supported",
            ));
        };
        let packsize = (vcnt << amortizedshift) as usize;
        let lobits = lclusterbits.max(12);
        // kernel: encodebits = (((vcnt << shift) - 4) * 8) >> ilog2(vcnt)
        // vcnt is a power of two, ilog2 = trailing_zeros
        let encodebits = (((vcnt << amortizedshift) - 4) * 8) >> vcnt.trailing_zeros();

        let packbase = pos & !(packsize - 1);
        let bytes = pos - packbase;
        let idx = (bytes >> amortizedshift) as i32;
        let raw = self.io.read_at(packbase as u64, packsize as u64)?;
        if raw.len() < packsize {
            return Err(Error::msg("erofs compact index short read"));
        }
        let dec = |j: i32| -> (u32, u8) {
            Self::decode_compactedbits(lobits, &raw, (encodebits as i32 * j) as usize)
        };
        let (lo, typ) = dec(idx);

        if typ == 2 {
            // NONHEAD: extract CBLKCNT (the first NONHEAD's lo carries the big-pcluster compressed block count)
            let cblkcnt = if lo & D0_CBLKCNT != 0 {
                if advise & BIG_PCLUSTER_1 == 0 {
                    return Err(Error::msg(
                        "erofs compact index: CBLKCNT but not a big pcluster",
                    ));
                }
                lo & !D0_CBLKCNT
            } else {
                0
            };
            Ok(LCluster {
                typ,
                clusterofs: 1usize << lclusterbits,
                pblk: 0,
                cblkcnt,
            })
        } else {
            // HEAD: get pblk from the trailing le32 + backtracking nblk (kernel i is signed)
            let mut nblk: i32 = if advise & BIG_PCLUSTER_1 != 0 { 0 } else { 1 };
            let mut j = idx;
            while j > 0 {
                j -= 1;
                let (l, t) = dec(j);
                if t == 2 {
                    if advise & BIG_PCLUSTER_1 != 0 {
                        if l & D0_CBLKCNT != 0 {
                            j -= 1;
                            nblk += (l & !D0_CBLKCNT) as i32;
                            continue;
                        }
                        if l <= 1 {
                            return Err(Error::msg(
                                "erofs compact index: invalid big pcluster delta",
                            ));
                        }
                        j -= (l - 2) as i32;
                        continue;
                    } else {
                        j -= l as i32;
                    }
                }
                if j >= 0 {
                    nblk += 1;
                }
            }
            let pblk = u32::from_le_bytes(raw[packsize - 4..packsize].try_into().unwrap())
                .wrapping_add(nblk as u32);
            Ok(LCluster {
                typ,
                clusterofs: lo as usize,
                pblk,
                cblkcnt: 0,
            })
        }
    }

    /// Decompress a single compressed cluster: read compressed_blocks blocks from pblk, skip padding, decompress by algorithm.
    fn z_decompress_cluster(&mut self, pblk: u32, blocks: u64, alg: u8) -> Result<Vec<u8>> {
        let n = blocks.max(1) as usize;
        let mut input = Vec::with_capacity(n * self.sb.block_size as usize);
        for i in 0..n {
            input.extend_from_slice(&self.read_block(pblk as u64 + i as u64)?);
        }
        let mut margin = 0;
        while margin < input.len() && input[margin] == 0 {
            margin += 1;
        }
        let src = &input[margin..];
        match alg {
            // Z_EROFS_COMPRESSION_DEFLATE = 2
            2 => fs_toolkit_archive::compress::deflate::inflate(src),
            // Z_EROFS_COMPRESSION_LZ4 = 0: legacy block format
            0 => lz4::decompress(src, 0),
            // Z_EROFS_COMPRESSION_ZSTD = 3: zstd frame (including COMPRESSED block)
            3 => fs_toolkit_archive::compress::zstd::decompress(src),
            _ => Err(Error::msg(format!(
                "erofs layout3: compression algorithm {alg} not yet supported (supported: deflate=2/lz4=0/zstd=3)"
            ))),
        }
    }

    /// Modern compressed file read: generic multi-pcluster engine (COMPRESSED_COMPACT).
    ///
    /// Traverse HEAD by HEAD: decompress each pcluster, scan lcn by lcn to locate the next HEAD to determine
    /// the covered logical range, concatenate all ranges. Supports single and multi-pcluster large files.
    fn read_compressed_modern(
        &mut self,
        inode: &Inode,
        size: usize,
        frag_tail: Option<u64>,
    ) -> Result<Vec<u8>> {
        let (advise, lclusterbits, alg_idx) = self.z_map_header(inode)?;
        // algorithm id: without compr_cfgs h_algorithmtype is directly Z_EROFS_COMPRESSION_*;
        // with compr_cfgs it is a ccfg index, inferred here from available_compr_algs for single-algorithm images.
        let alg = if self.sb.feature_incompat & 0x4 == 0 {
            alg_idx
        } else if self.sb.available_compr_algs.count_ones() == 1 {
            self.sb.available_compr_algs.trailing_zeros() as u8
        } else {
            return Err(Error::msg(
                "erofs layout3: multi-algorithm compr_cfgs not yet supported",
            ));
        };
        let totalidx = size.div_ceil(1usize << lclusterbits);
        const BIG_PCLUSTER_1: u16 = 0x2;
        const HEAD1: u8 = 1;
        const NONHEAD: u8 = 2;

        let mut out = Vec::with_capacity(size);
        let mut lcn = 0usize;
        while lcn < totalidx {
            let cur = self.load_compact_lcn(inode, advise, lclusterbits, lcn)?;
            if cur.typ == NONHEAD {
                return Err(Error::msg("erofs compact index: orphan NONHEAD lcn"));
            }
            let map_la = (lcn << lclusterbits) + cur.clusterofs;

            // compressedblks: HEAD1 non-big -> 1; otherwise from the next lcn's CBLKCNT
            let mut comp_blks = if cur.typ == HEAD1 && advise & BIG_PCLUSTER_1 == 0 {
                1u64
            } else {
                inode.compressed_blocks.max(1)
            };
            if lcn + 1 < totalidx {
                let nx = self.load_compact_lcn(inode, advise, lclusterbits, lcn + 1)?;
                if nx.typ == NONHEAD && nx.cblkcnt > 0 {
                    comp_blks = nx.cblkcnt as u64;
                }
            }

            // covered logical length: scan lcn by lcn to the next HEAD or EOF.
            // (the kernel jumps using NONHEAD's delta1, but across compact-pack boundaries delta1
            //   only reaches the end of the pack; scanning lcn by lcn is more robust, lcn count is finite, cost acceptable.)
            let mut next = lcn + 1;
            let mut covered_end = size;
            while next < totalidx {
                if (next << lclusterbits) >= size {
                    break;
                }
                let nx = self.load_compact_lcn(inode, advise, lclusterbits, next)?;
                if nx.typ != NONHEAD {
                    covered_end = (next << lclusterbits) + nx.clusterofs;
                    break;
                }
                next += 1;
            }
            let covered = covered_end.saturating_sub(map_la);
            if covered == 0 {
                break;
            }

            // tail pcluster packing: the last HEAD's (whose range extends to EOF) data is not in
            // this pcluster, but at the fragmentoff of the packed inode, length = that extent's logical length.
            // tail extent = the one covering to EOF (kernel FINDTAIL's tailextent_headlcn),
            // independent of whether next exceeds totalidx.
            let is_tail = covered_end >= size;
            if let Some(fo) = frag_tail {
                if is_tail {
                    let packed = self.packed_bytes()?;
                    let start =
                        usize::try_from(fo).map_err(|_| Error::msg("fragment offset overflow"))?;
                    let end = start
                        .checked_add(covered)
                        .ok_or_else(|| Error::msg("fragment range overflow"))?;
                    if end > packed.len() {
                        return Err(Error::msg(format!(
                            "erofs tail fragment out of bounds: off={start} len={covered} packed={}",
                            packed.len()
                        )));
                    }
                    out.extend_from_slice(&packed[start..end]);
                    lcn = next;
                    continue;
                }
            }

            if cur.typ == 0 {
                // PLAIN HEAD: uncompressed data, copied physically. Two cases for the start (kernel zmap.c):
                // - SHIFTED (no INTERLACED flag): physical starts at pblk*block_size,
                //   logical written at map_la (cofs within the block);
                // - INTERLACED: physical starts at pblk*block_size + clusterofs (data interleaved
                //   with other pclusters within the block).
                let bs = self.sb.block_size;
                const ADVISE_INTERLACED: u16 = 0x0010;
                let shift = if advise & ADVISE_INTERLACED != 0 {
                    cur.clusterofs as u64
                } else {
                    0
                };
                let mut pos = cur.pblk as u64 * bs + shift;
                let mut remaining = covered;
                while remaining > 0 {
                    let blk = pos / bs;
                    let off = (pos % bs) as usize;
                    let block = self.read_block(blk)?;
                    let n = (bs as usize - off).min(remaining);
                    out.extend_from_slice(&block[off..off + n]);
                    pos += n as u64;
                    remaining -= n;
                }
            } else {
                // decompress output decomp[0] corresponds to map_la (kernel map.m_la = (lcn<<bits)|clusterofs,
                // decompress output is the data there); clusterofs is only used to compute map_la/covered_end,
                // it must not be used to slice decomp a second time.
                let decomp = self.z_decompress_cluster(cur.pblk, comp_blks, alg)?;
                let take = covered.min(decomp.len());
                out.extend_from_slice(&decomp[..take]);
            }

            lcn = next;
        }
        out.truncate(size);
        Ok(out)
    }

    /// COMPRESSED_FULL modern full index read (erofs feature COMPRESSION bit set).
    ///
    /// The index is a fixed-length 8B `z_erofs_lcluster_index`, start =
    /// `round_up(inode_end, 8) + 8(map_header) + 8`, i.e. +8 after the map_header.
    /// Decode one extent into the corresponding logical cluster range of `out`.
    #[allow(clippy::too_many_arguments)]
    fn emit_extent(
        &mut self,
        out: &mut [u8],
        lcluster_size: usize,
        lstart: u64,
        pstart: u64,
        plen: u32,
        alg: u8,
        partial: bool,
    ) -> Result<()> {
        let ls = lstart as usize;
        if ls >= out.len() {
            return Ok(());
        }
        let lend = (ls + lcluster_size).min(out.len());
        let count = lend - ls;
        let nblocks = (plen as usize).div_ceil(self.sb.block_size as usize);
        if partial || alg > 3 {
            let blk = self.read_block(pstart)?;
            let take = count.min(blk.len());
            out[ls..ls + take].copy_from_slice(&blk[..take]);
            return Ok(());
        }
        let dec = self.z_decompress_cluster(pstart as u32, nblocks as u64, alg)?;
        let take = count.min(dec.len());
        out[ls..ls + take].copy_from_slice(&dec[..take]);
        Ok(())
    }

    /// HEAD record: di_advise(type), di_clusterofs, di_u.blkaddr;
    /// the first NONHEAD following it, if d0 carries CBLKCNT(bit11), its low 11 bits are the pcluster's compressed block count.
    /// With a single pcluster (HEAD1 + NONHEAD chain), one decompression of HEAD's pblk covers the whole file.
    /// COMPRESSED_FULL with Z_EROFS_ADVISE_EXTENTS: extent metadata after the map header.
    /// Mirrors kernel `z_erofs_map_blocks_ext()` (erofs_fs.h / zmap.c).
    fn read_compressed_extents(
        &mut self,
        inode: &Inode,
        size: usize,
        advise: u16,
    ) -> Result<Vec<u8>> {
        const EROFS_NULL_ADDR: u64 = u64::MAX;
        let recsz = 4usize << (((advise >> 1) & 3) as usize);
        let per_block = self.sb.block_size / 32;
        let ino_off = self.sb.meta_blkaddr * self.sb.block_size
            + (inode.nid / per_block) * self.sb.block_size
            + (inode.nid % per_block) * 32;
        let header_end =
            ino_off + self.inode_ondisk_size(inode) as u64 + self.inline_xattr_bytes(inode) as u64;
        let map_end = (header_end + 7) & !7;
        let h = self.io.read_at(map_end, 8)?;
        if h.len() < 8 {
            return Err(Error::msg("erofs extent: map header short read"));
        }
        if h[7] & 0x80 != 0 {
            return Err(Error::msg("erofs extent: packed inode not supported"));
        }
        let extents = u32::from_le_bytes([h[0], h[1], h[2], h[3]]) as u64
            | ((u16::from_le_bytes([h[6], h[7]]) as u64) << 32);
        let lclusterbits = self.sb.blkszbits as u32 + (h[7] & 0xF) as u32;
        let lcluster_size = 1usize << lclusterbits;
        let mut pos = (map_end + 8 + recsz as u64 - 1) & !(recsz as u64 - 1);
        let mut out = vec![0u8; size];

        let decode = |raw: &[u8], compressed: bool| -> Result<(u64, u64, u32, u8, bool)> {
            let plen_raw = u32::from_le_bytes(raw[0..4].try_into().unwrap());
            let plen = plen_raw & Z_EROFS_EXTENT_PLEN_MASK;
            let partial = plen_raw & Z_EROFS_EXTENT_PLEN_PARTIAL != 0;
            let fmt = plen_raw >> 28;
            if fmt == 0 {
                return Err(Error::msg(
                    "erofs extent: SHIFTED/INTERLACED pcluster not supported",
                ));
            }
            let alg = (fmt - 1) as u8;
            if alg > 3 {
                return Err(Error::msg(format!("erofs extent: unknown algorithm {alg}")));
            }
            let pstart = if raw.len() >= 8 {
                let lo = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as u64;
                if raw.len() >= 12 {
                    let hi = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as u64;
                    lo | (hi << 32)
                } else {
                    lo
                }
            } else {
                0
            };
            let lstart = if compressed && raw.len() >= 16 {
                let lo = u32::from_le_bytes(raw[12..16].try_into().unwrap()) as u64;
                if raw.len() >= 20 {
                    let hi = u32::from_le_bytes(raw[16..20].try_into().unwrap()) as u64;
                    lo | (hi << 32)
                } else {
                    lo
                }
            } else {
                0
            };
            Ok((lstart, pstart, plen, alg, partial))
        };

        if recsz <= 8 {
            let mut pa = EROFS_NULL_ADDR;
            if recsz <= 4 {
                let d = self.io.read_at(pos, 8)?;
                if d.len() < 8 {
                    return Err(Error::msg("erofs extent: first pa short read"));
                }
                pa = u64::from_le_bytes(d[..8].try_into().unwrap());
                pos += 8;
            }
            let n = size.div_ceil(lcluster_size).max(1);
            for i in 0..n {
                let raw = self.io.read_at(pos, recsz as u64)?;
                if raw.len() < recsz {
                    return Err(Error::msg("erofs extent: index short read"));
                }
                pos += recsz as u64;
                let (_, pstart, plen, alg, partial) = decode(&raw, false)?;
                let actual_pa = if pa != EROFS_NULL_ADDR {
                    let v = pa;
                    pa += (plen & Z_EROFS_EXTENT_PLEN_MASK) as u64;
                    v
                } else {
                    pstart
                };
                self.emit_extent(
                    &mut out,
                    lcluster_size,
                    (i * lcluster_size) as u64,
                    actual_pa,
                    plen,
                    alg,
                    partial,
                )?;
            }
        } else {
            for _ in 0..extents {
                let raw = self.io.read_at(pos, recsz as u64)?;
                if raw.len() < recsz {
                    return Err(Error::msg("erofs extent: record short read"));
                }
                pos += recsz as u64;
                let (lstart, pstart, plen, alg, partial) = decode(&raw, true)?;
                self.emit_extent(&mut out, lcluster_size, lstart, pstart, plen, alg, partial)?;
                if lstart as usize >= size {
                    break;
                }
            }
        }
        Ok(out)
    }

    fn read_compressed_full_index(&mut self, inode: &Inode, size: usize) -> Result<Vec<u8>> {
        let (_advise, lclusterbits, alg_idx) = self.z_map_header(inode)?;
        if lclusterbits > 14 {
            return Err(Error::msg(format!(
                "erofs full index: lclusterbits {lclusterbits} too large"
            )));
        }
        // algorithm id: without compr_cfgs (feature bit2) directly Z_EROFS_COMPRESSION_*;
        // with compr_cfgs and a single algorithm, inferred from available_compr_algs.
        let alg = if self.sb.feature_incompat & 0x4 == 0 {
            alg_idx
        } else if self.sb.available_compr_algs.count_ones() == 1 {
            self.sb.available_compr_algs.trailing_zeros() as u8
        } else {
            return Err(Error::msg(
                "erofs full index: multi-algorithm compr_cfgs not yet supported",
            ));
        };

        // map_header position (same as z_map_header), full index = +8(map_header)+8
        let per_block = self.sb.block_size / 32;
        let ino_off = self.sb.meta_blkaddr * self.sb.block_size
            + (inode.nid / per_block) * self.sb.block_size
            + (inode.nid % per_block) * 32;
        let header_end =
            ino_off + self.inode_ondisk_size(inode) as u64 + self.inline_xattr_bytes(inode) as u64;
        let map_pos = (header_end + 7) & !7;
        let idx_base = map_pos + 8 + 8;
        let totalidx = size.div_ceil(1usize << lclusterbits).max(1);

        // lcn0：HEAD
        let d0 = self.io.read_at(idx_base, 8)?;
        if d0.len() < 8 {
            return Err(Error::msg("erofs full index short read"));
        }
        let advise0 = u16::from_le_bytes([d0[0], d0[1]]);
        let typ0 = advise0 & 0x3;
        let clusterofs = u16::from_le_bytes([d0[2], d0[3]]) as usize;
        let u0 = u32::from_le_bytes([d0[4], d0[5], d0[6], d0[7]]);
        const PLAIN: u16 = 0;
        const HEAD1: u16 = 1;
        const HEAD2: u16 = 3;
        const NONHEAD: u16 = 2;
        const D0_CBLKCNT: u32 = 1 << 11;
        if typ0 != HEAD1 && typ0 != HEAD2 && typ0 != PLAIN {
            return Err(Error::msg(format!(
                "erofs full index: first lcluster type={typ0} (not HEAD/PLAIN)"
            )));
        }
        let pblk = u0;

        // compressedblks: read from the following NONHEAD's CBLKCNT; otherwise fall back to the inode block count.
        let mut compressed_blks = inode.compressed_blocks.max(1);
        if totalidx > 1 {
            let d1 = self.io.read_at(idx_base + 8, 8)?;
            if d1.len() >= 8 {
                let adv1 = u16::from_le_bytes([d1[0], d1[1]]);
                let lo1 = u16::from_le_bytes([d1[4], d1[5]]) as u32;
                if adv1 & 0x3 == NONHEAD && lo1 & D0_CBLKCNT != 0 {
                    compressed_blks = (lo1 & !D0_CBLKCNT) as u64;
                }
            }
        }

        if typ0 == PLAIN {
            // PLAIN HEAD: data uncompressed, nblocks consecutive blocks from pblk
            let nblocks = size.div_ceil(self.sb.block_size as usize);
            let mut out = Vec::with_capacity(size);
            for b in 0..nblocks {
                out.extend_from_slice(&self.read_block(pblk as u64 + b as u64)?);
            }
            let start = clusterofs.min(out.len());
            return Ok(out[start..].to_vec());
        }

        let decomp = self.z_decompress_cluster(pblk, compressed_blks, alg)?;
        if clusterofs > decomp.len() {
            return Err(Error::msg("erofs full index: clusterofs out of bounds"));
        }
        let mut out = decomp[clusterofs..].to_vec();
        out.truncate(size);
        Ok(out)
    }

    /// legacy VLE compression: compressed_blocks compressed blocks, with a decompressed index table.
    fn read_compressed_legacy(&mut self, inode: &Inode, size: usize) -> Result<Vec<u8>> {
        let comp_blocks = inode.iu as usize; // i_u.compressed_blocks
        // the index table immediately follows inode + inline xattr
        let per_block = self.sb.block_size / 32;
        let ino_off = self.sb.meta_blkaddr * self.sb.block_size
            + (inode.nid / per_block) * self.sb.block_size
            + (inode.nid % per_block) * 32;
        let idx_off =
            ino_off + self.inode_ondisk_size(inode) as u64 + self.inline_xattr_bytes(inode) as u64;
        let idx_bytes = comp_blocks * 8;
        let idx_data = self.io.read_at(idx_off, idx_bytes as u64)?;
        let mut out = Vec::with_capacity(size);

        for c in 0..comp_blocks {
            let e = &idx_data[c * 8..c * 8 + 8];
            let advise = u16::from_le_bytes([e[0], e[1]]);
            let ctype = advise & 0x3;
            let clusterofs = u16::from_le_bytes([e[2], e[3]]) as usize;
            if ctype == 0 {
                // literal cluster: blkaddr points directly to an uncompressed block
                let blkaddr = u32::from_le_bytes([e[4], e[5], e[6], e[7]]) as u64;
                let d = self.read_block(blkaddr)?;
                let start = if c == 0 { clusterofs } else { 0 };
                out.extend_from_slice(&d[start..]);
            } else {
                // compressed cluster: blkaddr points to compressed data; lz4 decompress
                let blkaddr = u32::from_le_bytes([e[4], e[5], e[6], e[7]]) as u64;
                let compressed = self.read_block(blkaddr)?;
                let decomp = lz4::decompress(&compressed, 0)?;
                let start = if c == 0 { clusterofs } else { 0 };
                out.extend_from_slice(&decomp[start..]);
            }
        }
        out.truncate(size);
        Ok(out)
    }

    /// Read an inode's xattr (inline).
    ///
    /// i_xattr_icount is a count of 4-byte units, not entries:
    /// xattr_isize = 12 + 4*(icount-1)（header 12B + (icount-1)*4）。
    /// entries start after the header, traversed by each e_name_len + e_value_size (4B aligned),
    /// until xattr_isize is exhausted.
    fn read_xattrs(&mut self, inode: &Inode) -> Result<BTreeMap<String, Vec<u8>>> {
        let mut out = BTreeMap::new();
        if inode.xattr_icount == 0 {
            return Ok(out);
        }
        let icount = inode.xattr_icount as usize;
        let isize = 12 + 4 * (icount - 1); // erofs_xattr_ibody_size
        if isize <= 12 {
            return Ok(out); // header-only, no entries
        }
        let per_block = self.sb.block_size / 32;
        let ino_off = self.sb.meta_blkaddr * self.sb.block_size
            + (inode.nid / per_block) * self.sb.block_size
            + (inode.nid % per_block) * 32;
        let inode_bytes = self.inode_ondisk_size(inode);
        let xhdr_off = ino_off + inode_bytes as u64;
        let xhdr = self.io.read_at(xhdr_off, 12)?;
        let shared_count = if xhdr.len() > 4 { xhdr[4] as usize } else { 0 };
        // entry area start = header(12) + shared_count*4
        let entries_off = xhdr_off + 12 + (shared_count * 4) as u64;
        let entry_bytes = isize - 12 - shared_count * 4;
        let data = self.io.read_at(entries_off, entry_bytes as u64)?;
        self.parse_xattr_entries(&data, &mut out)?;
        Ok(out)
    }

    fn parse_xattr_entries(&self, data: &[u8], out: &mut BTreeMap<String, Vec<u8>>) -> Result<()> {
        let mut pos = 0usize;
        while pos + 4 <= data.len() {
            let name_len = data[pos] as usize;
            let index = data[pos + 1];
            let value_size =
                u16::from_le_bytes(data[pos + 2..pos + 4].try_into().unwrap()) as usize;
            let name_start = pos + 4;
            let val_start = name_start + name_len;
            let end = val_start + value_size;
            if end > data.len() {
                break;
            }
            let suffix = String::from_utf8_lossy(&data[name_start..val_start]).into_owned();
            let name = match index {
                1 => format!("user.{suffix}"),
                4 => format!("trusted.{suffix}"),
                6 => format!("security.{suffix}"),
                _ => suffix,
            };
            out.insert(name, data[val_start..end].to_vec());
            pos = (end + 3) & !3; // 4B alignment
        }
        Ok(())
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
        let xattrs = self.read_xattrs(inode)?;
        let mut e = Entry::new(name, path, kind);
        e.mode = inode.mode;
        e.uid = inode.uid;
        e.gid = inode.gid;
        e.size = inode.size;
        e.inode = inode.nid;
        e.xattrs = xattrs;
        if kind == EntryKind::Symlink {
            let target = self.read_file_data(inode)?;
            e.symlink_target = Some(String::from_utf8_lossy(&target).into_owned());
        }
        Ok(e)
    }

    /// Directory data: a dirent array (i_size bytes) + the name area after it. Read the whole block to cover nameoff.
    fn read_dir_data(&mut self, inode: &Inode) -> Result<Vec<u8>> {
        if inode.datalayout == 2 {
            // inline directory: data immediately follows inode + inline xattr, i_u is INVALID_ADDR.
            let per_block = self.sb.block_size / 32;
            let ino_off = self.sb.meta_blkaddr * self.sb.block_size
                + (inode.nid / per_block) * self.sb.block_size
                + (inode.nid % per_block) * 32;
            let header_len = self.inode_ondisk_size(inode) + self.inline_xattr_bytes(inode);
            return self.io.read_at(ino_off + header_len as u64, inode.size);
        }
        let blk = inode.iu as u64;
        self.read_block(blk)
    }

    fn parse_dirents(&mut self, data: &[u8], _dir_size: usize) -> Result<Vec<DirEntry>> {
        // erofs spec: the dirent array is immediately followed by the name area, the first dirent's nameoff is the name area start,
        // which also equals the dirent array byte count (each dirent 12B). i_size covers dirent+name area,
        // so i_size cannot be used as the dirent boundary (would misparse the name area).
        let first_nameoff = if data.len() >= 10 {
            u16::from_le_bytes(data[8..10].try_into().unwrap()) as usize
        } else {
            0
        };
        let dirent_bytes =
            if first_nameoff >= 12 && first_nameoff % 12 == 0 && first_nameoff <= data.len() {
                first_nameoff
            } else {
                // compatibility with the old layout (fall back to whole-block scan when nameoff doesn't point to the name area start)
                data.len().min(4096)
            };
        let mut out = Vec::new();
        let nentries = dirent_bytes.min(data.len()) / 12;
        // erofs names are not NUL-separated: each name length = next dirent's nameoff - current nameoff,
        // the last name extends to the end of directory data. (plain layout may also have NULs, but the difference method is general.)
        for e in 0..nentries {
            let pos = e * 12;
            let nid = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
            let nameoff = u16::from_le_bytes(data[pos + 8..pos + 10].try_into().unwrap()) as usize;
            let ftype = data[pos + 10];
            if nameoff >= data.len() {
                break;
            }
            let name_end = if e + 1 < nentries {
                let next = u16::from_le_bytes(
                    data[(e + 1) * 12 + 8..(e + 1) * 12 + 10]
                        .try_into()
                        .unwrap(),
                ) as usize;
                if next > nameoff && next <= data.len() {
                    next
                } else {
                    data.len()
                }
            } else {
                data.len()
            };
            let mut nlen = name_end - nameoff;
            // strip trailing NUL when a plain layout's name area has NUL padding.
            while nlen > 0 && data[nameoff + nlen - 1] == 0 {
                nlen -= 1;
            }
            // preserve raw bytes (in fscrypt scenarios names are binary).
            let raw = data[nameoff..nameoff + nlen].to_vec();
            let name = String::from_utf8_lossy(&raw).into_owned();
            // "." / ".." are directory links, not exposed as children, to avoid walk recursion self-reference.
            if name != "." && name != ".." {
                out.push((name, raw, nid, ftype));
            }
        }
        Ok(out)
    }

    fn resolve_nid(&mut self, path: &str) -> Result<u64> {
        let mut current = self.sb.root_nid as u64;
        for seg in path.split('/').filter(|s| !s.is_empty()) {
            let inode = self.read_inode(current)?;
            let data = self.read_dir_data(&inode)?;
            let entries = self.parse_dirents(&data, inode.size as usize)?;
            let found = entries
                .iter()
                .find(|(n, _, _, _)| n == seg)
                .ok_or_else(|| Error::msg(format!("erofs path not found: {path} ({seg})")))?;
            current = found.2;
        }
        Ok(current)
    }

    fn list_inner(&mut self, path: &str) -> Result<Vec<Entry>> {
        let nid = self.resolve_nid(path)?;
        let inode = self.read_inode(nid)?;
        if inode.mode & 0xF000 != 0x4000 {
            return Err(Error::msg(format!("not a directory: {path}")));
        }
        let data = self.read_dir_data(&inode)?;
        let entries = self.parse_dirents(&data, inode.size as usize)?;
        let mut out = Vec::new();
        for (name, raw, child_nid, _) in entries {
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

impl FsReader for ErofsReader<'_> {
    fn list(&mut self, path: &str) -> Result<Vec<Entry>> {
        self.list_inner(path)
    }
    fn walk(&mut self) -> Result<Vec<Entry>> {
        let mut out = Vec::new();
        self.walk_inner("", &mut out)?;
        Ok(out)
    }
    fn read(&mut self, path: &str) -> Result<Vec<u8>> {
        let mut cur = path.to_string();
        for _ in 0..8 {
            let nid = self.resolve_nid(&cur)?;
            let inode = self.read_inode(nid)?;
            let mode = inode.mode & 0xF000;
            if mode == 0x4000 {
                return Err(Error::msg(format!("is a directory: {cur}")));
            }
            if mode != 0xA000 {
                return self.read_file_data(&inode);
            }
            // Symlink: resolve target relative to the link's parent directory.
            let target = String::from_utf8(self.read_file_data(&inode)?)
                .map_err(|_| Error::msg("erofs symlink target is not UTF-8"))?;
            cur = if target.starts_with('/') {
                target.trim_start_matches('/').to_string()
            } else {
                let parent = cur.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                if parent.is_empty() {
                    target
                } else {
                    format!("{parent}/{target}")
                }
            };
        }
        Err(Error::msg(format!("erofs symlink loop: {path}")))
    }
    fn stat(&mut self, path: &str) -> Result<Entry> {
        let nid = self.resolve_nid(path)?;
        let inode = self.read_inode(nid)?;
        let name = path.rsplit('/').next().unwrap_or(path);
        self.entry_from_inode(name, path, &inode)
    }
    fn xattr(&mut self, path: &str, name: &str) -> Result<Option<Vec<u8>>> {
        let nid = self.resolve_nid(path)?;
        let inode = self.read_inode(nid)?;
        Ok(self.read_xattrs(&inode)?.get(name).cloned())
    }
    fn kind(&self) -> &'static str {
        "erofs"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fs_toolkit_base::io::MemImage;

    fn sample_erofs() -> Vec<u8> {
        let bs = 4096usize;
        let mut img = vec![0u8; bs * 16];
        // superblock @1024
        img[1024..1028].copy_from_slice(&EROFS_MAGIC.to_le_bytes());
        img[1024 + 12] = 12; // blkszbits → 4096
        img[1024 + 14..1024 + 16].copy_from_slice(&0u16.to_le_bytes()); // root_nid=0
        img[1024 + 16..1024 + 24].copy_from_slice(&2u64.to_le_bytes()); // inos=2
        img[1024 + 40..1024 + 44].copy_from_slice(&1u32.to_le_bytes()); // meta_blkaddr=1
        // root inode (nid=0) @ block1: compact, dir
        let base = bs;
        img[base..base + 2].copy_from_slice(&0u16.to_le_bytes()); // format: compact, plain
        img[base + 4..base + 6].copy_from_slice(&0x4000u16.to_le_bytes()); // dir mode
        img[base + 8..base + 12].copy_from_slice(&12u32.to_le_bytes()); // i_size=12 (1 dirent=12B; name area not counted)
        // i_u @16: raw_blkaddr = 2 (directory data is in block2)
        img[base + 16..base + 20].copy_from_slice(&2u32.to_le_bytes());
        // directory data @ block2: one dirent pointing to nid=1, nameoff=12
        let db = bs * 2;
        img[db..db + 8].copy_from_slice(&1u64.to_le_bytes()); // nid=1
        img[db + 8..db + 10].copy_from_slice(&12u16.to_le_bytes()); // nameoff=12
        img[db + 10] = 1; // file_type=reg
        img[db + 12..db + 18].copy_from_slice(b"a.txt\0");
        // inode nid=1 @ block1 offset 32: compact, regular file, inline data
        let ib = bs + 32;
        let format = 2u16 << 1; // datalayout=2 inline, version=0
        img[ib..ib + 2].copy_from_slice(&format.to_le_bytes());
        img[ib + 4..ib + 6].copy_from_slice(&0x8000u16.to_le_bytes()); // reg
        img[ib + 8..ib + 12].copy_from_slice(&5u32.to_le_bytes()); // size=5
        // inline data immediately follows inode(32B), xattr_icount=0 -> offset ib+32
        img[ib + 32..ib + 37].copy_from_slice(b"HELLO");
        img
    }

    #[test]
    fn erofs_parse_list_and_read() {
        let img = sample_erofs();
        let mut mem = MemImage::new(&img);
        let mut r = ErofsReader::open(&mut mem).expect("open erofs");
        let root = r.list("").expect("list root");
        assert_eq!(root.len(), 1);
        assert_eq!(root[0].name, "a.txt");
        assert_eq!(root[0].kind, EntryKind::File);
        let data = r.read("a.txt").expect("read a.txt");
        assert_eq!(data, b"HELLO");
    }

    #[test]
    fn erofs_bad_magic() {
        let mut img = vec![0u8; 4096 * 2];
        img[1024..1028].copy_from_slice(&0x1234u32.to_le_bytes());
        let mut mem = MemImage::new(&img);
        assert!(ErofsReader::open(&mut mem).is_err());
    }

    /// Synthetic COMPRESSED_FULL + Z_EROFS_ADVISE_EXTENTS image (recsz=16, deflate).
    #[test]
    fn erofs_extent_metadata_read() {
        let bs = 4096usize;
        let mut img = vec![0u8; bs * 6];
        // superblock @1024
        img[1024..1028].copy_from_slice(&EROFS_MAGIC.to_le_bytes());
        img[1024 + 12] = 12; // blkszbits
        img[1024 + 14..1024 + 16].copy_from_slice(&0u16.to_le_bytes()); // root_nid=0
        img[1024 + 16..1024 + 24].copy_from_slice(&2u64.to_le_bytes()); // inos=2
        img[1024 + 40..1024 + 44].copy_from_slice(&1u32.to_le_bytes()); // meta_blkaddr=1
        img[1024 + 0x50..1024 + 0x54].copy_from_slice(&0x1u32.to_le_bytes()); // feature_incompat bit0
        img[1024 + 0x54..1024 + 0x56].copy_from_slice(&(1u16 << 2).to_le_bytes()); // available_compr_algs=deflate
        // root inode @ block1: plain dir
        let base = bs;
        img[base..base + 2].copy_from_slice(&0u16.to_le_bytes());
        img[base + 4..base + 6].copy_from_slice(&0x4000u16.to_le_bytes());
        img[base + 8..base + 12].copy_from_slice(&12u32.to_le_bytes());
        img[base + 16..base + 20].copy_from_slice(&2u32.to_le_bytes());
        // dirent @ block2
        let db = bs * 2;
        img[db..db + 8].copy_from_slice(&1u64.to_le_bytes());
        img[db + 8..db + 10].copy_from_slice(&12u16.to_le_bytes());
        img[db + 10] = 1;
        img[db + 12..db + 18].copy_from_slice(b"a.txt\0");
        // inode nid=1 @ block1+32: version=1 (extended 64B), datalayout=1 (COMPRESSED_FULL)
        let ib = bs + 32;
        img[ib..ib + 2].copy_from_slice(&3u16.to_le_bytes());
        img[ib + 4..ib + 6].copy_from_slice(&0x8000u16.to_le_bytes());
        img[ib + 8..ib + 12].copy_from_slice(&5u32.to_le_bytes()); // size=5
        // map_header @ align8(ib+64)
        let mh = (ib + 64 + 7) & !7;
        img[mh..mh + 4].copy_from_slice(&1u32.to_le_bytes()); // h_extents_lo = 1
        let advise = Z_EROFS_ADVISE_EXTENTS | (2 << 1); // EXTENTS + recsz=16
        img[mh + 4..mh + 6].copy_from_slice(&advise.to_le_bytes());
        img[mh + 7] = 0; // lclusterbits = blkszbits
        // extent record @ align16(mh+8), recsz=16
        let ep = (mh + 8 + 15) & !15;
        let plen = (3u32 << 28) | 4096; // fmt=3 -> alg=2 (deflate), plen=4096
        img[ep..ep + 4].copy_from_slice(&plen.to_le_bytes());
        img[ep + 4..ep + 8].copy_from_slice(&3u32.to_le_bytes()); // pstart_lo = block 3
        // physical block 3: raw deflate of "HELLO"
        let comp = fs_toolkit_archive::compress::deflate::deflate_compress(b"HELLO");
        img[bs * 3..bs * 3 + comp.len()].copy_from_slice(&comp);

        let mut mem = MemImage::new(&img);
        let mut r = ErofsReader::open(&mut mem).expect("open erofs extent image");
        assert_eq!(r.read("a.txt").unwrap(), b"HELLO");
    }
}
