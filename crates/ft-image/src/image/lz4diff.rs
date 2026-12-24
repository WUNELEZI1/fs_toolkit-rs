//! AOSP LZ4DIFF patch reader and applier (InstallOperation::LZ4DIFF_BSDIFF / LZ4DIFF_PUFFDIFF).
//!
//! Patch layout: `"LZ4DIFF"` (8B) + version (u32 BE = 1) + protobuf header size (u32 BE)
//! + Lz4diffHeader protobuf + inner BSDIFF/PUFFDIFF patch.
//!
//! The lz4diff works on compressed partitions: it decompresses source blocks according to
//! `src_info`, applies the inner binary diff to obtain the new decompressed partition, then
//! re-compresses blocks according to `dst_info`. Blocks carrying `sha256_hash` or
//! `postfix_bspatch` require byte-exact liblz4 HC output and are explicitly rejected rather
//! than silently producing a partition whose hash no longer matches.

use ft_core::error::{Error, Result};

const MAGIC: &[u8; 7] = b"LZ4DIFF";
const VERSION: u32 = 1;
/// AOSP kBlockSize used for zero-padding margin.
const BLOCK_SIZE: usize = 4096;

#[derive(Debug, Default, Clone)]
struct BlockInfo {
    uncompressed_offset: u64,
    uncompressed_length: u64,
    compressed_length: u64,
    sha256_hash: Vec<u8>,
    postfix_bspatch: Vec<u8>,
}

impl BlockInfo {
    fn is_compressed(&self) -> bool {
        self.compressed_length < self.uncompressed_length
    }
}

#[derive(Debug, Default, Clone)]
struct CompressionInfo {
    algo_type: u32,
    algo_level: u32,
    blocks: Vec<BlockInfo>,
    zero_padding_enabled: bool,
}

struct Pb<'a> {
    d: &'a [u8],
    p: usize,
}

impl<'a> Pb<'a> {
    fn new(d: &'a [u8]) -> Self {
        Self { d, p: 0 }
    }
    fn done(&self) -> bool {
        self.p == self.d.len()
    }
    fn varint(&mut self) -> Result<u64> {
        let mut v = 0u64;
        let mut sh = 0u32;
        loop {
            let b = *self
                .d
                .get(self.p)
                .ok_or_else(|| Error::msg("lz4diff: protobuf truncated"))?;
            self.p += 1;
            if sh >= 64 {
                return Err(Error::msg("lz4diff: protobuf varint overflow"));
            }
            v |= ((b & 0x7F) as u64) << sh;
            if b < 0x80 {
                return Ok(v);
            }
            sh += 7;
        }
    }
    fn field(&mut self) -> Result<(u32, u32)> {
        let tag = self.varint()?;
        Ok(((tag >> 3) as u32, (tag & 7) as u32))
    }
    fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.varint()? as usize;
        let end = self
            .p
            .checked_add(n)
            .ok_or_else(|| Error::msg("lz4diff: protobuf length overflow"))?;
        let s = self
            .d
            .get(self.p..end)
            .ok_or_else(|| Error::msg("lz4diff: protobuf field truncated"))?;
        self.p = end;
        Ok(s)
    }
    fn skip(&mut self, wire: u32) -> Result<()> {
        match wire {
            0 => {
                self.varint()?;
            }
            1 => {
                self.p = self
                    .p
                    .checked_add(8)
                    .ok_or_else(|| Error::msg("lz4diff: protobuf overflow"))?;
            }
            2 => {
                self.bytes()?;
            }
            5 => {
                self.p = self
                    .p
                    .checked_add(4)
                    .ok_or_else(|| Error::msg("lz4diff: protobuf overflow"))?;
            }
            w => return Err(Error::msg(format!("lz4diff: unsupported wire type {w}"))),
        }
        if self.p > self.d.len() {
            return Err(Error::msg("lz4diff: protobuf truncated"));
        }
        Ok(())
    }
}

fn parse_algo(data: &[u8]) -> Result<(u32, u32)> {
    let mut p = Pb::new(data);
    let mut ty = 0;
    let mut level = 0;
    while !p.done() {
        let (num, wire) = p.field()?;
        match (num, wire) {
            (1, 0) => ty = p.varint()? as u32,
            (2, 0) => level = p.varint()? as u32,
            (_, w) => p.skip(w)?,
        }
    }
    Ok((ty, level))
}

fn parse_block_info(data: &[u8]) -> Result<BlockInfo> {
    let mut p = Pb::new(data);
    let mut b = BlockInfo::default();
    while !p.done() {
        let (num, wire) = p.field()?;
        match (num, wire) {
            (1, 0) => b.uncompressed_offset = p.varint()?,
            (2, 0) => b.uncompressed_length = p.varint()?,
            (3, 0) => b.compressed_length = p.varint()?,
            (4, 2) => b.sha256_hash = p.bytes()?.to_vec(),
            (5, 2) => b.postfix_bspatch = p.bytes()?.to_vec(),
            (_, w) => p.skip(w)?,
        }
    }
    Ok(b)
}

fn parse_compression_info(data: &[u8]) -> Result<CompressionInfo> {
    let mut p = Pb::new(data);
    let mut info = CompressionInfo::default();
    while !p.done() {
        let (num, wire) = p.field()?;
        match (num, wire) {
            (1, 2) => {
                let (ty, level) = parse_algo(p.bytes()?)?;
                info.algo_type = ty;
                info.algo_level = level;
            }
            (2, 2) => info.blocks.push(parse_block_info(p.bytes()?)?),
            (3, 0) => info.zero_padding_enabled = p.varint()? != 0,
            (_, w) => p.skip(w)?,
        }
    }
    Ok(info)
}

struct Lz4diffHeader {
    src_info: CompressionInfo,
    dst_info: CompressionInfo,
    inner_type: u32,
}

fn parse_header(data: &[u8]) -> Result<Lz4diffHeader> {
    let mut p = Pb::new(data);
    let mut src_info = CompressionInfo::default();
    let mut dst_info = CompressionInfo::default();
    let mut inner_type = 0;
    while !p.done() {
        let (num, wire) = p.field()?;
        match (num, wire) {
            (1, 2) => src_info = parse_compression_info(p.bytes()?)?,
            (2, 2) => dst_info = parse_compression_info(p.bytes()?)?,
            (3, 0) => inner_type = p.varint()? as u32,
            (_, w) => p.skip(w)?,
        }
    }
    Ok(Lz4diffHeader {
        src_info,
        dst_info,
        inner_type,
    })
}

fn validate_blocks(info: &CompressionInfo) -> Result<(u64, u64)> {
    let mut off = 0u64;
    let mut comp = 0u64;
    for b in &info.blocks {
        if b.uncompressed_offset != off {
            return Err(Error::msg("lz4diff: unsorted or gapped block_info"));
        }
        off = off
            .checked_add(b.uncompressed_length)
            .ok_or_else(|| Error::msg("lz4diff: uncompressed length overflow"))?;
        comp = comp
            .checked_add(b.compressed_length)
            .ok_or_else(|| Error::msg("lz4diff: compressed length overflow"))?;
        if b.sha256_hash.is_empty() && !b.postfix_bspatch.is_empty() {
            return Err(Error::msg("lz4diff: postfix patch without sha256 hash"));
        }
    }
    Ok((off, comp))
}

fn decompress_blob(data: &[u8], info: &CompressionInfo) -> Result<Vec<u8>> {
    let (uncomp, comp) = validate_blocks(info)?;
    if data.len() < comp as usize {
        return Err(Error::msg("lz4diff: source shorter than block table"));
    }
    let mut out = Vec::with_capacity(uncomp as usize);
    let mut cp = 0usize;
    for b in &info.blocks {
        let clen = b.compressed_length as usize;
        let ulen = b.uncompressed_length as usize;
        let mut cluster = &data[cp..cp + clen];
        cp += clen;
        if !b.is_compressed() {
            out.extend_from_slice(cluster);
            continue;
        }
        if info.zero_padding_enabled {
            let mut margin = 0;
            while margin < BLOCK_SIZE.min(cluster.len()) && cluster[margin] == 0 {
                margin += 1;
            }
            cluster = &cluster[margin..];
        }
        let decoded = ft_archive::compress::lz4::decompress(cluster, ulen)?;
        out.extend_from_slice(&decoded);
    }
    Ok(out)
}

fn compress_blob(data: &[u8], info: &CompressionInfo) -> Result<Vec<u8>> {
    let (uncomp, comp) = validate_blocks(info)?;
    if data.len() != uncomp as usize {
        return Err(Error::msg("lz4diff: decompressed target size mismatch"));
    }
    if info.algo_type > 2 {
        return Err(Error::msg(format!(
            "lz4diff: unsupported compression algo {}",
            info.algo_type
        )));
    }
    let mut out = Vec::with_capacity(comp as usize + BLOCK_SIZE);
    for b in &info.blocks {
        let off = b.uncompressed_offset as usize;
        let ulen = b.uncompressed_length as usize;
        let clen = b.compressed_length as usize;
        let block = &data[off..off + ulen];
        if !b.is_compressed() {
            if clen != ulen {
                return Err(Error::msg("lz4diff: uncompressed block length mismatch"));
            }
            out.extend_from_slice(block);
            continue;
        }
        if !b.sha256_hash.is_empty() || !b.postfix_bspatch.is_empty() {
            return Err(Error::msg(
                "lz4diff: block requires byte-exact liblz4 HC output (sha256/postfix)",
            ));
        }
        let c = ft_archive::compress::lz4::compress_block(block);
        if c.len() > clen {
            return Err(Error::msg(format!(
                "lz4diff: compressed block {} exceeds declared {clen}",
                c.len()
            )));
        }
        out.extend_from_slice(&c);
        out.resize(out.len() + clen - c.len(), 0);
    }
    Ok(out)
}

/// Apply an LZ4DIFF patch to a compressed source partition.
pub fn apply(src: &[u8], patch: &[u8]) -> Result<Vec<u8>> {
    if patch.len() < 16 || &patch[..8] != MAGIC {
        return Err(Error::msg("lz4diff: invalid magic/header"));
    }
    let version = u32::from_be_bytes(patch[8..12].try_into().unwrap());
    if version != VERSION {
        return Err(Error::msg(format!(
            "lz4diff: unsupported version {version}"
        )));
    }
    let pb_size = u32::from_be_bytes(patch[12..16].try_into().unwrap()) as usize;
    let end = 16usize
        .checked_add(pb_size)
        .ok_or_else(|| Error::msg("lz4diff: header size overflow"))?;
    if end > patch.len() {
        return Err(Error::msg("lz4diff: protobuf header truncated"));
    }
    let hdr = parse_header(&patch[16..end])?;
    let inner_patch = &patch[end..];

    let decompressed_src = decompress_blob(src, &hdr.src_info)?;
    let decompressed_dst = match hdr.inner_type {
        0 => crate::image::payload::apply_bsdiff_auto(&decompressed_src, inner_patch)?,
        1 => crate::image::payload::puffdiff_apply(&decompressed_src, inner_patch)?,
        n => {
            return Err(Error::msg(format!(
                "lz4diff: unsupported inner patch type {n}"
            )));
        }
    };
    compress_blob(&decompressed_dst, &hdr.dst_info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_and_proto_parse() {
        // Lz4diffHeader with src_info(algo=LZ4HC level=9, one uncompressed block) + inner_type=BSDIFF
        let algo = [0x08, 0x02, 0x10, 0x09]; // type=2, level=9
        let mut blk = Vec::new();
        blk.extend_from_slice(&[0x08, 0x00]); // uncompressed_offset=0
        blk.extend_from_slice(&[0x10, 0x10]); // uncompressed_length=16
        blk.extend_from_slice(&[0x18, 0x10]); // compressed_length=16
        let mut ci = Vec::new();
        ci.push(0x0A);
        ci.push(algo.len() as u8);
        ci.extend_from_slice(&algo);
        ci.push(0x12);
        ci.push(blk.len() as u8);
        ci.extend_from_slice(&blk);
        ci.extend_from_slice(&[0x18, 0x01]); // zero_padding_enabled=true
        let mut hdr = Vec::new();
        hdr.push(0x0A);
        hdr.push(ci.len() as u8);
        hdr.extend_from_slice(&ci);
        hdr.extend_from_slice(&[0x18, 0x00]); // inner_type=BSDIFF
        let h = parse_header(&hdr).unwrap();
        assert_eq!(h.src_info.algo_type, 2);
        assert_eq!(h.src_info.algo_level, 9);
        assert!(h.src_info.zero_padding_enabled);
        assert_eq!(h.src_info.blocks.len(), 1);
        assert_eq!(h.inner_type, 0);
    }

    #[test]
    fn rejects_bad_magic_and_version() {
        assert!(apply(b"", b"BADMAGIC0000000000000000").is_err());
        let mut p = vec![0u8; 32];
        p[..7].copy_from_slice(MAGIC);
        p[8..12].copy_from_slice(&2u32.to_be_bytes());
        assert!(apply(b"", &p).is_err());
    }
}
