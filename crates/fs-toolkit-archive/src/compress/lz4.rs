//! Pure Rust LZ4 block decompression (erofs uses LZ4/LZ4HC compressed blocks, not LZ4 frame format).
//! Zero external dependencies, supports standard LZ4 block: token(1) + literals + offset(2) + match length extension.

use fs_toolkit_base::error::{Error, Result};

/// Decompress an LZ4 block, returning the decompressed bytes.
/// When `expected_size` > 0, verify the decompressed size exactly (erofs knows the original size from the inode).
pub fn decompress(src: &[u8], expected_size: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(expected_size.max(64));
    let mut ip = 0usize;

    loop {
        if ip >= src.len() {
            break;
        }
        let token = src[ip];
        ip += 1;

        // literal length: high 4 bits of token; =15 means accumulate successive 0xFF bytes
        let mut lit = (token >> 4) as usize;
        if lit == 15 {
            loop {
                let b = *src
                    .get(ip)
                    .ok_or_else(|| Error::msg("LZ4: literal length extension out of bounds"))?;
                ip += 1;
                lit += b as usize;
                if b != 0xFF {
                    break;
                }
            }
        }
        let lit_end = ip
            .checked_add(lit)
            .ok_or_else(|| Error::msg("LZ4: literal length overflow"))?;
        if lit_end > src.len() {
            return Err(Error::msg("LZ4: literals out of bounds"));
        }
        out.extend_from_slice(&src[ip..lit_end]);
        ip = lit_end;

        if ip >= src.len() {
            break; // final segment has only literals
        }

        // match offset (little-endian u16)
        if ip + 2 > src.len() {
            return Err(Error::msg("LZ4: match offset out of bounds"));
        }
        let offset = u16::from_le_bytes([src[ip], src[ip + 1]]) as usize;
        ip += 2;
        if offset == 0 || offset > out.len() {
            return Err(Error::msg(format!("LZ4: invalid match offset={offset}")));
        }

        // match length: low 4 bits of token + 4; low 4 bits=15 means accumulate following 0xFF bytes
        let mut mlen = (token & 0x0F) as usize + 4;
        if token & 0x0F == 15 {
            loop {
                let b = *src
                    .get(ip)
                    .ok_or_else(|| Error::msg("LZ4: match length extension out of bounds"))?;
                ip += 1;
                mlen += b as usize;
                if b != 0xFF {
                    break;
                }
            }
        }

        // byte-wise rolling copy: repeated sequences when source and destination overlap (core LZ4 feature)
        let pos = out.len() - offset;
        for i in 0..mlen {
            let b = out[pos + i];
            out.push(b);
        }
    }

    if expected_size > 0 && out.len() != expected_size {
        return Err(Error::msg(format!(
            "LZ4: decompressed size mismatch {} != {expected_size}",
            out.len()
        )));
    }
    Ok(out)
}

/// LZ4 legacy container (magic 0x184C2102): consecutive `[u32 compressed block len][block]` segments, ends at csize=0.
pub fn decompress_legacy(src: &[u8]) -> Result<Vec<u8>> {
    if src.len() < 4 {
        return Err(Error::msg("LZ4 legacy: data too short"));
    }
    let magic = u32::from_le_bytes(src[0..4].try_into().unwrap());
    if magic != 0x184C_2102 {
        return Err(Error::msg(format!(
            "LZ4 legacy: magic mismatch 0x{magic:08X}"
        )));
    }
    let mut pos = 4usize;
    let mut out = Vec::new();
    while pos + 4 <= src.len() {
        let csize = u32::from_le_bytes(src[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if csize == 0 {
            break;
        }
        if pos + csize > src.len() {
            return Err(Error::msg("LZ4 legacy: block length out of bounds"));
        }
        out.extend_from_slice(&decompress(&src[pos..pos + csize], 0)?);
        pos += csize;
    }
    Ok(out)
}

/// LZ4 frame container (magic 0x184D2204): FLG/BD/optional fields/HC + block sequence, ends at size==0.
pub fn decompress_frame(src: &[u8]) -> Result<Vec<u8>> {
    if src.len() < 7 {
        return Err(Error::msg("LZ4 frame: data too short"));
    }
    let magic = u32::from_le_bytes(src[0..4].try_into().unwrap());
    if magic != 0x184D_2204 {
        return Err(Error::msg(format!(
            "LZ4 frame: magic mismatch 0x{magic:08X}"
        )));
    }
    let mut pos = 4usize;
    let flg = src[pos];
    pos += 1;
    pos += 1; // BD
    let content_size = flg & 0x08 != 0;
    let dict_id = flg & 0x01 != 0;
    let block_chksum = flg & 0x10 != 0;
    if content_size {
        pos = pos
            .checked_add(8)
            .ok_or_else(|| Error::msg("LZ4 frame: overflow"))?;
    }
    if dict_id {
        pos = pos
            .checked_add(4)
            .ok_or_else(|| Error::msg("LZ4 frame: overflow"))?;
    }
    pos += 1; // HC
    if pos > src.len() {
        return Err(Error::msg("LZ4 frame: header truncated"));
    }

    let mut out = Vec::new();
    loop {
        if pos + 4 > src.len() {
            break;
        }
        let raw = u32::from_le_bytes(src[pos..pos + 4].try_into().unwrap());
        pos += 4;
        if raw == 0 {
            break;
        }
        let uncompressed = raw & 0x8000_0000 != 0;
        let size = (raw & 0x7FFF_FFFF) as usize;
        if pos + size > src.len() {
            return Err(Error::msg("LZ4 frame: block length out of bounds"));
        }
        let block = &src[pos..pos + size];
        pos += size;
        if block_chksum {
            pos = pos
                .checked_add(4)
                .ok_or_else(|| Error::msg("LZ4 frame: checksum out of bounds"))?;
        }
        if uncompressed {
            out.extend_from_slice(block);
        } else {
            out.extend_from_slice(&decompress(block, 0)?);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// compression write side: LZ4 block compression + LZ4 frame packing (for boot ramdisk lz4 repack)
// ---------------------------------------------------------------------------

/// upper limit for a single-sequence compressed length (extension bytes can express it).
const MAX_MATCH_PER_SEQ: usize = 0xFFFF + 15;
/// LZ4 spec constraint: the last match must not enter the final 12 bytes of input; the final 5 bytes must be literals.
const MIN_END_LITERALS: usize = 5;
const MFAST_LIMIT: usize = 12;

const HASH_LOG: u32 = 14;
const HASH_SIZE: usize = 1 << HASH_LOG;
const HASH_SEED: u32 = 0x9E37_79B1;

#[inline]
fn hash4(d: &[u8], base: usize) -> usize {
    let v = u32::from_le_bytes(d[base..base + 4].try_into().unwrap());
    (v.wrapping_mul(HASH_SEED) >> (32 - HASH_LOG)) as usize
}

/// Write one sequence: token + literals + optional offset/match.
fn push_seq(out: &mut Vec<u8>, lit: &[u8], offset: u16, mlen: usize) {
    let llt = lit.len().min(15) as u8;
    let mlt = if mlen == 0 {
        0u8
    } else {
        ((mlen - 4).min(15) as u8) & 0x0F
    };
    out.push((llt << 4) | mlt);
    if lit.len() >= 15 {
        let mut rem = lit.len() - 15;
        loop {
            let b = rem.min(0xFF) as u8;
            out.push(b);
            if b != 0xFF {
                break;
            }
            rem -= 0xFF;
        }
    }
    out.extend_from_slice(lit);
    if mlen > 0 {
        out.extend_from_slice(&offset.to_le_bytes());
        let ext = mlen - 4 - (mlt as usize & 0x0F);
        let mut rem = ext;
        while rem >= 0xFF {
            out.push(0xFF);
            rem -= 0xFF;
        }
        if mlt & 0x0F == 15 {
            out.push(rem as u8);
        } else {
            debug_assert_eq!(ext, 0);
        }
    }
}

/// Compress into a single LZ4 block (no container header, shared by erofs blocks / in-frame blocks).
pub fn compress_block(src: &[u8]) -> Vec<u8> {
    let n = src.len();
    if n < MFAST_LIMIT + MIN_END_LITERALS {
        // extremely short input: all literals.
        let mut out = Vec::with_capacity(n + 8);
        push_seq(&mut out, src, 0, 0);
        return out;
    }
    let match_end_limit = n - MFAST_LIMIT; // match must not end past this point
    let lit_tail_start = n - MIN_END_LITERALS.min(n); // start of the region that must remain literals

    let mut out = Vec::with_capacity(n + n / 255 + 16);
    let mut table = vec![u32::MAX; HASH_SIZE];
    let mut pos = 0usize;
    let mut lit_start = 0usize;

    while pos < match_end_limit && pos + 4 <= lit_tail_start {
        let h = hash4(src, pos);
        let cand = table[h] as usize;
        table[h] = pos as u32;
        if cand != u32::MAX as usize {
            let back = pos - cand;
            if back <= 0xFFFF && cand + 4 <= n && src[cand..cand + 4] == src[pos..pos + 4] {
                // extend the match backward
                let mut mlen = 4usize;
                let max = match_end_limit - pos;
                while mlen < max && src[cand + mlen] == src[pos + mlen] {
                    mlen += 1;
                }
                // clamp match length: sequence extension byte limit + avoid crossing lit_tail
                let mlen = mlen.min(MAX_MATCH_PER_SEQ);
                let offset = back as u16;
                let lit = &src[lit_start..pos];
                let next = pos + mlen;
                push_seq(&mut out, lit, offset, mlen);
                pos = next;
                lit_start = next;
                // stop matching too close to the final 5 bytes (remainder must be all literals)
                if pos >= lit_tail_start {
                    break;
                }
                continue;
            }
        }
        pos += 1;
    }
    let lit = &src[lit_start..];
    push_seq(&mut out, lit, 0, 0);
    out
}

/// LZ4 legacy container compression (magic 0x184C2102): consecutive `[u32 compressed block len][block]` segments, ends at csize=0.
/// block limit 4 MiB (legacy spec); when compression is not worthwhile, write an uncompressed LZ4 block (all literals).
pub fn compress_legacy(src: &[u8]) -> Vec<u8> {
    const BLOCK_SIZE: usize = 4 << 20;
    let mut out = Vec::with_capacity(src.len() + 64);
    out.extend_from_slice(&0x184C_2102u32.to_le_bytes());
    let mut pos = 0usize;
    while pos < src.len() {
        let take = BLOCK_SIZE.min(src.len() - pos);
        let chunk = &src[pos..pos + take];
        pos += take;
        let comp = compress_block(chunk);
        let block = if comp.len() < chunk.len() {
            &comp[..]
        } else {
            chunk
        };
        out.extend_from_slice(&(block.len() as u32).to_le_bytes());
        out.extend_from_slice(block);
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

/// LZ4 frame compression (magic 0x184D2204): 64 KiB blocks, no content checksum, header XXH32 checksum.
/// blocks with insufficient compression gain are stored uncompressed (top bit set to 1).
pub fn compress_frame(src: &[u8]) -> Vec<u8> {
    const BLOCK_SIZE: usize = 1 << 16; // BD=0x40 -> max block 64 KiB

    let mut out = Vec::with_capacity(src.len() + src.len() / 4 + 64);
    out.extend_from_slice(&0x184D_2204u32.to_le_bytes());
    // FLG：version=01, B.Indep=0, B.Checksum=0, C.Size=0, C.Checksum=0, DictID=0
    let flg: u8 = 0b0110_0000;
    let bd: u8 = 0x40;
    out.push(flg);
    out.push(bd);
    // HC = top 8 bits of xxh32(FLG..BD) (spec: second byte)
    let hc = ((crate::compress::xxhash::xxh32(&[flg, bd]) >> 8) & 0xFF) as u8;
    out.push(hc);

    let mut pos = 0usize;
    while pos < src.len() {
        let take = BLOCK_SIZE.min(src.len() - pos);
        let chunk = &src[pos..pos + take];
        let comp = compress_block(chunk);
        pos += take;
        if comp.len() < chunk.len() {
            out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            out.extend_from_slice(&comp);
        } else {
            out.extend_from_slice(&(0x8000_0000u32 | chunk.len() as u32).to_le_bytes());
            out.extend_from_slice(chunk);
        }
    }
    out.extend_from_slice(&0u32.to_le_bytes()); // EndMark
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lz4_raw_literals() {
        // token=0x50 -> 5 literals, no match
        let src = [0x50, b'h', b'e', b'l', b'l', b'o'];
        assert_eq!(decompress(&src, 5).unwrap(), b"hello");
    }

    #[test]
    fn lz4_with_overlapping_match() {
        // "aaaaaa": token=0x11 → 1 literal + match(1+4=5)，literal='a'，offset=1
        // rolling-copy from out[-1] 5 times -> 6 a's in total
        let src = [0x11, b'a', 0x01, 0x00];
        assert_eq!(decompress(&src, 6).unwrap(), b"aaaaaa");
    }

    #[test]
    fn lz4_mismatch_size_rejected() {
        let src = [0x50, b'h', b'e', b'l', b'l', b'o'];
        assert!(
            decompress(&src, 99).is_err(),
            "expected size mismatch should error"
        );
    }

    #[test]
    fn lz4_length_extension_overflow() {
        // token=0x00 + 0xFF... literal length extension far beyond data -> error
        let src = [0x00, 0xFF, 0xFF];
        assert!(decompress(&src, 0).is_err());
    }

    #[test]
    fn lz4_legacy_container() {
        // legacy: magic + [csize=6][raw block "hello"] + csize=0
        let block = [0x50, b'h', b'e', b'l', b'l', b'o']; // token=0x50 → 5 literals
        let mut src = Vec::new();
        src.extend_from_slice(&0x184C_2102u32.to_le_bytes());
        src.extend_from_slice(&(block.len() as u32).to_le_bytes());
        src.extend_from_slice(&block);
        src.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(decompress_legacy(&src).unwrap(), b"hello");
    }

    #[test]
    fn lz4_frame_container() {
        // frame: magic + FLG(0x00) + BD(0x00) + HC(0x00) + block + end(0)
        let block = [0x50, b'h', b'e', b'l', b'l', b'o'];
        let mut src = Vec::new();
        src.extend_from_slice(&0x184D_2204u32.to_le_bytes());
        src.push(0x00); // FLG: no content_size/dict_id/block_chksum
        src.push(0x00); // BD
        src.push(0x00); // HC
        src.extend_from_slice(&(block.len() as u32).to_le_bytes());
        src.extend_from_slice(&block);
        src.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(decompress_frame(&src).unwrap(), b"hello");
    }

    #[test]
    fn lz4_frame_uncompressed_block() {
        // uncompressed block (top bit set) passes through directly
        let mut src = Vec::new();
        src.extend_from_slice(&0x184D_2204u32.to_le_bytes());
        src.extend_from_slice(&[0x00, 0x00, 0x00]);
        src.extend_from_slice(&(0x8000_0003u32).to_le_bytes());
        src.extend_from_slice(b"abc");
        src.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(decompress_frame(&src).unwrap(), b"abc");
    }

    #[test]
    fn lz4_block_roundtrip_repetitive() {
        let mut src = Vec::new();
        for i in 0..300 {
            src.extend_from_slice(b"abcdefgh");
            src.push(b'0' + (i % 10) as u8);
        }
        let comp = compress_block(&src);
        assert!(comp.len() < src.len(), "repetitive data should compress");
        let out = decompress(&comp, src.len()).unwrap();
        assert_eq!(out, src);
    }

    #[test]
    fn lz4_block_roundtrip_random() {
        // pseudo-random data (xorshift): round-trip correctly even without long matches.
        let mut x = 0x1234_5678u32;
        let mut src = Vec::with_capacity(70_000);
        for _ in 0..70_000 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            src.push((x & 0xFF) as u8);
        }
        let comp = compress_block(&src);
        let out = decompress(&comp, src.len()).unwrap();
        assert_eq!(out, src);
    }

    #[test]
    fn lz4_block_min_size() {
        // below the minimum block size, all literals pass through.
        let src = b"tiny data";
        let comp = compress_block(src);
        let out = decompress(&comp, src.len()).unwrap();
        assert_eq!(out, &src[..]);
    }

    #[test]
    fn lz4_frame_roundtrip_multiblock() {
        // >64 KiB triggers multiple blocks + EndMark.
        let mut src = Vec::new();
        for i in 0..5000 {
            src.extend_from_slice(
                format!("line {i} of the boot ramdisk test payload\n").as_bytes(),
            );
        }
        let frame = compress_frame(&src);
        assert_eq!(
            u32::from_le_bytes(frame[0..4].try_into().unwrap()),
            0x184D_2204
        );
        let out = decompress_frame(&frame).unwrap();
        assert_eq!(out, src);
    }

    #[test]
    fn lz4_frame_incompressible_chunk_stored_raw() {
        // high-entropy short block (golden-ratio multiplicative hash, no 4-byte repeat) -> literals pass-through is larger than source -> must store uncompressed.
        let src: Vec<u8> = (0..300u64)
            .map(|i| (i.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8)
            .collect();
        let frame = compress_frame(&src);
        let raw_flag = 0x8000_0000u32 | src.len() as u32;
        assert!(
            frame[7..11] == raw_flag.to_le_bytes(),
            "incompressible block should be stored uncompressed"
        );
        assert_eq!(decompress_frame(&frame).unwrap(), src);
    }

    #[test]
    fn lz4_legacy_roundtrip() {
        // common real-device boot ramdisk format (boot_a.img in this workspace measures lz4-legacy).
        let mut src = Vec::new();
        for i in 0..20_000 {
            src.extend_from_slice(b"/system/bin/");
            src.extend_from_slice(format!("lib{i}.so\0").as_bytes());
        }
        let legacy = compress_legacy(&src);
        assert_eq!(
            u32::from_le_bytes(legacy[0..4].try_into().unwrap()),
            0x184C_2102
        );
        let out = decompress_legacy(&legacy).unwrap();
        assert_eq!(out, src);
    }

    #[test]
    fn lz4_legacy_empty_input() {
        let src: Vec<u8> = Vec::new();
        let legacy = compress_legacy(&src);
        assert_eq!(legacy.len(), 8); // magic + csize=0
        assert_eq!(decompress_legacy(&legacy).unwrap(), src);
    }

    #[test]
    fn lz4_frame_header_checksum_valid() {
        // HC must equal the second byte of xxh32(FLG,BD), so standard decompressors can verify it.
        let frame = compress_frame(b"hello world, this is a checksum test");
        let flg = frame[4];
        let bd = frame[5];
        let hc = frame[6];
        assert_eq!(
            hc,
            ((crate::compress::xxhash::xxh32(&[flg, bd]) >> 8) & 0xFF) as u8
        );
        // also confirm FLG/BD encoding is valid
        assert_eq!(flg >> 6, 0b01, "version must be 01");
        assert_eq!(bd & 0x8F, 0, "BD only uses bits 4..6");
    }
}
