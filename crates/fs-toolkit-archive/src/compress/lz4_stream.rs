//! Minimal LZ4 codec for the `sendrecv_v2` compression path.
//!
//! ADB negotiates compression through the `SyncFlag` bits of the v2 setup packet,
//! and carries **one LZ4 frame per file** (streamed, not one frame per block).
//! That is exactly what AOSP produces with `LZ4F_compressBegin` and consumes with
//! `LZ4F_decompress`, so the wire format has to be a real frame, not bare blocks.
//!
//! This is a trimmed, streaming rewrite of `fs_toolkit-rs/src/compress/lz4.rs`
//! and `xxhash.rs` (same author). The encoder emits independent 64 KiB blocks,
//! which every LZ4F decoder accepts; the decoder additionally understands linked
//! blocks, because AOSP's encoder uses the default (linked) mode.

use fs_toolkit_base::error::{Error, Result};

/// Maximum uncompressed payload of one LZ4 frame block (BD = 0x40).
pub const BLOCK_SIZE: usize = 64 * 1024;

/// Longest match a single sequence may encode.
const MAX_MATCH_PER_SEQ: usize = 0xFFFF + 15;
/// The last 5 bytes of a block must stay literals.
const MIN_END_LITERALS: usize = 5;
/// Matches may not start within the last 12 bytes of a block.
const MFAST_LIMIT: usize = 12;
const HASH_LOG: u32 = 14;
const HASH_SIZE: usize = 1 << HASH_LOG;
const HASH_SEED: u32 = 0x9E37_79B1;

const P1: u32 = 0x9E37_79B1;
const P2: u32 = 0x85EB_CA77;
const P3: u32 = 0xC2B2_AE3D;
const P4: u32 = 0x27D4_EB2F;
const P5: u32 = 0x1656_67B1;

const FRAME_MAGIC: u32 = 0x184D_2204;

/// XXH32 with seed 0, used only for the two-byte frame header checksum.
pub fn xxh32(data: &[u8]) -> u32 {
    let len = data.len();
    let mut p = 0usize;
    let mut h = if len >= 16 {
        let mut v1 = P1.wrapping_add(P2);
        let mut v2 = P2;
        let mut v3 = 0u32;
        let mut v4 = 0u32.wrapping_sub(P1);
        while p + 16 <= len {
            v1 = round32(v1, u32::from_le_bytes(data[p..p + 4].try_into().unwrap()));
            v2 = round32(
                v2,
                u32::from_le_bytes(data[p + 4..p + 8].try_into().unwrap()),
            );
            v3 = round32(
                v3,
                u32::from_le_bytes(data[p + 8..p + 12].try_into().unwrap()),
            );
            v4 = round32(
                v4,
                u32::from_le_bytes(data[p + 12..p + 16].try_into().unwrap()),
            );
            p += 16;
        }
        v1.rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18))
    } else {
        P5
    };
    h = h.wrapping_add(len as u32);
    while p + 4 <= len {
        h = h.wrapping_add(u32::from_le_bytes(data[p..p + 4].try_into().unwrap()).wrapping_mul(P3));
        h = h.rotate_left(17).wrapping_mul(P4);
        p += 4;
    }
    while p < len {
        h = h.wrapping_add((data[p] as u32).wrapping_mul(P5));
        h = h.rotate_left(11).wrapping_mul(P1);
        p += 1;
    }
    h ^= h >> 15;
    h = h.wrapping_mul(P2);
    h ^= h >> 13;
    h = h.wrapping_mul(P3);
    h ^= h >> 16;
    h
}

#[inline]
fn round32(acc: u32, input: u32) -> u32 {
    acc.wrapping_add(input.wrapping_mul(P2))
        .rotate_left(13)
        .wrapping_mul(P1)
}

#[inline]
fn hash4(d: &[u8], base: usize) -> usize {
    let v = u32::from_le_bytes(d[base..base + 4].try_into().unwrap());
    (v.wrapping_mul(HASH_SEED) >> (32 - HASH_LOG)) as usize
}

/// Append one LZ4 sequence: token, literals, then an optional match.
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
        let mut rem = mlen - 4 - (mlt as usize & 0x0F);
        while rem >= 0xFF {
            out.push(0xFF);
            rem -= 0xFF;
        }
        if mlt & 0x0F == 15 {
            out.push(rem as u8);
        } else {
            debug_assert_eq!(rem, 0);
        }
    }
}

/// Compress one block. Returns bare LZ4 block bytes (no length prefix).
pub fn compress_block(src: &[u8]) -> Vec<u8> {
    let n = src.len();
    if n < MFAST_LIMIT + MIN_END_LITERALS {
        let mut out = Vec::with_capacity(n + 8);
        push_seq(&mut out, src, 0, 0);
        return out;
    }
    let match_end_limit = n - MFAST_LIMIT;
    let lit_tail_start = n - MIN_END_LITERALS.min(n);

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
                let mut mlen = 4usize;
                let max = match_end_limit - pos;
                while mlen < max && src[cand + mlen] == src[pos + mlen] {
                    mlen += 1;
                }
                let mlen = mlen.min(MAX_MATCH_PER_SEQ);
                push_seq(&mut out, &src[lit_start..pos], back as u16, mlen);
                let next = pos + mlen;
                pos = next;
                lit_start = next;
                if pos >= lit_tail_start {
                    break;
                }
                continue;
            }
        }
        pos += 1;
    }
    push_seq(&mut out, &src[lit_start..], 0, 0);
    out
}

/// Decompress one bare block into `out`, whose existing content is the history
/// window and therefore a legal match source (linked-block mode).
///
/// `limit` caps the total output length. A hostile peer controls both the match
/// lengths and the repeat counts, so without a cap a few hundred bytes can expand
/// into gigabytes (a classic decompression bomb).
fn decode_block_into(src: &[u8], out: &mut Vec<u8>, limit: usize) -> Result<()> {
    let mut ip = 0usize;
    loop {
        if ip >= src.len() {
            break;
        }
        let token = src[ip];
        ip += 1;

        let mut lit = (token >> 4) as usize;
        if lit == 15 {
            loop {
                let b = *src
                    .get(ip)
                    .ok_or_else(|| Error::msg("LZ4: literal length escapes block"))?;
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
            return Err(Error::msg("LZ4: literals run past block end"));
        }
        if out.len() + lit > limit {
            return Err(Error::msg("LZ4: block expands past its declared size"));
        }
        out.extend_from_slice(&src[ip..lit_end]);
        ip = lit_end;

        if ip >= src.len() {
            break; // trailing sequence carries literals only
        }
        if ip + 2 > src.len() {
            return Err(Error::msg("LZ4: truncated match offset"));
        }
        let offset = u16::from_le_bytes([src[ip], src[ip + 1]]) as usize;
        ip += 2;
        if offset == 0 || offset > out.len() {
            return Err(Error::msg(format!("LZ4: invalid match offset {offset}")));
        }
        let mut mlen = (token & 0x0F) as usize + 4;
        if token & 0x0F == 15 {
            loop {
                let b = *src
                    .get(ip)
                    .ok_or_else(|| Error::msg("LZ4: match length escapes block"))?;
                ip += 1;
                mlen += b as usize;
                if b != 0xFF {
                    break;
                }
            }
        }
        if out.len() + mlen > limit {
            return Err(Error::msg("LZ4: block expands past its declared size"));
        }
        // Block copy instead of byte-at-a-time: matches inside the window can overlap
        // the write cursor, so grow the copied region geometrically when they do.
        let pos = out.len() - offset;
        if offset >= mlen {
            out.extend_from_within(pos..pos + mlen);
        } else {
            out.extend_from_within(pos..pos + offset);
            let mut done = offset;
            while done < mlen {
                let chunk = (mlen - done).min(done);
                let start = out.len() - done;
                out.extend_from_within(start..start + chunk);
                done += chunk;
            }
        }
    }
    Ok(())
}

/// Streaming LZ4 frame encoder: header, then independent 64 KiB blocks.
pub struct FrameEncoder {
    header: [u8; 7],
    pending: Vec<u8>,
}

impl Default for FrameEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameEncoder {
    pub fn new() -> Self {
        // FLG = 0x60: version 01, block-independent, no block/content checksum,
        // no content size, no dict id. BD = 0x40: 64 KiB max block.
        let (flg, bd) = (0x60u8, 0x40u8);
        let hc = ((xxh32(&[flg, bd]) >> 8) & 0xFF) as u8;
        let mut header = [0u8; 7];
        header[..4].copy_from_slice(&FRAME_MAGIC.to_le_bytes());
        header[4] = flg;
        header[5] = bd;
        header[6] = hc;
        Self {
            header,
            pending: Vec::with_capacity(BLOCK_SIZE),
        }
    }

    pub fn header(&self) -> &[u8; 7] {
        &self.header
    }

    /// Feed plaintext; completed blocks are appended to `out` as frame bytes.
    pub fn push(&mut self, mut data: &[u8], out: &mut Vec<u8>) {
        while !data.is_empty() {
            let take = (BLOCK_SIZE - self.pending.len()).min(data.len());
            self.pending.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.pending.len() == BLOCK_SIZE {
                emit_block(&self.pending, out);
                self.pending.clear();
            }
        }
    }

    /// Flush the tail block and the frame end mark.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        if !self.pending.is_empty() {
            emit_block(&self.pending, out);
            self.pending.clear();
        }
        out.extend_from_slice(&0u32.to_le_bytes());
    }
}

fn emit_block(chunk: &[u8], out: &mut Vec<u8>) {
    let comp = compress_block(chunk);
    if comp.len() < chunk.len() {
        out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        out.extend_from_slice(&comp);
    } else {
        out.extend_from_slice(&(0x8000_0000u32 | chunk.len() as u32).to_le_bytes());
        out.extend_from_slice(chunk);
    }
}

/// Streaming LZ4 frame decoder that accepts both independent and linked blocks.
pub struct FrameDecoder {
    buf: Vec<u8>,
    history: Vec<u8>,
    header_done: bool,
    block_checksum: bool,
    finished: bool,
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameDecoder {
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            history: Vec::with_capacity(BLOCK_SIZE),
            header_done: false,
            block_checksum: false,
            finished: false,
        }
    }

    pub fn is_finished(&self) -> bool {
        self.finished
    }

    /// Feed raw frame bytes; decoded plaintext is appended to `out`.
    pub fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        self.buf.extend_from_slice(data);
        if !self.header_done && !self.parse_header()? {
            return Ok(());
        }
        loop {
            if self.finished || self.buf.len() < 4 {
                break;
            }
            let raw = u32::from_le_bytes(self.buf[..4].try_into().unwrap());
            let size = (raw & 0x7FFF_FFFF) as usize;
            if size == 0 {
                self.buf.drain(..4);
                self.finished = true;
                break;
            }
            let need = 4 + size + if self.block_checksum { 4 } else { 0 };
            if self.buf.len() < need {
                break;
            }
            let block = self.buf[4..4 + size].to_vec();
            self.buf.drain(..need);
            if raw & 0x8000_0000 != 0 {
                out.extend_from_slice(&block);
                self.remember(&block);
            } else {
                let mut combined = Vec::with_capacity(self.history.len() + BLOCK_SIZE + size);
                combined.extend_from_slice(&self.history);
                decode_block_into(&block, &mut combined, self.history.len() + BLOCK_SIZE)?;
                out.extend_from_slice(&combined[self.history.len()..]);
                let keep = combined.len().saturating_sub(BLOCK_SIZE);
                self.history.clear();
                self.history.extend_from_slice(&combined[keep..]);
            }
        }
        Ok(())
    }

    fn remember(&mut self, block: &[u8]) {
        let keep = block.len().min(BLOCK_SIZE);
        self.history.clear();
        self.history.extend_from_slice(&block[block.len() - keep..]);
    }

    /// Returns true once the full frame header has been consumed.
    fn parse_header(&mut self) -> Result<bool> {
        if self.buf.len() < 7 {
            return Ok(false);
        }
        let magic = u32::from_le_bytes(self.buf[..4].try_into().unwrap());
        if magic != FRAME_MAGIC {
            return Err(Error::msg(format!("LZ4 frame: bad magic 0x{magic:08X}")));
        }
        let flg = self.buf[4];
        let mut hdr = 7usize;
        if flg & 0x08 != 0 {
            hdr += 8; // content size present
        }
        if flg & 0x01 != 0 {
            hdr += 4; // dictionary id present
        }
        if self.buf.len() < hdr {
            return Ok(false);
        }
        self.block_checksum = flg & 0x10 != 0;
        self.buf.drain(..hdr);
        self.header_done = true;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(data: &[u8]) {
        let mut enc = FrameEncoder::new();
        let mut wire = Vec::new();
        wire.extend_from_slice(enc.header());
        enc.push(data, &mut wire);
        enc.finish(&mut wire);

        let mut dec = FrameDecoder::new();
        let mut got = Vec::new();
        dec.push(&wire, &mut got).unwrap();
        assert!(dec.is_finished(), "frame end mark missing");
        assert_eq!(got, data, "roundtrip mismatch (len {})", data.len());
    }

    #[test]
    fn empty_payload() {
        roundtrip(b"");
    }

    #[test]
    fn tiny_payload() {
        roundtrip(b"hello");
    }

    #[test]
    fn repetitive_payload_compresses() {
        let data = vec![b'a'; 200 * 1024];
        let mut enc = FrameEncoder::new();
        let mut wire = Vec::new();
        enc.push(&data, &mut wire);
        enc.finish(&mut wire);
        assert!(wire.len() < data.len() / 10, "LZ4 should shrink runs");
        roundtrip(&data);
    }

    #[test]
    fn block_boundaries() {
        for len in [
            BLOCK_SIZE - 1,
            BLOCK_SIZE,
            BLOCK_SIZE + 1,
            BLOCK_SIZE * 2,
            BLOCK_SIZE * 2 + 7,
        ] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            roundtrip(&data);
        }
    }

    #[test]
    fn random_payload() {
        let mut state = 0x1234_5678u32;
        let data: Vec<u8> = (0..(300 * 1024))
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                (state & 0xFF) as u8
            })
            .collect();
        roundtrip(&data);
    }

    #[test]
    fn decodes_linked_blocks() {
        // Frame with two blocks where the second one references data from the first:
        // block 1 = 8 bytes of 'A'; block 2 = one sequence, offset 8, match length 8,
        // so it must read from the previous block's tail.
        let mut wire = Vec::new();
        wire.extend_from_slice(&FRAME_MAGIC.to_le_bytes());
        wire.push(0x40); // version 01, linked blocks (bit5 = 0)
        wire.push(0x40);
        wire.push(((xxh32(&[0x40, 0x40]) >> 8) & 0xFF) as u8);

        let first = compress_block(&[b'A'; 8]);
        wire.extend_from_slice(&(first.len() as u32).to_le_bytes());
        wire.extend_from_slice(&first);

        // token 0x04 -> no literals, match length 4 + 4 = 8, offset 8 (first block's tail)
        let second = [0x04u8, 0x08, 0x00];
        wire.extend_from_slice(&(second.len() as u32).to_le_bytes());
        wire.extend_from_slice(&second);
        wire.extend_from_slice(&0u32.to_le_bytes());

        let mut dec = FrameDecoder::new();
        let mut got = Vec::new();
        dec.push(&wire, &mut got).unwrap();
        assert_eq!(got, [b'A'; 16]);
    }

    #[test]
    fn xxh32_known_vectors() {
        assert_eq!(xxh32(b""), 0x02CC_5D05);
        assert_eq!(xxh32(b"a"), 0x550D_7456);
        assert_eq!(xxh32(b"abc"), 0x32D1_53FF);
    }

    /// Interop hook, run manually:
    ///   cargo test --target x86_64-unknown-linux-gnu interop_export -- --ignored
    /// then verify `/tmp/adbrs_lz4_frame.bin` with an independent LZ4 decoder.
    #[test]
    #[ignore]
    fn interop_export() {
        let mut data = Vec::new();
        for i in 0..200_000u32 {
            data.push((i % 251) as u8);
        }
        data.extend_from_slice(&vec![b'Z'; 150_000]);
        let mut state = 0xDEAD_BEEFu32;
        for _ in 0..150_000 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            data.push((state & 0xFF) as u8);
        }

        let mut enc = FrameEncoder::new();
        let mut wire = Vec::new();
        wire.extend_from_slice(enc.header());
        enc.push(&data, &mut wire);
        enc.finish(&mut wire);
        std::fs::write("/tmp/adbrs_lz4_frame.bin", &wire).unwrap();
        std::fs::write("/tmp/adbrs_lz4_plain.bin", &data).unwrap();
    }

    /// Decode a frame produced by an independent encoder (see the Python check).
    #[test]
    #[ignore]
    fn interop_import() {
        let wire = std::fs::read("/tmp/adbrs_lz4_py.lz4").unwrap();
        let plain = std::fs::read("/tmp/adbrs_lz4_plain.bin").unwrap();
        let mut dec = FrameDecoder::new();
        let mut got = Vec::new();
        dec.push(&wire, &mut got).unwrap();
        assert!(dec.is_finished());
        assert_eq!(got, plain);
    }
    /// Throughput probe: `cargo test --release bench_throughput -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn bench_throughput() {
        use std::time::Instant;

        let mut data = Vec::with_capacity(16 << 20);
        let mut state = 0x1234_5678u32;
        while data.len() < (16 << 20) {
            // Mix of compressible runs and pseudo-random bytes, closer to real payloads.
            data.extend_from_slice(&vec![b'K'; 96 * 1024]);
            for _ in 0..(32 * 1024) {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                data.push((state & 0xFF) as u8);
            }
        }
        let mb = data.len() as f64 / (1024.0 * 1024.0);

        let t = Instant::now();
        let mut enc = FrameEncoder::new();
        let mut wire = Vec::new();
        wire.extend_from_slice(enc.header());
        enc.push(&data, &mut wire);
        enc.finish(&mut wire);
        let ct = t.elapsed();

        let t = Instant::now();
        let mut dec = FrameDecoder::new();
        let mut out = Vec::new();
        dec.push(&wire, &mut out).unwrap();
        let dt = t.elapsed();

        assert_eq!(out, data);
        println!(
            "compress   {:>6.1} MB/s | decompress {:>6.1} MB/s | ratio {:.2}x | {:.1} MiB -> {:.1} MiB",
            mb / ct.as_secs_f64(),
            mb / dt.as_secs_f64(),
            data.len() as f64 / wire.len() as f64,
            mb,
            wire.len() as f64 / (1024.0 * 1024.0)
        );
    }
    /// A tiny block that claims a gigantic match must be rejected, not expanded.
    #[test]
    fn decompression_bomb_is_rejected() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&FRAME_MAGIC.to_le_bytes());
        wire.push(0x60);
        wire.push(0x40);
        wire.push(((xxh32(&[0x60, 0x40]) >> 8) & 0xFF) as u8);

        // token 0x1F: one literal, match length 15 (extended), offset 1.
        let mut block = vec![0x1Fu8, b'A', 0x01, 0x00];
        block.extend(std::iter::repeat_n(0xFF, 4000));
        wire.extend_from_slice(&(block.len() as u32).to_le_bytes());
        wire.extend_from_slice(&block);

        let mut dec = FrameDecoder::new();
        let mut out = Vec::new();
        assert!(dec.push(&wire, &mut out).is_err(), "bomb must be rejected");
        assert!(
            out.len() <= BLOCK_SIZE,
            "no over-allocation before rejection"
        );
    }

    /// Arbitrary block bodies behind a valid header must never panic.
    #[test]
    fn hostile_bodies_do_not_panic() {
        let mut state = 0x1357_9BDFu32;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        };
        for _ in 0..400 {
            let mut wire = Vec::new();
            wire.extend_from_slice(&FRAME_MAGIC.to_le_bytes());
            wire.push(0x60);
            wire.push(0x40);
            wire.push(((xxh32(&[0x60, 0x40]) >> 8) & 0xFF) as u8);
            let len = (next() % 128) as usize;
            wire.extend_from_slice(&(len as u32).to_le_bytes());
            for _ in 0..len {
                wire.push((next() & 0xFF) as u8);
            }
            let mut dec = FrameDecoder::new();
            let mut out = Vec::new();
            let _ = dec.push(&wire, &mut out);
        }
    }
}
