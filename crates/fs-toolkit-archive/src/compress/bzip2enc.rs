//! Bzip2 compression write side (pure Rust, zero dependencies) -- byte-level symmetric with the [`super::bzip2`] decoder.
//!
//! Implements the full classic bzip2 pipeline:
//! - RLE1: encode >=4 runs of equal bytes as 4 original bytes + extra repeat count;
//! - BWT: doubling suffix array to get the L column and origPtr;
//! - MTF: byte -> move-to-front index;
//! - RLE2: consecutive zeros -> RUNA/RUNB sequence;
//! - Huffman: canonical codes (standard heap construction, max length 20, degrade to equal-length code when exceeded);
//! - bit writing (MSB-first) + block header magic + block CRC + EOS + combined CRC.
//!
//! Bidirectionally compatible with Python `bz2` / `bzip2` CLI: our output can be decompressed by them,
//! and their output can be decompressed by `super::bzip2::decompress`.
//!
//! Note: to keep the implementation compact, one Huffman table is used (groups=2, the second a copy),
//! selector count = ceil(symbol count / 50). This is a valid bzip2 stream with slightly lower compression than
//! multi-table schemes, but fully correct and interoperable. block size is fixed at 900000 (level '9');
//! a single block covers common OTA REPLACE_BZ partition blobs; larger inputs are chunked by 900000.

use super::bzip2::{BLOCK_MAGIC, EOS_MAGIC, bz_crc};
use fs_toolkit_base::error::{Error, Result};

const BLOCK_SIZE: usize = 900_000;

/// MSB-first bit writer.
struct BitWriter {
    bytes: Vec<u8>,
    bit: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            bit: 0,
        }
    }

    fn write_bit(&mut self, b: u32) {
        if self.bit == 0 {
            self.bytes.push(0);
        }
        if b & 1 != 0 {
            let last = self.bytes.len() - 1;
            self.bytes[last] |= 0x80 >> self.bit;
        }
        self.bit = (self.bit + 1) & 7;
    }

    fn write_bits(&mut self, v: u64, n: usize) {
        for i in (0..n).rev() {
            self.write_bit(((v >> i) & 1) as u32);
        }
    }

    fn finish_byte(&mut self) {
        if self.bit != 0 {
            self.bit = 0;
        }
    }
}

/// RLE1: encode >=4 runs of equal bytes as 4 original bytes + extra repeat count (0..=251).
fn rle1(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0usize;
    while i < data.len() {
        let b = data[i];
        let mut run = 1usize;
        while i + run < data.len() && data[i + run] == b && run < 255 {
            run += 1;
        }
        if run >= 4 {
            out.extend(std::iter::repeat_n(b, 4));
            let extra = run - 4;
            if extra > 251 {
                // a single suffix encodes 0..=251; the remainder is written as another group in a later loop.
                out.push(251);
                let rest = run - 4 - 251;
                out.extend(std::iter::repeat_n(b, rest.min(4)));
                // the remainder of a very long run is handled by the next loop iteration (rest is usually small here).
                i += 4 + 251 + rest.min(4);
                continue;
            } else {
                out.push(extra as u8);
            }
        } else {
            out.extend(std::iter::repeat_n(b, run));
        }
        i += run;
    }
    out
}

/// Doubling cyclic-shift sort (BWT needs sorting by cyclic string, not linear suffix).
/// Return the rotation start indices in lexicographic order.
fn rotation_sort(s: &[u8]) -> Vec<usize> {
    let n = s.len();
    if n == 0 {
        return Vec::new();
    }
    let mut sa: Vec<usize> = (0..n).collect();
    let mut rank: Vec<u32> = s.iter().map(|&b| b as u32 + 1).collect();
    let mut k = 1usize;
    while k < n {
        // cyclic modulo: the second key at position i is (i+k) % n.
        sa.sort_unstable_by_key(|&i| (rank[i], rank[(i + k) % n]));
        let mut new_rank = vec![0u32; n];
        new_rank[sa[0]] = 1;
        for w in 1..n {
            let a = sa[w - 1];
            let b = sa[w];
            let different = rank[a] != rank[b] || rank[(a + k) % n] != rank[(b + k) % n];
            new_rank[b] = new_rank[a] + different as u32;
        }
        rank = new_rank;
        if rank[sa[n - 1]] == n as u32 {
            break;
        }
        k <<= 1;
    }
    sa
}

/// Forward BWT: return (L column, origPtr = row of the original string).
fn bwt(data: &[u8]) -> (Vec<u8>, usize) {
    let n = data.len();
    if n == 0 {
        return (Vec::new(), 0);
    }
    let sa = rotation_sort(data);
    let mut l = Vec::with_capacity(n);
    let mut orig_ptr = 0usize;
    for (row, &start) in sa.iter().enumerate() {
        if start == 0 {
            orig_ptr = row;
        }
        l.push(data[(start + n - 1) % n]);
    }
    (l, orig_ptr)
}

/// Standard Huffman code lengths (heap construction), capped at max<=20; degrade to equal-length code when exceeded or single symbol.
fn huffman_lengths(freq: &[u32]) -> Vec<u8> {
    let n = freq.len();
    let active: Vec<usize> = (0..n).filter(|&i| freq[i] > 0).collect();
    if active.len() <= 1 {
        return vec![1u8; n];
    }
    // (frequency, node id); leaf id=symbol, internal id>=n.
    use std::collections::BinaryHeap;
    #[derive(Clone, Copy, PartialEq, Eq)]
    struct Node(u32, usize);
    impl Ord for Node {
        fn cmp(&self, o: &Self) -> std::cmp::Ordering {
            o.0.cmp(&self.0).then_with(|| o.1.cmp(&self.1))
        }
    }
    impl PartialOrd for Node {
        fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
            Some(self.cmp(o))
        }
    }
    let mut heap = BinaryHeap::new();
    let mut children: Vec<Option<(usize, usize)>> = vec![None; 2 * n];
    for &i in &active {
        heap.push(Node(freq[i], i));
    }
    let mut next_id = n;
    while heap.len() > 1 {
        let a = heap.pop().unwrap();
        let b = heap.pop().unwrap();
        children[next_id] = Some((a.1, b.1));
        heap.push(Node(a.0 + b.0, next_id));
        next_id += 1;
    }
    let root = heap.pop().map(|x| x.1).unwrap_or(0);
    let mut lens = vec![0u8; n];
    let mut stack = vec![(root, 0u8)];
    while let Some((id, depth)) = stack.pop() {
        if id < n {
            lens[id] = depth.max(1);
        } else if let Some((l, r)) = children[id] {
            let d = depth + 1;
            stack.push((l, d));
            stack.push((r, d));
        }
    }
    let max_len = lens.iter().copied().max().unwrap_or(1);
    if max_len > 20 || lens[active[0]] == 0 {
        // degrade: all active symbols get equal-length codes, length = ceil(log2(active.len())).
        let bits = (usize::BITS - (active.len() - 1).leading_zeros()).max(1) as u8;
        let mut fallback = vec![0u8; n];
        for &i in &active {
            fallback[i] = bits;
        }
        return fallback;
    }
    lens
}

/// Generate canonical codewords from code lengths (consistent with decoder Huffman::build limit/base).
fn canonical_codes(lengths: &[u8]) -> Vec<(u32, u8)> {
    let max_len = lengths.iter().copied().max().unwrap_or(0) as usize;
    let mut temp = vec![0u32; max_len + 2];
    for &l in lengths {
        temp[l as usize] += 1;
    }
    let mut base = vec![0u32; max_len + 2];
    let mut code = 0u32;
    for i in 1..=max_len {
        code = (code + temp[i - 1]) << 1;
        base[i] = code;
    }
    let mut out = vec![(0u32, 0u8); lengths.len()];
    let mut next = base.clone();
    for (sym, &l) in lengths.iter().enumerate() {
        if l > 0 {
            out[sym] = (next[l as usize], l);
            next[l as usize] += 1;
        }
    }
    out
}

/// Encode an RLE1-processed block into a bzip2 block bitstream (excluding the 48-bit magic).
fn encode_block(bw: &mut BitWriter, block: &[u8]) -> Result<()> {
    let block_crc = bz_crc::crc32(block);
    let rle = rle1(block);
    let (l_column, orig_ptr) = bwt(&rle);

    // inUse mapping.
    let mut in_use = [false; 256];
    for &b in &l_column {
        in_use[b as usize] = true;
    }
    let symbols: Vec<u8> = (0..=255).filter(|&s| in_use[s as usize]).collect();
    let sym_total = symbols.len();
    if sym_total == 0 {
        return Err(Error::msg("bzip2 empty block"));
    }

    // MTF -> index sequence; consecutive 0s (RUNA/RUNB encoded) merged into a length sequence.
    let mut mtf: Vec<u8> = symbols.clone();
    let mut idxs: Vec<usize> = Vec::with_capacity(l_column.len());
    for &b in &l_column {
        let idx = mtf.iter().position(|&x| x == b).unwrap();
        let ch = mtf.remove(idx);
        mtf.insert(0, ch);
        idxs.push(idx);
    }

    // RLE2: decoder uses run += (RUNA?1:2)*mult; mult<<=1.
    // for length R, let k=floor(log2(R+1)), R=(2^k -1)+bits, emit k symbols by the binary of bits
    // low bit first (bit=0 -> RUNA, bit=1 -> RUNB).
    let mut seq: Vec<u16> = Vec::with_capacity(idxs.len());
    let mut i = 0usize;
    while i < idxs.len() {
        if idxs[i] != 0 {
            seq.push((idxs[i] + 1) as u16);
            i += 1;
            continue;
        }
        let mut run = 0usize;
        while i < idxs.len() && idxs[i] == 0 {
            run += 1;
            i += 1;
        }
        let k = ((run + 1) as f64).log2().floor() as usize;
        let bits = run - ((1usize << k) - 1);
        for b in 0..k {
            seq.push(if (bits >> b) & 1 == 1 { 1 } else { 0 });
        }
    }
    seq.push((sym_total + 1) as u16); // EOB

    // Huffman table: alpha_size = sym_total + 2, one real table + one copy.
    let alpha = sym_total + 2;
    let mut freq = vec![1u32; alpha]; // every symbol at least 1, ensuring code length >=1 (decoder requirement)
    for &s in &seq {
        freq[s as usize] += 1;
    }
    let lengths = huffman_lengths(&freq);
    let codes = canonical_codes(&lengths);

    // block header.
    bw.write_bits(BLOCK_MAGIC, 48);
    bw.write_bits(block_crc as u64, 32);
    bw.write_bit(0); // randomized = false
    bw.write_bits(orig_ptr as u64, 24);
    for i in 0..16 {
        bw.write_bit(in_use[i * 16..i * 16 + 16].iter().any(|&b| b) as u32);
    }
    for i in 0..16 {
        if in_use[i * 16..i * 16 + 16].iter().any(|&b| b) {
            for j in 0..16 {
                bw.write_bit(in_use[i * 16 + j] as u32);
            }
        }
    }
    bw.write_bits(2u64, 3); // groups = 2 (decoder requires >=2)
    let selectors = seq.len().div_ceil(50).max(1);
    if selectors > 50_000 {
        return Err(Error::msg("bzip2 block selector count overflow"));
    }
    bw.write_bits(selectors as u64, 15);
    // selectors: all choose group 0 -> MTF index 0 -> single unary bit 0.
    for _ in 0..selectors {
        bw.write_bit(0);
    }
    // two sets of code lengths (delta encoded), the second identical to the first.
    // decoder: 5-bit initial curr; per symbol loop [bit=0 end | bit=1 then (bit=0 -> +1, bit=1 -> -1)].
    for _ in 0..2 {
        bw.write_bits(lengths[0] as u64, 5);
        for sym in 0..alpha {
            let target = lengths[sym] as i32;
            // curr's initial value is lengths[0], evolving per symbol via delta; use a
            // separate variable to track the decoder's view of curr precisely.
            let curr_before = if sym == 0 {
                lengths[0] as i32
            } else {
                lengths[sym - 1] as i32
            };
            let mut d = target - curr_before;
            while d > 0 {
                bw.write_bit(1); // continue
                bw.write_bit(0); // +1
                d -= 1;
            }
            while d < 0 {
                bw.write_bit(1); // continue
                bw.write_bit(1); // -1
                d += 1;
            }
            bw.write_bit(0); // end of this symbol
        }
    }
    // symbol data.
    for (pos, &s) in seq.iter().enumerate() {
        if pos > 0 && pos % 50 == 0 {
            // decoder switches selector by sym_index/50; this implementation's selectors are all group0.
        }
        let (code, len) = codes[s as usize];
        bw.write_bits(code as u64, len as usize);
    }
    // no padding at block end: the bzip2 bitstream is continuous, the next block magic follows EOB immediately.
    Ok(())
}

/// Compress into a complete bzip2 stream. Interoperable with Python `bz2` / `bzip2` CLI.
pub fn compress(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() / 2 + 64);
    out.extend_from_slice(b"BZh9");
    let mut bw = BitWriter::new();
    let mut combined_crc = 0u32;
    if data.is_empty() {
        // empty input: write no block, go straight to EOS; decoder restores empty.
        combined_crc = bz_crc::crc32(&[]);
    } else {
        for chunk in data.chunks(BLOCK_SIZE) {
            encode_block(&mut bw, chunk)?;
            combined_crc = !(!combined_crc ^ bz_crc::crc32(chunk));
        }
    }
    bw.write_bits(EOS_MAGIC, 48);
    bw.write_bits(combined_crc as u64, 32);
    bw.finish_byte();
    out.extend_from_slice(&bw.bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_varied() {
        let data = b"hello hello hello world world abcabcabc 1234567890".repeat(200);
        let z = compress(&data).unwrap();
        assert_eq!(&z[0..4], b"BZh9");
        assert_eq!(super::super::bzip2::decompress(&z).unwrap(), data);
    }

    #[test]
    fn roundtrip_empty_and_tiny() {
        for d in [&b""[..], b"a", b"ab", b"aaaa", b"\x00\xff\x00\xff"] {
            let z = compress(d).unwrap();
            assert_eq!(super::super::bzip2::decompress(&z).unwrap(), d);
        }
    }

    #[test]
    fn roundtrip_binary() {
        let data: Vec<u8> = (0..20_000).map(|i| ((i * 37) ^ (i >> 3)) as u8).collect();
        let z = compress(&data).unwrap();
        assert_eq!(super::super::bzip2::decompress(&z).unwrap(), data);
    }
}
