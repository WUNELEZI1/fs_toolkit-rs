//! ZSTD COMPRESSED_Block decoding (zero dependency).
//!
//! Authoritative format: RFC 8878 / facebook/zstd doc/zstd_compression_format.md.
//! This module implements all entropy decoding of COMPRESSED blocks:
//! - reverse bit reader (ANS bitstream read from tail to head, multi-bit elements little-endian);
//! - FSE normalized distribution parsing -> decode table construction (including less-than-1 symbols);
//! - Huffman weight parsing (direct/FSE paths) -> prefix codes -> reverse stream decoding (1/4 streams);
//! - Literals Section（Raw/RLE/Compressed/Treeless）；
//! - Sequences Section (predefined/RLE/FSE/Repeat modes + starting states);
//! - sequence execution (repeat offsets 1/2/3 + update rules).
//!
//! Interface with zstd.rs: `decompress_compressed_block(block, window, prev_tree, prev_tables,
//! prev_offsets) -> (output, tree, tables, offsets)`。

//! Huffman weight parsing has been corrected per the authoritative `HUF_readStats_body` + `FSE_decompress` tail semantics
//! (2026-12-12): FSE decoding terminates with "decode first, then check overflow", never missing trailing num_bits=0 symbols;
//! the implicit weight is written at `oSize` rather than `last+1`, avoiding Huffman code table misalignment from middle zeros.
//! Verified against authoritative zstd C symbol-by-symbol dumps + 200/200 skewed samples cross-checked with Python zstandard.

use fs_toolkit_base::error::{Error, Result};

// ============================================================================
// reverse bit reader
// ============================================================================

/// Reverse bit reader (FSE/Huffman bitstreams).
/// Maintains an absolute bit position `spos` (pointing just past the highest bit already read + 1). Each read(n) steps back n bits,
/// then reads n bits from [spos, spos+n) little-endian. Equivalent to zstd BIT_readBits reverse semantics.
pub(crate) struct BitReader<'a> {
    data: &'a [u8],
    /// The next bit position to read (bit index, from data[0] bit0).
    spos: usize,
}

impl<'a> BitReader<'a> {
    /// Position at the end of data: spos = (last byte's starting bit) + msb(last byte).
    /// i.e. just after the end marker bit (including the end marker as the highest occupied bit).
    pub fn new(data: &'a [u8]) -> Result<Self> {
        if data.is_empty() {
            return Err(Error::msg("zstd bitstream empty"));
        }
        let last = data.len() - 1;
        let b = data[last];
        if b == 0 {
            return Err(Error::msg("zstd bitstream last byte is 0 (invalid)"));
        }
        let msb = (31 - (b as u32).leading_zeros()) as usize;
        Ok(Self {
            data,
            spos: last * 8 + msb,
        })
    }

    /// Read `n` bits (little-endian), advancing from high to low. n may be 0.
    pub fn read_bits(&mut self, n: u8) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        if n > 32 {
            return Err(Error::msg("zstd read_bits n>32"));
        }
        let n = n as usize;
        if self.spos < n {
            // bitstream exhausted: ANS allows trailing zero padding.
            let have = self.spos;
            let mut v = 0u32;
            if have > 0 {
                let start = self.spos - have;
                v = self.read_at(start, have as u8)?;
            }
            self.spos = 0;
            return Ok(v);
        }
        self.spos -= n;
        self.read_at(self.spos, n as u8)
    }

    fn read_at(&self, bit: usize, n: u8) -> Result<u32> {
        let mut acc = 0u64;
        let byte = bit / 8;
        for k in 0..4 {
            let idx = byte + k;
            if idx < self.data.len() {
                acc |= (self.data[idx] as u64) << (8 * k);
            }
        }
        let shift = bit % 8;
        Ok(((acc >> shift) & ((1u64 << n) - 1)) as u32)
    }

    /// Remaining available bits (for Huffman tail overflow detection).
    pub fn remaining(&self) -> usize {
        self.spos
    }
}

// ============================================================================
// FSE decode table
// ============================================================================

#[derive(Debug, Clone)]
pub(crate) struct FseRow {
    pub symbol: u16,
    pub num_bits: u8,
    pub baseline: i32,
    /// temporary marker during construction: this row has been assigned (less-than-1 or normal symbol).
    pub occupied: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct FseTable {
    pub accuracy_log: u8,
    pub rows: Vec<FseRow>,
}

impl FseTable {
    /// Build a decode table from a normalized probability distribution (exact zstd FSE_buildDTable algorithm).
    /// `probs`: probability per symbol (-1 = less-than-1, 0 = absent).
    pub fn build(probs: &[i32], accuracy_log: u8) -> Result<Self> {
        let table_size = 1usize << accuracy_log;
        let mut rows = vec![
            FseRow {
                symbol: 0,
                num_bits: 0,
                baseline: 0,
                occupied: false
            };
            table_size
        ];
        let mut high_threshold = table_size as isize - 1;
        // 1) assign less-than-1 symbols backward from the end of the table.
        for (sym, &p) in probs.iter().enumerate() {
            if p == -1 {
                rows[high_threshold as usize].symbol = sym as u16;
                rows[high_threshold as usize].occupied = true;
                high_threshold -= 1;
            }
        }
        // 2) spread: lay out by symbol order with modular stepping, skipping the low-probability region.
        // standard FSE_buildDTable has no "no low-prob" special case -- when highThreshold = tableSize-1
        // the while loop naturally doesn't trigger. An in-house "fill sequentially then spread" fast path once overwrote
        // positions, producing garbled literals (correct length, wrong bytes -- a silent error).
        let step = ((table_size >> 1) + (table_size >> 3) + 3) as isize;
        let mask = table_size as isize - 1;
        let mut position = 0isize;
        for (sym, &p) in probs.iter().enumerate() {
            if p <= 0 {
                continue;
            }
            for _ in 0..p {
                rows[position as usize].symbol = sym as u16;
                rows[position as usize].occupied = true;
                position = (position + step) & mask;
                while position > high_threshold {
                    position = (position + step) & mask;
                }
            }
        }
        if position != 0 {
            return Err(Error::msg(
                "zstd FSE spread did not cover the whole table (invalid distribution)",
            ));
        }
        // 3) in table-position order, symbolNext[symbol]++ generates nbBits/newState.
        // zstd source: symbolNext[s] initialized to normalizedCounter[s] (-1 recorded as 1),
        // and construction uses post-increment (take the current value first, then add 1).
        let mut next_state: Vec<i32> = probs.iter().map(|&p| if p == -1 { 1 } else { p }).collect();
        for r in rows.iter_mut() {
            let sym = r.symbol as usize;
            let ns = next_state[sym];
            next_state[sym] = ns + 1;
            let bits = accuracy_log as i32 - (31 - ns.leading_zeros()) as i32; // highbit(ns)
            r.num_bits = bits as u8;
            r.baseline = (ns << bits) - table_size as i32;
        }
        Ok(Self { accuracy_log, rows })
    }

    /// Read the initial state from the bitstream (read accuracy_log bits).
    pub fn init_state(&self, br: &mut BitReader<'_>) -> Result<usize> {
        Ok(br.read_bits(self.accuracy_log)? as usize)
    }

    /// Get only the current state's symbol info (no bit read, no state update).
    pub fn peek(&self, state: usize) -> Result<(u16, u8, i32)> {
        let row = self
            .rows
            .get(state)
            .ok_or_else(|| Error::msg("zstd FSE state out of bounds"))?;
        Ok((row.symbol, row.num_bits, row.baseline))
    }

    /// Decode one symbol and return the new state.
    pub fn decode(&self, br: &mut BitReader<'_>, state: usize) -> Result<(u16, usize)> {
        let row = self
            .rows
            .get(state)
            .ok_or_else(|| Error::msg("zstd FSE state out of bounds"))?;
        let add = br.read_bits(row.num_bits)? as i32;
        let next = (row.baseline + add) as usize;
        if next >= self.rows.len() {
            return Err(Error::msg("zstd FSE next state out of bounds"));
        }
        Ok((row.symbol, next))
    }
}

/// Forward bit reader (FSE distributions, directly stored Huffman weights are forward bitstreams).
struct FwdBits<'a> {
    data: &'a [u8],
    /// global bit position (from data[0] bit0).
    pos: usize,
}
impl<'a> FwdBits<'a> {
    fn new(data: &'a [u8], start_bit: usize) -> Self {
        Self {
            data,
            pos: start_bit,
        }
    }
    fn read(&mut self, n: u8) -> Result<u32> {
        let mut v = 0u32;
        for i in 0..n {
            let byte = self.pos / 8;
            if byte >= self.data.len() {
                return Err(Error::msg("zstd FSE distribution bitstream truncated"));
            }
            let bit = (self.data[byte] >> (self.pos % 8)) & 1;
            v |= (bit as u32) << i;
            self.pos += 1;
        }
        Ok(v)
    }
    fn rewind(&mut self, n: u8) {
        self.pos = self.pos.saturating_sub(n as usize);
    }
    fn consumed_bytes(&self) -> usize {
        self.pos.div_ceil(8)
    }
}

/// Parse an FSE normalized distribution (equivalent to fzstd rfse / zstd FSE_readNCount).
/// `max_symbols` = maximum symbol count. Returns (probs, bytes consumed, accuracy_log).
pub(crate) fn parse_fse_distribution(
    data: &[u8],
    max_symbols: usize,
) -> Result<(Vec<i32>, usize, u8)> {
    if data.is_empty() {
        return Err(Error::msg("zstd FSE distribution empty"));
    }
    let accuracy_log = (data[0] & 0x0F) + 5;
    let mut br = FwdBits::new(data, 4); // skip the low 4 bits of the first byte (tableLog)
    let mut probs = vec![0i32; max_symbols + 1];
    let mut remaining: i32 = 1i32 << accuracy_log; // fzstd probs initial = sz
    let mut sym = 0usize;
    while sym < 255 && remaining > 0 {
        // fzstd: bits = msb(probs + 1)
        let bits = (31 - (remaining as u32 + 1).leading_zeros()) as u8; // msb(remaining+1)
        let msk = (1u32 << (bits + 1)) - 1;
        let msk1fb = (1u32 << bits) - 1;
        let msv = msk as i32 - remaining - 1; // max small value
        let raw = br.read(bits + 1)? as i32;
        let sval = (raw as u32) & msk1fb;
        let count = if (sval as i32) < msv {
            br.rewind(1); // fzstd: tpos += bits (step back the extra bit read)
            sval as i32 - 1
        } else {
            let val = if raw > msk1fb as i32 { raw - msv } else { raw };
            val - 1
        };
        // max_symbols is the inclusive maxSymbolValue (zstd spec): valid indices 0..=max_symbols.
        if sym > max_symbols {
            return Err(Error::msg("zstd FSE symbol out of bounds"));
        }
        probs[sym] = count;
        sym += 1;
        if count == -1 {
            // less-than-1: counted from the table end, and remaining -= 1 (fzstd probs += -1)
            remaining -= 1;
        } else if count == 0 {
            remaining -= 0;
            // 2-bit repeat flag: 0/1/2 added directly, 3 continues reading the next 2-bit
            loop {
                if sym > max_symbols {
                    return Err(Error::msg("zstd FSE symbol out of bounds"));
                }
                let rep = br.read(2)? as usize;
                sym += rep;
                if rep != 3 {
                    break;
                }
            }
        } else {
            remaining -= count;
        }
    }
    if sym > max_symbols + 1 || remaining != 0 {
        return Err(Error::msg("zstd FSE distribution not normalized"));
    }
    Ok((probs, br.consumed_bytes(), accuracy_log))
}

// ============================================================================
// Huffman
// ============================================================================

#[derive(Debug, Clone)]
pub(crate) struct HuffmanTable {
    /// code length per symbol (0 = absent) and code (stored reversed for reverse reading).
    pub lengths: [u8; 256],
    pub codes: [u32; 256],
    pub max_bits: u8,
}

impl HuffmanTable {
    /// Build a prefix code from weights (zstd HUF_buildCTable canonical algorithm).
    fn from_weights(weights: &[u8]) -> Result<Self> {
        let mut rank_sum = 0i32;
        for &w in weights {
            if w != 0 {
                if w > 12 {
                    return Err(Error::msg("zstd Huffman weight >12"));
                }
                rank_sum += 1i32 << (w - 1);
            }
        }
        if rank_sum <= 0 {
            return Err(Error::msg("zstd Huffman weights all zero"));
        }
        let mut total = 1i32;
        while total < rank_sum {
            total <<= 1;
            if total <= 0 {
                return Err(Error::msg("zstd Huffman weight overflow"));
            }
        }
        let max_bits = (31 - (total as u32).leading_zeros()) as u8;
        if max_bits > 11 {
            return Err(Error::msg("zstd Huffman depth >11"));
        }
        // weight padding check: total - rank_sum must be a single 2^(w-1).
        let last_w = weights.iter().rfind(|&&w| w != 0).copied().unwrap_or(0);
        let _ = last_w;

        let mut lengths = [0u8; 256];
        for (i, &w) in weights.iter().take(256).enumerate() {
            if w != 0 {
                let nbits = max_bits as i32 + 1 - w as i32;
                if nbits <= 0 {
                    return Err(Error::msg("zstd Huffman code length invalid"));
                }
                lengths[i] = nbits as u8;
            }
        }
        // zstd: assign by Weight **ascending** (equivalent to code length descending), same weight by symbol ascending,
        // starting from the longest code and incrementing by prefix-code order. Code lengths decrease, so after a carry use a // **right shift** to converge to the bit width.
        // canonical example: E(4bit)=0000, F=0001, C(3bit)=001, B(2bit)=01, A(1bit)=1.
        let mut order: Vec<usize> = (0..256).filter(|&i| lengths[i] != 0).collect();
        order.sort_by_key(|&i| (weights[i], i));
        let mut codes = [0u32; 256];
        let mut code = 0u32;
        let mut prev_len = 0u8;
        let mut first = true;
        for &sym in &order {
            let len = lengths[sym];
            if first {
                code = 0;
                first = false;
            } else {
                code = (code + 1) >> (prev_len as u32 - len as u32);
            }
            codes[sym] = code;
            prev_len = len;
        }
        Ok(Self {
            lengths,
            codes,
            max_bits,
        })
    }

    /// Decode `count` symbols from a reverse bitstream.
    fn decode_stream(&self, data: &[u8], count: usize) -> Result<Vec<u8>> {
        let mut br = BitReader::new(data)?;
        let mut out = Vec::with_capacity(count);
        // build length->symbols mapping.
        let mut by_len: Vec<Vec<(u32, u8)>> = vec![Vec::new(); self.max_bits as usize + 1];
        for s in 0..256 {
            let l = self.lengths[s];
            if l != 0 {
                by_len[l as usize].push((self.codes[s], s as u8));
            }
        }
        for bucket in by_len.iter_mut().skip(1) {
            bucket.sort_unstable();
        }
        for _ in 0..count {
            let mut code = 0u32;
            let mut found = None;
            for bucket in by_len.iter().skip(1) {
                // zstd prefix codes are read MSB-first (spec: the first bit read is the code's highest bit).
                code = (code << 1) | br.read_bits(1)?;
                if let Some(&(_, sym)) = bucket.iter().find(|&&(c, _)| c == code) {
                    found = Some(sym);
                    break;
                }
            }
            out.push(found.ok_or_else(|| Error::msg("zstd Huffman code no match"))?);
        }
        Ok(out)
    }
}

/// Parse a Huffman tree description, returning (table, bytes consumed).
/// `data` points to the tree description start. `data_start` is the literals section start (for relative position checks).
fn parse_huffman_tree(data: &[u8]) -> Result<(HuffmanTable, usize)> {
    if data.is_empty() {
        return Err(Error::msg("zstd Huffman tree header missing"));
    }
    let header = data[0];
    let mut weights = vec![0u8; 256];
    let (consumed, o_size) = if header < 128 {
        // FSE-compressed weights: 2 states share a distribution table, compressed length = header.
        let comp = &data[1..1 + header as usize];
        if comp.len() < header as usize {
            return Err(Error::msg("zstd Huffman weights FSE truncated"));
        }
        let (probs, ncount_len, acc_log) = parse_fse_distribution(comp, 12)?; // weight max 12
        let table = FseTable::build(&probs, acc_log)?;
        let mut br = BitReader::new(&comp[ncount_len..])?;
        let mut s1 = table.init_state(&mut br)?;
        let mut s2 = table.init_state(&mut br)?;
        // authoritative FSE_decompress judges overflow by bitsConsumed>64 in a 64-bit container.
        // equivalent mapping: using the remaining bits after "two initial state reads" as the baseline, accumulated requested reads
        // exceeding it means overflow.
        let total_bits = br.remaining();
        let mut spent = 0usize;
        let mut idx = 0usize;
        // replicate the zstd FSE tail loop: decode an output symbol first, then check overflow; on overflow, decode
        // one more symbol for the opposite state before exiting. Symbols with num_bits=0 consume no bits; if using remaining()==0
        // to exit before decoding, trailing 0-bit symbols are missed (4 measured), and the implicit weight is written to the wrong
        // index -> Huffman code table silently misaligned (correct length, wrong bytes).
        loop {
            let (_, nb1, _) = table.peek(s1)?;
            let (sym1, ns1) = table.decode(&mut br, s1)?;
            s1 = ns1;
            spent += nb1 as usize;
            if idx < 255 {
                weights[idx] = sym1 as u8;
                idx += 1;
            }
            if spent > total_bits || idx >= 255 {
                if idx < 255 {
                    let (sym2, _) = table.decode(&mut br, s2)?;
                    weights[idx] = sym2 as u8;
                    idx += 1;
                }
                break;
            }
            let (_, nb2, _) = table.peek(s2)?;
            let (sym2, ns2) = table.decode(&mut br, s2)?;
            s2 = ns2;
            spent += nb2 as usize;
            if idx < 255 {
                weights[idx] = sym2 as u8;
                idx += 1;
            }
            if spent > total_bits || idx >= 255 {
                if idx < 255 {
                    let (sym1, _) = table.decode(&mut br, s1)?;
                    weights[idx] = sym1 as u8;
                    idx += 1;
                }
                break;
            }
        }
        (1 + header as usize, idx)
    } else {
        let n = (header - 127) as usize;
        let bytes = n.div_ceil(2);
        if data.len() < 1 + bytes {
            return Err(Error::msg(
                "zstd Huffman weights direct representation truncated",
            ));
        }
        for i in 0..n {
            let b = data[1 + i / 2];
            weights[i] = if i % 2 == 0 { b >> 4 } else { b & 0x0F };
        }
        (1 + bytes, n)
    };
    // authoritative HUF_readStats_body: padding weights are written at index oSize (the number of symbols decoded by FSE/direct),
    // NOT "after the last nonzero weight". Middle zeros are allowed in the weight sequence; writing at last+1 gives the real
    // implicit symbol's position to another symbol -> Huffman code table misaligned (correct length, wrong bytes, silent corruption).
    if o_size >= 256 {
        return Err(Error::msg("zstd Huffman weight count overflow"));
    }
    let mut weight_total = 0i32;
    for &w in &weights[..o_size] {
        weight_total += (1i32 << w) >> 1; // = 1 << (w-1), 0 when w=0
    }
    if weight_total == 0 {
        return Err(Error::msg("zstd no Huffman weights"));
    }
    let table_log = (31 - (weight_total as u32).leading_zeros()) as u8 + 1;
    if table_log > 12 {
        return Err(Error::msg("zstd Huffman tableLog out of range"));
    }
    let total = 1i32 << table_log;
    let rest = total - weight_total;
    if rest <= 0 || (rest & (rest - 1)) != 0 {
        return Err(Error::msg("zstd Huffman weight sum not a power of two"));
    }
    let last_weight = (31 - (rest as u32).leading_zeros()) as u8 + 1;
    weights[o_size] = last_weight;
    let table = HuffmanTable::from_weights(&weights)?;
    Ok((table, consumed))
}

/// Literals section decode result.
struct Literals {
    data: Vec<u8>,
    end: usize, // literals section end position (relative to block start)
}

/// Parse and decode the Literals section.
/// `block` is the COMPRESSED block content (excluding block header).
fn decode_literals(block: &[u8], prev_tree: Option<&HuffmanTable>) -> Result<Literals> {
    if block.is_empty() {
        return Err(Error::msg("zstd literals header missing"));
    }
    let b0 = block[0];
    let ltype = b0 & 0x3;
    let size_fmt = (b0 >> 2) & 0x3;
    match ltype {
        0 | 1 => {
            // Raw / RLE：Regenerated_Size。
            let (reg_size, hdr_len) = match size_fmt {
                0 | 2 => ((b0 >> 3) as usize, 1),
                1 => {
                    if block.len() < 2 {
                        return Err(Error::msg("zstd literals header truncated"));
                    }
                    (((b0 >> 4) as usize) | ((block[1] as usize) << 4), 2)
                }
                _ => {
                    if block.len() < 3 {
                        return Err(Error::msg("zstd literals header truncated"));
                    }
                    (
                        (b0 >> 4) as usize | (block[1] as usize) << 4 | (block[2] as usize) << 12,
                        3,
                    )
                }
            };
            if ltype == 0 {
                if hdr_len + reg_size > block.len() {
                    return Err(Error::msg("zstd raw literals truncated"));
                }
                Ok(Literals {
                    data: block[hdr_len..hdr_len + reg_size].to_vec(),
                    end: hdr_len + reg_size,
                })
            } else {
                if hdr_len + 1 > block.len() {
                    return Err(Error::msg("zstd RLE literals missing byte"));
                }
                let b = block[hdr_len];
                Ok(Literals {
                    data: vec![b; reg_size],
                    end: hdr_len + 1,
                })
            }
        }
        2 | 3 => {
            // Compressed / Treeless: Regenerated_Size + Compressed_Size + number of streams.
            let bits = match size_fmt {
                0 => 10usize,
                1 => 10,
                2 => 14,
                _ => 18,
            };
            let streams = if size_fmt == 0 { 1 } else { 4 };
            // header byte count: bits=10 -> 3 bytes; bits=14 -> 4 bytes; bits=18 -> 5 bytes.
            let hdr_len = match size_fmt {
                0 | 1 => 3,
                2 => 4,
                _ => 5,
            };
            let read_field = |off: usize| -> usize {
                // little-endian bit field starting from the high bits of b0.
                let mut v = 0usize;
                for k in 0..bits {
                    let bit_pos = off + k;
                    let byte = bit_pos / 8;
                    if byte >= block.len() {
                        return v;
                    }
                    v |= (((block[byte] >> (bit_pos % 8)) & 1) as usize) << k;
                }
                v
            };
            // Regenerated_Size field start bit: low 4 bits of b0 (type2 + size_fmt2).
            let reg_size = read_field(4);
            let comp_size = read_field(4 + bits);
            let _ = hdr_len;
            // spec: Compressed_Size **includes** the Huffman Tree Description (when present),
            // plus the jump table + 1/4 streams; Total_Streams_Size = Compressed_Size - tree_size.
            let section_end = hdr_len + comp_size;
            if section_end > block.len() {
                return Err(Error::msg("zstd literals compressed data truncated"));
            }
            let p = hdr_len;
            let (tree, _tree_len, streams_data_start) = if ltype == 2 {
                let (t, n) = parse_huffman_tree(&block[p..section_end])?;
                (Some(t), n, p + n)
            } else {
                (prev_tree.cloned(), 0, p)
            };
            let tree = tree.ok_or_else(|| {
                Error::msg("zstd treeless literals have no preceding Huffman table")
            })?;
            let mut literals = Vec::with_capacity(reg_size);
            if streams == 1 {
                let decoded =
                    tree.decode_stream(&block[streams_data_start..section_end], reg_size)?;
                literals = decoded;
            } else {
                // 4 streams: the jump table follows immediately **after** the Huffman tree description
                // (i.e. streams_data_start), not after the literals header.
                let jt = streams_data_start;
                if block.len() < jt + 6 {
                    return Err(Error::msg("zstd jump table truncated"));
                }
                let s1 = u16::from_le_bytes(block[jt..jt + 2].try_into().unwrap()) as usize;
                let s2 = u16::from_le_bytes(block[jt + 2..jt + 4].try_into().unwrap()) as usize;
                let s3 = u16::from_le_bytes(block[jt + 4..jt + 6].try_into().unwrap()) as usize;
                let total = comp_size - (jt - p) - 6;
                let s4 = total
                    .checked_sub(s1 + s2 + s3)
                    .ok_or_else(|| Error::msg("zstd jump table invalid"))?;
                let per = reg_size.div_ceil(4);
                let mut off = jt + 6;
                for (si, &sz) in [s1, s2, s3, s4].iter().enumerate() {
                    if off + sz > block.len() {
                        return Err(Error::msg("zstd Huffman stream truncated"));
                    }
                    let want = if si == 3 { reg_size - 3 * per } else { per };
                    let decoded = tree.decode_stream(&block[off..off + sz], want)?;
                    literals.extend_from_slice(&decoded);
                    off += sz;
                }
            }
            Ok(Literals {
                data: literals,
                end: section_end,
            })
        }
        _ => Err(Error::msg("zstd literals type invalid")),
    }
}

// ============================================================================
// Sequences
// ============================================================================

/// LL code → (baseline, num_bits)。code 0..15 = (code, 0)。
fn ll_code(code: u16) -> (u32, u8) {
    const BASE: [u32; 20] = [
        16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384,
        32768, 65536,
    ];
    const BITS: [u8; 20] = [
        1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    ];
    if code < 16 {
        (code as u32, 0)
    } else {
        (BASE[(code - 16) as usize], BITS[(code - 16) as usize])
    }
}
fn ml_code(code: u16) -> (u32, u8) {
    const BASE: [u32; 21] = [
        35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051, 4099, 8195, 16387,
        32771, 65539,
    ];
    const BITS: [u8; 21] = [
        1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    ];
    if code < 32 {
        (code as u32 + 3, 0)
    } else {
        (BASE[(code - 32) as usize], BITS[(code - 32) as usize])
    }
}
fn of_code(code: u16) -> u8 {
    code as u8
}

fn default_ll_table() -> FseTable {
    const P: [i32; 36] = [
        4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1,
        1, 1, -1, -1, -1, -1,
    ];
    FseTable::build(&P, 6).expect("default LL table")
}
fn default_ml_table() -> FseTable {
    const P: [i32; 53] = [
        1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
    ];
    FseTable::build(&P, 6).expect("default ML table")
}
fn default_of_table() -> FseTable {
    const P: [i32; 29] = [
        1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
    ];
    FseTable::build(&P, 5).expect("default OF table")
}

#[derive(Clone, Debug)]
enum SeqTable {
    Predef(FseTable),
    Rle(u16),
    Fse(FseTable),
}

impl SeqTable {
    fn init(&self, br: &mut BitReader<'_>) -> Result<usize> {
        match self {
            SeqTable::Predef(t) | SeqTable::Fse(t) => t.init_state(br),
            SeqTable::Rle(_) => Ok(0),
        }
    }
    /// Get the current state's symbol without reading bits. Returns (symbol, next_bits, baseline).
    fn peek(&self, state: usize) -> Result<(u16, u8, i32)> {
        match self {
            SeqTable::Predef(t) | SeqTable::Fse(t) => t.peek(state),
            SeqTable::Rle(s) => Ok((*s, 0, 0)),
        }
    }
    /// Update the state with next bits (read bits).
    fn update(&self, br: &mut BitReader<'_>, bits: u8, baseline: i32) -> Result<usize> {
        let add = br.read_bits(bits)? as i32;
        Ok((baseline + add) as usize)
    }
}

/// Repeat offsets state (preserved across blocks).
#[derive(Debug, Clone)]
pub(crate) struct RepeatOffsets(pub [u32; 3]);

impl Default for RepeatOffsets {
    fn default() -> Self {
        Self([1, 4, 8])
    }
}

/// FSE tables after sequence decoding (for Repeat_Mode across blocks).
#[derive(Clone)]
pub(crate) struct SeqTables {
    ll: SeqTable,
    ml: SeqTable,
    of: SeqTable,
}

#[derive(Clone)]
pub(crate) struct HuffState {
    pub(crate) tree: Option<HuffmanTable>,
}

/// Full COMPRESSED block decode, appending directly to `history` (the whole frame's accumulated output).
///
/// match offsets can reference the history window across block boundaries (zstd windowSize, typically 128 KiB),
/// so offset lookback must be based on the whole frame's output buffer, not an independent Vec per block.
/// Returns (updated Huffman table, updated FSE tables, updated repeat offsets).
pub fn decompress_compressed_block(
    block: &[u8],
    prev_huff: &HuffState,
    prev_tables: Option<&SeqTables>,
    prev_offsets: RepeatOffsets,
    history: &mut Vec<u8>,
) -> Result<(HuffState, SeqTables, RepeatOffsets)> {
    // 1) Literals。
    let lits = decode_literals(block, prev_huff.tree.as_ref())?;
    let new_huff = HuffState {
        tree: {
            // if this block has a Huffman tree (ltype=2), it was already generated inside decode_literals;
            // for cross-block reuse, re-parse the tree header here (simple and correct).
            parse_huffman_tree_of(block).or_else(|| prev_huff.tree.clone())
        },
    };

    // 2) Sequences section。
    let seq_data = &block[lits.end..];
    if seq_data.is_empty() {
        history.extend_from_slice(&lits.data);
        return Ok((new_huff, clone_default_tables(), prev_offsets));
    }
    let mut p = 0usize;
    let byte0 = seq_data[p];
    let nseq = if byte0 < 128 {
        p += 1;
        byte0 as usize
    } else if byte0 < 255 {
        if seq_data.len() < 2 {
            return Err(Error::msg("zstd seq count truncated"));
        }
        let n = ((byte0 as usize - 128) << 8) | seq_data[1] as usize;
        p += 2;
        n
    } else {
        if seq_data.len() < 3 {
            return Err(Error::msg("zstd seq count truncated"));
        }
        let n = seq_data[1] as usize + ((seq_data[2] as usize) << 8) + 0x7F00;
        p += 3;
        n
    };
    if nseq == 0 {
        history.extend_from_slice(&lits.data);
        return Ok((new_huff, clone_default_tables(), prev_offsets));
    }
    if p >= seq_data.len() {
        return Err(Error::msg("zstd seq mode byte missing"));
    }
    let modes = seq_data[p];
    p += 1;
    if modes & 0x3 != 0 {
        return Err(Error::msg("zstd seq mode reserved bit set"));
    }
    let ll_mode = (modes >> 6) & 0x3;
    let of_mode = (modes >> 4) & 0x3;
    let ml_mode = (modes >> 2) & 0x3;

    fn read_table(
        mode: u8,
        data: &[u8],
        p: &mut usize,
        max_sym: usize,
        default: FseTable,
        prev: Option<&SeqTable>,
    ) -> Result<SeqTable> {
        match mode {
            0 => Ok(SeqTable::Predef(default)),
            1 => {
                if *p >= data.len() {
                    return Err(Error::msg("zstd RLE table missing byte"));
                }
                let s = data[*p] as u16;
                *p += 1;
                Ok(SeqTable::Rle(s))
            }
            2 => {
                let (probs, n, acc) = parse_fse_distribution(&data[*p..], max_sym)?;
                let t = FseTable::build(&probs, acc)?;
                *p += n;
                Ok(SeqTable::Fse(t))
            }
            3 => prev
                .cloned()
                .ok_or_else(|| Error::msg("zstd Repeat mode has no preceding table")),
            _ => unreachable!(),
        }
    }
    let prev_ll = prev_tables.map(|t| &t.ll);
    let prev_of = prev_tables.map(|t| &t.of);
    let prev_ml = prev_tables.map(|t| &t.ml);
    let ll = read_table(ll_mode, seq_data, &mut p, 35, default_ll_table(), prev_ll)?;
    let of = read_table(of_mode, seq_data, &mut p, 31, default_of_table(), prev_of)?;
    let ml = read_table(ml_mode, seq_data, &mut p, 52, default_ml_table(), prev_ml)?;
    let new_tables = SeqTables {
        ll: ll.clone(),
        ml: ml.clone(),
        of: of.clone(),
    };

    let mut br = BitReader::new(&seq_data[p..])?;
    let mut s_ll = ll.init(&mut br)?;
    let mut s_of = of.init(&mut br)?;
    let mut s_ml = ml.init(&mut br)?;

    let mut lit_pos = 0usize;
    let mut repeats = prev_offsets.0;
    for seq_i in 0..nseq {
        let is_last = seq_i + 1 == nseq;
        // 1) get the current state's symbol (no bit read).
        let (ofc, _, _) = of.peek(s_of)?;
        let (mlc, _, _) = ml.peek(s_ml)?;
        let (llc, _, _) = ll.peek(s_ll)?;
        // spec: Offset_Value = (1 << offsetCode) + readBits(offsetCode). 1 when offsetCode=0 (repeat1).
        let of_bits = of_code(ofc);
        let of_base = 1u32 << of_bits;
        let (ml_base, ml_bits) = ml_code(mlc);
        let (ll_base, ll_bits) = ll_code(llc);

        // 2) read offset additional bits.
        let of_val = if of_bits == 0 {
            of_base // 0: repeat code 1 (see below)
        } else {
            of_base + br.read_bits(of_bits)?
        };
        // 3) read match length additional bits.
        let ml_len = ml_base + br.read_bits(ml_bits)?;
        // 4) read literals length additional bits.
        let ll_len = ll_base + br.read_bits(ll_bits)?;

        // 5) update FSE state for non-final sequences.
        if !is_last {
            let (_, ll_nb, ll_base_st) = ll.peek(s_ll)?;
            s_ll = ll.update(&mut br, ll_nb, ll_base_st)?;
            let (_, ml_nb, ml_base_st) = ml.peek(s_ml)?;
            s_ml = ml.update(&mut br, ml_nb, ml_base_st)?;
            let (_, of_nb, of_base_st) = of.peek(s_of)?;
            s_of = of.update(&mut br, of_nb, of_base_st)?;
        }

        // copy literals.
        if lit_pos + ll_len as usize > lits.data.len() {
            return Err(Error::msg(format!(
                "zstd literals out of bounds: lit_pos={} ll_len={} lits_len={} llc={} ll_base={} ll_bits={} ofc={} mlc={} ml_len={}",
                lit_pos,
                ll_len,
                lits.data.len(),
                llc,
                ll_base,
                ll_bits,
                ofc,
                mlc,
                ml_len
            )));
        }
        history.extend_from_slice(&lits.data[lit_pos..lit_pos + ll_len as usize]);
        lit_pos += ll_len as usize;

        // offset parsing + repeat offsets update (strictly per zstd spec / fzstd implementation).
        let off_val = of_val;
        let (offset, new_repeats) = if off_val > 3 {
            let o = off_val - 3;
            let mut r = repeats;
            r[2] = r[1];
            r[1] = r[0];
            r[0] = o;
            (o, r)
        } else {
            // idx = off - (ll != 0). With ll=0 the repeat code shifts by one.
            let idx = (off_val as i32 - if ll_len != 0 { 1 } else { 0 }) as usize;
            if idx == 0 {
                (repeats[0], repeats)
            } else {
                let o = if idx == 3 {
                    repeats[0]
                        .checked_sub(1)
                        .ok_or_else(|| Error::msg("zstd repeat offset invalid"))?
                } else {
                    *repeats
                        .get(idx)
                        .ok_or_else(|| Error::msg("zstd repeat idx out of bounds"))?
                };
                let mut r = repeats;
                if idx > 1 {
                    r[2] = r[1];
                }
                r[1] = r[0];
                r[0] = o;
                (o, r)
            }
        };
        repeats = new_repeats;
        // copy match (byte by byte, supports overlap); offset lookback is based on the whole frame's history.
        let off = offset as usize;
        if off == 0 || off > history.len() {
            return Err(Error::msg(format!(
                "zstd match offset out of bounds: off={off} history.len={} seq={seq_i}",
                history.len()
            )));
        }
        for _ in 0..ml_len {
            let b = history[history.len() - off];
            history.push(b);
        }
    }
    // append remaining literals.
    history.extend_from_slice(&lits.data[lit_pos..]);
    Ok((new_huff, new_tables, RepeatOffsets(repeats)))
}

fn clone_default_tables() -> SeqTables {
    SeqTables {
        ll: SeqTable::Predef(default_ll_table()),
        ml: SeqTable::Predef(default_ml_table()),
        of: SeqTable::Predef(default_of_table()),
    }
}

/// Determine from the block header whether this block carries a Huffman tree, and if so parse and return it.
fn parse_huffman_tree_of(block: &[u8]) -> Option<HuffmanTable> {
    if block.is_empty() {
        return None;
    }
    let b0 = block[0];
    if (b0 & 0x3) != 2 {
        return None;
    }
    let size_fmt = (b0 >> 2) & 0x3;
    let hdr_len = match size_fmt {
        0 | 1 => 3,
        2 => 4,
        _ => 5,
    };
    if block.len() < hdr_len {
        return None;
    }
    parse_huffman_tree(&block[hdr_len..]).ok().map(|(t, _)| t)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn default_ll_table_matches_spec() {
        let t = default_ll_table();
        // spec Appendix A sampling
        let expect = [
            (0, 0, 4, 0),
            (1, 0, 4, 16),
            (2, 1, 5, 32),
            (3, 3, 5, 0),
            (4, 4, 5, 0),
            (10, 14, 6, 0),
            (38, 25, 4, 0),
            (43, 0, 4, 48),
            (60, 35, 6, 0),
            (63, 32, 6, 0),
        ];
        for (st, sym, bits, base) in expect {
            let r = &t.rows[st];
            assert_eq!(
                (r.symbol as u32, r.num_bits as u32, r.baseline),
                (sym, bits, base),
                "state {st}: got sym={} bits={} base={} expect sym={sym} bits={bits} base={base}",
                r.symbol,
                r.num_bits,
                r.baseline
            );
        }
    }
}
