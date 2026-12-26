//! Pure Rust LZMA1 decoder (range coder + adaptive probabilities + LZ77 matches), zero external dependencies.
//!
//! For LZMA2 / xz decompression. Algorithm independently rewritten from public principles of LZMA SDK and lzma-rs.
//! State (probability tables, rep distances, state) can continue across chunks, satisfying LZMA2 multi-block semantics.

use fs_toolkit_base::error::{Error, Result};

// ---------------------------------------------------------------------------
// Range decoder (MSB-first bitstream, range=0xFFFFFFFF initial)
// ---------------------------------------------------------------------------

struct RangeDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl<'a> RangeDecoder<'a> {
    fn new(data: &'a [u8]) -> Result<Self> {
        if data.len() < 5 {
            return Err(Error::msg("LZMA: range decoder input fewer than 5 bytes"));
        }
        // byte 0 is usually 0; code takes the next 4 bytes big-endian.
        let code = u32::from_be_bytes(data[1..5].try_into().expect("len>=5"));
        Ok(Self {
            data,
            pos: 5,
            range: 0xFFFF_FFFF,
            code,
        })
    }

    #[inline]
    fn normalize(&mut self) {
        if self.range < 0x0100_0000 {
            // pad with 0 past the end, to avoid false out-of-bounds on the last symbol's normalize.
            let b = self.data.get(self.pos).copied().unwrap_or(0);
            self.pos += 1;
            self.range <<= 8;
            self.code = (self.code << 8) ^ (b as u32);
        }
    }

    #[inline]
    fn get_bit(&mut self) -> bool {
        self.range >>= 1;
        let bit = self.code >= self.range;
        if bit {
            self.code -= self.range;
        }
        self.normalize();
        bit
    }

    #[inline]
    fn get(&mut self, count: usize) -> u32 {
        let mut r = 0u32;
        for _ in 0..count {
            r = (r << 1) | (self.get_bit() as u32);
        }
        r
    }

    #[inline]
    fn decode_bit(&mut self, prob: &mut u16) -> bool {
        let bound = (self.range >> 11) * (*prob as u32);
        let bit = if self.code < bound {
            *prob += (0x800u16 - *prob) >> 5;
            self.range = bound;
            false
        } else {
            *prob -= *prob >> 5;
            self.code -= bound;
            self.range -= bound;
            true
        };
        self.normalize();
        bit
    }

    /// forward bit tree: walk num_bits levels from root node 1. probs length >= 1<<num_bits.
    #[inline]
    fn bit_tree(&mut self, probs: &mut [u16], num_bits: usize) -> Result<u32> {
        let mut node = 1usize;
        for _ in 0..num_bits {
            let bit = self.decode_bit(&mut probs[node]) as usize;
            node = (node << 1) | bit;
        }
        Ok((node - (1 << num_bits)) as u32)
    }

    /// reverse bit tree (low bits out first).
    #[inline]
    fn reverse_bit_tree(&mut self, probs: &mut [u16], offset: usize, num_bits: usize) -> u32 {
        let mut result = 0u32;
        let mut node = 1usize;
        for i in 0..num_bits {
            let bit = self.decode_bit(&mut probs[offset + node]) as usize;
            node = (node << 1) | bit;
            result |= (bit as u32) << i;
        }
        result
    }
}

// ---------------------------------------------------------------------------
// length decoder
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct LenDecoder {
    choice: u16,
    choice2: u16,
    low: [[u16; 8]; 16], // one 3-bit tree per pos_state (probs[1..8])
    mid: [[u16; 8]; 16],
    high: [u16; 256], // 8-bit tree
}

impl LenDecoder {
    fn new() -> Self {
        Self {
            choice: 0x400,
            choice2: 0x400,
            low: [[0x400; 8]; 16],
            mid: [[0x400; 8]; 16],
            high: [0x400; 256],
        }
    }

    /// Return the length component (0..7 / 8..15 / 16..271) before removing min length(2).
    fn decode(&mut self, rd: &mut RangeDecoder<'_>, pos_state: usize) -> Result<usize> {
        if !rd.decode_bit(&mut self.choice) {
            Ok(rd.bit_tree(&mut self.low[pos_state], 3)? as usize)
        } else if !rd.decode_bit(&mut self.choice2) {
            Ok(rd.bit_tree(&mut self.mid[pos_state], 3)? as usize + 8)
        } else {
            Ok(rd.bit_tree(&mut self.high, 8)? as usize + 16)
        }
    }
}

// ---------------------------------------------------------------------------
// LZMA decode state (can continue across chunks)
// ---------------------------------------------------------------------------

/// LZMA decoder state. Holds a probability model and distance history that continue across chunks.
pub(crate) struct LzmaState {
    lc: u32,
    lp: u32,
    pb: u32,
    literal_probs: Vec<u16>,  // (1 << (lc+lp)) groups, each 0x300
    pos_slot: [[u16; 64]; 4], // 4 6-bit trees
    align: [u16; 16],         // 4-bit reverse tree
    pos_decoders: [u16; 115],
    is_match: [u16; 192],
    is_rep: [u16; 12],
    is_rep_g0: [u16; 12],
    is_rep_g1: [u16; 12],
    is_rep_g2: [u16; 12],
    is_rep0_long: [u16; 192],
    state: usize,
    rep: [usize; 4],
    len_dec: LenDecoder,
    rep_len_dec: LenDecoder,
}

impl LzmaState {
    pub(crate) fn new(lc: u32, lp: u32, pb: u32) -> Result<Self> {
        if lc > 8 || lp > 4 || pb > 4 || lc + lp > 4 {
            return Err(Error::msg(format!(
                "LZMA invalid properties: lc={lc} lp={lp} pb={pb} (requires lc<=8,lp<=4,pb<=4,lc+lp<=4)"
            )));
        }
        let mut s = Self {
            lc,
            lp,
            pb,
            literal_probs: vec![0x400; (1usize << (lc + lp)) * 0x300],
            pos_slot: [[0x400; 64]; 4],
            align: [0x400; 16],
            pos_decoders: [0x400; 115],
            is_match: [0x400; 192],
            is_rep: [0x400; 12],
            is_rep_g0: [0x400; 12],
            is_rep_g1: [0x400; 12],
            is_rep_g2: [0x400; 12],
            is_rep0_long: [0x400; 192],
            state: 0,
            rep: [0; 4],
            len_dec: LenDecoder::new(),
            rep_len_dec: LenDecoder::new(),
        };
        let _ = &mut s; // make ownership explicit
        Ok(s)
    }

    /// Reset the probability model and state (properties may change).
    pub(crate) fn reset(&mut self, lc: u32, lp: u32, pb: u32) -> Result<()> {
        if lc > 8 || lp > 4 || pb > 4 || lc + lp > 4 {
            return Err(Error::msg("LZMA reset invalid properties"));
        }
        self.lc = lc;
        self.lp = lp;
        self.pb = pb;
        self.literal_probs.fill(0x400);
        if self.literal_probs.len() != (1usize << (lc + lp)) * 0x300 {
            self.literal_probs = vec![0x400; (1usize << (lc + lp)) * 0x300];
        }
        self.pos_slot = [[0x400; 64]; 4];
        self.align = [0x400; 16];
        self.pos_decoders = [0x400; 115];
        self.is_match = [0x400; 192];
        self.is_rep = [0x400; 12];
        self.is_rep_g0 = [0x400; 12];
        self.is_rep_g1 = [0x400; 12];
        self.is_rep_g2 = [0x400; 12];
        self.is_rep0_long = [0x400; 192];
        self.state = 0;
        self.rep = [0; 4];
        self.len_dec = LenDecoder::new();
        self.rep_len_dec = LenDecoder::new();
        Ok(())
    }

    pub(crate) fn props(&self) -> (u32, u32, u32) {
        (self.lc, self.lp, self.pb)
    }

    /// Decode a segment of LZMA1 stream, appending to `out` until `out.len() == target_len`.
    /// `out` also serves as dictionary history (matches can reference any position within it).
    pub(crate) fn decode(
        &mut self,
        data: &[u8],
        target_len: usize,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let mut rd = RangeDecoder::new(data)?;
        while out.len() < target_len {
            let pos_state = out.len() & ((1usize << self.pb) - 1);

            // literal or match
            if !rd.decode_bit(&mut self.is_match[(self.state << 4) + pos_state]) {
                let b = self.decode_literal(&mut rd, out)?;
                out.push(b);
                self.state = if self.state < 4 {
                    0
                } else if self.state < 10 {
                    self.state - 3
                } else {
                    self.state - 6
                };
                continue;
            }

            let len: usize;
            if rd.decode_bit(&mut self.is_rep[self.state]) {
                // repeated distance
                if !rd.decode_bit(&mut self.is_rep_g0[self.state]) {
                    if !rd.decode_bit(&mut self.is_rep0_long[(self.state << 4) + pos_state]) {
                        // short rep: length 1
                        self.state = if self.state < 7 { 9 } else { 11 };
                        let dist = self.rep[0] + 1;
                        append_lz(out, 1, dist)?;
                        continue;
                    }
                    // rep0
                } else {
                    let idx = if !rd.decode_bit(&mut self.is_rep_g1[self.state]) {
                        1
                    } else if !rd.decode_bit(&mut self.is_rep_g2[self.state]) {
                        2
                    } else {
                        3
                    };
                    let d = self.rep[idx];
                    for i in (0..idx).rev() {
                        self.rep[i + 1] = self.rep[i];
                    }
                    self.rep[0] = d;
                }
                len = self.rep_len_dec.decode(&mut rd, pos_state)?;
                self.state = if self.state < 7 { 8 } else { 11 };
            } else {
                // new distance
                self.rep[3] = self.rep[2];
                self.rep[2] = self.rep[1];
                self.rep[1] = self.rep[0];
                len = self.len_dec.decode(&mut rd, pos_state)?;
                self.state = if self.state < 7 { 7 } else { 10 };
                let d = self.decode_distance(&mut rd, len)?;
                self.rep[0] = d;
                if d == 0xFFFF_FFFF {
                    // EOS marker
                    break;
                }
            }

            let full_len = len + 2;
            let dist = self.rep[0] + 1;
            append_lz(out, full_len, dist)?;
        }

        if out.len() < target_len {
            return Err(Error::msg(format!(
                "LZMA decompression insufficient: {} < {}",
                out.len(),
                target_len
            )));
        }
        Ok(())
    }

    fn decode_literal(&mut self, rd: &mut RangeDecoder<'_>, out: &[u8]) -> Result<u8> {
        let prev = out.last().copied().unwrap_or(0) as usize;
        let lit_state =
            ((out.len() & ((1usize << self.lp) - 1)) << self.lc) + (prev >> (8 - self.lc));
        let base = lit_state * 0x300;
        let mut result = 1usize;

        if self.state >= 7 {
            // matched literal: use the history byte pointed to by rep[0] as context
            let mpos = out
                .len()
                .checked_sub(self.rep[0] + 1)
                .ok_or_else(|| Error::msg("LZMA matched literal history out of bounds"))?;
            let mut match_byte = *out
                .get(mpos)
                .ok_or_else(|| Error::msg("LZMA matched literal history out of bounds"))?
                as usize;
            while result < 0x100 {
                let match_bit = (match_byte >> 7) & 1;
                match_byte <<= 1;
                let bit = rd
                    .decode_bit(&mut self.literal_probs[base + ((1 + match_bit) << 8) + result])
                    as usize;
                result = (result << 1) | bit;
                if match_bit != bit {
                    break;
                }
            }
        }
        while result < 0x100 {
            let bit = rd.decode_bit(&mut self.literal_probs[base + result]) as usize;
            result = (result << 1) | bit;
        }
        Ok((result - 0x100) as u8)
    }

    fn decode_distance(&mut self, rd: &mut RangeDecoder<'_>, len: usize) -> Result<usize> {
        let len_state = if len > 3 { 3 } else { len };
        let pos_slot = rd.bit_tree(&mut self.pos_slot[len_state], 6)? as usize;
        if pos_slot < 4 {
            return Ok(pos_slot);
        }
        let num_direct = (pos_slot >> 1) - 1;
        // the spec is `(2 | (pos_slot & 1)) << num_direct`; `2 ^ x` gives the same result for 0/1 but is less clear.
        let mut dist = (2 | (pos_slot & 1)) << num_direct;
        if pos_slot < 14 {
            let off = dist - pos_slot;
            dist += rd.reverse_bit_tree(&mut self.pos_decoders, off, num_direct) as usize;
        } else {
            dist += (rd.get(num_direct - 4) as usize) << 4;
            dist += rd.reverse_bit_tree(&mut self.align, 0, 4) as usize;
        }
        Ok(dist)
    }
}

// ---------------------------------------------------------------------------
// Range encoder + LZMA1 encoder (LZMA2 / xz compression write side)
// ---------------------------------------------------------------------------

/// LZMA binary range encoder (strictly symmetric with [`RangeDecoder`]).
struct RangeEncoder {
    low: u64,
    range: u32,
    cache: u8,
    cache_size: u64,
    out: Vec<u8>,
}

impl RangeEncoder {
    fn new() -> Self {
        Self {
            low: 0,
            range: 0xFFFF_FFFF,
            cache: 0,
            cache_size: 1,
            out: Vec::new(),
        }
    }

    #[inline]
    fn shift_low(&mut self) {
        // high 32 bits of low hold the carry; output cache only when low 32 bits < 0xFF000000 or carry exists.
        if (self.low as u32) < 0xFF00_0000 || (self.low >> 32) != 0 {
            let carry = (self.low >> 32) as u8;
            let mut temp = self.cache;
            loop {
                self.out.push(temp.wrapping_add(carry));
                temp = 0xFF;
                self.cache_size -= 1;
                if self.cache_size == 0 {
                    break;
                }
            }
            self.cache = (self.low >> 24) as u8;
        }
        self.cache_size += 1;
        // spec semantics: `low = (UInt32)low << 8` -- must shift-left truncated to 32 bits (the high 8 bits already went to cache);
        // a u64 shift would keep 8 extra bits and misalign the whole bitstream.
        self.low = (self.low as u32).wrapping_shl(8) as u64;
    }

    #[inline]
    fn encode_bit(&mut self, prob: &mut u16, bit: bool) {
        let bound = (self.range >> 11) * (*prob as u32);
        if bit {
            self.low += bound as u64;
            self.range -= bound;
            *prob -= *prob >> 5;
        } else {
            self.range = bound;
            *prob += (0x800u16 - *prob) >> 5;
        }
        while self.range < 0x0100_0000 {
            self.range <<= 8;
            self.shift_low();
        }
    }

    /// direct bit (probability fixed 1/2), for high bits of large distances.
    #[inline]
    fn encode_direct(&mut self, value: u32, nbits: usize) {
        for i in (0..nbits).rev() {
            self.range >>= 1;
            if (value >> i) & 1 != 0 {
                self.low += self.range as u64;
            }
            while self.range < 0x0100_0000 {
                self.range <<= 8;
                self.shift_low();
            }
        }
    }

    /// forward bit tree encode (high bits out first, symmetric with `bit_tree` decode).
    #[inline]
    fn bit_tree(&mut self, probs: &mut [u16], num_bits: usize, value: u32) {
        let mut node = 1usize;
        for i in (0..num_bits).rev() {
            let bit = (value >> i) & 1 != 0;
            self.encode_bit(&mut probs[node], bit);
            node = (node << 1) | bit as usize;
        }
    }

    /// reverse bit tree encode (low bits out first, symmetric with `reverse_bit_tree` decode).
    #[inline]
    fn reverse_bit_tree(&mut self, probs: &mut [u16], offset: usize, num_bits: usize, value: u32) {
        let mut node = 1usize;
        for i in 0..num_bits {
            let bit = (value >> i) & 1 != 0;
            self.encode_bit(&mut probs[offset + node], bit);
            node = (node << 1) | bit as usize;
        }
    }

    /// flush 5 bytes and take the output.
    fn finish(mut self) -> Vec<u8> {
        for _ in 0..5 {
            self.shift_low();
        }
        self.out
    }
}

#[derive(Clone)]
struct LenEncoder {
    choice: u16,
    choice2: u16,
    low: [[u16; 8]; 16],
    mid: [[u16; 8]; 16],
    high: [u16; 256],
}

impl LenEncoder {
    fn new() -> Self {
        Self {
            choice: 0x400,
            choice2: 0x400,
            low: [[0x400; 8]; 16],
            mid: [[0x400; 8]; 16],
            high: [0x400; 256],
        }
    }

    fn encode(&mut self, rc: &mut RangeEncoder, len: usize, pos_state: usize) {
        if len < 8 {
            rc.encode_bit(&mut self.choice, false);
            rc.bit_tree(&mut self.low[pos_state], 3, len as u32);
        } else if len < 16 {
            rc.encode_bit(&mut self.choice, true);
            rc.encode_bit(&mut self.choice2, false);
            rc.bit_tree(&mut self.mid[pos_state], 3, (len - 8) as u32);
        } else {
            rc.encode_bit(&mut self.choice, true);
            rc.encode_bit(&mut self.choice2, true);
            rc.bit_tree(&mut self.high, 8, (len - 16) as u32);
        }
    }
}

/// LZMA1 encoding state. Field-by-field identical probability table layout to [`LzmaState`].
pub(crate) struct LzmaEncoder {
    lc: u32,
    lp: u32,
    pb: u32,
    literal_probs: Vec<u16>,
    pos_slot: [[u16; 64]; 4],
    align: [u16; 16],
    pos_decoders: [u16; 115],
    is_match: [u16; 192],
    is_rep: [u16; 12],
    // the encoder currently produces only new-distance matches (not rep matches); fields are kept to match the decoder layout,
    // so a later rep-match optimization can use them directly.
    #[allow(dead_code)]
    is_rep_g0: [u16; 12],
    #[allow(dead_code)]
    is_rep_g1: [u16; 12],
    #[allow(dead_code)]
    is_rep_g2: [u16; 12],
    #[allow(dead_code)]
    is_rep0_long: [u16; 192],
    state: usize,
    rep: [usize; 4],
    len_enc: LenEncoder,
}

impl LzmaEncoder {
    pub(crate) fn new(lc: u32, lp: u32, pb: u32) -> Result<Self> {
        if lc > 8 || lp > 4 || pb > 4 || lc + lp > 4 {
            return Err(Error::msg(format!(
                "LZMA encoding invalid properties: lc={lc} lp={lp} pb={pb}"
            )));
        }
        Ok(Self {
            lc,
            lp,
            pb,
            literal_probs: vec![0x400; (1usize << (lc + lp)) * 0x300],
            pos_slot: [[0x400; 64]; 4],
            align: [0x400; 16],
            pos_decoders: [0x400; 115],
            is_match: [0x400; 192],
            is_rep: [0x400; 12],
            is_rep_g0: [0x400; 12],
            is_rep_g1: [0x400; 12],
            is_rep_g2: [0x400; 12],
            is_rep0_long: [0x400; 192],
            state: 0,
            rep: [0; 4],
            len_enc: LenEncoder::new(),
        })
    }

    /// LZMA props byte (lc/lp/pb encoded).
    pub(crate) fn props_byte(&self) -> u8 {
        ((self.pb * 5 + self.lp) * 9 + self.lc) as u8
    }

    fn encode_literal(
        &mut self,
        rc: &mut RangeEncoder,
        out: &[u8],
        prev_byte: u8,
        b: u8,
    ) -> Result<()> {
        // when out is empty within a chunk, the literal context must use the previous chunk's last byte,
        // otherwise it disagrees with the decoder's global history view (LZMA2 multi-chunk semantics).
        let prev = if out.is_empty() {
            prev_byte
        } else {
            out[out.len() - 1]
        } as usize;
        let lit_state =
            ((out.len() & ((1usize << self.lp) - 1)) << self.lc) + (prev >> (8 - self.lc));
        let base = lit_state * 0x300;
        let byte = b as usize;
        let mut node = 1usize;
        let mut bitpos: i32 = 7;

        if self.state >= 7 {
            // matched literal: context consistent with the decoder (history byte pointed to by rep[0]).
            // note match_byte stays usize without truncation -- consistent with the decoder's `match_byte <<= 1`,
            // so `>> 7` extracts bits 7..0 of the original byte in order.
            let mpos = out
                .len()
                .checked_sub(self.rep[0] + 1)
                .ok_or_else(|| Error::msg("LZMA encoding matched literal history out of bounds"))?;
            let mut match_byte = *out
                .get(mpos)
                .ok_or_else(|| Error::msg("LZMA encoding matched literal history out of bounds"))?
                as usize;
            while node < 0x100 {
                let match_bit = (match_byte >> 7) & 1;
                match_byte <<= 1;
                let bit = (byte >> bitpos) & 1;
                rc.encode_bit(
                    &mut self.literal_probs[base + ((1 + match_bit) << 8) + node],
                    bit != 0,
                );
                node = (node << 1) | bit;
                bitpos -= 1;
                if match_bit != bit {
                    break;
                }
            }
        }
        while node < 0x100 {
            let bit = (byte >> bitpos) & 1;
            rc.encode_bit(&mut self.literal_probs[base + node], bit != 0);
            node = (node << 1) | bit;
            bitpos -= 1;
        }
        Ok(())
    }

    /// Encode one symbol as a literal.
    fn sym_literal(
        &mut self,
        rc: &mut RangeEncoder,
        out: &[u8],
        prev_byte: u8,
        b: u8,
    ) -> Result<()> {
        let pos_state = out.len() & ((1usize << self.pb) - 1);
        rc.encode_bit(&mut self.is_match[(self.state << 4) + pos_state], false);
        self.encode_literal(rc, out, prev_byte, b)?;
        self.state = if self.state < 4 {
            0
        } else if self.state < 10 {
            self.state - 3
        } else {
            self.state - 6
        };
        Ok(())
    }

    /// Encode a "new distance" match (dist0 is 0-based distance).
    fn sym_match(
        &mut self,
        rc: &mut RangeEncoder,
        out: &[u8],
        len: usize,
        dist0: usize,
    ) -> Result<()> {
        let pos_state = out.len() & ((1usize << self.pb) - 1);
        rc.encode_bit(&mut self.is_match[(self.state << 4) + pos_state], true);
        rc.encode_bit(&mut self.is_rep[self.state], false);

        self.rep[3] = self.rep[2];
        self.rep[2] = self.rep[1];
        self.rep[1] = self.rep[0];
        self.rep[0] = dist0;

        let len0 = len - 2;
        self.len_enc.encode(rc, len0, pos_state);
        self.encode_distance(rc, dist0, len0);
        self.state = if self.state < 7 { 7 } else { 10 };
        Ok(())
    }

    fn encode_distance(&mut self, rc: &mut RangeEncoder, dist0: usize, len0: usize) {
        let len_state = len0.min(3);
        let (slot, num_direct) = pos_slot_of(dist0);
        rc.bit_tree(&mut self.pos_slot[len_state], 6, slot as u32);
        if slot < 4 {
            return;
        }
        let base = (2 | (slot & 1)) << num_direct;
        let rem = dist0 - base;
        if slot < 14 {
            rc.reverse_bit_tree(&mut self.pos_decoders, base - slot, num_direct, rem as u32);
        } else {
            rc.encode_direct((rem >> 4) as u32, num_direct - 4);
            rc.reverse_bit_tree(&mut self.align, 0, 4, (rem & 0xF) as u32);
        }
    }

    /// Compress a whole block of data (single chunk, no history outside the chunk), returning an LZMA1 stream.
    /// `prev_byte` is the last byte before the chunk start (0 for the first chunk), for literal context.
    pub(crate) fn compress_block(&mut self, data: &[u8], prev_byte: u8) -> Result<Vec<u8>> {
        const HASH_BITS: u32 = 15;
        const HASH_SIZE: usize = 1 << HASH_BITS;
        const MIN_MATCH: usize = 3;
        const MAX_MATCH: usize = 273;
        const MAX_CHAIN: usize = 48;

        let mut rc = RangeEncoder::new();
        let mut head = vec![u32::MAX; HASH_SIZE];
        let mut prev = vec![u32::MAX; data.len().max(1)];

        let hash_at = |p: usize| -> usize {
            let v = (data[p] as u32) | ((data[p + 1] as u32) << 8) | ((data[p + 2] as u32) << 16);
            (v.wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS)) as usize
        };

        let mut pos = 0usize;
        while pos < data.len() {
            let mut best_len = 0usize;
            let mut best_dist = 0usize;
            if pos + MIN_MATCH <= data.len() {
                let h = hash_at(pos);
                let mut cand = head[h];
                let mut chain = 0usize;
                while cand != u32::MAX && chain < MAX_CHAIN {
                    let c = cand as usize;
                    if c >= pos {
                        break;
                    }
                    let dist0 = pos - c - 1;
                    if dist0 >= (1usize << 21) {
                        break; // beyond this implementation's dictionary range
                    }
                    let max = MAX_MATCH.min(data.len() - pos);
                    let mut ml = 0usize;
                    while ml < max && data[c + ml] == data[pos + ml] {
                        ml += 1;
                    }
                    if ml > best_len {
                        best_len = ml;
                        best_dist = dist0;
                        if ml >= MAX_MATCH {
                            break;
                        }
                    }
                    cand = prev[c];
                    chain += 1;
                }
            }

            if best_len >= MIN_MATCH {
                self.sym_match(&mut rc, &data[..pos], best_len, best_dist)?;
                let end = (pos + best_len).min(data.len());
                let mut q = pos;
                while q < end {
                    if q + MIN_MATCH <= data.len() {
                        let h = hash_at(q);
                        prev[q] = head[h];
                        head[h] = q as u32;
                    }
                    q += 1;
                }
                pos += best_len;
            } else {
                self.sym_literal(&mut rc, &data[..pos], prev_byte, data[pos])?;
                if pos + MIN_MATCH <= data.len() {
                    let h = hash_at(pos);
                    prev[pos] = head[h];
                    head[h] = pos as u32;
                }
                pos += 1;
            }
        }
        Ok(rc.finish())
    }
}

/// Compute pos_slot and the number of direct bits from a 0-based distance.
fn pos_slot_of(dist0: usize) -> (usize, usize) {
    if dist0 < 4 {
        return (dist0, 0);
    }
    let n = (usize::BITS - 1 - dist0.leading_zeros()) as usize; // floor(log2)
    let slot = (n << 1) | ((dist0 >> (n - 1)) & 1);
    let num_direct = (slot >> 1) - 1;
    (slot, num_direct)
}

/// Rolling-copy LZ match: dist is 1-based distance (1 = previous byte), supports overlap.
fn append_lz(out: &mut Vec<u8>, len: usize, dist: usize) -> Result<()> {
    if dist == 0 || dist > out.len() {
        return Err(Error::msg(format!(
            "LZMA distance out of bounds: dist={dist}, history={}",
            out.len()
        )));
    }
    let start = out.len() - dist;
    for i in 0..len {
        let b = out[start + i];
        out.push(b);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_init_and_reset() {
        let mut s = LzmaState::new(3, 0, 2).unwrap();
        assert_eq!(s.props(), (3, 0, 2));
        s.reset(2, 1, 2).unwrap();
        assert_eq!(s.props(), (2, 1, 2));
        assert!(
            LzmaState::new(5, 0, 2).is_err(),
            "lc+lp>4 should be rejected"
        );
    }

    #[test]
    fn append_lz_overlap() {
        let mut out = b"abc".to_vec();
        append_lz(&mut out, 6, 1).unwrap();
        assert_eq!(out, b"abccccccc");
    }

    #[test]
    fn append_lz_rejects_bad_dist() {
        let mut out = b"a".to_vec();
        assert!(append_lz(&mut out, 1, 5).is_err());
    }
}
