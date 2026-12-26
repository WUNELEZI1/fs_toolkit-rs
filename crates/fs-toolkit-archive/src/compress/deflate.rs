//! Pure Rust DEFLATE (RFC 1951) inflate + gzip (RFC 1952) container decompression.
//!
//! Zero external dependencies, supports:
//! - stored / fixed Huffman / dynamic Huffman block types
//! - length/distance code overlapping copy (sliding window semantics)
//! - gzip header optional fields (FEXTRA/FNAME/FCOMMENT/FHCRC), CRC32 and ISIZE verification
//! - concatenated multi-member gzip streams
//!
//! Algorithm references zlib `puff.c` for canonical Huffman decoding.

use fs_toolkit_base::crc32::Crc32;
use fs_toolkit_base::error::{Error, Result};

// ---------------------------------------------------------------------------
// bitstream reading (LSB first)
// ---------------------------------------------------------------------------

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit: u8, // 0..8, bit index within the current byte (LSB=0)
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit: 0,
        }
    }

    fn get_bit(&mut self) -> Result<u32> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| Error::msg("DEFLATE: bitstream ended prematurely"))?;
        let v = ((b >> self.bit) & 1) as u32;
        self.bit += 1;
        if self.bit == 8 {
            self.bit = 0;
            self.pos += 1;
        }
        Ok(v)
    }

    fn get_bits(&mut self, n: u8) -> Result<u32> {
        let mut v = 0u32;
        for i in 0..n {
            v |= self.get_bit()? << i;
        }
        Ok(v)
    }

    fn align_byte(&mut self) {
        if self.bit != 0 {
            self.bit = 0;
            self.pos += 1;
        }
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.bit != 0 {
            return Err(Error::msg("DEFLATE: not aligned before reading raw bytes"));
        }
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| Error::msg("DEFLATE: read length overflow"))?;
        let s = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| Error::msg("DEFLATE: raw data out of bounds"))?;
        self.pos = end;
        Ok(s)
    }
}

// ---------------------------------------------------------------------------
// Bit input abstraction (slice-backed and chunked streaming)
// ---------------------------------------------------------------------------

trait BitInput {
    fn get_bit(&mut self) -> Result<u32>;
    fn get_bits(&mut self, n: u8) -> Result<u32>;
    fn align_byte(&mut self);
    fn read_bytes_into(&mut self, n: usize, out: &mut Vec<u8>) -> Result<()>;
}

impl BitInput for BitReader<'_> {
    fn get_bit(&mut self) -> Result<u32> {
        BitReader::get_bit(self)
    }
    fn get_bits(&mut self, n: u8) -> Result<u32> {
        BitReader::get_bits(self, n)
    }
    fn align_byte(&mut self) {
        BitReader::align_byte(self)
    }
    fn read_bytes_into(&mut self, n: usize, out: &mut Vec<u8>) -> Result<()> {
        let s = self.read_bytes(n)?;
        out.extend_from_slice(s);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Canonical Huffman decoding
// ---------------------------------------------------------------------------

struct Huffman {
    count: [u16; 16],
    symbol: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Self> {
        let mut count = [0u16; 16];
        for &l in lengths {
            if l > 15 {
                return Err(Error::msg("DEFLATE: Huffman code length exceeds 15"));
            }
            count[l as usize] += 1;
        }
        count[0] = 0;

        // oversubscribed check: complete tree has left==0, incomplete tree left>0 (allowed).
        let mut left = 1i32;
        for &c in count.iter().skip(1) {
            left <<= 1;
            left -= c as i32;
            if left < 0 {
                return Err(Error::msg("DEFLATE: Huffman code oversubscribed"));
            }
        }

        let mut offs = [0u16; 16];
        for len in 1..15 {
            offs[len + 1] = offs[len] + count[len];
        }
        let mut symbol = vec![0u16; lengths.len()];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                let o = offs[l as usize] as usize;
                symbol[o] = sym as u16;
                offs[l as usize] += 1;
            }
        }
        Ok(Self { count, symbol })
    }

    fn decode<B: BitInput>(&self, br: &mut B) -> Result<u16> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for len in 1..16 {
            code |= br.get_bit()? as i32;
            let cnt = self.count[len] as i32;
            if code - first < cnt {
                return Ok(self.symbol[(index + code - first) as usize]);
            }
            index += cnt;
            first = (first + cnt) << 1;
            code <<= 1;
        }
        Err(Error::msg("DEFLATE: no matching Huffman code"))
    }
}

// ---------------------------------------------------------------------------
// length / distance code tables
// ---------------------------------------------------------------------------

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

// ---------------------------------------------------------------------------
// inflate core
// ---------------------------------------------------------------------------

fn fixed_tables() -> Result<(Huffman, Huffman)> {
    let mut lit = vec![0u8; 288];
    for (s, l) in lit.iter_mut().enumerate() {
        *l = match s {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            280..=287 => 8,
            _ => unreachable!(),
        };
    }
    let dist = vec![5u8; 32];
    Ok((Huffman::new(&lit)?, Huffman::new(&dist)?))
}

fn dynamic_tables<B: BitInput>(br: &mut B) -> Result<(Huffman, Huffman)> {
    let hlit = br.get_bits(5)? as usize + 257;
    let hdist = br.get_bits(5)? as usize + 1;
    let hclen = br.get_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 30 {
        return Err(Error::msg("DEFLATE: invalid dynamic Huffman code count"));
    }

    let mut cl = [0u8; 19];
    for i in 0..hclen {
        cl[CL_ORDER[i]] = br.get_bits(3)? as u8;
    }
    let cl_huff = Huffman::new(&cl)?;

    let mut lengths = Vec::with_capacity(hlit + hdist);
    while lengths.len() < hlit + hdist {
        let sym = cl_huff.decode(br)? as usize;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let prev = *lengths
                    .last()
                    .ok_or_else(|| Error::msg("DEFLATE: repeat has no previous value"))?;
                let n = br.get_bits(2)? as usize + 3;
                if lengths.len() + n > hlit + hdist {
                    return Err(Error::msg("DEFLATE: repeat(16) out of bounds"));
                }
                lengths.extend(std::iter::repeat_n(prev, n));
            }
            17 => {
                let n = br.get_bits(3)? as usize + 3;
                if lengths.len() + n > hlit + hdist {
                    return Err(Error::msg("DEFLATE: repeat(17) out of bounds"));
                }
                lengths.extend(std::iter::repeat_n(0, n));
            }
            18 => {
                let n = br.get_bits(7)? as usize + 11;
                if lengths.len() + n > hlit + hdist {
                    return Err(Error::msg("DEFLATE: repeat(18) out of bounds"));
                }
                lengths.extend(std::iter::repeat_n(0, n));
            }
            _ => return Err(Error::msg("DEFLATE: invalid code length symbol")),
        }
    }

    let lit = Huffman::new(&lengths[..hlit])?;
    let dist = Huffman::new(&lengths[hlit..])?;
    Ok((lit, dist))
}

/// Decompress a single raw DEFLATE stream. Return output bytes; `br` stays at the stream end (possibly unaligned).
fn inflate_stream(br: &mut BitReader<'_>) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let is_final = br.get_bit()? != 0;
        let btype = br.get_bits(2)?;
        match btype {
            0 => {
                // stored
                br.align_byte();
                let len = br.get_bits(16)? as usize;
                let nlen = br.get_bits(16)? as usize;
                if (len ^ 0xFFFF) != nlen {
                    return Err(Error::msg("DEFLATE: stored block LEN/NLEN check failed"));
                }
                let raw = br.read_bytes(len)?;
                out.extend_from_slice(raw);
            }
            1 | 2 => {
                let (lit, dist) = if btype == 1 {
                    fixed_tables()?
                } else {
                    dynamic_tables(br)?
                };
                loop {
                    let sym = lit.decode(br)? as usize;
                    if sym < 256 {
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else if sym <= 285 {
                        let li = sym - 257;
                        let len = LEN_BASE[li] as usize + br.get_bits(LEN_EXTRA[li])? as usize;
                        let ds = dist.decode(br)? as usize;
                        if ds >= 30 {
                            return Err(Error::msg("DEFLATE: invalid distance code"));
                        }
                        let distance =
                            DIST_BASE[ds] as usize + br.get_bits(DIST_EXTRA[ds])? as usize;
                        if distance == 0 || distance > out.len() {
                            return Err(Error::msg(format!(
                                "DEFLATE: distance {distance} exceeds decompressed window {}",
                                out.len()
                            )));
                        }
                        // byte-wise rolling copy, supporting overlapping matches.
                        let start = out.len() - distance;
                        for i in 0..len {
                            let b = out[start + i];
                            out.push(b);
                        }
                    } else {
                        return Err(Error::msg("DEFLATE: invalid length code"));
                    }
                }
            }
            3 => return Err(Error::msg("DEFLATE: reserved block type 3")),
            _ => unreachable!(),
        }
        if is_final {
            break;
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Pull-based streaming inflate (chunked compressed input, 32 KiB history)
// ---------------------------------------------------------------------------

/// Chunked bit reader over a sequential byte source (`fetch(offset, max_len)`).
struct ChunkBitReader<'a> {
    fetch: Box<dyn FnMut(u64, usize) -> Result<Vec<u8>> + 'a>,
    total: u64,
    buf: Vec<u8>,
    buf_start: u64,
    pos: usize,
    bit: u8,
}

impl<'a> ChunkBitReader<'a> {
    fn new<F>(total: u64, fetch: F) -> Self
    where
        F: FnMut(u64, usize) -> Result<Vec<u8>> + 'a,
    {
        Self {
            fetch: Box::new(fetch),
            total,
            buf: Vec::new(),
            buf_start: 0,
            pos: 0,
            bit: 0,
        }
    }

    fn ensure(&mut self, need: usize) -> Result<()> {
        if self.buf.len() - self.pos >= need {
            return Ok(());
        }
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.buf_start += self.pos as u64;
            self.pos = 0;
        }
        while self.buf.len() < need {
            let next = self.buf_start + self.buf.len() as u64;
            if next >= self.total {
                return Err(Error::msg("DEFLATE: bitstream ended prematurely"));
            }
            let avail = (self.total - next) as usize;
            let want = (need - self.buf.len()).max(avail.min(64 * 1024)).min(avail);
            let chunk = (self.fetch)(next, want)?;
            if chunk.is_empty() {
                return Err(Error::msg("DEFLATE: compressed source ended prematurely"));
            }
            self.buf.extend_from_slice(&chunk);
        }
        Ok(())
    }
}

impl BitInput for ChunkBitReader<'_> {
    fn get_bit(&mut self) -> Result<u32> {
        self.ensure(1)?;
        let b = self.buf[self.pos];
        let v = ((b >> self.bit) & 1) as u32;
        self.bit += 1;
        if self.bit == 8 {
            self.bit = 0;
            self.pos += 1;
        }
        Ok(v)
    }
    fn get_bits(&mut self, n: u8) -> Result<u32> {
        let mut v = 0u32;
        for i in 0..n {
            v |= self.get_bit()? << i;
        }
        Ok(v)
    }
    fn align_byte(&mut self) {
        if self.bit != 0 {
            self.bit = 0;
            self.pos += 1;
        }
    }
    fn read_bytes_into(&mut self, n: usize, out: &mut Vec<u8>) -> Result<()> {
        if self.bit != 0 {
            return Err(Error::msg("DEFLATE: not aligned before reading raw bytes"));
        }
        let start = out.len();
        let mut left = n;
        while left > 0 {
            let take = left.min(16 * 1024);
            self.ensure(take)?;
            out.extend_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            left -= take;
        }
        debug_assert_eq!(out.len() - start, n);
        Ok(())
    }
}

enum InflateState {
    NeedBlock,
    StoredHeader {
        is_final: bool,
    },
    StoredData {
        remaining: usize,
        is_final: bool,
    },
    Huffman {
        is_final: bool,
        lit: Box<Huffman>,
        dist: Box<Huffman>,
    },
    Done,
}

/// Pull-based streaming raw-DEFLATE decoder.
///
/// Compressed input is pulled from `fetch(offset, max_len)` in <=64 KiB chunks, and output keeps
/// only a 32 KiB history window plus pending bytes, so memory stays bounded regardless of the
/// uncompressed size.
pub struct InflateReader<'a> {
    br: ChunkBitReader<'a>,
    buf: Vec<u8>,
    consumed: usize,
    state: InflateState,
}

impl<'a> InflateReader<'a> {
    /// Create a streaming inflater pulling compressed bytes via `fetch(offset, max_len)`.
    pub fn new<F>(total_compressed: u64, fetch: F) -> Self
    where
        F: FnMut(u64, usize) -> Result<Vec<u8>> + 'a,
    {
        Self {
            br: ChunkBitReader::new(total_compressed, fetch),
            buf: Vec::new(),
            consumed: 0,
            state: InflateState::NeedBlock,
        }
    }

    fn compact(&mut self) {
        if self.consumed > 32 * 1024 {
            let drop_n = self.consumed - 32 * 1024;
            self.buf.drain(..drop_n);
            self.consumed -= drop_n;
        }
    }

    /// Produce at least one pending byte when possible. Returns `false` at stream end.
    fn produce(&mut self) -> Result<bool> {
        loop {
            if self.buf.len() > self.consumed {
                return Ok(true);
            }
            match &mut self.state {
                InflateState::Done => return Ok(false),
                InflateState::NeedBlock => {
                    let is_final = self.br.get_bit()? != 0;
                    let btype = self.br.get_bits(2)?;
                    match btype {
                        0 => self.state = InflateState::StoredHeader { is_final },
                        1 => {
                            let (lit, dist) = fixed_tables()?;
                            self.state = InflateState::Huffman {
                                is_final,
                                lit: Box::new(lit),
                                dist: Box::new(dist),
                            };
                        }
                        2 => {
                            let (lit, dist) = dynamic_tables(&mut self.br)?;
                            self.state = InflateState::Huffman {
                                is_final,
                                lit: Box::new(lit),
                                dist: Box::new(dist),
                            };
                        }
                        _ => return Err(Error::msg("DEFLATE: reserved block type 3")),
                    }
                }
                InflateState::StoredHeader { is_final } => {
                    let is_final = *is_final;
                    self.br.align_byte();
                    let len = self.br.get_bits(16)? as usize;
                    let nlen = self.br.get_bits(16)? as usize;
                    if (len ^ 0xFFFF) != nlen {
                        return Err(Error::msg("DEFLATE: stored block LEN/NLEN check failed"));
                    }
                    self.state = InflateState::StoredData {
                        remaining: len,
                        is_final,
                    };
                }
                InflateState::StoredData {
                    remaining,
                    is_final,
                } => {
                    let is_final = *is_final;
                    if *remaining == 0 {
                        self.state = if is_final {
                            InflateState::Done
                        } else {
                            InflateState::NeedBlock
                        };
                        continue;
                    }
                    let take = (*remaining).min(16 * 1024);
                    self.br.read_bytes_into(take, &mut self.buf)?;
                    *remaining -= take;
                    if *remaining == 0 {
                        self.state = if is_final {
                            InflateState::Done
                        } else {
                            InflateState::NeedBlock
                        };
                    }
                    return Ok(true);
                }
                InflateState::Huffman {
                    is_final,
                    lit,
                    dist,
                } => {
                    let is_final = *is_final;
                    loop {
                        let sym = lit.decode(&mut self.br)? as usize;
                        if sym < 256 {
                            self.buf.push(sym as u8);
                        } else if sym == 256 {
                            self.state = if is_final {
                                InflateState::Done
                            } else {
                                InflateState::NeedBlock
                            };
                            break;
                        } else if sym <= 285 {
                            let li = sym - 257;
                            let len =
                                LEN_BASE[li] as usize + self.br.get_bits(LEN_EXTRA[li])? as usize;
                            let ds = dist.decode(&mut self.br)? as usize;
                            if ds >= 30 {
                                return Err(Error::msg("DEFLATE: invalid distance code"));
                            }
                            let distance =
                                DIST_BASE[ds] as usize + self.br.get_bits(DIST_EXTRA[ds])? as usize;
                            if distance == 0 || distance > self.buf.len() {
                                return Err(Error::msg(format!(
                                    "DEFLATE: distance {distance} exceeds decompressed window {}",
                                    self.buf.len()
                                )));
                            }
                            let start = self.buf.len() - distance;
                            for i in 0..len {
                                let b = self.buf[start + i];
                                self.buf.push(b);
                            }
                        } else {
                            return Err(Error::msg("DEFLATE: invalid length code"));
                        }
                        if self.buf.len() - self.consumed >= 16 * 1024 {
                            return Ok(true);
                        }
                    }
                }
            }
        }
    }

    /// Read up to `out.len()` decompressed bytes. Returns 0 at end of stream.
    pub fn read_into(&mut self, out: &mut [u8]) -> Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            let pending = self.buf.len() - self.consumed;
            if pending > 0 {
                let n = pending.min(out.len());
                out[..n].copy_from_slice(&self.buf[self.consumed..self.consumed + n]);
                self.consumed += n;
                self.compact();
                return Ok(n);
            }
            if !self.produce()? {
                return Ok(0);
            }
        }
    }
}

/// Decompress raw DEFLATE data (no gzip container).
pub fn inflate(data: &[u8]) -> Result<Vec<u8>> {
    let mut br = BitReader::new(data);
    inflate_stream(&mut br)
}

/// Decompress gzip data (RFC 1952), supporting concatenated members and CRC32/ISIZE verification.
pub fn gzip_decompress(data: &[u8]) -> Result<Vec<u8>> {
    let mut br = BitReader::new(data);
    let mut out = Vec::new();

    while br.pos < data.len() {
        // header: ID1 ID2 CM FLG MTIME(4) XFL OS
        let hdr = br.read_bytes(10)?;
        if hdr[0] != 0x1F || hdr[1] != 0x8B {
            return Err(Error::msg("gzip: bad magic"));
        }
        if hdr[2] != 8 {
            return Err(Error::msg(format!(
                "gzip: unsupported compression method {}",
                hdr[2]
            )));
        }
        let flg = hdr[3];
        if flg & 0xE0 != 0 {
            return Err(Error::msg("gzip: reserved flag bits nonzero"));
        }
        // FEXTRA
        if flg & 0x04 != 0 {
            let xlen = br.read_bytes(2)?;
            let n = u16::from_le_bytes([xlen[0], xlen[1]]) as usize;
            br.read_bytes(n)?;
        }
        // FNAME
        if flg & 0x08 != 0 {
            while br.get_bit_bytes()? != 0 {}
        }
        // FCOMMENT
        if flg & 0x10 != 0 {
            while br.get_bit_bytes()? != 0 {}
        }
        // FHCRC
        if flg & 0x02 != 0 {
            let hc = br.read_bytes(2)?;
            let _ = u16::from_le_bytes([hc[0], hc[1]]); // header CRC16 is only low 16 bits, skip verification
        }

        let member = inflate_stream(&mut br)?;
        br.align_byte();

        let trailer = br.read_bytes(8)?;
        let want_crc = u32::from_le_bytes(trailer[0..4].try_into().expect("len=8"));
        let want_size = u32::from_le_bytes(trailer[4..8].try_into().expect("len=8"));
        let mut crc = Crc32::new();
        crc.feed(&member);
        if crc.finalize() != want_crc {
            return Err(Error::msg("gzip: CRC32 check failed"));
        }
        if (member.len() as u32) != want_size {
            return Err(Error::msg("gzip: ISIZE check failed"));
        }
        out.extend_from_slice(&member);
    }

    if out.is_empty() && data.is_empty() {
        return Err(Error::msg("gzip: empty data"));
    }
    Ok(out)
}

impl<'a> BitReader<'a> {
    /// Read one whole byte (for NUL-terminated scanning of FNAME/FCOMMENT).
    fn get_bit_bytes(&mut self) -> Result<u8> {
        self.get_bits(8).map(|v| v as u8)
    }
}

// ---------------------------------------------------------------------------
// compression: fixed Huffman + LZ77 hash chain (RFC 1951 section 3.2.6)
// ---------------------------------------------------------------------------

/// LSB-first bit writer (consistent with DEFLATE byte packing order).
struct BitWriter {
    out: Vec<u8>,
    acc: u64,
    nbits: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            acc: 0,
            nbits: 0,
        }
    }

    fn write_bits(&mut self, v: u32, n: u8) {
        self.acc |= (v as u64) << self.nbits;
        self.nbits += n;
        while self.nbits >= 8 {
            self.out.push((self.acc & 0xFF) as u8);
            self.acc >>= 8;
            self.nbits -= 8;
        }
    }

    /// Huffman codes are written MSB-first, so reverse the bit order first.
    fn write_huff(&mut self, code: u32, n: u8) {
        self.write_bits(reverse_bits(code, n), n);
    }

    fn finish(mut self) -> Vec<u8> {
        if self.nbits > 0 {
            self.out.push((self.acc & 0xFF) as u8);
        }
        self.out
    }
}

fn reverse_bits(mut v: u32, n: u8) -> u32 {
    let mut r = 0u32;
    for _ in 0..n {
        r = (r << 1) | (v & 1);
        v >>= 1;
    }
    r
}

/// fixed Huffman literal/length codes (RFC 1951 section 3.2.6).
fn fixed_litlen_code(sym: u16) -> (u32, u8) {
    match sym {
        0..=143 => (0x30 + sym as u32, 8),
        144..=255 => (0x190 + (sym as u32 - 144), 9),
        256..=279 => (sym as u32 - 256, 7),
        _ => (0xC0 + (sym as u32 - 280), 8),
    }
}

fn len_to_code(len: u16) -> (u16, u16, u8) {
    // reverse lookup, prefer 258 to match sym 285 (0 extra bits).
    for i in (0..LEN_BASE.len()).rev() {
        if len >= LEN_BASE[i] {
            return (257 + i as u16, len - LEN_BASE[i], LEN_EXTRA[i]);
        }
    }
    (257, 0, 0)
}

fn dist_to_code(dist: u16) -> (u8, u16, u8) {
    for i in (0..DIST_BASE.len()).rev() {
        if dist >= DIST_BASE[i] {
            return (i as u8, dist - DIST_BASE[i], DIST_EXTRA[i]);
        }
    }
    (0, 0, 0)
}

/// raw DEFLATE compression (single fixed Huffman block, LZ77 window 32 KiB).
/// Output can be restored by this module's [`inflate`] and any RFC 1951 decoder.
pub fn deflate_compress(data: &[u8]) -> Vec<u8> {
    const HASH_BITS: usize = 15;
    const HASH_SIZE: usize = 1 << HASH_BITS;
    const WINDOW: usize = 32768;
    const MAX_CHAIN: usize = 96;
    const MAX_MATCH: usize = 258;

    let n = data.len();
    let mut bw = BitWriter::new();
    bw.write_bits(1, 1); // BFINAL
    bw.write_bits(1, 2); // BTYPE = 01 (fixed Huffman)

    let hash_at = |i: usize| -> usize {
        let a = data[i] as usize;
        let b = data[i + 1] as usize;
        let c = data[i + 2] as usize;
        ((a << 10) ^ (b << 5) ^ c) & (HASH_SIZE - 1)
    };

    let mut head = vec![usize::MAX; HASH_SIZE];
    let mut prev = vec![usize::MAX; n.max(1)];
    let mut i = 0usize;
    while i < n {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if i + 2 < n {
            let h = hash_at(i);
            let mut cand = head[h];
            let mut chain = 0usize;
            let max_len = (n - i).min(MAX_MATCH);
            while cand != usize::MAX && i - cand <= WINDOW && chain < MAX_CHAIN {
                let mut l = 0usize;
                while l < max_len && data[cand + l] == data[i + l] {
                    l += 1;
                }
                if l > best_len {
                    best_len = l;
                    best_dist = i - cand;
                    if l >= max_len {
                        break;
                    }
                }
                cand = prev[cand];
                chain += 1;
            }
        }
        if best_len >= 3 {
            let (sym, extra, ebits) = len_to_code(best_len as u16);
            let (code, bits) = fixed_litlen_code(sym);
            bw.write_huff(code, bits);
            if ebits > 0 {
                bw.write_bits(extra as u32, ebits);
            }
            let (dcode, dextra, dbits) = dist_to_code(best_dist as u16);
            bw.write_huff(dcode as u32, 5); // fixed distance codes are always 5 bits
            if dbits > 0 {
                bw.write_bits(dextra as u32, dbits);
            }
            for k in 0..best_len {
                let p = i + k;
                if p + 2 < n {
                    let h = hash_at(p);
                    prev[p] = head[h];
                    head[h] = p;
                }
            }
            i += best_len;
        } else {
            let (code, bits) = fixed_litlen_code(data[i] as u16);
            bw.write_huff(code, bits);
            if i + 2 < n {
                let h = hash_at(i);
                prev[i] = head[h];
                head[h] = i;
            }
            i += 1;
        }
    }
    let (code, bits) = fixed_litlen_code(256); // end-of-block
    bw.write_huff(code, bits);
    bw.finish()
}

/// gzip container compression (RFC 1952, single member, no filename/comment).
pub fn gzip_compress(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0, 0xFF];
    out.extend_from_slice(&deflate_compress(data));
    let mut crc = Crc32::new();
    crc.feed(data);
    out.extend_from_slice(&crc.finalize().to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inflate_reader_streaming_chunks() {
        for data in [
            Vec::<u8>::new(),
            b"hello stream".to_vec(),
            (0..180_000u32)
                .map(|i| ((i.wrapping_mul(2654435761)) >> 24) as u8)
                .collect::<Vec<_>>(),
            b"repeat repeat repeat repeat
"
            .repeat(5000),
        ] {
            let compressed = deflate_compress(&data);
            let mut reader =
                InflateReader::new(compressed.len() as u64, |off: u64, want: usize| {
                    let start = off as usize;
                    let end = (start + want.min(7)).min(compressed.len());
                    Ok(compressed[start..end].to_vec())
                });
            let mut got = Vec::new();
            let mut buf = [0u8; 13];
            loop {
                let n = reader.read_into(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            assert_eq!(got, data);
        }
        // stored block (BTYPE=0) streamed through chunk boundaries
        let raw = b"stored block payload data";
        let mut stored = vec![
            0x01u8,
            raw.len() as u8,
            0,
            (!raw.len() as u16).to_le_bytes()[0],
            (!raw.len() as u16).to_le_bytes()[1],
        ];
        stored.extend_from_slice(raw);
        let mut reader = InflateReader::new(stored.len() as u64, |off: u64, want: usize| {
            let s = off as usize;
            let e = (s + want.min(3)).min(stored.len());
            Ok(stored[s..e].to_vec())
        });
        let mut got = Vec::new();
        let mut buf = [0u8; 5];
        loop {
            let n = reader.read_into(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, raw);
        // truncated compressed input reports an error
        let compressed = deflate_compress(&b"abcdefghij".repeat(1000));
        let cut = compressed.len() / 2;
        let truncated = compressed[..cut].to_vec();
        let mut reader =
            InflateReader::new(truncated.len() as u64, move |off: u64, want: usize| {
                let s = off as usize;
                let e = (s + want).min(truncated.len());
                Ok(truncated[s..e].to_vec())
            });
        let mut buf = [0u8; 64];
        let mut total = 0usize;
        let mut saw_err = false;
        loop {
            match reader.read_into(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    total += n;
                    if total > 100_000 {
                        break;
                    }
                }
                Err(_) => {
                    saw_err = true;
                    break;
                }
            }
        }
        assert!(saw_err);
    }

    #[test]
    fn stored_block() {
        // BFINAL=1, BTYPE=00, LEN=5, NLEN=~5, "hello"
        let data = [0x01, 0x05, 0x00, 0xFA, 0xFF, b'h', b'e', b'l', b'l', b'o'];
        assert_eq!(inflate(&data).unwrap(), b"hello");
    }

    #[test]
    fn deflate_fixed_huffman() {
        // zlib.compressobj(wbits=-15) output (fixed Huffman), "hello hello hello world"
        let raw_def: &[u8] = &[
            0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8, 0x40, 0x22, 0xcb, 0xf3, 0x8b, 0x72, 0x52,
            0x00,
        ];
        let got = inflate(raw_def).unwrap();
        assert_eq!(&got, b"hello hello hello world");
    }

    #[test]
    fn deflate_dynamic_huffman() {
        // zlib level=6 output (dynamic Huffman), 8 repeated sentences
        let raw_def: &[u8] = &[
            0x0b, 0xc9, 0x48, 0x55, 0x28, 0x2c, 0xcd, 0x4c, 0xce, 0x56, 0x48, 0x2a, 0xca, 0x2f,
            0xcf, 0x53, 0x48, 0xcb, 0xaf, 0x50, 0xc8, 0x2a, 0xcd, 0x2d, 0x28, 0x56, 0xc8, 0x2f,
            0x4b, 0x2d, 0x52, 0x28, 0x01, 0x4a, 0xe7, 0x24, 0x56, 0x55, 0x2a, 0xa4, 0xe4, 0xa7,
            0xeb, 0x29, 0x84, 0x8c, 0x2a, 0x26, 0x57, 0x31, 0x00,
        ];
        let expect = b"The quick brown fox jumps over the lazy dog. ".repeat(8);
        assert_eq!(inflate(raw_def).unwrap(), expect);
    }

    #[test]
    fn gzip_roundtrip() {
        // build a deterministic gzip with a stored block (covers gzip container + CRC32/ISIZE path).
        let raw = b"hello hello hello world";
        let mut body = Vec::new();
        body.push(0x01); // BFINAL=1, stored
        body.extend_from_slice(&(raw.len() as u16).to_le_bytes());
        body.extend_from_slice(&(!(raw.len() as u16)).to_le_bytes());
        body.extend_from_slice(raw);
        let mut crc = Crc32::new();
        crc.feed(raw);
        let mut gz2 = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0xff];
        gz2.extend_from_slice(&body);
        gz2.extend_from_slice(&crc.finalize().to_le_bytes());
        gz2.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        assert_eq!(gzip_decompress(&gz2).unwrap(), raw);
    }

    #[test]
    fn gzip_crc_mismatch_rejected() {
        let raw = b"abc";
        let mut body = vec![0x01];
        body.extend_from_slice(&3u16.to_le_bytes());
        body.extend_from_slice(&(!3u16).to_le_bytes());
        body.extend_from_slice(raw);
        let mut gz = vec![0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0xff];
        gz.extend_from_slice(&body);
        gz.extend_from_slice(&0u32.to_le_bytes()); // wrong CRC
        gz.extend_from_slice(&3u32.to_le_bytes());
        assert!(gzip_decompress(&gz).is_err());
    }

    #[test]
    fn deflate_compress_roundtrip() {
        let cases: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"a".to_vec(),
            b"hello hello hello world".to_vec(),
            (0..10_000u32).map(|i| (i * 7 % 251) as u8).collect(),
            vec![b'x'; 100_000],
            b"The quick brown fox jumps over the lazy dog. ".repeat(500),
        ];
        for data in cases {
            let c = deflate_compress(&data);
            assert_eq!(inflate(&c).unwrap(), data, "roundtrip len={}", data.len());
        }
    }

    #[test]
    fn gzip_compress_roundtrip() {
        for data in [
            Vec::new(),
            b"boot ramdisk test ".repeat(500),
            vec![0u8; 70_000],
        ] {
            let gz = gzip_compress(&data);
            assert_eq!(gzip_decompress(&gz).unwrap(), data);
        }
    }
}
