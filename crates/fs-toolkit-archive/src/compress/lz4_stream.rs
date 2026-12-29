//! Streaming LZ4 frame encoder/decoder (LZ4 frame format, magic `0x184D2204`).
//!
//! Used by ADB `sendrecv_v2` (one frame per file) and boot ramdisk repacking. The encoder
//! emits independent 64 KiB blocks, which every LZ4F decoder accepts; the decoder also
//! understands linked blocks (AOSP's default encoder mode), verifies header/block/content
//! XXH32 checksums when present, and bounds each decoded block against its declared size.

use fs_toolkit_base::error::{Error, ErrorKind, Result};

pub use super::lz4::compress_block;
use super::xxhash::{Xxh32, xxh32 as xxhash32};

/// Maximum uncompressed payload of the default 64 KiB block (BD = 0x40).
pub const BLOCK_SIZE: usize = 64 * 1024;
/// LZ4 linked-block history window (distance limit).
const HISTORY_SIZE: usize = BLOCK_SIZE;
/// Largest block size any BD field can declare (4 MiB).
const MAX_BLOCK_SIZE: usize = 4 * 1024 * 1024;
const FRAME_MAGIC: u32 = 0x184D_2204;

/// XXH32 with seed 0, used for the frame header/block/content checksums.
pub fn xxh32(data: &[u8]) -> u32 {
    xxhash32(data)
}

fn block_max_from_bd(bd: u8) -> Result<usize> {
    if bd & 0x8F != 0 {
        return Err(Error::kind(
            format!("LZ4 frame: invalid BD reserved bits 0x{bd:02X}"),
            ErrorKind::BadMagic,
        ));
    }
    match bd >> 4 {
        4 => Ok(BLOCK_SIZE),
        5 => Ok(256 * 1024),
        6 => Ok(1024 * 1024),
        7 => Ok(MAX_BLOCK_SIZE),
        v => Err(Error::kind(
            format!("LZ4 frame: invalid BD block size code {v}"),
            ErrorKind::BadMagic,
        )),
    }
}

/// Decompress one bare block into `out`; existing content is the linked-block history window.
///
/// `limit` caps the total `out` length so a tiny hostile block cannot expand without bound.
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
        if out.len().saturating_add(lit) > limit {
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
                mlen = mlen
                    .checked_add(b as usize)
                    .ok_or_else(|| Error::msg("LZ4: match length overflow"))?;
                if b != 0xFF {
                    break;
                }
            }
        }
        if out.len().saturating_add(mlen) > limit {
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

/// Streaming LZ4 frame encoder: 7-byte header, then independent 64 KiB blocks, then end mark.
pub struct FrameEncoder {
    header: [u8; 7],
    pending: Vec<u8>,
    finished: bool,
}

impl Default for FrameEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameEncoder {
    pub fn new() -> Self {
        // FLG = 0x60: version 01, block-independent, no checksums, no content size, no dict id.
        // BD = 0x40: 64 KiB max block.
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
            finished: false,
        }
    }

    pub fn header(&self) -> &[u8; 7] {
        &self.header
    }

    /// Feed plaintext; completed 64 KiB blocks are appended to `out` as frame bytes.
    pub fn push(&mut self, mut data: &[u8], out: &mut Vec<u8>) {
        if self.finished {
            return;
        }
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

    /// Flush the tail block and the frame end mark (idempotent).
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        if self.finished {
            return;
        }
        if !self.pending.is_empty() {
            emit_block(&self.pending, out);
            self.pending.clear();
        }
        out.extend_from_slice(&0u32.to_le_bytes());
        self.finished = true;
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

/// Streaming LZ4 frame decoder accepting independent and linked blocks.
///
/// Frame header (version, reserved bits, BD block size, header checksum), optional block
/// checksums, optional content size and content checksum are validated. Use
/// [`FrameDecoder::with_max_output`] to cap the total decoded bytes of one frame.
pub struct FrameDecoder {
    buf: Vec<u8>,
    history: Vec<u8>,
    header_done: bool,
    block_max_size: usize,
    block_checksum: bool,
    content_checksum: bool,
    content_size: Option<u64>,
    content_hasher: Xxh32,
    total_out: u64,
    max_output: usize,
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
            history: Vec::with_capacity(HISTORY_SIZE),
            header_done: false,
            block_max_size: BLOCK_SIZE,
            block_checksum: false,
            content_checksum: false,
            content_size: None,
            content_hasher: Xxh32::new(),
            total_out: 0,
            max_output: usize::MAX,
            finished: false,
        }
    }

    /// Limit the total plaintext bytes produced by this frame (decompression-bomb guard).
    pub fn with_max_output(mut self, max_output: usize) -> Self {
        self.max_output = max_output;
        self
    }

    /// Update the per-frame output limit after construction.
    pub fn set_max_output(&mut self, max_output: usize) {
        self.max_output = max_output;
    }

    /// Total decoded bytes of the current frame so far.
    pub fn total_output(&self) -> u64 {
        self.total_out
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
            let raw = u32::from_le_bytes(self.buf[..4].try_into().expect("len=4"));
            let size = (raw & 0x7FFF_FFFF) as usize;
            if size == 0 {
                let need = 4 + if self.content_checksum { 4 } else { 0 };
                if self.buf.len() < need {
                    break;
                }
                self.buf.drain(..4);
                if self.content_checksum {
                    let stored = u32::from_le_bytes(self.buf[..4].try_into().expect("len=4"));
                    self.buf.drain(..4);
                    let calc = self.content_hasher.digest();
                    if stored != calc {
                        return Err(Error::kind(
                            format!(
                                "LZ4 frame: content checksum mismatch (stored 0x{stored:08X}, calculated 0x{calc:08X})"
                            ),
                            ErrorKind::Crc,
                        ));
                    }
                }
                if let Some(expected) = self.content_size
                    && expected != self.total_out
                {
                    return Err(Error::kind(
                        format!(
                            "LZ4 frame: content size mismatch (declared {expected}, decoded {})",
                            self.total_out
                        ),
                        ErrorKind::Length,
                    ));
                }
                self.finished = true;
                break;
            }
            if size > self.block_max_size {
                return Err(Error::kind(
                    format!(
                        "LZ4 frame: block size {size} exceeds declared maximum {}",
                        self.block_max_size
                    ),
                    ErrorKind::Length,
                ));
            }
            let need = 4 + size + if self.block_checksum { 4 } else { 0 };
            if self.buf.len() < need {
                break;
            }
            if self.block_checksum {
                let stored =
                    u32::from_le_bytes(self.buf[4 + size..4 + size + 4].try_into().expect("len=4"));
                let calc = xxh32(&self.buf[4..4 + size]);
                if stored != calc {
                    return Err(Error::kind(
                        format!(
                            "LZ4 frame: block checksum mismatch (stored 0x{stored:08X}, calculated 0x{calc:08X})"
                        ),
                        ErrorKind::Crc,
                    ));
                }
            }
            let block = self.buf[4..4 + size].to_vec();
            self.buf.drain(..need);
            if raw & 0x8000_0000 != 0 {
                self.ensure_output(block.len())?;
                out.extend_from_slice(&block);
                self.content_hasher.update(&block);
                self.total_out += block.len() as u64;
                self.remember(&block);
            } else {
                let base = self.history.len();
                let mut combined = Vec::with_capacity(base + self.block_max_size);
                combined.extend_from_slice(&self.history);
                decode_block_into(&block, &mut combined, base + self.block_max_size)?;
                let decoded_len = combined.len() - base;
                self.ensure_output(decoded_len)?;
                out.extend_from_slice(&combined[base..]);
                self.content_hasher.update(&combined[base..]);
                self.total_out += decoded_len as u64;
                let keep = combined.len().saturating_sub(HISTORY_SIZE);
                self.history.clear();
                self.history.extend_from_slice(&combined[keep..]);
            }
        }
        Ok(())
    }

    fn ensure_output(&self, add: usize) -> Result<()> {
        let new_total = self
            .total_out
            .checked_add(add as u64)
            .ok_or_else(|| Error::kind("LZ4 frame: output size overflow", ErrorKind::Length))?;
        if new_total > self.max_output as u64 {
            return Err(Error::kind(
                format!("LZ4 frame: output exceeds limit {} bytes", self.max_output),
                ErrorKind::Length,
            ));
        }
        if let Some(expected) = self.content_size
            && new_total > expected
        {
            return Err(Error::kind(
                format!("LZ4 frame: decoded output exceeds declared content size {expected}"),
                ErrorKind::Length,
            ));
        }
        Ok(())
    }

    fn remember(&mut self, block: &[u8]) {
        let keep = block.len().min(HISTORY_SIZE);
        self.history.clear();
        self.history.extend_from_slice(&block[block.len() - keep..]);
    }

    /// Returns true once the full frame header has been consumed and validated.
    fn parse_header(&mut self) -> Result<bool> {
        if self.buf.len() < 7 {
            return Ok(false);
        }
        let magic = u32::from_le_bytes(self.buf[..4].try_into().expect("len=4"));
        if magic != FRAME_MAGIC {
            return Err(Error::kind(
                format!("LZ4 frame: bad magic 0x{magic:08X}"),
                ErrorKind::BadMagic,
            ));
        }
        let flg = self.buf[4];
        let bd = self.buf[5];
        if flg >> 6 != 0b01 {
            return Err(Error::kind(
                format!("LZ4 frame: unsupported version bits 0x{flg:02X}"),
                ErrorKind::BadMagic,
            ));
        }
        if flg & 0x02 != 0 {
            return Err(Error::kind(
                "LZ4 frame: reserved FLG bit set",
                ErrorKind::BadMagic,
            ));
        }
        if flg & 0x01 != 0 {
            return Err(Error::kind(
                "LZ4 frame: dictionary-id frames are not supported",
                ErrorKind::Unsupported,
            ));
        }
        let header_len = 7 + if flg & 0x08 != 0 { 8 } else { 0 };
        if self.buf.len() < header_len {
            return Ok(false);
        }
        let stored_hc = self.buf[header_len - 1];
        let calc_hc = ((xxh32(&self.buf[4..header_len - 1]) >> 8) & 0xFF) as u8;
        if stored_hc != calc_hc {
            return Err(Error::kind(
                format!(
                    "LZ4 frame: header checksum mismatch (stored 0x{stored_hc:02X}, calculated 0x{calc_hc:02X})"
                ),
                ErrorKind::Crc,
            ));
        }
        self.block_max_size = block_max_from_bd(bd)?;
        self.block_checksum = flg & 0x10 != 0;
        self.content_checksum = flg & 0x04 != 0;
        self.content_size = if flg & 0x08 != 0 {
            Some(u64::from_le_bytes(
                self.buf[6..14].try_into().expect("len=8"),
            ))
        } else {
            None
        };
        self.buf.drain(..header_len);
        self.header_done = true;
        Ok(true)
    }
}

#[cfg(test)]
#[path = "lz4_stream_tests.rs"]
mod tests;
