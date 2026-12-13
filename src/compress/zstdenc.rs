//! Zstandard 压缩写侧（纯 Rust，零依赖）——生成真正的 COMPRESSED block。
//!
//! 与现有 `zstd::compress`（仅 RAW/RLE，无压缩率）互补：本模块用
//! **RLE-mode 序列表**编码一个 LZ77 匹配序列，避免实现完整 FSE/Huffman 熵编码，
//! 同时产出标准 zstd 流，可被 Python `zstandard` / 任何合规解码器解开。
//!
//! 适用：重复文本、日志、连续相同字节等可压缩数据。不可压缩数据退化为 RAW block
//! （绝不膨胀成错误数据）。多匹配/高压缩率场景仍留作后续 FSE 编码器的空间。
//!
//! 格式依据：RFC 8878 / zstd_compression_format.md，与 `zstd_block.rs` 解码器对称。

use crate::error::{Error, Result};

const ZSTD_MAGIC: u32 = 0xFD2F_B528;
const MAX_BLOCK: usize = 128 * 1024;

/// 小端序反向位写入器（FSE bitstream 约定：从高位向低位消费）。
struct RevBits {
    bytes: Vec<u8>,
    pos: usize, // 下一个要写的 bit 位置（绝对）
}

impl RevBits {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            pos: 0,
        }
    }

    fn set_bit(&mut self, p: usize, v: bool) {
        let byte = p / 8;
        if self.bytes.len() <= byte {
            self.bytes.resize(byte + 1, 0);
        }
        if v {
            self.bytes[byte] |= 1 << (p % 8);
        }
    }

    /// 以 LSB-first 在连续位置写入 n 位值。
    fn write(&mut self, v: u32, n: usize) {
        for k in 0..n {
            self.set_bit(self.pos + k, (v >> k) & 1 == 1);
        }
        self.pos += n;
    }

    /// 结束：在当前最高位写一个 end-marker 1。
    fn finish(mut self) -> Vec<u8> {
        self.set_bit(self.pos, true);
        self.bytes.resize(self.pos / 8 + 1, 0);
        self.bytes
    }
}

// LL code 表（与 zstd_block::ll_code 对称）。
const LL_BASE: [u32; 20] = [
    16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768,
    65536,
];
const LL_BITS: [u8; 20] = [
    1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];
const ML_BASE: [u32; 21] = [
    35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051, 4099, 8195, 16387,
    32771, 65539,
];
const ML_BITS: [u8; 21] = [
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];

fn ll_code(len: usize) -> (u16, u32, usize) {
    if len < 16 {
        return (len as u16, 0, 0);
    }
    for i in (0..20).rev() {
        if len as u32 >= LL_BASE[i] {
            return (
                (16 + i) as u16,
                len as u32 - LL_BASE[i],
                LL_BITS[i] as usize,
            );
        }
    }
    (35, len as u32 - 65536, 16)
}

fn ml_code(len: usize) -> (u16, u32, usize) {
    if len < 35 {
        return ((len as u16).saturating_sub(3), 0, 0);
    }
    for i in (0..21).rev() {
        if len as u32 >= ML_BASE[i] {
            return (
                (32 + i) as u16,
                len as u32 - ML_BASE[i],
                ML_BITS[i] as usize,
            );
        }
    }
    (52, len as u32 - 65539, 16)
}

fn of_code(offset: usize) -> (u16, u32, usize) {
    // of_val = offset + 3 > 3 → 绝对偏移；code = floor(log2(of_val))。
    let of_val = offset as u32 + 3;
    let c = 31 - of_val.leading_zeros();
    let c = c.min(31) as u16;
    (c, of_val - (1u32 << c), c as usize)
}

/// RAW literals section 头 + 数据。size_fmt 覆盖 <16 / <2^11 / <2^21。
fn raw_literals(lits: &[u8]) -> Vec<u8> {
    let n = lits.len();
    let mut out = Vec::with_capacity(n + 4);
    if n < 16 {
        out.push((n as u8) << 3); // ltype=0, size_fmt=0
    } else if n < (1 << 11) {
        out.push((1u8 << 2) | ((n as u8) & 0x0F) << 4);
        out.push((n >> 4) as u8);
    } else {
        out.push((2u8 << 2) | ((n as u8) & 0x0F) << 4);
        out.push((n >> 4) as u8);
        out.push((n >> 12) as u8);
    }
    out.extend_from_slice(lits);
    out
}

/// 尝试为 chunk 找一个 LZ77 匹配，返回 (lit_len, offset, match_len)。
/// lit_len 尽量 <=15 以省 LL 附加位。
fn find_match(data: &[u8]) -> Option<(usize, usize, usize)> {
    let n = data.len();
    if n < 8 {
        return None;
    }
    let mut best: Option<(usize, usize, usize)> = None; // (lit, off, len)
    let max_lit = n.saturating_sub(4).min(256);
    for lit in 1..=max_lit {
        let max_off = lit.min(256);
        for off in 1..=max_off {
            let mut len = 0usize;
            while lit + len < n && data[lit + len] == data[lit + len - off] {
                len += 1;
                if len >= MAX_BLOCK {
                    break;
                }
            }
            if len >= 4 {
                // 收益：len - off - 4（粗略），越大越好；lit 小的优先。
                let score = len.saturating_sub(off).saturating_sub(4);
                let better = match best {
                    None => true,
                    Some((bl, _, bscore)) => score > bscore || (score == bscore && lit < bl),
                };
                if better {
                    best = Some((lit, off, len));
                }
            }
        }
    }
    best
}

/// 构造一个 COMPRESSED block 内容（不含 block header）。
fn compressed_block(chunk: &[u8]) -> Result<Vec<u8>> {
    let (lit_len, off, mlen) = find_match(chunk).ok_or_else(|| Error::msg("无可用匹配"))?;
    // 匹配长度必须覆盖到 chunk 末尾（单序列），否则剩余字节无处安放。
    if lit_len + mlen != chunk.len() {
        return Err(Error::msg("单序列未覆盖整块"));
    }

    let mut out = raw_literals(&chunk[..lit_len]);

    // Sequences section：nseq=1，三表全部 RLE 模式（mode=01）。
    out.push(1); // nseq
    let modes = (1u8 << 6) | (1u8 << 4) | (1u8 << 2); // LL=1, OF=1, ML=1
    out.push(modes);
    let (llc, ll_extra, ll_bits) = ll_code(lit_len);
    let (ofc, of_extra, of_bits) = of_code(off);
    let (mlc, ml_extra, ml_bits) = ml_code(mlen);
    out.push(llc as u8);
    out.push(ofc as u8);
    out.push(mlc as u8);

    // bitstream 消费顺序：of → ml → ll；反向写入顺序：ll → ml → of。
    let mut rb = RevBits::new();
    rb.write(ll_extra, ll_bits);
    rb.write(ml_extra, ml_bits);
    rb.write(of_extra, of_bits);
    out.extend_from_slice(&rb.finish());
    Ok(out)
}

/// 生成标准 zstd 帧（优先 COMPRESSED block，不可压缩数据回退 RAW）。
pub fn compress(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() / 2 + 32);
    out.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
    let size = data.len() as u64;
    let (fcs_flag, fcs_bytes): (u8, usize) = if size < 256 {
        (0, 1)
    } else if size < 65_536 + 256 {
        (1, 2)
    } else if size < 4_294_967_296 {
        (2, 4)
    } else {
        (3, 8)
    };
    let fhd = (fcs_flag << 6) | (1 << 5) | (1 << 2); // single + checksum
    out.push(fhd);
    match fcs_bytes {
        1 => out.push(size as u8),
        2 => out.extend_from_slice(&((size - 256) as u16).to_le_bytes()),
        4 => out.extend_from_slice(&(size as u32).to_le_bytes()),
        _ => out.extend_from_slice(&size.to_le_bytes()),
    }

    if data.is_empty() {
        out.extend_from_slice(&1u32.to_le_bytes()[..3]); // last=1 RAW size=0
    } else {
        let chunks: Vec<&[u8]> = data.chunks(MAX_BLOCK).collect();
        for (i, chunk) in chunks.iter().enumerate() {
            let last = i + 1 == chunks.len();
            let body = compressed_block(chunk).ok();
            match body {
                Some(b) if b.len() < chunk.len() && b.len() <= MAX_BLOCK => {
                    let hdr = ((last as u32) | (2u32 << 1) | ((b.len() as u32) << 3)).to_le_bytes();
                    out.extend_from_slice(&hdr[..3]);
                    out.extend_from_slice(&b);
                }
                _ => {
                    let all_same = chunk.iter().all(|&x| x == chunk[0]);
                    let btype: u32 = if all_same { 1 } else { 0 };
                    let hdr =
                        ((last as u32) | (btype << 1) | ((chunk.len() as u32) << 3)).to_le_bytes();
                    out.extend_from_slice(&hdr[..3]);
                    if all_same {
                        out.push(chunk[0]);
                    } else {
                        out.extend_from_slice(chunk);
                    }
                }
            }
        }
    }
    out.extend_from_slice(&crate::compress::xxhash::content_checksum(data).to_le_bytes());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressed_block_roundtrip_repetitive() {
        for n in [32usize, 100, 1000, 50_000] {
            let data = b"abcabcabcabc ".repeat(n / 13 + 1);
            let data = &data[..data.len().min(n).max(8)];
            let z = compress(data).unwrap();
            assert_eq!(super::super::zstd::decompress(&z).unwrap(), *data, "n={n}");
        }
    }

    #[test]
    fn compressed_block_roundtrip_all_same() {
        let data = vec![0x5Au8; 20_000];
        let z = compress(&data).unwrap();
        assert_eq!(super::super::zstd::decompress(&z).unwrap(), data);
    }

    #[test]
    fn compress_falls_back_for_incompressible() {
        let data: Vec<u8> = (0..30_000).map(|i| ((i * 7919) & 0xFF) as u8).collect();
        let z = compress(&data).unwrap();
        assert_eq!(super::super::zstd::decompress(&z).unwrap(), data);
    }
}
