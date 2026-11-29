//! Zstandard 帧容器解析（零依赖，前瞻储备）。
//!
//! 权威格式：RFC 8878 / facebook/zstd `zstd_compression_format.md`。
//! 本模块实现：
//! - Frame magic `0xFD2F_B528`；Frame_Header_Descriptor（FCS/Single/Dictionary/Checksum）。
//! - Window_Descriptor 解码、Frame_Content_Size、Dictionary_ID。
//! - Block_Header（last/type/size，21-bit size），逐块解码。
//! - RAW_Block（type 0）：直拷；RLE_Block（type 1）：单字节重复。
//! - Content_Checksum（xxhash64 low 32bit）：unsupported 明确报错（无 xxhash 实现）。
//!
//! **明确限制**：COMPRESSED_Block（type 2）需要完整 FSE + Huffman + 序列解码，
//! 当前**不支持**，遇到时返回清晰错误，绝不静默产出错误数据。
//! 真机 OTA 的 REPLACE_ZSTD 多为 COMPRESSED block，故此路径目前会报错；
//! 本模块先提供帧级解析基础，为完整解码器留接口。

use crate::error::{Error, Result};

const ZSTD_MAGIC: u32 = 0xFD2F_B528;
const BLOCK_HEADER_SIZE: usize = 3;
const MAX_BLOCK_SIZE: usize = 128 * 1024; // zstd 单块上限（窗口 < 128KB 时更小）

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockType {
    Raw,
    Rle,
    Compressed,
    Reserved,
}

impl BlockType {
    fn from_bits(v: u64) -> Self {
        match v {
            0 => Self::Raw,
            1 => Self::Rle,
            2 => Self::Compressed,
            _ => Self::Reserved,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Raw => "RAW",
            Self::Rle => "RLE",
            Self::Compressed => "COMPRESSED",
            Self::Reserved => "RESERVED",
        }
    }
}

/// ZSTD 帧头解析结果。
#[derive(Debug, Clone)]
pub struct ZstdFrame {
    pub window_size: u64,
    pub frame_content_size: Option<u64>,
    pub dictionary_id: Option<u32>,
    pub has_checksum: bool,
    pub single_segment: bool,
    /// 数据区起点（Frame_Header 之后、第一个 Block_Header 之前）。
    pub data_start: usize,
}

impl ZstdFrame {
    /// 解析一个 zstd frame 头（从 offset 0）。
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 5 {
            return Err(Error::msg("zstd 数据小于 5 字节"));
        }
        let magic = u32::from_le_bytes(data[0..4].try_into().unwrap());
        if magic != ZSTD_MAGIC {
            return Err(Error::msg(format!(
                "zstd magic 错误: {:08X}（期望 FD2FB528）",
                magic
            )));
        }
        let fhd = data[4];
        let fcs_flag = (fhd >> 6) & 0x3;
        let single = (fhd >> 5) & 1 != 0;
        let reserved = (fhd >> 4) & 1 != 0;
        let has_checksum = (fhd >> 2) & 1 != 0;
        let did_flag = fhd & 0x3;
        if reserved {
            return Err(Error::msg("zstd Frame_Header reserved bit 置位（非法）"));
        }

        let mut p = 5usize;
        let window_size = if single {
            // Single_Segment：跳过 Window_Descriptor，窗口 = FCS。
            0 // FCS 解析后填入
        } else {
            if p >= data.len() {
                return Err(Error::msg("zstd Window_Descriptor 缺失"));
            }
            let wd = data[p];
            p += 1;
            let exponent = (wd >> 3) as u32;
            let mantissa = (wd & 0x7) as u64;
            let window_log = 10 + exponent;
            let base = 1u64 << window_log;
            base + (base / 8) * mantissa
        };

        let did_sizes = [0usize, 1, 2, 4];
        let did_size = did_sizes[did_flag as usize];
        if p + did_size > data.len() {
            return Err(Error::msg("zstd Dictionary_ID 截断"));
        }
        let dictionary_id = match did_size {
            0 => None,
            1 => Some(data[p] as u32),
            2 => Some(u16::from_le_bytes(data[p..p + 2].try_into().unwrap()) as u32),
            4 => Some(u32::from_le_bytes(data[p..p + 4].try_into().unwrap())),
            _ => unreachable!(),
        };
        p += did_size;

        // FCS 字段大小：flag=0 时 single→1 字节，否则 0（不提供）。
        let fcs_size = match fcs_flag {
            0 => {
                if single {
                    1
                } else {
                    0
                }
            }
            1 => 2,
            2 => 4,
            3 => 8,
            _ => unreachable!(),
        };
        if p + fcs_size > data.len() {
            return Err(Error::msg("zstd Frame_Content_Size 截断"));
        }
        let frame_content_size = match fcs_size {
            0 => None,
            1 => Some(data[p] as u64),
            2 => Some(u16::from_le_bytes(data[p..p + 2].try_into().unwrap()) as u64 + 256),
            4 => Some(u32::from_le_bytes(data[p..p + 4].try_into().unwrap()) as u64),
            8 => Some(u64::from_le_bytes(data[p..p + 8].try_into().unwrap())),
            _ => unreachable!(),
        };
        p += fcs_size;

        let window_size = if single {
            frame_content_size.unwrap_or(0)
        } else {
            window_size
        };

        Ok(Self {
            window_size,
            frame_content_size,
            dictionary_id,
            has_checksum,
            single_segment: single,
            data_start: p,
        })
    }
}

/// 解析单个 zstd frame 的所有 block（仅 RAW/RLE），返回解压数据。
/// 遇到 COMPRESSED block 明确报错。
pub fn decompress_frame(data: &[u8]) -> Result<Vec<u8>> {
    let frame = ZstdFrame::parse(data)?;
    let mut p = frame.data_start;
    let mut out = Vec::new();
    let mut last = false;
    // 跨 COMPRESSED block 复用 Huffman 表 / FSE 表 / repeat offsets。
    let mut huff = super::zstd_block::HuffState { tree: None };
    let mut tables: Option<super::zstd_block::SeqTables> = None;
    let mut offsets = super::zstd_block::RepeatOffsets::default();
    while !last {
        if p + BLOCK_HEADER_SIZE > data.len() {
            return Err(Error::msg("zstd Block_Header 截断"));
        }
        let bh = data[p] as u64
            | (data[p + 1] as u64) << 8
            | (data[p + 2] as u64) << 16;
        p += BLOCK_HEADER_SIZE;
        last = bh & 1 != 0;
        let btype = BlockType::from_bits((bh >> 1) & 0x3);
        let bsize = (bh >> 3) as usize;

        match btype {
            BlockType::Raw => {
                if bsize > MAX_BLOCK_SIZE || p + bsize > data.len() {
                    return Err(Error::msg("zstd RAW block 大小非法/截断"));
                }
                out.extend_from_slice(&data[p..p + bsize]);
                p += bsize;
            }
            BlockType::Rle => {
                if p >= data.len() {
                    return Err(Error::msg("zstd RLE block 缺字节"));
                }
                let b = data[p];
                p += 1;
                out.extend(std::iter::repeat_n(b, bsize));
            }
            BlockType::Compressed => {
                // 精确块大小：COMPRESSED block 的 bsize 是块内容字节数。
                if bsize > MAX_BLOCK_SIZE || p + bsize > data.len() {
                    return Err(Error::msg("zstd COMPRESSED block 大小非法/截断"));
                }
                let (new_huff, new_tables, new_offsets) =
                    super::zstd_block::decompress_compressed_block(
                        &data[p..p + bsize], &huff, tables.as_ref(), offsets.clone(),
                        &mut out,
                    )?;
                huff = new_huff;
                tables = Some(new_tables);
                offsets = new_offsets;
                p += bsize;
            }
            BlockType::Reserved => {
                return Err(Error::msg("zstd Reserved block（非法）"));
            }
        }
    }
    if let Some(fcs) = frame.frame_content_size {
        if out.len() as u64 != fcs {
            return Err(Error::msg(format!(
                "zstd 解压大小 {} != FCS {}",
                out.len(),
                fcs
            )));
        }
    }
    // Content_Checksum：帧尾 4 字节 = XXH64(content) 低 32bit（小端）。
    if frame.has_checksum {
        if p + 4 > data.len() {
            return Err(Error::msg("zstd Content_Checksum 截断"));
        }
        let want = u32::from_le_bytes(data[p..p + 4].try_into().unwrap());
        let got = super::xxhash::content_checksum(&out);
        if got != want {
            return Err(Error::msg(format!(
                "zstd Content_Checksum 不匹配: {:08X} != {:08X}",
                got, want
            )));
        }
    }
    Ok(out)
}

/// 自动入口：按 magic 识别 zstd 并解压首帧。
pub fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    decompress_frame(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_and_header_parse() {
        // short_L1: 28 b5 2f fd 20 15 a9 00 ...
        // FHD=0x20 -> single_segment=1, FCS flag=0 -> 1 字节 FCS=21。
        let data: Vec<u8> = vec![
            0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x15, 0xA9, 0x00, 0x00,
        ];
        let f = ZstdFrame::parse(&data).unwrap();
        assert_eq!(f.frame_content_size, Some(21));
        assert!(f.single_segment);
        assert!(!f.has_checksum);
        assert_eq!(f.data_start, 6); // magic(4)+FHD(1)+FCS(1)，single 无 window
    }

    #[test]
    fn bad_magic_rejected() {
        assert!(ZstdFrame::parse(&[0, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn raw_block_roundtrip() {
        // 手工构造 frame：magic + FHD(FCS flag=0, single=0 无 FCS) + window + RAW block。
        let payload = b"hello";
        let mut d = Vec::new();
        d.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
        d.push(0x00); // 无 FCS/checksum/dict，非 single
        d.push(0x00); // window descriptor: log=1024
        // block header: last=1, type=0(RAW), size=5
        let bh = 1u32 | ((payload.len() as u32) << 3);
        d.extend_from_slice(&bh.to_le_bytes()[..3]);
        d.extend_from_slice(payload);
        let out = decompress(&d).unwrap();
        assert_eq!(out, payload);
    }

    #[test]
    fn rle_block() {
        let mut d = Vec::new();
        d.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
        d.push(0x00);
        d.push(0x00);
        // block header: last=1, type=1(RLE), size=10
        let bh = 1u32 | (1u32 << 1) | (10u32 << 3);
        d.extend_from_slice(&bh.to_le_bytes()[..3]);
        d.push(b'X');
        let out = decompress(&d).unwrap();
        assert_eq!(out, b"XXXXXXXXXX");
    }

    #[test]
    fn compressed_block_malformed_rejected() {
        // treeless literals（ltype=3）但无前序 Huffman 表 → 明确报错。
        let mut d = Vec::new();
        d.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
        d.push(0x00);
        d.push(0x00);
        let block = [0x03u8, 0x00, 0x00]; // ltype=3 treeless, reg_size=0
        let bh = 1u32 | (2u32 << 1) | ((block.len() as u32) << 3);
        d.extend_from_slice(&bh.to_le_bytes()[..3]);
        d.extend_from_slice(&block);
        assert!(decompress(&d).is_err());
    }
}
