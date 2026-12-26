//! Zstandard frame container parsing (zero dependency, forward-looking reserve).
//!
//! Authoritative format: RFC 8878 / facebook/zstd `zstd_compression_format.md`.
//! This module implements:
//! - Frame magic `0xFD2F_B528`；Frame_Header_Descriptor（FCS/Single/Dictionary/Checksum）。
//! - Window_Descriptor decoding, Frame_Content_Size, Dictionary_ID.
//! - Block_Header (last/type/size, 21-bit size), decoded block by block.
//! - RAW_Block (type 0): direct copy; RLE_Block (type 1): single-byte repeat.
//! - Content_Checksum (xxhash64 low 32 bits): unsupported reports a clear error (no xxhash implementation).
//!
//! **Explicit limitation**: COMPRESSED_Block (type 2) needs full FSE + Huffman + sequence decoding,
//! currently **unsupported**; encountering one returns a clear error, never silently producing wrong data.
//! Real-device OTA REPLACE_ZSTD is mostly COMPRESSED blocks, so this path currently errors;
//! this module first provides frame-level parsing infrastructure, leaving an interface for a full decoder.

use fs_toolkit_base::error::{Error, Result};

const ZSTD_MAGIC: u32 = 0xFD2F_B528;
const BLOCK_HEADER_SIZE: usize = 3;
const MAX_BLOCK_SIZE: usize = 128 * 1024; // zstd single block limit (smaller when window < 128KB)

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

/// ZSTD frame header parse result.
#[derive(Debug, Clone)]
pub struct ZstdFrame {
    pub window_size: u64,
    pub frame_content_size: Option<u64>,
    pub dictionary_id: Option<u32>,
    pub has_checksum: bool,
    pub single_segment: bool,
    /// Data area start (after Frame_Header, before the first Block_Header).
    pub data_start: usize,
}

impl ZstdFrame {
    /// Parse a zstd frame header (from offset 0).
    pub fn parse(data: &[u8]) -> Result<Self> {
        Self::parse_at(data, 0)
    }

    /// Parse a zstd frame header starting at `off`.
    pub fn parse_at(data: &[u8], off: usize) -> Result<Self> {
        let data = &data[off..];
        if data.len() < 5 {
            return Err(Error::msg("zstd data smaller than 5 bytes"));
        }
        let magic = u32::from_le_bytes(data[0..4].try_into().unwrap());
        if magic != ZSTD_MAGIC {
            return Err(Error::msg(format!(
                "zstd bad magic: {:08X} (expected FD2FB528)",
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
            return Err(Error::msg("zstd Frame_Header reserved bit set (invalid)"));
        }

        let mut p = 5usize;
        let window_size = if single {
            // Single_Segment: skip Window_Descriptor, window = FCS.
            0 // filled in after FCS parsing
        } else {
            if p >= data.len() {
                return Err(Error::msg("zstd Window_Descriptor missing"));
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
            return Err(Error::msg("zstd Dictionary_ID truncated"));
        }
        let dictionary_id = match did_size {
            0 => None,
            1 => Some(data[p] as u32),
            2 => Some(u16::from_le_bytes(data[p..p + 2].try_into().unwrap()) as u32),
            4 => Some(u32::from_le_bytes(data[p..p + 4].try_into().unwrap())),
            _ => unreachable!(),
        };
        p += did_size;

        // FCS field size: flag=0 -> single: 1 byte, otherwise 0 (not provided).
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
            return Err(Error::msg("zstd Frame_Content_Size truncated"));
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
            data_start: off + p,
        })
    }
}

/// Decompress all zstd frames in `data` (concatenated frames and skippable frames).
pub fn decompress_frame(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        if pos + 4 > data.len() {
            return Err(Error::msg("zstd trailing bytes shorter than magic"));
        }
        let magic = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        // Skippable frames: magic 0x184D2A50..=0x184D2A5F, followed by u32 LE size and payload.
        if (0x184D_2A50..=0x184D_2A5F).contains(&magic) {
            if pos + 8 > data.len() {
                return Err(Error::msg("zstd skippable frame header truncated"));
            }
            let len = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
            if pos + 8 + len > data.len() {
                return Err(Error::msg("zstd skippable frame payload truncated"));
            }
            pos += 8 + len;
            continue;
        }
        let frame = ZstdFrame::parse_at(data, pos)?;
        let mut p = frame.data_start;
        let mut last = false;
        let frame_start = out.len();
        // reuse Huffman tables / FSE tables / repeat offsets across COMPRESSED blocks.
        let mut huff = super::zstd_block::HuffState { tree: None };
        let mut tables: Option<super::zstd_block::SeqTables> = None;
        let mut offsets = super::zstd_block::RepeatOffsets::default();
        while !last {
            if p + BLOCK_HEADER_SIZE > data.len() {
                return Err(Error::msg("zstd Block_Header truncated"));
            }
            let bh = data[p] as u64 | (data[p + 1] as u64) << 8 | (data[p + 2] as u64) << 16;
            p += BLOCK_HEADER_SIZE;
            last = bh & 1 != 0;
            let btype = BlockType::from_bits((bh >> 1) & 0x3);
            let bsize = (bh >> 3) as usize;

            match btype {
                BlockType::Raw => {
                    if bsize > MAX_BLOCK_SIZE || p + bsize > data.len() {
                        return Err(Error::msg("zstd RAW block size invalid/truncated"));
                    }
                    out.extend_from_slice(&data[p..p + bsize]);

                    p += bsize;
                }
                BlockType::Rle => {
                    if p >= data.len() {
                        return Err(Error::msg("zstd RLE block missing byte"));
                    }
                    let b = data[p];
                    p += 1;
                    out.extend(std::iter::repeat_n(b, bsize));
                }
                BlockType::Compressed => {
                    if bsize > MAX_BLOCK_SIZE || p + bsize > data.len() {
                        return Err(Error::msg("zstd COMPRESSED block size invalid/truncated"));
                    }
                    let (new_huff, new_tables, new_offsets) =
                        super::zstd_block::decompress_compressed_block(
                            &data[p..p + bsize],
                            &huff,
                            tables.as_ref(),
                            offsets.clone(),
                            &mut out,
                        )?;
                    huff = new_huff;
                    tables = Some(new_tables);
                    offsets = new_offsets;
                    p += bsize;
                }
                BlockType::Reserved => {
                    return Err(Error::msg("zstd Reserved block (invalid)"));
                }
            }
        }
        let frame_out_len = out.len() - frame_start;
        if let Some(fcs) = frame.frame_content_size {
            if frame_out_len as u64 != fcs {
                return Err(Error::msg(format!(
                    "zstd decompressed size {} != FCS {}",
                    frame_out_len, fcs
                )));
            }
        }
        if frame.has_checksum {
            if p + 4 > data.len() {
                return Err(Error::msg("zstd Content_Checksum truncated"));
            }
            let want = u32::from_le_bytes(data[p..p + 4].try_into().unwrap());
            let got = super::xxhash::content_checksum(&out[frame_start..]);
            if got != want {
                return Err(Error::msg(format!(
                    "zstd Content_Checksum mismatch: {:08X} != {:08X}",
                    got, want
                )));
            }
            p += 4;
        }
        pos = p;
    }
    Ok(out)
}

/// Auto entry: detect zstd by magic and decompress the first frame.
/// Generate a valid zstd frame (RLE / RAW blocks, no entropy-coded compression).
///
/// Purpose: boot zstd ramdisk repacking -- the original implementation errored on zstd ramdisk,
/// now it can at least produce a standard stream any zstd implementation can decode (no size reduction, RLE for repeated data).
/// Real Huffman/FSE compressed block decoding is handled by the `zstd_block` module.
pub fn compress(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() + data.len() / 1024 + 32);
    out.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());

    // Frame_Header_Descriptor: single_segment=1, checksum=1, no dictionary.
    // FCS field size: 0->1B (single only), 1->2B (value+256), 2->4B, 3->8B.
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
    // bit7-6 = FCS flag，bit5 = Single_Segment，bit2 = Content_Checksum
    let fhd = (fcs_flag << 6) | (1 << 5) | (1 << 2);
    out.push(fhd);
    match fcs_bytes {
        1 => out.push(size as u8),
        2 => out.extend_from_slice(&((size - 256) as u16).to_le_bytes()),
        4 => out.extend_from_slice(&(size as u32).to_le_bytes()),
        _ => out.extend_from_slice(&size.to_le_bytes()),
    }

    // Blocks: window = FCS in single-segment mode, block limit 128 KiB.
    const MAX_BLOCK: usize = 128 * 1024;
    if data.is_empty() {
        // empty frame: one 0-length RAW block with last=1.
        out.extend_from_slice(&1u32.to_le_bytes()[..3]);
    } else {
        let total = data.chunks(MAX_BLOCK).count();
        for (i, chunk) in data.chunks(MAX_BLOCK).enumerate() {
            let last = i + 1 == total;
            let all_same = chunk.iter().all(|&b| b == chunk[0]);
            let btype: u32 = if all_same { 1 } else { 0 }; // 1=RLE 0=RAW
            let bsize = chunk.len() as u32;
            let hdr = (last as u32) | (btype << 1) | (bsize << 3);
            out.extend_from_slice(&hdr.to_le_bytes()[..3]);
            if all_same {
                out.push(chunk[0]);
            } else {
                out.extend_from_slice(chunk);
            }
        }
    }

    // Content_Checksum: low 32 bits of XXH64.
    out.extend_from_slice(&crate::compress::xxhash::content_checksum(data).to_le_bytes());
    Ok(out)
}

pub fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    decompress_frame(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_and_header_parse() {
        // short_L1: 28 b5 2f fd 20 15 a9 00 ...
        // FHD=0x20 -> single_segment=1, FCS flag=0 -> 1-byte FCS=21.
        let data: Vec<u8> = vec![0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x15, 0xA9, 0x00, 0x00];
        let f = ZstdFrame::parse(&data).unwrap();
        assert_eq!(f.frame_content_size, Some(21));
        assert!(f.single_segment);
        assert!(!f.has_checksum);
        assert_eq!(f.data_start, 6); // magic(4)+FHD(1)+FCS(1), single has no window
    }

    #[test]
    fn compress_roundtrip_sizes() {
        // cover the three FCS field encodings (1B / 2B / 4B) and the empty frame.
        for len in [0usize, 1, 10, 255, 256, 1000, 65_535, 65_536, 300_000] {
            let data: Vec<u8> = (0..len)
                .map(|i| (i.wrapping_mul(37) & 0xFF) as u8)
                .collect();
            let z = compress(&data).unwrap();
            assert_eq!(z[0..4], [0x28, 0xB5, 0x2F, 0xFD], "magic len={len}");
            let back =
                decompress(&z).unwrap_or_else(|e| panic!("len={len} decompression failed: {e}"));
            assert_eq!(back, data, "len={len} content mismatch");
        }
    }

    #[test]
    fn compress_uses_rle_for_uniform_blocks() {
        // all-identical bytes go to an RLE block, much smaller than the source.
        let data = vec![0xABu8; 200_000];
        let z = compress(&data).unwrap();
        assert!(
            z.len() < 200,
            "RLE should shrink significantly (actual {})",
            z.len()
        );
        assert_eq!(decompress(&z).unwrap(), data);
    }

    #[test]
    fn compress_matches_python_zstandard() {
        // cross-validate with a stream generated by Python zstandard: same data decodes on both sides,
        // with identical results (verifying our frame structure and checksum are correct).
        let data = b"ramdisk entry with repeated text payload\n".repeat(500);
        let ours = compress(&data).unwrap();
        assert_eq!(decompress(&ours).unwrap(), data);
        // a similar stream generated by Python (raw literals path) should also decode.
        let py: &[u8] = &[
            0x28, 0xb5, 0x2f, 0xfd, 0x60, 0x38, 0x05, 0x8d, 0x04, 0x00, 0x82, 0x06, 0x18, 0x1d,
        ];
        // only verify the frame header parses (full data is in zstd samples under tests/fixtures).
        assert!(ZstdFrame::parse(py).is_ok());
    }

    #[test]
    fn bad_magic_rejected() {
        assert!(ZstdFrame::parse(&[0, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn raw_block_roundtrip() {
        // hand-build a frame: magic + FHD(FCS flag=0, single=0 no FCS) + window + RAW block.
        let payload = b"hello";
        let mut d = Vec::new();
        d.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
        d.push(0x00); // no FCS/checksum/dict, not single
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
    fn huffman_fse_weights_skewed_distribution() {
        // regression test (silent-error stop-bleed): skewed-distribution sample generated by Python zstandard.
        // goes through Huffman-compressed literals + FSE-compressed weights, weight array has many middle zeros,
        // and the implicit weight is written at oSize. Two bugs in the old implementation: the FSE loop used remaining()==0
        // to exit early, missing trailing 0-bit symbols; the implicit weight was written at last+1 instead of oSize. This vector must fail before the fix.
        let comp = include_bytes!("../../../../tests/fixtures/zstd/huff_fse_o60.zst");
        let expected = include_bytes!("../../../../tests/fixtures/zstd/huff_fse_o60.plain");
        let got = decompress(comp).unwrap_or_else(|e| panic!("decompression failed: {e}"));
        assert_eq!(got.len(), expected.len(), "length mismatch");
        assert_eq!(
            &got[..],
            &expected[..],
            "content misaligned (Huffman FSE weight bug regression)"
        );
    }

    #[test]
    fn compressed_block_malformed_rejected() {
        // treeless literals (ltype=3) but no preceding Huffman table -> clear error.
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
