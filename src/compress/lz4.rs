//! 纯 Rust LZ4 block 解压（erofs 使用 LZ4/LZ4HC 压缩块，非 LZ4 frame 格式）。
//! 零外部依赖，支持标准 LZ4 block：token(1) + literals + offset(2) + match 长度扩展。

use crate::error::{Error, Result};

/// 解压 LZ4 block，返回解压后的字节。
/// `expected_size` > 0 时精确校验解压大小（erofs 从 inode 已知原始大小）。
pub fn decompress(src: &[u8], expected_size: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(expected_size.max(64));
    let mut ip = 0usize;

    loop {
        if ip >= src.len() {
            break;
        }
        let token = src[ip];
        ip += 1;

        // literal 长度：token 高 4 位；=15 时后续连续 0xFF 累加
        let mut lit = (token >> 4) as usize;
        if lit == 15 {
            loop {
                let b = *src.get(ip).ok_or_else(|| Error::msg("LZ4: literal 长度扩展越界"))?;
                ip += 1;
                lit += b as usize;
                if b != 0xFF {
                    break;
                }
            }
        }
        let lit_end = ip.checked_add(lit).ok_or_else(|| Error::msg("LZ4: literal 长度溢出"))?;
        if lit_end > src.len() {
            return Err(Error::msg("LZ4: literals 越界"));
        }
        out.extend_from_slice(&src[ip..lit_end]);
        ip = lit_end;

        if ip >= src.len() {
            break; // 末段只有 literals
        }

        // match offset（小端 u16）
        if ip + 2 > src.len() {
            return Err(Error::msg("LZ4: match offset 越界"));
        }
        let offset = u16::from_le_bytes([src[ip], src[ip + 1]]) as usize;
        ip += 2;
        if offset == 0 || offset > out.len() {
            return Err(Error::msg(format!("LZ4: 非法 match offset={offset}")));
        }

        // match 长度：token 低 4 位 + 4；低 4 位=15 时后续 0xFF 累加
        let mut mlen = (token & 0x0F) as usize + 4;
        if token & 0x0F == 15 {
            loop {
                let b = *src.get(ip).ok_or_else(|| Error::msg("LZ4: match 长度扩展越界"))?;
                ip += 1;
                mlen += b as usize;
                if b != 0xFF {
                    break;
                }
            }
        }

        // 逐字节滚动复制：源与目标重叠时重复序列（LZ4 的核心特性）
        let pos = out.len() - offset;
        for i in 0..mlen {
            let b = out[pos + i];
            out.push(b);
        }
    }

    if expected_size > 0 && out.len() != expected_size {
        return Err(Error::msg(format!(
            "LZ4: 解压大小不符 {} != {expected_size}",
            out.len()
        )));
    }
    Ok(out)
}

/// LZ4 legacy 容器（magic 0x184C2102）：连续 [u32 压缩块长][block] 段，csize=0 结束。
pub fn decompress_legacy(src: &[u8]) -> Result<Vec<u8>> {
    if src.len() < 4 {
        return Err(Error::msg("LZ4 legacy: 数据过短"));
    }
    let magic = u32::from_le_bytes(src[0..4].try_into().unwrap());
    if magic != 0x184C_2102 {
        return Err(Error::msg(format!("LZ4 legacy: magic 不匹配 0x{magic:08X}")));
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
            return Err(Error::msg("LZ4 legacy: 块长度越界"));
        }
        out.extend_from_slice(&decompress(&src[pos..pos + csize], 0)?);
        pos += csize;
    }
    Ok(out)
}

/// LZ4 frame 容器（magic 0x184D2204）：FLG/BD/可选字段/HC + 块序列，size==0 结束。
pub fn decompress_frame(src: &[u8]) -> Result<Vec<u8>> {
    if src.len() < 7 {
        return Err(Error::msg("LZ4 frame: 数据过短"));
    }
    let magic = u32::from_le_bytes(src[0..4].try_into().unwrap());
    if magic != 0x184D_2204 {
        return Err(Error::msg(format!("LZ4 frame: magic 不匹配 0x{magic:08X}")));
    }
    let mut pos = 4usize;
    let flg = src[pos];
    pos += 1;
    pos += 1; // BD
    let content_size = flg & 0x08 != 0;
    let dict_id = flg & 0x01 != 0;
    let block_chksum = flg & 0x10 != 0;
    if content_size {
        pos = pos.checked_add(8).ok_or_else(|| Error::msg("LZ4 frame: 溢出"))?;
    }
    if dict_id {
        pos = pos.checked_add(4).ok_or_else(|| Error::msg("LZ4 frame: 溢出"))?;
    }
    pos += 1; // HC
    if pos > src.len() {
        return Err(Error::msg("LZ4 frame: 头截断"));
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
            return Err(Error::msg("LZ4 frame: 块长度越界"));
        }
        let block = &src[pos..pos + size];
        pos += size;
        if block_chksum {
            pos = pos.checked_add(4).ok_or_else(|| Error::msg("LZ4 frame: 校验和越界"))?;
        }
        if uncompressed {
            out.extend_from_slice(block);
        } else {
            out.extend_from_slice(&decompress(block, 0)?);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lz4_raw_literals() {
        // token=0x50 → 5 literals，无 match
        let src = [0x50, b'h', b'e', b'l', b'l', b'o'];
        assert_eq!(decompress(&src, 5).unwrap(), b"hello");
    }

    #[test]
    fn lz4_with_overlapping_match() {
        // "aaaaaa": token=0x11 → 1 literal + match(1+4=5)，literal='a'，offset=1
        // 从 out[-1] 滚动复制 5 次 → 共 6 个 a
        let src = [0x11, b'a', 0x01, 0x00];
        assert_eq!(decompress(&src, 6).unwrap(), b"aaaaaa");
    }

    #[test]
    fn lz4_mismatch_size_rejected() {
        let src = [0x50, b'h', b'e', b'l', b'l', b'o'];
        assert!(decompress(&src, 99).is_err(), "预期大小不符应报错");
    }

    #[test]
    fn lz4_length_extension_overflow() {
        // token=0x00 + 0xFF... literal 长度扩展远超数据 → 报错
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
        src.push(0x00); // FLG：无 content_size/dict_id/block_chksum
        src.push(0x00); // BD
        src.push(0x00); // HC
        src.extend_from_slice(&(block.len() as u32).to_le_bytes());
        src.extend_from_slice(&block);
        src.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(decompress_frame(&src).unwrap(), b"hello");
    }

    #[test]
    fn lz4_frame_uncompressed_block() {
        // 未压缩块（最高位置 1）直接透传
        let mut src = Vec::new();
        src.extend_from_slice(&0x184D_2204u32.to_le_bytes());
        src.extend_from_slice(&[0x00, 0x00, 0x00]);
        src.extend_from_slice(&(0x8000_0003u32).to_le_bytes());
        src.extend_from_slice(b"abc");
        src.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(decompress_frame(&src).unwrap(), b"abc");
    }
}
