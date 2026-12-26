//! XZ non-LZMA2 filters (BCJ branch/call/jump converters and Delta), decoder direction.
//!
//! Implements the filter IDs defined by the .xz File Format Specification 1.2.1
//! (section 5.3.2 / 5.3.3). These filters convert relative instruction addresses
//! into absolute ones to improve LZMA2 compression; decoding performs the inverse
//! transformation. Zero dependencies.

use fs_toolkit_base::error::{Error, Result};

/// Known non-LZMA2 xz filter IDs.
pub const FILTER_DELTA: u64 = 0x03;
pub const FILTER_X86: u64 = 0x04;
pub const FILTER_POWERPC: u64 = 0x05;
pub const FILTER_IA64: u64 = 0x06;
pub const FILTER_ARM: u64 = 0x07;
pub const FILTER_ARMTHUMB: u64 = 0x08;
pub const FILTER_SPARC: u64 = 0x09;
pub const FILTER_ARM64: u64 = 0x0A;
pub const FILTER_RISCV: u64 = 0x0B;

/// Required input alignment for each filter (start offset must be a multiple).
pub fn alignment(filter_id: u64) -> Result<u32> {
    match filter_id {
        FILTER_X86 => Ok(1),
        FILTER_POWERPC | FILTER_ARM | FILTER_SPARC | FILTER_ARM64 => Ok(4),
        FILTER_IA64 => Ok(16),
        FILTER_ARMTHUMB | FILTER_RISCV => Ok(2),
        FILTER_DELTA => Ok(1),
        _ => Err(Error::msg(format!("xz: unknown filter id 0x{filter_id:X}"))),
    }
}

/// Apply one filter's decoder to `buf` in place.
///
/// `start_offset` is the 32-bit start offset from the filter properties
/// (0 when properties are empty). `props` is used only by Delta.
pub fn decode(filter_id: u64, start_offset: u32, props: &[u8], buf: &mut [u8]) -> Result<()> {
    let align = alignment(filter_id)?;
    if !start_offset.is_multiple_of(align) {
        return Err(Error::msg(format!(
            "xz: filter 0x{filter_id:X} start offset {start_offset} not aligned to {align}"
        )));
    }
    match filter_id {
        FILTER_X86 => x86_decode(buf, start_offset),
        FILTER_POWERPC => powerpc_decode(buf, start_offset),
        FILTER_IA64 => ia64_decode(buf, start_offset),
        FILTER_ARM => arm_decode(buf, start_offset),
        FILTER_ARMTHUMB => armthumb_decode(buf, start_offset),
        FILTER_SPARC => sparc_decode(buf, start_offset),
        FILTER_ARM64 => arm64_decode(buf, start_offset),
        FILTER_RISCV => riscv_decode(buf, start_offset),
        FILTER_DELTA => {
            let dist = props
                .first()
                .ok_or_else(|| Error::msg("xz: delta filter missing properties"))?;
            delta_decode(buf, (*dist as usize) + 1);
        }
        _ => unreachable!("alignment() rejected unknown filter"),
    }
    Ok(())
}

fn delta_decode(buf: &mut [u8], distance: usize) {
    let mut history = [0u8; 256];
    let mut pos = 0u8;
    for b in buf.iter_mut() {
        let tmp = history[(distance + pos as usize) & 0xFF];
        let v = b.wrapping_add(tmp);
        history[pos as usize] = v;
        pos = pos.wrapping_sub(1);
        *b = v;
    }
}

#[inline]
fn test_msbyte(b: u8) -> bool {
    ((b as u32 + 1) & 0xFE) == 0
}

/// x86 BCJ decoder: E8/E9 rel32 with 24-bit sign extension and prev_mask tracking.
fn x86_decode(buf: &mut [u8], start: u32) {
    if buf.len() <= 4 {
        return;
    }
    let size = buf.len() - 4;
    let now_pos = start.wrapping_add(5);
    let mut prev_mask: u32 = 0;
    let mut prev_pos: usize = 0;
    let mut i: usize = 0;
    while i < size {
        if (buf[i] & 0xFE) != 0xE8 {
            i += 1;
            continue;
        }
        let dist = i - prev_pos;
        prev_mask = if dist > 3 { 0 } else { prev_mask >> dist };
        prev_pos = i;

        let ok_mask = prev_mask == 0
            || (prev_mask <= 4
                && prev_mask != 3
                && !test_msbyte(buf[i + 1 + (prev_mask >> 1) as usize]));
        if test_msbyte(buf[i + 4]) && ok_mask {
            let src = u32::from_le_bytes(buf[i + 1..i + 5].try_into().unwrap());
            let pc = 0u32.wrapping_sub(now_pos.wrapping_add(i as u32));
            let mut dest = src.wrapping_add(pc);
            if prev_mask != 0 {
                let j = (prev_mask & 6) << 2;
                if test_msbyte((dest >> j) as u8) {
                    dest ^= (0x100u32 << j) - 1;
                    dest = dest.wrapping_add(pc);
                }
            }
            dest &= 0x01FF_FFFF;
            dest |= 0u32.wrapping_sub(dest & 0x0100_0000);
            buf[i + 1..i + 5].copy_from_slice(&dest.to_le_bytes());
            i += 5;
        } else {
            prev_mask |= 1 << 3;
            i += 1;
        }
    }
}

fn powerpc_decode(buf: &mut [u8], start: u32) {
    let size = buf.len() & !3;
    let mut i = 0;
    while i < size {
        if (buf[i] >> 2) == 0x12 && (buf[i + 3] & 3) == 1 {
            let src = (((buf[i] as u32) & 3) << 24)
                | ((buf[i + 1] as u32) << 16)
                | ((buf[i + 2] as u32) << 8)
                | ((buf[i + 3] as u32) & !3);
            let dest = src.wrapping_sub(start.wrapping_add(i as u32));
            buf[i] = 0x48 | ((dest >> 24) as u8 & 0x03);
            buf[i + 1] = (dest >> 16) as u8;
            buf[i + 2] = (dest >> 8) as u8;
            buf[i + 3] = (buf[i + 3] & 0x03) | (dest as u8);
        }
        i += 4;
    }
}

fn ia64_decode(buf: &mut [u8], start: u32) {
    const BRANCH_TABLE: [u32; 32] = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4,
        0, 0,
    ];
    let size = buf.len() & !15;
    let mut i = 0;
    while i < size {
        let mask = BRANCH_TABLE[(buf[i] & 0x1F) as usize];
        let mut bit_pos = 5u32;
        for slot in 0..3 {
            if (mask >> slot) & 1 == 0 {
                bit_pos += 41;
                continue;
            }
            let byte_pos = (bit_pos >> 3) as usize;
            let bit_res = bit_pos & 7;
            let mut instruction = 0u64;
            for j in 0..6 {
                instruction += (buf[i + j + byte_pos] as u64) << (8 * j);
            }
            let mut inst_norm = instruction >> bit_res;
            if ((inst_norm >> 37) & 0xF) == 0x5 && ((inst_norm >> 9) & 0x7) == 0 {
                let mut src = ((inst_norm >> 13) & 0xFFFFF) as u32;
                src |= (((inst_norm >> 36) & 1) as u32) << 20;
                src <<= 4;
                let dest = src.wrapping_sub(start.wrapping_add(i as u32)) >> 4;
                inst_norm &= !((0x8FFFFFu64) << 13);
                inst_norm |= (dest as u64 & 0xFFFFF) << 13;
                inst_norm |= (dest as u64 & 0x100000) << (36 - 20);
                instruction &= (1u64 << bit_res) - 1;
                instruction |= inst_norm << bit_res;
                for j in 0..6 {
                    buf[i + j + byte_pos] = (instruction >> (8 * j)) as u8;
                }
            }
            bit_pos += 41;
        }
        i += 16;
    }
}

fn arm_decode(buf: &mut [u8], start: u32) {
    let size = buf.len() & !3;
    let mut i = 0;
    while i < size {
        if buf[i + 3] == 0xEB {
            let src = ((buf[i + 2] as u32) << 16) | ((buf[i + 1] as u32) << 8) | (buf[i] as u32);
            let dest = (src << 2).wrapping_sub(start.wrapping_add(i as u32).wrapping_add(8)) >> 2;
            buf[i + 2] = (dest >> 16) as u8;
            buf[i + 1] = (dest >> 8) as u8;
            buf[i] = dest as u8;
        }
        i += 4;
    }
}

fn armthumb_decode(buf: &mut [u8], start: u32) {
    if buf.len() < 4 {
        return;
    }
    let size = buf.len() - 4;
    let mut i = 0;
    while i <= size {
        if (buf[i + 1] & 0xF8) == 0xF0 && (buf[i + 3] & 0xF8) == 0xF8 {
            let src = (((buf[i + 1] as u32) & 7) << 19)
                | ((buf[i] as u32) << 11)
                | (((buf[i + 3] as u32) & 7) << 8)
                | (buf[i + 2] as u32);
            let dest = (src << 1).wrapping_sub(start.wrapping_add(i as u32).wrapping_add(4)) >> 1;
            buf[i + 1] = 0xF0 | ((dest >> 19) as u8 & 0x7);
            buf[i] = (dest >> 11) as u8;
            buf[i + 3] = 0xF8 | ((dest >> 8) as u8 & 0x7);
            buf[i + 2] = dest as u8;
            i += 4;
        } else {
            i += 2;
        }
    }
}

fn sparc_decode(buf: &mut [u8], start: u32) {
    let size = buf.len() & !3;
    let mut i = 0;
    while i < size {
        if (buf[i] == 0x40 && (buf[i + 1] & 0xC0) == 0x00)
            || (buf[i] == 0x7F && (buf[i + 1] & 0xC0) == 0xC0)
        {
            let src = ((buf[i] as u32) << 24)
                | ((buf[i + 1] as u32) << 16)
                | ((buf[i + 2] as u32) << 8)
                | (buf[i + 3] as u32);
            let dest = (src << 2).wrapping_sub(start.wrapping_add(i as u32)) >> 2;
            let dest = (((0u32.wrapping_sub((dest >> 22) & 1)) << 22) & 0x3FFF_FFFF)
                | (dest & 0x3F_FFFF)
                | 0x4000_0000;
            buf[i] = (dest >> 24) as u8;
            buf[i + 1] = (dest >> 16) as u8;
            buf[i + 2] = (dest >> 8) as u8;
            buf[i + 3] = dest as u8;
        }
        i += 4;
    }
}

fn arm64_decode(buf: &mut [u8], start: u32) {
    let size = buf.len() & !3;
    let mut i = 0;
    while i < size {
        let pc = start.wrapping_add(i as u32);
        let mut instr = u32::from_le_bytes(buf[i..i + 4].try_into().unwrap());
        if (instr >> 26) == 0x25 {
            let src = instr;
            instr = 0x9400_0000;
            let pc = 0u32.wrapping_sub(pc >> 2);
            instr |= (src.wrapping_add(pc)) & 0x03FF_FFFF;
            buf[i..i + 4].copy_from_slice(&instr.to_le_bytes());
        } else if (instr & 0x9F00_0000) == 0x9000_0000 {
            let src = ((instr >> 29) & 3) | ((instr >> 3) & 0x001F_FFFC);
            if (src + 0x0002_0000) & 0x001C_0000 == 0 {
                instr &= 0x9000_001F;
                let pc = 0u32.wrapping_sub(pc >> 12);
                let dest = src.wrapping_add(pc);
                instr |= (dest & 3) << 29;
                instr |= (dest & 0x0003_FFFC) << 3;
                instr |= (0u32.wrapping_sub(dest & 0x0002_0000)) & 0x00E0_0000;
                buf[i..i + 4].copy_from_slice(&instr.to_le_bytes());
            }
        }
        i += 4;
    }
}

#[inline]
fn not_auipc_pair(auipc: u32, inst2: u32) -> bool {
    (((auipc) << 8) ^ ((inst2).wrapping_sub(3))) & 0xF8_003 != 0
}

#[inline]
fn not_special_auipc(auipc: u32, inst2_rs1: u32) -> bool {
    ((auipc).wrapping_sub(0x3117) << 18) >= (inst2_rs1 & 0x1D)
}

fn riscv_decode(buf: &mut [u8], start: u32) {
    if buf.len() < 8 {
        return;
    }
    let size = buf.len() - 8;
    let mut i = 0;
    while i <= size {
        let inst = buf[i] as u32;
        if inst == 0xEF {
            let b1 = buf[i + 1] as u32;
            if (b1 & 0x0D) == 0 {
                let b2 = buf[i + 2] as u32;
                let b3 = buf[i + 3] as u32;
                let pc = start.wrapping_add(i as u32);
                let mut addr = ((b1 & 0xF0) << 13) | (b2 << 9) | (b3 << 1);
                addr = addr.wrapping_sub(pc);
                buf[i + 1] = ((b1 & 0x0F) | ((addr >> 8) & 0xF0)) as u8;
                buf[i + 2] =
                    (((addr >> 16) & 0x0F) | ((addr >> 7) & 0x10) | ((addr << 4) & 0xE0)) as u8;
                buf[i + 3] = (((addr >> 4) & 0x7F) | ((addr >> 13) & 0x80)) as u8;
                i += 4;
                continue;
            }
        } else if (inst & 0x7F) == 0x17 {
            let mut auipc = inst
                | ((buf[i + 1] as u32) << 8)
                | ((buf[i + 2] as u32) << 16)
                | ((buf[i + 3] as u32) << 24);
            let mut inst2: u32;
            if auipc & 0xE80 != 0 {
                inst2 = u32::from_le_bytes(buf[i + 4..i + 8].try_into().unwrap());
                if not_auipc_pair(auipc, inst2) {
                    i += 6;
                    continue;
                }
                let mut addr = auipc & 0xFFFF_F000;
                addr = addr.wrapping_add(inst2 >> 20);
                auipc = 0x17 | (2 << 7) | (inst2 << 12);
                inst2 = addr;
            } else {
                let inst2_rs1 = auipc >> 27;
                if not_special_auipc(auipc, inst2_rs1) {
                    i += 4;
                    continue;
                }
                let mut addr = u32::from_be_bytes(buf[i + 4..i + 8].try_into().unwrap());
                addr = addr.wrapping_sub(start.wrapping_add(i as u32));
                inst2 = (auipc >> 12) | (addr << 20);
                auipc = 0x17 | (inst2_rs1 << 7) | ((addr.wrapping_add(0x800)) & 0xFFFF_F000);
            }
            buf[i..i + 4].copy_from_slice(&auipc.to_le_bytes());
            buf[i + 4..i + 8].copy_from_slice(&inst2.to_le_bytes());
            i += 8;
            continue;
        }
        i += 2;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_alignments() {
        assert_eq!(alignment(FILTER_X86).unwrap(), 1);
        assert_eq!(alignment(FILTER_ARMTHUMB).unwrap(), 2);
        assert_eq!(alignment(FILTER_ARM64).unwrap(), 4);
        assert_eq!(alignment(FILTER_IA64).unwrap(), 16);
        assert!(alignment(0x99).is_err());
    }

    #[test]
    fn delta_roundtrip() {
        let plain: Vec<u8> = (0..300).map(|i| (i * 7 + 3) as u8).collect();
        let mut buf = plain.clone();
        // encoder: tmp = delta[(distance + pos) & 0xff]; delta[pos] = byte; out = byte - tmp
        let distance = 4usize;
        let mut history = [0u8; 256];
        let mut pos = 0u8;
        for b in buf.iter_mut() {
            let tmp = history[(distance + pos as usize) & 0xFF];
            history[pos as usize] = *b;
            pos = pos.wrapping_sub(1);
            *b = b.wrapping_sub(tmp);
        }
        delta_decode(&mut buf, distance);
        assert_eq!(buf, plain);
    }
}
