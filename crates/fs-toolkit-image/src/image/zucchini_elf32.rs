//! Zucchini reference extraction/writing for ELF32 x86 (`Ex86`) and ARM32 (`EA32`).
//!
//! Mirrors upstream `DisassemblerElfIntel<Elf32IntelTraits>` and
//! `DisassemblerElfAArch32` from Chromium's Zucchini.

use fs_toolkit_base::error::{Error, Result};

use super::zucchini::{EXE_EA32, EXE_EX86};
use super::zucchini_exe::{AddressTranslator, RefDisasm, Unit, abs32_gaps, u16le, u32le};

const K_RVA_BOUND: u32 = 0x7FFF_FFFF;
const K_INVALID_OFFSET: u32 = 0xFFFF_FFFE;
const K_INVALID_RVA: u32 = 0xFFFF_FFFE;
const K_SIZE_BOUND: u64 = 0x7FFF_0000;

const SECTION_BIT_SAFE: u32 = 1;
const SECTION_BIT_USEFUL_FOR_TRANSLATOR: u32 = 2;
const SECTION_BIT_USEFUL_FOR_OFFSET_BOUND: u32 = 4;
const SECTION_BIT_MAYBE_USEFUL_FOR_POINTERS: u32 = 8;

#[derive(Debug, Clone, Copy)]
struct Section {
    sh_type: u32,
    sh_flags: u32,
    sh_addr: u32,
    sh_offset: u32,
    sh_size: u32,
    sh_entsize: u32,
    judgement: u32,
}

fn judge_section(image_size: usize, s: &Section) -> u32 {
    if s.sh_addr as u64 + s.sh_size as u64 > K_SIZE_BOUND
        || s.sh_size as u64 > K_SIZE_BOUND
        || s.sh_offset as u64 + s.sh_size as u64 > K_SIZE_BOUND
    {
        return 0;
    }
    let bound = if s.sh_type == 8 {
        K_SIZE_BOUND
    } else {
        image_size as u64
    };
    if s.sh_offset as u64 + s.sh_size as u64 > bound {
        return 0;
    }
    if s.sh_size == 0 || s.sh_addr == 0 {
        return SECTION_BIT_SAFE;
    }
    if s.sh_type == 8 {
        if s.sh_flags & 0x400 != 0 {
            return SECTION_BIT_SAFE;
        }
        return SECTION_BIT_SAFE | SECTION_BIT_USEFUL_FOR_TRANSLATOR;
    }
    SECTION_BIT_SAFE
        | SECTION_BIT_USEFUL_FOR_TRANSLATOR
        | SECTION_BIT_USEFUL_FOR_OFFSET_BOUND
        | SECTION_BIT_MAYBE_USEFUL_FOR_POINTERS
}

#[derive(Debug, Clone, Copy)]
struct RelocSection {
    offset: u32,
    size: u32,
    entry_size: u32,
}

#[derive(Debug, Clone)]
pub struct Elf32Disasm {
    is_arm: bool,
    image: Vec<u8>,
    translator: AddressTranslator,
    reloc_sections: Vec<RelocSection>,
    /// `(sh_offset, sh_size)` of executable sections sorted by `sh_offset`.
    exec_ranges: Vec<(u32, u32)>,
    /// `(sh_addr, sh_size, sh_offset)` for code sections.
    code_sections: Vec<Section>,
    reloc_locations: Vec<u32>,
    abs32_locations: Vec<u32>,
    rel32_locations: [Vec<u32>; 5],
    groups: Vec<(usize, u8)>,
}

const EX86_GROUPS: &[(usize, u8)] = &[(0, 0), (1, 1), (2, 2)];
const EA32_GROUPS: &[(usize, u8)] = &[(0, 0), (1, 1), (2, 2), (3, 2), (4, 2), (5, 2), (6, 2)];

impl Elf32Disasm {
    pub fn parse(orig: &[u8], exe_type: u32) -> Result<Self> {
        if exe_type != EXE_EX86 && exe_type != EXE_EA32 {
            return Err(Error::msg("zucchini: invalid ELF32 element type"));
        }
        let is_arm = exe_type == EXE_EA32;
        let image = orig;
        if image.len() < 52 || &image[..4] != b"\x7fELF" {
            return Err(Error::msg("zucchini: invalid ELF magic"));
        }
        if image[4] != 1 || image[5] != 1 || image[6] != 1 {
            return Err(Error::msg(
                "zucchini: unsupported ELF32 class/endian/version",
            ));
        }
        let e_type = u16le(image, 16);
        let e_machine = u16le(image, 18);
        let e_version = u32le(image, 20);
        let e_phoff = u32le(image, 28) as usize;
        let e_shoff = u32le(image, 32) as usize;
        let e_phnum = u16le(image, 44) as usize;
        let e_shentsize = u16le(image, 46) as usize;
        let e_shnum = u16le(image, 48) as usize;
        let e_shstrndx = u16le(image, 50) as usize;
        let expected_machine = if is_arm { 40u16 } else { 3u16 };
        if (e_type != 2 && e_type != 3)
            || e_machine != expected_machine
            || e_version != 1
            || e_shentsize != 40
            || e_shstrndx >= e_shnum
        {
            return Err(Error::msg("zucchini: invalid ELF32 header"));
        }
        let sh_end = e_shoff
            .checked_add(e_shnum * 40)
            .filter(|&v| v <= image.len())
            .ok_or_else(|| Error::msg("zucchini: ELF32 section table out of bounds"))?;
        let ph_end = e_phoff
            .checked_add(e_phnum * 32)
            .filter(|&v| v <= image.len())
            .ok_or_else(|| Error::msg("zucchini: ELF32 phdr table out of bounds"))?;
        let mut offset_bound = sh_end.max(ph_end);
        for i in 0..e_phnum {
            let p = e_phoff + i * 32;
            let p_offset = u32le(image, p + 4) as usize;
            let p_filesz = u32le(image, p + 16) as usize;
            let seg_end = p_offset
                .checked_add(p_filesz)
                .filter(|&v| v <= image.len())
                .ok_or_else(|| Error::msg("zucchini: ELF32 segment out of bounds"))?;
            offset_bound = offset_bound.max(seg_end);
        }

        let mut sections = Vec::with_capacity(e_shnum);
        let mut units = Vec::with_capacity(e_shnum);
        for i in 0..e_shnum {
            let p = e_shoff + i * 40;
            let s = Section {
                sh_type: u32le(image, p + 4),
                sh_flags: u32le(image, p + 8),
                sh_addr: u32le(image, p + 12),
                sh_offset: u32le(image, p + 16),
                sh_size: u32le(image, p + 20),
                sh_entsize: u32le(image, p + 36),
                judgement: 0,
            };
            let j = judge_section(image.len(), &s);
            if j & SECTION_BIT_SAFE == 0 {
                return Err(Error::msg("zucchini: malformed ELF32 section"));
            }
            if j & SECTION_BIT_USEFUL_FOR_TRANSLATOR != 0 {
                units.push(Unit {
                    offset_begin: s.sh_offset,
                    offset_size: s.sh_size,
                    rva_begin: s.sh_addr,
                    rva_size: s.sh_size,
                });
            }
            if j & SECTION_BIT_USEFUL_FOR_OFFSET_BOUND != 0 {
                offset_bound = offset_bound.max((s.sh_offset + s.sh_size) as usize);
            }
            sections.push((s, j));
        }
        let str_sec = sections[e_shstrndx].0;
        if str_sec.sh_size > 0 {
            let lo = str_sec.sh_offset as usize;
            let hi = lo + str_sec.sh_size as usize;
            if hi > image.len() || image[hi - 1] != 0 {
                return Err(Error::msg("zucchini: invalid ELF32 string section"));
            }
        }
        let translator = AddressTranslator::initialize(units)?;
        let image = image[..offset_bound.min(image.len())].to_vec();
        let mut reloc_sections = Vec::new();
        let mut code_sections = Vec::new();
        for (mut s, _) in sections {
            s.judgement = judge_section(image.len(), &s);
            if s.judgement & SECTION_BIT_MAYBE_USEFUL_FOR_POINTERS == 0 {
                continue;
            }
            if (s.sh_type == 9 && s.sh_entsize == 8) || (s.sh_type == 4 && s.sh_entsize == 12) {
                reloc_sections.push(RelocSection {
                    offset: s.sh_offset,
                    size: s.sh_size,
                    entry_size: s.sh_entsize,
                });
            } else if s.sh_type == 1 && s.sh_flags & 4 != 0 {
                code_sections.push(s);
            }
        }
        reloc_sections.sort_by_key(|r| r.offset);
        code_sections.sort_by_key(|s| s.sh_offset);
        let exec_ranges = code_sections
            .iter()
            .map(|s| (s.sh_offset, s.sh_size))
            .collect();

        let mut d = Self {
            is_arm,
            image,
            translator,
            reloc_sections,
            exec_ranges,
            code_sections,
            reloc_locations: Vec::new(),
            abs32_locations: Vec::new(),
            rel32_locations: [Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new()],
            groups: if is_arm {
                EA32_GROUPS.to_vec()
            } else {
                EX86_GROUPS.to_vec()
            },
        };
        d.get_abs32_from_reloc_sections();
        if is_arm {
            d.get_rel32_arm();
        } else {
            d.get_rel32_x86();
        }
        Ok(d)
    }

    fn read_relocs(&self, lo: u32, hi: u32) -> Vec<(u32, u32)> {
        if self.reloc_sections.is_empty() {
            return Vec::new();
        }
        let rel_type = if self.is_arm { 23u32 } else { 8u32 };
        let sec_idx = self.reloc_sections.partition_point(|s| s.offset <= lo);
        let mut cur = sec_idx.saturating_sub(1);
        let mut cursor = {
            let s = &self.reloc_sections[cur];
            let mut c = s.offset;
            if c < lo {
                c += (lo - c).div_ceil(s.entry_size) * s.entry_size;
            }
            c
        };
        let end_sec_idx = self.reloc_sections.partition_point(|s| s.offset <= hi);
        let mut effective_hi = hi;
        if end_sec_idx > 0 {
            let s = &self.reloc_sections[end_sec_idx - 1];
            if hi - s.offset < s.size {
                effective_hi = s.offset + (hi - s.offset).div_ceil(s.entry_size) * s.entry_size;
            }
        }
        let mut out = Vec::new();
        loop {
            if cur >= self.reloc_sections.len() {
                break;
            }
            let s = &self.reloc_sections[cur];
            let end = s.offset + s.size;
            if cursor + s.entry_size > effective_hi {
                break;
            }
            if cursor >= end {
                cur += 1;
                if cur >= self.reloc_sections.len() {
                    break;
                }
                cursor = self.reloc_sections[cur].offset;
                continue;
            }
            let p = cursor as usize;
            let r_offset = u32le(&self.image, p);
            let r_info = u32le(&self.image, p + 4);
            cursor += s.entry_size;
            if r_info & 0xFF != rel_type {
                continue;
            }
            let target = self.translator.rva_to_offset(r_offset);
            if target == K_INVALID_OFFSET || target as usize + 4 > self.image.len() {
                continue;
            }
            out.push((p as u32, target));
        }
        out
    }

    fn get_abs32_from_reloc_sections(&mut self) {
        let relocs = self.read_relocs(0, self.image.len() as u32);
        self.reloc_locations = relocs.iter().map(|&(loc, _)| loc).collect();
        let mut locations: Vec<u32> = relocs.into_iter().map(|(_, target)| target).collect();
        locations.sort_unstable();
        let mut kept = Vec::with_capacity(locations.len());
        for &loc in &locations {
            let p = loc as usize;
            if p + 4 > self.image.len() {
                continue;
            }
            let rva = u32le(&self.image, p);
            if rva >= K_RVA_BOUND {
                continue;
            }
            if self.translator.rva_to_offset(rva) != K_INVALID_OFFSET {
                kept.push(loc);
            }
        }
        let mut filtered: Vec<u32> = Vec::with_capacity(kept.len());
        for loc in kept {
            if let Some(&prev) = filtered.last() {
                if loc - prev < 4 {
                    continue;
                }
            }
            filtered.push(loc);
        }
        self.abs32_locations = filtered;
    }

    fn target_in_exec(&self, offset: u32) -> bool {
        let idx = self.exec_ranges.partition_point(|&(off, _)| off <= offset);
        if idx == 0 {
            return false;
        }
        let (off, size) = self.exec_ranges[idx - 1];
        offset >= off && offset - off < size
    }

    fn get_rel32_x86(&mut self) {
        for sec in &self.code_sections {
            let reg_lo = sec.sh_offset as usize;
            let reg_hi = reg_lo + sec.sh_size as usize;
            if reg_hi > self.image.len() {
                continue;
            }
            let start_rva = sec.sh_addr;
            let end_rva = start_rva.wrapping_add(sec.sh_size);
            for (gap_lo, gap_hi) in abs32_gaps(&self.abs32_locations, reg_lo, reg_hi, 4) {
                let mut cursor = gap_lo;
                while cursor < gap_hi {
                    let matched = if cursor + 5 <= gap_hi
                        && (self.image[cursor] == 0xE8 || self.image[cursor] == 0xE9)
                    {
                        Some((1usize, false))
                    } else if cursor + 6 <= gap_hi
                        && self.image[cursor] == 0x0F
                        && (self.image[cursor + 1] & 0xF0) == 0x80
                    {
                        Some((2usize, false))
                    } else {
                        None
                    };
                    if let Some((opcode_size, can_outside)) = matched {
                        let loc = cursor + opcode_size;
                        let loc_rva = self.translator.offset_to_rva(loc as u32);
                        let disp = u32le(&self.image, loc);
                        let target_rva = loc_rva.wrapping_add(4).wrapping_add(disp);
                        let valid = loc_rva != K_INVALID_RVA
                            && (can_outside || (start_rva <= target_rva && target_rva < end_rva));
                        if valid {
                            // Check target RVA translates to an offset.
                            if self.translator.rva_to_offset(target_rva) != K_INVALID_OFFSET {
                                self.rel32_locations[0].push(loc as u32);
                                cursor += opcode_size + 4;
                                continue;
                            }
                        }
                        cursor += 1;
                    } else {
                        cursor += 1;
                    }
                }
            }
        }
        self.rel32_locations[0].sort_unstable();
    }

    fn is_exec_section_thumb2(&self, s: &Section) -> bool {
        if !s.sh_addr.is_multiple_of(4) || !s.sh_size.is_multiple_of(4) {
            return true;
        }
        let mut num = 0usize;
        let mut den = 0usize;
        let mut p = s.sh_offset as usize;
        let end = p + s.sh_size as usize;
        while p + 4 <= end {
            if self.image[p + 3] & 0xF0 == 0xE0 {
                num += 1;
            }
            den += 1;
            p += 4;
        }
        (num as f64) < (den as f64 * 0.4)
    }

    fn get_rel32_arm(&mut self) {
        for sec in &self.code_sections {
            let thumb = self.is_exec_section_thumb2(sec);
            let reg_lo = sec.sh_offset as usize;
            let reg_hi = reg_lo + sec.sh_size as usize;
            if reg_hi > self.image.len() {
                continue;
            }
            for (gap_lo, gap_hi) in abs32_gaps(&self.abs32_locations, reg_lo, reg_hi, 4) {
                if thumb {
                    let mut p = gap_lo + (gap_lo & 1);
                    while p + 2 <= gap_hi {
                        let code16 = u16le(&self.image, p);
                        let instr_size = thumb2_instr_size(code16);
                        let instr_rva = self.translator.offset_to_rva(p as u32);
                        let mut found: Option<(usize, u32)> = None;
                        if instr_size == 2 {
                            if let Some(t) = read_t8(instr_rva, code16) {
                                found = Some((1, t));
                            } else if let Some(t) = read_t11(instr_rva, code16) {
                                found = Some((2, t));
                            }
                        } else if p + 4 <= gap_hi {
                            let code32 = ((u16le(&self.image, p) as u32) << 16)
                                | u16le(&self.image, p + 2) as u32;
                            if let Some(t) = read_t20(instr_rva, code32) {
                                found = Some((3, t));
                            } else if let Some(t) = read_t24(instr_rva, code32) {
                                found = Some((4, t));
                            }
                        }
                        if let Some((kind, target_rva)) = found {
                            let target = self.translator.rva_to_offset(target_rva);
                            if target != K_INVALID_OFFSET && self.target_in_exec(target) {
                                self.rel32_locations[kind].push(p as u32);
                            }
                        }
                        p += instr_size;
                    }
                } else {
                    let mut p = gap_lo + ((4 - (gap_lo % 4)) % 4);
                    while p + 4 <= gap_hi {
                        let code32 = u32le(&self.image, p);
                        let instr_rva = self.translator.offset_to_rva(p as u32);
                        if let Some(target_rva) = read_a24(instr_rva, code32) {
                            let target = self.translator.rva_to_offset(target_rva);
                            if target != K_INVALID_OFFSET && self.target_in_exec(target) {
                                self.rel32_locations[0].push(p as u32);
                            }
                        }
                        p += 4;
                    }
                }
            }
        }
        for v in &mut self.rel32_locations {
            v.sort_unstable();
        }
    }
}

fn thumb2_instr_size(code16: u16) -> usize {
    if (code16 & 0xF000) == 0xF000 || (code16 & 0xF800) == 0xE800 {
        4
    } else {
        2
    }
}

// ---------------------------------------------------------------------------
// AArch32 branch encodings (A24, T8, T11, T20, T24)
// ---------------------------------------------------------------------------

fn sign_extend(v: u32, bits: u32) -> i32 {
    ((v as i32) << (32 - bits)) >> (32 - bits)
}

fn signed_fit(v: i32, bits: u32) -> bool {
    let min = -(1i64 << (bits - 1));
    let max = (1i64 << (bits - 1)) - 1;
    (v as i64) >= min && (v as i64) <= max
}

fn arm_target_from_disp(instr_rva: u32, disp: i32, align: u32) -> u32 {
    let ret = instr_rva.wrapping_add(8).wrapping_add(disp as u32);
    ret - (ret & (align - 1))
}

fn thumb_target_from_disp(instr_rva: u32, disp: i32, align: u32) -> u32 {
    let ret = instr_rva.wrapping_add(4).wrapping_add(disp as u32);
    ret - (ret & (align - 1))
}

fn arm_disp_from_target(instr_rva: u32, target_rva: u32, align: u32) -> i32 {
    let ret = (target_rva as i32).wrapping_sub(instr_rva.wrapping_add(8) as i32);
    ret.wrapping_add((ret.wrapping_neg()) & (align as i32 - 1))
}

fn thumb_disp_from_target(instr_rva: u32, target_rva: u32, align: u32) -> i32 {
    let ret = (target_rva as i32).wrapping_sub(instr_rva.wrapping_add(4) as i32);
    ret.wrapping_add((ret.wrapping_neg()) & (align as i32 - 1))
}

fn decode_a24(code: u32) -> Option<(i32, u32)> {
    let bits = (code >> 24) & 0x0F;
    if bits != 0xA && bits != 0xB {
        return None;
    }
    let mut disp = sign_extend(code & 0x00FF_FFFF, 24) << 2;
    if (code >> 28) & 0xF == 0xF {
        disp |= (((code >> 24) & 1) as i32) << 1;
        Some((disp, 2))
    } else {
        Some((disp, 4))
    }
}

fn encode_a24(disp: i32, code: &mut u32) -> bool {
    let bits = (*code >> 24) & 0x0F;
    if bits != 0xA && bits != 0xB || !signed_fit(disp, 26) {
        return false;
    }
    if (*code >> 28) & 0xF == 0xF {
        if (disp & 1) != 0 {
            return false;
        }
        let h = (disp >> 1) & 1;
        *code = (*code & 0xFEFF_FFFF) | ((h as u32) << 24);
    } else if (disp & 3) != 0 {
        return false;
    }
    *code = (*code & 0xFF00_0000) | (((disp >> 2) as u32) & 0x00FF_FFFF);
    true
}

fn read_a24(instr_rva: u32, code: u32) -> Option<u32> {
    if !instr_rva.is_multiple_of(4) {
        return None;
    }
    let (disp, align) = decode_a24(code)?;
    Some(arm_target_from_disp(instr_rva, disp, align))
}

fn write_a24(instr_rva: u32, target_rva: u32, code: &mut u32) -> bool {
    if !instr_rva.is_multiple_of(4) {
        return false;
    }
    let Some((_, align)) = decode_a24(*code) else {
        return false;
    };
    if !target_rva.is_multiple_of(align) {
        return false;
    }
    let disp = arm_disp_from_target(instr_rva, target_rva, align);
    encode_a24(disp, code)
}

fn decode_t8(c: u16) -> Option<i32> {
    if (c & 0xF000) == 0xD000 && (c & 0x0F00) != 0x0F00 {
        Some(sign_extend((c & 0xFF) as u32, 8) << 1)
    } else {
        None
    }
}
fn encode_t8(disp: i32, c: &mut u16) -> bool {
    if (*c & 0xF000) != 0xD000 || (*c & 0x0F00) == 0x0F00 || (disp & 1) != 0 || !signed_fit(disp, 9)
    {
        return false;
    }
    *c = (*c & 0xFF00) | (((disp >> 1) as u16) & 0xFF);
    true
}
fn read_t8(instr_rva: u32, c: u16) -> Option<u32> {
    if !instr_rva.is_multiple_of(2) {
        return None;
    }
    Some(thumb_target_from_disp(instr_rva, decode_t8(c)?, 2))
}
fn write_t8(instr_rva: u32, target_rva: u32, c: &mut u16) -> bool {
    if !instr_rva.is_multiple_of(2) || !target_rva.is_multiple_of(2) {
        return false;
    }
    encode_t8(thumb_disp_from_target(instr_rva, target_rva, 2), c)
}

fn decode_t11(c: u16) -> Option<i32> {
    if (c & 0xF800) == 0xE000 {
        Some(sign_extend((c & 0x7FF) as u32, 11) << 1)
    } else {
        None
    }
}
fn encode_t11(disp: i32, c: &mut u16) -> bool {
    if (*c & 0xF800) != 0xE000 || (disp & 1) != 0 || !signed_fit(disp, 12) {
        return false;
    }
    *c = (*c & 0xF800) | (((disp >> 1) as u16) & 0x7FF);
    true
}
fn read_t11(instr_rva: u32, c: u16) -> Option<u32> {
    if !instr_rva.is_multiple_of(2) {
        return None;
    }
    Some(thumb_target_from_disp(instr_rva, decode_t11(c)?, 2))
}
fn write_t11(instr_rva: u32, target_rva: u32, c: &mut u16) -> bool {
    if !instr_rva.is_multiple_of(2) || !target_rva.is_multiple_of(2) {
        return false;
    }
    encode_t11(thumb_disp_from_target(instr_rva, target_rva, 2), c)
}

fn decode_t20(c: u32) -> Option<i32> {
    if (c & 0xF800_D000) == 0xF000_8000 && (c & 0x03C0_0000) != 0x03C0_0000 {
        let imm11 = c & 0x7FF;
        let j2 = (c >> 11) & 1;
        let j1 = (c >> 13) & 1;
        let imm6 = (c >> 16) & 0x3F;
        let s = (c >> 26) & 1;
        let t = (imm6 << 12) | (imm11 << 1) | (s << 20) | (j2 << 19) | (j1 << 18);
        Some(sign_extend(t, 21))
    } else {
        None
    }
}
fn encode_t20(disp: i32, c: &mut u32) -> bool {
    if (*c & 0xF800_D000) != 0xF000_8000
        || (*c & 0x03C0_0000) == 0x03C0_0000
        || (disp & 1) != 0
        || !signed_fit(disp, 21)
    {
        return false;
    }
    let u = disp as u32;
    let s = (u >> 20) & 1;
    let j2 = (u >> 19) & 1;
    let j1 = (u >> 18) & 1;
    let imm6 = (u >> 12) & 0x3F;
    let imm11 = (u >> 1) & 0x7FF;
    *c = (*c & 0xFBC0_D000) | (s << 26) | (imm6 << 16) | (j1 << 13) | (j2 << 11) | imm11;
    true
}
fn read_t20(instr_rva: u32, c: u32) -> Option<u32> {
    if !instr_rva.is_multiple_of(2) {
        return None;
    }
    Some(thumb_target_from_disp(instr_rva, decode_t20(c)?, 2))
}
fn write_t20(instr_rva: u32, target_rva: u32, c: &mut u32) -> bool {
    if !instr_rva.is_multiple_of(2) || !target_rva.is_multiple_of(2) {
        return false;
    }
    encode_t20(thumb_disp_from_target(instr_rva, target_rva, 2), c)
}

fn decode_t24(c: u32) -> Option<(i32, u32)> {
    let bits = c & 0xF800_D000;
    if bits != 0xF000_9000 && bits != 0xF000_D000 && bits != 0xF000_C000 {
        return None;
    }
    let imm11 = c & 0x7FF;
    let j2 = (c >> 11) & 1;
    let j1 = (c >> 13) & 1;
    let imm10 = (c >> 16) & 0x3FF;
    let s = (c >> 26) & 1;
    let mut t =
        (imm10 << 12) | (imm11 << 1) | (s << 24) | ((j1 ^ s ^ 1) << 23) | ((j2 ^ s ^ 1) << 22);
    t = sign_extend(t, 25) as u32;
    if bits == 0xF000_C000 {
        if c & 1 != 0 {
            return None;
        }
        Some((t as i32, 4))
    } else {
        Some((t as i32, 2))
    }
}
fn encode_t24(disp: i32, c: &mut u32) -> bool {
    let bits = *c & 0xF800_D000;
    if bits != 0xF000_9000 && bits != 0xF000_D000 && bits != 0xF000_C000 || (disp & 1) != 0 {
        return false;
    }
    let u = disp as u32;
    if bits == 0xF000_C000 && ((u >> 1) & 1) != 0 {
        return false;
    }
    if !signed_fit(disp, 25) {
        return false;
    }
    let imm11 = (u >> 1) & 0x7FF;
    let imm10 = (u >> 12) & 0x3FF;
    let i2 = (u >> 22) & 1;
    let i1 = (u >> 23) & 1;
    let s = (u >> 24) & 1;
    *c = (*c & 0xF800_D000)
        | (s << 26)
        | (imm10 << 16)
        | ((i1 ^ s ^ 1) << 13)
        | ((i2 ^ s ^ 1) << 11)
        | imm11;
    true
}
fn read_t24(instr_rva: u32, c: u32) -> Option<u32> {
    if !instr_rva.is_multiple_of(2) {
        return None;
    }
    let (disp, align) = decode_t24(c)?;
    Some(thumb_target_from_disp(instr_rva, disp, align))
}
fn write_t24(instr_rva: u32, target_rva: u32, c: &mut u32) -> bool {
    if !instr_rva.is_multiple_of(2) {
        return false;
    }
    let Some((_, align)) = decode_t24(*c) else {
        return false;
    };
    if !target_rva.is_multiple_of(align) {
        return false;
    }
    encode_t24(thumb_disp_from_target(instr_rva, target_rva, align), c)
}

impl RefDisasm for Elf32Disasm {
    fn groups(&self) -> &[(usize, u8)] {
        &self.groups
    }

    fn read_refs(&self, type_tag: usize, lo: u32, hi: u32) -> Vec<(u32, u32)> {
        let mut out = Vec::new();
        match type_tag {
            0 => {
                for &loc in &self.reloc_locations {
                    if loc >= lo && loc < hi {
                        let rva = u32le(&self.image, loc as usize);
                        let target = self.translator.rva_to_offset(rva);
                        if target != K_INVALID_OFFSET {
                            out.push((loc, target));
                        }
                    }
                }
            }
            1 => {
                for &loc in &self.abs32_locations {
                    if loc >= lo && loc < hi {
                        let rva = u32le(&self.image, loc as usize);
                        if rva >= K_RVA_BOUND {
                            continue;
                        }
                        let target = self.translator.rva_to_offset(rva);
                        if target != K_INVALID_OFFSET {
                            out.push((loc, target));
                        }
                    }
                }
            }
            2 if !self.is_arm => {
                for &loc in &self.rel32_locations[0] {
                    if loc >= lo && loc < hi {
                        let loc_rva = self.translator.offset_to_rva(loc);
                        let disp = u32le(&self.image, loc as usize);
                        let target_rva = loc_rva.wrapping_add(4).wrapping_add(disp);
                        let target = self.translator.rva_to_offset(target_rva);
                        out.push((loc, target));
                    }
                }
            }
            2..=6 if self.is_arm => {
                let kind = type_tag - 2;
                for &loc in &self.rel32_locations[kind] {
                    if loc < lo || loc >= hi {
                        continue;
                    }
                    let instr_rva = self.translator.offset_to_rva(loc);
                    let p = loc as usize;
                    let target_rva = match kind {
                        0 => read_a24(instr_rva, u32le(&self.image, p)),
                        1 => read_t8(instr_rva, u16le(&self.image, p)),
                        2 => read_t11(instr_rva, u16le(&self.image, p)),
                        3 => read_t20(
                            instr_rva,
                            ((u16le(&self.image, p) as u32) << 16)
                                | u16le(&self.image, p + 2) as u32,
                        ),
                        _ => read_t24(
                            instr_rva,
                            ((u16le(&self.image, p) as u32) << 16)
                                | u16le(&self.image, p + 2) as u32,
                        ),
                    };
                    if let Some(trva) = target_rva {
                        let target = self.translator.rva_to_offset(trva);
                        if target != K_INVALID_OFFSET {
                            out.push((loc, target));
                        }
                    }
                }
            }
            _ => {}
        }
        out
    }

    fn write_ref(&self, type_tag: usize, loc: u32, target: u32, out: &mut [u8]) -> Result<()> {
        let p = loc as usize;
        let target_rva = self.translator.offset_to_rva(target);
        match type_tag {
            0 => {
                if p + 4 <= out.len() {
                    out[p..p + 4].copy_from_slice(&target_rva.to_le_bytes());
                }
            }
            1 => {
                if target_rva != K_INVALID_RVA && target_rva < K_RVA_BOUND && p + 4 <= out.len() {
                    out[p..p + 4].copy_from_slice(&target_rva.to_le_bytes());
                }
            }
            2 if !self.is_arm => {
                let loc_rva = self.translator.offset_to_rva(loc);
                let code = target_rva.wrapping_sub(loc_rva.wrapping_add(4));
                if p + 4 <= out.len() {
                    out[p..p + 4].copy_from_slice(&code.to_le_bytes());
                }
            }
            2..=6 if self.is_arm => {
                let instr_rva = self.translator.offset_to_rva(loc);
                let kind = type_tag - 2;
                let ok = match kind {
                    0 if p + 4 <= out.len() => {
                        let mut c = u32le(out, p);
                        if write_a24(instr_rva, target_rva, &mut c) {
                            out[p..p + 4].copy_from_slice(&c.to_le_bytes());
                            true
                        } else {
                            false
                        }
                    }
                    1 if p + 2 <= out.len() => {
                        let mut c = u16le(out, p);
                        if write_t8(instr_rva, target_rva, &mut c) {
                            out[p..p + 2].copy_from_slice(&c.to_le_bytes());
                            true
                        } else {
                            false
                        }
                    }
                    2 if p + 2 <= out.len() => {
                        let mut c = u16le(out, p);
                        if write_t11(instr_rva, target_rva, &mut c) {
                            out[p..p + 2].copy_from_slice(&c.to_le_bytes());
                            true
                        } else {
                            false
                        }
                    }
                    3 if p + 4 <= out.len() => {
                        let mut c = ((u16le(out, p) as u32) << 16) | u16le(out, p + 2) as u32;
                        if write_t20(instr_rva, target_rva, &mut c) {
                            out[p..p + 2].copy_from_slice(&((c >> 16) as u16).to_le_bytes());
                            out[p + 2..p + 4].copy_from_slice(&(c as u16).to_le_bytes());
                            true
                        } else {
                            false
                        }
                    }
                    4 if p + 4 <= out.len() => {
                        let mut c = ((u16le(out, p) as u32) << 16) | u16le(out, p + 2) as u32;
                        if write_t24(instr_rva, target_rva, &mut c) {
                            out[p..p + 2].copy_from_slice(&((c >> 16) as u16).to_le_bytes());
                            out[p + 2..p + 4].copy_from_slice(&(c as u16).to_le_bytes());
                            true
                        } else {
                            false
                        }
                    }
                    _ => false,
                };
                let _ = ok; // Upstream logs write errors and leaves bytes unchanged.
            }
            _ => return Err(Error::msg("zucchini: invalid ELF32 reference type")),
        }
        Ok(())
    }
}
