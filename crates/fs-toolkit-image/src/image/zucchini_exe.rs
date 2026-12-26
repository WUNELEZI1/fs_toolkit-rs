//! Executable reference correction for Zucchini ensemble patches (ELF AArch64 / `EA64`).
//!
//! Implements the reference relocation pass from AOSP `external/zucchini`:
//! `AddressTranslator`, ELF64 section/relocation parsing, `Abs32` and `Rel32`
//! (imm14/imm19/imm26) reference extraction, `OffsetMapper` and `TargetPool`.
//! Cross-validated against the standalone Zucchini reference tool.

use fs_toolkit_base::error::{Error, Result};

use super::zucchini::Equivalence;

const K_OFFSET_BOUND: u32 = 0x7FFF_FFFF;
const K_INVALID_OFFSET: u32 = 0xFFFF_FFFE;
const K_INVALID_RVA: u32 = 0xFFFF_FFFE;
const K_SIZE_BOUND: u64 = 0x7FFF_0000;

const EXE_EA64: u32 = u32::from_le_bytes(*b"EA64");
const EXE_EX64: u32 = u32::from_le_bytes(*b"Ex64");
const R_AARCH64_RELATIVE: u32 = 0x403;
const R_X86_64_RELATIVE: u32 = 8;

// ---------------------------------------------------------------------------
// AddressTranslator: reversible offset <-> RVA mapping built from ELF sections.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Unit {
    pub(super) offset_begin: u32,
    pub(super) offset_size: u32,
    pub(super) rva_begin: u32,
    pub(super) rva_size: u32,
}

impl Unit {
    fn rva_end(&self) -> u32 {
        self.rva_begin + self.rva_size
    }
    fn offset_end(&self) -> u32 {
        self.offset_begin + self.offset_size
    }
    fn has_dangling_rva(&self) -> bool {
        self.rva_size > self.offset_size
    }
    fn covers_offset(&self, offset: u32) -> bool {
        offset >= self.offset_begin && offset < self.offset_end()
    }
    fn covers_rva(&self, rva: u32) -> bool {
        rva >= self.rva_begin && rva < self.rva_end()
    }
    fn covers_dangling_rva(&self, rva: u32) -> bool {
        rva >= self.rva_begin + self.offset_size && rva < self.rva_end()
    }
    pub(super) fn offset_to_rva(&self, offset: u32) -> u32 {
        offset - self.offset_begin + self.rva_begin
    }
    pub(super) fn rva_to_offset(&self, rva: u32, fake_offset_begin: u32) -> u32 {
        if rva < self.rva_begin + self.offset_size {
            rva - self.rva_begin + self.offset_begin
        } else {
            fake_offset_begin + (rva - (self.rva_begin + self.offset_size))
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct AddressTranslator {
    pub(super) by_offset: Vec<Unit>,
    pub(super) by_rva: Vec<Unit>,
    pub(super) fake_offset_begin: u32,
}

impl AddressTranslator {
    pub(super) fn initialize(mut units: Vec<Unit>) -> Result<Self> {
        for u in &mut units {
            if u.offset_begin as u64 + u.offset_size as u64 > K_OFFSET_BOUND as u64
                || u.rva_begin as u64 + u.rva_size as u64 > K_OFFSET_BOUND as u64
            {
                return Err(Error::msg("zucchini: ELF address translation overflow"));
            }
            u.offset_size = u.offset_size.min(u.rva_size);
        }
        units.retain(|u| u.offset_size != 0 && u.rva_size != 0);
        units.sort_by_key(|u| (u.rva_begin, u.rva_size));
        units.dedup();

        if units.len() > 1 {
            let mut slow = 0usize;
            let mut fast = slow + 1;
            while fast < units.len() {
                if units[slow].rva_end() < units[fast].rva_begin {
                    slow += 1;
                    units[slow] = units[fast];
                    fast += 1;
                    continue;
                }
                let merge_is_optional = units[slow].rva_end() == units[fast].rva_begin;
                let shift_bad = units[fast].offset_begin < units[slow].offset_begin
                    || units[fast].offset_begin - units[slow].offset_begin
                        != units[fast].rva_begin - units[slow].rva_begin;
                if shift_bad {
                    if merge_is_optional {
                        slow += 1;
                        units[slow] = units[fast];
                    } else {
                        return Err(Error::msg("zucchini: ELF RVA overlap"));
                    }
                    fast += 1;
                    continue;
                }
                let dangling_bad = (units[fast].has_dangling_rva()
                    && units[fast].offset_end() < units[slow].offset_end())
                    || (units[slow].has_dangling_rva()
                        && units[slow].offset_end() < units[fast].offset_end());
                if dangling_bad {
                    if merge_is_optional {
                        slow += 1;
                        units[slow] = units[fast];
                    } else {
                        return Err(Error::msg("zucchini: ELF RVA dangling overlap"));
                    }
                    fast += 1;
                    continue;
                }
                units[slow].rva_size = units[slow]
                    .rva_size
                    .max(units[fast].rva_end() - units[slow].rva_begin);
                units[slow].offset_size = units[slow]
                    .offset_size
                    .max(units[fast].offset_end() - units[slow].offset_begin);
                fast += 1;
            }
            units.truncate(slow + 1);
        }

        units.sort_by_key(|u| u.offset_begin);
        for w in units.windows(2) {
            if w[0].offset_end() > w[1].offset_begin {
                return Err(Error::msg("zucchini: ELF offset overlap"));
            }
        }
        let mut offset_bound = 0u32;
        let mut rva_bound = 0u32;
        for u in &units {
            offset_bound = offset_bound.max(u.offset_end());
            rva_bound = rva_bound.max(u.rva_end());
        }
        if offset_bound as u64 + rva_bound as u64 > K_OFFSET_BOUND as u64 {
            return Err(Error::msg("zucchini: ELF fake offset bound too large"));
        }
        let mut by_rva = units.clone();
        by_rva.sort_by_key(|u| u.rva_begin);
        Ok(Self {
            by_offset: units,
            by_rva,
            fake_offset_begin: offset_bound,
        })
    }

    fn offset_to_unit(&self, offset: u32) -> Option<&Unit> {
        let idx = self.by_offset.partition_point(|u| u.offset_begin <= offset);
        if idx == 0 {
            return None;
        }
        let u = &self.by_offset[idx - 1];
        u.covers_offset(offset).then_some(u)
    }

    fn rva_to_unit(&self, rva: u32) -> Option<&Unit> {
        let idx = self.by_rva.partition_point(|u| u.rva_begin <= rva);
        if idx == 0 {
            return None;
        }
        let u = &self.by_rva[idx - 1];
        u.covers_rva(rva).then_some(u)
    }

    pub(super) fn offset_to_rva(&self, offset: u32) -> u32 {
        if offset >= self.fake_offset_begin {
            let rva = offset - self.fake_offset_begin;
            return match self.rva_to_unit(rva) {
                Some(u) if u.has_dangling_rva() && u.covers_dangling_rva(rva) => rva,
                _ => K_INVALID_RVA,
            };
        }
        match self.offset_to_unit(offset) {
            Some(u) => u.offset_to_rva(offset),
            None => K_INVALID_RVA,
        }
    }

    pub(super) fn rva_to_offset(&self, rva: u32) -> u32 {
        match self.rva_to_unit(rva) {
            Some(u) => u.rva_to_offset(rva, self.fake_offset_begin),
            None => K_INVALID_OFFSET,
        }
    }
}

// ---------------------------------------------------------------------------
// ELF64 header / section parsing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
pub(super) struct Section {
    pub(super) sh_type: u32,
    pub(super) sh_flags: u64,
    pub(super) sh_addr: u64,
    pub(super) sh_offset: u64,
    pub(super) sh_size: u64,
    pub(super) sh_entsize: u64,
    pub(super) judgement: u32,
}

impl Section {
    fn maybe_useful_for_pointers(&self) -> bool {
        self.judgement & 8 != 0
    }
}

const SECTION_BIT_SAFE: u32 = 1;
const SECTION_BIT_USEFUL_FOR_TRANSLATOR: u32 = 2;
const SECTION_BIT_USEFUL_FOR_OFFSET_BOUND: u32 = 4;
const SECTION_BIT_MAYBE_USEFUL_FOR_POINTERS: u32 = 8;

fn judge_section(image_size: usize, s: &Section) -> u32 {
    if s.sh_addr > K_SIZE_BOUND || s.sh_size > K_SIZE_BOUND || s.sh_offset > K_SIZE_BOUND {
        return 0;
    }
    if s.sh_addr + s.sh_size > K_SIZE_BOUND {
        return 0;
    }
    let offset_bound = if s.sh_type == 8 {
        K_SIZE_BOUND
    } else {
        image_size as u64
    };
    if s.sh_offset + s.sh_size > offset_bound {
        return 0;
    }
    if s.sh_size == 0 || s.sh_addr == 0 {
        return SECTION_BIT_SAFE;
    }
    if s.sh_type == 8 {
        // SHT_NOBITS; ignore TLS (.tbss).
        if s.sh_flags & (1 << 10) != 0 {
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
    is_rela: bool,
}

#[derive(Debug, Clone)]
struct Elf64Disasm {
    exe_type: u32,
    image: Vec<u8>,
    translator: AddressTranslator,
    reloc_sections: Vec<RelocSection>,
    exec_sections: Vec<Section>,
    /// Type 0: Reloc targets (R_AARCH64_RELATIVE r_offset translated to offset).
    reloc_locations: Vec<u32>,
    /// Type 1: Abs32 locations (8-byte pointers from reloc targets).
    abs32_locations: Vec<u32>,
    /// Type 2/3/4: Rel32 locations by instruction type.
    rel32_locations: [Vec<u32>; 3],
}

pub(super) fn u16le(b: &[u8], p: usize) -> u16 {
    u16::from_le_bytes([b[p], b[p + 1]])
}
pub(super) fn u32le(b: &[u8], p: usize) -> u32 {
    u32::from_le_bytes([b[p], b[p + 1], b[p + 2], b[p + 3]])
}
pub(super) fn u64le(b: &[u8], p: usize) -> u64 {
    u64::from_le_bytes([
        b[p],
        b[p + 1],
        b[p + 2],
        b[p + 3],
        b[p + 4],
        b[p + 5],
        b[p + 6],
        b[p + 7],
    ])
}

impl Elf64Disasm {
    fn parse(orig: &[u8], exe_type: u32) -> Result<Self> {
        if exe_type != EXE_EA64 && exe_type != EXE_EX64 {
            return Err(Error::msg("zucchini: unsupported executable element type"));
        }
        let image = orig;
        if image.len() < 64 || &image[..4] != b"\x7fELF" {
            return Err(Error::msg("zucchini: invalid ELF magic"));
        }
        if image[4] != 2 || image[5] != 1 || image[6] != 1 {
            return Err(Error::msg("zucchini: unsupported ELF class/endian/version"));
        }
        let e_type = u16le(image, 16);
        let e_machine = u16le(image, 18);
        let expected_machine = if exe_type == EXE_EA64 { 183 } else { 62 };
        let e_version = u32le(image, 20);
        let e_phoff = u64le(image, 32);
        let e_shoff = u64le(image, 40);
        let e_flags = u32le(image, 48);
        let e_ehsize = u16le(image, 52);
        let e_phentsize = u16le(image, 54);
        let e_phnum = u16le(image, 56);
        let e_shentsize = u16le(image, 58);
        let e_shnum = u16le(image, 60);
        let e_shstrndx = u16le(image, 62);
        if (e_type != 2 && e_type != 3)
            || e_machine != expected_machine
            || e_version != 1
            || e_shentsize != 64
            || e_ehsize != 64
            || e_phentsize != 56
        {
            return Err(Error::msg("zucchini: unsupported ELF AArch64 header"));
        }
        let _ = e_flags;
        let sh_table_end = e_shoff
            .checked_add(e_shnum as u64 * 64)
            .ok_or_else(|| Error::msg("zucchini: ELF section table overflow"))?;
        let ph_table_end = e_phoff
            .checked_add(e_phnum as u64 * 56)
            .ok_or_else(|| Error::msg("zucchini: ELF program table overflow"))?;
        if e_shstrndx >= e_shnum {
            return Err(Error::msg("zucchini: ELF shstrndx out of range"));
        }
        let mut offset_bound = sh_table_end.max(ph_table_end);
        for i in 0..e_phnum as usize {
            let p = e_phoff as usize + i * 56;
            let end = p
                .checked_add(56)
                .ok_or_else(|| Error::msg("zucchini: ELF phdr overflow"))?;
            if end > image.len() {
                return Err(Error::msg("zucchini: ELF phdr out of bounds"));
            }
            let p_offset = u64le(image, p + 8);
            let p_filesz = u64le(image, p + 32);
            let seg_end = p_offset
                .checked_add(p_filesz)
                .ok_or_else(|| Error::msg("zucchini: ELF segment overflow"))?;
            if seg_end > image.len() as u64 {
                return Err(Error::msg("zucchini: ELF segment out of bounds"));
            }
            offset_bound = offset_bound.max(seg_end);
        }
        if e_shnum == 0 || sh_table_end > image.len() as u64 {
            return Err(Error::msg("zucchini: ELF shdr out of bounds"));
        }
        let mut sections = Vec::with_capacity(e_shnum as usize);
        let mut units = Vec::with_capacity(e_shnum as usize);
        for i in 0..e_shnum as usize {
            let p = e_shoff as usize + i * 64;
            let s = Section {
                sh_type: u32le(image, p + 4),
                sh_flags: u64le(image, p + 8),
                sh_addr: u64le(image, p + 16),
                sh_offset: u64le(image, p + 24),
                sh_size: u64le(image, p + 32),
                sh_entsize: u64le(image, p + 56),
                judgement: 0,
            };
            let j = judge_section(image.len(), &s);
            if j & SECTION_BIT_SAFE == 0 {
                return Err(Error::msg("zucchini: malformed ELF section"));
            }
            if j & SECTION_BIT_USEFUL_FOR_TRANSLATOR != 0 {
                units.push(Unit {
                    offset_begin: s.sh_offset as u32,
                    offset_size: s.sh_size as u32,
                    rva_begin: s.sh_addr as u32,
                    rva_size: s.sh_size as u32,
                });
            }
            if j & SECTION_BIT_USEFUL_FOR_OFFSET_BOUND != 0 {
                offset_bound = offset_bound.max(s.sh_offset + s.sh_size);
            }
            sections.push(s);
        }
        // Validate string section NUL termination.
        let str_sec = sections[e_shstrndx as usize];
        if str_sec.sh_size > 0 {
            let lo = str_sec.sh_offset as usize;
            let hi = lo + str_sec.sh_size as usize;
            if hi > image.len() || image[hi - 1] != 0 {
                return Err(Error::msg("zucchini: invalid ELF string section"));
            }
        }
        let translator = AddressTranslator::initialize(units)?;
        let image = image[..(offset_bound as usize).min(image.len())].to_vec();
        for s in &mut sections {
            s.judgement = judge_section(image.len(), s);
        }
        let mut reloc_sections = Vec::new();
        let mut exec_sections = Vec::new();
        for s in &sections {
            if !s.maybe_useful_for_pointers() {
                continue;
            }
            if (s.sh_type == 9 && s.sh_entsize == 16) || (s.sh_type == 4 && s.sh_entsize == 24) {
                reloc_sections.push(RelocSection {
                    offset: s.sh_offset as u32,
                    size: s.sh_size as u32,
                    entry_size: s.sh_entsize as u32,
                    is_rela: s.sh_type == 4,
                });
            } else if s.sh_type == 1 && s.sh_flags & 4 != 0 {
                exec_sections.push(*s);
            }
        }
        reloc_sections.sort_by_key(|r| r.offset);
        exec_sections.sort_by_key(|s| s.sh_offset);

        let mut d = Self {
            exe_type,
            image,
            translator,
            reloc_sections,
            exec_sections,
            reloc_locations: Vec::new(),
            abs32_locations: Vec::new(),
            rel32_locations: [Vec::new(), Vec::new(), Vec::new()],
        };
        d.parse_sections()?;
        Ok(d)
    }

    fn parse_sections(&mut self) -> Result<()> {
        self.get_abs32_from_reloc_sections();
        self.get_rel32_from_code_sections();
        Ok(())
    }

    /// RelocReaderElf filtered to R_AARCH64_RELATIVE.
    fn read_relocs(&self, lo: u32, hi: u32) -> Vec<(u32, u32)> {
        if self.reloc_sections.is_empty() {
            return Vec::new();
        }
        let sec_idx = self.reloc_sections.partition_point(|s| s.offset <= lo);
        let mut cur = sec_idx.saturating_sub(1);
        let mut cursor = {
            let s = &self.reloc_sections[cur];
            let mut c = s.offset;
            if c < lo {
                let entry = s.entry_size as usize;
                c += ((lo - c) as usize).div_ceil(entry) as u32 * s.entry_size;
            }
            c
        };
        let end_sec_idx = self.reloc_sections.partition_point(|s| s.offset <= hi);
        let mut effective_hi = hi;
        if end_sec_idx > 0 {
            let s = &self.reloc_sections[end_sec_idx - 1];
            if hi - s.offset < s.size {
                let entry = s.entry_size as usize;
                effective_hi =
                    s.offset + ((hi - s.offset) as usize).div_ceil(entry) as u32 * s.entry_size;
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
                let ns = &self.reloc_sections[cur];
                cursor = ns.offset;
                continue;
            }
            let p = cursor as usize;
            let r_offset = u64le(&self.image, p);
            let r_info = u64le(&self.image, p + 8);
            cursor += s.entry_size;
            let _ = s.is_rela;
            let rel_type = if self.exe_type == EXE_EA64 {
                R_AARCH64_RELATIVE
            } else {
                R_X86_64_RELATIVE
            };
            if (r_info & 0xFFFF_FFFF) as u32 != rel_type {
                continue;
            }
            if (r_offset & 0xFFFF_FFFF) != r_offset {
                continue;
            }
            let target_rva = r_offset as u32;
            let target = self.translator.rva_to_offset(target_rva);
            if target == K_INVALID_OFFSET || (target as usize + 8) > self.image.len() {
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
        // RemoveUntranslatableAbs32: keep only locations whose 8-byte value is
        // a valid RVA that maps back to an offset.
        let mut kept = Vec::with_capacity(locations.len());
        for &loc in &locations {
            let p = loc as usize;
            if p + 8 > self.image.len() {
                continue;
            }
            let value = u64le(&self.image, p);
            if value >= K_OFFSET_BOUND as u64 {
                continue;
            }
            let target = self.translator.rva_to_offset(value as u32);
            if target == K_INVALID_OFFSET {
                continue;
            }
            kept.push(loc);
        }
        // RemoveOverlappingAbs32Locations(width=8)
        let mut filtered: Vec<u32> = Vec::with_capacity(kept.len());
        for loc in kept {
            if let Some(&prev) = filtered.last() {
                if loc - prev < 8 {
                    continue;
                }
            }
            filtered.push(loc);
        }
        self.abs32_locations = filtered;
    }

    fn get_rel32_from_code_sections(&mut self) {
        if self.exe_type == EXE_EX64 {
            self.get_rel32_from_code_sections_x64();
            return;
        }
        let exec = self.exec_sections.clone();
        let abs32 = self.abs32_locations.clone();
        let translator = self.translator.clone();
        let image = &self.image;
        for sec in &exec {
            let reg_lo = sec.sh_offset as usize;
            let reg_hi = reg_lo + sec.sh_size as usize;
            if reg_hi > image.len() {
                continue;
            }
            for (gap_lo, gap_hi) in abs32_gaps(&abs32, reg_lo, reg_hi, 8) {
                let mut p = gap_lo + (4 - (gap_lo % 4)) % 4;
                while p + 4 <= gap_hi {
                    let loc = p as u32;
                    let instr_rva = translator.offset_to_rva(loc);
                    let code = u32le(image, p);
                    let (kind, disp) = if let Some(d) = decode_imm14(code) {
                        (0usize, d)
                    } else if let Some(d) = decode_imm19(code) {
                        (1usize, d)
                    } else if let Some(d) = decode_imm26(code) {
                        (2usize, d)
                    } else {
                        p += 4;
                        continue;
                    };
                    if instr_rva == K_INVALID_RVA || !instr_rva.is_multiple_of(4) {
                        p += 4;
                        continue;
                    }
                    let target_rva = instr_rva.wrapping_add(disp as u32);
                    let target = translator.rva_to_offset(target_rva);
                    if target != K_INVALID_OFFSET
                        && is_target_offset_in_exec_section(&self.exec_sections, target)
                    {
                        self.rel32_locations[kind].push(loc);
                    }
                    p += 4;
                }
            }
        }
        for v in &mut self.rel32_locations {
            v.sort_unstable();
        }
    }

    /// Heuristic x86-64 rel32 detection matching `Rel32FinderX64::Scan`.
    fn get_rel32_from_code_sections_x64(&mut self) {
        let exec = self.exec_sections.clone();
        let abs32 = self.abs32_locations.clone();
        let translator = self.translator.clone();
        let image = &self.image;
        for sec in &exec {
            let reg_lo = sec.sh_offset as usize;
            let reg_hi = reg_lo + sec.sh_size as usize;
            if reg_hi > image.len() {
                continue;
            }
            let start_rva = sec.sh_addr as u32;
            let end_rva = start_rva + sec.sh_size as u32;
            for (gap_lo, gap_hi) in abs32_gaps(&abs32, reg_lo, reg_hi, 8) {
                let mut p = gap_lo;
                while p < gap_hi {
                    let matched = if p + 5 <= gap_hi && (image[p] == 0xE8 || image[p] == 0xE9) {
                        Some((1usize, false))
                    } else if p + 6 <= gap_hi {
                        if image[p] == 0x0F && (image[p + 1] & 0xF0) == 0x80 {
                            Some((2, false))
                        } else if (image[p] == 0xFF
                            && (image[p + 1] == 0x15 || image[p + 1] == 0x25))
                            || ((image[p] == 0x89 || image[p] == 0x8B || image[p] == 0x8D)
                                && (image[p + 1] & 0xC7) == 0x05)
                        {
                            Some((2, true))
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Some((opcode_size, can_outside)) = matched {
                        let loc = p + opcode_size;
                        let loc_rva = translator.offset_to_rva(loc as u32);
                        let disp = u32le(image, loc) as i32;
                        let target_rva = loc_rva.wrapping_add(4).wrapping_add(disp as u32);
                        let target = translator.rva_to_offset(target_rva);
                        if loc_rva != K_INVALID_RVA
                            && target != K_INVALID_OFFSET
                            && (can_outside || (start_rva <= target_rva && target_rva < end_rva))
                        {
                            self.rel32_locations[0].push(loc as u32);
                            // Accept(): skip the whole recognized instruction.
                            p += opcode_size + 4;
                            continue;
                        }
                        // Reject(): false positive, resume one byte later.
                        p += 1;
                    } else {
                        p += 1;
                    }
                }
            }
        }
        self.rel32_locations[0].sort_unstable();
    }

    /// Return references of type `type_tag` in `[lo, hi)` ordered by location.
    fn read_refs(&self, type_tag: usize, lo: u32, hi: u32) -> Vec<(u32, u32)> {
        let mut out = Vec::new();
        match type_tag {
            0 => {
                for &loc in &self.reloc_locations {
                    if loc >= lo && loc < hi {
                        let p = loc as usize;
                        if p + 8 > self.image.len() {
                            continue;
                        }
                        let rva = u64le(&self.image, p);
                        let target = self.translator.rva_to_offset(rva as u32);
                        if target != K_INVALID_OFFSET {
                            out.push((loc, target));
                        }
                    }
                }
            }
            1 => {
                for &loc in &self.abs32_locations {
                    if loc >= lo && loc < hi {
                        let p = loc as usize;
                        if p + 8 > self.image.len() {
                            continue;
                        }
                        let rva = u64le(&self.image, p);
                        if rva >= K_OFFSET_BOUND as u64 {
                            continue;
                        }
                        let target = self.translator.rva_to_offset(rva as u32);
                        if target != K_INVALID_OFFSET {
                            out.push((loc, target));
                        }
                    }
                }
            }
            2 if self.exe_type == EXE_EX64 => {
                for &loc in &self.rel32_locations[0] {
                    if loc >= lo && loc < hi {
                        let p = loc as usize;
                        if p + 4 > self.image.len() {
                            continue;
                        }
                        let loc_rva = self.translator.offset_to_rva(loc);
                        let disp = u32le(&self.image, p) as i32;
                        let target = self
                            .translator
                            .rva_to_offset(loc_rva.wrapping_add(4).wrapping_add(disp as u32));
                        if target != K_INVALID_OFFSET {
                            out.push((loc, target));
                        }
                    }
                }
            }
            2..=4 => {
                let kind = type_tag - 2;
                for &loc in &self.rel32_locations[kind] {
                    if loc >= lo && loc < hi {
                        let p = loc as usize;
                        if p + 4 > self.image.len() {
                            continue;
                        }
                        let instr_rva = self.translator.offset_to_rva(loc);
                        let code = u32le(&self.image, p);
                        let disp = match kind {
                            0 => decode_imm14(code),
                            1 => decode_imm19(code),
                            _ => decode_imm26(code),
                        };
                        if let (Some(d), true) = (disp, instr_rva != K_INVALID_RVA) {
                            let target = self
                                .translator
                                .rva_to_offset(instr_rva.wrapping_add(d as u32));
                            if target != K_INVALID_OFFSET {
                                out.push((loc, target));
                            }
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
        match type_tag {
            0 => {
                let rva = self.translator.offset_to_rva(target);
                if rva == K_INVALID_RVA || p + 8 > out.len() {
                    return Err(Error::msg("zucchini: reloc write out of bounds"));
                }
                out[p..p + 8].copy_from_slice(&(rva as u64).to_le_bytes());
            }
            1 => {
                let rva = self.translator.offset_to_rva(target);
                if rva == K_INVALID_RVA || rva >= K_OFFSET_BOUND || p + 8 > out.len() {
                    return Err(Error::msg("zucchini: abs32 write out of bounds"));
                }
                out[p..p + 8].copy_from_slice(&(rva as u64).to_le_bytes());
            }
            2 if self.exe_type == EXE_EX64 => {
                let loc_rva = self.translator.offset_to_rva(loc);
                let target_rva = self.translator.offset_to_rva(target);
                if loc_rva == K_INVALID_RVA || target_rva == K_INVALID_RVA || p + 4 > out.len() {
                    return Err(Error::msg("zucchini: x64 rel32 write out of bounds"));
                }
                let code = target_rva.wrapping_sub(loc_rva.wrapping_add(4));
                out[p..p + 4].copy_from_slice(&code.to_le_bytes());
            }
            2..=4 => {
                let kind = type_tag - 2;
                let instr_rva = self.translator.offset_to_rva(loc);
                let target_rva = self.translator.offset_to_rva(target);
                if instr_rva == K_INVALID_RVA
                    || target_rva == K_INVALID_RVA
                    || p + 4 > out.len()
                    || !instr_rva.is_multiple_of(4)
                    || !target_rva.is_multiple_of(4)
                {
                    return Err(Error::msg("zucchini: rel32 write alignment error"));
                }
                let mut code = u32le(out, p);
                let disp = (target_rva.wrapping_sub(instr_rva) as i32) as i64;
                let ok = match kind {
                    0 => encode_imm14(disp, &mut code),
                    1 => encode_imm19(disp, &mut code),
                    _ => encode_imm26(disp, &mut code),
                };
                if !ok {
                    return Err(Error::msg("zucchini: rel32 displacement out of range"));
                }
                out[p..p + 4].copy_from_slice(&code.to_le_bytes());
            }
            _ => return Err(Error::msg("zucchini: invalid reference type")),
        }
        Ok(())
    }
}

pub(super) fn abs32_gaps(
    abs32: &[u32],
    reg_lo: usize,
    reg_hi: usize,
    width: usize,
) -> Vec<(usize, usize)> {
    let mut cursor = reg_lo;
    let pos = abs32.partition_point(|&a| (a as usize) < reg_lo);
    if pos > 0 {
        cursor = cursor.max(abs32[pos - 1] as usize + width);
    }
    let mut gaps = Vec::new();
    let mut idx = pos;
    while idx < abs32.len() && (abs32[idx] as usize) < reg_hi {
        let hi = abs32[idx] as usize;
        if cursor < hi {
            gaps.push((cursor, hi));
        }
        cursor = hi + width;
        idx += 1;
    }
    if cursor < reg_hi {
        gaps.push((cursor, reg_hi));
    }
    gaps
}

pub(super) fn is_target_offset_in_exec_section(sections: &[Section], offset: u32) -> bool {
    let idx = sections.partition_point(|s| s.sh_offset <= offset as u64);
    if idx == 0 {
        return false;
    }
    let s = &sections[idx - 1];
    offset as u64 >= s.sh_offset && (offset as u64 - s.sh_offset) < s.sh_size
}

fn sign_extend(val: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    (((val as u64) << shift) as i64) >> shift
}

fn signed_fit(disp: i64, bits: u32) -> bool {
    let min = -(1i64 << (bits - 1));
    let max = (1i64 << (bits - 1)) - 1;
    disp >= min && disp <= max
}

fn decode_imm14(code: u32) -> Option<i64> {
    let bits = code & 0x7F00_0000;
    if bits == 0x3600_0000 || bits == 0x3700_0000 {
        let imm = (code >> 5) & 0x3FFF;
        Some(sign_extend(imm, 14) << 2)
    } else {
        None
    }
}

fn encode_imm14(disp: i64, code: &mut u32) -> bool {
    let bits = *code & 0x7F00_0000;
    if bits != 0x3600_0000 && bits != 0x3700_0000 {
        return false;
    }
    if disp % 4 != 0 || !signed_fit(disp, 16) {
        return false;
    }
    let imm14 = ((disp as u32) >> 2) & 0x3FFF;
    *code = (*code & 0xFFF8_001F) | (imm14 << 5);
    true
}

fn decode_imm19(code: u32) -> Option<i64> {
    let bits1 = code & 0xFF00_0010;
    let bits2 = code & 0x7F00_0000;
    if bits1 == 0x5400_0000 || bits2 == 0x3400_0000 || bits2 == 0x3500_0000 {
        let imm = (code >> 5) & 0x7_FFFF;
        Some(sign_extend(imm, 19) << 2)
    } else {
        None
    }
}

fn encode_imm19(disp: i64, code: &mut u32) -> bool {
    let bits1 = *code & 0xFF00_0010;
    let bits2 = *code & 0x7F00_0000;
    if bits1 != 0x5400_0000 && bits2 != 0x3400_0000 && bits2 != 0x3500_0000 {
        return false;
    }
    if disp % 4 != 0 || !signed_fit(disp, 21) {
        return false;
    }
    let imm19 = ((disp as u32) >> 2) & 0x7_FFFF;
    *code = (*code & 0xFF00_001F) | (imm19 << 5);
    true
}

fn decode_imm26(code: u32) -> Option<i64> {
    let bits = code & 0xFC00_0000;
    if bits == 0x1400_0000 || bits == 0x9400_0000 {
        Some(sign_extend(code & 0x03FF_FFFF, 26) << 2)
    } else {
        None
    }
}

fn encode_imm26(disp: i64, code: &mut u32) -> bool {
    let bits = *code & 0xFC00_0000;
    if bits != 0x1400_0000 && bits != 0x9400_0000 {
        return false;
    }
    if disp % 4 != 0 || !signed_fit(disp, 28) {
        return false;
    }
    let imm26 = ((disp as u32) >> 2) & 0x03FF_FFFF;
    *code = (*code & 0xFC00_0000) | imm26;
    true
}

// ---------------------------------------------------------------------------
// OffsetMapper and TargetPool
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub(super) struct OffsetMapper {
    pub(super) equivalences: Vec<Equivalence>,
    pub(super) old_image_size: usize,
    pub(super) new_image_size: usize,
}

impl OffsetMapper {
    pub(super) fn new(raw: &[Equivalence], old_image_size: usize, new_image_size: usize) -> Self {
        let mut equivalences = prune_equivalences_and_sort_by_source(raw);
        // Authoritative OffsetMapper expects at least one equivalence.
        if equivalences.is_empty() {
            equivalences = raw.to_vec();
        }
        Self {
            equivalences,
            old_image_size,
            new_image_size,
        }
    }

    fn naive_extended_forward_project(&self, unit: &Equivalence, offset: usize) -> usize {
        let val = offset as i64 - unit.src_offset as i64 + unit.dst_offset as i64;
        val.clamp(0, (self.new_image_size - 1) as i64) as usize
    }

    pub(super) fn extended_forward_project(&self, offset: usize) -> usize {
        if offset < self.old_image_size {
            let pos = self
                .equivalences
                .partition_point(|e| e.src_offset <= offset);
            let mut chosen = pos.min(self.equivalences.len().saturating_sub(1));
            if pos > 0 {
                let prev_end =
                    self.equivalences[pos - 1].src_offset + self.equivalences[pos - 1].length;
                if pos == self.equivalences.len()
                    || offset < prev_end
                    || (offset - prev_end) < (self.equivalences[pos].src_offset - offset)
                {
                    chosen = pos - 1;
                }
            }
            self.naive_extended_forward_project(&self.equivalences[chosen], offset)
        } else {
            let delta = offset - self.old_image_size;
            (self.new_image_size + delta).min(K_OFFSET_BOUND as usize - 1)
        }
    }

    pub(super) fn forward_project_all(&self, offsets: &mut Vec<u32>) {
        let mut cur = 0usize;
        offsets.retain_mut(|src| {
            let s = *src as usize;
            while cur < self.equivalences.len()
                && self.equivalences[cur].src_offset + self.equivalences[cur].length <= s
            {
                cur += 1;
            }
            if cur < self.equivalences.len() && self.equivalences[cur].src_offset <= s {
                *src = (s - self.equivalences[cur].src_offset + self.equivalences[cur].dst_offset)
                    as u32;
                true
            } else {
                false
            }
        });
    }
}

/// Reproduces `OffsetMapper::PruneEquivalencesAndSortBySource`: sort by source
/// offset then remove overlaps so every source byte maps to exactly one target.
fn prune_equivalences_and_sort_by_source(raw: &[Equivalence]) -> Vec<Equivalence> {
    let mut eqs = raw.to_vec();
    eqs.sort_by_key(|e| (e.src_offset, std::cmp::Reverse(e.length), e.dst_offset));
    let mut cur = 0usize;
    while cur < eqs.len() {
        if eqs[cur].length == 0 {
            cur += 1;
            continue;
        }
        let current_src_end = eqs[cur].src_offset + eqs[cur].length;
        let mut next = cur + 1;
        let mut next_is_reaper = false;
        while next < eqs.len() {
            if eqs[next].src_offset >= current_src_end {
                break;
            }
            if eqs[cur].length < eqs[next].length {
                let delta = current_src_end - eqs[next].src_offset;
                eqs[cur].length -= delta;
                next_is_reaper = true;
                break;
            }
            next += 1;
        }
        if next_is_reaper {
            for reduced in &mut eqs[cur + 1..next] {
                reduced.length = 0;
            }
            cur = next;
        } else {
            for reduced in &mut eqs[cur + 1..next] {
                let delta = current_src_end - reduced.src_offset;
                let capped = delta.min(reduced.length);
                reduced.length -= capped;
                reduced.src_offset = current_src_end;
                reduced.dst_offset += capped;
            }
            cur += 1;
        }
    }
    eqs.retain(|e| e.length != 0);
    eqs
}

#[derive(Debug, Clone, Default)]
pub(super) struct TargetPool {
    pub(super) targets: Vec<u32>,
}

impl TargetPool {
    pub(super) fn insert(&mut self, mut extra: Vec<u32>) {
        self.targets.append(&mut extra);
        self.targets.sort_unstable();
        self.targets.dedup();
    }

    pub(super) fn key_for_nearest_offset(&self, offset: usize) -> usize {
        let pos = self.targets.partition_point(|&t| (t as usize) < offset);
        if pos > 0 {
            let prev = self.targets[pos - 1] as usize;
            if pos == self.targets.len() || (self.targets[pos] as usize - offset) >= (offset - prev)
            {
                return pos - 1;
            }
        }
        pos
    }

    pub(super) fn key_is_valid(&self, key: usize) -> bool {
        key < self.targets.len()
    }

    pub(super) fn offset_for_key(&self, key: usize) -> u32 {
        self.targets[key]
    }
}

// ---------------------------------------------------------------------------
// Reference delta decoding
// ---------------------------------------------------------------------------

pub(super) fn decode_varuint(data: &[u8], pos: &mut usize) -> Result<u32> {
    let mut val = 0u32;
    let mut sh = 0u32;
    loop {
        let b = *data
            .get(*pos)
            .ok_or_else(|| Error::msg("zucchini: truncated varuint"))?;
        *pos += 1;
        if sh >= 32 {
            return Err(Error::msg("zucchini: varuint overflow"));
        }
        val |= ((b & 0x7F) as u32) << sh;
        if b < 0x80 {
            return Ok(val);
        }
        sh += 7;
    }
}

pub(super) fn decode_varint(data: &[u8], pos: &mut usize) -> Result<i32> {
    let v = decode_varuint(data, pos)?;
    Ok(if v & 1 != 0 {
        !(v >> 1) as i32
    } else {
        (v >> 1) as i32
    })
}

// ---------------------------------------------------------------------------
// Main reference correction pass
// ---------------------------------------------------------------------------

/// Architecture-specific disassembler interface used by the reference pass.
pub(super) trait RefDisasm {
    /// Reference groups in `MakeReferenceGroups()` order: `(type_tag, pool_tag)`.
    fn groups(&self) -> &[(usize, u8)];
    /// References of group `type_tag` whose bodies lie in `[lo, hi)`, by location.
    fn read_refs(&self, type_tag: usize, lo: u32, hi: u32) -> Vec<(u32, u32)>;
    fn write_ref(&self, type_tag: usize, loc: u32, target: u32, out: &mut [u8]) -> Result<()>;
}

impl RefDisasm for Elf64Disasm {
    fn groups(&self) -> &[(usize, u8)] {
        if self.exe_type == EXE_EA64 {
            &[(0, 0), (1, 1), (2, 2), (3, 2), (4, 2)]
        } else {
            &[(0, 0), (1, 1), (2, 2)]
        }
    }
    fn read_refs(&self, type_tag: usize, lo: u32, hi: u32) -> Vec<(u32, u32)> {
        Elf64Disasm::read_refs(self, type_tag, lo, hi)
    }
    fn write_ref(&self, type_tag: usize, loc: u32, target: u32, out: &mut [u8]) -> Result<()> {
        Elf64Disasm::write_ref(self, type_tag, loc, target, out)
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn apply_with_disasm<D: RefDisasm>(
    old_d: &D,
    new_d: &D,
    old_size: usize,
    new_size: usize,
    equivalences: &[Equivalence],
    reference_delta: &[u8],
    extra_targets: &[(u8, &[u8])],
    new_elem: &mut [u8],
) -> Result<()> {
    let mapper = OffsetMapper::new(equivalences, old_size, new_size);
    let mut pool_tags: Vec<u8> = old_d.groups().iter().map(|&(_, p)| p).collect();
    pool_tags.sort_unstable();
    pool_tags.dedup();
    let mut delta_pos = 0usize;

    for pool_tag in pool_tags {
        let sub_groups: Vec<usize> = old_d
            .groups()
            .iter()
            .enumerate()
            .filter(|&(_, &(_, p))| p == pool_tag)
            .map(|(i, _)| i)
            .collect();
        let mut targets = TargetPool::default();
        for &gi in &sub_groups {
            let type_tag = old_d.groups()[gi].0;
            let refs = old_d.read_refs(type_tag, 0, old_size as u32);
            targets.insert(refs.into_iter().map(|(_, t)| t).collect());
        }
        mapper.forward_project_all(&mut targets.targets);
        // Extra targets from patch for this pool.
        let mut compensation = 0u32;
        for &(tag, data) in extra_targets {
            if tag != pool_tag {
                continue;
            }
            let mut p = 0usize;
            while p < data.len() {
                let diff = decode_varuint(data, &mut p)?;
                let target = diff
                    .checked_add(compensation)
                    .ok_or_else(|| Error::msg("zucchini: extra target overflow"))?;
                compensation = target
                    .checked_add(1)
                    .ok_or_else(|| Error::msg("zucchini: extra target overflow"))?;
                targets.targets.push(target);
            }
        }
        targets.targets.sort_unstable();
        targets.targets.dedup();

        for &gi in &sub_groups {
            let type_tag = old_d.groups()[gi].0;
            for eq in equivalences {
                let refs = old_d.read_refs(
                    type_tag,
                    eq.src_offset as u32,
                    (eq.src_offset + eq.length) as u32,
                );
                for (loc, target) in refs {
                    let projected = mapper.extended_forward_project(target as usize);
                    let expected_key = targets.key_for_nearest_offset(projected);
                    let delta = decode_varint(reference_delta, &mut delta_pos)?;
                    let key: usize = (expected_key as i64 + delta as i64)
                        .try_into()
                        .map_err(|_| Error::msg("zucchini: invalid reference delta key"))?;
                    if !targets.key_is_valid(key) {
                        return Err(Error::msg("zucchini: invalid reference delta"));
                    }
                    let new_target = targets.offset_for_key(key);
                    let new_loc = loc - eq.src_offset as u32 + eq.dst_offset as u32;
                    new_d.write_ref(type_tag, new_loc, new_target, new_elem)?;
                }
            }
        }
    }
    if delta_pos != reference_delta.len() {
        return Err(Error::msg("zucchini: trailing reference deltas"));
    }
    Ok(())
}

/// Apply reference deltas to a reassembled executable element.
pub(super) fn apply_references_correction(
    exe_type: u32,
    old_elem: &[u8],
    equivalences: &[Equivalence],
    reference_delta: &[u8],
    extra_targets: &[(u8, &[u8])],
    new_elem: &mut [u8],
) -> Result<()> {
    if exe_type == super::zucchini::EXE_NOOP {
        if !reference_delta.is_empty() || !extra_targets.is_empty() {
            return Err(Error::msg(
                "zucchini: unexpected references for NoOp element",
            ));
        }
        return Ok(());
    }
    macro_rules! run {
        ($ty:ty, $parse:path) => {{
            let old_d = $parse(old_elem, exe_type)?;
            let new_d = $parse(new_elem, exe_type)?;
            apply_with_disasm(
                &old_d,
                &new_d,
                old_elem.len(),
                new_elem.len(),
                equivalences,
                reference_delta,
                extra_targets,
                new_elem,
            )
        }};
    }
    match exe_type {
        EXE_EA64 | EXE_EX64 => run!(Elf64Disasm, Elf64Disasm::parse),
        x if x == super::zucchini::EXE_EA32 || x == super::zucchini::EXE_EX86 => {
            run!(
                super::zucchini_elf32::Elf32Disasm,
                super::zucchini_elf32::Elf32Disasm::parse
            )
        }
        x if x == super::zucchini::EXE_PX86 || x == super::zucchini::EXE_PX64 => {
            run!(
                super::zucchini_pe::PeDisasm,
                super::zucchini_pe::PeDisasm::parse
            )
        }
        x if x == super::zucchini::EXE_DEX => {
            run!(
                super::zucchini_dex::DexDisasm,
                super::zucchini_dex::DexDisasm::parse
            )
        }
        x if x == super::zucchini::EXE_ZTF => {
            run!(
                super::zucchini_ztf::ZtfDisasm,
                super::zucchini_ztf::ZtfDisasm::parse
            )
        }
        _ => Err(Error::msg("zucchini: unsupported executable element type")),
    }
}
