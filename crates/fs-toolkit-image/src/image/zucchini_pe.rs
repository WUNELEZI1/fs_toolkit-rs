//! Zucchini reference extraction/writing for PE32 x86 (`Px86`) and PE32+ x64 (`Px64`).
//!
//! Mirrors `DisassemblerWin32` from Chromium's Zucchini.

use fs_toolkit_base::error::{Error, Result};

use super::zucchini::{EXE_PX64, EXE_PX86};
use super::zucchini_exe::{AddressTranslator, RefDisasm, Unit, abs32_gaps, u16le, u32le, u64le};

const K_RVA_BOUND: u32 = 0x7FFF_FFFF;
const K_INVALID_OFFSET: u32 = 0xFFFF_FFFE;
const K_INVALID_RVA: u32 = 0xFFFF_FFFE;

const PE_GROUPS: &[(usize, u8)] = &[(0, 0), (1, 1), (2, 2)];

#[derive(Debug, Clone, Copy)]
struct PeSection {
    virtual_size: u32,
    virtual_address: u32,
    size_of_raw_data: u32,
    file_offset: u32,
    characteristics: u32,
}

#[derive(Debug, Clone)]
pub struct PeDisasm {
    is64: bool,
    va_width: usize,
    image_base: u64,
    reloc_type: u16,
    image: Vec<u8>,
    translator: AddressTranslator,
    sections: Vec<PeSection>,
    baserel_va: u32,
    baserel_size: u32,
    /// Base relocation region `(offset, size)` in shrunk image, or None if invalid.
    reloc_region: Option<(u32, u32)>,
    reloc_block_offsets: Vec<u32>,
    abs32_locations: Vec<u32>,
    rel32_locations: Vec<u32>,
}

impl PeDisasm {
    pub fn parse(orig: &[u8], exe_type: u32) -> Result<Self> {
        if exe_type != EXE_PX86 && exe_type != EXE_PX64 {
            return Err(Error::msg("zucchini: invalid PE element type"));
        }
        let is64 = exe_type == EXE_PX64;
        if orig.len() < 0x40 || &orig[..2] != b"MZ" {
            return Err(Error::msg("zucchini: invalid DOS header"));
        }
        let e_lfanew = u32le(orig, 0x3C);
        if (e_lfanew & 7) != 0 || e_lfanew < 0x40 {
            return Err(Error::msg("zucchini: invalid e_lfanew"));
        }
        let pe_off = e_lfanew as usize;
        if pe_off.checked_add(24).is_none_or(|end| end > orig.len())
            || &orig[pe_off..pe_off + 4] != b"PE\0\0"
        {
            return Err(Error::msg("zucchini: invalid PE signature"));
        }
        let coff = pe_off + 4;
        let num_sections = u16le(orig, coff + 2) as usize;
        let size_of_opt = u16le(orig, coff + 16) as usize;
        let opt = coff + 20;
        let k_data_dir_base = if is64 { 0x70usize } else { 0x60usize };
        let opt_struct_size = if is64 { 0xF0usize } else { 0xE0usize };
        if size_of_opt < k_data_dir_base
            || opt + opt_struct_size > orig.len()
            || u16le(orig, opt) != if is64 { 0x20B } else { 0x10B }
        {
            return Err(Error::msg("zucchini: invalid PE optional header"));
        }
        let num_dirs_off = if is64 { 108 } else { 92 };
        let num_rva_and_sizes = u32le(orig, opt + num_dirs_off) as usize;
        let data_dir_size = size_of_opt - k_data_dir_base;
        let num_data_dir = data_dir_size / 8;
        if num_data_dir != num_rva_and_sizes
            || num_data_dir * 8 != data_dir_size
            || num_data_dir > 16
        {
            return Err(Error::msg("zucchini: invalid PE data directory count"));
        }
        if num_data_dir <= 5 {
            return Err(Error::msg("zucchini: missing PE base relocation directory"));
        }
        let dd = opt + k_data_dir_base;
        let baserel_va = u32le(orig, dd + 5 * 8);
        let baserel_size = u32le(orig, dd + 5 * 8 + 4);
        let image_base = if is64 {
            u64le(orig, opt + 24)
        } else {
            u32le(orig, opt + 28) as u64
        };
        let rva_bound = u32le(orig, opt + 56);
        if rva_bound >= K_RVA_BOUND {
            return Err(Error::msg("zucchini: PE size_of_image out of bounds"));
        }
        let sec_start = opt + opt_struct_size;
        let sec_end = sec_start
            .checked_add(num_sections * 40)
            .filter(|&v| v <= orig.len())
            .ok_or_else(|| Error::msg("zucchini: PE section table out of bounds"))?;
        let mut offset_bound = sec_end;
        let mut sections = Vec::with_capacity(num_sections);
        let mut units = Vec::with_capacity(num_sections);
        let mut has_text = false;
        for i in 0..num_sections {
            let p = sec_start + i * 40;
            let s = PeSection {
                virtual_size: u32le(orig, p + 8),
                virtual_address: u32le(orig, p + 12),
                size_of_raw_data: u32le(orig, p + 16),
                file_offset: u32le(orig, p + 20),
                characteristics: u32le(orig, p + 36),
            };
            if (s.file_offset as u64 + s.size_of_raw_data as u64) > orig.len() as u64 {
                return Err(Error::msg("zucchini: PE section data out of bounds"));
            }
            if s.virtual_address >= rva_bound || s.virtual_size > rva_bound - s.virtual_address {
                return Err(Error::msg("zucchini: PE section RVA out of bounds"));
            }
            units.push(Unit {
                offset_begin: s.file_offset,
                offset_size: s.size_of_raw_data,
                rva_begin: s.virtual_address,
                rva_size: s.virtual_size,
            });
            offset_bound = offset_bound.max((s.file_offset + s.size_of_raw_data) as usize);
            if (s.characteristics & 0x6000_0000) == 0x6000_0000 {
                has_text = true;
            }
            sections.push(s);
        }
        if offset_bound > orig.len() || !has_text {
            return Err(Error::msg("zucchini: invalid PE sections"));
        }
        let translator = AddressTranslator::initialize(units)?;
        let image = orig[..offset_bound].to_vec();

        let mut d = Self {
            is64,
            va_width: if is64 { 8 } else { 4 },
            image_base,
            reloc_type: if is64 { 10 } else { 3 },
            image,
            translator,
            sections,
            baserel_va,
            baserel_size,
            reloc_region: None,
            reloc_block_offsets: Vec::new(),
            abs32_locations: Vec::new(),
            rel32_locations: Vec::new(),
        };
        d.parse_reloc_blocks();
        d.parse_abs32();
        d.parse_rel32();
        Ok(d)
    }

    fn covers_shrunk(&self, off: u32, size: u32) -> bool {
        off as u64 + size as u64 <= self.image.len() as u64
    }

    fn parse_reloc_blocks(&mut self) {
        let relocs_offset = self.translator.rva_to_offset(self.baserel_va);
        if relocs_offset == K_INVALID_OFFSET
            || !self.covers_shrunk(relocs_offset, self.baserel_size)
            || self.baserel_size >= 0x7FFF_FFFF
        {
            return;
        }
        let region_end = relocs_offset + self.baserel_size;
        let mut blocks = Vec::new();
        let mut cursor = relocs_offset;
        while region_end - cursor >= 8 {
            blocks.push(cursor);
            let size = u32le(&self.image, cursor as usize + 4);
            if size < 8 || !size.is_multiple_of(4) || size > region_end - cursor {
                return;
            }
            cursor += size;
        }
        if cursor != region_end {
            return;
        }
        self.reloc_region = Some((relocs_offset, self.baserel_size));
        self.reloc_block_offsets = blocks;
    }

    /// Iterator-equivalent of `RelocRvaReaderWin32` for `[lo, hi)`.
    fn read_reloc_units(&self, lo: u32, hi: u32) -> Vec<(u32, u8, u32)> {
        let Some((r_off, r_size)) = self.reloc_region else {
            return Vec::new();
        };
        let region_lo = r_off as usize;
        let region_hi = (r_off + r_size) as usize;
        let clamp = |v: usize| -> usize { v.min(region_hi).max(region_lo) };
        let lo_c = clamp(lo as usize);
        let hi_c = clamp(hi as usize);
        let end_it = hi_c;
        let mut out = Vec::new();
        if self.reloc_block_offsets.is_empty() || end_it <= region_lo {
            return out;
        }
        let idx = self
            .reloc_block_offsets
            .partition_point(|&b| (b as usize) <= lo_c)
            .saturating_sub(1);
        let mut cur_block = self.reloc_block_offsets[idx] as usize;
        let mut first = true;
        loop {
            if cur_block
                .checked_add(10)
                .is_none_or(|need| need > self.image.len() || need > end_it)
            {
                return out;
            }
            let rva_hi = u32le(&self.image, cur_block);
            let block_size = u32le(&self.image, cur_block + 4) as usize;
            if block_size < 8
                || !block_size.is_multiple_of(4)
                || cur_block + block_size > self.image.len()
            {
                return out;
            }
            let units_begin = cur_block + 8;
            let units_end = cur_block + block_size;
            let mut pos = units_begin;
            if first && lo_c > pos {
                let delta = (lo_c - pos).div_ceil(2) * 2;
                pos = (pos + delta).min(units_end);
            }
            first = false;
            if pos + 2 > units_end || pos + 2 > end_it {
                cur_block = units_end;
                continue;
            }
            while pos + 2 <= units_end && pos + 2 <= end_it {
                let entry = u16le(&self.image, pos);
                let ty = (entry >> 12) as u8;
                let rva = rva_hi.wrapping_add((entry & 0xFFF) as u32);
                out.push((pos as u32, ty, rva));
                pos += 2;
            }
            if pos + 2 > end_it {
                return out;
            }
            cur_block = units_end;
        }
    }

    fn read_relocs(&self, lo: u32, hi: u32) -> Vec<(u32, u32)> {
        if self.reloc_region.is_none() {
            return Vec::new();
        }
        let offset_bound = self.image.len() - self.va_width + 1;
        let mut out = Vec::new();
        for (location, ty, rva) in self.read_reloc_units(lo, hi) {
            if ty as u16 != self.reloc_type {
                continue;
            }
            let target = self.translator.rva_to_offset(rva);
            if target == K_INVALID_OFFSET || target as usize >= offset_bound {
                continue;
            }
            out.push((location, target));
        }
        out
    }

    fn abs32_to_rva(&self, loc: u32) -> Option<u32> {
        let p = loc as usize;
        if p + self.va_width > self.image.len() {
            return None;
        }
        let value = if self.is64 {
            u64le(&self.image, p)
        } else {
            u32le(&self.image, p) as u64
        };
        if value < self.image_base {
            return None;
        }
        let raw_rva = value - self.image_base;
        if raw_rva >= K_RVA_BOUND as u64 {
            return None;
        }
        Some(raw_rva as u32)
    }

    fn parse_abs32(&mut self) {
        let relocs = self.read_relocs(0, self.image.len() as u32);
        let mut locations: Vec<u32> = relocs.into_iter().map(|(_, t)| t).collect();
        locations.sort_unstable();
        let mut kept = Vec::with_capacity(locations.len());
        for loc in locations {
            if let Some(rva) = self.abs32_to_rva(loc) {
                if self.translator.rva_to_offset(rva) != K_INVALID_OFFSET {
                    kept.push(loc);
                }
            }
        }
        let mut filtered: Vec<u32> = Vec::with_capacity(kept.len());
        for loc in kept {
            if let Some(&prev) = filtered.last() {
                if loc - prev < self.va_width as u32 {
                    continue;
                }
            }
            filtered.push(loc);
        }
        self.abs32_locations = filtered;
    }

    fn parse_rel32(&mut self) {
        let is64 = self.is64;
        for s in &self.sections {
            if (s.characteristics & 0x6000_0000) != 0x6000_0000 {
                continue;
            }
            let start_rva = s.virtual_address;
            let end_rva = start_rva.wrapping_add(s.virtual_size);
            let size_to_use = s.virtual_size.min(s.size_of_raw_data) as usize;
            let reg_lo = s.file_offset as usize;
            let reg_hi = reg_lo + size_to_use;
            if reg_hi > self.image.len() {
                continue;
            }
            for (gap_lo, gap_hi) in abs32_gaps(&self.abs32_locations, reg_lo, reg_hi, self.va_width)
            {
                let mut p = gap_lo;
                while p < gap_hi {
                    let matched =
                        if p + 5 <= gap_hi && (self.image[p] == 0xE8 || self.image[p] == 0xE9) {
                            Some((1usize, false))
                        } else if p + 6 <= gap_hi {
                            if self.image[p] == 0x0F && (self.image[p + 1] & 0xF0) == 0x80 {
                                Some((2, false))
                            } else if is64
                                && ((self.image[p] == 0xFF
                                    && (self.image[p + 1] == 0x15 || self.image[p + 1] == 0x25))
                                    || ((self.image[p] == 0x89
                                        || self.image[p] == 0x8B
                                        || self.image[p] == 0x8D)
                                        && (self.image[p + 1] & 0xC7) == 0x05))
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
                        let loc_rva = self.translator.offset_to_rva(loc as u32);
                        let disp = u32le(&self.image, loc);
                        let target_rva = loc_rva.wrapping_add(4).wrapping_add(disp);
                        let target_ok =
                            self.translator.rva_to_offset(target_rva) != K_INVALID_OFFSET;
                        if loc_rva != K_INVALID_RVA
                            && target_ok
                            && (can_outside || (start_rva <= target_rva && target_rva < end_rva))
                        {
                            self.rel32_locations.push(loc as u32);
                            p += opcode_size + 4;
                            continue;
                        }
                        p += 1;
                    } else {
                        p += 1;
                    }
                }
            }
        }
        self.rel32_locations.sort_unstable();
    }

    fn find_block_index(&self, loc: u32) -> Option<usize> {
        if self.reloc_block_offsets.is_empty() {
            return None;
        }
        let idx = self
            .reloc_block_offsets
            .partition_point(|&b| b <= loc)
            .saturating_sub(1);
        Some(idx)
    }
}

impl RefDisasm for PeDisasm {
    fn groups(&self) -> &[(usize, u8)] {
        PE_GROUPS
    }

    fn read_refs(&self, type_tag: usize, lo: u32, hi: u32) -> Vec<(u32, u32)> {
        match type_tag {
            0 => self.read_relocs(lo, hi),
            1 => {
                let mut out = Vec::new();
                for &loc in &self.abs32_locations {
                    if loc >= lo && loc < hi {
                        if let Some(rva) = self.abs32_to_rva(loc) {
                            let target = self.translator.rva_to_offset(rva);
                            if target != K_INVALID_OFFSET {
                                out.push((loc, target));
                            }
                        }
                    }
                }
                out
            }
            2 => {
                let mut out = Vec::new();
                for &loc in &self.rel32_locations {
                    if loc >= lo && loc < hi {
                        let loc_rva = self.translator.offset_to_rva(loc);
                        let disp = u32le(&self.image, loc as usize);
                        let target_rva = loc_rva.wrapping_add(4).wrapping_add(disp);
                        let target = self.translator.rva_to_offset(target_rva);
                        out.push((loc, target));
                    }
                }
                out
            }
            _ => Vec::new(),
        }
    }

    fn write_ref(&self, type_tag: usize, loc: u32, target: u32, out: &mut [u8]) -> Result<()> {
        let p = loc as usize;
        match type_tag {
            0 => {
                let target_rva = self.translator.offset_to_rva(target);
                if let Some(bi) = self.find_block_index(loc) {
                    let rva_hi = u32le(&self.image, self.reloc_block_offsets[bi] as usize);
                    let lo12 = target_rva.wrapping_sub(rva_hi) & 0xFFF;
                    if target_rva == rva_hi.wrapping_add(lo12) && p + 2 <= out.len() {
                        let val = (lo12 as u16) | (self.reloc_type << 12);
                        out[p..p + 2].copy_from_slice(&val.to_le_bytes());
                    }
                }
            }
            1 => {
                let target_rva = self.translator.offset_to_rva(target);
                if target_rva != K_INVALID_RVA && target_rva < K_RVA_BOUND {
                    let value = self.image_base.wrapping_add(target_rva as u64);
                    if !self.is64 && (value & 0xFFFF_FFFF) < self.image_base {
                        return Ok(());
                    }
                    if self.is64 {
                        if p + 8 <= out.len() {
                            out[p..p + 8].copy_from_slice(&value.to_le_bytes());
                        }
                    } else if p + 4 <= out.len() {
                        out[p..p + 4].copy_from_slice(&(value as u32).to_le_bytes());
                    }
                }
            }
            2 => {
                let loc_rva = self.translator.offset_to_rva(loc);
                let target_rva = self.translator.offset_to_rva(target);
                let code = target_rva.wrapping_sub(loc_rva.wrapping_add(4));
                if p + 4 <= out.len() {
                    out[p..p + 4].copy_from_slice(&code.to_le_bytes());
                }
            }
            _ => return Err(Error::msg("zucchini: invalid PE reference type")),
        }
        Ok(())
    }
}
