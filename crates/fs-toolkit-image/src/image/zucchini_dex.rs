//! Zucchini reference extraction/writing for DEX (`DEX `, versions 035/037/038/039).
//!
//! Mirrors `DisassemblerDex` from Chromium's Zucchini (reference apply path).

use fs_toolkit_base::error::{Error, Result};

use super::zucchini_exe::{RefDisasm, u16le, u32le};

const K_INVALID_OFFSET: u32 = 0xFFFF_FFFE;
const K_OFFSET_BOUND: u32 = 0x7FFF_FFFF;
const K_SENTINEL_OFFSET: u32 = 0;
const K_SENTINEL_IDX: u32 = 0xFFFF_FFFF;
const K_MAX_ITEM_LIST_SIZE: usize = 21;

const BYTECODE: &[(u8, u8, u8, u8)] = &[
    (0x00, 1, b'x', 1),
    (0x01, 1, b'x', 1),
    (0x02, 2, b'x', 1),
    (0x03, 3, b'x', 1),
    (0x04, 1, b'x', 1),
    (0x05, 2, b'x', 1),
    (0x06, 3, b'x', 1),
    (0x07, 1, b'x', 1),
    (0x08, 2, b'x', 1),
    (0x09, 3, b'x', 1),
    (0x0A, 1, b'x', 1),
    (0x0B, 1, b'x', 1),
    (0x0C, 1, b'x', 1),
    (0x0D, 1, b'x', 1),
    (0x0E, 1, b'x', 1),
    (0x0F, 1, b'x', 1),
    (0x10, 1, b'x', 1),
    (0x11, 1, b'x', 1),
    (0x12, 1, b'n', 1),
    (0x13, 2, b's', 1),
    (0x14, 3, b'i', 1),
    (0x15, 2, b'h', 1),
    (0x16, 2, b's', 1),
    (0x17, 3, b'i', 1),
    (0x18, 5, b'l', 1),
    (0x19, 2, b'h', 1),
    (0x1A, 2, b'c', 1),
    (0x1B, 3, b'c', 1),
    (0x1C, 2, b'c', 1),
    (0x1D, 1, b'x', 1),
    (0x1E, 1, b'x', 1),
    (0x1F, 2, b'c', 1),
    (0x20, 2, b'c', 1),
    (0x21, 1, b'x', 1),
    (0x22, 2, b'c', 1),
    (0x23, 2, b'c', 1),
    (0x24, 3, b'c', 1),
    (0x25, 3, b'c', 1),
    (0x26, 3, b't', 1),
    (0x27, 1, b'x', 1),
    (0x28, 1, b't', 1),
    (0x29, 2, b't', 1),
    (0x2A, 3, b't', 1),
    (0x2B, 3, b't', 1),
    (0x2C, 3, b't', 1),
    (0x2D, 2, b'x', 5),
    (0x32, 2, b't', 6),
    (0x38, 2, b't', 6),
    (0x3E, 1, b'x', 6),
    (0x44, 2, b'x', 14),
    (0x52, 2, b'c', 14),
    (0x60, 2, b'c', 14),
    (0x6E, 3, b'c', 5),
    (0x73, 1, b'x', 1),
    (0x74, 3, b'c', 5),
    (0x79, 1, b'x', 2),
    (0x7B, 1, b'x', 21),
    (0x90, 2, b'x', 32),
    (0xB0, 1, b'x', 32),
    (0xD0, 2, b's', 8),
    (0xD8, 2, b'b', 11),
    (0xE3, 1, b'x', 29),
    (0xFA, 4, b'c', 1),
    (0xFB, 4, b'c', 1),
    (0xFC, 3, b'c', 1),
    (0xFD, 3, b'c', 1),
    (0xFE, 2, b'c', 1),
    (0xFF, 2, b'c', 1),
];

fn instruction_table() -> [Option<(u8, u8, u8)>; 256] {
    let mut t = [None; 256];
    for &(op, layout, fmt, variant) in BYTECODE {
        for k in op..op.saturating_add(variant) {
            t[k as usize] = Some((op, layout, fmt));
        }
    }
    t
}

#[derive(Debug, Clone, Copy, Default)]
struct MapItem {
    size: u32,
    offset: u32,
}

fn item_base_size(ty: u16) -> u32 {
    match ty {
        0x0001 => 4,          // StringId
        0x0002 => 4,          // TypeId
        0x0003 => 12,         // ProtoId
        0x0004 => 8,          // FieldId
        0x0005 => 8,          // MethodId
        0x0006 => 32,         // ClassDef
        0x0007 => 4,          // CallSiteId
        0x0008 => 8,          // MethodHandle
        0x1001..=0x1003 => 4, // TypeList / AnnSetRefList / AnnSet
        0x2001 => 16,         // CodeItem
        0x2006 => 16,         // AnnotationsDirectoryItem
        _ => 1,
    }
}

fn covers_array(img_len: usize, offset: u32, num: u32, elt: u32) -> bool {
    (offset as usize) <= img_len && (img_len - offset as usize) / (elt as usize) >= num as usize
}

fn align4(pos: usize, img_len: usize) -> Option<usize> {
    let aligned = pos.checked_add(3)? & !3;
    (aligned <= img_len).then_some(aligned)
}

struct LebCursor<'a> {
    img: &'a [u8],
    pos: usize,
}

impl<'a> LebCursor<'a> {
    fn remaining(&self) -> usize {
        self.img.len().saturating_sub(self.pos)
    }
    fn get_uleb128(&mut self) -> Option<u32> {
        let lim = self.remaining().min(5);
        let mut value = 0u32;
        for i in 0..lim {
            let b = self.img[self.pos + i] as u32;
            value |= (b & 0x7F) << (7 * i);
            if b & 0x80 == 0 {
                self.pos += i + 1;
                return Some(value);
            }
        }
        None
    }
    fn get_sleb128(&mut self) -> Option<i32> {
        let lim = self.remaining().min(5);
        let mut value = 0u32;
        for i in 0..lim {
            let b = self.img[self.pos + i] as u32;
            let shift = 7 * i;
            value |= (b & 0x7F) << shift;
            if b & 0x80 == 0 {
                self.pos += i + 1;
                let v = if shift == 28 {
                    value
                } else {
                    let bits = shift + 7;
                    (((value << (32 - bits)) as i32) >> (32 - bits)) as u32
                };
                return Some(v as i32);
            }
        }
        None
    }
    fn skip_leb128(&mut self) -> bool {
        let lim = self.remaining().min(5);
        for i in 0..lim {
            if self.img[self.pos + i] & 0x80 == 0 {
                self.pos += i + 1;
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Clone)]
pub struct DexDisasm {
    image: Vec<u8>,
    string_map: MapItem,
    type_map: MapItem,
    proto_map: MapItem,
    field_map: MapItem,
    method_map: MapItem,
    class_def_map: MapItem,
    call_site_map: MapItem,
    method_handle_map: MapItem,
    code_item_offsets: Vec<u32>,
    type_list_offsets: Vec<u32>,
    ann_set_ref_list_offsets: Vec<u32>,
    ann_set_offsets: Vec<u32>,
    dir_item_offsets: Vec<u32>,
    dir_field_ann_offsets: Vec<u32>,
    dir_method_ann_offsets: Vec<u32>,
    dir_param_ann_offsets: Vec<u32>,
    groups: Vec<(usize, u8)>,
}

fn parse_item_offsets(image: &[u8], map: MapItem, item_width: u32) -> Result<Vec<u32>> {
    let len = image.len();
    if !covers_array(len, map.offset, map.size, 4) {
        return Err(Error::msg("zucchini: invalid DEX list map bounds"));
    }
    let mut out = Vec::new();
    let mut cursor = map.offset as usize;
    for _ in 0..map.size {
        cursor =
            align4(cursor, len).ok_or_else(|| Error::msg("zucchini: DEX list align overflow"))?;
        if cursor + 4 > len {
            return Err(Error::msg("zucchini: DEX list header truncated"));
        }
        let unsafe_size = u32le(image, cursor);
        cursor += 4;
        if !covers_array(len, cursor as u32, unsafe_size, item_width) {
            return Err(Error::msg("zucchini: DEX list entries out of bounds"));
        }
        for _ in 0..unsafe_size {
            out.push(cursor as u32);
            cursor += item_width as usize;
        }
    }
    Ok(out)
}

#[allow(clippy::type_complexity)]
fn parse_annotations_dirs(
    image: &[u8],
    map: MapItem,
) -> Result<(Vec<u32>, Vec<u32>, Vec<u32>, Vec<u32>)> {
    let len = image.len();
    if !covers_array(len, map.offset, map.size, 16) {
        return Err(Error::msg("zucchini: invalid DEX annotations dir bounds"));
    }
    let mut dirs = Vec::new();
    let mut fields = Vec::new();
    let mut methods = Vec::new();
    let mut params = Vec::new();
    let mut cursor = map.offset as usize;
    for _ in 0..map.size {
        cursor = align4(cursor, len)
            .ok_or_else(|| Error::msg("zucchini: DEX ann dir align overflow"))?;
        if cursor + 16 > len {
            return Err(Error::msg("zucchini: DEX ann dir truncated"));
        }
        dirs.push(cursor as u32);
        let f_size = u32le(image, cursor + 4);
        let m_size = u32le(image, cursor + 8);
        let p_size = u32le(image, cursor + 12);
        cursor += 16;
        for (count, width, dst) in [
            (f_size, 8usize, &mut fields),
            (m_size, 8usize, &mut methods),
            (p_size, 8usize, &mut params),
        ] {
            if !covers_array(len, cursor as u32, count, width as u32) {
                return Err(Error::msg("zucchini: DEX ann sublist out of bounds"));
            }
            for _ in 0..count {
                dst.push(cursor as u32);
                cursor += width;
            }
        }
    }
    Ok((dirs, fields, methods, params))
}

fn parse_code_items(image: &[u8], map: MapItem) -> Result<Vec<u32>> {
    let len = image.len();
    if !covers_array(len, map.offset, map.size, 16) {
        return Err(Error::msg("zucchini: invalid DEX code map bounds"));
    }
    let mut offsets = Vec::with_capacity(map.size as usize);
    let mut cursor = map.offset as usize;
    for _ in 0..map.size {
        cursor =
            align4(cursor, len).ok_or_else(|| Error::msg("zucchini: DEX code align overflow"))?;
        if cursor + 16 > len {
            return Err(Error::msg("zucchini: DEX code item truncated"));
        }
        let code_item_offset = cursor as u32;
        let tries_size = u16le(image, cursor + 6) as usize;
        let insns_size = u32le(image, cursor + 12) as usize;
        cursor += 16;
        cursor = cursor
            .checked_add(insns_size * 2)
            .filter(|&c| c <= len)
            .ok_or_else(|| Error::msg("zucchini: DEX insns out of bounds"))?;
        if tries_size > 0 {
            cursor = align4(cursor, len)
                .ok_or_else(|| Error::msg("zucchini: DEX tries align overflow"))?;
            cursor = cursor
                .checked_add(tries_size * 8)
                .filter(|&c| c <= len)
                .ok_or_else(|| Error::msg("zucchini: DEX tries out of bounds"))?;
            let mut lc = LebCursor {
                img: image,
                pos: cursor,
            };
            let handlers_size = lc
                .get_uleb128()
                .ok_or_else(|| Error::msg("zucchini: bad handlers_size uleb128"))?;
            if lc.remaining() < handlers_size as usize {
                return Err(Error::msg("zucchini: handlers_size exceeds remaining"));
            }
            for _ in 0..handlers_size {
                let enc = lc
                    .get_sleb128()
                    .ok_or_else(|| Error::msg("zucchini: bad catch handler sleb128"))?;
                let abs_size = (enc as i64).unsigned_abs() as usize;
                if lc.remaining() < abs_size {
                    return Err(Error::msg("zucchini: catch handler size too large"));
                }
                for _ in 0..abs_size {
                    if !lc.skip_leb128() || !lc.skip_leb128() {
                        return Err(Error::msg("zucchini: truncated catch handler pair"));
                    }
                }
                if enc <= 0 && !lc.skip_leb128() {
                    return Err(Error::msg("zucchini: truncated catchall handler"));
                }
            }
            cursor = lc.pos;
        }
        offsets.push(code_item_offset);
    }
    Ok(offsets)
}

impl DexDisasm {
    pub fn parse(orig: &[u8], _exe_type: u32) -> Result<Self> {
        if orig.len() < 112 || &orig[..4] != b"dex\n" || orig[7] != 0 {
            return Err(Error::msg("zucchini: invalid DEX magic"));
        }
        let mut version = 0u32;
        for &ch in &orig[4..7] {
            if !ch.is_ascii_digit() {
                return Err(Error::msg("zucchini: invalid DEX version digits"));
            }
            version = version * 10 + (ch - b'0') as u32;
        }
        if !matches!(version, 35 | 37 | 38 | 39) {
            return Err(Error::msg("zucchini: unsupported DEX version"));
        }
        let file_size = u32le(orig, 32) as usize;
        let map_off = u32le(orig, 52) as usize;
        if file_size > orig.len() || file_size < 112 || map_off < 112 {
            return Err(Error::msg("zucchini: invalid DEX file_size/map_off"));
        }
        let image = orig[..file_size].to_vec();
        let len = image.len();
        if map_off + 4 > len {
            return Err(Error::msg("zucchini: DEX map list truncated"));
        }
        let list_size = u32le(&image, map_off) as usize;
        if list_size > K_MAX_ITEM_LIST_SIZE || map_off + 4 + list_size * 12 > len {
            return Err(Error::msg("zucchini: invalid DEX map list size"));
        }
        let mut entries: Vec<(u16, MapItem)> = Vec::with_capacity(list_size);
        for i in 0..list_size {
            let p = map_off + 4 + i * 12;
            let ty = u16le(&image, p);
            let m = MapItem {
                size: u32le(&image, p + 4),
                offset: u32le(&image, p + 8),
            };
            if !covers_array(len, m.offset, m.size, item_base_size(ty)) {
                return Err(Error::msg("zucchini: DEX map item out of bounds"));
            }
            if entries.iter().any(|&(t, _)| t == ty) {
                return Err(Error::msg("zucchini: duplicate DEX map item type"));
            }
            entries.push((ty, m));
        }
        let get_map = |ty: u16| -> MapItem {
            entries
                .iter()
                .find(|&&(t, _)| t == ty)
                .map(|&(_, m)| m)
                .unwrap_or_default()
        };
        let type_list_map = get_map(0x1001);
        let ann_set_ref_map = get_map(0x1002);
        let ann_set_map = get_map(0x1003);
        let code_map = get_map(0x2001);
        let ann_dir_map = get_map(0x2006);

        let type_list_offsets = parse_item_offsets(&image, type_list_map, 2)?;
        let ann_set_ref_list_offsets = parse_item_offsets(&image, ann_set_ref_map, 4)?;
        let ann_set_offsets = parse_item_offsets(&image, ann_set_map, 4)?;
        let (
            dir_item_offsets,
            dir_field_ann_offsets,
            dir_method_ann_offsets,
            dir_param_ann_offsets,
        ) = parse_annotations_dirs(&image, ann_dir_map)?;
        let code_item_offsets = parse_code_items(&image, code_map)?;
        if code_item_offsets.is_empty() {
            return Err(Error::msg("zucchini: DEX has no code items"));
        }

        let groups: Vec<(usize, u8)> = vec![
            (0, 0),
            (1, 0),
            (2, 0),
            (3, 0),
            (4, 0),
            (5, 0),
            (6, 0),
            (7, 1),
            (8, 1),
            (9, 1),
            (10, 1),
            (11, 1),
            (12, 1),
            (13, 1),
            (14, 1),
            (15, 2),
            (16, 2),
            (17, 3),
            (18, 3),
            (19, 3),
            (20, 4),
            (21, 4),
            (22, 4),
            (23, 4),
            (24, 5),
            (25, 6),
            (26, 7),
            (27, 7),
            (28, 8),
            (29, 9),
            (30, 9),
            (31, 9),
            (32, 9),
            (33, 10),
            (34, 11),
            (35, 11),
            (36, 11),
            (37, 12),
            (38, 13),
            (39, 14),
            (40, 15),
            (41, 16),
        ];

        Ok(Self {
            image,
            string_map: get_map(0x0001),
            type_map: get_map(0x0002),
            proto_map: get_map(0x0003),
            field_map: get_map(0x0004),
            method_map: get_map(0x0005),
            class_def_map: get_map(0x0006),
            call_site_map: get_map(0x0007),
            method_handle_map: get_map(0x0008),
            code_item_offsets,
            type_list_offsets,
            ann_set_ref_list_offsets,
            ann_set_offsets,
            dir_item_offsets,
            dir_field_ann_offsets,
            dir_method_ann_offsets,
            dir_param_ann_offsets,
            groups,
        })
    }

    fn read_target_index(&self, width: u8, tmap: MapItem, tsize: u32, loc: u32) -> u32 {
        let p = loc as usize;
        if p + width as usize > self.image.len() {
            return K_INVALID_OFFSET;
        }
        let idx = if width == 2 {
            u16le(&self.image, p) as u32
        } else {
            u32le(&self.image, p)
        };
        if idx == K_SENTINEL_IDX {
            return idx;
        }
        if idx >= tmap.size {
            return K_INVALID_OFFSET;
        }
        tmap.offset + idx * tsize
    }

    fn read_target_offset32(&self, loc: u32) -> u32 {
        let p = loc as usize;
        if p + 4 > self.image.len() {
            return K_INVALID_OFFSET;
        }
        let t = u32le(&self.image, p);
        if t == K_SENTINEL_OFFSET {
            return t;
        }
        if t >= self.image.len() as u32 {
            return K_INVALID_OFFSET;
        }
        t
    }

    #[allow(clippy::too_many_arguments)]
    fn item_idx_refs(
        &self,
        lo: u32,
        hi: u32,
        map: MapItem,
        item_size: u32,
        rel_location: u32,
        target_map: MapItem,
        target_item_size: u32,
        width: u8,
    ) -> Vec<(u32, u32)> {
        self.item_refs(
            lo,
            hi,
            map,
            item_size,
            rel_location,
            |loc| self.read_target_index(width, target_map, target_item_size, loc),
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn item_refs<F: Fn(u32) -> u32>(
        &self,
        lo: u32,
        hi: u32,
        map: MapItem,
        item_size: u32,
        rel_location: u32,
        mapper: F,
        mapper_wants_item: bool,
    ) -> Vec<(u32, u32)> {
        let base = map.offset;
        let n = map.size;
        let mapper_delta = if mapper_wants_item { 0 } else { rel_location };
        let mut idx: u32 = if base == 0 {
            n
        } else if lo < base {
            0
        } else if lo < base.wrapping_add(n.wrapping_mul(item_size)) {
            let mut i = (lo - base) / item_size;
            if lo > base.wrapping_add(i * item_size).wrapping_add(rel_location) {
                i += 1;
            }
            i
        } else {
            n
        };
        let mut out = Vec::new();
        while idx < n {
            let item_off = base.wrapping_add(idx * item_size);
            let location = item_off.wrapping_add(rel_location);
            if location >= hi {
                break;
            }
            let target = mapper(item_off.wrapping_add(mapper_delta));
            if target == K_SENTINEL_OFFSET || target == K_SENTINEL_IDX {
                idx += 1;
                continue;
            }
            if target == K_INVALID_OFFSET {
                break;
            }
            idx += 1;
            out.push((location, target));
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn cached_index_refs(
        &self,
        lo: u32,
        hi: u32,
        rel_location: u32,
        offsets: &[u32],
        target_map: MapItem,
        target_item_size: u32,
        width: u8,
    ) -> Vec<(u32, u32)> {
        self.cached_refs(lo, hi, rel_location, offsets, |loc| {
            self.read_target_index(width, target_map, target_item_size, loc)
        })
    }

    fn cached_offset_refs(
        &self,
        lo: u32,
        hi: u32,
        rel_location: u32,
        offsets: &[u32],
    ) -> Vec<(u32, u32)> {
        self.cached_refs(lo, hi, rel_location, offsets, |loc| {
            self.read_target_offset32(loc)
        })
    }

    fn cached_refs<F: Fn(u32) -> u32>(
        &self,
        lo: u32,
        hi: u32,
        rel_location: u32,
        offsets: &[u32],
        mapper: F,
    ) -> Vec<(u32, u32)> {
        let mut idx = offsets.partition_point(|&o| o <= lo);
        if idx > 0 && offsets[idx - 1].wrapping_add(rel_location) >= lo {
            idx -= 1;
        }
        let mut out = Vec::new();
        while idx < offsets.len() {
            let location = offsets[idx].wrapping_add(rel_location);
            if location >= hi {
                break;
            }
            let target = mapper(location);
            if target == K_INVALID_OFFSET {
                break;
            }
            idx += 1;
            if target == K_SENTINEL_OFFSET {
                continue;
            }
            out.push((location, target));
        }
        out
    }

    fn code_refs<F, M>(&self, lo: u32, hi: u32, filter: F, mapper: M) -> Vec<(u32, u32)>
    where
        F: Fn(u32, u8, u8) -> u32,
        M: Fn(u32) -> u32,
    {
        let table = instruction_table();
        let mut out = Vec::new();
        let mut cur = self.code_item_offsets.partition_point(|&c| c <= lo);
        cur = cur.saturating_sub(1);
        loop {
            if cur >= self.code_item_offsets.len() {
                return out;
            }
            let code_off = self.code_item_offsets[cur] as usize;
            if code_off + 16 > self.image.len() {
                return out;
            }
            let insns_size = u32le(&self.image, code_off + 12) as usize;
            let mut pos = code_off + 16;
            let end = match pos.checked_add(insns_size * 2) {
                Some(e) if e <= self.image.len() => e,
                _ => return out,
            };
            let mut payload_boundary = end;
            loop {
                if pos >= payload_boundary || pos >= end {
                    break;
                }
                let instr_offset = pos as u32;
                let op = self.image[pos];
                let Some((base_op, layout, fmt)) = table[op as usize] else {
                    break;
                };
                let bytes = (layout as usize) * 2;
                if end - pos < bytes {
                    break;
                }
                if base_op == 0x26 || base_op == 0x2B || base_op == 0x2C {
                    let rel = i32::from_le_bytes([
                        self.image[pos + 2],
                        self.image[pos + 3],
                        self.image[pos + 4],
                        self.image[pos + 5],
                    ]);
                    if rel < layout as i32 || (rel as u32) >= ((end - pos) / 2) as u32 {
                        break;
                    }
                    let payload_off = pos.wrapping_add((rel as usize) * 2);
                    payload_boundary = payload_boundary.min(payload_off);
                }
                pos += bytes;
                if instr_offset >= hi {
                    return out;
                }
                let location = filter(instr_offset, base_op, fmt);
                if location == K_INVALID_OFFSET || location < lo {
                    continue;
                }
                if location >= hi {
                    return out;
                }
                let target = mapper(location);
                if target != K_INVALID_OFFSET {
                    out.push((location, target));
                }
            }
            cur += 1;
        }
    }

    fn method_handle_refs(
        &self,
        lo: u32,
        hi: u32,
        tmap: MapItem,
        tsize: u32,
        min_t: u16,
        max_t: u16,
    ) -> Vec<(u32, u32)> {
        self.item_refs(
            lo,
            hi,
            self.method_handle_map,
            8,
            4,
            |item_off| {
                let p = item_off as usize;
                if p + 8 > self.image.len() {
                    return K_INVALID_OFFSET;
                }
                let mt = u16le(&self.image, p);
                if mt >= 9 {
                    return K_INVALID_OFFSET;
                }
                if mt < min_t || mt > max_t {
                    return K_SENTINEL_IDX;
                }
                self.read_target_index(2, tmap, tsize, item_off + 4)
            },
            true,
        )
    }
}

impl RefDisasm for DexDisasm {
    fn groups(&self) -> &[(usize, u8)] {
        &self.groups
    }

    fn read_refs(&self, type_tag: usize, lo: u32, hi: u32) -> Vec<(u32, u32)> {
        let sm = self.string_map;
        let tm = self.type_map;
        let pm = self.proto_map;
        let fm = self.field_map;
        let mm = self.method_map;
        let cm = self.class_def_map;
        match type_tag {
            0 => self.item_idx_refs(lo, hi, tm, 4, 0, sm, 4, 4),
            1 => self.item_idx_refs(lo, hi, pm, 12, 0, sm, 4, 4),
            2 => self.item_idx_refs(lo, hi, fm, 8, 4, sm, 4, 4),
            3 => self.item_idx_refs(lo, hi, mm, 8, 4, sm, 4, 4),
            4 => self.item_idx_refs(lo, hi, cm, 32, 16, sm, 4, 4),
            5 => self.code_refs(
                lo,
                hi,
                |io, b, f| {
                    if f == b'c' && b == 0x1A {
                        io + 2
                    } else {
                        K_INVALID_OFFSET
                    }
                },
                |l| self.read_target_index(2, sm, 4, l),
            ),
            6 => self.code_refs(
                lo,
                hi,
                |io, b, f| {
                    if f == b'c' && b == 0x1B {
                        io + 2
                    } else {
                        K_INVALID_OFFSET
                    }
                },
                |l| self.read_target_index(4, sm, 4, l),
            ),
            7 => self.item_idx_refs(lo, hi, pm, 12, 4, tm, 4, 4),
            8 => self.item_idx_refs(lo, hi, fm, 8, 0, tm, 4, 2),
            9 => self.item_idx_refs(lo, hi, fm, 8, 2, tm, 4, 2),
            10 => self.item_idx_refs(lo, hi, mm, 8, 0, tm, 4, 2),
            11 => self.item_idx_refs(lo, hi, cm, 32, 0, tm, 4, 4),
            12 => self.item_idx_refs(lo, hi, cm, 32, 8, tm, 4, 4),
            13 => self.cached_index_refs(lo, hi, 0, &self.type_list_offsets, tm, 4, 2),
            14 => self.code_refs(
                lo,
                hi,
                |io, b, f| {
                    if f == b'c' && matches!(b, 0x1C | 0x1F | 0x20 | 0x22 | 0x23 | 0x24 | 0x25) {
                        io + 2
                    } else {
                        K_INVALID_OFFSET
                    }
                },
                |l| self.read_target_index(2, tm, 4, l),
            ),
            15 => self.code_refs(
                lo,
                hi,
                |io, b, f| {
                    if f == b'c' {
                        if b == 0xFA || b == 0xFB {
                            io + 6
                        } else if b == 0xFF {
                            io + 2
                        } else {
                            K_INVALID_OFFSET
                        }
                    } else {
                        K_INVALID_OFFSET
                    }
                },
                |l| self.read_target_index(2, pm, 12, l),
            ),
            16 => self.item_idx_refs(lo, hi, mm, 8, 2, pm, 12, 2),
            17 => self.code_refs(
                lo,
                hi,
                |io, b, f| {
                    if f == b'c' && (b == 0x52 || b == 0x60) {
                        io + 2
                    } else {
                        K_INVALID_OFFSET
                    }
                },
                |l| self.read_target_index(2, fm, 8, l),
            ),
            18 => self.method_handle_refs(lo, hi, fm, 8, 0, 3),
            19 => self.cached_index_refs(lo, hi, 0, &self.dir_field_ann_offsets, fm, 8, 4),
            20 => self.code_refs(
                lo,
                hi,
                |io, b, f| {
                    if f == b'c' && matches!(b, 0x6E | 0x74 | 0xFA | 0xFB) {
                        io + 2
                    } else {
                        K_INVALID_OFFSET
                    }
                },
                |l| self.read_target_index(2, mm, 8, l),
            ),
            21 => self.method_handle_refs(lo, hi, mm, 8, 4, 8),
            22 => self.cached_index_refs(lo, hi, 0, &self.dir_method_ann_offsets, mm, 8, 4),
            23 => self.cached_index_refs(lo, hi, 0, &self.dir_param_ann_offsets, mm, 8, 4),
            24 => self.code_refs(
                lo,
                hi,
                |io, b, f| {
                    if f == b'c' && (b == 0xFC || b == 0xFD) {
                        io + 2
                    } else {
                        K_INVALID_OFFSET
                    }
                },
                |l| self.read_target_index(2, self.call_site_map, 4, l),
            ),
            25 => self.code_refs(
                lo,
                hi,
                |io, b, f| {
                    if f == b'c' && b == 0xFE {
                        io + 2
                    } else {
                        K_INVALID_OFFSET
                    }
                },
                |l| self.read_target_index(2, self.method_handle_map, 8, l),
            ),
            26 => self.item_refs(lo, hi, pm, 12, 8, |l| self.read_target_offset32(l), false),
            27 => self.item_refs(lo, hi, cm, 32, 12, |l| self.read_target_offset32(l), false),
            28 => self.cached_offset_refs(lo, hi, 4, &self.dir_param_ann_offsets),
            29 => self.cached_offset_refs(lo, hi, 0, &self.ann_set_ref_list_offsets),
            30 => self.cached_offset_refs(lo, hi, 0, &self.dir_item_offsets),
            31 => self.cached_offset_refs(lo, hi, 4, &self.dir_field_ann_offsets),
            32 => self.cached_offset_refs(lo, hi, 4, &self.dir_method_ann_offsets),
            33 => self.item_refs(lo, hi, cm, 32, 24, |l| self.read_target_offset32(l), false),
            34 => self.code_refs(
                lo,
                hi,
                |io, b, f| {
                    if f == b't' && b == 0x28 {
                        io + 1
                    } else {
                        K_INVALID_OFFSET
                    }
                },
                |l| {
                    let d = self.image[l as usize] as i8 as i32;
                    l.wrapping_add(((d - 1) * 2) as u32)
                },
            ),
            35 => self.code_refs(
                lo,
                hi,
                |io, b, f| {
                    if f == b't' && matches!(b, 0x29 | 0x32 | 0x38) {
                        io + 2
                    } else {
                        K_INVALID_OFFSET
                    }
                },
                |l| {
                    let d = i16::from_le_bytes([self.image[l as usize], self.image[l as usize + 1]])
                        as i32;
                    l.wrapping_add(((d - 1) * 2) as u32)
                },
            ),
            36 => self.code_refs(
                lo,
                hi,
                |io, b, f| {
                    if f == b't' && matches!(b, 0x26 | 0x2A | 0x2B | 0x2C) {
                        io + 2
                    } else {
                        K_INVALID_OFFSET
                    }
                },
                |l| {
                    let d = i32::from_le_bytes(
                        self.image[l as usize..l as usize + 4].try_into().unwrap(),
                    ) as i64;
                    let t = l as i64 + (d - 1) * 2;
                    if (0..K_OFFSET_BOUND as i64).contains(&t) {
                        t as u32
                    } else {
                        K_INVALID_OFFSET
                    }
                },
            ),
            37 => self.item_refs(lo, hi, sm, 4, 0, |l| self.read_target_offset32(l), false),
            38 => self.cached_offset_refs(lo, hi, 0, &self.ann_set_offsets),
            39 => self.item_refs(lo, hi, cm, 32, 28, |l| self.read_target_offset32(l), false),
            40 => self.item_refs(lo, hi, cm, 32, 20, |l| self.read_target_offset32(l), false),
            41 => self.item_refs(
                lo,
                hi,
                self.call_site_map,
                4,
                0,
                |l| self.read_target_offset32(l),
                false,
            ),
            _ => Vec::new(),
        }
    }

    fn write_ref(&self, type_tag: usize, loc: u32, target: u32, out: &mut [u8]) -> Result<()> {
        let p = loc as usize;
        let idx_write = |map: MapItem, item_size: u32, width: u8, out: &mut [u8]| {
            let unsafe_idx = target.wrapping_sub(map.offset) / item_size;
            if unsafe_idx >= map.size {
                return;
            }
            if width == 2 {
                if p + 2 <= out.len() {
                    out[p..p + 2].copy_from_slice(&(unsafe_idx as u16).to_le_bytes());
                }
            } else if p + 4 <= out.len() {
                out[p..p + 4].copy_from_slice(&unsafe_idx.to_le_bytes());
            }
        };
        match type_tag {
            0 | 1 | 2 | 3 | 4 | 6 => idx_write(self.string_map, 4, 4, out),
            5 => idx_write(self.string_map, 4, 2, out),
            7 | 11 | 12 => idx_write(self.type_map, 4, 4, out),
            8 | 9 | 10 | 13 | 14 => idx_write(self.type_map, 4, 2, out),
            15 | 16 => idx_write(self.proto_map, 12, 2, out),
            17 | 18 => idx_write(self.field_map, 8, 2, out),
            19 => idx_write(self.field_map, 8, 4, out),
            20 | 21 => idx_write(self.method_map, 8, 2, out),
            22 | 23 => idx_write(self.method_map, 8, 4, out),
            24 => idx_write(self.call_site_map, 4, 2, out),
            25 => idx_write(self.method_handle_map, 8, 2, out),
            34..=36 => {
                let diff = target as i64 - loc as i64;
                let delta = diff / 2 + 1;
                if type_tag == 34 {
                    if (-128..=127).contains(&delta) && p < out.len() {
                        out[p] = delta as i8 as u8;
                    }
                } else if type_tag == 35 {
                    if (-32768..=32767).contains(&delta) && p + 2 <= out.len() {
                        out[p..p + 2].copy_from_slice(&(delta as i16).to_le_bytes());
                    }
                } else if (i32::MIN as i64..=i32::MAX as i64).contains(&delta) && p + 4 <= out.len()
                {
                    out[p..p + 4].copy_from_slice(&(delta as i32).to_le_bytes());
                }
            }
            26..=33 | 37..=41 => {
                if p + 4 <= out.len() {
                    out[p..p + 4].copy_from_slice(&target.to_le_bytes());
                }
            }
            _ => return Err(Error::msg("zucchini: invalid DEX reference type")),
        }
        Ok(())
    }
}
