//! Zucchini Ensemble Patch reader and applier (AOSP external/zucchini format 1.0).
//!
//! Layout: PatchHeader (24B) + element_count (u32 LE) + PatchElement[].
//! Each element carries equivalences (src/dst copies), extra_data (gap filler),
//! raw_deltas (bytewise XOR-free signed diffs) and reference_deltas (executable
//! relocation fixes). The brotli-compressed payload is decoded by the caller
//! before passing to [`apply`].
//!
//! Scope: full support for `kExeTypeNoOp` (raw data) elements, including CRC32
//! verification, equivalences, extra_data and raw_deltas. Executable elements
//! requiring architecture-specific disassembly for reference deltas are rejected
//! explicitly rather than silently producing a corrupted image.

use fs_toolkit_base::crc32::Crc32;
use fs_toolkit_base::error::{Error, Result};

/// Magic "Zucc" (little-endian u32).
const MAGIC: u32 = 0x6363_755A;
const MAJOR_VERSION_1: u16 = 1;
const MAJOR_VERSION_2: u16 = 2;

/// Executable types (4-byte little-endian tags).
const EXE_NOOP: u32 = u32::from_le_bytes(*b"NoOp");
const EXE_PX86: u32 = u32::from_le_bytes(*b"Px86");
const EXE_PX64: u32 = u32::from_le_bytes(*b"Px64");
const EXE_EX86: u32 = u32::from_le_bytes(*b"Ex86");
const EXE_EX64: u32 = u32::from_le_bytes(*b"Ex64");
const EXE_EA32: u32 = u32::from_le_bytes(*b"EA32");
const EXE_EA64: u32 = u32::from_le_bytes(*b"EA64");
const EXE_DEX: u32 = u32::from_le_bytes(*b"DEX ");
const EXE_ZTF: u32 = u32::from_le_bytes(*b"ZTF ");

fn valid_exe_type(t: u32) -> bool {
    matches!(
        t,
        EXE_NOOP
            | EXE_PX86
            | EXE_PX64
            | EXE_EX86
            | EXE_EX64
            | EXE_EA32
            | EXE_EA64
            | EXE_DEX
            | EXE_ZTF
    )
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = Crc32::new();
    c.feed(data);
    c.finalize()
}

struct Reader<'a> {
    d: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    fn new(d: &'a [u8]) -> Self {
        Self { d, p: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .p
            .checked_add(n)
            .ok_or_else(|| Error::msg("zucchini: offset overflow"))?;
        let s = self
            .d
            .get(self.p..end)
            .ok_or_else(|| Error::msg("zucchini: truncated patch"))?;
        self.p = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn varuint(&mut self) -> Result<u32> {
        let mut val = 0u32;
        let mut sh = 0u32;
        loop {
            let b = self.u8()?;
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
    /// Protobuf sint32 zigzag varint.
    fn varint(&mut self) -> Result<i32> {
        let tmp = self.varuint()?;
        Ok(if tmp & 1 != 0 {
            !(tmp >> 1) as i32
        } else {
            (tmp >> 1) as i32
        })
    }
    /// Embedded buffer: 4-byte little-endian length followed by raw bytes.
    fn buffer(&mut self) -> Result<Reader<'a>> {
        let n = self.u32()? as usize;
        Ok(Reader::new(self.take(n)?))
    }
    fn done(&self) -> bool {
        self.p == self.d.len()
    }
}

#[derive(Debug, Clone)]
struct Equivalence {
    src_offset: usize,
    dst_offset: usize,
    length: usize,
}

struct EquivalenceReader<'a> {
    src_skip: Reader<'a>,
    dst_skip: Reader<'a>,
    copy_count: Reader<'a>,
    prev_src: usize,
    prev_dst: usize,
}

impl<'a> EquivalenceReader<'a> {
    fn next(&mut self) -> Result<Option<Equivalence>> {
        if self.src_skip.done() || self.dst_skip.done() || self.copy_count.done() {
            return Ok(None);
        }
        let length = self.copy_count.varuint()? as usize;
        let src_diff = self.src_skip.varint()? as i64;
        let src_offset: usize = (self.prev_src as i64 + src_diff)
            .try_into()
            .map_err(|_| Error::msg("zucchini: negative src offset"))?;
        self.prev_src = src_offset
            .checked_add(length)
            .ok_or_else(|| Error::msg("zucchini: src offset overflow"))?;
        let dst_diff = self.dst_skip.varuint()? as usize;
        let dst_offset = self
            .prev_dst
            .checked_add(dst_diff)
            .ok_or_else(|| Error::msg("zucchini: dst offset overflow"))?;
        self.prev_dst = dst_offset
            .checked_add(length)
            .ok_or_else(|| Error::msg("zucchini: dst offset overflow"))?;
        Ok(Some(Equivalence {
            src_offset,
            dst_offset,
            length,
        }))
    }
}

/// Apply a Zucchini Ensemble Patch to `old`, producing the new image.
///
/// `patch` is the decompressed patch stream (OTA payloads store it brotli-compressed).
/// Verifies magic, major version, old/new CRC32, element bounds and equivalence ordering.
pub fn apply(old: &[u8], patch: &[u8]) -> Result<Vec<u8>> {
    let mut r = Reader::new(patch);
    if r.u32()? != MAGIC {
        return Err(Error::msg("zucchini: invalid patch magic"));
    }
    let major = r.u16()?;
    let _minor = r.u16()?;
    if major != MAJOR_VERSION_1 && major != MAJOR_VERSION_2 {
        return Err(Error::msg(format!(
            "zucchini: unsupported major version {major}"
        )));
    }
    let old_size = r.u32()? as usize;
    let old_crc = r.u32()?;
    let new_size = r.u32()? as usize;
    let new_crc = r.u32()?;
    if old.len() != old_size || crc32(old) != old_crc {
        return Err(Error::msg("zucchini: old image size or CRC32 mismatch"));
    }
    if new_size > 256 * 1024 * 1024 {
        return Err(Error::msg("zucchini: new size exceeds safety limit"));
    }
    let mut out = vec![0u8; new_size];
    let element_count = r.u32()?;
    let mut current_dst = 0usize;

    for _ in 0..element_count {
        let old_offset = r.u32()? as usize;
        let old_length = r.u32()? as usize;
        let new_offset = r.u32()? as usize;
        let new_length = r.u32()? as usize;
        let exe_type = r.u32()?;
        let _version = r.u16()?;
        if !valid_exe_type(exe_type) {
            return Err(Error::msg(format!(
                "zucchini: invalid executable type 0x{exe_type:08X}"
            )));
        }
        if old_length == 0 || new_length == 0 {
            return Err(Error::msg("zucchini: empty patch element"));
        }
        if old_offset
            .checked_add(old_length)
            .is_none_or(|e| e > old_size)
            || new_offset != current_dst
            || new_offset
                .checked_add(new_length)
                .is_none_or(|e| e > new_size)
        {
            return Err(Error::msg(
                "zucchini: element out of bounds or out of order",
            ));
        }
        current_dst = new_offset + new_length;

        let src_skip = r.buffer()?;
        let dst_skip = r.buffer()?;
        let copy_count = r.buffer()?;
        let extra_data = r.buffer()?;
        let mut raw_delta_skip = r.buffer()?;
        let mut raw_delta_diff = r.buffer()?;
        let reference_delta = r.buffer()?;
        let pool_count = r.u32()?;
        let mut seen_tags = Vec::new();
        for _ in 0..pool_count {
            let tag = r.u8()?;
            if tag == 0 || seen_tags.contains(&tag) {
                return Err(Error::msg("zucchini: invalid or duplicate pool_tag"));
            }
            seen_tags.push(tag);
            let _extra_targets = r.buffer()?;
        }

        let mut eq = EquivalenceReader {
            src_skip,
            dst_skip,
            copy_count,
            prev_src: 0,
            prev_dst: 0,
        };
        let mut equivalences = Vec::new();
        let mut total_copy = 0usize;
        let mut prev_dst_end = 0usize;
        while let Some(e) = eq.next()? {
            if e.src_offset
                .checked_add(e.length)
                .is_none_or(|v| v > old_length)
                || e.dst_offset
                    .checked_add(e.length)
                    .is_none_or(|v| v > new_length)
                || prev_dst_end > e.dst_offset
            {
                return Err(Error::msg("zucchini: invalid or out-of-order equivalence"));
            }
            prev_dst_end = e.dst_offset + e.length;
            total_copy += e.length;
            equivalences.push(e);
        }
        let need_extra = new_length
            .checked_sub(total_copy)
            .ok_or_else(|| Error::msg("zucchini: equivalence total exceeds element size"))?;
        if extra_data.d.len() != need_extra {
            return Err(Error::msg("zucchini: incorrect extra_data length"));
        }

        // 1) Equivalences + extra_data
        let old_elem = &old[old_offset..old_offset + old_length];
        let new_elem = &mut out[new_offset..new_offset + new_length];
        let mut dst_pos = 0usize;
        let mut extra_pos = 0usize;
        for e in &equivalences {
            let gap = e.dst_offset - dst_pos;
            new_elem[dst_pos..e.dst_offset]
                .copy_from_slice(&extra_data.d[extra_pos..extra_pos + gap]);
            extra_pos += gap;
            new_elem[e.dst_offset..e.dst_offset + e.length]
                .copy_from_slice(&old_elem[e.src_offset..e.src_offset + e.length]);
            dst_pos = e.dst_offset + e.length;
        }
        new_elem[dst_pos..].copy_from_slice(&extra_data.d[extra_pos..]);

        // 2) Raw deltas (relative to concatenated equivalence copy offsets)
        let mut base_copy = 0usize;
        let mut compensation = 0usize;
        let mut eq_idx = 0usize;
        while !raw_delta_skip.done() {
            let diff_skip = raw_delta_skip.varuint()? as usize;
            let copy_offset = diff_skip
                .checked_add(compensation)
                .ok_or_else(|| Error::msg("zucchini: raw delta offset overflow"))?;
            let diff = raw_delta_diff.u8()? as i8;
            if diff == 0 {
                return Err(Error::msg("zucchini: zero raw delta"));
            }
            while eq_idx < equivalences.len()
                && base_copy + equivalences[eq_idx].length <= copy_offset
            {
                base_copy += equivalences[eq_idx].length;
                eq_idx += 1;
            }
            let e = equivalences
                .get(eq_idx)
                .ok_or_else(|| Error::msg("zucchini: raw delta outside equivalences"))?;
            let pos = e.dst_offset - base_copy + copy_offset;
            if pos >= new_elem.len() {
                return Err(Error::msg("zucchini: raw delta out of bounds"));
            }
            new_elem[pos] = new_elem[pos].wrapping_add(diff as u8);
            compensation = copy_offset + 1;
        }
        if !raw_delta_diff.done() {
            return Err(Error::msg("zucchini: trailing raw delta bytes"));
        }

        // 3) Executable elements require architecture-specific disassembly to apply
        //    reference deltas. Reject explicitly instead of silently skipping them.
        if exe_type != EXE_NOOP {
            return Err(Error::msg(format!(
                "zucchini: executable element (tag {:?}) requires reference-delta disassembly",
                exe_type.to_le_bytes()
            )));
        }
        if !reference_delta.done() {
            return Err(Error::msg(
                "zucchini: unexpected reference deltas for NoOp element",
            ));
        }
    }

    if current_dst != new_size {
        return Err(Error::msg("zucchini: elements do not cover new image"));
    }
    if crc32(&out) != new_crc {
        return Err(Error::msg("zucchini: new image CRC32 mismatch"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn varuint(v: u32) -> Vec<u8> {
        let mut out = Vec::new();
        let mut x = v;
        loop {
            let mut b = (x & 0x7F) as u8;
            x >>= 7;
            if x != 0 {
                b |= 0x80;
            }
            out.push(b);
            if x == 0 {
                return out;
            }
        }
    }
    fn varint(v: i32) -> Vec<u8> {
        let zz = ((v << 1) ^ (v >> 31)) as u32;
        varuint(zz)
    }
    fn buf(data: &[u8]) -> Vec<u8> {
        let mut out = (data.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(data);
        out
    }

    /// Build a minimal NoOp Zucchini patch: one equivalence + one raw delta.
    fn make_patch(old: &[u8], new: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&MAGIC.to_le_bytes());
        p.extend_from_slice(&MAJOR_VERSION_1.to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        p.extend_from_slice(&(old.len() as u32).to_le_bytes());
        p.extend_from_slice(&crc32(old).to_le_bytes());
        p.extend_from_slice(&(new.len() as u32).to_le_bytes());
        p.extend_from_slice(&crc32(new).to_le_bytes());
        p.extend_from_slice(&1u32.to_le_bytes()); // element_count

        p.extend_from_slice(&0u32.to_le_bytes()); // old_offset
        p.extend_from_slice(&(old.len() as u32).to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes()); // new_offset
        p.extend_from_slice(&(new.len() as u32).to_le_bytes());
        p.extend_from_slice(&EXE_NOOP.to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes()); // version

        // equivalence: src_skip=0, dst_skip=0, copy_count=old.len()
        p.extend_from_slice(&buf(&varint(0)));
        p.extend_from_slice(&buf(&varuint(0)));
        p.extend_from_slice(&buf(&varuint(old.len() as u32)));
        // extra_data (empty)
        p.extend_from_slice(&buf(&[]));
        // raw delta: find first differing byte
        let mut deltas = Vec::new();
        let mut diffs = Vec::new();
        let mut comp = 0u32;
        for (i, (&a, &b)) in old.iter().zip(new.iter()).enumerate() {
            let d = b.wrapping_sub(a) as i8;
            if d != 0 {
                deltas.extend_from_slice(&varuint(i as u32 - comp));
                diffs.push(d as u8);
                comp = i as u32 + 1;
            }
        }
        p.extend_from_slice(&buf(&deltas));
        p.extend_from_slice(&buf(&diffs));
        p.extend_from_slice(&buf(&[])); // reference_delta
        p.extend_from_slice(&0u32.to_le_bytes()); // pool_count
        p
    }

    #[test]
    fn noop_equivalence_and_raw_delta() {
        let old = b"AAAABBBBCCCCDDDD";
        let new = b"AAAABBBBXXCCDDDD";
        let patch = make_patch(old, new);
        assert_eq!(apply(old, &patch).unwrap(), new);
        // wrong old image -> CRC error
        assert!(apply(b"ZZZZZZZZZZZZZZZZ", &patch).is_err());
        // corrupted new CRC
        let mut bad = patch.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert!(apply(old, &bad).is_err());
    }

    #[test]
    fn executable_element_explicitly_rejected() {
        let old = b"AAAABBBBCCCCDDDD";
        let new = b"AAAABBBBCCCCDDDD";
        let mut patch = make_patch(old, new);
        // element header starts at 24 (PatchHeader) + 4 (element_count) = 28; exe_type at +16
        patch[28 + 16..28 + 20].copy_from_slice(&EXE_EX64.to_le_bytes());
        let err = apply(old, &patch).unwrap_err();
        assert!(
            err.message()
                .contains("requires reference-delta disassembly")
        );
    }

    #[test]
    fn multi_element_with_extra_data() {
        // Two NoOp elements: element 0 copies old[0..8] + extra gap "XXXX";
        // element 1 copies old[8..16] with a raw delta on byte 8.
        let old = b"AAAABBBBCCCCDDDD".to_vec();
        let mut new = b"AAAABBBBXXXXCCCCDDDD".to_vec();
        new[12] = b'E'; // raw delta at new element 1, copy offset 0
        let mut p = Vec::new();
        p.extend_from_slice(&MAGIC.to_le_bytes());
        p.extend_from_slice(&MAJOR_VERSION_1.to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        p.extend_from_slice(&(old.len() as u32).to_le_bytes());
        p.extend_from_slice(&crc32(&old).to_le_bytes());
        p.extend_from_slice(&(new.len() as u32).to_le_bytes());
        p.extend_from_slice(&crc32(&new).to_le_bytes());
        p.extend_from_slice(&2u32.to_le_bytes());
        // element 0: old[0..8] -> new[0..8], extra_data "XXXX" for [8..12]
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&8u32.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&12u32.to_le_bytes());
        p.extend_from_slice(&EXE_NOOP.to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        p.extend_from_slice(&buf(&varint(0)));
        p.extend_from_slice(&buf(&varuint(0)));
        p.extend_from_slice(&buf(&varuint(8)));
        p.extend_from_slice(&buf(b"XXXX"));
        p.extend_from_slice(&buf(&[]));
        p.extend_from_slice(&buf(&[]));
        p.extend_from_slice(&buf(&[]));
        p.extend_from_slice(&0u32.to_le_bytes());
        // element 1: old[8..16] -> new[12..20], raw delta at copy_offset 0 ('E'-'C'=2)
        p.extend_from_slice(&8u32.to_le_bytes());
        p.extend_from_slice(&8u32.to_le_bytes());
        p.extend_from_slice(&12u32.to_le_bytes());
        p.extend_from_slice(&8u32.to_le_bytes());
        p.extend_from_slice(&EXE_NOOP.to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        p.extend_from_slice(&buf(&varint(0)));
        p.extend_from_slice(&buf(&varuint(0)));
        p.extend_from_slice(&buf(&varuint(8)));
        p.extend_from_slice(&buf(&[]));
        p.extend_from_slice(&buf(&varuint(0)));
        p.extend_from_slice(&buf(&[2u8]));
        p.extend_from_slice(&buf(&[]));
        p.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(apply(&old, &p).unwrap(), new);
    }
}
