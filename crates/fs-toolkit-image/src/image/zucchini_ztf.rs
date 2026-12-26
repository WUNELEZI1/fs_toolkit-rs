//! Zucchini reference correction for Zucchini Text Format (`ZTF `).
//!
//! Mirrors `DisassemblerZtf` and `ZtfTranslator` from Chromium's Zucchini.

use fs_toolkit_base::error::{Error, Result};

use super::zucchini_exe::RefDisasm;

const K_INVALID_OFFSET: u32 = 0xFFFF_FFFE;
const K_MAX_DIM_VALUE: usize = 1000;

const POOL_DELIMS: [(u8, u8); 4] = [(b'<', b'>'), (b'{', b'}'), (b'[', b']'), (b'(', b')')];

fn build_groups() -> Vec<(usize, u8)> {
    let mut g = Vec::with_capacity(24);
    for pool in 0u8..4 {
        for idx in 0u8..6 {
            g.push(((pool as usize) * 6 + idx as usize, pool));
        }
    }
    g
}

#[derive(Debug, Clone)]
struct ZtfTranslator {
    line_starts: Vec<u32>,
    size: u32,
}

impl ZtfTranslator {
    fn init(image: &[u8]) -> Result<Self> {
        let mut line_starts = vec![0u32];
        for (i, &b) in image.iter().enumerate() {
            if b == b'\n' {
                if line_starts.len() >= K_MAX_DIM_VALUE {
                    return Err(Error::msg("zucchini: too many ZTF lines"));
                }
                line_starts.push((i + 1) as u32);
                let last = line_starts[line_starts.len() - 1];
                let prev = line_starts[line_starts.len() - 2];
                if last - prev >= K_MAX_DIM_VALUE as u32 {
                    return Err(Error::msg("zucchini: ZTF line too long"));
                }
            }
        }
        Ok(Self {
            line_starts,
            size: image.len() as u32,
        })
    }

    fn num_lines(&self) -> i32 {
        self.line_starts.len() as i32 - 1
    }

    fn line_length(&self, line: i32) -> i32 {
        (self.line_starts[line as usize] - self.line_starts[line as usize - 1]) as i32
    }

    fn is_valid_lc(&self, line: i32, col: i32) -> bool {
        line >= 1 && col >= 1 && line <= self.num_lines() && col <= self.line_length(line)
    }

    fn line_col_to_offset(&self, line: i32, col: i32) -> u32 {
        if !self.is_valid_lc(line, col) {
            return K_INVALID_OFFSET;
        }
        self.line_starts[(line - 1) as usize] + col as u32 - 1
    }

    fn offset_to_line_col(&self, offset: u32) -> Option<(i32, i32)> {
        if offset >= self.line_starts.last().copied().unwrap_or(0) || offset >= self.size {
            return None;
        }
        let pos = self.line_starts.partition_point(|&s| s <= offset);
        let line_idx = pos - 1;
        let line = line_idx as i32 + 1;
        let col = (offset - self.line_starts[line_idx]) as i32 + 1;
        Some((line, col))
    }
}

#[derive(Debug, Clone)]
pub struct ZtfDisasm {
    image: Vec<u8>,
    translator: ZtfTranslator,
    groups: Vec<(usize, u8)>,
}

fn type_config(type_tag: usize) -> (u8, u8, u8, bool, usize) {
    let pool = type_tag / 6;
    let sub = type_tag % 6;
    let (digits, is_rel) = if sub < 3 {
        ((sub + 1) as u8, false)
    } else {
        ((sub - 2) as u8, true)
    };
    let (open, close) = POOL_DELIMS[pool];
    let width = if is_rel {
        digits as usize * 2 + 5
    } else {
        digits as usize * 2 + 3
    };
    (open, close, digits, is_rel, width)
}

fn match_digits(image: &[u8], pos: usize, digits: usize, sign: i32) -> Option<i32> {
    let mut val = 0i32;
    for i in 0..digits {
        let ch = *image.get(pos + i)?;
        if ch.is_ascii_digit() {
            val = val * 10 + (ch - b'0') as i32;
        } else {
            return None;
        }
    }
    if val == 0 && sign < 0 {
        return None;
    }
    Some(sign * val)
}

impl ZtfDisasm {
    pub fn parse(orig: &[u8], _exe_type: u32) -> Result<Self> {
        if orig.len() < 9 || &orig[..4] != b"ZTxt" {
            return Err(Error::msg("zucchini: invalid ZTF header"));
        }
        let footer = b"txTZ\n";
        let mut found = None;
        for i in 0..=(orig.len() - 5) {
            if &orig[i..i + 5] == footer {
                found = Some(i);
                break;
            }
        }
        let end = found.ok_or_else(|| Error::msg("zucchini: missing ZTF footer"))? + 5;
        let image = orig[..end].to_vec();
        let translator = ZtfTranslator::init(&image)?;
        Ok(Self {
            image,
            translator,
            groups: build_groups(),
        })
    }

    fn read_refs_kind(&self, type_tag: usize, lo: u32, hi: u32) -> Vec<(u32, u32)> {
        let (open, close, digits, is_rel, width) = type_config(type_tag);
        let mut out = Vec::new();
        let mut p = lo as usize;
        let hi = hi as usize;
        let d = digits as usize;
        while p < hi {
            if p + width > hi {
                break;
            }
            let b = &self.image[p..p + width];
            if b[0] != open || b[width - 1] != close {
                p += 1;
                continue;
            }
            if !is_rel {
                if b[1 + d] != b',' {
                    p += 1;
                    continue;
                }
                let (Some(line), Some(col)) =
                    (match_digits(b, 1, d, 1), match_digits(b, 2 + d, d, 1))
                else {
                    p += 1;
                    continue;
                };
                let target = self.translator.line_col_to_offset(line, col);
                if target != K_INVALID_OFFSET {
                    out.push((p as u32, target));
                    p += width;
                    continue;
                }
            } else {
                if b[2 + d] != b',' {
                    p += 1;
                    continue;
                }
                let lsign = match b[1] {
                    b'+' => 1,
                    b'-' => -1,
                    _ => {
                        p += 1;
                        continue;
                    }
                };
                let csign = match b[3 + d] {
                    b'+' => 1,
                    b'-' => -1,
                    _ => {
                        p += 1;
                        continue;
                    }
                };
                let (Some(line_d), Some(col_d)) = (
                    match_digits(b, 2, d, lsign),
                    match_digits(b, 4 + d, d, csign),
                ) else {
                    p += 1;
                    continue;
                };
                let target =
                    if let Some((lc_line, lc_col)) = self.translator.offset_to_line_col(p as u32) {
                        self.translator
                            .line_col_to_offset(lc_line + line_d, lc_col + col_d)
                    } else {
                        K_INVALID_OFFSET
                    };
                if target != K_INVALID_OFFSET {
                    out.push((p as u32, target));
                    p += width;
                    continue;
                }
            }
            p += 1;
        }
        out
    }
}

fn safe_write_data(out: &[u8], lo: usize, hi: usize) -> bool {
    if hi > out.len() {
        return false;
    }
    !out[lo..hi].contains(&b'\n')
}

fn write_number(out: &mut [u8], pos: &mut usize, value: i32, digits: usize) {
    let abs = value.unsigned_abs();
    let s = format!("{:0width$}", abs, width = digits);
    for ch in s.bytes() {
        out[*pos] = ch;
        *pos += 1;
    }
}

impl RefDisasm for ZtfDisasm {
    fn groups(&self) -> &[(usize, u8)] {
        &self.groups
    }

    fn read_refs(&self, type_tag: usize, lo: u32, hi: u32) -> Vec<(u32, u32)> {
        self.read_refs_kind(type_tag, lo, hi)
    }

    fn write_ref(&self, type_tag: usize, loc: u32, target: u32, out: &mut [u8]) -> Result<()> {
        let (open, close, digits, is_rel, width) = type_config(type_tag);
        let d = digits as usize;
        let val_bound = 10i32.pow(digits as u32);
        let p = loc as usize;
        if !is_rel {
            let Some((line, col)) = self.translator.offset_to_line_col(target) else {
                return Ok(());
            };
            if line.abs() >= val_bound || col.abs() >= val_bound {
                return Ok(());
            }
            if !safe_write_data(out, p, p + width) {
                return Ok(());
            }
            let mut pos = p;
            out[pos] = open;
            pos += 1;
            write_number(out, &mut pos, line, d);
            out[pos] = b',';
            pos += 1;
            write_number(out, &mut pos, col, d);
            out[pos] = close;
        } else {
            let Some((lline, lcol)) = self.translator.offset_to_line_col(loc) else {
                return Ok(());
            };
            let Some((tline, tcol)) = self.translator.offset_to_line_col(target) else {
                return Ok(());
            };
            let dline = tline - lline;
            let dcol = tcol - lcol;
            if !self.translator.is_valid_lc(lline + dline, lcol + dcol)
                || dline.abs() >= val_bound
                || dcol.abs() >= val_bound
            {
                return Ok(());
            }
            if !safe_write_data(out, p, p + width) {
                return Ok(());
            }
            let mut pos = p;
            out[pos] = open;
            pos += 1;
            out[pos] = if dline >= 0 { b'+' } else { b'-' };
            pos += 1;
            write_number(out, &mut pos, dline, d);
            out[pos] = b',';
            pos += 1;
            out[pos] = if dcol >= 0 { b'+' } else { b'-' };
            pos += 1;
            write_number(out, &mut pos, dcol, d);
            out[pos] = close;
        }
        Ok(())
    }
}
