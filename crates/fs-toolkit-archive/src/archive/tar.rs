//! Zero-dependency TAR reader (ustar, GNU long names, PAX extended headers).
//!
//! Supports regular files, directories, symlinks, hardlinks and device nodes.
//! Only reads headers and file payloads; callers decide how to extract them.

use std::collections::BTreeMap;

use fs_toolkit_base::{Error, Result};

const BLOCK: usize = 512;

/// TAR entry type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TarKind {
    File,
    Dir,
    Symlink,
    Hardlink,
    Char,
    Block,
    Fifo,
    Other(u8),
}

/// Parsed TAR entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TarEntry {
    pub path: String,
    pub kind: TarKind,
    pub size: u64,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub mtime: i64,
    pub linkname: String,
    /// Byte offset of the payload in the source archive.
    pub data_offset: usize,
}

fn parse_octal(b: &[u8]) -> Result<u64> {
    let s = std::str::from_utf8(b)
        .map_err(|_| Error::msg("TAR numeric field is not UTF-8"))?
        .trim_matches(|c| c == ' ' || c == '\0');
    if s.is_empty() {
        return Ok(0);
    }
    // GNU base-256 encoding: leading byte with high bit set.
    let raw = s.as_bytes();
    if raw[0] & 0x80 != 0 {
        let mut v = (raw[0] & 0x7F) as u64;
        for &x in &raw[1..] {
            v = (v << 8) | x as u64;
        }
        return Ok(v);
    }
    u64::from_str_radix(s, 8).map_err(|_| Error::msg(format!("invalid TAR octal: {s}")))
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&x| x == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

/// Parse all TAR headers. Returns `(entries, total_bytes_consumed)`.
pub fn parse(data: &[u8]) -> Result<(Vec<TarEntry>, usize)> {
    if data.len() < BLOCK {
        return Err(Error::msg("TAR shorter than one 512-byte header block"));
    }
    let mut entries = Vec::new();
    let mut global_pax: BTreeMap<String, String> = BTreeMap::new();
    let mut next_pax: BTreeMap<String, String> = BTreeMap::new();
    let mut long_name: Option<String> = None;
    let mut long_link: Option<String> = None;
    let mut pos = 0usize;

    while pos + BLOCK <= data.len() {
        let blk = &data[pos..pos + BLOCK];
        if blk.iter().all(|&b| b == 0) {
            // Skip all trailing zero blocks (end-of-archive marker).
            while pos + BLOCK <= data.len() && data[pos..pos + BLOCK].iter().all(|&b| b == 0) {
                pos += BLOCK;
            }
            break;
        }
        let checksum = parse_octal(&blk[148..156])?;
        // Sum with checksum field treated as spaces.
        let mut sum = 0u64;
        for (i, &b) in blk.iter().enumerate() {
            sum += if (148..156).contains(&i) {
                b' ' as u64
            } else {
                b as u64
            };
        }
        if sum != checksum {
            return Err(Error::msg(format!(
                "TAR header checksum mismatch at offset {pos}: {sum} != {checksum}"
            )));
        }
        let size = parse_octal(&blk[124..136])?;
        let payload = pos
            .checked_add(BLOCK)
            .and_then(|x| x.checked_add(size as usize))
            .ok_or_else(|| Error::msg("TAR entry size overflow"))?;
        if payload > data.len() {
            return Err(Error::msg("TAR entry truncated"));
        }
        let raw_type = blk[156];
        let name = cstr(&blk[0..100]);
        let prefix = cstr(&blk[345..500]);
        let mut path = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let mut linkname = cstr(&blk[157..257]);
        let mut pax = global_pax.clone();

        match raw_type {
            b'x' => {
                // per-file PAX extended header
                pax.extend(parse_pax(&data[pos + BLOCK..payload])?);
                next_pax = pax;
                pos = align(payload)?;
                continue;
            }
            b'g' => {
                global_pax.extend(parse_pax(&data[pos + BLOCK..payload])?);
                pos = align(payload)?;
                continue;
            }
            b'L' => {
                long_name = Some(cstr(&data[pos + BLOCK..payload]));
                pos = align(payload)?;
                continue;
            }
            b'K' => {
                long_link = Some(cstr(&data[pos + BLOCK..payload]));
                pos = align(payload)?;
                continue;
            }
            _ => {}
        }

        if let Some(n) = long_name.take() {
            path = n;
        }
        if let Some(l) = long_link.take() {
            linkname = l;
        }
        let size = match pax.get("size") {
            Some(s) => s
                .parse::<u64>()
                .map_err(|_| Error::msg("invalid PAX size"))?,
            None => size,
        };
        if let Some(p) = pax.get("path") {
            path = p.clone();
        }
        if let Some(l) = pax.get("linkpath") {
            linkname = l.clone();
        }
        let kind = match raw_type {
            b'0' | 0 => TarKind::File,
            b'5' => TarKind::Dir,
            b'2' => TarKind::Symlink,
            b'1' => TarKind::Hardlink,
            b'3' => TarKind::Char,
            b'4' => TarKind::Block,
            b'6' => TarKind::Fifo,
            other => TarKind::Other(other),
        };
        entries.push(TarEntry {
            path,
            kind,
            size,
            mode: parse_octal(&blk[100..108])? as u16,
            uid: parse_octal(&blk[108..116])? as u32,
            gid: parse_octal(&blk[116..124])? as u32,
            mtime: parse_octal(&blk[136..148])? as i64,
            linkname,
            data_offset: pos + BLOCK,
        });
        next_pax.clear();
        pos = align(payload)?;
    }
    let _ = next_pax;
    Ok((entries, pos))
}

fn align(pos: usize) -> Result<usize> {
    let rem = pos % BLOCK;
    if rem == 0 {
        Ok(pos)
    } else {
        pos.checked_add(BLOCK - rem)
            .ok_or_else(|| Error::msg("TAR offset overflow"))
    }
}

/// Parse PAX extended header records: `"<len> <key>=<value>\n"`.
fn parse_pax(data: &[u8]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    let mut i = 0usize;
    while i < data.len() {
        let sp = data[i..]
            .iter()
            .position(|&b| b == b' ')
            .ok_or_else(|| Error::msg("PAX record missing length"))?;
        let len: usize = std::str::from_utf8(&data[i..i + sp])
            .map_err(|_| Error::msg("PAX length not UTF-8"))?
            .parse()
            .map_err(|_| Error::msg("PAX invalid length"))?;
        let rec_start = i + sp + 1;
        let rec_end = i + len;
        if len == 0 || rec_end > data.len() || rec_end <= rec_start {
            return Err(Error::msg("PAX record length out of bounds"));
        }
        let rec = std::str::from_utf8(&data[rec_start..rec_end])
            .map_err(|_| Error::msg("PAX record not UTF-8"))?;
        let rec = rec.trim_end_matches('\n');
        if let Some(eq) = rec.find('=') {
            map.insert(rec[..eq].to_string(), rec[eq + 1..].to_string());
        }
        i = rec_end;
    }
    Ok(map)
}

/// Return the payload bytes of a parsed TAR entry.
pub fn entry_data<'a>(archive: &'a [u8], entry: &TarEntry) -> Result<&'a [u8]> {
    let end = entry
        .data_offset
        .checked_add(entry.size as usize)
        .ok_or_else(|| Error::msg("TAR payload overflow"))?;
    if end > archive.len() {
        return Err(Error::msg("TAR payload truncated"));
    }
    Ok(&archive[entry.data_offset..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cksum(h: &mut [u8; 512]) {
        h[148..156].fill(b' ');
        let s: u64 = h.iter().map(|&b| b as u64).sum();
        let oct = format!("{s:06o}\0 ");
        h[148..148 + oct.len()].copy_from_slice(oct.as_bytes());
    }

    fn make_tar(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, data) in files {
            let mut h = [0u8; 512];
            let nb = name.as_bytes();
            h[..nb.len()].copy_from_slice(nb);
            h[100..108].copy_from_slice(b"0000644\0");
            h[108..116].copy_from_slice(b"0000000\0");
            h[116..124].copy_from_slice(b"0000000\0");
            h[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
            h[136..148].copy_from_slice(b"00000000000\0");
            h[156] = b'0';
            h[257..263].copy_from_slice(b"ustar\0");
            h[263..265].copy_from_slice(b"00");
            cksum(&mut h);
            out.extend_from_slice(&h);
            out.extend_from_slice(data);
            let pad = (512 - data.len() % 512) % 512;
            out.extend(std::iter::repeat_n(0u8, pad));
        }
        out.extend_from_slice(&[0u8; 1024]);
        out
    }

    #[test]
    fn parse_ustar_archive() {
        let tar = make_tar(&[("a.txt", b"hello"), ("dir/b.bin", &[1, 2, 3, 4])]);
        let (entries, consumed) = parse(&tar).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].path, "a.txt");
        assert_eq!(entry_data(&tar, &entries[0]).unwrap(), b"hello");
        assert_eq!(entries[1].path, "dir/b.bin");
        assert_eq!(entry_data(&tar, &entries[1]).unwrap(), &[1, 2, 3, 4]);
        assert_eq!(consumed, tar.len());
    }

    #[test]
    fn bad_checksum_rejected() {
        let mut tar = make_tar(&[("a", b"x")]);
        tar[10] ^= 0xFF;
        assert!(parse(&tar).is_err());
    }

    #[test]
    fn pax_records() {
        let rec = b"23 path=very/long/path\n";
        let map = parse_pax(rec).unwrap();
        assert_eq!(map.get("path").map(|s| s.as_str()), Some("very/long/path"));
    }
}
