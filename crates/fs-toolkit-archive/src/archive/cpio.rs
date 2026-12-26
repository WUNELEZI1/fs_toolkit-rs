//! Pure Rust cpio newc / crc (070701 / 070702) reader and writer, zero external dependencies.
//!
//! Used for parsing and rewriting Android boot/recovery ramdisk. newc is the de facto standard for boot ramdisk.
//! Each entry: 110-byte ASCII hex header + NUL-terminated filename (4-byte aligned) + data (4-byte aligned).
//! Ends with a `TRAILER!!!` entry.
//!
//! ## The "CRC" of 070702 is a checksum, not CRC32
//!
//! cpio(5) and Linux `Documentation/early-userspace/buffer-format.txt` both state clearly:
//! `c_chksum` is the **32-bit unsigned sum** of all data bytes (`u32::wrapping_add` byte by byte);
//! calling it "crc" is a historical misnomer. GNU cpio `src/copyout.c::read_for_checksum` does the same.
//! So we verify by checksum here; using CRC32 would reject every real 070702 archive.
//! Note GNU cpio does not compute/verify this field for symlinks (data is the link target but checksum is 0);
//! this implementation follows the same rule to avoid rejecting valid symlinks as corrupt.

use fs_toolkit_base::error::{Error, Result};

pub const NEWC_MAGIC: &[u8; 6] = b"070701";
pub const CRC_MAGIC: &[u8; 6] = b"070702";
/// Legacy name, kept for compatibility.
pub const CRNC_MAGIC: &[u8; 6] = CRC_MAGIC;

/// Archive format. Determines the magic and checksum fields used when writing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpioFormat {
    Newc,
    Crc,
}

impl CpioFormat {
    pub fn magic(self) -> &'static [u8; 6] {
        match self {
            Self::Newc => NEWC_MAGIC,
            Self::Crc => CRC_MAGIC,
        }
    }
}

/// A cpio entry. Covers all metadata of the newc header, ensuring read->modify->write round-trips lose no information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpioEntry {
    pub name: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub mtime: u32,
    pub data: Vec<u8>,
    pub ino: u32,
    /// Host device number (c_devmajor / c_devminor).
    pub devmajor: u32,
    pub devminor: u32,
    /// Device node reference (c_rdevmajor / c_rdevminor), meaningful only for character/block devices.
    pub rdevmajor: u32,
    pub rdevminor: u32,
    /// Whether this entry is 070702 (with checksum verification) in the archive.
    pub crc_format: bool,
}

impl CpioEntry {
    /// Construct a regular-file entry (mode 0644).
    pub fn file(name: impl Into<String>, data: Vec<u8>) -> Self {
        Self {
            name: name.into(),
            mode: 0o100644,
            uid: 0,
            gid: 0,
            nlink: 1,
            mtime: 0,
            data,
            ino: 0,
            devmajor: 0,
            devminor: 0,
            rdevmajor: 0,
            rdevminor: 0,
            crc_format: false,
        }
    }

    /// Construct a directory entry.
    pub fn dir(name: impl Into<String>) -> Self {
        Self {
            mode: 0o040755,
            nlink: 2,
            ..Self::file(name, Vec::new())
        }
    }

    /// Construct a symlink entry (data is the link target, without NUL).
    pub fn symlink(name: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            mode: 0o120777,
            data: target.into().into_bytes(),
            ..Self::file(name, Vec::new())
        }
    }

    /// Construct a hardlink entry: shares `(devmajor, devminor, ino)` with `target`, carries no data itself.
    pub fn hardlink(name: impl Into<String>, target: &CpioEntry) -> Self {
        Self {
            nlink: 2,
            ino: target.ino,
            devmajor: target.devmajor,
            devminor: target.devminor,
            crc_format: target.crc_format,
            ..Self::file(name, Vec::new())
        }
    }

    pub fn is_dir(&self) -> bool {
        self.mode & 0xF000 == 0x4000
    }

    pub fn is_symlink(&self) -> bool {
        self.mode & 0xF000 == 0xA000
    }
}

/// cpio "checksum": the 32-bit unsigned sum of all data bytes (not CRC32).
pub fn sum32(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    for &b in data {
        sum = sum.wrapping_add(b as u32);
    }
    sum
}

/// An on-disk entry (including the unfilled hardlink marker).
#[derive(Debug)]
struct RawEntry {
    entry: CpioEntry,
}

/// Parse a newc / crc cpio archive and return all entries (excluding TRAILER).
///
/// - 070702 entries: verify the checksum; return an error on mismatch (no longer silently accepting corrupt data).
/// - symlinks: skip verification per GNU cpio rules.
/// - hardlinks: backfill data by `(devmajor, devminor, ino)`.
pub fn parse(buf: &[u8]) -> Result<Vec<CpioEntry>> {
    let mut raw = Vec::new();
    let mut pos = 0usize;

    loop {
        if pos + 110 > buf.len() {
            return Err(Error::msg(format!(
                "cpio: header truncated @{} ({} bytes remaining)",
                pos,
                buf.len().saturating_sub(pos)
            )));
        }

        let magic = &buf[pos..pos + 6];
        let crc_format = if magic == NEWC_MAGIC {
            false
        } else if magic == CRC_MAGIC {
            true
        } else {
            // allow trailing all-zero padding.
            if buf[pos..].iter().all(|&b| b == 0) {
                break;
            }
            return Err(Error::msg(format!(
                "cpio: bad magic @{}: {:02X?}",
                pos, magic
            )));
        };

        // header fields: c_ino@6 c_mode@14 c_uid@22 c_gid@30 c_nlink@38 c_mtime@46
        //         c_filesize@54 c_devmajor@62 c_devminor@70 c_rdevmajor@78 c_rdevminor@86
        //         c_namesize@94 c_check@102 -- each 8 hex ASCII digits.
        let hx = |off: usize| -> Result<u32> {
            let s = &buf[pos + off..pos + off + 8];
            let text =
                std::str::from_utf8(s).map_err(|_| Error::msg("cpio: header field not ASCII"))?;
            u32::from_str_radix(text, 16).map_err(|_| Error::msg("cpio: header field invalid hex"))
        };

        let ino = hx(6)?;
        let mode = hx(14)?;
        let uid = hx(22)?;
        let gid = hx(30)?;
        let nlink = hx(38)?;
        let mtime = hx(46)?;
        let filesize = hx(54)? as usize;
        let devmajor = hx(62)?;
        let devminor = hx(70)?;
        let rdevmajor = hx(78)?;
        let rdevminor = hx(86)?;
        let namesize = hx(94)? as usize;
        let check = hx(102)?;

        if namesize == 0 || namesize > 4096 {
            return Err(Error::msg(format!(
                "cpio: abnormal namesize {namesize} @{}",
                pos
            )));
        }
        let name_start = pos + 110;
        let name_end = name_start
            .checked_add(namesize)
            .ok_or_else(|| Error::msg("cpio: name length overflow"))?;
        if name_end > buf.len() {
            return Err(Error::msg("cpio: filename out of bounds"));
        }
        if buf[name_end - 1] != 0 {
            return Err(Error::msg(format!(
                "cpio: filename not NUL-terminated @{}",
                name_start
            )));
        }
        // the NUL in namesize should appear only at the end; an early NUL means a corrupt header.
        let name_bytes = &buf[name_start..name_end - 1];
        if name_bytes.contains(&0) {
            return Err(Error::msg(format!(
                "cpio: filename contains embedded NUL @{}",
                name_start
            )));
        }
        let name = String::from_utf8_lossy(name_bytes).into_owned();

        // the data area starts after the name field is 4-byte aligned.
        let data_start = align4(name_end);
        let data_end = data_start
            .checked_add(filesize)
            .ok_or_else(|| Error::msg("cpio: data length overflow"))?;
        let next = align4(data_end);

        if name == "TRAILER!!!" {
            // the archive end marker must not carry data (buffer-format.txt requires this).
            if filesize != 0 {
                return Err(Error::msg(format!(
                    "cpio: TRAILER carries data of {filesize} bytes"
                )));
            }
            break;
        }
        if data_end > buf.len() {
            return Err(Error::msg(format!(
                "cpio: data out of bounds ({} > {})",
                data_end,
                buf.len()
            )));
        }
        let data = buf[data_start..data_end].to_vec();

        let entry = CpioEntry {
            name,
            mode,
            uid,
            gid,
            nlink,
            mtime,
            data,
            ino,
            devmajor,
            devminor,
            rdevmajor,
            rdevminor,
            crc_format,
        };

        // 070702 verification: GNU cpio does not compute checksum for symlinks, uses byte-wise sum for others.
        if crc_format && !entry.is_symlink() {
            let actual = sum32(&entry.data);
            if actual != check {
                return Err(Error::msg(format!(
                    "cpio: {} checksum mismatch (actual 0x{actual:08X}, expected 0x{check:08X})",
                    entry.name
                )));
            }
        }

        raw.push(RawEntry { entry });
        pos = next;
    }

    // hardlink backfill: index the first entry with data by (devmajor, devminor, ino).
    // two passes, to support archives where the data entry appears after the link entry.
    let mut sources: std::collections::HashMap<(u32, u32, u32), Vec<u8>> =
        std::collections::HashMap::new();
    for r in &raw {
        if !r.entry.data.is_empty() {
            let key = (r.entry.devmajor, r.entry.devminor, r.entry.ino);
            sources.entry(key).or_insert_with(|| r.entry.data.clone());
        }
    }
    for r in &mut raw {
        if r.entry.data.is_empty()
            && r.entry.nlink > 1
            && !r.entry.is_dir()
            && !r.entry.is_symlink()
        {
            let key = (r.entry.devmajor, r.entry.devminor, r.entry.ino);
            if let Some(data) = sources.get(&key) {
                r.entry.data = data.clone();
            }
        }
    }
    Ok(raw.into_iter().map(|r| r.entry).collect())
}

/// Packing options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildOptions {
    pub format: CpioFormat,
    /// Number of trailing alignment bytes, 0 means no padding. Boot ramdisk often uses 512.
    pub block_pad: usize,
}

impl Default for BuildOptions {
    fn default() -> Self {
        Self {
            format: CpioFormat::Newc,
            block_pad: 512,
        }
    }
}

/// Pack an entry list into a newc cpio archive (including TRAILER!!! and padding to 512 bytes).
pub fn build(entries: &[CpioEntry]) -> Result<Vec<u8>> {
    build_with(entries, BuildOptions::default())
}

/// Pack with options; for `CpioFormat::Crc`, write 070702 and fill in the correct checksum.
pub fn build_with(entries: &[CpioEntry], opts: BuildOptions) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut ino = 1u32;
    for e in entries {
        write_entry(&mut out, e, ino, opts.format);
        ino = ino.wrapping_add(1);
    }
    // TRAILER: name=TRAILER!!!, rest 0; GNU cpio requires nlink=1 for crc format.
    write_entry(
        &mut out,
        &CpioEntry {
            name: "TRAILER!!!".into(),
            mode: 0,
            uid: 0,
            gid: 0,
            nlink: 1,
            mtime: 0,
            data: Vec::new(),
            ino: 0,
            devmajor: 0,
            devminor: 0,
            rdevmajor: 0,
            rdevminor: 0,
            crc_format: opts.format == CpioFormat::Crc,
        },
        0,
        opts.format,
    );
    if opts.block_pad > 0 {
        let pad = (opts.block_pad - (out.len() % opts.block_pad)) % opts.block_pad;
        out.resize(out.len() + pad, 0);
    }
    Ok(out)
}

/// Pack into a 070702 (with checksum) archive.
pub fn build_crc(entries: &[CpioEntry]) -> Result<Vec<u8>> {
    build_with(
        entries,
        BuildOptions {
            format: CpioFormat::Crc,
            ..BuildOptions::default()
        },
    )
}

fn write_entry(out: &mut Vec<u8>, e: &CpioEntry, ino: u32, format: CpioFormat) {
    let name_bytes = e.name.as_bytes();
    let namesize = name_bytes.len() + 1; // includes trailing NUL
    let check = if format == CpioFormat::Crc && !e.is_symlink() {
        sum32(&e.data)
    } else {
        0
    };
    let mut header = Vec::with_capacity(110);
    header.extend_from_slice(format.magic());
    push_hex(&mut header, ino);
    push_hex(&mut header, e.mode);
    push_hex(&mut header, e.uid);
    push_hex(&mut header, e.gid);
    push_hex(&mut header, e.nlink);
    push_hex(&mut header, e.mtime);
    push_hex(&mut header, e.data.len() as u32);
    push_hex(&mut header, e.devmajor);
    push_hex(&mut header, e.devminor);
    push_hex(&mut header, e.rdevmajor);
    push_hex(&mut header, e.rdevminor);
    push_hex(&mut header, namesize as u32);
    push_hex(&mut header, check);
    debug_assert_eq!(header.len(), 110);

    out.extend_from_slice(&header);
    out.extend_from_slice(name_bytes);
    out.push(0);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out.extend_from_slice(&e.data);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn push_hex(out: &mut Vec<u8>, v: u32) {
    let s = format!("{v:08X}");
    out.extend_from_slice(s.as_bytes());
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Manually construct a newc/crc entry (for precise control of checksum and abnormal fields).
    fn raw_entry(magic: &[u8; 6], name: &str, data: &[u8], check: u32) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(magic);
        // ino mode uid gid nlink mtime filesize devmaj devmin rdevmaj rdevmin namesize check
        for x in [
            1u32,
            0x81A4,
            0,
            0,
            1,
            0,
            data.len() as u32,
            0,
            0,
            0,
            0,
            name.len() as u32 + 1,
            check,
        ] {
            v.extend_from_slice(format!("{x:08X}").as_bytes());
        }
        v.extend_from_slice(name.as_bytes());
        v.push(0);
        while v.len() % 4 != 0 {
            v.push(0);
        }
        v.extend_from_slice(data);
        while v.len() % 4 != 0 {
            v.push(0);
        }
        v
    }

    fn trailer() -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(NEWC_MAGIC);
        for x in [0u32, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 11, 0] {
            v.extend_from_slice(format!("{x:08X}").as_bytes());
        }
        v.extend_from_slice(b"TRAILER!!!\0");
        while v.len() % 4 != 0 {
            v.push(0);
        }
        v
    }

    fn sum_hex(data: &[u8]) -> u32 {
        sum32(data)
    }

    #[test]
    fn parse_sample_newc() {
        let mut raw = raw_entry(NEWC_MAGIC, "a.txt", b"hi", 0);
        raw.extend_from_slice(&trailer());
        let entries = parse(&raw).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "a.txt");
        assert_eq!(entries[0].data, b"hi");
        assert_eq!(entries[0].mode, 0x81A4);
        assert!(!entries[0].crc_format);
    }

    #[test]
    fn build_then_parse_roundtrip() {
        let entries = vec![
            CpioEntry::dir("system"),
            CpioEntry::file("system/build.prop", b"ro.build=1\n".to_vec()),
            CpioEntry::file("init", vec![0xAB; 5000]),
        ];
        let raw = build(&entries).unwrap();
        assert_eq!(raw.len() % 512, 0);
        let got = parse(&raw).unwrap();
        assert_eq!(got.len(), entries.len());
        for (a, b) in entries.iter().zip(got.iter()) {
            assert_eq!(a.name, b.name);
            assert_eq!(a.data, b.data);
            assert_eq!(a.mode, b.mode);
        }
    }

    #[test]
    fn reject_bad_magic() {
        let mut raw = vec![0u8; 120];
        raw[..6].copy_from_slice(b"BADMAG");
        assert!(parse(&raw).is_err());
    }

    #[test]
    fn crc_format_accepts_correct_sum() {
        let mut raw = raw_entry(CRC_MAGIC, "payload", b"hello", sum_hex(b"hello"));
        raw.extend_from_slice(&trailer());
        let entries = parse(&raw).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].data, b"hello");
        assert!(entries[0].crc_format);
    }

    #[test]
    fn crc_format_rejects_corrupted_data() {
        // check computed over "hello" but data changed to "hellx" -- must error, not silently return.
        let mut raw = raw_entry(CRC_MAGIC, "payload", b"hellx", sum_hex(b"hello"));
        raw.extend_from_slice(&trailer());
        let err = parse(&raw).unwrap_err().to_string();
        assert!(err.contains("checksum mismatch"), "error message: {err}");
        assert!(
            err.contains("payload"),
            "error message should contain entry name: {err}"
        );
    }

    #[test]
    fn crc_format_symlink_zero_check_is_valid() {
        // GNU cpio writer does not compute checksum for symlinks (writes 0), reader skips verification.
        let mut e = CpioEntry::symlink("sh", "/bin/sh");
        e.nlink = 1;
        let raw = build_with(
            &[e],
            BuildOptions {
                format: CpioFormat::Crc,
                block_pad: 0,
            },
        )
        .unwrap();
        let got = parse(&raw).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].data, b"/bin/sh");
        assert!(got[0].is_symlink());
    }

    #[test]
    fn build_crc_roundtrip() {
        let entries = vec![
            CpioEntry::file("a", vec![0xFF, 0x01, 0x02]),
            CpioEntry::file("b", b"x".repeat(300)),
        ];
        let raw = build_crc(&entries).unwrap();
        assert_eq!(&raw[..6], CRC_MAGIC);
        let got = parse(&raw).unwrap();
        assert_eq!(got.len(), entries.len());
        for (a, b) in entries.iter().zip(got.iter()) {
            assert_eq!(a.data, b.data);
            assert!(b.crc_format);
        }
    }

    #[test]
    fn hardlink_data_is_backfilled() {
        // GNU cpio: only the last hardlink entry carries data, others have filesize=0.
        let mut first = raw_entry(NEWC_MAGIC, "a", b"", 0);
        // change first's ino/nlink to 7/2 (raw_entry defaults to ino=1 nlink=1).
        first[6..14].copy_from_slice(b"00000007");
        first[38..46].copy_from_slice(b"00000002");
        let mut second = raw_entry(NEWC_MAGIC, "b", b"content", 0);
        second[6..14].copy_from_slice(b"00000007");
        second[38..46].copy_from_slice(b"00000002");
        let mut raw = first;
        raw.extend_from_slice(&second);
        raw.extend_from_slice(&trailer());

        let got = parse(&raw).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(
            got[0].data, b"content",
            "hardlink should be backfilled with data"
        );
        assert_eq!(got[1].data, b"content");
    }

    #[test]
    fn device_numbers_roundtrip() {
        let mut e = CpioEntry::file("dev/null", Vec::new());
        e.mode = 0o020666;
        e.rdevmajor = 1;
        e.rdevminor = 3;
        e.devmajor = 8;
        e.devminor = 2;
        let raw = build(&[e.clone()]).unwrap();
        let got = parse(&raw).unwrap();
        assert_eq!(got[0].rdevmajor, 1);
        assert_eq!(got[0].rdevminor, 3);
        assert_eq!(got[0].devmajor, 8);
        assert_eq!(got[0].devminor, 2);
    }

    #[test]
    fn reject_name_without_nul() {
        let mut raw = raw_entry(NEWC_MAGIC, "abc", b"x", 0);
        // the NUL of the name area "abc\0" is at byte offset 14 (110+3).
        raw[113] = b'Z';
        raw.extend_from_slice(&trailer());
        assert!(parse(&raw).is_err());
    }

    #[test]
    fn reject_trailer_with_data() {
        let mut t = trailer();
        // TRAILER's filesize field @54 (relative to the entry start).
        t[54..62].copy_from_slice(b"00000001");
        let mut raw = raw_entry(NEWC_MAGIC, "a", b"x", 0);
        raw.extend_from_slice(&t);
        assert!(parse(&raw).is_err());
    }
}
