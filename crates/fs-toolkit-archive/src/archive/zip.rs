//! ZIP archive parsing (Central Directory), zero third-party dependencies.
//!
//! Goal: locate and read `payload.bin` directly from a real device OTA `.zip`,
//! without the system `unzip`. Reuses in-house DEFLATE and standard CRC32.
//!
//! Supports:
//! - classic EOCD (`PK\x05\x06`) + ZIP64 EOCD locator/record (when fields overflow).
//! - Central Directory File Header (`PK\x01\x02`) parsing: method/sizes/CRC/local offset.
//! - Local File Header (`PK\x03\x04`): data start = header 30 + name_len + extra_len.
//! - method 0=stored, 8=deflate, 12=bzip2, 14=LZMA, 93=zstd, 95=xz; others report a clear error.
//! - CRC32 verification (triggered explicitly via `read_verified`).
//!
//! Parsing loads only the Central Directory (typically tens of KB), not the whole package into memory;
//! individual entries are read on demand from `RandomRead` at an offset.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use fs_toolkit_base::crc32::Crc32;
use fs_toolkit_base::error::{Error, Result};
use fs_toolkit_base::io::RandomRead;

const EOCD_SIG: u32 = 0x0605_4b50; // PK\x05\x06
const CD_SIG: u32 = 0x0201_4b50; // PK\x01\x02
const LFH_SIG: u32 = 0x0403_4b50; // PK\x03\x04
const ZIP64_EOCD_SIG: u32 = 0x0606_4b50; // PK\x06\x06
const ZIP64_LOCATOR_SIG: u32 = 0x0706_4b50; // PK\x06\x07

const EOCD_MIN: usize = 22;
const CD_HEADER_MIN: usize = 46;
const LFH_MIN: usize = 30;
const ZIP64_EOCD_MIN: usize = 56;

/// A ZIP entry (from the Central Directory).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntry {
    pub name: String,
    /// Compression method: 0=stored, 8=deflate, 12=bzip2, 14=LZMA, 93=zstd, 95=xz.
    pub method: u16,
    pub flags: u16,
    pub crc32: u32,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    /// Local File Header offset.
    pub local_offset: u64,
    /// Whether it is a directory (name ends with / or external attrs flag it).
    pub is_dir: bool,
    /// "version made by" field (high byte 3 = Unix).
    pub version_made_by: u16,
    /// External file attributes (high 16 bits are Unix mode when created on Unix).
    pub external_attr: u32,
}

impl ZipEntry {
    /// Whether the entry is a Unix symlink (`S_IFLNK` in the external attributes).
    pub fn is_symlink(&self) -> bool {
        let mode = self.external_attr >> 16;
        mode & 0o170000 == 0o120000
    }

    /// Unix mode bits from external attributes when present.
    pub fn unix_mode(&self) -> Option<u32> {
        if (self.version_made_by >> 8) == 3 || (self.external_attr >> 16) != 0 {
            Some(self.external_attr >> 16)
        } else {
            None
        }
    }
}

/// A parsed ZIP archive. Holds the entry table; borrowing the underlying IO when reading data.
#[derive(Debug, Clone)]
pub struct ZipArchive {
    pub entries: Vec<ZipEntry>,
}

impl ZipArchive {
    /// Parse the Central Directory from `RandomRead`.
    pub fn open(io: &mut dyn RandomRead) -> Result<Self> {
        let size = io.size();
        if size < EOCD_MIN as u64 {
            return Err(Error::msg("ZIP too small, no EOCD"));
        }
        let eocd_off = find_eocd(io)?;
        let eocd = io.read_at(eocd_off, EOCD_MIN as u64)?;

        let disk_no = u16::from_le_bytes([eocd[4], eocd[5]]);
        let cd_disk = u16::from_le_bytes([eocd[6], eocd[7]]);
        let mut entries_total = u16::from_le_bytes([eocd[10], eocd[11]]) as u64;
        let mut cd_size = u32::from_le_bytes(eocd[12..16].try_into().unwrap()) as u64;
        let mut cd_offset = u32::from_le_bytes(eocd[16..20].try_into().unwrap()) as u64;
        let comment_len = u16::from_le_bytes([eocd[20], eocd[21]]) as u64;
        if eocd_off + EOCD_MIN as u64 + comment_len != size {
            // some zips have trailing garbage, tolerate it; but a clearly out-of-range comment length is an error.
            if eocd_off + EOCD_MIN as u64 + comment_len > size {
                return Err(Error::msg("ZIP EOCD comment length out of range"));
            }
        }
        if disk_no != 0 || cd_disk != 0 {
            return Err(Error::msg("multi-disk ZIP not supported"));
        }

        // ZIP64: when a field is a sentinel value, read the real value from the ZIP64 EOCD pointed to by the locator.
        let need_zip64 =
            entries_total == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF;
        if need_zip64 {
            if eocd_off < 20 {
                return Err(Error::msg("ZIP64 EOCD locator missing"));
            }
            let loc = io.read_at(eocd_off - 20, 20)?;
            if u32::from_le_bytes(loc[0..4].try_into().unwrap()) != ZIP64_LOCATOR_SIG {
                return Err(Error::msg("ZIP64 EOCD locator bad magic"));
            }
            let z64_off = u64::from_le_bytes(loc[8..16].try_into().unwrap());
            let z64 = io.read_at(z64_off, ZIP64_EOCD_MIN as u64)?;
            if u32::from_le_bytes(z64[0..4].try_into().unwrap()) != ZIP64_EOCD_SIG {
                return Err(Error::msg("ZIP64 EOCD bad magic"));
            }
            entries_total = u64::from_le_bytes(z64[32..40].try_into().unwrap());
            cd_size = u64::from_le_bytes(z64[40..48].try_into().unwrap());
            cd_offset = u64::from_le_bytes(z64[48..56].try_into().unwrap());
        }

        if cd_offset + cd_size > size {
            return Err(Error::msg("ZIP Central Directory out of range"));
        }
        if entries_total > 2_000_000 {
            return Err(Error::msg("abnormal ZIP entry count, refusing to parse"));
        }

        let cd = io.read_at(cd_offset, cd_size)?;
        let mut entries = Vec::with_capacity(entries_total as usize);
        let mut p = 0usize;
        while p + CD_HEADER_MIN <= cd.len() {
            if u32::from_le_bytes(cd[p..p + 4].try_into().unwrap()) != CD_SIG {
                // signature mismatch before EOCD: abort (some zips have a digital signature record after CD).
                break;
            }
            let method = u16::from_le_bytes([cd[p + 10], cd[p + 11]]);
            let flags = u16::from_le_bytes([cd[p + 8], cd[p + 9]]);
            let crc32 = u32::from_le_bytes(cd[p + 16..p + 20].try_into().unwrap());
            let mut csize = u32::from_le_bytes(cd[p + 20..p + 24].try_into().unwrap()) as u64;
            let mut usize_ = u32::from_le_bytes(cd[p + 24..p + 28].try_into().unwrap()) as u64;
            let name_len = u16::from_le_bytes([cd[p + 28], cd[p + 29]]) as usize;
            let extra_len = u16::from_le_bytes([cd[p + 30], cd[p + 31]]) as usize;
            let comment_len = u16::from_le_bytes([cd[p + 32], cd[p + 33]]) as usize;
            let mut local_off = u32::from_le_bytes(cd[p + 42..p + 46].try_into().unwrap()) as u64;
            let version_made_by = u16::from_le_bytes([cd[p + 4], cd[p + 5]]);
            let external_attr = u32::from_le_bytes(cd[p + 38..p + 42].try_into().unwrap());
            let total = CD_HEADER_MIN + name_len + extra_len + comment_len;
            if p + total > cd.len() {
                return Err(Error::msg("ZIP Central Directory entry truncated"));
            }
            let name_bytes = &cd[p + CD_HEADER_MIN..p + CD_HEADER_MIN + name_len];
            let name = decode_name(name_bytes, flags);
            let is_dir = name.ends_with('/');

            // ZIP64 extra field (0x0001): override sentinel fields in order of appearance.
            let extra = &cd[p + CD_HEADER_MIN + name_len..p + CD_HEADER_MIN + name_len + extra_len];
            if csize == 0xFFFF_FFFF || usize_ == 0xFFFF_FFFF || local_off == 0xFFFF_FFFF {
                let mut ep = 0usize;
                let mut found = false;
                while ep + 4 <= extra.len() {
                    let id = u16::from_le_bytes([extra[ep], extra[ep + 1]]);
                    let sz = u16::from_le_bytes([extra[ep + 2], extra[ep + 3]]) as usize;
                    ep += 4;
                    if ep + sz > extra.len() {
                        break;
                    }
                    if id == 0x0001 {
                        let mut q = ep;
                        if usize_ == 0xFFFF_FFFF && q + 8 <= ep + sz {
                            usize_ = u64::from_le_bytes(extra[q..q + 8].try_into().unwrap());
                            q += 8;
                        }
                        if csize == 0xFFFF_FFFF && q + 8 <= ep + sz {
                            csize = u64::from_le_bytes(extra[q..q + 8].try_into().unwrap());
                            q += 8;
                        }
                        if local_off == 0xFFFF_FFFF && q + 8 <= ep + sz {
                            local_off = u64::from_le_bytes(extra[q..q + 8].try_into().unwrap());
                        }
                        found = true;
                        break;
                    }
                    ep += sz;
                }
                if !found {
                    return Err(Error::msg("ZIP64 entry missing extra field 0x0001"));
                }
            }

            entries.push(ZipEntry {
                name,
                method,
                flags,
                crc32,
                compressed_size: csize,
                uncompressed_size: usize_,
                local_offset: local_off,
                is_dir,
                version_made_by,
                external_attr,
            });
            p += total;
        }
        if entries.is_empty() && entries_total > 0 {
            return Err(Error::msg("ZIP Central Directory parsed no entries"));
        }
        Ok(Self { entries })
    }

    /// Look up an entry by name (exact match).
    pub fn find(&self, name: &str) -> Option<&ZipEntry> {
        self.entries.iter().find(|e| e.name == name)
    }

    /// List all file names.
    pub fn names(&self) -> Vec<&str> {
        self.entries.iter().map(|e| e.name.as_str()).collect()
    }

    /// Read an entry's contents (decompressed), with optional CRC32 verification.
    pub fn read(&self, io: &mut dyn RandomRead, name: &str, verify_crc: bool) -> Result<Vec<u8>> {
        let e = self
            .find(name)
            .ok_or_else(|| Error::msg(format!("ZIP has no entry {name}")))?;
        self.read_entry(io, e, verify_crc)
    }

    /// Read a specified entry.
    pub fn read_entry(
        &self,
        io: &mut dyn RandomRead,
        e: &ZipEntry,
        verify_crc: bool,
    ) -> Result<Vec<u8>> {
        if e.is_dir {
            return Ok(Vec::new());
        }
        let data_off = local_data_offset(io, e)?;
        let csize = usize::try_from(e.compressed_size)
            .map_err(|_| Error::msg("ZIP entry compressed size overflows usize"))?;
        let raw = io.read_at(data_off, e.compressed_size)?;
        if raw.len() != csize {
            return Err(Error::msg(format!(
                "ZIP entry {}: insufficient data read",
                e.name
            )));
        }
        let out = match e.method {
            0 => raw,
            8 => crate::compress::deflate::inflate(&raw)
                .map_err(|err| Error::msg(format!("ZIP entry {} deflate failed: {err}", e.name)))?,
            12 => crate::compress::bzip2::decompress(&raw)
                .map_err(|err| Error::msg(format!("ZIP entry {} bzip2 failed: {err}", e.name)))?,
            14 => zip_lzma_decompress(&raw, e.uncompressed_size as usize)
                .map_err(|err| Error::msg(format!("ZIP entry {} LZMA failed: {err}", e.name)))?,
            93 => crate::compress::zstd::decompress(&raw)
                .map_err(|err| Error::msg(format!("ZIP entry {} zstd failed: {err}", e.name)))?,
            95 => crate::compress::xz::decompress(&raw)
                .map_err(|err| Error::msg(format!("ZIP entry {} xz failed: {err}", e.name)))?,
            m => {
                return Err(Error::msg(format!(
                    "ZIP entry {} compression method {m} not supported",
                    e.name
                )));
            }
        };
        if out.len() as u64 != e.uncompressed_size {
            return Err(Error::msg(format!(
                "ZIP entry {}: uncompressed size {} != central declaration {}",
                e.name,
                out.len(),
                e.uncompressed_size
            )));
        }
        if verify_crc {
            let mut c = Crc32::new();
            c.feed(&out);
            let got = c.finalize();
            if got != e.crc32 {
                return Err(Error::msg(format!(
                    "ZIP entry {}: CRC32 check failed got={got:08X} exp={:08X}",
                    e.name, e.crc32
                )));
            }
        }
        Ok(out)
    }

    /// Open a streaming reader for an entry's decompressed data.
    ///
    /// `Stored` (method 0) and `Deflate` (method 8) are truly streaming (bounded memory);
    /// the remaining supported methods are decoded with a bounded-size check and served from
    /// memory. CRC-32 and declared-size verification run when the reader reaches EOF.
    pub fn open_entry_reader<'a>(
        &self,
        io: &'a mut dyn RandomRead,
        name: &str,
        max_size: Option<u64>,
    ) -> Result<ZipEntryReader<'a>> {
        let e = self
            .find(name)
            .ok_or_else(|| Error::msg(format!("ZIP has no entry {name}")))?;
        self.open_entry_reader_for(io, e, max_size)
    }

    /// Open a streaming reader for a specific entry.
    pub fn open_entry_reader_for<'a>(
        &self,
        io: &'a mut dyn RandomRead,
        e: &ZipEntry,
        max_size: Option<u64>,
    ) -> Result<ZipEntryReader<'a>> {
        if let Some(max) = max_size {
            if e.uncompressed_size > max {
                return Err(Error::msg(format!(
                    "ZIP entry {}: declared uncompressed size {} exceeds max_size {max}",
                    e.name, e.uncompressed_size
                )));
            }
        }
        if e.is_dir {
            return Ok(ZipEntryReader {
                source: ZipEntrySource::Empty,
                crc: None,
                verify_crc: true,
                expected_crc: e.crc32,
                expected_size: 0,
                produced: 0,
                max_size,
                name: e.name.clone(),
                eof_verified: false,
            });
        }
        let data_off = local_data_offset(io, e)?;
        let source = match e.method {
            0 => {
                if e.compressed_size != e.uncompressed_size {
                    return Err(Error::msg(format!(
                        "ZIP entry {}: stored entry sizes differ ({} vs {})",
                        e.name, e.compressed_size, e.uncompressed_size
                    )));
                }
                ZipEntrySource::Stored {
                    io,
                    next_off: data_off,
                    remaining: e.compressed_size,
                }
            }
            8 => {
                let len = e.compressed_size;
                let inflate =
                    crate::compress::deflate::InflateReader::new(len, move |off, want| {
                        io.read_at(data_off + off, want as u64)
                    });
                ZipEntrySource::Inflate(inflate)
            }
            m @ (12 | 14 | 93 | 95) => {
                let raw = read_blob(io, data_off, e.compressed_size, &e.name)?;
                let out =
                    match m {
                        12 => crate::compress::bzip2::decompress(&raw).map_err(|err| {
                            Error::msg(format!("ZIP entry {} bzip2 failed: {err}", e.name))
                        })?,
                        14 => zip_lzma_decompress(&raw, e.uncompressed_size as usize).map_err(
                            |err| Error::msg(format!("ZIP entry {} LZMA failed: {err}", e.name)),
                        )?,
                        93 => crate::compress::zstd::decompress(&raw).map_err(|err| {
                            Error::msg(format!("ZIP entry {} zstd failed: {err}", e.name))
                        })?,
                        95 => crate::compress::xz::decompress(&raw).map_err(|err| {
                            Error::msg(format!("ZIP entry {} xz failed: {err}", e.name))
                        })?,
                        _ => unreachable!(),
                    };
                if out.len() as u64 != e.uncompressed_size {
                    return Err(Error::msg(format!(
                        "ZIP entry {}: uncompressed size {} != central declaration {}",
                        e.name,
                        out.len(),
                        e.uncompressed_size
                    )));
                }
                ZipEntrySource::Buffered { data: out, pos: 0 }
            }
            m => {
                return Err(Error::msg(format!(
                    "ZIP entry {} compression method {m} not supported",
                    e.name
                )));
            }
        };
        Ok(ZipEntryReader {
            source,
            crc: Some(Crc32::new()),
            verify_crc: true,
            expected_crc: e.crc32,
            expected_size: e.uncompressed_size,
            produced: 0,
            max_size,
            name: e.name.clone(),
            eof_verified: false,
        })
    }

    /// Stream one entry's decompressed bytes into `out`, enforcing `max_size`, declared size and
    /// optional CRC-32 verification. Returns the number of bytes written.
    pub fn copy_zip_entry_to(
        &self,
        io: &mut dyn RandomRead,
        e: &ZipEntry,
        out: &mut dyn Write,
        verify_crc: bool,
        max_size: Option<u64>,
    ) -> Result<u64> {
        let mut reader = self.open_entry_reader_for(io, e, max_size)?;
        reader.verify_crc = verify_crc;
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|err| Error::msg(err.to_string()))?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])
                .map_err(|err| Error::msg(format!("ZIP write failed: {err}")))?;
            total += n as u64;
        }
        Ok(total)
    }

    /// Stream an entry (by name) into `out`.
    pub fn copy_entry_to(
        &self,
        io: &mut dyn RandomRead,
        name: &str,
        out: &mut dyn Write,
        verify_crc: bool,
        max_size: Option<u64>,
    ) -> Result<u64> {
        let e = self
            .find(name)
            .ok_or_else(|| Error::msg(format!("ZIP has no entry {name}")))?;
        self.copy_zip_entry_to(io, e, out, verify_crc, max_size)
    }

    /// Validate all entry paths and return their normalized forms (in archive order).
    ///
    /// Rejects absolute paths, `..` traversal, NUL bytes, duplicate paths (after normalization)
    /// and file/directory conflicts.
    pub fn validate_entry_paths(&self) -> Result<Vec<String>> {
        let mut names = Vec::with_capacity(self.entries.len());
        let mut kinds: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
        for e in &self.entries {
            let norm = normalize_zip_entry_path(&e.name)?;
            if kinds.contains_key(&norm) {
                return Err(Error::msg(format!(
                    "ZIP duplicate entry after normalization: '{norm}'"
                )));
            }
            kinds.insert(norm.clone(), e.is_dir);
            names.push(norm);
        }
        for norm in &names {
            let mut end = 0usize;
            while let Some(pos) = norm[end..].find('/') {
                end += pos;
                let prefix = &norm[..end];
                if let Some(&is_dir) = kinds.get(prefix) {
                    if !is_dir {
                        return Err(Error::msg(format!(
                            "ZIP path conflict: '{prefix}' is a file but also used as a directory"
                        )));
                    }
                }
                end += 1;
            }
        }
        Ok(names)
    }

    /// Safely extract the archive into `dest` with path traversal / symlink escape / CRC /
    /// size-limit / duplicate protection. Returns the normalized paths that were extracted.
    pub fn safe_extract(
        &self,
        io: &mut dyn RandomRead,
        dest: &Path,
        opts: &ExtractOptions,
    ) -> Result<Vec<String>> {
        let names = self.validate_entry_paths()?;
        // Declared-size pre-check before creating any file.
        if let Some(max_total) = opts.max_total_size {
            let mut sum = 0u64;
            for e in &self.entries {
                sum = sum
                    .checked_add(e.uncompressed_size)
                    .ok_or_else(|| Error::msg("ZIP total size overflow"))?;
                if sum > max_total {
                    return Err(Error::msg(format!(
                        "ZIP declared total {} exceeds max_total_size {max_total}",
                        sum
                    )));
                }
            }
        }
        if let Some(max_e) = opts.max_entry_size {
            for e in &self.entries {
                if e.uncompressed_size > max_e {
                    return Err(Error::msg(format!(
                        "ZIP entry {} declared size {} exceeds max_entry_size {max_e}",
                        e.name, e.uncompressed_size
                    )));
                }
            }
        }
        fs::create_dir_all(dest)?;
        if let Ok(md) = fs::symlink_metadata(dest) {
            if md.file_type().is_symlink() {
                return Err(Error::msg("ZIP extraction destination is a symlink"));
            }
            if !md.is_dir() {
                return Err(Error::msg("ZIP extraction destination is not a directory"));
            }
        }
        let mut extracted = Vec::new();
        let mut total_written = 0u64;
        for (e, norm) in self.entries.iter().zip(names.iter()) {
            if e.is_dir {
                ensure_dirs_under(dest, norm)?;
                extracted.push(norm.clone());
                continue;
            }
            let parts: Vec<&str> = norm.split('/').collect();
            // Validate parent directories (create them one by one, refusing symlinks).
            let mut cur = dest.to_path_buf();
            for part in &parts[..parts.len() - 1] {
                cur.push(part);
                match fs::symlink_metadata(&cur) {
                    Ok(md) => {
                        if md.file_type().is_symlink() {
                            return Err(Error::msg(format!(
                                "ZIP path escape: parent '{}' is a symlink",
                                cur.display()
                            )));
                        }
                        if !md.is_dir() {
                            return Err(Error::msg(format!(
                                "ZIP path conflict: '{}' is not a directory",
                                cur.display()
                            )));
                        }
                    }
                    Err(_) => fs::create_dir(&cur)?,
                }
            }
            let target: PathBuf = dest.join(parts.iter().collect::<PathBuf>());
            if let Ok(md) = fs::symlink_metadata(&target) {
                if md.file_type().is_symlink() {
                    return Err(Error::msg(format!(
                        "ZIP path escape: target '{}' is a symlink",
                        target.display()
                    )));
                }
                if md.is_dir() {
                    return Err(Error::msg(format!(
                        "ZIP path conflict: target '{}' is a directory",
                        target.display()
                    )));
                }
                if !opts.overwrite {
                    return Err(Error::msg(format!(
                        "ZIP target already exists: '{}'",
                        target.display()
                    )));
                }
            }
            let entry_max = match (opts.max_entry_size, opts.max_total_size) {
                (Some(a), Some(b)) => Some(a.min(b.saturating_sub(total_written))),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b.saturating_sub(total_written)),
                (None, None) => None,
            };
            if e.is_symlink() {
                if !opts.allow_symlinks {
                    return Err(Error::msg(format!(
                        "ZIP symlink entry '{}' rejected (allow_symlinks=false)",
                        e.name
                    )));
                }
                let link_target = {
                    let mut r = self.open_entry_reader_for(io, e, Some(8192))?;
                    r.verify_crc = opts.verify_crc;
                    let mut bytes = Vec::new();
                    r.read_to_end(&mut bytes)
                        .map_err(|err| Error::msg(err.to_string()))?;
                    String::from_utf8(bytes).map_err(|_| {
                        Error::msg(format!("ZIP symlink {}: target is not UTF-8", e.name))
                    })?
                };
                validate_symlink_target(&parts[..parts.len() - 1], &link_target).map_err(
                    |err| Error::msg(format!("ZIP symlink {}: {}", e.name, err.message())),
                )?;
                if target.exists() && opts.overwrite && !target.is_dir() {
                    fs::remove_file(&target)?;
                }
                // 两个平台分支都以块尾表达式收尾（而不是 return 语句），
                // 统一在一处传播错误，避免 cfg(not(unix)) 下后续代码不可达。
                let create_link = || -> fs_toolkit_base::error::Result<()> {
                    #[cfg(unix)]
                    {
                        std::os::unix::fs::symlink(&link_target, &target)?;
                        Ok(())
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = &target;
                        Err(Error::msg(
                            "ZIP symlink extraction is unsupported on this platform",
                        ))
                    }
                };
                create_link()?;
                extracted.push(norm.clone());
                continue;
            }
            // Regular file: stream to file and enforce limits.
            let mut file = if target.exists() && opts.overwrite {
                fs::OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(&target)?
            } else {
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&target)?
            };
            let result: Result<u64> = (|| {
                let mut reader = self.open_entry_reader_for(io, e, entry_max)?;
                reader.verify_crc = opts.verify_crc;
                let mut buf = [0u8; 64 * 1024];
                let mut written = 0u64;
                loop {
                    let n = reader
                        .read(&mut buf)
                        .map_err(|err| Error::msg(err.to_string()))?;
                    if n == 0 {
                        break;
                    }
                    file.write_all(&buf[..n])
                        .map_err(|err| Error::msg(format!("ZIP write failed: {err}")))?;
                    written += n as u64;
                    if let Some(max) = opts.max_entry_size {
                        if written > max {
                            return Err(Error::msg(format!(
                                "ZIP entry {} exceeds max_entry_size {max}",
                                e.name
                            )));
                        }
                    }
                    if let Some(max) = opts.max_total_size {
                        if total_written + written > max {
                            return Err(Error::msg(format!(
                                "ZIP extraction exceeds max_total_size {max}"
                            )));
                        }
                    }
                }
                Ok(written)
            })();
            match result {
                Ok(n) => {
                    total_written += n;
                    extracted.push(norm.clone());
                }
                Err(err) => {
                    drop(file);
                    let _ = fs::remove_file(&target);
                    return Err(err);
                }
            }
        }
        Ok(extracted)
    }
}

/// Options controlling [`ZipArchive::safe_extract`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractOptions {
    pub verify_crc: bool,
    pub max_entry_size: Option<u64>,
    pub max_total_size: Option<u64>,
    /// Allow Unix symlink entries (target must stay inside the extraction root).
    pub allow_symlinks: bool,
    /// Overwrite existing regular files (symlinks/directories are never overwritten).
    pub overwrite: bool,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            verify_crc: true,
            max_entry_size: None,
            max_total_size: None,
            allow_symlinks: false,
            overwrite: false,
        }
    }
}

enum ZipEntrySource<'a> {
    Empty,
    Stored {
        io: &'a mut dyn RandomRead,
        next_off: u64,
        remaining: u64,
    },
    Inflate(crate::compress::deflate::InflateReader<'a>),
    Buffered {
        data: Vec<u8>,
        pos: usize,
    },
}

/// Streaming reader over one ZIP entry (implements [`std::io::Read`]).
///
/// Verifies the declared uncompressed size and (when enabled) CRC-32 at EOF.
pub struct ZipEntryReader<'a> {
    source: ZipEntrySource<'a>,
    crc: Option<Crc32>,
    verify_crc: bool,
    expected_crc: u32,
    expected_size: u64,
    produced: u64,
    max_size: Option<u64>,
    name: String,
    eof_verified: bool,
}

impl Read for ZipEntryReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.eof_verified {
            return Ok(0);
        }
        let n = match &mut self.source {
            ZipEntrySource::Empty => 0,
            ZipEntrySource::Stored {
                io,
                next_off,
                remaining,
            } => {
                if *remaining == 0 {
                    0
                } else {
                    let want = (*remaining).min(buf.len() as u64) as usize;
                    let chunk = io
                        .read_at(*next_off, want as u64)
                        .map_err(|e| std::io::Error::other(e.to_string()))?;
                    if chunk.len() != want {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            format!("ZIP entry {}: short read", self.name),
                        ));
                    }
                    buf[..want].copy_from_slice(&chunk);
                    *next_off += want as u64;
                    *remaining -= want as u64;
                    want
                }
            }
            ZipEntrySource::Inflate(reader) => reader
                .read_into(buf)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?,
            ZipEntrySource::Buffered { data, pos } => {
                let n = (data.len() - *pos).min(buf.len());
                buf[..n].copy_from_slice(&data[*pos..*pos + n]);
                *pos += n;
                n
            }
        };
        if n == 0 {
            self.eof_verified = true;
            if self.produced != self.expected_size {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "ZIP entry {}: uncompressed size {} != central declaration {}",
                        self.name, self.produced, self.expected_size
                    ),
                ));
            }
            if self.verify_crc {
                if let Some(crc) = self.crc.take() {
                    let got = crc.finalize();
                    if got != self.expected_crc {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!(
                                "ZIP entry {}: CRC32 check failed got={got:08X} exp={:08X}",
                                self.name, self.expected_crc
                            ),
                        ));
                    }
                }
            }
            return Ok(0);
        }
        self.produced = self
            .produced
            .checked_add(n as u64)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "size overflow"))?;
        if let Some(max) = self.max_size {
            if self.produced > max {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("ZIP entry {} exceeds max_size {max}", self.name),
                ));
            }
        }
        if let Some(crc) = self.crc.as_mut() {
            crc.feed(&buf[..n]);
        }
        Ok(n)
    }
}

/// Normalize and validate a ZIP entry path for safe extraction.
pub fn normalize_zip_entry_path(name: &str) -> Result<String> {
    if name.is_empty() || name.contains('\0') {
        return Err(Error::msg("ZIP entry has empty or NUL-containing name"));
    }
    let replaced = name.replace('\\', "/");
    if replaced.starts_with('/') {
        return Err(Error::msg(format!("ZIP entry path is absolute: '{name}'")));
    }
    let rb = replaced.as_bytes();
    if rb.len() >= 2 && rb[1] == b':' {
        return Err(Error::msg(format!(
            "ZIP entry path has a drive prefix: '{name}'"
        )));
    }
    let mut parts: Vec<&str> = Vec::new();
    for comp in replaced.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                return Err(Error::msg(format!(
                    "ZIP entry path traverses upward: '{name}'"
                )));
            }
            c => parts.push(c),
        }
    }
    if parts.is_empty() {
        return Err(Error::msg(format!("ZIP entry path is empty: '{name}'")));
    }
    Ok(parts.join("/"))
}

fn validate_symlink_target(parent_parts: &[&str], target: &str) -> Result<()> {
    if target.is_empty() || target.contains('\0') {
        return Err(Error::msg("empty or NUL symlink target"));
    }
    if target.starts_with('/') || target.starts_with('\\') {
        return Err(Error::msg("absolute symlink target rejected"));
    }
    let tb = target.as_bytes();
    if tb.len() >= 2 && tb[1] == b':' {
        return Err(Error::msg("drive-prefixed symlink target rejected"));
    }
    let mut depth = parent_parts.len() as i64;
    for comp in target.replace('\\', "/").split('/').collect::<Vec<_>>() {
        match comp {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    return Err(Error::msg("symlink target escapes extraction root"));
                }
            }
            _ => depth += 1,
        }
    }
    Ok(())
}

fn ensure_dirs_under(dest: &Path, rel: &str) -> Result<()> {
    let mut cur = dest.to_path_buf();
    for part in rel.split('/') {
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(md) => {
                if md.file_type().is_symlink() {
                    return Err(Error::msg(format!(
                        "ZIP path escape: '{}' is a symlink",
                        cur.display()
                    )));
                }
                if !md.is_dir() {
                    return Err(Error::msg(format!(
                        "ZIP path conflict: '{}' is not a directory",
                        cur.display()
                    )));
                }
            }
            Err(_) => fs::create_dir(&cur)?,
        }
    }
    Ok(())
}

fn read_blob(io: &mut dyn RandomRead, off: u64, len: u64, name: &str) -> Result<Vec<u8>> {
    let n = usize::try_from(len)
        .map_err(|_| Error::msg(format!("ZIP entry {name}: compressed size overflows usize")))?;
    let mut out = Vec::with_capacity(n);
    let mut pos = 0u64;
    while pos < len {
        let want = (len - pos).min(64 * 1024) as usize;
        let chunk = io.read_at(off + pos, want as u64)?;
        if chunk.len() != want {
            return Err(Error::msg(format!(
                "ZIP entry {name}: insufficient data read"
            )));
        }
        out.extend_from_slice(&chunk);
        pos += want as u64;
    }
    Ok(out)
}

/// Scan backward from the end for the EOCD signature (`PK\x05\x06`), returning its offset.
fn find_eocd(io: &mut dyn RandomRead) -> Result<u64> {
    let size = io.size();
    // EOCD is at least 22 bytes + up to 65535 bytes of comment.
    let max_back = size.min(EOCD_MIN as u64 + 65535);
    let start = size - max_back;
    let buf = io.read_at(start, max_back)?;
    // search backward from the end; the first one matching the comment length is the real EOCD.
    if buf.len() < EOCD_MIN {
        return Err(Error::msg("ZIP EOCD search area too small"));
    }
    for i in (0..=buf.len() - EOCD_MIN).rev() {
        if u32::from_le_bytes(buf[i..i + 4].try_into().unwrap()) == EOCD_SIG {
            let comment_len = u16::from_le_bytes([buf[i + 20], buf[i + 21]]) as u64;
            if start + i as u64 + EOCD_MIN as u64 + comment_len <= size {
                return Ok(start + i as u64);
            }
        }
    }
    Err(Error::msg(
        "ZIP EOCD not found (maybe not a zip or corrupted)",
    ))
}

/// Read the Local File Header and return the absolute offset of the compressed data.
fn local_data_offset(io: &mut dyn RandomRead, e: &ZipEntry) -> Result<u64> {
    let h = io.read_at(e.local_offset, LFH_MIN as u64)?;
    if u32::from_le_bytes(h[0..4].try_into().unwrap()) != LFH_SIG {
        return Err(Error::msg(format!(
            "ZIP entry {}: Local Header bad magic",
            e.name
        )));
    }
    let name_len = u16::from_le_bytes([h[26], h[27]]) as u64;
    let extra_len = u16::from_le_bytes([h[28], h[29]]) as u64;
    Ok(e.local_offset + LFH_MIN as u64 + name_len + extra_len)
}

/// Filename decoding: bit11 set means UTF-8, otherwise approximate CP437 (ASCII-safe only).
fn decode_name(b: &[u8], _flags: u16) -> String {
    // bit11 set means UTF-8; otherwise OEM(CP437). OTA entry names are all ASCII,
    // lossy UTF-8 decodes them correctly; a full CP437 mapping is unnecessary for firmware paths.
    String::from_utf8_lossy(b).into_owned()
}

// ---- unit tests ------------------------------------------------------------

/// ZIP LZMA (method 14): 2-byte version + 2-byte properties size + 5-byte LZMA1 props
/// (lc/lp/pb byte + 4-byte dict size) + raw LZMA1 stream, with uncompressed size from CD.
fn zip_lzma_decompress(data: &[u8], uncompressed_size: usize) -> Result<Vec<u8>> {
    if data.len() < 9 {
        return Err(Error::msg("ZIP LZMA header truncated"));
    }
    let props_size = u16::from_le_bytes([data[2], data[3]]) as usize;
    if props_size < 5 || 4 + props_size > data.len() {
        return Err(Error::msg("ZIP LZMA properties invalid"));
    }
    let p = data[4];
    let lc = (p % 9) as u32;
    let lp = ((p / 9) % 5) as u32;
    let pb = (p / 45) as u32;
    if lc + lp > 4 {
        return Err(Error::msg("ZIP LZMA lc+lp > 4"));
    }
    let mut state = crate::compress::lzma::LzmaState::new(lc, lp, pb)?;
    let mut out = Vec::with_capacity(uncompressed_size.min(1 << 26));
    state.decode(&data[4 + props_size..], uncompressed_size, &mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fs_toolkit_base::io::MemImage;

    /// Construct a minimal zip: two stored entries + one deflate entry.
    fn make_zip() -> Vec<u8> {
        // use std's deflate? none. We hand-write one stored + one "fake deflate" (actually stored raw).
        // here only verify structure parsing and stored reading; deflate reading is verified with an external real-device zip fixture.
        fn le16(v: u16) -> [u8; 2] {
            v.to_le_bytes()
        }
        fn le32(v: u32) -> [u8; 4] {
            v.to_le_bytes()
        }
        let name1 = b"payload.bin";
        let data1 = b"HELLO-PAYLOAD";
        let name2 = b"other.txt";
        let data2 = b"world";

        let mut out = Vec::new();
        let off1 = 0u32;
        // local header 1
        out.extend(le32(LFH_SIG));
        out.extend(le16(20));
        out.extend(le16(0));
        out.extend(le16(0)); // ver, flags, method=stored
        out.extend(le16(0));
        out.extend(le16(0)); // time, date
        let mut c = Crc32::new();
        c.feed(data1);
        out.extend(le32(c.finalize()));
        out.extend(le32(data1.len() as u32));
        out.extend(le32(data1.len() as u32));
        out.extend(le16(name1.len() as u16));
        out.extend(le16(0));
        out.extend(name1);
        out.extend(data1);
        let off2 = out.len() as u32;
        // local header 2
        out.extend(le32(LFH_SIG));
        out.extend(le16(20));
        out.extend(le16(0));
        out.extend(le16(0));
        out.extend(le16(0));
        out.extend(le16(0));
        let mut c = Crc32::new();
        c.feed(data2);
        out.extend(le32(c.finalize()));
        out.extend(le32(data2.len() as u32));
        out.extend(le32(data2.len() as u32));
        out.extend(le16(name2.len() as u16));
        out.extend(le16(0));
        out.extend(name2);
        out.extend(data2);

        let cd_off = out.len() as u32;
        // central 1
        out.extend(le32(CD_SIG));
        out.extend(le16(20));
        out.extend(le16(20)); // made, needed
        out.extend(le16(0));
        out.extend(le16(0)); // flags, method
        out.extend(le16(0));
        out.extend(le16(0)); // time, date
        let mut c = Crc32::new();
        c.feed(data1);
        out.extend(le32(c.finalize()));
        out.extend(le32(data1.len() as u32));
        out.extend(le32(data1.len() as u32));
        out.extend(le16(name1.len() as u16));
        out.extend(le16(0));
        out.extend(le16(0));
        out.extend(le16(0));
        out.extend(le16(0));
        out.extend(le32(0));
        out.extend(le32(off1));
        out.extend(name1);
        // central 2
        out.extend(le32(CD_SIG));
        out.extend(le16(20));
        out.extend(le16(20));
        out.extend(le16(0));
        out.extend(le16(0));
        out.extend(le16(0));
        out.extend(le16(0));
        let mut c = Crc32::new();
        c.feed(data2);
        out.extend(le32(c.finalize()));
        out.extend(le32(data2.len() as u32));
        out.extend(le32(data2.len() as u32));
        out.extend(le16(name2.len() as u16));
        out.extend(le16(0));
        out.extend(le16(0));
        out.extend(le16(0));
        out.extend(le16(0));
        out.extend(le32(0));
        out.extend(le32(off2));
        out.extend(name2);
        let cd_size = out.len() as u32 - cd_off;
        // EOCD
        out.extend(le32(EOCD_SIG));
        out.extend(le16(0));
        out.extend(le16(0));
        out.extend(le16(2));
        out.extend(le16(2));
        out.extend(le32(cd_size));
        out.extend(le32(cd_off));
        out.extend(le16(0));
        out
    }

    #[test]
    fn parse_central_directory_and_read_stored() {
        let img = make_zip();
        let mut io = MemImage::new(img);
        let z = ZipArchive::open(&mut io).unwrap();
        assert_eq!(z.names(), vec!["payload.bin", "other.txt"]);
        let p = z.read(&mut io, "payload.bin", true).unwrap();
        assert_eq!(p, b"HELLO-PAYLOAD");
        let o = z.read(&mut io, "other.txt", true).unwrap();
        assert_eq!(o, b"world");
    }

    #[test]
    fn crc_corruption_detected() {
        let mut img = make_zip();
        // tamper with the first byte of data1 (after local header 30+11).
        img[30 + 11] ^= 0xFF;
        let mut io = MemImage::new(img);
        let z = ZipArchive::open(&mut io).unwrap();
        assert!(z.read(&mut io, "payload.bin", true).is_err());
        // without CRC check it is readable (captures parsing capability).
        assert!(z.read(&mut io, "payload.bin", false).is_ok());
    }

    #[test]
    fn missing_entry_errors() {
        let img = make_zip();
        let mut io = MemImage::new(img);
        let z = ZipArchive::open(&mut io).unwrap();
        assert!(z.read(&mut io, "nope", true).is_err());
    }

    type TestZipEntry<'a> = (&'a str, u16, &'a [u8], u32, Option<u32>);

    /// Build a zip with custom entries: (name, method, raw_data, external_attr, crc_override)
    fn make_custom_zip(entries: &[TestZipEntry<'_>]) -> Vec<u8> {
        fn le16(v: u16) -> [u8; 2] {
            v.to_le_bytes()
        }
        fn le32(v: u32) -> [u8; 4] {
            v.to_le_bytes()
        }
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, method, data, attr, crc_override) in entries {
            let payload: Vec<u8> = match method {
                0 => data.to_vec(),
                8 => crate::compress::deflate::deflate_compress(data),
                other => panic!("test helper unsupported method {other}"),
            };
            let mut c = Crc32::new();
            c.feed(data);
            let crc = crc_override.unwrap_or_else(|| c.finalize());
            let off = out.len() as u32;
            // local header
            out.extend(le32(LFH_SIG));
            out.extend(le16(20));
            out.extend(le16(0));
            out.extend(le16(*method));
            out.extend(le16(0));
            out.extend(le16(0));
            out.extend(le32(crc));
            out.extend(le32(payload.len() as u32));
            out.extend(le32(data.len() as u32));
            out.extend(le16(name.len() as u16));
            out.extend(le16(0));
            out.extend(name.as_bytes());
            out.extend(&payload);
            // central record
            central.extend(le32(CD_SIG));
            central.extend(le16(0x031E)); // made by Unix
            central.extend(le16(20));
            central.extend(le16(0));
            central.extend(le16(*method));
            central.extend(le16(0));
            central.extend(le16(0));
            central.extend(le32(crc));
            central.extend(le32(payload.len() as u32));
            central.extend(le32(data.len() as u32));
            central.extend(le16(name.len() as u16));
            central.extend(le16(0)); // extra
            central.extend(le16(0)); // comment
            central.extend(le16(0)); // disk
            central.extend(le16(0)); // internal
            central.extend(le32(*attr));
            central.extend(le32(off));
            central.extend(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        out.extend(&central);
        let cd_size = central.len() as u32;
        out.extend(le32(EOCD_SIG));
        out.extend(le16(0));
        out.extend(le16(0));
        out.extend(le16(entries.len() as u16));
        out.extend(le16(entries.len() as u16));
        out.extend(le32(cd_size));
        out.extend(le32(cd_off));
        out.extend(le16(0));
        out
    }

    #[test]
    fn stream_reader_and_copy_stored_and_deflate() {
        let big_stored: Vec<u8> = (0..200_000u32)
            .map(|i| (i.wrapping_mul(31) >> 3) as u8)
            .collect();
        let text: Vec<u8> = "the quick brown fox jumps over the lazy dog 0123456789\n"
            .repeat(4000)
            .into_bytes();
        let img = make_custom_zip(&[
            ("big.bin", 0, &big_stored, 0o100644 << 16, None),
            ("text.txt", 8, &text, 0o100644 << 16, None),
            (
                "badcrc.txt",
                8,
                b"hello crc",
                0o100644 << 16,
                Some(0x12345678),
            ),
        ]);
        let mut io = MemImage::new(&img);
        let z = ZipArchive::open(&mut io).unwrap();

        let mut out = Vec::new();
        let n = z
            .copy_entry_to(&mut io, "big.bin", &mut out, true, None)
            .unwrap();
        assert_eq!(n, big_stored.len() as u64);
        assert_eq!(out, big_stored);

        let mut out = Vec::new();
        let n = z
            .copy_entry_to(&mut io, "text.txt", &mut out, true, None)
            .unwrap();
        assert_eq!(n, text.len() as u64);
        assert_eq!(out, text);

        // pull reader with tiny buffer
        let mut got = Vec::new();
        {
            let mut r = z.open_entry_reader(&mut io, "text.txt", None).unwrap();
            let mut buf = [0u8; 137];
            loop {
                let k = r.read(&mut buf).unwrap();
                if k == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..k]);
            }
        }
        assert_eq!(got, text);

        // max_size pre-check and reader enforcement
        assert!(z.open_entry_reader(&mut io, "big.bin", Some(100)).is_err());
        let mut out = Vec::new();
        assert!(
            z.copy_entry_to(&mut io, "big.bin", &mut out, true, Some(1000))
                .is_err()
        );

        // bad CRC detected only when CRC checking enabled
        assert!(
            z.copy_entry_to(&mut io, "badcrc.txt", &mut Vec::new(), true, None)
                .is_err()
        );
        let mut ok = Vec::new();
        z.copy_entry_to(&mut io, "badcrc.txt", &mut ok, false, None)
            .unwrap();
        assert_eq!(ok, b"hello crc");
    }

    #[test]
    fn safe_extract_validates_paths_symlinks_and_limits() {
        let dir = std::env::temp_dir().join(format!("fstool-zip-safe-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        // Traversal and duplicate archives must fail validation.
        for bad in [
            make_custom_zip(&[("../evil", 0, b"x", 0, None)]),
            make_custom_zip(&[("/abs", 0, b"x", 0, None)]),
            make_custom_zip(&[("a/../../evil", 0, b"x", 0, None)]),
            make_custom_zip(&[("dup", 0, b"a", 0, None), ("dup", 0, b"b", 0, None)]),
            make_custom_zip(&[("file", 0, b"a", 0, None), ("file/child", 0, b"b", 0, None)]),
        ] {
            let mut io = MemImage::new(&bad);
            let z = ZipArchive::open(&mut io).unwrap();
            assert!(z.validate_entry_paths().is_err());
            assert!(
                z.safe_extract(&mut io, &dir, &ExtractOptions::default())
                    .is_err()
            );
        }

        // Valid archive with nested dir, stored/deflate files, symlink
        let symlink_attr = 0o120777u32 << 16;
        let img = make_custom_zip(&[
            ("sub/", 0, b"", 0o040755 << 16, None),
            ("sub/a.txt", 8, b"hello nested\n", 0o100644 << 16, None),
            ("b.bin", 0, b"root data", 0o100644 << 16, None),
            ("link", 0, b"sub/a.txt", symlink_attr, None),
        ]);
        let mut io = MemImage::new(&img);
        let z = ZipArchive::open(&mut io).unwrap();
        assert!(
            z.entries
                .iter()
                .find(|e| e.name == "link")
                .unwrap()
                .is_symlink()
        );
        // default rejects symlinks
        let err = z
            .safe_extract(&mut io, &dir, &ExtractOptions::default())
            .unwrap_err();
        assert!(err.to_string().contains("symlink"));
        let _ = fs::remove_dir_all(&dir);
        // allow_symlinks extracts everything, target validated inside root
        let extracted = z
            .safe_extract(
                &mut io,
                &dir,
                &ExtractOptions {
                    allow_symlinks: true,
                    ..ExtractOptions::default()
                },
            )
            .unwrap();
        assert_eq!(extracted, vec!["sub", "sub/a.txt", "b.bin", "link"]);
        assert_eq!(fs::read(dir.join("sub/a.txt")).unwrap(), b"hello nested\n");
        assert_eq!(fs::read(dir.join("b.bin")).unwrap(), b"root data");
        assert_eq!(
            fs::read_link(dir.join("link")).unwrap().to_str().unwrap(),
            "sub/a.txt"
        );
        // max limits
        let _ = fs::remove_dir_all(&dir);
        assert!(
            z.safe_extract(
                &mut io,
                &dir,
                &ExtractOptions {
                    allow_symlinks: true,
                    max_entry_size: Some(4),
                    ..ExtractOptions::default()
                }
            )
            .is_err()
        );
        let _ = fs::remove_dir_all(&dir);
        assert!(
            z.safe_extract(
                &mut io,
                &dir,
                &ExtractOptions {
                    allow_symlinks: true,
                    max_total_size: Some(10),
                    ..ExtractOptions::default()
                }
            )
            .is_err()
        );
        let _ = fs::remove_dir_all(&dir);

        // Escaping symlink target rejected even with allow_symlinks
        let escape = make_custom_zip(&[("dir/l", 0, b"../../outside", symlink_attr, None)]);
        let mut io2 = MemImage::new(&escape);
        let z2 = ZipArchive::open(&mut io2).unwrap();
        assert!(
            z2.safe_extract(
                &mut io2,
                &dir,
                &ExtractOptions {
                    allow_symlinks: true,
                    ..ExtractOptions::default()
                }
            )
            .is_err()
        );
        let _ = fs::remove_dir_all(&dir);

        // Path normalization edge cases
        assert_eq!(normalize_zip_entry_path("./a//b/./c").unwrap(), "a/b/c");
        assert_eq!(normalize_zip_entry_path("a\\b").unwrap(), "a/b");
        assert!(normalize_zip_entry_path("C:/x").is_err());
        assert!(normalize_zip_entry_path("").is_err());
        assert!(normalize_zip_entry_path("a/../b").is_err());
        assert!(normalize_zip_entry_path("/a").is_err());
    }
}
