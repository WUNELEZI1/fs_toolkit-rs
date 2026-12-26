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
}
