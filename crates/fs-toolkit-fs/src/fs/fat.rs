//! Zero-dependency FAT12 / FAT16 / FAT32 read-only filesystem reader.
//!
//! Supports root directory traversal, long file names (VFAT LFN), subdirectories,
//! file reads via FAT chain, and free-space statistics.

use std::collections::BTreeMap;

use fs_toolkit_base::{Error, ErrorKind, RandomRead, Result};
use fs_toolkit_image::image::gpt::GptEntry;

const ATTR_LONG_NAME: u8 = 0x0F;
const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_VOLUME_ID: u8 = 0x08;

/// FAT variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FatKind {
    Fat12,
    Fat16,
    Fat32,
}

/// A FAT directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FatEntry {
    pub path: String,
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    /// First cluster (0 for empty files in FAT12/16).
    pub first_cluster: u32,
    pub attr: u8,
    pub mtime: u16,
    pub mdate: u16,
}

/// FAT filesystem reader over any `RandomRead` source.
pub struct FatReader<'a> {
    io: &'a mut dyn RandomRead,
    kind: FatKind,
    bytes_per_sector: u32,
    sectors_per_cluster: u32,
    sectors_per_fat: u32,
    reserved_sectors: u32,
    root_dir_sectors: u32,
    root_cluster: u32,
    fat_count: u32,
    total_sectors: u32,
    data_start: u64,
    cluster_count: u32,
    volume_label: String,
    /// Cached FAT table as 32-bit cluster values (0 = free, >= 0x0FFFFFF8 = EOC).
    fat: Vec<u32>,
}

impl<'a> FatReader<'a> {
    pub fn open(io: &'a mut dyn RandomRead) -> Result<Self> {
        let bpb = io.read_at(0, 512)?;
        if bpb.len() < 512 || bpb[510] != 0x55 || bpb[511] != 0xAA {
            return Err(Error::kind(
                "FAT boot signature missing",
                ErrorKind::BadMagic,
            ));
        }
        let bytes_per_sector = u16::from_le_bytes([bpb[11], bpb[12]]) as u32;
        if !matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096) {
            return Err(Error::msg("FAT invalid bytes_per_sector"));
        }
        let sectors_per_cluster = bpb[13] as u32;
        if sectors_per_cluster == 0 {
            return Err(Error::msg("FAT invalid sectors_per_cluster"));
        }
        let reserved_sectors = u16::from_le_bytes([bpb[14], bpb[15]]) as u32;
        let fat_count = bpb[16] as u32;
        let root_entries = u16::from_le_bytes([bpb[17], bpb[18]]) as u32;
        let total_sectors_16 = u16::from_le_bytes([bpb[19], bpb[20]]) as u32;
        let sectors_per_fat_16 = u16::from_le_bytes([bpb[22], bpb[23]]) as u32;
        let total_sectors_32 = u32::from_le_bytes(bpb[32..36].try_into().unwrap());
        let total_sectors = if total_sectors_16 != 0 {
            total_sectors_16
        } else {
            total_sectors_32
        };
        let sectors_per_fat = if sectors_per_fat_16 != 0 {
            sectors_per_fat_16
        } else {
            u32::from_le_bytes(bpb[36..40].try_into().unwrap())
        };
        let root_dir_sectors = (root_entries * 32).div_ceil(bytes_per_sector);
        let data_sectors = total_sectors
            .checked_sub(reserved_sectors + fat_count * sectors_per_fat + root_dir_sectors)
            .ok_or_else(|| Error::msg("FAT geometry invalid"))?;
        let cluster_count = data_sectors / sectors_per_cluster;
        let kind = match cluster_count {
            0..=4084 => FatKind::Fat12,
            4085..=65524 => FatKind::Fat16,
            _ => FatKind::Fat32,
        };
        let root_cluster = if kind == FatKind::Fat32 {
            u32::from_le_bytes(bpb[44..48].try_into().unwrap())
        } else {
            0
        };
        let volume_label = if kind == FatKind::Fat32 {
            String::from_utf8_lossy(&bpb[71..82]).trim_end().to_string()
        } else {
            String::new()
        };
        let data_start = (reserved_sectors as u64
            + fat_count as u64 * sectors_per_fat as u64
            + root_dir_sectors as u64)
            * bytes_per_sector as u64;

        let mut r = Self {
            io,
            kind,
            bytes_per_sector,
            sectors_per_cluster,
            sectors_per_fat,
            reserved_sectors,
            root_dir_sectors,
            root_cluster,
            fat_count,
            total_sectors,
            data_start,
            cluster_count,
            volume_label,
            fat: Vec::new(),
        };
        r.fat = r.read_fat()?;
        Ok(r)
    }

    pub fn kind(&self) -> FatKind {
        self.kind
    }

    pub fn volume_label(&self) -> &str {
        &self.volume_label
    }

    pub fn total_size(&self) -> u64 {
        self.total_sectors as u64 * self.bytes_per_sector as u64
    }

    pub fn cluster_size(&self) -> u64 {
        self.sectors_per_cluster as u64 * self.bytes_per_sector as u64
    }

    pub fn free_clusters(&self) -> u64 {
        self.fat.iter().filter(|&&v| v == 0).count() as u64
    }

    fn read_fat(&mut self) -> Result<Vec<u32>> {
        let fat_bytes = self.sectors_per_fat as u64 * self.bytes_per_sector as u64;
        if fat_bytes > 64 * 1024 * 1024 {
            return Err(Error::msg("FAT table too large"));
        }
        let raw = self.io.read_at(
            self.reserved_sectors as u64 * self.bytes_per_sector as u64,
            fat_bytes,
        )?;
        let count = (self.cluster_count + 2).min(
            (raw.len() as u64 * 8
                / match self.kind {
                    FatKind::Fat12 => 12,
                    FatKind::Fat16 => 16,
                    FatKind::Fat32 => 32,
                }) as u32,
        ) as usize;
        let mut fat = vec![0u32; count];
        match self.kind {
            FatKind::Fat12 => {
                for (i, slot) in fat.iter_mut().enumerate().take(count) {
                    let off = i + i / 2;
                    let v = u16::from_le_bytes([raw[off], raw[off + 1]]) as u32;
                    *slot = if i % 2 == 0 { v & 0x0FFF } else { v >> 4 };
                }
            }
            FatKind::Fat16 => {
                for (i, slot) in fat.iter_mut().enumerate().take(count) {
                    *slot = u16::from_le_bytes([raw[i * 2], raw[i * 2 + 1]]) as u32;
                }
            }
            FatKind::Fat32 => {
                for i in 0..count {
                    fat[i] =
                        u32::from_le_bytes(raw[i * 4..i * 4 + 4].try_into().unwrap()) & 0x0FFF_FFFF;
                }
            }
        }
        Ok(fat)
    }

    fn cluster_offset(&self, cluster: u32) -> u64 {
        self.data_start + (cluster as u64 - 2) * self.cluster_size()
    }

    fn is_eoc(&self, v: u32) -> bool {
        match self.kind {
            FatKind::Fat12 => v >= 0x0FF8,
            FatKind::Fat16 => v >= 0xFFF8,
            FatKind::Fat32 => v >= 0x0FFF_FFF8,
        }
    }

    fn chain(&self, first: u32) -> Result<Vec<u32>> {
        let mut out = Vec::new();
        let mut cur = first;
        let mut seen = std::collections::BTreeSet::new();
        while cur >= 2 && (cur as usize) < self.fat.len() && !self.is_eoc(cur) {
            if !seen.insert(cur) {
                return Err(Error::msg("FAT chain loop detected"));
            }
            out.push(cur);
            cur = self.fat[cur as usize];
        }
        if first >= 2 && out.is_empty() {
            out.push(first); // single-cluster file with EOC marker
        }
        Ok(out)
    }

    fn root_dir_bytes(&mut self) -> Result<Vec<u8>> {
        if self.kind == FatKind::Fat32 {
            let chain = self.chain(self.root_cluster)?;
            let mut out = Vec::new();
            for c in chain {
                let b = self
                    .io
                    .read_at(self.cluster_offset(c), self.cluster_size())?;
                out.extend_from_slice(&b);
            }
            Ok(out)
        } else {
            let len = self.root_dir_sectors as u64 * self.bytes_per_sector as u64;
            self.io.read_at(
                (self.reserved_sectors as u64
                    + self.fat_count as u64 * self.sectors_per_fat as u64)
                    * self.bytes_per_sector as u64,
                len,
            )
        }
    }

    fn read_dir_in(&mut self, chain: &[u32]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for &c in chain {
            out.extend_from_slice(
                &self
                    .io
                    .read_at(self.cluster_offset(c), self.cluster_size())?,
            );
        }
        Ok(out)
    }

    /// Walk all entries, returning `(path, entry)` pairs.
    pub fn walk(&mut self) -> Result<Vec<FatEntry>> {
        let mut out = Vec::new();
        let root = self.root_dir_bytes()?;
        self.parse_dir(&root, "", &mut out)?;
        Ok(out)
    }

    fn parse_dir(&mut self, dir: &[u8], prefix: &str, out: &mut Vec<FatEntry>) -> Result<()> {
        let mut lfn = String::new();
        for rec in dir.chunks_exact(32) {
            if rec[0] == 0x00 {
                break;
            }
            if rec[0] == 0xE5 {
                lfn.clear();
                continue;
            }
            let attr = rec[11];
            if attr == ATTR_LONG_NAME {
                let seq = rec[0] & 0x1F;
                let chunk: String = rec[1..11]
                    .chunks_exact(2)
                    .map(|c| {
                        char::from_u32(u16::from_le_bytes([c[0], c[1]]) as u32)
                            .unwrap_or('\u{FFFD}')
                    })
                    .collect();
                let chunk2: String = rec[14..26]
                    .chunks_exact(2)
                    .map(|c| {
                        char::from_u32(u16::from_le_bytes([c[0], c[1]]) as u32)
                            .unwrap_or('\u{FFFD}')
                    })
                    .collect();
                let chunk3: String = rec[28..32]
                    .chunks_exact(2)
                    .map(|c| {
                        char::from_u32(u16::from_le_bytes([c[0], c[1]]) as u32)
                            .unwrap_or('\u{FFFD}')
                    })
                    .collect();
                if seq == 1 {
                    lfn = format!("{chunk}{chunk2}{chunk3}");
                } else {
                    lfn = format!("{chunk}{chunk2}{chunk3}{lfn}");
                }
                continue;
            }
            if attr & ATTR_VOLUME_ID != 0 {
                lfn.clear();
                continue;
            }
            let mut base = String::from_utf8_lossy(&rec[0..8])
                .trim_end()
                .to_lowercase();
            if rec[0] == 0x05 {
                // FAT encodes leading 0xE5 as 0x05 in short names.
                base.insert(0, '\u{e5}');
                base.truncate(base.len() - 1);
            }
            let ext = String::from_utf8_lossy(&rec[8..11])
                .trim_end()
                .to_lowercase();
            let short = if ext.is_empty() {
                base
            } else {
                format!("{base}.{ext}")
            };
            let name = if lfn.is_empty() {
                short
            } else {
                let s = lfn.trim_end_matches('\0').to_string();
                lfn.clear();
                s
            };
            if name.is_empty() || name == "." || name == ".." {
                continue;
            }
            let path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            let first_cluster = (u16::from_le_bytes([rec[26], rec[27]]) as u32) << 16
                | u16::from_le_bytes([rec[20], rec[21]]) as u32;
            let size = u32::from_le_bytes(rec[28..32].try_into().unwrap()) as u64;
            let is_dir = attr & ATTR_DIRECTORY != 0;
            let entry = FatEntry {
                path: path.clone(),
                name,
                is_dir,
                size,
                first_cluster,
                attr,
                mtime: u16::from_le_bytes([rec[22], rec[23]]),
                mdate: u16::from_le_bytes([rec[24], rec[25]]),
            };
            out.push(entry);
            if is_dir && first_cluster >= 2 {
                let chain = self.chain(first_cluster)?;
                let sub = self.read_dir_in(&chain)?;
                self.parse_dir(&sub, &path, out)?;
            }
        }
        Ok(())
    }

    /// Read a file's contents by path (case-insensitive matching).
    pub fn read(&mut self, path: &str) -> Result<Vec<u8>> {
        let entries = self.walk()?;
        let target = path.trim_matches('/');
        let e = entries
            .iter()
            .find(|e| e.path.eq_ignore_ascii_case(target) && !e.is_dir)
            .ok_or_else(|| Error::msg(format!("FAT file not found: {path}")))?;
        if e.size == 0 {
            return Ok(Vec::new());
        }
        let chain = self.chain(e.first_cluster)?;
        let mut out = Vec::with_capacity(e.size as usize);
        for c in chain {
            let b = self
                .io
                .read_at(self.cluster_offset(c), self.cluster_size())?;
            out.extend_from_slice(&b);
            if out.len() >= e.size as usize {
                break;
            }
        }
        out.truncate(e.size as usize);
        Ok(out)
    }

    /// Detect FAT from a GPT entry's first sector.
    pub fn detect_from_gpt(io: &mut dyn RandomRead, part: &GptEntry) -> Result<FatKind> {
        let bpb = io.read_at(part.first_lba * 512, 512)?;
        if bpb.len() < 512 || bpb[510] != 0x55 || bpb[511] != 0xAA {
            return Err(Error::kind(
                "FAT boot signature missing",
                ErrorKind::BadMagic,
            ));
        }
        let spc = bpb[13] as u32;
        let total16 = u16::from_le_bytes([bpb[19], bpb[20]]) as u32;
        let total = if total16 != 0 {
            total16
        } else {
            u32::from_le_bytes(bpb[32..36].try_into().unwrap())
        };
        let cc = total.saturating_div(spc.max(1));
        Ok(match cc {
            0..=4084 => FatKind::Fat12,
            4085..=65524 => FatKind::Fat16,
            _ => FatKind::Fat32,
        })
    }

    /// Number of free clusters (helper alias).
    pub fn free_space(&self) -> u64 {
        self.free_clusters() * self.cluster_size()
    }
}

/// Convenience: build a directory-name map from walk results.
pub fn index_by_path(entries: &[FatEntry]) -> BTreeMap<&str, &FatEntry> {
    entries.iter().map(|e| (e.path.as_str(), e)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use fs_toolkit_base::MemImage;

    /// Build a minimal FAT16 image with one root file and one subdirectory file.
    fn make_fat16() -> Vec<u8> {
        // FAT16 requires >= 4085 clusters (Microsoft FAT spec).
        let bps = 512usize;
        let spc = 1u32;
        let reserved = 1u32;
        let fats = 1u32;
        let spf = 17u32; // 17 * 512 = 8704 bytes = 4352 FAT16 entries
        let root_entries = 16u32;
        let total_sectors = 1 + spf as usize + 1 + 4100;
        let root_sectors = (root_entries * 32).div_ceil(bps as u32);
        let mut img = vec![0u8; total_sectors * bps];
        let bpb = &mut img[..bps];
        bpb[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
        bpb[3..11].copy_from_slice(b"MSDOS5.0");
        bpb[11..13].copy_from_slice(&(bps as u16).to_le_bytes());
        bpb[13] = spc as u8;
        bpb[14..16].copy_from_slice(&(reserved as u16).to_le_bytes());
        bpb[16] = fats as u8;
        bpb[17..19].copy_from_slice(&(root_entries as u16).to_le_bytes());
        bpb[19..21].copy_from_slice(&(total_sectors as u16).to_le_bytes());
        bpb[21] = 0xF8;
        bpb[22..24].copy_from_slice(&(spf as u16).to_le_bytes());
        bpb[510] = 0x55;
        bpb[511] = 0xAA;

        let fat_off = reserved as usize * bps;
        let root_off = fat_off + fats as usize * spf as usize * bps;
        let data_off = root_off + root_sectors as usize * bps;
        // FAT chain: cluster 2 -> EOC, cluster 3 -> EOC, cluster 4 -> EOC
        for c in [2u16, 3, 4] {
            let o = fat_off + c as usize * 2;
            img[o..o + 2].copy_from_slice(&0xFFFFu16.to_le_bytes());
        }

        fn dir_entry(name: &str, ext: &str, attr: u8, cluster: u16, size: u32) -> [u8; 32] {
            let mut e = [0u8; 32];
            e[0..name.len()].copy_from_slice(name.as_bytes());
            e[8..8 + ext.len()].copy_from_slice(ext.as_bytes());
            e[11] = attr;
            e[20..22].copy_from_slice(&cluster.to_le_bytes());
            e[26..28].copy_from_slice(&(cluster >> 8).to_le_bytes());
            e[28..32].copy_from_slice(&size.to_le_bytes());
            e
        }
        // root: HELLO.TXT (cluster 2), SUBDIR (cluster 3)
        img[root_off..root_off + 32].copy_from_slice(&dir_entry("HELLO   ", "TXT", 0x20, 2, 9));
        img[root_off + 32..root_off + 64].copy_from_slice(&dir_entry(
            "SUBDIR  ",
            "   ",
            ATTR_DIRECTORY,
            3,
            0,
        ));
        let c2 = data_off;
        img[c2..c2 + 9].copy_from_slice(b"hello fat");
        // subdir: A.TXT (cluster 4)
        let c3 = data_off + bps;
        img[c3..c3 + 32].copy_from_slice(&dir_entry("A       ", "TXT", 0x20, 4, 3));
        let c4 = data_off + 2 * bps;
        img[c4..c4 + 3].copy_from_slice(b"sub");
        img
    }

    #[test]
    fn fat16_walk_and_read() {
        let data = make_fat16();
        let total_sectors = (1 + 17 + 1 + 4100) as u64;
        let mut io = MemImage::new(data.as_slice());
        let mut fs = FatReader::open(&mut io).unwrap();
        assert_eq!(fs.kind(), FatKind::Fat16);
        assert_eq!(fs.total_size(), total_sectors * 512);
        let entries = fs.walk().unwrap();
        let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
        assert!(paths.contains(&"hello.txt"), "{paths:?}");
        assert!(paths.contains(&"subdir"), "{paths:?}");
        assert!(paths.contains(&"subdir/a.txt"), "{paths:?}");
        assert_eq!(fs.read("HELLO.TXT").unwrap(), b"hello fat");
        assert_eq!(fs.read("subdir/a.txt").unwrap(), b"sub");
        assert!(fs.free_clusters() > 0);
    }
}
