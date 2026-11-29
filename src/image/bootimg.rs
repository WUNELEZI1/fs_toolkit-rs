//! Android boot / recovery 镜像解析（v0~v4），零外部依赖。
//!
//! 参考 AOSP bootable/recovery/bootimg.h。仅解析 header 与各分区切片偏移，
//! 不整包驻留内存；ramdisk 解压走 [`crate::compress::decompress_auto`]，
//! cpio 解析走 [`crate::archive::cpio`]。
//!
//! 布局要点：
//! - magic "ANDROID!"@0；kernel_size@8、ramdisk_size@16、page_size@36、header_version@40。
//! - v0~v2：kernel/page 对齐后顺序排布；v1/v2 额外 dtbo@1632/1636、dtb@1648。
//! - v3/v4：header_size@20 更大（含 id/vendor 等），但 kernel/ramdisk仍从 page_size 起顺序排布。

use crate::error::{Error, Result};
use crate::io::RandomRead;

const BOOT_MAGIC: &[u8; 8] = b"ANDROID!";

/// header 版本。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    V0,
    V1,
    V2,
    V3,
    V4,
}

impl Version {
    pub fn from_u32(v: u32) -> Result<Self> {
        Ok(match v {
            0 => Self::V0,
            1 => Self::V1,
            2 => Self::V2,
            3 => Self::V3,
            4 => Self::V4,
            _ => return Err(Error::msg(format!("未知 boot header 版本 {v}"))),
        })
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", match self {
            Self::V0 => "v0", Self::V1 => "v1", Self::V2 => "v2", Self::V3 => "v3", Self::V4 => "v4",
        })
    }
}

/// 一个分区在镜像内的位置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Part {
    pub offset: u64,
    pub size: u64,
}

/// boot 镜像 header 解析结果。
#[derive(Debug, Clone)]
pub struct BootHeader {
    pub version: Version,
    pub page_size: u32,
    pub header_size: u32,
    pub kernel: Part,
    pub ramdisk: Part,
    pub second: Part,
    pub dtb: Part,
    pub dtbo: Part,
    pub name: String,
    pub cmdline: String,
    pub extra_cmdline: String,
}

fn align_up(x: u64, a: u64) -> u64 {
    if a == 0 {
        return x;
    }
    x.div_ceil(a) * a
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    let s = String::from_utf8_lossy(&b[..end]);
    s.trim().to_string()
}

/// 从头 4096 字节解析 boot header（页大小、各分区偏移）。
pub fn parse_header(buf: &[u8]) -> Result<BootHeader> {
    if buf.len() < 512 {
        return Err(Error::msg("boot 镜像头小于 512 字节"));
    }
    if &buf[0..8] != BOOT_MAGIC {
        return Err(Error::msg(format!("boot magic 错误: {:02X?}", &buf[0..8])));
    }
    let rd32 = |o: usize| u32::from_le_bytes(buf[o..o + 4].try_into().unwrap());

    let page_size = rd32(36);
    if page_size == 0 || !page_size.is_power_of_two() {
        return Err(Error::msg(format!("非法 page_size: {page_size}")));
    }
    let version = Version::from_u32(rd32(40))?;
    let header_size = rd32(20);
    let ps = page_size as u64;

    let kernel_size = rd32(8) as u64;
    let ramdisk_size = rd32(16) as u64;
    let second_size = rd32(24) as u64;

    let kernel_off = ps;
    let ramdisk_off = kernel_off + align_up(kernel_size, ps);
    let second_off = ramdisk_off + align_up(ramdisk_size, ps);
    let mut cur = second_off + align_up(second_size, ps);

    // v1/v2 的 recovery_dtbo 是文件偏移字段（@1636），紧跟 second 之后（按页对齐）。
    let (dtbo, dtb) = match version {
        Version::V1 | Version::V2 => {
            let dtbo_size = rd32(1632) as u64;
            let dtbo_off = if dtbo_size > 0 {
                let o = align_up(cur, ps);
                cur = o + align_up(dtbo_size, ps);
                Part { offset: o, size: dtbo_size }
            } else {
                Part { offset: 0, size: 0 }
            };
            let dtb_size = if version == Version::V2 { rd32(1648) as u64 } else { 0 };
            let dtb_off = if dtb_size > 0 { align_up(cur, ps) } else { 0 };
            (dtbo_off, Part { offset: dtb_off, size: dtb_size })
        }
        _ => (Part { offset: 0, size: 0 }, Part { offset: 0, size: 0 }),
    };

    Ok(BootHeader {
        version,
        page_size,
        header_size,
        kernel: Part { offset: kernel_off, size: kernel_size },
        ramdisk: Part { offset: ramdisk_off, size: ramdisk_size },
        second: Part { offset: second_off, size: second_size },
        dtb,
        dtbo,
        name: cstr(&buf[48..64]),
        cmdline: cstr(&buf[64..576]),
        extra_cmdline: if version == Version::V1 || version == Version::V2 {
            cstr(&buf[1280..1536])
        } else {
            String::new()
        },
    })
}

/// 打开 boot 镜像：读取头 4096 字节解析。
pub fn open<R: RandomRead + ?Sized>(io: &mut R) -> Result<BootHeader> {
    let head = io.read_at(0, 4096)?;
    parse_header(&head)
}

/// 按分区名取原始字节：kernel / ramdisk / second / dtb / dtbo。
pub fn part<R: RandomRead + ?Sized>(io: &mut R, h: &BootHeader, name: &str) -> Result<Vec<u8>> {
    let p = match name {
        "kernel" => h.kernel,
        "ramdisk" => h.ramdisk,
        "second" => h.second,
        "dtb" => h.dtb,
        "dtbo" => h.dtbo,
        _ => return Err(Error::msg(format!("未知 boot 分区: {name}"))),
    };
    if p.size == 0 {
        return Ok(Vec::new());
    }
    io.read_at(p.offset, p.size)
}

/// 解出 ramdisk 的 cpio 条目：读 ramdisk 分区 → 自动解压 → 解析 newc。
pub fn ramdisk_cpio<R: RandomRead + ?Sized>(io: &mut R, h: &BootHeader) -> Result<Vec<crate::archive::cpio::CpioEntry>> {
    let raw = part(io, h, "ramdisk")?;
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let unpacked = crate::compress::decompress_auto(&raw)?;
    crate::archive::cpio::parse(&unpacked)
}

/// 检测 ramdisk 压缩格式（读 ramdisk 头几字节）。
pub fn ramdisk_format<R: RandomRead + ?Sized>(io: &mut R, h: &BootHeader) -> Result<&'static str> {
    if h.ramdisk.size == 0 {
        return Ok("none");
    }
    let head = io.read_at(h.ramdisk.offset, 6)?;
    if head.len() >= 2 && head[0] == 0x1F && head[1] == 0x8B {
        return Ok("gzip");
    }
    if head.len() >= 4 {
        let m = u32::from_le_bytes(head[0..4].try_into().unwrap());
        if m == 0x184C_2102 { return Ok("lz4-legacy"); }
        if m == 0x184D_2204 { return Ok("lz4-frame"); }
    }
    if head.len() >= 6 && head[0..6] == [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00] {
        return Ok("xz");
    }
    Ok("raw")
}

/// 根据 cpio 条目判断 boot / recovery。
pub fn classify(entries: &[crate::archive::cpio::CpioEntry]) -> &'static str {
    for e in entries {
        let n = e.name.as_str();
        if n == "recovery.fstab"
            || n.ends_with("/recovery.fstab")
            || n == "etc/recovery.fstab"
            || n == "sbin/recovery"
            || n == "init.recovery.rc"
        {
            return "recovery";
        }
    }
    "boot"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::MemImage;
    use crate::archive::cpio::CpioEntry;

    fn make_boot(ramdisk: &[u8]) -> Vec<u8> {
        let ps = 2048usize;
        let mut img = vec![0u8; ps * 32];
        img[0..8].copy_from_slice(BOOT_MAGIC);
        img[8..12].copy_from_slice(&(64u32).to_le_bytes()); // kernel_size
        img[16..20].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
        img[20..24].copy_from_slice(&(ps as u32).to_le_bytes()); // header_size
        img[24..28].copy_from_slice(&0u32.to_le_bytes()); // second_size
        img[36..40].copy_from_slice(&(ps as u32).to_le_bytes());
        img[40..44].copy_from_slice(&0u32.to_le_bytes()); // v0
        img[48..55].copy_from_slice(b"test\0\0\0");
        img[64..76].copy_from_slice(b"console=tty\0");
        img[ps..ps + 64].fill(0xAA); // kernel
        let roff = ps + ps; // ramdisk 从第二页开始
        img[roff..roff + ramdisk.len()].copy_from_slice(ramdisk);
        img
    }

    #[test]
    fn parse_v0_header_and_parts() {
        let cpio = crate::archive::cpio::build(&[
            CpioEntry::file("init", b"#!/bin/sh\n".to_vec()),
        ]).unwrap();
        let img = make_boot(&cpio);
        let mut io = MemImage::new(&img);
        let h = open(&mut io).unwrap();
        assert_eq!(h.version, Version::V0);
        assert_eq!(h.page_size, 2048);
        assert_eq!(h.name, "test");
        assert_eq!(h.cmdline, "console=tty");
        let kernel = part(&mut io, &h, "kernel").unwrap();
        assert_eq!(kernel.len(), 64);
        assert!(kernel.iter().all(|&b| b == 0xAA));
        assert_eq!(ramdisk_format(&mut io, &h).unwrap(), "raw");
    }

    #[test]
    fn ramdisk_cpio_parse_and_classify() {
        let cpio = crate::archive::cpio::build(&[
            CpioEntry::file("init", b"x".to_vec()),
            CpioEntry::file("etc/recovery.fstab", b"y".to_vec()),
        ]).unwrap();
        let img = make_boot(&cpio);
        let mut io = MemImage::new(&img);
        let h = open(&mut io).unwrap();
        let entries = ramdisk_cpio(&mut io, &h).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(classify(&entries), "recovery");
    }

    #[test]
    fn gzip_ramdisk() {
        // 手工 gzip（stored）包裹一个 cpio
        let cpio = crate::archive::cpio::build(&[CpioEntry::file("init", b"ok".to_vec())]).unwrap();
        let mut raw = vec![0x01];
        raw.extend_from_slice(&(cpio.len() as u16).to_le_bytes());
        raw.extend_from_slice(&(!(cpio.len() as u16)).to_le_bytes());
        raw.extend_from_slice(&cpio);
        let mut crc = crate::image::sparse::Crc32::new();
        crc.feed(&cpio);
        let mut gz = vec![0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0xff];
        gz.extend_from_slice(&raw);
        gz.extend_from_slice(&crc.finalize().to_le_bytes());
        gz.extend_from_slice(&(cpio.len() as u32).to_le_bytes());

        let img = make_boot(&gz);
        let mut io = MemImage::new(&img);
        let h = open(&mut io).unwrap();
        assert_eq!(ramdisk_format(&mut io, &h).unwrap(), "gzip");
        let entries = ramdisk_cpio(&mut io, &h).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "init");
    }

    #[test]
    fn reject_bad_magic() {
        let img = vec![0u8; 4096];
        let mut io = MemImage::new(&img);
        assert!(open(&mut io).is_err());
    }
}
