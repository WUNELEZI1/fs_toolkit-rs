//! OTA zip → payload.bin → 分区提取 全链路回归。
//! fixture 由 Python zipfile 独立生成（stored + deflate 两种压缩方式）。

use fs_toolkit::archive::zip::ZipArchive;
use fs_toolkit::image::payload::{Payload, payload_from_zip};
use fs_toolkit::io::{FileImage, MemImage};
use std::path::PathBuf;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

#[test]
fn zip_central_directory_stored() {
    let mut io = FileImage::open(fixture("ota-stored.zip")).unwrap();
    let z = ZipArchive::open(&mut io).unwrap();
    let names = z.names();
    assert!(names.contains(&"payload.bin"));
    assert!(names.contains(&"META-INF/com/android/metadata"));
    // stored 条目 CRC 校验读取。
    let meta = z
        .read(&mut io, "META-INF/com/android/metadata", true)
        .unwrap();
    assert_eq!(meta, b"ota-type=AB\n");
}

#[test]
fn zip_central_directory_deflate() {
    let mut io = FileImage::open(fixture("ota-deflate.zip")).unwrap();
    let z = ZipArchive::open(&mut io).unwrap();
    let e = z.find("payload.bin").unwrap();
    assert_eq!(e.method, 8); // deflate
    let raw = z.read(&mut io, "payload.bin", true).unwrap();
    let exp = std::fs::read(fixture("ota-payload-real-format.bin")).unwrap();
    assert_eq!(raw, exp, "deflate 解压的 payload.bin 与原始不一致");
}

#[test]
fn full_chain_ota_zip_extract_partition() {
    for zip_name in ["ota-stored.zip", "ota-deflate.zip"] {
        let mut io = FileImage::open(fixture(zip_name)).unwrap();
        let bytes = payload_from_zip(&mut io).unwrap();
        let mut mem = MemImage::new(bytes);
        let p = Payload::parse(&mut mem).unwrap();
        assert_eq!(p.partition_names(), vec!["system", "vendor"]);
        let sys = p.extract(&mut mem, "system").unwrap();
        let exp = std::fs::read(fixture("erofs-system-like.img")).unwrap();
        assert_eq!(sys, exp, "{zip_name}: system 分区提取字节不一致");
        let ven = p.extract(&mut mem, "vendor").unwrap();
        let exp = std::fs::read(fixture("erofs-deflate-compressed.img")).unwrap();
        assert_eq!(ven, exp, "{zip_name}: vendor(REPLACE_XZ) 提取字节不一致");
    }
}

#[test]
fn zip_crc_corruption_detected() {
    let mut raw = std::fs::read(fixture("ota-stored.zip")).unwrap();
    // 篡改 payload.bin 数据区中部一个字节（避开 EOCD/CD），CRC 校验须失败。
    // stored zip 的 payload.bin 数据在文件前部，取偏移 2000 改一个字节。
    raw[2000] ^= 0xFF;
    let mut io = MemImage::new(raw);
    let z = ZipArchive::open(&mut io).unwrap();
    assert!(z.read(&mut io, "payload.bin", true).is_err());
}
