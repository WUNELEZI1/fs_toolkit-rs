//! 真实格式 OTA payload.bin 回归：AOSP update_metadata.proto 布局，
//! 含 REPLACE（未压缩 erofs 镜像）+ REPLACE_XZ（xz 压缩镜像），
//! 每个 op 带 data_sha256。用 Python hashlib/lzma 独立交叉验证。
//!
//! fixture 由 Python 按 AOSP 权威格式独立生成（非本 crate 代码），
//! 因此可捕获 protobuf 解析 / extent 写入 / xz 解压 / SHA256 校验的回归。

use std::path::PathBuf;

use fs_toolkit::image::payload::Payload;
use fs_toolkit::io::FileImage;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

#[test]
fn real_format_payload_parse_and_extract() {
    let mut io = FileImage::open(fixture("ota-payload-real-format.bin")).unwrap();
    let p = Payload::parse(&mut io).unwrap();
    assert_eq!(p.version, 2);
    assert_eq!(p.manifest.block_size, 4096);
    assert_eq!(p.manifest.security_patch_level, "2026-11-24");
    assert!(!p.manifest.partial_update);
    assert_eq!(p.partition_names(), vec!["system", "vendor"]);

    // system: REPLACE，未压缩 erofs 系统镜像。
    let sys = p.extract(&mut io, "system").unwrap();
    let sys_exp = std::fs::read(fixture("erofs-system-like.img")).unwrap();
    assert_eq!(sys, sys_exp, "system 分区提取字节不一致");

    // vendor: REPLACE_XZ，xz 压缩后提取须还原为原始 erofs。
    let ven = p.extract(&mut io, "vendor").unwrap();
    let ven_exp = std::fs::read(fixture("erofs-deflate-compressed.img")).unwrap();
    assert_eq!(ven, ven_exp, "vendor(REPLACE_XZ) 分区提取字节不一致");
}

#[test]
fn extracted_partition_is_valid_erofs() {
    let mut io = FileImage::open(fixture("ota-payload-real-format.bin")).unwrap();
    let p = Payload::parse(&mut io).unwrap();
    let sys = p.extract(&mut io, "system").unwrap();
    // 提取出的镜像能被本 crate 高层 API 识别为 erofs 并列出根目录。
    let mem = fs_toolkit::io::MemImage::new(sys);
    let mut mem = mem;
    let img = fs_toolkit::FsImage::detect(&mut mem).unwrap();
    assert_eq!(img.kind, fs_toolkit::FsKind::Erofs);
    let entries = img.walk(&mut mem).unwrap();
    assert!(
        entries.iter().any(|e| e.path == "build.prop"),
        "提取镜像缺 build.prop"
    );
}

#[test]
fn sha256_corruption_detected() {
    let mut raw = std::fs::read(fixture("ota-payload-real-format.bin")).unwrap();
    // 篡改末尾 blob 数据字节，SHA256 校验必须失败。
    let n = raw.len();
    raw[n - 1] ^= 0xFF;
    let mut io = fs_toolkit::io::MemImage::new(raw);
    let p = Payload::parse(&mut io).unwrap();
    // system 的 blob 在最前，未受影响，应仍成功；vendor 在末尾，应失败。
    assert!(p.extract(&mut io, "system").is_ok());
    assert!(p.extract(&mut io, "vendor").is_err());
}

#[test]
fn replace_bz_partition_extract() {
    // 真机格式 payload 含 REPLACE_BZ（bzip2 压缩的 ramdisk cpio）。
    let mut io = FileImage::open(fixture("ota-payload-bzip2.bin")).unwrap();
    let p = Payload::parse(&mut io).unwrap();
    assert_eq!(p.partition_names(), vec!["ramdisk"]);
    let data = p.extract(&mut io, "ramdisk").unwrap();
    let exp = std::fs::read(fixture("gnu-cpio-crc.cpio")).unwrap();
    assert_eq!(data, exp, "REPLACE_BZ 分区提取字节不一致");
}

#[test]
fn replace_zstd_op14_extract() {
    // REPLACE_ZSTD(op=14)：zstd COMPRESSED block 压缩的真实 erofs 镜像，
    // 端到端验证 payload protobuf → zstd 解压 → extent 写入 → SHA256。
    let mut io = FileImage::open(fixture("ota-payload-zstd.bin")).unwrap();
    let p = Payload::parse(&mut io).unwrap();
    assert_eq!(p.version, 2);
    assert_eq!(p.partition_names(), vec!["system_zstd"]);
    let out = p.extract(&mut io, "system_zstd").unwrap();
    let exp = std::fs::read(fixture("erofs-zstd-expected.img")).unwrap();
    assert_eq!(out, exp, "REPLACE_ZSTD 分区提取字节不一致");
}
