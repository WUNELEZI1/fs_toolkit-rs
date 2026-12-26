//! Real-format OTA payload.bin regression: AOSP update_metadata.proto layout,
//! containing REPLACE (uncompressed erofs image) + REPLACE_XZ (xz-compressed image),
//! each op carrying data_sha256. Independently cross-validated with Python hashlib/lzma.
//!
//! The fixture was generated independently by Python according to the authoritative AOSP format (not by this crate's code),
//! so it can catch regressions in protobuf parsing / extent writing / xz decompression / SHA256 verification.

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

    // system: REPLACE, uncompressed erofs system image.
    let sys = p.extract(&mut io, "system").unwrap();
    let sys_exp = std::fs::read(fixture("erofs-system-like.img")).unwrap();
    assert_eq!(sys, sys_exp, "system partition extraction bytes differ");

    // vendor: REPLACE_XZ, extraction after xz decompression must restore the original erofs.
    let ven = p.extract(&mut io, "vendor").unwrap();
    let ven_exp = std::fs::read(fixture("erofs-deflate-compressed.img")).unwrap();
    assert_eq!(
        ven, ven_exp,
        "vendor(REPLACE_XZ) partition extraction bytes differ"
    );
}

#[test]
fn extracted_partition_is_valid_erofs() {
    let mut io = FileImage::open(fixture("ota-payload-real-format.bin")).unwrap();
    let p = Payload::parse(&mut io).unwrap();
    let sys = p.extract(&mut io, "system").unwrap();
    // The extracted image can be recognized as erofs by this crate's high-level API and list the root directory.
    let mem = fs_toolkit::io::MemImage::new(sys);
    let mut mem = mem;
    let img = fs_toolkit::FsImage::detect(&mut mem).unwrap();
    assert_eq!(img.kind, fs_toolkit::FsKind::Erofs);
    let entries = img.walk(&mut mem).unwrap();
    assert!(
        entries.iter().any(|e| e.path == "build.prop"),
        "extracted image is missing build.prop"
    );
}

#[test]
fn sha256_corruption_detected() {
    let mut raw = std::fs::read(fixture("ota-payload-real-format.bin")).unwrap();
    // Tamper with a data byte at the end of the blob; SHA256 verification must fail.
    let n = raw.len();
    raw[n - 1] ^= 0xFF;
    let mut io = fs_toolkit::io::MemImage::new(raw);
    let p = Payload::parse(&mut io).unwrap();
    // system's blob is at the very front and unaffected, so it should still succeed; vendor's is at the end and should fail.
    assert!(p.extract(&mut io, "system").is_ok());
    assert!(p.extract(&mut io, "vendor").is_err());
}

#[test]
fn replace_bz_partition_extract() {
    // The real-device-format payload contains REPLACE_BZ (a bzip2-compressed ramdisk cpio).
    let mut io = FileImage::open(fixture("ota-payload-bzip2.bin")).unwrap();
    let p = Payload::parse(&mut io).unwrap();
    assert_eq!(p.partition_names(), vec!["ramdisk"]);
    let data = p.extract(&mut io, "ramdisk").unwrap();
    let exp = std::fs::read(fixture("gnu-cpio-crc.cpio")).unwrap();
    assert_eq!(data, exp, "REPLACE_BZ partition extraction bytes differ");
}

#[test]
fn replace_zstd_op14_extract() {
    // REPLACE_ZSTD (op=14): a real erofs image compressed with a zstd COMPRESSED block,
    // end-to-end verifying payload protobuf -> zstd decompression -> extent writing -> SHA256.
    let mut io = FileImage::open(fixture("ota-payload-zstd.bin")).unwrap();
    let p = Payload::parse(&mut io).unwrap();
    assert_eq!(p.version, 2);
    assert_eq!(p.partition_names(), vec!["system_zstd"]);
    let out = p.extract(&mut io, "system_zstd").unwrap();
    let exp = std::fs::read(fixture("erofs-zstd-expected.img")).unwrap();
    assert_eq!(out, exp, "REPLACE_ZSTD partition extraction bytes differ");
}

#[test]
fn stream_extract_to_matches_extract() {
    let mut io = FileImage::open(fixture("ota-payload-real-format.bin")).unwrap();
    let p = Payload::parse(&mut io).unwrap();
    for name in ["system", "vendor"] {
        let expect = p.extract(&mut io, name).unwrap();
        let mut out = Vec::new();
        let n = p.extract_to(&mut io, name, &mut out).unwrap();
        assert_eq!(n, expect.len() as u64, "{name}: length");
        assert_eq!(out, expect, "{name}: extract_to bytes differ");
        let mut out2 = Vec::new();
        let n2 = p
            .extract_incremental_to(&mut io, name, None, &mut out2)
            .unwrap();
        assert_eq!(n2, expect.len() as u64);
        assert_eq!(out2, expect, "{name}: extract_incremental_to bytes differ");
    }
}
