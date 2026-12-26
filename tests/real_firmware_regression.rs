//! Real-world firmware and archive regression checks.
//!
//! `erofs_plain.img` was produced by erofs-utils 1.8.10 (external project fixture,
//! MIT/Apache-2.0). The remaining samples are generated deterministically here and
//! exercised through the full bytes-boundary API.

mod common;

use fs_toolkit::prelude::*;

#[test]
fn real_erofs_utils_image() {
    let data = common::fixture_bytes("erofs_plain.img");
    let c = FsCollection::new();
    assert_eq!(c.detect_checked(&data).unwrap(), FsKind::Erofs);
    let entries = c.walk_tree(&data).unwrap();
    let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
    assert!(paths.contains(&"conf/message"), "{paths:?}");
    assert!(paths.contains(&"alias"), "{paths:?}");
    assert!(paths.contains(&"current"), "{paths:?}");
    assert_eq!(c.read_file(&data, "conf/message").unwrap(), b"example\n");
    assert_eq!(c.read_file(&data, "alias").unwrap(), b"example\n");
    // Streaming session must agree.
    let mut s = FsSession::open(common::fixture("erofs_plain.img")).unwrap();
    assert_eq!(s.read("current").unwrap(), b"example\n");
}

#[test]
fn cross_codec_roundtrip() {
    let c = FsCollection::new();
    let mut rng = common::Xorshift::new(0xC0FFEE);
    let payload = rng.bytes(4096);
    for codec in ["lz4", "gzip", "deflate", "xz", "bzip2", "zstd"] {
        let compressed = c.compress(codec, &payload).unwrap();
        assert_eq!(c.decompress(&compressed).unwrap(), payload, "codec {codec}");
    }
}

#[test]
fn crypto_cross_check() {
    // HMAC-SHA256 RFC 4231 case 1
    assert_eq!(
        hex(&hmac_sha256(&[0x0b; 20], b"Hi There")),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    // AES-128 FIPS-197
    let key = unhex("000102030405060708090a0b0c0d0e0f");
    let pt = unhex("00112233445566778899aabbccddeeff");
    let ct = ecb_encrypt(&key, &pt).unwrap();
    assert_eq!(hex(&ct), "69c4e0d86a7b0430d8cdb78070b4c55a");
    assert_eq!(ecb_decrypt(&key, &ct).unwrap(), pt);
}

#[test]
fn dtb_and_tar_detection() {
    let dtb = fs_toolkit_image::image::dtb::build_minimal("Test", "vendor,test");
    let tree = fs_toolkit_image::image::dtb::parse(&dtb).unwrap();
    assert_eq!(tree.root.properties.len(), 2);
    // A compressed stream must not be misidentified as an empty TAR.
    let gz = fs_toolkit_archive::compress::gzip_compress(b"hello");
    assert!(fs_toolkit_archive::archive::tar::parse(&gz).is_err());
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
