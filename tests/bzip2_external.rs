//! Bzip2 解码器外部验证：Python `bz2.compress` 真实生成的向量（level 1/9），
//! 含空流、短文本、长 run、真实 erofs 镜像、GNU cpio 归档。
//! 另通过 node compressjs 交叉验证全部向量可正确解出。

use fs_toolkit::compress::bzip2::decompress;
use std::path::PathBuf;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/bzip2")
        .join(name)
}

fn check(name: &str, expected: &[u8]) {
    for lvl in [1, 9] {
        let compressed = std::fs::read(fixture(&format!("bz2_{name}_L{lvl}.bz2"))).unwrap();
        let out = decompress(&compressed).unwrap_or_else(|e| panic!("{name} L{lvl}: {e}"));
        assert_eq!(out, expected, "{name} L{lvl}: 解压字节不一致");
    }
}

#[test]
fn real_bzip2_vectors() {
    check("empty", b"");
    check("hello", b"hello world hello world");
    check(
        "repeat",
        &std::fs::read(fixture("repeat_expected.bin")).unwrap(),
    );
    check(
        "erofs",
        &std::fs::read(fixture("erofs_expected.bin")).unwrap(),
    );
    check(
        "cpio",
        &std::fs::read(fixture("cpio_expected.bin")).unwrap(),
    );
}

#[test]
fn corrupted_crc_rejected() {
    let mut compressed = std::fs::read(fixture("bz2_hello_L9.bz2")).unwrap();
    // 篡改数据区中部（EOS magic 之前），CRC 或 Huffman 解码必失败。
    let pos = 20; // BZh9(4) + block magic(6) + CRC(4) + 数据区
    compressed[pos] ^= 0xFF;
    assert!(decompress(&compressed).is_err());
}

#[test]
fn invalid_magic_rejected() {
    assert!(decompress(b"NOTBZh9xxxx").is_err());
    assert!(decompress(b"BZhXjunk").is_err());
}
