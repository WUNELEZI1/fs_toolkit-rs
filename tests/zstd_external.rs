//! ZSTD 解码验证：真实 zstd 向量（Python zstandard 生成）的 RAW / COMPRESSED block 路径。
//! COMPRESSED block 走完整零依赖 FSE + Huffman + 序列解码。

use fs_toolkit::compress::zstd::{ZstdFrame, decompress};
use std::path::PathBuf;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/zstd")
        .join(name)
}

#[test]
fn raw_block_vectors() {
    for name in ["empty", "short"] {
        let data = std::fs::read(fixture(&format!("zstd_{name}_L1.zst"))).unwrap();
        let exp = std::fs::read(fixture(&format!("zstd_{name}_expected.bin"))).unwrap();
        let out = decompress(&data).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(out, exp, "{name}: RAW block 解压不一致");
    }
}

#[test]
fn frame_header_fields() {
    let data = std::fs::read(fixture("zstd_short_L1.zst")).unwrap();
    let f = ZstdFrame::parse(&data).unwrap();
    assert_eq!(f.frame_content_size, Some(21));
    assert!(f.single_segment);
    assert!(!f.has_checksum);
}

#[test]
fn compressed_block_real_vectors() {
    // 真实 COMPRESSED block 向量：短文本/4流/高熵重复/字节全集。
    for name in ["hello", "text", "large", "repeat", "mixed", "erofs"] {
        let zf = format!("comp_{name}.zst");
        let ef = format!("comp_{name}_expected.bin");
        let c = std::fs::read(fixture(&zf)).unwrap();
        let e = std::fs::read(fixture(&ef)).unwrap();
        let out = decompress(&c).unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(out, e, "{name}: COMPRESSED block 解压不一致");
    }
}

#[test]
fn content_checksum_verified() {
    let c = std::fs::read(fixture("comp_checksum.zst")).unwrap();
    let e = std::fs::read(fixture("comp_checksum_expected.bin")).unwrap();
    assert_eq!(decompress(&c).unwrap(), e, "带 checksum 帧应正常解压");

    let bad = std::fs::read(fixture("comp_checksum_bad.zst")).unwrap();
    let err = decompress(&bad).unwrap_err();
    assert!(
        err.message().contains("Checksum"),
        "篡改 checksum 必须被拒: {}",
        err.message()
    );
}
