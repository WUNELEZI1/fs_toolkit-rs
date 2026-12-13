//! erofs 大文件回归：多 pcluster + zstd 跨 block 历史引用。
//!
//! fixture 由 erofs-utils 1.9.4 mkfs.erofs 生成，fsck.erofs 通过。
//! huge.txt = 262144B 高压缩文本，源文件逐字节比对。
//!
//! - multi_deflate：`-zdeflate -C4096`，7 个 pcluster（dump.erofs -e 确证），
//!   每个覆盖 43072B，物理各 1 块；验证 COMPRESSED_COMPACT 多 HEAD 遍历。
//! - multi_zstd：`-zzstd -C4096`，zstd 压缩比 1.56%，整个文件压进 1 块
//!   (4096B)，但解压产生跨多个 128KiB block 的序列；验证 zstd COMPRESSED
//!   block 解码时 match offset 跨 block 引用历史输出（frame 级 history）。

use fs_toolkit::fs::erofs::ErofsReader;
use fs_toolkit::io::MemImage;
use fs_toolkit::traits::FsReader;

const MULTI_DEFLATE: &[u8] = include_bytes!("fixtures/erofs-modern/multi_deflate.img");
const MULTI_ZSTD: &[u8] = include_bytes!("fixtures/erofs-modern/multi_zstd.img");
const EXP_HUGE: &[u8] = include_bytes!("fixtures/erofs-modern/expected_huge.txt");

fn verify(img: &[u8], label: &str) {
    assert_eq!(EXP_HUGE.len(), 262144, "{label} 源文件大小");
    let mut mem = MemImage::new(img);
    let mut r = ErofsReader::open(&mut mem).unwrap_or_else(|e| panic!("{label} open: {e}"));
    let data = r
        .read("huge.txt")
        .unwrap_or_else(|e| panic!("{label} read: {e}"));
    assert_eq!(data.len(), EXP_HUGE.len(), "{label} 解压长度");
    assert_eq!(data, EXP_HUGE, "{label} 内容字节不一致");
}

#[test]
fn multi_pcluster_deflate() {
    verify(MULTI_DEFLATE, "multi_pcluster_deflate");
}

#[test]
fn zstd_cross_block_history() {
    verify(MULTI_ZSTD, "zstd_cross_block_history");
}
