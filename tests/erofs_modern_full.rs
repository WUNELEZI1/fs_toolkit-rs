//! erofs 现代压缩全矩阵回归：erofs-utils 1.9.4 mkfs.erofs 真实镜像。
//!
//! 覆盖：
//! - FLAT_INLINE（layout 2）不可压缩大文件（rand.bin 20000B：4 块主数据区
//!   + 尾部 3616B 内联，i_u.blkaddr 与 inode 尾数据两段拼接）；
//! - COMPRESSED_COMPACT（layout 3）多 cluster 压缩文件（big.txt 20000B）；
//! - deflate(alg=2) 与 zstd(alg=3) 两种压缩算法；
//! - 4KiB / 64KiB 两种 physical cluster size（-C4096 / -C65536）；
//! - COMPRESSED_FULL（layout 1，`-Elegacy-compress`）定长 full index，
//!   deflate/zstd 两种算法。
//!
//! fixture 由 `/tmp/erofs-utils` 的 mkfs.erofs 1.9.4-g7e52cbff 生成，
//! fsck.erofs 全部通过；expected_* 为原始源文件，逐字节比对。

use fs_toolkit::fs::erofs::ErofsReader;
use fs_toolkit::io::MemImage;
use fs_toolkit::traits::FsReader;

const DEFLATE_4K: &[u8] = include_bytes!("fixtures/erofs-modern/deflate_4k.img");
const DEFLATE_64K: &[u8] = include_bytes!("fixtures/erofs-modern/deflate_64k.img");
const ZSTD_4K: &[u8] = include_bytes!("fixtures/erofs-modern/zstd_4k.img");
const ZSTD_64K: &[u8] = include_bytes!("fixtures/erofs-modern/zstd_64k.img");
const LEGACY_DEFLATE: &[u8] = include_bytes!("fixtures/erofs-modern/legacy_deflate.img");
const LEGACY_ZSTD: &[u8] = include_bytes!("fixtures/erofs-modern/legacy_zstd.img");

const EXP_SMALL: &[u8] = include_bytes!("fixtures/erofs-modern/expected_small.txt");
const EXP_BIG: &[u8] = include_bytes!("fixtures/erofs-modern/expected_big.txt");
const EXP_RAND: &[u8] = include_bytes!("fixtures/erofs-modern/expected_rand.bin");
const EXP_MEDIUM: &[u8] = include_bytes!("fixtures/erofs-modern/expected_medium.bin");

fn verify_all(img: &[u8], label: &str) {
    let mut mem = MemImage::new(img);
    let mut r = ErofsReader::open(&mut mem).unwrap_or_else(|e| panic!("{label} open: {e}"));

    // 小 inline 文件（96B，nblocks=1，全走尾部内联）
    assert_eq!(r.read("small.txt").unwrap(), EXP_SMALL, "{label} small.txt");
    // FLAT_INLINE 不可压缩大文件（两段拼接，旧实现只读尾部导致越界）
    assert_eq!(
        r.read("rand.bin").unwrap(),
        EXP_RAND,
        "{label} rand.bin FLAT_INLINE"
    );
    // 多 cluster 压缩文件（压缩算法相关）
    assert_eq!(
        r.read("big.txt").unwrap(),
        EXP_BIG,
        "{label} big.txt compressed"
    );
    // 中等压缩文件（尾部 cluster 不足整块）
    assert_eq!(
        r.read("medium.bin").unwrap(),
        EXP_MEDIUM,
        "{label} medium.bin compressed"
    );
}

#[test]
fn deflate_4k_full_matrix() {
    verify_all(DEFLATE_4K, "deflate_4k");
}

#[test]
fn deflate_64k_full_matrix() {
    verify_all(DEFLATE_64K, "deflate_64k");
}

#[test]
fn zstd_4k_full_matrix() {
    verify_all(ZSTD_4K, "zstd_4k");
}

#[test]
fn zstd_64k_full_matrix() {
    verify_all(ZSTD_64K, "zstd_64k");
}

/// COMPRESSED_FULL（layout 1，mkfs -Elegacy-compress）：定长 8B full index，
/// 与 compact index 变长编码不同。此前 datalayout=1 误走老式 VLE 路径，
/// 把 NONHEAD 的 delta 当 blkaddr 导致静默越界读错数据。
#[test]
fn full_index_deflate_matrix() {
    verify_all(LEGACY_DEFLATE, "full_index_deflate");
}

#[test]
fn full_index_zstd_matrix() {
    verify_all(LEGACY_ZSTD, "full_index_zstd");
}
