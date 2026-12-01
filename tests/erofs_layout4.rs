//! erofs chunk-based（datalayout=4）与 fragment 边界回归。
//!
//! fixture 由 erofs-utils 1.7.1 `mkfs.erofs` 生成，`fsck.erofs` / `dump.erofs -e` 作为 oracle：
//! - `frag-chunk.img`：`--chunksize=4096`，4 字节 blkaddr 数组（无 INDEXES 位），
//!   覆盖单 chunk 文件与 100KB 多 chunk 文件；
//! - `frag-big.img`：`-z lz4 -C65536`，big pcluster + compact index（回归既有能力）；
//! - `allfrag.img`：`-z lz4 -Eall-fragments`，packed inode 使用 interlaced pcluster，
//!   必须明确报错而不是返回部分正确数据。

use fs_toolkit::fs::erofs::ErofsReader;
use fs_toolkit::io::MemImage;
use fs_toolkit::traits::FsReader;

const CHUNK: &[u8] = include_bytes!("fixtures/erofs-layout4/frag-chunk.img");
const BIG_PCLUSTER: &[u8] = include_bytes!("fixtures/erofs-layout4/frag-big.img");
const ALL_FRAG: &[u8] = include_bytes!("fixtures/erofs-layout4/allfrag.img");

const EXP_BUILD_PROP: &[u8] = include_bytes!("fixtures/erofs-layout4/expected_build.prop");
const EXP_RANDOM: &[u8] = include_bytes!("fixtures/erofs-layout4/expected_random.bin");
const EXP_SMALL0: &[u8] = include_bytes!("fixtures/erofs-layout4/expected_small0.txt");

#[test]
fn chunk_based_layout4_reads_correctly() {
    let mut mem = MemImage::new(CHUNK);
    let mut r = ErofsReader::open(&mut mem).expect("open chunk img");

    // 单 chunk 文件（1440B < 4096）
    assert_eq!(r.read("etc/build.prop").unwrap(), EXP_BUILD_PROP);
    // 多 chunk 文件（100000B，chunkbits=16 → 2 个 chunk）
    assert_eq!(r.read("lib/random.bin").unwrap(), EXP_RANDOM);
    // 目录遍历在 layout4 下也应正常
    let entries = r.walk().unwrap();
    assert!(entries.iter().any(|e| e.path == "etc/build.prop"));
}

#[test]
fn big_pcluster_still_reads_correctly() {
    // 回归：compact index + big pcluster（-C65536）在 layout3 下仍正确。
    let mut mem = MemImage::new(BIG_PCLUSTER);
    let mut r = ErofsReader::open(&mut mem).expect("open big pcluster img");
    assert_eq!(r.read("etc/build.prop").unwrap(), EXP_BUILD_PROP);
    assert_eq!(r.read("lib/random.bin").unwrap(), EXP_RANDOM);
    assert_eq!(r.read("etc/small0.txt").unwrap(), EXP_SMALL0);
}

#[test]
fn fragment_packed_inode_interlaced_rejected() {
    // all-fragments 的 packed inode 使用 interlaced pcluster；必须明确报错，
    // 绝不能返回部分正确的数据（前 98% 正确、尾部为 0 的静默错误更危险）。
    let mut mem = MemImage::new(ALL_FRAG);
    let mut r = ErofsReader::open(&mut mem).expect("open allfrag img");
    let err = r.read("etc/small0.txt").unwrap_err();
    assert!(
        err.message().contains("interlaced"),
        "应报 interlaced 不支持，实际: {}",
        err.message()
    );
    // 目录遍历不受影响（只读元数据）
    assert!(r.list("/").is_ok());
}
