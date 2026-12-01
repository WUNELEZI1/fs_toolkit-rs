//! erofs chunk-based（datalayout=4）与 fragment（packed inode）回归。
//!
//! fixture 由 erofs-utils 1.7.1 `mkfs.erofs` 生成，`fsck.erofs --extract` 提取的
//! 真实文件作为 oracle，逐字节比对：
//! - `frag-chunk.img`：`--chunksize=4096`，4 字节 blkaddr 数组（无 INDEXES 位），
//!   覆盖单 chunk 文件与 100KB 多 chunk 文件；
//! - `frag-big.img`：`-z lz4 -C65536`，big pcluster + compact index（回归既有能力）；
//! - `allfrag.img`：`-z lz4 -Eall-fragments`，整文件进 packed inode；
//! - `frag.img`：`-z lz4 -Efragments`，小文件整体进 packed、大文件**尾部 pcluster** 进 packed，
//!   packed inode 本身使用 interlaced pcluster。

use fs_toolkit::fs::erofs::ErofsReader;
use fs_toolkit::io::MemImage;
use fs_toolkit::traits::FsReader;

const CHUNK: &[u8] = include_bytes!("fixtures/erofs-layout4/frag-chunk.img");
const BIG_PCLUSTER: &[u8] = include_bytes!("fixtures/erofs-layout4/frag-big.img");
const ALL_FRAG: &[u8] = include_bytes!("fixtures/erofs-layout4/allfrag.img");
const FRAG: &[u8] = include_bytes!("fixtures/erofs-layout4/frag.img");

const EXP_BUILD_PROP: &[u8] = include_bytes!("fixtures/erofs-layout4/expected_build.prop");
const EXP_RANDOM: &[u8] = include_bytes!("fixtures/erofs-layout4/expected_random.bin");
const EXP_SMALL0: &[u8] = include_bytes!("fixtures/erofs-layout4/expected_small0.txt");
const EXP_FRAG_RANDOM: &[u8] = include_bytes!("fixtures/erofs-layout4/expected_frag_random.bin");
const EXP_FRAG_BUILD: &[u8] = include_bytes!("fixtures/erofs-layout4/expected_frag_build.prop");

#[test]
fn chunk_based_layout4_reads_correctly() {
    let mut mem = MemImage::new(CHUNK);
    let mut r = ErofsReader::open(&mut mem).expect("open chunk img");

    // 单 chunk 文件（1440B < 4096）
    assert_eq!(r.read("etc/build.prop").unwrap(), EXP_BUILD_PROP);
    // 多 chunk 文件（100000B，chunkbits=16 → 2 个 chunk）
    assert_eq!(r.read("lib/random.bin").unwrap(), EXP_RANDOM);
    assert!(r.read("etc/small0.txt").unwrap() == EXP_SMALL0);
    assert!(r.walk().unwrap().iter().any(|e| e.path == "etc/build.prop"));
}

#[test]
fn big_pcluster_still_reads_correctly() {
    // 回归：compact index + big pcluster（-C65536）在 layout3 下仍正确。
    let mut mem = MemImage::new(BIG_PCLUSTER);
    let mut r = ErofsReader::open(&mut mem).expect("open big pcluster img");
    assert_eq!(r.read("etc/build.prop").unwrap(), EXP_BUILD_PROP);
    assert_eq!(r.read("lib/random.bin").unwrap(), EXP_RANDOM);
    assert_eq!(r.read("etc/small0.txt").unwrap(), EXP_SMALL0);
    assert!(r.list("/").is_ok());
}

#[test]
fn all_fragments_whole_file_in_packed_inode() {
    // 整文件进 packed inode（map header 最高位 = 1），packed inode 为 interlaced pcluster。
    let mut mem = MemImage::new(ALL_FRAG);
    let mut r = ErofsReader::open(&mut mem).expect("open allfrag img");
    assert_eq!(r.read("etc/small0.txt").unwrap(), EXP_SMALL0);
    assert_eq!(r.read("etc/build.prop").unwrap(), EXP_BUILD_PROP);
    // 100KB 压缩文件：前半是常规 pcluster，尾部 1003B 是 PLAIN 且 clusterofs≠0
    assert_eq!(r.read("lib/random.bin").unwrap(), EXP_RANDOM);
}

#[test]
fn tail_fragment_pcluster_reads_correctly() {
    // -Efragments：小文件整文件进 packed；100KB 大文件仅**尾部 pcluster** 进 packed，
    // fragmentoff 取自 map header 低 32 位（0x1F45）。
    let mut mem = MemImage::new(FRAG);
    let mut r = ErofsReader::open(&mut mem).expect("open frag img");
    assert_eq!(r.read("etc/small0.txt").unwrap(), EXP_SMALL0);
    assert_eq!(r.read("etc/build.prop").unwrap(), EXP_FRAG_BUILD);
    assert_eq!(r.read("lib/random.bin").unwrap(), EXP_FRAG_RANDOM);
    assert!(r.list("/").is_ok());
}
