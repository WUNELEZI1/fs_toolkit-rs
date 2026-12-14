//! erofs layout 3 modern compression regression: real image generated with erofs-utils mkfs.erofs -zdeflate.
//! Fixture source: mkfs.erofs 1.9.4-g7e52cbff, `-zdeflate -C4096`,
//! containing inline directories, regular files, and a single-pcluster deflate-compressed file (14523B -> 4096B).

use fs_toolkit::fs::erofs::ErofsReader;
use fs_toolkit::io::MemImage;
use fs_toolkit::traits::FsReader;

const IMG: &[u8] = include_bytes!("fixtures/erofs-deflate-compressed.img");

fn expected_data() -> Vec<u8> {
    let mut exp = b"RO_BUILD=erofs_compress_test\n".repeat(500);
    exp.extend_from_slice(b"TAIL-MARKER-1234567890\n");
    exp
}

#[test]
fn erofs_modern_deflate_walk_and_read() {
    let mut mem = MemImage::new(IMG);
    let mut r = ErofsReader::open(&mut mem).expect("open erofs compressed");
    let entries = r.walk().expect("walk");
    let names: Vec<_> = entries.iter().map(|e| e.path.as_str()).collect();
    assert!(names.contains(&"dir/data.txt"), "entries: {names:?}");
    assert!(names.contains(&"plain.txt"), "entries: {names:?}");
    assert_eq!(r.read("plain.txt").unwrap(), b"hello plain world\n");
    assert_eq!(r.read("dir/data.txt").unwrap(), expected_data());
}

#[test]
fn erofs_modern_deflate_stat() {
    let mut mem = MemImage::new(IMG);
    let mut r = ErofsReader::open(&mut mem).unwrap();
    let st = r.stat("dir/data.txt").unwrap();
    assert_eq!(st.size, expected_data().len() as u64);
    assert_eq!(st.mode & 0xF000, 0x8000);
}
