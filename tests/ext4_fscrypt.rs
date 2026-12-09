//! ext4 × fscrypt：原始字节名 + 按 inode 寻址 API 回归。
//!
//! fixture 由真实工具链生成（WSL Ubuntu 24.04）：
//! - `mke2fs 1.47.0 -b 1024 -N 32` 造基础镜像（128 / 256 字节 inode 各一份）；
//! - `debugfs ea_set` 写 fscrypt policy xattr（name index **9**）；
//! - 精确改写两处字节：
//!   1) 目录项名字 `cipher` → `\xff\xfeab`（**非法 UTF-8**，模拟 fscrypt 密文名）；
//!   2) xattr entry 的名字 `"9"` → `"c"`（fscrypt 的真实属性名，index 仍是 9）。
//!
//! 两份镜像分别覆盖 policy 的两种布局：
//! - `ext4-128inode`：inode 只有 128 字节 → **无 ibody**，policy 必须走外部 xattr block；
//! - `ext4-256inode`：inode 256 字节 → policy 走 **inline ibody**。

use fs_toolkit::compress::gzip_decompress;
use fs_toolkit::crypto::fscrypt_policy::{FSCRYPT_XATTR_NAME, parse_context};
use fs_toolkit::fs::ext4::Ext4Reader;
use fs_toolkit::io::MemImage;
use fs_toolkit::traits::FsReader;

const IMG_128: &[u8] = include_bytes!("fixtures/ext4-fscrypt/ext4-128inode.img.gz");
const IMG_256: &[u8] = include_bytes!("fixtures/ext4-fscrypt/ext4-256inode.img.gz");
const IMG_EXTENTS: &[u8] = include_bytes!("fixtures/ext4-fscrypt/ext4-extents.img.gz");

/// 非法 UTF-8 的密文文件名（fixture 中的实际字节）。
const CIPHER_NAME: &[u8] = &[0xFF, 0xFE, b'a', b'b'];

fn load(gz: &[u8]) -> Vec<u8> {
    gzip_decompress(gz).expect("解压 fixture")
}

/// 找出名字为原始字节 `raw` 的条目，返回 (inode, 展示名)。
fn find_by_raw(entries: &[fs_toolkit::traits::Entry], raw: &[u8]) -> (u64, String) {
    let e = entries
        .iter()
        .find(|e| e.raw_name() == raw)
        .unwrap_or_else(|| panic!("未找到原始名 {raw:?}"));
    (e.inode, e.name.clone())
}

#[test]
fn invalid_utf8_name_survives_roundtrip() {
    let img = load(IMG_128);
    let mut mem = MemImage::new(&img);
    let mut r = Ext4Reader::open(&mut mem).expect("open ext4");

    let entries = r.list("").expect("list root");
    let (ino, display) = find_by_raw(&entries, CIPHER_NAME);

    // 展示名是 lossy 结果（不可用于定位）。
    assert!(display.contains('\u{FFFD}'), "展示名应为 lossy：{display}");
    assert!(!display.contains("cipher"), "lossy 后不应还原出明文");

    // 原始字节逐字节一致。
    assert_eq!(r.raw_name(ino).expect("raw_name"), CIPHER_NAME);

    // 明文条目不受影响（行为等价）。
    let (plain_ino, plain_name) = find_by_raw(&entries, b"plain.txt");
    assert_eq!(plain_name, "plain.txt");
    assert_eq!(r.raw_name(plain_ino).unwrap(), b"plain.txt");
}

#[test]
fn fscrypt_context_external_block_layout() {
    // 128 字节 inode：无 ibody，policy 在外部 xattr block。
    let img = load(IMG_128);
    let mut mem = MemImage::new(&img);
    let mut r = Ext4Reader::open(&mut mem).expect("open ext4");
    let entries = r.list("").expect("list root");
    let (plain_ino, _) = find_by_raw(&entries, b"plain.txt");

    let ctx = r
        .fscrypt_context_by_inode(plain_ino)
        .expect("fscrypt context")
        .expect("应存在 policy");
    assert_eq!(ctx.len(), 28, "v1 context 应为 28 字节，实际 {}", ctx.len());

    let p = parse_context(&ctx).expect("解析 v1");
    assert_eq!(p.version, 1); // 磁盘 context v1 的 version 是 1
    assert_eq!(p.contents_mode, 1);
    assert_eq!(p.filenames_mode, 1); // fixture 沿用旧值 1，内核 AES-256-CTS 实际为 4
    // 内核布局：8B descriptor（0x11..0x18）放 identifier 低 8 字节，高 8 字节补 0
    let mut expect_id = [0u8; 16];
    expect_id[..8].copy_from_slice(&(0x11u8..0x19).collect::<Vec<u8>>());
    assert_eq!(&p.master_key_identifier[..], &expect_id[..]);
    // 16B nonce = descriptor 之后的 16 字节（0x19..0x20 + 0x31..0x38）
    let mut expect_nonce = (0x19u8..0x21).collect::<Vec<u8>>();
    expect_nonce.extend_from_slice(&(0x31u8..0x39).collect::<Vec<u8>>());
    assert_eq!(p.nonce, expect_nonce);

    // xattr_by_inode 走同一入口，名字就是 "c"。
    let via_xattr = r.xattr_by_inode(plain_ino, FSCRYPT_XATTR_NAME).unwrap();
    assert_eq!(via_xattr.as_deref(), Some(ctx.as_slice()));
}

#[test]
fn fscrypt_context_inline_ibody_layout() {
    // 256 字节 inode：policy 在 inode 内嵌 ibody。
    let img = load(IMG_256);
    let mut mem = MemImage::new(&img);
    let mut r = Ext4Reader::open(&mut mem).expect("open ext4");
    let entries = r.list("").expect("list root");
    let (cipher_ino, _) = find_by_raw(&entries, CIPHER_NAME);

    let ctx = r
        .fscrypt_context_by_inode(cipher_ino)
        .expect("fscrypt context")
        .expect("应存在 policy");
    assert_eq!(ctx.len(), 40, "v2 context 应为 40 字节，实际 {}", ctx.len());

    let p = parse_context(&ctx).expect("解析 v2");
    assert_eq!(p.version, 2);
    assert_eq!(
        &p.master_key_identifier[..],
        &(0x41u8..0x51).collect::<Vec<u8>>()[..]
    );
    assert_eq!(p.nonce.len(), 16);
    // flags = 0x08 → IV_INO_LBLK_64（per-mode key，需要 fs_uuid）
    assert!(p.iv_ino_lblk_64());
    assert!(p.is_per_mode());
}

#[test]
fn fs_uuid_matches_superblock() {
    let img = load(IMG_256);
    let mut mem = MemImage::new(&img);
    let mut r = Ext4Reader::open(&mut mem).expect("open ext4");

    let uuid = r.fs_uuid().expect("fs_uuid");
    // 直接比对镜像超块 0x68..0x78（magic @1024）
    assert_eq!(&uuid[..], &img[1024 + 0x68..1024 + 0x78]);
    assert_eq!(
        uuid,
        [
            0x22, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc,
            0xde, 0xf0
        ]
    );
}

#[test]
fn read_by_inode_matches_path_read() {
    let img = load(IMG_128);
    let mut mem = MemImage::new(&img);
    let mut r = Ext4Reader::open(&mut mem).expect("open ext4");
    let entries = r.list("").expect("list root");
    let (plain_ino, _) = find_by_raw(&entries, b"plain.txt");

    let by_path = r.read("plain.txt").expect("read by path");
    let by_ino = r.read_by_inode(plain_ino).expect("read by inode");
    assert_eq!(by_path, by_ino);
    assert_eq!(by_path, b"hello fscrypt plain\n");
}

#[test]
fn data_units_are_lblk_ordered() {
    let img = load(IMG_128);
    let mut mem = MemImage::new(&img);
    let mut r = Ext4Reader::open(&mut mem).expect("open ext4");
    let entries = r.list("").expect("list root");
    let (plain_ino, _) = find_by_raw(&entries, b"plain.txt");

    let units = r.read_inode_data_units(plain_ino).expect("data units");
    assert!(!units.is_empty(), "应有数据单元");
    // lblk 必须严格升序（碎片化文件靠这个定位）
    for w in units.windows(2) {
        assert!(w[0].0 < w[1].0, "lblk 未升序: {} -> {}", w[0].0, w[1].0);
    }
    // 单元内容拼起来等于文件内容（尾部按 size 截断）
    let bs = 1024u64;
    let mut merged = Vec::new();
    for (lblk, bytes, is_zero) in &units {
        assert!(!is_zero, "普通文件不应有空洞单元 lblk={lblk}");
        assert_eq!(bytes.len() as u64, bs);
        merged.extend_from_slice(bytes);
    }
    let size = r.stat("plain.txt").unwrap().size as usize;
    merged.truncate(size);
    assert_eq!(merged, b"hello fscrypt plain\n");
}

#[test]
fn data_units_handle_hole_unwritten_and_fragmented() {
    // 自造 extent 树（depth=1 索引节点 → 子块叶子）：
    //   lblk 0..1 → 物理块 A（数据 'A'）
    //   lblk 2..3 → 空洞（无 extent）
    //   lblk 4..5 → unwritten extent（读作零）
    //   lblk 6..7 → 物理块 C（数据 'C'）
    //   lblk 8   → 再次映射到 A（碎片）
    let img = load(IMG_EXTENTS);
    let mut mem = MemImage::new(&img);
    let mut r = Ext4Reader::open(&mut mem).expect("open ext4");

    let units = r.read_inode_data_units(12).expect("data units");
    assert_eq!(units.len(), 9, "应有 9 个逻辑块单元");

    // lblk 严格升序
    for w in units.windows(2) {
        assert!(w[0].0 < w[1].0, "lblk 未升序: {} -> {}", w[0].0, w[1].0);
    }

    // 逐块核对内容与零填充标记
    for (lblk, bytes, is_zero) in &units {
        assert_eq!(bytes.len(), 1024, "lblk={lblk} 单元长度应为块大小");
        match *lblk {
            0 | 1 | 8 => {
                assert!(!is_zero, "lblk={lblk} 应为真实数据");
                assert!(bytes.iter().all(|&b| b == b'A'), "lblk={lblk} 内容应为 'A'");
            }
            2 | 3 => {
                assert!(is_zero, "lblk={lblk} 应标记为零填充（hole）");
                assert!(bytes.iter().all(|&b| b == 0));
            }
            4 | 5 => {
                assert!(is_zero, "lblk={lblk} 应标记为零填充（unwritten）");
                assert!(bytes.iter().all(|&b| b == 0));
            }
            6 | 7 => {
                assert!(!is_zero, "lblk={lblk} 应为真实数据");
                assert!(bytes.iter().all(|&b| b == b'C'), "lblk={lblk} 内容应为 'C'");
            }
            other => panic!("意外的 lblk {other}"),
        }
    }
}
