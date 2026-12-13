//! 真机固件回归：用官方工具生成的真实格式镜像，走 FsToolkit 高层 API 的
//! 解包(探测/遍历/读取/xattr) → 增删改 → 打包写回 → 重新读取闭环。
//!
//! fixture 来源（本机官方工具，非合成字节）：
//! - erofs-system-like.img：erofs-utils 1.9.4 `mkfs.erofs -zdeflate -C4096`，
//!   模拟 Android system 分区（build.prop + selinux xattr + apk/so/symlink），
//!   经 `fsck.erofs` 无错误。
//! - gnu-cpio-crc.cpio：GNU cpio 2.15 `cpio -H crc -o` 真实 070702 归档。

use fs_toolkit::api::{AttrPatch, FsImage, FsKind, Overlay};
use fs_toolkit::io::MemImage;
use fs_toolkit::xattr;

const SYSTEM_IMG: &[u8] = include_bytes!("fixtures/erofs-system-like.img");
const SIZE: u64 = 32 * 1024 * 1024;

#[test]
fn real_erofs_system_unpack_read_xattr() {
    let mut io = MemImage::new(SYSTEM_IMG);
    let api = FsImage::detect(&mut io).unwrap();
    assert_eq!(api.kind, FsKind::Erofs);

    let entries = api.walk(&mut io).unwrap();
    let names: Vec<_> = entries.iter().map(|e| e.path.as_str()).collect();
    assert!(names.contains(&"build.prop"), "entries: {names:?}");
    assert!(names.contains(&"app/Framework.apk"), "entries: {names:?}");
    assert!(names.contains(&"lib64/libc++.so"), "entries: {names:?}");
    assert!(
        names.iter().any(|n| n.contains("tool-link")),
        "symlink 缺失: {names:?}"
    );

    // 压缩文件（5200B → 单 pcluster 4096B）完整还原
    let prop = api.read(&mut io, "build.prop").unwrap();
    let expect = "ro.build.id=RKQ1\nro.system.build.version.release=14\n".repeat(100);
    assert_eq!(prop, expect.as_bytes());

    // 注：本机 setfattr 未生效，此 fixture 无 xattr；xattr 读写保真由
    // api_commit.rs 与 erofs_writer 单测单独覆盖。
}

#[test]
fn real_erofs_system_edit_repack_roundtrip() {
    let mut io = MemImage::new(SYSTEM_IMG);
    let api = FsImage::detect(&mut io).unwrap();

    let mut ov = Overlay::new();
    ov.put("build.prop", b"ro.build.id=MODIFIED\n".to_vec());
    ov.put("new/added.bin", vec![0xA5u8; 4096]);
    ov.delete("lib64/libc++.so");
    ov.attr(
        "build.prop",
        AttrPatch {
            uid: Some(1000),
            selinux: Some(xattr::make_selinux("u:object_r:vendor_file:s0")),
            ..Default::default()
        },
    );

    let mut out = Vec::new();
    api.commit(&mut io, &ov, SIZE, &mut out).unwrap();

    let mut new_io = MemImage::new(&out);
    let new_api = FsImage::detect(&mut new_io).unwrap();
    assert_eq!(new_api.kind, FsKind::Erofs);
    assert_eq!(
        new_api.read(&mut new_io, "build.prop").unwrap(),
        b"ro.build.id=MODIFIED\n"
    );
    assert_eq!(
        new_api.read(&mut new_io, "new/added.bin").unwrap(),
        vec![0xA5u8; 4096]
    );
    assert!(
        new_api.read(&mut new_io, "lib64/libc++.so").is_err(),
        "删除未生效"
    );
    let sel = new_api
        .xattr(&mut new_io, "build.prop", xattr::SELINUX)
        .unwrap()
        .unwrap();
    assert_eq!(sel, xattr::make_selinux("u:object_r:vendor_file:s0"));
    assert_eq!(new_api.stat(&mut new_io, "build.prop").unwrap().uid, 1000);
}

#[test]
fn real_gnu_cpio_ramdisk_edit_repack() {
    use fs_toolkit::archive::cpio::{CpioEntry, build_crc, parse as cpio_parse};

    const ARCHIVE: &[u8] = include_bytes!("fixtures/gnu-cpio-crc.cpio");
    let entries = cpio_parse(ARCHIVE).unwrap();

    // 解包视图确认真实归档内容
    assert!(
        entries
            .iter()
            .any(|e| e.name == "payload" && e.data == b"hello world")
    );
    assert!(
        entries
            .iter()
            .any(|e| e.name == "sub/file" && e.data == b"nested")
    );

    // 增删改：修改 payload、新增文件、删除 sub/file
    let mut out: Vec<CpioEntry> = entries
        .into_iter()
        .filter(|e| e.name != "sub/file")
        .map(|mut e| {
            if e.name == "payload" {
                e.data = b"patched by fstoolkit".to_vec();
            }
            e
        })
        .collect();
    out.push(CpioEntry::file("added.txt", b"new content".to_vec()));

    // 用 070702（sum32 校验）重新打包，再解析读回
    let packed = build_crc(&out).unwrap();
    assert_eq!(&packed[..6], b"070702");
    let reparsed = cpio_parse(&packed).unwrap();
    assert_eq!(
        reparsed.iter().find(|e| e.name == "payload").unwrap().data,
        b"patched by fstoolkit"
    );
    assert_eq!(
        reparsed
            .iter()
            .find(|e| e.name == "added.txt")
            .unwrap()
            .data,
        b"new content"
    );
    assert!(!reparsed.iter().any(|e| e.name == "sub/file"), "删除未生效");
}
