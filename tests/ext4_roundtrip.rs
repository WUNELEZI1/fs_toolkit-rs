//! ext4 写→读闭环回归测试：writer 打包后由 reader 读回，验证内容/目录/symlink/xattr。
//! 这是验证移植后的写侧与自研读侧正确性的核心手段（不依赖 ext4 crate）。

use fs_toolkit::fs::ext4::{Ext4Reader, Ext4Writer};
use fs_toolkit::io::MemImage;
use fs_toolkit::traits::{EntryKind, FsReader, FsWriter, Node};
use fs_toolkit::xattr;

fn make_nodes() -> Vec<Node> {
    let mut nodes = Vec::new();
    nodes.push(Node::dir("app"));
    nodes.push(Node::dir("app/lib"));

    let mut build_prop = Node::file(
        "build.prop",
        b"ro.build.version.release=14\nro.product.brand=Test\n".to_vec(),
    );
    build_prop.entry.xattrs.insert(
        xattr::SELINUX.to_string(),
        xattr::make_selinux("u:object_r:system_file:s0"),
    );
    nodes.push(build_prop);

    nodes.push(Node::file("app/base.apk", vec![0xAB; 5000]));
    nodes.push(Node::file("app/lib/foo.so", vec![0xCD; 100]));
    nodes.push(Node::symlink("app/link", "../build.prop"));

    // 一个 >12 extent 的大文件，触发 depth-1 extent tree（>4 extents → 至少 5 块 = 20KB）
    nodes.push(Node::file(
        "large.bin",
        (0..25u8).cycle().take(64 * 1024).collect(),
    ));
    nodes
}

#[test]
fn ext4_write_then_read_roundtrip() {
    let total_size = 32u64 * 1024 * 1024;
    let nodes = make_nodes();

    // 打包到内存
    let mut img = Vec::new();
    let mut writer = Ext4Writer;
    writer
        .build(&nodes, total_size, &mut img)
        .expect("build ext4");
    assert_eq!(
        img.len() as u64,
        total_size,
        "镜像大小应精确等于 total_size"
    );

    // 读回
    let mut mem = MemImage::new(&img);
    let mut reader = Ext4Reader::open(&mut mem).expect("open ext4");

    // 1) 根目录列表
    let root = reader.list("").expect("list root");
    let names: Vec<&str> = root.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"app"), "root 应含 app，实际: {names:?}");
    assert!(names.contains(&"build.prop"), "root 应含 build.prop");
    assert!(names.contains(&"large.bin"), "root 应含 large.bin");

    // 2) 文件内容
    let bp = reader.read("build.prop").expect("read build.prop");
    assert_eq!(bp, b"ro.build.version.release=14\nro.product.brand=Test\n");

    let apk = reader.read("app/base.apk").expect("read base.apk");
    assert_eq!(apk.len(), 5000);
    assert!(apk.iter().all(|&b| b == 0xAB));

    let so = reader.read("app/lib/foo.so").expect("read foo.so");
    assert_eq!(so.len(), 100);
    assert!(so.iter().all(|&b| b == 0xCD));

    // 3) 大文件（extent depth-1）
    let large = reader.read("large.bin").expect("read large.bin");
    assert_eq!(large.len(), 64 * 1024);
    assert!(large[..25].iter().enumerate().all(|(i, &b)| b == i as u8));

    // 4) 符号链接
    let link = reader.stat("app/link").expect("stat symlink");
    assert_eq!(link.kind, EntryKind::Symlink);
    assert_eq!(link.symlink_target.as_deref(), Some("../build.prop"));
    // 通过 symlink 路径读取（跟随）
    let via_link = reader.read("app/link").expect("read via symlink");
    assert_eq!(via_link, bp);

    // 5) selinux xattr
    let sel = reader.xattr("build.prop", xattr::SELINUX).expect("xattr");
    assert!(sel.is_some(), "build.prop 应有 security.selinux");
    assert_eq!(
        xattr::trim_nul(sel.as_ref().unwrap()),
        b"u:object_r:system_file:s0"
    );

    // 6) walk 递归
    let all = reader.walk().expect("walk");
    let paths: Vec<&str> = all.iter().map(|e| e.path.as_str()).collect();
    assert!(
        paths.contains(&"app/lib/foo.so"),
        "walk 应递归到深层文件，实际: {paths:?}"
    );

    // 7) stat 元数据
    let st = reader.stat("app/base.apk").expect("stat");
    assert_eq!(st.size, 5000);
    assert_eq!(st.kind, EntryKind::File);
}

#[test]
fn ext4_empty_fs_build() {
    // 仅根节点的最小镜像，应能成功打包并被 reader 打开
    let nodes = vec![Node::dir("system"), Node::dir("vendor")];
    let total = 16u64 * 1024 * 1024;
    let mut img = Vec::new();
    Ext4Writer
        .build(&nodes, total, &mut img)
        .expect("build minimal");
    let mut mem = MemImage::new(&img);
    let mut reader = Ext4Reader::open(&mut mem).expect("open minimal");
    let all = reader.walk().expect("walk minimal");
    assert_eq!(all.len(), 2, "应有 system 与 vendor 两个目录");
    assert!(all.iter().all(|e| e.kind == EntryKind::Dir));
}
