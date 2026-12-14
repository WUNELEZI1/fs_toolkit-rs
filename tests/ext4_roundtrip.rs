//! ext4 write-to-read loopback regression: writer packs, reader reads back, verifying content/directory/symlink/xattr.
//! This is the core means of verifying the correctness of the ported write side and the in-house read side (no ext4 crate dependency).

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

    // A large file with >12 extents, triggering a depth-1 extent tree (>4 extents -> at least 5 blocks = 20KB)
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

    // Pack into memory
    let mut img = Vec::new();
    let mut writer = Ext4Writer;
    writer
        .build(&nodes, total_size, &mut img)
        .expect("build ext4");
    assert_eq!(
        img.len() as u64,
        total_size,
        "image size should be exactly total_size"
    );

    // Read back
    let mut mem = MemImage::new(&img);
    let mut reader = Ext4Reader::open(&mut mem).expect("open ext4");

    // 1) root directory listing
    let root = reader.list("").expect("list root");
    let names: Vec<&str> = root.iter().map(|e| e.name.as_str()).collect();
    assert!(
        names.contains(&"app"),
        "root should contain app, got: {names:?}"
    );
    assert!(
        names.contains(&"build.prop"),
        "root should contain build.prop"
    );
    assert!(
        names.contains(&"large.bin"),
        "root should contain large.bin"
    );

    // 2) file contents
    let bp = reader.read("build.prop").expect("read build.prop");
    assert_eq!(bp, b"ro.build.version.release=14\nro.product.brand=Test\n");

    let apk = reader.read("app/base.apk").expect("read base.apk");
    assert_eq!(apk.len(), 5000);
    assert!(apk.iter().all(|&b| b == 0xAB));

    let so = reader.read("app/lib/foo.so").expect("read foo.so");
    assert_eq!(so.len(), 100);
    assert!(so.iter().all(|&b| b == 0xCD));

    // 3) large file (extent depth-1)
    let large = reader.read("large.bin").expect("read large.bin");
    assert_eq!(large.len(), 64 * 1024);
    assert!(large[..25].iter().enumerate().all(|(i, &b)| b == i as u8));

    // 4) symbolic link
    let link = reader.stat("app/link").expect("stat symlink");
    assert_eq!(link.kind, EntryKind::Symlink);
    assert_eq!(link.symlink_target.as_deref(), Some("../build.prop"));
    // Read through the symlink path (follow)
    let via_link = reader.read("app/link").expect("read via symlink");
    assert_eq!(via_link, bp);

    // 5) selinux xattr
    let sel = reader.xattr("build.prop", xattr::SELINUX).expect("xattr");
    assert!(sel.is_some(), "build.prop should have security.selinux");
    assert_eq!(
        xattr::trim_nul(sel.as_ref().unwrap()),
        b"u:object_r:system_file:s0"
    );

    // 6) walk recursion
    let all = reader.walk().expect("walk");
    let paths: Vec<&str> = all.iter().map(|e| e.path.as_str()).collect();
    assert!(
        paths.contains(&"app/lib/foo.so"),
        "walk should recurse into deep files, got: {paths:?}"
    );

    // 7) stat metadata
    let st = reader.stat("app/base.apk").expect("stat");
    assert_eq!(st.size, 5000);
    assert_eq!(st.kind, EntryKind::File);
}

#[test]
fn ext4_empty_fs_build() {
    // A minimal image with only the root node should pack successfully and be opened by the reader
    let nodes = vec![Node::dir("system"), Node::dir("vendor")];
    let total = 16u64 * 1024 * 1024;
    let mut img = Vec::new();
    Ext4Writer
        .build(&nodes, total, &mut img)
        .expect("build minimal");
    let mut mem = MemImage::new(&img);
    let mut reader = Ext4Reader::open(&mut mem).expect("open minimal");
    let all = reader.walk().expect("walk minimal");
    assert_eq!(
        all.len(),
        2,
        "should have two directories, system and vendor"
    );
    assert!(all.iter().all(|e| e.kind == EntryKind::Dir));
}
