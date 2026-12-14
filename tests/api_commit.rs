//! High-level API end-to-end test: build an image with the low-level writer -> FsImage detect/read -> Overlay modification ->
//! commit rebuild -> reread to verify that add/delete/modify + xattr all took effect.
//! Verify that the "modification loop" is genuinely usable.

use fs_toolkit::api::{AttrPatch, FsImage, FsKind, Overlay};
use fs_toolkit::fs::erofs::ErofsWriter;
use fs_toolkit::fs::ext4::Ext4Writer;
use fs_toolkit::fs::f2fs::F2fsWriter;
use fs_toolkit::io::MemImage;
use fs_toolkit::traits::{FsWriter, Node};
use fs_toolkit::xattr;

const SIZE: u64 = 32 * 1024 * 1024;

fn seed_image() -> Vec<u8> {
    let mut build = Node::file("build.prop", b"ro.build=original\n".to_vec());
    build.entry.xattrs.insert(
        xattr::SELINUX.to_string(),
        xattr::make_selinux("u:object_r:system_file:s0"),
    );
    let nodes = vec![
        build,
        Node::file("keep.txt", b"keep-me".to_vec()),
        Node::file("remove.txt", b"delete-me".to_vec()),
        Node::dir("app"),
        Node::file("app/tool", b"v1".to_vec()),
    ];
    let mut img = Vec::new();
    let mut w = Ext4Writer;
    w.build(&nodes, SIZE, &mut img).unwrap();
    img
}

fn generic_seed_nodes() -> Vec<Node> {
    vec![
        Node::file("build.prop", b"ro.build=original\n".to_vec()),
        Node::file("keep.txt", b"keep-me".to_vec()),
        Node::file("remove.txt", b"delete-me".to_vec()),
        Node::dir("app"),
        Node::file("app/tool", b"v1".to_vec()),
    ]
}

#[test]
fn detect_and_read_via_high_api() {
    let img = seed_image();
    let mut io = MemImage::new(&img);

    let api = FsImage::detect(&mut io).unwrap();
    assert_eq!(api.kind, FsKind::Ext4);

    let entries = api.walk(&mut io).unwrap();
    assert!(entries.iter().any(|e| e.path == "build.prop"));
    assert_eq!(api.read(&mut io, "keep.txt").unwrap(), b"keep-me");

    let sel = api
        .xattr(&mut io, "build.prop", xattr::SELINUX)
        .unwrap()
        .unwrap();
    assert_eq!(sel, xattr::make_selinux("u:object_r:system_file:s0"));
}

#[test]
fn commit_applies_put_delete_attr_and_keeps_rest() {
    let img = seed_image();
    let mut io = MemImage::new(&img);
    let api = FsImage::detect(&mut io).unwrap();

    let mut ov = Overlay::new();
    // Replace an existing file
    ov.put("build.prop", b"ro.build=modified\n".to_vec());
    // Add a new file (deep path, parent directories created automatically)
    ov.put("app/data/new.bin", vec![0x7F; 4096]);
    // Delete a file
    ov.delete("remove.txt");
    // Modify attributes: uid + selinux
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
    assert_eq!(out.len() as u64, SIZE);

    // Re-probe the new image and verify each item
    let mut new_io = MemImage::new(&out);
    let new_api = FsImage::detect(&mut new_io).unwrap();
    assert_eq!(new_api.kind, FsKind::Ext4);

    assert_eq!(
        new_api.read(&mut new_io, "build.prop").unwrap(),
        b"ro.build=modified\n"
    );
    assert_eq!(
        new_api.read(&mut new_io, "app/data/new.bin").unwrap(),
        vec![0x7F; 4096]
    );
    assert_eq!(new_api.read(&mut new_io, "keep.txt").unwrap(), b"keep-me");

    // The deleted file should not exist
    assert!(new_api.read(&mut new_io, "remove.txt").is_err());

    // xattr modification took effect
    let sel = new_api
        .xattr(&mut new_io, "build.prop", xattr::SELINUX)
        .unwrap()
        .unwrap();
    assert_eq!(sel, xattr::make_selinux("u:object_r:vendor_file:s0"));
    let st = new_api.stat(&mut new_io, "build.prop").unwrap();
    assert_eq!(st.uid, 1000);
}

#[test]
fn commit_applies_for_f2fs_and_erofs() {
    let cases: [(FsKind, Box<dyn FsWriter>); 2] = [
        (FsKind::F2fs, Box::new(F2fsWriter::new())),
        (FsKind::Erofs, Box::new(ErofsWriter::new())),
    ];

    for (kind, mut writer) in cases {
        let mut img = Vec::new();
        writer.build(&generic_seed_nodes(), SIZE, &mut img).unwrap();

        let mut io = MemImage::new(&img);
        let api = FsImage::detect(&mut io).unwrap();
        assert_eq!(api.kind, kind);

        let mut ov = Overlay::new();
        ov.put("build.prop", b"ro.build=modified\n".to_vec());
        ov.put("app/data/new.bin", vec![0x7F; 4096]);
        ov.delete("remove.txt");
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
        assert_eq!(new_api.kind, kind);
        assert_eq!(
            new_api.read(&mut new_io, "build.prop").unwrap(),
            b"ro.build=modified\n"
        );
        assert_eq!(
            new_api.read(&mut new_io, "app/data/new.bin").unwrap(),
            vec![0x7F; 4096]
        );
        assert_eq!(new_api.read(&mut new_io, "keep.txt").unwrap(), b"keep-me");
        assert!(new_api.read(&mut new_io, "remove.txt").is_err());
        assert_eq!(new_api.stat(&mut new_io, "build.prop").unwrap().uid, 1000);

        if kind == FsKind::Erofs {
            let sel = new_api
                .xattr(&mut new_io, "build.prop", xattr::SELINUX)
                .unwrap()
                .unwrap();
            assert_eq!(sel, xattr::make_selinux("u:object_r:vendor_file:s0"));
        }
    }
}
