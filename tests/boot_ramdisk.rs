//! Real ramdisk / boot / vendor_boot editing regression tests (P0-2, P0-3, P0-4).

use fs_toolkit::archive::cpio::{self, CpioEditor, CpioEntry};
use fs_toolkit::image::{bootimg, vboot};
use fs_toolkit::io::MemImage;

const REAL_RAMDISK: &[u8] = include_bytes!("fixtures/nexus5x_ramdisk_trimmed.cpio");

#[test]
fn real_ramdisk_edit_preserves_metadata_and_order() {
    let orig = cpio::parse(REAL_RAMDISK).unwrap();
    assert_eq!(orig.len(), 42);
    let mut ed = CpioEditor::from_bytes(REAL_RAMDISK).unwrap();
    assert_eq!(ed.format(), cpio::CpioFormat::Newc);

    // Modify one real text entry, add files/dirs/symlink/hardlink.
    let before_rc = ed.get("/init.rc").unwrap_err(); // absolute is rejected even on lookup
    assert!(before_rc.to_string().contains("absolute"));
    let init_rc = ed.get("init.rc").unwrap().unwrap().clone();
    assert_eq!(init_rc.mode, 0o100750);
    assert_eq!(init_rc.ino, 300014);
    let inject = "\n# fstool_tcp_marker\non property:sys.boot_completed=1 start adbd\n";
    let changed = ed
        .append_text_once("init.rc", "fstool_tcp_marker", inject)
        .unwrap();
    assert!(changed);
    assert!(
        !ed.append_text_once("init.rc", "fstool_tcp_marker", inject)
            .unwrap()
    );
    // Internal newc archive text marker is checked using raw content not marker? append_text_once checks marker text.
    ed.add_file(
        "overlay.d/sbin/adb_tcp.sh",
        b"#!/system/bin/sh\nsetprop service.adb.tcp.port 5555\n".to_vec(),
    )
    .unwrap();
    ed.mkdir(".backup").unwrap();
    ed.add_file(
        ".backup/.magisk",
        b"KEEPVERITY=true\nKEEPFORCEENCRYPT=true\n".to_vec(),
    )
    .unwrap();
    ed.add_symlink("sbin/adb_tcp", "/overlay.d/sbin/adb_tcp.sh")
        .unwrap();

    let rebuilt = ed.build().unwrap();
    assert_eq!(&rebuilt[..6], b"070701");
    let back = cpio::parse(&rebuilt).unwrap();
    assert_eq!(back.len(), orig.len() + 4);
    // All original 42 entries remain in identical order with identical metadata & data
    for (o, b) in orig.iter().zip(back.iter()) {
        assert_eq!(o.name, b.name);
        assert_eq!(o.mode, b.mode);
        assert_eq!(o.uid, b.uid);
        assert_eq!(o.gid, b.gid);
        assert_eq!(o.nlink, b.nlink);
        assert_eq!(o.mtime, b.mtime);
        assert_eq!(o.ino, b.ino);
        if o.name != "init.rc" {
            assert_eq!(o.data, b.data, "data changed for {}", o.name);
        }
    }
    let edited_rc = back.iter().find(|e| e.name == "init.rc").unwrap();
    assert_eq!(edited_rc.data, ed.get("init.rc").unwrap().unwrap().data);
    assert!(String::from_utf8_lossy(&edited_rc.data).contains("start adbd"));
    let magisk = back.iter().find(|e| e.name == ".backup/.magisk").unwrap();
    assert_eq!(magisk.mode, 0o100644);
    assert_eq!(magisk.data, b"KEEPVERITY=true\nKEEPFORCEENCRYPT=true\n");
    let sh = back.iter().find(|e| e.name == "sbin/adb_tcp").unwrap();
    assert!(sh.is_symlink());
    assert_eq!(sh.data, b"/overlay.d/sbin/adb_tcp.sh");
    let overlay = back
        .iter()
        .find(|e| e.name == "overlay.d/sbin/adb_tcp.sh")
        .unwrap();
    assert_eq!(overlay.mode, 0o100644);
}

#[test]
fn magisk_style_layout_with_hardlinks_and_uid() {
    // Build a Magisk-like ramdisk: overlay.d/sbin scripts, .backup backup, hard-linked magisk binaries.
    let magisk_bin = CpioEntry::file("sbin/magisk", vec![0x7F, b'E', b'L', b'F', 1, 2, 3, 4]);
    let mut magisk_a = magisk_bin.clone();
    magisk_a.mode = 0o100750;
    magisk_a.uid = 0;
    magisk_a.gid = 0;
    magisk_a.ino = 7777;
    magisk_a.nlink = 2;
    let mut magisk_b = CpioEntry::hardlink("sbin/su", &magisk_a);
    magisk_b.mode = magisk_a.mode;
    magisk_b.data = magisk_a.data.clone();
    let init = CpioEntry::file("init", b"#!/system/bin/sh\n# original init\n".to_vec());
    let original = cpio::build(&[
        CpioEntry::dir("sbin"),
        magisk_a.clone(),
        magisk_b,
        init,
        CpioEntry::dir("overlay.d"),
        CpioEntry::dir("overlay.d/sbin"),
    ])
    .unwrap();

    let mut ed = CpioEditor::from_bytes(&original).unwrap();
    // Idempotent marker injection simulating mtkclient injecting into overlay.d/sbin/xxx.rc
    ed.add_file(
        "overlay.d/sbin/disable_verity.rc",
        b"on early-init\n".to_vec(),
    )
    .unwrap();
    assert!(
        ed.append_text_once(
            "overlay.d/sbin/disable_verity.rc",
            "setprop",
            "setprop service.adb.tcp.port 5555\n"
        )
        .unwrap()
    );
    assert!(
        !ed.append_text_once(
            "overlay.d/sbin/disable_verity.rc",
            "setprop",
            "setprop service.adb.tcp.port 5555\n"
        )
        .unwrap()
    );
    ed.mkdir(".backup").unwrap();
    ed.add_file(
        ".backup/init",
        b"#!/system/bin/sh\n# original init\n".to_vec(),
    )
    .unwrap();
    ed.mkdir(".backup/.magisk").ok(); // directory vs file conflict test below

    // Replace hard-linked magisk binary content once -> both links reflect it
    ed.replace_file("sbin/magisk", vec![0x7F, b'E', b'L', b'F', 9, 9])
        .unwrap();
    let out = ed.build().unwrap();
    let back = cpio::parse(&out).unwrap();
    let a = back.iter().find(|e| e.name == "sbin/magisk").unwrap();
    let b = back.iter().find(|e| e.name == "sbin/su").unwrap();
    assert_eq!(a.data, vec![0x7F, b'E', b'L', b'F', 9, 9]);
    assert_eq!(b.data, a.data);
    assert_eq!(a.ino, 7777);
    assert_eq!(b.ino, 7777);
    assert_eq!(a.nlink, 2);
    assert_eq!(b.nlink, 2);
    // conflict: .backup/.magisk already exists as file, mkdir must fail
    let mut ed2 = CpioEditor::from_bytes(&out).unwrap();
    assert!(ed2.mkdir(".backup/.magisk").is_err());
}

#[test]
fn init_boot_v4_unpack_repack_and_pack_from_parts() {
    let cpio_bytes = cpio::build(&[
        CpioEntry::dir("system"),
        CpioEntry::file("init", b"#!/system/bin/sh\necho init\n".repeat(10)),
        CpioEntry::file("system/build.prop", b"ro.build.type=userdebug\n".to_vec()),
    ])
    .unwrap();
    let mut h = bootimg::BootHeader {
        version: bootimg::Version::V4,
        page_size: 4096,
        header_size: 1584,
        kernel: bootimg::Part::default(),
        ramdisk: bootimg::Part::default(),
        second: bootimg::Part::default(),
        dtb: bootimg::Part::default(),
        dtbo: bootimg::Part::default(),
        signature: bootimg::Part::default(),
        name: String::new(),
        cmdline: "androidboot.hardware=qcom androidboot.console=ttyMSM0".into(),
        extra_cmdline: String::new(),
        os_version: 0x1E00_0000,
        kernel_addr: 0,
        ramdisk_addr: 0,
        second_addr: 0,
        tags_addr: 0,
        dtb_addr: 0,
        recovery_dtbo_offset: 0,
        id: [0; 8],
        reserved: [0; 4],
    };
    let parts = bootimg::BootParts::from_ramdisk_cpio(cpio_bytes.clone());
    let opts = bootimg::PackOptions {
        ramdisk_compression: bootimg::RamdiskCompression::Gzip,
        ..bootimg::PackOptions::default()
    };
    let img = bootimg::pack_from_parts(&h, &parts, &opts).unwrap();
    // Open & unpack directory flow
    let dir = std::env::temp_dir().join(format!("fstool-initboot-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut io = MemImage::new(&img);
    let hdr = bootimg::unpack(&mut io, &dir).unwrap();
    assert_eq!(hdr.version, bootimg::Version::V4);
    assert_eq!(hdr.kernel.size, 0);
    assert!(hdr.ramdisk.size > 0);
    assert!(!dir.join("kernel").exists());
    assert!(dir.join("ramdisk").exists());
    assert!(dir.join("ramdisk.cpio").exists());
    assert_eq!(std::fs::read(dir.join("ramdisk.cpio")).unwrap(), cpio_bytes);

    // Edit cpio, drop old ramdisk, repack
    let mut ed = CpioEditor::from_bytes(&std::fs::read(dir.join("ramdisk.cpio")).unwrap()).unwrap();
    ed.add_file("system/adb_enable", b"1".to_vec()).unwrap();
    std::fs::write(dir.join("ramdisk.cpio"), ed.build().unwrap()).unwrap();
    std::fs::remove_file(dir.join("ramdisk")).unwrap();
    let out = dir.join("repacked.img");
    bootimg::repack(&dir, &out).unwrap();
    let bytes = std::fs::read(&out).unwrap();
    let mut io2 = MemImage::new(&bytes);
    let h2 = bootimg::open(&mut io2).unwrap();
    assert_eq!(h2.version, bootimg::Version::V4);
    assert_eq!(h2.page_size, 4096);
    assert_eq!(h2.header_size, 1584);
    assert_eq!(bootimg::ramdisk_format(&mut io2, &h2).unwrap(), "gzip");
    let entries = bootimg::ramdisk_cpio(&mut io2, &h2).unwrap();
    assert!(entries.iter().any(|e| e.name == "system/adb_enable"));

    // pack_from_parts with v4 signature present and dropped
    let mut parts_sig = parts;
    parts_sig.ramdisk = cpio_bytes;
    parts_sig.signature = vec![0xAB; 2048];
    let mut opts_sig = opts.clone();
    opts_sig.keep_signature = true;
    let with_sig = bootimg::pack_from_parts(&h, &parts_sig, &opts_sig).unwrap();
    let h_sig = bootimg::parse_header(&with_sig).unwrap();
    assert_eq!(h_sig.signature.size, 2048);
    assert_eq!(h_sig.signature.offset % 4096, 0);
    opts_sig.keep_signature = false;
    let no_sig = bootimg::pack_from_parts(&h, &parts_sig, &opts_sig).unwrap();
    assert_eq!(bootimg::parse_header(&no_sig).unwrap().signature.size, 0);
    // Modern header requires page_size 4096
    h.page_size = 2048;
    assert!(bootimg::pack_from_parts(&h, &parts_sig, &opts).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn vendor_boot_v4_fragment_edit_and_bootconfig_roundtrip() {
    let c1 = cpio::build(&[CpioEntry::file("init", b"init v1\n".to_vec())]).unwrap();
    let c2 = cpio::build(&[CpioEntry::file("dlkm.ko", vec![42u8; 200])]).unwrap();
    let frags = vec![
        vboot::VendorRamdiskFragment::from_cpio(
            &cpio::parse(&c1).unwrap(),
            "platform",
            vboot::RamdiskType::Platform,
            [7; 16],
            "lz4-frame",
        )
        .unwrap(),
        vboot::VendorRamdiskFragment::from_cpio(
            &cpio::parse(&c2).unwrap(),
            "dlkm",
            vboot::RamdiskType::Dlkm,
            [9; 16],
            "gzip",
        )
        .unwrap(),
    ];
    let (vr, table) = vboot::build_vendor_ramdisk_and_table(&frags, 0).unwrap();
    let mut bc = vboot::BootConfig::parse(b"androidboot.hardware=qcom\n").unwrap();
    bc.set("androidboot.adb_port", "5555").unwrap();
    let bc_bytes = bc.to_bytes();
    let h = vboot::VendorBootHeader {
        version: 4,
        page_size: 4096,
        header_size: 2128,
        kernel_addr: 0x8000,
        ramdisk_addr: 0x1000000,
        tags_addr: 0x100,
        dtb_addr: 0x1F00000,
        name: "vndr".into(),
        cmdline: "console=ttyMSM0".into(),
        vendor_ramdisk: vboot::Part::default(),
        dtb: vboot::Part::default(),
        table: vboot::Part::default(),
        bootconfig: vboot::Part::default(),
        table_entry_num: 0,
        table_entry_size: 0,
    };
    let img = vboot::pack_from_parts(&h, &vr, &[0xDE; 512], &table, &bc_bytes).unwrap();
    let mut io = MemImage::new(&img);
    let hdr = vboot::open(&mut io).unwrap();
    let mut fs = vboot::unpack_ramdisk_fragments(&mut io, &hdr).unwrap();
    assert_eq!(fs.len(), 2);
    assert_eq!(fs[0].format, "lz4-frame");
    assert_eq!(fs[1].format, "gzip");
    let mut ed = CpioEditor::from_bytes(&fs[0].cpio_bytes().unwrap()).unwrap();
    ed.add_file("adb_on", b"1".to_vec()).unwrap();
    fs[0].replace_cpio(ed.entries()).unwrap();
    assert_eq!(fs[0].format, "lz4-frame");
    let (vr2, table2) = vboot::build_vendor_ramdisk_and_table(&fs, 0).unwrap();
    let bc2 = {
        let raw = vboot::part(&mut io, &hdr, "bootconfig").unwrap();
        let mut c = vboot::BootConfig::parse(&raw).unwrap();
        assert_eq!(c.get("androidboot.adb_port"), Some("5555"));
        c.set("androidboot.tcp", "5555").unwrap();
        c.to_bytes()
    };
    let mut hdr2 = hdr.clone();
    let img2 = vboot::pack_from_parts(&hdr2, &vr2, &[0xDE; 512], &table2, &bc2).unwrap();
    let mut io2 = MemImage::new(&img2);
    let h3 = vboot::open(&mut io2).unwrap();
    assert_eq!(h3.table_entry_num, 2);
    let fs3 = vboot::unpack_ramdisk_fragments(&mut io2, &h3).unwrap();
    assert!(
        fs3[0]
            .parse_cpio()
            .unwrap()
            .iter()
            .any(|e| e.name == "adb_on")
    );
    let bc3 = vboot::BootConfig::parse(&vboot::part(&mut io2, &h3, "bootconfig").unwrap()).unwrap();
    assert_eq!(bc3.get("androidboot.adb_port"), Some("5555"));
    assert_eq!(bc3.get("androidboot.tcp"), Some("5555"));
    assert_eq!(bc3.get("androidboot.hardware"), Some("qcom"));
    // v3 rejects fragment API explicitly
    let img3 = {
        let h3 = vboot::VendorBootHeader {
            version: 3,
            header_size: 2112,
            ..h.clone()
        };
        vboot::pack_from_parts(&h3, &[1, 2], &[3, 4], &[], &[]).unwrap()
    };
    let mut io3 = MemImage::new(&img3);
    let hv3 = vboot::open(&mut io3).unwrap();
    assert!(vboot::unpack_ramdisk_fragments(&mut io3, &hv3).is_err());
    let _ = &mut hdr2;
}
