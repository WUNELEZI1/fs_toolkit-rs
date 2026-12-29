//! Regression tests for the mtkclient-rs capability migration:
//! probe, GPT scatter/CRC, LP adapter/unpack/pack/slot, AVB rewrite, fscrypt policy,
//! MTK proinfo/seccfg/lk/preloader/da, ext4 formatting and FsCollection byte-boundary APIs.

use fs_toolkit::collection::FsCollection;
use fs_toolkit::crypto::fscrypt_policy::{parse_policy, policy_from_inode_inline};
use fs_toolkit::error::ErrorKind;
use fs_toolkit::fs::ext4::{Ext4Reader, format_empty};
use fs_toolkit::image::{avb, gpt, mtk, probe, superimg};
use fs_toolkit::io::MemImage;
use fs_toolkit::traits::FsReader;
use fs_toolkit::{FsKind, RandomRead};

const REAL_VBMETA: &[u8] = include_bytes!("fixtures/avb/vbmeta_sha256_rsa2048.bin");

fn put_u32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

#[test]
fn probe_and_collection_probe() {
    let c = FsCollection::new();
    let mut ext4 = vec![0u8; 2048];
    ext4[0x438..0x43A].copy_from_slice(&0xEF53u16.to_le_bytes());
    let p = probe::probe(&ext4);
    assert_eq!(p.kind, probe::ImageKind::Ext4);
    assert!(p.is_ok());
    let json = String::from_utf8(c.probe(&ext4)).unwrap();
    assert!(json.contains("\"kind\":\"ext4\""), "{json}");
    assert!(json.contains("\"header_ok\":true"));
    // empty -> Raw + error
    let p = probe::probe(&[]);
    assert_eq!(p.kind, probe::ImageKind::Raw);
    assert!(p.header_error.is_some());
    let boot = probe::probe(&format_empty(4 * 1024 * 1024).unwrap());
    assert_eq!(boot.kind, probe::ImageKind::Ext4);
    // detect_checked reuses probe: ext4 detected, tiny buffer is Length, 4K zeros Unrecognized
    assert_eq!(c.detect_checked(&ext4).unwrap(), FsKind::Ext4);
    assert_eq!(
        c.detect_checked(&[0u8; 16]).unwrap_err().error_kind(),
        ErrorKind::Length
    );
    assert_eq!(
        c.detect_checked(&[0u8; 4096]).unwrap_err().error_kind(),
        ErrorKind::Unrecognized
    );
}

#[test]
fn gpt_scatter_and_verify_report() {
    let mk = |name: &str, first: u64, last: u64| gpt::GptEntry {
        type_guid: gpt::GUID_LINUX_FS,
        unique_guid: [0x5A; 16],
        first_lba: first,
        last_lba: last,
        attributes: 0,
        name: name.into(),
    };
    let img = gpt::build(&[mk("boot_a", 100, 199), mk("nvdata", 200, 299)], 4096, 512).unwrap();
    let v = gpt::verify(&img).unwrap();
    assert!(v.is_valid(), "{:?}", v.errors);
    assert_eq!(v.primary_header_crc_stored, v.primary_header_crc_calculated);
    assert_eq!(
        v.primary_entries_crc_stored,
        v.primary_entries_crc_calculated
    );
    assert_eq!(v.backup_entries_crc_stored, v.backup_entries_crc_calculated);
    assert!(v.crc_report().header_ok() && v.crc_report().partition_entries_ok());
    assert_eq!(
        v.crc_report().stored_header_crc32,
        v.primary_header_crc_stored
    );
    let sf = gpt::scatter(
        &img,
        &gpt::ScatterLayout {
            platform: "MT6771".into(),
            project: "zyb".into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(sf.general.platform, "MT6771");
    assert_eq!(sf.preloader.as_ref().unwrap().name, "preloader");
    assert_eq!(sf.partitions.len(), 2);
    assert_eq!(sf.partitions[0].index, 1);
    assert_eq!(sf.partitions[0].linear_start_addr, 100 * 512);
    assert_eq!(sf.partitions[1].operation_type, "PROTECTED");
    let text = sf.to_text();
    assert!(text.contains("- general: MTK_PLATFORM_CFG"));
    assert!(text.contains("partition_name: boot_a"));
    let json = String::from_utf8(c_fc().verify_gpt(&img).unwrap()).unwrap();
    assert!(json.contains("\"valid\":true"));
    assert!(json.contains("\"primary_header_crc_stored\""));
    let scatter_text =
        String::from_utf8(c_fc().gpt_scatter(&img, "MT6768", "demo").unwrap()).unwrap();
    assert!(scatter_text.contains("platform: MT6768"));
    // corrupted CRC reported, not panicking
    let mut bad = img.clone();
    bad[512 + 16] ^= 0xFF;
    let v = gpt::verify(&bad).unwrap();
    assert!(!v.primary_header_crc_ok);
    assert_ne!(v.primary_header_crc_stored, v.primary_header_crc_calculated);
}

fn c_fc() -> FsCollection {
    FsCollection::new()
}

#[test]
fn super_full_metadata_lpimage_unpack_pack_and_slot() {
    let ext4 = format_empty(4 * 1024 * 1024).unwrap();
    let spec = superimg::LpMetadataSpec {
        partitions: vec![superimg::LpPartitionSpec {
            name: "system".into(),
            attributes: superimg::LP_ATTR_SLOT_SUFFIXED,
            group_index: 0,
            extents: vec![superimg::LpExtent {
                phys_offset: 1024 * 1024,
                size: ext4.len() as u64,
            }],
        }],
        groups: vec![superimg::LpGroupSpec {
            name: "default".into(),
            maximum_size: 0,
        }],
        block_devices: vec![superimg::LpBlockDeviceSpec {
            first_logical_sector: 0,
            alignment: 1 << 20,
            alignment_offset: 0,
            size: 8 * 1024 * 1024,
            partition_name: "super".into(),
        }],
        logical_block_size: 4096,
        metadata_max_size: 64 * 1024,
        metadata_slot_count: 2,
    };
    let total = 8 * 1024 * 1024u64;
    let (img, _) =
        superimg::build_super_with_data(&spec, total, &[("system", ext4.as_slice())]).unwrap();
    let mut io = MemImage::new(&img);
    let meta = superimg::parse(&mut io).unwrap();
    assert_eq!(meta.partitions.len(), 1);
    assert_eq!(meta.partitions[0].name, "system");
    assert_eq!(meta.partitions[0].group_index, 0);
    assert!(meta.partitions[0].is_slot_suffixed());
    assert_eq!(meta.extents.len(), 1);
    assert_eq!(meta.extents[0].target_type, superimg::LP_TARGET_TYPE_LINEAR);
    assert_eq!(meta.extents[0].phys_offset, 1024 * 1024);
    assert_eq!(meta.groups.len(), 1);
    assert_eq!(meta.groups[0].name, "default");
    assert_eq!(meta.block_devices.len(), 1);
    assert_eq!(meta.block_devices[0].partition_name, "super");
    assert_eq!(meta.block_size, 4096);

    // LpImage adapts a logical partition to RandomRead, readable by Ext4Reader
    let mut lp_read = superimg::LpImage::open(MemImage::new(&img), "system").unwrap();
    assert_eq!(lp_read.read_at(1024, 2048).unwrap(), &ext4[1024..3072]);
    assert_eq!(lp_read.size(), ext4.len() as u64);
    // Unwrap to a linear buffer and smoke-check the ext4 reader on the result
    let full = superimg::unpack_partition(&img, "system").unwrap();
    let mut m = MemImage::new(full.as_slice());
    let mut r = Ext4Reader::open(&mut m).unwrap();
    assert_eq!(r.superblock().volume_label, "fs-toolkit");
    assert_eq!(r.list("/").unwrap().len(), 0);

    // unpack / pack
    assert_eq!(full, ext4);
    let new_ext4 = {
        let mut tmp = ext4.clone();
        tmp[1024 + 0x78] = b'X'; // change volume label first byte
        tmp
    };
    let packed = superimg::pack_partition(&img, "system", &new_ext4).unwrap();
    let back = superimg::unpack_partition(&packed, "system").unwrap();
    assert_eq!(back, new_ext4);
    let big = vec![0u8; ext4.len() + 1];
    assert_eq!(
        superimg::pack_partition(&img, "system", &big)
            .unwrap_err()
            .error_kind(),
        ErrorKind::Length
    );
    // FsCollection wrappers
    let j = String::from_utf8(c_fc().super_parse(&img).unwrap()).unwrap();
    assert!(j.contains("\"name\":\"system\""), "{j}");
    assert!(j.contains("\"groups\"") && j.contains("\"block_devices\""));
    assert_eq!(c_fc().super_unpack(&img, "system").unwrap(), ext4);
    let pk = c_fc().super_pack(&img, "system", &new_ext4).unwrap();
    assert_eq!(superimg::unpack_partition(&pk, "system").unwrap(), new_ext4);

    // slot resolution on GPT
    let mk = |name: &str, first: u64| gpt::GptEntry {
        type_guid: gpt::GUID_LINUX_FS,
        unique_guid: [1; 16],
        first_lba: first,
        last_lba: first + 9,
        attributes: 0,
        name: name.into(),
    };
    let gimg = gpt::build(
        &[mk("boot_a", 100), mk("boot_b", 200), mk("misc", 300)],
        4096,
        512,
    )
    .unwrap();
    let table = gpt::parse(&gimg).unwrap();
    assert_eq!(
        superimg::resolve_slot_name(&table, "boot", Some('b')).as_deref(),
        Some("boot_b")
    );
    assert_eq!(
        superimg::resolve_slot_name(&table, "boot", None).as_deref(),
        Some("boot_a")
    );
    assert_eq!(superimg::resolve_slot_name(&table, "misc", Some('a')), None);
    // LP partition slot resolution
    assert_eq!(
        meta.resolve_partition_name("system", Some('a')).as_deref(),
        Some("system_a")
    );
    let _ = r.walk();
}

#[test]
fn avb_header_descriptors_rewrite_and_synthetic() {
    let h = avb::parse_header(REAL_VBMETA).unwrap();
    assert_eq!(h.required_libavb_version_major, 1);
    let ds = h.descriptors(REAL_VBMETA).unwrap();
    assert!(
        ds.iter()
            .any(|d| matches!(d.kind, avb::AvbDescriptorKind::Property(_)))
    );
    assert_eq!(
        avb::verify_vbmeta_signature(REAL_VBMETA).unwrap(),
        avb::VbMetaSignatureStatus::Valid
    );
    // disable verification in place (set flags exactly), signature invalidated
    let mut moded = REAL_VBMETA.to_vec();
    let flags = avb::disable_verification(&mut moded, 3).unwrap();
    assert_eq!(flags, 3);
    assert_eq!(avb::parse_header(&moded).unwrap().flags, 3);
    assert!(avb::verify_vbmeta_signature(&moded).is_err());
    // strip hash descriptors: keeps property/cmdline descriptors, drops auth block
    avb::strip_hash_descriptors(&mut moded).unwrap();
    let new_size = avb::parse_header(&moded).unwrap().vbmeta_size() as usize;
    let hs = avb::parse_header(&moded[..new_size]).unwrap();
    assert_eq!(hs.auth_block_size, 0);
    let kept = hs.descriptors(&moded[..new_size]).unwrap();
    assert!(
        kept.iter()
            .all(|d| !matches!(d.kind, avb::AvbDescriptorKind::Hash(_)))
    );
    // synthetic vbmeta parse + descriptor name
    let syn =
        avb::synthetic_vbmeta(avb::FLAG_VERIFICATION_DISABLED, &["boot_a", "vbmeta"]).unwrap();
    let sh = avb::parse_header(&syn).unwrap();
    assert_eq!(sh.flags, avb::FLAG_VERIFICATION_DISABLED);
    let sds = sh.descriptors(&syn).unwrap();
    assert_eq!(sds.len(), 2);
    match &sds[1].kind {
        avb::AvbDescriptorKind::Hash(hd) => assert_eq!(hd.partition_name, b"vbmeta"),
        _ => panic!("expected hash"),
    }
    // FsCollection byte wrappers
    let c = c_fc();
    let j = String::from_utf8(c.avb_parse(REAL_VBMETA).unwrap()).unwrap();
    assert!(j.contains("\"major\":1"));
    assert!(j.contains("\"descriptors\""));
    let d = c.avb_disable_verification(REAL_VBMETA, 3).unwrap();
    assert_eq!(avb::parse_header(&d).unwrap().flags, 3);
    let s = c.avb_strip_descriptors(REAL_VBMETA).unwrap();
    assert!(avb::parse_header(&s).unwrap().auth_block_size == 0);
    let sy = c.avb_synthetic(3, &["boot"]).unwrap();
    assert_eq!(avb::parse_header(&sy).unwrap().flags, 3);
}

#[test]
fn fscrypt_policy_parse_and_dispatch() {
    let id = [0xABu8; 16];
    let nonce = [0x11u8; 16];
    let mut ctx = vec![2u8, 1, 4, 0x02, 12, 0, 0, 0];
    ctx.extend_from_slice(&id);
    ctx.extend_from_slice(&nonce);
    let p = parse_policy(&ctx).unwrap();
    assert_eq!(p.version, 2);
    assert_eq!(p.key_identifier, id);
    assert_eq!(p.nonce, nonce);
    assert_eq!(p.log2_data_unit_size, 12);
    assert_eq!(p.filename_pad(), 16);
    assert!(p.ensure_supported().is_ok());
    // inline xattr extraction end-to-end
    let mut entry = vec![0u8; 16];
    entry[0] = 1;
    entry[1] = 9;
    entry[8..12].copy_from_slice(&(ctx.len() as u32).to_le_bytes());
    entry.extend_from_slice(b"c\0\0\0");
    let mut ifirst = entry.clone();
    ifirst[2..4].copy_from_slice(&(entry.len() as u16).to_le_bytes());
    ifirst.extend_from_slice(&ctx);
    let extra = 8usize;
    let mut inode = vec![0u8; 128 + extra + 4 + ifirst.len()];
    inode[0x80..0x82].copy_from_slice(&(extra as u16).to_le_bytes());
    let start = 128 + extra;
    inode[start..start + 4].copy_from_slice(&0xEA02_0000u32.to_le_bytes());
    inode[start + 4..].copy_from_slice(&ifirst);
    assert_eq!(policy_from_inode_inline(&inode).unwrap().unwrap(), p);
    // strict rejections
    assert!(parse_policy(&[2; 39]).is_err());
    assert!(
        parse_policy(&{
            let mut b = ctx.clone();
            b[3] = 0x80;
            b
        })
        .is_err()
    );
    // FsCollection JSON dispatch
    let c = c_fc();
    let j = String::from_utf8(c.parse_fscrypt_policy(&ctx).unwrap()).unwrap();
    assert!(j.contains("\"version\":2"));
    assert!(j.contains("\"decrypt_supported\":true"));
    let j2 = String::from_utf8(c.parse_fscrypt_context(&ctx).unwrap()).unwrap();
    assert!(j2.contains("\"key_identifier_hex\""));
    // v1 not decryptable
    let v1 = [
        1u8, 1, 4, 0, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x22, 0x22, 0x22,
        0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
    ];
    assert!(!parse_policy(&v1).unwrap().ensure_supported().is_ok());
}

#[test]
fn mtk_proinfo_lk_preloader_da_seccfg() {
    // ---- proinfo with magic + heuristic scan ----
    let mut p = vec![0u8; 16];
    p[..7].copy_from_slice(b"PROINFO");
    put_u32(&mut p, 8, 7);
    put_u32(&mut p, 12, 1);
    let mut rec = [0u8; 40];
    rec[..5].copy_from_slice(b"boot\0");
    put_u32(&mut rec, 32, 0);
    put_u32(&mut rec, 36, 0x40);
    p.extend_from_slice(&rec);
    let info = mtk::proinfo::parse(&p).unwrap();
    assert_eq!(info.version, Some(7));
    assert_eq!(info.blocks.len(), 1);
    assert_eq!(info.blocks[0].name, "boot");
    let cj = String::from_utf8(c_fc().mtk_proinfo_parse(&p).unwrap()).unwrap();
    assert!(cj.contains("\"blocks\":[") && cj.contains("\"boot\""));
    assert_eq!(
        mtk::proinfo::parse(&vec![0u8; mtk::proinfo::MAX_PROINFO_SIZE + 1])
            .unwrap_err()
            .error_kind(),
        ErrorKind::Length
    );

    // ---- LK header + patch ----
    let mut lk_data = vec![0xAAu8; 96];
    let needle = [0x30u8, 0xb5, 0x83, 0xb0, 0x02, 0xab, 0x00, 0x22];
    lk_data[16..24].copy_from_slice(&needle);
    let mut lk_img = Vec::new();
    let mut hdr = vec![0u8; 512];
    put_u32(&mut hdr, 0, mtk::lk::MTK_HEADER_MAGIC);
    put_u32(&mut hdr, 4, lk_data.len() as u32);
    hdr[8..10].copy_from_slice(b"lk");
    put_u32(&mut hdr, 40, 0x4C40_0000);
    lk_img.extend_from_slice(&hdr);
    lk_img.extend_from_slice(&lk_data);
    let lh = mtk::lk::parse_header(&lk_img).unwrap().unwrap();
    assert_eq!(lh.name, "lk");
    assert_eq!(lh.data_offset, 512);
    assert_eq!(lh.data_size, 96);
    let rule = mtk::lk::LkRule::new("test", needle.to_vec(), "test rule");
    let res = mtk::lk::apply_patch(&lk_img, std::slice::from_ref(&rule), true).unwrap();
    assert_eq!(res.outcomes[0].offset, Some(512 + 16));
    assert_eq!(&res.patched[512 + 16..512 + 20], &mtk::lk::LK_REPLACEMENT);
    let lj = String::from_utf8(c_fc().mtk_lk_parse(&lk_img).unwrap()).unwrap();
    assert!(lj.contains("\"name\":\"lk\""));
    assert_eq!(lj, "{\"header\":{\"name\":\"lk\",\"data_offset\":512,\"data_size\":96,\"load_addr\":1287651328,\"extended\":false,\"has_cert2\":false}}".replace("1287651328", &0x4C40_0000u64.to_string()));

    // ---- preloader ----
    let mut pre = b"MMM\x01\x38\x00\x00\x00FILE_INFO".to_vec();
    pre.extend_from_slice(&[0u8; 48]);
    pre.extend_from_slice(b"/home/homework/jenkins/workspace/Hera_release/x.c\0");
    pre.extend_from_slice(
        b"20251027-125300\0k69v1_64_k419\0MTK_BLOADER_INFO_v40\0preloader_k69v1_64_k419.bin\0",
    );
    let pi = mtk::preloader::inspect(&pre).unwrap();
    assert_eq!(pi.bloader_info.as_deref(), Some("MTK_BLOADER_INFO_v40"));
    assert_eq!(
        pi.image_name.as_deref(),
        Some("preloader_k69v1_64_k419.bin")
    );
    assert_eq!(pi.board.as_deref(), Some("k69v1_64_k419"));
    assert_eq!(pi.build_project.as_deref(), Some("Hera_release"));
    assert_eq!(pi.build_time.as_deref(), Some("20251027-125300"));
    let pj = String::from_utf8(c_fc().mtk_preloader_inspect(&pre).unwrap()).unwrap();
    assert!(pj.contains(&pi.sha256_hex()));
    assert_eq!(
        mtk::preloader::inspect(b"ANDROID!")
            .unwrap_err()
            .error_kind(),
        ErrorKind::BadMagic
    );

    // ---- DA AllInOne ----
    let mut da = vec![0u8; 0x14000];
    da[..15].copy_from_slice(b"MTK_AllInOne_DA");
    da[0x20..0x29].copy_from_slice(b"MTK_DA_v6");
    put_u32(&mut da, 0x68, 1);
    let e = &mut da[0x6C..0x6C + 0xDC];
    e[2..4].copy_from_slice(&0x6768u16.to_le_bytes());
    e[12..14].copy_from_slice(&0x200u16.to_le_bytes());
    e[18..20].copy_from_slice(&1u16.to_le_bytes());
    put_u32(e, 20, 0x800);
    put_u32(e, 24, 0x100);
    put_u32(e, 28, 0x200000);
    put_u32(e, 36, 0x20);
    let dh = mtk::da::parse_da_header(&da, 0x6768).unwrap();
    assert!(dh.all_in_one && dh.is_v6 && dh.matched_hw_code);
    assert_eq!(dh.regions.len(), 1);
    assert_eq!(dh.regions[0].buf_offset, 0x800);
    let dj = String::from_utf8(c_fc().mtk_da_parse(&da, 0x6768).unwrap()).unwrap();
    assert!(dj.contains("\"matched_hw_code\":true"));
    assert_eq!(
        mtk::da::parse_da_header(&[0u8; 4], 1)
            .unwrap_err()
            .error_kind(),
        ErrorKind::Length
    );

    // ---- seccfg V4 (real Zyb layout: MMMM, ver=4, size=0x3C, lock=1, endflag EEEE) ----
    let mut sc = vec![0u8; 0x200];
    put_u32(&mut sc, 0, 0x4D4D_4D4D);
    put_u32(&mut sc, 4, 4);
    put_u32(&mut sc, 8, 0x3C);
    put_u32(&mut sc, 12, 1);
    put_u32(&mut sc, 24, 0x4545_4545);
    let digest = fs_toolkit::sha256::digest(&sc[..28]);
    sc[0x1C..0x3C].copy_from_slice(&digest);
    let si = mtk::seccfg::inspect(&sc).unwrap();
    assert_eq!(si.version, 4);
    assert_eq!(si.hwtype, "V4");
    assert_eq!(si.lock_state, mtk::seccfg::LockState::Locked);
    assert_eq!(si.dm_verity_state, Some(0));
    let v4 = mtk::seccfg::SecCfgV4::parse(&sc).unwrap();
    let new_hdr = mtk::seccfg::build_v4_header(&v4, "unlock").unwrap();
    assert_eq!(u32::from_le_bytes(new_hdr[12..16].try_into().unwrap()), 3);
    let sj = String::from_utf8(c_fc().mtk_seccfg_inspect(&sc).unwrap()).unwrap();
    assert!(sj.contains("\"version\":4") && sj.contains("\"Locked\""));
    assert_eq!(
        mtk::seccfg::inspect(&[0u8; 8]).unwrap_err().error_kind(),
        ErrorKind::Unrecognized
    );
}

#[test]
fn ext4_format_and_fs_collection_roundtrip() {
    let c = FsCollection::new();
    let img = c.format_fs_image(FsKind::Ext4, 4 * 1024 * 1024).unwrap();
    assert_eq!(img.len(), fs_toolkit::fs::ext4::EXT4_FORMAT_PREFIX_SIZE);
    let mut io = MemImage::new(&img);
    let mut r = Ext4Reader::open(&mut io).unwrap();
    assert_eq!(r.superblock().blocks_count, 37);
    assert_eq!(r.inode(2).unwrap().mode, 0x41ED);
    assert_eq!(r.extents(2).unwrap()[0].lblk, 0);
    assert_eq!(r.read_logical_block(2, 0).unwrap()[8], b'.');
    let _ = r.resolve_path("/").unwrap();
    // ext4 format via CLI helper path: streaming output matches
    let mut out = Vec::new();
    let n = fs_toolkit::fs::ext4::format_empty_to(4 * 1024 * 1024, &mut out).unwrap();
    assert_eq!(n as usize, img.len());
    assert_eq!(out, img);
    // inspect_userdata on the formatted ext4 superblock sample
    let layout = fs_toolkit::crypto::layout::inspect_userdata(&img).unwrap();
    assert_eq!(layout.kind, fs_toolkit::crypto::layout::FsKind::Ext4);
    assert!(!layout.fscrypt_feature);
    let lj = String::from_utf8(c.inspect_userdata(&img).unwrap()).unwrap();
    assert!(lj.contains("\"kind\":\"ext4\""));
}

#[test]
fn xts_io_wraps_ext4_and_callback() {
    let key: Vec<u8> = (0..64u8).collect();
    let ext4 = format_empty(4 * 1024 * 1024).unwrap();
    assert!(ext4.len().is_multiple_of(512));
    let mut ct = ext4.clone();
    for s in 0..ct.len() / 512 {
        fs_toolkit::crypto::xts::encrypt_sector(&key, s as u64, &mut ct[s * 512..(s + 1) * 512])
            .unwrap();
    }
    assert_ne!(ct, ext4);
    let mut r =
        fs_toolkit::crypto::xts_io::XtsBlockReader::new(MemImage::new(ct.clone()), &key, 512, 0)
            .unwrap();
    assert_eq!(r.read(0, 512).unwrap(), ext4[..512]);
    let mut reader = Ext4Reader::open(&mut r).unwrap();
    assert_eq!(reader.inode(2).unwrap().mode, 0x41ED);
    assert_eq!(reader.read_logical_block(2, 0).unwrap()[8], b'.');
    assert_eq!(reader.resolve_path("/").unwrap(), 2);

    // CallbackReader path with an unaligned range
    let size = ct.len() as u64;
    let src = ct.clone();
    let mut r = fs_toolkit::crypto::xts_io::XtsBlockReader::from_callback(
        size,
        move |off, len| {
            let a = off as usize;
            Ok(src
                .get(a..a + len)
                .ok_or_else(|| fs_toolkit::Error::msg("out of range"))?
                .to_vec())
        },
        &key,
        512,
        0,
    )
    .unwrap();
    assert_eq!(r.read(100, 700).unwrap(), ext4[100..800]);
    assert_eq!(
        fs_toolkit::crypto::xts_io::XtsBlockReader::new(MemImage::new(ct), &key[..32], 512, 0)
            .unwrap_err()
            .error_kind(),
        ErrorKind::Length
    );
}

#[test]
fn crypto_sej_software_mode_vectors() {
    let ct = fs_toolkit::crypto::sej::sej_sec_cfg_sw_encrypt(b"0123456789abcdef").unwrap();
    let hex: String = ct.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, "db2d71492847d3322e7676dc9b660d3d");
    assert_eq!(
        fs_toolkit::crypto::sej::sej_sec_cfg_sw_decrypt(&ct).unwrap(),
        b"0123456789abcdef"
    );
    let mut buf = [0xAAu8; 20];
    fs_toolkit::crypto::sej::xor_g_hacc_cfg_1(&mut buf);
    fs_toolkit::crypto::sej::xor_g_hacc_cfg_1(&mut buf);
    assert_eq!(buf, [0xAAu8; 20]);
    assert_eq!(
        fs_toolkit::crypto::sej::sej_sec_cfg_sw_decrypt(&[0u8; 17])
            .unwrap_err()
            .error_kind(),
        ErrorKind::Length
    );
}

#[test]
fn gpt_recompute_crc_repairs_both_crcs() {
    let mk = |name: &str, first: u64, last: u64| gpt::GptEntry {
        type_guid: gpt::GUID_LINUX_FS,
        unique_guid: [0x11; 16],
        first_lba: first,
        last_lba: last,
        attributes: 0,
        name: name.into(),
    };
    let mut img = gpt::build(&[mk("boot_a", 100, 199), mk("system", 200, 399)], 4096, 512).unwrap();
    let original_entries_crc = u32::from_le_bytes(img[512 + 88..512 + 92].try_into().unwrap());
    img[512 + 16] ^= 0xFF; // stored header CRC
    img[512 + 88] ^= 0xFF; // stored entries CRC
    let bad = gpt::verify(&img).unwrap();
    assert!(!bad.primary_header_crc_ok && !bad.primary_entries_crc_ok);
    gpt::recompute_crc(&mut img).unwrap();
    let good = gpt::verify(&img).unwrap();
    assert!(good.is_valid(), "{:?}", good.errors);
    let report = good.crc_report();
    assert!(report.header_ok() && report.partition_entries_ok());
    assert_eq!(
        report.calculated_partition_entries_crc32,
        original_entries_crc
    );
    // idempotent
    gpt::recompute_crc(&mut img).unwrap();
    assert_eq!(gpt::verify(&img).unwrap().crc_report(), report);
    // bounds errors
    assert!(gpt::recompute_crc(&mut img[..600]).is_err());
    assert!(gpt::recompute_crc(&mut [0u8; 512]).is_err());
}

struct SwSej;

impl mtk::seccfg::SejDecryptor for SwSej {
    fn decrypt(&mut self, hwtype: &str, ciphertext: &[u8]) -> Option<Vec<u8>> {
        if hwtype == "SW" {
            fs_toolkit::crypto::sej::sej_sec_cfg_sw_decrypt(ciphertext).ok()
        } else {
            None
        }
    }
}

#[test]
fn seccfg_v3_header_constructors_roundtrip() {
    let plain = mtk::seccfg::build_v3_plain(
        &mtk::seccfg::PlainMarker::Img.bytes(),
        &[mtk::seccfg::ImgInfo::new("boot", &[0x2000]).unwrap()],
        0x1234,
        0x4343_4343,
        0x4444_4444,
        &[],
    )
    .unwrap();
    let enc = fs_toolkit::crypto::sej::sej_sec_cfg_sw_encrypt(&plain).unwrap();
    let base = mtk::seccfg::SecCfgV3Header::new(3, 0x0100_0000, 0x200, 0);
    let header = base.with_payload(0x07F2_0000, enc).unwrap();
    assert_eq!(
        header.seccfg_size as usize,
        0x2C + header.encrypted.len() + 4
    );
    let img = mtk::seccfg::build_v3_image(&header, &header.encrypted).unwrap();
    let parsed = mtk::seccfg::SecCfgV3Header::parse(&img).unwrap();
    assert_eq!(parsed.seccfg_enc_len, 0x07F2_0000);
    assert_eq!(parsed.page_size, 0x200);
    let mut dec = SwSej;
    let info = mtk::seccfg::inspect_with(&img, &mut dec).unwrap();
    assert_eq!(info.hwtype, "SW");
    assert_eq!(info.lock_state, mtk::seccfg::LockState::Unlocked);
    assert_eq!(info.siu_status, Some(0x1234));
    assert_eq!(info.imginfo[1].name, "boot");
}
