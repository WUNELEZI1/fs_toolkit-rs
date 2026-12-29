//! Public-API smoke tests for helpers used by host flashing tools (ADB/fastboot).

use fs_toolkit::crypto::sej;
use fs_toolkit::fs::ext4::{EXT4_FORMAT_PREFIX_SIZE, create_minimal_ext4};
use fs_toolkit::fs_toolkit_base::{Zeroize, Zeroizing};
use fs_toolkit::image;
use fs_toolkit::image::{android_info, avb, bootimg};

#[test]
fn android_info_public_parser() {
    let text = "require board=demo*\nrequire partition-exists=boot\nreject product=legacy\n";
    let info = android_info::parse(text);
    assert!(info.is_clean());
    assert_eq!(info.requirements.len(), 3);
    assert_eq!(info.requirements[0].key(), "product");
    assert_eq!(info.requirements[0].matches_value("demo_x"), Some(true));
    assert_eq!(
        info.requirements[1].kind,
        android_info::RequirementKind::PartitionExists {
            partition: "boot".into()
        }
    );
    assert_eq!(info.requirements[2].matches_value("legacy"), Some(false));
    assert!(android_info::parse_strict("require broken").is_err());
    assert!(image::android_info::value_matches("a*", "abcd"));
}

#[test]
fn avb_flags_and_footer_public_api() {
    let mut vbmeta = vec![0u8; 256];
    vbmeta[..4].copy_from_slice(b"AVB0");
    assert_eq!(
        avb::set_disable_flags(&mut vbmeta, true, true).unwrap(),
        Some(3)
    );
    assert_eq!(&vbmeta[120..124], &[0, 0, 0, 3]);
    assert_eq!(
        avb::set_disable_flags(&mut [0u8; 16], true, false).unwrap(),
        None
    );

    let mut img = vec![0x42u8; 1000];
    let mut footer = [0u8; 64];
    footer[..4].copy_from_slice(b"AVBf");
    footer[12..20].copy_from_slice(&1000u64.to_be_bytes());
    img.extend_from_slice(&footer);
    assert_eq!(avb::trim_footer(&img).unwrap().len(), 1000);
    assert!(avb::trim_footer(&img[..100]).is_err());
}

#[test]
fn bootimg_os_field_encoders_public_api() {
    assert_eq!(
        bootimg::encode_os_version(11, 2, 3),
        (11 << 14) | (2 << 7) | 3
    );
    assert_eq!(bootimg::encode_os_patch_level(2024, 6), 0x186);
    assert_eq!(
        bootimg::compose_boot_os_version(
            bootimg::encode_os_version(11, 2, 3),
            bootimg::encode_os_patch_level(2024, 6),
        ),
        ((11 << 14 | 2 << 7 | 3) << 11) | 0x186
    );
    assert_eq!(bootimg::Version::V4.default_header_size(), 1584);
}

#[test]
fn ext4_create_minimal_ext4_public_api() {
    let img = create_minimal_ext4(238 * 1024 * 1024 * 1024);
    assert_eq!(img.len(), EXT4_FORMAT_PREFIX_SIZE);
    assert_eq!(&img[1024 + 0x38..1024 + 0x3A], &0xEF53u16.to_le_bytes());
}

#[test]
fn sej_hw_modes_and_zeroizing_public_api() {
    let pt = vec![0x5Au8; 64];
    let ct = sej::sej_hw_encrypt(&pt).unwrap();
    assert_eq!(sej::sej_hw_decrypt(&ct).unwrap(), pt);
    let ct3 = sej::sej_hw_v3_encrypt(&pt).unwrap();
    assert_eq!(sej::sej_hw_v3_decrypt(&ct3).unwrap(), pt);
    assert_ne!(ct, ct3);

    let mut key = Zeroizing::new([7u8; 32]);
    key[0] = 9;
    Zeroize::zeroize_self(key.get_mut());
    assert_eq!(*key, [0u8; 32]);
}
