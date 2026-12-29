//! Boot header `os_version` / `os_patch_level` bit-field encoders.
//!
//! The 32-bit `os_version` slot packs three 7-bit fields as
//! `(os_version_field << 11) | os_patch_level_field`:
//! - os_version field: `(major << 14) | (minor << 7) | patch`
//! - os_patch_level field: `((year - 2000) << 4) | month`

/// Encode `major.minor.patch` into the 21-bit OS version field (7 bits each).
pub fn encode_os_version(major: u32, minor: u32, patch: u32) -> u32 {
    ((major & 0x7F) << 14) | ((minor & 0x7F) << 7) | (patch & 0x7F)
}

/// Encode a release date into the 11-bit OS patch level field
/// (`((year - 2000) << 4) | month`, year offset capped to 7 bits, month to 4 bits).
pub fn encode_os_patch_level(year: u32, month: u32) -> u32 {
    (((year.saturating_sub(2000)) & 0x7F) << 4) | (month & 0x0F)
}

/// Combine the two fields into the boot header `os_version` 32-bit word.
pub fn compose_boot_os_version(os_version: u32, os_patch_level: u32) -> u32 {
    (os_version << 11) | (os_patch_level & 0x7FF)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::bootimg::{BootHeader, Part, Version, build_image, parse_header};

    #[test]
    fn bitfield_values_match_mkbootimg() {
        assert_eq!(encode_os_version(11, 2, 3), (11 << 14) | (2 << 7) | 3);
        assert_eq!(encode_os_version(0, 0, 0), 0);
        // fields are masked to 7 bits
        assert_eq!(encode_os_version(0x7F, 0x7F, 0x7F), 0x1F_FFFF);
        assert_eq!(encode_os_version(0x80, 0x81, 0xFF), (1 << 7) | 0x7F);
        assert_eq!(encode_os_patch_level(2024, 6), ((2024 - 2000) << 4) | 6);
        assert_eq!(encode_os_patch_level(2024, 6), 0x186);
        assert_eq!(encode_os_patch_level(2000, 1), 1);
        assert_eq!(encode_os_patch_level(1999, 12), 12); // saturating year offset
        assert_eq!(encode_os_patch_level(2030, 0x1F), (30 << 4) | 0x0F);
        let combined =
            compose_boot_os_version(encode_os_version(11, 2, 3), encode_os_patch_level(2024, 6));
        assert_eq!(combined, ((11 << 14 | 2 << 7 | 3) << 11) | 0x186);
    }

    #[test]
    fn encoded_os_fields_roundtrip_through_boot_image() {
        let version = Version::V0;
        let hdr = BootHeader {
            version,
            page_size: 2048,
            header_size: version.default_header_size(),
            kernel: Part::default(),
            ramdisk: Part::default(),
            second: Part::default(),
            dtb: Part::default(),
            dtbo: Part::default(),
            signature: Part::default(),
            name: String::new(),
            cmdline: String::new(),
            extra_cmdline: String::new(),
            os_version: compose_boot_os_version(
                encode_os_version(12, 7, 30),
                encode_os_patch_level(2024, 6),
            ),
            kernel_addr: 0x1000_8000,
            ramdisk_addr: 0x1100_0000,
            second_addr: 0x10f0_0000,
            tags_addr: 0x1000_0100,
            dtb_addr: 0x11f0_0000,
            recovery_dtbo_offset: 0,
            id: [0; 8],
            reserved: [0; 4],
        };
        let img = build_image(&hdr, b"kernel", b"ramdisk", &[], &[], &[], &[]).unwrap();
        let parsed = parse_header(&img).unwrap();
        assert_eq!(parsed.os_version, hdr.os_version);
        assert_eq!(parsed.os_version, ((12 << 14 | 7 << 7 | 30) << 11) | 0x186);
    }
}
