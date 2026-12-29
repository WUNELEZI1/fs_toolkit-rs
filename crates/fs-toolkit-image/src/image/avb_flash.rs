//! Fastboot-oriented AVB helpers: vbmeta flag rewriting and AVBf footer trimming.
//!
//! Pure byte operations without getvar/partition-size queries or user-facing messages;
//! callers decide when to apply them and how to report the result.

use fs_toolkit_base::error::{Error, ErrorKind, Result};

use super::avb::{
    AVB_FOOTER_MAGIC, AVB_FOOTER_SIZE, AVB_MAGIC, FLAG_HASHTREE_DISABLED,
    FLAG_VERIFICATION_DISABLED, FLAGS_OFFSET,
};

/// Set the `disable-verity` / `disable-verification` bits in an `AVB0` vbmeta header.
///
/// The flags word is big-endian at offset 120 (`FLAGS_OFFSET`):
/// bit 0 = `HASHTREE_DISABLED` (disable verity), bit 1 = `VERIFICATION_DISABLED`.
///
/// Returns `Ok(None)` when `image` is not an `AVB0` image (left untouched), and
/// `Ok(Some(new_flags))` when the header was patched. An `AVB0` magic with fewer than
/// 124 bytes is treated as a truncated header (`ErrorKind::Length`).
pub fn set_disable_flags(
    image: &mut [u8],
    disable_verity: bool,
    disable_verification: bool,
) -> Result<Option<u32>> {
    if image.len() < 4 || &image[..4] != AVB_MAGIC.as_slice() {
        return Ok(None);
    }
    if image.len() < FLAGS_OFFSET + 4 {
        return Err(Error::kind(
            format!(
                "AVB0 header truncated: flags at offset {FLAGS_OFFSET} need at least 124 bytes, got {}",
                image.len()
            ),
            ErrorKind::Length,
        ));
    }
    let mut flags = u32::from_be_bytes(
        image[FLAGS_OFFSET..FLAGS_OFFSET + 4]
            .try_into()
            .expect("len=4"),
    );
    if disable_verity {
        flags |= FLAG_HASHTREE_DISABLED;
    }
    if disable_verification {
        flags |= FLAG_VERIFICATION_DISABLED;
    }
    image[FLAGS_OFFSET..FLAGS_OFFSET + 4].copy_from_slice(&flags.to_be_bytes());
    Ok(Some(flags))
}

/// Trim an image carrying an `AVBf` footer down to its `original_image_size`.
///
/// The footer is the final 64 bytes (`AVBf` at offset 0, big-endian `original_image_size`
/// at offset 12). Errors on truncated data, a missing/foreign footer magic, a zero
/// `original_image_size`, or a declared size that reaches into/covers the footer area.
pub fn trim_footer(image: &[u8]) -> Result<&[u8]> {
    if image.len() < AVB_FOOTER_SIZE {
        return Err(Error::kind(
            format!(
                "AVBf footer truncated: need {AVB_FOOTER_SIZE} bytes, got {}",
                image.len()
            ),
            ErrorKind::Length,
        ));
    }
    let footer = &image[image.len() - AVB_FOOTER_SIZE..];
    if &footer[..4] != AVB_FOOTER_MAGIC {
        return Err(Error::kind(
            format!("AVBf footer magic mismatch: {:02X?}", &footer[..4]),
            ErrorKind::BadMagic,
        ));
    }
    let original = u64::from_be_bytes(footer[12..20].try_into().expect("len=8"));
    let max_original = (image.len() - AVB_FOOTER_SIZE) as u64;
    if original == 0 || original > max_original {
        return Err(Error::kind(
            format!(
                "AVBf original_image_size {original} out of range (image {} bytes, footer starts at {max_original})",
                image.len()
            ),
            ErrorKind::Length,
        ));
    }
    Ok(&image[..original as usize])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn footer(original: u64) -> [u8; AVB_FOOTER_SIZE] {
        let mut f = [0u8; AVB_FOOTER_SIZE];
        f[..4].copy_from_slice(b"AVBf");
        f[4..8].copy_from_slice(&1u32.to_be_bytes());
        f[8..12].copy_from_slice(&0u32.to_be_bytes());
        f[12..20].copy_from_slice(&original.to_be_bytes());
        f
    }

    #[test]
    fn sets_disable_flag_bits_big_endian() {
        let mut img = vec![0u8; 256];
        img[..4].copy_from_slice(b"AVB0");
        // pre-existing unrelated flags bit (0x80) must be preserved
        img[120..124].copy_from_slice(&0x80u32.to_be_bytes());
        assert_eq!(
            set_disable_flags(&mut img, true, false).unwrap(),
            Some(0x81)
        );
        assert_eq!(&img[120..124], &0x81u32.to_be_bytes());
        assert_eq!(
            set_disable_flags(&mut img, false, true).unwrap(),
            Some(0x83)
        );
        assert_eq!(&img[120..124], &0x83u32.to_be_bytes());
        assert_eq!(set_disable_flags(&mut img, true, true).unwrap(), Some(0x83));
        // idempotent and other bytes untouched
        assert_eq!(&img[..4], b"AVB0");
        assert!(img[124..].iter().all(|&b| b == 0));
    }

    #[test]
    fn non_avb_is_ignored_and_truncated_avb0_fails() {
        let mut other = vec![0xAAu8; 256];
        assert_eq!(set_disable_flags(&mut other, true, true).unwrap(), None);
        assert!(other.iter().all(|&b| b == 0xAA));
        let mut short = vec![0u8; 8];
        short[..4].copy_from_slice(b"AVB0");
        assert_eq!(
            set_disable_flags(&mut short, true, true)
                .unwrap_err()
                .error_kind(),
            ErrorKind::Length
        );
        assert_eq!(short, b"AVB0\0\0\0\0");
        assert_eq!(set_disable_flags(&mut [], true, true).unwrap(), None);
    }

    #[test]
    fn trim_footer_handles_boundaries_and_errors() {
        let mut img = vec![0x5Au8; 1000];
        let f = footer(900);
        img.extend_from_slice(&f);
        assert_eq!(trim_footer(&img).unwrap(), &img[..900]);
        assert_eq!(trim_footer(&img).unwrap().len(), 900);

        // original_image_size == image - 64 (footer directly after payload)
        let mut exact = vec![1u8; 64];
        exact.extend_from_slice(&footer(64));
        assert_eq!(trim_footer(&exact).unwrap().len(), 64);

        // original size reaching into the footer is rejected
        let mut into_footer = vec![0u8; 100];
        into_footer.extend_from_slice(&footer(101));
        assert_eq!(
            trim_footer(&into_footer).unwrap_err().error_kind(),
            ErrorKind::Length
        );
        // zero original size rejected
        let mut zero = vec![0u8; 100];
        zero.extend_from_slice(&footer(0));
        assert!(trim_footer(&zero).is_err());
        // bad magic
        let mut bad_magic = vec![0u8; 128];
        assert_eq!(
            trim_footer(&bad_magic).unwrap_err().error_kind(),
            ErrorKind::BadMagic
        );
        bad_magic[64..68].copy_from_slice(b"NOPE");
        assert_eq!(
            trim_footer(&bad_magic).unwrap_err().error_kind(),
            ErrorKind::BadMagic
        );
        // truncated footer
        assert_eq!(
            trim_footer(&[0u8; 63]).unwrap_err().error_kind(),
            ErrorKind::Length
        );
        assert_eq!(
            trim_footer(&[]).unwrap_err().error_kind(),
            ErrorKind::Length
        );
    }
}
