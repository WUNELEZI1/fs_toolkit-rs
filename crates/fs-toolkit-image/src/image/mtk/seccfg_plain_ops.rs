//! Re-encoding of parsed `seccfg` V3 plaintext structures.

use fs_toolkit_base::error::{Error, ErrorKind, Result};

use super::seccfg::{IMG_COUNT, IMG_ENTRY_SIZE, MAX_SECCFG_SIZE, PLAIN_HEAD_LEN, SecCfgPlain};

impl SecCfgPlain {
    /// Re-encode the plaintext verbatim (all imginfo records including the marker record,
    /// then `siu_status`, `status`, `attr` and the extension bytes).
    ///
    /// Only the normal layout (marker at offset 0) can be reconstructed because the alternate
    /// `0x850` layout's leading bytes are not retained; it returns `ErrorKind::Unsupported`.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.encode_with(None, None)
    }

    /// Re-encode like [`SecCfgPlain::encode`] while overriding the lock attribute and/or
    /// register status word (used when writing a modified seccfg back).
    pub fn encode_with(
        &self,
        attr_override: Option<u32>,
        status_override: Option<u32>,
    ) -> Result<Vec<u8>> {
        if self.marker_offset != 0 {
            return Err(Error::kind(
                "seccfg V3 alternate layout prefix is not preserved and cannot be re-encoded",
                ErrorKind::Unsupported,
            ));
        }
        if self.imgs.len() != IMG_COUNT {
            return Err(Error::kind(
                format!(
                    "seccfg V3 plaintext expects {IMG_COUNT} imginfo records, got {}",
                    self.imgs.len()
                ),
                ErrorKind::Length,
            ));
        }
        let total = PLAIN_HEAD_LEN
            .checked_add(12)
            .and_then(|v| v.checked_add(self.ext.len()))
            .ok_or_else(|| Error::kind("seccfg plaintext size overflow", ErrorKind::Length))?;
        if total > MAX_SECCFG_SIZE {
            return Err(Error::kind("seccfg plaintext too large", ErrorKind::Length));
        }
        let mut out = vec![0u8; total];
        for (i, img) in self.imgs.iter().enumerate() {
            let off = i * IMG_ENTRY_SIZE;
            out[off..off + IMG_ENTRY_SIZE].copy_from_slice(&img.raw);
        }
        let tail = PLAIN_HEAD_LEN;
        out[tail..tail + 4].copy_from_slice(&self.siu_status.to_le_bytes());
        out[tail + 4..tail + 8]
            .copy_from_slice(&status_override.unwrap_or(self.status).to_le_bytes());
        out[tail + 8..tail + 12].copy_from_slice(&attr_override.unwrap_or(self.attr).to_le_bytes());
        out[tail + 12..].copy_from_slice(&self.ext);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::mtk::seccfg::{
        ALT_MARKER_OFFSET, ImgInfo, LockState, PlainMarker, STATUS_COMPLETE, build_v3_plain,
        parse_plain,
    };

    fn sample_plain() -> Vec<u8> {
        build_v3_plain(
            &PlainMarker::Img.bytes(),
            &[
                ImgInfo::new("preloader", &[0x1000]).unwrap(),
                ImgInfo::new("boot", &[0x2000]).unwrap(),
            ],
            0x1234,
            STATUS_COMPLETE,
            0x4444_4444,
            &[0xA5; 0x40],
        )
        .unwrap()
    }

    #[test]
    fn encode_roundtrips_parsed_plaintext_and_overrides() {
        let raw = sample_plain();
        let parsed = parse_plain(&raw).unwrap();
        assert_eq!(parsed.encode().unwrap(), raw);

        let modified = parsed.encode_with(Some(0x3333_3333), None).unwrap();
        let reparsed = parse_plain(&modified).unwrap();
        assert_eq!(reparsed.lock_state(), LockState::Locked);
        assert_eq!(reparsed.siu_status, 0x1234);
        assert_eq!(reparsed.status, STATUS_COMPLETE);
        assert_eq!(reparsed.ext, vec![0xA5; 0x40]);
        assert_eq!(reparsed.non_empty_names(), vec!["preloader", "boot"]);

        let modified2 = parsed.encode_with(None, Some(0x4949_4949)).unwrap();
        assert_eq!(parse_plain(&modified2).unwrap().status, 0x4949_4949);
        assert_eq!(parse_plain(&modified2).unwrap().attr, 0x4444_4444);

        // raw imginfo records (including marker entry) are preserved byte-for-byte
        assert_eq!(&modified[..IMG_ENTRY_SIZE], &raw[..IMG_ENTRY_SIZE]);
    }

    #[test]
    fn encode_rejects_alt_layout_and_bad_record_count() {
        let raw = sample_plain();
        let mut alt = vec![0xABu8; ALT_MARKER_OFFSET];
        alt.extend_from_slice(&raw);
        let parsed = parse_plain(&alt).unwrap();
        assert_eq!(
            parsed.encode().unwrap_err().error_kind(),
            ErrorKind::Unsupported
        );

        let mut bad = parse_plain(&raw).unwrap();
        bad.imgs.pop();
        assert_eq!(bad.encode().unwrap_err().error_kind(), ErrorKind::Length);
    }
}
