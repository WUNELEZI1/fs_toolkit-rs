//! AES-256-XTS helpers (IEEE 1619 / NIST SP 800-38E) for Android metadata and fscrypt contents.
//!
//! Thin, strictly validated wrappers over [`super::aes::xts_crypt`] / [`super::aes::xts_decrypt`]:
//! 64-byte double key (`key[0..32]` data key, `key[32..64]` tweak key), 16-byte tweak, in-place
//! operation and the little-endian sector-number tweak used by dm-crypt / fscrypt.

use fs_toolkit_base::error::{Error, ErrorKind, Result};

use super::aes::{xts_crypt, xts_decrypt};

/// AES-256-XTS key size: two independent 32-byte AES keys.
pub const XTS_KEY_LEN: usize = 64;
/// XTS tweak / AES block size.
pub const TWEAK_LEN: usize = 16;
/// Largest single buffer accepted by the sector helpers (64 KiB).
pub const MAX_SECTOR_BYTES: usize = 64 * 1024;

fn validate(key: &[u8], tweak: &[u8], data: &[u8]) -> Result<()> {
    if key.len() != XTS_KEY_LEN {
        return Err(Error::kind(
            format!("XTS key must be {XTS_KEY_LEN} bytes, got {}", key.len()),
            ErrorKind::Length,
        ));
    }
    if tweak.len() != TWEAK_LEN {
        return Err(Error::kind(
            format!("XTS tweak must be {TWEAK_LEN} bytes, got {}", tweak.len()),
            ErrorKind::Length,
        ));
    }
    if data.is_empty() || !data.len().is_multiple_of(16) || data.len() > MAX_SECTOR_BYTES {
        return Err(Error::kind(
            format!(
                "XTS data must be a non-zero 16-byte multiple <= {MAX_SECTOR_BYTES}, got {}",
                data.len()
            ),
            ErrorKind::Length,
        ));
    }
    Ok(())
}

/// Decrypt `data` in place with AES-256-XTS.
pub fn decrypt_xts(key: &[u8], tweak: &[u8], data: &mut [u8]) -> Result<()> {
    validate(key, tweak, data)?;
    let tweak_arr: [u8; 16] = tweak.try_into().expect("validated tweak length");
    let out = xts_decrypt(key, &tweak_arr, data)?;
    data.copy_from_slice(&out);
    Ok(())
}

/// Encrypt `data` in place with AES-256-XTS.
pub fn encrypt_xts(key: &[u8], tweak: &[u8], data: &mut [u8]) -> Result<()> {
    validate(key, tweak, data)?;
    let tweak_arr: [u8; 16] = tweak.try_into().expect("validated tweak length");
    let out = xts_crypt(key, &tweak_arr, data)?;
    data.copy_from_slice(&out);
    Ok(())
}

/// Build the dm-crypt / fscrypt little-endian sector tweak for `sector`.
pub fn sector_tweak(sector: u64) -> [u8; 16] {
    let mut t = [0u8; 16];
    t[..8].copy_from_slice(&sector.to_le_bytes());
    t
}

/// Decrypt one sector in place (tweak = little-endian `sector`).
pub fn decrypt_sector(key: &[u8], sector: u64, data: &mut [u8]) -> Result<()> {
    decrypt_xts(key, &sector_tweak(sector), data)
}

/// Encrypt one sector in place (tweak = little-endian `sector`).
pub fn encrypt_sector(key: &[u8], sector: u64, data: &mut [u8]) -> Result<()> {
    encrypt_xts(key, &sector_tweak(sector), data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn decrypt_matches_oracle_sector_zero_and_one() {
        let key: Vec<u8> = (0..64u8).collect();
        let mut ct = unhex("dc8c665b97cbc0246d4f1639a9678a3e2a2dcf4a3fbf1342ebbb771234f1a1c3");
        decrypt_sector(&key, 0, &mut ct).unwrap();
        assert_eq!(
            ct,
            unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        );
        let mut ct = unhex(
            "1174d583ea8c9aaedb845e67cedaef71cd6e6b4b5fc980b84992533f606a69a36b0b587b93866ba1e0550aa952baac7a",
        );
        decrypt_sector(&key, 1, &mut ct).unwrap();
        assert_eq!(ct, vec![0xA5u8; 48]);
    }

    #[test]
    fn encrypt_decrypt_roundtrip_and_validation() {
        let key: Vec<u8> = (0..64u8).collect();
        let pt: Vec<u8> = (0..80u8).map(|i| i.wrapping_mul(7)).collect();
        let mut buf = pt.clone();
        encrypt_sector(&key, 9, &mut buf).unwrap();
        assert_ne!(buf, pt);
        decrypt_sector(&key, 9, &mut buf).unwrap();
        assert_eq!(buf, pt);
        assert!(decrypt_xts(&key[..32], &[0u8; 16], &mut buf).is_err());
        assert!(decrypt_xts(&key, &[0u8; 8], &mut buf).is_err());
        assert!(decrypt_xts(&key, &[0u8; 16], &mut []).is_err());
        assert!(decrypt_xts(&key, &[0u8; 16], &mut [0u8; 17]).is_err());
        let mut huge = vec![0u8; MAX_SECTOR_BYTES + 16];
        assert!(decrypt_xts(&key, &[0u8; 16], &mut huge).is_err());
    }
}
