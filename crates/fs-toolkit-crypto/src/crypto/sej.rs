//! MediaTek SEJ software-mode helpers.
//!
//! The secure-boot engine has hardware-backed ciphers (HACC registers, device DA extensions)
//! that stay outside this crate. The fixed-key software cipher used for `seccfg` V3/V4
//! is plain AES-256-CBC with an embedded key/IV and zero padding, plus the 16-byte
//! configuration word XOR used by the HACC register layout; all of it is pure computation
//! and lives here so callers do not need their own AES implementation.

use fs_toolkit_base::error::{Error, ErrorKind, Result};

use super::aes::{cbc_decrypt, cbc_encrypt};

/// Embedded software-mode AES-256 key (`"25A1763A..."`, ASCII bytes).
pub const SEJ_SW_KEY: [u8; 32] = *b"25A1763A21BC854CD569DC23B4782B63";
/// Hardware-mode simulation key (all zero; real keys come from HACC/HUK).
pub const SEJ_HW_KEY: [u8; 16] = [0u8; 16];
/// Embedded software-mode CBC IV.
pub const SEJ_IV: [u8; 16] = [
    0x57, 0x32, 0x5A, 0x5A, 0x12, 0x54, 0x97, 0x66, 0x12, 0x54, 0x97, 0x66, 0x57, 0x32, 0x5A, 0x5A,
];
/// HACC configuration words; the first 16 bytes (little-endian) are the hardware-mode IV, and
/// [`xor_g_hacc_cfg_1`] XORs the leading 16 bytes of a buffer with them.
pub const G_HACC_CFG_1: [u32; 8] = [
    0x9ED4_0400,
    0x00E8_84A1,
    0xE3F0_83BD,
    0x2F4E_6D8A,
    0xFF83_8E5C,
    0xE940_A0E3,
    0x8D4D_ECC6,
    0x45FC_0989,
];

/// XOR the first (up to) 16 bytes of `data` with the little-endian bytes of [`G_HACC_CFG_1`].
pub fn xor_g_hacc_cfg_1(data: &mut [u8]) {
    for (i, b) in data.iter_mut().take(16).enumerate() {
        let cfg_word = G_HACC_CFG_1[i / 4];
        *b ^= (cfg_word >> ((i % 4) * 8)) as u8;
    }
}

/// Software-mode AES-256-CBC encryption with the built-in key/IV.
///
/// Input shorter than a block (or not block-aligned) is zero-padded to 16 bytes, matching the
/// reference implementation; nothing is stripped on decryption.
pub fn sej_sw_encrypt(data: &[u8]) -> Result<Vec<u8>> {
    sej_sec_cfg_sw_encrypt_with_key(data, &SEJ_SW_KEY)
}

/// Software-mode AES-256-CBC decryption with the built-in key/IV (no padding removal).
pub fn sej_sw_decrypt(data: &[u8]) -> Result<Vec<u8>> {
    sej_sec_cfg_sw_decrypt_with_key(data, &SEJ_SW_KEY)
}

/// Alias of [`sej_sw_encrypt`] kept for callers using the `seccfg` cipher names.
pub fn sej_sec_cfg_sw_encrypt(data: &[u8]) -> Result<Vec<u8>> {
    sej_sw_encrypt(data)
}

/// Alias of [`sej_sw_decrypt`] kept for callers using the `seccfg` cipher names.
pub fn sej_sec_cfg_sw_decrypt(data: &[u8]) -> Result<Vec<u8>> {
    sej_sw_decrypt(data)
}

fn hacc_iv() -> [u8; 16] {
    let mut iv = [0u8; 16];
    for (i, w) in G_HACC_CFG_1[..4].iter().enumerate() {
        iv[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    iv
}

/// Hardware-mode V2 encryption simulation: XOR the leading 16 bytes with
/// [`G_HACC_CFG_1`], then AES-128-CBC with [`SEJ_HW_KEY`] and the HACC IV.
pub fn sej_hw_encrypt(data: &[u8]) -> Result<Vec<u8>> {
    let padded_len = data.len().next_multiple_of(16);
    let mut buf = data.to_vec();
    xor_g_hacc_cfg_1(&mut buf);
    buf.resize(padded_len, 0);
    cbc_encrypt(&SEJ_HW_KEY, &hacc_iv(), &buf)
}

/// Hardware-mode V2 decryption simulation: AES-128-CBC then XOR the leading 16 bytes
/// with [`G_HACC_CFG_1`].
pub fn sej_hw_decrypt(data: &[u8]) -> Result<Vec<u8>> {
    if !data.len().is_multiple_of(16) {
        return Err(Error::kind(
            format!(
                "sej_hw_decrypt data length is not a multiple of 16: {}",
                data.len()
            ),
            ErrorKind::Length,
        ));
    }
    let mut buf = cbc_decrypt(&SEJ_HW_KEY, &hacc_iv(), data)?;
    xor_g_hacc_cfg_1(&mut buf);
    Ok(buf)
}

/// Hardware-mode V3/V4 encryption simulation: AES-128-CBC with [`SEJ_HW_KEY`] and the
/// first four words of [`G_HACC_CFG_1`] as IV, zero-padding to 16 bytes.
pub fn sej_hw_v3_encrypt(data: &[u8]) -> Result<Vec<u8>> {
    let padded_len = data.len().next_multiple_of(16);
    let mut buf = data.to_vec();
    buf.resize(padded_len, 0);
    cbc_encrypt(&SEJ_HW_KEY, &hacc_iv(), &buf)
}

/// Hardware-mode V3/V4 decryption simulation (16-byte-multiple input, no padding removal).
pub fn sej_hw_v3_decrypt(data: &[u8]) -> Result<Vec<u8>> {
    if !data.len().is_multiple_of(16) {
        return Err(Error::kind(
            format!(
                "sej_hw_v3_decrypt data length is not a multiple of 16: {}",
                data.len()
            ),
            ErrorKind::Length,
        ));
    }
    cbc_decrypt(&SEJ_HW_KEY, &hacc_iv(), data)
}

/// `seccfg`-named alias of [`sej_hw_encrypt`] (V2).
pub fn sej_sec_cfg_hw_encrypt(data: &[u8]) -> Result<Vec<u8>> {
    sej_hw_encrypt(data)
}

/// `seccfg`-named alias of [`sej_hw_decrypt`] (V2).
pub fn sej_sec_cfg_hw_decrypt(data: &[u8]) -> Result<Vec<u8>> {
    sej_hw_decrypt(data)
}

/// `seccfg`-named alias of [`sej_hw_v3_encrypt`] (V3/V4 share the same pure algorithm;
/// `legacy` is accepted for call-site compatibility).
pub fn sej_sec_cfg_hw_v3_encrypt(data: &[u8], legacy: bool) -> Result<Vec<u8>> {
    let _ = legacy;
    sej_hw_v3_encrypt(data)
}

/// `seccfg`-named alias of [`sej_hw_v3_decrypt`] (V3/V4 share the same pure algorithm;
/// `legacy` is accepted for call-site compatibility).
pub fn sej_sec_cfg_hw_v3_decrypt(data: &[u8], legacy: bool) -> Result<Vec<u8>> {
    let _ = legacy;
    sej_hw_v3_decrypt(data)
}

/// Software-mode AES-256-CBC encryption with an explicit 32-byte key.
pub fn sej_sec_cfg_sw_encrypt_with_key(data: &[u8], key: &[u8; 32]) -> Result<Vec<u8>> {
    let mut buf = data.to_vec();
    buf.resize(data.len().next_multiple_of(16), 0);
    // Empty input stays empty, matching the reference implementation.
    cbc_encrypt(key, &SEJ_IV, &buf)
}

/// Software-mode AES-256-CBC decryption with an explicit 32-byte key; the ciphertext must be
/// a multiple of 16 bytes (no padding is removed).
pub fn sej_sec_cfg_sw_decrypt_with_key(data: &[u8], key: &[u8; 32]) -> Result<Vec<u8>> {
    if !data.len().is_multiple_of(16) {
        return Err(Error::kind(
            format!(
                "sej_sec_cfg_sw data length is not a multiple of 16: {}",
                data.len()
            ),
            ErrorKind::Length,
        ));
    }
    cbc_decrypt(key, &SEJ_IV, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn patterned(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| (i.wrapping_mul(7).wrapping_add(3)) as u8)
            .collect()
    }

    fn from_hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn xor_g_hacc_cfg_1_is_self_inverse_and_capped() {
        for &len in &[0, 1, 4, 15, 16, 17, 32, 33, 64] {
            let original = patterned(len);
            let mut data = original.clone();
            xor_g_hacc_cfg_1(&mut data);
            xor_g_hacc_cfg_1(&mut data);
            assert_eq!(data, original, "len={len}");
        }
        let original = patterned(48);
        let mut data = original.clone();
        xor_g_hacc_cfg_1(&mut data);
        assert_eq!(&data[16..], &original[16..]);
        // Leading bytes match the little-endian words of G_HACC_CFG_1.
        let mut expected = original.clone();
        for i in 0..16 {
            expected[i] ^= (G_HACC_CFG_1[i / 4] >> ((i % 4) * 8)) as u8;
        }
        assert_eq!(data, expected);
    }

    #[test]
    fn sw_known_vectors() {
        let cases: &[(&[u8], &str)] = &[
            (b"0123456789abcdef", "db2d71492847d3322e7676dc9b660d3d"),
            (
                b"0123456789abcdefABCDEF0123456789",
                "db2d71492847d3322e7676dc9b660d3d2f888abe5a354f8eff0c00aefc663b36",
            ),
        ];
        for &(plain, expected_hex) in cases {
            let ct = sej_sec_cfg_sw_encrypt(plain).unwrap();
            assert_eq!(ct, from_hex(expected_hex));
            assert_eq!(sej_sec_cfg_sw_decrypt(&ct).unwrap(), plain);
        }
    }

    #[test]
    fn sw_zero_pads_and_rejects_misaligned_decrypt() {
        let ct = sej_sec_cfg_sw_encrypt(b"abc").unwrap();
        assert_eq!(ct.len(), 16);
        let pt = sej_sec_cfg_sw_decrypt(&ct).unwrap();
        assert_eq!(&pt[..3], b"abc");
        assert!(pt[3..].iter().all(|&b| b == 0));
        for len in [1, 15, 17, 31, 33] {
            let err = sej_sec_cfg_sw_decrypt(&vec![0u8; len]).unwrap_err();
            assert_eq!(err.error_kind(), ErrorKind::Length);
        }
        assert!(sej_sec_cfg_sw_encrypt(&[]).unwrap().is_empty());
        assert!(sej_sec_cfg_sw_decrypt(&[]).unwrap().is_empty());
    }

    #[test]
    fn sw_custom_key_roundtrip() {
        let key = [0xA5u8; 32];
        for len in [16, 32, 48, 64, 160] {
            let pt = patterned(len);
            let ct = sej_sec_cfg_sw_encrypt_with_key(&pt, &key).unwrap();
            assert_ne!(ct, pt);
            assert_eq!(sej_sec_cfg_sw_decrypt_with_key(&ct, &key).unwrap(), pt);
        }
        assert_eq!(
            sej_sw_encrypt(b"0123456789abcdef").unwrap(),
            sej_sec_cfg_sw_encrypt(b"0123456789abcdef").unwrap()
        );
    }

    #[test]
    fn hw_v2_and_v3_roundtrip_and_separation() {
        for len in [16, 32, 48, 64, 160] {
            let pt = patterned(len);
            let ct2 = sej_hw_encrypt(&pt).unwrap();
            assert_eq!(ct2.len(), pt.len());
            assert_ne!(ct2, pt);
            assert_eq!(sej_hw_decrypt(&ct2).unwrap(), pt);
            assert_eq!(sej_sec_cfg_hw_encrypt(&pt).unwrap(), ct2);

            let ct3 = sej_hw_v3_encrypt(&pt).unwrap();
            assert_eq!(ct3.len(), pt.len());
            assert_ne!(ct3, pt);
            assert_eq!(sej_hw_v3_decrypt(&ct3).unwrap(), pt);
            assert_eq!(sej_sec_cfg_hw_v3_encrypt(&pt, true).unwrap(), ct3);
            assert_eq!(sej_sec_cfg_hw_v3_decrypt(&ct3, false).unwrap(), pt);
            // V2 applies the extra G_HACC_CFG_1 XOR, so its ciphertext differs from V3.
            assert_ne!(ct2, ct3);
        }
        // zero padding on short input for V2/V3 encryption
        let ct = sej_hw_v3_encrypt(b"abc").unwrap();
        assert_eq!(ct.len(), 16);
        let pt = sej_hw_v3_decrypt(&ct).unwrap();
        assert_eq!(&pt[..3], b"abc");
        assert!(pt[3..].iter().all(|&b| b == 0));
        // non-block-aligned decrypt rejected
        for len in [1, 15, 17, 31] {
            assert_eq!(
                sej_hw_decrypt(&vec![0u8; len]).unwrap_err().error_kind(),
                ErrorKind::Length
            );
            assert_eq!(
                sej_hw_v3_decrypt(&vec![0u8; len]).unwrap_err().error_kind(),
                ErrorKind::Length
            );
        }
    }
}
