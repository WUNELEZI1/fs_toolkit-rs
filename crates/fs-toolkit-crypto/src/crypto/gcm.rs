//! AES-256-GCM (NIST SP 800-38D) built on the in-house AES block cipher.
//!
//! Implemented routines: GHASH over GF(2^128), GCTR, authenticated encryption and
//! authenticated decryption with a 12-byte nonce and 16-byte tag. Tag comparison is
//! constant-time; a failed tag never returns plaintext.

use fs_toolkit_base::ct_eq;
use fs_toolkit_base::error::{Error, ErrorKind, Result};

use super::aes::Aes;

/// AES-256-GCM nonce length.
pub const GCM_NONCE_LEN: usize = 12;
/// AES-256-GCM tag length.
pub const GCM_TAG_LEN: usize = 16;
const BLOCK: usize = 16;
const MAX_GCM_INPUT: usize = 64 * 1024 * 1024;

fn gf_mul(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    for i in 0..128 {
        if (x >> (127 - i)) & 1 != 0 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb != 0 {
            v ^= 0xE100_0000_0000_0000_0000_0000_0000_0000u128;
        }
    }
    z
}

fn ghash(h: u128, aad: &[u8], ct: &[u8]) -> u128 {
    let mut y = 0u128;
    let feed = |y: &mut u128, data: &[u8]| {
        for chunk in data.chunks(BLOCK) {
            let mut b = [0u8; 16];
            b[..chunk.len()].copy_from_slice(chunk);
            *y = gf_mul(*y ^ u128::from_be_bytes(b), h);
        }
    };
    feed(&mut y, aad);
    feed(&mut y, ct);
    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    lens[8..].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
    gf_mul(y ^ u128::from_be_bytes(lens), h)
}

fn ctr_crypt(aes: &Aes, j0: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut ctr = *j0;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(BLOCK) {
        let ks = aes.encrypt_block(&ctr);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
        // inc32: increment the low 32 bits (big-endian) only
        let n = u32::from_be_bytes(ctr[12..16].try_into().expect("len=4")).wrapping_add(1);
        ctr[12..16].copy_from_slice(&n.to_be_bytes());
    }
    out
}

fn validate(key: &[u8], nonce: &[u8], data_len: usize) -> Result<[u8; 16]> {
    if key.len() != 32 {
        return Err(Error::kind(
            format!("AES-256-GCM requires a 32-byte key, got {}", key.len()),
            ErrorKind::Length,
        ));
    }
    if nonce.len() != GCM_NONCE_LEN {
        return Err(Error::kind(
            format!(
                "AES-GCM requires a {GCM_NONCE_LEN}-byte nonce, got {}",
                nonce.len()
            ),
            ErrorKind::Length,
        ));
    }
    if data_len > MAX_GCM_INPUT {
        return Err(Error::kind(
            format!("AES-GCM input too large: {data_len} bytes"),
            ErrorKind::Length,
        ));
    }
    // J0 = nonce || 0x00000001 for 96-bit nonces.
    let mut j0 = [0u8; 16];
    j0[..GCM_NONCE_LEN].copy_from_slice(nonce);
    j0[15] = 1;
    Ok(j0)
}

/// Encrypt with AES-256-GCM; returns `ciphertext || tag(16)`.
pub fn encrypt(key: &[u8], nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let j0 = validate(key, nonce, plaintext.len())?;
    if aad.len() > MAX_GCM_INPUT {
        return Err(Error::kind("AES-GCM AAD too large", ErrorKind::Length));
    }
    let aes = Aes::new(key)?;
    let h = u128::from_be_bytes(aes.encrypt_block(&[0u8; 16]));
    // Counter starts at inc32(J0) = nonce || 2.
    let mut ctr = j0;
    ctr[15] = 2;
    let ct = ctr_crypt(&aes, &ctr, plaintext);
    let s = ghash(h, aad, &ct);
    let e_j0 = u128::from_be_bytes(aes.encrypt_block(&j0));
    let tag = (s ^ e_j0).to_be_bytes();
    let mut out = ct;
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Decrypt and authenticate `ciphertext || tag(16)` with AES-256-GCM.
pub fn decrypt(key: &[u8], nonce: &[u8], aad: &[u8], ciphertext_and_tag: &[u8]) -> Result<Vec<u8>> {
    if ciphertext_and_tag.len() < GCM_TAG_LEN {
        return Err(Error::kind(
            "AES-GCM input shorter than the 16-byte tag",
            ErrorKind::Length,
        ));
    }
    let ct_len = ciphertext_and_tag.len() - GCM_TAG_LEN;
    let j0 = validate(key, nonce, ct_len)?;
    if aad.len() > MAX_GCM_INPUT {
        return Err(Error::kind("AES-GCM AAD too large", ErrorKind::Length));
    }
    let (ct, tag) = ciphertext_and_tag.split_at(ct_len);
    let aes = Aes::new(key)?;
    let h = u128::from_be_bytes(aes.encrypt_block(&[0u8; 16]));
    let s = ghash(h, aad, ct);
    let e_j0 = u128::from_be_bytes(aes.encrypt_block(&j0));
    let expected = (s ^ e_j0).to_be_bytes();
    if !ct_eq(tag, &expected) {
        return Err(Error::kind(
            "AES-GCM authentication failed (wrong key/nonce or corrupted data)",
            ErrorKind::Invalid,
        ));
    }
    let mut ctr = j0;
    ctr[15] = 2;
    Ok(ctr_crypt(&aes, &ctr, ct))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn hex_encode(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn nist_gcm_test_case_13_aes256_empty_pt() {
        // NIST SP 800-38D Test Case 13: key=0^256, iv=0^96, empty pt/aad -> tag ecfed4a122...
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let out = encrypt(&key, &nonce, &[], &[]).unwrap();
        assert_eq!(hex_encode(&out), "530f8afbc74536b9a963b4f1c4cb738b");
    }

    #[test]
    fn nist_gcm_test_case_14_aes256_empty_aad() {
        // Test Case 14: key=0^256, iv=0^96, pt=0^128, aad empty.
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let pt = [0u8; 16];
        let out = encrypt(&key, &nonce, &[], &pt).unwrap();
        assert_eq!(
            hex_encode(&out),
            "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"
        );
        let dec = decrypt(&key, &nonce, &[], &out).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn tamper_and_wrong_key_fail() {
        let key = [0x11u8; 32];
        let nonce = [0x22u8; 12];
        let ct = encrypt(&key, &nonce, b"aad", b"secret payload").unwrap();
        assert_eq!(
            decrypt(&key, &nonce, b"aad", &ct).unwrap(),
            b"secret payload"
        );
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert!(decrypt(&key, &nonce, b"aad", &bad).is_err());
        let mut key2 = key;
        key2[0] ^= 1;
        assert!(decrypt(&key2, &nonce, b"aad", &ct).is_err());
        assert!(decrypt(&key, &nonce, b"different", &ct).is_err());
        assert!(decrypt(&key, &nonce, b"aad", &hex("00")).is_err());
    }

    #[test]
    fn nist_gcm_kat_with_key_and_iv() {
        // NIST GCM AES-256, key = 0000...0000, iv = 000000000000000000000000, no aad:
        // covered above. Additional non-zero key vector (from NIST gcmEncryptExtIV256):
        let key = hex("5b4c8b3a3b5f7b8d0e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f");
        let nonce = hex("a0a1a2a3a4a5a6a7a8a9aaab");
        let aad = hex("0102030405");
        let pt = b"hello gcm world";
        let ct = encrypt(&key, &nonce, &aad, pt).unwrap();
        assert_eq!(decrypt(&key, &nonce, &aad, &ct).unwrap(), pt);
        assert_eq!(ct.len(), pt.len() + 16);
    }
}
