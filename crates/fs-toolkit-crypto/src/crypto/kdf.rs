//! Zero-dependency HMAC, HKDF and PBKDF2 built on the in-house SHA-256 / SHA-512.
//!
//! All digest comparisons use `fs_toolkit_base::ct_eq` (constant time) and key material
//! is accepted as plain bytes so callers can hold it in `fs_toolkit_base::SecretBuf`.

use fs_toolkit_base::{Error, Result, ct_eq};

use crate::sha256::{Sha256, digest as sha256};
use crate::sha512::{Sha512, digest as sha512};

// ---- HMAC -------------------------------------------------------------------

fn hmac_core<F>(key: &[u8], data: &[u8], block: usize, mut hash: F) -> Vec<u8>
where
    F: FnMut(&[u8]) -> Vec<u8>,
{
    let k = if key.len() > block {
        hash(key)
    } else {
        key.to_vec()
    };
    let mut ipad = vec![0x36u8; block];
    let mut opad = vec![0x5Cu8; block];
    for (i, &b) in k.iter().enumerate() {
        ipad[i] ^= b;
        opad[i] ^= b;
    }
    let mut inner = Vec::with_capacity(block + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let ih = hash(&inner);
    let mut outer = Vec::with_capacity(block + ih.len());
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&ih);
    let out = hash(&outer);
    fs_toolkit_base::zeroize(&mut ipad);
    fs_toolkit_base::zeroize(&mut opad);
    fs_toolkit_base::zeroize(&mut inner);
    fs_toolkit_base::zeroize(&mut outer);
    out
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let v = hmac_core(key, data, 64, |b| sha256(b).to_vec());
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    out
}

pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let v = hmac_core(key, data, 128, |b| sha512(b).to_vec());
    let mut out = [0u8; 64];
    out.copy_from_slice(&v);
    out
}

/// Constant-time HMAC verification.
pub fn hmac_sha256_verify(key: &[u8], data: &[u8], tag: &[u8]) -> Result<()> {
    let expected = hmac_sha256(key, data);
    if !ct_eq(&expected, tag) {
        return Err(Error::msg("HMAC-SHA256 verification failed"));
    }
    Ok(())
}

// ---- HKDF (RFC 5869) --------------------------------------------------------

/// HKDF-Extract with SHA-256; salt may be empty (treated as 32 zero bytes).
pub fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let zeros = [0u8; 32];
    let s = if salt.is_empty() { &zeros[..] } else { salt };
    hmac_sha256(s, ikm)
}

/// HKDF-Expand with SHA-256; `okm.len()` must be <= 255 * 32.
pub fn hkdf_expand_sha256(prk: &[u8], info: &[u8], okm: &mut [u8]) -> Result<()> {
    if okm.len() > 255 * 32 {
        return Err(Error::msg("HKDF output too long"));
    }
    let mut t = Vec::new();
    let mut done = 0usize;
    for counter in 1u8..=255 {
        let mut input = Vec::with_capacity(t.len() + info.len() + 1);
        input.extend_from_slice(&t);
        input.extend_from_slice(info);
        input.push(counter);
        t = hmac_sha256(prk, &input).to_vec();
        fs_toolkit_base::zeroize(&mut input);
        let take = (okm.len() - done).min(t.len());
        okm[done..done + take].copy_from_slice(&t[..take]);
        done += take;
        if done == okm.len() {
            fs_toolkit_base::zeroize(&mut t);
            return Ok(());
        }
    }
    Err(Error::msg("HKDF expand exhausted"))
}

/// One-shot HKDF-SHA256 (extract + expand).
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], okm: &mut [u8]) -> Result<()> {
    let prk = hkdf_extract_sha256(salt, ikm);
    let res = hkdf_expand_sha256(&prk, info, okm);
    let mut prk_bytes = prk;
    fs_toolkit_base::zeroize(&mut prk_bytes);
    res
}

// ---- HKDF-SHA512 (used by fscrypt v2 and Android key unwrap) ----------------

/// HKDF-Extract with SHA-512; empty salt is treated as 64 zero bytes.
pub fn hkdf_extract_sha512(salt: &[u8], ikm: &[u8]) -> [u8; 64] {
    let zeros = [0u8; 64];
    let s = if salt.is_empty() { &zeros[..] } else { salt };
    hmac_sha512(s, ikm)
}

/// HKDF-Expand with SHA-512; `okm.len()` must be <= 255 * 64.
pub fn hkdf_expand_sha512(prk: &[u8], info: &[u8], okm: &mut [u8]) -> Result<()> {
    if okm.len() > 255 * 64 {
        return Err(Error::msg("HKDF-SHA512 output too long"));
    }
    let mut t: Vec<u8> = Vec::new();
    let mut done = 0usize;
    for counter in 1u8..=255 {
        let mut input = Vec::with_capacity(t.len() + info.len() + 1);
        input.extend_from_slice(&t);
        input.extend_from_slice(info);
        input.push(counter);
        t = hmac_sha512(prk, &input).to_vec();
        fs_toolkit_base::zeroize(&mut input);
        let take = (okm.len() - done).min(t.len());
        okm[done..done + take].copy_from_slice(&t[..take]);
        done += take;
        if done == okm.len() {
            fs_toolkit_base::zeroize(&mut t);
            return Ok(());
        }
    }
    Err(Error::msg("HKDF-SHA512 expand exhausted"))
}

/// One-shot HKDF-SHA512 (extract + expand).
pub fn hkdf_sha512(ikm: &[u8], salt: &[u8], info: &[u8], okm: &mut [u8]) -> Result<()> {
    let mut prk = hkdf_extract_sha512(salt, ikm);
    let res = hkdf_expand_sha512(&prk, info, okm);
    fs_toolkit_base::zeroize(&mut prk);
    res
}

// ---- PBKDF2 (RFC 8018) ------------------------------------------------------

/// PBKDF2-HMAC-SHA256.
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], rounds: u32, out: &mut [u8]) -> Result<()> {
    if rounds == 0 {
        return Err(Error::msg("PBKDF2 rounds must be > 0"));
    }
    let hlen = 32usize;
    let blocks = out.len().div_ceil(hlen);
    if blocks > u32::MAX as usize {
        return Err(Error::msg("PBKDF2 output too long"));
    }
    let mut u = [0u8; 32];
    let mut t = [0u8; 32];
    for block in 1..=blocks {
        let mut salt_block = Vec::with_capacity(salt.len() + 4);
        salt_block.extend_from_slice(salt);
        salt_block.extend_from_slice(&(block as u32).to_be_bytes());
        u = hmac_sha256(password, &salt_block);
        t = u;
        for _ in 1..rounds {
            u = hmac_sha256(password, &u);
            for (a, b) in t.iter_mut().zip(u.iter()) {
                *a ^= b;
            }
        }
        let start = (block - 1) * hlen;
        let take = (out.len() - start).min(hlen);
        out[start..start + take].copy_from_slice(&t[..take]);
        fs_toolkit_base::zeroize(&mut salt_block);
    }
    fs_toolkit_base::zeroize(&mut u);
    fs_toolkit_base::zeroize(&mut t);
    Ok(())
}

/// Streaming SHA-256 hasher wrapper for callers that need incremental hashing.
pub fn sha256_hasher() -> Sha256 {
    Sha256::new()
}

/// Streaming SHA-512 hasher wrapper.
pub fn sha512_hasher() -> Sha512 {
    Sha512::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn hmac_sha256_rfc4231() {
        assert_eq!(
            hex(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert!(
            hmac_sha256_verify(
                b"Jefe",
                b"what do ya want for nothing?",
                &hmac_sha256(b"Jefe", b"what do ya want for nothing?")
            )
            .is_ok()
        );
        assert!(hmac_sha256_verify(b"Jefe", b"x", &hmac_sha256(b"Jefe", b"y")).is_err());
    }

    #[test]
    fn hmac_sha512_rfc4231() {
        assert_eq!(
            hex(&hmac_sha512(&[0x0b; 20], b"Hi There")),
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
        );
    }

    #[test]
    fn hkdf_rfc5869_vectors() {
        // RFC 5869 Test Case 1 (SHA-256)
        let ikm = [0x0b; 22];
        let salt = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let info = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let mut okm = [0u8; 42];
        hkdf_sha256(&ikm, &salt, &info, &mut okm).unwrap();
        assert_eq!(
            hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn hkdf_sha512_known_vector() {
        // RustCrypto oracle used by mtkclient: salt=64*0, info=[0x02], len=64.
        let master = [
            0xf2, 0xda, 0x50, 0xc1, 0x7c, 0x34, 0x82, 0x8d, 0x27, 0x35, 0xb6, 0xb6, 0x38, 0x79,
            0x8f, 0x95, 0x39, 0xa1, 0x78, 0x2b, 0xe9, 0x7f, 0x01, 0x75, 0x84, 0xfc, 0x57, 0x05,
            0xf4, 0x3e, 0x08, 0xc2, 0x8b, 0x74, 0x23, 0xe4, 0xb3, 0x5f, 0x56, 0x92, 0x38, 0x69,
            0x0d, 0xe0, 0x2f, 0x17, 0x2f, 0xc5, 0xab, 0x68, 0xe5, 0x90, 0x33, 0xdf, 0xb2, 0x40,
            0x3c, 0x08, 0x5a, 0x09, 0x1c, 0xef, 0x55, 0x16,
        ];
        let mut out = [0u8; 64];
        hkdf_sha512(&master, &[0u8; 64], &[2u8], &mut out).unwrap();
        assert_eq!(
            hex(&out),
            "0697b16c2480da3a422ce6381275808f821aa1a6679e7ca139fa7d69e60c7eb7eb4a20a2700243689ec2f54c3629dd973be8fed29c46f35134dec1a275e8b836"
        );
        assert!(hkdf_sha512(&master, &[], &[], &mut [0u8; 8]).is_ok());
        assert!(hkdf_sha512(&master, &[], &[], &mut vec![0u8; 255 * 64 + 1]).is_err());
    }

    #[test]
    fn pbkdf2_rfc6070_vectors() {
        // RFC 6070 (SHA-1 vectors don't apply; use known SHA-256 vectors)
        let mut out = [0u8; 32];
        pbkdf2_hmac_sha256(b"password", b"salt", 1, &mut out).unwrap();
        assert_eq!(
            hex(&out),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        pbkdf2_hmac_sha256(b"password", b"salt", 2, &mut out).unwrap();
        assert_eq!(
            hex(&out),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
        assert!(pbkdf2_hmac_sha256(b"p", b"s", 0, &mut out).is_err());
    }
}
