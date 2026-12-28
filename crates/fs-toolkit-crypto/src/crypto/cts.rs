//! AES-256-CBC-CTS (CBC-CS3) for fscrypt filenames.
//!
//! Linux fscrypt encrypts filenames with `cts(cbc(aes))` using **CBC-CS3** (NIST SP 800-38A
//! addendum, RFC 3962): for multi-block messages the final two ciphertext blocks are swapped
//! (ciphertext stealing), and a single-block message is plain CBC (kernel special case).
//! `smaller` names are padded to the policy's filename pad (4..32 bytes, min one AES block)
//! before encryption and trailing NUL padding is stripped on decryption.

use fs_toolkit_base::error::{Error, ErrorKind, Result};

use super::aes::{Aes, cbc_encrypt};

const BLOCK: usize = 16;
/// Largest accepted filename ciphertext/plaintext size (fscrypt caps names at 255 bytes; allow 512).
pub const MAX_FILENAME_BYTES: usize = 512;

fn validate(key: &[u8], data: &[u8]) -> Result<()> {
    if key.len() != 32 {
        return Err(Error::kind(
            format!("CTS key must be 32 bytes, got {}", key.len()),
            ErrorKind::Length,
        ));
    }
    if data.len() < BLOCK || data.len() > MAX_FILENAME_BYTES {
        return Err(Error::kind(
            format!(
                "CTS data length must be in {BLOCK}..={MAX_FILENAME_BYTES}, got {}",
                data.len()
            ),
            ErrorKind::Length,
        ));
    }
    Ok(())
}

/// Encrypt with kernel CBC-CS3 (output length == input length).
pub fn encrypt_cts(key: &[u8], iv: &[u8; BLOCK], pt: &[u8]) -> Result<Vec<u8>> {
    validate(key, pt)?;
    let aes = Aes::new(key)?;
    if pt.len() == BLOCK {
        // Kernel special case: nbytes == bsize -> plain CBC of one block.
        let mut b = [0u8; BLOCK];
        for i in 0..BLOCK {
            b[i] = pt[i] ^ iv[i];
        }
        return Ok(aes.encrypt_block(&b).to_vec());
    }
    let m = (pt.len() - 1) / BLOCK; // number of full blocks before the final (possibly full) block
    let d = pt.len() - m * BLOCK; // 1..=BLOCK
    // CBC encrypt the first m full blocks: C_1..C_m.
    let mut outs = Vec::with_capacity(pt.len());
    let first_blocks = &pt[..m * BLOCK];
    let c_prefix = cbc_encrypt(key, iv, first_blocks)?;
    // C_m (last full ciphertext block) is the last block of c_prefix.
    let c_m = &c_prefix[(m - 1) * BLOCK..m * BLOCK];
    // X = E((last partial block || zeros) xor C_m).
    let mut x = [0u8; BLOCK];
    let tail = &pt[m * BLOCK..];
    for i in 0..BLOCK {
        let p = if i < d { tail[i] } else { 0 };
        x[i] = p ^ c_m[i];
    }
    let x_enc = aes.encrypt_block(&x);
    // Output: C_1..C_{m-1} || X || MSB_d(C_m).
    outs.extend_from_slice(&c_prefix[..(m - 1) * BLOCK]);
    outs.extend_from_slice(&x_enc);
    outs.extend_from_slice(&c_m[..d]);
    Ok(outs)
}

/// Decrypt with kernel CBC-CS3 (output length == input length).
pub fn decrypt_cts(key: &[u8], iv: &[u8; BLOCK], ct: &[u8]) -> Result<Vec<u8>> {
    validate(key, ct)?;
    let aes = Aes::new(key)?;
    if ct.len() == BLOCK {
        let mut b = [0u8; BLOCK];
        b.copy_from_slice(ct);
        let d = aes.decrypt_block(&b);
        let mut out = vec![0u8; BLOCK];
        for i in 0..BLOCK {
            out[i] = d[i] ^ iv[i];
        }
        return Ok(out);
    }
    let m = (ct.len() - 1) / BLOCK;
    let d = ct.len() - m * BLOCK;
    // C_1..C_{m-1}
    let mut prev = *iv;
    let mut out = Vec::with_capacity(ct.len());
    for i in 0..m - 1 {
        let mut c = [0u8; BLOCK];
        c.copy_from_slice(&ct[i * BLOCK..(i + 1) * BLOCK]);
        let dec = aes.decrypt_block(&c);
        let mut p = [0u8; BLOCK];
        for k in 0..BLOCK {
            p[k] = dec[k] ^ prev[k];
        }
        out.extend_from_slice(&p);
        prev = c;
    }
    // X at block index m-1, tail T at offset m*BLOCK..m*BLOCK+d.
    let mut x = [0u8; BLOCK];
    x.copy_from_slice(&ct[(m - 1) * BLOCK..m * BLOCK]);
    let y = aes.decrypt_block(&x); // Y = P_last* xor C_m
    let t = &ct[m * BLOCK..];
    let mut p_last = vec![0u8; d];
    for i in 0..d {
        p_last[i] = y[i] ^ t[i];
    }
    // Recover C_m = T || LSB_{BLOCK-d}(Y)
    let mut c_m = [0u8; BLOCK];
    c_m[..d].copy_from_slice(t);
    c_m[d..].copy_from_slice(&y[d..]);
    let dec_m = aes.decrypt_block(&c_m);
    let mut p_m = [0u8; BLOCK];
    for i in 0..BLOCK {
        p_m[i] = dec_m[i] ^ prev[i];
    }
    out.extend_from_slice(&p_m);
    out.extend_from_slice(&p_last);
    Ok(out)
}

fn round_up(v: usize, align: usize) -> usize {
    v.div_ceil(align) * align
}

/// Pad + encrypt an fscrypt filename with CBC-CS3.
///
/// `pad` is the policy filename padding (4, 8, 16 or 32). Plaintext is padded with zeros to a
/// multiple of `pad`, and enlarged to at least one AES block (16 bytes) when shorter.
/// `iv` is normally all-zero for filename encryption.
pub fn cts_encrypt_filename(
    key: &[u8],
    iv: &[u8; 16],
    pad: usize,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    if !matches!(pad, 4 | 8 | 16 | 32) {
        return Err(Error::kind(
            format!("invalid fscrypt filename pad {pad}"),
            ErrorKind::Invalid,
        ));
    }
    if plaintext.is_empty() || plaintext.len() > 255 {
        return Err(Error::kind(
            format!(
                "fscrypt filename length {} out of range 1..=255",
                plaintext.len()
            ),
            ErrorKind::Invalid,
        ));
    }
    let padded_len = round_up(plaintext.len(), pad).max(BLOCK);
    if padded_len > MAX_FILENAME_BYTES {
        return Err(Error::kind("fscrypt filename too long", ErrorKind::Length));
    }
    let mut buf = vec![0u8; padded_len];
    buf[..plaintext.len()].copy_from_slice(plaintext);
    encrypt_cts(key, iv, &buf)
}

/// Decrypt an fscrypt filename ciphertext and strip trailing NUL padding.
pub fn cts_decrypt_filename(
    key: &[u8],
    iv: &[u8; 16],
    pad: usize,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    if !matches!(pad, 4 | 8 | 16 | 32) {
        return Err(Error::kind(
            format!("invalid fscrypt filename pad {pad}"),
            ErrorKind::Invalid,
        ));
    }
    if ciphertext.len() < BLOCK
        || ciphertext.len() > MAX_FILENAME_BYTES
        || !ciphertext.len().is_multiple_of(pad)
    {
        return Err(Error::kind(
            format!(
                "fscrypt filename ciphertext length {} invalid for pad {pad}",
                ciphertext.len()
            ),
            ErrorKind::Length,
        ));
    }
    let mut plain = decrypt_cts(key, iv, ciphertext)?;
    while plain.last() == Some(&0) {
        plain.pop();
    }
    if plain.is_empty() {
        return Err(Error::kind(
            "fscrypt filename decrypted to empty (wrong key or padding)",
            ErrorKind::Invalid,
        ));
    }
    Ok(plain)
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

    /// Authoritative CBC-CS3 vectors generated by OpenSSL 3.0 EVP_aes_256_cbc_cts (CS3).
    const ORACLE_CS3: &[(&str, &str)] = &[
        (
            "000102030405060708090a0b0c0d0e0f",
            "2169e247895c0845fddb880601db445c",
        ),
        (
            "000102030405060708090a0b0c0d0e0f10",
            "fc357a0ea9592040f7a75c82c79e2c5821",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e",
            "39428e05b75af5386c85b93a50f700162169e247895c0845fddb880601db44",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "137c99f331cab06c306d3697c81e454d2169e247895c0845fddb880601db445c",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
            "2169e247895c0845fddb880601db445c131fcb48975a56c1afece3c2f7dd715113",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
            "2169e247895c0845fddb880601db445c3fc15f79cacc2c4a28b847e105b2a6c4137c99f331cab06c306d3697c81e454d",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
            "2169e247895c0845fddb880601db445c137c99f331cab06c306d3697c81e454d16594dea85555b221942244e88f256b33fc15f79cacc2c4a28b847e105b2a6c4",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40",
            "2169e247895c0845fddb880601db445c137c99f331cab06c306d3697c81e454d3fc15f79cacc2c4a28b847e105b2a6c4d2f9120334fba6997c1a0cbb8fd11cec16",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
            "2169e247895c0845fddb880601db445c137c99f331cab06c306d3697c81e454d3fc15f79cacc2c4a28b847e105b2a6c45b1b60d172eb6025976197d01393e87b16594dea85555b221942244e88f256b3",
        ),
    ];

    #[test]
    fn matches_openssl_cs3_oracle() {
        let key = [0x11u8; 32];
        let iv = [0u8; 16];
        for (pt_hex, ct_hex) in ORACLE_CS3 {
            let pt = hex(pt_hex);
            let ct = hex(ct_hex);
            assert_eq!(
                hex_encode(&encrypt_cts(&key, &iv, &pt).unwrap()),
                hex_encode(&ct)
            );
            assert_eq!(
                hex_encode(&decrypt_cts(&key, &iv, &ct).unwrap()),
                hex_encode(&pt)
            );
        }
    }

    #[test]
    fn roundtrip_all_lengths_16_to_80() {
        let key = [0x22u8; 32];
        let iv = [0x33u8; 16];
        for len in 16..=80 {
            let pt: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(7)).collect();
            let ct = encrypt_cts(&key, &iv, &pt).unwrap();
            assert_eq!(ct.len(), pt.len());
            assert_eq!(decrypt_cts(&key, &iv, &ct).unwrap(), pt, "len={len}");
        }
    }

    #[test]
    fn filename_padding_and_rejections() {
        let key = [0x44u8; 32];
        let iv = [0u8; 16];
        let long_name = vec![b'x'; 200];
        let names: [&[u8]; 4] = [b"a", b"init.rc", b"a-long-filename-with-17", &long_name];
        for pad in [4usize, 8, 16, 32] {
            for name in names {
                let ct = cts_encrypt_filename(&key, &iv, pad, name).unwrap();
                assert_eq!(ct.len() % pad, 0);
                assert!(ct.len() >= 16);
                assert_eq!(cts_decrypt_filename(&key, &iv, pad, &ct).unwrap(), name);
            }
        }
        assert!(cts_encrypt_filename(&key, &iv, 7, b"a").is_err());
        assert!(cts_encrypt_filename(&key, &iv, 4, b"").is_err());
        assert!(cts_decrypt_filename(&key, &iv, 16, &[0u8; 20]).is_err());
        assert!(decrypt_cts(&key, &iv, &[0u8; 15]).is_err());
        let huge = vec![0u8; MAX_FILENAME_BYTES + 1];
        assert!(decrypt_cts(&key, &iv, &huge).is_err());
    }
}
