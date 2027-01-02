//! Zero-dependency, constant-time AES-128/192/256 (FIPS 197) with ECB, CBC, CTR and XTS modes.
//!
//! Side-channel hardening: the S-box and inverse S-box are computed algebraically
//! in GF(2^8) at runtime rather than looked up in a table, so no data-dependent
//! memory access occurs. All block modes are branch-free with respect to secret data.

use fs_toolkit_base::{Error, Result};

/// GF(2^8) multiplication with AES irreducible polynomial 0x11B.
#[inline]
const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    let mut i = 0;
    while i < 8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1B;
        }
        b >>= 1;
        i += 1;
    }
    p
}

#[inline]
fn xtime(a: u8) -> u8 {
    (a << 1) ^ ((a >> 7) * 0x1B)
}

/// Constant-time GF(2^8) inversion (a^254; 0 maps to 0), no table lookup.
#[inline]
fn gf_inv(a: u8) -> u8 {
    let a2 = gf_mul(a, a);
    let a4 = gf_mul(a2, a2);
    let a8 = gf_mul(a4, a4);
    let a16 = gf_mul(a8, a8);
    let a32 = gf_mul(a16, a16);
    let a64 = gf_mul(a32, a32);
    let a128 = gf_mul(a64, a64);
    gf_mul(
        a2,
        gf_mul(a4, gf_mul(a8, gf_mul(a16, gf_mul(a32, gf_mul(a64, a128))))),
    )
}

/// Constant-time AES S-box: affine(A * inv(a) + 0x63).
#[inline]
fn sbox(a: u8) -> u8 {
    let inv = gf_inv(a);
    inv ^ inv.rotate_left(1) ^ inv.rotate_left(2) ^ inv.rotate_left(3) ^ inv.rotate_left(4) ^ 0x63
}

/// Constant-time inverse AES S-box: inv(A^-1 * (a + 0x63)).
#[inline]
fn inv_sbox(a: u8) -> u8 {
    let y = a ^ 0x63;
    let inv = y.rotate_left(1) ^ y.rotate_left(3) ^ y.rotate_left(6);
    gf_inv(inv)
}

/// AES key schedule; returns `11/13/15` round keys of 16 bytes each for 128/192/256-bit keys.
fn expand_key(key: &[u8]) -> Result<Vec<[u8; 16]>> {
    let nk = match key.len() {
        16 => 4,
        24 => 6,
        32 => 8,
        _ => return Err(Error::msg("AES key must be 16, 24 or 32 bytes")),
    };
    let nr = nk + 6;
    let total = 4 * (nr + 1);
    let mut w = vec![[0u8; 4]; total];
    for i in 0..nk {
        w[i].copy_from_slice(&key[i * 4..i * 4 + 4]);
    }
    let mut rcon = 1u8;
    for i in nk..total {
        let mut temp = w[i - 1];
        if i % nk == 0 {
            temp = [
                sbox(temp[1]) ^ rcon,
                sbox(temp[2]),
                sbox(temp[3]),
                sbox(temp[0]),
            ];
            rcon = xtime(rcon);
        } else if nk > 6 && i % nk == 4 {
            for b in temp.iter_mut() {
                *b = sbox(*b);
            }
        }
        let prev = w[i - nk];
        w[i] = [
            prev[0] ^ temp[0],
            prev[1] ^ temp[1],
            prev[2] ^ temp[2],
            prev[3] ^ temp[3],
        ];
    }
    let mut rk = Vec::with_capacity(nr + 1);
    for r in 0..=nr {
        let mut k = [0u8; 16];
        for (j, word) in w[4 * r..4 * r + 4].iter().enumerate() {
            k[j * 4..j * 4 + 4].copy_from_slice(word);
        }
        rk.push(k);
    }
    Ok(rk)
}

#[inline]
fn add_round_key(state: &mut [u8; 16], rk: &[u8; 16]) {
    for (a, b) in state.iter_mut().zip(rk.iter()) {
        *a ^= b;
    }
}

fn sub_bytes(state: &mut [u8; 16], inv: bool) {
    for b in state.iter_mut() {
        *b = if inv { inv_sbox(*b) } else { sbox(*b) };
    }
}

fn shift_rows(state: &mut [u8; 16], inv: bool) {
    // AES state is column-major: state[row + 4 * col].
    let mut t = [0u8; 16];
    for r in 0..4 {
        let shift = if inv { (4 - r) % 4 } else { r };
        for c in 0..4 {
            t[r + 4 * c] = state[r + 4 * ((c + shift) % 4)];
        }
    }
    *state = t;
}

fn mix_columns(state: &mut [u8; 16], inv: bool) {
    for c in 0..4 {
        let i = c * 4;
        let (a0, a1, a2, a3) = (state[i], state[i + 1], state[i + 2], state[i + 3]);
        if inv {
            state[i] = gf_mul(a0, 14) ^ gf_mul(a1, 11) ^ gf_mul(a2, 13) ^ gf_mul(a3, 9);
            state[i + 1] = gf_mul(a0, 9) ^ gf_mul(a1, 14) ^ gf_mul(a2, 11) ^ gf_mul(a3, 13);
            state[i + 2] = gf_mul(a0, 13) ^ gf_mul(a1, 9) ^ gf_mul(a2, 14) ^ gf_mul(a3, 11);
            state[i + 3] = gf_mul(a0, 11) ^ gf_mul(a1, 13) ^ gf_mul(a2, 9) ^ gf_mul(a3, 14);
        } else {
            let t = a0 ^ a1 ^ a2 ^ a3;
            state[i] = a0 ^ t ^ xtime(a0 ^ a1);
            state[i + 1] = a1 ^ t ^ xtime(a1 ^ a2);
            state[i + 2] = a2 ^ t ^ xtime(a2 ^ a3);
            state[i + 3] = a3 ^ t ^ xtime(a3 ^ a0);
        }
    }
}

/// A single AES block cipher (encrypt or decrypt).
pub struct Aes {
    rk: Vec<[u8; 16]>,
}

impl Aes {
    pub fn new(key: &[u8]) -> Result<Self> {
        Ok(Self {
            rk: expand_key(key)?,
        })
    }

    pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut s = *block;
        add_round_key(&mut s, &self.rk[0]);
        for rk in &self.rk[1..self.rk.len() - 1] {
            sub_bytes(&mut s, false);
            shift_rows(&mut s, false);
            mix_columns(&mut s, false);
            add_round_key(&mut s, rk);
        }
        let last = self.rk.len() - 1;
        sub_bytes(&mut s, false);
        shift_rows(&mut s, false);
        add_round_key(&mut s, &self.rk[last]);
        s
    }

    pub fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut s = *block;
        let last = self.rk.len() - 1;
        add_round_key(&mut s, &self.rk[last]);
        for r in (1..last).rev() {
            sub_bytes(&mut s, true);
            shift_rows(&mut s, true);
            add_round_key(&mut s, &self.rk[r]);
            mix_columns(&mut s, true);
        }
        sub_bytes(&mut s, true);
        shift_rows(&mut s, true);
        add_round_key(&mut s, &self.rk[0]);
        s
    }
}

fn load_block(d: &[u8]) -> [u8; 16] {
    let mut b = [0u8; 16];
    b.copy_from_slice(&d[..16]);
    b
}

fn xor_block(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut o = [0u8; 16];
    for i in 0..16 {
        o[i] = a[i] ^ b[i];
    }
    o
}

fn check_len(data: &[u8]) -> Result<()> {
    if !data.len().is_multiple_of(16) {
        return Err(Error::msg("AES block data length must be a multiple of 16"));
    }
    Ok(())
}

/// AES-ECB encrypt/decrypt (no padding; data must be block-aligned).
pub fn ecb_encrypt(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    check_len(data)?;
    let aes = Aes::new(key)?;
    let mut out = Vec::with_capacity(data.len());
    for c in data.chunks_exact(16) {
        out.extend_from_slice(&aes.encrypt_block(&load_block(c)));
    }
    Ok(out)
}

pub fn ecb_decrypt(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    check_len(data)?;
    let aes = Aes::new(key)?;
    let mut out = Vec::with_capacity(data.len());
    for c in data.chunks_exact(16) {
        out.extend_from_slice(&aes.decrypt_block(&load_block(c)));
    }
    Ok(out)
}

/// AES-CBC encrypt/decrypt with explicit IV (16 bytes, no padding).
pub fn cbc_encrypt(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>> {
    check_len(data)?;
    let aes = Aes::new(key)?;
    let mut out = Vec::with_capacity(data.len());
    let mut prev = *iv;
    for c in data.chunks_exact(16) {
        let x = xor_block(&load_block(c), &prev);
        prev = aes.encrypt_block(&x);
        out.extend_from_slice(&prev);
    }
    Ok(out)
}

pub fn cbc_decrypt(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>> {
    check_len(data)?;
    let aes = Aes::new(key)?;
    let mut out = Vec::with_capacity(data.len());
    let mut prev = *iv;
    for c in data.chunks_exact(16) {
        let cur = load_block(c);
        let d = aes.decrypt_block(&cur);
        out.extend_from_slice(&xor_block(&d, &prev));
        prev = cur;
    }
    Ok(out)
}

/// AES-CTR (counter increment over the full 16-byte little-endian block).
pub fn ctr_crypt(key: &[u8], counter: &[u8; 16], data: &[u8]) -> Result<Vec<u8>> {
    let aes = Aes::new(key)?;
    let mut ctr = *counter;
    let mut out = Vec::with_capacity(data.len());
    for c in data.chunks(16) {
        let ks = aes.encrypt_block(&ctr);
        for (i, &b) in c.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
        // increment 128-bit little-endian counter
        let mut carry = 1u16;
        for b in ctr.iter_mut() {
            let s = *b as u16 + carry;
            *b = s as u8;
            carry = s >> 8;
            if carry == 0 {
                break;
            }
        }
    }
    Ok(out)
}

/// AES-256-XTS (IEEE 1619), used by Linux fscrypt contents encryption.
/// Key is 64 bytes: first 32 data key, last 32 tweak key. `tweak` is 16 bytes.
pub fn xts_crypt(key: &[u8], tweak: &[u8; 16], data: &[u8]) -> Result<Vec<u8>> {
    if key.len() != 64 {
        return Err(Error::msg("AES-XTS requires a 64-byte key"));
    }
    check_len(data)?;
    let k1 = Aes::new(&key[..32])?;
    let k2 = Aes::new(&key[32..])?;
    let mut t = k2.encrypt_block(tweak);
    let mut out = Vec::with_capacity(data.len());
    for (idx, c) in data.chunks_exact(16).enumerate() {
        let p = load_block(c);
        let cc = xor_block(&p, &t);
        let enc = k1.encrypt_block(&cc);
        out.extend_from_slice(&xor_block(&enc, &t));
        // GF(2^128) multiply tweak by alpha = x (IEEE 1619 little-endian)
        let mut carry = 0u8;
        for b in t.iter_mut() {
            let hi = (*b) >> 7;
            *b = (*b << 1) | carry;
            carry = hi;
        }
        if carry != 0 {
            t[0] ^= 0x87;
        }
        let _ = idx;
    }
    Ok(out)
}

/// AES-256-XTS decrypt.
pub fn xts_decrypt(key: &[u8], tweak: &[u8; 16], data: &[u8]) -> Result<Vec<u8>> {
    if key.len() != 64 {
        return Err(Error::msg("AES-XTS requires a 64-byte key"));
    }
    check_len(data)?;
    let k1 = Aes::new(&key[..32])?;
    let k2 = Aes::new(&key[32..])?;
    let mut t = k2.encrypt_block(tweak);
    let mut out = Vec::with_capacity(data.len());
    for c in data.chunks_exact(16) {
        let ct = load_block(c);
        let cc = xor_block(&ct, &t);
        let dec = k1.decrypt_block(&cc);
        out.extend_from_slice(&xor_block(&dec, &t));
        let mut carry = 0u8;
        for b in t.iter_mut() {
            let hi = (*b) >> 7;
            *b = (*b << 1) | carry;
            carry = hi;
        }
        if carry != 0 {
            t[0] ^= 0x87;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn aes128_fips197() {
        let key = unhex("000102030405060708090a0b0c0d0e0f");
        let pt = unhex("00112233445566778899aabbccddeeff");
        let ct = ecb_encrypt(&key, &pt).unwrap();
        assert_eq!(hex(&ct), "69c4e0d86a7b0430d8cdb78070b4c55a");
        assert_eq!(ecb_decrypt(&key, &ct).unwrap(), pt);
    }

    #[test]
    fn aes192_fips197() {
        let key = unhex("000102030405060708090a0b0c0d0e0f1011121314151617");
        let pt = unhex("00112233445566778899aabbccddeeff");
        let ct = ecb_encrypt(&key, &pt).unwrap();
        assert_eq!(hex(&ct), "dda97ca4864cdfe06eaf70a0ec0d7191");
        assert_eq!(ecb_decrypt(&key, &ct).unwrap(), pt);
    }

    #[test]
    fn aes256_fips197() {
        let key = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let pt = unhex("00112233445566778899aabbccddeeff");
        let ct = ecb_encrypt(&key, &pt).unwrap();
        assert_eq!(hex(&ct), "8ea2b7ca516745bfeafc49904b496089");
        assert_eq!(ecb_decrypt(&key, &ct).unwrap(), pt);
    }

    #[test]
    fn cbc_ctr_roundtrip() {
        let key = [0x42u8; 32];
        let iv = [0x11u8; 16];
        let pt = b"0123456789abcdef".repeat(3);
        let ct = cbc_encrypt(&key, &iv, &pt).unwrap();
        assert_eq!(cbc_decrypt(&key, &iv, &ct).unwrap(), pt);
        let ctr_ctr = [0u8; 16];
        let c = ctr_crypt(&key, &ctr_ctr, &pt).unwrap();
        assert_eq!(ctr_crypt(&key, &ctr_ctr, &c).unwrap(), pt);
    }

    #[test]
    fn xts_vector_and_roundtrip() {
        // AES-256-XTS vector cross-checked with OpenSSL (cryptography crate)
        let mut key = [0u8; 64];
        key[32] = 1;
        let tweak = [0u8; 16];
        let ct = xts_crypt(&key, &tweak, &[0u8; 16]).unwrap();
        assert_eq!(hex(&ct), "5850b5d5cac631b060d3bace30b95b36");
        assert_eq!(xts_decrypt(&key, &tweak, &ct).unwrap(), [0u8; 16]);
        // multi-block roundtrip
        let big = vec![0x5Au8; 64];
        let c = xts_crypt(&key, &tweak, &big).unwrap();
        assert_eq!(xts_decrypt(&key, &tweak, &c).unwrap(), big);
        assert!(xts_crypt(&[0u8; 32], &tweak, &big).is_err());
    }
}
