//! X25519 Diffie-Hellman key agreement (RFC 7748) over Curve25519.
//!
//! Pure-Rust implementation using a constant-time Montgomery ladder with conditional
//! swaps (`cswap`) and 5x51-bit field limbs (no secret-dependent branches or table
//! lookups). Inputs are clamped per RFC 7748; the peer coordinate's most significant
//! bit is masked. `diffie_hellman` rejects all-zero shared secrets produced by
//! low-order peer points with `ErrorKind::Invalid`.

use std::fmt;

use fs_toolkit_base::ct::zeroize;
use fs_toolkit_base::error::{Error, ErrorKind, Result};

use super::rng;

const MASK51: u64 = (1u64 << 51) - 1;
const BASEPOINT: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// Field element modulo `2^255 - 19` in five 51-bit limbs (little-endian order).
type Fe = [u64; 5];

const FE_ONE: Fe = [1, 0, 0, 0, 0];
const FE_A24: Fe = [121_665, 0, 0, 0, 0];

fn fe_add(a: Fe, b: Fe) -> Fe {
    [
        a[0] + b[0],
        a[1] + b[1],
        a[2] + b[2],
        a[3] + b[3],
        a[4] + b[4],
    ]
}

fn fe_sub(a: Fe, b: Fe) -> Fe {
    // Add 2p before subtracting so limbs never underflow (callers keep limbs < 2^52).
    const P2_0: u64 = 2 * ((1u64 << 51) - 19);
    const P2_N: u64 = 2 * ((1u64 << 51) - 1);
    [
        a[0] + P2_0 - b[0],
        a[1] + P2_N - b[1],
        a[2] + P2_N - b[2],
        a[3] + P2_N - b[3],
        a[4] + P2_N - b[4],
    ]
}

fn fe_mul(a: Fe, b: Fe) -> Fe {
    let a0 = a[0] as u128;
    let a1 = a[1] as u128;
    let a2 = a[2] as u128;
    let a3 = a[3] as u128;
    let a4 = a[4] as u128;
    let b0 = b[0] as u128;
    let b1_19 = (b[1] as u128) * 19;
    let b2_19 = (b[2] as u128) * 19;
    let b3_19 = (b[3] as u128) * 19;
    let b4_19 = (b[4] as u128) * 19;

    let mut c0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
    let mut c1 = a0 * (b[1] as u128) + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
    let mut c2 = a0 * (b[2] as u128) + a1 * (b[1] as u128) + a2 * b0 + a3 * b4_19 + a4 * b3_19;
    let mut c3 =
        a0 * (b[3] as u128) + a1 * (b[2] as u128) + a2 * (b[1] as u128) + a3 * b0 + a4 * b4_19;
    let mut c4 = a0 * (b[4] as u128)
        + a1 * (b[3] as u128)
        + a2 * (b[2] as u128)
        + a3 * (b[1] as u128)
        + a4 * b0;

    let mask = MASK51 as u128;
    for _ in 0..3 {
        c1 += c0 >> 51;
        c0 &= mask;
        c2 += c1 >> 51;
        c1 &= mask;
        c3 += c2 >> 51;
        c2 &= mask;
        c4 += c3 >> 51;
        c3 &= mask;
        let carry = c4 >> 51;
        c4 &= mask;
        c0 += carry * 19;
    }
    c1 += c0 >> 51;
    let r0 = (c0 & mask) as u64;
    c2 += c1 >> 51;
    let r1 = (c1 & mask) as u64;
    c3 += c2 >> 51;
    let r2 = (c2 & mask) as u64;
    c4 += c3 >> 51;
    let r3 = (c3 & mask) as u64;
    let carry = c4 >> 51;
    let r4 = (c4 & mask) as u64;
    [r0 + (carry as u64) * 19, r1, r2, r3, r4]
}

fn fe_sq(a: Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_mul_a24(a: Fe) -> Fe {
    fe_mul(a, FE_A24)
}

fn fe_from_bytes(bytes: &[u8; 32]) -> Fe {
    let load =
        |off: usize| -> u64 { u64::from_le_bytes(bytes[off..off + 8].try_into().expect("len=8")) };
    let l0 = load(0) & MASK51;
    let l1 = (load(6) >> 3) & MASK51;
    let l2 = (load(12) >> 6) & MASK51;
    let l3 = (load(19) >> 1) & MASK51;
    let l4 = (load(24) >> 12) & MASK51;
    [l0, l1, l2, l3, l4]
}

fn fe_to_bytes(mut l: Fe) -> [u8; 32] {
    // Normalize limbs into [0, 2^255) with a fixed number of carry passes.
    for _ in 0..6 {
        l[1] += l[0] >> 51;
        l[0] &= MASK51;
        l[2] += l[1] >> 51;
        l[1] &= MASK51;
        l[3] += l[2] >> 51;
        l[2] &= MASK51;
        l[4] += l[3] >> 51;
        l[3] &= MASK51;
        let carry = l[4] >> 51;
        l[4] &= MASK51;
        l[0] += carry * 19;
    }
    // Final non-wrapping pass leaves every limb below 2^51.
    l[1] += l[0] >> 51;
    l[0] &= MASK51;
    l[2] += l[1] >> 51;
    l[1] &= MASK51;
    l[3] += l[2] >> 51;
    l[2] &= MASK51;
    l[4] += l[3] >> 51;
    l[3] &= MASK51;

    // Canonical reduction: if value >= p = 2^255 - 19, subtract p.
    let mut q = (l[0] + 19) >> 51;
    q = (l[1] + q) >> 51;
    q = (l[2] + q) >> 51;
    q = (l[3] + q) >> 51;
    q = (l[4] + q) >> 51; // 0 or 1
    l[0] += 19 * q;
    let c = l[0] >> 51;
    l[0] &= MASK51;
    l[1] += c;
    let c = l[1] >> 51;
    l[1] &= MASK51;
    l[2] += c;
    let c = l[2] >> 51;
    l[2] &= MASK51;
    l[3] += c;
    let c = l[3] >> 51;
    l[3] &= MASK51;
    l[4] += c;
    // Dropping the carry out of limb 4 subtracts `q * 2^255`.
    l[4] &= MASK51;

    let x0 = l[0] | (l[1] << 51);
    let x1 = (l[1] >> 13) | (l[2] << 38);
    let x2 = (l[2] >> 26) | (l[3] << 25);
    let x3 = (l[3] >> 39) | (l[4] << 12);
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&x0.to_le_bytes());
    out[8..16].copy_from_slice(&x1.to_le_bytes());
    out[16..24].copy_from_slice(&x2.to_le_bytes());
    out[24..32].copy_from_slice(&x3.to_le_bytes());
    out
}

fn fe_invert(z: Fe) -> Fe {
    // z^(p-2), p-2 = 2^255 - 21; 31 little-endian bytes.
    const EXP: [u8; 32] = [
        0xEB, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0x7F,
    ];
    let mut result = FE_ONE;
    let mut started = false;
    for &byte in EXP.iter().rev() {
        for bit in (0..8).rev() {
            if started {
                result = fe_sq(result);
            }
            if (byte >> bit) & 1 != 0 {
                result = if started {
                    fe_mul(result, z)
                } else {
                    started = true;
                    z
                };
            }
        }
    }
    result
}

fn cswap(a: &mut Fe, b: &mut Fe, swap: u64) {
    let mask = 0u64.wrapping_sub(swap & 1);
    for i in 0..5 {
        let t = mask & (a[i] ^ b[i]);
        a[i] ^= t;
        b[i] ^= t;
    }
}

/// Clamp a 32-byte X25519 scalar in place per RFC 7748 §5.
///
/// Clears the low three bits, clears bit 255 and sets bit 254
/// (`scalar[0] &= 248; scalar[31] &= 127; scalar[31] |= 64;`).
pub fn clamp_scalar(scalar: &mut [u8; 32]) {
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
}

fn x25519_raw(mut k: [u8; 32], u: [u8; 32]) -> [u8; 32] {
    clamp_scalar(&mut k);
    let x1 = fe_from_bytes(&u);
    let mut x2 = FE_ONE;
    let mut z2 = [0u64; 5];
    let mut x3 = x1;
    let mut z3 = FE_ONE;
    let mut swap = 0u64;

    for t in (0..255).rev() {
        let kt = ((k[t / 8] >> (t % 8)) & 1) as u64;
        swap ^= kt;
        cswap(&mut x2, &mut x3, swap);
        cswap(&mut z2, &mut z3, swap);
        swap = kt;

        let a = fe_add(x2, z2);
        let aa = fe_sq(a);
        let b = fe_sub(x2, z2);
        let bb = fe_sq(b);
        let e = fe_sub(aa, bb);
        let c = fe_add(x3, z3);
        let d = fe_sub(x3, z3);
        let da = fe_mul(d, a);
        let cb = fe_mul(c, b);
        x3 = fe_sq(fe_add(da, cb));
        z3 = fe_mul(x1, fe_sq(fe_sub(da, cb)));
        x2 = fe_mul(aa, bb);
        z2 = fe_mul(e, fe_add(aa, fe_mul_a24(e)));
    }
    cswap(&mut x2, &mut x3, swap);
    cswap(&mut z2, &mut z3, swap);

    let out = fe_mul(x2, fe_invert(z2));
    let bytes = fe_to_bytes(out);
    zeroize(&mut k);
    bytes
}

/// Compute the X25519 scalar multiplication `scalar * u_coordinate` (RFC 7748 §5).
///
/// Both inputs must be exactly 32 bytes; `scalar` is clamped and the most significant
/// bit of `u_coordinate` is masked as required by the RFC. The raw 32-byte output may
/// be all zero for low-order inputs; use [`diffie_hellman`] to reject those.
pub fn x25519(scalar: &[u8], u_coordinate: &[u8]) -> Result<[u8; 32]> {
    if scalar.len() != 32 || u_coordinate.len() != 32 {
        return Err(Error::kind(
            format!(
                "X25519 expects 32-byte scalar and u-coordinate, got {}/{}",
                scalar.len(),
                u_coordinate.len()
            ),
            ErrorKind::Length,
        ));
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(scalar);
    let mut u = [0u8; 32];
    u.copy_from_slice(u_coordinate);
    u[31] &= 0x7f;
    let out = x25519_raw(k, u);
    zeroize(&mut k);
    zeroize(&mut u);
    Ok(out)
}

/// Derive the 32-byte X25519 public key for a 32-byte private scalar (`scalar * 9`).
pub fn public_key(secret: &[u8]) -> Result<[u8; 32]> {
    x25519(secret, &BASEPOINT)
}

/// Compute an X25519 shared secret and reject all-zero outputs (low-order peer points).
///
/// `secret` and `peer_public` must each be 32 bytes. A zero shared secret is returned as
/// `ErrorKind::Invalid` rather than being handed to callers as key material.
pub fn diffie_hellman(secret: &[u8], peer_public: &[u8]) -> Result<[u8; 32]> {
    let shared = x25519(secret, peer_public)?;
    let mut acc = 0u8;
    for &b in &shared {
        acc |= b;
    }
    if acc == 0 {
        return Err(Error::kind(
            "X25519 shared secret is all zero (low-order peer public key)",
            ErrorKind::Invalid,
        ));
    }
    Ok(shared)
}

/// X25519 private key wrapper that wipes its scalar bytes on drop.
pub struct SecretKey {
    bytes: [u8; 32],
}

impl SecretKey {
    /// Generate a fresh private key from the OS CSPRNG.
    pub fn generate() -> Result<Self> {
        let random = rng::bytes(32)?;
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&random);
        Self::from_bytes(&bytes)
    }

    /// Build a key from 32 raw bytes (clamped in place).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 32 {
            return Err(Error::kind(
                format!("X25519 private key must be 32 bytes, got {}", bytes.len()),
                ErrorKind::Length,
            ));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(bytes);
        clamp_scalar(&mut key);
        Ok(Self { bytes: key })
    }

    /// Borrow the clamped 32-byte scalar.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Derive the corresponding public key.
    pub fn public_key(&self) -> [u8; 32] {
        x25519_raw(self.bytes, BASEPOINT).to_owned()
    }

    /// Compute a shared secret with a peer public key (rejects all-zero output).
    pub fn diffie_hellman(&self, peer_public: &[u8]) -> Result<[u8; 32]> {
        diffie_hellman(&self.bytes, peer_public)
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        zeroize(&mut self.bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    fn to_hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn rfc7748_section_5_2_vectors() {
        let out = x25519(
            &hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
            &hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"),
        )
        .unwrap();
        assert_eq!(
            to_hex(&out),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );
        let out = x25519(
            &hex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
            &hex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"),
        )
        .unwrap();
        assert_eq!(
            to_hex(&out),
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
        );
    }

    #[test]
    fn rfc7748_section_6_1_diffie_hellman() {
        let alice_priv = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_pub = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let bob_priv = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let bob_pub = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(public_key(&alice_priv).unwrap(), alice_pub);
        assert_eq!(public_key(&bob_priv).unwrap(), bob_pub);
        assert_eq!(diffie_hellman(&alice_priv, &bob_pub).unwrap(), shared);
        assert_eq!(diffie_hellman(&bob_priv, &alice_pub).unwrap(), shared);
    }

    #[test]
    fn rfc7748_iterated_vector() {
        let mut k = hex("0900000000000000000000000000000000000000000000000000000000000000");
        let mut u = k;
        for i in 0..1000 {
            let next = x25519(&k, &u).unwrap();
            u = k;
            k = next;
            if i == 0 {
                assert_eq!(
                    to_hex(&k),
                    "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
                );
            }
        }
        assert_eq!(
            to_hex(&k),
            "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"
        );
    }

    #[test]
    fn clamp_and_public_key_high_bit_masking() {
        let mut s = [0xFFu8; 32];
        clamp_scalar(&mut s);
        assert_eq!(s[0], 0xF8);
        assert_eq!(s[31], 0x7F);
        let mut z = [0x00u8; 32];
        clamp_scalar(&mut z);
        assert_eq!(z[0], 0x00);
        assert_eq!(z[31], 0x40);

        let secret = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let pubkey = public_key(&secret).unwrap();
        assert_eq!(pubkey[31] & 0x80, 0);
        // Setting the peer coordinate's high bit is ignored per RFC 7748.
        let mut with_high = [0u8; 32];
        with_high[0] = 9;
        with_high[31] = 0x80;
        assert_eq!(x25519(&secret, &with_high).unwrap(), pubkey);
    }

    #[test]
    fn rejects_low_order_points_and_all_zero_outputs() {
        let secret = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        // u = 0 gives an all-zero shared secret.
        let zero = [0u8; 32];
        assert_eq!(x25519(&secret, &zero).unwrap(), [0u8; 32]);
        assert_eq!(
            diffie_hellman(&secret, &zero).unwrap_err().error_kind(),
            ErrorKind::Invalid
        );
        // Low-order point u = 1 (order 4) also yields an all-zero output.
        let mut one = [0u8; 32];
        one[0] = 1;
        assert_eq!(
            diffie_hellman(&secret, &one).unwrap_err().error_kind(),
            ErrorKind::Invalid
        );
        // Other known low-order points from the curve25519 small-subgroup list.
        let low_order = [
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ];
        for p in low_order {
            let peer = hex(p);
            assert_eq!(
                diffie_hellman(&secret, &peer).unwrap_err().error_kind(),
                ErrorKind::Invalid,
                "{p}"
            );
        }
    }

    #[test]
    fn length_errors_and_secret_key_wrapper() {
        assert_eq!(
            public_key(&[0u8; 31]).unwrap_err().error_kind(),
            ErrorKind::Length
        );
        assert_eq!(
            x25519(&[0u8; 32], &[0u8; 33]).unwrap_err().error_kind(),
            ErrorKind::Length
        );
        assert_eq!(
            diffie_hellman(&[0u8; 31], &[0u8; 32])
                .unwrap_err()
                .error_kind(),
            ErrorKind::Length
        );
        assert_eq!(
            SecretKey::from_bytes(&[0u8; 16]).unwrap_err().error_kind(),
            ErrorKind::Length
        );

        let raw = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let sk = SecretKey::from_bytes(&raw).unwrap();
        assert_eq!(sk.public_key().to_vec(), public_key(&raw).unwrap().to_vec());
        let bob = SecretKey::from_bytes(&hex(
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        ))
        .unwrap();
        let shared = sk.diffie_hellman(&bob.public_key()).unwrap();
        assert_eq!(
            to_hex(&shared),
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );
        assert!(format!("{sk:?}").contains("redacted"));
        let generated = SecretKey::generate().unwrap();
        let pk = generated.public_key();
        assert_eq!(pk.len(), 32);
        assert!(pk.iter().any(|&b| b != 0));
    }
}
