//! Zero-dependency RSASSA-PKCS1-v1_5 / SHA-256 signature verification (AOSP OTA payload metadata signing standard).
//!
//! Purpose: verify the OTA payload metadata_signature (AOSP update_engine signs
//! header+manifest with RSA-2048/4096 + PKCS#1 v1.5 + SHA-256).
//!
//! All in-house:
//! - multi-precision unsigned integers (`Vec<u32>` little-endian limbs): compare/subtract/shift-left/multiply/modular-reduction/modular-exponentiation.
//! - X.509 SubjectPublicKeyInfo DER parsing (rsaEncryption -> n, e).
//! - PKCS#1 v1.5 encoding check: EM = 00 01 FF..FF 00 || DigestInfo(SHA-256).
//!
//! Only public-key verification, no private-key operations/key generation. Big-endian bytes in and out.

use crate::sha256::digest as sha256;
use fs_toolkit_base::error::{Error, Result};

// ---- multi-precision integers (little-endian u32 limbs) --------------------

fn trim(v: &mut Vec<u32>) {
    while v.last() == Some(&0) {
        v.pop();
    }
}

/// big-endian bytes -> limbs (little-endian).
fn from_be(bytes: &[u8]) -> Vec<u32> {
    if bytes.is_empty() {
        return vec![];
    }
    let n = bytes.len().div_ceil(4);
    let mut limbs = vec![0u32; n];
    // big-endian: the rightmost byte is the least significant. Use "distance from the right end" to locate limb and byte offset.
    for (i, &b) in bytes.iter().enumerate() {
        let from_right = bytes.len() - 1 - i;
        limbs[from_right / 4] |= (b as u32) << ((from_right % 4) * 8);
    }
    trim(&mut limbs);
    limbs
}

/// limbs -> fixed-length big-endian bytes (left-pad zeros when short, truncate high bits when long).
fn to_be(limbs: &[u32], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for (i, &limb) in limbs.iter().enumerate() {
        for j in 0..4 {
            let p = len as isize - 1 - (i * 4 + j) as isize;
            if p >= 0 && (p as usize) < len {
                out[p as usize] = ((limb >> (j * 8)) & 0xFF) as u8;
            }
        }
    }
    out
}

fn cmp_big(a: &[u32], b: &[u32]) -> std::cmp::Ordering {
    let al = a.iter().rposition(|&x| x != 0).map(|i| i + 1).unwrap_or(0);
    let bl = b.iter().rposition(|&x| x != 0).map(|i| i + 1).unwrap_or(0);
    if al != bl {
        return al.cmp(&bl);
    }
    for i in (0..al).rev() {
        if a[i] != b[i] {
            return a[i].cmp(&b[i]);
        }
    }
    std::cmp::Ordering::Equal
}

/// a -= b (requires a >= b).
fn sub_big(a: &mut [u32], b: &[u32]) {
    let mut borrow = 0i64;
    for i in 0..a.len() {
        let bv = if i < b.len() { b[i] as i64 } else { 0 };
        let av = a[i] as i64 - bv - borrow;
        if av < 0 {
            a[i] = (av + (1i64 << 32)) as u32;
            borrow = 1;
        } else {
            a[i] = av as u32;
            borrow = 0;
        }
    }
}

/// schoolbook multiplication.
fn mul_big(a: &[u32], b: &[u32]) -> Vec<u32> {
    if a.is_empty() || b.is_empty() {
        return vec![];
    }
    let mut out = vec![0u32; a.len() + b.len()];
    for i in 0..a.len() {
        let mut carry = 0u64;
        for j in 0..b.len() {
            // (2^32-1)^2 + 2*(2^32-1) == 2^64-1, does not overflow u64.
            let t = a[i] as u64 * b[j] as u64 + out[i + j] as u64 + carry;
            out[i + j] = t as u32;
            carry = t >> 32;
        }
        let mut k = i + b.len();
        while carry > 0 && k < out.len() {
            let t = out[k] as u64 + carry;
            out[k] = t as u32;
            carry = t >> 32;
            k += 1;
        }
    }
    trim(&mut out);
    out
}

/// modular reduction: shift-and-subtract bit by bit from the top of product (O(bits * limbs)).
/// the RSA verification exponent e is usually small (65537), so modular exponentiation needs only ~18 modular multiplies, acceptable performance.
fn mod_reduce(product: &[u32], n: &[u32]) -> Vec<u32> {
    if product.is_empty() || n.is_empty() {
        return vec![];
    }
    let nl = n.len();
    let mut rem = vec![0u32; nl + 1];
    for i in (0..product.len() * 32).rev() {
        // rem <<= 1 (rem gains one bit, won't overflow)
        let mut carry = 0u32;
        for v in rem.iter_mut() {
            let old = *v;
            *v = (old << 1) | carry;
            carry = old >> 31;
        }
        rem[0] |= (product[i / 32] >> (i % 32)) & 1;
        if cmp_big(&rem, n) != std::cmp::Ordering::Less {
            sub_big(&mut rem, n);
        }
    }
    rem.truncate(nl);
    trim(&mut rem);
    rem
}

/// Modular exponentiation: base^exp mod n, high bits to low.
///
/// Uses a constant-time Montgomery ladder: every bit performs the same fixed
/// sequence of two squarings and one multiplication, with the outputs selected
/// via branchless masks. No branch or memory-access pattern depends on the
/// exponent bits.
fn mod_pow(base: &[u32], exp: &[u32], n: &[u32]) -> Result<Vec<u32>> {
    if n.is_empty() || n[0] & 1 == 0 {
        return Err(Error::msg("RSA modulus invalid"));
    }
    let mut r0 = from_be(&[1u8]);
    let mut r1 = base.to_vec();
    let bits = exp.len() * 32 - exp.last().copied().unwrap_or(0).leading_zeros() as usize;
    if bits == 0 {
        return Ok(r0);
    }
    for i in (0..bits).rev() {
        let bit = (exp[i / 32] >> (i % 32)) & 1 != 0;
        let sq0 = mod_reduce(&mul_big(&r0, &r0), n);
        let sq1 = mod_reduce(&mul_big(&r1, &r1), n);
        let prod = mod_reduce(&mul_big(&r0, &r1), n);
        let next0 = ct_select_vec(bit, &prod, &sq0);
        let next1 = ct_select_vec(bit, &sq1, &prod);
        r0 = next0;
        r1 = next1;
    }
    Ok(r0)
}

#[inline]
fn ct_select_vec(cond: bool, a: &[u32], b: &[u32]) -> Vec<u32> {
    (0..a.len())
        .map(|i| fs_toolkit_base::ct_select_u32(cond, a[i], b.get(i).copied().unwrap_or(0)))
        .collect()
}

// ---- X.509 SubjectPublicKeyInfo DER parsing --------------------------------

fn read_tlv<'a>(data: &'a [u8], pos: &mut usize) -> Result<(u8, &'a [u8])> {
    if *pos + 2 > data.len() {
        return Err(Error::msg("DER TLV truncated"));
    }
    let tag = data[*pos];
    *pos += 1;
    let lb = data[*pos];
    *pos += 1;
    let len = if lb & 0x80 == 0 {
        lb as usize
    } else {
        let n = (lb & 0x7F) as usize;
        if n == 0 || n > 4 || *pos + n > data.len() {
            return Err(Error::msg("DER length field invalid"));
        }
        let mut l = 0usize;
        for _ in 0..n {
            l = (l << 8) | data[*pos] as usize;
            *pos += 1;
        }
        l
    };
    if *pos + len > data.len() {
        return Err(Error::msg("DER content truncated"));
    }
    let content = &data[*pos..*pos + len];
    *pos += len;
    Ok((tag, content))
}

fn strip_zero(mut b: &[u8]) -> &[u8] {
    while b.len() > 1 && b[0] == 0 {
        b = &b[1..];
    }
    b
}

/// Extract SubjectPublicKeyInfo (full TLV bytes) from a complete X.509 certificate DER.
///
/// A real-device OTA `otacert` is a full certificate, while [`parse_rsa_public_key_der`] accepts only SPKI;
/// this function bridges them: parse Certificate -> tbsCertificate, skip in order
/// `version[0]`(optional)/serial/signature/issuer/validity/subject, then the first remaining
/// SEQUENCE is subjectPublicKeyInfo; return its full DER (including tag+len+content).
pub fn extract_spki_from_cert(cert: &[u8]) -> Result<Vec<u8>> {
    let mut p = 0;
    let (tag, outer) = read_tlv(cert, &mut p)?;
    if tag != 0x30 {
        return Err(Error::msg("X.509 certificate top level is not SEQUENCE"));
    }
    let mut q = 0;
    let (tag, tbs) = read_tlv(outer, &mut q)?;
    if tag != 0x30 {
        return Err(Error::msg("X.509 tbsCertificate is not SEQUENCE"));
    }
    // read_tlv returns with pos already at the end of this TLV's content, no extra advance needed.
    let mut r = 0usize;
    // X.509 v2/v3: version is [0] EXPLICIT (tag 0xA0), optional; v1 has no such field.
    let (first_tag, _) = read_tlv(tbs, &mut r)?;
    if first_tag != 0xA0 {
        r = 0; // no version, start from the beginning
    }
    // skip in order serial(INTEGER) / signature(SEQ) / issuer(SEQ) / validity(SEQ) / subject(SEQ)
    let skip_tags = [
        (0x02u8, "serialNumber"),
        (0x30, "signature"),
        (0x30, "issuer"),
        (0x30, "validity"),
        (0x30, "subject"),
    ];
    for (want, name) in skip_tags {
        let (got, _) = read_tlv(tbs, &mut r)?;
        if got != want {
            return Err(Error::msg(format!(
                "X.509 {name} field tag abnormal: {got:#04x}"
            )));
        }
    }
    // the next one is subjectPublicKeyInfo (full SEQUENCE TLV).
    let start = r;
    let (tag, _) = read_tlv(tbs, &mut r)?;
    if tag != 0x30 {
        return Err(Error::msg("X.509 subjectPublicKeyInfo is not SEQUENCE"));
    }
    Ok(tbs[start..r].to_vec())
}

/// Extract RSA (modulus n, exponent e) from SubjectPublicKeyInfo DER, both big-endian without leading zeros.
pub fn parse_rsa_public_key_der(der: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut p = 0;
    let (tag, spki) = read_tlv(der, &mut p)?;
    if tag != 0x30 {
        return Err(Error::msg("DER top level is not SEQUENCE"));
    }
    let mut q = 0;
    let (t, _alg) = read_tlv(spki, &mut q)?;
    if t != 0x30 {
        return Err(Error::msg("DER AlgorithmIdentifier is not SEQUENCE"));
    }
    let (t, bits) = read_tlv(spki, &mut q)?;
    if t != 0x03 {
        return Err(Error::msg("DER SubjectPublicKey is not BIT STRING"));
    }
    if bits.is_empty() || bits[0] != 0 {
        return Err(Error::msg("DER BIT STRING unused bits invalid"));
    }
    let mut r = 0;
    let (t, rsa) = read_tlv(&bits[1..], &mut r)?;
    if t != 0x30 {
        return Err(Error::msg("DER RSAPublicKey is not SEQUENCE"));
    }
    let mut s = 0;
    let (t, n) = read_tlv(rsa, &mut s)?;
    if t != 0x02 {
        return Err(Error::msg("DER modulus is not INTEGER"));
    }
    let (t, e) = read_tlv(rsa, &mut s)?;
    if t != 0x02 {
        return Err(Error::msg("DER exponent is not INTEGER"));
    }
    Ok((strip_zero(n).to_vec(), strip_zero(e).to_vec()))
}

// ---- PKCS#1 v1.5 verification -----------------------------------------------

/// PKCS#1 v1.5 DigestInfo DER prefix for SHA-256 (19 bytes).
const SHA256_DIGEST_INFO_PREFIX: &[u8; 19] = &[
    0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// Verify an RSASSA-PKCS1-v1_5 SHA-256 signature.
///
/// - `message`: the signed message (in OTA, raw header+manifest bytes).
/// - `signature`: raw signature big-endian bytes, length must equal modulus byte length.
/// - `modulus` / `exponent`: big-endian n/e extracted from DER.
pub fn verify_pkcs1_sha256(
    message: &[u8],
    signature: &[u8],
    modulus: &[u8],
    exponent: &[u8],
) -> Result<()> {
    let n_bytes = modulus.len();
    if signature.len() != n_bytes {
        return Err(Error::msg(format!(
            "RSA signature length {} != modulus length {}",
            signature.len(),
            n_bytes
        )));
    }
    if n_bytes < 64 {
        return Err(Error::msg("RSA modulus too short (< 512 bit)"));
    }
    let n = from_be(modulus);
    let e = from_be(exponent);
    let s = from_be(signature);
    if cmp_big(&s, &n) != std::cmp::Ordering::Less {
        return Err(Error::msg("RSA signature >= modulus"));
    }
    let m = mod_pow(&s, &e, &n)?;
    let em = to_be(&m, n_bytes);

    // EM = 0x00 0x01 0xFF.. 0x00 || DigestInfo
    // Validate in constant time with respect to the recovered message `em`:
    // accumulate all mismatch bits instead of short-circuiting, so no timing
    // oracle leaks how much of the padding / DigestInfo / digest matched.
    let di_len = SHA256_DIGEST_INFO_PREFIX.len() + 32;
    if em.len() < 2 + 8 + 1 + di_len {
        return Err(Error::msg("PKCS#1 v1.5 encoding too short"));
    }
    let mut bad = 0usize;
    bad |= em[0] as usize;
    bad |= (em[1] ^ 0x01) as usize;
    // Locate the 0x00 separator after the 0xFF run without early exit.
    let mut sep = 0usize;
    let mut seen_sep = 0u8;
    for (i, &byte) in em.iter().enumerate().skip(2) {
        let is_ff = fs_toolkit_base::ct_eq(&[byte], &[0xFF]) as u8;
        let is_zero = fs_toolkit_base::ct_eq(&[byte], &[0x00]) as u8;
        let active = 1u8 ^ seen_sep;
        bad |= (active & !(is_ff | is_zero)) as usize; // only 0xFF then 0x00
        let zero_here = active & is_zero;
        sep = fs_toolkit_base::ct_select_u32(zero_here != 0, i as u32, sep as u32) as usize;
        seen_sep |= zero_here;
    }
    bad |= (1u8 ^ seen_sep) as usize; // separator must exist
    // DigestInfo must start right after the separator and fill the rest of EM.
    bad |= (sep + 1 + di_len) ^ em.len();
    if sep + 1 + di_len <= em.len() {
        let di = &em[sep + 1..sep + 1 + di_len];
        let hash = sha256(message);
        let mut di_bad = 0usize;
        for (&a, &b) in di.iter().zip(SHA256_DIGEST_INFO_PREFIX.iter()) {
            di_bad |= (a ^ b) as usize;
        }
        for (&a, &b) in di[SHA256_DIGEST_INFO_PREFIX.len()..]
            .iter()
            .zip(hash.iter())
        {
            di_bad |= (a ^ b) as usize;
        }
        bad |= di_bad;
    } else {
        bad |= 1;
    }
    if bad != 0 {
        return Err(Error::msg("RSA PKCS#1 v1.5 SHA-256 verification failed"));
    }
    Ok(())
}

// ---- AVB / generic PKCS#1 v1.5 helpers (SHA-256 and SHA-512) ----------------

const SHA512_DIGEST_INFO_PREFIX: &[u8; 19] = &[
    0x30, 0x51, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

fn build_em(digest: &[u8], em_len: usize, use_sha512: bool) -> Result<Vec<u8>> {
    let prefix = if use_sha512 {
        SHA512_DIGEST_INFO_PREFIX.as_slice()
    } else {
        SHA256_DIGEST_INFO_PREFIX.as_slice()
    };
    let expected_digest_len = if use_sha512 { 64 } else { 32 };
    if digest.len() != expected_digest_len {
        return Err(Error::msg("digest length mismatch for hash algorithm"));
    }
    let t_len = prefix.len() + digest.len();
    if em_len < t_len + 11 {
        return Err(Error::msg("RSA modulus too small for DigestInfo"));
    }
    let mut em = vec![0xFFu8; em_len];
    em[0] = 0x00;
    em[1] = 0x01;
    let sep = em_len - t_len - 1;
    em[sep] = 0x00;
    em[sep + 1..sep + 1 + prefix.len()].copy_from_slice(prefix);
    em[em_len - digest.len()..].copy_from_slice(digest);
    Ok(em)
}

/// Verify an RSASSA-PKCS1-v1_5 signature over an already computed digest.
///
/// `exponent` for AVB vbmeta public keys is fixed to 65537 (`[0x01, 0x00, 0x01]`).
pub fn verify_pkcs1_digest(
    digest: &[u8],
    signature: &[u8],
    modulus: &[u8],
    exponent: &[u8],
    use_sha512: bool,
) -> Result<()> {
    let n_bytes = modulus.len();
    if signature.len() != n_bytes || n_bytes < 64 {
        return Err(Error::msg("RSA signature or modulus size invalid"));
    }
    let n = from_be(modulus);
    let e = from_be(exponent);
    let s = from_be(signature);
    if cmp_big(&s, &n) != std::cmp::Ordering::Less {
        return Err(Error::msg("RSA signature >= modulus"));
    }
    let m = mod_pow(&s, &e, &n)?;
    let got_em = to_be(&m, n_bytes);
    let exp_em = build_em(digest, n_bytes, use_sha512)?;
    if !fs_toolkit_base::ct_eq(&got_em, &exp_em) {
        return Err(Error::msg("PKCS#1 v1.5 signature verification failed"));
    }
    Ok(())
}

/// Produce an RSASSA-PKCS1-v1_5 signature over an already computed digest.
pub fn sign_pkcs1_digest(
    digest: &[u8],
    modulus: &[u8],
    private_exponent: &[u8],
    use_sha512: bool,
) -> Result<Vec<u8>> {
    let n_bytes = modulus.len();
    if n_bytes < 64 {
        return Err(Error::msg("RSA modulus too short"));
    }
    let em = build_em(digest, n_bytes, use_sha512)?;
    let n = from_be(modulus);
    let d = from_be(private_exponent);
    let m = from_be(&em);
    if cmp_big(&m, &n) != std::cmp::Ordering::Less {
        return Err(Error::msg("encoded message >= RSA modulus"));
    }
    let s = mod_pow(&m, &d, &n)?;
    Ok(to_be(&s, n_bytes))
}

/// Modular exponentiation `base^exp mod modulus` on big-endian byte strings.
pub fn mod_exp_be(base: &[u8], exp: &[u8], modulus: &[u8]) -> Result<Vec<u8>> {
    let n = from_be(modulus);
    if n.is_empty() {
        return Err(Error::msg("empty RSA modulus"));
    }
    let b = mod_reduce(&from_be(base), &n);
    let r = mod_pow(&b, &from_be(exp), &n)?;
    Ok(to_be(&r, modulus.len()))
}

/// Parse RSA `(n, e, d)` from a PKCS#1 `RSAPrivateKey` or PKCS#8 `PrivateKeyInfo` DER.
pub fn parse_rsa_private_key_der(der: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let mut p = 0;
    let (tag, seq) = read_tlv(der, &mut p)?;
    if tag != 0x30 {
        return Err(Error::msg("private key DER top-level is not SEQUENCE"));
    }
    let mut q = 0;
    let (t, ver) = read_tlv(seq, &mut q)?;
    if t != 0x02 {
        return Err(Error::msg("private key version INTEGER missing"));
    }
    let _ = ver;
    // Peek next TLV: PKCS#8 has AlgorithmIdentifier SEQUENCE next, PKCS#1 has n INTEGER.
    if q < seq.len() && seq[q] == 0x30 {
        let (_, alg_seq) = read_tlv(seq, &mut q)?;
        let _ = alg_seq;
        let (ot, oct) = read_tlv(seq, &mut q)?;
        if ot != 0x04 {
            return Err(Error::msg("PKCS#8 privateKey OCTET STRING missing"));
        }
        return parse_rsa_private_key_der(oct);
    }
    let (nt, n) = read_tlv(seq, &mut q)?;
    let (et, e) = read_tlv(seq, &mut q)?;
    let (dt, d) = read_tlv(seq, &mut q)?;
    if nt != 0x02 || et != 0x02 || dt != 0x02 {
        return Err(Error::msg("PKCS#1 n/e/d INTEGER fields missing"));
    }
    Ok((
        strip_zero(n).to_vec(),
        strip_zero(e).to_vec(),
        strip_zero(d).to_vec(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bigint_ops() {
        // 0x123456789ABCDEF0 * 0x2 = 0x2468ACF13579BDE0
        let a = from_be(&[0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0]);
        let b = from_be(&[0x02]);
        let p = mul_big(&a, &b);
        assert_eq!(
            to_be(&p, 9),
            vec![0x00, 0x24, 0x68, 0xAC, 0xF1, 0x35, 0x79, 0xBD, 0xE0]
        );
    }

    #[test]
    fn mod_pow_small() {
        // 3^13 mod 17 = 12
        let base = from_be(&[3]);
        let exp = from_be(&[13]);
        let n = from_be(&[17]);
        let r = mod_pow(&base, &exp, &n).unwrap();
        assert_eq!(r, vec![12]);
    }

    #[test]
    fn der_strip_zero() {
        assert_eq!(strip_zero(&[0x00, 0x01]), &[0x01]);
        assert_eq!(strip_zero(&[0x00]), &[0x00]);
    }

    #[test]
    fn invalid_signature_length() {
        let n = vec![0x80u8; 256];
        assert!(verify_pkcs1_sha256(b"msg", &[0u8; 128], &n, &[1, 0, 1]).is_err());
    }
}
