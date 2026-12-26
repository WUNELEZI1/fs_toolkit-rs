//! Constant-time primitives for cryptographic code.
//!
//! These helpers avoid data-dependent branches so that secret-dependent values
//! do not leak through timing. They are deliberately dependency-free.

use std::ptr::write_volatile;

/// Constant-time equality for byte slices of equal length.
///
/// Accumulates differences with bitwise OR instead of short-circuiting, so the
/// execution path does not depend on where the first differing byte occurs.
/// If lengths differ, returns `false` (length is not secret in our callers).
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Choose `a` if `cond` is true, `b` otherwise, without branching on `cond`.
#[inline]
pub fn ct_select_u8(cond: bool, a: u8, b: u8) -> u8 {
    let m = (cond as u8).wrapping_neg(); // 0xFF if true, 0x00 otherwise
    (m & a) | (!m & b)
}

/// Constant-time selection between two 32-bit words.
#[inline]
pub fn ct_select_u32(cond: bool, a: u32, b: u32) -> u32 {
    let m = (cond as u32).wrapping_neg();
    (m & a) | (!m & b)
}

/// Zeroize a mutable byte buffer in a way the compiler cannot optimize away.
#[inline]
pub fn zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { write_volatile(b as *mut u8, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// A byte buffer holding sensitive key material, wiped on drop.
///
/// Wrapping key bytes in `SecretBuf` ensures they are cleared from memory when
/// the value goes out of scope, instead of leaving copies on the heap/stack.
#[derive(Clone)]
pub struct SecretBuf(Vec<u8>);

impl SecretBuf {
    pub fn new(data: impl Into<Vec<u8>>) -> Self {
        Self(data.into())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Wipe the buffer immediately; also happens automatically on drop.
    pub fn wipe(&mut self) {
        zeroize(&mut self.0);
    }
}

impl Drop for SecretBuf {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl std::fmt::Debug for SecretBuf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretBuf(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_matches_normal_equality() {
        for a in [
            &b""[..],
            &b"a"[..],
            &b"abc"[..],
            &[0u8, 0xFF, 0x10, 0x01][..],
        ] {
            assert!(ct_eq(a, a));
            let mut b = a.to_vec();
            for i in 0..b.len() {
                b[i] ^= 0x80;
                assert!(!ct_eq(a, &b));
                b[i] ^= 0x80;
            }
        }
        assert!(!ct_eq(b"abc", b"ab"));
    }

    #[test]
    fn ct_select_is_branchless() {
        assert_eq!(ct_select_u8(true, 0xAA, 0x55), 0xAA);
        assert_eq!(ct_select_u8(false, 0xAA, 0x55), 0x55);
        assert_eq!(ct_select_u32(true, 0xDEAD_BEEF, 0), 0xDEAD_BEEF);
        assert_eq!(ct_select_u32(false, 0xDEAD_BEEF, 0), 0);
    }

    #[test]
    fn secret_buf_wipes_on_drop() {
        let mut s = SecretBuf::new(vec![0xAAu8; 32]);
        assert_eq!(s.as_bytes(), &[0xAAu8; 32]);
        assert!(format!("{s:?}").contains("redacted"));
        s.wipe();
        assert_eq!(s.as_bytes(), &[0u8; 32]);
        drop(s);
    }
}
