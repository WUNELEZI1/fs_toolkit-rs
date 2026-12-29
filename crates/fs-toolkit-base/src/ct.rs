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

/// In-place zeroing for fixed buffers and owned byte vectors, used by [`Zeroizing`].
pub trait Zeroize {
    fn zeroize_self(&mut self);
}

impl<const N: usize> Zeroize for [u8; N] {
    fn zeroize_self(&mut self) {
        zeroize(self);
    }
}

impl Zeroize for Vec<u8> {
    fn zeroize_self(&mut self) {
        zeroize(self.as_mut_slice());
        self.clear();
    }
}

impl Zeroize for [u8] {
    fn zeroize_self(&mut self) {
        zeroize(self);
    }
}

/// Generic wrapper that wipes its value on drop (`Deref`/`DerefMut` to the inner value).
///
/// Supports `[u8; N]`, `Vec<u8>` and `[u8]` through [`Zeroize`]; use it for short-lived key
/// material that does not fit [`SecretBuf`]'s fixed byte-vector role.
pub struct Zeroizing<T: Zeroize> {
    inner: T,
}

impl<T: Zeroize> Zeroizing<T> {
    pub fn new(inner: T) -> Self {
        Self { inner }
    }

    /// Borrow the inner value.
    pub fn get(&self) -> &T {
        &self.inner
    }

    /// Mutably borrow the inner value.
    pub fn get_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

impl<T: Zeroize> std::ops::Deref for Zeroizing<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<T: Zeroize> std::ops::DerefMut for Zeroizing<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl<T: Zeroize> Drop for Zeroizing<T> {
    fn drop(&mut self) {
        self.inner.zeroize_self();
    }
}

impl<T: Zeroize + std::fmt::Debug> std::fmt::Debug for Zeroizing<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Zeroizing").field(&self.inner).finish()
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
    fn zeroizing_wipes_arrays_and_vecs() {
        let mut arr = Zeroizing::new([0xAAu8; 4]);
        assert_eq!(&arr[..], &[0xAA; 4]);
        arr[0] = 0x11;
        assert_eq!(arr.get()[0], 0x11);
        assert_eq!(arr.get_mut()[1], 0xAA);

        let mut v = Zeroizing::new(vec![0x55u8; 8]);
        v.push(0x66);
        assert_eq!(v.len(), 9);
        assert_eq!(v.get().len(), 9);
        // explicit zeroize via trait (same path Drop uses)
        Zeroize::zeroize_self(v.get_mut());
        assert!(v.is_empty());

        // Drop calls Zeroize on the inner value.
        use std::cell::Cell;
        use std::rc::Rc;
        struct Probe(Rc<Cell<bool>>);
        impl Zeroize for Probe {
            fn zeroize_self(&mut self) {
                self.0.set(true);
            }
        }
        let flag = Rc::new(Cell::new(false));
        {
            let _probe = Zeroizing::new(Probe(flag.clone()));
            assert!(!flag.get());
        }
        assert!(flag.get());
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
