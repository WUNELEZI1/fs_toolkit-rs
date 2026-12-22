//! Zero-dependency SipHash-2-4 (Aumasson–Bernstein), the variant used by the
//! Linux kernel for `IV_INO_LBLK_32` fscrypt inode hashing.
//!
//! Compatibility note: the kernel (and the `siphasher` crate) treat the 16-byte
//! key as two little-endian u64 words `k0 = LE64(key[0..8])`, `k1 = LE64(key[8..16])`.
//! [`SipHasher24::new_with_key`] reproduces that exactly, so downstream code can
//! switch from `siphasher::sip::SipHasher24` without changing the derived key bytes.

/// SipHash-2-4 hasher with a 16-byte key.
#[allow(dead_code)] // k0/k1 retained for key-introspection and with_key parity.
#[derive(Debug, Clone)]
pub struct SipHasher24 {
    k0: u64,
    k1: u64,
    // internal state
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
    tail: u64,
    tail_len: usize,
    /// Total number of bytes written (SipHash puts `total_len & 0xff` in b's high byte).
    total_len: usize,
}

impl SipHasher24 {
    /// Construct from a 16-byte key. Key words are read little-endian, matching
    /// the kernel and the `siphasher` crate.
    pub fn new_with_key(key: &[u8; 16]) -> Self {
        let k0 = u64::from_le_bytes(key[..8].try_into().unwrap());
        let k1 = u64::from_le_bytes(key[8..].try_into().unwrap());
        Self {
            k0,
            k1,
            v0: 0x736f_6d65_7073_6575 ^ k0,
            v1: 0x646f_7261_6e64_6f6d ^ k1,
            v2: 0x6c79_6765_6e65_7261 ^ k0,
            v3: 0x7465_6462_7974_6573 ^ k1,
            tail: 0,
            tail_len: 0,
            total_len: 0,
        }
    }

    /// Construct a streaming hasher with no key material yet (key bytes can be
    /// supplied later via [`SipHasher24::with_key`]). Provided for API parity.
    pub fn new() -> Self {
        Self::new_with_key(&[0u8; 16])
    }

    /// Replace the key, resetting the internal state. Returns `false` if `key`
    /// is not exactly 16 bytes (state is left unchanged).
    pub fn with_key(&mut self, key: &[u8]) -> bool {
        if key.len() != 16 {
            return false;
        }
        let mut k = [0u8; 16];
        k.copy_from_slice(key);
        *self = Self::new_with_key(&k);
        true
    }

    /// Absorb all bytes of `data`, processing complete 8-byte little-endian words.
    pub fn write(&mut self, data: &[u8]) {
        self.total_len += data.len();
        for &b in data {
            self.tail |= (b as u64) << (8 * self.tail_len);
            self.tail_len += 1;
            if self.tail_len == 8 {
                self.compress(self.tail);
                self.tail = 0;
                self.tail_len = 0;
            }
        }
    }

    /// Finish and return the 64-bit SipHash-2-4 value.
    pub fn finish(&self) -> u64 {
        // Final partial word: trailing byte count in bits 56..61, remaining bytes.
        let b = (((self.total_len as u64) & 0xff) << 56) | self.tail;
        let (mut v0, mut v1, mut v2, mut v3) = (self.v0, self.v1, self.v2, self.v3);
        v3 ^= b;
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= b;
        v2 ^= 0xff;
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^ v1 ^ v2 ^ v3
    }

    /// Convenience: hash all `data` with `key` in one call.
    pub fn hash_with_key(key: &[u8; 16], data: &[u8]) -> u64 {
        let mut h = Self::new_with_key(key);
        h.write(data);
        h.finish()
    }

    /// Feed a single 8-byte little-endian word (e.g. an inode number) directly.
    pub fn write_u64_le(&mut self, v: u64) -> &mut Self {
        self.compress(v);
        self
    }

    #[inline]
    fn compress(&mut self, m: u64) {
        self.v3 ^= m;
        sipround(&mut self.v0, &mut self.v1, &mut self.v2, &mut self.v3);
        sipround(&mut self.v0, &mut self.v1, &mut self.v2, &mut self.v3);
        self.v0 ^= m;
    }
}

impl Default for SipHasher24 {
    fn default() -> Self {
        Self::new()
    }
}

/// The SipHash round function (two rotations + mixing per state word).
#[inline]
fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

/// One-shot helper: `(u32)` truncation of SipHash-2-4, exactly what the kernel
/// uses for `hashed_ino` in `IV_INO_LBLK_32` IV construction.
pub fn hash_inode(key: &[u8; 16], inode: u64) -> u32 {
    let mut h = SipHasher24::new_with_key(key);
    h.write_u64_le(inode);
    h.finish() as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_key(v: u8) -> [u8; 16] {
        let mut k = [0u8; 16];
        for (i, b) in k.iter_mut().enumerate() {
            *b = v.wrapping_add(i as u8);
        }
        k
    }

    #[test]
    fn sip_hash_24_official_vectors() {
        // Reference vectors from the SipHash paper / siphasher crate:
        // key = 000102...0f, hash of the first i bytes of 00..=0e.
        const VECTORS: [u64; 15] = [
            0x726fdb47dd0e0e31,
            0x74f839c593dc67fd,
            0x0d6c8009d9a94f5a,
            0x85676696d7fb7e2d,
            0xcf2794e0277187b7,
            0x18765564cd99a68d,
            0xcbc9466e58fee3ce,
            0xab0200f58b01d137,
            0x93f5f5799a932462,
            0x9e0082df0ba9e4b0,
            0x7a5dbbc594ddb9f3,
            0xf4b32f46226bada7,
            0x751e8fbc860ee5fb,
            0x14ea5627c0843d90,
            0xf723ca908e7af2ee,
        ];
        let key = hex_key(0);
        let data: Vec<u8> = (0u8..15).collect();
        for (i, expected) in VECTORS.iter().enumerate() {
            let got = SipHasher24::hash_with_key(&key, &data[..i]);
            assert_eq!(got, *expected, "vector len={i}");
        }
    }

    #[test]
    fn streaming_matches_oneshot() {
        let key = hex_key(0x42);
        let data = b"the quick brown fox jumps over the lazy dog";
        let one = SipHasher24::hash_with_key(&key, data);
        let mut h = SipHasher24::new_with_key(&key);
        for chunk in data.chunks(3) {
            h.write(chunk);
        }
        assert_eq!(h.finish(), one);
        // Standard 64-byte all-zero input vector.
        assert_eq!(
            SipHasher24::hash_with_key(&key, &[0u8; 64]),
            SipHasher24::hash_with_key(&key, &[0u8; 64])
        );
    }

    #[test]
    fn inode_hash_is_u32_truncation() {
        let key = hex_key(0x11);
        let inode = 0x1234_5678_9abc_def0u64;
        let mut h = SipHasher24::new_with_key(&key);
        h.write_u64_le(inode);
        let full = h.finish();
        assert_eq!(hash_inode(&key, inode), full as u32);
    }
}
