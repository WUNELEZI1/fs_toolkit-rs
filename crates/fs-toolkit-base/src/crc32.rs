//! Standard CRC-32 (IEEE 802.3 / zlib), shared by sparse, gzip, xz, GPT and ZIP.

/// Standard CRC-32 (reflected table algorithm, polynomial 0xEDB88320, initial 0xFFFFFFFF, result XORed with 0xFFFFFFFF),
/// fully consistent with the CRC32 chunk of Android sparse.
pub struct Crc32 {
    state: u32,
}

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32 {
    /// Start a fresh CRC-32 computation (initial state `0xFFFF_FFFF`).
    pub fn new() -> Self {
        Crc32 { state: 0xFFFF_FFFF }
    }

    /// Resume an existing CRC-32 computation from a finalized checksum value.
    ///
    /// The running state is initialized to `!crc`, so feeding `B` afterwards yields the
    /// same result as computing the CRC-32 over `A || B` in one pass when `crc` is the
    /// CRC-32 of `A`.
    pub fn from_crc(crc: u32) -> Self {
        Crc32 { state: !crc }
    }

    /// Return the current finalized CRC-32 value without consuming the hasher.
    ///
    /// Equivalent to `self.finalize()` but borrows `self`, so more data may be fed later.
    pub fn current(&self) -> u32 {
        self.state ^ 0xFFFF_FFFF
    }

    /// Feed any byte sequence (AOSP computes the CRC over the expanded raw data).
    pub fn feed(&mut self, mut data: &[u8]) {
        let mut crc = self.state;
        while !data.is_empty() {
            // Byte-by-byte table lookup (small table, L1 friendly; no need to unroll by 4/8 bytes).
            let b = data[0];
            crc = (crc >> 8) ^ CRC_TABLE[((crc ^ b as u32) & 0xFF) as usize];
            data = &data[1..];
        }
        self.state = crc;
    }

    /// Finish the check: XOR the output mask and consume the hasher.
    pub fn finalize(self) -> u32 {
        self.state ^ 0xFFFF_FFFF
    }
}

/// Generate the CRC-32 lookup table at compile time (zero runtime overhead).
const fn build_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC_TABLE: [u32; 256] = build_crc_table();

#[cfg(test)]
mod tests {
    use super::*;

    fn crc32(data: &[u8]) -> u32 {
        let mut c = Crc32::new();
        c.feed(data);
        c.finalize()
    }

    #[test]
    fn known_vector_and_current() {
        let mut c = Crc32::new();
        assert_eq!(c.current(), 0);
        c.feed(b"123456789");
        assert_eq!(c.current(), 0xCBF4_3926);
        assert_eq!(c.finalize(), 0xCBF4_3926);
        assert_eq!(Crc32::from_crc(0).current(), 0);
    }

    #[test]
    fn from_crc_continues_like_one_shot() {
        let a = b"first block";
        let b = b"second block";
        let c = b"third";
        let expected = crc32(&[a.as_slice(), b.as_slice(), c.as_slice()].concat());

        let mid = crc32(a);
        let mut cont = Crc32::from_crc(mid);
        cont.feed(b);
        assert_eq!(
            cont.current(),
            crc32(&[a.as_slice(), b.as_slice()].concat())
        );
        cont.feed(c);
        assert_eq!(cont.current(), expected);
        assert_eq!(cont.finalize(), expected);
    }

    #[test]
    fn from_crc_covers_empty_and_multichunk_inputs() {
        let data: Vec<u8> = (0..10_000u32).map(|i| (i * 7 + 3) as u8).collect();
        // empty prefix
        let mut from_empty = Crc32::from_crc(crc32(b""));
        for chunk in data.chunks(37) {
            from_empty.feed(chunk);
        }
        assert_eq!(from_empty.current(), crc32(&data));
        assert_eq!(Crc32::from_crc(0).finalize(), crc32(b""));

        // empty suffix: from_crc(final).current() == final
        let full = crc32(&data);
        let mut no_suffix = Crc32::from_crc(full);
        no_suffix.feed(b"");
        assert_eq!(no_suffix.current(), full);

        // every possible split point
        for split in [0usize, 1, 511, 512, 513, data.len() - 1, data.len()] {
            let mut cont = Crc32::from_crc(crc32(&data[..split]));
            cont.feed(&data[split..]);
            assert_eq!(cont.current(), full, "split={split}");
        }
    }
}
