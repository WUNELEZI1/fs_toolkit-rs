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
    pub fn new() -> Self {
        Crc32 { state: 0xFFFF_FFFF }
    }

    ///  feed any byte sequence (AOSP computes the CRC over the expanded raw data).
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

    /// Finish the check: XOR the output mask.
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
