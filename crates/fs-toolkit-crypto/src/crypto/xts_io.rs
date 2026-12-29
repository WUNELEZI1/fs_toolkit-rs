//! Transparent AES-256-XTS block-decrypting `RandomRead` adapter.
//!
//! Android metadata encryption (`dm-default-key`) encrypts the **whole block device**
//! below the filesystem with AES-256-XTS, using the 64-byte key recovered offline from
//! `/metadata/vold/metadata_encryption/key/`. The filesystem (ext4/f2fs) only becomes
//! visible once every physical sector is decrypted with a tweak equal to its sector number.
//!
//! [`XtsBlockReader`] wraps any [`RandomRead`] (including [`CallbackReader`] built from a raw
//! callback) and exposes the decrypted byte stream: reads are expanded to whole sectors,
//! decrypted, then trimmed back to the exact requested range, so downstream parsers such as
//! `Ext4Reader` can read an encrypted partition unchanged.
//!
//! # Geometry
//! - `sector_size` is the dm-crypt sector size in bytes (power of two in `16..=64 KiB`).
//!   Linux dm-crypt defaults to **512** ([`DEFAULT_SECTOR_SIZE`]); some metadata-encryption
//!   configurations use 4096. It is a parameter, never guessed.
//! - The XTS tweak is the little-endian physical sector number (`base_sector + offset / sector_size`).
//!   `base_sector` lets a whole-disk image start at the partition's LBA; a bare partition image uses 0.
//!
//! # Validation
//! - Key must be exactly 64 bytes; `sector_size` a power of two in `16..=64 KiB`; a single read
//!   is capped at [`MAX_DECRYPT_READ`] and cannot overflow or pass the inner reader's end.
//! - The underlying read must return **exactly** the aligned byte count; short or overlong
//!   reads are a hard error, never silently padded or truncated.
//! - The key is held in a [`SecretBuf`] and wiped on drop.

use fs_toolkit_base::ct::SecretBuf;
use fs_toolkit_base::error::{Error, ErrorKind, Result};
use fs_toolkit_base::io::{CallbackReader, RandomRead};

use super::xts::{XTS_KEY_LEN, decrypt_sector};

/// dm-crypt default sector size (bytes).
pub const DEFAULT_SECTOR_SIZE: u64 = 512;
/// Largest single decrypted read accepted (256 MiB), bounding the alignment expansion.
pub const MAX_DECRYPT_READ: u64 = 256 * 1024 * 1024;
/// Upper bound on the configurable sector size; matches the XTS primitive cap.
pub const MAX_SECTOR_SIZE: u64 = 64 * 1024;

fn validate_geometry(key: &[u8], sector_size: u64) -> Result<()> {
    if key.len() != XTS_KEY_LEN {
        return Err(Error::kind(
            format!(
                "XTS block key must be {XTS_KEY_LEN} bytes, got {}",
                key.len()
            ),
            ErrorKind::Length,
        ));
    }
    if !(16..=MAX_SECTOR_SIZE).contains(&sector_size) || !sector_size.is_power_of_two() {
        return Err(Error::kind(
            format!(
                "invalid dm-crypt sector size {sector_size}: expected a power of two in [16, {MAX_SECTOR_SIZE}]"
            ),
            ErrorKind::Invalid,
        ));
    }
    Ok(())
}

/// Whole-sector range covering `[offset, offset + len)`:
/// `(first_sector, last_sector, aligned_start, aligned_len)`, sector indices relative to offset 0.
fn alignment(sector_size: u64, offset: u64, len: u64) -> Result<(u64, u64, u64, u64)> {
    if len == 0 {
        return Err(Error::kind(
            "XTS read length must be > 0",
            ErrorKind::Invalid,
        ));
    }
    if len > MAX_DECRYPT_READ {
        return Err(Error::kind(
            format!("XTS read length {len} exceeds limit {MAX_DECRYPT_READ}"),
            ErrorKind::Length,
        ));
    }
    let end = offset
        .checked_add(len)
        .ok_or_else(|| Error::kind("XTS read offset overflow", ErrorKind::Invalid))?;
    let first = offset / sector_size;
    let last = (end - 1) / sector_size;
    let aligned_start = first * sector_size;
    let aligned_end = (last + 1)
        .checked_mul(sector_size)
        .ok_or_else(|| Error::kind("XTS aligned range overflow", ErrorKind::Invalid))?;
    let aligned_len = aligned_end - aligned_start;
    if aligned_len > MAX_DECRYPT_READ {
        return Err(Error::kind(
            format!("XTS aligned read {aligned_len} exceeds limit {MAX_DECRYPT_READ}"),
            ErrorKind::Length,
        ));
    }
    Ok((first, last, aligned_start, aligned_len))
}

/// Decrypt `[offset, offset + len)` read from `raw`.
///
/// `raw` must return exactly the requested ciphertext bytes. The result is the exact requested
/// plaintext slice with no sector padding.
pub fn decrypt_range<R: RandomRead + ?Sized>(
    key: &[u8],
    sector_size: u64,
    base_sector: u64,
    offset: u64,
    len: u64,
    raw: &mut R,
) -> Result<Vec<u8>> {
    validate_geometry(key, sector_size)?;
    let size = raw.size();
    if len == 0 {
        if offset > size {
            return Err(Error::kind(
                format!("XTS read out of bounds: offset={offset} size={size}"),
                ErrorKind::Length,
            ));
        }
        return Ok(Vec::new());
    }
    let (first, last, aligned_start, aligned_len) = alignment(sector_size, offset, len)?;
    let aligned_end = aligned_start
        .checked_add(aligned_len)
        .ok_or_else(|| Error::kind("XTS aligned range overflow", ErrorKind::Invalid))?;
    if aligned_end > size {
        return Err(Error::kind(
            format!(
                "XTS read out of bounds: aligned end {aligned_end} exceeds size {size} (offset={offset}, len={len})"
            ),
            ErrorKind::Length,
        ));
    }

    let mut buf = raw.read_at(aligned_start, aligned_len)?;
    if buf.len() as u64 != aligned_len {
        return Err(Error::kind(
            format!(
                "XTS raw read returned {} bytes, expected {aligned_len}",
                buf.len()
            ),
            ErrorKind::Length,
        ));
    }

    let sector_count = last - first + 1;
    base_sector
        .checked_add(last)
        .ok_or_else(|| Error::kind("XTS sector number overflow", ErrorKind::Invalid))?;
    let sector_size_usize = usize::try_from(sector_size)
        .map_err(|_| Error::kind("sector size overflow", ErrorKind::Length))?;
    for i in 0..sector_count {
        let start = (i as usize) * sector_size_usize;
        let end = start + sector_size_usize;
        decrypt_sector(key, base_sector + first + i, &mut buf[start..end])?;
    }

    let skip = (offset - aligned_start) as usize;
    let len_usize = usize::try_from(len)
        .map_err(|_| Error::kind("XTS read length overflow", ErrorKind::Length))?;
    let out = buf[skip..skip + len_usize].to_vec();
    fs_toolkit_base::ct::zeroize(&mut buf);
    Ok(out)
}

/// Decrypting `RandomRead` adapter over an inner reader holding ciphertext.
///
/// Reads are sector-aligned internally; the wrapped reader sees only whole-sector reads whose
/// lengths are known at construction (`sector_size`). Use [`XtsBlockReader::from_callback`]
/// when the underlying source is a plain `FnMut(offset, len)` callback.
pub struct XtsBlockReader<R> {
    key: SecretBuf,
    sector_size: u64,
    base_sector: u64,
    inner: R,
}

impl<R: RandomRead> XtsBlockReader<R> {
    /// Wrap `inner` with AES-256-XTS decryption.
    ///
    /// `sector_size` must match the device's dm-crypt configuration (see [`DEFAULT_SECTOR_SIZE`]);
    /// `base_sector` is the physical sector corresponding to image offset 0.
    pub fn new(inner: R, key: &[u8], sector_size: u64, base_sector: u64) -> Result<Self> {
        validate_geometry(key, sector_size)?;
        Ok(Self {
            key: SecretBuf::new(key.to_vec()),
            sector_size,
            base_sector,
            inner,
        })
    }

    /// Configured dm-crypt sector size in bytes.
    pub fn sector_size(&self) -> u64 {
        self.sector_size
    }

    /// Physical sector number mapped to image offset 0.
    pub fn base_sector(&self) -> u64 {
        self.base_sector
    }

    /// Borrow the wrapped reader.
    pub fn inner(&self) -> &R {
        &self.inner
    }

    /// Consume the adapter and return the wrapped reader.
    pub fn into_inner(self) -> R {
        self.inner
    }

    /// Decrypt `[offset, offset + len)`; equivalent to [`RandomRead::read_at`].
    pub fn read(&mut self, offset: u64, len: u64) -> Result<Vec<u8>> {
        decrypt_range(
            self.key.as_bytes(),
            self.sector_size,
            self.base_sector,
            offset,
            len,
            &mut self.inner,
        )
    }
}

impl<F> XtsBlockReader<CallbackReader<F>>
where
    F: FnMut(u64, usize) -> Result<Vec<u8>>,
{
    /// Wrap a raw read callback `func(offset, len)` over a source of `size` bytes with XTS decryption.
    pub fn from_callback(
        size: u64,
        func: F,
        key: &[u8],
        sector_size: u64,
        base_sector: u64,
    ) -> Result<Self> {
        Self::new(
            CallbackReader::new(size, func),
            key,
            sector_size,
            base_sector,
        )
    }
}

impl<R> std::fmt::Debug for XtsBlockReader<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XtsBlockReader")
            .field("sector_size", &self.sector_size)
            .field("base_sector", &self.base_sector)
            .finish_non_exhaustive()
    }
}

impl<R: RandomRead> RandomRead for XtsBlockReader<R> {
    fn read_at(&mut self, offset: u64, len: u64) -> Result<Vec<u8>> {
        decrypt_range(
            self.key.as_bytes(),
            self.sector_size,
            self.base_sector,
            offset,
            len,
            &mut self.inner,
        )
    }

    fn size(&self) -> u64 {
        self.inner.size()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::layout::{FsKind, inspect_userdata};
    use crate::crypto::xts::encrypt_sector;
    use fs_toolkit_base::io::MemImage;

    fn key() -> Vec<u8> {
        (0..64u8).collect()
    }

    /// Encrypt a whole plaintext image per dm-crypt sector into a fresh buffer.
    fn encrypt_image(plain: &[u8], k: &[u8], sector_size: usize, base: u64) -> Vec<u8> {
        assert!(plain.len().is_multiple_of(sector_size));
        let mut ct = plain.to_vec();
        for s in 0..plain.len() / sector_size {
            let a = s * sector_size;
            encrypt_sector(k, base + s as u64, &mut ct[a..a + sector_size]).unwrap();
        }
        ct
    }

    #[test]
    fn aligned_and_unaligned_roundtrip() {
        let k = key();
        let plain: Vec<u8> = (0..2048u16).map(|i| (i as u8).wrapping_mul(7)).collect();
        let ct = encrypt_image(&plain, &k, 512, 0);
        let mut r = XtsBlockReader::new(MemImage::new(ct), &k, 512, 0).unwrap();
        assert_eq!(r.read(0, 512).unwrap(), plain[..512]);
        // offset 500 spans sectors 0 and 1; len 700 reaches into sector 2.
        assert_eq!(r.read(500, 700).unwrap(), plain[500..1200]);
        assert_eq!(r.read(0, 2048).unwrap(), plain);
    }

    #[test]
    fn tweak_is_physical_sector_number_and_base_offsets_it() {
        let k = key();
        let mut plain = vec![0u8; 1024];
        plain[512] = 0xEF;
        let ct = encrypt_image(&plain, &k, 512, 0);
        let mut r = XtsBlockReader::new(MemImage::new(ct.clone()), &k, 512, 0).unwrap();
        assert_eq!(r.read(512, 512).unwrap(), plain[512..1024]);
        // Same ciphertext at sector 0 must NOT decrypt correctly.
        let mut r0 =
            XtsBlockReader::new(MemImage::new(ct[512..1024].to_vec()), &k, 512, 0).unwrap();
        assert_ne!(r0.read(0, 512).unwrap(), plain[512..1024]);

        // Base sector 10 offsets the tweak.
        let plain2 = vec![0x3Cu8; 512];
        let ct2 = encrypt_image(&plain2, &k, 512, 10);
        let mut good = XtsBlockReader::new(MemImage::new(ct2.clone()), &k, 512, 10).unwrap();
        assert_eq!(good.read(0, 512).unwrap(), plain2);
        let mut bad = XtsBlockReader::new(MemImage::new(ct2), &k, 512, 0).unwrap();
        assert_ne!(bad.read(0, 512).unwrap(), plain2);
        assert_eq!(good.base_sector(), 10);
    }

    #[test]
    fn sector_size_4096() {
        let k = key();
        let plain: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
        let ct = encrypt_image(&plain, &k, 4096, 0);
        let mut r = XtsBlockReader::new(MemImage::new(ct), &k, 4096, 0).unwrap();
        assert_eq!(r.read(100, 8192 - 100).unwrap(), plain[100..]);
    }

    #[test]
    fn callback_reader_and_ext4_layout_probe() {
        let k = key();
        let mut plain = vec![0u8; 16384];
        plain[0x438..0x43A].copy_from_slice(&0xEF53u16.to_le_bytes());
        plain[0x420..0x424].copy_from_slice(&2u32.to_le_bytes());
        plain[0x460..0x464].copy_from_slice(&0x40u32.to_le_bytes());
        let ct = encrypt_image(&plain, &k, 512, 0);
        let size = ct.len() as u64;
        let func = move |off: u64, len: usize| {
            let a = off as usize;
            ct.get(a..a + len)
                .map(|s| s.to_vec())
                .ok_or_else(|| Error::kind("raw read out of range", ErrorKind::Length))
        };
        let mut r = XtsBlockReader::from_callback(size, func, &k, DEFAULT_SECTOR_SIZE, 0).unwrap();
        let decrypted = r.read(0, 16384).unwrap();
        assert_eq!(decrypted, plain);
        let info = inspect_userdata(&decrypted).unwrap();
        assert_eq!(info.kind, FsKind::Ext4);
        assert!(info.fscrypt_feature);
        assert_eq!(r.size(), 16384);
        assert_eq!(r.sector_size(), 512);
        let _inner = r.into_inner();
    }

    #[test]
    fn rejects_bad_inputs_and_short_reads() {
        let k = key();
        let ct = encrypt_image(&[0u8; 1024], &k, 512, 0);
        let img = || MemImage::new(ct.clone());
        assert_eq!(
            XtsBlockReader::new(img(), &k[..32], 512, 0)
                .err()
                .unwrap()
                .error_kind(),
            ErrorKind::Length
        );
        assert!(XtsBlockReader::new(img(), &k, 0, 0).is_err());
        assert!(XtsBlockReader::new(img(), &k, 24, 0).is_err()); // not a power of two
        let mut r = XtsBlockReader::new(img(), &k, 512, 0).unwrap();
        assert!(r.read(0, 0).unwrap().is_empty());
        assert_eq!(r.read(1024, 1).unwrap_err().error_kind(), ErrorKind::Length);
        assert!(r.read(u64::MAX, 16).is_err());
        assert!(r.read(0, MAX_DECRYPT_READ + 1).is_err());
        assert_eq!(r.read(0, 1025).unwrap_err().error_kind(), ErrorKind::Length);

        // A short raw read is a hard error, not zero-padded.
        struct ShortReader;
        impl RandomRead for ShortReader {
            fn read_at(&mut self, _offset: u64, _len: u64) -> Result<Vec<u8>> {
                Ok(vec![0u8; 16])
            }
            fn size(&self) -> u64 {
                512
            }
        }
        let mut r = XtsBlockReader::new(ShortReader, &k, 512, 0).unwrap();
        assert_eq!(r.read(0, 512).unwrap_err().error_kind(), ErrorKind::Length);

        // An overlong raw read is rejected just like a short one.
        struct LongReader;
        impl RandomRead for LongReader {
            fn read_at(&mut self, _offset: u64, len: u64) -> Result<Vec<u8>> {
                Ok(vec![0u8; len as usize + 1])
            }
            fn size(&self) -> u64 {
                1024
            }
        }
        let mut r = XtsBlockReader::new(LongReader, &k, 512, 0).unwrap();
        assert_eq!(r.read(0, 512).unwrap_err().error_kind(), ErrorKind::Length);

        // base_sector overflow across a multi-sector read is rejected up front.
        let mut r = XtsBlockReader::new(img(), &k, 512, u64::MAX).unwrap();
        assert_eq!(
            r.read(0, 1024).unwrap_err().error_kind(),
            ErrorKind::Invalid
        );
        // direct decrypt_range geometry validation
        let mut raw = img();
        assert_eq!(
            decrypt_range(&k[..63], 512, 0, 0, 16, &mut raw)
                .unwrap_err()
                .error_kind(),
            ErrorKind::Length
        );
        assert_eq!(
            decrypt_range(&k, 48, 0, 0, 16, &mut raw)
                .unwrap_err()
                .error_kind(),
            ErrorKind::Invalid
        );

        // CallbackReader itself rejects short callback output before XTS sees it.
        let mut r =
            XtsBlockReader::from_callback(512, |_o: u64, _l: usize| Ok(vec![0u8; 16]), &k, 512, 0)
                .unwrap();
        assert!(r.read(0, 512).is_err());
    }
}
