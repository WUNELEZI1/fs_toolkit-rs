//! Unified random-read IO abstraction. All FS / image parsers share the `(offset, len)` semantics,
//! supporting regular files, in-memory images, and Translators for logical partitions (inside super).

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use crate::error::{Error, Result};

/// Random-read trait: read data by absolute offset. Zero-copy friendly and reusable by all parsers.
pub trait RandomRead {
    /// Read `len` bytes from `offset`. A short read is treated as an error.
    fn read_at(&mut self, offset: u64, len: u64) -> Result<Vec<u8>>;
    /// Total length of the data source.
    fn size(&self) -> u64;

    fn read_u16(&mut self, off: u64) -> Result<u16> {
        let b = self.read_at(off, 2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self, off: u64) -> Result<u32> {
        let b = self.read_at(off, 4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self, off: u64) -> Result<u64> {
        let b = self.read_at(off, 8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
}

/// Callback-backed random reader over an arbitrary device / partition / decrypting layer.
///
/// The callback receives `(offset, len)` and must return exactly `len` bytes; any short read
/// is rejected. Bounds are checked against `size` before the callback is invoked so a parser
/// bug can never ask the backend for bytes beyond the declared source size.
pub struct CallbackReader<F> {
    func: F,
    len: u64,
}

impl<F> CallbackReader<F>
where
    F: FnMut(u64, usize) -> Result<Vec<u8>>,
{
    /// Build a reader of total size `size` backed by `func(offset, len)`.
    pub fn new(size: u64, func: F) -> Self {
        Self { func, len: size }
    }

    /// Consume the reader and return the original callback.
    pub fn into_inner(self) -> F {
        self.func
    }

    /// Access the callback mutably (e.g. to reuse an underlying device handle).
    pub fn get_mut(&mut self) -> &mut F {
        &mut self.func
    }
}

impl<F> RandomRead for CallbackReader<F>
where
    F: FnMut(u64, usize) -> Result<Vec<u8>>,
{
    fn read_at(&mut self, offset: u64, len: u64) -> Result<Vec<u8>> {
        let end = offset
            .checked_add(len)
            .ok_or_else(|| Error::msg("read range overflow"))?;
        if end > self.len {
            return Err(Error::msg(format!(
                "read out of bounds: offset={offset} len={len} size={}",
                self.len
            )));
        }
        let n = usize::try_from(len).map_err(|_| Error::msg("read length exceeds usize"))?;
        let out = (self.func)(offset, n)?;
        if out.len() != n {
            return Err(Error::msg(format!(
                "callback returned {} bytes, expected {n} for offset={offset}",
                out.len()
            )));
        }
        Ok(out)
    }

    fn size(&self) -> u64 {
        self.len
    }
}

/// Random read based on a regular file.
pub struct FileImage {
    file: File,
    len: u64,
}

impl FileImage {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let file = File::open(path.as_ref())
            .map_err(|e| Error::msg(format!("open {:?}: {e}", path.as_ref())))?;
        let len = file.metadata()?.len();
        Ok(Self { file, len })
    }

    pub fn from_file(file: File) -> Result<Self> {
        let len = file.metadata()?.len();
        Ok(Self { file, len })
    }
}

impl RandomRead for FileImage {
    fn read_at(&mut self, offset: u64, len: u64) -> Result<Vec<u8>> {
        self.file.seek(SeekFrom::Start(offset))?;
        let mut buf =
            vec![0u8; usize::try_from(len).map_err(|_| Error::msg("read length exceeds usize"))?];
        self.file.read_exact(&mut buf)?;
        Ok(buf)
    }

    fn size(&self) -> u64 {
        self.len
    }
}

/// Random read based on an in-memory slice (or an owning Vec).
pub struct MemImage<T: AsRef<[u8]>> {
    data: T,
}

impl<T: AsRef<[u8]>> MemImage<T> {
    pub fn new(data: T) -> Self {
        Self { data }
    }
}

impl<T: AsRef<[u8]>> RandomRead for MemImage<T> {
    fn read_at(&mut self, offset: u64, len: u64) -> Result<Vec<u8>> {
        let data = self.data.as_ref();
        let start = usize::try_from(offset).map_err(|_| Error::msg("offset exceeds usize"))?;
        let n = usize::try_from(len).map_err(|_| Error::msg("length exceeds usize"))?;
        let end = start
            .checked_add(n)
            .ok_or_else(|| Error::msg("read range overflow"))?;
        if end > data.len() {
            return Err(Error::msg(format!(
                "read out of bounds: offset={offset} len={len} size={}",
                data.len()
            )));
        }
        Ok(data[start..end].to_vec())
    }

    fn size(&self) -> u64 {
        self.data.as_ref().len() as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn callback_reader_bounds_and_short_read() {
        let data = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let mut r = CallbackReader::new(8, |off: u64, len: usize| {
            let start = off as usize;
            Ok(data[start..start + len].to_vec())
        });
        assert_eq!(r.read_at(2, 3).unwrap(), vec![3, 4, 5]);
        assert_eq!(r.size(), 8);
        assert!(r.read_at(6, 3).is_err());
        assert!(r.read_at(u64::MAX, 2).is_err());

        let mut short = CallbackReader::new(16, |_o, _l| Ok(vec![0u8; 1]));
        assert!(short.read_at(0, 4).is_err());
    }

    #[test]
    fn mem_image_read() {
        let mut r = MemImage::new(vec![0u8, 1, 2, 3, 4]);
        assert_eq!(r.read_at(1, 3).unwrap(), vec![1, 2, 3]);
        assert_eq!(r.read_u32(0).unwrap(), 0x03020100);
        assert!(r.read_at(4, 2).is_err());
    }
}
