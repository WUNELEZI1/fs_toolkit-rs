//! In-house compression: lz4 block/legacy/frame, DEFLATE/gzip, bzip2, xz, zstd -- all zero-dependency.
//! Compression write side: lz4 (block/legacy/frame), gzip, deflate, bzip2 (BWT+MTF+Huffman),
//! zstd (RLE-mode sequence COMPRESSED block), xz (built into the decompression side). bzip2/zstd encoders
//! have both been cross-validated bidirectionally with Python `bz2` / `zstandard` libraries.
//! boot ramdisk supports gzip / lz4-legacy / lz4-frame / xz / zstd / uncompressed.

pub mod brotli;
pub mod bzip2;
pub(crate) mod bzip2enc;
pub mod crc32c;
pub mod deflate;
pub mod lz4;
pub mod lz4_stream;
pub(crate) mod lzma;
pub(crate) mod xxhash;
pub mod zstd;
pub(crate) mod zstd_block;
pub(crate) mod zstdenc;

pub use bzip2::decompress as bzip2_decompress;
pub use bzip2enc::compress as bzip2_compress;
pub use deflate::{deflate_compress, gzip_compress, gzip_decompress, inflate as deflate_inflate};
pub use lz4::{
    compress_block as lz4_block_compress, compress_frame as lz4_frame_compress,
    compress_legacy as lz4_legacy_compress, decompress as lz4_decompress,
    decompress_frame as lz4_frame_decompress, decompress_legacy as lz4_legacy_decompress,
};
pub use xz::compress as xz_compress;
pub use zstd::decompress as zstd_decompress;
pub use zstdenc::compress as zstd_compress;

/// Auto-detect by data header magic and decompress boot ramdisk / erofs content.
///
/// **Important semantic**: unrecognized magic is returned **as-is**, because boot ramdisk itself allows no compression.
/// This is not "a decompression failure silently swallowed" -- callers that require compression should first dispatch
/// explicitly via the concrete codec's `*_decompress` function and check the magic; do not treat this function as "always decompresses".
/// For example brotli (no decoder currently) passed here is returned as uncompressed data; the caller must guard against this.
pub fn decompress_auto(data: &[u8]) -> fs_toolkit_base::error::Result<Vec<u8>> {
    // zlib (RFC 1950): CMF & 0x0F == 8 (DEFLATE), (CMF<<8|FLG) % 31 == 0.
    if data.len() >= 6
        && (data[0] & 0x0F) == 8
        && (((data[0] as u16) << 8) | data[1] as u16).is_multiple_of(31)
    {
        return deflate_inflate(&data[2..data.len() - 4]);
    }
    if data.len() >= 3 && &data[0..3] == b"BZh" {
        return bzip2_decompress(data);
    }
    if data.len() >= 2 && data[0] == 0x1F && data[1] == 0x8B {
        return gzip_decompress(data);
    }
    if data.len() >= 4 {
        let m = u32::from_le_bytes(data[0..4].try_into().unwrap());
        if m == 0x184C_2102 {
            return lz4_legacy_decompress(data);
        }
        if m == 0x184D_2204 {
            return lz4_frame_decompress(data);
        }
        if data[0..4] == [0xFD, 0x37, 0x7A, 0x58] {
            return crate::compress::xz::decompress(data);
        }
        // zstd frame magic 0xFD2FB528 (LE byte order 28 B5 2F FD)
        if data[0..4] == [0x28, 0xB5, 0x2F, 0xFD] {
            return zstd::decompress(data);
        }
    }
    // uncompressed: return as-is.
    Ok(data.to_vec())
}

pub mod xz;

pub mod bcj;
