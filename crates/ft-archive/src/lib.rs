//! In-house compression codecs (lz4, DEFLATE/gzip, bzip2, xz, zstd), hashing helpers
//! and archive readers (cpio, zip). Zero third-party dependencies.

pub mod archive;
pub mod compress;

pub use compress::decompress_auto;
