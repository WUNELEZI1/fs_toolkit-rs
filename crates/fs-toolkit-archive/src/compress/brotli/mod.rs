//! Pure Rust Brotli (RFC 7932) decoder, zero third-party dependencies.
//!
//! Decoder core adapted from oxiarc-brotli 0.3.6 (Apache-2.0 License; see
//! `LICENSE-APACHE` in this crate). Full WBITS 10..=24, simple/complex prefix
//! codes, context maps, distance short codes and the 122,784-byte Appendix A
//! static dictionary with 121 transforms. Strict on truncation and padding.

pub mod bit_reader;
pub mod bit_writer;
pub mod context;
pub mod decompress;
pub mod dictionary;
pub mod error;
pub mod huffman;
pub mod tables;

use fs_toolkit_base::Result;

/// Decompress a Brotli stream (256 MiB safety cap).
pub fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    decompress::decompress(data).map_err(Into::into)
}

/// Decompress a Brotli stream with a caller-supplied output budget.
pub fn decompress_with_limit(data: &[u8], max_output: usize) -> Result<Vec<u8>> {
    decompress::decompress_with_limit(data, max_output).map_err(Into::into)
}
