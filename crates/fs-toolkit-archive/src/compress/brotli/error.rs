//! Internal Brotli error type, mapped to `fs_toolkit_base::Error` at the public boundary.
// Adapted from oxiarc-brotli 0.3.6 (Apache-2.0 License).

use std::fmt;

#[derive(Debug)]
#[allow(dead_code)]
pub enum BrotliError {
    CorruptedData(String),
    InvalidHuffmanCode(String),
    InvalidDistance {
        distance: usize,
        max_distance: usize,
    },
    InvalidParameter(String),
    UnexpectedEof,
    OutputTooLarge(usize),
    MemoryBudgetExceeded {
        budget: usize,
        requested: usize,
    },
    InvalidWindowSize(u32),
    InvalidBlockType(u8),
    DictionaryError(String),
    InvalidContextMap(String),
    InvalidPrefixCode(String),
}

impl fmt::Display for BrotliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CorruptedData(s) => write!(f, "brotli corrupted data: {s}"),
            Self::InvalidHuffmanCode(s) => write!(f, "brotli invalid Huffman code: {s}"),
            Self::InvalidDistance {
                distance,
                max_distance,
            } => write!(f, "brotli invalid distance {distance} > {max_distance}"),
            Self::InvalidParameter(s) => write!(f, "brotli invalid parameter: {s}"),
            Self::UnexpectedEof => write!(f, "brotli unexpected EOF"),
            Self::OutputTooLarge(n) => write!(f, "brotli output {n} exceeds limit"),
            Self::MemoryBudgetExceeded { budget, requested } => {
                write!(f, "brotli memory budget {budget} exceeded by {requested}")
            }
            Self::InvalidWindowSize(n) => write!(f, "brotli invalid window size {n}"),
            Self::InvalidBlockType(n) => write!(f, "brotli invalid block type {n}"),
            Self::DictionaryError(s) => write!(f, "brotli dictionary error: {s}"),
            Self::InvalidContextMap(s) => write!(f, "brotli invalid context map: {s}"),
            Self::InvalidPrefixCode(s) => write!(f, "brotli invalid prefix code: {s}"),
        }
    }
}

impl From<BrotliError> for fs_toolkit_base::Error {
    fn from(e: BrotliError) -> Self {
        fs_toolkit_base::Error::msg(e.to_string())
    }
}

pub type BrotliResult<T> = Result<T, BrotliError>;
