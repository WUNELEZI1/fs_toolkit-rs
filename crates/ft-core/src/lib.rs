//! Core abstractions shared by all fs-toolkit crates: error, random-read IO,
//! filesystem traits, extended attributes and CRC-32. Zero dependencies.

pub mod crc32;
pub mod error;
pub mod io;
pub mod traits;
pub mod xattr;

pub use crc32::Crc32;
pub use error::{Error, ErrorKind, Result};
pub use io::{FileImage, MemImage, RandomRead};
pub use traits::{Content, DataUnit, Entry, EntryKind, FsEraser, FsReader, FsWriter, Node};
