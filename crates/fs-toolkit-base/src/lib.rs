//! Core abstractions shared by all fs-toolkit crates: error, random-read IO,
//! filesystem traits, extended attributes and CRC-32. Zero dependencies.

pub mod crc32;
pub mod ct;
pub mod error;
pub mod io;
pub mod traits;
pub mod xattr;

pub use crc32::Crc32;
pub use ct::{SecretBuf, Zeroize, Zeroizing, ct_eq, ct_select_u8, ct_select_u32, zeroize};
pub use error::{Error, ErrorKind, Result};
pub use io::{CallbackReader, FileImage, MemImage, RandomRead};
pub use traits::{Content, DataUnit, Entry, EntryKind, FsEraser, FsReader, FsWriter, Node};

/// Common imports for downstream consumers.
pub mod prelude {
    pub use crate::{
        CallbackReader, Crc32, Error, ErrorKind, FileImage, MemImage, RandomRead, Result,
        SecretBuf, Zeroize, Zeroizing, ct_eq, zeroize,
    };
}
