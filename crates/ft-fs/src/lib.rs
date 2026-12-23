//! Filesystem implementations: ext4, f2fs and erofs readers/writers.
//! Zero third-party dependencies.

pub mod fs;

pub use fs::{ErofsReader, Ext4Reader, Ext4Writer, F2fsEraser, F2fsReader, create_minimal_f2fs};
