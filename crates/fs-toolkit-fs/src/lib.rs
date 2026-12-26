//! Filesystem implementations: ext4, f2fs, erofs and FAT12/16/32 readers/writers.
//! Zero third-party dependencies.

pub mod fs;

pub use fs::fat::{FatEntry, FatKind, FatReader};
pub use fs::{ErofsReader, Ext4Reader, Ext4Writer, F2fsEraser, F2fsReader, create_minimal_f2fs};

/// Common imports for downstream consumers.
pub mod prelude {
    pub use crate::fs::fat::{FatEntry, FatKind, FatReader};
    pub use crate::fs::{
        ErofsReader, Ext4Reader, Ext4Writer, F2fsEraser, F2fsReader, erofs, ext4, f2fs, fat,
    };
    pub use fs_toolkit_base::prelude::*;
}
