//! filesystem layer: ext4 / f2fs / erofs.

pub mod erofs;
pub mod ext4;
pub mod f2fs;
pub mod fat;

pub use erofs::ErofsReader;
pub use ext4::{Ext4Reader, Ext4Writer};
pub use f2fs::{F2fsEraser, F2fsReader, create_minimal_f2fs};
