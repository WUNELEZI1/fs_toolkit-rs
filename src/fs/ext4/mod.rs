//! ext4 filesystem: reader (read-only traversal) + writer (full packing).

pub mod reader;
pub mod writer;

pub use reader::Ext4Reader;
pub use writer::Ext4Writer;
