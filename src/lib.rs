//! # FsToolkit-rs
//!
//! A fully in-house Android filesystem / image read-write-erase toolchain with zero third-party dependencies.
//! Target platform: Windows x86_64, nightly + edition 2024; regression tests can also run on the host.
//!
//! Positioning: a filesystem/image processing library that other projects can depend on directly. Its value lies in the public API, not in an executable.
//!
//! Layers:
//! - [`api`]: **high-level unified entry point** (detect/read/extract/modify/write back), the preferred choice for other projects.
//! - [`error`] / [`io`] / [`traits`] / [`xattr`]: core abstractions (random-read IO, unified read/write/erase traits).
//! - [`image`]: image layer (sparse / gpt / super lp_metadata / bootimg / vendor_boot / payload).
//! - [`fs`]: filesystem layer (ext4 / f2fs / erofs).
//! - [`compress`]: in-house compression (lz4 / DEFLATE / gzip / bzip2 / xz / zstd / xxhash; lz4 and gzip include the compression write side).
//! - [`archive`]: archive layer (cpio newc, boot ramdisk parsing/modification; zip reading).

pub mod api;
pub mod collection;
pub mod error;
pub mod io;
pub mod traits;
pub mod xattr;

pub mod archive;
pub mod compress;
pub mod crypto;
pub mod fs;
pub mod image;

pub use api::{AttrPatch, FsImage, FsKind, Overlay, OverlayStats};
pub use error::{Error, Result};
pub use io::{FileImage, MemImage, RandomRead};
pub use traits::{Content, Entry, EntryKind, FsEraser, FsReader, FsWriter, Node};

// Convenience re-exports for common hashing / crypto primitives used by
// flashing tools. Full APIs remain available under their module paths.
pub use crypto::siphash::{SipHasher24, hash_inode};
pub use image::sha256::{Sha256, digest as sha256_digest};
pub use image::sha512::{Sha512, digest as sha512_digest};
