//! # FsToolkit-rs
//!
//! A fully in-house Android filesystem / image read-write-erase toolchain with zero
//! third-party dependencies.
//!
//! This crate is the **aggregation facade**: it re-exports the five focused crates
//! so downstream projects can either depend on the whole toolkit or pick only what
//! they need:
//!
//! - [`ft_core`] — core error, IO, traits and CRC-32
//! - [`ft_crypto`] — hashing, signature verification, fscrypt policy
//! - [`ft_archive`] — compression codecs and archives
//! - [`ft_image`] — Android image formats
//! - [`ft_fs`] — ext4 / f2fs / erofs filesystems
//!
//! Preferred entry points: [`api`] for high-level image operations and
//! [`collection`] for the bytes-boundary facade used by flashing tools.

pub use ft_archive;
pub use ft_core;
pub use ft_crypto;
pub use ft_fs;
pub use ft_image;

// Preserve the original module paths for existing consumers.
pub use ft_archive::{archive, compress};
pub use ft_core::{crc32, error, io, traits, xattr};
pub use ft_crypto::{crypto, sha256, sha512};
pub use ft_fs::fs;
pub use ft_image::image;

pub mod api;
pub mod collection;
pub mod session;

pub use api::{AttrPatch, FsImage, FsKind, Overlay, OverlayStats};
pub use collection::FsCollection;
pub use error::{Error, Result};
pub use io::{FileImage, MemImage, RandomRead};
pub use session::FsSession;
pub use traits::{Content, Entry, EntryKind, FsEraser, FsReader, FsWriter, Node};

pub use crypto::siphash::{SipHasher24, hash_inode};
pub use sha256::{Sha256, digest as sha256_digest};
pub use sha512::{Sha512, digest as sha512_digest};

/// Aggregated prelude: everything commonly needed by flashing tools.
pub mod prelude {
    pub use crate::{
        FsImage, FsKind, FsSession, Overlay, OverlayStats, api, collection,
        collection::FsCollection, session,
    };
    pub use ft_archive::prelude::*;
    pub use ft_crypto::prelude::*;
    pub use ft_fs::prelude::*;
    pub use ft_image::prelude::*;
}
