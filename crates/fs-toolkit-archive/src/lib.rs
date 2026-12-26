//! In-house compression codecs (lz4, DEFLATE/gzip, bzip2, xz, zstd), hashing helpers
//! and archive readers (cpio, zip). Zero third-party dependencies.

pub mod archive;
pub mod compress;

pub use archive::{cpio, tar, zip};
pub use compress::decompress_auto;

/// Common imports for downstream consumers.
pub mod prelude {
    pub use crate::{
        archive::{cpio, tar, zip},
        compress,
        compress::lz4_stream::{FrameDecoder, FrameEncoder},
        decompress_auto,
    };
    pub use fs_toolkit_base::prelude::*;
}
