//! Android image and container formats: sparse, GPT, super/LP metadata,
//! boot / vendor_boot, and OTA payload. Zero third-party dependencies.

pub mod image;

pub use image::{
    BootHeader, DeviceTree, GptEntry, LpMetadataSpec, Payload, SparseChunk, SparseError,
    SparseImage,
};

/// Common imports for downstream consumers.
pub mod prelude {
    pub use crate::image::{
        BootHeader, DeviceTree, GptEntry, LpMetadataSpec, Payload, SparseChunk, SparseError,
        SparseImage, bootimg, dtb, gpt, payload, sparse, superimg, vboot,
    };
    pub use fs_toolkit_base::prelude::*;
}
