//! Android image and container formats: sparse, GPT, super/LP metadata,
//! boot / vendor_boot, and OTA payload. Zero third-party dependencies.

pub mod image;

pub use image::{
    BootHeader, GptEntry, LpMetadataSpec, Payload, SparseChunk, SparseError, SparseImage,
};
