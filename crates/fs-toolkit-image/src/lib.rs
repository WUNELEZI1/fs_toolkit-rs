//! Android image and container formats: sparse, GPT, super/LP metadata,
//! boot / vendor_boot, and OTA payload. Zero third-party dependencies.

pub mod image;

pub use image::{
    BootHeader, DaHeader, DeviceTree, GptEntry, ImageKind, ImageProbe, LkHeaderInfo, LpImage,
    LpMetadataSpec, Payload, PreloaderInfo, ProInfo, ScatterFile, ScatterLayout, SecCfgImage,
    SecCfgInfo, SparseChunk, SparseError, SparseImage, SuperMetadata, probe,
};

/// Common imports for downstream consumers.
pub mod prelude {
    pub use crate::image::probe::probe as probe_image;
    pub use crate::image::{
        BootHeader, DaHeader, DaRegion, DeviceTree, GptEntry, GptValidation, ImageKind, ImageProbe,
        LkHeaderInfo, LkMatch, LkPatchResult, LkRule, LpImage, LpMetadataSpec, Payload,
        PreloaderInfo, ProInfo, ScatterFile, ScatterGeneral, ScatterLayout, ScatterPartition,
        SecCfgImage, SecCfgInfo, SparseChunk, SparseError, SparseImage, SuperMetadata, avb,
        bootimg, check_header, dtb, gpt, mtk, pack_partition, payload, probe, resolve_slot_name,
        scatter, sparse, superimg, unpack_partition, vboot,
    };
    pub use fs_toolkit_base::prelude::*;
}
