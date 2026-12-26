//! Image layer: sparse / gpt / super (lp_metadata) / bootimg.

pub mod bootimg;
pub mod dtb;
pub mod gpt;
pub mod lz4diff;
pub mod payload;
pub mod sparse;
pub mod superimg;
pub mod vboot;
pub mod zucchini;
pub mod zucchini_exe;

pub use bootimg::{
    BootHeader, PART_NAMES as BOOT_PART_NAMES, Part as BootPart, Version as BootVersion,
    open as bootimg_open, repack as bootimg_repack, unpack as bootimg_unpack,
};
pub use dtb::{DeviceTree, DtNode, DtProperty};
pub use fs_toolkit_base::crc32::Crc32;
pub use gpt::{GUID_EFI, GUID_LINUX_FS, GptEntry, GptTable};
pub use payload::{
    Extent as PayloadExtent, InstallOp as PayloadInstallOp, Manifest as PayloadManifest,
    PartitionUpdate as PayloadPartition, Payload,
};
pub use sparse::{SPARSE_MAGIC, SparseChunk, SparseError, SparseImage};
pub use superimg::{
    LP_ATTR_READONLY, LP_ATTR_SLOT_SUFFIXED, LP_HEADER_MAGIC, LpBlockDeviceSpec, LpExtent,
    LpGroupSpec, LpMetadataSpec, LpPartition, LpPartitionSpec, LpPlaced, LpTranslator, build_super,
    build_super_with_data,
};
pub use vboot::{
    PART_NAMES as VENDOR_BOOT_PART_NAMES, RamdiskEntry, RamdiskType, VendorBootHeader,
    open as vboot_open, repack as vboot_repack, unpack as vboot_unpack,
};

// Re-export hash modules from fs-toolkit-crypto for path compatibility.
pub use fs_toolkit_crypto::{sha256, sha512};
