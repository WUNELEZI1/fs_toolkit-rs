//! Image layer: sparse / gpt / super (lp_metadata) / bootimg.

pub mod android_info;
pub mod avb;
mod avb_flash;
/// Alias module path for Android vbmeta / AVB operations.
pub use avb as vbmeta;
mod boot_os;
pub mod bootimg;
pub mod dtb;
/// Alias module path (`image::fdt`).
pub use dtb as fdt;
pub mod gpt;
mod gpt_ops;
pub mod lz4diff;
pub mod mtk;
pub mod payload;
pub mod probe;
pub mod sparse;
pub mod superimg;
mod superimg_ops;
pub mod vboot;
pub mod zucchini;
mod zucchini_dex;
mod zucchini_elf32;
pub mod zucchini_exe;
mod zucchini_pe;
mod zucchini_ztf;

pub use android_info::{
    AndroidInfo, IssueKind, ParseIssue, Requirement, RequirementKind, parse as parse_android_info,
    parse_strict as parse_android_info_strict,
};
pub use bootimg::{
    BootHeader, PART_NAMES as BOOT_PART_NAMES, Part as BootPart, Version as BootVersion,
    open as bootimg_open, repack as bootimg_repack, unpack as bootimg_unpack,
};
pub use dtb::{DeviceTree, DtNode, DtProperty, OverlayFragment};
pub use fs_toolkit_base::crc32::Crc32;
pub use gpt::{
    GUID_EFI, GUID_LINUX_FS, GptCrcReport, GptEntry, GptTable, GptValidation, ScatterFile,
    ScatterGeneral, ScatterLayout, ScatterPartition, scatter,
};
pub use mtk::{
    DaHeader, DaRegion, ImgInfo, LkHeaderInfo, LkMatch, LkPatchResult, LkRule, LkRuleOutcome,
    LockState, PlainMarker, PreloaderFingerprint, PreloaderInfo, PreloaderSection, ProInfo,
    ProInfoBlock, SecCfgImage, SecCfgInfo, SecCfgPlain, SecCfgV3, SecCfgV3Header, SecCfgV4,
    SejDecryptor,
};
pub use payload::{
    Extent as PayloadExtent, InstallOp as PayloadInstallOp, Manifest as PayloadManifest,
    PartitionUpdate as PayloadPartition, Payload,
};
pub use probe::{ImageCheck, ImageKind, ImageProbe, check_header, probe};
pub use sparse::{SPARSE_MAGIC, SparseChunk, SparseError, SparseImage};
pub use superimg::{
    LP_ATTR_READONLY, LP_ATTR_SLOT_SUFFIXED, LP_HEADER_MAGIC, LP_ZERO_TARGET_SENTINEL,
    LpBlockDevice, LpBlockDeviceSpec, LpExtent, LpGeometry, LpGroup, LpGroupSpec, LpHeaderInfo,
    LpImage, LpMetadataExtent, LpMetadataSpec, LpPartition, LpPartitionSpec, LpPlaced, LpSegment,
    LpTranslator, SuperMetadata, build_super, build_super_with_data, pack_partition,
    pack_partitions, parse, resolve_slot_name, unpack_partition,
};
pub use vboot::{
    PART_NAMES as VENDOR_BOOT_PART_NAMES, RamdiskEntry, RamdiskType, VendorBootHeader,
    open as vboot_open, repack as vboot_repack, unpack as vboot_unpack,
};

// Re-export hash modules from fs-toolkit-crypto for path compatibility.
pub use fs_toolkit_crypto::{sha256, sha512};
