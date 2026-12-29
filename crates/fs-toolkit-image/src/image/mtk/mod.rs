//! MediaTek proprietary partition / binary format parsers.
//!
//! Pure byte parsers with strict bounds checks — no USB, DA protocol or device access.
//! Modules: `proinfo`, `seccfg` (V3 header/plaintext structure + V4), `lk` (LK image header and
//! generic signature patcher), `preloader` (build metadata + SHA-256), `da` (AllInOne/legacy
//! Download Agent header + region table).

pub mod da;
pub mod lk;
pub mod preloader;
pub mod proinfo;
pub mod seccfg;
mod seccfg_plain_ops;

pub use da::{DaHeader, DaRegion, parse_da_header, parse_da_regions};
pub use lk::{
    LK_REPLACEMENT, LkHeaderInfo, LkMatch, LkPatchResult, LkRule, LkRuleOutcome, apply_patch,
    parse_header as parse_lk_header, scan_rules, verify_patch,
};
pub use preloader::{
    PreloaderFingerprint, PreloaderInfo, PreloaderSection, extract_fingerprint,
    inspect as inspect_preloader,
};
pub use proinfo::{ProInfo, ProInfoBlock, parse as parse_proinfo};
pub use seccfg::{
    ImgInfo, LockState, PlainMarker, SecCfgImage, SecCfgInfo, SecCfgPlain, SecCfgV3,
    SecCfgV3Header, SecCfgV4, SejDecryptor, build_v3_image, build_v3_plain, build_v4_header,
    build_v4_image, inspect as inspect_seccfg, inspect_with as inspect_seccfg_with, parse_plain,
    sign_v4_digest, v4_header_digest,
};

// Scatter generation lives in `image::gpt`; re-exported here for MTK-focused callers.
pub use super::gpt::{ScatterFile, ScatterGeneral, ScatterLayout, ScatterPartition, scatter};
