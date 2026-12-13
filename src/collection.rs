//! 统一文件系统能力集合（facade）——供外部项目零耦合调用的唯一入口。
//!
//! # 设计目标
//!
//! 外部项目（如 mtkclient-rs 及后续项目）只需依赖本 crate 的 [`FsCollection`]：
//! - **bytes 边界**：所有方法 `&[u8]` 进、owned 数据出，不暴露内部 superblock /
//!   extent / inode 结构，也不要求调用方理解 `RandomRead` 抽象。
//! - **稳定错误码**：错误通过 [`ErrorKind`] 结构化分类，消息仅供人类阅读。
//! - **能力清单**：[`FsCollection::capabilities`] 返回稳定的 token 列表，调用方
//!   可据此做能力探测与降级，而无需字符串匹配错误消息。
//! - **零第三方依赖**：与 crate 其余部分一致。
//!
//! 这里不实现任何密码学：fscrypt 的 AES/HKDF/CTS/XTS 由调用方负责，
//! 本集合只把磁盘原始字节（raw name / context / data units）原样交出。
//!
//! # 例
//!
//! ```no_run
//! use fs_toolkit::collection::FsCollection;
//!
//! let bytes = std::fs::read("userdata.img").unwrap();
//! let c = FsCollection::new();
//! let kind = c.detect(&bytes);
//! for e in c.list_dir(&bytes, "").unwrap() {
//!     println!("{} {}", e.inode, e.name);
//! }
//! ```

use crate::api::{self, FsImage, FsKind, Overlay};
use crate::compress;
use crate::crypto::{fscrypt_policy, rsa};
use crate::error::{Error, ErrorKind, Result};
use crate::image::{bootimg, gpt, payload, sparse, superimg, vboot};
use crate::io::{MemImage, RandomRead};
use crate::traits::{DataUnit, EntryKind, FsReader};

/// 压缩 codec 的稳定 token（bytes 边界，与具体 crate 内部类型解耦）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionCodec {
    Lz4Frame,
    Gzip,
    Deflate,
    Xz,
    Bzip2,
    Zstd,
}

impl CompressionCodec {
    pub fn token(self) -> &'static str {
        match self {
            Self::Lz4Frame => "lz4",
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
            Self::Xz => "xz",
            Self::Bzip2 => "bzip2",
            Self::Zstd => "zstd",
        }
    }

    pub fn from_token(s: &str) -> Option<Self> {
        Some(match s.to_ascii_lowercase().as_str() {
            "lz4" | "lz4-frame" => Self::Lz4Frame,
            "gzip" | "gz" => Self::Gzip,
            "deflate" => Self::Deflate,
            "xz" | "lzma" => Self::Xz,
            "bzip2" | "bz2" => Self::Bzip2,
            "zstd" | "zst" => Self::Zstd,
            _ => return None,
        })
    }
}

/// 稳定能力 token（跨版本不变，供能力探测/降级）。
pub const CAPABILITIES: &[&str] = &[
    "detect",
    "list_dir",
    "walk_tree",
    "stat_entry",
    "read_file",
    "read_xattr",
    "raw_name_by_inode",
    "xattr_by_inode",
    "read_by_inode",
    "fscrypt_context_by_inode",
    "fs_uuid",
    "read_inode_data_units",
    "build_fs_image",
    "format_fs_image",
    "parse_vendor_boot",
    "verify_signature",
    "expand_sparse",
    "parse_gpt",
    "write_gpt",
    "build_super_metadata",
    "parse_bootimg",
    "extract_ota_payload",
    "compress",
    "decompress",
    "parse_fscrypt_context",
];

/// bytes 边界的目录项 DTO：不暴露内部 `Entry` 的 BTreeMap 等实现细节。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionEntry {
    pub name: String,
    /// `d_name` 原始字节（fscrypt CTS 密文输入，绝不 lossy）。
    pub name_raw: Vec<u8>,
    pub path: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    pub mode: u16,
    pub inode: u64,
}

impl From<crate::traits::Entry> for CollectionEntry {
    fn from(e: crate::traits::Entry) -> Self {
        Self {
            name: e.name,
            name_raw: e.name_raw,
            path: e.path,
            is_dir: matches!(e.kind, EntryKind::Dir),
            is_symlink: matches!(e.kind, EntryKind::Symlink),
            size: e.size,
            mode: e.mode,
            inode: e.inode,
        }
    }
}

/// 序列化为紧凑 JSON（bytes 边界的可移植出口，无需 serde）。
impl CollectionEntry {
    pub fn to_json_bytes(&self) -> Vec<u8> {
        let mut s = String::from("{");
        s.push_str(&format!("\"name\":{}", json_str(&self.name)));
        s.push_str(&format!(
            ",\"name_raw_hex\":{}",
            json_str(&hex(&self.name_raw))
        ));
        s.push_str(&format!(",\"path\":{}", json_str(&self.path)));
        s.push_str(&format!(",\"is_dir\":{}", self.is_dir));
        s.push_str(&format!(",\"is_symlink\":{}", self.is_symlink));
        s.push_str(&format!(",\"size\":{}", self.size));
        s.push_str(&format!(",\"mode\":{}", self.mode));
        s.push_str(&format!(",\"inode\":{}", self.inode));
        s.push('}');
        s.into_bytes()
    }
}

/// 统一文件系统能力集合。零大小句柄，所有能力为实例方法。
#[derive(Debug, Clone, Copy, Default)]
pub struct FsCollection;

impl FsCollection {
    pub fn new() -> Self {
        Self
    }

    /// 稳定能力清单。
    pub fn capabilities(&self) -> &'static [&'static str] {
        CAPABILITIES
    }

    fn image(bytes: &[u8]) -> MemImage<&[u8]> {
        MemImage::new(bytes)
    }

    // ── 探测 ────────────────────────────────────────────────────────────────

    /// 探测镜像类型；无法识别返回 `FsKind::Unknown`，不报错。
    pub fn detect(&self, bytes: &[u8]) -> FsKind {
        let mut io = Self::image(bytes);
        api::detect(&mut io).unwrap_or(FsKind::Unknown)
    }

    // ── 只读 FS 能力 ────────────────────────────────────────────────────────

    pub fn list_dir(&self, bytes: &[u8], path: &str) -> Result<Vec<CollectionEntry>> {
        let mut io = Self::image(bytes);
        let img = FsImage::detect(&mut io)?;
        Ok(img
            .list(&mut io, path)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    pub fn walk_tree(&self, bytes: &[u8]) -> Result<Vec<CollectionEntry>> {
        let mut io = Self::image(bytes);
        let img = FsImage::detect(&mut io)?;
        Ok(img.walk(&mut io)?.into_iter().map(Into::into).collect())
    }

    pub fn stat_entry(&self, bytes: &[u8], path: &str) -> Result<CollectionEntry> {
        let mut io = Self::image(bytes);
        let img = FsImage::detect(&mut io)?;
        Ok(img.stat(&mut io, path)?.into())
    }

    pub fn read_file(&self, bytes: &[u8], path: &str) -> Result<Vec<u8>> {
        let mut io = Self::image(bytes);
        let img = FsImage::detect(&mut io)?;
        img.read(&mut io, path)
    }

    pub fn read_xattr(&self, bytes: &[u8], path: &str, name: &str) -> Result<Option<Vec<u8>>> {
        let mut io = Self::image(bytes);
        let img = FsImage::detect(&mut io)?;
        img.xattr(&mut io, path, name)
    }

    // ── by-inode 能力（绕过 fscrypt 密文路径）────────────────────────────────

    fn with_by_inode<T>(
        &self,
        bytes: &[u8],
        f: impl FnOnce(&mut dyn FsReader) -> Result<T>,
    ) -> Result<T> {
        let mut io = Self::image(bytes);
        let kind = api::detect(&mut io)?;
        match kind {
            FsKind::Ext4 => f(&mut crate::fs::ext4::Ext4Reader::open(&mut io)?),
            FsKind::F2fs => f(&mut crate::fs::f2fs::F2fsReader::open(&mut io)?),
            FsKind::Erofs => f(&mut crate::fs::erofs::ErofsReader::open(&mut io)?),
            FsKind::Sparse | FsKind::Unknown => Err(Error::kind(
                "by-inode 需要线性文件系统镜像（非 sparse / unknown）",
                ErrorKind::Unsupported,
            )),
        }
    }

    pub fn raw_name_by_inode(&self, bytes: &[u8], inode: u64) -> Result<Vec<u8>> {
        self.with_by_inode(bytes, |r| r.raw_name(inode))
    }

    pub fn xattr_by_inode(&self, bytes: &[u8], inode: u64, name: &str) -> Result<Option<Vec<u8>>> {
        self.with_by_inode(bytes, |r| r.xattr_by_inode(inode, name))
    }

    pub fn read_by_inode(&self, bytes: &[u8], inode: u64) -> Result<Vec<u8>> {
        self.with_by_inode(bytes, |r| r.read_by_inode(inode))
    }

    pub fn fscrypt_context_by_inode(&self, bytes: &[u8], inode: u64) -> Result<Option<Vec<u8>>> {
        self.with_by_inode(bytes, |r| r.fscrypt_context_by_inode(inode))
    }

    pub fn fs_uuid(&self, bytes: &[u8]) -> Result<[u8; 16]> {
        self.with_by_inode(bytes, |r| r.fs_uuid())
    }

    pub fn read_inode_data_units(&self, bytes: &[u8], inode: u64) -> Result<Vec<DataUnit>> {
        self.with_by_inode(bytes, |r| r.read_inode_data_units(inode))
    }

    // ── 写侧 ────────────────────────────────────────────────────────────────

    /// 以基线镜像 + overlay spec 构建新镜像（read-modify-rebuild）。
    /// spec 格式见 [`overlay_from_bytes`]。总大小取基线镜像长度。
    pub fn build_fs_image(&self, seed: &[u8], spec: &[u8]) -> Result<Vec<u8>> {
        let mut io = Self::image(seed);
        let img = FsImage::detect(&mut io)?;
        let overlay = overlay_from_bytes(spec)?;
        let total = io.size();
        let mut out = Vec::new();
        img.commit(&mut io, &overlay, total, &mut out)?;
        Ok(out)
    }

    /// 格式化一个全零镜像（占位：由 specific FsWriter 的 build 完成实际布局）。
    ///
    /// 真正的格式化需要写入 superblock 等结构，调用方应构造空 `Node` 树后
    /// 用 `build_fs_image` 走 writer。这里显式返回 Unsupported，绝不产出错误镜像。
    pub fn format_fs_image(&self, _kind: FsKind, _total_size: u64) -> Result<Vec<u8>> {
        Err(Error::kind(
            "format_fs_image 需经 writer 构造空节点树实现",
            ErrorKind::Unsupported,
        ))
    }

    // ── 镜像 / 容器层 ────────────────────────────────────────────────────────

    /// 展开 Android sparse 镜像为线性镜像。DONT_CARE 填零，FILL 按 4 字节 LE 模式重复。
    pub fn expand_sparse(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        let sp = sparse::SparseImage::parse(bytes).map_err(|e| Error::msg(e.to_string()))?;
        // 有 CRC chunk 时必须先校验：否则被截断/位翻转的 sparse 镜像会静默展开成错误数据。
        sp.verify_crc()
            .map_err(|e| Error::kind(format!("sparse CRC 校验失败: {e}"), ErrorKind::Crc))?;
        let total =
            usize::try_from(sp.expanded_size()).map_err(|_| Error::msg("sparse 大小溢出"))?;
        let mut out = vec![0u8; total];
        let mut pos = 0usize;
        for chunk in sp.chunks() {
            match chunk {
                sparse::SparseChunk::Raw(data) => {
                    if pos + data.len() > total {
                        return Err(Error::kind("sparse RAW chunk 越界", ErrorKind::Length));
                    }
                    out[pos..pos + data.len()].copy_from_slice(data);
                    pos += data.len();
                }
                sparse::SparseChunk::Fill { value, bytes } => {
                    let n = usize::try_from(bytes).map_err(|_| Error::msg("FILL 大小溢出"))?;
                    if pos + n > total {
                        return Err(Error::kind("sparse FILL chunk 越界", ErrorKind::Length));
                    }
                    let w = value.to_le_bytes();
                    for slot in out[pos..pos + n].chunks_mut(4) {
                        let k = slot.len().min(4);
                        slot.copy_from_slice(&w[..k]);
                    }
                    pos += n;
                }
                sparse::SparseChunk::DontCare(bytes) => {
                    let n = usize::try_from(bytes).map_err(|_| Error::msg("DONT_CARE 大小溢出"))?;
                    if pos + n > total {
                        return Err(Error::kind(
                            "sparse DONT_CARE chunk 越界",
                            ErrorKind::Length,
                        ));
                    }
                    pos += n; // out 已全零
                }
                sparse::SparseChunk::Crc(_) => {}
            }
        }
        Ok(out)
    }

    pub fn parse_gpt(&self, bytes: &[u8]) -> Result<Vec<gpt::GptEntry>> {
        Ok(gpt::parse(bytes)?.entries)
    }

    pub fn write_gpt(
        &self,
        entries: &[gpt::GptEntry],
        disk_sectors: u64,
        sector_size: u64,
    ) -> Result<Vec<u8>> {
        gpt::build(entries, disk_sectors, sector_size)
    }

    pub fn parse_vendor_boot(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        let mut io = Self::image(bytes);
        let h = vboot::open(&mut io)?;
        Ok(vendor_boot_to_json(&h))
    }

    pub fn parse_bootimg_header(&self, bytes: &[u8]) -> Result<bootimg::BootHeader> {
        let mut io = Self::image(bytes);
        bootimg::open(&mut io)
    }

    pub fn extract_ota_payload(
        &self,
        payload_bytes: &[u8],
        data: &[u8],
        partition: &str,
    ) -> Result<Vec<u8>> {
        let mut pio = Self::image(payload_bytes);
        let p = payload::Payload::parse(&mut pio)?;
        let mut dio = Self::image(data);
        p.extract(&mut dio, partition)
    }

    pub fn build_super_metadata(
        &self,
        spec: &superimg::LpMetadataSpec,
        total_size: u64,
    ) -> Result<Vec<u8>> {
        Ok(superimg::build_super(spec, total_size)?.0)
    }

    // ── 压缩 / 密码学辅助 ────────────────────────────────────────────────────

    /// 按稳定 codec token 压缩。支持 `lz4` / `gzip` / `deflate` / `xz` / `bzip2` / `zstd`。
    ///
    /// token 与 [`CompressionCodec`] 一致；未知 token 返回 `ErrorKind::Unsupported`。
    pub fn compress(&self, codec: &str, bytes: &[u8]) -> Result<Vec<u8>> {
        let c = CompressionCodec::from_token(codec).ok_or_else(|| {
            Error::kind(format!("未知压缩 codec: {codec}"), ErrorKind::Unsupported)
        })?;
        match c {
            CompressionCodec::Lz4Frame => Ok(compress::lz4_frame_compress(bytes)),
            CompressionCodec::Gzip => Ok(compress::gzip_compress(bytes)),
            CompressionCodec::Deflate => Ok(compress::deflate_compress(bytes)),
            CompressionCodec::Xz => compress::xz_compress(bytes),
            CompressionCodec::Bzip2 => compress::bzip2_compress(bytes),
            CompressionCodec::Zstd => compress::zstd_compress(bytes),
        }
    }

    /// 解压（自动按 magic 识别），bytes 边界。
    pub fn decompress(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        compress::decompress_auto(bytes)
    }

    /// 解析 fscrypt context 为 JSON bytes（只解析不解密）。
    pub fn parse_fscrypt_context(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        let c = fscrypt_policy::parse_context(bytes)?;
        let mut s = String::from("{");
        s.push_str(&format!("\"version\":{},", c.version));
        s.push_str(&format!("\"contents_mode\":{},", c.contents_mode));
        s.push_str(&format!("\"filenames_mode\":{},", c.filenames_mode));
        s.push_str(&format!("\"flags\":{},", c.flags));
        s.push_str(&format!(
            "\"master_key_identifier_hex\":{},",
            json_str(&hex(&c.master_key_identifier))
        ));
        s.push_str(&format!("\"nonce_hex\":{}", json_str(&hex(&c.nonce))));
        s.push('}');
        Ok(s.into_bytes())
    }

    /// PKCS#1 v1.5 / SHA-256 验签（X.509 DER 证书 → SPKI → modulus/exponent）。
    pub fn verify_signature(&self, data: &[u8], sig: &[u8], cert: &[u8]) -> Result<()> {
        let spki = rsa::extract_spki_from_cert(cert)?;
        let (modulus, exponent) = rsa::parse_rsa_public_key_der(&spki)?;
        rsa::verify_pkcs1_sha256(data, sig, &modulus, &exponent)
    }
}

/// 把稳定的覆盖规格字节解析为 `Overlay`。
///
/// 格式：UTF-8 文本，每行一个操作：
/// - `PUT <path> <hex>`：新增/替换文件内容（hex 编码）
/// - `DELETE <path>`：删除
/// - `MKDIR <path>`：创建目录
/// - 空行与 `#` 起始行忽略。
pub fn overlay_from_bytes(spec: &[u8]) -> Result<Overlay> {
    let text = std::str::from_utf8(spec)
        .map_err(|_| Error::kind("overlay spec 非 UTF-8", ErrorKind::Invalid))?;
    let mut ov = Overlay::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(3, ' ');
        let op = parts.next().unwrap_or("");
        let path = parts.next().ok_or_else(|| {
            Error::kind(
                format!("overlay spec 第 {} 行缺路径", i + 1),
                ErrorKind::Invalid,
            )
        })?;
        match op {
            "PUT" => {
                let hex_s = parts.next().ok_or_else(|| {
                    Error::kind(
                        format!("overlay spec 第 {} 行缺 hex", i + 1),
                        ErrorKind::Invalid,
                    )
                })?;
                let data = unhex(hex_s).ok_or_else(|| {
                    Error::kind(
                        format!("overlay spec 第 {} 行 hex 非法", i + 1),
                        ErrorKind::Invalid,
                    )
                })?;
                ov.put(path, data);
            }
            "DELETE" => {
                ov.delete(path);
            }
            "MKDIR" => {
                ov.mkdir(path);
            }
            other => {
                return Err(Error::kind(
                    format!("overlay spec 未知操作: {other}"),
                    ErrorKind::Invalid,
                ));
            }
        }
    }
    Ok(ov)
}

/// vendor_boot 头 → 紧凑 JSON bytes。
fn vendor_boot_to_json(h: &vboot::VendorBootHeader) -> Vec<u8> {
    let parts = |p: &vboot::Part| format!("{{\"offset\":{},\"size\":{}}}", p.offset, p.size);
    let mut s = String::from("{");
    s.push_str(&format!("\"version\":{},", h.version));
    s.push_str(&format!("\"page_size\":{},", h.page_size));
    s.push_str(&format!("\"header_size\":{},", h.header_size));
    s.push_str(&format!("\"name\":{},", json_str(&h.name)));
    s.push_str(&format!("\"cmdline\":{},", json_str(&h.cmdline)));
    s.push_str(&format!("\"dtb_addr\":{},", h.dtb_addr));
    s.push_str(&format!("\"vendor_ramdisk\":{},", parts(&h.vendor_ramdisk)));
    s.push_str(&format!("\"dtb\":{},", parts(&h.dtb)));
    s.push_str(&format!("\"table\":{},", parts(&h.table)));
    s.push_str(&format!("\"bootconfig\":{}", parts(&h.bootconfig)));
    s.push('}');
    s.into_bytes()
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn hex(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 0xF) as usize] as char);
    }
    s
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_are_stable_and_unique() {
        let caps = FsCollection::new().capabilities();
        assert!(caps.len() >= 25);
        let mut seen = std::collections::BTreeSet::new();
        for c in caps {
            assert!(seen.insert(*c), "duplicate token: {c}");
        }
    }

    #[test]
    fn detect_unknown_never_errors() {
        let c = FsCollection::new();
        assert_eq!(c.detect(&[]), FsKind::Unknown);
        assert_eq!(c.detect(&[0u8; 4096]), FsKind::Unknown);
        assert_eq!(FsKind::from_token("EXT4"), FsKind::Ext4);
        assert_eq!(FsKind::from_token("???"), FsKind::Unknown);
    }

    #[test]
    fn overlay_from_bytes_parses_all_ops() {
        let spec = b"# comment\nPUT /a/b.txt 68656c6c6f\nMKDIR /d\nDELETE /old\n";
        let ov = overlay_from_bytes(spec).unwrap();
        assert_eq!(ov.summary(), (1, 1, 1, 0));
        assert!(overlay_from_bytes(b"PUT /x zz").is_err());
        assert!(overlay_from_bytes(b"WHAT /x").is_err());
    }

    #[test]
    fn collection_entry_json_roundtrip_shape() {
        let e = CollectionEntry {
            name: "a\"b".into(),
            name_raw: vec![0xFF, 0xFE],
            path: "/a".into(),
            is_dir: false,
            is_symlink: false,
            size: 3,
            mode: 0o100644,
            inode: 42,
        };
        let j = String::from_utf8(e.to_json_bytes()).unwrap();
        assert!(j.contains("a\\\"b"), "escaped quote: {j}");
        assert!(j.contains("\"name_raw_hex\":\"fffe\""));
        assert!(j.contains("\"inode\":42"));
    }

    #[test]
    fn fscrypt_context_json_shape() {
        let c = FsCollection::new();
        let mut v = vec![2u8, 1, 4, 0];
        v.extend_from_slice(&[0u8; 4]);
        v.extend_from_slice(&[0x11u8; 16]);
        v.extend_from_slice(&[0x22u8; 16]);
        let j = String::from_utf8(c.parse_fscrypt_context(&v).unwrap()).unwrap();
        assert!(j.contains("\"version\":2"));
        assert!(j.contains("\"filenames_mode\":4"));
    }

    #[test]
    fn compress_codec_tokens_roundtrip() {
        for c in [
            CompressionCodec::Lz4Frame,
            CompressionCodec::Gzip,
            CompressionCodec::Deflate,
            CompressionCodec::Xz,
            CompressionCodec::Bzip2,
            CompressionCodec::Zstd,
        ] {
            assert_eq!(CompressionCodec::from_token(c.token()), Some(c));
        }
        assert_eq!(CompressionCodec::from_token("???"), None);
    }

    #[test]
    fn facade_compress_decompress_bzip2() {
        let c = FsCollection::new();
        let data = b"facade bzip2 roundtrip ".repeat(100);
        let z = c.compress("bzip2", &data).unwrap();
        assert_eq!(&z[0..3], b"BZh");
        assert_eq!(c.decompress(&z).unwrap(), data);
        assert!(c.compress("??", &data).is_err());
    }

    #[test]
    fn expand_sparse_detects_corrupted_payload() {
        // 回归：带 CRC chunk 的 sparse 镜像被篡改后必须拒绝，不能静默展开成错误数据。
        use crate::image::sparse::SparseImage;
        let raw = b"0123456789ABCDEF".repeat(64); // 1024 字节，非全零非均匀 → RAW chunk
        let mut sparse = Vec::new();
        SparseImage::write(&raw, 4096, &mut sparse).unwrap();

        let c = FsCollection::new();
        let expanded = c.expand_sparse(&sparse).unwrap();
        assert_eq!(&expanded[..raw.len()], &raw[..], "合法 sparse 应正确展开");

        // 篡改一个数据字节（sparse 头 28 字节 + chunk 头 12 字节之后是 RAW 数据）。
        let mut bad = sparse.clone();
        bad[40] ^= 0xFF;
        assert!(c.expand_sparse(&bad).is_err(), "CRC 不符必须被拒");
    }
}
