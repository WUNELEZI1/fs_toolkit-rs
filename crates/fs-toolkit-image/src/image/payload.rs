//! Android / ChromeOS OTA `payload.bin` parsing and partition extraction, with zero third-party dependencies.
//!
//! Authoritative format source: AOSP `system/update_engine/update_metadata.proto` (`CrAU`).
//! This module implements the "read" side:
//! - An in-house protobuf wire decoder (varint / fixed64 / length-delimited / fixed32).
//! - Parse the header (magic/version/manifest_size/signature_size) and DeltaArchiveManifest.
//! - Extract partition images from the blobs area per InstallOperation (REPLACE/REPLACE_XZ/REPLACE_BZ/ZERO).
//! - Optional SHA256 verification (reusing fs_toolkit_crypto::sha256).
//!
//! It does not depend on the google/protobuf runtime and does not keep the whole package in memory: the caller holds a `RandomRead`,
//! and only the manifest (typically < 1 MiB) and a single target partition reside in memory.
//!
//! Layout:
//! ```text
//! "CrAU" | file_format_version:u64BE | manifest_size:u64BE
//!        | [v>=2] metadata_signature_size:u32BE
//!        | manifest[manifest_size] (protobuf DeltaArchiveManifest)
//!        | metadata_signature_message[metadata_signature_size]
//!        | blobs[]  (operations[i].data_offset points here, relative to the whole payload file)
//! ```

use fs_toolkit_base::error::{Error, Result};
use fs_toolkit_base::io::RandomRead;
use fs_toolkit_crypto::sha256::digest as sha256;

const PAYLOAD_MAGIC: &[u8; 4] = b"CrAU";

// ---- protobuf wire decoder -------------------------------------------------

/// A protobuf field: field number, wire type, and raw value.
/// Fixed64/Fixed32 payload values are consumed by pb_parse; the production path does not read field values directly,
/// but full wire type support is retained (as required by the protobuf specification).
#[allow(dead_code)]
#[derive(Debug, Clone)]
enum Field {
    Varint(u64),
    Fixed64(u64),
    Len(Vec<u8>),
    Fixed32(u32),
}

#[derive(Debug, Clone)]
struct PbField {
    num: u32,
    val: Field,
}

/// A minimal protobuf parser: given a length-delimited message, return a list of fields.
/// Supports wire types 0/1/2/5; wire types 3/4 (group) raise an explicit error rather than being silently skipped.
fn pb_parse(buf: &[u8]) -> Result<Vec<PbField>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < buf.len() {
        let (key, n) = read_varint(buf, i)?;
        i = n;
        let num = (key >> 3) as u32;
        let wt = (key & 7) as u8;
        if num == 0 {
            return Err(Error::msg("invalid protobuf field number 0"));
        }
        let val = match wt {
            0 => {
                let (v, n2) = read_varint(buf, i)?;
                i = n2;
                Field::Varint(v)
            }
            1 => {
                if i + 8 > buf.len() {
                    return Err(Error::msg("truncated protobuf fixed64"));
                }
                let v = u64::from_le_bytes(buf[i..i + 8].try_into().unwrap());
                i += 8;
                Field::Fixed64(v)
            }
            2 => {
                let (len, n2) = read_varint(buf, i)?;
                i = n2;
                let len = usize::try_from(len)
                    .map_err(|_| Error::msg("protobuf length overflows usize"))?;
                if i + len > buf.len() {
                    return Err(Error::msg("truncated protobuf length-delimited field"));
                }
                let v = buf[i..i + len].to_vec();
                i += len;
                Field::Len(v)
            }
            5 => {
                if i + 4 > buf.len() {
                    return Err(Error::msg("truncated protobuf fixed32"));
                }
                let v = u32::from_le_bytes(buf[i..i + 4].try_into().unwrap());
                i += 4;
                Field::Fixed32(v)
            }
            _ => return Err(Error::msg(format!("unsupported protobuf wire type {wt}"))),
        };
        out.push(PbField { num, val });
    }
    Ok(out)
}

fn read_varint(buf: &[u8], mut i: usize) -> Result<(u64, usize)> {
    let mut v = 0u64;
    let mut shift = 0;
    while i < buf.len() && shift < 64 {
        let b = buf[i];
        i += 1;
        v |= ((b & 0x7F) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok((v, i));
        }
        shift += 7;
    }
    Err(Error::msg("unterminated protobuf varint"))
}

fn f_varint(f: &PbField) -> u64 {
    match f.val {
        Field::Varint(v) => v,
        _ => 0,
    }
}

fn f_bytes(f: &PbField) -> Vec<u8> {
    match &f.val {
        Field::Len(v) => v.clone(),
        _ => Vec::new(),
    }
}

fn field(fields: &[PbField], num: u32) -> Option<&PbField> {
    fields.iter().find(|f| f.num == num)
}

fn all_fields(fields: &[PbField], num: u32) -> impl Iterator<Item = &PbField> + '_ {
    fields.iter().filter(move |f| f.num == num)
}

// ---- manifest data structures ----------------------------------------------

/// Extent: start_block / num_blocks (block numbers; see Manifest::block_size for the block size).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub start_block: u64,
    pub num_blocks: u64,
}

impl Extent {
    fn parse(buf: &[u8]) -> Result<Self> {
        let f = pb_parse(buf)?;
        Ok(Self {
            start_block: field(&f, 1).map(f_varint).unwrap_or(0),
            num_blocks: field(&f, 2).map(f_varint).unwrap_or(0),
        })
    }
    fn byte_len(&self, bs: u64) -> u64 {
        self.num_blocks.saturating_mul(bs)
    }
    /// Sparse hole sentinel: start_block == u64::MAX.
    fn is_sparse(&self) -> bool {
        self.start_block == u64::MAX
    }
}

/// InstallOperation.Type（AOSP update_metadata.proto）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum OpType {
    Replace = 0,
    ReplaceBz = 1,
    Move = 2,
    Bsdiff = 3,
    SourceCopy = 4,
    SourceBsdiff = 5,
    Zero = 6,
    Discard = 7,
    ReplaceXz = 8,
    Puffdiff = 9,
    BrotliBsdiff = 10,
    Zucchini = 11,
    Lz4DiffBsdiff = 12,
    Lz4DiffPuffdiff = 13,
    Zstd = 14, // community/vendor extension REPLACE_ZSTD
    Unknown(u32),
}

impl OpType {
    fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::Replace,
            1 => Self::ReplaceBz,
            2 => Self::Move,
            3 => Self::Bsdiff,
            4 => Self::SourceCopy,
            5 => Self::SourceBsdiff,
            6 => Self::Zero,
            7 => Self::Discard,
            8 => Self::ReplaceXz,
            9 => Self::Puffdiff,
            10 => Self::BrotliBsdiff,
            11 => Self::Zucchini,
            12 => Self::Lz4DiffBsdiff,
            13 => Self::Lz4DiffPuffdiff,
            14 => Self::Zstd,
            n => Self::Unknown(n),
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Replace => "REPLACE",
            Self::ReplaceBz => "REPLACE_BZ",
            Self::Move => "MOVE",
            Self::Bsdiff => "BSDIFF",
            Self::SourceCopy => "SOURCE_COPY",
            Self::SourceBsdiff => "SOURCE_BSDIFF",
            Self::Zero => "ZERO",
            Self::Discard => "DISCARD",
            Self::ReplaceXz => "REPLACE_XZ",
            Self::Puffdiff => "PUFFDIFF",
            Self::BrotliBsdiff => "BROTLI_BSDIFF",
            Self::Zucchini => "ZUCCHINI",
            Self::Lz4DiffBsdiff => "LZ4DIFF_BSDIFF",
            Self::Lz4DiffPuffdiff => "LZ4DIFF_PUFFDIFF",
            Self::Zstd => "ZSTD",
            Self::Unknown(_) => "UNKNOWN",
        }
    }
}

/// An install operation: type, blob offset/length, source/destination extents, optional SHA256.
#[derive(Debug, Clone)]
pub struct InstallOp {
    pub ty: OpType,
    pub data_offset: u64,
    pub data_length: u64,
    /// Source block range for MOVE / SOURCE_COPY / *_BSDIFF.
    pub src_extents: Vec<Extent>,
    pub src_length: u64,
    pub dst_extents: Vec<Extent>,
    pub dst_length: u64,
    pub data_sha256: Vec<u8>,
    pub src_sha256: Vec<u8>,
}

impl InstallOp {
    fn parse(buf: &[u8]) -> Result<Self> {
        let f = pb_parse(buf)?;
        let ty = field(&f, 1).map(f_varint).unwrap_or(0) as u32;
        let mut dst_extents = Vec::new();
        for fb in all_fields(&f, 6) {
            if let Field::Len(b) = &fb.val {
                dst_extents.push(Extent::parse(b)?);
            }
        }
        let mut src_extents = Vec::new();
        for fb in all_fields(&f, 4) {
            if let Field::Len(b) = &fb.val {
                src_extents.push(Extent::parse(b)?);
            }
        }
        Ok(Self {
            ty: OpType::from_u32(ty),
            data_offset: field(&f, 2).map(f_varint).unwrap_or(0),
            data_length: field(&f, 3).map(f_varint).unwrap_or(0),
            src_extents,
            src_length: field(&f, 5).map(f_varint).unwrap_or(0),
            dst_extents,
            dst_length: field(&f, 7).map(f_varint).unwrap_or(0),
            data_sha256: field(&f, 8).map(f_bytes).unwrap_or_default(),
            src_sha256: field(&f, 9).map(f_bytes).unwrap_or_default(),
        })
    }
    fn dst_bytes(&self, bs: u64) -> u64 {
        if self.dst_length != 0 {
            self.dst_length
        } else {
            self.dst_extents.iter().map(|e| e.byte_len(bs)).sum()
        }
    }
}

/// A partition update description.
#[derive(Debug, Clone)]
pub struct PartitionUpdate {
    pub name: String,
    /// New partition size (in bytes), from new_partition_info.size.
    pub new_size: u64,
    pub operations: Vec<InstallOp>,
}

impl PartitionUpdate {
    fn parse(buf: &[u8]) -> Result<Self> {
        let f = pb_parse(buf)?;
        let name = field(&f, 1)
            .map(f_bytes)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        let new_size = match field(&f, 7) {
            Some(pf) => {
                let nf = pb_parse(&f_bytes(pf))?;
                // `new_partition_info` size moved across manifest revisions: older
                // manifests store it in sub-field 2, newer ones in sub-field 1.
                // In newer payloads sub-field 2 is a bytes signature (wire type 2),
                // so selecting purely by field number can read it as 0. Prefer the
                // first sub-field (1 or 2) that is actually encoded as a varint.
                [1u32, 2]
                    .iter()
                    .find_map(|&n| match field(&nf, n) {
                        Some(f) if matches!(f.val, Field::Varint(_)) => Some(f_varint(f)),
                        _ => None,
                    })
                    .unwrap_or(0)
            }
            None => 0,
        };
        let mut operations = Vec::new();
        for fb in all_fields(&f, 8) {
            if let Field::Len(b) = &fb.val {
                operations.push(InstallOp::parse(b)?);
            }
        }
        Ok(Self {
            name,
            new_size,
            operations,
        })
    }
}

/// The payload manifest (DeltaArchiveManifest).
#[derive(Debug, Clone)]
pub struct Manifest {
    pub block_size: u64,
    pub minor_version: u32,
    pub partitions: Vec<PartitionUpdate>,
    pub security_patch_level: String,
    pub partial_update: bool,
}

impl Manifest {
    fn parse(buf: &[u8]) -> Result<Self> {
        let f = pb_parse(buf)?;
        let block_size = field(&f, 3).map(f_varint).unwrap_or(4096);
        if block_size == 0 {
            return Err(Error::msg("invalid payload manifest block_size=0"));
        }
        let minor_version = field(&f, 12).map(f_varint).unwrap_or(0) as u32;
        let partial_update = field(&f, 16).map(f_varint).unwrap_or(0) != 0;
        let security_patch_level = field(&f, 18)
            .map(f_bytes)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        let mut partitions = Vec::new();
        for fb in all_fields(&f, 13) {
            if let Field::Len(b) = &fb.val {
                partitions.push(PartitionUpdate::parse(b)?);
            }
        }
        Ok(Self {
            block_size,
            minor_version,
            partitions,
            security_patch_level,
            partial_update,
        })
    }
}

// ---- payload container -----------------------------------------------------

/// A parsed payload handle: holds the manifest and the start of blobs; individual partitions are read from IO on demand.
#[derive(Debug, Clone)]
pub struct Payload {
    pub version: u64,
    pub manifest: Manifest,
    /// Length of the metadata signature between the manifest and the blobs.
    pub metadata_signature_size: u32,
    /// Start offset of the blobs area (== data_offset base 0).
    pub blobs_start: u64,
}

/// Read the raw bytes of `payload.bin` from a ZIP archive (OTA `.zip`).
///
/// Real-device OTAs usually put payload.bin into the zip uncompressed (to allow in-place seeking);
/// here it is uniformly decompressed and read out. The resulting bytes can be passed directly to [`Payload::parse`] + [`MemImage`](fs_toolkit_base::io::MemImage).
/// Verification is done by the SHA256 inside the payload, so ZIP CRC32 is not enforced here.
pub fn payload_from_zip(io: &mut dyn RandomRead) -> Result<Vec<u8>> {
    let z = fs_toolkit_archive::archive::zip::ZipArchive::open(io)?;
    let name = z
        .find("payload.bin")
        .or_else(|| z.find("PAYLOAD.BIN"))
        .map(|e| e.name.clone())
        .ok_or_else(|| Error::msg("no payload.bin entry in OTA zip"))?;
    z.read(io, &name, false)
}

impl Payload {
    /// Parse the payload header + manifest from the head of a RandomRead.
    pub fn parse(io: &mut dyn RandomRead) -> Result<Self> {
        let head = io.read_at(0, 32)?;
        if head.len() < 20 || &head[0..4] != PAYLOAD_MAGIC {
            return Err(Error::msg("wrong payload magic (not CrAU)"));
        }
        let version = u64::from_be_bytes(head[4..12].try_into().unwrap());
        let manifest_size = u64::from_be_bytes(head[12..20].try_into().unwrap());
        let mut cur = 20u64;
        let metadata_signature_size = if version >= 2 {
            if head.len() < 24 {
                return Err(Error::msg("payload v2 header is smaller than 24 bytes"));
            }
            let s = u32::from_be_bytes(head[20..24].try_into().unwrap());
            cur += 4;
            s
        } else {
            0
        };
        let manifest_size_usize = usize::try_from(manifest_size)
            .map_err(|_| Error::msg("manifest_size overflows usize"))?;
        let mbuf = io.read_at(cur, manifest_size)?;
        if mbuf.len() != manifest_size_usize {
            return Err(Error::msg("short read of payload manifest"));
        }
        let manifest = Manifest::parse(&mbuf)?;
        let blobs_start = cur + manifest_size + metadata_signature_size as u64;
        Ok(Self {
            version,
            manifest,
            metadata_signature_size,
            blobs_start,
        })
    }

    /// Extract image bytes by partition name. Only the REPLACE family + ZERO of full payloads are supported.
    /// Incremental operations (MOVE/BSDIFF, etc.) raise an explicit error rather than silently producing a bad image.
    pub fn extract(&self, io: &mut dyn RandomRead, name: &str) -> Result<Vec<u8>> {
        let pu = self
            .manifest
            .partitions
            .iter()
            .find(|p| p.name == name)
            .ok_or_else(|| Error::msg(format!("no partition {name} in payload")))?;
        let bs = self.manifest.block_size;
        let mut out = vec![
            0u8;
            usize::try_from(pu.new_size)
                .map_err(|_| Error::msg("partition size overflow"))?
        ];
        for op in &pu.operations {
            let dst_len = usize::try_from(op.dst_bytes(bs))
                .map_err(|_| Error::msg("op destination length overflows usize"))?;
            let chunk = match op.ty {
                OpType::Replace | OpType::ReplaceXz | OpType::ReplaceBz | OpType::Zstd => {
                    let dl = usize::try_from(op.data_length)
                        .map_err(|_| Error::msg("op data_length overflows usize"))?;
                    let blob = io.read_at(self.blobs_start + op.data_offset, dl as u64)?;
                    if blob.len() != dl {
                        return Err(Error::msg(format!(
                            "short read of blob for partition {name}"
                        )));
                    }
                    // SHA256 verification (if provided by the manifest).
                    if !op.data_sha256.is_empty() {
                        let got = sha256(&blob);
                        if got.as_slice() != op.data_sha256.as_slice() {
                            return Err(Error::msg(format!(
                                "partition {name} op SHA256 check failed (offset={})",
                                op.data_offset
                            )));
                        }
                    }
                    match op.ty {
                        OpType::Replace => blob,
                        OpType::ReplaceXz => fs_toolkit_archive::compress::xz::decompress(&blob)?,
                        OpType::ReplaceBz => {
                            fs_toolkit_archive::compress::bzip2::decompress(&blob)?
                        }
                        OpType::Zstd => fs_toolkit_archive::compress::zstd::decompress(&blob)?,
                        _ => unreachable!(),
                    }
                }
                OpType::Zero => vec![0u8; dst_len],
                OpType::Discard => vec![0u8; dst_len],
                other => {
                    return Err(Error::msg(format!(
                        "partition {name} contains unsupported incremental operation {} (requires an old partition; not a full payload)",
                        other.name()
                    )));
                }
            };
            // Write according to dst_extents (sparse holes are skipped, leaving zeros).
            // The number of bytes covered by each extent is limited by the actual chunk length: the last chunk of REPLACE
            // is often less than a full block (data_length is not necessarily aligned to block_size), while ZERO/DISCARD fill it.
            let mut pos = 0usize;
            for e in &op.dst_extents {
                if pos >= chunk.len() {
                    break;
                }
                let span = usize::try_from(e.byte_len(bs)).unwrap_or(usize::MAX);
                // The number of bytes actually consumed from the chunk (the last chunk may be partial).
                let take = span.min(chunk.len() - pos);
                if !e.is_sparse() {
                    let start = usize::try_from(e.start_block.saturating_mul(bs))
                        .map_err(|_| Error::msg("extent destination offset overflows usize"))?;
                    // new_size may be smaller than the end of the last aligned block; truncate to the actual length of out.
                    let n = take.min(out.len().saturating_sub(start));
                    if n > 0 {
                        out[start..start + n].copy_from_slice(&chunk[pos..pos + n]);
                    }
                }
                pos += take;
            }
        }
        Ok(out)
    }

    /// Apply an incremental payload: starting from the old partition image `old`, execute operations in order and return the new partition image.
    ///
    /// Supports the REPLACE family / ZERO / DISCARD / MOVE / SOURCE_COPY / BSDIFF / SOURCE_BSDIFF / PUFFDIFF.
    /// BROTLI_BSDIFF, ZUCCHINI, and LZ4DIFF_* require other patch algorithms and raise an explicit error.
    pub fn extract_incremental(
        &self,
        io: &mut dyn RandomRead,
        name: &str,
        old: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let pu = self
            .manifest
            .partitions
            .iter()
            .find(|p| p.name == name)
            .ok_or_else(|| Error::msg(format!("no partition {name} in payload")))?;
        let bs = self.manifest.block_size;
        let new_size = usize::try_from(pu.new_size)
            .map_err(|_| Error::msg("partition size overflows usize"))?;
        let mut target = match old {
            Some(d) => {
                let mut v = d.to_vec();
                v.resize(new_size, 0);
                v
            }
            None => vec![0u8; new_size],
        };

        for op in &pu.operations {
            match op.ty {
                OpType::Replace | OpType::ReplaceXz | OpType::ReplaceBz | OpType::Zstd => {
                    let dl = usize::try_from(op.data_length)
                        .map_err(|_| Error::msg("op data_length overflows usize"))?;
                    let blob = io.read_at(self.blobs_start + op.data_offset, dl as u64)?;
                    if blob.len() != dl {
                        return Err(Error::msg(format!(
                            "short read of blob for partition {name}"
                        )));
                    }
                    if !op.data_sha256.is_empty()
                        && sha256(&blob).as_slice() != op.data_sha256.as_slice()
                    {
                        return Err(Error::msg(format!(
                            "partition {name} op SHA256 check failed (offset={})",
                            op.data_offset
                        )));
                    }
                    let chunk = match op.ty {
                        OpType::Replace => blob,
                        OpType::ReplaceXz => fs_toolkit_archive::compress::xz::decompress(&blob)?,
                        OpType::ReplaceBz => {
                            fs_toolkit_archive::compress::bzip2::decompress(&blob)?
                        }
                        OpType::Zstd => fs_toolkit_archive::compress::zstd::decompress(&blob)?,
                        _ => unreachable!(),
                    };
                    write_extents(&mut target, &op.dst_extents, &chunk, bs)?;
                }
                OpType::Zero | OpType::Discard => {
                    let zeros = vec![
                        0u8;
                        usize::try_from(op.dst_bytes(bs)).map_err(|_| Error::msg(
                            "op destination length overflows usize"
                        ))?
                    ];
                    write_extents(&mut target, &op.dst_extents, &zeros, bs)?;
                }
                OpType::Move => {
                    let src = read_extents(&target, &op.src_extents, bs)?;
                    if !op.src_sha256.is_empty()
                        && sha256(&src).as_slice() != op.src_sha256.as_slice()
                    {
                        return Err(Error::msg(format!(
                            "partition {name} MOVE source SHA256 check failed"
                        )));
                    }
                    write_extents(&mut target, &op.dst_extents, &src, bs)?;
                }
                OpType::SourceCopy => {
                    let old = old.ok_or_else(|| {
                        Error::msg(format!(
                            "partition {name} contains SOURCE_COPY, which requires an old partition image (--old)"
                        ))
                    })?;
                    let src = read_extents(old, &op.src_extents, bs)?;
                    if !op.src_sha256.is_empty()
                        && sha256(&src).as_slice() != op.src_sha256.as_slice()
                    {
                        return Err(Error::msg(format!(
                            "partition {name} SOURCE_COPY source SHA256 check failed"
                        )));
                    }
                    write_extents(&mut target, &op.dst_extents, &src, bs)?;
                }
                OpType::Bsdiff
                | OpType::SourceBsdiff
                | OpType::Puffdiff
                | OpType::BrotliBsdiff
                | OpType::Zucchini
                | OpType::Lz4DiffBsdiff
                | OpType::Lz4DiffPuffdiff => {
                    let dl = usize::try_from(op.data_length)
                        .map_err(|_| Error::msg("op data_length overflows usize"))?;
                    let blob = io.read_at(self.blobs_start + op.data_offset, dl as u64)?;
                    if blob.len() != dl {
                        return Err(Error::msg(format!(
                            "short read of patch blob for partition {name}"
                        )));
                    }
                    if !op.data_sha256.is_empty()
                        && sha256(&blob).as_slice() != op.data_sha256.as_slice()
                    {
                        return Err(Error::msg(format!(
                            "partition {name} op SHA256 check failed (offset={})",
                            op.data_offset
                        )));
                    }
                    // BSDIFF: source comes from src_extents of the current target (intra-partition incremental).
                    // SOURCE_BSDIFF: source comes from src_extents of the old partition image (cross-partition incremental).
                    let src = matches!(op.ty, OpType::Bsdiff | OpType::Puffdiff)
                        .then(|| read_extents(&target, &op.src_extents, bs))
                        .unwrap_or_else(|| {
                            let old = old.ok_or_else(|| {
                                Error::msg(format!(
                                    "partition {name} contains {}, which requires an old partition image (--old)",
                                    op.ty.name()
                                ))
                            })?;
                            read_extents(old, &op.src_extents, bs)
                        })?;
                    if !op.src_sha256.is_empty()
                        && sha256(&src).as_slice() != op.src_sha256.as_slice()
                    {
                        return Err(Error::msg(format!(
                            "partition {name} {} source SHA256 check failed",
                            op.ty.name()
                        )));
                    }
                    let patched = match op.ty {
                        OpType::Puffdiff => puffdiff_apply(&src, &blob)?,
                        OpType::BrotliBsdiff => bsdf2_apply(&src, &blob)?,
                        OpType::Zucchini => {
                            let raw = fs_toolkit_archive::compress::brotli::decompress(&blob)?;
                            crate::image::zucchini::apply(&src, &raw)?
                        }
                        OpType::Lz4DiffBsdiff | OpType::Lz4DiffPuffdiff => {
                            crate::image::lz4diff::apply(&src, &blob)?
                        }
                        _ => bsdiff_apply(&src, &blob)?,
                    };
                    write_extents(&mut target, &op.dst_extents, &patched, bs)?;
                }
                other => {
                    return Err(Error::msg(format!(
                        "partition {name} contains unsupported patch operation {}",
                        other.name()
                    )));
                }
            }
        }
        Ok(target)
    }

    /// Stream-extract a partition image to `out` (full payloads only).
    ///
    /// Unlike [`Payload::extract`] (which allocates the entire partition in memory), this writes
    /// the partition image sequentially:
    /// - `REPLACE` ops stream directly from the payload blob in 64 KiB chunks (SHA256 verified
    ///   incrementally if the manifest carries `data_sha256`);
    /// - `REPLACE_XZ` / `REPLACE_BZ` / `REPLACE_ZSTD` decode one operation blob at a time (bounded
    ///   by the per-operation chunk size) and stream it to `out`;
    /// - `ZERO` / `DISCARD` emit zeros from a fixed 64 KiB block;
    /// - sparse holes between destination extents become zeros.
    ///
    /// Operations that require an old partition image (MOVE / SOURCE_COPY / BSDIFF / ZUCCHINI /
    /// LZ4DIFF / ...) are rejected explicitly. The destination extents must be monotonic
    /// non-overlapping (true for full OTA payloads); otherwise an explicit error is returned.
    ///
    /// Returns the total number of partition bytes written (`new_size`).
    pub fn extract_to(
        &self,
        io: &mut dyn RandomRead,
        name: &str,
        out: &mut dyn std::io::Write,
    ) -> Result<u64> {
        use fs_toolkit_crypto::sha256::Sha256;
        static ZEROS: [u8; 64 * 1024] = [0u8; 64 * 1024];
        struct BlobStream<'a> {
            io: &'a mut dyn RandomRead,
            base: u64,
            len: u64,
            consumed: u64,
            hasher: Sha256,
            sha_expected: &'a [u8],
        }
        impl<'a> BlobStream<'a> {
            fn read_chunk(&mut self, max: usize) -> Result<Vec<u8>> {
                let rem = self.len - self.consumed;
                if rem == 0 {
                    return Ok(Vec::new());
                }
                let n = (max as u64).min(rem) as usize;
                let b = self.io.read_at(self.base + self.consumed, n as u64)?;
                if b.len() != n {
                    return Err(Error::msg("short read of payload blob"));
                }
                self.hasher.update(&b);
                self.consumed += n as u64;
                Ok(b)
            }
            fn finish(&mut self) -> Result<()> {
                while self.consumed < self.len {
                    let _ = self.read_chunk(64 * 1024)?;
                }
                if !self.sha_expected.is_empty() {
                    let got = std::mem::replace(&mut self.hasher, Sha256::new()).finalize();
                    if got.as_slice() != self.sha_expected {
                        return Err(Error::msg("payload op SHA256 check failed"));
                    }
                }
                Ok(())
            }
        }

        fn write_zeros(out: &mut dyn std::io::Write, mut count: u64) -> Result<()> {
            while count > 0 {
                let n = count.min(ZEROS.len() as u64) as usize;
                out.write_all(&ZEROS[..n])
                    .map_err(|e| Error::msg(format!("payload: write failed: {e}")))?;
                count -= n as u64;
            }
            Ok(())
        }

        fn write_slice_at(
            out: &mut dyn std::io::Write,
            cursor: &mut u64,
            new_size: u64,
            start: u64,
            bytes: &[u8],
        ) -> Result<()> {
            if start < *cursor {
                return Err(Error::msg(
                    "payload: extract_to requires monotonically ascending destination extents (use extract() for non-sequential layouts)",
                ));
            }
            if start > *cursor {
                write_zeros(out, start - *cursor)?;
                *cursor = start;
            }
            let n = (bytes.len() as u64).min(new_size.saturating_sub(start)) as usize;
            if n > 0 {
                out.write_all(&bytes[..n])
                    .map_err(|e| Error::msg(format!("payload: write failed: {e}")))?;
                *cursor += n as u64;
            }
            Ok(())
        }

        let pu = self
            .manifest
            .partitions
            .iter()
            .find(|p| p.name == name)
            .ok_or_else(|| Error::msg(format!("no partition {name} in payload")))?;
        let bs = self.manifest.block_size;
        let new_size = pu.new_size;
        let mut cursor: u64 = 0;

        for op in &pu.operations {
            match op.ty {
                OpType::Replace => {
                    let mut stream = BlobStream {
                        io,
                        base: self.blobs_start + op.data_offset,
                        len: op.data_length,
                        consumed: 0,
                        hasher: Sha256::new(),
                        sha_expected: &op.data_sha256,
                    };
                    for e in &op.dst_extents {
                        if stream.consumed >= op.data_length {
                            break;
                        }
                        let span = e.byte_len(bs);
                        let remaining = op.data_length - stream.consumed;
                        let take = span.min(remaining);
                        if e.is_sparse() {
                            // Consume target bytes without emitting them (holes stay zero).
                            let mut left = take;
                            while left > 0 {
                                let n = left.min(64 * 1024) as usize;
                                let _ = stream.read_chunk(n)?;
                                left -= n as u64;
                            }
                            continue;
                        }
                        let start = e.start_block.saturating_mul(bs);
                        let emit = take.min(new_size.saturating_sub(start));
                        // Stream the emitted part, discard any excess beyond new_size.
                        let mut left_emit = emit;
                        let mut left_discard = take - emit;
                        let mut first = true;
                        while left_emit > 0 {
                            let n = left_emit.min(64 * 1024) as usize;
                            let buf = stream.read_chunk(n)?;
                            if first {
                                write_slice_at(out, &mut cursor, new_size, start, &buf)?;
                                first = false;
                            } else {
                                // Subsequent chunks continue at cursor sequentially.
                                out.write_all(&buf[..buf.len().min(left_emit as usize)])
                                    .map_err(|e| {
                                        Error::msg(format!("payload: write failed: {e}"))
                                    })?;
                                cursor += buf.len().min(left_emit as usize) as u64;
                            }
                            left_emit -= buf.len() as u64;
                        }
                        while left_discard > 0 {
                            let n = left_discard.min(64 * 1024) as usize;
                            let _ = stream.read_chunk(n)?;
                            left_discard -= n as u64;
                        }
                    }
                    stream.finish()?;
                }
                OpType::ReplaceXz | OpType::ReplaceBz | OpType::Zstd => {
                    let dl = usize::try_from(op.data_length)
                        .map_err(|_| Error::msg("op data_length overflows usize"))?;
                    let blob = io.read_at(self.blobs_start + op.data_offset, op.data_length)?;
                    if blob.len() != dl {
                        return Err(Error::msg(format!(
                            "short read of blob for partition {name}"
                        )));
                    }
                    if !op.data_sha256.is_empty()
                        && sha256(&blob).as_slice() != op.data_sha256.as_slice()
                    {
                        return Err(Error::msg(format!(
                            "partition {name} op SHA256 check failed (offset={})",
                            op.data_offset
                        )));
                    }
                    let chunk = match op.ty {
                        OpType::ReplaceXz => fs_toolkit_archive::compress::xz::decompress(&blob)?,
                        OpType::ReplaceBz => {
                            fs_toolkit_archive::compress::bzip2::decompress(&blob)?
                        }
                        OpType::Zstd => fs_toolkit_archive::compress::zstd::decompress(&blob)?,
                        _ => unreachable!(),
                    };
                    let mut pos = 0usize;
                    for e in &op.dst_extents {
                        if pos >= chunk.len() {
                            break;
                        }
                        let span = e.byte_len(bs) as usize;
                        let take = span.min(chunk.len() - pos);
                        if !e.is_sparse() {
                            let start = e.start_block.saturating_mul(bs);
                            write_slice_at(
                                out,
                                &mut cursor,
                                new_size,
                                start,
                                &chunk[pos..pos + take],
                            )?;
                        }
                        pos += take;
                    }
                }
                OpType::Zero | OpType::Discard => {
                    for e in &op.dst_extents {
                        if e.is_sparse() {
                            continue;
                        }
                        let start = e.start_block.saturating_mul(bs);
                        let span = e.byte_len(bs);
                        let emit = span.min(new_size.saturating_sub(start));
                        if start < cursor {
                            return Err(Error::msg(
                                "payload: extract_to requires monotonically ascending destination extents",
                            ));
                        }
                        if start > cursor {
                            write_zeros(out, start - cursor)?;
                            cursor = start;
                        }
                        write_zeros(out, emit)?;
                        cursor += emit;
                    }
                }
                other => {
                    return Err(Error::msg(format!(
                        "partition {name} contains incremental operation {}; extract_to only supports full payloads (use extract_incremental / extract_incremental_to with an old image)",
                        other.name()
                    )));
                }
            }
        }
        if cursor < new_size {
            write_zeros(out, new_size - cursor)?;
            cursor = new_size;
        }
        Ok(cursor)
    }

    /// Incremental extraction that writes the final image to `out` in chunks.
    ///
    /// Incremental patch algorithms operate on the source partition in memory; this wrapper
    /// avoids holding a second copy of the result when callers only need to stream it onward.
    pub fn extract_incremental_to(
        &self,
        io: &mut dyn RandomRead,
        name: &str,
        old: Option<&[u8]>,
        out: &mut dyn std::io::Write,
    ) -> Result<u64> {
        let target = self.extract_incremental(io, name, old)?;
        for part in target.chunks(64 * 1024) {
            out.write_all(part)
                .map_err(|e| Error::msg(format!("payload: write failed: {e}")))?;
        }
        Ok(target.len() as u64)
    }

    /// List partition names.
    pub fn partition_names(&self) -> Vec<&str> {
        self.manifest
            .partitions
            .iter()
            .map(|p| p.name.as_str())
            .collect()
    }
}

/// Concatenate source data from `data` according to a list of extents (sparse holes produce zeros).
fn read_extents(data: &[u8], extents: &[Extent], bs: u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for e in extents {
        let span = usize::try_from(e.byte_len(bs))
            .map_err(|_| Error::msg("extent length overflows usize"))?;
        if e.is_sparse() {
            out.resize(out.len() + span, 0);
            continue;
        }
        let start = usize::try_from(e.start_block.saturating_mul(bs))
            .map_err(|_| Error::msg("extent source offset overflows usize"))?;
        let end = start
            .checked_add(span)
            .ok_or_else(|| Error::msg("extent source range overflow"))?;
        if end > data.len() {
            return Err(Error::msg(format!(
                "extent out of bounds: start={start} len={span} data={}",
                data.len()
            )));
        }
        out.extend_from_slice(&data[start..end]);
    }
    Ok(out)
}

/// Write `data` into `target` according to a list of extents (sparse holes are skipped; out-of-bounds writes are truncated to the target length).
fn write_extents(target: &mut [u8], extents: &[Extent], data: &[u8], bs: u64) -> Result<()> {
    let mut pos = 0usize;
    for e in extents {
        if pos >= data.len() {
            break;
        }
        let span = usize::try_from(e.byte_len(bs)).unwrap_or(usize::MAX);
        let take = span.min(data.len() - pos);
        if !e.is_sparse() {
            let start = usize::try_from(e.start_block.saturating_mul(bs))
                .map_err(|_| Error::msg("extent destination offset overflows usize"))?;
            let n = take.min(target.len().saturating_sub(start));
            if n > 0 {
                target[start..start + n].copy_from_slice(&data[pos..pos + n]);
            }
        }
        pos += take;
    }
    Ok(())
}

// ---- BSDIFF40 patch application (AOSP update_engine apply_patch) ----------

/// Parse a bsdiff offtin: a fixed 8-byte little-endian signed integer.
/// Authoritative implementation (bsdiff 4.3 / AOSP external/bsdiff bspatch.c):
/// `y = buf[7]&0x7F; for i in 6..=0 { y = y*256 + buf[i] }; if buf[7]&0x80 { y = -y }`
/// When expanded, `y = buf[7]<<56 | ... | buf[0]`, with the sign bit in the highest bit of buf[7].
fn bsdiff_offtin(buf: &[u8], pos: &mut usize) -> Result<i64> {
    let bytes: [u8; 8] = buf
        .get(*pos..*pos + 8)
        .ok_or_else(|| Error::msg("BSDIFF: ctrl offtin out of bounds"))?
        .try_into()
        .map_err(|_| Error::msg("BSDIFF: ctrl offtin out of bounds"))?;
    *pos += 8;
    let negative = bytes[7] & 0x80 != 0;
    let mut mag = bytes;
    mag[7] &= 0x7F;
    let value = u64::from_le_bytes(mag) as i64;
    Ok(if negative { -value } else { value })
}

/// Rebuild the new image from decompressed BSDIFF control/diff/extra blocks.
fn bsdiff_reconstruct(
    old: &[u8],
    ctrl: &[u8],
    diff: &[u8],
    extra: &[u8],
    new_size: usize,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(new_size.min(1 << 26));
    let mut cp = 0usize;
    let mut dp = 0usize;
    let mut ep = 0usize;
    let mut old_pos: i64 = 0;
    while cp < ctrl.len() {
        let diff_len = bsdiff_offtin(ctrl, &mut cp)?;
        let extra_len = bsdiff_offtin(ctrl, &mut cp)?;
        let seek_adj = bsdiff_offtin(ctrl, &mut cp)?;
        if diff_len < 0 || extra_len < 0 {
            return Err(Error::msg("BSDIFF: negative control length"));
        }
        let dl = diff_len as usize;
        let el = extra_len as usize;
        if dp + dl > diff.len() || ep + el > extra.len() {
            return Err(Error::msg("BSDIFF: diff/extra block out of bounds"));
        }
        if old_pos < 0 {
            return Err(Error::msg("BSDIFF: negative source offset"));
        }
        let op =
            usize::try_from(old_pos).map_err(|_| Error::msg("BSDIFF: source offset overflow"))?;
        let oe = op
            .checked_add(dl)
            .ok_or_else(|| Error::msg("BSDIFF: source range overflow"))?;
        if oe > old.len() {
            return Err(Error::msg("BSDIFF: source range out of bounds"));
        }
        for i in 0..dl {
            out.push(old[op + i].wrapping_add(diff[dp + i]));
        }
        dp += dl;
        out.extend_from_slice(&extra[ep..ep + el]);
        ep += el;
        old_pos += dl as i64 + seek_adj;
    }
    if out.len() != new_size {
        return Err(Error::msg(format!(
            "BSDIFF: reconstructed size mismatch {} != {new_size}",
            out.len()
        )));
    }
    Ok(out)
}

/// Parse the 24-byte BSDIFF length header (three offtin little-endian values).
fn bsdiff_header(patch: &[u8]) -> Result<(usize, usize, usize)> {
    let mut pos = 8usize;
    let ctrl_size = bsdiff_offtin(patch, &mut pos)?;
    let diff_size = bsdiff_offtin(patch, &mut pos)?;
    let new_size = bsdiff_offtin(patch, &mut pos)?;
    if ctrl_size < 0 || diff_size < 0 || new_size < 0 {
        return Err(Error::msg("BSDIFF: negative header length"));
    }
    let total = (ctrl_size as usize)
        .checked_add(diff_size as usize)
        .and_then(|v| v.checked_add(32))
        .ok_or_else(|| Error::msg("BSDIFF: block length overflow"))?;
    if total > patch.len() {
        return Err(Error::msg("BSDIFF: block length out of bounds"));
    }
    Ok((ctrl_size as usize, diff_size as usize, new_size as usize))
}

/// Apply a BSDIFF40 / PUFFDIFF structured patch: decompress the ctrl/diff/extra
/// blocks with `decomp`, then rebuild the new data from the control words.
fn bsdiff_format_apply(
    old: &[u8],
    patch: &[u8],
    decomp: fn(&[u8]) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    if patch.len() < 32 || &patch[..8] != b"BSDIFF40" {
        return Err(Error::msg("BSDIFF: invalid magic/header length"));
    }
    let (ctrl_size, diff_size, new_size) = bsdiff_header(patch)?;
    let mut p = 32usize;
    let ctrl = decomp(&patch[p..p + ctrl_size])?;
    p += ctrl_size;
    let diff = decomp(&patch[p..p + diff_size])?;
    p += diff_size;
    let extra = decomp(&patch[p..])?;
    bsdiff_reconstruct(old, &ctrl, &diff, &extra, new_size)
}

/// Apply AOSP BSDF2 (BROTLI_BSDIFF) patch: magic "BSDF2" + 3 compressor-type bytes
/// (0=none, 1=bzip2, 2=brotli) + BSDIFF length header + per-stream compressed blocks.
fn bsdf2_apply(old: &[u8], patch: &[u8]) -> Result<Vec<u8>> {
    if patch.len() < 32 || &patch[..5] != b"BSDF2" {
        return Err(Error::msg("BSDF2: invalid magic/header length"));
    }
    let types = [patch[5], patch[6], patch[7]];
    let decomp = |kind: u8, data: &[u8]| -> Result<Vec<u8>> {
        match kind {
            0 => Ok(data.to_vec()),
            1 => fs_toolkit_archive::compress::bzip2::decompress(data),
            2 => fs_toolkit_archive::compress::brotli::decompress(data),
            n => Err(Error::msg(format!(
                "BSDF2: unsupported compressor type {n}"
            ))),
        }
    };
    let (ctrl_size, diff_size, new_size) = bsdiff_header(patch)?;
    let mut p = 32usize;
    let ctrl = decomp(types[0], &patch[p..p + ctrl_size])?;
    p += ctrl_size;
    let diff = decomp(types[1], &patch[p..p + diff_size])?;
    p += diff_size;
    let extra = decomp(types[2], &patch[p..])?;
    bsdiff_reconstruct(old, &ctrl, &diff, &extra, new_size)
}

/// Apply a BSDIFF40 patch (ctrl/diff/extra compressed with bzip2).
fn bsdiff_apply(old: &[u8], patch: &[u8]) -> Result<Vec<u8>> {
    bsdiff_format_apply(old, patch, fs_toolkit_archive::compress::bzip2::decompress)
}

/// Apply a PUFFDIFF patch: BSDIFF40 structure, but with ctrl/diff/extra compressed using raw DEFLATE.
pub(crate) fn puffdiff_apply(old: &[u8], patch: &[u8]) -> Result<Vec<u8>> {
    bsdiff_format_apply(old, patch, fs_toolkit_archive::compress::deflate::inflate)
}

/// Apply a BSDIFF40 (bzip2) or BSDF2 (per-stream bzip2/brotli/none) patch by magic.
pub(crate) fn apply_bsdiff_auto(old: &[u8], patch: &[u8]) -> Result<Vec<u8>> {
    if patch.len() >= 5 && &patch[..5] == b"BSDF2" {
        bsdf2_apply(old, patch)
    } else {
        bsdiff_apply(old, patch)
    }
}

// ---- unit tests ------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn varint(mut v: u64) -> Vec<u8> {
        let mut o = Vec::new();
        loop {
            let mut b = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            o.push(b);
            if v == 0 {
                break;
            }
        }
        o
    }
    fn tag(num: u32, wt: u8) -> Vec<u8> {
        varint(((num << 3) | wt as u32) as u64)
    }
    fn ld(num: u32, data: &[u8]) -> Vec<u8> {
        let mut o = tag(num, 2);
        o.extend(varint(data.len() as u64));
        o.extend_from_slice(data);
        o
    }
    fn vi(num: u32, v: u64) -> Vec<u8> {
        let mut o = tag(num, 0);
        o.extend(varint(v));
        o
    }

    #[test]
    fn pb_varint_roundtrip() {
        for v in [0u64, 1, 127, 128, 300, u32::MAX as u64, u64::MAX] {
            let mut b = varint(v);
            b.push(0); // terminator guard
            let (got, _) = read_varint(&b, 0).unwrap();
            assert_eq!(got, v);
        }
    }

    #[test]
    fn pb_parse_all_wire_types() {
        let mut b = Vec::new();
        b.extend(vi(1, 150));
        b.extend(tag(2, 1));
        b.extend_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        b.extend(ld(3, b"abc"));
        b.extend(tag(4, 5));
        b.extend_from_slice(&0xAABB_CCDDu32.to_le_bytes());
        let f = pb_parse(&b).unwrap();
        assert_eq!(f.len(), 4);
        assert_eq!(f_varint(&f[0]), 150);
        assert!(matches!(f[1].val, Field::Fixed64(0x1122_3344_5566_7788)));
        assert_eq!(f_bytes(&f[2]), b"abc");
        assert!(matches!(f[3].val, Field::Fixed32(0xAABB_CCDD)));
    }

    #[test]
    fn pb_group_rejected() {
        let b = [0x0B, 0x0C]; // wire type 3 then 4
        assert!(pb_parse(&b).is_err());
    }

    #[test]
    fn manifest_parse_fields() {
        let mut ext = Vec::new();
        ext.extend(vi(1, 0));
        ext.extend(vi(2, 1));
        let mut op = Vec::new();
        op.extend(vi(1, 0)); // REPLACE
        op.extend(vi(2, 0)); // data_offset
        op.extend(vi(3, 4)); // data_length
        op.extend(ld(6, &ext)); // dst_extents
        let mut pinfo = vi(2, 4);
        pinfo.extend(ld(1, b"new_size"));
        let mut pu = ld(1, b"system");
        pu.extend(ld(7, &pinfo));
        pu.extend(ld(8, &op));
        let mut m = vi(3, 4096);
        m.extend(vi(12, 2));
        m.extend(ld(13, &pu));
        m.extend(ld(18, b"2026-01-01"));
        let man = Manifest::parse(&m).unwrap();
        assert_eq!(man.block_size, 4096);
        assert_eq!(man.minor_version, 2);
        assert_eq!(man.security_patch_level, "2026-01-01");
        assert_eq!(man.partitions.len(), 1);
        assert_eq!(man.partitions[0].name, "system");
        assert_eq!(man.partitions[0].new_size, 4);
        assert_eq!(man.partitions[0].operations[0].ty, OpType::Replace);
    }

    /// Regression: `new_partition_info.size` lives in sub-field 1 on newer manifest
    /// revisions and sub-field 2 on older ones. On newer payloads sub-field 2 carries
    /// a bytes signature, so reading purely by field number yields 0. PartitionUpdate
    /// must pick the first sub-field that is actually a varint.
    #[test]
    fn partition_update_new_size_across_revisions() {
        // Newer revision: size in sub-field 1 (varint), sub-field 2 is a bytes signature.
        let mut pinfo_new = vi(1, 4096);
        pinfo_new.extend(ld(2, b"signature-bytes"));
        let mut pu_new = ld(1, b"system");
        pu_new.extend(ld(7, &pinfo_new));
        let new = PartitionUpdate::parse(&pu_new).unwrap();
        assert_eq!(
            new.new_size, 4096,
            "new revision: size must come from varint sub-field 1, not the bytes signature at 2"
        );

        // Older revision: size in sub-field 2 (varint), no sub-field 1.
        let pinfo_old = vi(2, 2048);
        let mut pu_old = ld(1, b"vendor");
        pu_old.extend(ld(7, &pinfo_old));
        let old = PartitionUpdate::parse(&pu_old).unwrap();
        assert_eq!(
            old.new_size, 2048,
            "old revision: size must still come from varint sub-field 2"
        );

        // Both sub-fields varint: prefer field 1 (documented first-match order).
        let mut pinfo_both = vi(1, 8192);
        pinfo_both.extend(vi(2, 999));
        let mut pu_both = ld(1, b"product");
        pu_both.extend(ld(7, &pinfo_both));
        let both = PartitionUpdate::parse(&pu_both).unwrap();
        assert_eq!(both.new_size, 8192, "both varint: prefer sub-field 1");

        // Neither sub-field is a varint: default 0, no panic.
        let mut pinfo_none = ld(2, b"only-signature");
        pinfo_none.extend(ld(1, b"name-bytes"));
        let mut pu_none = ld(1, b"boot");
        pu_none.extend(ld(7, &pinfo_none));
        let none = PartitionUpdate::parse(&pu_none).unwrap();
        assert_eq!(none.new_size, 0, "no varint sub-field: default to 0");
    }

    /// Construct a complete payload: version 2, with a REPLACE operation containing "DATA" in the blobs.
    fn make_payload() -> Vec<u8> {
        let mut ext = Vec::new();
        ext.extend(vi(1, 0));
        ext.extend(vi(2, 1));
        let mut op = Vec::new();
        op.extend(vi(1, 0)); // REPLACE
        op.extend(vi(2, 0)); // data_offset 0
        op.extend(vi(3, 4)); // data_length 4
        op.extend(ld(6, &ext));
        // data_sha256 of "DATA"
        op.extend(ld(8, &sha256(b"DATA")));
        let pinfo = vi(2, 4);
        let mut pu = ld(1, b"system");
        pu.extend(ld(7, &pinfo));
        pu.extend(ld(8, &op));
        let mut m = vi(3, 4096);
        m.extend(ld(13, &pu));
        let mut out = Vec::new();
        out.extend_from_slice(PAYLOAD_MAGIC);
        out.extend_from_slice(&2u64.to_be_bytes());
        out.extend_from_slice(&(m.len() as u64).to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes()); // metadata_signature_size
        out.extend_from_slice(&m);
        out.extend_from_slice(b"DATA");
        out
    }

    #[test]
    fn parse_and_extract_full_payload() {
        let img = make_payload();
        let blobs_expect = img.len() - 4; // blobs start = offset of trailing DATA
        let mut io = fs_toolkit_base::io::MemImage::new(img);
        let p = Payload::parse(&mut io).unwrap();
        assert_eq!(p.version, 2);
        assert_eq!(p.manifest.block_size, 4096);
        assert_eq!(p.partition_names(), vec!["system"]);
        assert_eq!(p.blobs_start as usize, blobs_expect);
        let data = p.extract(&mut io, "system").unwrap();
        assert_eq!(data, b"DATA");
    }

    #[test]
    fn sha256_mismatch_rejected() {
        let mut img = make_payload();
        // Tamper with the blob data (last byte); SHA256 must fail.
        let n = img.len();
        img[n - 1] ^= 0xFF;
        let mut io = fs_toolkit_base::io::MemImage::new(img);
        let p = Payload::parse(&mut io).unwrap();
        assert!(p.extract(&mut io, "system").is_err());
    }

    #[test]
    fn unsupported_op_rejected() {
        // Construct a SOURCE_BSDIFF operation; it should raise an explicit error.
        let mut ext = Vec::new();
        ext.extend(vi(1, 0));
        ext.extend(vi(2, 1));
        let mut op = Vec::new();
        op.extend(vi(1, 5)); // SOURCE_BSDIFF
        op.extend(ld(6, &ext));
        let mut pu = ld(1, b"system");
        pu.extend(ld(8, &op));
        let mut m = vi(3, 4096);
        m.extend(ld(13, &pu));
        let mut img = Vec::new();
        img.extend_from_slice(PAYLOAD_MAGIC);
        img.extend_from_slice(&2u64.to_be_bytes());
        img.extend_from_slice(&(m.len() as u64).to_be_bytes());
        img.extend_from_slice(&0u32.to_be_bytes());
        img.extend_from_slice(&m);
        let mut io = fs_toolkit_base::io::MemImage::new(img);
        let p = Payload::parse(&mut io).unwrap();
        let e = p.extract(&mut io, "system").unwrap_err();
        assert!(e.message().contains("SOURCE_BSDIFF"));
    }

    /// Construct an incremental payload with a single MOVE / SOURCE_COPY op (block_size=4, new_size=16).
    fn make_incremental_payload(op_ty: u32, src_block: u64, dst_block: u64) -> Vec<u8> {
        let mut src = Vec::new();
        src.extend(vi(1, src_block));
        src.extend(vi(2, 1));
        let mut dst = Vec::new();
        dst.extend(vi(1, dst_block));
        dst.extend(vi(2, 1));
        let mut op = Vec::new();
        op.extend(vi(1, op_ty as u64));
        op.extend(ld(4, &src)); // src_extents
        op.extend(ld(6, &dst)); // dst_extents
        op.extend(vi(7, 4)); // dst_length
        let mut pinfo = vi(2, 16);
        pinfo.extend(ld(1, b"new_size"));
        let mut pu = ld(1, b"system");
        pu.extend(ld(7, &pinfo));
        pu.extend(ld(8, &op));
        let mut m = vi(3, 4); // block_size
        m.extend(ld(13, &pu));
        let mut out = Vec::new();
        out.extend_from_slice(PAYLOAD_MAGIC);
        out.extend_from_slice(&2u64.to_be_bytes());
        out.extend_from_slice(&(m.len() as u64).to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&m);
        out
    }

    /// Standard BSDIFF40 patch: old="AAAABBBB" -> new="ZZZZXXXX".
    /// ctrl=(diff_len=4, extra_len=4, seek=0)，diff=b'\x19'*4（A+0x19=Z），extra=b"XXXX"。
    fn bsdiff_patch() -> Vec<u8> {
        vec![
            0x42, 0x53, 0x44, 0x49, 0x46, 0x46, 0x34, 0x30, 0x29, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x27, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59,
            0xe4, 0xf2, 0x14, 0x52, 0x00, 0x00, 0x04, 0xc0, 0x00, 0x4c, 0x08, 0x20, 0x00, 0x21,
            0x8c, 0x83, 0x34, 0xd0, 0x9a, 0xd5, 0x38, 0xbb, 0x92, 0x29, 0xc2, 0x84, 0x87, 0x27,
            0x90, 0xa2, 0x90, 0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0xde,
            0x27, 0x3f, 0xb7, 0x00, 0x00, 0x02, 0x60, 0x00, 0x40, 0x00, 0x00, 0x20, 0x20, 0x00,
            0x21, 0x00, 0x82, 0x0b, 0x17, 0x72, 0x45, 0x38, 0x50, 0x90, 0xde, 0x27, 0x3f, 0xb7,
            0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0x07, 0xb2, 0x78, 0x42,
            0x00, 0x00, 0x02, 0x42, 0x00, 0x40, 0x00, 0x00, 0x40, 0x20, 0x00, 0x21, 0x00, 0x82,
            0x0b, 0x17, 0x72, 0x45, 0x38, 0x50, 0x90, 0x07, 0xb2, 0x78, 0x42,
        ]
    }

    #[test]
    fn bsdiff_apply_standard_patch() {
        let patch = bsdiff_patch();
        let out = bsdiff_apply(b"AAAABBBB", &patch).unwrap();
        assert_eq!(&out, b"ZZZZXXXX");
        // Tamper with the patch header magic -> explicit error
        let mut bad = patch.clone();
        bad[0] = 0;
        assert!(bsdiff_apply(b"AAAABBBB", &bad).is_err());
        // Source data too short -> explicit error
        assert!(bsdiff_apply(b"AA", &patch).is_err());
    }

    /// Construct an incremental payload with BSDIFF / SOURCE_BSDIFF, with the patch blob trailing the manifest.
    fn make_bsdiff_payload(op_ty: u32) -> Vec<u8> {
        let patch = bsdiff_patch();
        let mut src = Vec::new();
        src.extend(vi(1, 0)); // src_extent block 0
        src.extend(vi(2, 2)); // 2 blocks × 4B = 8B
        let mut dst = Vec::new();
        dst.extend(vi(1, 0));
        dst.extend(vi(2, 2));
        let mut op = Vec::new();
        op.extend(vi(1, op_ty as u64));
        op.extend(ld(2, &[])); // data_offset = 0
        op.extend(vi(3, patch.len() as u64));
        op.extend(ld(4, &src)); // src_extents
        op.extend(ld(6, &dst)); // dst_extents
        op.extend(ld(8, &sha256(&patch))); // data_sha256
        let pinfo = vi(2, 8);
        let mut pu = ld(1, b"system");
        pu.extend(ld(7, &pinfo));
        pu.extend(ld(8, &op));
        let mut m = vi(3, 4); // block_size = 4
        m.extend(ld(13, &pu));
        let mut out = Vec::new();
        out.extend_from_slice(PAYLOAD_MAGIC);
        out.extend_from_slice(&2u64.to_be_bytes());
        out.extend_from_slice(&(m.len() as u64).to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&m);
        out.extend_from_slice(&patch);
        out
    }

    /// Construct a PUFFDIFF patch: BSDIFF40 structure, with ctrl/diff/extra compressed using raw DEFLATE.
    /// old="AAAABBBB" -> new="ZZZZXXXX" (same logic as bsdiff_patch).
    fn puffdiff_patch() -> Vec<u8> {
        // off_tin: fixed 8-byte little-endian i64 (diff_len=4, extra_len=4, seek=0)
        let mut ctrl_raw = Vec::new();
        ctrl_raw.extend_from_slice(&4i64.to_le_bytes());
        ctrl_raw.extend_from_slice(&4i64.to_le_bytes());
        ctrl_raw.extend_from_slice(&0i64.to_le_bytes());
        let diff_raw = [0x19u8; 4];
        let extra_raw = *b"XXXX";
        let ctrl = fs_toolkit_archive::compress::deflate::deflate_compress(&ctrl_raw);
        let diff = fs_toolkit_archive::compress::deflate::deflate_compress(&diff_raw);
        let extra = fs_toolkit_archive::compress::deflate::deflate_compress(&extra_raw);
        let mut out = Vec::new();
        out.extend_from_slice(b"BSDIFF40");
        out.extend_from_slice(&(ctrl.len() as i64).to_le_bytes());
        out.extend_from_slice(&(diff.len() as i64).to_le_bytes());
        out.extend_from_slice(&(8i64).to_le_bytes()); // new_size
        out.extend_from_slice(&ctrl);
        out.extend_from_slice(&diff);
        out.extend_from_slice(&extra);
        out
    }

    #[test]
    fn puffdiff_apply_standard_patch() {
        let patch = puffdiff_patch();
        let out = puffdiff_apply(b"AAAABBBB", &patch).unwrap();
        assert_eq!(&out, b"ZZZZXXXX");
        // A corrupted magic should raise an error
        let mut bad = patch.clone();
        bad[0] = 0;
        assert!(puffdiff_apply(b"AAAABBBB", &bad).is_err());
    }

    /// Cross-validation: a PUFFDIFF patch generated independently by Python zlib (raw deflate, wbits=-15).
    /// old="AAAABBBB" -> new="ZZZZXXXX", proving our inflate interoperates with the AOSP format.
    #[test]
    fn puffdiff_apply_python_generated_vector() {
        let patch: &[u8] = &[
            0x42, 0x53, 0x44, 0x49, 0x46, 0x46, 0x34, 0x30, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x63, 0x61, 0x80, 0x00, 0x16, 0x06, 0x54, 0x00, 0x00, 0x93,
            0x94, 0x94, 0x94, 0x04, 0x00, 0x8b, 0x88, 0x88, 0x88, 0x00, 0x00,
        ];
        let out = puffdiff_apply(b"AAAABBBB", patch).unwrap();
        assert_eq!(&out, b"ZZZZXXXX");
    }

    /// Cross-validated BSDF2 (BROTLI_BSDIFF) patch generated with Python brotli.
    /// old="AAAABBBB" -> new="ZZZZXXXX"; control/diff/extra all brotli-compressed.
    #[test]
    fn bsdf2_apply_brotli_vector() {
        let patch: &[u8] = &[
            0x42, 0x53, 0x44, 0x46, 0x32, 0x02, 0x02, 0x02, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x1b, 0x17, 0x00, 0xf8, 0xa7, 0x00, 0x08, 0x22, 0xa8, 0x30,
            0xa0, 0x01, 0x01, 0x8b, 0x01, 0x80, 0x19, 0x19, 0x19, 0x19, 0x03, 0x8b, 0x01, 0x80,
            0x58, 0x58, 0x58, 0x58, 0x03,
        ];
        let out = bsdf2_apply(b"AAAABBBB", patch).unwrap();
        assert_eq!(&out, b"ZZZZXXXX");
        assert!(bsdf2_apply(b"AA", patch).is_err());
    }

    #[test]
    fn incremental_puffdiff() {
        let patch = puffdiff_patch();
        let seed = b"AAAABBBB";
        let mut ext = Vec::new();
        ext.extend(vi(1, 0));
        ext.extend(vi(2, 2)); // 2 blocks × 4B = 8B
        // op1: REPLACE seed into [0..8]
        let mut op1 = Vec::new();
        op1.extend(vi(1, 0)); // REPLACE
        op1.extend(vi(2, 0)); // data_offset = 0 (the blob starts with the seed)
        op1.extend(vi(3, 8)); // data_length
        op1.extend(ld(6, &ext));
        // op2: PUFFDIFF, source from target [0..8], written to [0..8]
        let mut op2 = Vec::new();
        op2.extend(vi(1, 9)); // PUFFDIFF
        op2.extend(vi(2, 8)); // data_offset = 8 (the patch trails the seed)
        op2.extend(vi(3, patch.len() as u64));
        op2.extend(ld(4, &ext)); // src_extents
        op2.extend(ld(6, &ext)); // dst_extents
        let pinfo = vi(2, 8);
        let mut pu = ld(1, b"system");
        pu.extend(ld(7, &pinfo));
        pu.extend(ld(8, &op1));
        pu.extend(ld(8, &op2));
        let mut m = vi(3, 4); // block_size = 4
        m.extend(ld(13, &pu));
        let mut img = Vec::new();
        img.extend_from_slice(PAYLOAD_MAGIC);
        img.extend_from_slice(&2u64.to_be_bytes());
        img.extend_from_slice(&(m.len() as u64).to_be_bytes());
        img.extend_from_slice(&0u32.to_be_bytes()); // signature_size
        img.extend_from_slice(&m);
        img.extend_from_slice(seed);
        img.extend_from_slice(&patch);
        let mut io = fs_toolkit_base::io::MemImage::new(img);
        let p = Payload::parse(&mut io).unwrap();
        let got = p.extract_incremental(&mut io, "system", None).unwrap();
        assert_eq!(&got, b"ZZZZXXXX");
    }

    #[test]
    fn incremental_bsdiff_and_source_bsdiff() {
        let old = b"AAAABBBB".to_vec();
        // BSDIFF (source from src_extents of the current target; the initial target is all zeros -> result computed from the diff)
        // To match real semantics, first use a REPLACE to write old data into the target before testing BSDIFF;
        // here we test SOURCE_BSDIFF directly (more common: patch after copying from an old partition).
        let img = make_bsdiff_payload(5); // SOURCE_BSDIFF
        let mut io = fs_toolkit_base::io::MemImage::new(img);
        let p = Payload::parse(&mut io).unwrap();
        let got = p
            .extract_incremental(&mut io, "system", Some(&old))
            .unwrap();
        assert_eq!(&got, b"ZZZZXXXX");
        // Missing old partition -> explicit error
        let img = make_bsdiff_payload(5);
        let mut io = fs_toolkit_base::io::MemImage::new(img);
        let p = Payload::parse(&mut io).unwrap();
        assert!(p.extract_incremental(&mut io, "system", None).is_err());
    }

    #[test]
    fn incremental_move_and_source_copy() {
        let old = b"AAAABBBBCCCCDDDD".to_vec();

        // MOVE: current partition block0 -> block2
        let img = make_incremental_payload(2, 0, 2);
        let mut io = fs_toolkit_base::io::MemImage::new(img);
        let p = Payload::parse(&mut io).unwrap();
        let got = p
            .extract_incremental(&mut io, "system", Some(&old))
            .unwrap();
        assert_eq!(&got, b"AAAABBBBAAAADDDD");

        // SOURCE_COPY: old partition block3 -> new partition block0
        let img = make_incremental_payload(4, 3, 0);
        let mut io = fs_toolkit_base::io::MemImage::new(img);
        let p = Payload::parse(&mut io).unwrap();
        let got = p
            .extract_incremental(&mut io, "system", Some(&old))
            .unwrap();
        assert_eq!(&got, b"DDDDBBBBCCCCDDDD");

        // SOURCE_COPY must raise an explicit error when the old partition is missing
        let img = make_incremental_payload(4, 3, 0);
        let mut io = fs_toolkit_base::io::MemImage::new(img);
        let p = Payload::parse(&mut io).unwrap();
        assert!(p.extract_incremental(&mut io, "system", None).is_err());
    }
}
