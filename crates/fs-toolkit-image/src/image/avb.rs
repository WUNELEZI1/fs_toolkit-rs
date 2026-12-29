//! Android Verified Boot (AVB / `vbmeta`) parsing, validation and patching.
//!
//! Covers the `AVB0` vbmeta image header (256 bytes), authentication / auxiliary
//! block bounds, all five standard descriptors (`property`, `hashtree`, `hash`,
//! `kernel_cmdline`, `chain_partition`), the 64-byte `AVBf` footer, in-place flag
//! OR patching, AVB RSA public-key parsing (`key_num_bits`/`n0inv`/`n`/`rr`),
//! and signature verification / generation backed by `fs_toolkit_crypto::rsa`.
//!
//! Layout facts verified against AOSP `libavb` (`avb_vbmeta_image.h`,
//! `avb_*_descriptor.h`, `avb_footer.h`, `avb_rsa.c`) and `avbtool.py`.

use fs_toolkit_base::error::{Error, Result};
use fs_toolkit_crypto::crypto::rsa;
use fs_toolkit_crypto::{sha256, sha512};

pub use super::avb_flash::{set_disable_flags, trim_footer};

pub const AVB_MAGIC: &[u8; 4] = b"AVB0";
pub const AVB_HEADER_SIZE: usize = 256;
pub const AVB_FOOTER_MAGIC: &[u8; 4] = b"AVBf";
pub const AVB_FOOTER_SIZE: usize = 64;

/// Bit 0: dm-verity hashtree disabled (`AVB_VBMETA_IMAGE_FLAGS_HASHTREE_DISABLED`).
pub const FLAG_HASHTREE_DISABLED: u32 = 0x01;
/// Bit 1: verification disabled (`AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED`).
pub const FLAG_VERIFICATION_DISABLED: u32 = 0x02;
/// Offset of `flags` (big-endian `u32`) inside the `AVB0` header.
pub const FLAGS_OFFSET: usize = 120;

pub const ALG_NONE: u32 = 0;
pub const ALG_SHA256_RSA2048: u32 = 1;
pub const ALG_SHA256_RSA4096: u32 = 2;
pub const ALG_SHA256_RSA8192: u32 = 3;
pub const ALG_SHA512_RSA2048: u32 = 4;
pub const ALG_SHA512_RSA4096: u32 = 5;
pub const ALG_SHA512_RSA8192: u32 = 6;

pub const TAG_PROPERTY: u64 = 0;
pub const TAG_HASHTREE: u64 = 1;
pub const TAG_HASH: u64 = 2;
pub const TAG_KERNEL_CMDLINE: u64 = 3;
pub const TAG_CHAIN_PARTITION: u64 = 4;

fn be32(b: &[u8], p: usize) -> u32 {
    u32::from_be_bytes([b[p], b[p + 1], b[p + 2], b[p + 3]])
}
fn be64(b: &[u8], p: usize) -> u64 {
    u64::from_be_bytes([
        b[p],
        b[p + 1],
        b[p + 2],
        b[p + 3],
        b[p + 4],
        b[p + 5],
        b[p + 6],
        b[p + 7],
    ])
}

/// `(use_sha512, hash_len, rsa_modulus_bytes)` for a signature algorithm type.
pub fn algorithm_info(alg: u32) -> Result<Option<(bool, usize, usize)>> {
    Ok(match alg {
        ALG_NONE => None,
        ALG_SHA256_RSA2048 => Some((false, 32, 256)),
        ALG_SHA256_RSA4096 => Some((false, 32, 512)),
        ALG_SHA256_RSA8192 => Some((false, 32, 1024)),
        ALG_SHA512_RSA2048 => Some((true, 64, 256)),
        ALG_SHA512_RSA4096 => Some((true, 64, 512)),
        ALG_SHA512_RSA8192 => Some((true, 64, 1024)),
        _ => return Err(Error::msg("avb: unsupported algorithm_type")),
    })
}

fn block_subrange(
    name: &str,
    offset: u64,
    size: u64,
    block_size: u64,
    block_start: usize,
    image_len: usize,
) -> Result<std::ops::Range<usize>> {
    let end_off = offset
        .checked_add(size)
        .ok_or_else(|| Error::msg(format!("avb: {name} offset+size overflow")))?;
    if end_off > block_size {
        return Err(Error::msg(format!("avb: {name} outside its block")));
    }
    let abs_start = (block_start as u64)
        .checked_add(offset)
        .ok_or_else(|| Error::msg("avb: absolute offset overflow"))?;
    let abs_end = abs_start
        .checked_add(size)
        .ok_or_else(|| Error::msg("avb: absolute end overflow"))?;
    if abs_end > image_len as u64 || abs_start < block_start as u64 {
        return Err(Error::msg(format!("avb: {name} exceeds image bounds")));
    }
    Ok(abs_start as usize..abs_end as usize)
}

fn slice_range<'a>(b: &'a [u8], r: &std::ops::Range<usize>) -> Result<&'a [u8]> {
    b.get(r.start..r.end)
        .ok_or_else(|| Error::msg("avb: range outside image"))
}

/// Parsed and bounds-checked `AVB0` vbmeta header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VbMetaHeader {
    pub required_libavb_version_major: u32,
    pub required_libavb_version_minor: u32,
    pub auth_block_size: u64,
    pub aux_block_size: u64,
    pub algorithm_type: u32,
    pub hash_offset: u64,
    pub hash_size: u64,
    pub signature_offset: u64,
    pub signature_size: u64,
    pub public_key_offset: u64,
    pub public_key_size: u64,
    pub public_key_metadata_offset: u64,
    pub public_key_metadata_size: u64,
    pub descriptors_offset: u64,
    pub descriptors_size: u64,
    pub rollback_index: u64,
    pub flags: u32,
    pub rollback_index_location: u32,
    pub release_string: Vec<u8>,
}

impl VbMetaHeader {
    /// Parse the 256-byte header and validate all auth/aux sub-ranges and the
    /// full descriptor chain's bounds (does not verify the signature).
    pub fn parse(image: &[u8]) -> Result<Self> {
        parse_header(image)
    }

    pub fn vbmeta_size(&self) -> u64 {
        AVB_HEADER_SIZE as u64 + self.auth_block_size + self.aux_block_size
    }
    pub fn auth_block_range(&self) -> std::ops::Range<usize> {
        AVB_HEADER_SIZE..AVB_HEADER_SIZE + self.auth_block_size as usize
    }
    pub fn aux_block_range(&self) -> std::ops::Range<usize> {
        let s = AVB_HEADER_SIZE + self.auth_block_size as usize;
        s..s + self.aux_block_size as usize
    }
    pub fn hash_range(&self) -> std::ops::Range<usize> {
        self.hash_offset_range()
    }
    pub fn signature_range(&self) -> std::ops::Range<usize> {
        let s = self.auth_base() + self.signature_offset as usize;
        s..s + self.signature_size as usize
    }
    pub fn public_key_range(&self) -> std::ops::Range<usize> {
        let s = self.aux_base() + self.public_key_offset as usize;
        s..s + self.public_key_size as usize
    }
    pub fn descriptors_range(&self) -> std::ops::Range<usize> {
        self.desc_range_abs().expect("validated header")
    }

    fn auth_base(&self) -> usize {
        AVB_HEADER_SIZE
    }
    fn aux_base(&self) -> usize {
        AVB_HEADER_SIZE + self.auth_block_size as usize
    }
    fn hash_offset_range(&self) -> std::ops::Range<usize> {
        let s = self.auth_base() + self.hash_offset as usize;
        s..s + self.hash_size as usize
    }
    fn pubkey_range_abs(&self) -> Result<std::ops::Range<usize>> {
        let s = self.aux_base() + self.public_key_offset as usize;
        Ok(s..s + self.public_key_size as usize)
    }
    fn desc_range_abs(&self) -> Result<std::ops::Range<usize>> {
        let s = self.aux_base() + self.descriptors_offset as usize;
        Ok(s..s + self.descriptors_size as usize)
    }

    /// Parse all descriptors in this vbmeta image (order preserved).
    pub fn descriptors<'a>(&self, image: &'a [u8]) -> Result<Vec<AvbDescriptor<'a>>> {
        let r = self.desc_range_abs()?;
        let blob = slice_range(image, &r)?;
        parse_descriptor_blob(blob, r.start)
    }

    /// Extract and parse the embedded AVB RSA public key.
    pub fn public_key(&self, image: &[u8]) -> Result<AvbPublicKey> {
        let r = self.pubkey_range_abs()?;
        parse_public_key(slice_range(image, &r)?)
    }
}

/// Parse and fully bounds-check an `AVB0` vbmeta image header.
pub fn parse_header(image: &[u8]) -> Result<VbMetaHeader> {
    if image.len() < AVB_HEADER_SIZE || &image[..4] != AVB_MAGIC {
        return Err(Error::msg("avb: invalid or truncated AVB0 header"));
    }
    let major = be32(image, 4);
    if major != 1 {
        return Err(Error::msg(format!(
            "avb: unsupported major version {major}"
        )));
    }
    let auth_size = be64(image, 12);
    let aux_size = be64(image, 20);
    // Guard against maliciously inflated block sizes before any usize casts.
    let total = (AVB_HEADER_SIZE as u64)
        .checked_add(auth_size)
        .and_then(|v| v.checked_add(aux_size))
        .ok_or_else(|| Error::msg("avb: auth+aux block size overflow"))?;
    if total > image.len() as u64 || auth_size > u32::MAX as u64 || aux_size > u32::MAX as u64 {
        return Err(Error::msg("avb: auth/aux block sizes exceed image"));
    }
    let algorithm_type = be32(image, 28);
    let _ = algorithm_info(algorithm_type)?;

    let h = VbMetaHeader {
        required_libavb_version_major: major,
        required_libavb_version_minor: be32(image, 8),
        auth_block_size: auth_size,
        aux_block_size: aux_size,
        algorithm_type,
        hash_offset: be64(image, 32),
        hash_size: be64(image, 40),
        signature_offset: be64(image, 48),
        signature_size: be64(image, 56),
        public_key_offset: be64(image, 64),
        public_key_size: be64(image, 72),
        public_key_metadata_offset: be64(image, 80),
        public_key_metadata_size: be64(image, 88),
        descriptors_offset: be64(image, 96),
        descriptors_size: be64(image, 104),
        rollback_index: be64(image, 112),
        flags: be32(image, 120),
        rollback_index_location: be32(image, 124),
        release_string: image[128..176]
            .iter()
            .take_while(|&&c| c != 0)
            .copied()
            .collect(),
    };
    let auth_base = AVB_HEADER_SIZE;
    let aux_base = AVB_HEADER_SIZE + auth_size as usize;
    for (name, off, sz, bsz, base) in [
        ("hash", h.hash_offset, h.hash_size, auth_size, auth_base),
        (
            "signature",
            h.signature_offset,
            h.signature_size,
            auth_size,
            auth_base,
        ),
        (
            "public_key",
            h.public_key_offset,
            h.public_key_size,
            aux_size,
            aux_base,
        ),
        (
            "public_key_metadata",
            h.public_key_metadata_offset,
            h.public_key_metadata_size,
            aux_size,
            aux_base,
        ),
        (
            "descriptors",
            h.descriptors_offset,
            h.descriptors_size,
            aux_size,
            aux_base,
        ),
    ] {
        block_subrange(name, off, sz, bsz, base, image.len())?;
    }
    // Validate the full descriptor chain (tags, lengths, variable tails).
    let _ = h.descriptors(image)?;
    Ok(h)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvbHashDescriptor<'a> {
    pub image_size: u64,
    pub hash_algorithm: String,
    pub partition_name: &'a [u8],
    pub salt: &'a [u8],
    pub digest: &'a [u8],
    pub flags: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvbHashtreeDescriptor<'a> {
    pub dm_verity_version: u32,
    pub image_size: u64,
    pub tree_offset: u64,
    pub tree_size: u64,
    pub data_block_size: u32,
    pub hash_block_size: u32,
    pub fec_num_roots: u32,
    pub fec_offset: u64,
    pub fec_size: u64,
    pub hash_algorithm: String,
    pub partition_name: &'a [u8],
    pub salt: &'a [u8],
    pub root_digest: &'a [u8],
    pub flags: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvbPropertyDescriptor<'a> {
    pub key: &'a [u8],
    pub value: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvbKernelCmdlineDescriptor<'a> {
    pub flags: u32,
    pub cmdline: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvbChainPartitionDescriptor<'a> {
    pub rollback_index_location: u32,
    pub partition_name: &'a [u8],
    pub public_key: &'a [u8],
    pub flags: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AvbDescriptorKind<'a> {
    Property(AvbPropertyDescriptor<'a>),
    Hashtree(AvbHashtreeDescriptor<'a>),
    Hash(AvbHashDescriptor<'a>),
    KernelCmdline(AvbKernelCmdlineDescriptor<'a>),
    ChainPartition(AvbChainPartitionDescriptor<'a>),
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvbDescriptor<'a> {
    pub tag: u64,
    /// Absolute byte offset of this descriptor inside the vbmeta image.
    pub offset: usize,
    /// Total encoded size (`16 + num_bytes_following`).
    pub size: usize,
    pub kind: AvbDescriptorKind<'a>,
}

fn fixed_str(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

fn parse_descriptor_blob(blob: &[u8], base_offset: usize) -> Result<Vec<AvbDescriptor<'_>>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < blob.len() {
        if blob.len() - pos < 16 {
            return Err(Error::msg("avb: trailing truncated descriptor header"));
        }
        let tag = be64(blob, pos);
        let nbf = be64(blob, pos + 8);
        if !nbf.is_multiple_of(8) || nbf > (blob.len() - pos - 16) as u64 {
            return Err(Error::msg("avb: invalid descriptor num_bytes_following"));
        }
        let size = 16 + nbf as usize;
        let end = pos + size;
        let d = &blob[pos..end];
        let kind = match tag {
            TAG_PROPERTY => {
                if size < 32 {
                    return Err(Error::msg("avb: property descriptor too small"));
                }
                let kn = be64(d, 16);
                let vn = be64(d, 24);
                let body = &d[32..];
                // Tail is: key || 0x00 || value || 0x00 (plus 8-byte padding).
                let key_end = kn
                    .try_into()
                    .ok()
                    .and_then(|k: usize| k.checked_add(1))
                    .filter(|&ke| ke <= body.len())
                    .ok_or_else(|| Error::msg("avb: property key out of bounds"))?;
                let key_len: usize = kn
                    .try_into()
                    .map_err(|_| Error::msg("avb: key len overflow"))?;
                let val_len: usize = vn
                    .try_into()
                    .map_err(|_| Error::msg("avb: val len overflow"))?;
                let val_start = key_end;
                let val_end = val_start
                    .checked_add(val_len)
                    .filter(|&ve| ve <= body.len())
                    .ok_or_else(|| Error::msg("avb: property value out of bounds"))?;
                AvbDescriptorKind::Property(AvbPropertyDescriptor {
                    key: &body[..key_len],
                    value: &body[val_start..val_end],
                })
            }
            TAG_HASHTREE => {
                if size < 180 {
                    return Err(Error::msg("avb: hashtree descriptor too small"));
                }
                let pnl = be32(d, 104) as usize;
                let sl = be32(d, 108) as usize;
                let rdl = be32(d, 112) as usize;
                let need = 164usize
                    .checked_add(pnl)
                    .and_then(|v| v.checked_add(sl))
                    .and_then(|v| v.checked_add(rdl))
                    .filter(|&v| v <= nbf as usize && 180 + (v - 164) <= size)
                    .ok_or_else(|| Error::msg("avb: hashtree variable fields out of bounds"))?;
                let p_end = 180 + pnl;
                let s_end = p_end + sl;
                let _ = need;
                AvbDescriptorKind::Hashtree(AvbHashtreeDescriptor {
                    dm_verity_version: be32(d, 16),
                    image_size: be64(d, 20),
                    tree_offset: be64(d, 28),
                    tree_size: be64(d, 36),
                    data_block_size: be32(d, 44),
                    hash_block_size: be32(d, 48),
                    fec_num_roots: be32(d, 52),
                    fec_offset: be64(d, 56),
                    fec_size: be64(d, 64),
                    hash_algorithm: fixed_str(&d[72..104]),
                    partition_name: &d[180..p_end],
                    salt: &d[p_end..s_end],
                    root_digest: &d[s_end..s_end + rdl],
                    flags: be32(d, 116),
                })
            }
            TAG_HASH => {
                if size < 132 {
                    return Err(Error::msg("avb: hash descriptor too small"));
                }
                let pnl = be32(d, 56) as usize;
                let sl = be32(d, 60) as usize;
                let dl = be32(d, 64) as usize;
                let sum = pnl
                    .checked_add(sl)
                    .and_then(|v| v.checked_add(dl))
                    .filter(|&v| 116 + v <= nbf as usize && 132 + v <= size)
                    .ok_or_else(|| Error::msg("avb: hash variable fields out of bounds"))?;
                let _ = sum;
                let p_end = 132 + pnl;
                let s_end = p_end + sl;
                AvbDescriptorKind::Hash(AvbHashDescriptor {
                    image_size: be64(d, 16),
                    hash_algorithm: fixed_str(&d[24..56]),
                    partition_name: &d[132..p_end],
                    salt: &d[p_end..s_end],
                    digest: &d[s_end..s_end + dl],
                    flags: be32(d, 68),
                })
            }
            TAG_KERNEL_CMDLINE => {
                if size < 24 {
                    return Err(Error::msg("avb: kernel cmdline descriptor too small"));
                }
                let cl = be32(d, 20) as usize;
                if 8 + cl > nbf as usize || 24 + cl > size {
                    return Err(Error::msg("avb: cmdline length out of bounds"));
                }
                AvbDescriptorKind::KernelCmdline(AvbKernelCmdlineDescriptor {
                    flags: be32(d, 16),
                    cmdline: &d[24..24 + cl],
                })
            }
            TAG_CHAIN_PARTITION => {
                if size < 92 {
                    return Err(Error::msg("avb: chain partition descriptor too small"));
                }
                let pnl = be32(d, 20) as usize;
                let pk = be32(d, 24) as usize;
                let need = 76usize
                    .checked_add(pnl)
                    .and_then(|v| v.checked_add(pk))
                    .filter(|&v| v <= nbf as usize && 92 + (v - 76) <= size)
                    .ok_or_else(|| Error::msg("avb: chain partition fields out of bounds"))?;
                let _ = need;
                let p_end = 92 + pnl;
                AvbDescriptorKind::ChainPartition(AvbChainPartitionDescriptor {
                    rollback_index_location: be32(d, 16),
                    partition_name: &d[92..p_end],
                    public_key: &d[p_end..p_end + pk],
                    flags: be32(d, 28),
                })
            }
            _ => AvbDescriptorKind::Unknown,
        };
        out.push(AvbDescriptor {
            tag,
            offset: base_offset + pos,
            size,
            kind,
        });
        pos = end;
    }
    Ok(out)
}

/// Parse all descriptors of a valid `AVB0` vbmeta image.
pub fn parse_descriptors(image: &[u8]) -> Result<Vec<AvbDescriptor<'_>>> {
    parse_header(image)?.descriptors(image)
}

/// Parsed `AVBf` footer located in the final 64 bytes of a partition image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AvbFooter {
    pub version_major: u32,
    pub version_minor: u32,
    pub original_image_size: u64,
    pub vbmeta_offset: u64,
    pub vbmeta_size: u64,
}

/// Whether `image` ends with a valid-looking `AVBf` footer magic.
pub fn has_footer(image: &[u8]) -> bool {
    image.len() >= AVB_FOOTER_SIZE
        && &image[image.len() - AVB_FOOTER_SIZE..image.len() - AVB_FOOTER_SIZE + 4]
            == AVB_FOOTER_MAGIC
}

/// Parse the `AVBf` footer at the end of the partition.
pub fn parse_footer(image: &[u8]) -> Result<AvbFooter> {
    if !has_footer(image) {
        return Err(Error::msg("avb: AVBf footer not found at end of image"));
    }
    let f = &image[image.len() - AVB_FOOTER_SIZE..];
    Ok(AvbFooter {
        version_major: be32(f, 4),
        version_minor: be32(f, 8),
        original_image_size: be64(f, 12),
        vbmeta_offset: be64(f, 20),
        vbmeta_size: be64(f, 28),
    })
}

/// In-place bitwise OR of `or_mask` into `flags` (unknown bits preserved).
///
/// Only bytes `[120..124]` change; no block re-serialization occurs. Both the
/// pre- and post-modification images must pass full header/descriptor bounds
/// validation. Note that changing flags invalidates an existing signature
/// unless the vbmeta image is re-signed afterwards.
pub fn patch_flags(image: &mut [u8], or_mask: u32) -> Result<u32> {
    let h = parse_header(image)?;
    let new_flags = h.flags | or_mask;
    image[FLAGS_OFFSET..FLAGS_OFFSET + 4].copy_from_slice(&new_flags.to_be_bytes());
    parse_header(image)?;
    Ok(new_flags)
}

/// AVB RSA public key blob (`key_num_bits`, `n0inv`, `n`, `rr`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvbPublicKey {
    pub key_num_bits: u32,
    pub n0inv: u32,
    pub modulus: Vec<u8>,
    pub rr: Vec<u8>,
}

/// Parse an AVB public key blob (`8 + 2 * (key_num_bits / 8)` bytes).
pub fn parse_public_key(data: &[u8]) -> Result<AvbPublicKey> {
    if data.len() < 8 {
        return Err(Error::msg("avb: truncated public key header"));
    }
    let bits = be32(data, 0);
    if !matches!(bits, 2048 | 4096 | 8192) {
        return Err(Error::msg("avb: public key bits must be 2048/4096/8192"));
    }
    let nb = (bits / 8) as usize;
    if data.len() != 8 + 2 * nb {
        return Err(Error::msg("avb: public key blob length mismatch"));
    }
    let n0inv = be32(data, 4);
    let modulus = data[8..8 + nb].to_vec();
    let rr = data[8 + nb..8 + 2 * nb].to_vec();
    let low = u32::from_be_bytes([
        modulus[nb - 4],
        modulus[nb - 3],
        modulus[nb - 2],
        modulus[nb - 1],
    ]);
    if low & 1 == 0 {
        return Err(Error::msg("avb: RSA modulus is not odd"));
    }
    let mut inv = low;
    for _ in 0..5 {
        inv = inv.wrapping_mul(2u32.wrapping_sub(low.wrapping_mul(inv)));
    }
    if 0u32.wrapping_sub(inv) != n0inv {
        return Err(Error::msg("avb: public key n0inv mismatch"));
    }
    Ok(AvbPublicKey {
        key_num_bits: bits,
        n0inv,
        modulus,
        rr,
    })
}

/// Outcome of verifying a vbmeta signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VbMetaSignatureStatus {
    /// `algorithm_type == ALG_NONE`: no signature is present.
    Unsigned,
    /// Embedded hash matches SHA-256/512 of header+aux and RSA signature is valid.
    Valid,
}

fn signed_hash(image: &[u8], h: &VbMetaHeader, use_sha512: bool) -> Vec<u8> {
    let header = &image[..AVB_HEADER_SIZE];
    let aux = slice_range(image, &h.aux_block_range()).expect("validated aux range");
    if use_sha512 {
        let mut s = sha512::Sha512::new();
        s.update(header);
        s.update(aux);
        s.finalize().to_vec()
    } else {
        let mut s = sha256::Sha256::new();
        s.update(header);
        s.update(aux);
        s.finalize().to_vec()
    }
}

/// Verify a vbmeta image's embedded hash and signature using its embedded key.
pub fn verify_vbmeta_signature(image: &[u8]) -> Result<VbMetaSignatureStatus> {
    let h = parse_header(image)?;
    let Some((use_sha512, hash_len, rsa_bytes)) = algorithm_info(h.algorithm_type)? else {
        return Ok(VbMetaSignatureStatus::Unsigned);
    };
    if h.hash_size as usize != hash_len || h.signature_size as usize != rsa_bytes {
        return Err(Error::msg(
            "avb: hash or signature size mismatches algorithm",
        ));
    }
    let computed = signed_hash(image, &h, use_sha512);
    let stored = slice_range(image, &h.hash_range())?;
    if !fs_toolkit_base::ct_eq(&computed, stored) {
        return Err(Error::msg("avb: vbmeta hash mismatch"));
    }
    let pk = h.public_key(image)?;
    let sig = slice_range(image, &h.signature_range())?;
    rsa::verify_pkcs1_digest(stored, sig, &pk.modulus, &[0x01, 0x00, 0x01], use_sha512)?;
    Ok(VbMetaSignatureStatus::Valid)
}

/// Verify a vbmeta signature against a caller-supplied trusted AVB public key blob.
pub fn verify_vbmeta_signature_with_key(
    image: &[u8],
    trusted_public_key_blob: &[u8],
) -> Result<VbMetaSignatureStatus> {
    let h = parse_header(image)?;
    let Some((use_sha512, hash_len, rsa_bytes)) = algorithm_info(h.algorithm_type)? else {
        return Ok(VbMetaSignatureStatus::Unsigned);
    };
    if h.hash_size as usize != hash_len || h.signature_size as usize != rsa_bytes {
        return Err(Error::msg(
            "avb: hash or signature size mismatches algorithm",
        ));
    }
    let pk = parse_public_key(trusted_public_key_blob)?;
    let computed = signed_hash(image, &h, use_sha512);
    let stored = slice_range(image, &h.hash_range())?;
    if !fs_toolkit_base::ct_eq(&computed, stored) {
        return Err(Error::msg("avb: vbmeta hash mismatch"));
    }
    let sig = slice_range(image, &h.signature_range())?;
    rsa::verify_pkcs1_digest(stored, sig, &pk.modulus, &[0x01, 0x00, 0x01], use_sha512)?;
    Ok(VbMetaSignatureStatus::Valid)
}

/// Recompute the hash of `header || auxiliary_block` and write the RSA signature
/// using a PEM or DER RSA private key (`algorithm_type` already in header).
///
/// The header's existing `hash_size` and `signature_size` must match the
/// algorithm (and their offsets must not overlap in the auth block).
pub fn sign_vbmeta(image: &mut [u8], private_key: &[u8]) -> Result<()> {
    let h = parse_header(image)?;
    let (use_sha512, hash_len, rsa_bytes) = algorithm_info(h.algorithm_type)?
        .ok_or_else(|| Error::msg("avb: cannot sign with algorithm NONE"))?;
    if h.hash_size as usize != hash_len || h.signature_size as usize != rsa_bytes {
        return Err(Error::msg(
            "avb: header hash_size/signature_size do not match algorithm",
        ));
    }
    let (hr0, sr0) = (h.hash_range(), h.signature_range());
    if hr0.start < sr0.end && sr0.start < hr0.end {
        return Err(Error::msg("avb: hash and signature ranges overlap"));
    }
    let der = pem_or_der_to_der(private_key)?;
    let (n, _e, d) = rsa::parse_rsa_private_key_der(&der)?;
    if n.len() > rsa_bytes {
        return Err(Error::msg("avb: private key modulus size mismatch"));
    }
    // Left-pad modulus to rsa_bytes for consistent signature length.
    let mut modulus = vec![0u8; rsa_bytes - n.len()];
    modulus.extend_from_slice(&n);
    let digest = signed_hash(image, &h, use_sha512);
    let sig = rsa::sign_pkcs1_digest(&digest, &modulus, &d, use_sha512)?;
    let hr = h.hash_range();
    image[hr.start..hr.end].copy_from_slice(&digest);
    let sr = h.signature_range();
    image[sr.start..sr.end].copy_from_slice(&sig);
    parse_header(image)?;
    Ok(())
}

fn pem_or_der_to_der(input: &[u8]) -> Result<Vec<u8>> {
    if input.starts_with(b"-----BEGIN") {
        let text =
            std::str::from_utf8(input).map_err(|_| Error::msg("avb: PEM key is not UTF-8"))?;
        let mut b64 = String::new();
        let mut inside = false;
        for line in text.lines() {
            let l = line.trim();
            if l.starts_with("-----BEGIN") {
                inside = true;
            } else if l.starts_with("-----END") {
                break;
            } else if inside {
                b64.push_str(l);
            }
        }
        return base64_decode(b64.as_bytes());
    }
    Ok(input.to_vec())
}

fn base64_decode(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() / 4 * 3);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &b in data {
        if b == b'=' {
            break;
        }
        if b.is_ascii_whitespace() {
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(Error::msg("avb: invalid base64 in PEM key")),
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Vbmeta rewriting helpers (disable verification / strip hash descriptors / synthetic)
// ---------------------------------------------------------------------------

fn encode_vbmeta_header(h: &VbMetaHeader) -> Result<Vec<u8>> {
    let mut b = Vec::with_capacity(AVB_HEADER_SIZE);
    b.extend_from_slice(AVB_MAGIC);
    b.extend_from_slice(&h.required_libavb_version_major.to_be_bytes());
    b.extend_from_slice(&h.required_libavb_version_minor.to_be_bytes());
    b.extend_from_slice(&h.auth_block_size.to_be_bytes());
    b.extend_from_slice(&h.aux_block_size.to_be_bytes());
    b.extend_from_slice(&h.algorithm_type.to_be_bytes());
    b.extend_from_slice(&h.hash_offset.to_be_bytes());
    b.extend_from_slice(&h.hash_size.to_be_bytes());
    b.extend_from_slice(&h.signature_offset.to_be_bytes());
    b.extend_from_slice(&h.signature_size.to_be_bytes());
    b.extend_from_slice(&h.public_key_offset.to_be_bytes());
    b.extend_from_slice(&h.public_key_size.to_be_bytes());
    b.extend_from_slice(&h.public_key_metadata_offset.to_be_bytes());
    b.extend_from_slice(&h.public_key_metadata_size.to_be_bytes());
    b.extend_from_slice(&h.descriptors_offset.to_be_bytes());
    b.extend_from_slice(&h.descriptors_size.to_be_bytes());
    b.extend_from_slice(&h.rollback_index.to_be_bytes());
    b.extend_from_slice(&h.flags.to_be_bytes());
    b.extend_from_slice(&h.rollback_index_location.to_be_bytes());
    if h.release_string.len() > 48 {
        return Err(Error::msg("avb: release_string exceeds 48 bytes"));
    }
    let mut rel = h.release_string.clone();
    rel.resize(48, 0);
    b.extend_from_slice(&rel);
    b.resize(AVB_HEADER_SIZE, 0);
    if b.len() != AVB_HEADER_SIZE {
        return Err(Error::msg("avb: internal header size mismatch"));
    }
    Ok(b)
}

/// Disable AVB verification by writing `flags` into the `AVB0` header in place.
///
/// Equivalent to `avbtool make_vbmeta_image --flags <flags>` for the flags word: the header is
/// re-validated first, only bytes `[120..124]` change (exact in-place patch), and the new flags
/// value is returned. The existing signature/hash become invalid, which is expected because the
/// bootloader checks flags before signatures.
pub fn disable_verification(image: &mut [u8], flags: u32) -> Result<u32> {
    // Validate the whole header + descriptor chain before touching anything.
    let h = parse_header(image)?;
    let _ = h;
    image[FLAGS_OFFSET..FLAGS_OFFSET + 4].copy_from_slice(&flags.to_be_bytes());
    Ok(flags)
}

/// Patch the flags word by OR-ing `or_mask` into it (convenience wrapper over [`patch_flags`]).
pub fn disable_verification_or(image: &mut [u8], or_mask: u32) -> Result<u32> {
    patch_flags(image, or_mask)
}

/// Remove all Hash and Hashtree descriptors from a vbmeta image, dropping the authentication
/// block (signature/hash) while preserving the public key prefix and any Property / Kernel
/// Cmdline / Chain Partition descriptors.
///
/// The compacted image is written at the start of `image`; the header is updated to describe
/// the new layout and trailing bytes of the old vbmeta region are zeroed. The output no longer
/// carries a valid signature, so the caller must re-sign if a valid signature is required.
/// Use [`strip_hash_descriptors_len`] when the new vbmeta size is needed.
pub fn strip_hash_descriptors(image: &mut [u8]) -> Result<()> {
    let _ = strip_hash_descriptors_len(image)?;
    Ok(())
}

/// Same as [`strip_hash_descriptors`] but returns the new vbmeta size in bytes.
pub fn strip_hash_descriptors_len(image: &mut [u8]) -> Result<usize> {
    let h = parse_header(image)?;
    let old_total = h.vbmeta_size() as usize;
    if old_total > image.len() {
        return Err(Error::msg("avb: vbmeta larger than buffer"));
    }
    let aux_base = AVB_HEADER_SIZE + h.auth_block_size as usize;
    let pk_end = (h.public_key_offset as usize)
        .checked_add(h.public_key_size as usize)
        .ok_or_else(|| Error::msg("avb: public key range overflow"))?;
    let pkm_end = (h.public_key_metadata_offset as usize)
        .checked_add(h.public_key_metadata_size as usize)
        .ok_or_else(|| Error::msg("avb: public key metadata range overflow"))?;
    let prefix_end = pk_end.max(pkm_end);
    if prefix_end > h.aux_block_size as usize {
        return Err(Error::msg("avb: public key prefix beyond aux block"));
    }
    let mut aux = Vec::new();
    aux.extend_from_slice(&image[aux_base..aux_base + prefix_end]);
    let descs = h.descriptors(image)?;
    let mut kept: u64 = 0;
    for d in &descs {
        match d.kind {
            AvbDescriptorKind::Hash(_) | AvbDescriptorKind::Hashtree(_) => {}
            _ => {
                let end = d.offset + d.size;
                if end > image.len() {
                    return Err(Error::msg("avb: descriptor out of bounds"));
                }
                aux.extend_from_slice(&image[d.offset..end]);
                kept += d.size as u64;
            }
        }
    }
    let mut nh = h.clone();
    nh.auth_block_size = 0;
    nh.aux_block_size = aux.len() as u64;
    nh.hash_offset = 0;
    nh.hash_size = 0;
    nh.signature_offset = 0;
    nh.signature_size = 0;
    nh.descriptors_offset = prefix_end as u64;
    nh.descriptors_size = kept;
    if nh.public_key_metadata_offset as usize + nh.public_key_metadata_size as usize > prefix_end {
        nh.public_key_metadata_size = 0;
    }
    let header = encode_vbmeta_header(&nh)?;
    let new_total = header.len() + aux.len();
    if new_total > image.len() {
        return Err(Error::msg("avb: compacted vbmeta exceeds buffer"));
    }
    image[..header.len()].copy_from_slice(&header);
    image[header.len()..new_total].copy_from_slice(&aux);
    // Zero the remainder of the old vbmeta region (never touches data outside it, e.g. AVBf).
    for b in &mut image[new_total..old_total] {
        *b = 0;
    }
    Ok(new_total)
}

/// Build a minimal valid unsigned vbmeta image with one Hash descriptor per partition name.
///
/// Header: `flags` as given, `algorithm_type = 0` (unsigned), no auth block; aux block holds
/// consecutive Hash descriptors (`image_size = 0x100000`, `sha256`, no salt/digest). Useful for
/// simulated devices and tests that need a parseable vbmeta with chosen flags.
pub fn synthetic_vbmeta(flags: u32, partition_names: &[&str]) -> Result<Vec<u8>> {
    let mut aux: Vec<u8> = Vec::new();
    for name in partition_names {
        let nb = name.as_bytes();
        if nb.len() > 256 {
            return Err(Error::msg("avb: synthetic partition name too long"));
        }
        let fixed_body = 116usize; // image_size(8) + algorithm(32) + 4*u32 + reserved[60]
        let body_len = fixed_body + nb.len();
        let padded = (body_len + 7) & !7;
        aux.extend_from_slice(&TAG_HASH.to_be_bytes());
        aux.extend_from_slice(&(padded as u64).to_be_bytes());
        aux.extend_from_slice(&0x10_0000u64.to_be_bytes()); // image_size
        let mut alg = [0u8; 32];
        alg[..6].copy_from_slice(b"sha256");
        aux.extend_from_slice(&alg);
        aux.extend_from_slice(&(nb.len() as u32).to_be_bytes());
        aux.extend_from_slice(&0u32.to_be_bytes()); // salt_len
        aux.extend_from_slice(&0u32.to_be_bytes()); // digest_len
        aux.extend_from_slice(&0u32.to_be_bytes()); // flags
        aux.extend_from_slice(&[0u8; 60]); // reserved
        aux.extend_from_slice(nb);
        aux.resize(aux.len() + (padded - body_len), 0);
    }
    let h = VbMetaHeader {
        required_libavb_version_major: 1,
        required_libavb_version_minor: 0,
        auth_block_size: 0,
        aux_block_size: aux.len() as u64,
        algorithm_type: ALG_NONE,
        hash_offset: 0,
        hash_size: 0,
        signature_offset: 0,
        signature_size: 0,
        public_key_offset: 0,
        public_key_size: 0,
        public_key_metadata_offset: 0,
        public_key_metadata_size: 0,
        descriptors_offset: 0,
        descriptors_size: aux.len() as u64,
        rollback_index: 0,
        flags,
        rollback_index_location: 0,
        release_string: b"synthetic".to_vec(),
    };
    let mut out = encode_vbmeta_header(&h)?;
    out.extend_from_slice(&aux);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_N_HEX: &str = "d35646a2bd9631843e1a986cdc78b69b6071bf610429ad2192c8f76385a47749678df3fffb42a4aa18fad9c6f98a25103421dafcff5e0bf968b1582b6a379121e6b30cd9db1189608512a944d7efcf617f070cb65d61c12c68cab8fa1c3df1bee4ad612d06a82fcf397c83da00262ddbcaf4a4945dc3d0534acb1a8ac3b5f9cfc7004ea86feb0538e3bb6a5f8db50c241fc1e7826ef8cd25fdbf82aab12dcca1891c1553b7a731ef65381890d470e86dfc17b214bab372b9ab9ad7aab852bd1d1050bbf7b10ec16412ed1893d6a4169b992d2fa16ffdf9095d3a4c743ccd5d58ca70a8b0752b8eec5c4a09ff9deb5fc66fc40447893555f573646e54a2204c7f";

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn test_key_blob(n: &[u8]) -> Vec<u8> {
        let nb = n.len();
        let low = u32::from_be_bytes([n[nb - 4], n[nb - 3], n[nb - 2], n[nb - 1]]);
        let mut inv = low;
        for _ in 0..5 {
            inv = inv.wrapping_mul(2u32.wrapping_sub(low.wrapping_mul(inv)));
        }
        let n0inv = 0u32.wrapping_sub(inv);
        let rr = rsa::mod_exp_be(&[2], &(2 * nb * 8).to_be_bytes(), n).unwrap();
        let mut blob = Vec::with_capacity(8 + 2 * nb);
        blob.extend_from_slice(&((nb * 8) as u32).to_be_bytes());
        blob.extend_from_slice(&n0inv.to_be_bytes());
        blob.extend_from_slice(n);
        blob.extend_from_slice(&rr);
        blob
    }

    fn pad8(v: usize) -> usize {
        (v + 7) & !7
    }

    fn wrap_desc(tag: u64, body: &[u8]) -> Vec<u8> {
        let nbf = pad8(body.len());
        let mut d = Vec::new();
        d.extend_from_slice(&tag.to_be_bytes());
        d.extend_from_slice(&(nbf as u64).to_be_bytes());
        d.extend_from_slice(body);
        d.resize(16 + nbf, 0);
        d
    }

    fn sample_vbmeta(alg: u32) -> (Vec<u8>, Vec<u8>) {
        let n = hex(TEST_N_HEX);
        let key_blob = test_key_blob(&n);
        let mut descs = Vec::new();

        // Property body (after 16B descriptor header): key_num_bytes(8), value_num_bytes(8), key, NUL, value, NUL
        let mut pbody = Vec::new();
        pbody.extend_from_slice(&4u64.to_be_bytes());
        pbody.extend_from_slice(&5u64.to_be_bytes());
        pbody.extend_from_slice(b"abcd\0hello\0");
        descs.extend_from_slice(&wrap_desc(TAG_PROPERTY, &pbody));

        // Hash body fixed 116B: image_size(8) alg(32) pnl(4) sl(4) dl(4) flags(4) res(60)
        let mut hbody = vec![0u8; 116];
        hbody[0..8].copy_from_slice(&12345u64.to_be_bytes());
        hbody[8..14].copy_from_slice(b"sha256");
        hbody[40..44].copy_from_slice(&6u32.to_be_bytes());
        hbody[44..48].copy_from_slice(&4u32.to_be_bytes());
        hbody[48..52].copy_from_slice(&32u32.to_be_bytes());
        hbody[52..56].copy_from_slice(&0u32.to_be_bytes());
        hbody.extend_from_slice(b"system");
        hbody.extend_from_slice(&[0xAA; 4]);
        hbody.extend_from_slice(&[0x55; 32]);
        descs.extend_from_slice(&wrap_desc(TAG_HASH, &hbody));

        // Chain partition body fixed 76B
        let mut cbody = vec![0u8; 76];
        cbody[0..4].copy_from_slice(&2u32.to_be_bytes());
        cbody[4..8].copy_from_slice(&6u32.to_be_bytes());
        cbody[8..12].copy_from_slice(&8u32.to_be_bytes());
        cbody.extend_from_slice(b"boot_a");
        cbody.extend_from_slice(&[0x11; 8]);
        descs.extend_from_slice(&wrap_desc(TAG_CHAIN_PARTITION, &cbody));

        let mut kbody = vec![0u8; 8];
        kbody[4..8].copy_from_slice(&13u32.to_be_bytes());
        kbody.extend_from_slice(b"console=ttyMS");
        descs.extend_from_slice(&wrap_desc(TAG_KERNEL_CMDLINE, &kbody));
        descs.extend_from_slice(&wrap_desc(0x9999, &[1, 2, 3]));

        let (hash_size, sig_size) = match algorithm_info(alg).unwrap() {
            Some((_, hl, rb)) => (hl, rb),
            None => (0, 0),
        };
        let hash_off = 0usize;
        let sig_off = hash_size;
        let auth_size = pad8(sig_off + sig_size);
        let pk_off = 0usize;
        let desc_off = pad8(key_blob.len());
        let aux_size = desc_off + pad8(descs.len());

        let mut img = vec![0u8; AVB_HEADER_SIZE + auth_size + aux_size + 4096];
        img[0..4].copy_from_slice(b"AVB0");
        img[4..8].copy_from_slice(&1u32.to_be_bytes());
        img[12..20].copy_from_slice(&(auth_size as u64).to_be_bytes());
        img[20..28].copy_from_slice(&(aux_size as u64).to_be_bytes());
        img[28..32].copy_from_slice(&alg.to_be_bytes());
        img[32..40].copy_from_slice(&(hash_off as u64).to_be_bytes());
        img[40..48].copy_from_slice(&(hash_size as u64).to_be_bytes());
        img[48..56].copy_from_slice(&(sig_off as u64).to_be_bytes());
        img[56..64].copy_from_slice(&(sig_size as u64).to_be_bytes());
        img[64..72].copy_from_slice(&(pk_off as u64).to_be_bytes());
        img[72..80].copy_from_slice(&(key_blob.len() as u64).to_be_bytes());
        img[96..104].copy_from_slice(&(desc_off as u64).to_be_bytes());
        img[104..112].copy_from_slice(&(descs.len() as u64).to_be_bytes());
        img[112..120].copy_from_slice(&42u64.to_be_bytes());
        img[120..124].copy_from_slice(&0x40u32.to_be_bytes());
        img[128..140].copy_from_slice(b"test-release");
        let aux_start = AVB_HEADER_SIZE + auth_size;
        img[aux_start..aux_start + key_blob.len()].copy_from_slice(&key_blob);
        img[aux_start + desc_off..aux_start + desc_off + descs.len()].copy_from_slice(&descs);

        let total = img.len();
        let f = total - AVB_FOOTER_SIZE;
        img[f..f + 4].copy_from_slice(b"AVBf");
        img[f + 4..f + 8].copy_from_slice(&1u32.to_be_bytes());
        img[f + 12..f + 20].copy_from_slice(&2048u64.to_be_bytes());
        img[f + 20..f + 28].copy_from_slice(&0u64.to_be_bytes());
        img[f + 28..f + 36]
            .copy_from_slice(&((AVB_HEADER_SIZE + auth_size + aux_size) as u64).to_be_bytes());
        (img, key_blob)
    }

    fn pkcs1_der() -> Vec<u8> {
        hex(
            "308204a20201000282010100d35646a2bd9631843e1a986cdc78b69b6071bf610429ad2192c8f76385a47749678df3fffb42a4aa18fad9c6f98a25103421dafcff5e0bf968b1582b6a379121e6b30cd9db1189608512a944d7efcf617f070cb65d61c12c68cab8fa1c3df1bee4ad612d06a82fcf397c83da00262ddbcaf4a4945dc3d0534acb1a8ac3b5f9cfc7004ea86feb0538e3bb6a5f8db50c241fc1e7826ef8cd25fdbf82aab12dcca1891c1553b7a731ef65381890d470e86dfc17b214bab372b9ab9ad7aab852bd1d1050bbf7b10ec16412ed1893d6a4169b992d2fa16ffdf9095d3a4c743ccd5d58ca70a8b0752b8eec5c4a09ff9deb5fc66fc40447893555f573646e54a2204c7f020301000102820100340481605f2fcfc25012f5bf9dc8ac91b3fc6b71b2b79b60af237e18e5f524535204d3b10724512978fa8d8df72ff48d777779d259fcc90fbba02326947f56deb44d0ff5b3812e822e5ef880f4719766d5006435a2e883c6ad88705d47844bb383cfd522630814b479ded7095a8e0b2d9558000670c9d8c6179bc44db17c621f3aafca82b181b179626dad51b33d214ec5ce2d50ce5a519a56395814021fd05b7772d74c59130050e01a3144ef6fff1e0f3690496148e4cdcb0e1fda278c130973f4c94415c374c4c4981681ed2c38222db2ffdbd50711007613798f2b94a353d4bfe47853edfff20f2279323d4133caf8056ccb243a2e1c06c65b30ae1cd79102818100f24c6f6f5459987b3dcdd66c6ebd059437a8d943b1bf7b96d09339cf30898d56cd3431ccda5a548e8e275b2855f3844d07bea99739937f6f0ab98d37ba092fe7bf15b6e72e02541360efababb0dbaa88f0825683033a5991f46c22d628bce3ffb970de7d7296a61fed149bec69eca96b6e6a44b4281391b985a3ea2a976388c702818100df49a276fc1b82b018bf39b8eeb5ef1b93c7f11b9fbc3f506dd11b35a4295fa1737c5f84417f903c6142c5b4c941380a720b6fbde56334cee03c11ad73c91f2c394f81279215b3daa5e224a6735a7c4108a99e057a9abdbcf7765bfa952fad0f9e57a49d8e2b683bf7cb3cf6338b296105e2174be26b92a719e16e6bf20d16890281803d00a97daa0af4acf29e8441c08fae7be697883bd6e092c921b22f77ce8c931d2b84dc94ead49b3d58e4e7ba7c095761dd754f5557959f1be1e35d7e8e4409df9ae868a843992a79c68a10faa5086923190a77a57c86904e82ef46c60c73a2239c18a2ab8ad20af936c35d8e640cc58adabdbe966d10a03bc93dbf93019279b90281800d074ee38272587dcdf3da7a5ff35db04e3f2c62603fabb215b64dd023740690751c9cb62adc369e4f4e861ab66387d19435f69f2df34bf18643fb0413ed78542c43e75557c0cc6dc5a01c6359f7bda84dc917df59f80d7a29364ec7a04cd7dc4170fbb9f5c1b2a34d221ebc7ee56fd4a97337c8c5bd61213ef1587013ff8f81028180175e83235bb8d46e8f94c8f297fc02f583a3613fe33c6fe62736055767444f671f009623ae3de3d8ff209617ac1898ff466cca6f1831c6501d49d7ace668d7f6532a3a2f5281e337324cf78eb80e2fd0e966aaa853f4d557765cdbbb6d5e5bd63149ab3d41e195c191351d43d91eed263c3af031e71857b6cf0c076bf40fe04b",
        )
    }

    #[test]
    fn header_descriptors_footer_and_flags() {
        let (mut img, _) = sample_vbmeta(ALG_SHA256_RSA2048);
        let h = parse_header(&img).unwrap();
        assert_eq!(h.flags, 0x40);
        assert_eq!(h.rollback_index, 42);
        let ds = h.descriptors(&img).unwrap();
        assert_eq!(ds.len(), 5);
        match &ds[0].kind {
            AvbDescriptorKind::Property(p) => {
                assert_eq!(p.key, b"abcd");
                assert_eq!(p.value, b"hello");
            }
            _ => panic!("expected property"),
        }
        match &ds[1].kind {
            AvbDescriptorKind::Hash(hd) => {
                assert_eq!(hd.partition_name, b"system");
                assert_eq!(hd.salt, &[0xAA; 4]);
                assert_eq!(hd.digest.len(), 32);
                assert_eq!(hd.image_size, 12345);
            }
            _ => panic!("expected hash"),
        }
        match &ds[2].kind {
            AvbDescriptorKind::ChainPartition(c) => {
                assert_eq!(c.partition_name, b"boot_a");
                assert_eq!(c.public_key, &[0x11; 8]);
            }
            _ => panic!("expected chain"),
        }
        match &ds[3].kind {
            AvbDescriptorKind::KernelCmdline(k) => assert_eq!(k.cmdline, b"console=ttyMS"),
            _ => panic!("expected cmdline"),
        }
        assert!(matches!(ds[4].kind, AvbDescriptorKind::Unknown));
        assert!(has_footer(&img));
        assert_eq!(parse_footer(&img).unwrap().original_image_size, 2048);

        let nf = patch_flags(&mut img, 0x03 | 0x8000_0000).unwrap();
        assert_eq!(nf, 0x40 | 0x03 | 0x8000_0000);
        assert_eq!(parse_header(&img).unwrap().flags, nf);
    }

    #[test]
    fn malicious_sizes_and_descriptor_bounds_rejected() {
        let (base, _) = sample_vbmeta(ALG_SHA256_RSA2048);
        let mut b1 = base.clone();
        b1[12..20].copy_from_slice(&0xFFFF_FFFF_FFFF_0000u64.to_be_bytes());
        assert!(parse_header(&b1).is_err());
        let mut b2 = base.clone();
        b2[12..20].copy_from_slice(&0x7FFF_FFFFu64.to_be_bytes());
        assert!(parse_header(&b2).is_err());
        let mut b3 = base.clone();
        b3[48..56].copy_from_slice(&0xFFFFu64.to_be_bytes());
        assert!(parse_header(&b3).is_err());
        let mut b4 = base.clone();
        let dr = parse_header(&base).unwrap().descriptors_range();
        b4[dr.start + 8..dr.start + 16].copy_from_slice(&0xFFFFFFFFu64.to_be_bytes());
        assert!(parse_header(&b4).is_err());
        let mut b5 = base.clone();
        b5[4..8].copy_from_slice(&2u32.to_be_bytes());
        assert!(parse_header(&b5).is_err());
        // Hashtree tail overflow
        let mut descs_body = vec![0u8; 120];
        descs_body[104 - 16..108 - 16].copy_from_slice(&u32::MAX.to_be_bytes());
        let bad_d = wrap_desc(TAG_HASHTREE, &descs_body);
        let _ = parse_descriptor_blob(&bad_d, 0).unwrap_err();
    }

    #[test]
    fn sign_verify_and_tamper_detection() {
        let n = hex(TEST_N_HEX);
        let der = pkcs1_der();
        for alg in [ALG_SHA256_RSA2048, ALG_SHA512_RSA2048] {
            let (mut img, _) = sample_vbmeta(alg);
            assert!(verify_vbmeta_signature(&img).is_err());
            sign_vbmeta(&mut img, &der).unwrap();
            assert_eq!(
                verify_vbmeta_signature(&img).unwrap(),
                VbMetaSignatureStatus::Valid
            );
            assert_eq!(
                verify_vbmeta_signature_with_key(&img, &test_key_blob(&n)).unwrap(),
                VbMetaSignatureStatus::Valid
            );
            // Mutate aux byte -> hash mismatch
            let mut bad = img.clone();
            let last_aux = parse_header(&bad).unwrap().aux_block_range().end - 1;
            bad[last_aux] ^= 1;
            assert!(verify_vbmeta_signature(&bad).is_err());
            // Flags patched without re-sign -> verification fails, after re-sign passes
            patch_flags(&mut img, FLAG_VERIFICATION_DISABLED).unwrap();
            assert!(verify_vbmeta_signature(&img).is_err());
            sign_vbmeta(&mut img, &der).unwrap();
            assert_eq!(
                verify_vbmeta_signature(&img).unwrap(),
                VbMetaSignatureStatus::Valid
            );
        }
        let (unsigned, _) = sample_vbmeta(ALG_NONE);
        assert_eq!(
            verify_vbmeta_signature(&unsigned).unwrap(),
            VbMetaSignatureStatus::Unsigned
        );
    }

    #[test]
    fn disable_strip_and_synthetic_roundtrip() {
        let (mut img, _) = sample_vbmeta(ALG_SHA256_RSA2048);
        let old_total = img.len();
        assert!(parse_header(&img).is_ok());
        let patched = disable_verification(
            &mut img,
            FLAG_HASHTREE_DISABLED | FLAG_VERIFICATION_DISABLED,
        )
        .unwrap();
        assert_eq!(patched, 3);
        assert_eq!(parse_header(&img).unwrap().flags, 3);
        assert!(verify_vbmeta_signature(&img).is_err());

        // strip hash descriptors: auth block removed, descriptors dropped, header still parses
        let res = strip_hash_descriptors_len(&mut img).unwrap();
        assert!(res < old_total);
        let h2 = parse_header(&img[..res]).unwrap();
        assert_eq!(h2.auth_block_size, 0);
        assert_eq!(h2.hash_size, 0);
        assert_eq!(h2.signature_size, 0);
        let ds = h2.descriptors(&img[..res]).unwrap();
        assert!(ds.iter().all(|d| !matches!(
            d.kind,
            AvbDescriptorKind::Hash(_) | AvbDescriptorKind::Hashtree(_)
        )));
        // property / chain / cmdline / unknown remain
        assert_eq!(ds.len(), 4);

        // synthetic vbmeta with hash descriptors
        let syn = synthetic_vbmeta(FLAG_VERIFICATION_DISABLED, &["boot_a", "system_a"]).unwrap();
        let sh = parse_header(&syn).unwrap();
        assert_eq!(sh.flags, FLAG_VERIFICATION_DISABLED);
        assert_eq!(sh.required_libavb_version_major, 1);
        let sds = sh.descriptors(&syn).unwrap();
        assert_eq!(sds.len(), 2);
        match &sds[0].kind {
            AvbDescriptorKind::Hash(hd) => {
                assert_eq!(hd.partition_name, b"boot_a");
                assert_eq!(hd.hash_algorithm, "sha256");
            }
            _ => panic!("expected hash descriptor"),
        }
        // synthetic can be stripped (becomes empty aux) and re-parsed
        let mut syn2 = syn.clone();
        let n = strip_hash_descriptors_len(&mut syn2).unwrap();
        let h3 = parse_header(&syn2[..n]).unwrap();
        assert_eq!(h3.descriptors(&syn2[..n]).unwrap().len(), 0);
    }
}
