//! Android sparse image format: parsing, verification, and reverse generation (corresponding to AOSP `sparse_format.h`).
//!
//! A sparse image is Android's compact representation of very large partitions: "all-zero / repeated-fill" regions are described by
//! `DONT_CARE` / `FILL` chunks, and only `RAW` chunks carry real data. The host side (fastboot) must expand
//! each chunk back into a raw byte stream and write it to the device with block-wise `download` + `flash`; the bootloader keeps
//! the write offset across multiple `flash:<part>` calls, appending sequentially.
//!
//! This module has zero platform dependencies and can be tested independently:
//! - [`SparseImage::parse`]: strict parsing + validation (version / header size / block size / chunk structure / total block count consistency).
//! - [`SparseImage::verify_crc`]: CRC-32 verification of the **expanded** raw data as per the AOSP convention.
//! - [`SparseImage::write`]: encode any raw image as sparse (all-zero blocks -> `DONT_CARE`, uniformly filled blocks ->
//!   `FILL`, others -> `RAW`), and write a correct CRC-32 chunk; interoperable with native `simg2img` output.

pub const SPARSE_MAGIC: u32 = 0xed26ff3a;

const CHUNK_RAW: u16 = 0xCAC1;
const CHUNK_FILL: u16 = 0xCAC2;
const CHUNK_DONT_CARE: u16 = 0xCAC3;
const CHUNK_CRC32: u16 = 0xCAC4;

/// Fixed size of the sparse file header (AOSP `sparse_header`).
const FILE_HDR_SIZE: u16 = 28;
/// Fixed size of the sparse chunk header (AOSP `chunk_header`).
const CHUNK_HDR_SIZE: u16 = 12;

/// A semantic representation of a chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SparseChunk<'a> {
    /// A slice of raw data (taken directly from the image buffer, zero-copy)
    Raw(&'a [u8]),
    /// A 4-byte fill value + the total number of bytes after expanding this chunk
    Fill { value: u32, bytes: u64 },
    /// A don't-care region: a zero buffer must be downloaded and `flashed` to advance the write offset (in bytes)
    DontCare(u64),
    /// A CRC32 chunk (CRC-32 of the expanded raw data; used by the host for verification)
    Crc(u32),
}

struct ChunkMeta {
    ty: u16,
    /// RAW: the offset and length of the data within the image
    offset: usize,
    len: usize,
    /// The 4-byte value of FILL / CRC
    value: u32,
    /// The number of bytes after expanding FILL / DONT_CARE
    bytes: u64,
}

/// A parsed sparse image, providing per-chunk iteration and verification.
pub struct SparseImage<'a> {
    #[allow(dead_code)]
    data: &'a [u8],
    #[allow(dead_code)]
    blk_size: u32,
    chunks: Vec<ChunkMeta>,
    /// The checksum carried by the CRC32 chunk (if any)
    crc_value: Option<u32>,
}

impl<'a> SparseImage<'a> {
    /// Parse a sparse image.
    ///
    /// - `magic` mismatch -> [`SparseError::NotSparse`] (the caller should treat it as a raw image);
    /// - any other structural violation -> the corresponding [`SparseError`] (the caller should treat it as corrupt and report it).
    pub fn parse(data: &'a [u8]) -> Result<Self, SparseError> {
        if data.len() < FILE_HDR_SIZE as usize {
            return Err(SparseError::NotSparse);
        }
        let magic = rd_u32(data, 0);
        if magic != SPARSE_MAGIC {
            return Err(SparseError::NotSparse);
        }
        let major = rd_u16(data, 4);
        if major != 1 {
            return Err(SparseError::UnsupportedVersion(major));
        }
        let minor = rd_u16(data, 6);
        // AOSP currently defines only minor 0 / 1; higher versions are reserved and treated as unsupported.
        if minor > 1 {
            return Err(SparseError::UnsupportedVersion(minor));
        }
        let file_hdr_size = rd_u16(data, 8) as usize;
        let chunk_hdr_size = rd_u16(data, 10) as usize;
        if file_hdr_size < FILE_HDR_SIZE as usize || chunk_hdr_size < CHUNK_HDR_SIZE as usize {
            return Err(SparseError::BadHeader);
        }
        let blk_size = rd_u32(data, 12);
        // The spec requires the block size to be a power of two; a non-power-of-two is treated as corrupt (catching most structural errors).
        if blk_size == 0 || !blk_size.is_power_of_two() {
            return Err(SparseError::BadBlockSize(blk_size));
        }
        let total_blks = rd_u32(data, 16) as u64;
        let total_chunks = rd_u32(data, 20) as usize;
        // data[24..28] is the image_checksum field of the file header (modern AOSP tools set it to 0; the actual CRC is in the CRC32 chunk).

        let mut chunks = Vec::with_capacity(total_chunks);
        let mut pos = file_hdr_size;
        let mut blk_acc = 0u64;
        let mut crc_value = None;

        for _ in 0..total_chunks {
            if pos + chunk_hdr_size > data.len() {
                return Err(SparseError::Truncated);
            }
            let cty = rd_u16(data, pos);
            let chunk_sz = rd_u32(data, pos + 4) as u64;
            let total_sz = rd_u32(data, pos + 8) as usize;
            if total_sz < chunk_hdr_size || pos + total_sz > data.len() {
                return Err(SparseError::Truncated);
            }
            let bytes = chunk_sz * blk_size as u64;

            let meta = match cty {
                CHUNK_RAW => {
                    let dlen = total_sz - chunk_hdr_size;
                    if dlen != chunk_sz as usize * blk_size as usize {
                        return Err(SparseError::BadChunk);
                    }
                    let offset = pos + chunk_hdr_size;
                    ChunkMeta {
                        ty: cty,
                        offset,
                        len: dlen,
                        value: 0,
                        bytes,
                    }
                }
                CHUNK_FILL => {
                    if total_sz - chunk_hdr_size != 4 {
                        return Err(SparseError::BadChunk);
                    }
                    let value = rd_u32(data, pos + chunk_hdr_size);
                    ChunkMeta {
                        ty: cty,
                        offset: 0,
                        len: 0,
                        value,
                        bytes,
                    }
                }
                CHUNK_DONT_CARE => {
                    if total_sz != chunk_hdr_size {
                        return Err(SparseError::BadChunk);
                    }
                    ChunkMeta {
                        ty: cty,
                        offset: 0,
                        len: 0,
                        value: 0,
                        bytes,
                    }
                }
                CHUNK_CRC32 => {
                    if total_sz - chunk_hdr_size != 4 {
                        return Err(SparseError::BadChunk);
                    }
                    let value = rd_u32(data, pos + chunk_hdr_size);
                    crc_value = Some(value);
                    ChunkMeta {
                        ty: cty,
                        offset: 0,
                        len: 0,
                        value,
                        bytes: 0,
                    }
                }
                _ => return Err(SparseError::UnknownChunkType(cty)),
            };
            chunks.push(meta);
            blk_acc += chunk_sz;
            pos += total_sz;
        }

        // The sum of blocks occupied by all chunks must equal total_blks declared in the file header (catching truncation / forged headers).
        if blk_acc != total_blks {
            return Err(SparseError::BadHeader);
        }

        Ok(Self {
            data,
            blk_size,
            chunks,
            crc_value,
        })
    }

    /// Iterate over chunks one by one, for use by the flashing logic.
    pub fn chunks(&self) -> impl Iterator<Item = SparseChunk<'_>> {
        self.chunks.iter().map(|m| match m.ty {
            CHUNK_RAW => SparseChunk::Raw(&self.data[m.offset..m.offset + m.len]),
            CHUNK_FILL => SparseChunk::Fill {
                value: m.value,
                bytes: m.bytes,
            },
            CHUNK_DONT_CARE => SparseChunk::DontCare(m.bytes),
            CHUNK_CRC32 => SparseChunk::Crc(m.value),
            _ => unreachable!(),
        })
    }

    /// Total number of bytes in the expanded raw image (for logging / verification / progress bars).
    pub fn expanded_size(&self) -> u64 {
        self.chunks.iter().map(|m| m.bytes).sum()
    }

    /// Whether the image carries a CRC32 chunk.
    #[allow(dead_code)] // query capability for reverse-generation / verification scenarios, reserved for future command extensions
    pub fn has_crc(&self) -> bool {
        self.crc_value.is_some()
    }

    /// The expected CRC32 value carried by the image (returns `None` if there is no CRC chunk).
    #[allow(dead_code)]
    pub fn expected_crc(&self) -> Option<u32> {
        self.crc_value
    }

    /// Perform CRC-32 verification on the **expanded** raw data, consistent with the verification semantics of native `simg2img` output.
    ///
    /// - no CRC chunk -> return `Ok(())` directly (nothing to verify);
    /// - a CRC chunk is present and does not match -> [`SparseError::CrcMismatch`].
    ///
    /// Uses streaming expansion (without allocating an additional whole-image buffer): feeds the expanded bytes of each chunk into [`Crc32`].
    pub fn verify_crc(&self) -> Result<(), SparseError> {
        let expected = match self.crc_value {
            Some(v) => v,
            None => return Ok(()),
        };
        let mut crc = Crc32::new();
        let mut buf = [0u8; 4096];
        for chunk in self.chunks() {
            match chunk {
                SparseChunk::Raw(d) => crc.feed(d),
                SparseChunk::Fill { value, bytes } => {
                    fill_buf(&mut buf, value);
                    feed_repeated(&mut crc, &buf, bytes);
                }
                SparseChunk::DontCare(bytes) => {
                    feed_repeated(&mut crc, &[], bytes);
                }
                SparseChunk::Crc(_) => {}
            }
        }
        if crc.finalize() != expected {
            return Err(SparseError::CrcMismatch);
        }
        Ok(())
    }

    /// Stream-expand the sparse image into raw partition bytes written to `out`.
    ///
    /// `RAW` chunks are copied straight from the parsed slice; `FILL` / `DONT_CARE` chunks are
    /// written in 64 KiB blocks (no whole-partition buffer). When a CRC32 chunk is present, the
    /// CRC-32 of all expanded bytes is verified and a mismatch returns [`SparseError::CrcMismatch`].
    ///
    /// Returns the number of raw bytes written. Writing the stream to Fastboot/DA remains the
    /// caller's responsibility.
    pub fn expand_to<W: std::io::Write + ?Sized>(&self, out: &mut W) -> Result<u64, SparseError> {
        const BLOCK: usize = 64 * 1024;
        let mut total: u64 = 0;
        let has_crc = self.has_crc();
        let mut crc = Crc32::new();
        let mut fill_block = vec![0u8; BLOCK];
        let zero_block = vec![0u8; BLOCK];
        let write_block = |out: &mut W,
                           data: &[u8],
                           crc: &mut Crc32,
                           total: &mut u64|
         -> Result<(), SparseError> {
            out.write_all(data)
                .map_err(|e| SparseError::Io(e.to_string()))?;
            if has_crc {
                crc.feed(data);
            }
            *total += data.len() as u64;
            Ok(())
        };
        for chunk in self.chunks() {
            match chunk {
                SparseChunk::Raw(data) => {
                    for part in data.chunks(BLOCK) {
                        write_block(out, part, &mut crc, &mut total)?;
                    }
                }
                SparseChunk::Fill { value, bytes } => {
                    let pat = value.to_le_bytes();
                    for b in fill_block.chunks_exact_mut(4) {
                        b.copy_from_slice(&pat);
                    }
                    let mut remaining = bytes;
                    while remaining > 0 {
                        let n = remaining.min(BLOCK as u64) as usize;
                        write_block(out, &fill_block[..n], &mut crc, &mut total)?;
                        remaining -= n as u64;
                    }
                }
                SparseChunk::DontCare(bytes) => {
                    let mut remaining = bytes;
                    while remaining > 0 {
                        let n = remaining.min(BLOCK as u64) as usize;
                        write_block(out, &zero_block[..n], &mut crc, &mut total)?;
                        remaining -= n as u64;
                    }
                }
                SparseChunk::Crc(_) => {}
            }
        }
        if has_crc && crc.finalize() != self.expected_crc().unwrap_or(0) {
            return Err(SparseError::CrcMismatch);
        }
        Ok(total)
    }

    /// Re-split a large sparse image into multiple complete sparse pieces of <= `max_bytes` (aligned with AOSP `sparse_file_resparse`).
    ///
    /// Each returned piece is an **independently flashable** sparse byte stream: the piece header declares the absolute block count at the end of that piece,
    /// and from the second piece onward a `DONT_CARE` at the start skips the already-written region (on the device it advances the offset without flashing), while subsequent
    /// `RAW`/`FILL` chunks write to the correct offsets -- consistent with the official fastboot `Sending sparse N/M` piece mechanism.
    ///
    /// `max_bytes` should be the device's `max-download-size` (e.g., 256 MB); the accumulated packed bytes of chunks within a piece
    /// must not exceed it. Each piece carries its own CRC-32 chunk (covering that piece's expanded data).
    pub fn resparse(&self, max_bytes: usize) -> Result<Vec<Vec<u8>>, SparseError> {
        let bs = self.blk_size as u64;
        // If the total block count exceeds the u32 field (>4G blocks), it cannot be represented in the piece header; report an error early
        if self.expanded_size().div_ceil(bs) > u32::MAX as u64 {
            return Err(SparseError::BadHeader);
        }
        let mut pieces: Vec<Vec<u8>> = Vec::new();
        let mut cur: Vec<&ChunkMeta> = Vec::new();
        let mut cur_start_block = 0u64; // starting absolute block number of this piece
        let mut cur_end_block = 0u64; // absolute end of the blocks contained in this piece
        // Packed byte budget for the current piece: file header + trailing CRC chunk header + 4 bytes.
        // For non-first pieces (cur_start_block>0), build_piece writes an extra DONT_CARE
        // hole chunk header at the start (see `hole`); its CHUNK_HDR_SIZE must be counted in the budget, otherwise the piece may exceed
        // max_download_size by up to 12 bytes. The old implementation put this overhead inside the `!cur.is_empty()` branch, making
        // it always 0, i.e., dead code.
        let mut cur_bytes = piece_budget(cur_start_block);

        for m in &self.chunks {
            if m.ty == CHUNK_CRC32 {
                continue;
            }
            let packed = chunk_packed_len(m);
            // A single chunk whose packed size exceeds max_bytes cannot be subdivided (RAW is contiguous data); the device would reject the download,
            // so report an error early instead of silently generating an oversized piece.
            if packed > max_bytes {
                return Err(SparseError::BadChunk);
            }
            let blocks = m.bytes / bs;
            if !cur.is_empty() && cur_bytes + packed > max_bytes {
                pieces.push(build_piece(
                    self.data,
                    &cur,
                    cur_start_block,
                    cur_end_block,
                    self.blk_size,
                )?);
                cur.clear();
                cur_start_block = cur_end_block;
                cur_bytes = piece_budget(cur_start_block);
            }
            cur.push(m);
            cur_bytes += packed;
            cur_end_block += blocks;
        }
        if !cur.is_empty() {
            pieces.push(build_piece(
                self.data,
                &cur,
                cur_start_block,
                cur_end_block,
                self.blk_size,
            )?);
        }
        if pieces.is_empty() {
            // Empty image (only a CRC chunk): generate an empty piece (no data)
            pieces.push(build_piece(self.data, &[], 0, 0, self.blk_size)?);
        }
        Ok(pieces)
    }

    /// Encode the raw image `raw` into sparse format and append it to `out`.
    ///
    /// Encoding strategy (consistent with AOSP `make_sparse`):
    /// - all-zero block -> `DONT_CARE` (no data written);
    /// - every 4 bytes of the block have the same value -> `FILL` (write only the 4-byte fill value);
    /// - everything else -> `RAW` (write the real data).
    ///
    /// `block_size` must be a power of two (typically 4096); `raw` need not be length-aligned, and a trailing partial block is written as `RAW`
    /// with the actual bytes (that block's `chunk_sz` is still recorded as 1 block, keeping it self-consistent). The generated sparse carries a correct CRC-32 chunk.
    #[allow(dead_code)] // reverse-generation API: higher layers such as format/flashall wrap raw images as sparse as needed
    pub fn write(raw: &[u8], block_size: u32, out: &mut Vec<u8>) -> Result<(), SparseError> {
        if block_size == 0 || !block_size.is_power_of_two() {
            return Err(SparseError::BadBlockSize(block_size));
        }
        let bs = block_size as usize;
        if !bs.is_multiple_of(4) {
            return Err(SparseError::BadBlockSize(block_size));
        }

        // Pre-scan: count blocks (for the file header's total_chunks); the classification logic matches the writing below.
        let num_blocks = raw.len().div_ceil(bs);
        // If the partition block count exceeds the sparse file header's u32 field (>4G blocks), it cannot be represented; report an error early
        if num_blocks > u32::MAX as usize {
            return Err(SparseError::BadHeader);
        }
        let total_chunks = num_blocks + 1; // +1 for the trailing CRC32 chunk
        let total_blks = num_blocks as u32;

        // ---- file header ----
        out.extend_from_slice(&SPARSE_MAGIC.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes()); // major
        out.extend_from_slice(&0u16.to_le_bytes()); // minor
        out.extend_from_slice(&FILE_HDR_SIZE.to_le_bytes());
        out.extend_from_slice(&CHUNK_HDR_SIZE.to_le_bytes());
        out.extend_from_slice(&block_size.to_le_bytes());
        out.extend_from_slice(&total_blks.to_le_bytes());
        out.extend_from_slice(&(total_chunks as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // image checksum (unused)

        let mut crc = Crc32::new();
        let mut buf = [0u8; 4096];
        let mut offset = 0usize;
        while offset < raw.len() {
            let end = (offset + bs).min(raw.len());
            // Trailing partial block: zero-pad to a full block, ensuring the output is re-parseable and the expanded data is self-consistent
            // (each iteration handles exactly one block, so chunk_sz is always 1).
            // Use a local `full` inside the loop body to hold the tail block's padding buffer, avoiding cross-iteration overwrite that would trigger unused_assignments.
            let mut full = raw[offset..end].to_vec();
            let block_ref: &[u8] = if end - offset == bs {
                &raw[offset..end]
            } else {
                full.resize(bs, 0);
                &full
            };
            match classify(block_ref) {
                Class::Zero => {
                    write_chunk_header(out, CHUNK_DONT_CARE, 1, 0);
                    feed_repeated(&mut crc, &[], block_ref.len() as u64);
                }
                Class::Fill(value) => {
                    write_chunk_header(out, CHUNK_FILL, 1, 4);
                    out.extend_from_slice(&value.to_le_bytes());
                    fill_buf(&mut buf, value);
                    feed_repeated(&mut crc, &buf, block_ref.len() as u64);
                }
                Class::Raw => {
                    write_chunk_header(out, CHUNK_RAW, 1, block_ref.len() as u32);
                    out.extend_from_slice(block_ref);
                    crc.feed(block_ref);
                }
            }
            offset = end;
        }

        // ---- trailing CRC32 chunk ----
        write_chunk_header(out, CHUNK_CRC32, 0, 4);
        out.extend_from_slice(&crc.finalize().to_le_bytes());
        Ok(())
    }

    /// Encode "structural prefix + all zeros elsewhere" as a sparse covering the whole partition, and append it to `out`.
    ///
    /// Difference from [`Self::write`]: `prefix` contains only the structural blocks of the filesystem/layout (occupying memory the size of the **structural area**,
    /// not the whole partition), and all blocks after `prefix` up to `total_size` are treated as all-zero `DONT_CARE`.
    /// This way, scenarios such as format need not expand the whole partition image in memory, and the generated sparse's `expanded_size()`
    /// is exactly `total_size`; during flashing, DONT_CARE regions advance the write offset with zeros.
    ///
    /// Requirements: `prefix.len()` must be an integer multiple of `block_size`, and `total_size >= prefix.len()`.
    /// The generated sparse carries a correct CRC-32 chunk (covering the expanded data of the whole partition).
    ///
    /// `allow_dont_care`: whether to allow `CHUNK_DONT_CARE` to represent all-zero blocks.
    /// - `true`: zero blocks are written as DONT_CARE (skipped by the device, producing no write traffic), suitable for generic AOSP fastboot.
    /// - `false`: zero blocks are written as `CHUNK_FILL` (value 0, 4-byte payload) -- some devices (the local MediaTek LK /
    ///   fastbootd) have a fastboot implementation that **rejects DONT_CARE** (`Bogus chunk size for chunk type Dont
    ///   Care`); FILL-0 writes zeros, semantically equivalent and accepted by all implementations. Use `false` for format scenarios.
    pub fn write_partition_sparse(
        prefix: &[u8],
        block_size: u32,
        total_size: u64,
        out: &mut Vec<u8>,
        allow_dont_care: bool,
    ) -> Result<(), SparseError> {
        let bs = block_size as usize;
        if block_size == 0 || !block_size.is_power_of_two() || !bs.is_multiple_of(4) {
            return Err(SparseError::BadBlockSize(block_size));
        }
        if !prefix.len().is_multiple_of(bs) {
            return Err(SparseError::BadHeader);
        }
        let prefix_blocks = (prefix.len() / bs) as u32;
        let total_blocks_u64 = total_size.div_ceil(block_size as u64);
        // If the partition block count exceeds the sparse file header's u32 field (>4G blocks, e.g., 16 TB @ 4K), it cannot be represented; report an error early
        if total_blocks_u64 > u32::MAX as u64 {
            return Err(SparseError::BadHeader);
        }
        let total_blocks = total_blocks_u64 as u32;
        if prefix_blocks > total_blocks {
            return Err(SparseError::BadHeader);
        }
        let zero_blocks = total_blocks - prefix_blocks;

        // How expanded zero blocks participate in the CRC (FILL/DONT_CARE both have defined content, so both must be covered by the CRC)
        // Note: when zero blocks exist, there is one extra chunk (whether DONT_CARE or FILL is used).
        // ---- file header ----
        // chunk count = one per block in prefix (DONT_CARE/FILL/RAW) + one merged chunk for remaining zeros (if >0) + trailing CRC32
        let total_chunks = prefix_blocks + if zero_blocks > 0 { 1 } else { 0 } + 1;
        out.extend_from_slice(&SPARSE_MAGIC.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&FILE_HDR_SIZE.to_le_bytes());
        out.extend_from_slice(&CHUNK_HDR_SIZE.to_le_bytes());
        out.extend_from_slice(&block_size.to_le_bytes());
        out.extend_from_slice(&total_blocks.to_le_bytes());
        out.extend_from_slice(&total_chunks.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // image checksum (unused)

        let mut crc = Crc32::new();
        let mut fbuf = [0u8; 4096];

        // Classify and write each block within prefix
        for bi in 0..prefix_blocks as usize {
            let block = &prefix[bi * bs..bi * bs + bs];
            match classify(block) {
                Class::Zero => {
                    if allow_dont_care {
                        write_chunk_header(out, CHUNK_DONT_CARE, 1, 0);
                        feed_repeated(&mut crc, &[], bs as u64);
                    } else {
                        // Devices that do not support DONT_CARE: write zeros with FILL(0), semantically equivalent and accepted
                        write_chunk_header(out, CHUNK_FILL, 1, 4);
                        out.extend_from_slice(&0u32.to_le_bytes());
                        fill_buf(&mut fbuf, 0);
                        feed_repeated(&mut crc, &fbuf, bs as u64);
                    }
                }
                Class::Fill(value) => {
                    write_chunk_header(out, CHUNK_FILL, 1, 4);
                    out.extend_from_slice(&value.to_le_bytes());
                    fill_buf(&mut fbuf, value);
                    feed_repeated(&mut crc, &fbuf, bs as u64);
                }
                Class::Raw => {
                    write_chunk_header(out, CHUNK_RAW, 1, bs as u32);
                    out.extend_from_slice(block);
                    crc.feed(block);
                }
            }
        }

        // Remaining all-zero region: merge into one chunk (DONT_CARE or FILL(0), depending on allow_dont_care)
        if zero_blocks > 0 {
            let bytes = zero_blocks as u64 * block_size as u64;
            if allow_dont_care {
                write_chunk_header(out, CHUNK_DONT_CARE, zero_blocks, 0);
                feed_repeated(&mut crc, &[], bytes);
            } else {
                write_chunk_header(out, CHUNK_FILL, zero_blocks, 4);
                out.extend_from_slice(&0u32.to_le_bytes());
                fill_buf(&mut fbuf, 0);
                feed_repeated(&mut crc, &fbuf, bytes);
            }
        }

        // ---- trailing CRC32 chunk ----
        write_chunk_header(out, CHUNK_CRC32, 0, 4);
        out.extend_from_slice(&crc.finalize().to_le_bytes());
        Ok(())
    }
}

// ==================== internal helpers ====================

/// Block class (used by `write` for classification and compression decisions).
enum Class {
    /// All zeros
    Zero,
    /// Uniformly filled every 4 bytes (carrying a 4-byte value)
    Fill(u32),
    /// Contains real data
    Raw,
}

/// Determine which [`Class`] a block belongs to (all-zero / uniformly filled / raw).
fn classify(block: &[u8]) -> Class {
    debug_assert!(block.len().is_multiple_of(4));
    if block.iter().all(|&b| b == 0) {
        return Class::Zero;
    }
    let w0 = [block[0], block[1], block[2], block[3]];
    let mut i = 4;
    while i < block.len() {
        if block[i..i + 4] != w0[..] {
            return Class::Raw;
        }
        i += 4;
    }
    Class::Fill(u32::from_le_bytes(w0))
}

/// Write a chunk header (type / reserved / chunk_sz / total_sz).
/// `extra` is the number of data bytes following this chunk header (RAW: real data length; FILL/CRC32: 4; DONT_CARE: 0),
/// and must match the number of bytes actually written afterwards, otherwise the parser's `total_sz`-based location of the next chunk will be misaligned.
///
/// AOSP `chunk_header` is 12 bytes: `chunk_type(u16) + reserved1(u16) + chunk_sz(u32) + total_sz(u32)`,
/// so 2 bytes of `reserved1` must follow `chunk_type`; otherwise field misalignment makes it unparseable by [`SparseImage::parse`].
fn write_chunk_header(out: &mut Vec<u8>, ty: u16, chunk_sz: u32, extra: u32) {
    let total_sz = CHUNK_HDR_SIZE as u32 + extra;
    out.extend_from_slice(&ty.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved1
    out.extend_from_slice(&chunk_sz.to_le_bytes());
    out.extend_from_slice(&total_sz.to_le_bytes());
}

/// The packed byte count of a chunk in sparse format (header + data).
fn chunk_packed_len(m: &ChunkMeta) -> usize {
    match m.ty {
        CHUNK_RAW => CHUNK_HDR_SIZE as usize + m.len,
        CHUNK_FILL => CHUNK_HDR_SIZE as usize + 4,
        CHUNK_DONT_CARE => CHUNK_HDR_SIZE as usize,
        _ => CHUNK_HDR_SIZE as usize,
    }
}

/// Compute the initial packed byte budget for a single sparse piece.
///
/// The budget includes: file header (`FILE_HDR_SIZE`) + trailing CRC32 chunk header (`CHUNK_HDR_SIZE`) + 4-byte CRC
/// checksum. When the piece is not the first (`start_block > 0`), `build_piece` writes an extra DONT_CARE
/// hole chunk header at the start, so one additional `CHUNK_HDR_SIZE` must be reserved.
fn piece_budget(start_block: u64) -> usize {
    let mut b = FILE_HDR_SIZE as usize + CHUNK_HDR_SIZE as usize + 4;
    if start_block > 0 {
        b += CHUNK_HDR_SIZE as usize;
    }
    b
}

/// Assemble a sparse piece: file header + starting hole DONT_CARE (if not the first piece) + data chunks + CRC32 chunk.
///
/// `start_block` is the starting absolute block number of this piece in the original image (>0 for non-first pieces, with a DONT_CARE written first to skip);
/// `end_block` is the absolute block number where this piece ends, written to the file header's `total_blks` (the device uses it to verify full coverage).
fn build_piece(
    data: &[u8],
    chunks: &[&ChunkMeta],
    start_block: u64,
    end_block: u64,
    block_size: u32,
) -> Result<Vec<u8>, SparseError> {
    let bs = block_size as u64;
    let hole = if start_block > 0 { 1 } else { 0 };
    let total_chunks = hole + chunks.len() + 1; // +1 CRC

    let mut out = Vec::new();
    out.extend_from_slice(&SPARSE_MAGIC.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // major
    out.extend_from_slice(&0u16.to_le_bytes()); // minor
    out.extend_from_slice(&FILE_HDR_SIZE.to_le_bytes());
    out.extend_from_slice(&CHUNK_HDR_SIZE.to_le_bytes());
    out.extend_from_slice(&block_size.to_le_bytes());
    out.extend_from_slice(&(end_block as u32).to_le_bytes());
    out.extend_from_slice(&(total_chunks as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // checksum

    let mut crc = Crc32::new();
    let mut fbuf = [0u8; 4096];

    // Starting hole: DONT_CARE skips [0, start_block)
    if hole > 0 {
        let bytes = start_block * bs;
        write_chunk_header(&mut out, CHUNK_DONT_CARE, start_block as u32, 0);
        feed_repeated(&mut crc, &[], bytes);
    }

    for m in chunks {
        let blocks = (m.bytes / bs) as u32;
        match m.ty {
            CHUNK_RAW => {
                write_chunk_header(&mut out, CHUNK_RAW, blocks, m.len as u32);
                let chunk_data = &data[m.offset..m.offset + m.len];
                out.extend_from_slice(chunk_data);
                crc.feed(chunk_data);
            }
            CHUNK_FILL => {
                write_chunk_header(&mut out, CHUNK_FILL, blocks, 4);
                out.extend_from_slice(&m.value.to_le_bytes());
                fill_buf(&mut fbuf, m.value);
                feed_repeated(&mut crc, &fbuf, m.bytes);
            }
            CHUNK_DONT_CARE => {
                write_chunk_header(&mut out, CHUNK_DONT_CARE, blocks, 0);
                feed_repeated(&mut crc, &[], m.bytes);
            }
            _ => {}
        }
    }

    // Trailing CRC32 chunk
    write_chunk_header(&mut out, CHUNK_CRC32, 0, 4);
    out.extend_from_slice(&crc.finalize().to_le_bytes());
    Ok(out)
}

/// Fill `buf` with the 4-byte `value` (repeating the little-endian word).
fn fill_buf(buf: &mut [u8], value: u32) {
    let w = value.to_le_bytes();
    let mut i = 0;
    while i + 4 <= buf.len() {
        buf[i..i + 4].copy_from_slice(&w);
        i += 4;
    }
}

/// Feed `src` to `crc` repeatedly for `total` bytes (for the expanded bytes of FILL / DONT_CARE).
/// An empty `src` means feeding zeros.
fn feed_repeated(crc: &mut Crc32, src: &[u8], total: u64) {
    if src.is_empty() {
        let zeros = [0u8; 4096];
        let mut remaining = total;
        while remaining > 0 {
            let n = remaining.min(zeros.len() as u64) as usize;
            crc.feed(&zeros[..n]);
            remaining -= n as u64;
        }
        return;
    }
    let mut remaining = total;
    while remaining > 0 {
        let n = remaining.min(src.len() as u64) as usize;
        crc.feed(&src[..n]);
        remaining -= n as u64;
    }
}

/// Reasons for parse failure.
#[derive(Debug)]
pub enum SparseError {
    /// Not a sparse image (magic mismatch); should be treated as a raw image
    NotSparse,
    UnsupportedVersion(u16),
    BadHeader,
    BadBlockSize(u32),
    Truncated,
    BadChunk,
    UnknownChunkType(u16),
    /// CRC-32 verification failed (the image may be corrupt)
    CrcMismatch,
    /// Underlying writer failed while expanding.
    Io(String),
}

impl std::fmt::Display for SparseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SparseError::NotSparse => write!(f, "not a sparse image"),
            SparseError::UnsupportedVersion(v) => write!(f, "unsupported sparse version {v}"),
            SparseError::BadHeader => write!(f, "invalid sparse file header"),
            SparseError::BadBlockSize(b) => write!(f, "invalid sparse block size: {b}"),
            SparseError::Truncated => write!(f, "truncated sparse image"),
            SparseError::BadChunk => write!(f, "invalid sparse chunk structure"),
            SparseError::UnknownChunkType(t) => write!(f, "unknown sparse chunk type {t:#06x}"),
            SparseError::CrcMismatch => write!(
                f,
                "sparse image CRC-32 check failed (the image may be corrupt)"
            ),
            SparseError::Io(e) => write!(f, "sparse image write failed: {e}"),
        }
    }
}

impl std::error::Error for SparseError {}

pub use fs_toolkit_base::crc32::Crc32;

// ==================== byte-reading helpers ====================

#[inline]
fn rd_u16(d: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(d[off..off + 2].try_into().unwrap())
}

#[inline]
fn rd_u32(d: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(d[off..off + 4].try_into().unwrap())
}

// ==================== tests ====================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_zero_and_raw() {
        // Construction: 16 KiB non-uniform data + 16 KiB all-zero + 16 KiB uniform fill + 8 KiB tail (less than one block, partially filled).
        let mut raw: Vec<u8> = Vec::new();
        for i in 0..4096u32 {
            raw.extend_from_slice(&i.to_le_bytes());
        }
        raw.resize(raw.len() + 16384, 0); // all-zero
        let fill = vec![0xABu8; 16384]; // uniform fill
        raw.extend_from_slice(&fill);
        let tail = vec![0x12u8; 8192]; // tail (less than two blocks, but block-aligned: 8192 = 2*4096)
        raw.extend_from_slice(&tail);

        let mut out = Vec::new();
        SparseImage::write(&raw, 4096, &mut out).unwrap();
        let img = SparseImage::parse(&out).unwrap();
        assert_eq!(img.expanded_size(), raw.len() as u64);

        // Expand and compare
        let mut expanded = Vec::new();
        for c in img.chunks() {
            match c {
                SparseChunk::Raw(d) => expanded.extend_from_slice(d),
                SparseChunk::Fill { value, bytes } => {
                    let w = value.to_le_bytes();
                    let mut n = bytes;
                    while n > 0 {
                        expanded.extend_from_slice(&w);
                        n -= 4;
                    }
                }
                SparseChunk::DontCare(bytes) => expanded.resize(expanded.len() + bytes as usize, 0),
                SparseChunk::Crc(_) => {}
            }
        }
        assert_eq!(expanded, raw);
        // CRC self-consistency
        img.verify_crc().unwrap();
    }

    #[test]
    fn crc_matches_known_vector() {
        // CRC-32("123456789") = 0xCBF43926 (standard check vector).
        let mut crc = Crc32::new();
        crc.feed(b"123456789");
        assert_eq!(crc.finalize(), 0xCBF4_3926);
    }

    #[test]
    fn rejects_non_sparse() {
        assert!(matches!(
            SparseImage::parse(b"not a sparse image at all, just some bytes"),
            Err(SparseError::NotSparse)
        ));
    }

    #[test]
    fn structure_only_no_dontcare_tail() {
        // format speedup scenario: when total_size = prefix.len(), no DONT_CARE tail is generated;
        // the sparse contains only structural blocks (expanded_size == prefix.len(), not the whole partition).
        let mut raw = Vec::new();
        for i in 0..64u32 {
            raw.extend_from_slice(&i.to_le_bytes()); // non-zero structural block (RAW)
        }
        raw.resize(4096 * 8, 0); // 8 blocks: first non-zero RAW, the rest all-zero DONT_CARE
        let mut out = Vec::new();
        // Write structure only: total_size = raw.len(), not covering the rest of the "virtual partition"
        SparseImage::write_partition_sparse(&raw, 4096, raw.len() as u64, &mut out, true).unwrap();
        let img = SparseImage::parse(&out).unwrap();
        assert_eq!(img.expanded_size(), raw.len() as u64);
        img.verify_crc().unwrap();

        // Expanded content matches raw (DONT_CARE regions expand to zeros)
        let mut expanded = Vec::new();
        for c in img.chunks() {
            match c {
                SparseChunk::Raw(d) => expanded.extend_from_slice(d),
                SparseChunk::DontCare(b) => expanded.resize(expanded.len() + b as usize, 0),
                SparseChunk::Fill { value, bytes } => {
                    let w = value.to_le_bytes();
                    let mut n = bytes;
                    while n > 0 {
                        expanded.extend_from_slice(&w);
                        n -= 4;
                    }
                }
                SparseChunk::Crc(_) => {}
            }
        }
        assert_eq!(expanded, raw);

        // Control: the version covering the whole partition (larger total_size) should have an extra DONT_CARE tail
        let mut full = Vec::new();
        SparseImage::write_partition_sparse(&raw, 4096, 4096 * 16, &mut full, true).unwrap();
        let full_img = SparseImage::parse(&full).unwrap();
        assert_eq!(full_img.expanded_size(), 4096 * 16);
        full_img.verify_crc().unwrap();
    }

    #[test]
    fn write_partition_sparse_no_dont_care() {
        // Some devices (the local MediaTek LK/fastbootd) reject DONT_CARE blocks
        // ("Bogus chunk size for chunk type Dont Care"). When allow_dont_care=false,
        // all-zero blocks must be written as FILL(0), and the generated sparse contains no DONT_CARE chunks.
        let mut raw = Vec::new();
        for i in 0..8u32 {
            if i == 0 {
                for j in 0..1024u32 {
                    raw.extend_from_slice(&(i * 1024 + j).to_le_bytes());
                }
            } else {
                raw.resize(raw.len() + 4096, 0); // all-zero block
            }
        }
        let mut out = Vec::new();
        SparseImage::write_partition_sparse(&raw, 4096, raw.len() as u64, &mut out, false).unwrap();
        let img = SparseImage::parse(&out).unwrap();
        // There must be no DONT_CARE chunks
        for c in img.chunks() {
            assert!(!matches!(c, SparseChunk::DontCare(_)));
        }
        // Expanded content matches the original data (FILL(0) writing zeros == original zero block content)
        let mut expanded = Vec::new();
        for c in img.chunks() {
            match c {
                SparseChunk::Raw(d) => expanded.extend_from_slice(d),
                SparseChunk::Fill { value, bytes } => {
                    let w = value.to_le_bytes();
                    let mut n = bytes;
                    while n > 0 {
                        expanded.extend_from_slice(&w);
                        n -= 4;
                    }
                }
                SparseChunk::DontCare(_) => panic!("DONT_CARE should not appear"),
                SparseChunk::Crc(_) => {}
            }
        }
        assert_eq!(expanded, raw);
        img.verify_crc().unwrap();
    }

    #[test]
    fn resparse_pieces_consistent() {
        // Construct 64 blocks of data: alternating non-zero RAW segments and all-zero segments (including FILL), forcing resparse to split
        let mut raw = Vec::new();
        for i in 0..64u32 {
            // Per block: first 16 blocks non-zero (RAW), middle all-zero, last 16 blocks uniformly filled
            if i < 16 {
                for j in 0..1024u32 {
                    raw.extend_from_slice(&(i * 1024 + j).to_le_bytes());
                }
            } else if i >= 48 {
                raw.extend_from_slice(&vec![0xCDu8; 4096]);
            } else {
                raw.resize(raw.len() + 4096, 0);
            }
        }
        let mut out = Vec::new();
        SparseImage::write(&raw, 4096, &mut out).unwrap();
        let img = SparseImage::parse(&out).unwrap();
        assert_eq!(img.expanded_size(), raw.len() as u64);

        // Force multiple pieces with a very small max_bytes (64 blocks, 262 KB expanded / 48 KB budget -> at least 2 pieces)
        let pieces = img.resparse(48 * 1024).unwrap();
        assert!(
            pieces.len() >= 2,
            "expected at least 2 pieces, got {}",
            pieces.len()
        );

        // Each piece is an independently parseable sparse
        for (i, piece) in pieces.iter().enumerate() {
            let pimg = SparseImage::parse(piece)
                .unwrap_or_else(|e| panic!("piece {} failed to parse: {e}", i + 1));
            pimg.verify_crc()
                .unwrap_or_else(|e| panic!("piece {} failed CRC check: {e}", i + 1));
            // Each piece's packed size stays within budget (slight overshoot allowed: a single chunk exceeding max cannot be split further)
            assert!(
                piece.len() <= 48 * 1024 + 4096,
                "piece {} is too large: {}",
                i + 1,
                piece.len()
            );
        }

        // Simulate device-side behavior: parse each sparse piece and write to the partition (DONT_CARE holes skipped without writing, RAW/FILL written at absolute offsets)
        let mut partition = vec![0u8; raw.len()];
        for piece in &pieces {
            let pimg = SparseImage::parse(piece).unwrap();
            let mut off = 0usize;
            for c in pimg.chunks() {
                match c {
                    SparseChunk::Raw(d) => {
                        partition[off..off + d.len()].copy_from_slice(d);
                        off += d.len();
                    }
                    SparseChunk::DontCare(b) => {
                        off += b as usize; // hole: skip, do not write
                    }
                    SparseChunk::Fill { value, bytes } => {
                        let w = value.to_le_bytes();
                        let mut n = bytes;
                        let mut pos = off;
                        while n > 0 {
                            partition[pos..pos + 4].copy_from_slice(&w);
                            pos += 4;
                            n -= 4;
                        }
                        off += bytes as usize;
                    }
                    SparseChunk::Crc(_) => {}
                }
            }
        }
        assert_eq!(partition, raw);
    }

    #[test]
    fn expand_to_matches_raw_and_checks_crc() {
        // Build raw with all-zero, fill, and random regions so write() emits DONT_CARE/FILL/RAW.
        let bs = 4096usize;
        let mut raw = vec![0u8; bs * 12];
        raw[bs * 2..bs * 5].fill(0x5A);
        for (i, b) in raw[bs * 8..bs * 12].iter_mut().enumerate() {
            *b = (i * 17 + 3) as u8;
        }
        let mut sparse_bytes = Vec::new();
        SparseImage::write(&raw, bs as u32, &mut sparse_bytes).unwrap();
        let img = SparseImage::parse(&sparse_bytes).unwrap();
        let mut out = Vec::new();
        let n = img.expand_to(&mut out).unwrap();
        assert_eq!(n, raw.len() as u64);
        assert_eq!(out, raw);
        // CRC mismatch: corrupt the last 4 bytes (CRC chunk value) when a CRC chunk exists.
        if img.has_crc() {
            let mut bad = sparse_bytes.clone();
            let len = bad.len();
            bad[len - 1] ^= 0xFF;
            // Reparse may still succeed; expanding must report CRC mismatch.
            if let Ok(img2) = SparseImage::parse(&bad) {
                let mut sink = Vec::new();
                assert!(matches!(
                    img2.expand_to(&mut sink),
                    Err(SparseError::CrcMismatch)
                ));
            }
        }
        // Write error propagates as SparseError::Io
        struct FailWriter;
        impl std::io::Write for FailWriter {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("boom"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        assert!(matches!(
            img.expand_to(&mut FailWriter),
            Err(SparseError::Io(_))
        ));
    }
}
