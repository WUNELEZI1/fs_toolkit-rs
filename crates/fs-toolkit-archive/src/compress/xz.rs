//! Pure Rust xz container parsing + LZMA2 decompression, zero external dependencies.
//!
//! xz stream: 12-byte stream header -> several Blocks -> Index -> 12-byte stream footer.
//! Block header contains the filter chain: LZMA2 (0x21) plus optional BCJ / Delta filters.
//! LZMA2 chunk: 0x00 ends; 0x01/0x02 uncompressed blocks; 0x80..=0xFF LZMA compressed blocks.
//!
//! Current implementation: fully parses the xz container and LZMA2 uncompressed blocks; LZMA compressed blocks are
//! decoded by `lzma2_lzma_chunk` (see the LZMA decoder in the same file).

use fs_toolkit_base::error::{Error, Result};

use crate::compress::bcj;

const STREAM_MAGIC: &[u8; 6] = &[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
const FOOTER_MAGIC: &[u8; 2] = b"YZ";

/// Decompress an xz stream, returning all concatenated block data.
pub fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 24 {
        return Err(Error::msg("xz: data too short"));
    }
    if &data[0..6] != STREAM_MAGIC {
        return Err(Error::msg("xz: stream header bad magic"));
    }
    // stream flags CRC verification (CRC32 of the 2 flag bytes)
    let flags = &data[6..8];
    let want_flag_crc = u32::from_le_bytes(data[8..12].try_into().unwrap());
    let mut fc = fs_toolkit_base::crc32::Crc32::new();
    fc.feed(flags);
    if fc.finalize() != want_flag_crc {
        return Err(Error::msg("xz: stream header flags CRC error"));
    }
    let check_type = flags[1] & 0x0F;

    let mut pos = 12usize;
    let mut out = Vec::new();
    // parse blocks one by one until Index (first byte 0x00).
    while pos < data.len() {
        if data[pos] == 0x00 {
            break; // Index begins
        }
        let (filters, hdr_end) = parse_block_header(data, pos)?;
        pos = hdr_end;

        if filters.is_empty() {
            return Err(Error::msg("xz: block has no filter"));
        }
        let last = filters.last().unwrap();
        if last.id != 0x21 {
            return Err(Error::msg(format!(
                "xz: last filter must be LZMA2, got 0x{:X}",
                last.id
            )));
        }
        if last.props.len() != 1 {
            return Err(Error::msg("xz: LZMA2 filter properties must be 1 byte"));
        }
        let dict_size = lzma2_dict_size(last.props[0]);
        // Validate non-last filters (BCJ / Delta) and their properties up front.
        let mut pre_filters: Vec<(u64, u32, &[u8])> = Vec::with_capacity(filters.len() - 1);
        for f in &filters[..filters.len() - 1] {
            let fid = f.id as u64;
            let align = bcj::alignment(fid)?;
            let start_offset = if fid == bcj::FILTER_DELTA {
                if f.props.len() != 1 {
                    return Err(Error::msg("xz: delta filter properties must be 1 byte"));
                }
                0u32
            } else {
                match f.props.len() {
                    0 => 0u32,
                    4 => u32::from_le_bytes(f.props.as_slice().try_into().unwrap()),
                    n => {
                        return Err(Error::msg(format!(
                            "xz: filter 0x{:X} properties size {n} invalid",
                            fid
                        )));
                    }
                }
            };
            if !start_offset.is_multiple_of(align) {
                return Err(Error::msg(format!(
                    "xz: filter 0x{:X} start offset {start_offset} not aligned to {align}",
                    fid
                )));
            }
            pre_filters.push((fid, start_offset, &f.props));
        }

        // Decoder chain order: last filter first (LZMA2), then earlier filters in reverse.
        let (mut decoded, consumed) = lzma2_decompress(&data[pos..], dict_size)?;
        for &(id, start_offset, props) in pre_filters.iter().rev() {
            bcj::decode(id, start_offset, props, &mut decoded)?;
        }
        out.extend_from_slice(&decoded);
        pos += consumed;

        // block padded to 4-byte alignment + check field
        pos = align4(pos);
        pos += check_size(check_type);
        if pos > data.len() {
            return Err(Error::msg("xz: block out of bounds"));
        }
    }
    // stream footer verification (12 bytes): magic "YZ" + stream flags + backward size + CRC32.
    // not verifying would let a truncated/corrupt xz stream be silently returned as a normal decompression result.
    if data.len() < 12 || &data[data.len() - 2..] != FOOTER_MAGIC {
        return Err(Error::msg("xz: stream footer magic missing or mismatched"));
    }
    let footer_flags = &data[data.len() - 4..data.len() - 2];
    if footer_flags != flags {
        return Err(Error::msg(
            "xz: footer stream flags inconsistent with stream header",
        ));
    }
    // footer CRC32 covers backward_size(4) + stream_flags(2), 6 bytes total.
    let want_crc = u32::from_le_bytes(data[data.len() - 12..data.len() - 8].try_into().unwrap());
    let mut fc = fs_toolkit_base::crc32::Crc32::new();
    fc.feed(&data[data.len() - 8..data.len() - 2]);
    if fc.finalize() != want_crc {
        return Err(Error::msg("xz: footer CRC32 check failed"));
    }
    Ok(out)
}

#[derive(Debug, Clone)]
struct Filter {
    id: u32,
    props: Vec<u8>,
}

/// Parse the Block Header, returning (filter list, header end offset).
fn parse_block_header(data: &[u8], pos: usize) -> Result<(Vec<Filter>, usize)> {
    let hsize = ((data[pos] as usize) + 1) * 4;
    if pos + hsize > data.len() {
        return Err(Error::msg("xz: block header out of bounds"));
    }
    let hdr = &data[pos..pos + hsize];
    let flags = hdr[1];
    let nfilters = (flags & 0x03) as usize + 1;
    let mut p = 2usize;
    // optional size field (not used by this implementation, skipped)
    if flags & 0x40 != 0 {
        p = skip_varint(hdr, p)?;
    }
    if flags & 0x80 != 0 {
        p = skip_varint(hdr, p)?;
    }
    let mut filters = Vec::with_capacity(nfilters);
    for _ in 0..nfilters {
        let (id, np) = read_varint(hdr, p)?;
        p = np;
        let (psize, np2) = read_varint(hdr, p)?;
        p = np2;
        let end = p + psize as usize;
        if end > hsize - 4 {
            return Err(Error::msg("xz: filter props out of bounds"));
        }
        filters.push(Filter {
            id,
            props: hdr[p..end].to_vec(),
        });
        p = end;
    }
    // the 4 bytes at the end of the header before CRC32 are padding (this implementation does not verify header CRC).
    Ok((filters, pos + hsize))
}

fn read_varint(data: &[u8], mut p: usize) -> Result<(u32, usize)> {
    let mut v = 0u32;
    let mut shift = 0;
    loop {
        let b = *data
            .get(p)
            .ok_or_else(|| Error::msg("xz: varint truncated"))?;
        p += 1;
        v |= ((b & 0x7F) as u32) << shift;
        if b & 0x80 == 0 {
            return Ok((v, p));
        }
        shift += 7;
        if shift >= 28 {
            return Err(Error::msg("xz: varint overflow"));
        }
    }
}

fn skip_varint(data: &[u8], p: usize) -> Result<usize> {
    Ok(read_varint(data, p)?.1)
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn check_size(check_type: u8) -> usize {
    match check_type {
        0x00 => 0,
        0x01 => 4,  // CRC32
        0x04 => 8,  // CRC64
        0x0A => 32, // SHA256
        _ => 0,
    }
}

/// LZMA2 props byte -> dictionary size.
fn lzma2_dict_size(prop: u8) -> u32 {
    if prop >= 40 {
        return 0xFFFF_FFFF;
    }
    (2 | (prop & 1) as u32) << (prop / 2 + 11)
}

/// Decode LZMA2 data (up to the 0x00 end marker), returning (output, bytes consumed).
///
/// LZMA2 chunk semantics (AOSP/xz spec):
/// - 0x00: end; 0x01: uncompressed block; 0x02: uncompressed block + dictionary reset;
/// - 0x80..=0xFF: LZMA compressed block, where `(ctrl >> 5) & 3` is the reset mode:
///   0=continue, 1=reset state, 2=reset state+properties, 3=reset dictionary again.
///
/// probability state continues across chunks (unless reset); dictionary reset in this implementation does not clear the history output,
/// because the encoder after a reset will not generate matches pointing to pre-reset data; keeping history does not affect correctness.
fn lzma2_decompress(data: &[u8], _dict_size: u32) -> Result<(Vec<u8>, usize)> {
    use crate::compress::lzma::LzmaState;

    let mut pos = 0usize;
    let mut out = Vec::new();
    // default properties lc=3 lp=0 pb=2; the first compressed block usually overrides this with a props reset.
    let mut state = LzmaState::new(3, 0, 2)?;

    loop {
        let ctrl = *data
            .get(pos)
            .ok_or_else(|| Error::msg("xz: LZMA2 data missing end marker"))?;
        pos += 1;
        if ctrl == 0x00 {
            break;
        }
        if ctrl == 0x01 || ctrl == 0x02 {
            // uncompressed block: 2-byte big-endian (size-1)
            let n = u16::from_be_bytes(
                data.get(pos..pos + 2)
                    .ok_or_else(|| Error::msg("xz: LZMA2 uncompressed block length truncated"))?
                    .try_into()
                    .unwrap(),
            ) as usize
                + 1;
            pos += 2;
            let end = pos
                .checked_add(n)
                .ok_or_else(|| Error::msg("xz: length overflow"))?;
            if end > data.len() {
                return Err(Error::msg("xz: LZMA2 uncompressed block out of bounds"));
            }
            out.extend_from_slice(&data[pos..end]);
            pos = end;
            continue;
        }
        if ctrl < 0x80 {
            return Err(Error::msg(format!(
                "xz: invalid LZMA2 control byte 0x{ctrl:02X}"
            )));
        }

        let reset_mode = (ctrl >> 5) & 0x3;
        let size_lo = u16::from_be_bytes(
            data.get(pos..pos + 2)
                .ok_or_else(|| Error::msg("xz: LZMA2 size field truncated"))?
                .try_into()
                .unwrap(),
        ) as usize;
        // unpacked_size = ((ctrl & 0x1F) << 16 | size_lo) + 1 (the +1 applies to the whole concatenated value).
        let unpacked_size = ((((ctrl & 0x1F) as usize) << 16) | size_lo) + 1;
        pos += 2;

        // field order (LZMA2 spec): ctrl -> unpacked_size(2) -> packed_size(2)
        // -> props byte (only reset_mode>=2) -> compressed data.
        let csize = u16::from_be_bytes(
            data.get(pos..pos + 2)
                .ok_or_else(|| Error::msg("xz: LZMA2 compressed block length truncated"))?
                .try_into()
                .unwrap(),
        ) as usize
            + 1;
        pos += 2;

        // reset_mode>=1 resets probability state; >=2 also carries a new property byte (after packed_size).
        if reset_mode >= 1 {
            let (lc, lp, pb) = if reset_mode >= 2 {
                let props = *data
                    .get(pos)
                    .ok_or_else(|| Error::msg("xz: LZMA2 props truncated"))?
                    as u32;
                pos += 1;
                if props >= 9 * 5 * 5 {
                    return Err(Error::msg("xz: LZMA2 props invalid"));
                }
                let lc = props % 9;
                let lp = (props / 9) % 5;
                let pb = props / (9 * 5);
                if lc + lp > 4 {
                    return Err(Error::msg(format!("xz: LZMA2 lc+lp invalid ({lc}+{lp})")));
                }
                (lc, lp, pb)
            } else {
                state.props()
            };
            state.reset(lc, lp, pb)?;
        }

        let cend = pos
            .checked_add(csize)
            .ok_or_else(|| Error::msg("xz: length overflow"))?;
        if cend > data.len() {
            return Err(Error::msg("xz: LZMA2 compressed block out of bounds"));
        }

        let target = out
            .len()
            .checked_add(unpacked_size)
            .ok_or_else(|| Error::msg("xz: decompression target length overflow"))?;
        state.decode(&data[pos..cend], target, &mut out)?;
        pos = cend;
    }
    Ok((out, pos))
}

/// xz container compression (LZMA2 filter + CRC32 check). For boot xz ramdisk repacking.
///
/// Output is a complete xz stream with a single Block (stream header -> block -> index -> footer),
/// decodable by any standard xz implementation (xz -d / Python lzma / 7z).
pub fn compress(data: &[u8]) -> Result<Vec<u8>> {
    use crate::compress::lzma::LzmaEncoder;

    // check type 0x01 = CRC32
    let flags: [u8; 2] = [0x00, 0x01];
    let mut out = Vec::with_capacity(data.len() / 2 + 128);

    // --- stream header ---
    out.extend_from_slice(STREAM_MAGIC);
    out.extend_from_slice(&flags);
    out.extend_from_slice(&crc32(&flags).to_le_bytes());

    // --- block header (size byte + flags/filter/props + CRC32) ---
    let dict_prop: u8 = 22; // 8 MiB dictionary
    let mut bh = Vec::with_capacity(8);
    bh.push(0x00); // block flags: 1 filter, no size field
    bh.push(0x21); // filter id = LZMA2
    bh.push(0x01); // props size = 1
    bh.push(dict_prop);
    while (bh.len() + 1) % 4 != 0 {
        bh.push(0x00);
    }
    // total size = size byte(1) + content + CRC32(4), and must be a multiple of 4
    let hsize = bh.len() + 1 + 4;
    let mut hdr = Vec::with_capacity(hsize);
    hdr.push((hsize / 4 - 1) as u8);
    hdr.extend_from_slice(&bh);
    hdr.extend_from_slice(&crc32(&hdr.clone()).to_le_bytes());
    out.extend_from_slice(&hdr);

    // --- block data：LZMA2 chunks ---
    let data_start = out.len();
    const CHUNK: usize = 64 << 10;
    let mut first = true;
    let mut prev_byte = 0u8;
    for chunk in data.chunks(CHUNK) {
        let mut enc = LzmaEncoder::new(3, 0, 2)?;
        let packed = enc.compress_block(chunk, prev_byte)?;
        // LZMA2's packed_size field is u16 (max 65536); fall back to an uncompressed block when over the limit or not compressible.
        if packed.len() > 0x1_0000 || packed.len() >= chunk.len() {
            let ctrl = if first { 0x01 } else { 0x02 }; // 0x01 also performs a dictionary reset
            out.push(ctrl);
            let n = chunk.len() - 1;
            out.extend_from_slice(&(n as u16).to_be_bytes());
            out.extend_from_slice(chunk);
        } else {
            let unpacked_minus1 = chunk.len() - 1;
            // ctrl bit7=1 (LZMA); bit5=state reset; bit6=new props.
            // the first chunk also needs a dictionary reset (reset mode 3 = 0xE0, where the prev byte is always treated as 0);
            // later chunks use mode 2 (0xC0, no dictionary reset), prev byte carries the previous chunk's last byte,
            // consistent with liblzma's history view -- otherwise literal context would be misaligned.
            let reset_bits: u8 = if first { 0x60 } else { 0x40 };
            let ctrl = 0x80u8 | reset_bits | (((unpacked_minus1 >> 16) & 0x1F) as u8);
            out.push(ctrl);
            out.extend_from_slice(&((unpacked_minus1 & 0xFFFF) as u16).to_be_bytes());
            out.extend_from_slice(&((packed.len() - 1) as u16).to_be_bytes());
            out.push(enc.props_byte());
            out.extend_from_slice(&packed);
        }
        first = false;
        prev_byte = chunk[chunk.len() - 1];
    }
    out.push(0x00); // LZMA2 end marker
    let compressed_len = out.len() - data_start;

    // block padding to 4-byte alignment (not counted in unpadded size)
    while out.len() % 4 != 0 {
        out.push(0x00);
    }
    // check: CRC32(original data)
    out.extend_from_slice(&crc32(data).to_le_bytes());

    // index records Unpadded_Size = block header + compressed data + check (excluding padding)
    let unpadded_block_len = hsize + compressed_len + 4;

    // --- index ---
    let index_start = out.len();
    out.push(0x00); // index indicator
    push_varint(&mut out, 1); // record count
    push_varint(&mut out, unpadded_block_len as u32);
    push_varint(&mut out, data.len() as u32);
    while out.len() % 4 != 0 {
        out.push(0x00);
    }
    let index_len = out.len() - index_start + 4;
    out.extend_from_slice(&crc32(&out[index_start..]).to_le_bytes());

    // --- footer ---
    // CRC32 covers Backward Size(4) + Stream Flags(2), 6 bytes total (xz spec 5.2.1.2).
    let backward_size = (index_len / 4 - 1) as u32;
    let mut ftr = Vec::with_capacity(6);
    ftr.extend_from_slice(&backward_size.to_le_bytes());
    ftr.extend_from_slice(&flags);
    out.extend_from_slice(&crc32(&ftr).to_le_bytes());
    out.extend_from_slice(&ftr);
    out.extend_from_slice(b"YZ");
    Ok(out)
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = fs_toolkit_base::crc32::Crc32::new();
    c.feed(data);
    c.finalize()
}

fn push_varint(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dict_size_table() {
        assert_eq!(lzma2_dict_size(22), 1 << 23);
        assert_eq!(lzma2_dict_size(40), 0xFFFF_FFFF);
    }

    #[test]
    fn lzma2_uncompressed_chunk() {
        // uncompressed block: ctrl=0x01, size-1=4(BE), "abcd", end 0x00
        let mut data = vec![0x01];
        data.extend_from_slice(&3u16.to_be_bytes());
        data.extend_from_slice(b"abcd");
        data.push(0x00);
        let (out, used) = lzma2_decompress(&data, 1 << 20).unwrap();
        assert_eq!(out, b"abcd");
        assert_eq!(used, data.len());
    }

    #[test]
    fn xz_container_uncompressed() {
        // hand-build an xz stream (with a non-compressed LZMA2 block).
        // stream header: magic + flags(check type=0x01 CRC32) + CRC32(flags)
        let flags: [u8; 2] = [0x00, 0x01];
        let mut fc = fs_toolkit_base::crc32::Crc32::new();
        fc.feed(&flags);
        let mut stream = Vec::new();
        stream.extend_from_slice(STREAM_MAGIC);
        stream.extend_from_slice(&flags);
        stream.extend_from_slice(&fc.finalize().to_le_bytes());

        // Block header: hsize=12 -> first byte (12/4-1)=2; flags=0x01 (1 filter);
        // flags=0x00 (1 filter); filter: id=0x21(varint), props_size=1, props=0x16(dict 8MiB); padding; CRC32 placeholder.
        let mut bh = vec![0x02, 0x00, 0x21, 0x01, 0x16, 0x00];
        bh.extend_from_slice(&0u32.to_le_bytes()); // header CRC placeholder (not verified by this implementation)
        debug_assert_eq!(bh.len(), 10); // need 12
        bh.resize(12, 0);
        stream.extend_from_slice(&bh);

        stream.push(0x01); // LZMA2 uncompressed block
        stream.extend_from_slice(&3u16.to_be_bytes());
        stream.extend_from_slice(b"abcd");
        stream.push(0x00); // LZMA2 end
        // block padding to 4 + CRC32 check(4)
        while stream.len() % 4 != 0 {
            stream.push(0);
        }
        stream.extend_from_slice(&0u32.to_le_bytes());
        // Index + footer are deliberately omitted: once footer verification is on, a stream missing the footer must be rejected,
        // not silently returned as a normal decompression result (silent error). Real valid streams are covered by
        // xz_real_lzma2_compressed / xz_compress_roundtrip_short.
        assert!(
            decompress(&stream).is_err(),
            "invalid xz stream missing footer should be rejected"
        );
    }

    /// Python lzma.compress(..., FORMAT_XZ, CHECK_CRC32, FILTER_LZMA2 preset=6|EXTREME)。
    /// Cover a real LZMA compressed block (dynamic probabilities, matches, reps).
    #[test]
    fn xz_real_lzma2_compressed() {
        let xz: &[u8] = &[
            0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36, 0x02, 0x00,
            0x21, 0x01, 0x16, 0x00, 0x00, 0x00, 0x74, 0x2f, 0xe5, 0xa3, 0xe0, 0x03, 0x83, 0x00,
            0x38, 0x5d, 0x00, 0x2a, 0x1a, 0x08, 0xa2, 0x03, 0x25, 0x66, 0xf1, 0x4b, 0x78, 0xc5,
            0xa2, 0x05, 0xff, 0x2e, 0xe6, 0xd9, 0xd2, 0x20, 0x1a, 0xad, 0x34, 0xf8, 0xe2, 0x1d,
            0xe8, 0x41, 0x36, 0xfa, 0xdc, 0x06, 0x69, 0xbb, 0x3c, 0xe4, 0x10, 0x34, 0x27, 0x09,
            0xeb, 0xb3, 0x66, 0xe3, 0xed, 0x37, 0x98, 0xed, 0x92, 0xad, 0xd5, 0x27, 0x3c, 0xc8,
            0x10, 0xc0, 0x00, 0x00, 0xe6, 0x4a, 0x66, 0xb0, 0x00, 0x01, 0x50, 0x84, 0x07, 0x00,
            0x00, 0x00, 0xc1, 0xf2, 0x6a, 0x16, 0x3e, 0x30, 0x0d, 0x8b, 0x02, 0x00, 0x00, 0x00,
            0x00, 0x01, 0x59, 0x5a,
        ];
        let expect = b"The quick brown fox jumps over the lazy dog. ".repeat(20);
        let out = decompress(xz).unwrap();
        assert_eq!(out, expect);
    }

    #[test]
    fn xz_compress_roundtrip_short() {
        let data = b"The quick brown fox jumps over the lazy dog. ".repeat(20);
        let xz = compress(&data).unwrap();
        assert_eq!(&xz[0..6], STREAM_MAGIC);
        assert_eq!(&xz[xz.len() - 2..], b"YZ");
        let out = decompress(&xz).unwrap();
        assert_eq!(out, data);
        assert!(xz.len() < data.len(), "repetitive text should compress");
    }

    #[test]
    fn xz_compress_roundtrip_multichunk() {
        // > 64 KiB triggers multiple LZMA2 chunks.
        let mut data = Vec::new();
        for i in 0..6000 {
            data.extend_from_slice(format!("line {i}: cpio entry payload text\n").as_bytes());
        }
        let xz = compress(&data).unwrap();
        assert_eq!(decompress(&xz).unwrap(), data);
    }

    #[test]
    fn xz_compress_roundtrip_incompressible() {
        // high-entropy data -> some chunks fall back to uncompressed blocks, still round-trip correctly.
        let data: Vec<u8> = (0..200_000u64)
            .map(|i| (i.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8)
            .collect();
        let xz = compress(&data).unwrap();
        assert_eq!(decompress(&xz).unwrap(), data);
    }

    #[test]
    fn xz_compress_empty() {
        let xz = compress(b"").unwrap();
        assert_eq!(&xz[0..6], STREAM_MAGIC);
        assert_eq!(decompress(&xz).unwrap(), b"");
    }

    #[test]
    fn xz_real_lzma2_long_text() {
        let xz: &[u8] = &[
            0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36, 0x02, 0x00,
            0x21, 0x01, 0x16, 0x00, 0x00, 0x00, 0x74, 0x2f, 0xe5, 0xa3, 0xe0, 0x0b, 0x21, 0x00,
            0x4c, 0x5d, 0x00, 0x26, 0x1b, 0xca, 0x46, 0x67, 0x5a, 0xf2, 0x77, 0xb8, 0x7d, 0x86,
            0xd8, 0x41, 0xdb, 0x05, 0x35, 0xcd, 0x83, 0xa5, 0x7c, 0x12, 0xa5, 0x05, 0xdb, 0x90,
            0xbd, 0x2f, 0x14, 0xd3, 0x71, 0x72, 0x96, 0xa8, 0x8a, 0x7d, 0x84, 0x56, 0x71, 0x8d,
            0x6a, 0x22, 0x98, 0xab, 0x9e, 0x3d, 0xc3, 0x55, 0xef, 0xcc, 0xa5, 0xc3, 0xdd, 0x76,
            0xd0, 0x2f, 0xcb, 0xa9, 0x9a, 0x11, 0x4b, 0x19, 0x25, 0x59, 0x3c, 0xae, 0xf4, 0xf9,
            0x03, 0x4e, 0xf2, 0x36, 0x3a, 0xf8, 0x28, 0x31, 0x00, 0x00, 0x7a, 0x60, 0x8b, 0xbb,
            0x00, 0x01, 0x64, 0xa2, 0x16, 0x00, 0x00, 0x00, 0x24, 0x5d, 0xa5, 0x2f, 0x3e, 0x30,
            0x0d, 0x8b, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x59, 0x5a,
        ];
        let expect = b"Lorem ipsum dolor sit amet, consectetur adipiscing elit.\n".repeat(50);
        let out = decompress(xz).unwrap();
        assert_eq!(out, expect);
    }
}
