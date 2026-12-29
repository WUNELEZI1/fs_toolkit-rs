use super::*;

const PY_LINKED_FRAME: &[u8] = include_bytes!("../../../../tests/fixtures/lz4/py_linked.lz4");
const PY_LINKED_PLAIN: &[u8] = include_bytes!("../../../../tests/fixtures/lz4/py_linked.plain");
const PY_BASIC_FRAME: &[u8] = include_bytes!("../../../../tests/fixtures/lz4/py_basic.lz4");
const PY_BASIC_PLAIN: &[u8] = include_bytes!("../../../../tests/fixtures/lz4/py_basic.plain");

fn roundtrip(data: &[u8]) {
    let mut enc = FrameEncoder::new();
    let mut wire = Vec::new();
    wire.extend_from_slice(enc.header());
    enc.push(data, &mut wire);
    enc.finish(&mut wire);

    let mut dec = FrameDecoder::new();
    let mut got = Vec::new();
    dec.push(&wire, &mut got).unwrap();
    assert!(dec.is_finished(), "frame end mark missing");
    assert_eq!(got, data, "roundtrip mismatch (len {})", data.len());
}

fn header(flg: u8, bd: u8, extra: &[u8]) -> Vec<u8> {
    let mut h = Vec::new();
    h.extend_from_slice(&FRAME_MAGIC.to_le_bytes());
    h.push(flg);
    h.push(bd);
    h.extend_from_slice(extra);
    let mut payload = vec![flg, bd];
    payload.extend_from_slice(extra);
    h.push(((xxh32(&payload) >> 8) & 0xFF) as u8);
    h
}

#[test]
fn empty_payload() {
    roundtrip(b"");
}

#[test]
fn tiny_payload() {
    roundtrip(b"hello");
}

#[test]
fn repetitive_payload_compresses() {
    let data = vec![b'a'; 200 * 1024];
    let mut enc = FrameEncoder::new();
    let mut wire = Vec::new();
    enc.push(&data, &mut wire);
    enc.finish(&mut wire);
    assert!(wire.len() < data.len() / 10, "LZ4 should shrink runs");
    roundtrip(&data);
}

#[test]
fn block_boundaries() {
    for len in [
        BLOCK_SIZE - 1,
        BLOCK_SIZE,
        BLOCK_SIZE + 1,
        BLOCK_SIZE * 2,
        BLOCK_SIZE * 2 + 7,
    ] {
        let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        roundtrip(&data);
    }
}

#[test]
fn random_payload() {
    let mut state = 0x1234_5678u32;
    let data: Vec<u8> = (0..(300 * 1024))
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            (state & 0xFF) as u8
        })
        .collect();
    roundtrip(&data);
}

#[test]
fn decodes_linked_blocks() {
    // Two blocks where the second references data from the first.
    let mut wire = Vec::new();
    wire.extend_from_slice(&FRAME_MAGIC.to_le_bytes());
    wire.push(0x40); // version 01, linked blocks (bit5 = 0)
    wire.push(0x40);
    wire.push(((xxh32(&[0x40, 0x40]) >> 8) & 0xFF) as u8);

    let first = compress_block(&[b'A'; 8]);
    wire.extend_from_slice(&(first.len() as u32).to_le_bytes());
    wire.extend_from_slice(&first);

    // token 0x04 -> no literals, match length 4 + 4 = 8, offset 8 (first block's tail)
    let second = [0x04u8, 0x08, 0x00];
    wire.extend_from_slice(&(second.len() as u32).to_le_bytes());
    wire.extend_from_slice(&second);
    wire.extend_from_slice(&0u32.to_le_bytes());

    let mut dec = FrameDecoder::new();
    let mut got = Vec::new();
    dec.push(&wire, &mut got).unwrap();
    assert_eq!(got, [b'A'; 16]);
}

#[test]
fn xxh32_known_vectors() {
    assert_eq!(xxh32(b""), 0x02CC_5D05);
    assert_eq!(xxh32(b"a"), 0x550D_7456);
    assert_eq!(xxh32(b"abc"), 0x32D1_53FF);
}

#[test]
fn decodes_independent_python_frames() {
    for (frame, plain) in [
        (PY_BASIC_FRAME, PY_BASIC_PLAIN),
        (PY_LINKED_FRAME, PY_LINKED_PLAIN),
    ] {
        // Feed in odd-sized chunks so headers/blocks straddle push boundaries.
        let mut dec = FrameDecoder::new();
        let mut got = Vec::new();
        for chunk in frame.chunks(3001) {
            dec.push(chunk, &mut got).unwrap();
        }
        assert!(dec.is_finished(), "frame end mark missing");
        assert_eq!(dec.total_output(), plain.len() as u64);
        assert_eq!(got, plain);
    }
}

#[test]
fn rejects_bad_header_fields() {
    let mut wire = header(0x60, 0x40, &[]);
    wire.extend_from_slice(&0u32.to_le_bytes());

    // corrupt header checksum
    let mut bad_hc = wire.clone();
    bad_hc[6] ^= 0xFF;
    let mut dec = FrameDecoder::new();
    let mut out = Vec::new();
    assert_eq!(
        dec.push(&bad_hc, &mut out).unwrap_err().error_kind(),
        ErrorKind::Crc
    );

    // bad magic
    let mut bad_magic = wire.clone();
    bad_magic[0] ^= 1;
    let mut dec = FrameDecoder::new();
    assert_eq!(
        dec.push(&bad_magic, &mut out).unwrap_err().error_kind(),
        ErrorKind::BadMagic
    );

    // wrong version bits
    let mut dec = FrameDecoder::new();
    assert!(dec.push(&header(0x20, 0x40, &[]), &mut out).is_err());
    // reserved FLG bit
    let mut dec = FrameDecoder::new();
    assert!(dec.push(&header(0x62, 0x40, &[]), &mut out).is_err());
    // reserved BD bits / invalid block size code
    let mut dec = FrameDecoder::new();
    assert!(dec.push(&header(0x60, 0x41, &[]), &mut out).is_err());
    let mut dec = FrameDecoder::new();
    assert!(dec.push(&header(0x60, 0x10, &[]), &mut out).is_err());
    // dictionary id frames are rejected as unsupported
    let mut dec = FrameDecoder::new();
    assert_eq!(
        dec.push(&header(0x61, 0x40, &[1, 2, 3, 4]), &mut out)
            .unwrap_err()
            .error_kind(),
        ErrorKind::Unsupported
    );
}

#[test]
fn detects_corrupted_checksums_and_sizes() {
    // Flip one byte inside the compressed block of the Python fixture with block checksum.
    let mut bad_block = PY_LINKED_FRAME.to_vec();
    let block_len =
        u32::from_le_bytes(bad_block[15..19].try_into().unwrap()) as usize & 0x7FFF_FFFF;
    bad_block[19 + block_len / 2] ^= 0xFF;
    let mut dec = FrameDecoder::new();
    let mut out = Vec::new();
    assert_eq!(
        dec.push(&bad_block, &mut out).unwrap_err().error_kind(),
        ErrorKind::Crc
    );

    // Corrupt the trailing content checksum (last 4 bytes of the fixture).
    let mut bad_content = PY_LINKED_FRAME.to_vec();
    let last = bad_content.len() - 1;
    bad_content[last] ^= 0xFF;
    let mut dec = FrameDecoder::new();
    let mut out = Vec::new();
    assert_eq!(
        dec.push(&bad_content, &mut out).unwrap_err().error_kind(),
        ErrorKind::Crc
    );

    // Declared content size larger than the actual payload.
    let extra = 999_999u64.to_le_bytes().to_vec();
    let mut wire = header(0x68, 0x40, &extra);
    let block = compress_block(b"hello");
    wire.extend_from_slice(&(block.len() as u32).to_le_bytes());
    wire.extend_from_slice(&block);
    wire.extend_from_slice(&0u32.to_le_bytes());
    let mut dec = FrameDecoder::new();
    let mut out = Vec::new();
    assert_eq!(
        dec.push(&wire, &mut out).unwrap_err().error_kind(),
        ErrorKind::Length
    );

    // Truncated frame stays unfinished rather than producing a partial "success".
    let mut dec = FrameDecoder::new();
    let mut out = Vec::new();
    dec.push(&PY_LINKED_FRAME[..PY_LINKED_FRAME.len() - 8], &mut out)
        .unwrap();
    assert!(!dec.is_finished());
}

/// A tiny block that claims a gigantic match must be rejected, not expanded.
#[test]
fn decompression_bomb_is_rejected() {
    let mut wire = header(0x60, 0x40, &[]);

    // token 0x1F: one literal, match length 15 (extended), offset 1.
    let mut block = vec![0x1Fu8, b'A', 0x01, 0x00];
    block.extend(std::iter::repeat_n(0xFF, 4000));
    wire.extend_from_slice(&(block.len() as u32).to_le_bytes());
    wire.extend_from_slice(&block);

    let mut dec = FrameDecoder::new();
    let mut out = Vec::new();
    assert!(dec.push(&wire, &mut out).is_err(), "bomb must be rejected");
    assert!(
        out.len() <= BLOCK_SIZE,
        "no over-allocation before rejection"
    );
}

#[test]
fn total_output_limit_stops_many_blocks() {
    let data = vec![b'k'; BLOCK_SIZE * 4 + 17];
    let mut enc = FrameEncoder::new();
    let mut wire = Vec::new();
    wire.extend_from_slice(enc.header());
    enc.push(&data, &mut wire);
    enc.finish(&mut wire);

    let mut dec = FrameDecoder::new().with_max_output(BLOCK_SIZE * 2);
    let mut out = Vec::new();
    assert_eq!(
        dec.push(&wire, &mut out).unwrap_err().error_kind(),
        ErrorKind::Length
    );
    assert!(out.len() <= BLOCK_SIZE * 2);
}

/// Arbitrary block bodies behind a valid header must never panic.
#[test]
fn hostile_bodies_do_not_panic() {
    let mut state = 0x1357_9BDFu32;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        state
    };
    for _ in 0..400 {
        let mut wire = header(0x60, 0x40, &[]);
        let len = (next() % 128) as usize;
        wire.extend_from_slice(&(len as u32).to_le_bytes());
        for _ in 0..len {
            wire.push((next() & 0xFF) as u8);
        }
        let mut dec = FrameDecoder::new();
        let mut out = Vec::new();
        let _ = dec.push(&wire, &mut out);
    }
}

/// Throughput probe: `cargo test --release bench_throughput -- --ignored --nocapture`
#[test]
#[ignore]
fn bench_throughput() {
    use std::time::Instant;

    let mut data = Vec::with_capacity(16 << 20);
    let mut state = 0x1234_5678u32;
    while data.len() < (16 << 20) {
        data.extend_from_slice(&vec![b'K'; 96 * 1024]);
        for _ in 0..(32 * 1024) {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            data.push((state & 0xFF) as u8);
        }
    }
    let mb = data.len() as f64 / (1024.0 * 1024.0);

    let t = Instant::now();
    let mut enc = FrameEncoder::new();
    let mut wire = Vec::new();
    wire.extend_from_slice(enc.header());
    enc.push(&data, &mut wire);
    enc.finish(&mut wire);
    let ct = t.elapsed();

    let t = Instant::now();
    let mut dec = FrameDecoder::new();
    let mut out = Vec::new();
    dec.push(&wire, &mut out).unwrap();
    let dt = t.elapsed();

    assert_eq!(out, data);
    println!(
        "compress   {:>6.1} MB/s | decompress {:>6.1} MB/s | ratio {:.2}x | {:.1} MiB -> {:.1} MiB",
        mb / ct.as_secs_f64(),
        mb / dt.as_secs_f64(),
        data.len() as f64 / wire.len() as f64,
        mb,
        wire.len() as f64 / (1024.0 * 1024.0)
    );
}
