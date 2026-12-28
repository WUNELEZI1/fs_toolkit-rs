//! Malformed / truncated / hostile inputs must return errors without panicking or reading
//! out of bounds for ext4, f2fs and erofs readers.

use std::panic::{AssertUnwindSafe, catch_unwind};

use fs_toolkit_base::io::MemImage;
use fs_toolkit_base::traits::FsReader;
use fs_toolkit_fs::fs::erofs::ErofsReader;
use fs_toolkit_fs::fs::ext4::{Ext4Reader, format_empty};
use fs_toolkit_fs::fs::f2fs::{F2fsReader, create_minimal_f2fs};

fn xorshift(mut s: u64) -> u64 {
    s ^= s << 13;
    s ^= s >> 7;
    s ^= s << 17;
    s
}

fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut s = seed | 1;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        let v = xorshift(s);
        s = v;
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn exercise_ext4(data: &[u8], label: &str) {
    let res = catch_unwind(AssertUnwindSafe(|| {
        let mut io = MemImage::new(data);
        if let Ok(mut r) = Ext4Reader::open(&mut io) {
            let _ = r.superblock().block_size;
            let _ = r.list("/");
            let _ = r.list("");
            let _ = r.inode(2);
            let _ = r.extents(2);
            let _ = r.read_logical_block(2, 0);
            let _ = r.read_dir_entries("/");
            let _ = r.resolve_path("/init");
            let _ = r.read("init");
            let _ = r.walk();
            let _ = r.fscrypt_context_by_inode(2);
            let _ = r.xattr_by_inode(2, "security.selinux");
        }
    }));
    assert!(res.is_ok(), "ext4 panicked on {label}");
}

fn exercise_f2fs(data: &[u8], label: &str) {
    let res = catch_unwind(AssertUnwindSafe(|| {
        let mut io = MemImage::new(data);
        if let Ok(mut r) = F2fsReader::open(&mut io) {
            let _ = r.list("");
            let _ = r.stat("init");
            let _ = r.read("init");
            let _ = r.walk();
        }
    }));
    assert!(res.is_ok(), "f2fs panicked on {label}");
}

fn exercise_erofs(data: &[u8], label: &str) {
    let res = catch_unwind(AssertUnwindSafe(|| {
        let mut io = MemImage::new(data);
        if let Ok(mut r) = ErofsReader::open(&mut io) {
            let _ = r.list("");
            let _ = r.stat("init");
            let _ = r.read("init");
            let _ = r.walk();
        }
    }));
    assert!(res.is_ok(), "erofs panicked on {label}");
}

#[test]
fn random_and_magic_only_inputs_never_panic() {
    for len in [0usize, 1, 2, 4, 8, 64, 1024, 1081, 1082, 4096, 8192, 70_000] {
        for seed in 0..3u64 {
            let mut rnd = pseudo_random(len.max(1), seed + len as u64)[..len].to_vec();
            exercise_ext4(&rnd, &format!("rnd ext4 len={len} seed={seed}"));
            exercise_f2fs(&rnd, &format!("rnd f2fs len={len} seed={seed}"));
            exercise_erofs(&rnd, &format!("rnd erofs len={len} seed={seed}"));
            ensure_errored_or_ok(&mut rnd, len);
        }
        // zeros / 0xFF
        for fill in [0x00u8, 0xFF] {
            let buf = vec![fill; len];
            exercise_ext4(&buf, &format!("fill {fill:#x} len={len}"));
            exercise_f2fs(&buf, &format!("fill {fill:#x} len={len}"));
            exercise_erofs(&buf, &format!("fill {fill:#x} len={len}"));
        }
        // correct magic at expected offsets but nothing else valid
        let mut buf = vec![0u8; len.max(2048)];
        if buf.len() > 1024 + 0x39A {
            buf[0x438..0x43A].copy_from_slice(&0xEF53u16.to_le_bytes());
            exercise_ext4(&buf, &format!("magic ext4 len={}", buf.len()));
        }
        let mut buf = vec![0u8; len.max(2048)];
        if buf.len() >= 1028 {
            buf[1024..1028].copy_from_slice(&0xF2F5_2010u32.to_le_bytes());
            exercise_f2fs(&buf, &format!("magic f2fs len={}", buf.len()));
            let mut buf2 = buf.clone();
            buf2[1024..1028].copy_from_slice(&0xE0F5_E1E2u32.to_le_bytes());
            exercise_erofs(&buf2, &format!("magic erofs len={}", buf2.len()));
        }
    }
}

fn ensure_errored_or_ok(_buf: &mut [u8], _len: usize) {}

#[test]
fn truncated_and_mutated_valid_images_never_panic() {
    // ext4: use our own formatter image, truncate and mutate superblock/GDT inode fields.
    let ext4 = format_empty(4 * 1024 * 1024).unwrap();
    for cut in [0usize, 1, 1024, 1080, 4096, 8192, 86016, 151551] {
        let data = &ext4[..cut.min(ext4.len())];
        exercise_ext4(data, &format!("ext4 truncated to {cut}"));
    }
    for (off, val) in [
        (1024 + 0x18, 0xFFu32),
        (1024 + 0x20, 0),
        (1024 + 0x28, 0),
        (1024 + 0x58, 0xFFFF),
        (1024 + 0x04, 0xFFFF_FFFF),
        (4096 + 8, 0xFFFF_FFFF),
        (4 * 4096 + 256 + 0x28, 0xFFFF_FFFF),
    ] {
        let mut d = ext4.clone();
        d[off..off + 4].copy_from_slice(&val.to_le_bytes());
        exercise_ext4(&d, &format!("ext4 mutate @{off}=0x{val:X}"));
    }
    // f2fs: minimal structure image then truncate / mutate.
    let f2fs = create_minimal_f2fs(24 * 1024 * 1024);
    for cut in [
        0usize,
        1024,
        4096,
        4096 * 10,
        f2fs.len() / 2,
        f2fs.len() - 1,
    ] {
        let data = &f2fs[..cut.min(f2fs.len())];
        exercise_f2fs(data, &format!("f2fs truncated to {cut}"));
    }
    for (off, val) in [
        (1024, 0u32),
        (1024 + 0x20, 0xFFFF_FFFF),
        (1024 + 0x24, 0xFFFF_FFFF),
        (1024 + 0x28, 0xFFFF_FFFF),
    ] {
        let mut d = f2fs.clone();
        d[off..off + 4].copy_from_slice(&val.to_le_bytes());
        exercise_f2fs(&d, &format!("f2fs mutate @{off}"));
    }
    // erofs: real fixture mutated at magic / blkszbits / feature fields.
    let erofs = include_bytes!("../../../tests/fixtures/erofs_plain.img");
    for cut in [0usize, 512, 1024, 1152, 4096, erofs.len() / 2] {
        let data = &erofs[..cut.min(erofs.len())];
        exercise_erofs(data, &format!("erofs truncated to {cut}"));
    }
    for (off, val) in [
        (1024, 0u32),
        (1024 + 12, 0x7Fu32),
        (1024 + 0x28, 0xFFFF_FFFFu32),
        (1024 + 0x2c, 0xFFFF_FFFFu32),
    ] {
        let mut d = erofs.to_vec();
        if off == 1024 + 12 {
            d[off] = val as u8;
        } else {
            d[off..off + 4].copy_from_slice(&val.to_le_bytes());
        }
        exercise_erofs(&d, &format!("erofs mutate @{off}"));
    }
}
