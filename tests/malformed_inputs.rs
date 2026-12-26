//! Robustness: malformed and truncated inputs must fail cleanly, never panic.

mod common;

use fs_toolkit::prelude::*;

#[test]
fn collection_never_panics_on_garbage() {
    let mut rng = common::Xorshift::new(0xDEAD_BEEF);
    let c = FsCollection::new();
    for len in [0, 1, 4, 16, 511, 512, 1024, 4096] {
        for _ in 0..8 {
            let data = rng.bytes(len);
            let _ = c.detect_checked(&data);
            let _ = c.walk_tree(&data);
            let _ = c.expand_sparse(&data);
            let _ = c.parse_gpt(&data);
            let _ = c.parse_bootimg_header(&data);
            let _ = c.parse_vendor_boot(&data);
            let _ = c.extract_ota_payload(&data, &data, "system");
            let _ = c.decompress(&data);
            let _ = c.parse_fscrypt_context(&data);
        }
    }
}

#[test]
fn archive_parsers_never_panic_on_garbage() {
    let mut rng = common::Xorshift::new(0x1234_5678);
    for len in [0, 1, 32, 100, 512, 1024] {
        for _ in 0..8 {
            let data = rng.bytes(len);
            let _ = fs_toolkit_archive::archive::tar::parse(&data);
            let mut io = MemImage::new(data.as_slice());
            let _ = fs_toolkit_archive::archive::zip::ZipArchive::open(&mut io);
            let _ = fs_toolkit_archive::archive::cpio::parse(&data);
            let _ = fs_toolkit_image::image::dtb::parse(&data);
        }
    }
}

#[test]
fn crypto_never_panics_on_garbage() {
    let mut rng = common::Xorshift::new(0xABCD_EF01);
    for _ in 0..32 {
        let la = (rng.next_u32() as usize) % 128;
        let lb = (rng.next_u32() as usize) % 128;
        let a = rng.bytes(la);
        let b = rng.bytes(lb);
        let _ = hmac_sha256(&a, &b);
        let _ = hkdf_sha256(&a, &b, &a, &mut [0u8; 32]);
        let _ = pbkdf2_hmac_sha256(&a, &b, 2, &mut [0u8; 32]);
        if let Ok(aes) = Aes::new(&a) {
            let mut blk = [0u8; 16];
            blk.copy_from_slice(&b[..16.min(b.len())]);
            let _ = aes.decrypt_block(&aes.encrypt_block(&blk));
        }
        let _ = cbc_decrypt(&a, &[0u8; 16], &b);
        let _ = xts_crypt(&a, &[0u8; 16], &b);
        let _ = verify_pkcs1_sha256(&a, &b, &a, &[1, 0, 1]);
    }
}
