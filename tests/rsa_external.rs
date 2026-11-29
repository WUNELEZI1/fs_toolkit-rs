//! RSA PKCS#1 v1.5 SHA-256 验签外部验证：openssl 真实生成的 RSA-2048 向量。
//! 向量由 openssl genpkey/dgst 生成，并经 Python cryptography 独立验签确认。

use std::path::PathBuf;

use fs_toolkit::crypto::{extract_spki_from_cert, parse_rsa_public_key_der, verify_pkcs1_sha256};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn load_vector() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let der = std::fs::read(fixture("rsa2048-pub.der")).unwrap();
    let msg = std::fs::read(fixture("rsa2048-msg.bin")).unwrap();
    let sig = std::fs::read(fixture("rsa2048-sig.bin")).unwrap();
    (der, msg, sig)
}

#[test]
fn der_parse_rsa2048_spki() {
    let (der, _, _) = load_vector();
    let (n, e) = parse_rsa_public_key_der(&der).unwrap();
    assert_eq!(n.len(), 256, "RSA-2048 模数应为 256 字节");
    assert_eq!(e, [0x01, 0x00, 0x01], "e 应为 65537");
}

#[test]
fn verify_real_openssl_signature() {
    let (der, msg, sig) = load_vector();
    let (n, e) = parse_rsa_public_key_der(&der).unwrap();
    verify_pkcs1_sha256(&msg, &sig, &n, &e).expect("openssl RSA-SHA256 签名应验证通过");
}

#[test]
fn tampered_message_rejected() {
    let (der, msg, sig) = load_vector();
    let (n, e) = parse_rsa_public_key_der(&der).unwrap();
    let mut bad = msg.clone();
    bad[0] ^= 0xFF;
    assert!(
        verify_pkcs1_sha256(&bad, &sig, &n, &e).is_err(),
        "篡改消息必须验签失败"
    );
}

#[test]
fn tampered_signature_rejected() {
    let (der, msg, sig) = load_vector();
    let (n, e) = parse_rsa_public_key_der(&der).unwrap();
    let mut bad = sig.clone();
    bad[128] ^= 0x01;
    assert!(
        verify_pkcs1_sha256(&msg, &bad, &n, &e).is_err(),
        "篡改签名必须验签失败"
    );
}

#[test]
fn sha1_signature_rejected() {
    // 同一密钥对、同一消息，但用 SHA-1 签名 —— DigestInfo 前缀不同，必须被拒。
    let (der, msg, _) = load_vector();
    let sig_sha1 = std::fs::read(fixture("rsa2048-sig-sha1.bin")).unwrap();
    let (n, e) = parse_rsa_public_key_der(&der).unwrap();
    assert!(
        verify_pkcs1_sha256(&msg, &sig_sha1, &n, &e).is_err(),
        "SHA-1 签名不得通过 SHA-256 验签"
    );
}

#[test]
fn miui_ota_cert_spki_extraction() {
    // 真机 Redmi Note 10 Pro 4G (sweet) MIUI V14.0.9.0 OTA 的 otacert，
    // 从官方 OTA zip 提取的完整 X.509 证书（小米自签，openssl 确认 subject O=MIUI）。
    let cert = std::fs::read(fixture("miui-ota-cert.der")).unwrap();
    let expected_spki = std::fs::read(fixture("miui-ota-spki.der")).unwrap();
    let spki = extract_spki_from_cert(&cert).unwrap();
    assert_eq!(spki, expected_spki, "提取的 SPKI 须与 openssl 一致");

    let (n, e) = parse_rsa_public_key_der(&spki).unwrap();
    assert_eq!(n.len(), 256, "RSA-2048 modulus");
    assert_eq!(e, vec![0x03], "真机证书指数 e=3");
    // 与 openssl -text 输出的 modulus 前 8 字节核对（去掉 ASN.1 前导 0）。
    assert_eq!(&n[..8], &[0xCF, 0xB2, 0x01, 0xF0, 0x27, 0x92, 0x65, 0x79]);
}
