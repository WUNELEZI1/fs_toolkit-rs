//! 密码学层：零依赖验签（RSA PKCS#1 v1.5 SHA-256）。
//! 用于 OTA payload metadata 签名验证；SHA256 摘要来自 crate::image::sha256。

pub mod rsa;

pub use rsa::{extract_spki_from_cert, parse_rsa_public_key_der, verify_pkcs1_sha256};
