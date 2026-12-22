//! Cryptography layer: zero-dependency signature verification (RSA PKCS#1 v1.5 SHA-256) + fscrypt policy context parsing.
//! For OTA payload metadata signature verification; SHA256 digests come from crate::image::sha256.
//!
//! **Boundary**: `fscrypt_policy` only parses policy context bytes, it does **not** do AES / HKDF /
//! CTS / XTS -- those are done by the caller (mtkclient-rs) with mature crates.

pub mod fscrypt_policy;
pub mod rsa;
pub mod siphash;

pub use fscrypt_policy::{FSCRYPT_XATTR_INDEX, FSCRYPT_XATTR_NAME, FscryptContext};
pub use rsa::{extract_spki_from_cert, parse_rsa_public_key_der, verify_pkcs1_sha256};
pub use siphash::{SipHasher24, hash_inode};
