//! Hashing, signature verification and fscrypt policy parsing. Zero third-party dependencies.

pub mod crypto;
pub mod sha256;
pub mod sha512;

pub use crypto::{FscryptContext, SipHasher24, hash_inode};
pub use crypto::{extract_spki_from_cert, parse_rsa_public_key_der, verify_pkcs1_sha256};
pub use sha256::{Sha256, digest as sha256_digest};
pub use sha512::{Sha512, digest as sha512_digest};
