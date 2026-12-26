//! Hashing, signature verification and fscrypt policy parsing. Zero third-party dependencies.

pub mod crypto;
pub mod sha256;
pub mod sha512;

pub use crypto::{
    Aes, FscryptContext, SipHasher24, cbc_decrypt, cbc_encrypt, ctr_crypt, ecb_decrypt,
    ecb_encrypt, hash_inode, hkdf_sha256, hmac_sha256, hmac_sha512, pbkdf2_hmac_sha256,
    verify_pkcs1_sha256, xts_crypt, xts_decrypt,
};
pub use crypto::{extract_spki_from_cert, parse_rsa_public_key_der};
pub use sha256::{Sha256, digest as sha256_digest};
pub use sha512::{Sha512, digest as sha512_digest};

/// Common imports for downstream consumers.
pub mod prelude {
    pub use crate::{
        Aes, FscryptContext, Sha256, Sha512, SipHasher24, cbc_decrypt, cbc_encrypt, ctr_crypt,
        ecb_decrypt, ecb_encrypt, hash_inode, hkdf_sha256, hmac_sha256, pbkdf2_hmac_sha256,
        sha256_digest, sha512_digest, verify_pkcs1_sha256, xts_crypt, xts_decrypt,
    };
    pub use fs_toolkit_base::prelude::*;
}
