//! Cryptography layer: hashing, AES modes, RSA signature verification and the fscrypt stack.
//!
//! **Boundary**: `fscrypt` / `fscrypt_io` / `cts` / `xts` / `gcm` provide primitives and
//! format parsing only. Master keys, KeyMint/Keymaster backends and device protocols are
//! always supplied by the caller.

pub mod aes;
pub mod cts;
pub mod fscrypt;
pub mod fscrypt_io;
pub mod fscrypt_policy;
pub mod fstab;
pub mod gcm;
pub mod kdf;
pub mod layout;
pub mod metadata;
pub mod rng;
pub mod rsa;
pub mod sej;
pub mod siphash;
pub mod x25519;
pub mod xts;
pub mod xts_io;

pub use fscrypt_policy::{
    FLAG_DIRECT_KEY, FLAG_IV_INO_LBLK_32, FLAG_IV_INO_LBLK_64, FLAG_PAD_MASK, FSCRYPT_XATTR_INDEX,
    FSCRYPT_XATTR_NAME, FscryptContext, FscryptPolicy, POLICY_V1_LEN, POLICY_V2_LEN,
    inode_external_xattr_block, parse_context, parse_policy, policy_from_inode_inline,
    policy_from_xattr_block,
};
pub use rsa::{extract_spki_from_cert, parse_rsa_public_key_der, verify_pkcs1_sha256};
pub use siphash::{SipHasher24, hash_inode};

pub use kdf::{
    hkdf_expand_sha256, hkdf_extract_sha256, hkdf_sha256, hmac_sha256, hmac_sha256_verify,
    hmac_sha512, pbkdf2_hmac_sha256,
};
pub use kdf::{hkdf_expand_sha512, hkdf_extract_sha512, hkdf_sha512};

pub use aes::{
    Aes, cbc_decrypt, cbc_encrypt, ctr_crypt, ecb_decrypt, ecb_encrypt, xts_crypt, xts_decrypt,
};
