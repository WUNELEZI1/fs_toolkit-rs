//! Hashing, signatures, AES modes and the offline fscrypt decryption stack.
//! Zero third-party dependencies.

pub mod crypto;
pub mod sha256;
pub mod sha512;

pub use crypto::fstab::{FstabEntry, Triage, parse_fstab};
pub use crypto::layout::{FsKind, LayoutInfo, inspect_userdata};
pub use crypto::metadata::{MetadataKeyInfo, inspect_metadata_key_dir};
pub use crypto::{
    Aes, FSCRYPT_XATTR_INDEX, FSCRYPT_XATTR_NAME, FscryptContext, FscryptPolicy, SipHasher24,
    cbc_decrypt, cbc_encrypt, ctr_crypt, ecb_decrypt, ecb_encrypt, hash_inode, hkdf_sha256,
    hkdf_sha512, hmac_sha256, hmac_sha512, parse_policy, pbkdf2_hmac_sha256, verify_pkcs1_sha256,
    xts_crypt, xts_decrypt,
};
pub use crypto::{extract_spki_from_cert, parse_rsa_public_key_der};
pub use sha256::{Sha256, digest as sha256_digest};
pub use sha512::{Sha512, digest as sha512_digest};

/// Common imports for downstream consumers.
pub mod prelude {
    pub use crate::crypto::fscrypt::{
        context, derive_contents_key, derive_filename_key, derive_inode_hash_key, derive_mode_key,
        hash_inode_number, key_identifier, unwrap_key_blob, wrapping_key_from_blob,
    };
    pub use crate::crypto::fscrypt_io::{
        MasterKeyCandidate, content_iv, decrypt_content_block, decrypt_filename,
        encrypt_content_block, encrypt_filename, filename_iv, inode_hash_for, select_master_key,
    };
    pub use crate::crypto::fscrypt_policy::{
        FSCRYPT_XATTR_INDEX, FSCRYPT_XATTR_NAME, FscryptContext, FscryptPolicy,
        inode_external_xattr_block, parse_context, parse_policy, policy_from_inode_inline,
        policy_from_xattr_block,
    };
    pub use crate::crypto::fstab::{FstabEntry, Triage, parse_fstab};
    pub use crate::crypto::layout::{LayoutInfo, inspect_userdata};
    pub use crate::crypto::metadata::{
        MetadataKeyInfo, analyze_metadata_keys, inspect_metadata_key_dir, parse_encrypted_key,
        parse_keymaster_blob, parse_stretching,
    };
    pub use crate::crypto::rng::{self, bytes as random_bytes, fill as random_fill};
    pub use crate::crypto::x25519::{
        self, SecretKey as X25519SecretKey, clamp_scalar, diffie_hellman, public_key, x25519,
    };
    pub use crate::crypto::{
        aes, cts, fscrypt, fscrypt_io, fscrypt_policy, fstab, gcm, kdf, layout, metadata, rsa, sej,
        siphash, xts, xts_io,
    };
    pub use crate::{
        Aes, Sha256, Sha512, SipHasher24, cbc_decrypt, cbc_encrypt, ctr_crypt, ecb_decrypt,
        ecb_encrypt, hash_inode, hkdf_sha256, hkdf_sha512, hmac_sha256, hmac_sha512,
        pbkdf2_hmac_sha256, sha256_digest, sha512_digest, verify_pkcs1_sha256, xts_crypt,
        xts_decrypt,
    };
    pub use fs_toolkit_base::prelude::*;
}
