//! fscrypt v2 KDF, AES-256-GCM key-blob unwrap and SipHash helpers.
//!
//! Scope: this layer supplies **cryptographic primitives only**; the source of master keys
//! (KeyMint/Keymaster/TEE, user PIN, dumped key blobs) is always the caller's responsibility.
//!
//! - [`unwrap_key_blob`]: AES-256-GCM unwrap of a `encrypted_key` blob (layout
//!   `nonce[12] || ciphertext || tag[16]`) with the 32-byte wrapping key found at offset `0x0d`
//!   of a `pKMblob` Keymaster blob ([`wrapping_key_from_blob`]).
//! - [`key_identifier`], [`derive_contents_key`], [`derive_filename_key`],
//!   [`derive_mode_key`], [`derive_inode_hash_key`], [`hash_inode_number`]: Linux
//!   `fscrypt_hkdf_expand` with HKDF-SHA512 (context byte + `fscrypt\0` prefix).

use fs_toolkit_base::error::{Error, ErrorKind, Result};

use super::gcm;
use super::kdf::hkdf_sha512;
use super::siphash::hash_inode;

/// Maximum accepted `encrypted_key` / Keymaster blob size (64 KiB).
pub const MAX_BLOB_BYTES: usize = 64 * 1024;
/// Offset of the 32-byte AES-256 wrapping key inside a `pKMblob` Keymaster blob.
pub const WRAPPING_KEY_OFFSET: usize = 0x0d;
/// Size of the AES-256 wrapping key.
pub const WRAPPING_KEY_LEN: usize = 32;
/// GCM nonce length (standard).
pub const GCM_NONCE_LEN: usize = gcm::GCM_NONCE_LEN;
/// GCM tag length (standard).
pub const GCM_TAG_LEN: usize = gcm::GCM_TAG_LEN;
/// fscrypt master key length (AES-256-XTS uses a 64-byte double key).
pub const MASTER_KEY_LEN: usize = 64;
/// Derived per-file key length for filenames (AES-256-CTS, 32 bytes).
pub const PER_FILE_KEY_LEN: usize = 32;
/// Derived per-file key length for contents (AES-256-XTS, 64-byte double key).
pub const CONTENTS_KEY_LEN: usize = 64;
/// Minimum `encrypted_key` size: nonce + at least one block + tag.
pub const MIN_ENCRYPTED_KEY_LEN: usize = GCM_NONCE_LEN + 16 + GCM_TAG_LEN;
/// fscrypt per-file nonce size (16 bytes).
pub const FSCRYPT_NONCE_LEN: usize = 16;

/// HKDF context bytes used by fscrypt (Linux `fs/crypto/fscrypt_private.h`).
pub mod context {
    pub const KEY_IDENTIFIER: u8 = 1;
    pub const PER_FILE_ENC_KEY: u8 = 2;
    pub const DIRECT_KEY: u8 = 3;
    pub const IV_INO_LBLK_64_KEY: u8 = 4;
    pub const DIRHASH_KEY: u8 = 5;
    pub const IV_INO_LBLK_32_KEY: u8 = 6;
    pub const INODE_HASH_KEY: u8 = 7;
}

const FSCRYPT_HKDF_PREFIX: &[u8; 8] = b"fscrypt\0";

fn fscrypt_hkdf(master: &[u8], context: u8, caller_info: &[u8], out: &mut [u8]) -> Result<()> {
    if master.len() != MASTER_KEY_LEN {
        return Err(Error::kind(
            format!(
                "fscrypt master key must be {MASTER_KEY_LEN} bytes, got {}",
                master.len()
            ),
            ErrorKind::Length,
        ));
    }
    let mut info = Vec::with_capacity(FSCRYPT_HKDF_PREFIX.len() + 1 + caller_info.len());
    info.extend_from_slice(FSCRYPT_HKDF_PREFIX);
    info.push(context);
    info.extend_from_slice(caller_info);
    let res = hkdf_sha512(master, &[0u8; 64], &info, out);
    fs_toolkit_base::zeroize(&mut info);
    res
}

/// Derive the 16-byte fscrypt key identifier for a raw master key (context 1, empty info).
pub fn key_identifier(master: &[u8]) -> Result<[u8; 16]> {
    let mut out = [0u8; 16];
    fscrypt_hkdf(master, context::KEY_IDENTIFIER, &[], &mut out)?;
    Ok(out)
}

/// Derive the 64-byte per-file contents key (context 2, info = 16-byte nonce).
pub fn derive_contents_key(master: &[u8], nonce: &[u8; 16]) -> Result<[u8; CONTENTS_KEY_LEN]> {
    let mut out = [0u8; CONTENTS_KEY_LEN];
    fscrypt_hkdf(master, context::PER_FILE_ENC_KEY, nonce, &mut out)?;
    Ok(out)
}

/// Derive the 32-byte per-file filename key (context 2, info = 16-byte nonce).
pub fn derive_filename_key(master: &[u8], nonce: &[u8; 16]) -> Result<[u8; PER_FILE_KEY_LEN]> {
    let mut out = [0u8; PER_FILE_KEY_LEN];
    fscrypt_hkdf(master, context::PER_FILE_ENC_KEY, nonce, &mut out)?;
    Ok(out)
}

/// Backward-compatible alias for [`derive_filename_key`].
pub fn derive_per_file_key_v2(master: &[u8], nonce: &[u8; 16]) -> Result<[u8; PER_FILE_KEY_LEN]> {
    derive_filename_key(master, nonce)
}

/// Derive a per-mode key (`DIRECT_KEY` / `IV_INO_LBLK_64` / `IV_INO_LBLK_32`).
///
/// `info = mode_num(1) || fs_uuid(16)` when `include_fs_uuid` is true, else `mode_num(1)`.
pub fn derive_mode_key(
    master: &[u8],
    context: u8,
    mode_num: u8,
    fs_uuid: &[u8; 16],
    include_fs_uuid: bool,
    out_len: usize,
) -> Result<Vec<u8>> {
    if out_len == 0 || out_len > CONTENTS_KEY_LEN {
        return Err(Error::kind(
            format!("invalid per-mode key length {out_len}"),
            ErrorKind::Invalid,
        ));
    }
    let mut info = Vec::with_capacity(17);
    info.push(mode_num);
    if include_fs_uuid {
        info.extend_from_slice(fs_uuid);
    }
    let mut out = vec![0u8; out_len];
    fscrypt_hkdf(master, context, &info, &mut out)?;
    Ok(out)
}

/// Derive the 16-byte inode-number hash key for `IV_INO_LBLK_32` (context 7, empty info).
pub fn derive_inode_hash_key(master: &[u8]) -> Result<[u8; 16]> {
    let mut out = [0u8; 16];
    fscrypt_hkdf(master, context::INODE_HASH_KEY, &[], &mut out)?;
    Ok(out)
}

/// Hash an inode number like kernel `fscrypt_hash_inode_number()`:
/// `(u32) SipHash-2-4(LE64(ino), inode_hash_key)`.
pub fn hash_inode_number(key: &[u8; 16], ino: u64) -> u32 {
    hash_inode(key, ino)
}

/// Extract the 32-byte AES-256 wrapping key from a `pKMblob` Keymaster blob (offset `0x0d`).
pub fn wrapping_key_from_blob(blob: &[u8]) -> Result<[u8; WRAPPING_KEY_LEN]> {
    if blob.len() > MAX_BLOB_BYTES {
        return Err(Error::kind(
            format!(
                "keymaster key blob too large: {} > {MAX_BLOB_BYTES}",
                blob.len()
            ),
            ErrorKind::Length,
        ));
    }
    let end = WRAPPING_KEY_OFFSET + WRAPPING_KEY_LEN;
    if blob.len() < end {
        return Err(Error::kind(
            format!("keymaster key blob too short: {} < {end}", blob.len()),
            ErrorKind::Length,
        ));
    }
    let mut key = [0u8; WRAPPING_KEY_LEN];
    key.copy_from_slice(&blob[WRAPPING_KEY_OFFSET..end]);
    Ok(key)
}

/// AES-256-GCM unwrap of an `encrypted_key` blob: `nonce[12] || ciphertext || tag[16]`.
pub fn unwrap_key_blob(wrapping_key: &[u8; 32], blob: &[u8]) -> Result<[u8; MASTER_KEY_LEN]> {
    if blob.len() > MAX_BLOB_BYTES {
        return Err(Error::kind(
            format!(
                "encrypted_key blob too large: {} > {MAX_BLOB_BYTES}",
                blob.len()
            ),
            ErrorKind::Length,
        ));
    }
    if blob.len() < MIN_ENCRYPTED_KEY_LEN {
        return Err(Error::kind(
            format!(
                "encrypted_key blob too short: {} < {MIN_ENCRYPTED_KEY_LEN}",
                blob.len()
            ),
            ErrorKind::Length,
        ));
    }
    let nonce = &blob[..GCM_NONCE_LEN];
    let rest = &blob[GCM_NONCE_LEN..];
    let plain = gcm::decrypt(wrapping_key, nonce, &[], rest)?;
    if plain.len() != MASTER_KEY_LEN {
        return Err(Error::kind(
            format!(
                "unwrapped master key length {} != {MASTER_KEY_LEN}",
                plain.len()
            ),
            ErrorKind::Length,
        ));
    }
    let mut key = [0u8; MASTER_KEY_LEN];
    key.copy_from_slice(&plain);
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    // Real device blobs (MT6768 Android 12) from mtkclient-rs test vectors.
    const KM_HEX: &str = "704b4d626c6f62000020000000f7e3bd9e57b801b1d46dfab38def12be63297e0c6377dc55171f03f8c2b3793e00000000000000000000000000000c000000610000000200001020000000030000300001000001000020000000000100002001000000040000202000000006000020010000000800003080000000f701007001be02001000000000c1020030c0d40100c2020030a7160300bd020060c88549e725010000757aad1f520e123b";
    const EK_HEX: &str = "c39f6463ee6c5f07a979cae488fcc9dd13f7310f0dcc639bb111c6ff7a8bc645b75ef6a2a481f71945bd77d33ebe21d58a3681486238b55523fdc9d9ac7c3440f25cfc1753d53315e5ca2ba7ec3c042605819062afddff27de8f3c7c";
    const METADATA_KEY_HEX: &str = "f2da50c17c34828d2735b6b638798f9539a1782be97f017584fc5705f43e08c28b7423e4b35f569238690de02f172fc5ab68e59033dfb2403c085a091cef5516";

    #[test]
    fn real_blob_unwrap_matches_device_key() {
        let km = hex(KM_HEX);
        let ek = hex(EK_HEX);
        let wk = wrapping_key_from_blob(&km).unwrap();
        assert_eq!(
            hex_encode(&wk),
            "f7e3bd9e57b801b1d46dfab38def12be63297e0c6377dc55171f03f8c2b3793e"
        );
        let key = unwrap_key_blob(&wk, &ek).unwrap();
        assert_eq!(hex_encode(&key), METADATA_KEY_HEX);
    }

    #[test]
    fn wrong_wrapping_key_and_short_blob_rejected() {
        let ek = hex(EK_HEX);
        let mut wk = wrapping_key_from_blob(&hex(KM_HEX)).unwrap();
        wk[0] ^= 0xff;
        assert!(unwrap_key_blob(&wk, &ek).is_err());
        assert!(unwrap_key_blob(&[0u8; 32], &[0u8; MIN_ENCRYPTED_KEY_LEN - 1]).is_err());
        assert!(wrapping_key_from_blob(&[0u8; 10]).is_err());
        assert!(wrapping_key_from_blob(&vec![0u8; MAX_BLOB_BYTES + 1]).is_err());
    }

    #[test]
    fn key_identifier_matches_device_vectors() {
        let master = hex(METADATA_KEY_HEX);
        assert_eq!(
            hex_encode(&key_identifier(&master).unwrap()),
            "af149701e7914b2defb7ec09719c5cc9"
        );
        let default_de = hex(
            "ee37b0c01caebbd52b99ade6d5dee5b876e0b1ff43d5ecf0f4553321c853225c3f2013f7d4448ade5cbaaa84108e573770aedcaecc65c223c552f908046e1615",
        );
        assert_eq!(
            hex_encode(&key_identifier(&default_de).unwrap()),
            "07925b165385a1fed73c7633e60e6cf8"
        );
    }

    #[test]
    fn per_file_and_mode_keys_match_oracle() {
        let master = hex(METADATA_KEY_HEX);
        let nonce = [0x11u8; 16];
        assert_eq!(
            hex_encode(&derive_per_file_key_v2(&master, &nonce).unwrap()),
            "3213ad9f203f8200048216a857a5b1784263805125d08a7e30e579efd733024c"
        );
        let contents = derive_contents_key(&master, &nonce).unwrap();
        let filename = derive_filename_key(&master, &nonce).unwrap();
        assert_eq!(&contents[..32], &filename[..]);
        assert!(derive_filename_key(&[0u8; 32], &nonce).is_err());

        let uuid = [0xABu8; 16];
        let k1 = derive_mode_key(&master, context::IV_INO_LBLK_64_KEY, 1, &uuid, true, 64).unwrap();
        let k2 = derive_mode_key(&master, context::IV_INO_LBLK_32_KEY, 1, &uuid, true, 64).unwrap();
        let k3 = derive_mode_key(&master, context::IV_INO_LBLK_64_KEY, 4, &uuid, true, 32).unwrap();
        assert_ne!(k1, k2);
        assert_ne!(k1, k3);
        assert_eq!(k3.len(), 32);
        assert!(derive_mode_key(&master, 4, 1, &uuid, true, 0).is_err());
        assert!(derive_mode_key(&master, 4, 1, &uuid, true, 65).is_err());
    }

    #[test]
    fn inode_hash_key_and_hash_inode_number() {
        let master = hex(METADATA_KEY_HEX);
        let k = derive_inode_hash_key(&master).unwrap();
        assert_eq!(k, derive_inode_hash_key(&master).unwrap());
        let id = key_identifier(&master).unwrap();
        assert_ne!(&k[..16], &id[..]);
        let key: [u8; 16] = (0..16u8).collect::<Vec<_>>().try_into().unwrap();
        assert_eq!(hash_inode_number(&key, 42), hash_inode(&key, 42));
    }
}
