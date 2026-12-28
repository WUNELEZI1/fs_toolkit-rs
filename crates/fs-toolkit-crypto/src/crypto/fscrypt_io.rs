//! fscrypt FBE decryption orchestration (read-only, offline).
//!
//! Wires [`super::fscrypt`] KDF, [`super::cts`] filename cipher and [`super::xts`] contents
//! cipher into the operations a filesystem explorer needs:
//! [`select_master_key`], [`content_iv`], [`filename_iv`], [`inode_hash_for`],
//! [`decrypt_content_block`], [`decrypt_filename`].
//!
//! Supported policy subset: v2, AES-256-XTS contents, AES-256-CTS filenames, flags
//! `PAD_MASK | IV_INO_LBLK_64 | IV_INO_LBLK_32`. DIRECT_KEY / Adiantum / HCTR2 / v1 return
//! [`fs_toolkit_base::ErrorKind::Unsupported`] — never a guessed plaintext.
//!
//! **Key provenance**: this module never fetches, derives or guesses master keys; callers must
//! supply a 64-byte master key from their own KeyMint/Keymaster/PIN source.

use fs_toolkit_base::error::{Error, ErrorKind, Result};

use super::cts::{cts_decrypt_filename, decrypt_cts};
use super::fscrypt::{
    CONTENTS_KEY_LEN, MASTER_KEY_LEN, PER_FILE_KEY_LEN, context, derive_contents_key,
    derive_filename_key, derive_inode_hash_key, derive_mode_key, hash_inode_number, key_identifier,
};
use super::fscrypt_policy::{
    FLAG_IV_INO_LBLK_32, FLAG_IV_INO_LBLK_64, FscryptPolicy, MODE_AES_256_CTS, MODE_AES_256_XTS,
};
use super::xts::{MAX_SECTOR_BYTES, decrypt_xts};

/// Largest single file-content data unit accepted (matches XTS primitive cap).
pub const MAX_CONTENT_BLOCK: usize = MAX_SECTOR_BYTES;

/// A labeled master key candidate for identifier matching.
#[derive(Debug, Clone, Copy)]
pub struct MasterKeyCandidate<'a> {
    /// Diagnostic label (e.g. `"de:0"`, `"ce:0:current"`).
    pub label: &'a str,
    /// The 64-byte master key material.
    pub key: &'a [u8; MASTER_KEY_LEN],
}

/// Select the master key whose HKDF key identifier matches the policy.
pub fn select_master_key<'a>(
    policy: &FscryptPolicy,
    candidates: &[MasterKeyCandidate<'a>],
) -> Result<MasterKeyCandidate<'a>> {
    policy.ensure_supported()?;
    if candidates.is_empty() {
        return Err(Error::kind(
            "no master key candidates supplied",
            ErrorKind::Invalid,
        ));
    }
    for c in candidates {
        let id = key_identifier(c.key.as_slice())?;
        if id == policy.key_identifier {
            return Ok(*c);
        }
    }
    Err(Error::kind(
        "no master key candidate matches the policy key identifier",
        ErrorKind::Invalid,
    ))
}

fn contents_key_for(
    policy: &FscryptPolicy,
    master: &[u8; MASTER_KEY_LEN],
    fs_uuid: &[u8; 16],
) -> Result<Vec<u8>> {
    if policy.iv_ino_lblk_64() {
        derive_mode_key(
            master.as_slice(),
            context::IV_INO_LBLK_64_KEY,
            MODE_AES_256_XTS,
            fs_uuid,
            true,
            CONTENTS_KEY_LEN,
        )
    } else if policy.iv_ino_lblk_32() {
        derive_mode_key(
            master.as_slice(),
            context::IV_INO_LBLK_32_KEY,
            MODE_AES_256_XTS,
            fs_uuid,
            true,
            CONTENTS_KEY_LEN,
        )
    } else {
        Ok(derive_contents_key(master.as_slice(), &policy.nonce)?.to_vec())
    }
}

fn filename_key_for(
    policy: &FscryptPolicy,
    master: &[u8; MASTER_KEY_LEN],
    fs_uuid: &[u8; 16],
) -> Result<Vec<u8>> {
    if policy.iv_ino_lblk_64() {
        derive_mode_key(
            master.as_slice(),
            context::IV_INO_LBLK_64_KEY,
            MODE_AES_256_CTS,
            fs_uuid,
            true,
            PER_FILE_KEY_LEN,
        )
    } else if policy.iv_ino_lblk_32() {
        derive_mode_key(
            master.as_slice(),
            context::IV_INO_LBLK_32_KEY,
            MODE_AES_256_CTS,
            fs_uuid,
            true,
            PER_FILE_KEY_LEN,
        )
    } else {
        Ok(derive_filename_key(master.as_slice(), &policy.nonce)?.to_vec())
    }
}

/// Build the 16-byte contents IV for logical data unit `lblk`.
///
/// - normal / PAD: `LE64(lblk)`
/// - `IV_INO_LBLK_64`: `LE64(lblk | (ino << 32))`
/// - `IV_INO_LBLK_32`: `LE64((hashed_ino + lblk) as u32)`
pub fn content_iv(
    policy: &FscryptPolicy,
    ino: u64,
    lblk: u64,
    hashed_ino: u32,
) -> Result<[u8; 16]> {
    policy.ensure_supported()?;
    let value = if policy.flags & FLAG_IV_INO_LBLK_64 != 0 {
        if lblk > u32::MAX as u64 || ino > u32::MAX as u64 {
            return Err(Error::kind(
                "IV_INO_LBLK_64 requires lblk and ino <= 2^32-1",
                ErrorKind::Invalid,
            ));
        }
        lblk | (ino << 32)
    } else if policy.flags & FLAG_IV_INO_LBLK_32 != 0 {
        if lblk > u32::MAX as u64 {
            return Err(Error::kind(
                "IV_INO_LBLK_32 requires lblk <= 2^32-1",
                ErrorKind::Invalid,
            ));
        }
        (hashed_ino as u64).wrapping_add(lblk) as u32 as u64
    } else {
        lblk
    };
    let mut iv = [0u8; 16];
    iv[..8].copy_from_slice(&value.to_le_bytes());
    Ok(iv)
}

/// Build the 16-byte filename IV (logical block number 0).
pub fn filename_iv(policy: &FscryptPolicy, dir_ino: u64, hashed_ino: u32) -> Result<[u8; 16]> {
    policy.ensure_supported()?;
    let mut iv = [0u8; 16];
    if policy.flags & FLAG_IV_INO_LBLK_64 != 0 {
        if dir_ino > u32::MAX as u64 {
            return Err(Error::kind(
                "IV_INO_LBLK_64 filename dir inode overflow",
                ErrorKind::Invalid,
            ));
        }
        iv[..8].copy_from_slice(&(dir_ino << 32).to_le_bytes());
    } else if policy.flags & FLAG_IV_INO_LBLK_32 != 0 {
        iv[..8].copy_from_slice(&(hashed_ino as u64).to_le_bytes());
    }
    Ok(iv)
}

/// Compute the `IV_INO_LBLK_32` inode hash (returns 0 when the policy does not use it).
pub fn inode_hash_for(
    policy: &FscryptPolicy,
    master: &[u8; MASTER_KEY_LEN],
    ino: u64,
) -> Result<u32> {
    policy.ensure_supported()?;
    if !policy.iv_ino_lblk_32() {
        return Ok(0);
    }
    let key = derive_inode_hash_key(master.as_slice())?;
    Ok(hash_inode_number(&key, ino))
}

/// Decrypt one fscrypt filename ciphertext to plaintext (strips NUL padding).
pub fn decrypt_filename(
    policy: &FscryptPolicy,
    master_key: &[u8; MASTER_KEY_LEN],
    fs_uuid: &[u8; 16],
    dir_ino: u64,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    policy.ensure_supported()?;
    if ciphertext.is_empty() || ciphertext.len() > 512 {
        return Err(Error::kind(
            format!(
                "fscrypt filename ciphertext length {} out of range",
                ciphertext.len()
            ),
            ErrorKind::Length,
        ));
    }
    let pad = policy.filename_pad() as usize;
    if !ciphertext.len().is_multiple_of(pad) {
        return Err(Error::kind(
            format!(
                "fscrypt filename length {} is not a multiple of pad {pad}",
                ciphertext.len()
            ),
            ErrorKind::Length,
        ));
    }
    let fname_key = filename_key_for(policy, master_key, fs_uuid)?;
    let hashed_ino = inode_hash_for(policy, master_key, dir_ino)?;
    let iv = filename_iv(policy, dir_ino, hashed_ino)?;
    let key_arr: [u8; 32] = fname_key
        .try_into()
        .map_err(|_| Error::kind("filename key length", ErrorKind::Length))?;
    cts_decrypt_filename(&key_arr, &iv, pad, ciphertext)
}

/// Encrypt one filename (inverse of [`decrypt_filename`]; useful for fixtures/tests).
pub fn encrypt_filename(
    policy: &FscryptPolicy,
    master_key: &[u8; MASTER_KEY_LEN],
    fs_uuid: &[u8; 16],
    dir_ino: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    policy.ensure_supported()?;
    let fname_key = filename_key_for(policy, master_key, fs_uuid)?;
    let hashed_ino = inode_hash_for(policy, master_key, dir_ino)?;
    let iv = filename_iv(policy, dir_ino, hashed_ino)?;
    let key_arr: [u8; 32] = fname_key
        .try_into()
        .map_err(|_| Error::kind("filename key length", ErrorKind::Length))?;
    super::cts::cts_encrypt_filename(&key_arr, &iv, policy.filename_pad() as usize, plaintext)
}

/// Decrypt one data unit of file contents in place with AES-256-XTS.
pub fn decrypt_content_block(
    policy: &FscryptPolicy,
    master_key: &[u8; MASTER_KEY_LEN],
    fs_uuid: &[u8; 16],
    ino: u64,
    lblk: u64,
    block: &mut [u8],
) -> Result<()> {
    policy.ensure_supported()?;
    if block.is_empty() || block.len() > MAX_CONTENT_BLOCK {
        return Err(Error::kind(
            format!("fscrypt content block length {} out of range", block.len()),
            ErrorKind::Length,
        ));
    }
    let unit = policy.data_unit_size()? as usize;
    if block.len() != unit {
        return Err(Error::kind(
            format!(
                "fscrypt content block length {} != policy data unit size {unit}",
                block.len()
            ),
            ErrorKind::Length,
        ));
    }
    let contents_key = contents_key_for(policy, master_key, fs_uuid)?;
    let key_arr: [u8; CONTENTS_KEY_LEN] = contents_key
        .try_into()
        .map_err(|_| Error::kind("contents key length", ErrorKind::Length))?;
    let hashed_ino = inode_hash_for(policy, master_key, ino)?;
    let iv = content_iv(policy, ino, lblk, hashed_ino)?;
    decrypt_xts(&key_arr, &iv, block)
}

/// Encrypt one data unit of file contents in place (inverse of [`decrypt_content_block`]).
pub fn encrypt_content_block(
    policy: &FscryptPolicy,
    master_key: &[u8; MASTER_KEY_LEN],
    fs_uuid: &[u8; 16],
    ino: u64,
    lblk: u64,
    block: &mut [u8],
) -> Result<()> {
    policy.ensure_supported()?;
    let unit = policy.data_unit_size()? as usize;
    if block.len() != unit || block.is_empty() || block.len() > MAX_CONTENT_BLOCK {
        return Err(Error::kind(
            "fscrypt content block length mismatch",
            ErrorKind::Length,
        ));
    }
    let contents_key = contents_key_for(policy, master_key, fs_uuid)?;
    let key_arr: [u8; CONTENTS_KEY_LEN] = contents_key
        .try_into()
        .map_err(|_| Error::kind("contents key length", ErrorKind::Length))?;
    let hashed_ino = inode_hash_for(policy, master_key, ino)?;
    let iv = content_iv(policy, ino, lblk, hashed_ino)?;
    super::xts::encrypt_xts(&key_arr, &iv, block)
}

/// Helper: decrypt raw filename ciphertext with an already-derived 32-byte filename key and
/// explicit IV (low-level escape hatch used by callers with a precomputed key).
pub fn decrypt_filename_with_key(
    key: &[u8; 32],
    iv: &[u8; 16],
    pad: usize,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    cts_decrypt_filename(key, iv, pad, ciphertext)
}

/// Helper: raw CTS decrypt with a derived key/IV (for tests comparing kernel CS3 behavior).
pub fn decrypt_cts_raw(key: &[u8; 32], iv: &[u8; 16], ciphertext: &[u8]) -> Result<Vec<u8>> {
    decrypt_cts(key, iv, ciphertext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::fscrypt_policy::parse_policy;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    const MASTER_HEX: &str = "f2da50c17c34828d2735b6b638798f9539a1782be97f017584fc5705f43e08c28b7423e4b35f569238690de02f172fc5ab68e59033dfb2403c085a091cef5516";

    fn policy_bytes(
        flags: u8,
        content: u8,
        name: u8,
        log2: u8,
        id: [u8; 16],
        nonce: [u8; 16],
    ) -> Vec<u8> {
        let mut v = vec![2, content, name, flags, log2, 0, 0, 0];
        v.extend_from_slice(&id);
        v.extend_from_slice(&nonce);
        v
    }

    #[test]
    fn select_key_roundtrip_and_dispatch() {
        let master: [u8; 64] = hex(MASTER_HEX).try_into().unwrap();
        let id = key_identifier(&master).unwrap();
        let nonce = [0x11u8; 16];
        let p = parse_policy(&policy_bytes(0x02, 1, 4, 12, id, nonce)).unwrap();
        let cands = [
            MasterKeyCandidate {
                label: "wrong",
                key: &[0u8; 64],
            },
            MasterKeyCandidate {
                label: "ce",
                key: &master,
            },
        ];
        let chosen = select_master_key(&p, &cands).unwrap();
        assert_eq!(chosen.label, "ce");

        // filename roundtrip (non per-mode)
        let uuid = [0xABu8; 16];
        let ct = encrypt_filename(&p, &master, &uuid, 2, b"hello.txt").unwrap();
        assert_eq!(
            decrypt_filename(&p, &master, &uuid, 2, &ct).unwrap(),
            b"hello.txt"
        );
        // contents roundtrip
        let mut block = vec![0x5Au8; 4096];
        let orig = block.clone();
        encrypt_content_block(&p, &master, &uuid, 42, 0, &mut block).unwrap();
        assert_ne!(block, orig);
        decrypt_content_block(&p, &master, &uuid, 42, 0, &mut block).unwrap();
        assert_eq!(block, orig);
        // wrong block length rejected
        assert!(decrypt_content_block(&p, &master, &uuid, 42, 0, &mut [0u8; 100]).is_err());
    }

    #[test]
    fn iv_and_hash_rules() {
        let master: [u8; 64] = hex(MASTER_HEX).try_into().unwrap();
        let id = key_identifier(&master).unwrap();
        let p64 = parse_policy(&policy_bytes(FLAG_IV_INO_LBLK_64, 1, 4, 12, id, [0; 16])).unwrap();
        let iv = content_iv(&p64, 0x11223344, 7, 0).unwrap();
        assert_eq!(
            &iv[..8],
            &0x11223344u64.wrapping_shl(32).wrapping_add(7).to_le_bytes()
        );
        let fiv = filename_iv(&p64, 0x55667788, 0).unwrap();
        assert_eq!(&fiv[..8], &(0x55667788u64 << 32).to_le_bytes());

        let p32 = parse_policy(&policy_bytes(FLAG_IV_INO_LBLK_32, 1, 4, 12, id, [0; 16])).unwrap();
        let h = inode_hash_for(&p32, &master, 123).unwrap();
        let expected_iv = (h.wrapping_add(5)) as u64;
        assert_eq!(
            &content_iv(&p32, 123, 5, h).unwrap()[..8],
            &expected_iv.to_le_bytes()
        );
        assert_eq!(
            &filename_iv(&p32, 123, h).unwrap()[..8],
            &(h as u64).to_le_bytes()
        );
        // per-mode filename/content roundtrip uses fs_uuid
        let uuid = [0x77u8; 16];
        let ct = encrypt_filename(&p32, &master, &uuid, 2, b"dir-name").unwrap();
        assert_eq!(
            decrypt_filename(&p32, &master, &uuid, 2, &ct).unwrap(),
            b"dir-name"
        );
        let mut blk = vec![0x33u8; 4096];
        encrypt_content_block(&p32, &master, &uuid, 9, 1, &mut blk).unwrap();
        decrypt_content_block(&p32, &master, &uuid, 9, 1, &mut blk).unwrap();
        assert!(blk.iter().all(|&b| b == 0x33));
    }

    #[test]
    fn unsupported_policies_return_unsupported_kind() {
        let id = [0u8; 16];
        let direct = parse_policy(&policy_bytes(0x04, 1, 4, 12, id, [0; 16])).unwrap();
        let e = direct.ensure_supported().unwrap_err();
        assert_eq!(e.error_kind(), ErrorKind::Unsupported);
        let adiantum = parse_policy(&policy_bytes(0, 9, 4, 12, id, [0; 16])).unwrap();
        assert_eq!(
            adiantum.ensure_supported().unwrap_err().error_kind(),
            ErrorKind::Unsupported
        );
        let hctr2 = parse_policy(&policy_bytes(0, 10, 4, 12, id, [0; 16])).unwrap();
        assert_eq!(
            hctr2.ensure_supported().unwrap_err().error_kind(),
            ErrorKind::Unsupported
        );
        // v1 not decryptable
        let mut v1 = vec![1, 1, 4, 0];
        v1.extend_from_slice(&[0x11; 8]);
        v1.extend_from_slice(&[0x22; 16]);
        assert!(parse_policy(&v1).unwrap().ensure_supported().is_err());
    }
}
