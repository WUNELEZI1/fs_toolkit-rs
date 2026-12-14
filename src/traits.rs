//! Unified filesystem abstraction: read / write / erase / extended attributes.
//! All three filesystems (ext4/f2fs/erofs) implement the same set of traits, so injection workflows are not tied to a specific format.

use std::collections::BTreeMap;

use crate::error::{Error, Result};

/// Directory entry type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
    Block,
    Char,
    Fifo,
    Socket,
    Unknown,
}

impl EntryKind {
    /// Derive the type from the POSIX mode.
    pub fn from_mode(mode: u16) -> Self {
        match mode & 0xF000 {
            0x8000 => Self::File,
            0x4000 => Self::Dir,
            0xA000 => Self::Symlink,
            0x6000 => Self::Block,
            0x2000 => Self::Char,
            0x1000 => Self::Fifo,
            0xC000 => Self::Socket,
            _ => Self::Unknown,
        }
    }
}

/// A filesystem entry (produced by the read side / consumed by the write side).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Name (without path). **For display only**: in an fscrypt-encrypted directory, filenames are arbitrary binary data,
    /// and this is the result of `from_utf8_lossy`; it cannot be used for locating.
    pub name: String,
    /// The **raw bytes** of the name (directory entry `d_name` / dentry name verbatim).
    /// In the fscrypt case this is the input to the CTS ciphertext; it, rather than `name`, must be used to locate a file.
    pub name_raw: Vec<u8>,
    /// Root-relative path, e.g., `system/build.prop`. The root is `""`.
    pub path: String,
    pub kind: EntryKind,
    pub size: u64,
    /// The full st_mode (including type bits + permission bits).
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub mtime: i64,
    /// Inode number (if the format has one).
    pub inode: u64,
    /// Symlink target (only for Symlink).
    pub symlink_target: Option<String>,
    /// Extended attributes (security.selinux, etc.).
    pub xattrs: BTreeMap<String, Vec<u8>>,
}

impl Entry {
    pub fn new(name: impl Into<String>, path: impl Into<String>, kind: EntryKind) -> Self {
        let name = name.into();
        Self {
            name_raw: name.as_bytes().to_vec(),
            name,
            path: path.into(),
            kind,
            size: 0,
            mode: 0,
            uid: 0,
            gid: 0,
            mtime: 0,
            inode: 0,
            symlink_target: None,
            xattrs: BTreeMap::new(),
        }
    }

    /// Get the raw bytes of the name (input to fscrypt CTS ciphertext).
    pub fn raw_name(&self) -> &[u8] {
        &self.name_raw
    }

    /// Get security.selinux (with the trailing NUL removed).
    pub fn selinux(&self) -> Option<&[u8]> {
        self.xattrs
            .get("security.selinux")
            .map(|v| v.strip_suffix(&[0]).unwrap_or(v))
    }
}

/// A file data unit: `(logical block number, byte content, whether it is zero-filled)`.
///
/// A zero-filled unit = a sparse file hole or an ext4 unwritten extent;
/// the caller should skip decryption for it directly.
pub type DataUnit = (u64, Vec<u8>, bool);

/// Read-only filesystem interface.
pub trait FsReader {
    /// List direct children of a directory.
    fn list(&mut self, path: &str) -> Result<Vec<Entry>>;
    /// Recursively list all entries (excluding the root).
    fn walk(&mut self) -> Result<Vec<Entry>>;
    /// Read the raw bytes of a file.
    fn read(&mut self, path: &str) -> Result<Vec<u8>>;
    /// Query the metadata of a single entry.
    fn stat(&mut self, path: &str) -> Result<Entry>;
    /// Read a specified extended attribute.
    fn xattr(&mut self, path: &str, name: &str) -> Result<Option<Vec<u8>>>;
    /// Filesystem type name.
    fn kind(&self) -> &'static str;

    // ── extended API for inode-based addressing ────────────────────────────
    //
    // Purpose: in an fscrypt (FBE) encrypted directory, filenames are **arbitrary binary data** and cannot be expressed with a `String`
    // path; these APIs bypass path resolution and hand the raw on-disk bytes to the caller,
    // who is responsible for CTS/XTS/HKDF and other cryptography (mtkclient-rs).
    //
    // The default implementation returns "unsupported"; each filesystem overrides it as needed.

    /// Get the raw name bytes of a directory entry by inode (input to fscrypt CTS ciphertext).
    fn raw_name(&mut self, _ino: u64) -> Result<Vec<u8>> {
        Err(Error::msg(
            "this filesystem does not support getting raw filenames by inode",
        ))
    }

    /// Get extended attributes by inode (bypassing encrypted paths).
    fn xattr_by_inode(&mut self, _ino: u64, _name: &str) -> Result<Option<Vec<u8>>> {
        Err(Error::msg(
            "this filesystem does not support getting xattrs by inode",
        ))
    }

    /// Read the raw file content by inode (input to fscrypt content XTS ciphertext).
    fn read_by_inode(&mut self, _ino: u64) -> Result<Vec<u8>> {
        Err(Error::msg(
            "this filesystem does not support reading content by inode",
        ))
    }

    /// Get the **complete** raw bytes of the fscrypt policy context by inode.
    ///
    /// Returns a v1 (28-byte) or v2 (40-byte) policy context, from which the caller parses it;
    /// contents_mode / filenames_mode / flags / master_key_identifier / nonce。
    /// only having the nonce cannot select a key or determine `IV_INO_LBLK_64/32`.
    fn fscrypt_context_by_inode(&mut self, _ino: u64) -> Result<Option<Vec<u8>>> {
        Err(Error::msg(
            "this filesystem does not support getting the fscrypt context by inode",
        ))
    }

    /// Filesystem UUID (ext4 superblock `s_uuid`).
    ///
    /// It is required for per-mode key derivation of `IV_INO_LBLK_64` / `IV_INO_LBLK_32`:
    /// HKDF info = `mode_num(1) || fs_uuid(16)`。
    fn fs_uuid(&mut self) -> Result<[u8; 16]> {
        Err(Error::msg(
            "this filesystem does not support getting fs_uuid",
        ))
    }

    /// Read file data by inode and return data units keyed by **logical block number**.
    ///
    /// Returns a sequence of `(lblk, bytes, is_zero)` in ascending `lblk` order:
    /// - `lblk` is the logical block number (ext4 `ee_block`), used by fscrypt to
    ///   derive the IV for `IV_INO_LBLK_32/64`;
    /// - `is_zero=true` means the unit is a hole or an unwritten extent,
    ///   and `bytes` is an equal-length zero fill, for which the caller should skip decryption directly.
    fn read_inode_data_units(&mut self, _ino: u64) -> Result<Vec<DataUnit>> {
        Err(Error::msg(
            "this filesystem does not support getting data units by inode",
        ))
    }
}

/// Write-side input node: path + content source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// Byte content.
    Inline(Vec<u8>),
    /// Read from a host file (avoiding keeping the whole tree resident in memory).
    HostFile(std::path::PathBuf),
    /// Empty (directory / symlink).
    None,
}

/// Write-side node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub entry: Entry,
    pub content: Content,
}

impl Node {
    pub fn file(path: impl Into<String>, content: Vec<u8>) -> Self {
        let path = path.into();
        let name = path.rsplit('/').next().unwrap_or(&path).to_string();
        let mut e = Entry::new(name, path, EntryKind::File);
        e.size = content.len() as u64;
        e.mode = 0o100644;
        Self {
            entry: e,
            content: Content::Inline(content),
        }
    }

    pub fn dir(path: impl Into<String>) -> Self {
        let path = path.into();
        let name = path.rsplit('/').next().unwrap_or(&path).to_string();
        let mut e = Entry::new(name, path, EntryKind::Dir);
        e.mode = 0o040755;
        Self {
            entry: e,
            content: Content::None,
        }
    }

    pub fn symlink(path: impl Into<String>, target: impl Into<String>) -> Self {
        let path = path.into();
        let name = path.rsplit('/').next().unwrap_or(&path).to_string();
        let mut e = Entry::new(name, path, EntryKind::Symlink);
        e.mode = 0o120777;
        e.symlink_target = Some(target.into());
        Self {
            entry: e,
            content: Content::None,
        }
    }
}

/// Write-only filesystem interface (build an image from a node tree).
pub trait FsWriter {
    /// Write the node tree into `out`, with a target partition total size of `total_size`.
    fn build(
        &mut self,
        nodes: &[Node],
        total_size: u64,
        out: &mut dyn std::io::Write,
    ) -> Result<()>;
    /// Filesystem type name.
    fn kind(&self) -> &'static str;

    // ── extended API for inode-based addressing ────────────────────────────
    //
    // Purpose: in an fscrypt (FBE) encrypted directory, filenames are **arbitrary binary data** and cannot be expressed with a `String`
    // path; these APIs bypass path resolution and hand the raw on-disk bytes to the caller,
    // who is responsible for CTS/XTS/HKDF and other cryptography (mtkclient-rs).
    //
    // The default implementation returns "unsupported"; each filesystem overrides it as needed.

    /// Get the raw name bytes of a directory entry by inode (input to fscrypt CTS ciphertext).
    fn raw_name(&mut self, _ino: u64) -> Result<Vec<u8>> {
        Err(Error::msg(
            "this filesystem does not support getting raw filenames by inode",
        ))
    }

    /// Get extended attributes by inode (bypassing encrypted paths).
    fn xattr_by_inode(&mut self, _ino: u64, _name: &str) -> Result<Option<Vec<u8>>> {
        Err(Error::msg(
            "this filesystem does not support getting xattrs by inode",
        ))
    }

    /// Read the raw file content by inode (input to fscrypt content XTS ciphertext).
    fn read_by_inode(&mut self, _ino: u64) -> Result<Vec<u8>> {
        Err(Error::msg(
            "this filesystem does not support reading content by inode",
        ))
    }

    /// Get the **complete** raw bytes of the fscrypt policy context by inode.
    ///
    /// Returns a v1 (28-byte) or v2 (40-byte) policy context, from which the caller parses it;
    /// contents_mode / filenames_mode / flags / master_key_identifier / nonce。
    /// only having the nonce cannot select a key or determine `IV_INO_LBLK_64/32`.
    fn fscrypt_context_by_inode(&mut self, _ino: u64) -> Result<Option<Vec<u8>>> {
        Err(Error::msg(
            "this filesystem does not support getting the fscrypt context by inode",
        ))
    }

    /// Filesystem UUID (ext4 superblock `s_uuid`).
    ///
    /// It is required for per-mode key derivation of `IV_INO_LBLK_64` / `IV_INO_LBLK_32`:
    /// HKDF info = `mode_num(1) || fs_uuid(16)`。
    fn fs_uuid(&mut self) -> Result<[u8; 16]> {
        Err(Error::msg(
            "this filesystem does not support getting fs_uuid",
        ))
    }

    /// Read file data by inode and return data units keyed by **logical block number**.
    ///
    /// Returns a sequence of `(lblk, bytes, is_zero)` in ascending `lblk` order:
    /// - `lblk` is the logical block number (ext4 `ee_block`), used by fscrypt to
    ///   derive the IV for `IV_INO_LBLK_32/64`;
    /// - `is_zero=true` means the unit is a hole or an unwritten extent,
    ///   and `bytes` is an equal-length zero fill, for which the caller should skip decryption directly.
    fn read_inode_data_units(&mut self, _ino: u64) -> Result<Vec<DataUnit>> {
        Err(Error::msg(
            "this filesystem does not support getting data units by inode",
        ))
    }
}

/// Erase / format interface.
pub trait FsEraser {
    /// Format an empty image and write it into `out`.
    fn format(&mut self, total_size: u64, out: &mut dyn std::io::Write) -> Result<()>;
    /// Type name.
    fn kind(&self) -> &'static str;
}
