//! High-level streaming session for flashing tools.
//!
//! [`FsSession`] wraps a [`FileImage`] and a detected [`FsImage`] into a single
//! handle, so callers work with a file path instead of juggling IO and type
//! handles. It also provides safe tree extraction with path-traversal guards.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Component, Path, PathBuf};

use crate::api::{FsImage, FsKind, Overlay};
use crate::error::{Error, ErrorKind, Result};
use crate::io::{FileImage, RandomRead};
use crate::traits::{Entry, EntryKind};

/// A detected filesystem image backed by a host file.
pub struct FsSession {
    io: FileImage,
    img: FsImage,
    path: PathBuf,
}

impl FsSession {
    /// Open a linear image file and auto-detect its filesystem type.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let mut io = FileImage::open(&path)?;
        let img = FsImage::detect(&mut io).map_err(|e| {
            if e.error_kind() == ErrorKind::Unrecognized {
                Error::kind(
                    format!(
                        "unrecognized image '{}'; expand sparse containers first",
                        path.display()
                    ),
                    ErrorKind::Unrecognized,
                )
            } else {
                e.context(path.display().to_string())
            }
        })?;
        Ok(Self { io, img, path })
    }

    /// Open a linear image with an explicitly known filesystem type.
    pub fn open_with_kind(path: impl AsRef<Path>, kind: FsKind) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let io = FileImage::open(&path)?;
        Ok(Self {
            io,
            img: FsImage::new(kind),
            path,
        })
    }

    pub fn kind(&self) -> FsKind {
        self.img.kind
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn size(&self) -> u64 {
        self.io.size()
    }

    pub fn list(&mut self, dir: &str) -> Result<Vec<Entry>> {
        self.img.list(&mut self.io, dir)
    }

    pub fn walk(&mut self) -> Result<Vec<Entry>> {
        self.img.walk(&mut self.io)
    }

    pub fn stat(&mut self, path: &str) -> Result<Entry> {
        self.img.stat(&mut self.io, path)
    }

    pub fn read(&mut self, path: &str) -> Result<Vec<u8>> {
        self.img.read(&mut self.io, path)
    }

    pub fn xattr(&mut self, path: &str, name: &str) -> Result<Option<Vec<u8>>> {
        self.img.xattr(&mut self.io, path, name)
    }

    /// Visit each regular file lazily (low-memory alternative to `read_nodes`).
    pub fn for_each_file<F>(&mut self, visit: F) -> Result<()>
    where
        F: FnMut(&Entry, &mut dyn FnMut() -> Result<Vec<u8>>) -> Result<()>,
    {
        self.img.for_each_file(&mut self.io, visit)
    }

    /// Extract every regular file into `dest`, preserving relative paths.
    /// Entries escaping `dest` via `..` or absolute paths are rejected.
    pub fn extract_all(&mut self, dest: impl AsRef<Path>) -> Result<usize> {
        let dest = dest.as_ref();
        let mut count = 0usize;
        self.img.for_each_file(&mut self.io, |entry, read| {
            let rel = safe_rel_path(&entry.path)?;
            let out_path = dest.join(rel);
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let data = read()?;
            let mut w = BufWriter::new(File::create(&out_path)?);
            w.write_all(&data)?;
            w.flush()?;
            count += 1;
            Ok(())
        })?;
        Ok(count)
    }

    /// Apply an overlay and write a rebuilt image to `out_path`, sized to the
    /// original partition. Returns the byte count written.
    pub fn commit_to(&mut self, overlay: &Overlay, out_path: impl AsRef<Path>) -> Result<u64> {
        let total = self.io.size();
        let mut out = BufWriter::new(File::create(out_path)?);
        self.img.commit(&mut self.io, overlay, total, &mut out)?;
        out.flush()?;
        Ok(total)
    }
}

/// Convert an image-relative path into a safe host relative path.
fn safe_rel_path(p: &str) -> Result<PathBuf> {
    let mut out = PathBuf::new();
    for comp in Path::new(p).components() {
        match comp {
            Component::Normal(c) => out.push(c),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(Error::kind(
                    format!("unsafe path in image: {p}"),
                    ErrorKind::Invalid,
                ));
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(Error::kind("empty path in image", ErrorKind::Invalid));
    }
    Ok(out)
}

/// List regular files only, as `(path, size)` pairs.
pub fn regular_files(entries: &[Entry]) -> Vec<(&str, u64)> {
    entries
        .iter()
        .filter(|e| e.kind == EntryKind::File)
        .map(|e| (e.path.as_str(), e.size))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_rel_path_rejects_traversal() {
        assert_eq!(
            safe_rel_path("system/build.prop").unwrap(),
            PathBuf::from("system/build.prop")
        );
        assert_eq!(safe_rel_path("./a/b").unwrap(), PathBuf::from("a/b"));
        assert!(safe_rel_path("../escape").is_err());
        assert!(safe_rel_path("/absolute").is_err());
        assert!(safe_rel_path("a/../b").is_err());
    }

    #[test]
    fn session_open_and_extract() {
        let img =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/erofs-system-like.img");
        let mut s = FsSession::open(&img).unwrap();
        assert_eq!(s.kind(), FsKind::Erofs);
        assert!(s.size() > 0);
        let entries = s.walk().unwrap();
        assert!(!entries.is_empty());
        assert!(!regular_files(&entries).is_empty());
        let dest = std::env::temp_dir().join("fs_toolkit_session_test");
        let _ = std::fs::remove_dir_all(&dest);
        let n = s.extract_all(&dest).unwrap();
        assert_eq!(n, regular_files(&entries).len());
        let _ = std::fs::remove_dir_all(&dest);
    }
}
