//! Unified high-level API: the main entry point other crates depend on.
//!
//! Goal: do "detect -> read -> extract -> modify -> write back" in a few lines,
//! without exposing internal superblock / extent implementation details.
//!
//! ```no_run
//! use fs_toolkit::api::{FsImage, Overlay};
//! use fs_toolkit::io::{FileImage, RandomRead};
//!
//! let mut io = FileImage::open("system.img")?;
//! let total_size = io.size();
//! let img = FsImage::detect(&mut io)?;
//! let entries = img.walk(&mut io)?;
//! let mut ov = Overlay::new();
//! ov.put("system/build.prop", b"ro.build=modified".to_vec());
//! let mut out = std::fs::File::create("system_new.img")?;
//! img.commit(&mut io, &ov, total_size, &mut out)?;
//! # Ok::<(), fs_toolkit::Error>(())
//! ```
//!
//! Rewrite semantics: read-modify-rebuild. Read all nodes of the source image, apply an Overlay
//! (add/replace/delete/change attributes), then rebuild a new image with the writer; unchanged nodes are kept as-is.
//! ext4/f2fs/erofs all support rebuilding from a Node tree on the write side; sparse is a container and must be expanded first.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Error, ErrorKind, Result};
use crate::io::RandomRead;
use crate::traits::{Content, Entry, EntryKind, FsReader, FsWriter, Node};

/// Supported image / filesystem types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsKind {
    Ext4,
    F2fs,
    Erofs,
    /// Android sparse container (must be expanded to a linear image before parsing the inner FS).
    Sparse,
    /// Unrecognized type: `detect` strictly returns Err, but the upper facade can use this variant for layered fallback hints.
    Unknown,
}

impl FsKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            FsKind::Ext4 => "ext4",
            FsKind::F2fs => "f2fs",
            FsKind::Erofs => "erofs",
            FsKind::Sparse => "sparse",
            FsKind::Unknown => "unknown",
        }
    }

    /// Parse a type token (case-insensitive); unknown returns `Unknown` as fallback.
    pub fn from_token(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "ext4" => FsKind::Ext4,
            "f2fs" => FsKind::F2fs,
            "erofs" => FsKind::Erofs,
            "sparse" => FsKind::Sparse,
            _ => FsKind::Unknown,
        }
    }

    /// Whether a full write side is available (can commit rewrites).
    pub fn writable(&self) -> bool {
        matches!(self, FsKind::Ext4 | FsKind::F2fs | FsKind::Erofs)
    }
}

/// Detect image type (read header magic, do not load the entire image).
pub fn detect(io: &mut dyn RandomRead) -> Result<FsKind> {
    use crate::image::sparse::SPARSE_MAGIC;

    let head = io.read_at(0, 4)?;
    if head.len() >= 4 && u32::from_le_bytes(head[0..4].try_into().unwrap()) == SPARSE_MAGIC {
        return Ok(FsKind::Sparse);
    }
    let sb = io.read_at(1024, 1024)?;
    if sb.len() >= 58 && u16::from_le_bytes([sb[56], sb[57]]) == 0xEF53 {
        return Ok(FsKind::Ext4);
    }
    if sb.len() >= 4 {
        let m = u32::from_le_bytes(sb[0..4].try_into().unwrap());
        if m == 0xF2F5_2010 {
            return Ok(FsKind::F2fs);
        }
        if m == 0xE0F5_E1E2 {
            return Ok(FsKind::Erofs);
        }
    }
    Err(Error::kind(
        "Unrecognized image type (ext4/f2fs/erofs/sparse)",
        ErrorKind::Unrecognized,
    ))
}

/// Unified image handle. Stores only the type; all operations borrow IO per method, avoiding long-lived mutable borrows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsImage {
    pub kind: FsKind,
}

impl FsImage {
    /// Construct from a known type.
    pub fn new(kind: FsKind) -> Self {
        Self { kind }
    }

    /// Construct via auto-detection.
    pub fn detect(io: &mut dyn RandomRead) -> Result<Self> {
        Ok(Self { kind: detect(io)? })
    }

    /// List direct children of a directory.
    pub fn list(&self, io: &mut dyn RandomRead, path: &str) -> Result<Vec<Entry>> {
        with_reader(self.kind, io, |r| r.list(path))
    }

    /// Recursively list all entries.
    pub fn walk(&self, io: &mut dyn RandomRead) -> Result<Vec<Entry>> {
        with_reader(self.kind, io, |r| r.walk())
    }

    /// Read the contents of a single file.
    pub fn read(&self, io: &mut dyn RandomRead, path: &str) -> Result<Vec<u8>> {
        with_reader(self.kind, io, |r| r.read(path))
    }

    /// Query entry metadata.
    pub fn stat(&self, io: &mut dyn RandomRead, path: &str) -> Result<Entry> {
        with_reader(self.kind, io, |r| r.stat(path))
    }

    /// Read a specified extended attribute.
    pub fn xattr(
        &self,
        io: &mut dyn RandomRead,
        path: &str,
        name: &str,
    ) -> Result<Option<Vec<u8>>> {
        with_reader(self.kind, io, |r| r.xattr(path, name))
    }

    /// Read the whole filesystem into a Node tree (for rewrite/migration consumers).
    ///
    /// Note: this materialises every file's content in memory. For large partitions
    /// prefer [`FsImage::for_each_file`], which reads content lazily per callback.
    pub fn read_nodes(&self, io: &mut dyn RandomRead) -> Result<Vec<Node>> {
        let entries = self.walk(io)?;
        let mut nodes = Vec::with_capacity(entries.len());
        for e in entries {
            let content = match e.kind {
                EntryKind::File => Content::Inline(self.read(io, &e.path)?),
                _ => Content::None,
            };
            nodes.push(Node { entry: e, content });
        }
        Ok(nodes)
    }

    /// Visit each regular file one at a time, reading its content lazily.
    ///
    /// This is the low-memory alternative to [`FsImage::read_nodes`] for large
    /// partitions: the entry list itself is bounded by inode count, and file bytes
    /// are only materialised when the callback calls `read`. Callers can stream a
    /// file straight to a sink (hash it, extract it, patch it) without holding the
    /// whole filesystem in memory. Returning `Err` from the callback stops the walk
    /// and propagates the error.
    ///
    /// ```
    /// # use fs_toolkit::api::{FsImage, FsKind};
    /// # use fs_toolkit::io::{MemImage, RandomRead};
    /// # fn demo(io: &mut MemImage<&[u8]>) -> fs_toolkit::Result<()> {
    /// let img = FsImage::new(FsKind::Ext4);
    /// let mut total = 0u64;
    /// img.for_each_file(io, |entry, read| {
    ///     if entry.size > 0 {
    ///         total += read()?.len() as u64;
    ///     }
    ///     Ok(())
    /// })?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn for_each_file<F>(&self, io: &mut dyn RandomRead, mut visit: F) -> Result<()>
    where
        F: FnMut(&Entry, &mut dyn FnMut() -> Result<Vec<u8>>) -> Result<()>,
    {
        let kind = self.kind;
        with_reader(kind, io, |r| {
            for e in r.walk()? {
                if e.kind != EntryKind::File {
                    continue;
                }
                let path = e.path.clone();
                let mut reader = || r.read(&path);
                visit(&e, &mut reader)?;
            }
            Ok(())
        })
    }

    /// Apply an Overlay and rebuild the image into `out`.
    ///
    /// `total_size` is the target partition size (bytes). Reading finishes within the short borrow of `io`,
    /// then releases it, so `out` may be a different target than `io` (including a newly created file).
    pub fn commit(
        &self,
        io: &mut dyn RandomRead,
        overlay: &Overlay,
        total_size: u64,
        out: &mut dyn std::io::Write,
    ) -> Result<()> {
        if self.kind == FsKind::Sparse {
            return Err(Error::msg(
                "sparse is a container; expand to a linear image before commit",
            ));
        }
        if !self.kind.writable() {
            return Err(Error::msg(format!(
                "{} does not support commit rewrite",
                self.kind.as_str()
            )));
        }

        let mut nodes = self.read_nodes(io)?;
        overlay.apply(&mut nodes, total_size)?;

        match self.kind {
            FsKind::Ext4 => {
                let mut writer = crate::fs::ext4::Ext4Writer;
                writer.build(&nodes, total_size, out)
            }
            FsKind::F2fs => {
                let mut writer = crate::fs::f2fs::F2fsWriter::new();
                writer.build(&nodes, total_size, out)
            }
            FsKind::Erofs => {
                let mut writer = crate::fs::erofs::ErofsWriter::new();
                writer.build(&nodes, total_size, out)
            }
            FsKind::Sparse => Err(Error::msg(
                "sparse is a container; expand to a linear image before commit",
            )),
            FsKind::Unknown => Err(Error::msg("Unknown filesystem type; cannot commit")),
        }
    }
}

/// Named counts of an [`Overlay`]'s modification set, for audit logs and dry-run reports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OverlayStats {
    pub puts: usize,
    pub deletes: usize,
    pub mkdirs: usize,
    pub attrs: usize,
}

impl OverlayStats {
    /// Total number of operations across all categories.
    pub fn total(self) -> usize {
        self.puts + self.deletes + self.mkdirs + self.attrs
    }
}

/// The set of incremental modifications to an image.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Overlay {
    /// File contents to add or replace: path -> bytes.
    puts: BTreeMap<String, Vec<u8>>,
    /// Paths to delete.
    deletes: BTreeSet<String>,
    /// Metadata overrides for existing entries (mode/uid/gid/selinux).
    attrs: BTreeMap<String, AttrPatch>,
    /// Directories to create (avoid missing parents when putting deep paths).
    mkdirs: BTreeSet<String>,
}

/// Metadata patch. None means leave that field unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AttrPatch {
    pub mode: Option<u16>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub selinux: Option<Vec<u8>>,
}

impl Overlay {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add/replace a file.
    pub fn put(&mut self, path: impl Into<String>, data: Vec<u8>) -> &mut Self {
        self.puts.insert(normalize(path.into()), data);
        self
    }

    /// Delete a path (its subtree naturally disappears when the writer rebuilds).
    pub fn delete(&mut self, path: impl Into<String>) -> &mut Self {
        self.deletes.insert(normalize(path.into()));
        self
    }

    /// Alias of [`Overlay::delete`], matching the `remove` terminology used in the
    /// README and common filesystem APIs. Both names are kept so downstream tools
    /// can use whichever reads more naturally.
    pub fn remove(&mut self, path: impl Into<String>) -> &mut Self {
        self.delete(path)
    }

    /// Create a directory.
    pub fn mkdir(&mut self, path: impl Into<String>) -> &mut Self {
        self.mkdirs.insert(normalize(path.into()));
        self
    }

    /// Apply a metadata patch to a path (file/directory/symlink are all allowed).
    pub fn attr(&mut self, path: impl Into<String>, patch: AttrPatch) -> &mut Self {
        self.attrs.insert(normalize(path.into()), patch);
        self
    }

    /// Read the current modification set as an unnamed tuple `(puts, deletes, mkdirs, attrs)`.
    ///
    /// Kept for backward compatibility. Prefer [`Overlay::stats`] for new code, which
    /// returns named fields suitable for audit logs.
    pub fn summary(&self) -> (usize, usize, usize, usize) {
        let s = self.stats();
        (s.puts, s.deletes, s.mkdirs, s.attrs)
    }

    /// Read the current modification set with named fields (for debugging/auditing).
    pub fn stats(&self) -> OverlayStats {
        OverlayStats {
            puts: self.puts.len(),
            deletes: self.deletes.len(),
            mkdirs: self.mkdirs.len(),
            attrs: self.attrs.len(),
        }
    }

    /// Apply to the node tree.
    fn apply(&self, nodes: &mut Vec<Node>, total_size: u64) -> Result<()> {
        let _ = total_size; // reserved: capacity check can be added later

        // 1) Delete: exact path + subtree. Compare as byte slices so the hot path
        //    (every node × every delete entry) allocates nothing. An empty delete
        //    target means the image root and removes the whole tree.
        nodes.retain(|n| {
            let p = n.entry.path.as_bytes();
            !self.deletes.iter().any(|d| {
                if d.is_empty() {
                    return true; // deleting "" clears the entire tree
                }
                let db = d.as_bytes();
                p == db || (p.len() > db.len() && p.starts_with(db) && p[db.len()] == b'/')
            })
        });

        // 2) Ensure parent directories for put/mkdir exist (auto-created, mode defaults to 0755)
        let mut need_dirs: BTreeSet<String> = self.mkdirs.clone();
        for p in self.puts.keys() {
            need_dirs.extend(ancestors(p));
        }
        for dir in need_dirs {
            if dir.is_empty() {
                continue;
            }
            if !nodes.iter().any(|n| n.entry.path == dir) {
                nodes.push(Node::dir(dir));
            }
        }

        // 3) Replace existing files / append new files
        for (path, data) in &self.puts {
            if let Some(n) = nodes.iter_mut().find(|n| n.entry.path == *path) {
                if n.entry.kind != EntryKind::File {
                    return Err(Error::msg(format!(
                        "overlay.put target is not a regular file: {path}"
                    )));
                }
                n.entry.size = data.len() as u64;
                n.content = Content::Inline(data.clone());
            } else {
                let mut n = Node::file(path.clone(), data.clone());
                n.entry.uid = 0;
                n.entry.gid = 0;
                nodes.push(n);
            }
        }

        // 4) Metadata patch
        for (path, patch) in &self.attrs {
            let n = nodes
                .iter_mut()
                .find(|n| n.entry.path == *path)
                .ok_or_else(|| Error::msg(format!("overlay.attr target not found: {path}")))?;
            if let Some(m) = patch.mode {
                n.entry.mode = m;
            }
            if let Some(u) = patch.uid {
                n.entry.uid = u;
            }
            if let Some(g) = patch.gid {
                n.entry.gid = g;
            }
            if let Some(sel) = &patch.selinux {
                n.entry
                    .xattrs
                    .insert("security.selinux".into(), sel.clone());
            }
        }

        Ok(())
    }
}

/// Normalize an overlay path: strip leading/trailing `/`, collapse duplicate `/`, and
/// resolve `.` / `..` segments so an overlay can never escape the image root.
/// The root directory returns an empty string. A leading `..` is clamped at the root
/// (never retained), matching the behavior of `Path::components` on a rooted path.
fn normalize(p: String) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

/// Return all ancestor directories of a path (excluding itself and the empty string).
fn ancestors(path: &str) -> impl Iterator<Item = String> + '_ {
    let mut parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let mut idx = parts.len();
    std::iter::from_fn(move || {
        if idx <= 1 {
            return None;
        }
        idx -= 1;
        parts.truncate(idx);
        Some(parts.join("/"))
    })
}

/// Build a read-only reader by type and run a closure (method-level borrow, released after the closure returns).
fn with_reader<T>(
    kind: FsKind,
    io: &mut dyn RandomRead,
    f: impl FnOnce(&mut dyn FsReader) -> Result<T>,
) -> Result<T> {
    match kind {
        FsKind::Ext4 => f(&mut crate::fs::ext4::Ext4Reader::open(io)?),
        FsKind::Erofs => f(&mut crate::fs::erofs::ErofsReader::open(io)?),
        FsKind::F2fs => f(&mut crate::fs::f2fs::F2fsReader::open(io)?),
        FsKind::Sparse => Err(Error::msg(
            "sparse is a container; expand to a linear image before FS operations",
        )),
        FsKind::Unknown => Err(Error::msg("Unknown filesystem type; cannot read")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_paths() {
        assert_eq!(
            normalize("/system//build.prop/".into()),
            "system/build.prop"
        );
        assert_eq!(normalize("/".into()), "");
        // dot / dotdot resolution; leading `..` clamped at image root (no escape).
        assert_eq!(normalize("system/./build.prop".into()), "system/build.prop");
        assert_eq!(normalize("system/../vendor/x".into()), "vendor/x");
        assert_eq!(normalize("../../etc/passwd".into()), "etc/passwd");
        assert_eq!(normalize("a/b/../../".into()), "");
    }

    #[test]
    fn overlay_put_delete_attr() {
        let mut nodes = vec![
            Node::file("system/build.prop", b"old".to_vec()),
            Node::file("system/keep", b"keep".to_vec()),
        ];
        let mut ov = Overlay::new();
        ov.put("system/build.prop", b"new".to_vec());
        ov.delete("system/keep");
        ov.mkdir("system/newdir");
        ov.attr(
            "system/build.prop",
            AttrPatch {
                uid: Some(1000),
                selinux: Some(b"u:object_r:system_file:s0\0".to_vec()),
                ..Default::default()
            },
        );

        ov.apply(&mut nodes, 0).unwrap();

        let prop = nodes
            .iter()
            .find(|n| n.entry.path == "system/build.prop")
            .unwrap();
        assert_eq!(prop.content, Content::Inline(b"new".to_vec()));
        assert_eq!(prop.entry.uid, 1000);
        assert!(prop.entry.xattrs.contains_key("security.selinux"));
        assert!(!nodes.iter().any(|n| n.entry.path == "system/keep"));
        assert!(nodes.iter().any(|n| n.entry.path == "system/newdir"));
    }

    #[test]
    fn overlay_remove_alias_and_stats() {
        let mut ov = Overlay::new();
        ov.put("system/build.prop", b"x".to_vec());
        ov.remove("system/old"); // alias of delete
        ov.mkdir("system/newdir");
        ov.attr(
            "system/build.prop",
            AttrPatch {
                mode: Some(0o600),
                ..Default::default()
            },
        );

        let s = ov.stats();
        assert_eq!(s.puts, 1);
        assert_eq!(s.deletes, 1);
        assert_eq!(s.mkdirs, 1);
        assert_eq!(s.attrs, 1);
        assert_eq!(s.total(), 4);
        // Legacy tuple form stays consistent.
        assert_eq!(ov.summary(), (1, 1, 1, 1));

        // remove() must actually delete (not just be a no-op alias).
        let mut nodes = vec![
            Node::file("system/old", b"gone".to_vec()),
            Node::file("system/keep", b"here".to_vec()),
        ];
        let mut ov2 = Overlay::new();
        ov2.remove("system/old");
        ov2.apply(&mut nodes, 0).unwrap();
        assert!(!nodes.iter().any(|n| n.entry.path == "system/old"));
        assert!(nodes.iter().any(|n| n.entry.path == "system/keep"));
    }

    #[test]
    fn overlay_delete_root_clears_tree() {
        let mut nodes = vec![
            Node::file("system/a", b"1".to_vec()),
            Node::file("vendor/b", b"2".to_vec()),
        ];
        let mut ov = Overlay::new();
        ov.delete("/"); // normalizes to "" (image root)
        ov.apply(&mut nodes, 0).unwrap();
        assert!(
            nodes.is_empty(),
            "deleting the image root must clear all nodes"
        );
    }

    #[test]
    fn for_each_file_matches_read_nodes() {
        const IMG: &[u8] = include_bytes!("../tests/fixtures/erofs-system-like.img");
        let mut io = crate::io::MemImage::new(IMG);
        let img = FsImage::new(FsKind::Erofs);

        // Baseline: read_nodes materialises all content.
        let nodes = img.read_nodes(&mut io).unwrap();
        let mut expected: Vec<(String, Vec<u8>)> = nodes
            .into_iter()
            .filter(|n| n.entry.kind == EntryKind::File)
            .map(|n| {
                (
                    n.entry.path,
                    match n.content {
                        Content::Inline(b) => b,
                        _ => Vec::new(),
                    },
                )
            })
            .collect();
        expected.sort();

        // Streaming: content is read lazily inside the callback.
        let mut io2 = crate::io::MemImage::new(IMG);
        let mut got: Vec<(String, Vec<u8>)> = Vec::new();
        img.for_each_file(&mut io2, |entry, read| {
            got.push((entry.path.clone(), read()?));
            Ok(())
        })
        .unwrap();
        got.sort();

        assert_eq!(got, expected);
        assert!(!got.is_empty(), "fixture should contain regular files");
    }

    #[test]
    fn for_each_file_callback_error_propagates() {
        const IMG: &[u8] = include_bytes!("../tests/fixtures/erofs-system-like.img");
        let mut io = crate::io::MemImage::new(IMG);
        let img = FsImage::new(FsKind::Erofs);
        let res = img.for_each_file(&mut io, |_entry, _read| Err(Error::msg("stop early")));
        assert!(res.is_err());
        assert!(res.unwrap_err().message().contains("stop early"));
    }

    #[test]
    fn overlay_auto_parent_dirs() {
        let mut nodes = Vec::new();
        let mut ov = Overlay::new();
        ov.put("a/b/c/file", b"x".to_vec());
        ov.apply(&mut nodes, 0).unwrap();
        assert!(nodes.iter().any(|n| n.entry.path == "a"));
        assert!(nodes.iter().any(|n| n.entry.path == "a/b"));
        assert!(nodes.iter().any(|n| n.entry.path == "a/b/c"));
    }

    #[test]
    fn overlay_delete_subtree() {
        let mut nodes = vec![
            Node::file("system/a", b"1".to_vec()),
            Node::file("system/sub/b", b"2".to_vec()),
            Node::file("other/c", b"3".to_vec()),
        ];
        let mut ov = Overlay::new();
        ov.delete("system");
        ov.apply(&mut nodes, 0).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].entry.path, "other/c");
    }
}
