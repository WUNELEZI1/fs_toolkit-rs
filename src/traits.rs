//! 统一文件系统抽象：读 / 写 / 擦 / 扩展属性。
//! 三套 FS（ext4/f2fs/erofs）实现同一组 trait，注入流程不绑定具体格式。

use std::collections::BTreeMap;

use crate::error::Result;

/// 目录项类型。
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
    /// 由 POSIX mode 推导类型。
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

/// 一个文件系统条目（读侧产出 / 写侧消费）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// 名称（不含路径）。
    pub name: String,
    /// 根相对路径，例如 `system/build.prop`。根为 `""`。
    pub path: String,
    pub kind: EntryKind,
    pub size: u64,
    /// 完整 st_mode（含类型位 + 权限位）。
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub mtime: i64,
    /// inode 号（若格式有）。
    pub inode: u64,
    /// 符号链接目标（仅 Symlink）。
    pub symlink_target: Option<String>,
    /// 扩展属性（security.selinux 等）。
    pub xattrs: BTreeMap<String, Vec<u8>>,
}

impl Entry {
    pub fn new(name: impl Into<String>, path: impl Into<String>, kind: EntryKind) -> Self {
        Self {
            name: name.into(),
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

    /// 取 security.selinux（去掉末尾 NUL）。
    pub fn selinux(&self) -> Option<&[u8]> {
        self.xattrs
            .get("security.selinux")
            .map(|v| v.strip_suffix(&[0]).unwrap_or(v))
    }
}

/// 只读文件系统接口。
pub trait FsReader {
    /// 列出目录直接子项。
    fn list(&mut self, path: &str) -> Result<Vec<Entry>>;
    /// 递归列出全部条目（不含根）。
    fn walk(&mut self) -> Result<Vec<Entry>>;
    /// 读文件原始字节。
    fn read(&mut self, path: &str) -> Result<Vec<u8>>;
    /// 查询单个条目元数据。
    fn stat(&mut self, path: &str) -> Result<Entry>;
    /// 读取指定扩展属性。
    fn xattr(&mut self, path: &str, name: &str) -> Result<Option<Vec<u8>>>;
    /// 文件系统类型名。
    fn kind(&self) -> &'static str;
}

/// 写侧输入节点：路径 + 内容来源。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// 字节内容。
    Inline(Vec<u8>),
    /// 从宿主文件读取（避免整树驻留内存）。
    HostFile(std::path::PathBuf),
    /// 空（目录 / 符号链接）。
    None,
}

/// 写侧节点。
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
        Self { entry: e, content: Content::Inline(content) }
    }

    pub fn dir(path: impl Into<String>) -> Self {
        let path = path.into();
        let name = path.rsplit('/').next().unwrap_or(&path).to_string();
        let mut e = Entry::new(name, path, EntryKind::Dir);
        e.mode = 0o040755;
        Self { entry: e, content: Content::None }
    }

    pub fn symlink(path: impl Into<String>, target: impl Into<String>) -> Self {
        let path = path.into();
        let name = path.rsplit('/').next().unwrap_or(&path).to_string();
        let mut e = Entry::new(name, path, EntryKind::Symlink);
        e.mode = 0o120777;
        e.symlink_target = Some(target.into());
        Self { entry: e, content: Content::None }
    }
}

/// 只写文件系统接口（从节点树构建镜像）。
pub trait FsWriter {
    /// 把节点树写入 `out`，目标分区总大小 `total_size`。
    fn build(&mut self, nodes: &[Node], total_size: u64, out: &mut dyn std::io::Write) -> Result<()>;
    /// 文件系统类型名。
    fn kind(&self) -> &'static str;
}

/// 擦除 / 格式化接口。
pub trait FsEraser {
    /// 格式化出空镜像并写入 `out`。
    fn format(&mut self, total_size: u64, out: &mut dyn std::io::Write) -> Result<()>;
    /// 类型名。
    fn kind(&self) -> &'static str;
}
