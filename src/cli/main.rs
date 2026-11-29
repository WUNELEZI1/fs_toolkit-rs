//! fstool — FsToolkit-rs 统一 CLI。零依赖，纯 std 参数解析。
//!
//! 命令：
//!   fstool detect <image>                    自动探测镜像类型
//!   fstool <ext4|f2fs|erofs> info <image>    FS 信息
//!   fstool <ext4|f2fs|erofs> list <image> [path]
//!   fstool <ext4|f2fs|erofs> read <image> <path> [-o <file>]
//!   fstool <ext4|f2fs|erofs> extract <image> [-d <dir>]
//!   fstool ext4 build <src-dir> <manifest> <out.img> <size>
//!   fstool <ext4|f2fs> format <out.img> <size>
//!   fstool sparse info|unpack <file> [-o <file>]
//!   fstool gpt dump <image>
//!   fstool super info <super.img>
//!   fstool payload info|list|extract <payload.bin> [-p <part>] [-o <file>]

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use fs_toolkit::error::{Error, Result};
use fs_toolkit::fs::ext4::Ext4Writer;
use fs_toolkit::fs::f2fs::F2fsEraser;
use fs_toolkit::image::gpt;
use fs_toolkit::image::sparse::SparseImage;
use fs_toolkit::image::superimg;
use fs_toolkit::io::FileImage;
use fs_toolkit::traits::{FsEraser, FsReader, FsWriter, Node};

const HELP: &str = "\
FsToolkit-rs — 零依赖自研文件系统工具链

用法:
  fstool detect <image>                       自动探测镜像类型
  fstool <ext4|f2fs|erofs> info <image>       文件系统信息
  fstool <ext4|f2fs|erofs> list <image> [p]   列目录（p 为根相对路径）
  fstool <ext4|f2fs|erofs> read <image> <p> [-o <file>]  读文件内容
  fstool <ext4|f2fs|erofs> extract <image> [-d <dir>]    全量提取到目录
  fstool ext4 build <src-dir> <manifest> <out.img> <size>  打包（清单 TSV）
  fstool <ext4|f2fs> format <out.img> <size>   格式化出空镜像
  fstool sparse info|unpack <file> [-o <file>] sparse 信息/展开
  fstool gpt dump <image>                     列出 GPT 分区
  fstool super info <super.img>               列出 super 逻辑分区
  fstool boot info <boot.img>                 boot/recovery 头 + ramdisk 信息
  fstool payload info <payload.bin>           OTA payload 头 + 分区清单
  fstool payload list <payload.bin>           列出 payload 内分区
  fstool payload extract <p.bin|ota.zip> -p <part> -o <file>  提取分区镜像
";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "help" || args[0] == "-h" {
        print!("{HELP}");
        return;
    }
    if let Err(e) = dispatch(&args) {
        eprintln!("fstool: error: {e}");
        std::process::exit(1);
    }
}

fn dispatch(args: &[String]) -> Result<()> {
    match args[0].as_str() {
        "detect" => cmd_detect(&args[1..]),
        "ext4" => cmd_fs("ext4", &args[1..]),
        "f2fs" => cmd_fs("f2fs", &args[1..]),
        "erofs" => cmd_fs("erofs", &args[1..]),
        "sparse" => cmd_sparse(&args[1..]),
        "gpt" => cmd_gpt(&args[1..]),
        "super" => cmd_super(&args[1..]),
        "boot" => cmd_boot(&args[1..]),
        "payload" => cmd_payload(&args[1..]),
        other => Err(Error::msg(format!("未知命令: {other}（见 fstool help）"))),
    }
}

/// 通过文件头 magic 探测镜像类型。
fn detect_kind(path: &Path) -> Result<&'static str> {
    use fs_toolkit::io::RandomRead;
    let mut f = FileImage::open(path)?;
    let head = f.read_at(0, 8)?;
    if head.len() == 8 && &head == b"ANDROID!" {
        return Ok("bootimg");
    }
    if head.len() >= 4 && &head[0..4] == b"CrAU" {
        return Ok("payload");
    }
    if head.len() >= 4 && u32::from_le_bytes(head[0..4].try_into().unwrap()) == fs_toolkit::image::sparse::SPARSE_MAGIC {
        return Ok("sparse");
    }
    let sb = f.read_at(1024, 1024)?;
    if sb.len() >= 58 && u16::from_le_bytes([sb[56], sb[57]]) == 0xEF53 {
        return Ok("ext4");
    }
    if sb.len() >= 4 {
        let m = u32::from_le_bytes(sb[0..4].try_into().unwrap());
        if m == 0xF2F5_2010 { return Ok("f2fs"); }
        if m == 0xE0F5_E1E2 { return Ok("erofs"); }
    }
    Err(Error::msg("无法识别镜像类型（非 ext4/f2fs/erofs/sparse）"))
}

fn cmd_detect(a: &[String]) -> Result<()> {
    let path = a.first().ok_or_else(|| Error::msg("用法: fstool detect <image>"))?;
    println!("{}", detect_kind(Path::new(path))?);
    Ok(())
}

fn cmd_fs(kind: &str, a: &[String]) -> Result<()> {
    use fs_toolkit::traits::EntryKind;
    use fs_toolkit::io::RandomRead;
    let sub = a.first().ok_or_else(|| Error::msg("缺少子命令"))?;
    if sub == "format" {
        let out = a.get(1).ok_or_else(|| Error::msg("用法: fstool <fs> format <out.img> <size>"))?;
        let size = parse_size(a.get(2).ok_or_else(|| Error::msg("缺少 size"))?)?;
        let mut f = File::create(out)?;
        match kind {
            "ext4" => Ext4Writer.build(&[], size, &mut f)?,
            "f2fs" => F2fsEraser.format(size, &mut f)?,
            _ => return Err(Error::msg(format!("{kind} 暂不支持 format"))),
        }
        println!("OK: formatted {kind} image {out} ({size} bytes)");
        return Ok(());
    }
    if sub == "build" && kind == "ext4" {
        return cmd_ext4_build(&a[1..]);
    }

    let image = a.get(1).ok_or_else(|| Error::msg("缺少镜像路径"))?;
    let mut io = FileImage::open(image)?;

    match sub.as_str() {
        "info" => {
            println!("image:   {image}");
            println!("type:    {}", detect_kind(Path::new(image))?);
            println!("size:    {} bytes", io.size());
            let count = with_reader(kind, &mut io, |r| Ok(r.walk()?.len()))?;
            println!("entries: {count}");
        }
        "list" => {
            let path = a.get(2).map(|s| s.as_str()).unwrap_or("");
            with_reader(kind, &mut io, |r| {
                for e in r.list(path)? {
                    let sel = e.selinux().map(|s| String::from_utf8_lossy(s).into_owned()).unwrap_or_default();
                    let suffix = if sel.is_empty() { String::new() } else { format!("  [{sel}]") };
                    println!("{:<8} {:>10}  {}{}", format!("{:?}", e.kind), e.size, e.path, suffix);
                }
                Ok(())
            })?;
        }
        "read" => {
            let path = a.get(2).ok_or_else(|| Error::msg("用法: ... read <image> <path> [-o file]"))?;
            let data = with_reader(kind, &mut io, |r| r.read(path))?;
            match parse_opt(a, "-o") {
                Some(p) => { fs::write(&p, &data)?; println!("OK: wrote {} bytes to {p}", data.len()); }
                None => { std::io::stdout().write_all(&data)?; }
            }
        }
        "extract" => {
            let dir = parse_opt(a, "-d").unwrap_or_else(|| "extracted".to_string());
            fs::create_dir_all(&dir)?;
            let entries = with_reader(kind, &mut io, |r| r.walk())?;
            let (mut files, mut bytes) = (0usize, 0u64);
            for e in entries {
                if e.kind == EntryKind::Dir { fs::create_dir_all(Path::new(&dir).join(&e.path))?; continue; }
                if e.kind == EntryKind::Symlink { continue; }
                let data = with_reader(kind, &mut io, |r| r.read(&e.path))?;
                let out = Path::new(&dir).join(&e.path);
                if let Some(parent) = out.parent() { fs::create_dir_all(parent)?; }
                fs::write(&out, &data)?;
                files += 1;
                bytes += data.len() as u64;
            }
            println!("OK: extracted {files} files ({bytes} bytes) to {dir}");
        }
        other => return Err(Error::msg(format!("未知子命令: {other}"))),
    }
    Ok(())
}

fn with_reader<R>(kind: &str, io: &mut FileImage, f: impl FnOnce(&mut dyn FsReader) -> Result<R>) -> Result<R> {
    match kind {
        "ext4" => f(&mut fs_toolkit::fs::ext4::Ext4Reader::open(io)?),
        "erofs" => f(&mut fs_toolkit::fs::erofs::ErofsReader::open(io)?),
        "f2fs" => f(&mut fs_toolkit::fs::f2fs::F2fsReader::open(io)?),
        _ => Err(Error::msg(format!("不支持的 FS: {kind}"))),
    }
}

fn cmd_ext4_build(a: &[String]) -> Result<()> {
    let src = a.first().ok_or_else(|| Error::msg("用法: fstool ext4 build <src-dir> <manifest> <out.img> <size>"))?;
    let manifest = a.get(1).ok_or_else(|| Error::msg("缺少 manifest"))?;
    let out = a.get(2).ok_or_else(|| Error::msg("缺少 out.img"))?;
    let size = parse_size(a.get(3).ok_or_else(|| Error::msg("缺少 size"))?)?;

    let mtext = fs::read_to_string(manifest)?;
    let mut nodes: Vec<Node> = Vec::new();
    for line in mtext.lines().filter(|l| !l.is_empty()) {
        let p: Vec<&str> = line.split('\t').collect();
        if p.len() < 8 { return Err(Error::msg(format!("清单行字段不足: {line}"))); }
        let (rel, ty, uid, gid, mode, target) = (p[0], p[1], p[2].parse::<u32>()?, p[3].parse::<u32>()?, p[4].parse::<u16>()?, p[6]);
        let mut n = match ty {
            "d" => Node::dir(rel),
            "l" => Node::symlink(rel, target),
            _ => Node::file(rel, fs::read(Path::new(src).join(rel))?),
        };
        n.entry.uid = uid;
        n.entry.gid = gid;
        n.entry.mode = mode;
        nodes.push(n);
    }
    let mut f = File::create(out)?;
    Ext4Writer.build(&nodes, size, &mut f)?;
    println!("OK: built ext4 image {out} ({} nodes, {size} bytes)", nodes.len());
    Ok(())
}

fn cmd_sparse(a: &[String]) -> Result<()> {
    let sub = a.first().ok_or_else(|| Error::msg("用法: fstool sparse info|unpack <file>"))?;
    let path = a.get(1).ok_or_else(|| Error::msg("缺少文件路径"))?;
    let data = fs::read(path)?;
    let img = SparseImage::parse(&data).map_err(|e| Error::msg(e.to_string()))?;
    match sub.as_str() {
        "info" => {
            println!("chunks:      {}", img.chunks().count());
            println!("expanded:    {} bytes", img.expanded_size());
            println!("has_crc:     {}", img.has_crc());
            img.verify_crc().map_err(|e| Error::msg(e.to_string()))?;
            println!("crc:         OK");
        }
        "unpack" => {
            let out = parse_opt(a, "-o").unwrap_or_else(|| format!("{path}.raw"));
            let mut f = File::create(&out)?;
            let mut total = 0u64;
            let chunks = img.resparse(8 * 1024 * 1024).map_err(|e| Error::msg(e.to_string()))?;
            for part in chunks { f.write_all(&part)?; total += part.len() as u64; }
            println!("OK: unpacked {total} bytes to {out}");
        }
        other => return Err(Error::msg(format!("未知 sparse 子命令: {other}"))),
    }
    Ok(())
}

fn cmd_gpt(a: &[String]) -> Result<()> {
    if a.first().map(|s| s.as_str()) != Some("dump") {
        return Err(Error::msg("用法: fstool gpt dump <image>"));
    }
    let path = a.get(1).ok_or_else(|| Error::msg("缺少镜像路径"))?;
    let table = gpt::parse(&fs::read(path)?)?;
    println!("sector_size: {}", table.sector_size);
    println!("partitions:  {}", table.entries.len());
    for e in &table.entries {
        println!("  {:<16} start={:<12} sectors={:<12} bytes={}", e.name, e.first_lba, e.sectors(), e.bytes());
    }
    Ok(())
}

fn cmd_super(a: &[String]) -> Result<()> {
    if a.first().map(|s| s.as_str()) != Some("info") {
        return Err(Error::msg("用法: fstool super info <super.img>"));
    }
    let path = a.get(1).ok_or_else(|| Error::msg("缺少 super.img"))?;
    let mut io = FileImage::open(path)?;
    let (parts, extents, _) = superimg::parse(&mut io)?;
    println!("partitions: {}", parts.len());
    println!("extents:    {}", extents.len());
    for p in &parts {
        let size: u64 = extents.iter().skip(p.first_extent_index as usize).take(p.num_extents as usize).map(|e| e.size).sum();
        println!("  {:<20} size={size:>12} bytes  attrs={:#x}", p.name, p.attributes);
    }
    Ok(())
}

fn parse_size(s: &str) -> Result<u64> {
    let lower = s.to_ascii_lowercase();
    let (num, mult) = if let Some(v) = lower.strip_suffix("mib") { (v, 1024 * 1024) }
        else if let Some(v) = lower.strip_suffix("mb") { (v, 1000 * 1000) }
        else if let Some(v) = lower.strip_suffix("gib") { (v, 1024 * 1024 * 1024) }
        else if let Some(v) = lower.strip_suffix("gb") { (v, 1_000_000_000) }
        else if let Some(v) = lower.strip_suffix("kib") { (v, 1024) }
        else { (lower.as_str(), 1) };
    Ok(num.trim().parse::<u64>()? * mult)
}

fn parse_opt(a: &[String], key: &str) -> Option<String> {
    a.iter().position(|x| x == key).and_then(|i| a.get(i + 1)).cloned()
}

fn cmd_boot(a: &[String]) -> Result<()> {
    if a.first().map(|s| s.as_str()) != Some("info") {
        return Err(Error::msg("用法: fstool boot info <boot.img>"));
    }
    let path = a.get(1).ok_or_else(|| Error::msg("缺少 boot.img 路径"))?;
    let mut io = FileImage::open(path)?;
    let h = fs_toolkit::image::bootimg::open(&mut io)?;
    println!("image:        {path}");
    println!("version:      {}", h.version);
    println!("page_size:    {}", h.page_size);
    println!("header_size:  {}", h.header_size);
    println!("name:         {}", h.name);
    println!("cmdline:      {}", h.cmdline);
    println!("kernel:       off={:<12} size={}", h.kernel.offset, h.kernel.size);
    println!("ramdisk:      off={:<12} size={}", h.ramdisk.offset, h.ramdisk.size);
    if h.dtb.size > 0 { println!("dtb:          off={:<12} size={}", h.dtb.offset, h.dtb.size); }
    if h.dtbo.size > 0 { println!("dtbo:         off={:<12} size={}", h.dtbo.offset, h.dtbo.size); }
    let fmt = fs_toolkit::image::bootimg::ramdisk_format(&mut io, &h)?;
    println!("ramdisk_fmt:  {fmt}");
    if h.ramdisk.size > 0 {
        let entries = fs_toolkit::image::bootimg::ramdisk_cpio(&mut io, &h)?;
        println!("ramdisk:      {} cpio entries, kind={}", entries.len(),
                 fs_toolkit::image::bootimg::classify(&entries));
    }
    Ok(())
}

/// payload 数据源：裸 payload.bin 用文件随机读；OTA zip 内 payload.bin 解压到内存。
enum PayloadIo {
    File(FileImage),
    Mem(fs_toolkit::io::MemImage<Vec<u8>>),
}
impl fs_toolkit::io::RandomRead for PayloadIo {
    fn read_at(&mut self, offset: u64, len: u64) -> Result<Vec<u8>> {
        match self { Self::File(f) => f.read_at(offset, len), Self::Mem(m) => m.read_at(offset, len) }
    }
    fn size(&self) -> u64 {
        match self { Self::File(f) => f.size(), Self::Mem(m) => m.size() }
    }
}

fn cmd_payload(a: &[String]) -> Result<()> {
    use fs_toolkit::image::payload::{payload_from_zip, Payload};
    use fs_toolkit::io::RandomRead;
    let sub = a.first().map(|s| s.as_str()).unwrap_or("");
    let path = a.get(1).ok_or_else(|| Error::msg("用法: fstool payload <info|list|extract> <payload.bin|ota.zip> [-p part] [-o file]"))?;
    let mut f = FileImage::open(path)?;
    let head = f.read_at(0, 4)?;
    let is_zip = head.len() >= 2 && &head[0..2] == b"PK";
    let mut io = if is_zip {
        println!("input:        OTA zip (提取 payload.bin)");
        let bytes = payload_from_zip(&mut f)?;
        PayloadIo::Mem(fs_toolkit::io::MemImage::new(bytes))
    } else {
        PayloadIo::File(f)
    };
    let p = Payload::parse(&mut io)?;
    match sub {
        "info" => {
            println!("image:        {path}");
            println!("version:      {}", p.version);
            println!("block_size:   {}", p.manifest.block_size);
            println!("minor_ver:    {}", p.manifest.minor_version);
            println!("partial:      {}", p.manifest.partial_update);
            println!("security_patch: {}", p.manifest.security_patch_level);
            println!("partitions:   {}", p.manifest.partitions.len());
            println!("blobs_start:  {}", p.blobs_start);
            for pu in &p.manifest.partitions {
                let ops = pu.operations.len();
                println!("  {:<24} new_size={:<12} ops={}", pu.name, pu.new_size, ops);
            }
        }
        "list" => {
            for pu in &p.manifest.partitions {
                println!("{:<24} new_size={:<12} ops={}", pu.name, pu.new_size, pu.operations.len());
            }
        }
        "extract" => {
            let part = a.iter().position(|s| s == "-p")
                .and_then(|i| a.get(i + 1))
                .ok_or_else(|| Error::msg("extract 需要 -p <分区名>"))?;
            let out = a.iter().position(|s| s == "-o")
                .and_then(|i| a.get(i + 1))
                .ok_or_else(|| Error::msg("extract 需要 -o <输出文件>"))?;
            let data = p.extract(&mut io, part)?;
            std::fs::write(out, &data)?;
            println!("extracted {part} -> {out} ({} bytes)", data.len());
        }
        other => return Err(Error::msg(format!("未知 payload 子命令 {other}"))),
    }
    Ok(())
}
