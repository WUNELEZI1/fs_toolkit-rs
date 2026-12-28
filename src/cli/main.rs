//! fstool — FsToolkit-rs unified CLI. Zero dependencies, pure std argument parsing.
//!
//! Commands:
//! ```text
//!   fstool detect <image>                    auto-detect image type
//!   fstool <ext4|f2fs|erofs> info <image>    FS information
//!   fstool <ext4|f2fs|erofs> list <image> [path]
//!   fstool <ext4|f2fs|erofs> read <image> <path> [-o <file>]
//!   fstool <ext4|f2fs|erofs> extract <image> [-d <dir>]
//!   fstool ext4 build <src-dir> <manifest> <out.img> <size>
//!   fstool <ext4|f2fs> format <out.img> <size>
//!   fstool sparse info|unpack <file> [-o <file>]
//!   fstool gpt dump <image>
//!   fstool super info <super.img>
//!   fstool payload info|list|extract <payload.bin> [-p <part>] [-o <file>]
//! ```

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
FsToolkit-rs - zero-dependency self-developed filesystem toolchain

Usage:
  fstool detect <image>                       auto-detect image type
  fstool <ext4|f2fs|erofs> info <image>       filesystem information
  fstool <ext4|f2fs|erofs> list <image> [p]   list directory (p is root-relative path)
  fstool <ext4|f2fs|erofs> read <image> <p> [-o <file>]  read file contents
  fstool <ext4|f2fs|erofs> extract <image> [-d <dir>]    extract everything to a directory
  fstool ext4 build <src-dir> <manifest> <out.img> <size>  pack (manifest TSV)
  fstool <ext4|f2fs> format <out.img> <size>   format out an empty image
  fstool sparse info|unpack <file> [-o <file>] sparse info/expand
  fstool gpt dump <image>                     list GPT partitions
  fstool super info <super.img>               list super logical partitions
  fstool boot info <boot.img>                 boot/recovery header + ramdisk info
  fstool boot unpack <boot.img> [-d <dir>]    unpack kernel/ramdisk/dtb/dtbo + manifest
  fstool boot repack <dir> -o <out.img>       repack boot image from unpacked directory
  fstool vboot info <vendor_boot.img>         vendor_boot v3/v4 header + ramdisk table
  fstool vboot unpack <vendor_boot.img> [-d <dir>]  unpack vendor_ramdisk/dtb/bootconfig
  fstool vboot repack <dir> -o <out.img>      repack vendor_boot from unpacked directory
  fstool payload info <payload.bin>           OTA payload header + partition list
  fstool payload list <payload.bin>           list partitions inside payload
  fstool payload extract <p.bin|ota.zip> -p <part> -o <file>  extract a partition image
  fstool payload apply <p.bin> -p <part> [--old <old.img>] -o <file>  apply an incremental op
  fstool vbmeta info <vbmeta.img>             parse AVB0 header + descriptors
  fstool vbmeta disable <vbmeta.img> [-o out] [--flags N]  set AVB flags (default 3)
  fstool super unpack <super.img> <name> [-o out]   extract a logical partition
  fstool super pack <super.img> <name> <part.img> [-o out]  write partition back into extents
  fstool seccfg info <seccfg.img>             inspect MTK SecCfg V3/V4 header
  fstool lk info <lk.img>                     parse MTK LK image header chain
  fstool proinfo info <proinfo.img>           parse MTK proinfo block table
  fstool preloader info <preloader.bin>       extract preloader build metadata + SHA-256
  fstool da info <da.bin> [hw_code]           parse MTK DA header + regions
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
        "vboot" | "vendor_boot" => cmd_vboot(&args[1..]),
        "payload" => cmd_payload(&args[1..]),
        "vbmeta" | "avb" => cmd_vbmeta(&args[1..]),
        "seccfg" => cmd_seccfg(&args[1..]),
        "lk" => cmd_lk(&args[1..]),
        "proinfo" => cmd_proinfo(&args[1..]),
        "preloader" => cmd_preloader(&args[1..]),
        "da" => cmd_da(&args[1..]),
        other => Err(Error::msg(format!(
            "unknown command: {other} (see fstool help)"
        ))),
    }
}

/// Detect image type via file header magic.
fn detect_kind(path: &Path) -> Result<&'static str> {
    use fs_toolkit::io::RandomRead;
    let mut f = FileImage::open(path)?;
    // reject short files by total length first, so a low-level short-read error does not mask the "unrecognized" semantics.
    if f.size() < 8 {
        return Err(Error::msg("Unrecognized image type (file too small)"));
    }
    let head = f.read_at(0, 8)?;
    if head.len() == 8 && &head == b"ANDROID!" {
        return Ok("bootimg");
    }
    if head.len() == 8 && &head == b"VNDRBOOT" {
        return Ok("vendor_boot");
    }
    if head.len() >= 4 && &head[0..4] == b"CrAU" {
        return Ok("payload");
    }
    if head.len() >= 4
        && u32::from_le_bytes(head[0..4].try_into().unwrap())
            == fs_toolkit::image::sparse::SPARSE_MAGIC
    {
        return Ok("sparse");
    }
    // a file smaller than the superblock start offset + minimum header cannot be ext4/f2fs/erofs:
    // avoid misreporting "unrecognized" as a low-level short-read error.
    if f.size() < 1024 + 58 {
        return Err(Error::msg("Unrecognized image type (file too small)"));
    }
    let sb = f.read_at(1024, 1024)?;
    if sb.len() >= 58 && u16::from_le_bytes([sb[56], sb[57]]) == 0xEF53 {
        return Ok("ext4");
    }
    if sb.len() >= 4 {
        let m = u32::from_le_bytes(sb[0..4].try_into().unwrap());
        if m == 0xF2F5_2010 {
            return Ok("f2fs");
        }
        if m == 0xE0F5_E1E2 {
            return Ok("erofs");
        }
    }
    Err(Error::msg(
        "Unrecognized image type (not ext4/f2fs/erofs/sparse)",
    ))
}

fn cmd_detect(a: &[String]) -> Result<()> {
    let path = a
        .first()
        .ok_or_else(|| Error::msg("Usage: fstool detect <image>"))?;
    println!("{}", detect_kind(Path::new(path))?);
    Ok(())
}

fn cmd_fs(kind: &str, a: &[String]) -> Result<()> {
    use fs_toolkit::io::RandomRead;
    use fs_toolkit::traits::EntryKind;
    let sub = a.first().ok_or_else(|| Error::msg("missing subcommand"))?;
    if sub == "format" {
        let out = a
            .get(1)
            .ok_or_else(|| Error::msg("Usage: fstool <fs> format <out.img> <size>"))?;
        let size = parse_size(a.get(2).ok_or_else(|| Error::msg("missing size"))?)?;
        let mut f = File::create(out)?;
        let written = match kind {
            "ext4" => fs_toolkit::fs::ext4::format_empty_to(size, &mut f)?,
            "f2fs" => {
                F2fsEraser.format(size, &mut f)?;
                fs::metadata(out).map(|m| m.len()).unwrap_or(0)
            }
            _ => return Err(Error::msg(format!("{kind} does not support format"))),
        };
        println!(
            "OK: formatted {kind} image {out} (partition size {size} bytes, structure prefix {written} bytes)"
        );
        return Ok(());
    }
    if sub == "build" && kind == "ext4" {
        return cmd_ext4_build(&a[1..]);
    }

    let image = a.get(1).ok_or_else(|| Error::msg("missing image path"))?;
    let mut io = FileImage::open(image)?;

    match sub.as_str() {
        "info" => {
            // finish all operations that may fail first, to avoid printing partial info before erroring.
            let detected = detect_kind(Path::new(image))?;
            let size = io.size();
            let count = with_reader(kind, &mut io, |r| Ok(r.walk()?.len()))?;
            println!("image:   {image}");
            println!("type:    {detected}");
            println!("size:    {size} bytes");
            println!("entries: {count}");
        }
        "list" => {
            let path = a.get(2).map(|s| s.as_str()).unwrap_or("");
            with_reader(kind, &mut io, |r| {
                for e in r.list(path)? {
                    let sel = e
                        .selinux()
                        .map(|s| String::from_utf8_lossy(s).into_owned())
                        .unwrap_or_default();
                    let suffix = if sel.is_empty() {
                        String::new()
                    } else {
                        format!("  [{sel}]")
                    };
                    println!(
                        "{:<8} {:>10}  {}{}",
                        format!("{:?}", e.kind),
                        e.size,
                        e.path,
                        suffix
                    );
                }
                Ok(())
            })?;
        }
        "read" => {
            let path = a
                .get(2)
                .ok_or_else(|| Error::msg("Usage: ... read <image> <path> [-o file]"))?;
            let data = with_reader(kind, &mut io, |r| r.read(path))?;
            match parse_opt(a, "-o") {
                Some(p) => {
                    fs::write(&p, &data)?;
                    println!("OK: wrote {} bytes to {p}", data.len());
                }
                None => {
                    std::io::stdout().write_all(&data)?;
                }
            }
        }
        "nid" => {
            // for debugging: read inode data by nid (nodes without a path such as packed inodes). erofs only.
            if kind != "erofs" {
                return Err(Error::msg("nid is only supported for erofs"));
            }
            let nid_s = a
                .get(2)
                .ok_or_else(|| Error::msg("Usage: ... nid <image> <nid> [-o file]"))?;
            let nid: u64 = nid_s
                .parse()
                .map_err(|_| Error::msg(format!("invalid nid: {nid_s}")))?;
            let data = fs_toolkit::fs::erofs::ErofsReader::open(&mut io)?.read_nid(nid)?;
            match parse_opt(a, "-o") {
                Some(p) => {
                    fs::write(&p, &data)?;
                    println!("OK: wrote {} bytes (nid={nid}) to {p}", data.len());
                }
                None => {
                    std::io::stdout().write_all(&data)?;
                }
            }
        }
        "extract" => {
            let dir = parse_opt(a, "-d").unwrap_or_else(|| "extracted".to_string());
            fs::create_dir_all(&dir)?;
            let entries = with_reader(kind, &mut io, |r| r.walk())?;
            let (mut files, mut bytes) = (0usize, 0u64);
            for e in entries {
                if e.kind == EntryKind::Dir {
                    fs::create_dir_all(Path::new(&dir).join(&e.path))?;
                    continue;
                }
                if e.kind == EntryKind::Symlink {
                    continue;
                }
                let data = with_reader(kind, &mut io, |r| r.read(&e.path))?;
                let out = Path::new(&dir).join(&e.path);
                if let Some(parent) = out.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&out, &data)?;
                files += 1;
                bytes += data.len() as u64;
            }
            println!("OK: extracted {files} files ({bytes} bytes) to {dir}");
        }
        other => return Err(Error::msg(format!("unknown subcommand: {other}"))),
    }
    Ok(())
}

fn with_reader<R>(
    kind: &str,
    io: &mut FileImage,
    f: impl FnOnce(&mut dyn FsReader) -> Result<R>,
) -> Result<R> {
    match kind {
        "ext4" => f(&mut fs_toolkit::fs::ext4::Ext4Reader::open(io)?),
        "erofs" => f(&mut fs_toolkit::fs::erofs::ErofsReader::open(io)?),
        "f2fs" => f(&mut fs_toolkit::fs::f2fs::F2fsReader::open(io)?),
        _ => Err(Error::msg(format!("unsupported FS: {kind}"))),
    }
}

fn cmd_ext4_build(a: &[String]) -> Result<()> {
    let src = a.first().ok_or_else(|| {
        Error::msg("Usage: fstool ext4 build <src-dir> <manifest> <out.img> <size>")
    })?;
    let manifest = a.get(1).ok_or_else(|| Error::msg("missing manifest"))?;
    let out = a.get(2).ok_or_else(|| Error::msg("missing out.img"))?;
    let size = parse_size(a.get(3).ok_or_else(|| Error::msg("missing size"))?)?;

    let mtext = fs::read_to_string(manifest)?;
    let mut nodes: Vec<Node> = Vec::new();
    for line in mtext.lines().filter(|l| !l.is_empty()) {
        let p: Vec<&str> = line.split('\t').collect();
        if p.len() < 8 {
            return Err(Error::msg(format!(
                "manifest line has too few fields: {line}"
            )));
        }
        let (rel, ty, uid, gid, mode, target) = (
            p[0],
            p[1],
            p[2].parse::<u32>()?,
            p[3].parse::<u32>()?,
            p[4].parse::<u16>()?,
            p[6],
        );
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
    println!(
        "OK: built ext4 image {out} ({} nodes, {size} bytes)",
        nodes.len()
    );
    Ok(())
}

fn cmd_sparse(a: &[String]) -> Result<()> {
    let sub = a
        .first()
        .ok_or_else(|| Error::msg("Usage: fstool sparse info|unpack <file>"))?;
    let path = a.get(1).ok_or_else(|| Error::msg("missing file path"))?;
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
            let chunks = img
                .resparse(8 * 1024 * 1024)
                .map_err(|e| Error::msg(e.to_string()))?;
            for part in chunks {
                f.write_all(&part)?;
                total += part.len() as u64;
            }
            println!("OK: unpacked {total} bytes to {out}");
        }
        other => return Err(Error::msg(format!("unknown sparse subcommand: {other}"))),
    }
    Ok(())
}

fn cmd_gpt(a: &[String]) -> Result<()> {
    if a.first().map(|s| s.as_str()) != Some("dump") {
        return Err(Error::msg("Usage: fstool gpt dump <image>"));
    }
    let path = a.get(1).ok_or_else(|| Error::msg("missing image path"))?;
    let table = gpt::parse(&fs::read(path)?)?;
    println!("sector_size: {}", table.sector_size);
    println!("partitions:  {}", table.entries.len());
    for e in &table.entries {
        println!(
            "  {:<16} start={:<12} sectors={:<12} bytes={}",
            e.name,
            e.first_lba,
            e.sectors(),
            e.bytes()
        );
    }
    Ok(())
}

fn cmd_super(a: &[String]) -> Result<()> {
    let sub = a.first().map(|s| s.as_str()).unwrap_or("");
    if sub == "unpack" {
        let path = a
            .get(1)
            .ok_or_else(|| Error::msg("Usage: fstool super unpack <super.img> <name> [-o out]"))?;
        let name = a
            .get(2)
            .ok_or_else(|| Error::msg("missing partition name"))?;
        let out = parse_opt(a, "-o").unwrap_or_else(|| format!("{name}.img"));
        let data = fs::read(path)?;
        let part = superimg::unpack_partition(&data, name)?;
        fs::write(&out, &part)?;
        println!("OK: unpacked {name} -> {out} ({} bytes)", part.len());
        return Ok(());
    }
    if sub == "pack" {
        let path = a.get(1).ok_or_else(|| {
            Error::msg("Usage: fstool super pack <super.img> <name> <part.img> [-o out]")
        })?;
        let name = a
            .get(2)
            .ok_or_else(|| Error::msg("missing partition name"))?;
        let part_path = a
            .get(3)
            .ok_or_else(|| Error::msg("missing partition image path"))?;
        let out = parse_opt(a, "-o").unwrap_or_else(|| format!("{path}.packed"));
        let super_bytes = fs::read(path)?;
        let part = fs::read(part_path)?;
        let packed = superimg::pack_partition(&super_bytes, name, &part)?;
        fs::write(&out, &packed)?;
        println!(
            "OK: packed {part_path} into {name} -> {out} ({} bytes)",
            packed.len()
        );
        return Ok(());
    }
    if sub != "info" {
        return Err(Error::msg("Usage: fstool super <info|unpack|pack> ..."));
    }
    let path = a.get(1).ok_or_else(|| Error::msg("missing super.img"))?;
    let mut io = FileImage::open(path)?;
    let meta = superimg::parse(&mut io)?;
    println!("partitions: {}", meta.partitions.len());
    println!("extents:    {}", meta.extents.len());
    println!("groups:     {}", meta.groups.len());
    println!("blockdevs:  {}", meta.block_devices.len());
    for p in &meta.partitions {
        let size: u64 = meta
            .extents
            .iter()
            .skip(p.first_extent_index as usize)
            .take(p.num_extents as usize)
            .map(|e| e.size)
            .sum();
        println!(
            "  {:<20} size={size:>12} bytes  attrs={:#x}",
            p.name, p.attributes
        );
    }
    Ok(())
}

fn parse_size(s: &str) -> Result<u64> {
    let lower = s.to_ascii_lowercase();
    let (num, mult) = if let Some(v) = lower.strip_suffix("mib") {
        (v, 1024 * 1024)
    } else if let Some(v) = lower.strip_suffix("mb") {
        (v, 1000 * 1000)
    } else if let Some(v) = lower.strip_suffix("gib") {
        (v, 1024 * 1024 * 1024)
    } else if let Some(v) = lower.strip_suffix("gb") {
        (v, 1_000_000_000)
    } else if let Some(v) = lower.strip_suffix("kib") {
        (v, 1024)
    } else {
        (lower.as_str(), 1)
    };
    Ok(num.trim().parse::<u64>()? * mult)
}

fn parse_opt(a: &[String], key: &str) -> Option<String> {
    a.iter()
        .position(|x| x == key)
        .and_then(|i| a.get(i + 1))
        .cloned()
}

fn cmd_boot(a: &[String]) -> Result<()> {
    let sub = a.first().map(|s| s.as_str()).unwrap_or("");
    if sub == "unpack" {
        let path = a
            .get(1)
            .ok_or_else(|| Error::msg("Usage: fstool boot unpack <boot.img> [-d <dir>]"))?;
        let dir = parse_opt(a, "-d").unwrap_or_else(|| format!("{path}.unpacked"));
        let mut io = FileImage::open(path)?;
        let h = fs_toolkit::image::bootimg::unpack(&mut io, Path::new(&dir))?;
        println!("OK: unpacked {path} ({}) -> {dir}", h.version);
        return Ok(());
    }
    if sub == "repack" {
        let dir = a
            .get(1)
            .ok_or_else(|| Error::msg("Usage: fstool boot repack <dir> -o <out.img>"))?;
        let out = parse_opt(a, "-o").ok_or_else(|| Error::msg("repack requires -o <out.img>"))?;
        fs_toolkit::image::bootimg::repack(Path::new(dir), Path::new(&out))?;
        println!("OK: repacked {dir} -> {out}");
        return Ok(());
    }
    if sub != "info" {
        return Err(Error::msg("Usage: fstool boot <info|unpack|repack> ..."));
    }
    let path = a
        .get(1)
        .ok_or_else(|| Error::msg("missing boot.img path"))?;
    let mut io = FileImage::open(path)?;
    let h = fs_toolkit::image::bootimg::open(&mut io)?;
    println!("image:        {path}");
    println!("version:      {}", h.version);
    println!("page_size:    {}", h.page_size);
    println!("header_size:  {}", h.header_size);
    println!("name:         {}", h.name);
    println!("cmdline:      {}", h.cmdline);
    if !h.extra_cmdline.is_empty() {
        println!("extra_cmdline: {}", h.extra_cmdline);
    }
    println!("os_version:   0x{:08X}", h.os_version);
    println!(
        "kernel:       off={:<12} size={} addr=0x{:X}",
        h.kernel.offset, h.kernel.size, h.kernel_addr
    );
    println!(
        "ramdisk:      off={:<12} size={} addr=0x{:X}",
        h.ramdisk.offset, h.ramdisk.size, h.ramdisk_addr
    );
    if h.second.size > 0 {
        println!(
            "second:       off={:<12} size={}",
            h.second.offset, h.second.size
        );
    }
    if h.dtb.size > 0 {
        println!("dtb:          off={:<12} size={}", h.dtb.offset, h.dtb.size);
    }
    if h.dtbo.size > 0 {
        println!(
            "dtbo:         off={:<12} size={}",
            h.dtbo.offset, h.dtbo.size
        );
    }
    if h.signature.size > 0 {
        println!(
            "signature:    off={:<12} size={}",
            h.signature.offset, h.signature.size
        );
    }
    let fmt = fs_toolkit::image::bootimg::ramdisk_format(&mut io, &h)?;
    println!("ramdisk_fmt:  {fmt}");
    if h.ramdisk.size > 0 {
        let entries = fs_toolkit::image::bootimg::ramdisk_cpio(&mut io, &h)?;
        println!(
            "ramdisk:      {} cpio entries, kind={}",
            entries.len(),
            fs_toolkit::image::bootimg::classify(&entries)
        );
    }
    Ok(())
}

fn cmd_vboot(a: &[String]) -> Result<()> {
    let sub = a.first().map(|s| s.as_str()).unwrap_or("");
    if sub == "unpack" {
        let path = a
            .get(1)
            .ok_or_else(|| Error::msg("Usage: fstool vboot unpack <vendor_boot.img> [-d <dir>]"))?;
        let dir = parse_opt(a, "-d").unwrap_or_else(|| format!("{path}.unpacked"));
        let mut io = FileImage::open(path)?;
        let h = fs_toolkit::image::vboot::unpack(&mut io, Path::new(&dir))?;
        println!("OK: unpacked {path} (v{}) -> {dir}", h.version);
        return Ok(());
    }
    if sub == "repack" {
        let dir = a
            .get(1)
            .ok_or_else(|| Error::msg("Usage: fstool vboot repack <dir> -o <out.img>"))?;
        let out = parse_opt(a, "-o").ok_or_else(|| Error::msg("repack requires -o <out.img>"))?;
        fs_toolkit::image::vboot::repack(Path::new(dir), Path::new(&out))?;
        println!("OK: repacked {dir} -> {out}");
        return Ok(());
    }
    if sub != "info" {
        return Err(Error::msg("Usage: fstool vboot <info|unpack|repack> ..."));
    }
    let path = a
        .get(1)
        .ok_or_else(|| Error::msg("missing vendor_boot.img path"))?;
    let mut io = FileImage::open(path)?;
    let h = fs_toolkit::image::vboot::open(&mut io)?;
    println!("image:         {path}");
    println!("version:       v{}", h.version);
    println!("page_size:     {}", h.page_size);
    println!("header_size:   {}", h.header_size);
    println!("name:          {}", h.name);
    println!("cmdline:       {}", h.cmdline);
    println!("kernel_addr:   0x{:X}", h.kernel_addr);
    println!("ramdisk_addr:  0x{:X}", h.ramdisk_addr);
    println!(
        "vendor_ramdisk: off={:<10} size={}",
        h.vendor_ramdisk.offset, h.vendor_ramdisk.size
    );
    println!(
        "dtb:            off={:<10} size={} addr=0x{:X}",
        h.dtb.offset, h.dtb.size, h.dtb_addr
    );
    if h.version == 4 {
        println!(
            "ramdisk_table:  off={:<10} size={} entries={}",
            h.table.offset, h.table.size, h.table_entry_num
        );
        println!(
            "bootconfig:     off={:<10} size={}",
            h.bootconfig.offset, h.bootconfig.size
        );
        for e in fs_toolkit::image::vboot::ramdisk_table(&mut io, &h)? {
            println!(
                "  {:<24} type={:<10} off={:<10} size={}",
                e.name,
                e.ty.name(),
                e.offset,
                e.size
            );
        }
    }
    Ok(())
}

fn cmd_vbmeta(a: &[String]) -> Result<()> {
    use fs_toolkit::image::avb;
    let sub = a.first().map(|s| s.as_str()).unwrap_or("");
    let path = a.get(1).ok_or_else(|| {
        Error::msg("Usage: fstool vbmeta <info|disable> <vbmeta.img> [-o out] [--flags N]")
    })?;
    let data = fs::read(path)?;
    match sub {
        "info" => {
            let h = avb::parse_header(&data)?;
            println!("image:        {path}");
            println!(
                "major/minor:  {}.{}",
                h.required_libavb_version_major, h.required_libavb_version_minor
            );
            println!("algorithm:    {}", h.algorithm_type);
            println!("flags:        0x{:X}", h.flags);
            println!(
                "rollback:     {} (location {})",
                h.rollback_index, h.rollback_index_location
            );
            println!("vbmeta size:  {}", h.vbmeta_size());
            println!(
                "release:      {}",
                String::from_utf8_lossy(&h.release_string)
            );
            let ds = h.descriptors(&data)?;
            println!("descriptors:  {}", ds.len());
            for d in ds {
                let (kind, extra) = match &d.kind {
                    avb::AvbDescriptorKind::Property(p) => (
                        "property",
                        format!(
                            "{}={}",
                            String::from_utf8_lossy(p.key),
                            String::from_utf8_lossy(p.value)
                        ),
                    ),
                    avb::AvbDescriptorKind::Hashtree(t) => (
                        "hashtree",
                        String::from_utf8_lossy(t.partition_name).into_owned(),
                    ),
                    avb::AvbDescriptorKind::Hash(hd) => (
                        "hash",
                        String::from_utf8_lossy(hd.partition_name).into_owned(),
                    ),
                    avb::AvbDescriptorKind::KernelCmdline(k) => (
                        "kernel_cmdline",
                        String::from_utf8_lossy(k.cmdline).into_owned(),
                    ),
                    avb::AvbDescriptorKind::ChainPartition(c) => (
                        "chain_partition",
                        String::from_utf8_lossy(c.partition_name).into_owned(),
                    ),
                    avb::AvbDescriptorKind::Unknown => ("unknown", String::new()),
                };
                println!("  {:<16} size={:<5} {}", kind, d.size, extra);
            }
            Ok(())
        }
        "disable" => {
            let flags_s = parse_opt(a, "--flags");
            let flags = match flags_s {
                Some(v) => {
                    let v = v.trim_start_matches("0x").trim_start_matches("0X");
                    u32::from_str_radix(v, 16).map_err(|_| Error::msg("invalid --flags value"))?
                }
                None => avb::FLAG_HASHTREE_DISABLED | avb::FLAG_VERIFICATION_DISABLED,
            };
            let mut out = data;
            let new_flags = avb::disable_verification(&mut out, flags)?;
            let dest = parse_opt(a, "-o").unwrap_or_else(|| path.clone());
            fs::write(&dest, &out)?;
            println!("OK: flags set to 0x{new_flags:X} -> {dest}");
            Ok(())
        }
        other => Err(Error::msg(format!("unknown vbmeta subcommand {other}"))),
    }
}

fn cmd_seccfg(a: &[String]) -> Result<()> {
    use fs_toolkit::image::mtk::seccfg;
    if a.first().map(|s| s.as_str()) != Some("info") {
        return Err(Error::msg("Usage: fstool seccfg info <seccfg.img>"));
    }
    let path = a.get(1).ok_or_else(|| Error::msg("missing seccfg image"))?;
    let data = fs::read(path)?;
    let info = seccfg::inspect(&data)?;
    println!("image:      {path}");
    println!("version:    V{}", info.version);
    println!("hwtype:     {}", info.hwtype);
    println!(
        "lock state: {} (raw=0x{:08X})",
        info.lock_state.label(),
        info.lock_state_raw
    );
    if let Some(dm) = info.dm_verity_state {
        println!("dm_verity:  0x{dm:08X}");
    }
    if let Some(siu) = info.siu_status {
        println!(
            "siu_status: 0x{siu:08X} status=0x{:08X}",
            info.status.unwrap_or(0)
        );
    }
    println!(
        "header:     ver={} size={}",
        info.seccfg_ver, info.seccfg_size
    );
    if info.alt_layout {
        println!("layout:     alternate 0x850 (read-only)");
    }
    if !info.imginfo.is_empty() {
        println!("images:");
        for img in &info.imginfo {
            if !img.name.is_empty() && !matches!(img.name.as_str(), "IIII" | "CCCC" | "FFFF") {
                println!("  {}", img.name);
            }
        }
    }
    Ok(())
}

fn cmd_lk(a: &[String]) -> Result<()> {
    use fs_toolkit::image::mtk::lk;
    if a.first().map(|s| s.as_str()) != Some("info") {
        return Err(Error::msg("Usage: fstool lk info <lk.img>"));
    }
    let path = a.get(1).ok_or_else(|| Error::msg("missing LK image"))?;
    let data = fs::read(path)?;
    println!("image:  {path}");
    println!("size:   {} bytes", data.len());
    match lk::parse_header(&data)? {
        Some(h) => {
            println!(
                "header: {} data_off=0x{:X} data_size=0x{:X} load_addr=0x{:X}",
                h.name, h.data_offset, h.data_size, h.load_addr
            );
            println!(
                "format: {}{}",
                if h.extended { "extended" } else { "legacy" },
                if h.has_cert2 { " + cert2" } else { "" }
            );
        }
        None => println!("header: none (raw LK image without MTK 0x58881688 header)"),
    }
    Ok(())
}

fn cmd_proinfo(a: &[String]) -> Result<()> {
    use fs_toolkit::image::mtk::proinfo;
    if a.first().map(|s| s.as_str()) != Some("info") {
        return Err(Error::msg("Usage: fstool proinfo info <proinfo.img>"));
    }
    let path = a
        .get(1)
        .ok_or_else(|| Error::msg("missing proinfo image"))?;
    let data = fs::read(path)?;
    let info = proinfo::parse(&data)?;
    println!("image: {path}");
    println!(
        "magic: {} version: {:?}",
        info.magic.as_deref().unwrap_or("(none)"),
        info.version
    );
    println!("blocks: {}", info.blocks.len());
    for b in &info.blocks {
        println!("  {:<24} off=0x{:X} len=0x{:X}", b.name, b.offset, b.length);
    }
    if !info.scan.is_empty() {
        println!("heuristic scan candidates: {}", info.scan.len());
        for b in &info.scan {
            println!("  {:<24} off=0x{:X} len=0x{:X}", b.name, b.offset, b.length);
        }
    }
    Ok(())
}

fn cmd_preloader(a: &[String]) -> Result<()> {
    use fs_toolkit::image::mtk::preloader;
    if a.first().map(|s| s.as_str()) != Some("info") {
        return Err(Error::msg("Usage: fstool preloader info <preloader.bin>"));
    }
    let path = a
        .get(1)
        .ok_or_else(|| Error::msg("missing preloader image"))?;
    let data = fs::read(path)?;
    let info = preloader::inspect(&data)?;
    println!("image:        {path}");
    println!("sha256:       {}", info.sha256_hex());
    println!(
        "bloader_info: {}",
        info.bloader_info.as_deref().unwrap_or("(none)")
    );
    println!(
        "image_name:   {}",
        info.image_name.as_deref().unwrap_or("(none)")
    );
    println!(
        "board:        {}",
        info.board.as_deref().unwrap_or("(none)")
    );
    println!(
        "project:      {}",
        info.build_project.as_deref().unwrap_or("(none)")
    );
    println!(
        "build_time:   {}",
        info.build_time.as_deref().unwrap_or("(none)")
    );
    Ok(())
}

fn cmd_da(a: &[String]) -> Result<()> {
    use fs_toolkit::image::mtk::da;
    if a.first().map(|s| s.as_str()) != Some("info") {
        return Err(Error::msg("Usage: fstool da info <da.bin> [hw_code]"));
    }
    let path = a.get(1).ok_or_else(|| Error::msg("missing DA file"))?;
    let hw = match a.get(2) {
        Some(v) => {
            let t = v.trim_start_matches("0x").trim_start_matches("0X");
            u16::from_str_radix(t, 16).map_err(|_| Error::msg("invalid hw_code"))?
        }
        None => 0,
    };
    let data = fs::read(path)?;
    let h = da::parse_da_header(&data, hw)?;
    println!("image:        {path}");
    println!(
        "all_in_one:   {}  v6: {}  old_loader: {}",
        h.all_in_one, h.is_v6, h.old_loader
    );
    println!(
        "hw_code:      0x{:04X} (matched={}) da_index={}/{}",
        h.hw_code, h.matched_hw_code, h.da_index, h.da_count
    );
    println!(
        "page_size:    0x{:X} sw_version={}",
        h.page_size, h.sw_version
    );
    println!("regions:      {}", h.regions.len());
    for r in &h.regions {
        println!(
            "  buf=0x{:<8X} len=0x{:<8X} addr=0x{:<8X} sig=0x{:X}",
            r.buf_offset, r.len, r.start_addr, r.sig_len
        );
    }
    for w in &h.warnings {
        println!("warning:      {w}");
    }
    Ok(())
}

/// payload data source: a raw payload.bin uses file random read; payload.bin inside an OTA zip is decompressed into memory.
enum PayloadIo {
    File(FileImage),
    Mem(fs_toolkit::io::MemImage<Vec<u8>>),
}
impl fs_toolkit::io::RandomRead for PayloadIo {
    fn read_at(&mut self, offset: u64, len: u64) -> Result<Vec<u8>> {
        match self {
            Self::File(f) => f.read_at(offset, len),
            Self::Mem(m) => m.read_at(offset, len),
        }
    }
    fn size(&self) -> u64 {
        match self {
            Self::File(f) => f.size(),
            Self::Mem(m) => m.size(),
        }
    }
}

fn cmd_payload(a: &[String]) -> Result<()> {
    use fs_toolkit::image::payload::{Payload, payload_from_zip};
    use fs_toolkit::io::RandomRead;
    let sub = a.first().map(|s| s.as_str()).unwrap_or("");
    let path = a.get(1).ok_or_else(|| {
        Error::msg(
            "Usage: fstool payload <info|list|extract> <payload.bin|ota.zip> [-p part] [-o file]",
        )
    })?;
    let mut f = FileImage::open(path)?;
    let head = f.read_at(0, 4)?;
    let is_zip = head.len() >= 2 && &head[0..2] == b"PK";
    let mut io = if is_zip {
        println!("input:        OTA zip (extract payload.bin)");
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
                println!(
                    "{:<24} new_size={:<12} ops={}",
                    pu.name,
                    pu.new_size,
                    pu.operations.len()
                );
            }
        }
        "extract" => {
            let part = a
                .iter()
                .position(|s| s == "-p")
                .and_then(|i| a.get(i + 1))
                .ok_or_else(|| Error::msg("extract requires -p <partition name>"))?;
            let out = a
                .iter()
                .position(|s| s == "-o")
                .and_then(|i| a.get(i + 1))
                .ok_or_else(|| Error::msg("extract requires -o <output file>"))?;
            let data = p.extract(&mut io, part)?;
            std::fs::write(out, &data)?;
            println!("extracted {part} -> {out} ({} bytes)", data.len());
        }
        "apply" => {
            let part = a
                .iter()
                .position(|s| s == "-p")
                .and_then(|i| a.get(i + 1))
                .ok_or_else(|| Error::msg("apply requires -p <partition name>"))?;
            let out = a
                .iter()
                .position(|s| s == "-o")
                .and_then(|i| a.get(i + 1))
                .ok_or_else(|| Error::msg("apply requires -o <output file>"))?;
            let old = match parse_opt(a, "--old") {
                Some(pth) => Some(fs::read(&pth)?),
                None => None,
            };
            let data = p.extract_incremental(&mut io, part, old.as_deref())?;
            std::fs::write(out, &data)?;
            println!("applied {part} -> {out} ({} bytes)", data.len());
        }
        other => return Err(Error::msg(format!("unknown payload subcommand {other}"))),
    }
    Ok(())
}
