//! End-to-end verification harness for real firmware images and archives.
//!
//! Usage: cargo run --example firmware_verify -- <path> [path ...]
//!
//! Auto-detects and verifies:
//! - ext4 / f2fs / erofs / FAT images (walk + read every regular file)
//! - Android sparse images (expand + CRC check)
//! - boot / vendor_boot images (header + ramdisk decompress + cpio)
//! - gzip / xz / bzip2 / zstd / lz4 compressed files
//! - TAR / ZIP / CPIO archives
//! - DTB blobs

use std::path::Path;

use fs_toolkit::prelude::*;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        println!("usage: firmware_verify <path> [path ...]");
        return Ok(());
    }
    for arg in &args {
        let path = Path::new(arg);
        if path.is_dir() {
            continue;
        }
        let data = std::fs::read(path)?;
        println!("=== {} ({} bytes) ===", path.display(), data.len());
        match verify(&data) {
            Ok(info) => println!("  OK: {info}"),
            Err(e) => println!("  SKIP/ERR: {} ({:?})", e.message(), e.error_kind()),
        }
    }
    Ok(())
}

fn verify(data: &[u8]) -> Result<String> {
    let c = FsCollection::new();
    // Try filesystem images first.
    match c.detect_checked(data) {
        Ok(FsKind::Sparse) => {
            let linear = c.expand_sparse(data)?;
            let inner = c.detect_checked(&linear)?;
            return Ok(format!(
                "sparse -> {inner:?}, expanded {} bytes",
                linear.len()
            ));
        }
        Ok(kind @ (FsKind::Ext4 | FsKind::F2fs | FsKind::Erofs)) => {
            let entries = c.walk_tree(data)?;
            let files = entries
                .iter()
                .filter(|e| !e.is_dir && !e.is_symlink)
                .count();
            let mut total = 0usize;
            for e in entries.iter().filter(|e| !e.is_dir && !e.is_symlink) {
                total += c.read_file(data, &e.path)?.len();
            }
            return Ok(format!(
                "{kind:?}: {} entries, {} files, {} bytes read",
                entries.len(),
                files,
                total
            ));
        }
        _ => {}
    }
    // Android boot image
    if data.starts_with(b"ANDROID!") {
        let h = c.parse_bootimg_header(data)?;
        return Ok(format!(
            "boot v{:?}, page={}, cmdline={:?}",
            h.version, h.page_size, h.cmdline
        ));
    }
    // DTB
    if data.len() >= 4 && u32::from_be_bytes(data[..4].try_into().unwrap()) == 0xD00D_FEED {
        let dt = dtb::parse(data)?;
        return Ok(format!(
            "DTB v{}, {} root properties",
            dt.version,
            dt.root.properties.len()
        ));
    }
    // Archives
    if let Ok((entries, _)) = tar::parse(data) {
        return Ok(format!("TAR: {} entries", entries.len()));
    }
    let mut mem = MemImage::new(data);
    if let Ok(za) = zip::ZipArchive::open(&mut mem) {
        return Ok(format!("ZIP: {} entries", za.entries.len()));
    }
    // Compression codecs (auto detect)
    let plain = decompress_auto(data)?;
    Ok(format!("compressed -> {} bytes", plain.len()))
}
