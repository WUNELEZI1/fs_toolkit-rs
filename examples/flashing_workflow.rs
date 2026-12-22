//! Integration example for flashing tools (e.g. mtkclient-rs): the common read -> inspect ->
//! modify -> write-back flows over the byte-boundary `FsCollection` facade.
//!
//! Usage:
//!   cargo run --example flashing_workflow -- <image.img>
//!
//! The example never mutates the input file; it only demonstrates the API surface and
//! prints a dry-run summary. Replace the printouts with your transport layer (WinUSB/DA).

use fs_toolkit::FsKind;
use fs_toolkit::collection::{FsCollection, overlay_from_bytes};
use fs_toolkit::error::ErrorKind;

fn main() -> Result<(), fs_toolkit::Error> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        println!("usage: flashing_workflow <image.img>");
        return Ok(());
    }
    let bytes = std::fs::read(&args[1])?;
    let c = FsCollection::new();

    // 1) Capability probe: stable tokens, no string matching on error messages.
    println!("capabilities: {:?}", c.capabilities());

    // 2) Strict detection: distinguish a damaged image from an unknown format.
    //    `detect()` also exists but collapses errors into Unknown; use the checked form
    //    in any write/erase path where mistaking damage for "unsupported" is dangerous.
    let kind = match c.detect_checked(&bytes) {
        Ok(k) => k,
        Err(e) if e.error_kind() == ErrorKind::Unrecognized => {
            println!("unknown image format; nothing to do");
            return Ok(());
        }
        Err(e) => return Err(e), // truncated / IO error — never write this back
    };
    println!("detected: {}", kind.as_str());

    // 3) Android sparse containers must be expanded to a linear image before FS access.
    let linear: Vec<u8>;
    let fs_bytes: &[u8] = if kind == FsKind::Sparse {
        linear = c.expand_sparse(&bytes)?;
        println!("expanded sparse -> {} bytes", linear.len());
        let inner = c.detect_checked(&linear)?;
        println!("inner filesystem: {}", inner.as_str());
        &linear
    } else {
        &bytes
    };

    // 4) Read-only inspection of the filesystem tree.
    if c.detect(fs_bytes) != FsKind::Unknown && c.detect(fs_bytes) != FsKind::Sparse {
        let entries = c.walk_tree(fs_bytes)?;
        println!("filesystem entries: {}", entries.len());
        for e in entries.iter().take(10) {
            println!(
                "  ino={:<6} dir={:<5} symlink={:<5} size={:<10} {}",
                e.inode, e.is_dir, e.is_symlink, e.size, e.path
            );
        }

        // 5) fscrypt (FBE) encrypted partitions: filenames are arbitrary bytes, so use
        //    the by-inode APIs and hand raw bytes to your crypto layer (CTS/XTS/HKDF).
        //    e.g. let ctx = c.fscrypt_context_by_inode(fs_bytes, inode)?;
        //         let units = c.read_inode_data_units(fs_bytes, inode)?;
        //         let name = c.raw_name_by_inode(fs_bytes, inode)?;

        // 6) Read-modify-rebuild: apply a stable overlay spec and write a new image.
        //    Spec lines: PUT <path> <hex> | DELETE <path> | MKDIR <path>
        let spec = b"# dry-run only\nPUT system/build.prop 726f2e62696c643d6d6f646966696564\n";
        let overlay = overlay_from_bytes(spec)?;
        let stats = overlay.stats();
        println!(
            "overlay ops: {} puts, {} deletes, {} mkdirs, {} attrs (total {})",
            stats.puts,
            stats.deletes,
            stats.mkdirs,
            stats.attrs,
            stats.total()
        );
        // let new_img = c.build_fs_image(fs_bytes, spec)?; // -> Vec<u8>, write to your partition
        let _ = overlay;
    }

    // 7) Formatting: f2fs can produce a minimal empty image; others are explicit Unsupported.
    match c.format_fs_image(FsKind::F2fs, 64 * 1024 * 1024) {
        Ok(img) => println!("f2fs empty image prefix: {} bytes", img.len()),
        Err(e) => println!("format_fs_image: {e}"),
    }

    Ok(())
}
