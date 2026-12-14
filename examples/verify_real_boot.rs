//! One-off verification: parse boot.img from a real device MIUI OTA (Redmi Note 10 Pro 4G / sweet / V14.0.9.0).
//! Usage: cargo run --example verify_real_boot -- <boot.img path>
use fs_toolkit::image::bootimg;
use fs_toolkit::io::FileImage;

fn main() -> Result<(), fs_toolkit::Error> {
    let path = std::env::args()
        .nth(1)
        .expect("Usage: verify_real_boot <boot.img>");
    let mut io = FileImage::open(&path)?;
    let h = bootimg::open(&mut io)?;
    println!(
        "version={:?} page={:#x} kernel={} ramdisk={} dtb={}",
        h.version, h.page_size, h.kernel.size, h.ramdisk.size, h.dtb.size
    );
    println!("ramdisk_format={}", bootimg::ramdisk_format(&mut io, &h)?);
    let entries = bootimg::ramdisk_cpio(&mut io, &h)?;
    println!(
        "ramdisk cpio entries={} kind={}",
        entries.len(),
        bootimg::classify(&entries)
    );
    for e in entries.iter().take(20) {
        println!("  {} ({} bytes, mode={:#o})", e.name, e.data.len(), e.mode);
    }
    Ok(())
}
