//! End-to-end "fsshell" style tour:
//! format an empty ext4 -> add files via overlay -> build a super image with that ext4 as a
//! logical partition -> browse it through `LpImage` + `Ext4Reader` -> edit the partition ->
//! pack it back into super -> browse the updated file.
//!
//! Run with: `cargo run --example fsshell_tour`

use fs_toolkit::Result;
use fs_toolkit::collection::FsCollection;
use fs_toolkit::fs::ext4::{Ext4Reader, format_empty};
use fs_toolkit::image::superimg;
use fs_toolkit::io::MemImage;
use fs_toolkit::traits::FsReader;

fn main() -> Result<()> {
    let coll = FsCollection::new();

    // 1) Empty ext4 structure prefix (37 blocks, e2fsck-clean, never allocates the whole partition).
    let mut seed = format_empty(8 * 1024 * 1024)?;
    // The rewrite side (`Ext4Writer`) lays out a full image with its own bitmap/inode defaults,
    // so give it a 4 MiB target instead of the bare 148 KiB structure prefix.
    seed.resize(4 * 1024 * 1024, 0);
    println!("ext4 seed: {} bytes", seed.len());

    // 2) Add a couple of files through the overlay byte spec (`PUT <path> <hex>` / `MKDIR`).
    let spec1 = b"PUT /hello.txt 68656c6c6f2066732d746f6f6c6b69740a\nMKDIR /etc\nPUT /etc/fstab 2f6465762f626c6f636b2f73797374656d202f206578743420726f0a\n";
    let system_img = coll.build_fs_image(&seed, spec1)?;
    println!("ext4 with files: {} bytes", system_img.len());

    // 3) Place that ext4 image inside a super partition (`system` at 1 MiB).
    let spec = superimg::LpMetadataSpec {
        partitions: vec![superimg::LpPartitionSpec {
            name: "system".into(),
            attributes: superimg::LP_ATTR_SLOT_SUFFIXED,
            group_index: 0,
            extents: vec![superimg::LpExtent {
                phys_offset: 1024 * 1024,
                size: system_img.len() as u64,
            }],
        }],
        groups: vec![superimg::LpGroupSpec {
            name: "default".into(),
            maximum_size: 0,
        }],
        block_devices: vec![superimg::LpBlockDeviceSpec {
            first_logical_sector: 0,
            alignment: 1 << 20,
            alignment_offset: 0,
            size: 8 * 1024 * 1024,
            partition_name: "super".into(),
        }],
        logical_block_size: 4096,
        metadata_max_size: 64 * 1024,
        metadata_slot_count: 2,
    };
    let total = 8u64 * 1024 * 1024;
    let (super_img, _placed) =
        superimg::build_super_with_data(&spec, total, &[("system", system_img.as_slice())])?;
    println!("super image: {} bytes", super_img.len());

    // 4) Parse LP metadata and browse the logical partition through LpImage + Ext4Reader.
    let meta = {
        let mut io = MemImage::new(super_img.as_slice());
        superimg::parse(&mut io)?
    };
    println!(
        "LP: {} partition(s), {} extent(s), {} group(s), {} block device(s)",
        meta.partitions.len(),
        meta.extents.len(),
        meta.groups.len(),
        meta.block_devices.len()
    );
    {
        let lp = superimg::LpImage::open(MemImage::new(super_img.as_slice()), "system")?;
        let mut lp = lp;
        let mut fs = Ext4Reader::open(&mut lp)?;
        println!(
            "mounted logical system: label={:?} uuid={:02x?}",
            fs.superblock().volume_label,
            &fs.superblock().uuid()[..4]
        );
        for e in fs.list("/")? {
            println!("  /{:<10} size={:<6} kind={:?}", e.name, e.size, e.kind);
        }
        println!(
            "hello.txt = {:?}",
            String::from_utf8_lossy(&fs.read("/hello.txt")?)
        );
    }

    // 5) Edit one file and rebuild the ext4 image, then pack it back into the same super extents.
    let spec2 = b"PUT /hello.txt 75706461746564206279206673746f6f6c0a\n";
    let updated_fs = coll.build_fs_image(&system_img, spec2)?;
    let updated_super = superimg::pack_partition(&super_img, "system", &updated_fs)?;
    let lp2 = superimg::LpImage::open(MemImage::new(updated_super.as_slice()), "system")?;
    let mut lp2 = lp2;
    let mut fs2 = Ext4Reader::open(&mut lp2)?;
    println!(
        "after edit: hello.txt = {:?}",
        String::from_utf8_lossy(&fs2.read("/hello.txt")?)
    );

    // 6) Also show the unified byte-boundary report APIs.
    let parsed = String::from_utf8(coll.super_parse(&super_img)?).unwrap();
    println!(
        "super_parse JSON prefix: {}",
        &parsed[..parsed.len().min(120)]
    );
    let probe = String::from_utf8(coll.probe(&system_img)).unwrap();
    println!("probe: {probe}");
    Ok(())
}
