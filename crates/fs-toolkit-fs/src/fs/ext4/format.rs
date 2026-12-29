//! Minimal mountable empty ext4 image generator (4 KiB blocks, one block group).
//!
//! Produces only the **structure prefix** (37 blocks = 151,552 bytes: superblock, GDT, block
//! bitmap, inode bitmap, inode table, root directory data block, plus 16 zero "free" slack
//! blocks) so formatting a 100+ GB `userdata` partition never allocates or streams the whole
//! partition. The remaining partition area is zero (erased) and outside the declared filesystem
//! block count, which keeps `e2fsck 1.47` five-pass clean and the filesystem mountable.
//!
//! Geometry:
//! - block 0: superblock at offset 1024 (block size 4096)
//! - block 1: group descriptor table (32-byte descriptor)
//! - block 2: block bitmap (blocks 0..20 used, 21..36 free, padding set)
//! - block 3: inode bitmap (inodes 1..10 reserved, padding set)
//! - blocks 4..19: inode table (256 inodes x 256 bytes); root inode = 2
//! - block 20: root directory data (`.` + `..`)
//! - blocks 21..36: free zero blocks so the filesystem reports 16 free blocks

use std::io::Write;

use fs_toolkit_base::error::{Error, ErrorKind, Result};

/// ext4 block size used by the minimal generator.
pub const EXT4_BLOCK_SIZE: u32 = 4096;
/// Log2 of [`EXT4_BLOCK_SIZE`].
pub const EXT4_LOG_BLOCK_SIZE: u32 = 2;
/// Blocks per block group.
pub const EXT4_BLOCKS_PER_GROUP: u32 = 32768;
/// Inodes per block group.
pub const EXT4_INODES_PER_GROUP: u32 = 256;
/// Inode size in bytes.
pub const EXT4_INODE_SIZE: u16 = 256;
/// Number of structure blocks up to and including the root directory block.
pub const EXT4_USED_BLOCKS: u32 = 21;
/// Extra free blocks appended after the structure area.
pub const EXT4_FREE_SLACK_BLOCKS: u32 = 16;
/// Total block count declared by the generated filesystem and total output size in blocks.
pub const EXT4_TOTAL_BLOCKS: u32 = EXT4_USED_BLOCKS + EXT4_FREE_SLACK_BLOCKS;
/// Total output size in bytes (`37 * 4096`).
pub const EXT4_FORMAT_PREFIX_SIZE: usize = EXT4_TOTAL_BLOCKS as usize * EXT4_BLOCK_SIZE as usize;
const EXT4_MAGIC: u16 = 0xEF53;
const ROOT_INODE: u32 = 2;
const ROOT_DIR_BLOCK: u32 = 20;
const FILE_TYPE_DIR: u8 = 2;
const VOLUME_LABEL: &[u8; 10] = b"fs-toolkit";

fn u16le(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn u32le(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn validate_size(total_size: u64) -> Result<()> {
    let min = EXT4_FORMAT_PREFIX_SIZE as u64;
    if total_size < min {
        return Err(Error::kind(
            format!("ext4 image too small: {total_size} < minimum format prefix {min}"),
            ErrorKind::Length,
        ));
    }
    Ok(())
}

/// Build the structure prefix in memory (see module docs).
pub fn format_empty(total_size: u64) -> Result<Vec<u8>> {
    validate_size(total_size)?;
    let mut img = vec![0u8; EXT4_FORMAT_PREFIX_SIZE];
    build_prefix(&mut img)?;
    Ok(img)
}

/// Build the minimal ext4 structure prefix (`fastboot-rs` compatible entry point).
///
/// `partition_size` is only validated against the structure size; the returned buffer is
/// always [`EXT4_FORMAT_PREFIX_SIZE`] bytes and never scales with the partition, so a 238 GB
/// partition allocates the same small prefix as a 128 MB one. Use [`format_empty`] when a
/// structured `Result` is preferred over a panic on insufficient partitions.
pub fn create_minimal_ext4(partition_size: u64) -> Vec<u8> {
    assert!(
        partition_size >= EXT4_FORMAT_PREFIX_SIZE as u64,
        "partition too small for the ext4 structure area (need at least {EXT4_FORMAT_PREFIX_SIZE} bytes)"
    );
    format_empty(partition_size).expect("partition size validated above")
}

/// Stream the structure prefix to `out` without allocating a partition-sized buffer.
///
/// Returns the number of bytes written ([`EXT4_FORMAT_PREFIX_SIZE`]).
pub fn format_empty_to<W: Write + ?Sized>(total_size: u64, out: &mut W) -> Result<u64> {
    validate_size(total_size)?;
    let mut img = vec![0u8; EXT4_FORMAT_PREFIX_SIZE];
    build_prefix(&mut img)?;
    out.write_all(&img)
        .map_err(|e| Error::os(format!("ext4 format write failed: {e}"), 0))?;
    Ok(img.len() as u64)
}

fn build_prefix(image: &mut [u8]) -> Result<()> {
    if image.len() < EXT4_FORMAT_PREFIX_SIZE {
        return Err(Error::kind(
            "ext4 prefix buffer too small",
            ErrorKind::Length,
        ));
    }
    let bs = EXT4_BLOCK_SIZE as usize;
    // ---------------- Superblock (offset 1024) ----------------
    {
        let sb = &mut image[1024..2048];
        u32le(sb, 0x00, EXT4_INODES_PER_GROUP); // s_inodes_count
        u32le(sb, 0x04, EXT4_TOTAL_BLOCKS); // s_blocks_count_lo
        u32le(sb, 0x08, 0); // s_r_blocks_count_lo
        u32le(sb, 0x0C, EXT4_FREE_SLACK_BLOCKS); // s_free_blocks_count_lo
        u32le(sb, 0x10, EXT4_INODES_PER_GROUP - 10); // s_free_inodes_count
        u32le(sb, 0x14, 0); // s_first_data_block (0 for 4K blocks)
        u32le(sb, 0x18, EXT4_LOG_BLOCK_SIZE); // s_log_block_size
        u32le(sb, 0x1C, EXT4_LOG_BLOCK_SIZE); // s_log_cluster_size
        u32le(sb, 0x20, EXT4_BLOCKS_PER_GROUP); // s_blocks_per_group
        u32le(sb, 0x24, EXT4_BLOCKS_PER_GROUP); // s_clusters_per_group
        u32le(sb, 0x28, EXT4_INODES_PER_GROUP); // s_inodes_per_group
        u16le(sb, 0x34, 0); // s_mnt_count
        u16le(sb, 0x36, 0xFFFF); // s_max_mnt_count = never check
        u16le(sb, 0x38, EXT4_MAGIC);
        u16le(sb, 0x3A, 1); // s_state = clean
        u16le(sb, 0x3C, 1); // s_errors = continue
        u16le(sb, 0x3E, 0); // minor rev
        u32le(sb, 0x48, 0); // s_creator_os = Linux
        u32le(sb, 0x4C, 1); // s_rev_level = dynamic
        u32le(sb, 0x54, 11); // s_first_ino
        u16le(sb, 0x58, EXT4_INODE_SIZE);
        u16le(sb, 0x5A, 0); // s_block_group_nr
        u32le(sb, 0x5C, 0); // s_feature_compat
        u32le(sb, 0x60, 0x2); // s_feature_incompat = FILETYPE
        u32le(sb, 0x64, 0); // s_feature_ro_compat
        let uuid: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
            0xEE, 0xFF,
        ];
        sb[0x68..0x78].copy_from_slice(&uuid);
        sb[0x78..0x78 + VOLUME_LABEL.len()].copy_from_slice(VOLUME_LABEL);
        // hash seed: derive deterministic non-zero bytes (not required but conventional)
        for (i, b) in sb[0xEC..0xFC].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
    }

    // ---------------- Group descriptor (block 1) ----------------
    {
        let gdt = &mut image[bs..bs + 32];
        u32le(gdt, 0x00, 2); // bg_block_bitmap_lo
        u32le(gdt, 0x04, 3); // bg_inode_bitmap_lo
        u32le(gdt, 0x08, 4); // bg_inode_table_lo
        u16le(gdt, 0x0C, EXT4_FREE_SLACK_BLOCKS as u16); // bg_free_blocks_count_lo
        u16le(gdt, 0x0E, (EXT4_INODES_PER_GROUP - 10) as u16); // bg_free_inodes_count_lo
        u16le(gdt, 0x10, 1); // bg_used_dirs_count_lo
        u16le(gdt, 0x12, 0); // bg_flags
        u32le(gdt, 0x14, 0); // exclude bitmap
        u16le(gdt, 0x18, 0); // block bitmap csum lo
        u16le(gdt, 0x1A, 0); // inode bitmap csum lo
        u16le(gdt, 0x1C, 0); // bg_itable_unused_lo (no GDT_CSUM feature: must stay 0)
        u16le(gdt, 0x1E, 0); // bg_checksum
    }

    // ---------------- Block bitmap (block 2) ----------------
    {
        let bitmap = &mut image[2 * bs..3 * bs];
        for i in 0..EXT4_USED_BLOCKS as usize {
            bitmap[i / 8] |= 1 << (i % 8);
        }
        // Padding from s_blocks_count to the group boundary must be set.
        for i in EXT4_TOTAL_BLOCKS as usize..EXT4_BLOCKS_PER_GROUP as usize {
            bitmap[i / 8] |= 1 << (i % 8);
        }
    }

    // ---------------- Inode bitmap (block 3) ----------------
    {
        let bitmap = &mut image[3 * bs..4 * bs];
        for i in 0..10usize {
            bitmap[i / 8] |= 1 << (i % 8);
        }
        for i in EXT4_INODES_PER_GROUP as usize..EXT4_BLOCKS_PER_GROUP as usize {
            bitmap[i / 8] |= 1 << (i % 8);
        }
    }

    // ---------------- Inode table (blocks 4..19), root inode = 2 ----------------
    {
        let inode_table_start = 4 * bs;
        let root_off = inode_table_start + (ROOT_INODE as usize - 1) * EXT4_INODE_SIZE as usize;
        let inode = &mut image[root_off..root_off + EXT4_INODE_SIZE as usize];
        u16le(inode, 0x00, 0x41ED); // S_IFDIR | 0755
        u16le(inode, 0x02, 0); // uid
        u32le(inode, 0x04, EXT4_BLOCK_SIZE); // size_lo
        u32le(inode, 0x1C, 8); // blocks_lo (512-byte sectors)
        u16le(inode, 0x18, 0); // gid
        u16le(inode, 0x1A, 2); // links_count
        u32le(inode, 0x20, 0); // flags (direct block mapping, no extents)
        u32le(inode, 0x28, ROOT_DIR_BLOCK); // i_block[0]
        u32le(inode, 0x6C, 0); // size_high
        u16le(inode, 0x76, 0); // extra_isize
    }

    // ---------------- Root directory data block (block 20) ----------------
    {
        let dir = &mut image[ROOT_DIR_BLOCK as usize * bs..(ROOT_DIR_BLOCK as usize + 1) * bs];
        // "." record
        u32le(dir, 0, ROOT_INODE);
        u16le(dir, 4, 12);
        dir[6] = 1;
        dir[7] = FILE_TYPE_DIR;
        dir[8] = b'.';
        // ".." record fills the rest of the block
        let off = 12usize;
        u32le(dir, off, ROOT_INODE);
        u16le(dir, off + 4, (EXT4_BLOCK_SIZE - 12) as u16);
        dir[off + 6] = 2;
        dir[off + 7] = FILE_TYPE_DIR;
        dir[off + 8] = b'.';
        dir[off + 9] = b'.';
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_empty_layout_and_prefix_size() {
        let img = format_empty(128 * 1024 * 1024).unwrap();
        assert_eq!(img.len(), EXT4_FORMAT_PREFIX_SIZE);
        assert_eq!(
            u16::from_le_bytes([img[1024 + 0x38], img[1024 + 0x39]]),
            EXT4_MAGIC
        );
        assert_eq!(
            u32::from_le_bytes(img[1024 + 0x04..1024 + 0x08].try_into().unwrap()),
            37
        );
        assert_eq!(
            u32::from_le_bytes(img[1024 + 0x0C..1024 + 0x10].try_into().unwrap()),
            16
        );
        assert_eq!(
            u32::from_le_bytes(img[1024 + 0x10..1024 + 0x14].try_into().unwrap()),
            246
        );
        // root inode
        let root = 4 * 4096 + 256;
        assert_eq!(
            u16::from_le_bytes(img[root..root + 2].try_into().unwrap()),
            0x41ED
        );
        assert_eq!(
            u32::from_le_bytes(img[root + 0x28..root + 0x2C].try_into().unwrap()),
            20
        );
        // root dir entries
        let dir = 20 * 4096;
        assert_eq!(u32::from_le_bytes(img[dir..dir + 4].try_into().unwrap()), 2);
        assert_eq!(
            u16::from_le_bytes(img[dir + 4..dir + 6].try_into().unwrap()),
            12
        );
        assert_eq!(img[dir + 8], b'.');
        assert_eq!(img[dir + 12 + 8], b'.');
        assert_eq!(img[dir + 12 + 9], b'.');
        assert_eq!(
            u16::from_le_bytes(img[dir + 16..dir + 18].try_into().unwrap()),
            4084
        );

        // big partition still only emits the prefix
        assert_eq!(
            format_empty(238 * 1024 * 1024 * 1024).unwrap().len(),
            EXT4_FORMAT_PREFIX_SIZE
        );
        // too small rejected
        assert_eq!(
            format_empty(1024).unwrap_err().error_kind(),
            ErrorKind::Length
        );
        assert_eq!(
            format_empty(EXT4_FORMAT_PREFIX_SIZE as u64 - 1)
                .unwrap_err()
                .error_kind(),
            ErrorKind::Length
        );

        // streaming writer matches in-memory output
        let mut out = Vec::new();
        let n = format_empty_to(128 * 1024 * 1024, &mut out).unwrap();
        assert_eq!(n as usize, EXT4_FORMAT_PREFIX_SIZE);
        assert_eq!(out, img);
    }

    #[test]
    fn create_minimal_ext4_128mb_238gb_and_sparse_wrap() {
        use fs_toolkit_image::image::sparse::SparseImage;

        for size in [128u64 * 1024 * 1024, 238u64 * 1024 * 1024 * 1024] {
            let image = create_minimal_ext4(size);
            assert_eq!(image.len(), EXT4_FORMAT_PREFIX_SIZE);
            assert_eq!(image.len(), 37 * 4096);
            assert_eq!(
                u16::from_le_bytes([image[1024 + 0x38], image[1024 + 0x39]]),
                EXT4_MAGIC
            );
            assert_eq!(
                u32::from_le_bytes(image[1024 + 0x04..1024 + 0x08].try_into().unwrap()),
                EXT4_TOTAL_BLOCKS
            );
            // root inode + root dir entries unchanged
            let root = 4 * 4096 + 256;
            assert_eq!(
                u16::from_le_bytes(image[root..root + 2].try_into().unwrap()),
                0x41ED
            );
            assert_eq!(
                u32::from_le_bytes(image[root + 0x28..root + 0x2C].try_into().unwrap()),
                ROOT_DIR_BLOCK
            );
            let dir = ROOT_DIR_BLOCK as usize * 4096;
            assert_eq!(image[dir + 8], b'.');
            assert_eq!(image[dir + 20], b'.');
            assert_eq!(image[dir + 21], b'.');

            // Wrap with sparse: expanded_size equals the prefix length, CRC self-consistent.
            let mut sparse = Vec::new();
            SparseImage::write_partition_sparse(
                &image,
                4096,
                image.len() as u64,
                &mut sparse,
                true,
            )
            .unwrap();
            let parsed = SparseImage::parse(&sparse).unwrap();
            assert_eq!(parsed.expanded_size(), image.len() as u64);
            parsed.verify_crc().unwrap();
            let mut expanded = Vec::new();
            parsed.expand_to(&mut expanded).unwrap();
            assert_eq!(expanded, image);
        }
    }

    #[test]
    #[should_panic(expected = "partition too small")]
    fn create_minimal_ext4_rejects_tiny_partition() {
        let _ = create_minimal_ext4(1024);
    }
}
