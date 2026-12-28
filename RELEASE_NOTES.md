# fs-toolkit 0.1.0

Zero third-party dependencies. In-house Rust implementation of Android filesystem and image read/write/erase tooling.

The library crate (`fs-toolkit`) is the product; the `fstool` CLI is a regression harness.

## Working

### Filesystems

| Capability | Status | Notes |
|---|---|---|
| ext4 read | ✅ | superblock / GDT / inode / extent tree / legacy indirect blocks / directories / xattr / symlink |
| ext4 write & format | ✅ | `build` / `format`, `format_empty` / `format_empty_to` (37-block e2fsck-clean prefix), TSV manifest, 64BIT large images |
| ext4 read API | ✅ | superblock geometry/UUID/features, inode by number, extent map + logical-block read, directory entries (raw names), xattrs, `fscrypt_context_by_inode`, `read_inode_data_units` |
| f2fs read | ✅ | segment / checkpoint / NAT / dentry |
| f2fs create & erase | ✅ | `create_minimal_f2fs` / `F2fsEraser` |
| erofs read | ✅ | legacy full index / COMPRESSED_COMPACT / big pcluster / FLAT_INLINE / CHUNK_BASED (layout4) / fragment / packed inode |
| erofs compressed read | ✅ | deflate / lz4 / zstd, kernel-style compact index and cross-block zstd history |
| erofs write (`commit`) | ✅ | read-modify-rebuild, untouched nodes preserved |

### Images

| Capability | Status | Notes |
|---|---|---|
| probe | ✅ | pre-flight kind + header error (sparse / boot / gpt / ext4 / erofs / f2fs / raw) |
| sparse | ✅ | parse / expand / CRC32 / resparse / write |
| GPT | ✅ | parse / list / GUID / CRC32 verify report (stored+calculated) / SP Flash Tool scatter generation |
| super / lp_metadata | ✅ | full parse (partitions/extents/groups/block devices), LpImage adapter, unpack/pack with Length bounds, A/B slot resolution, writer spec |
| boot / recovery v0–v4 + init_boot v4 | ✅ | info / unpack / repack, `pack_from_parts` explicit API, ramdisk recompression, `ramdisk_cpio_bytes` |
| vendor_boot v3/v4 | ✅ | info / unpack / repack; v4 fragment decompress/CPIO edit/recompress, table rebuild, `pack_from_parts`, `BootConfig` editing |
| AVB / vbmeta | ✅ | AVB0 header + auth/aux bounds, descriptors, AVBf footer, `patch_flags`, `disable_verification`, `strip_hash_descriptors`, `synthetic_vbmeta`, AVB RSA verify + re-sign |
| MTK (`image::mtk`) | ✅ | `proinfo`, `seccfg` V3 header/plaintext + V4, `lk` header + generic rule patcher, `preloader` metadata + SHA-256, `da` header + regions |
| FDT (`image::fdt`) | ✅ | DTB parse/serialize, `/chosen` bootargs, `skip_initramfs`, overlay apply |
| Zucchini elements | ✅ | all 9 types: NoOp, EA32/EA64, Ex86/Ex64, Px86/Px64, DEX, ZTF |
| OTA payload full ops | ✅ | REPLACE / REPLACE_BZ / REPLACE_XZ / REPLACE_ZSTD / ZERO / DISCARD |
| OTA payload delta ops | ✅ | MOVE / SOURCE_COPY / BSDIFF / SOURCE_BSDIFF / PUFFDIFF |

### Compression / archive / crypto

| Capability | Status | Notes |
|---|---|---|
| LZ4 | ✅ | block / legacy / frame decode + encode |
| DEFLATE / gzip | ✅ | inflate / decode + fixed-Huffman LZ77 encode |
| bzip2 | ✅ | full decoder + encoder (RLE1 + BWT + MTF + RLE2 + Huffman) |
| xz / LZMA2 | ✅ | decode + encode, footer / stream-flag / CRC32 validation |
| zstd | ✅ | frame container, RAW / RLE / COMPRESSED blocks, RAW/RLE writer + COMPRESSED-block writer |
| SHA-256 | ✅ | FIPS 180-4 |
| CRC32 / CRC32C / XXH32 / XXH64 | ✅ | |
| cpio (newc) | ✅ | 070701 / 070702 (CRC) parse and rewrite |
| ZIP | ✅ | Central Directory parse, streaming read/copy, safe extract, OTA `payload.bin` extraction |
| fscrypt | ✅ | policy v1/v2 parse + xattr lookup, HKDF-SHA512 KDF, AES-256-GCM key unwrap, XTS/CTS-CS3, IV_INO_LBLK_64/32, metadata/fstab/layout triage |
| RSA PKCS#1 v1.5 SHA-256 | ✅ | X.509 SPKI / certificate DER parse, modular exponentiation |
| `FsCollection` facade | ✅ | bytes-boundary API, structured `ErrorKind`, capability list, JSON output |

## Not supported (explicit errors, never silent corruption)

- erofs extent index (EXTENTS) layout; `full index` tail fragment packing
- bzip2 randomized block mode
- xz filters other than LZMA2
- ZIP multi-disk and compression methods other than store/deflate
- sparse minor version > 1
- ext4 xattr values stored in an external inode (`e_value_inum != 0`)
- vendor_boot versions other than v3/v4
- ramdisk recompression formats outside gzip / lz4-frame / lz4-legacy / xz / zstd / raw (original ramdisk can be kept as-is)
- zstd Huffman-literals decoding: only raw/RLE literals are guaranteed; validate critical data externally

## Verification

- `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo doc` with `-D warnings`
- External oracles: Python `zlib` / `bz2` / `lzma` / `zstandard` / `xxhash`, `openssl` + `cryptography`, GNU cpio, `erofs-utils`, AOSP-proto payloads, Python `zipfile`
- Linux + Windows MSVC in CI; release artifacts built for both targets

See [CHANGELOG.md](CHANGELOG.md) for the change history and [README.md](README.md) for the full API reference.
