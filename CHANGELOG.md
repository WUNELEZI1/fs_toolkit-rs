# Changelog

All notable changes to this project are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Base `Crc32`: `from_crc(crc)` resumes from a finalized checksum (`state = !crc`) and `current()` returns the checksum without consuming the hasher; continuation matches one-shot `crc32(A || B)` across empty, split and multi-chunk inputs.
- Crypto `rng`: OS CSPRNG only (`BCryptGenRandom` on Windows, `getrandom(2)` with `/dev/urandom` fallback on Unix), `fill` / `bytes` fail closed with no time/PID/PRNG fallback, zero-length fast path and non-panicking allocation errors.
- Crypto `x25519`: RFC 7748 X25519 (`clamp_scalar`, `public_key`, `x25519`, `diffie_hellman`, `SecretKey`) with constant-time montgomery ladder/cswap, masked peer high bit, all-zero shared secret rejection (`ErrorKind::Invalid`), and `SecretKey` wiping on drop; RFC §5.2/§6.1 and 1000-iteration vectors tested.
- LZ4 frames: `compress::lz4_stream` `FrameDecoder` verifies frame header/block/content XXH32 checksums, BD block sizes, content size and supports linked blocks plus `with_max_output` / `set_max_output` output caps; `compress::lz4` `compress_frame` / `decompress_frame` now delegate to the streaming codec, and `compress::xxhash::Xxh32` provides streaming XXH32. Cross-implementation fixtures generated with an independent LZ4 encoder are covered by tests.
- ext4: `fs::ext4::create_minimal_ext4(partition_size)` builds the fixed size structural prefix (`EXT4_FORMAT_PREFIX_SIZE`) for arbitrarily large partitions, with 128 MB / 238 GB and sparse-wrapping tests.
- AVB: `image::avb::set_disable_flags(image, disable_verity, disable_verification)` patches the big-endian flags word at offset 120; `image::avb::trim_footer(image)` trims an `AVBf` footer to its big-endian `original_image_size` with bounds/magic validation.
- bootimg: `encode_os_version`, `encode_os_patch_level` and `compose_boot_os_version` encode the boot header OS version/patch bit fields; `Version::default_header_size` remains public.
- `image::android_info`: pure parser for `android-info.txt` (`require`, `reject`, `require-for-product:`, `board` -> `product`, `partition-exists`, `|` candidates and trailing `*` wildcards) returning structured requirements plus line-numbered diagnostics; strict mode returns an error on malformed lines.
- GPT: `GptTable` exposes `base_offset`, `header_size`, `header_crc32`, `num_part_entries`, `part_entry_size`, `part_entry_start_lba`, `entries_crc32`; `parse_at(data, base_offset)` parses a header at an arbitrary offset; `recompute_crc(data)` repairs primary header/entry CRC32 in place.
- super/LP: `pack_partitions(super_bytes, &[(&str, &[u8])])` writes several partitions atomically (short payloads zero-filled, failures leave the input untouched).
- MTK `seccfg`: `SecCfgPlain::encode` / `encode_with` re-encode parsed V3 plaintext including the marker record with optional lock/status overrides.
- Crypto: `sej` adds `SEJ_HW_KEY`, V2 `sej_hw_encrypt`/`decrypt` and V3/V4 `sej_hw_v3_encrypt`/`decrypt` (AES-128-CBC with HACC IV) plus `seccfg`-named aliases; `fs-toolkit-base` adds generic `Zeroizing<T>` (`[u8; N]`, `Vec<u8>`) with the `Zeroize` trait.
- Image pre-flight: `image::probe` (`ImageProbe { kind, header_error, detail }`) covering sparse / boot / gpt / ext4 / erofs / f2fs / raw; `FsCollection::detect_checked` now reuses it.
- GPT: stored/calculated CRC32 fields in `GptValidation` (`GptCrcReport`), `gpt::scatter` generating MTK SP Flash Tool `ScatterFile` / `ScatterLayout` with preloader and physical/logical layout.
- super/LP: complete `SuperMetadata` parse (geometry, header, partitions with group index, extents with target type/source, groups, block devices), `LpTranslator` zero-extent support, `LpImage<R: RandomRead>`, `unpack_partition` / `pack_partition` (bounds → `ErrorKind::Length`), `resolve_slot_name` for GPT/LP A/B slots.
- AVB: public `required_libavb_version_major`, `disable_verification`, `strip_hash_descriptors`, `synthetic_vbmeta`.
- New `image::mtk`: `proinfo` (magic table + separate heuristic scan), `seccfg` V3 header/plaintext scoring/`SejDecryptor` + V4 parse/header build/digest signing callback, `lk` header chain + generic `LkRule` patcher, `preloader` metadata + SHA-256, `da` AllInOne/legacy header + region tables.
- Filesystems: `fs::ext4::format_empty` / `format_empty_to` (37-block `e2fsck 1.47`-clean mountable empty ext4 prefix), `CallbackReader` in `fs-toolkit-base`, public `Ext4Superblock` / `InodeInfo` / `ExtentInfo` / `RawDirEntry` and inode/extent/logical-block/directory APIs, `ext4` support in `FsCollection::format_fs_image`, malformed-input tests for ext4/f2fs/erofs.
- Crypto: `xts_io` (`XtsBlockReader<R: RandomRead>`, `from_callback`, `decrypt_range`; sector-aligned AES-256-XTS decryption for dm-default-key images, key wiped on drop), `sej` fixed-key software AES-256-CBC (`sej_sec_cfg_sw_encrypt`/`decrypt`, `SEJ_SW_KEY`/`SEJ_IV`/`G_HACC_CFG_1`, `xor_g_hacc_cfg_1`).
- GPT: `recompute_crc(data)` repairs primary header/entry CRC32 in place and returns `GptCrcReport`.
- MTK `seccfg`: `SecCfgV3Header::new` and `with_payload(enc_len, encrypted)` construct/rewrite V3 headers while preserving layout fields.
- Crypto: unified `FscryptPolicy` (`parse_policy`, inline/external xattr helpers), HKDF-SHA512 fscrypt v2 KDF, in-house AES-256-GCM and PKCS#1 unwrap, AES-256-CBC-CTS (CBC-CS3) filename cipher, AES-256-XTS helpers, `fscrypt_io` (`select_master_key` / IVs / content+fname decrypt), metadata key-dir triage, `fstab` triage, `inspect_userdata` layout probe.
- `FsCollection`: byte-boundary methods `probe`, `verify_gpt`, `gpt_scatter`, `super_parse`/`super_unpack`/`super_pack`, `avb_parse`/`avb_disable_verification`/`avb_strip_descriptors`/`avb_synthetic`, `parse_fscrypt_policy`/`fscrypt_dispatch`, `inspect_userdata`, `mtk_*` parsers.
- CLI `fstool`: `vbmeta info|disable`, `super unpack|pack`, `seccfg info`, `lk info`, `proinfo info`, `preloader info`, `da info`; `ext4 format` now uses the streaming format prefix. New `examples/fsshell_tour.rs` end-to-end flow.
- `image::avb` / `image::vbmeta`: AVB0 header validation (auth/aux block + sub-range bounds), descriptors (hash/hashtree/property/kernel_cmdline/chain_partition), AVBf footer, in-place `patch_flags`, AVB RSA public key parsing and SHA-256/512 PKCS#1 v1.5 verify/re-sign via `crypto::rsa`.
- `archive::cpio::CpioEditor`: safe editing API (path normalization, duplicate/conflict checks, idempotent text edits) and fidelity-preserving rewrite (inode preservation, hard-link data dedup).
- `image::bootimg::pack_from_parts` explicit in-memory packing (`BootParts` / `PackOptions`), `ramdisk_cpio_bytes`, init_boot v4 support.
- `image::vboot`: v4 fragment-level decompression/CPIO editing/recompression, `build_vendor_ramdisk_and_table`, `pack_from_parts`, and editable `BootConfig`.
- `image::fdt` (alias of `dtb`): DTB serialization, node/property helpers, `/chosen` bootargs and `skip_initramfs` patching, overlay fragment reading and `apply_overlay`.
- Streaming extraction: `zip::ZipArchive::open_entry_reader` / `copy_entry_to` / `safe_extract`, `payload::Payload::extract_to` / `extract_incremental_to`, `sparse::SparseImage::expand_to`, streaming `deflate::InflateReader`.
- `gpt::verify` report (protective MBR, primary/backup headers and entries CRC32, entry bounds).
- Zucchini executable element support completed: `EA32`, `Ex86`, `Px86`, `Px64`, `DEX `, `ZTF ` (all 9 element types supported).
- `FsCollection` facade: bytes-boundary API, structured `ErrorKind`, capability list and JSON output.
- bzip2 encoder (RLE1 + BWT + MTF + RLE2 + Huffman), cross-verified against Python `bz2`.
- zstd COMPRESSED-block encoder using RLE-mode sequences, cross-verified against Python `zstandard`.
- PUFFDIFF delta operation (BSDIFF40 layout + raw DEFLATE).
- fscrypt by-inode API: `raw_name`, `xattr_by_inode`, `read_by_inode`, `fscrypt_context_by_inode`, `fs_uuid`, `read_inode_data_units`.
- zstd compression writer (RAW/RLE blocks + frame checksum), exposed through boot ramdisk repack.
- xz/LZMA2 compression writer with real-container verification.
- EROFS CHUNK_BASED (layout4) and fragment / packed-inode support.
- boot / vendor_boot v0–v4 unpack and repack; OTA payload patch operations.
- Verification scripts `scripts/check.sh` and `scripts/check.py`.

### Fixed

- ext4 xattr layout: `i_extra_isize` offset, external block 32-byte header, value-offset base, and `e_value_inum` rejection.
- fscrypt v1 context field layout (8-byte descriptor + 16-byte nonce).
- zstd Huffman FSE weights decoding and 4-stream jump-table placement.
- xz footer magic, stream flags and CRC32 validation; malformed streams no longer accepted silently.
- CLI edge cases: short-file detection, zero-size ext4 formatting, partial `info` output.

### Changed

- Repository documentation is available in English, Simplified Chinese and Russian.
- Project metadata and license use a neutral contributor attribution.

## [0.1.0] - 2026-11-22

- Initial public release: ext4 / f2fs / erofs readers, ext4 writer, sparse / GPT / super image tooling,
  compression and archive decoders, RSA verification and the `fstool` CLI.
