# Changelog

All notable changes to this project are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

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
