//! 自研压缩：lz4 block/legacy/frame、DEFLATE/gzip、bzip2、xz、zstd —— 全部零依赖。
//! 压缩写侧：lz4（block/legacy/frame）、gzip、deflate、bzip2（BWT+MTF+Huffman）、
//! zstd（RLE-mode sequence COMPRESSED block）、xz（解压侧内置）。bzip2/zstd 编码器
//! 均已与 Python `bz2` / `zstandard` 库双向交叉验证。
//! boot ramdisk 支持 gzip / lz4-legacy / lz4-frame / xz / zstd / 未压缩。

pub mod bzip2;
pub(crate) mod bzip2enc;
pub mod crc32c;
pub mod deflate;
pub mod lz4;
pub(crate) mod lzma;
pub(crate) mod xxhash;
pub mod zstd;
pub(crate) mod zstd_block;
pub(crate) mod zstdenc;

pub use bzip2::decompress as bzip2_decompress;
pub use bzip2enc::compress as bzip2_compress;
pub use deflate::{deflate_compress, gzip_compress, gzip_decompress, inflate as deflate_inflate};
pub use lz4::{
    compress_block as lz4_block_compress, compress_frame as lz4_frame_compress,
    compress_legacy as lz4_legacy_compress, decompress as lz4_decompress,
    decompress_frame as lz4_frame_decompress, decompress_legacy as lz4_legacy_decompress,
};
pub use xz::compress as xz_compress;
pub use zstd::decompress as zstd_decompress;
pub use zstdenc::compress as zstd_compress;

/// 按数据头 magic 自动识别并解压 boot ramdisk / erofs 内容。
///
/// **重要语义**：未识别的 magic 会**原样返回**，因为 boot ramdisk 本身允许未压缩。
/// 这不是"解压失败被静默吞掉"——调用方若要求必须压缩，应先用具体 codec 的
/// `*_decompress` 函数显式分派并检查 magic，不要把本函数当作"一定会解压"。
/// 例如 brotli（当前无解码器）调用本函数会被当作未压缩数据返回，需由调用方自行防范。
pub fn decompress_auto(data: &[u8]) -> crate::error::Result<Vec<u8>> {
    if data.len() >= 3 && &data[0..3] == b"BZh" {
        return bzip2_decompress(data);
    }
    if data.len() >= 2 && data[0] == 0x1F && data[1] == 0x8B {
        return gzip_decompress(data);
    }
    if data.len() >= 4 {
        let m = u32::from_le_bytes(data[0..4].try_into().unwrap());
        if m == 0x184C_2102 {
            return lz4_legacy_decompress(data);
        }
        if m == 0x184D_2204 {
            return lz4_frame_decompress(data);
        }
        if data[0..4] == [0xFD, 0x37, 0x7A, 0x58] {
            return crate::compress::xz::decompress(data);
        }
        // zstd frame magic 0xFD2FB528（LE 字节序 28 B5 2F FD）
        if data[0..4] == [0x28, 0xB5, 0x2F, 0xFD] {
            return zstd::decompress(data);
        }
    }
    // 未压缩：原样返回。
    Ok(data.to_vec())
}

pub mod xz;
