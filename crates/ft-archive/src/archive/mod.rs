//! Archive layer: cpio newc (boot/recovery ramdisk), ZIP (OTA payload container).

pub mod cpio;
pub mod tar;
pub mod zip;

pub use cpio::{
    BuildOptions, CRC_MAGIC, CpioEntry, CpioFormat, NEWC_MAGIC, build as cpio_build,
    build_crc as cpio_build_crc, build_with as cpio_build_with, parse as cpio_parse,
    sum32 as cpio_sum32,
};

pub use zip::{ZipArchive, ZipEntry};
