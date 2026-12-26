//! External cross-validation for ZIP codecs, xz BCJ/Delta filter chains and Brotli.

use fs_toolkit::archive::zip::ZipArchive;
use fs_toolkit::compress::{brotli, xz};
use fs_toolkit::{FsCollection, MemImage};

fn fixture(rel: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/extended_codecs/{rel}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

#[test]
fn zip_all_supported_methods() {
    let plain = fixture("plain.bin");
    for name in ["stored", "deflate", "bzip2", "lzma", "zstd", "xz"] {
        let data = fixture(&format!("zip/{name}.zip"));
        let mut io = MemImage::new(data.as_slice());
        let za = ZipArchive::open(&mut io).unwrap();
        assert!(za.find("data.bin").is_some());
        let out = za.read(&mut io, "data.bin", true).unwrap();
        assert_eq!(out, plain, "ZIP method {name}");
    }
}

#[test]
fn xz_bcj_and_delta_filters() {
    let plain = fixture("plain.bin");
    for name in [
        "x86", "arm", "armthumb", "ppc", "ia64", "sparc", "delta", "chain",
    ] {
        let data = fixture(&format!("xz/{name}.xz"));
        assert_eq!(xz::decompress(&data).unwrap(), plain, "xz filter {name}");
    }
}

#[test]
fn brotli_external_vectors() {
    let plain = fixture("plain.bin");
    let c = FsCollection::new();
    for (q, w) in [(0, 16), (5, 20), (11, 24)] {
        let data = fixture(&format!("br/q{q}_w{w}.br"));
        assert_eq!(brotli::decompress(&data).unwrap(), plain);
        assert_eq!(c.decompress_codec("brotli", &data).unwrap(), plain);
    }
    assert!(c.compress("brotli", &plain).is_err());
}

#[test]
fn zucchini_oracle_noop_patch() {
    let dir = format!("{}/tests/fixtures/zucchini", env!("CARGO_MANIFEST_DIR"));
    let old = std::fs::read(format!("{dir}/old.bin")).unwrap();
    let new = std::fs::read(format!("{dir}/new.bin")).unwrap();
    let patch = std::fs::read(format!("{dir}/oracle_noop.patch")).unwrap();
    assert_eq!(
        fs_toolkit::image::zucchini::apply(&old, &patch).unwrap(),
        new
    );
}

#[test]
fn zucchini_oracle_ea64_executable_patch() {
    let dir = format!("{}/tests/fixtures/zucchini", env!("CARGO_MANIFEST_DIR"));
    let old = std::fs::read(format!("{dir}/ea64_oracle.old")).unwrap();
    let new = std::fs::read(format!("{dir}/ea64_oracle.new")).unwrap();
    let patch = std::fs::read(format!("{dir}/ea64_oracle.patch")).unwrap();
    assert_eq!(
        fs_toolkit::image::zucchini::apply(&old, &patch).unwrap(),
        new
    );
}

#[test]
fn zucchini_oracle_ex64_executable_patch() {
    let dir = format!("{}/tests/fixtures/zucchini", env!("CARGO_MANIFEST_DIR"));
    let old = std::fs::read(format!("{dir}/ex64_oracle.old")).unwrap();
    let new = std::fs::read(format!("{dir}/ex64_oracle.new")).unwrap();
    let patch = std::fs::read(format!("{dir}/ex64_oracle.patch")).unwrap();
    assert_eq!(
        fs_toolkit::image::zucchini::apply(&old, &patch).unwrap(),
        new
    );
}

#[test]
fn zucchini_oracle_remaining_executable_patches() {
    let dir = format!("{}/tests/fixtures/zucchini", env!("CARGO_MANIFEST_DIR"));
    for name in [
        "ex86_oracle",
        "ea32_oracle",
        "ea32t_oracle",
        "px86_oracle",
        "px64_oracle",
        "dex_oracle",
        "ztf_oracle",
    ] {
        let old = std::fs::read(format!("{dir}/{name}.old")).unwrap();
        let new = std::fs::read(format!("{dir}/{name}.new")).unwrap();
        let patch = std::fs::read(format!("{dir}/{name}.patch")).unwrap();
        assert_eq!(
            fs_toolkit::image::zucchini::apply(&old, &patch).unwrap(),
            new,
            "{name} executable patch mismatch"
        );
    }
}
