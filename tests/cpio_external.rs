//! 外部回归向量：由 GNU cpio 2.15 `cpio -H crc -o` 真实生成，包含普通文件、
//! 硬链接、symlink、空文件与目录。防止把 070702 的累加和误改成 CRC32。

use fs_toolkit::archive::cpio::parse;

static GNU_CRC: &[u8] = include_bytes!("fixtures/gnu-cpio-crc.cpio");

#[test]
fn gnu_cpio_crc_archive() {
    assert_eq!(&GNU_CRC[..6], b"070702");
    let entries = parse(GNU_CRC).unwrap();
    assert_eq!(
        entries.len(),
        7,
        "条目: {:?}",
        entries.iter().map(|e| &e.name).collect::<Vec<_>>()
    );

    let payload = entries.iter().find(|e| e.name == "payload").unwrap();
    assert_eq!(payload.data, b"hello world");
    assert!(payload.crc_format, "应识别为 070702");

    // GNU cpio 把硬链接数据放在最后一个条目，前面条目 filesize=0；需回填。
    let hard = entries.iter().find(|e| e.name == "hard1").unwrap();
    assert_eq!(hard.data, b"hello world", "硬链接数据应回填");

    // symlink 的 checksum 由 GNU cpio 写 0，读侧跳过校验。
    let link = entries.iter().find(|e| e.name == "link").unwrap();
    assert_eq!(link.data, b"payload");
    assert!(link.is_symlink());

    let empty = entries.iter().find(|e| e.name == "empty").unwrap();
    assert!(empty.data.is_empty());

    let nested = entries.iter().find(|e| e.name == "sub/file").unwrap();
    assert_eq!(nested.data, b"nested");
}

#[test]
fn gnu_cpio_crc_detects_corruption() {
    let mut bad = GNU_CRC.to_vec();
    let i = bad
        .windows(11)
        .position(|w| w == b"hello world")
        .expect("夹具应包含 payload 数据");
    bad[i] = b'H';
    let err = parse(&bad).unwrap_err().to_string();
    assert!(err.contains("checksum 错误"), "错误信息: {err}");
    // GNU cpio 把硬链接的数据放在最后一个条目（hard1），故校验报错指向它。
    assert!(err.contains("hard1"), "应指出损坏条目: {err}");
}
