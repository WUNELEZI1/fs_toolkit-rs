# FsToolkit-rs

![FsToolkit-rs](assets/logo.svg)

[![CI](https://github.com/WUNELEZI1/fs_toolkit-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/WUNELEZI1/fs_toolkit-rs/actions/workflows/ci.yml)

零第三方依赖、全部自研的 Android 文件系统 / 镜像读写擦工具链。

[English](README.md) · 简体中文 · [Русский](README_ru.md)

- **定位**：由 5 个专注 crate 组成的 Cargo workspace，外加 `fs-toolkit` 聚合门面；下游可整体依赖，也可按需只取所需层。`fstool` CLI 仅作回归验证入口。
- **平台**：Windows x86_64（nightly / edition 2024 / Rust 1.87+），亦可 host 侧跑回归测试。
- **依赖**：零第三方依赖；压缩、加密、归档、文件系统全部自研，workspace 内部仅本地路径互依。
- **许可证**：Apache-2.0，见 [LICENSE](LICENSE)。

## 1. 能力矩阵

### Workspace 结构

| crate | 职责 |
|---|---|
| `fs-toolkit-base` | 错误、随机读 IO、traits、CRC-32、常数时间原语、`SecretBuf` |
| `fs-toolkit-crypto` | SHA-256/512、HMAC、HKDF、PBKDF2、SipHash-2-4、常数时间 AES、RSA、fscrypt policy |
| `fs-toolkit-archive` | LZ4（含流式 frame）、DEFLATE/gzip/zlib（含流式 inflate）、bzip2、xz、zstd、cpio（编辑层）、tar、zip（流式 + 安全解包） |
| `fs-toolkit-image` | sparse、GPT、super/LP、bootimg、vendor_boot、AVB/vbmeta、OTA payload、DTB/FDT、Zucchini、LZ4DIFF |
| `fs-toolkit-fs` | ext4、f2fs、erofs、FAT12/16/32 |
| `fs-toolkit` | 聚合门面：`api`、`collection`、`session`、`prelude` 与重导出 |

每个 crate 均提供 `prelude` 模块；大分区场景推荐 `FsSession`（打开 / 遍历 / 安全提取 / 改写写回）。

### 1.1 高层 API（`src/api.rs`，其他项目首选）

```
FsImage::detect(io)                        自动探测镜像类型（ext4 / f2fs / erofs / sparse）
FsImage::walk(io)                          遍历节点树
FsImage::read(io, path)                    读文件内容
FsImage::for_each_file(io, |entry, read|)  低内存流式遍历（文件内容按需惰性读取）
FsImage::commit(io, overlay, total_size, out)   应用 Overlay 并重建写回
Overlay::put / delete(remove) / mkdir / attr  新增 / 替换 / 删除 / 改属性
```

改写语义为 **read-modify-rebuild**：读出原镜像全部节点，应用 Overlay，再由写侧重建成新镜像；未改动节点原样保留。sparse 是容器，需先展开。ext4 / f2fs / erofs 三种文件系统均可 `commit`。大分区场景请用 `for_each_file` 而非 `read_nodes`——后者会把所有文件载入内存，前者在回调中按需惰性读取。

字节边界的统一门面见 [`FsCollection`](src/collection.rs)：稳定错误码 + 能力清单 + JSON 输出。

**给刷机工具集成者**：`FsCollection` 是推荐的依赖接口（所有方法只收发字节，不暴露内部类型）。在写/擦路径中请用 `detect_checked(&bytes)`——它能区分 `ErrorKind::Unrecognized`（未知格式）与镜像截断/损坏，而宽松的 `detect()` 会把两者都归为 `Unknown`。`format_fs_image(F2fs, size)` 可生成合法的最小 f2fs 镜像，其他类型明确返回 `ErrorKind::Unsupported`。完整的「探测 → 展开 sparse → 浏览 → fscrypt by-inode → overlay 改写」流程见 [`examples/flashing_workflow.rs`](examples/flashing_workflow.rs)。

### 1.2 文件系统（`fs-toolkit-fs`）

| 文件系统 | 读 | 写 / 格式化 | 擦除 | 关键能力 |
|---|---|---|---|---|
| ext4 | ✅ | ✅ `build` / `format` | — | inode / extent / xattr，清单 TSV 打包；支持 64BIT 大镜像（>16 TiB）解析 |
| f2fs | ✅ | ✅ `create_minimal_f2fs` | ✅ `F2fsEraser` | segment / checkpoint 最小镜像，923 直接块 + 间接 node 大文件 |
| erofs | ✅ | ✅ `commit` 重建 | — | legacy full index、COMPRESSED_COMPACT 多 pcluster、big pcluster、FLAT_INLINE、CHUNK_BASED(layout4)、fragment / packed inode（含尾部 pcluster 与 interlaced）、deflate / lz4 / zstd、xattr |

erofs 压缩读侧覆盖内核 `zmap.c` 风格 compact index、`big pcluster`、zstd 跨 block 历史窗口引用。`CHUNK_BASED`（4 字节 blkaddr 数组与 8 字节 index 两种形态）与 `fragment`（整文件打包 / 仅尾部 pcluster 打包，packed inode 为 interlaced 亦可）已完整支持。

### 1.3 镜像格式（`fs-toolkit-image`）

| 模块 | 能力 |
|---|---|
| `sparse` | Android sparse 解析 / 展开（`expand_to(writer)` 流式展开并校验 CRC），chunk 0xCAC1 RAW / 0xCAC2 FILL / 0xCAC3 DON'T_CARE / CRC32 |
| `gpt` | GPT 分区表解析，列出分区 / GUID；`verify` 校验报告（protective MBR、主/备 GPT 头与分区表 CRC32、分区边界） |
| `superimg` | super 动态分区 + `lp_metadata` 解析与写侧（逻辑分区表） |
| `bootimg` | boot / recovery v0–v4 与 init_boot v4 完整头；显式 `pack_from_parts(&BootHeader, BootParts, PackOptions)`（压缩格式、保留/丢弃 v4 signature、header_size/id/reserved 策略、输出大小上限、尾部页填充裁剪）；`ramdisk_cpio_bytes` 统一提取（压缩或原始 CPIO）；解包 / 打包；ramdisk 重压 gzip / lz4-frame / lz4-legacy / xz / zstd / raw |
| `vboot` | vendor_boot v3/v4 解析；解包 / 打包；v4 片段级 `VendorRamdiskFragment`（解压 → CPIO 编辑 → 原格式重压）、`build_vendor_ramdisk_and_table`、`pack_from_parts`；`BootConfig` key/value 解析与增删查；v3 片段 API 明确拒绝 |
| `avb` / `vbmeta` | `AVB0` 头（256B）与 auth/aux 块及子区间严格边界校验；descriptor 遍历（hash / hashtree / property / kernel_cmdline / chain_partition，未知 tag 安全跳过）；`AVBf` 64B footer（`has_footer` / `parse_footer`）；原位 `patch_flags`（按位 OR 保留未知位）；AVB 公钥（`key_num_bits`/`n0inv`/`n`/`rr`）；基于 `crypto::rsa` 的 SHA-256/512 RSA PKCS#1 v1.5 验签与重签 |
| `dtb` / `fdt` | DTB 解析与序列化（FDT v17、FDT_NOP）；节点/属性读写；`/chosen` bootargs 读写与 token 增删；`skip_initramfs` 去除/设置；overlay fragment 读取与 `apply_overlay`（target-path / phandle） |
| `payload` | OTA `payload.bin` 解析 + 全量/增量分区提取（REPLACE 系列、ZERO/DISCARD、MOVE、SOURCE_COPY、BSDIFF / SOURCE_BSDIFF、PUFFDIFF 等）；全量流式 `extract_to(writer)` 与 `extract_incremental_to(writer)` |
| `sha256` | 自研 SHA-256（FIPS 180-4），一次性 `digest` + 流式 `Sha256` |
| `sha512` | 自研 SHA-512（FIPS 180-4），一次性 `digest` + 流式 `Sha512` |

### 1.4 压缩 / 归档 / 密码学（全部自研）

| 模块 | 实现 |
|---|---|
| `lz4` | block / legacy / frame 解压与压缩（frame 64KiB 块 + XXH32 头校验） |
| `lz4_stream` | 流式 `FrameEncoder` / `FrameDecoder`（push 式、64KiB 块、支持 linked block、解压炸弹防护）；line 兼容 liblz4，经 python-lz4 交叉验证 |
| `deflate` | inflate + gzip 解压；拉取式流式 `InflateReader`（分块输入、32KiB 窗口）；fixed Huffman + LZ77 压缩（gzip 写侧） |
| `bzip2` | 完整解码器（BWT + MTF + Huffman）+ 编码器（RLE1 + BWT + MTF + RLE2 + Huffman），与 Python `bz2` 双向交叉验证 |
| `xz` | xz 解压 + 压缩（LZMA2 range encoder / LZ77 hash chain / 完整容器，Python `lzma` 严格校验） |
| `xxhash` | XXH64 + XXH32；zstd Content_Checksum、LZ4 frame HC 校验 |
| `crc32c` | CRC32C |
| `cpio` | newc 070701 / 070702(CRC)；保真重写（保留 inode 号、硬链接数据去重）；`CpioEditor`（`add_file`/`replace_file`/`replace_entry`/`remove`/`mkdir`/`add_symlink`，路径规范化拒绝绝对路径/`..`/重复/冲突，幂等 `append_text_once`/`replace_text`） |
| `zip` | Central Directory 解析，OTA zip 内 `payload.bin` 提取；流式 `open_entry_reader` / `copy_entry_to`（Stored/Deflate 真流式，带大小与 CRC 校验）；`safe_extract` 安全解包（拒绝路径穿越、重复/冲突、symlink 逃逸，限制 CRC/大小） |
| `brotli` | 纯 Rust RFC 7932 Brotli 解码器（WBITS 10..=24、上下文模型、122,784 字节静态字典） |
| `rsa` | PKCS#1 v1.5 SHA-256 验签、X.509 SPKI / 证书 DER 解析、多精度模幂 |
| `siphash` | SipHash-2-4（`SipHasher24`、`hash_inode`），用于 fscrypt `IV_INO_LBLK_32`，key 处理与 `siphasher` crate 兼容 |

### 1.5 OTA payload 支持（`src/image/payload.rs`）

| op | 支持 | 说明 |
|---|---|---|
| REPLACE (0) | ✅ | 全量 |
| REPLACE_BZ (1) | ✅ | bzip2 |
| REPLACE_XZ (8) | ✅ | xz / LZMA2 |
| REPLACE_ZSTD (14) | ✅ | zstd |
| ZERO / DISCARD | ✅ | |
| MOVE (2) / SOURCE_COPY (4) | ✅ | 需旧镜像；MOVE 同分区内移动、SOURCE_COPY 跨分区复制 |
| BSDIFF (5) / SOURCE_BSDIFF (6) | ✅ | BSDIFF40 补丁，bz2 解压 ctrl/diff/extra 三块 |
| PUFFDIFF | ✅ | BSDIFF40 结构 + raw DEFLATE |
| BROTLI_BSDIFF (10) | ✅ | BSDF2 格式，控制/差分/额外段各自 bzip2/brotli/无压缩 |
| ZUCCHINI (11) | ✅ | brotli 压缩的 Ensemble Patch；支持全部 9 种元素类型（`NoOp`、`EA32`/`EA64`、`Ex86`/`Ex64`、`Px86`/`Px64`、`DEX `、`ZTF `） |
| LZ4DIFF_BSDIFF (12) / LZ4DIFF_PUFFDIFF (13) | ✅* | LZ4 块表 + 内层 BSDIFF/PUFFDIFF；含 `sha256_hash`/`postfix_bspatch` 的块明确拒绝 |

## 2. fstool CLI

```
fstool detect <image>
fstool <ext4|f2fs|erofs> info <image>
fstool <ext4|f2fs|erofs> list <image> [path]
fstool <ext4|f2fs|erofs> read <image> <path> [-o <file>]
fstool <ext4|f2fs|erofs> extract <image> [-d <dir>]
fstool ext4 build <src-dir> <manifest> <out.img> <size>
fstool <ext4|f2fs> format <out.img> <size>
fstool sparse info|unpack <file> [-o <file>]
fstool gpt dump <image>
fstool super info <super.img>
fstool boot info|unpack|repack ...
fstool vboot info|unpack|repack ...
fstool payload info|list|extract|apply ...
```

## 3. 构建与验证

```bash
rustup toolchain install nightly
rustup target add x86_64-pc-windows-msvc
cargo test --target x86_64-unknown-linux-gnu
cargo clippy --target x86_64-unknown-linux-gnu --all-targets -- -D warnings
cargo check --target x86_64-pc-windows-msvc
```

验证脚本：`./scripts/check.sh`（Unix）、`python scripts/check.py`（跨平台，支持 `--only` / `--skip` / `--report` / `--cli-smoke`）、`.\scripts\check.ps1`（Windows PowerShell）。Release 附件可用 `.\scripts\verify-release.ps1 -Path .\artifacts -CheckContents` 校验。

所有解码器均用外部权威工具交叉验证，不依赖自圆其说：Python `zlib` / `bz2` / `lzma` / `zstandard` / `xxhash`、`openssl` + `cryptography`、GNU cpio、`erofs-utils`、按 AOSP proto 生成的 payload 与 Python `zipfile`。见 `tests/*_external.rs` 与 `tests/fixtures/`。

### ext4 × fscrypt：原始字节名与按 inode 寻址

fscrypt 加密目录里文件名是**任意二进制**，无法用 `String` 路径表达。本仓只负责把原始字节原封不动交给调用方，密码学由上层负责。

| API | 说明 |
|---|---|
| `Entry::raw_name()` | 目录项 `d_name` 原始字节（`name` 仅供展示） |
| `FsReader::raw_name(ino)` | 按 inode 反查原始名（带缓存） |
| `FsReader::xattr_by_inode(ino, name)` | 按 inode 取 xattr |
| `FsReader::read_by_inode(ino)` | 按 inode 读内容 |
| `FsReader::fscrypt_context_by_inode(ino)` | 完整 v1(28B) / v2(40B) policy context |
| `FsReader::fs_uuid()` | `s_uuid`（超块 0x68），per-mode key 派生必需 |
| `FsReader::read_inode_data_units(ino)` | 按 `ee_block` 返回 `(lblk, bytes, is_zero)`；hole / unwritten 补零 |

fscrypt policy 的扩展属性名是 `c`、name index 是 **9**。

## 4. 已知边界（明确拒绝，非静默错误）

- LZ4DIFF 的 `sha256_hash` 校验在自研 LZ4 与生成 patch 所用 liblz4 HC 版本字节不一致时明确报错（`postfix_bspatch` 修正已支持）
- erofs SHIFTED / INTERLACED pcluster、多设备 chunk 映射
- bzip2 randomized、ZIP 分卷 / Deflate64、sparse minor > 1、Brotli 编码（仅解码）
- ZIP 非 Stored/Deflate 方法按条目在内存解码（受声明大小 / `max_size` 约束）；`safe_extract` 默认拒绝 symlink，开启时要求目标不逃逸解包根目录
- `payload::extract_to` 仅支持全量 payload（增量操作明确拒绝，请配合旧镜像使用 `extract_incremental` / `extract_incremental_to`）
- `vendor_boot` v3 无片段表 / bootconfig：片段接口明确报错
- CPIO 每次解析一个归档（多归档拼接 ramdisk 不会自动合并）

设计原则：**明确报错优先于静默产出错误数据**。

## 5. 发布

六个 crate 均采用 Apache-2.0 并已补齐 crates.io 元数据。`cargo login`（或设置 `CARGO_REGISTRY_TOKEN`）后按依赖顺序发布：

```bash
./scripts/publish.sh
```

## 6. 更多资料

- `RESEARCH.md`：格式规范链接与验证方法论。
- `examples/verify_real_boot.rs` / `verify_real_ota.rs`：真机验证入口。
- `CONTRIBUTING.md`：贡献指南。
- `CHANGELOG.md`：版本记录。
