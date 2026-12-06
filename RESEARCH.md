# 知识资源：固件渠道 · 格式规范 · 验证方法

> 本文件汇总 FsToolkit-rs 研发过程中积累的外部资源与验证方法论，供后续继续开发/换平台时参考。

---

## 1. 官方固件下载渠道（按可解析性分级）

目标：拿到 `payload.bin`（OTA）或裸分区 `.img`（Fastboot），喂给 fstool 解析。

### 1.1 第一档：直链、免登录、标准格式（推荐）

| 厂商 | 官方入口 | 拿到的包 | 备注 |
|---|---|---|---|
| Google Pixel | `developers.google.com/android/images`；OTA 页 `developer.android.com/about/versions/<N>/download-ota` | factory image（含各分区 `.img`）、完整 OTA zip（含 `payload.bin`） | **最佳 oracle**。AOSP 标准、SHA-256 齐全。国内 `developers.google.com` 常不通，下载直链域名 `dl.google.com` 一般可达 |
| 小米 / Redmi / POCO | 官方服务器 `bigota.d.miui.com` / `cdnorg.d.miui.com` | Recovery 卡刷包 = OTA zip（**含 payload.bin**）；Fastboot 线刷包 = `.tgz`（**含裸分区 img / super.img**） | **MTK 机型多**（Redmi Note 系列），匹配 MTK + super 动态分区场景。免登录直链 |

小米直链获取与下载要点：
- 索引站 `xiaomifirmware.com`、`xiaomirom.com` 只聚合元数据，最终跳官方服务器，不修改文件。
- `bigota.d.miui.com` 直接 GET 需带 `Referer`（如 `https://xiaomifirmware.com/`）或 UA，否则 403；根目录 403 是禁止列目录，属正常。
- 换 `cdnorg.d.miui.com` 同路径通常可直接下。
- 直链支持 HTTP Range（返回 `206` + `content-range: bytes 0-N/TOTAL`），可多线程分段 + 断点续传。实测单线程约 0.9 MB/s，24 段并发可用满带宽。

### 1.2 第二档：有门槛 / 私有格式

| 厂商 | 入口 | 障碍 |
|---|---|---|
| OPPO / 一加 | `coloros.com/rom` | `.ozip` 私有封装，需先解壳；一加新机迁微信小程序 |
| realme | `realme.com/support/software-update` | 官网售后页，部分需工具 |
| vivo / iQOO | `vivo.com/upgrade/index` | 管控严，公开多仅卡刷包 |
| 三星 | `samfw.com`（第三方最全） | Odin 五件套 `.tar.md5`，非官方渠道 |
| 魅族 | `flyme.cn/firmware` | 全开放但 MTK 机型少 |
| 华为 / 荣耀 | 华为手机助手 HiSuite / eRecovery | 无公开普通线刷包，签名加密，最难解析 |

---

## 2. 已实测的固件样本（本工具链）

| 厂商 | 机型 | 包 | 大小 | 验证状态 |
|---|---|---|---|---|
| 小米 | Redmi Note 10 Pro 4G (sweet, MTK Helio G95) | EEA Recovery OTA `V14.0.9.0.TKFEUXM`，`miui_SWEETEEAGlobal_..._13.0.zip` | 4.0 GB | 见 `tests/real_firmware_roundtrip.rs` / 本轮实测 |
| 小米 | Redmi Note 10 Pro 4G (sweet) | EEA Fastboot `.tgz` `sweet_eea_global_images_..._f8148fe5db.tgz` | 6.5 GB | 含裸分区 img / super |
| 小米 | 小米 17 (pudding, HyperOS 4 / Android 17) | Recovery OTA `OS4.0.1.0.XPCMIXM` | ~8 GB | 直链已验证可下 |
| 通用 | boot_a.img（厂商 v4 boot） | `boot_a.zip` | 32 MiB | **v4 + lz4-legacy ramdisk**；unpack → 改 cmdline → repack → 再 unpack，kernel/cpio 字节一致 |
| 通用 | boot.img（旧 Android qcom） | `update.zip` | 9 MiB | **v0 + gzip ramdisk**；info/unpack 通过 |
| 通用 | system.img（753 MiB ext4） | `HW_Kitty_system.img` | 753 MiB | `ext4 info` 枚举 2132 条目、根目录正确列出，验证 64bit 大镜像解析 |

---

## 3. 格式规范与技术参考

### 3.1 文件系统

- **ext4 真实布局（2026-12-06 用 mke2fs 1.47 真实镜像核对，修正 3 处历史错误）**：
  - `i_extra_isize` 在 inode 偏移 **0x80**（128 字节基础 inode 之后），此前误读 0x7C
    （那是 `osd2.linux2.l_i_checksum_lo`）→ 真实镜像的 xattr 永远读不出来。
  - `osd2.linux2.l_i_uid_high` @ **0x78** / `l_i_gid_high` @ **0x7A**（此前误用 0x80/0x82）。
  - **外部 xattr block 的 header 是 32 字节**（magic+refcount+blocks+hash+checksum+reserved），
    entries 从块首+32 起，`e_value_offs` 相对**块首**；ibody 则 header 仅 4 字节、
    entries 起点 = `128+i_extra_isize+4`、`e_value_offs` 相对 **entries 起点**。
    两种布局的基准不同，必须分别处理。
  - 128 字节 inode（`extra_isize == 0`）**没有 ibody 但外部 xattr block 依然有效**，
    读侧不可因 `extra_isize == 0` 提前返回。
- **ext4**：Linux kernel `Documentation/filesystems/ext4/`；Extent tree、inode i_block 内嵌 data。
- **f2fs**：Linux kernel `Documentation/filesystems/f2fs/`；segment / checkpoint / NAT / SIT。
- **erofs**：Linux kernel `Documentation/filesystems/erofs.rst`；
  - `include/erofs_fs.h`（inode datalayout 枚举：0=FLAT_PLAIN, 1=COMPRESSED_FULL, 2=FLAT_INLINE, 3=COMPRESSED_COMPACT, 4=CHUNK_BASED）
  - CHUNK_BASED 要点：`i_u.chunk_info.format` 低 5 位是 chunkbits **增量**（chunkbits = blkszbits + 值），bit5=INDEXES；有 INDEXES 时每 chunk 8B（`startblk_hi/advise:u16, device_id:u16, blkaddr:u32`），无 INDEXES 时为紧凑 4B blkaddr 数组；数组紧跟在 inode 元数据（inode_isize + xattr_isize）之后，blkaddr=0 表示稀疏洞。
  - fragment：superblock `packed_nid` @0x60 指向 packed inode。整文件 fragment 的 `z_erofs_map_header` 最高位为 1、低 63 位为 packed 内偏移；仅尾部 pcluster 打包时 `h_advise` bit5 置位，偏移取 header 低 32 位（`h_fragmentoff`）。尾部 extent 的判定是「覆盖到文件末尾的那个 HEAD」，与 lcn 是否越过 totalidx 无关。
  - PLAIN head 分两种物理布局：SHIFTED（无 INTERLACED，物理从 `pblk*blksize` 起）与 INTERLACED（advise bit4，物理从 `pblk*blksize + clusterofs` 起）。搞错会得到整段错位或全零。
  - compact index 的 `fragmentoff` 定位在 map header；packed inode 本身常为 COMPRESSED_COMPACT + interlaced pcluster，需先能正确解压它才能取 fragment 数据。
  - `lib/zmap.c`（`z_erofs_load_compact_lcluster` / `z_erofs_map_blocks_fo` / `get_compacted_la_distance`）——本工具 compact index 解码的权威参照
  - `lib/data.c` tailpacking 分支——FLAT_INLINE 两段拼接的语义来源
  - 参考实现：erofs-utils（`mkfs.erofs` / `fsck.erofs` / `dump.erofs`）

### 3.2 压缩

- **DEFLATE**：RFC 1951；**gzip**：RFC 1952。
- **LZ4**：block / legacy / frame 三种容器。
  - block：token 高 4 位 literals 长度、低 4 位 match 长度-4，均以 0xFF 续长；offset 小端 u16。
  - legacy：magic `0x184C2102` + 连续 `[u32 csize][block]`，`csize=0` 结束；块上限 4 MiB。
  - frame：magic `0x184D2204`，FLG（version 01 / B.Indep / B.Checksum / C.Size / C.Checksum / DictID）、BD（bit4..6 块大小：4=64KiB…7=4MiB）、HC=`xxh32(FLG..DictID)>>8`；块长最高位 1 表示未压缩存储。
  - 写侧约束：最后一个 match 不得进入输入末尾 12 字节，末 5 字节必须为 literals（否则标准解码器判非法）。
- **XXH32**：LZ4 frame 头校验必需；与 XXH64 同族不同常量（P1 0x9E3779B1 等）。
- **bzip2**：BWT + MTF + Huffman；`blockRandomised` 为可选项（本工具拒绝）。
- **LZMA / xz**：xz 格式 `.xz`，LZMA2 filter（本工具仅支持 LZMA2，BCJ 等过滤器拒绝）。
  - 写侧实现要点（踩过的坑）：range encoder 的 `low = (u32)low << 8` 必须按 32 位截断，写成 u64 左移会使整个位流错位；footer CRC32 覆盖 Backward Size(4) + Stream Flags(2) 共 6 字节，不是仅 4 字节；LZMA2 后续 chunk 用 reset mode 2（0xC0，不重置字典），首个 chunk 才用 mode 3（0xE0），因为字典重置后 prev 字节被规范为 0；chunk 边界 literal context 需传上一 chunk 末字节。
  - LZMA2 chunk 的 packed_size 字段是 u16（≤65536），压缩后超限或压不动时回退未压缩块（ctrl 0x01/0x02）。
- **ZSTD**：RFC 8878。编码要点：literals 的 `Compressed_Size` **包含** Huffman Tree Description
  （`Total_Streams_Size = Compressed_Size - tree_size`）；4-stream 的 jump table 紧跟 tree 之后；
  Huffman 码按 weight 升序（码长降序）分配且进位后右移；位流反向读、码内 MSB-first。
  - Frame：magic `0xFD2FB528`、Frame_Header_Descriptor、FCS flag（2 字节字段需 `+256`）、Window_Descriptor、字典 ID、Content_Checksum。
  - Block 类型：RAW / RLE / COMPRESSED。
  - COMPRESSED：反向 bit reader、FSE normalized distribution + decoding table、Huffman tree description、Literals Section、Sequences Section、repeat offsets。
  - 规范 Appendix A 的默认 LL/OF/ML 分布（ML 为 46 正数 + 7 个 -1，共 53 项——曾抄错为 48+5）。
  - offset code 0：`Offset_Value = (1 << offsetCode) + readBits(offsetCode)` → ofc=0 时值为 1。
  - repeat offset idx：`off_val - (ll_len != 0 ? 1 : 0)`（fzstd 逻辑）。
  - Content_Checksum = XXH64(data) 低 32 位 little-endian。
  - 关键架构点：match offset 可跨 block 引用历史窗口，解码必须追加到整个 frame 的 history，不能每 block 独立 Vec。

### 3.3 镜像 / 归档 / 协议

- **Android sparse**：`system/core/libsparse/sparse_format.h`；magic `0xED26FF3A`，chunk 0xCAC1 RAW / 0xCAC2 FILL / 0xCAC3 DON'T_CARE / 0xCAC4 CRC32。
- **GPT**：UEFI Spec；protective MBR + GPT header + 128 项 partition entry。
- **super / lp_metadata**：Android dynamic partitions，`lp_metadata` 结构 + `super` 头部。
- **bootimg**：AOSP `system/core/mkbootimg/`；头 magic `ANDROID!`，版本 0/1/v2/v3/v4。
- **OTA payload**：AOSP `update_engine`，`CrAU` header + protobuf `DeltaArchiveManifest`（`ota_update_metadata.proto` / `delta_archive.proto`）；`InstallOperation` type：REPLACE=0 / REPLACE_BZ=1 / MOVE=2 / BSDIFF=3 / SOURCE_COPY=4 / SOURCE_BSDIFF=5 / REPLACE_XZ=8 / REPLACE_ZSTD=14（社区扩展）。blob 从 `blobs` 区按 offset/length 取。
  - **BSDIFF40**：头 `BSDIFF40` + 3×i64 大端（ctrl_size / diff_size / new_size），随后 ctrl / diff / extra 三块均 bzip2 压缩。
  - ctrl 块每三元组 24 字节（3 × offtin）：`(diff_len, extra_len, seek_adj)`；offtin 为**固定 8 字节、buf[0] 最低位**，符号位在 `buf[7]&0x80`（`y = buf[7]&0x7F; y = y*256 + buf[6] … + buf[0]`）。
  - 应用：`out += old[pos..pos+diff_len] + diff`，再追加 `extra_len` 字节，`pos += diff_len + seek_adj`。
  - AOSP 语义：BSDIFF 源为当前目标缓冲区（分区内），SOURCE_BSDIFF 源为旧分区 `src_extents`。
- **ZIP**：PKWARE APPNOTE；Central Directory 定位 EOCD；OTA zip 内 `payload.bin` + `payload_metadata.bin`。
- **cpio**：newc 格式 magic `070701`，CRC 变体 `070702`；boot ramdisk 内常见。
- **RSA/X.509**：PKCS#1 v1.5（RFC 8017），SPKI DER 解析；OTA metadata signature 验签。

---

## 4. 验证方法论

1. **不靠自圆其说**：每个解码器都用外部权威工具的真实向量验证（见 README §3 oracle 表）。
2. **明确拒绝 > 静默错误**：不支持的格式明确报错，绝不产出看似成功实则错误的数据。已修的 4 个 erofs 问题（FLAT_INLINE 大文件、COMPRESSED_FULL 静默越界、多 pcluster 只解首段、zstd 跨 block 越界）全是**静默数据错误**，比明确报错更危险。
3. **dump.erofs -e 作 extent oracle**：解析多 pcluster 时，先 dump 出每个 extent 的 logical/physical 边界作为 gold，逐段比对。
4. **0 deadcode + 零告警**：每次改动 `cargo clippy --all-targets -- -D warnings` 零告警、`cargo check --target x86_64-pc-windows-msvc` 通过。
5. **一步一提交**：小改动及时 commit；提交信息写明改了什么、为什么、验证结果。
6. **真机固件优先**：理论闭环后用官方固件大镜像做端到端验证；付费墙/需登录的渠道不作为依赖。

---

## 5. 待办 / 未覆盖

- erofs 高级布局：extent index(EXTENTS)。CHUNK_BASED(layout4) 与 fragment/packed inode 已支持。
- payload 增量 op 剩余：BROTLI_BSDIFF / PUFFDIFF / ZUCCHINI / LZ4DIFF_*（BSDIFF / SOURCE_BSDIFF 已实现）。
- f2fs 压缩文件读取（Android 13+ `FS_COMPR_FL`，本机无此类样本）。
- 压缩写侧仅 lz4（block/legacy/frame）、gzip 与 xz（LZMA2）；bzip2 / zstd 仍只有解压。
- 边缘项：bzip2 randomized、xz 非 LZMA2 过滤器、ZIP 多磁盘/其他压缩法、sparse minor>1。
- 上述均为现实 OTA 工具链不产生的格式，且缺可靠 oracle，设计上明确拒绝。
