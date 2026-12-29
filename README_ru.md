# FsToolkit-rs

![FsToolkit-rs](assets/logo.svg)

[![CI](https://github.com/WUNELEZI1/fs_toolkit-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/WUNELEZI1/fs_toolkit-rs/actions/workflows/ci.yml)

Инструментальная цепочка для чтения, записи и стирания файловых систем и образов Android — без сторонних зависимостей, всё реализовано с нуля.

[English](README.md) · [简体中文](README_zh.md) · Русский

- **Роль**: библиотечный crate (`fs-toolkit`) для использования другими Rust-проектами; публичный API — это продукт. CLI `fstool` служит только для регрессионных проверок, не для установки и распространения.
- **Платформа**: Windows x86_64 (nightly / edition 2024 / Rust 1.87+); регрессионные тесты также запускаются на host-системе.
- **Зависимости**: `[dependencies]` пуст — сжатие, криптография, архивы и файловые системы реализованы вручную.
- **Лицензия**: Apache-2.0, см. [LICENSE](LICENSE).

## 1. Возможности

### Workspace

| crate | Назначение |
|---|---|
| `fs-toolkit-base` | ошибки, IO, traits, CRC-32 (+`from_crc`/`current`), константное время, `SecretBuf` |
| `fs-toolkit-crypto` | SHA-256/512, HMAC, HKDF-SHA256/512, PBKDF2, SipHash-2-4, AES (+GCM/XTS/CTS-CS3), RSA, X25519, OS CSPRNG, полный стек fscrypt (policy/KDF/unwrap/IV/metadata/fstab/layout) |
| `fs-toolkit-archive` | LZ4 (включая потоковый), DEFLATE/gzip/zlib (включая потоковый inflate), bzip2, xz, zstd, cpio (редактор), tar, zip (потоковое чтение + безопасная распаковка) |
| `fs-toolkit-image` | `probe`, sparse, GPT (+scatter), super/LP (+`LpImage`/unpack/pack), bootimg, vendor_boot, AVB/vbmeta, payload, DTB/FDT, Zucchini, LZ4DIFF, MTK (`proinfo`/`seccfg`/`lk`/`preloader`/`da`) |
| `fs-toolkit-fs` | ext4 (+потоковый `format_empty`, `create_minimal_ext4`), f2fs, erofs, FAT12/16/32, разбор layout userdata |
| `fs-toolkit` | агрегирующий фасад: `api`, `collection`, `session`, `prelude` |

### 1.1 API высокого уровня (`src/api.rs`, рекомендуемая точка входа)

```
FsImage::detect(io)                        определить тип образа (ext4 / f2fs / erofs / sparse)
FsImage::walk(io)                          обход дерева узлов
FsImage::read(io, path)                    чтение файла
FsImage::commit(io, overlay, total_size, out)   применить Overlay и пересобрать образ
Overlay::put / delete(remove) / mkdir / attr   добавить / заменить / удалить / изменить атрибуты
```

Перезапись работает по схеме **read-modify-rebuild**: все узлы читаются, применяется Overlay, затем образ собирается заново; неизменённые узлы сохраняются побайтово. Sparse-образы — это контейнеры, их нужно сначала развернуть. `commit` доступен для ext4, f2fs и erofs.

Для работы на уровне байтов с устойчивыми кодами ошибок и списком возможностей см. [`FsCollection`](src/collection.rs).

### 1.2 Файловые системы (`src/fs/`)

| ФС | Чтение | Запись / форматирование | Стирание | Особенности |
|---|---|---|---|---|
| ext4 | ✅ | ✅ `build` / `format` (+`format_empty` / `format_empty_to` / `create_minimal_ext4`) | — | inode / extent / xattr, TSV-манифест, большие образы 64BIT (>16 TiB), публичные API superblock/inode/extent/dir, 37-блочный `e2fsck 1.47`-чистый префикс, защита от повреждённых входов |
| f2fs | ✅ | ✅ `create_minimal_f2fs` | ✅ `F2fsEraser` | сегменты / control point, 923 прямых блока + косвенные узлы |
| erofs | ✅ | ✅ `commit` | — | legacy full index, COMPRESSED_COMPACT, big pcluster, FLAT_INLINE, CHUNK_BASED (layout4), fragment / packed inode, deflate / lz4 / zstd, xattr |

READ-часть erofs реализует компактный индекс в стиле ядерного `zmap.c`, big pcluster и историю между блоками для zstd. Поддержаны `CHUNK_BASED` (оба варианта — массив blkaddr по 4 байта и индекс по 8 байт) и `fragment` (упаковка всего файла или только хвостового pcluster, включая interlaced packed inode).

### 1.3 Форматы образов (`src/image/`)

| Модуль | Возможности |
|---|---|
| `sparse` | парсинг / развёртывание Android sparse (`expand_to(writer)` потоково с проверкой CRC), chunk 0xCAC1 RAW / 0xCAC2 FILL / 0xCAC3 DON'T_CARE / CRC32 |
| `gpt` | парсинг таблицы GPT, перечень разделов / GUID; `parse_at(data, base_offset)` (произвольное смещение, все поля заголовка), отчёт `verify` (protective MBR, **stored/calculated** CRC32 заголовков/таблиц, границы разделов); `recompute_crc(data)` (пересчёт CRC заголовка/таблицы GPT на месте); генерация `scatter` (`ScatterFile`/`ScatterLayout` → MTK SP Flash Tool YAML)
| `superimg` | полный разбор `SuperMetadata` (geometry, header, разделы, экстенты с target type/source, группы, блочные устройства), запись, `LpTranslator` (`identity`/`logical_to_abs`/`translate_range`/`map_range` с ZERO), адаптер `LpImage<R>: RandomRead`, `unpack_partition` / `pack_partition` / `pack_partitions` (выход за границы → `ErrorKind::Length`), `resolve_slot_name` (GPT/LP A/B) |
| `bootimg` | boot / recovery v0–v4 и init_boot v4; `encode_os_version`/`encode_os_patch_level`/`compose_boot_os_version`; явный `pack_from_parts(&BootHeader, BootParts, PackOptions)` (сжатие, сохранение/сброс v4 signature, политика header_size/id/reserved, лимит размера, обрезка хвостового padding); `ramdisk_cpio_bytes` для сжатого и несжатого CPIO; распаковка / упаковка; пересжатие gzip / lz4-frame / lz4-legacy / xz / zstd / raw |
| `vboot` | vendor_boot v3/v4; распаковка / упаковка; для v4 `VendorRamdiskFragment` (декомпрессия → правка CPIO → пересжатие в исходный формат), `build_vendor_ramdisk_and_table`, `pack_from_parts`; `BootConfig` key/value; v3 явно отклоняется |
| `avb` / `vbmeta` | заголовок `AVB0` (256 Б, все поля публичны) + строгие границы auth/aux и поддиапазонов; дескрипторы; `AVBf` footer 64 Б; `patch_flags`; `disable_verification(image, flags)`, `set_disable_flags`, `trim_footer`, `strip_hash_descriptors(image)`, `synthetic_vbmeta(flags, names)`; ключ AVB RSA; проверка/переподпись SHA-256/512 RSA PKCS#1 v1.5 |
| `probe` | предварительная классификация заголовка `probe(bytes) -> ImageProbe`: sparse / boot / gpt / ext4 / erofs / f2fs / raw; используется `FsCollection::detect_checked` |
| `android_info` | чистый парсер `android-info.txt`: `require` / `reject` / `require-for-product:`, `board` -> `product`, `partition-exists`, варианты через `|`, хвостовой `*`; структурированные `Requirement` + диагностика с номером строки |
| `mtk` | MediaTek: `proinfo` (таблица magic + отдельный эвристический `scan`), `seccfg` (заголовок/скоринг plaintext V3 + хелперы пересборки `SecCfgV3Header::new`/`with_payload` + callback `SejDecryptor`, `SecCfgPlain::encode`, разбор/сборка/подпись V4), `lk` (цепочка заголовков `0x58881688`/`0x58891689`, cert2, универсальный патчер `LkRule`), `preloader` (`MTK_BLOADER_INFO_vNN`, board/project/build_time/имя, SHA-256), `da` (AllInOne / `MTK_DA_v6` / старый заголовок + таблица region) |
| `dtb` / `fdt` | разбор и сериализация DTB (FDT v17, FDT_NOP); чтение/правка узлов и свойств; `/chosen` bootargs и токены; снятие/установка `skip_initramfs`; чтение overlay-фрагментов и `apply_overlay` (target-path / phandle) |
| `payload` | парсинг OTA `payload.bin` + извлечение разделов (REPLACE, ZERO/DISCARD, MOVE, SOURCE_COPY, BSDIFF / SOURCE_BSDIFF, PUFFDIFF и др.); потоковый `extract_to(writer)` и `extract_incremental_to(writer)` |
| `sha256` | собственная SHA-256 (FIPS 180-4), `digest` + потоковый `Sha256` |
| `sha512` | собственная SHA-512 (FIPS 180-4), `digest` + потоковый `Sha512` |

### 1.4 Сжатие / архивы / криптография (всё вручную)

| Модуль | Реализация |
|---|---|
| `lz4` | block / legacy / frame — декодирование и кодирование (frame: блоки 64 КиБ + XXH32) |
| `lz4_stream` | потоковые `FrameEncoder` / `FrameDecoder` (64 КиБ блоки, linked-block, проверка XXH32 заголовка/блоков/контента, content size, лимит вывода `with_max_output`); совместим с liblz4 |
| `gcm` / `xts` / `cts` | собственный AES-256-GCM (GHASH, GCTR, constant-time tag); AES-256-XTS in-place/секторные хелперы; AES-256-CBC-CTS (CBC-CS3) + `cts_decrypt_filename` / `cts_encrypt_filename` с padding, векторы OpenSSL |
| `xts_io` / `sej` | AES-256-XTS адаптер `RandomRead` с выравниванием по секторам и расшифровкой (`XtsBlockReader`, `from_callback`, ключ затирается при drop) для dm-default-key; SEJ software AES-256-CBC (`sej_sec_cfg_sw_encrypt`/`decrypt`), V2/V3 hardware-режимы (`sej_hw_*`, `sej_hw_v3_*`) и `xor_g_hacc_cfg_1` |
| `fscrypt` / `fscrypt_io` / `metadata` / `fstab` / `layout` | HKDF-SHA512 KDF (context 1..7), GCM `unwrap_key_blob` + `wrapping_key_from_blob` (0x0d), per-file/per-mode ключи, `select_master_key`, IV/`decrypt_content_block`/`decrypt_filename` (IV_INO_LBLK_64/32 через SipHash; DIRECT_KEY/Adiantum/HCTR2 → `Unsupported`), триаж metadata key dir, `parse_fstab` → `Triage`, `inspect_userdata` |
| `deflate` | inflate + gzip; потоковый `InflateReader` (вход по частям, окно 32 КиБ); fixed Huffman + LZ77 (gzip-запись) |
| `bzip2` | полный декодер (BWT + MTF + Huffman) и кодер (RLE1 + BWT + MTF + RLE2 + Huffman), двусторонняя проверка с Python `bz2` |
| `xz` | декодирование + кодирование (LZMA2 range encoder / LZ77 hash chain / полный контейнер) |
| `xxhash` | XXH64 + XXH32 + потоковый `Xxh32`; Content_Checksum для zstd, контрольные суммы LZ4 frame |
| `crc32c` | CRC32C |
| `rng` / `x25519` | только OS CSPRNG (`BCryptGenRandom` / `getrandom(2)` / `/dev/urandom`, fail-closed, `fill`/`bytes`); RFC 7748 X25519 (`clamp_scalar`, `public_key`, `x25519`, `diffie_hellman` отклоняет нулевой общий ключ, `SecretKey` затирается при drop) |
| `cpio` | newc 070701 / 070702 (CRC); сохраняющая пересборка (inode и дедупликация данных жёстких ссылок); `CpioEditor` (`add_file`/`replace_file`/`replace_entry`/`remove`/`mkdir`/`add_symlink`, нормализация путей с отказом для absolute/`..`/дубликатов/конфликтов, идемпотентные `append_text_once`/`replace_text`) |
| `zip` | парсинг Central Directory, извлечение `payload.bin` из OTA zip; потоковые `open_entry_reader` / `copy_entry_to` (Stored/Deflate — настоящий поток, проверка размера/CRC); `safe_extract` (защита от traversal, дубликатов, symlink-побега, CRC и лимитов размера) |
| `rsa` | проверка подписи PKCS#1 v1.5 SHA-256, парсинг X.509 SPKI / сертификатов DER, модульная экспоненция |
| `siphash` | SipHash-2-4 (`SipHasher24`, `hash_inode`) для fscrypt `IV_INO_LBLK_32`, совместим с `siphasher` |

### 1.5 Операции OTA payload (`src/image/payload.rs`)

| Оп | Поддержка | Примечание |
|---|---|---|
| REPLACE (0) | ✅ | полная замена |
| REPLACE_BZ (1) | ✅ | bzip2 |
| REPLACE_XZ (8) | ✅ | xz / LZMA2 |
| REPLACE_ZSTD (14) | ✅ | zstd |
| ZERO / DISCARD | ✅ | |
| MOVE (2) / SOURCE_COPY (4) | ✅ | нужен `--old`; MOVE внутри раздела, SOURCE_COPY между разделами |
| BSDIFF (5) / SOURCE_BSDIFF (6) | ✅ | BSDIFF40, три блока ctrl/diff/extra |
| PUFFDIFF | ✅ | структура BSDIFF40 + raw DEFLATE |
| BROTLI_BSDIFF (10) | ✅ | BSDF2, потоки bzip2/brotli/без сжатия |
| ZUCCHINI (11) | ✅ | brotli + Ensemble Patch; поддерживаются все 9 типов элементов (`NoOp`, `EA32`/`EA64`, `Ex86`/`Ex64`, `Px86`/`Px64`, `DEX `, `ZTF `) |
| LZ4DIFF_* (12/13) | ✅* | LZ4-блоки + BSDIFF/PUFFDIFF; блоки с sha256/postfix отклоняются |

## 2. CLI `fstool`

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
fstool vbmeta info|disable <vbmeta.img> [-o out] [--flags N]
fstool super unpack <super.img> <name> [-o out] | super pack <super.img> <name> <part.img> [-o out]
fstool seccfg info <seccfg.img> | lk info <lk.img> | proinfo info <img>
fstool preloader info <preloader.bin> | da info <da.bin> [hw_code]
```

## 3. Сборка и проверка

```bash
rustup toolchain install nightly
rustup target add x86_64-pc-windows-msvc
cargo test --target x86_64-unknown-linux-gnu
cargo clippy --target x86_64-unknown-linux-gnu --all-targets -- -D warnings
cargo check --target x86_64-pc-windows-msvc
```

Скрипты проверки: `./scripts/check.sh` (Unix), `python scripts/check.py` (кроссплатформенно: `--only` / `--skip` / `--report` / `--cli-smoke`), `.\scripts\check.ps1` (Windows PowerShell). Артефакты релиза проверяются через `.\scripts\verify-release.ps1 -Path .\artifacts -CheckContents`.

Декодеры проверяются внешними авторитетными инструментами, а не на самосогласованных фикстурах: Python `zlib` / `bz2` / `lzma` / `zstandard` / `xxhash`, `openssl` + `cryptography`, GNU cpio, `erofs-utils`, payload по AOSP proto и Python `zipfile`. См. `tests/*_external.rs` и `tests/fixtures/`.

### fscrypt: RAW-имена и адресация по inode

В зашифрованном каталоге fscrypt имена файлов — произвольные бинарные данные, их нельзя передать как `String`-путь. Этот crate лишь передаёт вызывающей стороне RAW-байты; вся криптография (CTS / XTS / HKDF) относится к верхнему слою.

| API | Назначение |
|---|---|
| `Entry::raw_name()` | RAW-байты `d_name` (`name` — только для отображения) |
| `FsReader::raw_name(ino)` | обратный поиск имени по inode (с кэшем) |
| `FsReader::xattr_by_inode(ino, name)` | xattr по inode |
| `FsReader::read_by_inode(ino)` | содержимое файла по inode |
| `FsReader::fscrypt_context_by_inode(ino)` | полный policy context v1 (28 Б) / v2 (40 Б) |
| `FsReader::fs_uuid()` | `s_uuid` по смещению 0x68 суперблока, нужен для `IV_INO_LBLK_64/32` |
| `FsReader::read_inode_data_units(ino)` | `(lblk, bytes, is_zero)` по `ee_block`; дыры и unwritten-экстенты заполняются нулями |

Xattr политики fscrypt называется `c` и имеет индекс **9**.

## 4. Известные ограничения (явный отказ, а не тихая порча)

- Блоки LZ4DIFF с sha256_hash / postfix_bspatch (требуется точный вывод liblz4 HC)
- erofs SHIFTED / INTERLACED, многодульные chunk-карты
- bzip2 randomized, многотомные ZIP / Deflate64, sparse minor > 1, кодирование Brotli
- ZIP методы кроме Stored/Deflate декодируются по одному элементу в памяти (ограничены размером из CD / `max_size`); `safe_extract` отклоняет symlink по умолчанию, при разрешении цель не должна выходить за корень распаковки
- `payload::extract_to` только для полных payload (инкрементальные операции отклоняются; используйте `extract_incremental` / `extract_incremental_to` с исходным образом)
- `vendor_boot` v3 не имеет таблицы фрагментов/bootconfig: API фрагментов возвращает явную ошибку
- CPIO разбирает один архив на буфер (склеенные архивы не объединяются)
- `format_empty` / `format_empty_to` выдают только 37-блочный префикс (остальная часть раздела остаётся нулевой); `Ext4Writer` требует цель >= 515 блоков (2 109 440 байт)
- `fscrypt` предоставляет только примитивы и офлайн-оркестрацию; мастер-ключи поставляет вызывающая сторона (KeyMint/TEE/PIN); v1, DIRECT_KEY, Adiantum, HCTR2 → `ErrorKind::Unsupported`
- MTK `seccfg` V3 требует `SejDecryptor` от вызывающей стороны (SEJ/HACC — аппаратный backend); layout `0x850` только для чтения; подпись V4 — через callback
- MTK `lk` содержит только универсальный патчер `LkRule` (таблица правил и политика cert2 остаются у вызывающего); таблица отпечатков preloader остаётся у вызывающей стороны; `da` разбирает только заголовок/regions (без USB-протокола)

Принцип: **явная ошибка лучше тихого получения неверных данных**.

## 5. Дополнительно

- `RESEARCH.md` — ссылки на спецификации и методику проверки.
- `examples/verify_real_boot.rs` / `verify_real_ota.rs` — примеры проверки реальных образов.
- `CONTRIBUTING.md` — руководство для вкладчиков.
- `CHANGELOG.md` — история изменений.
