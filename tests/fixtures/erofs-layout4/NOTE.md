# erofs layout4 / fragment 样本来源

由 WSL Ubuntu 24.04 的 erofs-utils 1.7.1 (`/usr/bin/mkfs.erofs`) 生成，oracle 为同版本
`dump.erofs -e` 与 `fsck.erofs`：

| 文件 | 生成命令 | 用途 |
|---|---|---|
| frag-chunk.img | `mkfs.erofs --chunksize=4096 frag-chunk.img src` | CHUNK_BASED(layout4)，4 字节 blkaddr 数组 |
| frag-big.img | `mkfs.erofs -z lz4 -C65536 frag-big.img src` | compact index + big pcluster |
| allfrag.img | `mkfs.erofs -z lz4 -Eall-fragments allfrag.img src` | packed inode（interlaced）必须报错 |

`expected_*` 为源文件原文，逐字节比对。
