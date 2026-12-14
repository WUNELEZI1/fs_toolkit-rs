# erofs layout4 / fragment fixture provenance

Generated with erofs-utils 1.7.1 (`/usr/bin/mkfs.erofs`) on Ubuntu 24.04; the
oracle is the same version of `dump.erofs -e` and `fsck.erofs`:

| File | Generation command | Purpose |
|---|---|---|
| frag-chunk.img | `mkfs.erofs --chunksize=4096 frag-chunk.img src` | CHUNK_BASED (layout4), 4-byte blkaddr array |
| frag-big.img | `mkfs.erofs -z lz4 -C65536 frag-big.img src` | compact index + big pcluster |
| allfrag.img | `mkfs.erofs -z lz4 -Eall-fragments allfrag.img src` | packed inode (interlaced) must report an error |

`expected_*` files are the original source files, compared byte-for-byte.
