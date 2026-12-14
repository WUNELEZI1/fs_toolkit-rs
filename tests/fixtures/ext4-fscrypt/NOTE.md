# ext4 × fscrypt test fixtures

Generated with a real toolchain on Ubuntu 24.04 (not hand-assembled fake images):

| File | Generation | Purpose |
|---|---|---|
| `ext4-128inode.img.gz` | `mke2fs 1.47.0 -b 1024 -I 128 -N 32` + `debugfs ea_set` | 128-byte inode -> policy uses an **external xattr block** |
| `ext4-256inode.img.gz` | `mke2fs 1.47.0 -b 1024 -I 256 -N 32` + `debugfs ea_set` | 256-byte inode -> policy uses the **inline ibody** |
| `ext4-extents.img.gz` | as above, plus a hand-built depth=1 extent tree | mixed fragmentation + hole + unwritten |

Two **precise byte rewrites** (to emulate the real fscrypt layout):

1. Directory entry name `cipher` -> `\xff\xfeab` (**illegal UTF-8**, the form of an fscrypt CTS ciphertext name);
2. xattr entry `e_name_index` 0 -> **9**, `e_name` `"9"` -> **`"c"`**
   (the real attribute name and name index of an fscrypt policy).

`debugfs ea_set` writes the binary policy value:

- `plain.txt` = **v1** context (28 bytes): version=1 / contents=1 / filenames=1 / flags=0
  / key_id=0x11..0x20 / nonce=0x31..0x38
- `cipher` = **v2** context (40 bytes): version=2 / contents=1 / filenames=1 / flags=0x08
  (`IV_INO_LBLK_64`) / key_id=0x41..0x50 / nonce=0x61..0x70

Each image is 1 MB, gzip-compressed before storage (the in-house gzip decoder restores it);
the three fixtures total about 4.8 KB.

In `ext4-extents.img.gz`, inode 12 is replaced with a hand-built extent tree
(depth=1 index node -> 4 leaf blocks):

| lblk | Mapping |
|---|---|
| 0..1 | physical block A (contents `A`) |
| 2..3 | **hole** (no extent) |
| 4..5 | **unwritten** extent (reads as zero) |
| 6..7 | physical block C (contents `C`) |
| 8 | mapped to A again (fragmentation) |
