# ext4 × fscrypt 测试样本

由 WSL Ubuntu 24.04 的真实工具链生成（不是手工拼的假镜像）：

| 文件 | 生成方式 | 用途 |
|---|---|---|
| `ext4-128inode.img.gz` | `mke2fs 1.47.0 -b 1024 -I 128 -N 32` + `debugfs ea_set` | 128 字节 inode → policy 走**外部 xattr block** |
| `ext4-256inode.img.gz` | `mke2fs 1.47.0 -b 1024 -I 256 -N 32` + `debugfs ea_set` | 256 字节 inode → policy 走 **inline ibody** |
| `ext4-extents.img.gz` | 同上，再自造 depth=1 extent 树 | 碎片化 + hole + unwritten 混合 |

两处**精确字节改写**（模拟 fscrypt 真实形态）：

1. 目录项名字 `cipher` → `\xff\xfeab`（**非法 UTF-8**，即 fscrypt CTS 密文名的形态）；
2. xattr entry 的 `e_name_index` 0 → **9**，`e_name` `"9"` → **`"c"`**
   （fscrypt policy 的真实属性名与 name index）。

`debugfs ea_set` 写的是 policy 二进制值：

- `plain.txt` = **v1** context（28 字节）：version=1 / contents=1 / filenames=1 / flags=0
  / key_id=0x11..0x20 / nonce=0x31..0x38
- `cipher` = **v2** context（40 字节）：version=2 / contents=1 / filenames=1 / flags=0x08
  (`IV_INO_LBLK_64`) / key_id=0x41..0x50 / nonce=0x61..0x70

镜像本体 1MB，入库前 gzip 压缩（自研 gzip 解压即可还原），三个样本合计约 4.8KB。

`ext4-extents.img.gz` 的 inode 12 被换成自造的 extent 树（depth=1 索引节点 → 子块 4 个叶子）：

| lblk | 映射 |
|---|---|
| 0..1 | 物理块 A（内容 `A`） |
| 2..3 | **空洞**（无 extent） |
| 4..5 | **unwritten** extent（读作零） |
| 6..7 | 物理块 C（内容 `C`） |
| 8 | 再次映射到 A（碎片） |
