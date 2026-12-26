//! Zero-dependency Flattened Device Tree (DTB / DTB-overlay) reader.
//!
//! Parses the FDT header, memory reservation block, structure block and strings
//! block. Used by Android boot / vendor_boot images and dtbo partitions.

use fs_toolkit_base::{Error, Result};

const FDT_MAGIC: u32 = 0xD00D_FEED;

/// A device tree property.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtProperty {
    pub name: String,
    pub value: Vec<u8>,
}

/// A device tree node (flattened representation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtNode {
    pub name: String,
    pub properties: Vec<DtProperty>,
    pub children: Vec<DtNode>,
}

/// Parsed DTB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceTree {
    pub version: u32,
    pub last_comp_version: u32,
    pub boot_cpuid_phys: u32,
    pub reserve_entries: Vec<(u64, u64)>,
    pub root: DtNode,
}

fn be32(d: &[u8], off: usize) -> Result<u32> {
    let b = d
        .get(off..off + 4)
        .ok_or_else(|| Error::msg("DTB truncated u32"))?;
    Ok(u32::from_be_bytes(b.try_into().unwrap()))
}

fn be64(d: &[u8], off: usize) -> Result<u64> {
    let b = d
        .get(off..off + 8)
        .ok_or_else(|| Error::msg("DTB truncated u64"))?;
    Ok(u64::from_be_bytes(b.try_into().unwrap()))
}

fn cstr_block(d: &[u8], off: usize) -> Result<String> {
    let slice = d
        .get(off..)
        .ok_or_else(|| Error::msg("DTB strings offset out of bounds"))?;
    let end = slice
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| Error::msg("DTB unterminated string"))?;
    String::from_utf8(slice[..end].to_vec()).map_err(|_| Error::msg("DTB string not UTF-8"))
}

/// Parse a complete DTB blob.
pub fn parse(data: &[u8]) -> Result<DeviceTree> {
    if be32(data, 0)? != FDT_MAGIC {
        return Err(Error::kind(
            "bad DTB magic",
            fs_toolkit_base::ErrorKind::BadMagic,
        ));
    }
    let totalsize = be32(data, 4)? as usize;
    if totalsize > data.len() || totalsize < 40 {
        return Err(Error::msg("DTB size invalid or truncated"));
    }
    let data = &data[..totalsize];
    let off_dt_struct = be32(data, 8)? as usize;
    let off_dt_strings = be32(data, 12)? as usize;
    let off_mem_rsvmap = be32(data, 16)? as usize;
    let version = be32(data, 20)?;
    let last_comp_version = be32(data, 24)?;
    let boot_cpuid_phys = be32(data, 28)?;
    let size_dt_strings = be32(data, 32)? as usize;
    let size_dt_struct = be32(data, 36)? as usize;

    if off_dt_struct + size_dt_struct > totalsize || off_dt_strings + size_dt_strings > totalsize {
        return Err(Error::msg("DTB block range out of bounds"));
    }
    let strings = &data[off_dt_strings..off_dt_strings + size_dt_strings];
    let struct_block = &data[off_dt_struct..off_dt_struct + size_dt_struct];

    // Memory reservation block: (address, size) pairs terminated by (0, 0).
    let mut reserve_entries = Vec::new();
    let mut p = off_mem_rsvmap;
    loop {
        let addr = be64(data, p)?;
        let size = be64(data, p + 8)?;
        p += 16;
        if addr == 0 && size == 0 {
            break;
        }
        reserve_entries.push((addr, size));
    }

    let mut cur = 0usize;
    let root = parse_node(struct_block, &mut cur, strings, String::new())?;
    Ok(DeviceTree {
        version,
        last_comp_version,
        boot_cpuid_phys,
        reserve_entries,
        root,
    })
}

const FDT_BEGIN_NODE: u32 = 0x0000_0001;
const FDT_END_NODE: u32 = 0x0000_0002;
const FDT_PROP: u32 = 0x0000_0003;
const FDT_NOP: u32 = 0x0000_0004;
const FDT_END: u32 = 0x0000_0009;

fn parse_node(sb: &[u8], cur: &mut usize, strings: &[u8], name: String) -> Result<DtNode> {
    let tok = be32(sb, *cur)?;
    *cur += 4;
    if tok != FDT_BEGIN_NODE {
        return Err(Error::msg("DTB expected FDT_BEGIN_NODE"));
    }
    let name_end = sb[*cur..]
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| Error::msg("DTB node name unterminated"))?;
    let node_name = if name.is_empty() {
        String::from_utf8_lossy(&sb[*cur..*cur + name_end]).into_owned()
    } else {
        name
    };
    *cur += (name_end + 4) & !3; // NUL + align to 4

    let mut properties = Vec::new();
    let mut children = Vec::new();
    loop {
        let tok = be32(sb, *cur)?;
        *cur += 4;
        match tok {
            FDT_NOP => continue,
            FDT_PROP => {
                let len = be32(sb, *cur)? as usize;
                let nameoff = be32(sb, *cur + 4)? as usize;
                *cur += 8;
                let val = sb
                    .get(*cur..*cur + len)
                    .ok_or_else(|| Error::msg("DTB property value truncated"))?
                    .to_vec();
                *cur += (len + 3) & !3;
                properties.push(DtProperty {
                    name: cstr_block(strings, nameoff)?,
                    value: val,
                });
            }
            FDT_BEGIN_NODE => {
                *cur -= 4; // let parse_node consume the token
                children.push(parse_node(sb, cur, strings, String::new())?);
            }
            FDT_END_NODE => break,
            FDT_END => return Err(Error::msg("DTB unexpected FDT_END inside node")),
            _ => return Err(Error::msg(format!("DTB unknown token {tok:#x}"))),
        }
    }
    Ok(DtNode {
        name: node_name,
        properties,
        children,
    })
}

// ---------------------------------------------------------------------------
// Node / property editing helpers
// ---------------------------------------------------------------------------

impl DtNode {
    pub fn prop(&self, name: &str) -> Option<&[u8]> {
        self.properties
            .iter()
            .find(|p| p.name == name)
            .map(|p| p.value.as_slice())
    }

    /// Interpret a property as a NUL-terminated UTF-8 string (or raw UTF-8 when no NUL).
    pub fn prop_str(&self, name: &str) -> Option<&str> {
        let raw = self.prop(name)?;
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        std::str::from_utf8(&raw[..end]).ok()
    }

    pub fn set_prop(&mut self, name: &str, value: Vec<u8>) {
        if let Some(p) = self.properties.iter_mut().find(|p| p.name == name) {
            p.value = value;
        } else {
            self.properties.push(DtProperty {
                name: name.to_string(),
                value,
            });
        }
    }

    pub fn set_prop_str(&mut self, name: &str, value: &str) {
        let mut v = value.as_bytes().to_vec();
        v.push(0);
        self.set_prop(name, v);
    }

    pub fn remove_prop(&mut self, name: &str) -> bool {
        let before = self.properties.len();
        self.properties.retain(|p| p.name != name);
        before != self.properties.len()
    }

    pub fn child(&self, name: &str) -> Option<&DtNode> {
        self.children.iter().find(|c| c.name == name)
    }

    pub fn child_mut(&mut self, name: &str) -> Option<&mut DtNode> {
        self.children.iter_mut().find(|c| c.name == name)
    }

    pub fn add_child(&mut self, node: DtNode) {
        self.children.push(node);
    }

    /// Replace or append a child with the same name.
    pub fn upsert_child(&mut self, node: DtNode) {
        if let Some(existing) = self.children.iter_mut().find(|c| c.name == node.name) {
            *existing = node;
        } else {
            self.children.push(node);
        }
    }

    fn merge_from(&mut self, other: &DtNode) {
        for p in &other.properties {
            self.set_prop(&p.name, p.value.clone());
        }
        for c in &other.children {
            if let Some(existing) = self.children.iter_mut().find(|x| x.name == c.name) {
                existing.merge_from(c);
            } else {
                self.children.push(c.clone());
            }
        }
    }
}

/// A DTB overlay fragment (`fragment@N` with `target-path`/`target` and `__overlay__`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayFragment<'a> {
    pub name: &'a str,
    pub target_path: Option<&'a str>,
    pub target_phandle: Option<u32>,
    pub overlay: &'a DtNode,
}

impl DeviceTree {
    /// Look up a node by absolute path (`/`, `/chosen`, `/cpus/cpu@0`).
    pub fn node(&self, path: &str) -> Option<&DtNode> {
        let parts: Vec<&str> = path
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        let mut cur = &self.root;
        for part in parts {
            cur = cur.children.iter().find(|c| c.name == part)?;
        }
        Some(cur)
    }

    /// Mutable variant of [`DeviceTree::node`].
    pub fn node_mut(&mut self, path: &str) -> Option<&mut DtNode> {
        let parts: Vec<&str> = path
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        let mut cur = &mut self.root;
        for part in parts {
            cur = cur.children.iter_mut().find(|c| c.name == part)?;
        }
        Some(cur)
    }

    /// Ensure a node at `path` exists, creating missing intermediate nodes.
    pub fn ensure_node(&mut self, path: &str) -> Result<&mut DtNode> {
        let parts: Vec<&str> = path
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        let mut cur = &mut self.root;
        for part in parts {
            if part.contains('\0') {
                return Err(Error::msg("DTB node name contains NUL"));
            }
            let idx = match cur.children.iter().position(|c| c.name == part) {
                Some(i) => i,
                None => {
                    cur.children.push(DtNode {
                        name: part.to_string(),
                        properties: Vec::new(),
                        children: Vec::new(),
                    });
                    cur.children.len() - 1
                }
            };
            cur = &mut cur.children[idx];
        }
        Ok(cur)
    }

    /// Return `/chosen/bootargs` as a string slice when present.
    pub fn bootargs(&self) -> Option<&str> {
        self.root.child("chosen")?.prop_str("bootargs")
    }

    /// Set `/chosen/bootargs`, creating `/chosen` when needed.
    pub fn set_bootargs(&mut self, args: &str) -> Result<()> {
        if args.contains('\0') {
            return Err(Error::msg("bootargs must not contain NUL"));
        }
        let chosen = self.ensure_node("/chosen")?;
        chosen.set_prop_str("bootargs", args);
        Ok(())
    }

    /// Append a whitespace-separated token to bootargs unless already present.
    /// Returns `true` when bootargs changed.
    pub fn append_bootargs_token(&mut self, token: &str) -> Result<bool> {
        if token.is_empty() || token.split_whitespace().count() != 1 {
            return Err(Error::msg("bootargs token must be a single non-empty word"));
        }
        let current = self.bootargs().unwrap_or("").to_string();
        if current.split_whitespace().any(|t| t == token) {
            return Ok(false);
        }
        let next = if current.trim().is_empty() {
            token.to_string()
        } else {
            format!("{} {}", current.trim_end(), token)
        };
        self.set_bootargs(&next)?;
        Ok(true)
    }

    /// Remove every occurrence of `token` from bootargs. Returns `true` when changed.
    pub fn remove_bootargs_token(&mut self, token: &str) -> Result<bool> {
        if token.is_empty() {
            return Err(Error::msg("bootargs token must not be empty"));
        }
        let Some(current) = self.bootargs().map(str::to_string) else {
            return Ok(false);
        };
        let kept: Vec<&str> = current.split_whitespace().filter(|t| *t != token).collect();
        if kept.len() == current.split_whitespace().count() {
            return Ok(false);
        }
        self.set_bootargs(&kept.join(" "))?;
        Ok(true)
    }

    pub fn has_skip_initramfs(&self) -> bool {
        self.bootargs()
            .is_some_and(|b| b.split_whitespace().any(|t| t == "skip_initramfs"))
    }

    /// Remove `skip_initramfs` from `/chosen/bootargs` (Magisk-style DTB patch).
    /// Returns `true` when the property changed.
    pub fn strip_skip_initramfs(&mut self) -> Result<bool> {
        self.remove_bootargs_token("skip_initramfs")
    }

    /// Add or remove the `skip_initramfs` bootargs token.
    pub fn set_skip_initramfs(&mut self, enable: bool) -> Result<bool> {
        if enable {
            self.append_bootargs_token("skip_initramfs")
        } else {
            self.strip_skip_initramfs()
        }
    }

    /// Enumerate overlay fragments (`root/fragment@N` with `__overlay__`).
    pub fn fragments(&self) -> Vec<OverlayFragment<'_>> {
        let mut out = Vec::new();
        for child in &self.root.children {
            let Some(ov) = child.child("__overlay__") else {
                continue;
            };
            let target_path = child.prop_str("target-path");
            let target_phandle = child.prop("target").and_then(|v| {
                if v.len() >= 4 {
                    Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
                } else {
                    None
                }
            });
            if target_path.is_some() || target_phandle.is_some() {
                out.push(OverlayFragment {
                    name: &child.name,
                    target_path,
                    target_phandle,
                    overlay: ov,
                });
            }
        }
        out
    }

    fn find_phandle_path(&self, node: &DtNode, prefix: &str, phandle: u32) -> Option<String> {
        let get_ph = |n: &DtNode, name: &str| -> Option<u32> {
            n.prop(name)
                .and_then(|v| (v.len() == 4).then(|| u32::from_be_bytes([v[0], v[1], v[2], v[3]])))
        };
        if get_ph(node, "phandle") == Some(phandle)
            || get_ph(node, "linux,phandle") == Some(phandle)
        {
            return Some(if prefix.is_empty() {
                "/".to_string()
            } else {
                prefix.to_string()
            });
        }
        for c in &node.children {
            let child_path = format!("{prefix}/{name}", name = c.name);
            if let Some(p) = self.find_phandle_path(c, &child_path, phandle) {
                return Some(p);
            }
        }
        None
    }

    /// Apply a DTB overlay tree into this base tree (resolving `target-path` and phandle
    /// `target` references). Returns the number of fragments applied.
    pub fn apply_overlay(&mut self, overlay: &DeviceTree) -> Result<usize> {
        let fragments: Vec<(Option<String>, Option<u32>, DtNode)> = overlay
            .fragments()
            .into_iter()
            .map(|f| {
                (
                    f.target_path.map(str::to_string),
                    f.target_phandle,
                    f.overlay.clone(),
                )
            })
            .collect();
        if fragments.is_empty() {
            return Err(Error::msg("overlay contains no resolvable fragments"));
        }
        let mut applied = 0usize;
        for (target_path, target_phandle, ov) in fragments {
            let resolved = if let Some(p) = target_path.as_deref() {
                let p = if p.is_empty() {
                    "/".to_string()
                } else {
                    p.to_string()
                };
                if self.node(&p).is_some() {
                    Some(p)
                } else {
                    None
                }
            } else if let Some(ph) = target_phandle {
                let root = &self.root;
                self.find_phandle_path(root, "", ph)
            } else {
                None
            };
            let path = resolved.ok_or_else(|| {
                Error::msg(format!(
                    "overlay fragment target not found (path={target_path:?}, phandle={target_phandle:?})"
                ))
            })?;
            let target = self
                .node_mut(&path)
                .ok_or_else(|| Error::msg("overlay target path vanished"))?;
            target.merge_from(&ov);
            applied += 1;
        }
        Ok(applied)
    }

    /// Serialize the tree into a valid FDT (version 17) blob.
    pub fn serialize(&self) -> Result<Vec<u8>> {
        let mut strings: Vec<u8> = Vec::new();
        let mut string_offsets: std::collections::HashMap<String, u32> =
            std::collections::HashMap::new();
        let mut structs: Vec<u8> = Vec::new();

        fn intern(
            name: &str,
            strings: &mut Vec<u8>,
            offsets: &mut std::collections::HashMap<String, u32>,
        ) -> Result<u32> {
            if name.contains('\0') {
                return Err(Error::msg("DTB property name contains NUL"));
            }
            if let Some(&off) = offsets.get(name) {
                return Ok(off);
            }
            let off = strings.len() as u32;
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
            offsets.insert(name.to_string(), off);
            Ok(off)
        }

        fn write_node(
            node: &DtNode,
            level_root: bool,
            strings: &mut Vec<u8>,
            offsets: &mut std::collections::HashMap<String, u32>,
            structs: &mut Vec<u8>,
        ) -> Result<()> {
            structs.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
            let name = if level_root { "" } else { node.name.as_str() };
            if name.contains('\0') {
                return Err(Error::msg("DTB node name contains NUL"));
            }
            structs.extend_from_slice(name.as_bytes());
            structs.push(0);
            while !structs.len().is_multiple_of(4) {
                structs.push(0);
            }
            for p in &node.properties {
                structs.extend_from_slice(&FDT_PROP.to_be_bytes());
                structs.extend_from_slice(&(p.value.len() as u32).to_be_bytes());
                let noff = intern(&p.name, strings, offsets)?;
                structs.extend_from_slice(&noff.to_be_bytes());
                structs.extend_from_slice(&p.value);
                while !structs.len().is_multiple_of(4) {
                    structs.push(0);
                }
            }
            for c in &node.children {
                write_node(c, false, strings, offsets, structs)?;
            }
            structs.extend_from_slice(&FDT_END_NODE.to_be_bytes());
            Ok(())
        }

        write_node(
            &self.root,
            true,
            &mut strings,
            &mut string_offsets,
            &mut structs,
        )?;
        structs.extend_from_slice(&FDT_END.to_be_bytes());

        let mut rsv = Vec::with_capacity((self.reserve_entries.len() + 1) * 16);
        for (addr, size) in &self.reserve_entries {
            rsv.extend_from_slice(&addr.to_be_bytes());
            rsv.extend_from_slice(&size.to_be_bytes());
        }
        rsv.extend_from_slice(&[0u8; 16]);

        let header_size = 40usize;
        let off_mem_rsvmap = header_size;
        let off_dt_struct = off_mem_rsvmap + rsv.len();
        let off_dt_strings = off_dt_struct + structs.len();
        let totalsize = off_dt_strings + strings.len();
        if totalsize > u32::MAX as usize {
            return Err(Error::msg("DTB too large"));
        }
        let version = if self.version >= 17 { self.version } else { 17 };
        let last_comp = self.last_comp_version.min(16);
        let mut out = Vec::with_capacity(totalsize);
        out.extend_from_slice(&FDT_MAGIC.to_be_bytes());
        out.extend_from_slice(&(totalsize as u32).to_be_bytes());
        out.extend_from_slice(&(off_dt_struct as u32).to_be_bytes());
        out.extend_from_slice(&(off_dt_strings as u32).to_be_bytes());
        out.extend_from_slice(&(off_mem_rsvmap as u32).to_be_bytes());
        out.extend_from_slice(&version.to_be_bytes());
        out.extend_from_slice(&last_comp.to_be_bytes());
        out.extend_from_slice(&self.boot_cpuid_phys.to_be_bytes());
        out.extend_from_slice(&(strings.len() as u32).to_be_bytes());
        out.extend_from_slice(&(structs.len() as u32).to_be_bytes());
        out.extend_from_slice(&rsv);
        out.extend_from_slice(&structs);
        out.extend_from_slice(&strings);
        Ok(out)
    }
}

/// Build a minimal valid DTB (useful for tests and tooling).
pub fn build_minimal(model: &str, compat: &str) -> Vec<u8> {
    // Strings block holds property NAMES only; values live in the structure block.
    let mut strings = Vec::new();
    let model_name_off = strings.len();
    strings.extend_from_slice(b"model\0");
    let compat_name_off = strings.len();
    strings.extend_from_slice(b"compatible\0");

    let mut sb = Vec::new();
    let push_u32 = |v: u32, out: &mut Vec<u8>| out.extend_from_slice(&v.to_be_bytes());
    push_u32(FDT_BEGIN_NODE, &mut sb);
    sb.extend_from_slice(&[0u8; 4]); // root name ""
    push_u32(FDT_PROP, &mut sb);
    push_u32(model.len() as u32 + 1, &mut sb);
    push_u32(model_name_off as u32, &mut sb);
    sb.extend_from_slice(model.as_bytes());
    sb.push(0);
    while sb.len() % 4 != 0 {
        sb.push(0);
    }
    push_u32(FDT_PROP, &mut sb);
    push_u32(compat.len() as u32 + 1, &mut sb);
    push_u32(compat_name_off as u32, &mut sb);
    sb.extend_from_slice(compat.as_bytes());
    sb.push(0);
    while sb.len() % 4 != 0 {
        sb.push(0);
    }
    push_u32(FDT_END_NODE, &mut sb);
    push_u32(FDT_END, &mut sb);

    let off_mem_rsvmap = 40usize;
    let off_dt_struct = off_mem_rsvmap + 16; // (0,0) terminator
    let off_dt_strings = off_dt_struct + sb.len();
    let totalsize = off_dt_strings + strings.len();
    let mut out = Vec::with_capacity(totalsize);
    push_u32(FDT_MAGIC, &mut out);
    push_u32(totalsize as u32, &mut out);
    push_u32(off_dt_struct as u32, &mut out);
    push_u32(off_dt_strings as u32, &mut out);
    push_u32(off_mem_rsvmap as u32, &mut out);
    push_u32(17, &mut out); // version
    push_u32(16, &mut out); // last_comp_version
    push_u32(0, &mut out); // boot_cpuid_phys
    push_u32(strings.len() as u32, &mut out);
    push_u32(sb.len() as u32, &mut out);
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&sb);
    out.extend_from_slice(&strings);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_minimal_dtb() {
        let dtb = build_minimal("Test Board", "vendor,test");
        let tree = parse(&dtb).unwrap();
        assert_eq!(tree.version, 17);
        assert_eq!(tree.root.name, "");
        assert_eq!(tree.root.properties.len(), 2);
        assert_eq!(tree.root.properties[0].name, "model");
        assert_eq!(tree.root.properties[0].value, b"Test Board\0");
        assert_eq!(tree.root.properties[1].name, "compatible");
        assert_eq!(tree.root.properties[1].value, b"vendor,test\0");
    }

    #[test]
    fn bad_magic_rejected() {
        assert!(parse(&[0u8; 64]).is_err());
    }

    #[test]
    fn serialize_roundtrip_and_edit_helpers() {
        let dtb = build_minimal("Test Board", "vendor,test");
        let tree = parse(&dtb).unwrap();
        let out = tree.serialize().unwrap();
        let tree2 = parse(&out).unwrap();
        assert_eq!(tree, tree2, "roundtrip tree mismatch");

        let mut t = tree2;
        assert_eq!(t.bootargs(), None);
        t.set_bootargs("androidboot.hardware=qcom skip_initramfs")
            .unwrap();
        assert_eq!(
            t.bootargs(),
            Some("androidboot.hardware=qcom skip_initramfs")
        );
        assert!(t.has_skip_initramfs());
        assert!(t.strip_skip_initramfs().unwrap());
        assert!(!t.has_skip_initramfs());
        assert_eq!(t.bootargs(), Some("androidboot.hardware=qcom"));
        assert!(!t.strip_skip_initramfs().unwrap());
        assert!(
            !t.append_bootargs_token("androidboot.hardware=qcom")
                .unwrap()
        );
        assert!(t.append_bootargs_token("androidboot.tcp=5555").unwrap());
        assert_eq!(
            t.bootargs(),
            Some("androidboot.hardware=qcom androidboot.tcp=5555")
        );
        assert!(t.remove_bootargs_token("androidboot.tcp=5555").unwrap());
        assert_eq!(t.bootargs(), Some("androidboot.hardware=qcom"));
        // node creation/modification
        let node = t.ensure_node("/soc/uart@1").unwrap();
        node.set_prop("status", b"okay\0".to_vec());
        node.set_prop_str("label", "serial");
        assert_eq!(
            t.node("/soc/uart@1").unwrap().prop_str("label"),
            Some("serial")
        );
        assert!(t.node_mut("/missing").is_none());
        let out2 = t.serialize().unwrap();
        let t2 = parse(&out2).unwrap();
        assert_eq!(t2.bootargs(), Some("androidboot.hardware=qcom"));
        assert_eq!(
            t2.node("/soc/uart@1").unwrap().prop_str("status"),
            Some("okay")
        );
    }

    #[test]
    fn overlay_fragments_read_and_apply() {
        let mut base = parse(&build_minimal("Base", "vendor,base")).unwrap();
        {
            let soc = base.ensure_node("/soc").unwrap();
            soc.set_prop("phandle", 1u32.to_be_bytes().to_vec());
            let uart = base.ensure_node("/soc/uart@0").unwrap();
            uart.set_prop("status", b"disabled\0".to_vec());
            let chosen = base.ensure_node("/chosen").unwrap();
            chosen.set_prop_str("bootargs", "androidboot.hardware=base");
        }
        let mut ov = parse(&build_minimal("Overlay", "vendor,overlay")).unwrap();
        {
            let frag0 = ov.ensure_node("/fragment@0").unwrap();
            frag0.set_prop_str("target-path", "/chosen");
            let ov0 = ov.ensure_node("/fragment@0/__overlay__").unwrap();
            ov0.set_prop_str("bootargs", "androidboot.hardware=base skip_initramfs");
            let frag1 = ov.ensure_node("/fragment@1").unwrap();
            frag1.set_prop("target", 1u32.to_be_bytes().to_vec());
            let ov1 = ov.ensure_node("/fragment@1/__overlay__").unwrap();
            let u = ov1; // __overlay__ itself carries properties/children merged into target
            u.add_child(DtNode {
                name: "extra".into(),
                properties: vec![DtProperty {
                    name: "v".into(),
                    value: b"2\0".to_vec(),
                }],
                children: vec![],
            });
            let uart_ov = ov.ensure_node("/fragment@1/__overlay__/uart@0").unwrap();
            uart_ov.set_prop("status", b"okay\0".to_vec());
        }
        let frags = ov.fragments();
        assert_eq!(frags.len(), 2);
        assert_eq!(frags[0].target_path, Some("/chosen"));
        assert_eq!(frags[1].target_phandle, Some(1));
        let applied = base.apply_overlay(&ov).unwrap();
        assert_eq!(applied, 2);
        assert_eq!(
            base.bootargs(),
            Some("androidboot.hardware=base skip_initramfs")
        );
        assert!(base.strip_skip_initramfs().unwrap());
        assert_eq!(
            base.node("/soc/uart@0").unwrap().prop_str("status"),
            Some("okay")
        );
        assert_eq!(base.node("/soc/extra").unwrap().prop_str("v"), Some("2"));
        // roundtrip after merge
        let blob = base.serialize().unwrap();
        let reparsed = parse(&blob).unwrap();
        assert_eq!(base, reparsed);
        // unresolved target errors
        let mut bad_ov = parse(&build_minimal("Bad", "x")).unwrap();
        let f = bad_ov.ensure_node("/fragment@0").unwrap();
        f.set_prop_str("target-path", "/does-not-exist");
        bad_ov
            .ensure_node("/fragment@0/__overlay__")
            .unwrap()
            .set_prop_str("a", "b");
        assert!(base.apply_overlay(&bad_ov).is_err());
    }
}
