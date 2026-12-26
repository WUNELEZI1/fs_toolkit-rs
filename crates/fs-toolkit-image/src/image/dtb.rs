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
}
