//! Unified extended attribute handling: normalization and mapping of security labels (security.selinux).

use std::collections::BTreeMap;

/// SELinux xattr name.
pub const SELINUX: &str = "security.selinux";
pub const CAPABILITY: &str = "security.capability";

/// Strip the trailing NUL from an xattr value (SELinux labels often end with `\0`).
pub fn trim_nul(v: &[u8]) -> &[u8] {
    v.strip_suffix(&[0]).unwrap_or(v)
}

/// Get the SELinux label (as a string).
pub fn selinux_str(xattrs: &BTreeMap<String, Vec<u8>>) -> Option<&str> {
    let raw = xattrs.get(SELINUX).map(|v| trim_nul(v))?;
    std::str::from_utf8(raw).ok()
}

/// Construct a normalized SELinux xattr value (guaranteeing a single trailing NUL).
pub fn make_selinux(label: &str) -> Vec<u8> {
    let mut v = label.as_bytes().to_vec();
    if !v.ends_with(&[0]) {
        v.push(0);
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selinux_roundtrip() {
        let mut m = BTreeMap::new();
        m.insert(
            SELINUX.to_string(),
            make_selinux("u:object_r:system_file:s0"),
        );
        assert_eq!(selinux_str(&m), Some("u:object_r:system_file:s0"));
    }
}
