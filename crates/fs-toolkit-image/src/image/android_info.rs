//! Pure parser for AOSP `android-info.txt` requirement directives.
//!
//! Supported directives:
//! - `require <key>=<value>[|<value>...]`
//! - `reject  <key>=<value>[|<value>...]`
//! - `require-for-product:<product> <key>=<value>[...]`
//! - `partition-exists=<name>` (as the key of `require` / `reject`)
//!
//! `board` is normalized to `product`. Candidate values are separated by `|`; a trailing
//! `*` acts as a prefix wildcard. Device variable lookup (`fastboot getvar`) and
//! user-facing warning/error text generation are left to the caller.

use fs_toolkit_base::error::{Error, ErrorKind, Result};

/// Kind of a parsed requirement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequirementKind {
    /// Match a device variable value against candidate patterns.
    Match { key: String, values: Vec<String> },
    /// The device must expose a partition with this name.
    PartitionExists { partition: String },
}

/// One structured requirement from `android-info.txt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requirement {
    /// `Some(product)` for `require-for-product:<product>` lines, `None` otherwise.
    pub product: Option<String>,
    /// `true` for `reject` lines (the match predicate is inverted).
    pub reject: bool,
    pub kind: RequirementKind,
}

impl Requirement {
    /// Variable / requirement key (`"partition-exists"` for partition checks).
    pub fn key(&self) -> &str {
        match &self.kind {
            RequirementKind::Match { key, .. } => key,
            RequirementKind::PartitionExists { .. } => "partition-exists",
        }
    }

    /// Whether this requirement applies to the given device product.
    pub fn applies_to_product(&self, product: &str) -> bool {
        self.product.as_deref().is_none_or(|p| p == product)
    }

    /// Evaluate a [`RequirementKind::Match`] requirement against the device's value.
    ///
    /// Returns `Some(true)` when the condition is satisfied (including the `reject`
    /// inversion), or `None` for [`RequirementKind::PartitionExists`] which is checked
    /// through partition existence rather than a variable value.
    pub fn matches_value(&self, current: &str) -> Option<bool> {
        match &self.kind {
            RequirementKind::Match { values, .. } => {
                let hit = values.iter().any(|p| value_matches(p, current));
                Some(if self.reject { !hit } else { hit })
            }
            RequirementKind::PartitionExists { .. } => None,
        }
    }
}

/// Candidate matching: exact equality or trailing `*` prefix wildcard.
pub fn value_matches(pattern: &str, value: &str) -> bool {
    if pattern == value {
        return true;
    }
    match pattern.strip_suffix('*') {
        Some(prefix) => value.starts_with(prefix),
        None => false,
    }
}

/// Map the historical `board` key to `product`; all other keys pass through.
pub fn normalize_key(key: &str) -> &str {
    if key == "board" { "product" } else { key }
}

/// Why a line could not be parsed as a requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueKind {
    /// `require` / `reject` / `require-for-product:` without a predicate.
    MissingPredicate,
    /// Predicate has no `=`.
    MissingEquals,
    /// Key before `=` is empty.
    EmptyKey,
    /// A candidate value (or the whole value list) is empty.
    EmptyValue,
    /// `require-for-product:` has no product or no predicate after it.
    MissingProduct,
    /// `partition-exists` must name exactly one non-empty partition.
    InvalidPartition,
}

/// A malformed requirement line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseIssue {
    /// 1-based line number.
    pub line: usize,
    /// Trimmed source line.
    pub text: String,
    pub kind: IssueKind,
}

/// Result of parsing an `android-info.txt` text: accepted requirements plus diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AndroidInfo {
    pub requirements: Vec<Requirement>,
    pub issues: Vec<ParseIssue>,
}

impl AndroidInfo {
    pub fn is_clean(&self) -> bool {
        self.issues.is_empty()
    }
}

fn parse_spec(
    spec: &str,
    product: Option<String>,
    reject: bool,
) -> std::result::Result<Requirement, IssueKind> {
    let Some((key, raw_values)) = spec.split_once('=') else {
        return Err(IssueKind::MissingEquals);
    };
    let key = key.trim();
    if key.is_empty() {
        return Err(IssueKind::EmptyKey);
    }
    let key = normalize_key(key);
    let mut values = Vec::new();
    for part in raw_values.split('|') {
        let v = part.trim();
        if v.is_empty() {
            return Err(IssueKind::EmptyValue);
        }
        values.push(v.to_string());
    }
    let kind = if key == "partition-exists" {
        if values.len() != 1 {
            return Err(IssueKind::InvalidPartition);
        }
        let partition = values.remove(0);
        if partition.chars().any(char::is_whitespace) {
            return Err(IssueKind::InvalidPartition);
        }
        RequirementKind::PartitionExists { partition }
    } else {
        RequirementKind::Match {
            key: key.to_string(),
            values,
        }
    };
    Ok(Requirement {
        product,
        reject,
        kind,
    })
}

/// Parse `android-info.txt` text leniently, collecting all malformed requirement lines.
pub fn parse(text: &str) -> AndroidInfo {
    let mut info = AndroidInfo::default();
    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let mut push_issue = |kind: IssueKind| {
            info.issues.push(ParseIssue {
                line: line_no,
                text: line.to_string(),
                kind,
            });
        };
        if let Some(rest) = line.strip_prefix("require-for-product:") {
            let rest = rest.trim();
            if rest.is_empty() {
                push_issue(IssueKind::MissingProduct);
                continue;
            }
            let split = rest
                .char_indices()
                .find(|(_, c)| c.is_whitespace())
                .map(|(i, _)| i);
            let Some(pos) = split else {
                push_issue(IssueKind::MissingPredicate);
                continue;
            };
            let product = rest[..pos].trim();
            let spec = rest[pos..].trim();
            if product.is_empty() {
                push_issue(IssueKind::MissingProduct);
                continue;
            }
            if spec.is_empty() {
                push_issue(IssueKind::MissingPredicate);
                continue;
            }
            match parse_spec(spec, Some(product.to_string()), false) {
                Ok(req) => info.requirements.push(req),
                Err(kind) => push_issue(kind),
            }
            continue;
        }
        let (directive, reject) = if line == "require" || line == "reject" {
            push_issue(IssueKind::MissingPredicate);
            continue;
        } else if let Some(rest) = line
            .strip_prefix("require")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            (rest.trim(), false)
        } else if let Some(rest) = line
            .strip_prefix("reject")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            (rest.trim(), true)
        } else {
            // Non-requirement lines (e.g. `product: x`) are ignored.
            continue;
        };
        if directive.is_empty() {
            push_issue(IssueKind::MissingPredicate);
            continue;
        }
        match parse_spec(directive, None, reject) {
            Ok(req) => info.requirements.push(req),
            Err(kind) => push_issue(kind),
        }
    }
    info
}

/// Strict parse: returns all requirements or an error describing the first malformed line.
pub fn parse_strict(text: &str) -> Result<Vec<Requirement>> {
    let info = parse(text);
    if let Some(issue) = info.issues.first() {
        return Err(Error::kind(
            format!(
                "android-info.txt line {}: {:?} ({})",
                issue.line, issue.kind, issue.text
            ),
            ErrorKind::Invalid,
        ));
    }
    Ok(info.requirements)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
# comment line is ignored
product: demo
require board=demo|demo_pro*
require partition-exists=system
reject product=legacy*
require-for-product:demo version-baseband=1.0|2.0
require version-bootloader=*
";

    #[test]
    fn parses_all_directives_and_normalizes_board() {
        let info = parse(SAMPLE);
        assert!(info.is_clean(), "{:?}", info.issues);
        assert_eq!(info.requirements.len(), 5);

        let r = &info.requirements[0];
        assert_eq!(r.product, None);
        assert!(!r.reject);
        assert_eq!(r.key(), "product");
        assert_eq!(
            r.kind,
            RequirementKind::Match {
                key: "product".into(),
                values: vec!["demo".into(), "demo_pro*".into()]
            }
        );
        assert_eq!(r.matches_value("demo"), Some(true));
        assert_eq!(r.matches_value("demo_pro_x"), Some(true));
        assert_eq!(r.matches_value("demo_pro"), Some(true));
        assert_eq!(r.matches_value("other"), Some(false));
        assert!(r.applies_to_product("anything"));

        let pe = &info.requirements[1];
        assert_eq!(pe.key(), "partition-exists");
        assert_eq!(
            pe.kind,
            RequirementKind::PartitionExists {
                partition: "system".into()
            }
        );
        assert_eq!(pe.matches_value("yes"), None);

        let rej = &info.requirements[2];
        assert!(rej.reject);
        assert_eq!(rej.matches_value("legacy1"), Some(false));
        assert_eq!(rej.matches_value("demo"), Some(true));

        let fp = &info.requirements[3];
        assert_eq!(fp.product.as_deref(), Some("demo"));
        assert!(fp.applies_to_product("demo"));
        assert!(!fp.applies_to_product("other"));
        assert_eq!(fp.matches_value("2.0"), Some(true));
        assert_eq!(fp.matches_value("3.0"), Some(false));

        let star = &info.requirements[4];
        assert_eq!(star.matches_value("anything"), Some(true));
    }

    #[test]
    fn wildcard_only_trailing() {
        assert!(value_matches("demo*", "demo"));
        assert!(value_matches("demo*", "demo_x"));
        assert!(!value_matches("demo*", "dem"));
        assert!(!value_matches("de*o", "demo"));
        assert!(value_matches("*", ""));
        assert!(value_matches("*", "abc"));
        assert!(value_matches("abc", "abc"));
        assert!(!value_matches("abc", "abcd"));
    }

    #[test]
    fn reports_malformed_lines_with_positions() {
        let text = "require\n\
                    require key_without_eq\n\
                    require =value\n\
                    require key=\n\
                    require key=a||b\n\
                    reject key=a|\n\
                    require-for-product:\n\
                    require-for-product:demo\n\
                    require-for-product:demo key=b\n\
                    require partition-exists=a|b\n\
                    require partition-exists=\n\
                    require partition-exists=has space\n\
                    require ok=1\n";
        let info = parse(text);
        let kinds: Vec<(usize, IssueKind)> = info.issues.iter().map(|i| (i.line, i.kind)).collect();
        assert_eq!(
            kinds,
            vec![
                (1, IssueKind::MissingPredicate),
                (2, IssueKind::MissingEquals),
                (3, IssueKind::EmptyKey),
                (4, IssueKind::EmptyValue),
                (5, IssueKind::EmptyValue),
                (6, IssueKind::EmptyValue),
                (7, IssueKind::MissingProduct),
                (8, IssueKind::MissingPredicate),
                (10, IssueKind::InvalidPartition),
                (11, IssueKind::EmptyValue),
                (12, IssueKind::InvalidPartition),
            ]
        );
        // The valid require-for-product line (9) and last line still parse.
        assert_eq!(info.requirements.len(), 2);
        assert_eq!(info.requirements[0].product.as_deref(), Some("demo"));
        assert_eq!(info.requirements[1].key(), "ok");

        let err = parse_strict(text).unwrap_err();
        assert_eq!(err.error_kind(), ErrorKind::Invalid);
        assert!(err.message().contains("line 1"));
    }

    #[test]
    fn strict_accepts_clean_text_and_rejects_truncated_requirement() {
        let reqs = parse_strict("require board=x\nrequire-for-product:p godzilla=1|2\n").unwrap();
        assert_eq!(reqs.len(), 2);
        assert!(parse_strict("require key").is_err());
        assert!(parse_strict("require-for-product:").is_err());
        // empty input is valid (no requirements)
        assert!(parse_strict("  \n\n# only comment\n").unwrap().is_empty());
    }
}
