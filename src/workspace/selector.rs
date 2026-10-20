//! Deterministic source inclusion and exclusion patterns.
//!
//! Patterns operate on captured UTF-8 names only. No filesystem traversal,
//! normalization, shell expansion, or repository ignore files are involved.
use crate::domain::{
    artifact::ArtifactManifest,
    identity::{IdentityError, RelativePath},
    records::PathSelector,
};
use std::collections::BTreeSet;

pub fn matches(pattern: &str, path: &str) -> bool {
    let p: Vec<_> = pattern.split('/').collect();
    let s: Vec<_> = path.split('/').collect();
    let mut row = vec![false; s.len() + 1];
    row[0] = true;
    for part in p {
        let mut next = vec![false; s.len() + 1];
        if part == "**" {
            next[0] = row[0];
            for j in 1..=s.len() {
                next[j] = row[j] || next[j - 1];
            }
        } else {
            for j in 1..=s.len() {
                next[j] = row[j - 1] && segment(part, s[j - 1]);
            }
        }
        row = next;
    }
    row[s.len()]
}
fn segment(pattern: &str, text: &str) -> bool {
    let text: Vec<_> = text.chars().collect();
    let mut row = vec![false; text.len() + 1];
    row[0] = true;
    for c in pattern.chars() {
        let mut next = vec![false; text.len() + 1];
        if c == '*' {
            next[0] = row[0];
            for j in 1..=text.len() {
                next[j] = row[j] || next[j - 1];
            }
        } else {
            for j in 1..=text.len() {
                next[j] = row[j - 1] && (c == '?' || c == text[j - 1]);
            }
        }
        row = next;
    }
    row[text.len()]
}
pub fn select(
    selector: &PathSelector,
    manifest: &ArtifactManifest,
) -> Result<BTreeSet<RelativePath>, IdentityError> {
    selector.validate()?;
    let mut selected = BTreeSet::new();
    for entry in manifest.entries() {
        let path = entry.path().as_str();
        if path.split('/').any(|s| s == ".git") {
            continue;
        }
        let included =
            selector.include.is_empty() || selector.include.iter().any(|p| matches(p, path));
        let mut prefix = String::new();
        let mut excluded = false;
        for part in path.split('/') {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            if selector.exclude.iter().any(|p| matches(p, &prefix)) {
                excluded = true;
                break;
            }
        }
        if included && !excluded {
            selected.insert(entry.path().clone());
        }
    }
    if selected.is_empty() {
        return Err(IdentityError::InvalidDocument(
            "source selector produces an empty scope",
        ));
    }
    let mut parents = vec![];
    for path in &selected {
        let mut prefix = String::new();
        let parts: Vec<_> = path.as_str().split('/').collect();
        for part in &parts[..parts.len() - 1] {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            parents.push(prefix.parse::<RelativePath>()?);
        }
    }
    selected.extend(parents);
    Ok(selected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::artifact::Entry;
    #[test]
    fn glob_segments_and_unicode_are_exact() {
        for (p, s, want) in [
            ("src/**", "src", true),
            ("src/**", "src/a/b.rs", true),
            ("src/*.rs", "src/a/b.rs", false),
            ("?.rs", "é.rs", true),
            ("?.rs", "e\u{301}.rs", false),
            ("a*", "a", true),
            ("a/**/b", "a/b", true),
            ("a/**/b", "a/x/b", true),
            ("*.rs", "A.RS", false),
        ] {
            assert_eq!(matches(p, s), want, "{p} {s}");
        }
    }
    #[test]
    fn invalid_pattern_language_does_not_reach_matching() {
        for p in [
            "", "/a", "C:/a", "a//b", "../x", "a/./b", "a\\b", "!a", "a[bc]", "{a,b}", "a**b",
            "a\0b",
        ] {
            assert!(PathSelector::validate_pattern(p).is_err(), "{p:?}");
        }
    }
    #[test]
    fn exclusions_win_and_git_is_excluded_at_every_depth() {
        let m = ArtifactManifest::new(vec![
            Entry::Directory {
                path: "src".parse().unwrap(),
            },
            Entry::from_bytes("src/a.rs".parse().unwrap(), b"a", false),
            Entry::Directory {
                path: ".git".parse().unwrap(),
            },
            Entry::from_bytes(".git/config".parse().unwrap(), b"secret", false),
        ])
        .unwrap();
        let selected = select(
            &PathSelector {
                include: vec![],
                exclude: vec![],
            },
            &m,
        )
        .unwrap();
        assert_eq!(selected.len(), 2);
        let selected = select(
            &PathSelector {
                include: vec!["**".into()],
                exclude: vec!["src".into()],
            },
            &m,
        );
        assert!(selected.is_err());
    }
    #[test]
    fn exact_file_selection_keeps_required_parents() {
        let m = ArtifactManifest::new(vec![
            Entry::Directory {
                path: "src".parse().unwrap(),
            },
            Entry::from_bytes("src/a.rs".parse().unwrap(), b"a", false),
            Entry::from_bytes("src/b.rs".parse().unwrap(), b"b", false),
        ])
        .unwrap();
        let selected = select(
            &PathSelector {
                include: vec!["src/a.rs".into()],
                exclude: vec![],
            },
            &m,
        )
        .unwrap();
        assert_eq!(
            selected
                .into_iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>(),
            vec!["src", "src/a.rs"]
        );
    }
}
