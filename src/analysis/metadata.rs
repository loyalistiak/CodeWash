//! Strict JSON discovery at registered file paths and object-key pointers.
//!
//! Duplicate keys and malformed JSON suppress eligibility. Exact scalar-value
//! spans are observations; removing a field still requires a format-aware whole
//! replacement and validation. Arrays and unknown keys are preserved.
use super::{Mark, MetadataRule, Scan, invalid};
use crate::{
    domain::{
        identity::{IdentityError, RelativePath, decode_json},
        records::FindingCategory,
    },
    policy::evaluate::ContentStatus,
};
pub fn pointer(s: &str) -> Result<Vec<String>, IdentityError> {
    if !s.starts_with('/') || s.len() > 1024 {
        return Err(invalid(
            "metadata pointer must be a bounded JSON object-key path",
        ));
    }
    let parts = s[1..]
        .split('/')
        .map(|part| {
            let mut out = String::new();
            let mut chars = part.chars();
            while let Some(c) = chars.next() {
                if c == '~' {
                    out.push(match chars.next() {
                        Some('0') => '~',
                        Some('1') => '/',
                        _ => return Err(invalid("invalid JSON pointer escape")),
                    });
                } else {
                    out.push(c);
                }
            }
            Ok(out)
        })
        .collect::<Result<Vec<_>, _>>()?;
    if parts.len() > 16 {
        return Err(invalid("metadata pointer depth exceeded"));
    }
    Ok(parts)
}
fn whitespace(bytes: &[u8], mut n: usize) -> usize {
    while bytes.get(n).is_some_and(u8::is_ascii_whitespace) {
        n += 1;
    }
    n
}
fn string_end(bytes: &[u8], mut n: usize) -> Result<usize, IdentityError> {
    if bytes.get(n) != Some(&b'"') {
        return Err(invalid("metadata object key is not a string"));
    }
    n += 1;
    while let Some(b) = bytes.get(n) {
        match b {
            b'\\' => n += 2,
            b'"' => return Ok(n + 1),
            _ => n += 1,
        }
    }
    Err(invalid("metadata string is unterminated"))
}
fn locate(
    text: &str,
    base: usize,
    keys: &[String],
) -> Result<Option<(usize, usize)>, IdentityError> {
    if keys.is_empty() {
        return Err(invalid("metadata pointer lacks a field"));
    }
    let bytes = text.as_bytes();
    let mut n = whitespace(bytes, base);
    if bytes.get(n) != Some(&b'{') {
        return Ok(None);
    }
    n += 1;
    loop {
        n = whitespace(bytes, n);
        if bytes.get(n) == Some(&b'}') {
            return Ok(None);
        }
        let end = string_end(bytes, n)?;
        let key: String = serde_json::from_str(&text[n..end])?;
        n = whitespace(bytes, end);
        if bytes.get(n) != Some(&b':') {
            return Err(invalid("metadata member separator missing"));
        }
        n = whitespace(bytes, n + 1);
        let mut stream =
            serde_json::Deserializer::from_str(&text[n..]).into_iter::<serde_json::Value>();
        stream
            .next()
            .ok_or_else(|| invalid("metadata value missing"))??;
        let value_end = n + stream.byte_offset();
        if key == keys[0] {
            return if keys.len() == 1 {
                Ok(Some((n, value_end)))
            } else {
                locate(text, n, &keys[1..])
            };
        }
        n = whitespace(bytes, value_end);
        match bytes.get(n) {
            Some(b',') => n += 1,
            Some(b'}') => return Ok(None),
            _ => return Err(invalid("metadata object delimiter missing")),
        }
    }
}
pub fn scan(
    text: &str,
    path: &RelativePath,
    rules: &[MetadataRule],
    guard: &mut impl FnMut() -> Result<(), IdentityError>,
) -> Result<Scan, IdentityError> {
    let value: serde_json::Value = match decode_json(text.as_bytes()) {
        Ok(v) => v,
        Err(_) => {
            return Ok(Scan {
                marks: vec![Mark::unsupported()],
                complete: false,
            });
        }
    };
    if !value.is_object() {
        return Ok(Scan {
            marks: vec![Mark::unsupported()],
            complete: false,
        });
    }
    let mut marks = vec![];
    for rule in rules.iter().filter(|r| r.files.contains(path)) {
        guard()?;
        let keys = pointer(&rule.pointer)?;
        let Some((start, end)) = locate(text, 0, &keys)? else {
            continue;
        };
        let scalar: serde_json::Value = decode_json(&text.as_bytes()[start..end])?;
        if scalar.as_str() == Some(&rule.literal) {
            marks.push(Mark{category:FindingCategory::Metadata,range:Some((start,end)),rule_id:Some(rule.rule_id.clone()),content:ContentStatus::OptionalMetadata,summary:"Exact allowlisted JSON metadata value; field editing requires format-aware replacement validation."});
        }
    }
    Ok(Scan {
        marks,
        complete: true,
    })
}

/// Remove complete object members selected by their exact observed value spans.
/// Preserve every other byte, including whitespace, numeric spelling and order.
pub fn remove_fields(
    before: &[u8],
    values: &[(u64, u64)],
    protected: &[(u64, u64)],
) -> Result<Vec<u8>, IdentityError> {
    use std::collections::BTreeSet;
    let text = std::str::from_utf8(before).map_err(|_| invalid("metadata is not UTF8"))?;
    let _: serde_json::Value = decode_json(before)?;
    let selected = values.iter().copied().collect::<BTreeSet<_>>();
    if selected.is_empty() || selected.len() != values.len() {
        return Err(invalid("metadata selection is empty or duplicated"));
    }
    fn visit(
        text: &str,
        base: usize,
        selected: &BTreeSet<(u64, u64)>,
        found: &mut BTreeSet<(u64, u64)>,
        ranges: &mut Vec<(usize, usize)>,
        depth: usize,
    ) -> Result<(), IdentityError> {
        if depth > 64 {
            return Err(invalid("metadata nesting exceeds bound"));
        }
        let b = text.as_bytes();
        let mut n = whitespace(b, base);
        if b.get(n) != Some(&b'{') {
            return Ok(());
        }
        n += 1;
        let mut members = vec![];
        loop {
            n = whitespace(b, n);
            if b.get(n) == Some(&b'}') {
                break;
            }
            let key_start = n;
            let key_end = string_end(b, n)?;
            n = whitespace(b, key_end);
            if b.get(n) != Some(&b':') {
                return Err(invalid("invalid metadata member"));
            }
            n = whitespace(b, n + 1);
            let start = n;
            let mut stream =
                serde_json::Deserializer::from_str(&text[n..]).into_iter::<serde_json::Value>();
            stream.next().ok_or(invalid("metadata value missing"))??;
            let end = n + stream.byte_offset();
            visit(text, start, selected, found, ranges, depth + 1)?;
            let delimiter = whitespace(b, end);
            members.push((key_start, start, end, delimiter));
            match b.get(delimiter) {
                Some(b',') => n = delimiter + 1,
                Some(b'}') => break,
                _ => return Err(invalid("invalid metadata delimiter")),
            }
        }
        for (i, (key, start, end, delimiter)) in members.iter().enumerate() {
            let span = (*start as u64, *end as u64);
            if selected.contains(&span) {
                let value: serde_json::Value = decode_json(&b[*start..*end])?;
                if !value.is_string() {
                    return Err(invalid(
                        "only registered scalar string metadata can be removed",
                    ));
                }
                found.insert(span);
                if i + 1 < members.len() {
                    ranges.push((*key, *delimiter + 1));
                } else if i > 0 {
                    ranges.push((members[i - 1].2, *end));
                } else {
                    ranges.push((*key, *end));
                }
            }
        }
        Ok(())
    }
    let mut found = BTreeSet::new();
    let mut ranges = vec![];
    visit(text, 0, &selected, &mut found, &mut ranges, 0)?;
    if found != selected {
        return Err(invalid(
            "metadata spans do not identify exact object fields",
        ));
    }
    ranges.sort();
    let mut merged: Vec<(usize, usize)> = vec![];
    for (a, b) in ranges {
        if let Some(last) = merged.last_mut()
            && a <= last.1
        {
            last.1 = last.1.max(b);
        } else {
            merged.push((a, b));
        }
    }
    let mut out = vec![];
    let mut cursor = 0;
    for (a, b) in merged {
        if protected
            .iter()
            .any(|(p, q)| (a as u64) < *q && *p < (b as u64))
        {
            return Err(invalid("metadata member overlaps protected content"));
        }
        out.extend_from_slice(&before[cursor..a]);
        cursor = b;
    }
    out.extend_from_slice(&before[cursor..]);
    let _: serde_json::Value = decode_json(&out)?;
    Ok(out)
}

#[cfg(test)]
mod editor_tests {
    use super::*;
    #[test]
    fn field_removal_preserves_unselected_bytes_and_json_delimiters() {
        for (before, needle, after) in [
            (r#"{ "tool":"AI", "n":1e0 }"#, r#""AI""#, r#"{  "n":1e0 }"#),
            (r#"{"n":1,"tool":"AI" }"#, r#""AI""#, r#"{"n":1 }"#),
            (
                r#"{"inner":{"tool":"AI"},"s":"বাংলা"}"#,
                r#""AI""#,
                r#"{"inner":{},"s":"বাংলা"}"#,
            ),
            (r#"{"tool":"AI"}"#, r#""AI""#, r#"{}"#),
        ] {
            let a = before.find(needle).unwrap() as u64;
            let span = (a, a + needle.len() as u64);
            assert_eq!(
                remove_fields(before.as_bytes(), &[span], &[]).unwrap(),
                after.as_bytes()
            );
            assert!(remove_fields(before.as_bytes(), &[span], &[span]).is_err());
            assert!(remove_fields(before.as_bytes(), &[(a + 1, span.1)], &[]).is_err());
        }
    }
    #[test]
    fn adjacent_fields_are_removed_as_one_valid_object_edit() {
        let b = br#"{"a":"X","b":"Y","z":true}"#;
        let s = std::str::from_utf8(b).unwrap();
        let spans = ["\"X\"", "\"Y\""].map(|x| {
            let a = s.find(x).unwrap() as u64;
            (a, a + x.len() as u64)
        });
        assert_eq!(remove_fields(b, &spans, &[]).unwrap(), br#"{"z":true}"#);
    }
}
