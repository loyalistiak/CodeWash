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
