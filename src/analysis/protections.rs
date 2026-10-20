//! Conservative notice/directive protection and redacted hazard candidates.
//!
//! These bounded text indicators do not prove licence clearance, secret absence,
//! network behavior or malice. Candidate values are never copied into findings.
use super::Mark;
use crate::{
    domain::{identity::RelativePath, records::FindingCategory},
    policy::evaluate::ContentStatus,
};
pub fn protected_text(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    [
        "copyright",
        "spdx-",
        "license",
        "licence",
        "all rights reserved",
        "rustfmt",
        "noinspection",
        "nolint",
        "safety:",
        "security:",
    ]
    .iter()
    .any(|s| text.contains(s))
}
pub fn notice_file(path: &RelativePath) -> bool {
    let base = path
        .as_str()
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    ["LICENSE", "LICENCE", "NOTICE", "COPYING", "AUTHORS"]
        .iter()
        .any(|s| base == *s || base.starts_with(&format!("{s}.")))
}
pub fn scan(path: &RelativePath, bytes: &[u8]) -> Vec<Mark> {
    let mut marks = vec![];
    if notice_file(path) {
        marks.push(Mark {
            category: FindingCategory::ProtectedNotice,
            range: None,
            rule_id: None,
            content: ContentStatus::Protected,
            summary: "Required-notice filename is conservatively preserved.",
        });
    }
    let mut offset = 0;
    for line in bytes.split_inclusive(|b| *b == b'\n') {
        let text = String::from_utf8_lossy(line);
        let lower = text.to_ascii_lowercase();
        let mut push = |category, content, summary| {
            marks.push(Mark {
                category,
                range: Some((offset, offset + line.len())),
                rule_id: None,
                content,
                summary,
            })
        };
        if protected_text(&text) {
            push(
                FindingCategory::ProtectedNotice,
                ContentStatus::Protected,
                "Notice or tool/security directive is conservatively preserved.",
            );
        }
        if lower.contains("private key-----")
            || [
                "api_key",
                "api-key",
                "password",
                "secret",
                "access_token",
                "auth_token",
            ]
            .iter()
            .any(|s| lower.contains(s))
                && (lower.contains('=') || lower.contains(':'))
        {
            push(
                FindingCategory::SecretCandidate,
                ContentStatus::Ambiguous,
                "Possible secret; withhold this whole file from model context pending review.",
            );
        }
        if [
            "telemetry",
            "sentry::",
            "reqwest::",
            "https://",
            "http://",
            "tcpstream",
        ]
        .iter()
        .any(|s| lower.contains(s))
        {
            push(
                FindingCategory::Telemetry,
                ContentStatus::Ambiguous,
                "Network or telemetry indicator requires review; no behavior was executed.",
            );
        }
        offset += line.len();
    }
    if matches!(
        path.as_str().rsplit('/').next(),
        Some("Cargo.toml" | "Cargo.lock")
    ) {
        marks.push(Mark {
            category: FindingCategory::Dependency,
            range: None,
            rule_id: None,
            content: ContentStatus::Unsupported,
            summary: "Dependency input retained; advisory and licence tools have not run.",
        });
    }
    marks
}
