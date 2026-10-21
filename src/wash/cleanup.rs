//! Exact registered Rust marker replacements over freshly verified findings.
//!
//! Preserve all bytes outside selected standalone comment spans, then compare
//! lexer tokens and shebang identity. JSON editing and semantic validation are
//! separate adapters; this module grants no authority and writes no files.
use super::proposal;
use crate::{
    analysis::{Analysis, AnalyzedFinding},
    domain::{
        identity::{IdentityError, RecordId, RecordRef, RelativePath, RunId},
        records::{FindingCategory, FindingPayload, StoredRecord},
    },
    policy::evaluate::{ContentStatus, Gate},
};
use ra_ap_rustc_lexer::{self as lexer, FrontmatterAllowed, TokenKind};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct BoundFinding<'a> {
    pub analyzed: &'a AnalyzedFinding,
    pub record: &'a StoredRecord<FindingPayload>,
}
fn invalid(message: &'static str) -> IdentityError {
    IdentityError::InvalidDocument(message)
}

/// Require the complete, unique persisted observation set from this exact replay.
pub(super) fn bind_findings<'a>(
    analysis: &'a Analysis,
    records: &'a [StoredRecord<FindingPayload>],
    run_id: RunId,
) -> Result<Vec<BoundFinding<'a>>, IdentityError> {
    let mut ids = BTreeSet::new();
    let mut supplied = BTreeMap::new();
    for record in records {
        record.verify_reference(&record.reference(), run_id)?;
        if !ids.insert(record.reference().record_id)
            || supplied
                .insert(serde_json::to_vec(record.record().payload())?, record)
                .is_some()
        {
            return Err(invalid("duplicate finding identity or observation"));
        }
    }
    let mut bound = Vec::with_capacity(analysis.findings().len());
    for analyzed in analysis.findings() {
        let record = supplied
            .remove(&serde_json::to_vec(analyzed.payload())?)
            .ok_or_else(|| invalid("persisted findings differ from pinned detector replay"))?;
        bound.push(BoundFinding { analyzed, record });
    }
    if !supplied.is_empty() {
        return Err(invalid(
            "unexpected persisted finding outside detector replay",
        ));
    }
    Ok(bound)
}

type RustTokens<'a> = (Option<&'a str>, Vec<(TokenKind, &'a str)>);
fn tokens<'a>(
    text: &'a str,
    guard: &mut impl FnMut() -> Result<(), IdentityError>,
) -> Result<RustTokens<'a>, IdentityError> {
    let skip = lexer::strip_shebang(text).unwrap_or(0);
    let mut offset = skip;
    let mut tokens = vec![];
    for token in lexer::tokenize(&text[skip..], FrontmatterAllowed::Yes) {
        guard()?;
        let end = offset + token.len as usize;
        if !matches!(
            token.kind,
            TokenKind::Whitespace
                | TokenKind::LineComment { doc_style: None }
                | TokenKind::BlockComment {
                    doc_style: None,
                    ..
                }
        ) {
            tokens.push((token.kind, &text[offset..end]));
        }
        offset = end;
    }
    Ok(((skip != 0).then_some(&text[..skip]), tokens))
}

pub(super) fn rust_replacement(
    path: &RelativePath,
    before: &[u8],
    findings: &[BoundFinding<'_>],
    selected: &BTreeMap<RecordId, RecordRef>,
    guard: &mut impl FnMut() -> Result<(), IdentityError>,
) -> Result<Vec<u8>, IdentityError> {
    let metadata = path.as_str().ends_with(".json");
    if !path.as_str().ends_with(".rs") && !metadata {
        return Err(invalid(
            "deterministic cleanup only supports registered Rust comments",
        ));
    }
    let mut removals = vec![];
    let mut protected = vec![];
    let mut resolved = BTreeMap::new();
    for f in findings {
        guard()?;
        let payload = f.record.record().payload();
        let location = payload.location();
        if selected.get(&f.record.reference().record_id) == Some(&f.record.reference()) {
            let facts = f.analyzed.facts(Gate::Unknown, Gate::Unknown);
            if location.path() != Some(path)
                || facts.content
                    != if metadata {
                        ContentStatus::OptionalMetadata
                    } else {
                        ContentStatus::OptionalMarker
                    }
                || facts.analysis_complete != Gate::Pass
                || facts.protected_overlap_clear != Gate::Pass
                || payload.category()
                    != if metadata {
                        FindingCategory::Metadata
                    } else {
                        FindingCategory::ExplicitMarker
                    }
            {
                return Err(invalid(
                    "removal is not an exact supported optional Rust marker",
                ));
            }
            let range = location
                .byte_range()
                .ok_or_else(|| invalid("marker has no exact span"))?;
            removals.push((range.start().get(), range.end_exclusive().get()));
            resolved.insert(f.record.reference().record_id, f.record.reference());
        }
        if location.path() == Some(path) && payload.category() == FindingCategory::ProtectedNotice {
            let range = location
                .byte_range()
                .ok_or_else(|| invalid("file has unbounded protected content"))?;
            protected.push((range.start().get(), range.end_exclusive().get()));
        }
    }
    if &resolved != selected {
        return Err(invalid(
            "selected marker evidence is missing or targets another file",
        ));
    }
    if metadata {
        return crate::analysis::metadata::remove_fields(before, &removals, &protected);
    }
    let after = proposal::remove_ranges(before, &removals, &protected)?;
    let before_text =
        std::str::from_utf8(before).map_err(|_| invalid("Rust source is not UTF-8"))?;
    let after_text =
        std::str::from_utf8(&after).map_err(|_| invalid("replacement is not UTF-8"))?;
    if tokens(before_text, guard)? != tokens(after_text, guard)? {
        return Err(invalid(
            "marker removal changes Rust tokens, documentation or shebang identity",
        ));
    }
    guard()?;
    Ok(after)
}
