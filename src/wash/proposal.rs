//! Model proposal validation, intent binding, and protected-content checks.
//!
//! Executable proposals replace one captured regular file. Byte evidence, policy
//! decisions, and protected spans are checked before a candidate can be staged.
use crate::domain::{
    identity::IdentityError,
    policy::Action,
    records::{FindingCategory, FindingPayload, Proposal, ProposalAction, StoredRecord},
};

/// Enforce exact authorized span removal and preserve observed notices/directives.
/// TRANSFORM still requires fixed semantic validation before accepted export.
pub fn verify_bytes(
    proposal: &Proposal,
    before: &[u8],
    after: &[u8],
    findings: &[StoredRecord<FindingPayload>],
) -> Result<(), IdentityError> {
    proposal.validate()?;
    proposal.replacement.verify(Some(after))?;
    if crate::domain::identity::Digest::of_bytes(before) != proposal.before_blob_hash {
        return Err(IdentityError::DigestMismatch);
    }
    let mut removals = vec![];
    let mut protected_ranges = vec![];
    for finding in findings {
        let f = finding.record().payload();
        let location = f.location();
        let same_path = location.path() == Some(&proposal.path);
        let ambiguous_path = location.path().is_none()
            && location
                .file_blob_hash()
                .is_none_or(|h| h == proposal.before_blob_hash);
        if !same_path && !(ambiguous_path && f.category() == FindingCategory::ProtectedNotice) {
            continue;
        }
        if f.category() == FindingCategory::ProtectedNotice {
            let Some(range) = location.byte_range() else {
                return Err(IdentityError::InvalidDocument(
                    "cannot transform a file with unbounded protected content",
                ));
            };
            let start =
                usize::try_from(range.start().get()).map_err(|_| IdentityError::InvalidUInt)?;
            let end = usize::try_from(range.end_exclusive().get())
                .map_err(|_| IdentityError::InvalidUInt)?;
            if start >= end || end > before.len() {
                return Err(IdentityError::InvalidDocument(
                    "invalid protected byte span",
                ));
            }
            if proposal.action == ProposalAction::Remove {
                protected_ranges.push((start as u64, end as u64));
            } else if before.get(start..end) != after.get(start..end) {
                return Err(IdentityError::InvalidDocument(
                    "proposal changes protected bytes or their bound position",
                ));
            }
        }
        if proposal.action == ProposalAction::Remove
            && proposal.finding_refs.contains(&finding.reference())
        {
            if !matches!(
                f.category(),
                FindingCategory::ExplicitMarker | FindingCategory::Metadata
            ) {
                return Err(IdentityError::InvalidDocument(
                    "removal finding is unsupported",
                ));
            }
            let range = location.byte_range().ok_or(IdentityError::InvalidDocument(
                "removal requires exact identified byte spans",
            ))?;
            removals.push((range.start().get(), range.end_exclusive().get()));
        }
    }
    if proposal.action == ProposalAction::Remove {
        if removals.is_empty() {
            return Err(IdentityError::InvalidDocument(
                "removal has no exact finding spans",
            ));
        }
        removals.sort();
        let mut expected = vec![];
        let mut cursor = 0usize;
        if removals
            .iter()
            .any(|(a, b)| protected_ranges.iter().any(|(p, q)| a < q && p < b))
        {
            return Err(IdentityError::InvalidDocument(
                "removal overlaps protected bytes",
            ));
        }
        for (start, end) in removals {
            let start = usize::try_from(start).map_err(|_| IdentityError::InvalidUInt)?;
            let end = usize::try_from(end).map_err(|_| IdentityError::InvalidUInt)?;
            if start < cursor || end > before.len() || start >= end {
                return Err(IdentityError::InvalidDocument(
                    "invalid or overlapping removal spans",
                ));
            }
            expected.extend_from_slice(&before[cursor..start]);
            cursor = end;
        }
        expected.extend_from_slice(&before[cursor..]);
        if expected != after {
            return Err(IdentityError::InvalidDocument(
                "removal changes bytes outside identified spans",
            ));
        }
    }
    Ok(())
}
pub fn action(action: ProposalAction) -> Action {
    match action {
        ProposalAction::Remove => Action::Remove,
        ProposalAction::Transform => Action::Transform,
    }
}
