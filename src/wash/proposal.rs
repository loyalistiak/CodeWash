//! Model proposal validation, intent binding, and protected-content checks.
//!
//! Executable proposals replace one captured regular file. Byte evidence, policy
//! decisions, and protected spans are checked before a candidate can be staged.
use crate::domain::{
    identity::IdentityError,
    policy::Action,
    records::{FindingCategory, FindingPayload, Proposal, ProposalAction, StoredRecord},
};
use std::collections::BTreeSet;

/// Build only the deletion described by disjoint half-open spans.
pub(super) fn remove_ranges(
    before: &[u8],
    removals: &[(u64, u64)],
    protected: &[(u64, u64)],
) -> Result<Vec<u8>, IdentityError> {
    if removals.is_empty() {
        return Err(IdentityError::InvalidDocument(
            "removal has no exact finding spans",
        ));
    }
    let size = before.len() as u64;
    if protected.iter().any(|(a, b)| a >= b || *b > size) {
        return Err(IdentityError::InvalidDocument(
            "invalid protected byte span",
        ));
    }
    let mut ranges = removals.to_vec();
    ranges.sort();
    let mut expected = Vec::with_capacity(before.len());
    let mut cursor = 0usize;
    for (start, end) in ranges {
        if start >= end || end > size || start < cursor as u64 {
            return Err(IdentityError::InvalidDocument(
                "invalid or overlapping removal spans",
            ));
        }
        if protected.iter().any(|(a, b)| start < *b && *a < end) {
            return Err(IdentityError::InvalidDocument(
                "removal overlaps protected bytes",
            ));
        }
        let start = usize::try_from(start).map_err(|_| IdentityError::InvalidUInt)?;
        let end = usize::try_from(end).map_err(|_| IdentityError::InvalidUInt)?;
        expected.extend_from_slice(&before[cursor..start]);
        cursor = end;
    }
    expected.extend_from_slice(&before[cursor..]);
    Ok(expected)
}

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
    let mut resolved = BTreeSet::new();
    for finding in findings {
        finding.verify()?;
        let f = finding.record().payload();
        let location = f.location();
        let same_path = location.path() == Some(&proposal.path);
        let referenced = proposal.finding_refs.contains(&finding.reference());
        if referenced
            && (!resolved.insert(finding.reference().record_id)
                || !same_path
                || location.file_blob_hash() != Some(proposal.before_blob_hash))
        {
            return Err(IdentityError::InvalidDocument(
                "proposal finding does not bind its exact source bytes",
            ));
        }
        let ambiguous_path = location.path().is_none()
            && location
                .file_blob_hash()
                .is_none_or(|h| h == proposal.before_blob_hash);
        if !same_path && !(ambiguous_path && f.category() == FindingCategory::ProtectedNotice) {
            continue;
        }
        if f.category() == FindingCategory::ProtectedNotice {
            if location
                .file_blob_hash()
                .is_some_and(|h| h != proposal.before_blob_hash)
            {
                return Err(IdentityError::InvalidDocument(
                    "protected evidence targets stale source bytes",
                ));
            }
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
            protected_ranges.push((start as u64, end as u64));
        }
        if referenced
            && (proposal.action == ProposalAction::Remove || proposal.refactor_request.is_some())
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
    if resolved.len() != proposal.finding_refs.len() {
        return Err(IdentityError::InvalidDocument(
            "proposal finding evidence is missing or stale",
        ));
    }
    if proposal.action == ProposalAction::Transform {
        if !removals.is_empty() {
            remove_ranges(before, &removals, &protected_ranges)?;
        }
        for (start, end) in &protected_ranges {
            let removed = removals
                .iter()
                .filter(|(_, b)| b <= start)
                .map(|(a, b)| b - a)
                .sum::<u64>();
            let a = start
                .checked_sub(removed)
                .ok_or(IdentityError::InvalidUInt)? as usize;
            let b = end.checked_sub(removed).ok_or(IdentityError::InvalidUInt)? as usize;
            if before.get(*start as usize..*end as usize) != after.get(a..b) {
                return Err(IdentityError::InvalidDocument(
                    "refactor changes protected bytes or their position after authorized marker removal",
                ));
            }
        }
    }
    if proposal.action == ProposalAction::Remove {
        let expected = if proposal.path.as_str().ends_with(".json") {
            crate::analysis::metadata::remove_fields(before, &removals, &protected_ranges)?
        } else {
            remove_ranges(before, &removals, &protected_ranges)?
        };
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wash::plan::tests::Fixture;

    #[test]
    fn exact_deletion_preserves_unicode_protected_bytes_and_unselected_line_endings() {
        let before = "α__β__end\r\n".as_bytes();
        assert_eq!(
            remove_ranges(before, &[(6, 8), (2, 4)], &[(0, 2), (8, 13)]).unwrap(),
            "αβend\r\n".as_bytes()
        );
        assert_eq!(
            remove_ranges(b"abc", &[(1, 2), (2, 3)], &[(0, 1)]).unwrap(),
            b"a"
        );
    }

    #[test]
    fn malformed_duplicate_overlapping_or_protected_spans_are_rejected() {
        for ranges in [
            vec![],
            vec![(0, 0)],
            vec![(2, 1)],
            vec![(0, 4)],
            vec![(0, u64::MAX)],
            vec![(0, 1), (0, 1)],
            vec![(0, 2), (1, 3)],
        ] {
            assert!(remove_ranges(b"abc", &ranges, &[]).is_err());
        }
        for protected in [vec![(0, 1)], vec![(0, 0)], vec![(0, 4)]] {
            assert!(remove_ranges(b"abc", &[(0, 1)], &protected).is_err());
        }
    }

    #[test]
    fn replacement_verification_rejects_stale_missing_and_duplicated_finding_bindings() {
        let f = Fixture::new(false);
        let p = &f.plan.record().payload().proposals[0];
        let before = &f.blobs[&p.before_blob_hash];
        let after = &f.blobs[&p.after_blob_hash];
        verify_bytes(p, before, after, &f.findings).unwrap();
        assert!(verify_bytes(p, before, after, &f.findings[1..]).is_err());
        let mut repeated = f.findings.clone();
        repeated.push(f.findings[0].clone());
        assert!(verify_bytes(p, before, after, &repeated).is_err());
        let mut stale = p.clone();
        stale.finding_refs[0].record_hash = crate::domain::identity::Digest::of_bytes(b"stale");
        assert!(verify_bytes(&stale, before, after, &f.findings).is_err());
        let mut other_path = p.clone();
        other_path.path = "other.rs".parse().unwrap();
        assert!(verify_bytes(&other_path, before, after, &f.findings).is_err());
        let mut changed = after.clone();
        changed.extend_from_slice(b"fn extra() {}\n");
        let mut different = p.clone();
        different.after_blob_hash = crate::domain::identity::Digest::of_bytes(&changed);
        different.replacement.digest = different.after_blob_hash;
        different.replacement.size_bytes = crate::domain::identity::UInt::new(changed.len() as u64);
        assert!(verify_bytes(&different, before, &changed, &f.findings).is_err());
    }
}
