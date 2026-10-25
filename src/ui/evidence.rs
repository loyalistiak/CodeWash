//! Whole-plan and candidate projections from verified records, with secret-aware text.

use super::{
    history,
    protocol::{UiCandidateView, UiCode, UiFailure, UiModelCall, UiPlanView, UiProposal},
};
use crate::{
    domain::{
        identity::{RecordRef, RunId},
        records::{FindingCategory, ProposalAction, RecordType},
    },
    evidence::{
        blobs::BlobStore,
        journal::{History, RecordObject},
    },
};
use std::path::Path;

const MAX_TEXT_BYTES: usize = 262_144;

/// This is intentionally the persisted-plan portion of the owner's narrower
/// selection contract. A live CHANGE binding is checked separately by the
/// authority path before any request reaches the owner.
fn supports_selected_preservation(plan: &crate::domain::records::PlanPayload) -> bool {
    plan.previous_plan_ref.is_none()
        && plan.model_call_refs.is_empty()
        && plan.proposals.len() > 1
        && plan.proposals.iter().all(|proposal| {
            proposal.action == ProposalAction::Remove
                && proposal.refactor_request.is_none()
                && proposal.intended_behavior_change.is_none()
        })
}

fn latest_plan(h: &History) -> Result<RecordRef, UiFailure> {
    for event in h.events.iter().rev() {
        for reference in event.event().record_refs().iter().rev() {
            let record = h
                .resolve(*reference)
                .map_err(|e| UiFailure::new(UiCode::InvalidEvidence, e.to_string()))?;
            if record.record_type() == RecordType::Plan {
                return Ok(*reference);
            }
        }
    }
    Err(UiFailure::new(
        UiCode::Blocked,
        "No complete plan is recorded",
    ))
}

fn proposal_text(
    store: &BlobStore,
    hash: crate::domain::identity::Digest,
) -> Result<Option<String>, UiFailure> {
    let bytes = store
        .read(hash)
        .map_err(|e| UiFailure::new(UiCode::InvalidEvidence, e.to_string()))?;
    if bytes.len() > MAX_TEXT_BYTES {
        return Ok(None);
    }
    Ok(std::str::from_utf8(&bytes).ok().map(str::to_owned))
}

fn from_history(h: &History, root: &Path, reference: RecordRef) -> Result<UiPlanView, UiFailure> {
    let record = h
        .plan(reference)
        .map_err(|e| UiFailure::new(UiCode::InvalidEvidence, e.to_string()))?;
    let plan = record.record().payload();
    let store = BlobStore::open(root, false)
        .map_err(|e| UiFailure::new(UiCode::InvalidEvidence, e.to_string()))?;
    let mut proposals = Vec::with_capacity(plan.proposals.len());
    for p in &plan.proposals {
        let secret = h.records.values().any(|record| matches!(record,
            RecordObject::Finding(f) if f.record().payload().category() == FindingCategory::SecretCandidate
                && f.record().payload().artifact_hash() == plan.input_artifact_hash
                && f.record().payload().location().path() == Some(&p.path)));
        let (before_utf8, after_utf8, withheld_reason) = if secret {
            (None, None, Some("POSSIBLE_SECRET".into()))
        } else {
            let before = proposal_text(&store, p.before_blob_hash)?;
            let after = proposal_text(&store, p.after_blob_hash)?;
            let reason = if before.is_none() || after.is_none() {
                Some("TEXT_UNAVAILABLE_OR_TOO_LARGE".into())
            } else {
                None
            };
            (before, after, reason)
        };
        proposals.push(UiProposal {
            proposal_id: p.proposal_id,
            action: p.action,
            path: p.path.clone(),
            before_hash: p.before_blob_hash,
            after_hash: p.after_blob_hash,
            finding_refs: p.finding_refs.clone(),
            before_utf8,
            after_utf8,
            withheld_reason,
        });
    }
    let model_calls = plan
        .model_call_refs
        .iter()
        .map(|reference| {
            let record = h
                .resolve(*reference)
                .map_err(|e| UiFailure::new(UiCode::InvalidEvidence, e.to_string()))?;
            let RecordObject::ModelCall(call) = record else {
                return Err(UiFailure::new(
                    UiCode::InvalidEvidence,
                    "Plan model reference is not a model-call record",
                ));
            };
            let call = call.record().payload();
            Ok(UiModelCall {
                record_ref: *reference,
                serving_profile: call.serving_profile.clone(),
                model_name: call.model_name.clone(),
                model_revision: call.model_revision.clone(),
                model_digest: call.model_digest,
                identity_status: call.identity_status,
            })
        })
        .collect::<Result<Vec<_>, UiFailure>>()?;
    Ok(UiPlanView {
        run_id: h.run_id,
        plan_ref: reference,
        input_artifact_hash: plan.input_artifact_hash,
        expected_output_artifact_hash: plan.expected_output_artifact_hash,
        policy_ref: plan.policy_ref,
        proposals,
        model_call_refs: plan.model_call_refs.clone(),
        model_calls,
        supports_selected_preservation: supports_selected_preservation(plan),
        limitations: plan.limitations.clone(),
    })
}

pub(crate) fn plan(state: &Path, run_id: RunId) -> Result<UiPlanView, UiFailure> {
    let h = history::load(state, run_id)?;
    from_history(&h, &history::run_root(state, run_id)?, latest_plan(&h)?)
}

pub(crate) fn candidate(state: &Path, run_id: RunId) -> Result<UiCandidateView, UiFailure> {
    let h = history::load(state, run_id)?;
    let replay = h
        .replay()
        .map_err(|e| UiFailure::new(UiCode::InvalidEvidence, e.to_string()))?;
    let plan_ref = latest_plan(&h)?;
    let plan = from_history(&h, &history::run_root(state, run_id)?, plan_ref)?;
    let hash = replay
        .writer
        .active_artifact
        .ok_or_else(|| UiFailure::new(UiCode::Blocked, "Candidate artifact is unavailable"))?;
    if hash != plan.expected_output_artifact_hash {
        return Err(UiFailure::new(
            UiCode::InvalidEvidence,
            "Candidate differs from the recorded plan",
        ));
    }
    let mut validation_refs = Vec::new();
    let mut review_ref = None;
    let mut limitations = plan.limitations.clone();
    for event in &h.events {
        for reference in event.event().record_refs() {
            match h
                .resolve(*reference)
                .map_err(|e| UiFailure::new(UiCode::InvalidEvidence, e.to_string()))?
            {
                RecordObject::ValidationReport(r)
                    if r.record().payload().artifact_hash == Some(hash) =>
                {
                    validation_refs.push(*reference);
                }
                RecordObject::Review(r) if r.record().payload().artifact_hash == hash => {
                    review_ref = Some(*reference);
                    limitations.extend(r.record().payload().limitations.iter().cloned());
                }
                _ => {}
            }
        }
    }
    validation_refs.sort_by_key(|r| r.record_id);
    validation_refs.dedup();
    if validation_refs.is_empty() {
        return Err(UiFailure::new(
            UiCode::Blocked,
            "Candidate validation is not recorded",
        ));
    }
    Ok(UiCandidateView {
        run_id,
        candidate_artifact_hash: hash,
        plan,
        validation_refs,
        review_ref,
        limitations,
    })
}
