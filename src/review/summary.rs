//! Diffs, findings, validation coverage, and limitations.

use crate::{
    domain::{
        identity::{IdentityError, ProposalId, RecordRef},
        lifecycle::Stage,
        policy::Action,
        records::{Actor, ProposalAction, ReviewDecision, ReviewPayload},
        validation::invalid,
    },
    evidence::journal::{History, RecordObject},
};
/// Derive every binding from the live candidate and gate. The caller supplies
/// only the explicit human decision and disclosed limitations.
pub fn build(
    h: &History,
    reviewer: Actor,
    decision: ReviewDecision,
    limitations: Vec<String>,
) -> Result<ReviewPayload, IdentityError> {
    let view = h.replay()?;
    if view.writer.stage != Stage::AwaitingReview || view.writer.unfinished_operation.is_some() {
        return Err(invalid("candidate is not awaiting review"));
    }
    let transform = h
        .events
        .iter()
        .rev()
        .find(|e| e.event().event_type() == crate::domain::event::EventType::MutationCompleted)
        .ok_or(invalid("review has no applied transformation"))?;
    let [transformation_ref] = transform.event().record_refs() else {
        return Err(invalid("ambiguous applied transformation"));
    };
    let RecordObject::Transformation(t) = h.resolve(*transformation_ref)? else {
        return Err(invalid("review transformation missing"));
    };
    let plan_ref = t.record().payload().plan_ref;
    let plan = h.plan(plan_ref)?.record().payload();
    let gate = h
        .events
        .iter()
        .rev()
        .find(|e| {
            e.event()
                .transition()
                .is_some_and(|t| t.to() == Stage::AwaitingReview)
        })
        .ok_or(invalid("review gate missing"))?;
    let mut disposition_refs: Vec<RecordRef> = h
        .records
        .values()
        .filter_map(|r| match r {
            RecordObject::Decision(d)
                if d.record().payload().policy_ref() == plan.policy_ref
                    && (d.record().payload().plan_ref() == Some(plan_ref)
                        || d.record().payload().plan_ref().is_none()
                            && d.record().payload().artifact_hash()
                                == plan.input_artifact_hash) =>
            {
                Some(r.reference())
            }
            _ => None,
        })
        .collect();
    disposition_refs.sort_by_key(|r| r.record_id);
    let mut limitations = limitations;
    limitations.extend(plan.limitations.iter().cloned());
    limitations.sort();
    limitations.dedup();
    Ok(ReviewPayload {
        artifact_hash: view
            .writer
            .active_artifact
            .ok_or(invalid("review requires a source capture"))?,
        plan_ref,
        transformation_refs: vec![*transformation_ref],
        validation_refs: gate.event().record_refs().to_vec(),
        disposition_refs,
        policy_ref: plan.policy_ref,
        reviewer,
        decision,
        limitations,
    })
}

/// Record a human decision to retain selected source proposals before the plan
/// is applied. The REVIEW is a provenance object, not CHANGE authority: a
/// fresh, narrower PLAN must still be verified and separately authorized.
pub fn build_plan_clarification(
    h: &History,
    reviewer: Actor,
    preserve: &[ProposalId],
) -> Result<ReviewPayload, IdentityError> {
    let view = h.replay()?;
    if view.writer.stage != Stage::AwaitingAuthorization
        || view.writer.unfinished_operation.is_some()
    {
        return Err(invalid("plan is not awaiting change authority"));
    }
    let gate = h
        .events
        .iter()
        .rev()
        .find(|event| {
            event
                .event()
                .transition()
                .is_some_and(|transition| transition.to() == Stage::AwaitingAuthorization)
        })
        .ok_or(invalid("plan authorization gate is missing"))?;
    let [plan_ref] = gate.event().record_refs() else {
        return Err(invalid("plan authorization gate is ambiguous"));
    };
    let plan = h.plan(*plan_ref)?;
    let payload = plan.record().payload();
    if payload.previous_plan_ref.is_some()
        || !payload.model_call_refs.is_empty()
        || payload.proposals.len() < 2
        || payload.proposals.iter().any(|proposal| {
            proposal.action != ProposalAction::Remove
                || proposal.refactor_request.is_some()
                || proposal.intended_behavior_change.is_some()
        })
    {
        return Err(invalid(
            "selected replan is available only for an initial deterministic cleanup plan",
        ));
    }
    let mut selected = std::collections::BTreeSet::new();
    for proposal_id in preserve {
        if !selected.insert(*proposal_id)
            || !payload
                .proposals
                .iter()
                .any(|proposal| proposal.proposal_id == *proposal_id)
        {
            return Err(invalid(
                "selected proposal is duplicated or absent from the current plan",
            ));
        }
    }
    if selected.is_empty() || selected.len() >= payload.proposals.len() {
        return Err(invalid(
            "select some, but not all, proposed source changes to retain",
        ));
    }
    let mut disposition_refs = vec![];
    for stored in h.plan_decisions(*plan_ref)? {
        let decision = stored.record().payload();
        // Protected notices and other unchanged findings have a disposition
        // in this batch without a replacement proposal. They remain evidence
        // in the derivative plan, but cannot be selected for removal.
        if decision.plan_ref().is_none() && decision.proposal_ids().is_empty() {
            continue;
        }
        if decision.plan_ref() != Some(*plan_ref) {
            return Err(invalid("current plan batch has an unbound decision"));
        }
        let selected_here = decision
            .proposal_ids()
            .iter()
            .any(|proposal_id| selected.contains(proposal_id));
        if selected_here {
            if decision.proposal_ids().is_empty()
                || !decision
                    .proposal_ids()
                    .iter()
                    .all(|proposal_id| selected.contains(proposal_id))
                || matches!(decision.action(), Action::Block | Action::HumanReview)
            {
                return Err(invalid(
                    "selected proposal does not have a complete executable decision set",
                ));
            }
            disposition_refs.push(stored.reference());
        }
    }
    disposition_refs.sort_by_key(|reference| reference.record_id);
    disposition_refs.dedup_by_key(|reference| reference.record_id);
    if disposition_refs.is_empty() {
        return Err(invalid("selected proposals have no decision evidence"));
    }
    Ok(ReviewPayload {
        artifact_hash: payload.expected_output_artifact_hash,
        plan_ref: *plan_ref,
        transformation_refs: vec![],
        validation_refs: vec![],
        disposition_refs,
        policy_ref: payload.policy_ref,
        reviewer,
        decision: ReviewDecision::Rework,
        limitations: vec![
            "Human-selected source preservation is bound to the original plan decision evidence; a fresh plan and CHANGE authority remain required."
                .into(),
        ],
    })
}
