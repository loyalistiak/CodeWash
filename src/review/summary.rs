//! Diffs, findings, validation coverage, and limitations.

use crate::{
    domain::{
        identity::{IdentityError, RecordRef},
        lifecycle::Stage,
        records::{Actor, ReviewDecision, ReviewPayload},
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
