//! Exact candidate approval and explicit export authority checks.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "Foreground review wiring is pending.")
)]
use crate::{
    domain::{
        event::EventType,
        identity::{IdentityError, RecordRef, Timestamp},
        lifecycle::Stage,
        policy::{Action, OptionalFailure},
        records::*,
        validation::{Aggregate, CheckStatus, ValidationStage, invalid},
    },
    evidence::journal::{History, RecordObject},
};
pub fn reports<'a>(
    h: &'a History,
    refs: &[RecordRef],
) -> Result<[&'a StoredRecord<ValidationReportPayload>; 3], IdentityError> {
    let mut stages = [None, None, None];
    for r in refs {
        let RecordObject::ValidationReport(v) = h.resolve(*r)? else {
            return Err(invalid("review validation reference has wrong type"));
        };
        let i = match v.record().payload().stage {
            ValidationStage::Preflight => 0,
            ValidationStage::Baseline => 1,
            ValidationStage::Candidate => 2,
        };
        if stages[i].replace(v).is_some() {
            return Err(invalid("review repeats a validation stage"));
        }
    }
    Ok([
        stages[0].ok_or(invalid("review omits preflight"))?,
        stages[1].ok_or(invalid("review omits baseline"))?,
        stages[2].ok_or(invalid("review omits candidate"))?,
    ])
}
pub fn verify(h: &History, review: &StoredRecord<ReviewPayload>) -> Result<(), IdentityError> {
    review.verify_reference(&review.reference(), h.run_id)?;
    let p = review.record().payload();
    let plan = h.plan(p.plan_ref)?;
    let q = plan.record().payload();
    let RecordObject::Policy(policy) = h.resolve(p.policy_ref)? else {
        return Err(invalid("review policy is not POLICY"));
    };
    let RecordObject::Run(run) = h.resolve(RecordRef {
        record_id: h.run_id.record_id(),
        record_hash: h
            .records
            .get(&h.run_id.record_id())
            .ok_or(invalid("review has no run"))?
            .reference()
            .record_hash,
    })?
    else {
        return Err(invalid("review run is not RUN"));
    };
    if p.reviewer != run.record().payload().requested_by
        || p.artifact_hash != q.expected_output_artifact_hash
        || p.policy_ref != q.policy_ref
    {
        return Err(invalid(
            "review candidate, policy or owning session differs",
        ));
    }
    h.manifest(p.artifact_hash)?;
    if p.decision != ReviewDecision::ApproveExport {
        return Ok(());
    }
    let mut applied = false;
    for reference in &p.transformation_refs {
        let RecordObject::Transformation(t) = h.resolve(*reference)? else {
            return Err(invalid("review transformation has wrong type"));
        };
        let t = t.record().payload();
        if t.outcome != TransformationOutcome::Applied {
            return Err(invalid("review includes an unsuccessful transformation"));
        }
        if t.plan_ref == p.plan_ref && t.actual_output_artifact_hash == Some(p.artifact_hash) {
            applied = true;
        }
    }
    if !applied {
        return Err(invalid("review omits the applied candidate transformation"));
    }
    let [pre, base, candidate] = reports(h, &p.validation_refs)?;
    let b = base.record().payload();
    let c = candidate.record().payload();
    let RecordObject::ValidationPlan(comparison) = h.resolve(c.validation_plan_ref)? else {
        return Err(invalid("review validation plan has wrong type"));
    };
    for r in [pre, base, candidate] {
        let v = r.record().payload();
        let RecordObject::ValidationPlan(vp) = h.resolve(v.validation_plan_ref)? else {
            return Err(invalid("review validation plan missing"));
        };
        v.verify_plan(vp, h.run_id)?;
        if v.aggregate != Aggregate::Pass
            || vp.record().payload().policy_ref != p.policy_ref
            || r.record().recorded_at() > review.record().recorded_at()
            || (policy
                .record()
                .payload()
                .configuration()
                .validation
                .optional_failure
                == OptionalFailure::Block
                && v.checks
                    .iter()
                    .any(|r| !matches!(r.result, CheckStatus::Pass | CheckStatus::NotApplicable)))
        {
            return Err(invalid(
                "review has incomplete, failed, stale or policy-blocked validation",
            ));
        }
    }
    if b.validation_plan_ref != c.validation_plan_ref
        || b.artifact_hash != Some(q.input_artifact_hash)
        || c.artifact_hash != Some(p.artifact_hash)
        || pre.record().payload().environment != b.environment
        || b.environment != c.environment
    {
        return Err(invalid(
            "review baseline/candidate comparison binding differs",
        ));
    }
    comparison
        .record()
        .payload()
        .coverage
        .verify_manifest(h.manifest(p.artifact_hash)?, false)?;
    // Every governing decision is visible. A caller cannot hide an unresolved
    // HUMAN_REVIEW or BLOCK by omitting that decision from its approval payload.
    let mut required = vec![];
    for r in h.records.values() {
        if let RecordObject::Decision(d) = r {
            let d = d.record().payload();
            if d.policy_ref() == p.policy_ref
                && (d.plan_ref() == Some(p.plan_ref)
                    || d.plan_ref().is_none() && d.artifact_hash() == q.input_artifact_hash)
            {
                if matches!(d.action(), Action::Block | Action::HumanReview) {
                    return Err(invalid("unresolved disposition blocks approval"));
                }
                required.push(r.reference());
            }
        }
    }
    required.sort_by_key(|r| r.record_id);
    if required != p.disposition_refs {
        return Err(invalid("review omits governing disposition evidence"));
    }
    let mut refs = p.validation_refs.clone();
    refs.sort_by_key(|r| r.record_id);
    if !h.events.iter().any(|e| {
        e.event().event_type() == EventType::StateChanged
            && e.event()
                .transition()
                .is_some_and(|t| t.to() == Stage::AwaitingReview)
            && e.event().record_refs() == refs
    }) {
        return Err(invalid("review lacks the validated review gate"));
    }
    Ok(())
}
pub fn export_authority(
    h: &History,
    review_ref: RecordRef,
    grant_ref: RecordRef,
    session: &Actor,
    destination: &str,
    now: Timestamp,
) -> Result<(), IdentityError> {
    let RecordObject::Review(review) = h.resolve(review_ref)? else {
        return Err(invalid("export approval is not REVIEW"));
    };
    verify(h, review)?;
    let r = review.record().payload();
    let grant = h.authorization(grant_ref)?;
    let g = grant.record().payload();
    let RecordObject::Run(run) = h.resolve(g.run_request_ref)? else {
        return Err(invalid("export authority has no RUN"));
    };
    if r.decision != ReviewDecision::ApproveExport
        || r.reviewer != *session
        || g.actor != *session
        || g.grant_kind != GrantKind::Export
        || g.policy_ref != r.policy_ref
        || g.bindings.artifact_hash != Some(r.artifact_hash)
        || g.bindings.review_ref != Some(review_ref)
        || g.bindings.export_profile.as_deref() != Some("cw-source-evidence-v1")
        || g.bindings.destination_token.as_deref() != Some(destination)
        || g.decision_refs != r.disposition_refs
        || run.record().payload().requested_by != *session
        || now < review.record().recorded_at()
        || grant.record().recorded_at() < review.record().recorded_at()
        || now < grant.record().recorded_at()
        || now < run.record().recorded_at()
        || now >= run.record().payload().limits.deadline_at
        || g.valid_until.is_some_and(|until| now >= until)
    {
        return Err(invalid(
            "missing, expired or mismatched explicit export authority",
        ));
    }
    let mut parent_live = false;
    for object in h.records.values() {
        if let RecordObject::Authorization(parent) = object {
            let p = parent.record().payload();
            if p.grant_kind == GrantKind::Run
                && p.run_request_ref == g.run_request_ref
                && p.policy_ref == g.policy_ref
                && p.actor == *session
                && parent.record().recorded_at() <= now
                && p.valid_until.is_none_or(|until| now < until)
                && p.permitted_actions.contains(&AuthorityAction::ReadSource)
                && p.permitted_actions.contains(&AuthorityAction::RunChecks)
            {
                parent_live = true;
            }
        }
    }
    if !parent_live {
        return Err(invalid("owning RUN authority is missing or expired"));
    }
    for object in h.records.values() {
        if let RecordObject::Revocation(rev) = object
            && rev.record().recorded_at() <= now
        {
            let target = h.authorization(rev.record().payload().authorization_ref)?;
            if target.reference() == grant_ref
                || target.record().payload().grant_kind == GrantKind::Run
                    && target.record().payload().run_request_ref == g.run_request_ref
            {
                return Err(invalid("export or parent run authority was revoked"));
            }
        }
    }
    Ok(())
}
