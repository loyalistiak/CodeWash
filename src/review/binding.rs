//! Exact candidate approval and explicit export authority checks.
use crate::{
    domain::{
        event::EventType,
        identity::{IdentityError, ProposalId, RecordRef, Timestamp},
        lifecycle::Stage,
        policy::{Action, OptionalFailure},
        records::{DecisionData, ProposalAction, *},
        validation::{Aggregate, CheckStatus, ValidationStage, invalid},
    },
    evidence::journal::{History, RecordObject},
};
use std::collections::{BTreeMap, BTreeSet};

/// A REWORK review with no applied transformation or validation evidence is a
/// plan clarification: the owner wants selected source proposals retained and
/// requires a fresh plan before any CHANGE authority can exist.
pub fn is_plan_clarification(review: &ReviewPayload) -> bool {
    review.decision == ReviewDecision::Rework
        && review.transformation_refs.is_empty()
        && review.validation_refs.is_empty()
}

/// Validate the immutable human selection and return the original proposal IDs
/// that must be absent from the derivative plan.
pub fn plan_clarification(
    h: &History,
    review: &StoredRecord<ReviewPayload>,
) -> Result<BTreeSet<ProposalId>, IdentityError> {
    review.verify_reference(&review.reference(), h.run_id)?;
    let p = review.record().payload();
    if !is_plan_clarification(p) {
        return Err(invalid("review is not a plan clarification"));
    }
    if !h.events.iter().any(|event| {
        event.event().event_type() == EventType::StateChanged
            && event
                .event()
                .transition()
                .is_some_and(|transition| transition.to() == Stage::AwaitingAuthorization)
            && event.event().record_refs() == [p.plan_ref]
    }) {
        return Err(invalid(
            "plan clarification has no current plan authorization gate",
        ));
    }
    let plan = h.plan(p.plan_ref)?;
    let plan_payload = plan.record().payload();
    let RecordObject::Policy(policy) = h.resolve(p.policy_ref)? else {
        return Err(invalid("plan clarification policy is not POLICY"));
    };
    let RecordObject::Run(run) = h.resolve(RecordRef {
        record_id: h.run_id.record_id(),
        record_hash: h
            .records
            .get(&h.run_id.record_id())
            .ok_or(invalid("plan clarification has no RUN"))?
            .reference()
            .record_hash,
    })?
    else {
        return Err(invalid("plan clarification RUN is not RUN"));
    };
    if p.reviewer != run.record().payload().requested_by
        || p.artifact_hash != plan_payload.expected_output_artifact_hash
        || p.policy_ref != plan_payload.policy_ref
        || review.record().recorded_at() < plan.record().recorded_at()
        || review.record().recorded_at() >= run.record().payload().limits.deadline_at
        || plan_payload.previous_plan_ref.is_some()
        || !plan_payload.model_call_refs.is_empty()
        || plan_payload.proposals.is_empty()
        || plan_payload.proposals.iter().any(|proposal| {
            proposal.action != ProposalAction::Remove
                || proposal.refactor_request.is_some()
                || proposal.intended_behavior_change.is_some()
        })
    {
        return Err(invalid(
            "plan clarification does not bind an initial deterministic plan",
        ));
    }
    policy.verify_reference(&p.policy_ref, h.run_id)?;
    h.manifest(p.artifact_hash)?;

    let proposals = plan_payload
        .proposals
        .iter()
        .map(|proposal| (proposal.proposal_id, proposal))
        .collect::<BTreeMap<_, _>>();
    let decisions = h.plan_decisions(p.plan_ref)?;
    let by_reference = decisions
        .iter()
        .map(|decision| (decision.reference().record_id, *decision))
        .collect::<BTreeMap<_, _>>();
    let mut selected = BTreeSet::new();
    for reference in &p.disposition_refs {
        let decision = by_reference
            .get(&reference.record_id)
            .ok_or(invalid("clarification decision is outside its plan batch"))?;
        decision.verify_reference(reference, h.run_id)?;
        let decision = decision.record().payload();
        if decision.plan_ref() != Some(p.plan_ref)
            || decision.proposal_ids().is_empty()
            || matches!(decision.action(), Action::Block | Action::HumanReview)
        {
            return Err(invalid(
                "clarification decision is not an executable plan disposition",
            ));
        }
        for proposal_id in decision.proposal_ids() {
            if !proposals.contains_key(proposal_id) {
                return Err(invalid("clarification decision has an unknown proposal"));
            }
            selected.insert(*proposal_id);
        }
    }
    if selected.is_empty() || selected.len() >= proposals.len() {
        return Err(invalid(
            "clarification must retain some, but not all, source proposals",
        ));
    }
    let mut expected = vec![];
    for decision in decisions {
        let payload = decision.record().payload();
        if payload.plan_ref() == Some(p.plan_ref) {
            let touches_selected = payload
                .proposal_ids()
                .iter()
                .any(|proposal_id| selected.contains(proposal_id));
            if touches_selected
                && !payload
                    .proposal_ids()
                    .iter()
                    .all(|proposal_id| selected.contains(proposal_id))
            {
                return Err(invalid(
                    "clarification splits one policy disposition across proposals",
                ));
            }
            if touches_selected {
                expected.push(decision.reference());
            }
        }
    }
    expected.sort_by_key(|reference| reference.record_id);
    if expected != p.disposition_refs {
        return Err(invalid(
            "clarification does not contain the complete selected decision set",
        ));
    }
    Ok(selected)
}

/// Check a derivative PLAN and its newly recorded DECISION batch against the
/// exact selected provenance above. The new proposal IDs are intentionally
/// fresh, while every byte-level proposal and policy decision remains a direct
/// descendant of the prior verified plan.
pub fn clarified_replan(
    h: &History,
    review: &StoredRecord<ReviewPayload>,
    plan: &StoredRecord<PlanPayload>,
    decisions: &[StoredRecord<DecisionPayload>],
) -> Result<(), IdentityError> {
    let selected = plan_clarification(h, review)?;
    let old = h.plan(review.record().payload().plan_ref)?;
    let old_payload = old.record().payload();
    let new_payload = plan.record().payload();
    if plan.record().run_id() != h.run_id
        || plan.record().recorded_at() < review.record().recorded_at()
        || new_payload.previous_plan_ref != Some(old.reference())
        || new_payload.input_artifact_hash != old_payload.input_artifact_hash
        || new_payload.policy_ref != old_payload.policy_ref
        || !new_payload.model_call_refs.is_empty()
        || new_payload.proposals.iter().any(|proposal| {
            proposal.action != ProposalAction::Remove
                || proposal.refactor_request.is_some()
                || proposal.intended_behavior_change.is_some()
        })
    {
        return Err(invalid(
            "clarified plan breaks its source or policy binding",
        ));
    }
    let old_by_id = old_payload
        .proposals
        .iter()
        .map(|proposal| (proposal.proposal_id, proposal))
        .collect::<BTreeMap<_, _>>();
    let mut mappings = BTreeMap::new();
    for proposal in &new_payload.proposals {
        let matching = old_payload
            .proposals
            .iter()
            .filter(|old_proposal| !selected.contains(&old_proposal.proposal_id))
            .filter(|old_proposal| {
                let mut expected = (**old_proposal).clone();
                expected.proposal_id = proposal.proposal_id;
                expected.eq(proposal)
            })
            .collect::<Vec<_>>();
        let [old_proposal] = matching.as_slice() else {
            return Err(invalid(
                "clarified plan introduces or alters a source proposal",
            ));
        };
        if mappings
            .insert(old_proposal.proposal_id, proposal.proposal_id)
            .is_some()
        {
            return Err(invalid("clarified plan repeats an inherited proposal"));
        }
    }
    if old_payload.proposals.iter().any(|proposal| {
        let retained = mappings.contains_key(&proposal.proposal_id);
        (selected.contains(&proposal.proposal_id) && retained)
            || (!selected.contains(&proposal.proposal_id) && !retained)
    }) {
        return Err(invalid(
            "clarified plan omits or retains the wrong proposal set",
        ));
    }
    if mappings.len() + selected.len() != old_by_id.len() {
        return Err(invalid("clarified proposal inventory is incomplete"));
    }

    let old_decisions = h.plan_decisions(old.reference())?;
    if decisions.len() != old_decisions.len() {
        return Err(invalid("clarified plan decision inventory is incomplete"));
    }
    let mut seen = BTreeSet::new();
    for decision in decisions {
        decision.verify_reference(&decision.reference(), h.run_id)?;
        if decision.record().recorded_at() != plan.record().recorded_at()
            || !seen.insert(decision.reference().record_id)
        {
            return Err(invalid("clarified decision identity or time is invalid"));
        }
    }
    let mut matched = BTreeSet::new();
    for old_decision in old_decisions {
        let old_payload = old_decision.record().payload();
        let (plan_ref, proposal_ids) = match old_payload.plan_ref() {
            Some(reference) if reference == old.reference() => {
                if old_payload.proposal_ids().is_empty() {
                    return Err(invalid("prior plan decision omits its proposal identity"));
                }
                if old_payload
                    .proposal_ids()
                    .iter()
                    .all(|proposal_id| selected.contains(proposal_id))
                {
                    (None, vec![])
                } else {
                    let proposal_ids = old_payload
                        .proposal_ids()
                        .iter()
                        .map(|proposal_id| {
                            mappings
                                .get(proposal_id)
                                .copied()
                                .ok_or(invalid("clarified decision mapping is incomplete"))
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                    (Some(plan.reference()), proposal_ids)
                }
            }
            None => (None, vec![]),
            _ => return Err(invalid("prior decision belongs to a different plan")),
        };
        let expected = DecisionPayload::new(DecisionData {
            artifact_hash: old_payload.artifact_hash(),
            plan_ref,
            proposal_ids,
            finding_refs: old_payload.finding_refs().to_vec(),
            policy_ref: old_payload.policy_ref(),
            action: old_payload.action(),
            matched_rule_ids: old_payload.matched_rule_ids().to_vec(),
            reason_codes: old_payload.reason_codes().to_vec(),
            explanation: old_payload.explanation().into(),
        })?;
        let matching = decisions
            .iter()
            .filter(|decision| decision.record().payload() == &expected)
            .collect::<Vec<_>>();
        let [decision] = matching.as_slice() else {
            return Err(invalid(
                "clarified plan omits or changes a policy disposition",
            ));
        };
        if !matched.insert(decision.reference().record_id) {
            return Err(invalid("clarified decisions are ambiguous"));
        }
    }
    if matched.len() != decisions.len() {
        return Err(invalid("clarified plan has an unbound decision"));
    }
    Ok(())
}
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
    if is_plan_clarification(p) {
        plan_clarification(h, review)?;
        if !h.events.iter().any(|event| {
            event.event().event_type() == EventType::StateChanged
                && event.event().transition().is_some_and(|transition| {
                    transition.from() == Some(Stage::AwaitingAuthorization)
                        && transition.to() == Stage::Planning
                })
                && event.event().record_refs() == [review.reference()]
        }) {
            return Err(invalid("plan clarification lacks its planning transition"));
        }
        return Ok(());
    }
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
