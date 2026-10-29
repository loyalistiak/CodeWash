//! Run, change, export, delegation, and revocation predicates.
//!
//! This module checks live CHANGE authority over a verified whole plan. Human
//! session verification is supplied by the trusted local coordinator. EXPORT
//! grants remain recordable but cannot authorize mutation through this API.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "Authority predicates also serve contract tests.")
)]
use crate::{
    domain::{
        identity::{IdentityError, RecordRef, Timestamp},
        policy::AutomationMode,
        records::{
            Actor, ActorBasis, ActorKind, AuthorityAction, AuthorizationPayload, DecisionPayload,
            GrantKind, PolicyPayload, RevocationPayload, RunPayload, StoredRecord,
        },
    },
    wash::plan::VerifiedPlan,
};

pub struct AuthorityView<'a> {
    pub run: &'a StoredRecord<RunPayload>,
    pub policy: &'a StoredRecord<PolicyPayload>,
    pub run_grant: &'a StoredRecord<AuthorizationPayload>,
    pub change_grant: &'a StoredRecord<AuthorizationPayload>,
    pub decisions: &'a [StoredRecord<DecisionPayload>],
    pub session: &'a Actor,
}

pub struct ChangePermit {
    grant_ref: RecordRef,
    expires_at: Timestamp,
}
impl ChangePermit {
    pub fn grant_ref(&self) -> RecordRef {
        self.grant_ref
    }
    pub fn expires_at(&self) -> Timestamp {
        self.expires_at
    }
}
fn invalid(s: &'static str) -> IdentityError {
    IdentityError::InvalidDocument(s)
}

pub fn check(
    plan: &VerifiedPlan,
    view: &AuthorityView<'_>,
    revocations: &[StoredRecord<RevocationPayload>],
    now: Timestamp,
) -> Result<ChangePermit, IdentityError> {
    let run_id = plan.run_id();
    view.run.verify_reference(&plan.run_ref(), run_id)?;
    view.policy.verify_reference(&plan.policy_ref(), run_id)?;
    let request = view.run.record().payload();
    if request.requested_by != *view.session
        || view.session.kind != ActorKind::Human
        || view.session.identity_basis != ActorBasis::LocalSession
    {
        return Err(invalid(
            "only the owning verified local human session may authorize this run",
        ));
    }
    if now < view.run.record().recorded_at() || now >= request.limits.deadline_at {
        return Err(invalid("run is not within its live deadline"));
    }
    let verify_grant =
        |stored: &StoredRecord<AuthorizationPayload>| -> Result<Timestamp, IdentityError> {
            stored.verify_reference(&stored.reference(), run_id)?;
            let g = stored.record().payload();
            if g.run_request_ref != plan.run_ref()
                || g.policy_ref != plan.policy_ref()
                || stored.record().recorded_at() > now
            {
                return Err(invalid("grant request, policy, or issue time mismatch"));
            }
            let expiry = g.valid_until.map_or(request.limits.deadline_at, |t| {
                t.min(request.limits.deadline_at)
            });
            if now >= expiry {
                return Err(invalid("grant has expired"));
            }
            for r in revocations {
                r.verify_reference(&r.reference(), run_id)?;
                if r.record().recorded_at() > now || r.record().payload().actor != *view.session {
                    return Err(invalid("revocation session or time is invalid"));
                }
                let target = r.record().payload().authorization_ref;
                if target.record_id == stored.reference().record_id {
                    target.verify_binding(stored.reference().record_id, stored.record_hash())?;
                    return Err(invalid("grant was revoked"));
                }
            }
            Ok(expiry)
        };
    let parent_expiry = verify_grant(view.run_grant)?;
    let expiry = verify_grant(view.change_grant)?.min(parent_expiry);
    let parent = view.run_grant.record().payload();
    let grant = view.change_grant.record().payload();
    if parent.grant_kind != GrantKind::Run
        || parent.actor != *view.session
        || !parent
            .permitted_actions
            .contains(&AuthorityAction::ReadSource)
    {
        return Err(invalid("live human RUN authority is missing"));
    }
    if grant.grant_kind != GrantKind::Change
        || grant.bindings.artifact_hash != Some(plan.plan().record().payload().input_artifact_hash)
        || grant.bindings.plan_ref != Some(plan.plan().reference())
        || grant.decision_refs != plan.decision_refs()
    {
        return Err(invalid(
            "CHANGE authority does not bind the whole verified plan and decisions",
        ));
    }
    if grant.actor.kind == ActorKind::Human {
        if grant.actor != *view.session {
            return Err(invalid("CHANGE grant belongs to another session"));
        }
    } else {
        let cfg = view.policy.record().payload().configuration();
        if cfg.automation.mode != AutomationMode::Bounded
            || grant.actor.identity_basis != ActorBasis::LocalSession
            || grant.actor.session_label != view.session.session_label
            || !parent
                .permitted_actions
                .contains(&AuthorityAction::ApplyChanges)
        {
            return Err(invalid("bounded human delegation is missing"));
        }
        if view.decisions.len() != plan.decision_refs().len() {
            return Err(invalid("delegation decision evidence is incomplete"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for d in view.decisions {
            d.verify_reference(&d.reference(), run_id)?;
            if !plan.decision_refs().contains(&d.reference())
                || !seen.insert(d.reference().record_id)
            {
                return Err(invalid("delegation decision binding mismatch"));
            }
            for id in d
                .record()
                .payload()
                .matched_rule_ids()
                .iter()
                .filter(|_| !d.record().payload().proposal_ids().is_empty())
            {
                if !cfg.automation.automatic_rule_ids.contains(id) {
                    return Err(invalid("a matched rule is outside bounded delegation"));
                }
            }
        }
    }
    if view.run_grant.record().recorded_at() > view.change_grant.record().recorded_at() {
        return Err(invalid("child grant predates parent authority"));
    }
    Ok(ChangePermit {
        grant_ref: view.change_grant.reference(),
        expires_at: expiry,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{identity::Digest, records::RecordEnvelope};
    use crate::wash::plan::tests::{Fixture, id, now, record, run_id};
    #[test]
    fn human_and_bounded_application_authority_bind_the_exact_plan() {
        for bounded in [false, true] {
            let f = Fixture::new(bounded);
            let p = f.verify().unwrap();
            let permit = check(&p, &f.authority(), &[], now(1)).unwrap();
            assert_eq!(permit.grant_ref(), f.change_grant.reference());
            assert_eq!(permit.expires_at(), now(60000));
        }
    }
    #[test]
    fn grant_expiry_and_run_deadline_are_checked_on_every_use() {
        let mut f = Fixture::new(false);
        let p = f.verify().unwrap();
        let mut g = f.change_grant.record().payload().clone();
        g.valid_until = Some(now(10));
        f.change_grant = record(11, g);
        assert!(check(&p, &f.authority(), &[], now(9)).is_ok());
        assert!(check(&p, &f.authority(), &[], now(10)).is_err());
        assert!(check(&p, &f.authority(), &[], now(60000)).is_err());
    }
    #[test]
    fn parent_expiry_and_revocation_invalidate_child_authority() {
        let mut f = Fixture::new(true);
        let p = f.verify().unwrap();
        let mut parent = f.run_grant.record().payload().clone();
        parent.valid_until = Some(now(5));
        f.run_grant = record(10, parent);
        assert_eq!(
            check(&p, &f.authority(), &[], now(1)).unwrap().expires_at(),
            now(5)
        );
        assert!(check(&p, &f.authority(), &[], now(5)).is_err());
        let rev = record(
            12,
            RevocationPayload {
                authorization_ref: f.run_grant.reference(),
                actor: f.session.clone(),
                reason_code: "CW_AUTH_REVOKED".parse().unwrap(),
            },
        );
        assert!(check(&p, &f.authority(), &[rev], now(1)).is_err());
    }
    #[test]
    fn change_revocation_binding_and_session_are_verified() {
        let f = Fixture::new(false);
        let p = f.verify().unwrap();
        let mut r = RevocationPayload {
            authorization_ref: f.change_grant.reference(),
            actor: f.session.clone(),
            reason_code: "CW_AUTH_REVOKED".parse().unwrap(),
        };
        assert!(check(&p, &f.authority(), &[record(12, r.clone())], now(1)).is_err());
        r.authorization_ref.record_hash = Digest::of_bytes(b"wrong");
        assert!(check(&p, &f.authority(), &[record(12, r.clone())], now(1)).is_err());
        r.authorization_ref = f.change_grant.reference();
        r.actor.session_label = Some("foreign".into());
        assert!(check(&p, &f.authority(), &[record(12, r)], now(1)).is_err());
    }
    #[test]
    fn stale_plan_policy_or_decision_sets_cannot_authorize_effects() {
        for slot in 0..3 {
            let mut f = Fixture::new(false);
            let p = f.verify().unwrap();
            let mut g = f.change_grant.record().payload().clone();
            match slot {
                0 => {
                    g.bindings.plan_ref = Some(RecordRef {
                        record_id: id(99),
                        record_hash: Digest::of_bytes(b"other"),
                    })
                }
                1 => g.policy_ref.record_hash = Digest::of_bytes(b"other"),
                _ => g.decision_refs.clear(),
            }
            f.change_grant = record(11, g);
            assert!(check(&p, &f.authority(), &[], now(1)).is_err());
        }
    }
    #[test]
    fn declared_or_foreign_sessions_cannot_issue_current_authority() {
        let f = Fixture::new(false);
        let p = f.verify().unwrap();
        let mut actor = f.session.clone();
        actor.identity_basis = ActorBasis::Declared;
        let mut view = f.authority();
        view.session = &actor;
        assert!(check(&p, &view, &[], now(1)).is_err());
        actor = f.session.clone();
        actor.session_label = Some("other-session".into());
        let mut view = f.authority();
        view.session = &actor;
        assert!(check(&p, &view, &[], now(1)).is_err());
    }
    #[test]
    fn forged_bounded_delegation_and_missing_decisions_reject() {
        let mut f = Fixture::new(false);
        let p = f.verify().unwrap();
        let mut g = f.change_grant.record().payload().clone();
        g.actor.kind = ActorKind::Application;
        f.change_grant = record(11, g);
        assert!(check(&p, &f.authority(), &[], now(1)).is_err());
        let mut f = Fixture::new(true);
        let p = f.verify().unwrap();
        let mut parent = f.run_grant.record().payload().clone();
        parent.permitted_actions = vec![AuthorityAction::ReadSource];
        f.run_grant = record(10, parent);
        assert!(check(&p, &f.authority(), &[], now(1)).is_err());
        let mut view = f.authority();
        view.decisions = &[];
        assert!(check(&p, &view, &[], now(1)).is_err());
    }
    #[test]
    fn child_cannot_predate_parent_or_come_from_another_run() {
        let mut f = Fixture::new(false);
        let p = f.verify().unwrap();
        f.run_grant = StoredRecord::new(
            RecordEnvelope::new(
                id(10),
                run_id(),
                now(2),
                None,
                f.run_grant.record().payload().clone(),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(check(&p, &f.authority(), &[], now(3)).is_err());
    }
}
