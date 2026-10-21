//! Single-request inference admission, identity rechecks and sticky stop failures.
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "Managed inference adapter qualification is pending."
    )
)]
use super::context::PreparedContext;
use crate::{
    domain::{
        identity::{IdentityError, OperationId},
        model::ModelProposal,
        profiles::ModelDefinition,
        records::ModelCallResult,
        validation::invalid,
    },
    ports::model::{ModelPort, ModelStatus},
};
pub struct Session {
    remaining: u64,
    used: std::collections::BTreeSet<OperationId>,
    quarantined: bool,
}
pub struct CallOutcome {
    pub result: ModelCallResult,
    pub proposal: Option<ModelProposal>,
    pub duration_ms: u64,
    pub termination_confirmed: bool,
}
impl Session {
    pub fn new(call_cap: u64) -> Self {
        Self {
            remaining: call_cap.min(4),
            used: Default::default(),
            quarantined: false,
        }
    }
    pub fn quarantined(&self) -> bool {
        self.quarantined
    }
    pub fn execute(
        &mut self,
        context: &PreparedContext,
        profile: &ModelDefinition,
        port: &mut (impl ModelPort + ?Sized),
        mut guard: impl FnMut() -> Result<(), IdentityError>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<CallOutcome, IdentityError> {
        if self.quarantined || self.remaining == 0 || self.used.contains(&context.request().call_id)
        {
            return Err(invalid(
                "inference session is quarantined, repeated or exhausted",
            ));
        }
        context.verify_profile(profile)?;
        guard()?;
        if cancelled() {
            return Err(invalid("model call cancelled before dispatch"));
        }
        // Charge failed identity checks and failed dispatches; no hidden retry/refund.
        self.remaining -= 1;
        self.used.insert(context.request().call_id);
        let before = port.identity(profile).and_then(|i| i.verify(profile));
        if before.is_err() {
            let stopped = port.stop_and_confirm();
            self.quarantined = !stopped;
            return Ok(CallOutcome {
                result: ModelCallResult::Unavailable,
                proposal: None,
                duration_ms: 0,
                termination_confirmed: stopped,
            });
        }
        if let Err(e) = guard() {
            self.quarantined = !port.stop_and_confirm();
            return Err(e);
        }
        let observation = port.complete(context.api(), profile, cancelled);
        let identity = if observation.status == ModelStatus::Completed {
            port.identity(profile).and_then(|i| i.verify(profile))
        } else {
            Err(invalid("model response unavailable"))
        };
        let stopped = port.stop_and_confirm();
        self.quarantined = !stopped;
        if !stopped || observation.status == ModelStatus::Uncertain {
            self.quarantined = true;
            return Ok(CallOutcome {
                result: ModelCallResult::Error,
                proposal: None,
                duration_ms: observation.duration_ms,
                termination_confirmed: false,
            });
        }
        guard()?;
        let status = if observation.status == ModelStatus::Completed
            && observation.duration_ms > profile.response_timeout_ms.get()
        {
            ModelStatus::Timeout
        } else {
            observation.status
        };
        let (result, proposal) = match status {
            ModelStatus::Completed if identity.is_ok() => match super::ollama::parse_response(
                &observation.body,
                &profile.model_name,
                context.request(),
            ) {
                Ok(p) if p.status != crate::domain::model::ProposalStatus::Unsupported => {
                    (ModelCallResult::ValidProposal, Some(p))
                }
                Ok(_) => (ModelCallResult::RejectedResponse, None),
                Err(_) => (ModelCallResult::RejectedResponse, None),
            },
            ModelStatus::Completed => (ModelCallResult::RejectedResponse, None),
            ModelStatus::Timeout => (ModelCallResult::Timeout, None),
            ModelStatus::Unavailable => (ModelCallResult::Unavailable, None),
            _ => (ModelCallResult::Error, None),
        };
        if cancelled() {
            return Err(invalid(
                "model call cancelled; returned proposal is discarded",
            ));
        }
        Ok(CallOutcome {
            result,
            proposal,
            duration_ms: observation.duration_ms,
            termination_confirmed: true,
        })
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::{
        domain::{
            identity::{Digest, WireVersion},
            model::{ModelProposal, ProposalStatus, ProposedChange},
        },
        model::context::tests::{Counter, prepare_fixture, profile},
        ports::model::{ModelIdentity, ModelObservation},
        validation::plan::tests::Fixture,
    };
    struct Port {
        body: Vec<u8>,
        identity: ModelIdentity,
        observations: u8,
        drift: bool,
        stopped: bool,
        status: ModelStatus,
        calls: u8,
        stops: u8,
    }
    impl ModelPort for Port {
        fn identity(&mut self, _: &ModelDefinition) -> Result<ModelIdentity, IdentityError> {
            self.observations += 1;
            let mut i = self.identity.clone();
            if self.drift && self.observations > 1 {
                i.model = Digest::of_bytes(b"drift");
            }
            Ok(i)
        }
        fn complete(
            &mut self,
            _: &serde_json::Value,
            _: &ModelDefinition,
            _: &mut dyn FnMut() -> bool,
        ) -> ModelObservation {
            self.calls += 1;
            ModelObservation {
                status: self.status,
                body: self.body.clone(),
                duration_ms: 12,
            }
        }
        fn stop_and_confirm(&mut self) -> bool {
            self.stops += 1;
            self.stopped
        }
    }
    fn port(p: &ModelDefinition, c: &PreparedContext) -> Port {
        let r = c.request();
        let f = &r.files[0];
        let proposal = ModelProposal {
            schema_version: WireVersion::V0_1_0,
            call_id: r.call_id,
            artifact_hash: r.artifact_hash,
            status: ProposalStatus::Proposal,
            changes: vec![ProposedChange {
                intent_ids: vec![r.intents[0].intent_id],
                path: f.path.clone(),
                before_blob_hash: f.blob_hash,
                replacement_utf8: format!("{}// extra\n", f.content_utf8),
            }],
            limitations: vec![],
        };
        Port{body:serde_json::to_vec(&serde_json::json!({"model":p.model_name,"done":true,"done_reason":"stop","message":{"role":"assistant","content":serde_json::to_string(&proposal).unwrap()}})).unwrap(),identity:ModelIdentity{model:p.model_manifest_digest,template:p.template.digest,tokenizer:p.tokenizer.digest,image:p.runtime.image_digest},observations:0,drift:false,stopped:true,status:ModelStatus::Completed,calls:0,stops:0}
    }
    #[test]
    fn model_response_requires_stable_identity_and_confirmed_whole_session_stop() {
        let f = Fixture::new();
        let p = profile(&f);
        let context = prepare_fixture(&f, &p, &mut Counter::default()).unwrap();
        for mode in 0..4 {
            let mut port = port(&p, &context);
            port.drift = mode == 1;
            port.stopped = mode != 2;
            if mode == 3 {
                port.identity.model = Digest::of_bytes(b"wrong");
            }
            let mut session = Session::new(2);
            let out = session
                .execute(&context, &p, &mut port, || Ok(()), &mut || false)
                .unwrap();
            assert_eq!(out.duration_ms, if mode == 3 { 0 } else { 12 });
            assert_eq!(port.stops, 1);
            if mode == 0 {
                assert_eq!(out.result, ModelCallResult::ValidProposal);
                assert!(out.proposal.is_some());
                assert!(out.termination_confirmed);
            } else {
                assert!(out.proposal.is_none());
            }
            assert!(
                session
                    .execute(&context, &p, &mut port, || Ok(()), &mut || false)
                    .is_err()
            );
            assert_eq!(session.quarantined(), mode == 2);
        }
    }
    #[test]
    fn timeouts_errors_cancellation_and_uncertain_stop_never_yield_proposals() {
        let f = Fixture::new();
        let p = profile(&f);
        let c = prepare_fixture(&f, &p, &mut Counter::default()).unwrap();
        for status in [
            ModelStatus::Timeout,
            ModelStatus::Unavailable,
            ModelStatus::Cancelled,
            ModelStatus::Error,
            ModelStatus::Uncertain,
        ] {
            let mut port = port(&p, &c);
            port.status = status;
            let mut session = Session::new(1);
            let out = session
                .execute(&c, &p, &mut port, || Ok(()), &mut || false)
                .unwrap();
            assert!(out.proposal.is_none());
            assert_eq!(port.stops, 1);
            assert_eq!(session.quarantined(), status == ModelStatus::Uncertain);
            assert!(
                session
                    .execute(&c, &p, &mut port, || Ok(()), &mut || false)
                    .is_err()
            );
        }
    }
    #[test]
    fn changed_profile_and_zero_budget_prevent_dispatch() {
        let f = Fixture::new();
        let p = profile(&f);
        let c = prepare_fixture(&f, &p, &mut Counter::default()).unwrap();
        let mut port = port(&p, &c);
        assert!(
            Session::new(0)
                .execute(&c, &p, &mut port, || Ok(()), &mut || false)
                .is_err()
        );
        let mut other = p.clone();
        other.model_name = "different".into();
        assert!(
            Session::new(1)
                .execute(&c, &other, &mut port, || Ok(()), &mut || false)
                .is_err()
        );
        assert_eq!(port.calls, 0);
    }
}
