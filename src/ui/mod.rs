//! Narrow native-facing desktop bridge over the existing Coordinator and verified store.
//!
//! The webview receives typed projections only. Owner tokens and operation receipts
//! remain in the trusted Rust layer; this module never creates a second writer.

mod authority;
mod evidence;
mod history;
mod policies;
mod projection;
pub mod protocol;
mod readiness;
mod recovery;
mod verify;

pub use crate::domain::{
    event::Checkpoint,
    identity::{Digest, ProposalId, RecordRef, RelativePath, RunId},
    lifecycle::{Outcome, RunMode, Stage},
    records::{ProposalAction, ReviewDecision},
};
pub use protocol::{
    UI_VERSION, UiBinding, UiCandidateView, UiCode, UiData, UiDecision, UiDecisionStatus,
    UiCleanupAction, UiFailure, UiGate, UiHistoryItem, UiModelCall, UiModelProfile,
    UiOperation, UiOutcome, UiPlanView, UiPolicy, UiPolicyRule, UiProposal, UiReadiness,
    UiReply, UiRequest, UiRunView, UiVerification,
};

use std::{
    path::{Path, PathBuf},
    sync::Mutex,
};

/// One desktop bridge instance serializes gate decisions for its state directory.
pub struct UiBridge {
    state: PathBuf,
    decisions: Mutex<()>,
    policy_writes: Mutex<()>,
}

impl UiBridge {
    pub fn new(state: &Path) -> Result<Self, UiFailure> {
        if !state.is_absolute() {
            return Err(UiFailure::new(
                UiCode::InvalidRequest,
                "State path must be absolute",
            ));
        }
        Ok(Self {
            state: state.to_path_buf(),
            decisions: Mutex::new(()),
            policy_writes: Mutex::new(()),
        })
    }

    /// Dispatch a strict versioned request. Human decisions require an exact live binding.
    pub fn dispatch(&self, request: UiRequest) -> UiReply {
        let id = request.request_id.clone();
        let result =
            request.validate().and_then(|()| match request.operation {
                UiOperation::ReadRun { run_id } => {
                    projection::read(&self.state, run_id).map(|view| UiData::Run { view })
                }
                UiOperation::ReadHistory {} => {
                    history::list(&self.state).map(|items| UiData::History { items })
                }
                UiOperation::ReadPlan { run_id } => {
                    evidence::plan(&self.state, run_id).map(|view| UiData::Plan { view })
                }
                UiOperation::ReadCandidate { run_id } => {
                    evidence::candidate(&self.state, run_id).map(|view| UiData::Candidate { view })
                }
                UiOperation::ReadReadiness {} => {
                    readiness::read(&self.state).map(|view| UiData::Readiness { view })
                }
                UiOperation::ReadPolicies {} => {
                    policies::read(&self.state).map(|policies| UiData::Policies { policies })
                }
                UiOperation::CreatePolicy {
                    from,
                    name,
                    model_profile,
                    marker_action,
                    metadata_action,
                } => {
                    let _guard = self.policy_writes.lock().map_err(|_| {
                        UiFailure::new(UiCode::Blocked, "Policy registry unavailable")
                    })?;
                    policies::create(
                        &self.state,
                        &from,
                        &name,
                        model_profile.as_deref(),
                        marker_action,
                        metadata_action,
                    )
                    .map(|policies| UiData::Policies { policies })
                }
                UiOperation::VerifyBundle { path } => {
                    verify::read(&path).map(|view| UiData::Verification { view })
                }
                UiOperation::Decide {
                    run_id,
                    binding,
                    decision,
                } => {
                    let _guard = self.decisions.lock().map_err(|_| {
                        UiFailure::new(UiCode::Blocked, "Decision state unavailable")
                    })?;
                    authority::decide(&self.state, run_id, *binding, decision)
                }
                UiOperation::Reconcile { run_id } => {
                    let _guard = self.decisions.lock().map_err(|_| {
                        UiFailure::new(UiCode::Blocked, "Decision state unavailable")
                    })?;
                    authority::reconcile(&self.state, run_id)
                }
                UiOperation::Recover { run_id, checkpoint } => {
                    let _guard = self.decisions.lock().map_err(|_| {
                        UiFailure::new(UiCode::Blocked, "Recovery state unavailable")
                    })?;
                    recovery::close(&self.state, run_id, checkpoint)
                }
            });
        UiReply::from_result(id, result)
    }
}
