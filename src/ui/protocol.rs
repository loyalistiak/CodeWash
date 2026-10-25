//! Versioned desktop messages. These types contain no control token or receipt secret.

use crate::domain::{
    event::Checkpoint,
    identity::{Digest, ProposalId, RecordRef, RelativePath, RunId},
    lifecycle::{Outcome, RunMode, Stage},
    records::{IdentityStatus, ProposalAction, ReviewDecision},
};
use serde::{Deserialize, Serialize};

pub const UI_VERSION: &str = "codewash.ui/0.2.0";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiRequest {
    pub schema_version: String,
    pub request_id: String,
    pub operation: UiOperation,
}

impl UiRequest {
    pub fn validate(&self) -> Result<(), UiFailure> {
        if self.schema_version != UI_VERSION {
            return Err(UiFailure::new(
                UiCode::InvalidRequest,
                "Unsupported UI protocol version",
            ));
        }
        if self.request_id.is_empty()
            || self.request_id.len() > 128
            || !self
                .request_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        {
            return Err(UiFailure::new(
                UiCode::InvalidRequest,
                "Invalid request identity",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum UiOperation {
    ReadRun {
        run_id: RunId,
    },
    ReadHistory {},
    ReadPlan {
        run_id: RunId,
    },
    ReadCandidate {
        run_id: RunId,
    },
    ReadReadiness {},
    ReadPolicies {},
    CreatePolicy {
        from: String,
        name: String,
        #[serde(default, deserialize_with = "crate::domain::validation::nullable")]
        model_profile: Option<String>,
        marker_action: UiCleanupAction,
        metadata_action: UiCleanupAction,
    },
    VerifyBundle {
        path: String,
    },
    Decide {
        run_id: RunId,
        binding: Box<UiBinding>,
        decision: UiDecision,
    },
    Reconcile {
        run_id: RunId,
    },
    Recover {
        run_id: RunId,
        checkpoint: Checkpoint,
    },
}

/// Full immutable binding shown to the person before one gate decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiBinding {
    pub run_id: RunId,
    pub stage: Stage,
    pub policy_ref: RecordRef,
    #[serde(deserialize_with = "crate::domain::validation::nullable")]
    pub checkpoint: Option<Checkpoint>,
    #[serde(deserialize_with = "crate::domain::validation::nullable")]
    pub artifact_hash: Option<Digest>,
    #[serde(deserialize_with = "crate::domain::validation::nullable")]
    pub plan_ref: Option<RecordRef>,
    #[serde(deserialize_with = "crate::domain::validation::nullable")]
    pub review_ref: Option<RecordRef>,
}

impl From<&crate::app::control::View> for UiBinding {
    fn from(v: &crate::app::control::View) -> Self {
        Self {
            run_id: v.run_id,
            stage: v.stage,
            policy_ref: v.policy_ref,
            checkpoint: v.checkpoint,
            artifact_hash: v.artifact_hash,
            plan_ref: v.plan_ref,
            review_ref: v.review_ref,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum UiDecision {
    AuthorizeRun {},
    ApproveChange {},
    /// Retain a proper subset of an eligible deterministic cleanup plan and
    /// derive a fresh, narrower plan. This is still a CHANGE-gate decision;
    /// it grants neither source mutation nor automatic approval of the new
    /// plan.
    PreserveSelected {
        preserve: Vec<ProposalId>,
    },
    Review {
        decision: ReviewDecision,
    },
    Export {
        destination: String,
    },
    Cancel {},
    Revoke {
        grant: RecordRef,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UiGate {
    Run,
    Change,
    Review,
    Export,
    Cancel,
    Revoke,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiRunView {
    pub run_id: RunId,
    pub mode: RunMode,
    pub stage: Stage,
    #[serde(deserialize_with = "crate::domain::validation::nullable")]
    pub outcome: Option<Outcome>,
    pub source_label: String,
    pub policy_ref: RecordRef,
    #[serde(deserialize_with = "crate::domain::validation::nullable")]
    pub predecessor_run_id: Option<RunId>,
    #[serde(deserialize_with = "crate::domain::validation::nullable")]
    pub checkpoint: Option<Checkpoint>,
    #[serde(deserialize_with = "crate::domain::validation::nullable")]
    pub active_artifact: Option<Digest>,
    #[serde(deserialize_with = "crate::domain::validation::nullable")]
    pub binding: Option<UiBinding>,
    pub allowed_gates: Vec<UiGate>,
    pub owner_online: bool,
    pub quarantined: bool,
    pub pending_decision: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiHistoryItem {
    pub run_id: RunId,
    pub mode: RunMode,
    pub source_label: String,
    pub stage: Stage,
    #[serde(deserialize_with = "crate::domain::validation::nullable")]
    pub outcome: Option<Outcome>,
    pub checkpoint: Checkpoint,
    #[serde(deserialize_with = "crate::domain::validation::nullable")]
    pub predecessor_run_id: Option<RunId>,
    pub quarantined: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiProposal {
    pub proposal_id: ProposalId,
    pub action: ProposalAction,
    pub path: RelativePath,
    pub before_hash: Digest,
    pub after_hash: Digest,
    pub finding_refs: Vec<RecordRef>,
    #[serde(deserialize_with = "crate::domain::validation::nullable")]
    pub before_utf8: Option<String>,
    #[serde(deserialize_with = "crate::domain::validation::nullable")]
    pub after_utf8: Option<String>,
    #[serde(deserialize_with = "crate::domain::validation::nullable")]
    pub withheld_reason: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiPlanView {
    pub run_id: RunId,
    pub plan_ref: RecordRef,
    pub input_artifact_hash: Digest,
    pub expected_output_artifact_hash: Digest,
    pub policy_ref: RecordRef,
    pub proposals: Vec<UiProposal>,
    pub model_call_refs: Vec<RecordRef>,
    pub model_calls: Vec<UiModelCall>,
    /// The immutable plan shape permits source-preservation selection. The
    /// desktop still requires the current live CHANGE binding before exposing
    /// a decision, and the owner validates the exact subset again.
    pub supports_selected_preservation: bool,
    pub limitations: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UiCleanupAction {
    Preserve,
    Remove,
    Block,
    HumanReview,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiModelProfile {
    pub profile_id: String,
    pub profile_version: String,
    pub profile_digest: Digest,
    pub model_name: String,
    pub model_digest: Digest,
    pub tokenizer_digest: Digest,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiModelCall {
    pub record_ref: RecordRef,
    pub serving_profile: String,
    pub model_name: String,
    #[serde(deserialize_with = "crate::domain::validation::nullable")]
    pub model_revision: Option<String>,
    #[serde(deserialize_with = "crate::domain::validation::nullable")]
    pub model_digest: Option<Digest>,
    pub identity_status: IdentityStatus,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiPolicyRule {
    pub rule_id: String,
    pub category: String,
    pub action: String,
    pub reason_code: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiPolicy {
    pub policy_id: String,
    pub configuration_digest: Digest,
    pub model_profile_id: Option<String>,
    pub model_name: Option<String>,
    pub automation_mode: String,
    pub rules: Vec<UiPolicyRule>,
    pub protected_paths: Vec<String>,
    pub max_model_calls: String,
    pub max_context_tokens: String,
    pub max_changed_files: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiCandidateView {
    pub run_id: RunId,
    pub candidate_artifact_hash: Digest,
    pub plan: UiPlanView,
    pub validation_refs: Vec<RecordRef>,
    #[serde(deserialize_with = "crate::domain::validation::nullable")]
    pub review_ref: Option<RecordRef>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiReadiness {
    pub installed_runner_profile: Option<String>,
    pub installed_model_count: usize,
    pub model_profiles: Vec<UiModelProfile>,
    pub qualification: String,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiVerification {
    pub output_artifact_hash: Digest,
    pub manifest_ref: RecordRef,
    #[serde(deserialize_with = "crate::domain::validation::nullable")]
    pub receipt_ref: Option<RecordRef>,
    pub checkpoint: Checkpoint,
    pub record_consistency: bool,
    pub source_verified: bool,
    pub receipt_verified: bool,
    pub full_history_replayable: bool,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum UiData {
    Run {
        view: UiRunView,
    },
    History {
        items: Vec<UiHistoryItem>,
    },
    Plan {
        view: UiPlanView,
    },
    Candidate {
        view: UiCandidateView,
    },
    Policies {
        policies: Vec<UiPolicy>,
    },
    Readiness {
        view: UiReadiness,
    },
    Verification {
        view: UiVerification,
    },
    Decision {
        status: UiDecisionStatus,
        view: UiRunView,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UiDecisionStatus {
    Committed,
    Pending,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UiCode {
    InvalidRequest,
    InvalidEvidence,
    StaleView,
    Pending,
    EffectUncertain,
    OwnerUnavailable,
    Blocked,
    RecoveryRequired,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiFailure {
    pub code: UiCode,
    pub message: String,
}

impl UiFailure {
    pub fn new(code: UiCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(
    tag = "status",
    rename_all = "SCREAMING_SNAKE_CASE",
    deny_unknown_fields
)]
pub enum UiOutcome {
    Success { data: Box<UiData> },
    Error { error: UiFailure },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiReply {
    pub schema_version: String,
    pub request_id: String,
    pub outcome: UiOutcome,
}

impl UiReply {
    pub fn from_result(request_id: String, result: Result<UiData, UiFailure>) -> Self {
        let outcome = match result {
            Ok(data) => UiOutcome::Success {
                data: Box::new(data),
            },
            Err(error) => UiOutcome::Error { error },
        };
        Self {
            schema_version: UI_VERSION.into(),
            request_id,
            outcome,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{app::control::View, domain::identity::RecordId};

    #[test]
    fn policy_studio_requests_accept_only_the_typed_cleanup_actions() {
        let request = serde_json::from_value::<UiRequest>(serde_json::json!({
            "schema_version": UI_VERSION,
            "request_id": "desktop-policy-1",
            "operation": {
                "kind": "CREATE_POLICY",
                "from": "approved-cleanup",
                "name": "local-refactor",
                "model_profile": null,
                "marker_action": "REMOVE",
                "metadata_action": "HUMAN_REVIEW"
            }
        }))
        .unwrap();
        request.validate().unwrap();

        let invalid = serde_json::from_value::<UiRequest>(serde_json::json!({
            "schema_version": UI_VERSION,
            "request_id": "desktop-policy-2",
            "operation": {
                "kind": "CREATE_POLICY",
                "from": "approved-cleanup",
                "name": "unsafe",
                "model_profile": null,
                "marker_action": "TRANSFORM",
                "metadata_action": "REMOVE"
            }
        }));
        assert!(invalid.is_err());
    }

    #[test]
    fn full_binding_rejects_each_stale_authority_component() {
        let reference = RecordRef {
            record_id: RecordId::from_random_bytes([2; 16]),
            record_hash: Digest::of_bytes(b"policy"),
        };
        let view = View {
            run_id: RunId::from_random_bytes([1; 16]),
            stage: Stage::AwaitingReview,
            policy_ref: reference,
            checkpoint: Some(
                serde_json::from_value(serde_json::json!({
                    "sequence": "1",
                    "event_hash": Digest::of_bytes(b"checkpoint")
                }))
                .unwrap(),
            ),
            artifact_hash: Some(Digest::of_bytes(b"candidate")),
            plan_ref: Some(reference),
            review_ref: None,
            summary: "Review the candidate".into(),
        };
        let bound = UiBinding::from(&view);

        let mut changed = view.clone();
        changed.policy_ref.record_hash = Digest::of_bytes(b"other-policy");
        assert_ne!(bound, UiBinding::from(&changed));

        changed = view.clone();
        changed.checkpoint = Some(
            serde_json::from_value(serde_json::json!({
                "sequence": "2",
                "event_hash": Digest::of_bytes(b"new-checkpoint")
            }))
            .unwrap(),
        );
        assert_ne!(bound, UiBinding::from(&changed));

        changed = view.clone();
        changed.plan_ref = None;
        assert_ne!(bound, UiBinding::from(&changed));

        changed = view.clone();
        changed.artifact_hash = Some(Digest::of_bytes(b"other-candidate"));
        assert_ne!(bound, UiBinding::from(&changed));

        changed = view;
        changed.review_ref = Some(reference);
        assert_ne!(bound, UiBinding::from(&changed));
    }
}
