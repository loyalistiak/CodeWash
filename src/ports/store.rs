//! Atomic evidence append, verified reads, and writer ownership.
//!
//! A production implementation must hold the exclusive run writer lease, make
//! intent and prerequisite records/manifests durable before returning, and commit
//! APPLIED + MUTATION_COMPLETED + candidate projection atomically. Method names
//! are obligations, not proof of SQLite/filesystem qualification.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "Foreground store composition is pending.")
)]
use crate::{
    domain::{
        identity::{Digest, IdentityError, OperationId, RecordRef, RunId, Timestamp, UInt},
        lifecycle::Stage,
        records::{RevocationPayload, StoredRecord, TransformationPayload},
    },
    workspace::staging::Candidate,
};

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutationIntent {
    pub operation_id: OperationId,
    pub run_id: RunId,
    pub run_ref: RecordRef,
    pub capture_ref: RecordRef,
    pub plan_ref: RecordRef,
    pub authorization_ref: RecordRef,
    pub parent_authorization_ref: RecordRef,
    pub decision_refs: Vec<RecordRef>,
    pub input_hash: Digest,
    pub expected_hash: Digest,
    pub changed_files: UInt,
    pub replacement_bytes: UInt,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriterCheckpoint {
    pub run_id: RunId,
    pub stage: Stage,
    pub active_artifact: Digest,
    pub unfinished_operation: Option<OperationId>,
    pub applied_files: UInt,
    pub applied_replacement_bytes: UInt,
}
pub trait MutationJournal {
    fn checkpoint(&self) -> Result<WriterCheckpoint, IdentityError>;
    fn revocations(&self) -> Result<Vec<StoredRecord<RevocationPayload>>, IdentityError>;
    /// Commit the immutable grant, plan, decisions, and their dependency closure;
    /// The supplied time is the Coordinator's checked clock observation.
    /// delegated CHANGE also records its exact parent RUN grant in RECORDS_ADDED.
    fn begin(&mut self, intent: &MutationIntent, at: Timestamp) -> Result<(), IdentityError>;
    /// Atomically close the intent, account applied usage, promote the candidate,
    /// and journal the transition to VALIDATING with its bound evidence.
    fn promote(
        &mut self,
        applied: &StoredRecord<TransformationPayload>,
        candidate: &Candidate,
    ) -> Result<(), IdentityError>;
    /// Confirm a known unsuccessful mutation with no candidate promotion.
    fn abort(&mut self, operation: OperationId) -> Result<(), IdentityError>;
    fn append_revocation(
        &mut self,
        revocation: &StoredRecord<RevocationPayload>,
    ) -> Result<(), IdentityError>;
}
