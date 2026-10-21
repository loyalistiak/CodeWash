//! Current grant checks immediately before controlled effects.
//!
//! Serialize revocation, intent, private staging, and promotion under one run
//! lock. The journal adapter must already own the cross-process writer lease.
//! Uncertain intent/promotion poisons this coordinator until explicit recovery.
#![expect(dead_code, reason = "Foreground coordinator composition is pending.")]
use crate::{
    domain::{
        identity::{IdentityError, OperationId, RecordId, RecordRef, RunId, Timestamp, UInt},
        lifecycle::Stage,
        records::{
            Actor, ComponentIdentity, RevocationPayload, StoredRecord, TransformationOutcome,
            TransformationPayload,
        },
    },
    policy::grants::{self, AuthorityView},
    ports::store::{MutationIntent, MutationJournal},
    wash::plan::VerifiedPlan,
    workspace::staging::{Candidate, StageError, StagingRoot},
};
use std::sync::Mutex;

pub struct TimeObservation {
    pub wall: Timestamp,
    pub elapsed_ms: UInt,
}

struct State {
    last_wall: Timestamp,
    last_elapsed: UInt,
    changed_files: u64,
    replacement_bytes: u64,
    quarantined: bool,
}
pub struct MutationCoordinator {
    run_id: RunId,
    run_ref: RecordRef,
    session: Actor,
    state: Mutex<State>,
}
#[derive(Debug)]
pub enum MutationError {
    Blocked(IdentityError),
    Failed(StageError),
    Incomplete,
}
pub struct AppliedRevision {
    pub candidate: Candidate,
    pub transformation: StoredRecord<TransformationPayload>,
}
pub struct MutationMetadata {
    pub operation_id: OperationId,
    pub record_id: RecordId,
    pub applier: ComponentIdentity,
}
impl MutationCoordinator {
    pub fn new(
        run: &StoredRecord<crate::domain::records::RunPayload>,
        session: Actor,
    ) -> Result<Self, IdentityError> {
        run.verify()?;
        if run.record().payload().requested_by != session
            || session.kind != crate::domain::records::ActorKind::Human
            || session.identity_basis != crate::domain::records::ActorBasis::LocalSession
        {
            return Err(IdentityError::InvalidDocument(
                "coordinator session does not own this run",
            ));
        }
        Ok(Self {
            run_id: run.record().run_id(),
            run_ref: run.reference(),
            session,
            state: Mutex::new(State {
                last_wall: run.record().recorded_at(),
                last_elapsed: UInt::new(0),
                changed_files: 0,
                replacement_bytes: 0,
                quarantined: false,
            }),
        })
    }
    fn observe(
        state: &mut State,
        observation: &TimeObservation,
        view: &AuthorityView<'_>,
    ) -> Result<(), IdentityError> {
        if state.quarantined
            || observation.wall < state.last_wall
            || observation.elapsed_ms < state.last_elapsed
        {
            state.quarantined = true;
            return Err(IdentityError::InvalidDocument(
                "clock rollback or quarantined mutation session",
            ));
        }
        state.last_wall = observation.wall;
        state.last_elapsed = observation.elapsed_ms;
        let origin = view.run.record().recorded_at().unix_millis();
        let mut deadline = view.run.record().payload().limits.deadline_at;
        for grant in [view.run_grant, view.change_grant] {
            if let Some(expiry) = grant.record().payload().valid_until {
                deadline = deadline.min(expiry);
            }
        }
        let duration = (deadline.unix_millis() - origin).min(i128::from(
            view.policy
                .record()
                .payload()
                .configuration()
                .budget_caps
                .max_run_runtime_ms
                .get(),
        ));
        if i128::from(observation.elapsed_ms.get()) >= duration {
            return Err(IdentityError::InvalidDocument(
                "monotonic run deadline reached",
            ));
        }
        Ok(())
    }
    fn recheck(
        state: &mut State,
        plan: &VerifiedPlan,
        view: &AuthorityView<'_>,
        journal: &mut impl MutationJournal,
        operation: OperationId,
        observed: &TimeObservation,
    ) -> Result<(), MutationError> {
        let result = Self::observe(state, observed, view).and_then(|_| {
            let revoked = journal
                .revocations()
                .inspect_err(|_| state.quarantined = true)?;
            grants::check(plan, view, &revoked, observed.wall).map(|_| ())
        });
        if let Err(error) = result {
            if journal.abort(operation).is_err() || state.quarantined {
                state.quarantined = true;
                return Err(MutationError::Incomplete);
            }
            return Err(MutationError::Blocked(error));
        }
        Ok(())
    }
    pub fn revoke(
        &self,
        journal: &mut impl MutationJournal,
        revocation: &StoredRecord<RevocationPayload>,
    ) -> Result<(), MutationError> {
        let mut state = self.state.lock().map_err(|_| MutationError::Incomplete)?;
        if state.quarantined {
            return Err(MutationError::Incomplete);
        }
        revocation
            .verify_reference(&revocation.reference(), self.run_id)
            .map_err(MutationError::Blocked)?;
        if revocation.record().payload().actor != self.session {
            return Err(MutationError::Blocked(IdentityError::InvalidDocument(
                "revocation is not from the owning session",
            )));
        }
        if journal.append_revocation(revocation).is_err() {
            state.quarantined = true;
            return Err(MutationError::Incomplete);
        }
        Ok(())
    }
    pub fn apply(
        &self,
        plan: &VerifiedPlan,
        view: &AuthorityView<'_>,
        root: &StagingRoot,
        journal: &mut impl MutationJournal,
        metadata: MutationMetadata,
        mut clock: impl FnMut() -> TimeObservation,
    ) -> Result<AppliedRevision, MutationError> {
        let MutationMetadata {
            operation_id,
            record_id,
            applier,
        } = metadata;
        let mut state = self.state.lock().map_err(|_| MutationError::Incomplete)?;
        if state.quarantined {
            return Err(MutationError::Incomplete);
        }
        if plan.run_id() != self.run_id
            || plan.run_ref() != self.run_ref
            || view.session != &self.session
        {
            return Err(MutationError::Blocked(IdentityError::InvalidDocument(
                "stale run or session",
            )));
        }
        let checkpoint = journal.checkpoint().map_err(MutationError::Blocked)?;
        if checkpoint.run_id != self.run_id
            || checkpoint.stage != Stage::Transforming
            || checkpoint.active_artifact
                != Some(plan.plan().record().payload().input_artifact_hash)
            || checkpoint.unfinished_operation.is_some()
            || checkpoint.applied_files.get() != state.changed_files
            || checkpoint.applied_replacement_bytes.get() != state.replacement_bytes
        {
            return Err(MutationError::Blocked(IdentityError::InvalidDocument(
                "mutation is outside its current stage or candidate",
            )));
        }
        let observed = clock();
        Self::observe(&mut state, &observed, view).map_err(MutationError::Blocked)?;
        let revoked = journal.revocations().map_err(MutationError::Blocked)?;
        let permit =
            grants::check(plan, view, &revoked, observed.wall).map_err(MutationError::Blocked)?;
        let total_files = state
            .changed_files
            .checked_add(plan.changed_files())
            .ok_or(MutationError::Blocked(IdentityError::InvalidUInt))?;
        let total_bytes = state
            .replacement_bytes
            .checked_add(plan.replacement_bytes())
            .ok_or(MutationError::Blocked(IdentityError::InvalidUInt))?;
        let caps = &view.policy.record().payload().configuration().budget_caps;
        if total_files > caps.max_changed_files.get()
            || total_bytes > caps.max_replacement_bytes.get()
        {
            return Err(MutationError::Blocked(IdentityError::InvalidDocument(
                "cumulative mutation caps exceeded",
            )));
        }
        let intent = MutationIntent {
            operation_id,
            run_id: self.run_id,
            run_ref: self.run_ref,
            capture_ref: plan.capture_ref(),
            plan_ref: plan.plan().reference(),
            authorization_ref: permit.grant_ref(),
            parent_authorization_ref: view.run_grant.reference(),
            decision_refs: plan.decision_refs().to_vec(),
            input_hash: plan.plan().record().payload().input_artifact_hash,
            expected_hash: plan.manifest().digest().map_err(MutationError::Blocked)?,
            changed_files: UInt::new(plan.changed_files()),
            replacement_bytes: UInt::new(plan.replacement_bytes()),
        };
        if journal.begin(&intent, state.last_wall).is_err() {
            state.quarantined = true;
            return Err(MutationError::Incomplete);
        }
        let observed = clock();
        Self::recheck(&mut state, plan, view, journal, operation_id, &observed)?;
        let pending = journal.checkpoint().map_err(|_| {
            state.quarantined = true;
            MutationError::Incomplete
        })?;
        if pending.unfinished_operation != Some(operation_id)
            || pending.active_artifact != Some(intent.input_hash)
            || pending.stage != Stage::Transforming
            || pending.run_id != self.run_id
        {
            state.quarantined = true;
            return Err(MutationError::Incomplete);
        }
        let candidate = match root.stage(operation_id, plan) {
            Ok(c) => c,
            Err(e) => {
                if journal.abort(operation_id).is_err() {
                    state.quarantined = true;
                    return Err(MutationError::Incomplete);
                }
                return Err(MutationError::Failed(e));
            }
        };
        if let Err(error) = candidate.verify() {
            if journal.abort(operation_id).is_err() {
                state.quarantined = true;
                return Err(MutationError::Incomplete);
            }
            return Err(MutationError::Failed(error));
        }
        let checkpoint = journal.checkpoint().map_err(|_| {
            state.quarantined = true;
            MutationError::Incomplete
        })?;
        if checkpoint.active_artifact != Some(intent.input_hash)
            || checkpoint.stage != Stage::Transforming
            || checkpoint.run_id != self.run_id
            || checkpoint.unfinished_operation != Some(operation_id)
            || checkpoint.applied_files.get() != state.changed_files
            || checkpoint.applied_replacement_bytes.get() != state.replacement_bytes
        {
            state.quarantined = true;
            return Err(MutationError::Incomplete);
        }
        let observed = clock();
        Self::recheck(&mut state, plan, view, journal, operation_id, &observed)?;
        let mut proposal_ids: Vec<_> = plan
            .plan()
            .record()
            .payload()
            .proposals
            .iter()
            .map(|p| p.proposal_id)
            .collect();
        proposal_ids.sort();
        let payload = TransformationPayload {
            operation_id,
            plan_ref: intent.plan_ref,
            authorization_ref: intent.authorization_ref,
            input_artifact_hash: intent.input_hash,
            expected_output_artifact_hash: intent.expected_hash,
            actual_output_artifact_hash: Some(intent.expected_hash),
            outcome: TransformationOutcome::Applied,
            proposal_ids,
            applier,
            error_code: None,
        };
        let record = crate::domain::records::RecordEnvelope::new(
            record_id,
            self.run_id,
            observed.wall,
            None,
            payload,
        )
        .and_then(StoredRecord::new)
        .map_err(|_| {
            state.quarantined = true;
            MutationError::Incomplete
        })?;
        let final_observation = clock();
        Self::recheck(
            &mut state,
            plan,
            view,
            journal,
            operation_id,
            &final_observation,
        )?;
        if journal.promote(&record, &candidate).is_err() {
            state.quarantined = true;
            return Err(MutationError::Incomplete);
        }
        let after = journal.checkpoint().map_err(|_| {
            state.quarantined = true;
            MutationError::Incomplete
        })?;
        if after.active_artifact != Some(intent.expected_hash)
            || after.run_id != self.run_id
            || after.stage != Stage::Validating
            || after.unfinished_operation.is_some()
            || after.applied_files.get() != total_files
            || after.applied_replacement_bytes.get() != total_bytes
        {
            state.quarantined = true;
            return Err(MutationError::Incomplete);
        }
        state.changed_files = total_files;
        state.replacement_bytes = total_bytes;
        Ok(AppliedRevision {
            candidate,
            transformation: record,
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::{
        domain::{identity::Digest, records::RevocationPayload},
        ports::store::WriterCheckpoint,
        wash::plan::tests::{AFTER, Fixture, component, id, now, operation, record},
    };
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};
    use std::{
        cell::Cell,
        collections::BTreeSet,
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Temp {
        root: PathBuf,
        source: PathBuf,
        state: PathBuf,
    }
    impl Temp {
        fn new(f: &Fixture) -> Self {
            let root = loop {
                let p = std::env::temp_dir().join(format!(
                    "codewash-flow-test-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                match fs::DirBuilder::new().mode(0o700).create(&p) {
                    Ok(()) => break p,
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("{e}"),
                }
            };
            let source = root.join("source");
            let state = root.join("state");
            for p in [&source, &state] {
                fs::DirBuilder::new().mode(0o700).create(p).unwrap();
            }
            let hash = f.plan.record().payload().proposals[0].before_blob_hash;
            fs::write(source.join("a.rs"), &f.blobs[&hash]).unwrap();
            Self {
                root,
                source,
                state,
            }
        }
        fn staging(&self) -> StagingRoot {
            StagingRoot::new(&self.state, &self.source).unwrap()
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            fn writable(path: &std::path::Path) {
                let Ok(m) = fs::symlink_metadata(path) else {
                    return;
                };
                if m.is_dir() {
                    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
                    if let Ok(entries) = fs::read_dir(path) {
                        for e in entries.flatten() {
                            writable(&e.path());
                        }
                    }
                }
            }
            writable(&self.root);
            let _ = fs::remove_dir_all(&self.root);
        }
    }
    struct Journal {
        run: RunId,
        active: Digest,
        stage: Stage,
        revoked: Vec<StoredRecord<RevocationPayload>>,
        reads: Cell<usize>,
        inject: Option<StoredRecord<RevocationPayload>>,
        events: Vec<&'static str>,
        operations: BTreeSet<OperationId>,
        pending: Option<OperationId>,
        pending_files: UInt,
        pending_bytes: UInt,
        applied_files: UInt,
        applied_bytes: UInt,
        fail_begin: bool,
        fail_promote: bool,
        commit_then_error: bool,
        fail_abort: bool,
    }
    impl Journal {
        fn new(f: &Fixture) -> Self {
            Self {
                run: f.run.record().run_id(),
                active: f.input.digest().unwrap(),
                stage: Stage::Transforming,
                revoked: vec![],
                reads: Cell::new(0),
                inject: None,
                events: vec![],
                operations: BTreeSet::new(),
                pending: None,
                pending_files: UInt::new(0),
                pending_bytes: UInt::new(0),
                applied_files: UInt::new(0),
                applied_bytes: UInt::new(0),
                fail_begin: false,
                fail_promote: false,
                commit_then_error: false,
                fail_abort: false,
            }
        }
    }
    impl MutationJournal for Journal {
        fn checkpoint(&self) -> Result<WriterCheckpoint, IdentityError> {
            Ok(WriterCheckpoint {
                run_id: self.run,
                stage: self.stage,
                active_artifact: Some(self.active),
                unfinished_operation: self.pending,
                applied_files: self.applied_files,
                applied_replacement_bytes: self.applied_bytes,
            })
        }
        fn revocations(&self) -> Result<Vec<StoredRecord<RevocationPayload>>, IdentityError> {
            self.reads.set(self.reads.get() + 1);
            let mut v = self.revoked.clone();
            if self.reads.get() > 2
                && let Some(r) = &self.inject
            {
                v.push(r.clone());
            }
            Ok(v)
        }
        fn begin(&mut self, i: &MutationIntent, _at: Timestamp) -> Result<(), IdentityError> {
            if self.fail_begin {
                return Err(IdentityError::InvalidDocument(
                    "injected intent uncertainty",
                ));
            }
            if !self.operations.insert(i.operation_id)
                || i.run_id != self.run
                || i.input_hash != self.active
            {
                return Err(IdentityError::InvalidDocument("duplicate or stale intent"));
            }
            assert_ne!(i.authorization_ref, i.parent_authorization_ref);
            assert!(self.pending.is_none());
            self.pending = Some(i.operation_id);
            self.pending_files = i.changed_files;
            self.pending_bytes = i.replacement_bytes;
            self.events.push("intent");
            Ok(())
        }
        fn promote(
            &mut self,
            r: &StoredRecord<TransformationPayload>,
            candidate: &Candidate,
        ) -> Result<(), IdentityError> {
            assert!(self.operations.contains(&r.record().payload().operation_id));
            assert!(candidate.verify().is_ok());
            if self.fail_promote {
                return Err(IdentityError::InvalidDocument(
                    "injected promotion uncertainty",
                ));
            }
            self.events.push("promote");
            self.active = candidate.manifest().digest()?;
            self.stage = Stage::Validating;
            self.pending = None;
            self.applied_files = UInt::new(self.applied_files.get() + self.pending_files.get());
            self.applied_bytes = UInt::new(self.applied_bytes.get() + self.pending_bytes.get());
            if self.commit_then_error {
                return Err(IdentityError::InvalidDocument(
                    "commit acknowledgement lost",
                ));
            }
            Ok(())
        }
        fn abort(&mut self, _: OperationId) -> Result<(), IdentityError> {
            if self.fail_abort {
                return Err(IdentityError::InvalidDocument("abort unconfirmed"));
            }
            self.events.push("abort");
            self.pending = None;
            Ok(())
        }
        fn append_revocation(
            &mut self,
            r: &StoredRecord<RevocationPayload>,
        ) -> Result<(), IdentityError> {
            self.revoked.push(r.clone());
            self.events.push("revoke");
            Ok(())
        }
    }
    fn metadata(n: u8) -> MutationMetadata {
        MutationMetadata {
            operation_id: operation(n),
            record_id: id(n + 1),
            applier: component(),
        }
    }
    fn clock() -> impl FnMut() -> TimeObservation {
        let mut n = 0;
        move || {
            n += 1;
            TimeObservation {
                wall: now(n),
                elapsed_ms: UInt::new(n as u64),
            }
        }
    }
    fn revoke(f: &Fixture) -> StoredRecord<RevocationPayload> {
        record(
            12,
            RevocationPayload {
                authorization_ref: f.change_grant.reference(),
                actor: f.session.clone(),
                reason_code: "CW_AUTH_REVOKED".parse().unwrap(),
            },
        )
    }

    #[test]
    fn real_private_staging_removes_marker_preserves_notice_and_original() {
        for bounded in [false, true] {
            let f = Fixture::new(bounded);
            let verified = f.verify().unwrap();
            let temp = Temp::new(&f);
            let original = fs::read(temp.source.join("a.rs")).unwrap();
            let before = fs::metadata(temp.source.join("a.rs")).unwrap();
            let coordinator = MutationCoordinator::new(&f.run, f.session.clone()).unwrap();
            let mut journal = Journal::new(&f);
            let applied = coordinator
                .apply(
                    &verified,
                    &f.authority(),
                    &temp.staging(),
                    &mut journal,
                    metadata(30),
                    clock(),
                )
                .unwrap();
            assert_eq!(
                fs::read(applied.candidate.path().join("a.rs")).unwrap(),
                AFTER
            );
            assert_eq!(fs::read(temp.source.join("a.rs")).unwrap(), original);
            assert_eq!(
                fs::metadata(temp.source.join("a.rs")).unwrap().ino(),
                before.ino()
            );
            assert_eq!(
                fs::metadata(applied.candidate.path().join("a.rs"))
                    .unwrap()
                    .nlink(),
                1
            );
            assert_eq!(journal.events, vec!["intent", "promote"]);
            assert_eq!(journal.active, f.expected.digest().unwrap());
            assert_eq!(
                applied.transformation.record().payload().outcome,
                TransformationOutcome::Applied
            );
            assert_eq!(
                applied
                    .transformation
                    .record()
                    .payload()
                    .actual_output_artifact_hash,
                Some(journal.active)
            );
        }
    }
    #[test]
    fn committed_revocation_blocks_before_any_staging_effect() {
        let f = Fixture::new(false);
        let v = f.verify().unwrap();
        let temp = Temp::new(&f);
        let coordinator = MutationCoordinator::new(&f.run, f.session.clone()).unwrap();
        let mut journal = Journal::new(&f);
        coordinator.revoke(&mut journal, &revoke(&f)).unwrap();
        assert!(matches!(
            coordinator.apply(
                &v,
                &f.authority(),
                &temp.staging(),
                &mut journal,
                metadata(30),
                clock()
            ),
            Err(MutationError::Blocked(_))
        ));
        assert_eq!(journal.events, vec!["revoke"]);
        assert_eq!(fs::read_dir(&temp.state).unwrap().count(), 0);
    }
    #[test]
    fn authority_is_rechecked_after_staging_before_candidate_promotion() {
        let f = Fixture::new(false);
        let v = f.verify().unwrap();
        let temp = Temp::new(&f);
        let coordinator = MutationCoordinator::new(&f.run, f.session.clone()).unwrap();
        let mut journal = Journal::new(&f);
        journal.inject = Some(revoke(&f));
        assert!(matches!(
            coordinator.apply(
                &v,
                &f.authority(),
                &temp.staging(),
                &mut journal,
                metadata(30),
                clock()
            ),
            Err(MutationError::Blocked(_))
        ));
        assert_eq!(journal.events, vec!["intent", "abort"]);
        assert_eq!(journal.active, f.input.digest().unwrap());
        assert_eq!(fs::read_dir(&temp.state).unwrap().count(), 1);
    }
    #[test]
    fn uncertain_intent_or_commit_quarantines_the_coordinator() {
        for fault in 0..3 {
            let f = Fixture::new(false);
            let v = f.verify().unwrap();
            let temp = Temp::new(&f);
            let coordinator = MutationCoordinator::new(&f.run, f.session.clone()).unwrap();
            let mut journal = Journal::new(&f);
            match fault {
                0 => journal.fail_begin = true,
                1 => journal.fail_promote = true,
                _ => journal.commit_then_error = true,
            }
            assert!(matches!(
                coordinator.apply(
                    &v,
                    &f.authority(),
                    &temp.staging(),
                    &mut journal,
                    metadata(30),
                    clock()
                ),
                Err(MutationError::Incomplete)
            ));
            let before = journal.events.len();
            assert!(matches!(
                coordinator.apply(
                    &v,
                    &f.authority(),
                    &temp.staging(),
                    &mut journal,
                    metadata(32),
                    clock()
                ),
                Err(MutationError::Incomplete)
            ));
            assert_eq!(journal.events.len(), before);
        }
    }
    #[test]
    fn stage_collision_aborts_without_overwrite_or_promotion() {
        let f = Fixture::new(false);
        let v = f.verify().unwrap();
        let temp = Temp::new(&f);
        let existing = temp.state.join(operation(30).to_string());
        fs::create_dir(&existing).unwrap();
        fs::write(existing.join("sentinel"), b"keep").unwrap();
        let coordinator = MutationCoordinator::new(&f.run, f.session.clone()).unwrap();
        let mut journal = Journal::new(&f);
        assert!(matches!(
            coordinator.apply(
                &v,
                &f.authority(),
                &temp.staging(),
                &mut journal,
                metadata(30),
                clock()
            ),
            Err(MutationError::Failed(_))
        ));
        assert_eq!(fs::read(existing.join("sentinel")).unwrap(), b"keep");
        assert_eq!(journal.events, vec!["intent", "abort"]);
        assert_eq!(journal.active, f.input.digest().unwrap());
    }
    #[test]
    fn rollback_or_monotonic_expiry_prevents_promotion_even_with_stalled_wall_clock() {
        for fault in 0..3 {
            let f = Fixture::new(false);
            let v = f.verify().unwrap();
            let temp = Temp::new(&f);
            let coordinator = MutationCoordinator::new(&f.run, f.session.clone()).unwrap();
            let mut journal = Journal::new(&f);
            let mut n = 0;
            let observed = || {
                n += 1;
                if n == 1 {
                    TimeObservation {
                        wall: now(10),
                        elapsed_ms: UInt::new(10),
                    }
                } else {
                    match fault {
                        0 => TimeObservation {
                            wall: now(9),
                            elapsed_ms: UInt::new(11),
                        },
                        1 => TimeObservation {
                            wall: now(10),
                            elapsed_ms: UInt::new(60000),
                        },
                        _ => TimeObservation {
                            wall: now(11),
                            elapsed_ms: UInt::new(9),
                        },
                    }
                }
            };
            assert!(
                coordinator
                    .apply(
                        &v,
                        &f.authority(),
                        &temp.staging(),
                        &mut journal,
                        metadata(30),
                        observed
                    )
                    .is_err()
            );
            assert!(!journal.events.contains(&"promote"));
            assert_eq!(journal.active, f.input.digest().unwrap());
        }
    }
    #[test]
    fn expiry_during_candidate_verification_blocks_final_promotion() {
        let f = Fixture::new(false);
        let v = f.verify().unwrap();
        let temp = Temp::new(&f);
        let coordinator = MutationCoordinator::new(&f.run, f.session.clone()).unwrap();
        let mut journal = Journal::new(&f);
        let mut n = 0;
        let c = || {
            n += 1;
            let millis = if n >= 3 { 60000 } else { n };
            TimeObservation {
                wall: now(millis),
                elapsed_ms: UInt::new(millis as u64),
            }
        };
        assert!(matches!(
            coordinator.apply(
                &v,
                &f.authority(),
                &temp.staging(),
                &mut journal,
                metadata(30),
                c
            ),
            Err(MutationError::Blocked(_))
        ));
        assert_eq!(journal.events, vec!["intent", "abort"]);
        assert_eq!(journal.active, f.input.digest().unwrap());
        assert_eq!(fs::read_dir(&temp.state).unwrap().count(), 1);
    }

    #[test]
    fn stage_and_active_artifact_must_match_the_verified_plan() {
        for fault in 0..2 {
            let f = Fixture::new(false);
            let v = f.verify().unwrap();
            let temp = Temp::new(&f);
            let coordinator = MutationCoordinator::new(&f.run, f.session.clone()).unwrap();
            let mut journal = Journal::new(&f);
            if fault == 0 {
                journal.stage = Stage::Planning;
            } else {
                journal.active = Digest::of_bytes(b"other");
            }
            assert!(matches!(
                coordinator.apply(
                    &v,
                    &f.authority(),
                    &temp.staging(),
                    &mut journal,
                    metadata(30),
                    clock()
                ),
                Err(MutationError::Blocked(_))
            ));
            assert!(journal.events.is_empty());
        }
    }
    #[test]
    fn staging_rejects_source_overlap_and_nonprivate_roots() {
        let f = Fixture::new(false);
        let temp = Temp::new(&f);
        assert!(StagingRoot::new(&temp.source, &temp.source).is_err());
        fs::set_permissions(&temp.state, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(StagingRoot::new(&temp.state, &temp.source).is_err());
    }
    #[test]
    fn prior_unfinished_work_or_inconsistent_usage_cannot_resume_as_a_fresh_session() {
        for fault in 0..2 {
            let f = Fixture::new(false);
            let v = f.verify().unwrap();
            let temp = Temp::new(&f);
            let coordinator = MutationCoordinator::new(&f.run, f.session.clone()).unwrap();
            let mut journal = Journal::new(&f);
            if fault == 0 {
                journal.pending = Some(operation(99));
            } else {
                journal.applied_files = UInt::new(1);
            }
            assert!(matches!(
                coordinator.apply(
                    &v,
                    &f.authority(),
                    &temp.staging(),
                    &mut journal,
                    metadata(30),
                    clock()
                ),
                Err(MutationError::Blocked(_))
            ));
            assert!(journal.events.is_empty());
        }
    }

    #[test]
    fn coordinator_requires_verified_human_local_session() {
        let mut f = Fixture::new(false);
        let mut p = f.run.record().payload().clone();
        p.requested_by.identity_basis = crate::domain::records::ActorBasis::Declared;
        f.run = record(1, p);
        assert!(
            MutationCoordinator::new(&f.run, f.run.record().payload().requested_by.clone())
                .is_err()
        );
    }

    fn sqlite_batch(f: &Fixture) -> crate::evidence::journal::EvidenceBatch {
        use crate::{
            domain::{
                policy::{AutomationMode, tests::configuration},
                records::PolicyPayload,
            },
            evidence::journal::{EvidenceBatch, RecordObject},
        };
        let mut cfg = configuration();
        cfg.budget_caps.max_files = UInt::new(10);
        cfg.budget_caps.max_input_bytes = UInt::new(4096);
        cfg.budget_caps.max_changed_files = UInt::new(2);
        cfg.budget_caps.max_replacement_bytes = UInt::new(4096);
        cfg.budget_caps.max_run_runtime_ms = UInt::new(60000);
        if f.policy.record().payload().configuration().automation.mode == AutomationMode::Bounded {
            cfg.automation.mode = AutomationMode::Bounded;
            cfg.automation.automatic_rule_ids = vec!["remove-marker".into()];
        }
        let root = record(
            2,
            PolicyPayload::new("root".into(), "1".into(), cfg).unwrap(),
        );
        assert_eq!(root.reference(), f.compiled.root());
        let mut records = vec![
            RecordObject::new(&root).unwrap(),
            RecordObject::new(&f.policy).unwrap(),
            RecordObject::new(&f.run).unwrap(),
            RecordObject::new(&f.capture).unwrap(),
            RecordObject::new(&f.plan).unwrap(),
            RecordObject::new(&f.run_grant).unwrap(),
            RecordObject::new(&f.change_grant).unwrap(),
        ];
        records.extend(f.findings.iter().map(|r| RecordObject::new(r).unwrap()));
        records.extend(f.decisions.iter().map(|r| RecordObject::new(r).unwrap()));
        records.sort_by_key(|r| r.reference().record_id);
        EvidenceBatch {
            records,
            manifests: vec![f.input.clone(), f.expected.clone()],
            blobs: f.blobs.clone(),
        }
    }
    fn sqlite_create(
        root: &std::path::Path,
        f: &Fixture,
    ) -> crate::evidence::sqlite::SqliteJournal {
        use crate::{
            domain::{
                event::{EventBody, EventData, EventType, StoredEvent},
                identity::EventId,
                lifecycle::{RunMode, Transition},
            },
            evidence::sqlite::SqliteJournal,
        };
        let batch = sqlite_batch(f);
        let refs = batch.records.iter().map(|r| r.reference()).collect();
        let mut events: Vec<StoredEvent> = vec![];
        let mut add = |event_type, record_refs, transition| {
            let e = StoredEvent::new(
                EventBody::new(
                    f.run.record().run_id(),
                    EventId::from_random_bytes([100 + events.len() as u8; 16]),
                    now(0),
                    events.last().map(|e| e.checkpoint()),
                    EventData {
                        event_type,
                        operation_id: None,
                        record_refs,
                        transition,
                    },
                )
                .unwrap(),
            )
            .unwrap();
            events.push(e);
        };
        add(EventType::StateChanged, vec![], Some(Transition::initial()));
        add(EventType::RecordsAdded, refs, None);
        let mut previous = Stage::Preparing;
        for next in [
            Stage::Capturing,
            Stage::Analyzing,
            Stage::Planning,
            Stage::AwaitingAuthorization,
            Stage::Transforming,
        ] {
            add(
                EventType::StateChanged,
                vec![],
                Some(Transition::new(Some(previous), next, None, None).unwrap()),
            );
            previous = next;
        }
        let expected = events.last().unwrap().checkpoint();
        SqliteJournal::create(
            root,
            f.run.record().run_id(),
            RunMode::Wash,
            batch,
            events,
            expected,
        )
        .unwrap()
    }
    fn sqlite_intent(f: &Fixture, op: OperationId) -> MutationIntent {
        MutationIntent {
            operation_id: op,
            run_id: f.run.record().run_id(),
            run_ref: f.run.reference(),
            capture_ref: f.capture.reference(),
            plan_ref: f.plan.reference(),
            authorization_ref: f.change_grant.reference(),
            parent_authorization_ref: f.run_grant.reference(),
            decision_refs: f.decisions.iter().map(|d| d.reference()).collect(),
            input_hash: f.input.digest().unwrap(),
            expected_hash: f.expected.digest().unwrap(),
            changed_files: UInt::new(1),
            replacement_bytes: UInt::new(AFTER.len() as u64),
        }
    }
    #[test]
    fn sqlite_roundtrip_commits_candidate_usage_records_and_events_atomically() {
        use crate::{
            domain::{event::EventType, lifecycle::Outcome},
            evidence::sqlite::SqliteJournal,
        };
        for bounded in [false, true] {
            let f = Fixture::new(bounded);
            let temp = Temp::new(&f);
            let original = fs::read(temp.source.join("a.rs")).unwrap();
            let mut store = sqlite_create(&temp.state, &f);
            let anchor = store.view().unwrap().journal;
            let coordinator = MutationCoordinator::new(&f.run, f.session.clone()).unwrap();
            let applied = coordinator
                .apply(
                    &f.verify().unwrap(),
                    &f.authority(),
                    &temp.staging(),
                    &mut store,
                    metadata(30),
                    clock(),
                )
                .unwrap();
            let view = store.view().unwrap();
            assert_eq!(view.writer.stage, Stage::Validating);
            assert_eq!(
                view.writer.active_artifact,
                Some(f.expected.digest().unwrap())
            );
            assert_eq!(view.writer.applied_files.get(), 1);
            assert_eq!(
                view.writer.applied_replacement_bytes.get(),
                AFTER.len() as u64
            );
            assert!(view.writer.unfinished_operation.is_none());
            assert_eq!(
                store
                    .record::<TransformationPayload>(applied.transformation.reference())
                    .unwrap(),
                applied.transformation
            );
            assert_eq!(fs::read(temp.source.join("a.rs")).unwrap(), original);
            assert_eq!(
                fs::read(applied.candidate.path().join("a.rs")).unwrap(),
                AFTER
            );
            drop(store);
            let reopened = SqliteJournal::open(&temp.state, Some(anchor)).unwrap();
            let closed = reopened.view().unwrap();
            assert_eq!(closed.outcome, Some(Outcome::Incomplete));
            assert!(closed.quarantined);
            assert_eq!(closed.writer.active_artifact, view.writer.active_artifact);
            assert_eq!(closed.writer.applied_files, view.writer.applied_files);
            assert_eq!(
                reopened
                    .events()
                    .unwrap()
                    .iter()
                    .filter(|e| e.event().event_type() == EventType::MutationCompleted)
                    .count(),
                1
            );
            drop(reopened);
            let again = SqliteJournal::open(&temp.state, None).unwrap();
            assert_eq!(again.view().unwrap(), closed);
        }
    }
    #[test]
    fn sqlite_intent_uses_checked_coordinator_time_and_rejects_expired_authority() {
        let f = Fixture::new(false);
        let temp = Temp::new(&f);
        let mut store = sqlite_create(&temp.state, &f);
        let intent = sqlite_intent(&f, operation(30));
        let before = store.view().unwrap();
        for at in [now(-1), f.run.record().payload().limits.deadline_at] {
            assert!(store.begin(&intent, at).is_err());
            assert_eq!(store.view().unwrap(), before);
        }
        store.begin(&intent, now(1)).unwrap();
        let events = store.events().unwrap();
        let event = events
            .iter()
            .find(|e| e.event().event_type() == crate::domain::event::EventType::MutationIntent)
            .unwrap();
        assert_eq!(event.event().recorded_at(), now(1));
    }
    #[test]
    fn sqlite_confirmed_abort_keeps_prior_candidate_and_zero_usage() {
        use crate::evidence::sqlite::SqliteJournal;
        let f = Fixture::new(false);
        let temp = Temp::new(&f);
        let mut store = sqlite_create(&temp.state, &f);
        let intent = sqlite_intent(&f, operation(30));
        store.begin(&intent, now(1)).unwrap();
        assert_eq!(
            store.checkpoint().unwrap().unfinished_operation,
            Some(intent.operation_id)
        );
        store.abort(intent.operation_id).unwrap();
        assert!(store.checkpoint().unwrap().unfinished_operation.is_none());
        assert!(store.abort(intent.operation_id).is_err());
        assert_eq!(
            store.checkpoint().unwrap().active_artifact,
            Some(intent.input_hash)
        );
        assert_eq!(store.checkpoint().unwrap().applied_files.get(), 0);
        drop(store);
        let reopened = SqliteJournal::open(&temp.state, None).unwrap();
        assert_eq!(
            reopened.checkpoint().unwrap().active_artifact,
            Some(intent.input_hash)
        );
    }
    #[test]
    fn sqlite_writer_lease_rejects_another_owner_without_quarantining_store() {
        use crate::evidence::sqlite::SqliteJournal;
        let f = Fixture::new(false);
        let temp = Temp::new(&f);
        let store = sqlite_create(&temp.state, &f);
        assert!(SqliteJournal::open(&temp.state, None).is_err());
        assert!(!temp.state.join("QUARANTINED").exists());
        assert!(store.view().is_ok());
        let status = sqlite_child(&temp, "probe");
        assert_eq!(status.code(), Some(87));
        assert!(store.view().is_ok());
        drop(store);
        assert!(SqliteJournal::open(&temp.state, None).is_ok());
    }
    #[test]
    fn sqlite_precommit_failure_rolls_back_transformation_completion_and_projection() {
        use crate::{
            domain::event::EventType,
            evidence::sqlite::{Fault, SqliteJournal},
        };
        let f = Fixture::new(false);
        let temp = Temp::new(&f);
        let mut store = sqlite_create(&temp.state, &f);
        store.inject(Fault::BeforeCommit);
        let coordinator = MutationCoordinator::new(&f.run, f.session.clone()).unwrap();
        assert!(matches!(
            coordinator.apply(
                &f.verify().unwrap(),
                &f.authority(),
                &temp.staging(),
                &mut store,
                metadata(30),
                clock()
            ),
            Err(MutationError::Incomplete)
        ));
        let view = store.view().unwrap();
        assert_eq!(view.writer.active_artifact, Some(f.input.digest().unwrap()));
        assert_eq!(view.writer.applied_files.get(), 0);
        assert_eq!(view.writer.unfinished_operation, Some(operation(30)));
        assert!(
            !store
                .events()
                .unwrap()
                .iter()
                .any(|e| e.event().event_type() == EventType::MutationCompleted)
        );
        drop(store);
        let reopened = SqliteJournal::open(&temp.state, None).unwrap();
        assert!(reopened.view().unwrap().quarantined);
    }
    #[test]
    fn sqlite_lost_acknowledgement_preserves_single_committed_promotion() {
        use crate::{
            domain::event::EventType,
            evidence::sqlite::{Fault, SqliteJournal},
        };
        let f = Fixture::new(false);
        let temp = Temp::new(&f);
        let mut store = sqlite_create(&temp.state, &f);
        store.inject(Fault::AfterCommit);
        let coordinator = MutationCoordinator::new(&f.run, f.session.clone()).unwrap();
        assert!(matches!(
            coordinator.apply(
                &f.verify().unwrap(),
                &f.authority(),
                &temp.staging(),
                &mut store,
                metadata(30),
                clock()
            ),
            Err(MutationError::Incomplete)
        ));
        assert_eq!(
            store.checkpoint().unwrap().active_artifact,
            Some(f.expected.digest().unwrap())
        );
        drop(store);
        let reopened = SqliteJournal::open(&temp.state, None).unwrap();
        let v = reopened.view().unwrap();
        assert_eq!(v.writer.active_artifact, Some(f.expected.digest().unwrap()));
        assert_eq!(v.writer.applied_files.get(), 1);
        assert!(v.quarantined);
        assert_eq!(
            reopened
                .events()
                .unwrap()
                .iter()
                .filter(|e| e.event().event_type() == EventType::MutationCompleted)
                .count(),
            1
        );
    }
    #[test]
    fn sqlite_revocation_is_durable_and_blocks_before_mutation_intent() {
        use crate::evidence::sqlite::SqliteJournal;
        let f = Fixture::new(false);
        let temp = Temp::new(&f);
        let mut store = sqlite_create(&temp.state, &f);
        let coordinator = MutationCoordinator::new(&f.run, f.session.clone()).unwrap();
        coordinator.revoke(&mut store, &revoke(&f)).unwrap();
        assert!(matches!(
            coordinator.apply(
                &f.verify().unwrap(),
                &f.authority(),
                &temp.staging(),
                &mut store,
                metadata(30),
                clock()
            ),
            Err(MutationError::Blocked(_))
        ));
        assert!(!temp.state.join(operation(30).to_string()).exists());
        assert!(store.checkpoint().unwrap().unfinished_operation.is_none());
        drop(store);
        let reopened = SqliteJournal::open(&temp.state, None).unwrap();
        assert_eq!(reopened.revocations().unwrap(), vec![revoke(&f)]);
    }
    #[test]
    fn sqlite_rejects_duplicate_intents_and_forged_usage() {
        let f = Fixture::new(false);
        let temp = Temp::new(&f);
        let mut store = sqlite_create(&temp.state, &f);
        let mut i = sqlite_intent(&f, operation(30));
        i.changed_files = UInt::new(0);
        assert!(store.begin(&i, now(1)).is_err());
        i.changed_files = UInt::new(1);
        store.begin(&i, now(1)).unwrap();
        assert!(store.begin(&i, now(1)).is_err());
        store.abort(i.operation_id).unwrap();
        assert!(store.begin(&i, now(1)).is_err());
    }
    #[test]
    fn sqlite_refuses_immutable_rebinding_and_unresolved_prerequisites() {
        use crate::{
            domain::records::AuthorizationPayload,
            evidence::journal::{EvidenceBatch, RecordObject},
        };
        let f = Fixture::new(false);
        let temp = Temp::new(&f);
        let mut store = sqlite_create(&temp.state, &f);
        let before = store.view().unwrap();
        let mut payload = f.change_grant.record().payload().clone();
        payload.actor.subject = "different".into();
        let replacement = record(11, payload);
        assert!(
            store
                .prepare(EvidenceBatch {
                    records: vec![RecordObject::new(&replacement).unwrap()],
                    ..Default::default()
                })
                .is_err()
        );
        let mut payload: AuthorizationPayload = f.change_grant.record().payload().clone();
        payload.policy_ref.record_id = id(99);
        let unresolved = record(22, payload);
        assert!(
            store
                .prepare(EvidenceBatch {
                    records: vec![RecordObject::new(&unresolved).unwrap()],
                    ..Default::default()
                })
                .is_err()
        );
        assert_eq!(store.view().unwrap(), before);
    }
    #[test]
    fn sqlite_recovery_rejects_record_event_projection_schema_and_edge_tampering() {
        use crate::evidence::sqlite::SqliteJournal;
        for statement in [
            "UPDATE records SET hash='sha256:0000000000000000000000000000000000000000000000000000000000000000' WHERE id=(SELECT min(id) FROM records)",
            "DELETE FROM events WHERE sequence=(SELECT max(sequence) FROM events)",
            "UPDATE meta SET projection=x'7b7d'",
            "PRAGMA user_version=2",
            "DELETE FROM record_edges WHERE rowid=(SELECT min(rowid) FROM record_edges)",
        ] {
            let f = Fixture::new(false);
            let temp = Temp::new(&f);
            let store = sqlite_create(&temp.state, &f);
            drop(store);
            let db = rusqlite::Connection::open(temp.state.join("journal.sqlite")).unwrap();
            db.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
            db.execute_batch(statement).unwrap();
            drop(db);
            assert!(
                SqliteJournal::open(&temp.state, None).is_err(),
                "{statement}"
            );
            assert!(temp.state.join("QUARANTINED").is_file());
        }
    }
    #[test]
    fn sqlite_recovery_rejects_missing_corrupt_or_linked_blob_bytes() {
        use crate::evidence::sqlite::SqliteJournal;
        for mode in 0..3 {
            let f = Fixture::new(false);
            let temp = Temp::new(&f);
            let store = sqlite_create(&temp.state, &f);
            drop(store);
            let hash = f.plan.record().payload().proposals[0].before_blob_hash;
            let p = temp
                .state
                .join("blobs")
                .join(hash.to_string().replace("sha256:", ""));
            match mode {
                0 => fs::remove_file(&p).unwrap(),
                1 => {
                    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
                    fs::write(&p, b"tampered").unwrap();
                    fs::set_permissions(&p, fs::Permissions::from_mode(0o400)).unwrap();
                }
                _ => fs::hard_link(&p, temp.root.join("alias")).unwrap(),
            }
            assert!(SqliteJournal::open(&temp.state, None).is_err());
            assert!(temp.state.join("QUARANTINED").is_file());
        }
    }
    #[test]
    fn sqlite_recovery_checks_independent_prefix_checkpoint() {
        use crate::{domain::event::Checkpoint, evidence::sqlite::SqliteJournal};
        let f = Fixture::new(false);
        let temp = Temp::new(&f);
        let store = sqlite_create(&temp.state, &f);
        let view = store.view().unwrap();
        drop(store);
        let wrong = Checkpoint::new(
            view.journal.sequence(),
            Digest::of_bytes(b"wrong checkpoint"),
        )
        .unwrap();
        assert!(SqliteJournal::open(&temp.state, Some(wrong)).is_err());
    }
    #[test]
    fn sqlite_foreign_keys_and_unique_positions_reject_conflicting_sql_writes() {
        let f = Fixture::new(false);
        let temp = Temp::new(&f);
        let store = sqlite_create(&temp.state, &f);
        let db = rusqlite::Connection::open(temp.state.join("journal.sqlite")).unwrap();
        db.execute_batch("PRAGMA foreign_keys=ON").unwrap();
        assert!(
            db.execute_batch(
                "UPDATE records SET hash='different' WHERE id=(SELECT min(id) FROM records)"
            )
            .is_err()
        );
        assert!(
            db.execute_batch("INSERT INTO events SELECT * FROM events LIMIT 1")
                .is_err()
        );
        drop(db);
        assert!(store.view().is_ok());
    }
    #[test]
    fn sqlite_detects_exact_intent_and_usage_projection_tampering() {
        use crate::evidence::sqlite::SqliteJournal;
        for target in ["intent", "usage"] {
            let f = Fixture::new(false);
            let temp = Temp::new(&f);
            let mut store = sqlite_create(&temp.state, &f);
            store
                .begin(&sqlite_intent(&f, operation(30)), now(1))
                .unwrap();
            drop(store);
            let db = rusqlite::Connection::open(temp.state.join("journal.sqlite")).unwrap();
            if target == "intent" {
                let bytes: Vec<u8> = db
                    .query_row("SELECT body FROM intents", [], |r| r.get(0))
                    .unwrap();
                let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                value["changed_files"] = "0".into();
                db.execute(
                    "UPDATE intents SET body=?1",
                    rusqlite::params![serde_json::to_vec(&value).unwrap()],
                )
                .unwrap();
            } else {
                let bytes: Vec<u8> = db
                    .query_row("SELECT projection FROM meta", [], |r| r.get(0))
                    .unwrap();
                let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                value["writer"]["applied_files"] = "1".into();
                db.execute(
                    "UPDATE meta SET projection=?1",
                    rusqlite::params![serde_json::to_vec(&value).unwrap()],
                )
                .unwrap();
            }
            drop(db);
            assert!(SqliteJournal::open(&temp.state, None).is_err());
            assert!(temp.state.join("QUARANTINED").exists());
        }
    }
    #[test]
    fn sqlite_rejects_revoked_intent_and_unpaired_validation_transition() {
        use crate::{
            domain::{
                event::{EventData, EventType},
                lifecycle::{RunMode, Transition},
            },
            evidence::journal::{self, History},
        };
        let f = Fixture::new(false);
        let temp = Temp::new(&f);
        let mut store = sqlite_create(&temp.state, &f);
        store.append_revocation(&revoke(&f)).unwrap();
        assert!(
            store
                .begin(&sqlite_intent(&f, operation(30)), now(1))
                .is_err()
        );
        let batch = sqlite_batch(&f);
        let mut h = History {
            run_id: f.run.record().run_id(),
            mode: RunMode::Wash,
            records: batch
                .records
                .into_iter()
                .map(|r| (r.reference().record_id, r))
                .collect(),
            manifests: batch
                .manifests
                .into_iter()
                .map(|m| (m.digest().unwrap(), m))
                .collect(),
            intents: Default::default(),
            events: store.events().unwrap(),
        };
        h.records.insert(
            id(12),
            crate::evidence::journal::RecordObject::new(&revoke(&f)).unwrap(),
        );
        journal::append(
            &mut h,
            EventData {
                event_type: EventType::StateChanged,
                operation_id: None,
                record_refs: vec![],
                transition: Some(
                    Transition::new(Some(Stage::Transforming), Stage::Validating, None, None)
                        .unwrap(),
                ),
            },
            now(0),
        )
        .unwrap();
        assert!(h.replay().is_err());
    }
    fn sqlite_child(temp: &Temp, mode: &str) -> std::process::ExitStatus {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "app::authorization::tests::sqlite_process_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CODEWASH_SQLITE_TEST_ROOT", &temp.state)
            .env("CODEWASH_SQLITE_TEST_MODE", mode)
            .spawn()
            .unwrap();
        if mode == "probe" {
            return child.wait().unwrap();
        }
        let timeout = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !temp.state.join("test-crash-boundary").exists() {
            assert!(
                child.try_wait().unwrap().is_none(),
                "crash helper exited before reaching boundary"
            );
            if std::time::Instant::now() >= timeout {
                let _ = child.kill();
                let _ = child.wait();
                panic!("crash helper did not reach boundary");
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        child.kill().unwrap();
        child.wait().unwrap()
    }
    #[test]
    fn sqlite_process_child() {
        use crate::evidence::sqlite::{Fault, SqliteJournal};
        let Ok(mode) = std::env::var("CODEWASH_SQLITE_TEST_MODE") else {
            return;
        };
        let root = PathBuf::from(std::env::var_os("CODEWASH_SQLITE_TEST_ROOT").unwrap());
        if mode == "probe" {
            assert!(SqliteJournal::open(&root, None).is_err());
            std::process::exit(87);
        }
        let f = Fixture::new(false);
        let mut store = sqlite_create(&root, &f);
        if mode == "intent" {
            store.inject(Fault::ExitAfterIntent);
            store
                .begin(&sqlite_intent(&f, operation(30)), now(1))
                .unwrap();
            unreachable!();
        }
        store.inject(if mode == "uncommitted" {
            Fault::ExitBeforePromotionCommit
        } else {
            Fault::ExitAfterPromotionCommit
        });
        let source = root.parent().unwrap().join("source");
        let staging = StagingRoot::new(&root, &source).unwrap();
        let coordinator = MutationCoordinator::new(&f.run, f.session.clone()).unwrap();
        coordinator
            .apply(
                &f.verify().unwrap(),
                &f.authority(),
                &staging,
                &mut store,
                metadata(30),
                clock(),
            )
            .unwrap();
        unreachable!();
    }
    #[test]
    fn sqlite_actual_process_exits_recover_without_replaying_mutation() {
        use crate::{
            domain::{event::EventType, lifecycle::Outcome, records::RecoveryPayload},
            evidence::sqlite::SqliteJournal,
        };
        for mode in ["intent", "uncommitted", "committed"] {
            let f = Fixture::new(false);
            let temp = Temp::new(&f);
            let original = fs::read(temp.source.join("a.rs")).unwrap();
            let status = sqlite_child(&temp, mode);
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(status.signal(), Some(9), "{mode}");
            let mut reopened = SqliteJournal::open(&temp.state, None).unwrap();
            let view = reopened.view().unwrap();
            assert_eq!(view.outcome, Some(Outcome::Incomplete));
            assert!(view.quarantined);
            assert_eq!(view.writer.stage, Stage::Terminal);
            let committed = mode == "committed";
            assert_eq!(
                view.writer.active_artifact,
                Some(if committed {
                    f.expected.digest().unwrap()
                } else {
                    f.input.digest().unwrap()
                })
            );
            assert_eq!(view.writer.applied_files.get(), u64::from(committed));
            assert!(
                reopened
                    .begin(&sqlite_intent(&f, operation(40)), now(1))
                    .is_err()
            );
            let events = reopened.events().unwrap();
            assert_eq!(
                events
                    .iter()
                    .filter(|e| e.event().event_type() == EventType::MutationCompleted)
                    .count(),
                usize::from(committed)
            );
            if !committed {
                let event = events
                    .iter()
                    .find(|e| e.event().event_type() == EventType::RecoveryRecorded)
                    .unwrap();
                let observation: StoredRecord<RecoveryPayload> =
                    reopened.record(event.event().record_refs()[0]).unwrap();
                assert_eq!(
                    observation.record().payload().disposition,
                    crate::domain::records::RecoveryDisposition::Unknown
                );
                assert!(
                    observation
                        .record()
                        .payload()
                        .observed_artifact_hash
                        .is_none()
                );
            }
            assert_eq!(fs::read(temp.source.join("a.rs")).unwrap(), original);
            assert_eq!(
                temp.state.join(operation(30).to_string()).exists(),
                mode != "intent"
            );
            let end = view.journal;
            drop(reopened);
            let again = SqliteJournal::open(&temp.state, Some(end)).unwrap();
            assert_eq!(again.view().unwrap(), view);
        }
    }

    #[test]
    fn candidate_verification_rejects_symlinks_hardlinks_extra_files_and_writes() {
        for kind in 0..4 {
            let f = Fixture::new(false);
            let v = f.verify().unwrap();
            let temp = Temp::new(&f);
            let candidate = temp.staging().stage(operation(30), &v).unwrap();
            let path = candidate.path().join("a.rs");
            fs::set_permissions(candidate.path(), fs::Permissions::from_mode(0o700)).unwrap();
            match kind {
                0 => {
                    fs::remove_file(&path).unwrap();
                    symlink(temp.source.join("a.rs"), &path).unwrap();
                }
                1 => {
                    let other = temp.root.join("shared");
                    fs::write(&other, AFTER).unwrap();
                    fs::set_permissions(&other, fs::Permissions::from_mode(0o400)).unwrap();
                    fs::remove_file(&path).unwrap();
                    fs::hard_link(other, &path).unwrap();
                }
                2 => {
                    fs::write(candidate.path().join("extra"), b"x").unwrap();
                }
                _ => {
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
                }
            }
            fs::set_permissions(candidate.path(), fs::Permissions::from_mode(0o500)).unwrap();
            assert!(candidate.verify().is_err());
        }
    }
}
