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
            || checkpoint.active_artifact != plan.plan().record().payload().input_artifact_hash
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
        if journal.begin(&intent).is_err() {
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
            || pending.active_artifact != intent.input_hash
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
        if checkpoint.active_artifact != intent.input_hash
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
        if after.active_artifact != intent.expected_hash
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
                active_artifact: self.active,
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
        fn begin(&mut self, i: &MutationIntent) -> Result<(), IdentityError> {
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
