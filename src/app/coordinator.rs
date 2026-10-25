//! Capture, deterministic WASH, exact review and explicit verified export.
//!
//! Capture immutable source, persist a proposed plan, then require current
//! CHANGE authority before private staging. Passing isolated checks lead to an
//! explicit human review and separately authorized source/evidence publication.
//! Managed inference supplies typed proposals through the same policy gates.
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "Some application entry points are exercised only by contract tests."
    )
)]
use super::{
    authorization::{
        AppliedRevision, MutationCoordinator, MutationError, MutationMetadata, TimeObservation,
    },
    budget::RunBudget,
};
use crate::{
    analysis::{self, Analysis, AnalysisLimits, DetectorPack},
    domain::{
        error::BuiltinReason,
        event::{EventData, EventType},
        identity::{
            Digest, IdentityError, OperationId, ProposalId, RecordId, RecordRef, Timestamp, UInt,
        },
        lifecycle::{Outcome, RunMode, Stage, Transition},
        policy::Action,
        records::{
            Actor, ActorBasis, ActorKind, AuthorityAction, AuthorizationPayload, CapturePayload,
            ComponentIdentity, FindingPayload, GrantKind, PolicyPayload, RecordEnvelope,
            ReviewPayload, RevocationPayload, RunPayload, StoredRecord,
        },
    },
    evidence::{
        journal::{self, EvidenceBatch, History, RecordObject},
        sqlite::SqliteJournal,
    },
    policy::{
        compile::CompiledPolicy,
        evaluate::Gate,
        grants::{self, AuthorityView},
    },
    ports::store::MutationJournal,
    wash::plan::{self, BuiltCleanupPlan, CleanupRequest},
    workspace::{
        capture::{self, CaptureLimits, CapturedSource},
        staging::StagingRoot,
    },
};
use std::{cell::RefCell, collections::BTreeMap, path::Path};
fn invalid(s: &'static str) -> IdentityError {
    IdentityError::InvalidDocument(s)
}
pub struct SourceRequest<'a> {
    pub source: &'a Path,
    pub evidence_root: &'a Path,
    pub run: &'a StoredRecord<RunPayload>,
    pub session: &'a Actor,
    pub compiled: &'a CompiledPolicy,
    pub policy: &'a StoredRecord<PolicyPayload>,
    pub policy_sources: &'a [StoredRecord<PolicyPayload>],
    pub pack: &'a DetectorPack,
    pub capture_limits: CaptureLimits,
    pub analysis_limits: AnalysisLimits,
}
pub struct Inspection {
    pub source: CapturedSource,
    pub analysis: Analysis,
    pub capture: StoredRecord<CapturePayload>,
    pub findings: Vec<StoredRecord<FindingPayload>>,
    pub journal: SqliteJournal,
}
fn state_event(
    h: &mut History,
    from: Option<Stage>,
    to: Stage,
    at: Timestamp,
) -> Result<(), IdentityError> {
    let transition = if from.is_none() {
        Transition::initial()
    } else {
        Transition::new(from, to, None, None)
            .map_err(|_| invalid("invalid inspection lifecycle transition"))?
    };
    journal::append(
        h,
        EventData {
            event_type: EventType::StateChanged,
            operation_id: None,
            record_refs: vec![],
            transition: Some(transition),
        },
        at,
    )?;
    Ok(())
}
fn add_event(
    h: &mut History,
    records: &[RecordObject],
    at: Timestamp,
) -> Result<(), IdentityError> {
    let mut refs = records
        .iter()
        .map(RecordObject::reference)
        .collect::<Vec<_>>();
    refs.sort_by_key(|r| r.record_id);
    journal::append(
        h,
        EventData {
            event_type: EventType::RecordsAdded,
            operation_id: None,
            record_refs: refs,
            transition: None,
        },
        at,
    )?;
    Ok(())
}
pub fn inspect(
    r: SourceRequest<'_>,
    clock: impl FnMut() -> TimeObservation,
) -> Result<Inspection, IdentityError> {
    inspect_controlled(r, clock, || false)
}
pub fn inspect_controlled(
    r: SourceRequest<'_>,
    mut clock: impl FnMut() -> TimeObservation,
    mut cancelled: impl FnMut() -> bool,
) -> Result<Inspection, IdentityError> {
    let budget = RefCell::new(RunBudget::new(r.run, r.policy)?);
    let mut result = capture_run(
        None,
        &r,
        RunMode::Inspect,
        None,
        &budget,
        &mut clock,
        &mut cancelled,
    )?;
    result.journal.finish_inspection(budget.borrow().at())?;
    Ok(result)
}
/// Retain the exact request and policy before authority waits or source reads.
pub fn prepare_source(r: &SourceRequest<'_>) -> Result<SqliteJournal, IdentityError> {
    r.run.verify()?;
    let run_id = r.run.record().run_id();
    r.policy
        .verify_reference(&r.run.record().payload().policy_ref, run_id)?;
    if r.run.record().payload().requested_by != *r.session
        || r.session.kind != ActorKind::Human
        || r.session.identity_basis != ActorBasis::LocalSession
        || r.policy.record().payload().configuration() != r.compiled.configuration()
    {
        return Err(invalid("preparing request identity or policy differs"));
    }
    let mut records = r
        .policy_sources
        .iter()
        .map(RecordObject::new)
        .collect::<Result<Vec<_>, _>>()?;
    records.push(RecordObject::new(r.policy)?);
    records.push(RecordObject::new(r.run)?);
    let mut h = History {
        run_id,
        mode: r.run.record().payload().mode,
        records: BTreeMap::new(),
        manifests: BTreeMap::new(),
        intents: BTreeMap::new(),
        events: vec![],
    };
    let at = r.run.record().recorded_at();
    state_event(&mut h, None, Stage::Preparing, at)?;
    add_event(&mut h, &records, at)?;
    let checkpoint = h
        .events
        .last()
        .ok_or(invalid("preparing checkpoint missing"))?
        .checkpoint();
    SqliteJournal::create(
        r.evidence_root,
        run_id,
        h.mode,
        EvidenceBatch {
            records,
            ..Default::default()
        },
        h.events,
        checkpoint,
    )
}
fn capture_run(
    preparing: Option<SqliteJournal>,
    r: &SourceRequest<'_>,
    mode: RunMode,
    run_grant: Option<&StoredRecord<AuthorizationPayload>>,
    budget: &RefCell<RunBudget>,
    clock: &mut impl FnMut() -> TimeObservation,
    cancelled: &mut impl FnMut() -> bool,
) -> Result<Inspection, IdentityError> {
    r.run.verify()?;
    let request = r.run.record().payload();
    let run_id = r.run.record().run_id();
    r.policy.verify_reference(&request.policy_ref, run_id)?;
    if request.mode != mode
        || request.requested_by != *r.session
        || r.session.kind != ActorKind::Human
        || r.session.identity_basis != ActorBasis::LocalSession
        || r.policy.record().payload().configuration() != r.compiled.configuration()
    {
        return Err(invalid(
            "capture requires the owning explicit local request and exact effective policy",
        ));
    }
    let cfg = r.policy.record().payload().configuration();
    if request.limits.max_files > cfg.budget_caps.max_files
        || request.limits.max_input_bytes > cfg.budget_caps.max_input_bytes
    {
        return Err(invalid("inspection limits exceed effective policy"));
    }
    let source = r
        .source
        .canonicalize()
        .map_err(|_| invalid("inspection source cannot be resolved"))?;
    let evidence = r
        .evidence_root
        .canonicalize()
        .map_err(|_| invalid("inspection evidence root cannot be resolved"))?;
    if source.starts_with(&evidence) || evidence.starts_with(&source) {
        return Err(invalid("inspection source and evidence must be disjoint"));
    }
    let mut store = match preparing {
        Some(store) => store,
        None => prepare_source(r)?,
    };
    let history = store.history()?;
    if history.run_id != run_id
        || history.resolve(r.run.reference()).is_err()
        || store.view()?.writer.stage != Stage::Preparing
    {
        return Err(invalid("preparing journal differs from source request"));
    }
    let mut guard = || {
        budget
            .borrow_mut()
            .observe(clock(), cancelled())
            .map_err(|stop| stop.error())?;
        if let Some(grant) = run_grant {
            check_run_grant(r, grant, budget.borrow().at())?;
        }
        Ok(())
    };
    if let Err(error) = guard() {
        let (outcome, reason) = budget
            .borrow()
            .stopped()
            .map_or((Outcome::Blocked, BuiltinReason::AuthExpired), |stop| {
                (stop.outcome(), stop.reason())
            });
        store.stop_source(outcome, reason.into(), budget.borrow().at())?;
        return Err(error);
    }
    let limits = CaptureLimits {
        max_files: r
            .capture_limits
            .max_files
            .min(request.limits.max_files.get()),
        max_bytes: r
            .capture_limits
            .max_bytes
            .min(request.limits.max_input_bytes.get()),
        max_entries: r.capture_limits.max_entries,
        max_depth: r.capture_limits.max_depth,
    };
    store.begin_capture(run_grant, budget.borrow().at())?;
    let captured = (|| {
        let source = capture::capture(r.source, &request.requested_scope, &limits, &mut guard)?;
        guard()?;
        let capture_at = budget.borrow().at();
        let capture = source.record(
            run_id,
            RecordId::from_random_bytes(journal::random_bytes()?),
            capture_at,
        )?;
        let capture_object = RecordObject::new(&capture)?;
        let mut records = vec![capture_object];
        let analysis = analysis::analyze(&source, r.pack, &r.analysis_limits, &mut guard)?;
        guard()?;
        let analysis_at = budget.borrow().at();
        let findings = analysis
            .findings()
            .iter()
            .map(|f| {
                StoredRecord::new(RecordEnvelope::new(
                    RecordId::from_random_bytes(journal::random_bytes()?),
                    run_id,
                    analysis_at,
                    None,
                    f.payload().clone(),
                )?)
            })
            .collect::<Result<Vec<_>, IdentityError>>()?;
        let finding_objects = findings
            .iter()
            .map(RecordObject::new)
            .collect::<Result<Vec<_>, _>>()?;
        records.extend(finding_objects);
        let mut blobs = source.blobs().clone();
        blobs.insert(r.pack.digest(), r.pack.bytes().to_vec());
        // Keep detector data in the verified attachment inventory, separate from
        // the source manifest. Missing pack bytes then invalidate store read-back.
        let pack_manifest = crate::domain::artifact::ArtifactManifest::new(vec![
            crate::domain::artifact::Entry::from_bytes(
                "detector-pack.json".parse()?,
                r.pack.bytes(),
                false,
            ),
        ])?;
        Ok::<_, IdentityError>((
            source,
            analysis,
            capture,
            findings,
            EvidenceBatch {
                records,
                manifests: vec![pack_manifest],
                blobs,
            },
        ))
    })();
    let (source, analysis, capture, findings, mut batch) = match captured {
        Ok(result) => result,
        Err(error) => {
            let (outcome, reason) = budget
                .borrow()
                .stopped()
                .map_or((Outcome::Failed, BuiltinReason::OperationFailed), |stop| {
                    (stop.outcome(), stop.reason())
                });
            store.stop_source(outcome, reason.into(), budget.borrow().at())?;
            return Err(error);
        }
    };
    batch.manifests.push(source.manifest().clone());
    store.complete_capture(batch, budget.borrow().at())?;
    if let Err(error) = guard() {
        if mode == RunMode::Wash {
            close_wash(
                &mut store,
                &budget.borrow(),
                Outcome::Blocked,
                BuiltinReason::AuthExpired,
            )?;
        }
        return Err(error);
    }
    Ok(Inspection {
        source,
        analysis,
        capture,
        findings,
        journal: store,
    })
}

fn check_run_grant(
    r: &SourceRequest<'_>,
    grant: &StoredRecord<AuthorizationPayload>,
    at: Timestamp,
) -> Result<(), IdentityError> {
    grant.verify_reference(&grant.reference(), r.run.record().run_id())?;
    let p = grant.record().payload();
    if r.run.record().payload().mode != RunMode::Wash
        || p.grant_kind != GrantKind::Run
        || p.actor != *r.session
        || p.run_request_ref != r.run.reference()
        || p.policy_ref != r.policy.reference()
        || !p.permitted_actions.contains(&AuthorityAction::ReadSource)
        || grant.record().recorded_at() < r.run.record().recorded_at()
        || grant.record().recorded_at() > at
        || p.valid_until.is_some_and(|expiry| at >= expiry)
    {
        return Err(invalid(
            "live owning RUN authority over the exact request is required",
        ));
    }
    Ok(())
}

/// Observations from the owning qualification/validation adapters. These are
/// not qualification evidence; Unknown/Fail never enables a staging effect.
#[derive(Clone, Copy)]
pub struct WashGates {
    pub run_ref: RecordRef,
    pub policy_ref: RecordRef,
    pub input_artifact_hash: Digest,
    pub profile_qualified: Gate,
    pub baseline_validated: Gate,
    pub validation_preserved: Gate,
}
impl WashGates {
    fn blocker(self) -> Option<BuiltinReason> {
        if self.profile_qualified != Gate::Pass {
            Some(BuiltinReason::ProfileUnqualified)
        } else if self.baseline_validated == Gate::Fail || self.validation_preserved == Gate::Fail {
            Some(BuiltinReason::CheckFailed)
        } else if self.baseline_validated != Gate::Pass || self.validation_preserved != Gate::Pass {
            Some(BuiltinReason::CheckIncomplete)
        } else {
            None
        }
    }
}
pub struct WashRequest<'a> {
    pub source: SourceRequest<'a>,
    pub run_grant: Option<&'a StoredRecord<AuthorizationPayload>>,
    pub gates: WashGates,
}

/// A foreground backend session. Its journal writer lease stays owned across
/// the authorization wait; dropping it never permits replay on restart.
pub struct PreparedWash {
    run: StoredRecord<RunPayload>,
    policy: StoredRecord<PolicyPayload>,
    run_grant: StoredRecord<AuthorizationPayload>,
    session: Actor,
    budget: RefCell<RunBudget>,
    built: BuiltCleanupPlan,
    journal: SqliteJournal,
    mutation: MutationCoordinator,
    staging: StagingRoot,
    source_root: std::path::PathBuf,
    state_root: std::path::PathBuf,
}

#[derive(Debug)]
pub enum ClarificationError {
    /// Selection was rejected before any journal write was attempted.
    Rejected,
    /// Persistence or verification failed; the owner must stop and recover.
    Incomplete(IdentityError),
}

pub fn prepare_wash(
    r: WashRequest<'_>,
    mut clock: impl FnMut() -> TimeObservation,
    mut cancelled: impl FnMut() -> bool,
) -> Result<PreparedWash, IdentityError> {
    let input = &r.source;
    let request = input.run.record().payload();
    if request.mode != RunMode::Wash
        || request.requested_model_profile.is_some()
        || input
            .policy
            .record()
            .payload()
            .configuration()
            .model
            .profile
            .is_some()
        || request.limits.max_model_calls.get() != 0
        || request.limits.max_context_tokens.get() != 0
    {
        return Err(invalid(
            "this backend entry point only supports explicit deterministic WASH",
        ));
    }
    let grant = r
        .run_grant
        .ok_or_else(|| invalid("RUN authority is missing"))?;
    let budget = RefCell::new(RunBudget::new(input.run, input.policy)?);
    budget
        .borrow_mut()
        .observe(clock(), cancelled())
        .map_err(|stop| stop.error())?;
    check_run_grant(input, grant, budget.borrow().at())?;
    let staging = StagingRoot::new(input.evidence_root, input.source)
        .map_err(|_| invalid("private WASH staging root is unavailable"))?;
    let captured = capture_run(
        None,
        input,
        RunMode::Wash,
        Some(grant),
        &budget,
        &mut clock,
        &mut cancelled,
    )?;
    finish_wash(
        Preparation {
            source: r.source,
            grant,
            gates: r.gates,
            budget,
            captured,
            staging,
        },
        &mut clock,
        &mut cancelled,
    )
}
struct Preparation<'a> {
    source: SourceRequest<'a>,
    grant: &'a StoredRecord<AuthorizationPayload>,
    gates: WashGates,
    budget: RefCell<RunBudget>,
    captured: Inspection,
    staging: StagingRoot,
}
fn finish_wash(
    p: Preparation<'_>,
    clock: &mut impl FnMut() -> TimeObservation,
    cancelled: &mut impl FnMut() -> bool,
) -> Result<PreparedWash, IdentityError> {
    finish_selected_wash(p, None, clock, cancelled)
}
fn finish_selected_wash(
    p: Preparation<'_>,
    model: Option<(
        crate::domain::model::ModelRequest,
        crate::domain::model::ModelProposal,
        StoredRecord<crate::domain::records::ModelCallPayload>,
    )>,
    clock: &mut impl FnMut() -> TimeObservation,
    cancelled: &mut impl FnMut() -> bool,
) -> Result<PreparedWash, IdentityError> {
    let Preparation {
        source,
        grant,
        gates,
        budget,
        mut captured,
        staging,
    } = p;
    let input = &source;
    if gates.run_ref != input.run.reference()
        || gates.policy_ref != input.policy.reference()
        || gates.input_artifact_hash != captured.source.manifest().digest()?
    {
        close_wash(
            &mut captured.journal,
            &budget.borrow(),
            Outcome::Blocked,
            BuiltinReason::EvidenceInvalid,
        )?;
        return Err(invalid(
            "WASH gate observations do not bind the exact run, policy and captured artifact",
        ));
    }
    let validation = if gates.baseline_validated == Gate::Pass {
        gates.validation_preserved
    } else {
        gates.baseline_validated
    };
    let plan_at = budget.borrow().at();
    let request = CleanupRequest {
        run: input.run,
        compiled: input.compiled,
        policy: input.policy,
        capture: &captured.capture,
        source: &captured.source,
        findings: &captured.findings,
        pack: input.pack,
        analysis_limits: &input.analysis_limits,
        previous_plan: None,
        profile_qualified: gates.profile_qualified,
        budget_available: Gate::Pass,
        validation_preserved: validation,
        recorded_at: plan_at,
    };
    let mut guard = || {
        budget
            .borrow_mut()
            .observe(clock(), cancelled())
            .map_err(|stop| stop.error())?;
        check_run_grant(input, grant, budget.borrow().at())
    };
    let built = if let Some((request_model, response, call)) = &model {
        plan::build_model(
            request,
            plan::ModelPlanning {
                request: request_model,
                response,
                call,
            },
            journal::random_bytes,
            &mut guard,
        )
    } else {
        plan::build_cleanup(request, journal::random_bytes, &mut guard)
    };

    let built = match built {
        Ok(built) => built,
        Err(error) => {
            close_wash(
                &mut captured.journal,
                &budget.borrow(),
                Outcome::Blocked,
                if grant
                    .record()
                    .payload()
                    .valid_until
                    .is_some_and(|expiry| budget.borrow().at() >= expiry)
                {
                    BuiltinReason::AuthExpired
                } else {
                    BuiltinReason::EvidenceInvalid
                },
            )?;
            return Err(error);
        }
    };
    let mut records = vec![RecordObject::new(built.plan())?];
    records.extend(
        built
            .decisions()
            .iter()
            .map(RecordObject::new)
            .collect::<Result<Vec<_>, _>>()?,
    );
    let checkpoint = captured.journal.view()?.journal;
    captured.journal.record_wash_plan(
        checkpoint,
        EvidenceBatch {
            records,
            manifests: vec![built.expected().clone()],
            blobs: built.blobs().clone(),
        },
        built.plan(),
        budget.borrow().at(),
    )?;
    let denied = built
        .decisions()
        .iter()
        .find(|d| d.record().payload().action() == Action::Block)
        .map(|d| {
            d.record()
                .payload()
                .reason_codes()
                .iter()
                .find_map(|r| r.builtin())
                .unwrap_or(BuiltinReason::ScopeDenied)
        });
    if let Some(reason) = gates.blocker().or(denied) {
        close_wash(
            &mut captured.journal,
            &budget.borrow(),
            Outcome::Blocked,
            reason,
        )?;
    }
    Ok(PreparedWash {
        run: input.run.clone(),
        policy: input.policy.clone(),
        run_grant: grant.clone(),
        session: input.session.clone(),
        budget,
        built,
        journal: captured.journal,
        mutation: MutationCoordinator::new(input.run, input.session.clone())?,
        staging,
        source_root: input
            .source
            .canonicalize()
            .map_err(|_| invalid("source locator unavailable"))?,
        state_root: input
            .evidence_root
            .canonicalize()
            .map_err(|_| invalid("state locator unavailable"))?,
    })
}

fn close_wash(
    journal: &mut SqliteJournal,
    budget: &RunBudget,
    outcome: Outcome,
    reason: BuiltinReason,
) -> Result<(), IdentityError> {
    let view = journal.view()?;
    let (outcome, reason) = if outcome == Outcome::Incomplete {
        (outcome, reason)
    } else {
        budget
            .stopped()
            .map_or((outcome, reason), |stop| (stop.outcome(), stop.reason()))
    };
    journal.stop_wash(view.journal, outcome, reason.into(), budget.at())
}

fn authority_blocker(
    view: &AuthorityView<'_>,
    revoked: &[StoredRecord<RevocationPayload>],
    at: Timestamp,
) -> Option<BuiltinReason> {
    if revoked.iter().any(|r| {
        r.record().recorded_at() <= at
            && r.record().payload().actor == *view.session
            && [view.run_grant.reference(), view.change_grant.reference()]
                .contains(&r.record().payload().authorization_ref)
    }) {
        Some(BuiltinReason::AuthRevoked)
    } else if [view.run_grant, view.change_grant].iter().any(|g| {
        g.record()
            .payload()
            .valid_until
            .is_some_and(|expiry| at >= expiry)
    }) {
        Some(BuiltinReason::AuthExpired)
    } else {
        None
    }
}

impl PreparedWash {
    pub fn plan(&self) -> &BuiltCleanupPlan {
        &self.built
    }
    pub fn journal(&self) -> &SqliteJournal {
        &self.journal
    }
    pub fn stop(
        &mut self,
        expected: crate::domain::event::Checkpoint,
        outcome: Outcome,
        reason: BuiltinReason,
        at: Timestamp,
    ) -> Result<(), IdentityError> {
        self.journal.stop_wash(expected, outcome, reason.into(), at)
    }
    pub fn revoke(
        &mut self,
        revocation: &StoredRecord<RevocationPayload>,
    ) -> Result<(), MutationError> {
        self.mutation.revoke(&mut self.journal, revocation)
    }
    /// Preserve selected source proposals before mutation and return a fresh
    /// narrower plan to the normal CHANGE gate. This records human authority
    /// as immutable evidence; it never creates an authorization grant or
    /// stages a filesystem effect.
    pub fn clarify(
        &mut self,
        expected: crate::domain::event::Checkpoint,
        session: &Actor,
        preserve: &[ProposalId],
        mut clock: impl FnMut() -> TimeObservation,
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<StoredRecord<ReviewPayload>, ClarificationError> {
        use ClarificationError::{Incomplete, Rejected};
        if session != &self.session {
            return Err(Rejected);
        }
        self.budget
            .borrow_mut()
            .observe(clock(), cancelled())
            .map_err(|stop| Incomplete(stop.error()))?;
        let at = self.budget.borrow().at();
        let history = self.journal.history().map_err(Incomplete)?;
        let payload =
            crate::review::summary::build_plan_clarification(&history, session.clone(), preserve)
                .map_err(|_| Rejected)?;
        let review = StoredRecord::new(
            RecordEnvelope::new(
                RecordId::from_random_bytes(journal::random_bytes().map_err(Incomplete)?),
                self.run.record().run_id(),
                at,
                None,
                payload,
            )
            .map_err(Incomplete)?,
        )
        .map_err(Incomplete)?;
        let narrowed = plan::replan_selected(&self.built, &review, at, journal::random_bytes)
            .map_err(Incomplete)?;
        let mut records = vec![RecordObject::new(narrowed.plan()).map_err(Incomplete)?];
        records.extend(
            narrowed
                .decisions()
                .iter()
                .map(RecordObject::new)
                .collect::<Result<Vec<_>, _>>()
                .map_err(Incomplete)?,
        );
        self.journal
            .record_clarified_wash_plan(
                expected,
                &review,
                EvidenceBatch {
                    records,
                    manifests: vec![narrowed.expected().clone()],
                    blobs: narrowed.blobs().clone(),
                },
                narrowed.plan(),
                session,
                at,
            )
            .map_err(Incomplete)?;
        self.built = narrowed;
        Ok(review)
    }
    /// Check the currently displayed plan and live authority before recording
    /// intent. A missing/invalid grant leaves an unmodified authorization wait.
    pub fn apply(
        &mut self,
        grant: Option<&StoredRecord<AuthorizationPayload>>,
        applier: ComponentIdentity,
        mut clock: impl FnMut() -> TimeObservation,
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<AppliedRevision, MutationError> {
        let checkpoint = self.journal.view().map_err(|_| MutationError::Incomplete)?;
        if checkpoint.writer.stage != Stage::AwaitingAuthorization {
            return Err(MutationError::Blocked(invalid(
                "WASH is not awaiting current plan authority",
            )));
        }
        let guarded = self.budget.borrow_mut().observe(clock(), cancelled());
        if let Err(stop) = guarded {
            close_wash(
                &mut self.journal,
                &self.budget.borrow(),
                stop.outcome(),
                stop.reason(),
            )
            .map_err(|_| MutationError::Incomplete)?;
            return Err(MutationError::Blocked(stop.error()));
        }
        let verified = self
            .built
            .verified()
            .ok_or_else(|| MutationError::Blocked(invalid("WASH plan is held by policy")))?;
        let grant =
            grant.ok_or_else(|| MutationError::Blocked(invalid("CHANGE authority is missing")))?;
        let view = AuthorityView {
            run: &self.run,
            policy: &self.policy,
            run_grant: &self.run_grant,
            change_grant: grant,
            decisions: self.built.decisions(),
            session: &self.session,
        };
        let revoked = self
            .journal
            .revocations()
            .map_err(|_| MutationError::Incomplete)?;
        if let Err(error) = grants::check(verified, &view, &revoked, self.budget.borrow().at()) {
            if let Some(reason) = authority_blocker(&view, &revoked, self.budget.borrow().at()) {
                close_wash(
                    &mut self.journal,
                    &self.budget.borrow(),
                    Outcome::Blocked,
                    reason,
                )
                .map_err(|_| MutationError::Incomplete)?;
            }
            return Err(MutationError::Blocked(error));
        }
        let metadata = MutationMetadata {
            operation_id: OperationId::from_random_bytes(
                journal::random_bytes().map_err(MutationError::Blocked)?,
            ),
            record_id: RecordId::from_random_bytes(
                journal::random_bytes().map_err(MutationError::Blocked)?,
            ),
            applier,
        };
        let reserved = self
            .budget
            .borrow_mut()
            .reserve_changes(verified.changed_files(), verified.replacement_bytes());
        if let Err(stop) = reserved {
            close_wash(
                &mut self.journal,
                &self.budget.borrow(),
                stop.outcome(),
                stop.reason(),
            )
            .map_err(|_| MutationError::Incomplete)?;
            return Err(MutationError::Blocked(stop.error()));
        }
        self.journal
            .authorize_wash(
                checkpoint.journal,
                self.built.plan().reference(),
                grant,
                self.budget.borrow().at(),
            )
            .map_err(|_| MutationError::Incomplete)?;
        let result = self.mutation.apply(
            verified,
            &view,
            &self.staging,
            &mut self.journal,
            metadata,
            || {
                let observed = clock();
                let failed = self
                    .budget
                    .borrow_mut()
                    .observe(
                        TimeObservation {
                            wall: observed.wall,
                            elapsed_ms: observed.elapsed_ms,
                        },
                        cancelled(),
                    )
                    .is_err();
                // The existing executor's clock is infallible. Force its normal
                // pre-effect deadline/abort path while retaining the real stop cause.
                TimeObservation {
                    wall: observed.wall,
                    elapsed_ms: if failed {
                        UInt::new(u64::MAX)
                    } else {
                        observed.elapsed_ms
                    },
                }
            },
        );
        if let Err(error) = &result {
            let (outcome, reason) = match error {
                MutationError::Incomplete => (Outcome::Incomplete, BuiltinReason::EffectUncertain),
                MutationError::Failed(_) => (Outcome::Failed, BuiltinReason::OperationFailed),
                MutationError::Blocked(_) => {
                    let revoked = self
                        .journal
                        .revocations()
                        .map_err(|_| MutationError::Incomplete)?;
                    (
                        Outcome::Blocked,
                        authority_blocker(&view, &revoked, self.budget.borrow().at())
                            .unwrap_or(BuiltinReason::EvidenceInvalid),
                    )
                }
            };
            close_wash(&mut self.journal, &self.budget.borrow(), outcome, reason)
                .map_err(|_| MutationError::Incomplete)?;
        }
        result
    }
}

pub struct ValidationProfiles {
    pub preflight: Vec<crate::domain::policy::ProfilePin>,
    pub comparison: Vec<crate::domain::policy::ProfilePin>,
    pub doctest_applicable: bool,
    pub revision: String,
}
pub struct CheckedWashRequest<'a> {
    pub preparing: Option<SqliteJournal>,
    pub source: SourceRequest<'a>,
    pub run_grant: &'a StoredRecord<AuthorizationPayload>,
    pub profiles: &'a ValidationProfiles,
    pub registry: &'a crate::profiles::registry::Registry,
}
pub struct ValidationSession {
    preflight: StoredRecord<crate::domain::records::ValidationReportPayload>,
    baseline: StoredRecord<crate::domain::records::ValidationReportPayload>,
    plan: StoredRecord<crate::domain::records::ValidationPlanPayload>,
    source: CapturedSource,
    detector: Digest,
}
pub enum CheckedWash {
    Blocked {
        journal: Box<SqliteJournal>,
        report: Box<StoredRecord<crate::domain::records::ValidationReportPayload>>,
    },
    Ready {
        wash: Box<PreparedWash>,
        validation: Box<ValidationSession>,
    },
}
fn validation_record<P: crate::domain::records::RecordPayload>(
    run: &StoredRecord<RunPayload>,
    at: Timestamp,
    payload: P,
) -> Result<StoredRecord<P>, IdentityError> {
    StoredRecord::new(RecordEnvelope::new(
        RecordId::from_random_bytes(journal::random_bytes()?),
        run.record().run_id(),
        at,
        None,
        payload,
    )?)
}
fn retain_validation(
    store: &mut SqliteJournal,
    plan: &StoredRecord<crate::domain::records::ValidationPlanPayload>,
    evidence: crate::validation::plan::ValidationEvidence,
    registry: &crate::profiles::registry::Registry,
    at: Timestamp,
) -> Result<
    (
        StoredRecord<crate::domain::records::ValidationReportPayload>,
        bool,
    ),
    IdentityError,
> {
    let mut blobs = evidence.blobs;
    for check in &plan.record().payload().checks {
        blobs.extend(registry.attachments(&check.configuration.profile)?);
    }
    let attachments = crate::domain::artifact::ArtifactManifest::new(
        blobs
            .iter()
            .map(|(hash, bytes)| {
                crate::domain::artifact::Entry::from_bytes(
                    format!(
                        "validation-{}.json",
                        hash.to_string().replace("sha256:", "")
                    )
                    .parse()
                    .unwrap(),
                    bytes,
                    false,
                )
            })
            .collect(),
    )?;
    let batch = EvidenceBatch {
        records: vec![
            RecordObject::new(plan)?,
            RecordObject::new(&evidence.report)?,
        ],
        manifests: vec![attachments],
        blobs,
    };
    store.record_validation(store.view()?.journal, batch, &evidence.report, at)?;
    Ok((evidence.report, evidence.termination_confirmed))
}
/// Execute and retain real preflight/baseline observations before constructing a
/// WASH plan. Failed required checks return a durable blocked run without mutation.
pub struct ModelDispatch<'a> {
    pub pin: &'a crate::domain::policy::ProfilePin,
    pub selection: crate::model::context::ContextSelection,
    pub intents: Vec<crate::domain::model::Intent>,
    pub counter: &'a mut dyn crate::ports::model::TokenCounter,
    pub port: &'a mut dyn crate::ports::model::ModelPort,
    pub qualified: Gate,
}
pub fn prepare_checked_wash(
    r: CheckedWashRequest<'_>,
    runner: &mut impl crate::ports::runner::RunnerPort,
    clock: impl FnMut() -> TimeObservation,
    cancelled: impl FnMut() -> bool,
) -> Result<CheckedWash, IdentityError> {
    prepare_checked_selected(r, None, runner, clock, cancelled)
}
pub fn prepare_checked_model_wash(
    r: CheckedWashRequest<'_>,
    model: ModelDispatch<'_>,
    runner: &mut impl crate::ports::runner::RunnerPort,
    clock: impl FnMut() -> TimeObservation,
    cancelled: impl FnMut() -> bool,
) -> Result<CheckedWash, IdentityError> {
    prepare_checked_selected(r, Some(model), runner, clock, cancelled)
}
fn prepare_checked_selected(
    mut r: CheckedWashRequest<'_>,
    model: Option<ModelDispatch<'_>>,
    runner: &mut impl crate::ports::runner::RunnerPort,
    mut clock: impl FnMut() -> TimeObservation,
    mut cancelled: impl FnMut() -> bool,
) -> Result<CheckedWash, IdentityError> {
    use crate::domain::{
        profiles::Comparison,
        validation::{Aggregate, ValidationStage},
    };
    let input = &r.source;
    let cfg = input.policy.record().payload().configuration();
    match &model {
        None if cfg.model.profile.is_some()
            || input
                .run
                .record()
                .payload()
                .requested_model_profile
                .is_some()
            || input.run.record().payload().limits.max_model_calls.get() != 0
            || input.run.record().payload().limits.max_context_tokens.get() != 0 =>
        {
            return Err(invalid(
                "model-enabled WASH requires the managed model entry",
            ));
        }
        Some(m)
            if cfg.model.profile.as_ref() != Some(m.pin)
                || input
                    .run
                    .record()
                    .payload()
                    .requested_model_profile
                    .as_deref()
                    != Some(m.pin.profile_id.as_str())
                || m.qualified != Gate::Pass
                || !r
                    .run_grant
                    .record()
                    .payload()
                    .permitted_actions
                    .contains(&AuthorityAction::SendModelContext) =>
        {
            return Err(invalid(
                "qualified pinned model and SEND_MODEL_CONTEXT authority required",
            ));
        }
        _ => {}
    }
    if input.run.record().payload().mode != RunMode::Wash {
        return Err(invalid("WASH mode required"));
    }
    let budget = RefCell::new(RunBudget::new(input.run, input.policy)?);
    budget
        .borrow_mut()
        .observe(clock(), cancelled())
        .map_err(|s| s.error())?;
    check_run_grant(input, r.run_grant, budget.borrow().at())?;
    let staging = StagingRoot::new(input.evidence_root, input.source)
        .map_err(|_| invalid("private WASH staging is unavailable"))?;
    let mut captured = capture_run(
        r.preparing.take(),
        input,
        RunMode::Wash,
        Some(r.run_grant),
        &budget,
        &mut clock,
        &mut cancelled,
    )?;
    let snapshot = crate::validation::plan::PrivateSnapshot::materialize(
        input.evidence_root,
        input.source,
        &captured.source,
        OperationId::from_random_bytes(journal::random_bytes()?),
    )?;
    let baseline_source = capture::capture(
        snapshot.path(),
        &crate::domain::records::PathSelector {
            include: vec![],
            exclude: vec![],
        },
        &input.capture_limits,
        || {
            budget
                .borrow_mut()
                .observe(clock(), cancelled())
                .map_err(|s| s.error())
        },
    )?;
    if baseline_source.manifest() != captured.source.manifest() {
        return Err(invalid("private baseline differs from captured input"));
    }
    let preflight_plan = validation_record(
        input.run,
        budget.borrow().at(),
        crate::validation::plan::freeze(
            input.policy,
            &captured.source,
            &r.profiles.preflight,
            r.registry,
            Comparison::None,
            false,
            r.profiles.revision.clone(),
        )?,
    )?;
    let preflight_evidence = crate::validation::plan::execute(
        crate::validation::plan::ValidationRequest {
            run: input.run,
            policy: input.policy,
            run_grant: r.run_grant,
            session: input.session,
            plan: &preflight_plan,
            stage: ValidationStage::Preflight,
            source: &baseline_source,
            source_root: snapshot.path(),
            baseline_source: None,
            baseline: None,
            registry: r.registry,
            pack: input.pack,
            analysis_limits: &input.analysis_limits,
            record_id: RecordId::from_random_bytes(journal::random_bytes()?),
            operation_id: OperationId::from_random_bytes(journal::random_bytes()?),
        },
        &mut budget.borrow_mut(),
        runner,
        &mut clock,
        &mut cancelled,
    )?;
    let (preflight, confirmed) = retain_validation(
        &mut captured.journal,
        &preflight_plan,
        preflight_evidence,
        r.registry,
        budget.borrow().at(),
    )?;
    if preflight.record().payload().aggregate != Aggregate::Pass || !confirmed {
        close_wash(
            &mut captured.journal,
            &budget.borrow(),
            if confirmed {
                Outcome::Blocked
            } else {
                Outcome::Incomplete
            },
            if confirmed {
                BuiltinReason::ProfileUnqualified
            } else {
                BuiltinReason::EffectUncertain
            },
        )?;
        return Ok(CheckedWash::Blocked {
            journal: Box::new(captured.journal),
            report: Box::new(preflight),
        });
    }
    let comparison_plan = validation_record(
        input.run,
        budget.borrow().at(),
        crate::validation::plan::freeze(
            input.policy,
            &captured.source,
            &r.profiles.comparison,
            r.registry,
            Comparison::SamePlanBaseline,
            r.profiles.doctest_applicable,
            r.profiles.revision.clone(),
        )?,
    )?;
    let baseline_evidence = crate::validation::plan::execute(
        crate::validation::plan::ValidationRequest {
            run: input.run,
            policy: input.policy,
            run_grant: r.run_grant,
            session: input.session,
            plan: &comparison_plan,
            stage: ValidationStage::Baseline,
            source: &baseline_source,
            source_root: snapshot.path(),
            baseline_source: None,
            baseline: None,
            registry: r.registry,
            pack: input.pack,
            analysis_limits: &input.analysis_limits,
            record_id: RecordId::from_random_bytes(journal::random_bytes()?),
            operation_id: OperationId::from_random_bytes(journal::random_bytes()?),
        },
        &mut budget.borrow_mut(),
        runner,
        &mut clock,
        &mut cancelled,
    )?;
    let (baseline, confirmed) = retain_validation(
        &mut captured.journal,
        &comparison_plan,
        baseline_evidence,
        r.registry,
        budget.borrow().at(),
    )?;
    if baseline.record().payload().aggregate != Aggregate::Pass
        || !confirmed
        || baseline.record().payload().environment != preflight.record().payload().environment
    {
        close_wash(
            &mut captured.journal,
            &budget.borrow(),
            if confirmed {
                Outcome::Blocked
            } else {
                Outcome::Incomplete
            },
            if confirmed {
                BuiltinReason::CheckFailed
            } else {
                BuiltinReason::EffectUncertain
            },
        )?;
        return Ok(CheckedWash::Blocked {
            journal: Box::new(captured.journal),
            report: Box::new(baseline),
        });
    }
    let gates = WashGates {
        run_ref: input.run.reference(),
        policy_ref: input.policy.reference(),
        input_artifact_hash: captured.source.manifest().digest()?,
        profile_qualified: Gate::Pass,
        baseline_validated: Gate::Pass,
        validation_preserved: Gate::Pass,
    };
    let model_plan = if let Some(m) = model {
        Some(dispatch_model(
            ModelCallInput {
                run: input.run,
                policy: input.policy,
                session: input.session,
                grant: r.run_grant,
                source: &captured.source,
                pack: input.pack,
                registry: r.registry,
                model: m,
            },
            &mut captured.journal,
            &budget,
            &mut clock,
            &mut cancelled,
        )?)
    } else {
        None
    };
    let detector = input.pack.digest();
    let wash = finish_selected_wash(
        Preparation {
            source: r.source,
            grant: r.run_grant,
            gates,
            budget,
            captured,
            staging,
        },
        model_plan,
        &mut clock,
        &mut cancelled,
    )?;
    Ok(CheckedWash::Ready {
        wash: Box::new(wash),
        validation: Box::new(ValidationSession {
            preflight,
            baseline,
            plan: comparison_plan,
            source: baseline_source,
            detector,
        }),
    })
}
type RecordedModelPlan = (
    crate::domain::model::ModelRequest,
    crate::domain::model::ModelProposal,
    StoredRecord<crate::domain::records::ModelCallPayload>,
);
struct ModelCallInput<'a, 'm> {
    run: &'a StoredRecord<RunPayload>,
    policy: &'a StoredRecord<PolicyPayload>,
    session: &'a Actor,
    grant: &'a StoredRecord<AuthorizationPayload>,
    source: &'a CapturedSource,
    pack: &'a DetectorPack,
    registry: &'a crate::profiles::registry::Registry,
    model: ModelDispatch<'m>,
}
fn dispatch_model(
    r: ModelCallInput<'_, '_>,
    store: &mut SqliteJournal,
    budget: &RefCell<RunBudget>,
    clock: &mut impl FnMut() -> TimeObservation,
    cancelled: &mut impl FnMut() -> bool,
) -> Result<RecordedModelPlan, IdentityError> {
    use crate::{
        domain::{
            profiles::Definition,
            records::{IdentityStatus, ModelCallPayload, ModelCallResult},
        },
        model::{context, session::Session},
        ports::model::{BoundedPort, ModelPort},
    };
    let m = r.model;
    if r.policy
        .record()
        .payload()
        .configuration()
        .model
        .profile
        .as_ref()
        != Some(m.pin)
        || m.qualified != Gate::Pass
    {
        return Err(invalid("qualified current model policy required"));
    }
    let Definition::Model(profile) = &r.registry.resolve(m.pin)?.definition else {
        return Err(invalid("MODEL profile required"));
    };
    let history = store.history()?;
    let used = history
        .records
        .values()
        .filter(|r| matches!(r, RecordObject::ModelCall(_)))
        .count() as u64;
    let remaining = r
        .run
        .record()
        .payload()
        .limits
        .max_model_calls
        .get()
        .checked_sub(used)
        .filter(|n| *n > 0)
        .ok_or(invalid("remaining model call budget exhausted"))?;
    let ticks = RefCell::new(clock);
    let stop = RefCell::new(cancelled);
    let mut guard = || {
        budget
            .borrow_mut()
            .observe(ticks.borrow_mut()(), stop.borrow_mut()())
            .map_err(|s| s.error())?;
        let p = r.grant.record().payload();
        let at = budget.borrow().at();
        if p.actor!=*r.session||p.run_request_ref!=r.run.reference()||p.policy_ref!=r.policy.reference()||p.grant_kind!=GrantKind::Run
            || !p.permitted_actions.contains(&AuthorityAction::ReadSource)||!p.permitted_actions.contains(&AuthorityAction::SendModelContext)
            ||r.grant.record().recorded_at()>at||p.valid_until.is_some_and(|t|at>=t)
            ||history.records.values().any(|o|matches!(o,RecordObject::Revocation(v)if v.record().payload().authorization_ref==r.grant.reference())){return Err(invalid("live SEND_MODEL_CONTEXT authority required"));}
        Ok(())
    };
    guard()?;
    let prepared = context::prepare(
        context::ContextRequest {
            source: r.source,
            pack: r.pack,
            selection: m.selection,
            intents: m.intents,
            call_id: OperationId::from_random_bytes(journal::random_bytes()?),
            profile,
            run_token_cap: r.run.record().payload().limits.max_context_tokens.get(),
        },
        m.counter,
        &mut guard,
    )?;
    let started = budget.borrow().at();
    let measured = std::time::Instant::now();
    let mut session = Session::new(remaining);
    let mut bounded = BoundedPort {
        inner: m.port,
        max_response_bytes: r
            .policy
            .record()
            .payload()
            .configuration()
            .budget_caps
            .max_model_response_bytes
            .get()
            .min(262144),
    };
    let mut should_stop = || {
        let time = ticks.borrow_mut()();
        let requested = stop.borrow_mut()();
        let expired = r
            .grant
            .record()
            .payload()
            .valid_until
            .is_some_and(|t| time.wall >= t);
        budget.borrow_mut().observe(time, requested).is_err() || expired
    };
    let outcome = session.execute(
        &prepared,
        profile,
        &mut bounded,
        &mut guard,
        &mut should_stop,
    );
    let result = outcome
        .as_ref()
        .map(|o| o.result)
        .unwrap_or(ModelCallResult::Error);
    let stopped = outcome
        .as_ref()
        .map(|o| o.termination_confirmed)
        .unwrap_or_else(|_| bounded.stop_and_confirm())
        && !session.quarantined();
    let actual = crate::validation::core::identity()
        .ok_or(invalid("local model adapter identity unavailable"))?;
    let call = validation_record(
        r.run,
        budget.borrow().at(),
        ModelCallPayload {
            call_id: prepared.request().call_id,
            adapter: ComponentIdentity::new(
                "ollama-chat-v1".into(),
                actual.version().map(str::to_owned),
                actual.binary_digest(),
                IdentityStatus::Observed,
            ),
            model_name: profile.model_name.clone(),
            model_revision: None,
            model_digest: Some(profile.model_manifest_digest),
            identity_status: if result == ModelCallResult::Unavailable {
                IdentityStatus::Declared
            } else {
                IdentityStatus::Observed
            },
            serving_profile: r.registry.resolve(m.pin)?.reference(m.pin.digest),
            context_artifact_hash: prepared.request().artifact_hash,
            context_paths: prepared
                .request()
                .files
                .iter()
                .map(|f| f.path.clone())
                .collect(),
            request_template_version: profile.request_template.digest.to_string(),
            started_at: started,
            duration_ms: UInt::new(
                measured
                    .elapsed()
                    .as_millis()
                    .try_into()
                    .unwrap_or(u64::MAX),
            ),
            result,
        },
    )?;
    store.record_model_call(
        store.view()?.journal,
        &call,
        r.registry,
        m.pin,
        budget.borrow().at(),
    )?;
    let proposal = outcome.ok().and_then(|o| o.proposal);
    if !stopped || proposal.is_none() {
        close_wash(
            store,
            &budget.borrow(),
            if stopped {
                Outcome::Blocked
            } else {
                Outcome::Incomplete
            },
            if stopped {
                if r.grant
                    .record()
                    .payload()
                    .valid_until
                    .is_some_and(|t| budget.borrow().at() >= t)
                {
                    BuiltinReason::AuthExpired
                } else {
                    BuiltinReason::ProfileUnqualified
                }
            } else {
                BuiltinReason::EffectUncertain
            },
        )?;
        return Err(invalid(
            "model call produced no usable proposal; failure observation retained",
        ));
    }
    Ok((
        prepared.request().clone(),
        proposal.expect("checked proposal"),
        call,
    ))
}
pub struct CandidateValidationRequest<'a> {
    pub validation: &'a ValidationSession,
    pub applied: &'a AppliedRevision,
    pub registry: &'a crate::profiles::registry::Registry,
    pub pack: &'a DetectorPack,
    pub limits: &'a AnalysisLimits,
}
impl PreparedWash {
    /// Freeze evidence first; only the complete passing comparison can advance
    /// to AWAITING_REVIEW. Review/export remain separate human-authority steps.
    pub fn validate_candidate(
        &mut self,
        r: CandidateValidationRequest<'_>,
        runner: &mut impl crate::ports::runner::RunnerPort,
        mut clock: impl FnMut() -> TimeObservation,
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<StoredRecord<crate::domain::records::ValidationReportPayload>, IdentityError> {
        use crate::domain::validation::{Aggregate, ValidationStage};
        let view = self.journal.view()?;
        r.applied
            .candidate
            .verify()
            .map_err(|_| invalid("candidate integrity failed before validation"))?;
        if view.writer.stage != Stage::Validating
            || view.writer.active_artifact != Some(r.applied.candidate.manifest().digest()?)
            || r.validation.detector != r.pack.digest()
            || r.validation.plan.record().run_id() != self.run.record().run_id()
        {
            return Err(invalid(
                "candidate validation context is stale or belongs to another run",
            ));
        }
        if self
            .journal
            .record::<crate::domain::records::ValidationReportPayload>(
                r.validation.baseline.reference(),
            )?
            != r.validation.baseline
            || self
                .journal
                .record::<crate::domain::records::ValidationReportPayload>(
                    r.validation.preflight.reference(),
                )?
                != r.validation.preflight
        {
            return Err(invalid(
                "baseline or preflight differs from durable evidence",
            ));
        }
        let revoked = self.journal.revocations()?;
        if revoked
            .iter()
            .any(|v| v.record().payload().authorization_ref == self.run_grant.reference())
        {
            close_wash(
                &mut self.journal,
                &self.budget.borrow(),
                Outcome::Blocked,
                BuiltinReason::AuthRevoked,
            )?;
            return Err(invalid("validation RUN authority was revoked"));
        }
        let source = capture::capture(
            r.applied.candidate.path(),
            &crate::domain::records::PathSelector {
                include: vec![],
                exclude: vec![],
            },
            &CaptureLimits {
                max_files: self.run.record().payload().limits.max_files.get(),
                max_bytes: self.run.record().payload().limits.max_input_bytes.get(),
                max_entries: 200000,
                max_depth: 128,
            },
            || {
                self.budget
                    .borrow_mut()
                    .observe(clock(), cancelled())
                    .map_err(|s| s.error())
            },
        )?;
        if source.manifest() != r.applied.candidate.manifest() {
            return Err(invalid("candidate changed before validation capture"));
        }
        let mut evidence = crate::validation::plan::execute(
            crate::validation::plan::ValidationRequest {
                run: &self.run,
                policy: &self.policy,
                run_grant: &self.run_grant,
                session: &self.session,
                plan: &r.validation.plan,
                stage: ValidationStage::Candidate,
                source: &source,
                source_root: r.applied.candidate.path(),
                baseline_source: Some(&r.validation.source),
                baseline: Some(&r.validation.baseline),
                registry: r.registry,
                pack: r.pack,
                analysis_limits: r.limits,
                record_id: RecordId::from_random_bytes(journal::random_bytes()?),
                operation_id: OperationId::from_random_bytes(journal::random_bytes()?),
            },
            &mut self.budget.borrow_mut(),
            runner,
            &mut clock,
            &mut cancelled,
        )?;
        let mut blobs = evidence.blobs.clone();
        for check in &r.validation.baseline.record().payload().checks {
            if let Some(d) = &check.diagnostic {
                let bytes = self.journal.diagnostic_bytes(d)?;
                let parsed: crate::validation::results::Diagnostic =
                    crate::domain::identity::decode_json(&bytes)?;
                blobs.insert(d.digest, bytes);
                if let Some(q) = parsed.runner_observation {
                    blobs.insert(q.digest, self.journal.diagnostic_bytes(&q)?);
                }
            }
        }
        let compared = if evidence.report.record().payload().aggregate == Aggregate::Pass
            && evidence.termination_confirmed
        {
            crate::validation::results::compare(
                &r.validation.plan,
                &r.validation.baseline,
                &evidence.report,
                &blobs,
                r.registry,
                &self.policy,
            )
            .ok()
        } else {
            None
        };
        if evidence.report.record().payload().aggregate == Aggregate::Pass
            && evidence.termination_confirmed
            && compared.is_none()
        {
            let mut payload = evidence.report.record().payload().clone();
            for result in &mut payload.checks {
                if r.validation.plan.record().payload().checks.iter().any(|c| {
                    c.check_id == result.check_id
                        && c.required
                        && c.category == crate::domain::policy::CheckCategory::Test
                }) {
                    result.result = crate::domain::validation::CheckStatus::Error;
                    result.reason_code = Some(BuiltinReason::CheckIncomplete.into());
                }
            }
            payload.aggregate = crate::domain::validation::aggregate(
                &r.validation.plan.record().payload().checks,
                &payload.checks,
            );
            evidence.report = StoredRecord::new(RecordEnvelope::new(
                evidence.report.reference().record_id,
                self.run.record().run_id(),
                evidence.report.record().recorded_at(),
                None,
                payload,
            )?)?;
        }
        let (report, confirmed) = retain_validation(
            &mut self.journal,
            &r.validation.plan,
            evidence,
            r.registry,
            self.budget.borrow().at(),
        )?;
        if r.applied.candidate.verify().is_err() {
            close_wash(
                &mut self.journal,
                &self.budget.borrow(),
                Outcome::Incomplete,
                BuiltinReason::EvidenceInvalid,
            )?;
            return Err(invalid("candidate integrity changed during validation"));
        }
        if let Some(compared) = compared {
            if self
                .journal
                .ready_for_review(
                    self.journal.view()?.journal,
                    r.validation.preflight.reference(),
                    &compared,
                    self.budget.borrow().at(),
                )
                .is_err()
            {
                close_wash(
                    &mut self.journal,
                    &self.budget.borrow(),
                    Outcome::Blocked,
                    BuiltinReason::CheckFailed,
                )?;
            }
        } else {
            close_wash(
                &mut self.journal,
                &self.budget.borrow(),
                if confirmed {
                    Outcome::Blocked
                } else {
                    Outcome::Incomplete
                },
                if confirmed {
                    BuiltinReason::CheckFailed
                } else {
                    BuiltinReason::EffectUncertain
                },
            )?;
        }
        Ok(report)
    }
}

/// A separate explicit human review never grants publication by itself.
impl PreparedWash {
    pub fn review(
        &mut self,
        expected: crate::domain::event::Checkpoint,
        session: &Actor,
        decision: crate::domain::records::ReviewDecision,
        limitations: Vec<String>,
        mut clock: impl FnMut() -> TimeObservation,
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<StoredRecord<crate::domain::records::ReviewPayload>, IdentityError> {
        if session != &self.session {
            return Err(invalid("review session does not own this run"));
        }
        self.budget
            .borrow_mut()
            .observe(clock(), cancelled())
            .map_err(|s| s.error())?;
        let h = self.journal.history()?;
        let payload = crate::review::summary::build(&h, session.clone(), decision, limitations)?;
        let record = StoredRecord::new(RecordEnvelope::new(
            RecordId::from_random_bytes(journal::random_bytes()?),
            self.run.record().run_id(),
            self.budget.borrow().at(),
            None,
            payload,
        )?)?;
        self.journal
            .record_review(expected, &record, session, self.budget.borrow().at())?;
        Ok(record)
    }
    pub fn destination_token(&self, path: &Path) -> Result<String, IdentityError> {
        Ok(
            crate::export::publish::Destination::new(&self.source_root, &self.state_root, path)?
                .token()
                .to_owned(),
        )
    }
    pub fn export(
        &mut self,
        r: ExportRequest<'_>,
        mut clock: impl FnMut() -> TimeObservation,
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<crate::export::publish::PublishedExport, IdentityError> {
        self.budget
            .borrow_mut()
            .observe(clock(), cancelled())
            .map_err(|s| s.error())?;
        let destination = crate::export::publish::Destination::new(
            &self.source_root,
            &self.state_root,
            r.destination,
        )?;
        if r.grant
            .record()
            .payload()
            .bindings
            .destination_token
            .as_deref()
            != Some(destination.token())
            || r.session != &self.session
        {
            return Err(invalid(
                "export destination/session differs from explicit grant",
            ));
        }
        let checkpoint = self.journal.authorize_export(
            r.expected,
            r.grant,
            r.session,
            self.budget.borrow().at(),
        )?;
        let history = self.journal.history()?;
        let review_ref = r
            .grant
            .record()
            .payload()
            .bindings
            .review_ref
            .ok_or(invalid("export grant has no review"))?;
        let bundle = crate::export::bundle::build(
            &history,
            r.registry,
            review_ref,
            r.grant.reference(),
            RecordId::from_random_bytes(journal::random_bytes()?),
            self.budget.borrow().at(),
            |hash| self.journal.blob(hash),
        )?;
        let operation = OperationId::from_random_bytes(journal::random_bytes()?);
        self.journal.publication_locator(&destination, operation)?;
        self.journal.prepare_export(
            checkpoint,
            &bundle.manifest,
            operation,
            self.budget.borrow().at(),
        )?;
        let token = destination.token().to_owned();
        let live_history = self.journal.history()?;
        let live_checkpoint = self.journal.view()?.journal;
        let mut guard = || {
            self.budget
                .borrow_mut()
                .observe(clock(), cancelled())
                .map_err(|s| s.error())?;
            let at = self.budget.borrow().at();
            self.journal.unchanged(live_checkpoint)?;
            crate::review::binding::export_authority(
                &live_history,
                review_ref,
                r.grant.reference(),
                r.session,
                &token,
                at,
            )?;
            Ok(at)
        };
        let published = crate::export::publish::publish(
            &bundle,
            destination,
            operation,
            RecordId::from_random_bytes(journal::random_bytes()?),
            r.session.clone(),
            &mut guard,
        );
        match published {
            Ok(published) => {
                guard()?;
                self.journal
                    .complete_export(&published, self.budget.borrow().at())?;
                Ok(published)
            }
            Err(e) => {
                // An interrupted directory publication is never relabelled as a
                // safe retry, even if it occurred before the final rename.
                let view = self.journal.view()?;
                self.journal.stop_wash(
                    view.journal,
                    Outcome::Incomplete,
                    BuiltinReason::EffectUncertain.into(),
                    self.budget.borrow().at(),
                )?;
                Err(e)
            }
        }
    }
}
pub struct ExportRequest<'a> {
    pub expected: crate::domain::event::Checkpoint,
    pub session: &'a Actor,
    pub grant: &'a StoredRecord<AuthorizationPayload>,
    pub destination: &'a Path,
    pub registry: &'a crate::profiles::registry::Registry,
}

#[cfg(all(test, target_os = "linux"))]
mod validation_tests {
    use super::*;
    use crate::wash::plan::tests::actor;
    use crate::{
        domain::{
            records::GrantBindings,
            validation::{Aggregate, ValidationStage},
        },
        validation::plan::tests::{Fixture, ScriptedRunner, clock},
        wash::plan::tests::{id, run_id},
    };
    fn prepare(
        f: &Fixture,
        runner: &mut ScriptedRunner,
        clock: &mut impl FnMut() -> TimeObservation,
    ) -> CheckedWash {
        prepare_checked_wash(
            CheckedWashRequest {
                preparing: None,
                source: f.source_request(),
                run_grant: &f.grant,
                profiles: &f.profiles,
                registry: &f.registry,
            },
            runner,
            clock,
            || false,
        )
        .unwrap()
    }
    fn approval(wash: &PreparedWash) -> StoredRecord<AuthorizationPayload> {
        StoredRecord::new(
            RecordEnvelope::new(
                id(91),
                run_id(),
                wash.budget.borrow().at(),
                None,
                AuthorizationPayload {
                    grant_kind: GrantKind::Change,
                    actor: wash.session.clone(),
                    run_request_ref: wash.run.reference(),
                    policy_ref: wash.policy.reference(),
                    decision_refs: wash
                        .built
                        .decisions()
                        .iter()
                        .map(StoredRecord::reference)
                        .collect(),
                    bindings: GrantBindings {
                        artifact_hash: Some(
                            wash.built.plan().record().payload().input_artifact_hash,
                        ),
                        plan_ref: Some(wash.built.plan().reference()),
                        review_ref: None,
                        export_profile: None,
                        destination_token: None,
                    },
                    permitted_actions: vec![AuthorityAction::ApplyChanges],
                    valid_until: None,
                },
            )
            .unwrap(),
        )
        .unwrap()
    }
    fn component() -> ComponentIdentity {
        crate::wash::plan::tests::component()
    }
    #[test]
    fn model_dispatch_retains_each_call_and_assets_and_failed_stop_cannot_plan() {
        use crate::{
            domain::{
                identity::{WireVersion, canonical_json},
                model::{
                    Intent, IntentKind, ModelProposal, ModelRequest, ProposalStatus, ProposedChange,
                },
                profiles::{Definition, ModelDefinition, ProfileDocument, ProfileKind},
                records::{ModelCallPayload, ModelCallResult},
            },
            policy::compile::{CompileLimits, compile},
            ports::model::{ModelIdentity, ModelObservation, ModelPort, ModelStatus},
            validation::plan::tests::{doc, install},
            wash::plan::tests::record,
        };
        struct Port {
            status: ModelStatus,
            stop: bool,
            calls: usize,
            stops: usize,
        }
        impl ModelPort for Port {
            fn identity(&mut self, p: &ModelDefinition) -> Result<ModelIdentity, IdentityError> {
                Ok(ModelIdentity {
                    model: p.model_manifest_digest,
                    template: p.template.digest,
                    tokenizer: p.tokenizer.digest,
                    image: p.runtime.image_digest,
                })
            }
            fn complete(
                &mut self,
                api: &serde_json::Value,
                p: &ModelDefinition,
                _: &mut dyn FnMut() -> bool,
            ) -> ModelObservation {
                self.calls += 1;
                let r: ModelRequest = crate::domain::identity::decode_json(
                    api["messages"][1]["content"].as_str().unwrap().as_bytes(),
                )
                .unwrap();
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
                        replacement_utf8: f.content_utf8.replace("// Generated by Sample\n", ""),
                    }],
                    limitations: vec![],
                };
                ModelObservation{status:self.status,body:serde_json::to_vec(&serde_json::json!({"model":p.model_name,"done":true,"done_reason":"stop","message":{"role":"assistant","content":serde_json::to_string(&proposal).unwrap()}})).unwrap(),duration_ms:1}
            }
            fn stop_and_confirm(&mut self) -> bool {
                self.stops += 1;
                self.stop
            }
        }
        for (status, stopped, expected) in [
            (ModelStatus::Completed, true, ModelCallResult::ValidProposal),
            (ModelStatus::Timeout, true, ModelCallResult::Timeout),
            (ModelStatus::Cancelled, false, ModelCallResult::Error),
        ] {
            let mut f = Fixture::new();
            let mut p = crate::model::context::tests::profile(&f);
            p.weight_manifest = doc(&mut f.registry, "model-weights", b"weights");
            p.template = doc(&mut f.registry, "model-template", b"template");
            p.tokenizer = doc(&mut f.registry, "model-tokenizer", b"tokenizer");
            p.request_template = doc(
                &mut f.registry,
                "model-request",
                &crate::model::ollama::template_bytes().unwrap(),
            );
            p.response_schema = doc(
                &mut f.registry,
                "model-response",
                &crate::model::ollama::schema_bytes().unwrap(),
            );
            let pin = install(
                &mut f.registry,
                ProfileDocument {
                    schema_version: WireVersion::V0_1_0,
                    profile_id: "fixture-model".into(),
                    profile_version: "0.1.0".into(),
                    kind: ProfileKind::Model,
                    definition: Definition::Model(Box::new(p)),
                },
            );
            let mut cfg = f.policy.record().payload().configuration().clone();
            cfg.inherited_policy_refs.clear();
            cfg.model.profile = Some(pin.clone());
            cfg.budget_caps.max_context_tokens = UInt::new(6144);
            cfg.budget_caps.max_model_calls = UInt::new(1);
            cfg.budget_caps.max_model_response_bytes = UInt::new(262144);
            f.root = record(
                2,
                PolicyPayload::new("root".into(), "1".into(), cfg).unwrap(),
            );
            f.compiled = compile(
                f.root.reference(),
                run_id(),
                CompileLimits {
                    max_records: 8,
                    max_edges: 8,
                },
                |_| Ok(f.root.clone()),
            )
            .unwrap();
            f.policy = StoredRecord::new(
                f.compiled
                    .clone()
                    .into_record(
                        "effective".into(),
                        "1".into(),
                        id(3),
                        crate::wash::plan::tests::now(0),
                    )
                    .unwrap(),
            )
            .unwrap();
            let mut run = f.run.record().payload().clone();
            run.policy_ref = f.policy.reference();
            run.requested_model_profile = Some(pin.profile_id.clone());
            run.limits.max_model_calls = UInt::new(1);
            run.limits.max_context_tokens = UInt::new(6144);
            f.run = record(1, run);
            let mut grant = f.grant.record().payload().clone();
            grant.policy_ref = f.policy.reference();
            grant.run_request_ref = f.run.reference();
            grant
                .permitted_actions
                .push(AuthorityAction::SendModelContext);
            f.grant = record(90, grant);
            let mut port = Port {
                status,
                stop: stopped,
                calls: 0,
                stops: 0,
            };
            let mut counter = crate::model::context::tests::Counter::default();
            let mut runner = ScriptedRunner::default();
            let mut clock = clock();
            let result = prepare_checked_model_wash(
                CheckedWashRequest {
                    preparing: None,
                    source: f.source_request(),
                    run_grant: &f.grant,
                    profiles: &f.profiles,
                    registry: &f.registry,
                },
                ModelDispatch {
                    pin: &pin,
                    selection: crate::model::context::ContextSelection {
                        editable: vec!["src/lib.rs".parse().unwrap()],
                        read_only: vec![],
                    },
                    intents: vec![Intent {
                        intent_id: OperationId::from_random_bytes([80; 16]),
                        kind: IntentKind::RemoveMarker,
                        instruction: "Remove only the registered optional marker.".into(),
                        target_paths: vec!["src/lib.rs".parse().unwrap()],
                    }],
                    counter: &mut counter,
                    port: &mut port,
                    qualified: Gate::Pass,
                },
                &mut runner,
                &mut clock,
                || false,
            );
            assert_eq!(port.calls, 1);
            assert!(port.stops > 0);
            let h = if let Ok(CheckedWash::Ready { wash, .. }) = result {
                assert_eq!(status, ModelStatus::Completed);
                wash.journal.history().unwrap()
            } else {
                assert_ne!(status, ModelStatus::Completed);
                SqliteJournal::snapshot(&f.disk.state).unwrap()
            };
            let calls = h
                .records
                .values()
                .filter_map(|r| {
                    if let RecordObject::ModelCall(r) = r {
                        Some(r)
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>();
            assert_eq!(calls.len(), 1);
            let call: &ModelCallPayload = calls[0].record().payload();
            assert_eq!(call.result, expected);
            assert_eq!(call.context_paths, vec!["src/lib.rs".parse().unwrap()]);
            let blobs = crate::evidence::blobs::BlobStore::open(&f.disk.state, false).unwrap();
            for (hash, bytes) in f.registry.attachments(&pin).unwrap() {
                assert_eq!(blobs.read(hash).unwrap(), bytes);
            }
            assert!(
                !canonical_json(&serde_json::to_vec(calls[0]).unwrap())
                    .unwrap()
                    .windows(b"content_utf8".len())
                    .any(|w| w == b"content_utf8")
            );
        }
    }
    #[test]
    fn scripted_validation_reaches_review_with_exact_durable_reports_and_unchanged_source() {
        let f = Fixture::new();
        let original = std::fs::read(f.disk.source.join("src/lib.rs")).unwrap();
        let mut runner = ScriptedRunner::default();
        let mut clock = clock();
        let CheckedWash::Ready {
            mut wash,
            validation,
        } = prepare(&f, &mut runner, &mut clock)
        else {
            panic!("fixture should pass backend validation");
        };
        assert_eq!(
            validation.preflight.record().payload().stage,
            ValidationStage::Preflight
        );
        assert_eq!(validation.baseline.record().payload().checks.len(), 11);
        assert_eq!(
            validation.baseline.record().payload().aggregate,
            Aggregate::Pass
        );
        assert!(
            wash.plan().verified().is_some(),
            "policy preserves Cargo configuration and permits only the marker"
        );
        let grant = approval(&wash);
        let applied = wash
            .apply(Some(&grant), component(), &mut clock, || false)
            .unwrap();
        let report = wash
            .validate_candidate(
                CandidateValidationRequest {
                    validation: &validation,
                    applied: &applied,
                    registry: &f.registry,
                    pack: &f.pack,
                    limits: &crate::analysis::tests::limits(),
                },
                &mut runner,
                &mut clock,
                || false,
            )
            .unwrap();
        assert_eq!(report.record().payload().aggregate, Aggregate::Pass);
        assert_eq!(
            wash.journal().view().unwrap().writer.stage,
            Stage::AwaitingReview
        );
        assert_eq!(wash.journal().view().unwrap().outcome, None);
        assert_eq!(
            std::fs::read(f.disk.source.join("src/lib.rs")).unwrap(),
            original
        );
        assert_eq!(
            wash.journal()
                .record::<crate::domain::records::ValidationReportPayload>(report.reference())
                .unwrap(),
            report
        );
        let view = wash.journal().view().unwrap();
        drop(wash);
        let store = SqliteJournal::open(&f.disk.state, Some(view.journal)).unwrap();
        assert_eq!(store.view().unwrap().outcome, Some(Outcome::Incomplete));
        assert_eq!(
            store.view().unwrap().writer.active_artifact,
            view.writer.active_artifact
        );
    }
    #[test]
    fn unavailable_preflight_retains_complete_report_and_never_mutates() {
        let f = Fixture::new();
        let mut runner = ScriptedRunner {
            unavailable: true,
            ..Default::default()
        };
        let mut clock = clock();
        let CheckedWash::Blocked { journal, report } = prepare(&f, &mut runner, &mut clock) else {
            panic!("unavailable runtime cannot pass");
        };
        assert_eq!(report.record().payload().aggregate, Aggregate::Incomplete);
        assert_eq!(report.record().payload().checks.len(), 3);
        assert_eq!(journal.view().unwrap().outcome, Some(Outcome::Blocked));
        assert_eq!(runner.calls, 1);
        assert!(
            journal
                .events()
                .unwrap()
                .iter()
                .all(|e| e.event().event_type() != EventType::MutationIntent)
        );
    }
    #[test]
    fn malformed_runner_evidence_is_a_complete_error_report_without_mutation() {
        let f = Fixture::new();
        let mut runner = ScriptedRunner {
            invalid_qualification: true,
            ..Default::default()
        };
        let mut clock = clock();
        let CheckedWash::Blocked { journal, report } = prepare(&f, &mut runner, &mut clock) else {
            panic!("malformed proof cannot pass")
        };
        assert_eq!(report.record().payload().aggregate, Aggregate::Incomplete);
        assert_eq!(report.record().payload().checks.len(), 3);
        assert!(
            report
                .record()
                .payload()
                .checks
                .iter()
                .any(|c| c.result == crate::domain::validation::CheckStatus::Error)
        );
        assert_eq!(journal.view().unwrap().outcome, Some(Outcome::Blocked));
        assert_eq!(runner.calls, 1);
        assert_eq!(journal.view().unwrap().writer.applied_files.get(), 0);
    }
    #[test]
    fn unconfirmed_runner_stop_is_incomplete_and_cannot_reach_review() {
        let f = Fixture::new();
        let mut runner = ScriptedRunner {
            uncertain: true,
            ..Default::default()
        };
        let mut clock = clock();
        let CheckedWash::Blocked { journal, report } = prepare(&f, &mut runner, &mut clock) else {
            panic!()
        };
        assert_eq!(report.record().payload().aggregate, Aggregate::Incomplete);
        assert_eq!(journal.view().unwrap().outcome, Some(Outcome::Incomplete));
    }
    #[test]
    fn failed_baseline_blocks_before_cleanup_and_preserves_exact_check_results() {
        let f = Fixture::new();
        let mut runner = ScriptedRunner {
            fail_tests: true,
            ..Default::default()
        };
        let mut clock = clock();
        let CheckedWash::Blocked { journal, report } = prepare(&f, &mut runner, &mut clock) else {
            panic!()
        };
        assert_eq!(report.record().payload().stage, ValidationStage::Baseline);
        assert_eq!(report.record().payload().aggregate, Aggregate::Fail);
        assert_eq!(report.record().payload().checks.len(), 11);
        assert_eq!(journal.view().unwrap().outcome, Some(Outcome::Blocked));
        assert_eq!(journal.view().unwrap().writer.applied_files.get(), 0);
    }
    #[test]
    fn failed_or_changed_candidate_test_inventory_cannot_pass_the_frozen_plan() {
        for changed in [false, true] {
            let f = Fixture::new();
            let mut runner = ScriptedRunner::default();
            let mut clock = clock();
            let CheckedWash::Ready {
                mut wash,
                validation,
            } = prepare(&f, &mut runner, &mut clock)
            else {
                panic!()
            };
            let grant = approval(&wash);
            let applied = wash
                .apply(Some(&grant), component(), &mut clock, || false)
                .unwrap();
            runner.fail_tests = !changed;
            runner.different_tests = changed;
            let report = wash
                .validate_candidate(
                    CandidateValidationRequest {
                        validation: &validation,
                        applied: &applied,
                        registry: &f.registry,
                        pack: &f.pack,
                        limits: &crate::analysis::tests::limits(),
                    },
                    &mut runner,
                    &mut clock,
                    || false,
                )
                .unwrap();
            assert_ne!(report.record().payload().aggregate, Aggregate::Pass);
            assert_eq!(
                wash.journal().view().unwrap().outcome,
                Some(Outcome::Blocked)
            );
            assert_eq!(
                wash.journal().view().unwrap().writer.active_artifact,
                Some(applied.candidate.manifest().digest().unwrap())
            );
        }
    }
    #[test]
    fn revoked_validation_authority_launches_no_candidate_checks() {
        let f = Fixture::new();
        let mut runner = ScriptedRunner::default();
        let mut clock = clock();
        let CheckedWash::Ready {
            mut wash,
            validation,
        } = prepare(&f, &mut runner, &mut clock)
        else {
            panic!()
        };
        let grant = approval(&wash);
        let applied = wash
            .apply(Some(&grant), component(), &mut clock, || false)
            .unwrap();
        let revocation = StoredRecord::new(
            RecordEnvelope::new(
                id(92),
                run_id(),
                wash.budget.borrow().at(),
                None,
                RevocationPayload {
                    authorization_ref: f.grant.reference(),
                    actor: wash.session.clone(),
                    reason_code: BuiltinReason::AuthRevoked.into(),
                },
            )
            .unwrap(),
        )
        .unwrap();
        wash.revoke(&revocation).unwrap();
        let calls = runner.calls;
        assert!(
            wash.validate_candidate(
                CandidateValidationRequest {
                    validation: &validation,
                    applied: &applied,
                    registry: &f.registry,
                    pack: &f.pack,
                    limits: &crate::analysis::tests::limits()
                },
                &mut runner,
                &mut clock,
                || false
            )
            .is_err()
        );
        assert_eq!(runner.calls, calls);
        assert_eq!(
            wash.journal().view().unwrap().outcome,
            Some(Outcome::Blocked)
        );
    }
    fn reviewed() -> (Fixture, Box<PreparedWash>, impl FnMut() -> TimeObservation) {
        let f = Fixture::new();
        let mut runner = ScriptedRunner::default();
        let mut clock = clock();
        let CheckedWash::Ready {
            mut wash,
            validation,
        } = prepare(&f, &mut runner, &mut clock)
        else {
            panic!("fixture blocked");
        };
        let grant = approval(&wash);
        let applied = wash
            .apply(Some(&grant), component(), &mut clock, || false)
            .unwrap();
        wash.validate_candidate(
            CandidateValidationRequest {
                validation: &validation,
                applied: &applied,
                registry: &f.registry,
                pack: &f.pack,
                limits: &crate::analysis::tests::limits(),
            },
            &mut runner,
            &mut clock,
            || false,
        )
        .unwrap();
        (f, wash, clock)
    }
    fn export_grant(
        f: &Fixture,
        review: &StoredRecord<crate::domain::records::ReviewPayload>,
        token: String,
    ) -> StoredRecord<AuthorizationPayload> {
        use crate::domain::records::GrantBindings;
        StoredRecord::new(
            RecordEnvelope::new(
                id(93),
                run_id(),
                review.record().recorded_at(),
                None,
                AuthorizationPayload {
                    grant_kind: GrantKind::Export,
                    actor: actor(),
                    run_request_ref: f.run.reference(),
                    policy_ref: f.policy.reference(),
                    decision_refs: review.record().payload().disposition_refs.clone(),
                    bindings: GrantBindings {
                        artifact_hash: Some(review.record().payload().artifact_hash),
                        plan_ref: None,
                        review_ref: Some(review.reference()),
                        export_profile: Some("cw-source-evidence-v1".into()),
                        destination_token: Some(token),
                    },
                    permitted_actions: vec![AuthorityAction::Export],
                    valid_until: None,
                },
            )
            .unwrap(),
        )
        .unwrap()
    }
    #[test]
    fn reviewed_candidate_exports_to_fresh_bundle_with_separate_receipt_and_offline_verification() {
        use crate::domain::records::ReviewDecision;
        let (f, mut wash, mut clock) = reviewed();
        let original = std::fs::read(f.disk.source.join("src/lib.rs")).unwrap();
        let cp = wash.journal().view().unwrap().journal;
        let review = wash
            .review(
                cp,
                &actor(),
                ReviewDecision::ApproveExport,
                vec![],
                &mut clock,
                || false,
            )
            .unwrap();
        assert_eq!(
            wash.journal().view().unwrap().writer.stage,
            Stage::AwaitingReview
        );
        let path = f.disk.root.join("exported");
        let token = wash.destination_token(&path).unwrap();
        let grant = export_grant(&f, &review, token);
        let cp = wash.journal().view().unwrap().journal;
        let published = wash
            .export(
                ExportRequest {
                    expected: cp,
                    session: &actor(),
                    grant: &grant,
                    destination: &path,
                    registry: &f.registry,
                },
                &mut clock,
                || false,
            )
            .unwrap();
        let proof = crate::export::verify::inspect(published.path(), true).unwrap();
        assert!(proof.source_verified && proof.record_consistency && proof.receipt_verified);
        assert!(!proof.full_history_replayable);
        assert_eq!(proof.receipt_ref, Some(published.receipt().reference()));
        assert_eq!(
            wash.journal().view().unwrap().outcome,
            Some(Outcome::Exported)
        );
        assert_eq!(
            std::fs::read(f.disk.source.join("src/lib.rs")).unwrap(),
            original
        );
        let output = std::fs::read_to_string(path.join("source/src/lib.rs")).unwrap();
        assert!(!output.contains("Generated by Sample"));
        assert!(output.contains("Copyright Example"));
        let manifest: StoredRecord<crate::domain::records::ExportManifestPayload> =
            crate::domain::identity::decode_json(
                &std::fs::read(path.join("evidence/export-manifest.json")).unwrap(),
            )
            .unwrap();
        assert!(
            !manifest
                .record()
                .payload()
                .records
                .contains(&manifest.reference())
        );
        assert!(
            !manifest
                .record()
                .payload()
                .records
                .contains(&published.receipt().reference())
        );
        let original_hash = crate::domain::identity::Digest::of_bytes(&original);
        assert!(
            !path
                .join(format!(
                    "evidence/blobs/sha256/{}",
                    crate::export::bundle::hex(original_hash)
                ))
                .exists()
        );
        let view = wash.journal().view().unwrap();
        drop(wash);
        let reopened = SqliteJournal::open(&f.disk.state, Some(view.journal)).unwrap();
        assert_eq!(reopened.view().unwrap().outcome, Some(Outcome::Exported));
        std::fs::set_permissions(
            path.join("source/src/lib.rs"),
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )
        .unwrap();
        std::fs::write(path.join("source/src/lib.rs"), b"tampered").unwrap();
        assert!(crate::export::verify::inspect(&path, true).is_err());
    }
    #[test]
    fn review_reject_and_rework_have_distinct_lifecycle_and_never_publish() {
        use crate::domain::records::ReviewDecision;
        for decision in [ReviewDecision::Reject, ReviewDecision::Rework] {
            let (f, mut wash, mut clock) = reviewed();
            let cp = wash.journal().view().unwrap().journal;
            let mut other = actor();
            other.subject = "other".into();
            assert!(
                wash.review(cp, &other, decision, vec![], &mut clock, || false)
                    .is_err()
            );
            wash.review(cp, &actor(), decision, vec![], &mut clock, || false)
                .unwrap();
            let view = wash.journal().view().unwrap();
            if decision == ReviewDecision::Reject {
                assert_eq!(view.outcome, Some(Outcome::Cancelled));
            } else {
                assert_eq!(view.writer.stage, Stage::Planning);
                assert_eq!(view.outcome, None);
            }
            assert!(!f.disk.root.join("exported").exists());
        }
    }
    #[test]
    fn export_rejects_stale_checkpoint_wrong_destination_missing_review_and_revocation() {
        use crate::domain::records::{ReviewDecision, RevocationPayload};
        use crate::ports::store::MutationJournal;
        for mode in 0..5 {
            let (f, mut wash, mut clock) = reviewed();
            let stale = wash.journal().view().unwrap().journal;
            let review = wash
                .review(
                    stale,
                    &actor(),
                    ReviewDecision::ApproveExport,
                    vec![],
                    &mut clock,
                    || false,
                )
                .unwrap();
            let path = f.disk.root.join("exported");
            let grant = export_grant(&f, &review, wash.destination_token(&path).unwrap());
            if mode == 4 {
                wash.review(
                    wash.journal().view().unwrap().journal,
                    &actor(),
                    ReviewDecision::ApproveExport,
                    vec!["Revised approval".into()],
                    &mut clock,
                    || false,
                )
                .unwrap();
            }
            if mode == 2 {
                let rev = StoredRecord::new(
                    RecordEnvelope::new(
                        id(94),
                        run_id(),
                        clock().wall,
                        None,
                        RevocationPayload {
                            authorization_ref: f.grant.reference(),
                            actor: actor(),
                            reason_code: BuiltinReason::Cancelled.into(),
                        },
                    )
                    .unwrap(),
                )
                .unwrap();
                wash.journal.append_revocation(&rev).unwrap();
            }
            let cp = if mode == 0 {
                stale
            } else {
                wash.journal().view().unwrap().journal
            };
            let target = if mode == 1 {
                f.disk.root.join("elsewhere")
            } else {
                path.clone()
            };
            if mode == 3 {
                std::fs::create_dir(&path).unwrap();
            }
            assert!(
                wash.export(
                    ExportRequest {
                        expected: cp,
                        session: &actor(),
                        grant: &grant,
                        destination: &target,
                        registry: &f.registry
                    },
                    &mut clock,
                    || false
                )
                .is_err(),
                "case {mode}"
            );
            assert!(!path.join("source").exists());
            assert_ne!(
                wash.journal().view().unwrap().outcome,
                Some(Outcome::Exported)
            );
        }
    }
    #[test]
    fn invalid_destination_preserves_current_review_for_a_fresh_export_attempt() {
        let (f, mut wash, mut clock) = reviewed();
        let original = std::fs::read(f.disk.source.join("src/lib.rs")).unwrap();
        let review = wash
            .review(
                wash.journal().view().unwrap().journal,
                &actor(),
                crate::domain::records::ReviewDecision::ApproveExport,
                vec![],
                &mut clock,
                || false,
            )
            .unwrap();
        let checkpoint = wash.journal().view().unwrap();
        let existing = f.disk.root.join("existing");
        std::fs::create_dir(&existing).unwrap();
        for path in [
            existing,
            f.disk.source.join("output"),
            f.disk.state.join("output"),
        ] {
            assert!(wash.destination_token(&path).is_err());
            assert_eq!(wash.journal().view().unwrap(), checkpoint);
        }
        let path = f.disk.root.join("fresh-export");
        let grant = export_grant(&f, &review, wash.destination_token(&path).unwrap());
        wash.export(
            ExportRequest {
                expected: checkpoint.journal,
                session: &actor(),
                grant: &grant,
                destination: &path,
                registry: &f.registry,
            },
            &mut clock,
            || false,
        )
        .unwrap();
        assert_eq!(
            wash.journal().view().unwrap().outcome,
            Some(Outcome::Exported)
        );
        assert_eq!(
            std::fs::read(f.disk.source.join("src/lib.rs")).unwrap(),
            original
        );
    }
    #[test]
    fn export_cancellation_after_preparation_is_incomplete_and_never_accepted() {
        use crate::domain::records::ReviewDecision;
        let (f, mut wash, mut clock) = reviewed();
        let review = wash
            .review(
                wash.journal().view().unwrap().journal,
                &actor(),
                ReviewDecision::ApproveExport,
                vec![],
                &mut clock,
                || false,
            )
            .unwrap();
        let path = f.disk.root.join("exported");
        let grant = export_grant(&f, &review, wash.destination_token(&path).unwrap());
        let mut n = 0;
        let result = wash.export(
            ExportRequest {
                expected: wash.journal().view().unwrap().journal,
                session: &actor(),
                grant: &grant,
                destination: &path,
                registry: &f.registry,
            },
            &mut clock,
            || {
                n += 1;
                n >= 4
            },
        );
        assert!(result.is_err());
        assert_eq!(
            wash.journal().view().unwrap().outcome,
            Some(Outcome::Incomplete)
        );
        assert!(!path.exists());
    }
    fn exported() -> (
        Fixture,
        Box<PreparedWash>,
        crate::export::publish::PublishedExport,
    ) {
        let (f, mut wash, mut clock) = reviewed();
        let review = wash
            .review(
                wash.journal().view().unwrap().journal,
                &actor(),
                crate::domain::records::ReviewDecision::ApproveExport,
                vec![],
                &mut clock,
                || false,
            )
            .unwrap();
        let path = f.disk.root.join("exported");
        let grant = export_grant(&f, &review, wash.destination_token(&path).unwrap());
        let published = wash
            .export(
                ExportRequest {
                    expected: wash.journal().view().unwrap().journal,
                    session: &actor(),
                    grant: &grant,
                    destination: &path,
                    registry: &f.registry,
                },
                &mut clock,
                || false,
            )
            .unwrap();
        (f, wash, published)
    }
    #[test]
    fn offline_verifier_rejects_missing_receipt_required_blob_extra_file_directory_and_exec_bit() {
        use std::os::unix::fs::PermissionsExt;
        let (_f, _wash, published) = exported();
        let path = published.path();
        let receipt_path = path.join("evidence/export-receipt.json");
        let bytes = std::fs::read(&receipt_path).unwrap();
        std::fs::remove_file(&receipt_path).unwrap();
        assert!(crate::export::verify::inspect(path, true).is_err());
        assert!(
            !crate::export::verify::inspect(path, false)
                .unwrap()
                .receipt_verified
        );
        std::fs::write(&receipt_path, &bytes).unwrap();
        let manifest: StoredRecord<crate::domain::records::ExportManifestPayload> =
            crate::domain::identity::decode_json(
                &std::fs::read(path.join("evidence/export-manifest.json")).unwrap(),
            )
            .unwrap();
        let a = &manifest.record().payload().attachments[0];
        let member = path.join(format!(
            "evidence/blobs/sha256/{}",
            crate::export::bundle::hex(a.blob.digest)
        ));
        let data = std::fs::read(&member).unwrap();
        std::fs::remove_file(&member).unwrap();
        assert!(crate::export::verify::inspect(path, true).is_err());
        std::fs::write(&member, data).unwrap();
        std::fs::write(path.join("extra"), b"unlisted").unwrap();
        assert!(crate::export::verify::inspect(path, true).is_err());
        std::fs::remove_file(path.join("extra")).unwrap();
        std::fs::create_dir(path.join("extra")).unwrap();
        assert!(crate::export::verify::inspect(path, true).is_err());
        std::fs::remove_dir(path.join("extra")).unwrap();
        let source = path.join("source/src/lib.rs");
        std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o500)).unwrap();
        assert!(crate::export::verify::inspect(path, true).is_err());
        std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o400)).unwrap();
        let record = path.join(format!(
            "evidence/records/{}.json",
            manifest.record().payload().records[0].record_id
        ));
        let data = std::fs::read(&record).unwrap();
        std::fs::remove_file(&record).unwrap();
        assert!(crate::export::verify::inspect(path, true).is_err());
        std::fs::write(record, data).unwrap();
        assert!(crate::export::verify::inspect(path, true).is_ok());
    }
    #[test]
    fn publication_interrupted_after_rename_never_creates_an_accepted_export() {
        let (f, mut wash, mut clock) = reviewed();
        let review = wash
            .review(
                wash.journal().view().unwrap().journal,
                &actor(),
                crate::domain::records::ReviewDecision::ApproveExport,
                vec![],
                &mut clock,
                || false,
            )
            .unwrap();
        let path = f.disk.root.join("exported");
        let grant = export_grant(&f, &review, wash.destination_token(&path).unwrap());
        let result = wash.export(
            ExportRequest {
                expected: wash.journal().view().unwrap().journal,
                session: &actor(),
                grant: &grant,
                destination: &path,
                registry: &f.registry,
            },
            &mut clock,
            || path.exists(),
        );
        assert!(result.is_err());
        assert!(path.join("source").is_dir());
        assert!(!path.join("evidence/export-receipt.json").exists());
        assert!(crate::export::verify::inspect(&path, true).is_err());
        assert_eq!(
            wash.journal().view().unwrap().outcome,
            Some(Outcome::Incomplete)
        );
        let cp = wash.journal().view().unwrap().journal;
        drop(wash);
        assert_eq!(
            SqliteJournal::open(&f.disk.state, Some(cp))
                .unwrap()
                .view()
                .unwrap()
                .outcome,
            Some(Outcome::Incomplete)
        );
    }
    #[test]
    fn rework_repeats_checks_binds_fresh_plan_and_exports_with_original_input_history() {
        let f = Fixture::new();
        let original = f.source.manifest().digest().unwrap();
        let original_bytes = std::fs::read(f.disk.source.join("src/lib.rs")).unwrap();
        let mut runner = ScriptedRunner::default();
        let mut clock = clock();
        let CheckedWash::Ready {
            mut wash,
            validation,
        } = prepare(&f, &mut runner, &mut clock)
        else {
            panic!("fixture blocked")
        };
        let old_plan = wash.plan().plan().reference();
        let old_grant = approval(&wash);
        let applied = wash
            .apply(Some(&old_grant), component(), &mut clock, || false)
            .unwrap();
        wash.validate_candidate(
            CandidateValidationRequest {
                validation: &validation,
                applied: &applied,
                registry: &f.registry,
                pack: &f.pack,
                limits: &crate::analysis::tests::limits(),
            },
            &mut runner,
            &mut clock,
            || false,
        )
        .unwrap();
        wash.review(
            wash.journal.view().unwrap().journal,
            &actor(),
            crate::domain::records::ReviewDecision::Rework,
            vec![],
            &mut clock,
            || false,
        )
        .unwrap();
        let validation = wash
            .rework(
                ReworkRequest {
                    expected: wash.journal.view().unwrap().journal,
                    applied: &applied,
                    profiles: &f.profiles,
                    registry: &f.registry,
                    pack: &f.pack,
                    limits: &crate::analysis::tests::limits(),
                },
                &mut runner,
                &mut clock,
                || false,
            )
            .unwrap();
        let new_plan = wash.plan().plan().reference();
        assert_ne!(old_plan, new_plan);
        assert_eq!(
            wash.plan().plan().record().payload().previous_plan_ref,
            Some(old_plan)
        );
        assert_ne!(
            old_grant.record().payload().bindings.plan_ref,
            Some(new_plan)
        );
        let change = StoredRecord::new(
            RecordEnvelope::new(
                id(94),
                run_id(),
                wash.budget.borrow().at(),
                None,
                approval(&wash).record().payload().clone(),
            )
            .unwrap(),
        )
        .unwrap();
        let next = wash
            .apply(Some(&change), component(), &mut clock, || false)
            .unwrap();
        wash.validate_candidate(
            CandidateValidationRequest {
                validation: &validation,
                applied: &next,
                registry: &f.registry,
                pack: &f.pack,
                limits: &crate::analysis::tests::limits(),
            },
            &mut runner,
            &mut clock,
            || false,
        )
        .unwrap();
        let review = wash
            .review(
                wash.journal.view().unwrap().journal,
                &actor(),
                crate::domain::records::ReviewDecision::ApproveExport,
                vec![],
                &mut clock,
                || false,
            )
            .unwrap();
        let path = f.disk.root.join("reworked-export");
        let grant = export_grant(&f, &review, wash.destination_token(&path).unwrap());
        let published = wash
            .export(
                ExportRequest {
                    expected: wash.journal.view().unwrap().journal,
                    session: &actor(),
                    grant: &grant,
                    destination: &path,
                    registry: &f.registry,
                },
                &mut clock,
                || false,
            )
            .unwrap();
        let verified = crate::export::verify::inspect(published.path(), true).unwrap();
        assert!(verified.receipt_verified);
        let h = wash.journal.history().unwrap();
        assert_eq!(
            crate::evidence::closure::original_input(&h).unwrap(),
            original
        );
        assert_eq!(
            std::fs::read(f.disk.source.join("src/lib.rs")).unwrap(),
            original_bytes
        );
        assert_eq!(h.records.values().filter(|r|matches!(r,RecordObject::ValidationReport(r)if r.record().payload().stage==ValidationStage::Baseline)).count(),2);
    }
    #[test]
    fn terminal_orphan_retention_records_intent_and_result_and_keeps_export_verifiable() {
        use crate::domain::records::{RetentionPayload, RetentionReason, RetentionStatus};
        let (f, mut wash, published) = exported();
        let blobs = crate::evidence::blobs::BlobStore::open(&f.disk.state, false).unwrap();
        let orphan = Digest::of_bytes(b"unreferenced failed staging bytes");
        blobs
            .put(orphan, b"unreferenced failed staging bytes")
            .unwrap();
        assert!(wash.journal.orphan_blobs().unwrap().contains(&orphan));
        let pinned = crate::evidence::retention::pinned(&wash.journal.history().unwrap())
            .unwrap()
            .into_iter()
            .find(|h| wash.journal.blob(*h).is_ok())
            .unwrap();
        let make = |hash, owner: Actor| {
            let at = journal::now().unwrap();
            (
                StoredRecord::new(
                    RecordEnvelope::new(
                        RecordId::from_random_bytes(journal::random_bytes().unwrap()),
                        run_id(),
                        at,
                        None,
                        RetentionPayload {
                            operation_id: OperationId::from_random_bytes(
                                journal::random_bytes().unwrap(),
                            ),
                            actor: owner,
                            affected_record_refs: vec![],
                            affected_blob_hashes: vec![hash],
                            reason: RetentionReason::OrphanCleanup,
                            status: RetentionStatus::Planned,
                            effective_at: None,
                        },
                    )
                    .unwrap(),
                )
                .unwrap(),
                at,
            )
        };
        let (p, at) = make(pinned, actor());
        assert!(
            wash.journal
                .retain(wash.journal.view().unwrap().journal, &p, at)
                .is_err()
        );
        let mut foreign = actor();
        foreign.subject = "another-owner".into();
        let (p, at) = make(orphan, foreign);
        assert!(
            wash.journal
                .retain(wash.journal.view().unwrap().journal, &p, at)
                .is_err()
        );
        let (p, at) = make(orphan, actor());
        let cp = wash.journal.view().unwrap().journal;
        let done = wash.journal.retain(cp, &p, at).unwrap();
        assert_eq!(done.record().payload().status, RetentionStatus::Completed);
        assert_eq!(done.record().supersedes(), Some(p.reference()));
        assert!(wash.journal.blob(orphan).is_err());
        assert!(wash.journal.blob(pinned).is_ok());
        assert!(wash.journal.retain(cp, &p, at).is_err());
        assert!(
            crate::export::verify::inspect(published.path(), true)
                .unwrap()
                .receipt_verified
        );
        let cp = wash.journal.view().unwrap().journal;
        drop(wash);
        let recovered = SqliteJournal::open(&f.disk.state, Some(cp)).unwrap();
        assert_eq!(recovered.view().unwrap().outcome, Some(Outcome::Exported));
        assert_eq!(
            recovered
                .history()
                .unwrap()
                .records
                .values()
                .filter(|r| matches!(r, RecordObject::Retention(_)))
                .count(),
            2
        );
    }
    #[test]
    fn recovery_reconciles_only_a_fully_published_matching_receipt_without_reexecuting() {
        for corrupt in [false, true] {
            let (f, mut wash, mut clock) = reviewed();
            let review = wash
                .review(
                    wash.journal.view().unwrap().journal,
                    &actor(),
                    crate::domain::records::ReviewDecision::ApproveExport,
                    vec![],
                    &mut clock,
                    || false,
                )
                .unwrap();
            let path = f.disk.root.join("reconciled");
            let destination =
                crate::export::publish::Destination::new(&f.disk.source, &f.disk.state, &path)
                    .unwrap();
            let grant = export_grant(&f, &review, destination.token().into());
            let cp = wash
                .journal
                .authorize_export(
                    wash.journal.view().unwrap().journal,
                    &grant,
                    &actor(),
                    clock().wall,
                )
                .unwrap();
            let bundle = crate::export::bundle::build(
                &wash.journal.history().unwrap(),
                &f.registry,
                review.reference(),
                grant.reference(),
                id(130),
                clock().wall,
                |d| wash.journal.blob(d),
            )
            .unwrap();
            let op = OperationId::from_random_bytes([131; 16]);
            wash.journal.publication_locator(&destination, op).unwrap();
            wash.journal
                .prepare_export(cp, &bundle.manifest, op, clock().wall)
                .unwrap();
            let published = crate::export::publish::publish(
                &bundle,
                destination,
                op,
                id(132),
                actor(),
                &mut || Ok(clock().wall),
            )
            .unwrap();
            assert!(published.verify().is_ok());
            if corrupt {
                let receipt = path.join("evidence/export-receipt.json");
                std::fs::set_permissions(
                    &receipt,
                    std::os::unix::fs::PermissionsExt::from_mode(0o600),
                )
                .unwrap();
                std::fs::write(receipt, b"{}").unwrap();
            }
            let cp = wash.journal.view().unwrap().journal;
            drop(wash);
            let recovered = SqliteJournal::recover(&f.disk.state, Some(cp)).unwrap();
            assert_eq!(
                recovered.view().unwrap().outcome,
                Some(if corrupt {
                    Outcome::Incomplete
                } else {
                    Outcome::Exported
                })
            );
            assert_eq!(
                recovered
                    .history()
                    .unwrap()
                    .records
                    .values()
                    .filter(|r| matches!(r, RecordObject::Recovery(_)))
                    .count(),
                1
            );
            let cp = recovered.view().unwrap().journal;
            drop(recovered);
            let again = SqliteJournal::recover(&f.disk.state, Some(cp)).unwrap();
            assert_eq!(again.view().unwrap().journal, cp);
        }
    }
    #[test]
    fn reopening_prepared_export_quarantines_without_repeating_publication() {
        use crate::domain::identity::{OperationId, RecordId};
        let (f, mut wash, mut clock) = reviewed();
        let review = wash
            .review(
                wash.journal().view().unwrap().journal,
                &actor(),
                crate::domain::records::ReviewDecision::ApproveExport,
                vec![],
                &mut clock,
                || false,
            )
            .unwrap();
        let path = f.disk.root.join("exported");
        let grant = export_grant(&f, &review, wash.destination_token(&path).unwrap());
        let cp = wash
            .journal
            .authorize_export(
                wash.journal().view().unwrap().journal,
                &grant,
                &actor(),
                clock().wall,
            )
            .unwrap();
        let h = wash.journal.history().unwrap();
        let bundle = crate::export::bundle::build(
            &h,
            &f.registry,
            review.reference(),
            grant.reference(),
            RecordId::from_random_bytes([130; 16]),
            clock().wall,
            |d| wash.journal.blob(d),
        )
        .unwrap();
        wash.journal
            .prepare_export(
                cp,
                &bundle.manifest,
                OperationId::from_random_bytes([131; 16]),
                clock().wall,
            )
            .unwrap();
        let cp = wash.journal().view().unwrap().journal;
        drop(wash);
        let reopened = SqliteJournal::open(&f.disk.state, Some(cp)).unwrap();
        assert_eq!(reopened.view().unwrap().outcome, Some(Outcome::Incomplete));
        assert!(reopened.view().unwrap().quarantined);
        assert!(!path.exists());
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::{
        analysis::tests as detector,
        domain::{
            identity::{Digest, ProposalId, RecordRef, UInt},
            lifecycle::Outcome,
            policy::{Action, tests::configuration},
            records::{FindingCategory, PathSelector, RunLimits},
        },
        policy::{
            compile::{CompileLimits, compile},
            evaluate::{ChangeAction, ChangeIntent, Evaluator, Gate, Subject},
        },
        wash::plan::tests::{actor, id, now, record, run_id},
        workspace::capture::tests::{Temp, limits},
    };
    use std::fs;
    struct Fixture {
        run: StoredRecord<RunPayload>,
        compiled: CompiledPolicy,
        policy: StoredRecord<PolicyPayload>,
        root: StoredRecord<PolicyPayload>,
        session: Actor,
        pack: DetectorPack,
    }
    impl Fixture {
        fn new() -> Self {
            let mut cfg = configuration();
            cfg.budget_caps.max_files = UInt::new(20);
            cfg.budget_caps.max_input_bytes = UInt::new(65536);
            cfg.budget_caps.max_run_runtime_ms = UInt::new(60000);
            cfg.budget_caps.max_changed_files = UInt::new(2);
            cfg.budget_caps.max_replacement_bytes = UInt::new(65536);
            let root = record(
                2,
                PolicyPayload::new("root".into(), "1".into(), cfg).unwrap(),
            );
            let compiled = compile(
                root.reference(),
                run_id(),
                CompileLimits {
                    max_records: 16,
                    max_edges: 16,
                },
                |_| Ok(root.clone()),
            )
            .unwrap();
            let policy = StoredRecord::new(
                compiled
                    .clone()
                    .into_record("effective".into(), "1".into(), id(3), now(0))
                    .unwrap(),
            )
            .unwrap();
            let session = actor();
            let run = record(
                1,
                RunPayload {
                    mode: RunMode::Inspect,
                    predecessor_run_id: None,
                    source_label: "inspection-fixture".into(),
                    requested_scope: PathSelector {
                        include: vec![],
                        exclude: vec![],
                    },
                    requested_model_profile: None,
                    policy_ref: policy.reference(),
                    limits: RunLimits {
                        max_files: UInt::new(20),
                        max_input_bytes: UInt::new(65536),
                        max_context_tokens: UInt::new(0),
                        max_model_calls: UInt::new(0),
                        max_repair_attempts: UInt::new(0),
                        max_tool_output_bytes: UInt::new(0),
                        max_tool_runtime_ms: UInt::new(0),
                        deadline_at: now(60000),
                    },
                    requested_by: session.clone(),
                },
            );
            Self {
                run,
                compiled,
                policy,
                root,
                session,
                pack: detector::pack(),
            }
        }
        fn request<'a>(&'a self, t: &'a Temp) -> SourceRequest<'a> {
            SourceRequest {
                source: &t.source,
                evidence_root: &t.state,
                run: &self.run,
                session: &self.session,
                compiled: &self.compiled,
                policy: &self.policy,
                policy_sources: std::slice::from_ref(&self.root),
                pack: &self.pack,
                capture_limits: limits(),
                analysis_limits: detector::limits(),
            }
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
    #[test]
    fn preparing_is_durable_without_reading_source_or_inventing_an_artifact() {
        let f = Fixture::new();
        let t = Temp::new();
        std::os::unix::fs::symlink("/outside", t.source.join("unsupported")).unwrap();
        let store = prepare_source(&f.request(&t)).unwrap();
        let snapshot = SqliteJournal::snapshot(&t.state).unwrap();
        let view = snapshot.replay().unwrap();
        assert_eq!(view.writer.stage, Stage::Preparing);
        assert_eq!(view.writer.active_artifact, None);
        assert_eq!(view.outcome, None);
        assert!(snapshot.manifests.is_empty());
        assert!(
            !snapshot
                .records
                .values()
                .any(|r| matches!(r, RecordObject::Capture(_)))
        );
        assert!(SqliteJournal::open(&t.state, None).is_err());
        assert!(SqliteJournal::snapshot(&t.state).is_ok());
        drop(store);
        let recovered = SqliteJournal::open(&t.state, None).unwrap();
        assert_eq!(recovered.view().unwrap().outcome, Some(Outcome::Incomplete));
        assert_eq!(recovered.view().unwrap().writer.active_artifact, None);
        assert!(prepare_source(&f.request(&t)).is_err());
    }
    #[test]
    fn preparing_stops_and_recovery_never_claim_capture_or_success() {
        for outcome in [Outcome::Cancelled, Outcome::Blocked, Outcome::Failed] {
            let f = Fixture::new();
            let t = Temp::new();
            let mut store = prepare_source(&f.request(&t)).unwrap();
            assert!(
                store
                    .stop_source(
                        Outcome::Inspected,
                        BuiltinReason::OperationFailed.into(),
                        now(1)
                    )
                    .is_err()
            );
            store
                .stop_source(outcome, BuiltinReason::OperationFailed.into(), now(1))
                .unwrap();
            let retained = store.view().unwrap();
            assert_eq!(retained.outcome, Some(outcome));
            assert_eq!(retained.writer.active_artifact, None);
            drop(store);
            let mut recovered = SqliteJournal::recover(&t.state, None).unwrap();
            assert_eq!(recovered.view().unwrap(), retained);
            assert!(recovered.begin_capture(None, now(2)).is_err());
        }
    }
    #[test]
    fn capture_stage_is_persisted_before_first_source_read_and_failure_is_closed() {
        let f = Fixture::new();
        let t = Temp::new();
        std::os::unix::fs::symlink("/outside", t.source.join("unsupported")).unwrap();
        let mut n = 0;
        assert!(
            inspect(f.request(&t), || {
                n += 1;
                if n > 1 {
                    let h = SqliteJournal::snapshot(&t.state).unwrap();
                    let v = h.replay().unwrap();
                    assert_eq!(v.writer.stage, Stage::Capturing);
                    assert!(v.writer.active_artifact.is_none());
                }
                TimeObservation {
                    wall: now(n),
                    elapsed_ms: UInt::new(n as u64),
                }
            })
            .is_err()
        );
        let h = SqliteJournal::snapshot(&t.state).unwrap();
        assert_eq!(h.replay().unwrap().outcome, Some(Outcome::Failed));
        assert_eq!(h.replay().unwrap().writer.active_artifact, None);
    }
    #[test]
    fn pre_capture_history_cannot_enter_processing_without_source_identity() {
        let f = Fixture::new();
        let t = Temp::new();
        let store = prepare_source(&f.request(&t)).unwrap();
        let mut h = store.history().unwrap();
        state_event(&mut h, Some(Stage::Preparing), Stage::Capturing, now(1)).unwrap();
        state_event(&mut h, Some(Stage::Capturing), Stage::Analyzing, now(2)).unwrap();
        assert!(h.replay().is_err());
    }
    #[test]
    fn real_repository_inspection_persists_capture_findings_pack_and_terminal_inspected() {
        let f = Fixture::new();
        let t = Temp::new();
        let original = b"// Generated by Sample\n// Copyright Example\nfn main() {}\n";
        t.write("src/a.rs", original);
        t.write("meta.json", br#"{"generator":"Sample","other":"preserve"}"#);
        t.write(".git/config", b"excluded");
        let mut result = inspect(f.request(&t), clock()).unwrap();
        assert_eq!(result.analysis.pack_digest(), f.pack.digest());
        assert_eq!(result.analysis.coverage().len(), 2);
        assert!(
            result
                .findings
                .iter()
                .any(|r| r.record().payload().category() == FindingCategory::ExplicitMarker)
        );
        assert!(
            result
                .findings
                .iter()
                .any(|r| r.record().payload().category() == FindingCategory::Metadata)
        );
        assert!(
            result
                .findings
                .iter()
                .any(|r| r.record().payload().category() == FindingCategory::ProtectedNotice)
        );
        result
            .capture
            .record()
            .payload()
            .verify_manifest(result.source.manifest())
            .unwrap();
        for finding in &result.findings {
            assert_eq!(
                result
                    .journal
                    .record::<FindingPayload>(finding.reference())
                    .unwrap(),
                *finding
            );
            let wire = serde_json::to_string(finding).unwrap();
            assert!(!wire.contains(t.root.to_str().unwrap()));
        }
        assert!(
            result
                .source
                .inventory()
                .excluded_items()
                .any(|i| i.path().as_str() == ".git")
        );
        assert_eq!(fs::read(t.source.join("src/a.rs")).unwrap(), original);
        let object = t
            .state
            .join("blobs")
            .join(f.pack.digest().to_string().replace("sha256:", ""));
        assert_eq!(fs::read(object).unwrap(), f.pack.bytes());
        let view = result.journal.view().unwrap();
        assert_eq!(view.outcome, Some(Outcome::Inspected));
        assert_eq!(
            view.writer.active_artifact,
            Some(result.source.manifest().digest().unwrap())
        );
        assert_eq!(view.writer.applied_files.get(), 0);
        assert!(!view.quarantined);
        assert!(result.journal.finish_inspection(now(500)).is_err());
        drop(result);
        let reopened = SqliteJournal::open(&t.state, Some(view.journal)).unwrap();
        assert_eq!(reopened.view().unwrap(), view);
    }
    #[test]
    fn inspection_reopen_rejects_missing_pinned_detector_attachment() {
        let f = Fixture::new();
        let t = Temp::new();
        t.write("a.rs", b"// Generated by Sample\n");
        let result = inspect(f.request(&t), clock()).unwrap();
        drop(result);
        let object = t
            .state
            .join("blobs")
            .join(f.pack.digest().to_string().replace("sha256:", ""));
        fs::remove_file(object).unwrap();
        assert!(SqliteJournal::open(&t.state, None).is_err());
        assert!(t.state.join("QUARANTINED").exists());
    }
    #[test]
    fn inspection_rejects_wash_mode_foreign_session_excess_caps_and_evidence_inside_source() {
        for mode in 0..4 {
            let mut f = Fixture::new();
            let t = Temp::new();
            t.write("a.rs", b"fn main() {}\n");
            let mut p = f.run.record().payload().clone();
            match mode {
                0 => p.mode = RunMode::Wash,
                1 => f.session.subject = "foreign-session".into(),
                2 => p.limits.max_input_bytes = UInt::new(65537),
                _ => {}
            }
            f.run = record(1, p);
            let mut request = f.request(&t);
            if mode == 3 {
                request.evidence_root = &t.source;
            }
            assert!(inspect(request, clock()).is_err());
            assert!(!t.state.join("journal.sqlite").exists());
            assert_eq!(fs::read(t.source.join("a.rs")).unwrap(), b"fn main() {}\n");
        }
    }
    #[test]
    fn inspection_stops_on_deadline_clock_rollback_and_capture_failure() {
        for mode in 0..3 {
            let f = Fixture::new();
            let t = Temp::new();
            t.write("a.rs", b"fn main() {}\n");
            if mode == 2 {
                std::os::unix::fs::symlink("/outside", t.source.join("link")).unwrap();
            }
            let mut n = 0;
            let result = inspect(f.request(&t), || {
                n += 1;
                TimeObservation {
                    wall: if mode == 0 {
                        now(60000)
                    } else if mode == 1 && n > 1 {
                        now(0)
                    } else {
                        now(n)
                    },
                    elapsed_ms: UInt::new(n as u64),
                }
            });
            assert!(result.is_err());
            let retained = SqliteJournal::snapshot(&t.state).unwrap();
            let view = retained.replay().unwrap();
            assert_eq!(view.writer.stage, Stage::Terminal);
            assert!(view.writer.active_artifact.is_none());
            assert!(view.outcome.is_some());
        }
    }
    #[test]
    fn real_detector_facts_feed_policy_without_inventing_profile_qualification() {
        let f = Fixture::new();
        let t = Temp::new();
        t.write("a.rs", b"// Generated by Sample\nfn main() {}\n");
        let result = inspect(f.request(&t), clock()).unwrap();
        let analyzed = result
            .analysis
            .findings()
            .iter()
            .find(|r| r.payload().category() == FindingCategory::ExplicitMarker)
            .unwrap();
        let stored = result
            .findings
            .iter()
            .find(|r| r.record().payload() == analyzed.payload())
            .unwrap();
        let evaluator = Evaluator::new(
            &f.compiled,
            &f.policy,
            f.policy.reference(),
            run_id(),
            result.source.manifest(),
        )
        .unwrap();
        let facts = analyzed.facts(Gate::Unknown, Gate::Pass);
        let intent = ChangeIntent {
            artifact_hash: result.source.manifest().digest().unwrap(),
            location: stored.record().payload().location().clone(),
            plan_ref: RecordRef {
                record_id: id(50),
                record_hash: Digest::of_bytes(b"unresolved-proposal-binding"),
            },
            proposal_id: ProposalId::from_random_bytes([51; 16]),
            action: ChangeAction::Remove,
            supported_replacement: Gate::Pass,
            validation_preserved: Gate::Pass,
            replacement_bytes: UInt::new(0),
        };
        let decision = evaluator
            .evaluate(
                Subject::Finding {
                    reference: stored.reference(),
                    record: stored,
                },
                &facts,
                Some(&intent),
            )
            .unwrap();
        assert_eq!(decision.decision().action(), Action::Block);
        assert!(
            decision
                .decision()
                .reason_codes()
                .iter()
                .any(|r| r.as_str() == "CW_PROFILE_UNQUALIFIED")
        );
        assert_eq!(
            fs::read(t.source.join("a.rs")).unwrap(),
            b"// Generated by Sample\nfn main() {}\n"
        );
    }

    // Passing gates below are fixture observations, not runtime qualification.
    fn passing_gates(f: &Fixture, t: &Temp) -> WashGates {
        WashGates {
            run_ref: f.run.reference(),
            policy_ref: f.policy.reference(),
            input_artifact_hash: t.capture().manifest().digest().unwrap(),
            profile_qualified: Gate::Pass,
            baseline_validated: Gate::Pass,
            validation_preserved: Gate::Pass,
        }
    }
    fn wash_fixture() -> (Fixture, StoredRecord<AuthorizationPayload>) {
        use crate::domain::records::GrantBindings;
        let mut f = Fixture::new();
        let mut p = f.run.record().payload().clone();
        p.mode = RunMode::Wash;
        f.run = record(1, p);
        let grant = record(
            90,
            AuthorizationPayload {
                grant_kind: GrantKind::Run,
                actor: f.session.clone(),
                run_request_ref: f.run.reference(),
                policy_ref: f.policy.reference(),
                decision_refs: vec![],
                bindings: GrantBindings {
                    artifact_hash: None,
                    plan_ref: None,
                    review_ref: None,
                    export_profile: None,
                    destination_token: None,
                },
                permitted_actions: vec![AuthorityAction::ReadSource],
                valid_until: None,
            },
        );
        (f, grant)
    }
    fn prepare(
        f: &Fixture,
        t: &Temp,
        grant: &StoredRecord<AuthorizationPayload>,
        clock: &mut impl FnMut() -> TimeObservation,
    ) -> PreparedWash {
        prepare_wash(
            WashRequest {
                source: f.request(t),
                run_grant: Some(grant),
                gates: passing_gates(f, t),
            },
            clock,
            || false,
        )
        .unwrap()
    }
    fn change(wash: &PreparedWash) -> StoredRecord<AuthorizationPayload> {
        use crate::domain::records::GrantBindings;
        StoredRecord::new(
            RecordEnvelope::new(
                id(91),
                run_id(),
                wash.budget.borrow().at(),
                None,
                AuthorizationPayload {
                    grant_kind: GrantKind::Change,
                    actor: wash.session.clone(),
                    run_request_ref: wash.run.reference(),
                    policy_ref: wash.policy.reference(),
                    decision_refs: wash
                        .built
                        .decisions()
                        .iter()
                        .map(|d| d.reference())
                        .collect(),
                    bindings: GrantBindings {
                        artifact_hash: Some(
                            wash.built.plan().record().payload().input_artifact_hash,
                        ),
                        plan_ref: Some(wash.built.plan().reference()),
                        review_ref: None,
                        export_profile: None,
                        destination_token: None,
                    },
                    permitted_actions: vec![AuthorityAction::ApplyChanges],
                    valid_until: None,
                },
            )
            .unwrap(),
        )
        .unwrap()
    }
    fn clean_source(t: &Temp) {
        t.write("a.rs", b"// Generated by Sample\nfn main() {}\n");
    }
    fn component() -> ComponentIdentity {
        crate::wash::plan::tests::component()
    }

    #[test]
    fn clarification_distinguishes_invalid_selection_from_uncertain_commit() {
        use crate::evidence::sqlite::Fault;
        for fault in [
            Fault::BeforeClarificationCommit,
            Fault::AfterClarificationCommit,
        ] {
            let (f, parent) = wash_fixture();
            let t = Temp::new();
            let original = b"// Generated by Sample\nfn a() {}\n";
            t.write("a.rs", original);
            t.write("b.rs", b"// Generated by Sample\nfn b() {}\n");
            let mut clock = clock();
            let mut wash = prepare(&f, &t, &parent, &mut clock);
            let before = wash.journal().view().unwrap();
            let preserved = wash.plan().plan().record().payload().proposals[0].proposal_id;
            assert!(matches!(
                wash.clarify(before.journal, &f.session, &[], &mut clock, || false),
                Err(ClarificationError::Rejected)
            ));
            assert_eq!(wash.journal().view().unwrap(), before);

            wash.journal.inject(fault);
            assert!(matches!(
                wash.clarify(before.journal, &f.session, &[preserved], &mut clock, || {
                    false
                }),
                Err(ClarificationError::Incomplete(_))
            ));
            let after = wash.journal().view().unwrap();
            assert_eq!(after.writer.active_artifact, before.writer.active_artifact);
            assert_eq!(
                after.journal != before.journal,
                fault == Fault::AfterClarificationCommit
            );
            assert_eq!(fs::read(t.source.join("a.rs")).unwrap(), original);
            drop(wash);
            let recovered = SqliteJournal::open(&t.state, Some(after.journal)).unwrap();
            assert_eq!(recovered.view().unwrap().outcome, Some(Outcome::Incomplete));
            recovered.history().unwrap().replay().unwrap();
        }
    }

    #[test]
    fn wash_selected_source_preservation_keeps_protected_notice_decisions() {
        let (f, parent) = wash_fixture();
        let t = Temp::new();
        let original = b"// Copyright Example\n// Generated by Sample\nfn a() {}\n";
        t.write("a.rs", original);
        t.write("b.rs", b"// Generated by Sample\nfn b() {}\n");
        let mut clock = clock();
        let mut wash = prepare(&f, &t, &parent, &mut clock);
        assert!(wash.plan().decisions().iter().any(|decision| {
            decision.record().payload().plan_ref().is_none()
                && decision.record().payload().action() == Action::Preserve
        }));
        let preserved = wash
            .plan()
            .plan()
            .record()
            .payload()
            .proposals
            .iter()
            .find(|proposal| proposal.path.as_str() == "a.rs")
            .unwrap()
            .proposal_id;
        let checkpoint = wash.journal().view().unwrap().journal;
        wash.clarify(checkpoint, &f.session, &[preserved], &mut clock, || false)
            .unwrap();
        assert!(wash.plan().decisions().iter().any(|decision| {
            decision.record().payload().plan_ref().is_none()
                && decision.record().payload().action() == Action::Preserve
        }));
        let fresh_change = change(&wash);
        let applied = wash
            .apply(Some(&fresh_change), component(), &mut clock, || false)
            .unwrap();
        assert_eq!(
            fs::read(applied.candidate.path().join("a.rs")).unwrap(),
            original
        );
        assert_eq!(
            fs::read(applied.candidate.path().join("b.rs")).unwrap(),
            b"fn b() {}\n"
        );
        assert_eq!(fs::read(t.source.join("a.rs")).unwrap(), original);
        wash.journal().history().unwrap().replay().unwrap();
    }

    #[test]
    fn wash_selected_source_preservation_replans_before_fresh_change_authority() {
        let (f, parent) = wash_fixture();
        let t = Temp::new();
        t.write("a.rs", b"// Generated by Sample\nfn a() {}\n");
        t.write("b.rs", b"// Generated by Sample\nfn b() {}\n");
        let mut clock = clock();
        let mut wash = prepare(&f, &t, &parent, &mut clock);
        let original = wash.plan().plan().clone();
        let preserved = original
            .record()
            .payload()
            .proposals
            .iter()
            .find(|proposal| proposal.path.as_str() == "a.rs")
            .unwrap()
            .proposal_id;
        let stale_change = change(&wash);
        let checkpoint = wash.journal().view().unwrap().journal;

        let review = wash
            .clarify(checkpoint, &f.session, &[preserved], &mut clock, || false)
            .unwrap();

        let history = wash.journal().history().unwrap();
        let replayed = history.replay().unwrap();
        assert_eq!(replayed.writer.stage, Stage::AwaitingAuthorization);
        let RecordObject::Review(stored_review) = history.resolve(review.reference()).unwrap()
        else {
            panic!("clarification review was not retained");
        };
        assert_eq!(stored_review, &review);
        assert_eq!(
            wash.plan().plan().record().payload().previous_plan_ref,
            Some(original.reference())
        );
        assert_eq!(wash.plan().plan().record().payload().proposals.len(), 1);
        assert_eq!(
            wash.plan().plan().record().payload().proposals[0]
                .path
                .as_str(),
            "b.rs"
        );
        assert_eq!(
            fs::read(t.source.join("a.rs")).unwrap(),
            b"// Generated by Sample\nfn a() {}\n"
        );
        assert_eq!(
            fs::read(t.source.join("b.rs")).unwrap(),
            b"// Generated by Sample\nfn b() {}\n"
        );

        assert!(
            wash.journal
                .authorize_wash(
                    replayed.journal,
                    original.reference(),
                    &stale_change,
                    now(100),
                )
                .is_err()
        );

        let fresh_change = change(&wash);
        let applied = wash
            .apply(Some(&fresh_change), component(), &mut clock, || false)
            .unwrap();
        assert_eq!(
            fs::read(applied.candidate.path().join("a.rs")).unwrap(),
            b"// Generated by Sample\nfn a() {}\n"
        );
        assert_eq!(
            fs::read(applied.candidate.path().join("b.rs")).unwrap(),
            b"fn b() {}\n"
        );
    }

    #[test]
    fn wash_real_source_to_exact_private_revision_and_durable_validating() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let (f, parent) = wash_fixture();
        let t = Temp::new();
        let original = b"// Generated by Sample\r\n// Copyright Example\r\n/// Kept documentation\r\nfn main() { let text = \"Generated by Sample\"; }\r\n";
        t.write("src/a.rs", original);
        fs::set_permissions(t.source.join("src/a.rs"), fs::Permissions::from_mode(0o500)).unwrap();
        fs::create_dir(t.source.join("empty")).unwrap();
        let inode = fs::metadata(t.source.join("src/a.rs")).unwrap().ino();
        let mut clock = clock();
        let mut wash = prepare(&f, &t, &parent, &mut clock);
        let expected = wash.plan().expected().digest().unwrap();
        assert_eq!(
            wash.journal().view().unwrap().writer.stage,
            Stage::AwaitingAuthorization
        );
        assert_eq!(
            wash.journal()
                .record::<crate::domain::records::PlanPayload>(wash.plan().plan().reference())
                .unwrap(),
            *wash.plan().plan()
        );
        assert!(wash.apply(None, component(), &mut clock, || false).is_err());
        let approval = change(&wash);
        let applied = wash
            .apply(Some(&approval), component(), &mut clock, || false)
            .unwrap();
        applied.candidate.verify().unwrap();
        assert_eq!(applied.candidate.manifest().digest().unwrap(), expected);
        assert_eq!(
            fs::read(applied.candidate.path().join("src/a.rs")).unwrap(),
            &original[b"// Generated by Sample\r\n".len()..]
        );
        assert!(applied.candidate.path().join("empty").is_dir());
        assert_eq!(
            fs::metadata(applied.candidate.path().join("src/a.rs"))
                .unwrap()
                .permissions()
                .mode()
                & 0o111,
            0o100
        );
        assert_eq!(fs::read(t.source.join("src/a.rs")).unwrap(), original);
        assert_eq!(
            fs::metadata(t.source.join("src/a.rs")).unwrap().ino(),
            inode
        );
        let view = wash.journal().view().unwrap();
        assert_eq!(view.writer.stage, Stage::Validating);
        assert_eq!(view.outcome, None);
        assert_eq!(view.writer.active_artifact, Some(expected));
        assert_eq!(view.writer.applied_files.get(), 1);
        assert!(
            wash.apply(Some(&approval), component(), &mut clock, || false)
                .is_err()
        );
        assert_eq!(wash.journal().view().unwrap(), view);
        drop(wash);
        let reopened = SqliteJournal::open(&t.state, Some(view.journal)).unwrap();
        let recovered = reopened.view().unwrap();
        assert_eq!(recovered.outcome, Some(Outcome::Incomplete));
        assert_eq!(recovered.writer.active_artifact, Some(expected));
        assert_eq!(recovered.writer.applied_files.get(), 1);
    }
    #[test]
    fn wash_noop_preserves_hash_and_accounts_zero_changes() {
        let (f, parent) = wash_fixture();
        let t = Temp::new();
        t.write("a.rs", b"// Copyright Example\nfn main() {}\n");
        let mut clock = clock();
        let mut wash = prepare(&f, &t, &parent, &mut clock);
        assert!(wash.plan().plan().record().payload().proposals.is_empty());
        let before = wash.journal().view().unwrap().writer.active_artifact;
        let approval = change(&wash);
        let applied = wash
            .apply(Some(&approval), component(), &mut clock, || false)
            .unwrap();
        assert_eq!(Some(applied.candidate.manifest().digest().unwrap()), before);
        assert_eq!(wash.journal().view().unwrap().writer.applied_files.get(), 0);
    }
    #[test]
    fn wash_requires_exact_live_run_authority_before_source_capture() {
        for mode in 0..5 {
            let (mut f, parent) = wash_fixture();
            let t = Temp::new();
            clean_source(&t);
            let mut p = parent.record().payload().clone();
            match mode {
                1 => p.actor.subject = "another-session".into(),
                2 => p.run_request_ref.record_hash = Digest::of_bytes(b"other"),
                3 => p.valid_until = Some(now(0)),
                4 => {
                    let mut request = f.run.record().payload().clone();
                    request.mode = RunMode::Inspect;
                    f.run = record(1, request);
                }
                _ => {}
            }
            let parent = record(90, p);
            let result = prepare_wash(
                WashRequest {
                    source: f.request(&t),
                    run_grant: if mode == 0 { None } else { Some(&parent) },
                    gates: passing_gates(&f, &t),
                },
                clock(),
                || false,
            );
            assert!(result.is_err());
            assert!(!t.state.join("journal.sqlite").exists());
            assert_eq!(
                fs::read(t.source.join("a.rs")).unwrap(),
                b"// Generated by Sample\nfn main() {}\n"
            );
        }
    }
    #[test]
    fn wash_preserves_unqualified_and_failed_baseline_evidence_without_effects() {
        for (mode, reason) in [
            (0, BuiltinReason::ProfileUnqualified),
            (1, BuiltinReason::CheckIncomplete),
            (2, BuiltinReason::CheckFailed),
            (3, BuiltinReason::CheckIncomplete),
        ] {
            let (f, parent) = wash_fixture();
            let t = Temp::new();
            clean_source(&t);
            let mut gates = passing_gates(&f, &t);
            match mode {
                0 => gates.profile_qualified = Gate::Unknown,
                1 => gates.baseline_validated = Gate::Unknown,
                2 => gates.baseline_validated = Gate::Fail,
                _ => gates.validation_preserved = Gate::Unknown,
            }
            let mut clock = clock();
            let mut wash = prepare_wash(
                WashRequest {
                    source: f.request(&t),
                    run_grant: Some(&parent),
                    gates,
                },
                &mut clock,
                || false,
            )
            .unwrap();
            assert!(wash.plan().verified().is_none());
            assert!(!wash.plan().decisions().is_empty());
            let view = wash.journal().view().unwrap();
            assert_eq!(view.outcome, Some(Outcome::Blocked));
            assert_eq!(
                wash.journal()
                    .events()
                    .unwrap()
                    .last()
                    .unwrap()
                    .event()
                    .transition()
                    .unwrap()
                    .reason_code()
                    .unwrap()
                    .builtin(),
                Some(reason)
            );
            let approval = change(&wash);
            assert!(
                wash.apply(Some(&approval), component(), &mut clock, || false)
                    .is_err()
            );
            assert_eq!(wash.journal().view().unwrap(), view);
            drop(wash);
            assert_eq!(
                SqliteJournal::open(&t.state, Some(view.journal))
                    .unwrap()
                    .view()
                    .unwrap(),
                view
            );
        }
    }
    #[test]
    fn wash_policy_hold_stays_non_executable_even_with_a_matching_grant() {
        let (f, parent) = wash_fixture();
        let t = Temp::new();
        t.write(
            "a.rs",
            b"// Generated by Sample\n// Generated by Unregistered\nfn main() {}\n",
        );
        let mut clock = clock();
        let mut wash = prepare(&f, &t, &parent, &mut clock);
        assert!(wash.plan().verified().is_none());
        let before = wash.journal().view().unwrap();
        let approval = change(&wash);
        assert!(
            wash.apply(Some(&approval), component(), &mut clock, || false)
                .is_err()
        );
        assert_eq!(wash.journal().view().unwrap(), before);
        assert!(
            wash.journal()
                .events()
                .unwrap()
                .iter()
                .all(|e| e.event().event_type() != EventType::MutationIntent)
        );
    }
    #[test]
    fn wash_rejects_stale_foreign_expired_and_revoked_change_authority() {
        for mode in 0..5 {
            let (f, parent) = wash_fixture();
            let t = Temp::new();
            clean_source(&t);
            let mut clock = clock();
            let mut wash = prepare(&f, &t, &parent, &mut clock);
            let good = change(&wash);
            let mut p = good.record().payload().clone();
            match mode {
                0 => p.bindings.plan_ref.as_mut().unwrap().record_hash = Digest::of_bytes(b"stale"),
                1 => p.actor.subject = "foreign".into(),
                2 => p.valid_until = Some(wash.budget.borrow().at()),
                3 | 4 => {
                    let target = if mode == 3 {
                        good.clone()
                    } else {
                        parent.clone()
                    };
                    if mode == 3 {
                        wash.journal
                            .prepare(EvidenceBatch {
                                records: vec![RecordObject::new(&good).unwrap()],
                                ..Default::default()
                            })
                            .unwrap();
                    }
                    let revocation = record(
                        92,
                        RevocationPayload {
                            authorization_ref: target.reference(),
                            actor: f.session.clone(),
                            reason_code: BuiltinReason::AuthRevoked.into(),
                        },
                    );
                    wash.revoke(&revocation).unwrap();
                }
                _ => unreachable!(),
            }
            let approval = StoredRecord::new(
                RecordEnvelope::new(id(91), run_id(), good.record().recorded_at(), None, p)
                    .unwrap(),
            )
            .unwrap();
            let before = wash.journal().view().unwrap();
            assert!(
                wash.apply(Some(&approval), component(), &mut clock, || false)
                    .is_err()
            );
            if mode < 2 {
                assert_eq!(wash.journal().view().unwrap(), before);
            } else {
                let after = wash.journal().view().unwrap();
                assert_eq!(after.outcome, Some(Outcome::Blocked));
                assert_eq!(after.writer.active_artifact, before.writer.active_artifact);
                assert_eq!(after.writer.applied_files.get(), 0);
            }
            assert!(
                wash.journal()
                    .events()
                    .unwrap()
                    .iter()
                    .all(|e| e.event().event_type() != EventType::MutationIntent)
            );
        }
    }
    #[test]
    fn wash_deadline_or_cancel_while_waiting_closes_with_the_precise_outcome() {
        for cancellation in [false, true] {
            let (f, parent) = wash_fixture();
            let t = Temp::new();
            clean_source(&t);
            let mut clock = clock();
            let mut wash = prepare(&f, &t, &parent, &mut clock);
            let approval = change(&wash);
            let at = if cancellation { now(10000) } else { now(60000) };
            assert!(
                wash.apply(
                    Some(&approval),
                    component(),
                    || TimeObservation {
                        wall: at,
                        elapsed_ms: UInt::new(if cancellation { 10000 } else { 60000 })
                    },
                    || cancellation
                )
                .is_err()
            );
            let view = wash.journal().view().unwrap();
            assert_eq!(
                view.outcome,
                Some(if cancellation {
                    Outcome::Cancelled
                } else {
                    Outcome::Blocked
                })
            );
            assert_eq!(view.writer.applied_files.get(), 0);
            let saved = view.journal;
            assert!(
                wash.apply(Some(&approval), component(), &mut clock, || false)
                    .is_err()
            );
            assert_eq!(wash.journal().view().unwrap().journal, saved);
        }
    }
    #[test]
    fn wash_cancellation_at_each_mutation_boundary_never_promotes_a_candidate() {
        for stop_at in 1..=5 {
            let (f, parent) = wash_fixture();
            let t = Temp::new();
            clean_source(&t);
            let mut clock = clock();
            let mut wash = prepare(&f, &t, &parent, &mut clock);
            let before = wash.journal().view().unwrap().writer.active_artifact;
            let approval = change(&wash);
            let mut calls = 0;
            assert!(
                wash.apply(Some(&approval), component(), &mut clock, || {
                    calls += 1;
                    calls == stop_at
                })
                .is_err()
            );
            let view = wash.journal().view().unwrap();
            assert_eq!(view.outcome, Some(Outcome::Cancelled), "boundary {stop_at}");
            assert_eq!(view.writer.active_artifact, before);
            assert_eq!(view.writer.applied_files.get(), 0);
            assert!(view.writer.unfinished_operation.is_none());
            assert_eq!(
                fs::read(t.source.join("a.rs")).unwrap(),
                b"// Generated by Sample\nfn main() {}\n"
            );
        }
    }
    #[test]
    fn wash_sticky_budget_rejects_clock_reset_between_planning_and_apply() {
        let (f, parent) = wash_fixture();
        let t = Temp::new();
        clean_source(&t);
        let mut clock = clock();
        let mut wash = prepare(&f, &t, &parent, &mut clock);
        let approval = change(&wash);
        assert!(
            wash.apply(
                Some(&approval),
                component(),
                || TimeObservation {
                    wall: now(0),
                    elapsed_ms: UInt::new(0)
                },
                || false
            )
            .is_err()
        );
        assert_eq!(
            wash.journal().view().unwrap().outcome,
            Some(Outcome::Incomplete)
        );
    }
    #[test]
    fn wash_persisted_transitions_reject_stale_checkpoints_and_skip_attempts() {
        let (f, parent) = wash_fixture();
        let t = Temp::new();
        clean_source(&t);
        let mut clock = clock();
        let mut wash = prepare(&f, &t, &parent, &mut clock);
        let before = wash.journal().view().unwrap();
        let old = wash
            .journal()
            .events()
            .unwrap()
            .first()
            .unwrap()
            .checkpoint();
        let approval = change(&wash);
        assert!(
            wash.journal
                .authorize_wash(old, wash.built.plan().reference(), &approval, now(10000))
                .is_err()
        );
        assert!(
            wash.journal
                .stop_wash(
                    before.journal,
                    Outcome::Exported,
                    BuiltinReason::OperationFailed.into(),
                    now(10000)
                )
                .is_err()
        );
        assert!(
            wash.journal
                .record_wash_plan(
                    before.journal,
                    EvidenceBatch::default(),
                    wash.built.plan(),
                    now(10000)
                )
                .is_err()
        );
        assert_eq!(wash.journal().view().unwrap(), before);
    }
    #[test]
    fn wash_uncertain_promotion_is_incomplete_even_after_a_committed_candidate() {
        use crate::evidence::sqlite::Fault;
        for fault in [Fault::BeforeCommit, Fault::AfterCommit] {
            let (f, parent) = wash_fixture();
            let t = Temp::new();
            clean_source(&t);
            let mut clock = clock();
            let mut wash = prepare(&f, &t, &parent, &mut clock);
            let before = wash.journal().view().unwrap().writer.active_artifact;
            let expected = wash.plan().expected().digest().unwrap();
            let approval = change(&wash);
            wash.journal.inject(fault);
            assert!(matches!(
                wash.apply(Some(&approval), component(), &mut clock, || false),
                Err(MutationError::Incomplete)
            ));
            let view = wash.journal().view().unwrap();
            assert_eq!(view.outcome, Some(Outcome::Incomplete));
            assert_eq!(
                view.writer.active_artifact,
                if fault == Fault::AfterCommit {
                    Some(expected)
                } else {
                    before
                }
            );
            let checkpoint = view.journal;
            drop(wash);
            let reopened = SqliteJournal::open(&t.state, Some(checkpoint)).unwrap();
            assert_eq!(reopened.view().unwrap(), view);
        }
    }
    #[test]
    fn wash_rejects_gate_observations_for_another_run_policy_or_source() {
        for mode in 0..3 {
            let (f, parent) = wash_fixture();
            let t = Temp::new();
            clean_source(&t);
            let mut gates = passing_gates(&f, &t);
            match mode {
                0 => gates.run_ref.record_hash = Digest::of_bytes(b"other-run"),
                1 => gates.policy_ref.record_hash = Digest::of_bytes(b"other-policy"),
                _ => gates.input_artifact_hash = Digest::of_bytes(b"other-source"),
            }
            assert!(
                prepare_wash(
                    WashRequest {
                        source: f.request(&t),
                        run_grant: Some(&parent),
                        gates
                    },
                    clock(),
                    || false
                )
                .is_err()
            );
            let reopened = SqliteJournal::open(&t.state, None).unwrap();
            assert_eq!(reopened.view().unwrap().outcome, Some(Outcome::Blocked));
            assert!(
                reopened
                    .events()
                    .unwrap()
                    .iter()
                    .all(|e| e.event().event_type() != EventType::MutationIntent)
            );
        }
    }
    #[test]
    fn wash_cancellation_after_capture_commit_is_a_durable_known_stop() {
        let (f, parent) = wash_fixture();
        let t = Temp::new();
        clean_source(&t);
        assert!(
            prepare_wash(
                WashRequest {
                    source: f.request(&t),
                    run_grant: Some(&parent),
                    gates: passing_gates(&f, &t)
                },
                clock(),
                || t.state.join("journal.sqlite").exists()
            )
            .is_err()
        );
        let reopened = SqliteJournal::open(&t.state, None).unwrap();
        assert_eq!(reopened.view().unwrap().outcome, Some(Outcome::Cancelled));
        assert_eq!(reopened.view().unwrap().writer.applied_files.get(), 0);
    }
    #[test]
    fn wash_whole_plan_budget_denial_is_durable_and_cannot_be_overridden_by_approval() {
        let (f, parent) = wash_fixture();
        let t = Temp::new();
        for name in ["a.rs", "b.rs", "c.rs"] {
            t.write(name, b"// Generated by Sample\nfn kept() {}\n");
        }
        let mut clock = clock();
        let mut wash = prepare(&f, &t, &parent, &mut clock);
        assert!(wash.plan().verified().is_none());
        assert_eq!(
            wash.journal().view().unwrap().outcome,
            Some(Outcome::Blocked)
        );
        assert_eq!(
            wash.journal()
                .events()
                .unwrap()
                .last()
                .unwrap()
                .event()
                .transition()
                .unwrap()
                .reason_code()
                .unwrap()
                .builtin(),
            Some(BuiltinReason::BudgetExceeded)
        );
        let approval = change(&wash);
        assert!(
            wash.apply(Some(&approval), component(), &mut clock, || false)
                .is_err()
        );
        assert_eq!(wash.journal().view().unwrap().writer.applied_files.get(), 0);
        assert!(
            wash.journal()
                .events()
                .unwrap()
                .iter()
                .all(|e| e.event().event_type() != EventType::MutationIntent)
        );
    }
    #[test]
    fn wash_process_child() {
        use crate::evidence::sqlite::Fault;
        let Ok(mode) = std::env::var("CODEWASH_WASH_CRASH_MODE") else {
            return;
        };
        let root = std::path::PathBuf::from(std::env::var_os("CODEWASH_WASH_CRASH_ROOT").unwrap());
        let t = Temp {
            source: root.join("source"),
            state: root.join("state"),
            root,
        };
        let (f, parent) = wash_fixture();
        let mut clock = clock();
        let mut wash = prepare(&f, &t, &parent, &mut clock);
        let approval = change(&wash);
        wash.journal.inject(match mode.as_str() {
            "intent" => Fault::ExitAfterIntent,
            "uncommitted" => Fault::ExitBeforePromotionCommit,
            "committed" => Fault::ExitAfterPromotionCommit,
            _ => panic!("unknown WASH crash boundary"),
        });
        wash.apply(Some(&approval), component(), &mut clock, || false)
            .unwrap();
        panic!("crash boundary was not reached");
    }
    #[test]
    fn wash_sigkill_recovers_the_generated_plan_without_replaying_effects() {
        use std::{
            os::unix::process::ExitStatusExt,
            process::Command,
            time::{Duration, Instant},
        };
        for mode in ["intent", "uncommitted", "committed"] {
            let t = Temp::new();
            clean_source(&t);
            let before = t.capture().manifest().digest().unwrap();
            let expected = crate::domain::artifact::ArtifactManifest::new(vec![
                crate::domain::artifact::Entry::from_bytes(
                    "a.rs".parse().unwrap(),
                    b"fn main() {}\n",
                    false,
                ),
            ])
            .unwrap()
            .digest()
            .unwrap();
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "app::coordinator::tests::wash_process_child",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env("CODEWASH_WASH_CRASH_MODE", mode)
                .env("CODEWASH_WASH_CRASH_ROOT", &t.root)
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            while !t.state.join("test-crash-boundary").exists() {
                assert!(
                    child.try_wait().unwrap().is_none(),
                    "child exited before the WASH boundary"
                );
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("WASH child missed its crash boundary");
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            child.kill().unwrap();
            assert_eq!(child.wait().unwrap().signal(), Some(9));
            let reopened = SqliteJournal::open(&t.state, None).unwrap();
            let view = reopened.view().unwrap();
            assert_eq!(view.outcome, Some(Outcome::Incomplete));
            assert_eq!(
                view.writer.active_artifact,
                Some(if mode == "committed" {
                    expected
                } else {
                    before
                })
            );
            assert_eq!(
                view.writer.applied_files.get(),
                u64::from(mode == "committed")
            );
            assert_eq!(
                reopened
                    .events()
                    .unwrap()
                    .iter()
                    .filter(|e| e.event().event_type() == EventType::MutationCompleted)
                    .count(),
                usize::from(mode == "committed")
            );
            assert_eq!(
                fs::read(t.source.join("a.rs")).unwrap(),
                b"// Generated by Sample\nfn main() {}\n"
            );
            let checkpoint = view.journal;
            drop(reopened);
            assert_eq!(
                SqliteJournal::open(&t.state, Some(checkpoint))
                    .unwrap()
                    .view()
                    .unwrap(),
                view
            );
        }
    }
}

pub struct ReworkRequest<'a> {
    pub expected: crate::domain::event::Checkpoint,
    pub applied: &'a AppliedRevision,
    pub profiles: &'a ValidationProfiles,
    pub registry: &'a crate::profiles::registry::Registry,
    pub pack: &'a DetectorPack,
    pub limits: &'a AnalysisLimits,
}
impl PreparedWash {
    /// Rework starts from the exact current immutable candidate, preserves the
    /// original source, and repeats preflight/baseline before a fresh plan grant.
    pub fn rework(
        &mut self,
        r: ReworkRequest<'_>,
        runner: &mut impl crate::ports::runner::RunnerPort,
        clock: impl FnMut() -> TimeObservation,
        cancelled: impl FnMut() -> bool,
    ) -> Result<ValidationSession, IdentityError> {
        self.rework_selected(r, None, runner, clock, cancelled)
    }
    pub fn rework_model(
        &mut self,
        r: ReworkRequest<'_>,
        model: ModelDispatch<'_>,
        runner: &mut impl crate::ports::runner::RunnerPort,
        clock: impl FnMut() -> TimeObservation,
        cancelled: impl FnMut() -> bool,
    ) -> Result<ValidationSession, IdentityError> {
        self.rework_selected(r, Some(model), runner, clock, cancelled)
    }
    fn rework_selected(
        &mut self,
        r: ReworkRequest<'_>,
        model: Option<ModelDispatch<'_>>,
        runner: &mut impl crate::ports::runner::RunnerPort,
        mut clock: impl FnMut() -> TimeObservation,
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<ValidationSession, IdentityError> {
        use crate::domain::{
            profiles::Comparison,
            validation::{Aggregate, ValidationStage},
        };
        let view = self.journal.view()?;
        if view.journal != r.expected
            || view.writer.stage != Stage::Planning
            || view.writer.active_artifact != Some(r.applied.candidate.manifest().digest()?)
        {
            return Err(invalid("stale rework candidate"));
        }
        if self
            .policy
            .record()
            .payload()
            .configuration()
            .model
            .profile
            .is_some()
            != model.is_some()
        {
            return Err(invalid(
                "rework must use the unchanged selected model policy",
            ));
        }
        r.applied
            .candidate
            .verify()
            .map_err(|_| invalid("rework candidate integrity failed"))?;
        self.budget
            .borrow_mut()
            .observe(clock(), cancelled())
            .map_err(|s| s.error())?;
        let revoked = self.journal.revocations()?;
        if revoked
            .iter()
            .any(|r| r.record().payload().authorization_ref == self.run_grant.reference())
        {
            return Err(invalid("rework RUN authority revoked"));
        }
        let source = capture::capture(
            r.applied.candidate.path(),
            &self.run.record().payload().requested_scope,
            &CaptureLimits {
                max_files: self.run.record().payload().limits.max_files.get(),
                max_bytes: self.run.record().payload().limits.max_input_bytes.get(),
                max_entries: 200000,
                max_depth: 128,
            },
            || {
                self.budget
                    .borrow_mut()
                    .observe(clock(), cancelled())
                    .map_err(|s| s.error())
            },
        )?;
        if Some(source.manifest().digest()?) != view.writer.active_artifact {
            return Err(invalid("rework snapshot differs from active artifact"));
        }
        let capture = source.record(
            self.run.record().run_id(),
            RecordId::from_random_bytes(journal::random_bytes()?),
            self.budget.borrow().at(),
        )?;
        let analysis = analysis::analyze(&source, r.pack, r.limits, || {
            self.budget
                .borrow_mut()
                .observe(clock(), cancelled())
                .map_err(|s| s.error())
        })?;
        let findings = analysis
            .findings()
            .iter()
            .map(|f| validation_record(&self.run, self.budget.borrow().at(), f.payload().clone()))
            .collect::<Result<Vec<_>, _>>()?;
        let mut records = vec![RecordObject::new(&capture)?];
        records.extend(
            findings
                .iter()
                .map(RecordObject::new)
                .collect::<Result<Vec<_>, _>>()?,
        );
        self.journal.rework_capture(
            view.journal,
            EvidenceBatch {
                records,
                manifests: vec![source.manifest().clone()],
                blobs: source.blobs().clone(),
            },
            self.budget.borrow().at(),
        )?;
        let mut reports = vec![];
        let mut plans = vec![];
        for (pins, comparison, stage) in [
            (
                &r.profiles.preflight,
                Comparison::None,
                ValidationStage::Preflight,
            ),
            (
                &r.profiles.comparison,
                Comparison::SamePlanBaseline,
                ValidationStage::Baseline,
            ),
        ] {
            let plan = validation_record(
                &self.run,
                self.budget.borrow().at(),
                crate::validation::plan::freeze(
                    &self.policy,
                    &source,
                    pins,
                    r.registry,
                    comparison,
                    r.profiles.doctest_applicable && stage == ValidationStage::Baseline,
                    r.profiles.revision.clone(),
                )?,
            )?;
            let evidence = crate::validation::plan::execute(
                crate::validation::plan::ValidationRequest {
                    run: &self.run,
                    policy: &self.policy,
                    run_grant: &self.run_grant,
                    session: &self.session,
                    plan: &plan,
                    stage,
                    source: &source,
                    source_root: r.applied.candidate.path(),
                    baseline_source: None,
                    baseline: None,
                    registry: r.registry,
                    pack: r.pack,
                    analysis_limits: r.limits,
                    record_id: RecordId::from_random_bytes(journal::random_bytes()?),
                    operation_id: OperationId::from_random_bytes(journal::random_bytes()?),
                },
                &mut self.budget.borrow_mut(),
                runner,
                &mut clock,
                &mut cancelled,
            )?;
            let (report, confirmed) = retain_validation(
                &mut self.journal,
                &plan,
                evidence,
                r.registry,
                self.budget.borrow().at(),
            )?;
            if !confirmed || report.record().payload().aggregate != Aggregate::Pass {
                close_wash(
                    &mut self.journal,
                    &self.budget.borrow(),
                    if confirmed {
                        Outcome::Blocked
                    } else {
                        Outcome::Incomplete
                    },
                    if confirmed {
                        BuiltinReason::CheckFailed
                    } else {
                        BuiltinReason::EffectUncertain
                    },
                )?;
                return Err(invalid("rework preflight/baseline did not pass"));
            }
            reports.push(report);
            plans.push(plan);
        }
        if reports[0].record().payload().environment != reports[1].record().payload().environment {
            return Err(invalid("rework validation environment changed"));
        }
        let previous = self.built.plan().clone();
        let root = self
            .policy
            .record()
            .payload()
            .configuration()
            .inherited_policy_refs
            .first()
            .copied()
            .ok_or(invalid("effective policy root missing"))?;
        let h = self.journal.history()?;
        let compiled = crate::policy::compile::compile(
            root,
            h.run_id,
            crate::policy::compile::CompileLimits {
                max_records: 64,
                max_edges: 128,
            },
            |reference| match h.resolve(*reference)? {
                RecordObject::Policy(p) => Ok(p.clone()),
                _ => Err(invalid("policy root has wrong type")),
            },
        )?;
        let model_plan = if let Some(model) = model {
            Some(dispatch_model(
                ModelCallInput {
                    run: &self.run,
                    policy: &self.policy,
                    session: &self.session,
                    grant: &self.run_grant,
                    source: &source,
                    pack: r.pack,
                    registry: r.registry,
                    model,
                },
                &mut self.journal,
                &self.budget,
                &mut clock,
                &mut cancelled,
            )?)
        } else {
            None
        };
        let request = CleanupRequest {
            run: &self.run,
            compiled: &compiled,
            policy: &self.policy,
            capture: &capture,
            source: &source,
            findings: &findings,
            pack: r.pack,
            analysis_limits: r.limits,
            previous_plan: Some(&previous),
            profile_qualified: Gate::Pass,
            budget_available: Gate::Pass,
            validation_preserved: Gate::Pass,
            recorded_at: self.budget.borrow().at(),
        };
        let mut guard = || {
            self.budget
                .borrow_mut()
                .observe(clock(), cancelled())
                .map_err(|s| s.error())
        };
        let built = if let Some((model_request, response, call)) = &model_plan {
            plan::build_model(
                request,
                plan::ModelPlanning {
                    request: model_request,
                    response,
                    call,
                },
                journal::random_bytes,
                &mut guard,
            )?
        } else {
            plan::build_cleanup(request, journal::random_bytes, &mut guard)?
        };
        let mut records = vec![RecordObject::new(built.plan())?];
        records.extend(
            built
                .decisions()
                .iter()
                .map(RecordObject::new)
                .collect::<Result<Vec<_>, _>>()?,
        );
        self.journal.record_wash_plan(
            self.journal.view()?.journal,
            EvidenceBatch {
                records,
                manifests: vec![built.expected().clone()],
                blobs: built.blobs().clone(),
            },
            built.plan(),
            self.budget.borrow().at(),
        )?;
        self.built = built;
        Ok(ValidationSession {
            preflight: reports.remove(0),
            baseline: reports.remove(0),
            plan: plans.remove(1),
            source,
            detector: r.pack.digest(),
        })
    }
}
