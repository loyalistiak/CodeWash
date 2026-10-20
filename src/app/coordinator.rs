//! Limited source inspection: authorized capture, analysis, and durable evidence.
//!
//! This entry point only accepts an explicit local INSPECT request. It neither
//! dispatches models/project commands nor constructs or applies cleanup plans.
//! The live driver supplies session/time observations; profile qualification,
//! wash execution and the CLI remain separate consumers.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "Foreground inspection commands are pending.")
)]
use super::authorization::TimeObservation;
use crate::{
    analysis::{self, Analysis, AnalysisLimits, DetectorPack},
    domain::{
        event::{EventData, EventType},
        identity::{IdentityError, RecordId, Timestamp},
        lifecycle::{RunMode, Stage, Transition},
        records::{
            Actor, ActorBasis, ActorKind, CapturePayload, FindingPayload, PolicyPayload,
            RecordEnvelope, RunPayload, StoredRecord,
        },
    },
    evidence::{
        journal::{self, EvidenceBatch, History, RecordObject},
        sqlite::SqliteJournal,
    },
    policy::compile::CompiledPolicy,
    workspace::capture::{self, CaptureLimits, CapturedSource},
};
use std::{collections::BTreeMap, path::Path};
fn invalid(s: &'static str) -> IdentityError {
    IdentityError::InvalidDocument(s)
}
pub struct InspectionRequest<'a> {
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
    r: InspectionRequest<'_>,
    mut clock: impl FnMut() -> TimeObservation,
) -> Result<Inspection, IdentityError> {
    r.run.verify()?;
    let request = r.run.record().payload();
    let run_id = r.run.record().run_id();
    r.policy.verify_reference(&request.policy_ref, run_id)?;
    if request.mode != RunMode::Inspect
        || request.requested_by != *r.session
        || r.session.kind != ActorKind::Human
        || r.session.identity_basis != ActorBasis::LocalSession
        || r.policy.record().payload().configuration() != r.compiled.configuration()
    {
        return Err(invalid(
            "inspection requires the owning explicit local INSPECT request and exact effective policy",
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
    let wall = std::cell::Cell::new(r.run.record().recorded_at());
    let elapsed = std::cell::Cell::new(0u64);
    let origin = wall.get().unix_millis();
    let duration = request.limits.deadline_at.unix_millis() - origin;
    if duration <= 0 || duration > i128::from(cfg.budget_caps.max_run_runtime_ms.get()) {
        return Err(invalid("inspection deadline exceeds effective policy"));
    }
    let mut guard = || {
        let observed = clock();
        if observed.wall < wall.get()
            || observed.elapsed_ms.get() < elapsed.get()
            || observed.wall >= request.limits.deadline_at
            || i128::from(observed.elapsed_ms.get()) >= duration
        {
            return Err(invalid("inspection clock rollback or deadline reached"));
        }
        wall.set(observed.wall);
        elapsed.set(observed.elapsed_ms.get());
        Ok(())
    };
    guard()?;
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
    let mut h = History {
        run_id,
        mode: RunMode::Inspect,
        records: BTreeMap::new(),
        manifests: BTreeMap::new(),
        intents: BTreeMap::new(),
        events: vec![],
    };
    let mut records = r
        .policy_sources
        .iter()
        .map(RecordObject::new)
        .collect::<Result<Vec<_>, _>>()?;
    records.push(RecordObject::new(r.policy)?);
    records.push(RecordObject::new(r.run)?);
    state_event(&mut h, None, Stage::Preparing, r.run.record().recorded_at())?;
    add_event(&mut h, &records, r.run.record().recorded_at())?;
    state_event(
        &mut h,
        Some(Stage::Preparing),
        Stage::Capturing,
        r.run.record().recorded_at(),
    )?;
    let source = capture::capture(r.source, &request.requested_scope, &limits, &mut guard)?;
    guard()?;
    let capture_at = wall.get();
    let capture = source.record(
        run_id,
        RecordId::from_random_bytes(journal::random_bytes()?),
        capture_at,
    )?;
    let capture_object = RecordObject::new(&capture)?;
    add_event(&mut h, std::slice::from_ref(&capture_object), capture_at)?;
    records.push(capture_object);
    state_event(&mut h, Some(Stage::Capturing), Stage::Analyzing, capture_at)?;
    let analysis = analysis::analyze(&source, r.pack, &r.analysis_limits, &mut guard)?;
    guard()?;
    let analysis_at = wall.get();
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
    if !finding_objects.is_empty() {
        add_event(&mut h, &finding_objects, analysis_at)?;
    }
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
    let checkpoint = h
        .events
        .last()
        .ok_or_else(|| invalid("inspection journal is empty"))?
        .checkpoint();
    let mut store = SqliteJournal::create(
        r.evidence_root,
        run_id,
        RunMode::Inspect,
        EvidenceBatch {
            records,
            manifests: vec![source.manifest().clone(), pack_manifest],
            blobs,
        },
        h.events,
        checkpoint,
    )?;
    guard()?;
    store.finish_inspection(wall.get())?;
    Ok(Inspection {
        source,
        analysis,
        capture,
        findings,
        journal: store,
    })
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
        fn request<'a>(&'a self, t: &'a Temp) -> InspectionRequest<'a> {
            InspectionRequest {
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
            result.source.manifest().digest().unwrap()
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
            assert!(!t.state.join("journal.sqlite").exists());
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
}
