//! Separate provisioning, inspection, and qualification use cases.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "Explicit foreground setup commands are pending.")
)]
use crate::domain::{
    identity::IdentityError,
    records::{Actor, ActorBasis, ActorKind},
    validation::invalid,
};
use std::path::Path;

/// Import only assets chosen by an explicit owning local human session.
pub fn import_runner(
    actor: &Actor,
    root: &Path,
) -> Result<crate::profiles::provision::ImportedRunner, IdentityError> {
    if actor.kind != ActorKind::Human || actor.identity_basis != ActorBasis::LocalSession {
        return Err(invalid(
            "runner setup requires an explicit local human session",
        ));
    }
    crate::profiles::provision::import_ci(root)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::{
        app::{authorization::TimeObservation, coordinator::*},
        domain::{
            identity::{Timestamp, UInt, decode_json},
            lifecycle::{Outcome, Stage},
            records::{
                AuthorityAction, AuthorizationPayload, GrantBindings, GrantKind, RecordEnvelope,
                StoredRecord, ValidationReportPayload,
            },
            validation::{Aggregate, CheckStatus},
        },
        evidence::sqlite::SqliteJournal,
        platform::podman::PodmanRunner,
        validation::{plan::tests::Fixture, results::Diagnostic},
        wash::plan::tests::{actor, component, id, run_id},
    };
    use serde_json::{Value, json};
    use std::{
        fs,
        os::unix::fs::MetadataExt,
        time::{Instant, SystemTime, UNIX_EPOCH},
    };

    fn wall() -> Timestamp {
        Timestamp::from_unix_millis(
            i64::try_from(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_millis(),
            )
            .unwrap(),
        )
        .unwrap()
    }
    fn live_clock() -> impl FnMut() -> TimeObservation {
        let start = Instant::now();
        move || TimeObservation {
            wall: wall(),
            elapsed_ms: UInt::new(u64::try_from(start.elapsed().as_millis()).unwrap()),
        }
    }
    fn live_fixture() -> Fixture {
        let path = std::env::var_os("CW_RUNNER_ROOT").expect("explicit runner setup is required");
        Fixture::live(import_runner(&actor(), Path::new(&path)).expect("sealed setup import"))
    }
    fn retain(
        name: &str,
        journal: &SqliteJournal,
        report: &StoredRecord<ValidationReportPayload>,
        original_unchanged: bool,
    ) {
        let mut reports = vec![report.clone()];
        for c in &report.record().payload().checks {
            if let Some(d) = &c.diagnostic {
                let d: Diagnostic = decode_json(&journal.diagnostic_bytes(d).unwrap()).unwrap();
                if let Some(b) = d.baseline_ref {
                    let b = journal.record::<ValidationReportPayload>(b).unwrap();
                    if !reports.iter().any(|r| r.reference() == b.reference()) {
                        reports.push(b);
                    }
                }
            }
        }
        let mut evidence = vec![];
        for r in reports {
            let mut diagnostics = vec![];
            for c in &r.record().payload().checks {
                if let Some(d) = &c.diagnostic {
                    let d: Diagnostic = decode_json(&journal.diagnostic_bytes(d).unwrap()).unwrap();
                    let proof: Option<Value> = d
                        .runner_observation
                        .as_ref()
                        .map(|p| decode_json(&journal.diagnostic_bytes(p).unwrap()).unwrap());
                    diagnostics.push(json!({"diagnostic":d,"runner_observation":proof}));
                }
            }
            evidence.push(json!({"report":r,"diagnostics":diagnostics}));
        }
        let result = json!({"schema_version":"0.1.0","scope":"ci-boundary-and-deterministic-wash",
            "workflow_qualified":false,"original_unchanged":original_unchanged,
            "journal":journal.view().unwrap(),"evidence":evidence,
            "remaining_gates":["production-profile","local-model-integration","human-review","export","release-qualification"]});
        let dir = std::env::var_os("CW_EVIDENCE_DIR").expect("private evidence output is required");
        fs::write(
            Path::new(&dir).join(format!("{name}.json")),
            serde_json::to_vec(&result).unwrap(),
        )
        .unwrap();
    }
    fn approve(f: &Fixture, wash: &PreparedWash) -> StoredRecord<AuthorizationPayload> {
        StoredRecord::new(
            RecordEnvelope::new(
                id(91),
                run_id(),
                wall(),
                None,
                AuthorizationPayload {
                    grant_kind: GrantKind::Change,
                    actor: actor(),
                    run_request_ref: f.run.reference(),
                    policy_ref: f.policy.reference(),
                    decision_refs: wash
                        .plan()
                        .decisions()
                        .iter()
                        .map(StoredRecord::reference)
                        .collect(),
                    bindings: GrantBindings {
                        artifact_hash: Some(
                            wash.plan().plan().record().payload().input_artifact_hash,
                        ),
                        plan_ref: Some(wash.plan().plan().reference()),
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
    #[test]
    #[ignore = "Requires explicitly provisioned rootless CI assets and delegated cgroup v2"]
    fn ci_cli_qualification_runs_positive_negative_and_zero_test_fixtures() {
        crate::bootstrap::ci_qualify_runner();
    }
    #[test]
    #[ignore = "Requires explicitly provisioned rootless CI assets and delegated cgroup v2"]
    fn ci_real_wash_reaches_review_with_measured_boundary() {
        let mut f = live_fixture();
        let locations = f.locations.take().unwrap();
        let mut runner = PodmanRunner::new(
            &f.registry,
            f.policy
                .record()
                .payload()
                .configuration()
                .execution
                .profile
                .clone(),
            locations,
        )
        .unwrap();
        let original = fs::read(f.disk.source.join("src/lib.rs")).unwrap();
        let inode = fs::metadata(f.disk.source.join("src/lib.rs"))
            .unwrap()
            .ino();
        let mut clock = live_clock();
        let checked = prepare_checked_wash(
            CheckedWashRequest {
                preparing: None,
                source: f.source_request(),
                run_grant: &f.grant,
                profiles: &f.profiles,
                registry: &f.registry,
            },
            &mut runner,
            &mut clock,
            || false,
        )
        .unwrap();
        let CheckedWash::Ready {
            mut wash,
            validation,
        } = checked
        else {
            let CheckedWash::Blocked { journal, report } = checked else {
                unreachable!()
            };
            retain(
                "positive-blocked",
                &journal,
                &report,
                fs::read(f.disk.source.join("src/lib.rs")).unwrap() == original,
            );
            panic!(
                "actual positive fixture did not pass: {:?}",
                report.record().payload()
            );
        };
        let grant = approve(&f, &wash);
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
        let unchanged = fs::read(f.disk.source.join("src/lib.rs")).unwrap() == original
            && fs::metadata(f.disk.source.join("src/lib.rs"))
                .unwrap()
                .ino()
                == inode;
        retain("positive", wash.journal(), &report, unchanged);
        assert_eq!(report.record().payload().aggregate, Aggregate::Pass);
        assert_eq!(report.record().payload().checks.len(), 11);
        assert_eq!(
            wash.journal().view().unwrap().writer.stage,
            Stage::AwaitingReview
        );
        assert_eq!(wash.journal().view().unwrap().outcome, None);
        assert!(unchanged);
        let candidate = fs::read_to_string(applied.candidate.path().join("src/lib.rs")).unwrap();
        assert!(!candidate.contains("Generated by Sample"));
        assert!(candidate.contains("Copyright Example"));
        assert_eq!(
            wash.journal()
                .record::<ValidationReportPayload>(report.reference())
                .unwrap(),
            report
        );
        // The fixture actor exercises the authority contract; it does not
        // certify an interactive user's identity or full workflow qualification.
        let review = wash
            .review(
                wash.journal().view().unwrap().journal,
                &actor(),
                crate::domain::records::ReviewDecision::ApproveExport,
                vec!["CI contract actor; interactive review is not qualified.".into()],
                &mut clock,
                || false,
            )
            .unwrap();
        let destination = f.disk.root.join("published");
        let token = wash.destination_token(&destination).unwrap();
        let export_grant = StoredRecord::new(
            RecordEnvelope::new(
                id(93),
                run_id(),
                wall(),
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
        .unwrap();
        let published = wash
            .export(
                ExportRequest {
                    expected: wash.journal().view().unwrap().journal,
                    session: &actor(),
                    grant: &export_grant,
                    destination: &destination,
                    registry: &f.registry,
                },
                &mut clock,
                || false,
            )
            .unwrap();
        let proof = crate::export::verify::inspect(published.path(), true).unwrap();
        assert!(proof.record_consistency && proof.source_verified && proof.receipt_verified);
        assert_eq!(
            wash.journal().view().unwrap().outcome,
            Some(Outcome::Exported)
        );
        let original_unchanged =
            unchanged && fs::read(f.disk.source.join("src/lib.rs")).unwrap() == original;
        let result = json!({"schema_version":"0.1.0","scope":"ci-deterministic-reviewed-export-contract","workflow_qualified":false,"interactive_human_review_qualified":false,"original_unchanged":original_unchanged,"verification":proof,"receipt":published.receipt(),"journal":wash.journal().view().unwrap()});
        let dir = std::env::var_os("CW_EVIDENCE_DIR").unwrap();
        fs::write(
            Path::new(&dir).join("export-positive.json"),
            serde_json::to_vec(&result).unwrap(),
        )
        .unwrap();
        assert!(original_unchanged);
    }
    #[test]
    #[ignore = "Requires explicitly provisioned rootless CI assets and delegated cgroup v2"]
    fn ci_actual_failing_test_blocks_before_mutation() {
        let mut f = live_fixture();
        let locations = f.locations.take().unwrap();
        let path = f.disk.source.join("src/lib.rs");
        let source = fs::read_to_string(&path).unwrap().replace(
            "assert_eq!(super::value(), 1)",
            "assert_eq!(super::value(), 2)",
        );
        fs::write(&path, &source).unwrap();
        let mut runner = PodmanRunner::new(
            &f.registry,
            f.policy
                .record()
                .payload()
                .configuration()
                .execution
                .profile
                .clone(),
            locations,
        )
        .unwrap();
        let checked = prepare_checked_wash(
            CheckedWashRequest {
                preparing: None,
                source: f.source_request(),
                run_grant: &f.grant,
                profiles: &f.profiles,
                registry: &f.registry,
            },
            &mut runner,
            live_clock(),
            || false,
        )
        .unwrap();
        let CheckedWash::Blocked { journal, report } = checked else {
            panic!("failing test reached mutation")
        };
        let unchanged = fs::read_to_string(&path).unwrap() == source;
        retain("negative-test-failure", &journal, &report, unchanged);
        assert_eq!(report.record().payload().aggregate, Aggregate::Fail);
        assert!(
            report
                .record()
                .payload()
                .checks
                .iter()
                .any(|c| c.check_id == "rust-test" && c.result == CheckStatus::Fail)
        );
        assert_eq!(journal.view().unwrap().outcome, Some(Outcome::Blocked));
        assert!(unchanged);
    }
    #[test]
    fn setup_rejects_nonhuman_authority_before_reading_assets() {
        let mut a = actor();
        a.kind = ActorKind::Application;
        assert!(import_runner(&a, Path::new("/missing-runner-assets")).is_err());
    }
}
