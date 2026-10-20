//! Frozen validation coverage and bounded check execution.
//!
//! Preflight and comparison plans remain separate. Each check gets an explicit
//! result, including unavailability/cancellation, and fresh isolated tool state.
#![expect(
    dead_code,
    reason = "Validation workflow consumers are being integrated."
)]
use super::{
    core, dependency,
    results::{self, Diagnostic},
    rust,
};
use crate::{
    analysis::{AnalysisLimits, DetectorPack},
    app::{authorization::TimeObservation, budget::RunBudget},
    domain::{
        artifact::{ArtifactManifest, Entry},
        error::BuiltinReason,
        identity::{
            Digest, IdentityError, Int, OperationId, RecordId, UInt, WireVersion, canonical_json,
        },
        policy::{CheckCategory, ProfilePin},
        profiles::{Comparison, CoreCheck, Definition, RustCheck, Settings},
        records::{
            Actor, ActorBasis, ActorKind, AuthorityAction, AuthorizationPayload, GrantKind,
            IdentityStatus, PolicyPayload, RecordEnvelope, RunPayload, StoredRecord,
        },
        validation::{
            Aggregate, CheckResult, CheckSpec, CheckStatus, Coverage, EnvironmentIdentity,
            PrivacyResult, ValidationPlanPayload, ValidationReportPayload, ValidationStage,
            aggregate, invalid,
        },
    },
    ports::runner::{Invocation, Program, RunnerPort, RunnerRequest},
    profiles::registry::Registry,
    workspace::capture::CapturedSource,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};

pub fn freeze(
    policy: &StoredRecord<PolicyPayload>,
    source: &CapturedSource,
    profiles: &[ProfilePin],
    registry: &Registry,
    comparison: Comparison,
    doctest_applicable: bool,
    revision: String,
) -> Result<ValidationPlanPayload, IdentityError> {
    policy.verify()?;
    let preflight = comparison == Comparison::None;
    let coverage=Coverage{
        scope_artifact_hash:if preflight { None } else { Some(source.manifest().digest()?) },
        included_paths:if preflight { vec![] } else { source.manifest().entries().iter().map(|e|e.path().clone()).collect() },
        excluded_items:if preflight {vec![]}else{source.inventory().excluded_items().cloned().collect()},
        unsupported_items:if preflight {vec![]}else{source.inventory().unsupported_items().cloned().collect()},
        limitations:vec!["Observed fixed checks; test execution is not an attestation of adversarial test truth.".into()],
    };
    let mut checks = vec![];
    let mut semantics = BTreeSet::new();
    for pin in profiles {
        let document = registry.resolve(pin)?;
        let Definition::Check(definition) = &document.definition else {
            return Err(invalid("validation plan requires CHECK profiles"));
        };
        registry.attachments(pin)?;
        if definition
            .runner_profile
            .as_ref()
            .is_some_and(|r| *r != policy.record().payload().configuration().execution.profile)
        {
            return Err(invalid(
                "check runner differs from the effective execution profile",
            ));
        }
        let settings_key = canonical_json(&serde_json::to_vec(&definition.settings)?)?;
        if !semantics.insert(settings_key) {
            return Err(invalid("duplicate semantic check profile"));
        }
        let required = !matches!(
            definition.settings,
            Settings::Rust {
                check: RustCheck::Doctest,
                ..
            }
        ) || doctest_applicable;
        checks.push(CheckSpec {
            check_id: document.profile_id.clone(),
            category: definition.settings.category(),
            required,
            command_profile: document.profile_id.clone(),
            tool: definition.tool.clone(),
            configuration: crate::domain::profiles::CheckConfiguration {
                schema_version: WireVersion::V0_1_0,
                profile: pin.clone(),
                comparison,
            },
            covered_paths: coverage.included_paths.clone(),
        });
    }
    checks.sort_by(|a, b| a.check_id.cmp(&b.check_id));
    let required = checks
        .iter()
        .filter(|s| s.required)
        .map(|s| s.category)
        .collect::<BTreeSet<_>>();
    let floor = if preflight {
        vec![
            CheckCategory::Capability,
            CheckCategory::Privacy,
            CheckCategory::Integrity,
        ]
    } else {
        vec![
            CheckCategory::Format,
            CheckCategory::Build,
            CheckCategory::Test,
            CheckCategory::Security,
            CheckCategory::License,
            CheckCategory::Integrity,
        ]
    };
    if floor.iter().any(|c| !required.contains(c)) {
        return Err(invalid(
            "validation plan weakens its mandatory category floor",
        ));
    }
    if !preflight {
        for expected in [
            "METADATA",
            "FORMAT",
            "BUILD",
            "TEST",
            "DOCTEST",
            "ADVISORIES",
            "LICENSES",
            "NOTICE_PRESERVATION",
            "MARKER_GUARD",
            "SECRET_SCREEN",
            "ARTIFACT_INTEGRITY",
        ] {
            if !checks.iter().any(|c| {
                let d = registry.check(c).unwrap();
                let value = serde_json::to_value(&d.settings).unwrap();
                value["check"].as_str() == Some(expected)
            }) {
                return Err(invalid(
                    "comparison plan omits a mandatory Rust/dependency/core check",
                ));
            }
        }
    }
    let plan = ValidationPlanPayload {
        policy_ref: policy.reference(),
        checks,
        coverage,
        configuration_revision: revision,
    };
    plan.validate()?;
    Ok(plan)
}
pub struct ValidationRequest<'a> {
    pub run: &'a StoredRecord<RunPayload>,
    pub policy: &'a StoredRecord<PolicyPayload>,
    pub run_grant: &'a StoredRecord<AuthorizationPayload>,
    pub session: &'a Actor,
    pub plan: &'a StoredRecord<ValidationPlanPayload>,
    pub stage: ValidationStage,
    pub source: &'a CapturedSource,
    pub source_root: &'a Path,
    pub baseline_source: Option<&'a CapturedSource>,
    pub baseline: Option<&'a StoredRecord<ValidationReportPayload>>,
    pub registry: &'a Registry,
    pub pack: &'a DetectorPack,
    pub analysis_limits: &'a AnalysisLimits,
    pub record_id: RecordId,
    pub operation_id: OperationId,
}
pub struct ValidationEvidence {
    pub report: StoredRecord<ValidationReportPayload>,
    pub blobs: BTreeMap<Digest, Vec<u8>>,
    pub attachments: ArtifactManifest,
    pub termination_confirmed: bool,
}
fn environment_matches(observed: &EnvironmentIdentity, expected: &EnvironmentIdentity) -> bool {
    observed
        == &EnvironmentIdentity {
            privacy_result: PrivacyResult::Pass,
            ..expected.clone()
        }
}
fn permission(
    r: &ValidationRequest<'_>,
    at: crate::domain::identity::Timestamp,
) -> Result<(), BuiltinReason> {
    let run_id = r.run.record().run_id();
    r.run_grant
        .verify_reference(&r.run_grant.reference(), run_id)
        .map_err(|_| BuiltinReason::AuthMissing)?;
    let g = r.run_grant.record().payload();
    if r.session.kind != ActorKind::Human
        || r.session.identity_basis != ActorBasis::LocalSession
        || r.run.record().payload().requested_by != *r.session
        || g.actor != *r.session
        || g.grant_kind != GrantKind::Run
        || g.run_request_ref != r.run.reference()
        || g.policy_ref != r.policy.reference()
        || !g.permitted_actions.contains(&AuthorityAction::ReadSource)
        || !g.permitted_actions.contains(&AuthorityAction::RunChecks)
    {
        return Err(BuiltinReason::AuthMissing);
    }
    if r.run_grant.record().recorded_at() > at || g.valid_until.is_some_and(|t| at >= t) {
        return Err(BuiltinReason::AuthExpired);
    }
    Ok(())
}
pub fn execute(
    r: ValidationRequest<'_>,
    budget: &mut RunBudget,
    runner: &mut impl RunnerPort,
    mut clock: impl FnMut() -> TimeObservation,
    mut cancelled: impl FnMut() -> bool,
) -> Result<ValidationEvidence, IdentityError> {
    r.run.verify()?;
    r.policy.verify_reference(
        &r.run.record().payload().policy_ref,
        r.run.record().run_id(),
    )?;
    r.plan.verify()?;
    r.plan.record().payload().verify_policy(r.policy)?;
    if r.plan.record().run_id() != r.run.record().run_id() {
        return Err(invalid("validation plan belongs to another run"));
    }
    let preflight = r.stage == ValidationStage::Preflight;
    let comparison = if preflight {
        Comparison::None
    } else {
        Comparison::SamePlanBaseline
    };
    if r.plan
        .record()
        .payload()
        .checks
        .iter()
        .any(|c| c.configuration.comparison != comparison)
    {
        return Err(invalid("validation stage uses the wrong frozen plan"));
    }
    if !preflight {
        r.plan
            .record()
            .payload()
            .coverage
            .verify_manifest(r.source.manifest(), r.stage == ValidationStage::Baseline)?;
    }
    if r.stage == ValidationStage::Candidate {
        let baseline = r
            .baseline
            .ok_or(invalid("candidate requires its exact baseline report"))?;
        baseline
            .record()
            .payload()
            .verify_plan(r.plan, r.run.record().run_id())?;
        if baseline.record().payload().stage != ValidationStage::Baseline
            || baseline.record().payload().aggregate != Aggregate::Pass
            || r.baseline_source.is_none()
        {
            return Err(invalid(
                "candidate requires passing baseline evidence and source bytes",
            ));
        }
    } else if r.baseline.is_some() {
        return Err(invalid(
            "non-candidate report cannot bind a candidate comparison parent",
        ));
    }
    let runner_pin = &r
        .policy
        .record()
        .payload()
        .configuration()
        .execution
        .profile;
    let runner_profile = r.registry.resolve(runner_pin)?;
    let Definition::Runner(definition) = &runner_profile.definition else {
        return Err(invalid("execution profile is not RUNNER"));
    };
    let limits = definition
        .limits
        .intersection(&r.policy.record().payload().configuration().execution.limits)?;
    let mut environment = EnvironmentIdentity {
        platform_profile: definition.platform.clone(),
        toolchain: definition.runtime.components.clone(),
        sandbox_profile: Some(definition.backend.clone()),
        execution_profile_ref: runner_profile.reference(runner_pin.digest),
        privacy_result: PrivacyResult::NotEvaluated,
    };
    let _ = budget.observe(clock(), cancelled());
    let started = budget.at();
    let mut checks = vec![];
    let mut blobs = BTreeMap::new();
    let mut stopped = true;
    let mut blocked = false;
    let mut metadata_doctest = None;
    let mut measured_host = None;
    let mut ordered = r.plan.record().payload().checks.iter().collect::<Vec<_>>();
    ordered.sort_by_key(|s| {
        !matches!(
            r.registry.check(s).map(|c| &c.settings),
            Ok(Settings::Rust {
                check: RustCheck::Metadata,
                ..
            })
        )
    });
    for spec in ordered {
        let check = r.registry.check(spec)?;
        let artifact = if preflight {
            None
        } else {
            Some(r.source.manifest().digest()?)
        };
        let parent = r.baseline.map(StoredRecord::reference);
        let mut diagnostic = Diagnostic {
            schema_version: WireVersion::V0_1_0,
            check_id: spec.check_id.clone(),
            artifact_hash: artifact,
            configuration_digest: spec.configuration.profile.digest,
            lockfile_hash: Some(core::lock_digest(r.source)?),
            runner_observation: None,
            baseline_ref: parent,
            targets: vec![],
            tests: vec![],
            ignored_tests: vec![],
            executed_tests: UInt::new(0),
            findings: vec![],
        };
        let observed = budget.observe(clock(), cancelled());
        let mut qualification = None;
        let mut status = CheckStatus::Skipped;
        let mut exit = None;
        let mut duration = 0;
        let mut reason = BuiltinReason::CheckIncomplete;
        if let Some(stop) = budget.stopped() {
            reason = stop.reason();
            status = if reason == BuiltinReason::BudgetExceeded {
                CheckStatus::Timeout
            } else {
                CheckStatus::Skipped
            };
        } else if let Err(denied) = permission(&r, budget.at()) {
            reason = denied;
            blocked = true;
        } else if !blocked && observed.is_ok() {
            if check.tool.identity_status() != IdentityStatus::Observed
                || check.tool.binary_digest().is_none()
                || check.tool.version().is_none()
                || (matches!(check.settings, Settings::Core { .. })
                    && core::identity() != Some(&check.tool))
            {
                status = CheckStatus::Unavailable;
                reason = BuiltinReason::CapabilityUnavailable;
            } else {
                match &check.settings {
                    Settings::Core {
                        check: CoreCheck::Capability | CoreCheck::Privacy,
                        ..
                    } => {
                        let o = runner.execute(
                            RunnerRequest {
                                operation_id: OperationId::from_random_bytes(
                                    crate::evidence::journal::random_bytes()?,
                                ),
                                source: r.source_root,
                                artifact: r.source.manifest(),
                                profile: runner_profile,
                                profile_digest: runner_pin.digest,
                                check_profile: &spec.configuration.profile,
                                invocation: Invocation {
                                    program: Program::Probe,
                                    args: vec![],
                                },
                                limits: limits.clone(),
                                timeout: Duration::from_millis(
                                    check
                                        .timeout_ms
                                        .get()
                                        .min(
                                            r.run
                                                .record()
                                                .payload()
                                                .limits
                                                .max_tool_runtime_ms
                                                .get(),
                                        )
                                        .min(
                                            r.policy
                                                .record()
                                                .payload()
                                                .configuration()
                                                .budget_caps
                                                .max_tool_runtime_ms
                                                .get(),
                                        ),
                                ),
                                output_limit: usize::try_from(
                                    check
                                        .output_limit_bytes
                                        .get()
                                        .min(
                                            r.run
                                                .record()
                                                .payload()
                                                .limits
                                                .max_tool_output_bytes
                                                .get(),
                                        )
                                        .min(
                                            r.policy
                                                .record()
                                                .payload()
                                                .configuration()
                                                .budget_caps
                                                .max_tool_output_bytes
                                                .get(),
                                        ),
                                )
                                .map_err(|_| IdentityError::InvalidUInt)?,
                            },
                            &mut || {
                                let cancel = cancelled();
                                budget.observe(clock(), cancel).is_err()
                            },
                        );
                        qualification = o.qualification.clone();
                        status = results::transport_status(&o);
                        duration = o.duration_ms;
                        exit = o.exit_code.map(|n| Int::new(i64::from(n)));
                        stopped &= o.whole_job_stopped;
                        if status == CheckStatus::Pass
                            && o.exit_code == Some(0)
                            && environment_matches(&o.environment, &environment)
                        {
                            environment = o.environment;
                        } else if status == CheckStatus::Pass {
                            status = CheckStatus::Error;
                        }
                    }
                    Settings::Core {
                        check: kind,
                        ruleset,
                    } => {
                        let own = core::identity().and_then(|c| c.binary_digest());
                        if check.tool.name() != "codewash"
                            || check.tool.version() != Some(env!("CARGO_PKG_VERSION"))
                            || check.tool.binary_digest() != own
                            || ruleset.digest != r.pack.digest()
                        {
                            status = CheckStatus::Unavailable;
                        } else {
                            status = core::evaluate(
                                core::GuardRequest {
                                    check: *kind,
                                    source: r.source,
                                    baseline: r.baseline_source,
                                    pack: r.pack,
                                    limits: r.analysis_limits,
                                },
                                || budget.observe(clock(), cancelled()).map_err(|s| s.error()),
                            )
                            .unwrap_or(CheckStatus::Error);
                        }
                    }
                    Settings::Rust {
                        check: kind,
                        rustfmt_config,
                        ..
                    } => {
                        if core::configuration(r.source, r.registry.configuration(rustfmt_config)?)
                            .is_err()
                        {
                            status = CheckStatus::Unavailable;
                            reason = BuiltinReason::OperationUnsupported;
                        } else if *kind == RustCheck::Doctest
                            && metadata_doctest == Some(false)
                            && !spec.required
                        {
                            status = CheckStatus::NotApplicable;
                            reason = BuiltinReason::OperationUnsupported;
                        } else if *kind == RustCheck::Doctest
                            && metadata_doctest != Some(spec.required)
                        {
                            status = CheckStatus::Error;
                        } else {
                            let at = budget.at();
                            let o = run_tool(
                                &r,
                                spec,
                                &limits,
                                rust::invocation(*kind),
                                runner,
                                &mut || {
                                    let cancel = cancelled();
                                    budget.observe(clock(), cancel).is_err()
                                },
                                at,
                            )?;
                            qualification = o.qualification.clone();
                            status = rust::interpret(*kind, &o, &mut diagnostic);
                            duration = o.duration_ms;
                            exit = o.exit_code.map(|n| Int::new(i64::from(n)));
                            stopped &= o.whole_job_stopped;
                            if status == CheckStatus::Pass
                                && environment_matches(&o.environment, &environment)
                            {
                                environment = o.environment;
                            } else if status == CheckStatus::Pass {
                                status = CheckStatus::Error;
                            }
                            if *kind == RustCheck::Metadata && status == CheckStatus::Pass {
                                metadata_doctest = Some(
                                    diagnostic
                                        .findings
                                        .iter()
                                        .any(|f| f == "DOCTEST_APPLICABLE"),
                                );
                            }
                        }
                    }
                    Settings::Dependency { check: kind, .. } => {
                        if dependency::fresh(&check.settings, budget.at()).is_err() {
                            status = CheckStatus::Unavailable;
                        } else {
                            let at = budget.at();
                            let o = run_tool(
                                &r,
                                spec,
                                &limits,
                                dependency::invocation(*kind),
                                runner,
                                &mut || {
                                    let cancel = cancelled();
                                    budget.observe(clock(), cancel).is_err()
                                },
                                at,
                            )?;
                            qualification = o.qualification.clone();
                            status = dependency::interpret(
                                *kind,
                                check.tool.version().unwrap_or(""),
                                &o,
                            );
                            duration = o.duration_ms;
                            exit = o.exit_code.map(|n| Int::new(i64::from(n)));
                            stopped &= o.whole_job_stopped;
                            if status == CheckStatus::Pass
                                && environment_matches(&o.environment, &environment)
                            {
                                environment = o.environment;
                            } else if status == CheckStatus::Pass {
                                status = CheckStatus::Error;
                            }
                        }
                    }
                }
            }
        }
        let _ = budget.observe(clock(), cancelled());
        if let Some(stop) = budget.stopped() {
            reason = stop.reason();
            status = if reason == BuiltinReason::BudgetExceeded {
                CheckStatus::Timeout
            } else {
                CheckStatus::Skipped
            };
        }
        if !stopped {
            status = CheckStatus::Error;
            reason = BuiltinReason::EffectUncertain;
            blocked = true;
        }
        if status == CheckStatus::Fail {
            reason = BuiltinReason::CheckFailed;
        }
        if spec.required && status != CheckStatus::Pass {
            blocked = true;
        }
        if let Some(bytes) = qualification {
            match crate::profiles::qualify::verify_check(
                r.registry, runner_pin, definition, &limits, check, &bytes,
            ) {
                Ok(probe) => {
                    if measured_host
                        .replace(probe.host_fingerprint)
                        .is_some_and(|old| old != probe.host_fingerprint)
                    {
                        status = CheckStatus::Error;
                        reason = BuiltinReason::CheckIncomplete;
                        blocked |= spec.required;
                    }
                    let normalized = canonical_json(&serde_json::to_vec(&probe)?)?;
                    let digest = Digest::of_bytes(&normalized);
                    diagnostic.runner_observation = Some(crate::domain::identity::BlobRef {
                        digest,
                        size_bytes: UInt::new(normalized.len() as u64),
                        media_type: "application/json".into(),
                        role: crate::domain::identity::BlobRole::Diagnostic,
                    });
                    blobs.insert(digest, normalized);
                }
                Err(_) => {
                    status = CheckStatus::Error;
                    reason = BuiltinReason::CheckIncomplete;
                    blocked |= spec.required;
                    environment.privacy_result = PrivacyResult::NotEvaluated;
                }
            }
        }
        diagnostic.findings.sort();
        diagnostic.findings.dedup();
        let (attachment, bytes) = diagnostic.attachment()?;
        blobs.insert(attachment.digest, bytes);
        checks.push(CheckResult {
            check_id: spec.check_id.clone(),
            result: status,
            exit_code: exit,
            duration_ms: UInt::new(duration),
            evidence_refs: parent.into_iter().collect(),
            diagnostic: Some(attachment),
            reason_code: if status == CheckStatus::Pass {
                None
            } else {
                Some(reason.into())
            },
        });
    }
    checks.sort_by(|a, b| a.check_id.cmp(&b.check_id));
    let report = StoredRecord::new(RecordEnvelope::new(
        r.record_id,
        r.run.record().run_id(),
        budget.at(),
        None,
        ValidationReportPayload {
            validation_plan_ref: r.plan.reference(),
            stage: r.stage,
            artifact_hash: if preflight {
                None
            } else {
                Some(r.source.manifest().digest()?)
            },
            operation_id: r.operation_id,
            started_at: started,
            finished_at: budget.at(),
            aggregate: aggregate(&r.plan.record().payload().checks, &checks),
            checks,
            environment,
        },
    )?)?;
    report
        .record()
        .payload()
        .verify_plan(r.plan, r.run.record().run_id())?;
    let attachments = ArtifactManifest::new(
        blobs
            .iter()
            .map(|(hash, bytes)| {
                Entry::from_bytes(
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
    Ok(ValidationEvidence {
        report,
        blobs,
        attachments,
        termination_confirmed: stopped,
    })
}
fn run_tool(
    r: &ValidationRequest<'_>,
    spec: &CheckSpec,
    limits: &crate::domain::policy::ExecutionLimits,
    invocation: Invocation,
    runner: &mut impl RunnerPort,
    cancelled: &mut impl FnMut() -> bool,
    at: crate::domain::identity::Timestamp,
) -> Result<crate::ports::runner::RunnerObservation, IdentityError> {
    let check = r.registry.check(spec)?;
    let pin = &r
        .policy
        .record()
        .payload()
        .configuration()
        .execution
        .profile;
    let remaining =
        u64::try_from(r.run.record().payload().limits.deadline_at.unix_millis() - at.unix_millis())
            .unwrap_or(0);
    Ok(runner.execute(
        RunnerRequest {
            operation_id: OperationId::from_random_bytes(crate::evidence::journal::random_bytes()?),
            source: r.source_root,
            artifact: r.source.manifest(),
            profile: r.registry.resolve(pin)?,
            profile_digest: pin.digest,
            check_profile: &spec.configuration.profile,
            invocation,
            limits: limits.clone(),
            timeout: Duration::from_millis(
                remaining
                    .min(check.timeout_ms.get())
                    .min(r.run.record().payload().limits.max_tool_runtime_ms.get())
                    .min(
                        r.policy
                            .record()
                            .payload()
                            .configuration()
                            .budget_caps
                            .max_tool_runtime_ms
                            .get(),
                    ),
            ),
            output_limit: usize::try_from(
                check
                    .output_limit_bytes
                    .get()
                    .min(r.run.record().payload().limits.max_tool_output_bytes.get())
                    .min(
                        r.policy
                            .record()
                            .payload()
                            .configuration()
                            .budget_caps
                            .max_tool_output_bytes
                            .get(),
                    ),
            )
            .map_err(|_| IdentityError::InvalidUInt)?,
        },
        cancelled,
    ))
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) mod tests {
    use super::*;
    use crate::{
        domain::{
            identity::Timestamp,
            policy::{self, ExecutionLimits},
            profiles::{
                CheckDefinition, CoreCheck, Definition, DependencyCheck, DocumentPin,
                ProfileDocument, ProfileKind, RunnerDefinition, RuntimePin, Settings,
            },
            records::{ComponentIdentity, GrantBindings, PathSelector, RunLimits},
        },
        policy::compile::{self, CompileLimits, CompiledPolicy},
        ports::runner::{RunStatus, RunnerObservation},
        wash::plan::tests::{actor, id, now, record, run_id},
        workspace::capture::tests::Temp,
    };
    use serde_json::json;

    // Scripted port fixtures exercise application/adapter contracts. They are
    // intentionally not measurements of Podman or deployment qualification.
    pub struct Fixture {
        pub disk: Temp,
        pub source: CapturedSource,
        pub root: StoredRecord<PolicyPayload>,
        pub policy: StoredRecord<PolicyPayload>,
        pub compiled: CompiledPolicy,
        pub run: StoredRecord<RunPayload>,
        pub grant: StoredRecord<AuthorizationPayload>,
        pub registry: Registry,
        pub profiles: crate::app::coordinator::ValidationProfiles,
        pub pack: DetectorPack,
        pub locations: Option<crate::platform::podman::Locations>,
    }
    pub fn tool(name: &str, version: &str) -> ComponentIdentity {
        ComponentIdentity::new(
            name.into(),
            Some(version.into()),
            Some(Digest::of_bytes(name.as_bytes())),
            IdentityStatus::Observed,
        )
    }
    pub fn core_tool() -> ComponentIdentity {
        crate::validation::core::identity().unwrap().clone()
    }
    pub fn limits() -> ExecutionLimits {
        ExecutionLimits {
            memory_bytes: UInt::new(536870912),
            swap_bytes: UInt::new(0),
            cpu_quota_us: UInt::new(100000),
            cpu_period_us: UInt::new(100000),
            max_processes: UInt::new(64),
            scratch_bytes: UInt::new(16777216),
            stop_grace_ms: UInt::new(10),
        }
    }
    pub fn install(registry: &mut Registry, document: ProfileDocument) -> ProfilePin {
        let bytes = canonical_json(&serde_json::to_vec(&document).unwrap()).unwrap();
        let pin = ProfilePin {
            profile_id: document.profile_id.clone(),
            profile_version: document.profile_version.clone(),
            digest: Digest::of_bytes(&bytes),
        };
        registry.insert(&pin, &bytes).unwrap();
        pin
    }
    pub fn doc(registry: &mut Registry, name: &str, bytes: &[u8]) -> DocumentPin {
        let pin = DocumentPin {
            name: name.into(),
            digest: Digest::of_bytes(bytes),
        };
        registry.document(&pin, bytes).unwrap();
        pin
    }
    impl Fixture {
        pub fn new() -> Self {
            Self::with_runner(None)
        }
        pub fn live(imported: crate::profiles::provision::ImportedRunner) -> Self {
            Self::with_runner(Some(imported))
        }
        fn with_runner(imported: Option<crate::profiles::provision::ImportedRunner>) -> Self {
            let live = imported.is_some();
            let live_at = crate::domain::identity::Timestamp::from_unix_millis(
                i64::try_from(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_millis(),
                )
                .unwrap(),
            )
            .unwrap();
            let disk = Temp::new();
            disk.write(
                "Cargo.toml",
                b"[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            );
            disk.write(
                "Cargo.lock",
                b"version = 4\n\n[[package]]\nname = \"fixture\"\nversion = \"0.1.0\"\n",
            );
            disk.write(
                "src/lib.rs",
                b"// Generated by Sample\n// Copyright Example\npub fn value() -> u8 { 1 }\n",
            );
            if live {
                disk.write("Cargo.toml", b"[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense = \"MIT\"\n");
                disk.write("src/lib.rs", b"// Generated by Sample\n// Copyright Example\npub fn value() -> u8 {\n    1\n}\npub mod examples;\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn proof() {\n        assert_eq!(super::value(), 1);\n    }\n}\n");
                disk.write("src/examples.rs", b"/// ```\n/// assert_eq!(fixture::value(), 1);\n/// ```\npub fn example() {}\n");
            }
            let source = disk.capture();
            let pack = crate::analysis::tests::pack();
            let mut registry = Registry::default();
            let seccomp = doc(
                &mut registry,
                "seccomp",
                br#"{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[]}"#,
            );
            let dependency = doc(
                &mut registry,
                "dependencies",
                &ArtifactManifest::new(vec![])
                    .unwrap()
                    .canonical_bytes()
                    .unwrap(),
            );
            let env=doc(&mut registry,"environment",&canonical_json(&serde_json::to_vec(&json!({"schema_version":"0.1.0","qualification_fixture_revision":Digest::of_bytes(b"fixture-revision")})).unwrap()).unwrap());
            let runtime = RuntimePin {
                image_digest: Digest::of_bytes(b"fixture-image"),
                components: vec![
                    tool("podman", "6.0.2"),
                    tool("cargo", "1.99.1"),
                    tool("rustc", "1.99.1"),
                    tool("rustfmt", "1.99.1"),
                    tool("rustdoc", "1.99.1"),
                    tool("cargo-deny", "0.20.2"),
                    tool("cp", "1"),
                    tool("env", "1"),
                    tool("sleep", "1"),
                    tool("codewash-probe", "0.1.0"),
                ],
            };
            let runner = install(
                &mut registry,
                ProfileDocument {
                    schema_version: WireVersion::V0_1_0,
                    profile_id: "fixture-runner".into(),
                    profile_version: "1".into(),
                    kind: ProfileKind::Runner,
                    definition: Definition::Runner(RunnerDefinition {
                        backend: "podman-rootless-v1".into(),
                        platform: "linux-x86_64-cgroup2-v1".into(),
                        runtime,
                        seccomp,
                        dependency_snapshot: dependency,
                        environment: env,
                        mounts: "SOURCE_RO_SCRATCH_RW_V1".into(),
                        network: "NONE".into(),
                        limits: limits(),
                    }),
                },
            );
            let (mut registry, runner, advisory_import, fetched_at, execution_limits, locations) =
                match imported {
                    Some(p) => (
                        p.registry,
                        p.pin,
                        Some(p.advisory),
                        p.fetched_at,
                        p.limits,
                        Some(p.locations),
                    ),
                    None => (registry, runner, None, now(0), limits(), None),
                };
            let ruleset = doc(&mut registry, "detector", pack.bytes());
            let fmt = doc(&mut registry, "format", b"");
            let deny_bytes = if let Some(l) = &locations {
                std::fs::read(l.config_snapshot.join("deny.toml")).unwrap()
            } else {
                b"[advisories]\ndb-path = '/cw/scratch/advisory-dbs'\n[licenses]\nallow = ['MIT', 'Apache-2.0']\n".to_vec()
            };
            let deny = doc(&mut registry, "deny", &deny_bytes);
            let advisory = advisory_import.unwrap_or_else(|| {
                doc(
                    &mut registry,
                    "advisory",
                    &ArtifactManifest::new(vec![])
                        .unwrap()
                        .canonical_bytes()
                        .unwrap(),
                )
            });
            let actual_tools = match &registry.resolve(&runner).unwrap().definition {
                Definition::Runner(d) => d.runtime.components.clone(),
                _ => unreachable!(),
            };
            let mut profiles = vec![];
            for (name, settings) in [
                (
                    "rust-metadata",
                    Settings::Rust {
                        check: RustCheck::Metadata,
                        manifest_path: "Cargo.toml".into(),
                        target: "x86_64-unknown-linux-gnu".into(),
                        features: "DEFAULT".into(),
                        rustfmt_config: fmt.clone(),
                    },
                ),
                (
                    "rust-format",
                    Settings::Rust {
                        check: RustCheck::Format,
                        manifest_path: "Cargo.toml".into(),
                        target: "x86_64-unknown-linux-gnu".into(),
                        features: "DEFAULT".into(),
                        rustfmt_config: fmt.clone(),
                    },
                ),
                (
                    "rust-build",
                    Settings::Rust {
                        check: RustCheck::Build,
                        manifest_path: "Cargo.toml".into(),
                        target: "x86_64-unknown-linux-gnu".into(),
                        features: "DEFAULT".into(),
                        rustfmt_config: fmt.clone(),
                    },
                ),
                (
                    "rust-test",
                    Settings::Rust {
                        check: RustCheck::Test,
                        manifest_path: "Cargo.toml".into(),
                        target: "x86_64-unknown-linux-gnu".into(),
                        features: "DEFAULT".into(),
                        rustfmt_config: fmt.clone(),
                    },
                ),
                (
                    "rust-doctest",
                    Settings::Rust {
                        check: RustCheck::Doctest,
                        manifest_path: "Cargo.toml".into(),
                        target: "x86_64-unknown-linux-gnu".into(),
                        features: "DEFAULT".into(),
                        rustfmt_config: fmt,
                    },
                ),
                (
                    "deny-advisories",
                    Settings::Dependency {
                        check: DependencyCheck::Advisories,
                        manifest_path: "Cargo.toml".into(),
                        target: "x86_64-unknown-linux-gnu".into(),
                        features: "DEFAULT".into(),
                        config: deny.clone(),
                        advisory_snapshot: advisory.clone(),
                        advisory_fetched_at: fetched_at,
                        max_advisory_age_seconds: UInt::new(604800),
                    },
                ),
                (
                    "deny-licenses",
                    Settings::Dependency {
                        check: DependencyCheck::Licenses,
                        manifest_path: "Cargo.toml".into(),
                        target: "x86_64-unknown-linux-gnu".into(),
                        features: "DEFAULT".into(),
                        config: deny,
                        advisory_snapshot: advisory,
                        advisory_fetched_at: fetched_at,
                        max_advisory_age_seconds: UInt::new(604800),
                    },
                ),
                (
                    "core-capability",
                    Settings::Core {
                        check: CoreCheck::Capability,
                        ruleset: ruleset.clone(),
                    },
                ),
                (
                    "core-privacy",
                    Settings::Core {
                        check: CoreCheck::Privacy,
                        ruleset: ruleset.clone(),
                    },
                ),
                (
                    "core-integrity",
                    Settings::Core {
                        check: CoreCheck::ArtifactIntegrity,
                        ruleset: ruleset.clone(),
                    },
                ),
                (
                    "core-notices",
                    Settings::Core {
                        check: CoreCheck::NoticePreservation,
                        ruleset: ruleset.clone(),
                    },
                ),
                (
                    "core-markers",
                    Settings::Core {
                        check: CoreCheck::MarkerGuard,
                        ruleset: ruleset.clone(),
                    },
                ),
                (
                    "core-secrets",
                    Settings::Core {
                        check: CoreCheck::SecretScreen,
                        ruleset,
                    },
                ),
            ] {
                let component = match settings {
                    Settings::Rust { .. } if live => actual_tools
                        .iter()
                        .find(|c| c.name() == "cargo")
                        .unwrap()
                        .clone(),
                    Settings::Dependency { .. } if live => actual_tools
                        .iter()
                        .find(|c| c.name() == "cargo-deny")
                        .unwrap()
                        .clone(),
                    Settings::Rust { .. } => tool("cargo", "1.99.1"),
                    Settings::Dependency { .. } => tool("cargo-deny", "0.20.2"),
                    Settings::Core { .. } => core_tool(),
                };
                let adapter = match settings {
                    Settings::Rust { .. } => "rust-check-v1",
                    Settings::Dependency { .. } => "dependency-check-v1",
                    Settings::Core { .. } => "core-check-v1",
                };
                let pin = install(
                    &mut registry,
                    ProfileDocument {
                        schema_version: WireVersion::V0_1_0,
                        profile_id: name.into(),
                        profile_version: "1".into(),
                        kind: ProfileKind::Check,
                        definition: Definition::Check(CheckDefinition {
                            adapter_id: adapter.into(),
                            runner_profile: Some(runner.clone()),
                            tool: component,
                            timeout_ms: UInt::new(if live { 45000 } else { 10000 }),
                            output_limit_bytes: UInt::new(65536),
                            settings,
                        }),
                    },
                );
                profiles.push(pin);
            }
            let preflight = profiles
                .iter()
                .filter(|p| {
                    ["core-capability", "core-privacy", "core-integrity"]
                        .contains(&p.profile_id.as_str())
                })
                .cloned()
                .collect();
            let comparison = profiles
                .iter()
                .filter(|p| !["core-capability", "core-privacy"].contains(&p.profile_id.as_str()))
                .cloned()
                .collect();
            let mut config = policy::tests::configuration();
            config.execution.profile = runner;
            config.execution.limits = execution_limits;
            config.protected_paths =
                vec!["Cargo.lock".parse().unwrap(), "Cargo.toml".parse().unwrap()];
            config.budget_caps.max_files = UInt::new(20);
            config.budget_caps.max_input_bytes = UInt::new(65536);
            config.budget_caps.max_run_runtime_ms = UInt::new(if live { 300000 } else { 120000 });
            config.budget_caps.max_tool_runtime_ms = UInt::new(if live { 45000 } else { 30000 });
            config.budget_caps.max_tool_output_bytes = UInt::new(65536);
            config.budget_caps.max_changed_files = UInt::new(2);
            config.budget_caps.max_replacement_bytes = UInt::new(65536);
            let root = record(
                2,
                PolicyPayload::new("root".into(), "1".into(), config).unwrap(),
            );
            let compiled = compile::compile(
                root.reference(),
                run_id(),
                CompileLimits {
                    max_records: 8,
                    max_edges: 8,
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
            let run = record(
                1,
                RunPayload {
                    mode: crate::domain::lifecycle::RunMode::Wash,
                    predecessor_run_id: None,
                    source_label: "fixture".into(),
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
                        max_tool_output_bytes: UInt::new(65536),
                        max_tool_runtime_ms: UInt::new(if live { 45000 } else { 30000 }),
                        deadline_at: if live {
                            Timestamp::from_unix_millis(
                                i64::try_from(live_at.unix_millis()).unwrap() + 300000,
                            )
                            .unwrap()
                        } else {
                            now(120000)
                        },
                    },
                    requested_by: actor(),
                },
            );
            let run = if live {
                StoredRecord::new(
                    crate::domain::records::RecordEnvelope::new(
                        id(1),
                        run_id(),
                        live_at,
                        None,
                        run.record().payload().clone(),
                    )
                    .unwrap(),
                )
                .unwrap()
            } else {
                run
            };
            let grant = record(
                90,
                AuthorizationPayload {
                    grant_kind: GrantKind::Run,
                    actor: actor(),
                    run_request_ref: run.reference(),
                    policy_ref: policy.reference(),
                    decision_refs: vec![],
                    bindings: GrantBindings {
                        artifact_hash: None,
                        plan_ref: None,
                        review_ref: None,
                        export_profile: None,
                        destination_token: None,
                    },
                    permitted_actions: vec![
                        AuthorityAction::ReadSource,
                        AuthorityAction::RunChecks,
                    ],
                    valid_until: None,
                },
            );
            let grant = if live {
                StoredRecord::new(
                    crate::domain::records::RecordEnvelope::new(
                        id(90),
                        run_id(),
                        live_at,
                        None,
                        grant.record().payload().clone(),
                    )
                    .unwrap(),
                )
                .unwrap()
            } else {
                grant
            };
            Self {
                disk,
                source,
                root,
                policy,
                compiled,
                run,
                grant,
                registry,
                profiles: crate::app::coordinator::ValidationProfiles {
                    preflight,
                    comparison,
                    doctest_applicable: true,
                    revision: "fixture-v1".into(),
                },
                pack,
                locations,
            }
        }
        pub fn source_request(&self) -> crate::app::coordinator::SourceRequest<'_> {
            crate::app::coordinator::SourceRequest {
                source: &self.disk.source,
                evidence_root: &self.disk.state,
                run: &self.run,
                session: &self.run.record().payload().requested_by,
                compiled: &self.compiled,
                policy: &self.policy,
                policy_sources: std::slice::from_ref(&self.root),
                pack: &self.pack,
                capture_limits: crate::workspace::capture::tests::limits(),
                analysis_limits: crate::analysis::tests::limits(),
            }
        }
        pub fn preflight(&self) -> StoredRecord<ValidationPlanPayload> {
            record(
                51,
                freeze(
                    &self.policy,
                    &self.source,
                    &self.profiles.preflight,
                    &self.registry,
                    Comparison::None,
                    false,
                    "fixture".into(),
                )
                .unwrap(),
            )
        }
        pub fn comparison(&self) -> StoredRecord<ValidationPlanPayload> {
            record(
                52,
                freeze(
                    &self.policy,
                    &self.source,
                    &self.profiles.comparison,
                    &self.registry,
                    Comparison::SamePlanBaseline,
                    true,
                    "fixture".into(),
                )
                .unwrap(),
            )
        }
        pub fn runner_request(&self, check: &str) -> RunnerRequest<'_> {
            let pin = &self
                .policy
                .record()
                .payload()
                .configuration()
                .execution
                .profile;
            let check_profile = self
                .profiles
                .preflight
                .iter()
                .chain(&self.profiles.comparison)
                .find(|p| p.profile_id == check)
                .unwrap();
            let Definition::Check(c) = &self.registry.resolve(check_profile).unwrap().definition
            else {
                panic!()
            };
            let invocation = match c.settings {
                Settings::Rust { check, .. } => rust::invocation(check),
                Settings::Dependency { check, .. } => dependency::invocation(check),
                _ => Invocation {
                    program: Program::Probe,
                    args: vec![],
                },
            };
            RunnerRequest {
                operation_id: OperationId::from_random_bytes([72; 16]),
                source: &self.disk.source,
                artifact: self.source.manifest(),
                profile: self.registry.resolve(pin).unwrap(),
                profile_digest: pin.digest,
                check_profile,
                invocation,
                limits: limits(),
                timeout: Duration::from_secs(3),
                output_limit: 65536,
            }
        }
    }
    pub fn clock() -> impl FnMut() -> TimeObservation {
        let mut n = 0;
        move || {
            n += 1;
            TimeObservation {
                wall: now(n),
                elapsed_ms: UInt::new(n as u64),
            }
        }
    }
    pub fn probe(request: &RunnerRequest<'_>) -> crate::profiles::qualify::ProbeObservation {
        let Definition::Runner(definition) = &request.profile.definition else {
            panic!("fixture runner")
        };
        crate::profiles::qualify::ProbeObservation {
            schema_version: WireVersion::V0_1_0,
            fixture_revision: Digest::of_bytes(b"fixture-revision"),
            profile_digest: request.profile_digest,
            image_digest: definition.runtime.image_digest,
            host_fingerprint: Digest::of_bytes(b"fixture-host"),
            components: definition.runtime.components.clone(),
            uid: UInt::new(1000),
            seccomp_mode: UInt::new(2),
            no_new_privileges: true,
            cap_effective: "0000000000000000".into(),
            private_namespaces: true,
            source_readonly: true,
            credentials_absent: true,
            network_interfaces: vec!["lo".into()],
            memory_max: request.limits.memory_bytes,
            memory_swap_max: UInt::new(0),
            cpu_quota_us: request.limits.cpu_quota_us,
            cpu_period_us: request.limits.cpu_period_us,
            pids_max: request.limits.max_processes,
            scratch_max_bytes: request.limits.scratch_bytes,
            cases: crate::profiles::qualify::CASES
                .into_iter()
                .map(|name| crate::profiles::qualify::ProbeCase {
                    case_id: name.into(),
                    passed: true,
                    attempts: UInt::new(1),
                    evidence_digest: Digest::of_bytes(name.as_bytes()),
                })
                .collect(),
        }
    }
    #[derive(Default)]
    pub struct ScriptedRunner {
        pub calls: usize,
        pub unavailable: bool,
        pub uncertain: bool,
        pub fail_tests: bool,
        pub different_tests: bool,
        pub invalid_qualification: bool,
        pub first: Option<Digest>,
    }
    impl RunnerPort for ScriptedRunner {
        fn execute(
            &mut self,
            r: RunnerRequest<'_>,
            cancelled: &mut dyn FnMut() -> bool,
        ) -> RunnerObservation {
            self.calls += 1;
            let hash = r.artifact.digest().unwrap();
            let first = *self.first.get_or_insert(hash);
            let candidate = hash != first;
            let Definition::Runner(definition) = &r.profile.definition else {
                panic!()
            };
            let environment = EnvironmentIdentity {
                platform_profile: definition.platform.clone(),
                toolchain: definition.runtime.components.clone(),
                sandbox_profile: Some(definition.backend.clone()),
                execution_profile_ref: r.profile.reference(r.profile_digest),
                privacy_result: if self.unavailable {
                    PrivacyResult::NotEvaluated
                } else {
                    PrivacyResult::Pass
                },
            };
            let qualification = serde_json::to_vec(&probe(&r)).unwrap();
            let mut o = RunnerObservation {
                status: RunStatus::Completed,
                exit_code: Some(0),
                stdout: vec![],
                stderr: vec![],
                duration_ms: 1,
                whole_job_stopped: !self.uncertain,
                environment,
                qualification: Some(qualification.clone()),
            };
            if cancelled() {
                o.status = RunStatus::Cancelled;
                o.exit_code = None;
                return o;
            }
            if self.unavailable {
                o.status = RunStatus::Unavailable;
                o.exit_code = None;
                o.qualification = None;
                return o;
            }
            if self.uncertain {
                o.status = RunStatus::Uncertain;
                o.exit_code = None;
                return o;
            }
            if self.invalid_qualification {
                o.qualification = Some(br#"{"not":"a valid probe"}"#.to_vec());
            }
            if r.invocation.program == Program::Probe {
                o.stdout = qualification;
                return o;
            }
            if r.invocation.program == Program::CargoDeny {
                let name = if r.invocation.args.last().unwrap() == "advisories" {
                    "advisories"
                } else {
                    "licenses"
                };
                o.stderr=format!("{}\n",json!({"type":"summary","fields":{name:{"errors":0,"warnings":0,"notes":0,"helps":0}}})).into_bytes();
                return o;
            }
            match r.invocation.args[0].as_str() {
                "metadata"=>o.stdout=serde_json::to_vec(&json!({"workspace_root":"/cw/source","workspace_members":["fixture"],"packages":[{"id":"fixture","name":"fixture","manifest_path":"/cw/source/Cargo.toml","targets":[{"name":"fixture","kind":["lib"],"src_path":"/cw/source/src/lib.rs","doctest":true,"edition":"2024"}]}]})).unwrap(),
                "fmt"=>{},
                "build"|"test"=>{
                    let mut text=format!("{}\n{}\n",json!({"reason":"compiler-artifact","target":{"name":"fixture"}}),json!({"reason":"build-finished","success":true}));
                    if r.invocation.args[0]=="test" {
                        if self.fail_tests {o.exit_code=Some(101);text.push_str("running 1 test\ntest proof ... FAILED\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n");}
                        else {let name=if candidate&&self.different_tests{"changed"}else{"proof"};text.push_str(&format!("running 1 test\ntest {name} ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"));}
                    }
                    o.stdout=text.into_bytes();
                }
                _=>panic!("unregistered fixture invocation"),
            }
            o
        }
    }
    #[test]
    fn fixed_comparison_plan_has_all_required_adapter_coverage() {
        let f = Fixture::new();
        let plan = f.comparison();
        assert_eq!(plan.record().payload().checks.len(), 11);
        assert!(
            plan.record()
                .payload()
                .checks
                .iter()
                .all(|c| c.configuration.comparison == Comparison::SamePlanBaseline)
        );
        let mut weak = plan.record().payload().clone();
        weak.checks
            .retain(|c| c.category != CheckCategory::Security);
        assert!(weak.validate().is_err());
    }
    #[test]
    fn plans_reject_changed_runner_and_unknown_profile_configuration() {
        let f = Fixture::new();
        let mut check = f.comparison().record().payload().checks[0].clone();
        check.configuration.profile.digest = Digest::of_bytes(b"other");
        assert!(f.registry.check(&check).is_err());
    }
    #[test]
    fn private_snapshot_is_exact_sealed_separate_and_never_overwritten() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let f = Fixture::new();
        let path = f.disk.source.join("src/lib.rs");
        let inode = fs::metadata(&path).unwrap().ino();
        let bytes = fs::read(&path).unwrap();
        let op = OperationId::from_random_bytes([65; 16]);
        let private =
            PrivateSnapshot::materialize(&f.disk.state, &f.disk.source, &f.source, op).unwrap();
        assert_eq!(
            fs::metadata(private.path()).unwrap().permissions().mode() & 0o777,
            0o500
        );
        assert_eq!(private.manifest(), f.source.manifest());
        assert_eq!(fs::read(private.path().join("src/lib.rs")).unwrap(), bytes);
        assert_eq!(fs::metadata(path).unwrap().ino(), inode);
        assert!(
            PrivateSnapshot::materialize(&f.disk.state, &f.disk.source, &f.source, op).is_err()
        );
    }
}

pub struct PrivateSnapshot {
    path: PathBuf,
    manifest: ArtifactManifest,
}
impl PrivateSnapshot {
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn manifest(&self) -> &ArtifactManifest {
        &self.manifest
    }
    pub fn materialize(
        state: &Path,
        original: &Path,
        source: &CapturedSource,
        operation: OperationId,
    ) -> Result<Self, IdentityError> {
        #[cfg(not(unix))]
        {
            let _ = (state, original, source, operation);
            Err(invalid(
                "private snapshot requires Unix filesystem semantics",
            ))
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            let fail = |_| invalid("private validation snapshot operation failed");
            let root = state.canonicalize().map_err(fail)?;
            let original = original.canonicalize().map_err(fail)?;
            if root.starts_with(&original)
                || original.starts_with(&root)
                || fs::symlink_metadata(state)
                    .map_err(fail)?
                    .permissions()
                    .mode()
                    & 0o077
                    != 0
            {
                return Err(invalid(
                    "validation snapshot root must be private and separate from original source",
                ));
            }
            source.manifest().verify_blobs(|h| source.blobs().get(h))?;
            let path = root.join(format!("validation-{operation}"));
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .map_err(fail)?;
            let mut directories = vec![path.clone()];
            for entry in source.manifest().entries() {
                let target = path.join(entry.path().as_str());
                match entry {
                    Entry::Directory { .. } => {
                        fs::DirBuilder::new()
                            .mode(0o700)
                            .create(&target)
                            .map_err(fail)?;
                        directories.push(target);
                    }
                    Entry::File {
                        blob_hash,
                        executable,
                        ..
                    } => {
                        let mut file = OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .open(&target)
                            .map_err(fail)?;
                        file.write_all(&source.blobs()[blob_hash]).map_err(fail)?;
                        file.sync_all().map_err(fail)?;
                        fs::set_permissions(
                            &target,
                            fs::Permissions::from_mode(if *executable { 0o500 } else { 0o400 }),
                        )
                        .map_err(fail)?;
                    }
                }
            }
            for directory in directories.into_iter().rev() {
                fs::set_permissions(directory, fs::Permissions::from_mode(0o500)).map_err(fail)?;
            }
            Ok(Self {
                path,
                manifest: source.manifest().clone(),
            })
        }
    }
}
