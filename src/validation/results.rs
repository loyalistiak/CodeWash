//! Normalized bounded evidence and exact baseline/candidate comparison.
//!
//! Retain structured identities/counts, never raw tool output. Comparisons
//! cannot gain coverage by changing the plan or dropping tests and targets.
#![expect(
    dead_code,
    reason = "Validation workflow consumers are being integrated."
)]
use crate::domain::{
    identity::{
        BlobRef, BlobRole, Digest, IdentityError, RecordRef, UInt, WireVersion, canonical_json,
        decode_json,
    },
    records::{StoredRecord, ValidationPlanPayload, ValidationReportPayload},
    validation::{Aggregate, CheckResult, CheckStatus, ValidationStage, closed, invalid, nullable},
};
use std::collections::BTreeMap;

closed!(Diagnostic {
    schema_version:WireVersion,check_id:String,
    #[serde(deserialize_with="nullable")] artifact_hash:Option<Digest>,
    configuration_digest:Digest,
    #[serde(deserialize_with="nullable")] lockfile_hash:Option<Digest>,
    #[serde(deserialize_with="nullable")] runner_observation:Option<BlobRef>,
    #[serde(deserialize_with="nullable")] baseline_ref:Option<RecordRef>,
    targets:Vec<String>,tests:Vec<String>,ignored_tests:Vec<String>,executed_tests:UInt,findings:Vec<String>
});
impl Diagnostic {
    pub fn validate(&self) -> Result<(), IdentityError> {
        crate::domain::validation::nonblank(&self.check_id)?;
        for values in [
            &self.targets,
            &self.tests,
            &self.ignored_tests,
            &self.findings,
        ] {
            if values.windows(2).any(|w| w[0] >= w[1]) {
                return Err(invalid("normalized evidence is not sorted and unique"));
            }
            for value in values {
                if value.is_empty()
                    || value.len() > 2048
                    || value.chars().any(char::is_control)
                    || value.starts_with('/')
                    || value.contains("://")
                {
                    return Err(invalid("diagnostic contains nonportable or unbounded text"));
                }
            }
        }
        if self.executed_tests.get() != self.tests.len() as u64
            || self.tests.iter().any(|n| self.ignored_tests.contains(n))
            || self
                .runner_observation
                .as_ref()
                .is_some_and(|b| b.role != BlobRole::Diagnostic)
        {
            return Err(invalid("test inventory/counts do not agree"));
        }
        Ok(())
    }
    pub fn bytes(&self) -> Result<Vec<u8>, IdentityError> {
        self.validate()?;
        canonical_json(&serde_json::to_vec(self)?)
    }
    pub fn attachment(&self) -> Result<(BlobRef, Vec<u8>), IdentityError> {
        let bytes = self.bytes()?;
        Ok((
            BlobRef {
                digest: Digest::of_bytes(&bytes),
                size_bytes: UInt::new(bytes.len() as u64),
                media_type: "application/json".into(),
                role: BlobRole::Diagnostic,
            },
            bytes,
        ))
    }
}
pub fn transport_status(observation: &crate::ports::runner::RunnerObservation) -> CheckStatus {
    use crate::ports::runner::RunStatus;
    if !observation.whole_job_stopped
        || (observation.status == RunStatus::Completed && observation.qualification.is_none())
    {
        return CheckStatus::Error;
    }
    match observation.status {
        RunStatus::Completed => CheckStatus::Pass,
        RunStatus::Unavailable => CheckStatus::Unavailable,
        RunStatus::Timeout => CheckStatus::Timeout,
        RunStatus::Cancelled => CheckStatus::Skipped,
        RunStatus::Error | RunStatus::OutputLimit | RunStatus::Uncertain => CheckStatus::Error,
    }
}
pub struct ComparedValidation {
    baseline: RecordRef,
    candidate: RecordRef,
    artifact: Digest,
    runner_host: Digest,
}
impl ComparedValidation {
    pub fn baseline(&self) -> RecordRef {
        self.baseline
    }
    pub fn candidate(&self) -> RecordRef {
        self.candidate
    }
    pub fn artifact(&self) -> Digest {
        self.artifact
    }
    pub fn runner_host(&self) -> Digest {
        self.runner_host
    }
}
pub fn compare(
    plan: &StoredRecord<ValidationPlanPayload>,
    baseline: &StoredRecord<ValidationReportPayload>,
    candidate: &StoredRecord<ValidationReportPayload>,
    blobs: &BTreeMap<Digest, Vec<u8>>,
    registry: &crate::profiles::registry::Registry,
    policy: &StoredRecord<crate::domain::records::PolicyPayload>,
) -> Result<ComparedValidation, IdentityError> {
    let run = plan.record().run_id();
    baseline.verify()?;
    candidate.verify()?;
    let b = baseline.record().payload();
    let c = candidate.record().payload();
    b.verify_plan(plan, run)?;
    c.verify_plan(plan, run)?;
    plan.record().payload().verify_policy(policy)?;
    let runner_pin = &policy.record().payload().configuration().execution.profile;
    let crate::domain::profiles::Definition::Runner(definition) =
        &registry.resolve(runner_pin)?.definition
    else {
        return Err(invalid("comparison execution profile is not RUNNER"));
    };
    let limits = definition
        .limits
        .intersection(&policy.record().payload().configuration().execution.limits)?;
    let mut runner_host = None;
    if b.stage != ValidationStage::Baseline
        || c.stage != ValidationStage::Candidate
        || b.aggregate != Aggregate::Pass
        || c.aggregate != Aggregate::Pass
        || b.environment != c.environment
    {
        return Err(invalid(
            "comparison requires passing baseline/candidate evidence in the same environment",
        ));
    }
    for ((spec, before), after) in plan
        .record()
        .payload()
        .checks
        .iter()
        .zip(&b.checks)
        .zip(&c.checks)
    {
        if !after.evidence_refs.contains(&baseline.reference()) {
            return Err(invalid("candidate result omits its exact baseline report"));
        }
        let load = |check: &CheckResult,
                    artifact: Option<Digest>,
                    parent: Option<RecordRef>|
         -> Result<Diagnostic, IdentityError> {
            let attachment = check
                .diagnostic
                .as_ref()
                .ok_or(invalid("normalized check evidence is missing"))?;
            let bytes = blobs
                .get(&attachment.digest)
                .ok_or(IdentityError::MissingBlob)?;
            attachment.verify(Some(bytes))?;
            let d: Diagnostic = decode_json(bytes)?;
            if d.check_id != spec.check_id
                || d.artifact_hash != artifact
                || d.configuration_digest != spec.configuration.profile.digest
                || d.baseline_ref != parent
            {
                return Err(invalid(
                    "diagnostic check/artifact/profile/baseline binding differs",
                ));
            }
            Ok(d)
        };
        let old = load(before, b.artifact_hash, None)?;
        let new = load(after, c.artifact_hash, Some(baseline.reference()))?;
        let external = !matches!(
            registry.check(spec)?.settings,
            crate::domain::profiles::Settings::Core { .. }
        );
        match (&old.runner_observation, &new.runner_observation) {
            (Some(a), Some(b)) => {
                let load_probe = |reference: &BlobRef| -> Result<
                    crate::profiles::qualify::ProbeObservation,
                    IdentityError,
                > {
                    let bytes = blobs
                        .get(&reference.digest)
                        .ok_or(IdentityError::MissingBlob)?;
                    reference.verify(Some(bytes))?;
                    crate::profiles::qualify::verify_check(
                        registry,
                        runner_pin,
                        definition,
                        &limits,
                        registry.check(spec)?,
                        bytes,
                    )
                };
                let a = load_probe(a)?;
                let b = load_probe(b)?;
                if a.profile_digest != b.profile_digest
                    || a.host_fingerprint != b.host_fingerprint
                    || a.image_digest != b.image_digest
                    || a.fixture_revision != b.fixture_revision
                    || a.components != b.components
                {
                    return Err(invalid(
                        "runner identity changed between baseline and candidate",
                    ));
                }
                if runner_host
                    .replace(a.host_fingerprint)
                    .is_some_and(|old| old != a.host_fingerprint)
                {
                    return Err(invalid("runner host changed within comparison coverage"));
                }
            }
            (None, None) if !external => {}
            _ => return Err(invalid("required runner qualification evidence is missing")),
        }
        if old.targets != new.targets
            || old.tests != new.tests
            || old.ignored_tests != new.ignored_tests
            || old.executed_tests != new.executed_tests
            || old.lockfile_hash != new.lockfile_hash
        {
            return Err(invalid(
                "candidate changed or reduced baseline target/test coverage",
            ));
        }
    }
    Ok(ComparedValidation {
        baseline: baseline.reference(),
        candidate: candidate.reference(),
        artifact: c
            .artifact_hash
            .ok_or(invalid("candidate artifact is missing"))?,
        runner_host: runner_host.ok_or(invalid("comparison has no runner boundary evidence"))?,
    })
}
