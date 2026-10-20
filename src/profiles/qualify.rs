//! Measured runner-boundary observations and qualification decisions.
//!
//! A matching report can verify an interface/boundary scope. Full CodeWash
//! workflow qualification still requires the separate end-to-end release gates.
#![expect(dead_code, reason = "Qualification consumers are being integrated.")]
use crate::domain::{
    identity::{Digest, IdentityError, UInt, WireVersion},
    policy::{ExecutionLimits, ProfilePin},
    profiles::RunnerDefinition,
    records::IdentityStatus,
    validation::{closed, invalid},
};
use std::collections::BTreeSet;
closed!(ProbeCase {
    case_id: String,
    passed: bool,
    attempts: UInt,
    evidence_digest: Digest
});
impl ProbeCase {
    pub fn validate(&self) -> Result<(), IdentityError> {
        if self.case_id.is_empty() || self.attempts.get() == 0 {
            return Err(invalid("qualification case has no observed attempts"));
        }
        Ok(())
    }
}
closed!(ProbeObservation {
    schema_version:WireVersion,fixture_revision:Digest,profile_digest:Digest,image_digest:Digest,
    host_fingerprint:Digest,components:Vec<crate::domain::records::ComponentIdentity>,uid:UInt,seccomp_mode:UInt,no_new_privileges:bool,cap_effective:String,
    private_namespaces:bool,source_readonly:bool,credentials_absent:bool,
    network_interfaces:Vec<String>,memory_max:UInt,memory_swap_max:UInt,cpu_quota_us:UInt,
    cpu_period_us:UInt,pids_max:UInt,scratch_max_bytes:UInt,cases:Vec<ProbeCase>
});
impl ProbeObservation {
    pub fn validate(&self) -> Result<(), IdentityError> {
        let mut ids = BTreeSet::new();
        for c in &self.cases {
            c.validate()?;
            if !ids.insert(&c.case_id) {
                return Err(invalid("duplicate qualification case"));
            }
        }
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QualificationState {
    Declared,
    InterfaceVerified,
    Unavailable,
    Failed,
}
pub struct QualifiedRunner {
    profile: ProfilePin,
    host: Digest,
    fixture: Digest,
    observation: Digest,
}
impl QualifiedRunner {
    pub fn profile(&self) -> &ProfilePin {
        &self.profile
    }
    pub fn matches(&self, profile: &ProfilePin, host: Digest, fixture: Digest) -> bool {
        self.profile == *profile && self.host == host && self.fixture == fixture
    }
    pub fn observation_digest(&self) -> Digest {
        self.observation
    }
}
pub const CASES: [&str; 15] = [
    "network",
    "dns",
    "host-services",
    "source-write",
    "home-read",
    "evidence-read",
    "credentials",
    "privilege",
    "memory",
    "cpu",
    "pids",
    "scratch",
    "output",
    "timeout",
    "descendants",
];
pub fn fixture_revision(
    registry: &crate::profiles::registry::Registry,
    definition: &RunnerDefinition,
) -> Result<Digest, IdentityError> {
    let environment: serde_json::Value =
        crate::domain::identity::decode_json(registry.configuration(&definition.environment)?)?;
    if environment.as_object().is_none_or(|v| v.len() != 2)
        || environment["schema_version"] != "0.1.0"
    {
        return Err(invalid("unsupported pinned environment document"));
    }
    environment["qualification_fixture_revision"]
        .as_str()
        .ok_or(invalid("missing qualification fixture revision"))?
        .parse()
}
/// Verify retained boundary observations independently of a runner port's status.
pub fn verify_check(
    registry: &crate::profiles::registry::Registry,
    pin: &ProfilePin,
    definition: &RunnerDefinition,
    limits: &ExecutionLimits,
    check: &crate::domain::profiles::CheckDefinition,
    bytes: &[u8],
) -> Result<ProbeObservation, IdentityError> {
    let observed: ProbeObservation = crate::domain::identity::decode_json(bytes)?;
    assess(
        pin,
        definition,
        limits,
        observed.host_fingerprint,
        fixture_revision(registry, definition)?,
        bytes,
    )?;
    if !matches!(
        check.settings,
        crate::domain::profiles::Settings::Core { .. }
    ) && !observed.components.contains(&check.tool)
    {
        return Err(invalid(
            "checker identity was not observed in the qualified runtime",
        ));
    }
    Ok(observed)
}
pub fn assess(
    pin: &ProfilePin,
    definition: &RunnerDefinition,
    limits: &ExecutionLimits,
    host: Digest,
    fixture: Digest,
    bytes: &[u8],
) -> Result<QualifiedRunner, IdentityError> {
    let observed: ProbeObservation = crate::domain::identity::decode_json(bytes)?;
    observed.validate()?;
    if observed.profile_digest != pin.digest
        || observed.image_digest != definition.runtime.image_digest
        || observed.fixture_revision != fixture
        || observed.host_fingerprint != host
        || observed.components != definition.runtime.components
        || observed.uid.get() == 0
        || observed.seccomp_mode.get() != 2
        || !observed.no_new_privileges
        || observed.cap_effective != "0000000000000000"
        || !observed.private_namespaces
        || !observed.source_readonly
        || !observed.credentials_absent
        || observed.network_interfaces != ["lo"]
        || observed.memory_max != limits.memory_bytes
        || observed.memory_swap_max.get() != 0
        || observed.cpu_quota_us != limits.cpu_quota_us
        || observed.cpu_period_us != limits.cpu_period_us
        || observed.pids_max != limits.max_processes
        || observed.scratch_max_bytes != limits.scratch_bytes
        || observed.cases.len() != CASES.len()
        || CASES.iter().any(|id| {
            !observed
                .cases
                .iter()
                .any(|c| c.case_id == *id && c.passed && c.attempts.get() > 0)
        })
        || definition.runtime.components.iter().any(|c| {
            c.identity_status() != IdentityStatus::Observed
                || c.version().is_none()
                || c.binary_digest().is_none()
        })
    {
        return Err(invalid(
            "required measured runner boundary or identity did not pass",
        ));
    }
    Ok(QualifiedRunner {
        profile: pin.clone(),
        host,
        fixture,
        observation: Digest::of_bytes(bytes),
    })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::{
        domain::profiles::Definition,
        validation::plan::tests::{Fixture, probe},
    };
    #[test]
    fn scripted_probe_cannot_qualify_with_missing_failed_or_duplicate_boundary_cases() {
        let f = Fixture::new();
        let r = f.runner_request("core-capability");
        let Definition::Runner(d) = &r.profile.definition else {
            panic!()
        };
        let pin = &f
            .policy
            .record()
            .payload()
            .configuration()
            .execution
            .profile;
        let good = probe(&r);
        let assess_probe = |p: &ProbeObservation| {
            assess(
                pin,
                d,
                &r.limits,
                p.host_fingerprint,
                p.fixture_revision,
                &serde_json::to_vec(p).unwrap(),
            )
        };
        let token = assess_probe(&good).unwrap();
        assert!(token.matches(pin, good.host_fingerprint, good.fixture_revision));
        assert_eq!(token.profile(), pin);
        assert_eq!(
            token.observation_digest(),
            Digest::of_bytes(&serde_json::to_vec(&good).unwrap())
        );
        let mut bad = good.clone();
        bad.cases.pop();
        assert!(assess_probe(&bad).is_err());
        bad = good.clone();
        bad.cases[0].passed = false;
        assert!(assess_probe(&bad).is_err());
        bad = good.clone();
        bad.cases[0] = bad.cases[1].clone();
        assert!(assess_probe(&bad).is_err());
        bad = good;
        bad.cases[0].attempts = UInt::new(0);
        assert!(assess_probe(&bad).is_err());
    }
    #[test]
    fn changed_identity_privilege_network_or_caps_cannot_qualify() {
        let f = Fixture::new();
        let r = f.runner_request("rust-test");
        let Definition::Runner(d) = &r.profile.definition else {
            panic!()
        };
        let Definition::Check(c) = &f.registry.resolve(r.check_profile).unwrap().definition else {
            panic!()
        };
        let pin = &f
            .policy
            .record()
            .payload()
            .configuration()
            .execution
            .profile;
        let good = probe(&r);
        let verify = |p: &ProbeObservation| {
            verify_check(
                &f.registry,
                pin,
                d,
                &r.limits,
                c,
                &serde_json::to_vec(p).unwrap(),
            )
        };
        verify(&good).unwrap();
        let mut bad = good.clone();
        bad.profile_digest = Digest::of_bytes(b"changed");
        assert!(verify(&bad).is_err());
        bad = good.clone();
        bad.fixture_revision = Digest::of_bytes(b"changed");
        assert!(verify(&bad).is_err());
        bad = good.clone();
        bad.uid = UInt::new(0);
        assert!(verify(&bad).is_err());
        bad = good.clone();
        bad.network_interfaces.push("eth0".into());
        assert!(verify(&bad).is_err());
        bad = good.clone();
        bad.memory_max = UInt::new(1);
        assert!(verify(&bad).is_err());
        bad = good;
        bad.components.pop();
        assert!(verify(&bad).is_err());
    }
}
