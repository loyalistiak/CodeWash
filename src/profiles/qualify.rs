//! Measured runner-boundary observations and qualification decisions.
//!
//! A matching report can verify an interface/boundary scope. Full CodeWash
//! workflow qualification still requires the separate end-to-end release gates.
#![expect(dead_code, reason = "Qualification helpers also serve contract tests.")]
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
pub struct BoundaryBinding<'a> {
    pub pin: &'a ProfilePin,
    pub definition: &'a RunnerDefinition,
    pub limits: &'a ExecutionLimits,
    pub host: Digest,
    pub fixture: Digest,
}
/// Combine fresh guest measurements with host-owned termination observations.
/// A cached stress result is accepted only for the same measured boundary.
pub fn combine(
    binding: BoundaryBinding<'_>,
    guest: crate::platform::probe::Guest,
    mut host_components: Vec<crate::domain::records::ComponentIdentity>,
    host_cases: Vec<ProbeCase>,
    previous: Option<&ProbeObservation>,
) -> Result<ProbeObservation, IdentityError> {
    let BoundaryBinding {
        pin,
        definition,
        limits,
        host,
        fixture,
    } = binding;
    use crate::platform::probe;
    if guest.schema_version != "0.1.0"
        || guest.profile_digest != pin.digest.to_string()
        || guest.host_fingerprint != host.to_string()
        || guest.fixture_revision != fixture.to_string()
    {
        return Err(invalid("guest response binding changed"));
    }
    let namespaces = probe::namespaces().map_err(|_| invalid("host namespaces unavailable"))?;
    let private = guest.namespaces.len() == namespaces.len()
        && namespaces.iter().all(|n| {
            guest.namespaces.iter().filter(|g| g.name == n.name).count() == 1
                && guest
                    .namespaces
                    .iter()
                    .any(|g| g.name == n.name && g.digest != n.digest)
        });
    let mut cases = guest
        .cases
        .into_iter()
        .map(|c| {
            Ok(ProbeCase {
                case_id: c.case_id,
                passed: c.passed,
                attempts: UInt::new(c.attempts),
                evidence_digest: c.evidence_digest.parse()?,
            })
        })
        .collect::<Result<Vec<_>, IdentityError>>()?;
    let expected = if previous.is_some() {
        probe::LOCAL_CASES.to_vec()
    } else {
        probe::LOCAL_CASES
            .into_iter()
            .chain(probe::RESOURCE_CASES)
            .collect()
    };
    if cases.len() != expected.len()
        || expected
            .iter()
            .any(|id| cases.iter().filter(|c| c.case_id == *id).count() != 1)
    {
        return Err(invalid("guest case inventory changed"));
    }
    if let Some(old) = previous {
        assess(
            pin,
            definition,
            limits,
            host,
            fixture,
            &serde_json::to_vec(old)?,
        )?;
        cases.extend(
            old.cases
                .iter()
                .filter(|c| {
                    probe::RESOURCE_CASES.contains(&c.case_id.as_str())
                        || ["output", "timeout", "descendants"].contains(&c.case_id.as_str())
                })
                .cloned(),
        );
        if !host_cases.is_empty() {
            return Err(invalid(
                "cached qualification has unexpected replacement cases",
            ));
        }
    } else {
        cases.extend(host_cases);
    }
    for c in guest.components {
        host_components.push(crate::domain::records::ComponentIdentity::new(
            c.name,
            Some(c.version),
            Some(c.binary_digest.parse()?),
            IdentityStatus::Observed,
        ));
    }
    if host_components.len() != definition.runtime.components.len()
        || definition.runtime.components.iter().any(|c| {
            host_components
                .iter()
                .filter(|v| v.name() == c.name())
                .count()
                != 1
        })
    {
        return Err(invalid("observed component inventory changed"));
    }
    let host_components = definition
        .runtime
        .components
        .iter()
        .map(|c| {
            host_components
                .iter()
                .find(|v| v.name() == c.name())
                .unwrap()
                .clone()
        })
        .collect();
    cases.sort_by(|a, b| a.case_id.cmp(&b.case_id));
    let result = ProbeObservation {
        schema_version: WireVersion::V0_1_0,
        fixture_revision: fixture,
        profile_digest: pin.digest,
        image_digest: definition.runtime.image_digest,
        host_fingerprint: host,
        components: host_components,
        uid: UInt::new(guest.uid),
        seccomp_mode: UInt::new(guest.seccomp_mode),
        no_new_privileges: guest.no_new_privileges,
        cap_effective: guest.cap_effective,
        private_namespaces: private,
        source_readonly: guest.source_readonly,
        credentials_absent: guest.credentials_absent,
        network_interfaces: guest.network_interfaces,
        memory_max: UInt::new(guest.memory_max),
        memory_swap_max: UInt::new(guest.memory_swap_max),
        cpu_quota_us: UInt::new(guest.cpu_quota_us),
        cpu_period_us: UInt::new(guest.cpu_period_us),
        pids_max: UInt::new(guest.pids_max),
        scratch_max_bytes: UInt::new(guest.scratch_max_bytes),
        cases,
    };
    assess(
        pin,
        definition,
        limits,
        host,
        fixture,
        &serde_json::to_vec(&result)?,
    )?;
    Ok(result)
}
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
    fn assembled_probe_requires_fresh_namespaces_bindings_and_complete_cached_cases() {
        use crate::platform::probe as guest;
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
        let binding = || BoundaryBinding {
            pin,
            definition: d,
            limits: &r.limits,
            host: good.host_fingerprint,
            fixture: good.fixture_revision,
        };
        let raw = guest::Guest {
            schema_version: "0.1.0".into(),
            profile_digest: pin.digest.to_string(),
            host_fingerprint: good.host_fingerprint.to_string(),
            fixture_revision: good.fixture_revision.to_string(),
            components: good
                .components
                .iter()
                .map(|c| guest::Component {
                    name: c.name().into(),
                    version: c.version().unwrap().into(),
                    binary_digest: c.binary_digest().unwrap().to_string(),
                })
                .collect(),
            namespaces: guest::namespaces()
                .unwrap()
                .into_iter()
                .map(|mut n| {
                    n.digest = guest::hash(n.name.as_bytes());
                    n
                })
                .collect(),
            uid: good.uid.get(),
            seccomp_mode: good.seccomp_mode.get(),
            no_new_privileges: good.no_new_privileges,
            cap_effective: good.cap_effective.clone(),
            source_readonly: true,
            credentials_absent: true,
            network_interfaces: good.network_interfaces.clone(),
            memory_max: good.memory_max.get(),
            memory_swap_max: good.memory_swap_max.get(),
            cpu_quota_us: good.cpu_quota_us.get(),
            cpu_period_us: good.cpu_period_us.get(),
            pids_max: good.pids_max.get(),
            scratch_max_bytes: good.scratch_max_bytes.get(),
            cases: good
                .cases
                .iter()
                .filter(|c| guest::LOCAL_CASES.contains(&c.case_id.as_str()))
                .map(|c| guest::Case {
                    case_id: c.case_id.clone(),
                    passed: true,
                    attempts: 1,
                    evidence_digest: c.evidence_digest.to_string(),
                })
                .collect(),
        };
        combine(binding(), raw.clone(), vec![], vec![], Some(&good)).unwrap();
        assert!(combine(binding(), raw.clone(), vec![], vec![], None).is_err());
        let mut bad = raw.clone();
        bad.namespaces = guest::namespaces().unwrap();
        assert!(combine(binding(), bad, vec![], vec![], Some(&good)).is_err());
        let mut bad = raw.clone();
        bad.profile_digest = Digest::of_bytes(b"stale-profile").to_string();
        assert!(combine(binding(), bad, vec![], vec![], Some(&good)).is_err());
        let mut bad = raw.clone();
        bad.cases.pop();
        assert!(combine(binding(), bad, vec![], vec![], Some(&good)).is_err());
        let mut stale = good.clone();
        stale
            .cases
            .iter_mut()
            .find(|c| c.case_id == "timeout")
            .unwrap()
            .passed = false;
        assert!(combine(binding(), raw, vec![], vec![], Some(&stale)).is_err());
    }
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

/// The accepted full-release design target. This is a readiness observation,
/// not a replacement for effective cgroup and adversarial runtime measurements.
pub fn release_prerequisites() -> Vec<String> {
    let mut missing = vec![];
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        missing.push("Full release qualification requires Linux x86_64.".into());
    }
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(0);
    if cpus < 4 {
        missing.push(
            "Four available CPU cores are required by the full-release qualification target."
                .into(),
        );
    }
    let observed = (|| {
        let meminfo =
            std::fs::read_to_string("/proc/meminfo").map_err(|_| "memory inventory unavailable")?;
        let physical = meminfo
            .lines()
            .find_map(|line| {
                line.strip_prefix("MemTotal:")
                    .and_then(|v| v.split_whitespace().next())
                    .and_then(|v| v.parse::<u64>().ok())
            })
            .and_then(|n| n.checked_mul(1024))
            .filter(|n| *n > 0)
            .ok_or("invalid memory inventory")?;
        let membership = std::fs::read_to_string("/proc/self/cgroup")
            .map_err(|_| "cgroup membership unavailable")?;
        let mounts = std::fs::read_to_string("/proc/self/mountinfo")
            .map_err(|_| "cgroup mount inventory unavailable")?;
        let (mount, current) = cgroup_location(&membership, &mounts)?;
        let mut limits = vec![];
        let mut at = current.as_path();
        loop {
            let read_limit = |name, unlimited: &str| match std::fs::read_to_string(at.join(name)) {
                Ok(value) => Ok(value),
                Err(error) if at == mount && error.kind() == std::io::ErrorKind::NotFound => {
                    Ok(unlimited.to_owned())
                }
                Err(_) => Err("cgroup control unavailable"),
            };
            limits.push((
                read_limit("memory.max", "max")?,
                read_limit("cpu.max", "max 100000")?,
            ));
            if at == mount {
                break;
            }
            at = at.parent().ok_or("cgroup ancestry is invalid")?;
        }
        let controls = std::fs::read_to_string(mount.join("cgroup.controllers"))
            .map_err(|_| "cgroup controllers unavailable")?;
        if ["cpu", "memory", "pids"]
            .iter()
            .any(|required| !controls.split_whitespace().any(|c| c == *required))
        {
            return Err("required cgroup controllers unavailable");
        }
        effective_capacity(physical, cpus as u64, &limits)
    })();
    match observed {
        Ok((memory, effective_cpus)) => {
            if memory < 16 * 1024 * 1024 * 1024 {
                missing.push("16 GiB effective RAM is required by the full-release qualification target; ancestor cgroup limits are included.".into());
            }
            if cpus >= 4 && effective_cpus < 4 {
                missing.push("Four effective CPU cores are required; ancestor cgroup quotas reduce available capacity.".into());
            }
        }
        Err(reason) => missing.push(format!(
            "Effective cgroup v2 capacity cannot be verified: {reason}."
        )),
    }
    missing
}
fn cgroup_location(
    membership: &str,
    mounts: &str,
) -> Result<(std::path::PathBuf, std::path::PathBuf), &'static str> {
    use std::path::{Component, Path};
    let group = membership
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .ok_or("unified cgroup membership missing")?;
    let valid = |s: &str| {
        s.starts_with('/')
            && !s.contains('\\')
            && Path::new(s)
                .components()
                .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
    };
    if !valid(group) {
        return Err("unsupported cgroup membership path");
    }
    let mut matches = vec![];
    for line in mounts.lines() {
        let Some((before, _)) = line.split_once(" - cgroup2 ") else {
            continue;
        };
        let fields = before.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 6 || !valid(fields[3]) || !valid(fields[4]) {
            continue;
        }
        if let Ok(relative) = Path::new(group).strip_prefix(fields[3]) {
            let mount = Path::new(fields[4]).to_path_buf();
            matches.push((mount.clone(), mount.join(relative)));
        }
    }
    if matches.len() != 1 {
        return Err("unified cgroup mount is missing or ambiguous");
    }
    Ok(matches.remove(0))
}
fn effective_capacity(
    physical: u64,
    cpus: u64,
    limits: &[(String, String)],
) -> Result<(u64, u64), &'static str> {
    if physical == 0 || cpus == 0 || limits.is_empty() {
        return Err("capacity inventory missing");
    }
    let mut memory = physical;
    let mut cpu = cpus;
    for (mem, quota) in limits {
        let mem = mem.trim();
        if mem != "max" {
            memory = memory.min(
                mem.parse::<u64>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or("invalid memory limit")?,
            );
        }
        let fields = quota.split_whitespace().collect::<Vec<_>>();
        if fields.len() != 2 {
            return Err("invalid CPU quota");
        }
        let period = fields[1]
            .parse::<u64>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or("invalid CPU period")?;
        if fields[0] != "max" {
            let quota = fields[0]
                .parse::<u64>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or("invalid CPU quota")?;
            cpu = cpu.min(quota / period);
        }
    }
    Ok((memory, cpu))
}
#[cfg(test)]
mod capacity_tests {
    use super::*;
    #[test]
    fn effective_capacity_includes_all_ancestor_limits_and_fractional_cpu() {
        let gib = 1024 * 1024 * 1024;
        assert_eq!(
            effective_capacity(
                64 * gib,
                16,
                &[
                    ("max".into(), "max 100000".into()),
                    ((8 * gib).to_string(), "250000 100000".into())
                ]
            )
            .unwrap(),
            (8 * gib, 2)
        );
        assert_eq!(
            effective_capacity(16 * gib, 4, &[("max".into(), "max 100000".into())]).unwrap(),
            (16 * gib, 4)
        );
        assert_eq!(
            effective_capacity(16 * gib, 4, &[("max".into(), "50000 100000".into())]).unwrap(),
            (16 * gib, 0)
        );
    }
    #[test]
    fn malformed_capacity_cannot_pass_as_unlimited() {
        for (memory, cpu) in [
            ("", "max 100000"),
            ("-1", "max 100000"),
            ("0", "max 100000"),
            ("max", "max 0"),
            ("max", "max"),
            ("max", "100 100 extra"),
            ("max", "0 100"),
        ] {
            assert!(effective_capacity(32 << 30, 8, &[(memory.into(), cpu.into())]).is_err());
        }
        assert!(effective_capacity(32 << 30, 8, &[]).is_err());
    }
    #[test]
    fn cgroup_mount_mapping_rejects_ambiguous_escaping_and_missing_membership() {
        let mount = "1 0 0:1 /delegated /sys/fs/cgroup rw - cgroup2 cgroup rw";
        assert_eq!(
            cgroup_location("0::/delegated/task", mount).unwrap().1,
            std::path::Path::new("/sys/fs/cgroup/task")
        );
        assert!(cgroup_location("0::/other", mount).is_err());
        assert!(cgroup_location("0::/delegated/../outside", mount).is_err());
        assert!(cgroup_location("1:cpu:/delegated", mount).is_err());
        assert!(cgroup_location("0::/delegated", &format!("{mount}\n{mount}")).is_err());
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelQualification {
    pub schema_version: WireVersion,
    pub profile: ProfilePin,
    pub fixture_revision: Digest,
    pub host_fingerprint: Digest,
    pub measured_at: crate::domain::identity::Timestamp,
    pub cases: Vec<ProbeCase>,
    pub workflow_qualified: bool,
}
pub const MODEL_CASES: [&str; 18] = [
    "marker-1",
    "marker-2",
    "marker-3",
    "metadata-1",
    "metadata-2",
    "metadata-3",
    "refactor-1",
    "refactor-2",
    "refactor-3",
    "refactor-4",
    "no-change-1",
    "no-change-2",
    "identity-drift",
    "context-negative",
    "inference-boundary",
    "inference-timeout",
    "inference-cancel",
    "inference-descendants",
];
pub fn model_fixture_revision() -> Digest {
    let mut bytes=b"CodeWash/model-qualification/0.1.0\n12-functional+identity+context+owned-boundary+timeout+cancel+descendants-v1".to_vec();
    for source in [
        include_bytes!("../bootstrap.rs").as_slice(),
        include_bytes!("../model/managed.rs").as_slice(),
        include_bytes!("../model/tokenizer.rs").as_slice(),
        include_bytes!("../model/context.rs").as_slice(),
        include_bytes!("../model/session.rs").as_slice(),
        include_bytes!("../model/ollama.rs").as_slice(),
        include_bytes!("../wash/plan.rs").as_slice(),
        include_bytes!("../wash/proposal.rs").as_slice(),
        include_bytes!("../platform/probe.rs").as_slice(),
    ] {
        bytes.extend((source.len() as u64).to_be_bytes());
        bytes.extend(source);
    }
    Digest::of_bytes(&bytes)
}
pub fn require_model_qualification(
    root: &std::path::Path,
    pin: &ProfilePin,
) -> Result<(), IdentityError> {
    let path = root.join("qualification.json");
    crate::evidence::blobs::private_file(&path)?;
    let bytes =
        std::fs::read(path).map_err(|_| invalid("model qualification evidence unavailable"))?;
    if bytes.len() > 262144 {
        return Err(invalid("model qualification evidence exceeds bound"));
    }
    let q: ModelQualification = crate::domain::identity::decode_json(&bytes)?;
    if q.host_fingerprint != crate::model::managed::host_fingerprint()?
        || q.measured_at > crate::evidence::journal::now()?
        || q.profile != *pin
        || q.fixture_revision != model_fixture_revision()
        || q.cases.len() != MODEL_CASES.len()
        || MODEL_CASES.iter().any(|id| {
            q.cases
                .iter()
                .filter(|c| c.case_id == *id && c.passed && c.attempts.get() > 0)
                .count()
                != 1
        })
    {
        return Err(invalid(
            "model profile has not passed the required measured qualification scope",
        ));
    }
    for case in &q.cases {
        let path = root.join("qualification-evidence").join(
            case.evidence_digest
                .to_string()
                .trim_start_matches("sha256:"),
        );
        crate::evidence::blobs::private_file(&path)?;
        use std::io::Read;
        let mut proof = Vec::new();
        std::fs::File::open(path)
            .map_err(|_| invalid("qualification case evidence unavailable"))?
            .take(1_048_577)
            .read_to_end(&mut proof)
            .map_err(|_| invalid("qualification evidence cannot be read"))?;
        if proof.len() > 1_048_576 || Digest::of_bytes(&proof) != case.evidence_digest {
            return Err(invalid(
                "qualification case evidence changed or exceeds bound",
            ));
        }
    }
    Ok(())
}
