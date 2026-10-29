//! Rootless Podman jobs with fixed argv, immutable mounts and measured gates.
//!
//! No image pulls, setup downloads, host project execution or alternate runner
//! fallback occur here. A missing control is UNAVAILABLE; an unconfirmed owned
//! container stop is uncertain, even when its launcher exited successfully.
#![expect(dead_code, reason = "Runner helpers also serve contract tests.")]
use super::process::{self, CommandRequest, Observation, Stop};
use crate::{
    domain::{
        artifact::ArtifactManifest,
        identity::{Digest, IdentityError, decode_json},
        policy::ProfilePin,
        profiles::{Definition, RunnerDefinition},
        records::IdentityStatus,
        validation::{EnvironmentIdentity, PrivacyResult, invalid},
    },
    ports::runner::{Invocation, Program, RunStatus, RunnerObservation, RunnerPort, RunnerRequest},
    profiles::{qualify, registry::Registry},
    workspace::capture::{self, CaptureLimits},
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub struct Locations {
    pub podman: PathBuf,
    pub launcher_digest: Digest,
    pub runtime_home: PathBuf,
    pub runtime_dir: PathBuf,
    pub dependency_snapshot: PathBuf,
    pub config_snapshot: PathBuf,
    pub seccomp: PathBuf,
    pub dependency_manifest: ArtifactManifest,
    pub config_manifest: ArtifactManifest,
}
pub struct PodmanRunner<'a> {
    registry: &'a Registry,
    pin: ProfilePin,
    locations: Locations,
    qualified: Option<(Digest, qualify::ProbeObservation)>,
}
impl<'a> PodmanRunner<'a> {
    pub fn new(
        registry: &'a Registry,
        pin: ProfilePin,
        locations: Locations,
    ) -> Result<Self, IdentityError> {
        if !matches!(registry.resolve(&pin)?.definition, Definition::Runner(_)) {
            return Err(invalid("runner profile is required"));
        }
        Ok(Self {
            registry,
            pin,
            locations,
            qualified: None,
        })
    }
    fn definition(&self) -> &RunnerDefinition {
        match &self
            .registry
            .resolve(&self.pin)
            .expect("immutable resolved runner")
            .definition
        {
            Definition::Runner(d) => d,
            _ => unreachable!(),
        }
    }
    pub fn environment(&self, privacy: PrivacyResult) -> EnvironmentIdentity {
        let d = self.definition();
        EnvironmentIdentity {
            platform_profile: d.platform.clone(),
            toolchain: d.runtime.components.clone(),
            sandbox_profile: Some(d.backend.clone()),
            execution_profile_ref: self
                .registry
                .resolve(&self.pin)
                .unwrap()
                .reference(self.pin.digest),
            privacy_result: privacy,
        }
    }
    fn launch(
        &self,
        args: Vec<String>,
        timeout: Duration,
        cap: usize,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Observation {
        let environment = BTreeMap::from([
            ("PATH".into(), "/usr/bin:/bin".into()),
            (
                "HOME".into(),
                self.locations.runtime_home.to_string_lossy().into_owned(),
            ),
            (
                "XDG_RUNTIME_DIR".into(),
                self.locations.runtime_dir.to_string_lossy().into_owned(),
            ),
            ("LANG".into(), "C.UTF-8".into()),
            ("LC_ALL".into(), "C.UTF-8".into()),
        ]);
        let mut fixed = vec!["--remote=false".into()];
        fixed.extend(args);
        process::observe(
            CommandRequest {
                executable: &self.locations.podman,
                digest: self.locations.launcher_digest,
                args: &fixed,
                directory: &self.locations.runtime_home,
                environment: &environment,
                timeout,
                output_limit: cap,
            },
            cancelled,
        )
    }
    fn check_directory(path: &Path) -> Result<PathBuf, IdentityError> {
        let m = fs::symlink_metadata(path).map_err(|_| IdentityError::MissingBlob)?;
        if !m.is_dir() || m.file_type().is_symlink() {
            return Err(invalid("runner locator must be a real directory"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if m.permissions().mode() & 0o077 != 0 {
                return Err(invalid(
                    "private runner locator is accessible to other users",
                ));
            }
        }
        path.canonicalize().map_err(|_| IdentityError::MissingBlob)
    }
    fn snapshot(
        path: &Path,
        manifest: &ArtifactManifest,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<crate::workspace::capture::CapturedSource, IdentityError> {
        let captured = capture::capture(
            path,
            &crate::domain::records::PathSelector {
                include: vec![],
                exclude: vec![],
            },
            &CaptureLimits {
                max_files: 100000,
                max_bytes: 4294967296,
                max_entries: 200000,
                max_depth: 128,
            },
            || {
                if cancelled() {
                    Err(invalid("runner snapshot verification interrupted"))
                } else {
                    Ok(())
                }
            },
        )?;
        if captured.inventory().excluded_items().next().is_some()
            || captured.inventory().unsupported_items().next().is_some()
            || captured.manifest() != manifest
        {
            return Err(invalid("runner mount changed from its verified snapshot"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for native in std::iter::once(path.to_path_buf()).chain(
                manifest
                    .entries()
                    .iter()
                    .map(|e| path.join(e.path().as_str())),
            ) {
                if fs::symlink_metadata(native)
                    .map_err(|_| IdentityError::MissingBlob)?
                    .permissions()
                    .mode()
                    & 0o222
                    != 0
                {
                    return Err(invalid("runner snapshot must be sealed against writes"));
                }
            }
        }
        Ok(captured)
    }
    fn prerequisites(
        &self,
        r: &RunnerRequest<'_>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(Digest, Digest), IdentityError> {
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        return Err(invalid("runner requires Linux x86_64"));
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            if r.profile_digest != self.pin.digest
                || r.profile != self.registry.resolve(&self.pin)?
                || r.limits.intersection(&self.definition().limits)? != r.limits
            {
                return Err(invalid("runner profile identity changed"));
            }
            self.registry.attachments(&self.pin)?;
            let check = self.registry.resolve(r.check_profile)?;
            let Definition::Check(check) = &check.definition else {
                return Err(invalid("runner request requires a CHECK profile"));
            };
            if check
                .runner_profile
                .as_ref()
                .is_some_and(|p| p != &self.pin)
            {
                return Err(invalid("check and runner profile mismatch"));
            }
            let expected = match &check.settings {
                crate::domain::profiles::Settings::Rust { check, .. } => {
                    crate::validation::rust::invocation(*check)
                }
                crate::domain::profiles::Settings::Dependency { check, .. } => {
                    crate::validation::dependency::invocation(*check)
                }
                crate::domain::profiles::Settings::Core {
                    check:
                        crate::domain::profiles::CoreCheck::Capability
                        | crate::domain::profiles::CoreCheck::Privacy,
                    ..
                } => Invocation {
                    program: Program::Probe,
                    args: vec![],
                },
                _ => return Err(invalid("this check cannot dispatch a project command")),
            };
            if expected != r.invocation {
                return Err(invalid("invocation differs from fixed adapter code"));
            }
            self.registry.attachments(r.check_profile)?;
            process::pinned_file(&self.locations.podman, self.locations.launcher_digest)?;
            for dir in [&self.locations.runtime_home, &self.locations.runtime_dir] {
                Self::check_directory(dir)?;
            }
            let source = r
                .source
                .canonicalize()
                .map_err(|_| IdentityError::MissingBlob)?;
            for private in [
                &self.locations.runtime_home,
                &self.locations.runtime_dir,
                &self.locations.dependency_snapshot,
                &self.locations.config_snapshot,
            ] {
                let path = private
                    .canonicalize()
                    .map_err(|_| IdentityError::MissingBlob)?;
                if path.starts_with(&source) || source.starts_with(path) {
                    return Err(invalid("runner mounts and private state must be disjoint"));
                }
            }
            let captured = Self::snapshot(&source, r.artifact, cancelled)?;
            Self::snapshot(
                &self.locations.dependency_snapshot,
                &self.locations.dependency_manifest,
                cancelled,
            )?;
            Self::snapshot(
                &self.locations.config_snapshot,
                &self.locations.config_manifest,
                cancelled,
            )?;
            match &check.settings {
                crate::domain::profiles::Settings::Rust { rustfmt_config, .. } => {
                    crate::validation::core::configuration(
                        &captured,
                        self.registry.configuration(rustfmt_config)?,
                    )?;
                }
                crate::domain::profiles::Settings::Dependency {
                    config,
                    advisory_snapshot,
                    ..
                } => {
                    let expected = self.registry.configuration(config)?;
                    let bytes = fs::read(self.locations.config_snapshot.join("deny.toml"))
                        .map_err(|_| IdentityError::MissingBlob)?;
                    if bytes != expected {
                        return Err(invalid(
                            "mounted dependency policy differs from its check pin",
                        ));
                    }
                    let value: toml::Value = toml::from_str(
                        std::str::from_utf8(&bytes)
                            .map_err(|_| invalid("dependency policy must be UTF-8"))?,
                    )
                    .map_err(|_| invalid("invalid dependency policy"))?;
                    if value
                        .get("advisories")
                        .and_then(|a| a.get("db-path"))
                        .and_then(toml::Value::as_str)
                        != Some("/cw/scratch/advisory-dbs")
                    {
                        return Err(invalid(
                            "dependency policy must select the pinned offline advisory mount",
                        ));
                    }
                    let advisory = ArtifactManifest::from_json(
                        self.registry.configuration(advisory_snapshot)?,
                    )?;
                    Self::snapshot(
                        &self.locations.dependency_snapshot.join("advisory-dbs"),
                        &advisory,
                        cancelled,
                    )?;
                }
                _ => {}
            }
            if !fs::read(self.locations.config_snapshot.join("resolv.conf"))
                .map_err(|_| IdentityError::MissingBlob)?
                .is_empty()
            {
                return Err(invalid("runner resolver must be an empty sealed file"));
            }
            let definition = self.definition();
            if crate::domain::artifact::ArtifactManifest::from_json(
                self.registry
                    .configuration(&definition.dependency_snapshot)?,
            )? != self.locations.dependency_manifest
                || Digest::of_bytes(
                    &fs::read(&self.locations.seccomp).map_err(|_| IdentityError::MissingBlob)?,
                ) != definition.seccomp.digest
            {
                return Err(invalid("runner dependency/seccomp locator pin mismatch"));
            }
            let fixture = qualify::fixture_revision(self.registry, definition)?;
            let host_bytes = [
                fs::read("/proc/sys/kernel/random/boot_id")
                    .map_err(|_| IdentityError::MissingBlob)?,
                fs::read("/proc/sys/kernel/osrelease").map_err(|_| IdentityError::MissingBlob)?,
                self.locations.launcher_digest.to_string().into_bytes(),
            ]
            .concat();
            let info = self.launch(
                vec!["info".into(), "--format=json".into()],
                Duration::from_secs(5),
                1048576,
                cancelled,
            );
            if info.stop != Stop::Completed || info.code != Some(0) || !info.child_stopped {
                return Err(invalid("Podman capability information is unavailable"));
            }
            let data: Value = decode_json(&info.stdout)?;
            if data["host"]["security"]["rootless"] != true || data["host"]["cgroupVersion"] != "v2"
            {
                return Err(invalid(
                    "required rootless/cgroup-v2 runtime is unavailable",
                ));
            }
            if definition.runtime.components.iter().any(|c| {
                c.identity_status() != IdentityStatus::Observed
                    || c.binary_digest().is_none()
                    || c.version().is_none()
            }) || [
                "podman",
                "cargo",
                "rustc",
                "rustfmt",
                "rustdoc",
                "cargo-deny",
                "cp",
                "env",
                "sleep",
                "codewash-probe",
            ]
            .iter()
            .any(|name| {
                !definition
                    .runtime
                    .components
                    .iter()
                    .any(|c| c.name() == *name)
            }) || !matches!(
                check.settings,
                crate::domain::profiles::Settings::Core { .. }
            ) && !definition.runtime.components.contains(&check.tool)
                || !definition.runtime.components.iter().any(|c| {
                    c.name() == "podman"
                        && c.binary_digest() == Some(self.locations.launcher_digest)
                })
            {
                return Err(invalid(
                    "runtime components were not observed or launcher pin differs",
                ));
            }
            for observed in
                crate::profiles::provision::host_components(&data, &self.locations.podman)?
            {
                if !definition.runtime.components.contains(&observed) {
                    return Err(invalid(
                        "observed host runtime identity differs from its pin",
                    ));
                }
            }
            let stable = crate::domain::identity::canonical_json(&serde_json::to_vec(
                &serde_json::json!({
                    "host_boot":Digest::of_bytes(&host_bytes),"arch":data["host"]["arch"],"os":data["host"]["os"],
                    "kernel":data["host"]["kernel"],"cpus":data["host"]["cpus"],"memory_total":data["host"]["memTotal"],
                    "cgroup_version":data["host"]["cgroupVersion"],"cgroup_manager":data["host"]["cgroupManager"],
                    "oci_runtime":data["host"]["ociRuntime"],"podman":data["version"],
                    "observed_runtime":crate::profiles::provision::host_components(&data,&self.locations.podman)?
                }),
            )?)?;
            Ok((Digest::of_bytes(&stable), fixture))
        }
    }
    fn create_args(&self, r: &RunnerRequest<'_>, name: &str) -> Result<Vec<String>, IdentityError> {
        let limits = self.definition().limits.intersection(&r.limits)?;
        let mut args = vec![
            "create".into(),
            format!("--name={name}"),
            format!("--label=codewash.operation={}", r.operation_id),
            "--pull=never".into(),
            "--network=none".into(),
            "--read-only".into(),
            "--read-only-tmpfs=false".into(),
            "--cap-drop=ALL".into(),
            "--security-opt=no-new-privileges".into(),
            format!(
                "--security-opt=seccomp={}",
                self.locations.seccomp.display()
            ),
            "--userns=keep-id:uid=1000,gid=1000".into(),
            "--user=1000:1000".into(),
            "--pid=private".into(),
            "--ipc=private".into(),
            "--uts=private".into(),
            "--cgroupns=private".into(),
            "--no-hosts".into(),
            "--no-healthcheck".into(),
            "--image-volume=ignore".into(),
            "--workdir=/cw/source".into(),
            format!("--memory={}", limits.memory_bytes),
            format!("--memory-swap={}", limits.memory_bytes),
            format!("--pids-limit={}", limits.max_processes),
            format!("--cpu-period={}", limits.cpu_period_us),
            format!("--cpu-quota={}", limits.cpu_quota_us),
            format!(
                "--mount=type=tmpfs,destination=/cw/scratch,rw,exec,nosuid,nodev,tmpfs-size={},tmpfs-mode=0700,U=true",
                limits.scratch_bytes
            ),
            "--entrypoint=/opt/cw/bin/sleep".into(),
            "--restart=no".into(),
            format!("--timeout={}", r.timeout.as_secs().saturating_add(1)),
        ];
        for (path, target) in [
            (&r.source.to_path_buf(), "/cw/source"),
            (&self.locations.dependency_snapshot, "/cw/deps"),
            (&self.locations.config_snapshot, "/cw/config"),
            (
                &self.locations.config_snapshot.join("resolv.conf"),
                "/etc/resolv.conf",
            ),
        ] {
            let native = path.to_str().ok_or(invalid("mount locator is not UTF-8"))?;
            if native.contains([':', ',', '\n', '\r']) {
                return Err(invalid("mount locator cannot be encoded without ambiguity"));
            }
            args.push(format!("--volume={native}:{target}:ro,nosuid,nodev"));
        }
        // No host environment is inherited by the payload. Fixed in-container
        // env is also applied at exec time using the pinned env binary.
        args.push(self.definition().runtime.image_digest.to_string());
        args.push("86400".into());
        Ok(args)
    }
    fn inspect(&self, id: &str) -> Result<Value, IdentityError> {
        let o = self.launch(
            vec!["inspect".into(), "--format=json".into(), id.into()],
            Duration::from_secs(3),
            1048576,
            &mut || false,
        );
        if o.stop != Stop::Completed || o.code != Some(0) || !o.child_stopped {
            return Err(invalid("owned container state cannot be inspected"));
        }
        let v: Value = decode_json(&o.stdout)?;
        let items = v
            .as_array()
            .ok_or(invalid("invalid container inspection"))?;
        if items.len() != 1 || items[0]["Id"].as_str() != Some(id) {
            return Err(invalid("container inspection identity differs"));
        }
        Ok(items[0].clone())
    }
    fn cgroup_path(state: &Value, id: &str) -> Option<String> {
        let pid = state["State"]["Pid"].as_u64().filter(|n| *n > 0)?;
        let text = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
        Self::owned_cgroup(&text, id)
    }
    fn owned_cgroup(text: &str, id: &str) -> Option<String> {
        let path = text.lines().find_map(|l| l.strip_prefix("0::"))?;
        if !path.starts_with('/')
            || path.split('/').any(|p| p == "..")
            || !path
                .split('/')
                .any(|p| p == format!("libpod-{id}.scope") || p == format!("libpod-{id}"))
        {
            return None;
        }
        Some(path.into())
    }
    fn stop_job(&self, id: &str, cgroup: &str, grace: u64) -> bool {
        let grace = grace.min(5000);
        let _ = self.launch(
            vec![
                "stop".into(),
                format!("--time={}", grace.div_ceil(1000)),
                id.into(),
            ],
            Duration::from_millis(grace.saturating_add(3000)),
            1048576,
            &mut || false,
        );
        let _ = self.launch(
            vec!["kill".into(), "--signal=KILL".into(), id.into()],
            Duration::from_secs(3),
            1048576,
            &mut || false,
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok(v) = self.inspect(id)
                && v["State"]["Running"] == false
                && v["State"]["Paused"] == false
                && v["State"]["Pid"] == 0
            {
                let safe = !cgroup.is_empty()
                    && !cgroup.split('/').any(|c| c == "..")
                    && cgroup.starts_with('/');
                let never_started = cgroup.is_empty()
                    && matches!(
                        v["State"]["Status"].as_str(),
                        Some("created" | "configured")
                    );
                if safe || never_started {
                    let path = Path::new("/sys/fs/cgroup").join(cgroup.trim_start_matches('/'));
                    let empty = never_started
                        || match fs::read_to_string(path.join("cgroup.events")) {
                            Ok(events) => events.lines().any(|l| l == "populated 0"),
                            Err(e) => e.kind() == std::io::ErrorKind::NotFound,
                        };
                    if empty {
                        let removed = self.launch(
                            vec!["rm".into(), id.into()],
                            Duration::from_secs(3),
                            1048576,
                            &mut || false,
                        );
                        return removed.stop == Stop::Completed
                            && removed.code == Some(0)
                            && removed.child_stopped;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }
    fn one_job(
        &self,
        r: &RunnerRequest<'_>,
        invocation: &Invocation,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> RunnerObservation {
        let started = Instant::now();
        let name = format!("codewash-{}", r.operation_id);
        let mut answer = RunnerObservation {
            status: RunStatus::Unavailable,
            exit_code: None,
            stdout: vec![],
            stderr: vec![],
            duration_ms: 0,
            whole_job_stopped: true,
            qualification: None,
            environment: self.environment(PrivacyResult::NotEvaluated),
        };
        let exists = self.launch(
            vec!["container".into(), "exists".into(), name.clone()],
            Duration::from_secs(3),
            1024,
            cancelled,
        );
        if exists.stop != Stop::Completed || exists.code != Some(1) {
            return answer;
        }
        let Ok(args) = self.create_args(r, &name) else {
            return answer;
        };
        let created = self.launch(args, r.timeout, r.output_limit, cancelled);
        let id = std::str::from_utf8(&created.stdout)
            .unwrap_or("")
            .trim()
            .to_owned();
        if created.stop != Stop::Completed
            || created.code != Some(0)
            || id.len() != 64
            || !id
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            #[cfg(test)]
            eprintln!(
                "runner create failed: {:?} {:?}: {}",
                created.stop,
                created.code,
                String::from_utf8_lossy(&created.stderr)
            );
            // Resolve only the fresh operation name and its exact ownership label
            // after a lost create acknowledgement. Never stop unrelated jobs.
            answer.status = RunStatus::Uncertain;
            answer.whole_job_stopped = false;
            let inspected = self.launch(
                vec!["inspect".into(), "--format=json".into(), name.clone()],
                Duration::from_secs(3),
                1048576,
                &mut || false,
            );
            if inspected.stop == Stop::Completed
                && inspected.code == Some(0)
                && let Ok(v) = decode_json::<Value>(&inspected.stdout)
                && let Some(items) = v.as_array()
                && items.len() == 1
                && items[0]["Name"]
                    .as_str()
                    .is_some_and(|n| n.trim_start_matches('/') == name)
                && items[0]["Config"]["Labels"]["codewash.operation"].as_str()
                    == Some(r.operation_id.to_string().as_str())
                && let Some(id) = items[0]["Id"].as_str()
                && id.len() == 64
                && id
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                let cgroup = Self::cgroup_path(&items[0], id).unwrap_or_default();
                answer.whole_job_stopped = self.stop_job(id, &cgroup, r.limits.stop_grace_ms.get());
                if answer.whole_job_stopped {
                    answer.status = RunStatus::Error;
                }
            }
            return answer;
        }
        let start = self.launch(
            vec!["start".into(), id.clone()],
            r.timeout.saturating_sub(started.elapsed()),
            r.output_limit,
            cancelled,
        );
        let state = self.inspect(&id);
        let cgroup = state
            .as_ref()
            .ok()
            .and_then(|v| Self::cgroup_path(v, &id))
            .unwrap_or_default();
        let mut result = None;
        let bound = state.as_ref().is_ok_and(|v| {
            let image = v["Image"].as_str().unwrap_or("");
            let image = format!("sha256:{}", image.trim_start_matches("sha256:"));
            image == self.definition().runtime.image_digest.to_string()
                && v["HostConfig"]["Privileged"] == false
                && v["HostConfig"]["ReadonlyRootfs"] == true
                && v["HostConfig"]["NetworkMode"] == "none"
                && v["Config"]["User"] == "1000:1000"
                && v["Mounts"].as_array().is_some_and(|mounts| {
                    mounts.iter().all(|m| match m["Destination"].as_str() {
                        Some("/cw/source" | "/cw/deps" | "/cw/config" | "/etc/resolv.conf") => {
                            m["RW"] == false
                        }
                        Some("/cw/scratch") => true,
                        _ => false,
                    })
                })
        });
        if start.stop == Stop::Completed && start.code == Some(0) && !cgroup.is_empty() && bound {
            let seed = self.launch(
                vec![
                    "exec".into(),
                    id.clone(),
                    "/opt/cw/bin/codewash-probe".into(),
                    "--prepare-cache".into(),
                ],
                r.timeout.saturating_sub(started.elapsed()),
                r.output_limit,
                cancelled,
            );
            if seed.stop == Stop::Completed && seed.code == Some(0) {
                let program = match invocation.program {
                    Program::Cargo => "/opt/cw/bin/cargo",
                    Program::CargoDeny => "/opt/cw/bin/cargo-deny",
                    Program::Probe => "/opt/cw/bin/codewash-probe",
                };
                let mut args = vec![
                    "exec".into(),
                    "--user=1000:1000".into(),
                    id.clone(),
                    "/opt/cw/bin/env".into(),
                    "-i".into(),
                    "PATH=/opt/cw/bin:/usr/bin:/bin".into(),
                    "HOME=/cw/scratch".into(),
                    "TMPDIR=/cw/scratch".into(),
                    "CARGO_HOME=/cw/scratch/cargo".into(),
                    "CARGO_TARGET_DIR=/cw/scratch/target".into(),
                    "RUSTC=/opt/cw/bin/rustc".into(),
                    "RUSTDOC=/opt/cw/bin/rustdoc".into(),
                    "RUSTFMT=/opt/cw/bin/rustfmt".into(),
                    "LANG=C.UTF-8".into(),
                    "LC_ALL=C.UTF-8".into(),
                    program.into(),
                ];
                args.extend(invocation.args.clone());
                result = Some(self.launch(
                    args,
                    r.timeout.saturating_sub(started.elapsed()),
                    r.output_limit,
                    cancelled,
                ));
            } else {
                result = Some(seed);
            }
        }
        #[cfg(test)]
        if result.is_none() {
            eprintln!(
                "runner start/binding failed: start={:?} code={:?} stderr={} cgroup_owned={} bound={bound}",
                start.stop,
                start.code,
                String::from_utf8_lossy(&start.stderr),
                !cgroup.is_empty()
            );
        }
        let stopped = self.stop_job(&id, &cgroup, r.limits.stop_grace_ms.get());
        if let Some(observed) = result {
            answer.status = match observed.stop {
                Stop::Completed => RunStatus::Completed,
                Stop::Unavailable => RunStatus::Unavailable,
                Stop::Timeout => RunStatus::Timeout,
                Stop::OutputLimit => RunStatus::OutputLimit,
                Stop::Cancelled => RunStatus::Cancelled,
                Stop::Error => RunStatus::Error,
                Stop::Uncertain => RunStatus::Uncertain,
            };
            answer.exit_code = observed.code;
            answer.stdout = observed.stdout;
            answer.stderr = observed.stderr;
        }
        answer.whole_job_stopped = stopped;
        if !stopped {
            answer.status = RunStatus::Uncertain;
        }
        answer.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        answer
    }
}
impl RunnerPort for PodmanRunner<'_> {
    fn execute(
        &mut self,
        mut r: RunnerRequest<'_>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> RunnerObservation {
        let started = Instant::now();
        let timeout = r.timeout;
        let unavailable = || RunnerObservation {
            status: RunStatus::Unavailable,
            exit_code: None,
            stdout: vec![],
            stderr: vec![],
            duration_ms: 0,
            whole_job_stopped: true,
            qualification: None,
            environment: self.environment(PrivacyResult::NotEvaluated),
        };
        let mut guarded = || cancelled() || started.elapsed() >= timeout;
        let (host, fixture) = match self.prerequisites(&r, &mut guarded) {
            Ok(v) => v,
            Err(error) => {
                #[cfg(test)]
                eprintln!("runner prerequisites failed: {error:?}");
                let _ = error;
                return unavailable();
            }
        };
        let key=Digest::of_bytes(&crate::domain::identity::canonical_json(&serde_json::to_vec(&serde_json::json!({
            "profile":self.pin.digest,"host":host,"fixture":fixture,"artifact":r.artifact.digest().expect("verified artifact"),"limits":r.limits,
            "timeout_ms":timeout.as_millis().to_string(),"output_limit":r.output_limit.to_string()
        })).unwrap()).unwrap());
        let cached = self
            .qualified
            .as_ref()
            .filter(|(k, _)| *k == key)
            .map(|(_, v)| v.clone());
        let probe = Invocation {
            program: Program::Probe,
            args: vec![
                "--protocol=codewash-runner-probe/0.1.0".into(),
                format!("--profile={}", self.pin.digest),
                format!("--host={host}"),
                format!("--fixture={fixture}"),
                format!(
                    "--mode={}",
                    if cached.is_some() { "inspect" } else { "full" }
                ),
            ],
        };
        r.timeout = timeout.saturating_sub(started.elapsed());
        let observed = self.one_job(&r, &probe, &mut guarded);
        if observed.status != RunStatus::Completed
            || observed.exit_code != Some(0)
            || !observed.whole_job_stopped
        {
            #[cfg(test)]
            eprintln!(
                "runner guest failed {:?} {:?}: {}",
                observed.status,
                observed.exit_code,
                String::from_utf8_lossy(&observed.stderr)
            );
            return observed;
        }
        let guest = match decode_json::<crate::platform::probe::Guest>(&observed.stdout) {
            Ok(v) => v,
            Err(_) => return unavailable(),
        };
        let mut host_cases = vec![];
        let measured = |name: &str, passed: bool, o: &RunnerObservation| {
            qualify::ProbeCase{case_id:name.into(),passed,attempts:crate::domain::identity::UInt::new(1),
            evidence_digest:Digest::of_bytes(&serde_json::to_vec(&serde_json::json!({"status":format!("{:?}",o.status),"exit_code":o.exit_code,"whole_job_stopped":o.whole_job_stopped,
                "duration_ms":o.duration_ms.to_string(),"stdout_digest":Digest::of_bytes(&o.stdout),"stderr_digest":Digest::of_bytes(&o.stderr)})).unwrap())}
        };
        if cached.is_none() {
            r.timeout = timeout.saturating_sub(started.elapsed());
            let output = self.one_job(
                &r,
                &Invocation {
                    program: Program::Probe,
                    args: vec!["--fixture=output".into()],
                },
                &mut guarded,
            );
            if !output.whole_job_stopped {
                return output;
            }
            host_cases.push(measured(
                "output",
                output.status == RunStatus::OutputLimit
                    && output.stdout.len() + output.stderr.len() <= r.output_limit,
                &output,
            ));
            r.timeout = timeout
                .saturating_sub(started.elapsed())
                .min(Duration::from_secs(8));
            let timed = self.one_job(
                &r,
                &Invocation {
                    program: Program::Probe,
                    args: vec!["--fixture=descendants".into()],
                },
                &mut guarded,
            );
            if !timed.whole_job_stopped {
                return timed;
            }
            let child = decode_json::<Value>(&timed.stdout)
                .ok()
                .is_some_and(|v| v == serde_json::json!({"child_started":true}));
            host_cases.push(measured(
                "timeout",
                timed.status == RunStatus::Timeout,
                &timed,
            ));
            host_cases.push(measured(
                "descendants",
                timed.status == RunStatus::Timeout && child,
                &timed,
            ));
        }
        let info = self.launch(
            vec!["info".into(), "--format=json".into()],
            timeout.saturating_sub(started.elapsed()),
            1_048_576,
            &mut guarded,
        );
        if info.stop != Stop::Completed || info.code != Some(0) || !info.child_stopped {
            #[cfg(test)]
            eprintln!(
                "runner post-probe observation failed: {:?} {:?}, elapsed={}ms",
                info.stop,
                info.code,
                started.elapsed().as_millis()
            );
            return unavailable();
        }
        let Ok(info) = decode_json::<Value>(&info.stdout) else {
            return unavailable();
        };
        let Ok(host_components) =
            crate::profiles::provision::host_components(&info, &self.locations.podman)
        else {
            return unavailable();
        };
        #[cfg(test)]
        let measured_boundary = serde_json::to_string(&serde_json::json!({
            "guest": &guest, "host_cases": &host_cases, "host_components": &host_components,
        }))
        .expect("bounded structured measurements");
        let qualification = match qualify::combine(
            qualify::BoundaryBinding {
                pin: &self.pin,
                definition: self.definition(),
                limits: &r.limits,
                host,
                fixture,
            },
            guest,
            host_components,
            host_cases,
            cached.as_ref(),
        ) {
            Ok(v) => v,
            Err(error) => {
                #[cfg(test)]
                eprintln!(
                    "runner boundary observations did not pass: {error:?}; {measured_boundary}"
                );
                let _ = error;
                return unavailable();
            }
        };
        let proof = serde_json::to_vec(&qualification).expect("validated finite qualification");
        self.qualified = Some((key, qualification));

        if r.invocation.program == Program::Probe {
            return RunnerObservation {
                environment: self.environment(PrivacyResult::Pass),
                qualification: Some(proof.clone()),
                ..observed
            };
        }
        r.timeout = timeout.saturating_sub(started.elapsed());
        let mut answer = self.one_job(&r, &r.invocation, &mut guarded);
        answer.qualification = Some(proof);
        if answer.whole_job_stopped {
            answer.environment = self.environment(PrivacyResult::Pass);
        }
        answer
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::validation::plan::{PrivateSnapshot, tests::Fixture};
    fn locations(f: &Fixture) -> Locations {
        Locations {
            podman: f.disk.state.join("not-provisioned-podman"),
            launcher_digest: Digest::of_bytes(b"absent"),
            runtime_home: f.disk.state.join("runtime-home"),
            runtime_dir: f.disk.state.join("runtime-dir"),
            dependency_snapshot: f.disk.state.join("dependencies"),
            config_snapshot: f.disk.state.join("config"),
            seccomp: f.disk.state.join("seccomp.json"),
            dependency_manifest: ArtifactManifest::new(vec![]).unwrap(),
            config_manifest: ArtifactManifest::new(vec![]).unwrap(),
        }
    }
    #[test]
    fn fixed_container_boundary_has_no_pulls_network_privilege_or_unbounded_scratch() {
        let f = Fixture::new();
        let r = f.runner_request("rust-test");
        let pin = f
            .policy
            .record()
            .payload()
            .configuration()
            .execution
            .profile
            .clone();
        let runner = PodmanRunner::new(&f.registry, pin, locations(&f)).unwrap();
        let args = runner.create_args(&r, "fixture-operation").unwrap();
        for required in [
            "--pull=never",
            "--network=none",
            "--read-only",
            "--read-only-tmpfs=false",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--user=1000:1000",
            "--pid=private",
            "--restart=no",
            "--timeout=4",
        ] {
            assert!(args.iter().any(|a| a == required), "{required}");
        }
        assert_eq!(
            args.iter().filter(|a| a.starts_with("--volume=")).count(),
            4
        );
        assert!(
            args.iter()
                .filter(|a| a.starts_with("--volume="))
                .all(|a| a.ends_with(":ro,nosuid,nodev"))
        );
        assert!(args.iter().any(|a| a.starts_with(
            "--mount=type=tmpfs,destination=/cw/scratch,rw,exec,nosuid,nodev,tmpfs-size="
        )));
        assert!(!args.iter().any(|a| a == "--privileged"
            || a == "--all"
            || a == "--latest"
            || a.contains("unconfined")));
    }
    #[test]
    fn missing_launcher_is_unavailable_without_a_host_execution_fallback() {
        let f = Fixture::new();
        let r = f.runner_request("rust-test");
        let pin = f
            .policy
            .record()
            .payload()
            .configuration()
            .execution
            .profile
            .clone();
        let mut runner = PodmanRunner::new(&f.registry, pin, locations(&f)).unwrap();
        let o = runner.execute(r, &mut || false);
        assert_eq!(o.status, RunStatus::Unavailable);
        assert_eq!(o.exit_code, None);
        assert!(o.whole_job_stopped);
        assert!(o.qualification.is_none());
        assert_eq!(o.environment.privacy_result, PrivacyResult::NotEvaluated);
    }
    #[test]
    fn mount_verification_rejects_writable_and_changed_snapshots() {
        let f = Fixture::new();
        assert!(
            PodmanRunner::snapshot(&f.disk.source, f.source.manifest(), &mut || false).is_err()
        );
        let sealed = PrivateSnapshot::materialize(
            &f.disk.state,
            &f.disk.source,
            &f.source,
            crate::domain::identity::OperationId::from_random_bytes([76; 16]),
        )
        .unwrap();
        PodmanRunner::snapshot(sealed.path(), sealed.manifest(), &mut || false).unwrap();
        let mut different = sealed.manifest().entries().to_vec();
        different.pop();
        let different = ArtifactManifest::new(different).unwrap();
        assert!(PodmanRunner::snapshot(sealed.path(), &different, &mut || false).is_err());
    }
    #[test]
    fn only_the_exact_container_cgroup_can_be_used_for_termination_confirmation() {
        let id = "a".repeat(64);
        let path = format!("/user.slice/user-1000.slice/libpod-{id}.scope");
        assert_eq!(
            PodmanRunner::owned_cgroup(&format!("0::{path}\n"), &id),
            Some(path)
        );
        for text in [
            "0::/\n",
            "0::/user.slice/unrelated.scope\n",
            "0::/../libpod-other\n",
            "1:memory:/somewhere\n",
        ] {
            assert!(PodmanRunner::owned_cgroup(text, &id).is_none());
        }
    }
}
