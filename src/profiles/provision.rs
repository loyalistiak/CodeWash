//! Explicit import of sealed, locally provisioned runner assets.
//!
//! Setup may produce pins, but only measured runner observations qualify them.
//! This module performs no downloads and accepts no project-supplied commands.
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "Provisioning is consumed by explicit setup workflows."
    )
)]
use crate::{
    domain::{
        artifact::ArtifactManifest,
        identity::{
            Digest, IdentityError, Timestamp, UInt, WireVersion, canonical_json, decode_json,
        },
        policy::{ExecutionLimits, ProfilePin},
        profiles::{
            Definition, DocumentPin, ProfileDocument, ProfileKind, RunnerDefinition, RuntimePin,
        },
        records::{ComponentIdentity, IdentityStatus, PathSelector},
        validation::invalid,
    },
    platform::{
        podman::Locations,
        probe,
        process::{self, CommandRequest, Stop},
    },
    profiles::registry::Registry,
    workspace::capture::{self, CaptureLimits},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    schema_version: WireVersion,
    image_digest: Digest,
    launcher_digest: Digest,
    components: Vec<probe::Component>,
    advisory_fetched_at: Timestamp,
    fixture_revision: Digest,
}
pub struct ImportedRunner {
    pub registry: Registry,
    pub pin: ProfilePin,
    pub locations: Locations,
    pub advisory: DocumentPin,
    pub fetched_at: Timestamp,
    pub limits: ExecutionLimits,
}
pub fn ci_limits() -> ExecutionLimits {
    ExecutionLimits {
        memory_bytes: UInt::new(1_073_741_824),
        swap_bytes: UInt::new(0),
        cpu_quota_us: UInt::new(100_000),
        cpu_period_us: UInt::new(100_000),
        max_processes: UInt::new(64),
        scratch_bytes: UInt::new(268_435_456),
        stop_grace_ms: UInt::new(200),
    }
}
fn configuration(
    registry: &mut Registry,
    name: &str,
    bytes: &[u8],
) -> Result<DocumentPin, IdentityError> {
    let pin = DocumentPin {
        name: name.into(),
        digest: Digest::of_bytes(bytes),
    };
    registry.document(&pin, bytes)?;
    Ok(pin)
}
pub fn sealed_manifest(path: &Path) -> Result<ArtifactManifest, IdentityError> {
    let source = capture::capture(
        path,
        &PathSelector {
            include: vec![],
            exclude: vec![],
        },
        &CaptureLimits {
            max_files: 100_000,
            max_bytes: 4_294_967_296,
            max_entries: 200_000,
            max_depth: 128,
        },
        || Ok(()),
    )?;
    if source.inventory().excluded_items().next().is_some()
        || source.inventory().unsupported_items().next().is_some()
    {
        return Err(invalid(
            "provisioned snapshot has excluded or unsupported content",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in std::iter::once(path.to_path_buf()).chain(
            source
                .manifest()
                .entries()
                .iter()
                .map(|e| path.join(e.path().as_str())),
        ) {
            if fs::symlink_metadata(p)
                .map_err(|_| IdentityError::MissingBlob)?
                .permissions()
                .mode()
                & 0o222
                != 0
            {
                return Err(invalid("provisioned snapshot is writable"));
            }
        }
    }
    Ok(source.manifest().clone())
}
pub fn host_components(
    info: &Value,
    launcher: &Path,
) -> Result<Vec<ComponentIdentity>, IdentityError> {
    let mut result = vec![];
    let (_, hash) = process::fingerprint(launcher)?;
    process::pinned_file(launcher, hash)?;
    let version = info["version"]["Version"]
        .as_str()
        .ok_or(invalid("Podman version is absent"))?;
    result.push(ComponentIdentity::new(
        "podman".into(),
        Some(version.into()),
        Some(hash),
        IdentityStatus::Observed,
    ));
    for (key, name) in [
        ("conmon", "conmon"),
        (
            "ociRuntime",
            info["host"]["ociRuntime"]["name"]
                .as_str()
                .ok_or(invalid("OCI runtime name is absent"))?,
        ),
    ] {
        let object = &info["host"][key];
        let path = Path::new(
            object["path"]
                .as_str()
                .ok_or(invalid("runtime binary locator is absent"))?,
        );
        let (path, hash) = process::fingerprint(path)?;
        process::pinned_file(&path, hash)?;
        let line = object["version"]
            .as_str()
            .and_then(|v| v.lines().next())
            .ok_or(invalid("runtime version is absent"))?;
        result.push(ComponentIdentity::new(
            name.into(),
            Some(line.into()),
            Some(hash),
            IdentityStatus::Observed,
        ));
    }
    result.sort_by(|a, b| a.name().cmp(b.name()));
    Ok(result)
}

/// Resolve physical locators and exact pins for the explicitly selected CI profile.
pub fn import_ci(root: &Path) -> Result<ImportedRunner, IdentityError> {
    import_profile(root, "cw-ci-rootless-v1")
}
pub fn import_profile(root: &Path, name: &str) -> Result<ImportedRunner, IdentityError> {
    let selected_limits = match name {
        "cw-ci-rootless-v1" => ci_limits(),
        "cw-deterministic-rust-v1" => ExecutionLimits {
            memory_bytes: UInt::new(4294967296),
            swap_bytes: UInt::new(0),
            cpu_quota_us: UInt::new(400000),
            cpu_period_us: UInt::new(100000),
            max_processes: UInt::new(256),
            scratch_bytes: UInt::new(4294967296),
            stop_grace_ms: UInt::new(2000),
        },
        _ => return Err(invalid("unsupported explicitly selected runner profile")),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = fs::symlink_metadata(root).map_err(|_| IdentityError::MissingBlob)?;
        if !m.is_dir() || m.file_type().is_symlink() || m.permissions().mode() & 0o077 != 0 {
            return Err(invalid("setup root must be a private directory"));
        }
    }
    let root = root
        .canonicalize()
        .map_err(|_| IdentityError::MissingBlob)?;
    let b: Bundle =
        decode_json(&fs::read(root.join("bundle.json")).map_err(|_| IdentityError::MissingBlob)?)?;
    let _schema = b.schema_version;
    let podman = PathBuf::from("/usr/bin/podman");
    process::pinned_file(&podman, b.launcher_digest)?;
    let runtime_home = root.join("runtime-home");
    let runtime_dir = PathBuf::from(
        std::env::var_os("XDG_RUNTIME_DIR")
            .ok_or(invalid("private runtime directory is absent"))?,
    );
    let environment = BTreeMap::from([
        ("PATH".into(), "/usr/bin:/bin".into()),
        ("HOME".into(), runtime_home.to_string_lossy().into_owned()),
        (
            "XDG_RUNTIME_DIR".into(),
            runtime_dir.to_string_lossy().into_owned(),
        ),
    ]);
    let args = vec![
        "--remote=false".into(),
        "info".into(),
        "--format=json".into(),
    ];
    let observed = process::observe(
        CommandRequest {
            executable: &podman,
            digest: b.launcher_digest,
            args: &args,
            directory: &runtime_home,
            environment: &environment,
            timeout: Duration::from_secs(10),
            output_limit: 1_048_576,
        },
        &mut || false,
    );
    if observed.stop != Stop::Completed || observed.code != Some(0) || !observed.child_stopped {
        return Err(invalid("setup runtime observation failed"));
    }
    let info: Value = decode_json(&observed.stdout)?;
    if info["host"]["security"]["rootless"] != true || info["host"]["cgroupVersion"] != "v2" {
        return Err(invalid("setup host is not the supported rootless boundary"));
    }
    let mut components = host_components(&info, &podman)?;
    for c in b.components {
        components.push(ComponentIdentity::new(
            c.name,
            Some(c.version),
            Some(c.binary_digest.parse()?),
            IdentityStatus::Observed,
        ));
    }
    components.sort_by(|a, b| a.name().cmp(b.name()));
    if probe::TOOLS
        .iter()
        .any(|name| !components.iter().any(|c| c.name() == *name))
    {
        return Err(invalid("guest inventory is incomplete"));
    }
    let dependency_snapshot = root.join("dependencies");
    let config_snapshot = root.join("config");
    let seccomp = config_snapshot.join("seccomp.json");
    let dependency_manifest = sealed_manifest(&dependency_snapshot)?;
    let config_manifest = sealed_manifest(&config_snapshot)?;
    let advisory_manifest = sealed_manifest(&dependency_snapshot.join("advisory-dbs"))?;
    let mut registry = Registry::default();
    let seccomp_pin = configuration(
        &mut registry,
        "runner-seccomp",
        &fs::read(&seccomp).map_err(|_| IdentityError::MissingBlob)?,
    )?;
    let dependencies = configuration(
        &mut registry,
        "runner-dependencies",
        &dependency_manifest.canonical_bytes()?,
    )?;
    let environment = configuration(
        &mut registry,
        "runner-environment",
        &canonical_json(&serde_json::to_vec(
            &json!({"schema_version":"0.1.0","qualification_fixture_revision":b.fixture_revision}),
        )?)?,
    )?;
    let advisory = configuration(
        &mut registry,
        "advisory",
        &advisory_manifest.canonical_bytes()?,
    )?;
    configuration(
        &mut registry,
        "deny",
        &fs::read(config_snapshot.join("deny.toml")).map_err(|_| IdentityError::MissingBlob)?,
    )?;
    let limits = selected_limits;
    let doc = ProfileDocument {
        schema_version: WireVersion::V0_1_0,
        profile_id: name.into(),
        profile_version: "0.1.0".into(),
        kind: ProfileKind::Runner,
        definition: Definition::Runner(RunnerDefinition {
            backend: "podman-rootless-v1".into(),
            platform: "linux-x86_64-cgroup2-v1".into(),
            runtime: RuntimePin {
                image_digest: b.image_digest,
                components,
            },
            seccomp: seccomp_pin,
            dependency_snapshot: dependencies,
            environment,
            mounts: "SOURCE_RO_SCRATCH_RW_V1".into(),
            network: "NONE".into(),
            limits: limits.clone(),
        }),
    };
    let bytes = canonical_json(&serde_json::to_vec(&doc)?)?;
    let pin = ProfilePin {
        profile_id: doc.profile_id.clone(),
        profile_version: doc.profile_version.clone(),
        digest: Digest::of_bytes(&bytes),
    };
    registry.insert(&pin, &bytes)?;
    registry.attachments(&pin)?;
    Ok(ImportedRunner {
        registry,
        pin,
        locations: Locations {
            podman,
            launcher_digest: b.launcher_digest,
            runtime_home,
            runtime_dir,
            dependency_snapshot,
            config_snapshot,
            seccomp,
            dependency_manifest,
            config_manifest,
        },
        advisory,
        fetched_at: b.advisory_fetched_at,
        limits,
    })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::workspace::capture::tests::Temp;
    #[test]
    fn imports_reject_writable_or_linked_snapshots_before_dispatch() {
        let t = Temp::new();
        t.write("data", b"snapshot");
        assert!(sealed_manifest(&t.source).is_err());
        use std::os::unix::fs::{PermissionsExt, symlink};
        fs::set_permissions(t.source.join("data"), fs::Permissions::from_mode(0o400)).unwrap();
        fs::set_permissions(&t.source, fs::Permissions::from_mode(0o500)).unwrap();
        assert_eq!(
            sealed_manifest(&t.source).unwrap(),
            t.capture().manifest().clone()
        );
        fs::set_permissions(&t.source, fs::Permissions::from_mode(0o700)).unwrap();
        symlink("data", t.source.join("link")).unwrap();
        fs::set_permissions(&t.source, fs::Permissions::from_mode(0o500)).unwrap();
        assert!(sealed_manifest(&t.source).is_err());
    }
    #[test]
    fn absent_setup_bundle_cannot_create_a_qualified_profile() {
        let t = Temp::new();
        assert!(import_ci(&t.state).is_err());
        let limits = ci_limits();
        limits.validate().unwrap();
        assert_eq!(limits.swap_bytes.get(), 0);
    }
}
