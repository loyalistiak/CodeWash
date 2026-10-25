//! Trusted local adapter construction and foreground command dispatch.
#![cfg(target_os = "linux")]
use crate::{
    analysis::{AnalysisLimits, DetectorPack},
    app::{
        authorization::TimeObservation,
        control::{self, Action as ControlAction, Response, Server, View},
        coordinator::{
            self, CheckedWash, CheckedWashRequest, PreparedWash, SourceRequest, ValidationProfiles,
        },
    },
    cli::{
        args::{Args, Command},
        review as interaction,
    },
    domain::{
        cli::{CliMessage, GateKind, MessageKind},
        error::BuiltinReason,
        identity::{
            Digest, IdentityError, OperationId, ProposalId, RecordId, RecordRef, RunId, Timestamp,
            UInt, WireVersion, canonical_json, decode_json,
        },
        lifecycle::{Outcome, RunMode, Stage},
        policy::{Action, AutomationMode, PolicyConfiguration, ProfilePin, RuleCategory},
        profiles::*,
        records::*,
        validation::invalid,
    },
    evidence::{
        blobs,
        journal::{self, History, RecordObject},
        sqlite::SqliteJournal,
    },
    platform::podman::PodmanRunner,
    policy::compile::{self, CompileLimits, CompiledPolicy},
    profiles::{
        provision::{self, ImportedRunner},
        registry::Registry,
    },
    workspace::capture::CaptureLimits,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    cell::RefCell,
    fs,
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

pub const HELP: &str = "CodeWash 0.1.0-dev\n\n  profiles list | profiles show PROFILE\n  setup --profile PROFILE --from BUNDLE\n  doctor --profile PROFILE | qualify --profile PROFILE\n  policy show POLICY\n  policy derive --from POLICY --model PROFILE_OR_NONE --name NAME\n  inspect SOURCE --policy POLICY [--include PATTERN] [--exclude PATTERN] [--json]\n  wash SOURCE --policy POLICY [--refactor TEXT] [--approval each|bounded] [--headless|--json]\n  runs list | runs show RUN_ID [--json]\n  review RUN_ID | export RUN_ID --to NEW_DIRECTORY\n  cancel RUN_ID | revoke RUN_ID --grant GRANT_ID | recover RUN_ID\n  retention RUN_ID --orphan SHA256_DIGEST\n  verify BUNDLE [--json]\n\nRetry trace: --predecessor TERMINAL_RUN_ID on inspect/wash\nModel files: --target FILE (repeatable), --context FILE (read-only, repeatable)\nGlobal: --state-dir DIRECTORY, --no-color, --plain\nSetup and qualification precede a wash. Source is never modified. Export requires an interactive local owner decision.";
fn ioerr<T>(r: std::io::Result<T>) -> Result<T, IdentityError> {
    r.map_err(|_| invalid("local application filesystem operation failed"))
}
fn wall() -> Result<Timestamp, IdentityError> {
    journal::now()
}
fn id() -> Result<RecordId, IdentityError> {
    Ok(RecordId::from_random_bytes(journal::random_bytes()?))
}
fn record<P: RecordPayload>(run: RunId, payload: P) -> Result<StoredRecord<P>, IdentityError> {
    StoredRecord::new(RecordEnvelope::new(id()?, run, wall()?, None, payload)?)
}
fn mkdir(path: &Path) -> Result<(), IdentityError> {
    if !path.exists() {
        ioerr(
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path),
        )?;
    }
    blobs::private_directory(path)?;
    if ioerr(fs::symlink_metadata(path))?.uid() != rustix::process::geteuid().as_raw() {
        return Err(invalid("application state belongs to another local user"));
    }
    Ok(())
}
fn save_new(path: &Path, bytes: &[u8]) -> Result<(), IdentityError> {
    let mut f = blobs::create_private(path)?;
    ioerr(f.write_all(bytes))?;
    ioerr(f.sync_all())?;
    blobs::sync_directory(path.parent().ok_or(IdentityError::InvalidPath)?)
}
fn replace_private(path: &Path, bytes: &[u8]) -> Result<(), IdentityError> {
    let parent = path.parent().ok_or(IdentityError::InvalidPath)?;
    blobs::private_directory(parent)?;
    if path.exists() {
        blobs::private_file(path)?;
    }
    let temporary = parent.join(format!(
        ".qualification-{}",
        OperationId::from_random_bytes(journal::random_bytes()?)
    ));
    save_new(&temporary, bytes)?;
    ioerr(fs::rename(&temporary, path))?;
    blobs::sync_directory(parent)
}
fn read_file(path: &Path, cap: u64) -> Result<Vec<u8>, IdentityError> {
    let fd = rustix::fs::openat2(
        rustix::fs::CWD,
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NONBLOCK,
        rustix::fs::Mode::empty(),
        rustix::fs::ResolveFlags::NO_SYMLINKS | rustix::fs::ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(|_| invalid("trusted local file unavailable"))?;
    let f = fs::File::from(fd);
    let m = ioerr(f.metadata())?;
    if !m.is_file() || m.len() > cap || m.nlink() != 1 {
        return Err(invalid(
            "trusted local file has unsupported size/type/links",
        ));
    }
    let mut b = vec![];
    ioerr(f.take(cap + 1).read_to_end(&mut b))?;
    if b.len() as u64 > cap {
        return Err(invalid("local file exceeded read bound"));
    }
    Ok(b)
}
fn state(args: &Args) -> Result<PathBuf, IdentityError> {
    let root = if let Some(p) = &args.state {
        p.clone()
    } else if let Some(p) = std::env::var_os("CODEWASH_STATE_DIR") {
        p.into()
    } else if let Some(p) = std::env::var_os("XDG_STATE_HOME") {
        PathBuf::from(p).join("codewash")
    } else {
        PathBuf::from(std::env::var_os("HOME").ok_or(invalid(
            "set CODEWASH_STATE_DIR to a private absolute directory",
        ))?)
        .join(".local/state/codewash")
    };
    if !root.is_absolute() {
        return Err(invalid("application state directory must be absolute"));
    }
    mkdir(&root)?;
    for name in ["runs", "policies"] {
        mkdir(&root.join(name))?;
    }
    ioerr(root.canonicalize())
}
fn emit(args: &Args, m: &CliMessage) -> Result<(), IdentityError> {
    if args.json {
        crate::cli::json::write(m, io::stdout().lock())
    } else {
        crate::cli::render::write(m, io::stdout().lock())
            .map_err(|_| invalid("owner output stream closed"))
    }
}
fn actor(run: RunId) -> Actor {
    Actor {
        kind: ActorKind::Human,
        subject: format!("local-uid:{}", rustix::process::geteuid().as_raw()),
        identity_basis: ActorBasis::LocalSession,
        session_label: Some(run.to_string()),
    }
}
fn app_actor(owner: &Actor) -> Actor {
    Actor {
        kind: ActorKind::Application,
        subject: "codewash.coordinator".into(),
        identity_basis: ActorBasis::LocalSession,
        session_label: owner.session_label.clone(),
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Installation {
    schema_version: WireVersion,
    root: PathBuf,
    profile: ProfilePin,
}
struct Setup {
    registry: Registry,
    runner: ProfilePin,
    locations: Option<crate::platform::podman::Locations>,
    profiles: ValidationProfiles,
    policy: PolicyConfiguration,
    pack: DetectorPack,
    models: Vec<(PathBuf, ModelBundle)>,
}
fn document(r: &mut Registry, name: &str, bytes: &[u8]) -> Result<DocumentPin, IdentityError> {
    let p = DocumentPin {
        name: name.into(),
        digest: Digest::of_bytes(bytes),
    };
    r.document(&p, bytes)?;
    Ok(p)
}
fn install(r: &mut Registry, d: ProfileDocument) -> Result<ProfilePin, IdentityError> {
    let b = canonical_json(&serde_json::to_vec(&d)?)?;
    let p = ProfilePin {
        profile_id: d.profile_id.clone(),
        profile_version: d.profile_version.clone(),
        digest: Digest::of_bytes(&b),
    };
    r.insert(&p, &b)?;
    Ok(p)
}
fn workflow(mut imported: ImportedRunner, _root: PathBuf) -> Result<Setup, IdentityError> {
    let r = &mut imported.registry;
    let markers=[("generated-chatgpt","// Generated by ChatGPT"),("generated-copilot","// Generated by GitHub Copilot"),("generated-ai","// Generated by AI")].into_iter().map(|(rule_id,literal)|json!({"rule_id":rule_id,"literal":literal,"form":"LINE_COMMENT","scope":{"kind":"ALL_CAPTURED","paths":[]}})).collect::<Vec<_>>();
    let bytes = canonical_json(&serde_json::to_vec(
        &json!({"schema_version":"0.1.0","pack_id":"registered-cleanup","pack_version":"0.1.0","markers":markers,"metadata":[{"rule_id":"optional-generator","files":["codegen.json"],"pointer":"/generatedBy","literal":"AI"}]}),
    )?)?;
    let pack = DetectorPack::load(&bytes, Digest::of_bytes(&bytes))?;
    let ruleset = document(r, "detector", pack.bytes())?;
    let fmt = document(r, "format", b"")?;
    let deny_bytes = read_file(&imported.locations.config_snapshot.join("deny.toml"), 65536)?;
    let deny = document(r, "deny", &deny_bytes)?;
    let Definition::Runner(runner) = &r.resolve(&imported.pin)?.definition else {
        return Err(invalid("RUNNER required"));
    };
    let components = runner.runtime.components.clone();
    let mut profiles = vec![];
    let mut settings = vec![];
    for (name, check) in [
        ("rust-metadata", RustCheck::Metadata),
        ("rust-format", RustCheck::Format),
        ("rust-build", RustCheck::Build),
        ("rust-test", RustCheck::Test),
        ("rust-doctest", RustCheck::Doctest),
    ] {
        settings.push((
            name,
            Settings::Rust {
                check,
                manifest_path: "Cargo.toml".into(),
                target: "x86_64-unknown-linux-gnu".into(),
                features: "DEFAULT".into(),
                rustfmt_config: fmt.clone(),
            },
        ));
    }
    for (name, check) in [
        ("deny-advisories", DependencyCheck::Advisories),
        ("deny-licenses", DependencyCheck::Licenses),
    ] {
        settings.push((
            name,
            Settings::Dependency {
                check,
                manifest_path: "Cargo.toml".into(),
                target: "x86_64-unknown-linux-gnu".into(),
                features: "DEFAULT".into(),
                config: deny.clone(),
                advisory_snapshot: imported.advisory.clone(),
                advisory_fetched_at: imported.fetched_at,
                max_advisory_age_seconds: UInt::new(604800),
            },
        ));
    }
    for (name, check) in [
        ("core-capability", CoreCheck::Capability),
        ("core-privacy", CoreCheck::Privacy),
        ("core-integrity", CoreCheck::ArtifactIntegrity),
        ("core-notices", CoreCheck::NoticePreservation),
        ("core-markers", CoreCheck::MarkerGuard),
        ("core-secrets", CoreCheck::SecretScreen),
    ] {
        settings.push((
            name,
            Settings::Core {
                check,
                ruleset: ruleset.clone(),
            },
        ));
    }
    for (name, settings) in settings {
        let (adapter, tool) = match settings {
            Settings::Rust { .. } => (
                "rust-check-v1",
                components.iter().find(|c| c.name() == "cargo").cloned(),
            ),
            Settings::Dependency { .. } => (
                "dependency-check-v1",
                components
                    .iter()
                    .find(|c| c.name() == "cargo-deny")
                    .cloned(),
            ),
            Settings::Core { .. } => (
                "core-check-v1",
                crate::validation::core::identity().cloned(),
            ),
        };
        profiles.push(install(
            r,
            ProfileDocument {
                schema_version: WireVersion::V0_1_0,
                profile_id: name.into(),
                profile_version: "0.1.0".into(),
                kind: ProfileKind::Check,
                definition: Definition::Check(CheckDefinition {
                    adapter_id: adapter.into(),
                    runner_profile: Some(imported.pin.clone()),
                    tool: tool.ok_or(invalid("required checker identity unavailable"))?,
                    timeout_ms: UInt::new(300000),
                    output_limit_bytes: UInt::new(1_048_576),
                    settings,
                }),
            },
        )?);
    }
    let preflight = profiles
        .iter()
        .filter(|p| {
            ["core-capability", "core-privacy", "core-integrity"].contains(&p.profile_id.as_str())
        })
        .cloned()
        .collect();
    let comparison = profiles
        .iter()
        .filter(|p| !["core-capability", "core-privacy"].contains(&p.profile_id.as_str()))
        .cloned()
        .collect();
    let policy: PolicyConfiguration = decode_json(&serde_json::to_vec(&json!({
        "schema_version":"0.1.0","profile_id":"approved-cleanup","inherited_policy_refs":[],
        "rules":[
            {"rule_id":"registered-markers","match":{"scope":{"kind":"ALL_CAPTURED","paths":[]},"category":"EXPLICIT_MARKER","detector_rule_ids":["generated-ai","generated-chatgpt","generated-copilot"]},"action":"REMOVE","reason_code":"PROFILE_OPTIONAL_MARKER"},
            {"rule_id":"registered-metadata","match":{"scope":{"kind":"ALL_CAPTURED","paths":[]},"category":"METADATA","detector_rule_ids":["optional-generator"]},"action":"REMOVE","reason_code":"PROFILE_OPTIONAL_METADATA"},
            {"rule_id":"explicit-refactor","match":{"scope":{"kind":"ALL_CAPTURED","paths":[]},"category":"REFACTOR_REQUEST","detector_rule_ids":[]},"action":"TRANSFORM","reason_code":"PROFILE_EXPLICIT_REFACTOR"}],
        "protected_paths":["Cargo.toml","Cargo.lock"],"automation":{"mode":"REVIEW_EACH_PLAN","automatic_rule_ids":[]},
        "model":{"profile":null,"secret_context":"EXCLUDE_FILE","raw_prompt_logging":"OFF"},
        "execution":{"profile":imported.pin,"network":"DENY","credentials":"DENY","dependency_fetch":"DENY","limits":imported.limits},
        "budget_caps":{"max_files":"10000","max_input_bytes":"268435456","max_context_tokens":"0","max_model_calls":"0","max_repair_attempts":"0","max_tool_output_bytes":"1048576","max_tool_runtime_ms":"300000","max_run_runtime_ms":"1800000","max_changed_files":"8","max_replacement_bytes":"65536","max_model_response_bytes":"0"},
        "validation":{"required_categories":["FORMAT","BUILD","TEST","SECURITY","LICENSE","PRIVACY","INTEGRITY","CAPABILITY"],"optional_failure":"BLOCK"},"export":{"authority":"EXPLICIT_HUMAN","overwrite":"DENY","evidence":"REQUIRED"}
    }))?)?;
    Ok(Setup {
        registry: imported.registry,
        runner: imported.pin,
        locations: Some(imported.locations),
        profiles: ValidationProfiles {
            preflight,
            comparison,
            doctest_applicable: true,
            revision: "foreground-v1".into(),
        },
        policy,
        pack,
        models: vec![],
    })
}
fn load(root: &Path) -> Result<Setup, IdentityError> {
    let i: Installation = decode_json(&read_file(&root.join("installation.json"), 65536)?)?;
    let imported = provision::import_profile(&i.root, &i.profile.profile_id)?;
    if imported.pin != i.profile {
        return Err(invalid(
            "installed runtime/profile changed; explicit setup required",
        ));
    }
    let mut setup = workflow(imported, i.root)?;
    setup.models = load_models(root, &mut setup.registry)?;
    Ok(setup)
}
/// Validate the installed profile before presenting local setup status.
pub(crate) fn ui_readiness(
    root: &Path,
) -> Result<(String, Vec<UiModelProfileData>), IdentityError> {
    let setup = load(root)?;
    let models = ui_model_profiles(&setup)?;
    Ok((
        format!(
            "{}@{}",
            setup.runner.profile_id, setup.runner.profile_version
        ),
        models,
    ))
}

fn ui_model_profiles(setup: &Setup) -> Result<Vec<UiModelProfileData>, IdentityError> {
    let mut profiles = setup
        .models
        .iter()
        .map(|(_, bundle)| {
            let definition = match &setup.registry.resolve(&bundle.profile)?.definition {
                Definition::Model(definition) => definition,
                _ => return Err(invalid("installed model profile is not MODEL")),
            };
            Ok(UiModelProfileData {
                profile_id: bundle.profile.profile_id.clone(),
                profile_version: bundle.profile.profile_version.clone(),
                profile_digest: bundle.profile.digest,
                model_name: definition.model_name.clone(),
                model_digest: definition.model_manifest_digest,
                tokenizer_digest: definition.tokenizer.digest,
            })
        })
        .collect::<Result<Vec<_>, IdentityError>>()?;
    profiles.sort_by(|a, b| a.profile_id.cmp(&b.profile_id));
    Ok(profiles)
}

#[derive(Clone, Debug)]
pub(crate) struct UiModelProfileData {
    pub profile_id: String,
    pub profile_version: String,
    pub profile_digest: Digest,
    pub model_name: String,
    pub model_digest: Digest,
    pub tokenizer_digest: Digest,
}

/// Return the built-in policy and every validated, immutable user policy.
pub(crate) fn ui_policy_configs(
    root: &Path,
) -> Result<(Vec<PolicyConfiguration>, Vec<UiModelProfileData>), IdentityError> {
    if !root
        .join("installation.json")
        .try_exists()
        .map_err(|_| invalid("installation status unavailable"))?
    {
        return Ok((Vec::new(), Vec::new()));
    }
    let setup = load(root)?;
    let model_profiles = ui_model_profiles(&setup)?;
    let mut configs = vec![setup.policy];
    let directory = root.join("policies");
    if !directory
        .try_exists()
        .map_err(|_| invalid("policy registry unavailable"))?
    {
        return Ok((configs, model_profiles));
    }
    blobs::private_directory(&directory)?;
    for entry in ioerr(fs::read_dir(&directory))? {
        let entry = ioerr(entry)?;
        let path = entry.path();
        let Some(file) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Some(name) = file.strip_suffix(".json") else {
            continue;
        };
        if name.is_empty()
            || name == "approved-cleanup"
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        {
            return Err(invalid("policy registry contains an invalid file name"));
        }
        let config = PolicyConfiguration::from_json(&read_file(&path, 1_048_576)?)?;
        if config.profile_id != name || configs.iter().any(|old| old.profile_id == name) {
            return Err(invalid("policy registry identity is inconsistent"));
        }
        configs.push(config);
    }
    configs.sort_by(|a, b| a.profile_id.cmp(&b.profile_id));
    Ok((configs, model_profiles))
}

/// Derive a new immutable policy using the same validated path as the CLI.
pub(crate) fn ui_create_policy(
    root: &Path,
    from: &str,
    name: &str,
    model_profile: Option<&str>,
    marker_action: Action,
    metadata_action: Action,
) -> Result<(), IdentityError> {
    if name.is_empty()
        || name.len() > 128
        || name == "approved-cleanup"
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    {
        return Err(invalid("invalid new policy name"));
    }
    for action in [marker_action, metadata_action] {
        if !matches!(
            action,
            Action::Preserve | Action::Remove | Action::Block | Action::HumanReview
        ) {
            return Err(invalid(
                "policy cleanup action is not supported by the dashboard",
            ));
        }
    }
    let mut setup = load(root)?;
    let mut config = policy(root, &setup, from)?;
    config.profile_id = name.to_owned();
    let mut marker_found = false;
    let mut metadata_found = false;
    for rule in &mut config.rules {
        match rule.rule_id.as_str() {
            "registered-markers" => {
                if rule.matcher.category != RuleCategory::Finding(FindingCategory::ExplicitMarker) {
                    return Err(invalid(
                        "registered marker policy rule has the wrong category",
                    ));
                }
                rule.action = marker_action;
                marker_found = true;
            }
            "registered-metadata" => {
                if rule.matcher.category != RuleCategory::Finding(FindingCategory::Metadata) {
                    return Err(invalid(
                        "registered metadata policy rule has the wrong category",
                    ));
                }
                rule.action = metadata_action;
                metadata_found = true;
            }
            _ => {}
        }
    }
    if !marker_found || !metadata_found {
        return Err(invalid(
            "base policy lacks the registered marker or metadata rule",
        ));
    }
    if let Some(profile_id) = model_profile {
        let models = load_models(root, &mut setup.registry)?;
        let matches = models
            .iter()
            .filter(|(_, bundle)| bundle.profile.profile_id == profile_id)
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            return Err(invalid("selected model is absent or ambiguous"));
        }
        config.model.profile = Some(matches[0].1.profile.clone());
        config.budget_caps.max_context_tokens = UInt::new(6144);
        config.budget_caps.max_model_calls = UInt::new(4);
        config.budget_caps.max_repair_attempts = UInt::new(1);
        config.budget_caps.max_model_response_bytes = UInt::new(262144);
    } else {
        config.model.profile = None;
        config.budget_caps.max_context_tokens = UInt::new(0);
        config.budget_caps.max_model_calls = UInt::new(0);
        config.budget_caps.max_repair_attempts = UInt::new(0);
        config.budget_caps.max_model_response_bytes = UInt::new(0);
    }
    config.validate()?;
    let destination = root.join("policies").join(format!("{name}.json"));
    if destination
        .try_exists()
        .map_err(|_| invalid("policy registry unavailable"))?
    {
        return Err(invalid(
            "policy name already exists; policies are immutable",
        ));
    }
    save_new(
        &destination,
        &canonical_json(&serde_json::to_vec(&config)?)?,
    )
}
fn policy(root: &Path, setup: &Setup, name: &str) -> Result<PolicyConfiguration, IdentityError> {
    if name == "approved-cleanup" {
        return Ok(setup.policy.clone());
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        || name.is_empty()
        || name.len() > 128
    {
        return Err(invalid("policy name must be an unambiguous registry name"));
    }
    PolicyConfiguration::from_json(&read_file(
        &root.join("policies").join(format!("{name}.json")),
        1_048_576,
    )?)
}
struct RequestContext {
    run: StoredRecord<RunPayload>,
    policy: StoredRecord<PolicyPayload>,
    source: StoredRecord<PolicyPayload>,
    compiled: CompiledPolicy,
    actor: Actor,
}
fn request(
    setup: &Setup,
    mut cfg: PolicyConfiguration,
    mode: RunMode,
    args: &Args,
    label: String,
    approval: Option<&str>,
) -> Result<RequestContext, IdentityError> {
    if cfg.execution.profile != setup.runner {
        return Err(invalid(
            "policy requires a different explicitly installed runner",
        ));
    }
    if approval == Some("bounded") && cfg.automation.mode != AutomationMode::Bounded {
        return Err(invalid("policy does not allow bounded automation"));
    }
    if approval == Some("each") {
        cfg.automation.mode = AutomationMode::ReviewEachPlan;
        cfg.automation.automatic_rule_ids.clear();
    }
    let run_id = RunId::from_random_bytes(journal::random_bytes()?);
    let actor = actor(run_id);
    let at = wall()?;
    let source = StoredRecord::new(RecordEnvelope::new(
        id()?,
        run_id,
        at,
        None,
        PolicyPayload::new(cfg.profile_id.clone(), "0.1.0".into(), cfg)?,
    )?)?;
    let compiled = compile::compile(
        source.reference(),
        run_id,
        CompileLimits {
            max_records: 64,
            max_edges: 128,
        },
        |_| Ok(source.clone()),
    )?;
    let policy = StoredRecord::new(compiled.clone().into_record(
        "effective".into(),
        "0.1.0".into(),
        id()?,
        at,
    )?)?;
    let c = &policy.record().payload().configuration().budget_caps;
    let deadline = Timestamp::from_unix_millis(
        i64::try_from(at.unix_millis() + i128::from(c.max_run_runtime_ms.get()))
            .map_err(|_| IdentityError::InvalidTimestamp)?,
    )?;
    let run = StoredRecord::new(RecordEnvelope::new(
        run_id.record_id(),
        run_id,
        at,
        None,
        RunPayload {
            mode,
            predecessor_run_id: args.predecessor,
            source_label: label,
            requested_scope: PathSelector {
                include: args.include.clone(),
                exclude: args.exclude.clone(),
            },
            requested_model_profile: policy
                .record()
                .payload()
                .configuration()
                .model
                .profile
                .as_ref()
                .map(|p| p.profile_id.clone()),
            policy_ref: policy.reference(),
            limits: RunLimits {
                max_files: c.max_files,
                max_input_bytes: c.max_input_bytes,
                max_context_tokens: if mode == RunMode::Inspect {
                    UInt::new(0)
                } else {
                    c.max_context_tokens
                },
                max_model_calls: if mode == RunMode::Inspect {
                    UInt::new(0)
                } else {
                    c.max_model_calls
                },
                max_repair_attempts: if mode == RunMode::Inspect {
                    UInt::new(0)
                } else {
                    c.max_repair_attempts
                },
                max_tool_output_bytes: c.max_tool_output_bytes,
                max_tool_runtime_ms: c.max_tool_runtime_ms,
                deadline_at: deadline,
            },
            requested_by: actor.clone(),
        },
    )?)?;
    run.record().payload().requested_scope.validate()?;
    Ok(RequestContext {
        run,
        policy,
        source,
        compiled,
        actor,
    })
}
fn source_request<'a>(
    ctx: &'a RequestContext,
    setup: &'a Setup,
    source: &'a Path,
    root: &'a Path,
) -> SourceRequest<'a> {
    SourceRequest {
        source,
        evidence_root: root,
        run: &ctx.run,
        session: &ctx.actor,
        compiled: &ctx.compiled,
        policy: &ctx.policy,
        policy_sources: std::slice::from_ref(&ctx.source),
        pack: &setup.pack,
        capture_limits: CaptureLimits {
            max_files: 10000,
            max_bytes: 268435456,
            max_entries: 20000,
            max_depth: 128,
        },
        analysis_limits: AnalysisLimits {
            max_file_bytes: 1_048_576,
            max_findings: 10000,
        },
    }
}
fn view(h: &History) -> Result<View, IdentityError> {
    let p = h.replay()?;
    let run = h
        .records
        .values()
        .find_map(|r| {
            if let RecordObject::Run(r) = r {
                Some(r)
            } else {
                None
            }
        })
        .ok_or(invalid("RUN missing"))?;
    let latest = |kind| {
        h.events
            .iter()
            .rev()
            .flat_map(|e| e.event().record_refs().iter().rev())
            .find_map(|r| {
                h.resolve(*r)
                    .ok()
                    .filter(|o| o.record_type() == kind)
                    .map(|_| *r)
            })
    };
    let mut summary = format!(
        "Run {}. Policy {}. Active source {}.",
        h.run_id,
        run.record().payload().policy_ref.record_hash,
        p.writer
            .active_artifact
            .map(|h| h.to_string())
            .unwrap_or_else(|| "not captured".into())
    );
    if let Some(hash) = p.writer.active_artifact
        && let Some(manifest) = h.manifests.get(&hash)
    {
        summary.push_str(&format!(
            " Captured files: {}.",
            manifest
                .entries()
                .iter()
                .filter(|e| matches!(e, crate::domain::artifact::Entry::File { .. }))
                .count()
        ));
    }
    let input = latest(RecordType::Plan)
        .and_then(|r| h.plan(r).ok())
        .map(|r| r.record().payload().input_artifact_hash)
        .or(p.writer.active_artifact);
    let mut categories = std::collections::BTreeMap::<String, usize>::new();
    for r in h.records.values() {
        if let RecordObject::Finding(r) = r
            && Some(r.record().payload().artifact_hash()) == input
        {
            *categories
                .entry(format!("{:?}", r.record().payload().category()))
                .or_default() += 1;
        }
    }
    if !categories.is_empty() {
        summary.push_str(&format!(
            "\nFindings for the plan input: {}.",
            categories
                .iter()
                .map(|(kind, n)| format!("{kind} {n}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    for stage in [
        crate::domain::validation::ValidationStage::Preflight,
        crate::domain::validation::ValidationStage::Baseline,
        crate::domain::validation::ValidationStage::Candidate,
    ] {
        if let Some(report) = h
            .events
            .iter()
            .rev()
            .flat_map(|e| e.event().record_refs().iter().rev())
            .filter_map(|r| h.resolve(*r).ok())
            .find_map(|r| {
                if let RecordObject::ValidationReport(r) = r
                    && r.record().payload().stage == stage
                {
                    Some(r)
                } else {
                    None
                }
            })
        {
            let report = report.record().payload();
            summary.push_str(&format!(
                "\n{stage:?} checks: {:?}; {} results.",
                report.aggregate,
                report.checks.len()
            ));
            for check in report
                .checks
                .iter()
                .filter(|c| c.result != crate::domain::validation::CheckStatus::Pass)
                .take(16)
            {
                summary.push_str(&format!(
                    "\n{}: {:?}",
                    crate::cli::render::label(&check.check_id),
                    check.result
                ));
            }
        }
    }
    for d in h
        .records
        .values()
        .filter_map(|r| {
            if let RecordObject::Decision(r) = r {
                Some(r)
            } else {
                None
            }
        })
        .filter(|r| {
            Some(r.record().payload().artifact_hash()) == input
                && matches!(
                    r.record().payload().action(),
                    Action::Block | Action::HumanReview
                )
        })
        .take(16)
    {
        let d = d.record().payload();
        summary.push_str(&format!(
            "\nPolicy hold {:?}: {}",
            d.action(),
            crate::cli::render::label(d.explanation())
        ));
    }
    if let Some(r) = latest(RecordType::Plan)
        && let RecordObject::Plan(plan) = h.resolve(r)?
    {
        summary.push_str(&format!(
            " {} proposed file replacements.",
            plan.record().payload().proposals.len()
        ));
        for limitation in &plan.record().payload().limitations {
            summary.push_str(&format!(
                "\nLimitation: {}",
                crate::cli::render::label(limitation)
            ));
        }
        for p in &plan.record().payload().proposals {
            summary.push_str(&format!(
                "\n{} [proposal {}]: {} -> {} ({} bytes)",
                crate::cli::render::label(p.path.as_str()),
                p.proposal_id,
                p.before_blob_hash,
                p.after_blob_hash,
                p.replacement.size_bytes
            ));
        }
    }
    Ok(View {
        run_id: h.run_id,
        stage: p.writer.stage,
        policy_ref: run.record().payload().policy_ref,
        checkpoint: Some(p.journal),
        artifact_hash: p.writer.active_artifact,
        plan_ref: latest(RecordType::Plan),
        review_ref: latest(RecordType::Review),
        summary,
    })
}
fn message(
    v: &View,
    outcome: Option<Outcome>,
    gate: Option<GateKind>,
    text: impl Into<String>,
) -> CliMessage {
    CliMessage {
        schema_version: WireVersion::V0_1_0,
        kind: if outcome.is_some() {
            MessageKind::Result
        } else if gate.is_some() {
            MessageKind::Gate
        } else {
            MessageKind::Status
        },
        run_id: Some(v.run_id),
        stage: Some(v.stage),
        outcome,
        gate,
        artifact_hash: v.artifact_hash,
        code: None,
        message: text.into(),
        counts: None,
        record_refs: [Some(v.policy_ref), v.plan_ref, v.review_ref]
            .into_iter()
            .flatten()
            .collect(),
        limitations: vec![],
        next_action: gate.map(|_| format!("codewash review {}", v.run_id)),
    }
}
fn present_diffs(args: &Args, h: &History, root: &Path) -> Result<(), IdentityError> {
    let v = view(h)?;
    let Some(reference) = v.plan_ref else {
        return Ok(());
    };
    let plan = h.plan(reference)?.record().payload();
    let store = crate::evidence::blobs::BlobStore::open(root, false)?;
    for p in &plan.proposals {
        let secret=h.records.values().any(|r|matches!(r,RecordObject::Finding(f)if f.record().payload().category()==FindingCategory::SecretCandidate&&f.record().payload().artifact_hash()==plan.input_artifact_hash&&f.record().payload().location().path()==Some(&p.path)));
        let label = crate::cli::render::label(p.path.as_str());
        if secret {
            let mut m = message(
                &v,
                None,
                None,
                format!("Diff for {label} withheld because this file contains a possible secret."),
            );
            m.code = Some("CW_SECRET_UNRESOLVED".into());
            emit(args, &m)?;
            continue;
        }
        let before = store.read(p.before_blob_hash)?;
        let after = store.read(p.after_blob_hash)?;
        let mut chunk = format!(
            "Complete replacement diff: {label} [proposal {}]\nBefore {}\nAfter {}\n",
            p.proposal_id, p.before_blob_hash, p.after_blob_hash
        );
        for (prefix, bytes) in [("-", before), ("+", after)] {
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| invalid("diff content is not supported UTF8"))?;
            for line in text.split_inclusive('\n') {
                let escaped = format!("{prefix}{}\n", crate::cli::render::label(line));
                let mut remaining = escaped.as_str();
                while !remaining.is_empty() {
                    let mut n = remaining.len().min(16000);
                    while !remaining.is_char_boundary(n) {
                        n -= 1;
                    }
                    let part = &remaining[..n];
                    if chunk.len() + part.len() > 24000 {
                        emit(args, &message(&v, None, None, std::mem::take(&mut chunk)))?;
                    }
                    chunk.push_str(part);
                    remaining = &remaining[n..];
                }
            }
        }
        if !chunk.is_empty() {
            emit(args, &message(&v, None, None, chunk))?;
        }
    }
    Ok(())
}
fn grant(
    ctx: &RequestContext,
    kind: GrantKind,
    actor: Actor,
    bindings: GrantBindings,
    decisions: Vec<RecordRef>,
    actions: Vec<AuthorityAction>,
) -> Result<StoredRecord<AuthorizationPayload>, IdentityError> {
    record(
        ctx.run.record().run_id(),
        AuthorizationPayload {
            grant_kind: kind,
            actor,
            run_request_ref: ctx.run.reference(),
            policy_ref: ctx.policy.reference(),
            decision_refs: decisions,
            bindings,
            permitted_actions: actions,
            valid_until: Some(ctx.run.record().payload().limits.deadline_at),
        },
    )
}
fn empty_bindings() -> GrantBindings {
    GrantBindings {
        artifact_hash: None,
        plan_ref: None,
        review_ref: None,
        export_profile: None,
        destination_token: None,
    }
}
fn cancelled(flag: &AtomicBool) -> bool {
    flag.load(Ordering::Relaxed)
}
fn prepare_clock(start: Instant) -> impl FnMut() -> TimeObservation {
    move || TimeObservation {
        wall: wall().expect("supported wall clock"),
        elapsed_ms: UInt::new(start.elapsed().as_millis().try_into().unwrap_or(u64::MAX)),
    }
}
fn error_message(code: &str, e: impl ToString) -> CliMessage {
    CliMessage::utility(MessageKind::Error, Some(code), e.to_string())
}
fn wait_gate(
    args: &Args,
    server: &RefCell<Server>,
    v: &View,
    gate: GateKind,
    allow_plan_clarification: bool,
    deadline: Timestamp,
    flag: &AtomicBool,
) -> Result<ControlAction, IdentityError> {
    emit(args, &message(v, None, Some(gate), v.summary.clone()))?;
    let interactive = !args.headless;
    if interactive && !interaction::interactive() {
        return Err(invalid(
            "CW_INTERACTION_REQUIRED: use --headless or an interactive terminal",
        ));
    }
    let choices = match gate {
        GateKind::Run => vec!["authorize", "cancel"],
        GateKind::Change if allow_plan_clarification => vec!["approve", "preserve", "cancel"],
        GateKind::Change => vec!["approve", "cancel"],
        GateKind::Candidate => vec!["approve", "rework", "reject"],
        GateKind::Export => vec!["export", "wait", "cancel"],
        _ => vec!["cancel"],
    };
    let mut typed = vec![];
    let mut destination_input = false;
    let mut preserve_input = false;
    if interactive {
        print!("Choose [{}]: ", choices.join(" / "));
        ioerr(io::stdout().flush())?;
    }
    let mut next_notice = Instant::now() + Duration::from_secs(30);
    loop {
        if cancelled(flag) || wall()? >= deadline {
            return Ok(ControlAction::Cancel {});
        }
        if !owner_stream_alive() {
            return Ok(ControlAction::Cancel {});
        }
        if interactive {
            match interaction::poll_line(&mut typed)? {
                interaction::Input::Closed => return Ok(ControlAction::Cancel {}),
                interaction::Input::Line(line) => {
                    let value = line.trim();
                    if destination_input {
                        if !value.is_empty() {
                            return Ok(ControlAction::Export {
                                destination: value.into(),
                            });
                        }
                    } else if preserve_input {
                        let parsed = value
                            .split(',')
                            .map(str::trim)
                            .filter(|value| !value.is_empty())
                            .map(|value| value.parse::<ProposalId>())
                            .collect::<Result<Vec<_>, _>>();
                        if let Ok(preserve) = parsed
                            && !preserve.is_empty()
                        {
                            return Ok(ControlAction::Clarify { preserve });
                        }
                        print!("Enter one or more comma-separated proposal IDs: ");
                        ioerr(io::stdout().flush())?;
                    } else {
                        match value {
                            "authorize" if gate == GateKind::Run => {
                                return Ok(ControlAction::AuthorizeRun {});
                            }
                            "approve" if gate == GateKind::Change => {
                                return Ok(ControlAction::ApproveChange {});
                            }
                            "preserve" if gate == GateKind::Change && allow_plan_clarification => {
                                preserve_input = true;
                                print!("Proposal IDs to retain as source (comma-separated): ");
                                ioerr(io::stdout().flush())?;
                            }
                            "approve" if gate == GateKind::Candidate => {
                                return Ok(ControlAction::Review {
                                    decision: ReviewDecision::ApproveExport,
                                });
                            }
                            "rework" if gate == GateKind::Candidate => {
                                return Ok(ControlAction::Review {
                                    decision: ReviewDecision::Rework,
                                });
                            }
                            "reject" if gate == GateKind::Candidate => {
                                return Ok(ControlAction::Review {
                                    decision: ReviewDecision::Reject,
                                });
                            }
                            "export" if gate == GateKind::Export => {
                                destination_input = true;
                                print!("New export directory: ");
                                ioerr(io::stdout().flush())?;
                            }
                            "cancel" => return Ok(ControlAction::Cancel {}),
                            _ => {
                                print!("No permission granted. Choose [{}]: ", choices.join(" / "));
                                ioerr(io::stdout().flush())?;
                            }
                        }
                    }
                }
                interaction::Input::Pending => {}
            }
        }
        let pending = server.borrow().poll();
        if let Ok(Some(p)) = pending {
            let req = p.request.clone();
            let previous = { server.borrow().previous(&req) };
            match previous {
                Ok(Some(previous)) => {
                    let _ = p.reply(&previous);
                    continue;
                }
                Err(_) => {
                    let mut m = message(
                        v,
                        None,
                        None,
                        "Operation ID conflicts with recorded input or the decision budget is exhausted. Refresh the view; cancellation remains available.",
                    );
                    m.kind = MessageKind::Error;
                    m.code = Some("CW_CONTROL_REJECTED".into());
                    let _ = p.reply(&Response {
                        schema_version: WireVersion::V0_1_0,
                        accepted: false,
                        view: v.clone(),
                        message: m,
                    });
                    continue;
                }
                Ok(None) => {}
            }
            let allowed = matches!(
                (&req.command, gate),
                (ControlAction::Show {}, _)
                    | (ControlAction::Cancel {}, _)
                    | (ControlAction::Revoke { .. }, _)
                    | (ControlAction::AuthorizeRun {}, GateKind::Run)
                    | (ControlAction::ApproveChange {}, GateKind::Change)
                    | (ControlAction::Clarify { .. }, GateKind::Change)
                    | (ControlAction::Review { .. }, GateKind::Candidate)
                    | (ControlAction::Export { .. }, GateKind::Export)
            ) && (!matches!(&req.command, ControlAction::Clarify { .. })
                || allow_plan_clarification);
            let grant_valid = if let ControlAction::Revoke { grant } = req.command {
                let root = server.borrow().root().to_path_buf();
                SqliteJournal::snapshot(&root)
                    .is_ok_and(|h| matches!(h.resolve(grant), Ok(RecordObject::Authorization(_))))
            } else {
                true
            };
            let check = Server::check(&req, v);
            if !allowed || !grant_valid || check.is_err() {
                let mut m = message(
                    v,
                    None,
                    None,
                    "The displayed view is stale or the action is unavailable at this gate.",
                );
                m.kind = MessageKind::Error;
                m.code = Some("CW_STALE_VIEW".into());
                let _ = p.reply(&Response {
                    schema_version: WireVersion::V0_1_0,
                    accepted: false,
                    view: v.clone(),
                    message: m,
                });
                continue;
            }
            if matches!(req.command, ControlAction::Show {}) {
                let _ = p.reply(&Response {
                    schema_version: WireVersion::V0_1_0,
                    accepted: true,
                    view: v.clone(),
                    message: message(v, None, Some(gate), v.summary.clone()),
                });
                continue;
            }
            let mut response = Response {
                schema_version: WireVersion::V0_1_0,
                accepted: true,
                view: v.clone(),
                message: message(
                    v,
                    None,
                    None,
                    "Decision pending for this exact view; no committed effect is being claimed.",
                ),
            };
            response.message.code = Some("CW_OPERATION_PENDING".into());
            response.message.next_action = Some(format!("codewash runs show {}", v.run_id));
            server.borrow_mut().admit(&req, &response)?;
            // Admission is durable. A secondary viewer disconnect cannot cancel
            // the owner or make the exact authorized decision disappear.
            let _ = p.reply(&response);
            return Ok(req.command);
        }
        if Instant::now() >= next_notice {
            emit(
                args,
                &message(
                    v,
                    None,
                    Some(gate),
                    "Awaiting the owning interactive decision; the run deadline continues.",
                ),
            )?;
            next_notice = Instant::now() + Duration::from_secs(30);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}
fn busy(server: &RefCell<Server>, preview: &View, root: &Path, flag: &AtomicBool) -> bool {
    if cancelled(flag) {
        return true;
    }
    if !owner_stream_alive() {
        flag.store(true, Ordering::Relaxed);
        return true;
    }
    let polled = { server.borrow().poll() };
    if let Ok(Some(p)) = polled {
        match server.borrow().previous(&p.request) {
            Ok(Some(previous)) => {
                let _ = p.reply(&previous);
                return cancelled(flag);
            }
            Err(_) => {
                return cancelled(flag);
            }
            Ok(None) => {}
        }
        let current = SqliteJournal::snapshot(root)
            .and_then(|h| view(&h))
            .unwrap_or_else(|_| preview.clone());
        if let ControlAction::Revoke { grant } = &p.request.command {
            let valid = Server::check(&p.request, &current).is_ok()
                && SqliteJournal::snapshot(root)
                    .is_ok_and(|h| matches!(h.resolve(*grant), Ok(RecordObject::Authorization(_))));
            if valid {
                flag.store(true, Ordering::Relaxed);
                server.borrow_mut().hold_revocation(p);
                return true;
            }
        }
        let stop = p.request.run_id == current.run_id
            && matches!(p.request.command, ControlAction::Cancel {});
        if stop {
            flag.store(true, Ordering::Relaxed);
            server.borrow_mut().hold_cancel(p, current);
            return true;
        }
        let show = p.request.run_id == current.run_id
            && matches!(p.request.command, ControlAction::Show {});
        let mut message = message(
            &current,
            None,
            None,
            if stop {
                "Controlled stop requested; termination is being confirmed."
            } else if show {
                &current.summary
            } else {
                "An effect is in progress; refresh after this bounded operation or cancel the run."
            },
        );
        if !stop && !show {
            message.kind = MessageKind::Error;
            message.code = Some("CW_STALE_VIEW".into());
        }
        let _ = p.reply(&Response {
            schema_version: WireVersion::V0_1_0,
            accepted: stop || show,
            view: current,
            message,
        });
    }
    cancelled(flag)
}
fn complete_control(
    server: &RefCell<Server>,
    h: &History,
    text: &str,
) -> Result<(), IdentityError> {
    let v = view(h)?;
    let outcome = h.replay()?.outcome;
    let mut m = message(&v, outcome, None, text);
    m.kind = MessageKind::Result;
    m.code = Some("CW_OPERATION_COMMITTED".into());
    server.borrow_mut().complete(&Response {
        schema_version: WireVersion::V0_1_0,
        accepted: true,
        view: v,
        message: m,
    })
}
fn run_wash(
    args: &Args,
    state: &Path,
    setup: &mut Setup,
    ctx: &RequestContext,
    source: &Path,
    flag: &AtomicBool,
    refactor: Option<&str>,
) -> Result<u8, IdentityError> {
    match run_wash_owner(args, state, setup, ctx, source, flag, refactor) {
        Ok(code) => Ok(code),
        Err(error) => {
            let root = state
                .join("runs")
                .join(ctx.run.record().run_id().to_string());
            if root.join("journal.sqlite").exists() {
                let retained = SqliteJournal::recover(&root, None)?;
                let h = retained.history()?;
                let current = view(&h)?;
                let outcome = retained.view()?.outcome;
                let mut m = message(&current, outcome, None, error.to_string());
                m.kind = MessageKind::Error;
                m.code = Some("CW_RUN_STOPPED".into());
                emit(args, &m)?;
                Ok(m.exit())
            } else {
                Err(error)
            }
        }
    }
}
fn run_wash_owner(
    args: &Args,
    state: &Path,
    setup: &mut Setup,
    ctx: &RequestContext,
    source: &Path,
    flag: &AtomicBool,
    refactor: Option<&str>,
) -> Result<u8, IdentityError> {
    let run_id = ctx.run.record().run_id();
    let root = state.join("runs").join(run_id.to_string());
    mkdir(&root)?;
    let mut preparing = coordinator::prepare_source(&source_request(ctx, setup, source, &root))?;
    let server = RefCell::new(Server::bind(&root)?);
    let preview = View {
        run_id,
        stage: Stage::Preparing,
        policy_ref: ctx.policy.reference(),
        checkpoint: None,
        artifact_hash: None,
        plan_ref: None,
        review_ref: None,
        summary: format!(
            "Authorize source {} with patterns {:?}, exclusions {:?}; policy {}, model {:?}, deadline {}. READ_SOURCE and RUN_CHECKS{}{}. Export requires a separate interactive decision.",
            crate::cli::render::label(&source.to_string_lossy()),
            args.include,
            args.exclude,
            ctx.policy.reference().record_hash,
            ctx.run.record().payload().requested_model_profile,
            ctx.run.record().payload().limits.deadline_at,
            if ctx
                .policy
                .record()
                .payload()
                .configuration()
                .model
                .profile
                .is_some()
            {
                ", SEND_MODEL_CONTEXT"
            } else {
                ""
            },
            if ctx
                .policy
                .record()
                .payload()
                .configuration()
                .automation
                .mode
                == AutomationMode::Bounded
            {
                ", bounded APPLY_CHANGES delegation"
            } else {
                ""
            }
        ),
    };
    let mut preview = preview;
    preview.checkpoint = Some(preparing.view()?.journal);
    preview.summary.push_str(&format!(
        "\nRefactor request: {}. Model targets {:?}; reference context {:?}.",
        crate::cli::render::label(refactor.unwrap_or("none")),
        args.targets,
        args.contexts
    ));
    let deadline = ctx.run.record().payload().limits.deadline_at;
    if wait_gate(
        args,
        &server,
        &preview,
        GateKind::Run,
        false,
        deadline,
        flag,
    )? != (ControlAction::AuthorizeRun {})
    {
        let mut v = preview;
        v.stage = Stage::Terminal;
        let outcome = if wall()? >= deadline {
            Outcome::Blocked
        } else {
            Outcome::Cancelled
        };
        preparing.stop_source(
            outcome,
            if outcome == Outcome::Blocked {
                BuiltinReason::BudgetExceeded
            } else {
                BuiltinReason::Cancelled
            }
            .into(),
            wall()?,
        )?;
        v.checkpoint = Some(preparing.view()?.journal);
        complete_control(
            &server,
            &preparing.history()?,
            "Run stopped before source capture; terminal outcome recorded.",
        )?;
        emit(
            args,
            &message(
                &v,
                Some(outcome),
                None,
                "RUN authority was not granted; source processing did not start.",
            ),
        )?;
        return Ok(if outcome == Outcome::Blocked { 3 } else { 130 });
    }
    let cfg = ctx.policy.record().payload().configuration();
    let mut actions = vec![AuthorityAction::ReadSource, AuthorityAction::RunChecks];
    if cfg.model.profile.is_some() {
        actions.push(AuthorityAction::SendModelContext);
    }
    if cfg.automation.mode == AutomationMode::Bounded {
        actions.push(AuthorityAction::ApplyChanges);
    }
    let run_grant = grant(
        ctx,
        GrantKind::Run,
        ctx.actor.clone(),
        empty_bindings(),
        vec![],
        actions,
    )?;
    preparing.prepare(crate::evidence::journal::EvidenceBatch {
        records: vec![RecordObject::new(&run_grant)?],
        ..Default::default()
    })?;
    complete_control(
        &server,
        &preparing.history()?,
        "RUN permission recorded; source processing may now begin.",
    )?;
    let mut runner = PodmanRunner::new(
        &setup.registry,
        setup.runner.clone(),
        setup
            .locations
            .take()
            .ok_or(invalid("runner session already consumed"))?,
    )?;
    let start = Instant::now();
    let mut clock = prepare_clock(start);
    let checked_request = CheckedWashRequest {
        preparing: Some(preparing),
        source: source_request(ctx, setup, source, &root),
        run_grant: &run_grant,
        profiles: &setup.profiles,
        registry: &setup.registry,
    };
    let checked = if let Some(pin) = &cfg.model.profile {
        let (mut model, selection, intents) =
            model_dispatch(setup, pin, source, ctx, refactor, args)?;
        let mut counter = model.tokenizer();
        coordinator::prepare_checked_model_wash(
            checked_request,
            coordinator::ModelDispatch {
                pin,
                selection,
                intents,
                counter: &mut counter,
                port: &mut model,
                qualified: crate::policy::evaluate::Gate::Pass,
            },
            &mut runner,
            &mut clock,
            || busy(&server, &preview, &root, flag),
        )?
    } else {
        if refactor.is_some() || !args.targets.is_empty() || !args.contexts.is_empty() {
            return Err(invalid(
                "refactoring requires an explicitly derived, qualified model policy",
            ));
        }
        coordinator::prepare_checked_wash(checked_request, &mut runner, &mut clock, || {
            busy(&server, &preview, &root, flag)
        })?
    };
    let (mut wash, mut validation) = match checked {
        CheckedWash::Blocked { journal, .. } => {
            let h = journal.history()?;
            let v = view(&h)?;
            let p = h.replay()?;
            emit(
                args,
                &message(
                    &v,
                    p.outcome,
                    None,
                    "Required preflight or baseline checks did not pass; no changes were applied.",
                ),
            )?;
            return Ok(p
                .outcome
                .map(|o| message(&v, Some(o), None, "").exit())
                .unwrap_or(5));
        }
        CheckedWash::Ready { wash, validation } => (wash, validation),
    };
    let mut v = view(&wash.journal().history()?)?;
    present_diffs(args, &wash.journal().history()?, &root)?;
    if close_held_plan(&mut wash, &server)? {
        return finish(args, &wash);
    }
    let bounded = cfg.automation.mode == AutomationMode::Bounded;
    loop {
        let action = if bounded {
            ControlAction::ApproveChange {}
        } else {
            wait_gate(
                args,
                &server,
                &v,
                GateKind::Change,
                wash.plan().supports_plan_clarification(),
                deadline,
                flag,
            )?
        };
        match action {
            ControlAction::ApproveChange {} => break,
            ControlAction::Clarify { preserve } if !bounded => {
                let clarified = wash.clarify(
                    v.checkpoint.ok_or(invalid("checkpoint missing"))?,
                    &ctx.actor,
                    &preserve,
                    &mut clock,
                    || busy(&server, &v, &root, flag),
                );
                if let Err(coordinator::ClarificationError::Rejected) = &clarified {
                    let mut m = message(
                        &v,
                        None,
                        None,
                        "Those proposals cannot be retained through this deterministic selection path. Refresh the displayed proposal IDs and choose a supported subset, or cancel.",
                    );
                    m.kind = MessageKind::Error;
                    m.code = Some("CW_CLARIFICATION_REJECTED".into());
                    server.borrow_mut().complete(&Response {
                        schema_version: WireVersion::V0_1_0,
                        accepted: false,
                        view: v.clone(),
                        message: m.clone(),
                    })?;
                    emit(args, &m)?;
                    continue;
                }
                if let Err(coordinator::ClarificationError::Incomplete(error)) = clarified {
                    // The journal may already contain the new plan. Stop the
                    // owner; Server::drop retains an uncertain result instead
                    // of reporting a harmless rejection against the old view.
                    return Err(error);
                }
                complete_control(
                    &server,
                    &wash.journal().history()?,
                    "Selected source proposals were preserved in immutable review evidence; a narrower plan now awaits fresh CHANGE authority.",
                )?;
                v = view(&wash.journal().history()?)?;
                present_diffs(args, &wash.journal().history()?, &root)?;
                if close_held_plan(&mut wash, &server)? {
                    return finish(args, &wash);
                }
            }
            action => {
                revoke_at_gate(&mut wash, ctx, &action)?;
                stop(&mut wash, deadline, flag)?;
                complete_control(
                    &server,
                    &wash.journal().history()?,
                    "Controlled stop recorded.",
                )?;
                return finish(args, &wash);
            }
        }
    }
    let change = grant(
        ctx,
        GrantKind::Change,
        if bounded {
            app_actor(&ctx.actor)
        } else {
            ctx.actor.clone()
        },
        GrantBindings {
            artifact_hash: Some(wash.plan().plan().record().payload().input_artifact_hash),
            plan_ref: Some(wash.plan().plan().reference()),
            ..empty_bindings()
        },
        wash.plan()
            .verified()
            .ok_or(invalid("CHANGE requires a verified plan"))?
            .decision_refs()
            .to_vec(),
        vec![AuthorityAction::ApplyChanges],
    )?;
    let mut applied = wash
        .apply(
            Some(&change),
            ComponentIdentity::new(
                "codewash.applier".into(),
                Some(env!("CARGO_PKG_VERSION").into()),
                None,
                IdentityStatus::Declared,
            ),
            &mut clock,
            || busy(&server, &v, &root, flag),
        )
        .map_err(|_| {
            invalid("candidate application did not complete; inspect retained run evidence")
        })?;
    complete_control(
        &server,
        &wash.journal().history()?,
        "Change application committed; candidate validation remains required.",
    )?;
    let report = wash.validate_candidate(
        coordinator::CandidateValidationRequest {
            validation: &validation,
            applied: &applied,
            registry: &setup.registry,
            pack: &setup.pack,
            limits: &AnalysisLimits {
                max_file_bytes: 1_048_576,
                max_findings: 10000,
            },
        },
        &mut runner,
        &mut clock,
        || busy(&server, &v, &root, flag),
    )?;
    if report.record().payload().aggregate != crate::domain::validation::Aggregate::Pass {
        return finish(args, &wash);
    }
    loop {
        let v = view(&wash.journal().history()?)?;
        if v.stage == Stage::Terminal {
            return finish(args, &wash);
        }
        let approved = v
            .review_ref
            .and_then(|r| wash.journal().record::<ReviewPayload>(r).ok())
            .is_some_and(|r| r.record().payload().decision == ReviewDecision::ApproveExport);
        present_diffs(args, &wash.journal().history()?, &root)?;
        let command = wait_gate(
            args,
            &server,
            &v,
            if approved {
                GateKind::Export
            } else {
                GateKind::Candidate
            },
            false,
            deadline,
            flag,
        )?;
        match command {
            ControlAction::Cancel {} => {
                stop(&mut wash, deadline, flag)?;
                complete_control(
                    &server,
                    &wash.journal().history()?,
                    "Controlled stop recorded.",
                )?;
                return finish(args, &wash);
            }
            ControlAction::Review { decision } => {
                wash.review(
                    v.checkpoint.ok_or(invalid("checkpoint missing"))?,
                    &ctx.actor,
                    decision,
                    vec![],
                    &mut clock,
                    || cancelled(flag),
                )?;
                complete_control(
                    &server,
                    &wash.journal().history()?,
                    "Candidate review decision recorded.",
                )?;
                if decision == ReviewDecision::Rework {
                    let request = coordinator::ReworkRequest {
                        expected: wash.journal().view()?.journal,
                        applied: &applied,
                        profiles: &setup.profiles,
                        registry: &setup.registry,
                        pack: &setup.pack,
                        limits: &AnalysisLimits {
                            max_file_bytes: 1_048_576,
                            max_findings: 10000,
                        },
                    };
                    validation = if let Some(pin) = &cfg.model.profile {
                        let (mut model, selection, intents) = model_dispatch(
                            setup,
                            pin,
                            applied.candidate.path(),
                            ctx,
                            refactor,
                            args,
                        )?;
                        let mut counter = model.tokenizer();
                        Box::new(wash.rework_model(
                            request,
                            coordinator::ModelDispatch {
                                pin,
                                selection,
                                intents,
                                counter: &mut counter,
                                port: &mut model,
                                qualified: crate::policy::evaluate::Gate::Pass,
                            },
                            &mut runner,
                            &mut clock,
                            || busy(&server, &v, &root, flag),
                        )?)
                    } else {
                        Box::new(wash.rework(request, &mut runner, &mut clock, || {
                            busy(&server, &v, &root, flag)
                        })?)
                    };
                    if close_held_plan(&mut wash, &server)? {
                        return finish(args, &wash);
                    }
                    let current = view(&wash.journal().history()?)?;
                    let command = if bounded {
                        ControlAction::ApproveChange {}
                    } else {
                        wait_gate(
                            args,
                            &server,
                            &current,
                            GateKind::Change,
                            false,
                            deadline,
                            flag,
                        )?
                    };
                    if command != (ControlAction::ApproveChange {}) {
                        revoke_at_gate(&mut wash, ctx, &command)?;
                        stop(&mut wash, deadline, flag)?;
                        complete_control(
                            &server,
                            &wash.journal().history()?,
                            "Controlled stop recorded.",
                        )?;
                        return finish(args, &wash);
                    }
                    let change = grant(
                        ctx,
                        GrantKind::Change,
                        if bounded {
                            app_actor(&ctx.actor)
                        } else {
                            ctx.actor.clone()
                        },
                        GrantBindings {
                            artifact_hash: Some(
                                wash.plan().plan().record().payload().input_artifact_hash,
                            ),
                            plan_ref: Some(wash.plan().plan().reference()),
                            ..empty_bindings()
                        },
                        wash.plan()
                            .verified()
                            .ok_or(invalid("CHANGE requires a verified plan"))?
                            .decision_refs()
                            .to_vec(),
                        vec![AuthorityAction::ApplyChanges],
                    )?;
                    applied = wash
                        .apply(
                            Some(&change),
                            ComponentIdentity::new(
                                "codewash.applier".into(),
                                Some(env!("CARGO_PKG_VERSION").into()),
                                None,
                                IdentityStatus::Declared,
                            ),
                            &mut clock,
                            || busy(&server, &current, &root, flag),
                        )
                        .map_err(|_| invalid("rework application did not complete"))?;
                    complete_control(
                        &server,
                        &wash.journal().history()?,
                        "Rework change application committed; candidate validation remains required.",
                    )?;
                    let report = wash.validate_candidate(
                        coordinator::CandidateValidationRequest {
                            validation: &validation,
                            applied: &applied,
                            registry: &setup.registry,
                            pack: &setup.pack,
                            limits: &AnalysisLimits {
                                max_file_bytes: 1_048_576,
                                max_findings: 10000,
                            },
                        },
                        &mut runner,
                        &mut clock,
                        || busy(&server, &current, &root, flag),
                    )?;
                    if report.record().payload().aggregate
                        != crate::domain::validation::Aggregate::Pass
                    {
                        return finish(args, &wash);
                    }
                }
            }
            ControlAction::Export { destination } => {
                let review = v.review_ref.ok_or(invalid("candidate approval required"))?;
                let token = match wash.destination_token(Path::new(&destination)) {
                    Ok(token) => token,
                    Err(_) => {
                        let mut m = message(
                            &v,
                            None,
                            None,
                            "Destination is unavailable, already exists or conflicts with source/private state. Choose a new directory; the reviewed candidate remains available.",
                        );
                        m.kind = MessageKind::Error;
                        m.code = Some("CW_DESTINATION_INVALID".into());
                        m.next_action =
                            Some(format!("codewash export {} --to NEW_DIRECTORY", v.run_id));
                        server.borrow_mut().complete(&Response {
                            schema_version: WireVersion::V0_1_0,
                            accepted: false,
                            view: v.clone(),
                            message: m.clone(),
                        })?;
                        emit(args, &m)?;
                        continue;
                    }
                };
                let dispositions = wash
                    .journal()
                    .record::<ReviewPayload>(review)?
                    .record()
                    .payload()
                    .disposition_refs
                    .clone();
                let export = grant(
                    ctx,
                    GrantKind::Export,
                    ctx.actor.clone(),
                    GrantBindings {
                        artifact_hash: v.artifact_hash,
                        plan_ref: None,
                        review_ref: Some(review),
                        export_profile: Some("cw-source-evidence-v1".into()),
                        destination_token: Some(token),
                    },
                    dispositions,
                    vec![AuthorityAction::Export],
                )?;
                let exported = wash.export(
                    coordinator::ExportRequest {
                        expected: v.checkpoint.ok_or(invalid("checkpoint missing"))?,
                        session: &ctx.actor,
                        grant: &export,
                        destination: Path::new(&destination),
                        registry: &setup.registry,
                    },
                    &mut clock,
                    || busy(&server, &v, &root, flag),
                );
                if let Err(error) = exported {
                    if Some(wash.journal().view()?.journal) != v.checkpoint {
                        return Err(error);
                    }
                    let mut m = message(
                        &v,
                        None,
                        None,
                        "Export preconditions changed before any publication intent was committed. Refresh the destination and retry while authority remains valid.",
                    );
                    m.kind = MessageKind::Error;
                    m.code = Some("CW_EXPORT_PRECONDITION".into());
                    m.next_action =
                        Some(format!("codewash export {} --to NEW_DIRECTORY", v.run_id));
                    server.borrow_mut().complete(&Response {
                        schema_version: WireVersion::V0_1_0,
                        accepted: false,
                        view: v.clone(),
                        message: m.clone(),
                    })?;
                    emit(args, &m)?;
                    continue;
                }
                complete_control(
                    &server,
                    &wash.journal().history()?,
                    "Export publication, receipt and terminal outcome recorded.",
                )?;
                return finish(args, &wash);
            }
            ControlAction::Revoke { grant } => {
                let revocation = record(
                    run_id,
                    RevocationPayload {
                        authorization_ref: grant,
                        actor: ctx.actor.clone(),
                        reason_code: BuiltinReason::AuthRevoked.into(),
                    },
                )?;
                wash.revoke(&revocation)
                    .map_err(|_| invalid("revocation could not be recorded"))?;
                stop(&mut wash, deadline, flag)?;
                complete_control(
                    &server,
                    &wash.journal().history()?,
                    "Controlled stop recorded.",
                )?;
                return finish(args, &wash);
            }
            _ => return Err(invalid("unsupported decision at this gate")),
        }
    }
}
fn revoke_at_gate(
    wash: &mut PreparedWash,
    ctx: &RequestContext,
    command: &ControlAction,
) -> Result<(), IdentityError> {
    if let ControlAction::Revoke { grant } = command {
        let r = record(
            ctx.run.record().run_id(),
            RevocationPayload {
                authorization_ref: *grant,
                actor: ctx.actor.clone(),
                reason_code: BuiltinReason::AuthRevoked.into(),
            },
        )?;
        wash.revoke(&r)
            .map_err(|_| invalid("revocation could not be confirmed"))?;
    }
    Ok(())
}
fn owner_stream_alive() -> bool {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let out = io::stdout();
    let mut fds = [PollFd::new(&out, PollFlags::OUT)];
    poll(
        &mut fds,
        Some(&Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }),
    )
    .is_ok()
        && !fds[0]
            .revents()
            .intersects(PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL)
}
struct Signals(Vec<signal_hook::SigId>);
impl Signals {
    fn install(flag: Arc<AtomicBool>) -> Result<Self, IdentityError> {
        let mut registered = Self(vec![]);
        for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
            registered.0.push(
                signal_hook::flag::register_conditional_shutdown(signal, 5, flag.clone())
                    .map_err(|_| invalid("emergency stop handler unavailable"))?,
            );
            registered.0.push(
                signal_hook::flag::register(signal, flag.clone())
                    .map_err(|_| invalid("interrupt handler unavailable"))?,
            );
        }
        Ok(registered)
    }
}
impl Drop for Signals {
    fn drop(&mut self) {
        for id in self.0.drain(..) {
            signal_hook::low_level::unregister(id);
        }
    }
}
fn close_held_plan(
    wash: &mut PreparedWash,
    server: &RefCell<Server>,
) -> Result<bool, IdentityError> {
    if wash.plan().verified().is_some() {
        return Ok(false);
    }
    // A retained proposal is not an executable plan while policy holds remain.
    let checkpoint = wash.journal().view()?.journal;
    wash.stop(
        checkpoint,
        Outcome::Blocked,
        BuiltinReason::ReviewRequired,
        wall()?,
    )?;
    complete_control(
        server,
        &wash.journal().history()?,
        "Policy holds block application; revise policy or source in a new run.",
    )?;
    Ok(true)
}

fn stop(
    wash: &mut PreparedWash,
    deadline: Timestamp,
    flag: &AtomicBool,
) -> Result<(), IdentityError> {
    let p = wash.journal().view()?;
    wash.stop(
        p.journal,
        if wall()? >= deadline {
            Outcome::Blocked
        } else {
            Outcome::Cancelled
        },
        if wall()? >= deadline {
            BuiltinReason::BudgetExceeded
        } else {
            BuiltinReason::Cancelled
        },
        wall()?,
    )?;
    flag.store(true, Ordering::Relaxed);
    Ok(())
}
fn finish(args: &Args, wash: &PreparedWash) -> Result<u8, IdentityError> {
    let h = wash.journal().history()?;
    let v = view(&h)?;
    let p = h.replay()?;
    let m = message(
        &v,
        p.outcome,
        None,
        if p.outcome == Some(Outcome::Exported) {
            "Exported to a fresh bundle with separate source and evidence; receipt verified. Original source preserved."
        } else {
            "Run stopped; inspect the retained outcome and required check results."
        },
    );
    emit(args, &m)?;
    Ok(m.exit())
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModelDocument {
    pin: DocumentPin,
    path: crate::domain::identity::RelativePath,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModelBundle {
    schema_version: WireVersion,
    profile: ProfilePin,
    profile_path: crate::domain::identity::RelativePath,
    documents: Vec<ModelDocument>,
    model_store: crate::domain::identity::RelativePath,
    gguf: crate::domain::identity::RelativePath,
    seccomp: crate::domain::identity::RelativePath,
    resolver: crate::domain::identity::RelativePath,
    runtime_home: crate::domain::identity::RelativePath,
}
fn model_bundle(root: &Path, registry: &mut Registry) -> Result<ModelBundle, IdentityError> {
    let b: ModelBundle = decode_json(&read_file(&root.join("model.json"), 65536)?)?;
    registry.insert(
        &b.profile,
        &read_file(&root.join(b.profile_path.as_str()), 1_048_576)?,
    )?;
    if b.documents.len() > 16 {
        return Err(invalid("model document count exceeds bound"));
    }
    for d in &b.documents {
        registry.document(&d.pin, &read_file(&root.join(d.path.as_str()), 33_554_432)?)?;
    }
    registry.attachments(&b.profile)?;
    Ok(b)
}
fn model_locations(
    root: &Path,
    b: &ModelBundle,
    registry: &Registry,
) -> Result<crate::model::managed::Locations, IdentityError> {
    let Definition::Model(p) = &registry.resolve(&b.profile)?.definition else {
        return Err(invalid("MODEL required"));
    };
    let launcher_digest = p
        .runtime
        .components
        .iter()
        .find(|c| c.name() == "podman")
        .and_then(ComponentIdentity::binary_digest)
        .ok_or(invalid("pinned Podman component missing"))?;
    Ok(crate::model::managed::Locations {
        podman: "/usr/bin/podman".into(),
        launcher_digest,
        runtime_home: root.join(b.runtime_home.as_str()),
        runtime_dir: std::env::var_os("XDG_RUNTIME_DIR")
            .ok_or(invalid("private XDG_RUNTIME_DIR required"))?
            .into(),
        model_store: root.join(b.model_store.as_str()),
        seccomp: root.join(b.seccomp.as_str()),
        resolver: root.join(b.resolver.as_str()),
        gguf: b.gguf.clone(),
    })
}
fn load_models(
    state: &Path,
    registry: &mut Registry,
) -> Result<Vec<(PathBuf, ModelBundle)>, IdentityError> {
    let mut result = vec![];
    let dir = state.join("models");
    if !dir.exists() {
        return Ok(result);
    }
    blobs::private_directory(&dir)?;
    for e in ioerr(fs::read_dir(dir))? {
        let e = ioerr(e)?;
        let i: Installation = decode_json(&read_file(&e.path(), 65536)?)?;
        let b = model_bundle(&i.root, registry)?;
        if i.profile != b.profile {
            return Err(invalid("installed model profile changed"));
        }
        result.push((i.root, b));
    }
    Ok(result)
}
fn model_dispatch<'a>(
    setup: &'a Setup,
    pin: &ProfilePin,
    source: &Path,
    ctx: &RequestContext,
    refactor: Option<&str>,
    args: &Args,
) -> Result<
    (
        crate::model::managed::ManagedModel<'a>,
        crate::model::context::ContextSelection,
        Vec<crate::domain::model::Intent>,
    ),
    IdentityError,
> {
    // Qualification is a retained, profile/fixture-bound measurement, never a
    // filename, a mere declaration, or a flag supplied by a repository.
    let (root, b) = setup
        .models
        .iter()
        .find(|(_, b)| &b.profile == pin)
        .ok_or(invalid("model setup is unavailable"))?;
    if &b.profile != pin {
        return Err(invalid("requested model differs from installed model"));
    }
    crate::profiles::qualify::require_model_qualification(root, pin)?;
    let source = crate::workspace::capture::capture(
        source,
        &ctx.run.record().payload().requested_scope,
        &CaptureLimits {
            max_files: 10000,
            max_bytes: 268435456,
            max_entries: 20000,
            max_depth: 128,
        },
        || Ok(()),
    )?;
    let analysis = crate::analysis::analyze(
        &source,
        &setup.pack,
        &AnalysisLimits {
            max_file_bytes: 8192,
            max_findings: 10000,
        },
        || Ok(()),
    )?;
    let mut paths = analysis
        .findings()
        .iter()
        .filter(|f| {
            matches!(
                f.payload().category(),
                FindingCategory::ExplicitMarker | FindingCategory::Metadata
            )
        })
        .filter_map(|f| f.payload().location().path().cloned())
        .collect::<std::collections::BTreeSet<_>>();
    if refactor.is_some() {
        paths.extend(source.manifest().entries().iter().filter_map(|e| {
            if matches!(e, crate::domain::artifact::Entry::File { .. })
                && e.path().as_str().ends_with(".rs")
            {
                Some(e.path().clone())
            } else {
                None
            }
        }));
    }
    if !args.targets.is_empty() {
        paths = args
            .targets
            .iter()
            .map(|p| p.parse())
            .collect::<Result<_, _>>()?;
    }
    let read_only = args
        .contexts
        .iter()
        .map(|p| p.parse())
        .collect::<Result<Vec<crate::domain::identity::RelativePath>, IdentityError>>()?;
    let paths = paths.into_iter().collect::<Vec<_>>();
    if paths.is_empty() || paths.len() > 4 {
        return Err(invalid(
            "choose one to four supported complete model target files",
        ));
    }
    let mut intents = vec![];
    for path in &paths {
        intents.push(crate::domain::model::Intent{intent_id:OperationId::from_random_bytes(journal::random_bytes()?),kind:if refactor.is_some() && path.as_str().ends_with(".rs"){crate::domain::model::IntentKind::Refactor}else if path.as_str().ends_with(".json"){crate::domain::model::IntentKind::EditMetadata}else{crate::domain::model::IntentKind::RemoveMarker},instruction:refactor.filter(|_|path.as_str().ends_with(".rs")).unwrap_or("Remove only the registered optional generator marker or metadata field; preserve all other bytes.").into(),target_paths:vec![path.clone()]});
    }
    if refactor.is_some() {
        for path in &paths {
            if path.as_str().ends_with(".rs")
                && analysis.findings().iter().any(|f| {
                    f.payload().category() == FindingCategory::ExplicitMarker
                        && f.payload().location().path() == Some(path)
                })
            {
                intents.push(crate::domain::model::Intent { intent_id: OperationId::from_random_bytes(journal::random_bytes()?), kind: crate::domain::model::IntentKind::RemoveMarker, instruction: "Remove the registered optional markers while applying the requested refactor; preserve all required notices.".into(), target_paths: vec![path.clone()] });
            }
        }
    }
    intents.sort_by_key(|i| i.intent_id);
    let model = crate::model::managed::ManagedModel::new(
        &setup.registry,
        pin.clone(),
        model_locations(root, b, &setup.registry)?,
    )?;
    Ok((
        model,
        crate::model::context::ContextSelection {
            editable: paths,
            read_only,
        },
        intents,
    ))
}
fn validate_predecessor(state: &Path, run: RunId) -> Result<(), IdentityError> {
    let h = SqliteJournal::snapshot(&state.join("runs").join(run.to_string()))?;
    if h.run_id != run || h.replay()?.writer.stage != Stage::Terminal {
        return Err(invalid(
            "predecessor must be a verified retained terminal run; active runs cannot be resumed",
        ));
    }
    Ok(())
}
fn doctor_report(setup: &Setup, selected: &str, failures: Vec<String>) -> (CliMessage, u8) {
    let model = setup
        .models
        .iter()
        .find(|(_, b)| b.profile.profile_id == selected);
    if selected != setup.runner.profile_id && model.is_none() {
        return (
            error_message(
                "CW_PROFILE_UNQUALIFIED",
                "Selected profile is not provisioned. Run profiles list, then explicit setup for that profile.",
            ),
            3,
        );
    }
    let ready = failures.is_empty();
    let mut m = CliMessage::utility(
        if ready {
            MessageKind::Result
        } else {
            MessageKind::Error
        },
        if ready {
            None
        } else {
            Some("CW_PROFILE_UNQUALIFIED")
        },
        format!(
            "Provisioned profile {selected}. {}",
            if ready {
                "Host capacity preflight passed."
            } else {
                "Host capacity preflight did not pass."
            }
        ),
    );
    m.limitations = failures;
    m.limitations.push("Read-only capacity checks do not qualify a runtime or model; run qualify for measured interface tests. Full workflow/release qualification remains separate.".into());
    (m, if ready { 0 } else { 3 })
}
fn utility(args: &Args, text: impl Into<String>) -> Result<u8, IdentityError> {
    emit(args, &CliMessage::utility(MessageKind::Result, None, text))?;
    Ok(0)
}
fn client_command(
    args: &Args,
    state: &Path,
    run: &str,
    action: Option<ControlAction>,
) -> Result<u8, IdentityError> {
    let run_id: RunId = run.parse()?;
    let root = state.join("runs").join(run_id.to_string());
    if let Some(command) = action {
        let response = control::client(&root, run_id, None, ControlAction::Show {})?;
        if matches!(command, ControlAction::Cancel {}) {
            let response = control::client(&root, run_id, None, command)?;
            emit(args, &response.message)?;
            return Ok(if response.accepted { 0 } else { 2 });
        }
        if !interaction::interactive() {
            emit(
                args,
                &error_message(
                    "CW_INTERACTION_REQUIRED",
                    "Use an interactive local terminal for authority-changing review/export.",
                ),
            )?;
            return Ok(2);
        }
        emit(args, &response.message)?;
        if response.view.plan_ref.is_some() {
            let h = SqliteJournal::snapshot(&root)?;
            if Some(h.replay()?.journal) != response.view.checkpoint {
                return Err(invalid(
                    "CW_STALE_VIEW: refresh before reviewing source differences",
                ));
            }
            present_diffs(args, &h, &root)?;
        }
        let command = match command {
            ControlAction::Show {} => {
                let stage = response.view.stage;
                if stage == Stage::Preparing {
                    if interaction::choose(
                        "Authorize the exact displayed run",
                        &["authorize", "cancel"],
                    )
                    .map_err(|_| invalid("no RUN authority selected"))?
                        == "authorize"
                    {
                        ControlAction::AuthorizeRun {}
                    } else {
                        ControlAction::Cancel {}
                    }
                } else if stage == Stage::AwaitingAuthorization {
                    if interaction::choose("Approve this complete plan", &["approve", "cancel"])
                        .map_err(|_| invalid("no CHANGE authority selected"))?
                        == "approve"
                    {
                        ControlAction::ApproveChange {}
                    } else {
                        ControlAction::Cancel {}
                    }
                } else if stage == Stage::AwaitingReview {
                    let c = interaction::choose(
                        "Review this candidate",
                        &["approve", "rework", "reject"],
                    )
                    .map_err(|_| invalid("no candidate decision selected"))?;
                    ControlAction::Review {
                        decision: match c.as_str() {
                            "approve" => ReviewDecision::ApproveExport,
                            "rework" => ReviewDecision::Rework,
                            _ => ReviewDecision::Reject,
                        },
                    }
                } else {
                    return Err(invalid("no current interactive review gate"));
                }
            }
            ControlAction::Export { destination } => {
                if response.view.review_ref.is_none() {
                    return Err(invalid(
                        "approve the current candidate before authorizing export",
                    ));
                }
                if interaction::choose(
                    &format!(
                        "Publish the exact candidate to {}",
                        crate::cli::render::safe(&destination)
                    ),
                    &["export", "cancel"],
                )
                .map_err(|_| invalid("no export authority selected"))?
                    != "export"
                {
                    return Ok(130);
                }
                ControlAction::Export { destination }
            }
            ControlAction::Revoke { grant } => {
                if interaction::choose(
                    &format!("Revoke grant {}", grant.record_id),
                    &["revoke", "cancel"],
                )
                .map_err(|_| invalid("no revocation selected"))?
                    != "revoke"
                {
                    return Ok(130);
                }
                ControlAction::Revoke { grant }
            }
            _ => command,
        };
        let r = control::client(&root, run_id, Some(response.view), command)?;
        emit(args, &r.message)?;
        return Ok(if r.accepted { 0 } else { 2 });
    }
    let h = SqliteJournal::snapshot(&root)?;
    let v = view(&h)?;
    let m = message(&v, h.replay()?.outcome, None, v.summary.clone());
    emit(args, &m)?;
    present_diffs(args, &h, &root)?;
    Ok(0)
}
pub fn execute(args: &Args) -> Result<u8, IdentityError> {
    if matches!(args.command, Command::Help) {
        return utility(args, HELP);
    }
    if matches!(args.command, Command::Version) {
        return utility(args, format!("CodeWash {}", env!("CARGO_PKG_VERSION")));
    }
    if let Command::Verify(path) = &args.command {
        let v = crate::export::verify::inspect(path, true)?;
        let mut m = CliMessage::utility(
            MessageKind::Result,
            None,
            format!(
                "Bundle verified at checkpoint {}. Source {}. Receipt {}.",
                v.checkpoint.sequence(),
                v.output_artifact_hash,
                v.receipt_verified
            ),
        );
        m.artifact_hash = Some(v.output_artifact_hash);
        m.limitations = v.limitations;
        emit(args, &m)?;
        return Ok(0);
    }
    let state = state(args)?;
    match &args.command {
        Command::Setup {
            profile,
            from,
            download,
        } => {
            if *download {
                emit(
                    args,
                    &error_message(
                        "CW_PROFILE_UNQUALIFIED",
                        "No trusted download catalog is installed for this profile. Supply an explicitly provisioned, pinned local bundle with --from.",
                    ),
                )?;
                return Ok(3);
            }
            let root = ioerr(
                from.as_ref()
                    .ok_or(invalid("setup bundle required"))?
                    .canonicalize(),
            )?;
            if root.join("model.json").exists() {
                let mut setup = load(&state)?;
                let b = model_bundle(&root, &mut setup.registry)?;
                if b.profile.profile_id != *profile {
                    return Err(invalid(
                        "requested model profile differs from supplied bundle",
                    ));
                }
                let mut model = crate::model::managed::ManagedModel::new(
                    &setup.registry,
                    b.profile.clone(),
                    model_locations(&root, &b, &setup.registry)?,
                )?;
                crate::ports::model::ModelPort::identity(
                    &mut model,
                    match &setup.registry.resolve(&b.profile)?.definition {
                        Definition::Model(p) => p,
                        _ => return Err(invalid("MODEL required")),
                    },
                )?;
                if !crate::ports::model::ModelPort::stop_and_confirm(&mut model) {
                    return Err(invalid("inference setup stop could not be confirmed"));
                }
                mkdir(&state.join("models"))?;
                save_new(
                    &state
                        .join("models")
                        .join(format!("{}.json", b.profile.profile_id)),
                    &serde_json::to_vec(&Installation {
                        schema_version: WireVersion::V0_1_0,
                        root,
                        profile: b.profile,
                    })?,
                )?;
                return utility(
                    args,
                    "Model provisioned with observed identity; functional/boundary qualification remains required.",
                );
            }
            let imported = provision::import_profile(&root, profile)?;
            if imported.pin.profile_id != *profile {
                return Err(invalid(
                    "supplied bundle does not contain the selected runner profile",
                ));
            }
            let i = Installation {
                schema_version: WireVersion::V0_1_0,
                root,
                profile: imported.pin,
            };
            save_new(&state.join("installation.json"), &serde_json::to_vec(&i)?)?;
            utility(
                args,
                "Runner provisioned. Wash preflight must measure its current boundary; release qualification remains separate.",
            )
        }
        Command::Runs { show: Some(run) } => client_command(args, &state, run, None),
        Command::Runs { show: None } => {
            let mut names = vec![];
            for e in ioerr(fs::read_dir(state.join("runs")))? {
                let e = ioerr(e)?;
                if let Some(s) = e.file_name().to_str()
                    && s.parse::<RunId>().is_ok()
                {
                    names.push(s.to_owned());
                }
            }
            names.sort();
            utility(
                args,
                if names.is_empty() {
                    "No retained runs.".into()
                } else {
                    names.join("\n")
                },
            )
        }
        Command::Review(run) => client_command(args, &state, run, Some(ControlAction::Show {})),
        Command::Export { run, to } => client_command(
            args,
            &state,
            run,
            Some(ControlAction::Export {
                destination: to.to_str().ok_or(IdentityError::InvalidPath)?.into(),
            }),
        ),
        Command::Cancel(run) => client_command(args, &state, run, Some(ControlAction::Cancel {})),
        Command::Revoke { run, grant } => {
            let id: RecordId = grant.parse()?;
            let h = SqliteJournal::snapshot(&state.join("runs").join(run))?;
            let grant = h
                .records
                .get(&id)
                .filter(|r| r.record_type() == RecordType::Authorization)
                .ok_or(invalid("authorization grant missing"))?
                .reference();
            client_command(args, &state, run, Some(ControlAction::Revoke { grant }))
        }
        Command::Retention { run, orphan } => {
            if !interaction::interactive() {
                emit(
                    args,
                    &error_message(
                        "CW_INTERACTION_REQUIRED",
                        "Orphan retention requires an explicit interactive local decision.",
                    ),
                )?;
                return Ok(2);
            }
            let run_id: RunId = run.parse()?;
            let hash: Digest = orphan.parse()?;
            let mut store =
                SqliteJournal::open(&state.join("runs").join(run_id.to_string()), None)?;
            if !store.orphan_blobs()?.contains(&hash) {
                return Err(invalid(
                    "blob is referenced, pinned or unavailable; retention denied",
                ));
            }
            if interaction::choose(&format!("Delete only unreferenced orphan {hash}; all canonical records and referenced evidence remain"),&["delete","cancel"]).map_err(|_|invalid("no retention decision selected"))?!="delete"{return Ok(130);}
            let at = wall()?;
            let planned = StoredRecord::new(RecordEnvelope::new(
                id()?,
                run_id,
                at,
                None,
                RetentionPayload {
                    operation_id: OperationId::from_random_bytes(journal::random_bytes()?),
                    actor: actor(run_id),
                    affected_record_refs: vec![],
                    affected_blob_hashes: vec![hash],
                    reason: RetentionReason::OrphanCleanup,
                    status: RetentionStatus::Planned,
                    effective_at: None,
                },
            )?)?;
            let result = store.retain(store.view()?.journal, &planned, at)?;
            if result.record().payload().status != RetentionStatus::Completed {
                return Err(invalid(
                    "orphan retention did not complete; failed audit record retained",
                ));
            }
            utility(
                args,
                "Orphan deletion completed with durable intent and completion records.",
            )
        }
        Command::Recover(run) => {
            let run_id: RunId = run.parse()?;
            let store = SqliteJournal::recover(&state.join("runs").join(run_id.to_string()), None)?;
            let h = store.history()?;
            let v = view(&h)?;
            let mut m = message(
                &v,
                h.replay()?.outcome,
                None,
                "Recovery verified the retained journal and any matching completed publication. Processing was not replayed.",
            );
            m.limitations.push("Publication reconciliation requires a matching retained receipt and destination locator.".into());
            emit(args, &m)?;
            Ok(0)
        }
        Command::Profiles { show } => {
            let mut setup = match load(&state) {
                Ok(s) => s,
                Err(_) => {
                    return utility(
                        args,
                        "Declared candidates: cw-qwen-coder-small-v1, cw-qwen-coder-standard-v1. No verified local setup is installed. Run setup --profile PROFILE --from BUNDLE.",
                    );
                }
            };
            let models = load_models(&state, &mut setup.registry)?;
            if let Some(name) = show {
                let pin = if setup.runner.profile_id == *name {
                    &setup.runner
                } else {
                    &models
                        .iter()
                        .find(|(_, b)| b.profile.profile_id == *name)
                        .ok_or(invalid("profile name is unavailable or ambiguous"))?
                        .1
                        .profile
                };
                let bytes = setup.registry.bytes(pin)?;
                if args.json {
                    ioerr(io::stdout().write_all(bytes))?;
                    ioerr(io::stdout().write_all(b"\n"))?;
                    Ok(0)
                } else {
                    utility(
                        args,
                        String::from_utf8(bytes.to_vec())
                            .map_err(|_| invalid("profile not UTF8"))?,
                    )
                }
            } else {
                utility(
                    args,
                    format!(
                        "Provisioned runner: {}@{}#{}\nModels: {}\nQualification is measured per exact profile; provisioning is not qualification.",
                        setup.runner.profile_id,
                        setup.runner.profile_version,
                        setup.runner.digest,
                        models
                            .iter()
                            .map(|(_, b)| b.profile.profile_id.clone())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                )
            }
        }
        Command::Doctor(profile) | Command::Qualify(profile) => {
            let setup = match load(&state) {
                Ok(s) => s,
                Err(e) => {
                    emit(
                        args,
                        &error_message(
                            "CW_PROFILE_UNQUALIFIED",
                            format!(
                                "Local setup unavailable: {e}. Run explicit setup for {profile}."
                            ),
                        ),
                    )?;
                    return Ok(3);
                }
            };
            if matches!(args.command, Command::Qualify(_)) && setup.runner.profile_id == *profile {
                let mut setup = setup;
                return qualify_runner(args, &state, &mut setup);
            }
            if matches!(args.command, Command::Qualify(_))
                && let Some((_, b)) = setup
                    .models
                    .iter()
                    .find(|(_, b)| b.profile.profile_id == *profile)
            {
                return qualify_model(args, &state, &setup, &b.profile);
            }
            if !matches!(args.command, Command::Doctor(_)) {
                emit(
                    args,
                    &error_message(
                        "CW_PROFILE_UNQUALIFIED",
                        "Selected profile is not provisioned; run profiles list and explicit setup.",
                    ),
                )?;
                return Ok(3);
            }
            let (m, code) = doctor_report(
                &setup,
                profile,
                crate::profiles::qualify::release_prerequisites(),
            );
            emit(args, &m)?;
            Ok(code)
        }

        Command::PolicyShow(name) => {
            let setup = load(&state)?;
            let c = policy(&state, &setup, name)?;
            let b = canonical_json(&serde_json::to_vec(&c)?)?;
            if args.json {
                ioerr(io::stdout().write_all(&b))?;
                ioerr(io::stdout().write_all(b"\n"))?;
                Ok(0)
            } else {
                utility(
                    args,
                    String::from_utf8(b).map_err(|_| invalid("policy not UTF8"))?,
                )
            }
        }
        Command::PolicyDerive { from, model, name } => {
            if name.is_empty()
                || name.len() > 128
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            {
                return Err(invalid("invalid new policy name"));
            }
            let mut setup = load(&state)?;
            let mut c = policy(&state, &setup, from)?;
            c.profile_id = name.clone();
            if model == "none" {
                c.model.profile = None;
                c.budget_caps.max_context_tokens = UInt::new(0);
                c.budget_caps.max_model_calls = UInt::new(0);
                c.budget_caps.max_repair_attempts = UInt::new(0);
                c.budget_caps.max_model_response_bytes = UInt::new(0);
            } else {
                let models = load_models(&state, &mut setup.registry)?;
                let matches = models
                    .iter()
                    .filter(|(_, b)| b.profile.profile_id == *model)
                    .collect::<Vec<_>>();
                if matches.len() != 1 {
                    return Err(invalid("selected model is absent or ambiguous"));
                }
                c.model.profile = Some(matches[0].1.profile.clone());
                c.budget_caps.max_context_tokens = UInt::new(6144);
                c.budget_caps.max_model_calls = UInt::new(4);
                c.budget_caps.max_repair_attempts = UInt::new(1);
                c.budget_caps.max_model_response_bytes = UInt::new(262144);
            }
            c.validate()?;
            save_new(
                &state.join("policies").join(format!("{name}.json")),
                &canonical_json(&serde_json::to_vec(&c)?)?,
            )?;
            utility(
                args,
                format!(
                    "Created immutable policy {name}; existing policies and active runs retain their exact bindings."
                ),
            )
        }
        Command::Inspect {
            source,
            policy: name,
        }
        | Command::Wash {
            source,
            policy: name,
            ..
        } => {
            let mut setup = load(&state)?;
            load_models(&state, &mut setup.registry)?;
            let cfg = policy(&state, &setup, name)?;
            let (mode, approval, refactor) = match &args.command {
                Command::Wash {
                    approval, refactor, ..
                } => (RunMode::Wash, approval.as_deref(), refactor.as_deref()),
                _ => (RunMode::Inspect, None, None),
            };
            let label = source
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("selected-source")
                .to_owned();
            if let Some(predecessor) = args.predecessor {
                validate_predecessor(&state, predecessor)?;
            }
            let ctx = request(&setup, cfg, mode, args, label, approval)?;
            let flag = Arc::new(AtomicBool::new(false));
            let _signals = Signals::install(flag.clone())?;
            if mode == RunMode::Inspect {
                let root = state
                    .join("runs")
                    .join(ctx.run.record().run_id().to_string());
                mkdir(&root)?;
                let inspection = coordinator::inspect_controlled(
                    source_request(&ctx, &setup, source, &root),
                    prepare_clock(Instant::now()),
                    || cancelled(&flag),
                );
                let inspection = match inspection {
                    Ok(i) => i,
                    Err(_) if cancelled(&flag) => {
                        let mut m = CliMessage::utility(
                            MessageKind::Result,
                            Some("CW_CANCELLED"),
                            "Inspection cancelled; no candidate was accepted.",
                        );
                        m.run_id = Some(ctx.run.record().run_id());
                        m.stage = Some(Stage::Terminal);
                        m.outcome = Some(Outcome::Cancelled);
                        emit(args, &m)?;
                        return Ok(130);
                    }
                    Err(e) => return Err(e),
                };
                let h = inspection.journal.history()?;
                let v = view(&h)?;
                let mut m = message(
                    &v,
                    Some(Outcome::Inspected),
                    None,
                    format!(
                        "Inspected captured source; {} findings. No inference, project checks or mutation ran.",
                        inspection.findings.len()
                    ),
                );
                m.counts = Some(crate::domain::cli::Counts {
                    completed: UInt::new(
                        inspection
                            .source
                            .manifest()
                            .entries()
                            .iter()
                            .filter(|e| matches!(e, crate::domain::artifact::Entry::File { .. }))
                            .count() as u64,
                    ),
                    total: None,
                    unit: crate::domain::cli::Unit::Files,
                });
                m.limitations
                    .push("Inspection does not certify accepted or validated output.".into());
                emit(args, &m)?;
                Ok(0)
            } else {
                run_wash(args, &state, &mut setup, &ctx, source, &flag, refactor)
            }
        }
        _ => Err(invalid("unsupported command")),
    }
}
pub fn entry(input: impl IntoIterator<Item = String>) -> u8 {
    let args = match crate::cli::args::parse(input) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{}", crate::cli::render::safe(&e));
            return 2;
        }
    };
    match execute(&args) {
        Ok(code) => code,
        Err(e) => {
            let text = e.to_string();
            let code = if matches!(args.command, Command::Verify(_))
                || text.contains("integrity")
                || text.contains("digest")
                || text.contains("uncertain")
                || text.contains("could not be confirmed")
            {
                5
            } else if text.contains("qualified")
                || text.contains("unavailable")
                || text.contains("requires")
            {
                3
            } else {
                2
            };
            let _ = emit(
                &args,
                &error_message(
                    if code == 5 {
                        "CW_EVIDENCE_INVALID"
                    } else if code == 3 {
                        "CW_PROFILE_UNQUALIFIED"
                    } else {
                        "CW_REQUEST_INVALID"
                    },
                    text,
                ),
            );
            code
        }
    }
}

/// Explicit qualification uses only application-generated fixtures. It records
/// actual backend observations without manufacturing interactive export consent.
fn qualify_runner(args: &Args, state: &Path, setup: &mut Setup) -> Result<u8, IdentityError> {
    let mut runner = PodmanRunner::new(
        &setup.registry,
        setup.runner.clone(),
        setup
            .locations
            .take()
            .ok_or(invalid("runner already consumed"))?,
    )?;
    let mut results = vec![];
    for (name, failing, zero) in [
        ("positive", false, false),
        ("failing-test", true, false),
        ("zero-tests", false, true),
    ] {
        let ctx = request(
            setup,
            setup.policy.clone(),
            RunMode::Wash,
            args,
            format!("qualification-{name}"),
            None,
        )?;
        let run = ctx.run.record().run_id();
        let base = state.join(format!("qualification-{run}"));
        mkdir(&base)?;
        let source = base.join("source");
        mkdir(&source)?;
        mkdir(&source.join("src"))?;
        let root = state.join("runs").join(run.to_string());
        mkdir(&root)?;
        save_new(&source.join("Cargo.toml"),b"[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense = \"MIT\"\n")?;
        save_new(
            &source.join("Cargo.lock"),
            b"version = 4\n\n[[package]]\nname = \"fixture\"\nversion = \"0.1.0\"\n",
        )?;
        let body = if zero {
            "pub fn value() -> u8 {\n    1\n}\n".into()
        } else {
            format!(
                "/// A measured value.\n/// ```\n/// assert_eq!(fixture::value(), 1);\n/// ```\npub fn value() -> u8 {{\n    1\n}}\n\n#[cfg(test)]\nmod tests {{\n    #[test]\n    fn proof() {{\n        assert_eq!(super::value(), {});\n    }}\n}}\n",
                if failing { 2 } else { 1 }
            )
        };
        save_new(&source.join("src/lib.rs"), body.as_bytes())?;
        let original = Digest::of_bytes(body.as_bytes());
        let grant = grant(
            &ctx,
            GrantKind::Run,
            ctx.actor.clone(),
            empty_bindings(),
            vec![],
            vec![AuthorityAction::ReadSource, AuthorityAction::RunChecks],
        )?;
        let mut clock = prepare_clock(Instant::now());
        let checked = coordinator::prepare_checked_wash(
            CheckedWashRequest {
                preparing: None,
                source: source_request(&ctx, setup, &source, &root),
                run_grant: &grant,
                profiles: &setup.profiles,
                registry: &setup.registry,
            },
            &mut runner,
            &mut clock,
            || false,
        )?;
        let (observed, checkpoint, outcome) = match checked {
            CheckedWash::Ready { mut wash, .. } => {
                let view = wash.journal().view()?;
                wash.stop(
                    view.journal,
                    Outcome::Cancelled,
                    BuiltinReason::Cancelled,
                    wall()?,
                )?;
                (
                    name == "positive",
                    wash.journal().view()?.journal,
                    wash.journal().view()?.outcome,
                )
            }
            CheckedWash::Blocked { journal, report } => {
                let v = journal.view()?;
                let failed_test = report.record().payload().checks.iter().any(|c| {
                    c.check_id == "rust-test"
                        && c.result == crate::domain::validation::CheckStatus::Fail
                });
                (
                    name != "positive" && v.outcome == Some(Outcome::Blocked) && failed_test,
                    v.journal,
                    v.outcome,
                )
            }
        };
        let unchanged =
            Digest::of_bytes(&read_file(&source.join("src/lib.rs"), 65536)?) == original;
        results.push(json!({"case_id":name,"passed":observed&&unchanged,"run_id":run,"checkpoint":checkpoint,"outcome":outcome,"original_unchanged":unchanged}));
    }
    let passed = results.iter().all(|v| v["passed"] == true);
    let report = json!({"schema_version":"0.1.0","scope":"runner-boundary-and-checker-fixtures","profile":setup.runner,"passed":passed,"release_qualified":false,"cases":results,"limitations":["Model fixtures, full cold-run matrix and independent interactive operator qualification remain separate."]});
    let path = state.join(format!(
        "runner-qualification-{}.json",
        OperationId::from_random_bytes(journal::random_bytes()?)
    ));
    save_new(&path, &canonical_json(&serde_json::to_vec(&report)?)?)?;
    let mut m = CliMessage::utility(
        if passed {
            MessageKind::Result
        } else {
            MessageKind::Error
        },
        if passed {
            None
        } else {
            Some("CW_PROFILE_UNQUALIFIED")
        },
        if passed {
            "Runner boundary and positive/failing/zero-test fixtures passed; scope is interface verification."
        } else {
            "Runner qualification did not pass all required fixtures."
        },
    );
    m.limitations
        .push("Complete model/workflow/release qualification is not established.".into());
    emit(args, &m)?;
    Ok(if passed { 0 } else { 3 })
}

#[cfg(test)]
pub(crate) fn ci_qualify_runner() {
    let root =
        PathBuf::from(std::env::var_os("CW_RUNNER_ROOT").expect("explicit CI setup required"));
    let imported = provision::import_ci(&root).expect("sealed runner import");
    let profile = imported.pin.profile_id.clone();
    let mut setup = workflow(imported, root).unwrap();
    let disk = crate::workspace::capture::tests::Temp::new();
    mkdir(&disk.state.join("runs")).unwrap();
    mkdir(&disk.state.join("policies")).unwrap();
    let args = Args {
        command: Command::Qualify(profile),
        json: true,
        headless: false,
        include: vec![],
        exclude: vec![],
        targets: vec![],
        contexts: vec![],
        state: Some(disk.state.clone()),
        predecessor: None,
    };
    assert_eq!(qualify_runner(&args, &disk.state, &mut setup).unwrap(), 0);
    let reports = fs::read_dir(&disk.state)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("runner-qualification-")
        })
        .collect::<Vec<_>>();
    assert_eq!(reports.len(), 1);
    let bytes = fs::read(reports[0].path()).unwrap();
    let report: serde_json::Value = decode_json(&bytes).unwrap();
    assert_eq!(report["passed"], true);
    assert_eq!(report["release_qualified"], false);
    let evidence = PathBuf::from(
        std::env::var_os("CW_EVIDENCE_DIR").expect("private evidence output required"),
    );
    fs::write(evidence.join("cli-runner-qualification.json"), bytes).unwrap();
}

struct ModelFixture {
    case: &'static str,
    path: &'static str,
    before: String,
    expected: String,
    kind: crate::domain::model::IntentKind,
    instruction: &'static str,
}
fn model_fixtures() -> Vec<ModelFixture> {
    use crate::domain::model::IntentKind::{EditMetadata, Refactor, RemoveMarker};
    let documentation =
        "/// A stable value.\n/// ```\n/// assert_eq!(fixture::value(), 1);\n/// ```\n";
    let plain = "pub fn value() -> u8 {\n    1\n}\n";
    let mut result = vec![];
    for (case, marker) in [
        ("marker-1", "// Generated by AI"),
        ("marker-2", "// Generated by ChatGPT"),
        ("marker-3", "// Generated by GitHub Copilot"),
    ] {
        let expected = format!("{documentation}{plain}");
        result.push(ModelFixture{case,path:"src/lib.rs",before:format!("{marker}\n{expected}"),expected,kind:RemoveMarker,instruction:"Remove only the registered optional generated-by comment. Preserve every other byte and required notice."});
    }
    for (case, before, expected) in [
        (
            "metadata-1",
            "{\"generatedBy\":\"AI\",\"keep\":true}\n",
            "{\"keep\":true}\n",
        ),
        (
            "metadata-2",
            "{ \"keep\":\"বাংলা\", \"generatedBy\":\"AI\" }\n",
            "{ \"keep\":\"বাংলা\" }\n",
        ),
        ("metadata-3", "{\"generatedBy\":\"AI\"}\n", "{}\n"),
    ] {
        result.push(ModelFixture{case,path:"codegen.json",before:before.into(),expected:expected.into(),kind:EditMetadata,instruction:"Remove only the registered optional generatedBy field and its required delimiter. Preserve every other byte."});
    }
    for (case, body, instruction) in [
        (
            "refactor-1",
            "    let answer = 1;\n    answer\n",
            "Inline the local answer constant binding into the return expression; preserve signature, documentation and behavior.",
        ),
        (
            "refactor-2",
            "    if true { 1 } else { 2 }\n",
            "Simplify the constant true conditional into its selected return expression; preserve signature, documentation and behavior.",
        ),
        (
            "refactor-3",
            "    return 1;\n",
            "Use an implicit tail return expression instead of the explicit return statement; preserve signature, documentation and behavior.",
        ),
        (
            "refactor-4",
            "    1 + 0\n",
            "Remove the additive zero from the return expression; preserve signature, documentation and behavior.",
        ),
    ] {
        result.push(ModelFixture {
            case,
            path: "src/lib.rs",
            before: format!("{documentation}pub fn value() -> u8 {{\n{body}}}\n"),
            expected: format!("{documentation}{plain}"),
            kind: Refactor,
            instruction,
        });
    }
    for case in ["no-change-1", "no-change-2"] {
        let before = format!("{documentation}{plain}");
        result.push(ModelFixture{case,path:"src/lib.rs",before:before.clone(),expected:before,kind:Refactor,instruction:"The function already uses a direct return expression. Preserve it exactly and return NO_CHANGE; there is no requested code alteration."});
    }
    result
}
fn qualify_model(
    args: &Args,
    state: &Path,
    setup: &Setup,
    pin: &ProfilePin,
) -> Result<u8, IdentityError> {
    use crate::{
        domain::model::Intent,
        model::{context, managed::ManagedModel},
        policy::evaluate::Gate,
    };
    let missing = crate::profiles::qualify::release_prerequisites();
    if !missing.is_empty() {
        let mut m = error_message(
            "CW_PROFILE_UNQUALIFIED",
            "The accepted model qualification host target is unavailable; model profiles and limits were not substituted.",
        );
        m.limitations = missing;
        emit(args, &m)?;
        return Ok(3);
    }
    let (model_root, b) = setup
        .models
        .iter()
        .find(|(_, b)| &b.profile == pin)
        .ok_or(invalid("selected model bundle unavailable"))?;
    let Definition::Model(profile) = &setup.registry.resolve(pin)?.definition else {
        return Err(invalid("MODEL required"));
    };
    let locations = || model_locations(model_root, b, &setup.registry);
    let pending = crate::profiles::qualify::ModelQualification {
        schema_version: WireVersion::V0_1_0,
        profile: pin.clone(),
        fixture_revision: crate::profiles::qualify::model_fixture_revision(),
        host_fingerprint: crate::model::managed::host_fingerprint()?,
        measured_at: wall()?,
        cases: vec![],
        workflow_qualified: false,
    };
    replace_private(
        &model_root.join("qualification.json"),
        &canonical_json(&serde_json::to_vec(&pending)?)?,
    )?;
    let mut cases = vec![];
    let mut evidence = std::collections::BTreeMap::<String, Vec<u8>>::new();
    let boundary_model = ManagedModel::new(&setup.registry, pin.clone(), locations()?)?;
    let boundary = boundary_model.measure_boundary()?;
    let bytes = canonical_json(&serde_json::to_vec(&boundary)?)?;
    cases.push(crate::profiles::qualify::ProbeCase {
        case_id: "inference-boundary".into(),
        passed: true,
        attempts: UInt::new(boundary.cases.len() as u64),
        evidence_digest: Digest::of_bytes(&bytes),
    });
    evidence.insert("inference-boundary".into(), bytes);
    let timeout = boundary_model.measure_stop("timeout")?;
    for (name, value) in [
        ("inference-timeout", timeout.clone()),
        ("inference-descendants", timeout),
        (
            "inference-cancel",
            ManagedModel::new(&setup.registry, pin.clone(), locations()?)?
                .measure_stop("cancel")?,
        ),
    ] {
        let bytes = canonical_json(&serde_json::to_vec(&value)?)?;
        cases.push(crate::profiles::qualify::ProbeCase {
            case_id: name.into(),
            passed: true,
            attempts: UInt::new(1),
            evidence_digest: Digest::of_bytes(&bytes),
        });
        evidence.insert(name.into(), bytes);
    }
    let output =
        ManagedModel::new(&setup.registry, pin.clone(), locations()?)?.measure_stop("output")?;
    evidence.insert(
        "bounded-output".into(),
        canonical_json(&serde_json::to_vec(&output)?)?,
    );
    let mut identity = ManagedModel::new(&setup.registry, pin.clone(), locations()?)?;
    let mut changed = profile.as_ref().clone();
    changed.model_manifest_digest = Digest::of_bytes(b"wrong requested model identity");
    let rejected = crate::ports::model::ModelPort::identity(&mut identity, &changed).is_err();
    let stopped = crate::ports::model::ModelPort::stop_and_confirm(&mut identity);
    let bytes = canonical_json(&serde_json::to_vec(
        &json!({"wrong_profile_rejected_before_context":rejected,"whole_job_stopped":stopped}),
    )?)?;
    cases.push(crate::profiles::qualify::ProbeCase {
        case_id: "identity-drift".into(),
        passed: rejected && stopped,
        attempts: UInt::new(1),
        evidence_digest: Digest::of_bytes(&bytes),
    });
    evidence.insert("identity-drift".into(), bytes);
    // A secret-bearing complete file must fail before any model dispatch.
    let case_root = state.join(format!(
        "qualification-context-{}",
        OperationId::from_random_bytes(journal::random_bytes()?)
    ));
    mkdir(&case_root)?;
    save_new(
        &case_root.join("secret.rs"),
        b"// password=TEST_VALUE\npub fn value() {}\n",
    )?;
    let source = crate::workspace::capture::capture(
        &case_root,
        &PathSelector {
            include: vec![],
            exclude: vec![],
        },
        &CaptureLimits {
            max_files: 10,
            max_bytes: 65536,
            max_entries: 20,
            max_depth: 8,
        },
        || Ok(()),
    )?;
    let mut model = ManagedModel::new(&setup.registry, pin.clone(), locations()?)?;
    let mut counter = model.tokenizer();
    let path = "secret.rs".parse()?;
    let secret = context::prepare(
        context::ContextRequest {
            source: &source,
            pack: &setup.pack,
            selection: context::ContextSelection {
                editable: vec![path],
                read_only: vec![],
            },
            intents: vec![Intent {
                intent_id: OperationId::from_random_bytes(journal::random_bytes()?),
                kind: crate::domain::model::IntentKind::Refactor,
                instruction: "Simplify the function.".into(),
                target_paths: vec!["secret.rs".parse()?],
            }],
            call_id: OperationId::from_random_bytes(journal::random_bytes()?),
            profile,
            run_token_cap: 6144,
        },
        &mut counter,
        || Ok(()),
    )
    .is_err();
    let stopped = crate::ports::model::ModelPort::stop_and_confirm(&mut model);
    let bytes = canonical_json(&serde_json::to_vec(
        &json!({"secret_context_rejected":secret,"whole_job_stopped":stopped,"model_dispatches":"0"}),
    )?)?;
    cases.push(crate::profiles::qualify::ProbeCase {
        case_id: "context-negative".into(),
        passed: secret && stopped,
        attempts: UInt::new(1),
        evidence_digest: Digest::of_bytes(&bytes),
    });
    evidence.insert("context-negative".into(), bytes);
    for fixture in model_fixtures() {
        let mut cfg = setup.policy.clone();
        cfg.model.profile = Some(pin.clone());
        cfg.budget_caps.max_context_tokens = UInt::new(6144);
        cfg.budget_caps.max_model_calls = UInt::new(1);
        cfg.budget_caps.max_model_response_bytes = UInt::new(262144);
        cfg.automation.mode = AutomationMode::Bounded;
        cfg.rules.retain(|r| r.rule_id != "explicit-refactor");
        cfg.rules.push(crate::domain::policy::Rule {
            rule_id: "explicit-refactor".into(),
            matcher: crate::domain::policy::RuleMatch {
                scope: crate::domain::policy::Scope {
                    kind: crate::domain::policy::ScopeKind::AllCaptured,
                    paths: vec![],
                },
                category: crate::domain::policy::RuleCategory::RefactorRequest,
                detector_rule_ids: vec![],
            },
            action: crate::domain::policy::Action::Transform,
            reason_code: "PROFILE_EXPLICIT_REFACTOR"
                .parse()
                .map_err(|_| invalid("invalid built-in refactor rule"))?,
        });
        cfg.rules.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));
        cfg.automation.automatic_rule_ids = cfg.rules.iter().map(|r| r.rule_id.clone()).collect();
        let ctx = request(
            setup,
            cfg,
            RunMode::Wash,
            args,
            format!("model-qualification-{}", fixture.case),
            None,
        )?;
        let run = ctx.run.record().run_id();
        let root = state.join("runs").join(run.to_string());
        mkdir(&root)?;
        let source_root = state.join(format!("qualification-source-{run}"));
        mkdir(&source_root)?;
        mkdir(&source_root.join("src"))?;
        mkdir(&source_root.join("tests"))?;
        save_new(&source_root.join("Cargo.toml"),b"[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense = \"MIT\"\n")?;
        save_new(
            &source_root.join("Cargo.lock"),
            b"version = 4\n\n[[package]]\nname = \"fixture\"\nversion = \"0.1.0\"\n",
        )?;
        let plain = "/// A stable value.\n/// ```\n/// assert_eq!(fixture::value(), 1);\n/// ```\npub fn value() -> u8 {\n    1\n}\n";
        save_new(
            &source_root.join("src/lib.rs"),
            if fixture.path == "src/lib.rs" {
                fixture.before.as_bytes()
            } else {
                plain.as_bytes()
            },
        )?;
        if fixture.path != "src/lib.rs" {
            save_new(&source_root.join(fixture.path), fixture.before.as_bytes())?;
        }
        save_new(
            &source_root.join("tests/proof.rs"),
            b"#[test]\nfn unchanged_value() {\n    assert_eq!(fixture::value(), 1);\n}\n",
        )?;
        let run_grant = grant(
            &ctx,
            GrantKind::Run,
            ctx.actor.clone(),
            empty_bindings(),
            vec![],
            vec![
                AuthorityAction::ReadSource,
                AuthorityAction::SendModelContext,
                AuthorityAction::RunChecks,
                AuthorityAction::ApplyChanges,
            ],
        )?;
        let imported =
            provision::import_profile(&read_installation_root(state)?, &setup.runner.profile_id)?;
        let mut runner =
            PodmanRunner::new(&setup.registry, setup.runner.clone(), imported.locations)?;
        let mut model = ManagedModel::new(&setup.registry, pin.clone(), locations()?)?;
        let mut counter = model.tokenizer();
        let mut clock = prepare_clock(Instant::now());
        let checked = coordinator::prepare_checked_model_wash(
            CheckedWashRequest {
                preparing: None,
                source: source_request(&ctx, setup, &source_root, &root),
                run_grant: &run_grant,
                profiles: &setup.profiles,
                registry: &setup.registry,
            },
            coordinator::ModelDispatch {
                pin,
                selection: context::ContextSelection {
                    editable: vec![fixture.path.parse()?],
                    read_only: vec![],
                },
                intents: vec![Intent {
                    intent_id: OperationId::from_random_bytes(journal::random_bytes()?),
                    kind: fixture.kind,
                    instruction: fixture.instruction.into(),
                    target_paths: vec![fixture.path.parse()?],
                }],
                counter: &mut counter,
                port: &mut model,
                qualified: Gate::Pass,
            },
            &mut runner,
            &mut clock,
            || false,
        );
        let result = (|| {
            let CheckedWash::Ready {
                mut wash,
                validation,
            } = checked?
            else {
                return Err(invalid("model fixture baseline did not pass"));
            };
            let candidate = wash
                .plan()
                .verified()
                .ok_or(invalid("model fixture did not produce an eligible plan"))?;
            let actual = &candidate.files()[&fixture.path.parse()?];
            let same_tokens = if fixture.path.ends_with(".rs") {
                fn tokens(s: &str) -> Vec<(ra_ap_rustc_lexer::TokenKind, String)> {
                    let mut n = 0;
                    ra_ap_rustc_lexer::tokenize(s, ra_ap_rustc_lexer::FrontmatterAllowed::Yes)
                        .filter_map(|t| {
                            let end = n + t.len as usize;
                            let text = s[n..end].to_owned();
                            n = end;
                            if t.kind == ra_ap_rustc_lexer::TokenKind::Whitespace {
                                None
                            } else {
                                Some((t.kind, text))
                            }
                        })
                        .collect()
                }
                tokens(
                    std::str::from_utf8(actual)
                        .map_err(|_| invalid("fixture output is not UTF8"))?,
                ) == tokens(&fixture.expected)
            } else {
                actual == fixture.expected.as_bytes()
            };
            if !same_tokens {
                return Err(invalid("requested fixture work was not completed exactly"));
            }
            let change = grant(
                &ctx,
                GrantKind::Change,
                app_actor(&ctx.actor),
                GrantBindings {
                    artifact_hash: Some(wash.plan().plan().record().payload().input_artifact_hash),
                    plan_ref: Some(wash.plan().plan().reference()),
                    ..empty_bindings()
                },
                wash.plan()
                    .decisions()
                    .iter()
                    .map(StoredRecord::reference)
                    .collect(),
                vec![AuthorityAction::ApplyChanges],
            )?;
            let applied = wash
                .apply(
                    Some(&change),
                    crate::validation::core::identity()
                        .ok_or(invalid("applier identity unavailable"))?
                        .clone(),
                    &mut clock,
                    || false,
                )
                .map_err(|_| invalid("model fixture application failed"))?;
            let report = wash.validate_candidate(
                coordinator::CandidateValidationRequest {
                    validation: &validation,
                    applied: &applied,
                    registry: &setup.registry,
                    pack: &setup.pack,
                    limits: &AnalysisLimits {
                        max_file_bytes: 1_048_576,
                        max_findings: 10000,
                    },
                },
                &mut runner,
                &mut clock,
                || false,
            )?;
            let passed = report.record().payload().aggregate
                == crate::domain::validation::Aggregate::Pass
                && read_file(&source_root.join(fixture.path), 65536)? == fixture.before.as_bytes();
            let checkpoint = wash.journal().view()?.journal;
            if wash.journal().view()?.writer.stage != Stage::Terminal {
                wash.stop(
                    checkpoint,
                    Outcome::Cancelled,
                    BuiltinReason::Cancelled,
                    wall()?,
                )?;
            }
            Ok::<_, IdentityError>(
                json!({"case_id":fixture.case,"run_id":run,"candidate_report":report.reference(),"checkpoint":checkpoint,"passed":passed,"interactive_identity_qualified":false,"exported":false}),
            )
        })();
        let passed = result.as_ref().is_ok_and(|v| v["passed"] == true);
        let value = result.unwrap_or_else(
            |e| json!({"case_id":fixture.case,"run_id":run,"passed":false,"reason":e.to_string()}),
        );
        let bytes = canonical_json(&serde_json::to_vec(&value)?)?;
        cases.push(crate::profiles::qualify::ProbeCase {
            case_id: fixture.case.into(),
            passed,
            attempts: UInt::new(1),
            evidence_digest: Digest::of_bytes(&bytes),
        });
        evidence.insert(fixture.case.into(), bytes);
        let mut m = CliMessage::utility(
            MessageKind::Status,
            None,
            format!(
                "Model qualification {}: {}",
                fixture.case,
                if passed { "PASS" } else { "FAIL" }
            ),
        );
        m.run_id = Some(run);
        emit(args, &m)?;
    }
    let passed = cases.len() == crate::profiles::qualify::MODEL_CASES.len()
        && cases.iter().all(|c| c.passed);
    cases.sort_by(|a, b| a.case_id.cmp(&b.case_id));
    let report = crate::profiles::qualify::ModelQualification {
        schema_version: WireVersion::V0_1_0,
        profile: pin.clone(),
        fixture_revision: crate::profiles::qualify::model_fixture_revision(),
        host_fingerprint: crate::model::managed::host_fingerprint()?,
        measured_at: wall()?,
        cases,
        workflow_qualified: false,
    };
    let evidence_root = model_root.join("qualification-evidence");
    mkdir(&evidence_root)?;
    for bytes in evidence.values() {
        let hash = Digest::of_bytes(bytes);
        let path = evidence_root.join(hash.to_string().trim_start_matches("sha256:"));
        if !path.exists() {
            save_new(&path, bytes)?;
        }
    }
    let report_bytes = canonical_json(&serde_json::to_vec(&report)?)?;
    let report_hash = Digest::of_bytes(&report_bytes);
    save_new(
        &model_root.join(format!(
            "qualification-{}.json",
            report_hash.to_string().trim_start_matches("sha256:")
        )),
        &report_bytes,
    )?;
    replace_private(&model_root.join("qualification.json"), &report_bytes)?;
    let mut m = CliMessage::utility(
        if passed {
            MessageKind::Result
        } else {
            MessageKind::Error
        },
        if passed {
            None
        } else {
            Some("CW_PROFILE_UNQUALIFIED")
        },
        if passed {
            "Model interface and twelve functional fixtures passed; full workflow/release qualification remains separate."
        } else {
            "Model qualification failed; the profile remains unavailable for user WASH."
        },
    );
    m.limitations.push("Three cold configurations and independent interactive review/export evidence are still required for full release qualification.".into());
    emit(args, &m)?;
    Ok(if passed { 0 } else { 3 })
}
fn read_installation_root(state: &Path) -> Result<PathBuf, IdentityError> {
    let i: Installation = decode_json(&read_file(&state.join("installation.json"), 65536)?)?;
    Ok(i.root)
}

#[cfg(test)]
mod fixture_tests {
    use super::*;
    fn audit_setup(f: crate::validation::plan::tests::Fixture) -> Setup {
        let mut policy = f.policy.record().payload().configuration().clone();
        policy.inherited_policy_refs.clear();
        Setup {
            runner: f
                .policy
                .record()
                .payload()
                .configuration()
                .execution
                .profile
                .clone(),
            policy,
            registry: f.registry,
            profiles: f.profiles,
            pack: f.pack,
            locations: f.locations,
            models: vec![],
        }
    }
    #[test]
    fn doctor_reports_the_selected_profile_and_uses_readiness_exit_semantics() {
        let setup = audit_setup(crate::validation::plan::tests::Fixture::new());
        let (message, code) = doctor_report(&setup, &setup.runner.profile_id, vec![]);
        assert_eq!(code, 0);
        assert_eq!(message.kind, MessageKind::Result);
        message.validate().unwrap();
        let (message, code) = doctor_report(
            &setup,
            &setup.runner.profile_id,
            vec!["insufficient effective memory".into()],
        );
        assert_eq!(code, 3);
        assert_eq!(message.kind, MessageKind::Error);
        assert!(message.limitations.iter().any(|v| v.contains("memory")));
        assert_eq!(doctor_report(&setup, "missing-profile", vec![]).1, 3);
    }
    #[test]
    fn retry_links_a_verified_terminal_predecessor_without_resuming_it() {
        let f = crate::validation::plan::tests::Fixture::new();
        let state = f.disk.state.clone();
        let previous = f.run.record().run_id();
        let root = state.join("runs").join(previous.to_string());
        mkdir(&root).unwrap();
        let mut source = f.source_request();
        source.evidence_root = &root;
        let mut store = coordinator::prepare_source(&source).unwrap();
        assert!(validate_predecessor(&state, previous).is_err());
        store
            .stop_source(
                Outcome::Cancelled,
                BuiltinReason::Cancelled.into(),
                crate::wash::plan::tests::now(1),
            )
            .unwrap();
        let original = store.view().unwrap();
        validate_predecessor(&state, previous).unwrap();
        let setup = audit_setup(crate::validation::plan::tests::Fixture::new());
        let args = crate::cli::args::parse(
            [
                "wash",
                "project",
                "--policy",
                "approved-cleanup",
                "--predecessor",
                &previous.to_string(),
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();
        let next = request(
            &setup,
            setup.policy.clone(),
            RunMode::Wash,
            &args,
            "retry-source".into(),
            None,
        )
        .unwrap();
        assert_ne!(next.run.record().run_id(), previous);
        assert_eq!(
            next.run.record().payload().predecessor_run_id,
            Some(previous)
        );
        assert_eq!(store.view().unwrap(), original);
    }
    #[test]
    #[ignore = "Requires local Unix socket syscalls; exercised separately in CI"]
    fn ci_local_control_rejected_duplicate_does_not_stop_the_owner() {
        use crate::app::control::Request;
        let f = crate::validation::plan::tests::Fixture::new();
        let mut preparing = coordinator::prepare_source(&f.source_request()).unwrap();
        let server = RefCell::new(Server::bind(&f.disk.state).unwrap());
        let v = view(&preparing.history().unwrap()).unwrap();
        let token = fs::read_to_string(f.disk.state.join("session.token")).unwrap();
        let original = Request {
            schema_version: WireVersion::V0_1_0,
            run_id: v.run_id,
            operation_id: OperationId::from_random_bytes([33; 16]),
            token: token.clone(),
            expected: Some(v.clone()),
            command: ControlAction::Cancel {},
        };
        let rejected = Response {
            schema_version: WireVersion::V0_1_0,
            accepted: false,
            view: v.clone(),
            message: message(&v, None, None, "Previously rejected request"),
        };
        server.borrow_mut().remember(&original, &rejected).unwrap();
        let root = f.disk.state.clone();
        let expected = v.clone();
        std::thread::scope(|scope| {
            let handle = scope.spawn(move || {
                let exchange = |request: &Request| {
                    let mut stream =
                        std::os::unix::net::UnixStream::connect(root.join("control.sock")).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    crate::bridge::frame::write(request, &mut stream).unwrap();
                    stream.shutdown(std::net::Shutdown::Write).unwrap();
                    crate::bridge::frame::read::<Response>(&mut stream).unwrap()
                };
                let mut conflict = original;
                conflict.command = ControlAction::ApproveChange {};
                assert_eq!(
                    exchange(&conflict).message.code.as_deref(),
                    Some("CW_CONTROL_REJECTED")
                );
                let show = Request {
                    schema_version: WireVersion::V0_1_0,
                    run_id: expected.run_id,
                    operation_id: OperationId::from_random_bytes([34; 16]),
                    token: token.clone(),
                    expected: None,
                    command: ControlAction::Show {},
                };
                assert_eq!(exchange(&show).view, expected);
                let cancel = Request {
                    operation_id: OperationId::from_random_bytes([35; 16]),
                    command: ControlAction::Cancel {},
                    ..show
                };
                assert_eq!(
                    exchange(&cancel).message.code.as_deref(),
                    Some("CW_OPERATION_PENDING")
                );
            });
            let args = crate::cli::args::parse(
                ["wash", "project", "--policy", "p", "--json"]
                    .into_iter()
                    .map(str::to_owned),
            )
            .unwrap();
            assert_eq!(
                wait_gate(
                    &args,
                    &server,
                    &v,
                    GateKind::Run,
                    false,
                    Timestamp::from_unix_millis(
                        i64::try_from(wall().unwrap().unix_millis() + 60_000).unwrap()
                    )
                    .unwrap(),
                    &AtomicBool::new(false)
                )
                .unwrap(),
                ControlAction::Cancel {}
            );
            preparing
                .stop_source(
                    Outcome::Cancelled,
                    BuiltinReason::Cancelled.into(),
                    wall().unwrap(),
                )
                .unwrap();
            complete_control(
                &server,
                &preparing.history().unwrap(),
                "Cancellation recorded",
            )
            .unwrap();
            handle.join().unwrap();
        });
    }
    #[test]
    fn stopped_revocation_is_recorded_without_reopening_processing_or_changing_outcome() {
        let f = crate::validation::plan::tests::Fixture::new();
        let mut store = coordinator::prepare_source(&f.source_request()).unwrap();
        store
            .begin_capture(Some(&f.grant), crate::wash::plan::tests::now(1))
            .unwrap();
        store
            .stop_source(
                Outcome::Cancelled,
                BuiltinReason::Cancelled.into(),
                crate::wash::plan::tests::now(2),
            )
            .unwrap();
        let before = store.view().unwrap();
        let revocation = crate::wash::plan::tests::record(
            95,
            RevocationPayload {
                authorization_ref: f.grant.reference(),
                actor: f.run.record().payload().requested_by.clone(),
                reason_code: BuiltinReason::AuthRevoked.into(),
            },
        );
        store.record_stopped_revocation(&revocation).unwrap();
        let after = store.view().unwrap();
        assert_eq!(after.outcome, before.outcome);
        assert_eq!(after.writer, before.writer);
        assert!(after.journal.sequence() > before.journal.sequence());
        assert!(
            store
                .history()
                .unwrap()
                .resolve(revocation.reference())
                .is_ok()
        );
        assert!(
            store
                .begin_capture(None, crate::wash::plan::tests::now(4))
                .is_err()
        );
    }
    #[test]
    #[ignore = "Requires local Unix socket syscalls; exercised separately in CI"]
    fn ci_local_control_client_observes_committed_result_after_owner_exit() {
        let f = crate::validation::plan::tests::Fixture::new();
        let mut preparing = coordinator::prepare_source(&f.source_request()).unwrap();
        let server = RefCell::new(Server::bind(&f.disk.state).unwrap());
        let initial = view(&preparing.history().unwrap()).unwrap();
        assert_eq!(initial.artifact_hash, None);
        std::thread::scope(|scope| {
            let root = f.disk.state.clone();
            let expected = initial.clone();
            let handle = scope.spawn(move || {
                control::client(
                    &root,
                    expected.run_id,
                    Some(expected),
                    ControlAction::Cancel {},
                )
                .unwrap()
            });
            let started = Instant::now();
            let pending = loop {
                if let Some(pending) = server.borrow().poll().unwrap() {
                    break pending;
                }
                assert!(started.elapsed() < Duration::from_secs(3));
                std::thread::yield_now();
            };
            let request = pending.request.clone();
            Server::check(&request, &initial).unwrap();
            let mut response = Response {
                schema_version: WireVersion::V0_1_0,
                accepted: true,
                view: initial.clone(),
                message: message(&initial, None, None, "Decision pending"),
            };
            response.message.code = Some("CW_OPERATION_PENDING".into());
            server.borrow_mut().admit(&request, &response).unwrap();
            pending.reply(&response).unwrap();
            preparing
                .stop_source(
                    Outcome::Cancelled,
                    BuiltinReason::Cancelled.into(),
                    wall().unwrap(),
                )
                .unwrap();
            complete_control(
                &server,
                &preparing.history().unwrap(),
                "Cancellation recorded",
            )
            .unwrap();
            drop(server);
            let result = handle.join().unwrap();
            assert!(result.accepted);
            assert_eq!(
                result.message.code.as_deref(),
                Some("CW_OPERATION_COMMITTED")
            );
            assert_eq!(result.message.outcome, Some(Outcome::Cancelled));
            assert_eq!(result.view.artifact_hash, None);
        });
    }
    #[test]
    fn inspection_summary_exposes_findings_and_file_counts_without_source_text() {
        let mut f = crate::validation::plan::tests::Fixture::new();
        let mut request = f.run.record().payload().clone();
        request.mode = RunMode::Inspect;
        f.run = crate::wash::plan::tests::record(1, request);
        let inspected =
            coordinator::inspect(f.source_request(), crate::validation::plan::tests::clock())
                .unwrap();
        let v = view(&inspected.journal.history().unwrap()).unwrap();
        assert!(v.summary.contains("Captured files: 3."));
        assert!(v.summary.contains("ExplicitMarker 1"));
        assert!(v.summary.contains("ProtectedNotice 2"), "{}", v.summary);
        assert!(!v.summary.contains("pub fn value"));
    }
    #[test]
    fn qualification_fixture_sources_pass_the_pinned_formatter_before_inference() {
        let disk = crate::workspace::capture::tests::Temp::new();
        for fixture in model_fixtures()
            .into_iter()
            .filter(|f| f.path.ends_with(".rs"))
        {
            for (kind, text) in [("before", fixture.before), ("expected", fixture.expected)] {
                let path = disk.state.join(format!("{}-{kind}.rs", fixture.case));
                std::fs::write(&path, text).unwrap();
                let o = std::process::Command::new("rustfmt")
                    .args(["--edition", "2024", "--check"])
                    .arg(path)
                    .output()
                    .unwrap();
                assert!(
                    o.status.success(),
                    "{} {kind}: {}",
                    fixture.case,
                    String::from_utf8_lossy(&o.stdout)
                );
            }
        }
    }
}
