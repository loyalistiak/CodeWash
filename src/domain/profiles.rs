//! Canonical, closed profile definitions and fixed adapter settings.
//!
//! Declaring or hashing a profile does not qualify its runtime. Private host
//! locators and live execution capabilities never enter these portable objects.
#![expect(
    dead_code,
    reason = "Profile contracts retain helpers beyond current callers."
)]
use super::{
    identity::{Digest, IdentityError, Timestamp, UInt, WireVersion},
    policy::{CheckCategory, ExecutionLimits, ProfilePin},
    records::ComponentIdentity,
    validation::{closed, invalid, nonblank, nullable, tags},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

tags!(ProfileKind { Model=>"MODEL",Runner=>"RUNNER",Check=>"CHECK" });
tags!(Comparison { None=>"NONE",SamePlanBaseline=>"SAME_PLAN_BASELINE" });
tags!(RustCheck { Metadata=>"METADATA",Format=>"FORMAT",Build=>"BUILD",Test=>"TEST",Doctest=>"DOCTEST" });
tags!(DependencyCheck { Advisories=>"ADVISORIES",Licenses=>"LICENSES" });
tags!(CoreCheck { Capability=>"CAPABILITY",Privacy=>"PRIVACY",ArtifactIntegrity=>"ARTIFACT_INTEGRITY",NoticePreservation=>"NOTICE_PRESERVATION",MarkerGuard=>"MARKER_GUARD",SecretScreen=>"SECRET_SCREEN" });
closed!(DocumentPin {
    name: String,
    digest: Digest
});
impl DocumentPin {
    pub fn validate(&self) -> Result<(), IdentityError> {
        nonblank(&self.name)
    }
}
closed!(RuntimePin { image_digest:Digest,components:Vec<ComponentIdentity> });
impl RuntimePin {
    pub fn validate(&self) -> Result<(), IdentityError> {
        let mut names = BTreeSet::new();
        if self.components.is_empty() {
            return Err(invalid("runtime component inventory is empty"));
        }
        for component in &self.components {
            if !names.insert(component.name()) {
                return Err(invalid("duplicate runtime component identity"));
            }
        }
        Ok(())
    }
}
closed!(ModelContext {
    window_tokens: UInt,
    input_tokens: UInt,
    output_tokens: UInt,
    max_files: UInt,
    max_file_bytes: UInt
});
impl ModelContext {
    pub fn validate(&self) -> Result<(), IdentityError> {
        if [
            self.window_tokens,
            self.input_tokens,
            self.output_tokens,
            self.max_files,
            self.max_file_bytes,
        ]
        .iter()
        .any(|n| n.get() == 0)
            || self
                .input_tokens
                .get()
                .checked_add(self.output_tokens.get())
                .is_none_or(|n| n > self.window_tokens.get())
        {
            return Err(invalid("invalid model context budgets"));
        }
        Ok(())
    }
}
closed!(Generation {
    temperature: String,
    seed: String,
    stream: bool,
    keep_alive: String
});
impl Generation {
    pub fn validate(&self) -> Result<(), IdentityError> {
        if self.temperature != "0" || self.seed != "42" || self.stream || self.keep_alive != "0" {
            return Err(invalid("unsupported generation configuration"));
        }
        Ok(())
    }
}
closed!(ModelDefinition {
    adapter_id: String,
    runtime: RuntimePin,
    seccomp: DocumentPin,
    environment: DocumentPin,
    model_name: String,
    model_manifest_digest: Digest,
    weight_manifest: DocumentPin,
    template: DocumentPin,
    tokenizer: DocumentPin,
    transport: String,
    request_template: DocumentPin,
    response_schema: DocumentPin,
    context: ModelContext,
    generation: Generation,
    connect_timeout_ms: UInt,
    response_timeout_ms: UInt,
    limits: ExecutionLimits
});
impl ModelDefinition {
    pub fn validate(&self) -> Result<(), IdentityError> {
        self.runtime.validate()?;
        self.limits.validate()?;
        self.context.validate()?;
        self.generation.validate()?;
        nonblank(&self.model_name)?;
        if self.adapter_id != "ollama-chat-v1"
            || self.transport != "CONTAINER_STDIO_HTTP_V1"
            || self.connect_timeout_ms.get() == 0
            || self.response_timeout_ms.get() == 0
        {
            return Err(invalid("unsupported model adapter or transport limits"));
        }
        for pin in [
            &self.seccomp,
            &self.environment,
            &self.weight_manifest,
            &self.template,
            &self.tokenizer,
            &self.request_template,
            &self.response_schema,
        ] {
            pin.validate()?;
        }
        Ok(())
    }
}
closed!(RunnerDefinition {
    backend: String,
    platform: String,
    runtime: RuntimePin,
    seccomp: DocumentPin,
    dependency_snapshot: DocumentPin,
    environment: DocumentPin,
    mounts: String,
    network: String,
    limits: ExecutionLimits
});
impl RunnerDefinition {
    pub fn validate(&self) -> Result<(), IdentityError> {
        self.runtime.validate()?;
        self.limits.validate()?;
        for pin in [&self.seccomp, &self.dependency_snapshot, &self.environment] {
            pin.validate()?;
        }
        if self.backend != "podman-rootless-v1"
            || self.platform != "linux-x86_64-cgroup2-v1"
            || self.mounts != "SOURCE_RO_SCRATCH_RW_V1"
            || self.network != "NONE"
            || self.limits.swap_bytes.get() != 0
        {
            return Err(invalid("unsupported runner boundary"));
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum Settings {
    #[serde(rename = "RUST")]
    Rust {
        check: RustCheck,
        manifest_path: String,
        target: String,
        features: String,
        rustfmt_config: DocumentPin,
    },
    #[serde(rename = "DEPENDENCY")]
    Dependency {
        check: DependencyCheck,
        manifest_path: String,
        target: String,
        features: String,
        config: DocumentPin,
        advisory_snapshot: DocumentPin,
        advisory_fetched_at: Timestamp,
        max_advisory_age_seconds: UInt,
    },
    #[serde(rename = "CORE")]
    Core {
        check: CoreCheck,
        ruleset: DocumentPin,
    },
}
impl Settings {
    pub fn validate(&self) -> Result<(), IdentityError> {
        match self {
            Self::Rust {
                manifest_path,
                target,
                features,
                rustfmt_config,
                ..
            } => {
                rustfmt_config.validate()?;
                Self::workspace(manifest_path, target, features)
            }
            Self::Dependency {
                manifest_path,
                target,
                features,
                config,
                advisory_snapshot,
                max_advisory_age_seconds,
                ..
            } => {
                config.validate()?;
                advisory_snapshot.validate()?;
                if max_advisory_age_seconds.get() == 0 || max_advisory_age_seconds.get() > 604800 {
                    return Err(invalid("unsupported advisory freshness bound"));
                }
                Self::workspace(manifest_path, target, features)
            }
            Self::Core { ruleset, .. } => ruleset.validate(),
        }
    }
    fn workspace(manifest: &str, target: &str, features: &str) -> Result<(), IdentityError> {
        if manifest != "Cargo.toml" || target != "x86_64-unknown-linux-gnu" || features != "DEFAULT"
        {
            return Err(invalid("unsupported Rust workspace coverage"));
        }
        Ok(())
    }
    pub fn category(&self) -> CheckCategory {
        match self {
            Self::Rust {
                check: RustCheck::Metadata,
                ..
            } => CheckCategory::Integrity,
            Self::Rust {
                check: RustCheck::Format,
                ..
            } => CheckCategory::Format,
            Self::Rust {
                check: RustCheck::Build,
                ..
            } => CheckCategory::Build,
            Self::Rust { .. } => CheckCategory::Test,
            Self::Dependency {
                check: DependencyCheck::Advisories,
                ..
            } => CheckCategory::Security,
            Self::Dependency { .. } => CheckCategory::License,
            Self::Core {
                check: CoreCheck::Capability,
                ..
            } => CheckCategory::Capability,
            Self::Core {
                check: CoreCheck::Privacy,
                ..
            } => CheckCategory::Privacy,
            Self::Core {
                check: CoreCheck::NoticePreservation,
                ..
            } => CheckCategory::License,
            Self::Core {
                check: CoreCheck::SecretScreen,
                ..
            } => CheckCategory::Security,
            Self::Core { .. } => CheckCategory::Integrity,
        }
    }
}
closed!(CheckDefinition {
    adapter_id:String,
    #[serde(deserialize_with="nullable")] runner_profile:Option<ProfilePin>,
    tool:ComponentIdentity,timeout_ms:UInt,output_limit_bytes:UInt,settings:Settings
});
impl CheckDefinition {
    pub fn validate(&self) -> Result<(), IdentityError> {
        self.settings.validate()?;
        if let Some(pin) = &self.runner_profile {
            pin.validate()?;
        }
        let adapter = match self.settings {
            Settings::Rust { .. } => "rust-check-v1",
            Settings::Dependency { .. } => "dependency-check-v1",
            Settings::Core { .. } => "core-check-v1",
        };
        if self.adapter_id != adapter
            || self.timeout_ms.get() == 0
            || self.output_limit_bytes.get() == 0
            || (!matches!(self.settings, Settings::Core { .. }) && self.runner_profile.is_none())
        {
            return Err(invalid("check adapter, runner or limits are invalid"));
        }
        Ok(())
    }
}
closed!(CheckConfiguration {
    schema_version: WireVersion,
    profile: ProfilePin,
    comparison: Comparison
});
impl CheckConfiguration {
    pub fn validate(&self) -> Result<(), IdentityError> {
        self.profile.validate()
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum Definition {
    Model(Box<ModelDefinition>),
    Runner(RunnerDefinition),
    Check(CheckDefinition),
}
closed!(ProfileDocument {
    schema_version: WireVersion,
    profile_id: String,
    profile_version: String,
    kind: ProfileKind,
    definition: Definition
});
impl ProfileDocument {
    pub fn validate(&self) -> Result<(), IdentityError> {
        for label in [&self.profile_id, &self.profile_version] {
            nonblank(label)?;
            if label.contains(['@', '#', '/', '\\']) {
                return Err(invalid("ambiguous profile identity"));
            }
        }
        match (&self.kind, &self.definition) {
            (ProfileKind::Model, Definition::Model(d)) => d.validate(),
            (ProfileKind::Runner, Definition::Runner(d)) => d.validate(),
            (ProfileKind::Check, Definition::Check(d)) => d.validate(),
            _ => Err(invalid("profile kind and definition disagree")),
        }
    }
    pub fn reference(&self, digest: Digest) -> String {
        format!("{}@{}#{}", self.profile_id, self.profile_version, digest)
    }
}
