//! Closed policy declarations, cleanup constraints, and finite resource caps.
//!
//! Validation checks declarations, not execution authority. The policy compiler
//! resolves supplied inheritance graphs; profile resolution checks exact bytes.
//! Evaluation, grants, and effect enforcement remain separate consumers.

#![expect(
    dead_code,
    reason = "Policy contracts retain helpers beyond current callers."
)]

use super::{
    artifact::ArtifactManifest,
    error::ReasonCode,
    identity::{Digest, IdentityError, RecordRef, RelativePath, UInt, WireVersion, decode_json},
    records::FindingCategory,
};
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, MapAccess, Visitor},
};
use std::{collections::BTreeSet, fmt, marker::PhantomData};

pub const CONFIGURATION_SCHEMA: &str = "codewash.policy/0.1.0";

macro_rules! tags {
    ($name:ident { $($variant:ident => $wire:literal),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, schemars::JsonSchema)]
        pub enum $name { $(#[serde(rename = $wire)] $variant),+ }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                match String::deserialize(d)?.as_str() {
                    $($wire => Ok(Self::$variant)),+,
                    _ => Err(de::Error::custom(concat!("unsupported ", stringify!($name)))),
                }
            }
        }
    };
}
tags!(Action { Preserve => "PRESERVE", Remove => "REMOVE", Transform => "TRANSFORM", Block => "BLOCK", HumanReview => "HUMAN_REVIEW" });
tags!(AutomationMode { ReviewEachPlan => "REVIEW_EACH_PLAN", Bounded => "BOUNDED" });
tags!(ScopeKind { AllCaptured => "ALL_CAPTURED", ExactPaths => "EXACT_PATHS" });
// Future CheckSpec contracts reuse this shared category type.
tags!(CheckCategory { Format => "FORMAT", Build => "BUILD", Test => "TEST", Security => "SECURITY", License => "LICENSE", Privacy => "PRIVACY", Integrity => "INTEGRITY", Capability => "CAPABILITY" });
tags!(OptionalFailure { Block => "BLOCK", HumanReview => "HUMAN_REVIEW" });
tags!(SecretContext { ExcludeFile => "EXCLUDE_FILE" });
tags!(RawPromptLogging { Off => "OFF" });
tags!(Deny { Deny => "DENY" });
tags!(ExportAuthority { ExplicitHuman => "EXPLICIT_HUMAN" });
tags!(ExportEvidence { Required => "REQUIRED" });

/// REFACTOR_REQUEST is an explicit request input, never a finding category.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleCategory {
    Finding(FindingCategory),
    RefactorRequest,
}
impl Serialize for RuleCategory {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Finding(c) => c.serialize(s),
            Self::RefactorRequest => s.serialize_str("REFACTOR_REQUEST"),
        }
    }
}
impl<'de> Deserialize<'de> for RuleCategory {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        if text == "REFACTOR_REQUEST" {
            Ok(Self::RefactorRequest)
        } else {
            FindingCategory::deserialize(de::value::StringDeserializer::<D::Error>::new(text))
                .map(Self::Finding)
        }
    }
}

fn object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<T, D::Error> {
    struct Object<T>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a closed policy object")
        }
        fn visit_map<A: MapAccess<'de>>(self, m: A) -> Result<T, A::Error> {
            T::deserialize(de::value::MapAccessDeserializer::new(m))
        }
    }
    d.deserialize_map(Object(PhantomData))
}
fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    Option::<T>::deserialize(d)
}

// Public construction inputs are revalidated at record/hash boundaries.
// Map-only decoding prevents Serde's positional struct representation.
macro_rules! closed {
    ($name:ident { $($(#[$attr:meta])* $field:ident: $ty:ty),+ $(,)? }) => {
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
        pub struct $name { $($(#[$attr])* pub $field: $ty),+ }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Fields { $($(#[$attr])* $field: $ty),+ }
                let f: Fields = object(d)?;
                let value = Self { $($field: f.$field),+ };
                value.validate().map_err(de::Error::custom)?;
                Ok(value)
            }
        }
    };
}
closed!(ProfilePin {
    profile_id: String,
    profile_version: String,
    digest: Digest
});
closed!(Scope { kind: ScopeKind, paths: Vec<RelativePath> });
closed!(RuleMatch { scope: Scope, category: RuleCategory, detector_rule_ids: Vec<String> });
closed!(Rule {
    rule_id: String,
    #[serde(rename = "match")]
    matcher: RuleMatch,
    action: Action,
    reason_code: ReasonCode
});
closed!(Automation { mode: AutomationMode, automatic_rule_ids: Vec<String> });
closed!(ModelPolicy { #[serde(deserialize_with = "nullable")] profile: Option<ProfilePin>, secret_context: SecretContext, raw_prompt_logging: RawPromptLogging });
closed!(ExecutionLimits {
    memory_bytes: UInt,
    swap_bytes: UInt,
    cpu_quota_us: UInt,
    cpu_period_us: UInt,
    max_processes: UInt,
    scratch_bytes: UInt,
    stop_grace_ms: UInt
});
closed!(ExecutionPolicy {
    profile: ProfilePin,
    network: Deny,
    credentials: Deny,
    dependency_fetch: Deny,
    limits: ExecutionLimits
});
closed!(BudgetCaps {
    max_files: UInt,
    max_input_bytes: UInt,
    max_context_tokens: UInt,
    max_model_calls: UInt,
    max_repair_attempts: UInt,
    max_tool_output_bytes: UInt,
    max_tool_runtime_ms: UInt,
    max_run_runtime_ms: UInt,
    max_changed_files: UInt,
    max_replacement_bytes: UInt,
    max_model_response_bytes: UInt
});
closed!(ValidationPolicy { required_categories: Vec<CheckCategory>, optional_failure: OptionalFailure });
closed!(ExportPolicy {
    authority: ExportAuthority,
    overwrite: Deny,
    evidence: ExportEvidence
});
closed!(PolicyConfiguration { schema_version: WireVersion, profile_id: String, inherited_policy_refs: Vec<RecordRef>, rules: Vec<Rule>, protected_paths: Vec<RelativePath>, automation: Automation, model: ModelPolicy, execution: ExecutionPolicy, budget_caps: BudgetCaps, validation: ValidationPolicy, export: ExportPolicy });

fn invalid(message: &'static str) -> IdentityError {
    IdentityError::InvalidDocument(message)
}
fn identifier(text: &str) -> Result<(), IdentityError> {
    if text.trim().is_empty() {
        Err(invalid("policy identifiers must not be blank"))
    } else {
        Ok(())
    }
}
fn unique<T: Ord>(items: impl IntoIterator<Item = T>) -> Result<(), IdentityError> {
    let mut seen = BTreeSet::new();
    for item in items {
        if !seen.insert(item) {
            return Err(invalid("duplicate policy collection member"));
        }
    }
    Ok(())
}
impl ProfilePin {
    pub fn validate(&self) -> Result<(), IdentityError> {
        identifier(&self.profile_id)?;
        identifier(&self.profile_version)
    }
    /// Verify raw bytes only; schema support and runtime qualification are separate.
    pub fn verify_bytes(&self, bytes: Option<&[u8]>) -> Result<(), IdentityError> {
        self.validate()?;
        let bytes = bytes.ok_or(IdentityError::MissingBlob)?;
        if Digest::of_bytes(bytes) != self.digest {
            return Err(IdentityError::DigestMismatch);
        }
        Ok(())
    }
}
impl Scope {
    /// Intersection of exact captured scopes; an empty EXACT_PATHS permits none.
    pub fn intersection(&self, other: &Self) -> Self {
        let paths = match (self.kind, other.kind) {
            (ScopeKind::AllCaptured, ScopeKind::AllCaptured) => {
                return Self {
                    kind: ScopeKind::AllCaptured,
                    paths: vec![],
                };
            }
            (ScopeKind::AllCaptured, _) => other.paths.clone(),
            (_, ScopeKind::AllCaptured) => self.paths.clone(),
            _ => self
                .paths
                .iter()
                .filter(|p| other.paths.contains(p))
                .cloned()
                .collect(),
        };
        Self {
            kind: ScopeKind::ExactPaths,
            paths: paths
                .into_iter()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
        }
    }
    pub fn validate(&self) -> Result<(), IdentityError> {
        unique(self.paths.iter())?;
        if self.kind == ScopeKind::AllCaptured && !self.paths.is_empty() {
            return Err(invalid("ALL_CAPTURED requires empty paths"));
        }
        Ok(())
    }
}
impl RuleMatch {
    pub fn validate(&self) -> Result<(), IdentityError> {
        self.scope.validate()?;
        unique(self.detector_rule_ids.iter())?;
        for id in &self.detector_rule_ids {
            identifier(id)?;
        }
        Ok(())
    }
}
impl Rule {
    pub fn is_permissive(&self) -> bool {
        matches!(self.action, Action::Remove | Action::Transform)
    }

    /// Only like-named, compatible allow rules may survive inheritance.
    /// Empty refactor detector lists mean any; named finding lists never do.
    pub fn intersect_allow(&self, other: &Self) -> Result<Option<Self>, IdentityError> {
        self.validate()?;
        other.validate()?;
        if !self.is_permissive()
            || !other.is_permissive()
            || self.rule_id != other.rule_id
            || self.action != other.action
            || self.matcher.category != other.matcher.category
            || self.reason_code != other.reason_code
        {
            return Err(invalid("incompatible inherited allow-rule identity"));
        }
        let scope = self.matcher.scope.intersection(&other.matcher.scope);
        if scope.kind == ScopeKind::ExactPaths && scope.paths.is_empty() {
            return Ok(None);
        }
        let a = &self.matcher.detector_rule_ids;
        let b = &other.matcher.detector_rule_ids;
        let detectors: BTreeSet<_> = if a.is_empty() {
            b.iter().cloned().collect()
        } else if b.is_empty() {
            a.iter().cloned().collect()
        } else {
            a.iter().filter(|id| b.contains(id)).cloned().collect()
        };
        if !a.is_empty() && !b.is_empty() && detectors.is_empty() {
            return Ok(None);
        }
        let mut rule = self.clone();
        rule.matcher.scope = scope;
        rule.matcher.detector_rule_ids = detectors.into_iter().collect();
        rule.validate()?;
        Ok(Some(rule))
    }
    pub fn validate(&self) -> Result<(), IdentityError> {
        identifier(&self.rule_id)?;
        self.matcher.validate()?;
        let restrictive = matches!(
            self.action,
            Action::Preserve | Action::Block | Action::HumanReview
        );
        if !restrictive
            && self.matcher.category != RuleCategory::RefactorRequest
            && self.matcher.detector_rule_ids.is_empty()
        {
            return Err(invalid(
                "permissive finding rules require named detector rules",
            ));
        }
        // Static v0.1 eligibility ceilings do not certify actual detection.
        match self.action {
            Action::Remove
                if !matches!(
                    self.matcher.category,
                    RuleCategory::Finding(
                        FindingCategory::ExplicitMarker | FindingCategory::Metadata
                    )
                ) =>
            {
                return Err(invalid(
                    "REMOVE is limited to supported marker or metadata findings",
                ));
            }
            Action::Transform
                if !matches!(
                    self.matcher.category,
                    RuleCategory::Finding(FindingCategory::Metadata)
                        | RuleCategory::RefactorRequest
                ) =>
            {
                return Err(invalid(
                    "TRANSFORM is limited to metadata or explicit refactoring",
                ));
            }
            _ => {}
        }
        Ok(())
    }
}
impl Automation {
    pub fn validate(&self) -> Result<(), IdentityError> {
        unique(self.automatic_rule_ids.iter())?;
        for id in &self.automatic_rule_ids {
            identifier(id)?;
        }
        if self.mode == AutomationMode::ReviewEachPlan && !self.automatic_rule_ids.is_empty() {
            return Err(invalid("REVIEW_EACH_PLAN cannot name automatic rules"));
        }
        Ok(())
    }
}
impl ModelPolicy {
    pub fn validate(&self) -> Result<(), IdentityError> {
        if let Some(pin) = &self.profile {
            pin.validate()?;
        }
        Ok(())
    }
}
impl ExecutionLimits {
    /// Incompatible CPU windows cannot be flattened without weakening burst limits.
    pub fn intersection(&self, other: &Self) -> Result<Self, IdentityError> {
        self.validate()?;
        other.validate()?;
        if self.cpu_period_us != other.cpu_period_us {
            return Err(invalid("inherited CPU periods must match"));
        }
        let mut result = self.clone();
        macro_rules! minima { ($($f:ident),+) => { $(result.$f = self.$f.min(other.$f);)+ }; }
        minima!(
            memory_bytes,
            swap_bytes,
            cpu_quota_us,
            max_processes,
            scratch_bytes,
            stop_grace_ms
        );
        Ok(result)
    }
    pub fn validate(&self) -> Result<(), IdentityError> {
        if [
            self.memory_bytes,
            self.cpu_quota_us,
            self.cpu_period_us,
            self.max_processes,
            self.scratch_bytes,
            self.stop_grace_ms,
        ]
        .iter()
        .any(|v| v.get() == 0)
        {
            return Err(invalid(
                "execution limits must be positive except swap_bytes",
            ));
        }
        Ok(())
    }
}
impl ExecutionPolicy {
    pub fn validate(&self) -> Result<(), IdentityError> {
        self.profile.validate()?;
        self.limits.validate()
    }
}
impl BudgetCaps {
    pub fn intersection(&self, other: &Self) -> Self {
        let mut result = self.clone();
        macro_rules! minima { ($($f:ident),+) => { $(result.$f = self.$f.min(other.$f);)+ }; }
        minima!(
            max_files,
            max_input_bytes,
            max_context_tokens,
            max_model_calls,
            max_repair_attempts,
            max_tool_output_bytes,
            max_tool_runtime_ms,
            max_run_runtime_ms,
            max_changed_files,
            max_replacement_bytes,
            max_model_response_bytes
        );
        result
    }
    pub fn validate(&self) -> Result<(), IdentityError> {
        Ok(())
    }
    /// Zero disables an activity; it never represents an unbounded cap.
    pub fn is_within(&self, ceiling: &Self) -> bool {
        macro_rules! within { ($($field:ident),+) => { true $(&& self.$field.get() <= ceiling.$field.get())+ }; }
        within!(
            max_files,
            max_input_bytes,
            max_context_tokens,
            max_model_calls,
            max_repair_attempts,
            max_tool_output_bytes,
            max_tool_runtime_ms,
            max_run_runtime_ms,
            max_changed_files,
            max_replacement_bytes,
            max_model_response_bytes
        )
    }
}
impl ValidationPolicy {
    pub fn validate(&self) -> Result<(), IdentityError> {
        unique(self.required_categories.iter())?;
        if self.required_categories.len() != 8 {
            return Err(invalid(
                "all eight required check categories must be present",
            ));
        }
        Ok(())
    }
}
impl ExportPolicy {
    pub fn validate(&self) -> Result<(), IdentityError> {
        Ok(())
    }
}
impl PolicyConfiguration {
    pub fn from_json(bytes: &[u8]) -> Result<Self, IdentityError> {
        decode_json(bytes)
    }
    pub fn validate(&self) -> Result<(), IdentityError> {
        identifier(&self.profile_id)?;
        unique(self.inherited_policy_refs.iter().map(|r| r.record_id))?;
        unique(self.rules.iter().map(|r| &r.rule_id))?;
        unique(self.protected_paths.iter())?;
        for rule in &self.rules {
            rule.validate()?;
        }
        self.automation.validate()?;
        self.model.validate()?;
        self.execution.validate()?;
        self.budget_caps.validate()?;
        self.validation.validate()?;
        self.export.validate()?;
        for id in &self.automation.automatic_rule_ids {
            let rule = self
                .rules
                .iter()
                .find(|r| &r.rule_id == id)
                .ok_or(invalid("automatic rule ID does not resolve"))?;
            if !matches!(rule.action, Action::Remove | Action::Transform) {
                return Err(invalid("automatic rules must REMOVE or TRANSFORM"));
            }
        }
        Ok(())
    }
    /// Exact captured paths only; no glob expansion or host filesystem access.
    pub fn verify_paths(&self, manifest: &ArtifactManifest) -> Result<(), IdentityError> {
        self.validate()?;
        for path in self
            .protected_paths
            .iter()
            .chain(self.rules.iter().flat_map(|r| r.matcher.scope.paths.iter()))
        {
            if !manifest.entries().iter().any(|e| e.path() == path) {
                return Err(invalid("policy path is absent from captured manifest"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::domain::{artifact::Entry, identity::RecordId};
    use serde_json::{Value, json};

    pub(crate) fn fixture() -> Value {
        let pin = json!({"profile_id":"runner","profile_version":"1","digest":Digest::of_bytes(b"profile")});
        json!({
            "schema_version":"0.1.0", "profile_id":"local-policy",
            "inherited_policy_refs":[],
            "rules":[{"rule_id":"remove-marker", "match":{"scope":{"kind":"ALL_CAPTURED","paths":[]},"category":"EXPLICIT_MARKER","detector_rule_ids":["known-marker"]},"action":"REMOVE","reason_code":"PROFILE_OPTIONAL_MARKER"}],
            "protected_paths":[], "automation":{"mode":"REVIEW_EACH_PLAN","automatic_rule_ids":[]},
            "model":{"profile":null,"secret_context":"EXCLUDE_FILE","raw_prompt_logging":"OFF"},
            "execution":{"profile":pin,"network":"DENY","credentials":"DENY","dependency_fetch":"DENY","limits":{"memory_bytes":"1","swap_bytes":"0","cpu_quota_us":"1","cpu_period_us":"1","max_processes":"1","scratch_bytes":"1","stop_grace_ms":"1"}},
            "budget_caps":{"max_files":"0","max_input_bytes":"0","max_context_tokens":"0","max_model_calls":"0","max_repair_attempts":"0","max_tool_output_bytes":"0","max_tool_runtime_ms":"0","max_run_runtime_ms":"0","max_changed_files":"0","max_replacement_bytes":"0","max_model_response_bytes":"0"},
            "validation":{"required_categories":["FORMAT","BUILD","TEST","SECURITY","LICENSE","PRIVACY","INTEGRITY","CAPABILITY"],"optional_failure":"BLOCK"},
            "export":{"authority":"EXPLICIT_HUMAN","overwrite":"DENY","evidence":"REQUIRED"}
        })
    }
    pub(crate) fn configuration() -> PolicyConfiguration {
        serde_json::from_value(fixture()).unwrap()
    }
    fn reject(v: &Value) {
        assert!(
            PolicyConfiguration::from_json(&serde_json::to_vec(v).unwrap()).is_err(),
            "accepted {v}"
        );
    }
    fn pointers(v: &Value, pointer: &str, out: &mut Vec<String>) {
        match v {
            Value::Object(fields) => {
                out.push(pointer.to_owned());
                for (key, value) in fields {
                    pointers(value, &format!("{pointer}/{key}"), out);
                }
            }
            Value::Array(items) => {
                for (i, value) in items.iter().enumerate() {
                    pointers(value, &format!("{pointer}/{i}"), out);
                }
            }
            _ => {}
        }
    }
    fn complete_fixture() -> Value {
        let mut v = fixture();
        v["model"]["profile"] = v["execution"]["profile"].clone();
        v["inherited_policy_refs"] = json!([RecordRef {
            record_id: RecordId::from_random_bytes([7; 16]),
            record_hash: Digest::of_bytes(b"parent")
        }]);
        v
    }

    #[test]
    fn configuration_round_trip_preserves_all_fields_and_explicit_null() {
        let v = fixture();
        let c = configuration();
        assert_eq!(json!(c), v);
        assert!(c.model.profile.is_none());
        assert!(c.validate().is_ok());
        assert_eq!(
            json!(PolicyConfiguration::from_json(&serde_json::to_vec(&c).unwrap()).unwrap()),
            v
        );
    }
    #[test]
    fn every_nested_object_requires_all_fields_and_rejects_unknowns_and_arrays() {
        let base = complete_fixture();
        let mut paths = vec![];
        pointers(&base, "", &mut paths);
        for path in paths {
            let object = base.pointer(&path).unwrap().as_object().unwrap();
            for key in object.keys() {
                let mut v = base.clone();
                v.pointer_mut(&path)
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .remove(key);
                reject(&v);
            }
            let mut v = base.clone();
            v.pointer_mut(&path)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("unknown".into(), json!(0));
            reject(&v);
            let mut v = base.clone();
            *v.pointer_mut(&path).unwrap() = json!(object.values().collect::<Vec<_>>());
            reject(&v);
        }
    }
    #[test]
    fn duplicate_properties_are_rejected_at_every_object_level() {
        fn encode(v: &Value, target: usize, index: &mut usize) -> String {
            match v {
                Value::Object(map) => {
                    let here = *index;
                    *index += 1;
                    let mut entries: Vec<_> = map
                        .iter()
                        .map(|(k, v)| format!("{}:{}", json!(k), encode(v, target, index)))
                        .collect();
                    if here == target {
                        entries.push(entries[0].clone());
                    }
                    format!("{{{}}}", entries.join(","))
                }
                Value::Array(a) => format!(
                    "[{}]",
                    a.iter()
                        .map(|v| encode(v, target, index))
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                _ => v.to_string(),
            }
        }
        let v = complete_fixture();
        let mut paths = vec![];
        pointers(&v, "", &mut paths);
        for i in 0..paths.len() {
            let text = encode(&v, i, &mut 0);
            assert!(PolicyConfiguration::from_json(text.as_bytes()).is_err());
            assert!(serde_json::from_str::<PolicyConfiguration>(&text).is_err());
        }
    }
    #[test]
    fn fixed_controls_cannot_be_weakened_or_defaulted() {
        for p in [
            "/model/secret_context",
            "/model/raw_prompt_logging",
            "/execution/network",
            "/execution/credentials",
            "/execution/dependency_fetch",
            "/export/authority",
            "/export/overwrite",
            "/export/evidence",
        ] {
            for bad in [
                json!("ALLOW"),
                json!(null),
                json!(true),
                json!({}),
                json!([]),
            ] {
                let mut v = fixture();
                *v.pointer_mut(p).unwrap() = bad;
                reject(&v);
            }
        }
    }
    #[test]
    fn exact_versions_and_tags_reject_alternate_or_object_spellings() {
        for p in [
            "/schema_version",
            "/automation/mode",
            "/rules/0/action",
            "/rules/0/match/category",
            "/rules/0/match/scope/kind",
            "/validation/optional_failure",
            "/validation/required_categories/0",
        ] {
            for bad in [
                json!("unknown"),
                json!("bounded"),
                json!(0),
                json!({"BOUNDED":null}),
                json!(["BOUNDED"]),
            ] {
                let mut v = fixture();
                *v.pointer_mut(p).unwrap() = bad;
                reject(&v);
            }
        }
    }
    #[test]
    fn model_profile_null_and_pin_are_distinct_valid_observations() {
        let mut v = fixture();
        v["model"]["profile"] = v["execution"]["profile"].clone();
        let c: PolicyConfiguration = serde_json::from_value(v).unwrap();
        assert!(c.model.profile.is_some());
        for p in ["/execution/profile", "/execution/limits", "/model"] {
            let mut v = fixture();
            *v.pointer_mut(p).unwrap() = Value::Null;
            reject(&v);
        }
    }
    #[test]
    fn blank_identifiers_and_invalid_reason_codes_are_rejected() {
        for p in [
            "/profile_id",
            "/rules/0/rule_id",
            "/rules/0/match/detector_rule_ids/0",
            "/execution/profile/profile_id",
            "/execution/profile/profile_version",
        ] {
            let mut v = fixture();
            *v.pointer_mut(p).unwrap() = json!("  ");
            reject(&v);
        }
        for bad in ["arbitrary reason", "PROFILE_", "CW_NOT_REGISTERED"] {
            let mut v = fixture();
            v["rules"][0]["reason_code"] = json!(bad);
            reject(&v);
        }
    }
    #[test]
    fn scope_is_exact_and_all_captured_requires_no_paths() {
        let mut v = fixture();
        v["rules"][0]["match"]["scope"]["paths"] = json!(["a.rs"]);
        reject(&v);
        v["rules"][0]["match"]["scope"]["kind"] = json!("EXACT_PATHS");
        assert!(serde_json::from_value::<PolicyConfiguration>(v.clone()).is_ok());
        for bad in ["../a", "/tmp/a", "C:/a", "a\\b"] {
            v["rules"][0]["match"]["scope"]["paths"] = json!([bad]);
            reject(&v);
        }
        v["rules"][0]["match"]["scope"]["paths"] = json!([]);
        assert!(serde_json::from_value::<PolicyConfiguration>(v).is_ok());
    }
    #[test]
    fn duplicate_rules_paths_detectors_categories_and_automation_ids_reject() {
        for p in [
            "/rules",
            "/rules/0/match/detector_rule_ids",
            "/validation/required_categories",
        ] {
            let mut v = fixture();
            let a = v.pointer_mut(p).unwrap().as_array_mut().unwrap();
            a.push(a[0].clone());
            reject(&v);
        }
        let mut v = fixture();
        v["protected_paths"] = json!(["a", "a"]);
        reject(&v);
        let mut v = fixture();
        v["rules"][0]["match"]["scope"] = json!({"kind":"EXACT_PATHS","paths":["a","a"]});
        reject(&v);
        let mut v = fixture();
        v["automation"] =
            json!({"mode":"BOUNDED","automatic_rule_ids":["remove-marker","remove-marker"]});
        reject(&v);
    }
    #[test]
    fn inheritance_rejects_repeated_ids_including_conflicting_hashes() {
        let mut v = complete_fixture();
        let r = v["inherited_policy_refs"][0].clone();
        v["inherited_policy_refs"].as_array_mut().unwrap().push(r);
        reject(&v);
        v["inherited_policy_refs"][1]["record_hash"] = json!(Digest::of_bytes(b"other"));
        reject(&v);
    }
    #[test]
    fn permissive_rules_need_named_detectors_except_explicit_refactor() {
        let mut v = fixture();
        v["rules"][0]["match"]["detector_rule_ids"] = json!([]);
        reject(&v);
        v["rules"][0]["action"] = json!("PRESERVE");
        assert!(serde_json::from_value::<PolicyConfiguration>(v.clone()).is_ok());
        v["rules"][0]["action"] = json!("TRANSFORM");
        v["rules"][0]["match"]["category"] = json!("REFACTOR_REQUEST");
        assert!(serde_json::from_value::<PolicyConfiguration>(v).is_ok());
    }
    #[test]
    fn action_category_matrix_enforces_v01_eligibility_ceiling() {
        for category in [
            "EXPLICIT_MARKER",
            "METADATA",
            "PROTECTED_NOTICE",
            "SECRET_CANDIDATE",
            "TELEMETRY",
            "DEPENDENCY",
            "UNSUPPORTED",
            "UNKNOWN",
            "REFACTOR_REQUEST",
        ] {
            for action in ["PRESERVE", "BLOCK", "HUMAN_REVIEW", "REMOVE", "TRANSFORM"] {
                let mut v = fixture();
                v["rules"][0]["match"]["category"] = json!(category);
                v["rules"][0]["action"] = json!(action);
                let allowed = match action {
                    "REMOVE" => matches!(category, "EXPLICIT_MARKER" | "METADATA"),
                    "TRANSFORM" => matches!(category, "METADATA" | "REFACTOR_REQUEST"),
                    _ => true,
                };
                assert_eq!(
                    serde_json::from_value::<PolicyConfiguration>(v).is_ok(),
                    allowed,
                    "{category} {action}"
                );
            }
        }
    }
    #[test]
    fn automation_ids_must_resolve_to_permissive_rules() {
        let mut v = fixture();
        v["automation"]["automatic_rule_ids"] = json!(["remove-marker"]);
        reject(&v);
        v["automation"]["mode"] = json!("BOUNDED");
        assert!(serde_json::from_value::<PolicyConfiguration>(v.clone()).is_ok());
        v["automation"]["automatic_rule_ids"] = json!(["missing"]);
        reject(&v);
        v["automation"]["automatic_rule_ids"] = json!(["remove-marker"]);
        for action in ["PRESERVE", "BLOCK", "HUMAN_REVIEW"] {
            v["rules"][0]["action"] = json!(action);
            reject(&v);
        }
    }
    #[test]
    fn all_eight_validation_categories_are_mandatory() {
        for i in 0..8 {
            let mut v = fixture();
            v["validation"]["required_categories"]
                .as_array_mut()
                .unwrap()
                .remove(i);
            reject(&v);
        }
        let mut v = fixture();
        v["validation"]["required_categories"][0] = json!("OTHER");
        reject(&v);
    }
    #[test]
    fn execution_limits_are_positive_except_swap() {
        for key in fixture()["execution"]["limits"].as_object().unwrap().keys() {
            let mut v = fixture();
            v["execution"]["limits"][key] = json!("0");
            assert_eq!(
                serde_json::from_value::<PolicyConfiguration>(v).is_ok(),
                key == "swap_bytes"
            );
        }
        let mut v = fixture();
        v["execution"]["limits"]["cpu_quota_us"] = json!("18446744073709551615");
        assert!(serde_json::from_value::<PolicyConfiguration>(v).is_ok()); // Multi-core quota can exceed period.
    }
    #[test]
    fn all_limit_fields_use_canonical_full_width_uint_strings() {
        for section in ["/execution/limits", "/budget_caps"] {
            let keys: Vec<_> = fixture()
                .pointer(section)
                .unwrap()
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect();
            for key in keys {
                for bad in [
                    json!(1),
                    json!("01"),
                    json!("-1"),
                    json!("+1"),
                    json!("1e2"),
                    json!("18446744073709551616"),
                    Value::Null,
                ] {
                    let mut v = fixture();
                    v.pointer_mut(section).unwrap()[&key] = bad;
                    reject(&v);
                }
                let mut v = fixture();
                v.pointer_mut(section).unwrap()[&key] = json!(u64::MAX.to_string());
                assert!(serde_json::from_value::<PolicyConfiguration>(v).is_ok());
            }
        }
    }
    #[test]
    fn zero_budgets_are_disabled_and_narrowing_checks_every_cap() {
        let c = configuration();
        let zero = &c.budget_caps;
        assert!(zero.is_within(zero));
        for key in fixture()["budget_caps"].as_object().unwrap().keys() {
            let mut v = fixture();
            v["budget_caps"][key] = json!(u64::MAX.to_string());
            let high: PolicyConfiguration = serde_json::from_value(v).unwrap();
            assert!(!high.budget_caps.is_within(zero));
            assert!(zero.is_within(&high.budget_caps));
        }
    }
    #[test]
    fn profile_bytes_are_verified_without_claiming_runtime_qualification() {
        let p = configuration().execution.profile;
        assert!(matches!(
            p.verify_bytes(None),
            Err(IdentityError::MissingBlob)
        ));
        assert!(matches!(
            p.verify_bytes(Some(b"tampered")),
            Err(IdentityError::DigestMismatch)
        ));
        p.verify_bytes(Some(b"profile")).unwrap();
        let empty = ProfilePin {
            digest: Digest::of_bytes(b""),
            ..p
        };
        empty.verify_bytes(Some(b"")).unwrap();
    }
    #[test]
    fn captured_path_verification_uses_exact_manifest_entries() {
        let manifest = ArtifactManifest::new(vec![Entry::from_bytes(
            "a.rs".parse().unwrap(),
            b"a",
            false,
        )])
        .unwrap();
        let mut c = configuration();
        c.protected_paths = vec!["a.rs".parse().unwrap()];
        c.verify_paths(&manifest).unwrap();
        c.rules[0].matcher.scope = Scope {
            kind: ScopeKind::ExactPaths,
            paths: vec!["A.rs".parse().unwrap()],
        };
        assert!(c.verify_paths(&manifest).is_err());
        c.rules[0].matcher.scope.paths.clear();
        c.protected_paths = vec!["a.*".parse().unwrap()];
        assert!(c.verify_paths(&manifest).is_err());
    }
    #[test]
    fn conflicting_rules_remain_representable_without_order_selecting_an_allow() {
        let mut c = configuration();
        let mut block = c.rules[0].clone();
        block.rule_id = "block-marker".into();
        block.action = Action::Block;
        c.rules.push(block);
        c.validate().unwrap();
        c.rules.reverse();
        c.validate().unwrap();
        // Configuration validation does not evaluate the conflict or issue a grant.
        assert_eq!(c.rules[0].action, Action::Block);
    }
}
