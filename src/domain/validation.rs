//! Closed validation plans, complete reports and deterministic aggregation.
//!
//! These contracts describe observed checks. They do not launch commands,
//! qualify a profile, grant authority or prove semantic equivalence.
#![expect(
    dead_code,
    reason = "Validation contracts retain helpers beyond current callers."
)]
use super::{
    artifact::{ArtifactManifest, InventoryDisposition, InventoryItem},
    error::ReasonCode,
    identity::{
        BlobRef, BlobRole, Digest, IdentityError, Int, OperationId, RecordRef, RelativePath,
        Timestamp, UInt,
    },
    policy::CheckCategory,
    profiles::CheckConfiguration,
    records::{ComponentIdentity, PolicyPayload, StoredRecord},
};
use serde::{
    Deserialize, Deserializer,
    de::{self, MapAccess, Visitor},
};
use std::{collections::BTreeSet, fmt, marker::PhantomData};

pub(crate) fn invalid(message: &'static str) -> IdentityError {
    IdentityError::InvalidDocument(message)
}
pub(crate) fn object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<T, D::Error> {
    struct V<T>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for V<T> {
        type Value = T;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a closed validation/profile object")
        }
        fn visit_map<A: MapAccess<'de>>(self, m: A) -> Result<T, A::Error> {
            T::deserialize(de::value::MapAccessDeserializer::new(m))
        }
    }
    d.deserialize_map(V(PhantomData))
}
pub(crate) fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    Option::deserialize(d)
}
macro_rules! closed {
    ($name:ident { $($(#[$attr:meta])* $field:ident:$ty:ty),+ $(,)? }) => {
        #[derive(Clone,Debug,PartialEq,Eq,serde::Serialize, schemars::JsonSchema)]
        pub struct $name { $($(#[$attr])* pub $field:$ty),+ }
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D:serde::Deserializer<'de>>(d:D)->Result<Self,D::Error> {
                #[derive(serde::Deserialize)] #[serde(deny_unknown_fields)]
                struct Fields { $($(#[$attr])* $field:$ty),+ }
                let f:Fields=$crate::domain::validation::object(d)?;
                let value=Self{$($field:f.$field),+};
                value.validate().map_err(serde::de::Error::custom)?; Ok(value)
            }
        }
    };
}
pub(crate) use closed;
macro_rules! tags {
    ($name:ident { $($variant:ident=>$wire:literal),+ $(,)? }) => {
        #[derive(Clone,Copy,Debug,PartialEq,Eq,serde::Serialize, schemars::JsonSchema)]
        pub enum $name { $(#[serde(rename=$wire)] $variant),+ }
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D:serde::Deserializer<'de>>(d:D)->Result<Self,D::Error> {
                match String::deserialize(d)?.as_str() { $( $wire=>Ok(Self::$variant), )+
                    _=>Err(serde::de::Error::custom(concat!("unsupported ",stringify!($name)))) }
            }
        }
    };
}
pub(crate) use tags;
pub(crate) fn nonblank(value: &str) -> Result<(), IdentityError> {
    if value.trim().is_empty() || value.chars().any(char::is_control) {
        Err(invalid("blank or control-bearing identifier"))
    } else {
        Ok(())
    }
}
pub(crate) fn unique_refs(values: &[RecordRef]) -> Result<(), IdentityError> {
    if values.windows(2).any(|w| w[0].record_id >= w[1].record_id) {
        Err(invalid("references must be sorted and unique"))
    } else {
        Ok(())
    }
}
tags!(CheckStatus { Pass=>"PASS",Fail=>"FAIL",Error=>"ERROR",Timeout=>"TIMEOUT",Unavailable=>"UNAVAILABLE",Skipped=>"SKIPPED",NotApplicable=>"NOT_APPLICABLE" });
tags!(Aggregate { Pass=>"PASS",Fail=>"FAIL",Incomplete=>"INCOMPLETE" });
tags!(ValidationStage { Preflight=>"PREFLIGHT",Baseline=>"BASELINE",Candidate=>"CANDIDATE" });
tags!(PrivacyResult { Pass=>"PASS",Fail=>"FAIL",NotEvaluated=>"NOT_EVALUATED" });

closed!(CheckSpec {
    check_id:String, category:CheckCategory, required:bool, command_profile:String,
    tool:ComponentIdentity, configuration:CheckConfiguration, covered_paths:Vec<RelativePath>
});
impl CheckSpec {
    pub fn validate(&self) -> Result<(), IdentityError> {
        nonblank(&self.check_id)?;
        nonblank(&self.command_profile)?;
        self.configuration.validate()?;
        if self.command_profile != self.configuration.profile.profile_id
            || self.covered_paths.windows(2).any(|w| w[0] >= w[1])
        {
            return Err(invalid(
                "check identity or covered-path ordering is invalid",
            ));
        }
        Ok(())
    }
}
closed!(CheckResult {
    check_id:String, result:CheckStatus,
    #[serde(deserialize_with="nullable")] exit_code:Option<Int>,
    duration_ms:UInt, evidence_refs:Vec<RecordRef>,
    #[serde(deserialize_with="nullable")] diagnostic:Option<BlobRef>,
    #[serde(deserialize_with="nullable")] reason_code:Option<ReasonCode>
});
impl CheckResult {
    pub fn validate(&self) -> Result<(), IdentityError> {
        nonblank(&self.check_id)?;
        unique_refs(&self.evidence_refs)?;
        if (self.result == CheckStatus::Pass
            && (self.reason_code.is_some() || self.exit_code.is_some_and(|e| e.get() != 0)))
            || (self.result != CheckStatus::Pass && self.reason_code.is_none())
            || self
                .diagnostic
                .as_ref()
                .is_some_and(|b| b.role != BlobRole::Diagnostic)
        {
            return Err(invalid(
                "check status, exit code, diagnostic role or reason disagree",
            ));
        }
        Ok(())
    }
}
closed!(Coverage {
    #[serde(deserialize_with="nullable")] scope_artifact_hash:Option<Digest>,
    included_paths:Vec<RelativePath>, excluded_items:Vec<InventoryItem>,
    unsupported_items:Vec<InventoryItem>, limitations:Vec<String>
});
impl Coverage {
    pub fn validate(&self) -> Result<(), IdentityError> {
        if self.included_paths.windows(2).any(|w| w[0] >= w[1])
            || (self.scope_artifact_hash.is_none() && !self.included_paths.is_empty())
        {
            return Err(invalid(
                "coverage paths require a scope and canonical ordering",
            ));
        }
        let mut seen = self.included_paths.iter().collect::<BTreeSet<_>>();
        for (items, kind) in [
            (&self.excluded_items, InventoryDisposition::Excluded),
            (&self.unsupported_items, InventoryDisposition::Unsupported),
        ] {
            if items.windows(2).any(|w| w[0].path() >= w[1].path()) {
                return Err(invalid("coverage inventory ordering is invalid"));
            }
            for item in items {
                if item.disposition() != kind || !seen.insert(item.path()) {
                    return Err(invalid("coverage overlaps or mislabels an inventory item"));
                }
            }
        }
        for text in &self.limitations {
            nonblank(text)?;
        }
        Ok(())
    }
    pub fn verify_manifest(
        &self,
        manifest: &ArtifactManifest,
        baseline: bool,
    ) -> Result<(), IdentityError> {
        self.validate()?;
        let paths = manifest
            .entries()
            .iter()
            .map(|e| e.path().clone())
            .collect::<Vec<_>>();
        if paths != self.included_paths
            || (baseline && self.scope_artifact_hash != Some(manifest.digest()?))
        {
            return Err(invalid("artifact differs from frozen validation coverage"));
        }
        Ok(())
    }
}
closed!(EnvironmentIdentity {
    platform_profile:String, toolchain:Vec<ComponentIdentity>,
    #[serde(deserialize_with="nullable")] sandbox_profile:Option<String>,
    execution_profile_ref:String, privacy_result:PrivacyResult
});
impl EnvironmentIdentity {
    pub fn validate(&self) -> Result<(), IdentityError> {
        nonblank(&self.platform_profile)?;
        nonblank(&self.execution_profile_ref)?;
        if let Some(s) = &self.sandbox_profile {
            nonblank(s)?;
        }
        let mut names = BTreeSet::new();
        for tool in &self.toolchain {
            if !names.insert(tool.name()) {
                return Err(invalid("duplicate environment tool identity"));
            }
        }
        Ok(())
    }
}
closed!(ValidationPlanPayload {
    policy_ref:RecordRef, checks:Vec<CheckSpec>, coverage:Coverage, configuration_revision:String
});
impl ValidationPlanPayload {
    pub fn validate(&self) -> Result<(), IdentityError> {
        nonblank(&self.configuration_revision)?;
        self.coverage.validate()?;
        if self.checks.is_empty()
            || self
                .checks
                .windows(2)
                .any(|w| w[0].check_id >= w[1].check_id)
        {
            return Err(invalid(
                "validation checks must be nonempty, sorted and unique",
            ));
        }
        for check in &self.checks {
            check.validate()?;
            if check
                .covered_paths
                .iter()
                .any(|p| !self.coverage.included_paths.contains(p))
            {
                return Err(invalid("a check covers a path outside frozen coverage"));
            }
        }
        let comparison = self.checks[0].configuration.comparison;
        if self
            .checks
            .iter()
            .any(|c| c.configuration.comparison != comparison)
        {
            return Err(invalid("mixed preflight/comparison configurations"));
        }
        let floor = if comparison == super::profiles::Comparison::None {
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
        if floor.iter().any(|category| {
            !self
                .checks
                .iter()
                .any(|c| c.required && c.category == *category)
        }) {
            return Err(invalid(
                "validation plan weakens its mandatory category floor",
            ));
        }
        Ok(())
    }
    pub fn verify_policy(&self, policy: &StoredRecord<PolicyPayload>) -> Result<(), IdentityError> {
        policy.verify_reference(&self.policy_ref, policy.record().run_id())?;
        self.validate()
    }
}
closed!(ValidationReportPayload {
    validation_plan_ref:RecordRef, stage:ValidationStage,
    #[serde(deserialize_with="nullable")] artifact_hash:Option<Digest>,
    operation_id:OperationId, started_at:Timestamp, finished_at:Timestamp,
    checks:Vec<CheckResult>, aggregate:Aggregate, environment:EnvironmentIdentity
});
impl ValidationReportPayload {
    pub fn validate(&self) -> Result<(), IdentityError> {
        self.environment.validate()?;
        if self.started_at > self.finished_at
            || (self.stage == ValidationStage::Preflight) != (self.artifact_hash.is_none())
            || self.checks.is_empty()
            || self
                .checks
                .windows(2)
                .any(|w| w[0].check_id >= w[1].check_id)
            || (self.aggregate == Aggregate::Pass
                && self.environment.privacy_result != PrivacyResult::Pass)
        {
            return Err(invalid(
                "invalid validation report time, scope, ordering or privacy result",
            ));
        }
        for result in &self.checks {
            result.validate()?;
        }
        Ok(())
    }
    pub fn verify_plan(
        &self,
        plan: &StoredRecord<ValidationPlanPayload>,
        run: super::identity::RunId,
    ) -> Result<(), IdentityError> {
        plan.verify_reference(&self.validation_plan_ref, run)?;
        self.validate()?;
        let specs = &plan.record().payload().checks;
        if specs.len() != self.checks.len()
            || specs.iter().zip(&self.checks).any(|(s, r)| {
                s.check_id != r.check_id || s.required && r.result == CheckStatus::NotApplicable
            })
            || aggregate(specs, &self.checks) != self.aggregate
        {
            return Err(invalid(
                "report does not completely and truthfully cover its exact plan",
            ));
        }
        if self.stage == ValidationStage::Baseline
            && self.artifact_hash != plan.record().payload().coverage.scope_artifact_hash
        {
            return Err(invalid(
                "baseline artifact differs from its frozen coverage",
            ));
        }
        Ok(())
    }
}
pub fn aggregate(specs: &[CheckSpec], results: &[CheckResult]) -> Aggregate {
    if specs.iter().filter(|s| s.required).any(|s| {
        results
            .iter()
            .any(|r| r.check_id == s.check_id && r.result == CheckStatus::Fail)
    }) {
        return Aggregate::Fail;
    }
    let expected = specs
        .iter()
        .map(|s| s.check_id.as_str())
        .collect::<BTreeSet<_>>();
    let actual = results
        .iter()
        .map(|r| r.check_id.as_str())
        .collect::<BTreeSet<_>>();
    if expected.len() != specs.len()
        || actual.len() != results.len()
        || expected != actual
        || specs.iter().filter(|s| s.required).any(|s| {
            !results
                .iter()
                .any(|r| r.check_id == s.check_id && r.result == CheckStatus::Pass)
        })
    {
        Aggregate::Incomplete
    } else {
        Aggregate::Pass
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::{
        domain::{
            error::BuiltinReason,
            identity::{canonical_json, decode_json},
        },
        validation::plan::tests::Fixture,
        wash::plan::tests::{now, record},
    };
    fn result(id: &str, status: CheckStatus) -> CheckResult {
        CheckResult {
            check_id: id.into(),
            result: status,
            exit_code: None,
            duration_ms: UInt::new(0),
            evidence_refs: vec![],
            diagnostic: None,
            reason_code: if status == CheckStatus::Pass {
                None
            } else {
                Some(BuiltinReason::CheckIncomplete.into())
            },
        }
    }
    #[test]
    fn aggregation_preserves_fail_precedence_and_detects_missing_duplicate_unknown_results() {
        let f = Fixture::new();
        let specs = f.preflight().record().payload().checks.clone();
        let mut results = specs
            .iter()
            .map(|s| result(&s.check_id, CheckStatus::Pass))
            .collect::<Vec<_>>();
        assert_eq!(aggregate(&specs, &results), Aggregate::Pass);
        let complete = results.clone();
        results.pop();
        assert_eq!(aggregate(&specs, &results), Aggregate::Incomplete);
        results.push(complete[0].clone());
        assert_eq!(aggregate(&specs, &results), Aggregate::Incomplete);
        results = complete.clone();
        results[0].check_id = "unknown".into();
        assert_eq!(aggregate(&specs, &results), Aggregate::Incomplete);
        results = complete;
        results[0] = result(&specs[0].check_id, CheckStatus::Fail);
        results.pop();
        assert_eq!(aggregate(&specs, &results), Aggregate::Fail);
    }
    #[test]
    fn check_result_wire_requires_nullable_keys_and_rejects_unknown_duplicate_and_positional_fields()
     {
        let value = serde_json::to_value(result("check", CheckStatus::Pass)).unwrap();
        let bytes = serde_json::to_vec(&value).unwrap();
        assert!(decode_json::<CheckResult>(&bytes).is_ok());
        for key in ["exit_code", "diagnostic", "reason_code"] {
            let mut v = value.clone();
            v.as_object_mut().unwrap().remove(key);
            assert!(
                decode_json::<CheckResult>(&serde_json::to_vec(&v).unwrap()).is_err(),
                "{key}"
            );
        }
        let mut v = value.clone();
        v["extra"] = true.into();
        assert!(decode_json::<CheckResult>(&serde_json::to_vec(&v).unwrap()).is_err());
        let duplicate =
            String::from_utf8(bytes)
                .unwrap()
                .replacen('{', "{\"check_id\":\"other\",", 1);
        assert!(decode_json::<CheckResult>(duplicate.as_bytes()).is_err());
        assert!(decode_json::<CheckResult>(br#"["check","PASS",null,0,[],null,null]"#).is_err());
        let mut bad = result("check", CheckStatus::Error);
        bad.reason_code = None;
        assert!(bad.validate().is_err());
        bad = result("check", CheckStatus::Pass);
        bad.exit_code = Some(Int::new(7));
        assert!(bad.validate().is_err());
    }
    #[test]
    fn report_envelopes_hash_roundtrip_and_reject_weakened_or_rebound_coverage() {
        let f = Fixture::new();
        let plan = f.preflight();
        let definition = match &f
            .registry
            .resolve(
                &f.policy
                    .record()
                    .payload()
                    .configuration()
                    .execution
                    .profile,
            )
            .unwrap()
            .definition
        {
            crate::domain::profiles::Definition::Runner(d) => d,
            _ => panic!(),
        };
        let payload = ValidationReportPayload {
            validation_plan_ref: plan.reference(),
            stage: ValidationStage::Preflight,
            artifact_hash: None,
            operation_id: OperationId::from_random_bytes([90; 16]),
            started_at: now(1),
            finished_at: now(2),
            checks: plan
                .record()
                .payload()
                .checks
                .iter()
                .map(|s| result(&s.check_id, CheckStatus::Pass))
                .collect(),
            aggregate: Aggregate::Pass,
            environment: EnvironmentIdentity {
                platform_profile: definition.platform.clone(),
                toolchain: definition.runtime.components.clone(),
                sandbox_profile: Some(definition.backend.clone()),
                execution_profile_ref: "fixture".into(),
                privacy_result: PrivacyResult::Pass,
            },
        };
        let stored = record(56, payload.clone());
        let bytes = stored.record().canonical_bytes().unwrap();
        let decoded =
            crate::domain::records::RecordEnvelope::<ValidationReportPayload>::from_json(&bytes)
                .unwrap();
        assert_eq!(decoded.digest().unwrap(), stored.reference().record_hash);
        assert_eq!(canonical_json(&bytes).unwrap(), bytes);
        assert!(payload.verify_plan(&plan, plan.record().run_id()).is_ok());
        let mut changed = payload.clone();
        changed.checks.pop();
        assert!(changed.verify_plan(&plan, plan.record().run_id()).is_err());
        changed = payload.clone();
        changed.checks[0] = result(&changed.checks[0].check_id, CheckStatus::NotApplicable);
        changed.aggregate = Aggregate::Incomplete;
        assert!(changed.verify_plan(&plan, plan.record().run_id()).is_err());
        changed = payload;
        changed.stage = ValidationStage::Baseline;
        assert!(changed.validate().is_err());
        let mut coverage = plan.record().payload().coverage.clone();
        coverage.included_paths.push("outside.rs".parse().unwrap());
        assert!(coverage.validate().is_err());
    }
}
