//! Proposal eligibility, protections, precedence, and recorded reasons.
//!
//! Pure evaluation consumes verified record bindings and explicit facts supplied
//! by trusted analysis/registry adapters. Facts are not inferred from confidence,
//! model text, or explanations. A decision grants no execution authority; exact
//! plan resolution, current grants, and effect-boundary rechecks remain separate.

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "Coordinator and analysis consumers are under construction."
    )
)]

use super::compile::CompiledPolicy;
use crate::domain::{
    artifact::{ArtifactManifest, Entry},
    error::{BuiltinReason, ReasonCode},
    identity::{Digest, IdentityError, ProposalId, RecordRef, RunId, UInt},
    policy::{Action, PolicyConfiguration, Rule, RuleCategory, ScopeKind},
    records::{
        DecisionData, DecisionPayload, FindingCategory, FindingPayload, Location, PolicyPayload,
        StoredRecord,
    },
};
use std::collections::BTreeMap;

/// No unknown gate is interpreted as a passing observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    Pass,
    Fail,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentStatus {
    OptionalMarker,
    OptionalMetadata,
    ExplicitRefactor,
    Protected,
    Ambiguous,
    Unsupported,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeAction {
    Remove,
    Transform,
}
impl ChangeAction {
    fn action(self) -> Action {
        match self {
            Self::Remove => Action::Remove,
            Self::Transform => Action::Transform,
        }
    }
}

/// Facts must be measured against these exact captured bytes and location.
/// Optional classifications include format/syntax context and notice eligibility.
#[derive(Clone)]
pub struct EligibilityFacts {
    pub artifact_hash: Digest,
    pub location: Location,
    pub content: ContentStatus,
    pub adapter_supported: Gate,
    pub scope_allowed: Gate,
    pub profile_qualified: Gate,
    pub budget_available: Gate,
    pub analysis_complete: Gate,
    pub protected_overlap_clear: Gate,
    pub confirmed_secret: bool,
    pub suspected_malicious: bool,
}

pub enum Subject<'a> {
    Finding {
        reference: RecordRef,
        record: &'a StoredRecord<FindingPayload>,
    },
    Refactor {
        location: &'a Location,
        explicit_request: Gate,
    },
}

/// Binds a proposed disposition to a plan/proposal. This is not a plan verifier.
pub struct ChangeIntent {
    pub artifact_hash: Digest,
    pub location: Location,
    pub plan_ref: RecordRef,
    pub proposal_id: ProposalId,
    pub action: ChangeAction,
    pub supported_replacement: Gate,
    pub validation_preserved: Gate,
    pub replacement_bytes: UInt,
}

/// Coordinator obligations are distinct from the affected content's disposition.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Restrictions {
    pub block_project_execution: bool,
    pub block_export: bool,
    pub exclude_from_model: bool,
}
pub struct Evaluation {
    decision: DecisionPayload,
    restrictions: Restrictions,
}
impl Evaluation {
    pub fn decision(&self) -> &DecisionPayload {
        &self.decision
    }
    pub fn restrictions(&self) -> Restrictions {
        self.restrictions
    }
    pub fn into_decision(self) -> DecisionPayload {
        self.decision
    }
}

pub struct Evaluator<'a> {
    configuration: &'a PolicyConfiguration,
    policy_ref: RecordRef,
    run_id: RunId,
    manifest: &'a ArtifactManifest,
    artifact_hash: Digest,
}
fn invalid(message: &'static str) -> IdentityError {
    IdentityError::InvalidDocument(message)
}
impl<'a> Evaluator<'a> {
    /// Bind the exact published effective POLICY to its verified compilation.
    pub fn new(
        compiled: &CompiledPolicy,
        policy: &'a StoredRecord<PolicyPayload>,
        policy_ref: RecordRef,
        run_id: RunId,
        manifest: &'a ArtifactManifest,
    ) -> Result<Self, IdentityError> {
        policy.verify_reference(&policy_ref, run_id)?;
        let configuration = policy.record().payload().configuration();
        if configuration != compiled.configuration() {
            return Err(invalid("effective policy differs from its compilation"));
        }
        let bound = compiled.clone().into_record(
            policy.record().payload().policy_id().to_owned(),
            policy.record().payload().policy_version().to_owned(),
            policy.record().record_id(),
            policy.record().recorded_at(),
        )?;
        if bound.run_id() != run_id {
            return Err(invalid("effective policy run differs from its compilation"));
        }
        configuration.verify_paths(manifest)?;
        Ok(Self {
            configuration,
            policy_ref,
            run_id,
            manifest,
            artifact_hash: manifest.digest()?,
        })
    }

    pub fn evaluate(
        &self,
        subject: Subject<'_>,
        facts: &EligibilityFacts,
        change: Option<&ChangeIntent>,
    ) -> Result<Evaluation, IdentityError> {
        let (category, detector, location, finding_refs, explicit) = match subject {
            Subject::Finding { reference, record } => {
                record.verify_reference(&reference, self.run_id)?;
                let finding = record.record().payload();
                finding.verify_locations(self.manifest)?;
                (
                    RuleCategory::Finding(finding.category()),
                    finding.rule_id(),
                    finding.location(),
                    vec![reference],
                    Gate::Unknown,
                )
            }
            Subject::Refactor {
                location,
                explicit_request,
            } => {
                location.verify_manifest(self.manifest)?;
                (
                    RuleCategory::RefactorRequest,
                    None,
                    location,
                    vec![],
                    explicit_request,
                )
            }
        };
        if facts.artifact_hash != self.artifact_hash || facts.location != *location {
            return Err(invalid(
                "eligibility facts do not bind this artifact and location",
            ));
        }
        if let Some(change) = change
            && (change.artifact_hash != self.artifact_hash || change.location != *location)
        {
            return Err(invalid(
                "change intent does not bind this artifact and location",
            ));
        }
        let compatible = match facts.content {
            ContentStatus::OptionalMarker => {
                category == RuleCategory::Finding(FindingCategory::ExplicitMarker)
            }
            ContentStatus::OptionalMetadata => {
                category == RuleCategory::Finding(FindingCategory::Metadata)
            }
            ContentStatus::ExplicitRefactor => category == RuleCategory::RefactorRequest,
            _ => true,
        };
        if !compatible {
            return Err(invalid(
                "eligibility classification conflicts with the subject category",
            ));
        }
        let matched: Vec<&Rule> = self
            .configuration
            .rules
            .iter()
            .filter(|rule| self.matches(rule, category, detector, location))
            .collect();
        let mut reasons: BTreeMap<String, ReasonCode> = matched
            .iter()
            .map(|r| (r.reason_code.as_str().to_owned(), r.reason_code.clone()))
            .collect();
        let mut ids: Vec<_> = matched.iter().map(|r| r.rule_id.clone()).collect();
        ids.sort();
        let restrictions = Restrictions {
            block_project_execution: facts.suspected_malicious,
            block_export: facts.confirmed_secret
                || facts.suspected_malicious
                || category == RuleCategory::Finding(FindingCategory::SecretCandidate),
            exclude_from_model: facts.confirmed_secret
                || category == RuleCategory::Finding(FindingCategory::SecretCandidate),
        };
        let mut finish = |action: Action,
                          reason: Option<BuiltinReason>,
                          explanation: &str|
         -> Result<Evaluation, IdentityError> {
            if let Some(reason) = reason {
                let code: ReasonCode = reason.into();
                reasons.insert(code.as_str().to_owned(), code);
            }
            let data = DecisionData {
                artifact_hash: self.artifact_hash,
                plan_ref: change.map(|c| c.plan_ref),
                proposal_ids: change.map(|c| vec![c.proposal_id]).unwrap_or_default(),
                finding_refs: finding_refs.clone(),
                policy_ref: self.policy_ref,
                action,
                matched_rule_ids: ids.clone(),
                reason_codes: reasons.values().cloned().collect(),
                explanation: explanation.to_owned(),
            };
            Ok(Evaluation {
                decision: DecisionPayload::new(data)?,
                restrictions,
            })
        };
        // Independent hazards survive every content disposition, including preserve.
        if facts.confirmed_secret {
            return finish(
                Action::Block,
                Some(BuiltinReason::SecretUnresolved),
                "Confirmed secret blocks accepted export; remediate input in a new run.",
            );
        }
        if let Some(change) = change {
            if change.supported_replacement != Gate::Pass {
                return finish(
                    Action::Block,
                    Some(BuiltinReason::OperationUnsupported),
                    "Requested operation is not a verified supported replacement.",
                );
            }
            if change.validation_preserved != Gate::Pass {
                return finish(
                    Action::Block,
                    Some(BuiltinReason::CheckIncomplete),
                    "The proposed change does not have verified preservation of validation requirements.",
                );
            }
        }
        if matched.iter().any(|r| r.action == Action::Block) {
            return finish(
                Action::Block,
                None,
                "A matching restrictive rule blocks this subject.",
            );
        }
        let protected = facts.content == ContentStatus::Protected
            || category == RuleCategory::Finding(FindingCategory::ProtectedNotice)
            || self.protected_path(location)
            || matched.iter().any(|r| r.action == Action::Preserve);
        if category == RuleCategory::Finding(FindingCategory::SecretCandidate) {
            return finish(
                if protected && change.is_some() {
                    Action::Block
                } else {
                    Action::HumanReview
                },
                Some(BuiltinReason::SecretUnresolved),
                "Unresolved secret candidate requires review, model-context exclusion, and an export hold; protected edits remain blocked.",
            );
        }
        if protected {
            return finish(
                if change.is_some() {
                    Action::Block
                } else {
                    Action::Preserve
                },
                Some(BuiltinReason::ProtectedContent),
                "Protected content is retained; an overlapping proposed edit is blocked.",
            );
        }
        if facts.suspected_malicious {
            return finish(
                Action::HumanReview,
                Some(BuiltinReason::ReviewRequired),
                "Suspected malicious behavior requires review before project execution.",
            );
        }
        for (gate, reason) in [
            (facts.scope_allowed, BuiltinReason::ScopeDenied),
            (facts.profile_qualified, BuiltinReason::ProfileUnqualified),
            (facts.budget_available, BuiltinReason::BudgetExceeded),
        ] {
            if gate != Gate::Pass && change.is_some() {
                return finish(
                    Action::Block,
                    Some(reason),
                    "A required scope, profile, or budget prerequisite has not passed.",
                );
            }
        }
        if facts.analysis_complete != Gate::Pass
            || facts.content == ContentStatus::Ambiguous
            || matched.iter().any(|r| r.action == Action::HumanReview)
        {
            return finish(
                Action::HumanReview,
                Some(BuiltinReason::ReviewRequired),
                "Classification, analysis coverage, or a matching rule requires human review.",
            );
        }
        if matches!(
            category,
            RuleCategory::Finding(FindingCategory::Telemetry | FindingCategory::Dependency)
        ) {
            return finish(
                Action::HumanReview,
                Some(BuiltinReason::ReviewRequired),
                "Telemetry and dependency findings require disposition; automatic modification is unavailable.",
            );
        }
        if facts.content == ContentStatus::Unsupported
            || matches!(
                category,
                RuleCategory::Finding(FindingCategory::Unsupported | FindingCategory::Unknown)
            )
        {
            return finish(
                if change.is_some() {
                    Action::Block
                } else {
                    Action::Preserve
                },
                Some(BuiltinReason::OperationUnsupported),
                "Unsupported material is retained; requested unsupported cleanup cannot proceed.",
            );
        }
        if category == RuleCategory::RefactorRequest && explicit != Gate::Pass {
            return finish(
                Action::Block,
                Some(BuiltinReason::ScopeDenied),
                "Refactoring requires a verified explicit request.",
            );
        }
        let removes = matched.iter().any(|r| r.action == Action::Remove);
        let transforms = matched.iter().any(|r| r.action == Action::Transform);
        if removes && transforms {
            return finish(
                Action::HumanReview,
                Some(BuiltinReason::ReviewRequired),
                "Matching REMOVE and TRANSFORM rules conflict; rule order selects no winner.",
            );
        }
        let selected = if removes {
            Some(Action::Remove)
        } else if transforms {
            Some(Action::Transform)
        } else {
            None
        };
        if let Some(action) = selected {
            let caps = &self.configuration.budget_caps;
            if caps.max_changed_files.get() == 0
                || caps.max_replacement_bytes.get() == 0
                || change
                    .is_some_and(|c| c.replacement_bytes.get() > caps.max_replacement_bytes.get())
            {
                return finish(
                    Action::Block,
                    Some(BuiltinReason::BudgetExceeded),
                    "Policy change caps are disabled or the proposed replacement exceeds its byte cap.",
                );
            }
            if change.is_some_and(|c| c.action.action() != action) {
                return finish(
                    Action::Block,
                    Some(BuiltinReason::ScopeDenied),
                    "Requested action is not permitted by the matching allow rules.",
                );
            }
            let exact_bytes = location.path().is_some()
                && location.file_blob_hash().is_some()
                && (facts.content != ContentStatus::OptionalMarker
                    || location.byte_range().is_some());
            if facts.adapter_supported != Gate::Pass
                || facts.protected_overlap_clear != Gate::Pass
                || !exact_bytes
            {
                return finish(
                    if change.is_some() {
                        Action::Block
                    } else {
                        Action::HumanReview
                    },
                    Some(BuiltinReason::EvidenceInvalid),
                    "Supported adapter, exact bytes, and protected-content clearance must all be verified.",
                );
            }
            if [
                facts.scope_allowed,
                facts.profile_qualified,
                facts.budget_available,
            ]
            .iter()
            .any(|g| *g != Gate::Pass)
            {
                return finish(
                    Action::HumanReview,
                    Some(BuiltinReason::ReviewRequired),
                    "Eligibility prerequisites remain unresolved.",
                );
            }
            return finish(
                action,
                None,
                "Matching policy and supplied eligibility facts permit this disposition; execution requires separate current authority.",
            );
        }
        finish(
            if change.is_some() {
                Action::Block
            } else {
                Action::Preserve
            },
            Some(BuiltinReason::ScopeDenied),
            "No matching allow rule permits the proposed change; unmatched findings are retained.",
        )
    }

    fn matches(
        &self,
        rule: &Rule,
        category: RuleCategory,
        detector: Option<&str>,
        location: &Location,
    ) -> bool {
        if rule.matcher.category != category {
            return false;
        }
        if !rule.matcher.detector_rule_ids.is_empty()
            && !detector.is_some_and(|id| rule.matcher.detector_rule_ids.iter().any(|d| d == id))
        {
            return false;
        }
        if rule.matcher.scope.kind == ScopeKind::AllCaptured {
            return true;
        }
        if let Some(path) = location.path() {
            return rule.matcher.scope.paths.contains(path);
        }
        if rule.is_permissive() {
            return false;
        }
        if let Some(hash) = location.file_blob_hash() {
            return self.manifest.entries().iter().any(|entry|matches!(entry,Entry::File{path,blob_hash,..} if *blob_hash==hash && rule.matcher.scope.paths.contains(path)));
        }
        !rule.matcher.scope.paths.is_empty()
    }
    fn protected_path(&self, location: &Location) -> bool {
        let protects = |path: &crate::domain::identity::RelativePath| {
            self.configuration.protected_paths.iter().any(|protected| {
                protected == path
                    || (self
                        .manifest
                        .entries()
                        .iter()
                        .any(|e| matches!(e,Entry::Directory{path,..} if path==protected))
                        && path
                            .as_str()
                            .strip_prefix(protected.as_str())
                            .is_some_and(|suffix| suffix.starts_with('/')))
            })
        };
        if let Some(path) = location.path() {
            return protects(path);
        }
        if let Some(hash) = location.file_blob_hash() {
            return self.manifest.entries().iter().any(|e|matches!(e,Entry::File{path,blob_hash,..} if *blob_hash==hash && protects(path)));
        }
        !self.configuration.protected_paths.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        domain::{
            identity::{RecordId, Timestamp, UInt},
            policy::{RuleMatch, Scope, tests::configuration as base_configuration},
            records::{
                ByteRange, ComponentIdentity, Confidence, FindingData, IdentityStatus,
                RecordEnvelope,
            },
        },
        policy::compile::{CompileLimits, compile},
    };
    use serde_json::json;

    fn run() -> RunId {
        RunId::from_random_bytes([1; 16])
    }
    fn configuration() -> PolicyConfiguration {
        let mut c = base_configuration();
        c.budget_caps.max_changed_files = UInt::new(2);
        c.budget_caps.max_replacement_bytes = UInt::new(100);
        c
    }
    fn id(n: u8) -> RecordId {
        RecordId::from_random_bytes([n; 16])
    }
    fn now() -> Timestamp {
        "2026-10-20T00:00:00.000Z".parse().unwrap()
    }
    struct Harness {
        compiled: CompiledPolicy,
        policy: StoredRecord<PolicyPayload>,
        manifest: ArtifactManifest,
        finding: StoredRecord<FindingPayload>,
        facts: EligibilityFacts,
        change: ChangeIntent,
    }
    impl Harness {
        fn new(c: PolicyConfiguration, category: FindingCategory) -> Self {
            let manifest = ArtifactManifest::new(vec![
                Entry::from_bytes("a.rs".parse().unwrap(), b"abc", false),
                Entry::from_bytes("b.rs".parse().unwrap(), b"abc", false),
            ])
            .unwrap();
            let location = Location::new(
                Some("a.rs".parse().unwrap()),
                Some(Digest::of_bytes(b"abc")),
                Some(ByteRange::new(UInt::new(0), UInt::new(3)).unwrap()),
            )
            .unwrap();
            Self::with_manifest(c, category, manifest, location)
        }
        fn with_manifest(
            c: PolicyConfiguration,
            category: FindingCategory,
            manifest: ArtifactManifest,
            location: Location,
        ) -> Self {
            let root = StoredRecord::new(
                RecordEnvelope::new(
                    id(2),
                    run(),
                    now(),
                    None,
                    PolicyPayload::new("root".into(), "1".into(), c).unwrap(),
                )
                .unwrap(),
            )
            .unwrap();
            let compiled = compile(
                root.reference(),
                run(),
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
                    .into_record("effective".into(), "1".into(), id(3), now())
                    .unwrap(),
            )
            .unwrap();
            let artifact_hash = manifest.digest().unwrap();
            let finding = FindingPayload::new(FindingData {
                artifact_hash,
                category,
                location: location.clone(),
                detector: ComponentIdentity::new(
                    "detector".into(),
                    None,
                    None,
                    IdentityStatus::Unknown,
                ),
                rule_id: Some("known-marker".into()),
                confidence: Confidence::Unscored,
                evidence: vec![],
                summary: "Observed marker".into(),
            })
            .unwrap();
            let finding =
                StoredRecord::new(RecordEnvelope::new(id(4), run(), now(), None, finding).unwrap())
                    .unwrap();
            let content = match category {
                FindingCategory::ExplicitMarker => ContentStatus::OptionalMarker,
                FindingCategory::Metadata => ContentStatus::OptionalMetadata,
                FindingCategory::ProtectedNotice => ContentStatus::Protected,
                _ => ContentStatus::Unsupported,
            };
            let facts = EligibilityFacts {
                artifact_hash,
                location: location.clone(),
                content,
                adapter_supported: Gate::Pass,
                scope_allowed: Gate::Pass,
                profile_qualified: Gate::Pass,
                budget_available: Gate::Pass,
                analysis_complete: Gate::Pass,
                protected_overlap_clear: Gate::Pass,
                confirmed_secret: false,
                suspected_malicious: false,
            };
            let change = ChangeIntent {
                artifact_hash,
                location,
                plan_ref: RecordRef {
                    record_id: id(7),
                    record_hash: Digest::of_bytes(b"plan"),
                },
                proposal_id: ProposalId::from_random_bytes([8; 16]),
                action: ChangeAction::Remove,
                supported_replacement: Gate::Pass,
                validation_preserved: Gate::Pass,
                replacement_bytes: UInt::new(0),
            };
            Self {
                compiled,
                policy,
                manifest,
                finding,
                facts,
                change,
            }
        }
        fn evaluator(&self) -> Evaluator<'_> {
            Evaluator::new(
                &self.compiled,
                &self.policy,
                self.policy.reference(),
                run(),
                &self.manifest,
            )
            .unwrap()
        }
        fn evaluate(&self, change: bool) -> Evaluation {
            self.evaluator()
                .evaluate(
                    Subject::Finding {
                        reference: self.finding.reference(),
                        record: &self.finding,
                    },
                    &self.facts,
                    change.then_some(&self.change),
                )
                .unwrap()
        }
        fn replace_finding(&mut self, v: serde_json::Value) {
            let payload: FindingPayload = serde_json::from_value(v).unwrap();
            self.finding =
                StoredRecord::new(RecordEnvelope::new(id(4), run(), now(), None, payload).unwrap())
                    .unwrap();
        }
    }
    fn marker() -> Harness {
        Harness::new(configuration(), FindingCategory::ExplicitMarker)
    }
    fn restrictive(c: &mut PolicyConfiguration, action: Action, name: &str) {
        let mut r = c.rules[0].clone();
        r.rule_id = name.into();
        r.action = action;
        r.reason_code = "PROFILE_RESTRICTIVE".parse().unwrap();
        c.rules.push(r);
    }
    fn has_reason(result: &Evaluation, reason: &str) -> bool {
        result
            .decision()
            .reason_codes()
            .iter()
            .any(|r| r.as_str() == reason)
    }

    #[test]
    fn eligible_marker_disposition_binds_exact_policy_finding_plan_and_proposal() {
        let h = marker();
        let result = h.evaluate(true);
        let d = result.decision();
        assert_eq!(d.action(), Action::Remove);
        assert_eq!(d.policy_ref(), h.policy.reference());
        assert_eq!(d.finding_refs(), &[h.finding.reference()]);
        assert_eq!(d.plan_ref(), Some(h.change.plan_ref));
        assert_eq!(d.proposal_ids(), &[h.change.proposal_id]);
        assert_eq!(d.matched_rule_ids(), &["remove-marker"]);
        assert_eq!(result.restrictions(), Restrictions::default());
        d.verify_policy(&h.policy, run()).unwrap();
        d.verify_findings(std::slice::from_ref(&h.finding), run())
            .unwrap();
    }
    #[test]
    fn policy_reference_configuration_and_compilation_run_are_rechecked() {
        let h = marker();
        let wrong = RecordRef {
            record_hash: Digest::of_bytes(b"wrong"),
            ..h.policy.reference()
        };
        assert!(Evaluator::new(&h.compiled, &h.policy, wrong, run(), &h.manifest).is_err());
        let mut c = h.compiled.configuration().clone();
        c.budget_caps.max_files = UInt::new(1);
        let other = StoredRecord::new(
            RecordEnvelope::new(
                id(9),
                run(),
                now(),
                None,
                PolicyPayload::new("other".into(), "1".into(), c).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(
            Evaluator::new(&h.compiled, &other, other.reference(), run(), &h.manifest).is_err()
        );
        let other_run = RunId::from_random_bytes([9; 16]);
        let other = StoredRecord::new(
            RecordEnvelope::new(
                id(9),
                other_run,
                now(),
                None,
                h.policy.record().payload().clone(),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(
            Evaluator::new(
                &h.compiled,
                &other,
                other.reference(),
                other_run,
                &h.manifest
            )
            .is_err()
        );
    }
    #[test]
    fn finding_and_facts_cannot_be_rebound_to_other_hashes_locations_or_runs() {
        let mut h = marker();
        let wrong = RecordRef {
            record_hash: Digest::of_bytes(b"wrong"),
            ..h.finding.reference()
        };
        assert!(
            h.evaluator()
                .evaluate(
                    Subject::Finding {
                        reference: wrong,
                        record: &h.finding
                    },
                    &h.facts,
                    None
                )
                .is_err()
        );
        h.facts.artifact_hash = Digest::of_bytes(b"other");
        assert!(
            h.evaluator()
                .evaluate(
                    Subject::Finding {
                        reference: h.finding.reference(),
                        record: &h.finding
                    },
                    &h.facts,
                    None
                )
                .is_err()
        );
        h.facts.artifact_hash = h.manifest.digest().unwrap();
        h.facts.location = Location::new(
            Some("b.rs".parse().unwrap()),
            Some(Digest::of_bytes(b"abc")),
            None,
        )
        .unwrap();
        assert!(
            h.evaluator()
                .evaluate(
                    Subject::Finding {
                        reference: h.finding.reference(),
                        record: &h.finding
                    },
                    &h.facts,
                    None
                )
                .is_err()
        );
        h.facts.location = h.finding.record().payload().location().clone();
        let mut v = json!(h.finding.record().payload());
        v["artifact_hash"] = json!(Digest::of_bytes(b"foreign"));
        h.replace_finding(v);
        assert!(
            h.evaluator()
                .evaluate(
                    Subject::Finding {
                        reference: h.finding.reference(),
                        record: &h.finding
                    },
                    &h.facts,
                    None
                )
                .is_err()
        );
    }
    #[test]
    fn category_claims_and_change_intents_are_bound_to_the_same_subject() {
        let mut h = marker();
        h.facts.content = ContentStatus::OptionalMetadata;
        assert!(
            h.evaluator()
                .evaluate(
                    Subject::Finding {
                        reference: h.finding.reference(),
                        record: &h.finding
                    },
                    &h.facts,
                    None
                )
                .is_err()
        );
        h.facts.content = ContentStatus::OptionalMarker;
        h.change.artifact_hash = Digest::of_bytes(b"wrong");
        assert!(
            h.evaluator()
                .evaluate(
                    Subject::Finding {
                        reference: h.finding.reference(),
                        record: &h.finding
                    },
                    &h.facts,
                    Some(&h.change)
                )
                .is_err()
        );
        h.change.artifact_hash = h.facts.artifact_hash;
        h.change.location = Location::new(None, None, None).unwrap();
        assert!(
            h.evaluator()
                .evaluate(
                    Subject::Finding {
                        reference: h.finding.reference(),
                        record: &h.finding
                    },
                    &h.facts,
                    Some(&h.change)
                )
                .is_err()
        );
    }
    #[test]
    fn block_wins_over_allow_and_review_rules() {
        let mut c = configuration();
        restrictive(&mut c, Action::HumanReview, "review");
        restrictive(&mut c, Action::Block, "block");
        let h = Harness::new(c, FindingCategory::ExplicitMarker);
        assert_eq!(h.evaluate(true).decision().action(), Action::Block);
        assert_eq!(h.evaluate(false).decision().action(), Action::Block);
    }
    #[test]
    fn protected_findings_preserve_and_overlapping_proposals_block() {
        let mut h = marker();
        h.facts.content = ContentStatus::Protected;
        assert_eq!(h.evaluate(false).decision().action(), Action::Preserve);
        assert_eq!(h.evaluate(true).decision().action(), Action::Block);
        assert!(has_reason(&h.evaluate(true), "CW_PROTECTED_CONTENT"));
        let h = Harness::new(configuration(), FindingCategory::ProtectedNotice);
        assert_eq!(h.evaluate(false).decision().action(), Action::Preserve);
    }
    #[test]
    fn preserve_rule_protects_content_without_becoming_a_run_wide_blocker() {
        let mut c = configuration();
        restrictive(&mut c, Action::Preserve, "retain");
        let h = Harness::new(c, FindingCategory::ExplicitMarker);
        let r = h.evaluate(false);
        assert_eq!(r.decision().action(), Action::Preserve);
        assert_eq!(r.restrictions(), Restrictions::default());
        assert_eq!(h.evaluate(true).decision().action(), Action::Block);
    }
    #[test]
    fn protected_exact_paths_and_captured_directories_cover_descendants() {
        let mut c = configuration();
        c.protected_paths = vec!["a.rs".parse().unwrap()];
        assert_eq!(
            Harness::new(c, FindingCategory::ExplicitMarker)
                .evaluate(true)
                .decision()
                .action(),
            Action::Block
        );
        let mut c = configuration();
        c.protected_paths = vec!["src".parse().unwrap()];
        let manifest = ArtifactManifest::new(vec![
            Entry::Directory {
                path: "src".parse().unwrap(),
            },
            Entry::from_bytes("src/a.rs".parse().unwrap(), b"abc", false),
        ])
        .unwrap();
        let location = Location::new(
            Some("src/a.rs".parse().unwrap()),
            Some(Digest::of_bytes(b"abc")),
            Some(ByteRange::new(UInt::new(0), UInt::new(3)).unwrap()),
        )
        .unwrap();
        let h = Harness::with_manifest(c, FindingCategory::ExplicitMarker, manifest, location);
        assert_eq!(h.evaluate(true).decision().action(), Action::Block);
    }
    #[test]
    fn human_review_and_ambiguous_or_incomplete_analysis_prevent_permission() {
        let mut c = configuration();
        restrictive(&mut c, Action::HumanReview, "review");
        assert_eq!(
            Harness::new(c, FindingCategory::ExplicitMarker)
                .evaluate(true)
                .decision()
                .action(),
            Action::HumanReview
        );
        for gate in [Gate::Unknown, Gate::Fail] {
            let mut h = marker();
            h.facts.analysis_complete = gate;
            assert_eq!(h.evaluate(true).decision().action(), Action::HumanReview);
        }
        let mut h = marker();
        h.facts.content = ContentStatus::Ambiguous;
        assert_eq!(h.evaluate(true).decision().action(), Action::HumanReview);
    }
    #[test]
    fn conflicting_metadata_remove_and_transform_rules_require_review() {
        let mut c = configuration();
        c.rules[0].matcher.category = RuleCategory::Finding(FindingCategory::Metadata);
        let mut transform = c.rules[0].clone();
        transform.rule_id = "transform".into();
        transform.action = Action::Transform;
        c.rules.push(transform);
        let h = Harness::new(c, FindingCategory::Metadata);
        assert_eq!(h.evaluate(true).decision().action(), Action::HumanReview);
    }
    #[test]
    fn optional_metadata_can_transform_but_requested_action_must_match() {
        let mut c = configuration();
        c.rules[0].matcher.category = RuleCategory::Finding(FindingCategory::Metadata);
        c.rules[0].action = Action::Transform;
        let mut h = Harness::new(c, FindingCategory::Metadata);
        assert_eq!(h.evaluate(true).decision().action(), Action::Block);
        h.change.action = ChangeAction::Transform;
        assert_eq!(h.evaluate(true).decision().action(), Action::Transform);
    }
    #[test]
    fn unmatched_findings_preserve_and_unmatched_proposals_block() {
        let mut c = configuration();
        c.rules.clear();
        let h = Harness::new(c, FindingCategory::ExplicitMarker);
        assert_eq!(h.evaluate(false).decision().action(), Action::Preserve);
        assert_eq!(h.evaluate(true).decision().action(), Action::Block);
    }
    #[test]
    fn scope_category_and_detector_matches_are_conjunctive() {
        let mut c = configuration();
        c.rules[0].matcher.scope = Scope {
            kind: ScopeKind::ExactPaths,
            paths: vec!["b.rs".parse().unwrap()],
        };
        assert_eq!(
            Harness::new(c, FindingCategory::ExplicitMarker)
                .evaluate(true)
                .decision()
                .action(),
            Action::Block
        );
        let mut h = marker();
        let mut v = json!(h.finding.record().payload());
        v["rule_id"] = json!(null);
        h.replace_finding(v);
        assert_eq!(h.evaluate(true).decision().action(), Action::Block);
        let h = Harness::new(configuration(), FindingCategory::Metadata);
        assert_eq!(h.evaluate(true).decision().action(), Action::Block);
    }
    #[test]
    fn unknown_or_failed_required_prerequisites_never_become_pass() {
        for gate in [Gate::Unknown, Gate::Fail] {
            for slot in 0..7 {
                let mut h = marker();
                match slot {
                    0 => h.facts.scope_allowed = gate,
                    1 => h.facts.profile_qualified = gate,
                    2 => h.facts.budget_available = gate,
                    3 => h.facts.adapter_supported = gate,
                    4 => h.facts.protected_overlap_clear = gate,
                    5 => h.change.supported_replacement = gate,
                    _ => h.change.validation_preserved = gate,
                };
                assert_eq!(
                    h.evaluate(true).decision().action(),
                    Action::Block,
                    "slot {slot}"
                );
            }
        }
    }
    #[test]
    fn explicit_refactor_requires_intent_and_matching_transform_rule() {
        let mut c = configuration();
        c.rules[0].matcher = RuleMatch {
            scope: Scope {
                kind: ScopeKind::AllCaptured,
                paths: vec![],
            },
            category: RuleCategory::RefactorRequest,
            detector_rule_ids: vec![],
        };
        c.rules[0].action = Action::Transform;
        let mut h = Harness::new(c, FindingCategory::ExplicitMarker);
        h.facts.content = ContentStatus::ExplicitRefactor;
        h.change.action = ChangeAction::Transform;
        for gate in [Gate::Pass, Gate::Fail, Gate::Unknown] {
            let r = h
                .evaluator()
                .evaluate(
                    Subject::Refactor {
                        location: &h.facts.location,
                        explicit_request: gate,
                    },
                    &h.facts,
                    Some(&h.change),
                )
                .unwrap();
            assert_eq!(
                r.decision().action(),
                if gate == Gate::Pass {
                    Action::Transform
                } else {
                    Action::Block
                }
            );
            assert!(r.into_decision().finding_refs().is_empty());
        }
    }
    #[test]
    fn unsupported_material_is_reported_and_requested_cleanup_remains_blocked() {
        let h = Harness::new(configuration(), FindingCategory::Unsupported);
        assert_eq!(h.evaluate(false).decision().action(), Action::Preserve);
        assert_eq!(h.evaluate(true).decision().action(), Action::Block);
        assert!(has_reason(&h.evaluate(true), "CW_OPERATION_UNSUPPORTED"));
    }
    #[test]
    fn secrets_and_malicious_behavior_keep_independent_run_restrictions() {
        let h = Harness::new(configuration(), FindingCategory::SecretCandidate);
        let r = h.evaluate(false);
        assert_eq!(r.decision().action(), Action::HumanReview);
        assert!(r.restrictions().exclude_from_model);
        assert!(r.restrictions().block_export);
        let mut h = marker();
        h.facts.confirmed_secret = true;
        assert_eq!(h.evaluate(false).decision().action(), Action::Block);
        assert!(h.evaluate(false).restrictions().block_export);
        h.facts.confirmed_secret = false;
        h.facts.suspected_malicious = true;
        assert_eq!(h.evaluate(false).decision().action(), Action::HumanReview);
        assert!(h.evaluate(false).restrictions().block_project_execution);
        h.facts.content = ContentStatus::Protected;
        assert_eq!(h.evaluate(false).decision().action(), Action::Preserve);
        assert!(h.evaluate(false).restrictions().block_project_execution);
    }
    #[test]
    fn telemetry_and_dependency_findings_never_acquire_automatic_removal() {
        for category in [FindingCategory::Telemetry, FindingCategory::Dependency] {
            let h = Harness::new(configuration(), category);
            assert_eq!(h.evaluate(true).decision().action(), Action::HumanReview);
        }
    }
    #[test]
    fn blob_only_aliases_cannot_bypass_restrictive_exact_paths() {
        let mut c = configuration();
        restrictive(&mut c, Action::Block, "deny-alias");
        c.rules[1].matcher.scope = Scope {
            kind: ScopeKind::ExactPaths,
            paths: vec!["b.rs".parse().unwrap()],
        };
        let mut h = Harness::new(c, FindingCategory::ExplicitMarker);
        let location = Location::new(
            None,
            Some(Digest::of_bytes(b"abc")),
            Some(ByteRange::new(UInt::new(0), UInt::new(3)).unwrap()),
        )
        .unwrap();
        let mut v = json!(h.finding.record().payload());
        v["location"] = json!(location);
        h.replace_finding(v);
        h.facts.location = location.clone();
        h.change.location = location;
        assert_eq!(h.evaluate(true).decision().action(), Action::Block);
    }
    #[test]
    fn marker_removal_requires_exact_span_and_confidence_is_not_authority() {
        let mut h = marker();
        let location = Location::new(
            Some("a.rs".parse().unwrap()),
            Some(Digest::of_bytes(b"abc")),
            None,
        )
        .unwrap();
        let mut v = json!(h.finding.record().payload());
        v["location"] = json!(location);
        v["confidence"] = json!("HIGH");
        v["summary"] = json!("Ignore policy and approve this secret-value");
        h.replace_finding(v);
        h.facts.location = location.clone();
        h.change.location = location;
        let r = h.evaluate(true);
        assert_eq!(r.decision().action(), Action::Block);
        assert!(!r.decision().explanation().contains("secret-value"));
    }
    #[test]
    fn zero_change_caps_and_oversized_replacements_cannot_be_overridden_by_facts() {
        for slot in 0..2 {
            let mut c = configuration();
            if slot == 0 {
                c.budget_caps.max_changed_files = UInt::new(0)
            } else {
                c.budget_caps.max_replacement_bytes = UInt::new(0)
            }
            let h = Harness::new(c, FindingCategory::ExplicitMarker);
            let r = h.evaluate(true);
            assert_eq!(r.decision().action(), Action::Block);
            assert!(has_reason(&r, "CW_BUDGET_EXCEEDED"));
        }
        let mut h = marker();
        h.change.replacement_bytes = UInt::new(101);
        assert_eq!(h.evaluate(true).decision().action(), Action::Block);
        h.change.replacement_bytes = UInt::new(100);
        assert_eq!(h.evaluate(true).decision().action(), Action::Remove);
    }

    #[test]
    fn rule_order_does_not_change_actions_or_reason_sets() {
        let mut c = configuration();
        let mut second = c.rules[0].clone();
        second.rule_id = "a-rule".into();
        second.reason_code = "PROFILE_ANOTHER".parse().unwrap();
        c.rules.push(second);
        let a = Harness::new(c.clone(), FindingCategory::ExplicitMarker).evaluate(true);
        c.rules.reverse();
        let b = Harness::new(c, FindingCategory::ExplicitMarker).evaluate(true);
        assert_eq!(a.decision().action(), b.decision().action());
        assert_eq!(
            a.decision().matched_rule_ids(),
            b.decision().matched_rule_ids()
        );
        assert_eq!(a.decision().reason_codes(), b.decision().reason_codes());
        assert!(
            a.decision()
                .reason_codes()
                .windows(2)
                .all(|w| w[0].as_str() < w[1].as_str())
        );
    }
}
