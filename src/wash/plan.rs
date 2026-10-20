//! Expected artifact construction and proposal-to-plan mapping.
//!
//! Verify the complete frozen plan, reproduce its policy decisions, verify every
//! source/replacement blob, and construct one exact candidate. No filesystem or
//! authority effect occurs here. Model-call plans await their typed adapter.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "Coordinator consumers are under construction.")
)]
use super::proposal;
use crate::{
    domain::{
        artifact::{ArtifactManifest, Entry},
        identity::{Digest, IdentityError, ProposalId, RecordRef, RunId},
        lifecycle::RunMode,
        records::{
            CapturePayload, DecisionPayload, FindingPayload, PlanPayload, PolicyPayload,
            RunPayload, StoredRecord,
        },
    },
    policy::{
        compile::CompiledPolicy,
        evaluate::{ChangeAction, ChangeIntent, EligibilityFacts, Evaluator, Gate, Subject},
    },
    workspace::selector,
};
use std::collections::{BTreeMap, BTreeSet};

pub struct EvaluationInput {
    pub proposal_id: Option<ProposalId>,
    pub finding_ref: Option<RecordRef>,
    pub facts: EligibilityFacts,
    pub explicit_request: Gate,
    pub validation_preserved: Gate,
}

pub struct PlanEvidence<'a> {
    pub run: &'a StoredRecord<RunPayload>,
    pub compiled: &'a CompiledPolicy,
    pub policy: &'a StoredRecord<PolicyPayload>,
    pub capture: &'a StoredRecord<CapturePayload>,
    pub plan: &'a StoredRecord<PlanPayload>,
    pub previous_plan: Option<&'a StoredRecord<PlanPayload>>,
    pub input: &'a ArtifactManifest,
    pub expected: &'a ArtifactManifest,
    pub blobs: &'a BTreeMap<Digest, Vec<u8>>,
    pub findings: &'a [StoredRecord<FindingPayload>],
    pub decisions: &'a [StoredRecord<DecisionPayload>],
    pub evaluations: &'a [EvaluationInput],
}
/// Only the verifier can create a candidate eligible for authority checks/staging.
pub struct VerifiedPlan {
    run_id: RunId,
    run_ref: RecordRef,
    capture_ref: RecordRef,
    policy_ref: RecordRef,
    plan: StoredRecord<PlanPayload>,
    manifest: ArtifactManifest,
    files: BTreeMap<crate::domain::identity::RelativePath, Vec<u8>>,
    decision_refs: Vec<RecordRef>,
    changed_files: u64,
    replacement_bytes: u64,
}
impl VerifiedPlan {
    pub fn run_id(&self) -> RunId {
        self.run_id
    }
    pub fn run_ref(&self) -> RecordRef {
        self.run_ref
    }
    pub fn capture_ref(&self) -> RecordRef {
        self.capture_ref
    }
    pub fn policy_ref(&self) -> RecordRef {
        self.policy_ref
    }
    pub fn plan(&self) -> &StoredRecord<PlanPayload> {
        &self.plan
    }
    pub fn manifest(&self) -> &ArtifactManifest {
        &self.manifest
    }
    pub fn files(&self) -> &BTreeMap<crate::domain::identity::RelativePath, Vec<u8>> {
        &self.files
    }
    pub fn decision_refs(&self) -> &[RecordRef] {
        &self.decision_refs
    }
    pub fn changed_files(&self) -> u64 {
        self.changed_files
    }
    pub fn replacement_bytes(&self) -> u64 {
        self.replacement_bytes
    }
}
fn invalid(s: &'static str) -> IdentityError {
    IdentityError::InvalidDocument(s)
}
pub fn verify(e: PlanEvidence<'_>) -> Result<VerifiedPlan, IdentityError> {
    let run_id = e.run.record().run_id();
    e.run.verify_reference(&e.run.reference(), run_id)?;
    let run = e.run.record().payload();
    if run.mode != RunMode::Wash {
        return Err(invalid("INSPECT cannot mutate a source artifact"));
    }
    e.policy.verify_reference(&run.policy_ref, run_id)?;
    e.capture.verify_reference(&e.capture.reference(), run_id)?;
    e.capture.record().payload().require_stable()?;
    e.capture.record().payload().verify_manifest(e.input)?;
    e.plan.verify_reference(&e.plan.reference(), run_id)?;
    let plan = e.plan.record().payload();
    if plan.policy_ref != run.policy_ref
        || plan.input_artifact_hash != e.input.digest()?
        || plan.expected_output_artifact_hash != e.expected.digest()?
    {
        return Err(invalid("plan artifact or policy binding mismatch"));
    }
    match (plan.previous_plan_ref, e.previous_plan) {
        (None, None) => {}
        (Some(r), Some(p)) => {
            p.verify_reference(&r, run_id)?;
            if p.record().payload().policy_ref != plan.policy_ref {
                return Err(invalid("rework changes the fixed policy"));
            }
        }
        _ => return Err(invalid("previous plan is missing or unexpected")),
    }
    if !plan.model_call_refs.is_empty() {
        return Err(invalid("model-call plan verification is not supported yet"));
    }
    let evaluator = Evaluator::new(e.compiled, e.policy, run.policy_ref, run_id, e.input)?;
    let cfg = e.policy.record().payload().configuration();
    let caps = &cfg.budget_caps;
    let limits = &run.limits;
    for (a, b) in [
        (limits.max_files, caps.max_files),
        (limits.max_input_bytes, caps.max_input_bytes),
        (limits.max_context_tokens, caps.max_context_tokens),
        (limits.max_model_calls, caps.max_model_calls),
        (limits.max_repair_attempts, caps.max_repair_attempts),
        (limits.max_tool_output_bytes, caps.max_tool_output_bytes),
        (limits.max_tool_runtime_ms, caps.max_tool_runtime_ms),
    ] {
        if a > b {
            return Err(invalid("run budget exceeds effective policy"));
        }
    }
    let duration = limits.deadline_at.unix_millis() - e.run.record().recorded_at().unix_millis();
    if duration <= 0 || duration > i128::from(caps.max_run_runtime_ms.get()) {
        return Err(invalid("run deadline exceeds policy runtime cap"));
    }
    let scope = selector::select(&run.requested_scope, e.input)?;
    if scope.len() != e.input.entries().len() {
        return Err(invalid(
            "captured artifact exceeds authorized source selector",
        ));
    }
    e.input.verify_blobs(|h| e.blobs.get(h))?;
    let mut total = 0u64;
    let mut count = 0u64;
    let mut files = BTreeMap::new();
    for entry in e.input.entries() {
        if let Entry::File {
            path,
            blob_hash,
            size_bytes,
            ..
        } = entry
        {
            count = count.checked_add(1).ok_or(IdentityError::InvalidUInt)?;
            total = total
                .checked_add(size_bytes.get())
                .ok_or(IdentityError::InvalidUInt)?;
            files.insert(
                path.clone(),
                e.blobs
                    .get(blob_hash)
                    .ok_or(IdentityError::MissingBlob)?
                    .clone(),
            );
        }
    }
    if count > limits.max_files.get() || total > limits.max_input_bytes.get() {
        return Err(invalid("captured source exceeds run budgets"));
    }
    let mut findings = BTreeMap::new();
    for f in e.findings {
        f.verify_reference(&f.reference(), run_id)?;
        f.record().payload().verify_locations(e.input)?;
        if findings.insert(f.reference().record_id, f).is_some() {
            return Err(invalid("duplicate finding evidence"));
        }
    }
    let mut decisions = BTreeMap::new();
    for d in e.decisions {
        d.verify_reference(&d.reference(), run_id)?;
        let data = d.record().payload();
        data.verify_policy(e.policy, run_id)?;
        if data.artifact_hash() != plan.input_artifact_hash {
            return Err(invalid("decision artifact mismatch"));
        }
        let supplied: Vec<_> = data
            .finding_refs()
            .iter()
            .map(|r| {
                findings
                    .get(&r.record_id)
                    .map(|s| (*s).clone())
                    .ok_or(invalid("decision finding is unresolved"))
            })
            .collect::<Result<_, _>>()?;
        data.verify_findings(&supplied, run_id)?;
        if matches!(
            data.action(),
            crate::domain::policy::Action::Block | crate::domain::policy::Action::HumanReview
        ) {
            return Err(invalid("unresolved blocker or human review remains"));
        }
        if data.plan_ref().is_some_and(|r| r != e.plan.reference()) {
            return Err(invalid("decision refers to a stale plan"));
        }
        if decisions.insert(d.reference().record_id, d).is_some() {
            return Err(invalid("duplicate decision evidence"));
        }
    }
    let mut consumed = BTreeSet::new();
    let mut evals = BTreeSet::new();
    let mut bytes = 0u64;
    let mut entries = e.input.entries().to_vec();
    for p in &plan.proposals {
        if !scope.contains(&p.path) {
            return Err(invalid("proposal is outside run scope"));
        }
        let entry = entries
            .iter_mut()
            .find(|x| x.path() == &p.path)
            .ok_or(invalid("proposal adds an unsupported path"))?;
        let Entry::File {
            blob_hash,
            size_bytes,
            ..
        } = entry
        else {
            return Err(invalid("proposal replaces a directory"));
        };
        if *blob_hash != p.before_blob_hash {
            return Err(IdentityError::DigestMismatch);
        }
        let replacement = e
            .blobs
            .get(&p.replacement.digest)
            .ok_or(IdentityError::MissingBlob)?;
        p.replacement.verify(Some(replacement))?;
        bytes = bytes
            .checked_add(p.replacement.size_bytes.get())
            .ok_or(IdentityError::InvalidUInt)?;
        for r in &p.finding_refs {
            let f = findings
                .get(&r.record_id)
                .ok_or(invalid("proposal finding is unresolved"))?;
            f.verify_reference(r, run_id)?;
            if f.record().payload().location().path() != Some(&p.path)
                || f.record().payload().location().file_blob_hash() != Some(p.before_blob_hash)
            {
                return Err(invalid("proposal finding targets different bytes"));
            }
        }
        let subjects: Vec<_> = if p.finding_refs.is_empty() {
            vec![None]
        } else {
            p.finding_refs.iter().copied().map(Some).collect()
        };
        for subject in subjects {
            let matches: Vec<_> = e
                .evaluations
                .iter()
                .enumerate()
                .filter(|(_, i)| i.proposal_id == Some(p.proposal_id) && i.finding_ref == subject)
                .collect();
            if matches.len() != 1 {
                return Err(invalid(
                    "missing or ambiguous proposal eligibility evidence",
                ));
            }
            let (index, input) = matches[0];
            evals.insert(index);
            if input.facts.location.path() != Some(&p.path)
                || input.facts.location.file_blob_hash() != Some(p.before_blob_hash)
            {
                return Err(invalid("eligibility facts target a different proposal"));
            }
            let intent = ChangeIntent {
                artifact_hash: plan.input_artifact_hash,
                location: input.facts.location.clone(),
                plan_ref: e.plan.reference(),
                proposal_id: p.proposal_id,
                action: match p.action {
                    crate::domain::records::ProposalAction::Remove => ChangeAction::Remove,
                    _ => ChangeAction::Transform,
                },
                supported_replacement: Gate::Pass,
                validation_preserved: input.validation_preserved,
                replacement_bytes: p.replacement.size_bytes,
            };
            let target = match subject {
                Some(r) => Subject::Finding {
                    reference: r,
                    record: findings[&r.record_id],
                },
                None => Subject::Refactor {
                    location: &input.facts.location,
                    explicit_request: input.explicit_request,
                },
            };
            let result = evaluator.evaluate(target, &input.facts, Some(&intent))?;
            if result.decision().action() != proposal::action(p.action)
                || result.restrictions().block_export
                || result.restrictions().block_project_execution
            {
                return Err(invalid("proposal fails deterministic policy reevaluation"));
            }
            let matching: Vec<_> = e
                .decisions
                .iter()
                .filter(|d| d.record().payload() == result.decision())
                .collect();
            if matching.len() != 1 {
                return Err(invalid("exact recomputed decision is missing or ambiguous"));
            }
            consumed.insert(matching[0].reference().record_id);
        }
        proposal::verify_bytes(
            p,
            files.get(&p.path).ok_or(IdentityError::MissingBlob)?,
            replacement,
            e.findings,
        )?;
        files.insert(p.path.clone(), replacement.clone());
        *blob_hash = p.after_blob_hash;
        *size_bytes = p.replacement.size_bytes;
    }
    for (index, input) in e
        .evaluations
        .iter()
        .enumerate()
        .filter(|(_, i)| i.proposal_id.is_none())
    {
        let reference = input
            .finding_ref
            .ok_or(invalid("finding disposition has no finding reference"))?;
        let finding = findings
            .get(&reference.record_id)
            .ok_or(invalid("finding disposition is unresolved"))?;
        let result = evaluator.evaluate(
            Subject::Finding {
                reference,
                record: finding,
            },
            &input.facts,
            None,
        )?;
        if matches!(
            result.decision().action(),
            crate::domain::policy::Action::Block | crate::domain::policy::Action::HumanReview
        ) || result.restrictions().block_export
            || result.restrictions().block_project_execution
        {
            return Err(invalid("unresolved finding disposition remains"));
        }
        let matching: Vec<_> = e
            .decisions
            .iter()
            .filter(|d| d.record().payload() == result.decision())
            .collect();
        if matching.len() != 1 {
            return Err(invalid(
                "finding disposition differs from deterministic evaluation",
            ));
        }
        consumed.insert(matching[0].reference().record_id);
        evals.insert(index);
    }
    for finding in e.findings {
        if !e.decisions.iter().any(|d| {
            consumed.contains(&d.reference().record_id)
                && d.record()
                    .payload()
                    .finding_refs()
                    .contains(&finding.reference())
        }) {
            return Err(invalid("a captured finding has no verified disposition"));
        }
    }
    if consumed.len() != e.decisions.len() {
        return Err(invalid("unreproduced decision evidence"));
    }
    if evals.len() != e.evaluations.len() {
        return Err(invalid("unbound eligibility evidence"));
    }
    for d in e.decisions {
        if !d.record().payload().proposal_ids().is_empty()
            && !consumed.contains(&d.reference().record_id)
        {
            return Err(invalid("decision proposal coverage is stale or excessive"));
        }
    }
    let changed = u64::try_from(plan.proposals.len()).map_err(|_| IdentityError::InvalidUInt)?;
    if changed > caps.max_changed_files.get() || bytes > caps.max_replacement_bytes.get() {
        return Err(invalid("whole plan exceeds change budgets"));
    }
    let candidate = ArtifactManifest::new(entries)?;
    if candidate != *e.expected {
        return Err(invalid(
            "replacement set does not produce the exact expected artifact",
        ));
    }
    let mut refs: Vec<_> = e.decisions.iter().map(|d| d.reference()).collect();
    refs.sort_by_key(|r| r.record_id);
    Ok(VerifiedPlan {
        run_id,
        run_ref: e.run.reference(),
        capture_ref: e.capture.reference(),
        policy_ref: run.policy_ref,
        plan: e.plan.clone(),
        manifest: candidate,
        files,
        decision_refs: refs,
        changed_files: changed,
        replacement_bytes: bytes,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        domain::{
            artifact::{CaptureInventory, InventoryDisposition, InventoryItem},
            identity::{BlobRef, BlobRole, OperationId, RecordId, Timestamp, UInt},
            policy::{AutomationMode, tests::configuration as policy_configuration},
            records::*,
        },
        policy::{
            compile::{CompileLimits, compile},
            grants::AuthorityView,
        },
    };
    use serde_json::json;
    pub const MARKER: &[u8] = b"// Generated by Sample\n";
    pub const NOTICE: &[u8] = b"// Copyright Example\n";
    pub const AFTER: &[u8] = b"// Copyright Example\nfn main() {}\n";
    pub fn id(n: u8) -> RecordId {
        RecordId::from_random_bytes([n; 16])
    }
    pub fn run_id() -> RunId {
        RunId::from_random_bytes([1; 16])
    }
    pub fn now(delta: i64) -> Timestamp {
        Timestamp::from_unix_millis(
            "2026-10-20T00:00:00.000Z"
                .parse::<Timestamp>()
                .unwrap()
                .unix_millis() as i64
                + delta,
        )
        .unwrap()
    }
    pub fn actor() -> Actor {
        Actor {
            kind: ActorKind::Human,
            subject: "test-user".into(),
            identity_basis: ActorBasis::LocalSession,
            session_label: Some("test-session".into()),
        }
    }
    pub fn record<P: RecordPayload>(n: u8, p: P) -> StoredRecord<P> {
        StoredRecord::new(RecordEnvelope::new(id(n), run_id(), now(0), None, p).unwrap()).unwrap()
    }
    pub fn component() -> ComponentIdentity {
        ComponentIdentity::new(
            "test-application".into(),
            Some("1".into()),
            None,
            IdentityStatus::Declared,
        )
    }
    pub fn operation(n: u8) -> OperationId {
        OperationId::from_random_bytes([n; 16])
    }
    pub struct Fixture {
        pub run: StoredRecord<RunPayload>,
        pub compiled: CompiledPolicy,
        pub policy: StoredRecord<PolicyPayload>,
        pub capture: StoredRecord<CapturePayload>,
        pub plan: StoredRecord<PlanPayload>,
        pub input: ArtifactManifest,
        pub expected: ArtifactManifest,
        pub blobs: BTreeMap<Digest, Vec<u8>>,
        pub findings: Vec<StoredRecord<FindingPayload>>,
        pub decisions: Vec<StoredRecord<DecisionPayload>>,
        pub evaluations: Vec<EvaluationInput>,
        pub run_grant: StoredRecord<AuthorizationPayload>,
        pub change_grant: StoredRecord<AuthorizationPayload>,
        pub session: Actor,
    }
    impl Fixture {
        pub fn new(bounded: bool) -> Self {
            let mut cfg = policy_configuration();
            cfg.budget_caps.max_files = UInt::new(10);
            cfg.budget_caps.max_input_bytes = UInt::new(4096);
            cfg.budget_caps.max_changed_files = UInt::new(2);
            cfg.budget_caps.max_replacement_bytes = UInt::new(4096);
            cfg.budget_caps.max_run_runtime_ms = UInt::new(60000);
            if bounded {
                cfg.automation.mode = AutomationMode::Bounded;
                cfg.automation.automatic_rule_ids = vec!["remove-marker".into()];
            }
            let root = record(
                2,
                PolicyPayload::new("root".into(), "1".into(), cfg).unwrap(),
            );
            let compiled = compile(
                root.reference(),
                run_id(),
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
                    .into_record("effective".into(), "1".into(), id(3), now(0))
                    .unwrap(),
            )
            .unwrap();
            let session = actor();
            let run = record(
                1,
                RunPayload {
                    mode: RunMode::Wash,
                    predecessor_run_id: None,
                    source_label: "fixture".into(),
                    requested_scope: PathSelector {
                        include: vec!["**".into()],
                        exclude: vec![],
                    },
                    requested_model_profile: None,
                    policy_ref: policy.reference(),
                    limits: RunLimits {
                        max_files: UInt::new(10),
                        max_input_bytes: UInt::new(4096),
                        max_context_tokens: UInt::new(0),
                        max_model_calls: UInt::new(0),
                        max_repair_attempts: UInt::new(0),
                        max_tool_output_bytes: UInt::new(0),
                        max_tool_runtime_ms: UInt::new(0),
                        deadline_at: now(60000),
                    },
                    requested_by: session.clone(),
                },
            );
            let before = [MARKER, AFTER].concat();
            let input = ArtifactManifest::new(vec![Entry::from_bytes(
                "a.rs".parse().unwrap(),
                &before,
                false,
            )])
            .unwrap();
            let expected = ArtifactManifest::new(vec![Entry::from_bytes(
                "a.rs".parse().unwrap(),
                AFTER,
                false,
            )])
            .unwrap();
            let input_hash = input.digest().unwrap();
            let capture = record(
                6,
                CapturePayload::new(
                    input_hash,
                    SourceKind::Unknown,
                    SourceKindBasis::Unknown,
                    vec![],
                    CaptureInventory::new(vec![
                        InventoryItem::new(
                            "a.rs".parse().unwrap(),
                            InventoryDisposition::Included,
                            None,
                        )
                        .unwrap(),
                    ])
                    .unwrap(),
                    None,
                    SourceStability::Stable,
                )
                .unwrap(),
            );
            let location = |start, end| {
                Location::new(
                    Some("a.rs".parse().unwrap()),
                    Some(Digest::of_bytes(&before)),
                    Some(ByteRange::new(UInt::new(start), UInt::new(end)).unwrap()),
                )
                .unwrap()
            };
            let finding = |category, span, rule| {
                FindingPayload::new(FindingData {
                    artifact_hash: input_hash,
                    category,
                    location: span,
                    detector: component(),
                    rule_id: rule,
                    confidence: Confidence::Unscored,
                    evidence: vec![],
                    summary: "Fixture observation".into(),
                })
                .unwrap()
            };
            let findings = vec![
                record(
                    4,
                    finding(
                        FindingCategory::ExplicitMarker,
                        location(0, MARKER.len() as u64),
                        Some("known-marker".into()),
                    ),
                ),
                record(
                    5,
                    finding(
                        FindingCategory::ProtectedNotice,
                        location(MARKER.len() as u64, (MARKER.len() + NOTICE.len()) as u64),
                        None,
                    ),
                ),
            ];
            let proposal = Proposal {
                proposal_id: ProposalId::from_random_bytes([20; 16]),
                action: ProposalAction::Remove,
                path: "a.rs".parse().unwrap(),
                before_blob_hash: Digest::of_bytes(&before),
                replacement: BlobRef {
                    digest: Digest::of_bytes(AFTER),
                    size_bytes: UInt::new(AFTER.len() as u64),
                    media_type: "text/x-rust".into(),
                    role: BlobRole::Replacement,
                },
                after_blob_hash: Digest::of_bytes(AFTER),
                finding_refs: vec![findings[0].reference()],
                refactor_request: None,
                intended_behavior_change: None,
            };
            let plan = record(
                7,
                PlanPayload {
                    previous_plan_ref: None,
                    input_artifact_hash: input_hash,
                    expected_output_artifact_hash: expected.digest().unwrap(),
                    policy_ref: policy.reference(),
                    proposals: vec![proposal],
                    model_call_refs: vec![],
                    limitations: vec![],
                },
            );
            let facts = |location, content| EligibilityFacts {
                artifact_hash: input_hash,
                location,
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
            let evaluations = vec![
                EvaluationInput {
                    proposal_id: Some(plan.record().payload().proposals[0].proposal_id),
                    finding_ref: Some(findings[0].reference()),
                    facts: facts(
                        findings[0].record().payload().location().clone(),
                        crate::policy::evaluate::ContentStatus::OptionalMarker,
                    ),
                    explicit_request: Gate::Unknown,
                    validation_preserved: Gate::Pass,
                },
                EvaluationInput {
                    proposal_id: None,
                    finding_ref: Some(findings[1].reference()),
                    facts: facts(
                        findings[1].record().payload().location().clone(),
                        crate::policy::evaluate::ContentStatus::Protected,
                    ),
                    explicit_request: Gate::Unknown,
                    validation_preserved: Gate::Pass,
                },
            ];
            let empty_bindings = GrantBindings {
                artifact_hash: None,
                plan_ref: None,
                review_ref: None,
                export_profile: None,
                destination_token: None,
            };
            let mut actions = vec![AuthorityAction::ReadSource];
            if bounded {
                actions.insert(0, AuthorityAction::ApplyChanges);
            }
            let run_grant = record(
                10,
                AuthorizationPayload {
                    grant_kind: GrantKind::Run,
                    actor: session.clone(),
                    run_request_ref: run.reference(),
                    policy_ref: policy.reference(),
                    decision_refs: vec![],
                    bindings: empty_bindings,
                    permitted_actions: actions,
                    valid_until: None,
                },
            );
            let change_grant = record(
                11,
                AuthorizationPayload {
                    grant_kind: GrantKind::Change,
                    actor: if bounded {
                        Actor {
                            kind: ActorKind::Application,
                            subject: "test-application".into(),
                            ..session.clone()
                        }
                    } else {
                        session.clone()
                    },
                    run_request_ref: run.reference(),
                    policy_ref: policy.reference(),
                    decision_refs: vec![],
                    bindings: GrantBindings {
                        artifact_hash: Some(input_hash),
                        plan_ref: Some(plan.reference()),
                        review_ref: None,
                        export_profile: None,
                        destination_token: None,
                    },
                    permitted_actions: vec![AuthorityAction::ApplyChanges],
                    valid_until: None,
                },
            );
            let mut value = Self {
                run,
                compiled,
                policy,
                capture,
                plan,
                input,
                expected,
                blobs: BTreeMap::from([
                    (Digest::of_bytes(&before), before),
                    (Digest::of_bytes(AFTER), AFTER.to_vec()),
                ]),
                findings,
                decisions: vec![],
                evaluations,
                run_grant,
                change_grant,
                session,
            };
            value.refresh_decisions();
            value
        }
        pub fn refresh_decisions(&mut self) {
            let evaluator = Evaluator::new(
                &self.compiled,
                &self.policy,
                self.policy.reference(),
                run_id(),
                &self.input,
            )
            .unwrap();
            let mut decisions = vec![];
            for (index, input) in self.evaluations.iter().enumerate() {
                let reference = input.finding_ref.unwrap();
                let finding = self
                    .findings
                    .iter()
                    .find(|f| f.reference() == reference)
                    .unwrap();
                let intent = input.proposal_id.map(|proposal_id| {
                    let p = self
                        .plan
                        .record()
                        .payload()
                        .proposals
                        .iter()
                        .find(|p| p.proposal_id == proposal_id)
                        .unwrap();
                    ChangeIntent {
                        artifact_hash: self.input.digest().unwrap(),
                        location: input.facts.location.clone(),
                        plan_ref: self.plan.reference(),
                        proposal_id,
                        action: match p.action {
                            ProposalAction::Remove => ChangeAction::Remove,
                            _ => ChangeAction::Transform,
                        },
                        supported_replacement: Gate::Pass,
                        validation_preserved: input.validation_preserved,
                        replacement_bytes: p.replacement.size_bytes,
                    }
                });
                let result = evaluator
                    .evaluate(
                        Subject::Finding {
                            reference,
                            record: finding,
                        },
                        &input.facts,
                        intent.as_ref(),
                    )
                    .unwrap();
                decisions.push(record(8 + index as u8, result.into_decision()));
            }
            decisions.sort_by_key(|d| d.reference().record_id);
            self.decisions = decisions;
            let mut grant = self.change_grant.record().payload().clone();
            grant.decision_refs = self.decisions.iter().map(|d| d.reference()).collect();
            grant.bindings.plan_ref = Some(self.plan.reference());
            self.change_grant = record(11, grant);
        }
        pub fn evidence(&self) -> PlanEvidence<'_> {
            PlanEvidence {
                run: &self.run,
                compiled: &self.compiled,
                policy: &self.policy,
                capture: &self.capture,
                plan: &self.plan,
                previous_plan: None,
                input: &self.input,
                expected: &self.expected,
                blobs: &self.blobs,
                findings: &self.findings,
                decisions: &self.decisions,
                evaluations: &self.evaluations,
            }
        }
        pub fn verify(&self) -> Result<VerifiedPlan, IdentityError> {
            verify(self.evidence())
        }
        pub fn authority(&self) -> AuthorityView<'_> {
            AuthorityView {
                run: &self.run,
                policy: &self.policy,
                run_grant: &self.run_grant,
                change_grant: &self.change_grant,
                decisions: &self.decisions,
                session: &self.session,
            }
        }
        pub fn set_plan(&mut self, p: PlanPayload) {
            self.plan = record(7, p);
        }
    }

    #[test]
    fn whole_plan_reproduces_output_and_retains_required_notice() {
        let f = Fixture::new(false);
        let v = f.verify().unwrap();
        assert_eq!(v.files()[&"a.rs".parse().unwrap()], AFTER);
        assert_eq!(v.manifest(), &f.expected);
        assert_eq!(v.changed_files(), 1);
        assert_eq!(v.replacement_bytes(), AFTER.len() as u64);
        assert_eq!(v.decision_refs().len(), 2);
    }
    #[test]
    fn missing_corrupt_or_wrong_size_blobs_fail_before_mutation() {
        for slot in 0..3 {
            let mut f = Fixture::new(false);
            let hash = f.plan.record().payload().proposals[0].replacement.digest;
            match slot {
                0 => {
                    f.blobs.remove(&hash);
                }
                1 => {
                    f.blobs.insert(hash, b"wrong".to_vec());
                }
                _ => {
                    let hash = f.plan.record().payload().proposals[0].before_blob_hash;
                    f.blobs.remove(&hash);
                }
            }
            assert!(f.verify().is_err());
        }
    }
    #[test]
    fn expected_artifact_must_equal_entire_replacement_set() {
        let mut f = Fixture::new(false);
        let wrong = ArtifactManifest::new(vec![Entry::from_bytes(
            "a.rs".parse().unwrap(),
            b"different",
            false,
        )])
        .unwrap();
        let mut p = f.plan.record().payload().clone();
        p.expected_output_artifact_hash = wrong.digest().unwrap();
        f.expected = wrong;
        f.set_plan(p);
        f.refresh_decisions();
        assert!(f.verify().is_err());
    }
    #[test]
    fn duplicate_paths_ids_and_behavior_changes_are_not_executable() {
        let f = Fixture::new(false);
        for field in ["path", "proposal_id"] {
            let mut v = json!(f.plan.record().payload());
            let mut p = v["proposals"][0].clone();
            if field == "path" {
                p["proposal_id"] = json!(ProposalId::from_random_bytes([21; 16]));
            } else {
                p["path"] = json!("other.rs");
            }
            v["proposals"].as_array_mut().unwrap().push(p);
            assert!(serde_json::from_value::<PlanPayload>(v).is_err());
        }
        let mut p = f.plan.record().payload().proposals[0].clone();
        p.intended_behavior_change = Some("change output".into());
        assert!(p.validate().is_err());
    }
    #[test]
    fn stale_or_extra_decisions_and_missing_finding_dispositions_reject() {
        let mut f = Fixture::new(false);
        f.decisions.pop();
        assert!(f.verify().is_err());
        let mut f = Fixture::new(false);
        f.evaluations.pop();
        assert!(f.verify().is_err());
        let mut f = Fixture::new(false);
        let mut p = f.plan.record().payload().clone();
        p.limitations.push("revised".into());
        f.set_plan(p);
        assert!(f.verify().is_err());
    }
    #[test]
    fn stronger_mutation_cannot_hide_under_an_approved_span_removal() {
        let mut f = Fixture::new(false);
        let wrong = b"// Copyright Example\nfn main() { panic!(); }\n";
        let hash = Digest::of_bytes(wrong);
        f.blobs.insert(hash, wrong.to_vec());
        let mut p = f.plan.record().payload().clone();
        p.proposals[0].replacement.digest = hash;
        p.proposals[0].replacement.size_bytes = UInt::new(wrong.len() as u64);
        p.proposals[0].after_blob_hash = hash;
        f.expected = ArtifactManifest::new(vec![Entry::from_bytes(
            "a.rs".parse().unwrap(),
            wrong,
            false,
        )])
        .unwrap();
        p.expected_output_artifact_hash = f.expected.digest().unwrap();
        f.set_plan(p);
        f.refresh_decisions();
        assert!(f.verify().is_err());
    }
    #[test]
    fn unverified_validation_preservation_and_unknown_eligibility_cannot_pass() {
        let mut f = Fixture::new(false);
        f.evaluations[0].validation_preserved = Gate::Unknown;
        assert!(f.verify().is_err());
        let mut f = Fixture::new(false);
        f.evaluations[0].facts.adapter_supported = Gate::Unknown;
        assert!(f.verify().is_err());
    }
    #[test]
    fn unstable_capture_inspect_mode_and_out_of_scope_source_reject() {
        let mut f = Fixture::new(false);
        let mut v = json!(f.capture.record().payload());
        v["source_stability"] = json!("CHANGED");
        f.capture = record(6, serde_json::from_value::<CapturePayload>(v).unwrap());
        assert!(f.verify().is_err());
        let mut f = Fixture::new(false);
        let mut run = f.run.record().payload().clone();
        run.mode = RunMode::Inspect;
        f.run = record(1, run);
        assert!(f.verify().is_err());
        let mut f = Fixture::new(false);
        let mut run = f.run.record().payload().clone();
        run.requested_scope.include = vec!["other.rs".into()];
        f.run = record(1, run);
        assert!(f.verify().is_err());
    }
    #[test]
    fn run_budgets_and_deadlines_cannot_exceed_fixed_policy() {
        for slot in 0..3 {
            let mut f = Fixture::new(false);
            let mut run = f.run.record().payload().clone();
            match slot {
                0 => run.limits.max_input_bytes = UInt::new(u64::MAX),
                1 => run.limits.max_files = UInt::new(0),
                _ => run.limits.deadline_at = now(60001),
            }
            f.run = record(1, run);
            assert!(f.verify().is_err());
        }
    }
    #[test]
    fn no_change_plan_keeps_identity_and_records_dispositions() {
        let mut f = Fixture::new(false);
        let mut p = f.plan.record().payload().clone();
        p.proposals.clear();
        p.expected_output_artifact_hash = f.input.digest().unwrap();
        f.expected = f.input.clone();
        f.set_plan(p);
        f.evaluations[0].proposal_id = None;
        f.refresh_decisions();
        let v = f.verify().unwrap();
        assert_eq!(v.changed_files(), 0);
        assert_eq!(v.manifest(), &f.input);
    }
}
