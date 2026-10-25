//! Deterministic Rust cleanup planning and complete candidate verification.
//!
//! Verify the complete frozen plan, reproduce its policy decisions, verify every
//! source/replacement blob, and construct one exact candidate. No filesystem or
//! authority effect occurs here. The builder replays pinned observations and
//! retains held decisions without producing an executable candidate. Model-call
//! plans share the same frozen policy, proof and replacement verification.
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "Some planning interfaces are consumed only by contract tests."
    )
)]
use super::{cleanup, proposal};
use crate::{
    analysis::{self, AnalysisLimits, DetectorPack},
    domain::{
        artifact::{ArtifactManifest, Entry},
        identity::{
            BlobRef, BlobRole, Digest, IdentityError, ProposalId, RecordId, RecordRef,
            RelativePath, RunId, Timestamp, UInt,
        },
        lifecycle::RunMode,
        policy::Action,
        records::{
            CapturePayload, DecisionData, DecisionPayload, FindingPayload, PlanPayload,
            PolicyPayload, Proposal, ProposalAction, RecordEnvelope, ReviewDecision, ReviewPayload,
            RunPayload, StoredRecord,
        },
    },
    policy::{
        compile::CompiledPolicy,
        evaluate::{
            ChangeAction, ChangeIntent, ContentStatus, EligibilityFacts, Evaluator, Gate, Subject,
        },
    },
    workspace::{capture::CapturedSource, selector},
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

fn source_context<'a>(
    run: &StoredRecord<RunPayload>,
    compiled: &CompiledPolicy,
    policy: &'a StoredRecord<PolicyPayload>,
    capture: &StoredRecord<CapturePayload>,
    input: &'a ArtifactManifest,
    blobs: &BTreeMap<Digest, Vec<u8>>,
) -> Result<Evaluator<'a>, IdentityError> {
    let run_id = run.record().run_id();
    run.verify_reference(&run.reference(), run_id)?;
    let request = run.record().payload();
    if request.mode != RunMode::Wash {
        return Err(invalid("INSPECT cannot construct an executable wash plan"));
    }
    policy.verify_reference(&request.policy_ref, run_id)?;
    capture.verify_reference(&capture.reference(), run_id)?;
    capture.record().payload().require_stable()?;
    capture.record().payload().verify_manifest(input)?;
    let evaluator = Evaluator::new(compiled, policy, request.policy_ref, run_id, input)?;
    let caps = &policy.record().payload().configuration().budget_caps;
    let limits = &request.limits;
    for (requested, cap) in [
        (limits.max_files, caps.max_files),
        (limits.max_input_bytes, caps.max_input_bytes),
        (limits.max_context_tokens, caps.max_context_tokens),
        (limits.max_model_calls, caps.max_model_calls),
        (limits.max_repair_attempts, caps.max_repair_attempts),
        (limits.max_tool_output_bytes, caps.max_tool_output_bytes),
        (limits.max_tool_runtime_ms, caps.max_tool_runtime_ms),
    ] {
        if requested > cap {
            return Err(invalid("run budget exceeds effective policy"));
        }
    }
    let duration = limits.deadline_at.unix_millis() - run.record().recorded_at().unix_millis();
    if duration <= 0 || duration > i128::from(caps.max_run_runtime_ms.get()) {
        return Err(invalid("run deadline exceeds policy runtime cap"));
    }
    if selector::select(&request.requested_scope, input)?.len() != input.entries().len() {
        return Err(invalid(
            "captured artifact exceeds authorized source selector",
        ));
    }
    input.verify_blobs(|h| blobs.get(h))?;
    let (mut count, mut bytes) = (0u64, 0u64);
    for entry in input.entries() {
        if let Entry::File { size_bytes, .. } = entry {
            count = count.checked_add(1).ok_or(IdentityError::InvalidUInt)?;
            bytes = bytes
                .checked_add(size_bytes.get())
                .ok_or(IdentityError::InvalidUInt)?;
        }
    }
    if count > limits.max_files.get() || bytes > limits.max_input_bytes.get() {
        return Err(invalid("captured source exceeds run budgets"));
    }
    Ok(evaluator)
}

/// Qualification, remaining budget and validation preservation are observations
/// from their owning adapters. This builder never promotes unknown gates.
#[derive(Clone, Copy)]
pub struct CleanupRequest<'a> {
    pub run: &'a StoredRecord<RunPayload>,
    pub compiled: &'a CompiledPolicy,
    pub policy: &'a StoredRecord<PolicyPayload>,
    pub capture: &'a StoredRecord<CapturePayload>,
    pub source: &'a CapturedSource,
    pub findings: &'a [StoredRecord<FindingPayload>],
    pub pack: &'a DetectorPack,
    pub analysis_limits: &'a AnalysisLimits,
    pub previous_plan: Option<&'a StoredRecord<PlanPayload>>,
    pub profile_qualified: Gate,
    pub budget_available: Gate,
    pub validation_preserved: Gate,
    pub recorded_at: Timestamp,
}

/// Proposed evidence is retained even when policy holds it. Only `verified`
/// contains a candidate usable by the separate live authority/staging boundary.
pub struct BuiltCleanupPlan {
    plan: StoredRecord<PlanPayload>,
    expected: ArtifactManifest,
    blobs: BTreeMap<Digest, Vec<u8>>,
    decisions: Vec<StoredRecord<DecisionPayload>>,
    evaluations: Vec<EvaluationInput>,
    verified: Option<VerifiedPlan>,
}
impl BuiltCleanupPlan {
    pub fn plan(&self) -> &StoredRecord<PlanPayload> {
        &self.plan
    }
    pub fn expected(&self) -> &ArtifactManifest {
        &self.expected
    }
    pub fn blobs(&self) -> &BTreeMap<Digest, Vec<u8>> {
        &self.blobs
    }
    pub fn decisions(&self) -> &[StoredRecord<DecisionPayload>] {
        &self.decisions
    }
    pub fn evaluations(&self) -> &[EvaluationInput] {
        &self.evaluations
    }
    pub fn verified(&self) -> Option<&VerifiedPlan> {
        self.verified.as_ref()
    }
    pub fn into_verified(self) -> Result<VerifiedPlan, IdentityError> {
        self.verified
            .ok_or_else(|| invalid("cleanup plan is held by policy or unsupported operations"))
    }

    /// Selection re-planning is deliberately narrow: it can retain source for
    /// deterministic marker/metadata removals before any mutation has started.
    /// Model-backed or behavior-changing proposals retain the whole-plan review
    /// path until their semantic selection contract is implemented.
    pub fn supports_plan_clarification(&self) -> bool {
        self.verified.is_some()
            && self.plan.record().payload().previous_plan_ref.is_none()
            && self.plan.record().payload().model_call_refs.is_empty()
            // A selected preservation needs a non-empty proper subset. A
            // one-proposal plan has no such subset, so never offer a control
            // that can only be rejected later.
            && self.plan.record().payload().proposals.len() > 1
            && self
                .plan
                .record()
                .payload()
                .proposals
                .iter()
                .all(|proposal| {
                    proposal.action == ProposalAction::Remove
                        && proposal.refactor_request.is_none()
                        && proposal.intended_behavior_change.is_none()
                })
    }
}

/// Construct one whole-file proposal per selected Rust path and bind decisions
/// to the completed PLAN. Caller-supplied IDs/time are evidence identities, not
/// authority. No source, journal, model or command effect occurs here.
pub struct ModelPlanning<'a> {
    pub request: &'a crate::domain::model::ModelRequest,
    pub response: &'a crate::domain::model::ModelProposal,
    pub call: &'a StoredRecord<crate::domain::records::ModelCallPayload>,
}
pub fn build_cleanup(
    r: CleanupRequest<'_>,
    new_id: impl FnMut() -> Result<[u8; 16], IdentityError>,
    guard: impl FnMut() -> Result<(), IdentityError>,
) -> Result<BuiltCleanupPlan, IdentityError> {
    build_selected(r, None, new_id, guard)
}
pub fn build_model(
    r: CleanupRequest<'_>,
    model: ModelPlanning<'_>,
    new_id: impl FnMut() -> Result<[u8; 16], IdentityError>,
    guard: impl FnMut() -> Result<(), IdentityError>,
) -> Result<BuiltCleanupPlan, IdentityError> {
    build_selected(r, Some(model), new_id, guard)
}
fn build_selected(
    r: CleanupRequest<'_>,
    model: Option<ModelPlanning<'_>>,
    mut new_id: impl FnMut() -> Result<[u8; 16], IdentityError>,
    mut guard: impl FnMut() -> Result<(), IdentityError>,
) -> Result<BuiltCleanupPlan, IdentityError> {
    guard()?;
    let input = r.source.manifest();
    let input_hash = input.digest()?;
    let run_id = r.run.record().run_id();
    let evaluator = source_context(
        r.run,
        r.compiled,
        r.policy,
        r.capture,
        input,
        r.source.blobs(),
    )?;
    if r.capture.record().payload().inventory() != r.source.inventory() {
        return Err(invalid(
            "CAPTURE inventory differs from the supplied captured source",
        ));
    }
    if r.recorded_at < r.run.record().recorded_at()
        || r.recorded_at < r.policy.record().recorded_at()
        || r.recorded_at < r.capture.record().recorded_at()
        || r.recorded_at >= r.run.record().payload().limits.deadline_at
        || r.findings.iter().any(|f| {
            f.record().recorded_at() > r.recorded_at
                || f.record().recorded_at() < r.capture.record().recorded_at()
        })
    {
        return Err(invalid(
            "cleanup evidence time precedes its inputs or reaches the deadline",
        ));
    }
    if let Some(previous) = r.previous_plan {
        previous.verify_reference(&previous.reference(), run_id)?;
        if previous.record().payload().policy_ref != r.policy.reference()
            || previous.record().recorded_at() > r.recorded_at
        {
            return Err(invalid(
                "previous cleanup plan has a different policy or future timestamp",
            ));
        }
    }
    let analysis = analysis::analyze(r.source, r.pack, r.analysis_limits, &mut guard)?;
    let bound = cleanup::bind_findings(&analysis, r.findings, run_id)?;
    if let Some(m) = &model {
        m.request.validate()?;
        m.response.verify_request(m.request)?;
        m.call.verify_reference(&m.call.reference(), run_id)?;
        let c = m.call.record().payload();
        let pin = r
            .policy
            .record()
            .payload()
            .configuration()
            .model
            .profile
            .as_ref()
            .ok_or(invalid(
                "model plan requires an explicitly selected model policy",
            ))?;
        if r.run.record().payload().requested_model_profile.as_deref()
            != Some(pin.profile_id.as_str())
            || c.serving_profile
                != format!("{}@{}#{}", pin.profile_id, pin.profile_version, pin.digest)
        {
            return Err(invalid("model call/profile policy binding differs"));
        }
        if c.result != crate::domain::records::ModelCallResult::ValidProposal
            || c.call_id != m.request.call_id
            || c.context_artifact_hash != input_hash
            || m.request.artifact_hash != input_hash
            || c.context_paths
                != m.request
                    .files
                    .iter()
                    .map(|f| f.path.clone())
                    .collect::<Vec<_>>()
            || m.request.files.iter().any(|f| {
                r.source.blobs().get(&f.blob_hash).map(Vec::as_slice)
                    != Some(f.content_utf8.as_bytes())
            })
            || m.call.record().recorded_at() > r.recorded_at
        {
            return Err(invalid(
                "model plan lacks exact recorded context/call binding",
            ));
        }
    }
    let mut used = BTreeSet::new();
    for reference in [
        r.run.reference(),
        r.policy.reference(),
        r.capture.reference(),
    ]
    .into_iter()
    .chain(r.findings.iter().map(StoredRecord::reference))
    .chain(r.previous_plan.map(StoredRecord::reference))
    {
        if !used.insert(reference.record_id) {
            return Err(invalid("input records reuse an immutable record identity"));
        }
    }
    used.extend(r.policy.record().references().map(|p| p.record_id));
    used.extend(r.capture.record().references().map(|p| p.record_id));
    used.extend(r.run.record().references().map(|p| p.record_id));
    for finding in r.findings {
        used.extend(finding.record().references().map(|p| p.record_id));
    }
    if let Some(previous) = r.previous_plan {
        used.extend(previous.record().references().map(|p| p.record_id));
    }
    let mut next_id = || {
        let bytes = new_id()?;
        if !used.insert(RecordId::from_random_bytes(bytes)) {
            return Err(invalid(
                "generated cleanup identity is reused or collides with input evidence",
            ));
        }
        Ok(bytes)
    };
    let plan_id = RecordId::from_random_bytes(next_id()?);
    let cfg = r.policy.record().payload().configuration();
    let mut groups: BTreeMap<RelativePath, BTreeMap<RecordId, RecordRef>> = BTreeMap::new();
    let mut facts = vec![];
    for f in &bound {
        guard()?;
        let mut fact = f.analyzed.facts(r.profile_qualified, r.budget_available);
        let probe = evaluator.evaluate(
            Subject::Finding {
                reference: f.record.reference(),
                record: f.record,
            },
            &fact,
            None,
        )?;
        let supported = matches!(
            fact.content,
            ContentStatus::OptionalMarker | ContentStatus::OptionalMetadata
        ) && fact.analysis_complete == Gate::Pass
            && fact.protected_overlap_clear == Gate::Pass;
        let allowed_remove = probe.decision().matched_rule_ids().iter().any(|id| {
            cfg.rules
                .iter()
                .any(|rule| rule.rule_id == *id && rule.action == Action::Remove)
        });
        if supported
            && allowed_remove
            && matches!(
                probe.decision().action(),
                Action::Remove | Action::HumanReview
            )
        {
            let path = fact
                .location
                .path()
                .ok_or_else(|| invalid("marker path is missing"))?;
            groups
                .entry(path.clone())
                .or_default()
                .insert(f.record.reference().record_id, f.record.reference());
        } else if probe.decision().action() == Action::Transform {
            fact.adapter_supported = Gate::Fail;
        }
        facts.push(fact);
    }
    let mut entries = input.entries().to_vec();
    let mut blobs = r.source.blobs().clone();
    let mut proposals = vec![];
    let mut replacement_bytes = 0u64;
    let deterministic = if let Some(m) = &model {
        groups
            .iter()
            .filter(|(path, _)| !m.request.files.iter().any(|f| &f.path == *path))
            .map(|(path, refs)| (path.clone(), refs.clone()))
            .collect()
    } else {
        std::mem::take(&mut groups)
    };
    for (path, selected) in deterministic {
        guard()?;
        let entry = entries
            .iter_mut()
            .find(|e| e.path() == &path)
            .ok_or(IdentityError::MissingBlob)?;
        let Entry::File {
            blob_hash,
            size_bytes,
            ..
        } = entry
        else {
            return Err(invalid("cleanup cannot replace a directory"));
        };
        let before = r
            .source
            .blobs()
            .get(blob_hash)
            .ok_or(IdentityError::MissingBlob)?;
        let after = cleanup::rust_replacement(&path, before, &bound, &selected, &mut guard)?;
        let after_hash = Digest::of_bytes(&after);
        let size = UInt::new(u64::try_from(after.len()).map_err(|_| IdentityError::InvalidUInt)?);
        replacement_bytes = replacement_bytes
            .checked_add(size.get())
            .ok_or(IdentityError::InvalidUInt)?;
        let p = Proposal {
            proposal_id: ProposalId::from_random_bytes(next_id()?),
            action: ProposalAction::Remove,
            path: path.clone(),
            before_blob_hash: *blob_hash,
            replacement: BlobRef {
                digest: after_hash,
                size_bytes: size,
                media_type: if path.as_str().ends_with(".json") {
                    "application/json"
                } else {
                    "text/x-rust"
                }
                .into(),
                role: BlobRole::Replacement,
            },
            after_blob_hash: after_hash,
            finding_refs: selected.into_values().collect(),
            refactor_request: None,
            intended_behavior_change: None,
        };
        proposal::verify_bytes(&p, before, &after, r.findings)?;
        *blob_hash = after_hash;
        *size_bytes = size;
        blobs.insert(after_hash, after);
        proposals.push(p);
    }
    if let Some(m) = &model {
        use crate::domain::model::{IntentKind, ProposalStatus};
        if m.response.status == ProposalStatus::Unsupported {
            return Err(invalid("model did not support the requested work"));
        }
        for change in &m.response.changes {
            guard()?;
            let intents = m
                .request
                .intents
                .iter()
                .filter(|i| change.intent_ids.contains(&i.intent_id))
                .collect::<Vec<_>>();
            let refactors = intents
                .iter()
                .filter(|i| i.kind == IntentKind::Refactor)
                .collect::<Vec<_>>();
            let is_refactor = !refactors.is_empty();
            if is_refactor && !change.path.as_str().ends_with(".rs") {
                return Err(invalid("refactor requires supported Rust source"));
            }
            let selected = groups.get(&change.path).cloned().unwrap_or_default();
            let before = r
                .source
                .blobs()
                .get(&change.before_blob_hash)
                .ok_or(IdentityError::MissingBlob)?;
            let after = change.replacement_utf8.as_bytes().to_vec();
            if !is_refactor
                && (selected.is_empty()
                    || cleanup::rust_replacement(
                        &change.path,
                        before,
                        &bound,
                        &selected,
                        &mut guard,
                    )? != after)
            {
                return Err(invalid(
                    "model removal differs from registered syntax-aware edit",
                ));
            }
            let hash = Digest::of_bytes(&after);
            let size = UInt::new(after.len() as u64);
            replacement_bytes = replacement_bytes
                .checked_add(size.get())
                .ok_or(IdentityError::InvalidUInt)?;
            let proposal = Proposal {
                proposal_id: ProposalId::from_random_bytes(next_id()?),
                action: if is_refactor {
                    ProposalAction::Transform
                } else {
                    ProposalAction::Remove
                },
                path: change.path.clone(),
                before_blob_hash: change.before_blob_hash,
                replacement: BlobRef {
                    digest: hash,
                    size_bytes: size,
                    media_type: if change.path.as_str().ends_with(".json") {
                        "application/json"
                    } else {
                        "text/x-rust"
                    }
                    .into(),
                    role: BlobRole::Replacement,
                },
                after_blob_hash: hash,
                finding_refs: selected.values().copied().collect(),
                refactor_request: if is_refactor {
                    Some(
                        refactors
                            .iter()
                            .map(|i| i.instruction.as_str())
                            .collect::<Vec<_>>()
                            .join("\n"),
                    )
                } else {
                    None
                },
                intended_behavior_change: None,
            };
            if is_refactor && !selected.is_empty() {
                let ids = r
                    .findings
                    .iter()
                    .filter(|f| selected.contains_key(&f.reference().record_id))
                    .filter_map(|f| f.record().payload().rule_id().map(str::to_owned))
                    .collect::<BTreeSet<_>>();
                if !r
                    .pack
                    .marker_removed(&change.path, &after, &ids, &mut guard)?
                {
                    return Err(invalid(
                        "refactor did not remove its authorized registered markers",
                    ));
                }
            }
            proposal::verify_bytes(&proposal, before, &after, r.findings)?;
            let Some(Entry::File {
                blob_hash,
                size_bytes,
                ..
            }) = entries.iter_mut().find(|e| e.path() == &change.path)
            else {
                return Err(invalid("model adds an unsupported path"));
            };
            *blob_hash = hash;
            *size_bytes = size;
            blobs.insert(hash, after);
            proposals.push(proposal);
        }
        proposals.sort_by(|a, b| a.path.cmp(&b.path));
    }
    let expected = ArtifactManifest::new(entries)?;
    let mut limitations=vec!["Registered standalone Rust comment and allowlisted JSON object-field removal; arbitrary metadata edits require a separately supported intent.".into(),"Passing checks bound observed coverage; they do not prove general behavioral equivalence or human authorship.".into()];
    if let Some(m) = &model
        && m.response.status == crate::domain::model::ProposalStatus::NoChange
    {
        limitations.push("The model returned NO_CHANGE. Requested refactoring is not certified complete; review this unchanged candidate and its coverage explicitly.".into());
    }
    let plan = StoredRecord::new(RecordEnvelope::new(
        plan_id,
        run_id,
        r.recorded_at,
        None,
        PlanPayload {
            previous_plan_ref: r.previous_plan.map(StoredRecord::reference),
            input_artifact_hash: input_hash,
            expected_output_artifact_hash: expected.digest()?,
            policy_ref: r.policy.reference(),
            proposals,
            model_call_refs: model
                .as_ref()
                .map(|m| vec![m.call.reference()])
                .unwrap_or_default(),
            limitations,
        },
    )?)?;
    let caps = &cfg.budget_caps;
    let over_budget = plan.record().payload().proposals.len() as u64 > caps.max_changed_files.get()
        || replacement_bytes > caps.max_replacement_bytes.get();
    let mut decisions = vec![];
    let mut evaluations = vec![];
    let mut held = false;
    for (f, mut fact) in bound.iter().zip(facts) {
        guard()?;
        let proposal = plan
            .record()
            .payload()
            .proposals
            .iter()
            .find(|p| p.finding_refs.contains(&f.record.reference()));
        if over_budget && proposal.is_some() {
            fact.budget_available = Gate::Fail;
        }
        let intent = proposal.map(|p| ChangeIntent {
            artifact_hash: input_hash,
            location: fact.location.clone(),
            plan_ref: plan.reference(),
            proposal_id: p.proposal_id,
            action: ChangeAction::Remove,
            supported_replacement: Gate::Pass,
            validation_preserved: r.validation_preserved,
            replacement_bytes: p.replacement.size_bytes,
        });
        let result = evaluator.evaluate(
            Subject::Finding {
                reference: f.record.reference(),
                record: f.record,
            },
            &fact,
            intent.as_ref(),
        )?;
        held |= result.restrictions().block_export
            || result.restrictions().block_project_execution
            || matches!(
                result.decision().action(),
                Action::Block | Action::HumanReview
            )
            || proposal.is_none()
                && matches!(
                    result.decision().action(),
                    Action::Remove | Action::Transform
                );
        evaluations.push(EvaluationInput {
            proposal_id: proposal.map(|p| p.proposal_id),
            finding_ref: Some(f.record.reference()),
            facts: fact,
            explicit_request: Gate::Unknown,
            validation_preserved: r.validation_preserved,
        });
        decisions.push(StoredRecord::new(RecordEnvelope::new(
            RecordId::from_random_bytes(next_id()?),
            run_id,
            r.recorded_at,
            None,
            result.into_decision(),
        )?)?);
    }
    for p in plan
        .record()
        .payload()
        .proposals
        .iter()
        .filter(|p| p.refactor_request.is_some())
    {
        let fact = EligibilityFacts {
            artifact_hash: input_hash,
            location: crate::domain::records::Location::new(
                Some(p.path.clone()),
                Some(p.before_blob_hash),
                None,
            )?,
            content: ContentStatus::ExplicitRefactor,
            adapter_supported: Gate::Pass,
            scope_allowed: Gate::Pass,
            profile_qualified: r.profile_qualified,
            budget_available: if over_budget {
                Gate::Fail
            } else {
                r.budget_available
            },
            analysis_complete: if analysis
                .coverage()
                .iter()
                .any(|c| c.path == p.path && c.syntax_complete)
            {
                Gate::Pass
            } else {
                Gate::Fail
            },
            protected_overlap_clear: Gate::Pass,
            confirmed_secret: analysis.withheld_from_model().contains(&p.path),
            suspected_malicious: false,
        };
        let intent = ChangeIntent {
            artifact_hash: input_hash,
            location: fact.location.clone(),
            plan_ref: plan.reference(),
            proposal_id: p.proposal_id,
            action: ChangeAction::Transform,
            supported_replacement: Gate::Pass,
            validation_preserved: r.validation_preserved,
            replacement_bytes: p.replacement.size_bytes,
        };
        let result = evaluator.evaluate(
            Subject::Refactor {
                location: &fact.location,
                explicit_request: Gate::Pass,
            },
            &fact,
            Some(&intent),
        )?;
        held |= result.decision().action() != Action::Transform
            || result.restrictions().block_export
            || result.restrictions().block_project_execution;
        evaluations.push(EvaluationInput {
            proposal_id: Some(p.proposal_id),
            finding_ref: None,
            facts: fact,
            explicit_request: Gate::Pass,
            validation_preserved: r.validation_preserved,
        });
        decisions.push(StoredRecord::new(RecordEnvelope::new(
            RecordId::from_random_bytes(next_id()?),
            run_id,
            r.recorded_at,
            None,
            result.into_decision(),
        )?)?);
    }
    decisions.sort_by_key(|d| d.reference().record_id);
    guard()?;
    let verified = if held {
        None
    } else {
        Some(verify_with_calls(
            PlanEvidence {
                run: r.run,
                compiled: r.compiled,
                policy: r.policy,
                capture: r.capture,
                plan: &plan,
                previous_plan: r.previous_plan,
                input,
                expected: &expected,
                blobs: &blobs,
                findings: r.findings,
                decisions: &decisions,
                evaluations: &evaluations,
            },
            &model
                .as_ref()
                .map(|m| vec![m.call.clone()])
                .unwrap_or_default(),
        )?)
    };
    guard()?;
    Ok(BuiltCleanupPlan {
        plan,
        expected,
        blobs,
        decisions,
        evaluations,
        verified,
    })
}

/// Derive a narrower, still-executable plan from a human plan clarification.
///
/// This does not ask a model to make a second proposal, reinterpret policy, or
/// touch source bytes. It retains exact deterministic proposals from the prior
/// verified plan and turns every selected proposal's existing policy decision
/// into a no-plan disposition. The immutable REVIEW record carries the human
/// selection; callers must persist it atomically with this derivative plan.
pub fn replan_selected(
    original: &BuiltCleanupPlan,
    clarification: &StoredRecord<ReviewPayload>,
    recorded_at: Timestamp,
    mut new_id: impl FnMut() -> Result<[u8; 16], IdentityError>,
) -> Result<BuiltCleanupPlan, IdentityError> {
    if !original.supports_plan_clarification() {
        return Err(invalid(
            "selected replan requires an initial verified deterministic cleanup plan",
        ));
    }
    let old = original.plan();
    let old_plan = old.record().payload();
    let review = clarification.record().payload();
    if clarification.record().run_id() != old.record().run_id()
        || review.decision != ReviewDecision::Rework
        || review.plan_ref != old.reference()
        || review.policy_ref != old_plan.policy_ref
        || review.artifact_hash != old_plan.expected_output_artifact_hash
        || !review.transformation_refs.is_empty()
        || !review.validation_refs.is_empty()
        || clarification.record().recorded_at() > recorded_at
    {
        return Err(invalid(
            "plan clarification does not bind the displayed plan",
        ));
    }

    let mut proposal_by_id = BTreeMap::new();
    for proposal in &old_plan.proposals {
        proposal_by_id.insert(proposal.proposal_id, proposal);
    }
    let mut decision_by_id = BTreeMap::new();
    for decision in original.decisions() {
        decision.verify_reference(&decision.reference(), old.record().run_id())?;
        decision_by_id.insert(decision.reference().record_id, decision);
    }
    let mut preserved = BTreeSet::new();
    for reference in &review.disposition_refs {
        let decision = decision_by_id
            .get(&reference.record_id)
            .ok_or_else(|| invalid("clarification decision is absent from the current plan"))?;
        decision.verify_reference(reference, old.record().run_id())?;
        let payload = decision.record().payload();
        if payload.plan_ref() != Some(old.reference())
            || payload.proposal_ids().is_empty()
            || matches!(payload.action(), Action::Block | Action::HumanReview)
        {
            return Err(invalid(
                "clarification may retain only current executable proposal decisions",
            ));
        }
        for proposal_id in payload.proposal_ids() {
            if !proposal_by_id.contains_key(proposal_id) {
                return Err(invalid("clarification decision has an unknown proposal"));
            }
            preserved.insert(*proposal_id);
        }
    }
    if preserved.is_empty() || preserved.len() >= old_plan.proposals.len() {
        return Err(invalid(
            "clarification must retain some, but not all, proposed source changes",
        ));
    }
    let mut expected_dispositions = vec![];
    for decision in original.decisions() {
        let payload = decision.record().payload();
        if payload.plan_ref() == Some(old.reference()) {
            let has_preserved = payload
                .proposal_ids()
                .iter()
                .any(|proposal_id| preserved.contains(proposal_id));
            if has_preserved
                && !payload
                    .proposal_ids()
                    .iter()
                    .all(|proposal_id| preserved.contains(proposal_id))
            {
                return Err(invalid(
                    "clarification cannot split a single policy decision across proposals",
                ));
            }
            if has_preserved {
                expected_dispositions.push(decision.reference());
            }
        }
    }
    expected_dispositions.sort_by_key(|reference| reference.record_id);
    if review.disposition_refs != expected_dispositions {
        return Err(invalid(
            "clarification must contain every decision for each selected proposal",
        ));
    }

    // The old verified candidate contains all source blobs. Reverse its exact
    // proposals to reconstruct the original immutable input manifest.
    let mut input_entries = original.expected().entries().to_vec();
    for proposal in &old_plan.proposals {
        let source = original
            .blobs()
            .get(&proposal.before_blob_hash)
            .ok_or(IdentityError::MissingBlob)?;
        let entry = input_entries
            .iter_mut()
            .find(|entry| entry.path() == &proposal.path)
            .ok_or_else(|| invalid("prior proposal path is absent from its candidate"))?;
        let Entry::File {
            blob_hash,
            size_bytes,
            ..
        } = entry
        else {
            return Err(invalid("prior proposal replaces a non-file entry"));
        };
        if *blob_hash != proposal.after_blob_hash {
            return Err(invalid(
                "prior candidate does not contain its proposal output",
            ));
        }
        *blob_hash = proposal.before_blob_hash;
        *size_bytes =
            UInt::new(u64::try_from(source.len()).map_err(|_| IdentityError::InvalidUInt)?);
    }
    let input = ArtifactManifest::new(input_entries)?;
    if input.digest()? != old_plan.input_artifact_hash {
        return Err(invalid(
            "prior plan cannot reconstruct its exact source artifact",
        ));
    }
    input.verify_blobs(|hash| original.blobs().get(hash))?;

    let mut used = BTreeSet::new();
    used.insert(old.record().record_id());
    used.insert(clarification.record().record_id());
    for decision in original.decisions() {
        used.insert(decision.record().record_id());
    }
    for proposal in &old_plan.proposals {
        used.insert(RecordId::from_random_bytes(
            *proposal.proposal_id.as_bytes(),
        ));
    }
    let mut next_identity = || -> Result<[u8; 16], IdentityError> {
        let bytes = new_id()?;
        if !used.insert(RecordId::from_random_bytes(bytes)) {
            return Err(invalid("clarified plan generated a reused identity"));
        }
        Ok(bytes)
    };
    let plan_id = RecordId::from_random_bytes(next_identity()?);
    let mut old_to_new = BTreeMap::new();
    let mut proposals = vec![];
    for proposal in &old_plan.proposals {
        if preserved.contains(&proposal.proposal_id) {
            continue;
        }
        let mut next = proposal.clone();
        next.proposal_id = ProposalId::from_random_bytes(next_identity()?);
        old_to_new.insert(proposal.proposal_id, next.proposal_id);
        proposals.push(next);
    }

    let mut entries = input.entries().to_vec();
    let mut files = BTreeMap::new();
    for entry in input.entries() {
        if let Entry::File {
            path, blob_hash, ..
        } = entry
        {
            files.insert(
                path.clone(),
                original
                    .blobs()
                    .get(blob_hash)
                    .ok_or(IdentityError::MissingBlob)?
                    .clone(),
            );
        }
    }
    let mut replacement_bytes = 0u64;
    for proposal in &proposals {
        let entry = entries
            .iter_mut()
            .find(|entry| entry.path() == &proposal.path)
            .ok_or_else(|| invalid("clarified proposal adds an unsupported path"))?;
        let Entry::File {
            blob_hash,
            size_bytes,
            ..
        } = entry
        else {
            return Err(invalid("clarified proposal replaces a directory"));
        };
        if *blob_hash != proposal.before_blob_hash {
            return Err(invalid("clarified proposal has a stale source binding"));
        }
        let replacement = original
            .blobs()
            .get(&proposal.after_blob_hash)
            .ok_or(IdentityError::MissingBlob)?;
        proposal.replacement.verify(Some(replacement))?;
        replacement_bytes = replacement_bytes
            .checked_add(proposal.replacement.size_bytes.get())
            .ok_or(IdentityError::InvalidUInt)?;
        files.insert(proposal.path.clone(), replacement.clone());
        *blob_hash = proposal.after_blob_hash;
        *size_bytes = proposal.replacement.size_bytes;
    }
    let expected = ArtifactManifest::new(entries)?;
    let mut limitations = old_plan.limitations.clone();
    limitations.push(
        "Human plan clarification retained selected source proposals; the linked REVIEW record preserves the exact original decision evidence."
            .into(),
    );
    limitations.sort();
    limitations.dedup();
    let plan = StoredRecord::new(RecordEnvelope::new(
        plan_id,
        old.record().run_id(),
        recorded_at,
        None,
        PlanPayload {
            previous_plan_ref: Some(old.reference()),
            input_artifact_hash: old_plan.input_artifact_hash,
            expected_output_artifact_hash: expected.digest()?,
            policy_ref: old_plan.policy_ref,
            proposals,
            model_call_refs: vec![],
            limitations,
        },
    )?)?;

    let mut decisions = vec![];
    let mut evaluations = vec![];
    for old_decision in original.decisions() {
        let payload = old_decision.record().payload();
        let (plan_ref, proposal_ids) = match payload.plan_ref() {
            Some(reference) if reference == old.reference() => {
                if payload.proposal_ids().is_empty() {
                    return Err(invalid("prior plan decision omits its proposal identity"));
                }
                if payload
                    .proposal_ids()
                    .iter()
                    .all(|proposal_id| preserved.contains(proposal_id))
                {
                    (None, vec![])
                } else {
                    let ids = payload
                        .proposal_ids()
                        .iter()
                        .map(|proposal_id| {
                            old_to_new
                                .get(proposal_id)
                                .copied()
                                .ok_or_else(|| invalid("clarified proposal mapping is incomplete"))
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                    (Some(plan.reference()), ids)
                }
            }
            None => (None, vec![]),
            _ => return Err(invalid("prior decision belongs to another plan")),
        };
        let payload = DecisionPayload::new(DecisionData {
            artifact_hash: payload.artifact_hash(),
            plan_ref,
            proposal_ids,
            finding_refs: payload.finding_refs().to_vec(),
            policy_ref: payload.policy_ref(),
            action: payload.action(),
            matched_rule_ids: payload.matched_rule_ids().to_vec(),
            reason_codes: payload.reason_codes().to_vec(),
            explanation: payload.explanation().into(),
        })?;
        decisions.push(StoredRecord::new(RecordEnvelope::new(
            RecordId::from_random_bytes(next_identity()?),
            old.record().run_id(),
            recorded_at,
            None,
            payload,
        )?)?);
    }
    decisions.sort_by_key(|decision| decision.reference().record_id);
    for evaluation in original.evaluations() {
        let proposal_id = match evaluation.proposal_id {
            Some(proposal_id) if preserved.contains(&proposal_id) => None,
            Some(proposal_id) => Some(
                old_to_new
                    .get(&proposal_id)
                    .copied()
                    .ok_or_else(|| invalid("clarified eligibility mapping is incomplete"))?,
            ),
            None => None,
        };
        evaluations.push(EvaluationInput {
            proposal_id,
            finding_ref: evaluation.finding_ref,
            facts: evaluation.facts.clone(),
            explicit_request: evaluation.explicit_request,
            validation_preserved: evaluation.validation_preserved,
        });
    }
    let old_verified = original
        .verified()
        .ok_or_else(|| invalid("prior plan has no verified candidate"))?;
    let mut decision_refs = decisions
        .iter()
        .map(StoredRecord::reference)
        .collect::<Vec<_>>();
    decision_refs.sort_by_key(|reference| reference.record_id);
    let verified = VerifiedPlan {
        run_id: old_verified.run_id,
        run_ref: old_verified.run_ref,
        capture_ref: old_verified.capture_ref,
        policy_ref: old_verified.policy_ref,
        plan: plan.clone(),
        manifest: expected.clone(),
        files,
        decision_refs,
        changed_files: u64::try_from(plan.record().payload().proposals.len())
            .map_err(|_| IdentityError::InvalidUInt)?,
        replacement_bytes,
    };
    Ok(BuiltCleanupPlan {
        plan,
        expected,
        blobs: original.blobs().clone(),
        decisions,
        evaluations,
        verified: Some(verified),
    })
}

pub fn verify(e: PlanEvidence<'_>) -> Result<VerifiedPlan, IdentityError> {
    verify_with_calls(e, &[])
}
fn verify_with_calls(
    e: PlanEvidence<'_>,
    calls: &[StoredRecord<crate::domain::records::ModelCallPayload>],
) -> Result<VerifiedPlan, IdentityError> {
    let run_id = e.run.record().run_id();
    let run = e.run.record().payload();
    let evaluator = source_context(e.run, e.compiled, e.policy, e.capture, e.input, e.blobs)?;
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
    if calls.len() != plan.model_call_refs.len() {
        return Err(invalid("model-call evidence is missing or unexpected"));
    }
    for (call, reference) in calls.iter().zip(&plan.model_call_refs) {
        call.verify_reference(reference, run_id)?;
        if call.record().payload().result != crate::domain::records::ModelCallResult::ValidProposal
            || call.record().payload().context_artifact_hash != plan.input_artifact_hash
        {
            return Err(invalid("model call does not support this plan"));
        }
    }
    let caps = &e.policy.record().payload().configuration().budget_caps;
    let mut files = BTreeMap::new();
    for entry in e.input.entries() {
        if let Entry::File {
            path, blob_hash, ..
        } = entry
        {
            files.insert(
                path.clone(),
                e.blobs
                    .get(blob_hash)
                    .ok_or(IdentityError::MissingBlob)?
                    .clone(),
            );
        }
    }
    let scope = selector::select(&run.requested_scope, e.input)?;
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
        if matches!(data.action(), Action::Block | Action::HumanReview) {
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
        let mut subjects = p.finding_refs.iter().copied().map(Some).collect::<Vec<_>>();
        if p.refactor_request.is_some() || subjects.is_empty() {
            subjects.push(None);
        }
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
                action: if subject.is_some() && p.refactor_request.is_some() {
                    ChangeAction::Remove
                } else {
                    match p.action {
                        ProposalAction::Remove => ChangeAction::Remove,
                        _ => ChangeAction::Transform,
                    }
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
            let expected_action = if subject.is_some() && p.refactor_request.is_some() {
                Action::Remove
            } else {
                proposal::action(p.action)
            };
            if result.decision().action() != expected_action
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
            Action::Block | Action::HumanReview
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

#[cfg(all(test, target_os = "linux"))]
mod cleanup_tests {
    use super::tests::{Fixture, id, now, record, run_id};
    use super::*;
    use crate::{
        analysis::tests as detector,
        domain::{
            policy::{Action, PolicyConfiguration, RuleCategory},
            records::{FindingCategory, FindingPayload, RecordEnvelope, SourceKind},
        },
        policy::compile::{CompileLimits, compile},
        workspace::capture::tests::Temp,
    };
    use std::{
        cell::Cell,
        fs,
        os::unix::fs::{MetadataExt, PermissionsExt},
    };

    struct Real {
        disk: Temp,
        source: CapturedSource,
        pack: DetectorPack,
        limits: AnalysisLimits,
        capture: StoredRecord<CapturePayload>,
        findings: Vec<StoredRecord<FindingPayload>>,
        base: Fixture,
    }
    fn ids() -> impl FnMut() -> Result<[u8; 16], IdentityError> {
        let mut n = 99u8;
        move || {
            n = n.checked_add(1).ok_or(IdentityError::InvalidUInt)?;
            Ok([n; 16])
        }
    }
    fn replan_ids() -> impl FnMut() -> Result<[u8; 16], IdentityError> {
        let mut n = 199u8;
        move || {
            n = n.checked_add(1).ok_or(IdentityError::InvalidUInt)?;
            Ok([n; 16])
        }
    }
    impl Real {
        fn new(files: &[(&str, &[u8])]) -> Self {
            let disk = Temp::new();
            for (p, b) in files {
                disk.write(p, b);
            }
            let source = disk.capture();
            let capture = source.record(run_id(), id(6), now(1)).unwrap();
            let mut value = Self {
                disk,
                source,
                capture,
                pack: detector::pack(),
                limits: detector::limits(),
                findings: vec![],
                base: Fixture::new(false),
            };
            value.refresh();
            value
        }
        fn refresh(&mut self) {
            self.source = self.disk.capture();
            self.capture = self.source.record(run_id(), id(6), now(1)).unwrap();
            self.findings = analysis::analyze(&self.source, &self.pack, &self.limits, || Ok(()))
                .unwrap()
                .findings()
                .iter()
                .enumerate()
                .map(|(i, f)| {
                    StoredRecord::new(
                        RecordEnvelope::new(
                            id(30 + i as u8),
                            run_id(),
                            now(2),
                            None,
                            f.payload().clone(),
                        )
                        .unwrap(),
                    )
                    .unwrap()
                })
                .collect();
        }
        fn configure(&mut self, update: impl FnOnce(&mut PolicyConfiguration)) {
            let mut cfg = self.base.policy.record().payload().configuration().clone();
            cfg.inherited_policy_refs.clear();
            update(&mut cfg);
            let root = record(
                2,
                PolicyPayload::new("root".into(), "1".into(), cfg).unwrap(),
            );
            self.base.compiled = compile(
                root.reference(),
                run_id(),
                CompileLimits {
                    max_records: 8,
                    max_edges: 8,
                },
                |_| Ok(root.clone()),
            )
            .unwrap();
            self.base.policy = StoredRecord::new(
                self.base
                    .compiled
                    .clone()
                    .into_record("effective".into(), "1".into(), id(3), now(0))
                    .unwrap(),
            )
            .unwrap();
            let mut run = self.base.run.record().payload().clone();
            run.policy_ref = self.base.policy.reference();
            self.base.run = record(1, run);
        }
        fn request(&self) -> CleanupRequest<'_> {
            CleanupRequest {
                run: &self.base.run,
                compiled: &self.base.compiled,
                policy: &self.base.policy,
                capture: &self.capture,
                source: &self.source,
                findings: &self.findings,
                pack: &self.pack,
                analysis_limits: &self.limits,
                previous_plan: None,
                // Test-only observations; no production profile is qualified here.
                profile_qualified: Gate::Pass,
                budget_available: Gate::Pass,
                validation_preserved: Gate::Pass,
                recorded_at: now(10),
            }
        }
        fn build(&self) -> BuiltCleanupPlan {
            build_cleanup(self.request(), ids(), || Ok(())).unwrap()
        }
        fn one() -> Self {
            Self::new(&[(
                "a.rs",
                b"// Generated by Sample\n// Copyright Example\nfn main() {}\n",
            )])
        }
    }

    #[test]
    fn selected_replan_retains_human_preserved_source_and_rebinds_decisions() {
        let f = Real::new(&[
            ("a.rs", b"// Generated by Sample\nfn a() {}\n"),
            ("b.rs", b"// Generated by Sample\nfn b() {}\n"),
        ]);
        let original = f.build();
        let retained = original
            .plan()
            .record()
            .payload()
            .proposals
            .iter()
            .find(|proposal| proposal.path.as_str() == "a.rs")
            .unwrap();
        let mut dispositions = original
            .decisions()
            .iter()
            .filter(|decision| {
                decision.record().payload().plan_ref() == Some(original.plan().reference())
                    && decision
                        .record()
                        .payload()
                        .proposal_ids()
                        .contains(&retained.proposal_id)
            })
            .map(StoredRecord::reference)
            .collect::<Vec<_>>();
        dispositions.sort_by_key(|reference| reference.record_id);
        let review = StoredRecord::new(
            RecordEnvelope::new(
                id(90),
                run_id(),
                now(11),
                None,
                ReviewPayload {
                    artifact_hash: original
                        .plan()
                        .record()
                        .payload()
                        .expected_output_artifact_hash,
                    plan_ref: original.plan().reference(),
                    transformation_refs: vec![],
                    validation_refs: vec![],
                    disposition_refs: dispositions,
                    policy_ref: original.plan().record().payload().policy_ref,
                    reviewer: super::tests::actor(),
                    decision: ReviewDecision::Rework,
                    limitations: vec!["Human-selected source preservation.".into()],
                },
            )
            .unwrap(),
        )
        .unwrap();
        let narrowed = replan_selected(&original, &review, now(11), replan_ids()).unwrap();
        assert_eq!(
            narrowed.plan().record().payload().previous_plan_ref,
            Some(original.plan().reference())
        );
        assert_eq!(narrowed.plan().record().payload().proposals.len(), 1);
        assert_eq!(
            narrowed.plan().record().payload().proposals[0]
                .path
                .as_str(),
            "b.rs"
        );
        let retained_entry = narrowed.expected().entry(&"a.rs".parse().unwrap()).unwrap();
        assert!(
            matches!(retained_entry, Entry::File { blob_hash, .. } if *blob_hash == retained.before_blob_hash)
        );
        assert!(narrowed.verified().is_some());
        assert!(narrowed.decisions().iter().any(|decision| {
            decision.record().payload().finding_refs() == retained.finding_refs.as_slice()
                && decision.record().payload().plan_ref().is_none()
                && decision.record().payload().proposal_ids().is_empty()
        }));
    }

    #[test]
    fn selected_preservation_requires_a_real_proper_subset() {
        assert!(!Real::one().build().supports_plan_clarification());
        assert!(
            Real::new(&[
                ("a.rs", b"// Generated by Sample\nfn a() {}\n"),
                ("b.rs", b"// Generated by Sample\nfn b() {}\n"),
            ])
            .build()
            .supports_plan_clarification()
        );
    }

    #[test]
    fn selected_replan_rejects_retaining_every_proposal() {
        let f = Real::new(&[
            ("a.rs", b"// Generated by Sample\nfn a() {}\n"),
            ("b.rs", b"// Generated by Sample\nfn b() {}\n"),
        ]);
        let original = f.build();
        let mut dispositions = original
            .decisions()
            .iter()
            .filter(|decision| {
                decision.record().payload().plan_ref() == Some(original.plan().reference())
            })
            .map(StoredRecord::reference)
            .collect::<Vec<_>>();
        dispositions.sort_by_key(|reference| reference.record_id);
        let review = StoredRecord::new(
            RecordEnvelope::new(
                id(90),
                run_id(),
                now(11),
                None,
                ReviewPayload {
                    artifact_hash: original
                        .plan()
                        .record()
                        .payload()
                        .expected_output_artifact_hash,
                    plan_ref: original.plan().reference(),
                    transformation_refs: vec![],
                    validation_refs: vec![],
                    disposition_refs: dispositions,
                    policy_ref: original.plan().record().payload().policy_ref,
                    reviewer: super::tests::actor(),
                    decision: ReviewDecision::Rework,
                    limitations: vec!["Human-selected source preservation.".into()],
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert!(replan_selected(&original, &review, now(11), replan_ids()).is_err());
    }

    #[test]
    fn model_refactor_combines_registered_cleanup_and_preserves_protected_notice() {
        use crate::domain::{
            identity::{OperationId, WireVersion},
            model::*,
            policy::{ProfilePin, Rule, RuleMatch, Scope, ScopeKind},
            records::{IdentityStatus, ModelCallPayload, ModelCallResult},
        };
        let mut f = Real::new(&[
            (
                "a.rs",
                b"// Generated by Sample\n// Copyright Example\nfn old() {}\n",
            ),
            ("b.rs", b"// Generated by Sample\nfn untouched() {}\n"),
        ]);
        let deterministic = f.build();
        let original = std::str::from_utf8(
            f.source
                .blobs()
                .get(&Digest::of_bytes(
                    b"// Generated by Sample\n// Copyright Example\nfn old() {}\n",
                ))
                .unwrap(),
        )
        .unwrap()
        .to_owned();
        let replacement = deterministic
            .plan()
            .record()
            .payload()
            .proposals
            .iter()
            .find(|p| p.path.as_str() == "a.rs")
            .map(|p| {
                String::from_utf8(deterministic.blobs()[&p.after_blob_hash].clone())
                    .unwrap()
                    .replace("fn old()", "fn renamed()")
            })
            .unwrap();
        let pin = ProfilePin {
            profile_id: "cw-qwen-coder-small-v1".into(),
            profile_version: "0.1.0".into(),
            digest: Digest::of_bytes(b"model-profile"),
        };
        f.configure(|c| {
            c.model.profile = Some(pin.clone());
            c.budget_caps.max_model_calls = UInt::new(4);
            c.budget_caps.max_context_tokens = UInt::new(6144);
            c.budget_caps.max_model_response_bytes = UInt::new(262144);
            c.rules.push(Rule {
                rule_id: "explicit-refactor".into(),
                matcher: RuleMatch {
                    scope: Scope {
                        kind: ScopeKind::AllCaptured,
                        paths: vec![],
                    },
                    category: RuleCategory::RefactorRequest,
                    detector_rule_ids: vec![],
                },
                action: Action::Transform,
                reason_code: "PROFILE_EXPLICIT_REFACTOR".parse().unwrap(),
            });
            c.rules.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));
        });
        let mut run = f.base.run.record().payload().clone();
        run.requested_model_profile = Some(pin.profile_id.clone());
        f.base.run = record(1, run);
        let request = ModelRequest {
            schema_version: WireVersion::V0_1_0,
            call_id: OperationId::from_random_bytes([90; 16]),
            artifact_hash: f.source.manifest().digest().unwrap(),
            intents: vec![Intent {
                intent_id: OperationId::from_random_bytes([91; 16]),
                kind: IntentKind::Refactor,
                instruction: "Rename the private helper and remove its registered optional marker."
                    .into(),
                target_paths: vec!["a.rs".parse().unwrap()],
            }],
            files: vec![ContextFile {
                path: "a.rs".parse().unwrap(),
                blob_hash: Digest::of_bytes(original.as_bytes()),
                role: ContextRole::Editable,
                content_utf8: original,
            }],
        };
        let call = record(
            92,
            ModelCallPayload {
                call_id: request.call_id,
                adapter: super::tests::component(),
                model_name: "fixture".into(),
                model_revision: None,
                model_digest: Some(Digest::of_bytes(b"weights")),
                identity_status: IdentityStatus::Observed,
                serving_profile: format!(
                    "{}@{}#{}",
                    pin.profile_id, pin.profile_version, pin.digest
                ),
                context_artifact_hash: request.artifact_hash,
                context_paths: vec![request.files[0].path.clone()],
                request_template_version: "0.1.0".into(),
                started_at: now(0),
                duration_ms: UInt::new(1),
                result: ModelCallResult::ValidProposal,
            },
        );
        let response = ModelProposal {
            schema_version: WireVersion::V0_1_0,
            call_id: request.call_id,
            artifact_hash: request.artifact_hash,
            status: ProposalStatus::Proposal,
            changes: vec![ProposedChange {
                intent_ids: vec![request.intents[0].intent_id],
                path: request.files[0].path.clone(),
                before_blob_hash: request.files[0].blob_hash,
                replacement_utf8: replacement,
            }],
            limitations: vec![],
        };
        let build = |response: &ModelProposal| {
            build_model(
                f.request(),
                ModelPlanning {
                    request: &request,
                    response,
                    call: &call,
                },
                ids(),
                || Ok(()),
            )
        };
        let good = build(&response).unwrap();
        assert!(good.verified().is_some());
        assert_eq!(good.plan().record().payload().proposals.len(), 2);
        let mut bad = response.clone();
        bad.changes[0].replacement_utf8 = bad.changes[0]
            .replacement_utf8
            .replace("Copyright Example", "Copyright Another");
        assert!(build(&bad).is_err());
        let mut bad = response.clone();
        bad.changes[0].replacement_utf8 = format!(
            "// Generated by Sample\n{}",
            bad.changes[0].replacement_utf8
        );
        assert!(build(&bad).is_err());
    }
    fn actions(p: &BuiltCleanupPlan) -> Vec<Action> {
        p.decisions()
            .iter()
            .map(|d| d.record().payload().action())
            .collect()
    }

    #[test]
    fn real_capture_produces_verified_multifile_cleanup_without_source_writes() {
        let a = b"// Generated by Sample\r\n// Copyright Example\r\nfn main() {\r\n  // Generated by Sample\r\n  let text = \"// Generated by Sample\";\r\n}\r\n";
        let b = b"/* Generated by Sample */\n/// Keep documentation\npub fn b() {}\n";
        let mut f = Real::new(&[
            ("a.rs", a),
            ("nested/b.rs", b),
            ("unchanged.rs", b"pub const N: u8 = 1;\n"),
        ]);
        fs::create_dir(f.disk.source.join("empty")).unwrap();
        fs::set_permissions(
            f.disk.source.join("a.rs"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        f.refresh();
        f.configure(|c| {
            c.rules[0].matcher.detector_rule_ids = vec!["known-block".into(), "known-marker".into()]
        });
        let inode = fs::metadata(f.disk.source.join("a.rs")).unwrap().ino();
        let p = f.build();
        let v = p.verified().unwrap();
        assert_eq!(v.changed_files(), 2);
        assert_eq!(v.files()[&"a.rs".parse().unwrap()], b"// Copyright Example\r\nfn main() {\r\n  let text = \"// Generated by Sample\";\r\n}\r\n");
        assert_eq!(
            v.files()[&"nested/b.rs".parse().unwrap()],
            b"/// Keep documentation\npub fn b() {}\n"
        );
        assert!(matches!(
            p.expected().entry(&"a.rs".parse().unwrap()),
            Some(Entry::File {
                executable: true,
                ..
            })
        ));
        assert!(matches!(
            p.expected().entry(&"empty".parse().unwrap()),
            Some(Entry::Directory { .. })
        ));
        assert_eq!(
            p.plan()
                .record()
                .payload()
                .proposals
                .iter()
                .map(|p| p.path.as_str())
                .collect::<Vec<_>>(),
            ["a.rs", "nested/b.rs"]
        );
        assert_eq!(
            p.plan().record().payload().proposals[0].finding_refs.len(),
            2
        );
        assert_eq!(p.decisions().len(), f.findings.len());
        assert_eq!(p.evaluations().len(), f.findings.len());
        assert_eq!(
            f.capture.record().payload().source_kind(),
            SourceKind::Unknown
        );
        assert_eq!(fs::read(f.disk.source.join("a.rs")).unwrap(), a);
        assert_eq!(fs::read(f.disk.source.join("nested/b.rs")).unwrap(), b);
        assert_eq!(
            fs::metadata(f.disk.source.join("a.rs")).unwrap().ino(),
            inode
        );
        assert_eq!(f.disk.capture().manifest(), f.source.manifest());
        for proposal in &p.plan().record().payload().proposals {
            proposal
                .replacement
                .verify(p.blobs().get(&proposal.after_blob_hash).map(Vec::as_slice))
                .unwrap();
        }
        assert_eq!(p.into_verified().unwrap().changed_files(), 2);
    }

    #[test]
    fn no_match_and_explicit_preserve_produce_truthful_no_change_plans() {
        for mode in 0..4 {
            let mut f = if mode == 0 {
                Real::new(&[("a.rs", b"fn main() {}\n")])
            } else {
                Real::one()
            };
            match mode {
                1 => f.configure(|c| c.rules.clear()),
                2 => f.configure(|c| c.rules[0].action = Action::Preserve),
                3 => f.configure(|c| c.protected_paths = vec!["a.rs".parse().unwrap()]),
                _ => {}
            }
            let p = f.build();
            assert!(p.plan().record().payload().proposals.is_empty());
            assert_eq!(p.expected(), f.source.manifest());
            assert_eq!(p.verified().unwrap().changed_files(), 0);
            assert!(actions(&p).iter().all(|a| *a == Action::Preserve));
            assert_eq!(p.decisions().len(), f.findings.len());
        }
    }

    #[test]
    fn unknown_or_failed_external_gates_block_removal_without_a_candidate() {
        let f = Real::one();
        for gate in [Gate::Unknown, Gate::Fail] {
            for kind in 0..3 {
                let mut r = f.request();
                match kind {
                    0 => r.profile_qualified = gate,
                    1 => r.budget_available = gate,
                    _ => r.validation_preserved = gate,
                }
                let p = build_cleanup(r, ids(), || Ok(())).unwrap();
                assert_eq!(p.plan().record().payload().proposals.len(), 1);
                assert!(actions(&p).contains(&Action::Block));
                assert!(p.verified().is_none());
                assert!(p.into_verified().is_err());
            }
        }
    }

    #[test]
    fn aggregate_file_and_byte_budgets_block_the_whole_replacement_set() {
        for mode in 0..3 {
            let mut f = Real::new(&[
                ("a.rs", b"// Generated by Sample\nfn a() {}\n"),
                ("b.rs", b"// Generated by Sample\nfn b() {}\n"),
            ]);
            f.configure(|c| match mode {
                0 => c.budget_caps.max_changed_files = UInt::new(1),
                1 => c.budget_caps.max_replacement_bytes = UInt::new(19),
                _ => c.budget_caps.max_replacement_bytes = UInt::new(9),
            });
            let p = f.build();
            assert_eq!(p.plan().record().payload().proposals.len(), 2);
            assert!(p.verified().is_none());
            assert!(actions(&p).iter().all(|a| *a == Action::Block));
            assert!(p.decisions().iter().all(|d| {
                d.record()
                    .payload()
                    .reason_codes()
                    .iter()
                    .any(|r| r.as_str() == "CW_BUDGET_EXCEEDED")
            }));
        }
    }

    #[test]
    fn block_and_review_rules_override_marker_allows() {
        for mode in 0..3 {
            let mut f = Real::one();
            f.configure(|c| match mode {
                0 => c.rules[0].action = Action::Block,
                1 => c.rules[0].action = Action::HumanReview,
                _ => {
                    let mut rule = c.rules[0].clone();
                    rule.rule_id = "review-marker".into();
                    rule.action = Action::HumanReview;
                    c.rules.push(rule);
                }
            });
            let p = f.build();
            assert!(p.verified().is_none());
            assert!(
                actions(&p)
                    .iter()
                    .any(|a| matches!(a, Action::Block | Action::HumanReview))
            );
        }
    }

    #[test]
    fn secret_ambiguous_telemetry_and_incomplete_findings_cannot_disappear() {
        for suffix in [
            &b"let api_key = \"TEST_VALUE\";\n"[..],
            &b"// Generated by Unregistered\n"[..],
            &b"let endpoint = \"https://example.invalid\";\n"[..],
            &b"let broken = \"unterminated"[..],
            &[0xff][..],
        ] {
            let bytes = [b"// Generated by Sample\n".as_slice(), suffix].concat();
            let f = Real::new(&[("a.rs", &bytes)]);
            let p = f.build();
            assert!(p.verified().is_none());
            assert_eq!(p.decisions().len(), f.findings.len());
            assert!(actions(&p).contains(&Action::HumanReview));
            assert!(
                p.decisions()
                    .iter()
                    .all(|d| !serde_json::to_string(d).unwrap().contains("TEST_VALUE"))
            );
            assert_eq!(fs::read(f.disk.source.join("a.rs")).unwrap(), bytes);
        }
    }

    #[test]
    fn metadata_removal_uses_the_editor_and_unsupported_transform_is_held() {
        for action in [Action::Remove, Action::Transform] {
            let mut f = Real::new(&[("meta.json", br#"{"generator":"Sample","keep":true}"#)]);
            f.configure(|c| {
                c.rules[0].matcher.category = RuleCategory::Finding(FindingCategory::Metadata);
                c.rules[0].matcher.detector_rule_ids = vec!["generator-field".into()];
                c.rules[0].action = action;
            });
            let p = f.build();
            if action == Action::Remove {
                let verified = p.verified().expect("registered metadata edit");
                assert_eq!(
                    verified.files().values().next().unwrap(),
                    br#"{"keep":true}"#
                );
                assert_eq!(p.plan().record().payload().proposals.len(), 1);
            } else {
                assert!(p.verified().is_none());
                assert!(p.plan().record().payload().proposals.is_empty());
                assert_eq!(p.expected(), f.source.manifest());
                assert!(actions(&p).contains(&Action::HumanReview));
            }
        }
    }

    #[test]
    fn incomplete_duplicate_cross_run_or_relabelled_finding_sets_are_rejected() {
        for mode in 0..6 {
            let mut f = Real::one();
            match mode {
                0 => {
                    f.findings.pop();
                }
                1 => f.findings.push(f.findings[0].clone()),
                2 => f.findings.push(
                    StoredRecord::new(
                        RecordEnvelope::new(
                            id(80),
                            run_id(),
                            now(2),
                            None,
                            f.findings[0].record().payload().clone(),
                        )
                        .unwrap(),
                    )
                    .unwrap(),
                ),
                3 => {
                    let mut v = serde_json::to_value(f.findings[0].record().payload()).unwrap();
                    v["summary"] = "Different observation".into();
                    let payload: FindingPayload = serde_json::from_value(v).unwrap();
                    f.findings[0] = StoredRecord::new(
                        RecordEnvelope::new(id(30), run_id(), now(2), None, payload).unwrap(),
                    )
                    .unwrap();
                }
                4 => {
                    f.findings[0] = StoredRecord::new(
                        RecordEnvelope::new(
                            id(30),
                            RunId::from_random_bytes([9; 16]),
                            now(2),
                            None,
                            f.findings[0].record().payload().clone(),
                        )
                        .unwrap(),
                    )
                    .unwrap();
                }
                _ => {
                    let mut v = detector::pack_value();
                    v["pack_version"] = "2".into();
                    f.pack = detector::load(v).unwrap();
                }
            }
            assert!(
                build_cleanup(f.request(), ids(), || Ok(())).is_err(),
                "case {mode}"
            );
        }
    }

    #[test]
    fn artifact_path_binding_is_checked_even_when_files_share_blob_bytes() {
        let bytes = b"// Generated by Sample\nfn main() {}\n";
        let mut f = Real::new(&[("a.rs", bytes), ("b.rs", bytes)]);
        let mut v = serde_json::to_value(f.findings[0].record().payload()).unwrap();
        v["location"]["path"] = "b.rs".into();
        f.findings[0] = StoredRecord::new(
            RecordEnvelope::new(
                id(30),
                run_id(),
                now(2),
                None,
                serde_json::from_value(v).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(build_cleanup(f.request(), ids(), || Ok(())).is_err());
    }

    #[test]
    fn policy_scope_changes_only_the_selected_path_when_blobs_are_identical() {
        use crate::domain::policy::{Scope, ScopeKind};
        let bytes = b"// Generated by Sample\nfn main() {}\n";
        let mut f = Real::new(&[("a.rs", bytes), ("b.rs", bytes)]);
        f.configure(|c| {
            c.rules[0].matcher.scope = Scope {
                kind: ScopeKind::ExactPaths,
                paths: vec!["a.rs".parse().unwrap()],
            }
        });
        let p = f.build();
        let v = p.verified().unwrap();
        assert_eq!(v.changed_files(), 1);
        assert_eq!(v.files()[&"a.rs".parse().unwrap()], b"fn main() {}\n");
        assert_eq!(v.files()[&"b.rs".parse().unwrap()], bytes);
        assert_eq!(
            p.plan().record().payload().proposals[0].path.as_str(),
            "a.rs"
        );
        assert_eq!(
            actions(&p).iter().filter(|a| **a == Action::Remove).count(),
            1
        );
        assert_eq!(
            actions(&p)
                .iter()
                .filter(|a| **a == Action::Preserve)
                .count(),
            1
        );
    }

    #[test]
    fn matching_artifact_hash_does_not_substitute_a_different_capture_inventory() {
        use crate::domain::{
            artifact::{CaptureInventory, InventoryDisposition, InventoryItem},
            error::BuiltinReason,
            records::{SourceKindBasis, SourceStability},
        };
        let f = Real::one();
        let mut items = f.source.inventory().items().to_vec();
        items.push(
            InventoryItem::new(
                "other.rs".parse().unwrap(),
                InventoryDisposition::Excluded,
                Some(BuiltinReason::ScopeDenied.into()),
            )
            .unwrap(),
        );
        let different = CapturePayload::new(
            f.source.manifest().digest().unwrap(),
            SourceKind::Unknown,
            SourceKindBasis::Unknown,
            vec![],
            CaptureInventory::new(items).unwrap(),
            None,
            SourceStability::Stable,
        )
        .unwrap();
        different.verify_manifest(f.source.manifest()).unwrap();
        let capture = StoredRecord::new(
            RecordEnvelope::new(id(6), run_id(), now(1), None, different).unwrap(),
        )
        .unwrap();
        let mut r = f.request();
        r.capture = &capture;
        assert!(build_cleanup(r, ids(), || Ok(())).is_err());
    }

    #[test]
    fn shuffled_findings_reproduce_exact_plan_hashes_and_decisions() {
        let mut f = Real::one();
        let first = f.build();
        f.findings.reverse();
        let second = f.build();
        assert_eq!(first.plan(), second.plan());
        assert_eq!(first.decisions(), second.decisions());
        assert_eq!(first.expected(), second.expected());
        assert_eq!(first.blobs(), second.blobs());
        for d in first.decisions() {
            let roundtrip =
                StoredRecord::<DecisionPayload>::from_json(&serde_json::to_vec(d).unwrap())
                    .unwrap();
            assert_eq!(roundtrip, *d);
        }
        assert_eq!(
            StoredRecord::<PlanPayload>::from_json(&serde_json::to_vec(first.plan()).unwrap())
                .unwrap(),
            *first.plan()
        );
    }

    #[test]
    fn invalid_mode_scope_capture_budget_and_time_stop_plan_construction() {
        let different_capture = Real::new(&[("other.rs", b"fn other() {}\n")]);
        for mode in 0..8 {
            let f = Real::one();
            let mut run = f.base.run.record().payload().clone();
            match mode {
                0 => run.mode = RunMode::Inspect,
                1 => run.requested_scope.include = vec!["other.rs".into()],
                2 => run.limits.max_files = UInt::new(0),
                3 => run.limits.max_input_bytes = UInt::new(1),
                _ => {}
            }
            let run = record(1, run);
            let mut r = f.request();
            r.run = &run;
            match mode {
                4 => r.recorded_at = now(60000),
                5 => r.recorded_at = now(0),
                6 => r.capture = &different_capture.capture,
                7 => {
                    r.analysis_limits = &AnalysisLimits {
                        max_file_bytes: 65536,
                        max_findings: 0,
                    }
                }
                _ => {}
            }
            assert!(build_cleanup(r, ids(), || Ok(())).is_err(), "case {mode}");
        }
    }

    #[test]
    fn cancellation_and_identity_failures_leave_the_original_tree_unchanged() {
        let f = Real::one();
        let calls = Cell::new(0usize);
        build_cleanup(f.request(), ids(), || {
            calls.set(calls.get() + 1);
            Ok(())
        })
        .unwrap();
        for stop in [0, 1, 8, calls.get() - 1] {
            let n = Cell::new(0usize);
            assert!(
                build_cleanup(f.request(), ids(), || {
                    let current = n.get();
                    n.set(current + 1);
                    if current == stop {
                        Err(invalid("cancelled fixture"))
                    } else {
                        Ok(())
                    }
                })
                .is_err()
            );
        }
        for n in [2, 3, 6, 30, 100] {
            assert!(build_cleanup(f.request(), || Ok([n; 16]), || Ok(())).is_err());
        }
        assert!(
            build_cleanup(
                f.request(),
                || Err(invalid("identity source unavailable")),
                || Ok(())
            )
            .is_err()
        );
        assert_eq!(f.disk.capture().manifest(), f.source.manifest());
        assert_eq!(fs::read_dir(&f.disk.state).unwrap().count(), 0);
    }

    #[test]
    fn removing_an_eof_marker_can_produce_an_empty_regular_file() {
        let f = Real::new(&[("a.rs", b"// Generated by Sample")]);
        let p = f.build();
        assert!(p.verified().unwrap().files()[&"a.rs".parse().unwrap()].is_empty());
        assert!(
            matches!(p.expected().entry(&"a.rs".parse().unwrap()), Some(Entry::File { size_bytes, .. }) if size_bytes.get() == 0)
        );
    }

    #[test]
    fn removal_cannot_expose_a_new_shebang_or_change_lexical_identity() {
        let f = Real::new(&[(
            "a.rs",
            b"// Generated by Sample\n#!/bin/example\nfn main() {}\n",
        )]);
        assert!(build_cleanup(f.request(), ids(), || Ok(())).is_err());
        assert_eq!(f.disk.capture().manifest(), f.source.manifest());
    }

    #[test]
    fn rework_keeps_the_previous_plan_reference_and_fixed_policy() {
        let f = Real::one();
        let previous = f.build();
        let mut request = f.request();
        request.previous_plan = Some(previous.plan());
        let mut n = 149u8;
        let next = build_cleanup(
            request,
            || {
                n += 1;
                Ok([n; 16])
            },
            || Ok(()),
        )
        .unwrap();
        assert_eq!(
            next.plan().record().payload().previous_plan_ref,
            Some(previous.plan().reference())
        );
        assert!(next.verified().is_some());
    }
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
                        ContentStatus::OptionalMarker,
                    ),
                    explicit_request: Gate::Unknown,
                    validation_preserved: Gate::Pass,
                },
                EvaluationInput {
                    proposal_id: None,
                    finding_ref: Some(findings[1].reference()),
                    facts: facts(
                        findings[1].record().payload().location().clone(),
                        ContentStatus::Protected,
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
