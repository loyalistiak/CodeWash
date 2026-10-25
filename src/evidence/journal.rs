//! Typed evidence closure and deterministic reconstruction of mutation state.
//!
//! Replay resolves records and blobs, checks operation bindings, and derives the
//! candidate and cumulative usage. Stored projections are compared with this
//! result; neither JSON fields nor a database row supply execution authority.
use super::blobs::{BlobStore, invalid};
use crate::{
    domain::{
        artifact::{ArtifactManifest, Entry},
        event::{Checkpoint, EventBody, EventData, EventType, JournalProjection, StoredEvent},
        identity::{
            Digest, EventId, IdentityError, OperationId, RecordId, RecordRef, RunId, Timestamp,
            UInt, decode_json,
        },
        lifecycle::{Outcome, RunMode, Stage},
        records::*,
    },
    ports::store::{MutationIntent, WriterCheckpoint},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
};

macro_rules! record_objects {
    ($($variant:ident: $wire:literal => $ty:ident),+ $(,)?) => {
        #[derive(Clone,Debug)]
        pub enum RecordObject { $($variant(StoredRecord<$ty>)),+ }
        impl RecordObject {
            pub fn from_json(bytes:&[u8])->Result<Self,IdentityError> {
                let v:serde_json::Value=decode_json(bytes)?;
                match v.get("record").and_then(|r|r.get("record_type")).and_then(|t|t.as_str()) {
                    $(Some($wire)=>Ok(Self::$variant(StoredRecord::<$ty>::from_json(bytes)?)),)+
                    _=>Err(invalid("unsupported persisted record type")),
                }
            }
            pub fn reference(&self)->RecordRef {match self {$(Self::$variant(r)=>r.reference()),+}}
            pub fn run_id(&self)->RunId {match self {$(Self::$variant(r)=>r.record().run_id()),+}}
            pub fn recorded_at(&self)->Timestamp {match self {$(Self::$variant(r)=>r.record().recorded_at()),+}}
            pub fn record_type(&self)->RecordType {match self {$(Self::$variant(r)=>r.record().record_type()),+}}
            pub fn references(&self)->Vec<RecordRef> {match self {$(Self::$variant(r)=>r.record().references().copied().collect()),+}}
            pub fn supersedes(&self)->Option<RecordRef> {match self {$(Self::$variant(r)=>r.record().supersedes()),+}}
            pub fn bytes(&self)->Result<Vec<u8>,IdentityError> {Ok(match self {$(Self::$variant(r)=>serde_json::to_vec(r)?),+})}
            pub fn verify(&self)->Result<(),IdentityError> {match self {$(Self::$variant(r)=>r.verify()),+}}
        }
    }
}
record_objects! {Run:"RUN"=>RunPayload,Capture:"CAPTURE"=>CapturePayload,Finding:"FINDING"=>FindingPayload,Policy:"POLICY"=>PolicyPayload,
Plan:"PLAN"=>PlanPayload,Decision:"DECISION"=>DecisionPayload,Authorization:"AUTHORIZATION"=>AuthorizationPayload,Revocation:"REVOCATION"=>RevocationPayload,
Transformation:"TRANSFORMATION"=>TransformationPayload,Recovery:"RECOVERY"=>RecoveryPayload,
ValidationPlan:"VALIDATION_PLAN"=>ValidationPlanPayload,ValidationReport:"VALIDATION_REPORT"=>ValidationReportPayload,
ModelCall:"MODEL_CALL"=>ModelCallPayload,Review:"REVIEW"=>ReviewPayload,ExportManifest:"EXPORT_MANIFEST"=>ExportManifestPayload,ExportReceipt:"EXPORT_RECEIPT"=>ExportReceiptPayload,Retention:"RETENTION"=>RetentionPayload}
impl RecordObject {
    pub fn new<P: RecordPayload>(record: &StoredRecord<P>) -> Result<Self, IdentityError> {
        Self::from_json(&serde_json::to_vec(record)?)
    }
}

/// Immutable prerequisites supplied by trusted capture/analysis/coordinator code.
/// Insertion checks storage integrity and closure, not adapter qualification.
#[derive(Default)]
pub struct EvidenceBatch {
    pub records: Vec<RecordObject>,
    pub manifests: Vec<ArtifactManifest>,
    pub blobs: BTreeMap<Digest, Vec<u8>>,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayedView {
    pub journal: Checkpoint,
    pub writer: WriterCheckpoint,
    pub outcome: Option<Outcome>,
    pub quarantined: bool,
}
pub struct History {
    pub run_id: RunId,
    pub mode: RunMode,
    pub records: BTreeMap<RecordId, RecordObject>,
    pub manifests: BTreeMap<Digest, ArtifactManifest>,
    pub intents: BTreeMap<OperationId, MutationIntent>,
    pub events: Vec<StoredEvent>,
}
impl History {
    pub fn resolve(&self, r: RecordRef) -> Result<&RecordObject, IdentityError> {
        let found = self
            .records
            .get(&r.record_id)
            .ok_or(invalid("required record is unresolved"))?;
        if found.reference() != r || found.run_id() != self.run_id {
            return Err(IdentityError::RecordBindingMismatch);
        }
        Ok(found)
    }
    pub fn manifest(&self, h: Digest) -> Result<&ArtifactManifest, IdentityError> {
        self.manifests
            .get(&h)
            .ok_or(invalid("required artifact manifest is unresolved"))
    }
    pub fn plan(&self, r: RecordRef) -> Result<&StoredRecord<PlanPayload>, IdentityError> {
        match self.resolve(r)? {
            RecordObject::Plan(v) => Ok(v),
            _ => Err(invalid("reference must resolve to PLAN")),
        }
    }
    /// Return the exact decision batch recorded alongside one PLAN. Looking at
    /// the event batch rather than every matching decision prevents a later
    /// replan from borrowing stale dispositions with the same artifact hash.
    pub fn plan_decisions(
        &self,
        plan: RecordRef,
    ) -> Result<Vec<&StoredRecord<DecisionPayload>>, IdentityError> {
        self.plan(plan)?;
        let batches = self
            .events
            .iter()
            .filter(|event| {
                event.event().event_type() == EventType::RecordsAdded
                    && event.event().record_refs().contains(&plan)
            })
            .collect::<Vec<_>>();
        let [batch] = batches.as_slice() else {
            return Err(invalid("PLAN must have one exact recorded decision batch"));
        };
        let mut plans = 0usize;
        let mut decisions = vec![];
        for reference in batch.event().record_refs() {
            match self.resolve(*reference)? {
                RecordObject::Plan(found) if found.reference() == plan => plans += 1,
                RecordObject::Decision(decision) => decisions.push(decision),
                _ => return Err(invalid("PLAN batch contains unsupported evidence")),
            }
        }
        if plans != 1 {
            return Err(invalid("PLAN batch does not contain its exact plan once"));
        }
        Ok(decisions)
    }
    pub fn authorization(
        &self,
        r: RecordRef,
    ) -> Result<&StoredRecord<AuthorizationPayload>, IdentityError> {
        match self.resolve(r)? {
            RecordObject::Authorization(v) => Ok(v),
            _ => Err(invalid("reference must resolve to AUTHORIZATION")),
        }
    }
    fn policy(&self, r: RecordRef) -> Result<&StoredRecord<PolicyPayload>, IdentityError> {
        match self.resolve(r)? {
            RecordObject::Policy(v) => Ok(v),
            _ => Err(invalid("reference must resolve to POLICY")),
        }
    }
    pub fn verify_graph(&self) -> Result<(), IdentityError> {
        let mut edges = 0usize;
        for (id, r) in &self.records {
            r.verify()?;
            if r.reference().record_id != *id || r.run_id() != self.run_id {
                return Err(IdentityError::RecordBindingMismatch);
            }
            for reference in r.references() {
                self.resolve(reference)?;
                edges = edges.checked_add(1).ok_or(IdentityError::InvalidUInt)?;
            }
            if let Some(old) = r.supersedes()
                && self.resolve(old)?.record_type() != r.record_type()
            {
                return Err(invalid("correction changes its record type"));
            }
        }
        // An iterative walk avoids recursive stack growth on untrusted graphs.
        let mut done = BTreeSet::new();
        for id in self.records.keys() {
            let mut visiting = BTreeSet::new();
            let mut stack = vec![(*id, false)];
            let mut steps = 0usize;
            while let Some((id, exit)) = stack.pop() {
                steps += 1;
                if steps
                    > self
                        .records
                        .len()
                        .saturating_add(edges)
                        .saturating_mul(2)
                        .saturating_add(1)
                {
                    return Err(invalid("record graph traversal exceeded its bound"));
                }
                if exit {
                    visiting.remove(&id);
                    done.insert(id);
                    continue;
                }
                if done.contains(&id) {
                    continue;
                }
                if !visiting.insert(id) {
                    return Err(invalid("record dependency cycle"));
                }
                stack.push((id, true));
                for r in self.records[&id].references() {
                    stack.push((r.record_id, false));
                }
            }
        }
        Ok(())
    }
    pub fn verify_objects(&self, blobs: &BlobStore) -> Result<(), IdentityError> {
        self.verify_graph()?;
        for (hash, m) in &self.manifests {
            if m.digest()? != *hash {
                return Err(IdentityError::DigestMismatch);
            }
            blobs.verify_manifest(m)?;
        }
        for r in self.records.values() {
            match r {
                RecordObject::Run(r) => {
                    self.policy(r.record().payload().policy_ref)?;
                }
                RecordObject::Capture(r) => {
                    let p = r.record().payload();
                    p.verify_manifest(self.manifest(p.artifact_hash())?)?;
                }
                RecordObject::Finding(r) => {
                    let p = r.record().payload();
                    p.verify_locations(self.manifest(p.artifact_hash())?)?;
                }
                RecordObject::Policy(r) => {
                    for reference in &r.record().payload().configuration().inherited_policy_refs {
                        self.policy(*reference)?;
                    }
                }
                RecordObject::Plan(r) => {
                    let p = r.record().payload();
                    self.policy(p.policy_ref)?;
                    if let Some(previous) = p.previous_plan_ref {
                        self.plan(previous)?;
                    }
                    for reference in &p.model_call_refs {
                        match self.resolve(*reference)? {
                            RecordObject::ModelCall(call)
                                if call.record().payload().context_artifact_hash
                                    == p.input_artifact_hash
                                    && call.record().payload().result
                                        == ModelCallResult::ValidProposal => {}
                            _ => {
                                return Err(invalid(
                                    "plan requires a valid proposal call on the exact input artifact",
                                ));
                            }
                        }
                    }
                    let input = self.manifest(p.input_artifact_hash)?;
                    let expected = self.manifest(p.expected_output_artifact_hash)?;
                    let findings = self
                        .records
                        .values()
                        .filter_map(|r| match r {
                            RecordObject::Finding(f)
                                if f.record().payload().artifact_hash()
                                    == p.input_artifact_hash =>
                            {
                                Some(f.clone())
                            }
                            _ => None,
                        })
                        .collect::<Vec<_>>();
                    let mut entries = input.entries().to_vec();
                    for proposal in &p.proposals {
                        let before = blobs.read(proposal.before_blob_hash)?;
                        let after = blobs.read(proposal.after_blob_hash)?;
                        crate::wash::proposal::verify_bytes(proposal, &before, &after, &findings)?;
                        let e = entries
                            .iter_mut()
                            .find(|e| e.path() == &proposal.path)
                            .ok_or(invalid("proposal path absent from source"))?;
                        match e {
                            Entry::File {
                                blob_hash,
                                size_bytes,
                                ..
                            } if *blob_hash == proposal.before_blob_hash => {
                                *blob_hash = proposal.after_blob_hash;
                                *size_bytes = proposal.replacement.size_bytes;
                            }
                            _ => return Err(invalid("proposal changes an unsupported entry")),
                        }
                    }
                    if ArtifactManifest::new(entries)? != *expected {
                        return Err(invalid(
                            "plan output manifest is not the complete expected artifact",
                        ));
                    }
                }
                RecordObject::Decision(r) => {
                    let p = r.record().payload();
                    p.verify_policy(self.policy(p.policy_ref())?, self.run_id)?;
                    self.manifest(p.artifact_hash())?;
                    if let Some(plan) = p.plan_ref() {
                        self.plan(plan)?;
                    }
                    let findings = p
                        .finding_refs()
                        .iter()
                        .map(|reference| match self.resolve(*reference)? {
                            RecordObject::Finding(f) => Ok(f.clone()),
                            _ => Err(invalid("decision reference is not FINDING")),
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                    p.verify_findings(&findings, self.run_id)?;
                }
                RecordObject::Authorization(r) => {
                    let p = r.record().payload();
                    if !matches!(self.resolve(p.run_request_ref)?, RecordObject::Run(_)) {
                        return Err(invalid("authorization request is not RUN"));
                    }
                    self.policy(p.policy_ref)?;
                    if let Some(plan) = p.bindings.plan_ref {
                        self.plan(plan)?;
                    }
                    for reference in &p.decision_refs {
                        if !matches!(self.resolve(*reference)?, RecordObject::Decision(_)) {
                            return Err(invalid("authorization decision has wrong type"));
                        }
                    }
                }
                RecordObject::Revocation(r) => {
                    self.authorization(r.record().payload().authorization_ref)?;
                }
                RecordObject::Transformation(r) => {
                    let p = r.record().payload();
                    self.plan(p.plan_ref)?;
                    self.authorization(p.authorization_ref)?;
                    self.manifest(p.input_artifact_hash)?;
                    self.manifest(p.expected_output_artifact_hash)?;
                }
                RecordObject::ValidationPlan(r) => {
                    let p = r.record().payload();
                    p.verify_policy(self.policy(p.policy_ref)?)?;
                    if let Some(hash) = p.coverage.scope_artifact_hash {
                        p.coverage.verify_manifest(self.manifest(hash)?, true)?;
                    }
                }
                RecordObject::ValidationReport(r) => {
                    let p = r.record().payload();
                    let plan = match self.resolve(p.validation_plan_ref)? {
                        RecordObject::ValidationPlan(plan) => plan,
                        _ => {
                            return Err(invalid(
                                "validation report does not resolve VALIDATION_PLAN",
                            ));
                        }
                    };
                    p.verify_plan(plan, self.run_id)?;
                    if let Some(hash) = p.artifact_hash {
                        plan.record().payload().coverage.verify_manifest(
                            self.manifest(hash)?,
                            p.stage == crate::domain::validation::ValidationStage::Baseline,
                        )?;
                    }
                    for check in &p.checks {
                        if let Some(diagnostic) = &check.diagnostic {
                            let bytes = blobs.read(diagnostic.digest)?;
                            diagnostic.verify(Some(&bytes))?;
                            let normalized: crate::validation::results::Diagnostic =
                                decode_json(&bytes)?;
                            let spec = plan
                                .record()
                                .payload()
                                .checks
                                .iter()
                                .find(|s| s.check_id == check.check_id)
                                .ok_or(invalid("diagnostic check is not in the frozen plan"))?;
                            if normalized.check_id != check.check_id
                                || normalized.artifact_hash != p.artifact_hash
                                || normalized.configuration_digest
                                    != spec.configuration.profile.digest
                            {
                                return Err(invalid(
                                    "diagnostic check/artifact/configuration binding differs",
                                ));
                            }
                            if p.stage == crate::domain::validation::ValidationStage::Candidate {
                                let parent = normalized
                                    .baseline_ref
                                    .ok_or(invalid("candidate diagnostic omits baseline"))?;
                                if !check.evidence_refs.contains(&parent) {
                                    return Err(invalid(
                                        "candidate diagnostic baseline is not a result reference",
                                    ));
                                }
                                match self.resolve(parent)? {
                                    RecordObject::ValidationReport(b)
                                        if b.record().payload().stage
                                            == crate::domain::validation::ValidationStage::Baseline
                                            && b.record().payload().validation_plan_ref
                                                == p.validation_plan_ref => {}
                                    _ => {
                                        return Err(invalid(
                                            "candidate diagnostic does not resolve its baseline plan",
                                        ));
                                    }
                                }
                            } else if normalized.baseline_ref.is_some() {
                                return Err(invalid(
                                    "non-candidate diagnostic has a baseline parent",
                                ));
                            }
                            if let Some(probe) = &normalized.runner_observation {
                                let bytes = blobs.read(probe.digest)?;
                                probe.verify(Some(&bytes))?;
                                let _: crate::profiles::qualify::ProbeObservation =
                                    decode_json(&bytes)?;
                            }
                        }
                    }
                }
                RecordObject::ModelCall(r) => {
                    let p = r.record().payload();
                    if p.started_at > r.record().recorded_at() {
                        return Err(invalid("model call predates its observation"));
                    }
                    let manifest = self.manifest(p.context_artifact_hash)?;
                    if p.context_paths
                        .iter()
                        .any(|path| !matches!(manifest.entry(path), Some(Entry::File { .. })))
                    {
                        return Err(invalid("model context path is not in captured artifact"));
                    }
                }
                RecordObject::Review(r) => {
                    crate::review::binding::verify(self, r)?;
                }
                RecordObject::ExportManifest(r) => {
                    crate::evidence::closure::verify_manifest(self, r)?;
                }
                RecordObject::ExportReceipt(r) => {
                    let p = r.record().payload();
                    match self.resolve(p.manifest_ref)? {
                        RecordObject::ExportManifest(m)
                            if m.record().payload().output_artifact_hash
                                == p.output_artifact_hash => {}
                        _ => return Err(invalid("receipt does not bind its manifest output")),
                    }
                }
                RecordObject::Retention(r) => {
                    for reference in &r.record().payload().affected_record_refs {
                        self.resolve(*reference)?;
                    }
                }
                RecordObject::Recovery(_) => {}
            }
        }
        Ok(())
    }
    pub fn verify_intent(&self, i: &MutationIntent) -> Result<(), IdentityError> {
        if i.run_id != self.run_id {
            return Err(invalid("mutation intent run mismatch"));
        }
        let run = match self.resolve(i.run_ref)? {
            RecordObject::Run(r) => r,
            _ => return Err(invalid("mutation intent lacks RUN")),
        };
        let capture = match self.resolve(i.capture_ref)? {
            RecordObject::Capture(r) => r,
            _ => return Err(invalid("mutation intent lacks CAPTURE")),
        };
        capture.record().payload().require_stable()?;
        let plan = self.plan(i.plan_ref)?.record().payload();
        let grant = self.authorization(i.authorization_ref)?.record().payload();
        let parent = self
            .authorization(i.parent_authorization_ref)?
            .record()
            .payload();
        let count = plan.proposals.len() as u64;
        let bytes = plan.proposals.iter().try_fold(0u64, |n, p| {
            n.checked_add(p.replacement.size_bytes.get())
                .ok_or(IdentityError::InvalidUInt)
        })?;
        if run.record().payload().mode != RunMode::Wash
            || plan.policy_ref != run.record().payload().policy_ref
            || plan.input_artifact_hash != i.input_hash
            || plan.expected_output_artifact_hash != i.expected_hash
            || capture.record().payload().artifact_hash() != i.input_hash
            || count != i.changed_files.get()
            || bytes != i.replacement_bytes.get()
            || grant.grant_kind != GrantKind::Change
            || parent.grant_kind != GrantKind::Run
            || grant.run_request_ref != i.run_ref
            || parent.run_request_ref != i.run_ref
            || grant.policy_ref != plan.policy_ref
            || parent.policy_ref != plan.policy_ref
            || grant.bindings.plan_ref != Some(i.plan_ref)
            || grant.bindings.artifact_hash != Some(i.input_hash)
            || grant.decision_refs != i.decision_refs
        {
            return Err(invalid(
                "mutation intent has stale plan, authority or usage bindings",
            ));
        }
        for r in &i.decision_refs {
            match self.resolve(*r)? {
                RecordObject::Decision(d)
                    if d.record().payload().artifact_hash() == i.input_hash => {}
                _ => return Err(invalid("intent decision mismatch")),
            }
        }
        Ok(())
    }
    pub fn verify_intent_authority(
        &self,
        i: &MutationIntent,
        at: Timestamp,
    ) -> Result<(), IdentityError> {
        let RecordObject::Run(run) = self.resolve(i.run_ref)? else {
            return Err(invalid("mutation RUN missing"));
        };
        let request = run.record().payload();
        let owner = &request.requested_by;
        if at < run.record().recorded_at()
            || at >= request.limits.deadline_at
            || owner.kind != ActorKind::Human
            || owner.identity_basis != ActorBasis::LocalSession
        {
            return Err(invalid("mutation is outside owning RUN authority"));
        }
        let parent = self.authorization(i.parent_authorization_ref)?;
        let change = self.authorization(i.authorization_ref)?;
        for grant in [parent, change] {
            if grant.record().recorded_at() > at
                || grant
                    .record()
                    .payload()
                    .valid_until
                    .is_some_and(|until| at >= until)
            {
                return Err(invalid("historical mutation grant is premature or expired"));
            }
        }
        let p = parent.record().payload();
        let c = change.record().payload();
        if p.actor != *owner
            || !p.permitted_actions.contains(&AuthorityAction::ReadSource)
            || parent.record().recorded_at() > change.record().recorded_at()
        {
            return Err(invalid("mutation parent actor or issuance order differs"));
        }
        let cfg = self
            .policy(c.policy_ref)?
            .record()
            .payload()
            .configuration();
        if c.actor.kind == ActorKind::Human {
            if c.actor != *owner {
                return Err(invalid("mutation human CHANGE owner differs"));
            }
        } else if cfg.automation.mode != crate::domain::policy::AutomationMode::Bounded
            || c.actor.identity_basis != ActorBasis::LocalSession
            || c.actor.session_label != owner.session_label
            || !p.permitted_actions.contains(&AuthorityAction::ApplyChanges)
        {
            return Err(invalid("mutation lacks bounded human delegation"));
        }
        for r in &i.decision_refs {
            let RecordObject::Decision(d) = self.resolve(*r)? else {
                return Err(invalid("mutation disposition unresolved"));
            };
            let d = d.record().payload();
            if matches!(
                d.action(),
                crate::domain::policy::Action::Block | crate::domain::policy::Action::HumanReview
            ) {
                return Err(invalid("mutation has an unresolved governing disposition"));
            }
            if c.actor.kind == ActorKind::Application
                && !d.proposal_ids().is_empty()
                && d.matched_rule_ids()
                    .iter()
                    .any(|id| !cfg.automation.automatic_rule_ids.contains(id))
            {
                return Err(invalid("mutation rule falls outside bounded delegation"));
            }
        }
        Ok(())
    }
    pub fn replay(&self) -> Result<ReplayedView, IdentityError> {
        let mut projection = JournalProjection::new(self.run_id, self.mode);
        let mut active = None;
        let mut pending = None;
        let mut files = 0u64;
        let mut bytes = 0u64;
        let mut seen_intents = BTreeSet::new();
        let mut announced = BTreeSet::new();
        let mut recovered = BTreeSet::new();
        let mut revoked = BTreeSet::new();
        let mut validation_transition = None;
        let mut published_transition = None;
        let mut reconciled_receipt = None;
        let mut export_manifest = None;
        let mut pending_plan_clarification = None;
        for event in &self.events {
            projection.push(event).map_err(|_| {
                invalid("journal sequence, hash, lifecycle or operation pair is invalid")
            })?;
            let e = event.event();
            if let Some(review_ref) = pending_plan_clarification.take() {
                if e.event_type() != EventType::RecordsAdded {
                    return Err(invalid(
                        "plan clarification must be followed by its derivative plan batch",
                    ));
                }
                let mut plan = None;
                let mut decisions = vec![];
                for reference in e.record_refs() {
                    match self.resolve(*reference)? {
                        RecordObject::Plan(found) => {
                            if plan.replace(found).is_some() {
                                return Err(invalid(
                                    "clarified plan batch contains unsupported or repeated evidence",
                                ));
                            }
                        }
                        RecordObject::Decision(decision) => decisions.push(decision.clone()),
                        _ => {
                            return Err(invalid(
                                "clarified plan batch contains unsupported or repeated evidence",
                            ));
                        }
                    }
                }
                let plan = plan.ok_or(invalid("clarified plan batch omits PLAN"))?;
                let RecordObject::Review(review) = self.resolve(review_ref)? else {
                    return Err(invalid(
                        "clarification transition does not reference REVIEW",
                    ));
                };
                crate::review::binding::clarified_replan(self, review, plan, &decisions)?;
            }
            if let Some(reference) = reconciled_receipt.take()
                && (e.event_type() != EventType::ExportPublished || e.record_refs() != [reference])
            {
                return Err(invalid(
                    "reconciled publication must atomically complete its exact receipt",
                ));
            }
            if let Some(reference) = published_transition.take() {
                if e.event_type() != EventType::StateChanged
                    || e.transition().is_none_or(|t| {
                        t.to() != Stage::Terminal || t.outcome() != Some(Outcome::Exported)
                    })
                    || e.record_refs() != [reference]
                {
                    return Err(invalid("publication must atomically finish EXPORTED"));
                }
            } else if e
                .transition()
                .is_some_and(|t| t.outcome() == Some(Outcome::Exported))
            {
                return Err(invalid("EXPORTED lacks confirmed publication"));
            }
            if let Some(reference) = validation_transition.take() {
                if e.event_type() != EventType::StateChanged
                    || e.transition().is_none_or(|t| t.to() != Stage::Validating)
                    || e.record_refs() != [reference]
                {
                    return Err(invalid(
                        "completion and VALIDATING transition must be contiguous",
                    ));
                }
            } else if e.transition().is_some_and(|t| t.to() == Stage::Validating) {
                return Err(invalid(
                    "VALIDATING transition lacks committed mutation completion",
                ));
            }
            if !recovered.is_empty()
                && projection
                    .lifecycle()
                    .is_some_and(|l| l.stage() != Stage::Terminal)
            {
                return Err(invalid(
                    "recovered interrupted mutation cannot resume processing",
                ));
            }
            for reference in e.record_refs() {
                self.resolve(*reference)?;
            }
            match e.event_type() {
                EventType::RecordsAdded => {
                    for r in e.record_refs() {
                        announced.insert(r.record_id);
                        if let RecordObject::Revocation(revocation) = self.resolve(*r)? {
                            revoked
                                .insert(revocation.record().payload().authorization_ref.record_id);
                        }
                        if let RecordObject::Capture(c) = self.resolve(*r)? {
                            let hash = c.record().payload().artifact_hash();
                            if active.is_some_and(|h| h != hash) {
                                return Err(invalid(
                                    "multiple source captures change the active artifact",
                                ));
                            }
                            active = Some(hash);
                        }
                    }
                }
                EventType::MutationIntent => {
                    let op = e
                        .operation_id()
                        .ok_or(invalid("intent operation missing"))?;
                    let i = self
                        .intents
                        .get(&op)
                        .ok_or(invalid("intent body is missing"))?;
                    self.verify_intent(i)?;
                    self.verify_intent_authority(i, e.recorded_at())?;
                    if revoked.contains(&i.authorization_ref.record_id)
                        || revoked.contains(&i.parent_authorization_ref.record_id)
                    {
                        return Err(invalid("mutation intent uses revoked authority"));
                    }
                    let caps = &self
                        .policy(self.plan(i.plan_ref)?.record().payload().policy_ref)?
                        .record()
                        .payload()
                        .configuration()
                        .budget_caps;
                    if files
                        .checked_add(i.changed_files.get())
                        .is_none_or(|n| n > caps.max_changed_files.get())
                        || bytes
                            .checked_add(i.replacement_bytes.get())
                            .is_none_or(|n| n > caps.max_replacement_bytes.get())
                    {
                        return Err(invalid("mutation intent exceeds cumulative budget"));
                    }
                    if pending.is_some() || active != Some(i.input_hash) {
                        return Err(invalid("intent does not match the active candidate"));
                    }
                    let required = intent_refs(i);
                    if e.record_refs() != required
                        || required.iter().any(|r| !announced.contains(&r.record_id))
                    {
                        return Err(invalid("intent prerequisites were not announced exactly"));
                    }
                    pending = Some(op);
                    seen_intents.insert(op);
                }
                EventType::MutationCompleted => {
                    let op = e
                        .operation_id()
                        .ok_or(invalid("completion operation missing"))?;
                    let i = self
                        .intents
                        .get(&op)
                        .ok_or(invalid("completion intent missing"))?;
                    let [reference] = e.record_refs() else {
                        return Err(invalid("completion requires one transformation"));
                    };
                    let applied = match self.resolve(*reference)? {
                        RecordObject::Transformation(r) => r,
                        _ => return Err(invalid("completion has wrong record type")),
                    };
                    let p = applied.record().payload();
                    if revoked.contains(&i.authorization_ref.record_id)
                        || revoked.contains(&i.parent_authorization_ref.record_id)
                    {
                        return Err(invalid("mutation completion uses revoked authority"));
                    }
                    self.verify_intent_authority(i, e.recorded_at())?;
                    let plan = self.plan(i.plan_ref)?.record().payload();
                    let mut ids = plan
                        .proposals
                        .iter()
                        .map(|p| p.proposal_id)
                        .collect::<Vec<_>>();
                    ids.sort();
                    if pending != Some(op)
                        || p.operation_id != op
                        || p.plan_ref != i.plan_ref
                        || p.authorization_ref != i.authorization_ref
                        || p.outcome != TransformationOutcome::Applied
                        || p.input_artifact_hash != i.input_hash
                        || p.expected_output_artifact_hash != i.expected_hash
                        || p.actual_output_artifact_hash != Some(i.expected_hash)
                        || p.proposal_ids != ids
                    {
                        return Err(invalid("completion does not match the exact intent"));
                    }
                    files = files
                        .checked_add(i.changed_files.get())
                        .ok_or(IdentityError::InvalidUInt)?;
                    bytes = bytes
                        .checked_add(i.replacement_bytes.get())
                        .ok_or(IdentityError::InvalidUInt)?;
                    let caps = &self
                        .policy(plan.policy_ref)?
                        .record()
                        .payload()
                        .configuration()
                        .budget_caps;
                    if files > caps.max_changed_files.get()
                        || bytes > caps.max_replacement_bytes.get()
                    {
                        return Err(invalid("cumulative mutation budget exceeded"));
                    }
                    pending = None;
                    active = Some(i.expected_hash);
                    validation_transition = Some(*reference);
                }
                EventType::MutationAborted => {
                    if pending != e.operation_id() {
                        return Err(invalid("abort does not match pending operation"));
                    }
                    pending = None;
                }
                EventType::ExportPrepared => {
                    let op = e
                        .operation_id()
                        .ok_or(invalid("export operation is missing"))?;
                    let [reference] = e.record_refs() else {
                        return Err(invalid("export preparation requires one manifest"));
                    };
                    let RecordObject::ExportManifest(m) = self.resolve(*reference)? else {
                        return Err(invalid("export preparation has wrong record type"));
                    };
                    crate::evidence::closure::verify_manifest(self, m)?;
                    if pending.is_some()
                        || active != Some(m.record().payload().output_artifact_hash)
                        || !announced.contains(&reference.record_id)
                    {
                        return Err(invalid(
                            "export preparation does not bind current announced candidate",
                        ));
                    }
                    pending = Some(op);
                    export_manifest = Some(*reference);
                }
                EventType::ExportPublished => {
                    let op = e
                        .operation_id()
                        .ok_or(invalid("publication operation missing"))?;
                    let [reference] = e.record_refs() else {
                        return Err(invalid("publication requires one receipt"));
                    };
                    let RecordObject::ExportReceipt(r) = self.resolve(*reference)? else {
                        return Err(invalid("publication reference is not receipt"));
                    };
                    let p = r.record().payload();
                    if pending != Some(op)
                        || p.operation_id != op
                        || export_manifest != Some(p.manifest_ref)
                        || active != Some(p.output_artifact_hash)
                    {
                        return Err(invalid("receipt does not match prepared publication"));
                    }
                    let RecordObject::ExportManifest(m) = self.resolve(p.manifest_ref)? else {
                        return Err(invalid("publication manifest missing"));
                    };
                    crate::review::binding::export_authority(
                        self,
                        m.record().payload().review_ref,
                        m.record().payload().export_authorization_ref,
                        &p.publisher,
                        &p.destination_token,
                        p.verified_at,
                    )?;
                    pending = None;
                    published_transition = Some(*reference);
                }
                EventType::RecoveryRecorded => {
                    let [r] = e.record_refs() else {
                        return Err(invalid("recovery requires one observation"));
                    };
                    let r = match self.resolve(*r)? {
                        RecordObject::Recovery(r) => r.record().payload(),
                        _ => return Err(invalid("recovery event has wrong record type")),
                    };
                    let op = r.interrupted_operation_id;
                    let intent = self
                        .events
                        .iter()
                        .find(|v| {
                            matches!(
                                v.event().event_type(),
                                EventType::MutationIntent | EventType::ExportPrepared
                            ) && v.event().operation_id() == Some(op)
                        })
                        .ok_or(invalid("recovery lacks mutation intent"))?;
                    if pending != Some(op)
                        || e.operation_id() != Some(op)
                        || intent.event_hash() != r.intent_event_hash
                    {
                        return Err(invalid("recovery binding differs from pending intent"));
                    }
                    match (r.disposition, r.action) {
                        (RecoveryDisposition::Unknown, RecoveryAction::RestartRequired)
                            if recovered.insert(op) => {}
                        (
                            RecoveryDisposition::PublishedConfirmed,
                            RecoveryAction::ReconciledExport,
                        ) => {
                            if intent.event().event_type() != EventType::ExportPrepared {
                                return Err(invalid("only published export can be reconciled"));
                            }
                            let receipt = r
                                .receipt_ref
                                .ok_or(invalid("reconciliation receipt missing"))?;
                            let RecordObject::ExportReceipt(stored) = self.resolve(receipt)? else {
                                return Err(invalid("reconciliation requires EXPORT_RECEIPT"));
                            };
                            if stored.record().payload().operation_id != op
                                || r.observed_artifact_hash
                                    != Some(stored.record().payload().output_artifact_hash)
                            {
                                return Err(invalid(
                                    "reconciled receipt operation/artifact differs",
                                ));
                            }
                            reconciled_receipt = Some(receipt);
                        }
                        _ => return Err(invalid("unsupported recovery disposition")),
                    }
                }
                EventType::RetentionApplied => {
                    let [reference] = e.record_refs() else {
                        return Err(invalid("retention event requires one completion"));
                    };
                    let RecordObject::Retention(r) = self.resolve(*reference)? else {
                        return Err(invalid("retention event requires RETENTION"));
                    };
                    let p = r.record().payload();
                    if p.status != RetentionStatus::Completed
                        || e.operation_id() != Some(p.operation_id)
                        || r.record().recorded_at() != e.recorded_at()
                    {
                        return Err(invalid("retention event is not completed deletion"));
                    }
                    let planned = crate::evidence::retention::planned(self, p)?;
                    if !announced.contains(&planned.record_id) {
                        return Err(invalid(
                            "retention intent was not durable before completion",
                        ));
                    }
                    crate::evidence::retention::check(self, p)?;
                    if self
                        .events
                        .iter()
                        .filter(|v| {
                            v.event().event_type() == EventType::RetentionApplied
                                && v.event().operation_id() == Some(p.operation_id)
                        })
                        .count()
                        != 1
                    {
                        return Err(invalid("retention completion repeated"));
                    }
                    announced.insert(reference.record_id);
                }
                EventType::StateChanged => {
                    if e.transition().is_some_and(|transition| {
                        transition.from() == Some(Stage::AwaitingAuthorization)
                            && transition.to() == Stage::Planning
                    }) {
                        let [review_ref] = e.record_refs() else {
                            return Err(invalid(
                                "plan clarification transition must reference one REVIEW",
                            ));
                        };
                        let RecordObject::Review(review) = self.resolve(*review_ref)? else {
                            return Err(invalid(
                                "plan clarification transition does not reference REVIEW",
                            ));
                        };
                        if !announced.contains(&review_ref.record_id) {
                            return Err(invalid(
                                "plan clarification REVIEW was not announced before its transition",
                            ));
                        }
                        if !crate::review::binding::is_plan_clarification(review.record().payload())
                        {
                            return Err(invalid(
                                "AWAITING_AUTHORIZATION replan requires plan clarification evidence",
                            ));
                        }
                        if pending_plan_clarification.replace(*review_ref).is_some() {
                            return Err(invalid("plan clarification transition is repeated"));
                        }
                    }
                }
            }
        }
        if reconciled_receipt.is_some() {
            return Err(invalid(
                "reconciliation lacks atomic publication completion",
            ));
        }
        if published_transition.is_some() {
            return Err(invalid("publication lacks terminal completion"));
        }
        if validation_transition.is_some() {
            return Err(invalid(
                "mutation completion lacks atomic VALIDATING transition",
            ));
        }
        if pending_plan_clarification.is_some() {
            return Err(invalid(
                "plan clarification lacks its derivative plan batch",
            ));
        }
        if seen_intents.len() != self.intents.len() {
            return Err(invalid("unjournaled mutation intent"));
        }
        let state = projection
            .lifecycle()
            .ok_or(invalid("journal has no lifecycle"))?;
        let journal = projection.checkpoint().ok_or(invalid("journal is empty"))?;
        let run_id = self.run_id;
        match self.records.get(&run_id.record_id()) {
            Some(RecordObject::Run(r)) if r.record().payload().mode == self.mode => {}
            _ => return Err(invalid("journal RUN or mode missing")),
        }
        if active.is_none()
            && (!matches!(
                state.stage(),
                Stage::Preparing | Stage::Capturing | Stage::Terminal
            ) || matches!(
                state.outcome(),
                Some(Outcome::Inspected | Outcome::Exported)
            ) || !self.intents.is_empty())
        {
            return Err(invalid("processing requires a committed source capture"));
        }
        Ok(ReplayedView {
            journal,
            writer: WriterCheckpoint {
                run_id,
                stage: state.stage(),
                active_artifact: active,
                unfinished_operation: pending,
                applied_files: UInt::new(files),
                applied_replacement_bytes: UInt::new(bytes),
            },
            outcome: state.outcome(),
            quarantined: state.outcome() == Some(Outcome::Incomplete),
        })
    }
}
pub fn intent_refs(i: &MutationIntent) -> Vec<RecordRef> {
    let mut refs = vec![
        i.run_ref,
        i.capture_ref,
        i.plan_ref,
        i.authorization_ref,
        i.parent_authorization_ref,
    ];
    refs.extend_from_slice(&i.decision_refs);
    refs.sort_by_key(|r| r.record_id);
    refs.dedup();
    refs
}
pub fn random_bytes() -> Result<[u8; 16], IdentityError> {
    let mut bytes = [0; 16];
    super::blobs::io(std::fs::File::open("/dev/urandom"))?
        .read_exact(&mut bytes)
        .map_err(|_| invalid("host entropy is unavailable"))?;
    Ok(bytes)
}
pub fn now() -> Result<Timestamp, IdentityError> {
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| invalid("host clock precedes epoch"))?
        .as_millis();
    Timestamp::from_unix_millis(i64::try_from(millis).map_err(|_| IdentityError::InvalidTimestamp)?)
}
pub fn append(
    history: &mut History,
    data: EventData,
    at: Timestamp,
) -> Result<StoredEvent, IdentityError> {
    let previous = history.events.last().map(StoredEvent::checkpoint);
    let event = StoredEvent::new(
        EventBody::new(
            history.run_id,
            EventId::from_random_bytes(random_bytes()?),
            at,
            previous,
            data,
        )
        .map_err(|_| invalid("invalid proposed journal event"))?,
    )?;
    history.events.push(event.clone());
    Ok(event)
}
