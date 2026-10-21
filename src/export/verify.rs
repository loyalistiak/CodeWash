//! Bounded offline verification of exact bundle members and recorded authority.
//!
//! Checks application evidence consistency at the included checkpoint. It cannot
//! establish later revocations, external authorship or reproduce omitted history.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "Foreground verify command is pending.")
)]
use crate::{
    domain::{
        artifact::{ArtifactManifest, Entry},
        event::{EventType, StoredEvent},
        identity::{Digest, IdentityError, RecordRef, RelativePath, UInt, decode_json},
        policy::ProfilePin,
        profiles::{Definition, DocumentPin, ProfileDocument, Settings},
        records::*,
        validation::{ValidationStage, invalid},
    },
    evidence::{
        closure,
        journal::{History, RecordObject},
    },
    ports::store::MutationIntent,
    profiles::registry::Registry,
    workspace::filesystem::native::{Kind, SourceRoot},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
#[derive(Clone, Debug, serde::Serialize)]
pub struct Verification {
    pub output_artifact_hash: Digest,
    pub manifest_ref: RecordRef,
    pub receipt_ref: Option<RecordRef>,
    #[serde(skip)]
    pub(crate) receipt_record: Option<StoredRecord<ExportReceiptPayload>>,
    pub checkpoint: crate::domain::event::Checkpoint,
    pub record_consistency: bool,
    pub source_verified: bool,
    pub receipt_verified: bool,
    pub full_history_replayable: bool,
    pub limitations: Vec<String>,
}
fn get<'a>(
    files: &'a BTreeMap<RelativePath, Vec<u8>>,
    path: &str,
) -> Result<&'a [u8], IdentityError> {
    files
        .get(&path.parse()?)
        .map(Vec::as_slice)
        .ok_or(invalid("required bundle member missing"))
}
fn install(
    pin: &ProfilePin,
    blobs: &BTreeMap<Digest, Vec<u8>>,
    registry: &mut Registry,
    active: &mut BTreeSet<Digest>,
) -> Result<(), IdentityError> {
    if active.len() >= 64 || !active.insert(pin.digest) {
        return Err(invalid("portable profile cycle or depth exceeded"));
    }
    let bytes = blobs.get(&pin.digest).ok_or(IdentityError::MissingBlob)?;
    registry.insert(pin, bytes)?;
    let doc: ProfileDocument = decode_json(bytes)?;
    let docs: Vec<DocumentPin> = match doc.definition {
        Definition::Runner(d) => vec![d.seccomp, d.environment, d.dependency_snapshot],
        Definition::Model(d) => vec![
            d.seccomp,
            d.environment,
            d.weight_manifest,
            d.template,
            d.tokenizer,
            d.request_template,
            d.response_schema,
        ],
        Definition::Check(d) => {
            if let Some(r) = d.runner_profile {
                install(&r, blobs, registry, active)?;
            }
            match d.settings {
                Settings::Rust { rustfmt_config, .. } => vec![rustfmt_config],
                Settings::Dependency {
                    config,
                    advisory_snapshot,
                    ..
                } => vec![config, advisory_snapshot],
                Settings::Core { ruleset, .. } => vec![ruleset],
            }
        }
    };
    for d in docs {
        registry.document(&d, blobs.get(&d.digest).ok_or(IdentityError::MissingBlob)?)?;
    }
    active.remove(&pin.digest);
    Ok(())
}
fn reconstruct_intents(h: &mut History) -> Result<(), IdentityError> {
    for event in &h.events {
        if event.event().event_type() != EventType::MutationIntent {
            continue;
        }
        let op = event
            .event()
            .operation_id()
            .ok_or(invalid("portable mutation omits operation"))?;
        let mut run = None;
        let mut capture = None;
        let mut plan = None;
        let mut change = None;
        let mut parent = None;
        let mut decisions = vec![];
        for r in event.event().record_refs() {
            match h.resolve(*r)? {
                RecordObject::Run(_) => {
                    if run.replace(*r).is_some() {
                        return Err(invalid("ambiguous mutation RUN"));
                    }
                }
                RecordObject::Capture(_) => {
                    if capture.replace(*r).is_some() {
                        return Err(invalid("ambiguous mutation CAPTURE"));
                    }
                }
                RecordObject::Plan(_) => {
                    if plan.replace(*r).is_some() {
                        return Err(invalid("ambiguous mutation PLAN"));
                    }
                }
                RecordObject::Authorization(g) => match g.record().payload().grant_kind {
                    GrantKind::Change => {
                        if change.replace(*r).is_some() {
                            return Err(invalid("ambiguous CHANGE"));
                        }
                    }
                    GrantKind::Run => {
                        if parent.replace(*r).is_some() {
                            return Err(invalid("ambiguous RUN grant"));
                        }
                    }
                    _ => return Err(invalid("EXPORT grant used as mutation authority")),
                },
                RecordObject::Decision(_) => decisions.push(*r),
                _ => return Err(invalid("unsupported mutation prerequisite")),
            }
        }
        decisions.sort_by_key(|r| r.record_id);
        let plan_ref = plan.ok_or(invalid("mutation omits plan"))?;
        let p = h.plan(plan_ref)?.record().payload();
        let intent = MutationIntent {
            operation_id: op,
            run_id: h.run_id,
            run_ref: run.ok_or(invalid("mutation omits run"))?,
            capture_ref: capture.ok_or(invalid("mutation omits capture"))?,
            plan_ref,
            authorization_ref: change.ok_or(invalid("mutation omits CHANGE"))?,
            parent_authorization_ref: parent.ok_or(invalid("mutation omits parent grant"))?,
            decision_refs: decisions,
            input_hash: p.input_artifact_hash,
            expected_hash: p.expected_output_artifact_hash,
            changed_files: UInt::new(p.proposals.len() as u64),
            replacement_bytes: UInt::new(p.proposals.iter().try_fold(0u64, |n, p| {
                n.checked_add(p.replacement.size_bytes.get())
                    .ok_or(IdentityError::InvalidUInt)
            })?),
        };
        if h.intents.insert(op, intent).is_some() {
            return Err(invalid("duplicate portable mutation operation"));
        }
    }
    Ok(())
}
fn semantic_objects(h: &History) -> Result<(), IdentityError> {
    h.verify_graph()?;
    for record in h.records.values() {
        match record {
            RecordObject::Capture(r) => r
                .record()
                .payload()
                .verify_manifest(h.manifest(r.record().payload().artifact_hash())?)?,
            RecordObject::Finding(r) => r
                .record()
                .payload()
                .verify_locations(h.manifest(r.record().payload().artifact_hash())?)?,
            RecordObject::Plan(r) => {
                let p = r.record().payload();
                let input = h.manifest(p.input_artifact_hash)?;
                let mut entries = input.entries().to_vec();
                for proposal in &p.proposals {
                    let e = entries
                        .iter_mut()
                        .find(|e| e.path() == &proposal.path)
                        .ok_or(invalid("portable proposal path absent"))?;
                    match e {
                        Entry::File {
                            blob_hash,
                            size_bytes,
                            ..
                        } if *blob_hash == proposal.before_blob_hash => {
                            *blob_hash = proposal.after_blob_hash;
                            *size_bytes = proposal.replacement.size_bytes;
                        }
                        _ => return Err(invalid("portable proposal source hash differs")),
                    }
                    for r in &proposal.finding_refs {
                        let RecordObject::Finding(f) = h.resolve(*r)? else {
                            return Err(invalid("proposal evidence is not FINDING"));
                        };
                        if f.record().payload().artifact_hash() != p.input_artifact_hash
                            || f.record().payload().location().path() != Some(&proposal.path)
                        {
                            return Err(invalid("proposal finding binding differs"));
                        }
                    }
                }
                if ArtifactManifest::new(entries)?
                    != *h.manifest(p.expected_output_artifact_hash)?
                {
                    return Err(invalid("portable plan output manifest differs"));
                }
            }
            RecordObject::ValidationReport(r) => {
                let RecordObject::ValidationPlan(p) =
                    h.resolve(r.record().payload().validation_plan_ref)?
                else {
                    return Err(invalid("portable report plan unresolved"));
                };
                r.record().payload().verify_plan(p, h.run_id)?;
            }
            RecordObject::Review(r) => crate::review::binding::verify(h, r)?,
            _ => {}
        }
    }
    Ok(())
}
pub fn inspect(path: &Path, receipt_required: bool) -> Result<Verification, IdentityError> {
    let root = SourceRoot::open(path)?;
    let mut guard = || Ok(());
    let nodes = root.scan(100000, 128, |_| false, &mut guard)?;
    let mut files = BTreeMap::new();
    let mut source = vec![];
    let mut total = 0u64;
    for (path, node) in &nodes {
        if node.kind == Kind::Directory {
            if let Some(p) = path.as_str().strip_prefix("source/") {
                source.push(Entry::Directory { path: p.parse()? });
            }
            continue;
        }
        if node.kind != Kind::File || !node.singly_linked() {
            return Err(invalid("bundle contains links or special files"));
        }
        total = total
            .checked_add(node.size())
            .ok_or(IdentityError::InvalidUInt)?;
        if total > 268435456 {
            return Err(invalid("bundle verification byte budget exceeded"));
        }
        let bytes = root.read(node, 268435456 - total + node.size(), &mut guard)?;
        if let Some(p) = path.as_str().strip_prefix("source/") {
            source.push(Entry::File {
                path: p.parse()?,
                blob_hash: Digest::of_bytes(&bytes),
                size_bytes: UInt::new(bytes.len() as u64),
                executable: node.executable(),
            });
        }
        files.insert(path.clone(), bytes);
    }
    let manifest = StoredRecord::<ExportManifestPayload>::from_json(get(
        &files,
        "evidence/export-manifest.json",
    )?)?;
    let p = manifest.record().payload();
    let mut h = History {
        run_id: manifest.record().run_id(),
        mode: crate::domain::lifecycle::RunMode::Wash,
        records: BTreeMap::new(),
        manifests: BTreeMap::new(),
        intents: BTreeMap::new(),
        events: vec![],
    };
    let mut expected = BTreeSet::<RelativePath>::new();
    expected.insert("evidence/export-manifest.json".parse()?);
    for reference in &p.records {
        let location = format!("evidence/records/{}.json", reference.record_id);
        let r = RecordObject::from_json(get(&files, &location)?)?;
        if r.reference() != *reference || h.records.insert(reference.record_id, r).is_some() {
            return Err(invalid("bundle record identity differs"));
        }
        expected.insert(location.parse()?);
    }
    for hash in &p.artifacts {
        let location = format!("evidence/artifacts/{}.json", super::bundle::hex(*hash));
        let artifact = ArtifactManifest::from_json(get(&files, &location)?)?;
        if artifact.digest()? != *hash {
            return Err(IdentityError::DigestMismatch);
        }
        h.manifests.insert(*hash, artifact);
        expected.insert(location.parse()?);
    }
    let mut blobs = BTreeMap::new();
    for a in &p.attachments {
        if a.availability == AttachmentAvailability::Included {
            let location = format!(
                "evidence/blobs/sha256/{}",
                super::bundle::hex(a.blob.digest)
            );
            let bytes = get(&files, &location)?;
            a.blob.verify(Some(bytes))?;
            blobs.insert(a.blob.digest, bytes.to_vec());
            expected.insert(location.parse()?);
        }
    }
    let journal = get(&files, "evidence/journal.jsonl")?;
    expected.insert("evidence/journal.jsonl".parse()?);
    if !journal.ends_with(b"\n") {
        return Err(invalid("portable journal has no complete final event"));
    }
    for line in journal[..journal.len() - 1].split(|b| *b == b'\n') {
        if h.events.len() >= 100000 {
            return Err(invalid("portable journal event cap exceeded"));
        }
        h.events.push(StoredEvent::from_json(line)?);
    }
    if h.events
        .last()
        .is_none_or(|e| e.checkpoint() != p.evidence_checkpoint)
    {
        return Err(invalid("portable journal checkpoint differs"));
    }
    reconstruct_intents(&mut h)?;
    semantic_objects(&h)?;
    let view = h.replay()?;
    if view.writer.stage != crate::domain::lifecycle::Stage::Exporting
        || view.writer.active_artifact != Some(p.output_artifact_hash)
        || view.writer.unfinished_operation.is_some()
    {
        return Err(invalid("portable checkpoint is not approved for export"));
    }
    closure::verify_manifest(&h, &manifest)?;
    let observed = ArtifactManifest::new(source)?;
    if observed != *h.manifest(p.output_artifact_hash)? {
        return Err(invalid(
            "exported source bytes, paths or executable bits differ",
        ));
    }
    for e in observed.entries() {
        if matches!(e, Entry::File { .. }) {
            expected.insert(format!("source/{}", e.path().as_str()).parse()?);
        }
    }
    let mut registry = Registry::default();
    for r in h.records.values() {
        match r {
            RecordObject::Policy(r) => {
                let cfg = r.record().payload().configuration();
                install(
                    &cfg.execution.profile,
                    &blobs,
                    &mut registry,
                    &mut BTreeSet::new(),
                )?;
                if let Some(m) = &cfg.model.profile {
                    install(m, &blobs, &mut registry, &mut BTreeSet::new())?;
                }
            }
            RecordObject::ValidationPlan(r) => {
                for c in &r.record().payload().checks {
                    install(
                        &c.configuration.profile,
                        &blobs,
                        &mut registry,
                        &mut BTreeSet::new(),
                    )?;
                }
            }
            _ => {}
        }
    }
    let RecordObject::Review(review) = h.resolve(p.review_ref)? else {
        return Err(invalid("portable review unresolved"));
    };
    let [pre, base, candidate] =
        crate::review::binding::reports(&h, &review.record().payload().validation_refs)?;
    let RecordObject::ValidationPlan(plan) =
        h.resolve(candidate.record().payload().validation_plan_ref)?
    else {
        return Err(invalid("comparison plan unresolved"));
    };
    let RecordObject::Policy(policy) = h.resolve(review.record().payload().policy_ref)? else {
        return Err(invalid("comparison policy unresolved"));
    };
    let comparison =
        crate::validation::results::compare(plan, base, candidate, &blobs, &registry, policy)?;
    let runner_pin = &policy.record().payload().configuration().execution.profile;
    let Definition::Runner(runner_definition) = &registry.resolve(runner_pin)?.definition else {
        return Err(invalid("portable execution profile is not RUNNER"));
    };
    let effective_limits = runner_definition
        .limits
        .intersection(&policy.record().payload().configuration().execution.limits)?;
    let RecordObject::ValidationPlan(preflight_plan) =
        h.resolve(pre.record().payload().validation_plan_ref)?
    else {
        return Err(invalid("portable preflight plan missing"));
    };
    let mut measured = false;
    for c in &pre.record().payload().checks {
        if let Some(d) = &c.diagnostic {
            let bytes = blobs.get(&d.digest).ok_or(IdentityError::MissingBlob)?;
            d.verify(Some(bytes))?;
            let d: crate::validation::results::Diagnostic = decode_json(bytes)?;
            let spec = preflight_plan
                .record()
                .payload()
                .checks
                .iter()
                .find(|s| s.check_id == c.check_id)
                .ok_or(invalid("preflight check is not in its plan"))?;
            if d.check_id != c.check_id
                || d.artifact_hash.is_some()
                || d.baseline_ref.is_some()
                || d.configuration_digest != spec.configuration.profile.digest
            {
                return Err(invalid("portable preflight diagnostic binding differs"));
            }
            if let Some(probe) = d.runner_observation {
                let bytes = blobs.get(&probe.digest).ok_or(IdentityError::MissingBlob)?;
                probe.verify(Some(bytes))?;
                let proof = crate::profiles::qualify::verify_check(
                    &registry,
                    runner_pin,
                    runner_definition,
                    &effective_limits,
                    registry.check(spec)?,
                    bytes,
                )?;
                if proof.host_fingerprint != comparison.runner_host() {
                    return Err(invalid("preflight/candidate hosts differ"));
                }
                measured = true;
            }
        }
    }
    if !measured || pre.record().payload().stage != ValidationStage::Preflight {
        return Err(invalid("portable preflight proof missing"));
    }
    let receipt_path = "evidence/export-receipt.json";
    let receipt = files.get(&receipt_path.parse()?);
    if receipt_required && receipt.is_none() {
        return Err(invalid("published export receipt is missing"));
    }
    let mut receipt_ref = None;
    let mut receipt_record = None;
    if let Some(bytes) = receipt {
        let r = StoredRecord::<ExportReceiptPayload>::from_json(bytes)?;
        receipt_ref = Some(r.reference());
        receipt_record = Some(r.clone());
        let rp = r.record().payload();
        let grant = h
            .authorization(p.export_authorization_ref)?
            .record()
            .payload();
        if r.record().run_id() != h.run_id
            || r.record().recorded_at() != rp.verified_at
            || rp.verified_at < manifest.record().recorded_at()
            || rp.manifest_ref != manifest.reference()
            || rp.output_artifact_hash != p.output_artifact_hash
            || grant.bindings.destination_token.as_deref() != Some(&rp.destination_token)
        {
            return Err(invalid("export receipt binding differs"));
        }
        crate::review::binding::export_authority(
            &h,
            p.review_ref,
            p.export_authorization_ref,
            &rp.publisher,
            &rp.destination_token,
            rp.verified_at,
        )?;
        expected.insert(receipt_path.parse()?);
    }
    let mut expected_directories =
        BTreeSet::<RelativePath>::from(["source".parse()?, "evidence".parse()?]);
    for e in observed.entries() {
        if matches!(e, Entry::Directory { .. }) {
            expected_directories.insert(format!("source/{}", e.path().as_str()).parse()?);
        }
    }
    for file in &expected {
        let mut parent = Path::new(file.as_str()).parent();
        while let Some(p) = parent {
            if p.as_os_str().is_empty() {
                break;
            }
            expected_directories.insert(p.to_str().ok_or(IdentityError::InvalidPath)?.parse()?);
            parent = p.parent();
        }
    }
    let actual_directories = nodes
        .values()
        .filter(|n| n.kind == Kind::Directory)
        .map(|n| n.path.clone())
        .collect::<BTreeSet<_>>();
    if actual_directories != expected_directories {
        return Err(invalid("bundle contains unlisted or missing directories"));
    }
    if files.keys().cloned().collect::<BTreeSet<_>>() != expected {
        return Err(invalid("bundle contains unlisted or missing files"));
    }
    if root.scan(100000, 128, |_| false, &mut guard)? != nodes {
        return Err(invalid("bundle changed during verification"));
    }
    root.check()?;
    Ok(Verification {
        output_artifact_hash: p.output_artifact_hash,
        manifest_ref: manifest.reference(),
        receipt_ref,
        receipt_record,
        checkpoint: p.evidence_checkpoint,
        record_consistency: true,
        source_verified: true,
        receipt_verified: receipt.is_some(),
        full_history_replayable: false,
        limitations: p.limitations.clone(),
    })
}
