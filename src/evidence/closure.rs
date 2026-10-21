//! Exact journal-prefix dependencies and portable artifact inventory.
use super::journal::{History, RecordObject};
use crate::domain::{
    event::Checkpoint,
    identity::{Digest, IdentityError, RecordId},
    records::*,
    validation::invalid,
};
use std::collections::{BTreeMap, BTreeSet};
pub fn records(
    h: &History,
    checkpoint: Checkpoint,
) -> Result<BTreeMap<RecordId, RecordObject>, IdentityError> {
    let end = h
        .events
        .iter()
        .position(|e| e.checkpoint() == checkpoint)
        .ok_or(invalid("export checkpoint is not in journal"))?;
    let mut pending = h.events[..=end]
        .iter()
        .flat_map(|e| e.event().record_refs().iter().copied())
        .collect::<Vec<_>>();
    let mut out = BTreeMap::new();
    while let Some(reference) = pending.pop() {
        let record = h.resolve(reference)?;
        if out.insert(reference.record_id, record.clone()).is_none() {
            pending.extend(record.references());
        }
    }
    Ok(out)
}
pub fn artifacts(records: &BTreeMap<RecordId, RecordObject>) -> BTreeSet<Digest> {
    let mut out = BTreeSet::new();
    for record in records.values() {
        match record {
            RecordObject::Capture(r) => {
                out.insert(r.record().payload().artifact_hash());
            }
            RecordObject::Finding(r) => {
                out.insert(r.record().payload().artifact_hash());
            }
            RecordObject::ModelCall(r) => {
                out.insert(r.record().payload().context_artifact_hash);
            }
            RecordObject::Plan(r) => {
                let p = r.record().payload();
                out.extend([p.input_artifact_hash, p.expected_output_artifact_hash]);
            }
            RecordObject::Decision(r) => {
                out.insert(r.record().payload().artifact_hash());
            }
            RecordObject::Transformation(r) => {
                let p = r.record().payload();
                out.extend(
                    [
                        Some(p.input_artifact_hash),
                        Some(p.expected_output_artifact_hash),
                        p.actual_output_artifact_hash,
                    ]
                    .into_iter()
                    .flatten(),
                );
            }
            RecordObject::ValidationPlan(r) => {
                out.extend(r.record().payload().coverage.scope_artifact_hash);
            }
            RecordObject::ValidationReport(r) => {
                out.extend(r.record().payload().artifact_hash);
            }
            RecordObject::Review(r) => {
                out.insert(r.record().payload().artifact_hash);
            }
            RecordObject::Recovery(r) => {
                out.extend(r.record().payload().observed_artifact_hash);
            }
            _ => {}
        }
    }
    out
}
pub fn original_input(h: &History) -> Result<Digest, IdentityError> {
    h.events
        .iter()
        .flat_map(|e| e.event().record_refs())
        .find_map(|r| match h.resolve(*r).ok()? {
            RecordObject::Capture(c) => Some(c.record().payload().artifact_hash()),
            _ => None,
        })
        .ok_or(invalid("original capture missing"))
}
pub fn verify_manifest(
    h: &History,
    manifest: &StoredRecord<ExportManifestPayload>,
) -> Result<(), IdentityError> {
    manifest.verify_reference(&manifest.reference(), h.run_id)?;
    let p = manifest.record().payload();
    let required = records(h, p.evidence_checkpoint)?;
    if h.events
        .iter()
        .find(|e| e.checkpoint() == p.evidence_checkpoint)
        .is_none_or(|e| e.event().recorded_at() > manifest.record().recorded_at())
        || required
            .values()
            .any(|r| r.recorded_at() > manifest.record().recorded_at())
    {
        return Err(invalid("export manifest predates its evidence checkpoint"));
    }

    let refs = required
        .values()
        .map(RecordObject::reference)
        .collect::<Vec<_>>();
    if p.records != refs
        || p.artifacts != artifacts(&required).into_iter().collect::<Vec<_>>()
        || required.contains_key(&manifest.reference().record_id)
    {
        return Err(invalid(
            "export inventory is not the exact checkpoint closure",
        ));
    }
    let RecordObject::Run(run) = h.resolve(p.run_ref)? else {
        return Err(invalid("export manifest omits RUN"));
    };
    let RecordObject::Review(review) = h.resolve(p.review_ref)? else {
        return Err(invalid("export manifest omits REVIEW"));
    };
    crate::review::binding::verify(h, review)?;
    if p.output_artifact_hash != review.record().payload().artifact_hash
        || p.input_artifact_hash != original_input(h)?
        || run.record().record_id() != h.run_id.record_id()
    {
        return Err(invalid("export source/review binding differs"));
    }
    p.coverage
        .verify_manifest(h.manifest(p.output_artifact_hash)?, true)?;
    let grant = h.authorization(p.export_authorization_ref)?;
    let token = grant
        .record()
        .payload()
        .bindings
        .destination_token
        .as_deref()
        .ok_or(invalid("export authority omits destination"))?;
    crate::review::binding::export_authority(
        h,
        p.review_ref,
        p.export_authorization_ref,
        &review.record().payload().reviewer,
        token,
        manifest.record().recorded_at(),
    )
}
/// Raw-byte attachments that are necessary for validation/profile verification.
/// Original-source bytes and raw model text are intentionally absent.
pub fn attachments(
    h: &History,
    registry: &crate::profiles::registry::Registry,
    mut read: impl FnMut(Digest) -> Result<Vec<u8>, IdentityError>,
) -> Result<BTreeMap<Digest, Vec<u8>>, IdentityError> {
    let mut out = BTreeMap::new();
    for r in h.records.values() {
        match r {
            RecordObject::Policy(p) => {
                let cfg = p.record().payload().configuration();
                out.extend(registry.attachments(&cfg.execution.profile)?);
                if let Some(pin) = &cfg.model.profile {
                    out.extend(registry.attachments(pin)?);
                }
            }
            RecordObject::ValidationPlan(p) => {
                for c in &p.record().payload().checks {
                    out.extend(registry.attachments(&c.configuration.profile)?);
                }
            }
            RecordObject::ValidationReport(r) => {
                for c in &r.record().payload().checks {
                    if let Some(d) = &c.diagnostic {
                        let bytes = read(d.digest)?;
                        d.verify(Some(&bytes))?;
                        let normalized: crate::validation::results::Diagnostic =
                            crate::domain::identity::decode_json(&bytes)?;
                        if let Some(probe) = normalized.runner_observation {
                            let bytes = read(probe.digest)?;
                            probe.verify(Some(&bytes))?;
                            out.insert(probe.digest, bytes);
                        }
                        out.insert(d.digest, bytes);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(out)
}
