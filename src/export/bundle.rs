//! Construct a portable source/evidence bundle from one approved checkpoint.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "Foreground export command is pending.")
)]
use crate::{
    domain::{
        artifact::Entry,
        identity::{
            BlobRef, BlobRole, Digest, IdentityError, RecordId, RecordRef, RelativePath, Timestamp,
            UInt, canonical_json,
        },
        records::*,
        validation::invalid,
    },
    evidence::{
        closure,
        journal::{History, RecordObject},
    },
    profiles::registry::Registry,
};
use std::collections::{BTreeMap, BTreeSet};
pub struct Bundle {
    pub manifest: StoredRecord<ExportManifestPayload>,
    pub files: BTreeMap<RelativePath, Vec<u8>>,
    pub directories: BTreeSet<RelativePath>,
    pub executable: BTreeSet<RelativePath>,
}
pub fn canonical(v: &impl serde::Serialize) -> Result<Vec<u8>, IdentityError> {
    canonical_json(&serde_json::to_vec(v)?)
}
fn path(s: impl AsRef<str>) -> Result<RelativePath, IdentityError> {
    s.as_ref().parse()
}
pub fn build(
    h: &History,
    registry: &Registry,
    review: RecordRef,
    grant: RecordRef,
    id: RecordId,
    at: Timestamp,
    mut read: impl FnMut(Digest) -> Result<Vec<u8>, IdentityError>,
) -> Result<Bundle, IdentityError> {
    let view = h.replay()?;
    if view.writer.stage != crate::domain::lifecycle::Stage::Exporting
        || view.writer.unfinished_operation.is_some()
    {
        return Err(invalid(
            "bundle requires authorized export stage before preparation",
        ));
    }
    let RecordObject::Review(r) = h.resolve(review)? else {
        return Err(invalid("bundle requires REVIEW"));
    };
    let p = r.record().payload();
    let plan = h.plan(p.plan_ref)?.record().payload();
    let token = h
        .authorization(grant)?
        .record()
        .payload()
        .bindings
        .destination_token
        .as_deref()
        .ok_or(invalid("bundle requires destination binding"))?;
    crate::review::binding::export_authority(h, review, grant, &p.reviewer, token, at)?;
    let records = closure::records(h, view.journal)?;
    let artifacts = closure::artifacts(&records);
    let prefix = History {
        run_id: h.run_id,
        mode: h.mode,
        records: records.clone(),
        manifests: h.manifests.clone(),
        intents: h.intents.clone(),
        events: h.events.clone(),
    };
    let attachments = closure::attachments(&prefix, registry, &mut read)?;
    let mut files = BTreeMap::new();
    let mut directories = BTreeSet::new();
    let mut executable = BTreeSet::new();
    directories.insert(path("source")?);
    directories.insert(path("evidence")?);
    for entry in h.manifest(p.artifact_hash)?.entries() {
        let location = path(format!("source/{}", entry.path().as_str()))?;
        match entry {
            Entry::Directory { .. } => {
                directories.insert(location);
            }
            Entry::File {
                blob_hash,
                size_bytes,
                executable: exec,
                ..
            } => {
                let bytes = read(*blob_hash)?;
                if Digest::of_bytes(&bytes) != *blob_hash || bytes.len() as u64 != size_bytes.get()
                {
                    return Err(IdentityError::DigestMismatch);
                }
                if *exec {
                    executable.insert(location.clone());
                }
                files.insert(location, bytes);
            }
        }
    }
    for (id, record) in &records {
        files.insert(
            path(format!("evidence/records/{id}.json"))?,
            canonical_json(&record.bytes()?)?,
        );
    }
    for hash in &artifacts {
        files.insert(
            path(format!("evidence/artifacts/{}.json", hex(*hash)))?,
            h.manifest(*hash)?.canonical_bytes()?,
        );
    }
    let mut journal = vec![];
    for event in &h.events {
        journal.extend(canonical(event)?);
        journal.push(b'\n');
    }
    files.insert(path("evidence/journal.jsonl")?, journal);
    for (hash, bytes) in &attachments {
        files.insert(
            path(format!("evidence/blobs/sha256/{}", hex(*hash)))?,
            bytes.clone(),
        );
    }
    let [_, _, candidate] = crate::review::binding::reports(h, &p.validation_refs)?;
    let RecordObject::ValidationPlan(vp) =
        h.resolve(candidate.record().payload().validation_plan_ref)?
    else {
        return Err(invalid("bundle comparison plan missing"));
    };
    let mut coverage = vp.record().payload().coverage.clone();
    coverage.scope_artifact_hash = Some(p.artifact_hash);
    let mut limitations = p.limitations.clone();
    limitations.push("Original-source history and raw model text are omitted; full transformation replay is not provided.".into());
    let manifest = StoredRecord::new(RecordEnvelope::new(
        id,
        h.run_id,
        at,
        None,
        ExportManifestPayload {
            run_ref: h
                .records
                .get(&h.run_id.record_id())
                .ok_or(invalid("bundle RUN missing"))?
                .reference(),
            input_artifact_hash: plan.input_artifact_hash,
            output_artifact_hash: p.artifact_hash,
            review_ref: review,
            export_authorization_ref: grant,
            evidence_checkpoint: view.journal,
            records: records.values().map(RecordObject::reference).collect(),
            artifacts: artifacts.into_iter().collect(),
            attachments: attachments
                .iter()
                .map(|(hash, bytes)| AttachmentEntry {
                    blob: BlobRef {
                        digest: *hash,
                        size_bytes: UInt::new(bytes.len() as u64),
                        media_type: "application/octet-stream".into(),
                        role: BlobRole::Diagnostic,
                    },
                    availability: AttachmentAvailability::Included,
                    required_for_verification: true,
                })
                .collect(),
            coverage,
            limitations,
            status: ExportStatus::ApprovedForExport,
        },
    )?)?;
    closure::verify_manifest(h, &manifest)?;
    files.insert(
        path("evidence/export-manifest.json")?,
        canonical(&manifest)?,
    );
    // Add implicit evidence parents, preserving source empty directories.
    for p in files.keys() {
        let mut parent = std::path::Path::new(p.as_str()).parent();
        while let Some(dir) = parent {
            if dir.as_os_str().is_empty() {
                break;
            }
            directories.insert(path(dir.to_str().ok_or(IdentityError::InvalidPath)?)?);
            parent = dir.parent();
        }
    }
    Ok(Bundle {
        manifest,
        files,
        directories,
        executable,
    })
}
pub fn hex(d: Digest) -> String {
    d.to_string().trim_start_matches("sha256:").to_owned()
}
