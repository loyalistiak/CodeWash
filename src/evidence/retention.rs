//! Explicit orphan retention. Every referenced verification/history blob is pinned.
//!
//! v0.1 deliberately retains referenced optional history too. Expiring such bytes
//! requires an availability-aware history verifier; it is not treated as empty.
use crate::{
    domain::{
        artifact::Entry,
        identity::{Digest, IdentityError, RecordRef},
        records::{RetentionPayload, RetentionStatus},
    },
    evidence::journal::{History, RecordObject},
};
use std::collections::BTreeSet;
pub fn pinned(h: &History) -> Result<BTreeSet<Digest>, IdentityError> {
    let mut result = BTreeSet::new();
    for m in h.manifests.values() {
        for e in m.entries() {
            if let Entry::File { blob_hash, .. } = e {
                result.insert(*blob_hash);
            }
        }
    }
    fn collect(v: &serde_json::Value, out: &mut BTreeSet<Digest>) {
        match v {
            serde_json::Value::String(s) => {
                if let Ok(d) = s.parse() {
                    out.insert(d);
                }
            }
            serde_json::Value::Array(a) => {
                for v in a {
                    collect(v, out)
                }
            }
            serde_json::Value::Object(o) => {
                for v in o.values() {
                    collect(v, out)
                }
            }
            _ => {}
        }
    }
    for r in h.records.values() {
        if !matches!(r, RecordObject::Retention(_)) {
            collect(
                &crate::domain::identity::decode_json::<serde_json::Value>(&r.bytes()?)?,
                &mut result,
            );
        }
    }
    Ok(result)
}
pub fn check(h: &History, p: &RetentionPayload) -> Result<(), IdentityError> {
    p.validate()?;
    let pins = pinned(h)?;
    if !p.affected_record_refs.is_empty() || p.affected_blob_hashes.iter().any(|d| pins.contains(d))
    {
        return Err(IdentityError::InvalidDocument(
            "retention may remove only unreferenced orphan bytes; records and retained evidence are pinned",
        ));
    }
    Ok(())
}
pub fn planned(h: &History, complete: &RetentionPayload) -> Result<RecordRef, IdentityError> {
    let matches = h
        .records
        .values()
        .filter_map(|r| match r {
            RecordObject::Retention(r)
                if r.record().payload().operation_id == complete.operation_id
                    && r.record().payload().status == RetentionStatus::Planned =>
            {
                Some(r)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return Err(IdentityError::InvalidDocument(
            "retention completion lacks one durable intent",
        ));
    }
    let p = matches[0].record().payload();
    if p.actor != complete.actor
        || p.reason != complete.reason
        || p.affected_blob_hashes != complete.affected_blob_hashes
        || p.affected_record_refs != complete.affected_record_refs
    {
        return Err(IdentityError::InvalidDocument(
            "retention completion differs from intent",
        ));
    }
    Ok(matches[0].reference())
}
