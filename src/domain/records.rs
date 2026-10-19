//! Immutable provenance records and capture evidence bound to artifact identities.
//!
//! Envelopes hash validated, typed payloads; CAPTURE is the first supported
//! payload. Origin claims remain observations until their evidence is resolved.
//! Graph closure, authority, persistence, and live capture belong to adapters.

#![expect(
    dead_code,
    reason = "Record contracts are not yet consumed by evidence and workspace modules."
)]

use std::{collections::BTreeMap, fmt, marker::PhantomData};

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, DeserializeOwned, MapAccess, Visitor},
};

use super::{
    artifact::{ArtifactManifest, CaptureInventory},
    identity::{
        Digest, HashDomain, IdentityDocument, IdentityError, RecordId, RecordRef, RunId, Timestamp,
        WireVersion, canonical_json, decode_json, document_digest,
    },
};

macro_rules! string_tags {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $wire:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name { $($variant),+ }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(match self { $(Self::$variant => $wire),+ })
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                match String::deserialize(deserializer)?.as_str() {
                    $($wire => Ok(Self::$variant)),+,
                    _ => Err(de::Error::custom(concat!("unsupported ", stringify!($name)))),
                }
            }
        }
    };
}

string_tags! {
    /// Known wire tags. Recognizing a tag does not imply its payload is implemented.
    RecordType {
        Run => "RUN", Capture => "CAPTURE", Finding => "FINDING", Policy => "POLICY",
        ModelCall => "MODEL_CALL", Plan => "PLAN", Decision => "DECISION",
        Authorization => "AUTHORIZATION", Revocation => "REVOCATION",
        Transformation => "TRANSFORMATION", ValidationPlan => "VALIDATION_PLAN",
        ValidationReport => "VALIDATION_REPORT", Review => "REVIEW",
        ExportManifest => "EXPORT_MANIFEST", ExportReceipt => "EXPORT_RECEIPT",
        Recovery => "RECOVERY", Retention => "RETENTION",
    }
}
string_tags! { SourceKind { Human => "HUMAN", Ai => "AI", Mixed => "MIXED", External => "EXTERNAL", Unknown => "UNKNOWN" } }
string_tags! { SourceKindBasis { Declared => "DECLARED", Observed => "OBSERVED", Unknown => "UNKNOWN" } }
string_tags! { ClaimBasis { Declared => "DECLARED", Observed => "OBSERVED", Verified => "VERIFIED" } }
string_tags! { WorktreeState { Clean => "CLEAN", Dirty => "DIRTY", Unknown => "UNKNOWN" } }
string_tags! { SourceStability { Stable => "STABLE", Changed => "CHANGED", Unknown => "UNKNOWN" } }

fn deserialize_object<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct ObjectVisitor<T>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
        type Value = T;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a closed record object")
        }
        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(de::value::MapAccessDeserializer::new(map))
        }
    }
    deserializer.deserialize_map(ObjectVisitor(PhantomData))
}

fn required_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// A claim and its declared support, not proof that the support is applicable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OriginClaim {
    claim: String,
    value: String,
    basis: ClaimBasis,
    method: Option<String>,
    evidence_refs: Vec<RecordRef>,
}

impl OriginClaim {
    pub fn new(
        claim: String,
        value: String,
        basis: ClaimBasis,
        method: Option<String>,
        evidence_refs: Vec<RecordRef>,
    ) -> Result<Self, IdentityError> {
        let claim = Self {
            claim,
            value,
            basis,
            method,
            evidence_refs,
        };
        claim.validate()?;
        Ok(claim)
    }

    fn validate(&self) -> Result<(), IdentityError> {
        if self.basis == ClaimBasis::Verified
            && (self
                .method
                .as_ref()
                .is_none_or(|method| method.trim().is_empty())
                || self.evidence_refs.is_empty())
        {
            return Err(IdentityError::InvalidDocument(
                "a VERIFIED claim requires a method and evidence references",
            ));
        }
        let mut bindings = BTreeMap::new();
        for reference in &self.evidence_refs {
            if bindings
                .insert(reference.record_id, reference.record_hash)
                .is_some()
            {
                return Err(IdentityError::InvalidDocument(
                    "a claim cannot repeat an evidence record ID",
                ));
            }
        }
        Ok(())
    }

    pub fn claim(&self) -> &str {
        &self.claim
    }
    pub fn value(&self) -> &str {
        &self.value
    }
    pub const fn basis(&self) -> ClaimBasis {
        self.basis
    }
    pub fn method(&self) -> Option<&str> {
        self.method.as_deref()
    }
    pub fn evidence_refs(&self) -> &[RecordRef] {
        &self.evidence_refs
    }
}

impl<'de> Deserialize<'de> for OriginClaim {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            claim: String,
            value: String,
            basis: ClaimBasis,
            #[serde(deserialize_with = "required_nullable")]
            method: Option<String>,
            evidence_refs: Vec<RecordRef>,
        }
        let f = deserialize_object::<D, Fields>(deserializer)?;
        Self::new(f.claim, f.value, f.basis, f.method, f.evidence_refs).map_err(de::Error::custom)
    }
}

/// Native Git identifiers remain opaque observations; no Git command runs here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GitObservation {
    commit_id: Option<String>,
    worktree: WorktreeState,
    repository_label: Option<String>,
}

impl GitObservation {
    pub fn new(
        commit_id: Option<String>,
        worktree: WorktreeState,
        repository_label: Option<String>,
    ) -> Self {
        Self {
            commit_id,
            worktree,
            repository_label,
        }
    }
    pub fn commit_id(&self) -> Option<&str> {
        self.commit_id.as_deref()
    }
    pub const fn worktree(&self) -> WorktreeState {
        self.worktree
    }
    pub fn repository_label(&self) -> Option<&str> {
        self.repository_label.as_deref()
    }
}

impl<'de> Deserialize<'de> for GitObservation {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            #[serde(deserialize_with = "required_nullable")]
            commit_id: Option<String>,
            worktree: WorktreeState,
            #[serde(deserialize_with = "required_nullable")]
            repository_label: Option<String>,
        }
        let f = deserialize_object::<D, Fields>(deserializer)?;
        Ok(Self::new(f.commit_id, f.worktree, f.repository_label))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CapturePayload {
    artifact_hash: Digest,
    source_kind: SourceKind,
    source_kind_basis: SourceKindBasis,
    origin_claims: Vec<OriginClaim>,
    inventory: CaptureInventory,
    git: Option<GitObservation>,
    source_stability: SourceStability,
}

impl CapturePayload {
    pub fn new(
        artifact_hash: Digest,
        source_kind: SourceKind,
        source_kind_basis: SourceKindBasis,
        origin_claims: Vec<OriginClaim>,
        inventory: CaptureInventory,
        git: Option<GitObservation>,
        source_stability: SourceStability,
    ) -> Result<Self, IdentityError> {
        let payload = Self {
            artifact_hash,
            source_kind,
            source_kind_basis,
            origin_claims,
            inventory,
            git,
            source_stability,
        };
        payload.validate()?;
        Ok(payload)
    }
    pub const fn artifact_hash(&self) -> Digest {
        self.artifact_hash
    }
    pub const fn source_kind(&self) -> SourceKind {
        self.source_kind
    }
    pub const fn source_kind_basis(&self) -> SourceKindBasis {
        self.source_kind_basis
    }
    pub fn origin_claims(&self) -> &[OriginClaim] {
        &self.origin_claims
    }
    pub fn inventory(&self) -> &CaptureInventory {
        &self.inventory
    }
    pub fn git(&self) -> Option<&GitObservation> {
        self.git.as_ref()
    }
    pub const fn source_stability(&self) -> SourceStability {
        self.source_stability
    }

    /// Failed or uncertain captures remain recordable; processing requires STABLE.
    /// This checks the observation, not the truth of a live filesystem snapshot.
    pub fn require_stable(&self) -> Result<(), IdentityError> {
        if self.source_stability != SourceStability::Stable {
            return Err(IdentityError::InvalidDocument(
                "processing requires a stable capture",
            ));
        }
        Ok(())
    }

    /// Bind the supplied manifest and exact included coverage. Blob availability
    /// and native filesystem stability must be verified by their owning adapters.
    pub fn verify_manifest(&self, manifest: &ArtifactManifest) -> Result<(), IdentityError> {
        if manifest.digest()? != self.artifact_hash {
            return Err(IdentityError::InvalidDocument(
                "capture artifact hash does not match the manifest",
            ));
        }
        self.inventory.verify_manifest(manifest)
    }
}

impl<'de> Deserialize<'de> for CapturePayload {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            artifact_hash: Digest,
            source_kind: SourceKind,
            source_kind_basis: SourceKindBasis,
            origin_claims: Vec<OriginClaim>,
            inventory: CaptureInventory,
            #[serde(deserialize_with = "required_nullable")]
            git: Option<GitObservation>,
            source_stability: SourceStability,
        }
        let f = deserialize_object::<D, Fields>(deserializer)?;
        Self::new(
            f.artifact_hash,
            f.source_kind,
            f.source_kind_basis,
            f.origin_claims,
            f.inventory,
            f.git,
            f.source_stability,
        )
        .map_err(de::Error::custom)
    }
}

mod sealed {
    pub trait Sealed {}
}

/// Only implemented, closed payload contracts may participate in record identity.
/// Add each payload here with its semantic validation and outgoing references.
pub trait RecordPayload: sealed::Sealed + Serialize + DeserializeOwned {
    const RECORD_TYPE: RecordType;
    fn validate(&self) -> Result<(), IdentityError>;
    fn references(&self) -> impl Iterator<Item = &RecordRef>;
}

impl sealed::Sealed for CapturePayload {}

impl RecordPayload for CapturePayload {
    const RECORD_TYPE: RecordType = RecordType::Capture;

    fn validate(&self) -> Result<(), IdentityError> {
        for claim in &self.origin_claims {
            claim.validate()?;
        }
        let mut bindings = BTreeMap::new();
        for reference in self.references() {
            if bindings
                .insert(reference.record_id, reference.record_hash)
                .is_some_and(|prior| prior != reference.record_hash)
            {
                return Err(IdentityError::InvalidDocument(
                    "origin claims conflict on an immutable record binding",
                ));
            }
        }
        Ok(())
    }

    fn references(&self) -> impl Iterator<Item = &RecordRef> {
        self.origin_claims
            .iter()
            .flat_map(|claim| claim.evidence_refs.iter())
    }
}

/// A closed envelope whose tag is fixed by its payload type. The default payload
/// is CAPTURE; other known tags remain unsupported until their contracts exist.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RecordEnvelope<P = CapturePayload> {
    schema_version: WireVersion,
    record_type: RecordType,
    record_id: RecordId,
    run_id: RunId,
    recorded_at: Timestamp,
    supersedes: Option<RecordRef>,
    payload: P,
}

impl<P: RecordPayload> RecordEnvelope<P> {
    pub fn new(
        record_id: RecordId,
        run_id: RunId,
        recorded_at: Timestamp,
        supersedes: Option<RecordRef>,
        payload: P,
    ) -> Result<Self, IdentityError> {
        let record = Self {
            schema_version: WireVersion::V0_1_0,
            record_type: P::RECORD_TYPE,
            record_id,
            run_id,
            recorded_at,
            supersedes,
            payload,
        };
        record.validate()?;
        Ok(record)
    }
    pub fn from_json(bytes: &[u8]) -> Result<Self, IdentityError> {
        decode_json(bytes)
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        canonical_json(&serde_json::to_vec(self)?)
    }
    pub fn digest(&self) -> Result<Digest, IdentityError> {
        document_digest::<Self>(&serde_json::to_vec(self)?)
    }
    pub const fn record_type(&self) -> RecordType {
        self.record_type
    }
    pub const fn record_id(&self) -> RecordId {
        self.record_id
    }
    pub const fn run_id(&self) -> RunId {
        self.run_id
    }
    pub const fn recorded_at(&self) -> Timestamp {
        self.recorded_at
    }
    pub const fn supersedes(&self) -> Option<RecordRef> {
        self.supersedes
    }
    pub fn payload(&self) -> &P {
        &self.payload
    }
    pub fn references(&self) -> impl Iterator<Item = &RecordRef> {
        self.supersedes.iter().chain(self.payload.references())
    }

    /// Resolve a correction's direct predecessor in the same run and payload
    /// type. This does not traverse the full graph or supersede historical exports.
    pub fn verify_supersedes(
        &self,
        previous: Option<&StoredRecord<P>>,
    ) -> Result<(), IdentityError> {
        match (self.supersedes, previous) {
            (None, None) => Ok(()),
            (Some(reference), Some(previous)) => previous.verify_reference(&reference, self.run_id),
            _ => Err(IdentityError::InvalidDocument(
                "correction predecessor is missing or unexpected",
            )),
        }
    }
}

impl<P: RecordPayload> IdentityDocument for RecordEnvelope<P> {
    const DOMAIN: HashDomain = HashDomain::Record;

    fn validate(&self) -> Result<(), IdentityError> {
        if self.record_type != P::RECORD_TYPE {
            return Err(IdentityError::InvalidDocument(
                "record type does not match the supported payload",
            ));
        }
        if self.record_type == RecordType::Run && self.record_id != self.run_id.record_id() {
            return Err(IdentityError::InvalidDocument(
                "RUN record ID must equal its run ID",
            ));
        }
        self.payload.validate()?;
        let mut bindings = BTreeMap::new();
        for reference in self.references() {
            if reference.record_id == self.record_id {
                return Err(IdentityError::InvalidDocument(
                    "a record cannot reference or supersede itself",
                ));
            }
            if bindings
                .insert(reference.record_id, reference.record_hash)
                .is_some_and(|prior| prior != reference.record_hash)
            {
                return Err(IdentityError::InvalidDocument(
                    "record references disagree on an immutable binding",
                ));
            }
        }
        Ok(())
    }
}

impl<'de, P: RecordPayload> Deserialize<'de> for RecordEnvelope<P> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields<P> {
            schema_version: WireVersion,
            record_type: RecordType,
            record_id: RecordId,
            run_id: RunId,
            recorded_at: Timestamp,
            #[serde(deserialize_with = "required_nullable")]
            supersedes: Option<RecordRef>,
            payload: P,
        }
        let f = deserialize_object::<D, Fields<P>>(deserializer)?;
        let record = Self {
            schema_version: f.schema_version,
            record_type: f.record_type,
            record_id: f.record_id,
            run_id: f.run_id,
            recorded_at: f.recorded_at,
            supersedes: f.supersedes,
            payload: f.payload,
        };
        record.validate().map_err(de::Error::custom)?;
        Ok(record)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StoredRecord<P = CapturePayload> {
    record: RecordEnvelope<P>,
    record_hash: Digest,
}

impl<P: RecordPayload> StoredRecord<P> {
    pub fn new(record: RecordEnvelope<P>) -> Result<Self, IdentityError> {
        let record_hash = record.digest()?;
        Ok(Self {
            record,
            record_hash,
        })
    }
    pub fn from_json(bytes: &[u8]) -> Result<Self, IdentityError> {
        decode_json(bytes)
    }
    pub fn record(&self) -> &RecordEnvelope<P> {
        &self.record
    }
    pub const fn record_hash(&self) -> Digest {
        self.record_hash
    }
    pub const fn reference(&self) -> RecordRef {
        RecordRef {
            record_id: self.record.record_id,
            record_hash: self.record_hash,
        }
    }
    pub fn verify(&self) -> Result<(), IdentityError> {
        if self.record.digest()? != self.record_hash {
            return Err(IdentityError::InvalidDocument(
                "stored record hash does not match its envelope",
            ));
        }
        Ok(())
    }
    pub fn verify_reference(
        &self,
        reference: &RecordRef,
        expected_run: RunId,
    ) -> Result<(), IdentityError> {
        self.verify()?;
        reference.verify_binding(self.record.record_id, self.record_hash)?;
        if self.record.run_id != expected_run {
            return Err(IdentityError::InvalidDocument(
                "record does not belong to the expected run",
            ));
        }
        Ok(())
    }
}

impl<'de, P: RecordPayload> Deserialize<'de> for StoredRecord<P> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields<R> {
            record: R,
            record_hash: Digest,
        }
        let f = deserialize_object::<D, Fields<RecordEnvelope<P>>>(deserializer)?;
        let stored = Self {
            record: f.record,
            record_hash: f.record_hash,
        };
        stored.verify().map_err(de::Error::custom)?;
        Ok(stored)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        artifact::{Entry, InventoryDisposition, InventoryItem},
        error::BuiltinReason,
    };
    use serde_json::{Value, json};

    const RECORD_TYPES: [RecordType; 17] = [
        RecordType::Run,
        RecordType::Capture,
        RecordType::Finding,
        RecordType::Policy,
        RecordType::ModelCall,
        RecordType::Plan,
        RecordType::Decision,
        RecordType::Authorization,
        RecordType::Revocation,
        RecordType::Transformation,
        RecordType::ValidationPlan,
        RecordType::ValidationReport,
        RecordType::Review,
        RecordType::ExportManifest,
        RecordType::ExportReceipt,
        RecordType::Recovery,
        RecordType::Retention,
    ];

    fn run() -> RunId {
        RunId::from_random_bytes([1; 16])
    }
    fn id(n: u8) -> RecordId {
        RecordId::from_random_bytes([n; 16])
    }
    fn timestamp() -> Timestamp {
        "2026-10-19T00:00:00.000Z".parse().unwrap()
    }
    fn manifest() -> ArtifactManifest {
        ArtifactManifest::new(vec![]).unwrap()
    }
    fn payload() -> CapturePayload {
        CapturePayload::new(
            manifest().digest().unwrap(),
            SourceKind::Unknown,
            SourceKindBasis::Unknown,
            vec![],
            CaptureInventory::new(vec![]).unwrap(),
            None,
            SourceStability::Stable,
        )
        .unwrap()
    }
    fn record() -> RecordEnvelope {
        RecordEnvelope::new(id(2), run(), timestamp(), None, payload()).unwrap()
    }
    fn stored() -> StoredRecord {
        StoredRecord::new(record()).unwrap()
    }
    fn reference(n: u8) -> RecordRef {
        RecordRef {
            record_id: id(n),
            record_hash: Digest::of_bytes(&[n]),
        }
    }
    fn claim() -> OriginClaim {
        OriginClaim::new(
            "source".into(),
            "external".into(),
            ClaimBasis::Declared,
            None,
            vec![],
        )
        .unwrap()
    }
    fn value() -> Value {
        serde_json::to_value(record()).unwrap()
    }
    fn reject(value: &Value) {
        let bytes = serde_json::to_vec(value).unwrap();
        assert!(
            RecordEnvelope::<CapturePayload>::from_json(&bytes).is_err(),
            "{value}"
        );
        assert!(
            document_digest::<RecordEnvelope>(&bytes).is_err(),
            "{value}"
        );
    }
    fn assert_tags<T: Serialize + DeserializeOwned + fmt::Debug + PartialEq>(values: &[T]) {
        for tag in values {
            let encoded = serde_json::to_value(tag).unwrap();
            let text = encoded.as_str().unwrap();
            assert_eq!(
                &decode_json::<T>(&serde_json::to_vec(&encoded).unwrap()).unwrap(),
                tag
            );
            for bad in [
                json!({text: null}),
                json!(text.to_lowercase()),
                json!(null),
                json!([]),
            ] {
                assert!(decode_json::<T>(&serde_json::to_vec(&bad).unwrap()).is_err());
            }
        }
        assert!(decode_json::<T>(b"\"UNRECOGNIZED\"").is_err());
    }

    #[test]
    fn tags_are_closed_exact_strings() {
        assert_tags(&RECORD_TYPES);
        assert_tags(&[
            SourceKind::Human,
            SourceKind::Ai,
            SourceKind::Mixed,
            SourceKind::External,
            SourceKind::Unknown,
        ]);
        assert_tags(&[
            SourceKindBasis::Declared,
            SourceKindBasis::Observed,
            SourceKindBasis::Unknown,
        ]);
        assert_tags(&[
            ClaimBasis::Declared,
            ClaimBasis::Observed,
            ClaimBasis::Verified,
        ]);
        assert_tags(&[
            WorktreeState::Clean,
            WorktreeState::Dirty,
            WorktreeState::Unknown,
        ]);
        assert_tags(&[
            SourceStability::Stable,
            SourceStability::Changed,
            SourceStability::Unknown,
        ]);
    }

    #[test]
    fn capture_round_trips_with_exact_envelope_and_payload_fields() {
        let record = record();
        let bytes = serde_json::to_vec(&record).unwrap();
        assert_eq!(
            RecordEnvelope::<CapturePayload>::from_json(&bytes).unwrap(),
            record
        );
        let v = value();
        assert_eq!(v.as_object().unwrap().len(), 7);
        assert_eq!(v["payload"].as_object().unwrap().len(), 7);
        assert_eq!(v["record_type"], "CAPTURE");
        assert!(v["supersedes"].is_null());
        assert!(v["payload"]["git"].is_null());
        assert_eq!(
            StoredRecord::<CapturePayload>::from_json(&serde_json::to_vec(&stored()).unwrap())
                .unwrap(),
            stored()
        );
    }

    #[test]
    fn all_envelope_and_payload_fields_are_mandatory() {
        for field in value().as_object().unwrap().keys() {
            let mut v = value();
            v.as_object_mut().unwrap().remove(field);
            reject(&v);
        }
        for field in value()["payload"].as_object().unwrap().keys() {
            let mut v = value();
            v["payload"].as_object_mut().unwrap().remove(field);
            reject(&v);
        }
    }

    #[test]
    fn nested_claim_and_git_fields_are_mandatory() {
        let original = serde_json::to_value(claim()).unwrap();
        for field in original.as_object().unwrap().keys() {
            let mut claim = original.clone();
            claim.as_object_mut().unwrap().remove(field);
            let mut v = value();
            v["payload"]["origin_claims"] = json!([claim]);
            reject(&v);
        }
        let original = json!(GitObservation::new(None, WorktreeState::Unknown, None));
        for field in original.as_object().unwrap().keys() {
            let mut git = original.clone();
            git.as_object_mut().unwrap().remove(field);
            let mut v = value();
            v["payload"]["git"] = git;
            reject(&v);
        }
    }

    #[test]
    fn unknown_fields_and_positional_objects_are_rejected_at_every_level() {
        let mut v = value();
        v["extra"] = json!(true);
        reject(&v);
        let mut v = value();
        v["payload"]["extra"] = json!(true);
        reject(&v);
        let mut c = json!(claim());
        c["extra"] = json!(true);
        let mut v = value();
        v["payload"]["origin_claims"] = json!([c]);
        reject(&v);
        let mut g = json!(GitObservation::new(None, WorktreeState::Unknown, None));
        g["extra"] = json!(true);
        let mut v = value();
        v["payload"]["git"] = g;
        reject(&v);
        for bad in [json!([]), json!(null), json!("payload")] {
            let mut v = value();
            v["payload"] = bad.clone();
            reject(&v);
            let mut v = value();
            v["payload"]["origin_claims"] = json!([bad.clone()]);
            reject(&v);
        }
        let mut v = value();
        v["payload"]["git"] = json!([null, "UNKNOWN", null]);
        reject(&v);
        reject(&json!([]));
    }

    #[test]
    fn duplicate_keys_are_rejected_in_envelopes_and_nested_payloads() {
        let mut v = value();
        v["payload"]["origin_claims"] = json!([claim()]);
        v["payload"]["git"] = json!(GitObservation::new(None, WorktreeState::Unknown, None));
        let text = serde_json::to_string(&v).unwrap();
        for (from, to) in [
            (
                "\"supersedes\":null",
                "\"supersedes\":null,\"supersedes\":null",
            ),
            (
                "\"source_kind\":\"UNKNOWN\"",
                "\"source_kind\":\"UNKNOWN\",\"source_kind\":\"UNKNOWN\"",
            ),
            ("\"method\":null", "\"method\":null,\"method\":null"),
            (
                "\"commit_id\":null",
                "\"commit_id\":null,\"commit_id\":null",
            ),
        ] {
            let bad = text.replace(from, to);
            assert_ne!(text, bad);
            assert!(RecordEnvelope::<CapturePayload>::from_json(bad.as_bytes()).is_err());
            assert!(serde_json::from_str::<RecordEnvelope>(&bad).is_err());
            assert!(document_digest::<RecordEnvelope>(bad.as_bytes()).is_err());
        }
    }

    #[test]
    fn unsupported_types_cannot_wrap_capture_or_arbitrary_payloads() {
        for kind in RECORD_TYPES {
            if kind == RecordType::Capture {
                continue;
            }
            let mut v = value();
            v["record_type"] = json!(kind);
            reject(&v);
        }
        let mut v = value();
        v["record_type"] = json!("NEW_TYPE");
        reject(&v);
        let mut v = value();
        v["payload"] = json!({"mode":"WASH"});
        reject(&v);
    }

    #[test]
    fn invalid_versions_identities_and_scalar_types_are_rejected() {
        for (field, bad) in [
            ("schema_version", json!("0.2.0")),
            ("schema_version", json!({"V0_1_0":null})),
            ("record_id", json!("bad")),
            ("run_id", json!(12)),
            ("recorded_at", json!("2026-10-19T00:00:00Z")),
            ("supersedes", json!({"record_id":id(8)})),
        ] {
            let mut v = value();
            v[field] = bad;
            reject(&v);
        }
        for (field, bad) in [
            ("artifact_hash", json!("abc")),
            ("source_kind", json!(null)),
            ("source_kind_basis", json!("VERIFIED")),
            ("source_stability", json!(true)),
            ("origin_claims", json!(null)),
            ("inventory", json!({})),
        ] {
            let mut v = value();
            v["payload"][field] = bad;
            reject(&v);
        }
    }

    #[test]
    fn record_hash_matches_independent_sha256_vector() {
        // Python hashlib over sorted ASCII JSON with the record domain prefix.
        assert_eq!(
            record().digest().unwrap().to_string(),
            "sha256:5eaab226b516206d43721056cfcdb58bc5eb299b2f79b33124aa06d55e4ab93f"
        );
        assert_ne!(
            record().digest().unwrap(),
            Digest::of_bytes(&record().canonical_bytes().unwrap())
        );
        let pretty = serde_json::to_vec_pretty(&value()).unwrap();
        assert_eq!(
            document_digest::<RecordEnvelope>(&pretty).unwrap(),
            record().digest().unwrap()
        );
        let mut v = value();
        v["record_hash"] = json!(stored().record_hash());
        reject(&v);
    }

    #[test]
    fn stored_record_rejects_changed_bytes_hash_and_envelope_shape() {
        let original = json!(stored());
        for field in ["record", "record_hash"] {
            let mut v = original.clone();
            v.as_object_mut().unwrap().remove(field);
            assert!(
                StoredRecord::<CapturePayload>::from_json(&serde_json::to_vec(&v).unwrap())
                    .is_err()
            );
        }
        let mut v = original.clone();
        v["record"]["payload"]["source_kind"] = json!("HUMAN");
        assert!(
            StoredRecord::<CapturePayload>::from_json(&serde_json::to_vec(&v).unwrap()).is_err()
        );
        let mut v = original.clone();
        v["record_hash"] = json!(Digest::of_bytes(b"other"));
        assert!(
            StoredRecord::<CapturePayload>::from_json(&serde_json::to_vec(&v).unwrap()).is_err()
        );
        let mut v = original;
        v["extra"] = json!(null);
        assert!(
            StoredRecord::<CapturePayload>::from_json(&serde_json::to_vec(&v).unwrap()).is_err()
        );
        assert!(StoredRecord::<CapturePayload>::from_json(b"[]").is_err());
    }

    #[test]
    fn origin_observations_change_record_identity_without_changing_artifact_identity() {
        let original = record();
        let mut changed = value();
        changed["payload"]["source_kind"] = json!("AI");
        changed["payload"]["source_kind_basis"] = json!("DECLARED");
        changed["payload"]["origin_claims"] = json!([claim()]);
        let changed =
            RecordEnvelope::<CapturePayload>::from_json(&serde_json::to_vec(&changed).unwrap())
                .unwrap();
        assert_ne!(original.digest().unwrap(), changed.digest().unwrap());
        assert_eq!(
            original.payload().artifact_hash(),
            changed.payload().artifact_hash()
        );
        changed.payload().verify_manifest(&manifest()).unwrap();
    }

    #[test]
    fn unknown_origin_and_unstable_captures_remain_recordable() {
        for stability in [
            SourceStability::Stable,
            SourceStability::Changed,
            SourceStability::Unknown,
        ] {
            let mut v = value();
            v["payload"]["source_stability"] = json!(stability);
            let record =
                RecordEnvelope::<CapturePayload>::from_json(&serde_json::to_vec(&v).unwrap())
                    .unwrap();
            assert_eq!(record.payload().source_kind(), SourceKind::Unknown);
            assert_eq!(
                record.payload().require_stable().is_ok(),
                stability == SourceStability::Stable
            );
            StoredRecord::new(record).unwrap();
        }
    }

    #[test]
    fn verified_claim_requires_both_method_and_evidence() {
        for method in [None, Some("".into()), Some("  \n".into())] {
            assert!(
                OriginClaim::new(
                    "origin".into(),
                    "value".into(),
                    ClaimBasis::Verified,
                    method,
                    vec![reference(8)]
                )
                .is_err()
            );
        }
        assert!(
            OriginClaim::new(
                "origin".into(),
                "value".into(),
                ClaimBasis::Verified,
                Some("signed-source".into()),
                vec![]
            )
            .is_err()
        );
        let c = OriginClaim::new(
            "origin".into(),
            "value".into(),
            ClaimBasis::Verified,
            Some("signed-source".into()),
            vec![reference(8)],
        )
        .unwrap();
        assert_eq!(
            decode_json::<OriginClaim>(&serde_json::to_vec(&c).unwrap()).unwrap(),
            c
        );
        for basis in [ClaimBasis::Declared, ClaimBasis::Observed] {
            OriginClaim::new("origin".into(), "value".into(), basis, None, vec![]).unwrap();
        }
    }

    #[test]
    fn null_and_empty_observation_text_remain_distinct() {
        let null = GitObservation::new(None, WorktreeState::Unknown, None);
        let empty = GitObservation::new(
            Some(String::new()),
            WorktreeState::Unknown,
            Some(String::new()),
        );
        assert_ne!(
            serde_json::to_vec(&null).unwrap(),
            serde_json::to_vec(&empty).unwrap()
        );
        assert_eq!(
            decode_json::<GitObservation>(&serde_json::to_vec(&empty).unwrap()).unwrap(),
            empty
        );
        let mut c = claim();
        let before = serde_json::to_vec(&c).unwrap();
        c.method = Some(String::new());
        assert_ne!(before, serde_json::to_vec(&c).unwrap());
    }

    #[test]
    fn native_git_ids_are_preserved_as_observations() {
        for commit in ["a".repeat(40), "b".repeat(64)] {
            let observation = GitObservation::new(
                Some(commit.clone()),
                WorktreeState::Dirty,
                Some("source".into()),
            );
            let decoded: GitObservation =
                decode_json(&serde_json::to_vec(&observation).unwrap()).unwrap();
            assert_eq!(decoded.commit_id(), Some(commit.as_str()));
            let mut body = record();
            body.payload.git = Some(decoded);
            assert_ne!(body.digest().unwrap(), record().digest().unwrap());
            assert_eq!(body.payload.artifact_hash, record().payload.artifact_hash);
        }
    }

    #[test]
    fn manifest_verification_checks_hash_and_exact_included_inventory() {
        let path = "main.rs".parse().unwrap();
        let manifest =
            ArtifactManifest::new(vec![Entry::from_bytes(path, b"fn main() {}", false)]).unwrap();
        let item = InventoryItem::new(
            "main.rs".parse().unwrap(),
            InventoryDisposition::Included,
            None,
        )
        .unwrap();
        let mut capture = payload();
        capture.artifact_hash = manifest.digest().unwrap();
        assert!(capture.verify_manifest(&manifest).is_err());
        capture.inventory = CaptureInventory::new(vec![item]).unwrap();
        capture.verify_manifest(&manifest).unwrap();
        let other = ArtifactManifest::new(vec![Entry::from_bytes(
            "main.rs".parse().unwrap(),
            b"changed",
            false,
        )])
        .unwrap();
        assert!(capture.verify_manifest(&other).is_err());
    }

    #[test]
    fn exclusions_are_recorded_without_claiming_their_bytes() {
        let excluded = InventoryItem::new(
            "private.txt".parse().unwrap(),
            InventoryDisposition::Excluded,
            Some(BuiltinReason::ScopeDenied.into()),
        )
        .unwrap();
        let mut body = record();
        body.payload.inventory = CaptureInventory::new(vec![excluded]).unwrap();
        body.payload.verify_manifest(&manifest()).unwrap();
        assert_ne!(body.digest().unwrap(), record().digest().unwrap());
        assert_eq!(body.payload.artifact_hash, record().payload.artifact_hash);
    }

    #[test]
    fn capture_reuses_inventory_path_order_and_reason_validation() {
        let included = |path| json!({"path":path,"disposition":"INCLUDED","reason_code":null});
        for items in [
            json!([included("b"), included("a")]),
            json!([included("a"), included("a")]),
            json!([included("../unsafe")]),
            json!([{"path":"a","disposition":"EXCLUDED","reason_code":null}]),
        ] {
            let mut v = value();
            v["payload"]["inventory"] = items;
            reject(&v);
        }
    }

    #[test]
    fn claim_and_reference_array_order_is_preserved_in_identity() {
        let mut a = claim();
        a.evidence_refs = vec![reference(9), reference(8)];
        let mut b = claim();
        b.claim = "second".into();
        let mut body = record();
        body.payload.origin_claims = vec![a.clone(), b.clone()];
        let hash = body.digest().unwrap();
        let decoded =
            RecordEnvelope::<CapturePayload>::from_json(&serde_json::to_vec(&body).unwrap())
                .unwrap();
        assert_eq!(decoded.payload().origin_claims(), &[a, b]);
        body.payload.origin_claims.reverse();
        assert_ne!(hash, body.digest().unwrap());
        body.payload.origin_claims.reverse();
        body.payload.origin_claims[0].evidence_refs.reverse();
        assert_ne!(hash, body.digest().unwrap());
    }

    #[test]
    fn duplicate_or_conflicting_evidence_bindings_are_rejected() {
        assert!(
            OriginClaim::new(
                "a".into(),
                "b".into(),
                ClaimBasis::Declared,
                None,
                vec![reference(8), reference(8)]
            )
            .is_err()
        );
        let mut a = claim();
        a.evidence_refs = vec![reference(8)];
        let mut b = a.clone();
        b.claim = "another claim".into();
        let mut capture = payload();
        capture.origin_claims = vec![a, b];
        capture.validate().unwrap();
        capture.origin_claims[1].evidence_refs[0].record_hash = Digest::of_bytes(b"changed");
        assert!(capture.validate().is_err());
        let mut v = value();
        v["payload"] = json!(capture);
        reject(&v);
    }

    #[test]
    fn self_references_are_rejected_in_corrections_and_origin_evidence() {
        let self_ref = RecordRef {
            record_id: id(2),
            record_hash: Digest::of_bytes(b"self"),
        };
        assert!(RecordEnvelope::new(id(2), run(), timestamp(), Some(self_ref), payload()).is_err());
        let mut capture = payload();
        let mut c = claim();
        c.evidence_refs = vec![self_ref];
        capture.origin_claims = vec![c];
        assert!(RecordEnvelope::new(id(2), run(), timestamp(), None, capture).is_err());
    }

    #[test]
    fn correction_binds_predecessor_without_mutating_original_record() {
        let previous = stored();
        let original_bytes = serde_json::to_vec(&previous).unwrap();
        let mut capture = payload();
        capture.source_kind = SourceKind::Ai;
        capture.source_kind_basis = SourceKindBasis::Declared;
        let correction = RecordEnvelope::new(
            id(3),
            run(),
            timestamp(),
            Some(previous.reference()),
            capture,
        )
        .unwrap();
        correction.verify_supersedes(Some(&previous)).unwrap();
        assert!(correction.verify_supersedes(None).is_err());
        assert_ne!(correction.digest().unwrap(), previous.record_hash());
        assert_eq!(serde_json::to_vec(&previous).unwrap(), original_bytes);
        record().verify_supersedes(None).unwrap();
        assert!(record().verify_supersedes(Some(&previous)).is_err());
    }

    #[test]
    fn reference_resolution_checks_both_binding_parts_run_and_stored_hash() {
        let record = stored();
        record.verify_reference(&record.reference(), run()).unwrap();
        let mut wrong = record.reference();
        wrong.record_id = id(4);
        assert!(record.verify_reference(&wrong, run()).is_err());
        wrong = record.reference();
        wrong.record_hash = Digest::of_bytes(b"other");
        assert!(record.verify_reference(&wrong, run()).is_err());
        assert!(
            record
                .verify_reference(&record.reference(), RunId::from_random_bytes([5; 16]))
                .is_err()
        );
        let mut tampered = record.clone();
        tampered.record.payload.source_kind = SourceKind::Human;
        assert!(
            tampered
                .verify_reference(&record.reference(), run())
                .is_err()
        );
    }

    #[test]
    fn correction_rejects_cross_run_or_conflicting_predecessor_evidence() {
        let previous = stored();
        let correction = RecordEnvelope::new(
            id(3),
            RunId::from_random_bytes([5; 16]),
            timestamp(),
            Some(previous.reference()),
            payload(),
        )
        .unwrap();
        assert!(correction.verify_supersedes(Some(&previous)).is_err());
        let mut c = claim();
        c.evidence_refs = vec![RecordRef {
            record_hash: Digest::of_bytes(b"different"),
            ..previous.reference()
        }];
        let mut capture = payload();
        capture.origin_claims = vec![c];
        assert!(
            RecordEnvelope::new(
                id(3),
                run(),
                timestamp(),
                Some(previous.reference()),
                capture
            )
            .is_err()
        );
    }
}
