//! Immutable run, capture, plan, decision, grant, and transformation evidence.
//!
//! Envelopes hash supported typed payloads after closed decoding and validation.
//! Observations and confidence do not establish authorship or grant authority.
//! Graph closure, authority, persistence, and live capture belong to adapters.

#![expect(
    dead_code,
    reason = "Record contracts retain constructors and accessors beyond current callers."
)]

use std::{collections::BTreeMap, fmt, marker::PhantomData};

pub use super::validation::{ValidationPlanPayload, ValidationReportPayload};

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, DeserializeOwned, MapAccess, Visitor},
};

use super::{
    artifact::{ArtifactManifest, CaptureInventory, Entry},
    error::ReasonCode,
    identity::{
        BlobRef, BlobRole, Digest, HashDomain, IdentityDocument, IdentityError, OperationId,
        ProposalId, RecordId, RecordRef, RelativePath, RunId, Timestamp, UInt, WireVersion,
        canonical_json, decode_json, document_digest,
    },
    lifecycle::RunMode,
    policy::{Action, CONFIGURATION_SCHEMA, PolicyConfiguration},
};

macro_rules! string_tags {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $wire:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, schemars::JsonSchema)]
        pub enum $name { $(#[schemars(rename=$wire)] $variant),+ }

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
string_tags! { IdentityStatus { Observed => "OBSERVED", Declared => "DECLARED", Unknown => "UNKNOWN" } }
string_tags! {
    FindingCategory {
        ExplicitMarker => "EXPLICIT_MARKER", Metadata => "METADATA",
        ProtectedNotice => "PROTECTED_NOTICE", SecretCandidate => "SECRET_CANDIDATE",
        Telemetry => "TELEMETRY", Dependency => "DEPENDENCY",
        Unsupported => "UNSUPPORTED", Unknown => "UNKNOWN",
    }
}
string_tags! { Confidence { Low => "LOW", Medium => "MEDIUM", High => "HIGH", Unscored => "UNSCORED" } }
string_tags! { EvidenceKind { Location => "LOCATION", Record => "RECORD", Rule => "RULE" } }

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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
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

/// Recorded detector/tool identity; missing details stay explicitly unknown.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct ComponentIdentity {
    name: String,
    version: Option<String>,
    binary_digest: Option<Digest>,
    identity_status: IdentityStatus,
}

impl ComponentIdentity {
    pub fn new(
        name: String,
        version: Option<String>,
        binary_digest: Option<Digest>,
        identity_status: IdentityStatus,
    ) -> Self {
        Self {
            name,
            version,
            binary_digest,
            identity_status,
        }
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }
    pub const fn binary_digest(&self) -> Option<Digest> {
        self.binary_digest
    }
    pub const fn identity_status(&self) -> IdentityStatus {
        self.identity_status
    }
}

impl<'de> Deserialize<'de> for ComponentIdentity {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            name: String,
            #[serde(deserialize_with = "required_nullable")]
            version: Option<String>,
            #[serde(deserialize_with = "required_nullable")]
            binary_digest: Option<Digest>,
            identity_status: IdentityStatus,
        }
        let f = deserialize_object::<D, Fields>(deserializer)?;
        Ok(Self::new(
            f.name,
            f.version,
            f.binary_digest,
            f.identity_status,
        ))
    }
}

/// Half-open byte offsets. Empty ranges, including a position at EOF, are valid;
/// offsets describe bytes rather than UTF-8 characters or source line numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct ByteRange {
    start: UInt,
    end_exclusive: UInt,
}

impl ByteRange {
    pub fn new(start: UInt, end_exclusive: UInt) -> Result<Self, IdentityError> {
        if start > end_exclusive {
            return Err(IdentityError::InvalidDocument(
                "byte range start exceeds its end",
            ));
        }
        Ok(Self {
            start,
            end_exclusive,
        })
    }
    pub const fn start(self) -> UInt {
        self.start
    }
    pub const fn end_exclusive(self) -> UInt {
        self.end_exclusive
    }
    pub fn verify_size(self, size_bytes: UInt) -> Result<(), IdentityError> {
        if self.end_exclusive > size_bytes {
            return Err(IdentityError::InvalidDocument(
                "byte range exceeds the captured file size",
            ));
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for ByteRange {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            start: UInt,
            end_exclusive: UInt,
        }
        let f = deserialize_object::<D, Fields>(deserializer)?;
        Self::new(f.start, f.end_exclusive).map_err(de::Error::custom)
    }
}

/// Artifact-wide (all null), path-scoped, or blob-scoped location. Byte ranges
/// require an exact blob hash; a path alone can also identify a directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct Location {
    path: Option<RelativePath>,
    file_blob_hash: Option<Digest>,
    byte_range: Option<ByteRange>,
}

impl Location {
    pub fn new(
        path: Option<RelativePath>,
        file_blob_hash: Option<Digest>,
        byte_range: Option<ByteRange>,
    ) -> Result<Self, IdentityError> {
        let location = Self {
            path,
            file_blob_hash,
            byte_range,
        };
        location.validate()?;
        Ok(location)
    }
    fn validate(&self) -> Result<(), IdentityError> {
        if self.byte_range.is_some() && self.file_blob_hash.is_none() {
            return Err(IdentityError::InvalidDocument(
                "byte ranges require an exact file blob hash",
            ));
        }
        Ok(())
    }
    pub fn path(&self) -> Option<&RelativePath> {
        self.path.as_ref()
    }
    pub const fn file_blob_hash(&self) -> Option<Digest> {
        self.file_blob_hash
    }
    pub const fn byte_range(&self) -> Option<ByteRange> {
        self.byte_range
    }

    /// Check membership, file identity, and declared bounds in a supplied
    /// manifest. This does not prove that its blobs are available or intact.
    pub fn verify_manifest(&self, manifest: &ArtifactManifest) -> Result<(), IdentityError> {
        let size = if let Some(path) = &self.path {
            match manifest.entry(path).ok_or(IdentityError::InvalidDocument(
                "location path is absent from the artifact",
            ))? {
                Entry::Directory { .. } => {
                    if self.file_blob_hash.is_some() {
                        return Err(IdentityError::InvalidDocument(
                            "a directory has no file blob or byte range",
                        ));
                    }
                    return Ok(());
                }
                Entry::File {
                    blob_hash,
                    size_bytes,
                    ..
                } => {
                    if self.file_blob_hash.is_some_and(|hash| hash != *blob_hash) {
                        return Err(IdentityError::InvalidDocument(
                            "location blob hash does not match its artifact path",
                        ));
                    }
                    *size_bytes
                }
            }
        } else if let Some(hash) = self.file_blob_hash {
            let mut sizes = manifest.entries().iter().filter_map(|entry| match entry {
                Entry::File {
                    blob_hash,
                    size_bytes,
                    ..
                } if *blob_hash == hash => Some(*size_bytes),
                _ => None,
            });
            let size = sizes.next().ok_or(IdentityError::InvalidDocument(
                "location blob is absent from the artifact",
            ))?;
            if sizes.any(|other| other != size) {
                return Err(IdentityError::InvalidDocument(
                    "artifact paths disagree on the size of the located blob",
                ));
            }
            size
        } else {
            return Ok(());
        };
        if let Some(range) = self.byte_range {
            range.verify_size(size)?;
        }
        Ok(())
    }

    /// Verify supplied exact bytes for a blob-bound location, including bounds.
    /// Manifest membership and declared blob sizes are separate checks.
    pub fn verify_blob(&self, bytes: Option<&[u8]>) -> Result<(), IdentityError> {
        let hash = self.file_blob_hash.ok_or(IdentityError::InvalidDocument(
            "location has no file blob binding",
        ))?;
        let bytes = bytes.ok_or(IdentityError::MissingBlob)?;
        if Digest::of_bytes(bytes) != hash {
            return Err(IdentityError::DigestMismatch);
        }
        if let Some(range) = self.byte_range {
            range.verify_size(UInt::new(bytes.len() as u64))?;
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for Location {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            #[serde(deserialize_with = "required_nullable")]
            path: Option<RelativePath>,
            #[serde(deserialize_with = "required_nullable")]
            file_blob_hash: Option<Digest>,
            #[serde(deserialize_with = "required_nullable")]
            byte_range: Option<ByteRange>,
        }
        let f = deserialize_object::<D, Fields>(deserializer)?;
        Self::new(f.path, f.file_blob_hash, f.byte_range).map_err(de::Error::custom)
    }
}

/// Exactly one selected locator is present. Record and rule resolution require
/// their respective evidence store and rule registry; a locator grants no rights.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct EvidenceLocator {
    kind: EvidenceKind,
    location: Option<Location>,
    record_ref: Option<RecordRef>,
    rule_id: Option<String>,
}

impl EvidenceLocator {
    pub fn for_location(location: Location) -> Self {
        Self {
            kind: EvidenceKind::Location,
            location: Some(location),
            record_ref: None,
            rule_id: None,
        }
    }
    pub fn for_record(record_ref: RecordRef) -> Self {
        Self {
            kind: EvidenceKind::Record,
            location: None,
            record_ref: Some(record_ref),
            rule_id: None,
        }
    }
    pub fn for_rule(rule_id: String) -> Self {
        Self {
            kind: EvidenceKind::Rule,
            location: None,
            record_ref: None,
            rule_id: Some(rule_id),
        }
    }
    fn validate(&self) -> Result<(), IdentityError> {
        match (self.kind, &self.location, &self.record_ref, &self.rule_id) {
            (EvidenceKind::Location, Some(location), None, None) => location.validate(),
            (EvidenceKind::Record, None, Some(_), None)
            | (EvidenceKind::Rule, None, None, Some(_)) => Ok(()),
            _ => Err(IdentityError::InvalidDocument(
                "exactly the selected evidence locator must be non-null",
            )),
        }
    }
    pub const fn kind(&self) -> EvidenceKind {
        self.kind
    }
    pub fn location(&self) -> Option<&Location> {
        self.location.as_ref()
    }
    pub const fn record_ref(&self) -> Option<RecordRef> {
        self.record_ref
    }
    pub fn rule_id(&self) -> Option<&str> {
        self.rule_id.as_deref()
    }
}

impl<'de> Deserialize<'de> for EvidenceLocator {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            kind: EvidenceKind,
            #[serde(deserialize_with = "required_nullable")]
            location: Option<Location>,
            #[serde(deserialize_with = "required_nullable")]
            record_ref: Option<RecordRef>,
            #[serde(deserialize_with = "required_nullable")]
            rule_id: Option<String>,
        }
        let f = deserialize_object::<D, Fields>(deserializer)?;
        let locator = Self {
            kind: f.kind,
            location: f.location,
            record_ref: f.record_ref,
            rule_id: f.rule_id,
        };
        locator.validate().map_err(de::Error::custom)?;
        Ok(locator)
    }
}

/// Explicit construction input; no finding field is inferred from confidence.
pub struct FindingData {
    pub artifact_hash: Digest,
    pub category: FindingCategory,
    pub location: Location,
    pub detector: ComponentIdentity,
    pub rule_id: Option<String>,
    pub confidence: Confidence,
    pub evidence: Vec<EvidenceLocator>,
    pub summary: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct FindingPayload {
    artifact_hash: Digest,
    category: FindingCategory,
    location: Location,
    detector: ComponentIdentity,
    rule_id: Option<String>,
    confidence: Confidence,
    evidence: Vec<EvidenceLocator>,
    summary: String,
}

impl FindingPayload {
    pub fn new(data: FindingData) -> Result<Self, IdentityError> {
        let finding = Self {
            artifact_hash: data.artifact_hash,
            category: data.category,
            location: data.location,
            detector: data.detector,
            rule_id: data.rule_id,
            confidence: data.confidence,
            evidence: data.evidence,
            summary: data.summary,
        };
        finding.validate()?;
        Ok(finding)
    }
    pub const fn artifact_hash(&self) -> Digest {
        self.artifact_hash
    }
    pub const fn category(&self) -> FindingCategory {
        self.category
    }
    pub fn location(&self) -> &Location {
        &self.location
    }
    pub fn detector(&self) -> &ComponentIdentity {
        &self.detector
    }
    pub fn rule_id(&self) -> Option<&str> {
        self.rule_id.as_deref()
    }
    pub const fn confidence(&self) -> Confidence {
        self.confidence
    }
    pub fn evidence(&self) -> &[EvidenceLocator] {
        &self.evidence
    }
    pub fn summary(&self) -> &str {
        &self.summary
    }

    /// Check the named artifact and every location, including supporting evidence.
    /// Record/rule locators and detector truth still need independent resolution.
    pub fn verify_locations(&self, manifest: &ArtifactManifest) -> Result<(), IdentityError> {
        if manifest.digest()? != self.artifact_hash {
            return Err(IdentityError::InvalidDocument(
                "finding artifact hash does not match the manifest",
            ));
        }
        self.location.verify_manifest(manifest)?;
        for location in self.evidence.iter().filter_map(EvidenceLocator::location) {
            location.verify_manifest(manifest)?;
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for FindingPayload {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            artifact_hash: Digest,
            category: FindingCategory,
            location: Location,
            detector: ComponentIdentity,
            #[serde(deserialize_with = "required_nullable")]
            rule_id: Option<String>,
            confidence: Confidence,
            evidence: Vec<EvidenceLocator>,
            summary: String,
        }
        let f = deserialize_object::<D, Fields>(deserializer)?;
        Self::new(FindingData {
            artifact_hash: f.artifact_hash,
            category: f.category,
            location: f.location,
            detector: f.detector,
            rule_id: f.rule_id,
            confidence: f.confidence,
            evidence: f.evidence,
            summary: f.summary,
        })
        .map_err(de::Error::custom)
    }
}

/// An immutable selected policy declaration, not a compiled or authorized policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct PolicyPayload {
    policy_id: String,
    policy_version: String,
    configuration_schema: String,
    configuration: PolicyConfiguration,
}

impl PolicyPayload {
    pub fn new(
        policy_id: String,
        policy_version: String,
        configuration: PolicyConfiguration,
    ) -> Result<Self, IdentityError> {
        let payload = Self {
            policy_id,
            policy_version,
            configuration_schema: CONFIGURATION_SCHEMA.to_owned(),
            configuration,
        };
        payload.validate()?;
        Ok(payload)
    }
    pub fn policy_id(&self) -> &str {
        &self.policy_id
    }
    pub fn policy_version(&self) -> &str {
        &self.policy_version
    }
    pub fn configuration_schema(&self) -> &str {
        &self.configuration_schema
    }
    pub fn configuration(&self) -> &PolicyConfiguration {
        &self.configuration
    }
}

impl<'de> Deserialize<'de> for PolicyPayload {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            policy_id: String,
            policy_version: String,
            configuration_schema: String,
            configuration: PolicyConfiguration,
        }
        let f: Fields = deserialize_object(deserializer)?;
        let payload = Self {
            policy_id: f.policy_id,
            policy_version: f.policy_version,
            configuration_schema: f.configuration_schema,
            configuration: f.configuration,
        };
        payload.validate().map_err(de::Error::custom)?;
        Ok(payload)
    }
}

/// Construction input; set-valued arrays are sorted before validation.
pub struct DecisionData {
    pub artifact_hash: Digest,
    pub plan_ref: Option<RecordRef>,
    pub proposal_ids: Vec<ProposalId>,
    pub finding_refs: Vec<RecordRef>,
    pub policy_ref: RecordRef,
    pub action: Action,
    pub matched_rule_ids: Vec<String>,
    pub reason_codes: Vec<ReasonCode>,
    pub explanation: String,
}

/// A policy disposition and its evidence. REMOVE does not authorize file deletion.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct DecisionPayload {
    artifact_hash: Digest,
    plan_ref: Option<RecordRef>,
    proposal_ids: Vec<ProposalId>,
    finding_refs: Vec<RecordRef>,
    policy_ref: RecordRef,
    action: Action,
    matched_rule_ids: Vec<String>,
    reason_codes: Vec<ReasonCode>,
    explanation: String,
}
impl DecisionPayload {
    pub fn new(mut data: DecisionData) -> Result<Self, IdentityError> {
        data.proposal_ids.sort();
        data.finding_refs.sort_by_key(|r| r.record_id);
        data.matched_rule_ids.sort();
        data.reason_codes.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        let payload = Self {
            artifact_hash: data.artifact_hash,
            plan_ref: data.plan_ref,
            proposal_ids: data.proposal_ids,
            finding_refs: data.finding_refs,
            policy_ref: data.policy_ref,
            action: data.action,
            matched_rule_ids: data.matched_rule_ids,
            reason_codes: data.reason_codes,
            explanation: data.explanation,
        };
        payload.validate()?;
        Ok(payload)
    }
    pub fn artifact_hash(&self) -> Digest {
        self.artifact_hash
    }
    pub fn plan_ref(&self) -> Option<RecordRef> {
        self.plan_ref
    }
    pub fn proposal_ids(&self) -> &[ProposalId] {
        &self.proposal_ids
    }
    pub fn finding_refs(&self) -> &[RecordRef] {
        &self.finding_refs
    }
    pub fn policy_ref(&self) -> RecordRef {
        self.policy_ref
    }
    pub fn action(&self) -> Action {
        self.action
    }
    pub fn matched_rule_ids(&self) -> &[String] {
        &self.matched_rule_ids
    }
    pub fn reason_codes(&self) -> &[ReasonCode] {
        &self.reason_codes
    }
    pub fn explanation(&self) -> &str {
        &self.explanation
    }
    pub fn verify_policy(
        &self,
        policy: &StoredRecord<PolicyPayload>,
        run_id: RunId,
    ) -> Result<(), IdentityError> {
        policy.verify_reference(&self.policy_ref, run_id)?;
        if self.matched_rule_ids.iter().any(|id| {
            !policy
                .record()
                .payload()
                .configuration()
                .rules
                .iter()
                .any(|r| &r.rule_id == id)
        }) {
            return Err(IdentityError::InvalidDocument(
                "decision rule is absent from its policy",
            ));
        }
        Ok(())
    }
    /// Exact supplied finding set only; plan/proposal graph resolution is separate.
    pub fn verify_findings(
        &self,
        findings: &[StoredRecord<FindingPayload>],
        run_id: RunId,
    ) -> Result<(), IdentityError> {
        if findings.len() != self.finding_refs.len() {
            return Err(IdentityError::InvalidDocument(
                "decision finding evidence is incomplete",
            ));
        }
        let supplied: BTreeMap<_, _> = findings
            .iter()
            .map(|f| (f.reference().record_id, f))
            .collect();
        if supplied.len() != findings.len() {
            return Err(IdentityError::InvalidDocument(
                "duplicate supplied finding record",
            ));
        }
        for reference in &self.finding_refs {
            let record =
                supplied
                    .get(&reference.record_id)
                    .ok_or(IdentityError::InvalidDocument(
                        "decision finding is missing",
                    ))?;
            record.verify_reference(reference, run_id)?;
            if record.record().payload().artifact_hash() != self.artifact_hash {
                return Err(IdentityError::DigestMismatch);
            }
        }
        Ok(())
    }
}
impl<'de> Deserialize<'de> for DecisionPayload {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            artifact_hash: Digest,
            #[serde(deserialize_with = "required_nullable")]
            plan_ref: Option<RecordRef>,
            proposal_ids: Vec<ProposalId>,
            finding_refs: Vec<RecordRef>,
            policy_ref: RecordRef,
            action: Action,
            matched_rule_ids: Vec<String>,
            reason_codes: Vec<ReasonCode>,
            explanation: String,
        }
        let f: Fields = deserialize_object(d)?;
        // Wire decoding verifies order; it must not silently repair evidence.
        let value = Self {
            artifact_hash: f.artifact_hash,
            plan_ref: f.plan_ref,
            proposal_ids: f.proposal_ids,
            finding_refs: f.finding_refs,
            policy_ref: f.policy_ref,
            action: f.action,
            matched_rule_ids: f.matched_rule_ids,
            reason_codes: f.reason_codes,
            explanation: f.explanation,
        };
        value.validate().map_err(de::Error::custom)?;
        Ok(value)
    }
}

// Public construction values are validated at decoding and record/hash boundaries.
macro_rules! flow_object {
    ($name:ident { $($(#[$attr:meta])* $field:ident:$ty:ty),+ $(,)? })=>{
        #[derive(Clone,Debug,PartialEq,Eq,Serialize, schemars::JsonSchema)]
        pub struct $name { $($(#[$attr])* pub $field:$ty),+ }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D:Deserializer<'de>>(d:D)->Result<Self,D::Error>{
                #[derive(Deserialize)] #[serde(deny_unknown_fields)]
                struct Fields { $($(#[$attr])* $field:$ty),+ }
                let f:Fields=deserialize_object(d)?;
                let value=Self{$($field:f.$field),+};value.validate().map_err(de::Error::custom)?;Ok(value)
            }
        }
    };
}
string_tags!(ActorKind{Human=>"HUMAN",Application=>"APPLICATION"});
string_tags!(ActorBasis{Declared=>"DECLARED",LocalSession=>"LOCAL_SESSION"});
string_tags!(ProposalAction{Remove=>"REMOVE",Transform=>"TRANSFORM"});
string_tags!(GrantKind{Run=>"RUN",Change=>"CHANGE",Export=>"EXPORT"});
string_tags!(AuthorityAction{ReadSource=>"READ_SOURCE",SendModelContext=>"SEND_MODEL_CONTEXT",RunChecks=>"RUN_CHECKS",ApplyChanges=>"APPLY_CHANGES",Export=>"EXPORT"});
string_tags!(TransformationOutcome{Applied=>"APPLIED",Rejected=>"REJECTED",Failed=>"FAILED",Uncertain=>"UNCERTAIN"});
string_tags!(RecoveryDisposition{NoEffect=>"NO_EFFECT",OrphanStaging=>"ORPHAN_STAGING",PublishedConfirmed=>"PUBLISHED_CONFIRMED",Unknown=>"UNKNOWN"});
string_tags!(RecoveryAction{RestartRequired=>"RESTART_REQUIRED",ReconciledExport=>"RECONCILED_EXPORT"});
impl AuthorityAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadSource => "READ_SOURCE",
            Self::SendModelContext => "SEND_MODEL_CONTEXT",
            Self::RunChecks => "RUN_CHECKS",
            Self::ApplyChanges => "APPLY_CHANGES",
            Self::Export => "EXPORT",
        }
    }
}

flow_object!(Actor{kind:ActorKind,subject:String,identity_basis:ActorBasis,#[serde(deserialize_with="required_nullable")] session_label:Option<String>});
flow_object!(PathSelector{include:Vec<String>,exclude:Vec<String>});
flow_object!(RunLimits {
    max_files: UInt,
    max_input_bytes: UInt,
    max_context_tokens: UInt,
    max_model_calls: UInt,
    max_repair_attempts: UInt,
    max_tool_output_bytes: UInt,
    max_tool_runtime_ms: UInt,
    deadline_at: Timestamp
});
flow_object!(RunPayload{mode:RunMode,#[serde(deserialize_with="required_nullable")] predecessor_run_id:Option<RunId>,source_label:String,requested_scope:PathSelector,#[serde(deserialize_with="required_nullable")] requested_model_profile:Option<String>,policy_ref:RecordRef,limits:RunLimits,requested_by:Actor});
flow_object!(Proposal{proposal_id:ProposalId,action:ProposalAction,path:RelativePath,before_blob_hash:Digest,replacement:BlobRef,after_blob_hash:Digest,finding_refs:Vec<RecordRef>,#[serde(deserialize_with="required_nullable")] refactor_request:Option<String>,#[serde(deserialize_with="required_nullable")] intended_behavior_change:Option<String>});
flow_object!(PlanPayload{#[serde(deserialize_with="required_nullable")] previous_plan_ref:Option<RecordRef>,input_artifact_hash:Digest,expected_output_artifact_hash:Digest,policy_ref:RecordRef,proposals:Vec<Proposal>,model_call_refs:Vec<RecordRef>,limitations:Vec<String>});
flow_object!(GrantBindings{#[serde(deserialize_with="required_nullable")] artifact_hash:Option<Digest>,#[serde(deserialize_with="required_nullable")] plan_ref:Option<RecordRef>,#[serde(deserialize_with="required_nullable")] review_ref:Option<RecordRef>,#[serde(deserialize_with="required_nullable")] export_profile:Option<String>,#[serde(deserialize_with="required_nullable")] destination_token:Option<String>});
flow_object!(AuthorizationPayload{grant_kind:GrantKind,actor:Actor,run_request_ref:RecordRef,policy_ref:RecordRef,decision_refs:Vec<RecordRef>,bindings:GrantBindings,permitted_actions:Vec<AuthorityAction>,#[serde(deserialize_with="required_nullable")] valid_until:Option<Timestamp>});
flow_object!(RevocationPayload {
    authorization_ref: RecordRef,
    actor: Actor,
    reason_code: ReasonCode
});
flow_object!(TransformationPayload{operation_id:OperationId,plan_ref:RecordRef,authorization_ref:RecordRef,input_artifact_hash:Digest,expected_output_artifact_hash:Digest,#[serde(deserialize_with="required_nullable")] actual_output_artifact_hash:Option<Digest>,outcome:TransformationOutcome,proposal_ids:Vec<ProposalId>,applier:ComponentIdentity,#[serde(deserialize_with="required_nullable")] error_code:Option<ReasonCode>});

// Recovery records observations only; they never authorize replay of an effect.
flow_object!(RecoveryPayload {
    interrupted_operation_id: OperationId,
    intent_event_hash: Digest,
    #[serde(deserialize_with="required_nullable")] observed_artifact_hash: Option<Digest>,
    #[serde(deserialize_with="required_nullable")] receipt_ref: Option<RecordRef>,
    disposition: RecoveryDisposition,
    action: RecoveryAction,
    reason_code: ReasonCode
});
impl RecoveryPayload {
    pub fn validate(&self) -> Result<(), IdentityError> {
        match (self.disposition, self.action) {
            (RecoveryDisposition::PublishedConfirmed, RecoveryAction::ReconciledExport)
                if self.observed_artifact_hash.is_some() && self.receipt_ref.is_some() =>
            {
                Ok(())
            }
            (
                RecoveryDisposition::NoEffect
                | RecoveryDisposition::OrphanStaging
                | RecoveryDisposition::Unknown,
                RecoveryAction::RestartRequired,
            ) if self.receipt_ref.is_none() => Ok(()),
            _ => Err(flow_invalid(
                "recovery disposition, action and receipt disagree",
            )),
        }
    }
}

fn flow_invalid(message: &'static str) -> IdentityError {
    IdentityError::InvalidDocument(message)
}
fn unique_refs(refs: &[RecordRef]) -> Result<(), IdentityError> {
    if refs.windows(2).any(|w| w[0].record_id >= w[1].record_id) {
        return Err(flow_invalid("reference sets must be sorted and unique"));
    }
    Ok(())
}
fn consistent_refs<'a>(refs: impl Iterator<Item = &'a RecordRef>) -> Result<(), IdentityError> {
    let mut seen = BTreeMap::new();
    for r in refs {
        if seen
            .insert(r.record_id, r.record_hash)
            .is_some_and(|h| h != r.record_hash)
        {
            return Err(flow_invalid("conflicting immutable record binding"));
        }
    }
    Ok(())
}
impl Actor {
    pub fn validate(&self) -> Result<(), IdentityError> {
        if self.subject.trim().is_empty()
            || self
                .session_label
                .as_ref()
                .is_some_and(|s| s.trim().is_empty())
        {
            return Err(flow_invalid("actor identity must not be blank"));
        }
        if self.identity_basis == ActorBasis::LocalSession && self.session_label.is_none() {
            return Err(flow_invalid("local actor requires a session label"));
        }
        Ok(())
    }
}
impl PathSelector {
    pub fn validate(&self) -> Result<(), IdentityError> {
        for pattern in self.include.iter().chain(&self.exclude) {
            Self::validate_pattern(pattern)?;
        }
        Ok(())
    }
    pub fn validate_pattern(pattern: &str) -> Result<(), IdentityError> {
        if pattern.is_empty()
            || pattern.starts_with('/')
            || pattern.as_bytes().get(1) == Some(&b':')
            || pattern
                .chars()
                .any(|c| matches!(c, '\0' | '\\' | '{' | '}' | '[' | ']' | '!'))
            || pattern
                .split('/')
                .any(|s| s.is_empty() || s == "." || s == ".." || (s.contains("**") && s != "**"))
        {
            return Err(flow_invalid("invalid source selector pattern"));
        }
        Ok(())
    }
}
impl RunLimits {
    pub fn validate(&self) -> Result<(), IdentityError> {
        Ok(())
    }
}
impl RunPayload {
    pub fn validate(&self) -> Result<(), IdentityError> {
        self.requested_scope.validate()?;
        self.requested_by.validate()?;
        self.limits.validate()
    }
}
impl Proposal {
    pub fn validate(&self) -> Result<(), IdentityError> {
        unique_refs(&self.finding_refs)?;
        if self.replacement.role != BlobRole::Replacement
            || self.after_blob_hash != self.replacement.digest
        {
            return Err(flow_invalid(
                "proposal replacement identity or role is invalid",
            ));
        }
        if self.finding_refs.is_empty()
            && self
                .refactor_request
                .as_ref()
                .is_none_or(|s| s.trim().is_empty())
        {
            return Err(flow_invalid(
                "proposal requires finding evidence or explicit refactor request",
            ));
        }
        if self
            .refactor_request
            .as_ref()
            .is_some_and(|s| s.trim().is_empty())
            || self.intended_behavior_change.is_some()
        {
            return Err(flow_invalid(
                "v0.1 proposals cannot request behavior changes",
            ));
        }
        Ok(())
    }
}
impl PlanPayload {
    pub fn validate(&self) -> Result<(), IdentityError> {
        unique_refs(&self.model_call_refs)?;
        let mut ids = std::collections::BTreeSet::new();
        let mut paths = std::collections::BTreeSet::new();
        for p in &self.proposals {
            p.validate()?;
            if !ids.insert(p.proposal_id) || !paths.insert(&p.path) {
                return Err(flow_invalid("duplicate proposal ID or path"));
            }
        }
        consistent_refs(self.references())
    }
}
impl GrantBindings {
    pub fn validate(&self) -> Result<(), IdentityError> {
        if self
            .export_profile
            .as_ref()
            .is_some_and(|s| s.trim().is_empty())
            || self
                .destination_token
                .as_ref()
                .is_some_and(|s| s.trim().is_empty())
        {
            return Err(flow_invalid("export bindings must not be blank"));
        }
        Ok(())
    }
}
impl AuthorizationPayload {
    pub fn validate(&self) -> Result<(), IdentityError> {
        self.actor.validate()?;
        self.bindings.validate()?;
        unique_refs(&self.decision_refs)?;
        if self.permitted_actions.is_empty()
            || self
                .permitted_actions
                .windows(2)
                .any(|w| w[0].as_str() >= w[1].as_str())
        {
            return Err(flow_invalid(
                "grant actions must be sorted, unique, and nonempty",
            ));
        }
        let b = &self.bindings;
        let shape = match self.grant_kind {
            GrantKind::Run => {
                b.artifact_hash.is_none()
                    && b.plan_ref.is_none()
                    && b.review_ref.is_none()
                    && b.export_profile.is_none()
                    && b.destination_token.is_none()
                    && !self.permitted_actions.contains(&AuthorityAction::Export)
            }
            GrantKind::Change => {
                b.artifact_hash.is_some()
                    && b.plan_ref.is_some()
                    && b.review_ref.is_none()
                    && b.export_profile.is_none()
                    && b.destination_token.is_none()
                    && self.permitted_actions == [AuthorityAction::ApplyChanges]
            }
            GrantKind::Export => {
                b.artifact_hash.is_some()
                    && b.plan_ref.is_none()
                    && b.review_ref.is_some()
                    && b.export_profile.is_some()
                    && b.destination_token.is_some()
                    && self.permitted_actions == [AuthorityAction::Export]
                    && self.actor.kind == ActorKind::Human
            }
        };
        if !shape {
            return Err(flow_invalid(
                "grant kind, bindings, or permitted actions disagree",
            ));
        }
        consistent_refs(self.references())
    }
}
impl RevocationPayload {
    pub fn validate(&self) -> Result<(), IdentityError> {
        self.actor.validate()
    }
}
impl TransformationPayload {
    pub fn validate(&self) -> Result<(), IdentityError> {
        if self.proposal_ids.windows(2).any(|w| w[0] >= w[1]) {
            return Err(flow_invalid(
                "transformation proposal IDs must be sorted and unique",
            ));
        }
        if self.outcome == TransformationOutcome::Applied
            && (self.actual_output_artifact_hash != Some(self.expected_output_artifact_hash)
                || self.error_code.is_some())
        {
            return Err(flow_invalid(
                "APPLIED requires exact expected output and no error",
            ));
        }
        consistent_refs(self.references())
    }
}

// Model observations and final review/publication records remain separate from grants.
string_tags!(ModelCallResult{ValidProposal=>"VALID_PROPOSAL",RejectedResponse=>"REJECTED_RESPONSE",Unavailable=>"UNAVAILABLE",Timeout=>"TIMEOUT",Error=>"ERROR"});
string_tags!(ReviewDecision{ApproveExport=>"APPROVE_EXPORT",Rework=>"REWORK",Reject=>"REJECT"});
string_tags!(AttachmentAvailability{Included=>"INCLUDED",LocalOnly=>"LOCAL_ONLY",Pruned=>"PRUNED"});
string_tags!(ExportStatus{ApprovedForExport=>"APPROVED_FOR_EXPORT"});
string_tags!(ExportDisposition{AcceptedUnderPolicy=>"ACCEPTED_UNDER_POLICY"});
string_tags!(RetentionReason{UserPurge=>"USER_PURGE",Expired=>"EXPIRED",OrphanCleanup=>"ORPHAN_CLEANUP"});
string_tags!(RetentionStatus{Planned=>"PLANNED",Completed=>"COMPLETED",Failed=>"FAILED"});
flow_object!(ModelCallPayload {
    call_id:OperationId, adapter:ComponentIdentity, model_name:String,
    #[serde(deserialize_with="required_nullable")] model_revision:Option<String>,
    #[serde(deserialize_with="required_nullable")] model_digest:Option<Digest>,
    identity_status:IdentityStatus, serving_profile:String, context_artifact_hash:Digest,
    context_paths:Vec<RelativePath>, request_template_version:String, started_at:Timestamp,
    duration_ms:UInt, result:ModelCallResult
});
flow_object!(ReviewPayload {
    artifact_hash:Digest, plan_ref:RecordRef, transformation_refs:Vec<RecordRef>,
    validation_refs:Vec<RecordRef>, disposition_refs:Vec<RecordRef>, policy_ref:RecordRef,
    reviewer:Actor, decision:ReviewDecision, limitations:Vec<String>
});
flow_object!(AttachmentEntry {
    blob: BlobRef,
    availability: AttachmentAvailability,
    required_for_verification: bool
});
flow_object!(ExportManifestPayload {
    run_ref:RecordRef, input_artifact_hash:Digest, output_artifact_hash:Digest,
    review_ref:RecordRef, export_authorization_ref:RecordRef,
    evidence_checkpoint:super::event::Checkpoint, records:Vec<RecordRef>, artifacts:Vec<Digest>,
    attachments:Vec<AttachmentEntry>, coverage:super::validation::Coverage,
    limitations:Vec<String>, status:ExportStatus
});
flow_object!(ExportReceiptPayload {
    operation_id: OperationId,
    manifest_ref: RecordRef,
    output_artifact_hash: Digest,
    destination_token: String,
    verified_at: Timestamp,
    publisher: Actor,
    disposition: ExportDisposition
});
flow_object!(RetentionPayload {
    operation_id:OperationId, actor:Actor, affected_record_refs:Vec<RecordRef>,
    affected_blob_hashes:Vec<Digest>, reason:RetentionReason, status:RetentionStatus,
    #[serde(deserialize_with="required_nullable")] effective_at:Option<Timestamp>
});
fn nonblank(value: &str) -> Result<(), IdentityError> {
    super::validation::nonblank(value)
}
impl ModelCallPayload {
    pub fn validate(&self) -> Result<(), IdentityError> {
        for v in [
            &self.model_name,
            &self.serving_profile,
            &self.request_template_version,
        ] {
            nonblank(v)?;
        }
        if let Some(revision) = &self.model_revision {
            nonblank(revision)?;
        }
        if self.context_paths.windows(2).any(|w| w[0] >= w[1])
            || self.context_paths.len() > 4
            || self.identity_status == IdentityStatus::Observed && self.model_digest.is_none()
        {
            return Err(flow_invalid(
                "invalid model observation identity or context inventory",
            ));
        }
        Ok(())
    }
}
impl ReviewPayload {
    pub fn validate(&self) -> Result<(), IdentityError> {
        self.reviewer.validate()?;
        if self.reviewer.kind != ActorKind::Human
            || self.reviewer.identity_basis != ActorBasis::LocalSession
        {
            return Err(flow_invalid(
                "review requires an explicit local human actor",
            ));
        }
        for refs in [
            &self.transformation_refs,
            &self.validation_refs,
            &self.disposition_refs,
        ] {
            unique_refs(refs)?;
        }
        if self.decision == ReviewDecision::ApproveExport
            && (self.transformation_refs.is_empty() || self.validation_refs.is_empty())
        {
            return Err(flow_invalid(
                "export approval requires transformation and validation evidence",
            ));
        }
        for l in &self.limitations {
            nonblank(l)?;
        }
        consistent_refs(self.references())
    }
}
impl AttachmentEntry {
    pub fn validate(&self) -> Result<(), IdentityError> {
        nonblank(&self.blob.media_type)?;
        if self.required_for_verification && self.availability != AttachmentAvailability::Included {
            return Err(flow_invalid(
                "required verification attachment must be included",
            ));
        }
        Ok(())
    }
}
impl ExportManifestPayload {
    pub fn validate(&self) -> Result<(), IdentityError> {
        unique_refs(&self.records)?;
        self.coverage.validate()?;
        if self.evidence_checkpoint.sequence().get() == 0
            || self.records.is_empty()
            || self.artifacts.windows(2).any(|w| w[0] >= w[1])
            || !self.artifacts.contains(&self.input_artifact_hash)
            || !self.artifacts.contains(&self.output_artifact_hash)
            || self.coverage.scope_artifact_hash != Some(self.output_artifact_hash)
            || [
                &self.run_ref,
                &self.review_ref,
                &self.export_authorization_ref,
            ]
            .iter()
            .any(|r| !self.records.contains(r))
            || self
                .attachments
                .windows(2)
                .any(|w| w[0].blob.digest >= w[1].blob.digest)
        {
            return Err(flow_invalid(
                "invalid export inventory, coverage or checkpoint",
            ));
        }
        for a in &self.attachments {
            a.validate()?;
        }
        for l in &self.limitations {
            nonblank(l)?;
        }
        consistent_refs(self.references())
    }
}
impl ExportReceiptPayload {
    pub fn validate(&self) -> Result<(), IdentityError> {
        self.publisher.validate()?;
        nonblank(&self.destination_token)
    }
}
impl RetentionPayload {
    pub fn validate(&self) -> Result<(), IdentityError> {
        self.actor.validate()?;
        unique_refs(&self.affected_record_refs)?;
        if self.affected_blob_hashes.is_empty()
            || self.affected_blob_hashes.windows(2).any(|w| w[0] >= w[1])
            || (self.status == RetentionStatus::Completed) != self.effective_at.is_some()
        {
            return Err(flow_invalid(
                "invalid retention inventory or completion time",
            ));
        }
        Ok(())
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

impl sealed::Sealed for FindingPayload {}

impl RecordPayload for FindingPayload {
    const RECORD_TYPE: RecordType = RecordType::Finding;

    fn validate(&self) -> Result<(), IdentityError> {
        self.location.validate()?;
        for locator in &self.evidence {
            locator.validate()?;
        }
        let mut bindings = BTreeMap::new();
        for reference in self.references() {
            if bindings
                .insert(reference.record_id, reference.record_hash)
                .is_some_and(|prior| prior != reference.record_hash)
            {
                return Err(IdentityError::InvalidDocument(
                    "finding evidence conflicts on an immutable record binding",
                ));
            }
        }
        Ok(())
    }

    fn references(&self) -> impl Iterator<Item = &RecordRef> {
        self.evidence
            .iter()
            .filter_map(|locator| locator.record_ref.as_ref())
    }
}

impl sealed::Sealed for PolicyPayload {}
impl RecordPayload for PolicyPayload {
    const RECORD_TYPE: RecordType = RecordType::Policy;
    fn validate(&self) -> Result<(), IdentityError> {
        if self.policy_id.trim().is_empty() || self.policy_version.trim().is_empty() {
            return Err(IdentityError::InvalidDocument(
                "policy identity must not be blank",
            ));
        }
        if self.configuration_schema != CONFIGURATION_SCHEMA {
            return Err(IdentityError::InvalidDocument(
                "unsupported policy configuration schema",
            ));
        }
        self.configuration.validate()
    }
    fn references(&self) -> impl Iterator<Item = &RecordRef> {
        self.configuration.inherited_policy_refs.iter()
    }
}

impl sealed::Sealed for DecisionPayload {}
impl RecordPayload for DecisionPayload {
    const RECORD_TYPE: RecordType = RecordType::Decision;
    fn validate(&self) -> Result<(), IdentityError> {
        if !self.proposal_ids.is_empty() && self.plan_ref.is_none() {
            return Err(IdentityError::InvalidDocument(
                "proposal decisions require an exact plan reference",
            ));
        }
        if self.proposal_ids.windows(2).any(|w| w[0] >= w[1])
            || self
                .finding_refs
                .windows(2)
                .any(|w| w[0].record_id >= w[1].record_id)
            || self.matched_rule_ids.windows(2).any(|w| w[0] >= w[1])
            || self
                .reason_codes
                .windows(2)
                .any(|w| w[0].as_str() >= w[1].as_str())
        {
            return Err(IdentityError::InvalidDocument(
                "decision sets must be unique and sorted",
            ));
        }
        if self.matched_rule_ids.iter().any(|id| id.trim().is_empty()) {
            return Err(IdentityError::InvalidDocument(
                "decision rule IDs must not be blank",
            ));
        }
        let mut bindings = BTreeMap::new();
        for reference in self.references() {
            if bindings
                .insert(reference.record_id, reference.record_hash)
                .is_some_and(|prior| prior != reference.record_hash)
            {
                return Err(IdentityError::InvalidDocument(
                    "decision references conflict on an immutable binding",
                ));
            }
        }
        Ok(())
    }
    fn references(&self) -> impl Iterator<Item = &RecordRef> {
        self.plan_ref
            .iter()
            .chain(self.finding_refs.iter())
            .chain(std::iter::once(&self.policy_ref))
    }
}

macro_rules! flow_payload {
    ($ty:ident,$tag:ident,$this:ident,$refs:expr) => {
        impl sealed::Sealed for $ty {}
        impl RecordPayload for $ty {
            const RECORD_TYPE: RecordType = RecordType::$tag;
            fn validate(&self) -> Result<(), IdentityError> {
                $ty::validate(self)
            }
            fn references(&self) -> impl Iterator<Item = &RecordRef> {
                let $this = self;
                $refs
            }
        }
    };
}
flow_payload!(RunPayload, Run, s, std::iter::once(&s.policy_ref));
flow_payload!(
    PlanPayload,
    Plan,
    s,
    s.previous_plan_ref
        .iter()
        .chain(std::iter::once(&s.policy_ref))
        .chain(s.proposals.iter().flat_map(|p| p.finding_refs.iter()))
        .chain(s.model_call_refs.iter())
);
flow_payload!(
    AuthorizationPayload,
    Authorization,
    s,
    std::iter::once(&s.run_request_ref)
        .chain(std::iter::once(&s.policy_ref))
        .chain(s.decision_refs.iter())
        .chain(s.bindings.plan_ref.iter())
        .chain(s.bindings.review_ref.iter())
);
flow_payload!(
    RevocationPayload,
    Revocation,
    s,
    std::iter::once(&s.authorization_ref)
);
flow_payload!(
    TransformationPayload,
    Transformation,
    s,
    std::iter::once(&s.plan_ref).chain(std::iter::once(&s.authorization_ref))
);
flow_payload!(RecoveryPayload, Recovery, s, s.receipt_ref.iter());

impl sealed::Sealed for ValidationPlanPayload {}
impl RecordPayload for ValidationPlanPayload {
    const RECORD_TYPE: RecordType = RecordType::ValidationPlan;
    fn validate(&self) -> Result<(), IdentityError> {
        ValidationPlanPayload::validate(self)
    }
    fn references(&self) -> impl Iterator<Item = &RecordRef> {
        std::iter::once(&self.policy_ref)
    }
}
impl sealed::Sealed for ValidationReportPayload {}
impl RecordPayload for ValidationReportPayload {
    const RECORD_TYPE: RecordType = RecordType::ValidationReport;
    fn validate(&self) -> Result<(), IdentityError> {
        ValidationReportPayload::validate(self)?;
        consistent_refs(self.references())
    }
    fn references(&self) -> impl Iterator<Item = &RecordRef> {
        std::iter::once(&self.validation_plan_ref)
            .chain(self.checks.iter().flat_map(|c| c.evidence_refs.iter()))
    }
}

flow_payload!(
    ModelCallPayload,
    ModelCall,
    _s,
    std::iter::empty::<&RecordRef>()
);
flow_payload!(
    ReviewPayload,
    Review,
    s,
    std::iter::once(&s.plan_ref)
        .chain(s.transformation_refs.iter())
        .chain(s.validation_refs.iter())
        .chain(s.disposition_refs.iter())
        .chain(std::iter::once(&s.policy_ref))
);
flow_payload!(
    ExportManifestPayload,
    ExportManifest,
    s,
    std::iter::once(&s.run_ref)
        .chain(std::iter::once(&s.review_ref))
        .chain(std::iter::once(&s.export_authorization_ref))
        .chain(s.records.iter())
);
flow_payload!(
    ExportReceiptPayload,
    ExportReceipt,
    s,
    std::iter::once(&s.manifest_ref)
);
flow_payload!(
    RetentionPayload,
    Retention,
    s,
    s.affected_record_refs.iter()
);

/// A closed envelope whose tag is fixed by its payload type. CAPTURE remains the
/// default; other implemented payloads select their own exact tags.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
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

    fn flow_wire<P: RecordPayload + PartialEq + std::fmt::Debug>(stored: StoredRecord<P>) {
        let bytes = serde_json::to_vec(&stored).unwrap();
        assert_eq!(StoredRecord::<P>::from_json(&bytes).unwrap(), stored);
        let original = serde_json::to_value(stored.record()).unwrap();
        fn paths(v: &Value, p: &str, out: &mut Vec<String>) {
            match v {
                Value::Object(m) => {
                    out.push(p.to_owned());
                    for (k, v) in m {
                        paths(v, &format!("{p}/{k}"), out);
                    }
                }
                Value::Array(a) => {
                    for (i, v) in a.iter().enumerate() {
                        paths(v, &format!("{p}/{i}"), out);
                    }
                }
                _ => {}
            }
        }
        let mut pointers = vec![];
        paths(&original, "", &mut pointers);
        for path in pointers {
            let object = original.pointer(&path).unwrap().as_object().unwrap();
            for key in object.keys() {
                let mut v = original.clone();
                v.pointer_mut(&path)
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .remove(key);
                assert!(
                    RecordEnvelope::<P>::from_json(&serde_json::to_vec(&v).unwrap()).is_err(),
                    "missing {path}/{key}"
                );
            }
            let mut v = original.clone();
            v.pointer_mut(&path)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("extra".into(), json!(true));
            assert!(RecordEnvelope::<P>::from_json(&serde_json::to_vec(&v).unwrap()).is_err());
            let mut v = original.clone();
            *v.pointer_mut(&path).unwrap() = json!(object.values().collect::<Vec<_>>());
            assert!(RecordEnvelope::<P>::from_json(&serde_json::to_vec(&v).unwrap()).is_err());
        }
    }
    #[test]
    fn run_plan_grant_revocation_and_transformation_have_closed_required_wire_contracts() {
        use crate::wash::plan::tests::{Fixture, component, operation, record as r};
        let f = Fixture::new(false);
        flow_wire(f.run.clone());
        flow_wire(f.plan.clone());
        flow_wire(f.run_grant.clone());
        flow_wire(f.change_grant.clone());
        flow_wire(r(
            12,
            RevocationPayload {
                authorization_ref: f.change_grant.reference(),
                actor: f.session.clone(),
                reason_code: "CW_AUTH_REVOKED".parse().unwrap(),
            },
        ));
        flow_wire(r(
            13,
            TransformationPayload {
                operation_id: operation(14),
                plan_ref: f.plan.reference(),
                authorization_ref: f.change_grant.reference(),
                input_artifact_hash: f.input.digest().unwrap(),
                expected_output_artifact_hash: f.expected.digest().unwrap(),
                actual_output_artifact_hash: Some(f.expected.digest().unwrap()),
                outcome: TransformationOutcome::Applied,
                proposal_ids: vec![f.plan.record().payload().proposals[0].proposal_id],
                applier: component(),
                error_code: None,
            },
        ));
    }
    #[test]
    fn run_identity_must_equal_its_run_id() {
        use crate::wash::plan::tests::Fixture;
        let f = Fixture::new(false);
        assert!(
            RecordEnvelope::new(
                id(99),
                run(),
                timestamp(),
                None,
                f.run.record().payload().clone()
            )
            .is_err()
        );
    }
    #[test]
    fn model_actor_cannot_enter_authorization_evidence() {
        use crate::wash::plan::tests::Fixture;
        let f = Fixture::new(false);
        let mut v = json!(f.change_grant.record().payload());
        v["actor"]["kind"] = json!("AI");
        assert!(decode_json::<AuthorizationPayload>(&serde_json::to_vec(&v).unwrap()).is_err());
        v["actor"]["kind"] = json!("HUMAN");
        v["actor"]["identity_basis"] = json!("LOCAL_SESSION");
        v["actor"]["session_label"] = json!(null);
        assert!(decode_json::<AuthorizationPayload>(&serde_json::to_vec(&v).unwrap()).is_err());
    }

    #[test]
    fn new_flow_records_reject_duplicate_json_properties() {
        use crate::wash::plan::tests::Fixture;
        let f = Fixture::new(false);
        for value in [
            json!(f.run),
            json!(f.plan),
            json!(f.run_grant),
            json!(f.change_grant),
        ] {
            let text = value.to_string();
            let hash = &value["record_hash"];
            let needle = format!("\"record_hash\":{hash}");
            let duplicate = text.replacen(&needle, &format!("{needle},{needle}"), 1);
            assert_ne!(duplicate, text);
            assert!(decode_json::<Value>(duplicate.as_bytes()).is_err());
        }
    }
    #[test]
    fn grant_shapes_do_not_mix_run_change_and_export_authority() {
        use crate::wash::plan::tests::Fixture;
        let f = Fixture::new(false);
        let mut g = f.change_grant.record().payload().clone();
        g.grant_kind = GrantKind::Run;
        assert!(g.validate().is_err());
        g = f.run_grant.record().payload().clone();
        g.permitted_actions = vec![AuthorityAction::Export];
        assert!(g.validate().is_err());
        g = f.change_grant.record().payload().clone();
        g.bindings.destination_token = Some("destination".into());
        assert!(g.validate().is_err());
        g = f.run_grant.record().payload().clone();
        g.permitted_actions = vec![AuthorityAction::ReadSource, AuthorityAction::ReadSource];
        assert!(g.validate().is_err());
    }
    #[test]
    fn replacement_hash_role_and_proposal_evidence_are_semantic_constraints() {
        use crate::wash::plan::tests::Fixture;
        let f = Fixture::new(false);
        for slot in 0..3 {
            let mut p = f.plan.record().payload().proposals[0].clone();
            match slot {
                0 => p.after_blob_hash = Digest::of_bytes(b"other"),
                1 => p.replacement.role = BlobRole::Source,
                _ => p.finding_refs.clear(),
            }
            assert!(p.validate().is_err());
        }
    }
    #[test]
    fn applied_transformation_cannot_claim_an_unverified_or_different_output() {
        use crate::wash::plan::tests::{Fixture, component, operation};
        let f = Fixture::new(false);
        let mut p = TransformationPayload {
            operation_id: operation(14),
            plan_ref: f.plan.reference(),
            authorization_ref: f.change_grant.reference(),
            input_artifact_hash: f.input.digest().unwrap(),
            expected_output_artifact_hash: f.expected.digest().unwrap(),
            actual_output_artifact_hash: None,
            outcome: TransformationOutcome::Applied,
            proposal_ids: vec![],
            applier: component(),
            error_code: None,
        };
        assert!(p.validate().is_err());
        p.actual_output_artifact_hash = Some(Digest::of_bytes(b"wrong"));
        assert!(p.validate().is_err());
        p.actual_output_artifact_hash = Some(p.expected_output_artifact_hash);
        p.validate().unwrap();
        p.error_code = Some("CW_OPERATION_FAILED".parse().unwrap());
        assert!(p.validate().is_err());
        p.outcome = TransformationOutcome::Uncertain;
        p.validate().unwrap();
    }

    fn decision_data() -> DecisionData {
        DecisionData {
            artifact_hash: Digest::of_bytes(b"artifact"),
            plan_ref: None,
            proposal_ids: vec![],
            finding_refs: vec![],
            policy_ref: reference(9),
            action: Action::Preserve,
            matched_rule_ids: vec![],
            reason_codes: vec![BuiltinReason::ScopeDenied.into()],
            explanation: "Unmatched finding retained.".into(),
        }
    }
    fn decision_record() -> RecordEnvelope<DecisionPayload> {
        RecordEnvelope::new(
            id(6),
            run(),
            timestamp(),
            None,
            DecisionPayload::new(decision_data()).unwrap(),
        )
        .unwrap()
    }
    fn reject_decision(v: &Value) {
        let bytes = serde_json::to_vec(v).unwrap();
        assert!(RecordEnvelope::<DecisionPayload>::from_json(&bytes).is_err());
        assert!(document_digest::<RecordEnvelope<DecisionPayload>>(&bytes).is_err());
    }

    #[test]
    fn decision_round_trip_keeps_required_null_and_external_hash() {
        let r = decision_record();
        let stored = StoredRecord::new(r.clone()).unwrap();
        assert_eq!(
            StoredRecord::<DecisionPayload>::from_json(&serde_json::to_vec(&stored).unwrap())
                .unwrap(),
            stored
        );
        assert_eq!(r.payload().plan_ref(), None);
        assert!(r.payload().proposal_ids().is_empty());
        assert_eq!(r.record_type(), RecordType::Decision);
    }
    #[test]
    fn decision_record_hash_matches_independent_python_vector() {
        assert_eq!(
            decision_record().digest().unwrap().to_string(),
            "sha256:586687e3815215908ac938a22765d3588178374dec4027f4cf5e950036ca01a7"
        );
        assert_eq!(
            document_digest::<RecordEnvelope<DecisionPayload>>(
                &serde_json::to_vec_pretty(&decision_record()).unwrap()
            )
            .unwrap(),
            decision_record().digest().unwrap()
        );
    }
    #[test]
    fn every_decision_field_is_required_closed_and_object_only() {
        let original = json!(decision_record());
        for key in original["payload"].as_object().unwrap().keys() {
            let mut v = original.clone();
            v["payload"].as_object_mut().unwrap().remove(key);
            reject_decision(&v);
        }
        let mut v = original.clone();
        v["payload"]["unknown"] = json!(true);
        reject_decision(&v);
        for bad in [json!([]), json!([null]), json!(null), json!("decision")] {
            let mut v = original.clone();
            v["payload"] = bad;
            reject_decision(&v);
        }
        let mut v = original;
        v["payload"]["policy_ref"] = json!([id(9), reference(9).record_hash]);
        reject_decision(&v);
    }
    #[test]
    fn duplicate_decision_properties_and_nested_reference_keys_reject() {
        let mut d = decision_data();
        d.plan_ref = Some(reference(7));
        d.finding_refs = vec![reference(8)];
        let r = RecordEnvelope::new(
            id(6),
            run(),
            timestamp(),
            None,
            DecisionPayload::new(d).unwrap(),
        )
        .unwrap();
        let text = serde_json::to_string(&json!(r)).unwrap();
        for (key, value) in [
            ("action", json!("PRESERVE")),
            ("plan_ref", json!(reference(7))),
            ("policy_ref", json!(reference(9))),
            ("record_hash", json!(reference(8).record_hash)),
        ] {
            let needle = format!("{}:{}", json!(key), value);
            let changed = text.replacen(&needle, &format!("{needle},{needle}"), 1);
            assert_ne!(changed, text);
            assert!(RecordEnvelope::<DecisionPayload>::from_json(changed.as_bytes()).is_err());
        }
    }
    #[test]
    fn decision_constructor_sorts_sets_and_wire_rejects_unsorted_or_duplicate_values() {
        let mut d = decision_data();
        d.plan_ref = Some(reference(7));
        d.proposal_ids = vec![
            ProposalId::from_random_bytes([9; 16]),
            ProposalId::from_random_bytes([8; 16]),
        ];
        d.finding_refs = vec![reference(5), reference(4)];
        d.matched_rule_ids = vec!["z".into(), "a".into()];
        d.reason_codes = vec![
            BuiltinReason::ScopeDenied.into(),
            BuiltinReason::ProtectedContent.into(),
        ];
        let r = RecordEnvelope::new(
            id(6),
            run(),
            timestamp(),
            None,
            DecisionPayload::new(d).unwrap(),
        )
        .unwrap();
        assert_eq!(r.payload().matched_rule_ids(), &["a", "z"]);
        for key in [
            "proposal_ids",
            "finding_refs",
            "matched_rule_ids",
            "reason_codes",
        ] {
            let mut v = json!(r);
            v["payload"][key].as_array_mut().unwrap().reverse();
            reject_decision(&v);
            let mut v = json!(r);
            let a = v["payload"][key].as_array_mut().unwrap();
            a.push(a[0].clone());
            reject_decision(&v);
        }
    }
    #[test]
    fn proposal_decisions_require_a_plan_and_conflicting_reference_bindings_reject() {
        let mut d = decision_data();
        d.proposal_ids = vec![ProposalId::from_random_bytes([8; 16])];
        assert!(DecisionPayload::new(d).is_err());
        let mut d = decision_data();
        d.plan_ref = Some(RecordRef {
            record_hash: Digest::of_bytes(b"other"),
            ..reference(9)
        });
        assert!(DecisionPayload::new(d).is_err());
        let mut d = decision_data();
        d.finding_refs = vec![reference(6)];
        let payload = DecisionPayload::new(d).unwrap();
        assert!(RecordEnvelope::new(id(6), run(), timestamp(), None, payload).is_err());
    }
    #[test]
    fn decision_tags_reason_codes_and_ids_keep_typed_wire_contracts() {
        for (key, bad) in [
            ("action", json!({"REMOVE":null})),
            ("action", json!("ALLOW")),
            ("reason_codes", json!(["arbitrary reason"])),
            ("matched_rule_ids", json!([""])),
            ("proposal_ids", json!(["invalid"])),
        ] {
            let mut v = json!(decision_record());
            v["payload"][key] = bad;
            reject_decision(&v);
        }
        let bytes = serde_json::to_vec(&decision_record()).unwrap();
        assert!(RecordEnvelope::<CapturePayload>::from_json(&bytes).is_err());
        assert!(RecordEnvelope::<PolicyPayload>::from_json(&bytes).is_err());
        assert!(RecordEnvelope::<FindingPayload>::from_json(&bytes).is_err());
    }
    #[test]
    fn decision_digest_binds_action_reasons_explanation_policy_and_artifact() {
        let r = decision_record();
        for (path, value) in [
            ("/payload/action", json!("BLOCK")),
            ("/payload/explanation", json!("Changed")),
            ("/payload/reason_codes", json!(["CW_REVIEW_REQUIRED"])),
            ("/payload/matched_rule_ids", json!(["named"])),
            ("/payload/artifact_hash", json!(Digest::of_bytes(b"other"))),
            ("/payload/policy_ref", json!(reference(8))),
        ] {
            let mut v = json!(r);
            *v.pointer_mut(path).unwrap() = value;
            assert_ne!(
                document_digest::<RecordEnvelope<DecisionPayload>>(
                    &serde_json::to_vec(&v).unwrap()
                )
                .unwrap(),
                r.digest().unwrap()
            );
        }
        let mut v = json!(StoredRecord::new(r).unwrap());
        v["record"]["payload"]["action"] = json!("BLOCK");
        assert!(
            StoredRecord::<DecisionPayload>::from_json(&serde_json::to_vec(&v).unwrap()).is_err()
        );
    }
    #[test]
    fn decision_direct_policy_and_finding_verification_checks_all_bindings() {
        let policy = StoredRecord::new(policy_record()).unwrap();
        let finding = StoredRecord::new(finding_record()).unwrap();
        let mut d = decision_data();
        d.artifact_hash = finding.record().payload().artifact_hash();
        d.policy_ref = policy.reference();
        d.finding_refs = vec![finding.reference()];
        d.matched_rule_ids = vec!["remove-marker".into()];
        let payload = DecisionPayload::new(d).unwrap();
        payload.verify_policy(&policy, run()).unwrap();
        payload
            .verify_findings(std::slice::from_ref(&finding), run())
            .unwrap();
        assert!(payload.verify_findings(&[], run()).is_err());
        assert!(
            payload
                .verify_findings(&[finding.clone(), finding.clone()], run())
                .is_err()
        );
        assert!(
            payload
                .verify_findings(
                    std::slice::from_ref(&finding),
                    RunId::from_random_bytes([9; 16])
                )
                .is_err()
        );
        let mut bad = payload.clone();
        bad.artifact_hash = Digest::of_bytes(b"other");
        assert!(
            bad.verify_findings(std::slice::from_ref(&finding), run())
                .is_err()
        );
        bad = payload.clone();
        bad.matched_rule_ids = vec!["missing".into()];
        assert!(bad.verify_policy(&policy, run()).is_err());
    }
    #[test]
    fn decision_corrections_keep_history_and_same_type_run_checks() {
        let previous = StoredRecord::new(decision_record()).unwrap();
        let next = RecordEnvelope::new(
            id(7),
            run(),
            timestamp(),
            Some(previous.reference()),
            DecisionPayload::new(decision_data()).unwrap(),
        )
        .unwrap();
        next.verify_supersedes(Some(&previous)).unwrap();
        assert!(next.verify_supersedes(None).is_err());
        assert_eq!(previous.record_hash(), decision_record().digest().unwrap());
        assert_eq!(next.references().count(), 2);
    }

    fn policy_payload() -> PolicyPayload {
        PolicyPayload::new(
            "selected-policy".into(),
            "1".into(),
            super::super::policy::tests::configuration(),
        )
        .unwrap()
    }
    fn policy_record() -> RecordEnvelope<PolicyPayload> {
        RecordEnvelope::new(id(4), run(), timestamp(), None, policy_payload()).unwrap()
    }
    fn reject_policy(v: &Value) {
        let bytes = serde_json::to_vec(v).unwrap();
        assert!(RecordEnvelope::<PolicyPayload>::from_json(&bytes).is_err());
        assert!(document_digest::<RecordEnvelope<PolicyPayload>>(&bytes).is_err());
    }

    #[test]
    fn policy_record_round_trip_binds_exact_configuration_and_identity() {
        let r = policy_record();
        let stored = StoredRecord::new(r.clone()).unwrap();
        let decoded =
            StoredRecord::<PolicyPayload>::from_json(&serde_json::to_vec(&stored).unwrap())
                .unwrap();
        assert_eq!(decoded, stored);
        assert_eq!(r.record_type(), RecordType::Policy);
        assert_eq!(r.payload().policy_id(), "selected-policy");
        assert_eq!(r.payload().policy_version(), "1");
        assert_eq!(r.payload().configuration_schema(), CONFIGURATION_SCHEMA);
        assert_eq!(
            json!(r.payload().configuration()),
            super::super::policy::tests::fixture()
        );
    }
    #[test]
    fn policy_record_hash_matches_independent_python_sha256_vector() {
        assert_eq!(
            policy_record().digest().unwrap().to_string(),
            "sha256:1332af58d41c739b20bd75e6924d1c343592643bee0a93af5c00f19a9d2570c4"
        );
        assert_eq!(
            document_digest::<RecordEnvelope<PolicyPayload>>(
                &serde_json::to_vec_pretty(&policy_record()).unwrap()
            )
            .unwrap(),
            policy_record().digest().unwrap()
        );
    }
    #[test]
    fn policy_payload_is_closed_required_and_rejects_unsupported_configuration_schema() {
        let v = json!(policy_record());
        for key in [
            "policy_id",
            "policy_version",
            "configuration_schema",
            "configuration",
        ] {
            let mut bad = v.clone();
            bad["payload"].as_object_mut().unwrap().remove(key);
            reject_policy(&bad);
        }
        for (path, bad) in [
            (
                "/payload/configuration_schema",
                json!("codewash.policy/0.2.0"),
            ),
            ("/payload/policy_id", json!(" ")),
            ("/payload/policy_version", json!(null)),
            ("/payload/configuration", json!({})),
            ("/payload", json!([])),
        ] {
            let mut changed = v.clone();
            *changed.pointer_mut(path).unwrap() = bad;
            reject_policy(&changed);
        }
        let mut bad = v;
        bad["payload"]["extra"] = json!(true);
        reject_policy(&bad);
        let text = serde_json::to_string(&policy_record()).unwrap();
        let duplicate = text.replace(
            "\"policy_id\":\"selected-policy\"",
            "\"policy_id\":\"selected-policy\",\"policy_id\":\"selected-policy\"",
        );
        assert_ne!(duplicate, text);
        assert!(RecordEnvelope::<PolicyPayload>::from_json(duplicate.as_bytes()).is_err());
    }
    #[test]
    fn policy_record_cannot_be_decoded_or_hashed_as_other_payload_types() {
        let bytes = serde_json::to_vec(&policy_record()).unwrap();
        assert!(RecordEnvelope::<CapturePayload>::from_json(&bytes).is_err());
        assert!(RecordEnvelope::<FindingPayload>::from_json(&bytes).is_err());
        let mut v = json!(policy_record());
        v["record_type"] = json!("FINDING");
        reject_policy(&v);
        v["record_type"] = json!("CAPTURE");
        reject_policy(&v);
    }
    #[test]
    fn policy_record_hash_binds_restrictions_caps_profiles_rules_and_policy_names() {
        let r = policy_record();
        let original = json!(r);
        for (path, value) in [
            ("/payload/policy_id", json!("other")),
            ("/payload/policy_version", json!("2")),
            ("/payload/configuration/budget_caps/max_files", json!("1")),
            (
                "/payload/configuration/validation/optional_failure",
                json!("HUMAN_REVIEW"),
            ),
            (
                "/payload/configuration/execution/profile/digest",
                json!(Digest::of_bytes(b"other")),
            ),
            (
                "/payload/configuration/rules/0/reason_code",
                json!("PROFILE_OTHER"),
            ),
            ("/payload/configuration/protected_paths", json!(["a.rs"])),
        ] {
            let mut changed = original.clone();
            *changed.pointer_mut(path).unwrap() = value;
            assert_ne!(
                document_digest::<RecordEnvelope<PolicyPayload>>(
                    &serde_json::to_vec(&changed).unwrap()
                )
                .unwrap(),
                r.digest().unwrap()
            );
        }
    }
    #[test]
    fn policy_record_and_stored_hash_reject_invalid_or_tampered_configuration() {
        let mut config = super::super::policy::tests::configuration();
        config.execution.limits.memory_bytes = UInt::new(0);
        assert!(PolicyPayload::new("id".into(), "1".into(), config).is_err());
        let mut p = policy_payload();
        p.configuration.automation.automatic_rule_ids = vec!["missing".into()];
        assert!(RecordEnvelope::new(id(4), run(), timestamp(), None, p).is_err());
        let mut v = json!(StoredRecord::new(policy_record()).unwrap());
        v["record"]["payload"]["configuration"]["budget_caps"]["max_files"] = json!("1");
        assert!(
            StoredRecord::<PolicyPayload>::from_json(&serde_json::to_vec(&v).unwrap()).is_err()
        );
    }
    #[test]
    fn inherited_policy_refs_participate_in_immutable_envelope_bindings() {
        let mut p = policy_payload();
        p.configuration.inherited_policy_refs = vec![reference(8)];
        let r =
            RecordEnvelope::new(id(4), run(), timestamp(), Some(reference(9)), p.clone()).unwrap();
        assert_eq!(
            r.references().copied().collect::<Vec<_>>(),
            vec![reference(9), reference(8)]
        );
        p.configuration.inherited_policy_refs = vec![reference(4)];
        assert!(RecordEnvelope::new(id(4), run(), timestamp(), None, p.clone()).is_err());
        p.configuration.inherited_policy_refs = vec![reference(9)];
        let conflicting = RecordRef {
            record_hash: Digest::of_bytes(b"conflict"),
            ..reference(9)
        };
        assert!(RecordEnvelope::new(id(4), run(), timestamp(), Some(conflicting), p).is_err());
    }
    #[test]
    fn policy_corrections_and_direct_reference_checks_preserve_history() {
        let first = StoredRecord::new(policy_record()).unwrap();
        let correction = RecordEnvelope::new(
            id(5),
            run(),
            timestamp(),
            Some(first.reference()),
            policy_payload(),
        )
        .unwrap();
        correction.verify_supersedes(Some(&first)).unwrap();
        assert!(correction.verify_supersedes(None).is_err());
        first.verify_reference(&first.reference(), run()).unwrap();
        assert!(
            first
                .verify_reference(&first.reference(), RunId::from_random_bytes([9; 16]))
                .is_err()
        );
        assert!(
            first
                .verify_reference(
                    &RecordRef {
                        record_hash: Digest::of_bytes(b"bad"),
                        ..first.reference()
                    },
                    run()
                )
                .is_err()
        );
        assert_eq!(
            first.record().digest().unwrap(),
            policy_record().digest().unwrap()
        );
    }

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

    fn finding_manifest() -> ArtifactManifest {
        ArtifactManifest::new(vec![Entry::from_bytes(
            "sample.rs".parse().unwrap(),
            b"abc",
            false,
        )])
        .unwrap()
    }
    fn range(start: u64, end: u64) -> ByteRange {
        ByteRange::new(UInt::new(start), UInt::new(end)).unwrap()
    }
    fn location() -> Location {
        Location::new(
            Some("sample.rs".parse().unwrap()),
            Some(Digest::of_bytes(b"abc")),
            Some(range(0, 3)),
        )
        .unwrap()
    }
    fn finding() -> FindingPayload {
        FindingPayload::new(FindingData {
            artifact_hash: finding_manifest().digest().unwrap(),
            category: FindingCategory::ExplicitMarker,
            location: location(),
            detector: ComponentIdentity::new(
                "marker-detector".into(),
                None,
                None,
                IdentityStatus::Unknown,
            ),
            rule_id: None,
            confidence: Confidence::Unscored,
            evidence: vec![],
            summary: "Observed marker.".into(),
        })
        .unwrap()
    }
    fn finding_record() -> RecordEnvelope<FindingPayload> {
        RecordEnvelope::new(id(3), run(), timestamp(), None, finding()).unwrap()
    }
    fn reject_finding(value: &Value) {
        let bytes = serde_json::to_vec(value).unwrap();
        assert!(decode_json::<FindingPayload>(&bytes).is_err(), "{value}");
        let mut envelope = json!(finding_record());
        envelope["payload"] = value.clone();
        assert!(
            document_digest::<RecordEnvelope<FindingPayload>>(
                &serde_json::to_vec(&envelope).unwrap()
            )
            .is_err()
        );
    }
    fn reject_shape<T: DeserializeOwned>(value: &Value) {
        assert!(
            decode_json::<T>(&serde_json::to_vec(value).unwrap()).is_err(),
            "{value}"
        );
    }

    #[test]
    fn finding_tags_are_exact_closed_strings() {
        assert_tags(&[
            IdentityStatus::Observed,
            IdentityStatus::Declared,
            IdentityStatus::Unknown,
        ]);
        assert_tags(&[
            FindingCategory::ExplicitMarker,
            FindingCategory::Metadata,
            FindingCategory::ProtectedNotice,
            FindingCategory::SecretCandidate,
            FindingCategory::Telemetry,
            FindingCategory::Dependency,
            FindingCategory::Unsupported,
            FindingCategory::Unknown,
        ]);
        assert_tags(&[
            Confidence::Low,
            Confidence::Medium,
            Confidence::High,
            Confidence::Unscored,
        ]);
        assert_tags(&[
            EvidenceKind::Location,
            EvidenceKind::Record,
            EvidenceKind::Rule,
        ]);
    }

    #[test]
    fn finding_round_trip_preserves_exact_payload_and_envelope() {
        let record = finding_record();
        let value = json!(&record);
        assert_eq!(value["record_type"], "FINDING");
        assert_eq!(value["payload"].as_object().unwrap().len(), 8);
        assert_eq!(
            RecordEnvelope::<FindingPayload>::from_json(&serde_json::to_vec(&record).unwrap())
                .unwrap(),
            record
        );
        let stored = StoredRecord::new(record).unwrap();
        assert_eq!(
            StoredRecord::<FindingPayload>::from_json(&serde_json::to_vec(&stored).unwrap())
                .unwrap(),
            stored
        );
        stored
            .record()
            .payload()
            .verify_locations(&finding_manifest())
            .unwrap();
    }

    #[test]
    fn finding_payload_cannot_be_decoded_or_hashed_as_capture() {
        let bytes = serde_json::to_vec(&finding_record()).unwrap();
        assert!(RecordEnvelope::<CapturePayload>::from_json(&bytes).is_err());
        assert!(
            RecordEnvelope::<FindingPayload>::from_json(&serde_json::to_vec(&record()).unwrap())
                .is_err()
        );
        for kind in RECORD_TYPES {
            if kind == RecordType::Finding {
                continue;
            }
            let mut value = json!(finding_record());
            value["record_type"] = json!(kind);
            assert!(
                document_digest::<RecordEnvelope<FindingPayload>>(
                    &serde_json::to_vec(&value).unwrap()
                )
                .is_err()
            );
        }
    }

    #[test]
    fn every_finding_field_is_required_and_unknown_fields_are_rejected() {
        let original = json!(finding());
        for field in original.as_object().unwrap().keys() {
            let mut value = original.clone();
            value.as_object_mut().unwrap().remove(field);
            reject_finding(&value);
        }
        let mut value = original;
        value["action"] = json!("REMOVE");
        reject_finding(&value);
        for bad in [json!([]), json!(null), json!("finding")] {
            reject_finding(&bad);
        }
    }

    #[test]
    fn component_identity_fields_are_required_closed_and_string_typed() {
        let original = json!(finding().detector());
        for field in original.as_object().unwrap().keys() {
            let mut value = original.clone();
            value.as_object_mut().unwrap().remove(field);
            reject_shape::<ComponentIdentity>(&value);
        }
        for (field, bad) in [
            ("extra", json!(true)),
            ("name", json!(null)),
            ("version", json!(1)),
            ("binary_digest", json!("bad")),
            ("identity_status", json!("VERIFIED")),
        ] {
            let mut value = original.clone();
            value[field] = bad;
            reject_shape::<ComponentIdentity>(&value);
        }
        reject_shape::<ComponentIdentity>(&json!(["detector", null, null, "UNKNOWN"]));
    }

    #[test]
    fn partial_component_identity_remains_explicit_and_does_not_infer_observations() {
        for status in [
            IdentityStatus::Observed,
            IdentityStatus::Declared,
            IdentityStatus::Unknown,
        ] {
            let c = ComponentIdentity::new("detector".into(), None, None, status);
            assert_eq!(
                decode_json::<ComponentIdentity>(&serde_json::to_vec(&c).unwrap()).unwrap(),
                c
            );
        }
        let mut before = finding_record();
        let hash = before.digest().unwrap();
        before.payload.detector.version = Some(String::new());
        assert_ne!(hash, before.digest().unwrap());
        assert_eq!(
            before.payload.detector.identity_status(),
            IdentityStatus::Unknown
        );
    }

    #[test]
    fn locations_require_all_nullable_fields_and_closed_object_shape() {
        let original = json!(Location::new(None, None, None).unwrap());
        for field in original.as_object().unwrap().keys() {
            let mut value = original.clone();
            value.as_object_mut().unwrap().remove(field);
            reject_shape::<Location>(&value);
        }
        for (field, bad) in [
            ("path", json!("../outside")),
            ("file_blob_hash", json!("bad")),
            ("byte_range", json!(["0", "1"])),
            ("extra", json!(null)),
        ] {
            let mut value = original.clone();
            value[field] = bad;
            reject_shape::<Location>(&value);
        }
        reject_shape::<Location>(&json!([null, null, null]));
    }

    #[test]
    fn byte_ranges_reject_bad_order_numeric_spelling_and_array_objects() {
        assert!(ByteRange::new(UInt::new(4), UInt::new(3)).is_err());
        for bad in [
            json!({"start":"4","end_exclusive":"3"}),
            json!({"start":0,"end_exclusive":"3"}),
            json!({"start":"00","end_exclusive":"3"}),
            json!({"start":"0","end_exclusive":"18446744073709551616"}),
            json!({"start":"0"}),
            json!({"end_exclusive":"3"}),
            json!(["0", "3"]),
            json!({"start":"0","end_exclusive":"3","length":"3"}),
        ] {
            reject_shape::<ByteRange>(&bad);
        }
    }

    #[test]
    fn byte_range_bounds_include_empty_eof_and_do_not_overflow() {
        for (start, end, size, valid) in [
            (0, 0, 0, true),
            (0, 3, 3, true),
            (3, 3, 3, true),
            (3, 4, 3, false),
            (u64::MAX, u64::MAX, u64::MAX, true),
            (u64::MAX, u64::MAX, u64::MAX - 1, false),
        ] {
            assert_eq!(
                range(start, end).verify_size(UInt::new(size)).is_ok(),
                valid
            );
        }
        assert!(
            Location::new(Some("sample.rs".parse().unwrap()), None, Some(range(0, 1))).is_err()
        );
        assert!(Location::new(None, None, Some(range(0, 0))).is_err());
    }

    #[test]
    fn evidence_locator_requires_exactly_the_selected_non_null_field() {
        for kind in [
            EvidenceKind::Location,
            EvidenceKind::Record,
            EvidenceKind::Rule,
        ] {
            for mask in 0..8 {
                let value = json!({"kind":kind,
                    "location":if mask & 1 != 0 { json!(location()) } else { Value::Null },
                    "record_ref":if mask & 2 != 0 { json!(reference(8)) } else { Value::Null },
                    "rule_id":if mask & 4 != 0 { json!("marker-rule") } else { Value::Null }});
                let valid = matches!(
                    (kind, mask),
                    (EvidenceKind::Location, 1)
                        | (EvidenceKind::Record, 2)
                        | (EvidenceKind::Rule, 4)
                );
                assert_eq!(
                    decode_json::<EvidenceLocator>(&serde_json::to_vec(&value).unwrap()).is_ok(),
                    valid,
                    "{value}"
                );
            }
        }
    }

    #[test]
    fn evidence_locator_nullable_fields_are_required_and_constructor_shapes_round_trip() {
        for locator in [
            EvidenceLocator::for_location(location()),
            EvidenceLocator::for_record(reference(8)),
            EvidenceLocator::for_rule("marker-rule".into()),
        ] {
            let original = json!(&locator);
            assert_eq!(
                decode_json::<EvidenceLocator>(&serde_json::to_vec(&locator).unwrap()).unwrap(),
                locator
            );
            for field in original.as_object().unwrap().keys() {
                let mut value = original.clone();
                value.as_object_mut().unwrap().remove(field);
                reject_shape::<EvidenceLocator>(&value);
            }
            let mut value = original;
            value["extra"] = json!(true);
            reject_shape::<EvidenceLocator>(&value);
        }
        reject_shape::<EvidenceLocator>(&json!(["RULE", null, null, "rule"]));
    }

    #[test]
    fn duplicate_finding_fields_are_rejected_at_every_nested_level() {
        let mut f = finding();
        f.evidence = vec![EvidenceLocator::for_record(reference(8))];
        let text = serde_json::to_string(&f).unwrap();
        for (from, to) in [
            (
                "\"summary\":\"Observed marker.\"",
                "\"summary\":\"Observed marker.\",\"summary\":\"Observed marker.\"",
            ),
            ("\"version\":null", "\"version\":null,\"version\":null"),
            (
                "\"path\":\"sample.rs\"",
                "\"path\":\"sample.rs\",\"path\":\"sample.rs\"",
            ),
            ("\"start\":\"0\"", "\"start\":\"0\",\"start\":\"0\""),
            (
                "\"kind\":\"RECORD\"",
                "\"kind\":\"RECORD\",\"kind\":\"RECORD\"",
            ),
            ("\"rule_id\":null", "\"rule_id\":null,\"rule_id\":null"),
        ] {
            let changed = text.replace(from, to);
            assert_ne!(text, changed);
            assert!(decode_json::<FindingPayload>(changed.as_bytes()).is_err());
            assert!(serde_json::from_str::<FindingPayload>(&changed).is_err());
        }
    }

    #[test]
    fn locations_support_artifact_path_and_blob_scopes() {
        let manifest = finding_manifest();
        Location::new(None, None, None)
            .unwrap()
            .verify_manifest(&manifest)
            .unwrap();
        Location::new(Some("sample.rs".parse().unwrap()), None, None)
            .unwrap()
            .verify_manifest(&manifest)
            .unwrap();
        Location::new(None, Some(Digest::of_bytes(b"abc")), Some(range(0, 3)))
            .unwrap()
            .verify_manifest(&manifest)
            .unwrap();
        location().verify_manifest(&manifest).unwrap();
        let directories = ArtifactManifest::new(vec![Entry::Directory {
            path: "src".parse().unwrap(),
        }])
        .unwrap();
        Location::new(Some("src".parse().unwrap()), None, None)
            .unwrap()
            .verify_manifest(&directories)
            .unwrap();
    }

    #[test]
    fn location_manifest_checks_reject_absence_wrong_hash_directory_bytes_and_overrun() {
        let manifest = finding_manifest();
        for bad in [
            Location::new(Some("missing.rs".parse().unwrap()), None, None).unwrap(),
            Location::new(
                Some("sample.rs".parse().unwrap()),
                Some(Digest::of_bytes(b"different")),
                None,
            )
            .unwrap(),
            Location::new(None, Some(Digest::of_bytes(b"different")), None).unwrap(),
            Location::new(
                Some("sample.rs".parse().unwrap()),
                Some(Digest::of_bytes(b"abc")),
                Some(range(0, 4)),
            )
            .unwrap(),
        ] {
            assert!(bad.verify_manifest(&manifest).is_err());
        }
        let directories = ArtifactManifest::new(vec![Entry::Directory {
            path: "src".parse().unwrap(),
        }])
        .unwrap();
        assert!(
            Location::new(
                Some("src".parse().unwrap()),
                Some(Digest::of_bytes(b"")),
                None
            )
            .unwrap()
            .verify_manifest(&directories)
            .is_err()
        );
    }

    #[test]
    fn blob_scoped_location_handles_shared_bytes_but_rejects_conflicting_sizes() {
        let manifest = ArtifactManifest::new(vec![
            Entry::from_bytes("a".parse().unwrap(), b"abc", false),
            Entry::from_bytes("b".parse().unwrap(), b"abc", false),
        ])
        .unwrap();
        let location =
            Location::new(None, Some(Digest::of_bytes(b"abc")), Some(range(0, 3))).unwrap();
        location.verify_manifest(&manifest).unwrap();
        let conflicting = ArtifactManifest::new(vec![
            Entry::from_bytes("a".parse().unwrap(), b"abc", false),
            Entry::File {
                path: "b".parse().unwrap(),
                blob_hash: Digest::of_bytes(b"abc"),
                size_bytes: UInt::new(4),
                executable: false,
            },
        ])
        .unwrap();
        assert!(location.verify_manifest(&conflicting).is_err());
    }

    #[test]
    fn exact_blob_verification_distinguishes_missing_tampered_and_empty_bytes() {
        location().verify_blob(Some(b"abc")).unwrap();
        assert!(matches!(
            location().verify_blob(None),
            Err(IdentityError::MissingBlob)
        ));
        assert!(matches!(
            location().verify_blob(Some(b"abd")),
            Err(IdentityError::DigestMismatch)
        ));
        let empty = Location::new(None, Some(Digest::of_bytes(b"")), Some(range(0, 0))).unwrap();
        empty.verify_blob(Some(b"")).unwrap();
        assert!(empty.verify_blob(None).is_err());
        let overrun =
            Location::new(None, Some(Digest::of_bytes(b"abc")), Some(range(0, 4))).unwrap();
        assert!(overrun.verify_blob(Some(b"abc")).is_err());
        assert!(
            Location::new(None, None, None)
                .unwrap()
                .verify_blob(Some(b"abc"))
                .is_err()
        );
    }

    #[test]
    fn byte_locations_do_not_require_utf8_character_boundaries_or_text_files() {
        for bytes in ["é".as_bytes(), &[0xff, 0x00, 0xfe][..]] {
            let location =
                Location::new(None, Some(Digest::of_bytes(bytes)), Some(range(1, 2))).unwrap();
            location.verify_blob(Some(bytes)).unwrap();
        }
    }

    #[test]
    fn finding_verification_checks_artifact_and_secondary_evidence_locations() {
        let manifest = finding_manifest();
        let mut f = finding();
        f.verify_locations(&manifest).unwrap();
        let other = ArtifactManifest::new(vec![Entry::from_bytes(
            "sample.rs".parse().unwrap(),
            b"abd",
            false,
        )])
        .unwrap();
        assert!(f.verify_locations(&other).is_err());
        f.evidence.push(EvidenceLocator::for_location(
            Location::new(None, Some(Digest::of_bytes(b"abc")), Some(range(0, 4))).unwrap(),
        ));
        assert!(f.verify_locations(&manifest).is_err());
        f.evidence = vec![EvidenceLocator::for_location(location())];
        f.verify_locations(&manifest).unwrap();
    }

    #[test]
    fn finding_hash_matches_independent_sha256_vector() {
        // Python hashlib over the ASCII fixture and record-domain prefix.
        assert_eq!(
            finding_record().digest().unwrap().to_string(),
            "sha256:58b8aebd415b960c377bb09212deb460aa81269a37c9ae07b37b9668d01cd544"
        );
        let pretty = serde_json::to_vec_pretty(&json!(finding_record())).unwrap();
        assert_eq!(
            document_digest::<RecordEnvelope<FindingPayload>>(&pretty).unwrap(),
            finding_record().digest().unwrap()
        );
    }

    #[test]
    fn finding_hash_binds_detector_confidence_rule_location_and_summary() {
        let original = json!(finding_record());
        let hash = finding_record().digest().unwrap();
        for (path, replacement) in [
            ("/payload/detector/version", json!("1.0")),
            ("/payload/confidence", json!("HIGH")),
            ("/payload/rule_id", json!("marker-v1")),
            ("/payload/summary", json!("Changed summary")),
            ("/payload/location/byte_range/end_exclusive", json!("2")),
        ] {
            let mut value = original.clone();
            *value.pointer_mut(path).unwrap() = replacement;
            assert_ne!(
                document_digest::<RecordEnvelope<FindingPayload>>(
                    &serde_json::to_vec(&value).unwrap()
                )
                .unwrap(),
                hash
            );
        }
        let mut stored = json!(StoredRecord::new(finding_record()).unwrap());
        stored["record"]["payload"]["confidence"] = json!("HIGH");
        assert!(
            StoredRecord::<FindingPayload>::from_json(&serde_json::to_vec(&stored).unwrap())
                .is_err()
        );
    }

    #[test]
    fn evidence_order_and_unknown_observations_are_preserved() {
        let mut f = finding();
        f.category = FindingCategory::Unknown;
        f.evidence = vec![
            EvidenceLocator::for_rule("rule-b".into()),
            EvidenceLocator::for_record(reference(8)),
            EvidenceLocator::for_location(location()),
        ];
        let first = RecordEnvelope::new(id(3), run(), timestamp(), None, f.clone()).unwrap();
        let decoded =
            RecordEnvelope::<FindingPayload>::from_json(&serde_json::to_vec(&first).unwrap())
                .unwrap();
        assert_eq!(decoded.payload().evidence(), f.evidence());
        assert_eq!(decoded.payload().confidence(), Confidence::Unscored);
        f.evidence.reverse();
        assert_ne!(
            first.digest().unwrap(),
            RecordEnvelope::new(id(3), run(), timestamp(), None, f)
                .unwrap()
                .digest()
                .unwrap()
        );
    }

    #[test]
    fn finding_record_references_participate_in_envelope_integrity_checks() {
        let mut f = finding();
        f.evidence = vec![EvidenceLocator::for_record(reference(8))];
        let record =
            RecordEnvelope::new(id(3), run(), timestamp(), Some(reference(9)), f.clone()).unwrap();
        assert_eq!(
            record.references().copied().collect::<Vec<_>>(),
            vec![reference(9), reference(8)]
        );
        f.evidence.push(EvidenceLocator::for_record(RecordRef {
            record_hash: Digest::of_bytes(b"conflict"),
            ..reference(8)
        }));
        assert!(f.validate().is_err());
        f.evidence = vec![EvidenceLocator::for_record(reference(3))];
        assert!(RecordEnvelope::new(id(3), run(), timestamp(), None, f).is_err());
    }

    #[test]
    fn finding_corrections_and_stored_references_reuse_common_contract() {
        let previous = StoredRecord::new(finding_record()).unwrap();
        previous
            .verify_reference(&previous.reference(), run())
            .unwrap();
        let mut f = finding();
        f.summary = "Corrected observation".into();
        let correction =
            RecordEnvelope::new(id(4), run(), timestamp(), Some(previous.reference()), f).unwrap();
        correction.verify_supersedes(Some(&previous)).unwrap();
        assert_ne!(correction.digest().unwrap(), previous.record_hash());
        assert_eq!(previous.record().payload().summary(), "Observed marker.");
    }
    #[test]
    fn remaining_five_payloads_have_closed_required_wire_and_canonical_envelopes() {
        use crate::wash::plan::tests::{actor, component, operation, record as r};
        let hash = manifest().digest().unwrap();
        flow_wire(r(
            40,
            ModelCallPayload {
                call_id: operation(41),
                adapter: component(),
                model_name: "local".into(),
                model_revision: None,
                model_digest: Some(Digest::of_bytes(b"weights")),
                identity_status: IdentityStatus::Observed,
                serving_profile: "model@1".into(),
                context_artifact_hash: hash,
                context_paths: vec![],
                request_template_version: "0.1.0".into(),
                started_at: timestamp(),
                duration_ms: UInt::new(1),
                result: ModelCallResult::RejectedResponse,
            },
        ));
        flow_wire(r(
            42,
            ReviewPayload {
                artifact_hash: hash,
                plan_ref: reference(1),
                transformation_refs: vec![reference(2)],
                validation_refs: vec![reference(3)],
                disposition_refs: vec![],
                policy_ref: reference(4),
                reviewer: actor(),
                decision: ReviewDecision::ApproveExport,
                limitations: vec![],
            },
        ));
        let mut refs = vec![reference(1), reference(2), reference(3)];
        refs.sort_by_key(|r| r.record_id);
        flow_wire(r(
            43,
            ExportManifestPayload {
                run_ref: reference(1),
                input_artifact_hash: hash,
                output_artifact_hash: hash,
                review_ref: reference(2),
                export_authorization_ref: reference(3),
                evidence_checkpoint: super::super::event::Checkpoint::new(
                    UInt::new(1),
                    Digest::of_bytes(b"event"),
                )
                .unwrap(),
                records: refs,
                artifacts: vec![hash],
                attachments: vec![AttachmentEntry {
                    blob: BlobRef {
                        digest: Digest::of_bytes(b"data"),
                        size_bytes: UInt::new(4),
                        media_type: "application/json".into(),
                        role: BlobRole::Diagnostic,
                    },
                    availability: AttachmentAvailability::Included,
                    required_for_verification: true,
                }],
                coverage: super::super::validation::Coverage {
                    scope_artifact_hash: Some(hash),
                    included_paths: vec![],
                    excluded_items: vec![],
                    unsupported_items: vec![],
                    limitations: vec![],
                },
                limitations: vec![],
                status: ExportStatus::ApprovedForExport,
            },
        ));
        flow_wire(r(
            44,
            ExportReceiptPayload {
                operation_id: operation(45),
                manifest_ref: reference(1),
                output_artifact_hash: hash,
                destination_token: "opaque".into(),
                verified_at: timestamp(),
                publisher: actor(),
                disposition: ExportDisposition::AcceptedUnderPolicy,
            },
        ));
        flow_wire(r(
            46,
            RetentionPayload {
                operation_id: operation(47),
                actor: actor(),
                affected_record_refs: vec![reference(1)],
                affected_blob_hashes: vec![hash],
                reason: RetentionReason::Expired,
                status: RetentionStatus::Planned,
                effective_at: None,
            },
        ));
    }
    #[test]
    fn required_attachments_cannot_be_pruned_and_retention_completion_needs_effective_time() {
        use crate::wash::plan::tests::{actor, operation};
        let mut a = AttachmentEntry {
            blob: BlobRef {
                digest: Digest::of_bytes(b"x"),
                size_bytes: UInt::new(1),
                media_type: "application/json".into(),
                role: BlobRole::Diagnostic,
            },
            availability: AttachmentAvailability::Pruned,
            required_for_verification: true,
        };
        assert!(a.validate().is_err());
        a.required_for_verification = false;
        a.validate().unwrap();
        let mut p = RetentionPayload {
            operation_id: operation(1),
            actor: actor(),
            affected_record_refs: vec![],
            affected_blob_hashes: vec![Digest::of_bytes(b"x")],
            reason: RetentionReason::Expired,
            status: RetentionStatus::Completed,
            effective_at: None,
        };
        assert!(p.validate().is_err());
        p.effective_at = Some(timestamp());
        p.validate().unwrap();
        p.status = RetentionStatus::Planned;
        assert!(p.validate().is_err());
    }
}
