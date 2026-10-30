//! Immutable artifact manifests and the inventory describing capture coverage.
//!
//! Identity covers included paths, directories, bytes, and executable flags.
//! Origin claims, exclusions, and Git observations belong to separate evidence.
//! The workspace adapter must establish source stability and safe file types;
//! the export adapter must check destination collisions and metadata support.

#![expect(
    dead_code,
    reason = "Artifact contracts retain constructors and accessors beyond current callers."
)]

use std::{fmt, marker::PhantomData};

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, MapAccess, Visitor},
};

use super::{
    error::ReasonCode,
    identity::{
        Digest, HashDomain, IdentityDocument, IdentityError, RelativePath, UInt, WireVersion,
        canonical_json, decode_json, document_digest,
    },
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
    /// Preserve UTF-8 spelling and case; do not normalize path identity.
    PathProfile { Utf8RelativeV1 => "utf8-relative-v1" }
}

string_tags! {
    /// Ownership, timestamps, ACLs, links, and special files are outside this profile.
    MetadataProfile { ContentAndExecutableBitV1 => "content-and-executable-bit-v1" }
}

string_tags! {
    /// Whether a discovered path participates in the captured artifact.
    InventoryDisposition {
        Included => "INCLUDED",
        Excluded => "EXCLUDED",
        Unsupported => "UNSUPPORTED",
    }
}

// Derived structs may accept positional arrays. Enter their field validators
// through MapAccess so every object in the artifact wire format stays an object.
fn deserialize_object<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct ObjectVisitor<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
        type Value = T;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a closed artifact object")
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(de::value::MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_map(ObjectVisitor(PhantomData))
}

/// Only captured directories and regular files can appear in a manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Entry {
    Directory {
        path: RelativePath,
    },
    File {
        path: RelativePath,
        blob_hash: Digest,
        size_bytes: UInt,
        executable: bool,
    },
}

impl<'de> Deserialize<'de> for Entry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
        enum Fields {
            Directory {
                path: RelativePath,
            },
            File {
                path: RelativePath,
                blob_hash: Digest,
                size_bytes: UInt,
                executable: bool,
            },
        }

        Ok(match deserialize_object::<D, Fields>(deserializer)? {
            Fields::Directory { path } => Self::Directory { path },
            Fields::File {
                path,
                blob_hash,
                size_bytes,
                executable,
            } => Self::File {
                path,
                blob_hash,
                size_bytes,
                executable,
            },
        })
    }
}

impl Entry {
    /// Describe exact bytes supplied by the capture adapter, without reading a file.
    pub fn from_bytes(path: RelativePath, bytes: &[u8], executable: bool) -> Self {
        Self::File {
            path,
            blob_hash: Digest::of_bytes(bytes),
            size_bytes: UInt::new(bytes.len() as u64),
            executable,
        }
    }

    pub fn path(&self) -> &RelativePath {
        match self {
            Self::Directory { path } | Self::File { path, .. } => path,
        }
    }

    pub const fn is_directory(&self) -> bool {
        matches!(self, Self::Directory { .. })
    }
}

/// A closed, versioned snapshot. Empty manifests are valid content identities;
/// deciding whether an empty requested scope may run belongs to the workflow.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct ArtifactManifest {
    manifest_version: WireVersion,
    path_profile: PathProfile,
    metadata_profile: MetadataProfile,
    entries: Vec<Entry>,
}

impl ArtifactManifest {
    /// Construct a new manifest in unsigned UTF-8 path order. Required parent
    /// directories must be supplied explicitly; no paths or entries are invented.
    pub fn new(mut entries: Vec<Entry>) -> Result<Self, IdentityError> {
        entries.sort_by(|a, b| {
            a.path()
                .as_str()
                .as_bytes()
                .cmp(b.path().as_str().as_bytes())
        });
        let manifest = Self {
            manifest_version: WireVersion::V0_1_0,
            path_profile: PathProfile::Utf8RelativeV1,
            metadata_profile: MetadataProfile::ContentAndExecutableBitV1,
            entries,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn entry(&self, path: &RelativePath) -> Option<&Entry> {
        self.entries
            .binary_search_by(|entry| {
                entry
                    .path()
                    .as_str()
                    .as_bytes()
                    .cmp(path.as_str().as_bytes())
            })
            .ok()
            .map(|index| &self.entries[index])
    }

    /// Decode without sorting or repairing input. Noncanonical entry order is
    /// rejected before any typed identity can be accepted.
    pub fn from_json(bytes: &[u8]) -> Result<Self, IdentityError> {
        decode_json(bytes)
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        canonical_json(&serde_json::to_vec(self)?)
    }

    /// The digest is external to the manifest; computing it does not prove that
    /// the referenced blobs exist, that capture was stable, or that export is safe.
    pub fn digest(&self) -> Result<Digest, IdentityError> {
        document_digest::<Self>(&serde_json::to_vec(self)?)
    }

    /// Verify every included file's size and raw-byte SHA-256. Lookup is supplied
    /// by the caller; missing bytes are distinct from an empty blob. This does
    /// not inspect directories, executable bits, or a live filesystem.
    pub fn verify_blobs<B: AsRef<[u8]>>(
        &self,
        mut lookup: impl FnMut(&Digest) -> Option<B>,
    ) -> Result<(), IdentityError> {
        for entry in &self.entries {
            if let Entry::File {
                blob_hash,
                size_bytes,
                ..
            } = entry
            {
                let bytes = lookup(blob_hash).ok_or(IdentityError::MissingBlob)?;
                let bytes = bytes.as_ref();
                if bytes.len() as u128 != u128::from(size_bytes.get()) {
                    return Err(IdentityError::BlobSizeMismatch);
                }
                if Digest::of_bytes(bytes) != *blob_hash {
                    return Err(IdentityError::DigestMismatch);
                }
            }
        }
        Ok(())
    }
}

impl IdentityDocument for ArtifactManifest {
    const DOMAIN: HashDomain = HashDomain::Artifact;

    fn validate(&self) -> Result<(), IdentityError> {
        let mut previous: Option<&[u8]> = None;
        let mut verified_parent = None;
        for (index, entry) in self.entries.iter().enumerate() {
            let path = entry.path().as_str();
            if previous.is_some_and(|prior| prior >= path.as_bytes()) {
                return Err(IdentityError::InvalidDocument(
                    "artifact paths must be unique and sorted by unsigned UTF-8 bytes",
                ));
            }
            if let Some((parent, _)) = path.rsplit_once('/')
                && verified_parent != Some(parent)
            {
                // Only the already-validated prefix is ordered. A matching
                // parent remains valid for subsequent siblings without an index.
                let directory = self.entries[..index]
                    .binary_search_by(|entry| {
                        entry.path().as_str().as_bytes().cmp(parent.as_bytes())
                    })
                    .is_ok_and(|index| self.entries[index].is_directory());
                if !directory {
                    return Err(IdentityError::InvalidDocument(
                        "each artifact parent must be an explicitly captured directory",
                    ));
                }
                verified_parent = Some(parent);
            }
            previous = Some(path.as_bytes());
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for ArtifactManifest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            manifest_version: WireVersion,
            path_profile: PathProfile,
            metadata_profile: MetadataProfile,
            entries: Vec<Entry>,
        }

        let fields = deserialize_object::<D, Fields>(deserializer)?;
        let manifest = Self {
            manifest_version: fields.manifest_version,
            path_profile: fields.path_profile,
            metadata_profile: fields.metadata_profile,
            entries: fields.entries,
        };
        manifest.validate().map_err(de::Error::custom)?;
        Ok(manifest)
    }
}

/// One inventory observation, kept outside the artifact's content identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct InventoryItem {
    path: RelativePath,
    disposition: InventoryDisposition,
    reason_code: Option<ReasonCode>,
}

impl InventoryItem {
    /// Exclusions and unsupported entries require a reason. Included entries
    /// may carry a reason, for example a policy decision to preserve their bytes.
    pub fn new(
        path: RelativePath,
        disposition: InventoryDisposition,
        reason_code: Option<ReasonCode>,
    ) -> Result<Self, IdentityError> {
        if disposition != InventoryDisposition::Included && reason_code.is_none() {
            return Err(IdentityError::InvalidDocument(
                "excluded and unsupported inventory items require a reason",
            ));
        }
        Ok(Self {
            path,
            disposition,
            reason_code,
        })
    }

    pub fn path(&self) -> &RelativePath {
        &self.path
    }
    pub const fn disposition(&self) -> InventoryDisposition {
        self.disposition
    }
    pub fn reason_code(&self) -> Option<&ReasonCode> {
        self.reason_code.as_ref()
    }
}

// With deserialize_with and no default, a nullable field is still required.
fn required_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

impl<'de> Deserialize<'de> for InventoryItem {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            path: RelativePath,
            disposition: InventoryDisposition,
            #[serde(deserialize_with = "required_nullable")]
            reason_code: Option<ReasonCode>,
        }

        let fields = deserialize_object::<D, Fields>(deserializer)?;
        Self::new(fields.path, fields.disposition, fields.reason_code).map_err(de::Error::custom)
    }
}

/// A unique, path-ordered inventory array for a CAPTURE record. Its included
/// paths must match the manifest, including directories. This cannot prove the
/// capture adapter discovered every source entry or applied the correct policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(transparent)]
pub struct CaptureInventory {
    items: Vec<InventoryItem>,
}

impl CaptureInventory {
    pub fn new(mut items: Vec<InventoryItem>) -> Result<Self, IdentityError> {
        items.sort_by(|a, b| a.path.as_str().as_bytes().cmp(b.path.as_str().as_bytes()));
        let inventory = Self { items };
        inventory.validate()?;
        Ok(inventory)
    }

    fn validate(&self) -> Result<(), IdentityError> {
        if self
            .items
            .windows(2)
            .any(|pair| pair[0].path.as_str().as_bytes() >= pair[1].path.as_str().as_bytes())
        {
            return Err(IdentityError::InvalidDocument(
                "inventory paths must be unique and sorted by unsigned UTF-8 bytes",
            ));
        }
        Ok(())
    }

    pub fn items(&self) -> &[InventoryItem] {
        &self.items
    }

    pub fn included_paths(&self) -> impl Iterator<Item = &RelativePath> {
        self.items
            .iter()
            .filter(|item| item.disposition == InventoryDisposition::Included)
            .map(|item| &item.path)
    }

    pub fn excluded_items(&self) -> impl Iterator<Item = &InventoryItem> {
        self.items
            .iter()
            .filter(|item| item.disposition == InventoryDisposition::Excluded)
    }

    pub fn unsupported_items(&self) -> impl Iterator<Item = &InventoryItem> {
        self.items
            .iter()
            .filter(|item| item.disposition == InventoryDisposition::Unsupported)
    }

    /// This checks coverage consistency, not source stability or policy eligibility.
    pub fn verify_manifest(&self, manifest: &ArtifactManifest) -> Result<(), IdentityError> {
        if !self
            .included_paths()
            .eq(manifest.entries.iter().map(Entry::path))
        {
            return Err(IdentityError::InvalidDocument(
                "included inventory paths must exactly match the artifact entries",
            ));
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for CaptureInventory {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let inventory = Self {
            items: Vec::<InventoryItem>::deserialize(deserializer)?,
        };
        inventory.validate().map_err(de::Error::custom)?;
        Ok(inventory)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::error::BuiltinReason;
    use serde_json::{Value, json};
    use std::{collections::BTreeMap, hint::black_box, time::Instant};

    // Frozen pre-optimization behavior for differential checks and measurements.
    fn legacy_validate(manifest: &ArtifactManifest) -> Result<(), IdentityError> {
        let mut seen = BTreeMap::new();
        let mut previous: Option<&[u8]> = None;
        for entry in &manifest.entries {
            let path = entry.path().as_str();
            if previous.is_some_and(|prior| prior >= path.as_bytes()) {
                return Err(IdentityError::InvalidDocument(
                    "artifact paths must be unique and sorted by unsigned UTF-8 bytes",
                ));
            }
            if let Some((parent, _)) = path.rsplit_once('/')
                && seen.get(parent) != Some(&true)
            {
                return Err(IdentityError::InvalidDocument(
                    "each artifact parent must be an explicitly captured directory",
                ));
            }
            seen.insert(path, entry.is_directory());
            previous = Some(path.as_bytes());
        }
        Ok(())
    }

    fn unchecked(entries: Vec<Entry>) -> ArtifactManifest {
        ArtifactManifest {
            manifest_version: WireVersion::V0_1_0,
            path_profile: PathProfile::Utf8RelativeV1,
            metadata_profile: MetadataProfile::ContentAndExecutableBitV1,
            entries,
        }
    }

    #[test]
    fn parent_lookup_matches_legacy_for_subsets_and_invalid_orders() {
        let universe = [
            directory("a"),
            file("a-", b"", false),
            file("a.", b"", false),
            directory("a/b"),
            file("a/b-", b"", false),
            directory("a/b/c"),
            file("a/b/c/item.rs", b"", false),
            directory("a0"),
            directory("e\u{301}"),
            file("e\u{301}/item.rs", b"", false),
            directory("é"),
            file("é/item.rs", b"", false),
        ];
        let mut accepted = 0;
        let mut rejected = 0;
        for mask in 0..(1 << universe.len()) {
            let mut manifest = unchecked(
                universe
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| mask & (1 << index) != 0)
                    .map(|(_, entry)| entry.clone())
                    .collect(),
            );
            for mutation in 0..4 {
                let expected = legacy_validate(&manifest).map_err(|error| error.to_string());
                let actual = manifest.validate().map_err(|error| error.to_string());
                assert_eq!(actual, expected, "subset {mask}, mutation {mutation}");
                if actual.is_ok() {
                    accepted += 1;
                } else {
                    rejected += 1;
                }
                match mutation {
                    0 => manifest.entries.reverse(),
                    1 => {
                        if let Some(first) = manifest.entries.first().cloned() {
                            manifest.entries.push(first);
                        }
                    }
                    _ => manifest.entries.sort_by(|a, b| a.path().cmp(b.path())),
                }
            }
        }
        assert!(accepted > 0 && rejected > 0);
    }

    #[test]
    fn cached_parent_does_not_accept_a_missing_or_file_parent() {
        for parent in [None, Some(file("b", b"", false))] {
            let mut entries = vec![directory("a"), file("a/first.rs", b"", false)];
            entries.extend(parent);
            entries.push(file("b/second.rs", b"", false));
            let manifest = unchecked(entries);
            assert!(manifest.validate().is_err());
            assert_eq!(
                manifest.validate().unwrap_err().to_string(),
                legacy_validate(&manifest).unwrap_err().to_string()
            );
        }
    }

    fn performance_fixture(shape: &str, files: usize) -> ArtifactManifest {
        let mut entries = Vec::new();
        for index in 0..files {
            let name = if shape == "siblings" {
                let parent = format!("group{:05}", index / 100);
                if index % 100 == 0 {
                    entries.push(directory(&parent));
                }
                format!("{parent}/file{index:06}.rs")
            } else {
                format!("file{index:06}.rs")
            };
            entries.push(file(&name, b"fn example() {}\n", false));
        }
        ArtifactManifest::new(entries).unwrap()
    }

    fn measure_validation(
        manifest: &ArtifactManifest,
        validate: fn(&ArtifactManifest) -> Result<(), IdentityError>,
        iterations: usize,
    ) -> u128 {
        let start = Instant::now();
        for _ in 0..iterations {
            black_box(black_box(validate)(black_box(manifest))).unwrap();
        }
        start.elapsed().as_nanos() / iterations as u128
    }

    #[test]
    #[ignore = "release-profile measurements are collected by the performance CI job"]
    fn perf_manifest_validation() {
        for shape in ["flat", "siblings"] {
            for files in [100, 10_000, 50_000] {
                let manifest = performance_fixture(shape, files);
                legacy_validate(&manifest).unwrap();
                manifest.validate().unwrap();
                let iterations = (200_000 / files).max(4);
                let mut legacy_ns = Vec::new();
                let mut optimized_ns = Vec::new();
                for sample in 0..11 {
                    let (old, new) = if sample % 2 == 0 {
                        (
                            measure_validation(&manifest, legacy_validate, iterations),
                            measure_validation(&manifest, ArtifactManifest::validate, iterations),
                        )
                    } else {
                        let new =
                            measure_validation(&manifest, ArtifactManifest::validate, iterations);
                        let old = measure_validation(&manifest, legacy_validate, iterations);
                        (old, new)
                    };
                    if sample >= 2 {
                        legacy_ns.push(old);
                        optimized_ns.push(new);
                    }
                }
                println!(
                    "CODEWASH_PERF {}",
                    json!({
                        "shape": shape,
                        "files": files,
                        "entries": manifest.entries.len(),
                        "iterations": iterations,
                        "legacy_ns": legacy_ns,
                        "optimized_ns": optimized_ns,
                        "fixture_digest": manifest.digest().unwrap().to_string(),
                    })
                );
            }
        }
    }

    fn path(text: &str) -> RelativePath {
        text.parse().unwrap()
    }
    fn directory(text: &str) -> Entry {
        Entry::Directory { path: path(text) }
    }
    fn file(text: &str, bytes: &[u8], executable: bool) -> Entry {
        Entry::from_bytes(path(text), bytes, executable)
    }
    fn nested() -> ArtifactManifest {
        ArtifactManifest::new(vec![
            directory("empty"),
            directory("src"),
            file("src/main.rs", b"abc", false),
        ])
        .unwrap()
    }
    fn manifest_json(entries: Value) -> Value {
        json!({
            "manifest_version": "0.1.0",
            "path_profile": "utf8-relative-v1",
            "metadata_profile": "content-and-executable-bit-v1",
            "entries": entries,
        })
    }
    fn reject_manifest(value: Value) {
        let bytes = serde_json::to_vec(&value).unwrap();
        assert!(ArtifactManifest::from_json(&bytes).is_err(), "{value}");
        assert!(
            document_digest::<ArtifactManifest>(&bytes).is_err(),
            "{value}"
        );
    }
    fn item(text: &str, disposition: InventoryDisposition) -> InventoryItem {
        let reason = match disposition {
            InventoryDisposition::Included => None,
            InventoryDisposition::Excluded => Some(BuiltinReason::ScopeDenied.into()),
            InventoryDisposition::Unsupported => Some(BuiltinReason::OperationUnsupported.into()),
        };
        InventoryItem::new(path(text), disposition, reason).unwrap()
    }

    #[test]
    fn artifact_hashes_match_independent_sha256_vectors() {
        // Calculated independently with Python hashlib and canonical JSON with
        // ASCII object keys; no floating-point or Unicode-key sorting ambiguity.
        let empty = ArtifactManifest::new(vec![]).unwrap();
        assert_eq!(
            empty.digest().unwrap().to_string(),
            "sha256:c0172d8d0edc06573b9853b774a7a0d6e4352a4e2b93503f1d6a1c3bc1bd8c6d"
        );
        assert_eq!(
            nested().digest().unwrap().to_string(),
            "sha256:c2113ef9d9c10ec47c60217c0a93792ab65153f54616ab9b43d2fb4a32a942f7"
        );
        assert_eq!(empty.canonical_bytes().unwrap(), br#"{"entries":[],"manifest_version":"0.1.0","metadata_profile":"content-and-executable-bit-v1","path_profile":"utf8-relative-v1"}"#);
    }

    #[test]
    fn canonical_manifest_round_trips_and_keeps_digest_external() {
        let manifest = nested();
        let canonical = manifest.canonical_bytes().unwrap();
        let decoded = ArtifactManifest::from_json(&canonical).unwrap();
        assert_eq!(manifest, decoded);
        assert_eq!(decoded.canonical_bytes().unwrap(), canonical);
        assert_eq!(
            manifest.digest().unwrap(),
            document_digest::<ArtifactManifest>(&canonical).unwrap()
        );
        assert_ne!(manifest.digest().unwrap(), Digest::of_bytes(&canonical));
        let value: Value = serde_json::from_slice(&canonical).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 4);
        assert!(value.get("artifact_hash").is_none());
        assert_eq!(
            value["entries"][0],
            json!({"kind":"directory","path":"empty"})
        );
        assert_eq!(value["entries"][2]["size_bytes"], "3");
        assert_eq!(value["entries"][2]["executable"], false);
    }

    #[test]
    fn manifest_fields_are_required_closed_and_object_only() {
        let valid = manifest_json(json!([]));
        for field in [
            "manifest_version",
            "path_profile",
            "metadata_profile",
            "entries",
        ] {
            let mut missing = valid.clone();
            missing.as_object_mut().unwrap().remove(field);
            reject_manifest(missing);
            let mut null = valid.clone();
            null[field] = Value::Null;
            reject_manifest(null);
        }
        for field in [
            "artifact_hash",
            "origin_claims",
            "git",
            "recorded_at",
            "host_path",
        ] {
            let mut extra = valid.clone();
            extra[field] = json!("not-part-of-content-identity");
            reject_manifest(extra);
        }
        for value in [
            Value::Null,
            json!([]),
            json!([
                "0.1.0",
                "utf8-relative-v1",
                "content-and-executable-bit-v1",
                []
            ]),
        ] {
            reject_manifest(value);
        }
    }

    #[test]
    fn profiles_and_versions_require_exact_supported_strings() {
        for (field, wrong) in [
            ("manifest_version", json!("0.2.0")),
            ("manifest_version", json!({"0.1.0":null})),
            ("path_profile", json!("UTF8-RELATIVE-V1")),
            ("path_profile", json!({"utf8-relative-v1":null})),
            ("metadata_profile", json!("content-and-executable-bit-v2")),
            (
                "metadata_profile",
                json!({"content-and-executable-bit-v1":null}),
            ),
        ] {
            let mut value = manifest_json(json!([]));
            value[field] = wrong;
            reject_manifest(value);
        }
    }

    #[test]
    fn file_and_directory_entries_are_closed_disjoint_objects() {
        let valid = serde_json::to_value(file("main.rs", b"abc", false)).unwrap();
        for field in ["kind", "path", "blob_hash", "size_bytes", "executable"] {
            let mut missing = valid.clone();
            missing.as_object_mut().unwrap().remove(field);
            reject_manifest(manifest_json(json!([missing])));
        }
        for (field, value) in [
            ("size_bytes", json!(3)),
            ("executable", json!(0)),
            ("executable", json!("false")),
            ("blob_hash", Value::Null),
            ("extra", json!(true)),
        ] {
            let mut invalid = valid.clone();
            invalid[field] = value;
            reject_manifest(manifest_json(json!([invalid])));
        }
        for field in ["blob_hash", "size_bytes", "executable", "target"] {
            let mut directory = json!({"kind":"directory","path":"src"});
            directory[field] = Value::Null;
            reject_manifest(manifest_json(json!([directory])));
        }
        for value in [
            json!(null),
            json!([]),
            json!(["directory", "src"]),
            json!({"directory":{"path":"src"}}),
        ] {
            reject_manifest(manifest_json(json!([value])));
        }
    }

    #[test]
    fn unsupported_entry_kinds_and_unsafe_paths_cannot_enter_identity() {
        for kind in [
            "symlink",
            "socket",
            "fifo",
            "device",
            "File",
            "DIRECTORY",
            "unknown",
        ] {
            reject_manifest(manifest_json(json!([{"kind":kind,"path":"x"}])));
        }
        for text in [
            "", ".", "/root", "../x", "a/../x", "a//b", "a\\b", "C:/x", "a\0b",
        ] {
            reject_manifest(manifest_json(json!([{"kind":"directory","path":text}])));
        }
    }

    #[test]
    fn duplicate_json_properties_are_rejected_at_both_levels() {
        let empty = String::from_utf8(
            ArtifactManifest::new(vec![])
                .unwrap()
                .canonical_bytes()
                .unwrap(),
        )
        .unwrap();
        for duplicate in [
            r#""manifest_version":"0.1.0""#,
            r#""path_profile":"utf8-relative-v1""#,
            r#""metadata_profile":"content-and-executable-bit-v1""#,
            r#""entries":[]"#,
        ] {
            let wire = format!("{},{}{}", &empty[..empty.len() - 1], duplicate, "}");
            assert!(serde_json::from_str::<ArtifactManifest>(&wire).is_err());
            assert!(document_digest::<ArtifactManifest>(wire.as_bytes()).is_err());
        }
        for wire in [
            r#"{"kind":"directory","kind":"directory","path":"a"}"#,
            r#"{"kind":"directory","path":"a","path":"b"}"#,
            r#"{"kind":"directory","path":"a","pa\u0074h":"b"}"#,
        ] {
            assert!(serde_json::from_str::<Entry>(wire).is_err(), "{wire}");
            let wrapped = empty.replace("\"entries\":[]", &format!("\"entries\":[{wire}]"));
            assert!(ArtifactManifest::from_json(wrapped.as_bytes()).is_err());
        }
    }

    #[test]
    fn every_parent_must_exist_as_a_directory() {
        for entries in [
            vec![file("src/main.rs", b"", false)],
            vec![directory("src/nested")],
            vec![directory("src"), file("src/nested/main.rs", b"", false)],
            vec![file("src", b"", false), file("src/main.rs", b"", false)],
        ] {
            assert!(ArtifactManifest::new(entries.clone()).is_err());
            reject_manifest(manifest_json(serde_json::to_value(entries).unwrap()));
        }
        let valid = ArtifactManifest::new(vec![
            file("a/b/c", b"", false),
            directory("a/b"),
            directory("a"),
        ])
        .unwrap();
        assert_eq!(valid.entries().len(), 3);
        assert!(valid.entry(&path("a/b")).unwrap().is_directory());
        assert!(valid.entry(&path("a/missing")).is_none());
    }

    #[test]
    fn duplicate_paths_and_file_directory_conflicts_are_rejected() {
        for entries in [
            vec![directory("x"), directory("x")],
            vec![file("x", b"abc", false), file("x", b"def", true)],
            vec![directory("x"), file("x", b"abc", false)],
        ] {
            assert!(ArtifactManifest::new(entries.clone()).is_err());
            reject_manifest(manifest_json(serde_json::to_value(entries).unwrap()));
        }
    }

    #[test]
    fn path_order_is_utf8_not_jcs_utf16_and_does_not_normalize_names() {
        let names = ["\u{10000}", "é", "a", "\u{e000}", "e\u{301}", "A"];
        let manifest = ArtifactManifest::new(names.into_iter().map(directory).collect()).unwrap();
        let ordered: Vec<_> = manifest
            .entries()
            .iter()
            .map(|e| e.path().as_str())
            .collect();
        assert_eq!(
            ordered,
            ["A", "a", "e\u{301}", "é", "\u{e000}", "\u{10000}"]
        );
        for name in names {
            assert_eq!(manifest.entry(&path(name)).unwrap().path().as_str(), name);
        }
        let decoded = ArtifactManifest::from_json(&manifest.canonical_bytes().unwrap()).unwrap();
        assert_eq!(decoded, manifest);
        // These distinct source names may collide at a destination. The export
        // adapter must reject that collision, not alter the manifest's spelling.
    }

    #[test]
    fn constructors_sort_new_entries_but_wire_decoding_never_repairs_order() {
        let forward = ArtifactManifest::new(vec![directory("a"), directory("b")]).unwrap();
        let backward = ArtifactManifest::new(vec![directory("b"), directory("a")]).unwrap();
        assert_eq!(forward.digest().unwrap(), backward.digest().unwrap());
        reject_manifest(manifest_json(
            json!([{"kind":"directory","path":"b"},{"kind":"directory","path":"a"}]),
        ));
    }

    #[test]
    fn property_reordering_preserves_identity() {
        let wire = br#"{"path_profile":"utf8-relative-v1","entries":[{"path":"empty","kind":"directory"},{"path":"src","kind":"directory"},{"size_bytes":"3","path":"src/main.rs","kind":"file","executable":false,"blob_hash":"sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}],"metadata_profile":"content-and-executable-bit-v1","manifest_version":"0.1.0"}"#;
        assert_eq!(
            document_digest::<ArtifactManifest>(wire).unwrap(),
            nested().digest().unwrap()
        );
        assert_eq!(ArtifactManifest::from_json(wire).unwrap(), nested());
    }

    #[test]
    fn paths_bytes_modes_line_endings_encoding_and_entry_set_affect_identity() {
        let original = ArtifactManifest::new(vec![file("main.rs", b"abc\n", false)])
            .unwrap()
            .digest()
            .unwrap();
        for entries in [
            vec![file("renamed.rs", b"abc\n", false)],
            vec![file("main.rs", b"abd\n", false)],
            vec![file("main.rs", b"abc\n", true)],
            vec![file("main.rs", b"abc\r\n", false)],
            vec![file("main.rs", b"\xef\xbb\xbfabc\n", false)],
            vec![file("main.rs", b"abc\n", false), directory("empty")],
            vec![file("main.rs", b"abc\n", false), file("extra", b"", false)],
            vec![],
        ] {
            assert_ne!(
                ArtifactManifest::new(entries).unwrap().digest().unwrap(),
                original
            );
        }
    }

    #[test]
    fn empty_directories_are_identity_entries_and_do_not_require_blobs() {
        let empty = ArtifactManifest::new(vec![]).unwrap();
        let directories =
            ArtifactManifest::new(vec![directory("empty"), directory("empty/child")]).unwrap();
        assert_ne!(empty.digest().unwrap(), directories.digest().unwrap());
        directories
            .verify_blobs::<&[u8]>(|_| panic!("directories have no blobs"))
            .unwrap();
    }

    #[test]
    fn blob_verification_distinguishes_absence_size_and_digest() {
        let manifest = nested();
        assert!(matches!(
            manifest.verify_blobs::<&[u8]>(|_| None),
            Err(IdentityError::MissingBlob)
        ));
        assert!(matches!(
            manifest.verify_blobs(|_| Some(b"ab")),
            Err(IdentityError::BlobSizeMismatch)
        ));
        assert!(matches!(
            manifest.verify_blobs(|_| Some(b"abd")),
            Err(IdentityError::DigestMismatch)
        ));
        let mut lookups = 0;
        manifest
            .verify_blobs(|digest| {
                lookups += 1;
                assert_eq!(*digest, Digest::of_bytes(b"abc"));
                Some(b"abc")
            })
            .unwrap();
        assert_eq!(lookups, 1);
        let empty = ArtifactManifest::new(vec![file("empty", b"", false)]).unwrap();
        empty.verify_blobs(|_| Some(b"")).unwrap();
        assert!(matches!(
            empty.verify_blobs::<&[u8]>(|_| None),
            Err(IdentityError::MissingBlob)
        ));
    }

    #[test]
    fn binary_content_is_preserved_without_text_decoding() {
        let bytes = [0, 255, 254, 13, 10, 128];
        let manifest = ArtifactManifest::new(vec![file("opaque.bin", &bytes, false)]).unwrap();
        let decoded = ArtifactManifest::from_json(&manifest.canonical_bytes().unwrap()).unwrap();
        decoded.verify_blobs(|_| Some(bytes)).unwrap();
        assert_eq!(decoded.digest().unwrap(), manifest.digest().unwrap());
    }

    #[test]
    fn a_declared_hash_never_replaces_byte_and_size_verification() {
        let bytes = b"abc";
        let manifest = ArtifactManifest::new(vec![
            file("a", bytes, false),
            Entry::File {
                path: path("b"),
                blob_hash: Digest::of_bytes(bytes),
                size_bytes: UInt::new(u64::MAX),
                executable: false,
            },
        ])
        .unwrap();
        assert!(manifest.digest().is_ok()); // A declaration can be hashed, not accepted as verified bytes.
        assert!(matches!(
            manifest.verify_blobs(|_| Some(bytes)),
            Err(IdentityError::BlobSizeMismatch)
        ));
    }

    #[test]
    fn inventory_nullable_reason_is_required_and_omissions_need_a_reason() {
        let included = item("a", InventoryDisposition::Included);
        let wire = r#"{"path":"a","disposition":"INCLUDED","reason_code":null}"#;
        assert_eq!(serde_json::to_string(&included).unwrap(), wire);
        assert_eq!(
            serde_json::from_str::<InventoryItem>(wire).unwrap(),
            included
        );
        for disposition in [
            InventoryDisposition::Excluded,
            InventoryDisposition::Unsupported,
        ] {
            assert!(InventoryItem::new(path("a"), disposition, None).is_err());
        }
        for wire in [
            r#"{"path":"a","disposition":"INCLUDED"}"#,
            r#"{"path":"a","disposition":"EXCLUDED","reason_code":null}"#,
            r#"{"path":"a","disposition":"UNSUPPORTED","reason_code":null}"#,
            r#"{"path":"a","disposition":"EXCLUDED","reason_code":""}"#,
        ] {
            assert!(
                serde_json::from_str::<InventoryItem>(wire).is_err(),
                "{wire}"
            );
        }
        let preserved = InventoryItem::new(
            path("a"),
            InventoryDisposition::Included,
            Some(BuiltinReason::ProtectedContent.into()),
        )
        .unwrap();
        assert_eq!(
            preserved.reason_code().unwrap().builtin(),
            Some(BuiltinReason::ProtectedContent)
        );
    }

    #[test]
    fn inventory_wire_is_closed_and_rejects_duplicate_properties() {
        for wire in [
            r#"{"path":"a","disposition":{"INCLUDED":null},"reason_code":null}"#,
            r#"{"path":"a","disposition":"included","reason_code":null}"#,
            r#"{"path":"a","disposition":"UNKNOWN","reason_code":null}"#,
            r#"{"disposition":"INCLUDED","reason_code":null}"#,
            r#"{"path":"a","reason_code":null}"#,
            r#"{"path":"a","disposition":"INCLUDED","reason_code":null,"extra":false}"#,
            r#"{"path":"a","path":"b","disposition":"INCLUDED","reason_code":null}"#,
            r#"{"path":"a","disposition":"INCLUDED","disposition":"INCLUDED","reason_code":null}"#,
            r#"{"path":"a","disposition":"INCLUDED","reason_code":null,"reason_code":null}"#,
            r#"["a","INCLUDED",null]"#,
        ] {
            assert!(
                serde_json::from_str::<InventoryItem>(wire).is_err(),
                "{wire}"
            );
        }
    }

    #[test]
    fn inventory_is_a_unique_sorted_array_with_exact_dispositions() {
        let inventory = CaptureInventory::new(vec![
            item("b", InventoryDisposition::Excluded),
            item("a", InventoryDisposition::Included),
        ])
        .unwrap();
        assert_eq!(inventory.items()[0].path().as_str(), "a");
        assert_eq!(
            inventory.items()[1].disposition(),
            InventoryDisposition::Excluded
        );
        let wire = serde_json::to_vec(&inventory).unwrap();
        assert_eq!(decode_json::<CaptureInventory>(&wire).unwrap(), inventory);
        let mut reversed: Value = serde_json::from_slice(&wire).unwrap();
        reversed.as_array_mut().unwrap().reverse();
        assert!(serde_json::from_value::<CaptureInventory>(reversed).is_err());
        for disposition in [
            InventoryDisposition::Included,
            InventoryDisposition::Excluded,
            InventoryDisposition::Unsupported,
        ] {
            assert!(
                CaptureInventory::new(vec![
                    item("a", InventoryDisposition::Included),
                    item("a", disposition)
                ])
                .is_err()
            );
        }
        for wire in ["null", "{}", "{\"items\":[]}"] {
            assert!(serde_json::from_str::<CaptureInventory>(wire).is_err());
        }
    }

    #[test]
    fn inventory_must_cover_every_manifest_entry_and_no_other_included_path() {
        let manifest = nested();
        let included: Vec<_> = manifest
            .entries()
            .iter()
            .map(|entry| item(entry.path().as_str(), InventoryDisposition::Included))
            .collect();
        CaptureInventory::new(included.clone())
            .unwrap()
            .verify_manifest(&manifest)
            .unwrap();
        for index in 0..included.len() {
            let mut missing = included.clone();
            missing.remove(index);
            assert!(
                CaptureInventory::new(missing)
                    .unwrap()
                    .verify_manifest(&manifest)
                    .is_err()
            );
            for disposition in [
                InventoryDisposition::Excluded,
                InventoryDisposition::Unsupported,
            ] {
                let mut contradicted = included.clone();
                contradicted[index] = item(included[index].path().as_str(), disposition);
                assert!(
                    CaptureInventory::new(contradicted)
                        .unwrap()
                        .verify_manifest(&manifest)
                        .is_err()
                );
            }
        }
        let mut extra = included;
        extra.push(item("unrecorded", InventoryDisposition::Included));
        assert!(
            CaptureInventory::new(extra)
                .unwrap()
                .verify_manifest(&manifest)
                .is_err()
        );
    }

    #[test]
    fn capture_coverage_separates_included_excluded_and_unsupported_paths() {
        let manifest = ArtifactManifest::new(vec![file("main.rs", b"abc", false)]).unwrap();
        let inventory = CaptureInventory::new(vec![
            item("main.rs", InventoryDisposition::Included),
            item("ignored", InventoryDisposition::Excluded),
            item("link", InventoryDisposition::Unsupported),
        ])
        .unwrap();
        inventory.verify_manifest(&manifest).unwrap();
        assert_eq!(
            inventory
                .included_paths()
                .map(RelativePath::as_str)
                .collect::<Vec<_>>(),
            ["main.rs"]
        );
        assert_eq!(
            inventory
                .excluded_items()
                .map(|i| i.path().as_str())
                .collect::<Vec<_>>(),
            ["ignored"]
        );
        assert_eq!(
            inventory
                .unsupported_items()
                .map(|i| i.path().as_str())
                .collect::<Vec<_>>(),
            ["link"]
        );
        assert_eq!(inventory.items().len(), 3);
    }

    #[test]
    fn excluded_content_is_not_claimed_by_the_artifact_hash() {
        let manifest = ArtifactManifest::new(vec![]).unwrap();
        let before = manifest.digest().unwrap();
        for name in ["secret-a", "secret-b"] {
            let inventory =
                CaptureInventory::new(vec![item(name, InventoryDisposition::Excluded)]).unwrap();
            inventory.verify_manifest(&manifest).unwrap();
            assert_eq!(manifest.digest().unwrap(), before);
            assert!(
                !String::from_utf8(manifest.canonical_bytes().unwrap())
                    .unwrap()
                    .contains(name)
            );
        }
    }
}
