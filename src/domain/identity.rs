//! Validated wire identities, references, and canonical content hashes.
//!
//! Host clock reads and entropy acquisition stay outside these pure values.
//! They preserve wire spelling and keep malformed data out of later domains.
//! Hashes identify content; they do not establish authorship or grant authority.

#![expect(
    dead_code,
    reason = "Identity contracts retain constructors and accessors beyond current callers."
)]

use std::{collections::BTreeMap, error::Error, fmt, str::FromStr};

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, DeserializeOwned, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Number, Value};
use sha2::{Digest as _, Sha256};
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time};
use uuid::{Builder, Uuid, Variant, Version};

/// Local value/encoding failures, mapped to application reason codes by callers.
#[derive(Debug)]
pub enum IdentityError {
    InvalidId,
    InvalidDigest,
    InvalidUInt,
    InvalidInt,
    InvalidTimestamp,
    InvalidPath,
    InvalidDocument(&'static str),
    Json(serde_json::Error),
    MissingBlob,
    BlobSizeMismatch,
    DigestMismatch,
    RecordBindingMismatch,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidId => "expected a lowercase, hyphenated RFC UUIDv4",
            Self::InvalidDigest => "expected sha256: followed by 64 lowercase hex digits",
            Self::InvalidUInt => "expected a canonical unsigned 64-bit decimal string",
            Self::InvalidInt => "expected a canonical signed 64-bit decimal string",
            Self::InvalidTimestamp => "expected a valid UTC YYYY-MM-DDTHH:mm:ss.SSSZ timestamp",
            Self::InvalidPath => "expected a nonempty UTF-8 relative path with safe components",
            Self::InvalidDocument(message) => message,
            Self::Json(error) => return write!(f, "invalid identity JSON: {error}"),
            Self::MissingBlob => "required blob bytes are unavailable",
            Self::BlobSizeMismatch => "blob size does not match its reference",
            Self::DigestMismatch => "blob digest does not match its reference",
            Self::RecordBindingMismatch => "record ID or digest does not match its reference",
        };
        f.write_str(message)
    }
}

impl Error for IdentityError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<serde_json::Error> for IdentityError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

// String deserialization always goes through the same strict constructor as
// application input. JSON numbers must never stand in for wire numeric strings.
macro_rules! string_serde {
    ($name:ident) => {
        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                String::deserialize(deserializer)?
                    .parse()
                    .map_err(de::Error::custom)
            }
        }
    };
}

// Serde's struct derive also accepts positional arrays. Wire references must
// be objects, so enter the generated field validator through map access only.
macro_rules! object_deserialize {
    ($name:ident { $($field:ident: $ty:ty),+ $(,)? }) => {
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Fields { $($field: $ty),+ }

                struct ObjectVisitor;

                impl<'de> Visitor<'de> for ObjectVisitor {
                    type Value = $name;

                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str(concat!("a closed ", stringify!($name), " object"))
                    }

                    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                        let fields = Fields::deserialize(de::value::MapAccessDeserializer::new(map))?;
                        Ok($name { $($field: fields.$field),+ })
                    }
                }

                deserializer.deserialize_map(ObjectVisitor)
            }
        }
    };
}

fn parse_uuid(text: &str) -> Result<Uuid, IdentityError> {
    let value = Uuid::parse_str(text).map_err(|_| IdentityError::InvalidId)?;
    if value.get_version() != Some(Version::Random)
        || value.get_variant() != Variant::RFC4122
        || value.hyphenated().to_string() != text
    {
        return Err(IdentityError::InvalidId);
    }
    Ok(value)
}

// Distinct Rust types prevent an operation/event/proposal ID being used as a
// record ID accidentally, while retaining the same UUID text format on the wire.
macro_rules! role_id {
    ($name:ident, $purpose:literal) => {
        #[doc = $purpose]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(Uuid);

        impl $name {
            /// Construct from entropy supplied by the system adapter.
            ///
            /// The caller must supply 16 cryptographically random bytes; this
            /// constructor sets the RFC version/variant bits, not the entropy.
            pub const fn from_random_bytes(bytes: [u8; 16]) -> Self {
                Self(Builder::from_random_bytes(bytes).into_uuid())
            }

            pub const fn as_bytes(&self) -> &[u8; 16] {
                self.0.as_bytes()
            }
        }

        impl FromStr for $name {
            type Err = IdentityError;

            fn from_str(text: &str) -> Result<Self, Self::Err> {
                parse_uuid(text).map(Self)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.hyphenated().fmt(f)
            }
        }

        string_serde!($name);
    };
}

role_id!(RunId, "Identity of one run.");
role_id!(RecordId, "Identity of one immutable evidence record.");
role_id!(OperationId, "Identity of one attempted operation.");
role_id!(ProposalId, "Identity of one proposed change.");
role_id!(EventId, "Identity of one journal event.");

impl RunId {
    /// The RUN record is the one record whose ID equals its run ID.
    pub const fn record_id(self) -> RecordId {
        RecordId(self.0)
    }
}

/// SHA-256 content identity, serialized in its exact prefixed lowercase form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest([u8; 32]);

impl Digest {
    /// Hash exact bytes with no prefix, including empty data and line endings.
    pub fn of_bytes(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl FromStr for Digest {
    type Err = IdentityError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let hex = text
            .strip_prefix("sha256:")
            .filter(|hex| {
                hex.len() == 64
                    && hex
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
            .ok_or(IdentityError::InvalidDigest)?;
        let mut bytes = [0; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16)
                .map_err(|_| IdentityError::InvalidDigest)?;
        }
        Ok(Self(bytes))
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("sha256:")?;
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

string_serde!(Digest);

/// An unsigned 64-bit value encoded as a canonical JSON decimal string.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UInt(u64);

impl UInt {
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

impl FromStr for UInt {
    type Err = IdentityError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if !canonical_magnitude(text) {
            return Err(IdentityError::InvalidUInt);
        }
        text.parse()
            .map(Self)
            .map_err(|_| IdentityError::InvalidUInt)
    }
}

impl fmt::Display for UInt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

string_serde!(UInt);

/// A signed 64-bit value encoded as a canonical JSON decimal string.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Int(i64);

impl Int {
    pub const fn new(value: i64) -> Self {
        Self(value)
    }

    pub const fn get(self) -> i64 {
        self.0
    }
}

impl FromStr for Int {
    type Err = IdentityError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let magnitude = text.strip_prefix('-').unwrap_or(text);
        if !canonical_magnitude(magnitude) || text == "-0" {
            return Err(IdentityError::InvalidInt);
        }
        text.parse()
            .map(Self)
            .map_err(|_| IdentityError::InvalidInt)
    }
}

impl fmt::Display for Int {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

string_serde!(Int);

fn canonical_magnitude(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'))
}

/// A calendar-valid UTC instant with exactly millisecond precision.
///
/// It records the caller's clock observation, not trusted time or journal order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(PrimitiveDateTime);

impl Timestamp {
    /// Convert an observed Unix millisecond count without reading a clock.
    pub fn from_unix_millis(millis: i64) -> Result<Self, IdentityError> {
        let value = OffsetDateTime::from_unix_timestamp_nanos(i128::from(millis) * 1_000_000)
            .map_err(|_| IdentityError::InvalidTimestamp)?;
        if !(0..=9999).contains(&value.year()) {
            return Err(IdentityError::InvalidTimestamp);
        }
        Ok(Self(PrimitiveDateTime::new(value.date(), value.time())))
    }

    pub const fn unix_millis(self) -> i128 {
        self.0.assume_utc().unix_timestamp_nanos() / 1_000_000
    }
}

impl FromStr for Timestamp {
    type Err = IdentityError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.len() != 24
            || text.bytes().enumerate().any(|(index, byte)| match index {
                4 | 7 => byte != b'-',
                10 => byte != b'T',
                13 | 16 => byte != b':',
                19 => byte != b'.',
                23 => byte != b'Z',
                _ => !byte.is_ascii_digit(),
            })
        {
            return Err(IdentityError::InvalidTimestamp);
        }
        // The byte check above establishes ASCII and safe fixed-width slicing.
        let number = |start: usize, end: usize| -> Result<u16, IdentityError> {
            text[start..end]
                .parse()
                .map_err(|_| IdentityError::InvalidTimestamp)
        };
        let date = Date::from_calendar_date(
            i32::from(number(0, 4)?),
            Month::try_from(number(5, 7)? as u8).map_err(|_| IdentityError::InvalidTimestamp)?,
            number(8, 10)? as u8,
        )
        .map_err(|_| IdentityError::InvalidTimestamp)?;
        let time = Time::from_hms_milli(
            number(11, 13)? as u8,
            number(14, 16)? as u8,
            number(17, 19)? as u8,
            number(20, 23)?,
        )
        .map_err(|_| IdentityError::InvalidTimestamp)?;
        Ok(Self(PrimitiveDateTime::new(date, time)))
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
            self.0.year(),
            u8::from(self.0.month()),
            self.0.day(),
            self.0.hour(),
            self.0.minute(),
            self.0.second(),
            self.0.millisecond()
        )
    }
}

string_serde!(Timestamp);

/// A portable lexical path; filesystem containment/collision checks are separate.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelativePath(String);

impl RelativePath {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for RelativePath {
    type Err = IdentityError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let bytes = text.as_bytes();
        let drive_prefix = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
        if text.is_empty()
            || drive_prefix
            || text.contains(['\0', '\\'])
            || text.split('/').any(|part| matches!(part, "" | "." | ".."))
        {
            return Err(IdentityError::InvalidPath);
        }
        Ok(Self(text.to_owned()))
    }
}

impl fmt::Display for RelativePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

string_serde!(RelativePath);

/// The exact supported wire version, independent of document revision numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub enum WireVersion {
    #[serde(rename = "0.1.0")]
    V0_1_0,
}

impl<'de> Deserialize<'de> for WireVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "0.1.0" => Ok(Self::V0_1_0),
            _ => Err(de::Error::custom("unsupported wire version")),
        }
    }
}

/// A complete record binding. Resolution must also check the expected record type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct RecordRef {
    pub record_id: RecordId,
    pub record_hash: Digest,
}

object_deserialize!(RecordRef {
    record_id: RecordId,
    record_hash: Digest,
});

impl RecordRef {
    /// Check both components; this alone does not resolve a record or authorize it.
    pub fn verify_binding(
        &self,
        record_id: RecordId,
        record_hash: Digest,
    ) -> Result<(), IdentityError> {
        if self.record_id != record_id || self.record_hash != record_hash {
            return Err(IdentityError::RecordBindingMismatch);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BlobRole {
    Source,
    Replacement,
    Diff,
    Diagnostic,
}

impl<'de> Deserialize<'de> for BlobRole {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "SOURCE" => Ok(Self::Source),
            "REPLACEMENT" => Ok(Self::Replacement),
            "DIFF" => Ok(Self::Diff),
            "DIAGNOSTIC" => Ok(Self::Diagnostic),
            _ => Err(de::Error::custom("unsupported blob role")),
        }
    }
}

/// Raw-byte identity and declared size, with availability supplied separately.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct BlobRef {
    pub digest: Digest,
    pub size_bytes: UInt,
    pub media_type: String,
    pub role: BlobRole,
}

object_deserialize!(BlobRef {
    digest: Digest,
    size_bytes: UInt,
    media_type: String,
    role: BlobRole,
});

impl BlobRef {
    /// Verify actual bytes; unavailable content cannot stand in for an empty blob.
    pub fn verify(&self, bytes: Option<&[u8]>) -> Result<(), IdentityError> {
        let bytes = bytes.ok_or(IdentityError::MissingBlob)?;
        if bytes.len() as u128 != u128::from(self.size_bytes.get()) {
            return Err(IdentityError::BlobSizeMismatch);
        }
        if Digest::of_bytes(bytes) != self.digest {
            return Err(IdentityError::DigestMismatch);
        }
        Ok(())
    }
}

/// Closed hash domains prevent arbitrary kind/version text from entering a hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashDomain {
    Artifact,
    Record,
    Event,
}

impl HashDomain {
    fn prefix(self) -> &'static [u8] {
        match self {
            Self::Artifact => b"CodeWash/artifact/0.1.0\n",
            Self::Record => b"CodeWash/record/0.1.0\n",
            Self::Event => b"CodeWash/event/0.1.0\n",
        }
    }

    fn hash(self, canonical: &[u8]) -> Digest {
        let mut hasher = Sha256::new();
        hasher.update(self.prefix());
        hasher.update(canonical);
        Digest(hasher.finalize().into())
    }
}

/// Contract for a closed, versioned artifact, record, or event schema.
///
/// Implementations must reject unknown/missing fields and unsupported versions
/// during deserialization. Validate their semantic invariants before hashing.
/// The digest must not be a field of the object being hashed.
pub trait IdentityDocument: DeserializeOwned {
    const DOMAIN: HashDomain;

    fn validate(&self) -> Result<(), IdentityError>;
}

/// Decode wire data with duplicate detection at every object nesting level.
///
/// The destination type owns schema/field validation. Use closed structs with
/// deny_unknown_fields; converting untrusted JSON to Value first loses duplicates.
/// Callers enforce input byte budgets; serde_json's recursion limit remains on.
pub fn decode_json<T: DeserializeOwned>(input: &[u8]) -> Result<T, IdentityError> {
    let value = strict_value(input)?;
    T::deserialize(value).map_err(Into::into)
}

/// Canonicalize syntactically valid JSON to RFC 8785 UTF-8 bytes.
///
/// This is encoding only, not schema acceptance. Numeric fields requiring exact
/// integers or measured decimals must use their string types in the wire schema.
pub fn canonical_json(input: &[u8]) -> Result<Vec<u8>, IdentityError> {
    Ok(serde_json_canonicalizer::to_vec(&strict_value(input)?)?)
}

/// Validate a complete typed object before applying its fixed hash domain.
///
/// Hash the original object's canonical representation, not a reserialization
/// which could silently add defaults or drop fields.
pub fn document_digest<T: IdentityDocument>(input: &[u8]) -> Result<Digest, IdentityError> {
    let value = strict_value(input)?;
    if !value.is_object() {
        return Err(IdentityError::InvalidDocument(
            "a typed hash requires a JSON object",
        ));
    }
    let document = T::deserialize(&value)?;
    document.validate()?;
    let canonical = serde_json_canonicalizer::to_vec(&value)?;
    Ok(T::DOMAIN.hash(&canonical))
}

fn strict_value(input: &[u8]) -> Result<Value, IdentityError> {
    let mut deserializer = serde_json::Deserializer::from_slice(input);
    let StrictValue(value) = StrictValue::deserialize(&mut deserializer)?;
    deserializer.end()?;
    Ok(value)
}

// serde_json::Value normally keeps only the last occurrence of an object key.
// This visitor rejects duplicates before a map can discard their evidence.
struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON with unique object keys and finite numbers")
            }

            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Bool(value)))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Number(value.into())))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Number(value.into())))
            }

            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
                Number::from_f64(value)
                    .map(|number| StrictValue(Value::Number(number)))
                    .ok_or_else(|| E::custom("non-finite JSON number"))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::String(value.to_owned())))
            }

            fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::String(value)))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(StrictValue(value)) = seq.next_element()? {
                    values.push(value);
                }
                Ok(StrictValue(Value::Array(values)))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut values = BTreeMap::new();
                while let Some(key) = map.next_key::<String>()? {
                    if values.contains_key(&key) {
                        return Err(de::Error::custom("duplicate JSON property"));
                    }
                    let StrictValue(value) = map.next_value()?;
                    values.insert(key, value);
                }
                Ok(StrictValue(Value::Object(values.into_iter().collect())))
            }
        }

        deserializer.deserialize_any(StrictVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "550e8400-e29b-41d4-a716-446655440000";
    const EMPTY_HASH: &str =
        "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const ABC_HASH: &str =
        "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn uuid_roles_preserve_canonical_wire_text() {
        macro_rules! check {
            ($($ty:ty),+) => {$({
                let id = UUID.parse::<$ty>().unwrap();
                assert_eq!(id.to_string(), UUID);
                assert_eq!(serde_json::to_string(&id).unwrap(), format!("\"{UUID}\""));
                assert_eq!(decode_json::<$ty>(format!("\"{UUID}\"").as_bytes()).unwrap(), id);
                let generated = <$ty>::from_random_bytes([0xab; 16]);
                assert_eq!(generated.as_bytes()[6] >> 4, 4);
                assert_eq!(generated.as_bytes()[8] >> 6, 2);
                assert_eq!(generated.to_string().parse::<$ty>().unwrap(), generated);
            })+};
        }
        check!(RunId, RecordId, OperationId, ProposalId, EventId);
        let run = UUID.parse::<RunId>().unwrap();
        assert_eq!(run.record_id().as_bytes(), run.as_bytes());
    }

    #[test]
    fn uuid_rejects_wrong_version_variant_and_alternate_spellings() {
        for input in [
            UUID.to_uppercase(),
            UUID.replace('-', ""),
            format!("{{{UUID}}}"),
            format!("urn:uuid:{UUID}"),
            format!(" {UUID}"),
            UUID.replace("41d4", "11d4"),
            UUID.replace("a716", "0716"),
            UUID.replace("a716", "c716"),
            "00000000-0000-0000-0000-000000000000".into(),
            "550e8400-e29b-41d4-a716-44665544000g".into(),
        ] {
            assert!(input.parse::<RunId>().is_err(), "{input:?}");
        }
        assert!(decode_json::<RunId>(b"null").is_err());
        assert!(decode_json::<RunId>(b"123").is_err());
    }

    #[test]
    fn sha256_matches_known_vectors_and_preserves_byte_differences() {
        assert_eq!(Digest::of_bytes(b"").to_string(), EMPTY_HASH);
        assert_eq!(Digest::of_bytes(b"abc").to_string(), ABC_HASH);
        assert_ne!(Digest::of_bytes(b"a\n"), Digest::of_bytes(b"a\r\n"));
        assert_ne!(Digest::of_bytes(b"\0"), Digest::of_bytes(b""));
        assert_eq!(Digest::of_bytes(b"abc").as_bytes().len(), 32);
    }

    #[test]
    fn digest_requires_exact_lowercase_prefixed_text() {
        let digest: Digest = ABC_HASH.parse().unwrap();
        assert_eq!(digest, Digest::of_bytes(b"abc"));
        assert_eq!(
            decode_json::<Digest>(format!("\"{ABC_HASH}\"").as_bytes()).unwrap(),
            digest
        );
        assert_eq!(
            serde_json::to_string(&digest).unwrap(),
            format!("\"{ABC_HASH}\"")
        );
        for input in [
            ABC_HASH.to_uppercase(),
            ABC_HASH.replace("sha256:", "sha512:"),
            ABC_HASH[7..].to_owned(),
            ABC_HASH[..ABC_HASH.len() - 1].to_owned(),
            format!("{ABC_HASH}0"),
            format!(" {ABC_HASH}"),
            format!("sha256:{}", "é".repeat(32)),
            format!("sha256:{}", "g".repeat(64)),
        ] {
            assert!(input.parse::<Digest>().is_err(), "{input:?}");
        }
    }

    #[test]
    fn numeric_boundaries_round_trip_as_strings_without_precision_loss() {
        for value in [0, 1, 9_007_199_254_740_993, u64::MAX] {
            let number = UInt::new(value);
            assert_eq!(number.get(), value);
            let wire = format!("\"{value}\"");
            assert_eq!(serde_json::to_string(&number).unwrap(), wire);
            assert_eq!(decode_json::<UInt>(wire.as_bytes()).unwrap(), number);
        }
        for value in [i64::MIN, -1, 0, 1, i64::MAX] {
            let number = Int::new(value);
            assert_eq!(number.get(), value);
            let wire = format!("\"{value}\"");
            assert_eq!(serde_json::to_string(&number).unwrap(), wire);
            assert_eq!(decode_json::<Int>(wire.as_bytes()).unwrap(), number);
        }
    }

    #[test]
    fn unsigned_integer_rejects_noncanonical_and_overflow_input() {
        for input in [
            "",
            "-1",
            "-0",
            "+0",
            "+1",
            "00",
            "01",
            " 1",
            "1 ",
            "1\n",
            "1.0",
            "1e3",
            "١",
            "１２",
            "18446744073709551616",
        ] {
            assert!(input.parse::<UInt>().is_err(), "{input:?}");
        }
    }

    #[test]
    fn signed_integer_rejects_noncanonical_and_overflow_input() {
        for input in [
            "",
            "-0",
            "+1",
            "00",
            "01",
            "-01",
            "--1",
            " 1",
            "1 ",
            "1.0",
            "1e3",
            "−1",
            "9223372036854775808",
            "-9223372036854775809",
        ] {
            assert!(input.parse::<Int>().is_err(), "{input:?}");
        }
    }

    #[test]
    fn wire_integers_reject_json_numbers_and_null() {
        for input in [
            "0",
            "-1",
            "1e0",
            "1.0",
            "18446744073709551615",
            "null",
            "true",
            "[]",
        ] {
            assert!(decode_json::<UInt>(input.as_bytes()).is_err(), "{input}");
            assert!(decode_json::<Int>(input.as_bytes()).is_err(), "{input}");
        }
    }

    #[test]
    fn timestamps_validate_calendar_and_exact_millisecond_wire_format() {
        for text in [
            "0000-02-29T00:00:00.000Z",
            "2000-02-29T12:30:59.123Z",
            "2024-02-29T23:59:59.999Z",
            "2026-10-18T08:46:36.001Z",
            "9999-12-31T23:59:59.999Z",
        ] {
            let value: Timestamp = text.parse().unwrap();
            assert_eq!(value.to_string(), text);
            let wire = format!("\"{text}\"");
            assert_eq!(serde_json::to_string(&value).unwrap(), wire);
            assert_eq!(decode_json::<Timestamp>(wire.as_bytes()).unwrap(), value);
        }
    }

    #[test]
    fn timestamp_rejects_bad_dates_offsets_precision_and_leap_seconds() {
        for text in [
            "1900-02-29T00:00:00.000Z",
            "2023-02-29T00:00:00.000Z",
            "2024-04-31T00:00:00.000Z",
            "2024-00-01T00:00:00.000Z",
            "2024-13-01T00:00:00.000Z",
            "2024-01-00T00:00:00.000Z",
            "2024-01-01T24:00:00.000Z",
            "2024-01-01T00:60:00.000Z",
            "2024-01-01T00:00:60.000Z",
            "2024-01-01T00:00:00Z",
            "2024-01-01T00:00:00.00Z",
            "2024-01-01T00:00:00.0000Z",
            "2024-01-01t00:00:00.000Z",
            "2024-01-01T00:00:00.000z",
            "2024-01-01T00:00:00.000+00:00",
            "2024-01-01T06:00:00.000+06:00",
            "２０２４-01-01T00:00:00.000Z",
            "2024-01-01T00:00:00.000Z ",
        ] {
            assert!(text.parse::<Timestamp>().is_err(), "{text:?}");
        }
    }

    #[test]
    fn observed_unix_milliseconds_round_trip_across_epoch_and_bounds() {
        for millis in [
            -62_167_219_200_000,
            -1001,
            -1,
            0,
            1,
            1001,
            253_402_300_799_999,
        ] {
            let timestamp = Timestamp::from_unix_millis(millis).unwrap();
            assert_eq!(timestamp.unix_millis(), i128::from(millis));
            assert_eq!(
                timestamp.to_string().parse::<Timestamp>().unwrap(),
                timestamp
            );
        }
        assert_eq!(
            Timestamp::from_unix_millis(-1).unwrap().to_string(),
            "1969-12-31T23:59:59.999Z"
        );
        for millis in [i64::MIN, -62_167_219_200_001, 253_402_300_800_000, i64::MAX] {
            assert!(Timestamp::from_unix_millis(millis).is_err());
        }
    }

    #[test]
    fn relative_paths_preserve_case_spelling_and_utf8_order() {
        for text in [
            "src/main.rs",
            "Cargo.toml",
            ".gitignore",
            "সোর্স/কোড.rs",
            "é",
            "e\u{301}",
            "a b/c",
        ] {
            let path: RelativePath = text.parse().unwrap();
            assert_eq!(path.as_str(), text);
            assert_eq!(path.to_string(), text);
            let wire = serde_json::to_vec(&path).unwrap();
            assert_eq!(decode_json::<RelativePath>(&wire).unwrap(), path);
        }
        assert_ne!(
            "src/A".parse::<RelativePath>().unwrap(),
            "src/a".parse().unwrap()
        );
        assert_ne!(
            "é".parse::<RelativePath>().unwrap(),
            "e\u{301}".parse().unwrap()
        );
        assert!("\u{fb33}".parse::<RelativePath>().unwrap() < "😀".parse().unwrap());
    }

    #[test]
    fn relative_paths_reject_traversal_absolute_drives_and_empty_components() {
        for text in [
            "",
            "/",
            "/src/main.rs",
            "//host/share",
            "C:",
            "C:main.rs",
            "c:/main.rs",
            "\\\\host\\share",
            "src\\main.rs",
            ".",
            "..",
            "./main.rs",
            "../main.rs",
            "src/../main.rs",
            "src/./main.rs",
            "src//main.rs",
            "src/",
            "a\0b",
        ] {
            assert!(text.parse::<RelativePath>().is_err(), "{text:?}");
        }
        assert!(decode_json::<RelativePath>(b"null").is_err());
        assert!(decode_json::<RelativePath>(&[b'"', 0xff, b'"']).is_err());
    }

    #[test]
    fn wire_version_is_closed_and_requires_a_string() {
        assert_eq!(
            decode_json::<WireVersion>(br#""0.1.0""#).unwrap(),
            WireVersion::V0_1_0
        );
        assert_eq!(
            serde_json::to_string(&WireVersion::V0_1_0).unwrap(),
            r#""0.1.0""#
        );
        for input in [r#""0.1""#, r#""0.2.0""#, r#""v0.1.0""#, "0.1", "null"] {
            assert!(
                decode_json::<WireVersion>(input.as_bytes()).is_err(),
                "{input}"
            );
        }
    }

    fn record_ref() -> RecordRef {
        RecordRef {
            record_id: UUID.parse().unwrap(),
            record_hash: Digest::of_bytes(b"abc"),
        }
    }

    fn blob_ref(bytes: &[u8]) -> BlobRef {
        BlobRef {
            digest: Digest::of_bytes(bytes),
            size_bytes: UInt::new(bytes.len() as u64),
            media_type: "application/octet-stream".into(),
            role: BlobRole::Source,
        }
    }

    #[test]
    fn record_reference_checks_both_id_and_hash() {
        let reference = record_ref();
        assert!(
            reference
                .verify_binding(reference.record_id, reference.record_hash)
                .is_ok()
        );
        assert!(
            reference
                .verify_binding(RecordId::from_random_bytes([7; 16]), reference.record_hash)
                .is_err()
        );
        assert!(
            reference
                .verify_binding(reference.record_id, Digest::of_bytes(b"other"))
                .is_err()
        );
        let wire = serde_json::to_vec(&reference).unwrap();
        assert_eq!(decode_json::<RecordRef>(&wire).unwrap(), reference);
    }

    #[test]
    fn references_reject_missing_unknown_duplicate_and_wrong_type_fields() {
        let record = serde_json::to_value(record_ref()).unwrap();
        let blob = serde_json::to_value(blob_ref(b"abc")).unwrap();
        for (value, required) in [
            (record.clone(), vec!["record_id", "record_hash"]),
            (
                blob.clone(),
                vec!["digest", "size_bytes", "media_type", "role"],
            ),
        ] {
            let is_record = value.get("record_id").is_some();
            let rejects = |value: &Value| {
                let wire = serde_json::to_vec(value).unwrap();
                if is_record {
                    decode_json::<RecordRef>(&wire).is_err()
                } else {
                    decode_json::<BlobRef>(&wire).is_err()
                }
            };
            for key in required {
                let mut missing = value.clone();
                missing.as_object_mut().unwrap().remove(key);
                assert!(rejects(&missing), "{key}");
                let mut null = value.clone();
                null[key] = Value::Null;
                assert!(rejects(&null), "{key}");
            }
            let mut unknown = value;
            unknown["authority"] = Value::Bool(true);
            assert!(rejects(&unknown));
        }
        let duplicate =
            format!(r#"{{"record_id":"{UUID}","record_id":"{UUID}","record_hash":"{ABC_HASH}"}}"#);
        assert!(decode_json::<RecordRef>(duplicate.as_bytes()).is_err());
        let mut wrong_size = blob;
        wrong_size["size_bytes"] = Value::from(3);
        assert!(decode_json::<BlobRef>(&serde_json::to_vec(&wrong_size).unwrap()).is_err());
        assert!(decode_json::<RecordRef>(b"[]").is_err());
    }

    #[test]
    fn blob_roles_are_exact_and_closed() {
        for (role, text) in [
            (BlobRole::Source, "SOURCE"),
            (BlobRole::Replacement, "REPLACEMENT"),
            (BlobRole::Diff, "DIFF"),
            (BlobRole::Diagnostic, "DIAGNOSTIC"),
        ] {
            let wire = format!("\"{text}\"");
            assert_eq!(serde_json::to_string(&role).unwrap(), wire);
            assert_eq!(decode_json::<BlobRole>(wire.as_bytes()).unwrap(), role);
        }
        for text in [r#""PROFILE""#, r#""source""#, r#""UNKNOWN""#, "null"] {
            assert!(decode_json::<BlobRole>(text.as_bytes()).is_err());
        }
    }

    #[test]
    fn blob_verification_distinguishes_missing_empty_size_and_digest() {
        let empty = blob_ref(b"");
        assert!(empty.verify(Some(b"")).is_ok());
        assert!(matches!(
            empty.verify(None),
            Err(IdentityError::MissingBlob)
        ));
        let reference = blob_ref(b"abc");
        assert!(reference.verify(Some(b"abc")).is_ok());
        assert!(matches!(
            reference.verify(Some(b"ab")),
            Err(IdentityError::BlobSizeMismatch)
        ));
        assert!(matches!(
            reference.verify(Some(b"abd")),
            Err(IdentityError::DigestMismatch)
        ));
        assert_eq!(
            decode_json::<BlobRef>(&serde_json::to_vec(&reference).unwrap()).unwrap(),
            reference
        );
    }

    #[test]
    fn canonical_json_matches_rfc8785_primitive_sample() {
        let input = br#"{
            "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
            "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
            "literals": [null, true, false]
        }"#;
        let expected = r#"{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}"#;
        assert_eq!(canonical_json(input).unwrap(), expected.as_bytes());
    }

    #[test]
    fn canonical_object_keys_sort_by_utf16_including_nested_array_objects() {
        let input = br#"{"\u20ac":"Euro","\r":"Return","\ufb33":"Hebrew","1":"One","\ud83d\ude00":"Emoji","\u0080":"Control","\u00f6":"Latin"}"#;
        let expected = "{\"\\r\":\"Return\",\"1\":\"One\",\"\u{80}\":\"Control\",\"ö\":\"Latin\",\"€\":\"Euro\",\"😀\":\"Emoji\",\"דּ\":\"Hebrew\"}";
        assert_eq!(canonical_json(input).unwrap(), expected.as_bytes());
        assert_eq!(
            canonical_json(br#"{"z":[{"b":2,"a":1}],"a":{"d":4,"c":3}}"#).unwrap(),
            br#"{"a":{"c":3,"d":4},"z":[{"a":1,"b":2}]}"#
        );
    }

    #[test]
    fn jcs_numbers_match_ieee754_edge_vectors() {
        // RFC 8785 Appendix B values, independent of the serializer under test.
        for (bits, expected) in [
            (0x0000_0000_0000_0000, "0"),
            (0x8000_0000_0000_0000, "0"),
            (0x0000_0000_0000_0001, "5e-324"),
            (0x8000_0000_0000_0001, "-5e-324"),
            (0x7fef_ffff_ffff_ffff, "1.7976931348623157e+308"),
            (0xffef_ffff_ffff_ffff, "-1.7976931348623157e+308"),
            (0x4340_0000_0000_0000, "9007199254740992"),
            (0x4430_0000_0000_0000, "295147905179352830000"),
            (0x44b5_2d02_c7e1_4af5, "9.999999999999997e+22"),
            (0x44b5_2d02_c7e1_4af6, "1e+23"),
            (0x44b5_2d02_c7e1_4af7, "1.0000000000000001e+23"),
            (0x444b_1ae4_d6e2_ef50, "1e+21"),
            (0x3eb0_c6f7_a0b5_ed8d, "0.000001"),
            (0x3eb0_c6f7_a0b5_ed8c, "9.999999999999997e-7"),
        ] {
            let input = format!("{:.17e}", f64::from_bits(bits));
            assert_eq!(
                canonical_json(input.as_bytes()).unwrap(),
                expected.as_bytes(),
                "{bits:x}"
            );
        }
    }

    #[test]
    fn canonical_json_preserves_array_order_and_unicode_spelling() {
        assert_ne!(
            canonical_json(b"[1,2]").unwrap(),
            canonical_json(b"[2,1]").unwrap()
        );
        assert_ne!(
            canonical_json(r#""é""#.as_bytes()).unwrap(),
            canonical_json(br#""e\u0301""#).unwrap()
        );
        assert_eq!(
            canonical_json(br#""\ud83d\ude00""#).unwrap(),
            r#""😀""#.as_bytes()
        );
        assert_eq!(
            canonical_json(br#"{"b":2,"a":1}"#).unwrap(),
            canonical_json(br#"{"a":1,"b":2}"#).unwrap()
        );
    }

    #[test]
    fn duplicate_keys_are_rejected_at_every_depth_after_unescaping() {
        for input in [
            r#"{"a":1,"a":2}"#,
            r#"{"outer":{"a":1,"a":1}}"#,
            r#"[{"a":null,"a":null}]"#,
            r#"{"a":1,"\u0061":2}"#,
            r#"{"😀":1,"\ud83d\ude00":2}"#,
        ] {
            assert!(canonical_json(input.as_bytes()).is_err(), "{input}");
            assert!(decode_json::<Value>(input.as_bytes()).is_err(), "{input}");
        }
    }

    #[test]
    fn invalid_unicode_nonfinite_and_trailing_data_are_rejected() {
        for input in [
            r#""\ud800""#,
            r#""\udfff""#,
            r#""\ud800a""#,
            "NaN",
            "Infinity",
            "-Infinity",
            "1e400",
            "-1e400",
            r#"{"n":NaN}"#,
            "null true",
            "{}{}",
            "[1,]",
            r#"{"a":1,}"#,
        ] {
            assert!(canonical_json(input.as_bytes()).is_err(), "{input}");
        }
        assert!(canonical_json(&[b'"', 0xff, b'"']).is_err());
        assert!(canonical_json(&[b'"', 0xc0, 0xaf, b'"']).is_err());
        let nested = format!("{}0{}", "[".repeat(140), "]".repeat(140));
        assert!(canonical_json(nested.as_bytes()).is_err());
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Fixture {
        schema_version: WireVersion,
        entries: Vec<String>,
        count: UInt,
    }

    impl IdentityDocument for Fixture {
        const DOMAIN: HashDomain = HashDomain::Artifact;

        fn validate(&self) -> Result<(), IdentityError> {
            let _ = (self.schema_version, self.count);
            if self.entries.is_empty() {
                return Err(IdentityError::InvalidDocument(
                    "fixture entries must not be empty",
                ));
            }
            Ok(())
        }
    }

    const DOCUMENT: &str = r#"{"schema_version":"0.1.0","entries":["src/main.rs","é.txt"],"count":"18446744073709551615"}"#;

    #[test]
    fn typed_hashes_match_independently_calculated_domain_vectors() {
        let canonical = canonical_json(DOCUMENT.as_bytes()).unwrap();
        for (domain, expected) in [
            (
                HashDomain::Artifact,
                "sha256:5e1825e2ac69bdfa31ebba5b8c1691e4c6337e643f9ddca907db36129f7482cd",
            ),
            (
                HashDomain::Record,
                "sha256:3e6a01cd37a2e036dd5e119552df4afde32f794ff4d766f55f35c79ea6068052",
            ),
            (
                HashDomain::Event,
                "sha256:2bc8a031fc98c0f4d83d1577be9a21331a70208090caabdef1c51daf9aa8f9f6",
            ),
        ] {
            assert_eq!(domain.hash(&canonical).to_string(), expected);
            assert_ne!(domain.hash(&canonical), Digest::of_bytes(&canonical));
        }
        assert_eq!(
            document_digest::<Fixture>(DOCUMENT.as_bytes()).unwrap(),
            HashDomain::Artifact.hash(&canonical)
        );
    }

    #[test]
    fn typed_hash_is_stable_for_property_order_but_changes_with_content() {
        let reordered = r#"{"count":"18446744073709551615","entries":["src/main.rs","é.txt"],"schema_version":"0.1.0"}"#;
        let expected = document_digest::<Fixture>(DOCUMENT.as_bytes()).unwrap();
        assert_eq!(
            document_digest::<Fixture>(reordered.as_bytes()).unwrap(),
            expected
        );
        for altered in [
            DOCUMENT.replace(r#"["src/main.rs","é.txt"]"#, r#"["é.txt","src/main.rs"]"#),
            DOCUMENT.replace("18446744073709551615", "18446744073709551614"),
            DOCUMENT.replace("é.txt", "e\u{301}.txt"),
        ] {
            assert_ne!(
                document_digest::<Fixture>(altered.as_bytes()).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn typed_hash_rejects_schema_version_unknown_fields_and_semantic_failure() {
        for input in [
            DOCUMENT.replace("0.1.0", "0.2.0"),
            DOCUMENT.replace(
                r#""count":"18446744073709551615""#,
                r#""count":18446744073709551615"#,
            ),
            DOCUMENT.replace(r#","count":"18446744073709551615""#, ""),
            DOCUMENT.replace(r#"["src/main.rs","é.txt"]"#, "[]"),
            DOCUMENT.replace(
                r#""schema_version":"0.1.0""#,
                r#""schema_version":"0.1.0","schema_version":"0.1.0""#,
            ),
            DOCUMENT.replace('}', r#","record_hash":"pretend"}"#),
            "[]".into(),
            "null".into(),
        ] {
            assert!(
                document_digest::<Fixture>(input.as_bytes()).is_err(),
                "{input}"
            );
        }
    }

    #[test]
    fn errors_expose_causes_without_echoing_invalid_scalar_values() {
        let error = "private/../secret".parse::<RelativePath>().unwrap_err();
        assert!(!error.to_string().contains("secret"));
        assert!(error.source().is_none());
        let error = decode_json::<UInt>(b"not-json").unwrap_err();
        assert!(error.source().is_some());
    }

    #[test]
    fn references_require_json_objects() {
        let record_array = serde_json::json!([UUID, ABC_HASH]);
        let blob_array = serde_json::json!([ABC_HASH, "3", "application/octet-stream", "SOURCE"]);
        assert!(decode_json::<RecordRef>(&serde_json::to_vec(&record_array).unwrap()).is_err());
        assert!(decode_json::<BlobRef>(&serde_json::to_vec(&blob_array).unwrap()).is_err());
        assert!(serde_json::from_value::<RecordRef>(record_array).is_err());
        assert!(serde_json::from_value::<BlobRef>(blob_array).is_err());
    }

    #[test]
    fn wire_tags_require_string_representation() {
        assert!(decode_json::<WireVersion>(br#"{"0.1.0":null}"#).is_err());
        assert!(decode_json::<BlobRole>(br#"{"SOURCE":null}"#).is_err());
    }
}
