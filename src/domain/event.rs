//! Closed journal events, content hashes, and replayable lifecycle projections.
//!
//! Replay checks one run's ordered chain and operation pairs without executing
//! effects. Record resolution, authority, atomic persistence, and recovery I/O
//! belong to the coordinator and evidence adapters. A matching checkpoint alone
//! cannot certify those facts or protect a store whose owner rewrites its hashes.

#![expect(
    dead_code,
    reason = "Event contracts are not yet consumed by coordinator and evidence modules."
)]

use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt,
    marker::PhantomData,
};

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, MapAccess, Visitor},
};

use super::{
    error::Failure,
    identity::{
        Digest, EventId, HashDomain, IdentityDocument, IdentityError, OperationId, RecordId,
        RecordRef, RunId, Timestamp, UInt, WireVersion, canonical_json, decode_json,
        document_digest,
    },
    lifecycle::{Lifecycle, LifecycleError, RunMode, Stage, Transition},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventType {
    RecordsAdded,
    StateChanged,
    MutationIntent,
    MutationCompleted,
    MutationAborted,
    ExportPrepared,
    ExportPublished,
    RecoveryRecorded,
    RetentionApplied,
}

impl EventType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RecordsAdded => "RECORDS_ADDED",
            Self::StateChanged => "STATE_CHANGED",
            Self::MutationIntent => "MUTATION_INTENT",
            Self::MutationCompleted => "MUTATION_COMPLETED",
            Self::MutationAborted => "MUTATION_ABORTED",
            Self::ExportPrepared => "EXPORT_PREPARED",
            Self::ExportPublished => "EXPORT_PUBLISHED",
            Self::RecoveryRecorded => "RECOVERY_RECORDED",
            Self::RetentionApplied => "RETENTION_APPLIED",
        }
    }

    const fn effect_stage(self) -> Option<Stage> {
        match self {
            Self::MutationIntent | Self::MutationCompleted | Self::MutationAborted => {
                Some(Stage::Transforming)
            }
            Self::ExportPrepared | Self::ExportPublished => Some(Stage::Exporting),
            _ => None,
        }
    }
}

impl Serialize for EventType {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for EventType {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "RECORDS_ADDED" => Ok(Self::RecordsAdded),
            "STATE_CHANGED" => Ok(Self::StateChanged),
            "MUTATION_INTENT" => Ok(Self::MutationIntent),
            "MUTATION_COMPLETED" => Ok(Self::MutationCompleted),
            "MUTATION_ABORTED" => Ok(Self::MutationAborted),
            "EXPORT_PREPARED" => Ok(Self::ExportPrepared),
            "EXPORT_PUBLISHED" => Ok(Self::ExportPublished),
            "RECOVERY_RECORDED" => Ok(Self::RecoveryRecorded),
            "RETENTION_APPLIED" => Ok(Self::RetentionApplied),
            _ => Err(de::Error::custom("unsupported event type")),
        }
    }
}

#[derive(Debug)]
pub enum EventError {
    Identity(IdentityError),
    Lifecycle(LifecycleError),
    InvalidJournal(&'static str),
}

impl fmt::Display for EventError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Identity(_) => "invalid journal identity",
            Self::Lifecycle(_) => "invalid journal lifecycle",
            Self::InvalidJournal(message) => message,
        })
    }
}

impl Error for EventError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Identity(error) => Some(error),
            Self::Lifecycle(error) => Some(error),
            Self::InvalidJournal(_) => None,
        }
    }
}

impl From<IdentityError> for EventError {
    fn from(error: IdentityError) -> Self {
        Self::Identity(error)
    }
}

impl From<LifecycleError> for EventError {
    fn from(error: LifecycleError) -> Self {
        Self::Lifecycle(error)
    }
}

impl EventError {
    pub fn into_replay_failure(self) -> Failure {
        Failure::integrity().with_source(self)
    }
}

fn deserialize_object<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct ObjectVisitor<T>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
        type Value = T;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a closed journal object")
        }
        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(de::value::MapAccessDeserializer::new(map))
        }
    }
    deserializer.deserialize_map(ObjectVisitor(PhantomData))
}

// A custom field decoder makes nullable fields mandatory instead of defaulting
// an absent Option to None. Their explicit null remains part of the identity.
fn required_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// Construction input; the persisted EventBody has the exact flat wire schema.
pub struct EventData {
    pub event_type: EventType,
    pub operation_id: Option<OperationId>,
    pub record_refs: Vec<RecordRef>,
    pub transition: Option<Transition>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct EventBody {
    schema_version: WireVersion,
    run_id: RunId,
    event_id: EventId,
    sequence: UInt,
    previous_event_hash: Option<Digest>,
    recorded_at: Timestamp,
    operation_id: Option<OperationId>,
    #[serde(rename = "type")]
    event_type: EventType,
    record_refs: Vec<RecordRef>,
    transition: Option<Transition>,
}

impl EventBody {
    /// Assign the next position from the caller's expected prior checkpoint.
    /// The journal still checks this checkpoint against its actual prefix.
    pub fn new(
        run_id: RunId,
        event_id: EventId,
        recorded_at: Timestamp,
        previous: Option<Checkpoint>,
        data: EventData,
    ) -> Result<Self, EventError> {
        let sequence = match previous {
            None => 1,
            Some(previous) => previous
                .sequence
                .get()
                .checked_add(1)
                .ok_or(EventError::InvalidJournal("journal sequence overflow"))?,
        };
        let event = Self {
            schema_version: WireVersion::V0_1_0,
            run_id,
            event_id,
            sequence: UInt::new(sequence),
            previous_event_hash: previous.map(|p| p.event_hash),
            recorded_at,
            operation_id: data.operation_id,
            event_type: data.event_type,
            record_refs: data.record_refs,
            transition: data.transition,
        };
        event.validate()?;
        Ok(event)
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
    pub const fn run_id(&self) -> RunId {
        self.run_id
    }
    pub const fn event_id(&self) -> EventId {
        self.event_id
    }
    pub const fn sequence(&self) -> UInt {
        self.sequence
    }
    pub const fn previous_event_hash(&self) -> Option<Digest> {
        self.previous_event_hash
    }
    pub const fn recorded_at(&self) -> Timestamp {
        self.recorded_at
    }
    pub const fn operation_id(&self) -> Option<OperationId> {
        self.operation_id
    }
    pub const fn event_type(&self) -> EventType {
        self.event_type
    }
    pub fn record_refs(&self) -> &[RecordRef] {
        &self.record_refs
    }
    pub fn transition(&self) -> Option<&Transition> {
        self.transition.as_ref()
    }
}

impl IdentityDocument for EventBody {
    const DOMAIN: HashDomain = HashDomain::Event;

    fn validate(&self) -> Result<(), IdentityError> {
        if self.sequence.get() == 0
            || (self.sequence.get() == 1) != self.previous_event_hash.is_none()
        {
            return Err(IdentityError::InvalidDocument(
                "event sequence and previous hash disagree",
            ));
        }
        if (self.event_type == EventType::StateChanged) != self.transition.is_some() {
            return Err(IdentityError::InvalidDocument(
                "only STATE_CHANGED requires a transition",
            ));
        }
        if self.sequence.get() == 1 && self.transition.as_ref() != Some(&Transition::initial()) {
            return Err(IdentityError::InvalidDocument(
                "the first event must initialize PREPARING",
            ));
        }
        if self.sequence.get() > 1 && self.transition.as_ref().is_some_and(|t| t.from().is_none()) {
            return Err(IdentityError::InvalidDocument(
                "initialization cannot be repeated",
            ));
        }
        if self.event_type.effect_stage().is_some() && self.operation_id.is_none() {
            return Err(IdentityError::InvalidDocument(
                "mutation and export events require an operation ID",
            ));
        }
        let mut ids = BTreeSet::new();
        if self.record_refs.iter().any(|r| !ids.insert(r.record_id)) {
            return Err(IdentityError::InvalidDocument(
                "an event cannot repeat a record ID",
            ));
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for EventBody {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            schema_version: WireVersion,
            run_id: RunId,
            event_id: EventId,
            sequence: UInt,
            #[serde(deserialize_with = "required_nullable")]
            previous_event_hash: Option<Digest>,
            recorded_at: Timestamp,
            #[serde(deserialize_with = "required_nullable")]
            operation_id: Option<OperationId>,
            #[serde(rename = "type")]
            event_type: EventType,
            record_refs: Vec<RecordRef>,
            #[serde(deserialize_with = "required_nullable")]
            transition: Option<Transition>,
        }
        let f = deserialize_object::<D, Fields>(deserializer)?;
        let event = Self {
            schema_version: f.schema_version,
            run_id: f.run_id,
            event_id: f.event_id,
            sequence: f.sequence,
            previous_event_hash: f.previous_event_hash,
            recorded_at: f.recorded_at,
            operation_id: f.operation_id,
            event_type: f.event_type,
            record_refs: f.record_refs,
            transition: f.transition,
        };
        event.validate().map_err(de::Error::custom)?;
        Ok(event)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct Checkpoint {
    sequence: UInt,
    event_hash: Digest,
}

impl Checkpoint {
    pub fn new(sequence: UInt, event_hash: Digest) -> Result<Self, IdentityError> {
        if sequence.get() == 0 {
            return Err(IdentityError::InvalidDocument(
                "checkpoint sequence must be positive",
            ));
        }
        Ok(Self {
            sequence,
            event_hash,
        })
    }
    pub const fn sequence(self) -> UInt {
        self.sequence
    }
    pub const fn event_hash(self) -> Digest {
        self.event_hash
    }
}

impl<'de> Deserialize<'de> for Checkpoint {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            sequence: UInt,
            event_hash: Digest,
        }
        let f = deserialize_object::<D, Fields>(deserializer)?;
        Self::new(f.sequence, f.event_hash).map_err(de::Error::custom)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct StoredEvent {
    event: EventBody,
    event_hash: Digest,
}

impl StoredEvent {
    pub fn new(event: EventBody) -> Result<Self, IdentityError> {
        let event_hash = event.digest()?;
        Ok(Self { event, event_hash })
    }
    pub fn from_json(bytes: &[u8]) -> Result<Self, IdentityError> {
        decode_json(bytes)
    }
    pub fn event(&self) -> &EventBody {
        &self.event
    }
    pub const fn event_hash(&self) -> Digest {
        self.event_hash
    }
    pub const fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            sequence: self.event.sequence,
            event_hash: self.event_hash,
        }
    }
    pub fn verify(&self) -> Result<(), EventError> {
        if self.event.digest()? != self.event_hash {
            return Err(EventError::InvalidJournal(
                "event hash does not match its body",
            ));
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for StoredEvent {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            event: EventBody,
            event_hash: Digest,
        }
        let f = deserialize_object::<D, Fields>(deserializer)?;
        let stored = Self {
            event: f.event,
            event_hash: f.event_hash,
        };
        stored.verify().map_err(de::Error::custom)?;
        Ok(stored)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationStatus {
    MutationPending,
    MutationCompleted,
    MutationAborted,
    ExportPrepared,
    ExportPublished,
}

impl OperationStatus {
    pub const fn is_pending(self) -> bool {
        matches!(self, Self::MutationPending | Self::ExportPrepared)
    }
}

/// Structural journal projection. Referenced records still need full resolution,
/// hash/type/run checks, closure validation, and policy checks before acceptance.
/// Pending operations remain visible; recovery events never implicitly replay or
/// certify their effects. Timestamps are observations; sequences order events.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalProjection {
    run_id: RunId,
    mode: RunMode,
    checkpoint: Option<Checkpoint>,
    lifecycle: Option<Lifecycle>,
    event_ids: BTreeSet<EventId>,
    record_bindings: BTreeMap<RecordId, Digest>,
    operations: BTreeMap<OperationId, OperationStatus>,
}

impl JournalProjection {
    pub fn new(run_id: RunId, mode: RunMode) -> Self {
        Self {
            run_id,
            mode,
            checkpoint: None,
            lifecycle: None,
            event_ids: BTreeSet::new(),
            record_bindings: BTreeMap::new(),
            operations: BTreeMap::new(),
        }
    }

    /// Replay a complete prefix and compare both checkpoint components. The
    /// caller supplies the expected checkpoint from its independently held view.
    pub fn replay(
        run_id: RunId,
        mode: RunMode,
        events: &[StoredEvent],
        expected: Checkpoint,
    ) -> Result<Self, EventError> {
        let mut projection = Self::new(run_id, mode);
        for event in events {
            projection.push(event)?;
        }
        projection.verify_checkpoint(expected)?;
        Ok(projection)
    }

    /// Validate completely before changing the projection. Persistence and its
    /// transaction boundary remain the sole writer's responsibility.
    pub fn push(&mut self, stored: &StoredEvent) -> Result<(), EventError> {
        stored.verify()?;
        let event = &stored.event;
        if event.run_id != self.run_id {
            return Err(EventError::InvalidJournal("journal contains another run"));
        }
        let sequence = match self.checkpoint {
            None => 1,
            Some(p) => p
                .sequence
                .get()
                .checked_add(1)
                .ok_or(EventError::InvalidJournal("journal sequence overflow"))?,
        };
        if event.sequence.get() != sequence {
            return Err(EventError::InvalidJournal(
                "journal sequence is not contiguous",
            ));
        }
        if event.previous_event_hash != self.checkpoint.map(|p| p.event_hash) {
            return Err(EventError::InvalidJournal(
                "journal previous hash does not match",
            ));
        }
        if self.event_ids.contains(&event.event_id) {
            return Err(EventError::InvalidJournal("journal repeats an event ID"));
        }
        for reference in &event.record_refs {
            if self
                .record_bindings
                .get(&reference.record_id)
                .is_some_and(|hash| *hash != reference.record_hash)
            {
                return Err(EventError::InvalidJournal(
                    "journal changes an immutable record binding",
                ));
            }
        }

        let lifecycle = match &self.lifecycle {
            None => Lifecycle::start(self.mode),
            Some(current) => {
                let mut next = current.clone();
                if let Some(transition) = &event.transition {
                    next.apply(transition)?;
                }
                next
            }
        };
        if event
            .event_type
            .effect_stage()
            .is_some_and(|stage| stage != lifecycle.stage())
        {
            return Err(EventError::InvalidJournal(
                "operation event is outside its processing stage",
            ));
        }
        let operation_update = self.operation_update(event)?;

        self.checkpoint = Some(stored.checkpoint());
        self.lifecycle = Some(lifecycle);
        self.event_ids.insert(event.event_id);
        for reference in &event.record_refs {
            self.record_bindings
                .insert(reference.record_id, reference.record_hash);
        }
        if let Some((id, status)) = operation_update {
            self.operations.insert(id, status);
        }
        Ok(())
    }

    fn operation_update(
        &self,
        event: &EventBody,
    ) -> Result<Option<(OperationId, OperationStatus)>, EventError> {
        let Some(_) = event.event_type.effect_stage() else {
            return Ok(None);
        };
        let id = event
            .operation_id
            .ok_or(EventError::InvalidJournal("missing operation ID"))?;
        let prior = self.operations.get(&id).copied();
        let status = match (event.event_type, prior) {
            (EventType::MutationIntent, None) => OperationStatus::MutationPending,
            (EventType::MutationCompleted, Some(OperationStatus::MutationPending)) => {
                OperationStatus::MutationCompleted
            }
            (EventType::MutationAborted, Some(OperationStatus::MutationPending)) => {
                OperationStatus::MutationAborted
            }
            (EventType::ExportPrepared, None) => OperationStatus::ExportPrepared,
            (EventType::ExportPublished, Some(OperationStatus::ExportPrepared)) => {
                OperationStatus::ExportPublished
            }
            _ => {
                return Err(EventError::InvalidJournal(
                    "operation lacks its open intent or reuses an operation ID",
                ));
            }
        };
        Ok(Some((id, status)))
    }

    pub fn verify_checkpoint(&self, expected: Checkpoint) -> Result<(), EventError> {
        if self.checkpoint != Some(expected) {
            return Err(EventError::InvalidJournal(
                "journal does not match the expected checkpoint",
            ));
        }
        Ok(())
    }
    pub const fn checkpoint(&self) -> Option<Checkpoint> {
        self.checkpoint
    }
    pub fn lifecycle(&self) -> Option<&Lifecycle> {
        self.lifecycle.as_ref()
    }
    pub fn operation_status(&self, id: OperationId) -> Option<OperationStatus> {
        self.operations.get(&id).copied()
    }
    pub fn pending_operations(&self) -> impl Iterator<Item = (OperationId, OperationStatus)> + '_ {
        self.operations
            .iter()
            .filter(|(_, status)| status.is_pending())
            .map(|(id, status)| (*id, *status))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        error::{BuiltinReason, FailureKind},
        lifecycle::Outcome,
    };
    use serde_json::{Value, json};

    const TYPES: [EventType; 9] = [
        EventType::RecordsAdded,
        EventType::StateChanged,
        EventType::MutationIntent,
        EventType::MutationCompleted,
        EventType::MutationAborted,
        EventType::ExportPrepared,
        EventType::ExportPublished,
        EventType::RecoveryRecorded,
        EventType::RetentionApplied,
    ];

    fn run_id() -> RunId {
        RunId::from_random_bytes([1; 16])
    }
    fn operation(n: u8) -> OperationId {
        OperationId::from_random_bytes([n; 16])
    }
    fn data(kind: EventType, op: Option<OperationId>, transition: Option<Transition>) -> EventData {
        EventData {
            event_type: kind,
            operation_id: op,
            record_refs: vec![],
            transition,
        }
    }
    fn initial() -> StoredEvent {
        StoredEvent::new(
            EventBody::new(
                run_id(),
                EventId::from_random_bytes([2; 16]),
                "2026-10-19T00:00:00.000Z".parse().unwrap(),
                None,
                data(EventType::StateChanged, None, Some(Transition::initial())),
            )
            .unwrap(),
        )
        .unwrap()
    }
    fn event_value() -> Value {
        serde_json::to_value(initial().event()).unwrap()
    }
    fn decode(value: &Value) -> Result<EventBody, IdentityError> {
        EventBody::from_json(&serde_json::to_vec(value).unwrap())
    }
    fn next(p: &JournalProjection, input: EventData) -> StoredEvent {
        let n = p.checkpoint().unwrap().sequence().get() + 2;
        StoredEvent::new(
            EventBody::new(
                run_id(),
                EventId::from_random_bytes([n as u8; 16]),
                "2026-10-19T00:00:00.000Z".parse().unwrap(),
                p.checkpoint(),
                input,
            )
            .unwrap(),
        )
        .unwrap()
    }
    fn at(stage: Stage) -> JournalProjection {
        let mut p = JournalProjection::new(run_id(), RunMode::Wash);
        p.push(&initial()).unwrap();
        for to in [
            Stage::Capturing,
            Stage::Analyzing,
            Stage::Planning,
            Stage::AwaitingAuthorization,
            Stage::Transforming,
            Stage::Validating,
            Stage::AwaitingReview,
            Stage::Exporting,
        ] {
            if p.lifecycle().unwrap().stage() == stage {
                break;
            }
            let transition =
                Transition::new(Some(p.lifecycle().unwrap().stage()), to, None, None).unwrap();
            p.push(&next(
                &p,
                data(EventType::StateChanged, None, Some(transition)),
            ))
            .unwrap();
        }
        assert_eq!(p.lifecycle().unwrap().stage(), stage);
        p
    }
    fn assert_rejected(p: &mut JournalProjection, stored: &StoredEvent) {
        let before = p.clone();
        assert!(p.push(stored).is_err());
        assert_eq!(*p, before);
    }
    fn terminal(p: &mut JournalProjection, outcome: Outcome) {
        let reason = if matches!(outcome, Outcome::Exported | Outcome::Inspected) {
            None
        } else {
            Some(BuiltinReason::EvidenceInvalid.into())
        };
        let t = Transition::new(
            Some(p.lifecycle().unwrap().stage()),
            Stage::Terminal,
            Some(outcome),
            reason,
        )
        .unwrap();
        p.push(&next(p, data(EventType::StateChanged, None, Some(t))))
            .unwrap();
    }

    #[test]
    fn event_types_are_exact_strings() {
        for kind in TYPES {
            assert_eq!(
                decode_json::<EventType>(&serde_json::to_vec(&kind).unwrap()).unwrap(),
                kind
            );
            assert!(
                decode_json::<EventType>(
                    &serde_json::to_vec(&json!({kind.as_str(): null})).unwrap()
                )
                .is_err()
            );
        }
        for text in ["\"UNKNOWN\"", "\"state_changed\"", "null", "1", "[]"] {
            assert!(decode_json::<EventType>(text.as_bytes()).is_err());
        }
    }

    #[test]
    fn initial_wire_round_trip_has_all_required_nulls() {
        let stored = initial();
        let v = event_value();
        assert_eq!(v.as_object().unwrap().len(), 10);
        assert_eq!(v["sequence"], "1");
        assert!(v["previous_event_hash"].is_null());
        assert!(v["operation_id"].is_null());
        assert_eq!(decode(&v).unwrap(), *stored.event());
        assert_eq!(
            StoredEvent::from_json(&serde_json::to_vec(&stored).unwrap()).unwrap(),
            stored
        );
    }

    #[test]
    fn every_event_field_is_required() {
        for field in event_value().as_object().unwrap().keys() {
            let mut value = event_value();
            value.as_object_mut().unwrap().remove(field);
            assert!(decode(&value).is_err(), "missing {field}");
        }
        let mut p = at(Stage::Preparing);
        let stored = next(&p, data(EventType::RecordsAdded, None, None));
        p.push(&stored).unwrap();
        for field in ["previous_event_hash", "operation_id", "transition"] {
            let mut value = serde_json::to_value(stored.event()).unwrap();
            value.as_object_mut().unwrap().remove(field);
            assert!(decode(&value).is_err(), "missing {field}");
        }
    }

    #[test]
    fn unknown_fields_and_positional_objects_are_rejected() {
        let mut value = event_value();
        value["extra"] = json!(false);
        assert!(decode(&value).is_err());
        let positional = Value::Array(
            event_value()
                .as_object()
                .unwrap()
                .values()
                .cloned()
                .collect(),
        );
        assert!(decode(&positional).is_err());
        let mut value = event_value();
        value["transition"]["extra"] = json!(1);
        assert!(decode(&value).is_err());
        for value in [json!(null), json!([]), json!({}), json!("event")] {
            assert!(decode(&value).is_err());
        }
    }

    #[test]
    fn duplicate_keys_are_rejected_before_hashing() {
        let text = serde_json::to_string(initial().event()).unwrap();
        for (old, new) in [
            (
                "\"operation_id\":null",
                "\"operation_id\":null,\"operation_id\":null",
            ),
            (
                "\"to\":\"PREPARING\"",
                "\"to\":\"PREPARING\",\"to\":\"PREPARING\"",
            ),
        ] {
            let changed = text.replace(old, new);
            assert_ne!(changed, text);
            assert!(EventBody::from_json(changed.as_bytes()).is_err());
            assert!(document_digest::<EventBody>(changed.as_bytes()).is_err());
            assert!(serde_json::from_str::<EventBody>(&changed).is_err());
        }
    }

    #[test]
    fn scalar_wire_validation_rejects_unknown_versions_and_bad_identities() {
        for (field, bad) in [
            ("schema_version", json!("0.2.0")),
            ("schema_version", json!({"V0_1_0":null})),
            ("run_id", json!("wrong")),
            ("event_id", json!(null)),
            ("recorded_at", json!("2026-10-19T00:00:00Z")),
            ("sequence", json!(1)),
            ("sequence", json!("01")),
            ("sequence", json!("18446744073709551616")),
        ] {
            let mut value = event_value();
            value[field] = bad;
            assert!(decode(&value).is_err(), "{field}");
        }
    }

    #[test]
    fn first_position_requires_initialization_and_null_previous_hash() {
        for (sequence, previous) in [
            ("0", Value::Null),
            ("1", json!(Digest::of_bytes(b"prior"))),
            ("2", Value::Null),
        ] {
            let mut value = event_value();
            value["sequence"] = json!(sequence);
            value["previous_event_hash"] = previous;
            assert!(decode(&value).is_err());
        }
        let mut value = event_value();
        value["type"] = json!("RECORDS_ADDED");
        value["transition"] = Value::Null;
        assert!(decode(&value).is_err());
        let mut value = event_value();
        value["sequence"] = json!("2");
        value["previous_event_hash"] = json!(Digest::of_bytes(b"prior"));
        assert!(decode(&value).is_err());
    }

    #[test]
    fn transition_and_operation_shapes_match_event_types() {
        let p = at(Stage::Preparing);
        for kind in TYPES {
            let mut value =
                serde_json::to_value(next(&p, data(EventType::RecordsAdded, None, None)).event())
                    .unwrap();
            value["type"] = json!(kind);
            assert_eq!(
                decode(&value).is_ok(),
                kind != EventType::StateChanged && kind.effect_stage().is_none()
            );
            value["operation_id"] = json!(operation(50));
            if kind == EventType::StateChanged {
                value["transition"] = json!(
                    Transition::new(Some(Stage::Preparing), Stage::Capturing, None, None).unwrap()
                );
            }
            assert!(decode(&value).is_ok());
            if kind != EventType::StateChanged {
                value["transition"] = json!(Transition::initial());
                assert!(decode(&value).is_err());
            }
        }
    }

    #[test]
    fn event_hash_matches_independent_sha256_vector() {
        // Python hashlib over the sorted ASCII JSON fixture and domain prefix.
        assert_eq!(
            initial().event_hash().to_string(),
            "sha256:3f04b4c0eb68b8f1783074522382ae7ba12994fce905e3d3d8006a0e39b57709"
        );
        assert_ne!(
            initial().event_hash(),
            Digest::of_bytes(&initial().event().canonical_bytes().unwrap())
        );
    }

    #[test]
    fn hash_ignores_object_order_but_binds_every_body_field() {
        let event = initial();
        let pretty = serde_json::to_vec_pretty(&event_value()).unwrap();
        assert_eq!(
            document_digest::<EventBody>(&pretty).unwrap(),
            event.event_hash()
        );
        for (field, replacement) in [
            ("event_id", json!(EventId::from_random_bytes([80; 16]))),
            ("run_id", json!(RunId::from_random_bytes([81; 16]))),
            ("recorded_at", json!("2026-10-18T00:00:00.000Z")),
            ("operation_id", json!(operation(82))),
        ] {
            let mut value = event_value();
            value[field] = replacement;
            assert_ne!(
                document_digest::<EventBody>(&serde_json::to_vec(&value).unwrap()).unwrap(),
                event.event_hash()
            );
        }
        let mut value = event_value();
        value["event_hash"] = json!(event.event_hash());
        assert!(decode(&value).is_err());
    }

    #[test]
    fn stored_envelope_rejects_tampering_and_noncanonical_shapes() {
        let original = serde_json::to_value(initial()).unwrap();
        for field in ["event", "event_hash"] {
            let mut value = original.clone();
            value.as_object_mut().unwrap().remove(field);
            assert!(StoredEvent::from_json(&serde_json::to_vec(&value).unwrap()).is_err());
        }
        let mut value = original.clone();
        value["extra"] = json!(true);
        assert!(StoredEvent::from_json(&serde_json::to_vec(&value).unwrap()).is_err());
        let mut value = original;
        value["event"]["recorded_at"] = json!("2026-10-18T00:00:00.000Z");
        assert!(StoredEvent::from_json(&serde_json::to_vec(&value).unwrap()).is_err());
        assert!(StoredEvent::from_json(b"[]").is_err());
    }

    #[test]
    fn checkpoints_are_closed_positive_objects() {
        let cp = initial().checkpoint();
        assert_eq!(
            decode_json::<Checkpoint>(&serde_json::to_vec(&cp).unwrap()).unwrap(),
            cp
        );
        for value in [
            json!({"sequence":"0","event_hash":cp.event_hash()}),
            json!({"sequence":1,"event_hash":cp.event_hash()}),
            json!({"sequence":"1"}),
            json!({"event_hash":cp.event_hash()}),
            json!(["1", cp.event_hash()]),
            json!({"sequence":"1","event_hash":cp.event_hash(),"extra":null}),
        ] {
            assert!(decode_json::<Checkpoint>(&serde_json::to_vec(&value).unwrap()).is_err());
        }
    }

    #[test]
    fn event_construction_cannot_wrap_sequence() {
        let previous = Checkpoint::new(UInt::new(u64::MAX), Digest::of_bytes(b"last")).unwrap();
        assert!(
            EventBody::new(
                run_id(),
                EventId::from_random_bytes([9; 16]),
                initial().event().recorded_at(),
                Some(previous),
                data(EventType::RecordsAdded, None, None)
            )
            .is_err()
        );
    }

    #[test]
    fn replay_checks_full_prefix_and_expected_checkpoint() {
        let first = initial();
        let mut p = JournalProjection::new(run_id(), RunMode::Wash);
        p.push(&first).unwrap();
        let second = next(&p, data(EventType::RecordsAdded, None, None));
        p.push(&second).unwrap();
        assert_eq!(
            JournalProjection::replay(
                run_id(),
                RunMode::Wash,
                &[first.clone(), second.clone()],
                second.checkpoint()
            )
            .unwrap(),
            p
        );
        assert!(
            JournalProjection::replay(run_id(), RunMode::Wash, &[first], second.checkpoint())
                .is_err()
        );
        assert!(
            JournalProjection::replay(run_id(), RunMode::Wash, &[], second.checkpoint()).is_err()
        );
        let wrong =
            Checkpoint::new(second.event().sequence(), Digest::of_bytes(b"different")).unwrap();
        assert!(p.verify_checkpoint(wrong).is_err());
    }

    #[test]
    fn gaps_wrong_runs_links_and_duplicate_ids_leave_projection_unchanged() {
        let mut p = at(Stage::Preparing);
        let valid = next(&p, data(EventType::RecordsAdded, None, None));
        for variant in 0..4 {
            let mut body = valid.event.clone();
            match variant {
                0 => body.sequence = UInt::new(3),
                1 => body.run_id = RunId::from_random_bytes([3; 16]),
                2 => body.previous_event_hash = Some(Digest::of_bytes(b"fork")),
                _ => body.event_id = initial().event().event_id(),
            }
            assert_rejected(&mut p, &StoredEvent::new(body).unwrap());
        }
        let mut forged = valid.clone();
        forged.event_hash = Digest::of_bytes(b"forged");
        assert_rejected(&mut p, &forged);
        p.push(&valid).unwrap();
    }

    #[test]
    fn sequence_overflow_during_replay_is_rejected_without_mutation() {
        let mut p = at(Stage::Preparing);
        p.checkpoint =
            Some(Checkpoint::new(UInt::new(u64::MAX), Digest::of_bytes(b"last")).unwrap());
        let event = initial();
        assert_rejected(&mut p, &event);
    }

    #[test]
    fn record_bindings_cannot_repeat_or_change() {
        let reference = RecordRef {
            record_id: RecordId::from_random_bytes([55; 16]),
            record_hash: Digest::of_bytes(b"record"),
        };
        let mut p = at(Stage::Preparing);
        let mut input = data(EventType::RecordsAdded, None, None);
        input.record_refs = vec![reference, reference];
        assert!(
            EventBody::new(
                run_id(),
                EventId::from_random_bytes([3; 16]),
                initial().event().recorded_at(),
                p.checkpoint(),
                input
            )
            .is_err()
        );
        let mut input = data(EventType::RecordsAdded, None, None);
        input.record_refs = vec![reference];
        p.push(&next(&p, input)).unwrap();
        let mut input = data(EventType::RecordsAdded, None, None);
        input.record_refs = vec![reference];
        p.push(&next(&p, input)).unwrap();
        let mut input = data(EventType::RecordsAdded, None, None);
        input.record_refs = vec![RecordRef {
            record_hash: Digest::of_bytes(b"changed"),
            ..reference
        }];
        let changed = next(&p, input);
        assert_rejected(&mut p, &changed);
    }

    #[test]
    fn reference_array_order_is_preserved_and_hashed() {
        let p = at(Stage::Preparing);
        let a = RecordRef {
            record_id: RecordId::from_random_bytes([70; 16]),
            record_hash: Digest::of_bytes(b"a"),
        };
        let b = RecordRef {
            record_id: RecordId::from_random_bytes([60; 16]),
            record_hash: Digest::of_bytes(b"b"),
        };
        let mut input = data(EventType::RecordsAdded, None, None);
        input.record_refs = vec![a, b];
        let event = next(&p, input);
        assert_eq!(event.event().record_refs(), &[a, b]);
        let mut reversed = event.event.clone();
        reversed.record_refs.reverse();
        assert_ne!(event.event_hash(), reversed.digest().unwrap());
    }

    #[test]
    fn lifecycle_replay_rejects_stale_transitions_and_inspect_mutation() {
        let mut p = at(Stage::Capturing);
        let stale = Transition::new(Some(Stage::Preparing), Stage::Capturing, None, None).unwrap();
        let event = next(&p, data(EventType::StateChanged, None, Some(stale)));
        assert_rejected(&mut p, &event);
        let mut inspect = JournalProjection::new(run_id(), RunMode::Inspect);
        inspect.push(&initial()).unwrap();
        for to in [Stage::Capturing, Stage::Analyzing] {
            let t = Transition::new(Some(inspect.lifecycle().unwrap().stage()), to, None, None)
                .unwrap();
            inspect
                .push(&next(
                    &inspect,
                    data(EventType::StateChanged, None, Some(t)),
                ))
                .unwrap();
        }
        let t = Transition::new(Some(Stage::Analyzing), Stage::Planning, None, None).unwrap();
        let event = next(&inspect, data(EventType::StateChanged, None, Some(t)));
        assert_rejected(&mut inspect, &event);
        terminal(&mut inspect, Outcome::Inspected);
        assert_eq!(
            inspect.lifecycle().unwrap().outcome(),
            Some(Outcome::Inspected)
        );
    }

    #[test]
    fn wash_rework_replays_through_planning() {
        let mut p = at(Stage::AwaitingReview);
        for to in [
            Stage::Planning,
            Stage::AwaitingAuthorization,
            Stage::Transforming,
            Stage::Validating,
            Stage::AwaitingReview,
        ] {
            let t = Transition::new(Some(p.lifecycle().unwrap().stage()), to, None, None).unwrap();
            p.push(&next(&p, data(EventType::StateChanged, None, Some(t))))
                .unwrap();
        }
        assert_eq!(p.lifecycle().unwrap().stage(), Stage::AwaitingReview);
    }

    #[test]
    fn mutation_completion_and_abort_require_same_open_intent() {
        for completion in [EventType::MutationCompleted, EventType::MutationAborted] {
            let mut p = at(Stage::Transforming);
            let missing = next(&p, data(completion, Some(operation(50)), None));
            assert_rejected(&mut p, &missing);
            p.push(&next(
                &p,
                data(EventType::MutationIntent, Some(operation(50)), None),
            ))
            .unwrap();
            assert_eq!(p.pending_operations().count(), 1);
            let wrong = next(&p, data(completion, Some(operation(51)), None));
            assert_rejected(&mut p, &wrong);
            p.push(&next(&p, data(completion, Some(operation(50)), None)))
                .unwrap();
            assert_eq!(p.pending_operations().count(), 0);
            for repeated in [
                completion,
                EventType::MutationIntent,
                EventType::MutationCompleted,
                EventType::MutationAborted,
            ] {
                let event = next(&p, data(repeated, Some(operation(50)), None));
                assert_rejected(&mut p, &event);
            }
        }
    }

    #[test]
    fn export_publication_requires_matching_preparation() {
        let mut p = at(Stage::Exporting);
        let missing = next(
            &p,
            data(EventType::ExportPublished, Some(operation(50)), None),
        );
        assert_rejected(&mut p, &missing);
        p.push(&next(
            &p,
            data(EventType::ExportPrepared, Some(operation(50)), None),
        ))
        .unwrap();
        assert_eq!(
            p.operation_status(operation(50)),
            Some(OperationStatus::ExportPrepared)
        );
        let wrong = next(
            &p,
            data(EventType::ExportPublished, Some(operation(51)), None),
        );
        assert_rejected(&mut p, &wrong);
        p.push(&next(
            &p,
            data(EventType::ExportPublished, Some(operation(50)), None),
        ))
        .unwrap();
        assert_eq!(
            p.operation_status(operation(50)),
            Some(OperationStatus::ExportPublished)
        );
        for repeated in [EventType::ExportPrepared, EventType::ExportPublished] {
            let event = next(&p, data(repeated, Some(operation(50)), None));
            assert_rejected(&mut p, &event);
        }
        terminal(&mut p, Outcome::Exported);
    }

    #[test]
    fn operation_events_cannot_run_outside_their_stages() {
        let mut p = at(Stage::Preparing);
        for kind in TYPES.into_iter().filter(|t| t.effect_stage().is_some()) {
            let event = next(&p, data(kind, Some(operation(50)), None));
            assert_rejected(&mut p, &event);
        }
    }

    #[test]
    fn operation_ids_cannot_be_reused_across_mutation_and_export() {
        let mut p = at(Stage::Transforming);
        p.push(&next(
            &p,
            data(EventType::MutationIntent, Some(operation(50)), None),
        ))
        .unwrap();
        p.push(&next(
            &p,
            data(EventType::MutationCompleted, Some(operation(50)), None),
        ))
        .unwrap();
        for to in [Stage::Validating, Stage::AwaitingReview, Stage::Exporting] {
            let t = Transition::new(Some(p.lifecycle().unwrap().stage()), to, None, None).unwrap();
            p.push(&next(&p, data(EventType::StateChanged, None, Some(t))))
                .unwrap();
        }
        let reused = next(
            &p,
            data(EventType::ExportPrepared, Some(operation(50)), None),
        );
        assert_rejected(&mut p, &reused);
        p.push(&next(
            &p,
            data(EventType::ExportPrepared, Some(operation(51)), None),
        ))
        .unwrap();
    }

    #[test]
    fn terminal_outcome_survives_recovery_and_retention_observations() {
        let mut p = at(Stage::Transforming);
        p.push(&next(
            &p,
            data(EventType::MutationIntent, Some(operation(50)), None),
        ))
        .unwrap();
        terminal(&mut p, Outcome::Incomplete);
        for kind in [
            EventType::RecoveryRecorded,
            EventType::RetentionApplied,
            EventType::RecordsAdded,
        ] {
            p.push(&next(&p, data(kind, Some(operation(50)), None)))
                .unwrap();
            assert_eq!(p.lifecycle().unwrap().outcome(), Some(Outcome::Incomplete));
            assert_eq!(p.pending_operations().count(), 1);
        }
        let effect = next(
            &p,
            data(EventType::MutationCompleted, Some(operation(50)), None),
        );
        assert_rejected(&mut p, &effect);
        let t = Transition::new(Some(Stage::Preparing), Stage::Capturing, None, None).unwrap();
        let reopen = next(&p, data(EventType::StateChanged, None, Some(t)));
        assert_rejected(&mut p, &reopen);
    }

    #[test]
    fn local_clock_can_move_backwards_without_reordering_journal() {
        let mut p = at(Stage::Preparing);
        let mut body = next(&p, data(EventType::RecordsAdded, None, None)).event;
        body.recorded_at = "2025-01-01T00:00:00.000Z".parse().unwrap();
        p.push(&StoredEvent::new(body).unwrap()).unwrap();
        assert_eq!(p.checkpoint().unwrap().sequence().get(), 2);
    }

    #[test]
    fn replay_errors_map_to_incomplete_integrity_failures() {
        let failure = EventError::InvalidJournal("journal gap").into_replay_failure();
        assert_eq!(failure.kind(), FailureKind::Incomplete);
        assert_eq!(failure.reason(), &BuiltinReason::EvidenceInvalid.into());
        assert!(failure.source().is_some());
    }
}
