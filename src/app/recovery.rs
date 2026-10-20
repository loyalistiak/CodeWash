//! Observe interrupted mutations and close the run without replaying effects.
//!
//! Staging names and process exits cannot prove a mutation completed. Only an
//! atomic committed completion promotes a candidate; all other effects stay
//! unknown. Publication reconciliation belongs to the later export capability.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "Foreground recovery commands are pending.")
)]
use crate::domain::{
    identity::{Digest, IdentityError, OperationId, RecordId, RunId, Timestamp},
    records::{RecordEnvelope, RecoveryAction, RecoveryDisposition, RecoveryPayload, StoredRecord},
};

pub fn interrupted_mutation(
    run: RunId,
    operation: OperationId,
    intent_hash: Digest,
    id: RecordId,
    at: Timestamp,
) -> Result<StoredRecord<RecoveryPayload>, IdentityError> {
    StoredRecord::new(RecordEnvelope::new(
        id,
        run,
        at,
        None,
        RecoveryPayload {
            interrupted_operation_id: operation,
            intent_event_hash: intent_hash,
            observed_artifact_hash: None,
            receipt_ref: None,
            disposition: RecoveryDisposition::Unknown,
            action: RecoveryAction::RestartRequired,
            reason_code: crate::domain::error::BuiltinReason::EffectUncertain.into(),
        },
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wash::plan::tests::{id, now, operation, run_id};
    #[test]
    fn recovery_wire_is_closed_and_requires_explicit_nullable_fields() {
        let record = interrupted_mutation(
            run_id(),
            operation(30),
            Digest::of_bytes(b"intent"),
            id(40),
            now(0),
        )
        .unwrap();
        let payload = record.record().payload();
        let value = serde_json::to_value(payload).unwrap();
        assert_eq!(
            serde_json::from_value::<RecoveryPayload>(value.clone()).unwrap(),
            *payload
        );
        for key in value.as_object().unwrap().keys() {
            let mut missing = value.clone();
            missing.as_object_mut().unwrap().remove(key);
            assert!(
                serde_json::from_value::<RecoveryPayload>(missing).is_err(),
                "{key}"
            );
        }
        let mut extra = value.clone();
        extra["retry"] = true.into();
        assert!(serde_json::from_value::<RecoveryPayload>(extra).is_err());
        assert!(serde_json::from_str::<RecoveryPayload>("[]").is_err());
        let bytes = serde_json::to_vec(&record).unwrap();
        assert_eq!(
            StoredRecord::<RecoveryPayload>::from_json(&bytes).unwrap(),
            record
        );
        let duplicate = serde_json::to_string(&value).unwrap().replacen(
            '{',
            "{\"action\":\"RESTART_REQUIRED\",",
            1,
        );
        assert!(serde_json::from_str::<RecoveryPayload>(&duplicate).is_err());
    }
    #[test]
    fn unknown_effects_cannot_be_labeled_reconciled_export_or_success() {
        let record = interrupted_mutation(
            run_id(),
            operation(30),
            Digest::of_bytes(b"intent"),
            id(40),
            now(0),
        )
        .unwrap();
        let value = serde_json::to_value(record.record().payload()).unwrap();
        for (field, tag) in [
            ("disposition", "PUBLISHED_CONFIRMED"),
            ("action", "RECONCILED_EXPORT"),
            ("disposition", "SUCCESS"),
        ] {
            let mut forged = value.clone();
            forged[field] = tag.into();
            assert!(serde_json::from_value::<RecoveryPayload>(forged).is_err());
        }
        let mut tampered = serde_json::to_value(record).unwrap();
        tampered["record"]["payload"]["intent_event_hash"] =
            Digest::of_bytes(b"other").to_string().into();
        assert!(
            StoredRecord::<RecoveryPayload>::from_json(&serde_json::to_vec(&tampered).unwrap())
                .is_err()
        );
    }
}
