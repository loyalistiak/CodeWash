//! External wire tests for strict desktop input and fail-closed local actions.

#![cfg(target_os = "linux")]

use codewash::ui::{UI_VERSION, UiBridge, UiCode, UiData, UiOperation, UiOutcome, UiRequest};
use serde_json::{Value, json};

fn request() -> Value {
    let hash = format!("sha256:{}", "a".repeat(64));
    json!({
        "schema_version": UI_VERSION,
        "request_id": "gate-1",
        "operation": {
            "kind": "DECIDE",
            "run_id": "11111111-1111-4111-8111-111111111111",
            "binding": {
                "run_id": "11111111-1111-4111-8111-111111111111",
                "stage": "AWAITING_REVIEW",
                "policy_ref": {"record_id": "22222222-2222-4222-8222-222222222222", "record_hash": hash},
                "checkpoint": null,
                "artifact_hash": null,
                "plan_ref": null,
                "review_ref": null
            },
            "decision": {"kind":"REVIEW", "decision":"APPROVE_EXPORT"}
        }
    })
}

#[test]
fn ui_wire_rejects_unknown_and_missing_authority_fields() {
    let value = request();
    assert!(
        serde_json::from_value::<UiRequest>(value.clone())
            .unwrap()
            .validate()
            .is_ok()
    );
    let mut unknown = value.clone();
    unknown["operation"]["shell"] = json!("execute");
    assert!(serde_json::from_value::<UiRequest>(unknown).is_err());
    let mut missing = value.clone();
    missing["operation"]["binding"]
        .as_object_mut()
        .unwrap()
        .remove("review_ref");
    assert!(serde_json::from_value::<UiRequest>(missing).is_err());
    let mut stale_version = value;
    stale_version["schema_version"] = json!("codewash.ui/0.1.0");
    assert_eq!(
        serde_json::from_value::<UiRequest>(stale_version)
            .unwrap()
            .validate()
            .unwrap_err()
            .code,
        UiCode::InvalidRequest
    );
}

#[test]
fn checked_in_schema_matches_closed_request_examples() {
    let schema: Value = serde_json::from_str(include_str!("../schemas/0.2.0/ui.json")).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let valid = request();
    assert!(validator.is_valid(&valid));
    let mut unknown = valid.clone();
    unknown["operation"]["decision"]["run_shell"] = json!(true);
    assert!(!validator.is_valid(&unknown));
    let mut missing = valid;
    missing["operation"]["binding"]
        .as_object_mut()
        .unwrap()
        .remove("policy_ref");
    assert!(!validator.is_valid(&missing));
}

#[test]
fn selected_source_preservation_is_a_closed_bounded_change_request() {
    let schema: Value = serde_json::from_str(include_str!("../schemas/0.2.0/ui.json")).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let mut value = request();
    value["operation"]["decision"] = json!({
        "kind": "PRESERVE_SELECTED",
        "preserve": [
            "33333333-3333-4333-8333-333333333333",
            "44444444-4444-4444-8444-444444444444"
        ]
    });
    assert!(validator.is_valid(&value));
    assert!(serde_json::from_value::<UiRequest>(value.clone()).is_ok());
    value["operation"]["decision"]["preserve"] = json!([
        "33333333-3333-4333-8333-333333333333",
        "33333333-3333-4333-8333-333333333333"
    ]);
    assert!(!validator.is_valid(&value));
    assert!(serde_json::from_value::<UiRequest>(value).is_ok());
}

#[test]
fn missing_installation_is_not_reported_as_qualified() {
    let state = std::env::temp_dir().join(format!("codewash-ui-{}", std::process::id()));
    let bridge = UiBridge::new(&state).unwrap();
    let reply = bridge.dispatch(UiRequest {
        schema_version: UI_VERSION.into(),
        request_id: "readiness-1".into(),
        operation: UiOperation::ReadReadiness {},
    });
    let UiOutcome::Success { data } = reply.outcome else {
        panic!("readiness projection missing")
    };
    let UiData::Readiness { view } = *data else {
        panic!("readiness projection missing")
    };
    assert_eq!(view.qualification, "NOT_INSTALLED");
    assert!(view.installed_runner_profile.is_none());
}

#[test]
fn relative_bundle_path_never_reaches_portable_verifier() {
    let bridge = UiBridge::new(std::env::temp_dir().as_path()).unwrap();
    let reply = bridge.dispatch(UiRequest {
        schema_version: UI_VERSION.into(),
        request_id: "verify-1".into(),
        operation: UiOperation::VerifyBundle {
            path: "relative/bundle".into(),
        },
    });
    let UiOutcome::Error { error } = reply.outcome else {
        panic!("relative path accepted")
    };
    assert_eq!(error.code, UiCode::InvalidRequest);
}

#[test]
fn recovery_requires_an_exact_checkpoint_and_rejects_extra_authority() {
    let checkpoint = json!({
        "sequence": "1",
        "event_hash": format!("sha256:{}", "b".repeat(64))
    });
    let mut value = json!({
        "schema_version": UI_VERSION,
        "request_id": "recovery-1",
        "operation": {
            "kind": "RECOVER",
            "run_id": "11111111-1111-4111-8111-111111111111",
            "checkpoint": checkpoint
        }
    });
    let schema: Value = serde_json::from_str(include_str!("../schemas/0.2.0/ui.json")).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    assert!(validator.is_valid(&value));
    assert!(serde_json::from_value::<UiRequest>(value.clone()).is_ok());
    value["operation"]
        .as_object_mut()
        .unwrap()
        .remove("checkpoint");
    assert!(!validator.is_valid(&value));
    assert!(serde_json::from_value::<UiRequest>(value.clone()).is_err());
    value["operation"]["checkpoint"] = checkpoint;
    value["operation"]["shell"] = json!("run");
    assert!(!validator.is_valid(&value));
    assert!(serde_json::from_value::<UiRequest>(value).is_err());
}
