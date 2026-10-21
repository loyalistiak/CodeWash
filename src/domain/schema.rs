//! Draft 2020-12 structural schemas derived from the actual Rust wire types.
//!
//! Cross-record authority, ordering, canonical JSON, hashes and measured evidence
//! remain mandatory semantic checks. A schema match alone is never acceptance.
use super::{
    artifact::ArtifactManifest,
    cli::CliMessage,
    error::ReasonCode,
    event::{EventType, StoredEvent},
    identity::*,
    model::{ModelProposal, ModelRequest},
    policy::{PolicyConfiguration, RuleCategory},
    profiles::{CheckConfiguration, ProfileDocument},
    records::*,
};
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde_json::{Value, json};
use std::{borrow::Cow, collections::BTreeMap, path::Path};
fn schema(v: Value) -> Schema {
    v.try_into().expect("object schema")
}
macro_rules! scalar {
    ($ty:ty,$name:literal,$value:expr) => {
        impl JsonSchema for $ty {
            fn schema_name() -> Cow<'static, str> {
                $name.into()
            }
            fn json_schema(_: &mut SchemaGenerator) -> Schema {
                schema($value)
            }
        }
    };
}
const ID: &str = "^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$";
scalar!(RunId, "RunId", json!({"type":"string","pattern":ID}));
scalar!(RecordId, "RecordId", json!({"type":"string","pattern":ID}));
scalar!(
    OperationId,
    "OperationId",
    json!({"type":"string","pattern":ID})
);
scalar!(
    ProposalId,
    "ProposalId",
    json!({"type":"string","pattern":ID})
);
scalar!(EventId, "EventId", json!({"type":"string","pattern":ID}));
scalar!(
    Digest,
    "Digest",
    json!({"type":"string","pattern":"^sha256:[0-9a-f]{64}$"})
);
fn decimal(max: &str, zero: bool) -> String {
    let mut branches = vec![];
    if zero {
        branches.push("0".to_owned());
    }
    if max.len() > 1 {
        branches.push(format!("[1-9][0-9]{{0,{}}}", max.len() - 2));
    }
    for (i, c) in max.bytes().enumerate() {
        let min = if i == 0 { b'1' } else { b'0' };
        if c > min {
            let mut p = max[..i].to_owned();
            if c == min + 1 {
                p.push(min as char);
            } else {
                p.push_str(&format!("[{}-{}]", min as char, (c - 1) as char));
            }
            let n = max.len() - i - 1;
            if n > 0 {
                p.push_str(&format!("[0-9]{{{n}}}"));
            }
            branches.push(p);
        }
    }
    branches.push(max.into());
    format!("(?:{})", branches.join("|"))
}
scalar!(
    UInt,
    "UInt",
    json!({"type":"string","pattern":format!("^{}$",decimal("18446744073709551615",true))})
);
scalar!(
    Int,
    "Int",
    json!({"type":"string","pattern":format!("^(?:{}|-{})$",decimal("9223372036854775807",true),decimal("9223372036854775808",false))})
);
scalar!(
    Timestamp,
    "Timestamp",
    json!({"type":"string","format":"date-time","pattern":"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3}Z$"})
);
scalar!(
    RelativePath,
    "RelativePath",
    json!({"type":"string","minLength":1,"pattern":r"^(?![A-Za-z]:)(?![\s\S]*[\\\u0000])(?!(?:[\s\S]*/)?\.\.?(?:/|$))[^/]+(?:/[^/]+)*$"})
);
scalar!(
    ReasonCode,
    "ReasonCode",
    json!({"type":"string","anyOf":[{"enum":super::error::BuiltinReason::ALL.iter().map(|c|c.as_str()).collect::<Vec<_>>()},{"pattern":"^PROFILE_[A-Z0-9_]+$"}]})
);
scalar!(
    RuleCategory,
    "RuleCategory",
    json!({"type":"string","enum":["EXPLICIT_MARKER","METADATA","PROTECTED_NOTICE","SECRET_CANDIDATE","TELEMETRY","DEPENDENCY","UNSUPPORTED","UNKNOWN","REFACTOR_REQUEST"]})
);
scalar!(
    EventType,
    "EventType",
    json!({"type":"string","enum":["RECORDS_ADDED","STATE_CHANGED","MUTATION_INTENT","MUTATION_COMPLETED","MUTATION_ABORTED","EXPORT_PREPARED","EXPORT_PUBLISHED","RECOVERY_RECORDED","RETENTION_APPLIED"]})
);
fn normalize(v: &mut Value) {
    match v {
        Value::Object(o) => {
            for (_, child) in o.iter_mut() {
                normalize(child);
            }
            if let Some(Value::Object(properties)) = o.get("properties") {
                let required = properties
                    .keys()
                    .map(|s| Value::String(s.clone()))
                    .collect();
                o.insert("required".into(), Value::Array(required));
                o.insert("additionalProperties".into(), Value::Bool(false));
            }
            o.remove("default");
        }
        Value::Array(a) => {
            for child in a {
                normalize(child)
            }
        }
        _ => {}
    }
}
fn constrain(name: &str, v: &mut Value) {
    fn set(v: &mut Value, field: &str, rule: Value) {
        if let Some(p) = v.get_mut("properties").and_then(Value::as_object_mut) {
            p.insert(field.into(), rule);
        }
    }
    let rule = |v: &mut Value, f: &str, min: usize, max: usize| {
        if let Some(p) = v
            .get_mut("properties")
            .and_then(|p| p.get_mut(f))
            .and_then(Value::as_object_mut)
        {
            p.insert("minItems".into(), json!(min));
            p.insert("maxItems".into(), json!(max));
        }
    };
    let text = |min, max| json!({"type":"string","minLength":min,"maxLength":max});
    match name {
        "ModelRequest" => {
            rule(v, "files", 1, 4);
            rule(v, "intents", 1, 32);
        }
        "Intent" => {
            set(v, "instruction", text(1, 4096));
            rule(v, "target_paths", 1, 4);
            v["properties"]["target_paths"]["uniqueItems"] = json!(true);
        }
        "ContextFile" => {
            set(v, "content_utf8", text(0, 8192));
        }
        "ModelProposal" => {
            rule(v, "changes", 0, 4);
            rule(v, "limitations", 0, 32);
            v["properties"]["limitations"]["items"] = text(1, 4096);
            v["allOf"] = json!([{"if":{"properties":{"status":{"const":"PROPOSAL"}}},"then":{"properties":{"changes":{"minItems":1}}},"else":{"properties":{"changes":{"maxItems":0}}}}]);
        }
        "ProposedChange" => {
            rule(v, "intent_ids", 1, 32);
            v["properties"]["intent_ids"]["uniqueItems"] = json!(true);
            set(v, "replacement_utf8", text(0, 65536));
        }
        "Generation" => {
            for (field, value) in [
                ("temperature", json!("0")),
                ("seed", json!("42")),
                ("stream", json!(false)),
                ("keep_alive", json!("0")),
            ] {
                set(v, field, json!({"const":value}));
            }
        }
        "ModelDefinition" => {
            set(v, "adapter_id", json!({"const":"ollama-chat-v1"}));
            set(v, "transport", json!({"const":"CONTAINER_STDIO_HTTP_V1"}));
        }
        "RunnerDefinition" => {
            for (field, value) in [
                ("backend", "podman-rootless-v1"),
                ("platform", "linux-x86_64-cgroup2-v1"),
                ("mounts", "SOURCE_RO_SCRATCH_RW_V1"),
                ("network", "NONE"),
            ] {
                set(v, field, json!({"const":value}));
            }
        }
        "PolicyPayload" => {
            set(
                v,
                "configuration_schema",
                json!({"const":super::policy::CONFIGURATION_SCHEMA}),
            );
        }
        "Scope" => {
            v["allOf"] = json!([{"if":{"properties":{"kind":{"const":"ALL_CAPTURED"}}},"then":{"properties":{"paths":{"maxItems":0}}},"else":{"properties":{"paths":{"minItems":1,"uniqueItems":true}}}}]);
        }
        "CliMessage" => {
            set(v, "message", text(1, 65536));
            rule(v, "record_refs", 0, 10000);
            rule(v, "limitations", 0, 1000);
            v["allOf"] = json!([
                {"if":{"properties":{"kind":{"const":"GATE"}}},"then":{"properties":{"gate":{"not":{"type":"null"}}}},"else":{"properties":{"gate":{"type":"null"}}}},
                {"if":{"properties":{"stage":{"const":"TERMINAL"}}},"then":{"properties":{"outcome":{"not":{"type":"null"}}}},"else":{"properties":{"outcome":{"type":"null"}}}}
            ]);
        }
        _ => {}
    }
}
fn generated<T: JsonSchema>() -> Value {
    let mut v = serde_json::to_value(schemars::schema_for!(T)).expect("schema serialization");
    normalize(&mut v);
    constrain(&T::schema_name(), &mut v);
    if let Some(defs) = v.get_mut("$defs").and_then(Value::as_object_mut) {
        for (name, definition) in defs {
            constrain(name, definition);
        }
    }
    if T::schema_name() == "ProfileDocument" {
        v["allOf"] = json!([{"if":{"properties":{"kind":{"const":"MODEL"}}},"then":{"properties":{"definition":{"$ref":"#/$defs/ModelDefinition"}}}},{"if":{"properties":{"kind":{"const":"RUNNER"}}},"then":{"properties":{"definition":{"$ref":"#/$defs/RunnerDefinition"}}}},{"if":{"properties":{"kind":{"const":"CHECK"}}},"then":{"properties":{"definition":{"$ref":"#/$defs/CheckDefinition"}}}}]);
    }
    v
}
fn records() -> Value {
    let mut defs = serde_json::Map::new();
    let mut variants = vec![];
    macro_rules! add{($payload:ty,$tag:literal)=>{{
        let mut v=generated::<StoredRecord<$payload>>();
        fn qualify(v:&mut Value,prefix:&str){match v{Value::Object(o)=>{for (k,v) in o.iter_mut(){if k=="$ref"{if let Some(s)=v.as_str().and_then(|s|s.strip_prefix("#/$defs/")){*v=json!(format!("#/$defs/{prefix}_{s}"));}}else{qualify(v,prefix);}}},Value::Array(a)=>for v in a{qualify(v,prefix)},_=>{}}}
        qualify(&mut v,$tag);
        if let Some(Value::Object(local))=v.get_mut("$defs"){
            for (name,d) in local.iter_mut(){if d.get("properties").and_then(|p|p.get("record_type")).is_some(){d["properties"]["record_type"]=json!({"const":$tag});}if let Some(previous)=defs.insert(format!("{}_{}",$tag,name),d.clone()){assert_eq!(previous,*d,"conflicting schema definition");}}
        }
        v.as_object_mut().unwrap().remove("$defs");v.as_object_mut().unwrap().remove("$schema");variants.push(v);
    }};}
    add!(RunPayload, "RUN");
    add!(CapturePayload, "CAPTURE");
    add!(FindingPayload, "FINDING");
    add!(PolicyPayload, "POLICY");
    add!(ModelCallPayload, "MODEL_CALL");
    add!(PlanPayload, "PLAN");
    add!(DecisionPayload, "DECISION");
    add!(AuthorizationPayload, "AUTHORIZATION");
    add!(RevocationPayload, "REVOCATION");
    add!(TransformationPayload, "TRANSFORMATION");
    add!(ValidationPlanPayload, "VALIDATION_PLAN");
    add!(ValidationReportPayload, "VALIDATION_REPORT");
    add!(ReviewPayload, "REVIEW");
    add!(ExportManifestPayload, "EXPORT_MANIFEST");
    add!(ExportReceiptPayload, "EXPORT_RECEIPT");
    add!(RecoveryPayload, "RECOVERY");
    add!(RetentionPayload, "RETENTION");
    json!({"$schema":"https://json-schema.org/draft/2020-12/schema","oneOf":variants,"$defs":defs})
}
pub fn documents() -> BTreeMap<&'static str, Value> {
    let mut docs = BTreeMap::from([
        ("artifact", generated::<ArtifactManifest>()),
        ("record", records()),
        ("event", generated::<StoredEvent>()),
        ("policy", generated::<PolicyConfiguration>()),
        ("profile", generated::<ProfileDocument>()),
        ("check-configuration", generated::<CheckConfiguration>()),
        ("model-request", generated::<ModelRequest>()),
        ("model-proposal", generated::<ModelProposal>()),
        ("cli-message", generated::<CliMessage>()),
    ]);
    for (name, v) in &mut docs {
        v["$id"] = json!(format!("urn:codewash:{name}:0.1.0"));
        v["$comment"] = json!(
            "Generated by codewash-schema. Structural validation must be followed by CodeWash semantic and canonical-byte validation."
        );
    }
    docs
}
pub fn write(root: &Path, check: bool) -> Result<(), String> {
    if !check {
        std::fs::create_dir_all(root).map_err(|e| e.to_string())?;
    }
    for (name, v) in documents() {
        let mut bytes = serde_json::to_vec_pretty(&v).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        let path = root.join(format!("{name}.json"));
        if check {
            if std::fs::read(&path).map_err(|_| format!("missing generated schema: {name}"))?
                != bytes
            {
                return Err(format!("stale generated schema: {name}"));
            }
        } else {
            std::fs::write(path, bytes).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

pub fn model_assets(root: &Path) -> Result<(), String> {
    std::fs::create_dir_all(root).map_err(|e| e.to_string())?;
    let files=[("request-template.json",crate::model::ollama::template_bytes().map_err(|e|e.to_string())?),
        ("response-schema.json",crate::model::ollama::schema_bytes().map_err(|e|e.to_string())?),
        ("chat-template.txt",crate::model::tokenizer::TEMPLATE.as_bytes().to_vec()),
        ("environment.json",crate::model::managed::environment_bytes().map_err(|e|e.to_string())?),
        ("probe-fixture.json",serde_json::to_vec(&json!({"schema_version":"0.1.0","scope":"inference-qualification","fixture_revision":crate::profiles::qualify::model_fixture_revision()})).map_err(|e|e.to_string())?),
        ("build.json",serde_json::to_vec(&json!({"schema_version":"0.1.0","version":env!("CARGO_PKG_VERSION")})).map_err(|e|e.to_string())?)];
    for (name, bytes) in files {
        std::fs::write(root.join(name), bytes).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scalar_schemas_reject_noncanonical_and_overflowing_values() {
        let u = generated::<UInt>();
        let validator = jsonschema::validator_for(&u).unwrap();
        for s in ["0", "9", "18446744073709551615"] {
            assert!(validator.is_valid(&json!(s)));
        }
        for s in ["00", "-1", "18446744073709551616", "99999999999999999999"] {
            assert!(!validator.is_valid(&json!(s)), "{s}");
        }
        let p = jsonschema::validator_for(&generated::<RelativePath>()).unwrap();
        for s in ["a", "src/α.rs", "a.b/c"] {
            assert!(p.is_valid(&json!(s)));
        }
        for s in ["/a", "a//b", "a/../b", "a/./b", "C:a", "a\\b"] {
            assert!(!p.is_valid(&json!(s)), "{s}");
        }
    }
    #[test]
    fn generated_documents_compile_and_match_cli_and_model_structural_guards() {
        for (_, v) in documents() {
            jsonschema::validator_for(&v).unwrap();
        }
        let docs = documents();
        let validator = jsonschema::validator_for(&docs["cli-message"]).unwrap();
        let v = serde_json::to_value(CliMessage::utility(
            super::super::cli::MessageKind::Result,
            None,
            "Measured result",
        ))
        .unwrap();
        assert!(validator.is_valid(&v));
        for key in v.as_object().unwrap().keys() {
            let mut x = v.clone();
            x.as_object_mut().unwrap().remove(key);
            assert!(!validator.is_valid(&x), "missing {key}");
            assert!(crate::cli::json::read(&serde_json::to_vec(&x).unwrap()).is_err());
        }
        let mut x = v;
        x["command"] = json!("approve");
        assert!(!validator.is_valid(&x));
        assert!(crate::cli::json::read(&serde_json::to_vec(&x).unwrap()).is_err());
    }
    #[test]
    fn checked_in_schemas_are_current() {
        write(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("schemas/0.1.0"),
            true,
        )
        .unwrap();
    }
    #[test]
    fn model_schemas_reject_empty_proposal_unknown_fields_and_oversized_inventories() {
        let docs = documents();
        let p = jsonschema::validator_for(&docs["model-proposal"]).unwrap();
        let mut value = serde_json::to_value(crate::domain::model::tests::proposal()).unwrap();
        assert!(p.is_valid(&value));
        value["changes"] = json!([]);
        assert!(!p.is_valid(&value));
        value["status"] = json!("NO_CHANGE");
        assert!(p.is_valid(&value));
        value["shell"] = json!("execute");
        assert!(!p.is_valid(&value));
        let p = jsonschema::validator_for(&docs["model-request"]).unwrap();
        let mut value = serde_json::to_value(crate::domain::model::tests::request()).unwrap();
        assert!(p.is_valid(&value));
        value["files"] = Value::Array(vec![value["files"][0].clone(); 5]);
        assert!(!p.is_valid(&value));
        let p = jsonschema::validator_for(&generated::<RelativePath>()).unwrap();
        assert!(!p.is_valid(&json!("a\n/../b")));
        assert!(!p.is_valid(&json!("a\n\\b")));
    }
}
