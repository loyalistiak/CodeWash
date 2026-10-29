//! Digest-pinned detector data and findings over exact captured bytes.
//!
//! Findings describe supported observations, never authorship or authority.
//! Coverage names unsupported content; qualification and remaining mutation
//! budgets are independent inputs to policy evaluation, not inferred here.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "Analysis helpers also serve contract tests.")
)]

pub(crate) mod metadata;
pub(crate) mod protections;
pub(crate) mod rust;

use crate::{
    domain::{
        artifact::Entry,
        identity::{
            Digest, IdentityError, RelativePath, UInt, WireVersion, canonical_json, decode_json,
        },
        policy::{Scope, ScopeKind},
        records::{
            ByteRange, ComponentIdentity, Confidence, EvidenceLocator, FindingCategory,
            FindingData, FindingPayload, IdentityStatus, Location,
        },
    },
    policy::evaluate::{ContentStatus, EligibilityFacts, Gate},
    workspace::capture::CapturedSource,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CommentForm {
    LineComment,
    BlockComment,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarkerRule {
    pub rule_id: String,
    pub literal: String,
    pub form: CommentForm,
    pub scope: Scope,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetadataRule {
    pub rule_id: String,
    pub files: Vec<RelativePath>,
    pub pointer: String,
    pub literal: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PackData {
    schema_version: WireVersion,
    pack_id: String,
    pack_version: String,
    markers: Vec<MarkerRule>,
    metadata: Vec<MetadataRule>,
}
pub struct DetectorPack {
    data: PackData,
    bytes: Vec<u8>,
    digest: Digest,
}
impl DetectorPack {
    pub fn load(bytes: &[u8], expected: Digest) -> Result<Self, IdentityError> {
        if bytes.len() > 65536 {
            return Err(invalid("detector pack size limit exceeded"));
        }
        if Digest::of_bytes(bytes) != expected {
            return Err(IdentityError::DigestMismatch);
        }
        let shape: serde_json::Value = decode_json(bytes)?;
        if !shape.is_object()
            || ["markers", "metadata"].iter().any(|k| {
                shape
                    .get(k)
                    .and_then(|v| v.as_array())
                    .is_none_or(|a| a.iter().any(|v| !v.is_object()))
            })
        {
            return Err(invalid("detector rules must be closed objects"));
        }
        if canonical_json(bytes)? != bytes {
            return Err(invalid("detector pack must use canonical JSON bytes"));
        }
        let data: PackData = decode_json(bytes)?;
        if data.schema_version != WireVersion::V0_1_0
            || !identifier(&data.pack_id)
            || !identifier(&data.pack_version)
            || data.markers.len() + data.metadata.len() > 128
        {
            return Err(invalid("invalid detector pack identity or rule count"));
        }
        let mut ids = BTreeSet::new();
        for r in &data.markers {
            r.scope.validate()?;
            if !identifier(&r.rule_id)
                || !ids.insert(r.rule_id.clone())
                || r.literal.len() > 2048
                || r.literal.is_empty()
                || protections::protected_text(&r.literal)
                || !rust::valid_literal(&r.literal, r.form)
            {
                return Err(invalid("invalid, duplicate or protected marker rule"));
            }
        }
        for r in &data.metadata {
            metadata::pointer(&r.pointer)?;
            if !identifier(&r.rule_id)
                || !ids.insert(r.rule_id.clone())
                || r.files.is_empty()
                || r.files.len() > 128
                || r.files.iter().collect::<BTreeSet<_>>().len() != r.files.len()
                || r.files.iter().any(|p| !p.as_str().ends_with(".json"))
                || r.literal.is_empty()
                || r.literal.len() > 2048
                || protections::protected_text(&r.pointer)
            {
                return Err(invalid("invalid, duplicate or protected metadata rule"));
            }
        }
        Ok(Self {
            data,
            bytes: bytes.to_vec(),
            digest: expected,
        })
    }
    pub fn digest(&self) -> Digest {
        self.digest
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn marker_removed(
        &self,
        path: &RelativePath,
        after: &[u8],
        rule_ids: &BTreeSet<String>,
        mut guard: impl FnMut() -> Result<(), IdentityError>,
    ) -> Result<bool, IdentityError> {
        let text = std::str::from_utf8(after).map_err(|_| invalid("replacement is not UTF8"))?;
        let scan = rust::scan(text, path, &self.data.markers, &mut guard)?;
        Ok(scan.complete
            && !scan
                .marks
                .iter()
                .any(|m| m.rule_id.as_ref().is_some_and(|id| rule_ids.contains(id))))
    }
    pub fn identity(&self) -> ComponentIdentity {
        ComponentIdentity::new(
            format!(
                "codewash.analysis/{}/{}/{}",
                self.data.pack_id, self.data.pack_version, self.digest
            ),
            Some(env!("CARGO_PKG_VERSION").into()),
            None,
            IdentityStatus::Declared,
        )
    }
}
fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}
pub(crate) fn invalid(s: &'static str) -> IdentityError {
    IdentityError::InvalidDocument(s)
}
pub(crate) fn rule_scope(scope: &Scope, path: &RelativePath) -> bool {
    scope.kind == ScopeKind::AllCaptured || scope.paths.contains(path)
}
#[derive(Clone, Debug)]
pub(crate) struct Mark {
    pub category: FindingCategory,
    pub range: Option<(usize, usize)>,
    pub rule_id: Option<String>,
    pub content: ContentStatus,
    pub summary: &'static str,
}
impl Mark {
    pub fn unsupported() -> Self {
        Self {
            category: FindingCategory::Unsupported,
            range: None,
            rule_id: None,
            content: ContentStatus::Unsupported,
            summary: "Content is preserved; its transformation syntax is unsupported or incomplete.",
        }
    }
}
pub(crate) struct Scan {
    pub marks: Vec<Mark>,
    pub complete: bool,
}
pub struct AnalysisLimits {
    pub max_file_bytes: u64,
    pub max_findings: usize,
}
pub struct FileCoverage {
    pub path: RelativePath,
    pub syntax_complete: bool,
    pub adapter: &'static str,
}
pub struct AnalyzedFinding {
    payload: FindingPayload,
    content: ContentStatus,
    supported: bool,
    complete: bool,
    clear: bool,
}
impl AnalyzedFinding {
    pub fn payload(&self) -> &FindingPayload {
        &self.payload
    }
    /// Qualification and remaining mutation budget come from their owning adapters.
    pub fn facts(&self, profile_qualified: Gate, budget_available: Gate) -> EligibilityFacts {
        EligibilityFacts {
            artifact_hash: self.payload.artifact_hash(),
            location: self.payload.location().clone(),
            content: self.content,
            adapter_supported: if self.supported {
                Gate::Pass
            } else {
                Gate::Fail
            },
            scope_allowed: Gate::Pass,
            profile_qualified,
            budget_available,
            analysis_complete: if self.complete {
                Gate::Pass
            } else {
                Gate::Unknown
            },
            protected_overlap_clear: if self.clear { Gate::Pass } else { Gate::Fail },
            confirmed_secret: false,
            suspected_malicious: false,
        }
    }
}
pub struct Analysis {
    findings: Vec<AnalyzedFinding>,
    coverage: Vec<FileCoverage>,
    withheld: BTreeSet<RelativePath>,
    pack: Digest,
}
impl Analysis {
    pub fn findings(&self) -> &[AnalyzedFinding] {
        &self.findings
    }
    pub fn coverage(&self) -> &[FileCoverage] {
        &self.coverage
    }
    pub fn withheld_from_model(&self) -> &BTreeSet<RelativePath> {
        &self.withheld
    }
    pub fn pack_digest(&self) -> Digest {
        self.pack
    }
}
pub fn analyze(
    source: &CapturedSource,
    pack: &DetectorPack,
    limits: &AnalysisLimits,
    mut guard: impl FnMut() -> Result<(), IdentityError>,
) -> Result<Analysis, IdentityError> {
    let artifact = source.manifest().digest()?;
    source.manifest().verify_blobs(|h| source.blobs().get(h))?;
    let mut result = Analysis {
        findings: vec![],
        coverage: vec![],
        withheld: BTreeSet::new(),
        pack: pack.digest,
    };
    for entry in source.manifest().entries() {
        let Entry::File {
            path,
            blob_hash,
            size_bytes,
            ..
        } = entry
        else {
            continue;
        };
        guard()?;
        let bytes = &source.blobs()[blob_hash];
        let text = std::str::from_utf8(bytes)
            .ok()
            .filter(|s| !s.contains('\0'));
        let (mut scan, adapter) = if size_bytes.get() > limits.max_file_bytes {
            (
                Scan {
                    marks: vec![Mark::unsupported()],
                    complete: false,
                },
                "preserved-size-limit",
            )
        } else if let Some(text) = text {
            if path.as_str().ends_with(".rs") {
                (
                    rust::scan(text, path, &pack.data.markers, &mut guard)?,
                    "rust-lexical-v1",
                )
            } else if path.as_str().ends_with(".json")
                && pack.data.metadata.iter().any(|r| r.files.contains(path))
            {
                (
                    metadata::scan(text, path, &pack.data.metadata, &mut guard)?,
                    "json-registered-fields-v1",
                )
            } else {
                (
                    Scan {
                        marks: vec![Mark::unsupported()],
                        complete: false,
                    },
                    "preserved-unsupported-format",
                )
            }
        } else {
            (
                Scan {
                    marks: vec![Mark::unsupported()],
                    complete: false,
                },
                "preserved-unsupported-encoding",
            )
        };
        let prefix = bytes
            .len()
            .min(usize::try_from(limits.max_file_bytes).unwrap_or(usize::MAX));
        scan.marks.extend(protections::scan(path, &bytes[..prefix]));
        scan.marks
            .sort_by_key(|m| (m.range, format!("{:?}", m.category), m.rule_id.clone()));
        scan.marks.dedup_by(|a, b| {
            a.range == b.range && a.category == b.category && a.rule_id == b.rule_id
        });
        let protected = scan
            .marks
            .iter()
            .filter(|m| m.category == FindingCategory::ProtectedNotice)
            .map(|m| m.range.unwrap_or((0, bytes.len())))
            .collect::<Vec<_>>();
        let secret = scan
            .marks
            .iter()
            .any(|m| m.category == FindingCategory::SecretCandidate);
        if secret || !scan.complete {
            result.withheld.insert(path.clone());
        }
        for mark in scan.marks {
            if result.findings.len() >= limits.max_findings {
                return Err(invalid("analysis finding budget exceeded"));
            }
            let range = mark
                .range
                .map(|(a, b)| ByteRange::new(UInt::new(a as u64), UInt::new(b as u64)))
                .transpose()?;
            let location = Location::new(Some(path.clone()), Some(*blob_hash), range)?;
            let clear = mark
                .range
                .is_some_and(|(a, b)| !protected.iter().any(|(p, q)| a < *q && *p < b));
            let mut evidence = vec![EvidenceLocator::for_location(location.clone())];
            if let Some(rule) = &mark.rule_id {
                evidence.push(EvidenceLocator::for_rule(rule.clone()));
            }
            let payload = FindingPayload::new(FindingData {
                artifact_hash: artifact,
                category: mark.category,
                location,
                detector: pack.identity(),
                rule_id: mark.rule_id,
                confidence: Confidence::Unscored,
                evidence,
                summary: mark.summary.into(),
            })?;
            payload.verify_locations(source.manifest())?;
            result.findings.push(AnalyzedFinding {
                payload,
                content: mark.content,
                supported: scan.complete,
                complete: scan.complete,
                clear,
            });
        }
        result.coverage.push(FileCoverage {
            path: path.clone(),
            syntax_complete: scan.complete,
            adapter,
        });
    }
    guard()?;
    Ok(result)
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) mod tests {
    use super::*;
    use crate::workspace::capture::tests::Temp;
    use serde_json::json;
    pub fn pack_value() -> serde_json::Value {
        json!({"schema_version":"0.1.0","pack_id":"fixture","pack_version":"1","markers":[{"rule_id":"known-marker","literal":"// Generated by Sample","form":"LINE_COMMENT","scope":{"kind":"ALL_CAPTURED","paths":[]}},{"rule_id":"known-block","literal":"/* Generated by Sample */","form":"BLOCK_COMMENT","scope":{"kind":"ALL_CAPTURED","paths":[]}}],"metadata":[{"rule_id":"generator-field","files":["meta.json"],"pointer":"/generator","literal":"Sample"}]})
    }
    pub fn load(value: serde_json::Value) -> Result<DetectorPack, IdentityError> {
        let bytes = canonical_json(&serde_json::to_vec(&value)?)?;
        DetectorPack::load(&bytes, Digest::of_bytes(&bytes))
    }
    pub fn pack() -> DetectorPack {
        load(pack_value()).unwrap()
    }
    pub fn limits() -> AnalysisLimits {
        AnalysisLimits {
            max_file_bytes: 65536,
            max_findings: 100,
        }
    }
    fn run(text: &[u8], path: &str, pack: &DetectorPack) -> (Temp, CapturedSource, Analysis) {
        let t = Temp::new();
        t.write(path, text);
        let source = t.capture();
        let analysis = analyze(&source, pack, &limits(), || Ok(())).unwrap();
        (t, source, analysis)
    }
    fn count(a: &Analysis, category: FindingCategory) -> usize {
        a.findings
            .iter()
            .filter(|f| f.payload.category() == category)
            .count()
    }
    #[test]
    fn detector_pack_requires_exact_pin_canonical_bytes_closed_objects_and_unique_rules() {
        let p = pack();
        assert_eq!(Digest::of_bytes(p.bytes()), p.digest());
        assert!(DetectorPack::load(p.bytes(), Digest::of_bytes(b"wrong")).is_err());
        let mut whitespace = p.bytes().to_vec();
        whitespace.push(b'\n');
        assert!(DetectorPack::load(&whitespace, Digest::of_bytes(&whitespace)).is_err());
        for mode in 0..5 {
            let mut v = pack_value();
            match mode {
                0 => v["shell"] = "execute".into(),
                1 => v["markers"][1]["rule_id"] = "known-marker".into(),
                2 => v["schema_version"] = "0.2.0".into(),
                3 => {
                    v["markers"][0]["regex"] = ".*".into();
                }
                _ => {
                    v["markers"][0] = json!(["known-marker","// Generated by Sample","LINE_COMMENT",{"kind":"ALL_CAPTURED","paths":[]}])
                }
            }
            assert!(load(v).is_err());
        }
    }
    #[test]
    fn detector_registration_cannot_label_docs_notices_or_executable_text_optional() {
        for literal in [
            "/// Generated by Sample",
            "//! Generated by Sample",
            "// Copyright Example",
            "// Generated by Sample\nfn execute() {}",
            "/* not closed",
        ] {
            let mut v = pack_value();
            v["markers"][0]["literal"] = literal.into();
            assert!(load(v).is_err(), "{literal}");
        }
        let mut v = pack_value();
        v["metadata"][0]["pointer"] = "/license".into();
        assert!(load(v).is_err());
    }
    #[test]
    fn rust_lexer_separates_runtime_strings_docs_nested_comments_and_real_markers() {
        let text = r###"const A: &str = "// Generated by Sample";
const B: &str = r#"// Generated by Sample"#;
const C: &[u8] = br#"// Generated by Sample"#;
const D: &std::ffi::CStr = c"// Generated by Sample";
const E: &std::ffi::CStr = cr#"// Generated by Sample"#;
/// Generated by Sample
//! Generated by Sample
/* nested /* Generated by Sample */ tail */
// Generated by DifferentTool
// Generated by Sample
fn main() {}
"###;
        let (_, source, a) = run(text.as_bytes(), "a.rs", &pack());
        assert_eq!(count(&a, FindingCategory::ExplicitMarker), 1);
        assert!(count(&a, FindingCategory::ProtectedNotice) >= 2);
        assert!(count(&a, FindingCategory::Unknown) >= 2);
        assert!(a.coverage[0].syntax_complete);
        for f in a.findings() {
            f.payload.verify_locations(source.manifest()).unwrap();
        }
    }
    #[test]
    fn rust_marker_ranges_include_only_standalone_comment_lines_and_preserve_crlf() {
        let text = b"  // Generated by Sample\r\n/* Generated by Sample */\nfn main() {}\n";
        let (_, source, a) = run(text, "a.rs", &pack());
        assert_eq!(count(&a, FindingCategory::ExplicitMarker), 2);
        let ranges = a
            .findings()
            .iter()
            .filter(|f| f.payload.category() == FindingCategory::ExplicitMarker)
            .map(|f| {
                let r = f.payload.location().byte_range().unwrap();
                &text[r.start().get() as usize..r.end_exclusive().get() as usize]
            })
            .collect::<Vec<_>>();
        assert_eq!(
            ranges,
            vec![
                b"  // Generated by Sample\r\n".as_slice(),
                b"/* Generated by Sample */\n".as_slice()
            ]
        );
        assert_eq!(source.blobs().values().next().unwrap(), text);
    }
    #[test]
    fn inline_and_out_of_scope_markers_remain_ambiguous() {
        let (_, _, inline) = run(b"fn main() {} // Generated by Sample\n", "a.rs", &pack());
        assert_eq!(count(&inline, FindingCategory::ExplicitMarker), 0);
        assert_eq!(count(&inline, FindingCategory::Unknown), 1);
        let mut v = pack_value();
        v["markers"][0]["scope"] = json!({"kind":"EXACT_PATHS","paths":["allowed.rs"]});
        let p = load(v).unwrap();
        let (_, _, a) = run(b"// Generated by Sample\n", "other.rs", &p);
        assert_eq!(count(&a, FindingCategory::ExplicitMarker), 0);
    }
    #[test]
    fn malformed_rust_suppresses_optional_classification_in_the_entire_file() {
        for suffix in [
            "/* unclosed",
            "let s = r#\"unterminated",
            "let s = c\"unterminated",
            "#\"reserved\"#",
        ] {
            let text = format!("// Generated by Sample\n{suffix}");
            let (_, _, a) = run(text.as_bytes(), "a.rs", &pack());
            assert_eq!(count(&a, FindingCategory::ExplicitMarker), 0);
            assert!(!a.coverage[0].syntax_complete);
            assert!(a.withheld_from_model().contains(&"a.rs".parse().unwrap()));
        }
    }
    #[test]
    fn json_metadata_matches_exact_registered_path_key_and_value_without_rewriting() {
        let bytes = br#"{ "generator": "Sample", "other":"keep" }"#;
        let (_, source, a) = run(bytes, "meta.json", &pack());
        assert_eq!(count(&a, FindingCategory::Metadata), 1);
        let f = a
            .findings()
            .iter()
            .find(|f| f.payload.category() == FindingCategory::Metadata)
            .unwrap();
        let range = f.payload.location().byte_range().unwrap();
        assert_eq!(
            &bytes[range.start().get() as usize..range.end_exclusive().get() as usize],
            br#""Sample""#
        );
        assert_eq!(source.blobs().values().next().unwrap(), bytes);
        let (_, _, wrong_path) = run(bytes, "unregistered.json", &pack());
        assert_eq!(count(&wrong_path, FindingCategory::Metadata), 0);
        let (_, _, wrong_value) = run(br#"{"generator":"Different"}"#, "meta.json", &pack());
        assert_eq!(count(&wrong_value, FindingCategory::Metadata), 0);
    }
    #[test]
    fn json_duplicate_keys_malformed_documents_and_array_roots_are_preserved() {
        for bytes in [
            br#"{"generator":"Sample","generator":"Other"}"#.as_slice(),
            br#"{"generator":"Sample","\u0067enerator":"Other"}"#,
            br#"{"generator":"Sample",}"#,
            br#"["Sample"]"#,
        ] {
            let (_, _, a) = run(bytes, "meta.json", &pack());
            assert_eq!(count(&a, FindingCategory::Metadata), 0);
            assert!(!a.coverage[0].syntax_complete);
        }
    }
    #[test]
    fn nested_json_object_pointers_decode_escaped_keys_and_skip_arrays() {
        let mut v = pack_value();
        v["metadata"][0]["pointer"] = "/a~1b/~0tool".into();
        let p = load(v).unwrap();
        let (_, _, a) = run(br#"{"a/b":{"~tool":"Sample"}}"#, "meta.json", &p);
        assert_eq!(count(&a, FindingCategory::Metadata), 1);
        let (_, _, a) = run(br#"{"a/b":[{"~tool":"Sample"}]}"#, "meta.json", &p);
        assert_eq!(count(&a, FindingCategory::Metadata), 0);
        for bad in ["generator", "/bad~2escape"] {
            let mut v = pack_value();
            v["metadata"][0]["pointer"] = bad.into();
            assert!(load(v).is_err());
        }
    }
    #[test]
    fn hazards_are_redacted_and_unsupported_bytes_remain_visible_and_withheld() {
        let t = Temp::new();
        t.write("a.rs",b"const API_KEY: &str = \"do-not-copy-me\";\nconst URL: &str = \"https://example.invalid\";\n");
        t.write("raw.bin", b"\0\xff");
        t.write("NOTICE", b"required attribution");
        let source = t.capture();
        let a = analyze(&source, &pack(), &limits(), || Ok(())).unwrap();
        assert_eq!(count(&a, FindingCategory::SecretCandidate), 1);
        assert!(count(&a, FindingCategory::Telemetry) > 0);
        assert!(count(&a, FindingCategory::ProtectedNotice) > 0);
        assert_eq!(a.coverage().len(), 3);
        assert!(a.coverage().iter().any(|c| c.path.as_str() == "raw.bin"
            && !c.syntax_complete
            && c.adapter == "preserved-unsupported-encoding"));
        assert!(a.withheld_from_model().contains(&"a.rs".parse().unwrap()));
        assert!(
            a.withheld_from_model()
                .contains(&"raw.bin".parse().unwrap())
        );
        for f in a.findings() {
            assert!(
                !serde_json::to_string(f.payload())
                    .unwrap()
                    .contains("do-not-copy-me")
            );
        }
    }
    #[test]
    fn eligibility_never_infers_profile_qualification_or_remaining_mutation_budget() {
        let p = pack();
        let (_, _, a) = run(b"// Generated by Sample\n", "a.rs", &p);
        assert_eq!(a.pack_digest(), p.digest());
        let f = a
            .findings()
            .iter()
            .find(|f| f.payload.category() == FindingCategory::ExplicitMarker)
            .unwrap();
        let facts = f.facts(Gate::Unknown, Gate::Unknown);
        assert_eq!(facts.profile_qualified, Gate::Unknown);
        assert_eq!(facts.budget_available, Gate::Unknown);
        assert_eq!(facts.content, ContentStatus::OptionalMarker);
        assert_eq!(facts.analysis_complete, Gate::Pass);
        assert_eq!(facts.protected_overlap_clear, Gate::Pass);
    }
    #[test]
    fn analysis_enforces_size_finding_and_guard_budgets_without_truncated_success() {
        let t = Temp::new();
        t.write("a.rs", b"// Generated by Sample\n");
        let source = t.capture();
        let p = pack();
        let mut cap = limits();
        cap.max_findings = 0;
        assert!(analyze(&source, &p, &cap, || Ok(())).is_err());
        cap.max_findings = 100;
        cap.max_file_bytes = 0;
        let a = analyze(&source, &p, &cap, || Ok(())).unwrap();
        assert_eq!(count(&a, FindingCategory::ExplicitMarker), 0);
        assert!(!a.coverage()[0].syntax_complete);
        assert!(analyze(&source, &p, &limits(), || Err(invalid("cancelled"))).is_err());
    }
}
