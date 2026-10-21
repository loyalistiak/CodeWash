//! Select complete captured files after secret screening and exact token counting.
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "Some context observations are exposed for contract tests."
    )
)]
use crate::{
    analysis::{self, AnalysisLimits, DetectorPack},
    domain::{
        artifact::Entry,
        identity::{Digest, IdentityError, OperationId, RelativePath, WireVersion},
        model::{ContextFile, ContextRole, Intent, ModelRequest},
        profiles::ModelDefinition,
        validation::invalid,
    },
    ports::model::TokenCounter,
    workspace::capture::CapturedSource,
};
pub struct ContextSelection {
    pub editable: Vec<RelativePath>,
    pub read_only: Vec<RelativePath>,
}
pub struct PreparedContext {
    request: ModelRequest,
    api: serde_json::Value,
    input_tokens: u64,
    profile_digest: Digest,
}
impl PreparedContext {
    pub fn request(&self) -> &ModelRequest {
        &self.request
    }
    pub fn api(&self) -> &serde_json::Value {
        &self.api
    }
    pub fn input_tokens(&self) -> u64 {
        self.input_tokens
    }
    pub fn verify_profile(&self, p: &ModelDefinition) -> Result<(), IdentityError> {
        if Digest::of_bytes(&serde_json::to_vec(p)?) != self.profile_digest {
            return Err(invalid("prepared context model profile changed"));
        }
        Ok(())
    }
}
fn excluded(path: &RelativePath) -> bool {
    path.as_str().split('/').any(|p| {
        let p = p.to_ascii_lowercase();
        p == ".git"
            || p == ".ssh"
            || p == ".aws"
            || p == ".config"
            || p == ".env"
            || p.starts_with(".env.")
            || p == "credentials"
            || p == "credentials.json"
            || p == "id_rsa"
            || p == "id_ed25519"
    })
}
pub struct ContextRequest<'a> {
    pub source: &'a CapturedSource,
    pub pack: &'a DetectorPack,
    pub selection: ContextSelection,
    pub intents: Vec<Intent>,
    pub call_id: OperationId,
    pub profile: &'a ModelDefinition,
    pub run_token_cap: u64,
}
pub fn prepare(
    r: ContextRequest<'_>,
    counter: &mut (impl TokenCounter + ?Sized),
    mut guard: impl FnMut() -> Result<(), IdentityError>,
) -> Result<PreparedContext, IdentityError> {
    guard()?;
    r.profile.validate()?;
    let analysis = analysis::analyze(
        r.source,
        r.pack,
        &AnalysisLimits {
            max_file_bytes: 8192,
            max_findings: 10000,
        },
        &mut guard,
    )?;
    let mut paths = std::collections::BTreeMap::new();
    for (files, role) in [
        (r.selection.editable, ContextRole::Editable),
        (r.selection.read_only, ContextRole::ReadOnly),
    ] {
        for path in files {
            if paths.insert(path, role).is_some() {
                return Err(invalid("duplicate selected context path"));
            }
        }
    }
    if paths.len() > r.profile.context.max_files.get().min(4) as usize {
        return Err(invalid("too many complete context files"));
    }
    let mut files = vec![];
    for (path, role) in paths {
        guard()?;
        if excluded(&path)
            || analysis.withheld_from_model().contains(&path)
            || !analysis
                .coverage()
                .iter()
                .any(|f| f.path == path && f.syntax_complete)
        {
            return Err(invalid(
                "context file is excluded, secret-bearing or unsupported",
            ));
        }
        let Some(Entry::File { blob_hash, .. }) = r.source.manifest().entry(&path) else {
            return Err(invalid("context path is not a captured regular file"));
        };
        let bytes = r
            .source
            .blobs()
            .get(blob_hash)
            .ok_or(IdentityError::MissingBlob)?;
        if bytes.len() as u64 > r.profile.context.max_file_bytes.get().min(8192) {
            return Err(invalid("complete context file exceeds profile limit"));
        }
        let content_utf8 = std::str::from_utf8(bytes)
            .map_err(|_| invalid("model context is not UTF8"))?
            .to_owned();
        files.push(ContextFile {
            path,
            blob_hash: *blob_hash,
            role,
            content_utf8,
        });
    }
    let intent_path: RelativePath = "codewash-intent.txt".parse()?;
    if r.intents.iter().any(|i| {
        crate::analysis::protections::scan(&intent_path, i.instruction.as_bytes())
            .iter()
            .any(|m| m.category == crate::domain::records::FindingCategory::SecretCandidate)
    }) {
        return Err(invalid("explicit instruction contains a possible secret"));
    }
    let request = ModelRequest {
        schema_version: WireVersion::V0_1_0,
        call_id: r.call_id,
        artifact_hash: r.source.manifest().digest()?,
        intents: r.intents,
        files,
    };
    let api = super::ollama::chat_request(&request, r.profile)?;
    guard()?;
    let count = counter.count(&api, r.profile)?;
    guard()?;
    if count.tokenizer != r.profile.tokenizer.digest
        || count.template != r.profile.template.digest
        || count.request_digest != Digest::of_bytes(&serde_json::to_vec(&api)?)
        || count.input_tokens == 0
        || count.input_tokens > r.run_token_cap.min(r.profile.context.input_tokens.get())
        || count
            .input_tokens
            .checked_add(r.profile.context.output_tokens.get())
            .is_none_or(|n| n > r.profile.context.window_tokens.get())
    {
        return Err(invalid(
            "unverified tokenizer/template count or exhausted context budget",
        ));
    }
    Ok(PreparedContext {
        request,
        api,
        input_tokens: count.input_tokens,
        profile_digest: Digest::of_bytes(&serde_json::to_vec(r.profile)?),
    })
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) mod tests {
    use super::*;
    use crate::{
        domain::{
            identity::UInt,
            model::IntentKind,
            profiles::{Definition, DocumentPin, Generation, ModelContext},
        },
        ports::model::TokenObservation,
        validation::plan::tests::Fixture,
    };
    pub fn profile(f: &Fixture) -> ModelDefinition {
        let Definition::Runner(r) = &f
            .registry
            .resolve(
                &f.policy
                    .record()
                    .payload()
                    .configuration()
                    .execution
                    .profile,
            )
            .unwrap()
            .definition
        else {
            unreachable!()
        };
        let pin = |name: &str, bytes: &[u8]| DocumentPin {
            name: name.into(),
            digest: Digest::of_bytes(bytes),
        };
        ModelDefinition {
            adapter_id: "ollama-chat-v1".into(),
            runtime: r.runtime.clone(),
            seccomp: r.seccomp.clone(),
            environment: r.environment.clone(),
            model_name: "fixture:1".into(),
            model_manifest_digest: Digest::of_bytes(b"model"),
            weight_manifest: pin("weights", b"weights"),
            template: pin("chat-template", b"template"),
            tokenizer: pin("tokenizer", b"tokenizer"),
            transport: "CONTAINER_STDIO_HTTP_V1".into(),
            request_template: pin("request", &super::super::ollama::template_bytes().unwrap()),
            response_schema: pin("response", &super::super::ollama::schema_bytes().unwrap()),
            context: ModelContext {
                window_tokens: UInt::new(8192),
                input_tokens: UInt::new(6144),
                output_tokens: UInt::new(2048),
                max_files: UInt::new(4),
                max_file_bytes: UInt::new(8192),
            },
            generation: Generation {
                temperature: "0".into(),
                seed: "42".into(),
                stream: false,
                keep_alive: "0".into(),
            },
            connect_timeout_ms: UInt::new(2000),
            response_timeout_ms: UInt::new(600000),
            limits: r.limits.clone(),
        }
    }
    pub struct Counter {
        pub tokens: u64,
        pub mismatch: bool,
        pub calls: usize,
    }
    impl Default for Counter {
        fn default() -> Self {
            Self {
                tokens: 512,
                mismatch: false,
                calls: 0,
            }
        }
    }
    impl TokenCounter for Counter {
        fn count(
            &mut self,
            request: &serde_json::Value,
            p: &ModelDefinition,
        ) -> Result<TokenObservation, IdentityError> {
            self.calls += 1;
            assert!(
                request["messages"][0]["content"]
                    .as_str()
                    .unwrap()
                    .starts_with(super::super::ollama::SYSTEM)
            );
            assert!(request["format"].is_object());
            assert!(request.get("think").is_none());
            assert!(request.get("tools").is_none());
            Ok(TokenObservation {
                tokenizer: p.tokenizer.digest,
                template: p.template.digest,
                request_digest: if self.mismatch {
                    Digest::of_bytes(b"wrong")
                } else {
                    Digest::of_bytes(&serde_json::to_vec(request)?)
                },
                input_tokens: self.tokens,
            })
        }
    }
    pub fn prepare_fixture(
        f: &Fixture,
        p: &ModelDefinition,
        c: &mut Counter,
    ) -> Result<PreparedContext, IdentityError> {
        prepare(
            ContextRequest {
                source: &f.source,
                pack: &f.pack,
                selection: ContextSelection {
                    editable: vec!["src/lib.rs".parse().unwrap()],
                    read_only: vec![],
                },
                intents: vec![Intent {
                    intent_id: OperationId::from_random_bytes([7; 16]),
                    kind: IntentKind::Refactor,
                    instruction: "Rename a local value".into(),
                    target_paths: vec!["src/lib.rs".parse().unwrap()],
                }],
                call_id: OperationId::from_random_bytes([8; 16]),
                profile: p,
                run_token_cap: 6144,
            },
            c,
            || Ok(()),
        )
    }
    #[test]
    fn complete_context_requires_exact_token_template_and_reserved_output_budget() {
        let f = Fixture::new();
        let p = profile(&f);
        let mut c = Counter::default();
        let prepared = prepare_fixture(&f, &p, &mut c).unwrap();
        assert_eq!(prepared.input_tokens(), 512);
        assert_eq!(
            prepared.request().files[0].content_utf8.as_bytes(),
            f.source
                .blobs()
                .get(&prepared.request().files[0].blob_hash)
                .unwrap()
        );
        c.mismatch = true;
        assert!(prepare_fixture(&f, &p, &mut c).is_err());
        c.mismatch = false;
        c.tokens = 6145;
        assert!(prepare_fixture(&f, &p, &mut c).is_err());
        let mut changed = p.clone();
        changed.request_template.digest = Digest::of_bytes(b"other");
        assert!(prepare_fixture(&f, &changed, &mut c).is_err());
        changed = p.clone();
        changed.model_manifest_digest = Digest::of_bytes(b"changed");
        assert!(prepared.verify_profile(&changed).is_err());
    }
    #[test]
    fn secret_credential_unsupported_and_oversized_context_never_reaches_counter() {
        for (path, bytes) in [
            (
                "src/lib.rs",
                b"pub const API_KEY: &str = \"abc\";".as_slice(),
            ),
            (".env", b"SAFE=1"),
            ("blob.bin", b"\0\xff"),
            ("src/lib.rs", &vec![b' '; 8193]),
        ] {
            let mut f = Fixture::new();
            f.disk.write(path, bytes);
            f.source = f.disk.capture();
            let p = profile(&f);
            let mut c = Counter::default();
            let result = prepare(
                ContextRequest {
                    source: &f.source,
                    pack: &f.pack,
                    selection: ContextSelection {
                        editable: vec![path.parse().unwrap()],
                        read_only: vec![],
                    },
                    intents: vec![Intent {
                        intent_id: OperationId::from_random_bytes([7; 16]),
                        kind: IntentKind::Refactor,
                        instruction: "Refactor".into(),
                        target_paths: vec![path.parse().unwrap()],
                    }],
                    call_id: OperationId::from_random_bytes([8; 16]),
                    profile: &p,
                    run_token_cap: 6144,
                },
                &mut c,
                || Ok(()),
            );
            assert!(result.is_err(), "{path}");
            assert_eq!(c.calls, 0);
        }
    }
}
