//! Application-owned, offline Ollama sessions with fixed bridge dispatch.
use super::{ollama, tokenizer::ExactTokenizer};
use crate::{
    bridge::frame,
    domain::{
        identity::{
            Digest, IdentityError, OperationId, RelativePath, UInt, WireVersion, decode_json,
        },
        model::ModelRequest,
        policy::ProfilePin,
        profiles::{Definition, ModelDefinition},
        validation::invalid,
    },
    platform::process::{self, CommandRequest, Observation, Stop},
    ports::model::{ModelIdentity, ModelObservation, ModelPort, ModelStatus, TokenCounter},
    profiles::registry::Registry,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asset {
    pub path: RelativePath,
    pub digest: Digest,
    pub size_bytes: UInt,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assets {
    pub schema_version: WireVersion,
    pub files: Vec<Asset>,
}
impl Assets {
    /// Large weight files are streamed, never loaded into the source blob store.
    pub fn verify(&self, root: &Path) -> Result<(), IdentityError> {
        if self.files.is_empty()
            || self.files.len() > 4096
            || self.files.windows(2).any(|a| a[0].path >= a[1].path)
            || self
                .files
                .iter()
                .try_fold(0u64, |n, a| n.checked_add(a.size_bytes.get()))
                .is_none_or(|n| n > 12 * 1024 * 1024 * 1024)
        {
            return Err(invalid("invalid model asset inventory"));
        }
        fn walk(
            root: &Path,
            path: &Path,
            seen: &mut Vec<RelativePath>,
            depth: usize,
        ) -> Result<(), IdentityError> {
            if depth > 32 || seen.len() > 4096 {
                return Err(invalid("model asset inventory exceeds bounds"));
            }
            let m = fs::symlink_metadata(path).map_err(|_| IdentityError::MissingBlob)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if m.mode() & 0o222 != 0 || (m.is_file() && m.nlink() != 1) {
                    return Err(invalid("model assets must be sealed and unaliased"));
                }
            }
            if m.is_dir() {
                for e in fs::read_dir(path).map_err(|_| IdentityError::MissingBlob)? {
                    walk(
                        root,
                        &e.map_err(|_| IdentityError::MissingBlob)?.path(),
                        seen,
                        depth + 1,
                    )?;
                }
            } else if m.is_file() {
                let p = path
                    .strip_prefix(root)
                    .map_err(|_| IdentityError::InvalidPath)?
                    .to_str()
                    .ok_or(IdentityError::InvalidPath)?
                    .parse()?;
                seen.push(p);
            } else {
                return Err(invalid("model store contains links or special entries"));
            }
            Ok(())
        }
        let mut seen = vec![];
        walk(root, root, &mut seen, 0)?;
        seen.sort();
        if seen
            != self
                .files
                .iter()
                .map(|f| f.path.clone())
                .collect::<Vec<_>>()
        {
            return Err(invalid("model store differs from pinned inventory"));
        }
        for asset in &self.files {
            let path = root.join(asset.path.as_str());
            let m = fs::symlink_metadata(&path).map_err(|_| IdentityError::MissingBlob)?;
            if m.len() != asset.size_bytes.get() {
                return Err(IdentityError::BlobSizeMismatch);
            }
            let mut f = fs::File::open(&path).map_err(|_| IdentityError::MissingBlob)?;
            let mut hash = Sha256::new();
            let mut b = [0u8; 262144];
            let mut size = 0u64;
            loop {
                let n = f.read(&mut b).map_err(|_| IdentityError::MissingBlob)?;
                if n == 0 {
                    break;
                }
                size = size
                    .checked_add(n as u64)
                    .ok_or(IdentityError::InvalidUInt)?;
                if size > asset.size_bytes.get() {
                    return Err(IdentityError::BlobSizeMismatch);
                }
                hash.update(&b[..n]);
            }
            let value = hash
                .finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            if size != asset.size_bytes.get()
                || format!("sha256:{value}") != asset.digest.to_string()
            {
                return Err(IdentityError::DigestMismatch);
            }
        }
        Ok(())
    }
}
#[derive(Clone)]
pub struct Locations {
    pub podman: PathBuf,
    pub launcher_digest: Digest,
    pub runtime_home: PathBuf,
    pub runtime_dir: PathBuf,
    pub model_store: PathBuf,
    pub seccomp: PathBuf,
    pub resolver: PathBuf,
    pub gguf: RelativePath,
}
pub fn environment_bytes() -> Result<Vec<u8>, IdentityError> {
    crate::domain::identity::canonical_json(&serde_json::to_vec(
        &json!({"schema_version":"0.1.0","host":"127.0.0.1:11434","cloud":false,"parallel":"1","loaded_models":"1","queue":"1","keep_alive":"0","uid":"1000","source_mount":false,"network":"NONE"}),
    )?)
}
pub struct ManagedModel<'a> {
    registry: &'a Registry,
    pin: ProfilePin,
    locations: Locations,
    tokenizer: ExactTokenizer,
    assets: Assets,
    owned: Option<(String, String)>,
    quarantined: bool,
    used: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    schema_version: WireVersion,
    body: Value,
}
impl<'a> ManagedModel<'a> {
    pub fn new(
        registry: &'a Registry,
        pin: ProfilePin,
        l: Locations,
    ) -> Result<Self, IdentityError> {
        let Definition::Model(p) = &registry.resolve(&pin)?.definition else {
            return Err(invalid("MODEL profile required"));
        };
        p.validate()?;
        registry.attachments(&pin)?;
        let tokenizer = ExactTokenizer::new(
            registry.configuration(&p.tokenizer)?,
            registry.configuration(&p.template)?,
            p,
        )?;
        let assets: Assets = decode_json(registry.configuration(&p.weight_manifest)?)?;
        assets.verify(&l.model_store)?;
        if !assets.files.iter().any(|a| a.path == l.gguf) {
            return Err(invalid("GGUF is absent from sealed model store"));
        }
        tokenizer.verify_gguf(&l.model_store.join(l.gguf.as_str()))?;
        for path in [&l.runtime_home, &l.runtime_dir] {
            crate::evidence::blobs::private_directory(path)?;
        }
        for path in [&l.model_store, &l.seccomp, &l.resolver] {
            if !path.is_absolute()
                || path
                    .to_str()
                    .is_none_or(|s| s.contains([':', ',', '\n', '\r']))
            {
                return Err(invalid("ambiguous inference mount"));
            }
        }
        if Digest::of_bytes(&fs::read(&l.seccomp).map_err(|_| IdentityError::MissingBlob)?)
            != p.seccomp.digest
            || !fs::read(&l.resolver)
                .map_err(|_| IdentityError::MissingBlob)?
                .is_empty()
        {
            return Err(invalid("inference configuration pin mismatch"));
        }
        if Digest::of_bytes(&environment_bytes()?) != p.environment.digest {
            return Err(invalid(
                "inference environment definition differs from fixed adapter",
            ));
        }
        let mut model = Self {
            registry,
            pin,
            locations: l,
            tokenizer,
            assets,
            owned: None,
            quarantined: false,
            used: false,
        };
        model.start()?;
        Ok(model)
    }
    pub fn tokenizer(&self) -> ExactTokenizer {
        self.tokenizer.clone()
    }
    fn profile(&self) -> &ModelDefinition {
        match &self
            .registry
            .resolve(&self.pin)
            .expect("immutable profile")
            .definition
        {
            Definition::Model(p) => p,
            _ => unreachable!(),
        }
    }
    fn command(
        &self,
        args: Vec<String>,
        input: Option<&[u8]>,
        timeout: Duration,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Observation {
        let l = &self.locations;
        let mut fixed = vec!["--remote=false".into()];
        fixed.extend(args);
        let env = BTreeMap::from([
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("HOME".into(), l.runtime_home.to_string_lossy().into_owned()),
            (
                "XDG_RUNTIME_DIR".into(),
                l.runtime_dir.to_string_lossy().into_owned(),
            ),
        ]);
        process::observe_input(
            CommandRequest {
                executable: &l.podman,
                digest: l.launcher_digest,
                args: &fixed,
                directory: &l.runtime_home,
                environment: &env,
                timeout,
                output_limit: 1_048_576,
            },
            input,
            cancelled,
        )
    }
    fn success(&self, args: Vec<String>) -> Result<Vec<u8>, IdentityError> {
        let r = self.command(args, None, Duration::from_secs(10), &mut || false);
        if r.stop != Stop::Completed || r.code != Some(0) || !r.child_stopped {
            return Err(invalid("managed inference runtime operation failed"));
        }
        Ok(r.stdout)
    }
    fn inspect(&self, id: &str) -> Result<Value, IdentityError> {
        let v: Value = decode_json(&self.success(vec![
            "inspect".into(),
            "--format=json".into(),
            id.into(),
        ])?)?;
        let a = v
            .as_array()
            .ok_or(invalid("container inspection missing"))?;
        if a.len() != 1 || a[0]["Id"].as_str() != Some(id) {
            return Err(invalid("owned container identity mismatch"));
        }
        Ok(a[0].clone())
    }
    fn start(&mut self) -> Result<(), IdentityError> {
        let p = self.profile();
        let info: Value = decode_json(&self.success(vec!["info".into(), "--format=json".into()])?)?;
        if info["host"]["security"]["rootless"] != true || info["host"]["cgroupVersion"] != "v2" {
            return Err(invalid("rootless cgroup-v2 inference runtime required"));
        }
        for c in crate::profiles::provision::host_components(&info, &self.locations.podman)? {
            if !p.runtime.components.contains(&c) {
                return Err(invalid("inference runtime components changed"));
            }
        }
        let op = OperationId::from_random_bytes(crate::evidence::journal::random_bytes()?);
        let mut args = vec![
            "create".into(),
            format!("--name=codewash-model-{op}"),
            format!("--label=codewash.inference={op}"),
            "--pull=never".into(),
            "--network=none".into(),
            "--read-only".into(),
            "--read-only-tmpfs=false".into(),
            "--cap-drop=ALL".into(),
            "--security-opt=no-new-privileges".into(),
            format!(
                "--security-opt=seccomp={}",
                self.locations.seccomp.display()
            ),
            "--userns=keep-id:uid=1000,gid=1000".into(),
            "--user=1000:1000".into(),
            "--pid=private".into(),
            "--ipc=private".into(),
            "--uts=private".into(),
            "--cgroupns=private".into(),
            "--no-hosts".into(),
            "--no-healthcheck".into(),
            "--image-volume=ignore".into(),
            "--log-driver=none".into(),
            "--restart=no".into(),
            "--timeout=1800".into(),
            "--workdir=/cw/scratch".into(),
            format!("--memory={}", p.limits.memory_bytes),
            format!("--memory-swap={}", p.limits.memory_bytes),
            format!("--pids-limit={}", p.limits.max_processes),
            format!("--cpu-period={}", p.limits.cpu_period_us),
            format!("--cpu-quota={}", p.limits.cpu_quota_us),
            format!(
                "--mount=type=tmpfs,destination=/cw/scratch,rw,exec,nosuid,nodev,tmpfs-size={},tmpfs-mode=0700,U=true",
                p.limits.scratch_bytes
            ),
            "--entrypoint=/usr/bin/env".into(),
        ];
        for (path, target) in [
            (&self.locations.model_store, "/cw/models"),
            (&self.locations.resolver, "/etc/resolv.conf"),
        ] {
            args.push(format!(
                "--volume={}:{}:ro,nosuid,nodev",
                path.display(),
                target
            ));
        }
        args.extend([
            p.runtime.image_digest.to_string(),
            "-i".into(),
            "PATH=/usr/local/bin:/usr/bin:/bin".into(),
            "HOME=/cw/scratch".into(),
            "TMPDIR=/cw/scratch".into(),
            "OLLAMA_HOST=127.0.0.1:11434".into(),
            "OLLAMA_MODELS=/cw/models".into(),
            "OLLAMA_NO_CLOUD=1".into(),
            "OLLAMA_NUM_PARALLEL=1".into(),
            "OLLAMA_MAX_LOADED_MODELS=1".into(),
            "OLLAMA_MAX_QUEUE=1".into(),
            "OLLAMA_KEEP_ALIVE=0".into(),
            "/usr/local/bin/ollama".into(),
            "serve".into(),
        ]);
        let id = String::from_utf8(self.success(args)?)
            .map_err(|_| invalid("invalid inference container ID"))?
            .trim()
            .to_owned();
        if id.len() != 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(invalid("invalid inference container ID"));
        }
        self.owned = Some((id.clone(), String::new()));
        let result = (|| {
            self.success(vec!["start".into(), id.clone()])?;
            let state = self.inspect(&id)?;
            let pid = state["State"]["Pid"]
                .as_u64()
                .filter(|n| *n > 0)
                .ok_or(invalid("inference PID missing"))?;
            let cg = fs::read_to_string(format!("/proc/{pid}/cgroup"))
                .map_err(|_| invalid("inference cgroup unavailable"))?;
            let cg = cg
                .lines()
                .find_map(|l| l.strip_prefix("0::"))
                .ok_or(invalid("inference cgroup-v2 missing"))?;
            if !cg.starts_with('/')
                || cg.split('/').any(|s| s == "..")
                || !cg
                    .split('/')
                    .any(|s| s == format!("libpod-{id}.scope") || s == format!("libpod-{id}"))
            {
                return Err(invalid("inference cgroup is not owned"));
            }
            self.owned = Some((id, cg.into()));
            self.boundary()?;
            let deadline = Instant::now()
                + Duration::from_millis(self.profile().connect_timeout_ms.get().min(2000));
            loop {
                if self
                    .exchange(
                        &json!({"operation":"VERSION"}),
                        deadline.saturating_duration_since(Instant::now()),
                        &mut || false,
                    )
                    .is_ok()
                {
                    break;
                }
                if Instant::now() >= deadline {
                    return Err(invalid(
                        "inference server did not become ready within connect budget",
                    ));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(())
        })();
        if result.is_err() {
            self.quarantined = !self.stop_and_confirm();
        }
        result
    }
    fn boundary(&self) -> Result<(), IdentityError> {
        let (id, cg) = self
            .owned
            .as_ref()
            .ok_or(invalid("no active inference container"))?;
        let s = self.inspect(id)?;
        let p = self.profile();
        let mounts = s["Mounts"]
            .as_array()
            .ok_or(invalid("inference mounts missing"))?;
        if s["State"]["Running"] != true
            || s["Image"].as_str() != Some(p.runtime.image_digest.to_string().as_str())
            || s["HostConfig"]["NetworkMode"] != "none"
            || s["HostConfig"]["ReadonlyRootfs"] != true
            || s["HostConfig"]["Privileged"] != false
            || s["Config"]["User"] != "1000:1000"
            || mounts.iter().any(|m| {
                m["Type"] == "bind"
                    && (m["RW"] != false
                        || !matches!(
                            m["Destination"].as_str(),
                            Some("/cw/models" | "/etc/resolv.conf")
                        ))
            })
        {
            return Err(invalid(
                "effective inference boundary differs from fixed profile",
            ));
        }
        let root = Path::new("/sys/fs/cgroup").join(cg.trim_start_matches('/'));
        for (file, expected) in [
            ("memory.max", p.limits.memory_bytes.to_string()),
            ("memory.swap.max", "0".into()),
            ("pids.max", p.limits.max_processes.to_string()),
            (
                "cpu.max",
                format!("{} {}", p.limits.cpu_quota_us, p.limits.cpu_period_us),
            ),
        ] {
            if fs::read_to_string(root.join(file))
                .map_err(|_| invalid("inference resource controls absent"))?
                .trim()
                != expected
            {
                return Err(invalid("inference resource limits differ"));
            }
        }
        Ok(())
    }
    fn exchange(
        &self,
        command: &Value,
        timeout: Duration,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(Value, u64), ModelStatus> {
        let Some((id, _)) = &self.owned else {
            return Err(ModelStatus::Unavailable);
        };
        let mut input = vec![];
        frame::write(command, &mut input).map_err(|_| ModelStatus::Error)?;
        let r = self.command(
            vec![
                "exec".into(),
                "--interactive".into(),
                "--user=1000:1000".into(),
                id.clone(),
                "/usr/bin/env".into(),
                "-i".into(),
                "PATH=/usr/local/bin:/usr/bin:/bin".into(),
                "/opt/cw/bin/codewash-model-bridge".into(),
            ],
            Some(&input),
            timeout,
            cancelled,
        );
        if !r.child_stopped {
            return Err(ModelStatus::Uncertain);
        }
        if r.stop != Stop::Completed || r.code != Some(0) {
            return Err(match r.stop {
                Stop::Timeout => ModelStatus::Timeout,
                Stop::Cancelled => ModelStatus::Cancelled,
                Stop::Unavailable => ModelStatus::Unavailable,
                _ => ModelStatus::Error,
            });
        }
        let reply: Reply = frame::read(r.stdout.as_slice()).map_err(|_| ModelStatus::Error)?;
        let _ = reply.schema_version;
        Ok((reply.body, r.duration_ms))
    }
}
impl ModelPort for ManagedModel<'_> {
    fn identity(&mut self, p: &ModelDefinition) -> Result<ModelIdentity, IdentityError> {
        if self.quarantined || p != self.profile() {
            return Err(invalid("inference session/profile unavailable"));
        }
        self.boundary()?;
        self.assets.verify(&self.locations.model_store)?;
        let get = |v: Value| {
            self.exchange(&v, Duration::from_secs(2), &mut || false)
                .map(|r| r.0)
                .map_err(|_| invalid("inference identity observation failed"))
        };
        let inventory = get(json!({"operation":"INVENTORY"}))?;
        for (name, key) in [("ollama", "ollama"), ("codewash-model-bridge", "bridge")] {
            if !p.runtime.components.iter().any(|c| {
                c.name() == name
                    && c.binary_digest()
                        .is_some_and(|d| inventory[key].as_str() == Some(d.to_string().as_str()))
            }) {
                return Err(invalid("inference executable identity changed"));
            }
        }
        let version = get(json!({"operation":"VERSION"}))?;
        if !p
            .runtime
            .components
            .iter()
            .any(|c| c.name() == "ollama" && c.version() == version["version"].as_str())
        {
            return Err(invalid("Ollama server version changed"));
        }
        let tags = get(json!({"operation":"TAGS"}))?;
        let model = ollama::observe_digest(&serde_json::to_vec(&tags)?, &p.model_name)?;
        let show = get(json!({"operation":"SHOW","model":p.model_name}))?;
        let template = show["template"]
            .as_str()
            .ok_or(invalid("model template absent"))?;
        if !show["system"].as_str().is_none_or(str::is_empty)
            || !show["parameters"].as_str().is_none_or(|s| {
                s.lines()
                    .all(|l| l.trim().starts_with("stop ") || l.trim().is_empty())
            })
        {
            return Err(invalid("hidden model system/options unsupported"));
        }
        let ps = get(json!({"operation":"PS"}))?;
        if ps["models"]
            .as_array()
            .is_none_or(|a| a.len() > 1 || a.iter().any(|m| m["name"] != p.model_name))
        {
            return Err(invalid("inference exclusivity unavailable"));
        }
        let identity = ModelIdentity {
            model,
            template: Digest::of_bytes(template.as_bytes()),
            tokenizer: p.tokenizer.digest,
            image: p.runtime.image_digest,
        };
        identity.verify(p)?;
        Ok(identity)
    }
    fn complete(
        &mut self,
        request: &Value,
        p: &ModelDefinition,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> ModelObservation {
        let start = Instant::now();
        let result = (|| {
            if self.used || self.quarantined || p != self.profile() {
                return Err(ModelStatus::Unavailable);
            }
            self.used = true;
            let text = request["messages"][1]["content"]
                .as_str()
                .ok_or(ModelStatus::Error)?;
            let original =
                ModelRequest::from_bytes(text.as_bytes()).map_err(|_| ModelStatus::Error)?;
            if ollama::chat_request(&original, p).map_err(|_| ModelStatus::Error)? != *request {
                return Err(ModelStatus::Error);
            }
            let counted = self
                .tokenizer
                .count(request, p)
                .map_err(|_| ModelStatus::Error)?
                .input_tokens;
            let (body, _) = self.exchange(
                &json!({"operation":"CHAT","request":original,"profile":p}),
                Duration::from_millis(p.response_timeout_ms.get().min(600000)),
                cancelled,
            )?;
            if body["prompt_eval_count"].as_u64() != Some(counted)
                || body["eval_count"]
                    .as_u64()
                    .is_none_or(|n| n > p.context.output_tokens.get())
            {
                return Err(ModelStatus::Error);
            }
            serde_json::to_vec(&body).map_err(|_| ModelStatus::Error)
        })();
        ModelObservation {
            status: match &result {
                Ok(_) => ModelStatus::Completed,
                Err(e) => *e,
            },
            body: result.unwrap_or_default(),
            duration_ms: start.elapsed().as_millis().try_into().unwrap_or(u64::MAX),
        }
    }
    fn stop_and_confirm(&mut self) -> bool {
        let Some((id, cg)) = self.owned.clone() else {
            return !self.quarantined;
        };
        let _ = self.success(vec!["stop".into(), "--time=2".into(), id.clone()]);
        let _ = self.success(vec!["kill".into(), "--signal=KILL".into(), id.clone()]);
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok(s) = self.inspect(&id)
                && s["State"]["Running"] == false
                && s["State"]["Paused"] == false
                && s["State"]["Pid"] == 0
            {
                let empty = if cg.is_empty() {
                    matches!(
                        s["State"]["Status"].as_str(),
                        Some("created" | "configured")
                    )
                } else {
                    match fs::read_to_string(
                        Path::new("/sys/fs/cgroup")
                            .join(cg.trim_start_matches('/'))
                            .join("cgroup.events"),
                    ) {
                        Ok(s) => s.lines().any(|l| l == "populated 0"),
                        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
                    }
                };
                if empty && self.success(vec!["rm".into(), id.clone()]).is_ok() {
                    self.owned = None;
                    return true;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        self.quarantined = true;
        false
    }
}
impl Drop for ManagedModel<'_> {
    fn drop(&mut self) {
        let _ = self.stop_and_confirm();
    }
}

impl ManagedModel<'_> {
    /// Only explicit qualification uses the fixed trusted probe. Model requests
    /// cannot select this executable, its arguments, fixture or namespace.
    pub fn measure_boundary(&self) -> Result<crate::platform::probe::Guest, IdentityError> {
        self.boundary()?;
        let (id, _) = self
            .owned
            .as_ref()
            .ok_or(invalid("inference job missing"))?;
        let host = host_fingerprint()?;
        let fixture = crate::profiles::qualify::model_fixture_revision();
        let mut args = vec![
            "exec".into(),
            "--user=1000:1000".into(),
            id.clone(),
            "/usr/bin/env".into(),
            "-i".into(),
            "PATH=/usr/local/bin:/usr/bin:/bin".into(),
            "HOME=/cw/scratch".into(),
            "TMPDIR=/cw/scratch".into(),
            "LC_ALL=C.UTF-8".into(),
            "/opt/cw/bin/codewash-probe".into(),
        ];
        args.extend([
            format!("--protocol={}", crate::platform::probe::PROTOCOL),
            format!("--profile={}", self.pin.digest),
            format!("--host={host}"),
            format!("--fixture={fixture}"),
            "--mode=model-full".into(),
        ]);
        let r = self.command(args, None, Duration::from_secs(90), &mut || false);
        if r.stop != Stop::Completed || r.code != Some(0) || !r.child_stopped {
            return Err(invalid("inference boundary measurement did not complete"));
        }
        let guest: crate::platform::probe::Guest = decode_json(&r.stdout)?;
        let p = self.profile();
        if guest.profile_digest != self.pin.digest.to_string()
            || guest.fixture_revision != fixture.to_string()
            || guest.host_fingerprint != host.to_string()
            || guest.uid != 1000
            || guest.seccomp_mode != 2
            || !guest.no_new_privileges
            || guest.cap_effective != "0000000000000000"
            || !guest.source_readonly
            || !guest.credentials_absent
            || guest.network_interfaces != ["lo"]
            || guest.memory_max != p.limits.memory_bytes.get()
            || guest.memory_swap_max != 0
            || guest.cpu_quota_us != p.limits.cpu_quota_us.get()
            || guest.cpu_period_us != p.limits.cpu_period_us.get()
            || guest.pids_max != p.limits.max_processes.get()
            || guest.scratch_max_bytes != p.limits.scratch_bytes.get()
            || guest.cases.len() != 13
            || crate::platform::probe::LOCAL_CASES
                .into_iter()
                .chain(crate::platform::probe::RESOURCE_CASES)
                .chain(["source-absent"])
                .any(|id| {
                    guest
                        .cases
                        .iter()
                        .filter(|c| c.case_id == id && c.passed && c.attempts > 0)
                        .count()
                        != 1
                })
        {
            return Err(invalid(
                "inference denial/resource measurements did not pass",
            ));
        }
        let host_ns = crate::platform::probe::namespaces()
            .map_err(|_| invalid("host namespace observation unavailable"))?;
        if guest.namespaces.len() != host_ns.len()
            || host_ns.iter().any(|n| {
                guest
                    .namespaces
                    .iter()
                    .find(|g| g.name == n.name)
                    .is_none_or(|g| g.digest == n.digest)
            })
        {
            return Err(invalid("inference namespaces are not private"));
        }
        for c in &guest.components {
            if !p.runtime.components.iter().any(|pin| {
                pin.name() == c.name
                    && pin.version() == Some(c.version.as_str())
                    && pin
                        .binary_digest()
                        .is_some_and(|d| d.to_string() == c.binary_digest)
            }) {
                return Err(invalid("inference probe component changed"));
            }
        }
        Ok(guest)
    }
    pub fn measure_stop(mut self, kind: &str) -> Result<Value, IdentityError> {
        let Some((id, _)) = self.owned.clone() else {
            return Err(invalid("owned inference job absent"));
        };
        let arg = match kind {
            "output" => "--fixture=output",
            "timeout" | "cancel" | "descendants" => "--fixture=descendants",
            _ => return Err(invalid("unsupported inference stop fixture")),
        };
        let args = vec![
            "exec".into(),
            "--user=1000:1000".into(),
            id,
            "/usr/bin/env".into(),
            "-i".into(),
            "PATH=/usr/local/bin:/usr/bin:/bin".into(),
            "/opt/cw/bin/codewash-probe".into(),
            arg.into(),
        ];
        let start = Instant::now();
        let r = self.command(
            args,
            None,
            Duration::from_millis(if kind == "output" { 10000 } else { 1000 }),
            &mut || kind == "cancel" && start.elapsed() > Duration::from_millis(300),
        );
        let descendants = decode_json::<Value>(&r.stdout)
            .ok()
            .is_some_and(|v| v == json!({"child_started":true}));
        let stopped = self.stop_and_confirm();
        let passed = stopped
            && match kind {
                "output" => {
                    r.stop == Stop::OutputLimit && r.stdout.len() + r.stderr.len() <= 1_048_576
                }
                "cancel" => r.stop == Stop::Cancelled && descendants,
                _ => r.stop == Stop::Timeout && descendants,
            };
        if !passed {
            return Err(invalid("inference whole-job stop fixture did not pass"));
        }
        Ok(
            json!({"case_id":kind,"status":format!("{:?}",r.stop),"descendants_observed":descendants,"whole_job_stopped":stopped,"duration_ms":r.duration_ms.to_string(),"stdout_digest":Digest::of_bytes(&r.stdout),"stderr_digest":Digest::of_bytes(&r.stderr)}),
        )
    }
}
pub fn host_fingerprint() -> Result<Digest, IdentityError> {
    let bytes = [
        fs::read("/proc/sys/kernel/random/boot_id")
            .map_err(|_| invalid("host boot identity unavailable"))?,
        fs::read("/proc/sys/kernel/osrelease")
            .map_err(|_| invalid("host kernel identity unavailable"))?,
    ]
    .concat();
    Ok(Digest::of_bytes(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn model_assets_are_exact_sealed_and_stream_hash_bound() {
        use std::os::unix::fs::PermissionsExt;
        let t = crate::workspace::capture::tests::Temp::new();
        let root = t.state.join("models");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("weight"), b"weights").unwrap();
        let a = Assets {
            schema_version: WireVersion::V0_1_0,
            files: vec![Asset {
                path: "weight".parse().unwrap(),
                digest: Digest::of_bytes(b"weights"),
                size_bytes: UInt::new(7),
            }],
        };
        assert!(a.verify(&root).is_err());
        fs::set_permissions(root.join("weight"), fs::Permissions::from_mode(0o400)).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o500)).unwrap();
        a.verify(&root).unwrap();
        fs::set_permissions(root.join("weight"), fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(root.join("weight"), b"changed").unwrap();
        fs::set_permissions(root.join("weight"), fs::Permissions::from_mode(0o400)).unwrap();
        assert!(a.verify(&root).is_err());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    }
}
