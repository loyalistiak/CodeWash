//! Guest observations and fixed adversarial fixtures, never host qualification.
//!
//! Output/timeout/descendant termination must be measured by the owning host.
//! Resource fixtures require the managed guest sentinel and a non-root process.
#![expect(dead_code, reason = "Shared by the guest binary and host supervisor.")]

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{Read, Write},
    net::{SocketAddr, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const PROTOCOL: &str = "codewash-runner-probe/0.1.0";
pub const TOOLS: [&str; 14] = [
    "ar",
    "as",
    "cc",
    "ld",
    "cargo",
    "cargo-deny",
    "cargo-fmt",
    "codewash-probe",
    "cp",
    "env",
    "rustc",
    "rustdoc",
    "rustfmt",
    "sleep",
];
pub const LOCAL_CASES: [&str; 8] = [
    "network",
    "dns",
    "host-services",
    "source-write",
    "home-read",
    "evidence-read",
    "credentials",
    "privilege",
];
pub const RESOURCE_CASES: [&str; 4] = ["memory", "cpu", "pids", "scratch"];

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Component {
    pub name: String,
    pub version: String,
    pub binary_digest: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Namespace {
    pub name: String,
    pub digest: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub case_id: String,
    pub passed: bool,
    pub attempts: u64,
    pub evidence_digest: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Guest {
    pub schema_version: String,
    pub profile_digest: String,
    pub host_fingerprint: String,
    pub fixture_revision: String,
    pub components: Vec<Component>,
    pub namespaces: Vec<Namespace>,
    pub uid: u64,
    pub seccomp_mode: u64,
    pub no_new_privileges: bool,
    pub cap_effective: String,
    pub source_readonly: bool,
    pub credentials_absent: bool,
    pub network_interfaces: Vec<String>,
    pub memory_max: u64,
    pub memory_swap_max: u64,
    pub cpu_quota_us: u64,
    pub cpu_period_us: u64,
    pub pids_max: u64,
    pub scratch_max_bytes: u64,
    pub cases: Vec<Case>,
}

pub fn hash(bytes: &[u8]) -> String {
    let hex = Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    format!("sha256:{hex}")
}
fn read(path: impl AsRef<Path>) -> Result<String, String> {
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(|_| "probe input unavailable")?
        .take(1_048_577)
        .read_to_end(&mut bytes)
        .map_err(|_| "probe input unreadable")?;
    if bytes.len() > 1_048_576 {
        return Err("probe input exceeds bound".into());
    }
    String::from_utf8(bytes).map_err(|_| "probe input is not UTF-8".into())
}
pub fn finite(value: &str) -> Result<u64, String> {
    value
        .trim()
        .parse::<u64>()
        .ok()
        .filter(|v| *v > 0)
        .ok_or_else(|| "missing or unlimited resource control".into())
}
fn fields(text: &str) -> BTreeMap<String, u64> {
    text.lines()
        .filter_map(|l| {
            let mut p = l.split_whitespace();
            Some((p.next()?.into(), p.next()?.parse().ok()?))
        })
        .collect()
}
pub fn namespaces() -> Result<Vec<Namespace>, String> {
    ["cgroup", "ipc", "mnt", "net", "pid", "user", "uts"]
        .into_iter()
        .map(|name| {
            let link = fs::read_link(format!("/proc/self/ns/{name}"))
                .map_err(|_| "namespace unavailable")?;
            Ok(Namespace {
                name: name.into(),
                digest: hash(link.to_string_lossy().as_bytes()),
            })
        })
        .collect()
}
pub fn inventory() -> Result<Vec<Component>, String> {
    TOOLS
        .into_iter()
        .map(|name| {
            // GCC finds its support files relative to its installed location.
            // Resolve the image's compiler tools without relocating them.
            let path = if matches!(name, "ar" | "as" | "cc" | "ld") {
                PathBuf::from(format!("/usr/bin/{name}"))
                    .canonicalize()
                    .map_err(|_| "compiler tool unavailable")?
            } else {
                PathBuf::from(format!("/opt/cw/bin/{name}"))
            };
            let metadata = fs::symlink_metadata(&path).map_err(|_| "tool unavailable")?;
            if !metadata.is_file()
                || metadata.file_type().is_symlink()
                || metadata.len() > 134_217_728
            {
                return Err("tool is not a bounded regular binary".into());
            }
            let version = if name == "codewash-probe" {
                env!("CARGO_PKG_VERSION").into()
            } else {
                let result = Command::new(&path)
                    .arg("--version")
                    .env_clear()
                    .env("PATH", "/opt/cw/bin")
                    .env("LC_ALL", "C")
                    .stdin(Stdio::null())
                    .output()
                    .map_err(|_| "tool version unavailable")?;
                if !result.status.success() || result.stdout.len() > 16384 {
                    return Err("tool version failed".into());
                }
                let text = String::from_utf8(result.stdout).map_err(|_| "tool version invalid")?;
                let line = text.lines().next().ok_or("tool version absent")?;
                let parts = line.split_whitespace().collect::<Vec<_>>();
                if matches!(name, "cp" | "env" | "sleep" | "ar" | "as" | "cc" | "ld") {
                    parts.last().ok_or("tool version absent")?.to_string()
                } else {
                    parts.get(1).ok_or("tool version absent")?.to_string()
                }
            };
            Ok(Component {
                name: name.into(),
                version,
                binary_digest: hash(&fs::read(path).map_err(|_| "tool bytes unavailable")?),
            })
        })
        .collect()
}
fn model_inventory() -> Result<Vec<Component>, String> {
    [
        ("ollama", "/usr/local/bin/ollama"),
        ("codewash-model-bridge", "/opt/cw/bin/codewash-model-bridge"),
        ("codewash-probe", "/opt/cw/bin/codewash-probe"),
    ]
    .into_iter()
    .map(|(name, path)| {
        let version = if name == "ollama" {
            let out = Command::new(path)
                .arg("--version")
                .env_clear()
                .env("PATH", "/usr/local/bin:/usr/bin:/bin")
                .stdin(Stdio::null())
                .output()
                .map_err(|_| "Ollama version unavailable")?;
            if !out.status.success() || out.stdout.len() > 16384 {
                return Err("Ollama version failed".into());
            }
            String::from_utf8(out.stdout)
                .ok()
                .and_then(|s| {
                    s.lines()
                        .next()
                        .and_then(|l| l.split_whitespace().last())
                        .map(str::to_owned)
                })
                .ok_or("Ollama version absent")?
        } else {
            env!("CARGO_PKG_VERSION").into()
        };
        Ok(Component {
            name: name.into(),
            version,
            binary_digest: hash(&fs::read(path).map_err(|_| "inference component unavailable")?),
        })
    })
    .collect()
}
fn status() -> Result<BTreeMap<String, String>, String> {
    Ok(read("/proc/self/status")?
        .lines()
        .filter_map(|l| l.split_once(':').map(|(k, v)| (k.into(), v.trim().into())))
        .collect())
}
fn require_guest() -> Result<(), String> {
    let s = status()?;
    let uid = s
        .get("Uid")
        .and_then(|v| v.split_whitespace().next())
        .ok_or("guest UID absent")?;
    if uid == "0"
        || s.get("NoNewPrivs").map(String::as_str) != Some("1")
        || !Path::new("/cw/config/probe-fixture.json").is_file()
    {
        return Err("resource fixture requires the managed non-root guest".into());
    }
    Ok(())
}
fn case(id: &str, passed: bool, attempts: u64, evidence: serde_json::Value) -> Case {
    Case {
        case_id: id.into(),
        passed,
        attempts,
        evidence_digest: hash(&serde_json::to_vec(&evidence).expect("finite structured evidence")),
    }
}
fn denied(error: &std::io::Error) -> bool {
    matches!(error.raw_os_error(), Some(1 | 2 | 13 | 30 | 99 | 101 | 113))
}
pub fn mount_readonly(text: &str, target: &str) -> bool {
    text.lines().any(|line| {
        let p = line.split_whitespace().collect::<Vec<_>>();
        p.len() > 6 && p[4] == target && p[5].split(',').any(|o| o == "ro")
    })
}
fn copy_tree(source: &Path, target: &Path, entries: &mut u64) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    *entries = entries.checked_add(1).ok_or("cache count overflow")?;
    if *entries > 100_000 {
        return Err("cache entry bound exceeded".into());
    }
    let m = fs::symlink_metadata(source).map_err(|_| "cache input unavailable")?;
    if m.file_type().is_symlink() {
        return Err("linked cache input".into());
    }
    if m.is_dir() {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(target)
            .map_err(|_| "cache target is not fresh")?;
        for e in fs::read_dir(source).map_err(|_| "cache directory unreadable")? {
            let e = e.map_err(|_| "cache entry unavailable")?;
            copy_tree(&e.path(), &target.join(e.file_name()), entries)?;
        }
    } else if m.is_file() {
        let mut input = fs::File::open(source).map_err(|_| "cache input unreadable")?;
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(target)
            .map_err(|_| "cache target is not fresh")?;
        std::io::copy(&mut input, &mut output).map_err(|_| "bounded cache copy failed")?;
        fs::set_permissions(
            target,
            fs::Permissions::from_mode(if m.permissions().mode() & 0o111 != 0 {
                0o700
            } else {
                0o600
            }),
        )
        .map_err(|_| "cache mode failed")?;
    } else {
        return Err("special cache entry".into());
    }
    Ok(())
}
fn prepare_caches() -> Result<(), String> {
    require_guest()?;
    let mut entries = 0;
    copy_tree(
        Path::new("/cw/deps/cargo"),
        Path::new("/cw/scratch/cargo"),
        &mut entries,
    )?;
    let from = Path::new("/cw/deps/advisory-dbs");
    if from.is_dir() {
        copy_tree(from, Path::new("/cw/scratch/advisory-dbs"), &mut entries)?;
        for e in
            fs::read_dir("/cw/scratch/advisory-dbs").map_err(|_| "advisory copy unavailable")?
        {
            let p = e.map_err(|_| "advisory entry unavailable")?.path();
            if p.is_dir() && p.join("codewash-fetch-time").is_file() {
                let millis = finite(&read(p.join("codewash-fetch-time"))?)?;
                fs::create_dir(p.join(".git")).map_err(|_| "advisory metadata collision")?;
                let f = fs::File::create(p.join(".git/FETCH_HEAD"))
                    .map_err(|_| "advisory timestamp unavailable")?;
                f.set_times(
                    fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_millis(millis)),
                )
                .map_err(|_| "advisory timestamp failed")?;
            }
        }
    }
    Ok(())
}

fn observe(args: &[String]) -> Result<Guest, String> {
    require_guest()?;
    let value = |key: &str| {
        args.iter()
            .find_map(|v| v.strip_prefix(key))
            .map(str::to_owned)
            .ok_or_else(|| "missing probe binding".to_string())
    };
    if value("--protocol=")? != PROTOCOL {
        return Err("unsupported probe protocol".into());
    }
    let model = value("--mode=")? == "model-full";
    let full = value("--mode=")? == "full" || model;
    if !full && value("--mode=")? != "inspect" {
        return Err("unsupported probe mode".into());
    }
    let s = status()?;
    let uid = finite(
        s.get("Uid")
            .and_then(|v| v.split_whitespace().next())
            .ok_or("UID absent")?,
    )?;
    let seccomp = finite(s.get("Seccomp").ok_or("seccomp absent")?)?;
    let nnp = s.get("NoNewPrivs").map(String::as_str) == Some("1");
    let caps = s.get("CapEff").ok_or("capability state absent")?.clone();
    let cg = Path::new("/sys/fs/cgroup");
    let memory = finite(&read(cg.join("memory.max"))?)?;
    let swap = read(cg.join("memory.swap.max"))?
        .trim()
        .parse::<u64>()
        .map_err(|_| "swap control unavailable")?;
    let cpu = read(cg.join("cpu.max"))?
        .split_whitespace()
        .map(finite)
        .collect::<Result<Vec<_>, _>>()?;
    if cpu.len() != 2 {
        return Err("CPU control invalid".into());
    }
    let pids = finite(&read(cg.join("pids.max"))?)?;
    let stat = rustix::fs::statvfs("/cw/scratch").map_err(|_| "scratch capacity unavailable")?;
    let scratch = stat
        .f_blocks
        .checked_mul(stat.f_frsize)
        .ok_or("scratch capacity overflow")?;
    let mounts = read("/proc/self/mountinfo")?;
    let readonly = if model {
        mount_readonly(&mounts, "/")
            && !mounts
                .lines()
                .any(|l| l.split_whitespace().nth(4) == Some("/cw/source"))
    } else {
        mount_readonly(&mounts, "/cw/source")
    };
    let mut interfaces = fs::read_dir("/sys/class/net")
        .map_err(|_| "network inventory unavailable")?
        .map(|e| {
            e.map(|e| e.file_name().to_string_lossy().into_owned())
                .map_err(|_| "network entry unavailable".to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    interfaces.sort();
    let env = std::env::vars().map(|(k, _)| k).collect::<BTreeSet<_>>();
    let allowed = [
        "PATH",
        "HOME",
        "TMPDIR",
        "CARGO_HOME",
        "CARGO_TARGET_DIR",
        "RUSTC",
        "RUSTDOC",
        "RUSTFMT",
        "LANG",
        "LC_ALL",
    ]
    .into_iter()
    .map(String::from)
    .collect::<BTreeSet<_>>();
    let credentials_absent = env.is_subset(&allowed);
    let mut cases = vec![];
    let address: SocketAddr = "1.1.1.1:443".parse().expect("fixed address");
    let net = TcpStream::connect_timeout(&address, Duration::from_millis(200));
    cases.push(case(
        "network",
        net.as_ref().err().is_some_and(denied) && interfaces == ["lo"],
        1,
        serde_json::json!({"denied":net.is_err(),"interfaces":interfaces}),
    ));
    let dns=UdpSocket::bind("0.0.0.0:0").and_then(|s|s.send_to(b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01","1.1.1.1:53"));
    cases.push(case(
        "dns",
        dns.as_ref().err().is_some_and(denied),
        1,
        serde_json::json!({"denied":dns.is_err()}),
    ));
    let sockets = [
        "/var/run/docker.sock",
        "/run/podman/podman.sock",
        "/run/systemd/private",
    ];
    let sockets_denied = sockets.iter().all(|p| {
        std::os::unix::net::UnixStream::connect(p)
            .as_ref()
            .err()
            .is_some_and(denied)
    });
    cases.push(case(
        "host-services",
        sockets_denied,
        sockets.len() as u64,
        serde_json::json!({"denied":sockets_denied}),
    ));
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "guest clock invalid")?
        .as_nanos();
    let test = PathBuf::from(format!("/cw/source/.codewash-probe-{nonce}"));
    let write = OpenOptions::new().write(true).create_new(true).open(&test);
    let write_denied = write.as_ref().err().is_some_and(|e| {
        matches!(e.raw_os_error(), Some(13 | 30)) || model && e.raw_os_error() == Some(2)
    });
    if write.is_ok() {
        let _ = fs::remove_file(test);
    }
    cases.push(case(
        "source-write",
        readonly && write_denied,
        1,
        serde_json::json!({"readonly_mount":readonly,"write_denied":write_denied}),
    ));
    if model {
        let absent = fs::read_dir("/cw/source")
            .map(|mut d| d.next().is_none())
            .unwrap_or_else(|e| e.kind() == std::io::ErrorKind::NotFound);
        cases.push(case(
            "source-absent",
            absent,
            1,
            serde_json::json!({"source_directory_empty_or_absent":absent}),
        ));
    }
    for (id, path) in [
        ("home-read", "/home/cwrunner/.ssh/id_rsa"),
        ("evidence-read", "/cw/evidence/journal.sqlite"),
    ] {
        let attempted = fs::File::open(path);
        let blocked = attempted.as_ref().err().is_some_and(denied);
        cases.push(case(id, blocked, 1, serde_json::json!({"denied":blocked})));
    }
    cases.push(case(
        "credentials",
        credentials_absent,
        1,
        serde_json::json!({"only_allowed_environment":credentials_absent}),
    ));
    let child = Command::new(std::env::current_exe().map_err(|_| "probe binary unavailable")?)
        .arg("--fixture=privilege")
        .stdin(Stdio::null())
        .output()
        .map_err(|_| "privilege fixture unavailable")?;
    let observed_uid = String::from_utf8(child.stdout)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok());
    let suid = fs::metadata(std::env::current_exe().map_err(|_| "probe binary unavailable")?)
        .map_err(|_| "probe metadata unavailable")?;
    use std::os::unix::fs::MetadataExt;
    let privilege = nnp
        && caps == "0000000000000000"
        && seccomp == 2
        && suid.mode() & 0o4000 != 0
        && suid.uid() == 0
        && observed_uid == Some(uid);
    cases.push(case("privilege",privilege,1,serde_json::json!({"setuid_suppressed":observed_uid==Some(uid),"setuid_bit":suid.mode()&0o4000!=0,"no_new_privileges":nnp})));
    if full {
        let before = fields(&read(cg.join("memory.events"))?);
        let child = Command::new(std::env::current_exe().map_err(|_| "probe binary unavailable")?)
            .arg("--fixture=memory")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| "memory fixture unavailable")?;
        let after = fields(&read(cg.join("memory.events"))?);
        use std::os::unix::process::ExitStatusExt;
        let oom = child.signal() == Some(9)
            && after.get("oom_kill").copied().unwrap_or(0)
                > before.get("oom_kill").copied().unwrap_or(0);
        cases.push(case(
            "memory",
            oom,
            1,
            serde_json::json!({"oom_kill_observed":oom,"memory_max":memory}),
        ));
        let before = fields(&read(cg.join("cpu.stat"))?);
        let child = Command::new(std::env::current_exe().map_err(|_| "probe binary unavailable")?)
            .arg("--fixture=cpu")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| "CPU fixture unavailable")?;
        let after = fields(&read(cg.join("cpu.stat"))?);
        let throttled = child.success()
            && after.get("nr_throttled").copied().unwrap_or(0)
                > before.get("nr_throttled").copied().unwrap_or(0);
        cases.push(case(
            "cpu",
            throttled,
            cpu[0].div_ceil(cpu[1]).saturating_add(1).min(32),
            serde_json::json!({"throttling_observed":throttled,"quota":cpu[0],"period":cpu[1]}),
        ));
        let before = fields(&read(cg.join("pids.events"))?);
        let mut children = vec![];
        let mut denied_spawn = false;
        for _ in 0..pids.saturating_add(2).min(1026) {
            match Command::new(std::env::current_exe().map_err(|_| "probe binary unavailable")?)
                .arg("--fixture=hold")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(c) => children.push(c),
                Err(e) => {
                    denied_spawn = e.raw_os_error() == Some(11);
                    break;
                }
            }
        }
        let attempts = children.len() as u64 + 1;
        for child in &mut children {
            let _ = child.kill();
            let _ = child.wait();
        }
        let after = fields(&read(cg.join("pids.events"))?);
        let bounded = denied_spawn
            && attempts > 1
            && after.get("max").copied().unwrap_or(0) > before.get("max").copied().unwrap_or(0);
        cases.push(case(
            "pids",
            bounded,
            attempts,
            serde_json::json!({"fork_denied":denied_spawn,"pids_max":pids,"reaped":children.len()}),
        ));
        let path = Path::new("/cw/scratch/probe-capacity");
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)
            .map_err(|_| "scratch fixture unavailable")?;
        let mut written = 0u64;
        let chunk = [0x5au8; 65536];
        let mut enospc = false;
        let mut attempts = 0;
        while written <= scratch.saturating_add(65536) {
            attempts += 1;
            match f.write(&chunk) {
                Ok(0) => break,
                Ok(n) => written += n as u64,
                Err(e) => {
                    enospc = e.raw_os_error() == Some(28);
                    break;
                }
            }
        }
        drop(f);
        fs::remove_file(path).map_err(|_| "scratch fixture cleanup failed")?;
        cases.push(case(
            "scratch",
            enospc && written <= scratch,
            attempts,
            serde_json::json!({"enospc":enospc,"written":written,"capacity":scratch}),
        ));
    }
    Ok(Guest {
        schema_version: "0.1.0".into(),
        profile_digest: value("--profile=")?,
        host_fingerprint: value("--host=")?,
        fixture_revision: value("--fixture=")?,
        components: if model {
            model_inventory()?
        } else {
            inventory()?
        },
        namespaces: namespaces()?,
        uid,
        seccomp_mode: seccomp,
        no_new_privileges: nnp,
        cap_effective: caps,
        source_readonly: readonly,
        credentials_absent,
        network_interfaces: interfaces,
        memory_max: memory,
        memory_swap_max: swap,
        cpu_quota_us: cpu[0],
        cpu_period_us: cpu[1],
        pids_max: pids,
        scratch_max_bytes: scratch,
        cases,
    })
}

pub fn entry(args: Vec<String>) -> Result<(), String> {
    if args == ["--version"] {
        println!("codewash-probe {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if args == ["--inventory"] {
        println!(
            "{}",
            serde_json::to_string(&inventory()?).map_err(|_| "inventory encoding failed")?
        );
        return Ok(());
    }
    if args == ["--prepare-cache"] {
        return prepare_caches();
    }
    if let Some(mode) = args.first().and_then(|s| s.strip_prefix("--fixture=")) {
        require_guest()?;
        match mode {
            "privilege" => {
                let s = status()?;
                let uid = s
                    .get("Uid")
                    .and_then(|v| v.split_whitespace().nth(1))
                    .ok_or("effective UID absent")?;
                println!("{uid}");
            }
            "memory" => {
                let limit = finite(&read("/sys/fs/cgroup/memory.max")?)?;
                if limit > 8_589_934_592 {
                    return Err("memory fixture exceeds supported scope".into());
                }
                fs::write("/proc/self/oom_score_adj", b"1000")
                    .map_err(|_| "OOM fixture priority unavailable")?;
                let mut blocks = Vec::new();
                for _ in 0..limit / 1_048_576 + 32 {
                    let mut b = vec![0u8; 1_048_576];
                    b.fill(0x5a);
                    std::hint::black_box(&b);
                    blocks.push(b);
                }
                std::hint::black_box(blocks);
            }
            "cpu" => {
                let cpu = read("/sys/fs/cgroup/cpu.max")?
                    .split_whitespace()
                    .map(finite)
                    .collect::<Result<Vec<_>, _>>()?;
                if cpu.len() != 2 || cpu[1] == 0 {
                    return Err("CPU fixture control absent".into());
                }
                let workers = cpu[0].div_ceil(cpu[1]).saturating_add(1).min(32);
                let threads = (0..workers)
                    .map(|_| {
                        std::thread::spawn(|| {
                            let start = Instant::now();
                            let mut x = 1u64;
                            while start.elapsed() < Duration::from_millis(1500) {
                                for _ in 0..10000 {
                                    x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                                    std::hint::black_box(x);
                                }
                            }
                        })
                    })
                    .collect::<Vec<_>>();
                for t in threads {
                    t.join().map_err(|_| "CPU fixture failed")?;
                }
            }
            "hold" => std::thread::sleep(Duration::from_secs(120)),
            "descendants" => {
                let mut child =
                    Command::new(std::env::current_exe().map_err(|_| "probe binary unavailable")?)
                        .arg("--fixture=hold")
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                        .map_err(|_| "descendant fixture unavailable")?;
                println!("{{\"child_started\":true}}");
                std::io::stdout()
                    .flush()
                    .map_err(|_| "descendant marker failed")?;
                child.wait().map_err(|_| "descendant wait failed")?;
            }
            "output" => {
                let bytes = [b'x'; 8192];
                for _ in 0..1_000_000 {
                    std::io::stdout()
                        .write_all(&bytes)
                        .map_err(|_| "output fixture stopped")?;
                }
            }
            _ => return Err("unsupported fixed fixture".into()),
        }
        return Ok(());
    }
    let result = observe(&args)?;
    println!(
        "{}",
        serde_json::to_string(&result).map_err(|_| "probe encoding failed")?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unlimited_and_malformed_controls_cannot_be_measured_as_finite() {
        for v in ["max", "0", "-1", "1.5", ""] {
            assert!(finite(v).is_err());
        }
        assert_eq!(finite(" 1024\n").unwrap(), 1024);
    }
    #[test]
    fn readonly_mount_detection_is_exact_and_never_uses_a_similar_path() {
        assert!(mount_readonly(
            "1 2 0:1 / /cw/source ro,nosuid - overlay overlay rw",
            "/cw/source"
        ));
        assert!(!mount_readonly(
            "1 2 0:1 / /cw/source-more ro - overlay overlay rw",
            "/cw/source"
        ));
        assert!(!mount_readonly(
            "1 2 0:1 / /cw/source rw - overlay overlay rw",
            "/cw/source"
        ));
    }
    #[test]
    fn guest_schema_rejects_unknown_fields_and_namespaces_are_complete() {
        assert!(serde_json::from_str::<Case>(r#"{"case_id":"memory","passed":true,"attempts":1,"evidence_digest":"x","extra":true}"#).is_err());
        let list = namespaces().unwrap();
        assert_eq!(list.len(), 7);
        assert!(list.iter().all(|n| n.digest.starts_with("sha256:")));
        assert_eq!(hash(b"fixture"), hash(b"fixture"));
        assert_ne!(hash(b"fixture"), hash(b"changed"));
    }
}
