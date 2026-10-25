//! Fixed Cargo argv and conservative pinned Cargo/libtest interpretation.
//!
//! Exit zero alone cannot pass build/test checks. Retained evidence contains
//! portable target/test identities; raw compiler or test text is discarded.
use super::results::Diagnostic;
use crate::{
    domain::{
        identity::{IdentityError, RelativePath, UInt, decode_json},
        profiles::RustCheck,
        validation::{CheckStatus, invalid},
    },
    ports::runner::{Invocation, Program, RunnerObservation},
};
use serde_json::Value;
use std::collections::BTreeSet;

pub fn invocation(check: RustCheck) -> Invocation {
    let mut args: Vec<String> = match check {
        RustCheck::Metadata => vec!["metadata", "--format-version=1", "--frozen"],
        RustCheck::Format => vec!["fmt", "--all"],
        RustCheck::Build => vec![
            "build",
            "--workspace",
            "--all-targets",
            "--frozen",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--message-format=json",
        ],
        RustCheck::Test => vec![
            "test",
            "--workspace",
            "--all-targets",
            "--frozen",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--message-format=json",
        ],
        RustCheck::Doctest => vec![
            "test",
            "--workspace",
            "--doc",
            "--frozen",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--message-format=json",
        ],
    }
    .into_iter()
    .map(str::to_owned)
    .collect();
    args.extend(["--manifest-path".into(), "/cw/source/Cargo.toml".into()]);
    match check {
        RustCheck::Format => args.extend(["--".into(), "--check".into()]),
        RustCheck::Test | RustCheck::Doctest => {
            args.extend(["--".into(), "--test-threads=1".into()])
        }
        _ => {}
    }
    Invocation {
        program: Program::Cargo,
        args,
    }
}
fn label(value: &str) -> Result<String, IdentityError> {
    if value.is_empty()
        || value.len() > 1024
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
        || value.starts_with('/')
        || value.contains("://")
    {
        return Err(invalid("nonportable compiler/test identity"));
    }
    Ok(value.to_owned())
}
fn source_path(path: &str) -> Result<String, IdentityError> {
    let relative = path
        .strip_prefix("/cw/source/")
        .ok_or(invalid("workspace target escapes the captured source"))?;
    Ok(relative.parse::<RelativePath>()?.to_string())
}
fn test_identity(check: RustCheck, name: &str) -> Result<String, IdentityError> {
    let name = name.strip_prefix("/cw/source/").unwrap_or(name);
    if name.is_empty()
        || name.len() > 1024
        || name.chars().any(char::is_control)
        || name.starts_with('/')
        || name.contains("://")
    {
        return Err(invalid("nonportable compiler/test identity"));
    }
    // rustdoc appends a source line to a doctest display name.  A cleanup that
    // only removes an earlier comment may shift that line without changing the
    // doctest itself, so comparison binds the portable path/title instead.
    if check == RustCheck::Doctest
        && let Some((stable, line)) = name.rsplit_once(" (line ")
        && let Some(line) = line.strip_suffix(')')
        && !stable.is_empty()
        && line.parse::<u64>().is_ok_and(|line| line > 0)
    {
        return Ok(stable.to_owned());
    }
    Ok(name.to_owned())
}
pub fn metadata(bytes: &[u8], d: &mut Diagnostic) -> Result<(), IdentityError> {
    let v: Value = decode_json(bytes)?;
    if v["workspace_root"] != "/cw/source" {
        return Err(invalid("Cargo workspace root escaped its approved mount"));
    }
    let members = v["workspace_members"]
        .as_array()
        .ok_or(invalid("Cargo member inventory is absent"))?;
    let packages = v["packages"]
        .as_array()
        .ok_or(invalid("Cargo package inventory is absent"))?;
    let mut targets = BTreeSet::new();
    let mut doctest = false;
    for member in members {
        let p = packages
            .iter()
            .find(|p| p["id"] == *member)
            .ok_or(invalid("workspace member does not resolve"))?;
        source_path(
            p["manifest_path"]
                .as_str()
                .ok_or(invalid("missing member manifest"))?,
        )?;
        let name = label(p["name"].as_str().ok_or(invalid("missing package name"))?)?;
        for target in p["targets"]
            .as_array()
            .ok_or(invalid("missing Cargo targets"))?
        {
            doctest |= target["doctest"].as_bool() == Some(true);
            let target_name = label(
                target["name"]
                    .as_str()
                    .ok_or(invalid("missing target name"))?,
            )?;
            let path = source_path(
                target["src_path"]
                    .as_str()
                    .ok_or(invalid("missing target source"))?,
            )?;
            let kinds = target["kind"]
                .as_array()
                .ok_or(invalid("missing target kind"))?;
            for kind in kinds {
                targets.insert(format!(
                    "{name}:{target_name}:{}:{path}",
                    label(kind.as_str().ok_or(invalid("invalid target kind"))?)?
                ));
            }
        }
    }
    for p in packages {
        let path = p["manifest_path"]
            .as_str()
            .ok_or(invalid("dependency manifest path is absent"))?;
        if !["/cw/source/", "/cw/scratch/cargo/", "/cw/deps/"]
            .iter()
            .any(|prefix| path.starts_with(prefix))
            || path.split('/').any(|p| p == "..")
        {
            return Err(invalid("dependency source escapes approved mounts"));
        }
    }
    if targets.is_empty() {
        return Err(invalid("workspace has no observed targets"));
    }
    d.targets = targets.into_iter().collect();
    if doctest {
        d.findings.push("DOCTEST_APPLICABLE".into());
    }
    Ok(())
}
pub fn interpret(check: RustCheck, o: &RunnerObservation, d: &mut Diagnostic) -> CheckStatus {
    if super::results::transport_status(o) != CheckStatus::Pass {
        return super::results::transport_status(o);
    }
    if check == RustCheck::Metadata {
        return match (o.exit_code, metadata(&o.stdout, d)) {
            (Some(0), Ok(())) => CheckStatus::Pass,
            (Some(code), _) if code != 0 => CheckStatus::Fail,
            _ => CheckStatus::Error,
        };
    }
    let Ok(text) = std::str::from_utf8(&o.stdout) else {
        return CheckStatus::Error;
    };
    if check == RustCheck::Format {
        return if o.exit_code == Some(0) && o.stdout.is_empty() && o.stderr.is_empty() {
            CheckStatus::Pass
        } else if o.exit_code == Some(1) && text.lines().any(|l| l.starts_with("Diff in ")) {
            CheckStatus::Fail
        } else {
            CheckStatus::Error
        };
    }
    let mut completed = None;
    let mut binaries = BTreeSet::new();
    let mut tests = BTreeSet::new();
    let mut ignored = BTreeSet::new();
    let mut running = None;
    let mut summary_count = 0usize;
    let mut announced = 0u64;
    let mut unknown = false;
    let mut recognized_failure = false;
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if line.starts_with('{') {
            let Ok(v) = decode_json::<Value>(line.as_bytes()) else {
                return CheckStatus::Error;
            };
            match v["reason"].as_str() {
                Some("build-finished") => {
                    let Some(success) = v["success"].as_bool() else {
                        return CheckStatus::Error;
                    };
                    if completed.replace(success).is_some() {
                        return CheckStatus::Error;
                    }
                }
                Some("compiler-artifact") => {
                    let Some(name) = v["target"]["name"].as_str() else {
                        return CheckStatus::Error;
                    };
                    let Ok(name) = label(name) else {
                        return CheckStatus::Error;
                    };
                    binaries.insert(name);
                }
                Some("compiler-message" | "build-script-executed") => {}
                _ => unknown = true,
            }
            continue;
        }
        if let Some(value) = line
            .strip_prefix("running ")
            .and_then(|s| s.strip_suffix(" tests").or_else(|| s.strip_suffix(" test")))
        {
            let Ok(n) = value.parse::<u64>() else {
                return CheckStatus::Error;
            };
            if running.replace(n).is_some() {
                return CheckStatus::Error;
            }
            let Some(total) = announced.checked_add(n) else {
                return CheckStatus::Error;
            };
            announced = total;
            continue;
        }
        if let Some(value) = line
            .strip_prefix("test ")
            .filter(|_| !line.starts_with("test result: "))
        {
            let Some((name, status)) = value.rsplit_once(" ... ") else {
                unknown = true;
                continue;
            };
            let Ok(name) = test_identity(check, name) else {
                return CheckStatus::Error;
            };
            let key = format!("{summary_count}:{name}");
            match status {
                "ok" => {
                    if !tests.insert(key) {
                        return CheckStatus::Error;
                    }
                }
                "ignored" => {
                    if !ignored.insert(key) {
                        return CheckStatus::Error;
                    }
                }
                "FAILED" => recognized_failure = true,
                _ => unknown = true,
            }
            continue;
        }
        if let Some(summary) = line.strip_prefix("test result: ") {
            let Some(count) = running.take() else {
                return CheckStatus::Error;
            };
            recognized_failure |= summary.starts_with("FAILED.");
            let parts = summary.split(';').collect::<Vec<_>>();
            let count_for = |suffix: &str| -> Option<u64> {
                parts.iter().find_map(|p| {
                    let p = p
                        .trim()
                        .strip_prefix("ok. ")
                        .or_else(|| p.trim().strip_prefix("FAILED. "))
                        .unwrap_or(p.trim());
                    p.strip_suffix(suffix)?.trim().parse().ok()
                })
            };
            let (Some(passed), Some(failed), Some(skipped), Some(measured), Some(filtered)) = (
                count_for(" passed"),
                count_for(" failed"),
                count_for(" ignored"),
                count_for(" measured"),
                count_for(" filtered out"),
            ) else {
                return CheckStatus::Error;
            };
            if passed
                .checked_add(failed)
                .and_then(|n| n.checked_add(skipped))
                .and_then(|n| n.checked_add(measured))
                != Some(count)
                || measured != 0
                || filtered != 0
                || passed
                    != tests
                        .iter()
                        .filter(|t| t.starts_with(&format!("{summary_count}:")))
                        .count() as u64
                || skipped
                    != ignored
                        .iter()
                        .filter(|t| t.starts_with(&format!("{summary_count}:")))
                        .count() as u64
            {
                return CheckStatus::Error;
            }
            recognized_failure |= failed > 0;
            summary_count += 1;
            continue;
        }
        if check == RustCheck::Doctest
            && summary_count > 0
            && let Some(timing) = line.strip_prefix("all doctests ran in ")
            && let Some((run, compile)) = timing.split_once("s; merged doctests compilation took ")
            && [Some(run), compile.strip_suffix('s')].iter().all(|v| {
                v.and_then(|s| s.parse::<f64>().ok())
                    .is_some_and(|n| n.is_finite() && n >= 0.0)
            })
        {
            continue;
        }
        unknown = true;
    }
    if o.exit_code != Some(0) {
        return if recognized_failure || completed == Some(false) {
            CheckStatus::Fail
        } else {
            CheckStatus::Error
        };
    }
    if completed != Some(true) || unknown || running.is_some() || binaries.is_empty() {
        return CheckStatus::Error;
    }
    d.targets = binaries.into_iter().collect();
    if matches!(check, RustCheck::Test | RustCheck::Doctest) {
        if summary_count == 0
            || announced != tests.len() as u64 + ignored.len() as u64
            || recognized_failure
        {
            return CheckStatus::Error;
        }
        d.tests = tests.into_iter().collect();
        d.ignored_tests = ignored.into_iter().collect();
        d.executed_tests = UInt::new(d.tests.len() as u64);
        if check == RustCheck::Test && d.tests.is_empty() {
            return CheckStatus::Fail;
        }
    }
    CheckStatus::Pass
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) mod tests {
    use super::*;
    use crate::{
        domain::{
            identity::{Digest, WireVersion},
            validation::{EnvironmentIdentity, PrivacyResult},
        },
        ports::runner::RunStatus,
    };
    // Parser fixtures exercise transport interpretation, not runner qualification.
    pub fn observation(stdout: &str, stderr: &str, code: i32) -> RunnerObservation {
        RunnerObservation {
            status: RunStatus::Completed,
            exit_code: Some(code),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
            duration_ms: 1,
            whole_job_stopped: true,
            qualification: Some(b"parser-only fixture".to_vec()),
            environment: EnvironmentIdentity {
                platform_profile: "parser-fixture".into(),
                toolchain: vec![],
                sandbox_profile: None,
                execution_profile_ref: "parser-fixture".into(),
                privacy_result: PrivacyResult::Pass,
            },
        }
    }
    pub fn diagnostic() -> Diagnostic {
        Diagnostic {
            schema_version: WireVersion::V0_1_0,
            check_id: "parser".into(),
            artifact_hash: Some(Digest::of_bytes(b"artifact")),
            configuration_digest: Digest::of_bytes(b"profile"),
            lockfile_hash: None,
            runner_observation: None,
            baseline_ref: None,
            targets: vec![],
            tests: vec![],
            ignored_tests: vec![],
            executed_tests: UInt::new(0),
            findings: vec![],
        }
    }
    const COMPILED: &str = "{\"reason\":\"compiler-artifact\",\"target\":{\"name\":\"fixture\"}}\n{\"reason\":\"build-finished\",\"success\":true}\n";
    const ONE: &str = "running 1 test\ntest proof ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n";
    #[test]
    fn cargo_and_libtest_require_observed_compilation_and_complete_named_inventory() {
        let mut d = diagnostic();
        let text = format!("{COMPILED}{ONE}");
        assert_eq!(
            interpret(RustCheck::Test, &observation(&text, "", 0), &mut d),
            CheckStatus::Pass
        );
        assert_eq!(d.tests, ["0:proof"]);
        assert_eq!(d.executed_tests.get(), 1);
        d.validate().unwrap();
        for text in [
            ONE.to_owned(),
            COMPILED.to_owned(),
            format!("{COMPILED}{ONE}unknown output\n"),
            format!("{COMPILED}{}", ONE.replace("1 passed", "2 passed")),
            format!(
                "{COMPILED}{}",
                ONE.replace("0 filtered out", "1 filtered out")
            ),
        ] {
            assert_eq!(
                interpret(
                    RustCheck::Test,
                    &observation(&text, "", 0),
                    &mut diagnostic()
                ),
                CheckStatus::Error
            );
        }
    }
    #[test]
    fn zero_tests_cannot_pass_and_malicious_counts_cannot_overflow() {
        let empty = "running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n";
        assert_eq!(
            interpret(
                RustCheck::Test,
                &observation(&format!("{COMPILED}{empty}"), "", 0),
                &mut diagnostic()
            ),
            CheckStatus::Fail
        );
        let text = format!(
            "{COMPILED}running 1 test\ntest proof ... ok\ntest result: ok. 18446744073709551615 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
        );
        assert_eq!(
            interpret(
                RustCheck::Test,
                &observation(&text, "", 0),
                &mut diagnostic()
            ),
            CheckStatus::Error
        );
    }
    #[test]
    fn observed_rustdoc_summary_and_relative_doctest_names_are_normalized() {
        let text = format!(
            "{COMPILED}running 1 test\ntest src/lib.rs - value (line 1) ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\nall doctests ran in 0.13s; merged doctests compilation took 0.13s\n"
        );
        let mut d = diagnostic();
        assert_eq!(
            interpret(RustCheck::Doctest, &observation(&text, "", 0), &mut d),
            CheckStatus::Pass
        );
        assert_eq!(d.tests, ["0:src/lib.rs - value"]);
        let shifted = text.replace("value (line 1)", "value (line 2)");
        let mut after = diagnostic();
        assert_eq!(
            interpret(
                RustCheck::Doctest,
                &observation(&shifted, "", 0),
                &mut after
            ),
            CheckStatus::Pass
        );
        assert_eq!(d.tests, after.tests);
        d.validate().unwrap();
        assert_eq!(
            interpret(
                RustCheck::Doctest,
                &observation(&text.replace("0.13s; merged", "NaNs; merged"), "", 0),
                &mut diagnostic()
            ),
            CheckStatus::Error
        );
    }
    #[test]
    fn metadata_rejects_escaped_workspace_and_dependency_paths() {
        let mut v = serde_json::json!({"workspace_root":"/cw/source","workspace_members":["fixture"],"packages":[{"id":"fixture","name":"fixture","manifest_path":"/cw/source/Cargo.toml","targets":[{"name":"fixture","kind":["lib"],"src_path":"/cw/source/src/lib.rs","doctest":true}]}]});
        metadata(&serde_json::to_vec(&v).unwrap(), &mut diagnostic()).unwrap();
        v["packages"][0]["manifest_path"] = "/home/user/Cargo.toml".into();
        assert!(metadata(&serde_json::to_vec(&v).unwrap(), &mut diagnostic()).is_err());
        v["packages"][0]["manifest_path"] = "/cw/source/Cargo.toml".into();
        v["packages"][0]["targets"][0]["src_path"] = "/cw/source/../escape.rs".into();
        assert!(metadata(&serde_json::to_vec(&v).unwrap(), &mut diagnostic()).is_err());
    }
    #[test]
    fn recognized_failure_and_unconfirmed_job_stop_never_pass() {
        let text = "{\"reason\":\"build-finished\",\"success\":false}\n";
        assert_eq!(
            interpret(
                RustCheck::Build,
                &observation(text, "", 101),
                &mut diagnostic()
            ),
            CheckStatus::Fail
        );
        assert_eq!(
            interpret(RustCheck::Build, &observation("", "", 0), &mut diagnostic()),
            CheckStatus::Error
        );
        let mut o = observation(COMPILED, "", 0);
        o.whole_job_stopped = false;
        assert_eq!(
            interpret(RustCheck::Build, &o, &mut diagnostic()),
            CheckStatus::Error
        );
        o.whole_job_stopped = true;
        o.qualification = None;
        assert_eq!(
            interpret(RustCheck::Build, &o, &mut diagnostic()),
            CheckStatus::Error
        );
    }
}
