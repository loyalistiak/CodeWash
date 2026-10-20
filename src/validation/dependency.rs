//! Frozen offline cargo-deny invocation and pinned JSON-summary parsing.
//!
//! Fresh advisory/configuration pins are prerequisites. Raw diagnostic spans,
//! package source URLs and messages never enter retained application evidence.
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "Validation workflow consumers are being integrated."
    )
)]
use crate::domain::{
    identity::{IdentityError, Timestamp, decode_json},
    profiles::{DependencyCheck, Settings},
    validation::{CheckStatus, invalid},
};
use crate::ports::runner::{Invocation, Program, RunnerObservation};
use serde_json::Value;

pub fn fresh(settings: &Settings, at: Timestamp) -> Result<(), IdentityError> {
    let Settings::Dependency {
        advisory_fetched_at,
        max_advisory_age_seconds,
        ..
    } = settings
    else {
        return Err(invalid("dependency settings are required"));
    };
    let age = at.unix_millis() - advisory_fetched_at.unix_millis();
    if age < 0 || age > i128::from(max_advisory_age_seconds.get()) * 1000 {
        return Err(invalid("advisory snapshot is stale or future-dated"));
    }
    Ok(())
}
pub fn invocation(check: DependencyCheck) -> Invocation {
    Invocation {
        program: Program::CargoDeny,
        args: vec![
            "--manifest-path",
            "/cw/source/Cargo.toml",
            "--workspace",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--offline",
            "--locked",
            "--format",
            "json",
            "--config",
            "/cw/config/deny.toml",
            "check",
            if check == DependencyCheck::Advisories {
                "advisories"
            } else {
                "licenses"
            },
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
    }
}
pub fn interpret(check: DependencyCheck, version: &str, o: &RunnerObservation) -> CheckStatus {
    let transport = super::results::transport_status(o);
    if transport != CheckStatus::Pass {
        return transport;
    }
    // This parser is checked against cargo-deny 0.20.2's diagnostic/stats schema.
    if version != "0.20.2" {
        return CheckStatus::Unavailable;
    }
    let kind = if check == DependencyCheck::Advisories {
        "advisories"
    } else {
        "licenses"
    };
    let Ok(text) = std::str::from_utf8(&o.stderr) else {
        return CheckStatus::Error;
    };
    if !o.stdout.is_empty() {
        return CheckStatus::Error;
    }
    let mut summary = None;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let Ok(v) = decode_json::<Value>(line.as_bytes()) else {
            return CheckStatus::Error;
        };
        match v["type"].as_str() {
            Some("summary") => {
                if summary.is_some()
                    || v["fields"]
                        .as_object()
                        .is_none_or(|f| f.len() != 1 || !f.contains_key(kind))
                {
                    return CheckStatus::Error;
                }
                let stats = &v["fields"][kind];
                if stats.as_object().is_none_or(|s| s.len() != 4)
                    || ["errors", "warnings", "notes", "helps"]
                        .iter()
                        .any(|k| stats[*k].as_u64().is_none())
                {
                    return CheckStatus::Error;
                }
                summary = stats["errors"].as_u64();
            }
            Some("diagnostic") if summary.is_none() => {
                if !matches!(
                    v["fields"]["severity"].as_str(),
                    Some("error" | "warning" | "note" | "help" | "bug")
                ) {
                    return CheckStatus::Error;
                }
            }
            // Log events and unknown/version-changed layouts cannot be treated as success.
            _ => return CheckStatus::Error,
        }
    }
    match (summary, o.exit_code) {
        (Some(0), Some(0)) => CheckStatus::Pass,
        (Some(n), Some(code)) if n > 0 && code != 0 => CheckStatus::Fail,
        _ => CheckStatus::Error,
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::{
        validation::{plan::tests::Fixture, rust::tests::observation},
        wash::plan::tests::now,
    };
    const PASS: &str = "{\"type\":\"summary\",\"fields\":{\"advisories\":{\"errors\":0,\"warnings\":0,\"notes\":0,\"helps\":0}}}\n";
    #[test]
    fn dependency_parser_requires_its_exact_version_summary_and_exit_agreement() {
        assert_eq!(
            interpret(
                DependencyCheck::Advisories,
                "0.20.2",
                &observation("", PASS, 0)
            ),
            CheckStatus::Pass
        );
        assert_eq!(
            interpret(
                DependencyCheck::Advisories,
                "0.20.3",
                &observation("", PASS, 0)
            ),
            CheckStatus::Unavailable
        );
        for text in [
            "".to_owned(),
            format!("{PASS}{PASS}"),
            PASS.replace("advisories", "licenses"),
            PASS.replace("\"errors\":0", "\"errors\":1"),
            format!("{PASS}unknown output"),
        ] {
            assert_eq!(
                interpret(
                    DependencyCheck::Advisories,
                    "0.20.2",
                    &observation("", &text, 0)
                ),
                CheckStatus::Error
            );
        }
        let fail = PASS.replace("\"errors\":0", "\"errors\":1");
        assert_eq!(
            interpret(
                DependencyCheck::Advisories,
                "0.20.2",
                &observation("", &fail, 1)
            ),
            CheckStatus::Fail
        );
        assert_eq!(
            interpret(
                DependencyCheck::Advisories,
                "0.20.2",
                &observation("", PASS, 1)
            ),
            CheckStatus::Error
        );
    }
    #[test]
    fn offline_advisory_freshness_rejects_stale_and_future_snapshots() {
        let f = Fixture::new();
        let r = f.runner_request("deny-advisories");
        let crate::domain::profiles::Definition::Check(c) =
            &f.registry.resolve(r.check_profile).unwrap().definition
        else {
            panic!()
        };
        fresh(&c.settings, now(604800000)).unwrap();
        assert!(fresh(&c.settings, now(604800001)).is_err());
        assert!(fresh(&c.settings, now(-1)).is_err());
        let args = invocation(DependencyCheck::Advisories).args;
        assert!(args.iter().any(|a| a == "--offline"));
        assert!(args.iter().any(|a| a == "--locked"));
        assert!(args.iter().any(|a| a == "/cw/config/deny.toml"));
    }
}
