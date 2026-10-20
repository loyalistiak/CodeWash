//! Captured configuration review and deterministic source/candidate guards.
//!
//! Files are read from verified captured blobs. A trusted profile may select
//! supported formatting, but cannot enable wrappers, outside paths or skips.
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "Validation workflow consumers are being integrated."
    )
)]
use crate::{
    analysis::{self, AnalysisLimits, DetectorPack},
    domain::{
        artifact::Entry,
        identity::{Digest, IdentityError, RelativePath},
        profiles::CoreCheck,
        records::FindingCategory,
        validation::{CheckStatus, invalid},
    },
    workspace::capture::CapturedSource,
};
use std::collections::BTreeMap;

pub fn identity() -> Option<&'static crate::domain::records::ComponentIdentity> {
    static ID: std::sync::OnceLock<Option<crate::domain::records::ComponentIdentity>> =
        std::sync::OnceLock::new();
    ID.get_or_init(|| {
        let (_, digest) =
            crate::platform::process::fingerprint(&std::env::current_exe().ok()?).ok()?;
        Some(crate::domain::records::ComponentIdentity::new(
            "codewash".into(),
            Some(env!("CARGO_PKG_VERSION").into()),
            Some(digest),
            crate::domain::records::IdentityStatus::Observed,
        ))
    })
    .as_ref()
}

fn resolve(base: &[&str], value: &str, source: &CapturedSource) -> Result<(), IdentityError> {
    if value.starts_with('/') || value.contains(['\\', ':']) {
        return Err(invalid("Cargo path escapes the captured workspace"));
    }
    let mut parts = base.to_vec();
    for p in value.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts
                    .pop()
                    .ok_or(invalid("Cargo path escapes the captured workspace"))?;
            }
            _ => parts.push(p),
        }
    }
    let relative = parts.join("/");
    let file = if relative.ends_with(".rs") || relative.ends_with(".toml") {
        relative
    } else if relative.is_empty() {
        "Cargo.toml".into()
    } else {
        format!("{relative}/Cargo.toml")
    };
    let path = file.parse::<RelativePath>()?;
    if source.manifest().entry(&path).is_none() {
        return Err(invalid("Cargo path is outside captured members"));
    }
    Ok(())
}
fn cargo_value(
    value: &toml::Value,
    base: &[&str],
    source: &CapturedSource,
) -> Result<(), IdentityError> {
    match value {
        toml::Value::Table(table) => {
            for (key, value) in table {
                if key == "harness" && value.as_bool() == Some(false) {
                    return Err(invalid("custom test harness is unsupported"));
                }
                if matches!(
                    key.as_str(),
                    "runner"
                        | "rustc-wrapper"
                        | "rustc-workspace-wrapper"
                        | "linker"
                        | "replace-with"
                ) {
                    return Err(invalid("repository execution overrides are unsupported"));
                }
                if key == "path" {
                    resolve(
                        base,
                        value
                            .as_str()
                            .ok_or(invalid("Cargo path is not a string"))?,
                        source,
                    )?;
                }
                cargo_value(value, base, source)?;
            }
        }
        toml::Value::Array(items) => {
            for item in items {
                cargo_value(item, base, source)?;
            }
        }
        _ => {}
    }
    Ok(())
}
pub fn configuration(source: &CapturedSource, rustfmt: &[u8]) -> Result<(), IdentityError> {
    let mut format_configs = 0;
    for entry in source.manifest().entries() {
        let Entry::File {
            path, blob_hash, ..
        } = entry
        else {
            continue;
        };
        let name = path.as_str();
        if name == ".cargo/config"
            || name.ends_with("/.cargo/config")
            || name == ".cargo/config.toml"
            || name.ends_with("/.cargo/config.toml")
        {
            return Err(invalid(
                "repository Cargo configuration requires a separately supported profile",
            ));
        }
        if name == "Cargo.toml" || name.ends_with("/Cargo.toml") {
            let text = std::str::from_utf8(&source.blobs()[blob_hash])
                .map_err(|_| invalid("Cargo manifest is not UTF-8"))?;
            let value: toml::Value = toml::from_str(text)
                .map_err(|_| invalid("Cargo TOML is malformed or contains duplicate keys"))?;
            let base = name
                .rsplit_once('/')
                .map_or(vec![], |(parent, _)| parent.split('/').collect());
            cargo_value(&value, &base, source)?;
            if let Some(workspace) = value.get("workspace") {
                for key in ["members", "default-members", "exclude"] {
                    if let Some(items) = workspace.get(key) {
                        for member in items
                            .as_array()
                            .ok_or(invalid("workspace members must be an array"))?
                        {
                            let path = member
                                .as_str()
                                .ok_or(invalid("workspace member must be text"))?;
                            if path.starts_with('/')
                                || path.split('/').any(|p| p == "..")
                                || path.contains(['\\', ':'])
                            {
                                return Err(invalid("external workspace member is unsupported"));
                            }
                        }
                    }
                }
            }
        }
        if name.ends_with("rustfmt.toml") {
            let bytes = &source.blobs()[blob_hash];
            if bytes != rustfmt {
                return Err(invalid(
                    "rustfmt configuration differs from its trusted pin",
                ));
            }
            let text = std::str::from_utf8(bytes)
                .map_err(|_| invalid("rustfmt configuration is not UTF-8"))?;
            let config: toml::Table =
                toml::from_str(text).map_err(|_| invalid("invalid rustfmt configuration"))?;
            if config.keys().any(|k| {
                ![
                    "edition",
                    "max_width",
                    "hard_tabs",
                    "tab_spaces",
                    "newline_style",
                ]
                .contains(&k.as_str())
            }) {
                return Err(invalid(
                    "unchecked formatting exclusions or unstable settings are unsupported",
                ));
            }
            format_configs += 1;
        }
    }
    if format_configs == 0 && !rustfmt.is_empty() {
        return Err(invalid(
            "pinned formatting configuration is absent from captured source",
        ));
    }
    if source.manifest().entry(&"Cargo.toml".parse()?).is_none()
        || source.manifest().entry(&"Cargo.lock".parse()?).is_none()
    {
        return Err(invalid(
            "captured Cargo workspace and lockfile are required",
        ));
    }
    Ok(())
}
pub struct GuardRequest<'a> {
    pub check: CoreCheck,
    pub source: &'a CapturedSource,
    pub baseline: Option<&'a CapturedSource>,
    pub pack: &'a DetectorPack,
    pub limits: &'a AnalysisLimits,
}
pub fn evaluate(
    r: GuardRequest<'_>,
    mut guard: impl FnMut() -> Result<(), IdentityError>,
) -> Result<CheckStatus, IdentityError> {
    guard()?;
    if r.check == CoreCheck::ArtifactIntegrity {
        r.source
            .manifest()
            .verify_blobs(|h| r.source.blobs().get(h))?;
        return Ok(CheckStatus::Pass);
    }
    let current = analysis::analyze(r.source, r.pack, r.limits, &mut guard)?;
    for finding in current
        .findings()
        .iter()
        .filter(|f| f.payload().category() == FindingCategory::Unsupported)
    {
        let Some(path) = finding.payload().location().path() else {
            return Ok(CheckStatus::Error);
        };
        let Some(Entry::File { blob_hash, .. }) = r.source.manifest().entry(path) else {
            return Ok(CheckStatus::Error);
        };
        let bytes = &r.source.blobs()[blob_hash];
        if bytes.len() as u64 > r.limits.max_file_bytes
            || std::str::from_utf8(bytes).is_err()
            || bytes.contains(&0)
        {
            return Ok(CheckStatus::Error);
        }
        // A preserved unsupported format is covered by byte identity. This does
        // not claim to understand or clean its syntax; plaintext secret rules
        // still inspect the complete supported UTF-8 bytes.
        if r.check != CoreCheck::SecretScreen
            && r.baseline
                .is_some_and(|base| base.manifest().entry(path) != r.source.manifest().entry(path))
        {
            return Ok(CheckStatus::Error);
        }
    }
    match r.check {
        CoreCheck::SecretScreen => Ok(
            if current
                .findings()
                .iter()
                .any(|f| f.payload().category() == FindingCategory::SecretCandidate)
            {
                CheckStatus::Fail
            } else {
                CheckStatus::Pass
            },
        ),
        CoreCheck::MarkerGuard => {
            let counts = |analysis: &analysis::Analysis| {
                let mut counts = BTreeMap::new();
                for f in analysis
                    .findings()
                    .iter()
                    .filter(|f| f.payload().category() == FindingCategory::ExplicitMarker)
                {
                    *counts
                        .entry((
                            f.payload().location().path().cloned(),
                            f.payload().rule_id().map(str::to_owned),
                        ))
                        .or_insert(0usize) += 1;
                }
                counts
            };
            let Some(baseline) = r.baseline else {
                return Ok(CheckStatus::Pass);
            };
            let before = analysis::analyze(baseline, r.pack, r.limits, &mut guard)?;
            let before = counts(&before);
            Ok(
                if counts(&current)
                    .iter()
                    .any(|(key, n)| *n > *before.get(key).unwrap_or(&0))
                {
                    CheckStatus::Fail
                } else {
                    CheckStatus::Pass
                },
            )
        }
        CoreCheck::NoticePreservation => {
            let Some(baseline) = r.baseline else {
                return Ok(CheckStatus::Pass);
            };
            let before = analysis::analyze(baseline, r.pack, r.limits, &mut guard)?;
            for finding in before
                .findings()
                .iter()
                .filter(|f| f.payload().category() == FindingCategory::ProtectedNotice)
            {
                let location = finding.payload().location();
                let (Some(path), Some(hash)) = (location.path(), location.file_blob_hash()) else {
                    return Err(invalid("notice observation lacks exact bytes"));
                };
                let bytes = &baseline.blobs()[&hash];
                if location.byte_range().is_none() {
                    let Some(Entry::File { blob_hash, .. }) = r.source.manifest().entry(path)
                    else {
                        return Ok(CheckStatus::Fail);
                    };
                    if r.source.blobs()[blob_hash] != *bytes {
                        return Ok(CheckStatus::Fail);
                    }
                    continue;
                }
                let span = location.byte_range().expect("handled whole-file notice");
                let start =
                    usize::try_from(span.start().get()).map_err(|_| IdentityError::InvalidUInt)?;
                let end = usize::try_from(span.end_exclusive().get())
                    .map_err(|_| IdentityError::InvalidUInt)?;
                let notice = &bytes[start..end];
                let Some(Entry::File { blob_hash, .. }) = r.source.manifest().entry(path) else {
                    return Ok(CheckStatus::Fail);
                };
                let after = &r.source.blobs()[blob_hash];
                if notice.is_empty()
                    || after.windows(notice.len()).filter(|s| *s == notice).count()
                        < bytes.windows(notice.len()).filter(|s| *s == notice).count()
                {
                    return Ok(CheckStatus::Fail);
                }
            }
            Ok(CheckStatus::Pass)
        }
        CoreCheck::Capability | CoreCheck::Privacy => Ok(CheckStatus::Unavailable),
        _ => Err(invalid("unsupported core check")),
    }
}
pub fn lock_digest(source: &CapturedSource) -> Result<Digest, IdentityError> {
    match source.manifest().entry(&"Cargo.lock".parse()?) {
        Some(Entry::File { blob_hash, .. }) => Ok(*blob_hash),
        _ => Err(invalid("lockfile is missing")),
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::validation::plan::tests::Fixture;
    #[test]
    fn captured_toml_rejects_external_paths_wrappers_custom_harnesses_and_duplicate_keys() {
        let f = Fixture::new();
        configuration(&f.source, b"").unwrap();
        let original = std::fs::read(f.disk.source.join("Cargo.toml")).unwrap();
        for suffix in [
            "\n[dependencies]\nescape={path='../outside'}\n",
            "\n[[test]]\nname='custom'\nharness=false\n",
            "\n[workspace]\nmembers=['../outside']\n",
            "\n[package]\nname='duplicate'\n",
        ] {
            let mut bytes = original.clone();
            bytes.extend_from_slice(suffix.as_bytes());
            f.disk.write("Cargo.toml", &bytes);
            assert!(configuration(&f.disk.capture(), b"").is_err(), "{suffix}");
        }
        f.disk.write("Cargo.toml", &original);
        f.disk
            .write(".cargo/config.toml", b"[build]\nrustc-wrapper='custom'\n");
        assert!(configuration(&f.disk.capture(), b"").is_err());
    }
    #[test]
    fn formatting_pins_cannot_hide_files_with_exclusions() {
        let f = Fixture::new();
        let fmt = b"ignore = ['src/lib.rs']\n";
        f.disk.write("rustfmt.toml", fmt);
        assert!(configuration(&f.disk.capture(), fmt).is_err());
        f.disk.write("rustfmt.toml", b"max_width=100\n");
        let source = f.disk.capture();
        configuration(&source, b"max_width=100\n").unwrap();
        assert!(configuration(&source, b"max_width=80\n").is_err());
    }
    #[test]
    fn guards_preserve_whole_notices_and_detect_removed_notices_new_markers_and_secrets() {
        let f = Fixture::new();
        f.disk.write("LICENSE", b"MIT License\nCopyright Example\n");
        let baseline = f.disk.capture();
        let limits = crate::analysis::tests::limits();
        let evaluate_source = |check, source: &CapturedSource| {
            evaluate(
                GuardRequest {
                    check,
                    source,
                    baseline: Some(&baseline),
                    pack: &f.pack,
                    limits: &limits,
                },
                || Ok(()),
            )
            .unwrap()
        };
        assert_eq!(
            evaluate_source(CoreCheck::NoticePreservation, &baseline),
            CheckStatus::Pass
        );
        f.disk.write("src/lib.rs", b"pub fn value()->u8{1}\n");
        assert_eq!(
            evaluate_source(CoreCheck::NoticePreservation, &f.disk.capture()),
            CheckStatus::Fail
        );
        f.disk.write("src/lib.rs",b"// Generated by Sample\n// Generated by Sample\n// Copyright Example\npub fn value()->u8{1}\n");
        assert_eq!(
            evaluate_source(CoreCheck::MarkerGuard, &f.disk.capture()),
            CheckStatus::Fail
        );
        f.disk.write(
            "src/lib.rs",
            b"// Copyright Example\nconst API_KEY:&str=\"fixture-value\";\n",
        );
        assert_eq!(
            evaluate_source(CoreCheck::SecretScreen, &f.disk.capture()),
            CheckStatus::Fail
        );
        f.disk.write(
            "src/lib.rs",
            b"// Copyright Example\npub fn value()->u8{1}\n",
        );
        let clean = f.disk.capture();
        assert_eq!(
            evaluate_source(CoreCheck::NoticePreservation, &clean),
            CheckStatus::Pass
        );
        assert_eq!(
            evaluate_source(CoreCheck::MarkerGuard, &clean),
            CheckStatus::Pass
        );
        assert_eq!(
            evaluate_source(CoreCheck::SecretScreen, &clean),
            CheckStatus::Pass
        );
    }
}
