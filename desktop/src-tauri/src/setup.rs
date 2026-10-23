//! F181: Explicit local profile provisioning and measurement through the bundled CLI.
//!
//! The webview supplies a profile and, for import, an absolute bundle directory.
//! This host holds the owner lease, drains bounded output and never grants a
//! download, shell command or implicit run authority.

use crate::owner::Owner;
use codewash::ui::UiBridge;
use serde::{Deserialize, Serialize};
use std::{path::Path, sync::Mutex};
use tauri::AppHandle;
use tauri_plugin_shell::{
    ShellExt,
    process::{CommandChild, CommandEvent},
};

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum SetupAction {
    Import,
    Doctor,
    Qualify,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SetupRequest {
    action: SetupAction,
    profile: String,
    bundle: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct SetupReport {
    action: SetupAction,
    profile: String,
    success: bool,
    message: String,
    limitations: Vec<String>,
}

pub(crate) struct SetupRunner {
    child: Mutex<Option<CommandChild>>,
}

impl SetupRunner {
    pub(crate) fn new() -> Self {
        Self {
            child: Mutex::new(None),
        }
    }

    pub(crate) fn run(
        &self,
        app: &AppHandle,
        owner: &Owner,
        bridge: &UiBridge,
        request: SetupRequest,
    ) -> Result<SetupReport, String> {
        let args = request.arguments()?;
        let _lease = owner
            .reserve_maintenance(bridge)
            .map_err(|e| e.to_string())?;
        let (mut receiver, child) = app
            .shell()
            .sidecar("codewash")
            .map_err(|e| e.to_string())?
            .args(args)
            .spawn()
            .map_err(|e| e.to_string())?;
        {
            let mut running = self.child.lock().map_err(|_| "Setup state unavailable")?;
            if running.is_some() {
                let _ = child.kill();
                return Err("Another setup operation is running".into());
            }
            *running = Some(child);
        }

        let mut output = Vec::new();
        let mut overflow = false;
        let mut exit_code = None;
        let mut ended = false;
        tauri::async_runtime::block_on(async {
            while let Some(event) = receiver.recv().await {
                match event {
                    CommandEvent::Stdout(bytes) => {
                        if output.len().saturating_add(bytes.len()) <= 262_144 {
                            output.extend_from_slice(&bytes);
                        } else {
                            overflow = true;
                        }
                    }
                    CommandEvent::Stderr(_) => {} // Private diagnostics are drained.
                    CommandEvent::Error(_) => {
                        overflow = true;
                    }
                    CommandEvent::Terminated(status) => {
                        exit_code = status.code;
                        ended = true;
                        break;
                    }
                    _ => {}
                }
            }
        });
        self.child
            .lock()
            .map_err(|_| "Setup state unavailable")?
            .take();
        Ok(report(
            request,
            &output,
            ended.then_some(exit_code).flatten(),
            overflow,
        ))
    }

    pub(crate) fn shutdown(&self) {
        if let Ok(mut running) = self.child.lock()
            && let Some(child) = running.take()
        {
            let _ = child.kill();
        }
    }
}

impl SetupRequest {
    fn arguments(&self) -> Result<Vec<String>, String> {
        let profile = &self.profile;
        if profile.is_empty()
            || profile.len() > 128
            || profile.starts_with('-')
            || !profile
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err("Enter a valid local profile name".into());
        }
        let mut args = match self.action {
            SetupAction::Import => {
                let path = self
                    .bundle
                    .as_deref()
                    .ok_or("Choose a local bundle directory")?;
                if path.len() > 4096
                    || path.as_bytes().contains(&0)
                    || !Path::new(path).is_absolute()
                {
                    return Err("Bundle directory must be an absolute local path".into());
                }
                let bundle = Path::new(path)
                    .canonicalize()
                    .map_err(|_| "Bundle directory is unavailable")?;
                if !bundle.is_dir() {
                    return Err("Bundle path must be a directory".into());
                }
                vec![
                    "setup".into(),
                    "--profile".into(),
                    profile.clone(),
                    "--from".into(),
                    bundle.to_string_lossy().into_owned(),
                ]
            }
            SetupAction::Doctor | SetupAction::Qualify => {
                if self.bundle.is_some() {
                    return Err("A bundle path is only valid for import".into());
                }
                vec![
                    match self.action {
                        SetupAction::Doctor => "doctor",
                        _ => "qualify",
                    }
                    .into(),
                    "--profile".into(),
                    profile.clone(),
                ]
            }
        };
        args.push("--json".into());
        Ok(args)
    }
}

fn report(
    request: SetupRequest,
    output: &[u8],
    exit_code: Option<i32>,
    overflow: bool,
) -> SetupReport {
    let mut result = SetupReport {
        action: request.action,
        profile: request.profile,
        success: false,
        message: "The local setup result is unconfirmed. Refresh readiness and inspect the CLI before retrying.".into(),
        limitations: vec![],
    };
    if overflow {
        return result;
    }
    let Ok(text) = std::str::from_utf8(output) else {
        return result;
    };
    let mut last = None;
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            return result;
        };
        if value.get("schema_version").and_then(|v| v.as_str()) != Some("0.1.0") {
            return result;
        }
        let Some(kind) = value.get("kind").and_then(|v| v.as_str()) else {
            return result;
        };
        let Some(message) = value.get("message").and_then(|v| v.as_str()) else {
            return result;
        };
        let Some(limitations) = value.get("limitations").and_then(|v| v.as_array()) else {
            return result;
        };
        if message.len() > 65_536
            || limitations.len() > 1000
            || limitations.iter().any(|item| item.as_str().is_none())
        {
            return result;
        }
        last = Some((
            kind.to_owned(),
            message.to_owned(),
            limitations
                .iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect::<Vec<_>>(),
        ));
    }
    if let Some((kind, message, limitations)) = last {
        result.success = exit_code == Some(0) && kind == "RESULT";
        result.message = message;
        result.limitations = limitations;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_arguments_require_one_bounded_local_profile_and_no_download() {
        let request = SetupRequest {
            action: SetupAction::Doctor,
            profile: "cw-test-v1".into(),
            bundle: None,
        };
        assert_eq!(
            request.arguments().unwrap(),
            ["doctor", "--profile", "cw-test-v1", "--json"]
        );
        let bad = SetupRequest {
            action: SetupAction::Doctor,
            profile: "--inject".into(),
            bundle: None,
        };
        assert!(bad.arguments().is_err());
        let bad = SetupRequest {
            action: SetupAction::Import,
            profile: "cw-test-v1".into(),
            bundle: Some("relative".into()),
        };
        assert!(bad.arguments().is_err());
    }

    #[test]
    fn setup_report_does_not_treat_unverified_output_as_success() {
        let request = || SetupRequest {
            action: SetupAction::Doctor,
            profile: "cw-test-v1".into(),
            bundle: None,
        };
        let good =
            br#"{"schema_version":"0.1.0","kind":"RESULT","message":"Measured","limitations":[]}"#;
        assert!(report(request(), good, Some(0), false).success);
        assert!(!report(request(), good, None, false).success);
        assert!(!report(request(), b"untrusted output", Some(0), false).success);
        assert!(!report(request(), good, Some(0), true).success);
    }
}
