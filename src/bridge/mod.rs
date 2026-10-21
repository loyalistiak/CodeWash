//! Restricted inference-namespace bridge with no arbitrary URL or command path.
pub(crate) mod frame;
pub(crate) mod http;
use crate::domain::{
    identity::IdentityError, model::ModelRequest, profiles::ModelDefinition, validation::invalid,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
#[derive(Deserialize)]
#[serde(tag = "operation", deny_unknown_fields)]
enum Command {
    #[serde(rename = "VERSION")]
    Version {},
    #[serde(rename = "TAGS")]
    Tags {},
    #[serde(rename = "PS")]
    Ps {},
    #[serde(rename = "INVENTORY")]
    Inventory {},
    #[serde(rename = "SHOW")]
    Show { model: String },
    #[serde(rename = "CHAT")]
    Chat {
        request: ModelRequest,
        profile: Box<ModelDefinition>,
    },
}
#[derive(Serialize)]
struct Reply {
    schema_version: &'static str,
    body: serde_json::Value,
}
fn managed_boundary() -> Result<(), IdentityError> {
    #[cfg(not(target_os = "linux"))]
    {
        Err(invalid(
            "model bridge requires the managed Linux inference namespace",
        ))
    }
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status")
            .map_err(|_| invalid("model bridge cannot inspect process restrictions"))?;
        let fields = status
            .lines()
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k, v.trim()))
            .collect::<std::collections::BTreeMap<_, _>>();
        if fields.get("NoNewPrivs") != Some(&"1")
            || fields.get("CapEff") != Some(&"0000000000000000")
            || fields.get("Seccomp") != Some(&"2")
            || !fields
                .get("Uid")
                .is_some_and(|v| v.split_whitespace().all(|n| n == "1000"))
        {
            return Err(invalid("model bridge process restrictions are absent"));
        }
        let dev = std::fs::read_to_string("/proc/net/dev")
            .map_err(|_| invalid("model bridge cannot inspect interfaces"))?;
        if dev
            .lines()
            .skip(2)
            .filter_map(|l| l.split_once(':'))
            .any(|(name, _)| name.trim() != "lo")
        {
            return Err(invalid("model bridge has a non-loopback interface"));
        }
        Ok(())
    }
}
/// An internal executable calls this once. Its parent must close stdin after
/// one request and enforce the whole-job deadline/cgroup termination contract.
pub fn run_stdio() -> Result<(), String> {
    fn run() -> Result<(), IdentityError> {
        managed_boundary()?;
        let command: Command = frame::read(std::io::stdin().lock())?;
        if matches!(command, Command::Inventory {}) {
            let bridge =
                std::env::current_exe().map_err(|_| invalid("bridge locator unavailable"))?;
            let ollama = std::path::Path::new("/usr/local/bin/ollama");
            let bridge = crate::platform::process::fingerprint(&bridge)?.1;
            let ollama = crate::platform::process::fingerprint(ollama)?.1;
            return frame::write(
                &Reply {
                    schema_version: "0.1.0",
                    body: serde_json::json!({"bridge":bridge,"ollama":ollama}),
                },
                std::io::stdout().lock(),
            );
        }
        let (route, timeout) = match command {
            Command::Inventory {} => unreachable!(),
            Command::Version {} => (http::Route::Version, Duration::from_secs(2)),
            Command::Tags {} => (http::Route::Tags, Duration::from_secs(2)),
            Command::Ps {} => (http::Route::Ps, Duration::from_secs(2)),
            Command::Show { model } => {
                crate::domain::validation::nonblank(&model)?;
                if model.len() > 256 {
                    return Err(invalid("oversized model name"));
                }
                (
                    http::Route::Show(serde_json::json!({"model":model})),
                    Duration::from_secs(2),
                )
            }
            Command::Chat { request, profile } => {
                let body = crate::model::ollama::chat_request(&request, &profile)?;
                (
                    http::Route::Chat(body),
                    Duration::from_millis(profile.response_timeout_ms.get().min(600000)),
                )
            }
        };
        let body = http::exchange(route, timeout)?;
        frame::write(
            &Reply {
                schema_version: "0.1.0",
                body,
            },
            std::io::stdout().lock(),
        )
    }
    run().map_err(|e| e.to_string())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bridge_command_rejects_arbitrary_endpoints_and_operations() {
        for bytes in [
            br#"{"operation":"PULL","model":"x"}"#.as_slice(),
            br#"{"operation":"VERSION","url":"https://external"}"#,
            br#"{"operation":"EXEC","argv":["sh"]}"#,
        ] {
            assert!(crate::domain::identity::decode_json::<Command>(bytes).is_err());
        }
    }
}
