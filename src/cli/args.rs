//! Strict command parsing; no implicit approval, network setup or model fallback.
use std::{collections::BTreeMap, path::PathBuf};
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    Profiles {
        show: Option<String>,
    },
    PolicyShow(String),
    PolicyDerive {
        from: String,
        model: String,
        name: String,
    },
    Setup {
        profile: String,
        from: Option<PathBuf>,
        download: bool,
    },
    Qualify(String),
    Doctor(String),
    Inspect {
        source: PathBuf,
        policy: String,
    },
    Wash {
        source: PathBuf,
        policy: String,
        refactor: Option<String>,
        approval: Option<String>,
    },
    Runs {
        show: Option<String>,
    },
    Review(String),
    Export {
        run: String,
        to: PathBuf,
    },
    Cancel(String),
    Revoke {
        run: String,
        grant: String,
    },
    Recover(String),
    Verify(PathBuf),
    Retention {
        run: String,
        orphan: String,
    },
}
#[derive(Debug, Clone)]
pub struct Args {
    pub command: Command,
    pub json: bool,
    pub headless: bool,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub targets: Vec<String>,
    pub contexts: Vec<String>,
    pub state: Option<PathBuf>,
    pub predecessor: Option<crate::domain::identity::RunId>,
}
pub fn parse(input: impl IntoIterator<Item = String>) -> Result<Args, String> {
    let mut pos = vec![];
    let mut opts = BTreeMap::new();
    let mut include = vec![];
    let mut exclude = vec![];
    let mut targets = vec![];
    let mut contexts = vec![];
    let mut it = input.into_iter();
    let mut json = false;
    let mut headless = false;
    let mut end = false;
    while let Some(s) = it.next() {
        if s == "--" && !end {
            end = true;
            continue;
        }
        if !end && s.starts_with('-') {
            match s.as_str() {
                "--json" => {
                    if json {
                        return Err("duplicate --json".into());
                    }
                    json = true;
                }
                "--headless" => {
                    if headless {
                        return Err("duplicate --headless".into());
                    }
                    headless = true;
                }
                "--no-color" | "--plain" => {}
                "--help" | "-h" => {
                    return Ok(Args {
                        command: Command::Help,
                        json: false,
                        headless: false,
                        include,
                        exclude,
                        targets,
                        contexts,
                        state: None,
                        predecessor: None,
                    });
                }
                "--version" | "-V" => {
                    return Ok(Args {
                        command: Command::Version,
                        json: false,
                        headless: false,
                        include,
                        exclude,
                        targets,
                        contexts,
                        state: None,
                        predecessor: None,
                    });
                }
                "--download" => {
                    if opts.insert(s, "true".into()).is_some() {
                        return Err("duplicate --download".into());
                    }
                }
                "--target" | "--context" => {
                    let value = it.next().ok_or("model path missing")?;
                    value
                        .parse::<crate::domain::identity::RelativePath>()
                        .map_err(|_| "invalid model-relative path")?;
                    if s == "--target" {
                        targets.push(value)
                    } else {
                        contexts.push(value)
                    }
                }
                "--include" | "--exclude" => {
                    let value = it.next().ok_or("selector value missing")?;
                    if s == "--include" {
                        include.push(value)
                    } else {
                        exclude.push(value)
                    }
                }
                "--orphan" | "--policy" | "--from" | "--profile" | "--model" | "--name"
                | "--to" | "--grant" | "--refactor" | "--approval" | "--state-dir"
                | "--predecessor" => {
                    let v = it.next().ok_or("option value missing")?;
                    if v.starts_with("--") || v.is_empty() {
                        return Err("option value missing".into());
                    }
                    if opts.insert(s, v).is_some() {
                        return Err("duplicate option".into());
                    }
                }
                _ => return Err(format!("unknown option {s}")),
            }
        } else {
            pos.push(s);
        }
    }
    let state = opts.remove("--state-dir").map(PathBuf::from);
    let predecessor = opts
        .remove("--predecessor")
        .map(|value| value.parse().map_err(|_| "invalid predecessor run ID"))
        .transpose()?;
    fn take(o: &mut BTreeMap<String, String>, key: &str) -> Result<String, String> {
        o.remove(key).ok_or_else(|| format!("{key} required"))
    }
    let p = pos.iter().map(String::as_str).collect::<Vec<_>>();
    let command = match p.as_slice() {
        [] | ["help"] => Command::Help,
        ["version"] => Command::Version,
        ["profiles", "list"] => Command::Profiles { show: None },
        ["profiles", "show", name] => Command::Profiles {
            show: Some((*name).into()),
        },
        ["policy", "show", name] => Command::PolicyShow((*name).into()),
        ["policy", "derive"] => Command::PolicyDerive {
            from: take(&mut opts, "--from")?,
            model: take(&mut opts, "--model")?,
            name: take(&mut opts, "--name")?,
        },
        ["setup"] => {
            let from = opts.remove("--from").map(PathBuf::from);
            let download = opts.remove("--download").is_some();
            if from.is_some() == download {
                return Err("choose exactly one of --from and --download".into());
            }
            Command::Setup {
                profile: take(&mut opts, "--profile")?,
                from,
                download,
            }
        }
        ["qualify"] => Command::Qualify(take(&mut opts, "--profile")?),
        ["doctor"] => Command::Doctor(take(&mut opts, "--profile")?),
        ["inspect", source] => Command::Inspect {
            source: source.into(),
            policy: take(&mut opts, "--policy")?,
        },
        ["wash", source] => {
            let approval = opts.remove("--approval");
            if approval
                .as_ref()
                .is_some_and(|a| a != "each" && a != "bounded")
            {
                return Err("--approval must be each or bounded".into());
            }
            headless |= json;
            Command::Wash {
                source: source.into(),
                policy: take(&mut opts, "--policy")?,
                refactor: opts.remove("--refactor"),
                approval,
            }
        }
        ["runs", "list"] => Command::Runs { show: None },
        ["runs", "show", run] => Command::Runs {
            show: Some((*run).into()),
        },
        ["review", run] => Command::Review((*run).into()),
        ["export", run] => Command::Export {
            run: (*run).into(),
            to: take(&mut opts, "--to")?.into(),
        },
        ["cancel", run] => Command::Cancel((*run).into()),
        ["revoke", run] => Command::Revoke {
            run: (*run).into(),
            grant: take(&mut opts, "--grant")?,
        },
        ["retention", run] => Command::Retention {
            run: (*run).into(),
            orphan: take(&mut opts, "--orphan")?,
        },
        ["recover", run] => Command::Recover((*run).into()),
        ["verify", path] => Command::Verify(path.into()),
        _ => return Err("invalid command; run codewash --help".into()),
    };
    if predecessor.is_some() && !matches!(command, Command::Inspect { .. } | Command::Wash { .. }) {
        return Err("--predecessor is only supported for inspect/wash".into());
    }
    if !opts.is_empty() {
        return Err("option is not supported for this command".into());
    }
    if (!include.is_empty() || !exclude.is_empty())
        && !matches!(command, Command::Inspect { .. } | Command::Wash { .. })
    {
        return Err("selectors require inspect or wash".into());
    }
    if (!targets.is_empty() || !contexts.is_empty()) && !matches!(command, Command::Wash { .. }) {
        return Err("model target/context selectors require wash".into());
    }
    if headless && !matches!(command, Command::Wash { .. }) {
        return Err("--headless requires wash".into());
    }
    if json && matches!(command, Command::Review(_) | Command::Export { .. }) {
        return Err(
            "CW_INTERACTION_REQUIRED: review/export requires an interactive terminal".into(),
        );
    }
    Ok(Args {
        command,
        json,
        headless,
        include,
        exclude,
        targets,
        contexts,
        state,
        predecessor,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    fn p(s: &[&str]) -> Result<Args, String> {
        parse(s.iter().map(|s| s.to_string()))
    }
    #[test]
    fn predecessor_is_explicit_validated_and_only_supported_for_new_runs() {
        let id = crate::domain::identity::RunId::from_random_bytes([7; 16]).to_string();
        let args = p(&["wash", "src", "--policy", "p", "--predecessor", &id]).unwrap();
        assert_eq!(args.predecessor.unwrap().to_string(), id);
        assert!(p(&["wash", "src", "--policy", "p", "--predecessor", "invalid"]).is_err());
        assert!(p(&["doctor", "--profile", "p", "--predecessor", &id]).is_err());
        assert!(p(&["recover", &id, "--predecessor", &id]).is_err());
        assert!(
            p(&["inspect", "src", "--policy", "p"])
                .unwrap()
                .predecessor
                .is_none()
        );
    }
    #[test]
    fn strict_modes_never_authorize_or_download_implicitly() {
        for a in [
            &["wash", "src", "--policy", "p", "--yes"][..],
            &["setup", "--profile", "p"],
            &["setup", "--profile", "p", "--from", "x", "--download"],
            &["inspect", "x", "--policy", "p", "--policy", "q"],
            &["review", "id", "--json"],
        ] {
            assert!(p(a).is_err());
        }
        assert!(
            p(&["wash", "src", "--policy", "p", "--json"])
                .unwrap()
                .headless
        );
    }
}
