//! F156: One native owner child, with a private cross-window lease and drained progress.

use codewash::ui::{RunId, Stage, UI_VERSION, UiBridge, UiData, UiOperation, UiOutcome, UiRequest};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use tauri::{AppHandle, Emitter};
use tauri_plugin_shell::{
    ShellExt,
    process::{CommandChild, CommandEvent},
};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartRequest {
    source: String,
    policy: String,
    #[serde(default)]
    refactor: Option<String>,
    #[serde(default)]
    include: Vec<String>,
    #[serde(default)]
    exclude: Vec<String>,
    #[serde(default)]
    targets: Vec<String>,
    #[serde(default)]
    contexts: Vec<String>,
    #[serde(default)]
    predecessor: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct OwnerStatus {
    running: bool,
    status: &'static str,
}

struct ChildState {
    child: Option<CommandChild>,
    lock: Option<File>,
    status: &'static str,
}

pub struct Owner {
    state: PathBuf,
    child: Arc<Mutex<ChildState>>,
}

impl Owner {
    pub fn new(state: PathBuf) -> Self {
        Self {
            state,
            child: Arc::new(Mutex::new(ChildState {
                child: None,
                lock: None,
                status: "IDLE",
            })),
        }
    }

    pub fn status(&self) -> OwnerStatus {
        match self.child.lock() {
            Ok(guard) => OwnerStatus {
                running: guard.child.is_some(),
                status: guard.status,
            },
            Err(_) => OwnerStatus {
                running: false,
                status: "RECOVERY_REQUIRED",
            },
        }
    }

    pub(crate) fn reserve_maintenance(&self, bridge: &UiBridge) -> io::Result<File> {
        let lock = owner_lock(&self.state)?;
        terminal_preflight(bridge)?;
        Ok(lock)
    }

    pub fn start(
        &self,
        app: &AppHandle,
        bridge: &UiBridge,
        request: StartRequest,
    ) -> io::Result<OwnerStatus> {
        let args = request.arguments()?;
        let mut guard = self
            .child
            .lock()
            .map_err(|_| io::Error::other("Owner state unavailable"))?;
        if guard.child.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "An owner is already running",
            ));
        }
        let lock = owner_lock(&self.state)?;
        terminal_preflight(bridge)?;
        let (mut receiver, child) = app
            .shell()
            .sidecar("codewash")
            .map_err(io::Error::other)?
            .args(args)
            .spawn()
            .map_err(io::Error::other)?;
        guard.child = Some(child);
        guard.lock = Some(lock);
        guard.status = "RUNNING";
        drop(guard);

        let shared = Arc::clone(&self.child);
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            while let Some(event) = receiver.recv().await {
                match event {
                    CommandEvent::Stdout(_) => {
                        // Progress is a refresh hint; it never grants an action.
                        let _ = app.emit("owner-progress", ());
                    }
                    CommandEvent::Stderr(_) => { /* Drain private diagnostics; do not expose source data. */
                    }
                    CommandEvent::Terminated(_) => {
                        if let Ok(mut state) = shared.lock() {
                            state.child.take();
                            state.lock.take();
                            state.status = "STOPPED";
                        }
                        let _ = app.emit("owner-progress", ());
                        break;
                    }
                    _ => {}
                }
            }
            // A vanished pipe without an exit is uncertain. Never launch a second owner silently.
            if let Ok(mut state) = shared.lock()
                && state.child.is_some()
            {
                if let Some(child) = state.child.take() {
                    let _ = child.kill();
                }
                state.lock.take();
                state.status = "RECOVERY_REQUIRED";
            }
        });
        Ok(self.status())
    }

    pub fn shutdown(&self) {
        if let Ok(mut state) = self.child.lock() {
            if let Some(child) = state.child.take() {
                let _ = child.kill();
            }
            state.lock.take();
            state.status = "RECOVERY_REQUIRED";
        }
    }
}

fn terminal_preflight(bridge: &UiBridge) -> io::Result<()> {
    let history = bridge.dispatch(UiRequest {
        schema_version: UI_VERSION.into(),
        request_id: "owner-preflight".into(),
        operation: UiOperation::ReadHistory {},
    });
    match history.outcome {
        UiOutcome::Success { data } => match *data {
            UiData::History { items } if items.iter().all(|i| i.stage == Stage::Terminal) => Ok(()),
            UiData::History { .. } => Err(io::Error::other(
                "Inspect or recover the existing active run first",
            )),
            _ => Err(io::Error::other("Run inventory did not return history")),
        },
        UiOutcome::Error { .. } => Err(io::Error::other("Verified run inventory unavailable")),
    }
}

fn owner_lock(state: &Path) -> io::Result<File> {
    // Resolve only a new regular file inside our verified private state directory.
    let directory = File::open(state)?;
    let fd = rustix::fs::openat2(
        directory,
        "desktop-owner.lock",
        rustix::fs::OFlags::RDWR
            | rustix::fs::OFlags::CREATE
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        rustix::fs::ResolveFlags::NO_SYMLINKS | rustix::fs::ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(io::Error::other)?;
    let file = File::from(fd);
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.permissions().mode() & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Owner lease is not a regular file",
        ));
    }
    file.try_lock()?;
    Ok(file)
}

impl StartRequest {
    fn arguments(self) -> io::Result<Vec<String>> {
        let source = Path::new(&self.source);
        if !source.is_absolute() || self.source.len() > 4096 || !source.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Select an absolute source directory",
            ));
        }
        token(&self.policy, 128)?;
        let mut args = vec![
            "wash".into(),
            self.source,
            "--policy".into(),
            self.policy,
            "--headless".into(),
            "--json".into(),
        ];
        if let Some(refactor) = self.refactor {
            if refactor.trim().is_empty() || refactor.len() > 8192 || refactor.contains('\0') {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Invalid refactor instruction",
                ));
            }
            args.extend(["--refactor".into(), refactor]);
        }
        for (flag, values, max) in [
            ("--include", self.include, 64),
            ("--exclude", self.exclude, 64),
            ("--target", self.targets, 4),
            ("--context", self.contexts, 4),
        ] {
            if values.len() > max {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Too many selectors",
                ));
            }
            for value in values {
                if value.is_empty()
                    || value.len() > 4096
                    || value.contains('\0')
                    || value.starts_with("--")
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Invalid selector",
                    ));
                }
                if matches!(flag, "--target" | "--context")
                    && value.parse::<codewash::ui::RelativePath>().is_err()
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Invalid model-relative path",
                    ));
                }
                args.extend([flag.into(), value]);
            }
        }
        if let Some(id) = self.predecessor {
            id.parse::<RunId>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "Invalid predecessor run ID")
            })?;
            args.extend(["--predecessor".into(), id]);
        }
        Ok(args)
    }
}

fn token(value: &str, limit: usize) -> io::Result<()> {
    if value.is_empty()
        || value.len() > limit
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        || value.starts_with('-')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid identifier",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_untrusted_start_arguments() {
        let request = StartRequest {
            source: "relative".into(),
            policy: "--approval".into(),
            refactor: None,
            include: vec![],
            exclude: vec![],
            targets: vec![],
            contexts: vec![],
            predecessor: None,
        };
        assert!(request.arguments().is_err());
    }
}
