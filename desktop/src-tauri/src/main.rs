//! F154: Trusted native host. The webview only reaches the typed Rust commands.

mod commands;
mod owner;
mod preferences;
mod setup;

use std::{
    fs, io,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::PathBuf,
    sync::Arc,
};
use tauri::Manager;

pub(crate) struct AppState {
    commands: Arc<commands::CommandLane>,
    bridge: codewash::ui::UiBridge,
    owner: owner::Owner,
    preferences: preferences::PreferenceStore,
    setup: setup::SetupRunner,
}

fn private_dir(path: &PathBuf) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700).create(path)?;
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir()
        || meta.file_type().is_symlink()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.permissions().mode() & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "CodeWash state directory must be private",
        ));
    }
    Ok(())
}

fn state_dir() -> io::Result<PathBuf> {
    let root = if let Some(p) = std::env::var_os("CODEWASH_STATE_DIR") {
        PathBuf::from(p)
    } else if let Some(p) = std::env::var_os("XDG_STATE_HOME") {
        PathBuf::from(p).join("codewash")
    } else {
        PathBuf::from(
            std::env::var_os("HOME")
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME is required"))?,
        )
        .join(".local/state/codewash")
    };
    if !root.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "CodeWash state path must be absolute",
        ));
    }
    private_dir(&root)?;
    private_dir(&root.join("runs"))?;
    private_dir(&root.join("policies"))?;
    root.canonicalize()
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .setup(|app| {
            let state = state_dir()?;
            let bridge =
                codewash::ui::UiBridge::new(&state).map_err(|e| io::Error::other(e.message))?;
            app.manage(AppState {
                commands: Arc::new(commands::CommandLane::default()),
                bridge,
                owner: owner::Owner::new(state.clone()),
                preferences: preferences::PreferenceStore::new(state),
                setup: setup::SetupRunner::new(),
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::ui_request,
            commands::start_wash,
            commands::owner_status,
            commands::get_preferences,
            commands::set_preferences,
            commands::setup_action,
        ])
        .build(tauri::generate_context!())
        .expect("CodeWash desktop host failed to initialize")
        .run(|app, event| {
            if matches!(event, tauri::RunEvent::Exit) {
                let state = app.state::<AppState>();
                // Finish the current host operation before reaping children,
                // then reject queued work so it cannot spawn after shutdown.
                state.commands.close();
                state.owner.shutdown();
                state.setup.shutdown();
            }
        });
}
