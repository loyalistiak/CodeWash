//! F155: Restricted native command surface. Decisions stay in the Rust UI bridge.

use crate::{
    AppState,
    owner::{OwnerStatus, StartRequest},
    preferences::Preferences,
    setup::{SetupReport, SetupRequest},
};
use codewash::ui::{UiReply, UiRequest};
use tauri::{AppHandle, State};

#[tauri::command]
pub(crate) fn ui_request(state: State<'_, AppState>, request: UiRequest) -> UiReply {
    state.bridge.dispatch(request)
}

#[tauri::command]
pub(crate) fn start_wash(
    app: AppHandle,
    state: State<'_, AppState>,
    request: StartRequest,
) -> Result<OwnerStatus, String> {
    state
        .owner
        .start(&app, &state.bridge, request)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn owner_status(state: State<'_, AppState>) -> OwnerStatus {
    state.owner.status()
}

#[tauri::command]
pub(crate) fn get_preferences(state: State<'_, AppState>) -> Result<Preferences, String> {
    state.preferences.read().map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn set_preferences(
    state: State<'_, AppState>,
    preferences: Preferences,
) -> Result<Preferences, String> {
    state
        .preferences
        .write(preferences)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn setup_action(
    app: AppHandle,
    state: State<'_, AppState>,
    request: SetupRequest,
) -> Result<SetupReport, String> {
    state.setup.run(&app, &state.owner, &state.bridge, request)
}
