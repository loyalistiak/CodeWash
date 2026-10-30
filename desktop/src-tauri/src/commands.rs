//! F155: Restricted native command surface. Decisions stay in the Rust UI bridge.

use crate::{
    AppState,
    owner::{OwnerStatus, StartRequest},
    preferences::Preferences,
    setup::{SetupReport, SetupRequest},
};
use codewash::ui::{UiCode, UiFailure, UiReply, UiRequest};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Manager};

const UNAVAILABLE: &str =
    "Native command unavailable; inspect retained state before retrying an action";

/// Preserve serialized host operations without running blocking I/O on the
/// window thread. The worker owns the guard until completion, even if its
/// caller stops waiting. A panic poisons the lane rather than allowing overlap.
#[derive(Default)]
pub(crate) struct CommandLane(Mutex<bool>);

impl CommandLane {
    async fn run<T: Send + 'static>(
        self: Arc<Self>,
        task: impl FnOnce() -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        tauri::async_runtime::spawn_blocking(move || {
            let closed = self.0.lock().map_err(|_| UNAVAILABLE.to_string())?;
            if *closed {
                return Err(UNAVAILABLE.to_string());
            }
            task()
        })
        .await
        .map_err(|_| UNAVAILABLE.to_string())?
    }

    pub(crate) fn close(&self) {
        // As before, exit waits for an in-progress host command. Once closed,
        // queued tasks cannot start a child after the exit handler reaps it.
        *self.0.lock().unwrap_or_else(|error| error.into_inner()) = true;
    }
}

async fn command<T: Send + 'static>(
    app: AppHandle,
    task: impl FnOnce(&AppHandle, &AppState) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let lane = Arc::clone(&app.state::<AppState>().commands);
    lane.run(move || task(&app, &app.state::<AppState>())).await
}

#[tauri::command]
pub(crate) async fn ui_request(app: AppHandle, request: UiRequest) -> UiReply {
    let request_id = request.request_id.clone();
    command(app, move |_, state| Ok(state.bridge.dispatch(request)))
        .await
        .unwrap_or_else(|message| {
            // The worker may have stopped after an effect. Keep the typed
            // uncertainty result so the UI requires inspection/reconciliation.
            UiReply::from_result(
                request_id,
                Err(UiFailure::new(UiCode::EffectUncertain, message)),
            )
        })
}

#[tauri::command]
pub(crate) async fn start_wash(
    app: AppHandle,
    request: StartRequest,
) -> Result<OwnerStatus, String> {
    command(app, move |app, state| {
        state
            .owner
            .start(app, &state.bridge, request)
            .map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
pub(crate) async fn owner_status(app: AppHandle) -> Result<OwnerStatus, String> {
    command(app, |_, state| Ok(state.owner.status())).await
}

#[tauri::command]
pub(crate) async fn get_preferences(app: AppHandle) -> Result<Preferences, String> {
    command(app, |_, state| {
        state.preferences.read().map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
pub(crate) async fn set_preferences(
    app: AppHandle,
    preferences: Preferences,
) -> Result<Preferences, String> {
    command(app, move |_, state| {
        state
            .preferences
            .write(preferences)
            .map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
pub(crate) async fn setup_action(
    app: AppHandle,
    request: SetupRequest,
) -> Result<SetupReport, String> {
    command(app, move |app, state| {
        state.setup.run(app, &state.owner, &state.bridge, request)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        thread,
    };

    #[test]
    fn commands_leave_the_caller_thread_without_overlapping() {
        let lane = Arc::new(CommandLane::default());
        let active = Arc::new(AtomicUsize::new(0));
        let caller = thread::current().id();
        let jobs = (0..32)
            .map(|_| {
                let lane = Arc::clone(&lane);
                let active = Arc::clone(&active);
                tauri::async_runtime::spawn(lane.run(move || {
                    assert_ne!(thread::current().id(), caller);
                    assert_eq!(active.fetch_add(1, Ordering::SeqCst), 0);
                    thread::yield_now();
                    assert_eq!(active.fetch_sub(1, Ordering::SeqCst), 1);
                    Ok(())
                }))
            })
            .collect::<Vec<_>>();
        for job in jobs {
            tauri::async_runtime::block_on(job).unwrap().unwrap();
        }
        assert_eq!(active.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn closed_lane_rejects_work_without_running_it() {
        let lane = Arc::new(CommandLane::default());
        lane.close();
        let result = tauri::async_runtime::block_on(lane.run(|| -> Result<(), String> {
            panic!("closed lane executed a command");
        }));
        assert_eq!(result.unwrap_err(), UNAVAILABLE);
    }

    #[test]
    fn worker_panic_blocks_later_commands() {
        let lane = Arc::new(CommandLane::default());
        let result = tauri::async_runtime::block_on(
            Arc::clone(&lane).run(|| -> Result<(), String> { panic!("synthetic worker failure") }),
        );
        assert_eq!(result.unwrap_err(), UNAVAILABLE);
        let result =
            tauri::async_runtime::block_on(Arc::clone(&lane).run(|| -> Result<(), String> {
                panic!("poisoned lane executed another command")
            }));
        assert_eq!(result.unwrap_err(), UNAVAILABLE);
        lane.close();
    }
}
