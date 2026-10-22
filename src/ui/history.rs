//! Verified read-only run inventory; never opens a writer lease.

use super::protocol::{UiCode, UiFailure, UiHistoryItem};
use crate::{
    domain::{
        identity::RunId,
        records::{RunPayload, StoredRecord},
    },
    evidence::{
        journal::{History, RecordObject},
        sqlite::SqliteJournal,
    },
};
use std::{
    fs,
    path::{Path, PathBuf},
};

pub(crate) fn run_root(state: &Path, run: RunId) -> Result<PathBuf, UiFailure> {
    if !state.is_absolute() {
        return Err(UiFailure::new(
            UiCode::InvalidRequest,
            "State path must be absolute",
        ));
    }
    Ok(state.join("runs").join(run.to_string()))
}

pub(crate) fn load(state: &Path, run: RunId) -> Result<History, UiFailure> {
    SqliteJournal::snapshot(&run_root(state, run)?)
        .map_err(|e| UiFailure::new(UiCode::InvalidEvidence, e.to_string()))
}

pub(crate) fn run_record(history: &History) -> Result<&StoredRecord<RunPayload>, UiFailure> {
    history
        .records
        .values()
        .find_map(|record| match record {
            RecordObject::Run(run) => Some(run),
            _ => None,
        })
        .ok_or_else(|| UiFailure::new(UiCode::InvalidEvidence, "RUN record missing"))
}

pub(crate) fn item(history: &History) -> Result<UiHistoryItem, UiFailure> {
    let replay = history
        .replay()
        .map_err(|e| UiFailure::new(UiCode::InvalidEvidence, e.to_string()))?;
    let run = run_record(history)?.record().payload();
    Ok(UiHistoryItem {
        run_id: history.run_id,
        mode: history.mode,
        source_label: run.source_label.clone(),
        stage: replay.writer.stage,
        outcome: replay.outcome,
        checkpoint: replay.journal,
        predecessor_run_id: run.predecessor_run_id,
        quarantined: replay.quarantined,
    })
}

pub(crate) fn list(state: &Path) -> Result<Vec<UiHistoryItem>, UiFailure> {
    if !state.is_absolute() {
        return Err(UiFailure::new(
            UiCode::InvalidRequest,
            "State path must be absolute",
        ));
    }
    let mut items = Vec::new();
    let runs = fs::read_dir(state.join("runs"))
        .map_err(|_| UiFailure::new(UiCode::InvalidEvidence, "Run inventory unavailable"))?;
    for entry in runs {
        let entry = entry
            .map_err(|_| UiFailure::new(UiCode::InvalidEvidence, "Run inventory unreadable"))?;
        if !entry
            .file_type()
            .map_err(|_| UiFailure::new(UiCode::InvalidEvidence, "Run type unreadable"))?
            .is_dir()
        {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(run_id) = name.parse::<RunId>() else {
            continue;
        };
        items.push(item(&load(state, run_id)?)?);
    }
    items.sort_by_key(|item| item.run_id);
    Ok(items)
}
