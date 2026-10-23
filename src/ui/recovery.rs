//! Close an interrupted run from a verified checkpoint without replaying work.

use super::{
    authority, history, projection,
    protocol::{UiCode, UiData, UiFailure},
};
use crate::{
    domain::{event::Checkpoint, identity::RunId, lifecycle::Stage},
    evidence::sqlite::SqliteJournal,
};
use std::path::Path;

pub(crate) fn close(
    state: &Path,
    run_id: RunId,
    checkpoint: Checkpoint,
) -> Result<UiData, UiFailure> {
    let root = history::run_root(state, run_id)?;
    let history = history::load(state, run_id)?;
    let replay = history
        .replay()
        .map_err(|e| UiFailure::new(UiCode::InvalidEvidence, e.to_string()))?;
    if replay.journal != checkpoint {
        return Err(UiFailure::new(
            UiCode::StaleView,
            "Run checkpoint changed; inspect the current run before recovery",
        ));
    }
    if replay.quarantined || replay.writer.stage == Stage::Terminal {
        return Err(UiFailure::new(
            UiCode::Blocked,
            "This run cannot be recovered as an active attempt",
        ));
    }
    // Refuse a malformed decision marker before changing the retained journal.
    let _pending = authority::has_pending(&root)?;
    // The journal's writer lease rejects a live owner or competing recovery.
    // Its recovery path verifies evidence and terminalizes uncertain effects.
    let recovered = SqliteJournal::recover(&root, Some(checkpoint))
        .map_err(|e| UiFailure::new(UiCode::RecoveryRequired, e.to_string()))?;
    drop(recovered);
    let view = projection::read(state, run_id)?;
    if view.stage != Stage::Terminal {
        return Err(UiFailure::new(
            UiCode::RecoveryRequired,
            "Recovery did not establish a terminal run",
        ));
    }
    Ok(UiData::Run { view })
}
