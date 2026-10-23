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
    let recovered = SqliteJournal::recover_at(&root, checkpoint)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        app::coordinator::{SourceRequest, prepare_source},
        domain::{identity::UInt, lifecycle::Outcome},
        validation::plan::tests::Fixture,
    };
    use std::{fs, os::unix::fs::DirBuilderExt};

    #[test]
    fn stale_checkpoint_and_live_writer_block_recovery_before_terminalization() {
        let f = Fixture::new();
        let run_id = f.run.record().run_id();
        let runs = f.disk.state.join("runs");
        let root = runs.join(run_id.to_string());
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&root)
            .unwrap();
        let request = SourceRequest {
            evidence_root: &root,
            ..f.source_request()
        };
        let owner = prepare_source(&request).unwrap();
        let checkpoint = owner.view().unwrap().journal;
        let stale = Checkpoint::new(
            UInt::new(checkpoint.sequence().get() + 1),
            checkpoint.event_hash(),
        )
        .unwrap();
        assert_eq!(
            close(&f.disk.state, run_id, stale).unwrap_err().code,
            UiCode::StaleView
        );
        assert_eq!(
            close(&f.disk.state, run_id, checkpoint)
                .unwrap_err()
                .code,
            UiCode::RecoveryRequired
        );
        drop(owner);
        let UiData::Run { view } = close(&f.disk.state, run_id, checkpoint).unwrap() else {
            panic!("recovery did not return a run")
        };
        assert_eq!(view.stage, Stage::Terminal);
        assert_eq!(view.outcome, Some(Outcome::Incomplete));
        assert_eq!(
            close(&f.disk.state, run_id, checkpoint).unwrap_err().code,
            UiCode::StaleView
        );
    }
}
