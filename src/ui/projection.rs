//! Run projection from verified evidence and the live owner, with no prose parsing.

use super::{
    authority, history,
    protocol::{UiBinding, UiCode, UiFailure, UiGate, UiRunView},
};
use crate::{
    app::control::{self, Action},
    domain::{identity::RunId, lifecycle::Stage},
};
use std::path::Path;

pub(crate) fn gates(v: &control::View) -> Vec<UiGate> {
    let mut gates = match v.stage {
        Stage::Preparing => vec![UiGate::Run],
        Stage::AwaitingAuthorization if v.plan_ref.is_some() => vec![UiGate::Change],
        Stage::AwaitingReview if v.review_ref.is_some() => vec![UiGate::Export],
        Stage::AwaitingReview if v.plan_ref.is_some() && v.artifact_hash.is_some() => {
            vec![UiGate::Review]
        }
        _ => Vec::new(),
    };
    if v.stage != Stage::Terminal {
        gates.push(UiGate::Cancel);
    }
    gates
}

pub(crate) fn read(state: &Path, run_id: RunId) -> Result<UiRunView, UiFailure> {
    let h = history::load(state, run_id)?;
    let item = history::item(&h)?;
    let run = history::run_record(&h)?.record().payload();
    let replay = h
        .replay()
        .map_err(|e| UiFailure::new(UiCode::InvalidEvidence, e.to_string()))?;
    let live = if item.stage == Stage::Terminal {
        None
    } else {
        control::client(
            &history::run_root(state, run_id)?,
            run_id,
            None,
            Action::Show {},
        )
        .ok()
        .filter(|response| response.accepted)
    };
    // A concurrent journal transition invalidates an otherwise valid owner view.
    let current = live.as_ref().filter(|response| {
        response.view.stage == item.stage
            && response.view.checkpoint == Some(item.checkpoint)
            && response.view.artifact_hash == replay.writer.active_artifact
    });
    Ok(UiRunView {
        run_id,
        mode: item.mode,
        stage: item.stage,
        outcome: item.outcome,
        source_label: item.source_label,
        policy_ref: run.policy_ref,
        predecessor_run_id: item.predecessor_run_id,
        checkpoint: Some(item.checkpoint),
        active_artifact: replay.writer.active_artifact,
        binding: current.map(|r| UiBinding::from(&r.view)),
        allowed_gates: current.map_or_else(Vec::new, |r| gates(&r.view)),
        owner_online: current.is_some(),
        quarantined: item.quarantined,
        pending_decision: authority::has_pending(&history::run_root(state, run_id)?)?,
    })
}
