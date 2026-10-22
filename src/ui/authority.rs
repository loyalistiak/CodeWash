//! Exact-view gate decisions with a durable private request for same-ID reconciliation.

use super::{
    history, projection,
    protocol::{UiBinding, UiCode, UiData, UiDecision, UiDecisionStatus, UiFailure, UiGate},
};
use crate::{
    app::control::{self, Action, Request, Response},
    domain::{
        identity::{OperationId, RunId},
        lifecycle::Stage,
    },
    evidence::{blobs, journal},
};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

fn pending_path(root: &Path) -> PathBuf {
    root.join("ui-decision.pending.json")
}

fn read_pending(root: &Path) -> Result<Option<Request>, UiFailure> {
    let path = pending_path(root);
    if !path
        .try_exists()
        .map_err(|_| UiFailure::new(UiCode::InvalidEvidence, "Decision marker unavailable"))?
    {
        return Ok(None);
    }
    blobs::private_file(&path)
        .map_err(|e| UiFailure::new(UiCode::InvalidEvidence, e.to_string()))?;
    if fs::metadata(&path)
        .map_err(|_| UiFailure::new(UiCode::InvalidEvidence, "Decision marker unreadable"))?
        .len()
        > 2_097_152
    {
        return Err(UiFailure::new(
            UiCode::InvalidEvidence,
            "Decision marker exceeds bound",
        ));
    }
    let bytes = fs::read(&path)
        .map_err(|_| UiFailure::new(UiCode::InvalidEvidence, "Decision marker unreadable"))?;
    let request = crate::domain::identity::decode_json(&bytes)
        .map_err(|e| UiFailure::new(UiCode::InvalidEvidence, e.to_string()))?;
    Ok(Some(request))
}

fn save_pending(root: &Path, request: &Request) -> Result<(), UiFailure> {
    let mut file = blobs::create_private(&pending_path(root))
        .map_err(|e| UiFailure::new(UiCode::Pending, e.to_string()))?;
    let bytes = serde_json::to_vec(request)
        .map_err(|e| UiFailure::new(UiCode::InvalidRequest, e.to_string()))?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| {
            UiFailure::new(
                UiCode::EffectUncertain,
                "Decision marker could not be secured",
            )
        })?;
    blobs::sync_directory(root).map_err(|e| UiFailure::new(UiCode::EffectUncertain, e.to_string()))
}

fn clear_pending(root: &Path) -> Result<(), UiFailure> {
    fs::remove_file(pending_path(root)).map_err(|_| {
        UiFailure::new(
            UiCode::EffectUncertain,
            "Decision marker could not be cleared",
        )
    })?;
    blobs::sync_directory(root).map_err(|e| UiFailure::new(UiCode::EffectUncertain, e.to_string()))
}

fn action(decision: UiDecision) -> Result<(UiGate, Action), UiFailure> {
    Ok(match decision {
        UiDecision::AuthorizeRun {} => (UiGate::Run, Action::AuthorizeRun {}),
        UiDecision::ApproveChange {} => (UiGate::Change, Action::ApproveChange {}),
        UiDecision::Review { decision } => (UiGate::Review, Action::Review { decision }),
        UiDecision::Export { destination } => {
            if destination.len() > 4096
                || !Path::new(&destination).is_absolute()
                || destination.as_bytes().contains(&0)
            {
                return Err(UiFailure::new(
                    UiCode::InvalidRequest,
                    "Export destination must be a bounded absolute path",
                ));
            }
            (UiGate::Export, Action::Export { destination })
        }
        UiDecision::Cancel {} => (UiGate::Cancel, Action::Cancel {}),
        UiDecision::Revoke { grant } => (UiGate::Revoke, Action::Revoke { grant }),
    })
}

pub(crate) fn decide(
    state: &Path,
    run_id: RunId,
    binding: UiBinding,
    decision: UiDecision,
) -> Result<UiData, UiFailure> {
    let root = history::run_root(state, run_id)?;
    blobs::private_directory(&root)
        .map_err(|e| UiFailure::new(UiCode::InvalidEvidence, e.to_string()))?;
    if read_pending(&root)?.is_some() {
        return Err(UiFailure::new(
            UiCode::Pending,
            "A decision is awaiting reconciliation",
        ));
    }
    if binding.run_id != run_id {
        return Err(UiFailure::new(
            UiCode::StaleView,
            "Decision belongs to another run",
        ));
    }
    let (gate, command) = action(decision)?;
    let current = control::client(&root, run_id, None, Action::Show {})
        .map_err(|_| UiFailure::new(UiCode::OwnerUnavailable, "No live owner for this run"))?;
    if !current.accepted || binding != UiBinding::from(&current.view) {
        return Err(UiFailure::new(
            UiCode::StaleView,
            "Refresh the exact current run and evidence",
        ));
    }
    if current.view.stage == Stage::Terminal {
        return Err(UiFailure::new(
            UiCode::Blocked,
            "Terminal run cannot accept a decision",
        ));
    }
    if gate != UiGate::Revoke && !projection::gates(&current.view).contains(&gate) {
        return Err(UiFailure::new(
            UiCode::Blocked,
            "Decision is unavailable at this gate",
        ));
    }
    // The server compares its full current View again. Persist the *exact* request
    // before transport so a lost reply can only be retried with the same identity.
    let operation = OperationId::from_random_bytes(
        journal::random_bytes().map_err(|e| UiFailure::new(UiCode::Blocked, e.to_string()))?,
    );
    let request = control::prepare(&root, run_id, Some(current.view), command, operation)
        .map_err(|e| UiFailure::new(UiCode::OwnerUnavailable, e.to_string()))?;
    save_pending(&root, &request)?;
    finish(state, &root, &request)
}

pub(crate) fn reconcile(state: &Path, run_id: RunId) -> Result<UiData, UiFailure> {
    let root = history::run_root(state, run_id)?;
    blobs::private_directory(&root)
        .map_err(|e| UiFailure::new(UiCode::InvalidEvidence, e.to_string()))?;
    let request = read_pending(&root)?.ok_or_else(|| {
        UiFailure::new(UiCode::InvalidRequest, "No pending decision for this run")
    })?;
    if request.run_id != run_id {
        return Err(UiFailure::new(
            UiCode::InvalidEvidence,
            "Decision marker binds another run",
        ));
    }
    finish(state, &root, &request)
}

fn finish(state: &Path, root: &Path, request: &Request) -> Result<UiData, UiFailure> {
    let response = control::send(root, request).map_err(|_| {
        UiFailure::new(
            UiCode::EffectUncertain,
            "Decision outcome is unconfirmed; reconcile or inspect recovery",
        )
    })?;
    result(state, root, request, response)
}

fn result(
    state: &Path,
    root: &Path,
    request: &Request,
    response: Response,
) -> Result<UiData, UiFailure> {
    let code = response.message.code.as_deref();
    if code == Some("CW_OPERATION_PENDING") {
        return projection::read(state, request.run_id)
            .map(|view| UiData::Decision {
                status: UiDecisionStatus::Pending,
                view,
            })
            .or_else(|_| Err(UiFailure::new(UiCode::Pending, "Decision is still pending")));
    }
    if code == Some("CW_STALE_VIEW") {
        clear_pending(root)?;
        return Err(UiFailure::new(
            UiCode::StaleView,
            "Refresh the exact current run and evidence",
        ));
    }
    if matches!(
        code,
        Some("CW_DESTINATION_INVALID" | "CW_EXPORT_PRECONDITION" | "CW_CONTROL_REJECTED")
    ) {
        // These are completed rejections with no admitted effect. A fresh
        // operation may be prepared after the current view is refreshed.
        clear_pending(root)?;
        return Err(UiFailure::new(UiCode::Blocked, response.message.message));
    }
    if !response.accepted || code == Some("CW_EFFECT_UNCERTAIN") {
        return Err(UiFailure::new(
            UiCode::EffectUncertain,
            "Decision outcome is unconfirmed; inspect evidence before another action",
        ));
    }
    clear_pending(root)?;
    let view = projection::read(state, request.run_id)?;
    Ok(UiData::Decision {
        status: UiDecisionStatus::Committed,
        view,
    })
}
