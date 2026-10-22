//! Independent bounded bundle verification using the existing portable verifier.

use super::protocol::{UiCode, UiFailure, UiVerification};
use std::path::Path;

pub(crate) fn read(path: &str) -> Result<UiVerification, UiFailure> {
    if path.is_empty()
        || path.len() > 4096
        || !Path::new(path).is_absolute()
        || path.as_bytes().contains(&0)
    {
        return Err(UiFailure::new(
            UiCode::InvalidRequest,
            "Bundle path must be a bounded absolute path",
        ));
    }
    let verified = crate::export::verify::inspect(Path::new(path), false)
        .map_err(|e| UiFailure::new(UiCode::InvalidEvidence, e.to_string()))?;
    Ok(UiVerification {
        output_artifact_hash: verified.output_artifact_hash,
        manifest_ref: verified.manifest_ref,
        receipt_ref: verified.receipt_ref,
        checkpoint: verified.checkpoint,
        record_consistency: verified.record_consistency,
        source_verified: verified.source_verified,
        receipt_verified: verified.receipt_verified,
        full_history_replayable: verified.full_history_replayable,
        limitations: verified.limitations,
    })
}
