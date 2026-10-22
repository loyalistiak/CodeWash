//! Conservative local setup projection; profile presence never implies qualification.

use super::protocol::{UiCode, UiFailure, UiReadiness};
use std::path::Path;

pub(crate) fn read(state: &Path) -> Result<UiReadiness, UiFailure> {
    if !state.is_absolute() {
        return Err(UiFailure::new(
            UiCode::InvalidRequest,
            "State path must be absolute",
        ));
    }
    let installed = state.join("installation.json");
    if !installed
        .try_exists()
        .map_err(|_| UiFailure::new(UiCode::InvalidEvidence, "Installation status unavailable"))?
    {
        return Ok(UiReadiness {
            installed_runner_profile: None,
            installed_model_count: 0,
            qualification: "NOT_INSTALLED".into(),
            limitations: vec!["Explicit local setup is required".into()],
        });
    }
    let (runner, models) = crate::bootstrap::ui_readiness(state)
        .map_err(|e| UiFailure::new(UiCode::InvalidEvidence, e.to_string()))?;
    Ok(UiReadiness {
        installed_runner_profile: Some(runner),
        installed_model_count: models,
        qualification: "NOT_MEASURED".into(),
        limitations: vec!["Run doctor and qualification before starting a wash".into()],
    })
}
