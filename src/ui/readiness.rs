//! Conservative local setup projection; profile presence never implies qualification.

use super::protocol::{UiCode, UiFailure, UiModelProfile, UiReadiness};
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
            model_profiles: vec![],
            qualification: "NOT_INSTALLED".into(),
            limitations: vec!["Explicit local setup is required".into()],
        });
    }
    let (runner, models) = crate::bootstrap::ui_readiness(state)
        .map_err(|e| UiFailure::new(UiCode::InvalidEvidence, e.to_string()))?;
    let model_profiles = models
        .into_iter()
        .map(|model| UiModelProfile {
            profile_id: model.profile_id,
            profile_version: model.profile_version,
            profile_digest: model.profile_digest,
            model_name: model.model_name,
            model_digest: model.model_digest,
            tokenizer_digest: model.tokenizer_digest,
        })
        .collect::<Vec<_>>();
    Ok(UiReadiness {
        installed_runner_profile: Some(runner),
        installed_model_count: model_profiles.len(),
        model_profiles,
        qualification: "NOT_MEASURED".into(),
        limitations: vec![
            "Installed model profiles are listed by their pinned identity; installation is not qualification"
                .into(),
            "Run doctor and qualification before starting a wash".into(),
        ],
    })
}
