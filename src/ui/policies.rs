//! Policy Studio projections and controlled immutable derivation.

use super::protocol::{UiCleanupAction, UiCode, UiFailure, UiModelProfile, UiPolicy, UiPolicyRule};
use crate::{
    bootstrap::{self, UiModelProfileData},
    domain::{
        identity::{Digest, IdentityError, canonical_json},
        policy::{Action, PolicyConfiguration},
    },
};
use std::path::Path;

fn failure(error: IdentityError) -> UiFailure {
    UiFailure::new(UiCode::InvalidEvidence, error.to_string())
}

fn model(value: UiModelProfileData) -> UiModelProfile {
    UiModelProfile {
        profile_id: value.profile_id,
        profile_version: value.profile_version,
        profile_digest: value.profile_digest,
        model_name: value.model_name,
        model_digest: value.model_digest,
        tokenizer_digest: value.tokenizer_digest,
    }
}

fn wire(value: &impl serde::Serialize) -> Result<String, UiFailure> {
    let value = serde_json::to_value(value)
        .map_err(|_| UiFailure::new(UiCode::InvalidEvidence, "Policy projection unavailable"))?;
    value.as_str().map(str::to_owned).ok_or_else(|| {
        UiFailure::new(
            UiCode::InvalidEvidence,
            "Policy projection has an invalid enum",
        )
    })
}

fn summary(config: PolicyConfiguration, models: &[UiModelProfile]) -> Result<UiPolicy, UiFailure> {
    let serialized = serde_json::to_vec(&config)
        .map_err(|e| UiFailure::new(UiCode::InvalidEvidence, e.to_string()))?;
    let bytes = canonical_json(&serialized).map_err(failure)?;
    let model_profile_id = config
        .model
        .profile
        .as_ref()
        .map(|pin| pin.profile_id.clone());
    let model_name = model_profile_id.as_ref().and_then(|id| {
        models
            .iter()
            .find(|profile| &profile.profile_id == id)
            .map(|profile| profile.model_name.clone())
    });
    let rules = config
        .rules
        .iter()
        .map(|rule| {
            Ok(UiPolicyRule {
                rule_id: rule.rule_id.clone(),
                category: wire(&rule.matcher.category)?,
                action: wire(&rule.action)?,
                reason_code: wire(&rule.reason_code)?,
            })
        })
        .collect::<Result<Vec<_>, UiFailure>>()?;
    let protected_paths = config
        .protected_paths
        .iter()
        .map(|path| {
            serde_json::to_value(path)
                .ok()
                .and_then(|value| value.as_str().map(str::to_owned))
                .ok_or_else(|| {
                    UiFailure::new(
                        UiCode::InvalidEvidence,
                        "Policy path projection unavailable",
                    )
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(UiPolicy {
        policy_id: config.profile_id,
        configuration_digest: Digest::of_bytes(&bytes),
        model_profile_id,
        model_name,
        automation_mode: wire(&config.automation.mode)?,
        rules,
        protected_paths,
        max_model_calls: config.budget_caps.max_model_calls.get().to_string(),
        max_context_tokens: config.budget_caps.max_context_tokens.get().to_string(),
        max_changed_files: config.budget_caps.max_changed_files.get().to_string(),
    })
}

pub(crate) fn read(root: &Path) -> Result<Vec<UiPolicy>, UiFailure> {
    if !root.is_absolute() {
        return Err(UiFailure::new(
            UiCode::InvalidRequest,
            "State path must be absolute",
        ));
    }
    let (configs, model_profiles) = bootstrap::ui_policy_configs(root).map_err(failure)?;
    let models = model_profiles.into_iter().map(model).collect::<Vec<_>>();
    configs
        .into_iter()
        .map(|config| summary(config, &models))
        .collect()
}

pub(crate) fn create(
    root: &Path,
    from: &str,
    name: &str,
    model_profile: Option<&str>,
    marker_action: UiCleanupAction,
    metadata_action: UiCleanupAction,
) -> Result<Vec<UiPolicy>, UiFailure> {
    if !root.is_absolute() {
        return Err(UiFailure::new(
            UiCode::InvalidRequest,
            "State path must be absolute",
        ));
    }
    bootstrap::ui_create_policy(
        root,
        from,
        name,
        model_profile,
        action(marker_action),
        action(metadata_action),
    )
    .map_err(|error| UiFailure::new(UiCode::InvalidRequest, error.to_string()))?;
    read(root)
}

fn action(action: UiCleanupAction) -> Action {
    match action {
        UiCleanupAction::Preserve => Action::Preserve,
        UiCleanupAction::Remove => Action::Remove,
        UiCleanupAction::Block => Action::Block,
        UiCleanupAction::HumanReview => Action::HumanReview,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::policy::ProfilePin;

    #[test]
    fn policy_projection_retains_config_hash_and_bound_model_identity() {
        let bytes = serde_json::to_vec(&crate::domain::policy::tests::fixture()).unwrap();
        let mut config = PolicyConfiguration::from_json(&bytes).unwrap();
        config.model.profile = Some(ProfilePin {
            profile_id: "local-model".into(),
            profile_version: "1.0.0".into(),
            digest: Digest::of_bytes(b"profile"),
        });
        let profile = UiModelProfile {
            profile_id: "local-model".into(),
            profile_version: "1.0.0".into(),
            profile_digest: Digest::of_bytes(b"profile"),
            model_name: "qwen-coder:1.5b".into(),
            model_digest: Digest::of_bytes(b"model"),
            tokenizer_digest: Digest::of_bytes(b"tokenizer"),
        };

        let view = summary(config, &[profile]).unwrap();
        assert_eq!(view.policy_id, "local-policy");
        assert_eq!(view.model_profile_id.as_deref(), Some("local-model"));
        assert_eq!(view.model_name.as_deref(), Some("qwen-coder:1.5b"));
        assert!(view.configuration_digest.to_string().starts_with("sha256:"));
        assert_eq!(view.rules[0].action, "REMOVE");
    }
}
