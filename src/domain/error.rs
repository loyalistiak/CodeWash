//! Stable public reasons, context-aware failures, and command exit statuses.
//!
//! A reason describes a condition, not its consequence. Callers must distinguish
//! invalid input, a known failed operation, and uncertain effects. Public error
//! formatting never includes the underlying diagnostic, which may contain code
//! or secrets; access to `Error::source` is an explicit diagnostic decision.

#![expect(
    dead_code,
    reason = "Failure contracts are not yet consumed by application modules."
)]

use std::{error::Error, fmt, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use super::identity::IdentityError;

macro_rules! builtin_reasons {
    ($($variant:ident => $wire:literal),+ $(,)?) => {
        /// Built-in machine-readable conditions. Profile rules have a separate namespace.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum BuiltinReason { $($variant),+ }

        impl BuiltinReason {
            pub const ALL:&'static[Self]=&[$(Self::$variant),+];
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $wire),+ }
            }

            fn parse(text: &str) -> Option<Self> {
                match text { $($wire => Some(Self::$variant)),+, _ => None }
            }
        }
    };
}

builtin_reasons! {
    PolicyInvalid => "CW_POLICY_INVALID",
    OperationUnsupported => "CW_OPERATION_UNSUPPORTED",
    ScopeDenied => "CW_SCOPE_DENIED",
    ProtectedContent => "CW_PROTECTED_CONTENT",
    ReviewRequired => "CW_REVIEW_REQUIRED",
    AuthMissing => "CW_AUTH_MISSING",
    AuthExpired => "CW_AUTH_EXPIRED",
    AuthRevoked => "CW_AUTH_REVOKED",
    HashMismatch => "CW_HASH_MISMATCH",
    CapabilityUnavailable => "CW_CAPABILITY_UNAVAILABLE",
    PrivacyUnverified => "CW_PRIVACY_UNVERIFIED",
    SecretUnresolved => "CW_SECRET_UNRESOLVED",
    BudgetExceeded => "CW_BUDGET_EXCEEDED",
    CheckIncomplete => "CW_CHECK_INCOMPLETE",
    CheckFailed => "CW_CHECK_FAILED",
    EvidenceInvalid => "CW_EVIDENCE_INVALID",
    EffectUncertain => "CW_EFFECT_UNCERTAIN",
    ExportCollision => "CW_EXPORT_COLLISION",
    StaleView => "CW_STALE_VIEW",
    InteractionRequired => "CW_INTERACTION_REQUIRED",
    EmptyScope => "CW_EMPTY_SCOPE",
    SelectorInvalid => "CW_SELECTOR_INVALID",
    ProfileUnqualified => "CW_PROFILE_UNQUALIFIED",
    // General failures need their own reasons instead of borrowing policy codes.
    InputInvalid => "CW_INPUT_INVALID",
    OperationFailed => "CW_OPERATION_FAILED",
    Cancelled => "CW_CANCELLED",
}

/// An exact built-in code or a `PROFILE_` code with a nonempty `[A-Z0-9_]+` suffix.
///
/// Codes are identifiers, not explanations. No trimming or case conversion is
/// performed. Accepting a profile code does not establish that its rule exists.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ReasonCode(String);

impl ReasonCode {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn builtin(&self) -> Option<BuiltinReason> {
        BuiltinReason::parse(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidReasonCode;

impl fmt::Display for InvalidReasonCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("expected a supported CW_ code or a nonempty PROFILE_ identifier")
    }
}

impl Error for InvalidReasonCode {}

impl From<BuiltinReason> for ReasonCode {
    fn from(reason: BuiltinReason) -> Self {
        Self(reason.as_str().to_owned())
    }
}

impl FromStr for ReasonCode {
    type Err = InvalidReasonCode;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let profile = text.strip_prefix("PROFILE_").is_some_and(|suffix| {
            !suffix.is_empty()
                && suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
        });
        if BuiltinReason::parse(text).is_some() || profile {
            Ok(Self(text.to_owned()))
        } else {
            Err(InvalidReasonCode)
        }
    }
}

impl fmt::Display for ReasonCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for ReasonCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ReasonCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(de::Error::custom)
    }
}

/// Exit status of the requested command, not necessarily a historical run.
///
/// A successful read-only command uses `Success` even if the viewed run failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ExitStatus {
    Success = 0,
    InvalidRequest = 2,
    Blocked = 3,
    Failed = 4,
    Incomplete = 5,
    Cancelled = 130,
}

impl ExitStatus {
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// Consequence of a failure in its calling context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureKind {
    InvalidRequest,
    Blocked,
    Failed,
    Cancelled,
    Incomplete,
}

impl FailureKind {
    pub const fn exit_status(self) -> ExitStatus {
        match self {
            Self::InvalidRequest => ExitStatus::InvalidRequest,
            Self::Blocked => ExitStatus::Blocked,
            Self::Failed => ExitStatus::Failed,
            Self::Cancelled => ExitStatus::Cancelled,
            Self::Incomplete => ExitStatus::Incomplete,
        }
    }

    const fn summary(self) -> &'static str {
        match self {
            Self::InvalidRequest => "the request is invalid; no requested effect was authorized",
            Self::Blocked => "a required condition was not satisfied",
            Self::Failed => "the operation failed with no unresolved effect",
            Self::Cancelled => "cancellation and controlled termination were confirmed",
            Self::Incomplete => "completion or evidence integrity could not be established",
        }
    }
}

/// Observation supplied by the executor; this type does not perform verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectState {
    /// Effects are accounted for and no owned process has an unknown status.
    Known,
    /// Mutation, publication, or owned process termination remains uncertain.
    Uncertain,
}

/// A cancellation request alone is not confirmation that work has stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopState {
    /// All owned descendants stopped and effects are accounted for.
    Confirmed,
    Unconfirmed,
}

/// The same identity failure has different consequences at different boundaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityContext {
    /// Input rejected before the requested effect was authorized.
    Request,
    /// A prerequisite was rejected before its dependent effect began.
    Prerequisite,
    /// Persisted evidence cannot be trusted for replay or acceptance.
    Evidence,
}

/// Typed failure with safe default formatting and an optional private diagnostic.
pub struct Failure {
    kind: FailureKind,
    reason: ReasonCode,
    source: Option<Box<dyn Error + Send + Sync>>,
}

impl Failure {
    fn new(kind: FailureKind, reason: impl Into<ReasonCode>) -> Self {
        Self {
            kind,
            reason: reason.into(),
            source: None,
        }
    }

    pub fn invalid_request(reason: impl Into<ReasonCode>) -> Self {
        Self::new(FailureKind::InvalidRequest, reason)
    }

    /// A failed prerequisite or required check blocks the run, unless effects
    /// are uncertain. UNAVAILABLE, TIMEOUT, and SKIPPED are not successful checks.
    pub fn blocked(reason: impl Into<ReasonCode>, effects: EffectState) -> Self {
        Self::with_effects(FailureKind::Blocked, reason, effects)
    }

    pub fn operational(reason: impl Into<ReasonCode>, effects: EffectState) -> Self {
        Self::with_effects(FailureKind::Failed, reason, effects)
    }

    fn with_effects(
        known_kind: FailureKind,
        reason: impl Into<ReasonCode>,
        effects: EffectState,
    ) -> Self {
        let kind = match effects {
            EffectState::Known => known_kind,
            EffectState::Uncertain => FailureKind::Incomplete,
        };
        Self::new(kind, reason)
    }

    pub fn cancellation(stop: StopState) -> Self {
        match stop {
            StopState::Confirmed => Self::new(FailureKind::Cancelled, BuiltinReason::Cancelled),
            StopState::Unconfirmed => {
                Self::new(FailureKind::Incomplete, BuiltinReason::EffectUncertain)
            }
        }
    }

    pub fn integrity() -> Self {
        Self::new(FailureKind::Incomplete, BuiltinReason::EvidenceInvalid)
    }

    /// The context must be selected by the caller; a digest mismatch alone does
    /// not tell us whether input was rejected or committed evidence is corrupt.
    pub fn from_identity(error: IdentityError, context: IdentityContext) -> Self {
        let failure = match context {
            IdentityContext::Request => Self::invalid_request(BuiltinReason::InputInvalid),
            IdentityContext::Prerequisite => {
                let reason = match &error {
                    IdentityError::DigestMismatch
                    | IdentityError::BlobSizeMismatch
                    | IdentityError::RecordBindingMismatch => BuiltinReason::HashMismatch,
                    IdentityError::MissingBlob => BuiltinReason::CheckIncomplete,
                    _ => BuiltinReason::EvidenceInvalid,
                };
                Self::blocked(reason, EffectState::Known)
            }
            IdentityContext::Evidence => Self::integrity(),
        };
        failure.with_source(error)
    }

    /// Attach diagnostics without exposing them through Display or Debug.
    /// Callers rendering the source chain must apply their privacy policy.
    pub fn with_source(mut self, source: impl Error + Send + Sync + 'static) -> Self {
        self.source = Some(Box::new(source));
        self
    }

    pub const fn kind(&self) -> FailureKind {
        self.kind
    }

    pub fn reason(&self) -> &ReasonCode {
        &self.reason
    }

    pub const fn exit_status(&self) -> ExitStatus {
        self.kind.exit_status()
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.reason, self.kind.summary())
    }
}

impl fmt::Debug for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Failure")
            .field("kind", &self.kind)
            .field("reason", &self.reason)
            .field("has_private_diagnostic", &self.source.is_some())
            .finish()
    }
}

impl Error for Failure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.source.as_ref().map(|source| source.as_ref() as _)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_codes_round_trip_as_exact_strings() {
        let codes = [
            "CW_POLICY_INVALID",
            "CW_OPERATION_UNSUPPORTED",
            "CW_SCOPE_DENIED",
            "CW_PROTECTED_CONTENT",
            "CW_REVIEW_REQUIRED",
            "CW_AUTH_MISSING",
            "CW_AUTH_EXPIRED",
            "CW_AUTH_REVOKED",
            "CW_HASH_MISMATCH",
            "CW_CAPABILITY_UNAVAILABLE",
            "CW_PRIVACY_UNVERIFIED",
            "CW_SECRET_UNRESOLVED",
            "CW_BUDGET_EXCEEDED",
            "CW_CHECK_INCOMPLETE",
            "CW_CHECK_FAILED",
            "CW_EVIDENCE_INVALID",
            "CW_EFFECT_UNCERTAIN",
            "CW_EXPORT_COLLISION",
            "CW_STALE_VIEW",
            "CW_INTERACTION_REQUIRED",
            "CW_EMPTY_SCOPE",
            "CW_SELECTOR_INVALID",
            "CW_PROFILE_UNQUALIFIED",
            "CW_INPUT_INVALID",
            "CW_OPERATION_FAILED",
            "CW_CANCELLED",
        ];
        for text in codes {
            let code: ReasonCode = text.parse().unwrap();
            assert_eq!(code.as_str(), text);
            assert_eq!(code.builtin().unwrap().as_str(), text);
            let json = format!("\"{text}\"");
            assert_eq!(serde_json::to_string(&code).unwrap(), json);
            assert_eq!(serde_json::from_str::<ReasonCode>(&json).unwrap(), code);
        }
    }

    #[test]
    fn profile_codes_are_distinct_identifiers() {
        for text in ["PROFILE_RUST_01", "PROFILE_1", "PROFILE_A_B"] {
            let code: ReasonCode = text.parse().unwrap();
            assert_eq!(code.as_str(), text);
            assert_eq!(code.builtin(), None);
            assert_eq!(
                serde_json::from_str::<ReasonCode>(&format!("\"{text}\"")).unwrap(),
                code
            );
        }
        for text in [
            "",
            "PROFILE_",
            "profile_RULE",
            "PROFILE_rule",
            "PROFILE_A-B",
            "PROFILE_A B",
            "PROFILE_A\n",
            "PROFILE_é",
            " CW_CHECK_FAILED",
            "CW_CHECK_FAILED ",
            "CW_check_failed",
            "CW_UNKNOWN",
        ] {
            assert!(text.parse::<ReasonCode>().is_err(), "{text:?}");
        }
    }

    #[test]
    fn codes_reject_non_string_wire_values() {
        for json in [
            "null",
            "0",
            "true",
            "[]",
            "{}",
            "{\"CW_CHECK_FAILED\":null}",
        ] {
            assert!(serde_json::from_str::<ReasonCode>(json).is_err(), "{json}");
        }
    }

    #[test]
    fn requested_command_statuses_have_stable_exit_codes() {
        for (status, code) in [
            (ExitStatus::Success, 0),
            (ExitStatus::InvalidRequest, 2),
            (ExitStatus::Blocked, 3),
            (ExitStatus::Failed, 4),
            (ExitStatus::Incomplete, 5),
            (ExitStatus::Cancelled, 130),
        ] {
            assert_eq!(status.code(), code);
        }
        for (kind, code) in [
            (FailureKind::InvalidRequest, 2),
            (FailureKind::Blocked, 3),
            (FailureKind::Failed, 4),
            (FailureKind::Incomplete, 5),
            (FailureKind::Cancelled, 130),
        ] {
            assert_eq!(kind.exit_status().code(), code);
        }
    }

    #[test]
    fn failed_or_incomplete_required_checks_block() {
        for reason in [
            BuiltinReason::CheckFailed,
            BuiltinReason::CheckIncomplete,
            BuiltinReason::AuthExpired,
            BuiltinReason::AuthRevoked,
            BuiltinReason::BudgetExceeded,
        ] {
            let failure = Failure::blocked(reason, EffectState::Known);
            assert_eq!(failure.kind(), FailureKind::Blocked);
            assert_eq!(failure.reason().builtin(), Some(reason));
            assert_eq!(failure.exit_status().code(), 3);
        }
    }

    #[test]
    fn uncertainty_takes_precedence_over_a_known_failure_category() {
        for failure in [
            Failure::blocked(BuiltinReason::CheckIncomplete, EffectState::Uncertain),
            Failure::operational(BuiltinReason::OperationFailed, EffectState::Uncertain),
        ] {
            assert_eq!(failure.kind(), FailureKind::Incomplete);
            assert_eq!(failure.exit_status().code(), 5);
        }
        assert_eq!(
            Failure::operational(BuiltinReason::OperationFailed, EffectState::Known).kind(),
            FailureKind::Failed
        );
    }

    #[test]
    fn only_confirmed_stop_is_cancelled() {
        let confirmed = Failure::cancellation(StopState::Confirmed);
        assert_eq!(confirmed.kind(), FailureKind::Cancelled);
        assert_eq!(confirmed.exit_status().code(), 130);
        let unknown = Failure::cancellation(StopState::Unconfirmed);
        assert_eq!(unknown.kind(), FailureKind::Incomplete);
        assert_eq!(
            unknown.reason().builtin(),
            Some(BuiltinReason::EffectUncertain)
        );
        assert_eq!(unknown.exit_status().code(), 5);
    }

    #[test]
    fn identity_failures_are_classified_by_context() {
        for (context, kind, reason) in [
            (
                IdentityContext::Request,
                FailureKind::InvalidRequest,
                BuiltinReason::InputInvalid,
            ),
            (
                IdentityContext::Prerequisite,
                FailureKind::Blocked,
                BuiltinReason::HashMismatch,
            ),
            (
                IdentityContext::Evidence,
                FailureKind::Incomplete,
                BuiltinReason::EvidenceInvalid,
            ),
        ] {
            let failure = Failure::from_identity(IdentityError::DigestMismatch, context);
            assert_eq!(failure.kind(), kind);
            assert_eq!(failure.reason().builtin(), Some(reason));
            assert!(
                failure
                    .source()
                    .unwrap()
                    .downcast_ref::<IdentityError>()
                    .is_some()
            );
        }
        let missing =
            Failure::from_identity(IdentityError::MissingBlob, IdentityContext::Prerequisite);
        assert_eq!(
            missing.reason().builtin(),
            Some(BuiltinReason::CheckIncomplete)
        );
        assert_eq!(missing.kind(), FailureKind::Blocked);
    }

    #[test]
    fn default_formatting_does_not_disclose_private_diagnostics() {
        let failure = Failure::operational(BuiltinReason::OperationFailed, EffectState::Known)
            .with_source(std::io::Error::other("PRIVATE_TOKEN=injected-secret"));
        for rendered in [
            failure.to_string(),
            format!("{failure:?}"),
            format!("{failure:#?}"),
        ] {
            assert!(rendered.contains("CW_OPERATION_FAILED"));
            assert!(!rendered.contains("PRIVATE_TOKEN"));
            assert!(!rendered.contains("injected-secret"));
        }
        assert_eq!(
            failure.source().unwrap().to_string(),
            "PRIVATE_TOKEN=injected-secret"
        );
        let failure = Failure::from_identity(
            IdentityError::InvalidDocument("PRIVATE_SOURCE_TEXT"),
            IdentityContext::Evidence,
        );
        assert!(!failure.to_string().contains("PRIVATE_SOURCE_TEXT"));
        assert!(!format!("{failure:?}").contains("PRIVATE_SOURCE_TEXT"));
    }

    #[test]
    fn a_profile_reason_does_not_choose_its_own_consequence() {
        let code: ReasonCode = "PROFILE_REQUIRED_CHECK".parse().unwrap();
        assert_eq!(
            Failure::blocked(code.clone(), EffectState::Known).kind(),
            FailureKind::Blocked
        );
        assert_eq!(
            Failure::blocked(code, EffectState::Uncertain).kind(),
            FailureKind::Incomplete
        );
    }
}
