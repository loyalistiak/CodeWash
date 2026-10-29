//! Run modes, stages, terminal outcomes, and checked state transitions.
//!
//! These are structural contracts, not authority grants. The coordinator must
//! verify the current snapshot, plan, grants, budgets, required checks, review,
//! and publication evidence before recording a transition. Replay additionally
//! requires the event journal's identity, sequence, hash, and checkpoint checks.
//! Neither a deserialized transition nor a successful `apply` proves those facts.

#![expect(
    dead_code,
    reason = "Lifecycle contracts retain constructors and accessors beyond current callers."
)]

use std::{error::Error, fmt, str::FromStr};

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, MapAccess, Visitor},
};

use super::error::{BuiltinReason, ExitStatus, Failure, FailureKind, ReasonCode};

macro_rules! wire_tags {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $wire:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, schemars::JsonSchema)]
        pub enum $name { $(#[schemars(rename=$wire)] $variant),+ }

        impl $name {
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $wire),+ }
            }
        }

        impl FromStr for $name {
            type Err = LifecycleError;

            fn from_str(text: &str) -> Result<Self, Self::Err> {
                match text {
                    $($wire => Ok(Self::$variant)),+,
                    _ => Err(LifecycleError::UnknownTag),
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                String::deserialize(deserializer)?.parse().map_err(de::Error::custom)
            }
        }
    };
}

wire_tags! {
    /// INSPECT cannot enter planning, mutation, review, or export stages.
    RunMode { Inspect => "INSPECT", Wash => "WASH" }
}

wire_tags! {
    /// The ten run stages; approval is a decision, not an additional stage.
    Stage {
        Preparing => "PREPARING",
        Capturing => "CAPTURING",
        Analyzing => "ANALYZING",
        Planning => "PLANNING",
        AwaitingAuthorization => "AWAITING_AUTHORIZATION",
        Transforming => "TRANSFORMING",
        Validating => "VALIDATING",
        AwaitingReview => "AWAITING_REVIEW",
        Exporting => "EXPORTING",
        Terminal => "TERMINAL",
    }
}

wire_tags! {
    /// Exactly one outcome is present at TERMINAL, and none before it.
    Outcome {
        Exported => "EXPORTED",
        Inspected => "INSPECTED",
        Blocked => "BLOCKED",
        Failed => "FAILED",
        Cancelled => "CANCELLED",
        Incomplete => "INCOMPLETE",
    }
}

impl Outcome {
    const fn is_success(self) -> bool {
        matches!(self, Self::Exported | Self::Inspected)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleError {
    UnknownTag,
    InvalidInitialization,
    IllegalTransition,
    OutcomeMismatch,
    ReasonRequired,
    SuccessWithFailureReason,
    StaleStage,
    TerminalImmutable,
    ModeMismatch,
    InvalidFailureCategory,
}

impl fmt::Display for LifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownTag => "unsupported lifecycle tag",
            Self::InvalidInitialization => "the first transition must initialize PREPARING",
            Self::IllegalTransition => "the requested stage transition is not permitted",
            Self::OutcomeMismatch => "the outcome does not match the transition",
            Self::ReasonRequired => "an unsuccessful terminal transition requires a reason",
            Self::SuccessWithFailureReason => "successful completion cannot carry a failure reason",
            Self::StaleStage => "the transition does not match the current stage",
            Self::TerminalImmutable => "a terminal run cannot be changed or reopened",
            Self::ModeMismatch => "the transition is incompatible with the run mode",
            Self::InvalidFailureCategory => "a pre-authorization input error is not a run outcome",
        })
    }
}

impl Error for LifecycleError {}

impl LifecycleError {
    /// Replay errors invalidate evidence; a proposed transition from a stale
    /// view can instead be reported as CW_STALE_VIEW by the interaction layer.
    pub fn into_replay_failure(self) -> Failure {
        Failure::integrity().with_source(self)
    }

    pub const fn reason(self) -> BuiltinReason {
        match self {
            Self::StaleStage => BuiltinReason::StaleView,
            _ => BuiltinReason::EvidenceInvalid,
        }
    }
}

/// Closed transition payload. All four wire fields are required, including nulls.
///
/// Construction validates the graph and outcome shape. Mode and current-state
/// checks belong to `Lifecycle::apply`; authorization and evidence remain the
/// coordinator's responsibility.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct Transition {
    from: Option<Stage>,
    to: Stage,
    outcome: Option<Outcome>,
    reason_code: Option<ReasonCode>,
}

impl Transition {
    pub const fn initial() -> Self {
        Self {
            from: None,
            to: Stage::Preparing,
            outcome: None,
            reason_code: None,
        }
    }

    pub fn new(
        from: Option<Stage>,
        to: Stage,
        outcome: Option<Outcome>,
        reason_code: Option<ReasonCode>,
    ) -> Result<Self, LifecycleError> {
        let transition = Self {
            from,
            to,
            outcome,
            reason_code,
        };
        transition.validate()?;
        Ok(transition)
    }

    fn validate(&self) -> Result<(), LifecycleError> {
        let Some(from) = self.from else {
            return if self == &Self::initial() {
                Ok(())
            } else {
                Err(LifecycleError::InvalidInitialization)
            };
        };
        if from == Stage::Terminal {
            return Err(LifecycleError::TerminalImmutable);
        }
        if self.to == Stage::Terminal {
            let outcome = self.outcome.ok_or(LifecycleError::OutcomeMismatch)?;
            if outcome.is_success() {
                if self.reason_code.is_some() {
                    return Err(LifecycleError::SuccessWithFailureReason);
                }
                if !matches!(
                    (from, outcome),
                    (Stage::Analyzing, Outcome::Inspected) | (Stage::Exporting, Outcome::Exported)
                ) {
                    return Err(LifecycleError::OutcomeMismatch);
                }
            } else if self.reason_code.is_none() {
                return Err(LifecycleError::ReasonRequired);
            }
            return Ok(());
        }
        if self.outcome.is_some() {
            return Err(LifecycleError::OutcomeMismatch);
        }
        if !matches!(
            (from, self.to),
            (Stage::Preparing, Stage::Capturing)
                | (Stage::Capturing, Stage::Analyzing)
                | (Stage::Analyzing, Stage::Planning)
                | (Stage::Planning, Stage::AwaitingAuthorization)
                | (Stage::AwaitingAuthorization, Stage::Planning)
                | (Stage::AwaitingAuthorization, Stage::Transforming)
                | (Stage::Transforming, Stage::Validating)
                | (Stage::Validating, Stage::AwaitingReview)
                | (Stage::AwaitingReview, Stage::Planning)
                | (Stage::AwaitingReview, Stage::Exporting)
        ) {
            return Err(LifecycleError::IllegalTransition);
        }
        Ok(())
    }

    pub const fn from(&self) -> Option<Stage> {
        self.from
    }
    pub const fn to(&self) -> Stage {
        self.to
    }
    pub const fn outcome(&self) -> Option<Outcome> {
        self.outcome
    }
    pub fn reason_code(&self) -> Option<&ReasonCode> {
        self.reason_code.as_ref()
    }
}

impl<'de> Deserialize<'de> for Transition {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TransitionVisitor;

        impl<'de> Visitor<'de> for TransitionVisitor {
            type Value = Transition;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a closed transition object with four required fields")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                // The outer Option tracks presence. The inner Option tracks an
                // explicit null; missing and null must never be conflated.
                let mut from: Option<Option<Stage>> = None;
                let mut to: Option<Stage> = None;
                let mut outcome: Option<Option<Outcome>> = None;
                let mut reason_code: Option<Option<ReasonCode>> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "from" => {
                            if from.is_some() {
                                return Err(de::Error::duplicate_field("from"));
                            }
                            from = Some(map.next_value()?);
                        }
                        "to" => {
                            if to.is_some() {
                                return Err(de::Error::duplicate_field("to"));
                            }
                            to = Some(map.next_value()?);
                        }
                        "outcome" => {
                            if outcome.is_some() {
                                return Err(de::Error::duplicate_field("outcome"));
                            }
                            outcome = Some(map.next_value()?);
                        }
                        "reason_code" => {
                            if reason_code.is_some() {
                                return Err(de::Error::duplicate_field("reason_code"));
                            }
                            reason_code = Some(map.next_value()?);
                        }
                        _ => {
                            return Err(de::Error::unknown_field(
                                &key,
                                &["from", "to", "outcome", "reason_code"],
                            ));
                        }
                    }
                }
                Transition::new(
                    from.ok_or_else(|| de::Error::missing_field("from"))?,
                    to.ok_or_else(|| de::Error::missing_field("to"))?,
                    outcome.ok_or_else(|| de::Error::missing_field("outcome"))?,
                    reason_code.ok_or_else(|| de::Error::missing_field("reason_code"))?,
                )
                .map_err(de::Error::custom)
            }
        }

        // No positional-array representation is permitted.
        deserializer.deserialize_map(TransitionVisitor)
    }
}

/// In-memory lifecycle projection. Private fields prevent arbitrary checkpoint
/// construction; reconstruct it from structurally validated transitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lifecycle {
    mode: RunMode,
    stage: Stage,
    outcome: Option<Outcome>,
}

impl Lifecycle {
    pub const fn start(mode: RunMode) -> Self {
        Self {
            mode,
            stage: Stage::Preparing,
            outcome: None,
        }
    }

    /// Replay stage history, including its initialization transition. This does
    /// not verify the containing event journal or its supporting evidence.
    pub fn replay(mode: RunMode, transitions: &[Transition]) -> Result<Self, LifecycleError> {
        if transitions.first() != Some(&Transition::initial()) {
            return Err(LifecycleError::InvalidInitialization);
        }
        let mut lifecycle = Self::start(mode);
        for transition in &transitions[1..] {
            lifecycle.apply(transition)?;
        }
        Ok(lifecycle)
    }

    /// Apply an already authorized and journaled transition to this projection.
    /// Rejection leaves the projection unchanged. This is not a persistence API.
    pub fn apply(&mut self, transition: &Transition) -> Result<(), LifecycleError> {
        if self.stage == Stage::Terminal {
            return Err(LifecycleError::TerminalImmutable);
        }
        if transition.from != Some(self.stage) {
            return Err(LifecycleError::StaleStage);
        }
        if self.mode == RunMode::Inspect
            && !matches!(
                transition.to,
                Stage::Preparing | Stage::Capturing | Stage::Analyzing | Stage::Terminal
            )
        {
            return Err(LifecycleError::ModeMismatch);
        }
        if matches!(
            (self.mode, transition.outcome),
            (RunMode::Inspect, Some(Outcome::Exported)) | (RunMode::Wash, Some(Outcome::Inspected))
        ) {
            return Err(LifecycleError::ModeMismatch);
        }
        self.stage = transition.to;
        self.outcome = transition.outcome;
        Ok(())
    }

    /// Prepare a terminal transition without mutating the projection. Persist
    /// the corresponding event before applying it. Context-aware failure
    /// constructors keep uncertain effects distinct from confirmed cancellation.
    pub fn failure_transition(&self, failure: &Failure) -> Result<Transition, LifecycleError> {
        let outcome = match failure.kind() {
            FailureKind::InvalidRequest => return Err(LifecycleError::InvalidFailureCategory),
            FailureKind::Blocked => Outcome::Blocked,
            FailureKind::Failed => Outcome::Failed,
            FailureKind::Cancelled => Outcome::Cancelled,
            FailureKind::Incomplete => Outcome::Incomplete,
        };
        Transition::new(
            Some(self.stage),
            Stage::Terminal,
            Some(outcome),
            Some(failure.reason().clone()),
        )
    }

    pub const fn mode(&self) -> RunMode {
        self.mode
    }
    pub const fn stage(&self) -> Stage {
        self.stage
    }
    pub const fn outcome(&self) -> Option<Outcome> {
        self.outcome
    }

    /// For the command executing this run only. An active run has no completion
    /// status. Successful read-only commands use ExitStatus::Success regardless
    /// of the historical outcome they display.
    pub const fn run_command_exit_status(&self) -> Option<ExitStatus> {
        match self.outcome {
            None => None,
            Some(Outcome::Exported | Outcome::Inspected) => Some(ExitStatus::Success),
            Some(Outcome::Blocked) => Some(ExitStatus::Blocked),
            Some(Outcome::Failed) => Some(ExitStatus::Failed),
            Some(Outcome::Cancelled) => Some(ExitStatus::Cancelled),
            Some(Outcome::Incomplete) => Some(ExitStatus::Incomplete),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::error::{EffectState, StopState};

    const STAGES: [Stage; 10] = [
        Stage::Preparing,
        Stage::Capturing,
        Stage::Analyzing,
        Stage::Planning,
        Stage::AwaitingAuthorization,
        Stage::Transforming,
        Stage::Validating,
        Stage::AwaitingReview,
        Stage::Exporting,
        Stage::Terminal,
    ];
    const OUTCOMES: [Outcome; 6] = [
        Outcome::Exported,
        Outcome::Inspected,
        Outcome::Blocked,
        Outcome::Failed,
        Outcome::Cancelled,
        Outcome::Incomplete,
    ];

    fn advance(state: &mut Lifecycle, to: Stage) {
        let transition = Transition::new(Some(state.stage()), to, None, None).unwrap();
        state.apply(&transition).unwrap();
        assert_eq!(state.outcome(), None);
        assert_eq!(state.run_command_exit_status(), None);
    }

    fn at(mode: RunMode, stage: Stage) -> Lifecycle {
        let mut state = Lifecycle::start(mode);
        for next in STAGES.into_iter().skip(1) {
            if state.stage() == stage {
                return state;
            }
            assert_ne!(next, Stage::Terminal);
            advance(&mut state, next);
        }
        panic!("stage not reachable");
    }

    #[test]
    fn tags_have_exact_string_only_wire_forms() {
        let stages = [
            "PREPARING",
            "CAPTURING",
            "ANALYZING",
            "PLANNING",
            "AWAITING_AUTHORIZATION",
            "TRANSFORMING",
            "VALIDATING",
            "AWAITING_REVIEW",
            "EXPORTING",
            "TERMINAL",
        ];
        for (stage, text) in STAGES.into_iter().zip(stages) {
            assert_eq!(stage.to_string(), text);
            assert_eq!(
                serde_json::to_string(&stage).unwrap(),
                format!("\"{text}\"")
            );
            assert_eq!(
                serde_json::from_str::<Stage>(&format!("\"{text}\"")).unwrap(),
                stage
            );
        }
        for (outcome, text) in OUTCOMES.into_iter().zip([
            "EXPORTED",
            "INSPECTED",
            "BLOCKED",
            "FAILED",
            "CANCELLED",
            "INCOMPLETE",
        ]) {
            assert_eq!(outcome.to_string(), text);
            assert_eq!(
                serde_json::to_string(&outcome).unwrap(),
                format!("\"{text}\"")
            );
            assert_eq!(
                serde_json::from_str::<Outcome>(&format!("\"{text}\"")).unwrap(),
                outcome
            );
        }
        for (mode, text) in [(RunMode::Inspect, "INSPECT"), (RunMode::Wash, "WASH")] {
            assert_eq!(serde_json::to_string(&mode).unwrap(), format!("\"{text}\""));
            assert_eq!(
                serde_json::from_str::<RunMode>(&format!("\"{text}\"")).unwrap(),
                mode
            );
        }
        for json in [
            "null",
            "1",
            "true",
            "[]",
            "{}",
            "{\"PREPARING\":null}",
            "\"preparing\"",
            "\"APPROVED\"",
            "\"PAUSED\"",
            "\"SUCCESS\"",
        ] {
            assert!(serde_json::from_str::<Stage>(json).is_err(), "{json}");
        }
        for json in [
            "{\"INSPECTED\":null}",
            "\"ACCEPTED_UNDER_POLICY\"",
            "\"SUCCESS\"",
        ] {
            assert!(serde_json::from_str::<Outcome>(json).is_err(), "{json}");
        }
        assert!(serde_json::from_str::<RunMode>("{\"WASH\":null}").is_err());
    }

    #[test]
    fn transition_wire_requires_explicit_nulls_and_object_shape() {
        let initial = r#"{"from":null,"to":"PREPARING","outcome":null,"reason_code":null}"#;
        assert_eq!(
            serde_json::to_string(&Transition::initial()).unwrap(),
            initial
        );
        assert_eq!(
            serde_json::from_str::<Transition>(initial).unwrap(),
            Transition::initial()
        );
        for key in ["from", "to", "outcome", "reason_code"] {
            let mut value: serde_json::Value = serde_json::from_str(initial).unwrap();
            value.as_object_mut().unwrap().remove(key);
            assert!(
                serde_json::from_value::<Transition>(value).is_err(),
                "{key}"
            );
        }
        for json in [
            "null",
            "[]",
            r#"[null,"PREPARING",null,null]"#,
            r#"{"from":null,"to":"PREPARING","outcome":null,"reason_code":null,"extra":true}"#,
        ] {
            assert!(serde_json::from_str::<Transition>(json).is_err(), "{json}");
        }
    }

    #[test]
    fn duplicate_fields_are_rejected_even_when_null_or_escaped() {
        for duplicate in [
            r#""from":null"#,
            r#""to":"PREPARING""#,
            r#""outcome":null"#,
            r#""reason_code":null"#,
            r#""fr\u006fm":null"#,
        ] {
            let json = format!(
                r#"{{"from":null,"to":"PREPARING","outcome":null,"reason_code":null,{duplicate}}}"#
            );
            assert!(serde_json::from_str::<Transition>(&json).is_err(), "{json}");
        }
    }

    #[test]
    fn initialization_has_only_one_shape() {
        for stage in STAGES {
            assert_eq!(
                Transition::new(None, stage, None, None).is_ok(),
                stage == Stage::Preparing
            );
        }
        assert!(Transition::new(None, Stage::Preparing, Some(Outcome::Blocked), None).is_err());
        assert!(
            Transition::new(
                None,
                Stage::Preparing,
                None,
                Some(BuiltinReason::AuthMissing.into())
            )
            .is_err()
        );
        assert!(Lifecycle::replay(RunMode::Wash, &[]).is_err());
        assert!(
            Lifecycle::replay(
                RunMode::Wash,
                &[Transition::initial(), Transition::initial()]
            )
            .is_err()
        );
    }

    #[test]
    fn exhaustive_active_stage_matrix_rejects_skips_and_reopens() {
        // Independent adjacency table: one row per stage, one bit per destination.
        let edges: [&[usize]; 10] = [
            &[1],
            &[2],
            &[3],
            &[4],
            &[3, 5],
            &[6],
            &[7],
            &[3, 8],
            &[],
            &[],
        ];
        for (row, from) in STAGES.into_iter().enumerate() {
            for (column, to) in STAGES.into_iter().enumerate() {
                let result = Transition::new(Some(from), to, None, None);
                assert_eq!(
                    result.is_ok(),
                    edges[row].contains(&column),
                    "{from} -> {to}"
                );
            }
        }
    }

    #[test]
    fn terminal_outcomes_require_valid_origins_and_failure_reasons() {
        for from in STAGES {
            for outcome in OUTCOMES {
                let reason = if outcome.is_success() {
                    None
                } else {
                    Some(BuiltinReason::OperationFailed.into())
                };
                let result = Transition::new(Some(from), Stage::Terminal, Some(outcome), reason);
                let expected = from != Stage::Terminal
                    && match outcome {
                        Outcome::Exported => from == Stage::Exporting,
                        Outcome::Inspected => from == Stage::Analyzing,
                        _ => true,
                    };
                assert_eq!(result.is_ok(), expected, "{from}: {outcome}");
                if !outcome.is_success() {
                    assert!(
                        Transition::new(Some(from), Stage::Terminal, Some(outcome), None).is_err()
                    );
                }
            }
        }
        for to in STAGES.into_iter().filter(|stage| *stage != Stage::Terminal) {
            for outcome in OUTCOMES {
                assert!(Transition::new(Some(Stage::Preparing), to, Some(outcome), None).is_err());
            }
        }
    }

    #[test]
    fn successful_outcomes_cannot_carry_failure_reasons() {
        for (from, outcome) in [
            (Stage::Analyzing, Outcome::Inspected),
            (Stage::Exporting, Outcome::Exported),
        ] {
            assert_eq!(
                Transition::new(
                    Some(from),
                    Stage::Terminal,
                    Some(outcome),
                    Some(BuiltinReason::CheckFailed.into())
                ),
                Err(LifecycleError::SuccessWithFailureReason)
            );
        }
    }

    #[test]
    fn inspection_stops_after_analysis_and_cannot_plan_or_export() {
        let mut state = at(RunMode::Inspect, Stage::Analyzing);
        let before = state.clone();
        let plan = Transition::new(Some(Stage::Analyzing), Stage::Planning, None, None).unwrap();
        assert_eq!(state.apply(&plan), Err(LifecycleError::ModeMismatch));
        assert_eq!(state, before);
        let done = Transition::new(
            Some(Stage::Analyzing),
            Stage::Terminal,
            Some(Outcome::Inspected),
            None,
        )
        .unwrap();
        state.apply(&done).unwrap();
        assert_eq!(state.outcome(), Some(Outcome::Inspected));
        assert_eq!(state.run_command_exit_status(), Some(ExitStatus::Success));
        let mut wash = at(RunMode::Wash, Stage::Analyzing);
        assert_eq!(wash.apply(&done), Err(LifecycleError::ModeMismatch));
        assert_eq!(wash.stage(), Stage::Analyzing);
    }

    #[test]
    fn wash_success_requires_exporting_stage() {
        let mut state = at(RunMode::Wash, Stage::Exporting);
        let done = Transition::new(
            Some(Stage::Exporting),
            Stage::Terminal,
            Some(Outcome::Exported),
            None,
        )
        .unwrap();
        state.apply(&done).unwrap();
        assert_eq!(state.outcome(), Some(Outcome::Exported));
        assert_eq!(state.run_command_exit_status(), Some(ExitStatus::Success));
    }

    #[test]
    fn clarification_and_review_rework_return_to_planning() {
        for stage in [Stage::AwaitingAuthorization, Stage::AwaitingReview] {
            let mut state = at(RunMode::Wash, stage);
            advance(&mut state, Stage::Planning);
            advance(&mut state, Stage::AwaitingAuthorization);
            advance(&mut state, Stage::Transforming);
            advance(&mut state, Stage::Validating);
            advance(&mut state, Stage::AwaitingReview);
        }
        // Required-check failure cannot bypass review by looping into planning.
        assert!(Transition::new(Some(Stage::Validating), Stage::Planning, None, None).is_err());
    }

    #[test]
    fn failed_required_validation_terminates_without_same_run_repair() {
        for stage in [Stage::Analyzing, Stage::Validating] {
            for reason in [BuiltinReason::CheckFailed, BuiltinReason::CheckIncomplete] {
                let mut state = at(RunMode::Wash, stage);
                let failure = Failure::blocked(reason, EffectState::Known);
                let end = state.failure_transition(&failure).unwrap();
                assert_eq!(state.stage(), stage); // Preparing the event is not applying it.
                state.apply(&end).unwrap();
                assert_eq!(state.outcome(), Some(Outcome::Blocked));
                assert_eq!(state.run_command_exit_status(), Some(ExitStatus::Blocked));
                let old = state.clone();
                assert_eq!(
                    state.apply(&Transition::initial()),
                    Err(LifecycleError::TerminalImmutable)
                );
                assert_eq!(state, old);
            }
        }
    }

    #[test]
    fn cancellation_and_uncertain_publication_have_distinct_outcomes() {
        for (failure, outcome, code) in [
            (
                Failure::cancellation(StopState::Confirmed),
                Outcome::Cancelled,
                130,
            ),
            (
                Failure::cancellation(StopState::Unconfirmed),
                Outcome::Incomplete,
                5,
            ),
            (
                Failure::operational(BuiltinReason::OperationFailed, EffectState::Known),
                Outcome::Failed,
                4,
            ),
            (
                Failure::operational(BuiltinReason::OperationFailed, EffectState::Uncertain),
                Outcome::Incomplete,
                5,
            ),
            (Failure::integrity(), Outcome::Incomplete, 5),
        ] {
            let mut state = at(RunMode::Wash, Stage::Exporting);
            state
                .apply(&state.failure_transition(&failure).unwrap())
                .unwrap();
            assert_eq!(state.outcome(), Some(outcome));
            assert_eq!(state.run_command_exit_status().unwrap().code(), code);
            let confirmed_export = Transition::new(
                Some(Stage::Exporting),
                Stage::Terminal,
                Some(Outcome::Exported),
                None,
            )
            .unwrap();
            assert_eq!(
                state.apply(&confirmed_export),
                Err(LifecycleError::TerminalImmutable)
            );
            assert_eq!(state.outcome(), Some(outcome));
        }
    }

    #[test]
    fn all_active_stages_can_terminate_for_contextual_failures() {
        for mode in [RunMode::Inspect, RunMode::Wash] {
            let stages = if mode == RunMode::Inspect {
                &STAGES[..3]
            } else {
                &STAGES[..9]
            };
            for stage in stages {
                for failure in [
                    Failure::blocked(BuiltinReason::ScopeDenied, EffectState::Known),
                    Failure::operational(BuiltinReason::OperationFailed, EffectState::Known),
                    Failure::cancellation(StopState::Confirmed),
                    Failure::integrity(),
                ] {
                    let mut state = at(mode, *stage);
                    let end = state.failure_transition(&failure).unwrap();
                    assert_eq!(end.reason_code(), Some(failure.reason()));
                    state.apply(&end).unwrap();
                    assert_eq!(state.stage(), Stage::Terminal);
                    assert_eq!(state.run_command_exit_status(), Some(failure.exit_status()));
                }
            }
        }
    }

    #[test]
    fn stale_transitions_do_not_mutate_the_projection() {
        let mut state = at(RunMode::Wash, Stage::Planning);
        let before = state.clone();
        let stale = Transition::new(Some(Stage::Capturing), Stage::Analyzing, None, None).unwrap();
        assert_eq!(state.apply(&stale), Err(LifecycleError::StaleStage));
        assert_eq!(state, before);
        assert_eq!(
            LifecycleError::StaleStage.reason(),
            BuiltinReason::StaleView
        );
        assert_eq!(
            LifecycleError::StaleStage
                .into_replay_failure()
                .exit_status(),
            ExitStatus::Incomplete
        );
    }

    #[test]
    fn replay_requires_contiguous_history_and_preserves_terminal_state() {
        let mut history = vec![Transition::initial()];
        for pair in STAGES[..9].windows(2) {
            history.push(Transition::new(Some(pair[0]), pair[1], None, None).unwrap());
        }
        history.push(
            Transition::new(
                Some(Stage::Exporting),
                Stage::Terminal,
                Some(Outcome::Exported),
                None,
            )
            .unwrap(),
        );
        let replayed = Lifecycle::replay(RunMode::Wash, &history).unwrap();
        assert_eq!(replayed.outcome(), Some(Outcome::Exported));
        assert!(Lifecycle::replay(RunMode::Inspect, &history).is_err());
        let mut missing = history.clone();
        missing.remove(2);
        assert!(Lifecycle::replay(RunMode::Wash, &missing).is_err());
        history.push(Transition::initial());
        assert_eq!(
            Lifecycle::replay(RunMode::Wash, &history),
            Err(LifecycleError::TerminalImmutable)
        );
    }

    #[test]
    fn invalid_input_is_not_a_historical_run_outcome() {
        let state = Lifecycle::start(RunMode::Inspect);
        assert_eq!(
            state.failure_transition(&Failure::invalid_request(BuiltinReason::SelectorInvalid)),
            Err(LifecycleError::InvalidFailureCategory)
        );
        assert_eq!(state.stage(), Stage::Preparing);
    }

    #[test]
    fn failure_transition_round_trip_preserves_code_and_outcome() {
        let state = at(RunMode::Wash, Stage::Validating);
        let reason: ReasonCode = "PROFILE_REQUIRED_TEST".parse().unwrap();
        let transition = state
            .failure_transition(&Failure::blocked(reason.clone(), EffectState::Known))
            .unwrap();
        let wire = serde_json::to_vec(&transition).unwrap();
        let decoded: Transition = crate::domain::identity::decode_json(&wire).unwrap();
        assert_eq!(decoded, transition);
        assert_eq!(decoded.from(), Some(Stage::Validating));
        assert_eq!(decoded.to(), Stage::Terminal);
        assert_eq!(decoded.outcome(), Some(Outcome::Blocked));
        assert_eq!(decoded.reason_code(), Some(&reason));
    }

    #[test]
    fn invalid_transition_json_cannot_bypass_constructor_checks() {
        for json in [
            r#"{"from":"PREPARING","to":"EXPORTING","outcome":null,"reason_code":null}"#,
            r#"{"from":"PREPARING","to":"CAPTURING","outcome":"EXPORTED","reason_code":null}"#,
            r#"{"from":"VALIDATING","to":"TERMINAL","outcome":"BLOCKED","reason_code":null}"#,
            r#"{"from":"TERMINAL","to":"PREPARING","outcome":null,"reason_code":null}"#,
            r#"{"from":"VALIDATING","to":"PLANNING","outcome":null,"reason_code":null}"#,
        ] {
            assert!(serde_json::from_str::<Transition>(json).is_err(), "{json}");
        }
    }
}
