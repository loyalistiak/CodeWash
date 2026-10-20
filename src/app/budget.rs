//! Sticky run deadlines, cancellation, and pre-effect change reservations.
//!
//! Validate requested limits against the immutable policy. A stopped budget
//! cannot be revived by a later clock value or a cleared cancellation flag.
//! Model/command accounting belongs to their future dispatch adapters.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "Foreground run wiring is pending.")
)]

use super::authorization::TimeObservation;
use crate::domain::{
    error::BuiltinReason,
    identity::{IdentityError, Timestamp},
    lifecycle::Outcome,
    records::{PolicyPayload, RunPayload, StoredRecord},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetStop {
    Cancelled,
    Exhausted,
    ClockRollback,
}
impl BudgetStop {
    pub fn reason(self) -> BuiltinReason {
        match self {
            Self::Cancelled => BuiltinReason::Cancelled,
            Self::Exhausted => BuiltinReason::BudgetExceeded,
            Self::ClockRollback => BuiltinReason::EvidenceInvalid,
        }
    }
    pub fn outcome(self) -> Outcome {
        match self {
            Self::Cancelled => Outcome::Cancelled,
            Self::Exhausted => Outcome::Blocked,
            Self::ClockRollback => Outcome::Incomplete,
        }
    }
    pub fn error(self) -> IdentityError {
        IdentityError::InvalidDocument(match self {
            Self::Cancelled => "run cancellation requested",
            Self::Exhausted => "run deadline or change budget exhausted",
            Self::ClockRollback => "run clock moved backwards",
        })
    }
}

pub struct RunBudget {
    last_wall: Timestamp,
    last_elapsed: u64,
    deadline: Timestamp,
    duration_ms: u64,
    max_files: u64,
    max_bytes: u64,
    reserved_files: u64,
    reserved_bytes: u64,
    stopped: Option<BudgetStop>,
}
impl RunBudget {
    pub fn new(
        run: &StoredRecord<RunPayload>,
        policy: &StoredRecord<PolicyPayload>,
    ) -> Result<Self, IdentityError> {
        run.verify()?;
        policy.verify_reference(&run.record().payload().policy_ref, run.record().run_id())?;
        let requested = &run.record().payload().limits;
        let caps = &policy.record().payload().configuration().budget_caps;
        let duration =
            requested.deadline_at.unix_millis() - run.record().recorded_at().unix_millis();
        if duration <= 0
            || duration > i128::from(caps.max_run_runtime_ms.get())
            || [
                (requested.max_files, caps.max_files),
                (requested.max_input_bytes, caps.max_input_bytes),
                (requested.max_context_tokens, caps.max_context_tokens),
                (requested.max_model_calls, caps.max_model_calls),
                (requested.max_repair_attempts, caps.max_repair_attempts),
                (requested.max_tool_output_bytes, caps.max_tool_output_bytes),
                (requested.max_tool_runtime_ms, caps.max_tool_runtime_ms),
            ]
            .iter()
            .any(|(request, cap)| request > cap)
        {
            return Err(IdentityError::InvalidDocument(
                "run limits exceed effective policy",
            ));
        }
        Ok(Self {
            last_wall: run.record().recorded_at(),
            last_elapsed: 0,
            deadline: requested.deadline_at,
            duration_ms: u64::try_from(duration).map_err(|_| IdentityError::InvalidUInt)?,
            max_files: caps.max_changed_files.get(),
            max_bytes: caps.max_replacement_bytes.get(),
            reserved_files: 0,
            reserved_bytes: 0,
            stopped: None,
        })
    }
    fn stop<T>(&mut self, reason: BudgetStop) -> Result<T, BudgetStop> {
        self.stopped = Some(reason);
        Err(reason)
    }
    pub fn observe(&mut self, time: TimeObservation, cancelled: bool) -> Result<(), BudgetStop> {
        if let Some(reason) = self.stopped {
            return Err(reason);
        }
        if time.wall < self.last_wall || time.elapsed_ms.get() < self.last_elapsed {
            return self.stop(BudgetStop::ClockRollback);
        }
        self.last_wall = time.wall;
        self.last_elapsed = time.elapsed_ms.get();
        if cancelled {
            return self.stop(BudgetStop::Cancelled);
        }
        if time.wall >= self.deadline || self.last_elapsed >= self.duration_ms {
            return self.stop(BudgetStop::Exhausted);
        }
        Ok(())
    }
    /// Reserve the complete plan before launching staging; failed work is not refunded.
    pub fn reserve_changes(&mut self, files: u64, bytes: u64) -> Result<(), BudgetStop> {
        if let Some(reason) = self.stopped {
            return Err(reason);
        }
        let files = self
            .reserved_files
            .checked_add(files)
            .filter(|n| *n <= self.max_files);
        let bytes = self
            .reserved_bytes
            .checked_add(bytes)
            .filter(|n| *n <= self.max_bytes);
        match (files, bytes) {
            (Some(files), Some(bytes)) => {
                self.reserved_files = files;
                self.reserved_bytes = bytes;
                Ok(())
            }
            _ => self.stop(BudgetStop::Exhausted),
        }
    }
    pub fn at(&self) -> Timestamp {
        self.last_wall
    }
    pub fn stopped(&self) -> Option<BudgetStop> {
        self.stopped
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        domain::identity::UInt,
        wash::plan::tests::{Fixture, now},
    };
    fn time(wall: i64, elapsed: u64) -> TimeObservation {
        TimeObservation {
            wall: now(wall),
            elapsed_ms: UInt::new(elapsed),
        }
    }
    #[test]
    fn either_clock_enforces_the_deadline_without_extending_it() {
        let f = Fixture::new(false);
        for observation in [time(60000, 0), time(0, 60000)] {
            let mut b = RunBudget::new(&f.run, &f.policy).unwrap();
            assert_eq!(b.observe(observation, false), Err(BudgetStop::Exhausted));
            assert_eq!(b.observe(time(0, 0), false), Err(BudgetStop::Exhausted));
        }
    }
    #[test]
    fn cancellation_and_clock_rollback_are_sticky_and_distinct() {
        let f = Fixture::new(false);
        for (observation, cancelled, reason) in [
            (time(2, 2), true, BudgetStop::Cancelled),
            (time(0, 2), false, BudgetStop::ClockRollback),
            (time(2, 0), false, BudgetStop::ClockRollback),
        ] {
            let mut b = RunBudget::new(&f.run, &f.policy).unwrap();
            b.observe(time(1, 1), false).unwrap();
            assert_eq!(b.observe(observation, cancelled), Err(reason));
            assert_eq!(b.observe(time(3, 3), false), Err(reason));
            assert_eq!(b.reserve_changes(0, 0), Err(reason));
        }
    }
    #[test]
    fn reservations_are_cumulative_checked_and_never_partially_charged() {
        let f = Fixture::new(false);
        let mut b = RunBudget::new(&f.run, &f.policy).unwrap();
        b.reserve_changes(1, 4095).unwrap();
        b.reserve_changes(1, 1).unwrap();
        assert_eq!((b.reserved_files, b.reserved_bytes), (2, 4096));
        assert_eq!(b.reserve_changes(u64::MAX, 0), Err(BudgetStop::Exhausted));
        assert_eq!((b.reserved_files, b.reserved_bytes), (2, 4096));
        let mut b = RunBudget::new(&f.run, &f.policy).unwrap();
        assert_eq!(b.reserve_changes(0, 4097), Err(BudgetStop::Exhausted));
        assert_eq!((b.reserved_files, b.reserved_bytes), (0, 0));
    }
    #[test]
    fn run_requests_cannot_raise_capture_or_command_limits_above_policy() {
        use crate::{
            domain::records::RecordEnvelope,
            wash::plan::tests::{id, run_id},
        };
        let f = Fixture::new(false);
        for mode in 0..3 {
            let mut request = f.run.record().payload().clone();
            match mode {
                0 => request.limits.max_files = UInt::new(11),
                1 => request.limits.max_input_bytes = UInt::new(4097),
                _ => request.limits.max_tool_runtime_ms = UInt::new(1),
            }
            let run = StoredRecord::new(
                RecordEnvelope::new(id(1), run_id(), now(0), None, request).unwrap(),
            )
            .unwrap();
            assert!(RunBudget::new(&run, &f.policy).is_err());
        }
    }
}
