//! Fixed isolated execution requests and bounded observations.
//!
//! A runner owns only its job. A successful launcher exit is not evidence that
//! project checks passed or that all descendants stopped.
#![expect(
    dead_code,
    reason = "Runner contracts retain observations beyond current callers."
)]
use crate::domain::{
    artifact::ArtifactManifest,
    identity::{Digest, OperationId},
    policy::ExecutionLimits,
    profiles::ProfileDocument,
    validation::EnvironmentIdentity,
};
use std::{path::Path, time::Duration};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Program {
    Cargo,
    CargoDeny,
    Probe,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invocation {
    pub program: Program,
    pub args: Vec<String>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunStatus {
    Completed,
    Unavailable,
    Error,
    Timeout,
    OutputLimit,
    Cancelled,
    Uncertain,
}
pub struct RunnerRequest<'a> {
    pub operation_id: OperationId,
    pub source: &'a Path,
    pub artifact: &'a ArtifactManifest,
    pub profile: &'a ProfileDocument,
    pub profile_digest: Digest,
    pub check_profile: &'a crate::domain::policy::ProfilePin,
    pub invocation: Invocation,
    pub limits: ExecutionLimits,
    pub timeout: Duration,
    pub output_limit: usize,
}
#[derive(Clone, Debug)]
pub struct RunnerObservation {
    pub status: RunStatus,
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub duration_ms: u64,
    pub whole_job_stopped: bool,
    pub environment: EnvironmentIdentity,
    pub qualification: Option<Vec<u8>>,
}
pub trait RunnerPort {
    fn execute(
        &mut self,
        request: RunnerRequest<'_>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> RunnerObservation;
}
