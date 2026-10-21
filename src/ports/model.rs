//! Inference identity, exact token counting and whole-session termination ports.
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "Managed inference adapter is pending qualification."
    )
)]
use crate::domain::{
    identity::{Digest, IdentityError},
    profiles::ModelDefinition,
};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelIdentity {
    pub model: Digest,
    pub template: Digest,
    pub tokenizer: Digest,
    pub image: Digest,
}
impl ModelIdentity {
    pub fn verify(&self, profile: &ModelDefinition) -> Result<(), IdentityError> {
        if self.model != profile.model_manifest_digest
            || self.template != profile.template.digest
            || self.tokenizer != profile.tokenizer.digest
            || self.image != profile.runtime.image_digest
        {
            return Err(IdentityError::InvalidDocument(
                "observed model identity differs from pinned profile",
            ));
        }
        Ok(())
    }
}
pub struct TokenObservation {
    pub tokenizer: Digest,
    pub template: Digest,
    pub request_digest: Digest,
    pub input_tokens: u64,
}
/// Implementations must count the entire templated prompt, special tokens and
/// schema guidance using the pinned tokenizer. No character-ratio fallback.
pub trait TokenCounter {
    fn count(
        &mut self,
        request: &serde_json::Value,
        profile: &ModelDefinition,
    ) -> Result<TokenObservation, IdentityError>;
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModelStatus {
    Completed,
    Unavailable,
    Timeout,
    Cancelled,
    Error,
    Uncertain,
}
pub struct ModelObservation {
    pub status: ModelStatus,
    pub body: Vec<u8>,
    pub duration_ms: u64,
}
/// Only an owning adapter may construct the namespace, fixed bridge argv and
/// store mounts. Returning a response is not proof that inference has stopped.
pub trait ModelPort {
    fn identity(&mut self, profile: &ModelDefinition) -> Result<ModelIdentity, IdentityError>;
    fn complete(
        &mut self,
        request: &serde_json::Value,
        profile: &ModelDefinition,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> ModelObservation;
    fn stop_and_confirm(&mut self) -> bool;
}

pub struct BoundedPort<'a> {
    pub inner: &'a mut dyn ModelPort,
    pub max_response_bytes: u64,
}
impl ModelPort for BoundedPort<'_> {
    fn identity(&mut self, p: &ModelDefinition) -> Result<ModelIdentity, IdentityError> {
        self.inner.identity(p)
    }
    fn complete(
        &mut self,
        r: &serde_json::Value,
        p: &ModelDefinition,
        c: &mut dyn FnMut() -> bool,
    ) -> ModelObservation {
        let mut result = self.inner.complete(r, p, c);
        if result.body.len() as u64 > self.max_response_bytes {
            result.status = ModelStatus::Error;
            result.body.clear();
        }
        result
    }
    fn stop_and_confirm(&mut self) -> bool {
        self.inner.stop_and_confirm()
    }
}
