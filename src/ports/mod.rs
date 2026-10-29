//! Implemented model, isolated runner, and mutation-journal interfaces.
//!
//! Capture/staging, profile resolution, and host observations use concrete
//! services in `workspace`, `profiles::registry`, and the application/evidence
//! modules; no empty port modules stand in for those implementations.

pub(crate) mod model;
pub(crate) mod runner;
pub(crate) mod store;
