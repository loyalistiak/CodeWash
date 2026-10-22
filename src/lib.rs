//! CodeWash application modules.

#![forbid(unsafe_code)]

pub(crate) mod analysis;
pub(crate) mod app;
pub(crate) mod bootstrap;
pub mod bridge;
pub mod cli;
pub(crate) mod domain;
pub(crate) mod evidence;
pub(crate) mod export;
pub(crate) mod model;
pub(crate) mod platform;
pub(crate) mod policy;
pub(crate) mod ports;
pub(crate) mod profiles;
pub(crate) mod review;
pub(crate) mod validation;
pub(crate) mod wash;
pub(crate) mod workspace;
#[cfg(target_os = "linux")]
pub mod ui;
