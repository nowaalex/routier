//! Pure core engine for Routier: strictly typed schemas, layered pack merging
//! with provenance and trust enforcement, predicate evaluation, intent resolution,
//! declarative doctor checks, and SSH RPC wire framing.
//!
//! This crate performs no filesystem, process, environment, or network I/O.

pub mod builtin_probes;
pub mod doctor;
pub mod facts;
pub mod intent;
pub mod merge;
pub mod model;
pub mod pick;
pub mod snapshot;
pub mod types;
pub mod validate;
pub mod wire;

use thiserror::Error;

/// Top-level error type for pure core operations.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("unsupported schema version {found} (expected {expected})")]
    UnsupportedSchema { found: u32, expected: u32 },

    #[error("failed to parse TOML from {source_name}: {message}")]
    TomlParse {
        source_name: String,
        message: String,
    },

    #[error("invalid wire frame: {0}")]
    Wire(String),

    #[error("unknown intent '{query}'; available: {available}")]
    UnknownIntent { query: String, available: String },
}
