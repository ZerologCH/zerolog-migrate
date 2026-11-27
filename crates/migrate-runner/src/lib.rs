//! ZeroLog Migrate Local Runner.
//!
//! Unabhaengiger lokaler Migrations-Runner mit strikt getrennten Provider-Traits,
//! SQLite-WAL-Journal, Intent-vor-Mutation, Crash-Reconciliation, phasengebundenem Rollback,
//! Backup/Restore, `qemu-img`-Konvertierung sowie gehaerteter Axum-REST/WebSocket-API.

pub mod api;
pub mod backup;
pub mod config;
pub mod conversion;
pub mod error;
pub mod orchestrator;
pub mod providers;
pub mod security;
pub mod state;
pub mod transport;

pub use config::RunnerConfig;
pub use error::RunnerError;
