//! Deterministischer Kern von ZeroLog Migrate.
//!
//! Dieser Crate enthaelt ausschliesslich deterministische Datenmodelle, Parser,
//! Mapping-Logik, Kapazitaets- und Risiko-Validierung sowie Konfigurationsgeneratoren.
//! Er besitzt keinerlei OS-, Dateisystem-, Prozess- oder Netzwerkabhaengigkeiten
//! und kompiliert vollstaendig nach `wasm32-unknown-unknown`.

pub mod capabilities;
pub mod cluster;
pub mod diagnostics;
pub mod error;
pub mod generators;
pub mod mapping;
pub mod models;
pub mod parsers;
pub mod plan;
pub mod validator;

pub use error::CoreError;

/// Version des `migrate-core` Crates.
pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Aktuelle kanonische Plan-Schema-Version.
pub const SCHEMA_VERSION_V1: &str = "1.0.0";
