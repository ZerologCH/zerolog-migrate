use thiserror::Error;

/// Zentrale Fehlerdefinition fuer `migrate-core`.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error(
        "Eingabe ueberschreitet das zulaessige Groessenlimit ({actual_bytes} > {max_bytes} Bytes)"
    )]
    InputTooLarge {
        actual_bytes: usize,
        max_bytes: usize,
    },

    #[error("Ungueltiges JSON im Migrationsplan: {0}")]
    InvalidJson(#[from] serde_json::Error),

    #[error("Nicht unterstuetzte Schema-Version '{version}': {reason}")]
    UnsupportedSchemaVersion { version: String, reason: String },

    #[error("Ungueltige Plan-Struktur: {0}")]
    InvalidPlan(String),

    #[error("Verbotenes Geheimnis oder Zugangsdatum im Plan erkannt ({field}): {reason}")]
    SecretDetected { field: String, reason: String },

    #[error("Unbekanntes sicherheitsrelevantes Feld abgelehnt: {field}")]
    UnknownSecurityField { field: String },

    #[error("Parser-Sicherheitslimit ueberschritten ({code}): {message}")]
    ParserLimitExceeded { code: String, message: String },

    #[error("Fehler beim Parsen ({format}): {message}")]
    ParseError { format: String, message: String },

    #[error("Ungueltiger Wert fuer Konfigurationsgenerator ({field}): {reason}")]
    InvalidGeneratorInput { field: String, reason: String },
}
