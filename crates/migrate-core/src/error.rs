use thiserror::Error;

/// Zentrale Fehlerdefinition fuer `migrate-core`.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error(
        "Eingabe überschreitet das zulässige Grössenlimit ({actual_bytes} > {max_bytes} Bytes)"
    )]
    InputTooLarge {
        actual_bytes: usize,
        max_bytes: usize,
    },

    #[error("Ungültiges JSON im Migrationsplan: {0}")]
    InvalidJson(#[from] serde_json::Error),

    #[error("Nicht unterstützte Schema-Version '{version}': {reason}")]
    UnsupportedSchemaVersion { version: String, reason: String },

    #[error("Ungültige Plan-Struktur: {0}")]
    InvalidPlan(String),

    #[error("Verbotenes Geheimnis oder Zugangsdatum im Plan erkannt ({field}): {reason}")]
    SecretDetected { field: String, reason: String },

    #[error("Unbekanntes sicherheitsrelevantes Feld abgelehnt: {field}")]
    UnknownSecurityField { field: String },

    #[error("Parser-Sicherheitslimit überschritten ({code}): {message}")]
    ParserLimitExceeded { code: String, message: String },

    #[error("Fehler beim Parsen ({format}): {message}")]
    ParseError { format: String, message: String },

    #[error("Ungültiger Wert für Konfigurationsgenerator ({field}): {reason}")]
    InvalidGeneratorInput { field: String, reason: String },
}
