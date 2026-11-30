use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Stabile Diagnose- und Fehlercodes des lokalen Runners.
pub const MIG_SEC_TLS_PIN_MISMATCH: &str = "MIG-SEC-TLS-PIN-MISMATCH";
pub const MIG_SEC_TLS_PIN_UNAPPROVED: &str = "MIG-SEC-TLS-PIN-UNAPPROVED";
pub const MIG_SEC_SSRF_BLOCKED: &str = "MIG-SEC-SSRF-BLOCKED";
pub const MIG_SEC_HOST_REJECTED: &str = "MIG-SEC-HOST-REJECTED";
pub const MIG_SEC_ORIGIN_REJECTED: &str = "MIG-SEC-ORIGIN-REJECTED";
pub const MIG_SEC_AUTH_REQUIRED: &str = "MIG-SEC-AUTH-REQUIRED";
pub const MIG_SEC_CSRF_INVALID: &str = "MIG-SEC-CSRF-INVALID";
pub const MIG_SEC_VMDK_UNSAFE: &str = "MIG-SEC-VMDK-UNSAFE";
pub const MIG_SEC_CONFIG_INVALID: &str = "MIG-SEC-CONFIG-INVALID";
pub const MIG_CREDS_REQUIRED: &str = "MIG-CREDS-REQUIRED";
pub const MIG_SRC_LICENSE_EXPORT_DENIED: &str = "MIG-SRC-LICENSE-EXPORT-DENIED";
pub const MIG_SRC_HARD_POWEROFF_UNAPPROVED: &str = "MIG-SRC-HARD-POWEROFF-UNAPPROVED";
pub const MIG_SRC_STILL_RUNNING: &str = "MIG-SRC-STILL-RUNNING";
pub const MIG_SRC_LEASE_EXPIRED: &str = "MIG-SRC-LEASE-EXPIRED";
pub const MIG_BACKUP_SKIP_REQUIRED: &str = "MIG-BACKUP-SKIP-REQUIRED";
pub const MIG_BACKUP_SKIP_INVALID: &str = "MIG-BACKUP-SKIP-INVALID";
pub const MIG_BACKUP_VERIFY_FAILED: &str = "MIG-BACKUP-VERIFY-FAILED";
pub const MIG_BACKUP_EXTERNAL_S3_BLOCKED: &str = "MIG-BACKUP-EXTERNAL-S3-BLOCKED";
pub const MIG_STOR_GUARD_DENYLISTED: &str = "MIG-STOR-DENYLISTED";
pub const MIG_STOR_GUARD_NOT_ALLOWLISTED: &str = "MIG-STOR-NOT-ALLOWLISTED";
pub const MIG_STOR_GUARD_PATH_UNSAFE: &str = "MIG-STOR-PATH-UNSAFE";
pub const MIG_TGT_VMID_FOREIGN: &str = "MIG-TGT-VMID-FOREIGN";
pub const MIG_TGT_TASK_FAILED: &str = "MIG-TGT-TASK-FAILED";
pub const MIG_TGT_ISOLATION_UNVERIFIED: &str = "MIG-TGT-ISOLATION-UNVERIFIED";

/// Zweiphasige Windows-VirtIO-Aktivierung (`virtio_preinstalled_drivers`).
pub const MIG_WIN_VIRTIO_ACTIVATION_SHUTDOWN_TIMEOUT: &str =
    "MIG-WIN-VIRTIO-ACTIVATION-SHUTDOWN-TIMEOUT";
pub const MIG_WIN_VIRTIO_ACTIVATION_RECONFIG_FAILED: &str =
    "MIG-WIN-VIRTIO-ACTIVATION-RECONFIG-FAILED";
pub const MIG_WIN_VIRTIO_ACTIVATION_DUMMY_MISMATCH: &str =
    "MIG-WIN-VIRTIO-ACTIVATION-DUMMY-MISMATCH";
/// Warnung: kein Guest-Agent-Ping, Aktivierung nur zeitbasiert abgewartet.
pub const MIG_WIN_VIRTIO_ACTIVATION_TIME_BASED: &str = "MIG-WIN-VIRTIO-ACTIVATION-TIME-BASED";
/// Warnung: Dummy-Disk konnte im Rollback nicht sicher entfernt werden.
pub const MIG_WIN_VIRTIO_ACTIVATION_DUMMY_LEFT: &str = "MIG-WIN-VIRTIO-ACTIVATION-DUMMY-LEFT";
pub const MIG_ORCH_PLAN_DRIFT: &str = "MIG-ORCH-PLAN-DRIFT";
pub const MIG_ORCH_RECOVERY_REQUIRED: &str = "MIG-ORCH-RECOVERY-REQUIRED";
pub const MIG_ORCH_LOCK_CONFLICT: &str = "MIG-ORCH-LOCK-CONFLICT";
pub const MIG_ORCH_INVALID_STATE: &str = "MIG-ORCH-INVALID-STATE";
pub const MIG_ROLLBACK_PROD_BLOCKED: &str = "MIG-ROLLBACK-PROD-BLOCKED";
pub const MIG_ROLLBACK_CONFIRM_REQUIRED: &str = "MIG-ROLLBACK-CONFIRM-REQUIRED";
pub const MIG_CONV_TOOL_MISSING: &str = "MIG-CONV-TOOL-MISSING";
pub const MIG_CONV_FAILED: &str = "MIG-CONV-FAILED";

/// Strukturierte JSON-Fehlerantwort der Runner-API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiErrorBody {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Zentraler Fehlertyp fuer alle Runner-Module.
#[derive(Debug, Error)]
pub enum RunnerError {
    #[error("[{code}] {message}")]
    Coded {
        code: String,
        message: String,
        remediation: Option<String>,
        status: StatusCode,
    },

    #[error("Konfigurationsfehler: {0}")]
    Config(String),

    #[error("Authentifizierung erforderlich: {0}")]
    Unauthorized(String),

    #[error("Zugriff verweigert: {0}")]
    Forbidden(String),

    #[error("Objekt nicht gefunden: {0}")]
    NotFound(String),

    #[error("Konflikt: {0}")]
    Conflict(String),

    #[error("Zugangsdaten erforderlich fuer Verbindung '{connection_id}'.")]
    CredentialsRequired { connection_id: String },

    #[error("Core-Fehler: {0}")]
    Core(#[from] migrate_core::CoreError),

    #[error("Datenbankfehler: {0}")]
    Database(String),

    #[error("IO-Fehler: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON-Fehler: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Provider-Fehler: {0}")]
    Provider(String),

    #[error("Unklarer externer Zustand (Reconciliation erforderlich): {0}")]
    AmbiguousState(String),

    #[error("Interner Fehler: {0}")]
    Internal(String),
}

impl RunnerError {
    pub fn coded(
        code: impl Into<String>,
        message: impl Into<String>,
        remediation: Option<String>,
        status: StatusCode,
    ) -> Self {
        Self::Coded {
            code: code.into(),
            message: message.into(),
            remediation,
            status,
        }
    }

    pub fn code(&self) -> &str {
        match self {
            Self::Coded { code, .. } => code.as_str(),
            Self::Config(_) => MIG_SEC_CONFIG_INVALID,
            Self::Unauthorized(_) => MIG_SEC_AUTH_REQUIRED,
            Self::Forbidden(_) => MIG_SEC_ORIGIN_REJECTED,
            Self::NotFound(_) => "MIG-API-NOT-FOUND",
            Self::Conflict(_) => MIG_ORCH_LOCK_CONFLICT,
            Self::CredentialsRequired { .. } => MIG_CREDS_REQUIRED,
            Self::Core(_) => "MIG-CORE-ERROR",
            Self::Database(_) => "MIG-STATE-DB-ERROR",
            Self::Io(_) => "MIG-IO-ERROR",
            Self::Json(_) => "MIG-JSON-ERROR",
            Self::Provider(_) => "MIG-PROVIDER-ERROR",
            Self::AmbiguousState(_) => MIG_ORCH_RECOVERY_REQUIRED,
            Self::Internal(_) => "MIG-INTERNAL-ERROR",
        }
    }

    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::Coded { status, .. } => *status,
            Self::Config(_) => StatusCode::BAD_REQUEST,
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::CredentialsRequired { .. } => StatusCode::PRECONDITION_REQUIRED,
            Self::Core(_) => StatusCode::BAD_REQUEST,
            Self::Database(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Self::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Self::Json(_) => StatusCode::BAD_REQUEST,
            Self::Provider(_) => StatusCode::BAD_GATEWAY,
            Self::AmbiguousState(_) => StatusCode::CONFLICT,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    pub fn remediation(&self) -> Option<String> {
        match self {
            Self::Coded { remediation, .. } => remediation.clone(),
            Self::CredentialsRequired { .. } => Some(
                "Zugangsdaten ueber eine authentifizierte Session erneut bereitstellen."
                    .to_string(),
            ),
            Self::AmbiguousState(_) => Some(
                "Zustand auf Quelle und Ziel read-only pruefen und Reconciliation abschliessen."
                    .to_string(),
            ),
            _ => None,
        }
    }
}

impl From<rusqlite::Error> for RunnerError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Database(err.to_string())
    }
}

impl IntoResponse for RunnerError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        let redacted_msg = crate::security::redact_sensitive(&self.to_string());
        let body = ApiErrorBody {
            code: self.code().to_string(),
            message: redacted_msg,
            remediation: self.remediation(),
        };
        (status, axum::Json(body)).into_response()
    }
}
