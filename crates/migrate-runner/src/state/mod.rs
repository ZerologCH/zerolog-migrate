use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{RunnerError, MIG_BACKUP_SKIP_INVALID, MIG_ORCH_LOCK_CONFLICT};
use crate::security::redact_sensitive;

/// Persistenter SQLite-Zustandsspeicher im WAL-Modus mit Fremdschluesseln und Schema-Migrationen.
#[derive(Clone)]
pub struct StateStore {
    conn: Arc<Mutex<Connection>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanRecord {
    pub plan_id: String,
    pub plan_digest: String,
    pub plan_json: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobRecord {
    pub job_id: String,
    pub plan_id: String,
    pub plan_digest: String,
    pub state: String,
    pub dry_run_digest: Option<String>,
    pub backup_skip_token_id: Option<String>,
    pub pause_requested: bool,
    pub cancel_requested: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmJobRecord {
    pub job_id: String,
    pub vm_id: String,
    pub vm_name: String,
    pub phase: String,
    pub originally_powered_on: bool,
    pub target_node: Option<String>,
    pub target_vmid: Option<u32>,
    pub progress_pct: f64,
    pub bytes_transferred: u64,
    pub bytes_total: u64,
    pub last_error_code: Option<String>,
    pub last_error_message: Option<String>,
    pub details_json: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentStatus {
    Pending,
    Committed,
    Failed,
    Ambiguous,
}

impl IntentStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Committed => "committed",
            Self::Failed => "failed",
            Self::Ambiguous => "ambiguous",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "committed" => Self::Committed,
            "failed" => Self::Failed,
            "ambiguous" => Self::Ambiguous,
            _ => Self::Pending,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntentRecord {
    pub intent_id: String,
    pub job_id: String,
    pub vm_id: String,
    pub phase: String,
    pub operation: String,
    pub idempotency_key: String,
    pub provider_task_id: Option<String>,
    pub status: IntentStatus,
    pub checksum: Option<String>,
    pub details_json: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventRecord {
    pub seq: i64,
    pub job_id: String,
    pub vm_id: Option<String>,
    pub level: String,
    pub code: String,
    pub message: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogRecord {
    pub id: i64,
    pub actor_session: Option<String>,
    pub action: String,
    pub object_id: Option<String>,
    pub outcome: String,
    pub details_json: Option<String>,
    pub created_at: String,
}

/// Verbindungsmetadaten in SQLite (enthaelt niemals Passwoerter oder API-Secrets).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionRecord {
    pub connection_id: String,
    pub kind: String,
    pub label: String,
    pub endpoint: String,
    pub allowed_hosts: Vec<String>,
    pub tls_pin_sha256: Option<String>,
    pub tls_pin_approved: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsumedSkipToken {
    pub token_id: String,
    pub reason: String,
    pub plan_digest: String,
    pub vm_ids: Vec<String>,
}

const SCHEMA_V1_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS plans (
    plan_id TEXT PRIMARY KEY,
    plan_digest TEXT NOT NULL,
    plan_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS jobs (
    job_id TEXT PRIMARY KEY,
    plan_id TEXT NOT NULL,
    plan_digest TEXT NOT NULL,
    state TEXT NOT NULL,
    dry_run_digest TEXT,
    backup_skip_token_id TEXT,
    pause_requested INTEGER NOT NULL DEFAULT 0,
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY(plan_id) REFERENCES plans(plan_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS vm_jobs (
    job_id TEXT NOT NULL,
    vm_id TEXT NOT NULL,
    vm_name TEXT NOT NULL,
    phase TEXT NOT NULL,
    originally_powered_on INTEGER NOT NULL DEFAULT 0,
    target_node TEXT,
    target_vmid INTEGER,
    progress_pct REAL NOT NULL DEFAULT 0.0,
    bytes_transferred INTEGER NOT NULL DEFAULT 0,
    bytes_total INTEGER NOT NULL DEFAULT 0,
    last_error_code TEXT,
    last_error_message TEXT,
    details_json TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(job_id, vm_id),
    FOREIGN KEY(job_id) REFERENCES jobs(job_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS intents (
    intent_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    vm_id TEXT NOT NULL,
    phase TEXT NOT NULL,
    operation TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    provider_task_id TEXT,
    status TEXT NOT NULL CHECK(status IN ('pending','committed','failed','ambiguous')),
    checksum TEXT,
    details_json TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY(job_id) REFERENCES jobs(job_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_intents_job_status ON intents(job_id, status);

CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT NOT NULL,
    vm_id TEXT,
    level TEXT NOT NULL,
    code TEXT NOT NULL,
    message TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_job_seq ON events(job_id, seq);

CREATE TABLE IF NOT EXISTS backup_skip_tokens (
    token_id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    session_id TEXT NOT NULL,
    plan_digest TEXT NOT NULL,
    vm_ids_json TEXT NOT NULL,
    reason TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0,
    consumed_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vm_locks (
    vm_stable_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    acquired_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_session TEXT,
    action TEXT NOT NULL,
    object_id TEXT,
    outcome TEXT NOT NULL,
    details_json TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS connections (
    connection_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    label TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    allowed_hosts_json TEXT NOT NULL,
    tls_pin_sha256 TEXT,
    tls_pin_approved INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
"#;

impl StateStore {
    /// Oeffnet eine persistente SQLite-Datenbank im WAL-Modus und fuehrt Schema-Migrationen aus.
    pub fn open(path: &Path) -> Result<Self, RunnerError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        Self::init_connection(conn)
    }

    /// Erzeugt eine In-Memory SQLite-Datenbank fuer Unit-Tests.
    pub fn open_in_memory() -> Result<Self, RunnerError> {
        let conn = Connection::open_in_memory()?;
        Self::init_connection(conn)
    }

    fn init_connection(conn: Connection) -> Result<Self, RunnerError> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 5000;",
        )?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL
            );",
        )?;

        let current_version: i64 = conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )?;

        if current_version < 1 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(SCHEMA_V1_SQL)?;
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
                params![1i64, Utc::now().to_rfc3339()],
            )?;
            tx.commit()?;
        }

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn schema_version(&self) -> Result<i64, RunnerError> {
        let conn = self.conn.lock().expect("state db lock poisoned");
        let v = conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )?;
        Ok(v)
    }

    // ------------------------------------------------------------------------
    // Plans
    // ------------------------------------------------------------------------

    pub fn save_plan(
        &self,
        plan_id: &str,
        plan_digest: &str,
        plan_json: &str,
    ) -> Result<(), RunnerError> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("state db lock poisoned");
        conn.execute(
            "INSERT INTO plans (plan_id, plan_digest, plan_json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?4)
             ON CONFLICT(plan_id) DO UPDATE SET
                plan_digest = excluded.plan_digest,
                plan_json = excluded.plan_json,
                updated_at = excluded.updated_at",
            params![plan_id, plan_digest, plan_json, now],
        )?;
        Ok(())
    }

    pub fn get_plan(&self, plan_id: &str) -> Result<Option<PlanRecord>, RunnerError> {
        let conn = self.conn.lock().expect("state db lock poisoned");
        let row = conn
            .query_row(
                "SELECT plan_id, plan_digest, plan_json, created_at, updated_at
                 FROM plans WHERE plan_id = ?1",
                params![plan_id],
                |r| {
                    Ok(PlanRecord {
                        plan_id: r.get(0)?,
                        plan_digest: r.get(1)?,
                        plan_json: r.get(2)?,
                        created_at: r.get(3)?,
                        updated_at: r.get(4)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn list_plans(&self) -> Result<Vec<PlanRecord>, RunnerError> {
        let conn = self.conn.lock().expect("state db lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT plan_id, plan_digest, plan_json, created_at, updated_at
             FROM plans ORDER BY updated_at DESC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(PlanRecord {
                    plan_id: r.get(0)?,
                    plan_digest: r.get(1)?,
                    plan_json: r.get(2)?,
                    created_at: r.get(3)?,
                    updated_at: r.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    // ------------------------------------------------------------------------
    // Connections (metadata only, never secrets)
    // ------------------------------------------------------------------------

    pub fn save_connection(&self, rec: &ConnectionRecord) -> Result<(), RunnerError> {
        let allowed_json = serde_json::to_string(&rec.allowed_hosts)?;
        let conn = self.conn.lock().expect("state db lock poisoned");
        conn.execute(
            "INSERT INTO connections (connection_id, kind, label, endpoint, allowed_hosts_json, tls_pin_sha256, tls_pin_approved, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(connection_id) DO UPDATE SET
                kind = excluded.kind,
                label = excluded.label,
                endpoint = excluded.endpoint,
                allowed_hosts_json = excluded.allowed_hosts_json,
                tls_pin_sha256 = excluded.tls_pin_sha256,
                tls_pin_approved = excluded.tls_pin_approved",
            params![
                rec.connection_id,
                rec.kind,
                rec.label,
                rec.endpoint,
                allowed_json,
                rec.tls_pin_sha256,
                if rec.tls_pin_approved { 1i64 } else { 0i64 },
                rec.created_at
            ],
        )?;
        Ok(())
    }

    pub fn list_connections(&self) -> Result<Vec<ConnectionRecord>, RunnerError> {
        let conn = self.conn.lock().expect("state db lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT connection_id, kind, label, endpoint, allowed_hosts_json, tls_pin_sha256, tls_pin_approved, created_at
             FROM connections ORDER BY created_at DESC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let hosts_str: String = r.get(4)?;
                let allowed_hosts: Vec<String> =
                    serde_json::from_str(&hosts_str).unwrap_or_default();
                let approved: i64 = r.get(6)?;
                Ok(ConnectionRecord {
                    connection_id: r.get(0)?,
                    kind: r.get(1)?,
                    label: r.get(2)?,
                    endpoint: r.get(3)?,
                    allowed_hosts,
                    tls_pin_sha256: r.get(5)?,
                    tls_pin_approved: approved != 0,
                    created_at: r.get(7)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn get_connection(
        &self,
        connection_id: &str,
    ) -> Result<Option<ConnectionRecord>, RunnerError> {
        let conn = self.conn.lock().expect("state db lock poisoned");
        let row = conn
            .query_row(
                "SELECT connection_id, kind, label, endpoint, allowed_hosts_json, tls_pin_sha256, tls_pin_approved, created_at
                 FROM connections WHERE connection_id = ?1",
                params![connection_id],
                |r| {
                    let hosts_str: String = r.get(4)?;
                    let allowed_hosts: Vec<String> =
                        serde_json::from_str(&hosts_str).unwrap_or_default();
                    let approved: i64 = r.get(6)?;
                    Ok(ConnectionRecord {
                        connection_id: r.get(0)?,
                        kind: r.get(1)?,
                        label: r.get(2)?,
                        endpoint: r.get(3)?,
                        allowed_hosts,
                        tls_pin_sha256: r.get(5)?,
                        tls_pin_approved: approved != 0,
                        created_at: r.get(7)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    // ------------------------------------------------------------------------
    // Jobs & VM Jobs
    // ------------------------------------------------------------------------

    pub fn create_job(
        &self,
        job_id: &str,
        plan_id: &str,
        plan_digest: &str,
        initial_state: &str,
        dry_run_digest: Option<&str>,
        backup_skip_token_id: Option<&str>,
    ) -> Result<JobRecord, RunnerError> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("state db lock poisoned");
        conn.execute(
            "INSERT INTO jobs (job_id, plan_id, plan_digest, state, dry_run_digest, backup_skip_token_id, pause_requested, cancel_requested, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, ?7, ?7)",
            params![
                job_id,
                plan_id,
                plan_digest,
                initial_state,
                dry_run_digest,
                backup_skip_token_id,
                now
            ],
        )?;
        Ok(JobRecord {
            job_id: job_id.to_string(),
            plan_id: plan_id.to_string(),
            plan_digest: plan_digest.to_string(),
            state: initial_state.to_string(),
            dry_run_digest: dry_run_digest.map(String::from),
            backup_skip_token_id: backup_skip_token_id.map(String::from),
            pause_requested: false,
            cancel_requested: false,
            created_at: now.clone(),
            updated_at: now,
        })
    }

    pub fn get_job(&self, job_id: &str) -> Result<Option<JobRecord>, RunnerError> {
        let conn = self.conn.lock().expect("state db lock poisoned");
        let row = conn
            .query_row(
                "SELECT job_id, plan_id, plan_digest, state, dry_run_digest, backup_skip_token_id, pause_requested, cancel_requested, created_at, updated_at
                 FROM jobs WHERE job_id = ?1",
                params![job_id],
                |r| {
                    Ok(JobRecord {
                        job_id: r.get(0)?,
                        plan_id: r.get(1)?,
                        plan_digest: r.get(2)?,
                        state: r.get(3)?,
                        dry_run_digest: r.get(4)?,
                        backup_skip_token_id: r.get(5)?,
                        pause_requested: r.get::<_, i64>(6)? != 0,
                        cancel_requested: r.get::<_, i64>(7)? != 0,
                        created_at: r.get(8)?,
                        updated_at: r.get(9)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn list_jobs(&self) -> Result<Vec<JobRecord>, RunnerError> {
        let conn = self.conn.lock().expect("state db lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT job_id, plan_id, plan_digest, state, dry_run_digest, backup_skip_token_id, pause_requested, cancel_requested, created_at, updated_at
             FROM jobs ORDER BY created_at DESC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(JobRecord {
                    job_id: r.get(0)?,
                    plan_id: r.get(1)?,
                    plan_digest: r.get(2)?,
                    state: r.get(3)?,
                    dry_run_digest: r.get(4)?,
                    backup_skip_token_id: r.get(5)?,
                    pause_requested: r.get::<_, i64>(6)? != 0,
                    cancel_requested: r.get::<_, i64>(7)? != 0,
                    created_at: r.get(8)?,
                    updated_at: r.get(9)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn update_job_state(&self, job_id: &str, state: &str) -> Result<(), RunnerError> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("state db lock poisoned");
        conn.execute(
            "UPDATE jobs SET state = ?1, updated_at = ?2 WHERE job_id = ?3",
            params![state, now, job_id],
        )?;
        Ok(())
    }

    pub fn set_job_pause_requested(
        &self,
        job_id: &str,
        requested: bool,
    ) -> Result<(), RunnerError> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("state db lock poisoned");
        conn.execute(
            "UPDATE jobs SET pause_requested = ?1, updated_at = ?2 WHERE job_id = ?3",
            params![if requested { 1i64 } else { 0i64 }, now, job_id],
        )?;
        Ok(())
    }

    pub fn set_job_cancel_requested(
        &self,
        job_id: &str,
        requested: bool,
    ) -> Result<(), RunnerError> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("state db lock poisoned");
        conn.execute(
            "UPDATE jobs SET cancel_requested = ?1, updated_at = ?2 WHERE job_id = ?3",
            params![if requested { 1i64 } else { 0i64 }, now, job_id],
        )?;
        Ok(())
    }

    pub fn upsert_vm_job(&self, rec: &VmJobRecord) -> Result<(), RunnerError> {
        let now = Utc::now().to_rfc3339();
        let redacted_err = rec.last_error_message.as_deref().map(redact_sensitive);
        let conn = self.conn.lock().expect("state db lock poisoned");
        conn.execute(
            "INSERT INTO vm_jobs (job_id, vm_id, vm_name, phase, originally_powered_on, target_node, target_vmid, progress_pct, bytes_transferred, bytes_total, last_error_code, last_error_message, details_json, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
             ON CONFLICT(job_id, vm_id) DO UPDATE SET
                vm_name = excluded.vm_name,
                phase = excluded.phase,
                originally_powered_on = excluded.originally_powered_on,
                target_node = excluded.target_node,
                target_vmid = excluded.target_vmid,
                progress_pct = excluded.progress_pct,
                bytes_transferred = excluded.bytes_transferred,
                bytes_total = excluded.bytes_total,
                last_error_code = excluded.last_error_code,
                last_error_message = excluded.last_error_message,
                details_json = excluded.details_json,
                updated_at = excluded.updated_at",
            params![
                rec.job_id,
                rec.vm_id,
                rec.vm_name,
                rec.phase,
                if rec.originally_powered_on { 1i64 } else { 0i64 },
                rec.target_node,
                rec.target_vmid.map(|v| v as i64),
                rec.progress_pct,
                rec.bytes_transferred as i64,
                rec.bytes_total as i64,
                rec.last_error_code,
                redacted_err,
                rec.details_json,
                now
            ],
        )?;
        Ok(())
    }

    pub fn get_vm_job(
        &self,
        job_id: &str,
        vm_id: &str,
    ) -> Result<Option<VmJobRecord>, RunnerError> {
        let conn = self.conn.lock().expect("state db lock poisoned");
        let row = conn
            .query_row(
                "SELECT job_id, vm_id, vm_name, phase, originally_powered_on, target_node, target_vmid, progress_pct, bytes_transferred, bytes_total, last_error_code, last_error_message, details_json, updated_at
                 FROM vm_jobs WHERE job_id = ?1 AND vm_id = ?2",
                params![job_id, vm_id],
                Self::map_vm_job_row,
            )
            .optional()?;
        Ok(row)
    }

    pub fn list_vm_jobs(&self, job_id: &str) -> Result<Vec<VmJobRecord>, RunnerError> {
        let conn = self.conn.lock().expect("state db lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT job_id, vm_id, vm_name, phase, originally_powered_on, target_node, target_vmid, progress_pct, bytes_transferred, bytes_total, last_error_code, last_error_message, details_json, updated_at
             FROM vm_jobs WHERE job_id = ?1 ORDER BY vm_id ASC",
        )?;
        let rows = stmt
            .query_map(params![job_id], Self::map_vm_job_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    fn map_vm_job_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<VmJobRecord> {
        let vmid: Option<i64> = r.get(6)?;
        Ok(VmJobRecord {
            job_id: r.get(0)?,
            vm_id: r.get(1)?,
            vm_name: r.get(2)?,
            phase: r.get(3)?,
            originally_powered_on: r.get::<_, i64>(4)? != 0,
            target_node: r.get(5)?,
            target_vmid: vmid.map(|v| v as u32),
            progress_pct: r.get(7)?,
            bytes_transferred: r.get::<_, i64>(8)?.max(0) as u64,
            bytes_total: r.get::<_, i64>(9)?.max(0) as u64,
            last_error_code: r.get(10)?,
            last_error_message: r.get(11)?,
            details_json: r.get(12)?,
            updated_at: r.get(13)?,
        })
    }

    // ------------------------------------------------------------------------
    // Intents (Intent-vor-Mutation Journal)
    // ------------------------------------------------------------------------

    /// Committet einen neuen `pending`-Intent transaktional VOR jeder externen Mutation.
    pub fn record_intent(
        &self,
        job_id: &str,
        vm_id: &str,
        phase: &str,
        operation: &str,
        idempotency_key: &str,
        details_json: Option<&str>,
    ) -> Result<IntentRecord, RunnerError> {
        let intent_id = format!("int_{}", Uuid::new_v4().simple());
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("state db lock poisoned");
        conn.execute(
            "INSERT INTO intents (intent_id, job_id, vm_id, phase, operation, idempotency_key, provider_task_id, status, checksum, details_json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, 'pending', NULL, ?7, ?8, ?8)",
            params![intent_id, job_id, vm_id, phase, operation, idempotency_key, details_json, now],
        )?;
        Ok(IntentRecord {
            intent_id,
            job_id: job_id.to_string(),
            vm_id: vm_id.to_string(),
            phase: phase.to_string(),
            operation: operation.to_string(),
            idempotency_key: idempotency_key.to_string(),
            provider_task_id: None,
            status: IntentStatus::Pending,
            checksum: None,
            details_json: details_json.map(String::from),
            created_at: now.clone(),
            updated_at: now,
        })
    }

    /// Aktualisiert die Provider-Task-ID (z.B. PVE UPID oder VMware Lease MoRef) auf einem offenen Intent.
    pub fn set_intent_provider_task(
        &self,
        intent_id: &str,
        provider_task_id: &str,
    ) -> Result<(), RunnerError> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("state db lock poisoned");
        conn.execute(
            "UPDATE intents SET provider_task_id = ?1, updated_at = ?2 WHERE intent_id = ?3",
            params![provider_task_id, now, intent_id],
        )?;
        Ok(())
    }

    /// Schliesst einen Intent mit Ergebnisstatus (`committed`, `failed`, `ambiguous`) ab.
    pub fn complete_intent(
        &self,
        intent_id: &str,
        status: IntentStatus,
        provider_task_id: Option<&str>,
        checksum: Option<&str>,
        details_json: Option<&str>,
    ) -> Result<(), RunnerError> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("state db lock poisoned");
        conn.execute(
            "UPDATE intents
             SET status = ?1,
                 provider_task_id = COALESCE(?2, provider_task_id),
                 checksum = COALESCE(?3, checksum),
                 details_json = COALESCE(?4, details_json),
                 updated_at = ?5
             WHERE intent_id = ?6",
            params![
                status.as_str(),
                provider_task_id,
                checksum,
                details_json,
                now,
                intent_id
            ],
        )?;
        Ok(())
    }

    pub fn list_intents_for_job(&self, job_id: &str) -> Result<Vec<IntentRecord>, RunnerError> {
        let conn = self.conn.lock().expect("state db lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT intent_id, job_id, vm_id, phase, operation, idempotency_key, provider_task_id, status, checksum, details_json, created_at, updated_at
             FROM intents WHERE job_id = ?1 ORDER BY created_at ASC",
        )?;
        let rows = stmt
            .query_map(params![job_id], Self::map_intent_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Liefert alle offenen (`pending` oder `ambiguous`) Intents ueber alle Jobs fuer Crash-Reconciliation.
    pub fn list_open_intents(&self) -> Result<Vec<IntentRecord>, RunnerError> {
        let conn = self.conn.lock().expect("state db lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT intent_id, job_id, vm_id, phase, operation, idempotency_key, provider_task_id, status, checksum, details_json, created_at, updated_at
             FROM intents WHERE status IN ('pending', 'ambiguous') ORDER BY created_at ASC",
        )?;
        let rows = stmt
            .query_map([], Self::map_intent_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    fn map_intent_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<IntentRecord> {
        let status_str: String = r.get(7)?;
        Ok(IntentRecord {
            intent_id: r.get(0)?,
            job_id: r.get(1)?,
            vm_id: r.get(2)?,
            phase: r.get(3)?,
            operation: r.get(4)?,
            idempotency_key: r.get(5)?,
            provider_task_id: r.get(6)?,
            status: IntentStatus::parse(&status_str),
            checksum: r.get(8)?,
            details_json: r.get(9)?,
            created_at: r.get(10)?,
            updated_at: r.get(11)?,
        })
    }

    // ------------------------------------------------------------------------
    // Events (Monoton steigende Sequenz fuer WebSocket Replay)
    // ------------------------------------------------------------------------

    pub fn emit_event(
        &self,
        job_id: &str,
        vm_id: Option<&str>,
        level: &str,
        code: &str,
        message: &str,
    ) -> Result<EventRecord, RunnerError> {
        let now = Utc::now().to_rfc3339();
        let redacted = redact_sensitive(message);
        let conn = self.conn.lock().expect("state db lock poisoned");
        conn.execute(
            "INSERT INTO events (job_id, vm_id, level, code, message, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![job_id, vm_id, level, code, redacted, now],
        )?;
        let seq = conn.last_insert_rowid();
        Ok(EventRecord {
            seq,
            job_id: job_id.to_string(),
            vm_id: vm_id.map(String::from),
            level: level.to_string(),
            code: code.to_string(),
            message: redacted,
            created_at: now,
        })
    }

    pub fn events_since(
        &self,
        job_id: Option<&str>,
        since_seq: i64,
        limit: usize,
    ) -> Result<Vec<EventRecord>, RunnerError> {
        let conn = self.conn.lock().expect("state db lock poisoned");
        let limit_i64 = limit.min(10_000) as i64;
        let rows = if let Some(jid) = job_id {
            let mut stmt = conn.prepare(
                "SELECT seq, job_id, vm_id, level, code, message, created_at
                 FROM events WHERE job_id = ?1 AND seq > ?2 ORDER BY seq ASC LIMIT ?3",
            )?;
            let mapped = stmt
                .query_map(params![jid, since_seq, limit_i64], Self::map_event_row)?
                .collect::<Result<Vec<_>, _>>()?;
            mapped
        } else {
            let mut stmt = conn.prepare(
                "SELECT seq, job_id, vm_id, level, code, message, created_at
                 FROM events WHERE seq > ?1 ORDER BY seq ASC LIMIT ?2",
            )?;
            let mapped = stmt
                .query_map(params![since_seq, limit_i64], Self::map_event_row)?
                .collect::<Result<Vec<_>, _>>()?;
            mapped
        };
        Ok(rows)
    }

    fn map_event_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<EventRecord> {
        Ok(EventRecord {
            seq: r.get(0)?,
            job_id: r.get(1)?,
            vm_id: r.get(2)?,
            level: r.get(3)?,
            code: r.get(4)?,
            message: r.get(5)?,
            created_at: r.get(6)?,
        })
    }

    // ------------------------------------------------------------------------
    // VM Locks (verhindert parallele Migration derselben VM)
    // ------------------------------------------------------------------------

    pub fn acquire_vm_lock(&self, vm_stable_id: &str, job_id: &str) -> Result<(), RunnerError> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("state db lock poisoned");
        let existing: Option<String> = conn
            .query_row(
                "SELECT job_id FROM vm_locks WHERE vm_stable_id = ?1",
                params![vm_stable_id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(owner) = existing {
            if owner != job_id {
                return Err(RunnerError::coded(
                    MIG_ORCH_LOCK_CONFLICT,
                    format!(
                        "VM '{vm_stable_id}' ist bereits durch laufenden Job '{owner}' gesperrt."
                    ),
                    Some("Laufenden Job abschliessen oder sauber abbrechen.".into()),
                    StatusCode::CONFLICT,
                ));
            }
            return Ok(());
        }
        conn.execute(
            "INSERT INTO vm_locks (vm_stable_id, job_id, acquired_at) VALUES (?1, ?2, ?3)",
            params![vm_stable_id, job_id, now],
        )?;
        Ok(())
    }

    pub fn release_vm_lock(&self, vm_stable_id: &str, job_id: &str) -> Result<(), RunnerError> {
        let conn = self.conn.lock().expect("state db lock poisoned");
        conn.execute(
            "DELETE FROM vm_locks WHERE vm_stable_id = ?1 AND job_id = ?2",
            params![vm_stable_id, job_id],
        )?;
        Ok(())
    }

    pub fn release_job_locks(&self, job_id: &str) -> Result<(), RunnerError> {
        let conn = self.conn.lock().expect("state db lock poisoned");
        conn.execute("DELETE FROM vm_locks WHERE job_id = ?1", params![job_id])?;
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Backup Skip Tokens (einmalig, zeitbegrenzt, gebunden an Session + Digest + VMs)
    // ------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn store_backup_skip_token(
        &self,
        token_id: &str,
        token_hash: &str,
        session_id: &str,
        plan_digest: &str,
        sorted_vm_ids: &[String],
        reason: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), RunnerError> {
        let now = Utc::now().to_rfc3339();
        let vm_ids_json = serde_json::to_string(sorted_vm_ids)?;
        let conn = self.conn.lock().expect("state db lock poisoned");
        conn.execute(
            "INSERT INTO backup_skip_tokens (token_id, token_hash, session_id, plan_digest, vm_ids_json, reason, expires_at, consumed, consumed_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, NULL, ?8)",
            params![
                token_id,
                token_hash,
                session_id,
                plan_digest,
                vm_ids_json,
                reason,
                expires_at.to_rfc3339(),
                now
            ],
        )?;
        Ok(())
    }

    /// Prueft und verbraucht ein Backup-Skip-Token atomar in einer SQLite-Transaktion.
    pub fn consume_backup_skip_token(
        &self,
        token_hash: &str,
        session_id: &str,
        plan_digest: &str,
        sorted_vm_ids: &[String],
        now: DateTime<Utc>,
    ) -> Result<ConsumedSkipToken, RunnerError> {
        let mut conn = self.conn.lock().expect("state db lock poisoned");
        let tx = conn.transaction()?;

        #[allow(clippy::type_complexity)]
        let row: Option<(String, String, String, String, String, String, i64)> = tx
            .query_row(
                "SELECT token_id, session_id, plan_digest, vm_ids_json, reason, expires_at, consumed
                 FROM backup_skip_tokens WHERE token_hash = ?1",
                params![token_hash],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .optional()?;

        let Some((
            token_id,
            stored_sess,
            stored_digest,
            vm_ids_json,
            reason,
            expires_str,
            consumed,
        )) = row
        else {
            return Err(RunnerError::coded(
                MIG_BACKUP_SKIP_INVALID,
                "Backup-Skip-Token ist unbekannt.",
                Some("Neues Skip-Token ueber POST /api/v1/backup/skip-gate anfordern.".into()),
                StatusCode::FORBIDDEN,
            ));
        };

        if consumed != 0 {
            return Err(RunnerError::coded(
                MIG_BACKUP_SKIP_INVALID,
                "Backup-Skip-Token wurde bereits verbraucht (Einmal-Token).",
                Some("Fuer einen neuen Lauf ein neues Skip-Token anfordern.".into()),
                StatusCode::FORBIDDEN,
            ));
        }

        let expires_at = DateTime::parse_from_rfc3339(&expires_str)
            .map(|dt| dt.with_timezone(&Utc))
            .map_err(|e| RunnerError::Database(format!("Ungueltiges expires_at: {e}")))?;

        if now >= expires_at {
            return Err(RunnerError::coded(
                MIG_BACKUP_SKIP_INVALID,
                "Backup-Skip-Token ist abgelaufen.",
                Some("Neues zeitbegrenztes Skip-Token anfordern.".into()),
                StatusCode::FORBIDDEN,
            ));
        }

        if stored_sess != session_id {
            return Err(RunnerError::coded(
                MIG_BACKUP_SKIP_INVALID,
                "Backup-Skip-Token gehoert zu einer anderen Benutzersitzung.",
                Some("Skip-Token in derselben authentifizierten Sitzung anfordern.".into()),
                StatusCode::FORBIDDEN,
            ));
        }

        if stored_digest != plan_digest {
            return Err(RunnerError::coded(
                MIG_BACKUP_SKIP_INVALID,
                "Backup-Skip-Token passt nicht zum aktuellen Plan-Digest (Plan wurde geaendert).",
                Some("Aktuellen Plan pruefen und neues Skip-Token fuer den aktuellen Plan-Digest ausstellen.".into()),
                StatusCode::FORBIDDEN,
            ));
        }

        let stored_vms: Vec<String> = serde_json::from_str(&vm_ids_json)?;
        if stored_vms != sorted_vm_ids {
            return Err(RunnerError::coded(
                MIG_BACKUP_SKIP_INVALID,
                "Backup-Skip-Token passt nicht zur ausgewaehlten VM-Liste.",
                Some("Neues Skip-Token fuer exakt die ausgewaehlten VMs anfordern.".into()),
                StatusCode::FORBIDDEN,
            ));
        }

        let updated = tx.execute(
            "UPDATE backup_skip_tokens SET consumed = 1, consumed_at = ?1
             WHERE token_id = ?2 AND consumed = 0",
            params![now.to_rfc3339(), token_id],
        )?;
        if updated != 1 {
            return Err(RunnerError::coded(
                MIG_BACKUP_SKIP_INVALID,
                "Backup-Skip-Token konnte nicht exklusiv verbraucht werden.",
                None,
                StatusCode::CONFLICT,
            ));
        }

        tx.commit()?;
        Ok(ConsumedSkipToken {
            token_id,
            reason,
            plan_digest: stored_digest,
            vm_ids: stored_vms,
        })
    }

    /// Prueft read-only (ohne Verbrauch), ob ein Backup-Skip-Token fuer Session, Plan-Digest
    /// und sortierte VM-IDs zum Zeitpunkt `now` gueltig ist (z.B. fuer Dry-Run).
    pub fn peek_backup_skip_token_valid(
        &self,
        token_hash: &str,
        session_id: &str,
        plan_digest: &str,
        sorted_vm_ids: &[String],
        now: DateTime<Utc>,
    ) -> Result<bool, RunnerError> {
        let conn = self.conn.lock().expect("state db lock poisoned");
        #[allow(clippy::type_complexity)]
        let row: Option<(String, String, String, String, i64)> = conn
            .query_row(
                "SELECT session_id, plan_digest, vm_ids_json, expires_at, consumed
                 FROM backup_skip_tokens WHERE token_hash = ?1",
                params![token_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;

        let Some((stored_sess, stored_digest, vm_ids_json, expires_str, consumed)) = row else {
            return Ok(false);
        };
        if consumed != 0 || stored_sess != session_id || stored_digest != plan_digest {
            return Ok(false);
        }
        let expires_at = DateTime::parse_from_rfc3339(&expires_str)
            .map(|dt| dt.with_timezone(&Utc))
            .map_err(|e| RunnerError::Database(format!("Ungueltiges expires_at: {e}")))?;
        if now >= expires_at {
            return Ok(false);
        }
        let stored_vms: Vec<String> = serde_json::from_str(&vm_ids_json)?;
        Ok(stored_vms == sorted_vm_ids)
    }

    // ------------------------------------------------------------------------
    // Audit Log
    // ------------------------------------------------------------------------

    pub fn append_audit(
        &self,
        actor_session: Option<&str>,
        action: &str,
        object_id: Option<&str>,
        outcome: &str,
        details_json: Option<&str>,
    ) -> Result<(), RunnerError> {
        let now = Utc::now().to_rfc3339();
        let redacted_details = details_json.map(redact_sensitive);
        let conn = self.conn.lock().expect("state db lock poisoned");
        conn.execute(
            "INSERT INTO audit_log (actor_session, action, object_id, outcome, details_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                actor_session,
                action,
                object_id,
                outcome,
                redacted_details,
                now
            ],
        )?;
        Ok(())
    }

    pub fn list_audit(&self, limit: usize) -> Result<Vec<AuditLogRecord>, RunnerError> {
        let conn = self.conn.lock().expect("state db lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, actor_session, action, object_id, outcome, details_json, created_at
             FROM audit_log ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit.min(5000) as i64], |r| {
                Ok(AuditLogRecord {
                    id: r.get(0)?,
                    actor_session: r.get(1)?,
                    action: r.get(2)?,
                    object_id: r.get(3)?,
                    outcome: r.get(4)?,
                    details_json: r.get(5)?,
                    created_at: r.get(6)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}
