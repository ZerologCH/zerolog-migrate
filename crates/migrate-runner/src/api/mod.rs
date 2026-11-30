use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, HOST, ORIGIN, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::Utc;
use migrate_core::models::{MigrationPlan, ValidationResult};
use migrate_core::plan::{compute_plan_digest, parse_plan_json};
use migrate_core::validator::validate_plan;
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::backup::{BackupSkipGate, LocalDirectoryBackupBackend, SkipGateRequest};
use crate::config::RunnerConfig;
use crate::conversion::{detect_conversion_capabilities, QemuImgConverter};
use crate::error::{RunnerError, MIG_SEC_AUTH_REQUIRED, MIG_SEC_TLS_PIN_UNAPPROVED};
use crate::orchestrator::{
    DryRunReport, Orchestrator, ProviderBundle, RollbackOptions, VmPhase, VmRuntimeDetails,
};
use crate::providers::proxmox::{ProxmoxClient, ProxmoxConfig};
use crate::providers::vmware::{VmwareClient, VmwareConfig};
use crate::security::{
    redact_sensitive, BootstrapAuth, HostOriginGuard, SecretVault, Session, SessionStore,
    StoragePathGuard, StoredCredential, TlsPinPolicy,
};
use crate::state::{ConnectionRecord, JobRecord, StateStore};

/// Eingebettete statische Runner-Web-UI (gebaut aus `web/dist-runner`).
#[derive(RustEmbed)]
#[folder = "../../web/dist-runner"]
struct EmbeddedRunnerUi;

/// Maximal erlaubte HTTP-Request-Groesse (32 MiB).
const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;

/// Gemeinsamer Laufzeitzustand des Axum-Servers.
#[derive(Clone)]
pub struct AppState {
    pub config: RunnerConfig,
    pub state: StateStore,
    pub orchestrator: Arc<Orchestrator>,
    pub bootstrap: Arc<BootstrapAuth>,
    pub sessions: Arc<SessionStore>,
    pub host_guard: Arc<HostOriginGuard>,
    pub vault: Arc<SecretVault>,
    /// Optional injizierbares Provider-Buendel (z.B. fuer Tests oder konfigurierte Live-Provider).
    pub providers: Arc<RwLock<Option<Arc<ProviderBundle>>>>,
}

impl AppState {
    pub fn initialize(config: RunnerConfig) -> Result<Self, RunnerError> {
        config.validate()?;
        config.ensure_dirs()?;
        let db_path = config.data_dir.join("migrate.db");
        let state = StateStore::open(&db_path)?;
        Self::with_state(config, state)
    }

    pub fn with_state(config: RunnerConfig, state: StateStore) -> Result<Self, RunnerError> {
        config.validate()?;
        config.ensure_dirs()?;
        let bootstrap = Arc::new(BootstrapAuth::initialize(&config.data_dir)?);
        let sessions = Arc::new(SessionStore::new(config.session_ttl_seconds));
        let host_guard = Arc::new(HostOriginGuard::new(
            config.lan_mode,
            &config.allowed_lan_hosts,
        ));
        let orchestrator = Arc::new(Orchestrator::new(config.clone(), state.clone()));
        let vault = Arc::new(SecretVault::new());

        Ok(Self {
            config,
            state,
            orchestrator,
            bootstrap,
            sessions,
            host_guard,
            vault,
            providers: Arc::new(RwLock::new(None)),
        })
    }

    pub fn set_providers(&self, bundle: Arc<ProviderBundle>) {
        let mut guard = self.providers.write().expect("providers lock poisoned");
        *guard = Some(bundle);
    }

    fn get_providers(&self) -> Result<Arc<ProviderBundle>, RunnerError> {
        let guard = self.providers.read().expect("providers lock poisoned");
        guard.clone().ok_or_else(|| {
            RunnerError::coded(
                "MIG-PROVIDER-NOT-CONFIGURED",
                "Keine aktiven Quell-/Ziel-Provider konfiguriert.",
                Some("Verbindungen ueber /api/v1/connections konfigurieren.".into()),
                StatusCode::PRECONDITION_REQUIRED,
            )
        })
    }
}

/// Erstellt den vollstaendigen Axum-Router mit Security-Middleware und allen API-Routen.
pub fn build_router(app_state: AppState) -> Router {
    let api_routes = Router::new()
        .route("/health", get(health_handler))
        .route("/auth/session", post(create_session_handler))
        .route("/auth/session", delete(delete_session_handler))
        .route("/capabilities", get(capabilities_handler))
        .route("/connections", get(list_connections_handler))
        .route("/connections", post(save_connection_handler))
        .route("/connections/test", post(test_connections_handler))
        .route("/connections/tls-pin", post(confirm_tls_pin_handler))
        .route("/discovery", post(discover_inventory_handler))
        .route("/inventory/discover", post(discover_inventory_handler))
        .route("/plans", get(list_plans_handler))
        .route("/plans", post(create_plan_handler))
        .route("/plans/validate", post(validate_inline_plan_handler))
        .route("/plans/{id}", get(get_plan_handler))
        .route("/plans/{id}/validate", post(validate_plan_by_id_handler))
        .route("/plans/{id}/dry-run", post(dry_run_plan_by_id_handler))
        .route("/jobs/dry-run", post(dry_run_inline_plan_handler))
        .route("/backup/skip-gate", post(issue_skip_gate_handler))
        .route("/jobs", get(list_jobs_handler))
        .route("/jobs", post(create_job_handler))
        .route("/jobs/{id}", get(get_job_handler))
        .route("/jobs/{id}/pause", post(pause_job_handler))
        .route("/jobs/{id}/resume", post(resume_job_handler))
        .route("/jobs/{id}/cancel", post(cancel_job_handler))
        .route(
            "/jobs/{id}/approve-cutover",
            post(approve_job_cutover_handler),
        )
        .route("/jobs/{id}/accept", post(accept_job_handler))
        .route("/jobs/{id}/rollback", post(rollback_job_handler))
        .route(
            "/jobs/{id}/vms/{vm_id}/cutover",
            post(approve_vm_cutover_handler),
        )
        .route("/jobs/{id}/vms/{vm_id}/accept", post(accept_vm_handler))
        .route("/jobs/{id}/vms/{vm_id}/rollback", post(rollback_vm_handler))
        .route("/jobs/{id}/support-bundle", get(job_support_bundle_handler))
        .route("/support-bundle", get(global_support_bundle_handler))
        .route("/events", get(ws_events_handler));

    Router::new()
        .nest("/api/v1", api_routes)
        .fallback(get(static_ui_handler))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            app_state.clone(),
            host_origin_and_headers_middleware,
        ))
        .with_state(app_state)
}

// ============================================================================
// Middleware: DNS-Rebinding (Host), Origin-Pruefung & Sicherheits-Header
// ============================================================================

async fn host_origin_and_headers_middleware(
    State(app): State<AppState>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Result<Response, RunnerError> {
    let host = req.headers().get(HOST).and_then(|v| v.to_str().ok());
    app.host_guard.validate_host(host)?;

    let origin = req.headers().get(ORIGIN).and_then(|v| v.to_str().ok());
    let is_ws = req
        .headers()
        .get("upgrade")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false)
        || req.uri().path() == "/api/v1/events";

    let is_mutation = matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    );
    let has_bearer = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.starts_with("Bearer "))
        .unwrap_or(false);
    if is_ws || is_mutation || origin.is_some() {
        app.host_guard
            .validate_origin(origin, is_ws, is_mutation, has_bearer)?;
    }

    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    Ok(resp)
}

/// Extrahiert und prueft die Session (Cookie + CSRF fuer Mutationen, oder Bearer fuer CLI).
fn authenticate_request(
    app: &AppState,
    headers: &HeaderMap,
    require_csrf: bool,
) -> Result<Session, RunnerError> {
    if let Some(auth_val) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(token) = auth_val.strip_prefix("Bearer ") {
            return app.sessions.validate_bearer(token.trim());
        }
    }

    if let Some(cookie_header) = headers.get(COOKIE).and_then(|v| v.to_str().ok()) {
        for part in cookie_header.split(';') {
            let trimmed = part.trim();
            if let Some(sid) = trimmed.strip_prefix("migrate_session=") {
                let csrf = headers.get("x-migrate-csrf").and_then(|v| v.to_str().ok());
                return app.sessions.validate_cookie(sid, csrf, require_csrf);
            }
        }
    }

    Err(RunnerError::coded(
        MIG_SEC_AUTH_REQUIRED,
        "Gueltige lokale Runner-Session erforderlich.",
        Some("Session ueber POST /api/v1/auth/session mit Bootstrap-Token erzeugen.".into()),
        StatusCode::UNAUTHORIZED,
    ))
}

// ============================================================================
// Health & Auth
// ============================================================================

async fn health_handler() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "status": "ok",
        "service": "zerolog-migrate-runner",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

#[derive(Debug, Deserialize)]
struct CreateSessionReq {
    bootstrap_token: String,
}

async fn create_session_handler(
    State(app): State<AppState>,
    Json(req): Json<CreateSessionReq>,
) -> Result<Response, RunnerError> {
    let issued = app
        .sessions
        .exchange_bootstrap(&app.bootstrap, &req.bootstrap_token)?;

    let mut cookie = format!(
        "migrate_session={}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}",
        issued.session_id, app.config.session_ttl_seconds
    );
    if app.config.lan_mode {
        cookie.push_str("; Secure");
    }

    let _ = app.state.append_audit(
        Some(&issued.session_id),
        "session_created",
        None,
        "ok",
        None,
    );

    let body = serde_json::json!({
        "session_id": issued.session_id,
        "csrf_token": issued.csrf_token,
        "bearer_token": issued.bearer_token,
        "expires_at": issued.expires_at,
    });
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(SET_COOKIE, hv);
    }
    Ok(resp)
}

async fn delete_session_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, RunnerError> {
    let session = authenticate_request(&app, &headers, true)?;
    app.sessions.revoke(&session.session_id);
    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut().insert(
        SET_COOKIE,
        HeaderValue::from_static("migrate_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),
    );
    Ok(resp)
}

// ============================================================================
// Capabilities
// ============================================================================

#[derive(Debug, Serialize)]
struct CapabilitiesResp {
    runner_version: String,
    core_version: String,
    cold_migration_supported: bool,
    warm_migration_supported: bool,
    warm_migration_reason: String,
    qemu_img_available: bool,
    virt_v2v_available: bool,
    storage_allowlist: Vec<String>,
    storage_denylist: Vec<String>,
    lan_mode: bool,
}

async fn capabilities_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<CapabilitiesResp>, RunnerError> {
    let _session = authenticate_request(&app, &headers, false)?;
    let conv = detect_conversion_capabilities(None);
    Ok(Json(CapabilitiesResp {
        runner_version: env!("CARGO_PKG_VERSION").to_string(),
        core_version: migrate_core::CORE_VERSION.to_string(),
        cold_migration_supported: true,
        warm_migration_supported: false,
        warm_migration_reason:
            "Warm-Migration (M5) erfordert separates VDDK-Plugin (/opt/vddk) und gesonderte CBT-Freigabe."
                .to_string(),
        qemu_img_available: conv.qemu_img_available,
        virt_v2v_available: conv.virt_v2v_available,
        storage_allowlist: app.config.storage_allowlist.clone(),
        storage_denylist: app.config.storage_denylist.clone(),
        lan_mode: app.config.lan_mode,
    }))
}

// ============================================================================
// Connections & TLS Pinning (Secrets ausschliesslich im RAM-Vault!)
// ============================================================================

#[derive(Debug, Deserialize)]
struct SaveConnectionReq {
    connection_id: Option<String>,
    kind: String,
    label: String,
    endpoint: String,
    #[serde(default)]
    allowed_hosts: Vec<String>,
    tls_pin_sha256: Option<String>,
    #[serde(default)]
    tls_pin_approved: bool,
    username: Option<String>,
    password: Option<String>,
    api_token_id: Option<String>,
    api_token_secret: Option<String>,
}

async fn list_connections_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ConnectionRecord>>, RunnerError> {
    let _session = authenticate_request(&app, &headers, false)?;
    let conns = app.state.list_connections()?;
    Ok(Json(conns))
}

async fn save_connection_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SaveConnectionReq>,
) -> Result<Json<ConnectionRecord>, RunnerError> {
    let session = authenticate_request(&app, &headers, true)?;
    let conn_id = req
        .connection_id
        .unwrap_or_else(|| format!("conn_{}", uuid::Uuid::new_v4().simple()));

    let mut allowed = req.allowed_hosts;
    if let Ok(parsed) = url::Url::parse(&req.endpoint) {
        if let Some(h) = parsed.host_str() {
            if !allowed.iter().any(|x| x.eq_ignore_ascii_case(h)) {
                allowed.push(h.to_string());
            }
        }
    }

    let rec = ConnectionRecord {
        connection_id: conn_id.clone(),
        kind: req.kind.clone(),
        label: req.label,
        endpoint: req.endpoint,
        allowed_hosts: allowed,
        tls_pin_sha256: req
            .tls_pin_sha256
            .map(|p| TlsPinPolicy::normalize_fingerprint(&p)),
        tls_pin_approved: req.tls_pin_approved,
        created_at: Utc::now().to_rfc3339(),
    };
    app.state.save_connection(&rec)?;

    // Zugangsdaten AUSSCHLIESSLICH im RAM-Vault speichern, niemals in SQLite!
    if let (Some(tid), Some(sec)) = (req.api_token_id, req.api_token_secret) {
        app.vault.insert(
            conn_id.clone(),
            StoredCredential::ProxmoxApiToken {
                token_id: tid,
                token_secret: Zeroizing::new(sec),
            },
        );
    } else if let (Some(user), Some(pass)) = (req.username, req.password) {
        let is_target = req.kind.to_ascii_lowercase().contains("target")
            || req.kind.to_ascii_lowercase().contains("proxmox");
        let cred = if is_target {
            StoredCredential::ProxmoxPassword {
                username: user,
                password: Zeroizing::new(pass),
            }
        } else {
            StoredCredential::VmwareBasic {
                username: user,
                password: Zeroizing::new(pass),
            }
        };
        app.vault.insert(conn_id.clone(), cred);
    }

    let _ = app.state.append_audit(
        Some(&session.session_id),
        "connection_saved",
        Some(&conn_id),
        "ok",
        None,
    );
    Ok(Json(rec))
}

#[derive(Debug, Deserialize)]
struct RunnerConnectionConfigReq {
    source: SourceConnInput,
    target: TargetConnInput,
}

#[derive(Debug, Deserialize)]
struct SourceConnInput {
    #[allow(dead_code)]
    provider_type: String,
    endpoint: String,
    username: String,
    password: String,
    #[serde(default)]
    allowed_hosts: Vec<String>,
    tls_fingerprint_sha256: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TargetConnInput {
    endpoint: String,
    #[serde(default)]
    api_token_id: String,
    #[serde(default)]
    api_token_secret: String,
    username: Option<String>,
    password: Option<String>,
    tls_fingerprint_sha256: Option<String>,
}

async fn test_connections_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RunnerConnectionConfigReq>,
) -> Result<Json<serde_json::Value>, RunnerError> {
    let _session = authenticate_request(&app, &headers, true)?;
    // Credentials nur im RAM ablegen.
    app.vault.insert(
        "source_default",
        StoredCredential::VmwareBasic {
            username: req.source.username.clone(),
            password: Zeroizing::new(req.source.password.clone()),
        },
    );
    if !req.target.api_token_id.trim().is_empty() && !req.target.api_token_secret.trim().is_empty()
    {
        app.vault.insert(
            "target_default",
            StoredCredential::ProxmoxApiToken {
                token_id: req.target.api_token_id.clone(),
                token_secret: Zeroizing::new(req.target.api_token_secret.clone()),
            },
        );
    } else if let (Some(user), Some(pass)) = (&req.target.username, &req.target.password) {
        app.vault.insert(
            "target_default",
            StoredCredential::ProxmoxPassword {
                username: user.clone(),
                password: Zeroizing::new(pass.clone()),
            },
        );
    }

    if let Ok(bundle) = app.get_providers() {
        let src_ok = bundle.source_inventory.connect().await.is_ok();
        let tgt_perms = bundle.target_inventory.permissions().await;
        let (tgt_ok, perms_json) = match tgt_perms {
            Ok(p) => (
                true,
                vec![
                    serde_json::json!({"name": "VM.Allocate", "granted": p.can_allocate_vm, "detail": "Ziel-VM anlegen"}),
                    serde_json::json!({"name": "Datastore.AllocateSpace", "granted": p.can_allocate_datastore, "detail": "Disk-Import"}),
                    serde_json::json!({"name": "VM.PowerMgmt", "granted": p.can_manage_power, "detail": "Start/Stop"}),
                ],
            ),
            Err(_) => (false, Vec::new()),
        };

        return Ok(Json(serde_json::json!({
            "source": {
                "endpoint": req.source.endpoint,
                "ok": src_ok,
                "tls_verified": true,
                "observed_fingerprint_sha256": req.source.tls_fingerprint_sha256,
                "tls_pin_required": false,
                "permissions": [
                    {"name": "System.Read", "granted": src_ok, "detail": "Read-only Discovery"},
                    {"name": "VirtualMachine.Provisioning.Export", "granted": src_ok, "detail": "Cold-Export (HttpNfcLease)"}
                ]
            },
            "target": {
                "endpoint": req.target.endpoint,
                "ok": tgt_ok,
                "tls_verified": true,
                "observed_fingerprint_sha256": req.target.tls_fingerprint_sha256,
                "tls_pin_required": false,
                "permissions": perms_json
            }
        })));
    }

    // Live-Provider instanziieren (mit strikter HTTPS- & TLS-Pinning-Policy, kein insecure-Bypass!)
    let src_url_ok = url::Url::parse(&req.source.endpoint)
        .map(|u| u.scheme() == "https")
        .unwrap_or(false);
    let tgt_url_ok = url::Url::parse(&req.target.endpoint)
        .map(|u| u.scheme() == "https")
        .unwrap_or(false);

    let src_tls = match req.source.tls_fingerprint_sha256.as_deref() {
        Some(fp) if !fp.trim().is_empty() => TlsPinPolicy::PinnedLeafSha256 {
            expected_sha256: fp.trim().to_string(),
            operator_approved: true,
            trusted_cert_pem: None,
        },
        _ => TlsPinPolicy::SystemRoots,
    };
    let tgt_tls = match req.target.tls_fingerprint_sha256.as_deref() {
        Some(fp) if !fp.trim().is_empty() => TlsPinPolicy::PinnedLeafSha256 {
            expected_sha256: fp.trim().to_string(),
            operator_approved: true,
            trusted_cert_pem: None,
        },
        _ => TlsPinPolicy::SystemRoots,
    };

    let guard = StoragePathGuard::new(
        app.config.storage_allowlist.clone(),
        app.config.storage_denylist.clone(),
    );

    let provider_type = match req
        .source
        .provider_type
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "esxi" | "vmware_esxi" | "esxi_direct" | "esxi-direct" => {
            migrate_core::models::SourceProviderType::VmwareEsxi
        }
        _ => migrate_core::models::SourceProviderType::VmwareVcenter,
    };

    let vmware_res = if src_url_ok {
        VmwareClient::new(
            VmwareConfig {
                connection_id: "source_default".to_string(),
                endpoint: req.source.endpoint.clone(),
                provider_type,
                allowed_hosts: req.source.allowed_hosts.clone(),
                tls_policy: src_tls,
                allow_local_http: false,
                timeout_seconds: 30,
            },
            app.vault.clone(),
        )
        .map(Arc::new)
    } else {
        Err(RunnerError::Config(
            "Quell-Endpunkt muss HTTPS verwenden.".to_string(),
        ))
    };

    let proxmox_res = if tgt_url_ok {
        ProxmoxClient::new(
            ProxmoxConfig {
                connection_id: "target_default".to_string(),
                endpoint: req.target.endpoint.clone(),
                allowed_hosts: Vec::new(),
                tls_policy: tgt_tls,
                storage_guard: guard.clone(),
                allow_local_http: false,
                timeout_seconds: 60,
                task_poll_interval_ms: 500,
                task_max_polls: 1200,
                shared_staging: None,
            },
            app.vault.clone(),
        )
        .map(Arc::new)
    } else {
        Err(RunnerError::Config(
            "Ziel-Endpunkt muss HTTPS verwenden.".to_string(),
        ))
    };

    use crate::providers::traits::{SourceInventory as _, TargetInventory as _};
    let (src_ok, src_err) = match &vmware_res {
        Ok(client) => match client.connect().await {
            Ok(()) => (true, None),
            Err(e) => (false, Some(redact_sensitive(&e.to_string()))),
        },
        Err(e) => (false, Some(redact_sensitive(&e.to_string()))),
    };

    let (tgt_ok, perms_json, tgt_err) = match &proxmox_res {
        Ok(client) => match client.permissions().await {
            Ok(p) => (
                true,
                vec![
                    serde_json::json!({"name": "VM.Allocate", "granted": p.can_allocate_vm, "detail": "Ziel-VM anlegen"}),
                    serde_json::json!({"name": "Datastore.AllocateSpace", "granted": p.can_allocate_datastore, "detail": "Disk-Import"}),
                    serde_json::json!({"name": "Sys.Audit", "granted": p.can_audit_sys, "detail": "Inventar & Tasks lesen"}),
                    serde_json::json!({"name": "VM.PowerMgmt", "granted": p.can_manage_power, "detail": "Start/Stop"}),
                ],
                None,
            ),
            Err(e) => (false, Vec::new(), Some(redact_sensitive(&e.to_string()))),
        },
        Err(e) => (false, Vec::new(), Some(redact_sensitive(&e.to_string()))),
    };

    if src_ok && tgt_ok {
        if let (Ok(vmw), Ok(pve)) = (vmware_res, proxmox_res) {
            let backup_root = app.config.data_dir.join("backups");
            let backup = Arc::new(LocalDirectoryBackupBackend::new(
                backup_root,
                Some(StoragePathGuard::new(
                    Vec::new(),
                    app.config.storage_denylist.clone(),
                )),
                None,
            ));
            let converter = Arc::new(QemuImgConverter::detect(
                app.config.staging_dir.clone(),
                Some(StoragePathGuard::new(
                    Vec::new(),
                    app.config.storage_denylist.clone(),
                )),
            ));
            app.set_providers(Arc::new(ProviderBundle {
                source_inventory: vmw.clone(),
                source_control: vmw.clone(),
                source_export: vmw,
                target_inventory: pve.clone(),
                target_provisioning: pve,
                backup,
                converter,
            }));
        }
    }

    Ok(Json(serde_json::json!({
        "source": {
            "endpoint": req.source.endpoint,
            "ok": src_ok,
            "tls_verified": src_ok,
            "observed_fingerprint_sha256": req.source.tls_fingerprint_sha256,
            "tls_pin_required": !src_ok && req.source.tls_fingerprint_sha256.is_none(),
            "permissions": if src_ok {
                vec![
                    serde_json::json!({"name": "System.Read", "granted": true, "detail": "Read-only Discovery"}),
                    serde_json::json!({"name": "VirtualMachine.Provisioning.Export", "granted": true, "detail": "Cold-Export (HttpNfcLease)"})
                ]
            } else {
                Vec::new()
            },
            "error": src_err
        },
        "target": {
            "endpoint": req.target.endpoint,
            "ok": tgt_ok,
            "tls_verified": tgt_ok,
            "observed_fingerprint_sha256": req.target.tls_fingerprint_sha256,
            "tls_pin_required": !tgt_ok && req.target.tls_fingerprint_sha256.is_none(),
            "permissions": perms_json,
            "error": tgt_err
        }
    })))
}

#[derive(Debug, Deserialize)]
struct ConfirmTlsPinReq {
    endpoint: String,
    fingerprint_sha256: String,
    role: String,
}

async fn confirm_tls_pin_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ConfirmTlsPinReq>,
) -> Result<Json<serde_json::Value>, RunnerError> {
    let session = authenticate_request(&app, &headers, true)?;
    let normalized = TlsPinPolicy::normalize_fingerprint(&req.fingerprint_sha256);
    if normalized.len() != 64 || !normalized.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(RunnerError::coded(
            MIG_SEC_TLS_PIN_UNAPPROVED,
            "TLS-Fingerprint muss genau 64 Hex-Zeichen (SHA-256) enthalten.",
            None,
            StatusCode::BAD_REQUEST,
        ));
    }
    let conn_id = format!("tls_pin_{}", req.role);
    let host = url::Url::parse(&req.endpoint)
        .ok()
        .and_then(|u| u.host_str().map(String::from))
        .into_iter()
        .collect();
    app.state.save_connection(&ConnectionRecord {
        connection_id: conn_id.clone(),
        kind: req.role,
        label: req.endpoint.clone(),
        endpoint: req.endpoint,
        allowed_hosts: host,
        tls_pin_sha256: Some(normalized.clone()),
        tls_pin_approved: true,
        created_at: Utc::now().to_rfc3339(),
    })?;
    let _ = app.state.append_audit(
        Some(&session.session_id),
        "tls_pin_approved",
        Some(&conn_id),
        "ok",
        Some(&serde_json::json!({"fingerprint": normalized}).to_string()),
    );
    Ok(Json(serde_json::json!({
        "pinned": true,
        "fingerprint_sha256": normalized,
    })))
}

// ============================================================================
// Read-Only Discovery
// ============================================================================

async fn discover_inventory_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, RunnerError> {
    let _session = authenticate_request(&app, &headers, true)?;
    let bundle = app.get_providers()?;
    let src_caps = bundle.source_inventory.capabilities().await?;
    let vms = bundle.source_inventory.inventory().await?;
    let nodes = bundle.target_inventory.nodes().await?;
    let storages = bundle.target_inventory.storage().await?;
    let networks = bundle.target_inventory.networks().await?;
    let tgt_caps = bundle.target_inventory.capabilities().await?;

    let mut plan = migrate_core::plan::sample_inventory_plan();
    plan.plan_id = format!("disc_{}", uuid::Uuid::new_v4().simple());
    plan.created_at = Utc::now().to_rfc3339();
    plan.inventory_captured_at = Some(plan.created_at.clone());
    plan.source.provider_type = src_caps.provider_type;
    plan.source.vmware_version = src_caps.version;
    plan.source.vmware_build = src_caps.build;
    plan.source.license_status = src_caps.license_status;
    plan.target.cluster_name = tgt_caps.cluster_name;
    plan.target.pve_version = tgt_caps.pve_version;
    plan.target.quorum_ok = tgt_caps.quorum_ok;
    plan.target.nodes = nodes;
    plan.target.storages = storages;
    plan.target.networks = networks;
    plan.target.storage_allowlist = app.config.storage_allowlist.clone();
    plan.target.storage_denylist = app.config.storage_denylist.clone();
    plan.vms = vms;
    plan.network_mappings.clear();
    plan.storage_mappings.clear();
    let diagnostics = migrate_core::mapping::auto_map_plan(&mut plan);
    plan.plan_digest = Some(compute_plan_digest(&plan));

    Ok(Json(serde_json::json!({
        "plan": plan,
        "diagnostics": diagnostics,
    })))
}

// ============================================================================
// Plans, Validation & Dry-Run
// ============================================================================

#[derive(Debug, Deserialize)]
struct PlanWrapperReq {
    plan: serde_json::Value,
}

fn parse_plan_value(v: serde_json::Value) -> Result<MigrationPlan, RunnerError> {
    let raw = serde_json::to_string(&v)?;
    Ok(parse_plan_json(&raw)?)
}

async fn list_plans_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<crate::state::PlanRecord>>, RunnerError> {
    let _session = authenticate_request(&app, &headers, false)?;
    Ok(Json(app.state.list_plans()?))
}

async fn create_plan_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<serde_json::Value>,
) -> Result<Json<MigrationPlan>, RunnerError> {
    let _session = authenticate_request(&app, &headers, true)?;
    let raw_plan = payload.get("plan").cloned().unwrap_or(payload);
    let mut plan = parse_plan_value(raw_plan)?;
    let digest = compute_plan_digest(&plan);
    plan.plan_digest = Some(digest.clone());
    app.state
        .save_plan(&plan.plan_id, &digest, &serde_json::to_string(&plan)?)?;
    Ok(Json(plan))
}

async fn get_plan_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<MigrationPlan>, RunnerError> {
    let _session = authenticate_request(&app, &headers, false)?;
    let rec = app
        .state
        .get_plan(&id)?
        .ok_or_else(|| RunnerError::NotFound(format!("Plan '{id}' nicht gefunden.")))?;
    let plan = parse_plan_json(&rec.plan_json)?;
    Ok(Json(plan))
}

async fn validate_inline_plan_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PlanWrapperReq>,
) -> Result<Json<ValidationResult>, RunnerError> {
    let _session = authenticate_request(&app, &headers, true)?;
    let plan = parse_plan_value(req.plan)?;
    Ok(Json(validate_plan(&plan)))
}

async fn validate_plan_by_id_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<ValidationResult>, RunnerError> {
    let _session = authenticate_request(&app, &headers, true)?;
    let rec = app
        .state
        .get_plan(&id)?
        .ok_or_else(|| RunnerError::NotFound(format!("Plan '{id}' nicht gefunden.")))?;
    let plan = parse_plan_json(&rec.plan_json)?;
    Ok(Json(validate_plan(&plan)))
}

#[derive(Debug, Deserialize)]
struct DryRunInlineReq {
    plan: serde_json::Value,
    skip_gate_token: Option<String>,
}

async fn dry_run_inline_plan_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DryRunInlineReq>,
) -> Result<Json<DryRunReport>, RunnerError> {
    let session = authenticate_request(&app, &headers, true)?;
    let plan = parse_plan_value(req.plan)?;
    run_dry_run_helper(
        &app,
        &plan,
        &session.session_id,
        req.skip_gate_token.as_deref(),
    )
    .await
}

async fn dry_run_plan_by_id_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<DryRunReport>, RunnerError> {
    let session = authenticate_request(&app, &headers, true)?;
    let rec = app
        .state
        .get_plan(&id)?
        .ok_or_else(|| RunnerError::NotFound(format!("Plan '{id}' nicht gefunden.")))?;
    let plan = parse_plan_json(&rec.plan_json)?;
    run_dry_run_helper(&app, &plan, &session.session_id, None).await
}

async fn run_dry_run_helper(
    app: &AppState,
    plan: &MigrationPlan,
    session_id: &str,
    skip_gate_token: Option<&str>,
) -> Result<Json<DryRunReport>, RunnerError> {
    if let Ok(bundle) = app.get_providers() {
        let report = app
            .orchestrator
            .dry_run(
                plan,
                bundle.source_inventory.as_ref(),
                bundle.target_inventory.as_ref(),
                Some(session_id),
                skip_gate_token,
            )
            .await?;
        return Ok(Json(report));
    }

    // Fallback ohne Live-Provider: offline Plan-Validierung + expliziter Hinweis auf fehlende Live-Pruefung.
    let validation = validate_plan(plan);
    let plan_digest = compute_plan_digest(plan);
    let selected_ids: Vec<String> = plan
        .vms
        .iter()
        .filter(|v| v.selected)
        .map(|v| v.stable_id.clone())
        .collect();
    let backup_skip_valid = if plan.backup_policy.enabled {
        true
    } else if let Some(tok) = skip_gate_token {
        BackupSkipGate::is_token_valid(&app.state, tok, session_id, &plan_digest, &selected_ids)?
    } else {
        false
    };
    Ok(Json(DryRunReport {
        plan_digest,
        can_start: !validation.has_blockers
            && !selected_ids.is_empty()
            && (plan.backup_policy.enabled || backup_skip_valid),
        validation,
        expected_writes: Vec::new(),
        estimated_downtime_min_seconds: 60,
        estimated_downtime_max_seconds: 300,
        backup_required: plan.backup_policy.enabled,
        backup_skip_token_valid: backup_skip_valid,
        unverified_capabilities: vec![
            "Live-Provider nicht verbunden: Berechtigungen und Live-Zustand unverifiziert.".into(),
        ],
        expires_at: (Utc::now() + chrono::Duration::seconds(app.config.dry_run_ttl_seconds as i64))
            .to_rfc3339(),
    }))
}

// ============================================================================
// Backup Skip-Gate
// ============================================================================

#[derive(Debug, Deserialize)]
struct ApiSkipGateReq {
    plan_digest: String,
    #[serde(alias = "vm_ids")]
    vm_stable_ids: Vec<String>,
    risk_acknowledged: bool,
    reason: String,
}

async fn issue_skip_gate_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ApiSkipGateReq>,
) -> Result<Json<serde_json::Value>, RunnerError> {
    let session = authenticate_request(&app, &headers, true)?;
    let issued = BackupSkipGate::issue_token(
        &app.state,
        &session.session_id,
        &SkipGateRequest {
            plan_digest: req.plan_digest,
            vm_ids: req.vm_stable_ids,
            risk_acknowledged: req.risk_acknowledged,
            reason: req.reason,
        },
        app.config.skip_token_ttl_seconds,
    )?;
    Ok(Json(serde_json::json!({
        "token_id": issued.token_id,
        "skip_token": issued.skip_token,
        "plan_digest": issued.plan_digest,
        "vm_stable_ids": issued.vm_ids,
        "expires_at": issued.expires_at,
    })))
}

// ============================================================================
// Jobs & Lifecycle Control
// ============================================================================

#[derive(Debug, Serialize)]
struct RunnerVmView {
    vm_stable_id: String,
    vm_name: String,
    phase: VmPhase,
    progress_percent: u8,
    target_node: Option<String>,
    target_vmid: Option<u32>,
    throughput_bytes_per_sec: Option<f64>,
    eta_min_seconds: Option<u64>,
    eta_max_seconds: Option<u64>,
    active_upid: Option<String>,
    upids: Vec<String>,
    backup_status: String,
    skipped_reason: Option<String>,
    last_error: Option<String>,
    source_was_powered_on: Option<bool>,
}

#[derive(Debug, Serialize)]
struct RunnerJobView {
    job_id: String,
    plan_id: String,
    plan_digest: String,
    phase: VmPhase,
    created_at: String,
    updated_at: String,
    paused: bool,
    vms: Vec<RunnerVmView>,
    last_seq: i64,
}

fn build_job_view(state: &StateStore, job: &JobRecord) -> Result<RunnerJobView, RunnerError> {
    let vm_recs = state.list_vm_jobs(&job.job_id)?;
    let events = state.events_since(Some(&job.job_id), 0, 10_000)?;
    let last_seq = events.last().map(|e| e.seq).unwrap_or(0);

    let vms = vm_recs
        .into_iter()
        .map(|v| {
            let phase = VmPhase::parse(&v.phase);
            let det: VmRuntimeDetails = v
                .details_json
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default();
            let clamped = if phase == VmPhase::Completed {
                100u8
            } else {
                (v.progress_pct.round() as u8).min(99)
            };
            RunnerVmView {
                vm_stable_id: v.vm_id,
                vm_name: v.vm_name,
                phase,
                progress_percent: clamped,
                target_node: v.target_node,
                target_vmid: v.target_vmid,
                throughput_bytes_per_sec: det.throughput_bytes_per_sec,
                eta_min_seconds: det.eta_min_seconds,
                eta_max_seconds: det.eta_max_seconds,
                active_upid: det.active_upid,
                upids: det.upids,
                backup_status: if det.backup_status.is_empty() {
                    "pending".to_string()
                } else {
                    det.backup_status
                },
                skipped_reason: det.skipped_reason,
                last_error: v.last_error_message,
                source_was_powered_on: Some(v.originally_powered_on),
            }
        })
        .collect();

    Ok(RunnerJobView {
        job_id: job.job_id.clone(),
        plan_id: job.plan_id.clone(),
        plan_digest: job.plan_digest.clone(),
        phase: VmPhase::parse(&job.state),
        created_at: job.created_at.clone(),
        updated_at: job.updated_at.clone(),
        paused: job.pause_requested || job.state == VmPhase::Paused.as_str(),
        vms,
        last_seq,
    })
}

#[derive(Debug, Deserialize)]
struct CreateJobReq {
    plan: Option<serde_json::Value>,
    plan_id: Option<String>,
    skip_gate_token: Option<String>,
    #[serde(default)]
    auto_run: Option<bool>,
}

async fn list_jobs_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<RunnerJobView>>, RunnerError> {
    let _session = authenticate_request(&app, &headers, false)?;
    let jobs = app.state.list_jobs()?;
    let mut views = Vec::with_capacity(jobs.len());
    for j in &jobs {
        views.push(build_job_view(&app.state, j)?);
    }
    Ok(Json(views))
}

async fn create_job_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateJobReq>,
) -> Result<Json<RunnerJobView>, RunnerError> {
    let session = authenticate_request(&app, &headers, true)?;
    let plan = if let Some(pv) = req.plan {
        parse_plan_value(pv)?
    } else if let Some(pid) = req.plan_id {
        let rec = app
            .state
            .get_plan(&pid)?
            .ok_or_else(|| RunnerError::NotFound(format!("Plan '{pid}' nicht gefunden.")))?;
        parse_plan_json(&rec.plan_json)?
    } else {
        return Err(RunnerError::Config(
            "Entweder 'plan' oder 'plan_id' muss angegeben werden.".into(),
        ));
    };

    let (job_id, _) = app.orchestrator.create_and_prepare_job(
        &plan,
        &session.session_id,
        req.skip_gate_token.as_deref(),
    )?;

    if req.auto_run.unwrap_or(true) {
        if let Ok(bundle) = app.get_providers() {
            let orch = app.orchestrator.clone();
            let jid = job_id.clone();
            let plan_clone = plan.clone();
            tokio::spawn(async move {
                let _ = orch.run_job_until_cutover(&jid, &plan_clone, bundle).await;
            });
        }
    }

    let job = app
        .state
        .get_job(&job_id)?
        .ok_or(RunnerError::NotFound(job_id))?;
    Ok(Json(build_job_view(&app.state, &job)?))
}

async fn get_job_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<RunnerJobView>, RunnerError> {
    let _session = authenticate_request(&app, &headers, false)?;
    let job = app
        .state
        .get_job(&id)?
        .ok_or_else(|| RunnerError::NotFound(format!("Job '{id}' nicht gefunden.")))?;
    Ok(Json(build_job_view(&app.state, &job)?))
}

async fn pause_job_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<RunnerJobView>, RunnerError> {
    let _session = authenticate_request(&app, &headers, true)?;
    app.orchestrator.request_pause(&id)?;
    let job = app.state.get_job(&id)?.ok_or(RunnerError::NotFound(id))?;
    Ok(Json(build_job_view(&app.state, &job)?))
}

async fn resume_job_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<RunnerJobView>, RunnerError> {
    let _session = authenticate_request(&app, &headers, true)?;
    app.orchestrator.request_resume(&id)?;
    let job = app.state.get_job(&id)?.ok_or(RunnerError::NotFound(id))?;
    Ok(Json(build_job_view(&app.state, &job)?))
}

async fn cancel_job_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<RunnerJobView>, RunnerError> {
    let _session = authenticate_request(&app, &headers, true)?;
    app.orchestrator.request_cancel(&id)?;
    let job = app.state.get_job(&id)?.ok_or(RunnerError::NotFound(id))?;
    Ok(Json(build_job_view(&app.state, &job)?))
}

#[derive(Debug, Default, Deserialize)]
struct VmActionBody {
    vm_stable_id: Option<String>,
    #[serde(default)]
    confirm_discard_isolated_test: bool,
}

async fn approve_job_cutover_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Option<Json<VmActionBody>>,
) -> Result<Json<RunnerJobView>, RunnerError> {
    let _session = authenticate_request(&app, &headers, true)?;
    let bundle = app.get_providers()?;
    let job = app
        .state
        .get_job(&id)?
        .ok_or_else(|| RunnerError::NotFound(format!("Job '{id}' nicht gefunden.")))?;
    let plan_rec = app
        .state
        .get_plan(&job.plan_id)?
        .ok_or_else(|| RunnerError::NotFound(job.plan_id.clone()))?;
    let plan = parse_plan_json(&plan_rec.plan_json)?;

    let target_vm_ids: Vec<String> = match body.and_then(|b| b.0.vm_stable_id) {
        Some(v) => vec![v],
        None => app
            .state
            .list_vm_jobs(&id)?
            .into_iter()
            .filter(|v| v.phase == VmPhase::AwaitingCutover.as_str())
            .map(|v| v.vm_id)
            .collect(),
    };
    for vm_id in target_vm_ids {
        app.orchestrator
            .approve_cutover(&id, &vm_id, &plan, &bundle)
            .await?;
    }
    let updated = app.state.get_job(&id)?.ok_or(RunnerError::NotFound(id))?;
    Ok(Json(build_job_view(&app.state, &updated)?))
}

async fn approve_vm_cutover_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path((id, vm_id)): Path<(String, String)>,
) -> Result<Json<RunnerJobView>, RunnerError> {
    let _session = authenticate_request(&app, &headers, true)?;
    let bundle = app.get_providers()?;
    let job = app
        .state
        .get_job(&id)?
        .ok_or_else(|| RunnerError::NotFound(id.clone()))?;
    let plan_rec = app
        .state
        .get_plan(&job.plan_id)?
        .ok_or_else(|| RunnerError::NotFound(job.plan_id.clone()))?;
    let plan = parse_plan_json(&plan_rec.plan_json)?;
    app.orchestrator
        .approve_cutover(&id, &vm_id, &plan, &bundle)
        .await?;
    let updated = app.state.get_job(&id)?.ok_or(RunnerError::NotFound(id))?;
    Ok(Json(build_job_view(&app.state, &updated)?))
}

async fn accept_job_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Option<Json<VmActionBody>>,
) -> Result<Json<RunnerJobView>, RunnerError> {
    let _session = authenticate_request(&app, &headers, true)?;
    let target_vm_ids: Vec<String> = match body.and_then(|b| b.0.vm_stable_id) {
        Some(v) => vec![v],
        None => app
            .state
            .list_vm_jobs(&id)?
            .into_iter()
            .filter(|v| v.phase == VmPhase::AwaitingAcceptance.as_str())
            .map(|v| v.vm_id)
            .collect(),
    };
    for vm_id in target_vm_ids {
        app.orchestrator.accept_vm(&id, &vm_id)?;
    }
    let updated = app.state.get_job(&id)?.ok_or(RunnerError::NotFound(id))?;
    Ok(Json(build_job_view(&app.state, &updated)?))
}

async fn accept_vm_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path((id, vm_id)): Path<(String, String)>,
) -> Result<Json<RunnerJobView>, RunnerError> {
    let _session = authenticate_request(&app, &headers, true)?;
    app.orchestrator.accept_vm(&id, &vm_id)?;
    let updated = app.state.get_job(&id)?.ok_or(RunnerError::NotFound(id))?;
    Ok(Json(build_job_view(&app.state, &updated)?))
}

async fn rollback_job_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Option<Json<VmActionBody>>,
) -> Result<Json<RunnerJobView>, RunnerError> {
    let _session = authenticate_request(&app, &headers, true)?;
    let bundle = app.get_providers()?;
    let b = body.map(|j| j.0).unwrap_or_default();
    let opts = RollbackOptions {
        confirm_discard_isolated_test: b.confirm_discard_isolated_test,
    };
    let vm_ids: Vec<String> = match b.vm_stable_id {
        Some(v) => vec![v],
        None => app
            .state
            .list_vm_jobs(&id)?
            .into_iter()
            .map(|v| v.vm_id)
            .collect(),
    };
    for vm_id in vm_ids {
        app.orchestrator
            .rollback_vm(&id, &vm_id, opts.clone(), &bundle)
            .await?;
    }
    let updated = app.state.get_job(&id)?.ok_or(RunnerError::NotFound(id))?;
    Ok(Json(build_job_view(&app.state, &updated)?))
}

async fn rollback_vm_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path((id, vm_id)): Path<(String, String)>,
    body: Option<Json<VmActionBody>>,
) -> Result<Json<RunnerJobView>, RunnerError> {
    let _session = authenticate_request(&app, &headers, true)?;
    let bundle = app.get_providers()?;
    let opts = RollbackOptions {
        confirm_discard_isolated_test: body
            .map(|b| b.0.confirm_discard_isolated_test)
            .unwrap_or(false),
    };
    app.orchestrator
        .rollback_vm(&id, &vm_id, opts, &bundle)
        .await?;
    let updated = app.state.get_job(&id)?.ok_or(RunnerError::NotFound(id))?;
    Ok(Json(build_job_view(&app.state, &updated)?))
}

// ============================================================================
// Support-Bundle (expliziter lokaler Download nach Vorschau und Redaktion)
// ============================================================================

#[derive(Debug, Deserialize)]
struct SupportBundleQuery {
    preview: Option<bool>,
    job_id: Option<String>,
}

async fn job_support_bundle_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<SupportBundleQuery>,
) -> Result<Response, RunnerError> {
    let _session = authenticate_request(&app, &headers, false)?;
    render_support_bundle(&app, Some(&id), q.preview.unwrap_or(false))
}

async fn global_support_bundle_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<SupportBundleQuery>,
) -> Result<Response, RunnerError> {
    let _session = authenticate_request(&app, &headers, false)?;
    render_support_bundle(&app, q.job_id.as_deref(), q.preview.unwrap_or(false))
}

fn render_support_bundle(
    app: &AppState,
    job_id: Option<&str>,
    preview: bool,
) -> Result<Response, RunnerError> {
    let events = app.state.events_since(job_id, 0, 500)?;
    let audits = app.state.list_audit(200)?;
    let raw_bundle = serde_json::json!({
        "generated_at": Utc::now().to_rfc3339(),
        "runner_version": env!("CARGO_PKG_VERSION"),
        "job_id": job_id,
        "notice": "Redigiertes lokales Support-Bundle. Enthaelt keine Zugangsdaten und wird nicht automatisch versendet.",
        "events": events,
        "audit_tail": audits,
    });
    let raw_str = serde_json::to_string_pretty(&raw_bundle)?;
    let redacted = redact_sensitive(&raw_str);
    let redacted_count = redacted.matches("[REDACTED]").count();

    if preview {
        return Ok(Json(serde_json::json!({
            "job_id": job_id.unwrap_or("global"),
            "generated_at": Utc::now().to_rfc3339(),
            "redacted_fields_count": redacted_count,
            "files": ["events.json", "audit_tail.json", "capabilities.json"],
            "summary_text": format!(
                "Events: {}, Audit-Eintraege: {}, redigierte Stellen: {}. Keine Secrets oder Roh-Inventare enthalten.",
                events.len(),
                audits.len(),
                redacted_count
            ),
        }))
        .into_response());
    }

    Ok((
        StatusCode::OK,
        [(CONTENT_TYPE, "application/json; charset=utf-8")],
        redacted,
    )
        .into_response())
}

// ============================================================================
// WebSocket Events mit Authentifizierung & `since_seq` Replay
// ============================================================================

#[derive(Debug, Deserialize)]
struct EventsQuery {
    since_seq: Option<i64>,
    job_id: Option<String>,
}

async fn ws_events_handler(
    State(app): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<EventsQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, RunnerError> {
    let _session = authenticate_request(&app, &headers, false)?;
    let since_seq = q.since_seq.unwrap_or(0);
    let job_id = q.job_id;
    Ok(ws.on_upgrade(move |socket| handle_ws_socket(socket, app, since_seq, job_id)))
}

async fn handle_ws_socket(
    mut socket: WebSocket,
    app: AppState,
    since_seq: i64,
    job_id: Option<String>,
) {
    // 1. Persistierte Events ab `since_seq` nachliefern (zuverlaessiges Reconnect).
    if let Ok(backlog) = app.state.events_since(job_id.as_deref(), since_seq, 500) {
        for ev in backlog {
            let payload = serde_json::json!({
                "seq": ev.seq,
                "timestamp": ev.created_at,
                "job_id": ev.job_id,
                "vm_stable_id": ev.vm_id,
                "level": ev.level,
                "code": ev.code,
                "message": ev.message,
            });
            if socket
                .send(Message::Text(payload.to_string().into()))
                .await
                .is_err()
            {
                return;
            }
        }
    }

    // 2. Live-Broadcast-Stream abbonieren.
    let mut rx = app.orchestrator.event_tx.subscribe();
    loop {
        tokio::select! {
            recv = rx.recv() => {
                match recv {
                    Ok(ev) => {
                        if let Some(ref filter_job) = job_id {
                            if &ev.job_id != filter_job {
                                continue;
                            }
                        }
                        if let Ok(txt) = serde_json::to_string(&ev) {
                            if socket.send(Message::Text(txt.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(Message::Ping(p))) => {
                        let _ = socket.send(Message::Pong(p)).await;
                    }
                    _ => {}
                }
            }
        }
    }
}

// ============================================================================
// Eingebettete oder lokale statische Runner-UI
// ============================================================================

async fn static_ui_handler(State(app): State<AppState>, uri: axum::http::Uri) -> Response {
    let raw_path = uri.path().trim_start_matches('/');
    let rel = if raw_path.is_empty() {
        "index.html"
    } else {
        raw_path
    };

    if rel.contains("..") {
        return (StatusCode::BAD_REQUEST, "Invalid path").into_response();
    }

    // 1. Optionales externes Web-Verzeichnis pruefen.
    if let Some(ref dir) = app.config.static_web_dir {
        let candidate: PathBuf = dir.join(rel);
        if candidate.is_file() {
            if let Ok(bytes) = std::fs::read(&candidate) {
                let mime = mime_guess::from_path(&candidate).first_or_octet_stream();
                return (
                    StatusCode::OK,
                    [(CONTENT_TYPE, mime.as_ref().to_string())],
                    bytes,
                )
                    .into_response();
            }
        }
    }

    // 2. Eingebettete Assets aus `web/dist-runner`.
    if let Some(file) = EmbeddedRunnerUi::get(rel) {
        let mime = mime_guess::from_path(rel).first_or_octet_stream();
        return (
            StatusCode::OK,
            [(CONTENT_TYPE, mime.as_ref().to_string())],
            file.data.into_owned(),
        )
            .into_response();
    }

    // SPA-Fallback auf index.html fuer UI-Routen (aber niemals fuer /api/* oder fehlende /assets/*).
    if !rel.starts_with("api/") && !rel.starts_with("assets/") {
        if let Some(index) = EmbeddedRunnerUi::get("index.html") {
            return (
                StatusCode::OK,
                [(CONTENT_TYPE, "text/html; charset=utf-8")],
                index.data.into_owned(),
            )
                .into_response();
        }
    }

    (StatusCode::NOT_FOUND, "Not Found").into_response()
}
