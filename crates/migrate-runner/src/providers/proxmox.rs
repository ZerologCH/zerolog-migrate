use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::http::StatusCode;
use migrate_core::cluster::{
    HaAffinity, HaGroupSpec, HaResourceSpec, HaRuleSpec, HaRuleType, HaTranslation,
    HaTranslationMode, PlacementNode, PveHaState,
};
use migrate_core::models::{
    DiskFormat, TargetNetwork, TargetNode, TargetStorage, TargetStorageType,
};
use reqwest::Client;
use serde_json::Value;
use tokio::sync::{Mutex, RwLock};
use url::Url;
use zeroize::Zeroizing;

use crate::error::{
    RunnerError, MIG_SEC_SSRF_BLOCKED, MIG_TGT_TASK_FAILED, MIG_TGT_VMID_FOREIGN,
    MIG_WIN_VIRTIO_ACTIVATION_DUMMY_MISMATCH, MIG_WIN_VIRTIO_ACTIVATION_RECONFIG_FAILED,
};
use crate::providers::traits::{
    pve_volume_id, AttachDiskSpec, CreateVmSpec, DummyDiskRemoval, HaApplyAction, HaApplyOutcome,
    HaApplyReport, HaObjectKind, HaPermissionPreflight, HaSnapshot, HaVerifyReport, ImportDiskSpec,
    ImportedDiskResult, ObservedHaGroup, ObservedHaResource, ObservedHaRule,
    ObservedHaServiceStatus, PlacementStorageCapacity, TargetCapabilities, TargetClusterHa,
    TargetClusterNode, TargetClusterStatus, TargetInventory, TargetNicSpec, TargetPermissions,
    TargetPlacementInventory, TargetProvisioning, TargetTaskInfo, TargetTaskStatus,
    TargetVmRunState, VmConfigPatch, VmidCheckResult,
};
use crate::security::{
    validate_outbound_url, SecretVault, StoragePathGuard, StoredCredential, TlsPinPolicy,
};

/// Explizit konfiguriertes Shared-Staging (z.B. NFS/SMB-Share auf Runner und Proxmox-Nodes)
/// fuer PVE 6.x–9.x ohne `content=import` oder fuer grosse Disks ohne HTTP-Multipart-Upload.
#[derive(Debug, Clone)]
pub struct SharedStagingConfig {
    /// Lokaler Mount-Pfad auf dem Runner-Host (z.B. `/mnt/shared-staging`).
    pub local_dir: PathBuf,
    /// Entsprechender Pfad aus Sicht des Proxmox-Nodes (z.B. `/mnt/pve/shared-staging`).
    pub pve_path: String,
    /// Optionale PVE-Storage-ID dieses Shared-Storages (erforderlich fuer PVE 6.x Direktablage).
    pub storage_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ProxmoxConfig {
    pub connection_id: String,
    pub endpoint: String,
    pub allowed_hosts: Vec<String>,
    pub tls_policy: TlsPinPolicy,
    pub storage_guard: StoragePathGuard,
    pub allow_local_http: bool,
    pub timeout_seconds: u64,
    pub task_poll_interval_ms: u64,
    pub task_max_polls: u32,
    pub shared_staging: Option<SharedStagingConfig>,
}

/// Geparste Proxmox-VE-Version (`major.minor.patch`) zur Abwaerts- und Aufwaertskompatibilitaet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PveVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl PveVersion {
    pub fn parse(raw: &str) -> Option<Self> {
        let mut nums = raw
            .split(|c: char| !c.is_ascii_digit())
            .filter(|s| !s.is_empty())
            .filter_map(|s| s.parse::<u32>().ok());
        let major = nums.next()?;
        let minor = nums.next().unwrap_or(0);
        let patch = nums.next().unwrap_or(0);
        Some(Self {
            major,
            minor,
            patch,
        })
    }

    pub fn at_least(self, major: u32, minor: u32, patch: u32) -> bool {
        (self.major, self.minor, self.patch) >= (major, minor, patch)
    }
}

/// Versionsabhaengige API-Faehigkeiten fuer Proxmox VE 6.0 bis 9.x+.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PveFeatureProfile {
    pub version: Option<PveVersion>,
    pub supports_api_tokens: bool,
    pub supports_access_permissions: bool,
    pub supports_boot_order: bool,
    pub supports_tags: bool,
    pub supports_import_from: bool,
    pub supports_efidisk_4m: bool,
    pub supports_win11_and_tpm: bool,
    pub supports_x86_64_v2_cpu: bool,
    pub supports_sdn_vnets: bool,
    pub supports_import_content_upload: bool,
}

impl PveFeatureProfile {
    pub fn for_version(version: Option<PveVersion>) -> Self {
        match version {
            Some(v) => Self {
                version: Some(v),
                supports_api_tokens: v.at_least(6, 2, 0),
                supports_access_permissions: v.at_least(6, 2, 0),
                supports_boot_order: v.at_least(6, 3, 0),
                supports_tags: v.at_least(7, 0, 0),
                supports_import_from: v.at_least(7, 0, 0),
                supports_efidisk_4m: v.at_least(7, 0, 0),
                supports_win11_and_tpm: v.at_least(7, 1, 0),
                supports_x86_64_v2_cpu: v.at_least(8, 0, 0),
                supports_sdn_vnets: v.at_least(8, 1, 0),
                supports_import_content_upload: v.at_least(8, 3, 0),
            },
            // Unbekannte Version: moderne Defaults verwenden (kompatibel mit PVE 8.x/9.x & Stubs)
            None => Self {
                version: None,
                supports_api_tokens: true,
                supports_access_permissions: true,
                supports_boot_order: true,
                supports_tags: true,
                supports_import_from: true,
                supports_efidisk_4m: true,
                supports_win11_and_tpm: true,
                supports_x86_64_v2_cpu: true,
                supports_sdn_vnets: true,
                supports_import_content_upload: true,
            },
        }
    }
}

#[derive(Clone)]
struct PveTicketSession {
    ticket: Zeroizing<String>,
    csrf: Zeroizing<String>,
    obtained_at: Instant,
}

enum PveAuthHeader {
    ApiToken(Zeroizing<String>),
    Ticket {
        cookie: Zeroizing<String>,
        csrf: Zeroizing<String>,
    },
}

#[derive(Debug, Clone)]
enum StagedCleanup {
    PveVolume {
        node: String,
        storage_id: String,
        volid: String,
    },
    LocalFile(PathBuf),
}

/// Echter Proxmox VE REST API Client (PVE 6.x–9.x, API-Token & Ticket/CSRF Auth, rustls, StoragePathGuard).
pub struct ProxmoxClient {
    config: ProxmoxConfig,
    base_url: Url,
    http: Client,
    vault: Arc<SecretVault>,
    ticket_session: RwLock<Option<PveTicketSession>>,
    detected_version: RwLock<Option<PveVersion>>,
    pending_cleanup: Mutex<HashMap<String, StagedCleanup>>,
}

impl ProxmoxClient {
    pub fn new(config: ProxmoxConfig, vault: Arc<SecretVault>) -> Result<Self, RunnerError> {
        let mut allowed = config.allowed_hosts.clone();
        let parsed = Url::parse(&config.endpoint).map_err(|e| {
            RunnerError::Config(format!(
                "Ungueltiger Proxmox-Endpoint '{}': {e}",
                config.endpoint
            ))
        })?;
        if let Some(host) = parsed.host_str() {
            if !allowed.iter().any(|h| h.eq_ignore_ascii_case(host)) {
                allowed.push(host.to_string());
            }
        }
        let base_str = config.endpoint.trim_end_matches('/').to_string();
        let base_url = validate_outbound_url(&base_str, &allowed, config.allow_local_http)?;
        let http = config
            .tls_policy
            .build_http_client(Duration::from_secs(config.timeout_seconds.max(10)))?;

        let mut cfg = config;
        cfg.allowed_hosts = allowed;

        Ok(Self {
            config: cfg,
            base_url,
            http,
            vault,
            ticket_session: RwLock::new(None),
            detected_version: RwLock::new(None),
            pending_cleanup: Mutex::new(HashMap::new()),
        })
    }

    fn endpoint_url(&self, api_path: &str) -> Result<Url, RunnerError> {
        let full = format!(
            "{}/api2/json/{}",
            self.base_url.as_str().trim_end_matches('/'),
            api_path.trim_start_matches('/')
        );
        validate_outbound_url(
            &full,
            &self.config.allowed_hosts,
            self.config.allow_local_http,
        )
    }

    /// Bezieht entweder den `PVEAPIToken`-Header oder ein gueltiges `PVEAuthCookie` + `CSRFPreventionToken`
    /// via `POST /api2/json/access/ticket` (erforderlich fuer PVE 6.0–6.1 und Ticket-Auth auf PVE 6.x–9.x).
    async fn obtain_auth(&self, force_refresh: bool) -> Result<PveAuthHeader, RunnerError> {
        let cred = self.vault.get_required(&self.config.connection_id)?;
        match cred {
            StoredCredential::ProxmoxApiToken {
                token_id,
                token_secret,
            } => Ok(PveAuthHeader::ApiToken(Zeroizing::new(format!(
                "PVEAPIToken={}={}",
                token_id.trim(),
                token_secret.trim()
            )))),
            StoredCredential::ProxmoxPassword { username, password } => {
                if !force_refresh {
                    let guard = self.ticket_session.read().await;
                    if let Some(sess) = guard.as_ref() {
                        // PVE-Tickets gelten 2 Stunden; nach 90 Minuten proaktiv erneuern.
                        if sess.obtained_at.elapsed() < Duration::from_secs(90 * 60) {
                            return Ok(PveAuthHeader::Ticket {
                                cookie: Zeroizing::new(format!(
                                    "PVEAuthCookie={}",
                                    sess.ticket.as_str()
                                )),
                                csrf: sess.csrf.clone(),
                            });
                        }
                    }
                }

                let url = self.endpoint_url("access/ticket")?;
                let form = [
                    ("username", username.trim()),
                    ("password", password.as_str()),
                ];
                let resp = self.http.post(url).form(&form).send().await.map_err(|e| {
                    RunnerError::Provider(format!("PVE POST access/ticket fehlgeschlagen: {e}"))
                })?;
                let data = self.parse_pve_response("access/ticket", resp).await?;
                let ticket = data
                    .get("ticket")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        RunnerError::Unauthorized(
                            "Proxmox VE access/ticket lieferte kein gueltiges Ticket.".to_string(),
                        )
                    })?
                    .to_string();
                let csrf = data
                    .get("CSRFPreventionToken")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();

                let sess = PveTicketSession {
                    ticket: Zeroizing::new(ticket),
                    csrf: Zeroizing::new(csrf),
                    obtained_at: Instant::now(),
                };
                let header = PveAuthHeader::Ticket {
                    cookie: Zeroizing::new(format!("PVEAuthCookie={}", sess.ticket.as_str())),
                    csrf: sess.csrf.clone(),
                };
                *self.ticket_session.write().await = Some(sess);
                Ok(header)
            }
            _ => Err(RunnerError::Config(format!(
                "Verbindung '{}' enthaelt weder Proxmox-API-Token noch Proxmox-Benutzer/Passwort.",
                self.config.connection_id
            ))),
        }
    }

    fn apply_auth(
        req: reqwest::RequestBuilder,
        auth: &PveAuthHeader,
        is_write: bool,
    ) -> reqwest::RequestBuilder {
        match auth {
            PveAuthHeader::ApiToken(val) => req.header("Authorization", val.as_str()),
            PveAuthHeader::Ticket { cookie, csrf } => {
                let req = req.header("Cookie", cookie.as_str());
                if is_write && !csrf.is_empty() {
                    req.header("CSRFPreventionToken", csrf.as_str())
                } else {
                    req
                }
            }
        }
    }

    fn uses_ticket_auth(&self) -> bool {
        matches!(
            self.vault.get(&self.config.connection_id),
            Some(StoredCredential::ProxmoxPassword { .. })
        )
    }

    /// Ermittelt und cacht die Proxmox-VE-Version fuer automatische API-Anpassung (PVE 6.x–9.x).
    async fn feature_profile(&self) -> PveFeatureProfile {
        if let Some(v) = *self.detected_version.read().await {
            return PveFeatureProfile::for_version(Some(v));
        }
        if let Ok(ver) = self.get_json("version", &[]).await {
            if let Some(parsed) = ver
                .get("version")
                .and_then(Value::as_str)
                .and_then(PveVersion::parse)
            {
                *self.detected_version.write().await = Some(parsed);
                return PveFeatureProfile::for_version(Some(parsed));
            }
        }
        PveFeatureProfile::for_version(None)
    }

    /// GET mit Parametern ausschliesslich im Query-String (PVE API Konvention).
    async fn get_json(
        &self,
        api_path: &str,
        query_params: &[(&str, &str)],
    ) -> Result<Value, RunnerError> {
        for attempt in 0..2 {
            let url = self.endpoint_url(api_path)?;
            let auth = self.obtain_auth(attempt > 0).await?;
            let mut req = Self::apply_auth(self.http.get(url), &auth, false);
            if !query_params.is_empty() {
                req = req.query(query_params);
            }
            let resp = req.send().await.map_err(|e| {
                RunnerError::Provider(format!("PVE GET {api_path} fehlgeschlagen: {e}"))
            })?;
            if attempt == 0 && resp.status() == StatusCode::UNAUTHORIZED && self.uses_ticket_auth()
            {
                continue;
            }
            return self.parse_pve_response(api_path, resp).await;
        }
        unreachable!()
    }

    /// POST mit begrenztem Retry bei transienten PVE-Lock-Fehlern (HTTP 500
    /// `can't lock file ... got timeout`), z. B. bei parallelen create/config/import-Aufrufen.
    async fn post_form(
        &self,
        api_path: &str,
        form_params: &[(String, String)],
    ) -> Result<Value, RunnerError> {
        let mut attempt = 0u32;
        loop {
            match self.post_form_once(api_path, form_params).await {
                Err(e) if attempt < PVE_LOCK_RETRY_MAX && is_pve_lock_error(&e) => {
                    tracing::warn!(
                        api_path,
                        attempt,
                        "PVE-Lock-Konflikt, wiederhole nach Backoff"
                    );
                    tokio::time::sleep(self.lock_backoff(attempt)).await;
                    attempt += 1;
                }
                other => return other,
            }
        }
    }

    /// POST mit Parametern ausschliesslich im Form-Body (PVE API Konvention).
    async fn post_form_once(
        &self,
        api_path: &str,
        form_params: &[(String, String)],
    ) -> Result<Value, RunnerError> {
        for attempt in 0..2 {
            let url = self.endpoint_url(api_path)?;
            let auth = self.obtain_auth(attempt > 0).await?;
            let resp = Self::apply_auth(self.http.post(url), &auth, true)
                .form(form_params)
                .send()
                .await
                .map_err(|e| {
                    RunnerError::Provider(format!("PVE POST {api_path} fehlgeschlagen: {e}"))
                })?;
            if attempt == 0 && resp.status() == StatusCode::UNAUTHORIZED && self.uses_ticket_auth()
            {
                continue;
            }
            return self.parse_pve_response(api_path, resp).await;
        }
        unreachable!()
    }

    /// PUT mit begrenztem Retry bei transienten PVE-Lock-Fehlern (HTTP 500
    /// `can't lock file ... got timeout`), z. B. bei parallelen create/config/import-Aufrufen.
    async fn put_form(
        &self,
        api_path: &str,
        form_params: &[(String, String)],
    ) -> Result<Value, RunnerError> {
        let mut attempt = 0u32;
        loop {
            match self.put_form_once(api_path, form_params).await {
                Err(e) if attempt < PVE_LOCK_RETRY_MAX && is_pve_lock_error(&e) => {
                    tracing::warn!(
                        api_path,
                        attempt,
                        "PVE-Lock-Konflikt, wiederhole nach Backoff"
                    );
                    tokio::time::sleep(self.lock_backoff(attempt)).await;
                    attempt += 1;
                }
                other => return other,
            }
        }
    }

    /// PUT mit Parametern ausschliesslich im Form-Body (PVE API Konvention).
    async fn put_form_once(
        &self,
        api_path: &str,
        form_params: &[(String, String)],
    ) -> Result<Value, RunnerError> {
        for attempt in 0..2 {
            let url = self.endpoint_url(api_path)?;
            let auth = self.obtain_auth(attempt > 0).await?;
            let resp = Self::apply_auth(self.http.put(url), &auth, true)
                .form(form_params)
                .send()
                .await
                .map_err(|e| {
                    RunnerError::Provider(format!("PVE PUT {api_path} fehlgeschlagen: {e}"))
                })?;
            if attempt == 0 && resp.status() == StatusCode::UNAUTHORIZED && self.uses_ticket_auth()
            {
                continue;
            }
            return self.parse_pve_response(api_path, resp).await;
        }
        unreachable!()
    }

    /// DELETE gegen die Proxmox VE REST API (z.B. zum Bereinigen temporaer hochgeladener Import-Images).
    async fn delete_json(&self, api_path: &str) -> Result<Value, RunnerError> {
        for attempt in 0..2 {
            let url = self.endpoint_url(api_path)?;
            let auth = self.obtain_auth(attempt > 0).await?;
            let resp = Self::apply_auth(self.http.delete(url), &auth, true)
                .send()
                .await
                .map_err(|e| {
                    RunnerError::Provider(format!("PVE DELETE {api_path} fehlgeschlagen: {e}"))
                })?;
            if attempt == 0 && resp.status() == StatusCode::UNAUTHORIZED && self.uses_ticket_auth()
            {
                continue;
            }
            return self.parse_pve_response(api_path, resp).await;
        }
        unreachable!()
    }

    /// Name des Nodes, mit dem der Runner per API verbunden ist (`/cluster/status`, `local=1`).
    async fn endpoint_node_name(&self) -> Option<String> {
        let data = self.get_json("cluster/status", &[]).await.ok()?;
        parse_cluster_status(&data)
            .nodes
            .into_iter()
            .find(|n| n.local)
            .map(|n| n.name)
    }

    /// Streamt ein lokales Disk-Image per Multipart-Upload in einen PVE-Storage
    /// (`content="import"` fuer PVE 8.3+/9.x oder `content="iso"` fuer PVE 7.0–8.2 Staging).
    async fn upload_storage_file(
        &self,
        node: &str,
        storage_id: &str,
        content_type: &str,
        source_file: &Path,
        filename: &str,
    ) -> Result<String, RunnerError> {
        let api_path = format!("nodes/{node}/storage/{storage_id}/upload");
        for attempt in 0..2 {
            let url = self.endpoint_url(&api_path)?;
            let auth = self.obtain_auth(attempt > 0).await?;

            let file = tokio::fs::File::open(source_file).await.map_err(|e| {
                RunnerError::Provider(format!(
                    "Import-Datei '{}' nicht lesbar: {e}",
                    source_file.display()
                ))
            })?;
            let file_len = file
                .metadata()
                .await
                .map_err(|e| {
                    RunnerError::Provider(format!(
                        "Dateigroesse fuer '{}' nicht lesbar: {e}",
                        source_file.display()
                    ))
                })?
                .len();

            let body = reqwest::Body::from(file);
            let file_part = reqwest::multipart::Part::stream_with_length(body, file_len)
                .file_name(filename.to_string())
                .mime_str("application/octet-stream")
                .map_err(|e| RunnerError::Provider(format!("Multipart-MIME-Fehler: {e}")))?;
            let form = reqwest::multipart::Form::new()
                .text("content", content_type.to_string())
                .part("filename", file_part);

            let resp = Self::apply_auth(self.http.post(url), &auth, true)
                .multipart(form)
                .send()
                .await
                .map_err(|e| {
                    RunnerError::Provider(format!(
                        "PVE Upload nach '{storage_id}:{content_type}/{filename}' fehlgeschlagen: {e}"
                    ))
                })?;

            if attempt == 0 && resp.status() == StatusCode::UNAUTHORIZED && self.uses_ticket_auth()
            {
                continue;
            }

            let data = self.parse_pve_response(&api_path, resp).await?;
            let upid = data
                .as_str()
                .map(String::from)
                .unwrap_or_else(|| format!("UPID:{node}:sync:upload:{filename}"));
            if upid.starts_with("UPID:") && !upid.contains(":sync:") {
                self.wait_for_upid(node, &upid).await?;
            }
            return Ok(upid);
        }
        unreachable!()
    }

    async fn parse_pve_response(
        &self,
        api_path: &str,
        resp: reqwest::Response,
    ) -> Result<Value, RunnerError> {
        if resp.status().is_redirection() {
            return Err(RunnerError::coded(
                MIG_SEC_SSRF_BLOCKED,
                format!("Unerwarteter HTTP-Redirect von Proxmox VE bei '{api_path}' blockiert."),
                None,
                StatusCode::FORBIDDEN,
            ));
        }

        let status = resp.status();
        let body_text = resp.text().await.map_err(|e| {
            RunnerError::Provider(format!("PVE Antwort fuer '{api_path}' unlesbar: {e}"))
        })?;

        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Err(RunnerError::Unauthorized(format!(
                "Proxmox VE verweigert Zugriff auf '{api_path}' (HTTP {}): {body_text}",
                status.as_u16()
            )));
        }

        if !status.is_success() {
            return Err(RunnerError::Provider(format!(
                "Proxmox VE Fehler bei '{api_path}' (HTTP {}): {body_text}",
                status.as_u16()
            )));
        }

        let parsed: Value = serde_json::from_str(&body_text).map_err(|e| {
            RunnerError::Provider(format!("Ungueltiges JSON von Proxmox VE ({api_path}): {e}"))
        })?;

        Ok(parsed.get("data").cloned().unwrap_or(Value::Null))
    }

    /// Wartet auf Abschluss eines PVE-UPID-Tasks (`status == stopped` und `exitstatus == OK`).
    pub async fn wait_for_upid(&self, node: &str, upid: &str) -> Result<(), RunnerError> {
        let interval = Duration::from_millis(self.config.task_poll_interval_ms.max(20));
        let max_polls = self.config.task_max_polls.max(1);
        // Einzelne Verbindungsabbrueche beim reinen Status-Lesen (z. B. pveproxy-Neustart unter
        // Last) duerfen den Job nicht sofort scheitern lassen; der Task laeuft auf PVE weiter.
        let mut transient_left = TASK_POLL_TRANSIENT_RETRIES;
        for _ in 0..max_polls {
            let status = match self.task_status(node, upid).await {
                Ok(st) => st,
                Err(e) if transient_left > 0 && is_transient_transport_error(&e) => {
                    transient_left -= 1;
                    tracing::warn!(
                        upid,
                        "Task-Status voruebergehend nicht lesbar, erneuter Versuch"
                    );
                    tokio::time::sleep(interval.max(Duration::from_millis(500))).await;
                    continue;
                }
                Err(e) => return Err(e),
            };
            match status {
                TargetTaskStatus::Running => tokio::time::sleep(interval).await,
                TargetTaskStatus::Succeeded => return Ok(()),
                TargetTaskStatus::Failed { exit_status } => {
                    return Err(RunnerError::coded(
                        MIG_TGT_TASK_FAILED,
                        format!(
                            "Proxmox-Task '{upid}' fehlgeschlagen (exitstatus: {exit_status})."
                        ),
                        Some("Task-Log auf dem Proxmox-Node pruefen.".into()),
                        StatusCode::BAD_GATEWAY,
                    ));
                }
            }
        }
        Err(RunnerError::coded(
            MIG_TGT_TASK_FAILED,
            format!("Zeitueberschreitung beim Warten auf Proxmox-Task '{upid}'."),
            Some("Task-Status manuell pruefen (kein blinder Retry).".into()),
            StatusCode::GATEWAY_TIMEOUT,
        ))
    }

    async fn cleanup_staged_artifact(&self, volume_id: &str, node: &str) {
        let tracked = self.pending_cleanup.lock().await.remove(volume_id);
        match tracked {
            Some(StagedCleanup::PveVolume {
                node: cleanup_node,
                storage_id,
                volid,
            }) => {
                let encoded_vol = volid.replace(':', "%3A").replace('/', "%2F");
                let delete_path =
                    format!("nodes/{cleanup_node}/storage/{storage_id}/content/{encoded_vol}");
                let _ = self.delete_json(&delete_path).await;
            }
            Some(StagedCleanup::LocalFile(path)) => {
                let _ = tokio::fs::remove_file(&path).await;
            }
            None => {
                // Fallback: direktes Cleanup aus `<import_storage>:import/<file>` in volume_id
                if let Some((imp_storage, import_vol)) = extract_import_source_volume(volume_id) {
                    let encoded_vol = import_vol.replace(':', "%3A").replace('/', "%2F");
                    let delete_path =
                        format!("nodes/{node}/storage/{imp_storage}/content/{encoded_vol}");
                    let _ = self.delete_json(&delete_path).await;
                }
            }
        }
    }
}

#[async_trait]
impl TargetInventory for ProxmoxClient {
    async fn nodes(&self) -> Result<Vec<TargetNode>, RunnerError> {
        let data = self.get_json("nodes", &[]).await?;
        let resources = self
            .get_json("cluster/resources", &[("type", "vm")])
            .await
            .unwrap_or(Value::Array(Vec::new()));

        let mut vmids_by_node: HashMap<String, Vec<u32>> = HashMap::new();
        if let Some(arr) = resources.as_array() {
            for item in arr {
                if let (Some(node), Some(vmid)) = (
                    item.get("node").and_then(Value::as_str),
                    item.get("vmid").and_then(Value::as_u64),
                ) {
                    vmids_by_node
                        .entry(node.to_string())
                        .or_default()
                        .push(vmid as u32);
                }
            }
        }

        let mut nodes = Vec::new();
        if let Some(arr) = data.as_array() {
            for item in arr {
                let name = item
                    .get("node")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                if name.is_empty() {
                    continue;
                }
                let online = item
                    .get("status")
                    .and_then(Value::as_str)
                    .map(|s| s.eq_ignore_ascii_case("online"))
                    .unwrap_or(false);
                let cpu_cores = item.get("maxcpu").and_then(Value::as_u64).map(|v| v as u32);
                let mem_total = item.get("maxmem").and_then(Value::as_u64);
                let mem_used = item.get("mem").and_then(Value::as_u64);
                let mem_free = match (mem_total, mem_used) {
                    (Some(t), Some(u)) => Some(t.saturating_sub(u)),
                    _ => None,
                };
                nodes.push(TargetNode {
                    node_id: name.clone(),
                    name: name.clone(),
                    online,
                    cpu_cores,
                    memory_total_bytes: mem_total,
                    memory_free_bytes: mem_free,
                    cpu_features: Vec::new(),
                    existing_vmids: vmids_by_node.remove(&name).unwrap_or_default(),
                    existing_macs: Vec::new(),
                });
            }
        }
        Ok(nodes)
    }

    async fn storage(&self) -> Result<Vec<TargetStorage>, RunnerError> {
        let data = self.get_json("storage", &[]).await?;
        let mut cap_by_storage: HashMap<String, (Option<u64>, Option<u64>)> = HashMap::new();
        if let Ok(resources) = self
            .get_json("cluster/resources", &[("type", "storage")])
            .await
        {
            if let Some(arr) = resources.as_array() {
                for r in arr {
                    let Some(st) = r.get("storage").and_then(Value::as_str) else {
                        continue;
                    };
                    let maxdisk = r.get("maxdisk").and_then(Value::as_u64);
                    let used = r.get("disk").and_then(Value::as_u64);
                    let avail = match (maxdisk, used) {
                        (Some(t), Some(u)) => Some(t.saturating_sub(u)),
                        _ => None,
                    };
                    cap_by_storage
                        .entry(st.to_string())
                        .or_insert((maxdisk, avail));
                }
            }
        }

        let mut out = Vec::new();
        if let Some(arr) = data.as_array() {
            for item in arr {
                let storage_id = item
                    .get("storage")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                if storage_id.is_empty() {
                    continue;
                }
                let storage_type = parse_pve_storage_type(
                    item.get("type").and_then(Value::as_str).unwrap_or_default(),
                );
                let shared = item
                    .get("shared")
                    .and_then(Value::as_u64)
                    .map(|v| v != 0)
                    .unwrap_or(false);
                let content_types = item
                    .get("content")
                    .and_then(Value::as_str)
                    .map(|c| {
                        c.split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                let nodes = item
                    .get("nodes")
                    .and_then(Value::as_str)
                    .map(|n| {
                        n.split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                let supported_formats = match storage_type {
                    TargetStorageType::Dir | TargetStorageType::Nfs | TargetStorageType::Cifs => {
                        vec!["raw".to_string(), "qcow2".to_string()]
                    }
                    TargetStorageType::Lvmthin
                    | TargetStorageType::Zfspool
                    | TargetStorageType::Rbd => vec!["raw".to_string()],
                    _ => Vec::new(),
                };
                let (res_total, res_avail) = cap_by_storage
                    .get(&storage_id)
                    .copied()
                    .unwrap_or((None, None));
                out.push(TargetStorage {
                    storage_id,
                    storage_type,
                    shared,
                    nodes,
                    content_types,
                    supported_formats,
                    total_bytes: item.get("total").and_then(Value::as_u64).or(res_total),
                    available_bytes: item.get("avail").and_then(Value::as_u64).or(res_avail),
                    thin_provisioned: Some(matches!(
                        storage_type,
                        TargetStorageType::Lvmthin
                            | TargetStorageType::Zfspool
                            | TargetStorageType::Rbd
                    )),
                    mount_path: item.get("path").and_then(Value::as_str).map(String::from),
                });
            }
        }

        // Fallback fuer aeltere PVE 6.x/7.x Nodes: falls Kapazitaeten noch fehlen, Node-Storage-Status abfragen
        let missing_caps = out
            .iter()
            .any(|s| s.total_bytes.is_none() || s.available_bytes.is_none());
        if missing_caps {
            if let Ok(nodes) = self.nodes().await {
                if let Some(first_online) = nodes.iter().find(|n| n.online) {
                    for st in &mut out {
                        if st.total_bytes.is_some() && st.available_bytes.is_some() {
                            continue;
                        }
                        let target_node = st
                            .nodes
                            .first()
                            .map(String::as_str)
                            .unwrap_or(first_online.node_id.as_str());
                        if let Ok(status) = self
                            .get_json(
                                &format!("nodes/{target_node}/storage/{}/status", st.storage_id),
                                &[],
                            )
                            .await
                        {
                            if st.total_bytes.is_none() {
                                st.total_bytes = status.get("total").and_then(Value::as_u64);
                            }
                            if st.available_bytes.is_none() {
                                st.available_bytes = status.get("avail").and_then(Value::as_u64);
                            }
                        }
                    }
                }
            }
        }

        Ok(out)
    }

    async fn networks(&self) -> Result<Vec<TargetNetwork>, RunnerError> {
        let nodes = self.nodes().await?;
        let all_node_ids: Vec<String> = nodes.iter().map(|n| n.node_id.clone()).collect();
        let mut by_bridge: HashMap<String, TargetNetwork> = HashMap::new();
        for node in nodes {
            let path = format!("nodes/{}/network", node.node_id);
            let data = self.get_json(&path, &[("type", "bridge")]).await?;
            if let Some(arr) = data.as_array() {
                for item in arr {
                    let bridge = item
                        .get("iface")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    if bridge.is_empty() {
                        continue;
                    }
                    let vlan_aware = item
                        .get("bridge_vlan_aware")
                        .and_then(Value::as_u64)
                        .map(|v| v != 0);
                    let mtu = item.get("mtu").and_then(Value::as_u64).map(|v| v as u32);
                    let is_mgmt = item.get("address").and_then(Value::as_str).is_some()
                        || item.get("gateway").and_then(Value::as_str).is_some();

                    by_bridge
                        .entry(bridge.clone())
                        .and_modify(|e| {
                            if !e.nodes.contains(&node.node_id) {
                                e.nodes.push(node.node_id.clone());
                            }
                            if is_mgmt {
                                e.is_management = true;
                            }
                        })
                        .or_insert_with(|| TargetNetwork {
                            bridge,
                            sdn_zone: None,
                            nodes: vec![node.node_id.clone()],
                            vlan_aware,
                            mtu,
                            is_management: is_mgmt,
                        });
                }
            }
        }

        // Proxmox VE 8.1+/9.x SDN VNets (best-effort; ignoriert wenn SDN nicht aktiviert)
        let profile = self.feature_profile().await;
        if profile.supports_sdn_vnets {
            if let Ok(vnets) = self.get_json("cluster/sdn/vnets", &[]).await {
                if let Some(arr) = vnets.as_array() {
                    for item in arr {
                        let vnet = item
                            .get("vnet")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string();
                        if vnet.is_empty() || by_bridge.contains_key(&vnet) {
                            continue;
                        }
                        let zone = item.get("zone").and_then(Value::as_str).map(String::from);
                        let vlan_aware = item
                            .get("vlanaware")
                            .and_then(Value::as_u64)
                            .map(|v| v != 0);
                        by_bridge.insert(
                            vnet.clone(),
                            TargetNetwork {
                                bridge: vnet,
                                sdn_zone: zone,
                                nodes: all_node_ids.clone(),
                                vlan_aware,
                                mtu: None,
                                is_management: false,
                            },
                        );
                    }
                }
            }
        }

        let mut out: Vec<TargetNetwork> = by_bridge.into_values().collect();
        out.sort_by(|a, b| a.bridge.cmp(&b.bridge));
        Ok(out)
    }

    async fn capabilities(&self) -> Result<TargetCapabilities, RunnerError> {
        let ver = self.get_json("version", &[]).await?;
        let pve_version = ver.get("version").and_then(Value::as_str).map(String::from);
        let parsed_ver = pve_version.as_deref().and_then(PveVersion::parse);
        if let Some(pv) = parsed_ver {
            *self.detected_version.write().await = Some(pv);
        }
        let profile = PveFeatureProfile::for_version(parsed_ver);

        // Quorum-Preflight: Mehr-Node-Cluster ohne Quorum -> `quorum_ok=false` -> Validator-Blocker
        // (MIG-PLAN-NO-QUORUM) vor jeder Schreiboperation. Standalone-Node gilt als quorate.
        let (cluster_name, quorum_ok) = match self.get_json("cluster/status", &[]).await {
            Ok(data) => {
                let st = parse_cluster_status(&data);
                let known = st.cluster_name.is_some() || st.node_count > 0;
                (
                    st.cluster_name.clone(),
                    known.then(|| st.quorum_blocker().is_none()),
                )
            }
            Err(_) => (None, None),
        };

        let supports_api_disk_import =
            profile.supports_import_from || self.config.shared_staging.is_some();
        let mut unverified = vec!["pve_disk_import_throughput".to_string()];
        if !profile.supports_import_content_upload {
            unverified.push(
                "pve_legacy_disk_import_path (PVE < 8.3 nutzt Shared-Staging oder content=iso Staging)"
                    .to_string(),
            );
        }

        Ok(TargetCapabilities {
            pve_version,
            cluster_name,
            quorum_ok,
            supports_api_disk_import,
            unverified_capabilities: unverified,
        })
    }

    async fn permissions(&self) -> Result<TargetPermissions, RunnerError> {
        let profile = self.feature_profile().await;
        let data = match self.get_json("access/permissions", &[]).await {
            Ok(d) => d,
            Err(e) => {
                // PVE 6.0 / 6.1 kannte /access/permissions noch nicht (erst ab PVE 6.2).
                let msg = e.to_string();
                let is_legacy_unsupported = !profile.supports_access_permissions
                    && (msg.contains("HTTP 404") || msg.contains("HTTP 501"));
                if is_legacy_unsupported {
                    // Verifiziere zumindest, dass der Login/Ticket gegen /nodes funktioniert.
                    let _ = self.get_json("nodes", &[]).await?;
                    return Ok(TargetPermissions {
                        can_allocate_vm: true,
                        can_allocate_datastore: true,
                        can_audit_sys: true,
                        can_manage_power: true,
                        missing_privileges: Vec::new(),
                    });
                }
                return Err(e);
            }
        };

        let has_priv = |priv_name: &str| -> bool {
            if let Some(obj) = data.as_object() {
                for perms in obj.values() {
                    if let Some(p_obj) = perms.as_object() {
                        if p_obj.get(priv_name).and_then(Value::as_u64) == Some(1) {
                            return true;
                        }
                    }
                }
            }
            false
        };

        let can_allocate_vm = has_priv("VM.Allocate");
        let can_allocate_datastore = has_priv("Datastore.AllocateSpace");
        let can_audit_sys = has_priv("Sys.Audit");
        let can_manage_power = has_priv("VM.PowerMgmt");

        let mut missing = Vec::new();
        if !can_allocate_vm {
            missing.push("VM.Allocate".to_string());
        }
        if !can_allocate_datastore {
            missing.push("Datastore.AllocateSpace".to_string());
        }
        if !can_audit_sys {
            missing.push("Sys.Audit".to_string());
        }
        if !can_manage_power {
            missing.push("VM.PowerMgmt".to_string());
        }
        // Ab Proxmox VE 8.1 prueft `POST /nodes/{node}/qemu` bei Bridge-Zuweisung
        // fuer Non-Root-Tokens zusaetzlich `SDN.Use` auf `/sdn/zones/localnetwork/<bridge>`.
        if profile.supports_sdn_vnets && !has_priv("SDN.Use") {
            missing.push("SDN.Use".to_string());
        }

        Ok(TargetPermissions {
            can_allocate_vm,
            can_allocate_datastore,
            can_audit_sys,
            can_manage_power,
            missing_privileges: missing,
        })
    }

    async fn tasks(&self, node: &str) -> Result<Vec<TargetTaskInfo>, RunnerError> {
        let data = self
            .get_json(&format!("nodes/{node}/tasks"), &[("limit", "50")])
            .await?;
        let mut out = Vec::new();
        if let Some(arr) = data.as_array() {
            for item in arr {
                out.push(TargetTaskInfo {
                    upid: item
                        .get("upid")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    node: node.to_string(),
                    task_type: item
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    status: item
                        .get("status")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    exit_status: item
                        .get("exitstatus")
                        .and_then(Value::as_str)
                        .map(String::from),
                });
            }
        }
        Ok(out)
    }
}

#[async_trait]
impl TargetProvisioning for ProxmoxClient {
    async fn check_vmid(
        &self,
        node: &str,
        vmid: u32,
        job_id: &str,
    ) -> Result<VmidCheckResult, RunnerError> {
        let resources = self
            .get_json("cluster/resources", &[("type", "vm")])
            .await?;
        let mut found_node: Option<(String, bool)> = None;
        if let Some(arr) = resources.as_array() {
            for item in arr {
                if item.get("vmid").and_then(Value::as_u64) == Some(vmid as u64) {
                    let n = item
                        .get("node")
                        .and_then(Value::as_str)
                        .unwrap_or(node)
                        .to_string();
                    let running = item.get("status").and_then(Value::as_str) == Some("running");
                    found_node = Some((n, running));
                    break;
                }
            }
        }

        let Some((vm_node, running)) = found_node else {
            return Ok(VmidCheckResult::Free);
        };

        // Pruefe Ownership-Marker im VM-Config-Kommentar (`zerolog-migrate-job=<job_id>`)
        let cfg = self
            .get_json(&format!("nodes/{vm_node}/qemu/{vmid}/config"), &[])
            .await
            .unwrap_or(Value::Null);
        let desc = cfg
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let marker = format!("zerolog-migrate-job={job_id}");
        if desc.contains(&marker) {
            Ok(VmidCheckResult::OwnedByJob {
                job_id: job_id.to_string(),
                node: vm_node,
                running,
            })
        } else {
            Ok(VmidCheckResult::Foreign {
                node: vm_node,
                owner_hint: if desc.is_empty() {
                    None
                } else {
                    Some(desc.chars().take(120).collect())
                },
            })
        }
    }

    async fn create_stopped_vm(&self, spec: &CreateVmSpec) -> Result<String, RunnerError> {
        // StorageGuard vor EFI- und TPM-Disk-Allokation pruefen
        if let Some(efi_storage) = spec.efi_storage.as_deref() {
            self.config
                .storage_guard
                .check_write_target(Some(efi_storage), None, None)?;
        }
        if let Some(tpm_storage) = spec.tpm_storage.as_deref() {
            self.config
                .storage_guard
                .check_write_target(Some(tpm_storage), None, None)?;
        }
        if let Some(dummy) = spec.activation_dummy_disk.as_ref() {
            self.config
                .storage_guard
                .check_write_target(Some(&dummy.storage_id), None, None)?;
        }

        // Ohne Quorum ist /etc/pve read-only: vor jeder Schreiboperation blockieren.
        self.ensure_quorum().await?;

        // Fremde VMID niemals ueberschreiben
        match self.check_vmid(&spec.node, spec.vmid, &spec.job_id).await? {
            VmidCheckResult::Foreign { node, owner_hint } => {
                return Err(RunnerError::coded(
                    MIG_TGT_VMID_FOREIGN,
                    format!(
                        "VMID {} existiert bereits auf Node '{node}' ({:?}) und gehoert nicht zu Job '{}'.",
                        spec.vmid, owner_hint, spec.job_id
                    ),
                    Some("Freie VMID im Plan festlegen.".into()),
                    StatusCode::CONFLICT,
                ));
            }
            VmidCheckResult::OwnedByJob { .. } | VmidCheckResult::Free => {}
        }

        let profile = self.feature_profile().await;

        // PVE < 8.0 kennt `x86-64-v2-AES` / `x86-64-v3` / `x86-64-v4` noch nicht -> sicherer Fallback `kvm64`.
        let cpu_model = if !profile.supports_x86_64_v2_cpu
            && spec.cpu_model.to_ascii_lowercase().starts_with("x86-64-v")
        {
            "kvm64".to_string()
        } else {
            spec.cpu_model.clone()
        };

        // PVE < 7.1 kennt `ostype=win11` noch nicht -> Fallback `win10`.
        let os_type =
            if !profile.supports_win11_and_tpm && spec.os_type.eq_ignore_ascii_case("win11") {
                "win10".to_string()
            } else {
                spec.os_type.clone()
            };

        let mut form: Vec<(String, String)> = vec![
            ("vmid".into(), spec.vmid.to_string()),
            ("name".into(), spec.name.clone()),
            ("sockets".into(), spec.sockets.max(1).to_string()),
            ("cores".into(), spec.cores.max(1).to_string()),
            ("memory".into(), spec.memory_mb.max(256).to_string()),
            ("cpu".into(), cpu_model),
            ("machine".into(), spec.machine_type.clone()),
            ("ostype".into(), os_type),
            ("bios".into(), spec.bios.clone()),
            ("scsihw".into(), "virtio-scsi-single".into()),
            ("onboot".into(), "0".into()),
            (
                "description".into(),
                format!(
                    "zerolog-migrate-job={};vm_stable_id={}",
                    spec.job_id, spec.vm_stable_id
                ),
            ),
        ];

        if profile.supports_tags {
            form.push(("tags".into(), "zerolog-migrate".into()));
        }

        if spec.bios == "ovmf" {
            if let Some(st) = spec.efi_storage.as_deref() {
                let efi_val = if profile.supports_efidisk_4m {
                    let pre_enrolled = if spec.secure_boot { 1 } else { 0 };
                    format!("{st}:1,efitype=4m,pre-enrolled-keys={pre_enrolled}")
                } else {
                    format!("{st}:1,size=128K")
                };
                form.push(("efidisk0".into(), efi_val));
            }
        }

        if profile.supports_win11_and_tpm {
            if let Some(tpm_st) = spec.tpm_storage.as_deref() {
                form.push(("tpmstate0".into(), format!("{tpm_st}:1,version=v2.0")));
            }
        }

        for nic in &spec.nics {
            form.push((format!("net{}", nic.index), format_pve_net_spec(nic)));
        }

        if spec.guest_agent {
            form.push(("agent".into(), "1".into()));
        }
        if let Some(dummy) = spec.activation_dummy_disk.as_ref() {
            // Neu allokierte Dummy-Disk am virtio-scsi-single-Controller (Windows bindet vioscsi).
            form.push((
                format!("scsi{}", dummy.slot),
                format!("{}:{}", dummy.storage_id, dummy.size_gib.max(1)),
            ));
        }

        let data = self
            .post_form(&format!("nodes/{}/qemu", spec.node), &form)
            .await?;
        let upid = data
            .as_str()
            .ok_or_else(|| {
                RunnerError::Provider(
                    "Proxmox create_stopped_vm lieferte keine gueltige UPID.".to_string(),
                )
            })?
            .to_string();

        self.wait_for_upid(&spec.node, &upid).await?;
        Ok(upid)
    }

    async fn import_disk(&self, spec: &ImportDiskSpec) -> Result<ImportedDiskResult, RunnerError> {
        // STRIKTE StorageGuard-Pruefung vor jedem Schreibvorgang (ID + Mountpoint + Pfad)
        let mount_path: Option<&Path> = spec.target_mount_path.as_deref();
        self.config.storage_guard.check_write_target(
            Some(&spec.target_storage_id),
            mount_path,
            None,
        )?;

        let profile = self.feature_profile().await;
        let safe_key = sanitize_device_key(&spec.device_key);
        let ext = match spec.format {
            DiskFormat::Raw => "raw",
            DiskFormat::Qcow2 => "qcow2",
        };

        if spec.source_file.is_file() {
            let storages = self.storage().await.unwrap_or_default();
            let target_is_file_storage = storages
                .iter()
                .find(|s| s.storage_id == spec.target_storage_id)
                .map(|s| {
                    matches!(
                        s.storage_type,
                        TargetStorageType::Dir | TargetStorageType::Nfs | TargetStorageType::Cifs
                    )
                })
                .unwrap_or(true);

            // ----------------------------------------------------------------
            // Tier 1 (PVE 8.3+/9.x): `content=import` Multipart-Upload -> `import-from=<st>:import/<file>`
            // ----------------------------------------------------------------
            // PVE fuehrt Multipart-Uploads auf dem Node aus, mit dem der Runner verbunden ist
            // (kein Proxy auf andere Nodes). Liegt die Ziel-VM auf einem anderen Node, muss der
            // Import-Storage `shared` sein, sonst findet `import-from=` die Datei nicht.
            let upload_node = self
                .endpoint_node_name()
                .await
                .unwrap_or_else(|| spec.node.clone());
            let cross_node = upload_node != spec.node;
            let import_storage = storages
                .iter()
                .filter(|s| {
                    s.content_types.iter().any(|c| c == "import")
                        && (s.nodes.is_empty() || s.nodes.iter().any(|n| n == &spec.node))
                        && (!cross_node || s.shared)
                        && self
                            .config
                            .storage_guard
                            .check_denylist_only(&s.storage_id)
                            .is_ok()
                })
                .max_by_key(|s| (s.storage_id == spec.target_storage_id, s.shared))
                .map(|s| s.storage_id.clone());
            if cross_node && import_storage.is_none() && profile.supports_import_content_upload {
                return Err(RunnerError::coded(
                    MIG_TGT_IMPORT_NOT_SHARED,
                    format!(
                        "Ziel-Node '{}' ist nicht der API-Endpunkt-Node '{upload_node}': Proxmox VE nimmt Uploads nur auf dem verbundenen Node an. Bitte einen Shared-Storage mit `content=import` (NFS/CIFS/CephFS) freigeben oder die Ziel-URL auf den Ziel-Node setzen.",
                        spec.node
                    ),
                    Some("Shared-Storage mit content=import bereitstellen oder Ziel-URL auf den Ziel-Node setzen.".to_string()),
                    StatusCode::CONFLICT,
                ));
            }

            if let Some(imp_storage) = import_storage {
                let filename = format!("zerolog-mig-vm{}-{}.{ext}", spec.vmid, safe_key);
                match self
                    .upload_storage_file(
                        &upload_node,
                        &imp_storage,
                        "import",
                        &spec.source_file,
                        &filename,
                    )
                    .await
                {
                    Ok(upid) => {
                        let import_vol = format!("{imp_storage}:import/{filename}");
                        let volume_id = format_import_from_volume(
                            &spec.target_storage_id,
                            &import_vol,
                            target_is_file_storage,
                            spec.format,
                        );
                        self.pending_cleanup.lock().await.insert(
                            volume_id.clone(),
                            StagedCleanup::PveVolume {
                                node: upload_node.clone(),
                                storage_id: imp_storage,
                                volid: import_vol,
                            },
                        );
                        return Ok(ImportedDiskResult { upid, volume_id });
                    }
                    Err(e) => {
                        // Auf PVE 8.2 lehnte `content=import` teilweise `.qcow2` mit HTTP 400/501 ab ->
                        // geordneter Fallthrough auf Tier 2 / Tier 3 statt hartem Abbruch.
                        let msg = e.to_string();
                        let fallback_worthy = !profile.supports_import_content_upload
                            || msg.contains("HTTP 400")
                            || msg.contains("HTTP 501");
                        if !fallback_worthy {
                            return Err(e);
                        }
                    }
                }
            }

            // ----------------------------------------------------------------
            // Tier 2 (PVE 6.x–9.x): Explizit konfiguriertes Shared-Staging (z.B. NFS-Share)
            // ----------------------------------------------------------------
            if let Some(shared) = &self.config.shared_staging {
                self.config.storage_guard.check_write_target(
                    shared.storage_id.as_deref(),
                    Some(shared.local_dir.as_path()),
                    None,
                )?;

                if profile.supports_import_from {
                    let filename = format!("zerolog-mig-vm{}-{}.{ext}", spec.vmid, safe_key);
                    tokio::fs::create_dir_all(&shared.local_dir).await?;
                    let staged_local = shared.local_dir.join(&filename);
                    tokio::fs::copy(&spec.source_file, &staged_local).await?;
                    let remote_path =
                        format!("{}/{filename}", shared.pve_path.trim_end_matches('/'));
                    let volume_id = format_import_from_volume(
                        &spec.target_storage_id,
                        &remote_path,
                        target_is_file_storage,
                        spec.format,
                    );
                    self.pending_cleanup
                        .lock()
                        .await
                        .insert(volume_id.clone(), StagedCleanup::LocalFile(staged_local));
                    return Ok(ImportedDiskResult {
                        upid: format!("UPID:{}:sync:shared-stage:{}", spec.node, spec.vmid),
                        volume_id,
                    });
                } else {
                    // PVE 6.x (ohne `import-from=`): Direktablage in `<shared_dir>/images/<vmid>/vm-<vmid>-disk-<key>.<ext>`
                    if !target_is_file_storage {
                        return Err(RunnerError::Config(format!(
                            "Proxmox VE 6.x unterstuetzt kein REST-`import-from=` auf Block-Storage '{}'. Bitte ein Dir/NFS-Shared-Storage als Ziel konfigurieren oder auf PVE 7.0+ aktualisieren.",
                            spec.target_storage_id
                        )));
                    }
                    let images_dir = shared.local_dir.join("images").join(spec.vmid.to_string());
                    tokio::fs::create_dir_all(&images_dir).await?;
                    let disk_filename = format!("vm-{}-disk-{}.{ext}", spec.vmid, safe_key);
                    let dst_path = images_dir.join(&disk_filename);
                    tokio::fs::copy(&spec.source_file, &dst_path).await?;
                    let volume_id =
                        format!("{}:{}/{}", spec.target_storage_id, spec.vmid, disk_filename);
                    return Ok(ImportedDiskResult {
                        upid: format!("UPID:{}:sync:pve6-stage:{}", spec.node, spec.vmid),
                        volume_id,
                    });
                }
            }

            // ----------------------------------------------------------------
            // Tier 3 (PVE 7.0–8.2 Remote REST API ohne `content=import` und ohne Shared-Staging):
            // Upload nach `content=iso` auf einem Dir/NFS-Storage mit bekanntem `path` (z.B. `local` -> `/var/lib/vz`),
            // anschliessend `import-from=<path>/template/iso/<file>` + sofortiges DELETE nach Import.
            // ----------------------------------------------------------------
            if profile.supports_import_from {
                let iso_storage = storages
                    .iter()
                    .filter(|s| {
                        s.content_types.iter().any(|c| c == "iso")
                            && s.mount_path.as_deref().is_some_and(|p| !p.is_empty())
                            && matches!(
                                s.storage_type,
                                TargetStorageType::Dir
                                    | TargetStorageType::Nfs
                                    | TargetStorageType::Cifs
                            )
                            && (s.nodes.is_empty() || s.nodes.iter().any(|n| n == &spec.node))
                            && (!cross_node || s.shared)
                            && self
                                .config
                                .storage_guard
                                .check_denylist_only(&s.storage_id)
                                .is_ok()
                    })
                    .max_by_key(|s| {
                        (
                            s.storage_id == spec.target_storage_id,
                            s.shared,
                            s.storage_id == "local",
                        )
                    });

                if let Some(iso_st) = iso_storage {
                    let base_path = iso_st.mount_path.as_deref().unwrap().trim_end_matches('/');
                    let filename_img = format!("zerolog-mig-vm{}-{}.img", spec.vmid, safe_key);
                    let (used_filename, upid) = match self
                        .upload_storage_file(
                            &upload_node,
                            &iso_st.storage_id,
                            "iso",
                            &spec.source_file,
                            &filename_img,
                        )
                        .await
                    {
                        Ok(u) => (filename_img, u),
                        Err(e) if e.to_string().contains("HTTP 400") => {
                            // Einige aeltere PVE 7.x-Builds pruefen strikt auf `.iso`-Endung
                            let filename_iso =
                                format!("zerolog-mig-vm{}-{}.iso", spec.vmid, safe_key);
                            let u = self
                                .upload_storage_file(
                                    &upload_node,
                                    &iso_st.storage_id,
                                    "iso",
                                    &spec.source_file,
                                    &filename_iso,
                                )
                                .await?;
                            (filename_iso, u)
                        }
                        Err(e) => return Err(e),
                    };

                    let abs_pve_path = format!("{base_path}/template/iso/{used_filename}");
                    let iso_volid = format!("{}:iso/{used_filename}", iso_st.storage_id);
                    let volume_id = format_import_from_volume(
                        &spec.target_storage_id,
                        &abs_pve_path,
                        target_is_file_storage,
                        spec.format,
                    );
                    self.pending_cleanup.lock().await.insert(
                        volume_id.clone(),
                        StagedCleanup::PveVolume {
                            node: upload_node.clone(),
                            storage_id: iso_st.storage_id.clone(),
                            volid: iso_volid,
                        },
                    );
                    return Ok(ImportedDiskResult { upid, volume_id });
                }
            }
        }

        // --------------------------------------------------------------------
        // Tier 4: Fallback (lokaler PVE-Pfad / Stub-Tests ohne lokale Datei)
        // --------------------------------------------------------------------
        let import_spec = format!(
            "{}:0,import-from={},format={}",
            spec.target_storage_id,
            spec.source_file.display(),
            spec.format.as_str()
        );
        let form = vec![("unused0".to_string(), import_spec)];
        let data = self
            .post_form(
                &format!("nodes/{}/qemu/{}/config", spec.node, spec.vmid),
                &form,
            )
            .await?;

        let upid = data
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| format!("UPID:{}:sync:import:{}", spec.node, spec.vmid));

        if upid.starts_with("UPID:") && !upid.contains(":sync:") {
            self.wait_for_upid(&spec.node, &upid).await?;
        }

        let volume_id = format!(
            "{}:vm-{}-disk-{}",
            spec.target_storage_id,
            spec.vmid,
            spec.device_key.replace(':', "-")
        );

        Ok(ImportedDiskResult { upid, volume_id })
    }

    async fn attach_disk(&self, spec: &AttachDiskSpec) -> Result<String, RunnerError> {
        if let Some((storage_id, _)) = spec.volume_id.split_once(':') {
            self.config
                .storage_guard
                .check_write_target(Some(storage_id), None, None)?;
        }

        let profile = self.feature_profile().await;
        let dev = format!("{}{}", spec.bus.as_str(), spec.slot);
        let mut form = vec![(dev.clone(), spec.volume_id.clone())];
        if spec.bootable {
            if profile.supports_boot_order {
                form.push(("boot".into(), format!("order={dev}")));
            } else {
                form.push(("boot".into(), "c".into()));
                form.push(("bootdisk".into(), dev.clone()));
            }
        }

        if spec.volume_id.contains("import-from=") {
            // Bei `import-from=` fuehrt PVE einen asynchronen Disk-Import per POST aus (liefert UPID).
            let post_res = self
                .post_form(
                    &format!("nodes/{}/qemu/{}/config", spec.node, spec.vmid),
                    &form,
                )
                .await;

            let result = match post_res {
                Ok(data) => {
                    let upid = data
                        .as_str()
                        .map(String::from)
                        .unwrap_or_else(|| format!("UPID:{}:sync:attach:{}", spec.node, spec.vmid));
                    if upid.starts_with("UPID:") && !upid.contains(":sync:") {
                        match self.wait_for_upid(&spec.node, &upid).await {
                            Ok(()) => Ok(upid),
                            Err(e) => Err(e),
                        }
                    } else {
                        Ok(upid)
                    }
                }
                Err(RunnerError::Unauthorized(msg))
                    if spec.volume_id.contains("import-from=/") =>
                {
                    Err(RunnerError::Unauthorized(format!(
                        "{msg} Hinweis fuer Proxmox VE 7.0–8.2: `import-from=<absoluter Pfad>` erfordert `root@pam`-Rechte (API-Token oder Ticket), oder ein Update auf Proxmox VE 8.3+ mit `content=import`-Storage."
                    )))
                }
                Err(e) => Err(e),
            };

            // Temporaere Staging-/Upload-Datei immer best-effort aufraeumen (Erfolg & Fehler).
            self.cleanup_staged_artifact(&spec.volume_id, &spec.node)
                .await;
            return result;
        }

        let data = self
            .put_form(
                &format!("nodes/{}/qemu/{}/config", spec.node, spec.vmid),
                &form,
            )
            .await?;

        Ok(data
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| format!("UPID:{}:sync:attach:{}", spec.node, spec.vmid)))
    }

    async fn apply_config(
        &self,
        node: &str,
        vmid: u32,
        patch: &VmConfigPatch,
    ) -> Result<String, RunnerError> {
        let profile = self.feature_profile().await;
        let mut form = Vec::new();
        for nic in &patch.nics {
            form.push((format!("net{}", nic.index), format_pve_net_spec(nic)));
        }
        if let Some(boot) = &patch.boot_order {
            if profile.supports_boot_order {
                form.push(("boot".into(), format!("order={boot}")));
            } else {
                form.push(("boot".into(), "c".into()));
                let primary = boot.split(';').next().unwrap_or(boot);
                form.push(("bootdisk".into(), primary.to_string()));
            }
        }
        if let Some(onboot) = patch.onboot {
            form.push(("onboot".into(), if onboot { "1" } else { "0" }.into()));
        }

        let data = self
            .put_form(&format!("nodes/{node}/qemu/{vmid}/config"), &form)
            .await?;

        Ok(data
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| format!("UPID:{node}:sync:config:{vmid}")))
    }

    async fn boot(&self, node: &str, vmid: u32) -> Result<String, RunnerError> {
        let data = self
            .post_form(&format!("nodes/{node}/qemu/{vmid}/status/start"), &[])
            .await?;
        let upid = data
            .as_str()
            .ok_or_else(|| RunnerError::Provider("PVE boot lieferte keine UPID.".into()))?
            .to_string();
        self.wait_for_upid(node, &upid).await?;
        Ok(upid)
    }

    async fn stop(&self, node: &str, vmid: u32) -> Result<String, RunnerError> {
        let data = self
            .post_form(&format!("nodes/{node}/qemu/{vmid}/status/stop"), &[])
            .await?;
        let upid = data
            .as_str()
            .ok_or_else(|| RunnerError::Provider("PVE stop lieferte keine UPID.".into()))?
            .to_string();
        self.wait_for_upid(node, &upid).await?;
        Ok(upid)
    }

    async fn task_status(&self, node: &str, upid: &str) -> Result<TargetTaskStatus, RunnerError> {
        if upid.contains(":sync:") {
            return Ok(TargetTaskStatus::Succeeded);
        }
        // Der Task laeuft auf dem Node aus der UPID (z. B. Upload auf dem API-Endpunkt-Node),
        // nicht zwingend auf dem Ziel-Node der VM.
        let task_node = upid_node(upid).unwrap_or(node);
        let encoded_upid = upid.replace('/', "%2F");
        let data = self
            .get_json(
                &format!("nodes/{task_node}/tasks/{encoded_upid}/status"),
                &[],
            )
            .await?;
        let status = data
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("running");
        if status.eq_ignore_ascii_case("stopped") {
            let exit = data
                .get("exitstatus")
                .and_then(Value::as_str)
                .unwrap_or("UNKNOWN");
            if exit.eq_ignore_ascii_case("OK") {
                Ok(TargetTaskStatus::Succeeded)
            } else {
                Ok(TargetTaskStatus::Failed {
                    exit_status: exit.to_string(),
                })
            }
        } else {
            Ok(TargetTaskStatus::Running)
        }
    }

    async fn vm_config(
        &self,
        node: &str,
        vmid: u32,
    ) -> Result<BTreeMap<String, String>, RunnerError> {
        let data = self
            .get_json(&format!("nodes/{node}/qemu/{vmid}/config"), &[])
            .await?;
        Ok(pve_config_map(&data))
    }

    async fn vm_run_state(&self, node: &str, vmid: u32) -> Result<TargetVmRunState, RunnerError> {
        let data = self
            .get_json(&format!("nodes/{node}/qemu/{vmid}/status/current"), &[])
            .await?;
        let status = data
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_ascii_lowercase();
        Ok(match status.as_str() {
            "running" => TargetVmRunState::Running,
            "stopped" => TargetVmRunState::Stopped,
            _ => TargetVmRunState::Other(status),
        })
    }

    async fn agent_ping(&self, node: &str, vmid: u32) -> Result<bool, RunnerError> {
        // PVE: `POST .../agent/ping`; HTTP 500 ("QEMU guest agent is not running") heisst
        // nur "noch nicht da". Rechtefehler werden gemeldet, nicht verschluckt.
        let path = format!("nodes/{node}/qemu/{vmid}/agent/ping");
        match self.post_form(&path, &[]).await {
            Ok(_) => Ok(true),
            Err(RunnerError::Unauthorized(m)) => Err(RunnerError::Unauthorized(m)),
            Err(RunnerError::Provider(m)) if m.contains("(HTTP 501)") => {
                match self.get_json(&path, &[]).await {
                    Ok(_) => Ok(true),
                    Err(RunnerError::Unauthorized(m)) => Err(RunnerError::Unauthorized(m)),
                    Err(_) => Ok(false),
                }
            }
            Err(_) => Ok(false),
        }
    }

    async fn shutdown(
        &self,
        node: &str,
        vmid: u32,
        timeout_seconds: u64,
    ) -> Result<String, RunnerError> {
        let form = vec![
            ("timeout".to_string(), timeout_seconds.max(1).to_string()),
            ("forceStop".to_string(), "0".to_string()),
        ];
        let data = self
            .post_form(&format!("nodes/{node}/qemu/{vmid}/status/shutdown"), &form)
            .await?;
        Ok(data
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| format!("UPID:{node}:sync:shutdown:{vmid}")))
    }

    async fn move_disk_slot(
        &self,
        node: &str,
        vmid: u32,
        from_dev: &str,
        to_dev: &str,
        volume_id: &str,
    ) -> Result<(), RunnerError> {
        if let Some((storage_id, _)) = volume_id.split_once(':') {
            self.config
                .storage_guard
                .check_write_target(Some(storage_id), None, None)?;
        }
        let path = format!("nodes/{node}/qemu/{vmid}/config");
        let moved = |cfg: &BTreeMap<String, String>| {
            cfg.get(to_dev).map(|v| pve_volume_id(v)) == Some(volume_id)
                && !cfg.contains_key(from_dev)
        };

        let cfg = self.vm_config(node, vmid).await?;
        if moved(&cfg) {
            return Ok(());
        }
        if let Some(existing) = cfg.get(to_dev) {
            return Err(reconfig_failed(format!(
                "Zielslot '{to_dev}' von VM {vmid} ist bereits mit '{}' belegt.",
                pve_volume_id(existing)
            )));
        }
        match cfg.get(from_dev).map(|v| pve_volume_id(v)) {
            Some(v) if v == volume_id => {
                // Ein Update: neuer Slot + Loeschen des alten (PVE wertet beides atomar aus).
                self.put_form(
                    &path,
                    &[
                        (to_dev.to_string(), volume_id.to_string()),
                        ("delete".to_string(), from_dev.to_string()),
                    ],
                )
                .await?;
            }
            Some(other) => {
                return Err(reconfig_failed(format!(
                    "Slot '{from_dev}' von VM {vmid} haelt '{other}' statt '{volume_id}'."
                )));
            }
            None if find_unused_key(&cfg, volume_id).is_some() => {
                // Wiederaufnahme: Volume wurde bereits abgehaengt (unusedN).
                self.put_form(&path, &[(to_dev.to_string(), volume_id.to_string())])
                    .await?;
            }
            None => {
                return Err(reconfig_failed(format!(
                    "Volume '{volume_id}' ist an VM {vmid} weder an '{from_dev}' noch als unusedN vorhanden."
                )));
            }
        }

        let mut after = self.vm_config(node, vmid).await?;
        if !moved(&after)
            && !after.contains_key(from_dev)
            && !after.contains_key(to_dev)
            && find_unused_key(&after, volume_id).is_some()
        {
            // PVE hat nur abgehaengt: Volume aus unusedN erneut an den Zielslot haengen.
            self.put_form(&path, &[(to_dev.to_string(), volume_id.to_string())])
                .await?;
            after = self.vm_config(node, vmid).await?;
        }
        if !moved(&after) {
            return Err(reconfig_failed(format!(
                "Nach dem Umhaengen '{from_dev}' -> '{to_dev}' zeigt VM {vmid} {}='{}', {}='{}'.",
                to_dev,
                after.get(to_dev).map(String::as_str).unwrap_or("-"),
                from_dev,
                after.get(from_dev).map(String::as_str).unwrap_or("-"),
            )));
        }
        if let Some(key) = find_unused_key(&after, volume_id) {
            // Niemals loeschen: das Volume haengt aktiv an `to_dev`.
            tracing::warn!(
                vmid,
                key,
                volume_id,
                "Boot-Volume zusaetzlich als unusedN eingetragen; bitte manuell bereinigen"
            );
        }
        Ok(())
    }

    async fn remove_activation_dummy_disk(
        &self,
        node: &str,
        vmid: u32,
        dev: &str,
        volume_id: &str,
    ) -> Result<DummyDiskRemoval, RunnerError> {
        if let Some((storage_id, _)) = volume_id.split_once(':') {
            self.config
                .storage_guard
                .check_write_target(Some(storage_id), None, None)?;
        }
        let path = format!("nodes/{node}/qemu/{vmid}/config");
        let cfg = self.vm_config(node, vmid).await?;
        let mut acted = false;
        match cfg.get(dev).map(|v| pve_volume_id(v)) {
            Some(v) if v == volume_id => {
                self.put_form(&path, &[("delete".to_string(), dev.to_string())])
                    .await?;
                acted = true;
            }
            Some(other) => {
                return Err(dummy_mismatch(format!(
                    "Slot '{dev}' von VM {vmid} haelt '{other}' statt der Dummy-Disk '{volume_id}'; nichts geloescht."
                )));
            }
            None => {}
        }

        let cfg = self.vm_config(node, vmid).await?;
        if let Some(active) = active_slot_with_volume(&cfg, volume_id) {
            return Err(dummy_mismatch(format!(
                "Dummy-Volume '{volume_id}' haengt an VM {vmid} noch aktiv an '{active}'; nichts geloescht."
            )));
        }
        let Some(unused_key) = find_unused_key(&cfg, volume_id) else {
            return Ok(if acted {
                DummyDiskRemoval::Removed
            } else {
                DummyDiskRemoval::AlreadyAbsent
            });
        };
        // `delete=unusedN` gibt das Volume frei (PVE prueft selbst, dass es nirgends mehr haengt).
        self.put_form(&path, &[("delete".to_string(), unused_key.clone())])
            .await?;
        let after = self.vm_config(node, vmid).await?;
        if find_unused_key(&after, volume_id).is_some()
            || active_slot_with_volume(&after, volume_id).is_some()
        {
            return Err(dummy_mismatch(format!(
                "Dummy-Volume '{volume_id}' ist an VM {vmid} nach 'delete={unused_key}' noch eingetragen."
            )));
        }
        Ok(DummyDiskRemoval::Removed)
    }
}

/// PVE-Config-Objekt als String-Map (Zahlen/Booleans werden zu Strings).
fn pve_config_map(data: &Value) -> BTreeMap<String, String> {
    data.as_object()
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| {
                    let s = match v {
                        Value::Null => return None,
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    Some((k.clone(), s))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn find_unused_key(cfg: &BTreeMap<String, String>, volume_id: &str) -> Option<String> {
    cfg.iter()
        .find(|(k, v)| k.starts_with("unused") && pve_volume_id(v) == volume_id)
        .map(|(k, _)| k.clone())
}

fn active_slot_with_volume(cfg: &BTreeMap<String, String>, volume_id: &str) -> Option<String> {
    cfg.iter()
        .find(|(k, v)| !k.starts_with("unused") && pve_volume_id(v) == volume_id)
        .map(|(k, _)| k.clone())
}

fn reconfig_failed(msg: String) -> RunnerError {
    RunnerError::coded(
        MIG_WIN_VIRTIO_ACTIVATION_RECONFIG_FAILED,
        msg,
        Some("VM-Konfiguration auf dem Proxmox-Node pruefen (qm config); Boot-Disk manuell an den geplanten scsi-Slot haengen.".into()),
        StatusCode::CONFLICT,
    )
}

fn dummy_mismatch(msg: String) -> RunnerError {
    RunnerError::coded(
        MIG_WIN_VIRTIO_ACTIVATION_DUMMY_MISMATCH,
        msg,
        Some(
            "Dummy-Disk manuell pruefen; es wird nur das selbst angelegte Volume entfernt.".into(),
        ),
        StatusCode::CONFLICT,
    )
}

fn sanitize_device_key(key: &str) -> String {
    let cleaned: String = key
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "disk0".to_string()
    } else {
        trimmed.to_string()
    }
}

fn format_import_from_volume(
    target_storage_id: &str,
    import_source: &str,
    target_is_file_storage: bool,
    format: DiskFormat,
) -> String {
    if target_is_file_storage {
        format!(
            "{target_storage_id}:0,import-from={import_source},format={}",
            format.as_str()
        )
    } else {
        format!("{target_storage_id}:0,import-from={import_source}")
    }
}

/// Liefert den Node-Namen aus einer PVE-UPID (`UPID:<node>:...`).
pub fn upid_node(upid: &str) -> Option<&str> {
    let mut parts = upid.split(':');
    if parts.next()? != "UPID" {
        return None;
    }
    parts.next().filter(|n| !n.is_empty())
}

/// Extrahiert `(import_storage, "<import_storage>:import/<file>")` aus einer PVE `import-from=`-Spec.
fn extract_import_source_volume(volume_spec: &str) -> Option<(String, String)> {
    for part in volume_spec.split(',') {
        if let Some(val) = part.strip_prefix("import-from=") {
            if let Some((storage, rest)) = val.split_once(":import/") {
                if !storage.is_empty() && !rest.is_empty() {
                    return Some((storage.to_string(), val.to_string()));
                }
            }
        }
    }
    None
}

fn format_pve_net_spec(nic: &TargetNicSpec) -> String {
    let mut s = nic.model.as_str().to_string();
    if let Some(mac) = &nic.mac_address {
        s.push('=');
        s.push_str(&mac.to_ascii_uppercase());
    }
    s.push_str(&format!(",bridge={}", nic.bridge));
    if let Some(vlan) = nic.vlan_id {
        s.push_str(&format!(",tag={vlan}"));
    }
    if nic.link_down {
        s.push_str(",link_down=1");
    } else {
        s.push_str(",link_down=0");
    }
    s
}

fn parse_pve_storage_type(raw: &str) -> TargetStorageType {
    match raw.to_ascii_lowercase().as_str() {
        "dir" => TargetStorageType::Dir,
        "nfs" => TargetStorageType::Nfs,
        "cifs" => TargetStorageType::Cifs,
        "lvmthin" => TargetStorageType::Lvmthin,
        "zfspool" => TargetStorageType::Zfspool,
        "rbd" => TargetStorageType::Rbd,
        "pbs" => TargetStorageType::Pbs,
        _ => TargetStorageType::Unknown,
    }
}

// ============================================================================
// Phase 3: Ziel-Cluster-Status, Placement-Inventar und Proxmox-HA (PVE 7.x–9.x)
// ============================================================================

/// HA-Objekt existiert mit abweichenden Attributen und gehoert nicht zu zerolog-migrate.
pub const MIG_HA_CONFLICT: &str = "MIG-HA-CONFLICT";
/// Upload auf anderen Node als die Ziel-VM ohne Shared-Import-Storage.
pub const MIG_TGT_IMPORT_NOT_SHARED: &str = "MIG-TGT-IMPORT-NOT-SHARED";
/// Mehr-Node-Cluster ohne Quorum: Schreiboperationen werden vorab blockiert.
pub const MIG_TGT_NO_QUORUM: &str = "MIG-TGT-NO-QUORUM";
/// HA-Uebersetzung passt nicht zur erkannten PVE-Hauptversion (Gruppen vs. Rules).
pub const MIG_HA_VERSION_MISMATCH: &str = "MIG-HA-VERSION-MISMATCH";
/// Kommentar-Praefix, an dem eigene HA-Objekte erkannt werden.
pub const HA_OWNER_PREFIX: &str = "zerolog-migrate";

/// Maximale Wiederholungen bei PVE-Lock-Konflikten (`can't lock file ... got timeout`).
const PVE_LOCK_RETRY_MAX: u32 = 5;
const PVE_LOCK_BACKOFF_CAP_MS: u64 = 5_000;

const GIB: u64 = 1024 * 1024 * 1024;

/// Toleranz fuer voruebergehende Transportfehler beim Task-Polling.
const TASK_POLL_TRANSIENT_RETRIES: u32 = 12;

/// Transportfehler ohne HTTP-Antwort (Verbindungsabbruch, Timeout beim Senden).
pub fn is_transient_transport_error(err: &RunnerError) -> bool {
    let RunnerError::Provider(msg) = err else {
        return false;
    };
    let m = msg.to_ascii_lowercase();
    !m.contains("(http ")
        && (m.contains("error sending request")
            || m.contains("connection reset")
            || m.contains("connection refused")
            || m.contains("operation timed out"))
}

/// Max. Wiederholungen fuer HA-Regeln, solange der HA-Manager die Nodes noch nicht kennt.
const HA_RULE_NODE_WAIT_ATTEMPTS: u32 = 40;

/// PVE 9 lehnt Affinitaetsregeln ab, solange der HA-Manager (CRM) noch keine Nodes erfasst hat.
pub fn is_ha_nodes_not_ready_error(err: &RunnerError) -> bool {
    let RunnerError::Provider(msg) = err else {
        return false;
    };
    msg.to_ascii_lowercase()
        .contains("more resources than available nodes")
}

/// Erkennt transiente PVE-Lock-Fehler (HTTP 500), bei denen die Operation nicht ausgefuehrt
/// wurde und ein Retry sicher ist: `can't lock file '/var/lock/qemu-server/lock-<vmid>.conf'
/// - got timeout`, `cfs-lock ... got lock request timeout`.
pub fn is_pve_lock_error(err: &RunnerError) -> bool {
    let RunnerError::Provider(msg) = err else {
        return false;
    };
    if !msg.contains("(HTTP 500)") {
        return false;
    }
    let m = msg.to_ascii_lowercase();
    m.contains("can't lock file")
        || m.contains("got lock request timeout")
        || m.contains("got timeout")
        // Live im 3-Node-Lab: `qmstart` direkt nach dem `import-from`-Task scheitert, solange der
        // Import-Worker die VM-Config noch haelt ("got no worker upid - start worker failed").
        || m.contains("start worker failed")
}

fn json_bool(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64().map(|i| i != 0).unwrap_or(false),
        Some(Value::String(s)) => matches!(s.trim(), "1" | "true" | "yes" | "on"),
        _ => false,
    }
}

fn json_u32(v: Option<&Value>) -> Option<u32> {
    match v {
        Some(Value::Number(n)) => n.as_u64().map(|x| x as u32),
        Some(Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    }
}

fn json_u64(v: Option<&Value>) -> Option<u64> {
    match v {
        Some(Value::Number(n)) => n.as_u64().or_else(|| n.as_f64().map(|f| f as u64)),
        Some(Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    }
}

fn json_string(v: Option<&Value>) -> Option<String> {
    match v {
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split([',', ';', ' '])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// `"n1:2,n2"` -> `[("n1",2),("n2",0)]` (fehlende Prioritaet = 0, PVE-Default).
pub fn parse_node_priority_list(raw: &str) -> Vec<(String, u32)> {
    split_csv(raw)
        .into_iter()
        .map(|entry| match entry.split_once(':') {
            Some((n, p)) => (n.trim().to_string(), p.trim().parse().unwrap_or(0)),
            None => (entry, 0),
        })
        .collect()
}

/// `[("n1",2),("n2",0)]` -> `"n1:2,n2"`.
pub fn format_node_priority_list(nodes: &[(String, u32)]) -> String {
    nodes
        .iter()
        .map(|(n, p)| {
            if *p == 0 {
                n.clone()
            } else {
                format!("{n}:{p}")
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn sorted_nodes(nodes: &[(String, u32)]) -> Vec<(String, u32)> {
    let mut v = nodes.to_vec();
    v.sort();
    v.dedup();
    v
}

fn sorted_strings(items: &[String]) -> Vec<String> {
    let mut v = items.to_vec();
    v.sort();
    v.dedup();
    v
}

fn pve_ha_state_str(state: PveHaState) -> &'static str {
    match state {
        PveHaState::Started => "started",
        PveHaState::Stopped => "stopped",
        PveHaState::Ignored => "ignored",
    }
}

fn ha_rule_type_str(t: HaRuleType) -> &'static str {
    match t {
        HaRuleType::NodeAffinity => "node-affinity",
        HaRuleType::ResourceAffinity => "resource-affinity",
    }
}

fn ha_affinity_str(a: HaAffinity) -> &'static str {
    match a {
        HaAffinity::Positive => "positive",
        HaAffinity::Negative => "negative",
    }
}

fn bool_param(b: bool) -> String {
    if b { "1" } else { "0" }.to_string()
}

fn is_ours(comment: Option<&str>) -> bool {
    comment
        .map(|c| c.trim_start().starts_with(HA_OWNER_PREFIX))
        .unwrap_or(false)
}

/// Parst `GET /cluster/status`. Standalone-Node (ohne `type=cluster`) gilt als quorate.
pub fn parse_cluster_status(data: &Value) -> TargetClusterStatus {
    let mut cluster_name = None;
    let mut quorate: Option<bool> = None;
    let mut declared_nodes: Option<u32> = None;
    let mut expected_votes = None;
    let mut nodes = Vec::new();
    if let Some(arr) = data.as_array() {
        for entry in arr {
            match entry.get("type").and_then(Value::as_str) {
                Some("cluster") => {
                    cluster_name = json_string(entry.get("name"));
                    quorate = Some(json_bool(entry.get("quorate")));
                    declared_nodes = json_u32(entry.get("nodes"));
                    // Nicht dokumentiert; nur uebernehmen, falls eine Version es liefert.
                    expected_votes = json_u32(entry.get("expected_votes"));
                }
                Some("node") => {
                    let Some(name) = json_string(entry.get("name")) else {
                        continue;
                    };
                    nodes.push(TargetClusterNode {
                        name,
                        nodeid: json_u32(entry.get("nodeid")),
                        online: json_bool(entry.get("online")),
                        ip: json_string(entry.get("ip")),
                        local: json_bool(entry.get("local")),
                    });
                }
                _ => {}
            }
        }
    }
    nodes.sort_by(|a, b| a.name.cmp(&b.name));
    let node_count = declared_nodes
        .unwrap_or(0)
        .max(u32::try_from(nodes.len()).unwrap_or(u32::MAX));
    TargetClusterStatus {
        quorate: if cluster_name.is_some() || quorate.is_some() {
            quorate.unwrap_or(false)
        } else {
            true
        },
        cluster_name,
        nodes,
        node_count,
        expected_votes,
    }
}

/// Parst `GET /cluster/ha/resources`.
pub fn parse_ha_resources(data: &Value) -> Vec<ObservedHaResource> {
    let mut out = Vec::new();
    for item in data.as_array().into_iter().flatten() {
        let Some(sid) = json_string(item.get("sid")) else {
            continue;
        };
        let raw_state = json_string(item.get("state")).unwrap_or_else(|| "started".into());
        // `enabled` ist der Alt-Alias fuer `started` (PVE 7+).
        let state = if raw_state == "enabled" {
            "started".to_string()
        } else {
            raw_state
        };
        out.push(ObservedHaResource {
            sid,
            state,
            group: json_string(item.get("group")),
            max_restart: json_u32(item.get("max_restart")),
            max_relocate: json_u32(item.get("max_relocate")),
            comment: json_string(item.get("comment")),
        });
    }
    out
}

/// Parst `GET /cluster/ha/groups` (PVE 7/8).
pub fn parse_ha_groups(data: &Value) -> Vec<ObservedHaGroup> {
    let mut out = Vec::new();
    for item in data.as_array().into_iter().flatten() {
        let Some(group) = json_string(item.get("group")) else {
            continue;
        };
        out.push(ObservedHaGroup {
            group,
            nodes: parse_node_priority_list(
                item.get("nodes")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            ),
            restricted: json_bool(item.get("restricted")),
            nofailback: json_bool(item.get("nofailback")),
            comment: json_string(item.get("comment")),
        });
    }
    out
}

/// Parst `GET /cluster/ha/rules` (PVE 9). Feldnamen laut pve-ha-manager 5.x: `rule`, `type`,
/// `resources`, `nodes`, `strict`, `affinity`, `disable`, `comment`. Tolerant: `resources`
/// und `nodes` koennen als String oder Array kommen; `id` dient als Fallback fuer `rule`.
pub fn parse_ha_rules(data: &Value) -> Vec<ObservedHaRule> {
    let list_or_csv = |v: Option<&Value>| -> Vec<String> {
        match v {
            Some(Value::String(s)) => split_csv(s),
            Some(Value::Array(a)) => a.iter().filter_map(|x| json_string(Some(x))).collect(),
            _ => Vec::new(),
        }
    };
    let mut out = Vec::new();
    for item in data.as_array().into_iter().flatten() {
        let Some(rule) = json_string(item.get("rule")).or_else(|| json_string(item.get("id")))
        else {
            continue;
        };
        let nodes = list_or_csv(item.get("nodes")).join(",");
        out.push(ObservedHaRule {
            rule,
            rule_type: json_string(item.get("type")).unwrap_or_default(),
            resources: list_or_csv(item.get("resources")),
            nodes: parse_node_priority_list(&nodes),
            strict: json_bool(item.get("strict")),
            affinity: json_string(item.get("affinity")),
            disable: json_bool(item.get("disable")),
            comment: json_string(item.get("comment")),
        });
    }
    out
}

/// Parst `GET /cluster/ha/status/current` (service-, quorum- und master-Eintraege).
pub fn parse_ha_status(
    data: &Value,
) -> (Vec<ObservedHaServiceStatus>, Option<bool>, Option<String>) {
    let mut services = Vec::new();
    let mut quorum = None;
    let mut master = None;
    for item in data.as_array().into_iter().flatten() {
        let id = json_string(item.get("id")).unwrap_or_default();
        match item.get("type").and_then(Value::as_str) {
            Some("service") => {
                let sid = json_string(item.get("sid"))
                    .or_else(|| id.strip_prefix("service:").map(String::from));
                if let Some(sid) = sid {
                    services.push(ObservedHaServiceStatus {
                        sid,
                        node: json_string(item.get("node")),
                        state: json_string(item.get("state")),
                        crm_state: json_string(item.get("crm_state")),
                        request_state: json_string(item.get("request_state")),
                    });
                }
            }
            Some("quorum") => {
                quorum = json_string(item.get("status")).map(|s| s.eq_ignore_ascii_case("OK"));
            }
            Some("master") => master = json_string(item.get("node")),
            _ => {}
        }
    }
    (services, quorum, master)
}

fn resource_params(
    spec: &HaResourceSpec,
    with_group: bool,
    for_update: bool,
) -> Vec<(String, String)> {
    let mut p = Vec::new();
    if !for_update {
        p.push(("sid".to_string(), spec.sid.clone()));
    }
    p.push((
        "state".to_string(),
        pve_ha_state_str(spec.state).to_string(),
    ));
    if with_group {
        if let Some(g) = &spec.group {
            p.push(("group".to_string(), g.clone()));
        } else if for_update {
            p.push(("delete".to_string(), "group".to_string()));
        }
    }
    p.push(("max_restart".to_string(), spec.max_restart.to_string()));
    p.push(("max_relocate".to_string(), spec.max_relocate.to_string()));
    p.push(("comment".to_string(), spec.comment.clone()));
    p
}

fn group_params(spec: &HaGroupSpec, for_update: bool) -> Vec<(String, String)> {
    let mut p = Vec::new();
    if !for_update {
        p.push(("group".to_string(), spec.group.clone()));
    }
    p.push(("nodes".to_string(), format_node_priority_list(&spec.nodes)));
    p.push(("restricted".to_string(), bool_param(spec.restricted)));
    p.push(("nofailback".to_string(), bool_param(spec.nofailback)));
    p.push(("comment".to_string(), spec.comment.clone()));
    p
}

fn rule_params(spec: &HaRuleSpec, for_update: bool) -> Vec<(String, String)> {
    let mut p = Vec::new();
    if !for_update {
        p.push(("rule".to_string(), spec.rule.clone()));
    }
    // UNSICHER: PUT /cluster/ha/rules/{rule} verlangt laut API-Viewer ebenfalls `type`
    // (SectionConfig-Update); wir senden es in beiden Faellen mit.
    p.push((
        "type".to_string(),
        ha_rule_type_str(spec.rule_type).to_string(),
    ));
    p.push(("resources".to_string(), spec.resources.join(",")));
    match spec.rule_type {
        HaRuleType::NodeAffinity => {
            p.push(("nodes".to_string(), format_node_priority_list(&spec.nodes)));
            p.push(("strict".to_string(), bool_param(spec.strict)));
        }
        HaRuleType::ResourceAffinity => {
            let aff = spec.affinity.unwrap_or(HaAffinity::Negative);
            p.push(("affinity".to_string(), ha_affinity_str(aff).to_string()));
        }
    }
    if for_update {
        p.push(("disable".to_string(), "0".to_string()));
    }
    p.push(("comment".to_string(), spec.comment.clone()));
    p
}

/// Vergleicht Soll und Ist; liefert `(funktional_gleich, kommentar_gleich)`.
fn compare_resource(
    obs: &ObservedHaResource,
    spec: &HaResourceSpec,
    with_group: bool,
) -> (bool, bool) {
    let functional = obs.state == pve_ha_state_str(spec.state)
        && (!with_group || obs.group == spec.group)
        && obs.max_restart.unwrap_or(1) == spec.max_restart
        && obs.max_relocate.unwrap_or(1) == spec.max_relocate;
    (
        functional,
        obs.comment.as_deref().unwrap_or("") == spec.comment,
    )
}

fn compare_group(obs: &ObservedHaGroup, spec: &HaGroupSpec) -> (bool, bool) {
    let functional = sorted_nodes(&obs.nodes) == sorted_nodes(&spec.nodes)
        && obs.restricted == spec.restricted
        && obs.nofailback == spec.nofailback;
    (
        functional,
        obs.comment.as_deref().unwrap_or("") == spec.comment,
    )
}

fn compare_rule(obs: &ObservedHaRule, spec: &HaRuleSpec) -> (bool, bool) {
    let mut functional = obs.rule_type == ha_rule_type_str(spec.rule_type)
        && sorted_strings(&obs.resources) == sorted_strings(&spec.resources)
        && !obs.disable;
    match spec.rule_type {
        HaRuleType::NodeAffinity => {
            functional &=
                sorted_nodes(&obs.nodes) == sorted_nodes(&spec.nodes) && obs.strict == spec.strict;
        }
        HaRuleType::ResourceAffinity => {
            let want = ha_affinity_str(spec.affinity.unwrap_or(HaAffinity::Negative));
            functional &= obs.affinity.as_deref() == Some(want);
        }
    }
    (
        functional,
        obs.comment.as_deref().unwrap_or("") == spec.comment,
    )
}

fn decide(
    kind: HaObjectKind,
    id: &str,
    existing: Option<((bool, bool), Option<&str>)>,
    create_params: Vec<(String, String)>,
    update_params: Vec<(String, String)>,
) -> HaApplyAction {
    let (outcome, detail, params) = match existing {
        None => (HaApplyOutcome::Create, "fehlt".to_string(), create_params),
        Some(((true, true), _)) => (HaApplyOutcome::Skip, "identisch".to_string(), Vec::new()),
        Some(((_, _), comment)) if is_ours(comment) => (
            HaApplyOutcome::Update,
            "eigenes Objekt weicht ab".to_string(),
            update_params,
        ),
        Some(((true, false), _)) => (
            HaApplyOutcome::Skip,
            "fremdes Objekt, funktional identisch (Kommentar abweichend)".to_string(),
            Vec::new(),
        ),
        Some(((false, _), comment)) => (
            HaApplyOutcome::Conflict,
            format!(
                "fremdes Objekt mit abweichenden Attributen (Kommentar: {:?})",
                comment.unwrap_or("")
            ),
            Vec::new(),
        ),
    };
    HaApplyAction {
        kind,
        id: id.to_string(),
        outcome,
        detail,
        params,
    }
}

/// Reine Diff-Logik Soll (Uebersetzung) gegen Ist (Snapshot). Reihenfolge = Ausfuehrungsreihenfolge:
/// Gruppen-Modus (PVE 7/8): Gruppen vor Ressourcen (Ressourcen referenzieren Gruppen).
/// Rules-Modus (PVE 9): Ressourcen vor Regeln (Regeln referenzieren HA-Ressourcen; UNSICHER,
/// ob PVE Regeln auf noch unbekannte Ressourcen ablehnt, daher die sichere Reihenfolge).
pub fn plan_ha_changes(
    snapshot: &HaSnapshot,
    translation: &HaTranslation,
    rules_mode: bool,
) -> Vec<HaApplyAction> {
    let mut actions = Vec::new();
    let with_group = !rules_mode;

    let resource_actions: Vec<HaApplyAction> = translation
        .resources
        .iter()
        .map(|spec| {
            let existing = snapshot.resources.iter().find(|r| r.sid == spec.sid);
            decide(
                HaObjectKind::Resource,
                &spec.sid,
                existing.map(|o| (compare_resource(o, spec, with_group), o.comment.as_deref())),
                resource_params(spec, with_group, false),
                resource_params(spec, with_group, true),
            )
        })
        .collect();

    if rules_mode {
        actions.extend(resource_actions);
        for spec in &translation.rules {
            let existing = snapshot.rules.iter().find(|r| r.rule == spec.rule);
            actions.push(decide(
                HaObjectKind::Rule,
                &spec.rule,
                existing.map(|o| (compare_rule(o, spec), o.comment.as_deref())),
                rule_params(spec, false),
                rule_params(spec, true),
            ));
        }
    } else {
        for spec in &translation.groups {
            let existing = snapshot.groups.iter().find(|g| g.group == spec.group);
            actions.push(decide(
                HaObjectKind::Group,
                &spec.group,
                existing.map(|o| (compare_group(o, spec), o.comment.as_deref())),
                group_params(spec, false),
                group_params(spec, true),
            ));
        }
        actions.extend(resource_actions);
    }
    actions
}

/// Fasst Aktionen zu einem Bericht zusammen.
pub fn summarize_ha_actions(actions: Vec<HaApplyAction>, dry_run: bool) -> HaApplyReport {
    let mut report = HaApplyReport {
        dry_run,
        ..HaApplyReport::default()
    };
    for a in &actions {
        let label = format!("{:?}:{}", a.kind, a.id).to_ascii_lowercase();
        match a.outcome {
            HaApplyOutcome::Create => report.created.push(label),
            HaApplyOutcome::Update => report.updated.push(label),
            HaApplyOutcome::Skip => report.skipped.push(label),
            HaApplyOutcome::Conflict => report.conflicts.push(format!("{label} ({})", a.detail)),
        }
    }
    report.actions = actions;
    report
}

/// Prueft die Laufzeitzustaende der HA-Dienste; liefert die noch nicht passenden SIDs.
pub fn pending_ha_services(
    services: &[ObservedHaServiceStatus],
    translation: &HaTranslation,
) -> Vec<String> {
    let mut pending = Vec::new();
    for spec in &translation.resources {
        if spec.state == PveHaState::Ignored {
            continue;
        }
        let want = pve_ha_state_str(spec.state);
        let ok = services
            .iter()
            .find(|s| s.sid == spec.sid)
            .map(|s| s.state.as_deref() == Some(want))
            .unwrap_or(false);
        if !ok {
            let seen = services
                .iter()
                .find(|s| s.sid == spec.sid)
                .and_then(|s| s.state.clone())
                .unwrap_or_else(|| "nicht im HA-Status".to_string());
            pending.push(format!("{} (erwartet {want}, ist {seen})", spec.sid));
        }
    }
    pending
}

fn ha_path(kind: HaObjectKind) -> &'static str {
    match kind {
        HaObjectKind::Group => "cluster/ha/groups",
        HaObjectKind::Rule => "cluster/ha/rules",
        HaObjectKind::Resource => "cluster/ha/resources",
    }
}

impl ProxmoxClient {
    fn lock_backoff(&self, attempt: u32) -> Duration {
        let base = self.config.task_poll_interval_ms.max(10);
        let ms = base
            .saturating_mul(1u64 << attempt.min(16))
            .min(PVE_LOCK_BACKOFF_CAP_MS);
        Duration::from_millis(ms)
    }

    /// Erkannte PVE-Hauptversion (falls ermittelbar).
    pub async fn detected_major(&self) -> Option<u32> {
        self.feature_profile().await.version.map(|v| v.major)
    }

    /// GET, der fehlende/abgekuendigte Endpunkte (404/501/400, "deprecated", "migrated",
    /// "not implemented") als `None` behandelt statt als Fehler.
    async fn get_json_optional(&self, api_path: &str) -> Result<Option<Value>, RunnerError> {
        match self.get_json(api_path, &[]).await {
            Ok(v) => Ok(Some(v)),
            Err(RunnerError::Provider(msg)) => {
                let m = msg.to_ascii_lowercase();
                if m.contains("(http 404)")
                    || m.contains("(http 501)")
                    || m.contains("(http 400)")
                    || m.contains("deprecated")
                    || m.contains("migrated")
                    || m.contains("not implemented")
                {
                    Ok(None)
                } else {
                    Err(RunnerError::Provider(msg))
                }
            }
            Err(e) => Err(e),
        }
    }

    /// Blockiert Schreiboperationen, wenn ein Mehr-Node-Cluster nachweislich kein Quorum hat.
    /// Ist `/cluster/status` nicht abrufbar, wird nicht blockiert (aeltere/Stub-Ziele).
    pub async fn ensure_quorum(&self) -> Result<(), RunnerError> {
        let Ok(data) = self.get_json("cluster/status", &[]).await else {
            return Ok(());
        };
        if let Some(msg) = parse_cluster_status(&data).quorum_blocker() {
            return Err(RunnerError::coded(
                MIG_TGT_NO_QUORUM,
                msg,
                Some("Quorum wiederherstellen (pvecm status) bevor geschrieben wird.".into()),
                StatusCode::CONFLICT,
            ));
        }
        Ok(())
    }

    /// Prueft, ob Uebersetzungsmodus und erkannte PVE-Version zusammenpassen.
    async fn rules_mode_for(&self, translation: &HaTranslation) -> Result<bool, RunnerError> {
        let want_rules = translation.mode == HaTranslationMode::NativeRules;
        if let Some(major) = self.detected_major().await {
            let have_rules = major >= 9;
            if have_rules != want_rules {
                return Err(RunnerError::coded(
                    MIG_HA_VERSION_MISMATCH,
                    format!(
                        "HA-Uebersetzung fuer PVE {} ({:?}) passt nicht zum Ziel PVE {major}.",
                        translation.pve_major, translation.mode
                    ),
                    Some("translate_ha mit der erkannten PVE-Hauptversion neu erzeugen.".into()),
                    StatusCode::CONFLICT,
                ));
            }
        }
        Ok(want_rules)
    }
}

#[async_trait]
impl TargetClusterHa for ProxmoxClient {
    async fn cluster_status(&self) -> Result<TargetClusterStatus, RunnerError> {
        let data = self.get_json("cluster/status", &[]).await?;
        Ok(parse_cluster_status(&data))
    }

    async fn placement_nodes(
        &self,
        storage_ids: &[String],
    ) -> Result<TargetPlacementInventory, RunnerError> {
        let data = self.get_json("nodes", &[]).await?;
        let mut raw_nodes: Vec<(String, u64, u32, bool)> = Vec::new();
        for item in data.as_array().into_iter().flatten() {
            let Some(name) = json_string(item.get("node")) else {
                continue;
            };
            let online = item
                .get("status")
                .and_then(Value::as_str)
                .map(|s| s.eq_ignore_ascii_case("online"))
                .unwrap_or(false);
            raw_nodes.push((
                name,
                json_u64(item.get("maxmem")).unwrap_or(0),
                json_u32(item.get("maxcpu")).unwrap_or(0),
                online,
            ));
        }
        raw_nodes.sort_by(|a, b| a.0.cmp(&b.0));

        // Storage-Konfiguration (cluster-weit) fuer shared-Flag und Node-Einschraenkung.
        let storage_cfg = if storage_ids.is_empty() {
            Value::Array(Vec::new())
        } else {
            self.get_json("storage", &[]).await?
        };
        let mut storages = Vec::new();
        let mut local_bytes: HashMap<String, u64> = HashMap::new();
        let mut shared_bytes: HashMap<String, u64> = HashMap::new();
        for sid in storage_ids {
            let cfg = storage_cfg
                .as_array()
                .into_iter()
                .flatten()
                .find(|s| s.get("storage").and_then(Value::as_str) == Some(sid.as_str()));
            let shared = cfg.map(|c| json_bool(c.get("shared"))).unwrap_or(false);
            let restricted: Vec<String> = cfg
                .and_then(|c| c.get("nodes"))
                .and_then(Value::as_str)
                .map(split_csv)
                .unwrap_or_default();
            for (node, _, _, online) in &raw_nodes {
                if !restricted.is_empty() && !restricted.contains(node) {
                    continue;
                }
                let (active, total, avail) = if *online {
                    match self
                        .get_json(&format!("nodes/{node}/storage/{sid}/status"), &[])
                        .await
                    {
                        Ok(st) => (
                            st.get("active").map(|v| json_bool(Some(v))).unwrap_or(true),
                            json_u64(st.get("total")).unwrap_or(0),
                            json_u64(st.get("avail")).unwrap_or(0),
                        ),
                        Err(_) => (false, 0, 0),
                    }
                } else {
                    (false, 0, 0)
                };
                if active {
                    if shared {
                        let e = shared_bytes.entry(sid.clone()).or_insert(0);
                        *e = (*e).max(avail);
                    } else {
                        *local_bytes.entry(node.clone()).or_insert(0) += avail;
                    }
                }
                storages.push(PlacementStorageCapacity {
                    storage_id: sid.clone(),
                    node: node.clone(),
                    shared,
                    active,
                    total_bytes: total,
                    avail_bytes: avail,
                });
            }
        }

        // Storage = freie Kapazitaet (bestehende Daten belegen dauerhaft Platz); RAM/CPU physisch.
        let nodes = raw_nodes
            .into_iter()
            .map(|(name, maxmem, maxcpu, online)| PlacementNode {
                storage_gb: local_bytes.get(&name).copied().unwrap_or(0) / GIB,
                name,
                ram_mb: maxmem / (1024 * 1024),
                vcpu: maxcpu,
                online,
                labels: Vec::new(),
            })
            .collect();

        Ok(TargetPlacementInventory {
            nodes,
            storages,
            shared_storage_gb: shared_bytes.values().sum::<u64>() / GIB,
            storage_ids: storage_ids.to_vec(),
        })
    }

    async fn ha_snapshot(&self) -> Result<HaSnapshot, RunnerError> {
        let pve_major = self.detected_major().await;
        let resources = self
            .get_json("cluster/ha/resources", &[])
            .await
            .map(|v| parse_ha_resources(&v))?;
        // PVE 9 hat Gruppen in Node-Affinity-Regeln migriert -> Gruppen-API nicht mehr anfassen.
        let groups_raw = if pve_major.map(|m| m < 9).unwrap_or(true) {
            self.get_json_optional("cluster/ha/groups").await?
        } else {
            None
        };
        // PVE < 9 kennt `/cluster/ha/rules` nicht -> nicht abfragen (spart 501-Rauschen im Log).
        let rules_raw = if pve_major.map(|m| m >= 9).unwrap_or(true) {
            self.get_json_optional("cluster/ha/rules").await?
        } else {
            None
        };
        let status_raw = self
            .get_json_optional("cluster/ha/status/current")
            .await?
            .unwrap_or(Value::Array(Vec::new()));
        let (services, ha_quorum_ok, master_node) = parse_ha_status(&status_raw);
        Ok(HaSnapshot {
            pve_major,
            resources,
            groups_supported: groups_raw.is_some(),
            groups: groups_raw.as_ref().map(parse_ha_groups).unwrap_or_default(),
            rules_supported: rules_raw.is_some(),
            rules: rules_raw.as_ref().map(parse_ha_rules).unwrap_or_default(),
            services,
            ha_quorum_ok,
            master_node,
        })
    }

    async fn ha_write_preflight(&self) -> Result<HaPermissionPreflight, RunnerError> {
        let profile = self.feature_profile().await;
        if !profile.supports_access_permissions {
            return Ok(HaPermissionPreflight {
                check: "ha_write".into(),
                ok: true,
                missing_privileges: Vec::new(),
            });
        }
        let data = self.get_json("access/permissions", &[]).await?;
        // HA-Schreibzugriffe (resources/groups/rules POST/PUT) pruefen `Sys.Console` auf `/`.
        let root = data.get("/");
        let has = |p: &str| root.and_then(|r| r.get(p)).map(|v| json_bool(Some(v))) == Some(true);
        let mut missing = Vec::new();
        if !has("Sys.Console") {
            missing.push("Sys.Console@/".to_string());
        }
        if !has("Sys.Audit") {
            missing.push("Sys.Audit@/".to_string());
        }
        Ok(HaPermissionPreflight {
            check: "ha_write".into(),
            ok: missing.is_empty(),
            missing_privileges: missing,
        })
    }

    async fn preview_ha(&self, translation: &HaTranslation) -> Result<HaApplyReport, RunnerError> {
        let rules_mode = self.rules_mode_for(translation).await?;
        let snapshot = self.ha_snapshot().await?;
        Ok(summarize_ha_actions(
            plan_ha_changes(&snapshot, translation, rules_mode),
            true,
        ))
    }

    async fn apply_ha(&self, translation: &HaTranslation) -> Result<HaApplyReport, RunnerError> {
        self.ensure_quorum().await?;
        let rules_mode = self.rules_mode_for(translation).await?;
        let snapshot = self.ha_snapshot().await?;
        let actions = plan_ha_changes(&snapshot, translation, rules_mode);

        // Erst alle Konflikte melden, dann schreiben: kein halb angewendeter Zustand.
        let conflicts: Vec<String> = actions
            .iter()
            .filter(|a| a.outcome == HaApplyOutcome::Conflict)
            .map(|a| format!("{:?} '{}': {}", a.kind, a.id, a.detail))
            .collect();
        if !conflicts.is_empty() {
            return Err(RunnerError::coded(
                MIG_HA_CONFLICT,
                format!(
                    "Fremde HA-Objekte kollidieren mit der Uebersetzung: {}",
                    conflicts.join("; ")
                ),
                Some(
                    "Objekte manuell bereinigen/umbenennen oder im Plan andere IDs waehlen; \
                     zerolog-migrate aendert nur Objekte mit Kommentar 'zerolog-migrate...'."
                        .into(),
                ),
                StatusCode::CONFLICT,
            ));
        }

        for action in &actions {
            let base = ha_path(action.kind);
            match action.outcome {
                HaApplyOutcome::Create if action.kind == HaObjectKind::Rule => {
                    // Live (PVE 9.3, 3 Nodes): direkt nach dem Anlegen der ersten HA-Ressourcen
                    // kennt der HA-Manager noch keine Nodes; negative `resource-affinity` wird dann
                    // mit "rule defines more resources than available nodes" abgelehnt.
                    // Warten, bis der CRM aktiv ist, statt die Regel stillschweigend auszulassen.
                    let mut attempt = 0u32;
                    loop {
                        match self.post_form(base, &action.params).await {
                            Err(e)
                                if attempt < HA_RULE_NODE_WAIT_ATTEMPTS
                                    && is_ha_nodes_not_ready_error(&e) =>
                            {
                                tracing::warn!(
                                    rule = %action.id,
                                    attempt,
                                    "HA-Manager kennt noch nicht alle Nodes, warte"
                                );
                                tokio::time::sleep(self.lock_backoff(attempt.min(4))).await;
                                attempt += 1;
                            }
                            other => {
                                other?;
                                break;
                            }
                        }
                    }
                }
                HaApplyOutcome::Create => {
                    self.post_form(base, &action.params).await?;
                }
                HaApplyOutcome::Update => {
                    self.put_form(&format!("{base}/{}", action.id), &action.params)
                        .await?;
                }
                HaApplyOutcome::Skip | HaApplyOutcome::Conflict => {}
            }
        }
        Ok(summarize_ha_actions(actions, false))
    }

    async fn verify_ha(
        &self,
        translation: &HaTranslation,
        timeout: Duration,
    ) -> Result<HaVerifyReport, RunnerError> {
        let rules_mode = translation.mode == HaTranslationMode::NativeRules;
        let start = Instant::now();
        let interval = Duration::from_millis(self.config.task_poll_interval_ms.max(20));
        let mut polls = 0u32;
        loop {
            polls += 1;
            let snapshot = self.ha_snapshot().await?;
            let actions = plan_ha_changes(&snapshot, translation, rules_mode);
            let missing: Vec<String> = actions
                .iter()
                .filter(|a| a.outcome == HaApplyOutcome::Create)
                .map(|a| format!("{:?}:{}", a.kind, a.id).to_ascii_lowercase())
                .collect();
            let mismatched: Vec<String> = actions
                .iter()
                .filter(|a| matches!(a.outcome, HaApplyOutcome::Update | HaApplyOutcome::Conflict))
                .map(|a| format!("{:?}:{} ({})", a.kind, a.id, a.detail).to_ascii_lowercase())
                .collect();
            let status_pending = pending_ha_services(&snapshot.services, translation);
            let ok = missing.is_empty() && mismatched.is_empty() && status_pending.is_empty();
            // Konfigurationsfehler werden durch Warten nicht besser -> sofort melden.
            let config_broken = !missing.is_empty() || !mismatched.is_empty();
            if ok || config_broken || start.elapsed() >= timeout {
                return Ok(HaVerifyReport {
                    ok,
                    checked: actions.len(),
                    missing,
                    mismatched,
                    status_pending,
                    polls,
                    elapsed_ms: start.elapsed().as_millis() as u64,
                });
            }
            tokio::time::sleep(interval).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pve_lock_error_detection_is_specific() {
        let lock = RunnerError::Provider(
            "Proxmox VE Fehler bei 'nodes/pve1/qemu' (HTTP 500): can't lock file '/var/lock/qemu-server/lock-105.conf' - got timeout".into(),
        );
        assert!(is_pve_lock_error(&lock));
        let cfs = RunnerError::Provider(
            "Proxmox VE Fehler bei 'cluster/ha/resources' (HTTP 500): cfs-lock 'domain-ha' error: got lock request timeout".into(),
        );
        assert!(is_pve_lock_error(&cfs));
        let other_500 = RunnerError::Provider(
            "Proxmox VE Fehler bei 'nodes/pve1/qemu' (HTTP 500): unable to create VM 105 - no space".into(),
        );
        assert!(!is_pve_lock_error(&other_500));
        let worker = RunnerError::Provider(
            "Proxmox VE Fehler bei 'nodes/n1/qemu/3105/status/start' (HTTP 500): {\"message\":\"got no worker upid - start worker failed\\n\"}".to_string(),
        );
        assert!(is_pve_lock_error(&worker));
        let lock_but_400 =
            RunnerError::Provider("Proxmox VE Fehler bei 'x' (HTTP 400): can't lock file".into());
        assert!(!is_pve_lock_error(&lock_but_400));
        assert!(!is_pve_lock_error(&RunnerError::Unauthorized(
            "got timeout".into()
        )));
    }

    #[test]
    fn transient_transport_errors_are_detected() {
        assert!(is_transient_transport_error(&RunnerError::Provider(
            "PVE GET nodes/pve1/tasks/UPID:pve1:1:2:3:imgcopy::x:/status fehlgeschlagen: error sending request for url (https://pve1:8006/...)".into()
        )));
        assert!(!is_transient_transport_error(&RunnerError::Provider(
            "Proxmox VE Fehler bei 'x' (HTTP 400): error sending request".into()
        )));
    }

    #[test]
    fn ha_nodes_not_ready_error_is_detected() {
        let e = RunnerError::Provider(
            "Proxmox VE Fehler bei 'cluster/ha/rules' (HTTP 500): {\"message\":\"create ha rule failed: 400 Rule 'zlm-dc-anti' is invalid.\\nresources: rule defines more resources than available nodes\\n\"}".to_string(),
        );
        assert!(is_ha_nodes_not_ready_error(&e));
        assert!(!is_ha_nodes_not_ready_error(&RunnerError::Provider(
            "HTTP 500: other".into()
        )));
    }

    #[test]
    fn upid_node_is_parsed_for_cross_node_task_polling() {
        assert_eq!(
            upid_node("UPID:pve1:00007F7F:0002D5BF:6B0D978C:imgcopy::migrate@pve!tok:"),
            Some("pve1")
        );
        assert_eq!(upid_node("UPID::x"), None);
        assert_eq!(upid_node("not-a-upid"), None);
    }

    #[test]
    fn cluster_status_parsing_standalone_and_quorum_loss() {
        let standalone = serde_json::json!([
            {"type": "node", "name": "pve", "online": 1, "local": 1, "nodeid": 0, "ip": "10.0.0.5"}
        ]);
        let st = parse_cluster_status(&standalone);
        assert!(st.quorate);
        assert_eq!(st.cluster_name, None);
        assert_eq!(st.node_count, 1);
        assert!(st.quorum_blocker().is_none());

        let lost = serde_json::json!([
            {"type": "cluster", "name": "prod", "quorate": 0, "nodes": 3, "version": 7},
            {"type": "node", "name": "pve1", "online": 1, "local": 1, "nodeid": 1, "ip": "10.0.0.1"},
            {"type": "node", "name": "pve2", "online": 0, "local": 0, "nodeid": 2, "ip": "10.0.0.2"},
            {"type": "node", "name": "pve3", "online": 0, "local": 0, "nodeid": 3, "ip": "10.0.0.3"}
        ]);
        let st = parse_cluster_status(&lost);
        assert!(!st.quorate);
        assert_eq!(st.cluster_name.as_deref(), Some("prod"));
        assert_eq!(st.node_count, 3);
        assert!(st.quorum_blocker().unwrap().contains("1/3"));
    }

    #[test]
    fn node_priority_lists_roundtrip() {
        let parsed = parse_node_priority_list("pve1:2, pve2,pve3:0");
        assert_eq!(
            parsed,
            vec![
                ("pve1".to_string(), 2),
                ("pve2".to_string(), 0),
                ("pve3".to_string(), 0)
            ]
        );
        assert_eq!(format_node_priority_list(&parsed), "pve1:2,pve2,pve3");
    }

    #[test]
    fn pve_version_parsing_and_feature_profiles() {
        let v61 = PveVersion::parse("6.1-8").unwrap();
        let p61 = PveFeatureProfile::for_version(Some(v61));
        assert!(!p61.supports_api_tokens);
        assert!(!p61.supports_access_permissions);
        assert!(!p61.supports_boot_order);
        assert!(!p61.supports_import_from);
        assert!(!p61.supports_x86_64_v2_cpu);

        let v64 = PveVersion::parse("6.4-15").unwrap();
        let p64 = PveFeatureProfile::for_version(Some(v64));
        assert!(p64.supports_api_tokens);
        assert!(p64.supports_boot_order);
        assert!(!p64.supports_tags);
        assert!(!p64.supports_import_from);

        let v74 = PveVersion::parse("7.4-17").unwrap();
        let p74 = PveFeatureProfile::for_version(Some(v74));
        assert!(p74.supports_import_from);
        assert!(p74.supports_win11_and_tpm);
        assert!(!p74.supports_x86_64_v2_cpu);
        assert!(!p74.supports_import_content_upload);

        let v84 = PveVersion::parse("8.4.1").unwrap();
        let p84 = PveFeatureProfile::for_version(Some(v84));
        assert!(p84.supports_x86_64_v2_cpu);
        assert!(p84.supports_sdn_vnets);
        assert!(p84.supports_import_content_upload);

        let v93 = PveVersion::parse("9.3.1").unwrap();
        let p93 = PveFeatureProfile::for_version(Some(v93));
        assert!(p93.supports_import_content_upload);
    }
}
