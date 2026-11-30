use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::http::StatusCode;
use migrate_core::models::{
    DiskFormat, TargetNetwork, TargetNode, TargetStorage, TargetStorageType,
};
use reqwest::Client;
use serde_json::Value;
use tokio::sync::{Mutex, RwLock};
use url::Url;
use zeroize::Zeroizing;

use crate::error::{RunnerError, MIG_SEC_SSRF_BLOCKED, MIG_TGT_TASK_FAILED, MIG_TGT_VMID_FOREIGN};
use crate::providers::traits::{
    AttachDiskSpec, CreateVmSpec, ImportDiskSpec, ImportedDiskResult, TargetCapabilities,
    TargetInventory, TargetNicSpec, TargetPermissions, TargetProvisioning, TargetTaskInfo,
    TargetTaskStatus, VmConfigPatch, VmidCheckResult,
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

    /// POST mit Parametern ausschliesslich im Form-Body (PVE API Konvention).
    async fn post_form(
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

    /// PUT mit Parametern ausschliesslich im Form-Body (PVE API Konvention).
    async fn put_form(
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
        for _ in 0..max_polls {
            match self.task_status(node, upid).await? {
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

        let cluster = self
            .get_json("cluster/status", &[])
            .await
            .unwrap_or(Value::Array(Vec::new()));
        let mut cluster_name = None;
        let mut quorum_ok = None;
        if let Some(arr) = cluster.as_array() {
            for entry in arr {
                if entry.get("type").and_then(Value::as_str) == Some("cluster") {
                    cluster_name = entry.get("name").and_then(Value::as_str).map(String::from);
                    quorum_ok = entry.get("quorate").and_then(Value::as_u64).map(|q| q == 1);
                }
            }
        }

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
            let import_storage = storages
                .iter()
                .filter(|s| {
                    s.content_types.iter().any(|c| c == "import")
                        && (s.nodes.is_empty() || s.nodes.iter().any(|n| n == &spec.node))
                        && self
                            .config
                            .storage_guard
                            .check_denylist_only(&s.storage_id)
                            .is_ok()
                })
                .max_by_key(|s| s.storage_id == spec.target_storage_id)
                .map(|s| s.storage_id.clone());

            if let Some(imp_storage) = import_storage {
                let filename = format!("zerolog-mig-vm{}-{}.{ext}", spec.vmid, safe_key);
                match self
                    .upload_storage_file(
                        &spec.node,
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
                                node: spec.node.clone(),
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
                            && self
                                .config
                                .storage_guard
                                .check_denylist_only(&s.storage_id)
                                .is_ok()
                    })
                    .max_by_key(|s| {
                        (
                            s.storage_id == spec.target_storage_id,
                            s.storage_id == "local",
                        )
                    });

                if let Some(iso_st) = iso_storage {
                    let base_path = iso_st.mount_path.as_deref().unwrap().trim_end_matches('/');
                    let filename_img = format!("zerolog-mig-vm{}-{}.img", spec.vmid, safe_key);
                    let (used_filename, upid) = match self
                        .upload_storage_file(
                            &spec.node,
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
                                    &spec.node,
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
                            node: spec.node.clone(),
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
        let encoded_upid = upid.replace('/', "%2F");
        let data = self
            .get_json(&format!("nodes/{node}/tasks/{encoded_upid}/status"), &[])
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

#[cfg(test)]
mod tests {
    use super::*;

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
