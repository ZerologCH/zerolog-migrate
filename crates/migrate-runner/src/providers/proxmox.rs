use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::http::StatusCode;
use migrate_core::models::{TargetNetwork, TargetNode, TargetStorage, TargetStorageType};
use reqwest::Client;
use serde_json::Value;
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
}

/// Echter Proxmox VE REST API Client (`PVEAPIToken` Auth, rustls, StoragePathGuard).
pub struct ProxmoxClient {
    config: ProxmoxConfig,
    base_url: Url,
    http: Client,
    vault: Arc<SecretVault>,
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
        })
    }

    fn auth_header(&self) -> Result<Zeroizing<String>, RunnerError> {
        let cred = self.vault.get_required(&self.config.connection_id)?;
        match cred {
            StoredCredential::ProxmoxApiToken {
                token_id,
                token_secret,
            } => Ok(Zeroizing::new(format!(
                "PVEAPIToken={}={}",
                token_id.trim(),
                token_secret.trim()
            ))),
            _ => Err(RunnerError::Config(format!(
                "Verbindung '{}' enthaelt kein Proxmox-API-Token.",
                self.config.connection_id
            ))),
        }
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

    /// GET mit Parametern ausschliesslich im Query-String (PVE API Konvention).
    async fn get_json(
        &self,
        api_path: &str,
        query_params: &[(&str, &str)],
    ) -> Result<Value, RunnerError> {
        let url = self.endpoint_url(api_path)?;
        let auth = self.auth_header()?;
        let mut req = self.http.get(url).header("Authorization", auth.as_str());
        if !query_params.is_empty() {
            req = req.query(query_params);
        }
        let resp = req.send().await.map_err(|e| {
            RunnerError::Provider(format!("PVE GET {api_path} fehlgeschlagen: {e}"))
        })?;

        self.parse_pve_response(api_path, resp).await
    }

    /// POST mit Parametern ausschliesslich im Form-Body (PVE API Konvention).
    async fn post_form(
        &self,
        api_path: &str,
        form_params: &[(String, String)],
    ) -> Result<Value, RunnerError> {
        let url = self.endpoint_url(api_path)?;
        let auth = self.auth_header()?;
        let resp = self
            .http
            .post(url)
            .header("Authorization", auth.as_str())
            .form(form_params)
            .send()
            .await
            .map_err(|e| {
                RunnerError::Provider(format!("PVE POST {api_path} fehlgeschlagen: {e}"))
            })?;

        self.parse_pve_response(api_path, resp).await
    }

    /// PUT mit Parametern ausschliesslich im Form-Body (PVE API Konvention).
    async fn put_form(
        &self,
        api_path: &str,
        form_params: &[(String, String)],
    ) -> Result<Value, RunnerError> {
        let url = self.endpoint_url(api_path)?;
        let auth = self.auth_header()?;
        let resp = self
            .http
            .put(url)
            .header("Authorization", auth.as_str())
            .form(form_params)
            .send()
            .await
            .map_err(|e| {
                RunnerError::Provider(format!("PVE PUT {api_path} fehlgeschlagen: {e}"))
            })?;

        self.parse_pve_response(api_path, resp).await
    }

    /// DELETE gegen die Proxmox VE REST API (z.B. zum Bereinigen temporaer hochgeladener Import-Images).
    async fn delete_json(&self, api_path: &str) -> Result<Value, RunnerError> {
        let url = self.endpoint_url(api_path)?;
        let auth = self.auth_header()?;
        let resp = self
            .http
            .delete(url)
            .header("Authorization", auth.as_str())
            .send()
            .await
            .map_err(|e| {
                RunnerError::Provider(format!("PVE DELETE {api_path} fehlgeschlagen: {e}"))
            })?;

        self.parse_pve_response(api_path, resp).await
    }

    /// Streamt ein lokales Disk-Image (`qcow2`/`raw`) per Multipart-Upload in einen PVE-Storage mit `content=import`.
    async fn upload_import_file(
        &self,
        node: &str,
        import_storage: &str,
        source_file: &Path,
        filename: &str,
    ) -> Result<String, RunnerError> {
        let api_path = format!("nodes/{node}/storage/{import_storage}/upload");
        let url = self.endpoint_url(&api_path)?;
        let auth = self.auth_header()?;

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
            .text("content", "import")
            .part("filename", file_part);

        let resp = self
            .http
            .post(url)
            .header("Authorization", auth.as_str())
            .multipart(form)
            .send()
            .await
            .map_err(|e| {
                RunnerError::Provider(format!(
                    "PVE Upload nach '{import_storage}:import/{filename}' fehlgeschlagen: {e}"
                ))
            })?;

        let data = self.parse_pve_response(&api_path, resp).await?;
        let upid = data
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| format!("UPID:{node}:sync:upload:{filename}"));
        if upid.starts_with("UPID:") && !upid.contains(":sync:") {
            self.wait_for_upid(node, &upid).await?;
        }
        Ok(upid)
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
                "Proxmox VE verweigert Zugriff auf '{api_path}' (HTTP {}).",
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
        Ok(out)
    }

    async fn networks(&self) -> Result<Vec<TargetNetwork>, RunnerError> {
        let nodes = self.nodes().await?;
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
        let mut out: Vec<TargetNetwork> = by_bridge.into_values().collect();
        out.sort_by(|a, b| a.bridge.cmp(&b.bridge));
        Ok(out)
    }

    async fn capabilities(&self) -> Result<TargetCapabilities, RunnerError> {
        let ver = self.get_json("version", &[]).await?;
        let pve_version = ver.get("version").and_then(Value::as_str).map(String::from);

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

        Ok(TargetCapabilities {
            pve_version,
            cluster_name,
            quorum_ok,
            supports_api_disk_import: true,
            unverified_capabilities: vec!["pve_disk_import_throughput".to_string()],
        })
    }

    async fn permissions(&self) -> Result<TargetPermissions, RunnerError> {
        let data = self.get_json("access/permissions", &[]).await?;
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

        // Pruefe Ownership-Marker im VM-Config-Kommentar/Tag (`zerolog-migrate-job=<job_id>`)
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
        // StorageGuard vor EFI-Disk-Allokation pruefen
        if let Some(efi_storage) = spec.efi_storage.as_deref() {
            self.config
                .storage_guard
                .check_write_target(Some(efi_storage), None, None)?;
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

        let mut form: Vec<(String, String)> = vec![
            ("vmid".into(), spec.vmid.to_string()),
            ("name".into(), spec.name.clone()),
            ("sockets".into(), spec.sockets.max(1).to_string()),
            ("cores".into(), spec.cores.max(1).to_string()),
            ("memory".into(), spec.memory_mb.max(256).to_string()),
            ("cpu".into(), spec.cpu_model.clone()),
            ("machine".into(), spec.machine_type.clone()),
            ("ostype".into(), spec.os_type.clone()),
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
            ("tags".into(), "zerolog-migrate".into()),
        ];

        if spec.bios == "ovmf" {
            if let Some(st) = spec.efi_storage.as_deref() {
                form.push((
                    "efidisk0".into(),
                    format!("{st}:1,efitype=4m,pre-enrolled-keys=0"),
                ));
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

        // Realer Proxmox VE 8.3+/9.x Remote-Import-Pfad:
        // Wenn die konvertierte lokale Datei existiert und ein nicht-gesperrter PVE-Storage mit
        // `content=import` auf dem Ziel-Node verfuegbar ist, laden wir die Datei via Multipart
        // Streaming (`POST /storage/{import_storage}/upload`, `content=import`) hoch und uebergeben
        // `import-from=<import_storage>:import/<filename>` an `attach_disk`.
        if spec.source_file.is_file() {
            if let Ok(storages) = self.storage().await {
                let target_is_file_storage = storages
                    .iter()
                    .find(|s| s.storage_id == spec.target_storage_id)
                    .map(|s| {
                        matches!(
                            s.storage_type,
                            TargetStorageType::Dir
                                | TargetStorageType::Nfs
                                | TargetStorageType::Cifs
                        )
                    })
                    .unwrap_or(true);

                // Bevorzuge Ziel-Storage selbst falls es `import` unterstuetzt, sonst beliebigen
                // erlaubten/nicht-gesperrten `import`-Storage auf dem Ziel-Node (z.B. `local`).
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
                    let safe_key: String = spec
                        .device_key
                        .chars()
                        .map(|c| {
                            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                                c
                            } else {
                                '-'
                            }
                        })
                        .collect();
                    let ext = match spec.format {
                        migrate_core::models::DiskFormat::Raw => "raw",
                        migrate_core::models::DiskFormat::Qcow2 => "qcow2",
                    };
                    let filename = format!("zerolog-mig-vm{}-{}.{}", spec.vmid, safe_key, ext);
                    let upid = self
                        .upload_import_file(&spec.node, &imp_storage, &spec.source_file, &filename)
                        .await?;

                    let volume_id = if target_is_file_storage {
                        format!(
                            "{}:0,import-from={}:import/{},format={}",
                            spec.target_storage_id,
                            imp_storage,
                            filename,
                            spec.format.as_str()
                        )
                    } else {
                        format!(
                            "{}:0,import-from={}:import/{}",
                            spec.target_storage_id, imp_storage, filename
                        )
                    };
                    return Ok(ImportedDiskResult { upid, volume_id });
                }
            }
        }

        // Fallback (lokaler PVE-Pfad / Stub-Tests ohne `content=import`-Storage)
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

        let dev = format!("{}{}", spec.bus.as_str(), spec.slot);
        let mut form = vec![(dev.clone(), spec.volume_id.clone())];
        if spec.bootable {
            form.push(("boot".into(), format!("order={dev}")));
        }

        if spec.volume_id.contains("import-from=") {
            // Bei `import-from=` fuehrt PVE einen asynchronen Disk-Import per POST aus (liefert UPID).
            let data = self
                .post_form(
                    &format!("nodes/{}/qemu/{}/config", spec.node, spec.vmid),
                    &form,
                )
                .await?;
            let upid = data
                .as_str()
                .map(String::from)
                .unwrap_or_else(|| format!("UPID:{}:sync:attach:{}", spec.node, spec.vmid));
            if upid.starts_with("UPID:") && !upid.contains(":sync:") {
                self.wait_for_upid(&spec.node, &upid).await?;
            }
            // Best-Effort Cleanup der temporaeren Upload-Datei in `<import_storage>:import/<file>`.
            if let Some((imp_storage, import_vol)) = extract_import_source_volume(&spec.volume_id) {
                let encoded_vol = import_vol.replace(':', "%3A").replace('/', "%2F");
                let delete_path = format!(
                    "nodes/{}/storage/{}/content/{}",
                    spec.node, imp_storage, encoded_vol
                );
                let _ = self.delete_json(&delete_path).await;
            }
            return Ok(upid);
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
        let mut form = Vec::new();
        for nic in &patch.nics {
            form.push((format!("net{}", nic.index), format_pve_net_spec(nic)));
        }
        if let Some(boot) = &patch.boot_order {
            form.push(("boot".into(), format!("order={boot}")));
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
