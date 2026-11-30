use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use migrate_core::cluster::{HaPolicy, PlacementRule};
use migrate_core::models::{
    BackupBackendType, BackupPolicy, DiskFormat, ExecutionMode, MigrationPlan, NetworkMapping,
    SourceProviderType, StorageMapping, TargetStorageType, VlanMode,
};
use migrate_core::plan::{compute_plan_digest, parse_plan_json, sample_inventory_plan};
use migrate_runner::backup::LocalDirectoryBackupBackend;
use migrate_runner::config::RunnerConfig;
use migrate_runner::conversion::QemuImgConverter;
use migrate_runner::orchestrator::{
    Orchestrator, ProviderBundle, RollbackOptions, VmPhase, WarmOptions,
};
use migrate_runner::providers::proxmox::{ProxmoxClient, ProxmoxConfig, SharedStagingConfig};
use migrate_runner::providers::traits::{SourceClusterInventory, SourceInventory};
use migrate_runner::providers::vmware::{VmwareClient, VmwareConfig};
use migrate_runner::security::{SecretVault, StoragePathGuard, StoredCredential, TlsPinPolicy};
use migrate_runner::state::StateStore;
use zeroize::Zeroizing;

pub const SOURCE_CONN_ID: &str = "source_cli";
pub const TARGET_CONN_ID: &str = "target_cli";

#[derive(Debug, Clone)]
pub struct LiveConnectionArgs {
    pub source_url: String,
    pub target_url: String,
    pub source_allowed_hosts: Vec<String>,
    pub source_tls_sha256: Option<String>,
    pub target_tls_sha256: Option<String>,
    pub credentials_file: PathBuf,
    pub storage_allowlist: Vec<String>,
    pub storage_denylist: Vec<String>,
    pub target_shared_staging: Option<SharedStagingConfig>,
}

pub fn build_tls_policy(sha256: Option<&str>) -> TlsPinPolicy {
    match sha256.map(str::trim).filter(|s| !s.is_empty()) {
        Some(fp) => TlsPinPolicy::PinnedLeafSha256 {
            expected_sha256: fp.to_string(),
            operator_approved: true,
            trusted_cert_pem: None,
        },
        None => TlsPinPolicy::SystemRoots,
    }
}

/// Liest Zugangsdaten strikt aus einer 0600-Datei (kein Symlink) in den RAM-SecretVault.
pub fn load_credentials_file(
    path: &Path,
    require_target: bool,
) -> Result<Arc<SecretVault>, Box<dyn std::error::Error>> {
    load_credentials_file_opts(path, true, require_target)
}

/// Wie `load_credentials_file`, aber Quell-Zugangsdaten optional (reine Ziel-Kommandos).
pub fn load_credentials_file_opts(
    path: &Path,
    require_source: bool,
    require_target: bool,
) -> Result<Arc<SecretVault>, Box<dyn std::error::Error>> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("Credentials-Datei '{}' nicht lesbar: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "Sicherheitsverstoss: Credentials-Datei '{}' darf kein Symlink sein.",
            path.display()
        )
        .into());
    }
    if !meta.is_file() {
        return Err(format!(
            "Credentials-Pfad '{}' ist keine regulaere Datei.",
            path.display()
        )
        .into());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "Sicherheitsverstoss: Credentials-Datei '{}' hat unsichere Rechte {:04o} (erforderlich: 0600).",
                path.display(),
                mode
            )
            .into());
        }
    }

    let raw = Zeroizing::new(fs::read_to_string(path)?);
    let mut source_user: Option<String> = None;
    let mut source_pass: Option<Zeroizing<String>> = None;
    let mut target_token_id: Option<String> = None;
    let mut target_token_secret: Option<Zeroizing<String>> = None;
    let mut target_user: Option<String> = None;
    let mut target_pass: Option<Zeroizing<String>> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
        match key {
            "MIGRATE_SOURCE_USER" | "LAB_SOURCE_USER" => source_user = Some(val),
            "MIGRATE_SOURCE_PASSWORD" | "LAB_SOURCE_PASSWORD" => {
                source_pass = Some(Zeroizing::new(val))
            }
            "MIGRATE_TARGET_TOKEN_ID" | "LAB_TARGET_TOKEN_ID" => target_token_id = Some(val),
            "MIGRATE_TARGET_TOKEN_SECRET" | "LAB_TARGET_TOKEN_SECRET" => {
                target_token_secret = Some(Zeroizing::new(val))
            }
            "MIGRATE_TARGET_USER" | "LAB_TARGET_USER" => target_user = Some(val),
            "MIGRATE_TARGET_PASSWORD" | "LAB_TARGET_PASSWORD" => {
                target_pass = Some(Zeroizing::new(val))
            }
            _ => {}
        }
    }

    let vault = Arc::new(SecretVault::new());
    match (source_user, source_pass) {
        (Some(u), Some(p)) if !u.is_empty() && !p.is_empty() => {
            vault.insert(
                SOURCE_CONN_ID,
                StoredCredential::VmwareBasic {
                    username: u,
                    password: p,
                },
            );
        }
        _ if !require_source => {}
        _ => {
            return Err(
                "Credentials-Datei muss MIGRATE_SOURCE_USER und MIGRATE_SOURCE_PASSWORD enthalten."
                    .into(),
            );
        }
    }

    if require_target {
        match (
            target_token_id,
            target_token_secret,
            target_user,
            target_pass,
        ) {
            (Some(tid), Some(sec), _, _) if !tid.is_empty() && !sec.is_empty() => {
                vault.insert(
                    TARGET_CONN_ID,
                    StoredCredential::ProxmoxApiToken {
                        token_id: tid,
                        token_secret: sec,
                    },
                );
            }
            (_, _, Some(user), Some(pass)) if !user.is_empty() && !pass.is_empty() => {
                vault.insert(
                    TARGET_CONN_ID,
                    StoredCredential::ProxmoxPassword {
                        username: user,
                        password: pass,
                    },
                );
            }
            _ => {
                return Err(
                    "Credentials-Datei muss entweder (MIGRATE_TARGET_TOKEN_ID + MIGRATE_TARGET_TOKEN_SECRET) oder (MIGRATE_TARGET_USER + MIGRATE_TARGET_PASSWORD) enthalten."
                        .into(),
                );
            }
        }
    }

    Ok(vault)
}

pub fn build_vmware_client(
    source_url: &str,
    allowed_hosts: &[String],
    source_tls_sha256: Option<&str>,
    vault: Arc<SecretVault>,
) -> Result<Arc<VmwareClient>, Box<dyn std::error::Error>> {
    let client = VmwareClient::new(
        VmwareConfig {
            connection_id: SOURCE_CONN_ID.to_string(),
            endpoint: source_url.to_string(),
            provider_type: SourceProviderType::VmwareEsxi,
            allowed_hosts: allowed_hosts.to_vec(),
            tls_policy: build_tls_policy(source_tls_sha256),
            allow_local_http: false,
            timeout_seconds: 60,
        },
        vault,
    )?;
    Ok(Arc::new(client))
}

/// Baut das Live-`ProviderBundle` und liefert zusaetzlich die konkreten Clients (fuer
/// Cluster/HA-Traits ausserhalb des Bundles). Bundle und Clients teilen sich dieselbe Session.
#[allow(clippy::type_complexity)]
pub fn build_live_bundle_and_clients(
    conn: &LiveConnectionArgs,
    staging_dir: PathBuf,
    backup_dir: PathBuf,
    vault: Arc<SecretVault>,
) -> Result<(Arc<ProviderBundle>, Arc<VmwareClient>, Arc<ProxmoxClient>), Box<dyn std::error::Error>>
{
    let vmw = build_vmware_client(
        &conn.source_url,
        &conn.source_allowed_hosts,
        conn.source_tls_sha256.as_deref(),
        vault.clone(),
    )?;

    let pve_guard = StoragePathGuard::new(
        conn.storage_allowlist.clone(),
        conn.storage_denylist.clone(),
    );
    let pve = Arc::new(ProxmoxClient::new(
        ProxmoxConfig {
            connection_id: TARGET_CONN_ID.to_string(),
            endpoint: conn.target_url.clone(),
            allowed_hosts: Vec::new(),
            tls_policy: build_tls_policy(conn.target_tls_sha256.as_deref()),
            storage_guard: pve_guard,
            allow_local_http: false,
            timeout_seconds: 120,
            task_poll_interval_ms: 500,
            task_max_polls: 1200,
            shared_staging: conn.target_shared_staging.clone(),
        },
        vault,
    )?);

    let local_guard = StoragePathGuard::new(Vec::new(), conn.storage_denylist.clone());
    let backup = Arc::new(LocalDirectoryBackupBackend::new(
        backup_dir,
        Some(local_guard.clone()),
        None,
    ));
    let converter = Arc::new(QemuImgConverter::detect(staging_dir, Some(local_guard)));

    let bundle = Arc::new(ProviderBundle {
        source_inventory: vmw.clone(),
        source_control: vmw.clone(),
        source_export: vmw.clone(),
        target_inventory: pve.clone(),
        target_provisioning: pve.clone(),
        backup,
        converter,
    });
    Ok((bundle, vmw, pve))
}

/// Uebernimmt vCenter-HA/DRS-Discovery in den Plan, ohne Bedienerangaben zu ueberschreiben:
/// `ha_policy` nur, wenn noch keine gesetzt ist; Regeln nur mit neuer `rule_id`.
pub fn apply_source_cluster_inventory(
    plan: &mut MigrationPlan,
    policy: Option<HaPolicy>,
    rules: Vec<PlacementRule>,
) {
    if plan.ha_policy.is_none() {
        plan.ha_policy = policy;
    }
    for rule in rules {
        if !plan
            .placement_rules
            .iter()
            .any(|r| r.rule_id == rule.rule_id)
        {
            plan.placement_rules.push(rule);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn discover_and_build_plan(
    bundle: &ProviderBundle,
    source_url: &str,
    target_url: &str,
    target_node: Option<&str>,
    target_storage: Option<&str>,
    vm_id: Option<&str>,
    target_vmid: Option<u32>,
    isolated_bridge: Option<&str>,
    backup_dir: Option<&Path>,
    storage_allowlist: &[String],
    storage_denylist: &[String],
    existing_plan_path: Option<&Path>,
    source_cluster: Option<&dyn SourceClusterInventory>,
) -> Result<MigrationPlan, Box<dyn std::error::Error>> {
    bundle.source_inventory.connect().await?;
    let src_caps = bundle.source_inventory.capabilities().await?;
    let live_vms = bundle.source_inventory.inventory().await?;
    // vCenter-HA/DRS ist optional: fehlende Cluster-Leserechte duerfen Discovery nicht abbrechen.
    let cluster_inventory = match source_cluster {
        Some(sc) => match sc.cluster_ha_inventory().await {
            Ok(inv) => Some(inv),
            Err(e) => {
                eprintln!("Warnung: vCenter-HA/DRS-Inventar nicht lesbar: {e}");
                None
            }
        },
        None => None,
    };
    let nodes = bundle.target_inventory.nodes().await?;
    let storages = bundle.target_inventory.storage().await?;
    let networks = bundle.target_inventory.networks().await?;
    let tgt_caps = bundle.target_inventory.capabilities().await?;

    let mut plan = if let Some(p) = existing_plan_path {
        parse_plan_json(&fs::read_to_string(p)?)?
    } else {
        let mut p = sample_inventory_plan();
        p.plan_id = format!("live_{}", uuid::Uuid::new_v4().simple());
        p.created_at = Utc::now().to_rfc3339();
        p.inventory_captured_at = Some(p.created_at.clone());
        p.source.provider_type = src_caps.provider_type;
        p.source.endpoint_label = Some(source_url.to_string());
        p.source.vmware_version = src_caps.version;
        p.source.vmware_build = src_caps.build;
        p.source.license_status = src_caps.license_status;
        // Nie die Beispiel-vCenter-UUID aus dem Sample-Plan uebernehmen: nur echte Quell-UUID.
        p.source.instance_uuid = live_vms
            .iter()
            .find_map(|v| v.vcenter_instance_uuid.clone());
        p.vms = live_vms;
        p.network_mappings = Vec::new();
        p.storage_mappings = Vec::new();
        p.migration_groups = Vec::new();
        p.diagnostics = Vec::new();
        p
    };

    if let Some((policy, rules)) = cluster_inventory {
        apply_source_cluster_inventory(&mut plan, policy, rules);
    }

    plan.target.endpoint_label = Some(target_url.to_string());
    plan.target.pve_version = tgt_caps.pve_version;
    plan.target.cluster_name = tgt_caps.cluster_name;
    plan.target.quorum_ok = tgt_caps.quorum_ok;
    plan.target.nodes = nodes;
    plan.target.storages = storages;
    plan.target.networks = networks;
    for a in storage_allowlist {
        if !plan.target.storage_allowlist.contains(a) {
            plan.target.storage_allowlist.push(a.clone());
        }
    }
    for d in storage_denylist {
        if !plan.target.storage_denylist.contains(d) {
            plan.target.storage_denylist.push(d.clone());
        }
    }

    if let Some(bdir) = backup_dir {
        plan.backup_policy = BackupPolicy {
            enabled: true,
            backend_type: Some(BackupBackendType::LocalDirectory),
            target_ref: Some(bdir.to_string_lossy().to_string()),
            target_label: Some("CLI Local Backup".to_string()),
            verify_after_write: true,
            skip_acknowledged: false,
        };
    }

    // Standard-Zielnode bestimmen
    let chosen_node = target_node
        .map(String::from)
        .or_else(|| plan.target.nodes.first().map(|n| n.node_id.clone()));

    if let Some(ref node_name) = chosen_node {
        if !plan
            .target
            .nodes
            .iter()
            .any(|n| n.node_id == *node_name || n.name == *node_name)
        {
            return Err(format!(
                "Ziel-Node '{}' wurde im Proxmox-VE-Inventar nicht gefunden.",
                node_name
            )
            .into());
        }
    }

    // Standard-Bridge & isolierte Test-Bridge ermitteln
    let primary_bridge = plan
        .target
        .networks
        .iter()
        .find(|n| n.bridge == "vmbr0")
        .or_else(|| plan.target.networks.first())
        .map(|n| n.bridge.clone())
        .unwrap_or_else(|| "vmbr0".to_string());

    if let Some(iso) = isolated_bridge {
        plan.execution_settings.isolated_test_bridge = Some(iso.to_string());
    } else if plan.execution_settings.isolated_test_bridge.is_none() {
        if let Some(non_mgmt) = plan
            .target
            .networks
            .iter()
            .find(|n| !n.is_management && n.bridge != primary_bridge)
        {
            plan.execution_settings.isolated_test_bridge = Some(non_mgmt.bridge.clone());
        }
    }

    // Ziel-Format anhand des Ziel-Storage-Typs bestimmen
    let chosen_format = target_storage.and_then(|st_id| {
        plan.target
            .storages
            .iter()
            .find(|s| s.storage_id == st_id)
            .map(|s| match s.storage_type {
                TargetStorageType::Lvmthin
                | TargetStorageType::Zfspool
                | TargetStorageType::Rbd => DiskFormat::Raw,
                _ => DiskFormat::Qcow2,
            })
    });

    // Optional auf einzelne VM einschraenken und Ziel-Mapping setzen
    let mut matched_vm = false;
    let mut next_vmid = target_vmid.unwrap_or(100);
    let mut seen_ds: BTreeSet<String> = plan
        .storage_mappings
        .iter()
        .map(|m| m.source_datastore_id.clone())
        .collect();
    let mut seen_net: BTreeSet<String> = plan
        .network_mappings
        .iter()
        .map(|m| m.source_network_id.clone())
        .collect();

    for vm in &mut plan.vms {
        let is_target_vm = match vm_id {
            Some(wanted) => {
                vm.stable_id == wanted || vm.moref.as_deref() == Some(wanted) || vm.name == wanted
            }
            None => vm.selected,
        };
        if vm_id.is_some() {
            vm.selected = is_target_vm;
        }
        if is_target_vm {
            matched_vm = true;
            // Ein explizit uebergebener Ziel-Node gewinnt gegen den Planwert (z. B. aus der
            // Discovery oder einer frueheren Platzierung); Abweichungen werden sichtbar gemeldet.
            match (target_node, vm.target_config.target_node.as_deref()) {
                (Some(explicit), Some(planned)) if planned != explicit => {
                    eprintln!(
                        "Hinweis: VM '{}' war im Plan fuer Node '{planned}' vorgesehen; --target-node '{explicit}' wird verwendet.",
                        vm.name
                    );
                    vm.target_config.target_node = Some(explicit.to_string());
                }
                (Some(explicit), None) => {
                    vm.target_config.target_node = Some(explicit.to_string());
                }
                (None, None) => {
                    vm.target_config.target_node = chosen_node.clone();
                }
                _ => {}
            }
            if let Some(tid) = target_vmid {
                vm.target_config.vmid = Some(tid);
            } else if vm.target_config.vmid.is_none() {
                vm.target_config.vmid = Some(next_vmid);
                next_vmid += 1;
            }
            if let Some(st_id) = target_storage {
                for disk in &vm.disks {
                    let ds_id = disk
                        .datastore_id
                        .clone()
                        .or_else(|| disk.datastore_name.clone())
                        .unwrap_or_else(|| "datastore1".to_string());
                    let ds_name = disk.datastore_name.clone().unwrap_or_else(|| ds_id.clone());
                    if seen_ds.insert(ds_id.clone()) {
                        plan.storage_mappings.push(StorageMapping {
                            source_datastore_id: ds_id,
                            source_name: ds_name,
                            target_storage_id: st_id.to_string(),
                            target_format: chosen_format,
                            staging_storage_id: None,
                            auto_mapped: true,
                            justification: Some("CLI Live-Ziel-Storage-Mapping".to_string()),
                        });
                    }
                }
            }
            for nic in &vm.nics {
                let net_id = nic
                    .network_id
                    .clone()
                    .or_else(|| nic.network_name.clone())
                    .unwrap_or_else(|| "VM Network".to_string());
                let net_name = nic.network_name.clone().unwrap_or_else(|| net_id.clone());
                if seen_net.insert(net_id.clone()) {
                    plan.network_mappings.push(NetworkMapping {
                        source_network_id: net_id,
                        source_name: net_name,
                        target_bridge: primary_bridge.clone(),
                        target_sdn_zone: None,
                        vlan_mode: VlanMode::Untagged,
                        target_vlan_id: nic.vlan_id,
                        mtu: None,
                        auto_mapped: true,
                        justification: Some("CLI Live-Netzwerk-Mapping".to_string()),
                    });
                }
            }
        }
    }

    if let Some(wanted) = vm_id {
        if !matched_vm {
            return Err(format!(
                "Quell-VM '{}' wurde im vSphere/ESXi-Inventar nicht gefunden.",
                wanted
            )
            .into());
        }
    }

    plan.execution_settings.mode = ExecutionMode::Cold;
    Ok(plan)
}

pub async fn run_discover(
    conn: LiveConnectionArgs,
    target_node: Option<String>,
    output: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = load_credentials_file(&conn.credentials_file, true)?;
    let tmp_base = std::env::temp_dir().join("zerolog-migrate-discover");
    let (bundle, vmw, _pve) = build_live_bundle_and_clients(
        &conn,
        tmp_base.join("staging"),
        tmp_base.join("backup"),
        vault,
    )?;

    let plan = discover_and_build_plan(
        &bundle,
        &conn.source_url,
        &conn.target_url,
        target_node.as_deref(),
        None,
        None,
        None,
        None,
        None,
        &conn.storage_allowlist,
        &conn.storage_denylist,
        None,
        Some(vmw.as_ref() as &dyn SourceClusterInventory),
    )
    .await?;

    let src_caps = bundle.source_inventory.capabilities().await?;
    let tgt_caps = bundle.target_inventory.capabilities().await?;
    let tgt_perms = bundle.target_inventory.permissions().await?;

    let report = serde_json::json!({
        "mode": "read_only_discovery",
        "plan_digest": compute_plan_digest(&plan),
        "source_capabilities": src_caps,
        "target_capabilities": tgt_caps,
        "target_permissions": tgt_perms,
        "vm_count": plan.vms.len(),
        "node_count": plan.target.nodes.len(),
        "storage_count": plan.target.storages.len(),
        "network_count": plan.target.networks.len(),
        "plan": plan,
    });

    let serialized = serde_json::to_string_pretty(&report)?;
    if let Some(out_path) = output {
        fs::write(&out_path, &serialized)?;
        eprintln!(
            "Read-Only Discovery gespeichert: {} ({} VMs, {} Nodes, {} Storages)",
            out_path.display(),
            plan.vms.len(),
            plan.target.nodes.len(),
            plan.target.storages.len()
        );
    } else {
        println!("{serialized}");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn run_live_dry_run(
    conn: LiveConnectionArgs,
    target_node: Option<String>,
    target_storage: Option<String>,
    vm_id: Option<String>,
    plan_path: Option<PathBuf>,
    data_dir: PathBuf,
    staging_dir: PathBuf,
    backup_dir: PathBuf,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = load_credentials_file(&conn.credentials_file, true)?;
    let (bundle, vmw, _pve) =
        build_live_bundle_and_clients(&conn, staging_dir.clone(), backup_dir.clone(), vault)?;

    let plan = discover_and_build_plan(
        &bundle,
        &conn.source_url,
        &conn.target_url,
        target_node.as_deref(),
        target_storage.as_deref(),
        vm_id.as_deref(),
        None,
        None,
        Some(&backup_dir),
        &conn.storage_allowlist,
        &conn.storage_denylist,
        plan_path.as_deref(),
        Some(vmw.as_ref() as &dyn SourceClusterInventory),
    )
    .await?;

    let cfg = RunnerConfig {
        data_dir: data_dir.clone(),
        staging_dir,
        storage_allowlist: conn.storage_allowlist.clone(),
        storage_denylist: conn.storage_denylist.clone(),
        ..RunnerConfig::default()
    };
    cfg.ensure_dirs()?;
    fs::create_dir_all(&backup_dir)?;

    let state = StateStore::open(&data_dir.join("migrate.db"))?;
    let orch = Orchestrator::new(cfg, state);
    let report = orch
        .dry_run(
            &plan,
            bundle.source_inventory.as_ref(),
            bundle.target_inventory.as_ref(),
            Some("cli_session"),
            None,
        )
        .await?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    if !report.can_start {
        std::process::exit(2);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn run_live_migrate(
    conn: LiveConnectionArgs,
    mode: String,
    isolated_only: bool,
    target_node: String,
    target_storage: String,
    vm_id: String,
    target_vmid: u32,
    isolated_bridge: Option<String>,
    plan_path: Option<PathBuf>,
    data_dir: PathBuf,
    staging_dir: PathBuf,
    backup_dir: PathBuf,
    rollback_after_verify: bool,
    warm_options: WarmOptions,
) -> Result<(), Box<dyn std::error::Error>> {
    let warm = if mode.eq_ignore_ascii_case("cold") {
        false
    } else if mode.eq_ignore_ascii_case("warm") {
        true
    } else {
        return Err(format!(
            "Migrationsmodus '{mode}' wird nicht unterstuetzt. Erlaubt: cold, warm (CBT + Snapshots, automatischer Cold-Fallback)."
        )
        .into());
    };

    let vault = load_credentials_file(&conn.credentials_file, true)?;
    let (bundle, vmw, _pve) =
        build_live_bundle_and_clients(&conn, staging_dir.clone(), backup_dir.clone(), vault)?;

    let mut plan = discover_and_build_plan(
        &bundle,
        &conn.source_url,
        &conn.target_url,
        Some(&target_node),
        Some(&target_storage),
        Some(&vm_id),
        Some(target_vmid),
        isolated_bridge.as_deref(),
        Some(&backup_dir),
        &conn.storage_allowlist,
        &conn.storage_denylist,
        plan_path.as_deref(),
        Some(vmw.as_ref() as &dyn SourceClusterInventory),
    )
    .await?;

    if warm {
        plan.execution_settings.mode = ExecutionMode::Warm;
    }

    let selected_vm = plan
        .vms
        .iter()
        .find(|v| v.selected)
        .ok_or("Keine ausgewaehlte VM im Plan gefunden.")?
        .clone();

    let cfg = RunnerConfig {
        data_dir: data_dir.clone(),
        staging_dir,
        storage_allowlist: conn.storage_allowlist.clone(),
        storage_denylist: conn.storage_denylist.clone(),
        ..RunnerConfig::default()
    };
    cfg.ensure_dirs()?;
    fs::create_dir_all(&backup_dir)?;

    let state = StateStore::open(&data_dir.join("migrate.db"))?;
    let orch = Orchestrator::new(cfg, state.clone());
    if warm {
        orch.set_warm_source(vmw.clone(), warm_options);
        // Verwaiste Warm-Snapshots eines abgebrochenen frueheren Laufs zuerst aufraeumen.
        let cleaned = orch.reconcile_warm_after_restart().await?;
        if !cleaned.is_empty() {
            eprintln!("{}", serde_json::to_string_pretty(&cleaned)?);
        }
    }

    let dry = orch
        .dry_run(
            &plan,
            bundle.source_inventory.as_ref(),
            bundle.target_inventory.as_ref(),
            Some("cli_session"),
            None,
        )
        .await?;
    if !dry.can_start {
        eprintln!("{}", serde_json::to_string_pretty(&dry)?);
        return Err("Live Dry-Run meldet Blocker; Migration wird nicht gestartet.".into());
    }

    let (job_id, plan_digest) = orch.create_and_prepare_job(&plan, "cli_session", None)?;
    orch.run_job_until_cutover(&job_id, &plan, bundle.clone())
        .await?;

    let mut vm_rec = state
        .get_vm_job(&job_id, &selected_vm.stable_id)?
        .ok_or("VM-Job-Status nach Ausfuehrung nicht gefunden.")?;

    let mut rollback_performed = false;
    if rollback_after_verify {
        orch.rollback_vm(
            &job_id,
            &selected_vm.stable_id,
            RollbackOptions {
                confirm_discard_isolated_test: true,
            },
            &bundle,
        )
        .await?;
        rollback_performed = true;
        vm_rec = state
            .get_vm_job(&job_id, &selected_vm.stable_id)?
            .ok_or("VM-Job-Status nach Rollback nicht gefunden.")?;
    }

    let details: serde_json::Value = vm_rec
        .details_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or(serde_json::Value::Null);

    let out = serde_json::json!({
        "job_id": job_id,
        "plan_digest": plan_digest,
        "isolated_only": isolated_only,
        "rollback_performed": rollback_performed,
        "source_vm_id": selected_vm.stable_id,
        "source_vm_name": selected_vm.name,
        "target_node": target_node,
        "target_vmid": target_vmid,
        "target_storage": target_storage,
        "vm_phase": vm_rec.phase,
        "details": details,
    });
    println!("{}", serde_json::to_string_pretty(&out)?);

    let expected_phase = if rollback_performed {
        VmPhase::RolledBack.as_str()
    } else {
        VmPhase::AwaitingCutover.as_str()
    };
    if vm_rec.phase != expected_phase {
        return Err(format!(
            "Unerwartete Zielphase '{}' (erwartet: '{}', Fehler: {:?} / {:?}).",
            vm_rec.phase, expected_phase, vm_rec.last_error_code, vm_rec.last_error_message
        )
        .into());
    }
    Ok(())
}

pub async fn run_inspect_source_vm(
    source_url: String,
    source_tls_sha256: Option<String>,
    vm_id: String,
    credentials_file: PathBuf,
    output: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = load_credentials_file(&credentials_file, false)?;
    let vmw = build_vmware_client(&source_url, &[], source_tls_sha256.as_deref(), vault)?;
    vmw.connect().await?;
    let vm = vmw.inspect_vm(&vm_id).await?;
    let power_state = vmw.power_state(&vm.stable_id).await?;

    let report = serde_json::json!({
        "mode": "read_only_source_inspection",
        "source_url": source_url,
        "vm_id": vm.stable_id,
        "source_moref": vm.moref,
        "name": vm.name,
        "power_state": power_state,
        "disk_count": vm.disks.len(),
        "nic_count": vm.nics.len(),
        "vm": vm,
    });
    let serialized = serde_json::to_string_pretty(&report)?;
    if let Some(out_path) = output {
        fs::write(&out_path, &serialized)?;
        eprintln!(
            "Quell-VM-Inspektion gespeichert: {} (VM '{}', Power={:?})",
            out_path.display(),
            vm.name,
            power_state
        );
    } else {
        println!("{serialized}");
    }
    Ok(())
}

// ============================================================================
// Phase 3: Ziel-Cluster- und HA-Kommandos (nur Proxmox-Ziel, keine Quelle noetig)
// ============================================================================

/// Verbindungsparameter fuer reine Ziel-Kommandos. Geheimnisse ausschliesslich ueber die
/// 0600-Credentials-Datei (MIGRATE_TARGET_TOKEN_ID/SECRET oder USER/PASSWORD).
#[derive(Debug, Clone, clap::Args)]
pub struct TargetConnArgs {
    #[arg(long, env = "MIGRATE_TARGET_URL")]
    pub target_url: String,
    #[arg(long, env = "MIGRATE_CREDENTIALS_FILE")]
    pub credentials_file: PathBuf,
    /// SHA-256-Fingerprint des PVE-Zertifikats (TLS-Pinning, empfohlen bei Self-Signed).
    #[arg(long, env = "MIGRATE_TARGET_TLS_SHA256")]
    pub target_tls_sha256: Option<String>,
}

#[derive(Debug, clap::Subcommand)]
pub enum ClusterCommand {
    /// Zeigt Cluster-/Quorum-Status des Proxmox-Ziels (Exit 2 bei Quorum-Verlust)
    ClusterStatus {
        #[command(flatten)]
        target: TargetConnArgs,
    },
    /// Gibt `cluster_placement`-JSON (PlacementNodes) aus dem Live-Cluster aus
    PlacementNodes {
        #[command(flatten)]
        target: TargetConnArgs,
        /// Storage-IDs fuer VM-Disks (lokal je Node oder shared), kommagetrennt
        #[arg(long, value_delimiter = ',')]
        storage: Vec<String>,
        /// Vollstaendiges Inventar inkl. Storage-Kapazitaeten pro Node ausgeben
        #[arg(long, default_value_t = false)]
        full: bool,
    },
    /// Uebersetzt vSphere-HA/DRS aus dem Plan in Proxmox-HA, wendet an und verifiziert
    HaApply {
        #[command(flatten)]
        target: TargetConnArgs,
        #[arg(long)]
        plan: PathBuf,
        /// Nur Uebersetzung und geplante Aenderungen anzeigen, nichts schreiben
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        #[arg(long, default_value_t = 120)]
        verify_timeout_seconds: u64,
    },
    /// Prueft, ob die HA-Konfiguration des Plans auf dem Ziel vollstaendig aktiv ist
    HaVerify {
        #[command(flatten)]
        target: TargetConnArgs,
        #[arg(long)]
        plan: PathBuf,
        #[arg(long, default_value_t = 30)]
        timeout_seconds: u64,
    },
}

fn build_target_client(
    target: &TargetConnArgs,
) -> Result<Arc<ProxmoxClient>, Box<dyn std::error::Error>> {
    let vault = load_credentials_file_opts(&target.credentials_file, false, true)?;
    Ok(Arc::new(ProxmoxClient::new(
        ProxmoxConfig {
            connection_id: TARGET_CONN_ID.to_string(),
            endpoint: target.target_url.clone(),
            allowed_hosts: Vec::new(),
            tls_policy: build_tls_policy(target.target_tls_sha256.as_deref()),
            // HA-/Cluster-Kommandos schreiben keine Volumes; Guard bleibt leer.
            storage_guard: StoragePathGuard::new(Vec::new(), Vec::new()),
            allow_local_http: false,
            timeout_seconds: 60,
            task_poll_interval_ms: 1000,
            task_max_polls: 600,
            shared_staging: None,
        },
        vault,
    )?))
}

/// Ermittelt die PVE-Hauptversion (Pflicht fuer die HA-Uebersetzung: Gruppen vs. Rules).
async fn detect_pve_major(pve: &ProxmoxClient) -> Result<u32, Box<dyn std::error::Error>> {
    use migrate_runner::providers::traits::TargetInventory;
    let caps = pve.capabilities().await?;
    caps.pve_version
        .as_deref()
        .and_then(migrate_runner::providers::proxmox::PveVersion::parse)
        .map(|v| v.major)
        .ok_or_else(|| "PVE-Version nicht ermittelbar (GET /version).".into())
}

fn print_json<T: serde::Serialize>(value: &T) -> Result<(), Box<dyn std::error::Error>> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

pub async fn run_cluster_command(cmd: ClusterCommand) -> Result<(), Box<dyn std::error::Error>> {
    use migrate_runner::providers::traits::TargetClusterHa;
    match cmd {
        ClusterCommand::ClusterStatus { target } => {
            let pve = build_target_client(&target)?;
            let major = detect_pve_major(&pve).await.ok();
            let status = pve.cluster_status().await?;
            let blocker = status.quorum_blocker();
            print_json(&serde_json::json!({
                "pve_major": major,
                "status": status,
                "quorum_blocker": blocker,
            }))?;
            if blocker.is_some() {
                std::process::exit(2);
            }
        }
        ClusterCommand::PlacementNodes {
            target,
            storage,
            full,
        } => {
            let pve = build_target_client(&target)?;
            let inv = pve.placement_nodes(&storage).await?;
            if full {
                print_json(&inv)?;
            } else {
                print_json(&inv.suggested_cluster_placement())?;
            }
            eprintln!(
                "{} Nodes, Shared-Storage {} GiB (Storages: {}). Ausgabe in plan.cluster_placement einfuegen.",
                inv.nodes.len(),
                inv.shared_storage_gb,
                if storage.is_empty() {
                    "keine angegeben".to_string()
                } else {
                    storage.join(",")
                }
            );
        }
        ClusterCommand::HaApply {
            target,
            plan,
            dry_run,
            verify_timeout_seconds,
        } => {
            let plan = parse_plan_json(&fs::read_to_string(&plan)?)?;
            let pve = build_target_client(&target)?;
            let major = detect_pve_major(&pve).await?;
            let status = pve.cluster_status().await?;
            if let Some(b) = status.quorum_blocker() {
                return Err(format!("Abbruch vor jeder Aenderung: {b}").into());
            }
            let translation = migrate_core::cluster::ha::translate_ha(&plan, major);
            eprintln!(
                "HA-Uebersetzung fuer PVE {major} ({:?}): {} Ressourcen, {} Gruppen, {} Regeln, {} Diagnosen",
                translation.mode,
                translation.resources.len(),
                translation.groups.len(),
                translation.rules.len(),
                translation.diagnostics.len()
            );
            if translation.resources.is_empty()
                && translation.groups.is_empty()
                && translation.rules.is_empty()
            {
                print_json(&serde_json::json!({"translation": translation, "applied": false}))?;
                return Ok(());
            }
            let preflight = pve.ha_write_preflight().await?;
            if dry_run {
                let preview = pve.preview_ha(&translation).await?;
                print_json(&serde_json::json!({
                    "translation": translation,
                    "preflight": preflight,
                    "preview": preview,
                }))?;
                return Ok(());
            }
            if !preflight.ok {
                return Err(format!(
                    "HA-Schreibrechte fehlen ({}); Token/Benutzer benoetigt Sys.Console auf '/'.",
                    preflight.missing_privileges.join(", ")
                )
                .into());
            }
            let report = pve.apply_ha(&translation).await?;
            let verify = pve
                .verify_ha(
                    &translation,
                    std::time::Duration::from_secs(verify_timeout_seconds),
                )
                .await?;
            print_json(&serde_json::json!({
                "translation": translation,
                "apply": report,
                "verify": verify,
            }))?;
            if !verify.ok {
                return Err("HA-Verifikation fehlgeschlagen (siehe verify).".into());
            }
        }
        ClusterCommand::HaVerify {
            target,
            plan,
            timeout_seconds,
        } => {
            let plan = parse_plan_json(&fs::read_to_string(&plan)?)?;
            let pve = build_target_client(&target)?;
            let major = detect_pve_major(&pve).await?;
            let translation = migrate_core::cluster::ha::translate_ha(&plan, major);
            let verify = pve
                .verify_ha(
                    &translation,
                    std::time::Duration::from_secs(timeout_seconds),
                )
                .await?;
            print_json(&verify)?;
            if !verify.ok {
                return Err("HA-Verifikation fehlgeschlagen.".into());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use migrate_core::cluster::{PlacementRuleKind, RuleEnforcement, RuleOrigin};

    fn rule(id: &str) -> PlacementRule {
        PlacementRule {
            rule_id: id.to_string(),
            name: id.to_string(),
            kind: PlacementRuleKind::VmVmAntiAffinity,
            enforcement: RuleEnforcement::Must,
            enabled: true,
            vm_ids: vec!["a".into(), "b".into()],
            nodes: Vec::new(),
            source_hosts: Vec::new(),
            origin: RuleOrigin::VsphereDrs,
        }
    }

    #[test]
    fn source_cluster_inventory_merges_without_overwriting_operator_input() {
        let mut plan = sample_inventory_plan();
        plan.ha_policy = None;
        plan.placement_rules = vec![rule("drs-a")];
        let policy = HaPolicy {
            source_ha_enabled: Some(true),
            ..HaPolicy::default()
        };
        apply_source_cluster_inventory(
            &mut plan,
            Some(policy.clone()),
            vec![rule("drs-a"), rule("drs-b")],
        );
        assert_eq!(plan.ha_policy, Some(policy));
        assert_eq!(plan.placement_rules.len(), 2);

        let custom = HaPolicy {
            max_restart: 3,
            ..HaPolicy::default()
        };
        plan.ha_policy = Some(custom.clone());
        apply_source_cluster_inventory(&mut plan, Some(HaPolicy::default()), Vec::new());
        assert_eq!(plan.ha_policy, Some(custom));
    }
}
