use std::collections::BTreeMap;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::diagnostics::{self, MIG_PLAN_LEGACY_MIGRATED};
use crate::error::CoreError;
use crate::models::{
    BackupBackendType, BackupPolicy, DiskControllerType, DiskFormat, EfiPolicy, ExecutionMode,
    ExecutionSettings, FirmwareType, GuestAdaptationPolicy, GuestOsFamily, LicenseStatus,
    MacPolicy, MigrationGroup, MigrationPlan, NetworkMapping, PowerState, ShutdownPolicy,
    SourceDisk, SourceInfo, SourceNic, SourceProviderType, SpecialWorkload, StorageMapping,
    TargetInfo, TargetNetwork, TargetNode, TargetProviderType, TargetStorage, TargetStorageType,
    TpmPolicy, VlanMode, VmPlan, VmTargetConfig, VmwareToolsStatus,
};
use crate::SCHEMA_VERSION_V1;

/// Maximale erlaubte Plan-JSON-Groesse (16 MiB).
pub const MAX_PLAN_JSON_BYTES: usize = 16 * 1024 * 1024;

/// Verbotene Schluesselwoerter fuer eingebettete Geheimnisse in JSON-Objektschluesseln.
const FORBIDDEN_SECRET_KEY_TOKENS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "private_key",
    "privatekey",
    "api_key",
    "apikey",
    "credential",
    "authorization",
    "auth_header",
    "cookie",
    "passphrase",
    "ssh_key",
];

/// Verbotene unbekannte sicherheitsrelevante Felder.
const FORBIDDEN_SECURITY_FIELDS: &[&str] = &[
    "tls_insecure",
    "danger_accept_invalid_certs",
    "allow_insecure_tls",
    "disable_ssl",
    "skip_ssl_verify",
    "bypass_validation",
    "force_overwrite",
    "delete_source",
    "unregister_source",
    "admin_override",
    "skip_gate_override",
    "skip_backup_token",
    "raw_shell_command",
];

/// Parst einen Migrationsplan aus JSON mit Groessenlimit, Secret-Erkennung,
/// strenger Versionspruefung und deterministischer v0.x -> v1.0.0 Migration.
pub fn parse_plan_json(raw: &str) -> Result<MigrationPlan, CoreError> {
    if raw.len() > MAX_PLAN_JSON_BYTES {
        return Err(CoreError::InputTooLarge {
            actual_bytes: raw.len(),
            max_bytes: MAX_PLAN_JSON_BYTES,
        });
    }

    let mut value: Value = serde_json::from_str(raw)?;
    if !value.is_object() {
        return Err(CoreError::InvalidPlan(
            "Plan-Wurzelobjekt muss ein JSON-Objekt sein.".to_string(),
        ));
    }

    // Zuerst pruefen wir rekursiv auf Geheimnisse und sicherheitsrelevante Fremdfelder.
    scan_value_for_secrets(&value, "$")?;

    let version_str = value
        .get("schema_version")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            CoreError::InvalidPlan(
                "Pflichtfeld 'schema_version' fehlt oder ist kein String.".into(),
            )
        })?
        .to_string();

    let (major, _minor, _patch) =
        parse_semver(&version_str).ok_or_else(|| CoreError::UnsupportedSchemaVersion {
            version: version_str.clone(),
            reason: "Ungueltiges SemVer-Format (erwartet MAJOR.MINOR.PATCH).".to_string(),
        })?;

    let migrated_from = match major {
        1 => None,
        0 => {
            migrate_legacy_v0_value(&mut value, &version_str)?;
            Some(version_str)
        }
        _ => {
            return Err(CoreError::UnsupportedSchemaVersion {
                version: version_str,
                reason: format!(
                    "Unbekannte Major-Version {major}. Nur Schema v1.x (und Migration von v0.x) wird unterstuetzt."
                ),
            });
        }
    };

    let mut plan: MigrationPlan = serde_json::from_value(value)
        .map_err(|e| CoreError::InvalidPlan(format!("Schema-Validierung fehlgeschlagen: {e}")))?;

    validate_plan_basic_constraints(&plan)?;

    if let Some(old_ver) = migrated_from {
        plan.diagnostics.push(diagnostics::info(
            MIG_PLAN_LEGACY_MIGRATED,
            plan.plan_id.clone(),
            "plan",
            format!("Legacy-Plan von Schema-Version {old_ver} auf {SCHEMA_VERSION_V1} migriert."),
            "Der importierte Plan verwendete eine aeltere v0.x-Struktur (z.B. memory_mb/size_gb oder fehlende plan_id).",
            "Migrierten Plan pruefen, erneut validieren und im kanonischen v1-Format exportieren.",
        ));
    }

    Ok(plan)
}

fn validate_plan_basic_constraints(plan: &MigrationPlan) -> Result<(), CoreError> {
    if plan.plan_id.trim().is_empty() || plan.plan_id.len() > 128 {
        return Err(CoreError::InvalidPlan(
            "Feld 'plan_id' muss zwischen 1 und 128 Zeichen lang sein.".to_string(),
        ));
    }
    if let Some(digest) = &plan.plan_digest {
        if !is_valid_sha256_prefixed(digest) {
            return Err(CoreError::InvalidPlan(format!(
                "Feld 'plan_digest' hat kein gueltiges sha256-Format: {digest}"
            )));
        }
    }
    if let Some(fp) = &plan.inventory_fingerprint {
        if !is_valid_sha256_prefixed(fp) {
            return Err(CoreError::InvalidPlan(format!(
                "Feld 'inventory_fingerprint' hat kein gueltiges sha256-Format: {fp}"
            )));
        }
    }
    Ok(())
}

fn is_valid_sha256_prefixed(s: &str) -> bool {
    if let Some(hex_part) = s.strip_prefix("sha256:") {
        hex_part.len() == 64
            && hex_part
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    } else {
        false
    }
}

fn parse_semver(s: &str) -> Option<(u64, u64, u64)> {
    let mut parts = s.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Deterministische Migration eines v0.x Plans auf Schema 1.0.0.
fn migrate_legacy_v0_value(root: &mut Value, legacy_version: &str) -> Result<(), CoreError> {
    let canonical_raw = canonical_json_bytes(root);
    let legacy_hash = sha256_hex(&canonical_raw);

    let obj = root
        .as_object_mut()
        .ok_or_else(|| CoreError::InvalidPlan("Plan muss ein JSON-Objekt sein.".into()))?;

    obj.insert(
        "schema_version".to_string(),
        Value::String(SCHEMA_VERSION_V1.to_string()),
    );

    let needs_plan_id = obj
        .get("plan_id")
        .and_then(Value::as_str)
        .map(|s| s.trim().is_empty())
        .unwrap_or(true);
    if needs_plan_id {
        obj.insert(
            "plan_id".to_string(),
            Value::String(format!("migrated-v0-{}", &legacy_hash[..16])),
        );
    }

    if !obj.contains_key("created_at") || obj.get("created_at").map(Value::is_null).unwrap_or(true)
    {
        obj.insert(
            "created_at".to_string(),
            Value::String("1970-01-01T00:00:00Z".to_string()),
        );
    }

    // Legacy-Digest wird bei Strukturmigration entfernt, damit er neu berechnet wird.
    obj.remove("plan_digest");

    if !obj.contains_key("source") {
        obj.insert(
            "source".to_string(),
            serde_json::json!({ "provider_type": "unknown" }),
        );
    }
    if !obj.contains_key("target") {
        obj.insert(
            "target".to_string(),
            serde_json::json!({ "provider_type": "unknown" }),
        );
    }
    if !obj.contains_key("backup_policy") {
        obj.insert(
            "backup_policy".to_string(),
            serde_json::json!({ "enabled": true }),
        );
    }
    if !obj.contains_key("execution_settings") {
        obj.insert(
            "execution_settings".to_string(),
            serde_json::json!({
                "mode": "cold",
                "bandwidth_limit_mbps": null,
                "power_on_target": false
            }),
        );
    } else if let Some(exec) = obj
        .get_mut("execution_settings")
        .and_then(Value::as_object_mut)
    {
        exec.entry("mode")
            .or_insert_with(|| Value::String("cold".to_string()));
        exec.entry("bandwidth_limit_mbps").or_insert(Value::Null);
        exec.entry("power_on_target").or_insert(Value::Bool(false));
    }

    obj.entry("network_mappings")
        .or_insert_with(|| Value::Array(Vec::new()));
    obj.entry("storage_mappings")
        .or_insert_with(|| Value::Array(Vec::new()));
    obj.entry("migration_groups")
        .or_insert_with(|| Value::Array(Vec::new()));
    obj.entry("diagnostics")
        .or_insert_with(|| Value::Array(Vec::new()));

    if let Some(vms) = obj.get_mut("vms").and_then(Value::as_array_mut) {
        for (idx, vm_val) in vms.iter_mut().enumerate() {
            if let Some(vm) = vm_val.as_object_mut() {
                // Legacy `id` auf `stable_id` abbilden falls `stable_id` fehlt.
                let legacy_id = vm.remove("id").and_then(|v| v.as_str().map(String::from));
                let has_stable = vm
                    .get("stable_id")
                    .and_then(Value::as_str)
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false);
                if !has_stable {
                    let derived = legacy_id
                        .or_else(|| {
                            let vc = vm.get("vcenter_instance_uuid").and_then(Value::as_str);
                            let moref = vm.get("moref").and_then(Value::as_str);
                            match (vc, moref) {
                                (Some(v), Some(m)) => Some(format!("{v}:{m}")),
                                _ => None,
                            }
                        })
                        .or_else(|| vm.get("vm_uuid").and_then(Value::as_str).map(String::from))
                        .unwrap_or_else(|| format!("legacy-{legacy_version}-vm-{idx}"));
                    vm.insert("stable_id".to_string(), Value::String(derived));
                }

                vm.entry("selected").or_insert(Value::Bool(true));

                // `memory_mb` -> `memory_bytes` uebernehmen, wenn `memory_bytes` fehlt.
                let missing_mem_bytes = vm.get("memory_bytes").map(Value::is_null).unwrap_or(true);
                if missing_mem_bytes {
                    if let Some(mb) = vm.get("memory_mb").and_then(Value::as_u64) {
                        vm.insert(
                            "memory_bytes".to_string(),
                            Value::from(mb.saturating_mul(1024 * 1024)),
                        );
                    }
                }

                vm.entry("disks")
                    .or_insert_with(|| Value::Array(Vec::new()));
                vm.entry("nics").or_insert_with(|| Value::Array(Vec::new()));
                vm.entry("target_config")
                    .or_insert_with(|| Value::Object(Map::new()));

                if let Some(disks) = vm.get_mut("disks").and_then(Value::as_array_mut) {
                    for (d_idx, disk_val) in disks.iter_mut().enumerate() {
                        if let Some(disk) = disk_val.as_object_mut() {
                            if !disk.contains_key("device_key") {
                                disk.insert(
                                    "device_key".to_string(),
                                    Value::String(format!("disk-{d_idx}")),
                                );
                            }
                            let missing_vbytes = disk
                                .get("virtual_size_bytes")
                                .map(Value::is_null)
                                .unwrap_or(true);
                            if missing_vbytes {
                                if let Some(gb) = disk.get("size_gb").and_then(Value::as_f64) {
                                    if gb.is_finite() && gb >= 0.0 {
                                        let bytes = (gb * 1_000_000_000.0).round() as u64;
                                        disk.insert(
                                            "virtual_size_bytes".to_string(),
                                            Value::from(bytes),
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    } else {
        obj.insert("vms".to_string(), Value::Array(Vec::new()));
    }

    Ok(())
}

/// Prueft rekursiv JSON-Schluessel und -Werte auf verbotene Geheimnisse oder
/// unbekannte sicherheitsrelevante Felder.
pub fn scan_value_for_secrets(value: &Value, path: &str) -> Result<(), CoreError> {
    match value {
        Value::Object(map) => {
            for (key, val) in map {
                let lower = key.to_ascii_lowercase();
                let child_path = format!("{path}.{key}");

                if FORBIDDEN_SECURITY_FIELDS.contains(&lower.as_str()) {
                    return Err(CoreError::UnknownSecurityField { field: child_path });
                }

                for forbidden in FORBIDDEN_SECRET_KEY_TOKENS {
                    if lower.contains(forbidden) {
                        return Err(CoreError::SecretDetected {
                            field: child_path,
                            reason: format!(
                                "Schluesselname enthaelt verbotenes Secret-Muster '{forbidden}'."
                            ),
                        });
                    }
                }

                scan_value_for_secrets(val, &child_path)?;
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                scan_value_for_secrets(item, &format!("{path}[{idx}]"))?;
            }
        }
        Value::String(text) => {
            check_string_for_secret_patterns(text, path)?;
        }
        _ => {}
    }
    Ok(())
}

fn check_string_for_secret_patterns(text: &str, path: &str) -> Result<(), CoreError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(());
    }

    let upper = trimmed.to_ascii_uppercase();
    if upper.contains("BEGIN PRIVATE KEY")
        || upper.contains("BEGIN RSA PRIVATE KEY")
        || upper.contains("BEGIN EC PRIVATE KEY")
        || upper.contains("BEGIN OPENSSH PRIVATE KEY")
    {
        return Err(CoreError::SecretDetected {
            field: path.to_string(),
            reason: "PEM/OpenSSH Private Key im Plan-Feld erkannt.".to_string(),
        });
    }

    if trimmed.contains("PVEAPIToken=") {
        return Err(CoreError::SecretDetected {
            field: path.to_string(),
            reason: "Proxmox API-Token im Plan-Feld erkannt.".to_string(),
        });
    }

    // URL mit eingebetteten Credentials: scheme://user:pass@host
    static URL_CRED_RE: OnceLock<Regex> = OnceLock::new();
    let url_cred_re = URL_CRED_RE
        .get_or_init(|| Regex::new(r"(?i)[a-z][a-z0-9+.-]*://[^\s/:@]+:[^\s/@]+@").unwrap());
    if url_cred_re.is_match(trimmed) {
        return Err(CoreError::SecretDetected {
            field: path.to_string(),
            reason: "URL mit eingebetteten Zugangsdaten erkannt.".to_string(),
        });
    }

    // Authorization Header / Bearer / Basic Tokens
    static AUTH_RE: OnceLock<Regex> = OnceLock::new();
    let auth_re = AUTH_RE
        .get_or_init(|| Regex::new(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{16,}").unwrap());
    if auth_re.is_match(trimmed) {
        return Err(CoreError::SecretDetected {
            field: path.to_string(),
            reason: "Auth-Header oder Bearer/Basic-Token erkannt.".to_string(),
        });
    }

    // Bekannte Cloud- und API-Key-Muster
    static KEY_RE: OnceLock<Regex> = OnceLock::new();
    let key_re = KEY_RE.get_or_init(|| {
        Regex::new(
            r"\b(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{20,})\b",
        )
        .unwrap()
    });
    if key_re.is_match(trimmed) {
        return Err(CoreError::SecretDetected {
            field: path.to_string(),
            reason: "API-Schluessel-Muster im Plan-Feld erkannt.".to_string(),
        });
    }

    // Inline key=value Geheimnisse (z.B. password=..., api_key=...)
    static INLINE_RE: OnceLock<Regex> = OnceLock::new();
    let inline_re = INLINE_RE.get_or_init(|| {
        Regex::new(r"(?i)\b(password|passwd|secret|api_key|token)\s*[:=]\s*[^\s,;]{4,}").unwrap()
    });
    if inline_re.is_match(trimmed) {
        return Err(CoreError::SecretDetected {
            field: path.to_string(),
            reason: "Eingebettetes Passwort- oder Token-Muster im Text erkannt.".to_string(),
        });
    }

    Ok(())
}

/// Berechnet einen deterministischen `sha256:<hex>`-Digest ueber die kanonischen
/// Plan-Daten (sortierte JSON-Schluessel), ohne `plan_digest` und `diagnostics`.
pub fn compute_plan_digest(plan: &MigrationPlan) -> String {
    let mut value = serde_json::to_value(plan).expect("MigrationPlan ist immer serialisierbar");
    if let Some(obj) = value.as_object_mut() {
        obj.remove("plan_digest");
        obj.remove("diagnostics");
    }
    let bytes = canonical_json_bytes(&value);
    format!("sha256:{}", sha256_hex(&bytes))
}

/// Berechnet einen deterministischen `sha256:<hex>`-Fingerprint ueber das Inventar
/// (sortiert nach `stable_id`, inklusive Disks, NICs, RAM, CPU, Firmware).
pub fn compute_inventory_fingerprint(vms: &[VmPlan]) -> String {
    let mut sorted_vms: Vec<&VmPlan> = vms.iter().collect();
    sorted_vms.sort_by(|a, b| a.stable_id.cmp(&b.stable_id));

    let items: Vec<Value> = sorted_vms
        .into_iter()
        .map(|vm| {
            let mut disks: Vec<&SourceDisk> = vm.disks.iter().collect();
            disks.sort_by(|a, b| a.device_key.cmp(&b.device_key));
            let disk_vals: Vec<Value> = disks
                .into_iter()
                .map(|d| {
                    serde_json::json!({
                        "controller_type": d.controller_type,
                        "datastore_id": d.datastore_id,
                        "device_key": d.device_key,
                        "multiwriter": d.multiwriter,
                        "rdm": d.rdm,
                        "shared": d.shared,
                        "used_bytes": d.used_bytes,
                        "virtual_size_bytes": d.effective_virtual_size_bytes(),
                    })
                })
                .collect();

            let mut nics: Vec<&SourceNic> = vm.nics.iter().collect();
            nics.sort_by(|a, b| a.device_key.cmp(&b.device_key));
            let nic_vals: Vec<Value> = nics
                .into_iter()
                .map(|n| {
                    serde_json::json!({
                        "adapter_type": n.adapter_type,
                        "device_key": n.device_key,
                        "mac_address": n.mac_address.as_deref().map(str::to_ascii_lowercase),
                        "network_id": n.network_id,
                        "vlan_id": n.vlan_id,
                        "vlan_mode": n.vlan_mode,
                    })
                })
                .collect();

            serde_json::json!({
                "cpu_cores_per_socket": vm.cpu_cores_per_socket,
                "cpu_sockets": vm.cpu_sockets,
                "disks": disk_vals,
                "firmware": vm.firmware,
                "guest_os": vm.guest_os,
                "memory_bytes": vm.effective_memory_bytes(),
                "name": vm.name,
                "nics": nic_vals,
                "stable_id": vm.stable_id,
            })
        })
        .collect();

    let canonical = canonical_json_bytes(&Value::Array(items));
    format!("sha256:{}", sha256_hex(&canonical))
}

/// Exportiert einen Plan als kanonisches JSON, aktualisiert `plan_digest`
/// und prueft vor der Ausgabe auf eingebettete Geheimnisse.
pub fn export_plan_json(plan: &MigrationPlan) -> Result<String, CoreError> {
    let mut exported = plan.clone();
    exported.plan_digest = Some(compute_plan_digest(&exported));

    let value = serde_json::to_value(&exported)?;
    scan_value_for_secrets(&value, "$")?;

    Ok(serde_json::to_string_pretty(&exported)?)
}

fn canonicalize_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_value(v));
            }
            let mut out = Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_value).collect()),
        _ => val.clone(),
    }
}

fn canonical_json_bytes(val: &Value) -> Vec<u8> {
    let canonical = canonicalize_value(val);
    serde_json::to_vec(&canonical).expect("JSON-Kanonisierung fehlgeschlagen")
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Erzeugt einen realistischen, anonymisierten Beispiel-Migrationsplan mit 6 VMs
/// und einem Proxmox-VE-Zielcluster fuer den direkten Test im Offline-Planer.
pub fn sample_inventory_plan() -> MigrationPlan {
    const GIB: u64 = 1024 * 1024 * 1024;
    const GB: u64 = 1_000_000_000;
    let vcenter_uuid = "52a4c910-8e43-4a2b-9d11-112233445566";

    let vms = vec![
        VmPlan {
            stable_id: format!("{vcenter_uuid}:vm-101"),
            vcenter_instance_uuid: Some(vcenter_uuid.to_string()),
            moref: Some("vm-101".to_string()),
            vm_uuid: Some("42010000-1111-2222-3333-000000000101".to_string()),
            name: "app-web-01".to_string(),
            selected: true,
            datacenter_id: Some("dc-zh-01".to_string()),
            cluster_id: Some("cluster-prod-01".to_string()),
            host_id: Some("esxi-01.example.local".to_string()),
            resource_pool: Some("prod-apps".to_string()),
            tags: vec!["tier:web".to_string(), "env:prod".to_string()],
            power_state: PowerState::PoweredOn,
            vmware_tools_status: VmwareToolsStatus::Running,
            guest_os: Some("Ubuntu Linux (64-bit)".to_string()),
            guest_os_family: GuestOsFamily::Linux,
            cpu_sockets: Some(1),
            cpu_cores_per_socket: Some(4),
            numa_nodes: Some(1),
            memory_bytes: Some(8 * GIB),
            memory_mb: Some(8192),
            firmware: FirmwareType::Uefi,
            secure_boot: Some(false),
            tpm_present: Some(false),
            encrypted: Some(false),
            bitlocker_detected: Some(false),
            has_snapshots: Some(false),
            snapshot_count: Some(0),
            snapshot_total_bytes: Some(0),
            has_iso_attached: Some(false),
            omit_iso_on_target: false,
            has_usb_passthrough: Some(false),
            has_pci_passthrough: Some(false),
            has_vgpu: Some(false),
            ha_automation_active: Some(false),
            special_workload: SpecialWorkload::None,
            disks: vec![SourceDisk {
                device_key: "scsi0:0".to_string(),
                label: Some("Hard disk 1".to_string()),
                datastore_id: Some("ds-prod-nvme".to_string()),
                datastore_name: Some("DS-PROD-NVME".to_string()),
                controller_type: DiskControllerType::ScsiPvscsi,
                controller_bus: Some(0),
                unit_number: Some(0),
                virtual_size_bytes: Some(80 * GB),
                size_gb: Some(80.0),
                used_bytes: Some(34 * GB),
                thin_provisioned: Some(true),
                rdm: false,
                shared: false,
                multiwriter: false,
                external_backing: None,
            }],
            nics: vec![SourceNic {
                device_key: "ethernet0".to_string(),
                label: Some("Network adapter 1".to_string()),
                adapter_type: Some("vmxnet3".to_string()),
                mac_address: Some("00:50:56:9a:01:01".to_string()),
                network_id: Some("dvportgroup-100".to_string()),
                network_name: Some("VLAN100-PROD".to_string()),
                vlan_mode: VlanMode::Access,
                vlan_id: Some(100),
                connected: Some(true),
                ip_addresses: vec!["10.20.100.11".to_string()],
            }],
            target_config: VmTargetConfig {
                target_node: Some("pve-01".to_string()),
                vmid: Some(201),
                efi_policy: EfiPolicy::PreserveUefiNoSecureBoot,
                start_order: Some(2),
                priority: 60,
                depends_on_vms: vec![format!("{vcenter_uuid}:vm-102")],
                migration_group_id: Some("group-apps".to_string()),
                guest_adaptation_policy: GuestAdaptationPolicy::LinuxInitramfsPolicy,
                health_checks: vec!["tcp:443".to_string()],
                ..VmTargetConfig::default()
            },
            ha: None,
            change_tracking_enabled: None,
        },
        VmPlan {
            stable_id: format!("{vcenter_uuid}:vm-102"),
            vcenter_instance_uuid: Some(vcenter_uuid.to_string()),
            moref: Some("vm-102".to_string()),
            vm_uuid: Some("42010000-1111-2222-3333-000000000102".to_string()),
            name: "db-pg-01".to_string(),
            selected: true,
            datacenter_id: Some("dc-zh-01".to_string()),
            cluster_id: Some("cluster-prod-01".to_string()),
            host_id: Some("esxi-01.example.local".to_string()),
            resource_pool: Some("prod-data".to_string()),
            tags: vec!["tier:db".to_string(), "service:postgres".to_string()],
            power_state: PowerState::PoweredOn,
            vmware_tools_status: VmwareToolsStatus::Running,
            guest_os: Some("Debian GNU/Linux 12 (64-bit)".to_string()),
            guest_os_family: GuestOsFamily::Linux,
            cpu_sockets: Some(2),
            cpu_cores_per_socket: Some(4),
            numa_nodes: Some(1),
            memory_bytes: Some(32 * GIB),
            memory_mb: Some(32768),
            firmware: FirmwareType::Uefi,
            secure_boot: Some(false),
            tpm_present: Some(false),
            encrypted: Some(false),
            bitlocker_detected: Some(false),
            has_snapshots: Some(false),
            snapshot_count: Some(0),
            snapshot_total_bytes: Some(0),
            has_iso_attached: Some(false),
            omit_iso_on_target: false,
            has_usb_passthrough: Some(false),
            has_pci_passthrough: Some(false),
            has_vgpu: Some(false),
            ha_automation_active: Some(false),
            special_workload: SpecialWorkload::Database,
            disks: vec![
                SourceDisk {
                    device_key: "scsi0:0".to_string(),
                    label: Some("OS Disk".to_string()),
                    datastore_id: Some("ds-prod-nvme".to_string()),
                    datastore_name: Some("DS-PROD-NVME".to_string()),
                    controller_type: DiskControllerType::ScsiPvscsi,
                    controller_bus: Some(0),
                    unit_number: Some(0),
                    virtual_size_bytes: Some(60 * GB),
                    size_gb: Some(60.0),
                    used_bytes: Some(22 * GB),
                    thin_provisioned: Some(true),
                    rdm: false,
                    shared: false,
                    multiwriter: false,
                    external_backing: None,
                },
                SourceDisk {
                    device_key: "scsi0:1".to_string(),
                    label: Some("PostgreSQL Data".to_string()),
                    datastore_id: Some("ds-prod-nfs".to_string()),
                    datastore_name: Some("DS-PROD-NFS".to_string()),
                    controller_type: DiskControllerType::ScsiPvscsi,
                    controller_bus: Some(0),
                    unit_number: Some(1),
                    virtual_size_bytes: Some(400 * GB),
                    size_gb: Some(400.0),
                    used_bytes: Some(240 * GB),
                    thin_provisioned: Some(false),
                    rdm: false,
                    shared: false,
                    multiwriter: false,
                    external_backing: None,
                },
            ],
            nics: vec![SourceNic {
                device_key: "ethernet0".to_string(),
                label: Some("Network adapter 1".to_string()),
                adapter_type: Some("vmxnet3".to_string()),
                mac_address: Some("00:50:56:9a:01:02".to_string()),
                network_id: Some("dvportgroup-100".to_string()),
                network_name: Some("VLAN100-PROD".to_string()),
                vlan_mode: VlanMode::Access,
                vlan_id: Some(100),
                connected: Some(true),
                ip_addresses: vec!["10.20.100.20".to_string()],
            }],
            target_config: VmTargetConfig {
                target_node: Some("pve-01".to_string()),
                vmid: Some(202),
                efi_policy: EfiPolicy::PreserveUefiNoSecureBoot,
                start_order: Some(1),
                priority: 90,
                migration_group_id: Some("group-core".to_string()),
                guest_adaptation_policy: GuestAdaptationPolicy::LinuxInitramfsPolicy,
                health_checks: vec!["tcp:5432".to_string()],
                ..VmTargetConfig::default()
            },
            ha: None,
            change_tracking_enabled: None,
        },
        VmPlan {
            stable_id: format!("{vcenter_uuid}:vm-103"),
            vcenter_instance_uuid: Some(vcenter_uuid.to_string()),
            moref: Some("vm-103".to_string()),
            vm_uuid: Some("42010000-1111-2222-3333-000000000103".to_string()),
            name: "win-srv-2022".to_string(),
            selected: true,
            datacenter_id: Some("dc-zh-01".to_string()),
            cluster_id: Some("cluster-prod-01".to_string()),
            host_id: Some("esxi-02.example.local".to_string()),
            resource_pool: Some("prod-win".to_string()),
            tags: vec!["os:windows".to_string()],
            power_state: PowerState::PoweredOn,
            vmware_tools_status: VmwareToolsStatus::Running,
            guest_os: Some("Microsoft Windows Server 2022 (64-bit)".to_string()),
            guest_os_family: GuestOsFamily::Windows,
            cpu_sockets: Some(1),
            cpu_cores_per_socket: Some(4),
            numa_nodes: Some(1),
            memory_bytes: Some(16 * GIB),
            memory_mb: Some(16384),
            firmware: FirmwareType::Uefi,
            secure_boot: Some(true),
            tpm_present: Some(false),
            encrypted: Some(false),
            bitlocker_detected: Some(false),
            has_snapshots: Some(false),
            snapshot_count: Some(0),
            snapshot_total_bytes: Some(0),
            has_iso_attached: Some(false),
            omit_iso_on_target: false,
            has_usb_passthrough: Some(false),
            has_pci_passthrough: Some(false),
            has_vgpu: Some(false),
            ha_automation_active: Some(false),
            special_workload: SpecialWorkload::None,
            disks: vec![SourceDisk {
                device_key: "scsi0:0".to_string(),
                label: Some("System C:".to_string()),
                datastore_id: Some("ds-prod-nvme".to_string()),
                datastore_name: Some("DS-PROD-NVME".to_string()),
                controller_type: DiskControllerType::ScsiLsisas,
                controller_bus: Some(0),
                unit_number: Some(0),
                virtual_size_bytes: Some(120 * GB),
                size_gb: Some(120.0),
                used_bytes: Some(68 * GB),
                thin_provisioned: Some(true),
                rdm: false,
                shared: false,
                multiwriter: false,
                external_backing: None,
            }],
            nics: vec![SourceNic {
                device_key: "ethernet0".to_string(),
                label: Some("Network adapter 1".to_string()),
                adapter_type: Some("e1000e".to_string()),
                mac_address: Some("00:50:56:9a:01:03".to_string()),
                network_id: Some("dvportgroup-100".to_string()),
                network_name: Some("VLAN100-PROD".to_string()),
                vlan_mode: VlanMode::Access,
                vlan_id: Some(100),
                connected: Some(true),
                ip_addresses: vec!["10.20.100.30".to_string()],
            }],
            target_config: VmTargetConfig {
                target_node: Some("pve-02".to_string()),
                vmid: Some(203),
                efi_policy: EfiPolicy::PreserveUefiNoSecureBoot,
                start_order: Some(3),
                priority: 50,
                migration_group_id: Some("group-apps".to_string()),
                guest_adaptation_policy: GuestAdaptationPolicy::EmulatedFallback,
                ..VmTargetConfig::default()
            },
            ha: None,
            change_tracking_enabled: None,
        },
        VmPlan {
            stable_id: format!("{vcenter_uuid}:vm-104"),
            vcenter_instance_uuid: Some(vcenter_uuid.to_string()),
            moref: Some("vm-104".to_string()),
            vm_uuid: Some("42010000-1111-2222-3333-000000000104".to_string()),
            name: "legacy-erp-01".to_string(),
            selected: true,
            datacenter_id: Some("dc-zh-01".to_string()),
            cluster_id: Some("cluster-prod-01".to_string()),
            host_id: Some("esxi-02.example.local".to_string()),
            resource_pool: Some("legacy".to_string()),
            tags: vec!["legacy".to_string()],
            power_state: PowerState::PoweredOn,
            vmware_tools_status: VmwareToolsStatus::NotRunning,
            guest_os: Some("CentOS 7 (64-bit)".to_string()),
            guest_os_family: GuestOsFamily::Linux,
            cpu_sockets: Some(1),
            cpu_cores_per_socket: Some(2),
            numa_nodes: Some(1),
            memory_bytes: Some(4 * GIB),
            memory_mb: Some(4096),
            firmware: FirmwareType::Bios,
            secure_boot: Some(false),
            tpm_present: Some(false),
            encrypted: Some(false),
            bitlocker_detected: Some(false),
            has_snapshots: Some(true),
            snapshot_count: Some(2),
            snapshot_total_bytes: Some(18 * GB),
            has_iso_attached: Some(true),
            omit_iso_on_target: false,
            has_usb_passthrough: Some(false),
            has_pci_passthrough: Some(false),
            has_vgpu: Some(false),
            ha_automation_active: Some(false),
            special_workload: SpecialWorkload::None,
            disks: vec![SourceDisk {
                device_key: "scsi0:0".to_string(),
                label: Some("Hard disk 1".to_string()),
                datastore_id: Some("ds-prod-nfs".to_string()),
                datastore_name: Some("DS-PROD-NFS".to_string()),
                controller_type: DiskControllerType::ScsiLsilogic,
                controller_bus: Some(0),
                unit_number: Some(0),
                virtual_size_bytes: Some(100 * GB),
                size_gb: Some(100.0),
                used_bytes: Some(64 * GB),
                thin_provisioned: Some(true),
                rdm: false,
                shared: false,
                multiwriter: false,
                external_backing: None,
            }],
            nics: vec![SourceNic {
                device_key: "ethernet0".to_string(),
                label: Some("Network adapter 1".to_string()),
                adapter_type: Some("e1000".to_string()),
                mac_address: Some("00:50:56:9a:01:04".to_string()),
                network_id: Some("dvportgroup-100".to_string()),
                network_name: Some("VLAN100-PROD".to_string()),
                vlan_mode: VlanMode::Access,
                vlan_id: Some(100),
                connected: Some(true),
                ip_addresses: vec!["10.20.100.40".to_string()],
            }],
            target_config: VmTargetConfig {
                target_node: Some("pve-02".to_string()),
                vmid: Some(204),
                machine_type: "pc".to_string(),
                efi_policy: EfiPolicy::None,
                start_order: Some(4),
                priority: 40,
                migration_group_id: Some("group-apps".to_string()),
                ..VmTargetConfig::default()
            },
            ha: None,
            change_tracking_enabled: None,
        },
        VmPlan {
            stable_id: format!("{vcenter_uuid}:vm-105"),
            vcenter_instance_uuid: Some(vcenter_uuid.to_string()),
            moref: Some("vm-105".to_string()),
            vm_uuid: Some("42010000-1111-2222-3333-000000000105".to_string()),
            name: "net-proxy-01".to_string(),
            selected: true,
            datacenter_id: Some("dc-zh-01".to_string()),
            cluster_id: Some("cluster-prod-01".to_string()),
            host_id: Some("esxi-01.example.local".to_string()),
            resource_pool: Some("network".to_string()),
            tags: vec!["tier:edge".to_string()],
            power_state: PowerState::PoweredOn,
            vmware_tools_status: VmwareToolsStatus::Running,
            guest_os: Some("Debian GNU/Linux 12 (64-bit)".to_string()),
            guest_os_family: GuestOsFamily::Linux,
            cpu_sockets: Some(1),
            cpu_cores_per_socket: Some(2),
            numa_nodes: Some(1),
            memory_bytes: Some(4 * GIB),
            memory_mb: Some(4096),
            firmware: FirmwareType::Uefi,
            secure_boot: Some(false),
            tpm_present: Some(false),
            encrypted: Some(false),
            bitlocker_detected: Some(false),
            has_snapshots: Some(false),
            snapshot_count: Some(0),
            snapshot_total_bytes: Some(0),
            has_iso_attached: Some(false),
            omit_iso_on_target: false,
            has_usb_passthrough: Some(false),
            has_pci_passthrough: Some(false),
            has_vgpu: Some(false),
            ha_automation_active: Some(false),
            special_workload: SpecialWorkload::None,
            disks: vec![SourceDisk {
                device_key: "scsi0:0".to_string(),
                label: Some("Hard disk 1".to_string()),
                datastore_id: Some("ds-prod-nvme".to_string()),
                datastore_name: Some("DS-PROD-NVME".to_string()),
                controller_type: DiskControllerType::ScsiPvscsi,
                controller_bus: Some(0),
                unit_number: Some(0),
                virtual_size_bytes: Some(40 * GB),
                size_gb: Some(40.0),
                used_bytes: Some(12 * GB),
                thin_provisioned: Some(true),
                rdm: false,
                shared: false,
                multiwriter: false,
                external_backing: None,
            }],
            nics: vec![
                SourceNic {
                    device_key: "ethernet0".to_string(),
                    label: Some("Prod Interface".to_string()),
                    adapter_type: Some("vmxnet3".to_string()),
                    mac_address: Some("00:50:56:9a:01:05".to_string()),
                    network_id: Some("dvportgroup-100".to_string()),
                    network_name: Some("VLAN100-PROD".to_string()),
                    vlan_mode: VlanMode::Access,
                    vlan_id: Some(100),
                    connected: Some(true),
                    ip_addresses: vec!["10.20.100.5".to_string()],
                },
                SourceNic {
                    device_key: "ethernet1".to_string(),
                    label: Some("DMZ Trunk".to_string()),
                    adapter_type: Some("vmxnet3".to_string()),
                    mac_address: Some("00:50:56:9a:02:05".to_string()),
                    network_id: Some("dvportgroup-trunk".to_string()),
                    network_name: Some("TRUNK-DMZ".to_string()),
                    vlan_mode: VlanMode::Trunk,
                    vlan_id: None,
                    connected: Some(true),
                    ip_addresses: vec!["172.16.200.5".to_string()],
                },
            ],
            target_config: VmTargetConfig {
                target_node: Some("pve-01".to_string()),
                vmid: Some(205),
                efi_policy: EfiPolicy::PreserveUefiNoSecureBoot,
                start_order: Some(1),
                priority: 80,
                migration_group_id: Some("group-core".to_string()),
                guest_adaptation_policy: GuestAdaptationPolicy::LinuxInitramfsPolicy,
                ..VmTargetConfig::default()
            },
            ha: None,
            change_tracking_enabled: None,
        },
        VmPlan {
            stable_id: format!("{vcenter_uuid}:vm-106"),
            vcenter_instance_uuid: Some(vcenter_uuid.to_string()),
            moref: Some("vm-106".to_string()),
            vm_uuid: Some("42010000-1111-2222-3333-000000000106".to_string()),
            name: "sec-vault-01".to_string(),
            selected: true,
            datacenter_id: Some("dc-zh-01".to_string()),
            cluster_id: Some("cluster-prod-01".to_string()),
            host_id: Some("esxi-02.example.local".to_string()),
            resource_pool: Some("security".to_string()),
            tags: vec!["compliance:restricted".to_string()],
            power_state: PowerState::PoweredOn,
            vmware_tools_status: VmwareToolsStatus::Running,
            guest_os: Some("Microsoft Windows Server 2022 (64-bit)".to_string()),
            guest_os_family: GuestOsFamily::Windows,
            cpu_sockets: Some(1),
            cpu_cores_per_socket: Some(4),
            numa_nodes: Some(1),
            memory_bytes: Some(16 * GIB),
            memory_mb: Some(16384),
            firmware: FirmwareType::Uefi,
            secure_boot: Some(true),
            tpm_present: Some(true),
            encrypted: Some(true),
            bitlocker_detected: Some(true),
            has_snapshots: Some(false),
            snapshot_count: Some(0),
            snapshot_total_bytes: Some(0),
            has_iso_attached: Some(false),
            omit_iso_on_target: false,
            has_usb_passthrough: Some(false),
            has_pci_passthrough: Some(false),
            has_vgpu: Some(false),
            ha_automation_active: Some(false),
            special_workload: SpecialWorkload::LicenseServer,
            disks: vec![SourceDisk {
                device_key: "scsi0:0".to_string(),
                label: Some("Encrypted System Disk".to_string()),
                datastore_id: Some("ds-prod-nvme".to_string()),
                datastore_name: Some("DS-PROD-NVME".to_string()),
                controller_type: DiskControllerType::ScsiLsisas,
                controller_bus: Some(0),
                unit_number: Some(0),
                virtual_size_bytes: Some(150 * GB),
                size_gb: Some(150.0),
                used_bytes: Some(90 * GB),
                thin_provisioned: Some(false),
                rdm: false,
                shared: false,
                multiwriter: false,
                external_backing: None,
            }],
            nics: vec![SourceNic {
                device_key: "ethernet0".to_string(),
                label: Some("Network adapter 1".to_string()),
                adapter_type: Some("vmxnet3".to_string()),
                mac_address: Some("00:50:56:9a:01:06".to_string()),
                network_id: Some("dvportgroup-100".to_string()),
                network_name: Some("VLAN100-PROD".to_string()),
                vlan_mode: VlanMode::Access,
                vlan_id: Some(100),
                connected: Some(true),
                ip_addresses: vec!["10.20.100.60".to_string()],
            }],
            target_config: VmTargetConfig {
                target_node: Some("pve-02".to_string()),
                vmid: Some(206),
                efi_policy: EfiPolicy::ManualReview,
                tpm_policy: TpmPolicy::ManualReview,
                start_order: Some(5),
                priority: 30,
                migration_group_id: Some("group-apps".to_string()),
                ..VmTargetConfig::default()
            },
            ha: None,
            change_tracking_enabled: None,
        },
    ];

    let inventory_fp = compute_inventory_fingerprint(&vms);

    let mut plan = MigrationPlan {
        schema_version: SCHEMA_VERSION_V1.to_string(),
        plan_id: "sample-ch-prod-01".to_string(),
        plan_digest: None,
        created_at: "2026-11-27T12:00:00Z".to_string(),
        inventory_captured_at: Some("2026-11-27T11:55:00Z".to_string()),
        inventory_fingerprint: Some(inventory_fp),
        validation_expires_at: None,
        source: SourceInfo {
            provider_type: SourceProviderType::RvtoolsImport,
            instance_uuid: Some(vcenter_uuid.to_string()),
            endpoint_label: Some("vcenter-demo.example.local (anonymisiert)".to_string()),
            vmware_version: Some("8.0.2".to_string()),
            vmware_build: Some("22617221".to_string()),
            license_status: LicenseStatus::Supported,
            capabilities: vec!["inventory_read".to_string(), "http_nfc_export".to_string()],
        },
        target: TargetInfo {
            provider_type: TargetProviderType::ProxmoxVe,
            cluster_name: Some("pve-cluster-zh".to_string()),
            endpoint_label: Some("pve-01.example.local".to_string()),
            pve_version: Some("8.2.4".to_string()),
            quorum_ok: Some(true),
            storage_allowlist: vec!["nvme-zfs".to_string(), "nfs-prod-01".to_string()],
            storage_denylist: vec!["restricted-storage".to_string()],
            nodes: vec![
                TargetNode {
                    node_id: "pve-01".to_string(),
                    name: "pve-01".to_string(),
                    online: true,
                    cpu_cores: Some(32),
                    memory_total_bytes: Some(128 * GIB),
                    memory_free_bytes: Some(96 * GIB),
                    cpu_features: vec!["aes".to_string(), "avx2".to_string()],
                    existing_vmids: vec![100, 101],
                    existing_macs: vec!["bc:24:11:00:01:00".to_string()],
                },
                TargetNode {
                    node_id: "pve-02".to_string(),
                    name: "pve-02".to_string(),
                    online: true,
                    cpu_cores: Some(32),
                    memory_total_bytes: Some(128 * GIB),
                    memory_free_bytes: Some(88 * GIB),
                    cpu_features: vec!["aes".to_string(), "avx2".to_string()],
                    existing_vmids: vec![102],
                    existing_macs: vec!["bc:24:11:00:01:02".to_string()],
                },
            ],
            storages: vec![
                TargetStorage {
                    storage_id: "nvme-zfs".to_string(),
                    storage_type: TargetStorageType::Zfspool,
                    shared: true,
                    nodes: vec!["pve-01".to_string(), "pve-02".to_string()],
                    content_types: vec!["images".to_string(), "rootdir".to_string()],
                    supported_formats: vec!["raw".to_string()],
                    total_bytes: Some(2_000 * GB),
                    available_bytes: Some(1_500 * GB),
                    thin_provisioned: Some(true),
                    mount_path: None,
                },
                TargetStorage {
                    storage_id: "nfs-prod-01".to_string(),
                    storage_type: TargetStorageType::Nfs,
                    shared: true,
                    nodes: vec!["pve-01".to_string(), "pve-02".to_string()],
                    content_types: vec![
                        "images".to_string(),
                        "iso".to_string(),
                        "backup".to_string(),
                    ],
                    supported_formats: vec!["qcow2".to_string(), "raw".to_string()],
                    total_bytes: Some(4_000 * GB),
                    available_bytes: Some(2_800 * GB),
                    thin_provisioned: Some(true),
                    mount_path: Some("/mnt/pve/nfs-prod-01".to_string()),
                },
                TargetStorage {
                    storage_id: "restricted-storage".to_string(),
                    storage_type: TargetStorageType::Dir,
                    shared: false,
                    nodes: vec!["pve-01".to_string()],
                    content_types: vec!["images".to_string()],
                    supported_formats: vec!["qcow2".to_string(), "raw".to_string()],
                    total_bytes: Some(500 * GB),
                    available_bytes: Some(320 * GB),
                    thin_provisioned: Some(false),
                    mount_path: Some("/mnt/pve/restricted-storage".to_string()),
                },
            ],
            networks: vec![
                TargetNetwork {
                    bridge: "vmbr0".to_string(),
                    sdn_zone: None,
                    nodes: vec!["pve-01".to_string(), "pve-02".to_string()],
                    vlan_aware: Some(false),
                    mtu: Some(1500),
                    is_management: true,
                },
                TargetNetwork {
                    bridge: "vmbr1".to_string(),
                    sdn_zone: None,
                    nodes: vec!["pve-01".to_string(), "pve-02".to_string()],
                    vlan_aware: Some(true),
                    mtu: Some(1500),
                    is_management: false,
                },
                TargetNetwork {
                    bridge: "vmbr2".to_string(),
                    sdn_zone: None,
                    nodes: vec!["pve-01".to_string(), "pve-02".to_string()],
                    vlan_aware: Some(true),
                    mtu: Some(9000),
                    is_management: false,
                },
            ],
        },
        backup_policy: BackupPolicy {
            enabled: true,
            backend_type: Some(BackupBackendType::Nfs),
            target_ref: Some("backup-nfs-zh-01".to_string()),
            target_label: Some("NFS Backup-Archiv ZH".to_string()),
            verify_after_write: true,
            skip_acknowledged: false,
        },
        execution_settings: ExecutionSettings {
            mode: ExecutionMode::Cold,
            max_parallel_global: 2,
            max_parallel_per_host: 1,
            max_parallel_per_datastore: 1,
            bandwidth_limit_mbps: Some(1000),
            storage_reserve_percent: 15,
            power_on_target: false,
            shutdown_policy: ShutdownPolicy::GracefulOnly,
            shutdown_timeout_seconds: 300,
            mac_policy: MacPolicy::Preserve,
            isolated_test_bridge: None,
            continue_on_independent_failure: false,
            maintenance_window: None,
        },
        network_mappings: vec![
            NetworkMapping {
                source_network_id: "dvportgroup-100".to_string(),
                source_name: "VLAN100-PROD".to_string(),
                target_bridge: "vmbr1".to_string(),
                target_sdn_zone: None,
                vlan_mode: VlanMode::Access,
                target_vlan_id: Some(100),
                mtu: Some(1500),
                auto_mapped: false,
                justification: Some(
                    "Produktions-VLAN 100 auf VLAN-faehige Bridge vmbr1.".to_string(),
                ),
            },
            NetworkMapping {
                source_network_id: "dvportgroup-trunk".to_string(),
                source_name: "TRUNK-DMZ".to_string(),
                target_bridge: "vmbr2".to_string(),
                target_sdn_zone: None,
                vlan_mode: VlanMode::Trunk,
                target_vlan_id: None,
                mtu: Some(9000),
                auto_mapped: false,
                justification: Some("DMZ-Trunk auf VLAN-faehige Bridge vmbr2.".to_string()),
            },
        ],
        storage_mappings: vec![
            StorageMapping {
                source_datastore_id: "ds-prod-nvme".to_string(),
                source_name: "DS-PROD-NVME".to_string(),
                target_storage_id: "nvme-zfs".to_string(),
                target_format: Some(DiskFormat::Raw),
                staging_storage_id: Some("nfs-prod-01".to_string()),
                auto_mapped: false,
                justification: Some(
                    "NVMe-Datastore auf ZFS-Pool nvme-zfs (Raw-Format).".to_string(),
                ),
            },
            StorageMapping {
                source_datastore_id: "ds-prod-nfs".to_string(),
                source_name: "DS-PROD-NFS".to_string(),
                target_storage_id: "nfs-prod-01".to_string(),
                target_format: Some(DiskFormat::Qcow2),
                staging_storage_id: None,
                auto_mapped: false,
                justification: Some(
                    "NFS-Datastore auf Shared-NFS nfs-prod-01 (qcow2).".to_string(),
                ),
            },
        ],
        migration_groups: vec![
            MigrationGroup {
                group_id: "group-core".to_string(),
                name: "Kern-Infrastruktur und Datenbank".to_string(),
                order: 1,
                depends_on_groups: Vec::new(),
            },
            MigrationGroup {
                group_id: "group-apps".to_string(),
                name: "Applikationen und Legacy-Systeme".to_string(),
                order: 2,
                depends_on_groups: vec!["group-core".to_string()],
            },
        ],
        vms,
        diagnostics: Vec::new(),
        cluster_placement: None,
        placement_rules: Vec::new(),
        ha_policy: None,
        cutover_planning: None,
    };

    plan.plan_digest = Some(compute_plan_digest(&plan));
    plan
}

/// Erzeugt einen Cluster-Beispielplan fuer Phase 3: drei Ziel-Nodes, acht VMs (zwei
/// Domain-Controller mit harter Anti-Affinity, ein Affinity-Paar, eine VM-Host-Regel),
/// HA-Einstellungen, zwei Migrationswellen und Cutover-Parameter. Alle Platzierungen
/// sind noch offen (`target_node = None`), damit der Solver sie berechnen kann.
pub fn sample_cluster_plan() -> MigrationPlan {
    use crate::cluster::{
        ClusterPlacementConfig, CutoverPlanningSettings, HaIsolationResponse, HaPolicy,
        HaRestartPriority, HostMapping, PlacementNode, PlacementRule, PlacementRuleKind,
        PlacementStrategy, PveHaState, RuleEnforcement, RuleOrigin, VmHaSettings,
    };
    const GIB: u64 = 1024 * 1024 * 1024;
    const GB: u64 = 1_000_000_000;

    let mut plan = sample_inventory_plan();
    let vcenter_uuid = "52a4c910-8e43-4a2b-9d11-112233445566";
    let template = plan.vms[0].clone();

    // (moref, Name, vCPU, RAM GiB, Disk GB, Gruppe, HA-Prioritaet, CBT)
    #[allow(clippy::type_complexity)]
    let specs: [(
        &str,
        &str,
        u32,
        u64,
        u64,
        &str,
        HaRestartPriority,
        Option<bool>,
    ); 8] = [
        (
            "vm-301",
            "dc-01",
            2,
            4,
            80,
            "group-core",
            HaRestartPriority::Highest,
            Some(true),
        ),
        (
            "vm-302",
            "dc-02",
            2,
            4,
            80,
            "group-core",
            HaRestartPriority::Highest,
            Some(true),
        ),
        (
            "vm-303",
            "db-pg-01",
            8,
            32,
            600,
            "group-core",
            HaRestartPriority::High,
            Some(true),
        ),
        (
            "vm-304",
            "app-web-01",
            4,
            8,
            120,
            "group-apps",
            HaRestartPriority::Medium,
            Some(true),
        ),
        (
            "vm-305",
            "app-web-02",
            4,
            8,
            120,
            "group-apps",
            HaRestartPriority::Medium,
            None,
        ),
        (
            "vm-306",
            "lic-01",
            2,
            4,
            60,
            "group-apps",
            HaRestartPriority::Low,
            Some(false),
        ),
        (
            "vm-307",
            "file-01",
            4,
            16,
            1500,
            "group-apps",
            HaRestartPriority::Low,
            Some(true),
        ),
        (
            "vm-308",
            "mon-01",
            2,
            4,
            100,
            "group-apps",
            HaRestartPriority::Disabled,
            None,
        ),
    ];
    let mut vms: Vec<VmPlan> = Vec::new();
    for (i, (moref, name, vcpu, ram_gib, disk_gb, group, prio, cbt)) in specs.iter().enumerate() {
        let mut vm = template.clone();
        vm.stable_id = format!("{vcenter_uuid}:{moref}");
        vm.moref = Some((*moref).to_string());
        vm.vm_uuid = Some(format!("42010000-1111-2222-3333-0000000003{:02}", i + 1));
        vm.name = (*name).to_string();
        vm.cpu_sockets = Some(1);
        vm.cpu_cores_per_socket = Some(*vcpu);
        vm.memory_bytes = Some(ram_gib * GIB);
        vm.memory_mb = Some(ram_gib * 1024);
        vm.disks[0].virtual_size_bytes = Some(disk_gb * GB);
        vm.disks[0].size_gb = Some(*disk_gb as f64);
        vm.disks[0].used_bytes = Some(disk_gb * GB / 2);
        vm.nics[0].mac_address = Some(format!("00:50:56:9a:03:{:02x}", i + 1));
        vm.nics[0].ip_addresses = vec![format!("10.20.100.{}", 31 + i)];
        vm.ha = Some(VmHaSettings {
            restart_priority: *prio,
            isolation_response: HaIsolationResponse::ClusterDefault,
            vm_monitoring: None,
        });
        vm.change_tracking_enabled = *cbt;
        vm.target_config.target_node = None;
        vm.target_config.vmid = Some(301 + i as u32);
        vm.target_config.start_order = Some(1 + i as u32);
        vm.target_config.depends_on_vms = Vec::new();
        vm.target_config.migration_group_id = Some((*group).to_string());
        vms.push(vm);
    }
    let id = |n: &str| format!("{vcenter_uuid}:{n}");

    plan.plan_id = "sample-ch-cluster-01".to_string();
    plan.inventory_fingerprint = Some(compute_inventory_fingerprint(&vms));
    plan.vms = vms;
    plan.target.nodes.push(TargetNode {
        node_id: "pve-03".to_string(),
        name: "pve-03".to_string(),
        online: true,
        cpu_cores: Some(32),
        memory_total_bytes: Some(128 * GIB),
        memory_free_bytes: Some(100 * GIB),
        cpu_features: vec!["aes".to_string(), "avx2".to_string()],
        existing_vmids: Vec::new(),
        existing_macs: Vec::new(),
    });
    plan.target.pve_version = Some("9.0.3".to_string());
    plan.cluster_placement = Some(ClusterPlacementConfig {
        nodes: ["pve-01", "pve-02", "pve-03"]
            .iter()
            .map(|n| PlacementNode {
                name: (*n).to_string(),
                ram_mb: 131_072,
                vcpu: 64,
                storage_gb: 4_000,
                online: true,
                labels: Vec::new(),
            })
            .collect(),
        cpu_overcommit_percent: 400,
        ram_overcommit_percent: 100,
        storage_overcommit_percent: 100,
        ram_reserve_mb_per_node: 4096,
        shared_storage_gb: 0,
        require_n_plus_one: true,
        strategy: PlacementStrategy::Balanced,
    });
    plan.placement_rules = vec![
        PlacementRule {
            rule_id: "rule-dc-anti".to_string(),
            name: "Domain-Controller trennen".to_string(),
            kind: PlacementRuleKind::VmVmAntiAffinity,
            enforcement: RuleEnforcement::Must,
            enabled: true,
            vm_ids: vec![id("vm-301"), id("vm-302")],
            nodes: Vec::new(),
            source_hosts: Vec::new(),
            origin: RuleOrigin::VsphereDrs,
        },
        PlacementRule {
            rule_id: "rule-web-together".to_string(),
            name: "Web-Paar zusammen".to_string(),
            kind: PlacementRuleKind::VmVmAffinity,
            enforcement: RuleEnforcement::Must,
            enabled: true,
            vm_ids: vec![id("vm-304"), id("vm-305")],
            nodes: Vec::new(),
            source_hosts: Vec::new(),
            origin: RuleOrigin::VsphereDrs,
        },
        PlacementRule {
            rule_id: "rule-lic-host".to_string(),
            name: "Lizenz-VM auf lizenzierten Hosts".to_string(),
            kind: PlacementRuleKind::VmHostAffinity,
            enforcement: RuleEnforcement::Must,
            enabled: true,
            vm_ids: vec![id("vm-306")],
            nodes: Vec::new(),
            source_hosts: vec![
                "esxi-02.example.local".to_string(),
                "esxi-03.example.local".to_string(),
            ],
            origin: RuleOrigin::VsphereDrs,
        },
    ];
    plan.ha_policy = Some(HaPolicy {
        source_ha_enabled: Some(true),
        source_drs_enabled: Some(true),
        source_default_restart_priority: HaRestartPriority::Medium,
        source_default_isolation_response: HaIsolationResponse::PowerOff,
        host_mapping: vec![
            HostMapping {
                source_host: "esxi-01.example.local".to_string(),
                target_node: "pve-01".to_string(),
            },
            HostMapping {
                source_host: "esxi-02.example.local".to_string(),
                target_node: "pve-02".to_string(),
            },
            HostMapping {
                source_host: "esxi-03.example.local".to_string(),
                target_node: "pve-03".to_string(),
            },
        ],
        translate_to_pve_ha: true,
        pve_ha_state: PveHaState::Started,
        max_restart: 1,
        max_relocate: 1,
    });
    plan.cutover_planning = Some(CutoverPlanningSettings {
        bandwidth_mbps: 10_000,
        parallel_streams: 2,
        max_wave_downtime_minutes: 120,
        ..CutoverPlanningSettings::default()
    });
    plan.plan_digest = Some(compute_plan_digest(&plan));
    plan
}
