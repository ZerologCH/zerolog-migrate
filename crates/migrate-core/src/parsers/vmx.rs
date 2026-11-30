use std::collections::{BTreeMap, BTreeSet};

use crate::diagnostics::{self, MIG_PARSE_EXTERNAL_BACKING, MIG_PARSE_PARTIAL_DATA};
use crate::error::CoreError;
use crate::models::{
    BackupPolicy, Diagnostic, DiskControllerType, ExecutionSettings, LicenseStatus, MigrationPlan,
    ParseResult, ParseStats, PowerState, SourceDisk, SourceInfo, SourceNic, SourceProviderType,
    TargetInfo, TargetProviderType, VmPlan, VmTargetConfig, VmwareToolsStatus,
};
use crate::parsers::limits::{check_input_size, ParserLimits};
use crate::parsers::rvtools_common::{
    extract_datastore_from_path, infer_os_family, infer_special_workload, parse_bool,
    parse_controller_type, parse_firmware, parse_u32, parse_u64_lenient, parse_vlan_field,
    slugify_id,
};
use crate::plan::{compute_inventory_fingerprint, compute_plan_digest};
use crate::SCHEMA_VERSION_V1;

/// Parst eine VMware `.vmx`-Konfigurationsdatei rein deterministisch aus Text.
/// Laedt niemals externe Dateien, Disks oder Deskriptoren und fuehrt keine Befehle aus.
pub fn parse_vmx(raw: &str, limits: &ParserLimits) -> Result<ParseResult, CoreError> {
    check_input_size(raw.as_bytes(), limits)?;

    let mut kv: BTreeMap<String, String> = BTreeMap::new();
    let mut diagnostics_out: Vec<Diagnostic> = Vec::new();
    let mut lines_processed = 0usize;

    for (line_idx, raw_line) in raw.lines().enumerate() {
        if lines_processed >= limits.max_rows_per_sheet {
            return Err(CoreError::ParserLimitExceeded {
                code: crate::diagnostics::MIG_PARSE_LIMIT_EXCEEDED.to_string(),
                message: format!(
                    "VMX-Datei ueberschreitet das Zeilenlimit ({} Zeilen).",
                    limits.max_rows_per_sheet
                ),
            });
        }
        lines_processed += 1;

        let line = strip_vmx_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        let Some((key_raw, val_raw)) = line.split_once('=') else {
            diagnostics_out.push(diagnostics::warning(
                MIG_PARSE_PARTIAL_DATA,
                format!("vmx:line-{}", line_idx + 1),
                "parser",
                format!(
                    "VMX-Zeile {} konnte nicht als Schluessel=Wert geparst werden.",
                    line_idx + 1
                ),
                "Fehlendes '='-Trennzeichen in der Konfigurationszeile.",
                "Syntax der .vmx-Datei pruefen.",
            ));
            continue;
        };

        let key = key_raw.trim().to_ascii_lowercase();
        let val = unquote_vmx_value(val_raw.trim());
        kv.insert(key, val);
    }

    if kv.is_empty() {
        return Err(CoreError::ParseError {
            format: "vmx".to_string(),
            message: "VMX-Datei enthaelt keine gueltigen Konfigurationszeilen.".to_string(),
        });
    }

    let name = kv
        .get("displayname")
        .cloned()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "unnamed-vmx".to_string());

    let vm_uuid = kv
        .get("vc.uuid")
        .or_else(|| kv.get("uuid.bios"))
        .or_else(|| kv.get("uuid.location"))
        .map(|s| s.replace([' ', '-'], ""))
        .filter(|s| !s.is_empty());

    let stable_id = vm_uuid
        .as_ref()
        .map(|u| format!("vmx:{u}"))
        .unwrap_or_else(|| format!("vmx:{}", slugify_id(&name)));

    let guest_os = kv.get("guestos").cloned();
    let guest_os_family = infer_os_family(guest_os.as_deref());

    let total_vcpus = kv.get("numvcpus").and_then(|v| parse_u32(v));
    let cores_per_socket = kv.get("cpuid.corespersocket").and_then(|v| parse_u32(v));
    let (cpu_sockets, cpu_cores_per_socket) = match (total_vcpus, cores_per_socket) {
        (Some(total), Some(cps)) if total > 0 && cps > 0 => (Some((total / cps).max(1)), Some(cps)),
        (Some(total), None) if total > 0 => (Some(1), Some(total)),
        (None, Some(cps)) if cps > 0 => (Some(1), Some(cps)),
        _ => (None, None),
    };

    let memory_mb = kv.get("memsize").and_then(|v| parse_u64_lenient(v));
    let memory_bytes = memory_mb.map(|mb| mb.saturating_mul(1024 * 1024));

    let firmware = parse_firmware(kv.get("firmware").map(String::as_str));
    let secure_boot = kv
        .get("uefi.secureboot.enabled")
        .and_then(|v| parse_bool(v));
    let tpm_present = kv
        .get("vtpm.present")
        .or_else(|| kv.get("tpm.present"))
        .or_else(|| kv.get("managedvm.autoaddvtpm"))
        .and_then(|v| parse_bool(v));

    let encrypted = if kv.keys().any(|k| {
        k.starts_with("encryption.encryptedkey")
            || k.starts_with("encryption.keysafe")
            || k == "encryption.data"
    }) {
        Some(true)
    } else {
        None
    };

    let has_usb_passthrough = if kv.iter().any(|(k, v)| {
        (k.starts_with("usb.autoconnect.device") && !v.is_empty())
            || (k.starts_with("usb:") && k.ends_with(".present") && parse_bool(v) == Some(true))
    }) {
        Some(true)
    } else {
        None
    };

    let has_pci_passthrough = if kv.iter().any(|(k, v)| {
        k.starts_with("pcipassthru") && k.ends_with(".present") && parse_bool(v) == Some(true)
    }) {
        Some(true)
    } else {
        None
    };

    let has_vgpu = if kv.iter().any(|(k, v)| {
        (k.contains("vgpu") && !v.is_empty() && parse_bool(v) != Some(false))
            || (k.starts_with("pcipassthru") && k.ends_with(".vgpu") && !v.is_empty())
    }) {
        Some(true)
    } else {
        None
    };

    let mut has_iso_attached: Option<bool> = None;

    // Disks ueber SCSI, SATA, IDE und NVMe Controller einsammeln.
    let mut disk_slots: BTreeSet<(String, u32, u32)> = BTreeSet::new();
    for key in kv.keys() {
        if let Some((bus_kind, bus_num, unit_num)) = parse_device_slot_prefix(key) {
            disk_slots.insert((bus_kind, bus_num, unit_num));
        }
    }

    let mut disks = Vec::new();
    for (bus_kind, bus_num, unit_num) in disk_slots {
        let prefix = format!("{bus_kind}{bus_num}:{unit_num}");
        let present = kv
            .get(&format!("{prefix}.present"))
            .and_then(|v| parse_bool(v))
            .unwrap_or(false);
        let file_name = kv.get(&format!("{prefix}.filename")).cloned();
        if !present && file_name.is_none() {
            continue;
        }

        let dev_type = kv
            .get(&format!("{prefix}.devicetype"))
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();

        // CD-ROM / ISO erkennen, nicht als Festplatte importieren.
        let is_cdrom = dev_type.contains("cdrom")
            || dev_type.contains("atapi")
            || file_name
                .as_deref()
                .map(|f| f.to_ascii_lowercase().ends_with(".iso"))
                .unwrap_or(false);
        if is_cdrom {
            let connected = kv
                .get(&format!("{prefix}.startconnected"))
                .and_then(|v| parse_bool(v))
                .unwrap_or(true);
            if connected || file_name.is_some() {
                has_iso_attached = Some(true);
            }
            continue;
        }

        let Some(fname) = file_name else {
            continue;
        };

        let controller_type = match bus_kind.as_str() {
            "scsi" => {
                let ctrl_dev = kv
                    .get(&format!("scsi{bus_num}.virtualdev"))
                    .map(String::as_str);
                let parsed = parse_controller_type(ctrl_dev);
                if parsed == DiskControllerType::Unknown {
                    DiskControllerType::ScsiLsilogic
                } else {
                    parsed
                }
            }
            "sata" => DiskControllerType::Sata,
            "ide" => DiskControllerType::Ide,
            "nvme" => DiskControllerType::Nvme,
            _ => DiskControllerType::Unknown,
        };

        let rdm = dev_type.contains("rawdisk")
            || fname.to_ascii_lowercase().contains("-rdmp.vmdk")
            || fname.to_ascii_lowercase().contains("-rdm.vmdk");
        let sharing_val = kv
            .get(&format!("{prefix}.sharing"))
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let bus_shared = kv
            .get(&format!("{bus_kind}{bus_num}.sharedbus"))
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let multiwriter = sharing_val.contains("multi");
        let shared = multiwriter || bus_shared == "virtual" || bus_shared == "physical";

        let external_backing = if is_external_disk_reference(&fname) {
            diagnostics_out.push(diagnostics::warning(
                MIG_PARSE_EXTERNAL_BACKING,
                format!("{stable_id}:{prefix}"),
                "disk",
                format!(
                    "Externe Disk-Referenz '{fname}' in VMX-Datei erkannt (Datei wird offline nicht geladen)."
                ),
                "Der Pfad verweist ausserhalb des lokalen VM-Verzeichnisses oder enthaelt Pfadtrennzeichen.",
                "Disk-Pfad vor einer realen Migration verifizieren; Symlinks und Parent-Traversals werden im Runner blockiert.",
            ));
            Some(fname.clone())
        } else {
            None
        };

        let datastore_name = extract_datastore_from_path(&fname);
        let datastore_id = datastore_name.as_deref().map(slugify_id);

        disks.push(SourceDisk {
            device_key: prefix.clone(),
            label: Some(fname),
            datastore_id,
            datastore_name,
            controller_type,
            controller_bus: Some(bus_num),
            unit_number: Some(unit_num),
            // VMX enthaelt keine reale Disk-Groesse -> strikt None, niemals 0.
            virtual_size_bytes: None,
            size_gb: None,
            used_bytes: None,
            thin_provisioned: None,
            rdm,
            shared,
            multiwriter,
            external_backing,
        });
    }

    // NICs (`ethernetN.*`) einsammeln.
    let mut nic_indices: BTreeSet<u32> = BTreeSet::new();
    for key in kv.keys() {
        if let Some(rest) = key.strip_prefix("ethernet") {
            if let Some((num_str, _)) = rest.split_once('.') {
                if let Ok(n) = num_str.parse::<u32>() {
                    nic_indices.insert(n);
                }
            }
        }
    }

    let mut nics = Vec::new();
    for n in nic_indices {
        let prefix = format!("ethernet{n}");
        let present = kv
            .get(&format!("{prefix}.present"))
            .and_then(|v| parse_bool(v))
            .unwrap_or(false);
        if !present {
            continue;
        }
        let adapter_type = kv.get(&format!("{prefix}.virtualdev")).cloned();
        let mac_address = kv
            .get(&format!("{prefix}.address"))
            .or_else(|| kv.get(&format!("{prefix}.generatedaddress")))
            .map(|s| s.to_ascii_lowercase());
        let network_name = kv.get(&format!("{prefix}.networkname")).cloned();
        let network_id = kv
            .get(&format!("{prefix}.dvs.portgroupid"))
            .cloned()
            .or_else(|| network_name.as_deref().map(slugify_id));
        let (vlan_mode, vlan_id) =
            parse_vlan_field(kv.get(&format!("{prefix}.vlanid")).map(String::as_str));
        let connected = kv
            .get(&format!("{prefix}.startconnected"))
            .and_then(|v| parse_bool(v));

        nics.push(SourceNic {
            device_key: prefix,
            label: Some(format!("Network adapter {}", n + 1)),
            adapter_type,
            mac_address,
            network_id,
            network_name,
            vlan_mode,
            vlan_id,
            connected,
            ip_addresses: Vec::new(),
        });
    }

    let special_workload = infer_special_workload(&name, kv.get("annotation").map(String::as_str));

    let vm = VmPlan {
        stable_id: stable_id.clone(),
        vcenter_instance_uuid: None,
        moref: None,
        vm_uuid,
        name,
        selected: true,
        datacenter_id: None,
        cluster_id: None,
        host_id: None,
        resource_pool: None,
        tags: Vec::new(),
        power_state: PowerState::Unknown,
        vmware_tools_status: VmwareToolsStatus::Unknown,
        guest_os,
        guest_os_family,
        cpu_sockets,
        cpu_cores_per_socket,
        numa_nodes: None,
        memory_bytes,
        memory_mb,
        firmware,
        secure_boot,
        tpm_present,
        encrypted,
        bitlocker_detected: None,
        has_snapshots: None,
        snapshot_count: None,
        snapshot_total_bytes: None,
        has_iso_attached,
        omit_iso_on_target: false,
        has_usb_passthrough,
        has_pci_passthrough,
        has_vgpu,
        ha_automation_active: None,
        special_workload,
        disks,
        nics,
        target_config: VmTargetConfig::default(),
        ha: None,
        change_tracking_enabled: None,
    };

    let disks_imported = vm.disks.len();
    let nics_imported = vm.nics.len();
    let vms = vec![vm];
    let inventory_fp = compute_inventory_fingerprint(&vms);
    let plan_id = format!("vmx-{}", &inventory_fp[7..23]);

    let mut plan = MigrationPlan {
        schema_version: SCHEMA_VERSION_V1.to_string(),
        plan_id,
        plan_digest: None,
        created_at: "1970-01-01T00:00:00Z".to_string(),
        inventory_captured_at: None,
        inventory_fingerprint: Some(inventory_fp),
        validation_expires_at: None,
        source: SourceInfo {
            provider_type: SourceProviderType::VmxImport,
            instance_uuid: None,
            endpoint_label: None,
            vmware_version: None,
            vmware_build: None,
            license_status: LicenseStatus::Unknown,
            capabilities: vec!["inventory_read".to_string()],
        },
        target: TargetInfo {
            provider_type: TargetProviderType::ProxmoxVe,
            ..TargetInfo::default()
        },
        backup_policy: BackupPolicy::default(),
        execution_settings: ExecutionSettings::default(),
        network_mappings: Vec::new(),
        storage_mappings: Vec::new(),
        migration_groups: Vec::new(),
        vms,
        diagnostics: diagnostics_out.clone(),
        cluster_placement: None,
        placement_rules: Vec::new(),
        ha_policy: None,
        cutover_planning: None,
    };
    plan.plan_digest = Some(compute_plan_digest(&plan));

    Ok(ParseResult {
        plan,
        diagnostics: diagnostics_out,
        stats: ParseStats {
            format: "vmx".to_string(),
            sheets_parsed: vec!["vmx".to_string()],
            rows_processed: lines_processed,
            vms_imported: 1,
            disks_imported,
            nics_imported,
        },
    })
}

fn strip_vmx_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == '#' && !in_quotes {
            return &line[..idx];
        }
    }
    line
}

fn unquote_vmx_value(raw: &str) -> String {
    let inner = if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        &raw[1..raw.len() - 1]
    } else {
        raw
    };

    let bytes = inner.as_bytes();
    let mut out = String::with_capacity(inner.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 1 < bytes.len()
            && (bytes[i + 1] == b'"' || bytes[i + 1] == b'\\')
        {
            out.push(bytes[i + 1] as char);
            i += 2;
        } else if bytes[i] == b'|' && i + 2 < bytes.len() {
            let h1 = bytes[i + 1];
            let h2 = bytes[i + 2];
            if h1.is_ascii_hexdigit() && h2.is_ascii_hexdigit() {
                if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                    if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                        out.push(val as char);
                        i += 3;
                        continue;
                    }
                }
            }
            out.push('|');
            i += 1;
        } else {
            let ch = inner[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn parse_device_slot_prefix(key: &str) -> Option<(String, u32, u32)> {
    let (slot, _) = key.split_once('.')?;
    let (ctrl_part, unit_str) = slot.split_once(':')?;
    let unit: u32 = unit_str.parse().ok()?;
    for prefix in ["scsi", "sata", "ide", "nvme"] {
        if let Some(bus_str) = ctrl_part.strip_prefix(prefix) {
            if let Ok(bus) = bus_str.parse::<u32>() {
                return Some((prefix.to_string(), bus, unit));
            }
        }
    }
    None
}

fn is_external_disk_reference(path: &str) -> bool {
    let p = path.trim();
    p.contains('/')
        || p.contains('\\')
        || p.contains("..")
        || p.starts_with('[')
        || (p.len() >= 2 && p.as_bytes()[1] == b':')
        || p.contains("://")
}
