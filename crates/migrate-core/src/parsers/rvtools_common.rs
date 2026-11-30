use std::collections::{BTreeMap, HashMap, HashSet};

use crate::cluster::{
    HaIsolationResponse, HaPolicy, HaRestartPriority, PlacementRule, PlacementRuleKind,
    RuleEnforcement, RuleOrigin, VmHaSettings,
};
use crate::diagnostics::{
    self, MIG_PARSE_AMBIGUOUS_ID, MIG_PARSE_LIMIT_EXCEEDED, MIG_PARSE_MISSING_SHEET,
    MIG_PARSE_PARTIAL_DATA,
};
use crate::error::CoreError;
use crate::models::{
    BackupPolicy, Diagnostic, DiskControllerType, ExecutionSettings, FirmwareType, GuestOsFamily,
    LicenseStatus, MigrationPlan, ParseResult, ParseStats, PowerState, SourceDisk, SourceInfo,
    SourceNic, SourceProviderType, SpecialWorkload, TargetInfo, TargetProviderType, VlanMode,
    VmPlan, VmTargetConfig, VmwareToolsStatus,
};
use crate::parsers::limits::ParserLimits;
use crate::plan::{compute_inventory_fingerprint, compute_plan_digest};
use crate::SCHEMA_VERSION_V1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RvToolsSheetKind {
    VInfo,
    VDisk,
    VNetwork,
    VSnapshot,
    VHost,
    VDatastore,
    VPartition,
    VUsb,
    VCd,
    VCluster,
    VRules,
}

impl RvToolsSheetKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::VInfo => "vInfo",
            Self::VDisk => "vDisk",
            Self::VNetwork => "vNetwork",
            Self::VSnapshot => "vSnapshot",
            Self::VHost => "vHost",
            Self::VDatastore => "vDatastore",
            Self::VPartition => "vPartition",
            Self::VUsb => "vUSB",
            Self::VCd => "vCD",
            Self::VCluster => "vCluster",
            Self::VRules => "vRules",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        let norm = normalize_header(name);
        let stem = norm
            .rsplit('/')
            .next()
            .unwrap_or(&norm)
            .rsplit('\\')
            .next()
            .unwrap_or(&norm);
        let stem = stem.strip_suffix(".csv").unwrap_or(stem);
        let stem = stem.strip_prefix("rvtools_tab").unwrap_or(stem);
        let stem = stem.trim_matches(['_', '-', ' ']);
        match stem {
            "vinfo" | "info" | "vms" => Some(Self::VInfo),
            "vdisk" | "disk" | "disks" => Some(Self::VDisk),
            "vnetwork" | "network" | "nic" | "nics" => Some(Self::VNetwork),
            "vsnapshot" | "snapshot" | "snapshots" => Some(Self::VSnapshot),
            "vhost" | "host" | "hosts" => Some(Self::VHost),
            "vdatastore" | "datastore" | "datastores" => Some(Self::VDatastore),
            "vpartition" | "partition" | "partitions" => Some(Self::VPartition),
            "vusb" | "usb" => Some(Self::VUsb),
            "vcd" | "cd" => Some(Self::VCd),
            "vcluster" | "cluster" | "clusters" => Some(Self::VCluster),
            "vrules" | "rules" | "drs rules" | "drsrules" | "vdrsrules" | "drs-rules" | "vrule" => {
                Some(Self::VRules)
            }
            _ => None,
        }
    }

    pub fn infer_from_headers(headers: &[String]) -> Option<Self> {
        let norm: HashSet<String> = headers.iter().map(|h| normalize_header(h)).collect();
        if norm.contains("ha enabled") && norm.contains("drs enabled") {
            return Some(Self::VCluster);
        }
        if (norm.contains("rule") || norm.contains("rule name") || norm.contains("mandatory"))
            && (norm.contains("vms") || norm.contains("vm names"))
        {
            return Some(Self::VRules);
        }
        if norm.contains("snapshot")
            || norm.contains("name")
                && (norm.contains("size mib (total)")
                    || norm.contains("size mb (total)")
                    || norm.contains("quiesced"))
        {
            return Some(Self::VSnapshot);
        }
        if norm.contains("mac address") || norm.contains("adapter") || norm.contains("portgroup") {
            return Some(Self::VNetwork);
        }
        if norm.contains("disk")
            || norm.contains("disk key")
            || norm.contains("capacity mib")
            || norm.contains("capacity mb")
            || norm.contains("thin")
            || norm.contains("controller")
        {
            return Some(Self::VDisk);
        }
        if norm.contains("usb") || norm.contains("usb device") || norm.contains("device info") {
            return Some(Self::VUsb);
        }
        if norm.contains("iso") || norm.contains("cd-rom") || norm.contains("device type") {
            return Some(Self::VCd);
        }
        if norm.contains("powerstate")
            || norm.contains("power state")
            || norm.contains("cpus")
            || norm.contains("memory")
            || norm.contains("firmware")
        {
            return Some(Self::VInfo);
        }
        if norm.contains("esx version") || norm.contains("# cpu") || norm.contains("# cores") {
            return Some(Self::VHost);
        }
        if norm.contains("free mib")
            || norm.contains("free mb")
            || norm.contains("type") && norm.contains("hosts")
        {
            return Some(Self::VDatastore);
        }
        if norm.contains("partition") || norm.contains("mount point") {
            return Some(Self::VPartition);
        }
        None
    }
}

#[derive(Debug, Clone)]
pub struct SheetTable {
    pub kind: RvToolsSheetKind,
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

pub fn normalize_header(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('\u{feff}')
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

struct HeaderIndex {
    map: HashMap<String, usize>,
}

impl HeaderIndex {
    fn new(headers: &[String]) -> Self {
        let mut map = HashMap::new();
        for (idx, h) in headers.iter().enumerate() {
            let norm = normalize_header(h);
            map.entry(norm).or_insert(idx);
        }
        Self { map }
    }

    fn get<'a>(&self, row: &'a [String], aliases: &[&str]) -> Option<&'a str> {
        for alias in aliases {
            if let Some(&idx) = self.map.get(*alias) {
                if let Some(val) = row.get(idx) {
                    let trimmed = val.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed);
                    }
                }
            }
        }
        None
    }
}

#[derive(Debug, Clone)]
struct RowIdKeys {
    vcenter_uuid: Option<String>,
    vm_id: Option<String>,
    vm_uuid: Option<String>,
    name: Option<String>,
}

impl RowIdKeys {
    fn extract(idx: &HeaderIndex, row: &[String]) -> Self {
        let vcenter_uuid = idx
            .get(row, &["vi sdk uuid", "vcenter uuid", "sdk uuid"])
            .map(String::from);
        let vm_id = idx
            .get(row, &["vm id", "object id", "mob id", "moref", "vmid"])
            .map(String::from);
        let vm_uuid = idx
            .get(row, &["vm uuid", "smbios uuid", "instance uuid", "uuid"])
            .map(String::from);
        let name = idx.get(row, &["vm", "vm name", "name"]).map(String::from);
        Self {
            vcenter_uuid,
            vm_id,
            vm_uuid,
            name,
        }
    }

    fn stable_key(&self) -> Option<String> {
        match (&self.vcenter_uuid, &self.vm_id) {
            (Some(vc), Some(id)) => Some(format!("{vc}:{id}")),
            (None, Some(id)) => Some(id.clone()),
            _ => self.vm_uuid.clone(),
        }
    }
}

/// Konvertiert geparste RVTools-Tabellen (aus XLSX oder CSV) deterministisch in ein `ParseResult`.
pub fn build_plan_from_tables(
    tables: Vec<SheetTable>,
    format_name: &str,
    limits: &ParserLimits,
    mut diagnostics_out: Vec<Diagnostic>,
) -> Result<ParseResult, CoreError> {
    let mut by_kind: HashMap<RvToolsSheetKind, Vec<SheetTable>> = HashMap::new();
    let mut sheets_parsed = Vec::new();
    let mut total_rows = 0usize;

    for table in tables {
        if table.rows.len() > limits.max_rows_per_sheet {
            return Err(CoreError::ParserLimitExceeded {
                code: MIG_PARSE_LIMIT_EXCEEDED.to_string(),
                message: format!(
                    "Tabellenblatt '{}' ueberschreitet das Zeilenlimit ({} > {}).",
                    table.kind.as_str(),
                    table.rows.len(),
                    limits.max_rows_per_sheet
                ),
            });
        }
        total_rows = total_rows.saturating_add(table.rows.len());
        let label = table.kind.as_str().to_string();
        if !sheets_parsed.contains(&label) {
            sheets_parsed.push(label);
        }
        by_kind.entry(table.kind).or_default().push(table);
    }

    let Some(vinfo_tables) = by_kind.get(&RvToolsSheetKind::VInfo) else {
        diagnostics_out.push(diagnostics::blocker(
            MIG_PARSE_MISSING_SHEET,
            "rvtools-import",
            "parser",
            "Pflicht-Tabellenblatt 'vInfo' fehlt im RVTools-Import.",
            "Ohne 'vInfo' koennen keine VMs, eindeutigen IDs, RAM/CPU-Daten und Firmware-Werte ermittelt werden.",
            "RVTools-Export vollstaendig mit mindestens 'vInfo' (ideal zusaetzlich 'vDisk', 'vNetwork', 'vSnapshot') bereitstellen.",
        ));
        return Err(CoreError::ParseError {
            format: format_name.to_string(),
            message: "Pflicht-Tabellenblatt 'vInfo' nicht gefunden.".to_string(),
        });
    };

    let mut vms: Vec<VmPlan> = Vec::new();
    let mut stable_id_to_idx: HashMap<String, usize> = HashMap::new();
    let mut moref_to_indices: HashMap<String, Vec<usize>> = HashMap::new();
    let mut uuid_to_indices: HashMap<String, Vec<usize>> = HashMap::new();
    let mut name_to_indices: HashMap<String, Vec<usize>> = HashMap::new();
    let mut vm_has_real_id: Vec<bool> = Vec::new();

    let mut detected_vcenter_uuid: Option<String> = None;
    let mut detected_endpoint: Option<String> = None;
    let mut detected_vmware_version: Option<String> = None;
    let mut seen_duplicate_names: HashSet<String> = HashSet::new();

    for table in vinfo_tables {
        let idx = HeaderIndex::new(&table.headers);
        for (row_num, row) in table.rows.iter().enumerate() {
            if row.iter().all(|c| c.trim().is_empty()) {
                continue;
            }
            let keys = RowIdKeys::extract(&idx, row);
            let Some(vm_name) = keys.name.clone() else {
                diagnostics_out.push(diagnostics::warning(
                    MIG_PARSE_PARTIAL_DATA,
                    format!("vInfo:row-{}", row_num + 2),
                    "parser",
                    format!(
                        "Zeile {} in vInfo hat keinen VM-Namen und wurde uebersprungen.",
                        row_num + 2
                    ),
                    "Leere oder unvollstaendige Zeile im Export.",
                    "Exportzeile pruefen, falls eine VM erwartet wurde.",
                ));
                continue;
            };

            if vms.len() >= limits.max_vms {
                return Err(CoreError::ParserLimitExceeded {
                    code: MIG_PARSE_LIMIT_EXCEEDED.to_string(),
                    message: format!(
                        "Maximale Anzahl VMs ({}) im Parser ueberschritten.",
                        limits.max_vms
                    ),
                });
            }

            if detected_vcenter_uuid.is_none() {
                detected_vcenter_uuid = keys.vcenter_uuid.clone();
            }
            if detected_endpoint.is_none() {
                detected_endpoint = idx
                    .get(row, &["vi sdk server", "vcenter", "sdk server"])
                    .map(String::from);
            }
            if detected_vmware_version.is_none() {
                detected_vmware_version = idx
                    .get(row, &["vi sdk api version", "vcenter version"])
                    .map(String::from);
            }

            let has_real_id = keys.stable_key().is_some();
            let mut stable_id = keys
                .stable_key()
                .unwrap_or_else(|| format!("unidentified-row-{}:{}", row_num + 2, vm_name));

            if stable_id_to_idx.contains_key(&stable_id) {
                let colliding_id = stable_id.clone();
                stable_id = format!("{colliding_id}#dup-row-{}", row_num + 2);
                diagnostics_out.push(diagnostics::blocker(
                    MIG_PARSE_AMBIGUOUS_ID,
                    stable_id.clone(),
                    "vm",
                    format!(
                        "Doppelte stabile VM-ID '{colliding_id}' fuer VM '{vm_name}' erkannt; Eintraege wurden nicht zusammengefuehrt."
                    ),
                    "Mehrere vInfo-Zeilen tragen dieselbe VM-ID (moeglicherweise kombinierter Export ohne VI SDK UUID).",
                    "Export mit eindeutiger 'VI SDK UUID' und 'VM ID' erstellen und Duplikate bereinigen.",
                ));
            }

            let power_state = parse_power_state(idx.get(row, &["powerstate", "power state"]));
            let vmware_tools_status =
                parse_tools_status(idx.get(row, &["vmware tools", "tools status", "tools"]));
            let guest_os = idx
                .get(
                    row,
                    &[
                        "os according to the configuration file",
                        "os according to the vmware tools",
                        "guest os",
                        "os",
                    ],
                )
                .map(String::from);
            let guest_os_family = infer_os_family(guest_os.as_deref());

            let total_cpus = idx
                .get(row, &["cpus", "num cpu", "vcpus", "cpu"])
                .and_then(parse_u32);
            let explicit_sockets = idx
                .get(row, &["sockets", "cpu sockets"])
                .and_then(parse_u32);
            let explicit_cores = idx
                .get(row, &["cores per socket", "cores/socket"])
                .and_then(parse_u32);

            let (cpu_sockets, cpu_cores_per_socket) =
                match (explicit_sockets, explicit_cores, total_cpus) {
                    (Some(s), Some(c), _) if s > 0 && c > 0 => (Some(s), Some(c)),
                    (None, Some(c), Some(t)) if c > 0 && t >= c => (Some((t / c).max(1)), Some(c)),
                    (Some(s), None, Some(t)) if s > 0 && t >= s => (Some(s), Some((t / s).max(1))),
                    (None, None, Some(t)) if t > 0 => (Some(1), Some(t)),
                    _ => (None, None),
                };

            let memory_mb = idx
                .get(row, &["memory", "memory mb", "memory mib", "memory (mb)"])
                .and_then(parse_u64_lenient);
            let memory_bytes = memory_mb.map(|mb| mb.saturating_mul(1024 * 1024));

            let firmware = parse_firmware(idx.get(row, &["firmware", "boot firmware"]));
            let secure_boot = idx
                .get(row, &["secure boot", "efi secure boot", "uefi secure boot"])
                .and_then(parse_bool);
            let tpm_present = idx
                .get(row, &["tpm", "vtpm", "tpm present", "has tpm"])
                .and_then(parse_bool);
            let encrypted = idx
                .get(row, &["encrypted", "encryption", "vm encryption"])
                .and_then(parse_bool);
            let bitlocker_detected = idx
                .get(row, &["bitlocker", "bitlocker detected"])
                .and_then(parse_bool);
            let has_iso_attached = idx
                .get(row, &["iso", "cd-rom", "cd/dvd", "iso attached"])
                .and_then(parse_bool);
            let ha_automation_active = idx
                .get(row, &["ha restart priority", "ha enabled", "vsphere ha"])
                .and_then(|v| {
                    let lower = v.to_ascii_lowercase();
                    if lower == "disabled" || lower == "false" || lower == "no" || lower == "none" {
                        Some(false)
                    } else if !lower.is_empty() {
                        Some(true)
                    } else {
                        None
                    }
                });
            let change_tracking_enabled = idx
                .get(
                    row,
                    &[
                        "cbt",
                        "changed block tracking",
                        "change tracking enabled",
                        "changetrackingenabled",
                        "cbt enabled",
                    ],
                )
                .and_then(parse_bool);
            let ha_restart = idx
                .get(
                    row,
                    &[
                        "ha restart priority",
                        "das restart priority",
                        "ha vm restart priority",
                        "restart priority",
                    ],
                )
                .and_then(parse_restart_priority);
            let ha_isolation = idx
                .get(
                    row,
                    &[
                        "ha isolation response",
                        "das isolation response",
                        "isolation response",
                    ],
                )
                .and_then(parse_isolation_response);
            let ha_monitoring = idx
                .get(
                    row,
                    &["ha vm monitoring", "das vm monitoring", "vm monitoring"],
                )
                .map(String::from);
            let ha = if ha_restart.is_some() || ha_isolation.is_some() || ha_monitoring.is_some() {
                Some(VmHaSettings {
                    restart_priority: ha_restart.unwrap_or_default(),
                    isolation_response: ha_isolation.unwrap_or_default(),
                    vm_monitoring: ha_monitoring,
                })
            } else {
                None
            };
            let is_template = idx
                .get(row, &["template"])
                .and_then(parse_bool)
                .unwrap_or(false);

            let special_workload = infer_special_workload(
                &vm_name,
                idx.get(row, &["annotation", "notes", "special workload"]),
            );

            let vm = VmPlan {
                stable_id: stable_id.clone(),
                vcenter_instance_uuid: keys.vcenter_uuid.clone(),
                moref: keys.vm_id.clone(),
                vm_uuid: keys.vm_uuid.clone(),
                name: vm_name.clone(),
                selected: !is_template,
                datacenter_id: idx.get(row, &["datacenter"]).map(String::from),
                cluster_id: idx.get(row, &["cluster"]).map(String::from),
                host_id: idx.get(row, &["host", "esx host"]).map(String::from),
                resource_pool: idx.get(row, &["resource pool"]).map(String::from),
                tags: idx
                    .get(row, &["tags", "tag"])
                    .map(|t| {
                        t.split([',', ';'])
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default(),
                power_state,
                vmware_tools_status,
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
                bitlocker_detected,
                has_snapshots: None,
                snapshot_count: None,
                snapshot_total_bytes: None,
                has_iso_attached,
                omit_iso_on_target: false,
                has_usb_passthrough: None,
                has_pci_passthrough: None,
                has_vgpu: None,
                ha_automation_active,
                special_workload,
                disks: Vec::new(),
                nics: Vec::new(),
                target_config: VmTargetConfig::default(),
                ha,
                change_tracking_enabled,
            };

            let vm_idx = vms.len();
            vms.push(vm);
            vm_has_real_id.push(has_real_id);
            stable_id_to_idx.insert(stable_id, vm_idx);
            if let Some(m) = keys.vm_id {
                moref_to_indices.entry(m).or_default().push(vm_idx);
            }
            if let Some(u) = keys.vm_uuid {
                uuid_to_indices.entry(u).or_default().push(vm_idx);
            }
            name_to_indices.entry(vm_name).or_default().push(vm_idx);
        }
    }

    // Pruefe doppelte Anzeigenamen ohne eindeutige IDs: niemals zusammenfuehren, Blocker ausgeben.
    for (vm_name, indices) in &name_to_indices {
        if indices.len() > 1 {
            let any_missing_id = indices.iter().any(|&i| !vm_has_real_id[i]);
            if any_missing_id && seen_duplicate_names.insert(vm_name.clone()) {
                for &i in indices {
                    diagnostics_out.push(diagnostics::blocker(
                        MIG_PARSE_AMBIGUOUS_ID,
                        vms[i].stable_id.clone(),
                        "vm",
                        format!(
                            "Mehrere VMs teilen sich den Anzeigenamen '{vm_name}' ohne eindeutige stabile VM-ID."
                        ),
                        "RVTools-Export enthaelt Namensduplikate ohne vollstaendige 'VM ID'/'VM UUID'/'VI SDK UUID'. Eintraege werden nicht zusammengefuehrt.",
                        "RVTools mit den Spalten 'VM ID', 'VM UUID' und 'VI SDK UUID' neu exportieren, damit jede VM eindeutig identifiziert wird.",
                    ));
                }
            }
        }
    }

    // Hilfsfunktion zum strikten Verknuepfen von Sekundaer-Tabellenzeilen.
    let resolve_vm_index = |keys: &RowIdKeys,
                            sheet_name: &str,
                            row_num: usize,
                            diags: &mut Vec<Diagnostic>|
     -> Option<usize> {
        if let Some(sk) = keys.stable_key() {
            if let Some(&i) = stable_id_to_idx.get(&sk) {
                return Some(i);
            }
        }
        if let Some(m) = &keys.vm_id {
            if let Some(list) = moref_to_indices.get(m) {
                if list.len() == 1 {
                    return Some(list[0]);
                }
                diags.push(diagnostics::blocker(
                    MIG_PARSE_AMBIGUOUS_ID,
                    format!("{sheet_name}:row-{row_num}"),
                    "parser",
                    format!(
                        "Mehrdeutige VM-ID '{m}' in {sheet_name} (Zeile {row_num}); Zuordnung abgelehnt."
                    ),
                    "Mehrere VMs tragen dieselbe Object-ID ohne unterscheidende VI SDK UUID.",
                    "Spalte 'VI SDK UUID' in allen Tabellenblaettern mitexportieren.",
                ));
                return None;
            }
        }
        if let Some(u) = &keys.vm_uuid {
            if let Some(list) = uuid_to_indices.get(u) {
                if list.len() == 1 {
                    return Some(list[0]);
                }
            }
        }
        if let Some(name) = &keys.name {
            if let Some(list) = name_to_indices.get(name) {
                if list.len() == 1 {
                    return Some(list[0]);
                }
                diags.push(diagnostics::blocker(
                    MIG_PARSE_AMBIGUOUS_ID,
                    format!("{sheet_name}:row-{row_num}"),
                    "parser",
                    format!(
                        "Mehrdeutiger VM-Name '{name}' in {sheet_name} (Zeile {row_num}) ohne eindeutige VM-ID; Zeile wird nicht zugewiesen."
                    ),
                    "Es existieren mehrere VMs mit demselben Namen und die Zeile enthaelt keine eindeutige VM-ID.",
                    "RVTools-Export mit 'VM ID' und 'VI SDK UUID' auf allen Blaettern erstellen.",
                ));
                return None;
            }
        }
        None
    };

    let mut disks_imported = 0usize;
    if let Some(vdisk_tables) = by_kind.get(&RvToolsSheetKind::VDisk) {
        for table in vdisk_tables {
            let idx = HeaderIndex::new(&table.headers);
            for (row_num, row) in table.rows.iter().enumerate() {
                if row.iter().all(|c| c.trim().is_empty()) {
                    continue;
                }
                let keys = RowIdKeys::extract(&idx, row);
                let Some(vm_idx) =
                    resolve_vm_index(&keys, "vDisk", row_num + 2, &mut diagnostics_out)
                else {
                    continue;
                };

                let disk_num = vms[vm_idx].disks.len();
                let label = idx
                    .get(row, &["disk", "disk label", "label"])
                    .map(String::from);
                let device_key = idx
                    .get(row, &["disk key", "device key", "key"])
                    .map(String::from)
                    .unwrap_or_else(|| format!("disk-{disk_num}"));

                let (virtual_size_bytes, size_gb) = parse_disk_capacity(&idx, row);
                let used_bytes = parse_disk_used(&idx, row);
                let thin_provisioned = idx
                    .get(row, &["thin", "thin provisioned"])
                    .and_then(parse_bool);
                let rdm = idx
                    .get(row, &["raw", "rdm", "raw device mapping"])
                    .and_then(parse_bool)
                    .unwrap_or(false);
                let sharing_mode = idx
                    .get(
                        row,
                        &["sharing mode", "shared", "multi-writer", "multiwriter"],
                    )
                    .map(str::to_ascii_lowercase);
                let multiwriter = sharing_mode
                    .as_deref()
                    .map(|s| s.contains("multi") || s == "sharingmultiwriter")
                    .unwrap_or(false)
                    || idx
                        .get(row, &["multi-writer", "multiwriter"])
                        .and_then(parse_bool)
                        .unwrap_or(false);
                let shared = multiwriter
                    || sharing_mode
                        .as_deref()
                        .map(|s| s == "true" || s == "yes" || s.contains("shared"))
                        .unwrap_or(false);

                let controller_raw = idx.get(row, &["controller", "controller type"]);
                let controller_type = parse_controller_type(controller_raw);
                let controller_bus = idx
                    .get(row, &["bus", "controller bus", "scsi bus"])
                    .and_then(parse_u32);
                let unit_number = idx
                    .get(row, &["unit #", "unit number", "unit", "scsi unit"])
                    .and_then(parse_u32);

                let path = idx.get(row, &["path", "disk path"]);
                let datastore_name = idx
                    .get(row, &["datastore", "datastore name"])
                    .map(String::from)
                    .or_else(|| path.and_then(extract_datastore_from_path));
                let datastore_id = datastore_name.as_deref().map(slugify_id);

                vms[vm_idx].disks.push(SourceDisk {
                    device_key,
                    label,
                    datastore_id,
                    datastore_name,
                    controller_type,
                    controller_bus,
                    unit_number,
                    virtual_size_bytes,
                    size_gb,
                    used_bytes,
                    thin_provisioned,
                    rdm,
                    shared,
                    multiwriter,
                    external_backing: None,
                });
                disks_imported += 1;
            }
        }
    }

    let mut nics_imported = 0usize;
    if let Some(vnet_tables) = by_kind.get(&RvToolsSheetKind::VNetwork) {
        for table in vnet_tables {
            let idx = HeaderIndex::new(&table.headers);
            for (row_num, row) in table.rows.iter().enumerate() {
                if row.iter().all(|c| c.trim().is_empty()) {
                    continue;
                }
                let keys = RowIdKeys::extract(&idx, row);
                let Some(vm_idx) =
                    resolve_vm_index(&keys, "vNetwork", row_num + 2, &mut diagnostics_out)
                else {
                    continue;
                };

                let nic_num = vms[vm_idx].nics.len();
                let label = idx
                    .get(row, &["nic", "nic label", "label"])
                    .map(String::from);
                let device_key = idx
                    .get(row, &["device key", "nic key", "key"])
                    .map(String::from)
                    .unwrap_or_else(|| format!("ethernet{nic_num}"));
                let adapter_type = idx.get(row, &["adapter", "adapter type"]).map(String::from);
                let mac_address = idx
                    .get(row, &["mac address", "mac"])
                    .map(|s| s.to_ascii_lowercase());
                let network_name = idx
                    .get(row, &["network", "network name", "portgroup", "port group"])
                    .map(String::from);
                let network_id = idx
                    .get(row, &["portgroup key", "network id"])
                    .map(String::from)
                    .or_else(|| network_name.as_deref().map(slugify_id));
                let (vlan_mode, vlan_id) = parse_vlan_field(idx.get(row, &["vlan", "vlan id"]));
                let connected = idx
                    .get(row, &["connected", "starts connected"])
                    .and_then(parse_bool);
                let ip_addresses = idx
                    .get(row, &["ipv4 address", "ip address", "ip"])
                    .map(|s| {
                        s.split([',', ';', ' '])
                            .map(str::trim)
                            .filter(|ip| !ip.is_empty())
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default();

                vms[vm_idx].nics.push(SourceNic {
                    device_key,
                    label,
                    adapter_type,
                    mac_address,
                    network_id,
                    network_name,
                    vlan_mode,
                    vlan_id,
                    connected,
                    ip_addresses,
                });
                nics_imported += 1;
            }
        }
    }

    if let Some(vsnap_tables) = by_kind.get(&RvToolsSheetKind::VSnapshot) {
        let mut snap_counts: BTreeMap<usize, u32> = BTreeMap::new();
        let mut snap_bytes: BTreeMap<usize, u64> = BTreeMap::new();
        for table in vsnap_tables {
            let idx = HeaderIndex::new(&table.headers);
            for (row_num, row) in table.rows.iter().enumerate() {
                if row.iter().all(|c| c.trim().is_empty()) {
                    continue;
                }
                let keys = RowIdKeys::extract(&idx, row);
                let Some(vm_idx) =
                    resolve_vm_index(&keys, "vSnapshot", row_num + 2, &mut diagnostics_out)
                else {
                    continue;
                };
                *snap_counts.entry(vm_idx).or_insert(0) += 1;
                if let Some(sz) = parse_snapshot_bytes(&idx, row) {
                    *snap_bytes.entry(vm_idx).or_insert(0) += sz;
                }
            }
        }
        for (vm_idx, count) in snap_counts {
            vms[vm_idx].has_snapshots = Some(count > 0);
            vms[vm_idx].snapshot_count = Some(count);
            if let Some(bytes) = snap_bytes.get(&vm_idx) {
                vms[vm_idx].snapshot_total_bytes = Some(*bytes);
            }
        }
    }

    if let Some(vusb_tables) = by_kind.get(&RvToolsSheetKind::VUsb) {
        for table in vusb_tables {
            let idx = HeaderIndex::new(&table.headers);
            for (row_num, row) in table.rows.iter().enumerate() {
                if row.iter().all(|c| c.trim().is_empty()) {
                    continue;
                }
                let keys = RowIdKeys::extract(&idx, row);
                if let Some(vm_idx) =
                    resolve_vm_index(&keys, "vUSB", row_num + 2, &mut diagnostics_out)
                {
                    vms[vm_idx].has_usb_passthrough = Some(true);
                }
            }
        }
    }

    if let Some(vcd_tables) = by_kind.get(&RvToolsSheetKind::VCd) {
        for table in vcd_tables {
            let idx = HeaderIndex::new(&table.headers);
            for (row_num, row) in table.rows.iter().enumerate() {
                if row.iter().all(|c| c.trim().is_empty()) {
                    continue;
                }
                let keys = RowIdKeys::extract(&idx, row);
                if let Some(vm_idx) =
                    resolve_vm_index(&keys, "vCD", row_num + 2, &mut diagnostics_out)
                {
                    let connected = idx
                        .get(row, &["connected", "starts connected"])
                        .and_then(parse_bool)
                        .unwrap_or(false);
                    let device_type = idx
                        .get(row, &["device type", "iso", "file"])
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if connected || device_type.contains(".iso") || device_type.contains("iso") {
                        vms[vm_idx].has_iso_attached = Some(true);
                    }
                }
            }
        }
    }

    if let Some(vpart_tables) = by_kind.get(&RvToolsSheetKind::VPartition) {
        for table in vpart_tables {
            let idx = HeaderIndex::new(&table.headers);
            for (row_num, row) in table.rows.iter().enumerate() {
                let row_joined = row.join(" ").to_ascii_lowercase();
                if row_joined.contains("bitlocker") {
                    let keys = RowIdKeys::extract(&idx, row);
                    if let Some(vm_idx) =
                        resolve_vm_index(&keys, "vPartition", row_num + 2, &mut diagnostics_out)
                    {
                        vms[vm_idx].bitlocker_detected = Some(true);
                    }
                }
            }
        }
    }

    let ha_policy = by_kind
        .get(&RvToolsSheetKind::VCluster)
        .and_then(|tables| parse_cluster_policy(tables));
    let placement_rules = match by_kind.get(&RvToolsSheetKind::VRules) {
        Some(tables) => parse_rules_tables(tables, &vms, &name_to_indices, &mut diagnostics_out),
        None => Vec::new(),
    };

    let inventory_fp = compute_inventory_fingerprint(&vms);
    let plan_id = format!("rvtools-{}", &inventory_fp[7..23]);

    let mut plan = MigrationPlan {
        schema_version: SCHEMA_VERSION_V1.to_string(),
        plan_id,
        plan_digest: None,
        created_at: "1970-01-01T00:00:00Z".to_string(),
        inventory_captured_at: None,
        inventory_fingerprint: Some(inventory_fp),
        validation_expires_at: None,
        source: SourceInfo {
            provider_type: SourceProviderType::RvtoolsImport,
            instance_uuid: detected_vcenter_uuid,
            endpoint_label: detected_endpoint,
            vmware_version: detected_vmware_version,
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
        placement_rules,
        ha_policy,
        cutover_planning: None,
    };
    plan.plan_digest = Some(compute_plan_digest(&plan));

    let vms_imported = plan.vms.len();

    Ok(ParseResult {
        plan,
        diagnostics: diagnostics_out,
        stats: ParseStats {
            format: format_name.to_string(),
            sheets_parsed,
            rows_processed: total_rows,
            vms_imported,
            disks_imported,
            nics_imported,
        },
    })
}

pub fn parse_power_state(raw: Option<&str>) -> PowerState {
    let Some(v) = raw else {
        return PowerState::Unknown;
    };
    match v.trim().to_ascii_lowercase().as_str() {
        "poweredon" | "powered_on" | "powered on" | "on" | "running" => PowerState::PoweredOn,
        "poweredoff" | "powered_off" | "powered off" | "off" | "stopped" => PowerState::PoweredOff,
        "suspended" | "paused" => PowerState::Suspended,
        _ => PowerState::Unknown,
    }
}

pub fn parse_tools_status(raw: Option<&str>) -> VmwareToolsStatus {
    let Some(v) = raw else {
        return VmwareToolsStatus::Unknown;
    };
    let lower = v.trim().to_ascii_lowercase();
    if lower.contains("notinstalled")
        || lower.contains("not installed")
        || lower == "toolsnotinstalled"
    {
        VmwareToolsStatus::NotInstalled
    } else if lower.contains("notrunning")
        || lower.contains("not running")
        || lower == "toolsnotrunning"
    {
        VmwareToolsStatus::NotRunning
    } else if lower.contains("ok")
        || lower.contains("running")
        || lower.contains("old")
        || lower.contains("current")
    {
        VmwareToolsStatus::Running
    } else {
        VmwareToolsStatus::Unknown
    }
}

pub fn infer_os_family(raw: Option<&str>) -> GuestOsFamily {
    let Some(os) = raw else {
        return GuestOsFamily::Unknown;
    };
    let lower = os.trim().to_ascii_lowercase();
    if lower.is_empty() {
        GuestOsFamily::Unknown
    } else if lower.contains("windows")
        || lower.contains("win20")
        || lower.contains("win10")
        || lower.contains("win11")
    {
        GuestOsFamily::Windows
    } else if lower.contains("linux")
        || lower.contains("ubuntu")
        || lower.contains("debian")
        || lower.contains("centos")
        || lower.contains("rhel")
        || lower.contains("red hat")
        || lower.contains("suse")
        || lower.contains("sles")
        || lower.contains("rocky")
        || lower.contains("alma")
        || lower.contains("fedora")
        || lower.contains("alpine")
        || lower.contains("oracle")
    {
        GuestOsFamily::Linux
    } else if lower.contains("bsd") || lower.contains("pfsense") || lower.contains("opnsense") {
        GuestOsFamily::Bsd
    } else {
        GuestOsFamily::Other
    }
}

pub fn parse_firmware(raw: Option<&str>) -> FirmwareType {
    let Some(v) = raw else {
        return FirmwareType::Unknown;
    };
    match v.trim().to_ascii_lowercase().as_str() {
        "efi" | "uefi" => FirmwareType::Uefi,
        "bios" => FirmwareType::Bios,
        _ => FirmwareType::Unknown,
    }
}

pub fn parse_controller_type(raw: Option<&str>) -> DiskControllerType {
    let Some(v) = raw else {
        return DiskControllerType::Unknown;
    };
    let lower = v.trim().to_ascii_lowercase();
    if lower.contains("pvscsi") || lower.contains("paravirtual") {
        DiskControllerType::ScsiPvscsi
    } else if lower.contains("lsisas") || lower.contains("lsi logic sas") || lower.contains("sas") {
        DiskControllerType::ScsiLsisas
    } else if lower.contains("lsilogic") || lower.contains("lsi logic") || lower.contains("scsi") {
        DiskControllerType::ScsiLsilogic
    } else if lower.contains("nvme") {
        DiskControllerType::Nvme
    } else if lower.contains("sata") || lower.contains("ahci") {
        DiskControllerType::Sata
    } else if lower.contains("ide") {
        DiskControllerType::Ide
    } else {
        DiskControllerType::Unknown
    }
}

pub fn infer_special_workload(vm_name: &str, notes: Option<&str>) -> SpecialWorkload {
    let combined = format!(
        "{} {}",
        vm_name.to_ascii_lowercase(),
        notes.unwrap_or("").to_ascii_lowercase()
    );
    if combined.contains("domain_controller")
        || combined.contains("domain controller")
        || combined.contains("active directory")
        || combined.contains("ad-dc")
        || combined.starts_with("dc-")
        || combined.starts_with("dc0")
    {
        SpecialWorkload::DomainController
    } else if combined.contains("postgres")
        || combined.contains("mysql")
        || combined.contains("mariadb")
        || combined.contains("mssql")
        || combined.contains("oracle")
        || combined.contains("database")
        || combined.starts_with("db-")
    {
        SpecialWorkload::Database
    } else if combined.contains("cluster_node")
        || combined.contains("cluster node")
        || combined.contains("pacemaker")
        || combined.contains("wsfc")
    {
        SpecialWorkload::ClusterNode
    } else if combined.contains("license")
        || combined.contains("lizenz")
        || combined.contains("flexlm")
    {
        SpecialWorkload::LicenseServer
    } else {
        SpecialWorkload::None
    }
}

pub fn parse_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "ja" | "1" | "enabled" | "on" => Some(true),
        "false" | "no" | "nein" | "0" | "disabled" | "off" => Some(false),
        _ => None,
    }
}

pub fn parse_u32(raw: &str) -> Option<u32> {
    parse_f64_lenient(raw).and_then(|v| {
        if v.is_finite() && v >= 0.0 && v <= u32::MAX as f64 {
            Some(v.round() as u32)
        } else {
            None
        }
    })
}

pub fn parse_u64_lenient(raw: &str) -> Option<u64> {
    parse_f64_lenient(raw).and_then(|v| {
        if v.is_finite() && v >= 0.0 {
            Some(v.round() as u64)
        } else {
            None
        }
    })
}

pub fn parse_f64_lenient(raw: &str) -> Option<f64> {
    let cleaned = raw.trim().replace(['\'', ' '], "");
    if cleaned.is_empty() {
        return None;
    }
    // Falls europaeisches Dezimalkomma ohne Punkt vorliegt (z.B. "40,5")
    let normalized = if cleaned.contains(',') && !cleaned.contains('.') {
        // Wenn genau ein Komma mit <= 2 Ziffern danach: Dezimalkomma, sonst Tausendertrennzeichen.
        if let Some((left, right)) = cleaned.split_once(',') {
            if !right.contains(',') && right.len() != 3 {
                format!("{left}.{right}")
            } else {
                cleaned.replace(',', "")
            }
        } else {
            cleaned
        }
    } else {
        cleaned.replace(',', "")
    };
    normalized.parse::<f64>().ok()
}

fn parse_disk_capacity(idx: &HeaderIndex, row: &[String]) -> (Option<u64>, Option<f64>) {
    if let Some(mib) = idx
        .get(row, &["capacity mib", "capacity mb", "size mb", "size mib"])
        .and_then(parse_f64_lenient)
    {
        if mib >= 0.0 {
            let bytes = (mib * 1024.0 * 1024.0).round() as u64;
            let gb = (bytes as f64) / 1_000_000_000.0;
            return (Some(bytes), Some((gb * 100.0).round() / 100.0));
        }
    }
    if let Some(kib) = idx
        .get(row, &["capacity kib", "capacity kb"])
        .and_then(parse_f64_lenient)
    {
        if kib >= 0.0 {
            let bytes = (kib * 1024.0).round() as u64;
            let gb = (bytes as f64) / 1_000_000_000.0;
            return (Some(bytes), Some((gb * 100.0).round() / 100.0));
        }
    }
    if let Some(gb) = idx
        .get(row, &["capacity gb", "size gb"])
        .and_then(parse_f64_lenient)
    {
        if gb >= 0.0 {
            let bytes = (gb * 1_000_000_000.0).round() as u64;
            return (Some(bytes), Some(gb));
        }
    }
    (None, None)
}

fn parse_disk_used(idx: &HeaderIndex, row: &[String]) -> Option<u64> {
    if let Some(mib) = idx
        .get(
            row,
            &[
                "used mib",
                "used mb",
                "in use mib",
                "in use mb",
                "consumed mib",
                "consumed mb",
            ],
        )
        .and_then(parse_f64_lenient)
    {
        if mib >= 0.0 {
            return Some((mib * 1024.0 * 1024.0).round() as u64);
        }
    }
    if let Some(gb) = idx.get(row, &["used gb"]).and_then(parse_f64_lenient) {
        if gb >= 0.0 {
            return Some((gb * 1_000_000_000.0).round() as u64);
        }
    }
    None
}

fn parse_snapshot_bytes(idx: &HeaderIndex, row: &[String]) -> Option<u64> {
    if let Some(mib) = idx
        .get(
            row,
            &[
                "size mib (total)",
                "size mb (total)",
                "size mib (vmsn)",
                "size mb (vmsn)",
                "size mib",
                "size mb",
            ],
        )
        .and_then(parse_f64_lenient)
    {
        if mib >= 0.0 {
            return Some((mib * 1024.0 * 1024.0).round() as u64);
        }
    }
    None
}

pub fn parse_vlan_field(raw: Option<&str>) -> (VlanMode, Option<u16>) {
    let Some(v) = raw else {
        return (VlanMode::Unknown, None);
    };
    let trimmed = v.trim();
    if trimmed.is_empty() {
        return (VlanMode::Unknown, None);
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "none" || lower == "untagged" {
        return (VlanMode::Untagged, None);
    }
    if lower.contains("trunk") || lower == "4095" || lower.contains('-') || lower.contains(',') {
        return (VlanMode::Trunk, None);
    }
    if let Ok(num) = trimmed.parse::<u16>() {
        if (1..=4094).contains(&num) {
            return (VlanMode::Access, Some(num));
        }
        if num == 4095 {
            return (VlanMode::Trunk, None);
        }
        // VLAN 0 oder ausserhalb 1..=4094 wird niemals als gueltige VLAN-ID gespeichert.
        return (VlanMode::Unknown, None);
    }
    (VlanMode::Unknown, None)
}

pub fn extract_datastore_from_path(path: &str) -> Option<String> {
    let start = path.find('[')?;
    let rest = &path[start + 1..];
    let end = rest.find(']')?;
    let ds = rest[..end].trim();
    if ds.is_empty() {
        None
    } else {
        Some(ds.to_string())
    }
}

pub fn slugify_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if matches!(ch, '-' | '_' | '.' | ' ') && !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Parst die vSphere-HA-Restart-Prioritaet (Zusatzspalte, tolerant).
pub fn parse_restart_priority(raw: &str) -> Option<HaRestartPriority> {
    let norm: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    match norm.as_str() {
        "" => None,
        "disabled" | "disable" | "off" => Some(HaRestartPriority::Disabled),
        "lowest" | "verylow" => Some(HaRestartPriority::Lowest),
        "low" => Some(HaRestartPriority::Low),
        "medium" | "normal" => Some(HaRestartPriority::Medium),
        "high" => Some(HaRestartPriority::High),
        "highest" | "veryhigh" => Some(HaRestartPriority::Highest),
        "clusterdefault" | "default" | "clusterrestartpriority" => {
            Some(HaRestartPriority::ClusterDefault)
        }
        _ => None,
    }
}

/// Parst die vSphere-HA-Isolation-Response (Zusatzspalte, tolerant).
pub fn parse_isolation_response(raw: &str) -> Option<HaIsolationResponse> {
    let norm: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    match norm.as_str() {
        "" => None,
        "none" | "disabled" | "leavepoweredon" | "leaveon" => Some(HaIsolationResponse::None),
        "poweroff" | "poweroffandrestartvms" => Some(HaIsolationResponse::PowerOff),
        "shutdown" | "shutdownandrestartvms" => Some(HaIsolationResponse::Shutdown),
        "clusterisolationresponse" | "clusterdefault" | "default" => {
            Some(HaIsolationResponse::ClusterDefault)
        }
        _ => None,
    }
}

/// Leitet aus dem optionalen vCluster-Blatt die HA-Richtlinie ab; fehlende Spalten
/// fuehren nie zu einem Fehler.
fn parse_cluster_policy(tables: &[SheetTable]) -> Option<HaPolicy> {
    let mut ha_enabled: Option<bool> = None;
    let mut drs_enabled: Option<bool> = None;
    let mut restart: Option<HaRestartPriority> = None;
    let mut isolation: Option<HaIsolationResponse> = None;
    for table in tables {
        let idx = HeaderIndex::new(&table.headers);
        for row in &table.rows {
            if row.iter().all(|c| c.trim().is_empty()) {
                continue;
            }
            if let Some(b) = idx
                .get(row, &["ha enabled", "vsphere ha", "ha"])
                .and_then(parse_bool)
            {
                ha_enabled = Some(ha_enabled.unwrap_or(false) || b);
            }
            if let Some(b) = idx
                .get(row, &["drs enabled", "vsphere drs", "drs"])
                .and_then(parse_bool)
            {
                drs_enabled = Some(drs_enabled.unwrap_or(false) || b);
            }
            if restart.is_none() {
                restart = idx
                    .get(
                        row,
                        &[
                            "restart priority",
                            "ha restart priority",
                            "default restart priority",
                            "vm restart priority",
                        ],
                    )
                    .and_then(parse_restart_priority);
            }
            if isolation.is_none() {
                isolation = idx
                    .get(
                        row,
                        &[
                            "isolation response",
                            "ha isolation response",
                            "default isolation response",
                            "host isolation response",
                        ],
                    )
                    .and_then(parse_isolation_response);
            }
        }
    }
    if ha_enabled.is_none() && drs_enabled.is_none() && restart.is_none() && isolation.is_none() {
        return None;
    }
    Some(HaPolicy {
        source_ha_enabled: ha_enabled,
        source_drs_enabled: drs_enabled,
        source_default_restart_priority: restart.unwrap_or_default(),
        source_default_isolation_response: isolation.unwrap_or_default(),
        ..HaPolicy::default()
    })
}

fn split_list(raw: &str) -> Vec<String> {
    raw.split([',', ';', '\n', '|'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// Liest DRS-Regeln aus einem optionalen `vRules`/`DRS Rules`-Blatt und bildet VM-Namen
/// strikt auf `stable_id`s ab (mehrdeutige Namen werden nie geraten).
fn parse_rules_tables(
    tables: &[SheetTable],
    vms: &[VmPlan],
    name_to_indices: &HashMap<String, Vec<usize>>,
    diags: &mut Vec<Diagnostic>,
) -> Vec<PlacementRule> {
    let mut rules: Vec<PlacementRule> = Vec::new();
    let mut used_ids: HashSet<String> = HashSet::new();
    for table in tables {
        let idx = HeaderIndex::new(&table.headers);
        for (row_num, row) in table.rows.iter().enumerate() {
            if row.iter().all(|c| c.trim().is_empty()) {
                continue;
            }
            let label = format!("vRules:row-{}", row_num + 2);
            let name = idx
                .get(row, &["name", "rule", "rule name"])
                .unwrap_or("rule")
                .to_string();
            let cluster = idx.get(row, &["cluster", "cluster name"]).unwrap_or("");
            let type_raw = idx
                .get(row, &["type", "rule type", "kind"])
                .unwrap_or("")
                .to_ascii_lowercase();
            let hosts = idx
                .get(
                    row,
                    &[
                        "hosts",
                        "host group",
                        "host names",
                        "host groups",
                        "vm host",
                    ],
                )
                .map(split_list)
                .unwrap_or_default();
            let vm_names = idx
                .get(
                    row,
                    &["vms", "vm names", "vm", "virtual machines", "vm group"],
                )
                .map(split_list)
                .unwrap_or_default();

            let is_host_rule =
                type_raw.contains("host") || (!hosts.is_empty() && type_raw.is_empty());
            let anti = type_raw.contains("anti")
                || type_raw.contains("separate")
                || type_raw.contains("not run")
                || type_raw.contains("must not")
                || type_raw.contains("should not");
            let kind = if is_host_rule {
                if anti {
                    PlacementRuleKind::VmHostAntiAffinity
                } else {
                    PlacementRuleKind::VmHostAffinity
                }
            } else if anti {
                PlacementRuleKind::VmVmAntiAffinity
            } else if type_raw.contains("affin") || type_raw.contains("together") {
                PlacementRuleKind::VmVmAffinity
            } else {
                diags.push(diagnostics::warning(
                    MIG_PARSE_PARTIAL_DATA,
                    label,
                    "parser",
                    format!("DRS-Regel '{name}' hat einen unbekannten Typ '{type_raw}' und wurde uebersprungen."),
                    "Der Regeltyp enthaelt weder 'affinity' noch 'anti' oder 'host'.",
                    "Regel im Cluster-Planer manuell anlegen.",
                ));
                continue;
            };

            let enabled = idx
                .get(row, &["enabled", "active"])
                .and_then(parse_bool)
                .unwrap_or(true);
            let mandatory = idx
                .get(row, &["mandatory", "must", "required"])
                .and_then(parse_bool);
            let enforcement = match mandatory {
                Some(true) => RuleEnforcement::Must,
                Some(false) => RuleEnforcement::Should,
                None => {
                    if type_raw.contains("must") {
                        RuleEnforcement::Must
                    } else if type_raw.contains("should") || is_host_rule {
                        RuleEnforcement::Should
                    } else {
                        // vSphere erzwingt VM-VM-Regeln immer hart.
                        RuleEnforcement::Must
                    }
                }
            };

            let mut vm_ids: Vec<String> = Vec::new();
            for vm_name in &vm_names {
                match name_to_indices.get(vm_name.as_str()) {
                    Some(ix) if ix.len() == 1 => {
                        let id = vms[ix[0]].stable_id.clone();
                        if !vm_ids.contains(&id) {
                            vm_ids.push(id);
                        }
                    }
                    Some(_) => diags.push(diagnostics::warning(
                        MIG_PARSE_AMBIGUOUS_ID,
                        label.clone(),
                        "parser",
                        format!("VM-Name '{vm_name}' in DRS-Regel '{name}' ist mehrdeutig und wird ignoriert."),
                        "Mehrere VMs tragen denselben Anzeigenamen.",
                        "Regel nach dem Import mit der eindeutigen VM-ID anlegen.",
                    )),
                    None => diags.push(diagnostics::warning(
                        MIG_PARSE_PARTIAL_DATA,
                        label.clone(),
                        "parser",
                        format!("VM '{vm_name}' aus DRS-Regel '{name}' ist nicht im vInfo-Blatt enthalten und wird ignoriert."),
                        "Die Regel verweist auf eine VM ausserhalb des Exports.",
                        "Export vervollstaendigen oder die Regel pruefen.",
                    )),
                }
            }

            let mut rule_id = format!("rule-{}-{}", slugify_id(cluster), slugify_id(&name));
            let base = rule_id.clone();
            let mut n = 2u32;
            while !used_ids.insert(rule_id.clone()) {
                rule_id = format!("{base}-{n}");
                n += 1;
            }

            rules.push(PlacementRule {
                rule_id,
                name,
                kind,
                enforcement,
                enabled,
                vm_ids,
                nodes: Vec::new(),
                source_hosts: if is_host_rule { hosts } else { Vec::new() },
                origin: RuleOrigin::Rvtools,
            });
        }
    }
    rules
}
