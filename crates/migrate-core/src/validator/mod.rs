use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::capabilities::{assess_proxmox_version, assess_vmware_version, SupportLevel};
use crate::diagnostics::{
    self, MIG_BACKUP_DISABLED, MIG_BACKUP_TARGET_MISSING, MIG_CAP_DISK_SIZE_UNKNOWN,
    MIG_CAP_NODE_CPU_OVERCOMMIT, MIG_CAP_NODE_RAM_INSUFFICIENT, MIG_CAP_STORAGE_INSUFFICIENT,
    MIG_CAP_STORAGE_UNKNOWN, MIG_CAP_THIN_OVERCOMMIT, MIG_DEP_CYCLE, MIG_DEP_UNKNOWN_REF,
    MIG_DEP_UNSELECTED_REF, MIG_MODE_WARM_CBT_DISABLED, MIG_MODE_WARM_UNSUPPORTED,
    MIG_NET_BRIDGE_MISSING, MIG_NET_BRIDGE_NOT_ON_NODE, MIG_NET_MAC_COLLISION,
    MIG_NET_MANAGEMENT_BRIDGE, MIG_NET_MTU_MISMATCH, MIG_NET_TRUNK_UNSUPPORTED, MIG_NET_UNMAPPED,
    MIG_NET_VLAN_UNSUPPORTED, MIG_PLAN_INVALID_SETTINGS, MIG_PLAN_NO_QUORUM,
    MIG_PLAN_NO_SELECTED_VMS, MIG_SRC_FREE_ESXI, MIG_SRC_UNVERIFIED_VERSION,
    MIG_STOR_CONTENT_UNSUPPORTED, MIG_STOR_DENYLISTED, MIG_STOR_FORMAT_UNSUPPORTED,
    MIG_STOR_MISSING, MIG_STOR_NOT_ALLOWLISTED, MIG_STOR_NOT_ON_NODE, MIG_STOR_UNMAPPED,
    MIG_VM_BITLOCKER, MIG_VM_DISK_MULTIWRITER, MIG_VM_DISK_RDM, MIG_VM_DISK_SHARED,
    MIG_VM_ENCRYPTED, MIG_VM_EXTERNAL_BACKING, MIG_VM_FIRMWARE_UNKNOWN, MIG_VM_HA_ACTIVE,
    MIG_VM_ISO_ATTACHED, MIG_VM_ISO_OMITTED_ON_TARGET, MIG_VM_NODE_MISSING, MIG_VM_NODE_OFFLINE,
    MIG_VM_OS_UNKNOWN, MIG_VM_PCI_PASSTHROUGH, MIG_VM_SECURE_BOOT, MIG_VM_SNAPSHOTS_PRESENT,
    MIG_VM_SPECIAL_WORKLOAD, MIG_VM_SUSPENDED, MIG_VM_TPM_PRESENT, MIG_VM_USB_PASSTHROUGH,
    MIG_VM_VGPU_UNSUPPORTED, MIG_VM_VMID_COLLISION, MIG_VM_VMID_INVALID,
    MIG_VM_WINDOWS_VIRTIO_PREINSTALLED, MIG_VM_WINDOWS_VIRTIO_UNVERIFIED,
};
use crate::models::{
    CapacityReport, Diagnostic, DiagnosticSeverity, DiskFormat, EfiPolicy, ExecutionMode,
    FirmwareType, GuestAdaptationPolicy, GuestOsFamily, LicenseStatus, MacPolicy, MigrationPlan,
    NetworkMapping, NodeCapacityReport, PowerState, SourceDisk, SourceNic, SourceProviderType,
    SpecialWorkload, StorageCapacityReport, StorageMapping, TargetDiskBus, TargetNetwork,
    TargetNicModel, TargetNode, TargetStorage, TpmPolicy, ValidationResult, VlanMode, VmPlan,
};
use crate::plan::compute_plan_digest;

/// Fuehrt die vollstaendige deterministische Plan-, Risiko-, Abhaengigkeits-
/// und Kapazitaetsvalidierung aus.
pub fn validate_plan(plan: &MigrationPlan) -> ValidationResult {
    let mut diags: Vec<Diagnostic> = Vec::new();
    let plan_digest = compute_plan_digest(plan);

    validate_plan_settings_and_source(plan, &mut diags);
    validate_storage_policies_on_mappings(plan, &mut diags);
    validate_dependencies_and_cycles(plan, &mut diags);

    let selected_vms: Vec<&VmPlan> = plan.vms.iter().filter(|v| v.selected).collect();
    if selected_vms.is_empty() {
        diags.push(diagnostics::warning(
            MIG_PLAN_NO_SELECTED_VMS,
            plan.plan_id.clone(),
            "plan",
            "Keine VMs fuer die Migration ausgewaehlt.",
            "Alle VMs im Plan sind abwaehlt oder das Inventar ist leer.",
            "Mindestens eine VM auswaehlen, um Zielkapazitaet und Konfigurationsvorschau zu pruefen.",
        ));
    }

    let node_map: HashMap<String, &TargetNode> = plan
        .target
        .nodes
        .iter()
        .map(|n| (n.node_id.clone(), n))
        .collect();
    let storage_map: HashMap<String, &TargetStorage> = plan
        .target
        .storages
        .iter()
        .map(|s| (s.storage_id.clone(), s))
        .collect();
    let net_target_map: HashMap<String, &TargetNetwork> = plan
        .target
        .networks
        .iter()
        .map(|n| (n.bridge.clone(), n))
        .collect();

    // Bestehende VMIDs und MACs aus dem Zielcluster sammeln.
    let mut cluster_vmids: HashMap<u32, String> = HashMap::new();
    let mut cluster_macs: HashMap<String, String> = HashMap::new();
    for node in &plan.target.nodes {
        for &vmid in &node.existing_vmids {
            cluster_vmids.insert(vmid, node.node_id.clone());
        }
        for mac in &node.existing_macs {
            cluster_macs.insert(mac.trim().to_ascii_lowercase(), node.node_id.clone());
        }
    }

    let mut assigned_vmids: HashMap<u32, String> = HashMap::new();
    let mut assigned_macs: HashMap<String, String> = HashMap::new();

    // Kapazitaets-Akkumulatoren
    let mut node_vm_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut node_vcpus: BTreeMap<String, u64> = BTreeMap::new();
    let mut node_mem_bytes: BTreeMap<String, u64> = BTreeMap::new();

    #[derive(Default, Clone)]
    struct StorageAcc {
        virtual_bytes: u64,
        actual_used_bytes: u64,
        worst_case_bytes: u64,
        staging_bytes: u64,
        unknown_disks: usize,
    }
    let mut storage_acc: BTreeMap<String, StorageAcc> = BTreeMap::new();

    let mut total_vcpus = 0u64;
    let mut total_memory_bytes = 0u64;
    let mut total_virtual_disk_bytes = 0u64;
    let mut total_used_disk_bytes = 0u64;
    let mut total_worst_case_disk_bytes = 0u64;

    for vm in &selected_vms {
        let vm_vcpus = vm.total_vcpus().unwrap_or(0) as u64;
        let vm_mem = vm.effective_memory_bytes().unwrap_or(0);
        total_vcpus = total_vcpus.saturating_add(vm_vcpus);
        total_memory_bytes = total_memory_bytes.saturating_add(vm_mem);

        // Ziel-Node pruefen
        if let Some(target_node_id) = vm.target_config.target_node.as_deref() {
            if let Some(node) = node_map.get(target_node_id) {
                if !node.online {
                    diags.push(diagnostics::blocker(
                        MIG_VM_NODE_OFFLINE,
                        vm.stable_id.clone(),
                        "vm",
                        format!(
                            "Ziel-Node '{}' fuer VM '{}' ist offline.",
                            node.name, vm.name
                        ),
                        "Der zugewiesene Proxmox-Node ist laut Inventar nicht online.",
                        "Einen aktiven Ziel-Node waehlen oder den Cluster-Zustand wiederherstellen.",
                    ));
                }
                *node_vm_counts.entry(node.node_id.clone()).or_insert(0) += 1;
                *node_vcpus.entry(node.node_id.clone()).or_insert(0) += vm_vcpus;
                *node_mem_bytes.entry(node.node_id.clone()).or_insert(0) += vm_mem;
            } else {
                diags.push(diagnostics::blocker(
                    MIG_VM_NODE_MISSING,
                    vm.stable_id.clone(),
                    "vm",
                    format!(
                        "Ziel-Node '{target_node_id}' fuer VM '{}' existiert nicht im Ziel-Inventar.",
                        vm.name
                    ),
                    "Der konfigurierte Node ist nicht in target.nodes aufgefuehrt.",
                    "Gueltigen Proxmox-Node im Zielcluster zuweisen.",
                ));
            }
        } else {
            diags.push(diagnostics::blocker(
                MIG_VM_NODE_MISSING,
                vm.stable_id.clone(),
                "vm",
                format!("VM '{}' hat keinen zugewiesenen Ziel-Node.", vm.name),
                "Ohne Ziel-Node koennen weder Node-Kapazitaet noch lokale Storages geprueft werden.",
                "Ziel-Node fuer diese VM festlegen.",
            ));
        }

        // VMID pruefen
        if let Some(vmid) = vm.target_config.vmid {
            if !(100..=999_999_999).contains(&vmid) {
                diags.push(diagnostics::blocker(
                    MIG_VM_VMID_INVALID,
                    vm.stable_id.clone(),
                    "vm",
                    format!("Ungueltige Ziel-VMID {vmid} fuer VM '{}'.", vm.name),
                    "Proxmox VE erlaubt VMIDs ausschliesslich zwischen 100 und 999999999.",
                    "Eine freie VMID ab 100 zuweisen.",
                ));
            } else if let Some(existing_node) = cluster_vmids.get(&vmid) {
                diags.push(diagnostics::blocker(
                    MIG_VM_VMID_COLLISION,
                    vm.stable_id.clone(),
                    "vm",
                    format!(
                        "Ziel-VMID {vmid} fuer VM '{}' kollidiert mit bestehender VM auf Node '{existing_node}'.",
                        vm.name
                    ),
                    "Bestehende Ziel-VMs werden niemals ueberschrieben.",
                    "Eine noch nicht vergebene VMID waehlen.",
                ));
            } else if let Some(other_vm) = assigned_vmids.insert(vmid, vm.stable_id.clone()) {
                diags.push(diagnostics::blocker(
                    MIG_VM_VMID_COLLISION,
                    vm.stable_id.clone(),
                    "vm",
                    format!(
                        "Doppelte Ziel-VMID {vmid} fuer VM '{}' (bereits vergeben an '{other_vm}').",
                        vm.name
                    ),
                    "Zwei ausgewaehlte VMs im selben Migrationsplan teilen sich dieselbe VMID.",
                    "Fuer jede ausgewaehlte VM eine eindeutige VMID festlegen.",
                ));
            }
        }

        // VM-Hardware-, Firmware-, Sicherheits- und Workload-Checks
        validate_vm_risks(vm, &mut diags);

        // Disks validieren & Storage-Kapazitaet akkumulieren
        for disk in &vm.disks {
            let virt_opt = disk.effective_virtual_size_bytes();
            if virt_opt.is_none() {
                diags.push(diagnostics::warning(
                    MIG_CAP_DISK_SIZE_UNKNOWN,
                    format!("{}:{}", vm.stable_id, disk.device_key),
                    "disk",
                    format!(
                        "Virtuelle Groesse der Disk '{}' (VM '{}') ist unbekannt.",
                        disk.device_key, vm.name
                    ),
                    "Die Importquelle (z.B. .vmx) liefert keine verlaessliche Byte-Groesse; unbekannte Groessen werden nicht auf 0 gesetzt.",
                    "Inventar per RVTools oder Live-Discovery ergaenzen, um belastbare Storage-Kapazitaeten zu berechnen.",
                ));
            }

            let virt_bytes = virt_opt.unwrap_or(0);
            let used_bytes = disk.used_bytes.unwrap_or(virt_bytes);
            let worst_case = virt_bytes.max(used_bytes);
            total_virtual_disk_bytes = total_virtual_disk_bytes.saturating_add(virt_bytes);
            total_used_disk_bytes = total_used_disk_bytes.saturating_add(used_bytes);
            total_worst_case_disk_bytes = total_worst_case_disk_bytes.saturating_add(worst_case);

            if let Some((target_storage_id, target_format, staging_storage_id)) =
                resolve_disk_target(plan, vm, disk)
            {
                check_storage_access_and_policy(
                    plan,
                    &storage_map,
                    &target_storage_id,
                    target_format,
                    vm.target_config.target_node.as_deref(),
                    &format!("{}:{}", vm.stable_id, disk.device_key),
                    &vm.name,
                    &mut diags,
                );

                let acc = storage_acc.entry(target_storage_id.clone()).or_default();
                acc.virtual_bytes = acc.virtual_bytes.saturating_add(virt_bytes);
                acc.actual_used_bytes = acc.actual_used_bytes.saturating_add(used_bytes);
                acc.worst_case_bytes = acc.worst_case_bytes.saturating_add(worst_case);
                if virt_opt.is_none() {
                    acc.unknown_disks += 1;
                }

                if let Some(staging_id) = staging_storage_id {
                    check_storage_policy_only(
                        plan,
                        &staging_id,
                        &format!("{}:{}:staging", vm.stable_id, disk.device_key),
                        &mut diags,
                    );
                    let st_acc = storage_acc.entry(staging_id).or_default();
                    st_acc.staging_bytes = st_acc.staging_bytes.saturating_add(worst_case);
                }
            } else {
                diags.push(diagnostics::blocker(
                    MIG_STOR_UNMAPPED,
                    format!("{}:{}", vm.stable_id, disk.device_key),
                    "disk",
                    format!(
                        "Kein Ziel-Storage fuer Disk '{}' (VM '{}') zugeordnet.",
                        disk.device_key, vm.name
                    ),
                    "Weder ein passendes Datastore-Mapping noch ein Disk-Override existiert.",
                    "Datastore im Storage-Mapping zuordnen oder pro Disk ein Ziel-Storage konfigurieren.",
                ));
            }
        }

        // NICs validieren & MAC-Kollisionen pruefen
        for nic in &vm.nics {
            if plan.execution_settings.mac_policy == MacPolicy::Preserve {
                if let Some(mac) = nic
                    .mac_address
                    .as_deref()
                    .map(|m| m.trim().to_ascii_lowercase())
                    .filter(|m| !m.is_empty())
                {
                    if let Some(node_id) = cluster_macs.get(&mac) {
                        diags.push(diagnostics::blocker(
                            MIG_NET_MAC_COLLISION,
                            format!("{}:{}", vm.stable_id, nic.device_key),
                            "nic",
                            format!(
                                "MAC-Adresse '{mac}' (VM '{}') kollidiert mit bestehender VM auf Node '{node_id}'.",
                                vm.name
                            ),
                            "Bei mac_policy='preserve' wuerde eine doppelte MAC-Adresse im Zielnetz entstehen.",
                            "Entweder mac_policy auf 'regenerate' stellen oder Konflikt im Zielcluster bereinigen.",
                        ));
                    } else if let Some(other) = assigned_macs
                        .insert(mac.clone(), format!("{}:{}", vm.stable_id, nic.device_key))
                    {
                        diags.push(diagnostics::blocker(
                            MIG_NET_MAC_COLLISION,
                            format!("{}:{}", vm.stable_id, nic.device_key),
                            "nic",
                            format!(
                                "Doppelte MAC-Adresse '{mac}' in ausgewaehlten VMs ('{}' und '{other}').",
                                vm.name
                            ),
                            "Zwei ausgewaehlte NICs verwenden dieselbe MAC-Adresse bei mac_policy='preserve'.",
                            "MAC-Konflikt in der Quelle pruefen oder mac_policy='regenerate' verwenden.",
                        ));
                    }
                }
            }

            validate_nic_mapping(plan, &net_target_map, vm, nic, &mut diags);
        }
    }

    // Node-Kapazitaetsbericht berechnen
    let mut node_reports = Vec::new();
    for node in &plan.target.nodes {
        let assigned_vm_count = *node_vm_counts.get(&node.node_id).unwrap_or(&0);
        let req_vcpus = *node_vcpus.get(&node.node_id).unwrap_or(&0);
        let req_mem = *node_mem_bytes.get(&node.node_id).unwrap_or(&0);

        let ram_budget = node.memory_free_bytes.or(node.memory_total_bytes);
        let memory_overcommitted = ram_budget.map(|avail| req_mem > avail).unwrap_or(false);
        if memory_overcommitted {
            diags.push(diagnostics::blocker(
                MIG_CAP_NODE_RAM_INSUFFICIENT,
                node.node_id.clone(),
                "node",
                format!(
                    "RAM-Kapazitaet auf Ziel-Node '{}' reicht nicht aus ({} MiB benoetigt, {} MiB verfuegbar).",
                    node.name,
                    req_mem / (1024 * 1024),
                    ram_budget.unwrap_or(0) / (1024 * 1024)
                ),
                "Die Summe des RAM aller diesem Node zugewiesenen VMs ueberschreitet den freien Arbeitsspeicher.",
                "VMs auf weitere Nodes verteilen, nicht benoetigte VMs abwaehlen oder Node-RAM erweitern.",
            ));
        }

        let cpu_overcommit_ratio = node
            .cpu_cores
            .filter(|&c| c > 0)
            .map(|cores| req_vcpus as f64 / cores as f64);
        if let Some(ratio) = cpu_overcommit_ratio {
            if ratio > 4.0 {
                diags.push(diagnostics::warning(
                    MIG_CAP_NODE_CPU_OVERCOMMIT,
                    node.node_id.clone(),
                    "node",
                    format!(
                        "Hohe vCPU-Ueberbuchung auf Node '{}' ({ratio:.1}:1 bei {req_vcpus} vCPUs).",
                        node.name
                    ),
                    "Das Verhaeltnis aus zugewiesenen vCPUs zu physischen Kernen ueberschreitet 4:1.",
                    "Workload-Verteilung pruefen und VMs gleichmaessiger auf Cluster-Nodes aufteilen.",
                ));
            }
        }

        node_reports.push(NodeCapacityReport {
            node_id: node.node_id.clone(),
            node_name: node.name.clone(),
            online: node.online,
            assigned_vm_count,
            required_vcpus: req_vcpus,
            available_cpu_cores: node.cpu_cores,
            required_memory_bytes: req_mem,
            memory_total_bytes: node.memory_total_bytes,
            memory_free_bytes: node.memory_free_bytes,
            memory_overcommitted,
            cpu_overcommit_ratio,
        });
    }

    // Storage-Kapazitaetsbericht berechnen
    let reserve_pct = plan.execution_settings.storage_reserve_percent;
    let mut storage_reports = Vec::new();
    let mut total_overhead_bytes = 0u64;

    for storage in &plan.target.storages {
        let acc = storage_acc
            .get(&storage.storage_id)
            .cloned()
            .unwrap_or_default();

        // Konvertierungs-Overhead: 5% der Worst-Case-Diskgroesse fuer Metadaten/Alignment/Temp
        let conversion_overhead_bytes = acc.worst_case_bytes / 20;

        // Backup-Overhead falls Backup auf genau diesen Storage zeigt
        let backup_overhead_bytes = if plan.backup_policy.enabled
            && plan
                .backup_policy
                .target_ref
                .as_deref()
                .map(|r| r.eq_ignore_ascii_case(&storage.storage_id))
                .unwrap_or(false)
        {
            total_used_disk_bytes
        } else {
            0
        };

        let active_demand = acc
            .worst_case_bytes
            .saturating_add(acc.staging_bytes)
            .saturating_add(backup_overhead_bytes)
            .saturating_add(conversion_overhead_bytes);

        let reserve_bytes = if active_demand > 0 {
            let reserve_base = storage
                .total_bytes
                .or(storage.available_bytes)
                .unwrap_or(acc.worst_case_bytes);
            reserve_base.saturating_mul(reserve_pct as u64) / 100
        } else {
            0
        };

        let total_required_bytes = active_demand.saturating_add(reserve_bytes);
        total_overhead_bytes = total_overhead_bytes
            .saturating_add(acc.staging_bytes)
            .saturating_add(backup_overhead_bytes)
            .saturating_add(conversion_overhead_bytes)
            .saturating_add(reserve_bytes);

        let mut exceeds_available = false;
        if active_demand > 0 {
            match storage.available_bytes {
                Some(avail) => {
                    if total_required_bytes > avail {
                        exceeds_available = true;
                        diags.push(diagnostics::blocker(
                            MIG_CAP_STORAGE_INSUFFICIENT,
                            storage.storage_id.clone(),
                            "storage",
                            format!(
                                "Ziel-Storage '{}' hat nicht genuegend freien Platz (benoetigt: {:.1} GB inkl. {}% Reserve und Overhead, verfuegbar: {:.1} GB).",
                                storage.storage_id,
                                total_required_bytes as f64 / 1_000_000_000.0,
                                reserve_pct,
                                avail as f64 / 1_000_000_000.0
                            ),
                            "Worst-Case-Diskbedarf plus Staging-, Konvertierungs-, Backup-Overhead und konfigurierte Reserve ueberschreiten die real verfuegbaren Bytes.",
                            "VMs auf weitere Storages verteilen, ungenutzte Daten bereinigen, Staging auslagern oder Ziel-Storage erweitern.",
                        ));
                    } else if storage.thin_provisioned == Some(true)
                        && acc.virtual_bytes > avail
                        && acc.actual_used_bytes <= avail
                    {
                        diags.push(diagnostics::warning(
                            MIG_CAP_THIN_OVERCOMMIT,
                            storage.storage_id.clone(),
                            "storage",
                            format!(
                                "Thin-Provisioning-Ueberbuchung auf Storage '{}' (virtuell {:.1} GB > verfuegbar {:.1} GB, aktuell belegt {:.1} GB).",
                                storage.storage_id,
                                acc.virtual_bytes as f64 / 1_000_000_000.0,
                                avail as f64 / 1_000_000_000.0,
                                acc.actual_used_bytes as f64 / 1_000_000_000.0
                            ),
                            "Bei vollstaendigem Wachstum aller Thin-Disks reicht die physische Kapazitaet nicht aus.",
                            "Wachstumsreserve planen und Speicher-Monitoring auf dem Proxmox-Storage sicherstellen.",
                        ));
                    }
                }
                None => {
                    diags.push(diagnostics::warning(
                        MIG_CAP_STORAGE_UNKNOWN,
                        storage.storage_id.clone(),
                        "storage",
                        format!(
                            "Verfuegbare Kapazitaet fuer Ziel-Storage '{}' ist unbekannt.",
                            storage.storage_id
                        ),
                        "Das Ziel-Inventar enthaelt keinen Wert fuer available_bytes.",
                        "Aktuelle freie Kapazitaet am Proxmox-Cluster auslesen und im Ziel-Inventar hinterlegen.",
                    ));
                }
            }
        }

        storage_reports.push(StorageCapacityReport {
            storage_id: storage.storage_id.clone(),
            storage_type: storage.storage_type,
            thin_provisioned: storage.thin_provisioned,
            total_bytes: storage.total_bytes,
            available_bytes: storage.available_bytes,
            virtual_disk_bytes: acc.virtual_bytes,
            actual_used_bytes: acc.actual_used_bytes,
            guaranteed_worst_case_bytes: acc.worst_case_bytes,
            staging_overhead_bytes: acc.staging_bytes,
            backup_overhead_bytes,
            conversion_overhead_bytes,
            reserve_bytes,
            total_required_bytes,
            exceeds_available,
            unknown_disk_size_count: acc.unknown_disks,
        });
    }

    // Phase 3: Platzierung/N+1 nur pruefen, wenn ein Ziel-Cluster modelliert ist.
    if plan.cluster_placement.is_some() {
        let placement = crate::cluster::placement::solve_placement(plan);
        for d in placement.diagnostics {
            if !diags.contains(&d) {
                diags.push(d);
            }
        }
    }

    let blocker_count = diags
        .iter()
        .filter(|d| d.severity == DiagnosticSeverity::Blocker)
        .count();
    let warning_count = diags
        .iter()
        .filter(|d| d.severity == DiagnosticSeverity::Warning)
        .count();
    let info_count = diags
        .iter()
        .filter(|d| d.severity == DiagnosticSeverity::Info)
        .count();

    ValidationResult {
        diagnostics: diags,
        capacity: CapacityReport {
            nodes: node_reports,
            storages: storage_reports,
            total_selected_vms: selected_vms.len(),
            total_vcpus,
            total_memory_bytes,
            total_virtual_disk_bytes,
            total_used_disk_bytes,
            total_worst_case_disk_bytes,
            total_overhead_bytes,
            storage_reserve_percent: reserve_pct,
        },
        has_blockers: blocker_count > 0,
        blocker_count,
        warning_count,
        info_count,
        plan_digest,
    }
}

fn validate_plan_settings_and_source(plan: &MigrationPlan, diags: &mut Vec<Diagnostic>) {
    if plan.target.quorum_ok == Some(false) {
        diags.push(diagnostics::blocker(
            MIG_PLAN_NO_QUORUM,
            plan.target
                .cluster_name
                .clone()
                .unwrap_or_else(|| "target-cluster".to_string()),
            "cluster",
            "Proxmox-Zielcluster hat kein gueltiges Quorum.",
            "Ohne Quorum sind Schreiboperationen auf /etc/pve blockiert oder fuehren zu inkonsistenten Zustaenden.",
            "Cluster-Quorum auf allen Proxmox-Nodes vor Beginn der Migration wiederherstellen.",
        ));
    }

    let s = &plan.execution_settings;
    if !(5..=50).contains(&s.storage_reserve_percent)
        || s.max_parallel_global == 0
        || s.max_parallel_global > 32
        || s.max_parallel_per_host == 0
        || s.max_parallel_per_datastore == 0
        || !(30..=3600).contains(&s.shutdown_timeout_seconds)
    {
        diags.push(diagnostics::blocker(
            MIG_PLAN_INVALID_SETTINGS,
            plan.plan_id.clone(),
            "plan",
            "Ausfuehrungsparameter liegen ausserhalb der zulaessigen Sicherheitsgrenzen.",
            "Reserve muss zwischen 5% und 50%, Parallelitaet zwischen 1 und 32 und Shutdown-Timeout zwischen 30 und 3600 Sekunden liegen.",
            "ExecutionSettings gemaess Plan-Schema v1 korrigieren.",
        ));
    }

    if s.mode == ExecutionMode::Warm {
        // Warm (CBT + Snapshots) laeuft ueber die live VMware-Anbindung des Runners; Offline-
        // Importe (RVTools, VMX) haben keinen Zugriff auf die Quelle.
        let live_source = matches!(
            plan.source.provider_type,
            SourceProviderType::VmwareVcenter | SourceProviderType::VmwareEsxi
        );
        if !live_source {
            diags.push(diagnostics::blocker(
                MIG_MODE_WARM_UNSUPPORTED,
                plan.plan_id.clone(),
                "plan",
                "Warm-Migration ist mit dieser Quelle nicht moeglich: sie benoetigt eine Live-Verbindung zu vCenter oder ESXi.",
                "Bei Offline-Importen (RVTools, VMX) kann der Runner weder CBT abfragen noch Snapshots anlegen.",
                "Quelle als vCenter/ESXi anbinden oder den Migrationsmodus auf 'cold' umstellen.",
            ));
        }
        for vm in plan.vms.iter().filter(|v| v.selected) {
            if vm.change_tracking_enabled == Some(false) {
                diags.push(diagnostics::warning(
                    MIG_MODE_WARM_CBT_DISABLED,
                    vm.stable_id.clone(),
                    "vm",
                    format!(
                        "CBT deaktiviert fuer VM '{}': Runner aktiviert CBT beim Pre-Copy oder faellt auf Cold zurueck.",
                        vm.name
                    ),
                    "Changed Block Tracking ist an der VM ausgeschaltet; ohne CBT gibt es keine Delta-Synchronisation.",
                    "CBT an der VM aktivieren (ein Neustart oder Stun/Unstun ist noetig) oder die VM bewusst per Cold migrieren.",
                ));
            }
        }
    }

    if plan.source.license_status == LicenseStatus::RestrictedFreeEsxi {
        diags.push(diagnostics::blocker(
            MIG_SRC_FREE_ESXI,
            plan.source
                .endpoint_label
                .clone()
                .unwrap_or_else(|| "source".to_string()),
            "source",
            "Kostenlose ESXi-Lizenz schraenkt Schreib- und Export-APIs ein.",
            "Free ESXi blockiert regulaere vSphere-Backup- und Export-APIs.",
            "Lizenzstatus pruefen oder Export ueber unterstuetzte vSphere-/ESXi-Lizenz durchfuehren.",
        ));
    }

    if matches!(
        plan.source.provider_type,
        SourceProviderType::VmwareVcenter | SourceProviderType::VmwareEsxi
    ) {
        let vmw = assess_vmware_version(plan.source.vmware_version.as_deref());
        if vmw.level == SupportLevel::Unsupported {
            diags.push(diagnostics::blocker(
                MIG_SRC_UNVERIFIED_VERSION,
                "source-vmware",
                "source",
                format!(
                    "Nicht unterstuetzte VMware-Version ({}).",
                    vmw.version.unwrap_or_else(|| "unbekannt".to_string())
                ),
                vmw.note,
                "VMware auf mindestens Version 6.5/7.0/8.0 aktualisieren oder Offline-Export pruefen.",
            ));
        }
    }

    if let Some(pve_ver) = plan.target.pve_version.as_deref() {
        let pve = assess_proxmox_version(Some(pve_ver));
        if pve.level == SupportLevel::Unsupported {
            diags.push(diagnostics::blocker(
                MIG_SRC_UNVERIFIED_VERSION,
                "target-pve",
                "target",
                format!("Nicht unterstuetzte Proxmox-VE-Version ({pve_ver})."),
                pve.note,
                "Proxmox VE auf Version 7.x oder 8.x aktualisieren.",
            ));
        }
    }

    if !plan.backup_policy.enabled {
        diags.push(diagnostics::warning(
            MIG_BACKUP_DISABLED,
            plan.plan_id.clone(),
            "backup",
            "Pre-Migration-Backup ist im Plan deaktiviert.",
            "Ohne Backup besteht ein erhoehtes Betriebsrisiko bei Gastanpassungen oder Hardware-Fehlern. Das Plan-Flag skip_acknowledged genuegt im Runner niemals allein.",
            "Backup aktivieren (empfohlen) oder im Runner das explizite serverseitige Skip-Gate bestaetigen.",
        ));
    } else if plan.backup_policy.backend_type.is_none()
        || plan
            .backup_policy
            .target_ref
            .as_deref()
            .map(|r| r.trim().is_empty())
            .unwrap_or(true)
    {
        diags.push(diagnostics::warning(
            MIG_BACKUP_TARGET_MISSING,
            plan.plan_id.clone(),
            "backup",
            "Backup ist aktiviert, aber Backend-Typ oder Zielreferenz fehlt.",
            "Fuer ein verifiziertes Pre-Migration-Backup muessen Backend-Typ und Zielreferenz festgelegt sein.",
            "Backup-Backend (z.B. NFS, lokales Verzeichnis oder PBS) und Zielreferenz eintragen.",
        ));
    }
}

fn validate_storage_policies_on_mappings(plan: &MigrationPlan, diags: &mut Vec<Diagnostic>) {
    for mapping in &plan.storage_mappings {
        check_storage_policy_only(
            plan,
            &mapping.target_storage_id,
            &format!("storage-mapping:{}", mapping.source_datastore_id),
            diags,
        );
        if let Some(staging) = &mapping.staging_storage_id {
            check_storage_policy_only(
                plan,
                staging,
                &format!("storage-mapping:{}:staging", mapping.source_datastore_id),
                diags,
            );
        }
    }
}

fn check_storage_policy_only(
    plan: &MigrationPlan,
    storage_id: &str,
    object_id: &str,
    diags: &mut Vec<Diagnostic>,
) {
    if plan
        .target
        .storage_denylist
        .iter()
        .any(|d| d.eq_ignore_ascii_case(storage_id))
    {
        diags.push(diagnostics::blocker(
            MIG_STOR_DENYLISTED,
            object_id.to_string(),
            "storage",
            format!("Ziel-Storage '{storage_id}' ist ueber die Storage-Denylist gesperrt."),
            "Schreibzugriffe auf gesperrte Storages (z.B. geschuetzte System- oder Datenplatten) sind strikt verboten.",
            "Einen anderen, explizit freigegebenen Ziel-Storage zuweisen.",
        ));
        return;
    }

    if !plan.target.storage_allowlist.is_empty()
        && !plan
            .target
            .storage_allowlist
            .iter()
            .any(|a| a.eq_ignore_ascii_case(storage_id))
    {
        diags.push(diagnostics::blocker(
            MIG_STOR_NOT_ALLOWLISTED,
            object_id.to_string(),
            "storage",
            format!("Ziel-Storage '{storage_id}' befindet sich nicht in der Storage-Allowlist."),
            "Wenn eine Storage-Allowlist definiert ist, duerfen ausschliesslich gelistete Storages beschrieben werden.",
            "Storage zur Allowlist hinzufuegen (nach Pruefung) oder einen erlaubten Storage auswaehlen.",
        ));
    }
}

#[allow(clippy::too_many_arguments)]
fn check_storage_access_and_policy(
    plan: &MigrationPlan,
    storage_map: &HashMap<String, &TargetStorage>,
    storage_id: &str,
    target_format: Option<DiskFormat>,
    target_node: Option<&str>,
    object_id: &str,
    vm_name: &str,
    diags: &mut Vec<Diagnostic>,
) {
    check_storage_policy_only(plan, storage_id, object_id, diags);

    let Some(storage) = storage_map.get(storage_id) else {
        diags.push(diagnostics::blocker(
            MIG_STOR_MISSING,
            object_id.to_string(),
            "storage",
            format!(
                "Ziel-Storage '{storage_id}' fuer VM '{vm_name}' existiert nicht im Ziel-Inventar."
            ),
            "Die referenzierte Storage-ID ist nicht in target.storages vorhanden.",
            "Gueltige Proxmox-Storage-ID im Storage-Mapping auswaehlen.",
        ));
        return;
    };

    if !storage
        .content_types
        .iter()
        .any(|c| c.eq_ignore_ascii_case("images"))
    {
        diags.push(diagnostics::blocker(
            MIG_STOR_CONTENT_UNSUPPORTED,
            object_id.to_string(),
            "storage",
            format!(
                "Ziel-Storage '{storage_id}' unterstuetzt keinen Content-Typ 'images'."
            ),
            "Proxmox VM-Disks koennen nur auf Storages mit aktiviertem Content-Typ 'images' importiert werden.",
            "Anderen Storage waehlen oder Content-Typ 'images' in Proxmox pruefen.",
        ));
    }

    if let Some(fmt) = target_format {
        if !storage.supported_formats.is_empty()
            && !storage
                .supported_formats
                .iter()
                .any(|f| f.eq_ignore_ascii_case(fmt.as_str()))
        {
            diags.push(diagnostics::blocker(
                MIG_STOR_FORMAT_UNSUPPORTED,
                object_id.to_string(),
                "storage",
                format!(
                    "Disk-Format '{}' wird von Ziel-Storage '{storage_id}' nicht unterstuetzt.",
                    fmt.as_str()
                ),
                format!(
                    "Unterstuetzte Formate fuer '{storage_id}': {}.",
                    storage.supported_formats.join(", ")
                ),
                "Unterstuetztes Zielformat (z.B. 'raw' fuer ZFS/LVM-thin/RBD oder 'qcow2' fuer NFS/Dir) einstellen.",
            ));
        }
    }

    if let Some(node_id) = target_node {
        if !storage.nodes.is_empty() && !storage.nodes.iter().any(|n| n == node_id) {
            diags.push(diagnostics::blocker(
                MIG_STOR_NOT_ON_NODE,
                object_id.to_string(),
                "storage",
                format!(
                    "Ziel-Storage '{storage_id}' ist auf Ziel-Node '{node_id}' (VM '{vm_name}') nicht verfuegbar."
                ),
                "Der Storage ist lokal oder nur fuer andere Cluster-Nodes freigegeben.",
                "Entweder einen gemeinsamen Storage verwenden oder VM einem passenden Node zuweisen.",
            ));
        }
    }
}

fn resolve_disk_target(
    plan: &MigrationPlan,
    vm: &VmPlan,
    disk: &SourceDisk,
) -> Option<(String, Option<DiskFormat>, Option<String>)> {
    if let Some(ov) = vm
        .target_config
        .disk_overrides
        .iter()
        .find(|o| o.device_key == disk.device_key)
    {
        return Some((ov.target_storage_id.clone(), ov.target_format, None));
    }

    let mapping = find_storage_mapping(plan, disk)?;
    Some((
        mapping.target_storage_id.clone(),
        mapping.target_format,
        mapping.staging_storage_id.clone(),
    ))
}

pub fn find_storage_mapping<'a>(
    plan: &'a MigrationPlan,
    disk: &SourceDisk,
) -> Option<&'a StorageMapping> {
    plan.storage_mappings.iter().find(|m| {
        disk.datastore_id
            .as_deref()
            .map(|id| m.source_datastore_id.eq_ignore_ascii_case(id))
            .unwrap_or(false)
            || disk
                .datastore_name
                .as_deref()
                .map(|name| m.source_name.eq_ignore_ascii_case(name))
                .unwrap_or(false)
    })
}

pub fn find_network_mapping<'a>(
    plan: &'a MigrationPlan,
    nic: &SourceNic,
) -> Option<&'a NetworkMapping> {
    plan.network_mappings.iter().find(|m| {
        nic.network_id
            .as_deref()
            .map(|id| m.source_network_id.eq_ignore_ascii_case(id))
            .unwrap_or(false)
            || nic
                .network_name
                .as_deref()
                .map(|name| m.source_name.eq_ignore_ascii_case(name))
                .unwrap_or(false)
    })
}

fn validate_nic_mapping(
    plan: &MigrationPlan,
    net_target_map: &HashMap<String, &TargetNetwork>,
    vm: &VmPlan,
    nic: &SourceNic,
    diags: &mut Vec<Diagnostic>,
) {
    let obj_id = format!("{}:{}", vm.stable_id, nic.device_key);
    let nic_override = vm
        .target_config
        .nic_overrides
        .iter()
        .find(|o| o.device_key == nic.device_key);

    let (bridge_name, vlan_mode, target_vlan_id, requested_mtu) = if let Some(ov) = nic_override {
        let mode = if ov.target_vlan_id.is_some() {
            VlanMode::Access
        } else {
            nic.vlan_mode
        };
        (ov.target_bridge.clone(), mode, ov.target_vlan_id, None)
    } else if let Some(mapping) = find_network_mapping(plan, nic) {
        (
            mapping.target_bridge.clone(),
            mapping.vlan_mode,
            mapping.target_vlan_id.or(nic.vlan_id),
            mapping.mtu,
        )
    } else {
        diags.push(diagnostics::blocker(
            MIG_NET_UNMAPPED,
            obj_id,
            "nic",
            format!(
                "Kein Netzwerk-Mapping fuer NIC '{}' (VM '{}', Quellnetz '{}').",
                nic.device_key,
                vm.name,
                nic.network_name
                    .as_deref()
                    .or(nic.network_id.as_deref())
                    .unwrap_or("unbekannt")
            ),
            "Ohne zugeordnete Ziel-Bridge kann die Netzwerkkonfiguration nicht geprueft oder erzeugt werden.",
            "Quellnetz im Netzwerk-Mapping einer Proxmox-Bridge zuordnen.",
        ));
        return;
    };

    let Some(target_net) = net_target_map.get(&bridge_name) else {
        diags.push(diagnostics::blocker(
            MIG_NET_BRIDGE_MISSING,
            obj_id,
            "nic",
            format!(
                "Ziel-Bridge '{bridge_name}' fuer NIC '{}' (VM '{}') existiert nicht im Ziel-Inventar.",
                nic.device_key, vm.name
            ),
            "Die referenzierte Bridge ist nicht in target.networks definiert.",
            "Vorhandene Proxmox-Bridge waehlen oder Zielnetzwerk im Inventar erfassen.",
        ));
        return;
    };

    if let Some(node_id) = vm.target_config.target_node.as_deref() {
        if !target_net.nodes.is_empty() && !target_net.nodes.iter().any(|n| n == node_id) {
            diags.push(diagnostics::blocker(
                MIG_NET_BRIDGE_NOT_ON_NODE,
                obj_id.clone(),
                "nic",
                format!(
                    "Ziel-Bridge '{bridge_name}' ist auf Ziel-Node '{node_id}' (VM '{}') nicht vorhanden.",
                    vm.name
                ),
                "Die Bridge ist nicht auf allen verwendeten Nodes konfiguriert.",
                "Bridge auf dem Ziel-Node einrichten oder VM einem Node mit dieser Bridge zuweisen.",
            ));
        }
    }

    if target_net.is_management {
        diags.push(diagnostics::warning(
            MIG_NET_MANAGEMENT_BRIDGE,
            obj_id.clone(),
            "nic",
            format!(
                "NIC '{}' (VM '{}') nutzt die Management-Bridge '{bridge_name}'.",
                nic.device_key, vm.name
            ),
            "Produktiver VM-Datenverkehr sollte von der Management-Bridge getrennt sein. Management-Bridges werden niemals automatisch veraendert.",
            "Eine dedizierte Nicht-Management-Bridge (z.B. vmbr1) fuer VM-Traffic verwenden.",
        ));
    }

    match vlan_mode {
        VlanMode::Access => {
            if target_vlan_id.is_some() {
                if target_net.vlan_aware == Some(false) {
                    diags.push(diagnostics::blocker(
                        MIG_NET_VLAN_UNSUPPORTED,
                        obj_id.clone(),
                        "nic",
                        format!(
                            "VLAN-Tagging fuer NIC '{}' (VM '{}') auf nicht VLAN-faehiger Bridge '{bridge_name}'.",
                            nic.device_key, vm.name
                        ),
                        "Die Ziel-Bridge hat vlan_aware=false und unterstuetzt keine VLAN-Tags.",
                        "Eine VLAN-faehige Bridge verwenden oder bridge-vlan-aware auf einer Nicht-Management-Bridge aktivieren.",
                    ));
                } else if target_net.vlan_aware.is_none() {
                    diags.push(diagnostics::warning(
                        MIG_NET_VLAN_UNSUPPORTED,
                        obj_id.clone(),
                        "nic",
                        format!(
                            "VLAN-Faehigkeit von Bridge '{bridge_name}' (VM '{}') ist unbekannt.",
                            vm.name
                        ),
                        "Das Ziel-Inventar enthaelt keinen Wert fuer vlan_aware.",
                        "Auf dem Proxmox-Host pruefen, ob 'bridge-vlan-aware yes' gesetzt ist.",
                    ));
                }
            }
        }
        VlanMode::Trunk => {
            if target_net.vlan_aware != Some(true) {
                diags.push(diagnostics::blocker(
                    MIG_NET_TRUNK_UNSUPPORTED,
                    obj_id.clone(),
                    "nic",
                    format!(
                        "Trunk-NIC '{}' (VM '{}') erfordert eine explizit VLAN-faehige Bridge '{bridge_name}'.",
                        nic.device_key, vm.name
                    ),
                    "Trunk-Ports funktionieren nur auf Bridges mit bestaetigtem vlan_aware=true.",
                    "Bridge mit aktiviertem VLAN-Aware-Modus zuweisen.",
                ));
            }
        }
        VlanMode::Untagged | VlanMode::Unknown => {}
    }

    if let (Some(req_mtu), Some(bridge_mtu)) = (requested_mtu, target_net.mtu) {
        if req_mtu > bridge_mtu {
            diags.push(diagnostics::blocker(
                MIG_NET_MTU_MISMATCH,
                obj_id,
                "nic",
                format!(
                    "Geforderte MTU {req_mtu} (VM '{}') ueberschreitet die Bridge-MTU {bridge_mtu} auf '{bridge_name}'.",
                    vm.name
                ),
                "Frames groesser als die physische Bridge-MTU werden verworfen oder fragmentiert.",
                "Bridge-MTU angleichen oder eine Jumbo-Frame-faehige Bridge verwenden.",
            ));
        } else if req_mtu != bridge_mtu {
            diags.push(diagnostics::warning(
                MIG_NET_MTU_MISMATCH,
                obj_id,
                "nic",
                format!(
                    "Abweichende MTU ({req_mtu} vs. Bridge {bridge_mtu}) auf '{bridge_name}' fuer VM '{}'.",
                    vm.name
                ),
                "Quell- und Ziel-MTU stimmen nicht exakt ueberein.",
                "MTU-Konfiguration im Gast und auf der Ziel-Bridge pruefen.",
            ));
        }
    }
}

fn validate_vm_risks(vm: &VmPlan, diags: &mut Vec<Diagnostic>) {
    if vm.power_state == PowerState::Suspended {
        diags.push(diagnostics::blocker(
            MIG_VM_SUSPENDED,
            vm.stable_id.clone(),
            "vm",
            format!("VM '{}' befindet sich im Zustand 'suspended'.", vm.name),
            "Suspendierte VMs enthalten fluechtigen RAM-Zustand (.vmsn/.vmss), der nicht sauber auf KVM/Proxmox uebertragen werden kann.",
            "VM in VMware wieder starten und sauber herunterfahren (powered_off), bevor migriert wird.",
        ));
    }

    if vm.has_snapshots == Some(true) || vm.snapshot_count.unwrap_or(0) > 0 {
        let count = vm.snapshot_count.unwrap_or(1);
        diags.push(diagnostics::blocker(
            MIG_VM_SNAPSHOTS_PRESENT,
            vm.stable_id.clone(),
            "vm",
            format!(
                "VM '{}' besitzt aktive Snapshots (Anzahl: {count}).",
                vm.name
            ),
            "Offene Snapshot-Ketten koennen beim Export zu inkonsistenten oder unvollstaendigen Disks fuehren.",
            "Snapshots in VMware vor dem Migrationslauf konsolidieren bzw. loeschen.",
        ));
    }

    if vm.has_iso_attached == Some(true) {
        if vm.omit_iso_on_target {
            diags.push(diagnostics::info(
                MIG_VM_ISO_OMITTED_ON_TARGET,
                vm.stable_id.clone(),
                "vm",
                format!(
                    "ISO-Abbild an VM '{}' wird auf dem Ziel weggelassen (Quelle bleibt unveraendert).",
                    vm.name
                ),
                "Option omit_iso_on_target ist aktiv; die Quell-VM in VMware wird nicht veraendert.",
                "Sicherstellen, dass die VM ohne das eingebundene ISO sauber bootet.",
            ));
        } else {
            diags.push(diagnostics::blocker(
                MIG_VM_ISO_ATTACHED,
                vm.stable_id.clone(),
                "vm",
                format!("VM '{}' hat ein eingebundenes ISO-/CD-ROM-Medium.", vm.name),
                "Eingebundene Datastore-ISOs verhindern oft saubere Exporte oder verweisen auf lokale Pfade.",
                "ISO in VMware trennen oder explizit 'omit_iso_on_target: true' setzen (Quelle bleibt unveraendert).",
            ));
        }
    }

    if vm.has_usb_passthrough == Some(true) {
        diags.push(diagnostics::blocker(
            MIG_VM_USB_PASSTHROUGH,
            vm.stable_id.clone(),
            "vm",
            format!("VM '{}' nutzt USB-Passthrough.", vm.name),
            "Physische USB-Dongles oder durchgereichte USB-Geraete sind hostgebunden und werden nicht automatisch uebernommen.",
            "USB-Geraet dokumentieren, am Ziel-Node physisch/per USB-Server anschliessen und Passthrough manuell nachkonfigurieren.",
        ));
    }

    if vm.has_pci_passthrough == Some(true) {
        diags.push(diagnostics::blocker(
            MIG_VM_PCI_PASSTHROUGH,
            vm.stable_id.clone(),
            "vm",
            format!("VM '{}' nutzt PCI-Passthrough (im MVP blockiert).", vm.name),
            "Host-gebundene PCI-Geraete (z.B. HBAs, NICs, GPUs) sind nicht direkt migrierbar.",
            "PCI-Passthrough entfernen oder VM ausserhalb der automatisierten Standardmigration manuell umziehen.",
        ));
    }

    if vm.has_vgpu == Some(true) {
        diags.push(diagnostics::blocker(
            MIG_VM_VGPU_UNSUPPORTED,
            vm.stable_id.clone(),
            "vm",
            format!("VM '{}' nutzt vGPU (im MVP blockiert).", vm.name),
            "VMware vGPU-Profile koennen nicht automatisiert auf Proxmox VE uebertragen werden.",
            "vGPU-Profil entfernen oder VM manuell mit passendem Ziel-GPU-Setup neu provisionieren.",
        ));
    }

    if vm.encrypted == Some(true) {
        diags.push(diagnostics::blocker(
            MIG_VM_ENCRYPTED,
            vm.stable_id.clone(),
            "vm",
            format!(
                "VM '{}' verwendet VMware-VM-Verschluesselung (im MVP blockiert).",
                vm.name
            ),
            "Verschluesselte VMDKs erfordern KMS-Schluessel und koennen nicht direkt durch den Standard-Export konvertiert werden.",
            "VM-Verschluesselung nach Sicherheitsfreigabe in VMware deaktivieren oder manuelles Migrationsverfahren nutzen.",
        ));
    }

    if vm.bitlocker_detected == Some(true) {
        diags.push(diagnostics::blocker(
            MIG_VM_BITLOCKER,
            vm.stable_id.clone(),
            "vm",
            format!(
                "BitLocker-Verschluesselung auf VM '{}' erkannt (im MVP blockiert).",
                vm.name
            ),
            "Ein Wechsel von Firmware, virtuellem TPM oder Storage-Controller loest den BitLocker-Recovery-Modus aus.",
            "BitLocker-Wiederherstellungsschluessel sichern und BitLocker vor der Migration pausieren oder entschluesseln.",
        ));
    }

    if vm.tpm_present == Some(true) {
        if vm.target_config.tpm_policy == TpmPolicy::ManualReview {
            diags.push(diagnostics::warning(
                MIG_VM_TPM_PRESENT,
                vm.stable_id.clone(),
                "vm",
                format!(
                    "VM '{}' besitzt ein vTPM (manuelle Pruefung markiert).",
                    vm.name
                ),
                "Virtuelle TPM-Zustaende werden zwischen VMware und Proxmox nicht schluesselidentisch uebertragen.",
                "Sicherstellen, dass keine TPM-gebundenen Geheimnisse oder Verschluesselungsschluessel verloren gehen.",
            ));
        } else {
            diags.push(diagnostics::blocker(
                MIG_VM_TPM_PRESENT,
                vm.stable_id.clone(),
                "vm",
                format!(
                    "VM '{}' besitzt ein vTPM ohne explizite manuelle Pruefung.",
                    vm.name
                ),
                "Ohne gepruefte TPM-Strategie koennen verschluesselte Dienste oder Windows-Features nach dem Umzug fehlschlagen.",
                "TPM-Abhaengigkeiten pruefen, Recovery-Keys sichern und tpm_policy='manual_review' setzen oder vTPM entfernen.",
            ));
        }
    }

    if vm.secure_boot == Some(true) {
        if vm.target_config.efi_policy == EfiPolicy::None {
            diags.push(diagnostics::blocker(
                MIG_VM_SECURE_BOOT,
                vm.stable_id.clone(),
                "vm",
                format!(
                    "VM '{}' verwendet Secure Boot, aber efi_policy ist 'none'.",
                    vm.name
                ),
                "Fuer UEFI/Secure-Boot-VMs muss explizit eine EFI-Disk- und Secure-Boot-Strategie gewaehlt werden.",
                "efi_policy auf 'preserve_uefi_secure_boot' (OVMF mit Microsoft-Schluesseln), 'preserve_uefi_no_secure_boot' oder 'manual_review' setzen.",
            ));
        } else {
            diags.push(diagnostics::warning(
                MIG_VM_SECURE_BOOT,
                vm.stable_id.clone(),
                "vm",
                format!("VM '{}' hat Secure Boot aktiviert.", vm.name),
                "OVMF auf Proxmox startet je nach Policy ohne uebernommene VMware-Secure-Boot-Keys.",
                "Bootverhalten nach Migration testen und Secure-Boot-Schluessel bei Bedarf auf Proxmox neu initialisieren.",
            ));
        }
    }

    if vm.firmware == FirmwareType::Unknown {
        diags.push(diagnostics::warning(
            MIG_VM_FIRMWARE_UNKNOWN,
            vm.stable_id.clone(),
            "vm",
            format!(
                "Firmware-Typ (BIOS/UEFI) fuer VM '{}' ist unbekannt.",
                vm.name
            ),
            "Unbekannte Firmware wird niemals stillschweigend als BIOS angenommen.",
            "Firmware-Typ in VMware pruefen und im Plan explizit auf 'bios' oder 'uefi' setzen.",
        ));
    }

    if vm.guest_os_family == GuestOsFamily::Unknown {
        diags.push(diagnostics::warning(
            MIG_VM_OS_UNKNOWN,
            vm.stable_id.clone(),
            "vm",
            format!("Gast-Betriebssystemfamilie fuer VM '{}' ist unbekannt.", vm.name),
            "Fuer Treiber-, Boot- und Controller-Empfehlungen ist die Kenntnis des Gastsystems erforderlich.",
            "Gast-OS im Plan pruefen und korrekt zuordnen.",
        ));
    }

    if vm.ha_automation_active == Some(true) {
        diags.push(diagnostics::warning(
            MIG_VM_HA_ACTIVE,
            vm.stable_id.clone(),
            "vm",
            format!("vSphere HA/Automatisierung ist fuer VM '{}' aktiv.", vm.name),
            "Aktive HA- oder Automatisierungsregeln koennen eine abgeschaltete Quell-VM unerwartet neu starten (Split-Brain-Risiko).",
            "VM vor dem Cutover in VMware aus automatischen Start-/HA-Regeln ausnehmen.",
        ));
    }

    if vm.guest_os_family == GuestOsFamily::Windows {
        let uses_virtio_override = vm
            .target_config
            .disk_overrides
            .iter()
            .any(|d| d.target_bus == TargetDiskBus::Virtio)
            || vm
                .target_config
                .nic_overrides
                .iter()
                .any(|n| n.model == TargetNicModel::Virtio);

        let policy = vm.target_config.guest_adaptation_policy;
        if policy == GuestAdaptationPolicy::VirtioPreinstalledDrivers {
            // Keine Host-Werkzeuge noetig: der Runner aktiviert die vorinstallierten Treiber
            // zweiphasig. `virtio_verified_drivers` bleibt davon unberuehrt.
            let activation = vm
                .target_config
                .effective_virtio_activation(vm.guest_os_family);
            let (reason, remediation) = match activation {
                Some(a) => (
                    format!(
                        "Zweiphasige Aktivierung: Phase 1 bootet isoliert von SATA mit temporaerer 1-GiB-Dummy-Disk an virtio-scsi-single und VirtIO-NICs, damit Windows vioscsi/netkvm per PnP bindet (Agent-Ping bis {} s, danach {} s Wartezeit; ohne Agent zeitbasiert {} s). Phase 2: ACPI-Shutdown (max. {} s, kein Hard-Stop), Boot-Disk von sata nach scsi umhaengen, Dummy-Disk entfernen, Boot-Reihenfolge scsi0.",
                        a.activation_timeout_seconds,
                        a.activation_settle_seconds,
                        a.activation_fallback_seconds,
                        a.shutdown_timeout_seconds
                    ),
                    "VirtIO-Treiber (mindestens vioscsi und netkvm, z. B. per 'pnputil /add-driver <inf> /install') vorab im Windows-Gast installieren; optional qemu-ga fuer eine agentgestuetzte statt zeitbasierte Aktivierung. Ohne Treiber im Driver Store 'emulated_fallback' waehlen.".to_string(),
                ),
                None => (
                    "Zweiphasige Aktivierung ist abgeschaltet: die Boot-Disk wird direkt an virtio-scsi angeschlossen. Ohne Boot-Start-Eintrag fuer vioscsi endet der Start mit INACCESSIBLE_BOOT_DEVICE.".to_string(),
                    "virtio_activation.enabled=true lassen, ausser vioscsi ist im Gast bereits als Boot-Start-Treiber eingetragen (HKLM\\SYSTEM\\CurrentControlSet\\Services\\vioscsi, Start=0).".to_string(),
                ),
            };
            diags.push(diagnostics::warning(
                MIG_VM_WINDOWS_VIRTIO_PREINSTALLED,
                vm.stable_id.clone(),
                "vm",
                format!(
                    "Windows-VM '{}' nutzt vorinstallierte VirtIO-Treiber (virtio_preinstalled_drivers).",
                    vm.name
                ),
                reason,
                remediation,
            ));
        } else if uses_virtio_override && policy != GuestAdaptationPolicy::VirtioVerifiedDrivers {
            diags.push(diagnostics::warning(
                MIG_VM_WINDOWS_VIRTIO_UNVERIFIED,
                vm.stable_id.clone(),
                "vm",
                format!(
                    "Windows-VM '{}' nutzt VirtIO-Geraete ohne verifizierte VirtIO-Treiber-Policy.",
                    vm.name
                ),
                "Ohne vorinstallierte VirtIO-Storage-Treiber bricht Windows beim Boot mit INACCESSIBLE_BOOT_DEVICE ab.",
                "VirtIO-Treiber vorab im Windows-Gast installieren und guest_adaptation_policy='virtio_preinstalled_drivers' (zweiphasige Aktivierung) oder 'virtio_verified_drivers' setzen, oder 'emulated_fallback' (SATA/e1000e) waehlen.",
            ));
        } else if policy == GuestAdaptationPolicy::None {
            diags.push(diagnostics::warning(
                MIG_VM_WINDOWS_VIRTIO_UNVERIFIED,
                vm.stable_id.clone(),
                "vm",
                format!(
                    "Fuer Windows-VM '{}' ist noch keine Gastanpassungs-Policy festgelegt.",
                    vm.name
                ),
                "Fuer sicheren ersten Start auf Proxmox sollte 'emulated_fallback', 'virtio_preinstalled_drivers' oder 'virtio_verified_drivers' gewaehlt werden.",
                "Passende guest_adaptation_policy fuer Windows konfigurieren.",
            ));
        }
    }

    if vm.special_workload != SpecialWorkload::None {
        let workload_label = match vm.special_workload {
            SpecialWorkload::DomainController => "Domain Controller (Active Directory)",
            SpecialWorkload::Database => "Datenbank-Server",
            SpecialWorkload::ClusterNode => "Cluster-Knoten",
            SpecialWorkload::LicenseServer => "Lizenz-Server (Hardware-/MAC-Bindung)",
            SpecialWorkload::Unknown => "Unbekannter Spezial-Workload",
            SpecialWorkload::None => unreachable!(),
        };
        diags.push(diagnostics::warning(
            MIG_VM_SPECIAL_WORKLOAD,
            vm.stable_id.clone(),
            "vm",
            format!(
                "Spezial-Workload erkannt fuer VM '{}': {workload_label}.",
                vm.name
            ),
            "Dieser Workload erfordert besondere Vorsicht bei Konsistenz, Zeit-/MAC-Stabilitaet oder Reihenfolge.",
            "Applikationsspezifische Vorbereitung (z.B. sauberes DB-Stoppen, DC-Replikation pruefen, MAC-Bindung pruefen) vor dem Cutover durchfuehren.",
        ));
    }

    for disk in &vm.disks {
        let disk_obj = format!("{}:{}", vm.stable_id, disk.device_key);
        if disk.rdm {
            diags.push(diagnostics::blocker(
                MIG_VM_DISK_RDM,
                disk_obj.clone(),
                "disk",
                format!(
                    "Disk '{}' (VM '{}') ist ein Raw Device Mapping (RDM, im MVP blockiert).",
                    disk.device_key, vm.name
                ),
                "RDMs greifen direkt auf physische LUNs zu und werden nicht ueber Standard-VMDK-Exporte migriert.",
                "RDM-Daten auf Storage-Ebene umhaengen oder ueber Gast-Level-Migration uebertragen.",
            ));
        }
        if disk.shared {
            diags.push(diagnostics::blocker(
                MIG_VM_DISK_SHARED,
                disk_obj.clone(),
                "disk",
                format!(
                    "Disk '{}' (VM '{}') ist als Shared Disk markiert (im MVP blockiert).",
                    disk.device_key, vm.name
                ),
                "Gemeinsam genutzte Cluster-Disks koennen nicht isoliert pro Einzel-VM migriert werden.",
                "Cluster-Shared-Storage separat planen und im abgestimmten Wartungsfenster migrieren.",
            ));
        }
        if disk.multiwriter {
            diags.push(diagnostics::blocker(
                MIG_VM_DISK_MULTIWRITER,
                disk_obj.clone(),
                "disk",
                format!(
                    "Disk '{}' (VM '{}') nutzt Multi-Writer-Sharing (im MVP blockiert).",
                    disk.device_key, vm.name
                ),
                "Multi-Writer-Disks erfordern koordinierte Cluster-Migration und sind nicht fuer Standard-Cold-Migration geeignet.",
                "Multi-Writer-Workload separat auf Proxmox-Shared-Storage planen.",
            ));
        }
        if let Some(ext) = &disk.external_backing {
            let suspicious = ext.contains("..") || ext.contains("://");
            if suspicious {
                diags.push(diagnostics::blocker(
                    MIG_VM_EXTERNAL_BACKING,
                    disk_obj,
                    "disk",
                    format!(
                        "Verdaechtiger externer Disk-Pfad '{ext}' an Disk '{}' (VM '{}').",
                        disk.device_key, vm.name
                    ),
                    "Parent-Directory-Traversals ('..') oder Netzwerk-URIs in Disk-Referenzen sind aus Sicherheitsgruenden blockiert.",
                    "Disk-Pfad pruefen und bereinigen, bevor die VM migriert wird.",
                ));
            } else {
                diags.push(diagnostics::warning(
                    MIG_VM_EXTERNAL_BACKING,
                    disk_obj,
                    "disk",
                    format!(
                        "Externe Disk-Referenz '{ext}' an Disk '{}' (VM '{}').",
                        disk.device_key, vm.name
                    ),
                    "Die Disk liegt ausserhalb des lokalen VM-Verzeichnisses.",
                    "Datastore-Pfad im Ziel-Setup verifizieren.",
                ));
            }
        }
    }
}

fn validate_dependencies_and_cycles(plan: &MigrationPlan, diags: &mut Vec<Diagnostic>) {
    let vm_ids: HashSet<&str> = plan.vms.iter().map(|v| v.stable_id.as_str()).collect();
    let selected_ids: HashSet<&str> = plan
        .vms
        .iter()
        .filter(|v| v.selected)
        .map(|v| v.stable_id.as_str())
        .collect();
    let group_ids: HashSet<&str> = plan
        .migration_groups
        .iter()
        .map(|g| g.group_id.as_str())
        .collect();

    // 1. Referenzen pruefen
    for vm in &plan.vms {
        if !vm.selected {
            continue;
        }
        for dep in &vm.target_config.depends_on_vms {
            if !vm_ids.contains(dep.as_str()) {
                diags.push(diagnostics::blocker(
                    MIG_DEP_UNKNOWN_REF,
                    vm.stable_id.clone(),
                    "dependency",
                    format!(
                        "VM '{}' verweist auf unbekannte Abhaengigkeit '{dep}'.",
                        vm.name
                    ),
                    "Die angegebene VM-ID existiert nicht im Migrationsplan.",
                    "Ungueltige Abhaengigkeit aus target_config.depends_on_vms entfernen oder korrigieren.",
                ));
            } else if !selected_ids.contains(dep.as_str()) {
                diags.push(diagnostics::warning(
                    MIG_DEP_UNSELECTED_REF,
                    vm.stable_id.clone(),
                    "dependency",
                    format!(
                        "VM '{}' haengt von der nicht ausgewaehlten VM '{dep}' ab.",
                        vm.name
                    ),
                    "Abhaengige Dienste werden moeglicherweise nicht gemeinsam migriert.",
                    "Pruefen, ob '{dep}' bereits im Ziel laeuft oder ebenfalls ausgewaehlt werden muss.",
                ));
            }
        }
        if let Some(gid) = vm.target_config.migration_group_id.as_deref() {
            if !group_ids.contains(gid) {
                diags.push(diagnostics::blocker(
                    MIG_DEP_UNKNOWN_REF,
                    vm.stable_id.clone(),
                    "dependency",
                    format!(
                        "VM '{}' verweist auf unbekannte Migrationsgruppe '{gid}'.",
                        vm.name
                    ),
                    "Die Gruppe existiert nicht in migration_groups.",
                    "Migrationsgruppe anlegen oder migration_group_id korrigieren.",
                ));
            }
        }
    }

    for group in &plan.migration_groups {
        for dep_g in &group.depends_on_groups {
            if !group_ids.contains(dep_g.as_str()) {
                diags.push(diagnostics::blocker(
                    MIG_DEP_UNKNOWN_REF,
                    group.group_id.clone(),
                    "group",
                    format!(
                        "Migrationsgruppe '{}' verweist auf unbekannte Gruppe '{dep_g}'.",
                        group.name
                    ),
                    "Die referenzierte Gruppen-ID ist nicht in migration_groups definiert.",
                    "Gruppenabhaengigkeit korrigieren.",
                ));
            }
        }
    }

    // 2. Zyklen in Gruppen-DAG erkennen
    let mut group_adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for g in &plan.migration_groups {
        let entry = group_adj.entry(g.group_id.clone()).or_default();
        for dep in &g.depends_on_groups {
            if group_ids.contains(dep.as_str()) {
                entry.insert(dep.clone());
            }
        }
    }
    if let Some(cycle) = find_cycle(&group_adj) {
        diags.push(diagnostics::blocker(
            MIG_DEP_CYCLE,
            cycle[0].clone(),
            "group",
            format!(
                "Zyklische Abhaengigkeit in Migrationsgruppen erkannt: {}.",
                cycle.join(" -> ")
            ),
            "Gruppen-Abhaengigkeiten muessen einen azyklischen Graphen (DAG) bilden.",
            "Mindestens eine Abhaengigkeit im Zyklus aufloesen.",
        ));
    }

    // 3. Kombinierter VM- und Gruppen-Abhaengigkeitsgraph fuer ausgewaehlte VMs
    let mut vms_by_group: HashMap<&str, Vec<&str>> = HashMap::new();
    for vm in plan.vms.iter().filter(|v| v.selected) {
        if let Some(gid) = vm.target_config.migration_group_id.as_deref() {
            vms_by_group.entry(gid).or_default().push(&vm.stable_id);
        }
    }

    let group_deps_map: HashMap<&str, &[String]> = plan
        .migration_groups
        .iter()
        .map(|g| (g.group_id.as_str(), g.depends_on_groups.as_slice()))
        .collect();

    let mut vm_adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for vm in plan.vms.iter().filter(|v| v.selected) {
        let edges = vm_adj.entry(vm.stable_id.clone()).or_default();
        for dep in &vm.target_config.depends_on_vms {
            if selected_ids.contains(dep.as_str()) {
                edges.insert(dep.clone());
            }
        }
        if let Some(gid) = vm.target_config.migration_group_id.as_deref() {
            if let Some(dep_groups) = group_deps_map.get(gid) {
                for dg in *dep_groups {
                    if let Some(target_vms) = vms_by_group.get(dg.as_str()) {
                        for &target_vm_id in target_vms {
                            edges.insert(target_vm_id.to_string());
                        }
                    }
                }
            }
        }
    }

    if let Some(cycle) = find_cycle(&vm_adj) {
        diags.push(diagnostics::blocker(
            MIG_DEP_CYCLE,
            cycle[0].clone(),
            "dependency",
            format!(
                "Zyklische VM-Abhaengigkeit erkannt: {}.",
                cycle.join(" -> ")
            ),
            "Direkte VM-Abhaengigkeiten oder deren Kombination mit Migrationsgruppen bilden einen Zyklus.",
            "Abhaengigkeiten so anpassen, dass eine eindeutige Start- und Migrationsreihenfolge entsteht.",
        ));
    }
}

fn find_cycle(adj: &BTreeMap<String, BTreeSet<String>>) -> Option<Vec<String>> {
    // 0 = unvisited, 1 = visiting, 2 = visited
    let mut state: HashMap<&str, u8> = HashMap::new();
    let mut stack: Vec<String> = Vec::new();

    for node in adj.keys() {
        if *state.get(node.as_str()).unwrap_or(&0) == 0 {
            if let Some(cycle) = dfs_cycle(node, adj, &mut state, &mut stack) {
                return Some(cycle);
            }
        }
    }
    None
}

fn dfs_cycle<'a>(
    node: &'a str,
    adj: &'a BTreeMap<String, BTreeSet<String>>,
    state: &mut HashMap<&'a str, u8>,
    stack: &mut Vec<String>,
) -> Option<Vec<String>> {
    state.insert(node, 1);
    stack.push(node.to_string());

    if let Some(neighbors) = adj.get(node) {
        for next in neighbors {
            match *state.get(next.as_str()).unwrap_or(&0) {
                1 => {
                    if let Some(pos) = stack.iter().position(|x| x == next) {
                        let mut cycle = stack[pos..].to_vec();
                        cycle.push(next.clone());
                        return Some(cycle);
                    }
                    return Some(vec![node.to_string(), next.clone()]);
                }
                0 => {
                    if let Some(cycle) = dfs_cycle(next, adj, state, stack) {
                        return Some(cycle);
                    }
                }
                _ => {}
            }
        }
    }

    stack.pop();
    state.insert(node, 2);
    None
}
