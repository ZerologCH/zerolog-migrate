use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::diagnostics::{self, MIG_NET_MANAGEMENT_BRIDGE, MIG_SEC_INVALID_IDENTIFIER};
use crate::error::CoreError;
use crate::models::{
    Diagnostic, EfiPolicy, FirmwareType, GeneratedConfigs, GeneratedVmCommands,
    GuestAdaptationPolicy, GuestOsFamily, MacPolicy, MigrationPlan, TargetDiskBus, TargetNetwork,
    TargetNicModel, VlanMode, VmPlan,
};
use crate::validator::{find_network_mapping, find_storage_mapping};

/// Escaped einen String sicher mit POSIX Single-Quotes fuer Shell-Vorschauen.
pub fn posix_single_quote(input: &str) -> String {
    let escaped = input.replace('\'', "'\\''");
    format!("'{escaped}'")
}

/// Prueft streng, ob ein Proxmox-VM-Name sicher und frei von Shell-Metazeichen ist.
pub fn validate_vm_name(name: &str) -> Result<(), CoreError> {
    if name.is_empty() || name.len() > 63 {
        return Err(CoreError::InvalidGeneratorInput {
            field: "vm.name".to_string(),
            reason: "VM-Name muss zwischen 1 und 63 Zeichen lang sein.".to_string(),
        });
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return Err(CoreError::InvalidGeneratorInput {
            field: "vm.name".to_string(),
            reason: format!(
                "VM-Name '{name}' muss mit einem alphanumerischen Zeichen beginnen und enden."
            ),
        });
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    {
        return Err(CoreError::InvalidGeneratorInput {
            field: "vm.name".to_string(),
            reason: format!(
                "VM-Name '{name}' enthaelt unzulaessige Zeichen (erlaubt: A-Z, a-z, 0-9, '-', '.', '_')."
            ),
        });
    }
    Ok(())
}

/// Prueft streng, ob eine Proxmox-Storage-ID gueltig ist.
pub fn validate_storage_id(id: &str) -> Result<(), CoreError> {
    if id.is_empty() || id.len() > 64 {
        return Err(CoreError::InvalidGeneratorInput {
            field: "storage_id".to_string(),
            reason: "Storage-ID muss zwischen 1 und 64 Zeichen lang sein.".to_string(),
        });
    }
    if !id.as_bytes()[0].is_ascii_alphabetic()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || id.contains("..")
    {
        return Err(CoreError::InvalidGeneratorInput {
            field: "storage_id".to_string(),
            reason: format!("Ungueltige Proxmox-Storage-ID '{id}'."),
        });
    }
    Ok(())
}

/// Prueft streng, ob ein Linux/Proxmox-Bridge-Name gueltig ist (max. 15 Zeichen).
pub fn validate_bridge_name(bridge: &str) -> Result<(), CoreError> {
    if bridge.is_empty() || bridge.len() > 15 {
        return Err(CoreError::InvalidGeneratorInput {
            field: "bridge".to_string(),
            reason: format!("Bridge-Name '{bridge}' muss zwischen 1 und 15 Zeichen lang sein."),
        });
    }
    if !bridge.as_bytes()[0].is_ascii_alphabetic()
        || !bridge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(CoreError::InvalidGeneratorInput {
            field: "bridge".to_string(),
            reason: format!("Ungueltiger Bridge-Name '{bridge}'."),
        });
    }
    Ok(())
}

/// Prueft streng einen CPU-Modell- oder Machine-Type-Bezeichner.
fn validate_simple_token(value: &str, field: &str) -> Result<(), CoreError> {
    if value.is_empty() || value.len() > 64 {
        return Err(CoreError::InvalidGeneratorInput {
            field: field.to_string(),
            reason: format!("Wert fuer '{field}' ist leer oder zu lang."),
        });
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b',' | b'=' | b'+'))
    {
        return Err(CoreError::InvalidGeneratorInput {
            field: field.to_string(),
            reason: format!("Wert '{value}' fuer '{field}' enthaelt unzulaessige Zeichen."),
        });
    }
    Ok(())
}

fn validate_mac(mac: &str) -> Result<(), CoreError> {
    let parts: Vec<&str> = mac.split(':').collect();
    if parts.len() != 6
        || !parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(CoreError::InvalidGeneratorInput {
            field: "mac_address".to_string(),
            reason: format!("Ungueltige MAC-Adresse '{mac}'."),
        });
    }
    Ok(())
}

/// Erzeugt Proxmox `qm`-CLI-Vorschau-Befehle pro ausgewaehlter VM sowie einen
/// Vorschlag + Unified Diff fuer `/etc/network/interfaces` (ausschliesslich fuer
/// gemappte Nicht-Management-Bridges). Fuehrt niemals Befehle aus.
pub fn generate_configs(
    plan: &MigrationPlan,
    current_interfaces: Option<&str>,
) -> Result<GeneratedConfigs, CoreError> {
    let mut warnings: Vec<Diagnostic> = Vec::new();
    let mut vm_commands: Vec<GeneratedVmCommands> = Vec::new();

    let mut next_preview_vmid: u32 = 900;
    for node in &plan.target.nodes {
        for &id in &node.existing_vmids {
            if id >= next_preview_vmid {
                next_preview_vmid = id.saturating_add(1);
            }
        }
    }
    for vm in &plan.vms {
        if let Some(id) = vm.target_config.vmid {
            if id >= next_preview_vmid {
                next_preview_vmid = id.saturating_add(1);
            }
        }
    }

    for vm in plan.vms.iter().filter(|v| v.selected) {
        validate_vm_name(&vm.name)?;
        validate_simple_token(&vm.target_config.cpu_model, "target_config.cpu_model")?;
        validate_simple_token(&vm.target_config.machine_type, "target_config.machine_type")?;

        let vmid = match vm.target_config.vmid {
            Some(id) => {
                if !(100..=999_999_999).contains(&id) {
                    return Err(CoreError::InvalidGeneratorInput {
                        field: "target_config.vmid".to_string(),
                        reason: format!("VMID {id} liegt ausserhalb von 100..=999999999."),
                    });
                }
                id
            }
            None => {
                let assigned = next_preview_vmid;
                next_preview_vmid = next_preview_vmid.saturating_add(1);
                warnings.push(diagnostics::warning(
                    MIG_SEC_INVALID_IDENTIFIER,
                    vm.stable_id.clone(),
                    "generator",
                    format!(
                        "VM '{}' hat keine feste VMID; Vorschau verwendet vorlaeufig VMID {assigned}.",
                        vm.name
                    ),
                    "target_config.vmid ist nicht gesetzt.",
                    "Vor Ausfuehrung eine freie Ziel-VMID im Plan festlegen.",
                ));
                assigned
            }
        };

        let cmds = build_vm_qm_commands(plan, vm, vmid, &mut warnings)?;
        let mut script_lines = vec![
            format!(
                "# Vorschau fuer VM {} (stable_id: {}) - nur Vorschau, keine automatische Ausfuehrung",
                vm.name, vm.stable_id
            ),
            format!(
                "# Ziel-Node: {} | Quell-VM bleibt unveraendert | Ziel-NICs initial getrennt (link_down=1)",
                vm.target_config
                    .target_node
                    .as_deref()
                    .unwrap_or("nicht-zugewiesen")
            ),
        ];
        script_lines.extend(cmds.clone());

        vm_commands.push(GeneratedVmCommands {
            vm_stable_id: vm.stable_id.clone(),
            vm_name: vm.name.clone(),
            target_node: vm.target_config.target_node.clone(),
            vmid: Some(vmid),
            commands: cmds,
            script: script_lines.join("\n"),
        });
    }

    let (network_interfaces_proposed, network_interfaces_diff) =
        build_network_interfaces_proposal(plan, current_interfaces, &mut warnings)?;

    // Phase 3: HA-Skript nur, wenn der Plan HA-/Regelangaben enthaelt (rueckwaertskompatibel).
    let ha_script = if plan.ha_policy.is_some() || !plan.placement_rules.is_empty() {
        let translation =
            crate::cluster::ha::translate_ha(plan, crate::cluster::ha::pve_major_from_plan(plan));
        warnings.extend(
            translation
                .diagnostics
                .iter()
                .filter(|d| d.severity != crate::models::DiagnosticSeverity::Info)
                .cloned(),
        );
        Some(crate::cluster::ha::render_ha_script(&translation))
    } else {
        None
    };

    Ok(GeneratedConfigs {
        vm_commands,
        network_interfaces_proposed,
        network_interfaces_diff,
        warnings,
        ha_script,
    })
}

fn build_vm_qm_commands(
    plan: &MigrationPlan,
    vm: &VmPlan,
    vmid: u32,
    warnings: &mut Vec<Diagnostic>,
) -> Result<Vec<String>, CoreError> {
    let mut cmds = Vec::new();
    let sockets = vm.cpu_sockets.unwrap_or(1).max(1);
    let cores = vm.cpu_cores_per_socket.unwrap_or(1).max(1);
    let mem_mib = vm
        .effective_memory_bytes()
        .map(|b| (b / (1024 * 1024)).max(256))
        .unwrap_or(2048);

    let ostype = match vm.guest_os_family {
        GuestOsFamily::Windows => "win11",
        GuestOsFamily::Linux => "l26",
        _ => "other",
    };

    let mut create_cmd = format!(
        "qm create {vmid} --name {} --sockets {sockets} --cores {cores} --memory {mem_mib} --cpu {} --machine {} --ostype {ostype} --scsihw virtio-scsi-single --onboot 0",
        posix_single_quote(&vm.name),
        posix_single_quote(&vm.target_config.cpu_model),
        posix_single_quote(&vm.target_config.machine_type),
    );

    let first_storage = vm.disks.first().and_then(|d| {
        vm.target_config
            .disk_overrides
            .iter()
            .find(|o| o.device_key == d.device_key)
            .map(|o| o.target_storage_id.as_str())
            .or_else(|| find_storage_mapping(plan, d).map(|m| m.target_storage_id.as_str()))
    });

    match vm.firmware {
        FirmwareType::Uefi => {
            create_cmd.push_str(" --bios ovmf");
            if let Some(st) = first_storage {
                validate_storage_id(st)?;
                let pre_enrolled = match vm.target_config.efi_policy {
                    EfiPolicy::PreserveUefiSecureBoot => 1,
                    EfiPolicy::PreserveUefiNoSecureBoot | EfiPolicy::None => 0,
                    EfiPolicy::ManualReview => 0,
                };
                create_cmd.push_str(&format!(
                    " --efidisk0 {}",
                    posix_single_quote(&format!(
                        "{st}:1,efitype=4m,pre-enrolled-keys={pre_enrolled}"
                    ))
                ));
            }
        }
        FirmwareType::Bios => {
            create_cmd.push_str(" --bios seabios");
        }
        FirmwareType::Unknown => {
            cmds.push(format!(
                "# ACHTUNG: Firmware fuer VM '{}' ist unbekannt - '--bios' manuell festlegen (seabios oder ovmf)",
                vm.name
            ));
        }
    }

    cmds.push(create_cmd);

    // Zweiphasige VirtIO-Aktivierung (Windows, `virtio_preinstalled_drivers`): Boot-Disk
    // zuerst an sata0, Dummy-Disk am virtio-scsi-Controller, danach Umzug nach scsi.
    let activation = vm
        .target_config
        .effective_virtio_activation(vm.guest_os_family);
    let mut activation_move: Option<(String, String, String)> = None;
    let mut used_scsi_slots: BTreeSet<u32> = BTreeSet::new();

    let mut first_boot_device: Option<String> = None;
    for (idx, disk) in vm.disks.iter().enumerate() {
        let ov = vm
            .target_config
            .disk_overrides
            .iter()
            .find(|o| o.device_key == disk.device_key);

        let (storage_id, format_opt, bus, slot) = if let Some(ov) = ov {
            (
                ov.target_storage_id.as_str(),
                ov.target_format,
                ov.target_bus,
                ov.target_slot.unwrap_or(idx as u32),
            )
        } else if let Some(mapping) = find_storage_mapping(plan, disk) {
            let default_bus = if vm.guest_os_family == GuestOsFamily::Windows
                && vm.target_config.guest_adaptation_policy
                    == GuestAdaptationPolicy::EmulatedFallback
            {
                TargetDiskBus::Sata
            } else {
                TargetDiskBus::Scsi
            };
            (
                mapping.target_storage_id.as_str(),
                mapping.target_format,
                default_bus,
                idx as u32,
            )
        } else {
            cmds.push(format!(
                "# HINWEIS: Disk '{}' hat noch kein Storage-Mapping",
                disk.device_key
            ));
            continue;
        };

        validate_storage_id(storage_id)?;
        let image_placeholder = format!("/var/lib/zerolog-migrate/staging/{vmid}-disk-{idx}.raw");
        let mut import_cmd = format!(
            "qm importdisk {vmid} {} {}",
            posix_single_quote(&image_placeholder),
            posix_single_quote(storage_id)
        );
        if let Some(fmt) = format_opt {
            import_cmd.push_str(&format!(" --format {}", posix_single_quote(fmt.as_str())));
        }
        cmds.push(import_cmd);

        let vol_spec = format!("{storage_id}:vm-{vmid}-disk-{idx}");
        let bus = if activation.is_some() && idx == 0 {
            TargetDiskBus::Scsi
        } else {
            bus
        };
        if bus == TargetDiskBus::Scsi {
            used_scsi_slots.insert(slot);
        }
        let mut dev_slot = format!("{}{slot}", bus.as_str());
        if activation.is_some() && idx == 0 {
            let final_dev = dev_slot.clone();
            dev_slot = "sata0".to_string();
            activation_move = Some((dev_slot.clone(), final_dev, vol_spec.clone()));
        }
        if first_boot_device.is_none() {
            first_boot_device = Some(dev_slot.clone());
        }
        cmds.push(format!(
            "qm set {vmid} --{dev_slot} {}",
            posix_single_quote(&vol_spec)
        ));
    }

    for (idx, nic) in vm.nics.iter().enumerate() {
        let ov = vm
            .target_config
            .nic_overrides
            .iter()
            .find(|o| o.device_key == nic.device_key);

        let (bridge, vlan_id, model) = if let Some(ov) = ov {
            (ov.target_bridge.as_str(), ov.target_vlan_id, ov.model)
        } else if let Some(mapping) = find_network_mapping(plan, nic) {
            let default_model = if vm.guest_os_family == GuestOsFamily::Windows
                && vm.target_config.guest_adaptation_policy
                    == GuestAdaptationPolicy::EmulatedFallback
            {
                TargetNicModel::E1000e
            } else {
                TargetNicModel::Virtio
            };
            let tag = match mapping.vlan_mode {
                VlanMode::Access => mapping.target_vlan_id.or(nic.vlan_id),
                _ => None,
            };
            (mapping.target_bridge.as_str(), tag, default_model)
        } else {
            cmds.push(format!(
                "# HINWEIS: NIC '{}' hat noch kein Netzwerk-Mapping",
                nic.device_key
            ));
            continue;
        };

        validate_bridge_name(bridge)?;
        if let Some(vlan) = vlan_id {
            if !(1..=4094).contains(&vlan) {
                return Err(CoreError::InvalidGeneratorInput {
                    field: "target_vlan_id".to_string(),
                    reason: format!("Ungueltige VLAN-ID {vlan} (erlaubt: 1..=4094)."),
                });
            }
        }

        let mut net_spec = model.as_str().to_string();
        if plan.execution_settings.mac_policy == MacPolicy::Preserve {
            if let Some(mac) = nic.mac_address.as_deref() {
                validate_mac(mac)?;
                net_spec.push('=');
                net_spec.push_str(&mac.to_ascii_uppercase());
            }
        }
        net_spec.push_str(&format!(",bridge={bridge}"));
        if let Some(vlan) = vlan_id {
            net_spec.push_str(&format!(",tag={vlan}"));
        }
        // Split-Brain-Schutz: Ziel-NIC initial getrennt halten
        net_spec.push_str(",link_down=1");

        cmds.push(format!(
            "qm set {vmid} --net{idx} {}",
            posix_single_quote(&net_spec)
        ));
    }

    if let (Some(settings), Some((sata_dev, final_dev, vol_spec))) =
        (activation.as_ref(), activation_move.as_ref())
    {
        // Phase 1 bootet von sata0; die geplante Boot-Reihenfolge gilt erst nach dem Umzug.
        cmds.push(format!(
            "qm set {vmid} --boot {}",
            posix_single_quote(&format!("order={sata_dev}"))
        ));
        let final_boot = vm
            .target_config
            .boot_order
            .first()
            .cloned()
            .unwrap_or_else(|| final_dev.clone());
        validate_simple_token(&final_boot, "boot_order")?;
        let storage_id = vol_spec.split(':').next().unwrap_or_default();
        let dummy_slot = (0..=30u32)
            .rev()
            .find(|s| !used_scsi_slots.contains(s))
            .unwrap_or(30);
        cmds.extend(virtio_activation_commands(
            vmid,
            settings,
            storage_id,
            dummy_slot,
            sata_dev,
            final_dev,
            vol_spec,
            &final_boot,
        ));
    } else if let Some(boot_dev) = vm
        .target_config
        .boot_order
        .first()
        .cloned()
        .or(first_boot_device)
    {
        validate_simple_token(&boot_dev, "boot_order")?;
        cmds.push(format!(
            "qm set {vmid} --boot {}",
            posix_single_quote(&format!("order={boot_dev}"))
        ));
    }

    if vm.has_iso_attached == Some(true) && vm.omit_iso_on_target {
        cmds.push(
            "# HINWEIS: Quell-ISO wird auf dem Ziel bewusst nicht eingebunden (Quelle bleibt unveraendert)."
                .to_string(),
        );
    }

    let _ = warnings;
    Ok(cmds)
}

/// `qm`-Sequenz der zweiphasigen VirtIO-Aktivierung (entspricht dem Runner-Ablauf).
#[allow(clippy::too_many_arguments)]
fn virtio_activation_commands(
    vmid: u32,
    settings: &crate::models::VirtioActivationSettings,
    storage_id: &str,
    dummy_slot: u32,
    sata_dev: &str,
    final_dev: &str,
    vol_spec: &str,
    final_boot: &str,
) -> Vec<String> {
    let poll_s = (settings.poll_interval_ms / 1000).max(1);
    let polls = settings.activation_timeout_seconds.div_ceil(poll_s);
    let shutdown_timeout = settings.shutdown_timeout_seconds.max(1);
    let mut cmds = vec![
        "# --- Windows-VirtIO-Aktivierung Phase 1: Treiber per PnP binden lassen ---".to_string(),
        "# Temporaere 1-GiB-Dummy-Disk an virtio-scsi-single (wird in Phase 2 wieder entfernt)"
            .to_string(),
        format!(
            "qm set {vmid} --scsi{dummy_slot} {}",
            posix_single_quote(&format!("{storage_id}:1"))
        ),
    ];
    if settings.guest_agent {
        cmds.push(format!(
            "qm set {vmid} --agent 1  # virtio-serial fuer qemu-ga, ohne Agent harmlos"
        ));
    }
    cmds.push(
        "# Isolierter Start: alle NICs bleiben link_down=1 bzw. am isolierten Testnetz".to_string(),
    );
    cmds.push(format!("qm start {vmid}"));
    cmds.push(format!(
        "# Agent-Ping bis {} s; danach {} s fuer PnP. Ohne Agent zeitbasiert weitere {} s warten.",
        settings.activation_timeout_seconds,
        settings.activation_settle_seconds,
        settings.activation_fallback_seconds
    ));
    cmds.push(format!(
        "ok=0; for i in $(seq 1 {polls}); do qm guest cmd {vmid} ping >/dev/null 2>&1 && ok=1 && break; sleep {poll_s}; done; if [ \"$ok\" = 1 ]; then sleep {}; else sleep {}; fi",
        settings.activation_settle_seconds, settings.activation_fallback_seconds
    ));
    cmds.push(
        "# --- Phase 2: ACPI-Shutdown (kein Hard-Stop), Boot-Disk nach scsi umhaengen ---"
            .to_string(),
    );
    cmds.push(format!(
        "qm shutdown {vmid} --timeout {shutdown_timeout} --forceStop 0"
    ));
    cmds.push(format!("qm wait {vmid} --timeout {shutdown_timeout}"));
    cmds.push(format!(
        "qm set {vmid} --{final_dev} {} --delete {sata_dev}",
        posix_single_quote(vol_spec)
    ));
    cmds.push(format!(
        "# Dummy-Disk abhaengen; das entstehende unusedN nur loeschen, wenn es das Dummy-Volume ist (qm config {vmid})"
    ));
    cmds.push(format!("qm set {vmid} --delete scsi{dummy_slot}"));
    cmds.push(format!(
        "# qm set {vmid} --delete unusedN   # N aus 'qm config {vmid}', Volume {storage_id}:vm-{vmid}-disk-<dummy>"
    ));
    cmds.push(format!(
        "qm set {vmid} --boot {}",
        posix_single_quote(&format!("order={final_boot}"))
    ));
    cmds
}

#[derive(Debug, Default)]
struct BridgeRequirement {
    needs_vlan_aware: bool,
    mtu: Option<u32>,
    source_names: BTreeSet<String>,
}

fn build_network_interfaces_proposal(
    plan: &MigrationPlan,
    current_interfaces: Option<&str>,
    warnings: &mut Vec<Diagnostic>,
) -> Result<(String, String), CoreError> {
    let target_nets: HashMap<&str, &TargetNetwork> = plan
        .target
        .networks
        .iter()
        .map(|n| (n.bridge.as_str(), n))
        .collect();

    let mut reqs: BTreeMap<String, BridgeRequirement> = BTreeMap::new();

    for mapping in &plan.network_mappings {
        validate_bridge_name(&mapping.target_bridge)?;
        if let Some(tn) = target_nets.get(mapping.target_bridge.as_str()) {
            if tn.is_management {
                warnings.push(diagnostics::warning(
                    MIG_NET_MANAGEMENT_BRIDGE,
                    mapping.target_bridge.clone(),
                    "generator",
                    format!(
                        "Management-Bridge '{}' wird im /etc/network/interfaces-Vorschlag bewusst nicht veraendert.",
                        mapping.target_bridge
                    ),
                    "Automatische Aenderungen an Management-Interfaces, IPs oder Bonds sind strikt gesperrt.",
                    "Fuer produktiven VM-Traffic eine separate Nicht-Management-Bridge verwenden.",
                ));
                continue;
            }
        }

        let entry = reqs.entry(mapping.target_bridge.clone()).or_default();
        if matches!(mapping.vlan_mode, VlanMode::Access | VlanMode::Trunk)
            || mapping.target_vlan_id.is_some()
        {
            entry.needs_vlan_aware = true;
        }
        if let Some(mtu) = mapping.mtu {
            entry.mtu = Some(entry.mtu.map(|m| m.max(mtu)).unwrap_or(mtu));
        }
        entry.source_names.insert(mapping.source_name.clone());
    }

    for vm in plan.vms.iter().filter(|v| v.selected) {
        for ov in &vm.target_config.nic_overrides {
            validate_bridge_name(&ov.target_bridge)?;
            if target_nets
                .get(ov.target_bridge.as_str())
                .map(|tn| tn.is_management)
                .unwrap_or(false)
            {
                continue;
            }
            let entry = reqs.entry(ov.target_bridge.clone()).or_default();
            if ov.target_vlan_id.is_some() {
                entry.needs_vlan_aware = true;
            }
            entry.source_names.insert(format!("vm:{}", vm.name));
        }
    }

    let current_text = current_interfaces.unwrap_or("");
    let existing_bridges = parse_existing_interfaces(current_text);

    let mut proposed_lines: Vec<String> = if current_text.is_empty() {
        vec![
            "# ZeroLog Migrate Vorschlag fuer /etc/network/interfaces".to_string(),
            "# Nur Nicht-Management-Bridges; bestehende Management-Interfaces bleiben unveraendert.".to_string(),
        ]
    } else {
        current_text.lines().map(String::from).collect()
    };

    for (bridge, req) in &reqs {
        if existing_bridges.contains(bridge) {
            continue;
        }
        if !proposed_lines.is_empty() && !proposed_lines.last().unwrap().is_empty() {
            proposed_lines.push(String::new());
        }
        let sources: Vec<&str> = req.source_names.iter().map(String::as_str).collect();
        proposed_lines.push(format!(
            "# ZeroLog Migrate: Gemappte Nicht-Management-Bridge fuer {}",
            sources.join(", ")
        ));
        proposed_lines.push(format!("auto {bridge}"));
        proposed_lines.push(format!("iface {bridge} inet manual"));
        proposed_lines.push("\tbridge-ports none".to_string());
        proposed_lines.push("\tbridge-stp off".to_string());
        proposed_lines.push("\tbridge-fd 0".to_string());
        if req.needs_vlan_aware {
            proposed_lines.push("\tbridge-vlan-aware yes".to_string());
            proposed_lines.push("\tbridge-vids 2-4094".to_string());
        }
        if let Some(mtu) = req.mtu {
            proposed_lines.push(format!("\tmtu {mtu}"));
        }
    }

    let mut proposed = proposed_lines.join("\n");
    if !proposed.is_empty() {
        proposed.push('\n');
    }

    let diff = unified_diff(
        current_text,
        &proposed,
        "/etc/network/interfaces (aktuell)",
        "/etc/network/interfaces (vorschlag)",
    );

    Ok((proposed, diff))
}

fn parse_existing_interfaces(text: &str) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("iface ") {
            if let Some(name) = rest.split_whitespace().next() {
                set.insert(name.to_string());
            }
        }
    }
    set
}

/// Deterministischer zeilenbasierter Unified Diff (ohne externe Abhaengigkeiten).
pub fn unified_diff(old_text: &str, new_text: &str, old_label: &str, new_label: &str) -> String {
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();

    if old_lines == new_lines {
        return String::new();
    }

    // LCS-Tabelle fuer exakten Diff
    let m = old_lines.len();
    let n = new_lines.len();
    let mut dp = vec![vec![0usize; n + 1]; m + 1];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            if old_lines[i] == new_lines[j] {
                dp[i][j] = dp[i + 1][j + 1] + 1;
            } else {
                dp[i][j] = dp[i + 1][j].max(dp[i][j + 1]);
            }
        }
    }

    let mut ops: Vec<(char, &str)> = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < m && j < n {
        if old_lines[i] == new_lines[j] {
            ops.push((' ', old_lines[i]));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            ops.push(('-', old_lines[i]));
            i += 1;
        } else {
            ops.push(('+', new_lines[j]));
            j += 1;
        }
    }
    while i < m {
        ops.push(('-', old_lines[i]));
        i += 1;
    }
    while j < n {
        ops.push(('+', new_lines[j]));
        j += 1;
    }

    let mut out = String::new();
    out.push_str(&format!("--- {old_label}\n"));
    out.push_str(&format!("+++ {new_label}\n"));
    out.push_str(&format!(
        "@@ -{},{} +{},{} @@\n",
        if m == 0 { 0 } else { 1 },
        m,
        if n == 0 { 0 } else { 1 },
        n
    ));
    for (prefix, line) in ops {
        out.push(prefix);
        out.push_str(line);
        out.push('\n');
    }
    out
}
