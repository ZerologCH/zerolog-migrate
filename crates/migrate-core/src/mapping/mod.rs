use std::collections::{BTreeMap, HashSet};

use crate::diagnostics::{self, MIG_NET_AUTOMAP_AMBIGUOUS, MIG_STOR_AUTOMAP_AMBIGUOUS};
use crate::models::{
    Diagnostic, DiskFormat, MigrationPlan, NetworkMapping, StorageMapping, TargetNetwork,
    TargetStorage, TargetStorageType, VlanMode,
};
use crate::plan::compute_plan_digest;

/// Prueft, ob eine Storage-ID laut Allowlist/Denylist zulaessig ist.
pub fn is_storage_allowed(plan: &MigrationPlan, storage_id: &str) -> bool {
    if plan
        .target
        .storage_denylist
        .iter()
        .any(|d| d.eq_ignore_ascii_case(storage_id))
    {
        return false;
    }
    if !plan.target.storage_allowlist.is_empty()
        && !plan
            .target
            .storage_allowlist
            .iter()
            .any(|a| a.eq_ignore_ascii_case(storage_id))
    {
        return false;
    }
    true
}

/// Fuehrt automatisches Mapping fuer Netzwerke und Datastores ausschliesslich
/// bei eindeutigen, validierten Treffern durch.
/// Management-Bridges (`is_management == true`) und gesperrte Storages werden
/// niemals automatisch ausgewaehlt.
pub fn auto_map_plan(plan: &mut MigrationPlan) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    auto_map_networks(plan, &mut diags);
    auto_map_storages(plan, &mut diags);
    plan.plan_digest = Some(compute_plan_digest(plan));
    diags
}

#[derive(Debug, Clone)]
struct SourceNetworkCandidate {
    id: String,
    name: String,
    vlan_mode: VlanMode,
    vlan_id: Option<u16>,
}

fn auto_map_networks(plan: &mut MigrationPlan, diags: &mut Vec<Diagnostic>) {
    let existing_ids: HashSet<String> = plan
        .network_mappings
        .iter()
        .map(|m| m.source_network_id.to_ascii_lowercase())
        .collect();

    let mut sources: BTreeMap<String, SourceNetworkCandidate> = BTreeMap::new();
    for vm in plan.vms.iter().filter(|v| v.selected) {
        for nic in &vm.nics {
            let Some(net_id) = nic
                .network_id
                .as_ref()
                .or(nic.network_name.as_ref())
                .filter(|s| !s.trim().is_empty())
            else {
                continue;
            };
            let key = net_id.to_ascii_lowercase();
            if existing_ids.contains(&key) {
                continue;
            }
            sources
                .entry(key)
                .or_insert_with(|| SourceNetworkCandidate {
                    id: net_id.clone(),
                    name: nic.network_name.clone().unwrap_or_else(|| net_id.clone()),
                    vlan_mode: nic.vlan_mode,
                    vlan_id: nic.vlan_id,
                });
        }
    }

    let non_mgmt_targets: Vec<&TargetNetwork> = plan
        .target
        .networks
        .iter()
        .filter(|n| !n.is_management)
        .collect();

    for src in sources.values() {
        let needs_vlan_aware = matches!(src.vlan_mode, VlanMode::Access | VlanMode::Trunk);
        let compatible: Vec<&TargetNetwork> = non_mgmt_targets
            .iter()
            .copied()
            .filter(|t| !needs_vlan_aware || t.vlan_aware == Some(true))
            .collect();

        // 1. Eindeutiger exakter Name/Bridge/SDN-Zone Treffer
        let exact_matches: Vec<&TargetNetwork> = compatible
            .iter()
            .copied()
            .filter(|t| {
                t.bridge.eq_ignore_ascii_case(&src.name)
                    || t.bridge.eq_ignore_ascii_case(&src.id)
                    || t.sdn_zone
                        .as_deref()
                        .map(|z| {
                            z.eq_ignore_ascii_case(&src.name) || z.eq_ignore_ascii_case(&src.id)
                        })
                        .unwrap_or(false)
            })
            .collect();

        let chosen: Option<(&TargetNetwork, String)> = if exact_matches.len() == 1 {
            let t = exact_matches[0];
            Some((
                t,
                format!(
                    "Eindeutiger Namensabgleich zwischen Quellnetz '{}' und Nicht-Management-Bridge '{}'.",
                    src.name, t.bridge
                ),
            ))
        } else if compatible.len() == 1 {
            let t = compatible[0];
            let vlan_note = if needs_vlan_aware {
                " mit aktivierter VLAN-Faehigkeit"
            } else {
                ""
            };
            Some((
                t,
                format!(
                    "Einzige geeignete Nicht-Management-Bridge '{}'{} im Zielcluster fuer Quellnetz '{}'.",
                    t.bridge, vlan_note, src.name
                ),
            ))
        } else {
            None
        };

        if let Some((target, justification)) = chosen {
            plan.network_mappings.push(NetworkMapping {
                source_network_id: src.id.clone(),
                source_name: src.name.clone(),
                target_bridge: target.bridge.clone(),
                target_sdn_zone: target.sdn_zone.clone(),
                vlan_mode: src.vlan_mode,
                target_vlan_id: match src.vlan_mode {
                    VlanMode::Access => src.vlan_id,
                    _ => None,
                },
                mtu: target.mtu,
                auto_mapped: true,
                justification: Some(justification),
            });
        } else {
            let reason = if compatible.is_empty() {
                "Keine geeignete Nicht-Management-Bridge mit passender VLAN-Unterstuetzung im Zielcluster gefunden."
            } else {
                "Mehrere geeignete Ziel-Bridges vorhanden und kein eindeutiger Namensabgleich moeglich."
            };
            diags.push(diagnostics::warning(
                MIG_NET_AUTOMAP_AMBIGUOUS,
                src.id.clone(),
                "network",
                format!(
                    "Quellnetz '{}' konnte nicht eindeutig automatisch zugeordnet werden.",
                    src.name
                ),
                reason,
                "Ziel-Bridge und VLAN-Modus im Netzwerk-Mapping manuell festlegen (Management-Bridge vermeiden).",
            ));
        }
    }
}

fn auto_map_storages(plan: &mut MigrationPlan, diags: &mut Vec<Diagnostic>) {
    let existing_ids: HashSet<String> = plan
        .storage_mappings
        .iter()
        .map(|m| m.source_datastore_id.to_ascii_lowercase())
        .collect();

    let mut sources: BTreeMap<String, (String, String)> = BTreeMap::new();
    for vm in plan.vms.iter().filter(|v| v.selected) {
        for disk in &vm.disks {
            let Some(ds_id) = disk
                .datastore_id
                .as_ref()
                .or(disk.datastore_name.as_ref())
                .filter(|s| !s.trim().is_empty())
            else {
                continue;
            };
            let key = ds_id.to_ascii_lowercase();
            if existing_ids.contains(&key) {
                continue;
            }
            let ds_name = disk.datastore_name.clone().unwrap_or_else(|| ds_id.clone());
            sources.entry(key).or_insert((ds_id.clone(), ds_name));
        }
    }

    let eligible_storages: Vec<&TargetStorage> = plan
        .target
        .storages
        .iter()
        .filter(|s| {
            is_storage_allowed(plan, &s.storage_id)
                && s.storage_type != TargetStorageType::Pbs
                && s.content_types
                    .iter()
                    .any(|ct| ct.eq_ignore_ascii_case("images"))
        })
        .collect();

    for (src_id, src_name) in sources.values() {
        let exact_matches: Vec<&TargetStorage> = eligible_storages
            .iter()
            .copied()
            .filter(|t| {
                t.storage_id.eq_ignore_ascii_case(src_name)
                    || t.storage_id.eq_ignore_ascii_case(src_id)
            })
            .collect();

        let chosen: Option<(&TargetStorage, String)> = if exact_matches.len() == 1 {
            let t = exact_matches[0];
            Some((
                t,
                format!(
                    "Eindeutiger Namensabgleich zwischen Datastore '{}' und freigegebenem Ziel-Storage '{}' (Content: images).",
                    src_name, t.storage_id
                ),
            ))
        } else if eligible_storages.len() == 1 {
            let t = eligible_storages[0];
            Some((
                t,
                format!(
                    "Einziger freigegebener und VM-Image-faehiger Ziel-Storage '{}' im Cluster fuer Datastore '{}'.",
                    t.storage_id, src_name
                ),
            ))
        } else {
            None
        };

        if let Some((target, justification)) = chosen {
            let target_format = pick_preferred_disk_format(target);
            plan.storage_mappings.push(StorageMapping {
                source_datastore_id: src_id.clone(),
                source_name: src_name.clone(),
                target_storage_id: target.storage_id.clone(),
                target_format,
                staging_storage_id: None,
                auto_mapped: true,
                justification: Some(justification),
            });
        } else {
            let reason = if eligible_storages.is_empty() {
                "Kein freigegebener Ziel-Storage mit Content-Typ 'images' ausserhalb der Denylist vorhanden."
            } else {
                "Mehrere freigegebene Ziel-Storages vorhanden und kein eindeutiger Namensabgleich moeglich."
            };
            diags.push(diagnostics::warning(
                MIG_STOR_AUTOMAP_AMBIGUOUS,
                src_id.clone(),
                "storage",
                format!(
                    "Quell-Datastore '{}' konnte nicht eindeutig automatisch zugeordnet werden.",
                    src_name
                ),
                reason,
                "Ziel-Storage und Disk-Format im Storage-Mapping manuell festlegen.",
            ));
        }
    }
}

fn pick_preferred_disk_format(storage: &TargetStorage) -> Option<DiskFormat> {
    let has_raw = storage
        .supported_formats
        .iter()
        .any(|f| f.eq_ignore_ascii_case("raw"));
    let has_qcow2 = storage
        .supported_formats
        .iter()
        .any(|f| f.eq_ignore_ascii_case("qcow2"));

    match storage.storage_type {
        TargetStorageType::Dir | TargetStorageType::Nfs | TargetStorageType::Cifs => {
            if has_qcow2 {
                Some(DiskFormat::Qcow2)
            } else if has_raw {
                Some(DiskFormat::Raw)
            } else {
                None
            }
        }
        TargetStorageType::Lvmthin | TargetStorageType::Zfspool | TargetStorageType::Rbd => {
            if has_raw {
                Some(DiskFormat::Raw)
            } else if has_qcow2 {
                Some(DiskFormat::Qcow2)
            } else {
                None
            }
        }
        _ => {
            if has_raw {
                Some(DiskFormat::Raw)
            } else if has_qcow2 {
                Some(DiskFormat::Qcow2)
            } else {
                None
            }
        }
    }
}
