//! vSphere HA/DRS -> Proxmox HA Uebersetzung.
//!
//! PVE >= 9 kennt native HA-Regeln (`node-affinity`, `resource-affinity`). PVE 7/8
//! bieten nur HA-Gruppen; negative VM-VM-Affinity laesst sich dort nicht erzwingen und
//! wird auf die Anfangsplatzierung (bevorzugter Node je Mitglied) abgebildet.

use std::collections::{BTreeMap, BTreeSet};

use super::placement::resolve_rule_nodes;
use super::{
    HaAffinity, HaGroupSpec, HaIsolationResponse, HaResourceSpec, HaRestartPriority, HaRuleSpec,
    HaRuleType, HaTranslation, HaTranslationMode, PlacementRule, PlacementRuleKind, PveHaState,
    RuleEnforcement,
};
use crate::diagnostics::{
    self, MIG_HA_GROUP_CONFLICT, MIG_HA_HOST_ANTI_AS_AFFINITY, MIG_HA_HOST_UNMAPPED,
    MIG_HA_ISOLATION_RESPONSE, MIG_HA_NEG_AFFINITY_DEGRADED, MIG_HA_NO_VMID,
    MIG_HA_RESTART_PRIORITY, MIG_HA_RULE_UNKNOWN_VM, MIG_HA_VM_DISABLED,
};
use crate::generators::posix_single_quote;
use crate::models::{Diagnostic, MigrationPlan, VmPlan};

/// Ermittelt die PVE-Hauptversion des Ziels aus `target.pve_version` (Fallback 8).
pub fn pve_major_from_plan(plan: &MigrationPlan) -> u32 {
    plan.target
        .pve_version
        .as_deref()
        .and_then(|v| v.trim().split('.').next())
        .and_then(|m| m.trim().parse::<u32>().ok())
        .unwrap_or(8)
}

fn priority_label(p: HaRestartPriority) -> &'static str {
    match p {
        HaRestartPriority::Disabled => "disabled",
        HaRestartPriority::Lowest => "lowest",
        HaRestartPriority::Low => "low",
        HaRestartPriority::Medium => "medium",
        HaRestartPriority::High => "high",
        HaRestartPriority::Highest => "highest",
        HaRestartPriority::ClusterDefault => "cluster-default",
    }
}

fn isolation_label(i: HaIsolationResponse) -> &'static str {
    match i {
        HaIsolationResponse::None => "none",
        HaIsolationResponse::PowerOff => "power-off",
        HaIsolationResponse::Shutdown => "shutdown",
        HaIsolationResponse::ClusterDefault => "cluster-default",
    }
}

fn state_label(s: PveHaState) -> &'static str {
    match s {
        PveHaState::Started => "started",
        PveHaState::Stopped => "stopped",
        PveHaState::Ignored => "ignored",
    }
}

/// Bezeichner (Gruppen-, Regel-, Node-Namen) nur unveraendert in die Shell geben,
/// wenn sie unkritisch sind; sonst quoten.
fn shq(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b','))
    {
        s.to_string()
    } else {
        posix_single_quote(s)
    }
}

/// Erzeugt einen eindeutigen PVE-konformen Regelnamen `zlm-<rule_id>`
/// (`[a-z0-9-]`, maximal 40 Zeichen).
fn rule_name(rule_id: &str, used: &mut BTreeSet<String>) -> String {
    let mut slug = String::new();
    let mut last_dash = true;
    for c in rule_id.chars().flat_map(|c| c.to_lowercase()) {
        if c.is_ascii_alphanumeric() {
            slug.push(c);
            last_dash = false;
        } else if !last_dash {
            slug.push('-');
            last_dash = true;
        }
    }
    let slug = slug.trim_matches('-').to_string();
    let base_full = if slug.is_empty() {
        "zlm-rule".to_string()
    } else {
        format!("zlm-{slug}")
    };
    let cut = |s: &str, max: usize| -> String {
        let t: String = s.chars().take(max).collect();
        t.trim_end_matches('-').to_string()
    };
    let base = cut(&base_full, 40);
    if used.insert(base.clone()) {
        return base;
    }
    let mut n = 2u32;
    loop {
        let suffix = format!("-{n}");
        let cand = format!("{}{}", cut(&base_full, 40 - suffix.len()), suffix);
        if used.insert(cand.clone()) {
            return cand;
        }
        n += 1;
    }
}

fn nodes_arg(nodes: &[(String, u32)]) -> String {
    nodes
        .iter()
        .map(|(n, p)| format!("{n}:{p}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// Uebersetzt `plan.ha_policy`, `plan.placement_rules` und `vm.ha` fuer die Ziel-PVE-Hauptversion.
pub fn translate_ha(plan: &MigrationPlan, pve_major: u32) -> HaTranslation {
    let policy = plan.ha_policy.clone().unwrap_or_default();
    let mode = if pve_major >= 9 {
        HaTranslationMode::NativeRules
    } else {
        HaTranslationMode::Groups
    };
    let mut diags: Vec<Diagnostic> = Vec::new();

    // Bekannte Ziel-Nodes (sortiert).
    let mut known_nodes: BTreeSet<String> = BTreeSet::new();
    if let Some(c) = &plan.cluster_placement {
        known_nodes.extend(c.nodes.iter().map(|n| n.name.clone()));
    }
    if known_nodes.is_empty() {
        known_nodes.extend(plan.target.nodes.iter().map(|n| n.name.clone()));
    }
    let known_nodes: Vec<String> = known_nodes.into_iter().collect();

    let mut vms: Vec<&VmPlan> = plan.vms.iter().filter(|v| v.selected).collect();
    vms.sort_by(|a, b| a.stable_id.cmp(&b.stable_id));
    let by_id: BTreeMap<&str, &VmPlan> = vms.iter().map(|v| (v.stable_id.as_str(), *v)).collect();

    // --- Ressourcen ---
    let mut resources: Vec<HaResourceSpec> = Vec::new();
    let mut explicit_prio_vms = 0usize;
    let mut isolation_seen =
        policy.source_default_isolation_response != HaIsolationResponse::ClusterDefault;
    let mut no_vmid: Vec<&VmPlan> = Vec::new();
    if policy.translate_to_pve_ha {
        for vm in &vms {
            let vm_prio = vm
                .ha
                .as_ref()
                .map(|h| h.restart_priority)
                .unwrap_or(HaRestartPriority::ClusterDefault);
            let iso = vm
                .ha
                .as_ref()
                .map(|h| h.isolation_response)
                .unwrap_or(HaIsolationResponse::ClusterDefault);
            if vm_prio == HaRestartPriority::Disabled {
                diags.push(diagnostics::info(
                    MIG_HA_VM_DISABLED,
                    vm.stable_id.clone(),
                    "vm",
                    format!(
                        "VM '{}' hat vSphere HA deaktiviert und erhaelt keine PVE-HA-Ressource.",
                        vm.name
                    ),
                    "Restart-Prioritaet der VM ist 'Disabled'.",
                    "Falls HA doch gewuenscht ist, die Prioritaet in der Quelle oder im Plan aendern.",
                ));
                continue;
            }
            let explicit = vm_prio != HaRestartPriority::ClusterDefault;
            if policy.source_ha_enabled == Some(false) && !explicit {
                continue;
            }
            if iso != HaIsolationResponse::ClusterDefault {
                isolation_seen = true;
            }
            let Some(vmid) = vm.target_config.vmid else {
                no_vmid.push(vm);
                continue;
            };
            let eff_prio = if explicit {
                explicit_prio_vms += 1;
                vm_prio
            } else {
                policy.source_default_restart_priority
            };
            let eff_iso = if iso == HaIsolationResponse::ClusterDefault {
                policy.source_default_isolation_response
            } else {
                iso
            };
            resources.push(HaResourceSpec {
                sid: format!("vm:{vmid}"),
                vm_stable_id: vm.stable_id.clone(),
                state: policy.pve_ha_state,
                group: None,
                max_restart: policy.max_restart,
                max_relocate: policy.max_relocate,
                comment: format!(
                    "ZeroLog Migrate: {}; vSphere restart-priority={}, isolation={}",
                    vm.name,
                    priority_label(eff_prio),
                    isolation_label(eff_iso)
                ),
            });
        }
    }
    resources.sort_by(|a, b| {
        let ka: u32 = a.sid[3..].parse().unwrap_or(0);
        let kb: u32 = b.sid[3..].parse().unwrap_or(0);
        ka.cmp(&kb).then_with(|| a.sid.cmp(&b.sid))
    });
    resources.dedup_by(|a, b| a.sid == b.sid);

    for vm in &no_vmid {
        diags.push(diagnostics::warning(
            MIG_HA_NO_VMID,
            vm.stable_id.clone(),
            "vm",
            format!(
                "VM '{}' hat keine Ziel-VMID; die HA-Ressource kann nicht erzeugt werden.",
                vm.name
            ),
            "PVE-HA-Ressourcen werden ueber 'vm:<vmid>' adressiert.",
            "Ziel-VMID zuweisen und die HA-Uebersetzung wiederholen.",
        ));
    }
    if explicit_prio_vms > 0
        || policy.source_default_restart_priority != HaRestartPriority::ClusterDefault
    {
        diags.push(diagnostics::info(
            MIG_HA_RESTART_PRIORITY,
            plan.plan_id.clone(),
            "plan",
            "vSphere-Restart-Prioritaeten haben kein PVE-Aequivalent; sie stehen nur im Kommentar der HA-Ressource.",
            "Proxmox HA startet Ressourcen ohne Prioritaetsstufen neu (Reihenfolge ueber Start-Order der VMs).",
            "Start-Reihenfolge ueber 'start_order' bzw. Abhaengigkeiten im Plan abbilden.",
        ));
    }
    if isolation_seen && !resources.is_empty() {
        diags.push(diagnostics::info(
            MIG_HA_ISOLATION_RESPONSE,
            plan.plan_id.clone(),
            "plan",
            "vSphere-Isolation-Response entfaellt: Proxmox fenced isolierte Nodes immer per Watchdog.",
            "Proxmox HA kennt keine konfigurierbare Isolationsreaktion pro VM.",
            "Hardware- oder Software-Watchdog auf allen Nodes pruefen.",
        ));
    }

    let res_by_stable: BTreeMap<String, usize> = resources
        .iter()
        .enumerate()
        .map(|(i, r)| (r.vm_stable_id.clone(), i))
        .collect();

    // --- Regeln ---
    let mut rules_src: Vec<&PlacementRule> =
        plan.placement_rules.iter().filter(|r| r.enabled).collect();
    rules_src.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));

    let mut used_names: BTreeSet<String> = BTreeSet::new();
    let mut rules_out: Vec<HaRuleSpec> = Vec::new();
    let mut groups_out: Vec<HaGroupSpec> = Vec::new();
    let mut vm_group: BTreeMap<String, String> = BTreeMap::new();

    for r in rules_src {
        // Mitglieder mit HA-Ressource bestimmen.
        let mut members: Vec<(&VmPlan, String)> = Vec::new();
        let mut unknown: Vec<&str> = Vec::new();
        for id in &r.vm_ids {
            match by_id.get(id.as_str()) {
                Some(vm) => {
                    if res_by_stable.contains_key(&vm.stable_id) {
                        if let Some(vmid) = vm.target_config.vmid {
                            if !members.iter().any(|(_, s)| *s == format!("vm:{vmid}")) {
                                members.push((vm, format!("vm:{vmid}")));
                            }
                        }
                    }
                }
                None => unknown.push(id),
            }
        }
        if !unknown.is_empty() {
            diags.push(diagnostics::warning(
                MIG_HA_RULE_UNKNOWN_VM,
                r.rule_id.clone(),
                "rule",
                format!(
                    "Regel '{}' verweist auf unbekannte oder nicht ausgewaehlte VMs: {}.",
                    r.name,
                    unknown.join(", ")
                ),
                "Die VM-IDs sind nicht im Plan vorhanden oder nicht fuer die Migration ausgewaehlt.",
                "Regel anpassen; die IDs werden ignoriert.",
            ));
        }
        if members.is_empty() {
            continue;
        }
        let must = r.enforcement == RuleEnforcement::Must;
        let sids: Vec<String> = members.iter().map(|(_, s)| s.clone()).collect();

        match r.kind {
            PlacementRuleKind::VmVmAntiAffinity | PlacementRuleKind::VmVmAffinity => {
                if sids.len() < 2 {
                    continue;
                }
                let negative = r.kind == PlacementRuleKind::VmVmAntiAffinity;
                match mode {
                    HaTranslationMode::NativeRules => {
                        let name = rule_name(&r.rule_id, &mut used_names);
                        rules_out.push(HaRuleSpec {
                            rule: name,
                            rule_type: HaRuleType::ResourceAffinity,
                            resources: sids,
                            nodes: Vec::new(),
                            strict: false,
                            affinity: Some(if negative {
                                HaAffinity::Negative
                            } else {
                                HaAffinity::Positive
                            }),
                            comment: format!("ZeroLog Migrate: {} ({})", r.name, r.rule_id),
                            source_rule_id: r.rule_id.clone(),
                        });
                    }
                    HaTranslationMode::Groups => {
                        if negative {
                            diags.push(diagnostics::warning(
                                MIG_HA_NEG_AFFINITY_DEGRADED,
                                r.rule_id.clone(),
                                "rule",
                                format!(
                                    "Anti-Affinity '{}' ist auf PVE {pve_major} nur als Anfangsplatzierung umsetzbar: nach einem Failover koennen die VMs wieder auf demselben Node landen.",
                                    r.name
                                ),
                                "Proxmox VE 7/8 kennt keine negative VM-VM-Affinity fuer HA; HA-Gruppen bevorzugen nur Nodes.",
                                "Auf Proxmox VE 9 (HA-Regeln) aktualisieren oder die Platzierung nach Failovers manuell pruefen.",
                            ));
                            for (vm, sid) in &members {
                                let gname_base = format!("{}-{}", r.rule_id, &sid[3..]);
                                if let Some(existing) = vm_group.get(&vm.stable_id) {
                                    diags.push(group_conflict(r, vm, existing));
                                    continue;
                                }
                                let gname = rule_name(&gname_base, &mut used_names);
                                let pref = vm.target_config.target_node.clone();
                                groups_out.push(HaGroupSpec {
                                    group: gname.clone(),
                                    nodes: preferred_nodes(&known_nodes, pref.as_deref()),
                                    restricted: false,
                                    nofailback: false,
                                    comment: format!(
                                        "ZeroLog Migrate: Anti-Affinity {} fuer {}",
                                        r.name, vm.name
                                    ),
                                });
                                vm_group.insert(vm.stable_id.clone(), gname);
                            }
                        } else {
                            let free: Vec<&(&VmPlan, String)> = members
                                .iter()
                                .filter(|(vm, _)| {
                                    if let Some(existing) = vm_group.get(&vm.stable_id) {
                                        diags.push(group_conflict(r, vm, existing));
                                        false
                                    } else {
                                        true
                                    }
                                })
                                .collect();
                            if free.is_empty() {
                                continue;
                            }
                            let pref = members
                                .iter()
                                .find_map(|(vm, _)| vm.target_config.target_node.clone());
                            let gname = rule_name(&r.rule_id, &mut used_names);
                            groups_out.push(HaGroupSpec {
                                group: gname.clone(),
                                nodes: preferred_nodes(&known_nodes, pref.as_deref()),
                                restricted: false,
                                nofailback: false,
                                comment: format!("ZeroLog Migrate: Affinity {}", r.name),
                            });
                            for (vm, _) in free {
                                vm_group.insert(vm.stable_id.clone(), gname.clone());
                            }
                        }
                    }
                }
            }
            PlacementRuleKind::VmHostAffinity | PlacementRuleKind::VmHostAntiAffinity => {
                let resolved = resolve_rule_nodes(plan, r);
                for h in &resolved.unmapped_hosts {
                    diags.push(diagnostics::warning(
                        MIG_HA_HOST_UNMAPPED,
                        r.rule_id.clone(),
                        "rule",
                        format!(
                            "Quell-Host '{h}' der Regel '{}' hat kein Ziel-Node-Mapping und wird uebersprungen.",
                            r.name
                        ),
                        "In der HA-Richtlinie fehlt ein Eintrag in 'host_mapping'.",
                        "Host-Mapping fuer den Quell-Host ergaenzen.",
                    ));
                }
                if resolved.nodes.is_empty() {
                    continue;
                }
                let affinity = r.kind == PlacementRuleKind::VmHostAffinity;
                let nodes: Vec<String> = if affinity {
                    resolved.nodes.clone()
                } else {
                    let others: Vec<String> = known_nodes
                        .iter()
                        .filter(|n| !resolved.nodes.contains(n))
                        .cloned()
                        .collect();
                    if others.is_empty() {
                        diags.push(diagnostics::warning(
                            MIG_HA_HOST_UNMAPPED,
                            r.rule_id.clone(),
                            "rule",
                            format!(
                                "Regel '{}' (Host-Anti-Affinity) kann nicht umgesetzt werden: es sind keine weiteren Ziel-Nodes bekannt.",
                                r.name
                            ),
                            "PVE-HA kennt keine Ausschluss-Regel; sie wird als Affinity auf die uebrigen Nodes ausgedrueckt.",
                            "Ziel-Nodes im Cluster-Planer oder Zielcluster erfassen.",
                        ));
                        continue;
                    }
                    diags.push(diagnostics::info(
                        MIG_HA_HOST_ANTI_AS_AFFINITY,
                        r.rule_id.clone(),
                        "rule",
                        format!(
                            "Host-Anti-Affinity '{}' wird als Node-Affinity auf die uebrigen Nodes ({}) umgesetzt.",
                            r.name,
                            others.join(", ")
                        ),
                        "Proxmox HA hat keine Ausschluss-Regel fuer Nodes.",
                        "Beim Hinzufuegen neuer Nodes die Regel anpassen.",
                    ));
                    others
                };
                let node_prios: Vec<(String, u32)> = nodes.into_iter().map(|n| (n, 1)).collect();
                match mode {
                    HaTranslationMode::NativeRules => {
                        let name = rule_name(&r.rule_id, &mut used_names);
                        rules_out.push(HaRuleSpec {
                            rule: name,
                            rule_type: HaRuleType::NodeAffinity,
                            resources: sids,
                            nodes: node_prios,
                            strict: must,
                            affinity: None,
                            comment: format!("ZeroLog Migrate: {} ({})", r.name, r.rule_id),
                            source_rule_id: r.rule_id.clone(),
                        });
                    }
                    HaTranslationMode::Groups => {
                        let free: Vec<&VmPlan> = members
                            .iter()
                            .filter_map(|(vm, _)| {
                                if let Some(existing) = vm_group.get(&vm.stable_id) {
                                    diags.push(group_conflict(r, vm, existing));
                                    None
                                } else {
                                    Some(*vm)
                                }
                            })
                            .collect();
                        if free.is_empty() {
                            continue;
                        }
                        let gname = rule_name(&r.rule_id, &mut used_names);
                        groups_out.push(HaGroupSpec {
                            group: gname.clone(),
                            nodes: node_prios,
                            restricted: must,
                            nofailback: false,
                            comment: format!("ZeroLog Migrate: {} ({})", r.name, r.rule_id),
                        });
                        for vm in free {
                            vm_group.insert(vm.stable_id.clone(), gname.clone());
                        }
                    }
                }
            }
        }
    }

    for res in &mut resources {
        if let Some(g) = vm_group.get(&res.vm_stable_id) {
            res.group = Some(g.clone());
        }
    }

    // --- Befehle ---
    let mut commands: Vec<String> = Vec::new();
    for g in &groups_out {
        commands.push(format!(
            "ha-manager groupadd {} --nodes \"{}\" --restricted {} --nofailback {}",
            shq(&g.group),
            nodes_arg(&g.nodes),
            u8::from(g.restricted),
            u8::from(g.nofailback)
        ));
    }
    for res in &resources {
        let mut line = format!(
            "ha-manager add {} --state {} --max_restart {} --max_relocate {}",
            res.sid,
            state_label(res.state),
            res.max_restart,
            res.max_relocate
        );
        if let Some(g) = &res.group {
            line.push_str(&format!(" --group {}", shq(g)));
        }
        commands.push(line);
    }
    for r in &rules_out {
        let res_list = r.resources.join(",");
        match r.rule_type {
            HaRuleType::ResourceAffinity => commands.push(format!(
                "ha-manager rules add resource-affinity {} --resources {} --affinity {}",
                shq(&r.rule),
                res_list,
                if r.affinity == Some(HaAffinity::Negative) {
                    "negative"
                } else {
                    "positive"
                }
            )),
            HaRuleType::NodeAffinity => commands.push(format!(
                "ha-manager rules add node-affinity {} --resources {} --nodes {} --strict {}",
                shq(&r.rule),
                res_list,
                shq(&nodes_arg(&r.nodes)),
                u8::from(r.strict)
            )),
        }
    }

    HaTranslation {
        pve_major,
        mode,
        resources,
        groups: groups_out,
        rules: rules_out,
        commands,
        diagnostics: diags,
    }
}

fn group_conflict(rule: &PlacementRule, vm: &VmPlan, existing: &str) -> Diagnostic {
    diagnostics::warning(
        MIG_HA_GROUP_CONFLICT,
        rule.rule_id.clone(),
        "rule",
        format!(
            "VM '{}' ist bereits in HA-Gruppe '{existing}'; Regel '{}' wird fuer diese VM nicht als Gruppe umgesetzt.",
            vm.name, rule.name
        ),
        "Proxmox VE 7/8 erlaubt pro HA-Ressource nur eine HA-Gruppe; die Regel mit der kleineren Regel-ID gewinnt.",
        "Regeln zusammenfassen oder auf Proxmox VE 9 (HA-Regeln) wechseln.",
    )
}

/// Bevorzugter Node mit Prioritaet 2, alle anderen bekannten Nodes mit 1.
fn preferred_nodes(known: &[String], preferred: Option<&str>) -> Vec<(String, u32)> {
    let mut out: Vec<(String, u32)> = known
        .iter()
        .map(|n| (n.clone(), if Some(n.as_str()) == preferred { 2 } else { 1 }))
        .collect();
    if let Some(p) = preferred {
        if !known.iter().any(|n| n == p) {
            out.push((p.to_string(), 2));
            out.sort_by(|a, b| a.0.cmp(&b.0));
        }
    }
    out
}

/// Rendert die Uebersetzung als kommentierte Shell-Vorschau (wird nie ausgefuehrt).
pub fn render_ha_script(t: &HaTranslation) -> String {
    let mut lines = vec![
        "#!/usr/bin/env bash".to_string(),
        "# ZeroLog Migrate: HA-Konfiguration (Vorschau, nach der Migration pruefen und ausfuehren)"
            .to_string(),
        format!(
            "# Ziel: Proxmox VE {} ({})",
            t.pve_major,
            match t.mode {
                HaTranslationMode::NativeRules => "HA-Regeln",
                HaTranslationMode::Groups => "HA-Gruppen",
            }
        ),
        "set -euo pipefail".to_string(),
    ];
    lines.extend(t.commands.iter().cloned());
    lines.join("\n")
}
