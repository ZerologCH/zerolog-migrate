//! Deterministischer N+1-Placement-Solver.
//!
//! Greedy-Verfahren ueber "Units" (VMs, die per `must`-Affinity zusammenbleiben muessen).
//! Reihenfolge, Tie-Breaker und Datenstrukturen sind vollstaendig deterministisch
//! (kein HashMap-Iterationsreihenfolge-Leck): gleicher Plan, gleiches Ergebnis.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use super::{
    ClusterPlacementConfig, NPlusOneReport, NodeFailureSimulation, NodeUsage, PlacementAssignment,
    PlacementResult, PlacementRule, PlacementRuleKind, PlacementStrategy, RuleEnforcement,
    UnplacedVm,
};
use crate::diagnostics::{
    self, MIG_PLACE_N1_VIOLATION, MIG_PLACE_NO_CAPACITY, MIG_PLACE_NO_CLUSTER, MIG_PLACE_NO_NODES,
    MIG_PLACE_RULE_CONFLICT, MIG_PLACE_UNKNOWN_NODE, MIG_PLACE_UNKNOWN_VM,
};
use crate::models::{Diagnostic, MigrationPlan, VmPlan};

const GIB: u64 = 1024 * 1024 * 1024;
const MIB: u64 = 1024 * 1024;
/// Skalierung der normierten Auslastung (10000 = 100 %).
const UTIL_SCALE: u128 = 10_000;
/// Strafe pro verletzter `should`-Regel; groesser als jede Auslastungsdifferenz.
const SOFT_PENALTY: i64 = 100_000;

/// Aufgeloeste Zielnodes einer VM-Host-Regel.
pub(crate) struct ResolvedRuleNodes {
    pub nodes: Vec<String>,
    pub unmapped_hosts: Vec<String>,
}

/// Loest die Ziel-Nodes einer Regel auf: `rule.nodes`, sonst `source_hosts` ueber
/// `ha_policy.host_mapping`. Ergebnis ist sortiert und ohne Duplikate.
pub(crate) fn resolve_rule_nodes(plan: &MigrationPlan, rule: &PlacementRule) -> ResolvedRuleNodes {
    let mut nodes: BTreeSet<String> = BTreeSet::new();
    let mut unmapped: Vec<String> = Vec::new();
    for n in &rule.nodes {
        let n = n.trim();
        if !n.is_empty() {
            nodes.insert(n.to_string());
        }
    }
    if nodes.is_empty() {
        for host in &rule.source_hosts {
            let mapped = plan.ha_policy.as_ref().and_then(|p| {
                p.host_mapping
                    .iter()
                    .find(|m| m.source_host.eq_ignore_ascii_case(host.trim()))
            });
            match mapped {
                Some(m) => {
                    nodes.insert(m.target_node.clone());
                }
                None => unmapped.push(host.clone()),
            }
        }
    }
    ResolvedRuleNodes {
        nodes: nodes.into_iter().collect(),
        unmapped_hosts: unmapped,
    }
}

#[derive(Clone)]
struct NodeCap {
    name: String,
    online: bool,
    ram: u64,
    vcpu: u64,
    stor: u64,
}

struct Unit {
    /// Indizes in die VM-Liste.
    members: Vec<usize>,
    ram: u64,
    vcpu: u64,
    stor: u64,
    /// Kleinste `stable_id` der Mitglieder (Sortierung/Tie-Breaker).
    key_id: String,
    /// Erlaubte Nodes (Index) nach harten Host-Regeln.
    allowed: Vec<bool>,
    pin: Option<usize>,
    /// Harter Regelkonflikt: Unit ist nicht platzierbar.
    conflict: Option<String>,
    reason: String,
    soft: Vec<Soft>,
    anti_groups: Vec<usize>,
}

enum Soft {
    Anti(usize),
    Aff(usize),
    Host(usize),
    HostAnti(usize),
}

#[derive(Clone)]
struct State {
    ram: Vec<u64>,
    vcpu: Vec<u64>,
    stor: Vec<u64>,
    shared_used: u64,
    unit_node: Vec<Option<usize>>,
}

struct Ctx {
    nodes: Vec<NodeCap>,
    shared_cap: Option<u64>,
    units: Vec<Unit>,
    anti_groups: Vec<(String, Vec<usize>)>,
    should_anti: Vec<Vec<usize>>,
    should_aff: Vec<Vec<usize>>,
    should_host: Vec<BTreeSet<usize>>,
    should_host_anti: Vec<BTreeSet<usize>>,
}

fn util_of(used: u64, cap: u64) -> u64 {
    if cap == 0 {
        return if used > 0 { UTIL_SCALE as u64 * 10 } else { 0 };
    }
    ((used as u128 * UTIL_SCALE) / cap as u128).min(u64::MAX as u128) as u64
}

impl Ctx {
    fn fits(&self, st: &State, u: &Unit, n: usize) -> bool {
        let node = &self.nodes[n];
        if !node.online {
            return false;
        }
        if st.ram[n].saturating_add(u.ram) > node.ram
            || st.vcpu[n].saturating_add(u.vcpu) > node.vcpu
        {
            return false;
        }
        match self.shared_cap {
            Some(cap) => st.shared_used.saturating_add(u.stor) <= cap,
            None => st.stor[n].saturating_add(u.stor) <= node.stor,
        }
    }

    fn anti_ok(&self, st: &State, ui: usize, n: usize) -> bool {
        for &g in &self.units[ui].anti_groups {
            for &other in &self.anti_groups[g].1 {
                if other != ui && st.unit_node[other] == Some(n) {
                    return false;
                }
            }
        }
        true
    }

    /// Hoechste normierte Auslastung des Nodes, falls die Unit dort laeuft.
    fn util_after(&self, st: &State, u: &Unit, n: usize) -> u64 {
        let node = &self.nodes[n];
        let r = util_of(st.ram[n] + u.ram, node.ram);
        let c = util_of(st.vcpu[n] + u.vcpu, node.vcpu);
        let s = match self.shared_cap {
            Some(cap) => util_of(st.shared_used + u.stor, cap),
            None => util_of(st.stor[n] + u.stor, node.stor),
        };
        r.max(c).max(s)
    }

    fn penalty(&self, st: &State, ui: usize, n: usize) -> i64 {
        let mut p = 0i64;
        for s in &self.units[ui].soft {
            match *s {
                Soft::Anti(g) => {
                    let cnt = self.should_anti[g]
                        .iter()
                        .filter(|&&o| o != ui && st.unit_node[o] == Some(n))
                        .count();
                    p += cnt as i64;
                }
                Soft::Aff(g) => {
                    let placed: Vec<usize> = self.should_aff[g]
                        .iter()
                        .filter(|&&o| o != ui)
                        .filter_map(|&o| st.unit_node[o])
                        .collect();
                    if !placed.is_empty() && !placed.contains(&n) {
                        p += 1;
                    }
                }
                Soft::Host(g) => {
                    if !self.should_host[g].contains(&n) {
                        p += 1;
                    }
                }
                Soft::HostAnti(g) => {
                    if self.should_host_anti[g].contains(&n) {
                        p += 1;
                    }
                }
            }
        }
        p * SOFT_PENALTY
    }

    fn commit(&self, st: &mut State, ui: usize, n: usize) {
        let u = &self.units[ui];
        st.ram[n] += u.ram;
        st.vcpu[n] += u.vcpu;
        st.stor[n] += u.stor;
        st.shared_used += u.stor;
        st.unit_node[ui] = Some(n);
    }

    fn release(&self, st: &mut State, ui: usize) {
        if let Some(n) = st.unit_node[ui] {
            let u = &self.units[ui];
            st.ram[n] -= u.ram;
            st.vcpu[n] -= u.vcpu;
            st.stor[n] -= u.stor;
            st.shared_used -= u.stor;
            st.unit_node[ui] = None;
        }
    }
}

struct VmDemand {
    ram_mib: u64,
    vcpu: u64,
    stor_gib: u64,
}

fn vm_demand(vm: &VmPlan) -> VmDemand {
    let ram_mib = vm.effective_memory_bytes().unwrap_or(0).div_ceil(MIB);
    let vcpu = vm.total_vcpus().unwrap_or(1).max(1) as u64;
    let bytes: u64 = vm
        .disks
        .iter()
        .map(|d| d.effective_virtual_size_bytes().unwrap_or(0))
        .fold(0u64, |a, b| a.saturating_add(b));
    VmDemand {
        ram_mib,
        vcpu,
        stor_gib: bytes.div_ceil(GIB),
    }
}

fn effective_caps(cfg: &ClusterPlacementConfig) -> Vec<NodeCap> {
    let mut caps: Vec<NodeCap> = cfg
        .nodes
        .iter()
        .map(|n| {
            let online = n.online;
            let ram = n.ram_mb.saturating_sub(cfg.ram_reserve_mb_per_node) as u128
                * cfg.ram_overcommit_percent as u128
                / 100;
            let vcpu = n.vcpu as u128 * cfg.cpu_overcommit_percent as u128 / 100;
            let stor = n.storage_gb as u128 * cfg.storage_overcommit_percent as u128 / 100;
            NodeCap {
                name: n.name.clone(),
                online,
                ram: ram.min(u64::MAX as u128) as u64,
                vcpu: vcpu.min(u64::MAX as u128) as u64,
                stor: stor.min(u64::MAX as u128) as u64,
            }
        })
        .collect();
    caps.sort_by(|a, b| a.name.cmp(&b.name));
    caps.dedup_by(|a, b| a.name == b.name);
    caps
}

fn find(parent: &mut [usize], x: usize) -> usize {
    let mut r = x;
    while parent[r] != r {
        r = parent[r];
    }
    let mut c = x;
    while parent[c] != r {
        let next = parent[c];
        parent[c] = r;
        c = next;
    }
    r
}

fn union(parent: &mut [usize], a: usize, b: usize) {
    let (ra, rb) = (find(parent, a), find(parent, b));
    if ra != rb {
        let (lo, hi) = if ra < rb { (ra, rb) } else { (rb, ra) };
        parent[hi] = lo;
    }
}

fn empty_n1() -> NPlusOneReport {
    NPlusOneReport {
        satisfied: false,
        largest_node: None,
        ram_mb_demand: 0,
        ram_mb_capacity_n_minus_1: 0,
        vcpu_demand: 0,
        vcpu_capacity_n_minus_1: 0,
        storage_gb_demand: 0,
        storage_gb_capacity_n_minus_1: 0,
        ram_headroom_percent: 0,
        vcpu_headroom_percent: 0,
        storage_headroom_percent: 0,
        simulations: Vec::new(),
    }
}

fn headroom(cap: u64, demand: u64) -> i32 {
    if cap == 0 {
        return if demand == 0 { 0 } else { -100 };
    }
    let v = (cap as i128 - demand as i128) * 100 / cap as i128;
    v.clamp(i32::MIN as i128, i32::MAX as i128) as i32
}

fn clamp_u32(v: u64) -> u32 {
    v.min(u32::MAX as u64) as u32
}

/// Verteilt alle selektierten VMs deterministisch auf `plan.cluster_placement.nodes`.
pub fn solve_placement(plan: &MigrationPlan) -> PlacementResult {
    let mut diags: Vec<Diagnostic> = Vec::new();
    let Some(cfg) = plan.cluster_placement.as_ref() else {
        diags.push(diagnostics::info(
            MIG_PLACE_NO_CLUSTER,
            plan.plan_id.clone(),
            "plan",
            "Kein Ziel-Cluster fuer die Platzierung konfiguriert.",
            "Der Plan enthaelt keine 'cluster_placement'-Konfiguration.",
            "Nodes mit RAM, vCPU und Storage im Cluster-Planer erfassen.",
        ));
        return PlacementResult {
            assignments: Vec::new(),
            unplaced: Vec::new(),
            nodes: Vec::new(),
            n_plus_one: empty_n1(),
            diagnostics: diags,
        };
    };

    let nodes = effective_caps(cfg);
    let node_idx: BTreeMap<&str, usize> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.name.as_str(), i))
        .collect();
    let shared_cap = (cfg.shared_storage_gb > 0).then(|| {
        (cfg.shared_storage_gb as u128 * cfg.storage_overcommit_percent as u128 / 100)
            .min(u64::MAX as u128) as u64
    });

    // Selektierte VMs, sortiert nach stable_id fuer Determinismus.
    let mut vms: Vec<&VmPlan> = plan.vms.iter().filter(|v| v.selected).collect();
    vms.sort_by(|a, b| a.stable_id.cmp(&b.stable_id));
    vms.dedup_by(|a, b| a.stable_id == b.stable_id);
    let vm_idx: BTreeMap<&str, usize> = vms
        .iter()
        .enumerate()
        .map(|(i, v)| (v.stable_id.as_str(), i))
        .collect();
    let demands: Vec<VmDemand> = vms.iter().map(|v| vm_demand(v)).collect();

    // Regeln (nur aktive), nach rule_id sortiert.
    let mut rules: Vec<&PlacementRule> =
        plan.placement_rules.iter().filter(|r| r.enabled).collect();
    rules.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));

    // Pro Regel die bekannten VM-Indizes bestimmen.
    let mut rule_vms: Vec<Vec<usize>> = Vec::new();
    for r in &rules {
        let mut members: BTreeSet<usize> = BTreeSet::new();
        for id in &r.vm_ids {
            match vm_idx.get(id.as_str()) {
                Some(&i) => {
                    members.insert(i);
                }
                None => diags.push(diagnostics::warning(
                    MIG_PLACE_UNKNOWN_VM,
                    r.rule_id.clone(),
                    "rule",
                    format!(
                        "Regel '{}' verweist auf unbekannte oder nicht ausgewaehlte VM '{id}'.",
                        r.name
                    ),
                    "Die VM-ID ist nicht im Plan vorhanden oder die VM ist nicht fuer die Migration ausgewaehlt.",
                    "Regel anpassen oder die VM in die Auswahl aufnehmen; die ID wird ignoriert.",
                )),
            }
        }
        rule_vms.push(members.into_iter().collect());
    }

    // Union-Find ueber `must` VM-VM-Affinity.
    let mut parent: Vec<usize> = (0..vms.len()).collect();
    for (ri, r) in rules.iter().enumerate() {
        if r.kind == PlacementRuleKind::VmVmAffinity && r.enforcement == RuleEnforcement::Must {
            let m = &rule_vms[ri];
            for w in m.windows(2) {
                union(&mut parent, w[0], w[1]);
            }
        }
    }
    let mut root_members: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for i in 0..vms.len() {
        let r = find(&mut parent, i);
        root_members.entry(r).or_default().push(i);
    }
    let mut vm_unit: Vec<usize> = vec![0; vms.len()];
    let mut units: Vec<Unit> = Vec::new();
    for (_, members) in root_members {
        let ui = units.len();
        let mut u = Unit {
            ram: members.iter().map(|&i| demands[i].ram_mib).sum(),
            vcpu: members.iter().map(|&i| demands[i].vcpu).sum(),
            stor: members.iter().map(|&i| demands[i].stor_gib).sum(),
            key_id: members
                .iter()
                .map(|&i| vms[i].stable_id.clone())
                .min()
                .unwrap_or_default(),
            allowed: vec![true; nodes.len()],
            pin: None,
            conflict: None,
            reason: if members.len() > 1 {
                "affinity".to_string()
            } else {
                String::new()
            },
            soft: Vec::new(),
            anti_groups: Vec::new(),
            members: members.clone(),
        };
        // Reason mit Regel-ID verfeinern.
        if members.len() > 1 {
            for (ri, r) in rules.iter().enumerate() {
                if r.kind == PlacementRuleKind::VmVmAffinity
                    && r.enforcement == RuleEnforcement::Must
                    && rule_vms[ri].iter().any(|i| members.contains(i))
                {
                    u.reason = format!("affinity:{}", r.rule_id);
                    break;
                }
            }
        }
        for &i in &members {
            vm_unit[i] = ui;
        }
        units.push(u);
    }

    // Node-Pins aus vorhandenem target_node.
    for (i, vm) in vms.iter().enumerate() {
        let Some(tn) = vm.target_config.target_node.as_deref() else {
            continue;
        };
        let ui = vm_unit[i];
        match node_idx.get(tn) {
            Some(&n) if nodes[n].online => match units[ui].pin {
                None => {
                    units[ui].pin = Some(n);
                    if units[ui].reason.is_empty() {
                        units[ui].reason = "pinned".to_string();
                    }
                }
                Some(p) if p != n => {
                    units[ui].conflict = Some(format!(
                        "VMs der Affinity-Gruppe sind auf unterschiedliche Nodes ('{}' und '{tn}') festgelegt.",
                        nodes[p].name
                    ));
                }
                _ => {}
            },
            Some(_) => diags.push(diagnostics::warning(
                MIG_PLACE_UNKNOWN_NODE,
                vm.stable_id.clone(),
                "vm",
                format!(
                    "Vorgegebener Ziel-Node '{tn}' von VM '{}' ist offline; Vorgabe wird ignoriert.",
                    vm.name
                ),
                "Ein offline Node kann keine VMs aufnehmen.",
                "Node wieder online setzen oder die Vorgabe entfernen.",
            )),
            None => diags.push(diagnostics::warning(
                MIG_PLACE_UNKNOWN_NODE,
                vm.stable_id.clone(),
                "vm",
                format!(
                    "Vorgegebener Ziel-Node '{tn}' von VM '{}' ist nicht im Cluster-Planer vorhanden; Vorgabe wird ignoriert.",
                    vm.name
                ),
                "Der Node-Name stimmt mit keinem Node der Platzierungskonfiguration ueberein.",
                "Node-Namen pruefen oder die Vorgabe entfernen.",
            )),
        }
    }

    // Regeln auf Units abbilden.
    let mut anti_groups: Vec<(String, Vec<usize>)> = Vec::new();
    let mut should_anti: Vec<Vec<usize>> = Vec::new();
    let mut should_aff: Vec<Vec<usize>> = Vec::new();
    let mut should_host: Vec<BTreeSet<usize>> = Vec::new();
    let mut should_host_anti: Vec<BTreeSet<usize>> = Vec::new();
    let online_count = nodes.iter().filter(|n| n.online).count();

    for (ri, r) in rules.iter().enumerate() {
        let members = &rule_vms[ri];
        let must = r.enforcement == RuleEnforcement::Must;
        match r.kind {
            PlacementRuleKind::VmVmAffinity => {
                if !must && members.len() > 1 {
                    let g = should_aff.len();
                    let mut us: Vec<usize> = members.iter().map(|&i| vm_unit[i]).collect();
                    us.sort_unstable();
                    us.dedup();
                    for &ui in &us {
                        units[ui].soft.push(Soft::Aff(g));
                    }
                    should_aff.push(us);
                }
            }
            PlacementRuleKind::VmVmAntiAffinity => {
                if members.len() < 2 {
                    continue;
                }
                let mut us: Vec<usize> = members.iter().map(|&i| vm_unit[i]).collect();
                us.sort_unstable();
                if must {
                    let before = us.len();
                    us.dedup();
                    if us.len() < before {
                        // Zwei anti-affine VMs liegen in derselben Affinity-Gruppe.
                        let msg = format!(
                            "Regel '{}' (Anti-Affinity) widerspricht einer harten Affinity-Regel: mindestens zwei VMs muessen gleichzeitig zusammen und getrennt laufen.",
                            r.name
                        );
                        diags.push(diagnostics::blocker(
                            MIG_PLACE_RULE_CONFLICT,
                            r.rule_id.clone(),
                            "rule",
                            msg.clone(),
                            "Harte Affinity und harte Anti-Affinity betreffen dieselben VMs.",
                            "Eine der beiden Regeln entfernen oder auf 'should' abschwaechen.",
                        ));
                        for &ui in &us {
                            if units[ui].conflict.is_none() {
                                units[ui].conflict = Some(msg.clone());
                            }
                        }
                    }
                    if us.len() > online_count {
                        diags.push(diagnostics::blocker(
                            MIG_PLACE_RULE_CONFLICT,
                            r.rule_id.clone(),
                            "rule",
                            format!(
                                "Regel '{}' verlangt {} getrennte Nodes, es sind aber nur {online_count} Nodes online.",
                                r.name,
                                us.len()
                            ),
                            "Mehr VMs in einer harten Anti-Affinity-Gruppe als Nodes verfuegbar sind.",
                            "Weitere Nodes bereitstellen oder die Gruppe verkleinern.",
                        ));
                    }
                    let g = anti_groups.len();
                    for &ui in &us {
                        units[ui].anti_groups.push(g);
                    }
                    anti_groups.push((r.rule_id.clone(), us));
                } else {
                    us.dedup();
                    if us.len() > 1 {
                        let g = should_anti.len();
                        for &ui in &us {
                            units[ui].soft.push(Soft::Anti(g));
                        }
                        should_anti.push(us);
                    }
                }
            }
            PlacementRuleKind::VmHostAffinity | PlacementRuleKind::VmHostAntiAffinity => {
                let resolved = resolve_rule_nodes(plan, r);
                for h in &resolved.unmapped_hosts {
                    diags.push(diagnostics::warning(
                        MIG_PLACE_UNKNOWN_NODE,
                        r.rule_id.clone(),
                        "rule",
                        format!(
                            "Quell-Host '{h}' der Regel '{}' ist keinem Ziel-Node zugeordnet; er wird ignoriert.",
                            r.name
                        ),
                        "In der HA-Richtlinie fehlt ein Host-Mapping.",
                        "Host-Mapping fuer den Quell-Host ergaenzen.",
                    ));
                }
                let mut set: BTreeSet<usize> = BTreeSet::new();
                for nname in &resolved.nodes {
                    match node_idx.get(nname.as_str()) {
                        Some(&n) => {
                            set.insert(n);
                        }
                        None => diags.push(diagnostics::warning(
                            MIG_PLACE_UNKNOWN_NODE,
                            r.rule_id.clone(),
                            "rule",
                            format!(
                                "Node '{nname}' der Regel '{}' ist nicht im Cluster-Planer vorhanden; er wird ignoriert.",
                                r.name
                            ),
                            "Der Node-Name stimmt mit keinem Node der Platzierungskonfiguration ueberein.",
                            "Node-Namen in der Regel pruefen.",
                        )),
                    }
                }
                if set.is_empty() || members.is_empty() {
                    if set.is_empty() && !members.is_empty() {
                        diags.push(diagnostics::warning(
                            MIG_PLACE_UNKNOWN_NODE,
                            r.rule_id.clone(),
                            "rule",
                            format!(
                                "Regel '{}' enthaelt keinen gueltigen Ziel-Node und wird ignoriert.",
                                r.name
                            ),
                            "Alle genannten Nodes sind unbekannt oder nicht zugeordnet.",
                            "Gueltige Ziel-Nodes oder ein Host-Mapping hinterlegen.",
                        ));
                    }
                    continue;
                }
                let us: BTreeSet<usize> = members.iter().map(|&i| vm_unit[i]).collect();
                let affinity = r.kind == PlacementRuleKind::VmHostAffinity;
                if must {
                    for &ui in &us {
                        for n in 0..nodes.len() {
                            let inside = set.contains(&n);
                            if inside != affinity {
                                units[ui].allowed[n] = false;
                            }
                        }
                        if units[ui].reason.is_empty() || units[ui].reason == "pinned" {
                            units[ui].reason = format!(
                                "{}:{}",
                                if affinity {
                                    "host-affinity"
                                } else {
                                    "host-anti-affinity"
                                },
                                r.rule_id
                            );
                        }
                    }
                } else if affinity {
                    let g = should_host.len();
                    for &ui in &us {
                        units[ui].soft.push(Soft::Host(g));
                    }
                    should_host.push(set);
                } else {
                    let g = should_host_anti.len();
                    for &ui in &us {
                        units[ui].soft.push(Soft::HostAnti(g));
                    }
                    should_host_anti.push(set);
                }
            }
        }
    }

    // Anti-Affinity innerhalb der Gruppe + Pin-Konflikt: zwei Units einer Gruppe auf demselben Pin.
    for (rid, us) in &anti_groups {
        let mut seen: BTreeMap<usize, usize> = BTreeMap::new();
        for &ui in us {
            if let Some(p) = units[ui].pin {
                if let Some(&other) = seen.get(&p) {
                    let msg = format!(
                        "Regel '{rid}' (Anti-Affinity): zwei VMs sind fest auf Node '{}' gesetzt.",
                        nodes[p].name
                    );
                    diags.push(diagnostics::blocker(
                        MIG_PLACE_RULE_CONFLICT,
                        rid.clone(),
                        "rule",
                        msg.clone(),
                        "Vorgegebene Ziel-Nodes widersprechen einer harten Anti-Affinity-Regel.",
                        "Eine der Node-Vorgaben entfernen oder aendern.",
                    ));
                    if units[ui].conflict.is_none() {
                        units[ui].conflict = Some(msg);
                    }
                    let _ = other;
                } else {
                    seen.insert(p, ui);
                }
            }
        }
    }

    let ctx = Ctx {
        nodes,
        shared_cap,
        units,
        anti_groups,
        should_anti,
        should_aff,
        should_host,
        should_host_anti,
    };

    // Reihenfolge: normierter Bedarf absteigend, dann stable_id aufsteigend.
    let tot_ram: u128 = ctx
        .nodes
        .iter()
        .filter(|n| n.online)
        .map(|n| n.ram as u128)
        .sum();
    let tot_cpu: u128 = ctx
        .nodes
        .iter()
        .filter(|n| n.online)
        .map(|n| n.vcpu as u128)
        .sum();
    let tot_stor: u128 = match ctx.shared_cap {
        Some(c) => c as u128,
        None => ctx
            .nodes
            .iter()
            .filter(|n| n.online)
            .map(|n| n.stor as u128)
            .sum(),
    };
    let norm = |u: &Unit| -> u128 {
        let part = |d: u64, t: u128| (d as u128 * 1_000_000) / t.max(1);
        part(u.ram, tot_ram) + part(u.vcpu, tot_cpu) + part(u.stor, tot_stor)
    };
    let mut order: Vec<usize> = (0..ctx.units.len()).collect();
    order.sort_by(|&a, &b| {
        let (ua, ub) = (&ctx.units[a], &ctx.units[b]);
        Reverse(norm(ua))
            .cmp(&Reverse(norm(ub)))
            .then_with(|| ua.key_id.cmp(&ub.key_id))
    });

    let mut st = State {
        ram: vec![0; ctx.nodes.len()],
        vcpu: vec![0; ctx.nodes.len()],
        stor: vec![0; ctx.nodes.len()],
        shared_used: 0,
        unit_node: vec![None; ctx.units.len()],
    };

    let pack = cfg.strategy == PlacementStrategy::Pack;
    let mut unit_fail: BTreeMap<usize, (String, String)> = BTreeMap::new();

    for &ui in &order {
        let u = &ctx.units[ui];
        if let Some(msg) = &u.conflict {
            unit_fail.insert(ui, (MIG_PLACE_RULE_CONFLICT.to_string(), msg.clone()));
            continue;
        }
        if online_count == 0 {
            unit_fail.insert(
                ui,
                (
                    MIG_PLACE_NO_NODES.to_string(),
                    "Kein Online-Node im Ziel-Cluster verfuegbar.".to_string(),
                ),
            );
            continue;
        }
        let candidates: Vec<usize> = (0..ctx.nodes.len())
            .filter(|&n| ctx.nodes[n].online && u.allowed[n] && u.pin.is_none_or(|p| p == n))
            .collect();
        if candidates.is_empty() {
            unit_fail.insert(
                ui,
                (
                    MIG_PLACE_RULE_CONFLICT.to_string(),
                    "Harte Host-Regeln oder die Node-Vorgabe lassen keinen Online-Node zu."
                        .to_string(),
                ),
            );
            continue;
        }
        let after_anti: Vec<usize> = candidates
            .iter()
            .copied()
            .filter(|&n| ctx.anti_ok(&st, ui, n))
            .collect();
        if after_anti.is_empty() {
            unit_fail.insert(
                ui,
                (
                    MIG_PLACE_RULE_CONFLICT.to_string(),
                    "Harte Anti-Affinity belegt bereits alle zulaessigen Nodes mit anderen Gruppenmitgliedern."
                        .to_string(),
                ),
            );
            continue;
        }
        let mut best: Option<(i64, usize)> = None;
        for &n in &after_anti {
            if !ctx.fits(&st, u, n) {
                continue;
            }
            let util = ctx.util_after(&st, u, n) as i64;
            let score = if pack { -util } else { util } + ctx.penalty(&st, ui, n);
            if best.is_none_or(|(b, _)| score < b) {
                best = Some((score, n));
            }
        }
        match best {
            Some((_, n)) => ctx.commit(&mut st, ui, n),
            None => {
                unit_fail.insert(
                    ui,
                    (
                        MIG_PLACE_NO_CAPACITY.to_string(),
                        format!(
                            "Kein zulaessiger Node hat genug freie Kapazitaet (RAM {} MiB, {} vCPU, {} GiB Storage).",
                            u.ram, u.vcpu, u.stor
                        ),
                    ),
                );
            }
        }
    }

    // Ergebnis zusammenstellen.
    let mut assignments: Vec<PlacementAssignment> = Vec::new();
    let mut unplaced: Vec<UnplacedVm> = Vec::new();
    for (ui, u) in ctx.units.iter().enumerate() {
        for &mi in &u.members {
            let vm = vms[mi];
            match st.unit_node[ui] {
                Some(n) => {
                    let reason = if !u.reason.is_empty() {
                        u.reason.clone()
                    } else if !u.anti_groups.is_empty() {
                        format!("anti-affinity:{}", ctx.anti_groups[u.anti_groups[0]].0)
                    } else if pack {
                        "pack".to_string()
                    } else {
                        "balanced".to_string()
                    };
                    assignments.push(PlacementAssignment {
                        stable_id: vm.stable_id.clone(),
                        vm_name: vm.name.clone(),
                        node: ctx.nodes[n].name.clone(),
                        reason,
                    });
                }
                None => {
                    let (code, reason) = unit_fail.get(&ui).cloned().unwrap_or_else(|| {
                        (
                            MIG_PLACE_NO_CAPACITY.to_string(),
                            "Nicht platzierbar.".to_string(),
                        )
                    });
                    unplaced.push(UnplacedVm {
                        stable_id: vm.stable_id.clone(),
                        vm_name: vm.name.clone(),
                        code,
                        reason,
                    });
                }
            }
        }
    }
    assignments.sort_by(|a, b| a.stable_id.cmp(&b.stable_id));
    unplaced.sort_by(|a, b| a.stable_id.cmp(&b.stable_id));
    for up in &unplaced {
        diags.push(diagnostics::blocker(
            up.code.clone(),
            up.stable_id.clone(),
            "vm",
            format!("VM '{}' konnte keinem Node zugewiesen werden.", up.vm_name),
            up.reason.clone(),
            match up.code.as_str() {
                MIG_PLACE_NO_NODES => "Mindestens einen Online-Node im Cluster-Planer hinterlegen.",
                MIG_PLACE_RULE_CONFLICT => {
                    "Konfliktierende Affinity-Regeln oder Node-Vorgaben aufloesen."
                }
                _ => "Weitere Nodes oder mehr Kapazitaet bereitstellen bzw. Overcommit anpassen.",
            },
        ));
    }

    let usage: Vec<NodeUsage> = ctx
        .nodes
        .iter()
        .enumerate()
        .map(|(n, node)| {
            let vm_count = ctx
                .units
                .iter()
                .enumerate()
                .filter(|(ui, _)| st.unit_node[*ui] == Some(n))
                .map(|(_, u)| u.members.len() as u32)
                .sum();
            NodeUsage {
                name: node.name.clone(),
                online: node.online,
                vm_count,
                ram_mb_capacity: node.ram,
                ram_mb_used: st.ram[n],
                vcpu_capacity: clamp_u32(node.vcpu),
                vcpu_used: clamp_u32(st.vcpu[n]),
                storage_gb_capacity: ctx.shared_cap.unwrap_or(node.stor),
                storage_gb_used: st.stor[n],
            }
        })
        .collect();

    let n1 = n_plus_one(&ctx, &st, cfg, &vms, &demands, &mut diags);

    PlacementResult {
        assignments,
        unplaced,
        nodes: usage,
        n_plus_one: n1,
        diagnostics: diags,
    }
}

fn n_plus_one(
    ctx: &Ctx,
    st: &State,
    cfg: &ClusterPlacementConfig,
    vms: &[&VmPlan],
    demands: &[VmDemand],
    diags: &mut Vec<Diagnostic>,
) -> NPlusOneReport {
    let online: Vec<usize> = (0..ctx.nodes.len())
        .filter(|&n| ctx.nodes[n].online)
        .collect();
    let _ = vms;
    let ram_demand: u64 = demands.iter().map(|d| d.ram_mib).sum();
    let cpu_demand: u64 = demands.iter().map(|d| d.vcpu).sum();
    let stor_demand: u64 = demands.iter().map(|d| d.stor_gib).sum();

    // Groesster Node: hoechste effektive RAM-Kapazitaet, Tie nach Name (Nodes sind nach Name sortiert).
    let mut largest: Option<usize> = None;
    for &n in &online {
        if largest.is_none_or(|l| ctx.nodes[n].ram > ctx.nodes[l].ram) {
            largest = Some(n);
        }
    }

    let sum_ram: u64 = online.iter().map(|&n| ctx.nodes[n].ram).sum();
    let sum_cpu: u64 = online.iter().map(|&n| ctx.nodes[n].vcpu).sum();
    let sum_stor: u64 = online.iter().map(|&n| ctx.nodes[n].stor).sum();

    let (ram_n1, cpu_n1, stor_n1) = match largest {
        Some(l) if online.len() >= 2 => (
            sum_ram - ctx.nodes[l].ram,
            sum_cpu - ctx.nodes[l].vcpu,
            match ctx.shared_cap {
                Some(c) => c,
                None => sum_stor - ctx.nodes[l].stor,
            },
        ),
        _ => (0, 0, 0),
    };

    let ram_ok = ram_demand <= ram_n1;
    let cpu_ok = cpu_demand <= cpu_n1;
    let stor_ok = stor_demand <= stor_n1;
    let aggregate_ok = online.len() >= 2 && ram_ok && cpu_ok && stor_ok;

    // Evakuierungssimulation je Online-Node.
    let mut sims: Vec<NodeFailureSimulation> = Vec::new();
    for &f in &online {
        let mut s = st.clone();
        let mut evac: Vec<usize> = (0..ctx.units.len())
            .filter(|&ui| s.unit_node[ui] == Some(f))
            .collect();
        for &ui in &evac {
            ctx.release(&mut s, ui);
        }
        evac.sort_by(|&a, &b| {
            let (ua, ub) = (&ctx.units[a], &ctx.units[b]);
            let da = (ua.ram, ua.vcpu, ua.stor);
            let db = (ub.ram, ub.vcpu, ub.stor);
            db.cmp(&da).then_with(|| ua.key_id.cmp(&ub.key_id))
        });
        let mut stranded: Vec<String> = Vec::new();
        for &ui in &evac {
            let u = &ctx.units[ui];
            let mut best: Option<(u64, usize)> = None;
            for &n in &online {
                if n == f || !u.allowed[n] {
                    continue;
                }
                if !ctx.fits(&s, u, n) || !ctx.anti_ok(&s, ui, n) {
                    continue;
                }
                let util = ctx.util_after(&s, u, n);
                if best.is_none_or(|(b, _)| util < b) {
                    best = Some((util, n));
                }
            }
            match best {
                Some((_, n)) => ctx.commit(&mut s, ui, n),
                None => {
                    for &mi in &u.members {
                        stranded.push(vms[mi].stable_id.clone());
                    }
                }
            }
        }
        stranded.sort();
        sims.push(NodeFailureSimulation {
            failed_node: ctx.nodes[f].name.clone(),
            evacuable: stranded.is_empty(),
            stranded_vm_ids: stranded,
        });
    }

    let satisfied = aggregate_ok && sims.iter().all(|s| s.evacuable);

    if cfg.require_n_plus_one && !satisfied {
        let pid = "cluster-placement".to_string();
        if online.len() < 2 {
            diags.push(diagnostics::warning(
                MIG_PLACE_N1_VIOLATION,
                pid.clone(),
                "cluster",
                "N+1 ist nicht moeglich: weniger als zwei Online-Nodes im Ziel-Cluster.",
                "Ohne zweiten Node kann beim Ausfall eines Nodes keine VM neu gestartet werden.",
                "Mindestens zwei Online-Nodes bereitstellen oder 'N+1 erforderlich' bewusst abschalten.",
            ));
        } else {
            let gib = |mib: u64| mib.div_ceil(1024);
            let mut short: Vec<String> = Vec::new();
            if !ram_ok {
                short.push(format!(
                    "RAM: {} MiB (ca. {} GiB) fehlen",
                    ram_demand - ram_n1,
                    gib(ram_demand - ram_n1)
                ));
            }
            if !cpu_ok {
                short.push(format!("vCPU: {} fehlen", cpu_demand - cpu_n1));
            }
            if !stor_ok {
                short.push(format!("Storage: {} GiB fehlen", stor_demand - stor_n1));
            }
            if !short.is_empty() {
                diags.push(diagnostics::warning(
                    MIG_PLACE_N1_VIOLATION,
                    pid.clone(),
                    "cluster",
                    format!(
                        "N+1 verletzt: Nach Ausfall des groessten Nodes ('{}') reicht die Kapazitaet nicht ({}).",
                        largest.map(|l| ctx.nodes[l].name.as_str()).unwrap_or("-"),
                        short.join("; ")
                    ),
                    "Der Gesamtbedarf liegt ueber der Summe aller Node-Kapazitaeten abzueglich des groessten Nodes.",
                    "Weitere Nodes hinzufuegen, VMs verkleinern oder Overcommit/Reserve anpassen.",
                ));
            }
            let bad: Vec<&NodeFailureSimulation> = sims.iter().filter(|s| !s.evacuable).collect();
            if !bad.is_empty() {
                let names: Vec<String> = bad
                    .iter()
                    .map(|s| {
                        format!(
                            "{} ({} VMs gestrandet)",
                            s.failed_node,
                            s.stranded_vm_ids.len()
                        )
                    })
                    .collect();
                diags.push(diagnostics::warning(
                    MIG_PLACE_N1_VIOLATION,
                    format!("{pid}:simulation"),
                    "cluster",
                    format!(
                        "N+1 verletzt: Beim Ausfall folgender Nodes lassen sich nicht alle VMs neu platzieren: {}.",
                        names.join(", ")
                    ),
                    "Die verbleibenden Nodes haben nicht genug freie Kapazitaet oder Anti-Affinity/Host-Regeln verhindern die Verteilung.",
                    "Auslastung gleichmaessiger verteilen, Kapazitaet erweitern oder Regeln lockern.",
                ));
            }
        }
    }

    NPlusOneReport {
        satisfied,
        largest_node: largest.map(|l| ctx.nodes[l].name.clone()),
        ram_mb_demand: ram_demand,
        ram_mb_capacity_n_minus_1: ram_n1,
        vcpu_demand: clamp_u32(cpu_demand),
        vcpu_capacity_n_minus_1: clamp_u32(cpu_n1),
        storage_gb_demand: stor_demand,
        storage_gb_capacity_n_minus_1: stor_n1,
        ram_headroom_percent: headroom(ram_n1, ram_demand),
        vcpu_headroom_percent: headroom(cpu_n1, cpu_demand),
        storage_headroom_percent: headroom(stor_n1, stor_demand),
        simulations: sims,
    }
}

/// Schreibt die Zuweisungen in `vm.target_config.target_node` und haengt Diagnosen an.
pub fn apply_placement(plan: &mut MigrationPlan, result: &PlacementResult) {
    let by_id: BTreeMap<&str, &str> = result
        .assignments
        .iter()
        .map(|a| (a.stable_id.as_str(), a.node.as_str()))
        .collect();
    for vm in &mut plan.vms {
        if let Some(node) = by_id.get(vm.stable_id.as_str()) {
            vm.target_config.target_node = Some((*node).to_string());
        }
    }
    for d in &result.diagnostics {
        if !plan.diagnostics.contains(d) {
            plan.diagnostics.push(d.clone());
        }
    }
}
