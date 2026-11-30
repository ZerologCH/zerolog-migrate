//! Phase 3: Platzierung/N+1, HA/DRS-Uebersetzung, Cutover-Planung und RVTools-Regeln.

use std::collections::BTreeMap;
use std::path::PathBuf;

use migrate_core::cluster::cutover::plan_cutover;
use migrate_core::cluster::ha::translate_ha;
use migrate_core::cluster::placement::{apply_placement, solve_placement};
use migrate_core::cluster::{
    ClusterPlacementConfig, CutoverPlanningSettings, HaAffinity, HaRestartPriority, HaRuleType,
    HaTranslationMode, PlacementNode, PlacementRule, PlacementRuleKind, PlacementStrategy,
    RuleEnforcement, RuleOrigin,
};
use migrate_core::diagnostics::{
    self, MIG_CUTOVER_WAVE_OVER_WINDOW, MIG_HA_NEG_AFFINITY_DEGRADED, MIG_HA_NO_VMID,
    MIG_MODE_WARM_CBT_DISABLED, MIG_MODE_WARM_UNSUPPORTED, MIG_PLACE_N1_VIOLATION,
    MIG_PLACE_NO_CAPACITY, MIG_PLACE_RULE_CONFLICT,
};
use migrate_core::generators::generate_configs;
use migrate_core::models::{
    DiagnosticSeverity, ExecutionMode, MigrationPlan, SourceProviderType, VmPlan,
};
use migrate_core::parsers::{parse_rvtools_csv_bundle, ParserLimits};
use migrate_core::plan::{
    export_plan_json, parse_plan_json, sample_cluster_plan, sample_inventory_plan,
};
use migrate_core::validator::validate_plan;

const GIB: u64 = 1024 * 1024 * 1024;
const GB: u64 = 1_000_000_000;

fn fixture_path(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(rel)
}

fn node(name: &str, ram_mb: u64, vcpu: u32, storage_gb: u64) -> PlacementNode {
    PlacementNode {
        name: name.to_string(),
        ram_mb,
        vcpu,
        storage_gb,
        online: true,
        labels: Vec::new(),
    }
}

fn cluster(nodes: Vec<PlacementNode>) -> ClusterPlacementConfig {
    ClusterPlacementConfig {
        nodes,
        cpu_overcommit_percent: 400,
        ram_overcommit_percent: 100,
        storage_overcommit_percent: 100,
        ram_reserve_mb_per_node: 0,
        shared_storage_gb: 0,
        require_n_plus_one: true,
        strategy: PlacementStrategy::Balanced,
    }
}

/// Erzeugt eine VM mit festen Groessen aus der ersten Beispiel-VM.
fn make_vm(id: &str, ram_gib: u64, vcpu: u32, disk_gb: u64) -> VmPlan {
    let mut vm = sample_inventory_plan().vms[0].clone();
    vm.stable_id = id.to_string();
    vm.name = id.to_string();
    vm.cpu_sockets = Some(1);
    vm.cpu_cores_per_socket = Some(vcpu);
    vm.memory_bytes = Some(ram_gib * GIB);
    vm.memory_mb = Some(ram_gib * 1024);
    vm.disks[0].virtual_size_bytes = Some(disk_gb * GB);
    vm.disks[0].size_gb = None;
    vm.target_config.target_node = None;
    vm.target_config.vmid = None;
    vm.target_config.migration_group_id = None;
    vm.target_config.depends_on_vms = Vec::new();
    vm
}

fn plan_with(vms: Vec<VmPlan>, cfg: ClusterPlacementConfig) -> MigrationPlan {
    let mut plan = sample_inventory_plan();
    plan.vms = vms;
    plan.migration_groups = Vec::new();
    plan.cluster_placement = Some(cfg);
    plan
}

fn rule(
    id: &str,
    kind: PlacementRuleKind,
    enforcement: RuleEnforcement,
    vms: &[&str],
) -> PlacementRule {
    PlacementRule {
        rule_id: id.to_string(),
        name: id.to_string(),
        kind,
        enforcement,
        enabled: true,
        vm_ids: vms.iter().map(|s| s.to_string()).collect(),
        nodes: Vec::new(),
        source_hosts: Vec::new(),
        origin: RuleOrigin::User,
    }
}

fn node_of(res: &migrate_core::cluster::PlacementResult, id: &str) -> String {
    res.assignments
        .iter()
        .find(|a| a.stable_id.ends_with(id))
        .unwrap_or_else(|| panic!("keine Zuweisung fuer {id}"))
        .node
        .clone()
}

/// Kleiner deterministischer Zufallsgenerator (LCG) fuer reproduzierbare Testdaten.
struct Lcg(u64);
impl Lcg {
    fn next(&mut self, bound: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 33) % bound
    }
}

#[test]
fn placement_250_vms_is_deterministic_and_respects_capacity() {
    let mut rng = Lcg(42);
    let vms: Vec<VmPlan> = (0..250)
        .map(|i| {
            make_vm(
                &format!("vm-{i:03}"),
                1 + rng.next(16),
                1 + rng.next(8) as u32,
                10 + rng.next(300),
            )
        })
        .collect();
    let nodes: Vec<PlacementNode> = (1..=8)
        .map(|n| node(&format!("pve-{n:02}"), 524_288, 128, 20_000))
        .collect();
    let mut plan = plan_with(vms, cluster(nodes));
    plan.placement_rules = vec![
        rule(
            "r-anti",
            PlacementRuleKind::VmVmAntiAffinity,
            RuleEnforcement::Must,
            &["vm-000", "vm-001", "vm-002"],
        ),
        rule(
            "r-aff",
            PlacementRuleKind::VmVmAffinity,
            RuleEnforcement::Must,
            &["vm-010", "vm-011"],
        ),
    ];

    let a = solve_placement(&plan);
    let b = solve_placement(&plan);
    assert_eq!(a, b, "gleicher Plan muss gleiches Ergebnis liefern");
    assert!(a.unplaced.is_empty(), "unplatziert: {:?}", a.unplaced);
    assert_eq!(a.assignments.len(), 250);

    // Kein Node ueber seiner effektiven Kapazitaet.
    for n in &a.nodes {
        assert!(n.ram_mb_used <= n.ram_mb_capacity);
        assert!(n.vcpu_used <= n.vcpu_capacity);
        assert!(n.storage_gb_used <= n.storage_gb_capacity);
    }
    assert_eq!(a.nodes.iter().map(|n| n.vm_count).sum::<u32>(), 250);
    // Balanced: kein Node ist leer.
    assert!(a.nodes.iter().all(|n| n.vm_count > 0));
    assert_ne!(node_of(&a, "vm-000"), node_of(&a, "vm-001"));
    assert_ne!(node_of(&a, "vm-000"), node_of(&a, "vm-002"));
    assert_ne!(node_of(&a, "vm-001"), node_of(&a, "vm-002"));
    assert_eq!(node_of(&a, "vm-010"), node_of(&a, "vm-011"));
    assert!(a.n_plus_one.satisfied, "{:?}", a.n_plus_one);

    // Reihenfolge der VM-Liste im Plan darf das Ergebnis nicht beeinflussen.
    let mut shuffled = plan.clone();
    shuffled.vms.reverse();
    assert_eq!(solve_placement(&shuffled), a);
}

#[test]
fn pack_strategy_fills_nodes_densely() {
    let vms: Vec<VmPlan> = (0..6)
        .map(|i| make_vm(&format!("p-{i}"), 8, 2, 20))
        .collect();
    let mut cfg = cluster(vec![
        node("n1", 65_536, 64, 2_000),
        node("n2", 65_536, 64, 2_000),
    ]);
    cfg.strategy = PlacementStrategy::Pack;
    let res = solve_placement(&plan_with(vms, cfg));
    assert!(res.unplaced.is_empty());
    let counts: BTreeMap<&str, u32> = res
        .nodes
        .iter()
        .map(|n| (n.name.as_str(), n.vm_count))
        .collect();
    assert_eq!(
        counts["n1"], 6,
        "Pack legt alles auf den ersten passenden Node: {counts:?}"
    );
}

#[test]
fn cluster_sample_places_rules_and_hosts() {
    let mut plan = sample_cluster_plan();
    let res = solve_placement(&plan);
    assert!(res.unplaced.is_empty(), "{:?}", res.unplaced);
    assert_ne!(
        node_of(&res, "vm-301"),
        node_of(&res, "vm-302"),
        "DCs auf verschiedene Nodes"
    );
    assert_eq!(
        node_of(&res, "vm-304"),
        node_of(&res, "vm-305"),
        "Affinity-Paar zusammen"
    );
    // vm-host-Regel nutzt das Host-Mapping der HA-Richtlinie (esxi-02/03 -> pve-02/03).
    assert!(["pve-02", "pve-03"].contains(&node_of(&res, "vm-306").as_str()));
    assert!(res.n_plus_one.satisfied, "{:?}", res.n_plus_one);
    assert_eq!(res.n_plus_one.simulations.len(), 3);

    apply_placement(&mut plan, &res);
    let dc = plan.vms.iter().find(|v| v.name == "dc-01").unwrap();
    assert_eq!(
        dc.target_config.target_node.as_deref(),
        Some(node_of(&res, "vm-301").as_str())
    );
    // Erneutes Loesen mit gesetzten Nodes (Pins) ist stabil.
    let again = solve_placement(&plan);
    let nodes_of = |r: &migrate_core::cluster::PlacementResult| -> Vec<(String, String)> {
        r.assignments
            .iter()
            .map(|a| (a.stable_id.clone(), a.node.clone()))
            .collect()
    };
    assert_eq!(nodes_of(&again), nodes_of(&res));
    // apply haengt Diagnosen nur einmal an.
    let before = plan.diagnostics.len();
    apply_placement(&mut plan, &res);
    assert_eq!(plan.diagnostics.len(), before);
}

#[test]
fn pinned_target_node_is_respected_and_unknown_pin_warns() {
    let mut vms: Vec<VmPlan> = (0..4)
        .map(|i| make_vm(&format!("x-{i}"), 4, 2, 20))
        .collect();
    vms[0].target_config.target_node = Some("n3".to_string());
    vms[1].target_config.target_node = Some("gibts-nicht".to_string());
    let plan = plan_with(
        vms,
        cluster(vec![
            node("n1", 65_536, 64, 2_000),
            node("n2", 65_536, 64, 2_000),
            node("n3", 65_536, 64, 2_000),
        ]),
    );
    let res = solve_placement(&plan);
    assert_eq!(node_of(&res, "x-0"), "n3");
    assert!(res.unplaced.is_empty());
    assert!(res
        .diagnostics
        .iter()
        .any(|d| d.severity == DiagnosticSeverity::Warning && d.object_id == "x-1"));
}

#[test]
fn must_host_anti_affinity_and_unknown_rule_vms() {
    let vms: Vec<VmPlan> = (0..3)
        .map(|i| make_vm(&format!("h-{i}"), 4, 2, 20))
        .collect();
    let mut plan = plan_with(
        vms,
        cluster(vec![
            node("n1", 65_536, 64, 2_000),
            node("n2", 65_536, 64, 2_000),
        ]),
    );
    let mut r = rule(
        "r-host",
        PlacementRuleKind::VmHostAntiAffinity,
        RuleEnforcement::Must,
        &["h-0", "h-1", "ghost"],
    );
    r.nodes = vec!["n1".to_string()];
    plan.placement_rules = vec![r];
    let res = solve_placement(&plan);
    assert_eq!(node_of(&res, "h-0"), "n2");
    assert_eq!(node_of(&res, "h-1"), "n2");
    assert!(res.diagnostics.iter().any(|d| d.object_id == "r-host"
        && d.severity == DiagnosticSeverity::Warning
        && d.message.contains("ghost")));
}

#[test]
fn anti_affinity_group_larger_than_node_count_is_conflict() {
    let vms: Vec<VmPlan> = (0..3)
        .map(|i| make_vm(&format!("a-{i}"), 2, 1, 10))
        .collect();
    let mut plan = plan_with(
        vms,
        cluster(vec![
            node("n1", 65_536, 64, 2_000),
            node("n2", 65_536, 64, 2_000),
        ]),
    );
    plan.placement_rules = vec![rule(
        "r-anti",
        PlacementRuleKind::VmVmAntiAffinity,
        RuleEnforcement::Must,
        &["a-0", "a-1", "a-2"],
    )];
    let res = solve_placement(&plan);
    assert_eq!(res.unplaced.len(), 1);
    assert_eq!(res.unplaced[0].code, MIG_PLACE_RULE_CONFLICT);
    assert!(res
        .diagnostics
        .iter()
        .any(|d| d.code == MIG_PLACE_RULE_CONFLICT && d.severity == DiagnosticSeverity::Blocker));
}

#[test]
fn affinity_unit_containing_anti_affine_vms_conflicts() {
    let vms: Vec<VmPlan> = (0..2)
        .map(|i| make_vm(&format!("c-{i}"), 2, 1, 10))
        .collect();
    let mut plan = plan_with(
        vms,
        cluster(vec![
            node("n1", 65_536, 64, 2_000),
            node("n2", 65_536, 64, 2_000),
        ]),
    );
    plan.placement_rules = vec![
        rule(
            "r1",
            PlacementRuleKind::VmVmAffinity,
            RuleEnforcement::Must,
            &["c-0", "c-1"],
        ),
        rule(
            "r2",
            PlacementRuleKind::VmVmAntiAffinity,
            RuleEnforcement::Must,
            &["c-0", "c-1"],
        ),
    ];
    let res = solve_placement(&plan);
    assert_eq!(res.unplaced.len(), 2);
    assert!(res
        .unplaced
        .iter()
        .all(|u| u.code == MIG_PLACE_RULE_CONFLICT));
}

#[test]
fn no_capacity_is_reported_per_vm() {
    let mut vms: Vec<VmPlan> = (0..2)
        .map(|i| make_vm(&format!("big-{i}"), 40, 2, 20))
        .collect();
    vms.push(make_vm("huge", 500, 2, 20));
    let plan = plan_with(
        vms,
        cluster(vec![
            node("n1", 65_536, 64, 2_000),
            node("n2", 65_536, 64, 2_000),
        ]),
    );
    let res = solve_placement(&plan);
    assert_eq!(res.unplaced.len(), 1);
    assert_eq!(res.unplaced[0].stable_id, "huge");
    assert_eq!(res.unplaced[0].code, MIG_PLACE_NO_CAPACITY);
}

#[test]
fn n_plus_one_satisfied_and_violated() {
    // 3 Nodes mit je 61440 MiB: N-1-Kapazitaet = 122880 MiB = 120 GiB.
    let nodes = || {
        vec![
            node("n1", 61_440, 64, 5_000),
            node("n2", 61_440, 64, 5_000),
            node("n3", 61_440, 64, 5_000),
        ]
    };
    let ok_vms: Vec<VmPlan> = (0..8)
        .map(|i| make_vm(&format!("ok-{i}"), 10, 2, 50))
        .collect();
    let ok = solve_placement(&plan_with(ok_vms, cluster(nodes())));
    assert!(ok.n_plus_one.satisfied, "{:?}", ok.n_plus_one);
    assert_eq!(ok.n_plus_one.ram_mb_demand, 80 * 1024);
    assert_eq!(ok.n_plus_one.ram_mb_capacity_n_minus_1, 122_880);
    // (122880 - 81920) * 100 / 122880 = 33
    assert_eq!(ok.n_plus_one.ram_headroom_percent, 33);
    assert!(!ok
        .diagnostics
        .iter()
        .any(|d| d.code == MIG_PLACE_N1_VIOLATION));

    // 15 x 10 GiB = 150 GiB: passt auf 3 Nodes (180 GiB), aber nicht mehr nach Ausfall.
    let full_vms: Vec<VmPlan> = (0..15)
        .map(|i| make_vm(&format!("f-{i:02}"), 10, 2, 50))
        .collect();
    let full = solve_placement(&plan_with(full_vms, cluster(nodes())));
    assert!(full.unplaced.is_empty());
    assert!(!full.n_plus_one.satisfied);
    assert!(full.n_plus_one.ram_headroom_percent < 0);
    let d = full
        .diagnostics
        .iter()
        .find(|d| d.code == MIG_PLACE_N1_VIOLATION && d.message.contains("RAM"))
        .expect("N+1-Warnung mit Ressource");
    assert_eq!(d.severity, DiagnosticSeverity::Warning);
    assert!(
        d.message.contains("30720"),
        "fehlende Menge fehlt: {}",
        d.message
    );
    assert!(full.n_plus_one.simulations.iter().any(|s| !s.evacuable));

    // Ohne N+1-Pflicht keine Warnung.
    let mut cfg = cluster(nodes());
    cfg.require_n_plus_one = false;
    let vms: Vec<VmPlan> = (0..15)
        .map(|i| make_vm(&format!("f-{i:02}"), 10, 2, 50))
        .collect();
    let relaxed = solve_placement(&plan_with(vms, cfg));
    assert!(!relaxed.n_plus_one.satisfied);
    assert!(!relaxed
        .diagnostics
        .iter()
        .any(|d| d.code == MIG_PLACE_N1_VIOLATION));
}

#[test]
fn n_plus_one_with_single_node_is_impossible() {
    let vms = vec![make_vm("solo", 2, 1, 10)];
    let res = solve_placement(&plan_with(vms, cluster(vec![node("n1", 16_384, 8, 500)])));
    assert!(!res.n_plus_one.satisfied);
    assert!(res
        .diagnostics
        .iter()
        .any(|d| d.code == MIG_PLACE_N1_VIOLATION && d.message.contains("zwei Online-Nodes")));
}

#[test]
fn node_failure_simulation_reports_stranded_vms_from_anti_affinity() {
    // Aggregat reicht locker, aber 3 anti-affine VMs brauchen 3 Nodes.
    let vms: Vec<VmPlan> = (0..3)
        .map(|i| make_vm(&format!("s-{i}"), 2, 1, 10))
        .collect();
    let mut plan = plan_with(
        vms,
        cluster(vec![
            node("n1", 65_536, 64, 2_000),
            node("n2", 65_536, 64, 2_000),
            node("n3", 65_536, 64, 2_000),
        ]),
    );
    plan.placement_rules = vec![rule(
        "r-anti",
        PlacementRuleKind::VmVmAntiAffinity,
        RuleEnforcement::Must,
        &["s-0", "s-1", "s-2"],
    )];
    let res = solve_placement(&plan);
    assert!(res.unplaced.is_empty());
    assert!(!res.n_plus_one.satisfied);
    assert_eq!(res.n_plus_one.simulations.len(), 3);
    for s in &res.n_plus_one.simulations {
        assert!(!s.evacuable);
        assert_eq!(s.stranded_vm_ids.len(), 1);
    }
    assert!(res
        .diagnostics
        .iter()
        .any(|d| d.code == MIG_PLACE_N1_VIOLATION));
}

#[test]
fn offline_nodes_receive_nothing_and_shared_storage_is_a_pool() {
    let vms: Vec<VmPlan> = (0..4)
        .map(|i| make_vm(&format!("o-{i}"), 4, 2, 100))
        .collect();
    let mut cfg = cluster(vec![
        node("n1", 65_536, 64, 0),
        node("n2", 65_536, 64, 0),
        node("n3", 65_536, 64, 0),
    ]);
    cfg.nodes[1].online = false;
    cfg.shared_storage_gb = 350; // 4 x 94 GiB (100 GB) passt nicht in 350 GiB
    let res = solve_placement(&plan_with(vms, cfg));
    assert!(res.assignments.iter().all(|a| a.node != "n2"));
    assert_eq!(
        res.nodes.iter().find(|n| n.name == "n2").unwrap().vm_count,
        0
    );
    // 100 GB = 94 GiB (aufgerundet) -> 3 VMs = 282 GiB passen, die vierte nicht.
    assert_eq!(res.assignments.len(), 3, "{:?}", res);
    assert_eq!(res.unplaced.len(), 1);
    assert_eq!(res.unplaced[0].code, MIG_PLACE_NO_CAPACITY);
}

fn placed_cluster_plan() -> MigrationPlan {
    let mut plan = sample_cluster_plan();
    let res = solve_placement(&plan);
    apply_placement(&mut plan, &res);
    plan
}

#[test]
fn ha_translation_pve9_uses_native_rules() {
    let plan = placed_cluster_plan();
    let t = translate_ha(&plan, 9);
    assert_eq!(t.mode, HaTranslationMode::NativeRules);
    assert!(t.groups.is_empty());
    // mon-01 hat HA deaktiviert.
    assert_eq!(t.resources.len(), 7);
    assert!(!t.resources.iter().any(|r| r.sid == "vm:308"));
    assert!(t
        .diagnostics
        .iter()
        .any(|d| d.code == diagnostics::MIG_HA_VM_DISABLED));
    assert_eq!(t.rules.len(), 3);
    let neg = t
        .rules
        .iter()
        .find(|r| r.source_rule_id == "rule-dc-anti")
        .unwrap();
    assert_eq!(neg.rule_type, HaRuleType::ResourceAffinity);
    assert_eq!(neg.affinity, Some(HaAffinity::Negative));
    assert_eq!(neg.resources, vec!["vm:301", "vm:302"]);
    assert!(neg.rule.starts_with("zlm-") && neg.rule.len() <= 40);
    let pos = t
        .rules
        .iter()
        .find(|r| r.source_rule_id == "rule-web-together")
        .unwrap();
    assert_eq!(pos.affinity, Some(HaAffinity::Positive));
    let host = t
        .rules
        .iter()
        .find(|r| r.source_rule_id == "rule-lic-host")
        .unwrap();
    assert_eq!(host.rule_type, HaRuleType::NodeAffinity);
    assert!(host.strict);
    assert_eq!(
        host.nodes,
        vec![("pve-02".to_string(), 1), ("pve-03".to_string(), 1)]
    );
    assert!(t.commands.iter().any(|c| c.contains(
        "ha-manager rules add resource-affinity zlm-rule-dc-anti --resources vm:301,vm:302 --affinity negative"
    )));
    assert!(t.commands.iter().any(|c| c.contains(
        "ha-manager rules add node-affinity zlm-rule-lic-host --resources vm:306 --nodes pve-02:1,pve-03:1 --strict 1"
    )));
    assert!(t
        .commands
        .iter()
        .any(|c| c == "ha-manager add vm:301 --state started --max_restart 1 --max_relocate 1"));
    // Restart-Prioritaet steht im Kommentar, kein PVE-Aequivalent.
    assert!(t.resources[0].comment.contains("highest"));
    assert!(t
        .diagnostics
        .iter()
        .any(|d| d.code == diagnostics::MIG_HA_RESTART_PRIORITY));
    assert!(t
        .diagnostics
        .iter()
        .any(|d| d.code == diagnostics::MIG_HA_ISOLATION_RESPONSE));
    assert!(!t
        .diagnostics
        .iter()
        .any(|d| d.code == MIG_HA_NEG_AFFINITY_DEGRADED));
}

#[test]
fn ha_translation_pve8_uses_groups_and_warns_about_negative_affinity() {
    let plan = placed_cluster_plan();
    let t = translate_ha(&plan, 8);
    assert_eq!(t.mode, HaTranslationMode::Groups);
    assert!(t.rules.is_empty());
    // Anti-Affinity: eine Gruppe je Mitglied, Affinity: eine Gruppe, Host-Regel: eine restricted Gruppe.
    assert_eq!(t.groups.len(), 4);
    let degraded = t
        .diagnostics
        .iter()
        .find(|d| d.code == MIG_HA_NEG_AFFINITY_DEGRADED)
        .expect("Degradierungs-Warnung");
    assert_eq!(degraded.severity, DiagnosticSeverity::Warning);
    let restricted: Vec<_> = t.groups.iter().filter(|g| g.restricted).collect();
    assert_eq!(restricted.len(), 1);
    assert_eq!(
        restricted[0].nodes,
        vec![("pve-02".to_string(), 1), ("pve-03".to_string(), 1)]
    );
    // Jedes DC-Mitglied bevorzugt seinen zugewiesenen Node mit Prioritaet 2.
    let dc1 = plan.vms.iter().find(|v| v.name == "dc-01").unwrap();
    let dc1_node = dc1.target_config.target_node.clone().unwrap();
    let res = t.resources.iter().find(|r| r.sid == "vm:301").unwrap();
    let group = t
        .groups
        .iter()
        .find(|g| Some(&g.group) == res.group.as_ref())
        .unwrap();
    assert!(group.nodes.contains(&(dc1_node, 2)));
    assert!(!group.restricted);
    assert!(t
        .commands
        .iter()
        .any(|c| c.starts_with("ha-manager groupadd ") && c.contains("--nodes \"")));
    assert!(t.commands.iter().any(|c| c.contains("--group ")));
    assert!(t.resources.iter().all(|r| r.sid.starts_with("vm:")));
}

#[test]
fn ha_translation_edge_cases() {
    let mut plan = placed_cluster_plan();
    // VM ohne vmid -> Warnung, keine Ressource.
    plan.vms[3].target_config.vmid = None;
    let t = translate_ha(&plan, 9);
    assert!(t.diagnostics.iter().any(|d| d.code == MIG_HA_NO_VMID));
    assert_eq!(t.resources.len(), 6);

    // Unbekannter Quell-Host ohne Mapping -> Warnung und keine Regel.
    let mut plan2 = placed_cluster_plan();
    plan2.ha_policy.as_mut().unwrap().host_mapping.clear();
    let t2 = translate_ha(&plan2, 9);
    assert!(t2
        .diagnostics
        .iter()
        .any(|d| d.code == diagnostics::MIG_HA_HOST_UNMAPPED));
    assert!(!t2.rules.iter().any(|r| r.source_rule_id == "rule-lic-host"));

    // HA in der Quelle aus: nur explizit priorisierte VMs erhalten Ressourcen.
    let mut plan3 = placed_cluster_plan();
    plan3.ha_policy.as_mut().unwrap().source_ha_enabled = Some(false);
    for vm in &mut plan3.vms {
        vm.ha.as_mut().unwrap().restart_priority = HaRestartPriority::ClusterDefault;
    }
    plan3.vms[0].ha.as_mut().unwrap().restart_priority = HaRestartPriority::High;
    let t3 = translate_ha(&plan3, 9);
    assert_eq!(t3.resources.len(), 1);

    // Eindeutige, saubere Regelnamen.
    let mut plan4 = placed_cluster_plan();
    plan4.placement_rules[0].rule_id =
        "Rule: DC!! trennen / sehr langer Name mit vielen Zeichen drin".to_string();
    plan4.placement_rules[1].rule_id = plan4.placement_rules[0].rule_id.clone();
    let t4 = translate_ha(&plan4, 9);
    let names: Vec<&str> = t4.rules.iter().map(|r| r.rule.as_str()).collect();
    let mut uniq = names.clone();
    uniq.sort();
    uniq.dedup();
    assert_eq!(uniq.len(), names.len());
    for n in names {
        assert!(n.len() <= 40);
        assert!(n
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));
    }
}

#[test]
fn generator_emits_ha_script_only_when_ha_data_present() {
    let base = sample_inventory_plan();
    let cfg = generate_configs(&base, None).unwrap();
    assert!(cfg.ha_script.is_none());
    let json = serde_json::to_string(&cfg).unwrap();
    assert!(!json.contains("ha_script"));

    let cfg2 = generate_configs(&placed_cluster_plan(), None).unwrap();
    let script = cfg2.ha_script.expect("HA-Skript");
    assert!(script.contains("ha-manager rules add resource-affinity"));
}

fn tiny_cutover_plan() -> MigrationPlan {
    let mut plan = sample_inventory_plan();
    plan.migration_groups.truncate(1);
    plan.migration_groups[0].order = 1;
    let g = plan.migration_groups[0].group_id.clone();
    plan.vms = [("A", 10), ("B", 5), ("C", 5)]
        .iter()
        .map(|(n, gb)| {
            let mut vm = make_vm(n, 2, 1, 1);
            vm.disks[0].virtual_size_bytes = Some(gb * GB);
            vm.change_tracking_enabled = Some(true);
            vm.target_config.migration_group_id = Some(g.clone());
            vm
        })
        .collect();
    plan.cutover_planning = Some(CutoverPlanningSettings {
        bandwidth_mbps: 80, // 10 MB/s nominal, 2 Streams -> 5 MB/s je Stream
        parallel_streams: 2,
        max_wave_downtime_minutes: 50,
        change_rate_percent_per_day: 10,
        warm_sync_interval_minutes: 144, // 10 %/Tag * 0,1 Tag = 1 % der Disk
        boot_overhead_minutes: 1,
        efficiency_percent: 100,
        target_import_mbps: 80, // 10 MB/s
        mode_override: None,
    });
    plan
}

#[test]
fn cutover_lpt_math_exact() {
    let c = plan_cutover(&tiny_cutover_plan());
    assert_eq!(c.waves.len(), 1);
    let w = &c.waves[0];
    // A: 10 GB / 5 MB/s = 2000 s + 10 GB / 10 MB/s = 1000 s + 60 s = 3060 s
    // B, C: 1000 + 500 + 60 = 1560 s. LPT auf 2 Streams: A | B+C = 3120 s.
    let by = |id: &str| w.vms.iter().find(|v| v.stable_id == id).unwrap();
    assert_eq!(by("A").cold_seconds, 3060);
    assert_eq!(by("B").cold_seconds, 1560);
    assert_eq!(by("A").stream, 0);
    assert_eq!(by("B").stream, 1);
    assert_eq!(by("C").stream, 1);
    assert_eq!(by("C").cold_start_offset_seconds, 1560);
    assert_eq!(w.cold_downtime_seconds, 3120);
    // Warm: Delta 1 %: A 100 MB -> 20 s + 1000 + 60 = 1080; B/C 50 MB -> 10 + 500 + 60 = 570.
    assert_eq!(by("A").warm_delta_bytes, 100_000_000);
    assert_eq!(by("A").warm_downtime_seconds, 1080);
    assert_eq!(by("B").warm_downtime_seconds, 570);
    assert_eq!(by("A").warm_precopy_seconds, 2000);
    assert_eq!(w.warm_downtime_seconds, 1140);
    assert_eq!(w.warm_precopy_seconds, 2000);
    // Fenster 3000 s: Cold ueberschreitet, Warm nicht -> Warm.
    assert!(w.exceeds_max_downtime_cold);
    assert!(!w.exceeds_max_downtime_warm);
    assert_eq!(w.recommended_mode, ExecutionMode::Warm);
    assert_eq!((w.start_offset_seconds, w.end_offset_seconds), (0, 1140));
    assert_eq!(c.total_cold_downtime_seconds, 3120);
    assert_eq!(c.total_warm_downtime_seconds, 1140);
    assert_eq!(c.total_schedule_seconds, 1140);
    assert!(!c
        .diagnostics
        .iter()
        .any(|d| d.code == MIG_CUTOVER_WAVE_OVER_WINDOW));
    assert_eq!(c, plan_cutover(&tiny_cutover_plan()), "deterministisch");
}

#[test]
fn cutover_waves_over_window_ungrouped_and_cbt_disabled() {
    let mut plan = tiny_cutover_plan();
    plan.cutover_planning
        .as_mut()
        .unwrap()
        .max_wave_downtime_minutes = 10;
    // B ohne CBT: Warm nutzt Cold-Zeit, keine Delta-Bytes.
    plan.vms[1].change_tracking_enabled = Some(false);
    // D ohne bekannte Gruppe bildet die letzte Welle.
    let mut d = make_vm("D", 2, 1, 1);
    d.disks[0].virtual_size_bytes = Some(GB);
    plan.vms.push(d);
    let c = plan_cutover(&plan);
    assert_eq!(c.waves.len(), 2);
    assert_eq!(c.waves[1].group_id, "ungrouped");
    let w = &c.waves[0];
    let b = w.vms.iter().find(|v| v.stable_id == "B").unwrap();
    assert!(!b.warm_capable);
    assert_eq!(b.warm_downtime_seconds, b.cold_seconds);
    assert_eq!(b.warm_delta_bytes, 0);
    assert!(w.exceeds_max_downtime_cold && w.exceeds_max_downtime_warm);
    assert!(c.diagnostics.iter().any(
        |d| d.code == MIG_CUTOVER_WAVE_OVER_WINDOW && d.severity == DiagnosticSeverity::Warning
    ));
    // Wellen laufen nacheinander.
    assert_eq!(
        c.waves[1].start_offset_seconds,
        c.waves[0].end_offset_seconds
    );

    // Override erzwingt Cold.
    plan.cutover_planning.as_mut().unwrap().mode_override = Some(ExecutionMode::Cold);
    let forced = plan_cutover(&plan);
    assert!(forced
        .waves
        .iter()
        .all(|w| w.recommended_mode == ExecutionMode::Cold));
}

#[test]
fn cutover_without_settings_uses_defaults() {
    let plan = sample_cluster_plan();
    let mut plan = plan;
    plan.cutover_planning = None;
    let c = plan_cutover(&plan);
    assert_eq!(c.settings, CutoverPlanningSettings::default());
    assert_eq!(c.waves.len(), 2);
    assert_eq!(c.waves.iter().map(|w| w.vm_count).sum::<u32>(), 8);
}

#[test]
fn validator_allows_warm_for_vmware_sources_and_validates_placement() {
    let mut plan = sample_cluster_plan();
    plan.execution_settings.mode = ExecutionMode::Warm;
    plan.source.provider_type = SourceProviderType::VmwareVcenter;
    let res = validate_plan(&plan);
    assert!(!res
        .diagnostics
        .iter()
        .any(|d| d.code == MIG_MODE_WARM_UNSUPPORTED));
    let cbt: Vec<_> = res
        .diagnostics
        .iter()
        .filter(|d| d.code == MIG_MODE_WARM_CBT_DISABLED)
        .collect();
    assert_eq!(cbt.len(), 1, "genau lic-01 hat CBT aus");
    assert_eq!(cbt[0].severity, DiagnosticSeverity::Warning);

    // Offline-Quelle bleibt blockiert.
    plan.source.provider_type = SourceProviderType::RvtoolsImport;
    assert!(validate_plan(&plan)
        .diagnostics
        .iter()
        .any(|d| d.code == MIG_MODE_WARM_UNSUPPORTED && d.severity == DiagnosticSeverity::Blocker));

    // Zu kleiner Cluster -> unplatzierte VM und N+1-Warnung im Validator-Ergebnis.
    let mut tight = sample_cluster_plan();
    for n in &mut tight.cluster_placement.as_mut().unwrap().nodes {
        n.ram_mb = 20_000;
    }
    let v = validate_plan(&tight);
    assert!(v
        .diagnostics
        .iter()
        .any(|d| d.code == MIG_PLACE_NO_CAPACITY));
    assert!(v
        .diagnostics
        .iter()
        .any(|d| d.code == MIG_PLACE_N1_VIOLATION));

    // Plan ohne Cluster-Konfiguration bleibt unveraendert.
    let base = validate_plan(&sample_inventory_plan());
    assert!(!base
        .diagnostics
        .iter()
        .any(|d| d.code.starts_with("MIG-PLACE")));
}

#[test]
fn rvtools_cluster_sheets_populate_rules_ha_and_cbt() {
    let read = |n: &str| std::fs::read(fixture_path(&format!("rvtools_csv/cluster/{n}"))).unwrap();
    let (vinfo, vcluster, vrules) = (read("vInfo.csv"), read("vCluster.csv"), read("vRules.csv"));
    let res = parse_rvtools_csv_bundle(
        &[
            ("vInfo.csv", vinfo.as_slice()),
            ("vCluster.csv", vcluster.as_slice()),
            ("vRules.csv", vrules.as_slice()),
        ],
        &ParserLimits::default(),
    )
    .unwrap();
    let plan = &res.plan;
    let id = |name: &str| {
        plan.vms
            .iter()
            .find(|v| v.name == name)
            .unwrap()
            .stable_id
            .clone()
    };

    let dc1 = plan.vms.iter().find(|v| v.name == "dc-01").unwrap();
    assert_eq!(dc1.change_tracking_enabled, Some(true));
    let ha = dc1.ha.as_ref().unwrap();
    assert_eq!(ha.restart_priority, HaRestartPriority::High);
    assert_eq!(
        ha.isolation_response,
        migrate_core::cluster::HaIsolationResponse::PowerOff
    );
    assert_eq!(ha.vm_monitoring.as_deref(), Some("vmMonitoringOnly"));
    let app1 = plan.vms.iter().find(|v| v.name == "app-01").unwrap();
    assert_eq!(app1.change_tracking_enabled, Some(false));
    assert_eq!(
        plan.vms
            .iter()
            .find(|v| v.name == "app-02")
            .unwrap()
            .ha
            .as_ref()
            .unwrap()
            .restart_priority,
        HaRestartPriority::Disabled
    );
    assert!(plan
        .vms
        .iter()
        .find(|v| v.name == "lic-01")
        .unwrap()
        .ha
        .is_none());

    let policy = plan.ha_policy.as_ref().expect("HA-Richtlinie aus vCluster");
    assert_eq!(policy.source_ha_enabled, Some(true));
    assert_eq!(policy.source_drs_enabled, Some(true));
    assert_eq!(
        policy.source_default_restart_priority,
        HaRestartPriority::Medium
    );

    assert_eq!(plan.placement_rules.len(), 5);
    let anti = &plan.placement_rules[0];
    assert_eq!(anti.kind, PlacementRuleKind::VmVmAntiAffinity);
    assert_eq!(anti.enforcement, RuleEnforcement::Must);
    assert_eq!(anti.origin, RuleOrigin::Rvtools);
    assert_eq!(anti.vm_ids, vec![id("dc-01"), id("dc-02")]);
    let aff = &plan.placement_rules[1];
    assert_eq!(aff.kind, PlacementRuleKind::VmVmAffinity);
    assert_eq!(aff.vm_ids.len(), 2);
    let host = &plan.placement_rules[2];
    assert_eq!(host.kind, PlacementRuleKind::VmHostAffinity);
    assert_eq!(host.source_hosts, vec!["esxi-03.example.local".to_string()]);
    assert!(!plan.placement_rules[3].enabled);
    // Unbekannte VM wird mit Warnung ignoriert.
    assert_eq!(plan.placement_rules[4].vm_ids, vec![id("dc-01")]);
    assert!(res
        .diagnostics
        .iter()
        .any(|d| d.severity == DiagnosticSeverity::Warning && d.message.contains("ghost-vm")));
    // Plan bleibt exportierbar.
    export_plan_json(plan).expect("Export ohne Secret-Fund");
}

#[test]
fn rvtools_without_optional_columns_still_parses() {
    let vinfo = b"VM,VM ID,VI SDK UUID,Powerstate,CPUs,Memory\nweb,vm-1,vc-1,poweredOn,2,2048\n";
    let rules = b"Name,Type\nhalb,VM-VM Anti-Affinity\n";
    let res = parse_rvtools_csv_bundle(
        &[
            ("vInfo.csv", vinfo.as_slice()),
            ("vRules.csv", rules.as_slice()),
        ],
        &ParserLimits::default(),
    )
    .unwrap();
    assert!(res.plan.vms[0].ha.is_none());
    assert!(res.plan.vms[0].change_tracking_enabled.is_none());
    assert!(res.plan.ha_policy.is_none());
    assert_eq!(res.plan.placement_rules.len(), 1);
    assert!(res.plan.placement_rules[0].vm_ids.is_empty());
}

#[test]
fn phase3_plan_roundtrip_keeps_old_digests_stable() {
    // Ein Plan ohne Phase-3-Felder serialisiert exakt wie vorher (keine neuen Schluessel).
    let base = sample_inventory_plan();
    let json = serde_json::to_string(&base).unwrap();
    for key in [
        "cluster_placement",
        "placement_rules",
        "ha_policy",
        "cutover_planning",
        "change_tracking_enabled",
    ] {
        assert!(!json.contains(key), "{key} darf nicht serialisiert werden");
    }
    let exported = export_plan_json(&sample_cluster_plan()).unwrap();
    let back = parse_plan_json(&exported).unwrap();
    assert_eq!(back.placement_rules.len(), 3);
}
