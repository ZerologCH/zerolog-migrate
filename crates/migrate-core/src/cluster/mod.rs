//! Enterprise-Cluster-Planung (Phase 3): N+1-Platzierung, HA/DRS-Uebersetzung und
//! Cutover-/Wellenplanung.
//!
//! Dieses Modul definiert die kanonischen Vertragstypen, die Planer (WASM/Web), CLI und
//! Runner gemeinsam nutzen. Alle Plan-Felder sind optional und werden nur serialisiert,
//! wenn sie gesetzt sind, damit Digests bestehender v1-Plaene stabil bleiben.
//!
//! Ganzzahlige Prozent-/Ratio-Felder statt `f64`, damit die Typen `Eq` bleiben und
//! Plan-Digests deterministisch sind.

use serde::{Deserialize, Serialize};

use crate::models::{Diagnostic, ExecutionMode};

pub mod cutover;
pub mod ha;
pub mod placement;

fn default_true() -> bool {
    true
}
fn default_cpu_overcommit_percent() -> u32 {
    400
}
fn default_hundred() -> u32 {
    100
}
fn default_ram_reserve_mb() -> u64 {
    2048
}
fn default_one_u32() -> u32 {
    1
}

// ---------------------------------------------------------------------------
// Placement (Baustein 1)
// ---------------------------------------------------------------------------

/// Ein Ziel-Cluster-Node fuer die Platzierung. Kapazitaeten sind physische Werte
/// (vor Overcommit und Reserve).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementNode {
    pub name: String,
    pub ram_mb: u64,
    /// Logische CPUs (Threads) des Nodes.
    pub vcpu: u32,
    /// Fuer VM-Disks nutzbare Storage-Kapazitaet dieses Nodes in GiB. Bei Shared Storage
    /// (NFS/Ceph) wird die Kapazitaet ueber `shared_storage_gb` am Cluster modelliert.
    #[serde(default)]
    pub storage_gb: u64,
    #[serde(default = "default_true")]
    pub online: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlacementStrategy {
    /// Gleichmaessige Verteilung (niedrigste normierte Auslastung zuerst).
    #[default]
    Balanced,
    /// Dichte Packung (hoechste Auslastung, die noch passt, zuerst).
    Pack,
}

/// Cluster-Konfiguration fuer den N+1-Placement-Solver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterPlacementConfig {
    pub nodes: Vec<PlacementNode>,
    /// vCPU-Overcommit in Prozent (400 = 4:1).
    #[serde(default = "default_cpu_overcommit_percent")]
    pub cpu_overcommit_percent: u32,
    /// RAM-Overcommit in Prozent (100 = kein Overcommit).
    #[serde(default = "default_hundred")]
    pub ram_overcommit_percent: u32,
    /// Storage-Overcommit in Prozent (100 = Thick-Annahme).
    #[serde(default = "default_hundred")]
    pub storage_overcommit_percent: u32,
    /// Pro Node reservierter RAM fuer Hypervisor/Ceph/ZFS-ARC in MiB.
    #[serde(default = "default_ram_reserve_mb")]
    pub ram_reserve_mb_per_node: u64,
    /// Gemeinsam genutzter Storage (NFS/Ceph) in GiB. 0 = nur lokaler Storage pro Node.
    #[serde(default)]
    pub shared_storage_gb: u64,
    #[serde(default = "default_true")]
    pub require_n_plus_one: bool,
    #[serde(default)]
    pub strategy: PlacementStrategy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlacementRuleKind {
    /// VMs duerfen nicht auf demselben Node laufen (z. B. zwei Domain-Controller).
    VmVmAntiAffinity,
    /// VMs sollen gemeinsam auf demselben Node laufen.
    VmVmAffinity,
    /// VMs muessen/sollen auf den genannten Nodes laufen.
    VmHostAffinity,
    /// VMs duerfen/sollen nicht auf den genannten Nodes laufen.
    VmHostAntiAffinity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleEnforcement {
    /// Hart (vSphere "mandatory"/"must").
    Must,
    /// Weich (vSphere "should").
    #[default]
    Should,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleOrigin {
    /// Aus vSphere/vCenter-Discovery (DRS-Regeln).
    VsphereDrs,
    /// Aus RVTools-Export.
    Rvtools,
    /// Im Planer manuell angelegt.
    #[default]
    User,
}

/// Affinity-/Anti-Affinity-Regel im kanonischen Modell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementRule {
    pub rule_id: String,
    pub name: String,
    pub kind: PlacementRuleKind,
    #[serde(default)]
    pub enforcement: RuleEnforcement,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// `stable_id` der betroffenen VMs.
    pub vm_ids: Vec<String>,
    /// Ziel-Node-Namen (nur VmHost*). Fuer Quell-Hostnamen siehe `HaPolicy::host_mapping`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<String>,
    /// Quell-Hostnamen der vSphere-VM-Host-Regel (vor Mapping), nur informativ.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_hosts: Vec<String>,
    #[serde(default)]
    pub origin: RuleOrigin,
}

/// Zuweisung einer VM zu einem Node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacementAssignment {
    pub stable_id: String,
    pub vm_name: String,
    pub node: String,
    /// Kurzbegruendung (z. B. "balanced", "affinity:rule-1", "host-affinity:rule-2").
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnplacedVm {
    pub stable_id: String,
    pub vm_name: String,
    /// Diagnose-Code (z. B. `MIG-PLACE-NO-CAPACITY`).
    pub code: String,
    pub reason: String,
}

/// Auslastung eines Nodes nach der Platzierung (effektive Kapazitaet nach Overcommit/Reserve).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeUsage {
    pub name: String,
    pub online: bool,
    pub vm_count: u32,
    pub ram_mb_capacity: u64,
    pub ram_mb_used: u64,
    pub vcpu_capacity: u32,
    pub vcpu_used: u32,
    pub storage_gb_capacity: u64,
    pub storage_gb_used: u64,
}

/// Ergebnis einer simulierten Evakuierung eines Nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeFailureSimulation {
    pub failed_node: String,
    /// Alle VMs des ausgefallenen Nodes passen auf die verbleibenden Nodes.
    pub evacuable: bool,
    pub stranded_vm_ids: Vec<String>,
}

/// N+1-Bericht: Reicht die Reserve, wenn der groesste Node (bzw. jeder einzelne Node) ausfaellt?
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NPlusOneReport {
    pub satisfied: bool,
    /// Groesster Node nach effektiver RAM-Kapazitaet (Worst-Case fuer das Aggregat).
    pub largest_node: Option<String>,
    pub ram_mb_demand: u64,
    pub ram_mb_capacity_n_minus_1: u64,
    pub vcpu_demand: u32,
    pub vcpu_capacity_n_minus_1: u32,
    pub storage_gb_demand: u64,
    pub storage_gb_capacity_n_minus_1: u64,
    /// Freie Reserve nach Ausfall des groessten Nodes in Prozent der N-1-Kapazitaet
    /// (negativ = Unterdeckung).
    pub ram_headroom_percent: i32,
    pub vcpu_headroom_percent: i32,
    pub storage_headroom_percent: i32,
    /// Evakuierungssimulation fuer jeden Online-Node.
    pub simulations: Vec<NodeFailureSimulation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacementResult {
    pub assignments: Vec<PlacementAssignment>,
    pub unplaced: Vec<UnplacedVm>,
    pub nodes: Vec<NodeUsage>,
    pub n_plus_one: NPlusOneReport,
    pub diagnostics: Vec<Diagnostic>,
}

// ---------------------------------------------------------------------------
// HA / DRS (Baustein 2)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaRestartPriority {
    Disabled,
    Lowest,
    Low,
    Medium,
    High,
    Highest,
    #[default]
    ClusterDefault,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaIsolationResponse {
    None,
    PowerOff,
    Shutdown,
    #[default]
    ClusterDefault,
}

/// vSphere-HA-Einstellungen einer VM (Override oder Cluster-Default).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmHaSettings {
    #[serde(default)]
    pub restart_priority: HaRestartPriority,
    #[serde(default)]
    pub isolation_response: HaIsolationResponse,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_monitoring: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostMapping {
    pub source_host: String,
    pub target_node: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PveHaState {
    #[default]
    Started,
    Stopped,
    Ignored,
}

/// Quell-HA/DRS-Zustand und Uebersetzungsoptionen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HaPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ha_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_drs_enabled: Option<bool>,
    #[serde(default)]
    pub source_default_restart_priority: HaRestartPriority,
    #[serde(default)]
    pub source_default_isolation_response: HaIsolationResponse,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_mapping: Vec<HostMapping>,
    #[serde(default = "default_true")]
    pub translate_to_pve_ha: bool,
    #[serde(default)]
    pub pve_ha_state: PveHaState,
    #[serde(default = "default_one_u32")]
    pub max_restart: u32,
    #[serde(default = "default_one_u32")]
    pub max_relocate: u32,
}

impl Default for HaPolicy {
    fn default() -> Self {
        Self {
            source_ha_enabled: None,
            source_drs_enabled: None,
            source_default_restart_priority: HaRestartPriority::ClusterDefault,
            source_default_isolation_response: HaIsolationResponse::ClusterDefault,
            host_mapping: Vec::new(),
            translate_to_pve_ha: true,
            pve_ha_state: PveHaState::Started,
            max_restart: 1,
            max_relocate: 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaTranslationMode {
    /// PVE >= 9: native HA-Rules (`node-affinity`, `resource-affinity`).
    NativeRules,
    /// PVE 7/8: HA-Gruppen + Placement-Pinning (keine negative VM-VM-Regel moeglich).
    Groups,
}

/// `POST /cluster/ha/resources`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaResourceSpec {
    /// `vm:<vmid>`
    pub sid: String,
    pub vm_stable_id: String,
    pub state: PveHaState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    pub max_restart: u32,
    pub max_relocate: u32,
    pub comment: String,
}

/// `POST /cluster/ha/groups` (nur PVE 7/8)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaGroupSpec {
    pub group: String,
    /// `(node, priority)`; hoehere Prioritaet wird bevorzugt.
    pub nodes: Vec<(String, u32)>,
    pub restricted: bool,
    pub nofailback: bool,
    pub comment: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaRuleType {
    NodeAffinity,
    ResourceAffinity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaAffinity {
    Positive,
    Negative,
}

/// `POST /cluster/ha/rules` (PVE >= 9)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaRuleSpec {
    pub rule: String,
    pub rule_type: HaRuleType,
    /// `vm:<vmid>`-Liste.
    pub resources: Vec<String>,
    /// Nur `node-affinity`: `(node, priority)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<(String, u32)>,
    /// Nur `node-affinity`.
    #[serde(default)]
    pub strict: bool,
    /// Nur `resource-affinity`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub affinity: Option<HaAffinity>,
    pub comment: String,
    /// Ursprungsregel im Plan.
    pub source_rule_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaTranslation {
    pub pve_major: u32,
    pub mode: HaTranslationMode,
    pub resources: Vec<HaResourceSpec>,
    pub groups: Vec<HaGroupSpec>,
    pub rules: Vec<HaRuleSpec>,
    /// Gleichwertige `ha-manager`-Befehle (Doku/Audit, werden nicht ausgefuehrt).
    pub commands: Vec<String>,
    pub diagnostics: Vec<Diagnostic>,
}

// ---------------------------------------------------------------------------
// Cutover / Wellen (Baustein 3)
// ---------------------------------------------------------------------------

fn default_bandwidth_mbps() -> u32 {
    1000
}
fn default_parallel_streams() -> u32 {
    2
}
fn default_max_wave_downtime_minutes() -> u32 {
    240
}
fn default_change_rate_percent_per_day() -> u32 {
    5
}
fn default_warm_sync_interval_minutes() -> u32 {
    30
}
fn default_boot_overhead_minutes() -> u32 {
    5
}
fn default_efficiency_percent() -> u32 {
    70
}
fn default_target_import_mbps() -> u32 {
    4000
}

/// Parameter der Cutover-Planung pro Welle (Wellen = `migration_groups`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CutoverPlanningSettings {
    /// Verfuegbare Bandbreite Quelle -> Runner in Mbit/s.
    #[serde(default = "default_bandwidth_mbps")]
    pub bandwidth_mbps: u32,
    #[serde(default = "default_parallel_streams")]
    pub parallel_streams: u32,
    #[serde(default = "default_max_wave_downtime_minutes")]
    pub max_wave_downtime_minutes: u32,
    /// Geschaetzte Aenderungsrate der Disks pro Tag in Prozent (fuer Warm-Deltas).
    #[serde(default = "default_change_rate_percent_per_day")]
    pub change_rate_percent_per_day: u32,
    /// Abstand des letzten Delta-Syncs vor dem Cutover in Minuten.
    #[serde(default = "default_warm_sync_interval_minutes")]
    pub warm_sync_interval_minutes: u32,
    /// Shutdown + Boot + Health-Check pro VM in Minuten.
    #[serde(default = "default_boot_overhead_minutes")]
    pub boot_overhead_minutes: u32,
    /// Protokolleffizienz in Prozent der Nennbandbreite.
    #[serde(default = "default_efficiency_percent")]
    pub efficiency_percent: u32,
    /// Runner -> PVE Importrate in Mbit/s. Der PVE-Import liegt auch bei Warm-Migration
    /// im Cutover-Fenster (PVE-REST bietet kein blockweises Patchen der Ziel-Disk).
    #[serde(default = "default_target_import_mbps")]
    pub target_import_mbps: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode_override: Option<ExecutionMode>,
}

impl Default for CutoverPlanningSettings {
    fn default() -> Self {
        Self {
            bandwidth_mbps: default_bandwidth_mbps(),
            parallel_streams: default_parallel_streams(),
            max_wave_downtime_minutes: default_max_wave_downtime_minutes(),
            change_rate_percent_per_day: default_change_rate_percent_per_day(),
            warm_sync_interval_minutes: default_warm_sync_interval_minutes(),
            boot_overhead_minutes: default_boot_overhead_minutes(),
            efficiency_percent: default_efficiency_percent(),
            target_import_mbps: default_target_import_mbps(),
            mode_override: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmCutoverEstimate {
    pub stable_id: String,
    pub vm_name: String,
    pub disk_bytes: u64,
    /// CBT verfuegbar/aktivierbar (nicht explizit deaktiviert, Quelle unterstuetzt es).
    pub warm_capable: bool,
    /// Stream-Index (0-basiert) im Wellen-Schedule.
    pub stream: u32,
    pub cold_start_offset_seconds: u64,
    pub cold_seconds: u64,
    pub warm_precopy_seconds: u64,
    pub warm_delta_bytes: u64,
    pub warm_downtime_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaveEstimate {
    pub group_id: String,
    pub name: String,
    pub order: u32,
    pub vm_count: u32,
    pub total_disk_bytes: u64,
    pub cold_downtime_seconds: u64,
    pub warm_precopy_seconds: u64,
    pub warm_downtime_seconds: u64,
    pub exceeds_max_downtime_cold: bool,
    pub exceeds_max_downtime_warm: bool,
    pub recommended_mode: ExecutionMode,
    /// Startzeitpunkt der Welle relativ zum Cutover-Beginn (Wellen laufen nacheinander).
    pub start_offset_seconds: u64,
    pub end_offset_seconds: u64,
    pub vms: Vec<VmCutoverEstimate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CutoverPlan {
    pub settings: CutoverPlanningSettings,
    pub waves: Vec<WaveEstimate>,
    pub total_cold_downtime_seconds: u64,
    pub total_warm_downtime_seconds: u64,
    /// Gesamtdauer des Zeitplans mit der jeweils empfohlenen Methode pro Welle.
    pub total_schedule_seconds: u64,
    pub diagnostics: Vec<Diagnostic>,
}
