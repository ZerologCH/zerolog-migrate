// Spiegelt crates/migrate-core/src/cluster/mod.rs. Ganzzahlige Prozentfelder wie im Kern.
import type { Diagnostic, ExecutionMode } from './plan';

export const PLACEMENT_STRATEGIES = ['balanced', 'pack'] as const;
export type PlacementStrategy = (typeof PLACEMENT_STRATEGIES)[number];

export const PLACEMENT_RULE_KINDS = [
  'vm_vm_anti_affinity',
  'vm_vm_affinity',
  'vm_host_affinity',
  'vm_host_anti_affinity',
] as const;
export type PlacementRuleKind = (typeof PLACEMENT_RULE_KINDS)[number];

export const RULE_ENFORCEMENTS = ['must', 'should'] as const;
export type RuleEnforcement = (typeof RULE_ENFORCEMENTS)[number];

export const RULE_ORIGINS = ['vsphere_drs', 'rvtools', 'user'] as const;
export type RuleOrigin = (typeof RULE_ORIGINS)[number];

export const HA_RESTART_PRIORITIES = [
  'disabled',
  'lowest',
  'low',
  'medium',
  'high',
  'highest',
  'cluster_default',
] as const;
export type HaRestartPriority = (typeof HA_RESTART_PRIORITIES)[number];

export const HA_ISOLATION_RESPONSES = ['none', 'power_off', 'shutdown', 'cluster_default'] as const;
export type HaIsolationResponse = (typeof HA_ISOLATION_RESPONSES)[number];

export const PVE_HA_STATES = ['started', 'stopped', 'ignored'] as const;
export type PveHaState = (typeof PVE_HA_STATES)[number];

export interface PlacementNode {
  name: string;
  ram_mb: number;
  vcpu: number;
  storage_gb: number;
  online: boolean;
  labels?: string[];
}

export interface ClusterPlacementConfig {
  nodes: PlacementNode[];
  cpu_overcommit_percent: number;
  ram_overcommit_percent: number;
  storage_overcommit_percent: number;
  ram_reserve_mb_per_node: number;
  shared_storage_gb: number;
  require_n_plus_one: boolean;
  strategy: PlacementStrategy;
}

export interface PlacementRule {
  rule_id: string;
  name: string;
  kind: PlacementRuleKind;
  enforcement: RuleEnforcement;
  enabled: boolean;
  vm_ids: string[];
  nodes?: string[];
  source_hosts?: string[];
  origin: RuleOrigin;
}

export interface VmHaSettings {
  restart_priority: HaRestartPriority;
  isolation_response: HaIsolationResponse;
  vm_monitoring?: string | null;
}

export interface HostMapping {
  source_host: string;
  target_node: string;
}

export interface HaPolicy {
  source_ha_enabled?: boolean | null;
  source_drs_enabled?: boolean | null;
  source_default_restart_priority: HaRestartPriority;
  source_default_isolation_response: HaIsolationResponse;
  host_mapping?: HostMapping[];
  translate_to_pve_ha: boolean;
  pve_ha_state: PveHaState;
  max_restart: number;
  max_relocate: number;
}

export interface CutoverPlanningSettings {
  bandwidth_mbps: number;
  parallel_streams: number;
  max_wave_downtime_minutes: number;
  change_rate_percent_per_day: number;
  warm_sync_interval_minutes: number;
  boot_overhead_minutes: number;
  efficiency_percent: number;
  target_import_mbps: number;
  mode_override?: ExecutionMode | null;
}

export interface PlacementAssignment {
  stable_id: string;
  vm_name: string;
  node: string;
  reason: string;
}

export interface UnplacedVm {
  stable_id: string;
  vm_name: string;
  code: string;
  reason: string;
}

export interface NodeUsage {
  name: string;
  online: boolean;
  vm_count: number;
  ram_mb_capacity: number;
  ram_mb_used: number;
  vcpu_capacity: number;
  vcpu_used: number;
  storage_gb_capacity: number;
  storage_gb_used: number;
}

export interface NodeFailureSimulation {
  failed_node: string;
  evacuable: boolean;
  stranded_vm_ids: string[];
}

export interface NPlusOneReport {
  satisfied: boolean;
  largest_node: string | null;
  ram_mb_demand: number;
  ram_mb_capacity_n_minus_1: number;
  vcpu_demand: number;
  vcpu_capacity_n_minus_1: number;
  storage_gb_demand: number;
  storage_gb_capacity_n_minus_1: number;
  ram_headroom_percent: number;
  vcpu_headroom_percent: number;
  storage_headroom_percent: number;
  simulations: NodeFailureSimulation[];
}

export interface PlacementResult {
  assignments: PlacementAssignment[];
  unplaced: UnplacedVm[];
  nodes: NodeUsage[];
  n_plus_one: NPlusOneReport;
  diagnostics: Diagnostic[];
}

export interface ApplyPlacementResponse<P> {
  plan: P;
  result: PlacementResult;
}

export type HaTranslationMode = 'native_rules' | 'groups';

export interface HaResourceSpec {
  sid: string;
  vm_stable_id: string;
  state: PveHaState;
  group?: string | null;
  max_restart: number;
  max_relocate: number;
  comment: string;
}

export interface HaGroupSpec {
  group: string;
  nodes: [string, number][];
  restricted: boolean;
  nofailback: boolean;
  comment: string;
}

export type HaRuleType = 'node_affinity' | 'resource_affinity';
export type HaAffinity = 'positive' | 'negative';

export interface HaRuleSpec {
  rule: string;
  rule_type: HaRuleType;
  resources: string[];
  nodes?: [string, number][];
  strict: boolean;
  affinity?: HaAffinity | null;
  comment: string;
  source_rule_id: string;
}

export interface HaTranslation {
  pve_major: number;
  mode: HaTranslationMode;
  resources: HaResourceSpec[];
  groups: HaGroupSpec[];
  rules: HaRuleSpec[];
  commands: string[];
  diagnostics: Diagnostic[];
}

export interface VmCutoverEstimate {
  stable_id: string;
  vm_name: string;
  disk_bytes: number;
  warm_capable: boolean;
  stream: number;
  cold_start_offset_seconds: number;
  cold_seconds: number;
  warm_precopy_seconds: number;
  warm_delta_bytes: number;
  warm_downtime_seconds: number;
}

export interface WaveEstimate {
  group_id: string;
  name: string;
  order: number;
  vm_count: number;
  total_disk_bytes: number;
  cold_downtime_seconds: number;
  warm_precopy_seconds: number;
  warm_downtime_seconds: number;
  exceeds_max_downtime_cold: boolean;
  exceeds_max_downtime_warm: boolean;
  recommended_mode: ExecutionMode;
  start_offset_seconds: number;
  end_offset_seconds: number;
  vms: VmCutoverEstimate[];
}

export interface CutoverPlan {
  settings: CutoverPlanningSettings;
  waves: WaveEstimate[];
  total_cold_downtime_seconds: number;
  total_warm_downtime_seconds: number;
  total_schedule_seconds: number;
  diagnostics: Diagnostic[];
}
