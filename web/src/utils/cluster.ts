import type {
  ClusterPlacementConfig,
  CutoverPlan,
  CutoverPlanningSettings,
  HaPolicy,
  PlacementResult,
  PlacementRuleKind,
  RuleEnforcement,
  RuleOrigin,
} from '../types/cluster';
import type { MigrationPlan } from '../types/plan';

export const MIB_PER_GIB = 1024;

export function defaultClusterConfig(): ClusterPlacementConfig {
  return {
    nodes: ['pve-01', 'pve-02', 'pve-03'].map((name) => ({
      name,
      ram_mb: 128 * MIB_PER_GIB,
      vcpu: 64,
      storage_gb: 4000,
      online: true,
    })),
    cpu_overcommit_percent: 400,
    ram_overcommit_percent: 100,
    storage_overcommit_percent: 100,
    ram_reserve_mb_per_node: 2048,
    shared_storage_gb: 0,
    require_n_plus_one: true,
    strategy: 'balanced',
  };
}

export function defaultCutoverSettings(): CutoverPlanningSettings {
  return {
    bandwidth_mbps: 1000,
    parallel_streams: 2,
    max_wave_downtime_minutes: 240,
    change_rate_percent_per_day: 5,
    warm_sync_interval_minutes: 30,
    boot_overhead_minutes: 5,
    efficiency_percent: 70,
    target_import_mbps: 4000,
    mode_override: null,
  };
}

export function defaultHaPolicy(): HaPolicy {
  return {
    source_default_restart_priority: 'cluster_default',
    source_default_isolation_response: 'cluster_default',
    host_mapping: [],
    translate_to_pve_ha: true,
    pve_ha_state: 'started',
    max_restart: 1,
    max_relocate: 1,
  };
}

/** Ganzzahl aus Eingabefeld, nie NaN und nie negativ. */
export function parseNonNegativeInt(raw: string, fallback = 0): number {
  const n = Number.parseInt(raw, 10);
  if (!Number.isFinite(n) || n < 0) return fallback;
  return n;
}

export function usagePercent(used: number, capacity: number): number {
  if (capacity <= 0) return used > 0 ? 100 : 0;
  return Math.round((used / capacity) * 100);
}

/** Kennung fuer "Ergebnis veraltet": alles, was die Platzierung beeinflusst. */
export function placementInputSignature(plan: MigrationPlan): string {
  return JSON.stringify([
    plan.cluster_placement ?? null,
    plan.placement_rules ?? [],
    plan.vms.map((v) => [v.stable_id, v.selected]),
  ]);
}

export function cutoverInputSignature(plan: MigrationPlan): string {
  return JSON.stringify([
    plan.cutover_planning ?? null,
    plan.migration_groups,
    plan.vms.map((v) => [
      v.stable_id,
      v.selected,
      v.target_config.migration_group_id ?? null,
      v.change_tracking_enabled ?? null,
    ]),
  ]);
}

export function haInputSignature(plan: MigrationPlan, pveMajor: number): string {
  return JSON.stringify([
    pveMajor,
    plan.ha_policy ?? null,
    plan.placement_rules ?? [],
    plan.vms.map((v) => [v.stable_id, v.target_config.vmid ?? null, v.ha ?? null]),
  ]);
}

export function ruleKindLabel(kind: PlacementRuleKind): string {
  switch (kind) {
    case 'vm_vm_anti_affinity':
      return 'VM-VM Anti-Affinitaet (getrennt)';
    case 'vm_vm_affinity':
      return 'VM-VM Affinitaet (zusammen)';
    case 'vm_host_affinity':
      return 'VM-Host Affinitaet (nur auf Nodes)';
    case 'vm_host_anti_affinity':
      return 'VM-Host Anti-Affinitaet (nicht auf Nodes)';
  }
}

export function ruleKindUsesNodes(kind: PlacementRuleKind): boolean {
  return kind === 'vm_host_affinity' || kind === 'vm_host_anti_affinity';
}

export function enforcementLabel(e: RuleEnforcement): string {
  return e === 'must' ? 'Muss' : 'Soll';
}

export function originLabel(o: RuleOrigin): string {
  switch (o) {
    case 'vsphere_drs':
      return 'vSphere DRS';
    case 'rvtools':
      return 'RVTools';
    case 'user':
      return 'Manuell';
  }
}

/** Eindeutige Regel-ID, die nicht mit bestehenden kollidiert. */
export function nextRuleId(existing: string[]): string {
  let n = existing.length + 1;
  while (existing.includes(`rule-user-${n}`)) n += 1;
  return `rule-user-${n}`;
}

/**
 * CSV-Zelle mit Anfuehrungszeichen nach RFC 4180. Texte, die mit =, +, - oder @ beginnen,
 * erhalten ein vorangestelltes Apostroph, damit Tabellenkalkulationen sie nicht als Formel lesen.
 */
export function csvCell(value: string | number | boolean | null | undefined): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  const guarded = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  return /[",\n\r]/.test(guarded) ? `"${guarded.replace(/"/g, '""')}"` : guarded;
}

export const CUTOVER_CSV_HEADER = [
  'wave_order',
  'wave_id',
  'wave_name',
  'vm_name',
  'vm_stable_id',
  'disk_bytes',
  'stream',
  'warm_capable',
  'cold_start_offset_seconds',
  'cold_seconds',
  'warm_precopy_seconds',
  'warm_delta_bytes',
  'warm_downtime_seconds',
  'wave_recommended_mode',
  'wave_exceeds_window_cold',
  'wave_exceeds_window_warm',
  'wave_start_offset_seconds',
  'wave_end_offset_seconds',
] as const;

/** Eine Zeile je VM; Wellenwerte werden pro Zeile wiederholt, damit die Datei filterbar bleibt. */
export function buildCutoverCsv(cutover: CutoverPlan): string {
  const lines: string[] = [CUTOVER_CSV_HEADER.join(',')];
  for (const wave of cutover.waves) {
    for (const vm of wave.vms) {
      lines.push(
        [
          wave.order,
          wave.group_id,
          wave.name,
          vm.vm_name,
          vm.stable_id,
          vm.disk_bytes,
          vm.stream + 1,
          vm.warm_capable,
          vm.cold_start_offset_seconds,
          vm.cold_seconds,
          vm.warm_precopy_seconds,
          vm.warm_delta_bytes,
          vm.warm_downtime_seconds,
          wave.recommended_mode,
          wave.exceeds_max_downtime_cold,
          wave.exceeds_max_downtime_warm,
          wave.start_offset_seconds,
          wave.end_offset_seconds,
        ]
          .map(csvCell)
          .join(','),
      );
    }
  }
  return `${lines.join('\r\n')}\r\n`;
}

export function buildPlacementReportJson(plan: MigrationPlan, result: PlacementResult): string {
  return JSON.stringify(
    {
      report: 'zerolog-migrate-placement',
      report_version: 1,
      plan_id: plan.plan_id,
      plan_digest: plan.plan_digest ?? null,
      cluster_placement: plan.cluster_placement ?? null,
      placement_rules: plan.placement_rules ?? [],
      result,
    },
    null,
    2,
  );
}
