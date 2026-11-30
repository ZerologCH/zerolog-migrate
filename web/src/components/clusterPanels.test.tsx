import { fireEvent, render, screen, within } from '@testing-library/react';
import React, { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import type { OfflineAdapter } from '../adapters/OfflineAdapter';
import { OfflinePlanner } from '../features/offline/OfflinePlanner';
import type {
  CutoverPlan,
  HaTranslation,
  PlacementResult,
} from '../types/cluster';
import type { MigrationPlan, ValidationResult, VmPlan } from '../types/plan';
import { buildCutoverCsv, buildPlacementReportJson, csvCell } from '../utils/cluster';
import { AffinityHaPanel } from './AffinityHaPanel';
import { ClusterPanel } from './ClusterPanel';
import { CutoverPanel } from './CutoverPanel';

function makeVm(i: number): VmPlan {
  return {
    stable_id: `vc:vm-${i}`,
    name: `srv-${i}`,
    selected: true,
    tags: [],
    power_state: 'powered_on',
    vmware_tools_status: 'running',
    guest_os_family: 'linux',
    firmware: 'bios',
    omit_iso_on_target: false,
    special_workload: 'none',
    disks: [],
    nics: [],
    target_config: {
      cpu_model: 'x86-64-v2-AES',
      machine_type: 'q35',
      efi_policy: 'none',
      tpm_policy: 'none',
      boot_order: [],
      priority: 50,
      depends_on_vms: [],
      guest_adaptation_policy: 'none',
      health_checks: [],
      disk_overrides: [],
      nic_overrides: [],
    },
  };
}

function makePlan(vmCount = 4): MigrationPlan {
  return {
    schema_version: '1.0.0',
    plan_id: 'plan-cluster',
    created_at: '2026-11-30T00:00:00Z',
    source: { provider_type: 'rvtools_import', license_status: 'unknown', capabilities: [] },
    target: {
      provider_type: 'proxmox_ve',
      storage_allowlist: [],
      storage_denylist: [],
      nodes: [],
      storages: [],
      networks: [],
    },
    backup_policy: { enabled: true, verify_after_write: true, skip_acknowledged: false },
    execution_settings: {
      mode: 'cold',
      max_parallel_global: 2,
      max_parallel_per_host: 1,
      max_parallel_per_datastore: 1,
      bandwidth_limit_mbps: null,
      storage_reserve_percent: 15,
      power_on_target: false,
      shutdown_policy: 'graceful_only',
      shutdown_timeout_seconds: 300,
      mac_policy: 'preserve',
      continue_on_independent_failure: false,
    },
    network_mappings: [],
    storage_mappings: [],
    migration_groups: [],
    vms: Array.from({ length: vmCount }, (_, i) => makeVm(i + 1)),
    diagnostics: [],
    cluster_placement: {
      nodes: [
        { name: 'pve-01', ram_mb: 131072, vcpu: 64, storage_gb: 4000, online: true },
        { name: 'pve-02', ram_mb: 131072, vcpu: 64, storage_gb: 4000, online: true },
      ],
      cpu_overcommit_percent: 400,
      ram_overcommit_percent: 100,
      storage_overcommit_percent: 100,
      ram_reserve_mb_per_node: 4096,
      shared_storage_gb: 0,
      require_n_plus_one: true,
      strategy: 'balanced',
    },
    placement_rules: [
      {
        rule_id: 'rule-dc',
        name: 'Domain-Controller trennen',
        kind: 'vm_vm_anti_affinity',
        enforcement: 'must',
        enabled: true,
        vm_ids: ['vc:vm-1', 'vc:vm-2'],
        origin: 'vsphere_drs',
      },
    ],
  };
}

const VIOLATION: PlacementResult = {
  assignments: [{ stable_id: 'vc:vm-1', vm_name: 'srv-1', node: 'pve-01', reason: 'balanced' }],
  unplaced: [
    {
      stable_id: 'vc:vm-4',
      vm_name: 'srv-4',
      code: 'MIG-PLACE-NO-CAPACITY',
      reason: 'Kein Node mit freiem RAM',
    },
  ],
  nodes: [
    {
      name: 'pve-01',
      online: true,
      vm_count: 3,
      ram_mb_capacity: 100000,
      ram_mb_used: 95000,
      vcpu_capacity: 256,
      vcpu_used: 40,
      storage_gb_capacity: 4000,
      storage_gb_used: 1000,
    },
    {
      name: 'pve-02',
      online: true,
      vm_count: 0,
      ram_mb_capacity: 100000,
      ram_mb_used: 0,
      vcpu_capacity: 256,
      vcpu_used: 0,
      storage_gb_capacity: 4000,
      storage_gb_used: 0,
    },
  ],
  n_plus_one: {
    satisfied: false,
    largest_node: 'pve-01',
    ram_mb_demand: 95000,
    ram_mb_capacity_n_minus_1: 50000,
    vcpu_demand: 40,
    vcpu_capacity_n_minus_1: 128,
    storage_gb_demand: 1000,
    storage_gb_capacity_n_minus_1: 4000,
    ram_headroom_percent: -90,
    vcpu_headroom_percent: 69,
    storage_headroom_percent: 75,
    simulations: [
      { failed_node: 'pve-01', evacuable: false, stranded_vm_ids: ['vc:vm-2'] },
      { failed_node: 'pve-02', evacuable: true, stranded_vm_ids: [] },
    ],
  },
  diagnostics: [
    {
      code: 'MIG-PLACE-N1-VIOLATED',
      severity: 'warning',
      object_id: 'cluster',
      object_type: 'cluster',
      message: 'N+1 nicht erfuellt',
      cause: 'RAM reicht nach Ausfall nicht',
      remediation: 'Node ergaenzen',
    },
  ],
};

function ClusterHarness(props: {
  initial: MigrationPlan;
  result?: PlacementResult | null;
  onApply?: () => void;
  onSolve?: () => void;
}) {
  const [plan, setPlan] = useState(props.initial);
  return (
    <>
      <ClusterPanel
        plan={plan}
        busy={false}
        result={props.result ?? null}
        resultStale={false}
        onPlanChange={setPlan}
        onSolve={props.onSolve ?? vi.fn()}
        onApply={props.onApply ?? vi.fn()}
        onLoadSampleCluster={vi.fn()}
        onExportReport={vi.fn()}
      />
      <output data-testid="plan-json">{JSON.stringify(plan.cluster_placement)}</output>
      <output data-testid="rules-json">{JSON.stringify(plan.placement_rules)}</output>
    </>
  );
}

function currentConfig() {
  return JSON.parse(screen.getByTestId('plan-json').textContent ?? 'null');
}

describe('ClusterPanel: Node-Bearbeitung', () => {
  it('bearbeitet, ergaenzt und entfernt Nodes ohne Berechnung auszuloesen', () => {
    const onSolve = vi.fn();
    const onApply = vi.fn();
    render(<ClusterHarness initial={makePlan()} onSolve={onSolve} onApply={onApply} />);

    fireEvent.change(screen.getByLabelText('RAM in GiB von pve-01'), { target: { value: '256' } });
    fireEvent.change(screen.getByLabelText('vCPU von pve-01'), { target: { value: '96' } });
    fireEvent.change(screen.getByLabelText('Storage in GiB von pve-01'), { target: { value: '8000' } });
    fireEvent.click(screen.getByLabelText('pve-02 ist online'));
    fireEvent.change(screen.getByLabelText('Name von Node 2'), { target: { value: 'pve-b' } });
    let cfg = currentConfig();
    expect(cfg.nodes[0]).toMatchObject({ ram_mb: 262144, vcpu: 96, storage_gb: 8000 });
    expect(cfg.nodes[1]).toMatchObject({ name: 'pve-b', online: false });

    fireEvent.click(screen.getByTestId('add-node-btn'));
    cfg = currentConfig();
    expect(cfg.nodes).toHaveLength(3);
    expect(cfg.nodes[2].name).toBe('pve-03');

    fireEvent.click(screen.getByLabelText('pve-b entfernen'));
    cfg = currentConfig();
    expect(cfg.nodes.map((n: { name: string }) => n.name)).toEqual(['pve-01', 'pve-03']);

    fireEvent.change(screen.getByLabelText('vCPU-Overcommit (%)'), { target: { value: '300' } });
    fireEvent.change(screen.getByLabelText('Strategie'), { target: { value: 'pack' } });
    fireEvent.click(screen.getByLabelText(/N\+1 verlangen/));
    cfg = currentConfig();
    expect(cfg).toMatchObject({
      cpu_overcommit_percent: 300,
      strategy: 'pack',
      require_n_plus_one: false,
    });

    expect(onSolve).not.toHaveBeenCalled();
    expect(onApply).not.toHaveBeenCalled();
  });

  it('benennt Nodes auch in Regeln um und sperrt doppelte Namen', () => {
    const plan = makePlan();
    plan.placement_rules = [
      {
        rule_id: 'r-host',
        name: 'Lizenz',
        kind: 'vm_host_affinity',
        enforcement: 'must',
        enabled: true,
        vm_ids: ['vc:vm-1'],
        nodes: ['pve-01'],
        origin: 'user',
      },
    ];
    const onApply = vi.fn();
    render(<ClusterHarness initial={plan} onApply={onApply} />);
    fireEvent.change(screen.getByLabelText('Name von Node 1'), { target: { value: 'pve-a' } });
    expect(JSON.parse(screen.getByTestId('rules-json').textContent ?? '[]')[0].nodes).toEqual(['pve-a']);

    fireEvent.change(screen.getByLabelText('Name von Node 2'), { target: { value: 'pve-a' } });
    expect(screen.getByText(/Node-Namen muessen eindeutig sein/)).toBeInTheDocument();
    expect(screen.getByTestId('apply-placement-btn')).toBeDisabled();
  });

  it('startet die Berechnung nur ueber die Schaltflaechen', () => {
    const onSolve = vi.fn();
    const onApply = vi.fn();
    render(<ClusterHarness initial={makePlan()} onSolve={onSolve} onApply={onApply} />);
    fireEvent.click(screen.getByTestId('apply-placement-btn'));
    fireEvent.click(screen.getByTestId('solve-placement-btn'));
    expect(onApply).toHaveBeenCalledTimes(1);
    expect(onSolve).toHaveBeenCalledTimes(1);
  });
});

describe('ClusterPanel: Ergebnis und N+1', () => {
  it('zeigt Auslastung mit Zahlen, verletztes N+1, Ausfallsimulation und nicht platzierte VMs', () => {
    render(<ClusterHarness initial={makePlan()} result={VIOLATION} />);

    const usage = screen.getByTestId('node-usage-table');
    // Zahlen stehen als Text neben dem Balken, nicht nur als Farbe.
    expect(within(usage).getByText(/95\s*%/)).toBeInTheDocument();
    expect(within(usage).getAllByRole('meter').length).toBe(6);
    expect(within(usage).getByRole('meter', { name: 'RAM pve-01' })).toHaveAttribute(
      'aria-valuenow',
      '95',
    );

    expect(screen.getByTestId('nplus-status')).toHaveTextContent('N+1 nicht erfuellt');
    const headroom = screen.getByTestId('nplus-headroom-table');
    expect(within(headroom).getByText('-90 %')).toBeInTheDocument();
    expect(within(headroom).getByText('Unterdeckung')).toBeInTheDocument();
    expect(screen.getByText('pve-01', { selector: 'strong' })).toBeInTheDocument();

    const sim = screen.getByTestId('failure-simulation-table');
    const rows = within(sim).getAllByRole('row');
    expect(within(rows[1]!).getByText('Nein')).toBeInTheDocument();
    expect(within(rows[1]!).getByText('srv-2')).toBeInTheDocument();
    expect(within(rows[2]!).getByText('Ja')).toBeInTheDocument();

    const unplaced = screen.getByTestId('unplaced-table');
    expect(within(unplaced).getByText('srv-4')).toBeInTheDocument();
    expect(within(unplaced).getByText('MIG-PLACE-NO-CAPACITY')).toBeInTheDocument();
    expect(screen.getByText('MIG-PLACE-N1-VIOLATED')).toBeInTheDocument();
  });

  it('markiert ueberbuchte Nodes im Text', () => {
    const over: PlacementResult = {
      ...VIOLATION,
      nodes: [{ ...VIOLATION.nodes[0]!, ram_mb_used: 120000 }],
    };
    render(<ClusterHarness initial={makePlan()} result={over} />);
    expect(screen.getByText(/120 %.*ueberbucht/)).toBeInTheDocument();
  });
});

const HA_BASE = {
  resources: [
    {
      sid: 'vm:301',
      vm_stable_id: 'vc:vm-1',
      state: 'started' as const,
      group: null,
      max_restart: 1,
      max_relocate: 1,
      comment: '',
    },
  ],
  diagnostics: [],
};

const HA_V8: HaTranslation = {
  ...HA_BASE,
  pve_major: 8,
  mode: 'groups',
  resources: [{ ...HA_BASE.resources[0]!, group: 'grp-lic' }],
  groups: [
    {
      group: 'grp-lic',
      nodes: [
        ['pve-02', 1],
        ['pve-03', 1],
      ],
      restricted: true,
      nofailback: false,
      comment: 'Lizenz',
    },
  ],
  rules: [],
  commands: ['ha-manager groupadd grp-lic --nodes pve-02:1,pve-03:1 --restricted 1'],
  diagnostics: [
    {
      code: 'MIG-HA-ANTI-AFFINITY-UNSUPPORTED',
      severity: 'warning',
      object_id: 'rule-dc',
      object_type: 'rule',
      message: 'Anti-Affinitaet unter PVE 8 nicht abbildbar',
      cause: 'Keine Ressourcen-Regeln',
      remediation: 'Manuell auf getrennte Nodes pinnen',
    },
  ],
};

const HA_V9: HaTranslation = {
  ...HA_BASE,
  pve_major: 9,
  mode: 'native_rules',
  groups: [],
  rules: [
    {
      rule: 'rule-dc',
      rule_type: 'resource_affinity',
      resources: ['vm:301', 'vm:302'],
      strict: false,
      affinity: 'negative',
      comment: '',
      source_rule_id: 'rule-dc',
    },
  ],
  commands: ['ha-manager rules add resource-affinity rule-dc --resources vm:301,vm:302 --affinity negative'],
};

function renderHa(translation: HaTranslation | null, major: number, extra?: Partial<React.ComponentProps<typeof AffinityHaPanel>>) {
  return render(
    <AffinityHaPanel
      plan={makePlan()}
      busy={false}
      pveMajor={major}
      onPveMajorChange={vi.fn()}
      translation={translation}
      translationStale={false}
      onPlanChange={vi.fn()}
      onTranslate={vi.fn()}
      {...extra}
    />,
  );
}

describe('AffinityHaPanel', () => {
  it('zeigt Regeln mit Herkunft und meldet Versionswechsel', () => {
    const onPveMajorChange = vi.fn();
    renderHa(null, 9, { onPveMajorChange });
    const table = screen.getByTestId('rules-table');
    expect(within(table).getByText('Domain-Controller trennen')).toBeInTheDocument();
    expect(within(table).getByText('vSphere DRS')).toBeInTheDocument();
    expect(within(table).getByText('srv-1, srv-2')).toBeInTheDocument();
    fireEvent.change(screen.getByTestId('pve-major-select'), { target: { value: '8' } });
    expect(onPveMajorChange).toHaveBeenCalledWith(8);
  });

  it('PVE 8: HA-Gruppen, Warnung und Befehle, keine Regeltabelle', () => {
    renderHa(HA_V8, 8);
    expect(screen.getByTestId('ha-mode')).toHaveTextContent('HA-Gruppen (PVE 8)');
    expect(screen.getByTestId('ha-degraded-note')).toBeInTheDocument();
    expect(within(screen.getByTestId('ha-groups-table')).getByText('pve-02 (Prio 1), pve-03 (Prio 1)')).toBeInTheDocument();
    expect(screen.queryByTestId('ha-rules-table')).toBeNull();
    expect(within(screen.getByTestId('ha-resources-table')).getByText('vm:301')).toBeInTheDocument();
    expect(screen.getByText('MIG-HA-ANTI-AFFINITY-UNSUPPORTED')).toBeInTheDocument();
    expect(screen.getByTestId('ha-commands')).toHaveTextContent('ha-manager groupadd grp-lic');
  });

  it('PVE 9: native Regeln, keine Gruppentabelle', () => {
    renderHa(HA_V9, 9);
    expect(screen.getByTestId('ha-mode')).toHaveTextContent('Native HA-Regeln (PVE 9)');
    expect(screen.queryByTestId('ha-degraded-note')).toBeNull();
    expect(screen.queryByTestId('ha-groups-table')).toBeNull();
    const rules = screen.getByTestId('ha-rules-table');
    expect(within(rules).getByText('resource-affinity')).toBeInTheDocument();
    expect(within(rules).getByText('negativ (getrennt)')).toBeInTheDocument();
    expect(screen.getByTestId('ha-commands')).toHaveTextContent('rules add resource-affinity');
  });

  it('legt Regeln an, bearbeitet sie und entfernt sie', () => {
    const onPlanChange = vi.fn();
    renderHa(null, 9, { onPlanChange });
    fireEvent.click(screen.getByTestId('add-rule-btn'));
    const added = onPlanChange.mock.calls[0]![0] as MigrationPlan;
    expect(added.placement_rules).toHaveLength(2);
    expect(added.placement_rules![1]).toMatchObject({ origin: 'user', enabled: true, vm_ids: [] });

    fireEvent.click(screen.getByLabelText('Regel Domain-Controller trennen entfernen'));
    const removed = onPlanChange.mock.calls[1]![0] as MigrationPlan;
    expect(removed.placement_rules).toHaveLength(0);
  });

  it('waehlt VMs per Namenssuche in der Regel', () => {
    const onPlanChange = vi.fn();
    renderHa(null, 9, { onPlanChange });
    fireEvent.click(screen.getByLabelText('Regel Domain-Controller trennen bearbeiten'));
    const editor = screen.getByTestId('rule-editor');
    fireEvent.change(within(editor).getByLabelText(/VMs suchen/), { target: { value: 'srv-3' } });
    fireEvent.click(within(editor).getByLabelText('srv-3'));
    const next = onPlanChange.mock.calls[0]![0] as MigrationPlan;
    expect(next.placement_rules![0]!.vm_ids).toEqual(['vc:vm-1', 'vc:vm-2', 'vc:vm-3']);
  });
});

const CUTOVER: CutoverPlan = {
  settings: {
    bandwidth_mbps: 1000,
    parallel_streams: 2,
    max_wave_downtime_minutes: 120,
    change_rate_percent_per_day: 5,
    warm_sync_interval_minutes: 30,
    boot_overhead_minutes: 5,
    efficiency_percent: 70,
    target_import_mbps: 4000,
  },
  waves: [
    {
      group_id: 'group-core',
      name: 'Kerndienste',
      order: 1,
      vm_count: 2,
      total_disk_bytes: 300 * 1024 ** 3,
      cold_downtime_seconds: 3 * 3600 + 120,
      warm_precopy_seconds: 5400,
      warm_downtime_seconds: 1500,
      exceeds_max_downtime_cold: true,
      exceeds_max_downtime_warm: false,
      recommended_mode: 'warm',
      start_offset_seconds: 0,
      end_offset_seconds: 1500,
      vms: [
        {
          stable_id: 'vc:vm-1',
          vm_name: 'srv-1',
          disk_bytes: 200 * 1024 ** 3,
          warm_capable: true,
          stream: 0,
          cold_start_offset_seconds: 0,
          cold_seconds: 7200,
          warm_precopy_seconds: 3600,
          warm_delta_bytes: 5 * 1024 ** 3,
          warm_downtime_seconds: 1200,
        },
        {
          stable_id: 'vc:vm-2',
          vm_name: '=cmd|calc,evil',
          disk_bytes: 100 * 1024 ** 3,
          warm_capable: false,
          stream: 1,
          cold_start_offset_seconds: 0,
          cold_seconds: 3600,
          warm_precopy_seconds: 0,
          warm_delta_bytes: 0,
          warm_downtime_seconds: 3600,
        },
      ],
    },
    {
      group_id: 'group-apps',
      name: 'Anwendungen',
      order: 2,
      vm_count: 1,
      total_disk_bytes: 50 * 1024 ** 3,
      cold_downtime_seconds: 1800,
      warm_precopy_seconds: 600,
      warm_downtime_seconds: 900,
      exceeds_max_downtime_cold: true,
      exceeds_max_downtime_warm: false,
      recommended_mode: 'cold',
      start_offset_seconds: 1500,
      end_offset_seconds: 3300,
      vms: [],
    },
  ],
  total_cold_downtime_seconds: 5000,
  total_warm_downtime_seconds: 2400,
  total_schedule_seconds: 3300,
  diagnostics: [],
};

describe('CutoverPanel', () => {
  function renderCutover(cutover: CutoverPlan | null, extra?: Partial<React.ComponentProps<typeof CutoverPanel>>) {
    return render(
      <CutoverPanel
        plan={makePlan()}
        busy={false}
        cutover={cutover}
        cutoverStale={false}
        onPlanChange={vi.fn()}
        onCalculate={vi.fn()}
        onExportCsv={vi.fn()}
        {...extra}
      />,
    );
  }

  it('zeigt den Importhinweis auch ohne Ergebnis', () => {
    renderCutover(null);
    expect(screen.getByTestId('cutover-import-note')).toHaveTextContent(
      /Auch bei Warm-Migration liegt der Import .* im Cutover-Fenster/,
    );
    expect(screen.getByTestId('export-cutover-csv-btn')).toBeDisabled();
  });

  it('zeigt Wellenzahlen, Fensterstatus, Empfehlung und Summen', () => {
    renderCutover(CUTOVER);
    const row = screen.getByTestId('wave-row-group-core');
    expect(within(row).getByText('300 GiB')).toBeInTheDocument();
    expect(within(row).getByText('3 h 2 min')).toBeInTheDocument(); // Cold
    expect(within(row).getByText('1 h 30 min')).toBeInTheDocument(); // Pre-Copy
    expect(within(row).getByText('25 min')).toBeInTheDocument(); // Warm-Downtime
    expect(within(row).getByText('Cold: Fenster ueberschritten')).toBeInTheDocument();
    expect(within(row).getByText('Warm: im Fenster')).toBeInTheDocument();
    expect(within(row).getByText('Warm', { selector: '.badge' })).toBeInTheDocument();
    expect(within(screen.getByTestId('wave-row-group-apps')).getByText('Cold', { selector: '.badge' })).toBeInTheDocument();

    const totals = screen.getByTestId('cutover-totals');
    expect(within(totals).getByText('55 min')).toBeInTheDocument(); // Gesamtdauer
    expect(within(totals).getByText('40 min')).toBeInTheDocument();
    expect(screen.getByTestId('cutover-timeline')).toHaveTextContent('1. Kerndienste');
    expect(screen.getByTestId('cutover-timeline')).toHaveTextContent('Fenster ueberschritten');
  });

  it('klappt VM-Details je Welle auf', () => {
    renderCutover(CUTOVER);
    expect(screen.queryByTestId('wave-vms-group-core')).toBeNull();
    fireEvent.click(screen.getByLabelText('Details der Welle Kerndienste anzeigen'));
    const vms = screen.getByTestId('wave-vms-group-core');
    expect(within(vms).getByText('srv-1')).toBeInTheDocument();
    expect(within(vms).getByText('5.0 GiB')).toBeInTheDocument();
    expect(within(vms).getByText('Nein')).toBeInTheDocument();
  });

  it('aendert Annahmen ohne Berechnung', () => {
    const onPlanChange = vi.fn();
    const onCalculate = vi.fn();
    renderCutover(null, { onPlanChange, onCalculate });
    fireEvent.change(screen.getByLabelText('Bandbreite Quelle zu Runner (Mbit/s)'), {
      target: { value: '10000' },
    });
    fireEvent.change(screen.getByLabelText('Methode erzwingen'), { target: { value: 'warm' } });
    expect((onPlanChange.mock.calls[0]![0] as MigrationPlan).cutover_planning?.bandwidth_mbps).toBe(10000);
    expect((onPlanChange.mock.calls[1]![0] as MigrationPlan).cutover_planning?.mode_override).toBe('warm');
    expect(onCalculate).not.toHaveBeenCalled();
  });
});

describe('Exporte', () => {
  it('erzeugt Cutover-CSV mit Kopfzeile, einer Zeile je VM und Formelschutz', () => {
    const csv = buildCutoverCsv(CUTOVER);
    const lines = csv.trim().split('\r\n');
    expect(lines[0]).toBe(
      'wave_order,wave_id,wave_name,vm_name,vm_stable_id,disk_bytes,stream,warm_capable,cold_start_offset_seconds,cold_seconds,warm_precopy_seconds,warm_delta_bytes,warm_downtime_seconds,wave_recommended_mode,wave_exceeds_window_cold,wave_exceeds_window_warm,wave_start_offset_seconds,wave_end_offset_seconds',
    );
    expect(lines).toHaveLength(3);
    expect(lines[1]).toBe(
      `1,group-core,Kerndienste,srv-1,vc:vm-1,${200 * 1024 ** 3},1,true,0,7200,3600,${5 * 1024 ** 3},1200,warm,true,false,0,1500`,
    );
    // Name beginnt mit "=" und enthaelt Komma: Apostroph davor und in Anfuehrungszeichen.
    expect(lines[2]).toContain(`"'=cmd|calc,evil"`);
  });

  it('csvCell maskiert Anfuehrungszeichen und Zeilenumbrueche', () => {
    expect(csvCell('a"b')).toBe('"a""b"');
    expect(csvCell('x\ny')).toBe('"x\ny"');
    expect(csvCell(null)).toBe('');
    expect(csvCell(12)).toBe('12');
  });

  it('Placement-Bericht enthaelt Konfiguration, Regeln und Ergebnis', () => {
    const report = JSON.parse(buildPlacementReportJson(makePlan(), VIOLATION));
    expect(report.plan_id).toBe('plan-cluster');
    expect(report.cluster_placement.nodes).toHaveLength(2);
    expect(report.placement_rules[0].rule_id).toBe('rule-dc');
    expect(report.result.n_plus_one.satisfied).toBe(false);
  });
});

describe('OfflinePlanner Cluster-Ablauf mit gemocktem Adapter', () => {
  function makeAdapter(plan: MigrationPlan) {
    const validation = {
      diagnostics: [],
      capacity: null,
      has_blockers: false,
      blocker_count: 0,
      warning_count: 0,
      info_count: 0,
      plan_digest: 'sha256:' + 'a'.repeat(64),
    } as unknown as ValidationResult;
    const placed: MigrationPlan = {
      ...plan,
      vms: plan.vms.map((v) => ({ ...v, target_config: { ...v.target_config, target_node: 'pve-01' } })),
    };
    const adapter = {
      getLocalSaveEnabled: () => false,
      hasLocalSavedData: () => false,
      persistIfAllowed: vi.fn(),
      loadSampleClusterPlan: vi.fn().mockResolvedValue({ plan, validation }),
      solvePlacement: vi.fn().mockResolvedValue(VIOLATION),
      applyPlacement: vi.fn().mockResolvedValue({ plan: placed, result: VIOLATION, validation }),
      translateHa: vi.fn().mockResolvedValue(HA_V9),
      planCutover: vi.fn().mockResolvedValue(CUTOVER),
      validatePlan: vi.fn().mockResolvedValue(validation),
    };
    return adapter;
  }

  it('laedt den Beispiel-Cluster, platziert und rechnet bei 250 VMs nur auf Knopfdruck', async () => {
    const plan = makePlan(250);
    const adapter = makeAdapter(plan);
    render(
      <OfflinePlanner adapter={adapter as unknown as OfflineAdapter} wasmReady wasmError={null} />,
    );
    fireEvent.click(screen.getByTestId('load-sample-cluster-import-btn'));
    expect(await screen.findByTestId('planner-status')).toHaveTextContent(
      'Beispiel-Cluster geladen (2 Nodes, 250 VMs)',
    );

    fireEvent.click(screen.getByRole('tab', { name: '6. Ziel-Cluster & N+1' }));
    fireEvent.change(screen.getByLabelText('vCPU von pve-01'), { target: { value: '80' } });
    fireEvent.change(screen.getByLabelText('vCPU von pve-01'), { target: { value: '81' } });
    expect(adapter.solvePlacement).not.toHaveBeenCalled();
    expect(adapter.applyPlacement).not.toHaveBeenCalled();
    expect(adapter.validatePlan).not.toHaveBeenCalled(); // keine Validierung je Eingabe

    fireEvent.click(screen.getByTestId('apply-placement-btn'));
    expect(await screen.findByTestId('placement-result')).toBeInTheDocument();
    expect(adapter.applyPlacement).toHaveBeenCalledTimes(1);
    const sent = adapter.applyPlacement.mock.calls[0]![0] as MigrationPlan;
    expect(sent.cluster_placement!.nodes[0]!.vcpu).toBe(81);

    // Weitere Eingabe macht das Ergebnis als veraltet kenntlich.
    fireEvent.change(screen.getByLabelText('vCPU von pve-01'), { target: { value: '90' } });
    expect(screen.getByTestId('placement-stale')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: '7. Affinitaet & HA' }));
    fireEvent.click(screen.getByTestId('translate-ha-btn'));
    expect(await screen.findByTestId('ha-translation')).toBeInTheDocument();
    expect(adapter.translateHa).toHaveBeenCalledWith(expect.anything(), 9);

    fireEvent.click(screen.getByRole('tab', { name: '8. Cutover & Wellen' }));
    fireEvent.click(screen.getByTestId('calculate-cutover-btn'));
    expect(await screen.findByTestId('cutover-wave-table')).toBeInTheDocument();
  });
});
