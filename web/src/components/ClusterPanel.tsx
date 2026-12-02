import React, { useMemo } from 'react';
import type {
  ClusterPlacementConfig,
  NodeUsage,
  PlacementNode,
  PlacementResult,
  PlacementStrategy,
} from '../types/cluster';
import type { MigrationPlan } from '../types/plan';
import {
  defaultClusterConfig,
  MIB_PER_GIB,
  parseNonNegativeInt,
  usagePercent,
} from '../utils/cluster';
import { formatBytes } from '../utils/format';
import { DiagnosticList } from './DiagnosticList';

interface ClusterPanelProps {
  plan: MigrationPlan | null;
  busy: boolean;
  result: PlacementResult | null;
  resultStale: boolean;
  /** Lokale Änderung ohne WASM-Aufruf; Berechnung nur über die Schaltflächen. */
  onPlanChange: (next: MigrationPlan) => void;
  onSolve: () => void;
  onApply: () => void;
  onLoadSampleCluster: () => void;
  onExportReport: () => void;
}

const MIB = 1024 * 1024;
const GIB = 1024 ** 3;

interface UsageBarProps {
  label: string;
  used: number;
  capacity: number;
  usedText: string;
  capacityText: string;
}

export const UsageBar: React.FC<UsageBarProps> = ({
  label,
  used,
  capacity,
  usedText,
  capacityText,
}) => {
  const pct = usagePercent(used, capacity);
  const level = pct > 100 ? 'überbucht' : pct >= 90 ? 'knapp' : 'ok';
  const fillClass =
    level === 'überbucht'
      ? 'progress-fill progress-fill-error'
      : level === 'knapp'
        ? 'progress-fill progress-fill-warn'
        : 'progress-fill';
  return (
    <div className="usage-cell">
      <div
        className="progress-track"
        role="meter"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={Math.min(pct, 100)}
        aria-valuetext={`${pct} Prozent belegt`}
      >
        <div className={fillClass} style={{ width: `${Math.min(pct, 100)}%` }} />
      </div>
      <span className="usage-text">
        {usedText} / {capacityText} ({pct} %)
        {level === 'überbucht' ? ' - überbucht' : level === 'knapp' ? ' - knapp' : ''}
      </span>
    </div>
  );
};

const NodeUsageTable: React.FC<{ nodes: NodeUsage[] }> = ({ nodes }) => (
  <div className="table-scroll" tabIndex={0}>
    <table className="data-table" data-testid="node-usage-table">
      <caption className="sr-only">Auslastung je Ziel-Node nach der Platzierung</caption>
      <thead>
        <tr>
          <th scope="col">Node</th>
          <th scope="col">VMs</th>
          <th scope="col">RAM</th>
          <th scope="col">vCPU</th>
          <th scope="col">Storage</th>
        </tr>
      </thead>
      <tbody>
        {nodes.map((n) => (
          <tr key={n.name}>
            <th scope="row" className="mono">
              {n.name}
              {n.online ? null : <span className="badge badge-warn"> offline</span>}
            </th>
            <td className="num">{n.vm_count}</td>
            <td>
              <UsageBar
                label={`RAM ${n.name}`}
                used={n.ram_mb_used}
                capacity={n.ram_mb_capacity}
                usedText={formatBytes(n.ram_mb_used * MIB)}
                capacityText={formatBytes(n.ram_mb_capacity * MIB)}
              />
            </td>
            <td>
              <UsageBar
                label={`vCPU ${n.name}`}
                used={n.vcpu_used}
                capacity={n.vcpu_capacity}
                usedText={String(n.vcpu_used)}
                capacityText={String(n.vcpu_capacity)}
              />
            </td>
            <td>
              <UsageBar
                label={`Storage ${n.name}`}
                used={n.storage_gb_used}
                capacity={n.storage_gb_capacity}
                usedText={formatBytes(n.storage_gb_used * GIB)}
                capacityText={formatBytes(n.storage_gb_capacity * GIB)}
              />
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  </div>
);

export const NPlusOnePanel: React.FC<{
  result: PlacementResult;
  vmNames: Map<string, string>;
}> = ({ result, vmNames }) => {
  const r = result.n_plus_one;
  const rows = [
    {
      label: 'RAM',
      demand: formatBytes(r.ram_mb_demand * MIB),
      capacity: formatBytes(r.ram_mb_capacity_n_minus_1 * MIB),
      headroom: r.ram_headroom_percent,
    },
    {
      label: 'vCPU',
      demand: String(r.vcpu_demand),
      capacity: String(r.vcpu_capacity_n_minus_1),
      headroom: r.vcpu_headroom_percent,
    },
    {
      label: 'Storage',
      demand: formatBytes(r.storage_gb_demand * GIB),
      capacity: formatBytes(r.storage_gb_capacity_n_minus_1 * GIB),
      headroom: r.storage_headroom_percent,
    },
  ];
  return (
    <div className="stack-md" data-testid="nplus-panel">
      <div className="row-wrap">
        <span
          className={r.satisfied ? 'badge badge-ok' : 'badge badge-error'}
          data-testid="nplus-status"
        >
          {r.satisfied ? 'N+1 erfüllt' : 'N+1 nicht erfüllt'}
        </span>
        <span className="muted">
          Grösster Node: <strong className="mono">{r.largest_node ?? 'keiner'}</strong>
        </span>
      </div>
      {!r.satisfied ? (
        <div className="alert alert-error" role="alert">
          Fiele {r.largest_node ? `der Node ${r.largest_node}` : 'der grösste Node'} aus, reicht die
          verbleibende Kapazität nicht für alle VMs. Negative Reserve bedeutet Unterdeckung.
        </div>
      ) : null}
      <div className="table-scroll" tabIndex={0}>
        <table className="data-table" data-testid="nplus-headroom-table">
          <caption className="sr-only">Reserve nach Ausfall des grössten Nodes</caption>
          <thead>
            <tr>
              <th scope="col">Ressource</th>
              <th scope="col">Bedarf</th>
              <th scope="col">Kapazität ohne grössten Node</th>
              <th scope="col">Reserve</th>
              <th scope="col">Bewertung</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.label}>
                <th scope="row">{row.label}</th>
                <td className="num">{row.demand}</td>
                <td className="num">{row.capacity}</td>
                <td className="num">{row.headroom} %</td>
                <td>{row.headroom < 0 ? 'Unterdeckung' : 'Ausreichend'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <h4 className="section-heading">Ausfallsimulation je Node</h4>
      <div className="table-scroll" tabIndex={0}>
        <table className="data-table" data-testid="failure-simulation-table">
          <caption className="sr-only">Simulation des Ausfalls jedes einzelnen Nodes</caption>
          <thead>
            <tr>
              <th scope="col">Ausfallender Node</th>
              <th scope="col">Evakuierbar</th>
              <th scope="col">Nicht unterbringbare VMs</th>
            </tr>
          </thead>
          <tbody>
            {r.simulations.map((s) => (
              <tr key={s.failed_node}>
                <th scope="row" className="mono">
                  {s.failed_node}
                </th>
                <td>{s.evacuable ? 'Ja' : 'Nein'}</td>
                <td>
                  {s.stranded_vm_ids.length === 0
                    ? 'keine'
                    : s.stranded_vm_ids.map((id) => vmNames.get(id) ?? id).join(', ')}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};

export const ClusterPanel: React.FC<ClusterPanelProps> = ({
  plan,
  busy,
  result,
  resultStale,
  onPlanChange,
  onSolve,
  onApply,
  onLoadSampleCluster,
  onExportReport,
}) => {
  const cfg = plan?.cluster_placement ?? null;

  const vmNames = useMemo(() => {
    const m = new Map<string, string>();
    for (const vm of plan?.vms ?? []) m.set(vm.stable_id, vm.name);
    return m;
  }, [plan]);

  if (!plan) {
    return <div className="empty-state">Noch kein Inventar geladen. Importieren Sie es in Schritt 1 (Dateiimport).</div>;
  }

  const setConfig = (next: ClusterPlacementConfig) =>
    onPlanChange({ ...plan, cluster_placement: next });

  const patchConfig = (patch: Partial<ClusterPlacementConfig>) => {
    if (cfg) setConfig({ ...cfg, ...patch });
  };

  const patchNode = (idx: number, patch: Partial<PlacementNode>) => {
    if (!cfg) return;
    const oldName = cfg.nodes[idx]?.name;
    const nodes = cfg.nodes.map((n, i) => (i === idx ? { ...n, ...patch } : n));
    let next: MigrationPlan = { ...plan, cluster_placement: { ...cfg, nodes } };
    // Umbenennung in Regeln und Host-Mapping nachziehen, damit keine toten Verweise entstehen.
    if (patch.name !== undefined && oldName !== undefined && oldName !== patch.name) {
      const rename = (n: string) => (n === oldName ? (patch.name as string) : n);
      next = {
        ...next,
        placement_rules: (plan.placement_rules ?? []).map((r) =>
          r.nodes && r.nodes.includes(oldName) ? { ...r, nodes: r.nodes.map(rename) } : r,
        ),
        ha_policy: plan.ha_policy
          ? {
              ...plan.ha_policy,
              host_mapping: (plan.ha_policy.host_mapping ?? []).map((m) => ({
                ...m,
                target_node: rename(m.target_node),
              })),
            }
          : plan.ha_policy,
      };
    }
    onPlanChange(next);
  };

  const addNode = () => {
    if (!cfg) return;
    let n = cfg.nodes.length + 1;
    while (cfg.nodes.some((x) => x.name === `pve-${String(n).padStart(2, '0')}`)) n += 1;
    const last = cfg.nodes[cfg.nodes.length - 1];
    setConfig({
      ...cfg,
      nodes: [
        ...cfg.nodes,
        {
          name: `pve-${String(n).padStart(2, '0')}`,
          ram_mb: last?.ram_mb ?? 128 * MIB_PER_GIB,
          vcpu: last?.vcpu ?? 64,
          storage_gb: last?.storage_gb ?? 4000,
          online: true,
        },
      ],
    });
  };

  const removeNode = (idx: number) => {
    if (!cfg) return;
    setConfig({ ...cfg, nodes: cfg.nodes.filter((_, i) => i !== idx) });
  };

  const names = cfg?.nodes.map((n) => n.name.trim()) ?? [];
  const duplicateNames = names.filter((n, i) => names.indexOf(n) !== i);
  const emptyNames = names.some((n) => n === '');
  const configProblem =
    !cfg || cfg.nodes.length === 0
      ? 'Mindestens ein Ziel-Node ist nötig.'
      : emptyNames
        ? 'Jeder Node braucht einen Namen.'
        : duplicateNames.length > 0
          ? `Node-Namen müssen eindeutig sein (doppelt: ${[...new Set(duplicateNames)].join(', ')}).`
          : null;
  const selectedCount = plan.vms.filter((v) => v.selected).length;

  return (
    <div className="stack-md" data-testid="cluster-panel">
      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Ziel-Cluster &amp; N+1</h2>
          <div className="row-wrap">
            <button
              type="button"
              className="btn btn-sm"
              disabled={busy}
              onClick={onLoadSampleCluster}
              data-testid="load-sample-cluster-btn"
            >
              Beispiel-Cluster laden
            </button>
          </div>
        </div>
        <p className="muted" style={{ marginTop: 0 }}>
          Beschreiben Sie die Ziel-Nodes. Die Platzierung rechnet lokal im Browser und teilt die{' '}
          {selectedCount} ausgewählten VMs unter Beachtung von Overcommit, Reserve und
          Affinitätsregeln auf die Nodes auf. Eingaben lösen keine Berechnung aus; starten Sie sie
          mit einer der beiden Schaltflächen.
        </p>

        {!cfg ? (
          <div className="empty-state">
            Noch kein Ziel-Cluster im Plan.
            <div style={{ marginTop: 8 }}>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => setConfig(defaultClusterConfig())}
                data-testid="create-default-cluster-btn"
              >
                Cluster mit drei Standard-Nodes anlegen
              </button>
            </div>
          </div>
        ) : (
          <>
            <div className="table-scroll" tabIndex={0}>
              <table className="data-table" data-testid="cluster-node-table">
                <caption className="sr-only">Ziel-Nodes des Proxmox-Clusters</caption>
                <thead>
                  <tr>
                    <th scope="col">Name</th>
                    <th scope="col">RAM (GiB)</th>
                    <th scope="col">vCPU (Threads)</th>
                    <th scope="col">Storage (GiB)</th>
                    <th scope="col">Online</th>
                    <th scope="col">Aktion</th>
                  </tr>
                </thead>
                <tbody>
                  {cfg.nodes.map((n, idx) => (
                    <tr key={idx}>
                      <td>
                        <input
                          className="input mono"
                          aria-label={`Name von Node ${idx + 1}`}
                          value={n.name}
                          onChange={(e) => patchNode(idx, { name: e.target.value })}
                        />
                      </td>
                      <td>
                        <input
                          type="number"
                          min={1}
                          className="input num num-input"
                          aria-label={`RAM in GiB von ${n.name || `Node ${idx + 1}`}`}
                          value={n.ram_mb / MIB_PER_GIB}
                          onChange={(e) => {
                            const gib = Number.parseFloat(e.target.value);
                            patchNode(idx, {
                              ram_mb: Number.isFinite(gib) && gib > 0 ? Math.round(gib * MIB_PER_GIB) : 0,
                            });
                          }}
                        />
                      </td>
                      <td>
                        <input
                          type="number"
                          min={1}
                          className="input num num-input"
                          aria-label={`vCPU von ${n.name || `Node ${idx + 1}`}`}
                          value={n.vcpu}
                          onChange={(e) => patchNode(idx, { vcpu: parseNonNegativeInt(e.target.value) })}
                        />
                      </td>
                      <td>
                        <input
                          type="number"
                          min={0}
                          className="input num num-input"
                          aria-label={`Storage in GiB von ${n.name || `Node ${idx + 1}`}`}
                          value={n.storage_gb}
                          onChange={(e) =>
                            patchNode(idx, { storage_gb: parseNonNegativeInt(e.target.value) })
                          }
                        />
                      </td>
                      <td>
                        <input
                          type="checkbox"
                          aria-label={`${n.name || `Node ${idx + 1}`} ist online`}
                          checked={n.online}
                          onChange={(e) => patchNode(idx, { online: e.target.checked })}
                        />
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-danger btn-sm"
                          aria-label={`${n.name || `Node ${idx + 1}`} entfernen`}
                          onClick={() => removeNode(idx)}
                        >
                          Entfernen
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div style={{ marginTop: 16 }}>
              <button type="button" className="btn btn-sm" onClick={addNode} data-testid="add-node-btn">
                Node hinzufügen
              </button>
            </div>

            <h3 className="section-heading" style={{ marginTop: 28 }}>
              Kapazitätsmodell
            </h3>
            <div className="field-grid">
              <div className="field">
                <label htmlFor="cl-cpu-oc">vCPU-Overcommit (%)</label>
                <input
                  id="cl-cpu-oc"
                  type="number"
                  min={100}
                  className="input num"
                  value={cfg.cpu_overcommit_percent}
                  onChange={(e) =>
                    patchConfig({ cpu_overcommit_percent: parseNonNegativeInt(e.target.value) })
                  }
                />
              </div>
              <div className="field">
                <label htmlFor="cl-ram-oc">RAM-Overcommit (%)</label>
                <input
                  id="cl-ram-oc"
                  type="number"
                  min={100}
                  className="input num"
                  value={cfg.ram_overcommit_percent}
                  onChange={(e) =>
                    patchConfig({ ram_overcommit_percent: parseNonNegativeInt(e.target.value) })
                  }
                />
              </div>
              <div className="field">
                <label htmlFor="cl-st-oc">Storage-Overcommit (%)</label>
                <input
                  id="cl-st-oc"
                  type="number"
                  min={100}
                  className="input num"
                  value={cfg.storage_overcommit_percent}
                  onChange={(e) =>
                    patchConfig({ storage_overcommit_percent: parseNonNegativeInt(e.target.value) })
                  }
                />
              </div>
              <div className="field">
                <label htmlFor="cl-reserve">RAM-Reserve je Node (MiB)</label>
                <input
                  id="cl-reserve"
                  type="number"
                  min={0}
                  className="input num"
                  value={cfg.ram_reserve_mb_per_node}
                  onChange={(e) =>
                    patchConfig({ ram_reserve_mb_per_node: parseNonNegativeInt(e.target.value) })
                  }
                />
              </div>
              <div className="field">
                <label htmlFor="cl-shared">Gemeinsamer Storage (GiB, 0 = nur lokal)</label>
                <input
                  id="cl-shared"
                  type="number"
                  min={0}
                  className="input num"
                  value={cfg.shared_storage_gb}
                  onChange={(e) =>
                    patchConfig({ shared_storage_gb: parseNonNegativeInt(e.target.value) })
                  }
                />
              </div>
              <div className="field">
                <label htmlFor="cl-strategy">Strategie</label>
                <select
                  id="cl-strategy"
                  className="select"
                  value={cfg.strategy}
                  onChange={(e) => patchConfig({ strategy: e.target.value as PlacementStrategy })}
                >
                  <option value="balanced">Ausgewogen (gleichmässig verteilen)</option>
                  <option value="pack">Dicht packen (Nodes nacheinander füllen)</option>
                </select>
              </div>
            </div>
            <label className="checkbox-row" style={{ marginTop: 10 }}>
              <input
                type="checkbox"
                checked={cfg.require_n_plus_one}
                onChange={(e) => patchConfig({ require_n_plus_one: e.target.checked })}
              />
              <span>
                N+1 verlangen: Nach Ausfall des grössten Nodes müssen alle VMs weiter Platz haben.
              </span>
            </label>

            {configProblem ? (
              <div className="alert alert-warn" role="alert" style={{ marginTop: 10 }}>
                {configProblem}
              </div>
            ) : null}

            <div className="row-wrap" style={{ marginTop: 12 }}>
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy || configProblem !== null}
                onClick={onApply}
                data-testid="apply-placement-btn"
              >
                Automatisch platzieren
              </button>
              <button
                type="button"
                className="btn"
                disabled={busy || configProblem !== null}
                onClick={onSolve}
                data-testid="solve-placement-btn"
              >
                Nur prüfen (Plan unverändert)
              </button>
              <button
                type="button"
                className="btn"
                disabled={!result}
                onClick={onExportReport}
                data-testid="export-placement-report-btn"
              >
                Placement-Bericht (JSON)
              </button>
            </div>
          </>
        )}
      </div>

      {result ? (
        <div className="panel" data-testid="placement-result">
          <div className="panel-header">
            <h3 className="section-heading" style={{ margin: 0 }}>
              Platzierungsergebnis
            </h3>
            <div className="row-wrap">
              <span className="badge">Platziert: {result.assignments.length}</span>
              <span className={result.unplaced.length > 0 ? 'badge badge-error' : 'badge badge-ok'}>
                Nicht platziert: {result.unplaced.length}
              </span>
              {resultStale ? (
                <span className="badge badge-warn" data-testid="placement-stale">
                  Ergebnis veraltet: Eingaben wurden geändert
                </span>
              ) : null}
            </div>
          </div>

          <h4 className="section-heading">Auslastung je Node</h4>
          <NodeUsageTable nodes={result.nodes} />

          <h4 className="section-heading" style={{ marginTop: 16 }}>
            N+1-Prüfung
          </h4>
          <NPlusOnePanel result={result} vmNames={vmNames} />

          {result.unplaced.length > 0 ? (
            <>
              <h4 className="section-heading" style={{ marginTop: 16 }}>
                Nicht platzierte VMs ({result.unplaced.length})
              </h4>
              <div className="table-scroll" tabIndex={0}>
                <table className="data-table" data-testid="unplaced-table">
                  <caption className="sr-only">VMs ohne passenden Ziel-Node</caption>
                  <thead>
                    <tr>
                      <th scope="col">VM</th>
                      <th scope="col">Code</th>
                      <th scope="col">Grund</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.unplaced.map((u) => (
                      <tr key={u.stable_id}>
                        <th scope="row">{u.vm_name}</th>
                        <td className="mono">{u.code}</td>
                        <td>{u.reason}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          ) : null}

          <h4 className="section-heading" style={{ marginTop: 16 }}>
            Diagnose
          </h4>
          <DiagnosticList
            diagnostics={result.diagnostics}
            emptyMessage="Keine Diagnosemeldungen zur Platzierung."
          />
        </div>
      ) : null}
    </div>
  );
};
