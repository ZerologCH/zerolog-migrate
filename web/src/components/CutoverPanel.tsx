import React, { useState } from 'react';
import type { CutoverPlan, CutoverPlanningSettings, WaveEstimate } from '../types/cluster';
import type { ExecutionMode, MigrationPlan } from '../types/plan';
import { defaultCutoverSettings, parseNonNegativeInt } from '../utils/cluster';
import { formatBytes, formatDuration } from '../utils/format';
import { DiagnosticList } from './DiagnosticList';

interface CutoverPanelProps {
  plan: MigrationPlan | null;
  busy: boolean;
  cutover: CutoverPlan | null;
  cutoverStale: boolean;
  onPlanChange: (next: MigrationPlan) => void;
  onCalculate: () => void;
  onExportCsv: () => void;
}

type NumericKey = Exclude<keyof CutoverPlanningSettings, 'mode_override'>;

const SETTING_FIELDS: { key: NumericKey; label: string; min: number }[] = [
  { key: 'bandwidth_mbps', label: 'Bandbreite Quelle zu Runner (Mbit/s)', min: 1 },
  { key: 'efficiency_percent', label: 'Protokolleffizienz (%)', min: 1 },
  { key: 'parallel_streams', label: 'Parallele Streams je Welle', min: 1 },
  { key: 'target_import_mbps', label: 'Importrate Runner zu PVE (Mbit/s)', min: 1 },
  { key: 'max_wave_downtime_minutes', label: 'Maximale Downtime je Welle (min)', min: 1 },
  { key: 'change_rate_percent_per_day', label: 'Änderungsrate der Disks (% pro Tag)', min: 0 },
  { key: 'warm_sync_interval_minutes', label: 'Abstand letzter Delta-Sync (min)', min: 1 },
  { key: 'boot_overhead_minutes', label: 'Shutdown, Boot und Prüfung je VM (min)', min: 0 },
];

function modeLabel(mode: ExecutionMode): string {
  return mode === 'warm' ? 'Warm' : 'Cold';
}

function windowText(exceeds: boolean): string {
  return exceeds ? 'Fenster überschritten' : 'im Fenster';
}

const Timeline: React.FC<{ cutover: CutoverPlan }> = ({ cutover }) => {
  const total = Math.max(1, cutover.total_schedule_seconds);
  return (
    <div className="stack-sm" data-testid="cutover-timeline">
      {cutover.waves.map((w) => {
        const exceeds =
          w.recommended_mode === 'warm' ? w.exceeds_max_downtime_warm : w.exceeds_max_downtime_cold;
        const left = (w.start_offset_seconds / total) * 100;
        const width = Math.max(0.5, ((w.end_offset_seconds - w.start_offset_seconds) / total) * 100);
        return (
          <div key={w.group_id} className="timeline-row">
            <span>
              {w.order}. {w.name}
            </span>
            <div>
              <div className="timeline-track" aria-hidden="true">
                <div
                  className={exceeds ? 'timeline-bar timeline-bar-over' : 'timeline-bar'}
                  style={{ left: `${left}%`, width: `${Math.min(width, 100 - left)}%` }}
                />
              </div>
              <span className="muted" style={{ fontSize: 12 }}>
                {formatDuration(w.start_offset_seconds)} bis {formatDuration(w.end_offset_seconds)}{' '}
                ({modeLabel(w.recommended_mode)}
                {exceeds ? ', Fenster überschritten' : ''})
              </span>
            </div>
          </div>
        );
      })}
    </div>
  );
};

const WaveRows: React.FC<{
  wave: WaveEstimate;
  expanded: boolean;
  onToggle: () => void;
}> = ({ wave: w, expanded, onToggle }) => (
  <>
    <tr data-testid={`wave-row-${w.group_id}`}>
      <th scope="row">
        {w.order}. {w.name}
        <div className="mono muted" style={{ fontSize: 12, fontWeight: 400 }}>
          {w.group_id}
        </div>
      </th>
      <td className="num">{w.vm_count}</td>
      <td className="num">{formatBytes(w.total_disk_bytes)}</td>
      <td className="num">{formatDuration(w.cold_downtime_seconds)}</td>
      <td className="num">{formatDuration(w.warm_precopy_seconds)}</td>
      <td className="num">{formatDuration(w.warm_downtime_seconds)}</td>
      <td>
        <div>Cold: {windowText(w.exceeds_max_downtime_cold)}</div>
        <div>Warm: {windowText(w.exceeds_max_downtime_warm)}</div>
      </td>
      <td>
        <span className="badge badge-info">{modeLabel(w.recommended_mode)}</span>
      </td>
      <td>
        <button
          type="button"
          className="btn btn-sm"
          aria-expanded={expanded}
          aria-label={`Details der Welle ${w.name} ${expanded ? 'ausblenden' : 'anzeigen'}`}
          onClick={onToggle}
        >
          {expanded ? 'Ausblenden' : 'VMs anzeigen'}
        </button>
      </td>
    </tr>
    {expanded ? (
      <tr>
        <td colSpan={9}>
          <div className="table-scroll" tabIndex={0}>
            <table className="data-table" data-testid={`wave-vms-${w.group_id}`}>
              <caption className="sr-only">VM-Details der Welle {w.name}</caption>
              <thead>
                <tr>
                  <th scope="col">VM</th>
                  <th scope="col">Disk-Volumen</th>
                  <th scope="col">Warm möglich</th>
                  <th scope="col">Stream</th>
                  <th scope="col">Start (Cold)</th>
                  <th scope="col">Cold</th>
                  <th scope="col">Pre-Copy (online)</th>
                  <th scope="col">Delta</th>
                  <th scope="col">Warm-Downtime</th>
                </tr>
              </thead>
              <tbody>
                {w.vms.map((vm) => (
                  <tr key={vm.stable_id}>
                    <th scope="row">{vm.vm_name}</th>
                    <td className="num">{formatBytes(vm.disk_bytes)}</td>
                    <td>{vm.warm_capable ? 'Ja' : 'Nein'}</td>
                    <td className="num">{vm.stream + 1}</td>
                    <td className="num">{formatDuration(vm.cold_start_offset_seconds)}</td>
                    <td className="num">{formatDuration(vm.cold_seconds)}</td>
                    <td className="num">{formatDuration(vm.warm_precopy_seconds)}</td>
                    <td className="num">{formatBytes(vm.warm_delta_bytes)}</td>
                    <td className="num">{formatDuration(vm.warm_downtime_seconds)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </td>
      </tr>
    ) : null}
  </>
);

export const CutoverPanel: React.FC<CutoverPanelProps> = ({
  plan,
  busy,
  cutover,
  cutoverStale,
  onPlanChange,
  onCalculate,
  onExportCsv,
}) => {
  const [expanded, setExpanded] = useState<Set<string>>(new Set());

  if (!plan) {
    return <div className="empty-state">Noch kein Inventar geladen. Importieren Sie es in Schritt 1 (Dateiimport).</div>;
  }

  const settings = plan.cutover_planning ?? defaultCutoverSettings();
  const patch = (p: Partial<CutoverPlanningSettings>) =>
    onPlanChange({ ...plan, cutover_planning: { ...settings, ...p } });

  const toggle = (id: string) =>
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  return (
    <div className="stack-md" data-testid="cutover-panel">
      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Cutover &amp; Wellen</h2>
          <div className="row-wrap">
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={busy}
              onClick={onCalculate}
              data-testid="calculate-cutover-btn"
            >
              Cutover berechnen
            </button>
            <button
              type="button"
              className="btn btn-sm"
              disabled={!cutover}
              onClick={onExportCsv}
              data-testid="export-cutover-csv-btn"
            >
              Cutover-Plan (CSV)
            </button>
          </div>
        </div>

        <div className="alert alert-info" role="note" data-testid="cutover-import-note">
          <strong>Hinweis zum Import:</strong> Auch bei Warm-Migration liegt der Import der Disks in
          Proxmox VE im Cutover-Fenster. Die PVE-Schnittstelle kann Ziel-Disks nicht blockweise
          nachziehen. Warm verkürzt nur die Zeit der Quell-Übertragung, nicht den Import.
        </div>

        <h3 className="section-heading">Annahmen</h3>
        <div className="field-grid">
          {SETTING_FIELDS.map((f) => (
            <div className="field" key={f.key}>
              <label htmlFor={`co-${f.key}`}>{f.label}</label>
              <input
                id={`co-${f.key}`}
                type="number"
                min={f.min}
                className="input num"
                value={settings[f.key]}
                onChange={(e) => patch({ [f.key]: parseNonNegativeInt(e.target.value, f.min) })}
              />
            </div>
          ))}
          <div className="field">
            <label htmlFor="co-mode-override">Methode erzwingen</label>
            <select
              id="co-mode-override"
              className="select"
              value={settings.mode_override ?? ''}
              onChange={(e) =>
                patch({ mode_override: (e.target.value || null) as ExecutionMode | null })
              }
            >
              <option value="">Automatisch empfehlen</option>
              <option value="cold">Immer Cold</option>
              <option value="warm">Immer Warm</option>
            </select>
          </div>
        </div>
      </div>

      {cutover ? (
        <div className="panel" data-testid="cutover-result">
          <div className="panel-header">
            <h3 className="section-heading" style={{ margin: 0 }}>
              Ergebnis je Welle
            </h3>
            {cutoverStale ? (
              <span className="badge badge-warn" data-testid="cutover-stale">
                Ergebnis veraltet: Eingaben wurden geändert
              </span>
            ) : null}
          </div>

          <div className="summary-strip" data-testid="cutover-totals">
            <div className="summary-cell">
              <span className="summary-label">Wellen</span>
              <span className="summary-value">{cutover.waves.length}</span>
            </div>
            <div className="summary-cell">
              <span className="summary-label">Downtime gesamt (Cold)</span>
              <span className="summary-value">{formatDuration(cutover.total_cold_downtime_seconds)}</span>
            </div>
            <div className="summary-cell">
              <span className="summary-label">Downtime gesamt (Warm)</span>
              <span className="summary-value">{formatDuration(cutover.total_warm_downtime_seconds)}</span>
            </div>
            <div className="summary-cell">
              <span className="summary-label">Gesamtdauer Zeitplan</span>
              <span className="summary-value">{formatDuration(cutover.total_schedule_seconds)}</span>
            </div>
          </div>

          {cutover.waves.length === 0 ? (
            <div className="empty-state" style={{ marginTop: 12 }}>
              Keine Wellen berechnet. Wählen Sie VMs aus und ordnen Sie sie Migrationsgruppen zu.
            </div>
          ) : (
            <>
              <div className="table-scroll" tabIndex={0} style={{ marginTop: 12 }}>
                <table className="data-table" data-testid="cutover-wave-table">
                  <caption className="sr-only">Cutover-Schätzung je Welle</caption>
                  <thead>
                    <tr>
                      <th scope="col">Welle</th>
                      <th scope="col">VMs</th>
                      <th scope="col">Datenvolumen</th>
                      <th scope="col">Cold-Downtime</th>
                      <th scope="col">Warm Pre-Copy (online)</th>
                      <th scope="col">Warm-Downtime</th>
                      <th scope="col">Fenster ({settings.max_wave_downtime_minutes} min)</th>
                      <th scope="col">Empfehlung</th>
                      <th scope="col">Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {cutover.waves.map((w) => (
                      <WaveRows
                        key={w.group_id}
                        wave={w}
                        expanded={expanded.has(w.group_id)}
                        onToggle={() => toggle(w.group_id)}
                      />
                    ))}
                  </tbody>
                </table>
              </div>

              <h4 className="section-heading" style={{ marginTop: 16 }}>
                Zeitplan (Wellen nacheinander)
              </h4>
              <Timeline cutover={cutover} />
            </>
          )}

          {cutover.diagnostics.length > 0 ? (
            <div style={{ marginTop: 16 }}>
              <h4 className="section-heading">Diagnose</h4>
              <DiagnosticList diagnostics={cutover.diagnostics} />
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
};
