import React, { useMemo, useState } from 'react';
import type { RunnerApiAdapter } from '../../adapters/RunnerApiAdapter';
import type { RunnerEvent, RunnerJob, RunnerVmState, SupportBundlePreview, VmPhase } from '../../types/plan';
import {
  formatDurationRange,
  formatThroughput,
  safeVmProgress,
  triggerTextDownload,
  vmPhaseLabel,
} from '../../utils/format';

interface RunnerDashboardProps {
  api: RunnerApiAdapter;
  job: RunnerJob | null;
  events: RunnerEvent[];
  wsStatus: 'connecting' | 'connected' | 'reconnecting' | 'closed';
  onJobUpdated: (job: RunnerJob) => void;
  onRefreshJob: () => void;
}

const POST_CUTOVER_PHASES = new Set<VmPhase>([
  'CUTOVER',
  'VERIFY_SERVICE',
  'AWAITING_ACCEPTANCE',
  'COMPLETED',
]);

const ISOLATED_TEST_PHASES = new Set<VmPhase>(['VERIFY_ISOLATED', 'AWAITING_CUTOVER']);

const WAITING_PHASES = new Set<VmPhase>(['DRAFT', 'VALIDATED', 'QUEUED', 'PAUSED']);
const APPROVAL_PHASES = new Set<VmPhase>([
  'AWAITING_APPROVAL',
  'AWAITING_CUTOVER',
  'AWAITING_ACCEPTANCE',
  'RECOVERY_REQUIRED',
]);
const FAILED_PHASES = new Set<VmPhase>(['FAILED', 'CANCELLED', 'ROLLED_BACK']);

function phaseBadgeClass(phase: VmPhase): string {
  if (phase === 'COMPLETED') return 'badge badge-ok';
  if (FAILED_PHASES.has(phase) || phase === 'RECOVERY_REQUIRED') return 'badge badge-error';
  if (APPROVAL_PHASES.has(phase) || phase === 'PAUSED' || phase === 'PAUSE_REQUESTED') {
    return 'badge badge-warn';
  }
  return 'badge badge-info';
}

export const RunnerDashboard: React.FC<RunnerDashboardProps> = ({
  api,
  job,
  events,
  wsStatus,
  onJobUpdated,
  onRefreshJob,
}) => {
  const [logFilter, setLogFilter] = useState('');
  const [levelFilter, setLevelFilter] = useState<'all' | 'info' | 'warn' | 'error'>('all');
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [discardTestConfirmed, setDiscardTestConfirmed] = useState<Record<string, boolean>>({});
  const [supportPreview, setSupportPreview] = useState<SupportBundlePreview | null>(null);

  const counts = useMemo(() => {
    const vms = job?.vms ?? [];
    let waiting = 0;
    let active = 0;
    let approval = 0;
    let failed = 0;
    let completed = 0;
    for (const vm of vms) {
      if (vm.phase === 'COMPLETED') completed += 1;
      else if (FAILED_PHASES.has(vm.phase)) failed += 1;
      else if (APPROVAL_PHASES.has(vm.phase)) approval += 1;
      else if (WAITING_PHASES.has(vm.phase)) waiting += 1;
      else active += 1;
    }
    return { total: vms.length, waiting, active, approval, failed, completed };
  }, [job]);

  const filteredEvents = useMemo(() => {
    const q = logFilter.trim().toLowerCase();
    return events.filter((ev) => {
      if (levelFilter !== 'all' && ev.level !== levelFilter) return false;
      if (!q) return true;
      return `${ev.message} ${ev.code ?? ''} ${ev.vm_stable_id ?? ''}`.toLowerCase().includes(q);
    });
  }, [events, logFilter, levelFilter]);

  if (!job) {
    return (
      <div className="empty-state">
        Kein aktiver Migrationsjob ausgewählt. Starten Sie einen Lauf über den Runner-Wizard.
      </div>
    );
  }

  async function runAction(key: string, fn: () => Promise<RunnerJob>) {
    setBusyAction(key);
    setError(null);
    try {
      const updated = await fn();
      onJobUpdated(updated);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyAction(null);
    }
  }

  async function handleSupportPreview() {
    if (!job) return;
    setBusyAction('support-preview');
    setError(null);
    try {
      const preview = await api.getSupportBundlePreview(job.job_id);
      setSupportPreview(preview);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyAction(null);
    }
  }

  async function handleSupportDownload() {
    if (!job) return;
    setBusyAction('support-download');
    setError(null);
    try {
      const content = await api.downloadSupportBundle(job.job_id);
      triggerTextDownload(
        `support-bundle-${job.job_id}.json`,
        content,
        'application/json;charset=utf-8',
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyAction(null);
    }
  }

  const renderRollbackControls = (vm: RunnerVmState) => {
    if (POST_CUTOVER_PHASES.has(vm.phase)) {
      return (
        <div className="stack-sm">
          <span className="badge badge-error mono">MIG-ROLLBACK-PROD-BLOCKED</span>
          <span className="muted" style={{ fontSize: 12 }}>
            Automatischer Rückstart der Quelle ist ab produktivem Zielbetrieb gesperrt, da neue
            Schreibvorgänge auf dem Ziel vorliegen können.
          </span>
        </div>
      );
    }

    if (vm.phase === 'ROLLED_BACK' || vm.phase === 'ROLLING_BACK') {
      return <span className="badge">{vmPhaseLabel(vm.phase)}</span>;
    }

    const needsDiscardConfirm = ISOLATED_TEST_PHASES.has(vm.phase);
    const confirmed = Boolean(discardTestConfirmed[vm.vm_stable_id]);

    return (
      <div className="stack-sm">
        {needsDiscardConfirm ? (
          <label className="checkbox-row" style={{ fontSize: 12 }}>
            <input
              type="checkbox"
              checked={confirmed}
              onChange={(e) =>
                setDiscardTestConfirmed((prev) => ({
                  ...prev,
                  [vm.vm_stable_id]: e.target.checked,
                }))
              }
            />
            <span>Isolierte Testdaten auf dem Ziel verwerfen</span>
          </label>
        ) : null}
        <button
          type="button"
          className="btn btn-danger btn-sm"
          disabled={busyAction !== null || (needsDiscardConfirm && !confirmed)}
          onClick={() =>
            void runAction(`rollback-${vm.vm_stable_id}`, () =>
              api.rollbackVm(job.job_id, vm.vm_stable_id, confirmed),
            )
          }
        >
          Phasen-Rollback ausführen
        </button>
      </div>
    );
  };

  return (
    <div className="stack-md" data-testid="runner-dashboard">
      {error ? (
        <div className="alert alert-error" role="alert">
          <strong>Runner-Aktion fehlgeschlagen:</strong> {error}
        </div>
      ) : null}

      <div className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Job {job.job_id}</h2>
            <span className="mono muted">Plan-Digest: {job.plan_digest}</span>
          </div>
          <div className="row-wrap">
            <span
              className={
                wsStatus === 'connected'
                  ? 'badge badge-ok'
                  : wsStatus === 'reconnecting'
                    ? 'badge badge-warn'
                    : 'badge'
              }
            >
              Event-Stream: {wsStatus === 'connected' ? 'Verbunden' : wsStatus === 'reconnecting' ? 'Verbindet neu' : wsStatus}
            </span>
            <button
              type="button"
              className="btn btn-sm"
              onClick={onRefreshJob}
              disabled={busyAction !== null}
            >
              Status aktualisieren
            </button>
            {job.paused ? (
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={busyAction !== null}
                onClick={() => void runAction('resume', () => api.resumeJob(job.job_id))}
              >
                Fortsetzen
              </button>
            ) : (
              <button
                type="button"
                className="btn btn-sm"
                disabled={busyAction !== null}
                onClick={() => void runAction('pause', () => api.pauseJob(job.job_id))}
              >
                Sicher pausieren
              </button>
            )}
            <button
              type="button"
              className="btn btn-danger btn-sm"
              disabled={busyAction !== null}
              onClick={() => void runAction('cancel', () => api.cancelJob(job.job_id))}
            >
              Job abbrechen
            </button>
          </div>
        </div>

        <div className="summary-strip" data-testid="runner-summary-bar">
          <div className="summary-cell">
            <span className="summary-label">Gesamt</span>
            <span className="summary-value">{counts.total}</span>
          </div>
          <div className="summary-cell">
            <span className="summary-label">Wartend</span>
            <span className="summary-value">{counts.waiting}</span>
          </div>
          <div className="summary-cell">
            <span className="summary-label">Aktiv</span>
            <span className="summary-value">{counts.active}</span>
          </div>
          <div className="summary-cell">
            <span className="summary-label">Freigabe offen</span>
            <span className="summary-value">{counts.approval}</span>
          </div>
          <div className="summary-cell">
            <span className="summary-label">Fehlgeschlagen</span>
            <span className="summary-value">{counts.failed}</span>
          </div>
          <div className="summary-cell">
            <span className="summary-label">Abgeschlossen</span>
            <span className="summary-value">{counts.completed}</span>
          </div>
        </div>

        <div className="table-scroll" tabIndex={0}>
          <table className="data-table">
            <thead>
              <tr>
                <th>VM</th>
                <th>Phase / Fortschritt</th>
                <th>Durchsatz / ETA</th>
                <th>Task-UPIDs / Backup</th>
                <th>Freigaben & Rollback</th>
              </tr>
            </thead>
            <tbody>
              {job.vms.map((vm) => {
                const progress = safeVmProgress(vm.phase, vm.progress_percent);
                return (
                  <tr key={vm.vm_stable_id}>
                    <td>
                      <strong>{vm.vm_name}</strong>
                      <div className="mono muted">{vm.vm_stable_id}</div>
                      {vm.target_node || vm.target_vmid ? (
                        <div className="mono muted">
                          Node: {vm.target_node ?? '-'} / VMID: {vm.target_vmid ?? '-'}
                        </div>
                      ) : null}
                    </td>
                    <td style={{ minWidth: 180 }}>
                      <div className="row-wrap" style={{ marginBottom: 4 }}>
                        <span className={phaseBadgeClass(vm.phase)}>{vmPhaseLabel(vm.phase)}</span>
                        <span className="num">{progress} %</span>
                      </div>
                      <div
                        className="progress-track"
                        role="progressbar"
                        aria-valuenow={progress}
                        aria-valuemin={0}
                        aria-valuemax={100}
                        aria-label={`Fortschritt ${vm.vm_name}`}
                      >
                        <div className="progress-fill" style={{ width: `${progress}%` }} />
                      </div>
                      {vm.last_error ? (
                        <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>
                          Fehler: {vm.last_error}
                        </div>
                      ) : null}
                    </td>
                    <td className="num">
                      <div>{formatThroughput(vm.throughput_bytes_per_sec)}</div>
                      <div className="muted" style={{ fontSize: 12 }}>
                        ETA: {formatDurationRange(vm.eta_min_seconds, vm.eta_max_seconds)}
                      </div>
                    </td>
                    <td>
                      <div className="mono" style={{ fontSize: 11 }}>
                        {vm.active_upid ? `Aktiv: ${vm.active_upid}` : 'Kein aktiver Task'}
                      </div>
                      {vm.upids.length > 0 ? (
                        <div className="muted" style={{ fontSize: 11 }}>
                          UPIDs gesamt: {vm.upids.length}
                        </div>
                      ) : null}
                      <div style={{ marginTop: 4 }}>
                        <span
                          className={
                            vm.backup_status === 'verified'
                              ? 'badge badge-ok'
                              : vm.backup_status === 'failed'
                                ? 'badge badge-error'
                                : vm.backup_status === 'skipped'
                                  ? 'badge badge-warn'
                                  : 'badge'
                          }
                        >
                          Backup: {vm.backup_status}
                        </span>
                      </div>
                    </td>
                    <td>
                      <div className="stack-sm">
                        <div className="row-wrap">
                          <button
                            type="button"
                            className="btn btn-primary btn-sm"
                            disabled={busyAction !== null || vm.phase !== 'AWAITING_CUTOVER'}
                            onClick={() =>
                              void runAction(`cutover-${vm.vm_stable_id}`, () =>
                                api.approveCutover(job.job_id, vm.vm_stable_id),
                              )
                            }
                          >
                            Cutover freigeben
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busyAction !== null || vm.phase !== 'AWAITING_ACCEPTANCE'}
                            onClick={() =>
                              void runAction(`accept-${vm.vm_stable_id}`, () =>
                                api.acceptMigration(job.job_id, vm.vm_stable_id),
                              )
                            }
                          >
                            Endabnahme bestätigen
                          </button>
                        </div>
                        {renderRollbackControls(vm)}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">Live-Protokoll (redigiert)</h3>
          <div className="row-wrap">
            <select
              className="select"
              aria-label="Log-Stufe filtern"
              style={{ width: 130 }}
              value={levelFilter}
              onChange={(e) =>
                setLevelFilter(e.target.value as 'all' | 'info' | 'warn' | 'error')
              }
            >
              <option value="all">Alle Stufen</option>
              <option value="info">Info</option>
              <option value="warn">Warnung</option>
              <option value="error">Fehler</option>
            </select>
            <input
              type="search"
              className="input"
              style={{ width: 200 }}
              aria-label="Log durchsuchen"
              value={logFilter}
              onChange={(e) => setLogFilter(e.target.value)}
              placeholder="Code, VM oder Text"
            />
          </div>
        </div>

        <div className="log-stream" role="log" aria-live="polite">
          {filteredEvents.length === 0 ? (
            <div className="muted">Noch keine Protokolleinträge für den aktuellen Filter.</div>
          ) : (
            filteredEvents.map((ev) => (
              <div key={ev.seq} className="log-line">
                <span className="muted">#{ev.seq}</span>
                <span className="muted">{ev.timestamp}</span>
                <span
                  className={
                    ev.level === 'error'
                      ? 'badge badge-error'
                      : ev.level === 'warn'
                        ? 'badge badge-warn'
                        : 'badge badge-info'
                  }
                >
                  {ev.level.toUpperCase()}
                </span>
                {ev.code ? <span>{ev.code}</span> : null}
                <span>{ev.message}</span>
              </div>
            ))
          )}
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">Support-Bundle (redigiert)</h3>
          <div className="row-wrap">
            <button
              type="button"
              className="btn btn-sm"
              disabled={busyAction !== null}
              onClick={() => void handleSupportPreview()}
            >
              Redigierte Vorschau laden
            </button>
            <button
              type="button"
              className="btn btn-sm"
              disabled={busyAction !== null}
              onClick={() => void handleSupportDownload()}
            >
              Lokal herunterladen
            </button>
          </div>
        </div>
        {supportPreview ? (
          <div className="stack-sm">
            <div className="row-wrap">
              <span className="badge badge-ok">
                Redigierte Felder: {supportPreview.redacted_fields_count}
              </span>
              <span className="muted">Dateien: {supportPreview.files.join(', ')}</span>
            </div>
            <pre className="code-block" tabIndex={0}>
              <code>{supportPreview.summary_text}</code>
            </pre>
          </div>
        ) : (
          <p className="muted" style={{ margin: 0 }}>
            Alle Zugangsdaten, Cookies, Tokens und Schlüssel werden vor dem Export serverseitig
            redigiert.
          </p>
        )}
      </div>
    </div>
  );
};
