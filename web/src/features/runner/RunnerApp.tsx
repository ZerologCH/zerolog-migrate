import React, { useCallback, useEffect, useMemo, useState } from 'react';
import type { RunnerApiAdapter } from '../../adapters/RunnerApiAdapter';
import { CapacitySummary } from '../../components/CapacitySummary';
import { DiagnosticList } from '../../components/DiagnosticList';
import { VirtualizedVmTable } from '../../components/VirtualizedVmTable';
import type {
  BackupBackendType,
  BackupSkipGateResponse,
  Capabilities,
  ConnectionCheckResult,
  DryRunReport,
  GuestAdaptationPolicy,
  MacPolicy,
  MigrationPlan,
  RunnerConnectionConfig,
  RunnerEvent,
  RunnerJob,
  ShutdownPolicy,
  ValidationResult,
} from '../../types/plan';
import { formatDurationRange, formatMbpsWithMBs } from '../../utils/format';
import { RunnerDashboard } from './RunnerDashboard';

interface RunnerAppProps {
  api: RunnerApiAdapter;
  activeTab: 'wizard' | 'dashboard';
  onSwitchTab: (tab: 'wizard' | 'dashboard') => void;
}

const WIZARD_STEPS = [
  { id: 'connections', label: '1. Verbindungen' },
  { id: 'mapping', label: '2. Cluster-Mapping' },
  { id: 'backup', label: '3. Backup-Gate' },
  { id: 'tuning', label: '4. Tuning' },
  { id: 'review', label: '5. Review & Dry-Run' },
] as const;

type WizardStepId = (typeof WIZARD_STEPS)[number]['id'];

const DEFAULT_CAPABILITIES: Capabilities = {
  runner_version: '0.1.0',
  core_version: '0.1.0',
  cold_migration_supported: true,
  warm_migration_supported: false,
  warm_migration_reason:
    'Warm-Migration benoetigt externes VMware VDDK/CBT-Plugin (im Cold-MVP nicht gebuendelt).',
  qemu_img_available: true,
  virt_v2v_available: false,
  storage_allowlist: [],
  storage_denylist: [],
  lan_mode: false,
};

export const RunnerApp: React.FC<RunnerAppProps> = ({ api, activeTab, onSwitchTab }) => {
  const [authenticated, setAuthenticated] = useState(api.isAuthenticated());
  const [bootstrapToken, setBootstrapToken] = useState('');
  const [authError, setAuthError] = useState<string | null>(null);
  const [authBusy, setAuthBusy] = useState(false);

  const [capabilities, setCapabilities] = useState<Capabilities>(DEFAULT_CAPABILITIES);
  const [wizardStep, setWizardStep] = useState<WizardStepId>('connections');

  const [conn, setConn] = useState<RunnerConnectionConfig>({
    source: {
      provider_type: 'vmware_vcenter',
      endpoint: 'https://vcenter.local',
      username: '',
      password: '',
      tls_fingerprint_sha256: '',
    },
    target: {
      endpoint: 'https://pve-01.local:8006',
      api_token_id: 'migrate@pve!runner',
      api_token_secret: '',
      tls_fingerprint_sha256: '',
    },
  });
  const [sourceCheck, setSourceCheck] = useState<ConnectionCheckResult | null>(null);
  const [targetCheck, setTargetCheck] = useState<ConnectionCheckResult | null>(null);

  const [plan, setPlan] = useState<MigrationPlan | null>(null);
  const [validation, setValidation] = useState<ValidationResult | null>(null);
  const [dryRunReport, setDryRunReport] = useState<DryRunReport | null>(null);

  const [skipCheck1, setSkipCheck1] = useState(false);
  const [skipCheck2, setSkipCheck2] = useState(false);
  const [skipCheck3, setSkipCheck3] = useState(false);
  const [skipReason, setSkipReason] = useState('');
  const [skipGateToken, setSkipGateToken] = useState<BackupSkipGateResponse | null>(null);

  const [activeJob, setActiveJob] = useState<RunnerJob | null>(null);
  const [events, setEvents] = useState<RunnerEvent[]>([]);
  const [wsStatus, setWsStatus] = useState<'connecting' | 'connected' | 'reconnecting' | 'closed'>('closed');

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const refreshJobSnapshot = useCallback(async () => {
    if (!activeJob) return;
    try {
      const latest = await api.getJob(activeJob.job_id);
      setActiveJob(latest);
    } catch {
      // Snapshot-Fehler werden ueber den UI-Status abgefangen.
    }
  }, [api, activeJob]);

  useEffect(() => {
    if (!authenticated) return;
    let active = true;
    void api
      .getCapabilities()
      .then((caps) => {
        if (active) setCapabilities(caps);
      })
      .catch(() => {
        // Fallback-Capabilities bleiben erhalten.
      });
    return () => {
      active = false;
    };
  }, [api, authenticated]);

  useEffect(() => {
    if (!authenticated || activeTab !== 'dashboard') return;
    const initialSeq = activeJob?.last_seq ?? 0;
    const disconnect = api.connectEvents(initialSeq, {
      onEvent: (ev) => {
        setEvents((prev) => {
          if (prev.some((p) => p.seq === ev.seq)) return prev;
          return [...prev.slice(-499), ev];
        });
      },
      onStatusChange: setWsStatus,
      onReconnectSnapshotNeeded: () => {
        void refreshJobSnapshot();
      },
    });
    return disconnect;
  }, [api, authenticated, activeTab, activeJob?.job_id, activeJob?.last_seq, refreshJobSnapshot]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthBusy(true);
    setAuthError(null);
    try {
      await api.authenticate(bootstrapToken);
      setBootstrapToken('');
      setAuthenticated(true);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : String(err));
    } finally {
      setAuthBusy(false);
    }
  };

  const applyPlanUpdate = async (nextPlan: MigrationPlan) => {
    setPlan(nextPlan);
    setDryRunReport(null);
    setSkipGateToken(null);
    setBusy(true);
    setError(null);
    try {
      const val = await api.validatePlan(nextPlan);
      setValidation(val);
      setPlan({ ...nextPlan, plan_digest: val.plan_digest });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleImportPlanFile = async (file: File) => {
    setBusy(true);
    setError(null);
    try {
      const raw = await file.text();
      const parsed = JSON.parse(raw) as MigrationPlan;
      await applyPlanUpdate(parsed);
      setNotice(`Migrationsplan "${file.name}" uebernommen.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleTestConnections = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await api.testConnections(conn);
      setSourceCheck(res.source);
      setTargetCheck(res.target);
      setNotice('Verbindungs- und Berechtigungspruefung abgeschlossen.');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmFingerprint = async (role: 'source' | 'target', check: ConnectionCheckResult) => {
    if (!check.observed_fingerprint_sha256) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.confirmTlsFingerprint({
        endpoint: check.endpoint,
        fingerprint_sha256: check.observed_fingerprint_sha256,
        role,
      });
      setConn((prev) => ({
        ...prev,
        [role]: {
          ...prev[role],
          tls_fingerprint_sha256: res.fingerprint_sha256,
        },
      }));
      setNotice(`TLS-Fingerprint fuer ${check.endpoint} gepinnt.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleDiscover = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.discover(conn);
      await applyPlanUpdate(res.plan);
      setNotice(`Live-Discovery abgeschlossen (${res.plan.vms.length} VMs gefunden).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const selectedVms = useMemo(() => (plan?.vms ?? []).filter((v) => v.selected), [plan]);

  const skipTokenMatchesCurrentPlan = useMemo(() => {
    if (!skipGateToken || !plan) return false;
    const digest = validation?.plan_digest ?? plan.plan_digest;
    return Boolean(digest && skipGateToken.plan_digest === digest);
  }, [skipGateToken, plan, validation]);

  const handleRequestSkipGate = async () => {
    if (!plan) return;
    const digest = validation?.plan_digest ?? plan.plan_digest;
    if (!digest) {
      setError('Plan muss zuerst validiert werden, bevor ein Skip-Gate-Token erzeugt wird.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const token = await api.requestBackupSkipGate({
        plan_digest: digest,
        vm_stable_ids: selectedVms.map((v) => v.stable_id),
        risk_acknowledged: skipCheck1 && skipCheck2 && skipCheck3,
        reason: skipReason.trim(),
      });
      setSkipGateToken(token);
      setNotice(`Backup-Skip-Gate-Token gueltig bis ${token.expires_at}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleDryRun = async () => {
    if (!plan) return;
    setBusy(true);
    setError(null);
    try {
      const report = await api.dryRun(
        plan,
        skipTokenMatchesCurrentPlan ? skipGateToken?.skip_token : null,
      );
      setDryRunReport(report);
      setValidation(report.validation);
      setNotice('Dry-Run abgeschlossen.');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleStartJob = async () => {
    if (!plan) return;
    setBusy(true);
    setError(null);
    try {
      const job = await api.createJob(
        plan,
        skipTokenMatchesCurrentPlan ? skipGateToken?.skip_token : null,
      );
      setActiveJob(job);
      onSwitchTab('dashboard');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  if (!authenticated) {
    return (
      <section className="panel" style={{ maxWidth: 520, margin: '24px auto' }} data-testid="runner-auth">
        <h2 className="panel-title" style={{ marginBottom: 8 }}>
          Lokalen Runner authentifizieren
        </h2>
        <p className="muted" style={{ marginTop: 0 }}>
          Geben Sie das einmalige Bootstrap-Token aus der Runner-Konsole oder der Datei mit Modus
          0600 ein. Die Sitzung nutzt ein HttpOnly-Cookie plus CSRF-Header im Arbeitsspeicher und
          speichert niemals Tokens in der URL oder in localStorage.
        </p>

        {authError ? (
          <div className="alert alert-error" role="alert">
            {authError}
          </div>
        ) : null}

        <form onSubmit={(e) => void handleLogin(e)} className="stack-md">
          <div className="field">
            <label htmlFor="bootstrap-token-input">Bootstrap-Token</label>
            <input
              id="bootstrap-token-input"
              type="password"
              autoComplete="off"
              className="input mono"
              value={bootstrapToken}
              onChange={(e) => setBootstrapToken(e.target.value)}
              required
            />
          </div>
          <div>
            <button type="submit" className="btn btn-primary" disabled={authBusy}>
              {authBusy ? 'Pruefe Token...' : 'Sitzung starten'}
            </button>
          </div>
        </form>
      </section>
    );
  }

  if (activeTab === 'dashboard') {
    return (
      <RunnerDashboard
        api={api}
        job={activeJob}
        events={events}
        wsStatus={wsStatus}
        onJobUpdated={setActiveJob}
        onRefreshJob={() => void refreshJobSnapshot()}
      />
    );
  }

  const canStartMigration = Boolean(
    plan &&
      dryRunReport?.can_start &&
      !validation?.has_blockers &&
      (plan.backup_policy.enabled || skipTokenMatchesCurrentPlan),
  );

  return (
    <div data-testid="runner-wizard">
      {error ? (
        <div className="alert alert-error" role="alert">
          <strong>Fehler:</strong> {error}
        </div>
      ) : null}
      {notice ? (
        <div className="alert alert-ok" role="status">
          {notice}
        </div>
      ) : null}

      <div className="step-bar" role="tablist" aria-label="Runner-Wizard">
        {WIZARD_STEPS.map((s) => (
          <button
            key={s.id}
            type="button"
            role="tab"
            aria-selected={wizardStep === s.id}
            className="step-tab"
            onClick={() => setWizardStep(s.id)}
          >
            {s.label}
          </button>
        ))}
      </div>

      {wizardStep === 'connections' ? (
        <section className="stack-md">
          <div className="panel">
            <h2 className="panel-title" style={{ marginBottom: 10 }}>
              Quell- und Zielverbindungen (Zugangsdaten nur im Prozess-RAM)
            </h2>
            <div className="field-grid">
              <div className="field">
                <label htmlFor="src-type">VMware Typ</label>
                <select
                  id="src-type"
                  className="select"
                  value={conn.source.provider_type}
                  onChange={(e) =>
                    setConn((prev) => ({
                      ...prev,
                      source: {
                        ...prev.source,
                        provider_type: e.target.value as 'vmware_vcenter' | 'vmware_esxi',
                      },
                    }))
                  }
                >
                  <option value="vmware_vcenter">VMware vCenter Server</option>
                  <option value="vmware_esxi">VMware ESXi Direct</option>
                </select>
              </div>
              <div className="field">
                <label htmlFor="src-endpoint">VMware Endpunkt (HTTPS)</label>
                <input
                  id="src-endpoint"
                  className="input mono"
                  value={conn.source.endpoint}
                  onChange={(e) =>
                    setConn((prev) => ({
                      ...prev,
                      source: { ...prev.source, endpoint: e.target.value },
                    }))
                  }
                />
              </div>
              <div className="field">
                <label htmlFor="src-user">Benutzername</label>
                <input
                  id="src-user"
                  className="input"
                  value={conn.source.username}
                  onChange={(e) =>
                    setConn((prev) => ({
                      ...prev,
                      source: { ...prev.source, username: e.target.value },
                    }))
                  }
                />
              </div>
              <div className="field">
                <label htmlFor="src-pass">Passwort (nur RAM)</label>
                <input
                  id="src-pass"
                  type="password"
                  autoComplete="off"
                  className="input"
                  value={conn.source.password}
                  onChange={(e) =>
                    setConn((prev) => ({
                      ...prev,
                      source: { ...prev.source, password: e.target.value },
                    }))
                  }
                />
              </div>
            </div>

            <div className="field-grid" style={{ marginTop: 12 }}>
              <div className="field">
                <label htmlFor="tgt-endpoint">Proxmox VE Endpunkt (HTTPS)</label>
                <input
                  id="tgt-endpoint"
                  className="input mono"
                  value={conn.target.endpoint}
                  onChange={(e) =>
                    setConn((prev) => ({
                      ...prev,
                      target: { ...prev.target, endpoint: e.target.value },
                    }))
                  }
                />
              </div>
              <div className="field">
                <label htmlFor="tgt-token-id">PVE API-Token-ID (kein root@pam)</label>
                <input
                  id="tgt-token-id"
                  className="input mono"
                  value={conn.target.api_token_id}
                  onChange={(e) =>
                    setConn((prev) => ({
                      ...prev,
                      target: { ...prev.target, api_token_id: e.target.value },
                    }))
                  }
                />
              </div>
              <div className="field">
                <label htmlFor="tgt-token-secret">PVE API-Token-Secret (nur RAM)</label>
                <input
                  id="tgt-token-secret"
                  type="password"
                  autoComplete="off"
                  className="input mono"
                  value={conn.target.api_token_secret}
                  onChange={(e) =>
                    setConn((prev) => ({
                      ...prev,
                      target: { ...prev.target, api_token_secret: e.target.value },
                    }))
                  }
                />
              </div>
            </div>

            <div className="row-wrap" style={{ marginTop: 14 }}>
              <button
                type="button"
                className="btn"
                disabled={busy}
                onClick={() => void handleTestConnections()}
              >
                Verbindungen & Rechte pruefen
              </button>
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy}
                onClick={() => void handleDiscover()}
              >
                Live-Discovery starten
              </button>
              <label className="btn">
                Plan-JSON importieren
                <input
                  type="file"
                  accept=".json"
                  className="sr-only"
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) void handleImportPlanFile(f);
                  }}
                />
              </label>
            </div>
          </div>

          {[
            { role: 'source' as const, label: 'VMware Quelle', check: sourceCheck },
            { role: 'target' as const, label: 'Proxmox VE Ziel', check: targetCheck },
          ].map(({ role, label, check }) =>
            check ? (
              <div key={role} className="panel">
                <div className="panel-header">
                  <h3 className="panel-title">{label}: {check.endpoint}</h3>
                  <span className={check.ok ? 'badge badge-ok' : 'badge badge-error'}>
                    {check.ok ? 'Erreichbar' : 'Pruefung fehlgeschlagen'}
                  </span>
                </div>
                {check.tls_pin_required && check.observed_fingerprint_sha256 ? (
                  <div className="alert alert-warn">
                    <strong>Out-of-Band TLS-Pruefung erforderlich:</strong> Selbstsigniertes oder
                    unbekanntes Zertifikat erkannt. Vergleichen Sie den SHA-256-Fingerprint am
                    Hypervisor:
                    <div className="mono" style={{ margin: '6px 0' }}>
                      {check.observed_fingerprint_sha256}
                    </div>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={busy}
                      onClick={() => void handleConfirmFingerprint(role, check)}
                    >
                      TLS-Fingerprint bestaetigen und pinnen
                    </button>
                  </div>
                ) : null}
                {check.permissions.length > 0 ? (
                  <div className="table-scroll">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Berechtigung</th>
                          <th>Status</th>
                          <th>Detail</th>
                        </tr>
                      </thead>
                      <tbody>
                        {check.permissions.map((p) => (
                          <tr key={p.name}>
                            <td className="mono">{p.name}</td>
                            <td>
                              <span className={p.granted ? 'badge badge-ok' : 'badge badge-error'}>
                                {p.granted ? 'Vorhanden' : 'Fehlt'}
                              </span>
                            </td>
                            <td>{p.detail}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : null}
              </div>
            ) : null,
          )}
        </section>
      ) : null}

      {wizardStep === 'mapping' ? (
        <section className="stack-md">
          {!plan ? (
            <div className="empty-state">
              Starten Sie unter Schritt 1 eine Live-Discovery oder importieren Sie ein Plan-JSON.
            </div>
          ) : (
            <>
              <div className="panel">
                <h2 className="panel-title" style={{ marginBottom: 10 }}>
                  Cluster-Mapping und VM-Auswahl
                </h2>
                <VirtualizedVmTable
                  vms={plan.vms}
                  diagnostics={validation?.diagnostics ?? []}
                  editable
                  availableNodes={plan.target.nodes.map((n) => n.name)}
                  onToggleSelect={(id, selected) =>
                    void applyPlanUpdate({
                      ...plan,
                      vms: plan.vms.map((v) => (v.stable_id === id ? { ...v, selected } : v)),
                    })
                  }
                  onToggleOmitIso={(id, omit_iso_on_target) =>
                    void applyPlanUpdate({
                      ...plan,
                      vms: plan.vms.map((v) =>
                        v.stable_id === id ? { ...v, omit_iso_on_target } : v,
                      ),
                    })
                  }
                  onUpdatePriority={(id, priority) =>
                    void applyPlanUpdate({
                      ...plan,
                      vms: plan.vms.map((v) =>
                        v.stable_id === id
                          ? { ...v, target_config: { ...v.target_config, priority } }
                          : v,
                      ),
                    })
                  }
                  onUpdateTargetNode={(id, target_node) =>
                    void applyPlanUpdate({
                      ...plan,
                      vms: plan.vms.map((v) =>
                        v.stable_id === id
                          ? { ...v, target_config: { ...v.target_config, target_node } }
                          : v,
                      ),
                    })
                  }
                  onUpdateDependencies={(id, depends_on_vms) =>
                    void applyPlanUpdate({
                      ...plan,
                      vms: plan.vms.map((v) =>
                        v.stable_id === id
                          ? { ...v, target_config: { ...v.target_config, depends_on_vms } }
                          : v,
                      ),
                    })
                  }
                />
              </div>

              <div className="panel">
                <h3 className="section-heading">Kapazitaet & Konflikte</h3>
                <CapacitySummary capacity={validation?.capacity ?? null} />
              </div>
            </>
          )}
        </section>
      ) : null}

      {wizardStep === 'backup' ? (
        <section className="stack-md">
          {!plan ? (
            <div className="empty-state">Kein Plan geladen.</div>
          ) : (
            <div className="panel">
              <div className="panel-header">
                <h2 className="panel-title">Backup-Gate vor Konvertierung und Import</h2>
                <span className={plan.backup_policy.enabled ? 'badge badge-ok' : 'badge badge-warn'}>
                  {plan.backup_policy.enabled ? 'Backup aktiv' : 'Backup deaktiviert (Skip-Gate noetig)'}
                </span>
              </div>

              <label className="checkbox-row" style={{ marginBottom: 12 }}>
                <input
                  type="checkbox"
                  checked={plan.backup_policy.enabled}
                  onChange={(e) =>
                    void applyPlanUpdate({
                      ...plan,
                      backup_policy: { ...plan.backup_policy, enabled: e.target.checked },
                    })
                  }
                />
                <span>
                  Vollstaendiges Backup der exportierten Original-Disks vor Ziel-Import erstellen
                  (empfohlener Standard).
                </span>
              </label>

              {plan.backup_policy.enabled ? (
                <div className="field-grid">
                  <div className="field">
                    <label htmlFor="bkp-backend">Backup-Backend</label>
                    <select
                      id="bkp-backend"
                      className="select"
                      value={plan.backup_policy.backend_type ?? 'local_directory'}
                      onChange={(e) =>
                        void applyPlanUpdate({
                          ...plan,
                          backup_policy: {
                            ...plan.backup_policy,
                            backend_type: e.target.value as BackupBackendType,
                          },
                        })
                      }
                    >
                      <option value="local_directory">Lokales Verzeichnis (/backup)</option>
                      <option value="nfs">NFS-Mount</option>
                      <option value="smb">SMB/CIFS-Freigabe</option>
                      <option value="s3_local">Lokales S3-kompatibles Ziel</option>
                      <option value="pbs">Proxmox Backup Server (PBS)</option>
                    </select>
                  </div>
                  <div className="field">
                    <label htmlFor="bkp-ref">Ziel-Referenz (keine Zugangsdaten)</label>
                    <input
                      id="bkp-ref"
                      className="input mono"
                      value={plan.backup_policy.target_ref ?? ''}
                      onChange={(e) =>
                        void applyPlanUpdate({
                          ...plan,
                          backup_policy: {
                            ...plan.backup_policy,
                            target_ref: e.target.value || null,
                          },
                        })
                      }
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="bkp-label">Bezeichnung</label>
                    <input
                      id="bkp-label"
                      className="input"
                      value={plan.backup_policy.target_label ?? ''}
                      onChange={(e) =>
                        void applyPlanUpdate({
                          ...plan,
                          backup_policy: {
                            ...plan.backup_policy,
                            target_label: e.target.value || null,
                          },
                        })
                      }
                    />
                  </div>
                  <div className="field" style={{ justifyContent: 'flex-end' }}>
                    <label className="checkbox-row">
                      <input
                        type="checkbox"
                        checked={plan.backup_policy.verify_after_write}
                        onChange={(e) =>
                          void applyPlanUpdate({
                            ...plan,
                            backup_policy: {
                              ...plan.backup_policy,
                              verify_after_write: e.target.checked,
                            },
                          })
                        }
                      />
                      <span>SHA-256-Verifikation nach dem Schreiben erzwingen</span>
                    </label>
                  </div>
                </div>
              ) : (
                <div className="stack-md">
                  <div className="alert alert-warn" role="alert">
                    <strong>Explizite Risiko-Freigabe (Server-Skip-Gate):</strong> Ein importiertes
                    Plan-Feld <code>skip_acknowledged</code> reicht im Runner nicht aus. Das Token
                    gilt 15 Minuten und ist fest an den aktuellen Plan-Digest und die untenstehende
                    VM-Liste gebunden.
                  </div>

                  <div>
                    <h3 className="section-heading">Betroffene VMs ({selectedVms.length})</h3>
                    <div className="mono muted">
                      {selectedVms.map((v) => `${v.name} (${v.stable_id})`).join(', ') || 'Keine VMs ausgewaehlt'}
                    </div>
                  </div>

                  <div className="stack-sm">
                    <label className="checkbox-row">
                      <input
                        type="checkbox"
                        checked={skipCheck1}
                        onChange={(e) => setSkipCheck1(e.target.checked)}
                      />
                      <span>
                        Fuer alle gelisteten VMs existiert ein geprueftes, aktuelles externes
                        Backup inklusive dokumentiertem Restore-Pfad.
                      </span>
                    </label>
                    <label className="checkbox-row">
                      <input
                        type="checkbox"
                        checked={skipCheck2}
                        onChange={(e) => setSkipCheck2(e.target.checked)}
                      />
                      <span>
                        Ich akzeptiere, dass ohne Runner-Backup bei Fehlern nach dem Cutover kein
                        lokales Runner-Archiv zur Wiederherstellung vorliegt.
                      </span>
                    </label>
                    <label className="checkbox-row">
                      <input
                        type="checkbox"
                        checked={skipCheck3}
                        onChange={(e) => setSkipCheck3(e.target.checked)}
                      />
                      <span>
                        Mir ist bewusst, dass jede Aenderung am Migrationsplan den Plan-Digest und
                        damit das Skip-Gate-Token sofort ungueltig macht.
                      </span>
                    </label>
                  </div>

                  <div className="field">
                    <label htmlFor="skip-reason">Begruendung fuer das Audit-Journal</label>
                    <input
                      id="skip-reason"
                      className="input"
                      value={skipReason}
                      onChange={(e) => setSkipReason(e.target.value)}
                      placeholder="z.B. Externes PBS-Backup vom 27.11.2026 geprueft"
                    />
                  </div>

                  <div className="row-wrap">
                    <button
                      type="button"
                      className="btn btn-danger"
                      disabled={
                        busy ||
                        selectedVms.length === 0 ||
                        !skipCheck1 ||
                        !skipCheck2 ||
                        !skipCheck3 ||
                        skipReason.trim().length < 5
                      }
                      onClick={() => void handleRequestSkipGate()}
                    >
                      Skip-Gate-Token beim Runner anfordern
                    </button>
                    {skipTokenMatchesCurrentPlan && skipGateToken ? (
                      <span className="badge badge-ok">
                        Token aktiv bis {skipGateToken.expires_at}
                      </span>
                    ) : null}
                  </div>
                </div>
              )}
            </div>
          )}
        </section>
      ) : null}

      {wizardStep === 'tuning' ? (
        <section className="stack-md">
          {!plan ? (
            <div className="empty-state">Kein Plan geladen.</div>
          ) : (
            <div className="panel stack-md">
              <h2 className="panel-title">Ausfuehrung, Bandbreite und Richtlinien</h2>

              <div className="stack-sm">
                <label className="checkbox-row">
                  <input
                    type="radio"
                    name="runner-exec-mode"
                    value="cold"
                    checked={plan.execution_settings.mode === 'cold'}
                    onChange={() =>
                      void applyPlanUpdate({
                        ...plan,
                        execution_settings: { ...plan.execution_settings, mode: 'cold' },
                      })
                    }
                  />
                  <span>
                    <strong>Cold-Migration</strong> (empfohlen und verfuegbar)
                  </span>
                </label>
                <label className="checkbox-row muted">
                  <input
                    type="radio"
                    name="runner-exec-mode"
                    value="warm"
                    disabled={!capabilities.warm_migration_supported}
                    checked={plan.execution_settings.mode === 'warm'}
                    onChange={() =>
                      void applyPlanUpdate({
                        ...plan,
                        execution_settings: { ...plan.execution_settings, mode: 'warm' },
                      })
                    }
                  />
                  <span>
                    <strong>Warm-Migration</strong>:{' '}
                    {capabilities.warm_migration_supported
                      ? 'Verfuegbar'
                      : capabilities.warm_migration_reason}
                  </span>
                </label>
              </div>

              <div className="field-grid">
                <div className="field">
                  <label htmlFor="bw-limit">
                    Bandbreitenlimit (Mbit/s) | Effektiv:{' '}
                    {formatMbpsWithMBs(plan.execution_settings.bandwidth_limit_mbps)}
                  </label>
                  <input
                    id="bw-limit"
                    type="number"
                    min={1}
                    className="input num"
                    value={plan.execution_settings.bandwidth_limit_mbps ?? ''}
                    placeholder="Leer = unbegrenzt"
                    onChange={(e) => {
                      const raw = e.target.value.trim();
                      const val = raw ? Math.max(1, Number.parseInt(raw, 10)) : null;
                      void applyPlanUpdate({
                        ...plan,
                        execution_settings: {
                          ...plan.execution_settings,
                          bandwidth_limit_mbps: Number.isNaN(val as number) ? null : val,
                        },
                      });
                    }}
                  />
                </div>

                <div className="field">
                  <label htmlFor="par-global">Parallelitaet global (1 bis 32)</label>
                  <input
                    id="par-global"
                    type="number"
                    min={1}
                    max={32}
                    className="input num"
                    value={plan.execution_settings.max_parallel_global}
                    onChange={(e) =>
                      void applyPlanUpdate({
                        ...plan,
                        execution_settings: {
                          ...plan.execution_settings,
                          max_parallel_global: Math.max(1, Math.min(32, Number(e.target.value) || 1)),
                        },
                      })
                    }
                  />
                </div>

                <div className="field">
                  <label htmlFor="par-host">Parallelitaet pro Host (1 bis 16)</label>
                  <input
                    id="par-host"
                    type="number"
                    min={1}
                    max={16}
                    className="input num"
                    value={plan.execution_settings.max_parallel_per_host}
                    onChange={(e) =>
                      void applyPlanUpdate({
                        ...plan,
                        execution_settings: {
                          ...plan.execution_settings,
                          max_parallel_per_host: Math.max(1, Math.min(16, Number(e.target.value) || 1)),
                        },
                      })
                    }
                  />
                </div>

                <div className="field">
                  <label htmlFor="par-ds">Parallelitaet pro Datastore (1 bis 16)</label>
                  <input
                    id="par-ds"
                    type="number"
                    min={1}
                    max={16}
                    className="input num"
                    value={plan.execution_settings.max_parallel_per_datastore}
                    onChange={(e) =>
                      void applyPlanUpdate({
                        ...plan,
                        execution_settings: {
                          ...plan.execution_settings,
                          max_parallel_per_datastore: Math.max(
                            1,
                            Math.min(16, Number(e.target.value) || 1),
                          ),
                        },
                      })
                    }
                  />
                </div>

                <div className="field">
                  <label htmlFor="shutdown-policy">Shutdown-Richtlinie</label>
                  <select
                    id="shutdown-policy"
                    className="select"
                    value={plan.execution_settings.shutdown_policy}
                    onChange={(e) =>
                      void applyPlanUpdate({
                        ...plan,
                        execution_settings: {
                          ...plan.execution_settings,
                          shutdown_policy: e.target.value as ShutdownPolicy,
                        },
                      })
                    }
                  >
                    <option value="graceful_only">Nur sauberes Herunterfahren</option>
                    <option value="graceful_then_prompt_hard">
                      Sauber, danach explizite Rueckfrage fuer Hard-Poweroff
                    </option>
                  </select>
                </div>

                <div className="field">
                  <label htmlFor="mac-policy">MAC-Adress-Richtlinie</label>
                  <select
                    id="mac-policy"
                    className="select"
                    value={plan.execution_settings.mac_policy}
                    onChange={(e) =>
                      void applyPlanUpdate({
                        ...plan,
                        execution_settings: {
                          ...plan.execution_settings,
                          mac_policy: e.target.value as MacPolicy,
                        },
                      })
                    }
                  >
                    <option value="preserve">Quell-MAC beibehalten</option>
                    <option value="regenerate">Neue MAC erzeugen</option>
                  </select>
                </div>

                <div className="field">
                  <label htmlFor="isolated-bridge">Isolierte Test-Bridge (vor Cutover)</label>
                  <input
                    id="isolated-bridge"
                    className="input mono"
                    value={plan.execution_settings.isolated_test_bridge ?? ''}
                    placeholder="z.B. vmbr99"
                    onChange={(e) =>
                      void applyPlanUpdate({
                        ...plan,
                        execution_settings: {
                          ...plan.execution_settings,
                          isolated_test_bridge: e.target.value.trim() || null,
                        },
                      })
                    }
                  />
                </div>

                <div className="field">
                  <label htmlFor="guest-adapt-all">Standard Guest-Anpassung</label>
                  <select
                    id="guest-adapt-all"
                    className="select"
                    value={plan.vms[0]?.target_config.guest_adaptation_policy ?? 'none'}
                    onChange={(e) => {
                      const policy = e.target.value as GuestAdaptationPolicy;
                      void applyPlanUpdate({
                        ...plan,
                        vms: plan.vms.map((v) => ({
                          ...v,
                          target_config: { ...v.target_config, guest_adaptation_policy: policy },
                        })),
                      });
                    }}
                  >
                    <option value="none">Keine automatische Anpassung</option>
                    <option value="emulated_fallback">Emulierter Fallback (SATA / e1000)</option>
                    <option value="virtio_verified_drivers">VirtIO (Treiber verifiziert)</option>
                    <option value="virtio_preinstalled_drivers">
                      VirtIO (Treiber im Gast vorinstalliert, zweiphasige Aktivierung)
                    </option>
                    <option value="linux_initramfs_policy">Linux Initramfs-Richtlinie</option>
                  </select>
                </div>

                <div className="field">
                  <label htmlFor="mw-start">Wartungsfenster Start (UTC ISO-8601)</label>
                  <input
                    id="mw-start"
                    className="input mono"
                    value={plan.execution_settings.maintenance_window?.start_utc ?? ''}
                    placeholder="2026-12-01T22:00:00Z"
                    onChange={(e) => {
                      const start = e.target.value.trim();
                      const end = plan.execution_settings.maintenance_window?.end_utc ?? '';
                      void applyPlanUpdate({
                        ...plan,
                        execution_settings: {
                          ...plan.execution_settings,
                          maintenance_window: start || end ? { start_utc: start, end_utc: end } : null,
                        },
                      });
                    }}
                  />
                </div>

                <div className="field">
                  <label htmlFor="mw-end">Wartungsfenster Ende (UTC ISO-8601)</label>
                  <input
                    id="mw-end"
                    className="input mono"
                    value={plan.execution_settings.maintenance_window?.end_utc ?? ''}
                    placeholder="2026-12-02T04:00:00Z"
                    onChange={(e) => {
                      const end = e.target.value.trim();
                      const start = plan.execution_settings.maintenance_window?.start_utc ?? '';
                      void applyPlanUpdate({
                        ...plan,
                        execution_settings: {
                          ...plan.execution_settings,
                          maintenance_window: start || end ? { start_utc: start, end_utc: end } : null,
                        },
                      });
                    }}
                  />
                </div>
              </div>
            </div>
          )}
        </section>
      ) : null}

      {wizardStep === 'review' ? (
        <section className="stack-md">
          {!plan ? (
            <div className="empty-state">Kein Plan geladen.</div>
          ) : (
            <>
              <div className="panel">
                <div className="panel-header">
                  <h2 className="panel-title">Review, Dry-Run und Startfreigabe</h2>
                  <div className="row-wrap">
                    <button
                      type="button"
                      className="btn"
                      disabled={busy}
                      onClick={() => void handleDryRun()}
                    >
                      Dry-Run ausfuehren
                    </button>
                    <button
                      type="button"
                      className="btn btn-primary"
                      disabled={busy || !canStartMigration}
                      onClick={() => void handleStartJob()}
                    >
                      Migration verbindlich starten
                    </button>
                  </div>
                </div>

                {dryRunReport ? (
                  <div className="stack-md">
                    <div className="summary-strip">
                      <div className="summary-cell">
                        <span className="summary-label">Startfaehig</span>
                        <span className="summary-value">
                          {dryRunReport.can_start ? 'Ja' : 'Gesperrt'}
                        </span>
                      </div>
                      <div className="summary-cell">
                        <span className="summary-label">Geschaetzte Downtime (inkl. Backup)</span>
                        <span className="summary-value">
                          {formatDurationRange(
                            dryRunReport.estimated_downtime_min_seconds,
                            dryRunReport.estimated_downtime_max_seconds,
                          )}
                        </span>
                      </div>
                      <div className="summary-cell">
                        <span className="summary-label">Erwartete Schreibaktionen</span>
                        <span className="summary-value">{dryRunReport.expected_writes.length}</span>
                      </div>
                    </div>

                    {dryRunReport.expected_writes.length > 0 ? (
                      <div className="table-scroll">
                        <table className="data-table">
                          <thead>
                            <tr>
                              <th>Zielsystem</th>
                              <th>Objekt</th>
                              <th>Aktion</th>
                              <th>Details</th>
                            </tr>
                          </thead>
                          <tbody>
                            {dryRunReport.expected_writes.map((w, idx) => (
                              <tr key={`${w.object_id}-${idx}`}>
                                <td className="mono">{w.target}</td>
                                <td className="mono">{w.object_id}</td>
                                <td>{w.action}</td>
                                <td>{w.details}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    ) : null}
                  </div>
                ) : (
                  <p className="muted" style={{ margin: 0 }}>
                    Fuehren Sie zuerst einen Dry-Run aus, um alle erwarteten Schreiboperationen und
                    die geschaetzte Downtime zu pruefen.
                  </p>
                )}
              </div>

              <div className="panel">
                <h3 className="section-heading">Diagnose und Blocker</h3>
                <DiagnosticList diagnostics={validation?.diagnostics ?? []} />
              </div>
            </>
          )}
        </section>
      ) : null}
    </div>
  );
};
