import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { OfflineAdapter } from '../../adapters/OfflineAdapter';
import { AffinityHaPanel } from '../../components/AffinityHaPanel';
import { CapacitySummary } from '../../components/CapacitySummary';
import { ClusterPanel } from '../../components/ClusterPanel';
import { ConfigDiffViewer } from '../../components/ConfigDiffViewer';
import { CutoverPanel } from '../../components/CutoverPanel';
import { DiagnosticList } from '../../components/DiagnosticList';
import { VirtualizedVmTable } from '../../components/VirtualizedVmTable';
import type { CutoverPlan, HaTranslation, PlacementResult } from '../../types/cluster';
import type {
  Diagnostic,
  DiskFormat,
  GeneratedConfigs,
  MigrationPlan,
  ParseStats,
  ValidationResult,
  VlanMode,
} from '../../types/plan';
import {
  buildCutoverCsv,
  buildPlacementReportJson,
  cutoverInputSignature,
  haInputSignature,
  placementInputSignature,
} from '../../utils/cluster';
import { triggerTextDownload } from '../../utils/format';

interface OfflinePlannerProps {
  adapter: OfflineAdapter;
  wasmReady: boolean;
  wasmError: string | null;
  onOpenCompatibility?: () => void;
}

const STEPS = [
  { id: 'import', label: '1. Dateiimport' },
  { id: 'inventory', label: '2. Inventar & Diagnose' },
  { id: 'selection', label: '3. VM-Auswahl' },
  { id: 'network', label: '4. Netzwerk-Mapping' },
  { id: 'storage', label: '5. Storage-Mapping' },
  { id: 'cluster', label: '6. Ziel-Cluster & N+1' },
  { id: 'affinity', label: '7. Affinitaet & HA' },
  { id: 'cutover', label: '8. Cutover & Wellen' },
  { id: 'review', label: '9. Review & Export' },
] as const;

type StepId = (typeof STEPS)[number]['id'];

export const OfflinePlanner: React.FC<OfflinePlannerProps> = ({
  adapter,
  wasmReady,
  wasmError,
  onOpenCompatibility,
}) => {
  const [step, setStep] = useState<StepId>('import');
  const [plan, setPlan] = useState<MigrationPlan | null>(null);
  const [validation, setValidation] = useState<ValidationResult | null>(null);
  const [parseDiagnostics, setParseDiagnostics] = useState<Diagnostic[]>([]);
  const [parseStats, setParseStats] = useState<ParseStats | null>(null);
  const [generatedConfigs, setGeneratedConfigs] = useState<GeneratedConfigs | null>(null);
  const [currentInterfaces, setCurrentInterfaces] = useState('');

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);

  const [localSaveEnabled, setLocalSaveEnabled] = useState(adapter.getLocalSaveEnabled());
  const [hasLocalData, setHasLocalData] = useState(adapter.hasLocalSavedData());
  const [lastExportDigest, setLastExportDigest] = useState<string | null>(null);

  const [placement, setPlacement] = useState<{ result: PlacementResult; sig: string } | null>(null);
  const [haState, setHaState] = useState<{ result: HaTranslation; sig: string } | null>(null);
  const [cutoverState, setCutoverState] = useState<{ result: CutoverPlan; sig: string } | null>(null);
  const [pveMajor, setPveMajor] = useState(9);

  const [newBridgeName, setNewBridgeName] = useState('vmbr1');
  const [newStorageId, setNewStorageId] = useState('local-lvm');

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const combinedDiagnostics = useMemo(() => {
    const valDiags = validation?.diagnostics ?? [];
    const seen = new Set<string>();
    const merged: Diagnostic[] = [];
    for (const d of [...parseDiagnostics, ...valDiags]) {
      const key = `${d.code}:${d.object_id}:${d.message}`;
      if (!seen.has(key)) {
        seen.add(key);
        merged.push(d);
      }
    }
    return merged;
  }, [parseDiagnostics, validation]);

  const revalidate = useCallback(
    async (updatedPlan: MigrationPlan) => {
      setBusy(true);
      setError(null);
      try {
        const res = await adapter.validatePlan(updatedPlan);
        const enriched = { ...updatedPlan, plan_digest: res.plan_digest };
        setPlan(enriched);
        setValidation(res);
        setHasLocalData(adapter.hasLocalSavedData());
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        setBusy(false);
      }
    },
    [adapter],
  );

  const handleLoadSample = async () => {
    setBusy(true);
    setError(null);
    setStatusMessage(null);
    try {
      const { plan: loaded, validation: val } = await adapter.loadSamplePlan();
      setPlan(loaded);
      setValidation(val);
      setParseDiagnostics([]);
      setParseStats(null);
      setPlacement(null);
      setHaState(null);
      setCutoverState(null);
      setGeneratedConfigs(null);
      setHasLocalData(adapter.hasLocalSavedData());
      setStatusMessage(`Beispielinventar geladen (${loaded.vms.length} VMs).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleFiles = async (fileList: FileList | File[]) => {
    const files = Array.from(fileList);
    if (files.length === 0) return;
    setBusy(true);
    setError(null);
    setStatusMessage(null);
    try {
      const res = await adapter.importFiles(files);
      setPlan(res.plan);
      setValidation(res.validation);
      setParseDiagnostics(res.parseDiagnostics);
      setParseStats(res.parseStats);
      setPlacement(null);
      setHaState(null);
      setCutoverState(null);
      setGeneratedConfigs(null);
      setHasLocalData(adapter.hasLocalSavedData());
      setStatusMessage(
        `${files.map((f) => f.name).join(', ')} lokal eingelesen (${res.plan.vms.length} VMs).`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRestoreLocal = async () => {
    setBusy(true);
    setError(null);
    try {
      const restored = await adapter.restoreFromLocalStorage();
      if (!restored) {
        setStatusMessage('Keine lokal gespeicherten Daten gefunden.');
      } else {
        const val = await adapter.validatePlan(restored);
        setPlan({ ...restored, plan_digest: val.plan_digest });
        setValidation(val);
        setParseDiagnostics([]);
        setParseStats(null);
        setStatusMessage('Lokal gespeicherter Plan wiederhergestellt.');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleToggleLocalSave = (checked: boolean) => {
    setLocalSaveEnabled(checked);
    adapter.setLocalSaveEnabled(checked, plan);
    setHasLocalData(adapter.hasLocalSavedData());
  };

  const handleClearLocalStorage = () => {
    adapter.clearLocalStorage();
    setLocalSaveEnabled(false);
    setHasLocalData(false);
    setStatusMessage('Lokal gespeicherte Browser-Daten wurden vollstaendig geloescht.');
  };

  const handleAutoMap = async () => {
    if (!plan) return;
    setBusy(true);
    setError(null);
    try {
      const { mapped, validation: val } = await adapter.autoMapPlan(plan);
      setPlan(mapped.plan);
      setValidation(val);
      setGeneratedConfigs(null);
      setStatusMessage(
        `Auto-Mapping abgeschlossen (${mapped.plan.network_mappings.length} Netzwerke, ${mapped.plan.storage_mappings.length} Storages).`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleGenerateConfigs = useCallback(async () => {
    if (!plan) return;
    setBusy(true);
    setError(null);
    try {
      const generated = await adapter.generateConfigs(
        plan,
        currentInterfaces.trim() ? currentInterfaces : null,
      );
      setGeneratedConfigs(generated);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }, [adapter, plan, currentInterfaces]);

  useEffect(() => {
    if (step === 'review' && plan && !generatedConfigs && !busy) {
      void handleGenerateConfigs();
    }
  }, [step, plan, generatedConfigs, busy, handleGenerateConfigs]);

  const handleExportPlanJson = async () => {
    if (!plan) return;
    setBusy(true);
    setError(null);
    try {
      const jsonText = await adapter.exportPlanJson(plan);
      triggerTextDownload(
        `${plan.plan_id || 'migration-plan'}.v1.json`,
        jsonText,
        'application/json;charset=utf-8',
      );
      setLastExportDigest(validation?.plan_digest ?? plan.plan_digest ?? 'exportiert');
      setStatusMessage('Migrationsplan JSON v1 lokal exportiert (ohne Secrets).');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleExportInventoryCsv = async () => {
    if (!plan) return;
    setBusy(true);
    setError(null);
    try {
      const csvText = await adapter.exportInventoryCsv(plan);
      triggerTextDownload(
        `${plan.plan_id || 'inventory'}.csv`,
        csvText,
        'text/csv;charset=utf-8',
      );
      setStatusMessage('Inventar-CSV lokal exportiert.');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  // Lokale Bearbeitung der Cluster-Felder: kein WASM-Aufruf, Berechnung nur auf Knopfdruck.
  const handleClusterEdit = (next: MigrationPlan) => {
    setPlan(next);
    adapter.persistIfAllowed(next);
  };

  const handleLoadSampleCluster = async () => {
    setBusy(true);
    setError(null);
    setStatusMessage(null);
    try {
      const { plan: loaded, validation: val } = await adapter.loadSampleClusterPlan();
      setPlan(loaded);
      setValidation(val);
      setParseDiagnostics([]);
      setParseStats(null);
      setGeneratedConfigs(null);
      setPlacement(null);
      setHaState(null);
      setCutoverState(null);
      setHasLocalData(adapter.hasLocalSavedData());
      setStatusMessage(
        `Beispiel-Cluster geladen (${loaded.cluster_placement?.nodes.length ?? 0} Nodes, ${loaded.vms.length} VMs).`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSolvePlacement = async () => {
    if (!plan) return;
    setBusy(true);
    setError(null);
    try {
      const result = await adapter.solvePlacement(plan);
      setPlacement({ result, sig: placementInputSignature(plan) });
      setStatusMessage(
        `Platzierung geprueft: ${result.assignments.length} VMs passen, ${result.unplaced.length} nicht. Der Plan blieb unveraendert.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleApplyPlacement = async () => {
    if (!plan) return;
    setBusy(true);
    setError(null);
    try {
      const res = await adapter.applyPlacement(plan);
      setPlan(res.plan);
      setValidation(res.validation);
      setGeneratedConfigs(null);
      setPlacement({ result: res.result, sig: placementInputSignature(res.plan) });
      setHasLocalData(adapter.hasLocalSavedData());
      setStatusMessage(
        `${res.result.assignments.length} VMs platziert, ${res.result.unplaced.length} nicht platziert. Ziel-Node je VM sehen Sie unter 3. VM-Auswahl.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleTranslateHa = async () => {
    if (!plan) return;
    setBusy(true);
    setError(null);
    try {
      const result = await adapter.translateHa(plan, pveMajor);
      setHaState({ result, sig: haInputSignature(plan, pveMajor) });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const computeCutover = async (): Promise<CutoverPlan | null> => {
    if (!plan) return null;
    const result = await adapter.planCutover(plan);
    setCutoverState({ result, sig: cutoverInputSignature(plan) });
    return result;
  };

  const handleCalculateCutover = async () => {
    setBusy(true);
    setError(null);
    try {
      await computeCutover();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleExportCutoverCsv = async () => {
    if (!plan) return;
    setBusy(true);
    setError(null);
    try {
      const cutover = cutoverState?.result ?? (await computeCutover());
      if (!cutover) return;
      triggerTextDownload(
        `${plan.plan_id || 'migration-plan'}.cutover.csv`,
        buildCutoverCsv(cutover),
        'text/csv;charset=utf-8',
      );
      setStatusMessage('Cutover-Plan als CSV lokal exportiert.');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleExportPlacementReport = async () => {
    if (!plan) return;
    setBusy(true);
    setError(null);
    try {
      let result = placement?.result ?? null;
      if (!result) {
        result = await adapter.solvePlacement(plan);
        setPlacement({ result, sig: placementInputSignature(plan) });
      }
      triggerTextDownload(
        `${plan.plan_id || 'migration-plan'}.placement.json`,
        buildPlacementReportJson(plan, result),
        'application/json;charset=utf-8',
      );
      setStatusMessage('Placement-Bericht lokal exportiert.');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const placementStale = !!plan && !!placement && placement.sig !== placementInputSignature(plan);
  const haStale = !!plan && !!haState && haState.sig !== haInputSignature(plan, pveMajor);
  const cutoverStale = !!plan && !!cutoverState && cutoverState.sig !== cutoverInputSignature(plan);

  const updateVm = (stableId: string, updater: (vm: MigrationPlan['vms'][number]) => MigrationPlan['vms'][number]) => {
    if (!plan) return;
    const next: MigrationPlan = {
      ...plan,
      vms: plan.vms.map((v) => (v.stable_id === stableId ? updater(v) : v)),
    };
    setGeneratedConfigs(null);
    void revalidate(next);
  };

  const handleSelectAllFiltered = (stableIds: string[], selected: boolean) => {
    if (!plan) return;
    const setIds = new Set(stableIds);
    const next: MigrationPlan = {
      ...plan,
      vms: plan.vms.map((v) => (setIds.has(v.stable_id) ? { ...v, selected } : v)),
    };
    setGeneratedConfigs(null);
    void revalidate(next);
  };

  const updateNetworkMapping = (
    idx: number,
    patch: Partial<MigrationPlan['network_mappings'][number]>,
  ) => {
    if (!plan) return;
    const nextMappings = plan.network_mappings.map((m, i) =>
      i === idx ? { ...m, ...patch, auto_mapped: false } : m,
    );
    setGeneratedConfigs(null);
    void revalidate({ ...plan, network_mappings: nextMappings });
  };

  const updateStorageMapping = (
    idx: number,
    patch: Partial<MigrationPlan['storage_mappings'][number]>,
  ) => {
    if (!plan) return;
    const nextMappings = plan.storage_mappings.map((m, i) =>
      i === idx ? { ...m, ...patch, auto_mapped: false } : m,
    );
    setGeneratedConfigs(null);
    void revalidate({ ...plan, storage_mappings: nextMappings });
  };

  const addTargetBridge = () => {
    if (!plan || !newBridgeName.trim()) return;
    const bridge = newBridgeName.trim();
    if (plan.target.networks.some((n) => n.bridge === bridge)) return;
    const nodeNames = plan.target.nodes.map((n) => n.name);
    const next: MigrationPlan = {
      ...plan,
      target: {
        ...plan.target,
        networks: [
          ...plan.target.networks,
          {
            bridge,
            sdn_zone: null,
            nodes: nodeNames.length > 0 ? nodeNames : ['pve-01'],
            vlan_aware: true,
            mtu: 1500,
            is_management: false,
          },
        ],
      },
    };
    void revalidate(next);
  };

  const addTargetStorage = () => {
    if (!plan || !newStorageId.trim()) return;
    const storageId = newStorageId.trim();
    if (plan.target.storages.some((s) => s.storage_id === storageId)) return;
    const nodeNames = plan.target.nodes.map((n) => n.name);
    const next: MigrationPlan = {
      ...plan,
      target: {
        ...plan.target,
        storages: [
          ...plan.target.storages,
          {
            storage_id: storageId,
            storage_type: 'lvmthin',
            shared: false,
            nodes: nodeNames.length > 0 ? nodeNames : ['pve-01'],
            content_types: ['images'],
            supported_formats: ['raw'],
            total_bytes: 2 * 1024 ** 4,
            available_bytes: 1.5 * 1024 ** 4,
            thin_provisioned: true,
            mount_path: null,
          },
        ],
      },
    };
    void revalidate(next);
  };

  const managementBridges = useMemo(() => {
    const set = new Set<string>();
    for (const net of plan?.target.networks ?? []) {
      if (net.is_management) set.add(net.bridge);
    }
    return set;
  }, [plan]);

  const mappedManagementWarnings = useMemo(() => {
    if (!plan) return [];
    return plan.network_mappings.filter((m) => managementBridges.has(m.target_bridge));
  }, [plan, managementBridges]);

  const availableNodeNames = useMemo(
    () => (plan?.target.nodes ?? []).map((n) => n.name),
    [plan],
  );

  return (
    <div data-wasm-ready={wasmReady ? 'true' : 'false'}>
      {wasmError ? (
        <div className="alert alert-error" role="alert">
          <strong>WASM-Kern konnte nicht geladen werden:</strong> {wasmError}
        </div>
      ) : null}

      {!wasmReady && !wasmError ? (
        <div className="alert alert-info" role="status">
          Lokaler WASM-Rechenkern wird initialisiert...
        </div>
      ) : null}

      {error ? (
        <div className="alert alert-error" role="alert" data-testid="planner-error">
          <strong>Fehler bei der Verarbeitung:</strong> {error}
        </div>
      ) : null}

      {statusMessage ? (
        <div className="alert alert-ok" role="status" data-testid="planner-status">
          {statusMessage}
        </div>
      ) : null}

      <div className="step-bar" role="tablist" aria-label="Planungsschritte">
        {STEPS.map((item) => (
          <button
            key={item.id}
            type="button"
            role="tab"
            id={`tab-${item.id}`}
            aria-selected={step === item.id}
            aria-controls={`panel-${item.id}`}
            className="step-tab"
            onClick={() => setStep(item.id)}
          >
            {item.label}
          </button>
        ))}
      </div>

      {step === 'import' ? (
        <section
          id="panel-import"
          role="tabpanel"
          aria-labelledby="tab-import"
          className="stack-md"
        >
          <div className="panel">
            <div className="panel-header">
              <h2 className="panel-title">Inventar lokal importieren</h2>
              <span className="badge badge-ok">Keine Datei verlaesst den Browser</span>
            </div>
            <p className="muted" style={{ marginTop: 0 }}>
              Unterstuetzte Formate: RVTools XLSX, RVTools CSV (einzeln oder mehrere Dateien wie
              vInfo.csv, vDisk.csv, vNetwork.csv), VMware VMX und ZeroLog Migrate Plan-JSON (v1
              oder v0.9).
            </p>

            <div
              className={`dropzone ${dragActive ? 'dropzone-active' : ''}`}
              onDragOver={(e) => {
                e.preventDefault();
                setDragActive(true);
              }}
              onDragLeave={() => setDragActive(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragActive(false);
                if (e.dataTransfer.files.length > 0) {
                  void handleFiles(e.dataTransfer.files);
                }
              }}
            >
              <label htmlFor="offline-file-input">
                <strong>Dateien auswaehlen oder hier ablegen</strong>
              </label>
              <input
                ref={fileInputRef}
                id="offline-file-input"
                data-testid="file-upload-input"
                type="file"
                multiple
                accept=".xlsx,.csv,.vmx,.json"
                disabled={!wasmReady || busy}
                onChange={(e) => {
                  if (e.target.files && e.target.files.length > 0) {
                    void handleFiles(e.target.files);
                  }
                }}
              />
              <div className="row-wrap">
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={!wasmReady || busy}
                  onClick={() => void handleLoadSample()}
                  data-testid="load-sample-btn"
                >
                  {busy ? 'Wird verarbeitet...' : 'Beispielinventar laden'}
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={!wasmReady || busy}
                  onClick={() => void handleLoadSampleCluster()}
                  data-testid="load-sample-cluster-import-btn"
                >
                  Beispiel-Cluster laden
                </button>
                {hasLocalData ? (
                  <button
                    type="button"
                    className="btn"
                    disabled={!wasmReady || busy}
                    onClick={() => void handleRestoreLocal()}
                  >
                    Lokal gespeicherten Plan laden
                  </button>
                ) : null}
                {plan ? (
                  <button
                    type="button"
                    className="btn"
                    onClick={() => setStep('inventory')}
                  >
                    Weiter zu Inventar & Diagnose
                  </button>
                ) : null}
              </div>
            </div>
          </div>

          <div className="panel">
            <h3 className="section-heading">Migrationsmodus (Funktionsumfang)</h3>
            <div className="stack-sm">
              <label className="checkbox-row">
                <input type="radio" name="offline-mode" value="cold" checked readOnly />
                <span>
                  <strong>Cold-Migration (aktiv)</strong>: Quelle wird sauber heruntergefahren,
                  ueber HttpNfcLease exportiert, optional gesichert, konvertiert und auf Proxmox VE
                  importiert.
                </span>
              </label>
              <label className="checkbox-row muted" data-testid="warm-mode-option">
                <input
                  type="radio"
                  name="offline-mode"
                  value="warm"
                  disabled
                  aria-describedby="warm-mode-reason"
                />
                <span>
                  <strong>Warm-Migration (deaktiviert)</strong>:{' '}
                  <span id="warm-mode-reason">
                    Nicht verfuegbar im Cold-MVP. Erfordert externes VMware VDDK/CBT-Plugin.
                  </span>
                </span>
              </label>
            </div>
          </div>

          <div className="panel" data-testid="planner-scope-summary">
            <div className="panel-header">
              <h3 className="section-heading" style={{ margin: 0 }}>
                Getesteter Umfang, Grenzen und Backup vor Migration
              </h3>
              {onOpenCompatibility ? (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={onOpenCompatibility}
                  data-testid="open-compatibility-btn"
                >
                  Kompatibilitaet, Grenzen & Rollback
                </button>
              ) : null}
            </div>
            <p className="muted" style={{ marginTop: 0 }}>
              Zweistufiger Ablauf statt blindem One-Click: Planung und Validierung laufen lokal im
              Browser; Backup, Konvertierung (VMDK zu qcow2/raw) und Import fuehrt der lokale
              Runner auf Ihrer Infrastruktur aus. Lab-verifiziert: ESXi 6.7 U3 / 7.0 U3 / 8.0 U3
              nach Proxmox VE 7.4 / 8.4 / 9.3.1 (Directory und LVM-thin, Alpine Linux 3.21). Vor
              jeder Migration unabhaengiges Backup anlegen und Snapshots, Verschluesselung, vTPM,
              Secure Boot sowie VirtIO-Treiber pruefen.
            </p>
          </div>

          <div className="panel">
            <h3 className="section-heading">Lokale Browser-Speicherung (Standard: aus)</h3>
            <div className="stack-sm">
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={localSaveEnabled}
                  onChange={(e) => handleToggleLocalSave(e.target.checked)}
                  data-testid="local-save-toggle"
                />
                <span>
                  Plan lokal im Browser (localStorage) zwischenspeichern. Standardmaessig bleiben
                  alle Daten ausschliesslich im Arbeitsspeicher und werden beim Schliessen des Tabs
                  verworfen.
                </span>
              </label>
              <div className="row-wrap">
                <button
                  type="button"
                  className="btn btn-danger btn-sm"
                  onClick={handleClearLocalStorage}
                  disabled={!hasLocalData && !localSaveEnabled}
                  data-testid="clear-local-storage-btn"
                >
                  Lokal gespeicherte Daten loeschen
                </button>
                <span className="muted" style={{ fontSize: 12 }}>
                  Status: {hasLocalData ? 'Daten in localStorage vorhanden' : 'Kein lokaler Speicher belegt'}
                </span>
              </div>
            </div>
          </div>

          {parseStats ? (
            <div className="panel" data-testid="parse-stats">
              <h3 className="section-heading">Import-Statistik</h3>
              <div className="summary-strip">
                <div className="summary-cell">
                  <span className="summary-label">Format</span>
                  <span className="summary-value mono">{parseStats.format}</span>
                </div>
                <div className="summary-cell">
                  <span className="summary-label">Zeilen</span>
                  <span className="summary-value">{parseStats.rows_processed}</span>
                </div>
                <div className="summary-cell">
                  <span className="summary-label">VMs</span>
                  <span className="summary-value">{parseStats.vms_imported}</span>
                </div>
                <div className="summary-cell">
                  <span className="summary-label">Disks</span>
                  <span className="summary-value">{parseStats.disks_imported}</span>
                </div>
                <div className="summary-cell">
                  <span className="summary-label">NICs</span>
                  <span className="summary-value">{parseStats.nics_imported}</span>
                </div>
              </div>
            </div>
          ) : null}
        </section>
      ) : null}

      {step === 'inventory' ? (
        <section
          id="panel-inventory"
          role="tabpanel"
          aria-labelledby="tab-inventory"
          className="stack-md"
        >
          {!plan ? (
            <div className="empty-state">
              Kein Plan geladen. Importieren Sie unter Schritt 1 eine Datei oder laden Sie das
              Beispielinventar.
            </div>
          ) : (
            <>
              <div className="panel">
                <div className="panel-header">
                  <h2 className="panel-title">VM-Inventar ({plan.vms.length})</h2>
                  <div className="row-wrap">
                    <span className="badge mono">Plan: {plan.plan_id}</span>
                    {validation?.plan_digest ? (
                      <span className="badge mono" title={validation.plan_digest}>
                        Digest: {validation.plan_digest.slice(0, 19)}...
                      </span>
                    ) : null}
                  </div>
                </div>
                <VirtualizedVmTable vms={plan.vms} diagnostics={combinedDiagnostics} />
              </div>

              <div className="panel">
                <h2 className="panel-title" style={{ marginBottom: 10 }}>
                  Diagnose und Risikopruefung
                </h2>
                <DiagnosticList diagnostics={combinedDiagnostics} />
              </div>

              <div className="panel">
                <h2 className="panel-title" style={{ marginBottom: 10 }}>
                  Kapazitaetsuebersicht
                </h2>
                <CapacitySummary capacity={validation?.capacity ?? null} />
              </div>
            </>
          )}
        </section>
      ) : null}

      {step === 'selection' ? (
        <section
          id="panel-selection"
          role="tabpanel"
          aria-labelledby="tab-selection"
          className="stack-md"
        >
          {!plan ? (
            <div className="empty-state">Bitte laden Sie zuerst ein Inventar unter Schritt 1.</div>
          ) : (
            <div className="panel">
              <div className="panel-header">
                <h2 className="panel-title">VM-Auswahl, ISO-Optionen und Reihenfolge</h2>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={busy}
                  onClick={() => void handleAutoMap()}
                >
                  Auto-Mapping anwenden
                </button>
              </div>
              <VirtualizedVmTable
                vms={plan.vms}
                diagnostics={combinedDiagnostics}
                editable
                availableNodes={availableNodeNames}
                onToggleSelect={(id, selected) => updateVm(id, (v) => ({ ...v, selected }))}
                onSelectAllFiltered={handleSelectAllFiltered}
                onToggleOmitIso={(id, omit) =>
                  updateVm(id, (v) => ({ ...v, omit_iso_on_target: omit }))
                }
                onUpdatePriority={(id, priority) =>
                  updateVm(id, (v) => ({
                    ...v,
                    target_config: { ...v.target_config, priority },
                  }))
                }
                onUpdateTargetNode={(id, target_node) =>
                  updateVm(id, (v) => ({
                    ...v,
                    target_config: { ...v.target_config, target_node },
                  }))
                }
                onUpdateDependencies={(id, depends_on_vms) =>
                  updateVm(id, (v) => ({
                    ...v,
                    target_config: { ...v.target_config, depends_on_vms },
                  }))
                }
              />
            </div>
          )}
        </section>
      ) : null}

      {step === 'network' ? (
        <section
          id="panel-network"
          role="tabpanel"
          aria-labelledby="tab-network"
          className="stack-md"
        >
          {!plan ? (
            <div className="empty-state">Bitte laden Sie zuerst ein Inventar unter Schritt 1.</div>
          ) : (
            <div className="panel">
              <div className="panel-header">
                <h2 className="panel-title">Netzwerk-Mapping</h2>
                <div className="row-wrap">
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={busy}
                    onClick={() => void handleAutoMap()}
                    data-testid="auto-map-network-btn"
                  >
                    Auto-Mapping ausfuehren
                  </button>
                </div>
              </div>

              {mappedManagementWarnings.length > 0 ? (
                <div className="alert alert-warn" role="alert">
                  <strong>Warnung Management-Bridge:</strong>{' '}
                  {mappedManagementWarnings.map((m) => `${m.source_name} -> ${m.target_bridge}`).join(', ')}{' '}
                  zeigt auf eine Management-Bridge. Weisen Sie produktiven VM-Verkehr moeglichst einer
                  dedizierten VM-Bridge oder VLAN-Bridge zu.
                </div>
              ) : null}

              <div className="toolbar">
                <div className="field" style={{ flex: '0 1 200px' }}>
                  <label htmlFor="new-bridge-input">Ziel-Bridge hinzufuegen</label>
                  <input
                    id="new-bridge-input"
                    className="input mono"
                    value={newBridgeName}
                    onChange={(e) => setNewBridgeName(e.target.value)}
                  />
                </div>
                <button
                  type="button"
                  className="btn btn-sm"
                  style={{ alignSelf: 'flex-end' }}
                  onClick={addTargetBridge}
                >
                  Bridge ergaenzen
                </button>
              </div>

              {plan.network_mappings.length === 0 ? (
                <div className="empty-state">
                  Noch keine Netzwerk-Mappings vorhanden. Starten Sie Auto-Mapping, um Quellnetze
                  automatisch zuzuordnen.
                </div>
              ) : (
                <div className="table-scroll">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Quellnetz</th>
                        <th>Ziel-Bridge</th>
                        <th>VLAN-Modus</th>
                        <th>VLAN-ID</th>
                        <th>MTU</th>
                        <th>Herkunft / Begruendung</th>
                      </tr>
                    </thead>
                    <tbody>
                      {plan.network_mappings.map((m, idx) => (
                        <tr key={`${m.source_network_id}-${idx}`}>
                          <td>
                            <strong>{m.source_name}</strong>
                            <div className="mono muted">{m.source_network_id}</div>
                          </td>
                          <td>
                            <select
                              className="select mono"
                              aria-label={`Ziel-Bridge fuer ${m.source_name}`}
                              value={m.target_bridge}
                              onChange={(e) =>
                                updateNetworkMapping(idx, { target_bridge: e.target.value })
                              }
                            >
                              {plan.target.networks.map((net) => (
                                <option key={net.bridge} value={net.bridge}>
                                  {net.bridge}
                                  {net.is_management ? ' (Management)' : ''}
                                </option>
                              ))}
                              {!plan.target.networks.some((n) => n.bridge === m.target_bridge) ? (
                                <option value={m.target_bridge}>{m.target_bridge}</option>
                              ) : null}
                            </select>
                            {managementBridges.has(m.target_bridge) ? (
                              <span className="badge badge-warn" style={{ marginTop: 4 }}>
                                Management-Bridge
                              </span>
                            ) : null}
                          </td>
                          <td>
                            <select
                              className="select"
                              aria-label={`VLAN-Modus fuer ${m.source_name}`}
                              value={m.vlan_mode}
                              onChange={(e) =>
                                updateNetworkMapping(idx, {
                                  vlan_mode: e.target.value as VlanMode,
                                })
                              }
                            >
                              <option value="untagged">Untagged</option>
                              <option value="access">Access</option>
                              <option value="trunk">Trunk</option>
                              <option value="unknown">Unbekannt</option>
                            </select>
                          </td>
                          <td>
                            <input
                              type="number"
                              min={1}
                              max={4094}
                              className="input num"
                              style={{ width: 90 }}
                              aria-label={`VLAN-ID fuer ${m.source_name}`}
                              value={m.target_vlan_id ?? ''}
                              onChange={(e) => {
                                const v = e.target.value.trim();
                                updateNetworkMapping(idx, {
                                  target_vlan_id: v ? Number.parseInt(v, 10) : null,
                                });
                              }}
                            />
                          </td>
                          <td>
                            <input
                              type="number"
                              min={576}
                              max={9216}
                              className="input num"
                              style={{ width: 90 }}
                              aria-label={`MTU fuer ${m.source_name}`}
                              value={m.mtu ?? ''}
                              onChange={(e) => {
                                const v = e.target.value.trim();
                                updateNetworkMapping(idx, {
                                  mtu: v ? Number.parseInt(v, 10) : null,
                                });
                              }}
                            />
                          </td>
                          <td>
                            <span className={m.auto_mapped ? 'badge badge-info' : 'badge'}>
                              {m.auto_mapped ? 'Auto' : 'Manuell'}
                            </span>
                            {m.justification ? (
                              <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>
                                {m.justification}
                              </div>
                            ) : null}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </section>
      ) : null}

      {step === 'storage' ? (
        <section
          id="panel-storage"
          role="tabpanel"
          aria-labelledby="tab-storage"
          className="stack-md"
        >
          {!plan ? (
            <div className="empty-state">Bitte laden Sie zuerst ein Inventar unter Schritt 1.</div>
          ) : (
            <>
              <div className="panel">
                <div className="panel-header">
                  <h2 className="panel-title">Storage-Mapping</h2>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={busy}
                    onClick={() => void handleAutoMap()}
                    data-testid="auto-map-storage-btn"
                  >
                    Auto-Mapping ausfuehren
                  </button>
                </div>

                <div className="toolbar">
                  <div className="field" style={{ flex: '0 1 200px' }}>
                    <label htmlFor="new-storage-input">Ziel-Storage hinzufuegen</label>
                    <input
                      id="new-storage-input"
                      className="input mono"
                      value={newStorageId}
                      onChange={(e) => setNewStorageId(e.target.value)}
                    />
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    style={{ alignSelf: 'flex-end' }}
                    onClick={addTargetStorage}
                  >
                    Storage ergaenzen
                  </button>
                </div>

                {plan.storage_mappings.length === 0 ? (
                  <div className="empty-state">
                    Noch keine Storage-Mappings vorhanden. Starten Sie Auto-Mapping, um Datastores
                    zuzuordnen.
                  </div>
                ) : (
                  <div className="table-scroll">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Quell-Datastore</th>
                          <th>Ziel-Storage</th>
                          <th>Disk-Format</th>
                          <th>Herkunft / Begruendung</th>
                        </tr>
                      </thead>
                      <tbody>
                        {plan.storage_mappings.map((m, idx) => (
                          <tr key={`${m.source_datastore_id}-${idx}`}>
                            <td>
                              <strong>{m.source_name}</strong>
                              <div className="mono muted">{m.source_datastore_id}</div>
                            </td>
                            <td>
                              <select
                                className="select mono"
                                aria-label={`Ziel-Storage fuer ${m.source_name}`}
                                value={m.target_storage_id}
                                onChange={(e) =>
                                  updateStorageMapping(idx, { target_storage_id: e.target.value })
                                }
                              >
                                {plan.target.storages.map((s) => (
                                  <option key={s.storage_id} value={s.storage_id}>
                                    {s.storage_id} ({s.storage_type})
                                  </option>
                                ))}
                                {!plan.target.storages.some(
                                  (s) => s.storage_id === m.target_storage_id,
                                ) ? (
                                  <option value={m.target_storage_id}>{m.target_storage_id}</option>
                                ) : null}
                              </select>
                            </td>
                            <td>
                              <select
                                className="select mono"
                                aria-label={`Disk-Format fuer ${m.source_name}`}
                                value={m.target_format ?? ''}
                                onChange={(e) =>
                                  updateStorageMapping(idx, {
                                    target_format: (e.target.value || null) as DiskFormat | null,
                                  })
                                }
                              >
                                <option value="">Standard</option>
                                <option value="raw">raw</option>
                                <option value="qcow2">qcow2</option>
                              </select>
                            </td>
                            <td>
                              <span className={m.auto_mapped ? 'badge badge-info' : 'badge'}>
                                {m.auto_mapped ? 'Auto' : 'Manuell'}
                              </span>
                              {m.justification ? (
                                <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>
                                  {m.justification}
                                </div>
                              ) : null}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              <div className="panel">
                <h2 className="panel-title" style={{ marginBottom: 10 }}>
                  Kapazitaetspruefung nach Mapping
                </h2>
                <CapacitySummary capacity={validation?.capacity ?? null} />
              </div>
            </>
          )}
        </section>
      ) : null}

      {step === 'cluster' ? (
        <section
          id="panel-cluster"
          role="tabpanel"
          aria-labelledby="tab-cluster"
          className="stack-md"
        >
          <ClusterPanel
            plan={plan}
            busy={busy}
            result={placement?.result ?? null}
            resultStale={placementStale}
            onPlanChange={handleClusterEdit}
            onSolve={() => void handleSolvePlacement()}
            onApply={() => void handleApplyPlacement()}
            onLoadSampleCluster={() => void handleLoadSampleCluster()}
            onExportReport={() => void handleExportPlacementReport()}
          />
        </section>
      ) : null}

      {step === 'affinity' ? (
        <section
          id="panel-affinity"
          role="tabpanel"
          aria-labelledby="tab-affinity"
          className="stack-md"
        >
          <AffinityHaPanel
            plan={plan}
            busy={busy}
            pveMajor={pveMajor}
            onPveMajorChange={setPveMajor}
            translation={haState?.result ?? null}
            translationStale={haStale}
            onPlanChange={handleClusterEdit}
            onTranslate={() => void handleTranslateHa()}
          />
        </section>
      ) : null}

      {step === 'cutover' ? (
        <section
          id="panel-cutover"
          role="tabpanel"
          aria-labelledby="tab-cutover"
          className="stack-md"
        >
          <CutoverPanel
            plan={plan}
            busy={busy}
            cutover={cutoverState?.result ?? null}
            cutoverStale={cutoverStale}
            onPlanChange={handleClusterEdit}
            onCalculate={() => void handleCalculateCutover()}
            onExportCsv={() => void handleExportCutoverCsv()}
          />
        </section>
      ) : null}

      {step === 'review' ? (
        <section
          id="panel-review"
          role="tabpanel"
          aria-labelledby="tab-review"
          className="stack-md"
        >
          {!plan ? (
            <div className="empty-state">Bitte laden Sie zuerst ein Inventar unter Schritt 1.</div>
          ) : (
            <>
              <div className="panel">
                <div className="panel-header">
                  <h2 className="panel-title">Plan-Review und Export</h2>
                  <div className="row-wrap">
                    <button
                      type="button"
                      className="btn btn-primary"
                      disabled={busy}
                      onClick={() => void handleExportPlanJson()}
                      data-testid="export-plan-json-btn"
                    >
                      Plan-JSON v1 exportieren
                    </button>
                    <button
                      type="button"
                      className="btn"
                      disabled={busy}
                      onClick={() => void handleExportInventoryCsv()}
                      data-testid="export-inventory-csv-btn"
                    >
                      Inventar als CSV exportieren
                    </button>
                    <button
                      type="button"
                      className="btn"
                      disabled={busy}
                      onClick={() => void handleExportPlacementReport()}
                      data-testid="export-placement-report-review-btn"
                    >
                      Placement-Bericht (JSON)
                    </button>
                    <button
                      type="button"
                      className="btn"
                      disabled={busy}
                      onClick={() => void handleExportCutoverCsv()}
                      data-testid="export-cutover-csv-review-btn"
                    >
                      Cutover-Plan (CSV)
                    </button>
                  </div>
                </div>

                <div className="summary-strip">
                  <div className="summary-cell">
                    <span className="summary-label">Plan-Digest (SHA-256)</span>
                    <span className="summary-value mono" style={{ fontSize: 12 }}>
                      {validation?.plan_digest ?? plan.plan_digest ?? 'ausstehend'}
                    </span>
                  </div>
                  <div className="summary-cell">
                    <span className="summary-label">Blocker</span>
                    <span className="summary-value">{validation?.blocker_count ?? 0}</span>
                  </div>
                  <div className="summary-cell">
                    <span className="summary-label">Warnungen</span>
                    <span className="summary-value">{validation?.warning_count ?? 0}</span>
                  </div>
                  <div className="summary-cell">
                    <span className="summary-label">Letzter Export</span>
                    <span className="summary-value mono" style={{ fontSize: 12 }}>
                      {lastExportDigest ? `${lastExportDigest.slice(0, 19)}...` : 'noch keiner'}
                    </span>
                  </div>
                </div>

                <div className="field">
                  <label htmlFor="current-interfaces-input">
                    Bestehende /etc/network/interfaces (optional fuer Unified Diff)
                  </label>
                  <textarea
                    id="current-interfaces-input"
                    className="textarea"
                    value={currentInterfaces}
                    onChange={(e) => setCurrentInterfaces(e.target.value)}
                    placeholder="auto lo&#10;iface lo inet loopback"
                  />
                </div>
                <div style={{ marginTop: 8 }}>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busy}
                    onClick={() => void handleGenerateConfigs()}
                  >
                    Konfigurationsvorschau aktualisieren
                  </button>
                </div>
              </div>

              <ConfigDiffViewer configs={generatedConfigs} />

              <div className="panel">
                <h2 className="panel-title" style={{ marginBottom: 10 }}>
                  Aktuelle Diagnose vor Uebergabe an den Runner
                </h2>
                <DiagnosticList diagnostics={combinedDiagnostics} />
              </div>
            </>
          )}
        </section>
      ) : null}
    </div>
  );
};
