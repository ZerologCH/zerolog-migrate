import React, { useMemo, useState } from 'react';
import type { Diagnostic, GuestOsFamily, PowerState, VmPlan } from '../types/plan';
import {
  formatBytes,
  osFamilyLabel,
  powerStateLabel,
  workloadLabel,
} from '../utils/format';

interface VirtualizedVmTableProps {
  vms: VmPlan[];
  diagnostics?: Diagnostic[];
  editable?: boolean;
  availableNodes?: string[];
  onToggleSelect?: (stableId: string, selected: boolean) => void;
  onSelectAllFiltered?: (stableIds: string[], selected: boolean) => void;
  onToggleOmitIso?: (stableId: string, omitIso: boolean) => void;
  onUpdatePriority?: (stableId: string, priority: number) => void;
  onUpdateTargetNode?: (stableId: string, node: string | null) => void;
  onUpdateDependencies?: (stableId: string, deps: string[]) => void;
}

const ROW_HEIGHT = 46;
const VIEWPORT_HEIGHT = 400;
const OVERSCAN = 8;

function vmTotalDiskBytes(vm: VmPlan): number {
  let sum = 0;
  for (const d of vm.disks) {
    if (typeof d.virtual_size_bytes === 'number') {
      sum += d.virtual_size_bytes;
    } else if (typeof d.size_gb === 'number') {
      sum += Math.round(d.size_gb * 1_000_000_000);
    }
  }
  return sum;
}

function vmMemoryBytes(vm: VmPlan): number | null {
  if (typeof vm.memory_bytes === 'number') return vm.memory_bytes;
  if (typeof vm.memory_mb === 'number') return vm.memory_mb * 1024 * 1024;
  return null;
}

function vmVcpus(vm: VmPlan): string {
  const s = vm.cpu_sockets;
  const c = vm.cpu_cores_per_socket;
  if (typeof s === 'number' && typeof c === 'number') return String(s * c);
  if (typeof s === 'number') return String(s);
  if (typeof c === 'number') return String(c);
  return 'unbekannt';
}

export const VirtualizedVmTable: React.FC<VirtualizedVmTableProps> = ({
  vms,
  diagnostics = [],
  editable = false,
  availableNodes = [],
  onToggleSelect,
  onSelectAllFiltered,
  onToggleOmitIso,
  onUpdatePriority,
  onUpdateTargetNode,
  onUpdateDependencies,
}) => {
  const [search, setSearch] = useState('');
  const [powerFilter, setPowerFilter] = useState<'all' | PowerState>('all');
  const [osFilter, setOsFilter] = useState<'all' | GuestOsFamily>('all');
  const [blockerFilter, setBlockerFilter] = useState<'all' | 'blockers' | 'clean'>('all');
  const [scrollTop, setScrollTop] = useState(0);

  const diagByVm = useMemo(() => {
    const map = new Map<string, { blockers: number; warnings: number }>();
    for (const d of diagnostics) {
      const prev = map.get(d.object_id) ?? { blockers: 0, warnings: 0 };
      if (d.severity === 'blocker') prev.blockers += 1;
      if (d.severity === 'warning') prev.warnings += 1;
      map.set(d.object_id, prev);
    }
    return map;
  }, [diagnostics]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return vms.filter((vm) => {
      if (q) {
        const hay = `${vm.name} ${vm.stable_id} ${vm.guest_os ?? ''} ${vm.special_workload}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      if (powerFilter !== 'all' && vm.power_state !== powerFilter) return false;
      if (osFilter !== 'all' && vm.guest_os_family !== osFilter) return false;
      const counts = diagByVm.get(vm.stable_id) ?? { blockers: 0, warnings: 0 };
      if (blockerFilter === 'blockers' && counts.blockers === 0) return false;
      if (blockerFilter === 'clean' && counts.blockers > 0) return false;
      return true;
    });
  }, [vms, search, powerFilter, osFilter, blockerFilter, diagByVm]);

  const totalHeight = filtered.length * ROW_HEIGHT;
  const startIndex = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN);
  const visibleCount = Math.ceil(VIEWPORT_HEIGHT / ROW_HEIGHT) + OVERSCAN * 2;
  const endIndex = Math.min(filtered.length, startIndex + visibleCount);
  const visibleRows = filtered.slice(startIndex, endIndex);

  const gridTemplate = editable
    ? '36px minmax(170px, 1.4fr) 115px 90px 100px 110px 95px 115px 125px'
    : 'minmax(180px, 1.5fr) 115px 95px 75px 95px 100px 120px 120px';

  const filteredIds = useMemo(() => filtered.map((v) => v.stable_id), [filtered]);

  return (
    <div>
      <div className="toolbar">
        <div className="field" style={{ flex: '1 1 200px' }}>
          <label htmlFor="vm-search">VM suchen (Name, ID, OS)</label>
          <input
            id="vm-search"
            type="search"
            className="input"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setScrollTop(0);
            }}
            placeholder="z.B. app-web-01"
          />
        </div>

        <div className="field" style={{ flex: '0 1 150px' }}>
          <label htmlFor="vm-power-filter">Zustand</label>
          <select
            id="vm-power-filter"
            className="select"
            value={powerFilter}
            onChange={(e) => setPowerFilter(e.target.value as 'all' | PowerState)}
          >
            <option value="all">Alle Zustaende</option>
            <option value="powered_on">Eingeschaltet</option>
            <option value="powered_off">Ausgeschaltet</option>
            <option value="suspended">Angehalten</option>
            <option value="unknown">Unbekannt</option>
          </select>
        </div>

        <div className="field" style={{ flex: '0 1 140px' }}>
          <label htmlFor="vm-os-filter">Betriebssystem</label>
          <select
            id="vm-os-filter"
            className="select"
            value={osFilter}
            onChange={(e) => setOsFilter(e.target.value as 'all' | GuestOsFamily)}
          >
            <option value="all">Alle OS</option>
            <option value="linux">Linux</option>
            <option value="windows">Windows</option>
            <option value="bsd">BSD</option>
            <option value="other">Andere</option>
            <option value="unknown">Unbekannt</option>
          </select>
        </div>

        <div className="field" style={{ flex: '0 1 155px' }}>
          <label htmlFor="vm-blocker-filter">Diagnose</label>
          <select
            id="vm-blocker-filter"
            className="select"
            value={blockerFilter}
            onChange={(e) => setBlockerFilter(e.target.value as 'all' | 'blockers' | 'clean')}
          >
            <option value="all">Alle VMs</option>
            <option value="blockers">Nur mit Blocker</option>
            <option value="clean">Ohne Blocker</option>
          </select>
        </div>
      </div>

      <div className="split-bar" style={{ marginBottom: 8 }}>
        <span className="muted num" data-testid="vm-count-label">
          Angezeigt: {filtered.length} von {vms.length} VMs
        </span>
        {editable && onSelectAllFiltered && filtered.length > 0 ? (
          <div className="row-wrap">
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => onSelectAllFiltered(filteredIds, true)}
            >
              Gefilterte auswaehlen
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => onSelectAllFiltered(filteredIds, false)}
            >
              Auswahl aufheben
            </button>
          </div>
        ) : null}
      </div>

      {filtered.length === 0 ? (
        <div className="empty-state">
          Keine VMs entsprechen den aktuellen Filterkriterien.
        </div>
      ) : (
        <div
          className="vtable-viewport"
          role="region"
          aria-label="VM-Inventartabelle"
          tabIndex={0}
          style={{ height: Math.min(VIEWPORT_HEIGHT + 40, totalHeight + 42) }}
          onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
        >
          <div
            role="grid"
            aria-rowcount={filtered.length + 1}
            data-testid="virtualized-vm-grid"
          >
            <div
              className="vtable-header"
              role="row"
              aria-rowindex={1}
              style={{ gridTemplateColumns: gridTemplate }}
            >
              {editable ? <div role="columnheader">Wahl</div> : null}
              <div role="columnheader">VM / ID</div>
              <div role="columnheader">Status</div>
              <div role="columnheader">OS / Firmware</div>
              {editable ? (
                <>
                  <div role="columnheader">Ziel-Node</div>
                  <div role="columnheader">ISO weglassen</div>
                  <div role="columnheader">Prioritaet</div>
                  <div role="columnheader">Abhaengigkeiten</div>
                  <div role="columnheader">Workload / Diagnose</div>
                </>
              ) : (
                <>
                  <div role="columnheader">vCPU</div>
                  <div role="columnheader">RAM</div>
                  <div role="columnheader">Disks (virt.)</div>
                  <div role="columnheader">Spezial-Workload</div>
                  <div role="columnheader">Diagnose</div>
                </>
              )}
            </div>

            <div className="vtable-body" style={{ height: totalHeight }}>
              {visibleRows.map((vm, offset) => {
                const index = startIndex + offset;
                const counts = diagByVm.get(vm.stable_id) ?? { blockers: 0, warnings: 0 };
                return (
                  <div
                    key={vm.stable_id}
                    className="vtable-row"
                    role="row"
                    aria-rowindex={index + 2}
                    style={{
                      gridTemplateColumns: gridTemplate,
                      transform: `translateY(${index * ROW_HEIGHT}px)`,
                    }}
                  >
                    {editable ? (
                      <div role="gridcell">
                        <input
                          type="checkbox"
                          aria-label={`VM ${vm.name} auswaehlen`}
                          checked={vm.selected}
                          onChange={(e) => onToggleSelect?.(vm.stable_id, e.target.checked)}
                        />
                      </div>
                    ) : null}

                    <div role="gridcell" className="vtable-cell-truncate" title={`${vm.name} (${vm.stable_id})`}>
                      <strong>{vm.name}</strong>
                      <div className="mono muted vtable-cell-truncate">{vm.stable_id}</div>
                    </div>

                    <div role="gridcell">
                      <span
                        className={
                          vm.power_state === 'powered_on'
                            ? 'badge badge-info'
                            : vm.power_state === 'powered_off'
                              ? 'badge'
                              : 'badge badge-warn'
                        }
                      >
                        {powerStateLabel(vm.power_state)}
                      </span>
                    </div>

                    <div role="gridcell" className="vtable-cell-truncate">
                      {osFamilyLabel(vm.guest_os_family)} / {vm.firmware.toUpperCase()}
                    </div>

                    {editable ? (
                      <>
                        <div role="gridcell">
                          <select
                            className="select"
                            aria-label={`Ziel-Node fuer ${vm.name}`}
                            value={vm.target_config.target_node ?? ''}
                            onChange={(e) =>
                              onUpdateTargetNode?.(vm.stable_id, e.target.value || null)
                            }
                          >
                            <option value="">Nicht zugewiesen</option>
                            {availableNodes.map((node) => (
                              <option key={node} value={node}>
                                {node}
                              </option>
                            ))}
                          </select>
                        </div>

                        <div role="gridcell">
                          <label className="checkbox-row" style={{ fontSize: 12 }}>
                            <input
                              type="checkbox"
                              checked={vm.omit_iso_on_target}
                              onChange={(e) => onToggleOmitIso?.(vm.stable_id, e.target.checked)}
                            />
                            <span>{vm.has_iso_attached ? 'ISO trennen' : 'Kein ISO'}</span>
                          </label>
                        </div>

                        <div role="gridcell">
                          <input
                            type="number"
                            min={0}
                            max={100}
                            className="input num"
                            aria-label={`Prioritaet fuer ${vm.name}`}
                            value={vm.target_config.priority}
                            onChange={(e) => {
                              const parsed = Number.parseInt(e.target.value, 10);
                              if (!Number.isNaN(parsed)) {
                                onUpdatePriority?.(
                                  vm.stable_id,
                                  Math.max(0, Math.min(100, parsed)),
                                );
                              }
                            }}
                          />
                        </div>

                        <div role="gridcell">
                          <input
                            type="text"
                            className="input mono"
                            aria-label={`Abhaengige VM-IDs fuer ${vm.name}`}
                            value={vm.target_config.depends_on_vms.join(', ')}
                            placeholder="ID1, ID2"
                            onChange={(e) => {
                              const list = e.target.value
                                .split(',')
                                .map((s) => s.trim())
                                .filter(Boolean);
                              onUpdateDependencies?.(vm.stable_id, list);
                            }}
                          />
                        </div>

                        <div role="gridcell" className="row-wrap">
                          {vm.special_workload !== 'none' ? (
                            <span className="badge badge-warn">
                              {workloadLabel(vm.special_workload)}
                            </span>
                          ) : null}
                          {counts.blockers > 0 ? (
                            <span className="badge badge-error">{counts.blockers} Blocker</span>
                          ) : counts.warnings > 0 ? (
                            <span className="badge badge-warn">{counts.warnings} Warn.</span>
                          ) : (
                            <span className="badge badge-ok">Bereit</span>
                          )}
                        </div>
                      </>
                    ) : (
                      <>
                        <div role="gridcell" className="num">
                          {vmVcpus(vm)}
                        </div>
                        <div role="gridcell" className="num">
                          {formatBytes(vmMemoryBytes(vm))}
                        </div>
                        <div role="gridcell" className="num">
                          {formatBytes(vmTotalDiskBytes(vm))} ({vm.disks.length})
                        </div>
                        <div role="gridcell">
                          <span
                            className={
                              vm.special_workload !== 'none' ? 'badge badge-warn' : 'badge'
                            }
                          >
                            {workloadLabel(vm.special_workload)}
                          </span>
                        </div>
                        <div role="gridcell" className="row-wrap">
                          {counts.blockers > 0 ? (
                            <span className="badge badge-error">{counts.blockers} Blocker</span>
                          ) : counts.warnings > 0 ? (
                            <span className="badge badge-warn">{counts.warnings} Warnung</span>
                          ) : (
                            <span className="badge badge-ok">OK</span>
                          )}
                        </div>
                      </>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
