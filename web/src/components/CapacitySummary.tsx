import React from 'react';
import type { CapacityReport } from '../types/plan';
import { formatBytes } from '../utils/format';

interface CapacitySummaryProps {
  capacity: CapacityReport | null;
}

export const CapacitySummary: React.FC<CapacitySummaryProps> = ({ capacity }) => {
  if (!capacity) {
    return (
      <div className="empty-state">
        Noch keine Kapazitätsberechnung verfügbar. Importieren Sie zuerst ein Inventar.
      </div>
    );
  }

  const thinStorages = capacity.storages.filter((s) => s.thin_provisioned === true);
  const exceededStorages = capacity.storages.filter((s) => s.exceeds_available);

  return (
    <div className="stack-md" data-testid="capacity-summary">
      <div className="summary-strip">
        <div className="summary-cell">
          <span className="summary-label">Ausgewählte VMs</span>
          <span className="summary-value">{capacity.total_selected_vms}</span>
        </div>
        <div className="summary-cell">
          <span className="summary-label">vCPUs gesamt</span>
          <span className="summary-value">{capacity.total_vcpus}</span>
        </div>
        <div className="summary-cell">
          <span className="summary-label">RAM gesamt</span>
          <span className="summary-value">{formatBytes(capacity.total_memory_bytes)}</span>
        </div>
        <div className="summary-cell">
          <span className="summary-label">Virtuell / Belegt</span>
          <span className="summary-value">
            {formatBytes(capacity.total_virtual_disk_bytes)} / {formatBytes(capacity.total_used_disk_bytes)}
          </span>
        </div>
        <div className="summary-cell">
          <span className="summary-label">Worst-Case + Overhead</span>
          <span className="summary-value">
            {formatBytes(capacity.total_worst_case_disk_bytes + capacity.total_overhead_bytes)}
          </span>
        </div>
      </div>

      {exceededStorages.length > 0 ? (
        <div className="alert alert-error" role="alert">
          <strong>Kapazität überschritten:</strong>{' '}
          {exceededStorages.map((s) => s.storage_id).join(', ')} reichen für den berechneten
          Gesamtbedarf inklusive Sicherheitsreserve ({capacity.storage_reserve_percent} %) nicht aus.
        </div>
      ) : null}

      {thinStorages.length > 0 ? (
        <div className="alert alert-warn" role="status">
          <strong>Hinweis zu Thin-Provisioning:</strong>{' '}
          Bei {thinStorages.map((s) => s.storage_id).join(', ')} liegt der virtuelle
          Zuweisungswert über der real belegten Grösse. Für die Kapazitätsprüfung zählt der
          Garantie-/Worst-Case-Bedarf gegen den real verfügbaren Speicher.
        </div>
      ) : null}

      <div>
        <h3 className="section-heading">Storage-Kapazität (Reserve: {capacity.storage_reserve_percent} %)</h3>
        {capacity.storages.length === 0 ? (
          <div className="empty-state">Keine Ziel-Storages im Plan definiert.</div>
        ) : (
          <div className="table-scroll" tabIndex={0}>
            <table className="data-table data-table-dense">
              <thead>
                <tr>
                  <th>Storage</th>
                  <th>Status</th>
                  <th>Typ / Thin</th>
                  <th>Virtuell</th>
                  <th>Belegt</th>
                  <th>Worst-Case</th>
                  <th>Staging</th>
                  <th>Backup</th>
                  <th><abbr title="Konvertierung">Konvert.</abbr></th>
                  <th>Reserve</th>
                  <th>Gesamt / Verfügbar</th>
                </tr>
              </thead>
              <tbody>
                {capacity.storages.map((s) => (
                  <tr key={s.storage_id}>
                    <td className="mono">{s.storage_id}</td>
                    <td>
                      {s.exceeds_available ? (
                        <span className="badge badge-error">Überschritten</span>
                      ) : s.unknown_disk_size_count > 0 ? (
                        <span className="badge badge-warn">
                          {s.unknown_disk_size_count} unbekannt
                        </span>
                      ) : (
                        <span className="badge badge-ok">Ausreichend</span>
                      )}
                    </td>
                    <td>
                      {s.storage_type}
                      {s.thin_provisioned ? ' (Thin)' : s.thin_provisioned === false ? ' (Thick)' : ''}
                    </td>
                    <td className="num">{formatBytes(s.virtual_disk_bytes)}</td>
                    <td className="num">{formatBytes(s.actual_used_bytes)}</td>
                    <td className="num">{formatBytes(s.guaranteed_worst_case_bytes)}</td>
                    <td className="num">{formatBytes(s.staging_overhead_bytes)}</td>
                    <td className="num">{formatBytes(s.backup_overhead_bytes)}</td>
                    <td className="num">{formatBytes(s.conversion_overhead_bytes)}</td>
                    <td className="num">{formatBytes(s.reserve_bytes)}</td>
                    <td className="num">
                      {formatBytes(s.total_required_bytes)} / {formatBytes(s.available_bytes)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div>
        <h3 className="section-heading">Node-Kapazität</h3>
        {capacity.nodes.length === 0 ? (
          <div className="empty-state">Keine Ziel-Nodes im Plan definiert.</div>
        ) : (
          <div className="table-scroll" tabIndex={0}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Node</th>
                  <th>Zustand</th>
                  <th>Zugewiesene VMs</th>
                  <th>vCPUs / Kerne</th>
                  <th>CPU-Ratio</th>
                  <th>RAM benötigt / frei</th>
                  <th>Bewertung</th>
                </tr>
              </thead>
              <tbody>
                {capacity.nodes.map((n) => (
                  <tr key={n.node_id}>
                    <td className="mono">{n.node_name}</td>
                    <td>
                      <span className={n.online ? 'badge badge-ok' : 'badge badge-error'}>
                        {n.online ? 'Online' : 'Offline'}
                      </span>
                    </td>
                    <td className="num">{n.assigned_vm_count}</td>
                    <td className="num">
                      {n.required_vcpus} / {n.available_cpu_cores ?? 'unbekannt'}
                    </td>
                    <td className="num">
                      {typeof n.cpu_overcommit_ratio === 'number'
                        ? `${n.cpu_overcommit_ratio.toFixed(2)}x`
                        : 'unbekannt'}
                    </td>
                    <td className="num">
                      {formatBytes(n.required_memory_bytes)} / {formatBytes(n.memory_free_bytes)}
                    </td>
                    <td>
                      {!n.online ? (
                        <span className="badge badge-error">Node offline</span>
                      ) : n.memory_overcommitted ? (
                        <span className="badge badge-error">RAM überbucht</span>
                      ) : (
                        <span className="badge badge-ok">Passend</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
