import React, { useState } from 'react';
import type { GeneratedConfigs } from '../types/plan';
import { triggerTextDownload } from '../utils/format';

interface ConfigDiffViewerProps {
  configs: GeneratedConfigs | null;
}

export const ConfigDiffViewer: React.FC<ConfigDiffViewerProps> = ({ configs }) => {
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [selectedVmIdx, setSelectedVmIdx] = useState(0);

  if (!configs) {
    return (
      <div className="empty-state">
        Noch keine Proxmox-Konfigurationsvorschau generiert.
      </div>
    );
  }

  const activeVm = configs.vm_commands[selectedVmIdx] ?? configs.vm_commands[0] ?? null;

  async function copyText(id: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      window.setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 2000);
    } catch {
      setCopiedId(null);
    }
  }

  const allQmScripts = configs.vm_commands
    .map((vm) => `# VM: ${vm.vm_name} (${vm.vm_stable_id})\n${vm.script}`)
    .join('\n\n');

  return (
    <div className="stack-md" data-testid="config-diff-viewer">
      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">Proxmox qm-Befehlsvorschau</h3>
          <div className="row-wrap">
            {configs.vm_commands.length > 0 ? (
              <>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => copyText('qm-all', allQmScripts)}
                >
                  {copiedId === 'qm-all' ? 'Kopiert' : 'Alle qm-Skripte kopieren'}
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() =>
                    triggerTextDownload('proxmox-qm-commands.sh', allQmScripts, 'text/plain;charset=utf-8')
                  }
                >
                  Skript herunterladen (.sh)
                </button>
              </>
            ) : null}
          </div>
        </div>

        {configs.vm_commands.length === 0 ? (
          <div className="empty-state">Keine ausgewählten VMs für qm-Vorschau vorhanden.</div>
        ) : (
          <div className="stack-sm">
            <div className="row-wrap">
              <label htmlFor="qm-vm-select" className="muted">
                VM auswählen:
              </label>
              <select
                id="qm-vm-select"
                className="select"
                style={{ maxWidth: 320 }}
                value={selectedVmIdx}
                onChange={(e) => setSelectedVmIdx(Number.parseInt(e.target.value, 10))}
              >
                {configs.vm_commands.map((vm, idx) => (
                  <option key={vm.vm_stable_id} value={idx}>
                    {vm.vm_name} (VMID: {vm.vmid ?? 'offen'}, Node: {vm.target_node ?? 'offen'})
                  </option>
                ))}
              </select>
              {activeVm ? (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => copyText(`qm-${activeVm.vm_stable_id}`, activeVm.script)}
                >
                  {copiedId === `qm-${activeVm.vm_stable_id}` ? 'Kopiert' : 'VM-Skript kopieren'}
                </button>
              ) : null}
            </div>

            {activeVm ? (
              <pre className="code-block" tabIndex={0}>
                <code>{activeVm.script}</code>
              </pre>
            ) : null}
          </div>
        )}
      </div>

      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">/etc/network/interfaces Unified Diff</h3>
          <div className="row-wrap">
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => copyText('net-diff', configs.network_interfaces_diff)}
            >
              {copiedId === 'net-diff' ? 'Kopiert' : 'Diff kopieren'}
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() =>
                triggerTextDownload(
                  'network-interfaces.diff',
                  configs.network_interfaces_diff,
                  'text/plain;charset=utf-8',
                )
              }
            >
              Diff herunterladen (.diff)
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() =>
                triggerTextDownload(
                  'interfaces.proposed',
                  configs.network_interfaces_proposed,
                  'text/plain;charset=utf-8',
                )
              }
            >
              Zieldatei herunterladen
            </button>
          </div>
        </div>

        <pre className="code-block" tabIndex={0}>
          <code>{configs.network_interfaces_diff || 'Keine Änderungen gegenüber dem Ist-Stand.'}</code>
        </pre>
      </div>
    </div>
  );
};
