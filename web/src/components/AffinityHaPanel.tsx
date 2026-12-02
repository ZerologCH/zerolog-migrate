import React, { useMemo, useState } from 'react';
import type {
  HaPolicy,
  HaTranslation,
  PlacementRule,
  PlacementRuleKind,
  PveHaState,
  RuleEnforcement,
} from '../types/cluster';
import { PLACEMENT_RULE_KINDS } from '../types/cluster';
import type { MigrationPlan } from '../types/plan';
import {
  defaultHaPolicy,
  enforcementLabel,
  nextRuleId,
  originLabel,
  parseNonNegativeInt,
  ruleKindLabel,
  ruleKindUsesNodes,
} from '../utils/cluster';
import { DiagnosticList } from './DiagnosticList';

export const PVE_MAJORS = [7, 8, 9] as const;

interface AffinityHaPanelProps {
  plan: MigrationPlan | null;
  busy: boolean;
  pveMajor: number;
  onPveMajorChange: (major: number) => void;
  translation: HaTranslation | null;
  translationStale: boolean;
  onPlanChange: (next: MigrationPlan) => void;
  onTranslate: () => void;
}

const VM_PICKER_LIMIT = 100;

function formatNodePriorities(nodes: [string, number][] | undefined): string {
  if (!nodes || nodes.length === 0) return '-';
  return nodes.map(([n, p]) => `${n} (Prio ${p})`).join(', ');
}

const RuleEditor: React.FC<{
  rule: PlacementRule;
  plan: MigrationPlan;
  onChange: (next: PlacementRule) => void;
  onClose: () => void;
}> = ({ rule, plan, onChange, onClose }) => {
  const [filter, setFilter] = useState('');
  const selected = useMemo(() => new Set(rule.vm_ids), [rule.vm_ids]);
  const nameById = useMemo(() => {
    const m = new Map<string, string>();
    for (const vm of plan.vms) m.set(vm.stable_id, vm.name);
    return m;
  }, [plan.vms]);
  const matches = useMemo(() => {
    const q = filter.trim().toLowerCase();
    return plan.vms.filter((vm) => q === '' || vm.name.toLowerCase().includes(q));
  }, [plan.vms, filter]);
  const clusterNodes = (plan.cluster_placement?.nodes ?? []).map((n) => n.name);
  const nodeChoices = [...new Set([...clusterNodes, ...(rule.nodes ?? [])])];
  const idPrefix = `rule-${rule.rule_id}`;

  const toggleVm = (id: string, on: boolean) =>
    onChange({
      ...rule,
      vm_ids: on ? [...rule.vm_ids, id] : rule.vm_ids.filter((x) => x !== id),
    });
  const toggleNode = (name: string, on: boolean) => {
    const cur = rule.nodes ?? [];
    onChange({ ...rule, nodes: on ? [...cur, name] : cur.filter((x) => x !== name) });
  };

  return (
    <div className="panel" data-testid="rule-editor" role="group" aria-label={`Regel ${rule.name} bearbeiten`}>
      <div className="panel-header">
        <h4 className="section-heading" style={{ margin: 0 }}>
          Regel bearbeiten
        </h4>
        <button type="button" className="btn btn-sm" onClick={onClose}>
          Fertig
        </button>
      </div>
      <div className="field-grid">
        <div className="field">
          <label htmlFor={`${idPrefix}-name`}>Name</label>
          <input
            id={`${idPrefix}-name`}
            className="input"
            value={rule.name}
            onChange={(e) => onChange({ ...rule, name: e.target.value })}
          />
        </div>
        <div className="field">
          <label htmlFor={`${idPrefix}-kind`}>Regeltyp</label>
          <select
            id={`${idPrefix}-kind`}
            className="select"
            value={rule.kind}
            onChange={(e) => onChange({ ...rule, kind: e.target.value as PlacementRuleKind })}
          >
            {PLACEMENT_RULE_KINDS.map((k) => (
              <option key={k} value={k}>
                {ruleKindLabel(k)}
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor={`${idPrefix}-enf`}>Verbindlichkeit</label>
          <select
            id={`${idPrefix}-enf`}
            className="select"
            value={rule.enforcement}
            onChange={(e) => onChange({ ...rule, enforcement: e.target.value as RuleEnforcement })}
          >
            <option value="must">Muss (hart)</option>
            <option value="should">Soll (weich)</option>
          </select>
        </div>
      </div>
      <label className="checkbox-row" style={{ marginTop: 8 }}>
        <input
          type="checkbox"
          checked={rule.enabled}
          onChange={(e) => onChange({ ...rule, enabled: e.target.checked })}
        />
        <span>Regel aktiv</span>
      </label>

      {ruleKindUsesNodes(rule.kind) ? (
        <fieldset style={{ marginTop: 10, border: 'none', padding: 0 }}>
          <legend className="section-heading">Ziel-Nodes</legend>
          {nodeChoices.length === 0 ? (
            <div className="muted">Legen Sie zuerst Ziel-Nodes unter Ziel-Cluster &amp; N+1 an.</div>
          ) : (
            <div className="row-wrap">
              {nodeChoices.map((n) => (
                <label key={n} className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={(rule.nodes ?? []).includes(n)}
                    onChange={(e) => toggleNode(n, e.target.checked)}
                  />
                  <span className="mono">{n}</span>
                </label>
              ))}
            </div>
          )}
          {rule.source_hosts && rule.source_hosts.length > 0 ? (
            <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>
              Quell-Hosts der Regel: {rule.source_hosts.join(', ')}
            </div>
          ) : null}
        </fieldset>
      ) : null}

      <div className="field" style={{ marginTop: 10 }}>
        <label htmlFor={`${idPrefix}-filter`}>VMs suchen ({rule.vm_ids.length} ausgewählt)</label>
        <input
          id={`${idPrefix}-filter`}
          className="input"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="Namensteil eingeben"
        />
      </div>
      <div className="picker-list" role="group" aria-label="VM-Auswahl" style={{ marginTop: 6 }}>
        {matches.slice(0, VM_PICKER_LIMIT).map((vm) => (
          <label key={vm.stable_id} className="checkbox-row">
            <input
              type="checkbox"
              checked={selected.has(vm.stable_id)}
              onChange={(e) => toggleVm(vm.stable_id, e.target.checked)}
            />
            <span>{vm.name}</span>
          </label>
        ))}
        {matches.length > VM_PICKER_LIMIT ? (
          <div className="muted" style={{ fontSize: 12 }}>
            {matches.length - VM_PICKER_LIMIT} weitere Treffer. Suchbegriff weiter eingrenzen.
          </div>
        ) : null}
        {matches.length === 0 ? <div className="muted">Keine VM gefunden.</div> : null}
      </div>
      {rule.vm_ids.length > 0 ? (
        <div className="muted" style={{ fontSize: 12, marginTop: 6 }}>
          Ausgewählt: {rule.vm_ids.map((id) => nameById.get(id) ?? id).join(', ')}
        </div>
      ) : null}
    </div>
  );
};

export const AffinityHaPanel: React.FC<AffinityHaPanelProps> = ({
  plan,
  busy,
  pveMajor,
  onPveMajorChange,
  translation,
  translationStale,
  onPlanChange,
  onTranslate,
}) => {
  const [editingId, setEditingId] = useState<string | null>(null);
  const [copyState, setCopyState] = useState<string | null>(null);

  const vmNames = useMemo(() => {
    const m = new Map<string, string>();
    for (const vm of plan?.vms ?? []) m.set(vm.stable_id, vm.name);
    return m;
  }, [plan]);

  if (!plan) {
    return <div className="empty-state">Noch kein Inventar geladen. Importieren Sie es in Schritt 1 (Dateiimport).</div>;
  }

  const rules = plan.placement_rules ?? [];
  const policy = plan.ha_policy ?? null;
  const editing = rules.find((r) => r.rule_id === editingId) ?? null;
  const clusterNodes = (plan.cluster_placement?.nodes ?? []).map((n) => n.name);

  const setRules = (next: PlacementRule[]) => onPlanChange({ ...plan, placement_rules: next });
  const patchPolicy = (patch: Partial<HaPolicy>) =>
    onPlanChange({ ...plan, ha_policy: { ...(policy ?? defaultHaPolicy()), ...patch } });

  const addRule = () => {
    const id = nextRuleId(rules.map((r) => r.rule_id));
    setRules([
      ...rules,
      {
        rule_id: id,
        name: 'Neue Regel',
        kind: 'vm_vm_anti_affinity',
        enforcement: 'should',
        enabled: true,
        vm_ids: [],
        nodes: [],
        source_hosts: [],
        origin: 'user',
      },
    ]);
    setEditingId(id);
  };

  const copyCommands = async () => {
    if (!translation) return;
    const text = translation.commands.join('\n');
    try {
      await navigator.clipboard.writeText(text);
      setCopyState('Befehle in die Zwischenablage kopiert.');
    } catch {
      setCopyState('Kopieren nicht möglich. Markieren Sie den Block und kopieren Sie ihn von Hand.');
    }
  };

  const hostMapping = policy?.host_mapping ?? [];

  return (
    <div className="stack-md" data-testid="affinity-ha-panel">
      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Affinität &amp; HA</h2>
          <button type="button" className="btn btn-sm" onClick={addRule} data-testid="add-rule-btn">
            Regel hinzufügen
          </button>
        </div>
        <p className="muted" style={{ marginTop: 0 }}>
          Platzierungsregeln stammen aus der vSphere-DRS-Konfiguration, aus RVTools oder werden hier
          von Hand angelegt. Sie wirken auf die automatische Platzierung und auf die HA-Übersetzung.
        </p>
        {rules.length === 0 ? (
          <div className="empty-state">Keine Platzierungsregeln im Plan.</div>
        ) : (
          <div className="table-scroll" tabIndex={0}>
            <table className="data-table" data-testid="rules-table">
              <caption className="sr-only">Affinitäts- und Anti-Affinitätsregeln</caption>
              <thead>
                <tr>
                  <th scope="col">Name</th>
                  <th scope="col">Typ</th>
                  <th scope="col">Wirkung</th>
                  <th scope="col">Aktiv</th>
                  <th scope="col">VMs</th>
                  <th scope="col">Nodes</th>
                  <th scope="col">Herkunft</th>
                  <th scope="col">Aktion</th>
                </tr>
              </thead>
              <tbody>
                {rules.map((r) => (
                  <tr key={r.rule_id}>
                    <th scope="row">
                      {r.name}
                      <div className="mono muted" style={{ fontSize: 12, fontWeight: 400 }}>
                        {r.rule_id}
                      </div>
                    </th>
                    <td>{ruleKindLabel(r.kind)}</td>
                    <td>{enforcementLabel(r.enforcement)}</td>
                    <td>{r.enabled ? 'Ja' : 'Nein'}</td>
                    <td>
                      {r.vm_ids.length === 0
                        ? 'keine'
                        : r.vm_ids
                            .slice(0, 4)
                            .map((id) => vmNames.get(id) ?? id)
                            .join(', ') + (r.vm_ids.length > 4 ? ` (+${r.vm_ids.length - 4})` : '')}
                    </td>
                    <td className="mono">
                      {r.nodes && r.nodes.length > 0
                        ? r.nodes.join(', ')
                        : r.source_hosts && r.source_hosts.length > 0
                          ? `Quelle: ${r.source_hosts.join(', ')}`
                          : '-'}
                    </td>
                    <td>
                      <span className={r.origin === 'user' ? 'badge' : 'badge badge-info'}>
                        {originLabel(r.origin)}
                      </span>
                    </td>
                    <td>
                      <div className="row-wrap">
                        <button
                          type="button"
                          className="btn btn-sm"
                          aria-label={`Regel ${r.name} bearbeiten`}
                          onClick={() => setEditingId(r.rule_id === editingId ? null : r.rule_id)}
                        >
                          Bearbeiten
                        </button>
                        <button
                          type="button"
                          className="btn btn-danger btn-sm"
                          aria-label={`Regel ${r.name} entfernen`}
                          onClick={() => {
                            if (editingId === r.rule_id) setEditingId(null);
                            setRules(rules.filter((x) => x.rule_id !== r.rule_id));
                          }}
                        >
                          Entfernen
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {editing ? (
          <div style={{ marginTop: 12 }}>
            <RuleEditor
              rule={editing}
              plan={plan}
              onClose={() => setEditingId(null)}
              onChange={(next) => setRules(rules.map((r) => (r.rule_id === next.rule_id ? next : r)))}
            />
          </div>
        ) : null}
      </div>

      <div className="panel">
        <h3 className="section-heading">HA-Richtlinie</h3>
        <p className="muted" style={{ marginTop: 0 }}>
          Quelle: HA {policy?.source_ha_enabled == null ? 'unbekannt' : policy.source_ha_enabled ? 'aktiv' : 'aus'},
          DRS {policy?.source_drs_enabled == null ? 'unbekannt' : policy.source_drs_enabled ? 'aktiv' : 'aus'}.
        </p>
        <label className="checkbox-row">
          <input
            type="checkbox"
            checked={policy?.translate_to_pve_ha ?? true}
            onChange={(e) => patchPolicy({ translate_to_pve_ha: e.target.checked })}
          />
          <span>VM-HA nach Proxmox HA übersetzen</span>
        </label>
        <div className="field-grid" style={{ marginTop: 10 }}>
          <div className="field">
            <label htmlFor="ha-state">HA-Zielzustand der Ressourcen</label>
            <select
              id="ha-state"
              className="select"
              value={policy?.pve_ha_state ?? 'started'}
              onChange={(e) => patchPolicy({ pve_ha_state: e.target.value as PveHaState })}
            >
              <option value="started">started</option>
              <option value="stopped">stopped</option>
              <option value="ignored">ignored</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="ha-max-restart">max_restart</label>
            <input
              id="ha-max-restart"
              type="number"
              min={0}
              className="input num"
              value={policy?.max_restart ?? 1}
              onChange={(e) => patchPolicy({ max_restart: parseNonNegativeInt(e.target.value, 1) })}
            />
          </div>
          <div className="field">
            <label htmlFor="ha-max-relocate">max_relocate</label>
            <input
              id="ha-max-relocate"
              type="number"
              min={0}
              className="input num"
              value={policy?.max_relocate ?? 1}
              onChange={(e) => patchPolicy({ max_relocate: parseNonNegativeInt(e.target.value, 1) })}
            />
          </div>
        </div>

        {hostMapping.length > 0 ? (
          <>
            <h4 className="section-heading" style={{ marginTop: 14 }}>
              Host-Zuordnung Quelle zu Ziel-Node
            </h4>
            <div className="table-scroll" tabIndex={0}>
              <table className="data-table" data-testid="host-mapping-table">
                <caption className="sr-only">Zuordnung der ESXi-Hosts zu Proxmox-Nodes</caption>
                <thead>
                  <tr>
                    <th scope="col">Quell-Host</th>
                    <th scope="col">Ziel-Node</th>
                  </tr>
                </thead>
                <tbody>
                  {hostMapping.map((m, idx) => (
                    <tr key={m.source_host}>
                      <th scope="row" className="mono">
                        {m.source_host}
                      </th>
                      <td>
                        <select
                          className="select mono"
                          aria-label={`Ziel-Node für ${m.source_host}`}
                          value={m.target_node}
                          onChange={(e) =>
                            patchPolicy({
                              host_mapping: hostMapping.map((x, i) =>
                                i === idx ? { ...x, target_node: e.target.value } : x,
                              ),
                            })
                          }
                        >
                          {[...new Set([...clusterNodes, m.target_node])].map((n) => (
                            <option key={n} value={n}>
                              {n}
                            </option>
                          ))}
                        </select>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        ) : null}
      </div>

      <div className="panel">
        <div className="panel-header">
          <h3 className="section-heading" style={{ margin: 0 }}>
            Proxmox-HA-Übersetzung
          </h3>
          <div className="row-wrap">
            <div className="field" style={{ flexDirection: 'row', alignItems: 'center', gap: 8 }}>
              <label htmlFor="pve-major">Ziel-Version</label>
              <select
                id="pve-major"
                className="select"
                value={pveMajor}
                onChange={(e) => onPveMajorChange(Number.parseInt(e.target.value, 10))}
                data-testid="pve-major-select"
              >
                {PVE_MAJORS.map((m) => (
                  <option key={m} value={m}>
                    Proxmox VE {m}
                  </option>
                ))}
              </select>
            </div>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={busy}
              onClick={onTranslate}
              data-testid="translate-ha-btn"
            >
              Übersetzen
            </button>
          </div>
        </div>

        {!translation ? (
          <div className="empty-state">
            Noch keine Übersetzung berechnet. Wählen Sie die Ziel-Version und starten Sie die
            Übersetzung.
          </div>
        ) : (
          <div className="stack-md" data-testid="ha-translation">
            <div className="row-wrap">
              <span className="badge badge-info" data-testid="ha-mode">
                {translation.mode === 'native_rules'
                  ? `Native HA-Regeln (PVE ${translation.pve_major})`
                  : `HA-Gruppen (PVE ${translation.pve_major})`}
              </span>
              {translationStale ? (
                <span className="badge badge-warn">Ergebnis veraltet: Eingaben wurden geändert</span>
              ) : null}
            </div>
            {translation.mode === 'groups' ? (
              <div className="alert alert-warn" role="status" data-testid="ha-degraded-note">
                Proxmox VE {translation.pve_major} kennt keine nativen HA-Regeln. Node-Präferenzen
                werden als HA-Gruppen abgebildet. VM-VM-Affinität und Anti-Affinität lassen sich
                dort nicht erzwingen; betroffene Regeln stehen unten als Warnung.
              </div>
            ) : null}

            <h4 className="section-heading">HA-Ressourcen ({translation.resources.length})</h4>
            {translation.resources.length === 0 ? (
              <div className="empty-state">Keine HA-Ressourcen erzeugt.</div>
            ) : (
              <div className="table-scroll" tabIndex={0}>
                <table className="data-table" data-testid="ha-resources-table">
                  <caption className="sr-only">Erzeugte HA-Ressourcen</caption>
                  <thead>
                    <tr>
                      <th scope="col">Ressource</th>
                      <th scope="col">VM</th>
                      <th scope="col">Zustand</th>
                      <th scope="col">Gruppe</th>
                      <th scope="col">max_restart</th>
                      <th scope="col">max_relocate</th>
                    </tr>
                  </thead>
                  <tbody>
                    {translation.resources.map((r) => (
                      <tr key={r.sid}>
                        <th scope="row" className="mono">
                          {r.sid}
                        </th>
                        <td>{vmNames.get(r.vm_stable_id) ?? r.vm_stable_id}</td>
                        <td className="mono">{r.state}</td>
                        <td className="mono">{r.group ?? '-'}</td>
                        <td className="num">{r.max_restart}</td>
                        <td className="num">{r.max_relocate}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {translation.mode === 'groups' ? (
              <>
                <h4 className="section-heading">HA-Gruppen ({translation.groups.length})</h4>
                {translation.groups.length === 0 ? (
                  <div className="empty-state">Keine HA-Gruppen erzeugt.</div>
                ) : (
                  <div className="table-scroll" tabIndex={0}>
                    <table className="data-table" data-testid="ha-groups-table">
                      <caption className="sr-only">Erzeugte HA-Gruppen</caption>
                      <thead>
                        <tr>
                          <th scope="col">Gruppe</th>
                          <th scope="col">Nodes</th>
                          <th scope="col">Restricted</th>
                          <th scope="col">Nofailback</th>
                          <th scope="col">Kommentar</th>
                        </tr>
                      </thead>
                      <tbody>
                        {translation.groups.map((g) => (
                          <tr key={g.group}>
                            <th scope="row" className="mono">
                              {g.group}
                            </th>
                            <td className="mono">{formatNodePriorities(g.nodes)}</td>
                            <td>{g.restricted ? 'Ja' : 'Nein'}</td>
                            <td>{g.nofailback ? 'Ja' : 'Nein'}</td>
                            <td>{g.comment}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </>
            ) : (
              <>
                <h4 className="section-heading">HA-Regeln ({translation.rules.length})</h4>
                {translation.rules.length === 0 ? (
                  <div className="empty-state">Keine HA-Regeln erzeugt.</div>
                ) : (
                  <div className="table-scroll" tabIndex={0}>
                    <table className="data-table" data-testid="ha-rules-table">
                      <caption className="sr-only">Erzeugte HA-Regeln</caption>
                      <thead>
                        <tr>
                          <th scope="col">Regel</th>
                          <th scope="col">Typ</th>
                          <th scope="col">Ressourcen</th>
                          <th scope="col">Nodes / Affinität</th>
                          <th scope="col">Strikt</th>
                          <th scope="col">Quellregel</th>
                        </tr>
                      </thead>
                      <tbody>
                        {translation.rules.map((r) => (
                          <tr key={r.rule}>
                            <th scope="row" className="mono">
                              {r.rule}
                            </th>
                            <td className="mono">{r.rule_type === 'node_affinity' ? 'node-affinity' : 'resource-affinity'}</td>
                            <td className="mono">{r.resources.join(', ')}</td>
                            <td>
                              {r.rule_type === 'node_affinity'
                                ? formatNodePriorities(r.nodes)
                                : r.affinity === 'negative'
                                  ? 'negativ (getrennt)'
                                  : 'positiv (zusammen)'}
                            </td>
                            <td>{r.rule_type === 'node_affinity' ? (r.strict ? 'Ja' : 'Nein') : '-'}</td>
                            <td className="mono">{r.source_rule_id}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </>
            )}

            {translation.diagnostics.length > 0 ? (
              <div data-testid="ha-diagnostics">
                <h4 className="section-heading">Warnungen und Hinweise</h4>
                <DiagnosticList diagnostics={translation.diagnostics} />
              </div>
            ) : null}

            <div>
              <div className="split-bar" style={{ marginBottom: 6 }}>
                <h4 className="section-heading" style={{ margin: 0 }}>
                  ha-manager-Befehle ({translation.commands.length})
                </h4>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={translation.commands.length === 0}
                  onClick={() => void copyCommands()}
                  data-testid="copy-ha-commands-btn"
                >
                  Befehle kopieren
                </button>
              </div>
              <pre className="code-block" tabIndex={0} aria-label="ha-manager-Befehle" data-testid="ha-commands">
                {translation.commands.length === 0
                  ? '# keine Befehle'
                  : translation.commands.join('\n')}
              </pre>
              <div className="muted" style={{ fontSize: 12, marginTop: 4 }} role="status">
                {copyState ??
                  'Die Befehle dienen der Dokumentation und Prüfung. Der Planer führt sie nicht aus.'}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
