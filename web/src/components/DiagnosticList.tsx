import React, { useMemo } from 'react';
import type { Diagnostic, DiagnosticSeverity } from '../types/plan';
import { severityLabel } from '../utils/format';

interface DiagnosticListProps {
  diagnostics: Diagnostic[];
  emptyMessage?: string;
}

const ORDER: DiagnosticSeverity[] = ['blocker', 'warning', 'info'];

function badgeClass(severity: DiagnosticSeverity): string {
  switch (severity) {
    case 'blocker':
      return 'badge badge-error';
    case 'warning':
      return 'badge badge-warn';
    case 'info':
      return 'badge badge-info';
  }
}

export const DiagnosticList: React.FC<DiagnosticListProps> = ({
  diagnostics,
  emptyMessage = 'Keine Diagnosemeldungen vorhanden.',
}) => {
  const grouped = useMemo(() => {
    const map: Record<DiagnosticSeverity, Diagnostic[]> = {
      blocker: [],
      warning: [],
      info: [],
    };
    for (const d of diagnostics) {
      map[d.severity].push(d);
    }
    return map;
  }, [diagnostics]);

  if (diagnostics.length === 0) {
    return <div className="empty-state">{emptyMessage}</div>;
  }

  return (
    <div data-testid="diagnostic-list">
      <div className="row-wrap" style={{ marginBottom: 10 }}>
        <span className="badge badge-error">Blocker: {grouped.blocker.length}</span>
        <span className="badge badge-warn">Warnungen: {grouped.warning.length}</span>
        <span className="badge badge-info">Hinweise: {grouped.info.length}</span>
      </div>

      {ORDER.map((sev) => {
        const items = grouped[sev];
        if (items.length === 0) return null;
        return (
          <section key={sev} className="diag-group" aria-label={severityLabel(sev)}>
            <h3 className="section-heading">
              {severityLabel(sev)} ({items.length})
            </h3>
            {items.map((item, idx) => (
              <article
                key={`${item.code}-${item.object_id}-${idx}`}
                className="diag-item"
              >
                <div className="diag-item-header">
                  <span className={badgeClass(item.severity)}>{severityLabel(item.severity)}</span>
                  <span className="mono">{item.code}</span>
                  <span className="badge mono">{item.object_id}</span>
                </div>
                <div>{item.message}</div>
                <div className="diag-meta">Ursache: {item.cause}</div>
                <div className="diag-meta">Massnahme: {item.remediation}</div>
              </article>
            ))}
          </section>
        );
      })}
    </div>
  );
};
