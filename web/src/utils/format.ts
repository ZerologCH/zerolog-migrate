import type {
  DiagnosticSeverity,
  GuestOsFamily,
  PowerState,
  SpecialWorkload,
  VmPhase,
} from '../types/plan';

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) {
    return 'unbekannt';
  }
  if (bytes === 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  let value = Math.abs(bytes);
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  const formatted = idx === 0 ? String(Math.round(value)) : value.toFixed(value >= 100 ? 0 : 1);
  return `${bytes < 0 ? '-' : ''}${formatted} ${units[idx]}`;
}

export function formatMbpsWithMBs(mbps: number | null | undefined): string {
  if (mbps === null || mbps === undefined || !Number.isFinite(mbps) || mbps <= 0) {
    return 'unbegrenzt';
  }
  const mbs = mbps / 8;
  return `${mbps} Mbit/s (${mbs.toFixed(mbs >= 100 ? 0 : 1)} MB/s)`;
}

export function formatThroughput(bytesPerSec: number | null | undefined): string {
  if (bytesPerSec === null || bytesPerSec === undefined || !Number.isFinite(bytesPerSec) || bytesPerSec <= 0) {
    return '0 MB/s';
  }
  const mbPerSec = bytesPerSec / 1_000_000;
  const mbitPerSec = (bytesPerSec * 8) / 1_000_000;
  return `${mbPerSec.toFixed(1)} MB/s (${mbitPerSec.toFixed(0)} Mbit/s)`;
}

export function formatDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds) || seconds < 0) {
    return 'unbekannt';
  }
  const s = Math.round(seconds);
  if (s < 60) return `${s} s`;
  const mins = Math.floor(s / 60);
  const remSec = s % 60;
  if (mins < 60) return remSec > 0 ? `${mins} min ${remSec} s` : `${mins} min`;
  const hours = Math.floor(mins / 60);
  const remMin = mins % 60;
  return remMin > 0 ? `${hours} h ${remMin} min` : `${hours} h`;
}

export function formatDurationRange(minSec: number | null | undefined, maxSec: number | null | undefined): string {
  if (minSec === null || minSec === undefined || maxSec === null || maxSec === undefined) {
    return 'unbekannt';
  }
  if (Math.abs(maxSec - minSec) < 5) {
    return formatDuration(minSec);
  }
  return `${formatDuration(minSec)} bis ${formatDuration(maxSec)}`;
}

export function severityLabel(severity: DiagnosticSeverity): string {
  switch (severity) {
    case 'blocker':
      return 'Blocker';
    case 'warning':
      return 'Warnung';
    case 'info':
      return 'Hinweis';
  }
}

export function powerStateLabel(state: PowerState): string {
  switch (state) {
    case 'powered_on':
      return 'Eingeschaltet';
    case 'powered_off':
      return 'Ausgeschaltet';
    case 'suspended':
      return 'Angehalten';
    case 'unknown':
      return 'Unbekannt';
  }
}

export function osFamilyLabel(family: GuestOsFamily): string {
  switch (family) {
    case 'linux':
      return 'Linux';
    case 'windows':
      return 'Windows';
    case 'bsd':
      return 'BSD';
    case 'other':
      return 'Andere';
    case 'unknown':
      return 'Unbekannt';
  }
}

export function workloadLabel(workload: SpecialWorkload): string {
  switch (workload) {
    case 'none':
      return 'Standard';
    case 'domain_controller':
      return 'Domain Controller';
    case 'database':
      return 'Datenbank';
    case 'cluster_node':
      return 'Cluster-Node';
    case 'license_server':
      return 'Lizenzserver';
    case 'unknown':
      return 'Unbekannt';
  }
}

export function vmPhaseLabel(phase: VmPhase): string {
  const map: Record<VmPhase, string> = {
    DRAFT: 'Entwurf',
    VALIDATED: 'Validiert',
    AWAITING_APPROVAL: 'Freigabe offen',
    QUEUED: 'Wartend',
    PREFLIGHT: 'Vorpruefung',
    SHUTDOWN: 'Herunterfahren',
    EXPORT: 'Export',
    BACKUP: 'Backup',
    CONVERT: 'Konvertierung',
    CREATE_TARGET: 'Ziel-VM anlegen',
    IMPORT_DISKS: 'Disk-Import',
    VERIFY_ISOLATED: 'Isolierter Test',
    AWAITING_CUTOVER: 'Cutover offen',
    CUTOVER: 'Cutover',
    VERIFY_SERVICE: 'Dienstpruefung',
    AWAITING_ACCEPTANCE: 'Abnahme offen',
    COMPLETED: 'Abgeschlossen',
    PAUSE_REQUESTED: 'Pause angefordert',
    PAUSED: 'Pausiert',
    CANCEL_REQUESTED: 'Abbruch angefordert',
    CANCELLED: 'Abgebrochen',
    FAILED: 'Fehlgeschlagen',
    RECOVERY_REQUIRED: 'Klaerung noetig',
    ROLLBACK_REQUESTED: 'Rollback angefordert',
    ROLLING_BACK: 'Rollback aktiv',
    ROLLED_BACK: 'Zurueckgerollt',
  };
  return map[phase];
}

export function safeVmProgress(phase: VmPhase, rawPercent: number): number {
  const clamped = Math.max(0, Math.min(100, Math.round(rawPercent)));
  if (phase === 'COMPLETED') {
    return 100;
  }
  return Math.min(99, clamped);
}

export function triggerTextDownload(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.rel = 'noopener';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
