import React from 'react';

const REPO = 'https://github.com/ZerologCH/zerolog-migrate';

export const CompatibilityAndLimits: React.FC = () => {
  return (
    <div className="stack-md" data-testid="compatibility-and-limits">
      <section className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Ablauf und Voraussetzungen (kein blindes One-Click)</h2>
          <span className="badge badge-info">Zweistufiger Ablauf</span>
        </div>
        <p style={{ marginTop: 0 }}>
          Eine produktive VM-Migration ist kein blindes Ein-Klick-Verfahren. ZeroLog Migrate trennt
          bewusst zwischen lokaler Planung im Browser (0 Hypervisor-Zugriff, 0 Upload) und
          kontrollierter Kalt-Migration ueber den lokalen Runner auf Ihrer eigenen Infrastruktur.
        </p>
        <p className="muted" style={{ marginBottom: 0 }}>
          Ohne manuelle Zwischenschritte laeuft ein Runner-Job nur durch, wenn alle Voraussetzungen
          erfuellt sind: gepruefter Plan ohne Blocker (keine aktiven Snapshots, keine
          VMware-Verschluesselung), lizenzierter ESXi-Export, passendes Netzwerk- und
          Storage-Mapping, genuegend Staging- und Backup-Kapazitaet sowie im Gast vorbereitete
          VirtIO-Treiber (oder explizit gewaehlter <code>emulated_fallback</code>).
        </p>
      </section>

      <section className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Getestete Versionen (ESXi / vSphere und Proxmox VE)</h2>
          <a
            href={`${REPO}/blob/main/docs/compatibility/SUPPORT-MATRIX.md`}
            target="_blank"
            rel="noopener noreferrer"
            className="btn btn-sm"
            data-testid="compat-matrix-link"
          >
            SUPPORT-MATRIX.md auf GitHub
          </a>
        </div>
        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr>
                <th>Plattform / Version</th>
                <th>Status</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>VMware ESXi 6.7 U3, 7.0 U3, 8.0 U3</td>
                <td>
                  <span className="badge badge-ok">Verifiziert (Lab)</span>
                </td>
                <td>
                  Direct SOAP und <code>HttpNfcLease</code> mit gueltiger Export-Lizenz (Cold-MVP,
                  BIOS und UEFI, 1- und 2-Disk-VMs).
                </td>
              </tr>
              <tr>
                <td>Proxmox VE 7.4, 8.4, 9.3.1</td>
                <td>
                  <span className="badge badge-ok">Verifiziert (Lab)</span>
                </td>
                <td>
                  Ticket/CSRF und Least-Privilege API-Token (inkl. <code>SDN.Use</code>), BIOS und
                  UEFI (<code>ovmf</code> + <code>efidisk0</code>).
                </td>
              </tr>
              <tr>
                <td>VMware vCenter Server 6.5 bis 9.0</td>
                <td>
                  <span className="badge badge-warn">Unverified</span>
                </td>
                <td>
                  Inventar-Import (RVTools) funktioniert im Planer; Live-Export ueber vCenter noch
                  nicht im Lab abgenommen.
                </td>
              </tr>
              <tr>
                <td>ESXi 6.0 / 6.5 / 9.0 sowie PVE 6.x, 7.0 bis 7.3, 8.0 bis 8.2</td>
                <td>
                  <span className="badge badge-warn">Unverified</span>
                </td>
                <td>Bisher nicht gegen echte Lab-Instanzen verifiziert.</td>
              </tr>
              <tr>
                <td>ESXi Free / eingeschraenkte Lizenz</td>
                <td>
                  <span className="badge badge-danger">Nicht unterstuetzt</span>
                </td>
                <td>
                  ESXi blockiert <code>ExportVm</code> (Diagnosecode{' '}
                  <code>MIG-SRC-LICENSE-EXPORT-DENIED</code>).
                </td>
              </tr>
              <tr>
                <td>Warm-Migration (VMware VDDK / CBT)</td>
                <td>
                  <span className="badge badge-danger">Nicht unterstuetzt</span>
                </td>
                <td>Im Cold-MVP deaktiviert; proprietaeres VDDK wird nicht gebuendelt.</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section className="panel">
        <h2 className="panel-title" style={{ marginBottom: 10 }}>
          Unterstuetzte Gast-Betriebssysteme, Disk-Formate und Ziel-Storage
        </h2>
        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr>
                <th>Bereich</th>
                <th>Status</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>Disk-Konvertierung (VMDK zu qcow2 / raw)</td>
                <td>
                  <span className="badge badge-ok">Verifiziert (Lab)</span>
                </td>
                <td>
                  Untrusted-VMDK-Pruefung, SHA-256-Verifikation und Konvertierung per{' '}
                  <code>qemu-img</code> nach <code>qcow2</code> oder <code>raw</code>.
                </td>
              </tr>
              <tr>
                <td>Thin- und Thick-Provisioning</td>
                <td>
                  <span className="badge badge-ok">Verifiziert (Lab)</span>
                </td>
                <td>
                  Thin- und Thick-Disks werden erkannt; bei Ueberbuchung warnt der Planer mit{' '}
                  <code>MIG-CAP-THIN-OVERCOMMIT</code> inklusive Staging-, Backup- und
                  Sicherheitsreserve.
                </td>
              </tr>
              <tr>
                <td>Proxmox Storage: Directory (dir) und LVM-thin (lvmthin)</td>
                <td>
                  <span className="badge badge-ok">Verifiziert (Lab)</span>
                </td>
                <td>
                  <code>dir</code> mit <code>qcow2</code> und <code>lvmthin</code> mit{' '}
                  <code>raw</code> im Lab durchgaengig getestet.
                </td>
              </tr>
              <tr>
                <td>Proxmox Storage: NFS, ZFS (zfspool), Ceph RBD (rbd)</td>
                <td>
                  <span className="badge badge-warn">Unverified</span>
                </td>
                <td>
                  Im Mapping vorgesehen (<code>qcow2</code>/<code>raw</code>), aber noch ohne
                  abgeschlossene Lab-Abnahme.
                </td>
              </tr>
              <tr>
                <td>Gast-OS: Alpine Linux 3.21</td>
                <td>
                  <span className="badge badge-ok">Verifiziert (Lab)</span>
                </td>
                <td>BIOS und UEFI, VirtIO SCSI/Net, 1- und 2-Disk-Konfigurationen.</td>
              </tr>
              <tr>
                <td>Gast-OS: Ubuntu LTS 22.04/24.04, Debian 11/12, RHEL/Rocky/Alma 8/9</td>
                <td>
                  <span className="badge badge-warn">Unverified</span>
                </td>
                <td>
                  Im Planer und Validator beruecksichtigt; Ende-zu-Ende-Lab-Nachweis steht noch aus.
                </td>
              </tr>
              <tr>
                <td>Gast-OS: Windows Server 2019/2022/2025 und Windows 11</td>
                <td>
                  <span className="badge badge-warn">Unverified</span>
                </td>
                <td>
                  Erfordert vorab installierte VirtIO-Treiber im Gast oder{' '}
                  <code>emulated_fallback</code> (SATA/e1000e); siehe Grenzen unten.
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section className="panel">
        <h2 className="panel-title" style={{ marginBottom: 10 }}>
          Bekannte Grenzen und Blocker
        </h2>
        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr>
                <th>Thema</th>
                <th>Diagnosecode</th>
                <th>Verhalten und Massnahme</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>Aktive Snapshots</td>
                <td className="mono">MIG-VM-SNAPSHOTS-PRESENT</td>
                <td>
                  Blocker im Cold-MVP. Vor der Migration alle VMware-Snapshots konsolidieren oder
                  loeschen.
                </td>
              </tr>
              <tr>
                <td>VMware-VM-Verschluesselung und BitLocker</td>
                <td className="mono">MIG-VM-ENCRYPTED / MIG-VM-BITLOCKER</td>
                <td>
                  VMware-Verschluesselung blockiert den Export (vorab entschluesseln oder manuellen
                  Weg waehlen). BitLocker-Recovery-Schluessel vor der Migration sichern.
                </td>
              </tr>
              <tr>
                <td>vTPM</td>
                <td className="mono">MIG-VM-TPM-PRESENT</td>
                <td>
                  vTPM-Zustaende werden nicht schluesselidentisch uebertragen. Erfordert{' '}
                  <code>tpm_policy: manual_review</code> und gesicherte Recovery-Keys.
                </td>
              </tr>
              <tr>
                <td>Secure Boot</td>
                <td className="mono">MIG-VM-SECURE-BOOT</td>
                <td>
                  Erfordert explizite <code>efi_policy</code>; auf Proxmox VE muessen
                  Secure-Boot-Schluessel bei Bedarf neu initialisiert werden.
                </td>
              </tr>
              <tr>
                <td>Umstellung auf VirtIO-Treiber (Windows)</td>
                <td className="mono">MIG-VM-WINDOWS-VIRTIO-UNVERIFIED (B-004)</td>
                <td>
                  Keine gebuendelte VirtIO-ISO und kein gebuendeltes <code>virt-v2v</code>.
                  VirtIO-Treiber vorab im Gast installieren oder <code>emulated_fallback</code>{' '}
                  (SATA/e1000e) nutzen, um <code>INACCESSIBLE_BOOT_DEVICE</code> zu vermeiden.
                </td>
              </tr>
              <tr>
                <td>Weitere nicht migrierbare Konfigurationen</td>
                <td className="mono">Cold-MVP-Grenze</td>
                <td>
                  Suspendierte VMs, RDM- und Shared-Disks, PCI-/USB-Passthrough sowie vGPU werden
                  nicht automatisch uebertragen.
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Backup vor der Migration und 3-Phasen-Rollback</h2>
          <div className="row-wrap">
            <a
              href={`${REPO}/blob/main/docs/operations/BACKUP-RESTORE-RUNBOOK.md`}
              target="_blank"
              rel="noopener noreferrer"
              className="btn btn-sm"
            >
              Backup-Runbook
            </a>
            <a
              href={`${REPO}/blob/main/docs/operations/RECOVERY-ROLLBACK-RUNBOOK.md`}
              target="_blank"
              rel="noopener noreferrer"
              className="btn btn-sm"
            >
              Rollback-Runbook
            </a>
          </div>
        </div>

        <div className="alert alert-warn" role="note" style={{ marginBottom: 14 }}>
          <strong>Vor jeder realen Migration Backup erstellen:</strong> Legen Sie vor dem Start
          immer ein unabhaengiges Backup Ihrer Quell-VM an (z. B. Proxmox Backup Server, Veeam oder
          gepruefter Export). Zusaetzlich erzwingt der Runner standardmaessig ein
          SHA-256-verifiziertes Original-VMDK-Backup samt <code>manifest.json</code> (
          <code>backup_policy.enabled: true</code>, <code>verify_after_write: true</code>) und
          loescht weder Quell-VMs noch Backups automatisch.
        </div>

        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr>
                <th>Rollback-Phase</th>
                <th>Ausgangslage</th>
                <th>Dokumentierter Rueckweg</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>Phase 1: Vor isoliertem Test</td>
                <td>Export / Konvertierung / Import aktiv oder abgebrochen</td>
                <td>
                  Ziel-VM stoppen und Netzwerk isolieren (<code>link_down=1</code>). Quell-VM nur
                  wieder starten, wenn sie urspruenglich lief (<code>originally_powered_on</code>).
                </td>
              </tr>
              <tr>
                <td>Phase 2: Nach isoliertem Test, vor Cutover</td>
                <td>Ziel-VM lief isoliert zum Funktionstest</td>
                <td>
                  Explizite Bestaetigung zum Verwerfen der Test-Aenderungen, Ziel-VM stoppen und
                  isolieren, anschliessend bedingter Neustart der Quell-VM.
                </td>
              </tr>
              <tr>
                <td>Phase 3: Nach produktivem Cutover</td>
                <td>Ziel-VM verarbeitet produktive Daten</td>
                <td>
                  Automatischer Rollback ist zum Schutz vor Split-Brain hart blockiert (
                  <code>MIG-ROLLBACK-PROD-BLOCKED</code>). Rueckweg erfolgt kontrolliert als
                  manueller Failback gemaess Rollback-Runbook.
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section className="panel">
        <h2 className="panel-title" style={{ marginBottom: 10 }}>
          Lizenz, Changelog und Issue-Kanal
        </h2>
        <div className="table-scroll">
          <table className="data-table">
            <tbody>
              <tr>
                <th>Lizenz</th>
                <td>
                  <strong>MIT-Lizenz</strong> (
                  <a
                    href={`${REPO}/blob/main/LICENSE`}
                    target="_blank"
                    rel="noopener noreferrer"
                    data-testid="compat-license-link"
                  >
                    LICENSE auf GitHub
                  </a>
                  ). Frei nutzbar ohne Konto, ohne Telemetrie und ohne Cloud-Abhaengigkeit.
                </td>
              </tr>
              <tr>
                <th>Changelog / Aenderungsverlauf</th>
                <td>
                  Oeffentlicher Commit- und Aenderungsverlauf:{' '}
                  <a
                    href={`${REPO}/commits/main`}
                    target="_blank"
                    rel="noopener noreferrer"
                    data-testid="compat-changelog-link"
                  >
                    github.com/ZerologCH/zerolog-migrate/commits/main
                  </a>
                </td>
              </tr>
              <tr>
                <th>Issue-Kanal und Fehlerberichte</th>
                <td>
                  Fehler, Kompatibilitaetsmeldungen und Verbesserungsvorschlaege:{' '}
                  <a
                    href={`${REPO}/issues`}
                    target="_blank"
                    rel="noopener noreferrer"
                    data-testid="compat-issues-link"
                  >
                    github.com/ZerologCH/zerolog-migrate/issues
                  </a>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
