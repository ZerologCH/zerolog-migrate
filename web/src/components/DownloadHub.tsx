import React, { useState } from 'react';

const DOCKER_RUN_CMD =
  'docker run --rm -p 127.0.0.1:8080:8080 -v migrate-data:/data zerolog/migrate-runner:<version>';

const DOCKER_MOUNTS_CMD = [
  'docker run --rm \\',
  '  -p 127.0.0.1:8080:8080 \\',
  '  -v migrate-data:/data \\',
  '  -v /pfad/zu/staging:/staging \\',
  '  -v /pfad/zu/backup:/backup \\',
  '  zerolog/migrate-runner:<version>',
].join('\n');

const SOURCE_BUILD_CMD = [
  'cargo build --release -p migrate-cli',
  'sha256sum -c SHA256SUMS',
  'zerolog-migrate serve --bind 127.0.0.1:8080 --data-dir ./data --staging-dir ./staging',
].join('\n');

export const DownloadHub: React.FC = () => {
  const [copied, setCopied] = useState<string | null>(null);

  async function copyCommand(id: string, value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(id);
      window.setTimeout(() => setCopied((prev) => (prev === id ? null : prev)), 2000);
    } catch {
      setCopied(null);
    }
  }

  return (
    <div className="stack-md" data-testid="download-hub">
      <section className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Lokaler Runner für reale Migrationen</h2>
          <span className="badge badge-info">Loopback 127.0.0.1:8080</span>
        </div>
        <p>
          Der Offline-Planer im Browser greift nicht auf Hypervisoren zu. Für Live-Discovery,
          Backup, Konvertierung und Proxmox-Import starten Sie den lokalen Runner auf einem Host in
          Ihrem Verwaltungsnetz.
        </p>

        <div className="stack-sm">
          <div className="split-bar">
            <h3 className="section-heading" style={{ margin: 0 }}>
              Docker-Startbefehl (Standard auf 127.0.0.1)
            </h3>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => copyCommand('docker-run', DOCKER_RUN_CMD)}
            >
              {copied === 'docker-run' ? 'Kopiert' : 'Befehl kopieren'}
            </button>
          </div>
          <pre className="code-block" tabIndex={0} data-testid="docker-run-command">
            <code>{DOCKER_RUN_CMD}</code>
          </pre>

          <h3 className="section-heading" style={{ marginTop: 8 }}>
            Mit dedizierten Staging- und Backup-Mounts
          </h3>
          <p className="muted" style={{ margin: 0 }}>
            Mounten Sie für produktive Läufe ausreichend schnellen Speicher unter <code>/staging</code>{' '}
            (mindestens 2x grösste gleichzeitig migrierte Disk plus Sicherheitsreserve) sowie Ihr
            Backup-Ziel unter <code>/backup</code>. Der Container läuft als Non-Root (UID 10001).
          </p>
          <pre className="code-block" tabIndex={0}>
            <code>{DOCKER_MOUNTS_CMD}</code>
          </pre>
        </div>
      </section>

      <section className="panel">
        <h2 className="panel-title" style={{ marginBottom: 10 }}>
          Plattform-Fähigkeiten und Verifikationsstatus
        </h2>
        <div className="table-scroll" tabIndex={0}>
          <table className="data-table">
            <thead>
              <tr>
                <th>Plattform</th>
                <th>Einstufung</th>
                <th>Konvertierung (qemu-img / virt-v2v)</th>
                <th>Hinweis</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td className="mono">Linux x86_64</td>
                <td>
                  <span className="badge badge-ok">Primär</span>
                </td>
                <td>qemu-img nativ; virt-v2v optional als Host-Paket</td>
                <td>Empfohlene Plattform für nativen Betrieb und Docker.</td>
              </tr>
              <tr>
                <td className="mono">Linux arm64</td>
                <td>
                  <span className="badge badge-warn">Sekundär (unverified)</span>
                </td>
                <td>qemu-img nativ; virt-v2v eingeschränkt</td>
                <td>Multi-Arch-Build und Lab-Abnahme stehen noch aus.</td>
              </tr>
              <tr>
                <td className="mono">Windows x86_64</td>
                <td>
                  <span className="badge badge-warn">Sekundär (unverified)</span>
                </td>
                <td>Kein natives virt-v2v; WSL2 oder Linux-Container nötig</td>
                <td>Offline-Planer im Browser voll nutzbar; Runner über Linux-Host empfohlen.</td>
              </tr>
              <tr>
                <td className="mono">macOS arm64 / x86_64</td>
                <td>
                  <span className="badge badge-warn">Sekundär (unverified)</span>
                </td>
                <td>qemu-img via Homebrew; kein natives virt-v2v</td>
                <td>Offline-Planer im Browser voll nutzbar; Runner über Linux-VM/Container.</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section className="panel">
        <h2 className="panel-title" style={{ marginBottom: 10 }}>
          Prüfsummen, Signatur, Quellcode und Lizenz
        </h2>
        <div className="stack-sm">
          <p style={{ margin: 0 }}>
            Signierte Release-Archive werden erst nach abgeschlossener Lab-Verifikation
            veröffentlicht. Bis dahin bauen Sie den Runner direkt aus dem Repository und prüfen
            die Artefakt-Prüfsummen lokal.
          </p>
          <pre className="code-block" tabIndex={0}>
            <code>{SOURCE_BUILD_CMD}</code>
          </pre>
          <div className="table-scroll" tabIndex={0}>
            <table className="data-table">
              <tbody>
                <tr>
                  <th>Integritätsprüfung</th>
                  <td>
                    Jedes Release-Artefakt wird mit <code>SHA256SUMS</code> und Signaturprüfung
                    ausgeliefert. Keine ungeprüften Binaries ausführen.
                  </td>
                </tr>
                <tr>
                  <th>Quellcode und Unabhängigkeit</th>
                  <td>
                    Öffentliches Repository:{' '}
                    <a
                      href="https://github.com/ZerologCH/zerolog-migrate"
                      target="_blank"
                      rel="noopener noreferrer"
                      data-testid="download-github-link"
                    >
                      https://github.com/ZerologCH/zerolog-migrate
                    </a>{' '}
                    (<strong>MIT-Lizenz</strong>). Vollständig lokal ausführbar ohne
                    ZeroLog-Konto und ohne Telemetrie.
                  </td>
                </tr>
                <tr>
                  <th>Lizenz und Drittanbieter</th>
                  <td>
                    <strong>MIT-Lizenz</strong> (siehe{' '}
                    <a
                      href="https://github.com/ZerologCH/zerolog-migrate/blob/main/LICENSE"
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      LICENSE
                    </a>{' '}
                    und <code>docs/security/LICENSE-AND-SBOM.md</code>). Proprietäre Pakete wie
                    VMware VDDK oder Windows-VirtIO-ISOs werden nicht gebündelt.
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </div>
  );
};
