# ZeroLog Migrate

ZeroLog Migrate ist ein eigenstaendiges Werkzeug fuer die Planung und Durchfuehrung von VMware-zu-Proxmox-VE-Migrationen. Das Projekt besteht aus zwei strikt getrennten Laufzeitkontexten, die denselben deterministischen Kern (`migrate-core`) und dasselbe kanonische Plan-Schema (`schemas/migration-plan.v1.schema.json`) verwenden:

1. **Offline-Planer (`zerolog.ch/migrate`):** Rein clientseitige Webanwendung (TypeScript + WebAssembly in einem Web Worker) fuer RVTools-XLSX/CSV- und VMX-Import, Validierung, Ziel-Mapping, Kapazitaetspruefung und Plan-Export. Keine Server-Uploads, keine Telemetrie, keine Drittanbieter-CDNs.
2. **Lokaler Runner (`zerolog-migrate`):** Eigenstaendiger Rust-Dienst und CLI fuer lokale Cold-Migrationen von VMware ESXi/vCenter zu Proxmox VE ohne proprietaeres VDDK, mit SQLite-WAL-Journal, Intent-vor-Mutation, verifiziertem Backup-Pfad, Crash-Reconciliation und phasengebundenem Rollback.

ZeroLog Migrate hat keine Laufzeitabhaengigkeit auf ZeroLog-Server, keine Cloud-Anbindung, keinen Login-Zwang und keine kostenpflichtigen Feature-Gates.

## Projektstatus (Meilensteine M0 bis M6)

Die folgende Uebersicht dokumentiert den aktuellen Stand ohne unbewiesene Produktionszusagen. Reale isolierte Lab-Abnahmen wurden ueber die Multi-Version-Matrix **VMware ESXi 6.7 U3, 7.0 U3 & 8.0 U3 -> Proxmox VE 7.4, 8.4 & 9.3.1** (BIOS & UEFI, 1- & 2-Disk, `lvmthin`/`raw` & `dir`/`qcow2`, Ticket/CSRF & Least-Privilege API-Token inkl. `SDN.Use`, Backup/Dual-Restore, Phased-Rollback, Live-Runner-API und echter Guest-OS-Boot) sowie fuer den Multi-Stage-Docker-Build bestanden. Phase 3 hat zusaetzlich einen echten 3-Node-PVE-9.3-Cluster mit NFS, ZFS (+ Replikation) und Ceph RBD, PVE-HA mit echtem Node-Ausfall, N+1-Platzierung, Warm-Migration (CBT ohne VDDK) und Windows Server 2022 (UEFI + Secure Boot) im isolierten Lab verifiziert. Echtes vCenter (nur Lab-Mock), ESXi 6.0/6.5/9.0, PVE 6.x und PVE-7/8-HA-Gruppen bleiben explizit `unverified` (siehe [SUPPORT-MATRIX.md](docs/compatibility/SUPPORT-MATRIX.md) und [BLOCKERS.md](docs/development/BLOCKERS.md)).

| Meilenstein | Umfang | Status | Verifikationsstand |
|---|---|---|---|
| M0 | Architektur, ADRs, Plan-Schema v1, Threat Model, Live-Spikes | Abgeschlossen | Architektur + reale Multi-Version-Lab-Spikes (ESXi 6.7/7.0/8.0 -> PVE 7.4/8.4/9.3.1) verifiziert |
| M1 | `migrate-core`, `migrate-wasm`, Offline-Planer, Zero-Upload-Playwright | Abgeschlossen | Unit-, Contract-, Property- und Privacy-E2E-Tests gruen (0 Requests beim Laden, inkl. GitHub-/MIT-Links) |
| M2 | Lokaler Runner, VMware-SOAP/NFC (6.0–9.0), `qemu-img`, PVE-Import (6.x–9.x) | Verifiziert (isoliertes Lab) | 47/47 Rust-Tests + reale Live-Migrationen ESXi 6.7/7.0/8.0 -> PVE 7.4/8.4/9.3.1 bestanden; NFS/ZFS/Ceph-RBD im Phase-3-Cluster verifiziert; echtes vCenter/PVE-6.x separat `unverified` |
| M3 | Backup/Restore, Skip-Gate, Crash-Reconciliation, Phased Rollback, Multi-VM-DAG | Verifiziert (isoliertes Lab, Linux) | Fault-Injection/Fake-E2E + reale Lab-Laeufe (Backup-Verify, Dual-Restore, Phased-Rollback, Lock, Powered-on Fail-Safe); ; Windows Server 2022 Pfad 1 in Phase 3 verifiziert, `virt-v2v` `unverified` |
| M4 | MIT-Lizenz, Docker-Packaging, Runbooks, Security-Hardening, Release-Checkliste | Verifiziert | Security-/CLI-Tests gruen, PVE 8.1+ `SDN.Use`-Preflight, realer Multi-Stage-`docker build` + Non-Root-Smoke-Test bestanden (`B-003` geloest) |
| M5 | Warm-Migration (CBT + Snapshots, ohne VDDK) | Verifiziert (isoliertes Lab, ESXi 8.0.3 -> PVE 9.3) | Pre-Copy + Online-Deltas + Final-Delta, Klonpfad fuer Standalone-ESXi, automatischer Cold-Fallback; Marker-Nachweis auf dem Ziel. VDDK wird nie gebuendelt; Packer-Appliance weiter offen |
| M6 | Enterprise-Cluster: N+1-Placement, HA/DRS -> PVE-HA, Wellen/Cutover, Mehrknoten, Shared Storage | Verifiziert (isoliertes Lab) | Siehe [ENTERPRISE-CLUSTER.md](docs/operations/ENTERPRISE-CLUSTER.md); echtes vCenter und PVE-7/8-Gruppen `unverified` |

**Wichtiger Hinweis:** Nur explizit als `verified (lab)` markierte Kombinationen in [SUPPORT-MATRIX.md](docs/compatibility/SUPPORT-MATRIX.md) wurden live gegen echte Hypervisoren geprueft; alle uebrigen Eintraege sind als `unverified` gekennzeichnet und erfordern vor dem Produktiveinsatz eigene Lab-Tests.

## Architektur im Ueberblick

```text
zerolog-migrate/
  crates/
    migrate-core/     # Deterministischer Kern (Schema, Parser, Mapping, Validator, Generatoren; WASM-faehig)
    migrate-wasm/     # wasm-bindgen-Adapter fuer den Browser Web Worker
    migrate-runner/   # Lokaler Runner (Axum, SQLite WAL, Provider, Transport, Konvertierung, Backup, Orchestrator)
    migrate-cli/      # Binary `zerolog-migrate` (CLI + Runner-Start)
  schemas/            # Kanonisches JSON-Schema (migration-plan.v1.schema.json)
  web/                # Offline-Planer und Runner-UI (Vite/TypeScript)
  docker/             # Multi-Stage Dockerfile und unprivilegierte Compose-Vorlage
  appliance/          # Abgrenzung und Anforderungen fuer zukuenftige M5-Appliance
  tests/              # Fixtures, Contract-, Integration-, Fault-, E2E- und geschuetzte Lab-Tests
  docs/               # ADRs, Architektur, Kompatibilitaet, Sicherheit, Betrieb, Tests
```

Kernprinzipien:
- **Getrennte Provider-Traits:** `SourceInventory`, `SourceControl`, `SourceExport`, `TargetInventory`, `TargetProvisioning`, `BackupBackend` und `Converter` (ADR-0001). Die Quell-Schnittstellen enthalten kein `delete`, kein `unregister` und kein Disk-Entfernen.
- **Kein stiller Root-SSH-Fallback:** Ziel-Importe erfolgen ueber die Proxmox-VE-API oder explizit konfigurierte, dokumentierte Staging-Pfade.
- **Sichere Defaults:** Bindung ausserhalb von Docker auf `127.0.0.1:8080`, Bootstrap-Token ueber `0600`-Datei, Session-Cookie (`HttpOnly`, `SameSite=Strict`) mit CSRF-Header, Host- und Origin-Pruefung gegen DNS-Rebinding, validiertes `rustls`-TLS (selbstsignierte Zertifikate nur per SHA-256-Fingerprint-Pinning).
- **Keine Secrets im Plan:** Zugangsdaten werden ausschliesslich im Prozess-RAM (`Zeroize`) gehalten oder optional mit AES-256-GCM/Argon2id verschluesselt.

Details siehe [docs/architecture/OVERVIEW.md](docs/architecture/OVERVIEW.md) und [docs/architecture/DATA-PATH.md](docs/architecture/DATA-PATH.md).

## Build und Tests

Voraussetzungen fuer lokale Entwicklung (Linux x86_64):
- Rust-Toolchain (`rust-version = "1.82"` oder neuer)
- `qemu-utils` (`qemu-img`) fuer lokale Konvertierungs- und Integrationstests
- `wasm-pack` fuer den WASM-Build
- Node.js 24 LTS und `npm` fuer das Web-Frontend und Playwright-E2E-Tests

### Rust-Workspace testen und bauen

```bash
# Alle Unit-, Contract-, Integration- und Security-Tests ausfuehren
cargo test --workspace

# Formatierung und Lints pruefen
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# Release-Binary bauen (erzeugt target/release/zerolog-migrate)
cargo build --release -p migrate-cli
```

### WASM und Web-Frontend bauen

```bash
# WASM-Modul fuer den Browser Web Worker bauen
wasm-pack build crates/migrate-wasm --target web --out-dir ../../web/src/wasm-pkg

# Web-Frontend installieren, bauen und testen
cd web
npm ci
npm run build:offline
npm run build:runner
npm test
```

### Geschuetzter Lab-Akzeptanztest (nur mit expliziter Freigabe)

Reale Tests gegen eine isolierte ESXi/vCenter- und Proxmox-VE-Testumgebung laufen ausschliesslich ueber [tests/lab/run-lab-acceptance.sh](tests/lab/run-lab-acceptance.sh) mit expliziter Freigabe-Variable, Storage-Allowlist und Storage-Denylist (inkl. Mountpoint- und `realpath`-Pruefung vor jedem Schreibzugriff).

## Docker-Betrieb (lokaler Runner)

Standardaufruf fuer den unprivilegierten lokalen Runner mit Bindung auf Loopback (`127.0.0.1:8080`):

```bash
docker run --rm \
  -p 127.0.0.1:8080:8080 \
  -v migrate-data:/data \
  zerolog/migrate-runner:<version>
```

Fuer Migrationen mit lokalem Staging- und Backup-Speicher sowie gehaerteten Container-Flags (`--read-only`, `--cap-drop=ALL`, `no-new-privileges`) siehe [docker/docker-compose.example.yml](docker/docker-compose.example.yml) und [docs/operations/INSTALL.md](docs/operations/INSTALL.md).

Hinweise zum Container:
- Im Container bindet der Dienst auf `0.0.0.0:8080`; auf dem Host darf im Standardbetrieb ausschliesslich `127.0.0.1:8080:8080` veroeffentlicht werden.
- Der Container laeuft als Non-Root-Benutzer `migrate` (UID `10001`), ohne `--privileged` und ohne gebuendeltes VDDK.
- Der reproduzierbare Multi-Stage-Build (`docker/Dockerfile`) inkl. Non-Root-Container-Smoke-Test ist verifiziert (`B-003` geloest in [BLOCKERS.md](docs/development/BLOCKERS.md)).

## Lizenz

ZeroLog Migrate steht unter der **MIT-Lizenz** (siehe [LICENSE](LICENSE)).

Quellcode-Repository: [https://github.com/ZerologCH/zerolog-migrate](https://github.com/ZerologCH/zerolog-migrate)

Hinweise zu Drittkomponenten, SBOM-Erzeugung, VirtIO/VDDK-Grenzen und dem Schwachstellenprozess finden sich in [docs/security/LICENSE-AND-SBOM.md](docs/security/LICENSE-AND-SBOM.md).

## Dokumentation

### Architektur und Entscheidungen
- [Architektur-Ueberblick](docs/architecture/OVERVIEW.md)
- [Cold-Migration-Datenpfad und Zustandsmaschine](docs/architecture/DATA-PATH.md)
- [ADR-0001: Workspace-Struktur, Typvertraege und Provider-Schnittstellen](docs/adr/ADR-0001-workspace-and-contracts.md)
- [ADR-0002: Cold-Migration Datenpfad, Export- und Import-Strategie](docs/adr/ADR-0002-cold-migration-transport.md)
- [ADR-0003: Zustandsmaschine, Persistenzjournal (SQLite) und Reconciliation](docs/adr/ADR-0003-state-machine-and-sqlite.md)
- [ADR-0004: Sicherheits-, Authentifizierungs- und Datenschutzmodell](docs/adr/ADR-0004-security-and-auth-model.md)
- [Kanonisches Plan-Schema v1](schemas/migration-plan.v1.schema.json)

### Kompatibilitaet und Sicherheit
- [Kompatibilitaetsmatrix (Kandidaten und Verifikationsstatus)](docs/compatibility/SUPPORT-MATRIX.md)
- [Threat Model](docs/security/THREAT-MODEL.md)
- [Minimale Berechtigungen (VMware, Proxmox VE, Firewall)](docs/security/MINIMAL-PERMISSIONS.md)
- [Lizenz, Drittkomponenten und SBOM](docs/security/LICENSE-AND-SBOM.md)

### Betrieb und Tests
- [Installations- und Betriebsleitfaden](docs/operations/INSTALL.md)
- [Backup- und Restore-Runbook](docs/operations/BACKUP-RESTORE-RUNBOOK.md)
- [Crash-Recovery- und Rollback-Runbook](docs/operations/RECOVERY-ROLLBACK-RUNBOOK.md)
- [Release-Checkliste](docs/operations/RELEASE-CHECKLIST.md)
- [Enterprise-Cluster: Placement, HA/DRS, Wellen, Warm-Migration](docs/operations/ENTERPRISE-CLUSTER.md)
- [vCenter-Lab-Mock](tests/lab/vcenter-mock/README.md)
- [Teststrategie und Performance-Baseline-Vorlage](docs/testing/TEST-STRATEGY.md)
- [Appliance-Abgrenzung (M5)](appliance/README.md)

### Entwicklungsstand
- [Entwicklungsstatus](docs/development/STATUS.md)
- [Architektur- und Produktentscheidungen](docs/development/DECISIONS.md)
- [Blocker und externe Abhaengigkeiten](docs/development/BLOCKERS.md)
- [Test- und Verifikationsmatrix](docs/development/TEST-MATRIX.md)
