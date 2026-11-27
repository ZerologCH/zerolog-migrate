# Architektur-Ueberblick: ZeroLog Migrate

Stand: 2026-11-27

ZeroLog Migrate trennt Planung und Ausfuehrung in zwei voneinander unabhaengige Laufzeitkontexte, die sich einen gemeinsamen, deterministischen Rust-Kern (`migrate-core`) und ein kanonisches JSON-Schema (`schemas/migration-plan.v1.schema.json`) teilen.

## 1. Laufzeitkontexte und Vertrauensgrenzen

```mermaid
flowchart LR
    subgraph Browser["Browser (Zero-Upload Offline-Planer)"]
        UI_OFF["Offline-Planer UI (Vite/TS)"]
        WORKER["Web Worker + migrate-wasm"]
        CORE_W["migrate-core (ohne OS/Net)"]
        UI_OFF --> WORKER
        WORKER --> CORE_W
    end

    PLAN["Migrationsplan JSON v1 (ohne Secrets, mit SHA-256 plan_digest)"]
    UI_OFF -->|"Export / Download"| PLAN
    PLAN -->|"Import in Runner"| API

    subgraph Runner["Lokaler Runner (127.0.0.1:8080, Non-Root UID 10001)"]
        API["Axum HTTP/WS API + Auth/CSRF/Host-Guard"]
        ORCH["Orchestrator + Zustandsmaschine"]
        SQLITE["SQLite WAL (Intent-Journal)"]
        VAULT["RAM-Vault (Zeroize)"]
        CONV["Converter (qemu-img, kein Shell)"]
        BKP["BackupBackend (NFS/SMB/Local/S3-Local/PBS)"]
        SRC_P["VMware Provider (SOAP + HttpNfcLease)"]
        TGT_P["Proxmox VE Provider (REST API + UPID)"]

        API --> ORCH
        ORCH --> SQLITE
        ORCH --> VAULT
        ORCH --> SRC_P
        ORCH --> BKP
        ORCH --> CONV
        ORCH --> TGT_P
    end

    SRC_P -->|"HTTPS (rustls + TLS-Pinning)"| VMWARE["VMware ESXi / vCenter"]
    TGT_P -->|"HTTPS (API-Token, kein root@pam)"| PVE["Proxmox VE Cluster"]
    BKP -->|"SHA-256 Manifest + Verify"| BKP_STORE["Backup-Ziel (NFS/SMB/Local/S3-Local/PBS)"]
```

### Kontext A: Offline-Planer (`zerolog.ch/migrate`)
- Laeuft vollstaendig lokal im Browser als statischer Build ohne Verbindung zu ZeroLog-Servern.
- Parst RVTools-XLSX/CSV- und VMX-Dateien ueber `migrate-wasm` in einem Web Worker.
- Berechnet Ziel-Mappings, Kapazitaetsprognosen, Risiken und PVE-Konfigurationsvorschauen deterministisch ueber `migrate-core`.
- Strikt getrennte Content Security Policy (ADR-0004): `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; worker-src 'self' blob:; connect-src 'self'; base-uri 'self'; form-action 'none'; object-src 'none'; frame-ancestors 'none'`.
- Kein Service-Worker-Caching, keine Drittanbieter-Fonts oder CDNs, keine Telemetrie.

### Kontext B: Lokaler Runner (`zerolog-migrate`)
- Eigenstaendiges Rust-Binary (nativ oder im Non-Root-Container unter UID `10001`).
- Bindet ausserhalb von Docker standardmaessig ausschliesslich auf `127.0.0.1:8080` (im Container auf `0.0.0.0:8080` mit Host-Publishing `127.0.0.1:8080:8080`).
- Expliziter `--lan-mode` verweigert den Start, solange kein TLS-Zertifikat, kein Private Key und keine Authentifizierung konfiguriert sind.
- Speichert den gesamten Migrationszustand transaktional in SQLite im WAL-Modus (keine externe Datenbank erforderlich).

## 2. Workspace- und Crate-Struktur

```text
crates/
  migrate-core/     # Reine Logik ohne OS-, Prozess-, FS- oder Netzwerkabhaengigkeiten
    models/         # Plan v1, Inventory, Mapping, Job, Diagnostics
    parsers/        # RVTools XLSX/CSV, VMX (mit Groessen-, Zeilen- und Dekompressionslimits)
    mapping/        # Netzwerk-, Storage-, Boot-, Controller- und Guest-Mapping
    validator/      # Blocker-, Warnungs- und Kapazitaetspruefungen
    plan/           # Kanonische Serialisierung, SHA-256 plan_digest, 0.x-Migration
    generators/     # PVE-Konfigurations- und CLI-Vorschau-Generatoren
    capabilities/   # Feature- und Kompatibilitaetsbewertung
    diagnostics/    # Strukturierte Diagnosecodes (z.B. MIG-SRC-*, MIG-ROLLBACK-*)
  migrate-wasm/     # Duenner wasm-bindgen-Adapter fuer Web Worker
  migrate-runner/   # Tokio/Axum/SQLite/rustls-Runner
    auth/           # Bootstrap-Token (0600), Sessions, CSRF, Host/Origin-Pruefung
    security/       # RAM-Vault (Zeroize), AES-256-GCM optional, Redaktion, SSRF- & Storage-Policy
    state/          # SQLite WAL, Event-Sequenznummern, Intent-vor-Mutation, Reconciliation
    providers/      # Getrennte Traits + VMware/PVE-Implementierungen + Fakes
    transport/      # HttpNfcLease-Streaming, Heartbeat, Bandbreitenlimit (Token Bucket)
    conversion/     # VMDK-Deskriptor-Pruefung, qemu-img (Command::new), optional virt-v2v
    backup/         # NFS/SMB/Local/S3-Local/PBS-Backends, Manifeste, Verify, Restore, Skip-Gate
    orchestrator/   # 17+9-Zustandsmaschine, Multi-VM-DAG, Locks, Phased Rollback
    api/            # REST-Endpunkte (/api/v1/*) und authentifizierte WebSockets
  migrate-cli/      # Binary `zerolog-migrate` (Serve, Plan-Validierung, Discovery, Dry-Run, Migration)
```

## 3. Strikte Provider-Trait-Trennung (ADR-0001)

Es gibt bewusst keine generische `execute`-Schnittstelle. Jede Verantwortung ist als eigener Rust-Trait abgegrenzt:

| Trait | Aufgaben | Explizite Sicherheitsgrenzen |
|---|---|---|
| `SourceInventory` | `connect`, `capabilities`, `inventory`, `inspect_vm`, `inspect_disk`, `power_state` | Rein lesend |
| `SourceControl` | `graceful_shutdown`, `start`, `hard_poweroff` | Kein `delete`, kein `unregister`, kein Disk-Entfernen; `hard_poweroff` nur mit expliziter Freigabe |
| `SourceExport` | `prepare_export`, `open_disk_stream`, `heartbeat`, `finish`, `abort`, `supports_resume` | Host-Allowlist gegen SSRF, `.partial`-Suffix, kein vorgetaeuschtes Resume |
| `TargetInventory` | `nodes`, `storage`, `networks`, `capabilities`, `permissions`, `tasks` | Rein lesend |
| `TargetProvisioning` | `check_vmid`, `create_stopped_vm`, `import_disk`, `attach_disk`, `apply_config`, `boot`, `stop`, `task_status` | Storage-Allowlist/Denylist, Ownership-Marker, kein stilles Ueberschreiben fremder VMIDs |
| `BackupBackend` | `estimate`, `write`, `verify`, `restore`, `list` | Keine automatische Retention-Loeschung; `s3_local` standardmaessig nur lokal |
| `Converter` | `inspect`, `estimate`, `convert`, `guest_adaptation`, `verify` | Arbeitet ausschliesslich auf Kopien; `-f vmdk` explizit; kein Shell-Aufruf |

## 4. Kanonischer Vertrag und Plan-Integritaet

- `schemas/migration-plan.v1.schema.json` ist die einzige Vertragsquelle fuer das Planformat.
- TypeScript-Typen (`web/src/types/plan.ts`) werden automatisiert gegen Drift zu `migrate-core` geprueft.
- Unbekannte Major-Versionen werden hart abgelehnt.
- Jeder Plan enthaelt einen kanonischen `plan_digest` (`sha256:<64 hex>`). Aenderungen am Plan veraendern den Digest und invalidieren automatisch bestehende Freigaben wie das Backup-Skip-Gate-Token.
- Zugangsdaten und Secrets sind im Schema verboten und werden von Validierungs- und Redaktionstests abgefangen.

## 5. Sicherheits-, Auth- und Persistenzmodell

- **Auth und Browser-Schutz (ADR-0004):** Beim Start erzeugt der Runner ein kryptografisches Bootstrap-Token (Datei mit Modus `0600` im Datenverzeichnis oder einmalige Terminal-Ausgabe, niemals in URLs oder Logs). `POST /api/v1/auth/session` tauscht dieses gegen ein zeitlich begrenztes Session-Cookie (`HttpOnly`, `SameSite=Strict`) plus `X-Migrate-CSRF`-Header (oder `Authorization: Bearer` fuer die CLI). Alle HTTP- und WebSocket-Endpunkte pruefen Host-Header und Origin.
- **Secrets:** Standardmaessig ausschliesslich im Prozess-RAM mit `Zeroize` beim Drop. Ein Neustart pausiert aktive Jobs und verlangt erneute Eingabe der Zugangsdaten. Optionale lokale Ablage nutzt AES-256-GCM mit Argon2id-Key-Ableitung.
- **TLS:** Validiertes `rustls`-TLS ist Standard. Selbstsignierte Hypervisor-Zertifikate werden nicht pauschal akzeptiert, sondern ausschliesslich ueber explizites SHA-256-Fingerprint-Pinning nach Out-of-Band-Pruefung. Eine Zertifikatsaenderung blockiert die Verbindung.
- **Persistenz (ADR-0003):** SQLite im WAL-Modus speichert Jobs, VM-Zustaende, Events (mit monoton steigender Sequenznummer fuer WebSocket-Reconnects) und Intent-vor-Mutation-Eintraege.

## 6. Verweise

- [Cold-Migration-Datenpfad](DATA-PATH.md)
- [ADR-0001 bis ADR-0004](../adr/ADR-0001-workspace-and-contracts.md)
- [Threat Model](../security/THREAT-MODEL.md)
- [Minimale Berechtigungen](../security/MINIMAL-PERMISSIONS.md)
