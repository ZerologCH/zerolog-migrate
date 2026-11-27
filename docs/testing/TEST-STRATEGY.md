# Teststrategie und Performance-Baseline: ZeroLog Migrate

Stand: 2026-11-27

Dieses Dokument definiert alle Teststufen, Ausfuehrungsbefehle und Abnahmekriterien fuer ZeroLog Migrate. Es werden keine synthetischen oder geschaetzten Messwerte als reale Lab-Ergebnisse ausgegeben.

## 1. Testpyramide und Testkategorien

| Stufe | Ziel | Abhaengigkeiten | Befehl |
|---|---|---|---|
| 1. Unit-Tests | Parser (RVTools XLSX/CSV, VMX), Mapping, Validator, Generatoren, Diagnosecodes, Redaktion | Keine externen Dienste | `cargo test -p migrate-core` |
| 2. Property-Tests | Fuzzing/Invarianten fuer Parser-Limits, kanonischen `plan_digest`, DAG-Zykluspruefung, CSV-Neutralisierung | `proptest` | `cargo test -p migrate-core -- --nocapture prop_` |
| 3. Contract-Tests | 1:1-Paritaet `schemas/migration-plan.v1.schema.json` <-> Rust <-> TypeScript (`web/src/types/plan.ts`), Native/WASM-Paritaet, Secret-Ausschluss | Rust + Node/TS | `cargo test --test '*contract*'` und `(cd web && npm test)` |
| 4. Protokoll-Stub & `qemu-img` Integration | vSphere SOAP + `HttpNfcLease`, PVE REST + UPID, reale lokale `qemu-img`-Konvertierung (`vmdk` -> `qcow2`/`raw`), Untrusted-VMDK-Schutz, Backup/Restore-Zyklus | Lokales `qemu-utils` (`qemu-img`) | `cargo test -p migrate-runner` |
| 5. Security-Tests | Path Traversal, Symlink/Backing-File-Block, SSRF/Redirect-Block, DNS-Rebinding (Host/Origin), CSRF, WS-Auth, Command-Injection-Abwehr, Log-Redaktion, Skip-Gate-Replay, Storage-Allowlist/Denylist | Keine externen Dienste | `cargo test -p migrate-runner security` |
| 6. Fault-Injection-Tests | Abbruch/Crash in jeder Schreibphase (`SHUTDOWN`, `EXPORT`, `BACKUP`, `CONVERT`, `CREATE_TARGET`, `IMPORT_DISKS`, `CUTOVER`), Lease-Ablauf, PVE-Timeout, fremde VMID, Phased-Rollback-Sperre (`MIG-ROLLBACK-PROD-BLOCKED`) | Keine externen Dienste | `cargo test -p migrate-runner orchestrator` / `cargo test --test '*fault*'` |
| 7. Frontend & Privacy-E2E | Offline-Planer-Workflow, Runner-UI, Light/Dark-Mode, **Zero-Upload-Netzwerkaudit (0 externe Requests nach Initial-Load)** | Node.js + Playwright | `(cd web && npm run test:e2e)` |
| 8. Skalentests (1 / 100 / 1000 VMs) | Synthetische RVTools-Fixtures mit 1, 100 und 1000 VMs: Parse-Zeit, Speicherbedarf, Validierungszeit, UI-Reaktionszeit | Synthetische Fixtures (`tests/fixtures`) | `cargo test --release -p migrate-core scale` |
| 9. Realer Lab-Akzeptanztest | Isolierte ESXi/vCenter-zu-Proxmox-VE-Cold-Migration gegen echte Hypervisoren | Freigegebenes Lab, explizite Allowlist und Denylist | `./tests/lab/run-lab-acceptance.sh` |

## 2. Konkrete Ausfuehrungsbefehle

### 2.1 Vollstaendiger lokaler Qualitaetslauf (ohne externes Lab)

```bash
# 1. Formatierung und Lints
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# 2. Alle Rust-Tests (Unit, Property, Contract, Integration, Security, Faults)
cargo test --workspace

# 3. WASM-Build-Pruefung (keine OS/Net-Abhaengigkeiten in migrate-core)
wasm-pack build crates/migrate-wasm --target web

# 4. Frontend Unit-, Contract- und Playwright-Privacy-E2E-Tests
cd web
npm ci
npm run build
npm test
npm run test:e2e
```

### 2.2 Gezielte Testgruppen

```bash
# Konvertierung mit realem lokalem qemu-img (inkl. Untrusted-VMDK-Schutz)
cargo test -p migrate-runner conversion

# Backup, SHA-256-Verify, Restore und Skip-Gate
cargo test -p migrate-runner backup

# Orchestrator, SQLite-Intent-Reconciliation und Phased Rollback
cargo test -p migrate-runner orchestrator

# Security-Hardening (SSRF, CSRF, DNS-Rebinding, Redaktion, Storage-Policy)
cargo test -p migrate-runner security
```

## 3. Pflicht-Abnahmekriterien fuer den Privacy-E2E-Test (`zerolog.ch/migrate`)

Der Playwright-Test fuer den Offline-Planer muss fuer jeden Build nachweisen:
1. Alle statischen Assets (HTML, JS, CSS, WASM, lokale Fonts/Icons) werden ausschliesslich von `self` geladen.
2. Nach dem Initial-Load werden ein RVTools-Import, Mapping-Aenderungen, Validierung und Plan-Export ausgefuehrt.
3. Waehrend dieser gesamten Benutzersitzung zaehlt der Playwright-Request-Interceptor exakt **0** ausgehende HTTP/HTTPS/WebSocket/Beacon-Anfragen (weder an `self` noch an Drittdomains).
4. Die ausgelieferte CSP entspricht exakt ADR-0004 (`default-src 'none'`, kein `unsafe-inline` fuer Skripte, kein externer Host).

## 4. Skalentest-Szenarien (1 / 100 / 1000 VMs)

Die Skalentests pruefen deterministische Performance und Speicherstabilitaet anhand reproduzierbarer synthetischer RVTools-Fixtures:
- **Szenario S1 (1 VM, 2 Disks):** Basis-Korrektheit, schneller Roundtrip.
- **Szenario S100 (100 VMs, gemischte Linux/Windows-Profile, mehrere Datastores und Portgroups):** Typische KMU-Umgebung.
- **Szenario S1000 (1000 VMs, komplexe Multi-Disk-Profile und Abhaengigkeiten):** Obere Zielgroesse fuer Plan-Validierung, Digest-Berechnung und Tabellen-Rendering im Offline-Planer ohne Browser-Freeze.

## 5. Performance-Baseline-Vorlage (Messwerte erst nach realem Testlauf eintragen)

Alle folgenden Messfelder sind bewusst als `UNMEASURED` markiert, bis reproduzierbare Messlaeufe auf definierter Hardware bzw. im freigegebenen Lab protokolliert wurden.

### 5.1 Planer- und Core-Skalenmessungen (synthetisch, lokal messbar)

| Szenario | Test-Hardware / Commit | Parse-Dauer (ms) | Validierungs-Dauer (ms) | Peak RAM (MB) | Plan-JSON-Groesse (KB) | Status |
|---|---|---|---|---|---|---|
| S1 (1 VM) | `TBD` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `PENDING` |
| S100 (100 VMs) | `TBD` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `PENDING` |
| S1000 (1000 VMs) | `TBD` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `PENDING` |

### 5.2 Cold-Migration-Datenpfad (reales Lab, `tests/lab/run-lab-acceptance.sh`)

| Testfall (Guest / Disk-Groesse / Ziel-Storage) | Gesamtlaufzeit (s) | Peak RAM Runner (MB) | Peak Staging-Disk (GB) | Export-Durchsatz (MB/s) | Konvertierungs-Durchsatz (MB/s) | Import-Durchsatz (MB/s) | Cutover-Downtime (s) | Status |
|---|---|---|---|---|---|---|---|---|
| Linux (Ubuntu/Debian), 20 GB Disk, Directory/NFS | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNVERIFIED` |
| Linux (RHEL-kompatibel), 40 GB Disk, ZFS / LVM-thin | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNVERIFIED` |
| Windows Server 2022, 60 GB Disk (2 Disks), ZFS / Ceph RBD | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNVERIFIED` |
| Backup-Write + SHA-256-Verify + Voll-Restore | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `N/A` | `UNVERIFIED` |

Hinweis zur Erfassung: Bei jedem eingetragenen Messwert muessen Datum, Git-Commit-SHA, ESXi/vCenter-Build, PVE-Version, Netzwerkgeschwindigkeit (1/10 GbE), Bandbreitenlimit (`bandwidth_limit_mbps`) und Storage-Typ protokolliert werden.
