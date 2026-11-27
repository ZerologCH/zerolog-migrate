# ZeroLog Migrate: Entwicklungsstatus

Stand: 2026-11-28

## Meilensteine

| Release | Status | Nachweis | Offene Punkte |
|---|---|---|---|
| M0 | Abgeschlossen (Architektur, Contracts, Threat Model, ADRs) | `schemas/migration-plan.v1.schema.json`, `docs/adr/ADR-0001..0004`, `docs/security/THREAT-MODEL.md` | Realer Lab-Spike gegen ESXi/vCenter und PVE ausstehend (siehe `BLOCKERS.md`) |
| M1 | Abgeschlossen (lokal voll verifiziert) | `migrate-core` (19 Tests + Proptests), `migrate-wasm` (2 Tests + `wasm-pack`), `web/` Offline-Planer (10 Vitest + Playwright Zero-Upload/CSP E2E), `/migrate` Route (10/10 Checks) | Keine lokalen Blocker |
| M2 | Lokal verifiziert (Protokoll-Stubs + reales `qemu-img`) | `migrate-runner` VMware SOAP/HTTP-NFC-Lease & PVE-REST-Provider, reales `qemu-img` (`qcow2`/`raw`), `protocol_stubs` (2/2), `conversion_and_backup` (7/7), `migrate-cli` Build & Smoke-Test | Realer ESXi/vCenter-zu-PVE-Lab-Test (`B-001`) und `virt-v2v`/Windows-VirtIO (`B-004`) bleiben `unverified` |
| M3 | Lokal verifiziert (Fault-Injection, Backup/Restore, Phased Rollback, DAG) | `orchestrator_and_faults` (7/7: Multi-VM DAG, 100/1000 VMs, Backup-Bitflip/Restore, Skip-Gate, Crash-Reconciliation ueber 7 Schreibphasen, 4-Phasen-Rollback, Pause/Cancel) | Realer Lab-Restore- und Windows-Guest-Lauf ausstehend (`B-001`, `B-004`) |
| M4 | Lokal verifiziert (MIT-Lizenz, Security-Haertung, Docs, Runbooks, Docker-Definitionen, Lab-Harness) | `LICENSE` (`MIT`), `api_and_security` (4/4: Host/Origin/CSRF/Bearer/0600-Bootstrap/Redaktion/WS-Replay), `cargo clippy -- -D warnings`, `cargo fmt --check`, `tests/lab/run-lab-acceptance.sh` Negativ-Guards, Runbooks/Docs/Docker-Dateien | `docker build` auf Host mit Docker-Daemon ausstehend (`B-003`) |
| M5 | Nicht begonnen (separat freizugeben) | Architektur-Grenzen dokumentiert (`appliance/README.md`, Warm-Migration explizit deaktiviert) | Separate Freigabe fuer VDDK/CBT und Appliance noetig |

## Pakete

| Paket | Status | Verantwortungsbereich |
|---|---|---|
| A0 Lead | Abgeschlossen | Repo-Audit, ADRs, Schema, Integration, Reviews, Vollpruefung |
| A1 Core/WASM | Abgeschlossen (PASS) | `crates/migrate-core`, `crates/migrate-wasm`, `tests/fixtures` |
| A2/A3 Providers/Transport/Conversion | Abgeschlossen (PASS lokal) | `crates/migrate-runner/src/{providers,transport,conversion}` |
| A4/A5 Orchestrator/State/Backup/API/CLI | Abgeschlossen (PASS lokal) | `crates/migrate-runner/src/{state,security,backup,orchestrator,api}`, `crates/migrate-cli` |
| A6 Frontend | Abgeschlossen (PASS) | `web/` (`dist-offline` + `dist-runner`), Integration `/migrate` |
| A7/A8 Security/QA/Release/Docs | Abgeschlossen (PASS lokal) | Threat Model, Security-Tests, Docker-Dateien, Runbooks, Lab-Harness, E2E |
