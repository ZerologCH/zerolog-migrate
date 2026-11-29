# ZeroLog Migrate: Entwicklungsstatus

Stand: 2026-11-29

## Meilensteine

| Release | Status | Nachweis | Offene Punkte |
|---|---|---|---|
| M0 | Abgeschlossen (Design + realer Lab-Spike verifiziert) | `schemas/migration-plan.v1.schema.json`, `docs/adr/ADR-0001..0004`, `docs/security/THREAT-MODEL.md`, realer ESXi-8.0-U3-zu-PVE-9.3-Discovery-/Export-/Import-Spike (`B-001` geloest) | Zusaetzliche Matrix-Kombinationen (vCenter, ESXi 7.0, PVE 8.x) separat `unverified` |
| M1 | Abgeschlossen (lokal voll verifiziert) | `migrate-core` (19 Tests + Proptests), `migrate-wasm` (2 Tests + `wasm-pack`), `web/` Offline-Planer (10 Vitest + Playwright Zero-Upload/CSP E2E), `/migrate` Route (10/10 Checks) | Keine lokalen Blocker |
| M2 | Real im isolierten Lab verifiziert (ESXi 8.0 U3 -> PVE 9.3, Linux) | `migrate-runner` VMware SOAP/`HttpNfcLease` + PVE-REST-Import (`content=import` + `import-from=`) + SHA-256-TLS-Pinning, `tests/lab/run-lab-acceptance.sh` End-to-End bestanden, migrierte Linux-VM via VirtIO gebootet, `protocol_stubs` (2/2), `conversion_and_backup` (7/7), `migrate-cli` Live-Kommandos | `virt-v2v`/Windows-VirtIO (`B-004`) sowie vCenter/PVE-8.x/NFS/ZFS/Ceph bleiben `unverified` |
| M3 | Real im isolierten Lab verifiziert (Backup/Restore, Rollback, Lock; Linux) | `orchestrator_and_faults` (7/7) + realer Lab-Lauf: `backup verify`, Dual-Mode-Restore (`neutral_vmware` + `proxmox_staging`), Phased Rollback (`--rollback-after-verify`), Per-VM-Lock (`MIG-ORCH-LOCK-CONFLICT`), Quell-VM unveraendert | Reale Windows-Guest-Abnahme (`B-004`) weiterhin `unverified` |
| M4 | Verifiziert (MIT-Lizenz, Security, Docs, Runbooks, realer Docker-Build + Smoke-Test, Lab-Harness) | `LICENSE` (`MIT`), `api_and_security` (4/4), Live-Runner HTTP-API-Check, realer Multi-Stage-`docker build` + Non-Root-Container-Smoke-Test (`B-003` geloest), `cargo clippy -- -D warnings`, `cargo fmt --check`, `tests/lab/run-lab-acceptance.sh` | Digest-Pinning der Base-Images vor formellem Release-Tag |
| M5 | Nicht begonnen (separat freizugeben) | Architektur-Grenzen dokumentiert (`appliance/README.md`, Warm-Migration explizit deaktiviert) | Separate Freigabe fuer VDDK/CBT und Appliance noetig |

## Pakete

| Paket | Status | Verantwortungsbereich |
|---|---|---|
| A0 Lead | Abgeschlossen | Repo-Audit, ADRs, Schema, Integration, Reviews, Vollpruefung |
| A1 Core/WASM | Abgeschlossen (PASS) | `crates/migrate-core`, `crates/migrate-wasm`, `tests/fixtures` |
| A2/A3 Providers/Transport/Conversion | Abgeschlossen (PASS real Lab ESXi 8.0 U3 -> PVE 9.3) | `crates/migrate-runner/src/{providers,transport,conversion}` |
| A4/A5 Orchestrator/State/Backup/API/CLI | Abgeschlossen (PASS real Lab + Live-API) | `crates/migrate-runner/src/{state,security,backup,orchestrator,api}`, `crates/migrate-cli` |
| A6 Frontend | Abgeschlossen (PASS) | `web/` (`dist-offline` + `dist-runner`), Integration `/migrate` |
| A7/A8 Security/QA/Release/Docs | Abgeschlossen (PASS real Lab + Docker-Smoke) | Threat Model, Security-Tests, Docker-Build/Smoke, Runbooks, Lab-Harness, E2E |
