# ZeroLog Migrate: Entwicklungsstatus

Stand: 2026-11-29

## Meilensteine

| Release | Status | Nachweis | Offene Punkte |
|---|---|---|---|
| M0 | Abgeschlossen (Design + reale Multi-Version-Lab-Spikes verifiziert) | `schemas/migration-plan.v1.schema.json`, `docs/adr/ADR-0001..0004`, `docs/security/THREAT-MODEL.md`, reale Live-Discovery & Migrationen ESXi 6.7/7.0/8.0 -> PVE 7.4/8.4/9.3.1 (`B-001` geloest) | Reale vCenter-, ESXi-6.0/6.5/9.0- und PVE-6.x-Laeufe separat `unverified` |
| M1 | Abgeschlossen (lokal voll verifiziert) | `migrate-core` (19 Tests + Proptests), `migrate-wasm` (2 Tests + `wasm-pack`), `web/` Offline-Planer (10 Vitest + Playwright Zero-Upload/CSP E2E inkl. klickbarer GitHub-/MIT-Links), `/migrate` Route (10/10 Checks) | Keine lokalen Blocker |
| M2 | Real im isolierten Multi-Version-Lab verifiziert (ESXi 6.7/7.0/8.0 -> PVE 7.4/8.4/9.3.1) | `migrate-runner` VMware SOAP/`HttpNfcLease` (6.0–9.0, monotoner Multi-Disk-Progress) & PVE-REST-Provider (6.x–9.x, Ticket/CSRF & API-Token inkl. `SDN.Use`, `content=iso`/`content=import` + Cleanup), reales `qemu-img`, 47/47 Rust-Tests, 5/5 reale Lab-Migrationen (BIOS, UEFI, 2-Disk, `lvmthin`, `dir`, echter Guest-Boot) | `virt-v2v`/Windows-VirtIO (`B-004`) sowie vCenter/PVE-6.x/NFS/ZFS/Ceph separat `unverified` |
| M3 | Real im isolierten Lab verifiziert (Backup/Restore, Rollback, Lock, Fail-Safe; Linux) | `orchestrator_and_faults` (7/7) + reale Lab-Laeufe: SHA-256-Backup-Verify, Dual-Mode-Restore (`neutral_vmware` + `proxmox_staging`), Phased Rollback (`--rollback-after-verify`), Per-VM-Lock, Powered-on Fail-Safe ohne VMware Tools, Quell-VM unveraendert | Reale Windows-Guest-Abnahme (`B-004`) weiterhin `unverified` |
| M4 | Verifiziert (MIT-Lizenz, Security, Docs, Runbooks, realer Docker-Build + Smoke-Test, Lab-Harness) | `LICENSE` (`MIT`), `api_and_security` (4/4), Live-Runner HTTP-API-Check, PVE 8.1+ `SDN.Use`-Preflight, realer Multi-Stage-`docker build` + Non-Root-Container-Smoke-Test (`B-003` geloest), `cargo clippy -- -D warnings`, `cargo fmt --check`, Web-UI GitHub-/MIT-Links (0 Requests beim Laden) | Digest-Pinning der Base-Images vor formellem Release-Tag |
| M5 | Nicht begonnen (separat freizugeben) | Architektur-Grenzen dokumentiert (`appliance/README.md`, Warm-Migration explizit deaktiviert) | Separate Freigabe fuer VDDK/CBT und Appliance noetig |

## Pakete

| Paket | Status | Verantwortungsbereich |
|---|---|---|
| A0 Lead | Abgeschlossen | Repo-Audit, ADRs, Schema, Integration, Reviews, Vollpruefung |
| A1 Core/WASM | Abgeschlossen (PASS) | `crates/migrate-core`, `crates/migrate-wasm`, `tests/fixtures` |
| A2/A3 Providers/Transport/Conversion | Abgeschlossen (PASS real Multi-Version Lab ESXi 6.7/7.0/8.0 -> PVE 7.4/8.4/9.3.1) | `crates/migrate-runner/src/{providers,transport,conversion}` |
| A4/A5 Orchestrator/State/Backup/API/CLI | Abgeschlossen (PASS real Lab + Live-API) | `crates/migrate-runner/src/{state,security,backup,orchestrator,api}`, `crates/migrate-cli` |
| A6 Frontend | Abgeschlossen (PASS) | `web/` (`dist-offline` + `dist-runner`), GitHub-/MIT-Links, Integration `/migrate` |
| A7/A8 Security/QA/Release/Docs | Abgeschlossen (PASS real Lab + Docker-Smoke) | Threat Model, Security-Tests, Docker-Build/Smoke, Runbooks, Lab-Harness, E2E |
