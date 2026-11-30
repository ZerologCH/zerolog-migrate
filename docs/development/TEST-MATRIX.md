# Test- und Verifikationsmatrix

Stand: 2026-11-29

Statuswerte: `PASS` (automatisiert nachgewiesen), `PASS (isolated lab)` (im isolierten Live-Lab End-to-End verifiziert), `PENDING` (noch in Umsetzung), `UNVERIFIED` (erfordert externe Lab-Ressource oder Daemon).

| Bereich | Zielnachweis | Status | Befehl / Artefakt |
|---|---|---|---|
| Parser (RVTools XLSX/CSV/VMX) | Synthetische Fixtures, Duplikate, Encodings, BOM, CRLF, Zip-Bomb, Limits, Property-Tests | PASS (19/19) | `cargo test -p migrate-core` (`contract_schema` 1 + `core_suite` 12 + `proptests` 6) |
| Schema & Contract | Roundtrip native/WASM, Migration alter Versionen, Secret-Schutz, TS-Drift | PASS | `cargo test --workspace` + `web/src/types/contract.test.ts` |
| WASM Build & Worker | `wasm-pack build --target web`, keine OS/Net-Deps | PASS (2/2 + Build) | `cargo test -p migrate-wasm` + `wasm-pack build crates/migrate-wasm --target web --out-dir ../../web/src/wasm-pkg` |
| Multi-Version Unit & Protocol Stubs | VMware 6.0–9.0 SOAP/DVS/Templates/monotonic NFC-Progress, PVE 6.x Ticket/CSRF & Legacy-Params, PVE 7.4 `content=iso` Staging + DELETE-Cleanup, PVE 8.1+ `SDN.Use` | PASS (8/8) | `cargo test -p migrate-runner --lib` (3/3) + `cargo test -p migrate-runner --test protocol_stubs` (5/5) |
| Data Path (lokal real `qemu-img`) | Reale VMDK -> qcow2/raw Konvertierung, SHA-256 Integritaet, Untrusted-VMDK-Schutz, Windows-VirtIO-Guard | PASS (7/7) | `cargo test -p migrate-runner --test conversion_and_backup` |
| Backup & Restore | Lokales/NFS-Verzeichnisarchiv mit `manifest.json` + SHA-256, Bitflip-Erkennung, Dual-Restore, Skip-Gate-Replay-Block | PASS (7/7) | `cargo test -p migrate-runner --test conversion_and_backup` |
| Orchestrator, Recovery & Faults | Crash in allen 7 Schreibphasen, Ambiguitaet, 4-Phasen-Rollback, Power-State-Erhalt, Pause/Cancel, DAG-Zyklen, 100/1000 VMs | PASS (7/7) | `cargo test -p migrate-runner --test orchestrator_and_faults` |
| Security Hardening & CLI | Host/DNS-Rebinding, Origin/CSRF, `0600`-Bootstrap, Vault-Argon2id/AES-GCM, Redaktion, WS-Replay, CLI `doctor`/parse/validate | PASS (4/4) | `cargo test -p migrate-runner --test api_and_security` |
| Rust Qualitaets-Gates | 47/47 Workspace-Tests, Clippy strikt (`-D warnings`), Rustfmt, Release-CLI-Binary | PASS (47/47) | `cargo clippy --workspace --all-targets -- -D warnings && cargo fmt --all -- --check && cargo test --workspace && cargo build --release -p migrate-cli` |
| Frontend & Privacy E2E | Offline-Planer (`dist-offline`), Runner-UI (`dist-runner`), GitHub-/MIT-Links (0 Requests beim Laden), Typecheck, Copy-Lint, Vitest, Playwright Zero-Network/Zero-CSP-Audit | PASS (10/10 + E2E) | `cd web && npm run typecheck && npm run lint && npm test && npm run build:offline && npm run build:runner && npm run test:e2e` |
| ZeroLog `/migrate` Route | Statische Auslieferung, 308-Redirect, strikte CSP ohne `unsafe-inline`/`unsafe-eval`, echtes 404 | PASS (10/10) | `node --check server/index.js && node --check server/migrate-route.js && node test/migrate-route.mjs` |
| Lab-Harness Sicherheits-Guards | Abbruch ohne Freigabe sowie bei gesperrtem Storage (`LAB_DENIED_STORAGE_IDS`) in Target-Storage oder Allowlist | PASS | `bash -n tests/lab/run-lab-acceptance.sh` + Negativ-Tests |
| Real ESXi 8.0 U3 <-> PVE 9.3.1 Lab (Linux, LVM-thin) | Isolierte Cold-Migration, TLS-Pinning, Backup-Verify/Dual-Restore, Phased-Rollback, Live-Runner-API, VirtIO-Boot, Quell-VM unveraendert | PASS (isolated lab) | `tests/lab/run-lab-acceptance.sh` (`B-001` Phase 1) |
| Real Multi-Version Matrix (ESXi 6.7 U3 & 7.0 U3 -> PVE 7.4 & 8.4) | Alle 4 Paare (6.7->7.4, 7.0->8.4, 6.7->8.4, 7.0->7.4), Ticket/CSRF & Least-Privilege API-Token + `SDN.Use`, BIOS & UEFI (`ovmf` + `efidisk0`), 1- & 2-Disk inkl. Zweitdisk-Datenmarker, `lvmthin` (`raw`) & `dir` (`qcow2`), `content=iso` & `content=import` Cleanup, Powered-on Fail-Safe, Quell-Integritaet, echter Guest-OS-Boot | PASS (isolated lab, 4/4) | Temporaeres isoliertes Nested-Lab (anschliessend rueckstandsfrei abgebaut), Release-Binary `zerolog-migrate` (`B-001` Phase 2) |
| Docker Image Build & Container Smoke | Reproduzierbarer Multi-Stage-Build (`node:24-slim` -> `rust:1-bookworm` -> `debian:bookworm-slim`), Non-Root UID `10001`, `0600`-Bootstrap, Healthcheck, Session/API/Web-UI | PASS | `docker build -f docker/Dockerfile` + Container-Smoke (`B-003` geloest) |
| Erweiterte Real-Lab-Ziele (vCenter, ESXi 6.0/6.5/9.0, PVE 6.x, ZFS/Ceph/NFS, Windows/`virt-v2v`) | Multi-Host vCenter/DVS, ZFS/Ceph/NFS, PBS, reale Windows-VMs | UNVERIFIED | `tests/lab/run-lab-acceptance.sh` (siehe `BLOCKERS.md` `B-004`) |
