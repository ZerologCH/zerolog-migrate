# Test- und Verifikationsmatrix

Stand: 2026-11-28

Statuswerte: `PASS` (automatisiert nachgewiesen), `PENDING` (noch in Umsetzung), `UNVERIFIED` (erfordert externe Lab-Ressource oder Daemon).

| Bereich | Zielnachweis | Status | Befehl / Artefakt |
|---|---|---|---|
| Parser (RVTools XLSX/CSV/VMX) | Synthetische Fixtures, Duplikate, Encodings, BOM, CRLF, Zip-Bomb, Limits, Property-Tests | PASS (19/19) | `cargo test -p migrate-core` (`contract_schema` 1 + `core_suite` 12 + `proptests` 6) |
| Schema & Contract | Roundtrip native/WASM, Migration alter Versionen, Secret-Schutz, TS-Drift | PASS | `cargo test --workspace` + `web/src/types/contract.test.ts` |
| WASM Build & Worker | `wasm-pack build --target web`, keine OS/Net-Deps | PASS (2/2 + Build) | `cargo test -p migrate-wasm` + `wasm-pack build crates/migrate-wasm --target web --out-dir ../../web/src/wasm-pkg` |
| Discovery & Protocol Stubs | vCenter/ESXi SOAP + HTTP NFC Lease, PVE REST API, TLS/Auth/ESXi-Free/SSRF/VMID-Schutz | PASS (2/2) | `cargo test -p migrate-runner --test protocol_stubs` |
| Data Path (lokal real `qemu-img`) | Reale VMDK -> qcow2/raw Konvertierung, SHA-256 Integritaet, Untrusted-VMDK-Schutz, Windows-VirtIO-Guard | PASS (7/7) | `cargo test -p migrate-runner --test conversion_and_backup` |
| Backup & Restore | Lokales/NFS-Verzeichnisarchiv mit `manifest.json` + SHA-256, Bitflip-Erkennung, Dual-Restore, Skip-Gate-Replay-Block | PASS (7/7) | `cargo test -p migrate-runner --test conversion_and_backup` |
| Orchestrator, Recovery & Faults | Crash in allen 7 Schreibphasen, Ambiguitaet, 4-Phasen-Rollback, Power-State-Erhalt, Pause/Cancel, DAG-Zyklen, 100/1000 VMs | PASS (7/7) | `cargo test -p migrate-runner --test orchestrator_and_faults` |
| Security Hardening & CLI | Host/DNS-Rebinding, Origin/CSRF, `0600`-Bootstrap, Vault-Argon2id/AES-GCM, Redaktion, WS-Replay, CLI `doctor`/parse/validate | PASS (4/4) | `cargo test -p migrate-runner --test api_and_security` |
| Rust Qualitaets-Gates | Clippy strikt (`-D warnings`), Rustfmt, CLI-Binary | PASS | `cargo clippy --workspace --all-targets -- -D warnings && cargo fmt --all -- --check && cargo build -p migrate-cli` |
| Frontend & Privacy E2E | Offline-Planer (`dist-offline`), Runner-UI (`dist-runner`), Typecheck, Copy-Lint, Vitest, Playwright Zero-Network/Zero-CSP-Audit | PASS (10/10 + E2E) | `cd web && npm run typecheck && npm run lint && npm test && npm run build:offline && npm run build:runner && npm run test:e2e` |
| ZeroLog `/migrate` Route | Statische Auslieferung, 308-Redirect, strikte CSP ohne `unsafe-inline`/`unsafe-eval`, echtes 404 | PASS (10/10) | `node --check server/index.js && node --check server/migrate-route.js && node test/migrate-route.mjs` |
| Lab-Harness Sicherheits-Guards | Abbruch ohne Freigabe sowie bei gesperrtem Storage (`LAB_DENIED_STORAGE_IDS`) in Target-Storage oder Allowlist | PASS | `bash -n tests/lab/run-lab-acceptance.sh` + Negativ-Tests |
| Real ESXi/vCenter <-> PVE Lab | Echte Linux-/Windows-VMs, Directory/NFS/LVM-thin/ZFS/Ceph, PBS, `virt-v2v` | UNVERIFIED | `tests/lab/run-lab-acceptance.sh` (erfordert freigegebenes Lab, siehe `BLOCKERS.md`) |
| Docker Image Build | Reproduzierbarer Multi-Stage-Build, Non-Root | UNVERIFIED | `docker/Dockerfile` (kein Docker-Daemon in Build-Umgebung, siehe `BLOCKERS.md`) |
