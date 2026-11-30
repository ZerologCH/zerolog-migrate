# Test- und Verifikationsmatrix

Stand: 2026-11-30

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
| Cluster-Logik (Placement, HA-Uebersetzung, Cutover, RVTools-HA/DRS) | 250-VM-Determinismus, Regeln, N+1 inkl. Ausfallsimulation, PVE 8 vs 9, exakte LPT-Zahlen, Regelblatt-Parsing | PASS (23/23) | `cargo test -p migrate-core --test cluster_suite` |
| PVE-Cluster/HA-Provider | Quorum, Placement-Nodes, exakte PVE-8-/PVE-9-Payloads, Idempotenz, Konflikt, Verify-Polling, Lock-Retry, UPID-Node, Cross-Node-Import, HA-Nodes-not-ready | PASS (8 + Unit) | `cargo test -p migrate-runner --test pve_cluster_ha` + `--lib` |
| vCenter-Protokoll-Mock | ServiceContent VirtualCenter, Datacenter/Cluster/HA/DRS/Regeln/DVS, Lease-Redirect auf zweiten Host | PASS (4/4) | `cargo test -p migrate-runner --test vcenter_mock` |
| Warm-Migration | Voller Ablauf byte-genau, Fallbacks (CBT, QueryChangedDiskAreas, gesperrtes Delta, Platz), Klonpfad, Snapshot-Cleanup, Resume | PASS (10/10) | `cargo test -p migrate-runner --test warm_migration` |
| Windows-VirtIO-Zwei-Phasen-Aktivierung | PVE-Aufrufreihenfolge, Agent/zeitbasiert, Shutdown-Timeout ohne Hard-Stop, Dummy-Disk-Schutz | PASS (8/8) | `cargo test -p migrate-runner --test windows_virtio_activation` |
| HTTP-Timeouts | Lange Streams ohne Gesamt-Timeout, haengender Stream bricht ab | PASS (2/2) | `cargo test -p migrate-runner --test http_timeouts` |
| Rust-Gates Phase 3 | 129/129 Workspace-Tests, Clippy `-D warnings`, Rustfmt | PASS | `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` |
| Web Phase 3 | Cluster/N+1-, Affinitaet/HA-, Cutover-Schritte, Exporte, 250-VM-Szenario | PASS (29/29 + E2E) | `cd web && npm run lint && npm test && npm run build:offline && npm run build:runner && npm run test:e2e` |
| Real 3-Node-PVE-9.3-Cluster (isoliert) | Discovery, Quorum, Placement live, 4 Cold-Migrationen auf 3 Nodes/3 Storage-Typen (Ceph RBD, ZFS, NFS) mit Boot-Verify | PASS (isolated lab) | Phase-3-Lab (abgebaut) |
| Real HA (PVE 9.3) | HA-Apply + Verify (4 Ressourcen, 2 Regeln), harter Node-Ausfall, Recovery ~2,5 min, negative Affinitaet eingehalten | PASS (isolated lab) | `zerolog-migrate ha-apply` + Lab-Ausfalltest |
| Real ZFS-Replikation | zvol-Import + `pvesr`-Job auf zweiten Node | PASS (isolated lab) | Phase-3-Lab |
| Real Warm-Migration ESXi 8.0.3 -> PVE 9.3 | Laufende VM, Marker alle 3 s, 2 Online-Deltas, Final-Delta, alle 17 Marker auf Ziel, Quelle ohne Snapshots | PASS (isolated lab) | `zerolog-migrate migrate --mode warm --delta-iterations 2` |
| Real vCenter-Lab-Mock vor 2 ESXi 8.0.3 | Discovery HA/DRS/DVS/CBT, Cold-Migration mit Lease-Redirect | PASS (isolated lab, Mock) | `tests/lab/vcenter-mock/vcenter_mock.py` |
| Real Windows Server 2022 Pfad 1 | UEFI + Secure Boot, SATA + e1000e (`emulated_fallback`), 40-GB-Disk, echter Boot auf PVE 9.3 | PASS (isolated lab) | Phase-3-Lab |
| Real Windows Server 2022 Pfad 2 | Vorinstallierte virtio-win-Treiber, Zwei-Phasen-Aktivierung (SATA + Dummy `scsi30`, zeitbasiert ohne Agent), Umstellung `scsi0`/`virtio-scsi-single` + VirtIO-NIC, Dummy entfernt, echter Boot bis Anmeldebildschirm | PASS (isolated lab) | `--plan` mit `guest_adaptation_policy: virtio_preinstalled_drivers` |
| Erweiterte Real-Lab-Ziele (echtes vCenter, ESXi 6.0/6.5/9.0, PVE 6.x, PVE-7/8-HA-Gruppen live, PBS) | | UNVERIFIED | siehe `BLOCKERS.md` |
