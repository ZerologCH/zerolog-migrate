# ZeroLog Migrate

ZeroLog Migrate plans and executes VMware ESXi-to-Proxmox VE migrations through two strictly separated runtimes that share the same deterministic Rust core (`migrate-core`) and canonical plan schema (`schemas/migration-plan.v1.schema.json`):

1. **Offline Planner ([zerolog.ch/migrate](https://zerolog.ch/migrate/)):** Client-side web application (TypeScript + WebAssembly in a Web Worker) for RVTools XLSX/CSV and VMX import, validation, target mapping, N+1 cluster placement, wave planning, and plan export. Zero server uploads, zero telemetry, zero third-party CDNs.
2. **Local Runner (`zerolog-migrate`):** Standalone Rust service and CLI for local VMware ESXi/vCenter-to-Proxmox VE cold and CBT warm migrations without proprietary VDDK, featuring a SQLite WAL journal, intent-before-mutation state machine, SHA-256 verified backups, crash reconciliation, and phased rollback.

ZeroLog Migrate has no runtime dependency on ZeroLog servers, no cloud requirement, no account login, and no paid feature gates.

- **Live Offline Planner:** https://zerolog.ch/migrate/
- **Support Matrix & Known Limits:** [docs/compatibility/SUPPORT-MATRIX.md](docs/compatibility/SUPPORT-MATRIX.md)
- **License:** [MIT License](LICENSE)

## Project Status (Milestones M0 to M6)

Only combinations marked `verified (lab)` in [SUPPORT-MATRIX.md](docs/compatibility/SUPPORT-MATRIX.md) have been tested against live hypervisors. Real isolated lab runs verified the multi-version matrix **VMware ESXi 6.7 U3, 7.0 U3, and 8.0 U3 -> Proxmox VE 7.4, 8.4, and 9.3.1** (BIOS and UEFI, 1- and 2-disk VMs, `lvmthin`/`raw` and `dir`/`qcow2`, Ticket/CSRF and least-privilege API token including `SDN.Use`, backup/dual-restore, phased rollback, live runner API, real guest OS boot, and multi-stage Docker builds).

Milestones M5 and M6 additionally verified a 3-node Proxmox VE 9.3 cluster with NFS, ZFS (+ `pvesr` replication), and Ceph RBD, Proxmox HA with an actual node outage, N+1 placement, CBT warm migration without VDDK (ESXi 8.0.3 -> PVE 9.3), and Windows Server 2022 (UEFI + Secure Boot, both emulated SATA/e1000e fallback and pre-installed VirtIO paths) in the isolated lab. Live vCenter (only lab mock tested), ESXi 6.0/6.5/9.0, PVE 6.x, PVE 7/8 HA groups, and `virt-v2v` remain explicitly `unverified` (see [SUPPORT-MATRIX.md](docs/compatibility/SUPPORT-MATRIX.md) and [BLOCKERS.md](docs/development/BLOCKERS.md)).

| Milestone | Scope | Status | Verification Evidence |
|---|---|---|---|
| M0 | Architecture, ADRs, plan schema v1, threat model, live spikes | Complete | Architecture plus live multi-version lab spikes (ESXi 6.7/7.0/8.0 -> PVE 7.4/8.4/9.3.1) |
| M1 | `migrate-core`, `migrate-wasm`, offline planner, zero-upload Playwright suite | Complete | Unit, contract, property, and privacy E2E tests passing (0 outbound requests on load) |
| M2 | Local runner, VMware SOAP/NFC (6.0-9.0), `qemu-img`, PVE import (6.x-9.x) | Verified (isolated lab) | Rust workspace suite plus live migrations ESXi 6.7/7.0/8.0 -> PVE 7.4/8.4/9.3.1; NFS/ZFS/Ceph RBD verified in 3-node cluster; real vCenter/PVE 6.x `unverified` |
| M3 | Backup/restore, skip-gate, crash reconciliation, phased rollback, multi-VM DAG | Verified (isolated lab) | Fault-injection/fake E2E plus live lab runs (SHA-256 backup verify, dual-restore, phased rollback, per-VM lock, powered-on fail-safe); Windows Server 2022 emulated fallback and pre-installed VirtIO paths verified, `virt-v2v` `unverified` |
| M4 | MIT license, Docker packaging, runbooks, security hardening, release checklist | Verified | Security/CLI tests passing, PVE 8.1+ `SDN.Use` preflight, multi-stage `docker build` + non-root smoke test verified |
| M5 | Warm migration (CBT + snapshots, no VDDK) | Verified (isolated lab, ESXi 8.0.3 -> PVE 9.3) | Pre-copy, online deltas, final delta, standalone ESXi clone path, automatic cold fallback; VDDK is never bundled; Packer appliance still open |
| M6 | Enterprise cluster: N+1 placement, HA/DRS -> PVE HA, waves/cutover, multi-node, shared storage | Verified (isolated lab) | See [ENTERPRISE-CLUSTER.md](docs/operations/ENTERPRISE-CLUSTER.md); real vCenter and PVE 7/8 HA groups remain `unverified` |

**Important:** Run your own isolated lab validation before migrating production workloads, especially for any combination listed as `unverified`.

## Architecture Overview

```text
zerolog-migrate/
  crates/
    migrate-core/     # Deterministic core (schema, parsers, mapping, placement, validator; WASM-ready)
    migrate-wasm/     # wasm-bindgen adapter for the browser Web Worker
    migrate-runner/   # Local runner (Axum, SQLite WAL, VMware/PVE providers, transport, backup, orchestrator)
    migrate-cli/      # CLI and runner binary (`zerolog-migrate`)
  schemas/            # Canonical JSON schema (`migration-plan.v1.schema.json`)
  web/                # Offline planner and runner UI (Vite/TypeScript)
  docker/             # Multi-stage Dockerfile and unprivileged Compose template
  appliance/          # Scope and requirements for future M5 appliance
  tests/              # Fixtures, contract, integration, fault, E2E, and gated lab tests
  docs/               # ADRs, architecture, compatibility, security, operations, testing
```

Design guarantees:

- Separated provider traits (`SourceInventory`, `SourceControl`, `SourceExport`, `TargetInventory`, `TargetProvisioning`, `BackupBackend`, `Converter`; ADR-0001). Source interfaces expose no VM delete, unregister, or disk-removal operations (cutover power-off and warm-migration snapshot lifecycle operations are scoped explicitly under `SourceControl`).
- No silent root SSH fallback. Target imports use the Proxmox VE API or explicitly configured, documented staging paths.
- Hardened defaults: binds to `127.0.0.1:8080` outside Docker, `0600` bootstrap token file, `HttpOnly`/`SameSite=Strict` session cookies with CSRF header, Host/Origin checks against DNS rebinding, and `rustls` TLS validation (self-signed certificates require explicit SHA-256 fingerprint pinning).
- No secrets in migration plans. Credentials stay in process RAM (`Zeroize`) or optional AES-256-GCM/Argon2id encrypted credential files.

See [docs/architecture/OVERVIEW.md](docs/architecture/OVERVIEW.md) and [docs/architecture/DATA-PATH.md](docs/architecture/DATA-PATH.md) for full details.

## Build and Test

Local development prerequisites (Linux x86_64):

- Rust toolchain (`rust-version = "1.82"` or newer)
- `qemu-utils` (`qemu-img`) for local conversion and integration tests
- `wasm-pack` for building the WebAssembly module
- Node.js 24 LTS and `npm` for the web frontend and Playwright E2E tests

### Rust Workspace

```bash
# Run unit, contract, integration, and security tests
cargo test --workspace

# Check formatting and clippy lints
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# Build the release binary (target/release/zerolog-migrate)
cargo build --release -p migrate-cli
```

### WebAssembly Module and Web Frontend

```bash
# Build the WASM module for the browser Web Worker
wasm-pack build crates/migrate-wasm --target web --out-dir ../../web/src/wasm-pkg

# Install dependencies, build offline and runner bundles, and run web tests
cd web
npm ci
npm run build:offline
npm run build:runner
npm test
```

### Gated Lab Acceptance Tests

Live tests against isolated ESXi/vCenter and Proxmox VE hardware run exclusively via [tests/lab/run-lab-acceptance.sh](tests/lab/run-lab-acceptance.sh) with explicit opt-in variables, storage allowlists, and storage denylists (including mountpoint and `realpath` verification before any write).

## Docker Usage (Local Runner)

Build the unprivileged multi-stage image locally from source (no pre-built image is currently published to a public container registry) and run it bound strictly to host loopback (`127.0.0.1:8080`):

```bash
docker build -f docker/Dockerfile -t zerolog-migrate-runner:local .

docker run --rm \
  -p 127.0.0.1:8080:8080 \
  -v migrate-data:/data \
  zerolog-migrate-runner:local
```

For staging/backup volume mounts and hardened container flags (`--read-only`, `--cap-drop=ALL`, `no-new-privileges`), see [docker/docker-compose.example.yml](docker/docker-compose.example.yml) and [docs/operations/INSTALL.md](docs/operations/INSTALL.md).

Container notes:

- Inside the container, the runner listens on `0.0.0.0:8080`; on the host, publish only `127.0.0.1:8080:8080` by default.
- Runs as non-root user `migrate` (UID `10001`), without `--privileged` and without bundled VDDK libraries.
- The reproducible multi-stage Docker build (`docker/Dockerfile`) and non-root smoke test are verified.

## Documentation

Note: Detailed design documents under `docs/` are currently authored in German and serve as the canonical technical specifications.

### Architecture and Decisions
- [Architecture Overview](docs/architecture/OVERVIEW.md)
- [Cold Migration Data Path and State Machine](docs/architecture/DATA-PATH.md)
- [ADR-0001: Workspace Structure, Type Contracts, and Provider Interfaces](docs/adr/ADR-0001-workspace-and-contracts.md)
- [ADR-0002: Cold Migration Transport, Export, and Import Strategy](docs/adr/ADR-0002-cold-migration-transport.md)
- [ADR-0003: State Machine, SQLite Journal, and Reconciliation](docs/adr/ADR-0003-state-machine-and-sqlite.md)
- [ADR-0004: Security, Authentication, and Data Protection Model](docs/adr/ADR-0004-security-and-auth-model.md)
- [Canonical Plan Schema v1](schemas/migration-plan.v1.schema.json)

### Compatibility and Security
- [Support Matrix (Verified vs. Unverified Targets)](docs/compatibility/SUPPORT-MATRIX.md)
- [Threat Model](docs/security/THREAT-MODEL.md)
- [Minimal Permissions (VMware, Proxmox VE, Firewall)](docs/security/MINIMAL-PERMISSIONS.md)
- [License, Third-Party Dependencies, and SBOM](docs/security/LICENSE-AND-SBOM.md)
- [Security Policy](SECURITY.md)

### Operations and Testing
- [Installation and Operations Guide](docs/operations/INSTALL.md)
- [Backup and Restore Runbook](docs/operations/BACKUP-RESTORE-RUNBOOK.md)
- [Crash Recovery and Rollback Runbook](docs/operations/RECOVERY-ROLLBACK-RUNBOOK.md)
- [Enterprise Cluster: N+1 Placement, HA/DRS, Waves, Warm Migration](docs/operations/ENTERPRISE-CLUSTER.md)
- [Release Checklist](docs/operations/RELEASE-CHECKLIST.md)
- [vCenter Lab Mock](tests/lab/vcenter-mock/README.md)
- [Test Strategy and Performance Baseline Template](docs/testing/TEST-STRATEGY.md)
- [Appliance Boundary (M5)](appliance/README.md)

### Development Status
- [Development Status](docs/development/STATUS.md)
- [Architecture and Product Decisions](docs/development/DECISIONS.md)
- [Blockers and External Dependencies](docs/development/BLOCKERS.md)
- [Test and Verification Matrix](docs/development/TEST-MATRIX.md)

## License and Contributing

- **License:** [MIT License](LICENSE)
- **Changelog:** [CHANGELOG.md](CHANGELOG.md)
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md)

## Related ZeroLog Projects

ZeroLog Migrate is part of [ZeroLog Public Good](https://zerolog.ch/public-good). Related public repositories from [ZerologCH](https://github.com/ZerologCH):

- [monitoring-converter](https://github.com/ZerologCH/monitoring-converter) (MIT) - Local-first Rust/WASM monitoring and alerting converter across 11 platforms (PRTG, Zabbix, Prometheus, Alertmanager, Checkmk, Nagios, Icinga 2, Grafana Alerting, LibreNMS, SolarWinds Orion, Datadog Monitors).
- [proxy-converter](https://github.com/ZerologCH/proxy-converter) (MIT) - Local-first Rust/WASM reverse proxy and Kubernetes Ingress/Gateway API converter across 12 platforms.
- [pipeline-converter](https://github.com/ZerologCH/pipeline-converter) (MIT) - Local-first Rust/WASM CI/CD pipeline converter across 12 platforms with SARIF and DAG audit.
- [policy-converter](https://github.com/ZerologCH/policy-converter) (MIT) - Local-first Rust/WASM Windows GPO to Microsoft Intune and PowerShell DSC converter.
- [zal](https://github.com/ZerologCH/zal) (BSL 1.1 source-available, converts to Apache 2.0 after 4 years) - Statically typed agent workflow language, IR, VM, and Cranelift backend with capabilities and budgets.
- [native-music-player](https://github.com/ZerologCH/native-music-player) (MIT) - Native Rust music player for Windows, Linux, and Android 16 without Electron.
