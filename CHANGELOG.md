# Changelog

All notable changes to ZeroLog Migrate are documented in this file.

## [v0.1.0] - 2026-12-07

Initial tagged MIT release covering Milestones M0 through M6.

### Added
- **Offline Planner ([zerolog.ch/migrate](https://zerolog.ch/migrate/)):** Browser-local Rust/WebAssembly planner supporting RVTools XLSX/CSV and VMX parsing, compatibility diagnostics, N+1 cluster placement solver, wave/cutover planning, and canonical `migration-plan.v1.schema.json` export with zero server uploads.
- **Local Rust Runner (`zerolog-migrate`):** Standalone CLI and HTTP runner for VMware ESXi SOAP / `HttpNfcLease` cold migrations and Proxmox VE API imports without proprietary VDDK.
- **Warm Migration (CBT, no VDDK):** Pre-copy, online CBT delta iterations via `QueryChangedDiskAreas`, final cutover delta, automatic cold fallback, and snapshot cleanup (lab-verified ESXi 8.0.3 -> PVE 9.3).
- **Enterprise Cluster Support:** N+1 placement checks with node-evacuation simulation, vSphere HA/DRS translation to Proxmox VE 9.x HA rules, multi-node shared-storage import routing, and vCenter lab mock (`tests/lab/vcenter-mock/`).
- **Reliability & Security:** SQLite WAL state journal, SHA-256 VMDK backup verification, dual-mode restore, crash reconciliation, 3-phase rollback, `rustls` TLS fingerprint pinning, PVE 8.1+ `SDN.Use` preflight, and non-root multi-stage Docker image (UID `10001`).

### Lab-Verified Matrix
- VMware ESXi 6.7 U3, 7.0 U3, 8.0 U3 -> Proxmox VE 7.4, 8.4, 9.3.1 (BIOS & UEFI, 1- & 2-disk VMs, `lvmthin`/`raw`, `dir`/`qcow2`, 3-node cluster with NFS, ZFS + `pvesr`, Ceph RBD, Windows Server 2022 UEFI + Secure Boot).
- Live vCenter, ESXi 6.0/6.5/9.0, PVE 6.x, PVE 7/8 HA groups, and `virt-v2v` remain explicitly documented as `unverified` in [docs/compatibility/SUPPORT-MATRIX.md](docs/compatibility/SUPPORT-MATRIX.md).

[v0.1.0]: https://github.com/ZerologCH/zerolog-migrate/releases/tag/v0.1.0
