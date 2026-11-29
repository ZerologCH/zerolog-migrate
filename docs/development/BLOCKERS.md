# Blocker und externe Abhaengigkeiten

Stand: 2026-11-29

Diese Datei dokumentiert ausschliesslich echte Blocker, fehlende Freigaben oder offene Produktentscheidungen. Unabhaengige Entwicklungs- und Testarbeiten laufen weiter.

## Offene Blocker fuer reale Abnahmen

1. **B-004: Keine `virt-v2v`- und keine proprietaeren Windows-VirtIO-ISO-Dateien in der Lab-/Build-Umgebung**
   - **Betrifft:** Reale Windows-Guest-Konvertierung mit Offline-VirtIO-Treiberinjektion (`virt-v2v` + `virtio-win.iso`) und M5 VDDK/CBT.
   - **Ursache:** `virt-v2v` ist in der Testumgebung nicht installiert; proprietaere Images duerfen ohne Lizenz/Freigabe nicht gebuendelt werden.
   - **Massnahme:** Linux-Cold-Migration inkl. Boot ueber `virtio-scsi-single`/`virtio-net` ist Ende-zu-Ende nachgewiesen (`B-001`). Fuer Windows-Guests meldet die Capability-Erkennung fehlendes `virt-v2v` und fehlende VirtIO-Treiber transparent und blockiert unsichere VirtIO-Umstellungen ohne Treibernachweis. Reale Windows-Tests und weitere Hypervisor-/Storage-Kombinationen (vCenter, ESXi 7.0, PVE 8.x, NFS/ZFS/Ceph) bleiben in [SUPPORT-MATRIX.md](../compatibility/SUPPORT-MATRIX.md) explizit als `unverified` markiert.

## Geschlossene Blocker

- **B-001 (GELOEST am 2026-11-29): Reale isolierte ESXi-zu-Proxmox-VE-Cold-Migration (M0/M2/M3)**
  - **Ergebnis:** Vollstaendiger isolierter Nested-Lab-Akzeptanzlauf **VMware ESXi 8.0 U3 (Direct SOAP + `HttpNfcLease`) -> Proxmox VE 9.3 (`content=import` -> `lvmthin`)** bestanden:
    - Read-only Discovery mit kryptographischem SHA-256-TLS-Leaf-Pinning (inkl. Live-Storage-Kapazitaetsabfrage) und Live-Dry-Run (`can_start: true`).
    - Geschuetzter Lab-Harness (`tests/lab/run-lab-acceptance.sh`) End-to-End bestanden: `ExportVm` -> `HttpNfcLease`-Streaming -> Backup-Write + SHA-256-Verify -> `qemu-img convert` + `qemu-img check` -> PVE VM-Erstellung + Storage-Import -> isolierter Boot-Verify -> `AWAITING_CUTOVER`.
    - Echter Boot-Nachweis der migrierten Linux-Test-VM (Alpine Linux 3.21, Kernel 6.12) in Proxmox VE 9.3 via `virtio-scsi-single` und `virtio-net` (VGA + serielle Konsole).
    - Quell-VM nach Migration nachweislich unveraendert und intakt (`inspect-source-vm`).
    - `backup verify`, Dual-Mode-Restore (`neutral_vmware` und `proxmox_staging`), Per-VM-Concurrency-Lock (`MIG-ORCH-LOCK-CONFLICT`) sowie Phased Rollback (`--rollback-after-verify` -> `ROLLED_BACK`, Ziel-VM gestoppt, nicht geloescht) real verifiziert.
    - Live-Runner HTTP-API (`zerolog-migrate serve`) inkl. `0600` `bootstrap.token` -> `/api/v1/auth/session`, `/api/v1/connections/test` (ESXi + PVE mit TLS-Pinning) und `/api/v1/discovery` real verifiziert.
    - Noch nicht im Lab getestete Kombinationen (vCenter 7/8, ESXi 7, PVE 8.x, NFS/ZFS/Ceph, Windows-Guests) bleiben in [SUPPORT-MATRIX.md](../compatibility/SUPPORT-MATRIX.md) weiterhin als `unverified` gefuehrt.

- **B-003 (GELOEST am 2026-11-29): Realer Docker-Image-Build und Container-Smoke-Test**
  - **Ergebnis:** Reproduzierbarer Multi-Stage-Build von `docker/Dockerfile` (`node:24-slim` -> `rust:1-bookworm` -> `debian:bookworm-slim`) inklusive Container-Smoke-Test bestanden: Non-Root-Ausfuehrung als UID/GID `10001` (`migrate`), `0600` `/data/bootstrap.token`, `/api/v1/health` (`200 OK`), in-container `HEALTHCHECK` ohne `curl`, Session-Tausch -> `/api/v1/capabilities` (`qemu_img_available: true`, `cold_migration_supported: true`, `warm_migration_supported: false`) sowie Auslieferung der eingebetteten Runner-UI mit Security-Headern.

- **B-002 (GELOEST am 2026-11-28): Lizenzentscheidung fuer `zerolog-migrate`**
  - **Ergebnis:** Formal auf **`MIT`** festgelegt (`LICENSE` im Repository-Root, `Cargo.toml`, `web/package.json` und `docs/security/LICENSE-AND-SBOM.md` aktualisiert).
