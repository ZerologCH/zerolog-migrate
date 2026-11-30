# Blocker und externe Abhaengigkeiten

Stand: 2026-11-29

Diese Datei dokumentiert ausschliesslich echte Blocker, fehlende Freigaben oder offene Produktentscheidungen. Unabhaengige Entwicklungs- und Testarbeiten laufen weiter.

## Offene Blocker fuer reale Abnahmen

1. **B-004: Keine `virt-v2v`- und keine proprietaeren Windows-VirtIO-ISO-Dateien in der Build-/Lab-Umgebung**
   - **Betrifft:** Reale Windows-Guest-Konvertierung (`virt-v2v`) und M5 VDDK.
   - **Ursache:** `virt-v2v` ist nicht installiert; proprietaere Images duerfen ohne Lizenz/Freigabe nicht gebuendelt werden.
   - **Massnahme:** Capability-Erkennung meldet fehlendes `virt-v2v` und fehlende VirtIO-Treiber transparent und blockiert unsichere VirtIO-Umstellungen bei Windows. Reale `qemu-img`-Konvertierung ist lokal und im isolierten Lab voll verifiziert.

## Geschlossene Blocker

- **B-001 (GELOEST am 2026-11-29, erweitert auf Multi-Version-Matrix): Reale isolierte ESXi-zu-Proxmox-VE-Lab-Abnahmen**
  - **Phase 1 (ESXi 8.0 U3 -> Proxmox VE 9.3.1):** Vollstaendige isolierte End-to-End-Abnahme via `tests/lab/run-lab-acceptance.sh` inkl. SHA-256-TLS-Pinning, `content=import` + `import-from=` auf `lvmthin`, Backup-Verify & Dual-Mode-Restore (`neutral_vmware` + `proxmox_staging`), Phased-Rollback (`--rollback-after-verify`), Per-VM-Lock, Live-Runner HTTP-API (`/api/v1/auth/session`, `/api/v1/connections/test`, `/api/v1/discovery`) und echtem VirtIO-Guest-Boot.
  - **Phase 2 (4-Paar Multi-Version-Matrix ESXi 6.7 U3 & 7.0 U3 -> Proxmox VE 7.4 & 8.4):** Alle 4 Kombinationen (`6.7 -> 7.4`, `7.0 -> 8.4`, `6.7 -> 8.4`, `7.0 -> 7.4`) im temporaer errichteten, vollstaendig isolierten und anschliessend rueckstandsfrei abgebauten Nested-Lab real verifiziert — inkl. Dual-Auth (Ticket/CSRF auf PVE 7.4 & Least-Privilege API-Token + `SDN.Use` auf PVE 8.4), BIOS & UEFI (`ovmf` + `efidisk0`), Multi-Disk (2 Disks inkl. Zweitdisk-Integritaets-Marker), `lvmthin` (`raw`) & `dir` (`qcow2`), PVE 7.4 `content=iso` Remote-Staging & PVE 8.4 `content=import` Staging mit sofortigem DELETE-Cleanup, `kvm64`-Auto-Fallback, Powered-on Fail-Safe ohne VMware Tools, Quell-Integritaet und echtem Guest-OS-Boot. Dabei gefundener Multi-Disk-`HttpNfcLeaseProgress`-Defekt auf ESXi 7.0+ wurde behoben und durch Regressionstests abgesichert.
  - Noch nicht im Lab getestete Kombinationen (vCenter, ESXi 6.0/6.5/9.0, PVE 6.x, NFS/ZFS/Ceph, Windows-Guests) bleiben in [SUPPORT-MATRIX.md](../compatibility/SUPPORT-MATRIX.md) explizit als `unverified` gefuehrt.

- **B-003 (GELOEST am 2026-11-29): Realer Docker-Image-Build und Container-Smoke-Test**
  - **Ergebnis:** Reproduzierbarer Multi-Stage-Build von `docker/Dockerfile` (`node:24-slim` -> `rust:1-bookworm` -> `debian:bookworm-slim`) inklusive Container-Smoke-Test bestanden: Non-Root-Ausfuehrung als UID/GID `10001` (`migrate`), `0600` `/data/bootstrap.token`, `/api/v1/health` (`200 OK`), in-container `HEALTHCHECK` ohne `curl`, Session-Tausch -> `/api/v1/capabilities` sowie Auslieferung der eingebetteten Runner-UI mit Security-Headern.

- **B-002 (GELOEST am 2026-11-28): Lizenzentscheidung fuer `zerolog-migrate`**
  - **Ergebnis:** Formal auf **`MIT`** festgelegt (`LICENSE` im Repository-Root, `Cargo.toml`, `web/package.json` und `docs/security/LICENSE-AND-SBOM.md` aktualisiert).
