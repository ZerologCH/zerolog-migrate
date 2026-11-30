# Blocker und externe Abhaengigkeiten

Stand: 2026-11-30

Diese Datei dokumentiert ausschliesslich echte Blocker, fehlende Freigaben oder offene Produktentscheidungen. Unabhaengige Entwicklungs- und Testarbeiten laufen weiter.

## Offene Blocker fuer reale Abnahmen

1. **B-004: Kein `virt-v2v` im Lab**
   - **Betrifft:** Windows-Konvertierung mit `virt-v2v` (Policy `virtio_verified_drivers`).
   - **Stand Phase 3:** Windows Server 2022 ist ohne `virt-v2v` real verifiziert: Pfad 1 `emulated_fallback` (SATA + e1000e) und Pfad 2 `virtio_preinstalled_drivers` (im Gast vorinstallierte virtio-win-Treiber, Zwei-Phasen-Aktivierung auf PVE). Live-Befund: `pnputil /add-driver ... /install` ohne VirtIO-Geraet legt die Treiber nur in den Driver Store, ohne `vioscsi`-Dienst; erst der Aktivierungs-Boot mit VirtIO-Dummy-Disk bindet den Treiber. Der Direktboot ohne Aktivierung wurde nicht separat getestet.
   - **Offen:** `virt-v2v`-Pfad und vTPM/Windows 11 bzw. Server 2025 (`tpmstate0`) bleiben `unverified`.

2. **B-005: Kein echtes vCenter im Lab**
   - **Betrifft:** Abnahme gegen eine echte vCenter-Appliance (Discovery, HA/DRS, NFC-Lease ueber vCenter, Warm mit `ExportSnapshot`).
   - **Ursache:** Auf keiner Lab-Storage liegt ein VCSA-Image; Broadcom gibt VCSA nur mit Kundenkonto aus.
   - **Massnahme:** Protokolltreuer Lab-Mock (`tests/lab/vcenter-mock/`) vor zwei echten ESXi-8.0.3-Hosts: Discovery (Datacenter/Cluster/HA/DRS/DVS) und Cold-Migration mit Lease-Redirect live bestanden. In der SUPPORT-MATRIX getrennt als `verified (lab, Mock-vCenter)` gefuehrt; echtes vCenter bleibt `unverified`.

3. **B-006: PVE 7.x/8.x HA-Gruppen nicht live im Mehrknoten-Cluster**
   - **Betrifft:** Gruppen-Uebersetzung fuer PVE 7/8.
   - **Ursache:** Das Phase-3-Lab baut den Cluster aus Debian-13-Cloud-Images (PVE 9); ein PVE-8-Knoten aus dem Debian-12-Cloud-Image bekam im Lab kein Cloud-Init und wurde zeitbegrenzt verworfen.
   - **Massnahme:** Exakte Payload-Stub-Tests fuer PVE 8 (`tests/pve_cluster_ha.rs`); Live-Abnahme in einer naechsten Lab-Runde mit PVE-8.4-ISO.

4. **B-007: Warm-Migration auf PVE ohne blockweises Patchen**
   - **Betrifft:** Downtime der Warm-Migration.
   - **Ursache:** Die PVE-REST-API kann eine importierte Ziel-Disk nicht blockweise aendern. Der Runner haelt deshalb ein lokales RAW-Staging-Abbild aktuell und importiert es im Cutover-Fenster.
   - **Massnahme:** Cutover-Planer rechnet den PVE-Import ehrlich in die Warm-Downtime ein; Quell-Lesefenster und Netzlast zur Quelle sinken trotzdem auf die Deltas.

## Geschlossene Blocker

- **Phase 3 (2026-11-30): Mehrknoten-Cluster, Shared Storage, HA, Warm-Migration, Windows**
  - Echter 3-Node-PVE-9.3-Cluster mit Quorum, NFS, ZFS (+ `pvesr`-Replikation) und 3-Node-Ceph-RBD im isolierten Nested-Lab real verifiziert (Details: SUPPORT-MATRIX, TEST-MATRIX).
  - Live gefundene und behobene Defekte (jeweils mit Regressionstest):
    1. Cross-Node-Import: Upload landete auf dem API-Endpunkt-Node, Task-Polling fragte den Ziel-Node ab -> Import auf anderen Nodes scheiterte. Jetzt Task-Node aus der UPID und automatischer Shared-Import-Storage (`MIG-TGT-IMPORT-NOT-SHARED`, wenn keiner vorhanden).
    2. PVE 9 lehnte die negative HA-Regel direkt nach dem Anlegen der Ressourcen ab ("more resources than available nodes"), weil der HA-Manager die Nodes noch nicht kannte; ohne Fix landete dc1 beim Failover neben dc2. Jetzt Warten mit Backoff bis der CRM aktiv ist; Failover-Test danach mit eingehaltener Anti-Affinitaet.
    3. `qmstart` direkt nach dem Import-Task scheiterte ("start worker failed"); jetzt begrenzter Retry.
    4. Gesamt-Timeout (60 s) des HTTP-Clients brach NFC-Downloads/PVE-Uploads grosser Disks ab (40-GB-Windows-Disk). Jetzt Verbindungs- und Lese-Leerlauf-Timeout.
    5. Secure Boot: Runner aktivierte `pre-enrolled-keys` unabhaengig von `efi_policy`, Generator nie. Neue Policy `preserve_uefi_secure_boot`, beide Pfade folgen der Policy.
    6. Standalone-ESXi 8.0.3: `ExportSnapshot` `NotSupported`, eingefrorene Snapshot-Disks per `/folder` gesperrt -> neuer Warm-Datenpfad ueber datastore-lokalen Klon (`CopyVirtualDisk_Task`) und Range-GET der CBT-Extents.
    7. Live-Plaene erbten die vCenter-UUID des Beispielplans; jetzt nur echte Quell-UUID.



- **B-001 (GELOEST am 2026-11-29, erweitert auf Multi-Version-Matrix): Reale isolierte ESXi-zu-Proxmox-VE-Lab-Abnahmen**
  - **Phase 1 (ESXi 8.0 U3 -> Proxmox VE 9.3.1):** Vollstaendige isolierte End-to-End-Abnahme via `tests/lab/run-lab-acceptance.sh` inkl. SHA-256-TLS-Pinning, `content=import` + `import-from=` auf `lvmthin`, Backup-Verify & Dual-Mode-Restore (`neutral_vmware` + `proxmox_staging`), Phased-Rollback (`--rollback-after-verify`), Per-VM-Lock, Live-Runner HTTP-API (`/api/v1/auth/session`, `/api/v1/connections/test`, `/api/v1/discovery`) und echtem VirtIO-Guest-Boot.
  - **Phase 2 (4-Paar Multi-Version-Matrix ESXi 6.7 U3 & 7.0 U3 -> Proxmox VE 7.4 & 8.4):** Alle 4 Kombinationen (`6.7 -> 7.4`, `7.0 -> 8.4`, `6.7 -> 8.4`, `7.0 -> 7.4`) im temporaer errichteten, vollstaendig isolierten und anschliessend rueckstandsfrei abgebauten Nested-Lab real verifiziert — inkl. Dual-Auth (Ticket/CSRF auf PVE 7.4 & Least-Privilege API-Token + `SDN.Use` auf PVE 8.4), BIOS & UEFI (`ovmf` + `efidisk0`), Multi-Disk (2 Disks inkl. Zweitdisk-Integritaets-Marker), `lvmthin` (`raw`) & `dir` (`qcow2`), PVE 7.4 `content=iso` Remote-Staging & PVE 8.4 `content=import` Staging mit sofortigem DELETE-Cleanup, `kvm64`-Auto-Fallback, Powered-on Fail-Safe ohne VMware Tools, Quell-Integritaet und echtem Guest-OS-Boot. Dabei gefundener Multi-Disk-`HttpNfcLeaseProgress`-Defekt auf ESXi 7.0+ wurde behoben und durch Regressionstests abgesichert.
  - Noch nicht im Lab getestete Kombinationen (vCenter, ESXi 6.0/6.5/9.0, PVE 6.x, NFS/ZFS/Ceph, Windows-Guests) bleiben in [SUPPORT-MATRIX.md](../compatibility/SUPPORT-MATRIX.md) explizit als `unverified` gefuehrt.

- **B-003 (GELOEST am 2026-11-29): Realer Docker-Image-Build und Container-Smoke-Test**
  - **Ergebnis:** Reproduzierbarer Multi-Stage-Build von `docker/Dockerfile` (`node:24-slim` -> `rust:1-bookworm` -> `debian:bookworm-slim`) inklusive Container-Smoke-Test bestanden: Non-Root-Ausfuehrung als UID/GID `10001` (`migrate`), `0600` `/data/bootstrap.token`, `/api/v1/health` (`200 OK`), in-container `HEALTHCHECK` ohne `curl`, Session-Tausch -> `/api/v1/capabilities` sowie Auslieferung der eingebetteten Runner-UI mit Security-Headern.

- **B-002 (GELOEST am 2026-11-28): Lizenzentscheidung fuer `zerolog-migrate`**
  - **Ergebnis:** Formal auf **`MIT`** festgelegt (`LICENSE` im Repository-Root, `Cargo.toml`, `web/package.json` und `docs/security/LICENSE-AND-SBOM.md` aktualisiert).
