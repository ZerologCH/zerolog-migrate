# Kompatibilitaetsmatrix: ZeroLog Migrate

Stand: 2026-11-29

Diese Matrix unterscheidet strikt zwischen:
- **`verified (lab)`:** Real im isolierten Hypervisor-Lab nachgewiesen (Discovery, Cold-Migration, Backup/Verify/Restore, Rollback, isolierter Boot, Quell-VM unveraendert).
- **`automated / testable`:** Automatisiert im CI oder lokal ohne externes Hypervisor-Lab nachweisbar.
- **`unverified`:** Ziel-Kandidat, dessen Code-Pfad implementiert oder vorbereitet ist, fuer den aber **noch kein realer Lab-Nachweis** gegen echte Hypervisor-, Storage- oder Guest-Instanzen vorliegt (siehe [BLOCKERS.md](../development/BLOCKERS.md)).
- **`unsupported`:** Bewusst nicht unterstuetzt oder ausserhalb des Cold-MVP-Scopes.

**Wichtig:** Kein Eintrag mit Status `unverified` darf als produktionsreif beworben oder ohne vorgaengigen isolierten Lab-Test im Produktivbetrieb eingesetzt werden.

## 1. Automatisierte lokale Komponenten (ohne externes Lab)

| Komponente / Pfad | Nachweisart | Status | Bemerkung |
|---|---|---|---|
| Offline-Planer (`migrate-core` + `migrate-wasm` + Web UI) | Unit-, Property-, Contract- und Playwright-Privacy-Tests | `testable / automated` | Laeuft vollstaendig im Browser; 0 externe Requests nach Asset-Load |
| RVTools XLSX/CSV & VMX Parser | Synthetische Fixtures, Encoding-/Limit-/Adversarial-Tests | `testable / automated` | Kein Hypervisor erforderlich |
| VMware SOAP / `HttpNfcLease` Client | Realistische lokale HTTP-Protokoll-Stubs + realer ESXi-8.0-U3-Lab-Lauf | `verified (lab)` | Real gegen ESXi 8.0 U3 (Direct) verifiziert; vCenter & ESXi 7.0 separat `unverified` |
| Proxmox VE REST API Client & UPID-Polling | Realistische lokale HTTP-Protokoll-Stubs + realer PVE-9.3-Lab-Lauf | `verified (lab)` | Real gegen PVE 9.3 (`content=import` + `import-from=`) verifiziert; PVE 8.x separat `unverified` |
| Lokale VMDK-Konvertierung (`qemu-img`) | Reale `qemu-img`-Laeufe auf synthetischen Disks und realen ESXi-Exports (`vmdk` -> `qcow2`/`raw`) | `verified (lab)` | Inklusive Untrusted-VMDK-Schutz und SHA-256-Verifikation |
| Backup-Archivierung & Restore (Local Directory) | Automatisierte Tests + realer Lab-Verify- & Dual-Mode-Restore-Lauf | `verified (lab)` | Reale NFS/SMB/S3-Local/PBS-Infrastruktur separat `unverified` |
| Zustandsmaschine, SQLite WAL, Fault-Injection, Phased Rollback | Automatisierte Crash-/Fault-Tests + realer Lab-Rollback- & Lock-Lauf | `verified (lab)` | Prueft Intent-vor-Mutation, Per-VM-Locks und Split-Brain-Sperren |

## 2. Quell-Hypervisor: VMware ESXi und vCenter (Kandidaten)

Direct ESXi und vCenter werden bewusst getrennt gefuehrt, da sich API-Endpunkte, Session-Verhalten, Lizenzgrenzen und Device-URL-Aufloesung unterscheiden.

| Quelle | Version | Betriebsmodus | Transportpfad | Status | Hinweise |
|---|---|---|---|---|---|
| VMware vCenter Server | 7.0 U3 | Cold-Migration | vSphere Web Services API (`ExportVm` + `HttpNfcLease`) | `unverified` | Realer vCenter-Lab-Nachweis ausstehend |
| VMware vCenter Server | 8.0 (U1 bis U3) | Cold-Migration | vSphere Web Services API (`ExportVm` + `HttpNfcLease`) | `unverified` | Realer vCenter-Lab-Nachweis ausstehend |
| VMware ESXi (Direct, lizenziert) | 7.0 U3 | Cold-Migration | Direct SOAP + `HttpNfcLease` | `unverified` | Realer Lab-Nachweis ausstehend; Hostname/IP-Aufloesung in Device-URL pruefen |
| VMware ESXi (Direct, lizenziert) | 8.0 U3 (8.0.3j) | Cold-Migration | Direct SOAP + `HttpNfcLease` | `verified (lab)` | Real im isolierten Nested-Lab mit SHA-256-TLS-Pinning verifiziert (`tests/lab/run-lab-acceptance.sh`) |
| VMware ESXi Free / eingeschraenkte Lizenz | 7.0 / 8.0 | Cold-Migration via API | `ExportVm` gesperrt | `unsupported` (API) | Runner meldet `MIG-SRC-LICENSE-EXPORT-DENIED`; dokumentierter manueller OVF/OVA/VMX-Pfad erforderlich |
| VMware vCenter / ESXi mit VDDK/CBT | 7.0 / 8.0 | Warm-Migration | Externes VDDK-Plugin (M5) | `unsupported` (Cold-MVP) | Nicht gebuendelt; erst nach separater M5-Freigabe |

## 3. Ziel-Hypervisor: Proxmox VE (Kandidaten)

| Ziel | Version | Importpfad | Status | Hinweise |
|---|---|---|---|---|
| Proxmox VE | 8.2+ (8.x aktuell) | PVE REST API + Storage-Import-API / explizites Shared Staging + UPID-Polling | `unverified` | Primaerer 8.x-Kandidat; realer PVE-8-Lab-Nachweis ausstehend |
| Proxmox VE | 8.0 bis 8.1 | PVE REST API + explizit konfiguriertes Shared Staging | `unverified` | Eingeschraenkte native Import-API gegenueber 8.2+; kein stiller Root-SSH-Fallback |
| Proxmox VE | 9.x (9.3.1) | PVE REST API + Storage-Import-API (`content=import` + `import-from=`) + UPID-Polling | `verified (lab)` | Real im isolierten Nested-Lab mit Least-Privilege-API-Token und SHA-256-TLS-Pinning verifiziert |

## 4. Ziel-Storages auf Proxmox VE (Kandidaten)

| Storage-Typ | Ziel-Disk-Format | Hinweise zum Datenpfad | Status |
|---|---|---|---|
| Directory (`dir`) | `qcow2` oder `raw` | Dateibasiert; als Import-Staging (`content=import`) im Lab verifiziert, als direkter Ziel-Disk-Storage separat `unverified` | `unverified` |
| NFS (`nfs`) | `qcow2` oder `raw` | Dateibasiert; eignet sich auch als explizit erlaubtes Shared Staging | `unverified` |
| LVM-thin (`lvmthin`) | `qcow2` -> `import-from=` (Block-LV) | Real im isolierten PVE-9.3-Lab verifiziert (Multipart-Import + `import-from=` auf `local-lvm` + Boot) | `verified (lab)` |
| ZFS (`zfspool`) | `raw` | Volume-basiert (zvol); Konvertierung nach `raw` vor Import | `unverified` |
| Ceph RBD (`rbd`) | `raw` | Blockbasiert; Konvertierung nach `raw` vor Import; Bandbreitenlimit empfohlen | `unverified` |

Hinweis zu geschuetzten Storages: Alle Schreibpfade erzwingen die konfigurierte `storage_allowlist` und `storage_denylist` inklusive Mountpoint- und `realpath`-Pruefung (siehe `tests/lab/run-lab-acceptance.sh`).

## 5. Guest-Betriebssysteme (Kandidaten)

| Guest-OS | Firmware | Disk-/NIC-Treiber auf PVE | Besondere Anforderungen | Status |
|---|---|---|---|---|
| Alpine Linux (3.21, Kernel 6.12) | BIOS | VirtIO SCSI (`virtio-scsi-single`) / VirtIO Net | Real von ESXi 8.0 U3 (`lsilogic`/`vmxnet3`) nach PVE 9.3 migriert und via VGA + serieller Konsole gebootet | `verified (lab)` |
| Ubuntu LTS (22.04 / 24.04) | BIOS / UEFI | VirtIO SCSI / VirtIO Net | Netplan-/NIC-Namen nach Wechsel von `vmxnet3` zu `virtio` pruefen (`ens*`/`enp*`) | `unverified` |
| Debian (11 / 12) | BIOS / UEFI | VirtIO SCSI / VirtIO Net | Initramfs enthaelt VirtIO standardmaessig; `interfaces`/`systemd-networkd` pruefen | `unverified` |
| RHEL-kompatibel (RHEL / Rocky / Alma 8 & 9) | BIOS / UEFI | VirtIO SCSI / VirtIO Net | Pruefen ob `virtio_scsi`/`virtio_blk` in `dracut`/initramfs vorhanden sind | `unverified` |
| Windows Server 2019 | BIOS / UEFI | SATA/IDE Fallback oder VirtIO (mit Treibern) | VirtIO-Umstellung nur mit vorinstallierten VirtIO-Treibern oder verfuegbarem `virt-v2v` + VirtIO-ISO (nicht gebuendelt, `B-004`) | `unverified` |
| Windows Server 2022 | UEFI (empfohlen) / BIOS | SATA Fallback oder VirtIO (mit Treibern) | Wie Windows Server 2019; Secure Boot / TPM-Konfiguration vor Cutover pruefen | `unverified` |
| Windows Server 2025 | UEFI + vTPM | SATA Fallback oder VirtIO (mit Treibern) | OVMF + `tpmstate0` auf PVE erforderlich; realer Test ausstehend | `unverified` |
| Windows 11 | UEFI + Secure Boot + vTPM 2.0 | SATA Fallback oder VirtIO (mit Treibern) | OVMF (`efidisk0` mit pre-enrolled keys) + `tpmstate0` + VirtIO-Treiber zwingend | `unverified` |

## 6. Runner-Plattformen

| Plattform | Rang | `qemu-img` | `virt-v2v` | Docker-Betrieb | Status / Hinweise |
|---|---|---|---|---|---|
| Linux `x86_64` (Debian/Ubuntu/RHEL) | **First-Class** | Nativ (`qemu-utils`) | Optional (Host-Paket) | Verifiziert (`docker/Dockerfile`) | Primaere Entwicklungs- und Zielplattform; nativer Runner (Lab) sowie Multi-Stage-Docker-Build & Non-Root-Smoke-Test verifiziert (`B-003` geloest) |
| Linux `arm64` (`aarch64`) | Sekundaer | Nativ (`qemu-utils`) | Eingeschraenkt / Host-abhaengig | Multi-Arch-Build noch nicht verifiziert | Cross-/Native-Build und Laufzeittest ausstehend (`unverified`) |
| Windows (x86_64) | Sekundaer / Planer + CLI | Nur wenn lokal installiert | Nicht nativ (WSL2/Linux-Container noetig) | Ueber Docker Desktop / WSL2 moeglich | Nicht als primaerer Migrations-Host empfohlen; Offline-Planer im Browser uneingeschraenkt nutzbar (`unverified` fuer Runner) |
| macOS (`arm64` / `x86_64`) | Sekundaer / Planer + CLI | Ueber Homebrew (`qemu`) moeglich | Nicht nativ | Ueber Linux-VM/Container moeglich | Offline-Planer im Browser uneingeschraenkt nutzbar; nativer Runner `unverified` |

## 7. Voraussetzungen fuer Statuswechsel von `unverified` zu `verified`

Ein Eintrag wechselt erst auf `verified`, wenn fuer die exakte Kombination aus Quelle, Ziel, Storage und Guest-OS:
1. ein protokollierter Lauf mit `tests/lab/run-lab-acceptance.sh` erfolgreich abgeschlossen wurde,
2. die Quell-VM unveraendert und intakt geblieben ist,
3. Backup-Write, SHA-256-Verify und ein echter Restore-Test bestanden wurden,
4. Boot- und Netzwerkpruefung auf Proxmox VE dokumentiert wurden,
5. die gemessenen Werte in der Performance-Baseline (`docs/testing/TEST-STRATEGY.md`) eingetragen sind.
