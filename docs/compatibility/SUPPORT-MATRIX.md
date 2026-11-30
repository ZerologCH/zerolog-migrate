# Kompatibilitaetsmatrix: ZeroLog Migrate

Stand: 2026-11-29

Diese Matrix unterscheidet strikt zwischen:
- **`verified (lab)`:** Real im isolierten Hypervisor-Lab nachgewiesen (Discovery, Cold-Migration, Konvertierung, Backup/SHA-256-Verify, Staging-Cleanup, Quell-VM unveraendert und echter Guest-OS-Boot).
- **`automated / testable`:** Automatisiert im CI oder lokal ohne externes Hypervisor-Lab nachweisbar.
- **`unverified`:** Ziel-Kandidat, dessen Code-Pfad implementiert oder vorbereitet ist, fuer den aber **noch kein realer Lab-Nachweis** gegen genau diese Hypervisor-, Storage- oder Guest-Kombination vorliegt (siehe [BLOCKERS.md](../development/BLOCKERS.md)).
- **`unsupported`:** Bewusst nicht unterstuetzt oder ausserhalb des Cold-MVP-Scopes.

**Wichtig:** Kein Eintrag mit Status `unverified` darf als produktionsreif beworben oder ohne vorgaengigen isolierten Lab-Test im Produktivbetrieb eingesetzt werden.

## 1. Automatisierte lokale Komponenten & Kernpfade

| Komponente / Pfad | Nachweisart | Status | Bemerkung |
|---|---|---|---|
| Offline-Planer (`migrate-core` + `migrate-wasm` + Web UI) | Unit-, Property-, Contract- und Playwright-Privacy-Tests | `testable / automated` | Laeuft vollstaendig im Browser; 0 externe Requests nach Asset-Load (inkl. GitHub-/MIT-Links) |
| RVTools XLSX/CSV & VMX Parser | Synthetische Fixtures, Encoding-/Limit-/Adversarial-Tests | `testable / automated` | Kein Hypervisor erforderlich |
| VMware SOAP / `HttpNfcLease` Client (6.0–9.0, ESXi & vCenter) | Lokale HTTP-Protokoll-Stubs + reale ESXi 6.7 U3, 7.0 U3 & 8.0 U3 Lab-Laeufe | `verified (lab)` | Dynamischer `SOAPAction`, monotoner Multi-Disk-Progress, vCenter/DVS/Templates (`unverified` fuer vCenter & ESXi 6.0/6.5/9.0) |
| Proxmox VE REST API Client & UPID-Polling (6.x–9.x) | Lokale HTTP-Protokoll-Stubs + reale PVE 7.4, 8.4 & 9.3.1 Lab-Laeufe | `verified (lab)` | Dual-Auth (API-Token inkl. `SDN.Use` & Ticket/CSRF), PVE-Versionsprofile, `content=import`/`content=iso`/Shared-Staging |
| Lokale VMDK-Konvertierung (`qemu-img`) | Reale `qemu-img`-Laeufe auf synthetischen & echten ESXi-Exports (`vmdk` -> `qcow2`/`raw`) | `verified (lab)` | Inklusive Untrusted-VMDK-Schutz und SHA-256-Verifikation |
| Backup-Archivierung & Restore (Local Directory) | Automatisierte Tests + reale Lab-Verify- & Dual-Mode-Restore-Laeufe | `verified (lab)` | Reale NFS/SMB/S3-Local/PBS-Infrastruktur separat `unverified` |
| Zustandsmaschine, SQLite WAL, Fault-Injection, Phased Rollback | Automatisierte Crash-/Fault-Tests + reale Lab-Rollback-, Lock- & Powered-on-Fail-Safe-Laeufe | `verified (lab)` | Prueft Intent-vor-Mutation, Per-VM-Locks und Split-Brain-Sperren |

## 2. Quell-Hypervisor: VMware ESXi und vCenter

Direct ESXi und vCenter werden bewusst getrennt gefuehrt, da sich API-Endpunkte, Session-Verhalten, Lizenzgrenzen und Device-URL-Aufloesung unterscheiden.

| Quelle | Version | Betriebsmodus | Transportpfad | Status | Hinweise |
|---|---|---|---|---|---|
| VMware ESXi (Direct, lizenziert) | 6.0 / 6.5 | Cold-Migration | Direct SOAP (dynamischer `SOAPAction`) + `HttpNfcLease` | `unverified` | Code-Pfad & Protokoll-Stubs vorhanden; realer 6.0/6.5-Lab-Lauf ausstehend |
| VMware ESXi (Direct, lizenziert) | 6.7 U3 | Cold-Migration | Direct SOAP + `HttpNfcLease` | `verified (lab)` | Real im isolierten Nested-Lab gegen PVE 7.4 (`lvmthin`/`raw`, Ticket/CSRF) und PVE 8.4 (`dir`/`qcow2`, API-Token) verifiziert; inkl. `pvscsi`/`lsilogic`, `vmxnet3`/`e1000`, Powered-on Fail-Safe ohne VMware Tools |
| VMware ESXi (Direct, lizenziert) | 7.0 U3 | Cold-Migration | Direct SOAP + `HttpNfcLease` | `verified (lab)` | Real im isolierten Nested-Lab gegen PVE 8.4 (**UEFI + 2-Disk**, `lvmthin`/`raw`, API-Token) und PVE 7.4 (`dir`/`qcow2`, Ticket/CSRF) verifiziert; inkl. monotonem Multi-Disk-Progress |
| VMware ESXi (Direct, lizenziert) | 8.0 U3 (8.0.3j) | Cold-Migration | Direct SOAP + `HttpNfcLease` | `verified (lab)` | Real im isolierten Nested-Lab gegen PVE 9.3.1 mit SHA-256-TLS-Pinning verifiziert (`tests/lab/run-lab-acceptance.sh`) |
| VMware ESXi (Direct, lizenziert) | 9.0 | Cold-Migration | Direct SOAP + `HttpNfcLease` | `unverified` | Dynamische SOAP-Versionsaushandlung implementiert; realer 9.0-Lab-Lauf ausstehend |
| VMware vCenter Server | 6.5 / 6.7 / 7.0 / 8.0 / 9.0 | Cold-Migration | vSphere Web Services API (`ExportVm` + `HttpNfcLease`, Multi-Host-Allowlist, DVS-Aufloesung) | `unverified` | Multi-Host/DVS/Template-Protokoll-Stubs bestanden; realer vCenter-Lab-Lauf ausstehend |
| VMware ESXi Free / eingeschraenkte Lizenz | 6.x–9.x | Cold-Migration via API | `ExportVm` gesperrt | `unsupported` (API) | Runner meldet `MIG-SRC-LICENSE-EXPORT-DENIED`; dokumentierter manueller OVF/OVA/VMX-Pfad erforderlich |
| VMware vCenter / ESXi mit VDDK/CBT | 7.0 / 8.0 / 9.0 | Warm-Migration | Externes VDDK-Plugin (M5) | `unsupported` (Cold-MVP) | Nicht gebuendelt; erst nach separater M5-Freigabe |

## 3. Ziel-Hypervisor: Proxmox VE

| Ziel | Version | Importpfad | Status | Hinweise |
|---|---|---|---|---|
| Proxmox VE | 6.0 bis 6.4 | Ticket/CSRF-Auth (6.0–6.1 ohne `/access/permissions`, ab 6.2 optional API-Token) + explizites Shared Staging | `unverified` | Legacy-Parameter-Profil (`bootdisk`, kein `tags`/`efitype=4m`/`x86-64-v2-AES`) per Protokoll-Stub getestet; realer 6.x-Lab-Lauf ausstehend |
| Proxmox VE | 7.0 bis 7.3 | Ticket/CSRF oder API-Token + `content=iso` Remote-Staging / Shared Staging | `unverified` | Identischer 7.x-Code-Pfad wie 7.4; dedizierter 7.0–7.3-Lab-Lauf ausstehend |
| Proxmox VE | 7.4 | Ticket/CSRF-Auth + automatisches `content=iso` Remote-Staging (mit sofortigem DELETE-Cleanup) + `import-from` + `kvm64`-Auto-Fallback | `verified (lab)` | Real im isolierten Nested-Lab aus ESXi 6.7 U3 (`lvmthin`/`raw`) und ESXi 7.0 U3 (`dir`/`qcow2`) verifiziert; Staging-Verzeichnis leer; echter Guest-Boot verifiziert |
| Proxmox VE | 8.0 bis 8.2 | API-Token (inkl. `SDN.Use` ab 8.1) + `content=iso` Staging oder Shared Staging | `unverified` | 8.x-Code-Pfad verifiziert auf 8.4; dedizierter 8.0–8.2-Lab-Lauf ausstehend |
| Proxmox VE | 8.3 / 8.4 | Least-Privilege API-Token (inkl. `SDN.Use`) + natives `content=import` Staging (mit sofortigem DELETE-Cleanup) + `import-from` + UPID-Polling | `verified (lab)` | Real im isolierten Nested-Lab aus ESXi 7.0 U3 (**UEFI `ovmf` + `efidisk0` + 2 Disks**, `lvmthin`/`raw`) und ESXi 6.7 U3 (`dir`/`qcow2`) verifiziert; echter UEFI-/BIOS-Boot & Zweitdisk-Integritaet verifiziert |
| Proxmox VE | 9.x (9.3.1) | Least-Privilege API-Token (inkl. `SDN.Use`) + Storage-Import-API (`content=import` + `import-from=`) + UPID-Polling | `verified (lab)` | Real im isolierten Nested-Lab aus ESXi 8.0 U3 mit SHA-256-TLS-Pinning, Dual-Mode-Restore, Phased-Rollback & Live-Runner-API verifiziert |

## 4. Ziel-Storages auf Proxmox VE

| Storage-Typ | Ziel-Disk-Format | Hinweise zum Datenpfad | Status |
|---|---|---|---|
| Directory (`dir`) | `qcow2` oder `raw` | Dateibasiert; Thin-Provisioning ueber `qcow2` | `verified (lab)` (PVE 7.4 & PVE 8.4, `qcow2`) |
| LVM-thin (`lvmthin`) | `raw` | Blockbasiert; Konvertierung nach `raw` bzw. `import-from=` auf Block-LV | `verified (lab)` (PVE 7.4, PVE 8.4 & PVE 9.3.1) |
| NFS (`nfs`) | `qcow2` oder `raw` | Dateibasiert; eignet sich auch als explizit erlaubtes Shared Staging | `unverified` |
| ZFS (`zfspool`) | `raw` | Volume-basiert (zvol); Konvertierung nach `raw` vor Import | `unverified` |
| Ceph RBD (`rbd`) | `raw` | Blockbasiert; Konvertierung nach `raw` vor Import; Bandbreitenlimit empfohlen | `unverified` |

Hinweis zu geschuetzten Storages: Alle Schreibpfade erzwingen die konfigurierte `storage_allowlist` und `storage_denylist` inklusive Mountpoint- und `realpath`-Pruefung (siehe `tests/lab/run-lab-acceptance.sh`).

## 5. Guest-Betriebssysteme

| Guest-OS | Firmware | Disk-/NIC-Treiber auf PVE | Besondere Anforderungen | Status |
|---|---|---|---|---|
| Alpine Linux 3.21 (Kernel 6.12 `virt`) | BIOS & UEFI (`ovmf`) | VirtIO SCSI (`virtio-scsi-single`) / VirtIO Net | Multi-Disk (Boot + Daten-Disk mit Integritaets-Marker) und BIOS/UEFI-Boot gegen PVE 7.4, 8.4 & 9.3.1 live verifiziert | `verified (lab)` |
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
1. ein protokollierter Lauf in einem isolierten Lab (z.B. ueber `tests/lab/run-lab-acceptance.sh` oder direkte CLI-Abnahme) erfolgreich abgeschlossen wurde,
2. die Quell-VM unveraendert und intakt geblieben ist,
3. Backup-Write, SHA-256-Verify und Staging-Cleanup (sowie ggf. Restore/Rollback) bestanden wurden,
4. ein echter Guest-Boot (inkl. UEFI-/Multi-Disk-Verifikation sofern anwendbar) auf Proxmox VE dokumentiert wurde,
5. erkannte Produktiv-Defekte behoben und durch Regressionstests abgesichert wurden.
