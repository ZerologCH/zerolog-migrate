# Kompatibilitaetsmatrix: ZeroLog Migrate

Stand: 2026-11-27

Diese Matrix unterscheidet strikt zwischen:
- **`automated / testable`:** Automatisiert im CI oder lokal ohne externes Hypervisor-Lab nachweisbar.
- **`unverified`:** Ziel-Kandidat, dessen Code-Pfad implementiert oder vorbereitet ist, fuer den aber **noch kein realer Lab-Nachweis** gegen echte Hypervisor-, Storage- oder Guest-Instanzen vorliegt (siehe [BLOCKERS.md](../development/BLOCKERS.md), `B-001` und `B-004`).
- **`unsupported`:** Bewusst nicht unterstuetzt oder ausserhalb des Cold-MVP-Scopes.

**Wichtig:** Kein Eintrag mit Status `unverified` darf als produktionsreif beworben oder ohne vorgaengigen isolierten Lab-Test im Produktivbetrieb eingesetzt werden.

## 1. Automatisierte lokale Komponenten (ohne externes Lab)

| Komponente / Pfad | Nachweisart | Status | Bemerkung |
|---|---|---|---|
| Offline-Planer (`migrate-core` + `migrate-wasm` + Web UI) | Unit-, Property-, Contract- und Playwright-Privacy-Tests | `testable / automated` | Laeuft vollstaendig im Browser; 0 externe Requests nach Asset-Load |
| RVTools XLSX/CSV & VMX Parser | Synthetische Fixtures, Encoding-/Limit-/Adversarial-Tests | `testable / automated` | Kein Hypervisor erforderlich |
| VMware SOAP / `HttpNfcLease` Client | Realistische lokale HTTP-Protokoll-Stubs | `testable / automated` | Protokollkonformitaet gegen echte ESXi/vCenter-Builds separat `unverified` |
| Proxmox VE REST API Client & UPID-Polling | Realistische lokale HTTP-Protokoll-Stubs | `testable / automated` | Echtes PVE-API-Verhalten separat `unverified` |
| Lokale VMDK-Konvertierung (`qemu-img`) | Reale `qemu-img`-Laeufe auf synthetischen Disks (`vmdk` -> `qcow2`/`raw`) | `testable / automated` | Inklusive Untrusted-VMDK-Schutz und SHA-256-Verifikation |
| Backup-Archivierung & Restore (Local Directory / Stub) | Automatisierte Integrations- und Fehler-Tests | `testable / automated` | Reale NFS/SMB/S3-Local/PBS-Infrastruktur separat `unverified` |
| Zustandsmaschine, SQLite WAL, Fault-Injection, Phased Rollback | Automatisierte Crash- und Fault-Tests | `testable / automated` | Prueft Intent-vor-Mutation und Split-Brain-Sperren |

## 2. Quell-Hypervisor: VMware ESXi und vCenter (Kandidaten)

Direct ESXi und vCenter werden bewusst getrennt gefuehrt, da sich API-Endpunkte, Session-Verhalten, Lizenzgrenzen und Device-URL-Aufloesung unterscheiden.

| Quelle | Version | Betriebsmodus | Transportpfad | Status | Hinweise |
|---|---|---|---|---|---|
| VMware vCenter Server | 7.0 U3 | Cold-Migration | vSphere Web Services API (`ExportVm` + `HttpNfcLease`) | `unverified` | Realer Lab-Nachweis ausstehend (`B-001`) |
| VMware vCenter Server | 8.0 (U1 bis U3) | Cold-Migration | vSphere Web Services API (`ExportVm` + `HttpNfcLease`) | `unverified` | Realer Lab-Nachweis ausstehend (`B-001`) |
| VMware ESXi (Direct, lizenziert) | 7.0 U3 | Cold-Migration | Direct SOAP + `HttpNfcLease` | `unverified` | Realer Lab-Nachweis ausstehend; Hostname/IP-Aufloesung in Device-URL pruefen |
| VMware ESXi (Direct, lizenziert) | 8.0 | Cold-Migration | Direct SOAP + `HttpNfcLease` | `unverified` | Realer Lab-Nachweis ausstehend (`B-001`) |
| VMware ESXi Free / eingeschraenkte Lizenz | 7.0 / 8.0 | Cold-Migration via API | `ExportVm` gesperrt | `unsupported` (API) | Runner meldet `MIG-SRC-LICENSE-EXPORT-DENIED`; dokumentierter manueller OVF/OVA/VMX-Pfad erforderlich |
| VMware vCenter / ESXi mit VDDK/CBT | 7.0 / 8.0 | Warm-Migration | Externes VDDK-Plugin (M5) | `unsupported` (Cold-MVP) | Nicht gebuendelt; erst nach separater M5-Freigabe |

## 3. Ziel-Hypervisor: Proxmox VE (Kandidaten)

| Ziel | Version | Importpfad | Status | Hinweise |
|---|---|---|---|---|
| Proxmox VE | 8.2+ (8.x aktuell) | PVE REST API + Storage-Import-API / explizites Shared Staging + UPID-Polling | `unverified` | Primaerer Ziel-Kandidat; realer Lab-Nachweis ausstehend (`B-001`) |
| Proxmox VE | 8.0 bis 8.1 | PVE REST API + explizit konfiguriertes Shared Staging | `unverified` | Eingeschraenkte native Import-API gegenueber 8.2+; kein stiller Root-SSH-Fallback |
| Proxmox VE | 9.x | PVE REST API + Storage-Import-API / Shared Staging + UPID-Polling | `unverified` | API-Kompatibilitaetspruefung gegen reales PVE-9-Lab ausstehend (`B-001`) |

## 4. Ziel-Storages auf Proxmox VE (Kandidaten)

| Storage-Typ | Ziel-Disk-Format | Hinweise zum Datenpfad | Status |
|---|---|---|---|
| Directory (`dir`) | `qcow2` oder `raw` | Dateibasiert; unterstuetzt Thin-Provisioning ueber `qcow2` | `unverified` |
| NFS (`nfs`) | `qcow2` oder `raw` | Dateibasiert; eignet sich auch als explizit erlaubtes Shared Staging | `unverified` |
| LVM-thin (`lvmthin`) | `raw` | Blockbasiert; Konvertierung nach `raw` vor Import | `unverified` |
| ZFS (`zfspool`) | `raw` | Volume-basiert (zvol); Konvertierung nach `raw` vor Import | `unverified` |
| Ceph RBD (`rbd`) | `raw` | Blockbasiert; Konvertierung nach `raw` vor Import; Bandbreitenlimit empfohlen | `unverified` |

Hinweis zu geschuetzten Storages: Alle Schreibpfade erzwingen die konfigurierte `storage_allowlist` und `storage_denylist` inklusive Mountpoint- und `realpath`-Pruefung (siehe `tests/lab/run-lab-acceptance.sh`).

## 5. Guest-Betriebssysteme (Kandidaten)

| Guest-OS | Firmware | Disk-/NIC-Treiber auf PVE | Besondere Anforderungen | Status |
|---|---|---|---|---|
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
| Linux `x86_64` (Debian/Ubuntu/RHEL) | **First-Class** | Nativ (`qemu-utils`) | Optional (Host-Paket) | Unterstuetzt (`docker/Dockerfile`) | Primaere Entwicklungs- und Zielplattform; Docker-Build lokal ohne Daemon noch `unverified` (`B-003`) |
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
