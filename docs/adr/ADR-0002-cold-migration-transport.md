# ADR-0002: Cold-Migration Datenpfad, Export- und Import-Strategie

Status: Accepted (Architektur & Implementierung; realer Lab-Nachweis ausstehend)
Datum: 2026-11-27

## Kontext

Cold-Migration ohne proprietaeres VDDK benoetigt einen nachvollziehbaren, integritaetsgeprueften Datenpfad von VMware ESXi/vCenter zu Proxmox VE fuer mehrere Disks, ohne unsichere Defaults oder stillen Root-SSH-Fallback.

## Entscheidung

### 1. VMware Cold-Export (ohne VDDK)

- Primaerpfad: vSphere Web Services API (`ExportVm`) mit `HttpNfcLease`.
- Vorbedingung: Quell-VM ist `poweredOff` (nach `ShutdownGuest` und Polling; `hard_poweroff` nur mit gesonderter expliziter Freigabe).
- Ablauf:
  1. `ExportVm` erzeugt eine `HttpNfcLease`.
  2. Polling auf `lease.state == ready`, Auslesen der `HttpNfcLeaseDeviceUrl`-Eintraege.
  3. Strikte SSRF- und Host-Validierung jeder gelieferten Device-URL gegen die bekannten, autorisierten Inventory-Hosts (keine blinden Redirects, keine Credential-Weitergabe an fremde Hosts).
  4. Streaming-Download jeder Disk in das kontrollierte Staging-Verzeichnis mit periodischem `HttpNfcLeaseProgress`-Heartbeat, Token-Bucket-Bandbreitenbegrenzung und laufender SHA-256-Berechnung.
  5. Unvollstaendige Dateien tragen `.partial`-Suffix; keine vorgetaeuschte Wiederaufnahme, da `HttpNfcLease` im Regelfall keine garantierte Range-Resume-Semantik ueber Lease-Ablauf bietet.
  6. Abschluss ueber `HttpNfcLeaseComplete` bzw. Fehlerabbruch ueber `HttpNfcLeaseAbort`.
- Lizenzgrenze: Falls ESXi Free oder eingeschraenkte Lizenzen `ExportVm` verweigern, blockiert der Runner klar mit Diagnosecode `MIG-SRC-LICENSE-EXPORT-DENIED` und verweist auf den dokumentierten manuellen OVF/OVA/VMX-Importpfad.

### 2. Konvertierung und Sicherheit

- `qemu-img` (und optional `virt-v2v`, falls auf dem Host vorhanden) wird ausschliesslich ueber explizite Argumentlisten (`Command::new`) ohne Shell-Interpolation aufgerufen.
- Eingabe-VMDKs und Deskriptoren werden vor jeder Konvertierung auf Pfadtraversal, Symlinks, externe Backing-Files, Netzwerk-Backings (`http://`, `nbd://`, `rbd://`) und Format-Autodetection-Risiken geprueft (`-f vmdk` explizit vorgegeben, niemals unvalidiertes Autodetect).
- Zielformat richtet sich nach den PVE-Storage-Faehigkeiten (`raw` fuer LVM-thin/ZFS/Ceph RBD, `qcow2` oder `raw` fuer Directory/NFS).

### 3. Proxmox VE Importpfad

- Primaerpfad (PVE 8.2+ / 9.x): Dokumentierte PVE REST API (`/api2/json/nodes/{node}/qemu` fuer gestoppte VM, Storage-Content-Upload/Import-API wo unterstuetzt, bzw. konfigurierter Storage-Staging-Import mit UPID-Task-Polling ueber `/nodes/{node}/tasks/{upid}/status`).
- Explizit konfigurierte Alternative fuer PVE-Storages ohne direkten API-Disk-Import: Kontrolliertes Shared Staging (NFS/Directory auf explizit erlaubtem Storage) oder dokumentierter, eingeschraenkter Ziel-Helper mit strikter Host-Key-Pruefung. Niemals unbeschraenktes Root-SSH als stiller Fallback.
- Verbotene Storages (z.B. ueber `storage_denylist` oder fehlende Aufnahme in `storage_allowlist`) werden vor jedem Schreibvorgang gegen Storage-ID, Mountpoint und aufgeloesten kanonischen Pfad geprueft und blockiert.

### 4. Verifikationsstatus

Der gesamte Pfad ist gegen realistische HTTP-Stubs, lokale `qemu-img`-Laeufe und Fake-Provider end-to-end getestet. Ein echter Lab-Test gegen ein reales ESXi/vCenter und reales Proxmox VE steht aus (`docs/development/BLOCKERS.md`). Bis dieser Nachweis vorliegt, gilt die Kompatibilitaetsmatrix fuer reale Hypervisor-Versionen als `unverified`.
