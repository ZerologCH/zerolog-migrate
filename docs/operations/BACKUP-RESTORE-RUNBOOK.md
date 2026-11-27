# Backup- und Restore-Runbook: ZeroLog Migrate

Stand: 2026-11-27

ZeroLog Migrate erzwingt im Standardbetrieb (`backup_policy.enabled: true`, `verify_after_write: true`) ein verifiziertes Backup der exportierten Original-Disks, bevor Konvertierung und Ziel-Import beginnen. Bestehende Backups werden vom Runner niemals automatisch geloescht.

## 1. Unterstuetzte Backup-Backends

| Backend (`backend_type`) | Einsatzzweck | Konfiguration / Hinweise |
|---|---|---|
| `nfs` | Dedizierter NFS-Export fuer Migrationsarchive | Auf dem Runner-Host stabil mounten (`hard,intr` oder `hard`, `noexec,nosuid`), ausreichend Platz pruefen; Mount-Pfad in `/backup` einbinden |
| `smb` | Windows-/NAS-Freigabe via CIFS/SMB3 | Mit SMB3-Verschluesselung (`vers=3.1.1,seal`) und separater `0600`-Credential-Datei auf dem Host mounten; Zugangsdaten niemals in Plan-JSON ablegen |
| `local_directory` | Lokale dedizierte Backup-Platte oder gemountetes Archiv | Darf nicht auf demselben Dateisystem wie `/staging` oder einem gesperrten Storage (`storage_denylist`) liegen |
| `s3_local` | Lokal betriebener S3-kompatibler Speicher (z.B. lokales MinIO/Ceph RGW) | Standardmaessig ausschliesslich lokale/interne Endpoints erlaubt (`D-007`), damit keine Kundendaten unbewusst in Public-Cloud-Buckets abfliessen; validiertes TLS oder Fingerprint-Pinning |
| `pbs` | Proxmox Backup Server (intern) | Dedizierter PBS-API-Token mit minimalen `Datastore.Backup` / `Datastore.Audit`-Rechten auf einem dedizierten Namespace (keine `Datastore.Modify`/Prune-Rechte fuer den Runner) |

## 2. Aufbau eines Backup-Archivs

Fuer jede gesicherte VM erzeugt der Runner ein eigenes, unveraenderliches Archivverzeichnis:

```text
<backup-root>/<job-id>/<vm-id>/
  manifest.json            # Kanonisches Manifest: plan_digest, vm_id, vm_name, created_at, Disk-Liste + SHA-256
  vm-config.json           # Exportierte Quell-Metadaten (CPU, RAM, Firmware, NICs, Disk-Layout, ohne Secrets)
  disk-0.vmdk              # Unveraenderte exportierte Original-Disk (vor Konvertierung)
  disk-1.vmdk              # Weitere Disks (falls vorhanden)
```

Verifikation (`verify_after_write: true`):
1. Nach dem Schreiben aller Dateien liest der Runner jede Disk-Datei und `vm-config.json` vom Zielspeicher zurueck.
2. Fuer jede Datei wird SHA-256 neu berechnet und mit dem erwarteten Export-Digest und `manifest.json` verglichen.
3. Bei jeder Abweichung (Bit-Flip, abgeschnittene Datei, I/O-Fehler) schlaegt der Schritt `BACKUP` fehl; der Job geht nicht in `CONVERT` ueber.

## 3. Ausnahmefall: Kontrollierter Backup-Skip (`POST /api/v1/backup/skip-gate`)

Falls bereits ein geprueftes, unabhaengiges Backup (z.B. Enterprise-Backup-System) existiert, darf der Backup-Schritt nur ueber das serverseitige Skip-Gate uebersprungen werden:
- Das Feld `backup_policy.skip_acknowledged: true` im importierten Plan-JSON reicht **niemals** aus.
- Der Operator fordert ueber `POST /api/v1/backup/skip-gate` (authentifizierte Session + `X-Migrate-CSRF`) ein einmaliges Skip-Token an, unter Angabe von:
  - exaktem `plan_digest`,
  - konkreter Liste der betroffenen `vm_ids`,
  - expliziter Risikobestaetigung und Begruendung.
- Das Token ist **15 Minuten** gueltig, **einmalig verwendbar** und kryptografisch an Session-ID, `plan_digest` und VM-Liste gebunden.
- Jede Aenderung am Plan erzeugt einen neuen `plan_digest` und macht das Token sofort ungueltig.
- Im SQLite-Journal wird der uebersprungene Schritt dauerhaft mit `skip_token_id` und Begruendung protokolliert.

## 4. Verifizierter Restore (Pflichtpruefung vor produktivem Einsatz)

Ein Backup gilt erst als belastbar, wenn ein Restore getestet wurde. Pruefen Sie vor jedem Restore zuerst die Integritaet des Archivs:

```bash
# Beispiel: Lokale Pruefsummen-Verifikation gegen manifest.json
cd /backup/<job-id>/<vm-id>
jq -r '.files[] | "\(.sha256)  \(.path)"' manifest.json | sha256sum -c -
```

### 4.1 Restore-Pfad A: Zurueck auf VMware ESXi / vCenter (oder neutrales Archiv)

Hinweis: Da ZeroLog Migrate Quell-VMs niemals loescht, existiert die urspruengliche Quell-VM im Regelfall noch intakt auf VMware. Nutzen Sie diesen Restore-Pfad, wenn die urspruengliche Quell-VM extern beschaedigt wurde oder ein neutrales Archiv auf einem anderen ESXi-Host wiederhergestellt werden muss.

1. Integritaet des Backup-Archivs gegen `manifest.json` verifizieren (siehe oben).
2. Original-VMDK-Dateien und `vm-config.json` aus dem Archiv auf einen sicheren Arbeitsrechner kopieren (Archiv bleibt unveraendert).
3. Deskriptor und Format der kopierten VMDK pruefen (`qemu-img info -f vmdk disk-0.vmdk`).
4. Auf dem Ziel-ESXi/vCenter-Datastore ein neues VM-Verzeichnis anlegen und die VMDK(s) ueber vSphere UI oder `ovftool` / Datastore-Upload einspielen.
5. Neue VM mit den in `vm-config.json` dokumentierten Parametern (vCPU, RAM, BIOS/UEFI, SCSI-Controller, NIC-Typ, ohne sofortige Produktiv-NIC-Verbindung) registrieren und die hochgeladenen VMDKs anhaengen.
6. VM isoliert booten, Dateisystemkonsistenz und Dienste pruefen, erst danach produktiv vernetzen.

### 4.2 Restore-Pfad B: Direkter Restore nach Proxmox VE

Nutzen Sie diesen Pfad, wenn eine Ziel-VM auf Proxmox VE aus dem ZeroLog-Backup-Archiv neu aufgebaut werden muss:

1. Integritaet des Backup-Archivs gegen `manifest.json` verifizieren.
2. Arbeitskopie der Archiv-VMDKs in ein kontrolliertes, erlaubtes Staging-Verzeichnis kopieren (Archiv bleibt read-only).
3. Ziel-Disk-Format entsprechend dem Ziel-Storage konvertieren (`raw` fuer LVM-thin/ZFS/Ceph RBD, `qcow2` fuer Directory/NFS), immer mit explizitem `-f vmdk`:

```bash
qemu-img convert -f vmdk -O raw /staging/restore/disk-0.vmdk /staging/restore/disk-0.raw
qemu-img info /staging/restore/disk-0.raw
```

4. Ziel-VM auf dem Proxmox-VE-Node (mit freier VMID und isolierter NIC `link_down=1`) anlegen und Disk in einen **explizit freigegebenen** Storage importieren (Beispiel ueber PVE-API oder dokumentierte Administration auf dem Ziel-Node):

```bash
# Beispiel fuer manuelle Administrator-Wiederherstellung auf einem PVE-Node
# (ERLAUBTER_STORAGE darf niemals ein ueber storage_denylist gesperrtes Storage sein):
qm create <FREIE_VMID> --name "<vm-name>-restore" --memory <RAM_MB> --cores <CORES> --scsihw virtio-scsi-pci
qm disk import <FREIE_VMID> /staging/restore/disk-0.raw <ERLAUBTER_STORAGE>
qm set <FREIE_VMID> --scsi0 <ERLAUBTER_STORAGE>:vm-<FREIE_VMID>-disk-0
qm set <FREIE_VMID> --net0 virtio,bridge=<BRIDGE>,link_down=1
```

5. Bei UEFI-VMs `bios: ovmf` und `efidisk0` (plus `tpmstate0` bei Windows 11 / Server 2025) gemaess `vm-config.json` setzen.
6. VM isoliert starten, Boot und Datenbestand pruefen, erst nach Bestaetigung dass kein Split-Brain zur Quelle besteht die NIC aktivieren.

## 5. Regelmaessige Pruefungen im Betrieb

- Vor jeder Migrationswelle mindestens einen vollstaendigen Backup-Write + Verify + Restore-Test auf einer isolierten Test-VM durchfuehren.
- Backup-Speicherplatz vor Start grosser Wellen mit mindestens 25 % Puffer pruefen.
- Nach Abschluss und formaler Abnahme (`COMPLETED`) obliegt die Aufbewahrungs- und Loeschfrist der Backup-Archive ausschliesslich der Backup-Richtlinie des Betreibers.
