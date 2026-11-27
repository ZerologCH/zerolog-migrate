# Cold-Migration-Datenpfad und Zustandsmaschine

Stand: 2026-11-27

Dieses Dokument beschreibt den technischen Ablauf einer Cold-Migration von VMware ESXi/vCenter zu Proxmox VE ohne proprietaeres VDDK, einschliesslich aller 17 Regelzustaende, 9 Steuer- und Ausnahmezustaende, Intent-vor-Mutation-Protokollierung, Lease-Heartbeats, Backup-Verifikation und Cutover-Schutzmechanismen.

Hinweis zum Verifikationsstand: Der Datenpfad ist gegen HTTP-Protokoll-Stubs, Fake-Provider und reale lokale `qemu-img`-Laeufe getestet. Reale Lab-Laeufe gegen ESXi/vCenter und Proxmox VE sind noch ausstehend (`unverified`, siehe [SUPPORT-MATRIX.md](../compatibility/SUPPORT-MATRIX.md) und [BLOCKERS.md](../development/BLOCKERS.md)).

## 1. Zustandsmaschine (17 Regelzustaende + 9 Steuer-/Ausnahmezustaende)

### Regelpfad (17 Zustaende)

```mermaid
stateDiagram-v2
    [*] --> DRAFT
    DRAFT --> VALIDATED
    VALIDATED --> AWAITING_APPROVAL
    AWAITING_APPROVAL --> QUEUED
    QUEUED --> PREFLIGHT
    PREFLIGHT --> SHUTDOWN
    SHUTDOWN --> EXPORT
    EXPORT --> BACKUP
    BACKUP --> CONVERT
    CONVERT --> CREATE_TARGET
    CREATE_TARGET --> IMPORT_DISKS
    IMPORT_DISKS --> VERIFY_ISOLATED
    VERIFY_ISOLATED --> AWAITING_CUTOVER
    AWAITING_CUTOVER --> CUTOVER
    CUTOVER --> VERIFY_SERVICE
    VERIFY_SERVICE --> AWAITING_ACCEPTANCE
    AWAITING_ACCEPTANCE --> COMPLETED
    COMPLETED --> [*]
```

### Steuer- und Ausnahmezustaende (9 Zustaende)

```mermaid
flowchart TD
    ACTIVE["Aktiver Zustand (PREFLIGHT bis VERIFY_SERVICE)"]
    ACTIVE -->|"Pause angefordert"| PAUSE_REQ["PAUSE_REQUESTED"]
    PAUSE_REQ -->|"Sicherer Haltepunkt erreicht"| PAUSED["PAUSED"]
    PAUSED -->|"Fortsetzen"| ACTIVE

    ACTIVE -->|"Abbruch angefordert"| CANCEL_REQ["CANCEL_REQUESTED"]
    CANCEL_REQ -->|"Sauber gestoppt"| CANCELLED["CANCELLED"]

    ACTIVE -->|"Deterministischer Fehler"| FAILED["FAILED"]
    ACTIVE -->|"Crash / offener Intent / Ambiguitaet"| RECOVERY["RECOVERY_REQUIRED"]
    RECOVERY -->|"Manuell geklaert"| ACTIVE
    RECOVERY -->|"Rollback gewaehlt (< CUTOVER)"| RB_REQ["ROLLBACK_REQUESTED"]

    ACTIVE -->|"Rollback angefordert (< CUTOVER)"| RB_REQ
    RB_REQ --> RB_RUN["ROLLING_BACK"]
    RB_RUN --> RB_DONE["ROLLED_BACK"]
    RB_RUN -->|"Fehler beim Rollback"| RECOVERY
```

Ueberblick ueber alle 26 Zustaende:
- **17 Regelzustaende:** `DRAFT`, `VALIDATED`, `AWAITING_APPROVAL`, `QUEUED`, `PREFLIGHT`, `SHUTDOWN`, `EXPORT`, `BACKUP`, `CONVERT`, `CREATE_TARGET`, `IMPORT_DISKS`, `VERIFY_ISOLATED`, `AWAITING_CUTOVER`, `CUTOVER`, `VERIFY_SERVICE`, `AWAITING_ACCEPTANCE`, `COMPLETED`.
- **9 Steuer- und Ausnahmezustaende:** `PAUSE_REQUESTED`, `PAUSED`, `CANCEL_REQUESTED`, `CANCELLED`, `FAILED`, `RECOVERY_REQUIRED`, `ROLLBACK_REQUESTED`, `ROLLING_BACK`, `ROLLED_BACK`.

Uebersprungene Schritte (z.B. ein explizit genehmigter Backup-Skip ueber das Skip-Gate) bleiben im Zustandsjournal sichtbar und werden mit Begruendung, Operator-Session und `skip_token_id` dokumentiert.

## 2. Intent-vor-Mutation (SQLite WAL)

Vor jeder externen Zustandsaenderung an Quelle, Backup-Ziel, Staging-Dateisystem oder Proxmox VE committet der Orchestrator eine SQLite-Transaktion:

1. **Intent schreiben:** Operationstyp (`shutdown`, `export_start`, `backup_write`, `convert`, `create_target`, `import_disk`, `cutover`, `rollback`), Ziel-Objekt-ID (z.B. VM-MoRef, Ziel-VMID, Disk-Index), eindeutiger `idempotency_key` und Zeitstempel.
2. **Externe Operation ausfuehren:** Provider-Aufruf mit explizitem Timeout und Abbruch-Handling.
3. **Outcome schreiben:** Ergebnis (`succeeded`, `failed`, `ambiguous`), externe Referenz (z.B. PVE-UPID, SHA-256-Pruefsumme, Export-Manifest) und neue Zustandsnummer.

Bei einem Absturz oder Neustart des Runners erkennt die Reconciliation jeden offenen Intent ohne Outcome:
- Der Job wird in `RECOVERY_REQUIRED` ueberfuehrt.
- Fuer `SHUTDOWN`, `CREATE_TARGET`, `IMPORT_DISKS`, `CUTOVER` und `BOOT` erfolgen **keine** blinden automatischen Retries.
- Ein Read-Only-Abgleich (VM-Power-State, PVE-UPID-Status, VMID-Ownership-Marker) zeigt den realen Stand fuer die kontrollierte Weiterfuehrung (siehe [RECOVERY-ROLLBACK-RUNBOOK.md](../operations/RECOVERY-ROLLBACK-RUNBOOK.md)).

## 3. Schritt-fuer-Schritt-Datenpfad

```mermaid
flowchart LR
    S1["1. PREFLIGHT (Live-Checks + Storage-Policy)"] --> S2["2. SHUTDOWN (Graceful + Off-Poll)"]
    S2 --> S3["3. EXPORT (HttpNfcLease + Heartbeat + SHA-256)"]
    S3 --> S4["4. BACKUP (Archiv + Manifest + Verify)"]
    S4 --> S5["5. CONVERT (VMDK-Check + qemu-img -f vmdk)"]
    S5 --> S6["6. CREATE_TARGET + IMPORT_DISKS (PVE API + UPID)"]
    S6 --> S7["7. VERIFY_ISOLATED (NICs getrennt)"]
    S7 --> S8["8. CUTOVER (Double-Check Quelle Off + NICs an)"]
```

### Schritt 1: `DRAFT` -> `VALIDATED` -> `AWAITING_APPROVAL` -> `QUEUED`
- Plan-JSON wird gegen `migration-plan.v1.schema.json` validiert; `plan_digest` wird berechnet und fixiert.
- Multi-VM-Abhaengigkeiten (Boot-Reihenfolge / DAG) werden auf Zyklen geprueft.
- Persistente VM-Sperre verhindert parallele Jobs fuer dieselbe Quell-VM.
- Falls `backup_policy.enabled = false`, blockiert der Runner den Start bis ein gueltiges, serverseitiges Skip-Token ueber `POST /api/v1/backup/skip-gate` vorliegt (15 Minuten gueltig, einmalig, gebunden an Session-ID, `plan_digest` und konkrete VM-Liste).

### Schritt 2: `PREFLIGHT`
- Live-Re-Check der Quell-VM (Power-State, Snapshots, Disks, Firmware BIOS/UEFI, Hardware-Version, Guest-OS) und des Ziel-PVE-Clusters (Quorum, freie VMID, Storage-Kapazitaet, Netzwerk-Bridges/VLANs).
- Pruefung der `storage_allowlist` und `storage_denylist` gegen Storage-ID, Mountpoint und aufgeloesten kanonischen Pfad (harte Ablehnung bei Treffer auf verbotenem Storage oder fehlender Allowlist-Freigabe).
- Pruefung des verfuegbaren Staging-Platzes fuer Export + Konvertierung inklusive Sicherheitsreserve.
- Capability-Pruefung fuer Guest-Anpassung (z.B. Warnung/Block bei Windows-VirtIO-Umstellung ohne `virt-v2v` oder vorinstallierte VirtIO-Treiber).

### Schritt 3: `SHUTDOWN`
- Speichert den urspruenglichen Power-State (`originally_powered_on`) fuer spaetere Rollback-Entscheidungen.
- Intent `shutdown` committen.
- Aufruf `SourceControl::graceful_shutdown` (`ShutdownGuest` ueber VMware Tools) mit Polling bis `poweredOff`.
- `hard_poweroff` wird nur ausgefuehrt, wenn im Plan und in der Ausfuehrungsfreigabe explizit zugelassen.
- Vor Eintritt in `EXPORT` muss die Quell-VM nachweislich `poweredOff` sein.

### Schritt 4: `EXPORT` (VMware `HttpNfcLease`, ohne VDDK)
1. `SourceExport::prepare_export` ruft `ExportVm` ueber die vSphere Web Services API auf.
   - Verweigert ESXi Free oder eine eingeschraenkte Lizenz `ExportVm`, bricht der Runner sauber mit Diagnosecode `MIG-SRC-LICENSE-EXPORT-DENIED` ab und verweist auf den dokumentierten manuellen OVF/OVA/VMX-Importpfad.
2. Polling bis `lease.state == ready` und Auslesen der `HttpNfcLeaseDeviceUrl`-Liste.
3. **SSRF- und Host-Schutz:** Jede Device-URL wird strikt gegen die bekannten, autorisierten Inventory-Hosts (vCenter/ESXi) geprueft. Blinde HTTP-Redirects sind deaktiviert; Zugangsdaten und Cookies werden niemals an fremde Hosts weitergeleitet.
4. **Streaming-Download mit Heartbeat:**
   - Jede Disk wird als `<disk-id>.vmdk.partial` in das isolierte Job-Staging-Verzeichnis gestreamt.
   - Waehrend des Transfers sendet ein periodischer Task `HttpNfcLeaseProgress`-Heartbeats, um einen vorzeitigen Lease-Abbruch zu verhindern.
   - Ein Token-Bucket-Limiter begrenzt die Bandbreite gemaess `execution_settings.bandwidth_limit_mbps`.
   - Waehrend des Streamings wird fortlaufend die SHA-256-Pruefsumme berechnet.
   - Erst nach vollstaendigem Transfer wird `.partial` atomar in den finalen Dateinamen umbenannt. Da `HttpNfcLease` im Regelfall keine garantierte Range-Resume-Semantik ueber Lease-Ablauf bietet, taeuscht der Runner kein Resume vor (`supports_resume = false`).
5. Abschluss ueber `HttpNfcLeaseComplete` (oder im Fehlerfall `HttpNfcLeaseAbort`).

### Schritt 5: `BACKUP` (Standardmaessig aktiviert)
- Intent `backup_write` committen.
- Schreibt die exportierten Original-Disks samt VM-Metadaten und `manifest.json` (inklusive SHA-256 pro Datei, Zeitstempel, `plan_digest`, Quell-VM-ID) in das konfigurierte Backup-Ziel (`nfs`, `smb`, `local_directory`, `s3_local` oder `pbs`).
- Bei `verify_after_write: true` (Standard) liest der Runner das geschriebene Archiv zurueck und verifiziert jede Datei gegen den SHA-256-Wert im Manifest.
- Keine automatische Loeschung bestehender Backups durch den Runner.

### Schritt 6: `CONVERT` (ausschliesslich auf Staging-Kopien)
1. **Untrusted-VMDK-Validierung:** Vor jedem `qemu-img`-Aufruf prueft der Runner VMDK-Deskriptoren und Dateipfade auf Pfadtraversal (`..`), Symlinks, absolute Pfade, externe Backing-Files sowie Netzwerk-Backings (`http://`, `https://`, `nbd://`, `rbd://`, `ssh://`). Verdaechtige Deskriptoren blockieren sofort.
2. **Sichere Prozessausfuehrung:** `qemu-img convert` wird ausschliesslich ueber `Command::new` mit expliziter Argumentliste und **ohne** Shell-Interpolation aufgerufen.
3. **Explizites Eingabeformat:** `-f vmdk` wird immer explizit gesetzt (keine unsichere Format-Autodetection).
4. **Zielformat nach Storage-Faehigkeit:** `raw` fuer Block-/Volume-Storages (LVM-thin, ZFS, Ceph RBD), `qcow2` oder `raw` fuer dateibasierte Storages (Directory, NFS).
5. **Integritaetspruefung:** `qemu-img check` (wo formatabhaengig unterstuetzt) plus SHA-256-Berechnung des konvertierten Ziel-Images.
6. **Guest-Anpassung:** Optionaler `virt-v2v`-Aufruf nur wenn auf dem Host verfuegbar und kompatibel; andernfalls transparente Capability-Meldung.

### Schritt 7: `CREATE_TARGET` und `IMPORT_DISKS`
- Intent `create_target` committen.
- `TargetProvisioning::check_vmid` prueft, ob die Ziel-VMID frei ist oder bereits den eigenen `zerolog-migrate`-Ownership-Marker desselben Jobs traegt. Fremde bestehende VMIDs werden hart abgelehnt.
- Erzeugung einer **gestoppten** VM ueber `POST /api2/json/nodes/{node}/qemu` mit Ziel-Hardware (CPU, RAM, BIOS/OVMF-UEFI, TPM falls konfiguriert, SCSI-Controller, Boot-Order).
- **Netzwerk-Isolation:** Alle NICs der neuen Ziel-VM werden initial getrennt (`link_down=1`) oder in ein konfiguriertes isoliertes Testnetz gehaengt, um IP-/MAC-Konflikte auszuschliessen.
- Intent `import_disk` pro Disk committen.
- Disk-Import ueber dokumentierte PVE-API (PVE 8.2+ / 9.x) bzw. explizit konfiguriertes Shared Staging auf einem Allowlist-Storage. Niemals stiller Root-SSH-Fallback.
- Fortschritt und Erfolg jedes Import-Tasks werden ueber PVE-UPID-Polling (`/api2/json/nodes/{node}/tasks/{upid}/status`) verifiziert und im Journal festgehalten.

### Schritt 8: `VERIFY_ISOLATED` und `AWAITING_CUTOVER`
- Optionaler Boot der Ziel-VM im isolierten Zustand (NICs getrennt oder isoliertes VLAN) zur Pruefung von Bootloader, Kernel/Windows-Start, Storage-Erkennung und Konsole.
- Uebergang in `AWAITING_CUTOVER`: Der Operator prueft den isolierten Zustand und gibt den produktiven Cutover explizit frei.

### Schritt 9: `CUTOVER`, `VERIFY_SERVICE`, `AWAITING_ACCEPTANCE`, `COMPLETED`
- **Cutover-Sicherheitspruefung (Split-Brain-Schutz):**
  1. Intent `cutover` committen.
  2. Live-Abfrage `SourceInventory::power_state`: Die Quell-VM **muss** weiterhin `poweredOff` sein. Ist die Quelle eingeschaltet oder nicht eindeutig erreichbar, blockiert der Cutover sofort (`RECOVERY_REQUIRED`).
  3. Produktive Netzwerkkonfiguration auf Ziel-VM aktivieren (`link_down=0` / Produktiv-Bridge+VLAN) und Ziel-VM starten (sofern `power_on_target: true`).
- **Ab diesem Zustand (`>= CUTOVER`) ist der automatische Quell-Rollback dauerhaft gesperrt (`MIG-ROLLBACK-PROD-BLOCKED`)**, da produktive Schreibvorgaenge auf dem Ziel stattgefunden haben koennen.
- `VERIFY_SERVICE`: Operator oder konfigurierte Checks pruefen die Dienste auf der Ziel-VM.
- `AWAITING_ACCEPTANCE` -> `COMPLETED`: Formale Abnahme durch den Operator. Die Quell-VM bleibt als inaktive Reserve unberuehrt auf VMware erhalten (keine automatische Loeschung).
