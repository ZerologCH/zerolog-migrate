# Crash-Recovery- und Rollback-Runbook: ZeroLog Migrate

Stand: 2026-11-27

Dieses Runbook beschreibt das verbindliche Vorgehen bei Runner-Abstuerzen, Netzwerkunterbruechen, unklaren Zustandsuebergaengen (`RECOVERY_REQUIRED`) sowie beim phasengebundenen Rollback. Oberstes Ziel ist die Verhinderung von Datenverlust und Split-Brain (Quelle und Ziel niemals gleichzeitig produktiv im selben Netz).

## 1. Crash-Recovery und Intent-Reconciliation

ZeroLog Migrate speichert vor jeder externen Mutation einen `intent`-Eintrag im SQLite-WAL-Journal (`<data-dir>/migrate.db`).

### 1.1 Was beim Neustart des Runners geschieht
1. Der Runner oeffnet das SQLite-WAL-Journal im konsistenten Zustand.
2. Da Zugangsdaten standardmaessig ausschliesslich im Prozess-RAM liegen (`Zeroize`), pausieren laufende Jobs nach einem Neustart und fordern eine erneute Credential-Eingabe ueber eine authentifizierte Session an.
3. Alle Jobs mit einem offenen `intent` (ohne `outcome`) werden automatisch in den Zustand **`RECOVERY_REQUIRED`** versetzt.
4. Der Runner fuehrt **keine** blinden Retries fuer `SHUTDOWN`, `CREATE_TARGET`, `IMPORT_DISKS`, `CUTOVER` oder `BOOT` aus.

### 1.2 Schritt-fuer-Schritt-Diagnose bei `RECOVERY_REQUIRED`

1. **Aktuellen Job- und Intent-Status auslesen** (ueber Runner-UI oder CLI):
   - Offenen `intent` pruefen: Operationstyp, Zeitstempel, betroffene VM-ID, Ziel-VMID, PVE-UPID (falls bereits zugewiesen) und `idempotency_key`.
2. **Zugangsdaten erneut bereitstellen** (Read-Only-Check gegen Quelle und Ziel).
3. **Live-Abgleich pro abgebrochener Phase durchfuehren:**

| Unterbrochene Phase | Live-Pruefung auf Quelle / Ziel | Zulaessige Folgeaktion |
|---|---|---|
| `SHUTDOWN` | `SourceInventory::power_state` pruefen | Falls `poweredOff`: als abgeschlossen bestaetigen und mit `EXPORT` fortfahren. Falls `poweredOn`: Shutdown geordnet wiederholen oder Job abbrechen. |
| `EXPORT` | `.partial`-Dateien in `/staging/<job-id>/` und aktive VMware-Leases pruefen | Offene Lease sauber abbrechen (`HttpNfcLeaseAbort` / Timeout abwarten), `.partial`-Dateien verwerfen und `EXPORT` sauber neu starten (kein ungesichertes Resume). |
| `BACKUP` | `manifest.json` und SHA-256 im Backup-Ziel pruefen | Unvollstaendiges Archiv verwerfen bzw. in neuem Versuch vollstaendig schreiben und per `verify` bestaetigen. |
| `CONVERT` | Konvertierte Datei im Staging pruefen | Unvollstaendige Zieldatei loeschen und `CONVERT` aus verifizierter Export-Kopie neu ausfuehren. |
| `CREATE_TARGET` | PVE-VMID und Ownership-Marker (`zerolog-migrate` Tag/Note) pruefen | Existiert die VM bereits mit passendem Job-Ownership-Marker und ist gestoppt: uebernehmen und mit `IMPORT_DISKS` fortfahren. Gehoert die VMID einem fremden Objekt: **sofort abbrechen**, neue freie VMID waehlen. |
| `IMPORT_DISKS` | PVE-Task ueber gespeicherte UPID (`/nodes/{node}/tasks/{upid}/status`) pruefen | Laeuft der UPID-Task noch: Abschluss abwarten. Erfolgreich: Disk-Attachment pruefen und fortfahren. Fehlgeschlagen/abgebrochen: verwaiste unvollstaendige Disk manuell pruefen, bevor erneut importiert wird. |
| `CUTOVER` | **Hoechste Vorsicht:** Power-State und NIC-Zustand von **Quelle und Ziel** pruefen | Niemals automatisch fortsetzen. Sicherstellen, dass hoechstens eine Seite im Produktivnetz aktiv ist. Siehe Abschnitt 2.3 fuer Post-Cutover-Regeln. |

4. **Reconciliation-Entscheidung dokumentieren:** Erst nach eindeutiger Klaerung den Job in der UI/CLI freigeben (`resume` oder geordneter Rollback).

## 2. Phasengebundener Rollback

ZeroLog Migrate unterscheidet strikt drei Rollback-Phasen. In keiner Phase loescht der Runner automatisch Quell-VMs, Ziel-VMs oder Ziel-Volumes.

```mermaid
flowchart TD
    Q["Aktuelle Job-Phase bei Rollback-Anforderung"]
    Q -->|"Phase 1: Vor isoliertem Test (< VERIFY_ISOLATED)"| P1["Ziel stoppen/isolieren; Quelle nur starten falls originally_powered_on = true"]
    Q -->|"Phase 2: Nach isoliertem Test (VERIFY_ISOLATED / AWAITING_CUTOVER)"| P2["Explizite Bestaetigung: Testdaten auf Ziel verwerfen; Ziel stoppen/isolieren; Quelle konditional starten"]
    Q -->|"Phase 3: Ab Produktivbetrieb (>= CUTOVER)"| P3["AUTOMATISCHER ROLLBACK GESPERRT (MIG-ROLLBACK-PROD-BLOCKED) - Kontrollierter manueller Failback noetig"]
```

### 2.1 Phase 1: Pre-Cutover (`< VERIFY_ISOLATED`)
In dieser Phase lief die Ziel-VM noch nicht produktiv und hat keine neuen Produktionsdaten geschrieben.

Ablauf (`ROLLBACK_REQUESTED` -> `ROLLING_BACK` -> `ROLLED_BACK`):
1. Falls eine Ziel-VM angelegt wurde: sicherstellen, dass sie gestoppt ist und alle NICs getrennt (`link_down=1`) sind.
2. Live-Pruefung auf Proxmox VE bestaetigt: Ziel-VM ist `stopped`.
3. Pruefung von `originally_powered_on` im SQLite-Journal:
   - War die Quell-VM vor `SHUTDOWN` eingeschaltet: `SourceControl::start` startet die unveraenderte Quell-VM wieder.
   - War die Quell-VM urspruenglich ausgeschaltet: Quell-VM bleibt ausgeschaltet.
4. Ziel-VM und Staging-Artefakte werden nicht automatisch geloescht; der Operator raeumt sie nach Pruefung manuell auf.

### 2.2 Phase 2: Nach isoliertem Test (`VERIFY_ISOLATED` / `AWAITING_CUTOVER`)
Die Ziel-VM wurde im isolierten Netz gestartet; dabei koennen Test-Logs oder Test-Aenderungen auf der Ziel-VM entstanden sein.

Ablauf:
1. Der Operator bestaetigt explizit ueber die API/UI, dass alle waehrend des isolierten Tests auf der Ziel-VM entstandenen Aenderungen verworfen werden duerfen.
2. Der Runner stoppt die Ziel-VM, trennt/isoliert alle NICs (`link_down=1`) und verifiziert den Zustand `stopped`.
3. Danach erfolgt der konditionale Start der Quell-VM (nur wenn `originally_powered_on = true`).

### 2.3 Phase 3: Post-Cutover (`>= CUTOVER`) -> Automatischer Rollback gesperrt

Sobald die Ziel-VM mit produktivem Netzwerk gestartet wurde (`CUTOVER`, `VERIFY_SERVICE`, `AWAITING_ACCEPTANCE`, `COMPLETED`), koennen Anwendungen, Datenbanken oder Benutzer bereits produktive Daten auf die Ziel-VM geschrieben haben.

- **Technischer Schutz:** Jeder Versuch eines automatischen Rollbacks wird vom Runner hart mit Diagnosecode **`MIG-ROLLBACK-PROD-BLOCKED`** abgewiesen.
- **Grund:** Ein blindes Wiedereinschalten der alten Quell-VM wuerde entweder zu sofortigem Split-Brain (doppelte IPs/Dienste) oder zu stillem Datenverlust der seit dem Cutover geschriebenen Transaktionen fuehren.

#### Kontrolliertes manuelles Failback-Verfahren (Notfall)
Falls nach dem Cutover zwingend auf VMware zurueckgeschwenkt werden muss:

1. **Entscheidung treffen (Datenverlust vs. Ruecksicherung):**
   - **Option A (Anwendungskonsistente Ruecksicherung, bevorzugt):** Produktive Daten seit Cutover auf der PVE-Ziel-VM sichern (z.B. Datenbank-Dump, Anwendungs-Backup, Dateisynchronisation).
   - **Option B (Akzeptierter RPO-Verlust auf Stand vor Cutover):** Nur mit ausdruecklicher Freigabe durch den Systemverantwortlichen.
2. **PVE-Ziel-VM sauber herunterfahren und vom Netz trennen:**
   - Dienste ordentlich stoppen, Ziel-VM herunterfahren (`qm shutdown <VMID>`), NICs auf `link_down=1` setzen und `autostart` deaktivieren.
   - Verifizieren, dass die Ziel-VM vollstaendig `stopped` ist.
3. **Alte VMware-Quell-VM kontrolliert hochfahren:**
   - Quell-VM manuell im vCenter/ESXi starten (zuerst pruefen, dass kein Netzwerk-Konflikt besteht).
4. **Bei Option A:** Gesicherte Delta-Daten von der PVE-VM geordnet in die laufende Anwendung auf der VMware-Quell-VM einspielen.
5. **Funktions- und Datenintegritaetspruefung** mit den Fachverantwortlichen durchfuehren und den Vorfall inklusive Ursache dokumentieren.

## 3. Notfall-Checkliste bei Split-Brain-Verdacht

Falls durch externe manuelle Eingriffe der Verdacht besteht, dass Quelle und Ziel gleichzeitig laufen:
1. Keine panische Loeschung ausfuehren.
2. Sofort pruefen, auf welcher Seite aktive Client-/Datenbankverbindungen bestehen.
3. Die **nicht** massgebliche Instanz sofort vom Netzwerk trennen (`link_down=1` auf PVE bzw. NIC disconnect auf VMware) statt sie sofort auszuschalten, damit forensische Sicherung offener Daten moeglich bleibt.
4. Erst nach Sicherung und Datenabgleich die veraltete Instanz ordentlich herunterfahren.
