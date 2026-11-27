# ADR-0003: Zustandsmaschine, Persistenzjournal (SQLite) und Reconciliation

Status: Accepted (M0)
Datum: 2026-11-27

## Kontext

Eine unterbrochene VM-Migration darf weder zu Split-Brain (Quelle und Ziel gleichzeitig produktiv im Netz) noch zu stillen Doppel-Imports oder Datenverlust fuehren.

## Entscheidung

1. **Explizite Zustandsmaschine pro Job und pro VM:**
   - Regelpfad: `DRAFT` -> `VALIDATED` -> `AWAITING_APPROVAL` -> `QUEUED` -> `PREFLIGHT` -> `SHUTDOWN` -> `EXPORT` -> `BACKUP` -> `CONVERT` -> `CREATE_TARGET` -> `IMPORT_DISKS` -> `VERIFY_ISOLATED` -> `AWAITING_CUTOVER` -> `CUTOVER` -> `VERIFY_SERVICE` -> `AWAITING_ACCEPTANCE` -> `COMPLETED`.
   - Steuer- und Ausnahmezustaende: `PAUSE_REQUESTED`, `PAUSED`, `CANCEL_REQUESTED`, `CANCELLED`, `FAILED`, `RECOVERY_REQUIRED`, `ROLLBACK_REQUESTED`, `ROLLING_BACK`, `ROLLED_BACK`.
   - Uebersprungene Schritte (z.B. genehmigter Backup-Skip) werden explizit mit Begruendung und Skip-Token-ID im Journal festgehalten.

2. **SQLite im WAL-Modus (`rusqlite` bundled):**
   - Keine externe Datenbankabhaengigkeit fuer den lokalen Runner.
   - Transaktionale Zustandsuebergaenge mit monoton steigender Event-Sequenznummer fuer zuverlaessiges WebSocket-Reconnect.
   - **Intent-vor-Mutation:** Vor jeder externen Mutation (Shutdown, Export, Create VM, Import Disk, Cutover, Rollback) wird ein `intent`-Eintrag mit erwarteter Operation, Objekt-ID und Idempotency-Key committet. Nach Abschluss folgt das `outcome` inklusive PVE-UPID / Checksum / Ergebnis.

3. **Crash-Reconciliation:**
   - Beim Neustart des Runners werden alle Jobs mit offenem Intent in den Zustand `RECOVERY_REQUIRED` ueberfuehrt oder gegen den Live-State des Providers abgeglichen (read-only Check von VM-Status, UPID-Task, existierender VMID).
   - Keine blinden Retries fuer `CREATE_TARGET`, `IMPORT_DISKS`, `SHUTDOWN`, `CUTOVER` oder `BOOT`.
   - Jede Ambiguitaet (z.B. Verbindungsverlust waehrend `CUTOVER` oder unklare Ziel-VM-Eigentuemerschaft) zwingt zu `RECOVERY_REQUIRED` und manueller Klaerung.

4. **Phasengebundener Rollback:**
   - Vor produktivem Zielbetrieb (`< CUTOVER`): Ziel sicher stoppen und isolieren; Quelle nur starten, wenn urspruenglich `powered_on`.
   - Nach isoliertem Test (`VERIFY_ISOLATED` / `AWAITING_CUTOVER`): gleiche Logik erst nach expliziter Bestaetigung, dass Testdaten verworfen werden duerfen.
   - Ab produktivem Zielbetrieb (`>= CUTOVER`): automatischer Rueckstart der Quelle ist **gesperrt** (`MIG-ROLLBACK-PROD-BLOCKED`), da produktive Schreibvorgaenge auf dem Ziel stattgefunden haben koennen.
   - Keine automatische Loeschung von Ziel-VMs, Volumes oder Quell-VMs.
