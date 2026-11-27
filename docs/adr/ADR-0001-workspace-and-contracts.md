# ADR-0001: Workspace-Struktur, Typvertraege und Provider-Schnittstellen

Status: Accepted (M0)
Datum: 2026-11-27

## Kontext

ZeroLog Migrate besteht aus zwei Laufzeitkontexten: dem oeffentlichen, rein clientseitigen Offline-Planer unter `zerolog.ch/migrate` und dem unabhaengigen lokalen Runner fuer reale Migrationen. Beide muessen identische Plan-Schemas, Validierungsregeln, Kapazitaetsberechnungen und Diagnosecodes verwenden, ohne dass `migrate-core` jemals OS- oder Netzwerkabhaengigkeiten zieht.

## Entscheidung

1. **Workspace-Layout:** Eigenstaendiger Rust-Workspace (`edition = "2021"`, `resolver = "2"`) unter `zerolog-migrate/` mit den Crates:
   - `migrate-core`: deterministische Datenmodelle, Plan-Schema v1, kanonischer SHA-256-Digest, RVTools XLSX/CSV- und VMX-Parser, Mapping-Engine, Validator, PVE-Konfigurationsgeneratoren. Keine OS-, Prozess-, Dateisystem- oder Netzwerkabhaengigkeiten (WASM-faehig).
   - `migrate-wasm`: duenner `wasm-bindgen`-Adapter fuer den Browser Web Worker.
   - `migrate-runner`: Tokio/Axum/SQLite/rustls-Runner mit strikt getrennten Provider-Traits, Transport, Konvertierung, Backup, Orchestrator, State-Journal und Security-Middleware.
   - `migrate-cli`: CLI auf Basis derselben Runner- und Core-Logik.

2. **Kanonisches Schema:** `schemas/migration-plan.v1.schema.json` ist die Vertragsquelle. TypeScript-Typen unter `web/src/types/plan.ts` entsprechen 1:1 den Rust-Modellen und werden per Kontrakttest gegen Drift geprueft. Unbekannte Major-Versionen werden hart abgelehnt; bekannte aeltere 0.x-Plaene werden deterministisch migriert.

3. **Getrennte Provider-Traits (keine generische `execute`-API):**
   - `SourceInventory`: `connect`, `capabilities`, `inventory`, `inspect_vm`, `inspect_disk`, `power_state`.
   - `SourceControl`: `graceful_shutdown`, `start`, `hard_poweroff` (nur mit expliziter Freigabe). Kein `delete`, kein `unregister`, kein Disk-Entfernen.
   - `SourceExport`: `prepare_export`, `open_disk_stream`, `heartbeat`, `finish`, `abort`, `supports_resume`.
   - `TargetInventory`: `nodes`, `storage`, `networks`, `capabilities`, `permissions`, `tasks`.
   - `TargetProvisioning`: `check_vmid`, `create_stopped_vm`, `import_disk`, `attach_disk`, `apply_config`, `boot`, `stop`, `task_status`.
   - `BackupBackend`: `estimate`, `write`, `verify`, `restore`, `list`. Keine automatische Retention-Loeschung.
   - `Converter`: `inspect`, `estimate`, `convert`, `guest_adaptation`, `verify` (ausschliesslich auf Kopien).

4. **Unabhaengigkeit von ZeroLog:** `zerolog-migrate` hat keine Laufzeitabhaengigkeit auf den ZeroLog-Server, keine Cloud-Anbindung, keinen Login-Zwang und kein kostenpflichtiges Feature-Gate. Die Integration unter `zerolog.ch/migrate` liefert ausschliesslich den statischen Offline-Planer-Build mit eigener restriktiver CSP aus.

## Konsequenzen

- Fakes und echte Provider implementieren dieselben Rust-Traits.
- Jede Aenderung an `migrate-core`-Modellen erfordert Abgleich mit `schemas/migration-plan.v1.schema.json` und `web/src/types/plan.ts`.
- Projektlizenz ist als `MIT` festgelegt (`LICENSE` im Repository-Root und `docs/development/DECISIONS.md`).
