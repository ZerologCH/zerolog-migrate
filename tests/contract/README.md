# Kontrakttests (`tests/contract/`)

Die Vertragsquelle fuer alle Datenmodelle von ZeroLog Migrate ist `schemas/migration-plan.v1.schema.json`.

## Abgedeckte Kontrakte

1. **Rust-Schema-Kontrakt (`crates/migrate-core/tests/contract_schema.rs`):**
   - Verifiziert 1:1-Uebereinstimmung aller serialisierten Felder, Pflichtfelder (`required`), Verbot zusaetzlicher Felder (`additionalProperties: false`) und aller Enum-Werte gegen `schemas/migration-plan.v1.schema.json`.
   - Verifiziert kanonischen SHA-256-Plan-Digest und Export/Import-Roundtrip.
2. **WASM-Native-Paritaet (`crates/migrate-wasm/src/lib.rs`):**
   - Verifiziert identischen Plan-Digest, Validierungsergebnisse, Auto-Mapping, Config-Generierung und CSV-Export ueber dieselben `migrate-core`-Funktionen.
3. **Legacy-Migration & Secret-Schutz (`crates/migrate-core/tests/core_suite.rs`):**
   - Deterministische Migration von `tests/fixtures/plans/legacy_v0_9_plan.json` (`0.9.0` -> `1.0.0`).
   - Harte Ablehnung unbekannter Major-Versionen (`2.0.0`) und eingebetteter Secrets (`tests/fixtures/adversarial/`).

## Ausfuehrung

```bash
cargo test -p migrate-core --test contract_schema
cargo test -p migrate-core -p migrate-wasm
```
