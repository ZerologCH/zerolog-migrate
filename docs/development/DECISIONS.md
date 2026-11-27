# Architektur- und Produktentscheidungen

Stand: 2026-11-28

| ID | Thema | Entscheidung / Stand | Begruendung |
|---|---|---|---|
| D-001 | Repository-Ablage | Eigenstaendiges oeffentliches Repository (`https://github.com/ZerologCH/zerolog-migrate`) mit eigener `Cargo.toml`, `web/` und `schemas/` ohne Laufzeitabhaengigkeit auf ZeroLog | Saubere Open-Source-Struktur bei gleichzeitiger Integration des statischen Offline-Planers unter `zerolog.ch/migrate` |
| D-002 | Rust Edition | Rust 2021 (`rust-version = "1.82"`) | Maximale Kompatibilitaet fuer Linux/WASM und moderne Toolchains |
| D-003 | Persistenz | SQLite (`rusqlite` bundled) im WAL-Modus | Keine externe DB-Abhaengigkeit fuer lokalen Runner, ACID-Transaktionen fuer Intent-Log |
| D-004 | Offline-Planer Integration | Separater statischer Vite-Build fuer `/migrate` unter `zerolog.ch/migrate` mit eigener CSP (`default-src 'none'`, `script-src 'self' 'wasm-unsafe-eval'`, `connect-src 'self'`) | Verhindert Einfluesse gemeinsamer Website-Skripte, kein Service-Worker-Cache, nachweisbar Zero-Upload |
| D-005 | UI-Designsystem | Uebernahme der ZeroLog-Tokens (semantische Light/Dark-Tokens), keine externen Fonts/CDNs | Einheitliches minimalistisches Erscheinungsbild in Light und Dark Mode |
| D-006 | Lizenz | `MIT` (beschlossen am 2026-11-28, `LICENSE` im Root) | Maximale Offenheit, breite Enterprise- und Community-Kompatibilitaet |
| D-007 | S3-Backup | Nur explizit erlaubter, lokal betriebener Endpoint im Standardmodus | Keine unbewusste Cloud-Datenuebertragung |
| D-008 | Storage-Schutz | Konfigurierbare `storage_allowlist` und `storage_denylist` im Produkt; Lab-Skripte erzwingen zusaetzlich explizite Allowlist/Denylist inkl. Mountpoint- und `realpath`-Pruefung | Produkt bleibt generisch und schuetzt gesperrte Storages vor jedem Schreibvorgang |
