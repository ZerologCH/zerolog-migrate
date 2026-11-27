# Release-Checkliste: ZeroLog Migrate

Stand: 2026-11-28

Jedes oeffentliche oder interne Release (ab M4) muss alle folgenden Pruefpunkte vollstaendig und dokumentiert erfuellen. Ungepruefte Hypervisor- oder Plattform-Kombinationen muessen in `docs/compatibility/SUPPORT-MATRIX.md` weiterhin ehrlich als `unverified` markiert bleiben.

## 1. Governance und Lizenz-Gate

- [x] **Lizenzentscheidung (`B-002` / `D-006`) abgeschlossen:** Projektlizenz ist als **`MIT`** festgelegt.
- [x] `LICENSE`-Datei (`MIT`) im Repository-Root vorhanden und konsistent mit `Cargo.toml` sowie `web/package.json`.
- [ ] Keine unzulaessigen Drittlizenzen im Dependency-Graph (`cargo deny check` gruen).
- [ ] Keine proprietaeren VDDK-Dateien und keine Windows-VirtIO-ISOs im Repository, im Release-Tarball oder im Docker-Image enthalten.
- [ ] `THIRD-PARTY-NOTICES.txt` aus aktuellen SBOMs erzeugt.

## 2. Code-, Test- und Sicherheits-Gates

- [ ] Sauberer Git-Stand (keine untracked/uncommitted Aenderungen) auf dem Release-Tag.
- [ ] Rust-Formatierung und Lints fehlerfrei:
  ```bash
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets -- -D warnings
  ```
- [ ] Gesamte Rust-Testsuite (Unit, Property, Contract, Integration, Fault-Injection, Security, reale lokale `qemu-img`-Tests) gruen:
  ```bash
  cargo test --workspace
  ```
- [ ] WASM-Build (`wasm-pack build crates/migrate-wasm --target web`) fehlerfrei und ohne OS-/Netzwerkabhaengigkeiten.
- [ ] Web-Frontend-Tests und Playwright-Privacy-E2E-Audit (0 externe Requests nach Initial-Load des Offline-Planers) gruen.
- [ ] Schwachstellen-Scans ohne ungepruefte High/Critical-Befunde:
  ```bash
  cargo audit --deny warnings
  (cd web && npm audit --omit=dev --audit-level=high)
  ```
- [ ] Lab-Skript-Syntax und Schutzregeln verifiziert (`bash -n tests/lab/run-lab-acceptance.sh`).

## 3. Reproduzierbarer Build und SBOM

- [ ] `Cargo.lock` und `web/package-lock.json` sind eingecheckt und aktuell.
- [ ] Alle Base-Images in `docker/Dockerfile` (`node:24-slim`, `rust:1.85-bookworm`, `debian:bookworm-slim`) sind auf feste SHA-256-Digests gepinnt; Debian-Runtime-Pakete (`ca-certificates`, `qemu-utils`, `tini`) sind fuer das Release dokumentiert/gepinnt.
- [ ] Release-Binary gebaut (`cargo build --release --locked -p migrate-cli`).
- [ ] Container-Image gebaut und Non-Root-Ausfuehrung (UID `10001`), fehlendes `--privileged` und `/api/v1/health` verifiziert.
- [ ] CycloneDX-SBOMs erzeugt:
  - `sbom-rust.cdx.json` (`cargo cyclonedx --format json --spec-version 1.5 --all-features`)
  - `sbom-web.cdx.json` (`@cyclonedx/cyclonedx-npm`)
  - `sbom-container.cdx.json` (`syft zerolog/migrate-runner:<version> -o cyclonedx-json`)

## 4. Pruefsummen und Signierung (`SHA256SUMS` + signiertes Manifest)

- [ ] Release-Artefakte gesammelt (Linux-Binary-Tarball, Offline-Planer-Static-Bundle, SBOMs, `THIRD-PARTY-NOTICES.txt`, ggf. Container-Image-Digest).
- [ ] `SHA256SUMS` ueber alle Release-Artefakte erzeugt:
  ```bash
  sha256sum zerolog-migrate-*.tar.gz sbom-*.cdx.json THIRD-PARTY-NOTICES.txt > SHA256SUMS
  ```
- [ ] `SHA256SUMS` und Release-Manifest kryptografisch signiert (z.B. `minisign -Sm SHA256SUMS` oder `gpg --detach-sign --armor SHA256SUMS`; Container-Image zusaetzlich via `cosign sign`).
- [ ] Verifikation der Signatur und Pruefsummen auf einem unabhaengigen System erfolgreich nachvollzogen (`sha256sum -c SHA256SUMS`).

## 5. Clean-Install-, Offline-Start- und DB-Migrations-Checks

- [ ] **Clean-Install-Check:** Installation des Release-Binaries bzw. Docker-Images auf einem frischen Linux-System (nur `ca-certificates`, `qemu-utils`, `tini`).
- [ ] **Offline-Start-Check:** Start des Runners in einer Umgebung ohne Internetzugang (`--network none` fuer Docker oder gesperrter Internet-Egress). Pruefen:
  - Dienst startet sauber,
  - `GET /api/v1/health` liefert HTTP 200 (mit `Host: 127.0.0.1:8080`),
  - Bootstrap-Token wird mit Modus `0600` angelegt und erscheint nicht in Logs,
  - Offline-Planer laedt alle Assets lokal ohne externe Requests.
- [ ] **SQLite-Migrations-Check:**
  - Datenbank aus der Vorgaengerversion mit offenen/abgeschlossenen Testjobs einspielen,
  - neue Runner-Version starten,
  - Schema-Migration laeuft verlustfrei und idempotent durch,
  - bestehende Jobs und offene Intents bleiben konsistent lesbar (`RECOVERY_REQUIRED` greift korrekt bei offenen Intents).
- [ ] **Plan-Schema-Kompatibilitaet:** Alte gespeicherte Plaene (0.x bzw. fruehere 1.x-Minor-Versionen) werden deterministisch migriert oder bei inkompatibler Major-Version klar abgelehnt.

## 6. Dokumentation und Abschluss

- [ ] `docs/compatibility/SUPPORT-MATRIX.md` spiegelt exakt wider, welche Kombinationen durch reale Lab-Laeufe (`tests/lab/run-lab-acceptance.sh`) verifiziert wurden und welche `unverified` bleiben.
- [ ] `docs/development/STATUS.md`, `docs/development/TEST-MATRIX.md` und `docs/development/BLOCKERS.md` aktualisiert.
- [ ] Release-Notes enthalten Breaking Changes, Sicherheitskorrekturen, bekannte Einschraenkungen und Verifikationshinweise.
