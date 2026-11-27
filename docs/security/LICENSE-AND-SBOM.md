# Lizenz, Drittkomponenten, SBOM und Schwachstellenprozess

Stand: 2026-11-28

## 1. Projektlizenz: MIT

**Status: FESTGELEGT (`MIT`, siehe [`LICENSE`](../../LICENSE)).**

ZeroLog Migrate steht unter der **MIT-Lizenz** (Entscheidung `D-006` in [DECISIONS.md](../development/DECISIONS.md), `B-002` in [BLOCKERS.md](../development/BLOCKERS.md) geschlossen):
- Die verbindliche Lizenzdatei liegt unter `LICENSE` im Repository-Root.
- `Cargo.toml` (Workspace sowie alle Crates) und `web/package.json` deklarieren einheitlich `MIT`.
- Das oeffentliche Repository liegt unter `https://github.com/ZerologCH/zerolog-migrate`.
- ZeroLog Migrate bleibt kostenlos, selbst hostbar, ohne Cloud-Zwang, ohne Login-Zwang und ohne kostenpflichtige Feature-Gates.

## 2. Richtlinie fuer Drittabhaengigkeiten (Rust und npm)

Fuer alle direkten und transitiven Workspace-Abhaengigkeiten gelten fuer MIT-Kompatibilitaet folgende Regeln:

- **Zulaessige Lizenzen fuer direkte und transitive Crates/Pakete:** `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `Unicode-3.0`, `BSL-1.0`, `CC0-1.0`.
- **Pruefpflichtig vor Aufnahme:** `MPL-2.0`, `LGPL-2.1`, `LGPL-3.0`.
- **Unzulaessig im Core/Runner/Web-Dependency-Graph:** `GPL-*`, `AGPL-*`, `SSPL-*`, proprietaere oder unlizenzierte Pakete.
- **Ausnahme fuer Laufzeit-Subprozesse:** Externe Werkzeuge auf dem Betriebssystem wie `qemu-img` (GPL-2.0 in `qemu-utils`) oder optionales `virt-v2v` (GPL-2.0) werden ausschliesslich als eigenstaendige Betriebssystemprozesse ueber `Command::new` aufgerufen und nicht statisch oder dynamisch in das Rust-Binary gelinkt. Im Container-Image (`docker/Dockerfile`) unterliegen die installierten Debian-Pakete den jeweiligen Debian-Quellcode- und Notice-Pflichten.

Automatisierte Pruefung ueber `cargo-deny` (falls installiert):

```bash
cargo deny check licenses advisories bans sources
```

## 3. SBOM-Erzeugung und Schwachstellen-Scans

Fuer jedes Release (M4 und spaeter) werden vollstaendige CycloneDX-SBOMs fuer Rust, Web-Frontend und Container-Image erzeugt und zusammen mit den Release-Artefakten signiert abgelegt.

### 3.1 Rust-Workspace (Crates + Security Advisories)

```bash
# CycloneDX SBOM fuer den gesamten Rust-Workspace (JSON-Format)
cargo cyclonedx --format json --spec-version 1.5 --all-features

# Sicherheitsluecken gegen die RustSec Advisory Database pruefen
cargo audit --deny warnings

# Lizenz- und Supply-Chain-Audit
cargo deny check
```

### 3.2 Web-Frontend (`web/`)

```bash
cd web

# npm-Schwachstellenpruefung (Produktivabhaengigkeiten)
npm audit --omit=dev --audit-level=high

# CycloneDX SBOM fuer das Frontend erzeugen
npx --yes @cyclonedx/cyclonedx-npm --output-format JSON --output-file ../sbom-web.cdx.json
```

### 3.3 Container-Image (auf Build-Host mit Docker/Syft)

```bash
# Image-SBOM inklusive Debian-Pakete (ca-certificates, qemu-utils, tini) und Binary
syft zerolog/migrate-runner:<version> -o cyclonedx-json=sbom-container.cdx.json

# Vulnerability-Scan des finalen Images
grype sbom:sbom-container.cdx.json --fail-on high
```

## 4. Drittanbieter-Hinweise und Lizenzgrenzen (VirtIO und VDDK)

### 4.1 VirtIO-Treiber fuer Windows-Guests (`virtio-win`)
- ZeroLog Migrate buendelt **keine** `virtio-win`-ISO-Dateien und keine signierten Windows-Treiberbinaris.
- Falls Betreiber Windows-VMs auf VirtIO umstellen moechten, beschaffen sie signierte VirtIO-Treiber direkt aus der offiziellen Quelle (Fedora/Red Hat `virtio-win`, BSD-3-Clause / GPL-kompatible Komponenten laut Upstream-Notice) und installieren sie entweder vor dem Export in der Quell-VM oder binden sie lokal fuer `virt-v2v` ein.

### 4.2 VMware / Broadcom VDDK (M5-Abgrenzung)
- ZeroLog Migrate (Cold-MVP M1 bis M4) verwendet **kein** VDDK und buendelt **niemals** VDDK-Bibliotheken (`libvixDiskLib.so` o.ae.) im Repository, in Releases oder in Docker-Images.
- VDDK unterliegt einer proprietaeren VMware/Broadcom-SDK-Lizenz mit eingeschraenkter Weiterverbreitung.
- Sollte M5 spaeter eine optionale Warm-Migration ueber VDDK/CBT einfuehren, geschieht dies ausschliesslich ueber eine getrennte, vom Betreiber selbst lizenzierte und lokal bereitgestellte Read-Only-Einbindung (z.B. `/opt/vddk:ro`), ohne Weitergabe proprietaerer Dateien durch ZeroLog.

### 4.3 `THIRD-PARTY-NOTICES`
Vor jedem oeffentlichen Release wird aus den erzeugten CycloneDX-SBOMs eine gebuendelte `THIRD-PARTY-NOTICES.txt` (Rust-Crates, Web-Bundles und bei Container-Releases die Debian-Paket-Copyrights) erstellt und dem Release-Archiv beigelegt.

## 5. Prozess fuer Sicherheitsmeldungen (Vulnerability Response)

1. **Meldung:** Sicherheitsluecken werden vertraulich ueber den dokumentierten Security-Kontakt des Betreibers gemeldet (keine oeffentlichen Issues fuer nicht gepatchte Schwachstellen mit Exploit-Details).
2. **Eingangsbestaetigung und Triage:**
   - Eingangsbestaetigung innerhalb von 2 Werktagen.
   - Bewertung nach Auswirkung auf Vertraulichkeit (Secret-Leak, Zero-Upload-Verletzung), Integritaet (Quell-VM-Schutz, Storage-Allowlist-Bypass) und Split-Brain-Schutz.
3. **Behebung und Regressionstest:**
   - Kritische und hohe Luecken (z.B. Auth-Bypass, SSRF, Path Traversal, Command Injection, Storage-Bypass) erhalten vorrangig einen Patch plus automatisierten Regressionstest in `crates/migrate-runner/src/security` bzw. `migrate-core`.
   - Abhaengigkeits-CVEs aus `cargo audit` / `npm audit` werden per Lockfile-Update geschlossen und neu auditiert.
4. **Veroeffentlichung:**
   - Bereitstellung eines neuen Patch-Releases inklusive aktualisierter SBOM, `SHA256SUMS` und Advisory-Notiz nach Abschluss des Fixes.
