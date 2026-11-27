# Installations- und Betriebsleitfaden: ZeroLog Migrate

Stand: 2026-11-27

Dieser Leitfaden beschreibt die sichere Installation und Inbetriebnahme des lokalen Runners (`zerolog-migrate`) nativ unter Linux sowie per Docker (inklusive vollstaendigem Offline-Betrieb).

Hinweis: Pruefen Sie vor jedem Einsatz gegen reale Hypervisoren den aktuellen Verifikationsstand in [SUPPORT-MATRIX.md](../compatibility/SUPPORT-MATRIX.md) und richten Sie zuerst die minimalen Rollen aus [MINIMAL-PERMISSIONS.md](../security/MINIMAL-PERMISSIONS.md) ein.

## 1. Systemanforderungen

### Minimalanforderungen (Runner-Host)
- **OS:** Linux `x86_64` (Debian 12 / Ubuntu 22.04+ / RHEL 9 kompatibel)
- **CPU / RAM:** Mindestens 2 vCPU und 2 GB RAM (empfohlen: 4 vCPU, 4 bis 8 GB RAM bei parallelen Jobs)
- **Festplatte (`/staging`):** Mindestens die Summe der groessten gleichzeitig migrierten Quell-Disks mal 2 (Export-VMDK + konvertiertes `raw`/`qcow2`) plus 20 % Sicherheitsreserve
- **Festplatte (`/data`):** Mindestens 1 GB fuer SQLite-WAL-Journal, Audit-Logs und Manifeste
- **Backup-Ziel (`/backup` oder entferntes Ziel):** Genuegend Kapazitaet fuer alle zu sichernden Original-Disks
- **Systempakete (nativ):** `ca-certificates`, `qemu-utils` (`qemu-img`), optional `virt-v2v` (fuer Linux/Windows-Guest-Anpassung)

## 2. Native Installation unter Linux

### 2.1 Systempakete installieren (Debian/Ubuntu)

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends ca-certificates qemu-utils
```

Optional fuer Guest-Anpassungen (falls benoetigt und lizenziert vorhanden):

```bash
sudo apt-get install -y --no-install-recommends virt-v2v
```

### 2.2 Dedizierten Non-Root-Benutzer und Verzeichnisse anlegen

```bash
sudo groupadd --gid 10001 --system migrate
sudo useradd --uid 10001 --gid 10001 --system --home-dir /var/lib/zerolog-migrate --shell /usr/sbin/nologin migrate

sudo install -d -o migrate -g migrate -m 0750 /var/lib/zerolog-migrate/data
sudo install -d -o migrate -g migrate -m 0750 /var/lib/zerolog-migrate/staging
sudo install -d -o migrate -g migrate -m 0750 /var/lib/zerolog-migrate/backup
```

### 2.3 Binary installieren und Pruefsumme verifizieren

Nach Download eines signierten Release-Archivs (oder lokalem Build via `cargo build --release -p migrate-cli`):

```bash
# Bei Release-Download zuerst SHA256SUMS und Signatur pruefen:
sha256sum -c SHA256SUMS

sudo install -o root -g root -m 0755 target/release/zerolog-migrate /usr/local/bin/zerolog-migrate
zerolog-migrate --version
```

### 2.4 Lokalen Runner starten (Standardmodus auf `127.0.0.1:8080`)

```bash
sudo -u migrate /usr/local/bin/zerolog-migrate serve \
  --bind 127.0.0.1:8080 \
  --data-dir /var/lib/zerolog-migrate/data \
  --staging-dir /var/lib/zerolog-migrate/staging \
  --storage-denylist restricted-storage
```

Sicherer Fernzugriff von einer Admin-Workstation ohne LAN-Exposition:

```bash
ssh -N -L 127.0.0.1:8080:127.0.0.1:8080 admin@runner-host
```

Danach lokal im Browser `http://127.0.0.1:8080` oeffnen.

### 2.5 Expliziter LAN-Modus (`--lan-mode`)

Falls direkter Netzwerkzugriff unvermeidlich ist, verlangt `--lan-mode` zwingend TLS-Zertifikat, Private Key und Authentifizierung. Ohne TLS bricht der Start ab.

```bash
sudo -u migrate /usr/local/bin/zerolog-migrate serve \
  --lan-mode \
  --bind 10.10.0.5:8443 \
  --tls-cert /etc/zerolog-migrate/tls/server.crt \
  --tls-key /etc/zerolog-migrate/tls/server.key \
  --data-dir /var/lib/zerolog-migrate/data \
  --staging-dir /var/lib/zerolog-migrate/staging
```

Sperren Sie den Port zusaetzlich ueber die Host-Firewall auf die Admin-IPs (siehe [MINIMAL-PERMISSIONS.md](../security/MINIMAL-PERMISSIONS.md)).

## 3. Docker-Betrieb (lokal und Air-Gapped / Offline)

Hinweis: Der tatsaechliche Container-Build ist ohne Docker-Daemon in der Build-Umgebung derzeit als `unverified` dokumentiert (`B-003`). Fuehren Sie auf Ihrem Ziel-Host vor dem Einsatz die Pruefung aus Abschnitt 3.3 durch.

### 3.1 Schnellstart (Loopback-gebunden)

```bash
docker run --rm \
  -p 127.0.0.1:8080:8080 \
  -v migrate-data:/data \
  zerolog/migrate-runner:<version>
```

### 3.2 Gehaerteter Betrieb mit Docker Compose

Nutzen Sie [docker/docker-compose.example.yml](../../docker/docker-compose.example.yml) als Basis:

```bash
cp docker/docker-compose.example.yml docker-compose.yml
# Storage-Allowlist/Denylist sowie /backup-Mount in docker-compose.yml anpassen
docker compose up -d
```

Wichtige Haertungsmerkmale der Vorlage:
- `ports: ["127.0.0.1:8080:8080"]` (kein offener Host-Port auf `0.0.0.0`)
- `user: "10001:10001"` (Non-Root)
- `read_only: true` mit `tmpfs` auf `/tmp`
- `cap_drop: [ALL]` und `security_opt: [no-new-privileges:true]`
- Dedizierte Volumes fuer `/data`, `/staging` und `/backup`

### 3.3 Vollstaendiger Offline- / Air-Gapped-Betrieb

1. Auf einem Build- oder Transfer-Host Image bauen oder beziehen und exportieren:

```bash
docker build -f docker/Dockerfile -t zerolog/migrate-runner:<version> .
docker save zerolog/migrate-runner:<version> | gzip > zerolog-migrate-runner-<version>.tar.gz
sha256sum zerolog-migrate-runner-<version>.tar.gz > zerolog-migrate-runner-<version>.tar.gz.sha256
```

2. Archiv per geprueftem Datentraeger in das isolierte Netz uebertragen, Pruefsumme pruefen und laden:

```bash
sha256sum -c zerolog-migrate-runner-<version>.tar.gz.sha256
gunzip -c zerolog-migrate-runner-<version>.tar.gz | docker load
```

3. Container ohne Internet-Egress starten und Healthcheck pruefen:

```bash
docker inspect --format='{{.State.Health.Status}}' zerolog-migrate-runner
```

## 4. Bootstrap-Token und erste Anmeldung

Beim ersten Start legt der Runner ein kryptografisches Bootstrap-Token im Datenverzeichnis an (`<data-dir>/bootstrap.token`, Dateimodus `0600`, Eigentuemer UID `10001`). Das Token wird niemals in Logs oder URL-Parametern ausgegeben.

```bash
# Nativ:
sudo cat /var/lib/zerolog-migrate/data/bootstrap.token

# Docker:
docker exec zerolog-migrate-runner cat /data/bootstrap.token
```

Geben Sie das Token in der lokalen Runner-UI ein (tauscht es per `POST /api/v1/auth/session` gegen ein zeitlich begrenztes `HttpOnly`/`SameSite=Strict`-Session-Cookie plus `X-Migrate-CSRF`-Header).

## 5. Storage-Schutz (Allowlist und Denylist)

Konfigurieren Sie vor jeder Ausfuehrung mindestens:
- `--storage-allowlist`: Kommagetrennte Liste der explizit fuer Ziel-Importe freigegebenen PVE-Storage-IDs.
- `--storage-denylist`: Kommagetrennte Liste gesperrter Storage-IDs oder Mountpoint-Segmente (z.B. produktive oder geschuetzte Datentraeger).

Der Runner prueft Storage-ID, Mountpoint und aufgeloesten kanonischen Pfad vor jedem Schreibvorgang und bricht bei Unklarheit ab.

## 6. Deployment des Offline-Planers (`zerolog.ch/migrate`)

Der Offline-Planer ist ein eigenstaendiger statischer Vite-Build ohne Verbindung zum Runner:
- Auslieferung unter eigenem Pfad `/migrate` mit strikter CSP gemaess ADR-0004:
  `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; worker-src 'self' blob:; connect-src 'self'; base-uri 'self'; form-action 'none'; object-src 'none'; frame-ancestors 'none'`
- Keine gemeinsamen Website-Tracking-, Session- oder Analytics-Skripte in `/migrate` einbinden.
- Nach jedem Deployment den Playwright-Privacy-Audit ausfuehren (muss 0 ausgehende Netzwerkanfragen nach Initial-Load der statischen Assets melden).
