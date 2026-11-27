# ADR-0004: Sicherheits-, Authentifizierungs- und Datenschutzmodell

Status: Accepted (M0)
Datum: 2026-11-27

## Kontext

Auch ein lokal laufender Dienst auf `127.0.0.1` ist durch Browser-Angriffe (DNS-Rebinding, CSRF, Cross-Origin-WebSockets), lokale Mehrbenutzerzugriffe sowie kompromittierte Imports oder Hypervisor-Antworten bedroht.

## Entscheidung

1. **Binding und LAN-Modus:**
   - Standard ausserhalb Docker: `127.0.0.1:8080`. Im Container intern `0.0.0.0:8080`, Host-Publishing bleibt `127.0.0.1:8080:8080`.
   - Expliziter LAN-Modus (`--lan-mode`) startet nur, wenn TLS-Zertifikat/-Key und Authentifizierung konfiguriert sind. Ohne TLS und Auth bricht der Start ab.

2. **Session, CSRF, DNS-Rebinding und WebSocket-Auth:**
   - Beim Start erzeugt der Runner ein kryptografisches Bootstrap-Token (nicht in URL, nicht in Logs, sondern ueber lokale Datei mit Modus `0600` oder einmalige Terminal-Ausgabe).
   - Authentifizierung tauscht das Bootstrap-Token per `POST /api/v1/auth/session` gegen eine zeitlich begrenzte Session (`HttpOnly`, `SameSite=Strict` Cookie + CSRF-Token-Header `X-Migrate-CSRF`, oder `Authorization: Bearer` fuer CLI).
   - Host-Header- und Origin-Pruefung auf allen HTTP- und WebSocket-Endpunkten blockiert DNS-Rebinding und Cross-Origin-Requests. Keine offenen CORS-Wildcards.

3. **Secrets und Redaktion:**
   - Zugangsdaten (vCenter, ESXi, PVE-Token, Backup-Credentials) werden niemals im Plan-JSON, in URLs, CLI-Argumenten, Fehlermeldungen oder Logs gespeichert.
   - Standardhaltung: ausschliesslich im Prozess-RAM mit `Zeroize` beim Drop. Bei Runner-Neustart pausieren aktive Jobs und fordern erneute Credential-Eingabe an.
   - Optionale lokale Verschluesselung verwendet AES-256-GCM mit explizitem Master-Key (Argon2id-Ableitung).
   - Zentrale Redaktionsschicht filtert Passwoerter, Tokens, Cookies und Private Keys aus allen Log-Events und Support-Bundles.

4. **Backup-Skip-Gate:**
   - `backup_policy.skip_acknowledged: true` in einem importierten Plan-JSON reicht niemals aus.
   - Der Runner verlangt eine explizite Anfrage an `POST /api/v1/backup/skip-gate` mit konkreter VM-Liste, Plan-Digest und Risikobestaetigung. Daraus entsteht ein einmaliges, zeitlich begrenztes Token (15 Minuten), gebunden an Session-ID, Plan-Digest und VM-Auswahl. Jede Aenderung am Plan invalidiert den Digest und damit das Token.

5. **Zero-Upload Offline-Planer (`zerolog.ch/migrate`):**
   - Eigenstaendiger statischer App-Build ohne ZeroLog-Session-Skripte, ohne Drittanbieter-Fonts/CDNs, ohne Telemetrie, ohne Service-Worker-Caching.
   - Strikt getrennte CSP fuer `/migrate`: `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; worker-src 'self' blob:; connect-src 'self'; base-uri 'self'; form-action 'none'; object-src 'none'; frame-ancestors 'none'`.
   - Automatisierter Playwright-Netzwerkaudit verifiziert null ausgehende Anfragen nach dem Initial-Load der statischen Assets.
