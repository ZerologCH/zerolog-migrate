# Threat Model: ZeroLog Migrate

Stand: 2026-11-27

## 1. Schutzziele

- **Vertraulichkeit:** Keine Kundendaten, Inventare, Zugangsdaten oder Logs verlassen unkontrolliert den Browser oder den lokalen Runner. Keine Telemetrie, keine externen CDNs.
- **Integritaet:** Quell-VMs werden niemals geloescht, ueberschrieben oder unkontrolliert geaendert. Exportierte Disks, Backups und konvertierte Images werden ueber SHA-256-Pruefsummen und Manifeste verifiziert.
- **Verfuegbarkeit und Split-Brain-Schutz:** Quelle und Ziel laufen niemals gleichzeitig produktiv im selben Netz. Crash-Reconciliation verhindert blinde Doppelausfuehrung.

## 2. Bedrohungsmatrix

| ID | Bedrohung | Angriffsvektor | Gegenmassnahme | Testnachweis |
|---|---|---|---|---|
| T-01 | Bösartige Imports (Zip-Bomb, XXE, CSV Formula Injection, XSS) | Manipulation von RVTools XLSX/CSV oder VMX-Dateien | Dekompressions-, Zeilen-, Groessen- und Zeitlimits im Parser; keine XLSX-Formelauswertung; kein `innerHTML` aus Importdaten; CSV-Export-Neutralisierung (`'`, Tab, `=`, `+`, `-`, `@`) | Parser-Unit- und Adversarial-Tests (`migrate-core`) |
| T-02 | Kompromittierte Guest-Images / VMDK-Deskriptoren | VMDK mit `../../etc/passwd`, Symlink, `nbd://` oder `http://` Backing-File, Format-Autodetection | Deskriptor-Inspektion vor `qemu-img`; Verbot von Symlinks, absoluten/relativen Parent-Pfaden und Netzwerk-Backings; explizite `-f vmdk`-Angabe | Conversion-Security-Tests (`migrate-runner`) |
| T-03 | SSRF und Redirect-Abuse | Manipulierte `HttpNfcLease`-Device-URL oder HTTP-302 zu internen Metadaten/fremden Hosts | Strikte Host-Allowlist auf bekannte Inventory-Hosts; Redirects deaktiviert oder gegen Allowlist geprueft; kein Weiterreichen von Cookies/Auth an fremde Hosts | Security- & Transport-Tests (`migrate-runner`) |
| T-04 | DNS-Rebinding und CSRF gegen lokalen Runner | Boesartige Website ruft `http://127.0.0.1:8080/api/v1/...` oder WebSocket auf | Host-Header-Whitelist (`127.0.0.1`, `localhost`, `[::1]`); Origin-Pruefung auf HTTP und WS; Bootstrap-Token + Session-Cookie (`HttpOnly`, `SameSite=Strict`) + CSRF-Header; keine CORS-Wildcards | API-Security-Tests (`migrate-runner`) |
| T-05 | Credential- und Token-Leak | Klartextpasswoerter in Plan-JSON, CLI-Args, URL-Query, Logs oder Support-Bundle | Secrets strikt ausserhalb Plan-Schema; RAM-only Vault mit `Zeroize`; kein Token in URLs; Redaktionsfilter fuer Logs und Support-Bundles | Plan-Redaction- & Security-Tests |
| T-06 | Command Injection | VM-Name oder Datastore-Name mit Shell-Metazeichen in `qm`, `qemu-img`, `virt-v2v` | Ausschliesslich `Command::new` mit expliziten Argumentlisten; strikte Validierung von IDs/Namen; Shell-Escaping in generierten CLI-Vorschauen | Generator- & Conversion-Tests |
| T-07 | Verbotener Ziel-Storage / Pfadtraversal | Schreibzugriff auf per Denylist gesperrten oder nicht erlaubten Storage/Mountpoint | Konfigurierbare Allowlist/Denylist; Pruefung von Storage-ID, Mountpoint und aufgeloestem kanonischem Pfad vor jedem Write; Abbruch bei Unklarheit | Storage-Policy-Tests |
| T-08 | Konkurrierende Jobs und Fremd-VM-Ueberschreibung | Zwei Jobs fuer dieselbe VM oder Kollision mit bestehender Ziel-VMID | Persistente VM-Sperre pro Job; Live-Re-Check vor Write/Cutover; Ownership-Marker in Ziel-VM-Konfiguration; Ablehnung fremder VMIDs | Orchestrator- & Reconciliation-Tests |
| T-09 | Split-Brain und falscher Rollback | Automatischer Quell-Start nach produktiven Schreibvorgaengen auf dem Ziel | Zustandsgebundene Rollback-Sperre ab `CUTOVER` (`MIG-ROLLBACK-PROD-BLOCKED`); doppelte Quelle-Off-Pruefung vor Cutover; Ziel-NICs initial getrennt/isoliert | Fault- & Rollback-Tests |
| T-10 | Backup-Skip-Umgehung | Importierter Plan setzt `skip_acknowledged: true` | Runner ignoriert Plan-Flag allein und verlangt serverseitiges, zeitlich begrenztes, session- und plan-digest-gebundenes Skip-Token | Backup-Skip-Gate-Tests |
| T-11 | Netzwerkleck im Offline-Planer | Skript, Font, Icon oder Fehlerhandler sendet Kundendateien ans Netz | Isolierter statischer Build ohne Telemetrie/CDNs; strikte CSP; kein Service-Worker-Cache; Playwright-Request-Audit auf 0 Requests nach Asset-Load | Playwright Privacy-E2E-Test |
| T-12 | TLS-MitM / Unsichere Defaults | Globales Abschalten von TLS-Pruefung (`curl -k` / `danger_accept_invalid_certs`) | Validiertes rustls-TLS als Default; selbstsignierte Zertifikate nur per explizitem SHA-256-Fingerprint-Pinning nach Out-of-Band-Pruefung; Aenderung blockiert | TLS-Pinning-Tests |
