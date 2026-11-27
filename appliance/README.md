# ZeroLog Migrate Appliance (Abgrenzung fuer M5)

Status: **Nicht begonnen (ausserhalb Cold-MVP M1 bis M4)**

Dieses Verzeichnis dokumentiert die verbindlichen Grenzen und Sicherheitsanforderungen fuer eine zukuenftige, vorkonfigurierte Virtual Appliance (OVA/QCOW2/RAW via Packer). Die Umsetzung der Appliance ist bewusst **nicht** Teil des Cold-MVP (M1 bis M4) und erfordert eine separate Produkt- und Sicherheitsfreigabe fuer Meilenstein M5.

## Warum die Appliance nicht Teil von M1 bis M4 ist

- Fuer Cold-Migrationen genuegen das native Linux-Binary (`zerolog-migrate`) sowie das unprivilegierte Docker-Image (`docker/Dockerfile`).
- Eine vollstaendige OS-Appliance bringt eigene Patch-, Kernel-, Bootloader-, Firewall- und Lifecycle-Pflichten mit sich, die erst nach stabilen, im echten Lab verifizierten Cold-Migrationslaeufen sinnvoll zu pflegen sind.
- Es werden keine ungetesteten oder vorlaeufigen Packer-Templates als produktionsreif ausgegeben.

## Verbindliche Anforderungen fuer einen zukuenftigen M5-Packer-Build

Sobald M5 formal freigegeben wird, muss jeder Appliance-Build mindestens folgende Bedingungen erfuellen:

### 1. Keine Default-Passwoerter und keine statischen Geheimnisse
- Das Image darf **keine** voreingestellten Benutzerpasswoerter, SSH-Keys, API-Tokens oder TLS-Private-Keys enthalten.
- Root-Login ueber SSH bleibt dauerhaft deaktiviert (`PermitRootLogin no`, `PasswordAuthentication no`).
- Beim allerersten Start (`first-boot`) generiert ein Systemd-Service einmalig:
  - das kryptografische Bootstrap-Token des Runners (`0600`, gehoert UID `10001`),
  - ein eindeutiges Host-TLS-Zertifikat inklusive Ausgabe des SHA-256-Fingerprints auf der lokalen VM-Konsole (fuer Out-of-Band-Verifikation),
  - frische SSH-Host-Keys (falls administrativer Konsolenzugriff explizit aktiviert wird).

### 2. Host-Firewall-Isolation
- Eingehender Verkehr ist standardmaessig per `nftables` komplett gesperrt (`drop`), ausser:
  - explizit freigegebener Management-Zugriff auf das Runner-HTTPS-Interface (nur mit TLS und Authentifizierung im `--lan-mode`),
  - keine offenen unverschluesselten HTTP-Ports nach aussen.
- Ausgehender Verkehr wird auf die benoetigten Management-Ziele beschraenkt (vCenter/ESXi HTTPS 443, Proxmox VE API 8006, explizites Backup-Ziel wie NFS/SMB/PBS/lokales S3). Kein ungefilterter Internet-Egress.

### 3. Systemhaertung und Laufzeit
- Minimale Debian-Basis (ohne Compiler, ohne unnoetige Netzwerkdienste), gepinnte Paketquellen und automatisierte SBOM-Erzeugung fuer OS-Pakete plus Rust-Binary.
- Der Runner-Dienst laeuft unter einem unprivilegierten Systembenutzer (`migrate`, UID `10001`) mit Systemd-Sandboxing (`ProtectSystem=strict`, `NoNewPrivileges=yes`, `CapabilityBoundingSet=`, `PrivateTmp=yes`).
- Separates Daten- und Staging-Dateisystem mit expliziter Groessenpruefung und konfigurierbarer `storage_allowlist` / `storage_denylist`.

### 4. VDDK- und Lizenzgrenze
- Auch eine M5-Appliance buendelt **niemals** proprietaere VMware/Broadcom-VDDK-Bibliotheken und keine Windows-VirtIO-ISO-Dateien.
- Falls VDDK/CBT in M5 ueber ein optionales Plugin unterstuetzt wird, muss der Betreiber die lizenzierten Bibliotheken separat ueber einen dokumentierten Read-Only-Pfad (`/opt/vddk`) einbinden (siehe [docs/security/LICENSE-AND-SBOM.md](../docs/security/LICENSE-AND-SBOM.md)).

### 5. Verifikation vor Freigabe
- Reproduzierbarer Packer-Build mit veroeffentlichten `SHA256SUMS`, kryptografischer Signatur und SBOM.
- Nachweisbarer Clean-Boot-Test ohne Netzwerk (Offline-Start), Firewall-Portscan-Test und realer Lab-Migrationstest.
