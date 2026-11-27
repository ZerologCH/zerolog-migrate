# Blocker und externe Abhaengigkeiten

Stand: 2026-11-28

Diese Datei dokumentiert ausschliesslich echte Blocker, fehlende Freigaben oder offene Produktentscheidungen. Unabhaengige Entwicklungs- und Testarbeiten laufen weiter.

## Offene Blocker fuer reale Abnahmen

1. **B-001: Kein freigegebenes ESXi/vCenter- und Proxmox-VE-Lab fuer echte M0/M2/M3-Tests**
   - **Betrifft:** M0 Real-Spike, M2 Cold-Migration-Abnahme, M3 Backup/Restore- und Windows-Guest-Abnahme.
   - **Ursache:** In der aktuellen Build-Umgebung stehen keine freigegebenen Lab-Zugangsdaten und kein isoliertes ESXi/vCenter-Testcluster zur Verfuegung. Produktive Systeme und gesperrte Storages duerfen nicht angetastet werden.
   - **Massnahme:** Vollstaendige Implementierung der echten VMware SOAP/HTTP-NFC-Lease- und PVE-REST-Provider, Verifikation gegen realistische HTTP-Protokoll-Stubs, reale `qemu-img`-Tests auf synthetischen Disks sowie vorbereitete, durch explizite Storage-Allowlist und Storage-Denylist geschuetzte Lab-Testskripte unter `tests/lab/`. Alle Hypervisor-Kombinationen bleiben bis zum echten Lab-Lauf als `unverified` gekennzeichnet.

2. **B-003: Kein Docker-Daemon in der Build-Umgebung**
   - **Betrifft:** Lokaler Container-Build-Test (`docker build`).
   - **Ursache:** `docker` ist in der Build-Umgebung nicht installiert.
   - **Massnahme:** `docker/Dockerfile` und `docker/docker-compose.example.yml` sind vollstaendig, reproduzierbar und gehaertet erstellt sowie statisch geprueft; der eigentliche Image-Build ist als `unverified` in der Testmatrix vermerkt.

3. **B-004: Keine `virt-v2v`- und keine proprietaeren Windows-VirtIO-ISO-Dateien in der Build-Umgebung**
   - **Betrifft:** Reale Windows-Guest-Konvertierung (`virt-v2v`) und M5 VDDK.
   - **Ursache:** `virt-v2v` ist nicht installiert; proprietaere Images duerfen ohne Lizenz/Freigabe nicht gebuendelt werden.
   - **Massnahme:** Capability-Erkennung meldet fehlendes `virt-v2v` und fehlende VirtIO-Treiber transparent und blockiert unsichere VirtIO-Umstellungen bei Windows. Reale `qemu-img`-Konvertierung ist voll getestet.

## Geschlossene Blocker

- **B-002 (GELOEST am 2026-11-28): Lizenzentscheidung fuer `zerolog-migrate`**
  - **Ergebnis:** Formal auf **`MIT`** festgelegt (`LICENSE` im Repository-Root, `Cargo.toml`, `web/package.json` und `docs/security/LICENSE-AND-SBOM.md` aktualisiert).
