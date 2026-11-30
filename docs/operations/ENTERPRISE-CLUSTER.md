# Enterprise-Cluster: Platzierung, HA/DRS, Wellen und Warm-Migration

Stand: 2026-11-30

Dieses Dokument beschreibt die Phase-3-Bausteine fuer Firmen-Cluster. Was davon real im
isolierten Lab nachgewiesen ist, steht in [SUPPORT-MATRIX.md](../compatibility/SUPPORT-MATRIX.md)
und [TEST-MATRIX.md](../development/TEST-MATRIX.md). Grenzen stehen in
[BLOCKERS.md](../development/BLOCKERS.md).

## 1. N+1-Platzierung

Der Solver (`migrate_core::cluster::placement`) verteilt alle ausgewaehlten VMs deterministisch
auf die Nodes aus `plan.cluster_placement`:

- Bedarf je VM: RAM, vCPU, Disk-Kapazitaet. Effektive Node-Kapazitaet nach Reserve
  (`ram_reserve_mb_per_node`) und Overcommit (`cpu_/ram_/storage_overcommit_percent`).
  Mit `shared_storage_gb > 0` wird Storage gegen den gemeinsamen Pool gerechnet.
- Regeln (`plan.placement_rules`): `must`-Affinitaet bildet unteilbare Einheiten,
  `must`-Anti-Affinitaet erzwingt getrennte Nodes, VM-Host-Regeln schraenken Nodes ein,
  `should`-Regeln wirken als Strafpunkte. Ein gesetztes `target_node` gilt als Pin.
- Strategie `balanced` (niedrigste Auslastung zuerst) oder `pack`.
- N+1: Aggregat-Pruefung gegen den Ausfall des groessten Nodes plus Evakuierungssimulation fuer
  **jeden** Online-Node. Verletzung ergibt `MIG-PLACE-N1-VIOLATION` mit fehlender Menge.
- Nicht platzierbare VMs: `MIG-PLACE-NO-CAPACITY`, `MIG-PLACE-RULE-CONFLICT`, `MIG-PLACE-NO-NODES`.

```bash
# Live-Kapazitaeten des Ziel-Clusters holen und in plan.cluster_placement uebernehmen
zerolog-migrate placement-nodes --target-url https://pve1:8006 --credentials-file lab.creds \
  --target-tls-sha256 <FP> --storage ceph-vm,nfs-vm
# Platzieren (schreibt target_node je VM)
zerolog-migrate placement --plan plan.json --apply --out plan-placed.json
```

Im Offline-Planer: Schritt "Ziel-Cluster & N+1" (Node-Tabelle, Auslastungsbalken,
Reserve nach Ausfall des groessten Nodes, Ausfallsimulation, Export "Placement-Bericht (JSON)").

## 2. vSphere HA/DRS nach Proxmox HA

Quelle:
- vCenter-Discovery liest `ClusterComputeResource.configurationEx`: `dasConfig`
  (HA an/aus, Default-Restart-Priority, Isolation Response), `dasVmConfig` (VM-Overrides),
  `drsConfig`, Regeln `ClusterAntiAffinityRuleSpec`, `ClusterAffinityRuleSpec`,
  `ClusterVmHostRuleInfo` mit `ClusterVmGroup`/`ClusterHostGroup`.
- RVTools: optionale Spalten (`CBT`, `HA Restart Priority`, `HA Isolation Response`) und ein
  optionales Regelblatt (`vRules`/`DRS Rules`). Fehlende Spalten brechen nie das Parsen.

Ziel (`migrate_core::cluster::ha::translate_ha`, angewendet durch `ProxmoxProvider::apply_ha`):

| vSphere | PVE 9.x (native Regeln) | PVE 7.x/8.x (Gruppen) |
|---|---|---|
| HA-geschuetzte VM | `ha-manager add vm:<id>` (`/cluster/ha/resources`) | gleich, mit `group` |
| VM-VM Anti-Affinitaet | `resource-affinity` `negative` | je VM eine Gruppe mit Vorzugs-Node; **nach Failover nicht erzwungen** (`MIG-HA-NEG-AFFINITY-DEGRADED`) |
| VM-VM Affinitaet | `resource-affinity` `positive` | gemeinsame Gruppe mit Vorzugs-Node |
| VM-Host must/should | `node-affinity` `strict=1/0` | Gruppe `restricted=1/0` |
| Restart Priority | kein Aequivalent, Kommentar + Info | gleich |
| Isolation Response | entfaellt, PVE fenced per Watchdog | gleich |

Quell-Hostnamen in VM-Host-Regeln werden ueber `ha_policy.host_mapping` auf Ziel-Nodes
abgebildet; ungemappte Hosts ergeben `MIG-HA-HOST-UNMAPPED`.

`apply_ha` ist idempotent: identische Objekte werden uebersprungen, abweichende nur aktualisiert,
wenn ihr Kommentar mit `zerolog-migrate` beginnt; fremde Objekte ergeben `MIG-HA-CONFLICT`
(vor jedem Schreiben gemeldet). Vor jedem Schreiben wird das Quorum erneut geprueft
(`MIG-TGT-NO-QUORUM`). Das Token braucht `Sys.Console` auf `/`.

```bash
zerolog-migrate ha-translate --plan plan-placed.json --pve-major 9        # Vorschau
zerolog-migrate ha-apply --target-url ... --plan plan-placed.json --dry-run
zerolog-migrate ha-apply --target-url ... --plan plan-placed.json --verify-timeout-seconds 240
zerolog-migrate ha-verify --target-url ... --plan plan-placed.json
```

`ha-apply` erst nach dem Anlegen der Ziel-VMs ausfuehren: PVE nimmt HA-Ressourcen nur fuer
existierende VMs an.

## 3. Wellen und Cutover-Fenster

`migrate_core::cluster::cutover::plan_cutover` rechnet je Welle (`migration_groups`) mit
Bandbreite, parallelen Streams (LPT-Schedule), Protokolleffizienz, Aenderungsrate und
Abstand des letzten Delta-Syncs:

- Cold-Downtime je VM = Export + PVE-Import + Boot-Overhead.
- Warm: Pre-Copy laeuft online; Downtime = letztes Delta + PVE-Import + Boot-Overhead.
  Der PVE-Import liegt auch bei Warm im Cutover-Fenster, weil PVE-REST kein blockweises Patchen
  einer Ziel-Disk erlaubt.
- Empfehlung je Welle (Cold/Warm) und Warnung `MIG-CUTOVER-WAVE-OVER-WINDOW`, wenn selbst die
  bessere Methode das Fenster sprengt.

```bash
zerolog-migrate cutover-plan --plan plan-placed.json
```

## 4. Warm-Migration (CBT, ohne VDDK)

Ablauf im Runner (`orchestrator/warm.rs`, `providers/vmware_cbt.rs`):

1. **Pre-Copy (Quelle online):** CBT pruefen und bei Bedarf per `ReconfigVM_Task` aktivieren,
   Snapshot `zlm-warm-base-<job>`, Full-Copy per `ExportSnapshot` (NFC) in ein lokales
   RAW-Staging-Abbild. Fallback: belegte Bereiche via `QueryChangedDiskAreas(changeId="*")`
   und HTTP-Range-GET.
2. **Delta-Sync (Quelle online, `--delta-iterations N`):** neuer Snapshot,
   `QueryChangedDiskAreas` gegen die vorige `changeId`, Download der eingefrorenen Delta-Datei
   ueber `/folder`, lokales Patchen nur der geaenderten Extents (`qemu-img dd`). Ist die
   Delta-Datei gesperrt: voller `ExportSnapshot`, aber nur die CBT-Extents werden uebernommen.
3. **Cutover:** geordneter Shutdown (VMware Tools), letztes Delta, `RemoveAllSnapshots_Task`
   (Konsolidierung, Quelle wieder im Ursprungszustand), Pruefung, PVE-Import, Boot-Verify,
   `AWAITING_CUTOVER`.

Automatischer Cold-Fallback mit Diagnose (`MIG-WARM-FALLBACK-COLD` plus Ursache), u. a. bei
API < 4.0, nicht aktivierbarem CBT, Fehlern von `QueryChangedDiskAreas`, RDM/independent
Disks oder vorhandenen Kunden-Snapshots. Eigene Snapshots werden bei jedem Fehler und beim
Rollback entfernt, Kunden-Snapshots nie. Ihre MoRefs liegen im State, damit ein neu
gestarteter Runner aufraeumen kann.

```bash
zerolog-migrate migrate --mode warm --delta-iterations 2 ... \
  [--no-enable-cbt] [--revert-cbt] [--allow-existing-snapshots]
```

## 5. Mehrknoten-Ziele

- Uploads (`content=import`/`iso`) fuehrt PVE auf dem Node aus, mit dem der Runner verbunden
  ist. Liegt die Ziel-VM auf einem anderen Node, waehlt der Runner automatisch einen
  **Shared**-Storage mit `content=import`; fehlt er, bricht der Import mit
  `MIG-TGT-IMPORT-NOT-SHARED` ab (statt die Datei auf dem falschen Node abzulegen).
- Task-Status wird auf dem Node aus der UPID abgefragt.
- PVE-Cluster-Locks (`can't lock file ...`, `got timeout`) werden begrenzt mit Backoff
  wiederholt.
- Quorum-Verlust blockiert jeden Schreibschritt.

## 6. vCenter-Lab-Mock

Fuer Labs ohne vCenter-Lizenz liegt ein protokolltreuer Mock unter
`tests/lab/vcenter-mock/` (Python-Stdlib). Er liefert die vCenter-Fassade (Datacenter,
Cluster, HA/DRS, Regeln, DVS) aus einer Topologie-Datei und leitet VM-Inventar, Export und
Lease an **echte** ESXi-Hosts weiter. Er ersetzt keinen Test gegen ein echtes vCenter; siehe
SUPPORT-MATRIX.

## 7. Windows-Gaeste

- Pfad 1 `emulated_fallback`: SATA + e1000e, bootet ohne VirtIO-Treiber.
- Pfad 2 `virtio_preinstalled_drivers`: Treiber muessen im Gast vorinstalliert sein. Weil
  `pnputil` ohne VirtIO-Geraet nur den Driver Store fuellt, bootet der Runner die VM einmal von
  SATA mit einer 1-GiB-VirtIO-Dummy-Disk (`scsi30`) und `agent: 1`, wartet auf den Guest-Agent
  (sonst zeitbasiert), faehrt per ACPI herunter, haengt die Boot-Disk auf `scsi0` um, entfernt
  nur die eigene Dummy-Disk und bootet dann von `virtio-scsi-single`. Optionen unter
  `target_config.virtio_activation`.
- Secure Boot: `efi_policy: preserve_uefi_secure_boot` legt die EFI-Disk mit
  `pre-enrolled-keys=1` an; `preserve_uefi_no_secure_boot` ohne Schluessel.
