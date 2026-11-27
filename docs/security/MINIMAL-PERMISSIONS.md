# Minimale Berechtigungen und Netzwerk-Isolation

Stand: 2026-11-27

ZeroLog Migrate folgt dem Prinzip der minimalen Rechtevergabe (Least Privilege). Discovery- und Ausfuehrungsberechtigungen werden auf beiden Plattformen strikt getrennt. Weder VMware noch Proxmox VE benoetigen uneingeschraenkte Administrator- oder `root@pam`-Konten, und der Runner verwendet niemals einen stillen Root-SSH-Fallback.

## 1. VMware vCenter / ESXi: Getrennte Rollen

Erstellen Sie in vCenter (oder auf einem Standalone-ESXi-Host) zwei separate Rollen mit dedizierten Dienstkonten.

### 1.1 Rolle A: `ZeroLogMigrate-Discovery` (rein lesend)

Fuer Inventarisierung, Plan-Erstellung, Kapazitaetspruefung und Read-Only-Preflight genuegt die eingebaute Rolle `Read-Only` bzw. folgende minimale Privilegien:

| Kategorie | vSphere-Privileg (API-ID) | Zweck |
|---|---|---|
| System | `System.Anonymous`, `System.Read`, `System.View` | Basis-API-Zugriff und Lesen von Inventarobjekten |
| Global | Keine Schreibrechte | Keine Aenderungen an Cluster/Host/VM moeglich |

### 1.2 Rolle B: `ZeroLogMigrate-ColdExec` (Cold-Migration ohne Loeschrechte)

Fuer die Durchfuehrung einer Cold-Migration ueber `ExportVm` / `HttpNfcLease` werden zusaetzlich zu Rolle A ausschliesslich folgende Rechte benoetigt, moeglichst begrenzt auf den betroffenen VM-Ordner oder das Migrations-Cluster:

| Kategorie | vSphere-Privileg (API-ID) | Zweck |
|---|---|---|
| System | `System.Anonymous`, `System.Read`, `System.View` | Inventar- und Statusabfragen |
| VirtualMachine (Interaktion) | `VirtualMachine.Interact.PowerOff` | Geordnetes Herunterfahren (`ShutdownGuest`) bzw. explizit freigegebenes `PowerOff` |
| VirtualMachine (Interaktion) | `VirtualMachine.Interact.PowerOn` | Ausschliesslich fuer Pre-Cutover-Rollback (falls Quelle urspruenglich `poweredOn` war) |
| VirtualMachine (Interaktion) | `VirtualMachine.Interact.GuestControl` | Optional fuer Guest-Shutdown-Statusabfrage ueber VMware Tools |
| VirtualMachine (Konfiguration) | `VirtualMachine.Config.Settings` (Lesen ueber `System.Read`) | Auslesen von VM-Hardware, Firmware und Disk-Layout |
| vApp / Export | `VApp.Export` | Starten von `ExportVm` und Bezug der `HttpNfcLease` |
| Datastore | `Datastore.Browse` | Lesen von Deskriptor-/Layout-Metadaten (nur lesend) |

### 1.3 Explizit verbotene VMware-Privilegien

Die folgenden Rechte duerfen dem Migrationskonto **nicht** zugewiesen werden:
- `VirtualMachine.Inventory.Delete`
- `VirtualMachine.Inventory.Remove` (Unregister)
- `VirtualMachine.Config.RemoveDisk`
- `VirtualMachine.Config.AddRemoveDevice`
- `Datastore.DeleteFile`
- `Datastore.FileManagement` (Schreib-/Loeschzugriff auf Datastores)
- `Host.Config.*`
- `Global.Licenses`, `Permissions.*`, `Sessions.TerminateSession`

Dadurch ist selbst im Fehlerfall auf Hypervisor-Ebene ausgeschlossen, dass der Runner Quell-VMs loescht, deregistriert oder Quell-Disks modifiziert.

## 2. Proxmox VE: Getrennte API-Tokens (ohne `root@pam`)

ZeroLog Migrate verlangt **kein `root@pam`** und verwendet **keinen stillen Root-SSH-Fallback**. Legen Sie dedizierte PVE-Benutzer (z.B. im Realm `pve`) mit aktivierter **Privilege Separation** (`--privsep 1`) auf den API-Tokens an.

### 2.1 Token A: Discovery-Token (`migrate-ro@pve!discovery`)

Rolle `ZeroLogMigrateDiscovery` (rein lesend):

| PVE-Privileg | Zweck |
|---|---|
| `VM.Audit` | Lesen bestehender VMs, VMIDs und Konfigurationen |
| `Datastore.Audit` | Lesen von Storage-Typen, freien Kapazitaeten und Status |
| `Sys.Audit` | Lesen von Node-Status, Cluster-Quorum, PVE-Version und UPID-Task-Status |
| `SDN.Audit` | Lesen verfuegbarer Bridges, VLANs und SDN-Zonen |

Einrichtung auf einem PVE-Node:

```bash
pveum role add ZeroLogMigrateDiscovery -privs "VM.Audit Datastore.Audit Sys.Audit SDN.Audit"
pveum user add migrate-ro@pve --comment "ZeroLog Migrate Discovery (read-only)"
pveum user token add migrate-ro@pve discovery --privsep 1 --comment "Discovery Token"
pveum aclmod / -user migrate-ro@pve -role ZeroLogMigrateDiscovery
pveum aclmod / -token 'migrate-ro@pve!discovery' -role ZeroLogMigrateDiscovery
```

### 2.2 Token B: Execution-Token (`migrate-exec@pve!cold-exec`)

Rolle `ZeroLogMigrateExec` fuer die Erstellung gestoppter Ziel-VMs, den Disk-Import und den Cutover:

| PVE-Privileg | Zweck |
|---|---|
| `VM.Audit` | Pruefen von VMID-Kollisionen und Ownership-Markern |
| `VM.Allocate` | Anlegen neuer Ziel-VMs (auf Ziel-Pool oder `/vms` einschraenkbar) |
| `VM.Config.CPU` | Setzen von Sockets, Cores, CPU-Typ |
| `VM.Config.Memory` | Setzen von RAM-Zuweisung |
| `VM.Config.Disk` | Anhaengen und Importieren von Disks, EFI-Disk, TPM-State |
| `VM.Config.Network` | Konfigurieren von NICs (initial `link_down=1`, Cutover auf Produktiv-Bridge) |
| `VM.Config.Options` | Setzen von Boot-Order, BIOS/OVMF, QEMU-Agent, Notes/Ownership-Marker |
| `VM.Config.HWType` | Setzen von Machine-Type (`q35`/`i440fx`), SCSI-Controller |
| `VM.PowerMgmt` | Start/Stop der migrierten Ziel-VM fuer isolierte Pruefung und Cutover |
| `Datastore.Audit` | Kapazitaets- und Faehigkeitspruefung |
| `Datastore.AllocateSpace` | Anlegen von VM-Disk-Volumes auf explizit freigegebenen Ziel-Storages |
| `Datastore.AllocateTemplate` | Nur falls Datei-Upload in ein Import-/Staging-Storage ueber die PVE-API genutzt wird |
| `SDN.Use` | Zuweisen erlaubter Bridges/VNets an die Ziel-VM |
| `Sys.Audit` | Polling von UPID-Import-Tasks (`/nodes/{node}/tasks/{upid}/status`) und Quorum-Pruefung |

Scoping-Empfehlung auf Proxmox VE:
- Weisen Sie `Datastore.AllocateSpace` (und ggf. `Datastore.AllocateTemplate`) **nur** auf den explizit freigegebenen Ziel-Storages (`/storage/<erlaubter-storage>`) zu, **nicht** global auf `/storage`.
- Verbotene Storages (z.B. produktive oder per Denylist geschuetzte Storages) erhalten **keinerlei** ACL fuer den Migrations-Benutzer oder das Execution-Token.
- So greifen zwei unabhaengige Schutzschichten: PVE-ACL auf Server-Seite plus `storage_allowlist`/`storage_denylist` im Runner.

Beispiel-Einrichtung mit Storage-Scoping:

```bash
pveum role add ZeroLogMigrateExec -privs \
  "VM.Audit VM.Allocate VM.Config.CPU VM.Config.Memory VM.Config.Disk VM.Config.Network VM.Config.Options VM.Config.HWType VM.PowerMgmt Datastore.Audit SDN.Use Sys.Audit"

pveum role add ZeroLogMigrateStorageWrite -privs \
  "Datastore.AllocateSpace Datastore.AllocateTemplate"

pveum user add migrate-exec@pve --comment "ZeroLog Migrate Cold Execution"
pveum user token add migrate-exec@pve cold-exec --privsep 1 --comment "Cold Execution Token"

# Grundrechte fuer VMs, Nodes und SDN (ohne globales Storage-Schreibrecht)
pveum aclmod /vms -user migrate-exec@pve -role ZeroLogMigrateExec
pveum aclmod /vms -token 'migrate-exec@pve!cold-exec' -role ZeroLogMigrateExec
pveum aclmod /nodes -user migrate-exec@pve -role ZeroLogMigrateExec
pveum aclmod /nodes -token 'migrate-exec@pve!cold-exec' -role ZeroLogMigrateExec
pveum aclmod /sdn -user migrate-exec@pve -role ZeroLogMigrateExec
pveum aclmod /sdn -token 'migrate-exec@pve!cold-exec' -role ZeroLogMigrateExec

# Schreibrecht explizit NUR auf freigegebenen Ziel-Storages vergeben:
pveum aclmod /storage/<ERLAUBTER_STORAGE_ID> -user migrate-exec@pve -role ZeroLogMigrateStorageWrite
pveum aclmod /storage/<ERLAUBTER_STORAGE_ID> -token 'migrate-exec@pve!cold-exec' -role ZeroLogMigrateStorageWrite
```

### 2.3 Explizit nicht benoetigte PVE-Privilegien

Nicht vergeben:
- `root@pam` oder `Administrator`-Rolle
- `Permissions.Modify`
- `Sys.Modify`, `Sys.Console`, `Sys.PowerMgmt`, `Sys.Syslog`
- `Pool.Allocate`, `Realm.Allocate`, `User.Modify`
- `Datastore.Allocate` (Storage-Definitionen aendern/loeschen)

## 3. Host-Firewall-Isolation fuer den Runner-Host

Betreiben Sie den lokalen Runner auf einer dedizierten Administrations- oder Migrations-VM mit restriktiver Host-Firewall.

### 3.1 Eingehender Verkehr (Ingress)
- **Standardmodus (empfohlen):** Runner bindet ausschliesslich auf `127.0.0.1:8080`. Kein eingehender Port von aussen noetig (Zugriff lokal oder ueber SSH-Local-Port-Forwarding `ssh -L 127.0.0.1:8080:127.0.0.1:8080 admin@runner-host`).
- **Expliziter LAN-Modus (`--lan-mode`):** Nur mit gueltigem TLS-Zertifikat, Private Key und Auth-Session. Eingehenden HTTPS-Port (z.B. `8443/tcp`) per Firewall streng auf die Admin-Workstation-IPs begrenzen.

### 3.2 Ausgehender Verkehr (Egress)
Erlauben Sie ausgehende Verbindungen nur zu den explizit benoetigten Management-Zielen:

| Ziel | Port / Protokoll | Zweck |
|---|---|---|
| vCenter Server / ESXi-Hosts | `443/tcp` (HTTPS) | vSphere SOAP API und `HttpNfcLease`-Export |
| Proxmox VE Nodes | `8006/tcp` (HTTPS) | Proxmox VE REST API |
| Backup-Ziel (optional nach Backend) | NFS `2049/tcp`, SMB `445/tcp`, PBS `8007/tcp`, lokales S3 `9000/443/tcp` | Verifizierte Backup-Ablage |
| DNS / NTP (intern) | `53/udp,tcp`, `123/udp` | Namensaufloesung und Zeitsynchronisation (wichtig fuer TLS und Token-Ablauf) |

### 3.3 Beispiel-Regelsatz fuer `nftables`

```nft
table inet zerolog_migrate {
  chain input {
    type filter hook input priority 0; policy drop;
    iif "lo" accept
    ct state established,related accept
    # Administrativer SSH-Zugriff nur aus dem Management-Netz:
    ip saddr 10.10.0.0/24 tcp dport 22 accept
    # Nur aktivieren, wenn --lan-mode mit TLS+Auth genutzt wird:
    # ip saddr 10.10.0.10 tcp dport 8443 accept
  }

  chain output {
    type filter hook output priority 0; policy drop;
    oif "lo" accept
    ct state established,related accept
    # Internes DNS und NTP:
    ip daddr 10.10.0.2 udp dport { 53, 123 } accept
    ip daddr 10.10.0.2 tcp dport 53 accept
    # VMware vCenter / ESXi (Management-Adressen explizit eintragen):
    ip daddr { 10.20.0.10, 10.20.0.11 } tcp dport 443 accept
    # Proxmox VE Nodes:
    ip daddr { 10.30.0.10, 10.30.0.11 } tcp dport 8006 accept
    # Backup-Ziel (Beispiel NFS-Server):
    ip daddr 10.40.0.20 tcp dport 2049 accept
  }
}
```

### 3.4 Zertifikatspruefung statt unsicherem TLS-Bypass
- Verwenden Sie intern signierte CA-Zertifikate (im System-Truststore oder ueber `--ca-cert`).
- Falls ein Lab-ESXi oder PVE-Node selbstsignierte Zertifikate nutzt, hinterlegen Sie ausschliesslich den Out-of-Band geprueften SHA-256-Fingerprint (`openssl s_client -connect <host>:443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256`).
- ZeroLog Migrate bietet bewusst keinen globalen Schalter fuer ungeprueftes TLS (`insecure`).
