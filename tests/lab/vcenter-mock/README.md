# vCenter-Lab-Mock (kein vCenter)

`vcenter_mock.py` stellt eine vim25-SOAP-Fassade mit `apiType=VirtualCenter` bereit, damit
der vCenter-Pfad von zerolog-migrate im Lab ohne vCenter-Lizenz geprueft werden kann:

- Discovery von Datacenter, `ClusterComputeResource`, HA (`dasConfig`, `dasVmConfig`),
  DRS (`drsConfig`), DRS-Regeln (`ClusterAntiAffinityRuleSpec`, `ClusterAffinityRuleSpec`,
  `ClusterVmHostRuleInfo`) und VM/Host-Gruppen. Diese Objekte sind **synthetisch** und kommen
  aus `--topology` (Beispiel: `topology.example.json`). Auf den ESXi-Hosts wird nichts
  konfiguriert.
- VM-Inventar, VM-Property-Reads (inkl. `config.changeTrackingEnabled`, `runtime.host`),
  `ExportVm`, `HttpNfcLease*` und Power-Operationen werden an **echte ESXi-Hosts**
  weitergeleitet. MoRefs bekommen ein Host-Praefix (`esx-b--42`), Hosts heissen
  `host-<name>`.
- Wie echtes vCenter liefert die Lease-`deviceUrl` die **echte ESXi-Adresse**. Der Runner
  laedt Disks also direkt vom ESXi-Host (Lease-Redirect). Der `*`-Platzhalter des ESXi wird
  durch die Adresse aus `--esxi` ersetzt.

Nur Python-3-Standardbibliothek. Ein Lab-Werkzeug, nicht fuer Produktion.

## Start

```bash
cd tests/lab/vcenter-mock
openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
  -keyout mock.key -out mock.crt -subj "/CN=vcenter-mock.lab" \
  -addext "subjectAltName=DNS:vcenter-mock.lab,IP:10.0.0.50"
printf '%s' 'facade-passwort' > facade.pass && chmod 600 facade.pass
printf '%s' 'esxi-root-passwort' > esx-a.pass && chmod 600 esx-a.pass
printf '%s' 'esxi-root-passwort' > esx-b.pass && chmod 600 esx-b.pass

python3 vcenter_mock.py --listen 0.0.0.0:8443 --cert mock.crt --key mock.key \
  --topology topology.example.json \
  --user administrator@vsphere.local --password-file facade.pass \
  --esxi esx-a=https://10.0.0.11,root,esx-a.pass,sha256=<SHA256-DER-FINGERPRINT> \
  --esxi esx-b=https://10.0.0.12,root,esx-b.pass,sha256=<SHA256-DER-FINGERPRINT>
```

Den ESXi-Fingerprint liefert
`openssl s_client -connect 10.0.0.11:443 </dev/null | openssl x509 -outform der | sha256sum`.
Ohne Pin geht `--esxi-insecure` (nur Lab).

Die Hostnamen in `topology.json` (`clusters[].hosts`, `host_groups[].hosts`) sind die Namen
aus `--esxi`. VMs werden in der Topologie ueber ihren **Namen** referenziert; der Mock loest
sie beim ersten Zugriff auf die ESXi-MoRefs auf (Warnung auf stderr, falls eine VM fehlt).

## Gegen den Mock testen

```bash
# Mock- UND ESXi-Zertifikate pinnen (kommagetrennt; die Disks kommen direkt vom ESXi),
# ESXi-Hosts fuer die Disk-URLs freigeben
FP=$(openssl x509 -in mock.crt -outform der | sha256sum | cut -d' ' -f1)
zerolog-migrate discover \
  --source-url https://10.0.0.50:8443 --source-tls-sha256 "$FP,$FP_ESX_A,$FP_ESX_B" \
  --source-allowed-hosts 10.0.0.11,10.0.0.12 \
  --target-url https://pve1.lab:8006 --credentials-file ./lab.creds --output plan.json
```

Erwartet im Plan: `vms[].datacenter_id/cluster_id/host_id`, `vms[].ha`,
`vms[].change_tracking_enabled`, `ha_policy` und `placement_rules` (Origin `vsphere_drs`).

Hinweis zum Disk-Download: Bei einem echten vCenter traegt die NFC-URL ein Lease-Ticket. Bei
einer Lease, die der Mock per ESXi-Direktsitzung holt, kann ESXi zusaetzlich das
ESXi-Session-Cookie verlangen (HTTP 401/403 beim Download). Dann `--nfc-proxy --public-host
10.0.0.50:8443` setzen: die Disk-URLs zeigen auf den Mock, der mit dem ESXi-Cookie
weiterstreamt. Der Lease-Redirect auf einen anderen Host wird in diesem Modus **nicht**
geprueft.

## Grenzen

- Ein Datacenter, beliebig viele Cluster; keine Ordnerhierarchie, keine Resource Pools.
- `ContinueRetrievePropertiesEx` liefert nie weitere Seiten (der Mock sammelt vorab alles).
- Keine Berechtigungspruefung ausser dem Facade-Login; keine Tasks des Mocks selbst.
- Der protokolltreue Rust-Mock fuer CI liegt in `crates/migrate-runner/tests/vcenter_mock.rs`.
