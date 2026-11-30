//! Protokolltreuer vCenter-SOAP-Mock (vim25): ServiceContent `apiType=VirtualCenter`,
//! Datacenter -> ClusterComputeResource (HA/DRS, Regeln, Gruppen) -> HostSystem, DVS-Portgruppe,
//! VMs mit CBT sowie ExportVm/HttpNfcLease mit Redirect der Disk-URLs auf einen ZWEITEN
//! Listener (simuliert den ESXi-Host, auf den echtes vCenter die NFC-URLs zeigen laesst).
//!
//! Nur angefragte Properties (`pathSet`) werden geliefert und ContainerViews werden pro
//! `container`/`type` aufgeloest, damit der Client keine Antworten "zufaellig" richtig parst.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use futures_util::StreamExt;
use migrate_core::cluster::{
    HaIsolationResponse, HaRestartPriority, PlacementRuleKind, RuleEnforcement, RuleOrigin,
};
use migrate_core::models::SourceProviderType;
use migrate_runner::error::MIG_SEC_SSRF_BLOCKED;
use migrate_runner::providers::traits::{SourceClusterInventory, SourceExport, SourceInventory};
use migrate_runner::providers::vmware::{VmwareClient, VmwareConfig};
use migrate_runner::security::{SecretVault, StoredCredential, TlsPinPolicy};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

const INSTANCE_UUID: &str = "a1b2c3d4-vc-lab-0001";
const LEASE_ID: &str = "session[52a7c1f0-mock]52f8e1aa-lease-7";

struct MockState {
    api_type: &'static str,
    esxi_port: u16,
    views: HashMap<String, String>,
    next_view: u32,
    requested_types: Vec<String>,
    heartbeats: Vec<String>,
    completed: Vec<String>,
    esxi_downloads: Vec<String>,
    disks: HashMap<String, Vec<u8>>,
}

fn envelope(inner: &str) -> Response {
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
<soapenv:Body>{inner}</soapenv:Body>
</soapenv:Envelope>"#
    );
    (
        StatusCode::OK,
        [("content-type", "text/xml; charset=utf-8")],
        xml,
    )
        .into_response()
}

/// Text zwischen `open` und dem naechsten `close` nach `open`.
fn between<'a>(hay: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let start = hay.find(open)? + open.len();
    let end = hay[start..].find(close)? + start;
    Some(&hay[start..end])
}

fn all_between(hay: &str, open: &str, close: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = hay;
    while let Some(i) = rest.find(open) {
        let after = &rest[i + open.len()..];
        let Some(j) = after.find(close) else { break };
        out.push(after[..j].trim().to_string());
        rest = &after[j + close.len()..];
    }
    out
}

/// `(moref, typ, [(property, val-XML)])`
type MockObject = (&'static str, &'static str, Vec<(&'static str, String)>);

fn vm_object(
    moref: &'static str,
    name: &str,
    host: &str,
    cbt: bool,
    disk_file: &str,
) -> MockObject {
    let device = format!(
        r#"<val xsi:type="ArrayOfVirtualDevice">
  <VirtualDevice xsi:type="VirtualLsiLogicSASController"><key>1000</key><deviceInfo><label>SCSI controller 0</label><summary>LSI Logic SAS</summary></deviceInfo><controllerKey>100</controllerKey><unitNumber>3</unitNumber><busNumber>0</busNumber><device>2000</device><hotAddRemove>true</hotAddRemove><sharedBus>noSharing</sharedBus><scsiCtlrUnitNumber>7</scsiCtlrUnitNumber></VirtualDevice>
  <VirtualDevice xsi:type="VirtualDisk"><key>2000</key><deviceInfo><label>Hard disk 1</label><summary>16,777,216 KB</summary></deviceInfo><backing xsi:type="VirtualDiskFlatVer2BackingInfo"><fileName>[ds-prod-01] {disk_file}</fileName><datastore type="Datastore">datastore-31</datastore><diskMode>persistent</diskMode><thinProvisioned>true</thinProvisioned><uuid>6000C29a-mock</uuid><sharing>sharingNone</sharing></backing><controllerKey>1000</controllerKey><unitNumber>0</unitNumber><capacityInKB>16777216</capacityInKB><capacityInBytes>17179869184</capacityInBytes></VirtualDevice>
  <VirtualDevice xsi:type="VirtualVmxnet3"><key>4000</key><deviceInfo><label>Network adapter 1</label><summary>DVSwitch: 50 2a 6c 4d</summary></deviceInfo><backing xsi:type="VirtualEthernetCardDistributedVirtualPortBackingInfo"><port><switchUuid>50 2a 6c 4d 9e 11 22 33-44 55 66 77 88 99 aa bb</switchUuid><portgroupKey>dvportgroup-20</portgroupKey><portKey>12</portKey><connectionCookie>1234</connectionCookie></port></backing><connectable><startConnected>true</startConnected><allowGuestControl>true</allowGuestControl><connected>true</connected><status>ok</status></connectable><controllerKey>100</controllerKey><unitNumber>7</unitNumber><addressType>assigned</addressType><macAddress>00:50:56:aa:{:02x}:01</macAddress><wakeOnLanEnabled>true</wakeOnLanEnabled></VirtualDevice>
</val>"#,
        name.len()
    );
    (
        moref,
        "VirtualMachine",
        vec![
            ("name", format!("<val xsi:type=\"xsd:string\">{name}</val>")),
            (
                "config.instanceUuid",
                format!("<val xsi:type=\"xsd:string\">5000-{moref}</val>"),
            ),
            (
                "config.template",
                "<val xsi:type=\"xsd:boolean\">false</val>".into(),
            ),
            (
                "runtime.powerState",
                "<val xsi:type=\"VirtualMachinePowerState\">poweredOn</val>".into(),
            ),
            (
                "summary.guest.toolsRunningStatus",
                "<val xsi:type=\"xsd:string\">guestToolsRunning</val>".into(),
            ),
            (
                "config.hardware.memoryMB",
                "<val xsi:type=\"xsd:int\">4096</val>".into(),
            ),
            (
                "config.hardware.numCPU",
                "<val xsi:type=\"xsd:int\">2</val>".into(),
            ),
            (
                "config.hardware.numCoresPerSocket",
                "<val xsi:type=\"xsd:int\">1</val>".into(),
            ),
            (
                "config.firmware",
                "<val xsi:type=\"xsd:string\">efi</val>".into(),
            ),
            (
                "config.guestId",
                "<val xsi:type=\"xsd:string\">windows2019srv_64Guest</val>".into(),
            ),
            (
                "config.guestFullName",
                "<val xsi:type=\"xsd:string\">Microsoft Windows Server 2019 (64-bit)</val>".into(),
            ),
            ("config.hardware.device", device),
            (
                "runtime.host",
                format!(
                    "<val type=\"HostSystem\" xsi:type=\"ManagedObjectReference\">{host}</val>"
                ),
            ),
            (
                "config.changeTrackingEnabled",
                format!("<val xsi:type=\"xsd:boolean\">{cbt}</val>"),
            ),
            (
                "config.bootOptions.efiSecureBootEnabled",
                "<val xsi:type=\"xsd:boolean\">false</val>".into(),
            ),
        ],
    )
}

fn cluster_config_ex() -> String {
    r#"<val xsi:type="ClusterConfigInfoEx">
  <dasConfig>
    <enabled>true</enabled>
    <vmMonitoring>vmMonitoringDisabled</vmMonitoring>
    <hostMonitoring>enabled</hostMonitoring>
    <vmComponentProtecting>disabled</vmComponentProtecting>
    <failoverLevel>1</failoverLevel>
    <admissionControlPolicy xsi:type="ClusterFailoverResourcesAdmissionControlPolicy"><cpuFailoverResourcesPercent>50</cpuFailoverResourcesPercent><memoryFailoverResourcesPercent>50</memoryFailoverResourcesPercent><failoverLevel>1</failoverLevel><autoComputePercentages>true</autoComputePercentages></admissionControlPolicy>
    <admissionControlEnabled>true</admissionControlEnabled>
    <defaultVmSettings>
      <restartPriority>medium</restartPriority>
      <isolationResponse>shutdown</isolationResponse>
      <vmToolsMonitoringSettings><enabled>false</enabled><vmMonitoring>vmMonitoringDisabled</vmMonitoring></vmToolsMonitoringSettings>
    </defaultVmSettings>
    <hBDatastoreCandidatePolicy>allFeasibleDsWithUserPreference</hBDatastoreCandidatePolicy>
  </dasConfig>
  <dasVmConfig>
    <key type="VirtualMachine">vm-101</key>
    <restartPriority>high</restartPriority>
    <powerOffOnIsolation>true</powerOffOnIsolation>
    <dasSettings><restartPriority>high</restartPriority><isolationResponse>powerOff</isolationResponse></dasSettings>
  </dasVmConfig>
  <dasVmConfig>
    <key type="VirtualMachine">vm-104</key>
    <dasSettings><restartPriority>disabled</restartPriority><isolationResponse>clusterIsolationResponse</isolationResponse></dasSettings>
  </dasVmConfig>
  <drsConfig><enabled>true</enabled><enableVmBehaviorOverrides>true</enableVmBehaviorOverrides><defaultVmBehavior>fullyAutomated</defaultVmBehavior><vmotionRate>3</vmotionRate></drsConfig>
  <rule xsi:type="ClusterAntiAffinityRuleSpec"><key>1</key><status>green</status><enabled>true</enabled><name>DC-Separation</name><mandatory>true</mandatory><userCreated>true</userCreated><inCompliance>true</inCompliance><ruleUuid>52c1-anti</ruleUuid><vm type="VirtualMachine">vm-101</vm><vm type="VirtualMachine">vm-102</vm></rule>
  <rule xsi:type="ClusterAffinityRuleSpec"><key>2</key><status>green</status><enabled>true</enabled><name>App+SQL together</name><mandatory>false</mandatory><userCreated>true</userCreated><inCompliance>true</inCompliance><vm type="VirtualMachine">vm-103</vm><vm type="VirtualMachine">vm-104</vm></rule>
  <rule xsi:type="ClusterVmHostRuleInfo"><key>3</key><status>green</status><enabled>true</enabled><name>SQL on Rack A</name><mandatory>false</mandatory><userCreated>true</userCreated><inCompliance>true</inCompliance><vmGroupName>sql-vms</vmGroupName><affineHostGroupName>rack-a</affineHostGroupName></rule>
  <rule xsi:type="ClusterVmHostRuleInfo"><key>4</key><enabled>false</enabled><name>App not on Rack B</name><mandatory>true</mandatory><vmGroupName>app-vms</vmGroupName><antiAffineHostGroupName>rack-b</antiAffineHostGroupName></rule>
  <rule xsi:type="ClusterDependencyRuleInfo"><key>5</key><enabled>true</enabled><name>App after SQL</name><vmGroup>app-vms</vmGroup><dependsOnVmGroup>sql-vms</dependsOnVmGroup></rule>
  <group xsi:type="ClusterVmGroup"><name>sql-vms</name><vm type="VirtualMachine">vm-103</vm></group>
  <group xsi:type="ClusterVmGroup"><name>app-vms</name><vm type="VirtualMachine">vm-104</vm></group>
  <group xsi:type="ClusterHostGroup"><name>rack-a</name><host type="HostSystem">host-10</host></group>
  <group xsi:type="ClusterHostGroup"><name>rack-b</name><host type="HostSystem">host-11</host></group>
  <dpmConfigInfo><enabled>false</enabled></dpmConfigInfo>
</val>"#
        .to_string()
}

fn inventory_objects() -> Vec<MockObject> {
    let mut objs = vec![
        (
            "datacenter-2",
            "Datacenter",
            vec![("name", "<val xsi:type=\"xsd:string\">DC-Zurich</val>".to_string())],
        ),
        (
            "domain-c7",
            "ClusterComputeResource",
            vec![
                ("name", "<val xsi:type=\"xsd:string\">Cluster-Prod</val>".to_string()),
                (
                    "host",
                    "<val xsi:type=\"ArrayOfManagedObjectReference\"><ManagedObjectReference type=\"HostSystem\" xsi:type=\"ManagedObjectReference\">host-10</ManagedObjectReference><ManagedObjectReference type=\"HostSystem\" xsi:type=\"ManagedObjectReference\">host-11</ManagedObjectReference></val>".to_string(),
                ),
                ("configurationEx", cluster_config_ex()),
            ],
        ),
        (
            "host-10",
            "HostSystem",
            vec![
                ("name", "<val xsi:type=\"xsd:string\">esx01.lab.local</val>".to_string()),
                (
                    "parent",
                    "<val type=\"ClusterComputeResource\" xsi:type=\"ManagedObjectReference\">domain-c7</val>".to_string(),
                ),
            ],
        ),
        (
            "host-11",
            "HostSystem",
            vec![
                ("name", "<val xsi:type=\"xsd:string\">esx02.lab.local</val>".to_string()),
                (
                    "parent",
                    "<val type=\"ClusterComputeResource\" xsi:type=\"ManagedObjectReference\">domain-c7</val>".to_string(),
                ),
            ],
        ),
        (
            "dvportgroup-20",
            "DistributedVirtualPortgroup",
            vec![
                ("key", "<val xsi:type=\"xsd:string\">dvportgroup-20</val>".to_string()),
                ("name", "<val xsi:type=\"xsd:string\">DPG-Prod-VLAN20</val>".to_string()),
            ],
        ),
        (
            "dvs-15",
            "VmwareDistributedVirtualSwitch",
            vec![("name", "<val xsi:type=\"xsd:string\">DSwitch-Prod</val>".to_string())],
        ),
    ];
    objs.push(vm_object(
        "vm-101",
        "dc01",
        "host-10",
        true,
        "dc01/dc01.vmdk",
    ));
    objs.push(vm_object(
        "vm-102",
        "dc02",
        "host-11",
        true,
        "dc02/dc02.vmdk",
    ));
    objs.push(vm_object(
        "vm-103",
        "sql01",
        "host-10",
        true,
        "sql01/sql01.vmdk",
    ));
    objs.push(vm_object(
        "vm-104",
        "app01",
        "host-11",
        false,
        "app01/app01.vmdk",
    ));
    objs
}

fn render_objects(objs: &[&MockObject], paths: &[String]) -> String {
    let mut out = String::new();
    for (moref, typ, props) in objs {
        out.push_str(&format!("<objects><obj type=\"{typ}\">{moref}</obj>"));
        for (name, val) in props {
            if paths.iter().any(|p| p == name) {
                out.push_str(&format!("<propSet><name>{name}</name>{val}</propSet>"));
            }
        }
        out.push_str("</objects>");
    }
    format!(
        r#"<RetrievePropertiesExResponse xmlns="urn:vim25"><returnval>{out}</returnval></RetrievePropertiesExResponse>"#
    )
}

async fn sdk(State(st): State<Arc<Mutex<MockState>>>, body: String) -> Response {
    let mut g = st.lock().unwrap();
    if body.contains("<RetrieveServiceContent") {
        return envelope(&format!(
            r#"<RetrieveServiceContentResponse xmlns="urn:vim25"><returnval>
<rootFolder type="Folder">group-d1</rootFolder>
<propertyCollector type="PropertyCollector">propertyCollector</propertyCollector>
<viewManager type="ViewManager">ViewManager</viewManager>
<about><name>VMware vCenter Server</name><fullName>VMware vCenter Server 8.0.3 build-24322831</fullName><vendor>VMware, Inc.</vendor><version>8.0.3</version><build>24322831</build><osType>linux-x64</osType><productLineId>vpx</productLineId><apiType>{}</apiType><apiVersion>8.0.3.0</apiVersion><instanceUuid>{INSTANCE_UUID}</instanceUuid></about>
<sessionManager type="SessionManager">SessionManager</sessionManager>
</returnval></RetrieveServiceContentResponse>"#,
            g.api_type
        ));
    }
    if body.contains("<Login ") {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><LoginResponse xmlns="urn:vim25"><returnval><key>52sess</key><userName>VSPHERE.LOCAL\migrate</userName></returnval></LoginResponse></soapenv:Body></soapenv:Envelope>"#;
        return (
            StatusCode::OK,
            [
                ("content-type", "text/xml"),
                (
                    "set-cookie",
                    "vmware_soap_session=\"vc-mock-52\"; Path=/; HttpOnly; Secure",
                ),
            ],
            xml,
        )
            .into_response();
    }
    if body.contains("<CreateContainerView") {
        let ty = between(&body, "<type>", "</type>")
            .unwrap_or_default()
            .trim()
            .to_string();
        let container = between(&body, "<container", "</container>")
            .and_then(|c| c.split('>').nth(1))
            .unwrap_or_default()
            .trim()
            .to_string();
        g.next_view += 1;
        let id = format!("session[52a7]{}", g.next_view);
        g.requested_types.push(format!("{ty}@{container}"));
        g.views.insert(id.clone(), ty);
        return envelope(&format!(
            r#"<CreateContainerViewResponse xmlns="urn:vim25"><returnval type="ContainerView">{id}</returnval></CreateContainerViewResponse>"#
        ));
    }
    if body.contains("<DestroyView") {
        let id = between(&body, "<_this type=\"ContainerView\">", "</_this>").unwrap_or_default();
        g.views.remove(id);
        return envelope(r#"<DestroyViewResponse xmlns="urn:vim25"></DestroyViewResponse>"#);
    }
    if body.contains("<RetrievePropertiesEx") {
        let paths = all_between(&body, "<pathSet>", "</pathSet>");
        if let Some(view) = between(&body, "<obj type=\"ContainerView\">", "</obj>") {
            let Some(ty) = g.views.get(view.trim()).cloned() else {
                return fault("ManagedObjectNotFound", "view gone");
            };
            let objs = inventory_objects();
            let selected: Vec<&MockObject> = objs.iter().filter(|o| o.1 == ty).collect();
            return envelope(&render_objects(&selected, &paths));
        }
        if body.contains("<obj type=\"HttpNfcLease\">") {
            let port = g.esxi_port;
            let d0 = g.disks["disk-0"].len();
            let d1 = g.disks["disk-1"].len();
            // Echtes vCenter liefert die ESXi-Host-Adresse; `*` kommt real nur bei
            // Direkt-ESXi vor und wird hier zusaetzlich fuer den Platzhalter-Pfad getestet.
            return envelope(&format!(
                r#"<RetrievePropertiesExResponse xmlns="urn:vim25"><returnval><objects><obj type="HttpNfcLease">{LEASE_ID}</obj>
<propSet><name>error</name></propSet>
<propSet><name>info</name><val xsi:type="HttpNfcLeaseInfo"><lease type="HttpNfcLease">{LEASE_ID}</lease><entity type="VirtualMachine">vm-101</entity>
<deviceUrl><key>/vm-101/VirtualLsiLogicSASController0:0</key><importKey>/dc01/VirtualLsiLogicSASController0:0</importKey><url>http://localhost:{port}/nfc/52f8e1aa/disk-0.vmdk</url><sslThumbprint>AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD</sslThumbprint><disk>true</disk><targetId>disk-0.vmdk</targetId><datastoreKey>ds:///vmfs/volumes/ds-prod-01/</datastoreKey><fileSize>{d0}</fileSize></deviceUrl>
<deviceUrl><key>/vm-101/VirtualLsiLogicSASController0:1</key><importKey>/dc01/VirtualLsiLogicSASController0:1</importKey><url>http://*:{port}/nfc/52f8e1aa/disk-1.vmdk</url><disk>true</disk><targetId>disk-1.vmdk</targetId><fileSize>{d1}</fileSize></deviceUrl>
<deviceUrl><key>/vm-101/nvram</key><url>http://localhost:{port}/nfc/52f8e1aa/dc01.nvram</url><disk>false</disk><targetId>dc01.nvram</targetId></deviceUrl>
<totalDiskCapacityInKB>33554432</totalDiskCapacityInKB><leaseTimeout>300</leaseTimeout></val></propSet>
<propSet><name>state</name><val xsi:type="HttpNfcLeaseState">ready</val></propSet>
</objects></returnval></RetrievePropertiesExResponse>"#
            ));
        }
        if let Some(vm) = between(&body, "<obj type=\"VirtualMachine\">", "</obj>") {
            let objs = inventory_objects();
            let selected: Vec<&MockObject> = objs.iter().filter(|o| o.0 == vm.trim()).collect();
            return envelope(&render_objects(&selected, &paths));
        }
        return fault("InvalidArgument", "unsupported specSet");
    }
    if body.contains("<ExportVm") {
        return envelope(&format!(
            r#"<ExportVmResponse xmlns="urn:vim25"><returnval type="HttpNfcLease">{LEASE_ID}</returnval></ExportVmResponse>"#
        ));
    }
    if body.contains("<HttpNfcLeaseProgress") {
        g.heartbeats.push(
            between(&body, "<percent>", "</percent>")
                .unwrap_or_default()
                .to_string(),
        );
        return envelope(
            r#"<HttpNfcLeaseProgressResponse xmlns="urn:vim25"></HttpNfcLeaseProgressResponse>"#,
        );
    }
    if body.contains("<HttpNfcLeaseComplete") {
        g.completed.push(
            between(&body, "<_this type=\"HttpNfcLease\">", "</_this>")
                .unwrap_or_default()
                .to_string(),
        );
        return envelope(
            r#"<HttpNfcLeaseCompleteResponse xmlns="urn:vim25"></HttpNfcLeaseCompleteResponse>"#,
        );
    }
    if body.contains("<Logout") {
        return envelope(r#"<LogoutResponse xmlns="urn:vim25"></LogoutResponse>"#);
    }
    fault("NotImplemented", "mock: unbekannte Methode")
}

fn fault(kind: &str, msg: &str) -> Response {
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>{msg}</faultstring><detail><{kind}Fault xmlns="urn:vim25"/></detail></soapenv:Fault></soapenv:Body></soapenv:Envelope>"#
    );
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        [("content-type", "text/xml")],
        xml,
    )
        .into_response()
}

async fn esxi_nfc(
    State(st): State<Arc<Mutex<MockState>>>,
    Path((_lease, file)): Path<(String, String)>,
) -> Response {
    let mut g = st.lock().unwrap();
    g.esxi_downloads.push(file.clone());
    let key = file.trim_end_matches(".vmdk").to_string();
    match g.disks.get(&key) {
        Some(bytes) => (
            StatusCode::OK,
            [("content-type", "application/octet-stream")],
            bytes.clone(),
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn start_mock(api_type: &'static str) -> (String, Arc<Mutex<MockState>>) {
    let vc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let esxi_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let esxi_port = esxi_listener.local_addr().unwrap().port();
    let mut disks = HashMap::new();
    disks.insert(
        "disk-0".to_string(),
        b"KDMV-vcenter-redirect-disk0-0123456789".to_vec(),
    );
    disks.insert(
        "disk-1".to_string(),
        b"KDMV-star-placeholder-disk1".to_vec(),
    );
    let st = Arc::new(Mutex::new(MockState {
        api_type,
        esxi_port,
        views: HashMap::new(),
        next_view: 0,
        requested_types: Vec::new(),
        heartbeats: Vec::new(),
        completed: Vec::new(),
        esxi_downloads: Vec::new(),
        disks,
    }));
    let vc = Router::new()
        .route("/sdk", post(sdk))
        .with_state(st.clone());
    let esxi = Router::new()
        .route("/nfc/{lease}/{file}", get(esxi_nfc))
        .with_state(st.clone());
    let base = format!("http://{}", vc_listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(vc_listener, vc).await;
    });
    tokio::spawn(async move {
        let _ = axum::serve(esxi_listener, esxi).await;
    });
    (base, st)
}

fn vc_client(base: &str, allowed: &[&str]) -> VmwareClient {
    let vault = Arc::new(SecretVault::new());
    vault.insert(
        "vc",
        StoredCredential::VmwareBasic {
            username: "migrate@vsphere.local".into(),
            password: Zeroizing::new("mock-pass".into()),
        },
    );
    VmwareClient::new(
        VmwareConfig {
            connection_id: "vc".into(),
            endpoint: base.to_string(),
            provider_type: SourceProviderType::VmwareVcenter,
            allowed_hosts: allowed.iter().map(|s| s.to_string()).collect(),
            tls_policy: TlsPinPolicy::default(),
            allow_local_http: true,
            timeout_seconds: 15,
        },
        vault,
    )
    .unwrap()
}

fn sid(moref: &str) -> String {
    format!("{INSTANCE_UUID}:{moref}")
}

#[tokio::test]
async fn vcenter_mock_discovery_cluster_ha_drs_dvs_and_cbt() {
    let (base, st) = start_mock("VirtualCenter").await;
    let client = vc_client(&base, &["127.0.0.1"]);
    client.connect().await.unwrap();
    let caps = client.capabilities().await.unwrap();
    assert_eq!(caps.provider_type, SourceProviderType::VmwareVcenter);
    assert_eq!(caps.version.as_deref(), Some("8.0.3"));

    let vms = client.inventory().await.unwrap();
    assert_eq!(vms.len(), 4);
    let by_name = |n: &str| vms.iter().find(|v| v.name == n).unwrap();

    let dc01 = by_name("dc01");
    assert_eq!(dc01.stable_id, sid("vm-101"));
    assert_eq!(dc01.datacenter_id.as_deref(), Some("DC-Zurich"));
    assert_eq!(dc01.cluster_id.as_deref(), Some("Cluster-Prod"));
    assert_eq!(dc01.host_id.as_deref(), Some("esx01.lab.local"));
    assert_eq!(dc01.change_tracking_enabled, Some(true));
    let ha = dc01.ha.as_ref().expect("HA-Override");
    assert_eq!(ha.restart_priority, HaRestartPriority::High);
    assert_eq!(ha.isolation_response, HaIsolationResponse::PowerOff);
    assert_eq!(dc01.ha_automation_active, Some(true));
    assert_eq!(dc01.nics.len(), 1);
    assert_eq!(dc01.nics[0].network_id.as_deref(), Some("dvportgroup-20"));
    assert_eq!(
        dc01.nics[0].network_name.as_deref(),
        Some("DPG-Prod-VLAN20")
    );
    assert_eq!(dc01.disks[0].datastore_name.as_deref(), Some("ds-prod-01"));

    let dc02 = by_name("dc02");
    assert_eq!(dc02.host_id.as_deref(), Some("esx02.lab.local"));
    let dc02_ha = dc02.ha.as_ref().unwrap();
    assert_eq!(dc02_ha.restart_priority, HaRestartPriority::ClusterDefault);
    assert_eq!(
        dc02_ha.vm_monitoring.as_deref(),
        Some("vmMonitoringDisabled")
    );

    let app01 = by_name("app01");
    assert_eq!(app01.change_tracking_enabled, Some(false));
    assert_eq!(
        app01.ha.as_ref().unwrap().restart_priority,
        HaRestartPriority::Disabled
    );
    assert_eq!(app01.ha_automation_active, Some(false));

    let (policy, rules) = client.cluster_ha_inventory().await.unwrap();
    let policy = policy.expect("vCenter liefert HaPolicy");
    assert_eq!(policy.source_ha_enabled, Some(true));
    assert_eq!(policy.source_drs_enabled, Some(true));
    assert_eq!(
        policy.source_default_restart_priority,
        HaRestartPriority::Medium
    );
    assert_eq!(
        policy.source_default_isolation_response,
        HaIsolationResponse::Shutdown
    );
    assert!(policy.translate_to_pve_ha);

    assert_eq!(rules.len(), 4, "Dependency-Regel wird ignoriert: {rules:?}");
    assert!(rules.iter().all(|r| r.origin == RuleOrigin::VsphereDrs));
    let anti = rules
        .iter()
        .find(|r| r.kind == PlacementRuleKind::VmVmAntiAffinity)
        .unwrap();
    assert_eq!(anti.name, "DC-Separation");
    assert_eq!(anti.rule_id, "drs-cluster-prod-1");
    assert_eq!(anti.enforcement, RuleEnforcement::Must);
    assert_eq!(anti.vm_ids, vec![sid("vm-101"), sid("vm-102")]);
    let aff = rules
        .iter()
        .find(|r| r.kind == PlacementRuleKind::VmVmAffinity)
        .unwrap();
    assert_eq!(aff.enforcement, RuleEnforcement::Should);
    assert_eq!(aff.vm_ids, vec![sid("vm-103"), sid("vm-104")]);
    let host_aff = rules
        .iter()
        .find(|r| r.kind == PlacementRuleKind::VmHostAffinity)
        .unwrap();
    assert_eq!(host_aff.vm_ids, vec![sid("vm-103")]);
    assert_eq!(host_aff.source_hosts, vec!["esx01.lab.local".to_string()]);
    assert!(
        host_aff.nodes.is_empty(),
        "Ziel-Nodes kommen aus host_mapping"
    );
    let host_anti = rules
        .iter()
        .find(|r| r.kind == PlacementRuleKind::VmHostAntiAffinity)
        .unwrap();
    assert!(!host_anti.enabled);
    assert_eq!(host_anti.enforcement, RuleEnforcement::Must);
    assert_eq!(host_anti.source_hosts, vec!["esx02.lab.local".to_string()]);

    let g = st.lock().unwrap();
    assert!(g
        .requested_types
        .iter()
        .any(|t| t == "ClusterComputeResource@datacenter-2"));
    assert!(g.views.is_empty(), "alle ContainerViews wieder zerstoert");
}

#[tokio::test]
async fn vcenter_mock_export_streams_from_redirected_esxi_host() {
    let (base, st) = start_mock("VirtualCenter").await;
    let client = vc_client(&base, &["127.0.0.1", "localhost"]);
    client.connect().await.unwrap();

    let lease = client.prepare_export(&sid("vm-101")).await.unwrap();
    assert_eq!(lease.lease_id, LEASE_ID);
    assert_eq!(lease.disks.len(), 2, "nvram ist keine Disk");
    let esxi_port = st.lock().unwrap().esxi_port;
    assert_eq!(
        lease.disks[0].url,
        format!("http://localhost:{esxi_port}/nfc/52f8e1aa/disk-0.vmdk")
    );
    assert_ne!(
        lease.disks[0].url.split('/').nth(2),
        base.split('/').nth(2),
        "Disk-URL zeigt auf anderen Host als das vCenter"
    );
    // `*`-Platzhalter: Host des SDK-Endpunkts, Port aus der URL bleibt erhalten.
    assert_eq!(
        lease.disks[1].url,
        format!("http://127.0.0.1:{esxi_port}/nfc/52f8e1aa/disk-1.vmdk")
    );

    let mut streamed = Vec::new();
    for disk in &lease.disks {
        let mut stream = client.open_disk_stream(&lease, disk).await.unwrap();
        let mut buf = Vec::new();
        while let Some(chunk) = stream.next().await {
            buf.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(Some(buf.len() as u64), disk.expected_bytes);
        streamed.push(buf);
    }
    assert_eq!(streamed[0], b"KDMV-vcenter-redirect-disk0-0123456789");
    assert_eq!(streamed[1], b"KDMV-star-placeholder-disk1");

    client.heartbeat(&lease, 50).await.unwrap();
    client.finish(&lease).await.unwrap();
    let g = st.lock().unwrap();
    assert_eq!(g.esxi_downloads, vec!["disk-0.vmdk", "disk-1.vmdk"]);
    assert_eq!(g.heartbeats, vec!["50"]);
    assert_eq!(g.completed, vec![LEASE_ID.to_string()]);
}

#[tokio::test]
async fn vcenter_mock_export_blocks_unapproved_esxi_host() {
    let (base, _st) = start_mock("VirtualCenter").await;
    // `localhost` (ESXi-Host) nicht freigegeben -> SSRF-Schutz mit vCenter-Hinweis.
    let client = vc_client(&base, &["127.0.0.1"]);
    client.connect().await.unwrap();
    let err = client.prepare_export(&sid("vm-101")).await.unwrap_err();
    assert_eq!(err.code(), MIG_SEC_SSRF_BLOCKED);
    assert!(err.to_string().contains("--source-allowed-hosts"));
}

#[tokio::test]
async fn standalone_esxi_has_no_cluster_inventory_and_no_error() {
    let (base, st) = start_mock("HostAgent").await;
    let client = vc_client(&base, &["127.0.0.1"]);
    client.connect().await.unwrap();
    let (policy, rules) = client.cluster_ha_inventory().await.unwrap();
    assert!(policy.is_none());
    assert!(rules.is_empty());
    let vms = client.inventory().await.unwrap();
    assert_eq!(vms.len(), 4);
    // CBT-Flag auch auf Standalone-ESXi; Host bleibt MoRef (keine Cluster-Aufloesung).
    let dc01 = vms.iter().find(|v| v.name == "dc01").unwrap();
    assert_eq!(dc01.change_tracking_enabled, Some(true));
    assert_eq!(dc01.host_id.as_deref(), Some("host-10"));
    assert!(dc01.cluster_id.is_none() && dc01.ha.is_none());
    assert!(!st
        .lock()
        .unwrap()
        .requested_types
        .iter()
        .any(|t| t.starts_with("ClusterComputeResource")));
}
