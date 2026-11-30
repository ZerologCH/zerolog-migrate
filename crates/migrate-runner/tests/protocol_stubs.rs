use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::StreamExt;
use migrate_core::models::{LicenseStatus, SourceProviderType, TargetNicModel};
use migrate_runner::error::{
    MIG_SEC_SSRF_BLOCKED, MIG_SRC_HARD_POWEROFF_UNAPPROVED, MIG_SRC_LICENSE_EXPORT_DENIED,
    MIG_STOR_GUARD_DENYLISTED, MIG_TGT_VMID_FOREIGN,
};
use migrate_runner::providers::proxmox::{ProxmoxClient, ProxmoxConfig};
use migrate_runner::providers::traits::{
    CreateVmSpec, SourceControl, SourceExport, SourceInventory, TargetInventory, TargetNicSpec,
    TargetProvisioning, VmidCheckResult,
};
use migrate_runner::providers::vmware::{VmwareClient, VmwareConfig};
use migrate_runner::security::{SecretVault, StoragePathGuard, StoredCredential, TlsPinPolicy};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

// ============================================================================
// VMware SOAP + HttpNfcLease Protocol-Stub
// ============================================================================

#[derive(Default)]
struct VmwareStubState {
    base_url: String,
    restrict_export_license: bool,
    redirect_disk_to_metadata: bool,
    heartbeats: Vec<String>,
    completed_leases: Vec<String>,
    disk_bytes: Vec<u8>,
}

async fn vmware_sdk_handler(
    State(st): State<Arc<Mutex<VmwareStubState>>>,
    body: String,
) -> Response {
    if body.contains("RetrieveServiceContent") {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
  <soapenv:Body>
    <RetrieveServiceContentResponse xmlns="urn:vim25">
      <returnval>
        <rootFolder type="Folder">group-d1</rootFolder>
        <propertyCollector type="PropertyCollector">propertyCollector</propertyCollector>
        <sessionManager type="SessionManager">SessionManager</sessionManager>
        <about>
          <version>8.0.2</version>
          <build>22617221</build>
          <instanceUuid>vcenter-stub-uuid-0001</instanceUuid>
        </about>
      </returnval>
    </RetrieveServiceContentResponse>
  </soapenv:Body>
</soapenv:Envelope>"#;
        return (StatusCode::OK, [("content-type", "text/xml")], xml).into_response();
    }

    if body.contains("<Login ") {
        let xml = r#"<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><LoginResponse xmlns="urn:vim25"><returnval><key>sess-key-1</key></returnval></LoginResponse></soapenv:Body></soapenv:Envelope>"#;
        return (
            StatusCode::OK,
            [
                ("content-type", "text/xml"),
                (
                    "set-cookie",
                    "vmware_soap_session=\"stub-session-123\"; Path=/; HttpOnly",
                ),
            ],
            xml,
        )
            .into_response();
    }

    if body.contains("<CreateContainerView ") {
        let xml = r#"<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><CreateContainerViewResponse xmlns="urn:vim25"><returnval type="ContainerView">session[stub]view-1</returnval></CreateContainerViewResponse></soapenv:Body></soapenv:Envelope>"#;
        return (StatusCode::OK, [("content-type", "text/xml")], xml).into_response();
    }

    if body.contains("<ExportVm ") {
        let restrict = st.lock().unwrap().restrict_export_license;
        if restrict {
            let fault = r#"<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><soapenv:Fault><faultstring>Current license or ESXi version prohibits execution of the requested operation.</faultstring><detail><RestrictedVersionFault xmlns="urn:vim25"/></detail></soapenv:Fault></soapenv:Body></soapenv:Envelope>"#;
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                [("content-type", "text/xml")],
                fault,
            )
                .into_response();
        }
        let xml = r#"<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><ExportVmResponse xmlns="urn:vim25"><returnval type="HttpNfcLease">session[stub]lease-42</returnval></ExportVmResponse></soapenv:Body></soapenv:Envelope>"#;
        return (StatusCode::OK, [("content-type", "text/xml")], xml).into_response();
    }

    if body.contains("<RetrievePropertiesEx ") && body.contains("HttpNfcLease") {
        let (base_url, disk_len) = {
            let g = st.lock().unwrap();
            (g.base_url.clone(), g.disk_bytes.len())
        };
        let port = base_url.rsplit(':').next().unwrap_or("80");
        // Testet auch den `*`-Host-Platzhalter wie bei echtem ESXi/vCenter!
        let device_url = format!("http://*:{port}/nfc/disk-0.vmdk");
        let xml = format!(
            r#"<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
  <soapenv:Body>
    <RetrievePropertiesExResponse xmlns="urn:vim25">
      <returnval>
        <objects>
          <obj type="HttpNfcLease">session[stub]lease-42</obj>
          <propSet><name>state</name><val>ready</val></propSet>
          <propSet>
            <name>info</name>
            <val>
              <deviceUrl>
                <key>2000</key>
                <url>{device_url}</url>
                <targetId>disk-0.vmdk</targetId>
                <fileSize>{disk_len}</fileSize>
              </deviceUrl>
            </val>
          </propSet>
        </objects>
      </returnval>
    </RetrievePropertiesExResponse>
  </soapenv:Body>
</soapenv:Envelope>"#
        );
        return (StatusCode::OK, [("content-type", "text/xml")], xml).into_response();
    }

    if body.contains("<RetrievePropertiesEx ") {
        let xml = r#"<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
  <soapenv:Body>
    <RetrievePropertiesExResponse xmlns="urn:vim25">
      <returnval>
        <objects>
          <obj type="VirtualMachine">vm-101</obj>
          <propSet><name>name</name><val>web-prod-01</val></propSet>
          <propSet><name>config.instanceUuid</name><val>5012-stub-vm-101</val></propSet>
          <propSet><name>runtime.powerState</name><val>poweredOn</val></propSet>
          <propSet><name>guest.toolsRunningStatus</name><val>guestToolsRunning</val></propSet>
          <propSet><name>config.hardware.memoryMB</name><val>4096</val></propSet>
          <propSet><name>config.hardware.numCPU</name><val>2</val></propSet>
          <propSet><name>config.firmware</name><val>efi</val></propSet>
          <propSet><name>config.guestFullName</name><val>Debian GNU/Linux 12 (64-bit)</val></propSet>
        </objects>
      </returnval>
    </RetrievePropertiesExResponse>
  </soapenv:Body>
</soapenv:Envelope>"#;
        return (StatusCode::OK, [("content-type", "text/xml")], xml).into_response();
    }

    if body.contains("<HttpNfcLeaseProgress ") {
        st.lock().unwrap().heartbeats.push(body);
        let xml = r#"<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><HttpNfcLeaseProgressResponse xmlns="urn:vim25"/></soapenv:Body></soapenv:Envelope>"#;
        return (StatusCode::OK, [("content-type", "text/xml")], xml).into_response();
    }

    if body.contains("<HttpNfcLeaseComplete ") {
        st.lock().unwrap().completed_leases.push(body);
        let xml = r#"<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><HttpNfcLeaseCompleteResponse xmlns="urn:vim25"/></soapenv:Body></soapenv:Envelope>"#;
        return (StatusCode::OK, [("content-type", "text/xml")], xml).into_response();
    }

    if body.contains("<Logout ")
        || body.contains("<DestroyView ")
        || body.contains("<ShutdownGuest ")
    {
        let xml = r#"<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><OkResponse xmlns="urn:vim25"/></soapenv:Body></soapenv:Envelope>"#;
        return (StatusCode::OK, [("content-type", "text/xml")], xml).into_response();
    }

    (StatusCode::BAD_REQUEST, "Unknown SOAP action").into_response()
}

async fn vmware_nfc_disk_handler(State(st): State<Arc<Mutex<VmwareStubState>>>) -> Response {
    let g = st.lock().unwrap();
    if g.redirect_disk_to_metadata {
        return (
            StatusCode::FOUND,
            [("location", "http://169.254.169.254/latest/meta-data/")],
            "",
        )
            .into_response();
    }
    (
        StatusCode::OK,
        [("content-type", "application/octet-stream")],
        g.disk_bytes.clone(),
    )
        .into_response()
}

#[tokio::test]
async fn vmware_protocol_stub_soap_nfc_export_license_and_ssrf_redirect_protection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let stub_state = Arc::new(Mutex::new(VmwareStubState {
        base_url: base_url.clone(),
        restrict_export_license: false,
        redirect_disk_to_metadata: false,
        heartbeats: Vec::new(),
        completed_leases: Vec::new(),
        disk_bytes: b"KDMV-SYNTHETIC-STREAM-PAYLOAD-0123456789".to_vec(),
    }));

    let app = Router::new()
        .route("/sdk", post(vmware_sdk_handler))
        .route("/nfc/disk-0.vmdk", get(vmware_nfc_disk_handler))
        .with_state(stub_state.clone());

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let vault = Arc::new(SecretVault::new());
    vault.insert(
        "vsphere-stub",
        StoredCredential::VmwareBasic {
            username: "migrate@vsphere.local".to_string(),
            password: Zeroizing::new("TopSecretVmwarePass!".to_string()),
        },
    );

    let client = VmwareClient::new(
        VmwareConfig {
            connection_id: "vsphere-stub".to_string(),
            endpoint: base_url.clone(),
            provider_type: SourceProviderType::VmwareVcenter,
            allowed_hosts: vec!["127.0.0.1".to_string()],
            tls_policy: TlsPinPolicy::default(),
            allow_local_http: true,
            timeout_seconds: 15,
        },
        vault,
    )
    .unwrap();

    // 1. Connect + Capabilities + Discovery
    client.connect().await.unwrap();
    let caps = client.capabilities().await.unwrap();
    assert_eq!(caps.version.as_deref(), Some("8.0.2"));
    assert_eq!(caps.license_status, LicenseStatus::Unverified);

    let vms = client.inventory().await.unwrap();
    assert_eq!(vms.len(), 1);
    assert_eq!(vms[0].name, "web-prod-01");
    assert_eq!(vms[0].moref.as_deref(), Some("vm-101"));

    // 2. Hard-Poweroff ohne ausdrueckliche Freigabe strikt blockiert
    let err = client.hard_poweroff("vm-101", false).await.unwrap_err();
    assert_eq!(err.code(), MIG_SRC_HARD_POWEROFF_UNAPPROVED);

    // 3. ExportVm + HttpNfcLease Streaming + Heartbeat + Complete
    let lease = client.prepare_export("vm-101").await.unwrap();
    assert_eq!(lease.lease_id, "session[stub]lease-42");
    assert_eq!(lease.disks.len(), 1);
    assert!(lease.disks[0].url.starts_with(&base_url));

    let mut stream = client
        .open_disk_stream(&lease, &lease.disks[0])
        .await
        .unwrap();
    let mut received = Vec::new();
    while let Some(chunk) = stream.next().await {
        received.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(received, b"KDMV-SYNTHETIC-STREAM-PAYLOAD-0123456789");

    client.heartbeat(&lease, 50).await.unwrap();
    client.heartbeat(&lease, 1).await.unwrap();
    client.heartbeat(&lease, 100).await.unwrap();
    client.finish(&lease).await.unwrap();
    {
        let st = stub_state.lock().unwrap();
        assert_eq!(st.heartbeats.len(), 3);
        assert!(st.heartbeats[0].contains("<percent>50</percent>"));
        assert!(
            st.heartbeats[1].contains("<percent>50</percent>"),
            "Progress darf bei Multi-Disk nicht rueckwaerts springen: {}",
            st.heartbeats[1]
        );
        assert!(
            st.heartbeats[2].contains("<percent>99</percent>"),
            "Progress waehrend aktiver Lease auf <=99 begrenzt: {}",
            st.heartbeats[2]
        );
        assert_eq!(st.completed_leases.len(), 1);
    }

    // 4. Cross-Host 302 Redirect auf Metadata-IP wird vom SSRF-Schutz blockiert!
    stub_state.lock().unwrap().redirect_disk_to_metadata = true;
    let ssrf_err = match client.open_disk_stream(&lease, &lease.disks[0]).await {
        Ok(_) => panic!("SSRF-Redirect muss blockiert werden"),
        Err(e) => e,
    };
    assert_eq!(ssrf_err.code(), MIG_SEC_SSRF_BLOCKED);

    // 5. ESXi Free RestrictedVersionFault -> MIG-SRC-LICENSE-EXPORT-DENIED
    stub_state.lock().unwrap().restrict_export_license = true;
    let lic_err = client.prepare_export("vm-101").await.unwrap_err();
    assert_eq!(lic_err.code(), MIG_SRC_LICENSE_EXPORT_DENIED);
}

// ============================================================================
// Proxmox VE REST API Protocol-Stub
// ============================================================================

#[derive(Default)]
struct PveStubState {
    expected_auth: String,
    created_vms: HashMap<u32, String>,
    get_requests_had_empty_body: bool,
    observed_queries: Vec<String>,
    post_count: u32,
}

fn check_pve_auth(headers: &HeaderMap, st: &Arc<Mutex<PveStubState>>) -> Result<(), StatusCode> {
    let expected = st.lock().unwrap().expected_auth.clone();
    let got = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if got != expected {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(())
}

async fn pve_get_handler(
    State(st): State<Arc<Mutex<PveStubState>>>,
    headers: HeaderMap,
    Path(rest): Path<String>,
    Query(params): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    if let Err(code) = check_pve_auth(&headers, &st) {
        return (code, "Unauthorized").into_response();
    }
    {
        let mut g = st.lock().unwrap();
        if !body.is_empty() {
            g.get_requests_had_empty_body = false;
        }
        g.observed_queries.push(format!("{rest}?{params:?}"));
    }

    match rest.as_str() {
        "version" => Json(serde_json::json!({
            "data": {"version": "8.3.2", "release": "8.3"}
        }))
        .into_response(),
        "cluster/status" => Json(serde_json::json!({
            "data": [{"type": "cluster", "name": "lab-cluster", "quorate": 1}]
        }))
        .into_response(),
        "nodes" => Json(serde_json::json!({
            "data": [{
                "node": "pve-01",
                "status": "online",
                "maxcpu": 16,
                "maxmem": 68719476736u64,
                "mem": 8589934592u64
            }]
        }))
        .into_response(),
        "storage" => Json(serde_json::json!({
            "data": [
                {
                    "storage": "local-zfs",
                    "type": "zfspool",
                    "content": "images,rootdir",
                    "shared": 0,
                    "nodes": "pve-01",
                    "total": 1000000000000u64,
                    "avail": 800000000000u64
                },
                {
                    "storage": "forbidden-storage",
                    "type": "dir",
                    "path": "/mnt/pve/forbidden-storage",
                    "content": "images,iso",
                    "shared": 0,
                    "nodes": "pve-01"
                }
            ]
        }))
        .into_response(),
        "nodes/pve-01/network" => {
            assert_eq!(params.get("type").map(String::as_str), Some("bridge"));
            Json(serde_json::json!({
                "data": [
                    {"iface": "vmbr0", "address": "10.0.0.10/24", "gateway": "10.0.0.1", "bridge_vlan_aware": 1, "mtu": 1500},
                    {"iface": "vmbr1", "bridge_vlan_aware": 1, "mtu": 1500}
                ]
            }))
            .into_response()
        }
        "access/permissions" => Json(serde_json::json!({
            "data": {
                "/": {
                    "VM.Allocate": 1,
                    "Datastore.AllocateSpace": 1,
                    "Sys.Audit": 1,
                    "VM.PowerMgmt": 1,
                    "SDN.Use": 1
                }
            }
        }))
        .into_response(),
        "cluster/resources" => {
            assert_eq!(params.get("type").map(String::as_str), Some("vm"));
            let mut items = vec![serde_json::json!({
                "vmid": 100,
                "node": "pve-01",
                "status": "running",
                "type": "qemu"
            })];
            let g = st.lock().unwrap();
            for &vmid in g.created_vms.keys() {
                items.push(serde_json::json!({
                    "vmid": vmid,
                    "node": "pve-01",
                    "status": "stopped",
                    "type": "qemu"
                }));
            }
            Json(serde_json::json!({ "data": items })).into_response()
        }
        "nodes/pve-01/qemu/100/config" => Json(serde_json::json!({
            "data": {"description": "existing-prod-db"}
        }))
        .into_response(),
        path if path.starts_with("nodes/pve-01/qemu/") && path.ends_with("/config") => {
            let vmid_str = path
                .trim_start_matches("nodes/pve-01/qemu/")
                .trim_end_matches("/config");
            let vmid: u32 = vmid_str.parse().unwrap_or(0);
            let desc = st
                .lock()
                .unwrap()
                .created_vms
                .get(&vmid)
                .cloned()
                .unwrap_or_default();
            Json(serde_json::json!({ "data": {"description": desc} })).into_response()
        }
        path if path.starts_with("nodes/pve-01/tasks/") && path.ends_with("/status") => {
            Json(serde_json::json!({
                "data": {"status": "stopped", "exitstatus": "OK"}
            }))
            .into_response()
        }
        other => (StatusCode::NOT_FOUND, format!("Unknown GET {other}")).into_response(),
    }
}

async fn pve_post_handler(
    State(st): State<Arc<Mutex<PveStubState>>>,
    headers: HeaderMap,
    Path(rest): Path<String>,
    body: String,
) -> Response {
    if let Err(code) = check_pve_auth(&headers, &st) {
        return (code, "Unauthorized").into_response();
    }
    let mut g = st.lock().unwrap();
    g.post_count += 1;

    if rest == "nodes/pve-01/qemu" {
        let mut vmid = 0u32;
        let mut desc = String::new();
        for (k, v) in url::form_urlencoded::parse(body.as_bytes()) {
            if k == "vmid" {
                vmid = v.parse().unwrap_or(0);
            } else if k == "description" {
                desc = v.to_string();
            }
        }
        g.created_vms.insert(vmid, desc);
        let upid = format!("UPID:pve-01:00001001:00000001:00000001:qmcreate:{vmid}:migrate@pve:");
        return Json(serde_json::json!({ "data": upid })).into_response();
    }

    if rest.ends_with("/status/start") || rest.ends_with("/status/stop") {
        let upid = "UPID:pve-01:00001002:00000002:00000002:qmpower:205:migrate@pve:";
        return Json(serde_json::json!({ "data": upid })).into_response();
    }

    (StatusCode::NOT_FOUND, format!("Unknown POST {rest}")).into_response()
}

#[tokio::test]
async fn proxmox_protocol_stub_auth_query_params_storage_guard_and_vmid_protection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let stub_state = Arc::new(Mutex::new(PveStubState {
        expected_auth: "PVEAPIToken=migrate@pve!tok=super-secret-pve-token".to_string(),
        created_vms: HashMap::new(),
        get_requests_had_empty_body: true,
        observed_queries: Vec::new(),
        post_count: 0,
    }));

    let app = Router::new()
        .route(
            "/api2/json/{*rest}",
            get(pve_get_handler).post(pve_post_handler),
        )
        .with_state(stub_state.clone());

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let vault = Arc::new(SecretVault::new());
    vault.insert(
        "pve-stub",
        StoredCredential::ProxmoxApiToken {
            token_id: "migrate@pve!tok".to_string(),
            token_secret: Zeroizing::new("super-secret-pve-token".to_string()),
        },
    );

    let storage_guard = StoragePathGuard::new(
        vec!["local-zfs".to_string()],
        vec!["forbidden-storage".to_string()],
    );

    let client = ProxmoxClient::new(
        ProxmoxConfig {
            connection_id: "pve-stub".to_string(),
            endpoint: base_url,
            allowed_hosts: vec!["127.0.0.1".to_string()],
            tls_policy: TlsPinPolicy::default(),
            storage_guard,
            allow_local_http: true,
            timeout_seconds: 15,
            task_poll_interval_ms: 10,
            task_max_polls: 10,
            shared_staging: None,
        },
        vault,
    )
    .unwrap();

    // 1. Read-Only Discovery + Permissions + Capabilities
    let nodes = client.nodes().await.unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].node_id, "pve-01");

    let storages = client.storage().await.unwrap();
    assert_eq!(storages.len(), 2);

    let nets = client.networks().await.unwrap();
    assert_eq!(nets.len(), 2);
    assert!(nets.iter().any(|n| n.bridge == "vmbr0" && n.is_management));
    assert!(nets.iter().any(|n| n.bridge == "vmbr1" && !n.is_management));

    let perms = client.permissions().await.unwrap();
    assert!(perms.can_allocate_vm && perms.can_allocate_datastore && perms.can_manage_power);

    let caps = client.capabilities().await.unwrap();
    assert_eq!(caps.pve_version.as_deref(), Some("8.3.2"));
    assert_eq!(caps.quorum_ok, Some(true));

    // Alle GET-Aufrufe hatten leeren Body und Query-Parameter!
    assert!(stub_state.lock().unwrap().get_requests_had_empty_body);

    // 2. Fremde VMID 100 wird erkannt und niemals ueberschrieben
    let vmid_100 = client.check_vmid("pve-01", 100, "job_1").await.unwrap();
    assert!(matches!(vmid_100, VmidCheckResult::Foreign { .. }));

    let foreign_err = client
        .create_stopped_vm(&CreateVmSpec {
            job_id: "job_1".to_string(),
            vm_stable_id: "vm-a".to_string(),
            node: "pve-01".to_string(),
            vmid: 100,
            name: "vm-a".to_string(),
            sockets: 1,
            cores: 2,
            memory_mb: 2048,
            cpu_model: "x86-64-v2-AES".to_string(),
            machine_type: "q35".to_string(),
            os_type: "l26".to_string(),
            bios: "ovmf".to_string(),
            efi_storage: Some("local-zfs".to_string()),
            secure_boot: false,
            tpm_storage: None,
            nics: Vec::new(),
            guest_agent: false,
            activation_dummy_disk: None,
        })
        .await
        .unwrap_err();
    assert_eq!(foreign_err.code(), MIG_TGT_VMID_FOREIGN);
    assert_eq!(stub_state.lock().unwrap().post_count, 0);

    // 3. Denylisted Storage wird LOKAL blockiert BEVOR ein POST an Proxmox geht!
    let deny_err = client
        .create_stopped_vm(&CreateVmSpec {
            job_id: "job_1".to_string(),
            vm_stable_id: "vm-b".to_string(),
            node: "pve-01".to_string(),
            vmid: 205,
            name: "vm-b".to_string(),
            sockets: 1,
            cores: 2,
            memory_mb: 2048,
            cpu_model: "x86-64-v2-AES".to_string(),
            machine_type: "q35".to_string(),
            os_type: "l26".to_string(),
            bios: "ovmf".to_string(),
            efi_storage: Some("forbidden-storage".to_string()),
            secure_boot: false,
            tpm_storage: None,
            nics: Vec::new(),
            guest_agent: false,
            activation_dummy_disk: None,
        })
        .await
        .unwrap_err();
    assert_eq!(deny_err.code(), MIG_STOR_GUARD_DENYLISTED);
    assert_eq!(stub_state.lock().unwrap().post_count, 0);

    // 4. Freie VMID 205 mit erlaubtem Storage erfolgreich anlegen + Ownership verifizieren
    let upid = client
        .create_stopped_vm(&CreateVmSpec {
            job_id: "job_1".to_string(),
            vm_stable_id: "vm-b".to_string(),
            node: "pve-01".to_string(),
            vmid: 205,
            name: "vm-b".to_string(),
            sockets: 1,
            cores: 2,
            memory_mb: 2048,
            cpu_model: "x86-64-v2-AES".to_string(),
            machine_type: "q35".to_string(),
            os_type: "l26".to_string(),
            bios: "ovmf".to_string(),
            efi_storage: Some("local-zfs".to_string()),
            secure_boot: false,
            tpm_storage: None,
            nics: vec![TargetNicSpec {
                index: 0,
                model: TargetNicModel::Virtio,
                bridge: "vmbr1".to_string(),
                vlan_id: Some(20),
                mac_address: Some("00:50:56:aa:bb:cc".to_string()),
                link_down: true,
            }],
            guest_agent: false,
            activation_dummy_disk: None,
        })
        .await
        .unwrap();
    assert!(upid.contains("qmcreate:205"));
    assert_eq!(stub_state.lock().unwrap().post_count, 1);

    let owned = client.check_vmid("pve-01", 205, "job_1").await.unwrap();
    assert!(matches!(owned, VmidCheckResult::OwnedByJob { .. }));

    // Boot & Stop
    let boot_upid = client.boot("pve-01", 205).await.unwrap();
    assert!(boot_upid.contains("qmpower"));
    let stop_upid = client.stop("pve-01", 205).await.unwrap();
    assert!(stop_upid.contains("qmpower"));
}

// ============================================================================
// Multi-Version Tests: Proxmox VE 6.1/6.2 (Ticket/CSRF, Legacy Parameters, Shared Staging)
//                      & Proxmox VE 7.4 (Ticket/CSRF, kvm64, content=iso Staging + Cleanup)
// ============================================================================

async fn spawn_stub_server(app: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn proxmox_v6_legacy_ticket_auth_params_and_shared_staging() {
    use migrate_core::models::{DiskFormat, TargetDiskBus};
    use migrate_runner::providers::proxmox::SharedStagingConfig;
    use migrate_runner::providers::traits::{AttachDiskSpec, ImportDiskSpec};

    #[derive(Default)]
    struct Pve6State {
        ticket_calls: usize,
        last_create_body: String,
        last_attach_body: String,
        saw_csrf_on_write: bool,
    }

    let st = Arc::new(Mutex::new(Pve6State::default()));
    let app = Router::new()
        .route(
            "/api2/json/access/ticket",
            post({
                let st = st.clone();
                move || {
                    let st = st.clone();
                    async move {
                        st.lock().unwrap().ticket_calls += 1;
                        Json(serde_json::json!({
                            "data": {
                                "ticket": "PVE:root@pam:61000000::stub",
                                "CSRFPreventionToken": "CSRF-PVE6-TOKEN"
                            }
                        }))
                    }
                }
            }),
        )
        .route(
            "/api2/json/version",
            get(|| async {
                Json(serde_json::json!({ "data": { "version": "6.1-8", "release": "6.1" } }))
            }),
        )
        .route(
            "/api2/json/access/permissions",
            get(|| async { (StatusCode::NOT_FOUND, "not implemented in PVE 6.1") }),
        )
        .route(
            "/api2/json/nodes",
            get(|| async {
                Json(serde_json::json!({
                    "data": [{"node": "pve6", "status": "online", "maxcpu": 8, "maxmem": 16_000_000_000u64, "mem": 2_000_000_000u64}]
                }))
            }),
        )
        .route(
            "/api2/json/storage",
            get(|| async {
                Json(serde_json::json!({
                    "data": [{"storage": "nfs-share", "type": "nfs", "shared": 1, "content": "images,iso", "path": "/mnt/pve/nfs-share"}]
                }))
            }),
        )
        .route(
            "/api2/json/cluster/resources",
            get(|| async { Json(serde_json::json!({ "data": [] })) }),
        )
        .route(
            "/api2/json/nodes/pve6/qemu",
            post({
                let st = st.clone();
                move |headers: HeaderMap, body: String| {
                    let st = st.clone();
                    async move {
                        let cookie_ok = headers
                            .get("cookie")
                            .and_then(|v| v.to_str().ok())
                            .map(|c| c.contains("PVEAuthCookie=PVE:root@pam:61000000::stub"))
                            .unwrap_or(false);
                        let csrf_ok = headers
                            .get("csrfpreventiontoken")
                            .and_then(|v| v.to_str().ok())
                            == Some("CSRF-PVE6-TOKEN");
                        if !cookie_ok || !csrf_ok {
                            return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"data": null})));
                        }
                        let mut g = st.lock().unwrap();
                        g.saw_csrf_on_write = true;
                        g.last_create_body = body;
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({ "data": "UPID:pve6:sync:qmcreate:301" })),
                        )
                    }
                }
            }),
        )
        .route(
            "/api2/json/nodes/pve6/qemu/301/config",
            axum::routing::put({
                let st = st.clone();
                move |headers: HeaderMap, body: String| {
                    let st = st.clone();
                    async move {
                        let csrf_ok = headers
                            .get("csrfpreventiontoken")
                            .and_then(|v| v.to_str().ok())
                            == Some("CSRF-PVE6-TOKEN");
                        if !csrf_ok {
                            return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"data": null})));
                        }
                        st.lock().unwrap().last_attach_body = body;
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({ "data": "UPID:pve6:sync:attach:301" })),
                        )
                    }
                }
            }),
        );

    let (base_url, _handle) = spawn_stub_server(app).await;
    let vault = Arc::new(SecretVault::new());
    vault.insert(
        "pve6-stub",
        StoredCredential::ProxmoxPassword {
            username: "root@pam".to_string(),
            password: Zeroizing::new("secret-pve6-pw".to_string()),
        },
    );

    let tmp = tempfile::tempdir().unwrap();
    let shared_dir = tmp.path().join("nfs-share");
    let src_disk = tmp.path().join("disk0.qcow2");
    std::fs::write(&src_disk, b"QFI\xfbDUMMY-QCOW2-PVE6").unwrap();

    let client = ProxmoxClient::new(
        ProxmoxConfig {
            connection_id: "pve6-stub".to_string(),
            endpoint: base_url,
            allowed_hosts: vec!["127.0.0.1".to_string()],
            tls_policy: TlsPinPolicy::default(),
            storage_guard: StoragePathGuard::new(vec!["nfs-share".to_string()], Vec::new()),
            allow_local_http: true,
            timeout_seconds: 15,
            task_poll_interval_ms: 10,
            task_max_polls: 10,
            shared_staging: Some(SharedStagingConfig {
                local_dir: shared_dir.clone(),
                pve_path: "/mnt/pve/nfs-share".to_string(),
                storage_id: Some("nfs-share".to_string()),
            }),
        },
        vault,
    )
    .unwrap();

    // PVE 6.1: permissions() faellt sauber auf /nodes zurueck statt an 404 zu scheitern
    let perms = client.permissions().await.unwrap();
    assert!(perms.can_allocate_vm);
    assert_eq!(st.lock().unwrap().ticket_calls, 1);

    // create_stopped_vm passt CPU (kvm64), OS (win10), EFI (size=128K), kein tags, kein tpmstate0 an!
    client
        .create_stopped_vm(&CreateVmSpec {
            job_id: "job_pve6".to_string(),
            vm_stable_id: "vm-win".to_string(),
            node: "pve6".to_string(),
            vmid: 301,
            name: "vm-win".to_string(),
            sockets: 1,
            cores: 2,
            memory_mb: 2048,
            cpu_model: "x86-64-v2-AES".to_string(),
            machine_type: "q35".to_string(),
            os_type: "win11".to_string(),
            bios: "ovmf".to_string(),
            efi_storage: Some("nfs-share".to_string()),
            secure_boot: true,
            tpm_storage: Some("nfs-share".to_string()),
            nics: Vec::new(),
            guest_agent: false,
            activation_dummy_disk: None,
        })
        .await
        .unwrap();

    {
        let g = st.lock().unwrap();
        assert!(g.saw_csrf_on_write);
        assert!(
            g.last_create_body.contains("cpu=kvm64"),
            "{}",
            g.last_create_body
        );
        assert!(
            g.last_create_body.contains("ostype=win10"),
            "{}",
            g.last_create_body
        );
        assert!(
            g.last_create_body.contains("size%3D128K"),
            "{}",
            g.last_create_body
        );
        assert!(
            !g.last_create_body.contains("tags="),
            "{}",
            g.last_create_body
        );
        assert!(
            !g.last_create_body.contains("tpmstate0="),
            "{}",
            g.last_create_body
        );
    }

    // Tier 2 PVE 6.x Direktablage + Legacy Boot (`boot=c&bootdisk=scsi0`)
    let imported = client
        .import_disk(&ImportDiskSpec {
            node: "pve6".to_string(),
            vmid: 301,
            device_key: "scsi0:0".to_string(),
            source_file: src_disk,
            target_storage_id: "nfs-share".to_string(),
            target_mount_path: Some(shared_dir.clone()),
            format: DiskFormat::Qcow2,
            expected_sha256: "00".repeat(32),
        })
        .await
        .unwrap();
    assert_eq!(
        imported.volume_id,
        "nfs-share:301/vm-301-disk-scsi0-0.qcow2"
    );
    assert!(shared_dir
        .join("images/301/vm-301-disk-scsi0-0.qcow2")
        .is_file());

    client
        .attach_disk(&AttachDiskSpec {
            node: "pve6".to_string(),
            vmid: 301,
            bus: TargetDiskBus::Scsi,
            slot: 0,
            volume_id: imported.volume_id,
            bootable: true,
        })
        .await
        .unwrap();
    let attach_body = st.lock().unwrap().last_attach_body.clone();
    assert!(attach_body.contains("boot=c"), "{attach_body}");
    assert!(attach_body.contains("bootdisk=scsi0"), "{attach_body}");
}

#[tokio::test]
async fn proxmox_v74_iso_staging_import_and_cleanup() {
    use migrate_core::models::{DiskFormat, TargetDiskBus};
    use migrate_runner::providers::traits::{AttachDiskSpec, ImportDiskSpec};

    #[derive(Default)]
    struct Pve7State {
        uploaded_iso: bool,
        attach_import_from: String,
        deleted_volid: String,
        last_create_body: String,
    }

    let st = Arc::new(Mutex::new(Pve7State::default()));
    let app = Router::new()
        .route(
            "/api2/json/access/ticket",
            post(|| async {
                Json(serde_json::json!({
                    "data": { "ticket": "PVE:root@pam:74000000::stub", "CSRFPreventionToken": "CSRF-PVE74" }
                }))
            }),
        )
        .route(
            "/api2/json/version",
            get(|| async {
                Json(serde_json::json!({ "data": { "version": "7.4-17", "release": "7.4" } }))
            }),
        )
        .route(
            "/api2/json/storage",
            get(|| async {
                Json(serde_json::json!({
                    "data": [
                        {"storage": "local", "type": "dir", "shared": 0, "content": "iso,vztmpl,backup", "path": "/var/lib/vz"},
                        {"storage": "local-lvm", "type": "lvmthin", "shared": 0, "content": "images,rootdir"}
                    ]
                }))
            }),
        )
        .route(
            "/api2/json/cluster/resources",
            get(|| async { Json(serde_json::json!({ "data": [] })) }),
        )
        .route(
            "/api2/json/nodes/pve74/qemu",
            post({
                let st = st.clone();
                move |body: String| {
                    let st = st.clone();
                    async move {
                        st.lock().unwrap().last_create_body = body;
                        Json(serde_json::json!({ "data": "UPID:pve74:sync:qmcreate:701" }))
                    }
                }
            }),
        )
        .route(
            "/api2/json/nodes/pve74/storage/local/upload",
            post({
                let st = st.clone();
                move |_body: axum::body::Bytes| {
                    let st = st.clone();
                    async move {
                        st.lock().unwrap().uploaded_iso = true;
                        Json(serde_json::json!({ "data": "UPID:pve74:sync:upload:iso" }))
                    }
                }
            }),
        )
        .route(
            "/api2/json/nodes/pve74/qemu/701/config",
            post({
                let st = st.clone();
                move |body: String| {
                    let st = st.clone();
                    async move {
                        st.lock().unwrap().attach_import_from = body;
                        Json(serde_json::json!({ "data": "UPID:pve74:sync:import:701" }))
                    }
                }
            }),
        )
        .route(
            "/api2/json/nodes/pve74/storage/local/content/{volid}",
            axum::routing::delete({
                let st = st.clone();
                move |Path(volid): Path<String>| {
                    let st = st.clone();
                    async move {
                        st.lock().unwrap().deleted_volid = volid;
                        Json(serde_json::json!({ "data": null }))
                    }
                }
            }),
        );

    let (base_url, _handle) = spawn_stub_server(app).await;
    let vault = Arc::new(SecretVault::new());
    vault.insert(
        "pve74-stub",
        StoredCredential::ProxmoxPassword {
            username: "root@pam".to_string(),
            password: Zeroizing::new("secret-pve74".to_string()),
        },
    );

    let tmp = tempfile::tempdir().unwrap();
    let src_disk = tmp.path().join("disk0.raw");
    std::fs::write(&src_disk, vec![0u8; 4096]).unwrap();

    let client = ProxmoxClient::new(
        ProxmoxConfig {
            connection_id: "pve74-stub".to_string(),
            endpoint: base_url,
            allowed_hosts: vec!["127.0.0.1".to_string()],
            tls_policy: TlsPinPolicy::default(),
            storage_guard: StoragePathGuard::new(vec!["local-lvm".to_string()], Vec::new()),
            allow_local_http: true,
            timeout_seconds: 15,
            task_poll_interval_ms: 10,
            task_max_polls: 10,
            shared_staging: None,
        },
        vault,
    )
    .unwrap();

    client
        .create_stopped_vm(&CreateVmSpec {
            job_id: "job_pve74".to_string(),
            vm_stable_id: "vm-74".to_string(),
            node: "pve74".to_string(),
            vmid: 701,
            name: "vm-74".to_string(),
            sockets: 1,
            cores: 2,
            memory_mb: 1024,
            cpu_model: "x86-64-v2-AES".to_string(),
            machine_type: "q35".to_string(),
            os_type: "win11".to_string(),
            bios: "ovmf".to_string(),
            efi_storage: Some("local-lvm".to_string()),
            secure_boot: true,
            tpm_storage: Some("local-lvm".to_string()),
            nics: Vec::new(),
            guest_agent: false,
            activation_dummy_disk: None,
        })
        .await
        .unwrap();
    {
        let body = st.lock().unwrap().last_create_body.clone();
        assert!(body.contains("cpu=kvm64"), "{body}");
        assert!(body.contains("ostype=win11"), "{body}");
        assert!(body.contains("tpmstate0="), "{body}");
        assert!(body.contains("pre-enrolled-keys%3D1"), "{body}");
    }

    let imported = client
        .import_disk(&ImportDiskSpec {
            node: "pve74".to_string(),
            vmid: 701,
            device_key: "scsi0:0".to_string(),
            source_file: src_disk,
            target_storage_id: "local-lvm".to_string(),
            target_mount_path: None,
            format: DiskFormat::Raw,
            expected_sha256: "00".repeat(32),
        })
        .await
        .unwrap();
    assert!(st.lock().unwrap().uploaded_iso);
    assert!(
        imported
            .volume_id
            .contains("import-from=/var/lib/vz/template/iso/zerolog-mig-vm701-scsi0-0.img"),
        "{}",
        imported.volume_id
    );

    client
        .attach_disk(&AttachDiskSpec {
            node: "pve74".to_string(),
            vmid: 701,
            bus: TargetDiskBus::Scsi,
            slot: 0,
            volume_id: imported.volume_id,
            bootable: true,
        })
        .await
        .unwrap();

    let g = st.lock().unwrap();
    assert!(g.attach_import_from.contains("boot=order%3Dscsi0"));
    assert!(
        g.deleted_volid.contains("zerolog-mig-vm701-scsi0-0.img"),
        "temp ISO staging file must be deleted after import: {}",
        g.deleted_volid
    );
}

#[tokio::test]
async fn vmware_vcenter_dvs_controllers_templates_and_dynamic_soap_action() {
    use migrate_core::models::DiskControllerType;

    #[derive(Default)]
    struct VcState {
        soap_actions: Vec<String>,
    }

    let st = Arc::new(Mutex::new(VcState::default()));
    let app = Router::new().route(
        "/sdk",
        post({
            let st = st.clone();
            move |headers: HeaderMap, body: String| {
                let st = st.clone();
                async move {
                    let action = headers
                        .get("soapaction")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_string();
                    st.lock().unwrap().soap_actions.push(action);

                    if body.contains("<RetrieveServiceContent") {
                        return (
                            StatusCode::OK,
                            HeaderMap::new(),
                            r#"<soapenv:Envelope><soapenv:Body><RetrieveServiceContentResponse><returnval>
<rootFolder>group-d1</rootFolder>
<propertyCollector>propertyCollector</propertyCollector>
<viewManager>ViewManager</viewManager>
<sessionManager>SessionManager</sessionManager>
<about>
  <fullName>VMware vCenter Server 8.0.3 build-24022515</fullName>
  <version>8.0.3</version>
  <build>24022515</build>
  <apiVersion>8.0.3.0</apiVersion>
  <apiType>VirtualCenter</apiType>
  <instanceUuid>vc-prod-uuid-803</instanceUuid>
</about>
</returnval></RetrieveServiceContentResponse></soapenv:Body></soapenv:Envelope>"#
                                .to_string(),
                        );
                    }
                    if body.contains("<Login ") {
                        let mut h = HeaderMap::new();
                        h.insert(
                            "set-cookie",
                            HeaderValue::from_static("vmware_soap_session=\"vc-sess-1\"; Path=/"),
                        );
                        return (
                            StatusCode::OK,
                            h,
                            r#"<soapenv:Envelope><soapenv:Body><LoginResponse><returnval><key>s</key></returnval></LoginResponse></soapenv:Body></soapenv:Envelope>"#
                                .to_string(),
                        );
                    }
                    if body.contains("<CreateContainerView") && body.contains("DistributedVirtualPortgroup") {
                        return (
                            StatusCode::OK,
                            HeaderMap::new(),
                            r#"<soapenv:Envelope><soapenv:Body><CreateContainerViewResponse><returnval>dvpg-view-1</returnval></CreateContainerViewResponse></soapenv:Body></soapenv:Envelope>"#
                                .to_string(),
                        );
                    }
                    if body.contains("<CreateContainerView") {
                        return (
                            StatusCode::OK,
                            HeaderMap::new(),
                            r#"<soapenv:Envelope><soapenv:Body><CreateContainerViewResponse><returnval>vm-view-1</returnval></CreateContainerViewResponse></soapenv:Body></soapenv:Envelope>"#
                                .to_string(),
                        );
                    }
                    if body.contains("dvpg-view-1") && body.contains("<RetrievePropertiesEx") {
                        return (
                            StatusCode::OK,
                            HeaderMap::new(),
                            r#"<soapenv:Envelope><soapenv:Body><RetrievePropertiesExResponse><returnval>
<objects><obj type="DistributedVirtualPortgroup">dvportgroup-42</obj>
  <propSet><name>key</name><val>dvportgroup-42</val></propSet>
  <propSet><name>name</name><val>DVS-Prod-VLAN20</val></propSet>
</objects>
</returnval></RetrievePropertiesExResponse></soapenv:Body></soapenv:Envelope>"#
                                .to_string(),
                        );
                    }
                    if body.contains("<RetrievePropertiesEx") {
                        return (
                            StatusCode::OK,
                            HeaderMap::new(),
                            r#"<soapenv:Envelope><soapenv:Body><RetrievePropertiesExResponse><returnval>
<objects><obj type="VirtualMachine">vm-10</obj>
  <propSet><name>name</name><val>app-dvs-01</val></propSet>
  <propSet><name>config.template</name><val>false</val></propSet>
  <propSet><name>runtime.powerState</name><val>poweredOff</val></propSet>
  <propSet><name>config.firmware</name><val>efi</val></propSet>
  <propSet><name>config.bootOptions.efiSecureBootEnabled</name><val>true</val></propSet>
  <propSet><name>config.guestId</name><val>other5xLinux64Guest</val></propSet>
  <propSet><name>config.hardware.memoryMB</name><val>4096</val></propSet>
  <propSet><name>config.hardware.numCPU</name><val>4</val></propSet>
  <propSet><name>config.hardware.device</name><val>
    <VirtualDevice xsi:type="ParaVirtualSCSIController"><key>1000</key><busNumber>0</busNumber></VirtualDevice>
    <VirtualDevice xsi:type="VirtualNVMEController"><key>31000</key><busNumber>1</busNumber></VirtualDevice>
    <VirtualDevice xsi:type="VirtualDisk"><key>2000</key><controllerKey>1000</controllerKey><unitNumber>0</unitNumber><capacityInBytes>10737418240</capacityInBytes><backing xsi:type="VirtualDiskFlatVer2BackingInfo"><fileName>[vsanDatastore] app/disk0.vmdk</fileName><thinProvisioned>true</thinProvisioned></backing></VirtualDevice>
    <VirtualDevice xsi:type="VirtualDisk"><key>2001</key><controllerKey>31000</controllerKey><unitNumber>0</unitNumber><capacityInBytes>5368709120</capacityInBytes><backing xsi:type="VirtualDiskFlatVer2BackingInfo"><fileName>[vsanDatastore] app/disk1.vmdk</fileName></backing></VirtualDevice>
    <VirtualDevice xsi:type="VirtualVmxnet3"><key>4000</key><macAddress>00:50:56:11:22:33</macAddress><backing xsi:type="VirtualEthernetCardDistributedVirtualPortBackingInfo"><port><portgroupKey>dvportgroup-42</portgroupKey></port></backing><connectable><connected>true</connected></connectable></VirtualDevice>
    <VirtualDevice xsi:type="VirtualTPM"><key>12000</key></VirtualDevice>
  </val></propSet>
</objects>
<objects><obj type="VirtualMachine">vm-99-tpl</obj>
  <propSet><name>name</name><val>ubuntu-template</val></propSet>
  <propSet><name>config.template</name><val>true</val></propSet>
  <propSet><name>runtime.powerState</name><val>poweredOff</val></propSet>
</objects>
</returnval></RetrievePropertiesExResponse></soapenv:Body></soapenv:Envelope>"#
                                .to_string(),
                        );
                    }
                    (
                        StatusCode::OK,
                        HeaderMap::new(),
                        r#"<soapenv:Envelope><soapenv:Body><DestroyViewResponse/></soapenv:Body></soapenv:Envelope>"#
                            .to_string(),
                    )
                }
            }
        }),
    );

    let (base_url, _handle) = spawn_stub_server(app).await;
    let vault = Arc::new(SecretVault::new());
    vault.insert(
        "vc-stub",
        StoredCredential::VmwareBasic {
            username: "administrator@vsphere.local".to_string(),
            password: Zeroizing::new("secret".to_string()),
        },
    );

    let client = VmwareClient::new(
        VmwareConfig {
            connection_id: "vc-stub".to_string(),
            endpoint: base_url,
            provider_type: SourceProviderType::VmwareEsxi,
            allowed_hosts: vec!["127.0.0.1".to_string()],
            tls_policy: TlsPinPolicy::default(),
            allow_local_http: true,
            timeout_seconds: 15,
        },
        vault,
    )
    .unwrap();

    client.connect().await.unwrap();
    let caps = client.capabilities().await.unwrap();
    assert_eq!(caps.provider_type, SourceProviderType::VmwareVcenter);
    assert_eq!(caps.version.as_deref(), Some("8.0.3"));

    let vms = client.inventory().await.unwrap();
    // Template `vm-99-tpl` wurde sauber uebersprungen!
    assert_eq!(vms.len(), 1);
    let vm = &vms[0];
    assert_eq!(vm.name, "app-dvs-01");
    assert_eq!(vm.secure_boot, Some(true));
    assert_eq!(vm.tpm_present, Some(true));
    assert_eq!(
        vm.guest_os_family,
        migrate_core::models::GuestOsFamily::Linux
    );
    assert_eq!(vm.disks.len(), 2);
    assert_eq!(vm.disks[0].controller_type, DiskControllerType::ScsiPvscsi);
    assert_eq!(vm.disks[1].controller_type, DiskControllerType::Nvme);
    assert_eq!(vm.nics.len(), 1);
    assert_eq!(vm.nics[0].network_id.as_deref(), Some("dvportgroup-42"));
    assert_eq!(vm.nics[0].network_name.as_deref(), Some("DVS-Prod-VLAN20"));

    let actions = st.lock().unwrap().soap_actions.clone();
    assert_eq!(actions[0], "\"urn:vim25/4.1\"");
    assert!(actions.iter().skip(1).all(|a| a == "\"urn:vim25/8.0.3.0\""));
}
