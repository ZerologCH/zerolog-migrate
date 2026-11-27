use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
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
    client.finish(&lease).await.unwrap();
    assert_eq!(stub_state.lock().unwrap().heartbeats.len(), 1);
    assert_eq!(stub_state.lock().unwrap().completed_leases.len(), 1);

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
                    "VM.PowerMgmt": 1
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
            nics: Vec::new(),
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
            nics: Vec::new(),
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
            nics: vec![TargetNicSpec {
                index: 0,
                model: TargetNicModel::Virtio,
                bridge: "vmbr1".to_string(),
                vlan_id: Some(20),
                mac_address: Some("00:50:56:aa:bb:cc".to_string()),
                link_down: true,
            }],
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
