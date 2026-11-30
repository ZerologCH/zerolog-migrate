//! PVE-REST-Stub-Tests fuer Cluster-Status, Placement-Inventar, HA-Apply/Verify und
//! Lock-Retry (PVE 8: HA-Gruppen, PVE 9: HA-Rules).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Json, Router};
use migrate_core::cluster::{
    HaAffinity, HaGroupSpec, HaResourceSpec, HaRuleSpec, HaRuleType, HaTranslation,
    HaTranslationMode, PveHaState,
};
use migrate_runner::providers::proxmox::{
    ProxmoxClient, ProxmoxConfig, MIG_HA_CONFLICT, MIG_HA_VERSION_MISMATCH, MIG_TGT_NO_QUORUM,
};
use migrate_runner::providers::traits::{
    CreateVmSpec, HaApplyOutcome, TargetClusterHa, TargetInventory, TargetProvisioning,
};
use migrate_runner::security::{SecretVault, StoragePathGuard, StoredCredential, TlsPinPolicy};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

// ============================================================================
// Zustandsbehafteter PVE-Stub
// ============================================================================

#[derive(Default)]
struct PveState {
    version: String,
    cluster_status: Value,
    nodes: Value,
    storage_cfg: Value,
    /// `(node, storage)` -> Status-Objekt
    storage_status: HashMap<(String, String), Value>,
    permissions: Value,
    ha_resources: Vec<Value>,
    ha_groups: Vec<Value>,
    ha_rules: Vec<Value>,
    /// Anzahl GETs auf status/current, bevor Dienste ihren Zielzustand melden.
    status_delay_polls: u32,
    status_polls: u32,
    /// Dienste melden nie den Zielzustand (Timeout-Test).
    status_stuck: bool,
    /// Lock-Fehler fuer `POST nodes/pve1/qemu` (Anzahl verbleibender Fehlschlaege).
    lock_failures_left: u32,
    /// Nicht-Lock-500 fuer `POST nodes/pve1/qemu`.
    hard_failure: bool,
    /// Alle Requests: `METHOD path`.
    requests: Vec<String>,
    /// Schreibende Requests: `(METHOD, path, form)`.
    writes: Vec<WriteRecord>,
}

/// `(METHOD, path, form)`
type WriteRecord = (String, String, Vec<(String, String)>);

type Shared = Arc<Mutex<PveState>>;

fn data(v: Value) -> Response {
    Json(json!({ "data": v })).into_response()
}

fn err(code: StatusCode, msg: &str) -> Response {
    (code, msg.to_string()).into_response()
}

fn form_map(form: &[(String, String)]) -> HashMap<String, String> {
    form.iter().cloned().collect()
}

fn num_or_str(v: &str) -> Value {
    v.parse::<u64>().map(Value::from).unwrap_or(json!(v))
}

async fn pve_handler(
    State(st): State<Shared>,
    method: Method,
    Path(rest): Path<String>,
    body: String,
) -> Response {
    let form: Vec<(String, String)> = url::form_urlencoded::parse(body.as_bytes())
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let mut g = st.lock().unwrap();
    g.requests.push(format!("{method} {rest}"));
    if method != Method::GET {
        g.writes
            .push((method.to_string(), rest.clone(), form.clone()));
    }
    let f = form_map(&form);
    let major: u32 = g
        .version
        .split('.')
        .next()
        .and_then(|m| m.parse().ok())
        .unwrap_or(8);

    match (method.as_str(), rest.as_str()) {
        ("GET", "version") => data(json!({"version": g.version, "release": g.version})),
        ("GET", "cluster/status") => data(g.cluster_status.clone()),
        ("GET", "nodes") => data(g.nodes.clone()),
        ("GET", "storage") => data(g.storage_cfg.clone()),
        ("GET", "access/permissions") => data(g.permissions.clone()),
        ("GET", "cluster/resources") => data(json!([])),
        ("GET", p)
            if p.starts_with("nodes/") && p.ends_with("/status") && p.contains("/storage/") =>
        {
            let parts: Vec<&str> = p.split('/').collect();
            let key = (parts[1].to_string(), parts[3].to_string());
            match g.storage_status.get(&key) {
                Some(v) => data(v.clone()),
                None => err(StatusCode::INTERNAL_SERVER_ERROR, "storage not available"),
            }
        }
        ("GET", p) if p.contains("/tasks/") => {
            data(json!({"status": "stopped", "exitstatus": "OK"}))
        }
        ("GET", "cluster/ha/resources") => data(Value::Array(g.ha_resources.clone())),
        ("GET", "cluster/ha/groups") => {
            if major >= 9 {
                err(
                    StatusCode::BAD_REQUEST,
                    "ha groups have been migrated to rules",
                )
            } else {
                data(Value::Array(g.ha_groups.clone()))
            }
        }
        ("GET", "cluster/ha/rules") => {
            if major < 9 {
                err(
                    StatusCode::NOT_IMPLEMENTED,
                    "Method 'GET /cluster/ha/rules' not implemented",
                )
            } else {
                data(Value::Array(g.ha_rules.clone()))
            }
        }
        ("GET", "cluster/ha/status/current") => {
            g.status_polls += 1;
            let ready = !g.status_stuck && g.status_polls > g.status_delay_polls;
            let mut out = vec![
                json!({"id": "quorum", "type": "quorum", "status": "OK", "node": "pve1", "quorate": 1}),
                json!({"id": "master", "type": "master", "node": "pve1", "status": "pve1 (active)"}),
            ];
            for r in &g.ha_resources {
                let sid = r["sid"].as_str().unwrap_or_default();
                let want = r["state"].as_str().unwrap_or("started");
                let state = if ready {
                    want.to_string()
                } else {
                    format!("request_{}", want.trim_end_matches("ed"))
                };
                out.push(json!({
                    "id": format!("service:{sid}"), "type": "service", "sid": sid,
                    "node": "pve1", "state": state, "crm_state": state,
                    "request_state": want, "status": format!("{sid} (pve1, {state})")
                }));
            }
            data(Value::Array(out))
        }
        ("POST", "cluster/ha/resources") => {
            let mut obj = json!({"sid": f["sid"], "type": "vm", "state": f["state"],
                "max_restart": num_or_str(&f["max_restart"]), "max_relocate": num_or_str(&f["max_relocate"]),
                "comment": f.get("comment").cloned().unwrap_or_default(), "digest": "d"});
            if let Some(gr) = f.get("group") {
                obj["group"] = json!(gr);
            }
            g.ha_resources.push(obj);
            data(Value::Null)
        }
        ("PUT", p) if p.starts_with("cluster/ha/resources/") => {
            let sid = p.trim_start_matches("cluster/ha/resources/").to_string();
            if let Some(r) = g.ha_resources.iter_mut().find(|r| r["sid"] == sid.as_str()) {
                for (k, v) in &f {
                    if k == "delete" {
                        r.as_object_mut().unwrap().remove(v);
                    } else {
                        r[k] = num_or_str(v);
                        if k == "comment" || k == "state" || k == "group" {
                            r[k] = json!(v);
                        }
                    }
                }
            }
            data(Value::Null)
        }
        ("POST", "cluster/ha/groups") => {
            g.ha_groups.push(json!({"group": f["group"], "type": "group", "nodes": f["nodes"],
                "restricted": num_or_str(&f["restricted"]), "nofailback": num_or_str(&f["nofailback"]),
                "comment": f.get("comment").cloned().unwrap_or_default(), "digest": "d"}));
            data(Value::Null)
        }
        ("POST", "cluster/ha/rules") => {
            let mut obj = json!({"rule": f["rule"], "type": f["type"], "resources": f["resources"],
                "comment": f.get("comment").cloned().unwrap_or_default(), "digest": "d", "order": 1});
            for k in ["nodes", "affinity"] {
                if let Some(v) = f.get(k) {
                    obj[k] = json!(v);
                }
            }
            if let Some(v) = f.get("strict") {
                obj["strict"] = num_or_str(v);
            }
            g.ha_rules.push(obj);
            data(Value::Null)
        }
        ("POST", "nodes/pve1/qemu") => {
            if g.hard_failure {
                return err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "unable to create VM 105 - storage full",
                );
            }
            if g.lock_failures_left > 0 {
                g.lock_failures_left -= 1;
                return err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "can't lock file '/var/lock/qemu-server/lock-105.conf' - got timeout",
                );
            }
            data(json!(
                "UPID:pve1:00001001:00000001:00000001:qmcreate:105:root@pam:"
            ))
        }
        (m, other) => err(StatusCode::NOT_FOUND, &format!("Unknown {m} {other}")),
    }
}

async fn spawn(state: Shared) -> String {
    let app = Router::new()
        .route("/api2/json/{*rest}", any(pve_handler))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn client(base: &str) -> ProxmoxClient {
    let vault = Arc::new(SecretVault::new());
    vault.insert(
        "pve",
        StoredCredential::ProxmoxApiToken {
            token_id: "migrate@pve!ha".into(),
            token_secret: Zeroizing::new("stub-secret".into()),
        },
    );
    ProxmoxClient::new(
        ProxmoxConfig {
            connection_id: "pve".into(),
            endpoint: base.to_string(),
            allowed_hosts: vec!["127.0.0.1".into()],
            tls_policy: TlsPinPolicy::default(),
            storage_guard: StoragePathGuard::new(vec!["local-lvm".into()], Vec::new()),
            allow_local_http: true,
            timeout_seconds: 15,
            task_poll_interval_ms: 10,
            task_max_polls: 10,
            shared_staging: None,
        },
        vault,
    )
    .unwrap()
}

fn three_node_status(quorate: bool, online: [bool; 3]) -> Value {
    let mut v = vec![
        json!({"type": "cluster", "id": "cluster", "name": "lab", "quorate": u8::from(quorate), "nodes": 3, "version": 3}),
    ];
    for (i, on) in online.iter().enumerate() {
        v.push(json!({"type": "node", "id": format!("node/pve{}", i + 1), "name": format!("pve{}", i + 1),
            "nodeid": i + 1, "online": u8::from(*on), "local": u8::from(i == 0), "ip": format!("10.0.0.{}", i + 1), "level": ""}));
    }
    Value::Array(v)
}

fn base_state(version: &str) -> PveState {
    PveState {
        version: version.into(),
        cluster_status: three_node_status(true, [true, true, true]),
        nodes: json!([
            {"node": "pve1", "status": "online", "maxmem": 68_719_476_736u64, "maxcpu": 32, "mem": 1},
            {"node": "pve2", "status": "online", "maxmem": 68_719_476_736u64, "maxcpu": 32, "mem": 1},
            {"node": "pve3", "status": "offline"}
        ]),
        permissions: json!({"/": {"Sys.Audit": 1, "Sys.Console": 1, "VM.Allocate": 1}}),
        ..PveState::default()
    }
}

fn resource(sid: &str, vm: &str, group: Option<&str>) -> HaResourceSpec {
    HaResourceSpec {
        sid: sid.into(),
        vm_stable_id: vm.into(),
        state: PveHaState::Started,
        group: group.map(String::from),
        max_restart: 1,
        max_relocate: 1,
        comment: format!("zerolog-migrate vm={vm}"),
    }
}

fn translation_pve8() -> HaTranslation {
    HaTranslation {
        pve_major: 8,
        mode: HaTranslationMode::Groups,
        resources: vec![
            resource("vm:101", "vc:vm-101", Some("zlm-sql-pin")),
            resource("vm:102", "vc:vm-102", None),
        ],
        groups: vec![HaGroupSpec {
            group: "zlm-sql-pin".into(),
            nodes: vec![("pve1".into(), 2), ("pve2".into(), 1)],
            restricted: true,
            nofailback: false,
            comment: "zerolog-migrate rule=drs-sql".into(),
        }],
        rules: Vec::new(),
        commands: Vec::new(),
        diagnostics: Vec::new(),
    }
}

fn translation_pve9() -> HaTranslation {
    HaTranslation {
        pve_major: 9,
        mode: HaTranslationMode::NativeRules,
        resources: vec![
            resource("vm:101", "vc:vm-101", None),
            resource("vm:102", "vc:vm-102", None),
        ],
        groups: Vec::new(),
        rules: vec![
            HaRuleSpec {
                rule: "zlm-dc-separation".into(),
                rule_type: HaRuleType::ResourceAffinity,
                resources: vec!["vm:101".into(), "vm:102".into()],
                nodes: Vec::new(),
                strict: false,
                affinity: Some(HaAffinity::Negative),
                comment: "zerolog-migrate rule=drs-dc".into(),
                source_rule_id: "drs-dc".into(),
            },
            HaRuleSpec {
                rule: "zlm-sql-pin".into(),
                rule_type: HaRuleType::NodeAffinity,
                resources: vec!["vm:101".into()],
                nodes: vec![("pve1".into(), 1), ("pve2".into(), 0)],
                strict: true,
                affinity: None,
                comment: "zerolog-migrate rule=drs-sql".into(),
                source_rule_id: "drs-sql".into(),
            },
        ],
        commands: Vec::new(),
        diagnostics: Vec::new(),
    }
}

fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
    items
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn create_spec(vmid: u32) -> CreateVmSpec {
    CreateVmSpec {
        node: "pve1".into(),
        vmid,
        name: "vm-a".into(),
        job_id: "job_1".into(),
        vm_stable_id: "vm-a".into(),
        sockets: 1,
        cores: 2,
        memory_mb: 2048,
        cpu_model: "x86-64-v2-AES".into(),
        machine_type: "q35".into(),
        os_type: "l26".into(),
        bios: "seabios".into(),
        efi_storage: None,
        secure_boot: false,
        tpm_storage: None,
        nics: Vec::new(),
        guest_agent: false,
        activation_dummy_disk: None,
    }
}

// ============================================================================
// Tests
// ============================================================================

#[tokio::test]
async fn cluster_status_quorate_standalone_and_quorum_loss_blocks_writes() {
    let st: Shared = Arc::new(Mutex::new(base_state("9.0.3")));
    let base = spawn(st.clone()).await;
    let c = client(&base);

    let status = c.cluster_status().await.unwrap();
    assert_eq!(status.cluster_name.as_deref(), Some("lab"));
    assert!(status.quorate);
    assert_eq!(status.node_count, 3);
    assert_eq!(status.nodes.len(), 3);
    assert!(status.nodes[0].local && status.nodes[0].online);
    assert_eq!(status.nodes[2].ip.as_deref(), Some("10.0.0.3"));
    assert!(status.quorum_blocker().is_none());
    assert_eq!(c.capabilities().await.unwrap().quorum_ok, Some(true));

    // Standalone: kein type=cluster -> quorate, kein Clustername.
    st.lock().unwrap().cluster_status =
        json!([{"type": "node", "name": "pve1", "online": 1, "local": 1, "nodeid": 0}]);
    let standalone = c.cluster_status().await.unwrap();
    assert!(standalone.quorate);
    assert_eq!(standalone.cluster_name, None);
    assert_eq!(c.capabilities().await.unwrap().quorum_ok, Some(true));

    // Quorum-Verlust (1/3 online): Blocker vor jeder Schreiboperation.
    st.lock().unwrap().cluster_status = three_node_status(false, [true, false, false]);
    let lost = c.cluster_status().await.unwrap();
    assert!(!lost.quorate);
    assert!(lost.quorum_blocker().unwrap().contains("1/3"));
    assert_eq!(c.capabilities().await.unwrap().quorum_ok, Some(false));

    let err = c.create_stopped_vm(&create_spec(105)).await.unwrap_err();
    assert_eq!(err.code(), MIG_TGT_NO_QUORUM);
    let err = c.apply_ha(&translation_pve9()).await.unwrap_err();
    assert_eq!(err.code(), MIG_TGT_NO_QUORUM);
    assert!(
        st.lock().unwrap().writes.is_empty(),
        "ohne Quorum darf kein Schreibzugriff erfolgen"
    );
}

#[tokio::test]
async fn placement_nodes_three_node_cluster_with_local_and_shared_storage() {
    let mut s = base_state("8.4.1");
    s.storage_cfg = json!([
        {"storage": "local-lvm", "type": "lvmthin", "content": "images,rootdir"},
        {"storage": "ceph-vm", "type": "rbd", "content": "images", "shared": 1},
        {"storage": "nfs-iso", "type": "nfs", "content": "iso", "shared": 1, "nodes": "pve1"}
    ]);
    let gib = 1024u64 * 1024 * 1024;
    for n in ["pve1", "pve2"] {
        s.storage_status.insert(
            (n.into(), "local-lvm".into()),
            json!({"total": 1000 * gib, "avail": 600 * gib, "used": 400 * gib, "active": 1, "shared": 0}),
        );
        s.storage_status.insert(
            (n.into(), "ceph-vm".into()),
            json!({"total": 9000 * gib, "avail": 4096 * gib, "active": 1, "shared": 1}),
        );
    }
    let st: Shared = Arc::new(Mutex::new(s));
    let base = spawn(st.clone()).await;
    let c = client(&base);

    let inv = c
        .placement_nodes(&["local-lvm".into(), "ceph-vm".into()])
        .await
        .unwrap();
    assert_eq!(inv.nodes.len(), 3);
    let n1 = &inv.nodes[0];
    assert_eq!(n1.name, "pve1");
    assert_eq!(n1.ram_mb, 65_536);
    assert_eq!(n1.vcpu, 32);
    assert!(n1.online);
    assert_eq!(n1.storage_gb, 600, "nur lokale Storages zaehlen pro Node");
    let n3 = &inv.nodes[2];
    assert_eq!(n3.name, "pve3");
    assert!(!n3.online);
    assert_eq!((n3.ram_mb, n3.vcpu, n3.storage_gb), (0, 0, 0));
    assert_eq!(
        inv.shared_storage_gb, 4096,
        "Shared-Storage nur einmal zaehlen"
    );
    assert!(inv
        .storages
        .iter()
        .any(|s| s.storage_id == "ceph-vm" && s.shared && s.active));
    assert!(inv.storages.iter().any(|s| s.node == "pve3" && !s.active));
    // Offline-Node wird nicht nach Storage-Status gefragt.
    assert!(!st
        .lock()
        .unwrap()
        .requests
        .iter()
        .any(|r| r.contains("nodes/pve3/storage")));

    let cfg = inv.suggested_cluster_placement();
    assert_eq!(cfg.shared_storage_gb, 4096);
    assert_eq!(cfg.nodes.len(), 3);
}

#[tokio::test]
async fn apply_ha_pve8_groups_then_resources_exact_payloads_and_idempotent() {
    let st: Shared = Arc::new(Mutex::new(base_state("8.4.1")));
    let base = spawn(st.clone()).await;
    let c = client(&base);
    let t = translation_pve8();

    let preflight = c.ha_write_preflight().await.unwrap();
    assert!(preflight.ok);

    let report = c.apply_ha(&t).await.unwrap();
    assert!(!report.dry_run);
    assert_eq!(report.created.len(), 3);
    assert!(report.conflicts.is_empty());

    {
        let g = st.lock().unwrap();
        assert_eq!(g.writes.len(), 3);
        assert_eq!(g.writes[0].0, "POST");
        assert_eq!(g.writes[0].1, "cluster/ha/groups");
        assert_eq!(
            g.writes[0].2,
            pairs(&[
                ("group", "zlm-sql-pin"),
                ("nodes", "pve1:2,pve2:1"),
                ("restricted", "1"),
                ("nofailback", "0"),
                ("comment", "zerolog-migrate rule=drs-sql"),
            ])
        );
        assert_eq!(g.writes[1].1, "cluster/ha/resources");
        assert_eq!(
            g.writes[1].2,
            pairs(&[
                ("sid", "vm:101"),
                ("state", "started"),
                ("group", "zlm-sql-pin"),
                ("max_restart", "1"),
                ("max_relocate", "1"),
                ("comment", "zerolog-migrate vm=vc:vm-101"),
            ])
        );
        assert_eq!(
            g.writes[2].2,
            pairs(&[
                ("sid", "vm:102"),
                ("state", "started"),
                ("max_restart", "1"),
                ("max_relocate", "1"),
                ("comment", "zerolog-migrate vm=vc:vm-102"),
            ])
        );
        assert!(
            !g.requests.iter().any(|r| r.contains("cluster/ha/rules")),
            "PVE 8 kennt keine HA-Rules"
        );
    }

    // Zweiter Lauf: alles identisch -> nur Skips, keine Writes.
    let again = c.apply_ha(&t).await.unwrap();
    assert_eq!(again.skipped.len(), 3);
    assert!(again.created.is_empty() && again.updated.is_empty());
    assert_eq!(st.lock().unwrap().writes.len(), 3);

    // Rules-Uebersetzung gegen PVE 8 wird abgelehnt.
    let err = c.apply_ha(&translation_pve9()).await.unwrap_err();
    assert_eq!(err.code(), MIG_HA_VERSION_MISMATCH);
}

#[tokio::test]
async fn apply_ha_pve9_resources_then_rules_exact_payloads_no_group_calls() {
    let st: Shared = Arc::new(Mutex::new(base_state("9.0.3")));
    let base = spawn(st.clone()).await;
    let c = client(&base);
    let t = translation_pve9();

    let preview = c.preview_ha(&t).await.unwrap();
    assert!(preview.dry_run);
    assert_eq!(preview.created.len(), 4);
    assert!(
        st.lock().unwrap().writes.is_empty(),
        "Preview schreibt nicht"
    );

    let report = c.apply_ha(&t).await.unwrap();
    assert_eq!(report.created.len(), 4);
    {
        let g = st.lock().unwrap();
        let paths: Vec<&str> = g.writes.iter().map(|w| w.1.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "cluster/ha/resources",
                "cluster/ha/resources",
                "cluster/ha/rules",
                "cluster/ha/rules"
            ]
        );
        assert_eq!(
            g.writes[0].2,
            pairs(&[
                ("sid", "vm:101"),
                ("state", "started"),
                ("max_restart", "1"),
                ("max_relocate", "1"),
                ("comment", "zerolog-migrate vm=vc:vm-101"),
            ]),
            "PVE 9: kein group-Parameter"
        );
        assert_eq!(
            g.writes[2].2,
            pairs(&[
                ("rule", "zlm-dc-separation"),
                ("type", "resource-affinity"),
                ("resources", "vm:101,vm:102"),
                ("affinity", "negative"),
                ("comment", "zerolog-migrate rule=drs-dc"),
            ])
        );
        assert_eq!(
            g.writes[3].2,
            pairs(&[
                ("rule", "zlm-sql-pin"),
                ("type", "node-affinity"),
                ("resources", "vm:101"),
                ("nodes", "pve1:1,pve2"),
                ("strict", "1"),
                ("comment", "zerolog-migrate rule=drs-sql"),
            ])
        );
        assert!(
            !g.requests.iter().any(|r| r.contains("cluster/ha/groups")),
            "PVE 9: keine Gruppen-Aufrufe"
        );
    }

    let again = c.apply_ha(&t).await.unwrap();
    assert_eq!(again.skipped.len(), 4);
    assert_eq!(st.lock().unwrap().writes.len(), 4);

    let err = c.apply_ha(&translation_pve8()).await.unwrap_err();
    assert_eq!(err.code(), MIG_HA_VERSION_MISMATCH);
}

#[tokio::test]
async fn apply_ha_conflict_on_foreign_object_and_update_of_own_object() {
    let mut s = base_state("9.0.3");
    // Fremd + abweichend -> Konflikt
    s.ha_resources.push(
        json!({"sid": "vm:101", "type": "vm", "state": "stopped", "max_restart": 3,
        "max_relocate": 1, "comment": "managed by ops", "digest": "x"}),
    );
    let st: Shared = Arc::new(Mutex::new(s));
    let base = spawn(st.clone()).await;
    let c = client(&base);
    let t = translation_pve9();

    let err = c.apply_ha(&t).await.unwrap_err();
    assert_eq!(err.code(), MIG_HA_CONFLICT);
    assert!(err.to_string().contains("vm:101"));
    assert!(
        st.lock().unwrap().writes.is_empty(),
        "bei Konflikt wird gar nichts geschrieben"
    );
    let preview = c.preview_ha(&t).await.unwrap();
    assert_eq!(preview.conflicts.len(), 1);

    // Fremd aber funktional identisch -> Skip; eigenes abweichendes Objekt -> PUT.
    {
        let mut g = st.lock().unwrap();
        g.ha_resources = vec![
            json!({"sid": "vm:101", "type": "vm", "state": "enabled", "max_restart": 1,
                "max_relocate": 1, "comment": "managed by ops"}),
            json!({"sid": "vm:102", "type": "vm", "state": "stopped", "max_restart": 1,
                "max_relocate": 1, "comment": "zerolog-migrate vm=old"}),
        ];
    }
    let report = c.apply_ha(&t).await.unwrap();
    let outcome = |id: &str| {
        report
            .actions
            .iter()
            .find(|a| a.id == id)
            .map(|a| a.outcome)
            .unwrap()
    };
    assert_eq!(outcome("vm:101"), HaApplyOutcome::Skip);
    assert_eq!(outcome("vm:102"), HaApplyOutcome::Update);
    let g = st.lock().unwrap();
    let put = g
        .writes
        .iter()
        .find(|w| w.0 == "PUT")
        .expect("PUT fuer eigenes Objekt");
    assert_eq!(put.1, "cluster/ha/resources/vm:102");
    assert_eq!(
        put.2,
        pairs(&[
            ("state", "started"),
            ("max_restart", "1"),
            ("max_relocate", "1"),
            ("comment", "zerolog-migrate vm=vc:vm-102"),
        ])
    );
}

#[tokio::test]
async fn verify_ha_polls_until_services_started_and_times_out_when_stuck() {
    let mut s = base_state("8.4.1");
    s.status_delay_polls = 3;
    let st: Shared = Arc::new(Mutex::new(s));
    let base = spawn(st.clone()).await;
    let c = client(&base);
    let t = translation_pve8();

    // Vor dem Apply: alles fehlt -> sofortiger Befund ohne Warten.
    let before = c.verify_ha(&t, Duration::from_secs(5)).await.unwrap();
    assert!(!before.ok);
    assert_eq!(before.missing.len(), 3);
    assert_eq!(before.polls, 1);

    c.apply_ha(&t).await.unwrap();
    st.lock().unwrap().status_polls = 0;
    let report = c.verify_ha(&t, Duration::from_secs(5)).await.unwrap();
    assert!(report.ok, "{report:?}");
    assert!(
        report.polls >= 3,
        "HA-Manager braucht einige Polls: {report:?}"
    );
    assert!(report.status_pending.is_empty());

    st.lock().unwrap().status_stuck = true;
    let stuck = c.verify_ha(&t, Duration::from_millis(150)).await.unwrap();
    assert!(!stuck.ok);
    assert_eq!(stuck.status_pending.len(), 2);
    assert!(stuck.status_pending[0].contains("erwartet started"));
}

#[tokio::test]
async fn ha_write_preflight_requires_sys_console_on_root() {
    let mut s = base_state("9.0.3");
    s.permissions = json!({"/": {"Sys.Audit": 1}, "/vms": {"Sys.Console": 1}});
    let st: Shared = Arc::new(Mutex::new(s));
    let base = spawn(st).await;
    let c = client(&base);
    let pf = c.ha_write_preflight().await.unwrap();
    assert_eq!(pf.check, "ha_write");
    assert!(!pf.ok);
    assert_eq!(pf.missing_privileges, vec!["Sys.Console@/".to_string()]);
}

#[tokio::test]
async fn create_vm_retries_on_pve_lock_timeout_but_not_on_other_errors() {
    let mut s = base_state("8.4.1");
    s.lock_failures_left = 2;
    let st: Shared = Arc::new(Mutex::new(s));
    let base = spawn(st.clone()).await;
    let c = client(&base);

    let upid = c.create_stopped_vm(&create_spec(105)).await.unwrap();
    assert!(upid.contains("qmcreate:105"));
    let posts = |g: &PveState| {
        g.writes
            .iter()
            .filter(|w| w.0 == "POST" && w.1 == "nodes/pve1/qemu")
            .count()
    };
    assert_eq!(posts(&st.lock().unwrap()), 3, "2 Lock-Fehler + 1 Erfolg");

    {
        let mut g = st.lock().unwrap();
        g.writes.clear();
        g.hard_failure = true;
    }
    let err = c.create_stopped_vm(&create_spec(105)).await.unwrap_err();
    assert!(err.to_string().contains("storage full"));
    assert_eq!(
        posts(&st.lock().unwrap()),
        1,
        "kein Retry bei echten Fehlern"
    );
}
