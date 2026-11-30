//! PVE-REST-Stub-Tests fuer die zweiphasige Windows-VirtIO-Aktivierung
//! (`virtio_preinstalled_drivers`): Anlegen mit SATA-Boot + Dummy-scsi + Agent, Agent-Ping,
//! ACPI-Shutdown ohne Hard-Stop, Umzug sata0 -> scsi0, Entfernen nur der Dummy-Disk,
//! Boot-Reihenfolge. Dazu Orchestrator-Tests mit Fake-Provider (Gutfall, Shutdown-Timeout,
//! Rollback ohne zurueckbleibende Dummy-Disk).

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Path, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Json, Router};
use migrate_core::models::{TargetDiskBus, TargetNicModel, VirtioActivationSettings};
use migrate_runner::error::{
    MIG_TGT_ISOLATION_UNVERIFIED, MIG_WIN_VIRTIO_ACTIVATION_DUMMY_MISMATCH,
    MIG_WIN_VIRTIO_ACTIVATION_SHUTDOWN_TIMEOUT,
};
use migrate_runner::orchestrator::{
    run_virtio_activation, DiskSlotMove, VirtioActivationParams, VirtioActivationPhase,
    VirtioActivationState,
};
use migrate_runner::providers::proxmox::{ProxmoxClient, ProxmoxConfig};
use migrate_runner::providers::traits::{
    AttachDiskSpec, CreateVmSpec, DummyDiskRemoval, DummyDiskSpec, TargetNicSpec,
    TargetProvisioning,
};
use migrate_runner::security::{SecretVault, StoragePathGuard, StoredCredential, TlsPinPolicy};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

const NODE: &str = "pve1";
const VMID: u32 = 105;
const BOOT_VOL: &str = "local-lvm:vm-105-disk-0";
const DUMMY_VOL: &str = "local-lvm:vm-105-disk-1";

// ============================================================================
// Zustandsbehafteter PVE-Stub (eine VM, Config-Semantik wie qemu-server)
// ============================================================================

#[derive(Default)]
struct PveVm {
    config: BTreeMap<String, String>,
    running: bool,
    /// Agent antwortet erst nach so vielen fehlgeschlagenen Pings (None = nie).
    agent_fail_pings: Option<u32>,
    ignore_shutdown: bool,
    /// PVE haengt bei `scsi0=<vol>,delete=sata0` nur ab (Fallback-Pfad testen).
    detach_only_on_move: bool,
    /// Per `delete=unusedN` freigegebene Volumes.
    destroyed: Vec<String>,
    /// `METHOD path` aller Requests.
    requests: Vec<String>,
    /// Schreibende Requests mit Form.
    writes: Vec<WriteRecord>,
}

/// `(METHOD, path, form)`
type WriteRecord = (String, String, Vec<(String, String)>);

type Shared = Arc<Mutex<PveVm>>;

fn data(v: Value) -> Response {
    Json(json!({ "data": v })).into_response()
}

fn err(code: StatusCode, msg: &str) -> Response {
    (code, msg.to_string()).into_response()
}

fn is_disk_key(k: &str) -> bool {
    ["scsi", "sata", "ide", "virtio"]
        .iter()
        .any(|p| k.strip_prefix(p).is_some_and(|n| n.parse::<u32>().is_ok()))
}

fn vol_of(v: &str) -> String {
    v.split(',').next().unwrap_or(v).to_string()
}

fn next_unused(cfg: &BTreeMap<String, String>) -> String {
    (0..)
        .map(|i| format!("unused{i}"))
        .find(|k| !cfg.contains_key(k))
        .unwrap()
}

/// `PUT .../config`: erst Deletes (Disk -> unusedN, unusedN -> Volume freigeben), dann Sets
/// (ein an einen Slot gehaengtes Volume verschwindet aus unusedN).
fn apply_config(vm: &mut PveVm, form: &[(String, String)]) {
    let deletes: Vec<String> = form
        .iter()
        .filter(|(k, _)| k == "delete")
        .flat_map(|(_, v)| v.split(',').map(str::to_string).collect::<Vec<_>>())
        .collect();
    let moving = deletes.iter().any(|d| d.starts_with("sata"))
        && form.iter().any(|(k, _)| k.starts_with("scsi"));
    for d in &deletes {
        if let Some(val) = vm.config.remove(d) {
            if d.starts_with("unused") {
                vm.destroyed.push(vol_of(&val));
            } else if is_disk_key(d) {
                let key = next_unused(&vm.config);
                vm.config.insert(key, vol_of(&val));
            }
        }
    }
    if moving && vm.detach_only_on_move {
        return;
    }
    for (k, v) in form.iter().filter(|(k, _)| k != "delete") {
        if is_disk_key(k) {
            let vol = vol_of(v);
            vm.config
                .retain(|uk, uv| !(uk.starts_with("unused") && *uv == vol));
        }
        vm.config.insert(k.clone(), v.clone());
    }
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
    let vm_base = format!("nodes/{NODE}/qemu/{VMID}");

    match (method.as_str(), rest.as_str()) {
        ("GET", "version") => data(json!({"version": "9.3.0", "release": "9.3"})),
        ("GET", "cluster/status") => data(json!([
            {"type": "node", "id": "node/pve1", "name": NODE, "nodeid": 1, "online": 1, "local": 1}
        ])),
        ("GET", "cluster/resources") => data(json!([])),
        ("GET", p) if p.contains("/tasks/") => {
            data(json!({"status": "stopped", "exitstatus": "OK"}))
        }
        ("POST", p) if p == format!("nodes/{NODE}/qemu") => {
            for (k, v) in &form {
                if k == "vmid" {
                    continue;
                }
                // Neu-Allokation `<storage>:<GiB>` -> konkretes Volume.
                let val = if k == "scsi30" && v == "local-lvm:1" {
                    format!("{DUMMY_VOL},size=1G")
                } else {
                    v.clone()
                };
                g.config.insert(k.clone(), val);
            }
            data(json!(format!(
                "UPID:{NODE}:00001001:00000001:00000001:qmcreate:{VMID}:root@pam:"
            )))
        }
        ("GET", p) if p == format!("{vm_base}/config") => {
            let cfg: serde_json::Map<String, Value> = g
                .config
                .iter()
                .map(|(k, v)| (k.clone(), json!(v)))
                .collect();
            data(Value::Object(cfg))
        }
        ("PUT", p) if p == format!("{vm_base}/config") => {
            apply_config(&mut g, &form);
            data(Value::Null)
        }
        ("GET", p) if p == format!("{vm_base}/status/current") => {
            let status = if g.running { "running" } else { "stopped" };
            data(json!({"status": status, "vmid": VMID}))
        }
        ("POST", p) if p == format!("{vm_base}/status/start") => {
            g.running = true;
            data(json!(format!(
                "UPID:{NODE}:00001002:00000002:00000002:qmstart:{VMID}:root@pam:"
            )))
        }
        ("POST", p) if p == format!("{vm_base}/status/stop") => {
            g.running = false;
            data(json!(format!(
                "UPID:{NODE}:00001003:00000003:00000003:qmstop:{VMID}:root@pam:"
            )))
        }
        ("POST", p) if p == format!("{vm_base}/status/shutdown") => {
            if !g.ignore_shutdown {
                g.running = false;
            }
            data(json!(format!(
                "UPID:{NODE}:00001004:00000004:00000004:qmshutdown:{VMID}:root@pam:"
            )))
        }
        ("POST", p) if p == format!("{vm_base}/agent/ping") => {
            let ready = g.running
                && match g.agent_fail_pings.as_mut() {
                    Some(0) => true,
                    Some(n) => {
                        *n -= 1;
                        false
                    }
                    None => false,
                };
            if ready {
                data(json!({}))
            } else {
                err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "QEMU guest agent is not running",
                )
            }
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
            token_id: "migrate@pve!win".into(),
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

fn fast_settings() -> VirtioActivationSettings {
    VirtioActivationSettings {
        activation_timeout_seconds: 2,
        activation_settle_seconds: 0,
        activation_fallback_seconds: 0,
        shutdown_timeout_seconds: 1,
        poll_interval_ms: 10,
        ..VirtioActivationSettings::default()
    }
}

fn win_create_spec(link_down: bool) -> CreateVmSpec {
    CreateVmSpec {
        node: NODE.into(),
        vmid: VMID,
        name: "win2022".into(),
        job_id: "job_win".into(),
        vm_stable_id: "vm-win".into(),
        sockets: 1,
        cores: 2,
        memory_mb: 4096,
        cpu_model: "x86-64-v2-AES".into(),
        machine_type: "q35".into(),
        os_type: "win11".into(),
        bios: "seabios".into(),
        efi_storage: None,
        secure_boot: false,
        tpm_storage: None,
        nics: vec![TargetNicSpec {
            index: 0,
            model: TargetNicModel::Virtio,
            bridge: "vmbr1".into(),
            vlan_id: Some(10),
            mac_address: Some("00:50:56:aa:bb:cc".into()),
            link_down,
        }],
        guest_agent: true,
        activation_dummy_disk: Some(DummyDiskSpec {
            storage_id: "local-lvm".into(),
            slot: 30,
            size_gib: 1,
        }),
    }
}

fn initial_state() -> VirtioActivationState {
    VirtioActivationState::new(
        "scsi30".into(),
        vec![DiskSlotMove {
            from_dev: "sata0".into(),
            to_dev: "scsi0".into(),
            volume_id: None,
        }],
        "scsi0".into(),
    )
}

/// Legt die VM an und haengt die importierte Boot-Disk an sata0 (Phase-1-Layout).
async fn prepare(st: &Shared, link_down: bool) -> ProxmoxClient {
    let base = spawn(st.clone()).await;
    let pve = client(&base);
    pve.create_stopped_vm(&win_create_spec(link_down))
        .await
        .unwrap();
    pve.attach_disk(&AttachDiskSpec {
        node: NODE.into(),
        vmid: VMID,
        bus: TargetDiskBus::Sata,
        slot: 0,
        volume_id: BOOT_VOL.into(),
        bootable: true,
    })
    .await
    .unwrap();
    pve
}

async fn run(
    pve: &ProxmoxClient,
    settings: &VirtioActivationSettings,
    state: &mut VirtioActivationState,
) -> (
    Result<(), migrate_runner::error::RunnerError>,
    Vec<VirtioActivationPhase>,
) {
    let mut phases = Vec::new();
    let mut persist = |s: &VirtioActivationState| {
        phases.push(s.phase);
        Ok(())
    };
    let params = VirtioActivationParams {
        node: NODE,
        vmid: VMID,
        isolated_bridge: None,
        settings,
    };
    let res = run_virtio_activation(pve, &params, state, &mut persist).await;
    (res, phases)
}

fn form_of<'a>(
    writes: &'a [WriteRecord],
    method: &str,
    path_suffix: &str,
) -> Vec<&'a Vec<(String, String)>> {
    writes
        .iter()
        .filter(|(m, p, _)| m == method && p.ends_with(path_suffix))
        .map(|(_, _, f)| f)
        .collect()
}

fn has(form: &[(String, String)], k: &str, v: &str) -> bool {
    form.iter().any(|(fk, fv)| fk == k && fv == v)
}

// ============================================================================
// Tests
// ============================================================================

#[tokio::test]
async fn activation_happy_path_with_agent_follows_pve_call_sequence() {
    let st: Shared = Arc::new(Mutex::new(PveVm {
        agent_fail_pings: Some(3),
        ..PveVm::default()
    }));
    let pve = prepare(&st, true).await;

    // Anlegen: SATA-Boot spaeter, Dummy-Disk scsi30 auf demselben Storage, Agent, VirtIO-NIC getrennt.
    {
        let g = st.lock().unwrap();
        let create = form_of(&g.writes, "POST", "nodes/pve1/qemu");
        assert_eq!(create.len(), 1);
        let f = create[0];
        assert!(has(f, "scsihw", "virtio-scsi-single"));
        assert!(has(f, "scsi30", "local-lvm:1"));
        assert!(has(f, "agent", "1"));
        assert!(f
            .iter()
            .any(|(k, v)| k == "net0" && v.starts_with("virtio=") && v.contains("link_down=1")));
        assert_eq!(g.config.get("sata0").map(String::as_str), Some(BOOT_VOL));
        assert_eq!(
            g.config.get("boot").map(String::as_str),
            Some("order=sata0")
        );
    }

    let settings = fast_settings();
    let mut state = initial_state();
    let (res, phases) = run(&pve, &settings, &mut state).await;
    res.unwrap();

    assert_eq!(state.phase, VirtioActivationPhase::Completed);
    assert_eq!(state.agent_answered, Some(true));
    assert!(!state.time_based);
    assert!(state.dummy_removed);
    assert_eq!(state.dummy_volume_id.as_deref(), Some(DUMMY_VOL));
    assert_eq!(state.moves[0].volume_id.as_deref(), Some(BOOT_VOL));
    assert_eq!(
        phases,
        vec![
            VirtioActivationPhase::Prepared,
            VirtioActivationPhase::Booted,
            VirtioActivationPhase::DriversSettled,
            VirtioActivationPhase::ShutdownRequested,
            VirtioActivationPhase::Stopped,
            VirtioActivationPhase::DisksMoved,
            VirtioActivationPhase::DummyRemoved,
            VirtioActivationPhase::Completed,
        ]
    );

    let g = st.lock().unwrap();
    // Reihenfolge der schreibenden PVE-Aufrufe nach dem Anlegen/Anhaengen.
    let seq: Vec<String> = g
        .writes
        .iter()
        .skip(2)
        .map(|(m, p, f)| {
            let p = p.trim_start_matches("nodes/pve1/qemu/105/");
            let mut kv: Vec<String> = f.iter().map(|(k, v)| format!("{k}={v}")).collect();
            kv.sort();
            format!("{m} {p} {}", kv.join("&"))
        })
        .collect();
    let pings = seq
        .iter()
        .filter(|s| s.starts_with("POST agent/ping"))
        .count();
    assert_eq!(pings, 4, "{seq:#?}");
    let non_ping: Vec<&String> = seq
        .iter()
        .filter(|s| !s.starts_with("POST agent/ping"))
        .collect();
    assert_eq!(
        non_ping,
        vec![
            "POST status/start ",
            "POST status/shutdown forceStop=0&timeout=1",
            "PUT config delete=sata0&scsi0=local-lvm:vm-105-disk-0",
            "PUT config delete=scsi30",
            "PUT config delete=unused0",
            "PUT config boot=order=scsi0",
        ],
        "{seq:#?}"
    );
    assert!(!g.requests.iter().any(|r| r.ends_with("/status/stop")));

    // Endzustand: Boot-Disk an scsi0, kein sata0, keine Dummy-Disk, nur Dummy-Volume freigegeben.
    assert_eq!(g.config.get("scsi0").map(String::as_str), Some(BOOT_VOL));
    assert!(!g.config.contains_key("sata0"));
    assert!(!g.config.contains_key("scsi30"));
    assert!(!g.config.keys().any(|k| k.starts_with("unused")));
    assert_eq!(
        g.config.get("boot").map(String::as_str),
        Some("order=scsi0")
    );
    assert_eq!(g.destroyed, vec![DUMMY_VOL.to_string()]);
}

#[tokio::test]
async fn activation_without_agent_is_time_based() {
    let st: Shared = Arc::new(Mutex::new(PveVm {
        agent_fail_pings: None,
        ..PveVm::default()
    }));
    let pve = prepare(&st, true).await;
    let settings = VirtioActivationSettings {
        activation_timeout_seconds: 1,
        ..fast_settings()
    };
    let mut state = initial_state();
    let (res, _) = run(&pve, &settings, &mut state).await;
    res.unwrap();
    assert_eq!(state.phase, VirtioActivationPhase::Completed);
    assert_eq!(state.agent_answered, Some(false));
    assert!(state.time_based);
    let g = st.lock().unwrap();
    assert!(
        g.requests
            .iter()
            .filter(|r| r.ends_with("agent/ping"))
            .count()
            > 1
    );
    assert_eq!(g.config.get("scsi0").map(String::as_str), Some(BOOT_VOL));
    assert_eq!(g.destroyed, vec![DUMMY_VOL.to_string()]);
}

#[tokio::test]
async fn activation_shutdown_timeout_fails_without_hard_stop() {
    let st: Shared = Arc::new(Mutex::new(PveVm {
        agent_fail_pings: Some(0),
        ignore_shutdown: true,
        ..PveVm::default()
    }));
    let pve = prepare(&st, true).await;
    let settings = fast_settings();
    let mut state = initial_state();
    let (res, _) = run(&pve, &settings, &mut state).await;
    let e = res.unwrap_err();
    assert_eq!(e.code(), MIG_WIN_VIRTIO_ACTIVATION_SHUTDOWN_TIMEOUT);
    assert_eq!(state.phase, VirtioActivationPhase::ShutdownRequested);

    let g = st.lock().unwrap();
    assert!(g.running, "VM darf nicht hart gestoppt werden");
    assert!(!g.requests.iter().any(|r| r.ends_with("/status/stop")));
    // Keine Umkonfiguration bei laufender VM.
    assert_eq!(g.config.get("sata0").map(String::as_str), Some(BOOT_VOL));
    assert!(g.config.contains_key("scsi30"));
    assert!(g.destroyed.is_empty());
}

#[tokio::test]
async fn move_falls_back_to_reattach_when_pve_only_detaches() {
    let st: Shared = Arc::new(Mutex::new(PveVm {
        agent_fail_pings: Some(0),
        detach_only_on_move: true,
        ..PveVm::default()
    }));
    let pve = prepare(&st, true).await;
    let settings = fast_settings();
    let mut state = initial_state();
    let (res, _) = run(&pve, &settings, &mut state).await;
    res.unwrap();
    let g = st.lock().unwrap();
    assert_eq!(g.config.get("scsi0").map(String::as_str), Some(BOOT_VOL));
    assert!(!g.config.keys().any(|k| k.starts_with("unused")));
    // Das Boot-Volume wird niemals freigegeben.
    assert_eq!(g.destroyed, vec![DUMMY_VOL.to_string()]);
    assert!(g
        .writes
        .iter()
        .any(|(m, _, f)| m == "PUT" && f.len() == 1 && has(f, "scsi0", BOOT_VOL)));
}

#[tokio::test]
async fn dummy_removal_only_touches_own_volume_and_is_idempotent() {
    let st: Shared = Arc::new(Mutex::new(PveVm::default()));
    let pve = prepare(&st, true).await;

    // Fremdes Volume im Dummy-Slot: nichts loeschen.
    let e = pve
        .remove_activation_dummy_disk(NODE, VMID, "scsi30", "local-lvm:vm-105-disk-9")
        .await
        .unwrap_err();
    assert_eq!(e.code(), MIG_WIN_VIRTIO_ACTIVATION_DUMMY_MISMATCH);
    {
        let g = st.lock().unwrap();
        assert!(g.config.contains_key("scsi30"));
        assert!(g.destroyed.is_empty());
        // Nur create + attach, kein weiterer Schreibzugriff.
        assert_eq!(g.writes.len(), 2);
    }

    // Eigenes Volume: entfernen, zweiter Aufruf ist idempotent.
    let r = pve
        .remove_activation_dummy_disk(NODE, VMID, "scsi30", DUMMY_VOL)
        .await
        .unwrap();
    assert_eq!(r, DummyDiskRemoval::Removed);
    let r = pve
        .remove_activation_dummy_disk(NODE, VMID, "scsi30", DUMMY_VOL)
        .await
        .unwrap();
    assert_eq!(r, DummyDiskRemoval::AlreadyAbsent);
    let g = st.lock().unwrap();
    assert_eq!(g.destroyed, vec![DUMMY_VOL.to_string()]);
    assert_eq!(g.config.get("sata0").map(String::as_str), Some(BOOT_VOL));
}

#[tokio::test]
async fn activation_refuses_boot_without_isolated_nics() {
    let st: Shared = Arc::new(Mutex::new(PveVm::default()));
    let pve = prepare(&st, false).await;
    let settings = fast_settings();
    let mut state = initial_state();
    let (res, _) = run(&pve, &settings, &mut state).await;
    assert_eq!(res.unwrap_err().code(), MIG_TGT_ISOLATION_UNVERIFIED);
    let g = st.lock().unwrap();
    assert!(!g.running);
    assert!(!g.requests.iter().any(|r| r.ends_with("/status/start")));
}

// ============================================================================
// Orchestrator mit Fake-Provider
// ============================================================================

mod orchestrator_fake {
    use std::fs;
    use std::sync::Arc;

    use super::common::{make_plan, make_vm, real_vmdk_bytes};
    use migrate_core::models::{
        GuestAdaptationPolicy, GuestOsFamily, MigrationPlan, PowerState, VirtioActivationSettings,
    };
    use migrate_core::plan::compute_plan_digest;
    use migrate_runner::backup::LocalDirectoryBackupBackend;
    use migrate_runner::config::RunnerConfig;
    use migrate_runner::conversion::QemuImgConverter;
    use migrate_runner::error::MIG_WIN_VIRTIO_ACTIVATION_SHUTDOWN_TIMEOUT;
    use migrate_runner::orchestrator::{
        Orchestrator, ProviderBundle, RollbackOptions, VirtioActivationPhase, VmPhase,
        VmRuntimeDetails,
    };
    use migrate_runner::providers::fake::{FakeSourceProvider, FakeTargetProvider};
    use migrate_runner::security::StoragePathGuard;
    use tempfile::TempDir;

    const WIN_VMID: u32 = 301;

    fn windows_plan(tmp: &TempDir, settings: VirtioActivationSettings) -> MigrationPlan {
        let mut vm = make_vm("vm-win", "win2022", WIN_VMID, PowerState::PoweredOn, vec![]);
        vm.guest_os_family = GuestOsFamily::Windows;
        vm.guest_os = Some("Microsoft Windows Server 2022 (64-bit)".to_string());
        vm.target_config.guest_adaptation_policy = GuestAdaptationPolicy::VirtioPreinstalledDrivers;
        vm.target_config.virtio_activation = Some(settings);
        let mut plan = make_plan(vec![vm], true, Some(tmp.path().join("backups")));
        plan.plan_digest = Some(compute_plan_digest(&plan));
        plan
    }

    fn build_env(
        tmp: &TempDir,
        plan: &MigrationPlan,
    ) -> (Orchestrator, Arc<FakeTargetProvider>, Arc<ProviderBundle>) {
        let data_dir = tmp.path().join("data");
        let staging_dir = tmp.path().join("staging");
        let backup_dir = tmp.path().join("backups");
        for d in [&data_dir, &staging_dir, &backup_dir] {
            fs::create_dir_all(d).unwrap();
        }
        let cfg = RunnerConfig {
            data_dir: data_dir.clone(),
            staging_dir: staging_dir.clone(),
            ..RunnerConfig::default()
        };
        let state = migrate_runner::state::StateStore::open(&data_dir.join("migrate.db")).unwrap();
        let orch = Orchestrator::new(cfg, state);

        let vmdk = real_vmdk_bytes();
        let source = Arc::new(FakeSourceProvider::new(plan.vms.clone()));
        for vm in &plan.vms {
            for d in &vm.disks {
                source.set_disk_payload(&vm.stable_id, &d.device_key, vmdk.clone());
            }
        }
        let target = Arc::new(FakeTargetProvider::new(
            plan.target.nodes.clone(),
            plan.target.storages.clone(),
            plan.target.networks.clone(),
            StoragePathGuard::new(
                plan.target.storage_allowlist.clone(),
                plan.target.storage_denylist.clone(),
            ),
        ));
        let backup = Arc::new(LocalDirectoryBackupBackend::new(
            backup_dir,
            Some(StoragePathGuard::new(Vec::new(), Vec::new())),
            Some(staging_dir.clone()),
        ));
        // Ohne virt-v2v/VirtIO-ISO: die neue Policy braucht keine Host-Werkzeuge.
        let converter = Arc::new(QemuImgConverter::detect(
            staging_dir,
            Some(StoragePathGuard::new(Vec::new(), Vec::new())),
        ));
        let bundle = Arc::new(ProviderBundle {
            source_inventory: source.clone(),
            source_control: source.clone(),
            source_export: source,
            target_inventory: target.clone(),
            target_provisioning: target.clone(),
            backup,
            converter,
        });
        (orch, target, bundle)
    }

    fn fast() -> VirtioActivationSettings {
        VirtioActivationSettings {
            activation_timeout_seconds: 2,
            activation_settle_seconds: 0,
            activation_fallback_seconds: 0,
            shutdown_timeout_seconds: 1,
            poll_interval_ms: 10,
            ..VirtioActivationSettings::default()
        }
    }

    fn details(orch: &Orchestrator, job_id: &str) -> VmRuntimeDetails {
        let rec = orch.state.get_vm_job(job_id, "vm-win").unwrap().unwrap();
        serde_json::from_str(rec.details_json.as_deref().unwrap()).unwrap()
    }

    #[tokio::test]
    async fn orchestrator_windows_virtio_activation_happy_path() {
        let tmp = TempDir::new().unwrap();
        let plan = windows_plan(&tmp, fast());
        let (orch, target, bundle) = build_env(&tmp, &plan);
        target.set_agent_ready_after_pings(Some(2));

        let (job_id, _) = orch.create_and_prepare_job(&plan, "s1", None).unwrap();
        orch.run_job_until_cutover(&job_id, &plan, bundle.clone())
            .await
            .unwrap();

        let rec = orch.state.get_vm_job(&job_id, "vm-win").unwrap().unwrap();
        assert_eq!(
            VmPhase::parse(&rec.phase),
            VmPhase::AwaitingCutover,
            "{:?}",
            rec.last_error_message
        );

        let calls = target.calls();
        let idx = |prefix: &str| {
            calls
                .iter()
                .position(|c| c.starts_with(prefix))
                .unwrap_or_else(|| panic!("'{prefix}' fehlt: {calls:#?}"))
        };
        let create = idx("create_stopped_vm:");
        let attach = idx(&format!("attach_disk:pve-01:{WIN_VMID}:sata0"));
        let boot = idx(&format!("boot:pve-01:{WIN_VMID}"));
        let ping = idx(&format!("agent_ping:{WIN_VMID}"));
        let shutdown = idx(&format!("shutdown:pve-01:{WIN_VMID}:1"));
        let mv = idx(&format!("move_disk_slot:{WIN_VMID}:sata0->scsi0"));
        let dummy = idx(&format!("remove_activation_dummy_disk:{WIN_VMID}:scsi30"));
        let cfg = idx(&format!("apply_config:pve-01:{WIN_VMID}"));
        assert!(create < attach && attach < boot && boot < ping && ping < shutdown);
        assert!(shutdown < mv && mv < dummy && dummy < cfg);
        assert!(!calls.iter().any(|c| c.starts_with("stop:")));

        let vm = target.get_vm(WIN_VMID).unwrap();
        assert!(vm.agent_enabled);
        assert!(!vm.running);
        assert!(vm.attached_disks.contains_key("scsi0"));
        assert!(!vm.attached_disks.contains_key("sata0"));
        assert!(!vm.attached_disks.contains_key("scsi30"));
        assert_eq!(vm.boot_order.as_deref(), Some("order=scsi0"));
        assert_eq!(
            vm.deleted_volumes,
            vec![format!("local-dir:vm-{WIN_VMID}-disk-activation-dummy")]
        );
        assert!(vm
            .nics
            .iter()
            .all(|n| n.link_down && n.model == migrate_core::models::TargetNicModel::Virtio));

        let act = details(&orch, &job_id).virtio_activation.unwrap();
        assert_eq!(act.phase, VirtioActivationPhase::Completed);
        assert_eq!(act.agent_answered, Some(true));
        assert!(act.dummy_removed);
    }

    #[tokio::test]
    async fn orchestrator_windows_virtio_activation_shutdown_timeout_and_rollback() {
        let tmp = TempDir::new().unwrap();
        let plan = windows_plan(&tmp, fast());
        let (orch, target, bundle) = build_env(&tmp, &plan);
        target.set_ignore_acpi_shutdown(true);

        let (job_id, _) = orch.create_and_prepare_job(&plan, "s1", None).unwrap();
        orch.run_job_until_cutover(&job_id, &plan, bundle.clone())
            .await
            .unwrap();

        let rec = orch.state.get_vm_job(&job_id, "vm-win").unwrap().unwrap();
        assert_eq!(VmPhase::parse(&rec.phase), VmPhase::Failed);
        assert_eq!(
            rec.last_error_code.as_deref(),
            Some(MIG_WIN_VIRTIO_ACTIVATION_SHUTDOWN_TIMEOUT)
        );
        // Kein stiller Hard-Stop, keine Umkonfiguration.
        assert!(!target.calls().iter().any(|c| c.starts_with("stop:")));
        let vm = target.get_vm(WIN_VMID).unwrap();
        assert!(vm.running);
        assert!(vm.attached_disks.contains_key("sata0"));
        assert!(vm.attached_disks.contains_key("scsi30"));
        let act = details(&orch, &job_id).virtio_activation.unwrap();
        assert_eq!(act.phase, VirtioActivationPhase::ShutdownRequested);
        assert!(act.dummy_volume_id.is_some());

        // Ausdruecklicher Rollback: Ziel stoppen, Dummy-Disk gezielt entfernen.
        orch.rollback_vm(
            &job_id,
            "vm-win",
            RollbackOptions {
                confirm_discard_isolated_test: true,
            },
            &bundle,
        )
        .await
        .unwrap();
        let vm = target.get_vm(WIN_VMID).unwrap();
        assert!(!vm.running);
        assert!(!vm.attached_disks.contains_key("scsi30"));
        assert!(
            vm.attached_disks.contains_key("sata0"),
            "Boot-Disk bleibt erhalten"
        );
        assert_eq!(
            vm.deleted_volumes,
            vec![format!("local-dir:vm-{WIN_VMID}-disk-activation-dummy")]
        );
        assert!(
            details(&orch, &job_id)
                .virtio_activation
                .unwrap()
                .dummy_removed
        );
    }
}
