//! Warm-Migration (M5) gegen einen vSphere-SOAP/HTTP-Stub mit echten VMDK-Ketten.
//!
//! Der Stub bildet ESXi 8.0.3 (HostAgent) nach: ReconfigVM/CreateSnapshot/RemoveSnapshot/
//! RemoveAllSnapshots als Tasks, QueryChangedDiskAreas, ExportSnapshot/ExportVm-Leases,
//! `/folder`-Datastore-Downloads (mit simulierter Dateisperre). Die Delta-Disks werden zur
//! Testzeit mit `qemu-img`/`qemu-io` erzeugt; fehlen die Werkzeuge, werden die Tests
//! uebersprungen.

mod common;

use std::collections::HashMap;
use std::fs;
use std::path::{Path as FsPath, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use common::{make_plan, make_vm};
use migrate_core::models::{ExecutionMode, MigrationPlan, PowerState, SourceProviderType};
use migrate_core::plan::compute_plan_digest;
use migrate_runner::backup::LocalDirectoryBackupBackend;
use migrate_runner::config::RunnerConfig;
use migrate_runner::conversion::QemuImgConverter;
use migrate_runner::orchestrator::warm::{
    WarmRuntimeState, WarmSnapshotRecord, MIG_WARM_CBT_KEPT, MIG_WARM_CBT_REVERTED,
    MIG_WARM_CBT_UNAVAILABLE, MIG_WARM_CLONE_RANGE, MIG_WARM_DATASTORE_SPACE_LOW,
    MIG_WARM_DELTA_FALLBACK_FULL, MIG_WARM_FALLBACK_COLD,
};
use migrate_runner::orchestrator::{
    Orchestrator, ProviderBundle, VmPhase, VmRuntimeDetails, WarmOptions,
};
use migrate_runner::providers::fake::FakeTargetProvider;
use migrate_runner::providers::vmware::{VmwareClient, VmwareConfig};
use migrate_runner::security::{SecretVault, StoragePathGuard, StoredCredential, TlsPinPolicy};
use migrate_runner::state::StateStore;
use tempfile::TempDir;
use tokio::net::TcpListener;
use zeroize::Zeroizing;

const MIB: u64 = 1024 * 1024;
const VM_ID: &str = "vm-101";

// ============================================================================
// Testdaten: echte VMDK-Kette (Basis + 2 Deltas) und streamOptimized-Exporte
// ============================================================================

fn tools_available() -> bool {
    ["qemu-img", "qemu-io"].iter().all(|t| {
        Command::new(t)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    })
}

fn run(dir: &FsPath, prog: &str, args: &[&str]) {
    let out = Command::new(prog)
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{prog} {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Datastore `datastore1`, Ordner `vm`:
/// - `vm.vmdk`: Basis (Snapshot-0-Zustand), 0x11 in [0, 64K)
/// - `vm-000001.vmdk`: Delta nach Snapshot 0, 0x22 in [128K, 192K)
/// - `vm-000002.vmdk`: Delta nach Snapshot 1, 0x33 in [512K, 576K)
fn build_datastore(dir: &FsPath) {
    fs::create_dir_all(dir).unwrap();
    run(
        dir,
        "qemu-img",
        &["create", "-q", "-f", "vmdk", "vm.vmdk", "1M"],
    );
    run(
        dir,
        "qemu-io",
        &["-f", "vmdk", "-c", "write -P 0x11 0 65536", "vm.vmdk"],
    );
    for (child, parent, cmd) in [
        ("vm-000001.vmdk", "vm.vmdk", "write -P 0x22 131072 65536"),
        (
            "vm-000002.vmdk",
            "vm-000001.vmdk",
            "write -P 0x33 524288 65536",
        ),
    ] {
        run(
            dir,
            "qemu-img",
            &[
                "create",
                "-q",
                "-f",
                "vmdk",
                "-o",
                "subformat=twoGbMaxExtentSparse",
                "-b",
                parent,
                "-F",
                "vmdk",
                child,
            ],
        );
        run(dir, "qemu-io", &["-f", "vmdk", "-c", cmd, child]);
    }
    for (src, dst) in [
        ("vm.vmdk", "export-0.vmdk"),
        ("vm-000001.vmdk", "export-1.vmdk"),
        ("vm-000002.vmdk", "export-2.vmdk"),
    ] {
        run(
            dir,
            "qemu-img",
            &[
                "convert",
                "-f",
                "vmdk",
                "-O",
                "vmdk",
                "-o",
                "subformat=streamOptimized",
                src,
                dst,
            ],
        );
    }
}

fn expected_final_raw() -> Vec<u8> {
    let mut v = vec![0u8; MIB as usize];
    v[0..65536].fill(0x11);
    v[131072..196608].fill(0x22);
    v[524288..589824].fill(0x33);
    v
}

// ============================================================================
// vSphere-Stub
// ============================================================================

struct Stage {
    disk_file: &'static str,
    change_id: &'static str,
    export_file: &'static str,
}

const STAGES: [Stage; 3] = [
    Stage {
        disk_file: "vm.vmdk",
        change_id: "52 aa bb cc/1",
        export_file: "export-0.vmdk",
    },
    Stage {
        disk_file: "vm-000001.vmdk",
        change_id: "52 aa bb cc/2",
        export_file: "export-1.vmdk",
    },
    Stage {
        disk_file: "vm-000002.vmdk",
        change_id: "52 aa bb cc/3",
        export_file: "export-2.vmdk",
    },
];

#[derive(Default)]
struct Stub {
    port: u16,
    dir: PathBuf,
    powered_on: bool,
    cbt_enabled: bool,
    fail_reconfig: bool,
    fail_qcda: bool,
    locked_files: Vec<String>,
    fail_export_stage: Vec<usize>,
    /// (MoRef, Name, Stage-Index; usize::MAX = Fremd-Snapshot)
    snapshots: Vec<(String, String, usize)>,
    create_count: usize,
    next_id: u32,
    tasks: HashMap<String, Result<String, String>>,
    leases: HashMap<String, String>,
    reconfig_calls: Vec<bool>,
    remove_calls: Vec<String>,
    remove_all_calls: u32,
    folder_gets: Vec<String>,
    /// `summary.freeSpace` des Datastores (None = 1 TiB).
    free_space: Option<u64>,
    mkdir_calls: Vec<String>,
    /// CopyVirtualDisk_Task schlaegt fehl (erzwingt den ExportSnapshot-Fallback).
    fail_copy: bool,
    copy_calls: Vec<(String, String)>,
    delete_disk_calls: Vec<String>,
    delete_file_calls: Vec<String>,
}

fn env(inner: &str) -> Response {
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body>{inner}</soapenv:Body></soapenv:Envelope>"#
    );
    (StatusCode::OK, [("content-type", "text/xml")], xml).into_response()
}

fn fault(msg: &str) -> Response {
    let xml = format!(
        r#"<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><soapenv:Fault><faultstring>{msg}</faultstring><detail><FileFaultFault xmlns="urn:vim25"/></detail></soapenv:Fault></soapenv:Body></soapenv:Envelope>"#
    );
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        [("content-type", "text/xml")],
        xml,
    )
        .into_response()
}

fn tag<'a>(body: &'a str, name: &str) -> Option<&'a str> {
    // Exakter Tagname: `<obj` darf nicht auf `<objectSet` passen.
    let open = [" ", ">"]
        .iter()
        .filter_map(|sep| body.find(&format!("<{name}{sep}")))
        .min()?;
    let rest = &body[open..];
    let gt = rest.find('>')?;
    let rest = &rest[gt + 1..];
    let end = rest.find(&format!("</{name}>"))?;
    Some(rest[..end].trim())
}

impl Stub {
    fn new_task(&mut self, result: Result<String, String>) -> String {
        self.next_id += 1;
        let id = format!("task-{}", self.next_id);
        self.tasks.insert(id.clone(), result);
        id
    }

    fn current_file(&self) -> &'static str {
        // Aktive Disk = Delta nach dem juengsten eigenen Snapshot (bzw. Basis).
        match self.snapshots.iter().filter(|s| s.2 != usize::MAX).count() {
            0 => "vm.vmdk",
            1 => "vm-000001.vmdk",
            _ => "vm-000002.vmdk",
        }
    }

    fn disk_xml(file: &str, change_id: &str) -> String {
        format!(
            r#"<VirtualDevice xsi:type="VirtualDisk"><key>2000</key><backing xsi:type="VirtualDiskFlatVer2BackingInfo"><fileName>[datastore1] vm/{file}</fileName><diskMode>persistent</diskMode><changeId>{change_id}</changeId></backing><capacityInKB>1024</capacityInKB><capacityInBytes>1048576</capacityInBytes></VirtualDevice>"#
        )
    }

    fn snapshot_tree(&self) -> String {
        if self.snapshots.is_empty() {
            return String::new();
        }
        let mut xml = String::new();
        for (i, (moref, name, _)) in self.snapshots.iter().enumerate() {
            let list = if i == 0 {
                "rootSnapshotList"
            } else {
                "childSnapshotList"
            };
            xml.push_str(&format!(
                r#"<{list}><snapshot type="VirtualMachineSnapshot">{moref}</snapshot><vm type="VirtualMachine">{VM_ID}</vm><name>{name}</name>"#
            ));
        }
        for i in (0..self.snapshots.len()).rev() {
            xml.push_str(if i == 0 {
                "</rootSnapshotList>"
            } else {
                "</childSnapshotList>"
            });
        }
        format!(
            r#"<propSet><name>snapshot</name><val xsi:type="VirtualMachineSnapshotInfo">{xml}</val></propSet>"#
        )
    }
}

async fn sdk(State(st): State<Arc<Mutex<Stub>>>, body: String) -> Response {
    let mut s = st.lock().unwrap();
    if body.contains("RetrieveServiceContent") {
        return env(
            r#"<RetrieveServiceContentResponse xmlns="urn:vim25"><returnval><rootFolder type="Folder">ha-folder-root</rootFolder><propertyCollector type="PropertyCollector">ha-property-collector</propertyCollector><sessionManager type="SessionManager">ha-sessionmgr</sessionManager><virtualDiskManager type="VirtualDiskManager">ha-vdiskmanager</virtualDiskManager><fileManager type="FileManager">ha-nfc-file-manager</fileManager><about><version>8.0.3</version><build>24022510</build><apiType>HostAgent</apiType><apiVersion>8.0.3.0</apiVersion></about></returnval></RetrieveServiceContentResponse>"#,
        );
    }
    if body.contains("<Login ") {
        drop(s);
        let xml = r#"<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><LoginResponse xmlns="urn:vim25"><returnval><key>k</key></returnval></LoginResponse></soapenv:Body></soapenv:Envelope>"#;
        return (
            StatusCode::OK,
            [
                ("content-type", "text/xml"),
                ("set-cookie", "vmware_soap_session=\"warm-stub\"; Path=/"),
            ],
            xml,
        )
            .into_response();
    }
    if body.contains("<ReconfigVM_Task ") {
        let enabled = tag(&body, "changeTrackingEnabled") == Some("true");
        s.reconfig_calls.push(enabled);
        let res = if s.fail_reconfig {
            Err("NotSupported".to_string())
        } else {
            s.cbt_enabled = enabled;
            Ok(String::new())
        };
        let t = s.new_task(res);
        return env(&format!(
            r#"<ReconfigVM_TaskResponse xmlns="urn:vim25"><returnval type="Task">{t}</returnval></ReconfigVM_TaskResponse>"#
        ));
    }
    if body.contains("<CreateSnapshot_Task ") {
        let name = tag(&body, "name").unwrap_or_default().to_string();
        let stage = s.create_count.min(STAGES.len() - 1);
        s.create_count += 1;
        s.next_id += 1;
        let moref = format!("snapshot-{}", s.next_id);
        s.snapshots.push((moref.clone(), name, stage));
        let t = s.new_task(Ok(moref));
        return env(&format!(
            r#"<CreateSnapshot_TaskResponse xmlns="urn:vim25"><returnval type="Task">{t}</returnval></CreateSnapshot_TaskResponse>"#
        ));
    }
    if body.contains("<RemoveSnapshot_Task ") {
        let moref = tag(&body, "_this").unwrap_or_default().to_string();
        s.remove_calls.push(moref.clone());
        s.snapshots.retain(|x| x.0 != moref);
        let t = s.new_task(Ok(String::new()));
        return env(&format!(
            r#"<RemoveSnapshot_TaskResponse xmlns="urn:vim25"><returnval type="Task">{t}</returnval></RemoveSnapshot_TaskResponse>"#
        ));
    }
    if body.contains("<RemoveAllSnapshots_Task ") {
        s.remove_all_calls += 1;
        s.snapshots.clear();
        let t = s.new_task(Ok(String::new()));
        return env(&format!(
            r#"<RemoveAllSnapshots_TaskResponse xmlns="urn:vim25"><returnval type="Task">{t}</returnval></RemoveAllSnapshots_TaskResponse>"#
        ));
    }
    if body.contains("<QueryChangedDiskAreas ") {
        if s.fail_qcda {
            return fault("Error caused by file /vmfs/volumes/ds/vm/vm.vmdk");
        }
        let snap = tag(&body, "snapshot").unwrap_or_default();
        let cid = tag(&body, "changeId").unwrap_or_default();
        let offset: u64 = tag(&body, "startOffset").unwrap_or("0").parse().unwrap();
        let stage = s
            .snapshots
            .iter()
            .find(|x| x.0 == snap)
            .map(|x| x.2)
            .unwrap_or(0);
        let areas: Vec<(u64, u64)> = match (cid, stage) {
            ("*", _) => vec![(0, MIB)],
            ("52 aa bb cc/1", 1) => vec![(131072, 32768), (163840, 32768)],
            ("52 aa bb cc/2", 2) => vec![(524288, 65536)],
            _ => Vec::new(),
        };
        // Antwort deckt bewusst nur bis 512K ab, damit der Client nachfragen muss.
        let end = if offset < 524288 { 524288 } else { MIB };
        let areas_xml: String = areas
            .iter()
            .filter(|(st, _)| *st >= offset && *st < end)
            .map(|(st, l)| {
                format!("<changedArea><start>{st}</start><length>{l}</length></changedArea>")
            })
            .collect();
        return env(&format!(
            r#"<QueryChangedDiskAreasResponse xmlns="urn:vim25"><returnval><startOffset>{offset}</startOffset><length>{}</length>{areas_xml}</returnval></QueryChangedDiskAreasResponse>"#,
            end - offset
        ));
    }
    if body.contains("<ExportSnapshot ") || body.contains("<ExportVm ") {
        let file = if body.contains("<ExportVm ") {
            STAGES[2].export_file
        } else {
            let snap = tag(&body, "_this").unwrap_or_default();
            let stage = s
                .snapshots
                .iter()
                .find(|x| x.0 == snap)
                .map(|x| x.2)
                .unwrap_or(0);
            if s.fail_export_stage.contains(&stage) {
                return fault("Operation not supported for this snapshot");
            }
            STAGES[stage].export_file
        };
        s.next_id += 1;
        let lease = format!("lease-{}", s.next_id);
        s.leases.insert(lease.clone(), file.to_string());
        let method = if body.contains("<ExportVm ") {
            "ExportVm"
        } else {
            "ExportSnapshot"
        };
        return env(&format!(
            r#"<{method}Response xmlns="urn:vim25"><returnval type="HttpNfcLease">{lease}</returnval></{method}Response>"#
        ));
    }
    if body.contains("<RetrievePropertiesEx ") {
        let obj = tag(&body, "obj").unwrap_or_default().to_string();
        if body.contains(r#"<obj type="HttpNfcLease">"#) {
            let file = s.leases.get(&obj).cloned().unwrap_or_default();
            let size = fs::metadata(s.dir.join(&file))
                .map(|m| m.len())
                .unwrap_or(0);
            return env(&format!(
                r#"<RetrievePropertiesExResponse xmlns="urn:vim25"><returnval><objects><obj type="HttpNfcLease">{obj}</obj><propSet><name>state</name><val>ready</val></propSet><propSet><name>info</name><val><deviceUrl><key>/{VM_ID}/VirtualLsiLogicController0:0</key><url>http://*:{}/nfc/{obj}/disk-0.vmdk</url><targetId>disk-0.vmdk</targetId><disk>true</disk><fileSize>{size}</fileSize></deviceUrl></val></propSet></objects></returnval></RetrievePropertiesExResponse>"#,
                s.port
            ));
        }
        if body.contains(r#"<obj type="Task">"#) {
            let props = match s.tasks.get(&obj) {
                Some(Ok(result)) if result.is_empty() => {
                    "<propSet><name>info.state</name><val>success</val></propSet>".to_string()
                }
                Some(Ok(result)) => format!(
                    r#"<propSet><name>info.result</name><val type="VirtualMachineSnapshot" xsi:type="ManagedObjectReference">{result}</val></propSet><propSet><name>info.state</name><val>success</val></propSet>"#
                ),
                Some(Err(f)) => format!(
                    r#"<propSet><name>info.error</name><val xsi:type="LocalizedMethodFault"><fault xsi:type="{f}"/><localizedMessage>The operation is not supported on the object.</localizedMessage></val></propSet><propSet><name>info.state</name><val>error</val></propSet>"#
                ),
                None => "<propSet><name>info.state</name><val>running</val></propSet>".to_string(),
            };
            return env(&format!(
                r#"<RetrievePropertiesExResponse xmlns="urn:vim25"><returnval><objects><obj type="Task">{obj}</obj>{props}</objects></returnval></RetrievePropertiesExResponse>"#
            ));
        }
        if body.contains(r#"<obj type="VirtualMachineSnapshot">"#) {
            let stage = s
                .snapshots
                .iter()
                .find(|x| x.0 == obj)
                .map(|x| x.2)
                .unwrap_or(0);
            let st = &STAGES[stage];
            return env(&format!(
                r#"<RetrievePropertiesExResponse xmlns="urn:vim25"><returnval><objects><obj type="VirtualMachineSnapshot">{obj}</obj><propSet><name>config.hardware.device</name><val xsi:type="ArrayOfVirtualDevice">{}</val></propSet></objects></returnval></RetrievePropertiesExResponse>"#,
                Stub::disk_xml(st.disk_file, st.change_id)
            ));
        }
        let power = if s.powered_on {
            "poweredOn"
        } else {
            "poweredOff"
        };
        if body.contains(r#"<obj type="Datastore">"#) {
            let free = s.free_space.unwrap_or(1 << 40);
            return env(&format!(
                r#"<RetrievePropertiesExResponse xmlns="urn:vim25"><returnval><objects><obj type="Datastore">{obj}</obj><propSet><name>summary.freeSpace</name><val xsi:type="xsd:long">{free}</val></propSet><propSet><name>summary.name</name><val>datastore1</val></propSet></objects></returnval></RetrievePropertiesExResponse>"#
            ));
        }
        if body.contains("<pathSet>datastore</pathSet>") {
            return env(&format!(
                r#"<RetrievePropertiesExResponse xmlns="urn:vim25"><returnval><objects><obj type="VirtualMachine">{VM_ID}</obj><propSet><name>datastore</name><val xsi:type="ArrayOfManagedObjectReference"><ManagedObjectReference type="Datastore" xsi:type="ManagedObjectReference">datastore-11</ManagedObjectReference></val></propSet></objects></returnval></RetrievePropertiesExResponse>"#
            ));
        }
        if body.contains("<pathSet>snapshot</pathSet>") {
            let cbt = s.cbt_enabled;
            let current_cid = if cbt { "52 aa bb cc/9" } else { "" };
            return env(&format!(
                r#"<RetrievePropertiesExResponse xmlns="urn:vim25"><returnval><objects><obj type="VirtualMachine">{VM_ID}</obj><propSet><name>config.changeTrackingEnabled</name><val>{cbt}</val></propSet><propSet><name>config.hardware.device</name><val xsi:type="ArrayOfVirtualDevice">{}</val></propSet><propSet><name>runtime.powerState</name><val>{power}</val></propSet>{}</objects></returnval></RetrievePropertiesExResponse>"#,
                Stub::disk_xml(s.current_file(), current_cid),
                s.snapshot_tree()
            ));
        }
        return env(&format!(
            r#"<RetrievePropertiesExResponse xmlns="urn:vim25"><returnval><objects><obj type="VirtualMachine">{VM_ID}</obj><propSet><name>runtime.powerState</name><val>{power}</val></propSet></objects></returnval></RetrievePropertiesExResponse>"#
        ));
    }
    if body.contains("<MakeDirectory ") {
        assert_eq!(tag(&body, "datacenter"), Some("ha-datacenter"));
        s.mkdir_calls
            .push(tag(&body, "name").unwrap_or_default().to_string());
        return env(r#"<MakeDirectoryResponse xmlns="urn:vim25"/>"#);
    }
    if body.contains("<CopyVirtualDisk_Task ") {
        assert!(body.contains("<diskType>thin</diskType>"), "{body}");
        assert!(body.contains("<capacityKb>1024</capacityKb>"), "{body}");
        assert_eq!(tag(&body, "_this"), Some("ha-vdiskmanager"));
        let src = tag(&body, "sourceName").unwrap_or_default().to_string();
        let dst = tag(&body, "destName").unwrap_or_default().to_string();
        s.copy_calls.push((src.clone(), dst.clone()));
        if s.fail_copy {
            let t = s.new_task(Err("FileLocked".to_string()));
            return env(&format!(
                r#"<CopyVirtualDisk_TaskResponse xmlns="urn:vim25"><returnval type="Task">{t}</returnval></CopyVirtualDisk_TaskResponse>"#
            ));
        }
        // Thin-Clone der eingefrorenen Kette als VMFS-Flat-Disk nachbilden.
        let src_file = src.rsplit('/').next().unwrap().to_string();
        let dst_file = dst.rsplit('/').next().unwrap().to_string();
        let flat = dst_file.replace(".vmdk", "-flat.vmdk");
        run(
            &s.dir,
            "qemu-img",
            &["convert", "-f", "vmdk", "-O", "raw", &src_file, &flat],
        );
        fs::write(
            s.dir.join(&dst_file),
            format!("# Disk DescriptorFile\nversion=1\nCID=fffffffe\nparentCID=ffffffff\ncreateType=\"vmfs\"\n\n# Extent description\nRW 2048 VMFS \"{flat}\"\n"),
        )
        .unwrap();
        let t = s.new_task(Ok(String::new()));
        return env(&format!(
            r#"<CopyVirtualDisk_TaskResponse xmlns="urn:vim25"><returnval type="Task">{t}</returnval></CopyVirtualDisk_TaskResponse>"#
        ));
    }
    if body.contains("<DeleteVirtualDisk_Task ") {
        let name = tag(&body, "name").unwrap_or_default().to_string();
        let file = name.rsplit('/').next().unwrap().to_string();
        let _ = fs::remove_file(s.dir.join(&file));
        let _ = fs::remove_file(s.dir.join(file.replace(".vmdk", "-flat.vmdk")));
        s.delete_disk_calls.push(name);
        let t = s.new_task(Ok(String::new()));
        return env(&format!(
            r#"<DeleteVirtualDisk_TaskResponse xmlns="urn:vim25"><returnval type="Task">{t}</returnval></DeleteVirtualDisk_TaskResponse>"#
        ));
    }
    if body.contains("<DeleteDatastoreFile_Task ") {
        s.delete_file_calls
            .push(tag(&body, "name").unwrap_or_default().to_string());
        let t = s.new_task(Ok(String::new()));
        return env(&format!(
            r#"<DeleteDatastoreFile_TaskResponse xmlns="urn:vim25"><returnval type="Task">{t}</returnval></DeleteDatastoreFile_TaskResponse>"#
        ));
    }
    if body.contains("<ShutdownGuest ") {
        s.powered_on = false;
        return env(r#"<ShutdownGuestResponse xmlns="urn:vim25"/>"#);
    }
    if body.contains("<PowerOnVM_Task ") {
        s.powered_on = true;
        let t = s.new_task(Ok(String::new()));
        return env(&format!(
            r#"<PowerOnVM_TaskResponse xmlns="urn:vim25"><returnval type="Task">{t}</returnval></PowerOnVM_TaskResponse>"#
        ));
    }
    if body.contains("<HttpNfcLease") || body.contains("<Logout ") {
        return env(r#"<OkResponse xmlns="urn:vim25"/>"#);
    }
    (StatusCode::BAD_REQUEST, "unbekannte SOAP-Aktion").into_response()
}

async fn nfc(
    State(st): State<Arc<Mutex<Stub>>>,
    Path((lease, _file)): Path<(String, String)>,
) -> Response {
    let s = st.lock().unwrap();
    match s.leases.get(&lease) {
        Some(f) => (StatusCode::OK, fs::read(s.dir.join(f)).unwrap()).into_response(),
        None => StatusCode::GONE.into_response(),
    }
}

async fn folder(
    State(st): State<Arc<Mutex<Stub>>>,
    Path(path): Path<String>,
    axum::extract::RawQuery(q): axum::extract::RawQuery,
    headers: HeaderMap,
) -> Response {
    let mut s = st.lock().unwrap();
    let q = q.unwrap_or_default();
    assert!(q.contains("dcPath=ha-datacenter"), "dcPath fehlt: {q}");
    assert!(q.contains("dsName=datastore1"), "dsName fehlt: {q}");
    let name = path.rsplit('/').next().unwrap_or_default().to_string();
    s.folder_gets.push(name.clone());
    let locked = s
        .locked_files
        .iter()
        .any(|l| name == *l || name.starts_with(l.trim_end_matches(".vmdk")));
    if locked {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to lock the file").into_response();
    }
    let Ok(data) = fs::read(s.dir.join(&name)) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Some(r) = headers.get("range").and_then(|v| v.to_str().ok()) {
        let (a, b) = r.trim_start_matches("bytes=").split_once('-').unwrap();
        let (a, b): (usize, usize) = (a.parse().unwrap(), b.parse().unwrap());
        return (StatusCode::PARTIAL_CONTENT, data[a..=b].to_vec()).into_response();
    }
    (StatusCode::OK, data).into_response()
}

// ============================================================================
// Testumgebung
// ============================================================================

struct Env {
    _tmp: TempDir,
    stub: Arc<Mutex<Stub>>,
    orch: Orchestrator,
    bundle: Arc<ProviderBundle>,
    client: Arc<VmwareClient>,
    target: Arc<FakeTargetProvider>,
    plan: MigrationPlan,
    staging: PathBuf,
}

async fn setup(configure: impl FnOnce(&mut Stub)) -> Option<Env> {
    if !tools_available() {
        eprintln!("qemu-img/qemu-io fehlen: Warm-Integrationstest uebersprungen.");
        return None;
    }
    let tmp = TempDir::new().unwrap();
    let ds = tmp.path().join("datastore1");
    build_datastore(&ds);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut stub = Stub {
        port: addr.port(),
        dir: ds,
        powered_on: true,
        cbt_enabled: true,
        ..Default::default()
    };
    configure(&mut stub);
    let stub = Arc::new(Mutex::new(stub));
    let app = Router::new()
        .route("/sdk", post(sdk))
        .route("/nfc/{lease}/{file}", get(nfc))
        .route("/folder/{*path}", get(folder))
        .with_state(stub.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let vault = Arc::new(SecretVault::new());
    vault.insert(
        "esxi-warm",
        StoredCredential::VmwareBasic {
            username: "root".to_string(),
            password: Zeroizing::new("stub-pass".to_string()),
        },
    );
    let client = Arc::new(
        VmwareClient::new(
            VmwareConfig {
                connection_id: "esxi-warm".to_string(),
                endpoint: format!("http://{addr}"),
                provider_type: SourceProviderType::VmwareEsxi,
                allowed_hosts: vec!["127.0.0.1".to_string()],
                tls_policy: TlsPinPolicy::default(),
                allow_local_http: true,
                timeout_seconds: 15,
            },
            vault,
        )
        .unwrap(),
    );

    let mut vm = make_vm(VM_ID, "alpine-warm", 301, PowerState::PoweredOn, vec![]);
    vm.moref = Some(VM_ID.to_string());
    let backup_dir = tmp.path().join("backups");
    let mut plan = make_plan(vec![vm], true, Some(backup_dir.clone()));
    plan.source.provider_type = SourceProviderType::VmwareEsxi;
    plan.execution_settings.mode = ExecutionMode::Warm;
    // Erfuellt auch den noch nicht gelockerten Core-Validator.
    plan.source.capabilities.push("cbt_verified".to_string());
    plan.source.capabilities.push("vddk_available".to_string());
    plan.plan_digest = Some(compute_plan_digest(&plan));

    let data_dir = tmp.path().join("data");
    let staging = tmp.path().join("staging");
    for d in [&data_dir, &staging, &backup_dir] {
        fs::create_dir_all(d).unwrap();
    }
    let cfg = RunnerConfig {
        data_dir: data_dir.clone(),
        staging_dir: staging.clone(),
        ..RunnerConfig::default()
    };
    let state = StateStore::open(&data_dir.join("migrate.db")).unwrap();
    let orch = Orchestrator::new(cfg, state);

    let target = Arc::new(FakeTargetProvider::new(
        plan.target.nodes.clone(),
        plan.target.storages.clone(),
        plan.target.networks.clone(),
        StoragePathGuard::new(plan.target.storage_allowlist.clone(), Vec::new()),
    ));
    let guard = StoragePathGuard::new(Vec::new(), Vec::new());
    let bundle = Arc::new(ProviderBundle {
        source_inventory: client.clone(),
        source_control: client.clone(),
        source_export: client.clone(),
        target_inventory: target.clone(),
        target_provisioning: target.clone(),
        backup: Arc::new(LocalDirectoryBackupBackend::new(
            backup_dir,
            Some(guard.clone()),
            Some(staging.clone()),
        )),
        converter: Arc::new(QemuImgConverter::detect(staging.clone(), Some(guard))),
    });
    Some(Env {
        _tmp: tmp,
        stub,
        orch,
        bundle,
        client,
        target,
        plan,
        staging,
    })
}

impl Env {
    async fn run(&self, opts: WarmOptions) -> (String, Result<(), String>) {
        self.orch.set_warm_source(self.client.clone(), opts);
        let (job_id, _) = self
            .orch
            .create_and_prepare_job(&self.plan, "s1", None)
            .unwrap();
        let res = self
            .orch
            .run_job_until_cutover(&job_id, &self.plan, self.bundle.clone())
            .await
            .map_err(|e| e.to_string());
        (job_id, res)
    }

    fn phase(&self, job_id: &str) -> VmPhase {
        let rec = self.orch.state.get_vm_job(job_id, VM_ID).unwrap().unwrap();
        VmPhase::parse(&rec.phase)
    }

    fn details(&self, job_id: &str) -> VmRuntimeDetails {
        let rec = self.orch.state.get_vm_job(job_id, VM_ID).unwrap().unwrap();
        serde_json::from_str(rec.details_json.as_deref().unwrap()).unwrap()
    }

    fn codes(&self, job_id: &str) -> Vec<String> {
        self.orch
            .state
            .events_since(Some(job_id), 0, 10_000)
            .unwrap()
            .into_iter()
            .map(|e| e.code)
            .collect()
    }

    fn staging_raw(&self, job_id: &str) -> Vec<u8> {
        fs::read(
            self.staging
                .join(job_id)
                .join(VM_ID)
                .join("warm-disk-0.raw"),
        )
        .unwrap()
    }

    fn last_error(&self, job_id: &str) -> String {
        let rec = self.orch.state.get_vm_job(job_id, VM_ID).unwrap().unwrap();
        format!("{:?}: {:?}", rec.last_error_code, rec.last_error_message)
    }
}

// ============================================================================
// Tests
// ============================================================================

#[tokio::test]
async fn warm_full_flow_precopy_delta_and_final_patch_match_source() {
    let Some(env) = setup(|s| s.cbt_enabled = false).await else {
        return;
    };
    let (job_id, res) = env.run(WarmOptions::default()).await;
    res.unwrap();
    assert_eq!(
        env.phase(&job_id),
        VmPhase::AwaitingCutover,
        "{}",
        env.last_error(&job_id)
    );

    // Staging-RAW entspricht exakt Basis + Delta 1 + finalem Delta.
    assert!(env.staging_raw(&job_id) == expected_final_raw());

    let codes = env.codes(&job_id);
    for code in [
        "MIG-PHASE-WARM_PRECOPY",
        "MIG-PHASE-WARM_DELTA_SYNC",
        "MIG-PHASE-WARM_CUTOVER",
        "MIG-PHASE-AWAITING_CUTOVER",
        MIG_WARM_CBT_KEPT,
    ] {
        assert!(codes.iter().any(|c| c == code), "fehlt {code}: {codes:?}");
    }
    assert!(!codes.iter().any(|c| c == MIG_WARM_FALLBACK_COLD));

    let det = env.details(&job_id);
    let warm = det.warm.expect("warm state");
    assert!(warm.cbt_enabled_by_runner && !warm.cbt_reverted);
    assert!(warm.phase_c_completed);
    assert_eq!(warm.iterations_done, 1);
    assert!(warm.snapshots.iter().all(|s| s.removed));
    let methods: Vec<(&str, &str)> = warm
        .rounds
        .iter()
        .map(|r| (r.round.as_str(), r.method.as_str()))
        .collect();
    assert_eq!(
        methods,
        vec![
            ("precopy", "export_snapshot"),
            ("delta-1", "delta_file"),
            ("final", "delta_file")
        ],
        "{:?}",
        env.orch
            .state
            .events_since(Some(&job_id), 0, 10_000)
            .unwrap()
            .into_iter()
            .filter(|e| e.code == MIG_WARM_DELTA_FALLBACK_FULL)
            .map(|e| e.message)
            .collect::<Vec<_>>()
    );
    assert_eq!(warm.rounds[1].changed_bytes, 65536);
    assert_eq!(warm.rounds[2].changed_bytes, 65536);
    assert_eq!(det.backup_status, "verified");

    // Quelle: nur CBT geaendert, alle eigenen Snapshots konsolidiert, ausgeschaltet.
    let s = env.stub.lock().unwrap();
    assert_eq!(s.reconfig_calls, vec![true]);
    assert!(s.snapshots.is_empty());
    assert_eq!(s.create_count, 3);
    assert_eq!(s.remove_all_calls, 1);
    assert!(!s.powered_on);
    assert!(s.folder_gets.iter().any(|f| f == "vm-000001.vmdk"));
    assert!(s.folder_gets.iter().any(|f| f == "vm-000002-s001.vmdk"));
    drop(s);

    // Ziel-VM gestoppt angelegt, NICs isoliert.
    let tgt = env.target.get_vm(301).unwrap();
    assert!(!tgt.running);
}

#[tokio::test]
async fn warm_falls_back_to_cold_when_cbt_cannot_be_enabled() {
    let Some(env) = setup(|s| {
        s.cbt_enabled = false;
        s.fail_reconfig = true;
    })
    .await
    else {
        return;
    };
    let (job_id, res) = env.run(WarmOptions::default()).await;
    res.unwrap();
    assert_eq!(
        env.phase(&job_id),
        VmPhase::AwaitingCutover,
        "{}",
        env.last_error(&job_id)
    );
    let codes = env.codes(&job_id);
    assert!(codes.iter().any(|c| c == MIG_WARM_CBT_UNAVAILABLE));
    assert!(codes.iter().any(|c| c == MIG_WARM_FALLBACK_COLD));
    assert!(codes.iter().any(|c| c == "MIG-PHASE-EXPORT"));
    let s = env.stub.lock().unwrap();
    assert_eq!(s.create_count, 0, "ohne CBT darf kein Snapshot entstehen");
    assert!(s.snapshots.is_empty());
}

#[tokio::test]
async fn warm_falls_back_to_cold_and_removes_own_snapshots_on_cbt_query_fault() {
    let Some(env) = setup(|s| s.fail_qcda = true).await else {
        return;
    };
    let (job_id, res) = env.run(WarmOptions::default()).await;
    res.unwrap();
    assert_eq!(env.phase(&job_id), VmPhase::AwaitingCutover);
    let codes = env.codes(&job_id);
    assert!(codes.iter().any(|c| c == MIG_WARM_FALLBACK_COLD));
    let warm = env.details(&job_id).warm.unwrap();
    assert!(warm
        .fallback_reason
        .unwrap()
        .contains(MIG_WARM_CBT_UNAVAILABLE));
    assert!(warm.snapshots.iter().all(|s| s.removed));
    let s = env.stub.lock().unwrap();
    assert!(s.create_count >= 2, "Basis- und Delta-Snapshot angelegt");
    assert!(
        s.snapshots.is_empty(),
        "eigene Snapshots muessen entfernt sein"
    );
}

#[tokio::test]
async fn warm_delta_locked_falls_back_to_full_snapshot_export() {
    let Some(env) = setup(|s| {
        s.locked_files = vec!["vm-000001.vmdk".to_string()];
        s.fail_copy = true;
    })
    .await
    else {
        return;
    };
    let (job_id, res) = env.run(WarmOptions::default()).await;
    res.unwrap();
    assert_eq!(
        env.phase(&job_id),
        VmPhase::AwaitingCutover,
        "{}",
        env.last_error(&job_id)
    );
    assert!(env.staging_raw(&job_id) == expected_final_raw());
    assert!(env
        .codes(&job_id)
        .iter()
        .any(|c| c == MIG_WARM_DELTA_FALLBACK_FULL));
    let warm = env.details(&job_id).warm.unwrap();
    assert_eq!(warm.rounds[1].method, "export_snapshot_fallback");
    assert_eq!(warm.rounds[2].method, "delta_file");
    assert!(!warm.cbt_enabled_by_runner);
}

#[tokio::test]
async fn warm_failure_in_cutover_window_removes_snapshots_and_fails_vm() {
    let Some(env) = setup(|s| {
        s.locked_files = vec!["vm-000002.vmdk".to_string()];
        s.fail_export_stage = vec![2];
        s.fail_copy = true;
    })
    .await
    else {
        return;
    };
    let (job_id, _res) = env.run(WarmOptions::default()).await;
    assert_eq!(env.phase(&job_id), VmPhase::Failed);
    let s = env.stub.lock().unwrap();
    assert!(
        s.snapshots.is_empty(),
        "Kompensation muss Snapshots entfernen"
    );
    assert!(
        !s.powered_on,
        "Quelle bleibt aus; Rueckstart nur per Rollback"
    );
    drop(s);
    let warm = env.details(&job_id).warm.unwrap();
    assert!(!warm.phase_c_completed);
    assert!(warm.snapshots.iter().all(|s| s.removed));
}

#[tokio::test]
async fn warm_resume_cleans_persisted_snapshots_but_never_foreign_ones() {
    let Some(env) = setup(|_| {}).await else {
        return;
    };
    env.orch
        .set_warm_source(env.client.clone(), WarmOptions::default());
    let (job_id, _) = env
        .orch
        .create_and_prepare_job(&env.plan, "s1", None)
        .unwrap();
    {
        let mut s = env.stub.lock().unwrap();
        s.snapshots = vec![
            ("snapshot-90".into(), "nightly".into(), usize::MAX),
            (
                "snapshot-91".into(),
                format!("zlm-warm-base-{job_id}"),
                usize::MAX,
            ),
        ];
    }
    // Absturz simulieren: persistierter Warm-State mit offenem eigenem Snapshot.
    let mut rec = env.orch.state.get_vm_job(&job_id, VM_ID).unwrap().unwrap();
    let mut det: VmRuntimeDetails =
        serde_json::from_str(rec.details_json.as_deref().unwrap()).unwrap();
    det.warm = Some(WarmRuntimeState {
        preexisting_snapshots: vec!["snapshot-90".into()],
        snapshots: vec![WarmSnapshotRecord {
            moref: "snapshot-91".into(),
            name: format!("zlm-warm-base-{job_id}"),
            created_at: "2026-11-30T10:00:00Z".into(),
            removed: false,
        }],
        ..Default::default()
    });
    rec.phase = VmPhase::WarmDeltaSync.as_str().to_string();
    rec.details_json = Some(serde_json::to_string(&det).unwrap());
    env.orch.state.upsert_vm_job(&rec).unwrap();

    let reports = env.orch.reconcile_warm_after_restart().await.unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(
        reports[0].removed_snapshots,
        vec!["snapshot-91".to_string()]
    );
    assert_eq!(
        reports[0].kept_foreign_snapshots,
        vec!["snapshot-90".to_string()]
    );
    assert!(!reports[0].used_remove_all);

    {
        let s = env.stub.lock().unwrap();
        assert_eq!(s.remove_calls, vec!["snapshot-91".to_string()]);
        assert_eq!(s.remove_all_calls, 0);
        assert_eq!(s.snapshots.len(), 1);
        assert_eq!(s.snapshots[0].1, "nightly");
    }
    let warm = env.details(&job_id).warm.unwrap();
    assert!(warm.snapshots.iter().all(|s| s.removed));

    // Zweiter Lauf ist idempotent.
    assert!(env
        .orch
        .reconcile_warm_after_restart()
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn warm_revert_cbt_option_disables_change_tracking_after_cutover() {
    let Some(env) = setup(|s| s.cbt_enabled = false).await else {
        return;
    };
    let opts = WarmOptions {
        revert_cbt_after: true,
        delta_iterations: 1,
        ..WarmOptions::default()
    };
    let (job_id, res) = env.run(opts).await;
    res.unwrap();
    assert_eq!(env.phase(&job_id), VmPhase::AwaitingCutover);
    assert!(env
        .codes(&job_id)
        .iter()
        .any(|c| c == MIG_WARM_CBT_REVERTED));
    let warm = env.details(&job_id).warm.unwrap();
    assert!(warm.cbt_reverted);
    let s = env.stub.lock().unwrap();
    assert_eq!(s.reconfig_calls, vec![true, false]);
    assert!(!s.cbt_enabled);
}

#[tokio::test]
async fn warm_existing_customer_snapshots_fall_back_to_cold_by_policy() {
    let Some(env) = setup(|s| {
        s.snapshots = vec![("snapshot-90".into(), "nightly".into(), usize::MAX)];
    })
    .await
    else {
        return;
    };
    let (job_id, res) = env.run(WarmOptions::default()).await;
    res.unwrap();
    assert_eq!(env.phase(&job_id), VmPhase::AwaitingCutover);
    assert!(env
        .codes(&job_id)
        .iter()
        .any(|c| c == MIG_WARM_FALLBACK_COLD));
    let s = env.stub.lock().unwrap();
    assert_eq!(s.create_count, 0);
    assert_eq!(s.snapshots.len(), 1, "Kunden-Snapshot bleibt unangetastet");
    assert_eq!(s.remove_all_calls, 0);
}

#[tokio::test]
async fn warm_standalone_esxi_uses_clone_range_when_export_and_files_are_blocked() {
    // Live-Befund ESXi 8.0.3 standalone: ExportSnapshot NotSupported, eingefrorene
    // Basis-/Delta-Dateien per /folder gesperrt (HTTP 500).
    let Some(env) = setup(|s| {
        s.fail_export_stage = vec![0, 1, 2];
        s.locked_files = vec!["vm.vmdk".to_string()];
    })
    .await
    else {
        return;
    };
    let (job_id, res) = env.run(WarmOptions::default()).await;
    res.unwrap();
    assert_eq!(
        env.phase(&job_id),
        VmPhase::AwaitingCutover,
        "{}",
        env.last_error(&job_id)
    );
    assert!(env.staging_raw(&job_id) == expected_final_raw());
    let codes = env.codes(&job_id);
    assert!(codes.iter().any(|c| c == MIG_WARM_CLONE_RANGE));
    assert!(!codes.iter().any(|c| c == MIG_WARM_FALLBACK_COLD));

    let warm = env.details(&job_id).warm.unwrap();
    let methods: Vec<&str> = warm.rounds.iter().map(|r| r.method.as_str()).collect();
    assert_eq!(methods, vec!["clone_range", "clone_range", "clone_range"]);
    assert_eq!(warm.rounds[0].transferred_bytes, MIB);
    assert_eq!(warm.rounds[1].transferred_bytes, 65536);
    assert_eq!(warm.rounds[2].transferred_bytes, 65536);
    assert!(warm.pending_clones.is_empty());
    assert!(warm.clone_folders.is_empty());

    let s = env.stub.lock().unwrap();
    assert_eq!(s.copy_calls.len(), 3);
    assert_eq!(s.copy_calls[0].0, "[datastore1] vm/vm.vmdk");
    assert_eq!(s.copy_calls[1].0, "[datastore1] vm/vm-000001.vmdk");
    assert_eq!(s.copy_calls[2].0, "[datastore1] vm/vm-000002.vmdk");
    let folder = format!("[datastore1] zlm-warm-{job_id}");
    assert!(s.copy_calls.iter().all(|(_, d)| d.starts_with(&folder)));
    assert!(s.mkdir_calls.iter().all(|m| *m == folder));
    assert_eq!(s.delete_disk_calls.len(), 3);
    assert_eq!(s.delete_file_calls, vec![folder]);
    assert!(s.snapshots.is_empty());
    let leftovers: Vec<_> = fs::read_dir(&s.dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("disk"))
        .collect();
    assert!(leftovers.is_empty(), "Clones muessen geloescht sein");
}

#[tokio::test]
async fn warm_clone_range_with_low_datastore_space_falls_back_to_cold() {
    let Some(env) = setup(|s| {
        s.fail_export_stage = vec![0, 1, 2];
        s.locked_files = vec!["vm.vmdk".to_string()];
        s.free_space = Some(MIB);
    })
    .await
    else {
        return;
    };
    let (job_id, res) = env.run(WarmOptions::default()).await;
    res.unwrap();
    assert_eq!(env.phase(&job_id), VmPhase::AwaitingCutover);
    assert!(env
        .codes(&job_id)
        .iter()
        .any(|c| c == MIG_WARM_FALLBACK_COLD));
    let warm = env.details(&job_id).warm.unwrap();
    assert!(warm
        .fallback_reason
        .unwrap()
        .contains(MIG_WARM_DATASTORE_SPACE_LOW));
    let s = env.stub.lock().unwrap();
    assert!(s.copy_calls.is_empty());
    assert!(s.snapshots.is_empty());
}
