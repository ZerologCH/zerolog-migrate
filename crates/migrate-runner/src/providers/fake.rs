use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::http::StatusCode;
use bytes::Bytes;
use futures_util::stream;
use migrate_core::models::{
    LicenseStatus, PowerState, SourceDisk, SourceProviderType, TargetNetwork, TargetNode,
    TargetStorage, VmPlan,
};

use crate::error::{
    RunnerError, MIG_SRC_HARD_POWEROFF_UNAPPROVED, MIG_SRC_LEASE_EXPIRED,
    MIG_SRC_LICENSE_EXPORT_DENIED, MIG_TGT_TASK_FAILED, MIG_TGT_VMID_FOREIGN,
};
use crate::providers::traits::{
    AttachDiskSpec, CreateVmSpec, DiskByteStream, ExportDiskDescriptor, ExportLease,
    ImportDiskSpec, ImportedDiskResult, SourceCapabilities, SourceControl, SourceExport,
    SourceInventory, TargetCapabilities, TargetInventory, TargetNicSpec, TargetPermissions,
    TargetProvisioning, TargetTaskInfo, TargetTaskStatus, VmConfigPatch, VmidCheckResult,
};
use crate::security::StoragePathGuard;

/// Konfigurierbare Fehlerinjektion fuer deterministische Fault- und Recovery-Tests.
#[derive(Debug, Clone)]
pub enum FaultAction {
    Fail {
        code: String,
        message: String,
    },
    Timeout,
    /// Simuliert Absturz/Verbindungsverlust NACH externer Zustandsaenderung (Intent bleibt offen).
    CrashAfterExternalMutation,
    /// Simuliert Absturz/Verbindungsverlust VOR externer Zustandsaenderung.
    CrashBeforeExternalMutation,
    Ambiguous,
    LeaseExpired,
    LicenseDenied,
    NetworkLoss,
}

#[derive(Debug, Clone, Default)]
pub struct FaultPlan {
    /// Schluessel: `"operation"` oder `"operation:vm_id"`.
    pub rules: HashMap<String, FaultAction>,
    /// Optionale einmalige Ausloesung (nach erstem Ausloesen wird die Regel entfernt).
    pub one_shot: HashSet<String>,
}

impl FaultPlan {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inject(&mut self, key: impl Into<String>, action: FaultAction, one_shot: bool) {
        let k = key.into();
        if one_shot {
            self.one_shot.insert(k.clone());
        }
        self.rules.insert(k, action);
    }

    pub fn take_for(&mut self, op: &str, vm_id: Option<&str>) -> Option<FaultAction> {
        if let Some(vid) = vm_id {
            let specific = format!("{op}:{vid}");
            if let Some(act) = self.rules.get(&specific).cloned() {
                if self.one_shot.remove(&specific) {
                    self.rules.remove(&specific);
                }
                return Some(act);
            }
        }
        if let Some(act) = self.rules.get(op).cloned() {
            if self.one_shot.remove(op) {
                self.rules.remove(op);
            }
            return Some(act);
        }
        None
    }
}

fn fault_to_error(op: &str, action: &FaultAction) -> RunnerError {
    match action {
        FaultAction::Fail { code, message } => {
            RunnerError::coded(code.clone(), message.clone(), None, StatusCode::BAD_GATEWAY)
        }
        FaultAction::Timeout => RunnerError::coded(
            MIG_TGT_TASK_FAILED,
            format!("Zeitueberschreitung bei Operation '{op}'."),
            Some("Task-Status am Provider pruefen und Reconciliation durchfuehren.".into()),
            StatusCode::GATEWAY_TIMEOUT,
        ),
        FaultAction::CrashAfterExternalMutation => RunnerError::AmbiguousState(format!(
            "Simulierter Absturz nach externer Mutation in '{op}'."
        )),
        FaultAction::CrashBeforeExternalMutation => {
            RunnerError::Provider(format!("Simulierter Absturz vor Mutation in '{op}'."))
        }
        FaultAction::Ambiguous => {
            RunnerError::AmbiguousState(format!("Unklarer Provider-Zustand waehrend '{op}'."))
        }
        FaultAction::LeaseExpired => RunnerError::coded(
            MIG_SRC_LEASE_EXPIRED,
            format!("HttpNfcLease waehrend '{op}' abgelaufen."),
            Some("Export sauber neu starten (kein ungesichertes Resume).".into()),
            StatusCode::GONE,
        ),
        FaultAction::LicenseDenied => RunnerError::coded(
            MIG_SRC_LICENSE_EXPORT_DENIED,
            "ESXi-Lizenz verweigert ExportVm / HttpNfcLease (RestrictedVersion).",
            Some("Unterstuetzte vSphere-Lizenz oder manuellen OVF/VMX-Import verwenden.".into()),
            StatusCode::FORBIDDEN,
        ),
        FaultAction::NetworkLoss => {
            RunnerError::Provider(format!("Netzwerkverbindung waehrend '{op}' unterbrochen."))
        }
    }
}

// ============================================================================
// FakeSourceProvider
// ============================================================================

#[derive(Debug, Clone)]
struct FakeSourceState {
    vms: HashMap<String, VmPlan>,
    disk_payloads: HashMap<(String, String), Vec<u8>>,
    active_leases: HashMap<String, String>,
    heartbeats: HashMap<String, u32>,
    license_status: LicenseStatus,
    faults: FaultPlan,
    calls: Vec<String>,
}

/// Konfigurierbarer Fake-VMware-Provider mit Audit-Trail und Fehlerinjektion.
#[derive(Clone)]
pub struct FakeSourceProvider {
    state: Arc<Mutex<FakeSourceState>>,
}

impl FakeSourceProvider {
    pub fn new(vms: Vec<VmPlan>) -> Self {
        let mut vm_map = HashMap::new();
        let mut disk_payloads = HashMap::new();
        for vm in vms {
            for disk in &vm.disks {
                // Erzeugt gueltigen minimalen Monolithic-Sparse/Descriptor VMDK-Inhalt fuer Tests
                let default_payload = synthetic_vmdk_bytes(&vm.stable_id, &disk.device_key);
                disk_payloads.insert(
                    (vm.stable_id.clone(), disk.device_key.clone()),
                    default_payload,
                );
            }
            vm_map.insert(vm.stable_id.clone(), vm);
        }
        Self {
            state: Arc::new(Mutex::new(FakeSourceState {
                vms: vm_map,
                disk_payloads,
                active_leases: HashMap::new(),
                heartbeats: HashMap::new(),
                license_status: LicenseStatus::Supported,
                faults: FaultPlan::new(),
                calls: Vec::new(),
            })),
        }
    }

    pub fn set_disk_payload(&self, vm_id: &str, device_key: &str, data: Vec<u8>) {
        self.state
            .lock()
            .unwrap()
            .disk_payloads
            .insert((vm_id.to_string(), device_key.to_string()), data);
    }

    pub fn set_power_state(&self, vm_id: &str, state: PowerState) {
        if let Some(vm) = self.state.lock().unwrap().vms.get_mut(vm_id) {
            vm.power_state = state;
        }
    }

    pub fn set_license_status(&self, status: LicenseStatus) {
        self.state.lock().unwrap().license_status = status;
    }

    pub fn inject_fault(&self, key: impl Into<String>, action: FaultAction, one_shot: bool) {
        self.state
            .lock()
            .unwrap()
            .faults
            .inject(key, action, one_shot);
    }

    pub fn calls(&self) -> Vec<String> {
        self.state.lock().unwrap().calls.clone()
    }

    pub fn clear_calls(&self) {
        self.state.lock().unwrap().calls.clear();
    }

    /// Prueft, dass ausschliesslich Read-Only-Methoden aufgerufen wurden (z.B. fuer Dry-Run).
    pub fn has_mutating_calls(&self) -> bool {
        self.state.lock().unwrap().calls.iter().any(|c| {
            c.starts_with("graceful_shutdown:")
                || c.starts_with("start:")
                || c.starts_with("hard_poweroff:")
                || c.starts_with("prepare_export:")
        })
    }

    pub fn heartbeat_count(&self, lease_id: &str) -> u32 {
        *self
            .state
            .lock()
            .unwrap()
            .heartbeats
            .get(lease_id)
            .unwrap_or(&0)
    }

    fn record_call(&self, entry: String) {
        self.state.lock().unwrap().calls.push(entry);
    }
}

/// Erzeugt eine kompakte, gueltige Text-Descriptor-VMDK-Payload fuer Fake-Provider-Tests.
pub fn synthetic_vmdk_bytes(vm_id: &str, device_key: &str) -> Vec<u8> {
    let body = format!(
        "# Disk DescriptorFile\nversion=1\nCID=fffffffe\nparentCID=ffffffff\ncreateType=\"monolithicFlat\"\n# VM={vm_id} DISK={device_key}\n"
    );
    body.into_bytes()
}

#[async_trait]
impl SourceInventory for FakeSourceProvider {
    async fn connect(&self) -> Result<(), RunnerError> {
        self.record_call("connect".to_string());
        if let Some(f) = self.state.lock().unwrap().faults.take_for("connect", None) {
            return Err(fault_to_error("connect", &f));
        }
        Ok(())
    }

    async fn capabilities(&self) -> Result<SourceCapabilities, RunnerError> {
        self.record_call("capabilities".to_string());
        let st = self.state.lock().unwrap();
        Ok(SourceCapabilities {
            provider_type: SourceProviderType::VmwareVcenter,
            version: Some("8.0.2".to_string()),
            build: Some("22617221".to_string()),
            license_status: st.license_status,
            supports_http_nfc_export: st.license_status != LicenseStatus::RestrictedFreeEsxi,
            supports_cbt: false,
            supports_resume: false,
            unverified_capabilities: vec![
                "export_vm_live_write_throughput".to_string(),
                "warm_cbt_vddk".to_string(),
            ],
        })
    }

    async fn inventory(&self) -> Result<Vec<VmPlan>, RunnerError> {
        self.record_call("inventory".to_string());
        if let Some(f) = self
            .state
            .lock()
            .unwrap()
            .faults
            .take_for("inventory", None)
        {
            return Err(fault_to_error("inventory", &f));
        }
        let mut vms: Vec<VmPlan> = self.state.lock().unwrap().vms.values().cloned().collect();
        vms.sort_by(|a, b| a.stable_id.cmp(&b.stable_id));
        Ok(vms)
    }

    async fn inspect_vm(&self, vm_stable_id: &str) -> Result<VmPlan, RunnerError> {
        self.record_call(format!("inspect_vm:{vm_stable_id}"));
        self.state
            .lock()
            .unwrap()
            .vms
            .get(vm_stable_id)
            .cloned()
            .ok_or_else(|| {
                RunnerError::NotFound(format!("Quell-VM '{vm_stable_id}' nicht gefunden."))
            })
    }

    async fn inspect_disk(
        &self,
        vm_stable_id: &str,
        device_key: &str,
    ) -> Result<SourceDisk, RunnerError> {
        self.record_call(format!("inspect_disk:{vm_stable_id}:{device_key}"));
        let vm = self.inspect_vm(vm_stable_id).await?;
        vm.disks
            .into_iter()
            .find(|d| d.device_key == device_key)
            .ok_or_else(|| {
                RunnerError::NotFound(format!(
                    "Disk '{device_key}' auf Quell-VM '{vm_stable_id}' nicht gefunden."
                ))
            })
    }

    async fn power_state(&self, vm_stable_id: &str) -> Result<PowerState, RunnerError> {
        self.record_call(format!("power_state:{vm_stable_id}"));
        if let Some(f) = self
            .state
            .lock()
            .unwrap()
            .faults
            .take_for("power_state", Some(vm_stable_id))
        {
            return Err(fault_to_error("power_state", &f));
        }
        let st = self.state.lock().unwrap();
        st.vms
            .get(vm_stable_id)
            .map(|v| v.power_state)
            .ok_or_else(|| {
                RunnerError::NotFound(format!("Quell-VM '{vm_stable_id}' nicht gefunden."))
            })
    }
}

#[async_trait]
impl SourceControl for FakeSourceProvider {
    async fn graceful_shutdown(&self, vm_stable_id: &str) -> Result<(), RunnerError> {
        self.record_call(format!("graceful_shutdown:{vm_stable_id}"));
        let fault = self
            .state
            .lock()
            .unwrap()
            .faults
            .take_for("graceful_shutdown", Some(vm_stable_id));
        if let Some(ref f) = fault {
            if !matches!(f, FaultAction::CrashAfterExternalMutation) {
                return Err(fault_to_error("graceful_shutdown", f));
            }
        }

        {
            let mut st = self.state.lock().unwrap();
            let vm = st.vms.get_mut(vm_stable_id).ok_or_else(|| {
                RunnerError::NotFound(format!("Quell-VM '{vm_stable_id}' nicht gefunden."))
            })?;
            vm.power_state = PowerState::PoweredOff;
        }

        if let Some(f) = fault {
            return Err(fault_to_error("graceful_shutdown", &f));
        }
        Ok(())
    }

    async fn start(&self, vm_stable_id: &str) -> Result<(), RunnerError> {
        self.record_call(format!("start:{vm_stable_id}"));
        if let Some(f) = self
            .state
            .lock()
            .unwrap()
            .faults
            .take_for("start", Some(vm_stable_id))
        {
            return Err(fault_to_error("start", &f));
        }
        let mut st = self.state.lock().unwrap();
        let vm = st.vms.get_mut(vm_stable_id).ok_or_else(|| {
            RunnerError::NotFound(format!("Quell-VM '{vm_stable_id}' nicht gefunden."))
        })?;
        vm.power_state = PowerState::PoweredOn;
        Ok(())
    }

    async fn hard_poweroff(
        &self,
        vm_stable_id: &str,
        explicit_approval: bool,
    ) -> Result<(), RunnerError> {
        self.record_call(format!(
            "hard_poweroff:{vm_stable_id}:approved={explicit_approval}"
        ));
        if !explicit_approval {
            return Err(RunnerError::coded(
                MIG_SRC_HARD_POWEROFF_UNAPPROVED,
                "Harter Power-Off der Quell-VM ist ohne explizite Freigabe verboten.",
                Some(
                    "Graceful Shutdown ueber VMware Tools verwenden oder explizit freigeben."
                        .into(),
                ),
                StatusCode::FORBIDDEN,
            ));
        }
        let mut st = self.state.lock().unwrap();
        let vm = st.vms.get_mut(vm_stable_id).ok_or_else(|| {
            RunnerError::NotFound(format!("Quell-VM '{vm_stable_id}' nicht gefunden."))
        })?;
        vm.power_state = PowerState::PoweredOff;
        Ok(())
    }
}

#[async_trait]
impl SourceExport for FakeSourceProvider {
    async fn prepare_export(&self, vm_stable_id: &str) -> Result<ExportLease, RunnerError> {
        self.record_call(format!("prepare_export:{vm_stable_id}"));
        let fault = self
            .state
            .lock()
            .unwrap()
            .faults
            .take_for("prepare_export", Some(vm_stable_id));
        if let Some(f) = fault {
            return Err(fault_to_error("prepare_export", &f));
        }

        let mut st = self.state.lock().unwrap();
        if st.license_status == LicenseStatus::RestrictedFreeEsxi {
            return Err(RunnerError::coded(
                MIG_SRC_LICENSE_EXPORT_DENIED,
                "Kostenlose ESXi-Lizenz erlaubt keinen ExportVm / HttpNfcLease.",
                Some("Manuellen OVF/VMX-Export verwenden.".into()),
                StatusCode::FORBIDDEN,
            ));
        }
        let vm = st.vms.get(vm_stable_id).cloned().ok_or_else(|| {
            RunnerError::NotFound(format!("Quell-VM '{vm_stable_id}' nicht gefunden."))
        })?;

        let lease_id = format!("lease-{}", uuid::Uuid::new_v4().simple());
        st.active_leases
            .insert(lease_id.clone(), vm_stable_id.to_string());
        st.heartbeats.insert(lease_id.clone(), 0);

        let disks = vm
            .disks
            .iter()
            .enumerate()
            .map(|(idx, d)| {
                let payload_len = st
                    .disk_payloads
                    .get(&(vm.stable_id.clone(), d.device_key.clone()))
                    .map(|p| p.len() as u64);
                ExportDiskDescriptor {
                    device_key: d.device_key.clone(),
                    file_name: format!("disk-{idx}.vmdk"),
                    url: format!("https://esxi-fake.local/nfc/{lease_id}/disk-{idx}.vmdk"),
                    expected_bytes: payload_len,
                    ssl_thumbprint: None,
                }
            })
            .collect();

        Ok(ExportLease {
            lease_id,
            vm_stable_id: vm.stable_id,
            disks,
            supports_resume: false,
        })
    }

    async fn open_disk_stream(
        &self,
        lease: &ExportLease,
        disk: &ExportDiskDescriptor,
    ) -> Result<DiskByteStream, RunnerError> {
        self.record_call(format!(
            "open_disk_stream:{}:{}",
            lease.vm_stable_id, disk.device_key
        ));
        let fault = self
            .state
            .lock()
            .unwrap()
            .faults
            .take_for("open_disk_stream", Some(&lease.vm_stable_id));
        if let Some(f) = fault {
            return Err(fault_to_error("open_disk_stream", &f));
        }

        let st = self.state.lock().unwrap();
        if !st.active_leases.contains_key(&lease.lease_id) {
            return Err(RunnerError::coded(
                MIG_SRC_LEASE_EXPIRED,
                format!("Lease '{}' ist nicht mehr aktiv.", lease.lease_id),
                None,
                StatusCode::GONE,
            ));
        }

        let payload = st
            .disk_payloads
            .get(&(lease.vm_stable_id.clone(), disk.device_key.clone()))
            .cloned()
            .unwrap_or_else(|| synthetic_vmdk_bytes(&lease.vm_stable_id, &disk.device_key));

        let chunks: Vec<Result<Bytes, RunnerError>> = payload
            .chunks(16 * 1024)
            .map(|c| Ok(Bytes::copy_from_slice(c)))
            .collect();
        Ok(Box::pin(stream::iter(chunks)))
    }

    async fn heartbeat(&self, lease: &ExportLease, percent: u8) -> Result<(), RunnerError> {
        self.record_call(format!("heartbeat:{}:{percent}", lease.lease_id));
        if let Some(f) = self
            .state
            .lock()
            .unwrap()
            .faults
            .take_for("heartbeat", Some(&lease.vm_stable_id))
        {
            return Err(fault_to_error("heartbeat", &f));
        }
        let mut st = self.state.lock().unwrap();
        if !st.active_leases.contains_key(&lease.lease_id) {
            return Err(RunnerError::coded(
                MIG_SRC_LEASE_EXPIRED,
                format!("Lease '{}' ist abgelaufen.", lease.lease_id),
                None,
                StatusCode::GONE,
            ));
        }
        *st.heartbeats.entry(lease.lease_id.clone()).or_insert(0) += 1;
        Ok(())
    }

    async fn finish(&self, lease: &ExportLease) -> Result<(), RunnerError> {
        self.record_call(format!("finish_export:{}", lease.lease_id));
        if let Some(f) = self
            .state
            .lock()
            .unwrap()
            .faults
            .take_for("finish_export", Some(&lease.vm_stable_id))
        {
            return Err(fault_to_error("finish_export", &f));
        }
        self.state
            .lock()
            .unwrap()
            .active_leases
            .remove(&lease.lease_id);
        Ok(())
    }

    async fn abort(&self, lease: &ExportLease, reason: &str) -> Result<(), RunnerError> {
        self.record_call(format!("abort_export:{}:{reason}", lease.lease_id));
        self.state
            .lock()
            .unwrap()
            .active_leases
            .remove(&lease.lease_id);
        Ok(())
    }

    fn supports_resume(&self) -> bool {
        false
    }
}

// ============================================================================
// FakeTargetProvider (Proxmox VE Simulation)
// ============================================================================

#[derive(Debug, Clone)]
pub struct FakeTargetVm {
    pub node: String,
    pub vmid: u32,
    pub name: String,
    pub owner_job_id: Option<String>,
    pub owner_hint: Option<String>,
    pub running: bool,
    pub nics: Vec<TargetNicSpec>,
    pub attached_disks: HashMap<String, String>,
}

#[derive(Debug, Clone)]
struct FakeTargetState {
    nodes: Vec<TargetNode>,
    storages: Vec<TargetStorage>,
    networks: Vec<TargetNetwork>,
    permissions: TargetPermissions,
    vms: HashMap<u32, FakeTargetVm>,
    tasks: HashMap<String, TargetTaskStatus>,
    quorum_ok: bool,
    storage_guard: StoragePathGuard,
    faults: FaultPlan,
    calls: Vec<String>,
}

/// Konfigurierbarer Fake-Proxmox-Provider mit Ownership-Tracking, StorageGuard und Fehlerinjektion.
#[derive(Clone)]
pub struct FakeTargetProvider {
    state: Arc<Mutex<FakeTargetState>>,
}

impl FakeTargetProvider {
    pub fn new(
        nodes: Vec<TargetNode>,
        storages: Vec<TargetStorage>,
        networks: Vec<TargetNetwork>,
        storage_guard: StoragePathGuard,
    ) -> Self {
        let mut vms = HashMap::new();
        for node in &nodes {
            for &vmid in &node.existing_vmids {
                vms.insert(
                    vmid,
                    FakeTargetVm {
                        node: node.node_id.clone(),
                        vmid,
                        name: format!("existing-vm-{vmid}"),
                        owner_job_id: None,
                        owner_hint: Some("pre-existing-production-vm".to_string()),
                        running: true,
                        nics: Vec::new(),
                        attached_disks: HashMap::new(),
                    },
                );
            }
        }
        Self {
            state: Arc::new(Mutex::new(FakeTargetState {
                nodes,
                storages,
                networks,
                permissions: TargetPermissions {
                    can_allocate_vm: true,
                    can_allocate_datastore: true,
                    can_audit_sys: true,
                    can_manage_power: true,
                    missing_privileges: Vec::new(),
                },
                vms,
                tasks: HashMap::new(),
                quorum_ok: true,
                storage_guard,
                faults: FaultPlan::new(),
                calls: Vec::new(),
            })),
        }
    }

    pub fn inject_fault(&self, key: impl Into<String>, action: FaultAction, one_shot: bool) {
        self.state
            .lock()
            .unwrap()
            .faults
            .inject(key, action, one_shot);
    }

    pub fn add_foreign_vm(&self, node: &str, vmid: u32, hint: &str) {
        self.state.lock().unwrap().vms.insert(
            vmid,
            FakeTargetVm {
                node: node.to_string(),
                vmid,
                name: format!("foreign-{vmid}"),
                owner_job_id: None,
                owner_hint: Some(hint.to_string()),
                running: true,
                nics: Vec::new(),
                attached_disks: HashMap::new(),
            },
        );
    }

    pub fn get_vm(&self, vmid: u32) -> Option<FakeTargetVm> {
        self.state.lock().unwrap().vms.get(&vmid).cloned()
    }

    pub fn calls(&self) -> Vec<String> {
        self.state.lock().unwrap().calls.clone()
    }

    pub fn has_mutating_calls(&self) -> bool {
        self.state.lock().unwrap().calls.iter().any(|c| {
            c.starts_with("create_stopped_vm:")
                || c.starts_with("import_disk:")
                || c.starts_with("attach_disk:")
                || c.starts_with("apply_config:")
                || c.starts_with("boot:")
                || c.starts_with("stop:")
        })
    }

    fn record_call(&self, entry: String) {
        self.state.lock().unwrap().calls.push(entry);
    }
}

#[async_trait]
impl TargetInventory for FakeTargetProvider {
    async fn nodes(&self) -> Result<Vec<TargetNode>, RunnerError> {
        self.record_call("nodes".to_string());
        Ok(self.state.lock().unwrap().nodes.clone())
    }

    async fn storage(&self) -> Result<Vec<TargetStorage>, RunnerError> {
        self.record_call("storage".to_string());
        Ok(self.state.lock().unwrap().storages.clone())
    }

    async fn networks(&self) -> Result<Vec<TargetNetwork>, RunnerError> {
        self.record_call("networks".to_string());
        Ok(self.state.lock().unwrap().networks.clone())
    }

    async fn capabilities(&self) -> Result<TargetCapabilities, RunnerError> {
        self.record_call("capabilities".to_string());
        let st = self.state.lock().unwrap();
        Ok(TargetCapabilities {
            pve_version: Some("8.2.4".to_string()),
            cluster_name: Some("pve-lab-cluster".to_string()),
            quorum_ok: Some(st.quorum_ok),
            supports_api_disk_import: true,
            unverified_capabilities: vec!["pve_live_disk_import_throughput".to_string()],
        })
    }

    async fn permissions(&self) -> Result<TargetPermissions, RunnerError> {
        self.record_call("permissions".to_string());
        Ok(self.state.lock().unwrap().permissions.clone())
    }

    async fn tasks(&self, node: &str) -> Result<Vec<TargetTaskInfo>, RunnerError> {
        self.record_call(format!("tasks:{node}"));
        let st = self.state.lock().unwrap();
        Ok(st
            .tasks
            .iter()
            .map(|(upid, status)| TargetTaskInfo {
                upid: upid.clone(),
                node: node.to_string(),
                task_type: "qm".to_string(),
                status: match status {
                    TargetTaskStatus::Running => "running".to_string(),
                    _ => "stopped".to_string(),
                },
                exit_status: match status {
                    TargetTaskStatus::Succeeded => Some("OK".to_string()),
                    TargetTaskStatus::Failed { exit_status } => Some(exit_status.clone()),
                    TargetTaskStatus::Running => None,
                },
            })
            .collect())
    }
}

#[async_trait]
impl TargetProvisioning for FakeTargetProvider {
    async fn check_vmid(
        &self,
        _node: &str,
        vmid: u32,
        job_id: &str,
    ) -> Result<VmidCheckResult, RunnerError> {
        self.record_call(format!("check_vmid:{vmid}:{job_id}"));
        if let Some(f) = self
            .state
            .lock()
            .unwrap()
            .faults
            .take_for("check_vmid", None)
        {
            return Err(fault_to_error("check_vmid", &f));
        }
        let st = self.state.lock().unwrap();
        match st.vms.get(&vmid) {
            None => Ok(VmidCheckResult::Free),
            Some(vm) => {
                if vm.owner_job_id.as_deref() == Some(job_id) {
                    Ok(VmidCheckResult::OwnedByJob {
                        job_id: job_id.to_string(),
                        node: vm.node.clone(),
                        running: vm.running,
                    })
                } else {
                    Ok(VmidCheckResult::Foreign {
                        node: vm.node.clone(),
                        owner_hint: vm.owner_hint.clone(),
                    })
                }
            }
        }
    }

    async fn create_stopped_vm(&self, spec: &CreateVmSpec) -> Result<String, RunnerError> {
        self.record_call(format!(
            "create_stopped_vm:{}:{}:{}",
            spec.node, spec.vmid, spec.vm_stable_id
        ));
        let fault = self
            .state
            .lock()
            .unwrap()
            .faults
            .take_for("create_stopped_vm", Some(&spec.vm_stable_id));
        if let Some(ref f) = fault {
            if !matches!(f, FaultAction::CrashAfterExternalMutation) {
                return Err(fault_to_error("create_stopped_vm", f));
            }
        }

        let upid = format!(
            "UPID:{}:00001000:00000001:00000001:qmcreate:{}:root@pam:",
            spec.node, spec.vmid
        );
        {
            let mut st = self.state.lock().unwrap();
            if let Some(efi_st) = spec.efi_storage.as_deref() {
                st.storage_guard
                    .check_write_target(Some(efi_st), None, None)?;
            }
            if let Some(existing) = st.vms.get(&spec.vmid) {
                if existing.owner_job_id.as_deref() != Some(spec.job_id.as_str()) {
                    return Err(RunnerError::coded(
                        MIG_TGT_VMID_FOREIGN,
                        format!(
                            "Ziel-VMID {} gehoert bereits einem fremden Objekt ({:?}).",
                            spec.vmid, existing.owner_hint
                        ),
                        Some(
                            "Freie VMID zuweisen; bestehende VMs werden niemals ueberschrieben."
                                .into(),
                        ),
                        StatusCode::CONFLICT,
                    ));
                }
            }
            st.vms.insert(
                spec.vmid,
                FakeTargetVm {
                    node: spec.node.clone(),
                    vmid: spec.vmid,
                    name: spec.name.clone(),
                    owner_job_id: Some(spec.job_id.clone()),
                    owner_hint: Some(format!("zerolog-migrate-job={}", spec.job_id)),
                    running: false,
                    nics: spec.nics.clone(),
                    attached_disks: HashMap::new(),
                },
            );
            st.tasks.insert(upid.clone(), TargetTaskStatus::Succeeded);
        }

        if let Some(f) = fault {
            return Err(fault_to_error("create_stopped_vm", &f));
        }
        Ok(upid)
    }

    async fn import_disk(&self, spec: &ImportDiskSpec) -> Result<ImportedDiskResult, RunnerError> {
        self.record_call(format!(
            "import_disk:{}:{}:{}",
            spec.node, spec.vmid, spec.target_storage_id
        ));
        let fault = self
            .state
            .lock()
            .unwrap()
            .faults
            .take_for("import_disk", None);
        if let Some(ref f) = fault {
            if !matches!(f, FaultAction::CrashAfterExternalMutation) {
                return Err(fault_to_error("import_disk", f));
            }
        }

        let upid = format!(
            "UPID:{}:00001001:00000002:00000002:qmimport:{}:root@pam:",
            spec.node, spec.vmid
        );
        let volume_id = format!(
            "{}:vm-{}-disk-{}",
            spec.target_storage_id,
            spec.vmid,
            spec.device_key.replace(':', "-")
        );

        {
            let mut st = self.state.lock().unwrap();
            let mount_path = spec.target_mount_path.as_deref();
            st.storage_guard
                .check_write_target(Some(&spec.target_storage_id), mount_path, None)?;
            st.tasks.insert(upid.clone(), TargetTaskStatus::Succeeded);
        }

        if let Some(f) = fault {
            return Err(fault_to_error("import_disk", &f));
        }
        Ok(ImportedDiskResult { upid, volume_id })
    }

    async fn attach_disk(&self, spec: &AttachDiskSpec) -> Result<String, RunnerError> {
        self.record_call(format!(
            "attach_disk:{}:{}:{}{}",
            spec.node,
            spec.vmid,
            spec.bus.as_str(),
            spec.slot
        ));
        let upid = format!(
            "UPID:{}:00001002:00000003:00000003:qmconfig:{}:root@pam:",
            spec.node, spec.vmid
        );
        let mut st = self.state.lock().unwrap();
        if let Some(vm) = st.vms.get_mut(&spec.vmid) {
            vm.attached_disks.insert(
                format!("{}{}", spec.bus.as_str(), spec.slot),
                spec.volume_id.clone(),
            );
        }
        st.tasks.insert(upid.clone(), TargetTaskStatus::Succeeded);
        Ok(upid)
    }

    async fn apply_config(
        &self,
        node: &str,
        vmid: u32,
        patch: &VmConfigPatch,
    ) -> Result<String, RunnerError> {
        self.record_call(format!("apply_config:{node}:{vmid}"));
        let fault = self
            .state
            .lock()
            .unwrap()
            .faults
            .take_for("apply_config", None);
        if let Some(ref f) = fault {
            if !matches!(f, FaultAction::CrashAfterExternalMutation) {
                return Err(fault_to_error("apply_config", f));
            }
        }
        let upid = format!("UPID:{node}:00001003:00000004:00000004:qmconfig:{vmid}:root@pam:");
        {
            let mut st = self.state.lock().unwrap();
            if let Some(vm) = st.vms.get_mut(&vmid) {
                if !patch.nics.is_empty() {
                    vm.nics = patch.nics.clone();
                }
            }
            st.tasks.insert(upid.clone(), TargetTaskStatus::Succeeded);
        }
        if let Some(f) = fault {
            return Err(fault_to_error("apply_config", &f));
        }
        Ok(upid)
    }

    async fn boot(&self, node: &str, vmid: u32) -> Result<String, RunnerError> {
        self.record_call(format!("boot:{node}:{vmid}"));
        let fault = self.state.lock().unwrap().faults.take_for("boot", None);
        if let Some(ref f) = fault {
            if !matches!(f, FaultAction::CrashAfterExternalMutation) {
                return Err(fault_to_error("boot", f));
            }
        }
        let upid = format!("UPID:{node}:00001004:00000005:00000005:qmstart:{vmid}:root@pam:");
        {
            let mut st = self.state.lock().unwrap();
            if let Some(vm) = st.vms.get_mut(&vmid) {
                vm.running = true;
            }
            st.tasks.insert(upid.clone(), TargetTaskStatus::Succeeded);
        }
        if let Some(f) = fault {
            return Err(fault_to_error("boot", &f));
        }
        Ok(upid)
    }

    async fn stop(&self, node: &str, vmid: u32) -> Result<String, RunnerError> {
        self.record_call(format!("stop:{node}:{vmid}"));
        if let Some(f) = self.state.lock().unwrap().faults.take_for("stop", None) {
            return Err(fault_to_error("stop", &f));
        }
        let upid = format!("UPID:{node}:00001005:00000006:00000006:qmstop:{vmid}:root@pam:");
        let mut st = self.state.lock().unwrap();
        if let Some(vm) = st.vms.get_mut(&vmid) {
            vm.running = false;
            for nic in &mut vm.nics {
                nic.link_down = true;
            }
        }
        st.tasks.insert(upid.clone(), TargetTaskStatus::Succeeded);
        Ok(upid)
    }

    async fn task_status(&self, _node: &str, upid: &str) -> Result<TargetTaskStatus, RunnerError> {
        self.record_call(format!("task_status:{upid}"));
        if let Some(f) = self
            .state
            .lock()
            .unwrap()
            .faults
            .take_for("task_status", None)
        {
            return Err(fault_to_error("task_status", &f));
        }
        Ok(self
            .state
            .lock()
            .unwrap()
            .tasks
            .get(upid)
            .cloned()
            .unwrap_or(TargetTaskStatus::Succeeded))
    }
}
