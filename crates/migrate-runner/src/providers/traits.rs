use std::path::{Path, PathBuf};
use std::pin::Pin;

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::Stream;
use migrate_core::models::{
    DiskFormat, GuestAdaptationPolicy, GuestOsFamily, LicenseStatus, PowerState, SourceDisk,
    SourceProviderType, TargetDiskBus, TargetNetwork, TargetNicModel, TargetNode, TargetStorage,
    VmPlan,
};
use serde::{Deserialize, Serialize};

use crate::error::RunnerError;

/// Async Byte-Stream fuer Disk-Exporte.
pub type DiskByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, RunnerError>> + Send>>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceCapabilities {
    pub provider_type: SourceProviderType,
    pub version: Option<String>,
    pub build: Option<String>,
    pub license_status: LicenseStatus,
    pub supports_http_nfc_export: bool,
    pub supports_cbt: bool,
    pub supports_resume: bool,
    pub unverified_capabilities: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportDiskDescriptor {
    pub device_key: String,
    pub file_name: String,
    pub url: String,
    pub expected_bytes: Option<u64>,
    #[serde(default)]
    pub ssl_thumbprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportLease {
    pub lease_id: String,
    pub vm_stable_id: String,
    pub disks: Vec<ExportDiskDescriptor>,
    pub supports_resume: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetCapabilities {
    pub pve_version: Option<String>,
    pub cluster_name: Option<String>,
    pub quorum_ok: Option<bool>,
    pub supports_api_disk_import: bool,
    pub unverified_capabilities: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetPermissions {
    pub can_allocate_vm: bool,
    pub can_allocate_datastore: bool,
    pub can_audit_sys: bool,
    pub can_manage_power: bool,
    pub missing_privileges: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetTaskInfo {
    pub upid: String,
    pub node: String,
    pub task_type: String,
    pub status: String,
    pub exit_status: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TargetTaskStatus {
    Running,
    Succeeded,
    Failed { exit_status: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum VmidCheckResult {
    Free,
    OwnedByJob {
        job_id: String,
        node: String,
        running: bool,
    },
    Foreign {
        node: String,
        owner_hint: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetNicSpec {
    pub index: u32,
    pub model: TargetNicModel,
    pub bridge: String,
    pub vlan_id: Option<u16>,
    pub mac_address: Option<String>,
    /// Split-Brain-Schutz: waehrend Erstellung & isoliertem Test `true`.
    pub link_down: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateVmSpec {
    pub node: String,
    pub vmid: u32,
    pub name: String,
    pub job_id: String,
    pub vm_stable_id: String,
    pub sockets: u32,
    pub cores: u32,
    pub memory_mb: u64,
    pub cpu_model: String,
    pub machine_type: String,
    pub os_type: String,
    pub bios: String,
    pub efi_storage: Option<String>,
    #[serde(default)]
    pub secure_boot: bool,
    #[serde(default)]
    pub tpm_storage: Option<String>,
    pub nics: Vec<TargetNicSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportDiskSpec {
    pub node: String,
    pub vmid: u32,
    pub device_key: String,
    pub source_file: PathBuf,
    pub target_storage_id: String,
    pub target_mount_path: Option<PathBuf>,
    pub format: DiskFormat,
    pub expected_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportedDiskResult {
    pub upid: String,
    pub volume_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachDiskSpec {
    pub node: String,
    pub vmid: u32,
    pub bus: TargetDiskBus,
    pub slot: u32,
    pub volume_id: String,
    pub bootable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmConfigPatch {
    pub nics: Vec<TargetNicSpec>,
    pub boot_order: Option<String>,
    pub onboot: Option<bool>,
}

// ============================================================================
// Backup Typen
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupEstimate {
    pub required_bytes: u64,
    pub available_bytes: Option<u64>,
    pub sufficient: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupSourceDisk {
    pub device_key: String,
    pub file_name: String,
    pub path: PathBuf,
    pub expected_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupWriteRequest {
    pub job_id: String,
    pub plan_digest: String,
    pub vm: VmPlan,
    pub disks: Vec<BackupSourceDisk>,
    pub verify_after_write: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupFileEntry {
    pub path: String,
    pub device_key: Option<String>,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupManifest {
    pub schema_version: String,
    pub archive_kind: String,
    pub job_id: String,
    pub plan_digest: String,
    pub vm_id: String,
    pub vm_name: String,
    pub created_at: String,
    pub files: Vec<BackupFileEntry>,
    pub vm_metadata: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupWriteResult {
    pub archive_dir: PathBuf,
    pub manifest: BackupManifest,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupVerifyReport {
    pub archive_dir: PathBuf,
    pub valid: bool,
    pub files_checked: usize,
    pub total_bytes: u64,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupRestoreTarget {
    NeutralVmware,
    ProxmoxStaging,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupRestoreRequest {
    pub archive_dir: PathBuf,
    pub destination_dir: PathBuf,
    pub target_mode: BackupRestoreTarget,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupRestoreReport {
    pub archive_dir: PathBuf,
    pub destination_dir: PathBuf,
    pub target_mode: BackupRestoreTarget,
    pub restored_files: Vec<PathBuf>,
    pub verified_before_restore: bool,
    pub next_steps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupSummary {
    pub archive_dir: PathBuf,
    pub job_id: String,
    pub vm_id: String,
    pub vm_name: String,
    pub plan_digest: String,
    pub created_at: String,
    pub file_count: usize,
    pub total_bytes: u64,
}

// ============================================================================
// Converter Typen
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversionInspection {
    pub format: String,
    pub virtual_size_bytes: u64,
    pub actual_size_bytes: u64,
    pub has_backing_file: bool,
    pub safe: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversionEstimate {
    pub estimated_output_bytes: u64,
    pub estimated_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversionRequest {
    pub source_vmdk: PathBuf,
    pub target_file: PathBuf,
    pub target_format: DiskFormat,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversionResult {
    pub output_path: PathBuf,
    pub format: DiskFormat,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestAdaptationRequest {
    pub vm_stable_id: String,
    pub guest_os_family: GuestOsFamily,
    pub policy: GuestAdaptationPolicy,
    pub disk_path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestAdaptationReport {
    pub applied: bool,
    pub policy: GuestAdaptationPolicy,
    pub target_disk_bus: TargetDiskBus,
    pub target_nic_model: TargetNicModel,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversionVerifyReport {
    pub path: PathBuf,
    pub format: DiskFormat,
    pub valid: bool,
    pub size_bytes: u64,
    pub sha256: String,
    pub details: String,
}

// ============================================================================
// Die 7 strikt getrennten Provider-Traits (ADR-0001)
// ============================================================================

/// 1. Read-only Quell-Inventar.
#[async_trait]
pub trait SourceInventory: Send + Sync {
    async fn connect(&self) -> Result<(), RunnerError>;
    async fn capabilities(&self) -> Result<SourceCapabilities, RunnerError>;
    async fn inventory(&self) -> Result<Vec<VmPlan>, RunnerError>;
    async fn inspect_vm(&self, vm_stable_id: &str) -> Result<VmPlan, RunnerError>;
    async fn inspect_disk(
        &self,
        vm_stable_id: &str,
        device_key: &str,
    ) -> Result<SourceDisk, RunnerError>;
    async fn power_state(&self, vm_stable_id: &str) -> Result<PowerState, RunnerError>;
}

/// 2. Kontrollierte Quell-Power-Operationen.
/// BEWUSST KEIN `delete`, KEIN `unregister`, KEIN Disk-Entfernen!
#[async_trait]
pub trait SourceControl: Send + Sync {
    async fn graceful_shutdown(&self, vm_stable_id: &str) -> Result<(), RunnerError>;
    async fn start(&self, vm_stable_id: &str) -> Result<(), RunnerError>;
    /// Harter Power-Off ist ausschliesslich mit `explicit_approval == true` zulaessig.
    async fn hard_poweroff(
        &self,
        vm_stable_id: &str,
        explicit_approval: bool,
    ) -> Result<(), RunnerError>;
}

/// 3. Quell-Export (z.B. vSphere HttpNfcLease).
#[async_trait]
pub trait SourceExport: Send + Sync {
    async fn prepare_export(&self, vm_stable_id: &str) -> Result<ExportLease, RunnerError>;
    async fn open_disk_stream(
        &self,
        lease: &ExportLease,
        disk: &ExportDiskDescriptor,
    ) -> Result<DiskByteStream, RunnerError>;
    async fn heartbeat(&self, lease: &ExportLease, percent: u8) -> Result<(), RunnerError>;
    async fn finish(&self, lease: &ExportLease) -> Result<(), RunnerError>;
    async fn abort(&self, lease: &ExportLease, reason: &str) -> Result<(), RunnerError>;
    fn supports_resume(&self) -> bool;
}

/// 4. Read-only Ziel-Inventar (Proxmox VE).
#[async_trait]
pub trait TargetInventory: Send + Sync {
    async fn nodes(&self) -> Result<Vec<TargetNode>, RunnerError>;
    async fn storage(&self) -> Result<Vec<TargetStorage>, RunnerError>;
    async fn networks(&self) -> Result<Vec<TargetNetwork>, RunnerError>;
    async fn capabilities(&self) -> Result<TargetCapabilities, RunnerError>;
    async fn permissions(&self) -> Result<TargetPermissions, RunnerError>;
    async fn tasks(&self, node: &str) -> Result<Vec<TargetTaskInfo>, RunnerError>;
}

/// 5. Ziel-Provisionierung (Proxmox VE).
/// BEWUSST KEIN automatisches `delete_vm` oder `delete_volume`!
#[async_trait]
pub trait TargetProvisioning: Send + Sync {
    async fn check_vmid(
        &self,
        node: &str,
        vmid: u32,
        job_id: &str,
    ) -> Result<VmidCheckResult, RunnerError>;
    async fn create_stopped_vm(&self, spec: &CreateVmSpec) -> Result<String, RunnerError>;
    async fn import_disk(&self, spec: &ImportDiskSpec) -> Result<ImportedDiskResult, RunnerError>;
    async fn attach_disk(&self, spec: &AttachDiskSpec) -> Result<String, RunnerError>;
    async fn apply_config(
        &self,
        node: &str,
        vmid: u32,
        patch: &VmConfigPatch,
    ) -> Result<String, RunnerError>;
    async fn boot(&self, node: &str, vmid: u32) -> Result<String, RunnerError>;
    async fn stop(&self, node: &str, vmid: u32) -> Result<String, RunnerError>;
    async fn task_status(&self, node: &str, upid: &str) -> Result<TargetTaskStatus, RunnerError>;
}

/// 6. Backup-Backend.
/// BEWUSST KEIN automatisches Loeschen oder Prune!
#[async_trait]
pub trait BackupBackend: Send + Sync {
    async fn estimate(&self, required_bytes: u64) -> Result<BackupEstimate, RunnerError>;
    async fn write(&self, req: &BackupWriteRequest) -> Result<BackupWriteResult, RunnerError>;
    async fn verify(&self, archive_dir: &Path) -> Result<BackupVerifyReport, RunnerError>;
    async fn restore(&self, req: &BackupRestoreRequest)
        -> Result<BackupRestoreReport, RunnerError>;
    async fn list(&self) -> Result<Vec<BackupSummary>, RunnerError>;
}

/// 7. Disk-Konvertierung und Gastanpassung (ausschliesslich auf Staging-Kopien).
#[async_trait]
pub trait Converter: Send + Sync {
    async fn inspect(&self, source_path: &Path) -> Result<ConversionInspection, RunnerError>;
    async fn estimate(
        &self,
        source_path: &Path,
        target_format: DiskFormat,
    ) -> Result<ConversionEstimate, RunnerError>;
    async fn convert(&self, req: &ConversionRequest) -> Result<ConversionResult, RunnerError>;
    async fn guest_adaptation(
        &self,
        req: &GuestAdaptationRequest,
    ) -> Result<GuestAdaptationReport, RunnerError>;
    async fn verify(
        &self,
        converted_path: &Path,
        expected_format: DiskFormat,
    ) -> Result<ConversionVerifyReport, RunnerError>;
}
