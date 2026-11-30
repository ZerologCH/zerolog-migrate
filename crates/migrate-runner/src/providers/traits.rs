use std::collections::BTreeMap;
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
    /// `agent: 1` (virtio-serial fuer qemu-ga), z. B. fuer die Windows-VirtIO-Aktivierung.
    #[serde(default)]
    pub guest_agent: bool,
    /// Temporaere Dummy-Disk am virtio-scsi-Controller (Windows-VirtIO-Aktivierung).
    #[serde(default)]
    pub activation_dummy_disk: Option<DummyDiskSpec>,
}

/// Neu allokierte Dummy-Disk `scsi<slot>=<storage>:<size_gib>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DummyDiskSpec {
    pub storage_id: String,
    pub slot: u32,
    pub size_gib: u32,
}

/// Laufzustand einer Ziel-VM (`GET .../status/current`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetVmRunState {
    Running,
    Stopped,
    Other(String),
}

/// Ergebnis der Dummy-Disk-Entfernung.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DummyDiskRemoval {
    /// Abgehaengt und Volume (als `unusedN`) geloescht.
    Removed,
    /// Weder als Slot noch als `unusedN` vorhanden (bereits entfernt, idempotent).
    AlreadyAbsent,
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

    // --- Windows-VirtIO-Aktivierung (zweiphasig, `virtio_preinstalled_drivers`) ---

    /// Aktuelle VM-Konfiguration (`GET .../config`), Werte als Strings.
    async fn vm_config(
        &self,
        node: &str,
        vmid: u32,
    ) -> Result<BTreeMap<String, String>, RunnerError>;
    async fn vm_run_state(&self, node: &str, vmid: u32) -> Result<TargetVmRunState, RunnerError>;
    /// QEMU-Guest-Agent-Ping. `Ok(false)`, solange kein Agent antwortet.
    async fn agent_ping(&self, node: &str, vmid: u32) -> Result<bool, RunnerError>;
    /// ACPI-/Agent-Shutdown ohne Hard-Stop (`forceStop=0`); liefert die UPID ohne zu warten.
    async fn shutdown(
        &self,
        node: &str,
        vmid: u32,
        timeout_seconds: u64,
    ) -> Result<String, RunnerError>;
    /// Haengt ein Volume von `from_dev` nach `to_dev` um (ein Config-Update, danach Pruefung).
    async fn move_disk_slot(
        &self,
        node: &str,
        vmid: u32,
        from_dev: &str,
        to_dev: &str,
        volume_id: &str,
    ) -> Result<(), RunnerError>;
    /// Entfernt NUR die selbst angelegte Dummy-Disk (Abgleich per Volume-ID): `delete=<dev>`,
    /// danach das entstandene `unusedN` mit genau dieser Volume-ID. Einzige Ausnahme vom
    /// Verbot automatischer Volume-Loeschung.
    async fn remove_activation_dummy_disk(
        &self,
        node: &str,
        vmid: u32,
        dev: &str,
        volume_id: &str,
    ) -> Result<DummyDiskRemoval, RunnerError>;
}

/// Volume-ID aus einem PVE-Disk-Wert (`local-lvm:vm-100-disk-1,size=1G` -> `local-lvm:vm-100-disk-1`).
pub fn pve_volume_id(value: &str) -> &str {
    value.split(',').next().unwrap_or(value).trim()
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

// ============================================================================
// Phase 3: Ziel-Cluster, Placement-Inventar und Proxmox-HA (Trait 8)
// ============================================================================

/// Ein Cluster-Mitglied aus `GET /cluster/status` (`type=node`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetClusterNode {
    pub name: String,
    pub nodeid: Option<u32>,
    pub online: bool,
    pub ip: Option<String>,
    /// Node, auf dem der angesprochene API-Endpunkt laeuft.
    pub local: bool,
}

/// Cluster-/Quorum-Zustand des Ziel-PVE.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetClusterStatus {
    /// `None` bei Standalone-Node (kein `type=cluster`-Eintrag).
    pub cluster_name: Option<String>,
    pub quorate: bool,
    pub nodes: Vec<TargetClusterNode>,
    pub node_count: u32,
    /// `GET /cluster/status` liefert keine Expected Votes; nur gesetzt, wenn eine Quelle sie
    /// nennt (z. B. kuenftige PVE-Versionen oder Fake-Provider).
    pub expected_votes: Option<u32>,
}

impl TargetClusterStatus {
    /// Blocker-Text, falls ein Mehr-Node-Cluster kein Quorum hat (vor jeder Schreiboperation).
    pub fn quorum_blocker(&self) -> Option<String> {
        if self.node_count > 1 && !self.quorate {
            let online = self.nodes.iter().filter(|n| n.online).count();
            Some(format!(
                "Proxmox-Cluster '{}' hat kein Quorum ({online}/{} Nodes online).",
                self.cluster_name.as_deref().unwrap_or("?"),
                self.node_count
            ))
        } else {
            None
        }
    }
}

/// Kapazitaet eines Storages auf einem Node (`GET /nodes/{n}/storage/{s}/status`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacementStorageCapacity {
    pub storage_id: String,
    pub node: String,
    pub shared: bool,
    pub active: bool,
    pub total_bytes: u64,
    pub avail_bytes: u64,
}

/// Live-Inventar fuer `plan.cluster_placement` (Placement-Solver-Eingabe).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetPlacementInventory {
    pub nodes: Vec<migrate_core::cluster::PlacementNode>,
    pub storages: Vec<PlacementStorageCapacity>,
    /// Summe der freien Kapazitaet aller angefragten Shared-Storages (je Storage einmal) in GiB.
    pub shared_storage_gb: u64,
    pub storage_ids: Vec<String>,
}

impl TargetPlacementInventory {
    /// Vorschlag fuer `plan.cluster_placement` mit den Standardwerten des Vertragstyps.
    pub fn suggested_cluster_placement(&self) -> migrate_core::cluster::ClusterPlacementConfig {
        migrate_core::cluster::ClusterPlacementConfig {
            nodes: self.nodes.clone(),
            cpu_overcommit_percent: 400,
            ram_overcommit_percent: 100,
            storage_overcommit_percent: 100,
            ram_reserve_mb_per_node: 2048,
            shared_storage_gb: self.shared_storage_gb,
            require_n_plus_one: true,
            strategy: migrate_core::cluster::PlacementStrategy::Balanced,
        }
    }
}

/// Beobachtete HA-Ressource (`GET /cluster/ha/resources`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedHaResource {
    pub sid: String,
    /// Normalisiert: `enabled` -> `started`.
    pub state: String,
    pub group: Option<String>,
    pub max_restart: Option<u32>,
    pub max_relocate: Option<u32>,
    pub comment: Option<String>,
}

/// Beobachtete HA-Gruppe (`GET /cluster/ha/groups`, nur PVE < 9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedHaGroup {
    pub group: String,
    pub nodes: Vec<(String, u32)>,
    pub restricted: bool,
    pub nofailback: bool,
    pub comment: Option<String>,
}

/// Beobachtete HA-Regel (`GET /cluster/ha/rules`, PVE >= 9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedHaRule {
    pub rule: String,
    /// `node-affinity` | `resource-affinity` (unbekannte Typen bleiben roh erhalten).
    pub rule_type: String,
    pub resources: Vec<String>,
    pub nodes: Vec<(String, u32)>,
    pub strict: bool,
    pub affinity: Option<String>,
    pub disable: bool,
    pub comment: Option<String>,
}

/// Laufzeitstatus eines HA-Dienstes (`GET /cluster/ha/status/current`, `type=service`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedHaServiceStatus {
    pub sid: String,
    pub node: Option<String>,
    pub state: Option<String>,
    pub crm_state: Option<String>,
    pub request_state: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HaSnapshot {
    pub pve_major: Option<u32>,
    pub resources: Vec<ObservedHaResource>,
    pub groups: Vec<ObservedHaGroup>,
    /// `false`, wenn `/cluster/ha/groups` fehlt/deprecated ist (PVE 9 nach Migration).
    pub groups_supported: bool,
    pub rules: Vec<ObservedHaRule>,
    /// `false`, wenn `/cluster/ha/rules` fehlt (PVE < 9).
    pub rules_supported: bool,
    pub services: Vec<ObservedHaServiceStatus>,
    pub ha_quorum_ok: Option<bool>,
    pub master_node: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaObjectKind {
    Group,
    Rule,
    Resource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaApplyOutcome {
    Create,
    Update,
    Skip,
    Conflict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaApplyAction {
    pub kind: HaObjectKind,
    pub id: String,
    pub outcome: HaApplyOutcome,
    pub detail: String,
    /// Form-Parameter des POST/PUT (leer bei Skip/Conflict). Enthalten keine Geheimnisse.
    pub params: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HaApplyReport {
    pub dry_run: bool,
    pub created: Vec<String>,
    pub updated: Vec<String>,
    pub skipped: Vec<String>,
    pub conflicts: Vec<String>,
    pub actions: Vec<HaApplyAction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HaVerifyReport {
    pub ok: bool,
    pub checked: usize,
    pub missing: Vec<String>,
    pub mismatched: Vec<String>,
    /// Ressourcen, die im HA-Manager-Status (noch) nicht den angeforderten Zustand zeigen.
    pub status_pending: Vec<String>,
    pub polls: u32,
    pub elapsed_ms: u64,
}

/// Rechte-Preflight `ha_write` (nur wenn eine HA-Uebersetzung angewendet wird).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaPermissionPreflight {
    pub check: String,
    pub ok: bool,
    pub missing_privileges: Vec<String>,
}

/// 8. Ziel-Cluster-Zustand, Placement-Inventar und Proxmox-HA-Konfiguration.
/// BEWUSST KEIN Entfernen fremder HA-Objekte; Updates nur fuer eigene Objekte
/// (Kommentar beginnt mit `zerolog-migrate`).
#[async_trait]
pub trait TargetClusterHa: Send + Sync {
    async fn cluster_status(&self) -> Result<TargetClusterStatus, RunnerError>;
    async fn placement_nodes(
        &self,
        storage_ids: &[String],
    ) -> Result<TargetPlacementInventory, RunnerError>;
    async fn ha_snapshot(&self) -> Result<HaSnapshot, RunnerError>;
    async fn ha_write_preflight(&self) -> Result<HaPermissionPreflight, RunnerError>;
    /// Wie `apply_ha`, aber ohne Schreibzugriff (Konflikte werden nur gemeldet).
    async fn preview_ha(
        &self,
        translation: &migrate_core::cluster::HaTranslation,
    ) -> Result<HaApplyReport, RunnerError>;
    async fn apply_ha(
        &self,
        translation: &migrate_core::cluster::HaTranslation,
    ) -> Result<HaApplyReport, RunnerError>;
    async fn verify_ha(
        &self,
        translation: &migrate_core::cluster::HaTranslation,
        timeout: std::time::Duration,
    ) -> Result<HaVerifyReport, RunnerError>;
}

/// Read-only Quell-Cluster-Inventar (vCenter HA/DRS). Standalone-ESXi liefert `(None, [])`.
#[async_trait]
pub trait SourceClusterInventory: Send + Sync {
    async fn cluster_ha_inventory(
        &self,
    ) -> Result<
        (
            Option<migrate_core::cluster::HaPolicy>,
            Vec<migrate_core::cluster::PlacementRule>,
        ),
        RunnerError,
    >;
}
