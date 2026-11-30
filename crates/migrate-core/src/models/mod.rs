use serde::{Deserialize, Serialize};

use crate::cluster::{
    ClusterPlacementConfig, CutoverPlanningSettings, HaPolicy, PlacementRule, VmHaSettings,
};

fn default_true() -> bool {
    true
}

fn default_one() -> u32 {
    1
}

fn default_max_parallel_global() -> u32 {
    2
}

fn default_storage_reserve_percent() -> u32 {
    15
}

fn default_shutdown_timeout() -> u32 {
    300
}

fn default_cpu_model() -> String {
    "x86-64-v2-AES".to_string()
}

fn default_machine_type() -> String {
    "q35".to_string()
}

fn default_priority() -> u32 {
    50
}

fn default_object_type() -> String {
    "plan".to_string()
}

/// Kanonischer Migrationsplan (Schema v1).
/// Enthaelt niemals Zugangsdaten, Passwoerter, Tokens oder private Schluessel.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationPlan {
    pub schema_version: String,
    pub plan_id: String,
    #[serde(default)]
    pub plan_digest: Option<String>,
    pub created_at: String,
    #[serde(default)]
    pub inventory_captured_at: Option<String>,
    #[serde(default)]
    pub inventory_fingerprint: Option<String>,
    #[serde(default)]
    pub validation_expires_at: Option<String>,
    pub source: SourceInfo,
    pub target: TargetInfo,
    pub backup_policy: BackupPolicy,
    pub execution_settings: ExecutionSettings,
    pub network_mappings: Vec<NetworkMapping>,
    pub storage_mappings: Vec<StorageMapping>,
    #[serde(default)]
    pub migration_groups: Vec<MigrationGroup>,
    pub vms: Vec<VmPlan>,
    #[serde(default)]
    pub diagnostics: Vec<Diagnostic>,
    /// Phase 3: Ziel-Cluster fuer den N+1-Placement-Solver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_placement: Option<ClusterPlacementConfig>,
    /// Phase 3: Affinity-/Anti-Affinity-Regeln (DRS, RVTools oder manuell).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub placement_rules: Vec<PlacementRule>,
    /// Phase 3: Quell-HA/DRS-Zustand und PVE-HA-Uebersetzungsoptionen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ha_policy: Option<HaPolicy>,
    /// Phase 3: Parameter der Cutover-/Wellenplanung.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cutover_planning: Option<CutoverPlanningSettings>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceProviderType {
    VmwareVcenter,
    VmwareEsxi,
    RvtoolsImport,
    VmxImport,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenseStatus {
    Supported,
    RestrictedFreeEsxi,
    Unverified,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceInfo {
    pub provider_type: SourceProviderType,
    #[serde(default)]
    pub instance_uuid: Option<String>,
    #[serde(default)]
    pub endpoint_label: Option<String>,
    #[serde(default)]
    pub vmware_version: Option<String>,
    #[serde(default)]
    pub vmware_build: Option<String>,
    #[serde(default)]
    pub license_status: LicenseStatus,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetProviderType {
    ProxmoxVe,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetInfo {
    pub provider_type: TargetProviderType,
    #[serde(default)]
    pub cluster_name: Option<String>,
    #[serde(default)]
    pub endpoint_label: Option<String>,
    #[serde(default)]
    pub pve_version: Option<String>,
    #[serde(default)]
    pub quorum_ok: Option<bool>,
    #[serde(default)]
    pub storage_allowlist: Vec<String>,
    #[serde(default)]
    pub storage_denylist: Vec<String>,
    #[serde(default)]
    pub nodes: Vec<TargetNode>,
    #[serde(default)]
    pub storages: Vec<TargetStorage>,
    #[serde(default)]
    pub networks: Vec<TargetNetwork>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetNode {
    pub node_id: String,
    pub name: String,
    pub online: bool,
    #[serde(default)]
    pub cpu_cores: Option<u32>,
    #[serde(default)]
    pub memory_total_bytes: Option<u64>,
    #[serde(default)]
    pub memory_free_bytes: Option<u64>,
    #[serde(default)]
    pub cpu_features: Vec<String>,
    #[serde(default)]
    pub existing_vmids: Vec<u32>,
    #[serde(default)]
    pub existing_macs: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetStorageType {
    Dir,
    Nfs,
    Cifs,
    Lvmthin,
    Zfspool,
    Rbd,
    Pbs,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetStorage {
    pub storage_id: String,
    pub storage_type: TargetStorageType,
    pub shared: bool,
    #[serde(default)]
    pub nodes: Vec<String>,
    #[serde(default)]
    pub content_types: Vec<String>,
    #[serde(default)]
    pub supported_formats: Vec<String>,
    #[serde(default)]
    pub total_bytes: Option<u64>,
    #[serde(default)]
    pub available_bytes: Option<u64>,
    #[serde(default)]
    pub thin_provisioned: Option<bool>,
    #[serde(default)]
    pub mount_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetNetwork {
    pub bridge: String,
    #[serde(default)]
    pub sdn_zone: Option<String>,
    pub nodes: Vec<String>,
    #[serde(default)]
    pub vlan_aware: Option<bool>,
    #[serde(default)]
    pub mtu: Option<u32>,
    #[serde(default)]
    pub is_management: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupBackendType {
    Nfs,
    Smb,
    LocalDirectory,
    S3Local,
    Pbs,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupPolicy {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub backend_type: Option<BackupBackendType>,
    #[serde(default)]
    pub target_ref: Option<String>,
    #[serde(default)]
    pub target_label: Option<String>,
    #[serde(default = "default_true")]
    pub verify_after_write: bool,
    #[serde(default)]
    pub skip_acknowledged: bool,
}

impl Default for BackupPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            backend_type: None,
            target_ref: None,
            target_label: None,
            verify_after_write: true,
            skip_acknowledged: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    #[default]
    Cold,
    Warm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShutdownPolicy {
    #[default]
    GracefulOnly,
    GracefulThenPromptHard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MacPolicy {
    #[default]
    Preserve,
    Regenerate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceWindow {
    pub start_utc: String,
    pub end_utc: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionSettings {
    #[serde(default)]
    pub mode: ExecutionMode,
    #[serde(default = "default_max_parallel_global")]
    pub max_parallel_global: u32,
    #[serde(default = "default_one")]
    pub max_parallel_per_host: u32,
    #[serde(default = "default_one")]
    pub max_parallel_per_datastore: u32,
    #[serde(default)]
    pub bandwidth_limit_mbps: Option<u32>,
    #[serde(default = "default_storage_reserve_percent")]
    pub storage_reserve_percent: u32,
    #[serde(default)]
    pub power_on_target: bool,
    #[serde(default)]
    pub shutdown_policy: ShutdownPolicy,
    #[serde(default = "default_shutdown_timeout")]
    pub shutdown_timeout_seconds: u32,
    #[serde(default)]
    pub mac_policy: MacPolicy,
    #[serde(default)]
    pub isolated_test_bridge: Option<String>,
    #[serde(default)]
    pub continue_on_independent_failure: bool,
    #[serde(default)]
    pub maintenance_window: Option<MaintenanceWindow>,
}

impl Default for ExecutionSettings {
    fn default() -> Self {
        Self {
            mode: ExecutionMode::Cold,
            max_parallel_global: default_max_parallel_global(),
            max_parallel_per_host: default_one(),
            max_parallel_per_datastore: default_one(),
            bandwidth_limit_mbps: None,
            storage_reserve_percent: default_storage_reserve_percent(),
            power_on_target: false,
            shutdown_policy: ShutdownPolicy::GracefulOnly,
            shutdown_timeout_seconds: default_shutdown_timeout(),
            mac_policy: MacPolicy::Preserve,
            isolated_test_bridge: None,
            continue_on_independent_failure: false,
            maintenance_window: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VlanMode {
    Untagged,
    Access,
    Trunk,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkMapping {
    pub source_network_id: String,
    pub source_name: String,
    pub target_bridge: String,
    #[serde(default)]
    pub target_sdn_zone: Option<String>,
    pub vlan_mode: VlanMode,
    #[serde(default)]
    pub target_vlan_id: Option<u16>,
    #[serde(default)]
    pub mtu: Option<u32>,
    #[serde(default)]
    pub auto_mapped: bool,
    #[serde(default)]
    pub justification: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskFormat {
    Raw,
    Qcow2,
}

impl DiskFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Qcow2 => "qcow2",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageMapping {
    pub source_datastore_id: String,
    pub source_name: String,
    pub target_storage_id: String,
    #[serde(default)]
    pub target_format: Option<DiskFormat>,
    #[serde(default)]
    pub staging_storage_id: Option<String>,
    #[serde(default)]
    pub auto_mapped: bool,
    #[serde(default)]
    pub justification: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationGroup {
    pub group_id: String,
    pub name: String,
    pub order: u32,
    #[serde(default)]
    pub depends_on_groups: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskControllerType {
    ScsiLsilogic,
    ScsiLsisas,
    ScsiPvscsi,
    Sata,
    Ide,
    Nvme,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceDisk {
    pub device_key: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub datastore_id: Option<String>,
    #[serde(default)]
    pub datastore_name: Option<String>,
    #[serde(default)]
    pub controller_type: DiskControllerType,
    #[serde(default)]
    pub controller_bus: Option<u32>,
    #[serde(default)]
    pub unit_number: Option<u32>,
    #[serde(default)]
    pub virtual_size_bytes: Option<u64>,
    #[serde(default)]
    pub size_gb: Option<f64>,
    #[serde(default)]
    pub used_bytes: Option<u64>,
    #[serde(default)]
    pub thin_provisioned: Option<bool>,
    #[serde(default)]
    pub rdm: bool,
    #[serde(default)]
    pub shared: bool,
    #[serde(default)]
    pub multiwriter: bool,
    #[serde(default)]
    pub external_backing: Option<String>,
}

impl SourceDisk {
    /// Liefert die massgebliche virtuelle Groesse in Bytes, ohne unbekannte Werte still auf 0 zu setzen.
    pub fn effective_virtual_size_bytes(&self) -> Option<u64> {
        if let Some(bytes) = self.virtual_size_bytes {
            return Some(bytes);
        }
        self.size_gb.and_then(|gb| {
            if gb.is_finite() && gb >= 0.0 {
                Some((gb * 1_000_000_000.0).round() as u64)
            } else {
                None
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceNic {
    pub device_key: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub adapter_type: Option<String>,
    #[serde(default)]
    pub mac_address: Option<String>,
    #[serde(default)]
    pub network_id: Option<String>,
    #[serde(default)]
    pub network_name: Option<String>,
    #[serde(default)]
    pub vlan_mode: VlanMode,
    #[serde(default)]
    pub vlan_id: Option<u16>,
    #[serde(default)]
    pub connected: Option<bool>,
    #[serde(default)]
    pub ip_addresses: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerState {
    PoweredOn,
    PoweredOff,
    Suspended,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmwareToolsStatus {
    Running,
    NotRunning,
    NotInstalled,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestOsFamily {
    Linux,
    Windows,
    Bsd,
    Other,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirmwareType {
    Bios,
    Uefi,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpecialWorkload {
    #[default]
    None,
    DomainController,
    Database,
    ClusterNode,
    LicenseServer,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EfiPolicy {
    #[default]
    None,
    PreserveUefiNoSecureBoot,
    /// UEFI mit Secure Boot: OVMF-EFI-Disk mit vorinstallierten Microsoft-Schluesseln
    /// (`pre-enrolled-keys=1`), z. B. fuer Windows Server 2022/2025 und Windows 11.
    PreserveUefiSecureBoot,
    ManualReview,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TpmPolicy {
    #[default]
    None,
    ManualReview,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestAdaptationPolicy {
    #[default]
    None,
    EmulatedFallback,
    VirtioVerifiedDrivers,
    LinuxInitramfsPolicy,
    /// Windows mit im Gast vorinstallierten VirtIO-Treibern (Driver Store), aber ohne
    /// Boot-Start-Eintrag fuer `vioscsi`. Keine Host-Werkzeuge noetig; der Runner aktiviert
    /// die Treiber zweiphasig (Boot von SATA mit VirtIO-Dummy-Disk, dann Umzug nach SCSI).
    VirtioPreinstalledDrivers,
}

fn default_activation_timeout_seconds() -> u64 {
    600
}

fn default_activation_settle_seconds() -> u64 {
    60
}

fn default_activation_fallback_seconds() -> u64 {
    300
}

fn default_activation_shutdown_timeout_seconds() -> u64 {
    300
}

fn default_activation_poll_interval_ms() -> u64 {
    5000
}

/// Zweiphasige VirtIO-Treiberaktivierung fuer Windows (`virtio_preinstalled_drivers`).
///
/// Phase 1 bootet die Ziel-VM isoliert von SATA mit einer temporaeren 1-GiB-Dummy-Disk am
/// virtio-scsi-Controller und VirtIO-NICs, damit Windows `vioscsi`/`netkvm` per PnP bindet
/// und als Boot-Start eintraegt. Phase 2 faehrt per ACPI herunter, haengt die Boot-Disk von
/// `sataX` nach `scsiX` um und entfernt die Dummy-Disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirtioActivationSettings {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Maximale Zeit, in der der QEMU Guest Agent gepingt wird (0 = kein Agent-Polling).
    #[serde(default = "default_activation_timeout_seconds")]
    pub activation_timeout_seconds: u64,
    /// Wartezeit nach erstem Agent-Ping, damit PnP die VirtIO-Treiber bindet.
    #[serde(default = "default_activation_settle_seconds")]
    pub activation_settle_seconds: u64,
    /// Feste Wartezeit, wenn der Agent nie antwortet (zeitbasierte Aktivierung, Warnung).
    #[serde(default = "default_activation_fallback_seconds")]
    pub activation_fallback_seconds: u64,
    /// ACPI-Shutdown-Frist; danach Abbruch ohne Hard-Stop.
    #[serde(default = "default_activation_shutdown_timeout_seconds")]
    pub shutdown_timeout_seconds: u64,
    #[serde(default = "default_activation_poll_interval_ms")]
    pub poll_interval_ms: u64,
    /// `agent: 1` setzen (virtio-serial fuer qemu-ga); ohne Agent im Gast harmlos.
    #[serde(default = "default_true")]
    pub guest_agent: bool,
}

impl Default for VirtioActivationSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            activation_timeout_seconds: default_activation_timeout_seconds(),
            activation_settle_seconds: default_activation_settle_seconds(),
            activation_fallback_seconds: default_activation_fallback_seconds(),
            shutdown_timeout_seconds: default_activation_shutdown_timeout_seconds(),
            poll_interval_ms: default_activation_poll_interval_ms(),
            guest_agent: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetDiskBus {
    #[default]
    Scsi,
    Sata,
    Virtio,
}

impl TargetDiskBus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Scsi => "scsi",
            Self::Sata => "sata",
            Self::Virtio => "virtio",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetNicModel {
    #[default]
    Virtio,
    E1000,
    E1000e,
}

impl TargetNicModel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Virtio => "virtio",
            Self::E1000 => "e1000",
            Self::E1000e => "e1000e",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskOverride {
    pub device_key: String,
    pub target_storage_id: String,
    #[serde(default)]
    pub target_format: Option<DiskFormat>,
    #[serde(default)]
    pub target_bus: TargetDiskBus,
    #[serde(default)]
    pub target_slot: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NicOverride {
    pub device_key: String,
    pub target_bridge: String,
    #[serde(default)]
    pub target_vlan_id: Option<u16>,
    #[serde(default)]
    pub model: TargetNicModel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmTargetConfig {
    #[serde(default)]
    pub target_node: Option<String>,
    #[serde(default)]
    pub vmid: Option<u32>,
    #[serde(default = "default_cpu_model")]
    pub cpu_model: String,
    #[serde(default = "default_machine_type")]
    pub machine_type: String,
    #[serde(default)]
    pub efi_policy: EfiPolicy,
    #[serde(default)]
    pub tpm_policy: TpmPolicy,
    #[serde(default)]
    pub boot_order: Vec<String>,
    #[serde(default)]
    pub start_order: Option<u32>,
    #[serde(default = "default_priority")]
    pub priority: u32,
    #[serde(default)]
    pub depends_on_vms: Vec<String>,
    #[serde(default)]
    pub migration_group_id: Option<String>,
    #[serde(default)]
    pub guest_adaptation_policy: GuestAdaptationPolicy,
    #[serde(default)]
    pub health_checks: Vec<String>,
    #[serde(default)]
    pub disk_overrides: Vec<DiskOverride>,
    #[serde(default)]
    pub nic_overrides: Vec<NicOverride>,
    /// Nur fuer `virtio_preinstalled_drivers` (Windows); fehlt = Standardwerte, aktiv.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtio_activation: Option<VirtioActivationSettings>,
}

impl VmTargetConfig {
    /// Wirksame Aktivierungseinstellungen, falls die zweiphasige Aktivierung fuer diese
    /// Windows-VM laeuft (`virtio_preinstalled_drivers` und nicht abgeschaltet).
    pub fn effective_virtio_activation(
        &self,
        guest_os_family: GuestOsFamily,
    ) -> Option<VirtioActivationSettings> {
        if guest_os_family != GuestOsFamily::Windows
            || self.guest_adaptation_policy != GuestAdaptationPolicy::VirtioPreinstalledDrivers
        {
            return None;
        }
        let settings = self.virtio_activation.clone().unwrap_or_default();
        settings.enabled.then_some(settings)
    }
}

impl Default for VmTargetConfig {
    fn default() -> Self {
        Self {
            target_node: None,
            vmid: None,
            cpu_model: default_cpu_model(),
            machine_type: default_machine_type(),
            efi_policy: EfiPolicy::None,
            tpm_policy: TpmPolicy::None,
            boot_order: Vec::new(),
            start_order: None,
            priority: default_priority(),
            depends_on_vms: Vec::new(),
            migration_group_id: None,
            guest_adaptation_policy: GuestAdaptationPolicy::None,
            health_checks: Vec::new(),
            disk_overrides: Vec::new(),
            nic_overrides: Vec::new(),
            virtio_activation: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmPlan {
    pub stable_id: String,
    #[serde(default)]
    pub vcenter_instance_uuid: Option<String>,
    #[serde(default)]
    pub moref: Option<String>,
    #[serde(default)]
    pub vm_uuid: Option<String>,
    pub name: String,
    #[serde(default = "default_true")]
    pub selected: bool,
    #[serde(default)]
    pub datacenter_id: Option<String>,
    #[serde(default)]
    pub cluster_id: Option<String>,
    #[serde(default)]
    pub host_id: Option<String>,
    #[serde(default)]
    pub resource_pool: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub power_state: PowerState,
    #[serde(default)]
    pub vmware_tools_status: VmwareToolsStatus,
    #[serde(default)]
    pub guest_os: Option<String>,
    #[serde(default)]
    pub guest_os_family: GuestOsFamily,
    #[serde(default)]
    pub cpu_sockets: Option<u32>,
    #[serde(default)]
    pub cpu_cores_per_socket: Option<u32>,
    #[serde(default)]
    pub numa_nodes: Option<u32>,
    #[serde(default)]
    pub memory_bytes: Option<u64>,
    #[serde(default)]
    pub memory_mb: Option<u64>,
    #[serde(default)]
    pub firmware: FirmwareType,
    #[serde(default)]
    pub secure_boot: Option<bool>,
    #[serde(default)]
    pub tpm_present: Option<bool>,
    #[serde(default)]
    pub encrypted: Option<bool>,
    #[serde(default)]
    pub bitlocker_detected: Option<bool>,
    #[serde(default)]
    pub has_snapshots: Option<bool>,
    #[serde(default)]
    pub snapshot_count: Option<u32>,
    #[serde(default)]
    pub snapshot_total_bytes: Option<u64>,
    #[serde(default)]
    pub has_iso_attached: Option<bool>,
    #[serde(default)]
    pub omit_iso_on_target: bool,
    #[serde(default)]
    pub has_usb_passthrough: Option<bool>,
    #[serde(default)]
    pub has_pci_passthrough: Option<bool>,
    #[serde(default)]
    pub has_vgpu: Option<bool>,
    #[serde(default)]
    pub ha_automation_active: Option<bool>,
    #[serde(default)]
    pub special_workload: SpecialWorkload,
    /// Phase 3: vSphere-HA-Einstellungen der VM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ha: Option<VmHaSettings>,
    /// Phase 3: Changed Block Tracking (`config.changeTrackingEnabled`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_tracking_enabled: Option<bool>,
    pub disks: Vec<SourceDisk>,
    pub nics: Vec<SourceNic>,
    #[serde(default)]
    pub target_config: VmTargetConfig,
}

impl VmPlan {
    /// Berechnet die effektive RAM-Groesse in Bytes ohne stille Nullwerte.
    pub fn effective_memory_bytes(&self) -> Option<u64> {
        if let Some(bytes) = self.memory_bytes {
            return Some(bytes);
        }
        self.memory_mb.map(|mb| mb.saturating_mul(1024 * 1024))
    }

    /// Berechnet die gesamte vCPU-Anzahl (`sockets * cores_per_socket`).
    pub fn total_vcpus(&self) -> Option<u32> {
        match (self.cpu_sockets, self.cpu_cores_per_socket) {
            (Some(s), Some(c)) => Some(s.saturating_mul(c)),
            (Some(s), None) => Some(s),
            (None, Some(c)) => Some(c),
            (None, None) => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Blocker,
    Warning,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnostic {
    pub code: String,
    pub severity: DiagnosticSeverity,
    pub object_id: String,
    #[serde(default = "default_object_type")]
    pub object_type: String,
    pub message: String,
    pub cause: String,
    pub remediation: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NodeCapacityReport {
    pub node_id: String,
    pub node_name: String,
    pub online: bool,
    pub assigned_vm_count: usize,
    pub required_vcpus: u64,
    pub available_cpu_cores: Option<u32>,
    pub required_memory_bytes: u64,
    pub memory_total_bytes: Option<u64>,
    pub memory_free_bytes: Option<u64>,
    pub memory_overcommitted: bool,
    pub cpu_overcommit_ratio: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageCapacityReport {
    pub storage_id: String,
    pub storage_type: TargetStorageType,
    pub thin_provisioned: Option<bool>,
    pub total_bytes: Option<u64>,
    pub available_bytes: Option<u64>,
    pub virtual_disk_bytes: u64,
    pub actual_used_bytes: u64,
    pub guaranteed_worst_case_bytes: u64,
    pub staging_overhead_bytes: u64,
    pub backup_overhead_bytes: u64,
    pub conversion_overhead_bytes: u64,
    pub reserve_bytes: u64,
    pub total_required_bytes: u64,
    pub exceeds_available: bool,
    pub unknown_disk_size_count: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CapacityReport {
    pub nodes: Vec<NodeCapacityReport>,
    pub storages: Vec<StorageCapacityReport>,
    pub total_selected_vms: usize,
    pub total_vcpus: u64,
    pub total_memory_bytes: u64,
    pub total_virtual_disk_bytes: u64,
    pub total_used_disk_bytes: u64,
    pub total_worst_case_disk_bytes: u64,
    pub total_overhead_bytes: u64,
    pub storage_reserve_percent: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ValidationResult {
    pub diagnostics: Vec<Diagnostic>,
    pub capacity: CapacityReport,
    pub has_blockers: bool,
    pub blocker_count: usize,
    pub warning_count: usize,
    pub info_count: usize,
    pub plan_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedVmCommands {
    pub vm_stable_id: String,
    pub vm_name: String,
    pub target_node: Option<String>,
    pub vmid: Option<u32>,
    pub commands: Vec<String>,
    pub script: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedConfigs {
    pub vm_commands: Vec<GeneratedVmCommands>,
    pub network_interfaces_proposed: String,
    pub network_interfaces_diff: String,
    pub warnings: Vec<Diagnostic>,
    /// Phase 3: `ha-manager`-Skript, nur wenn HA-Richtlinie oder Platzierungsregeln im Plan stehen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ha_script: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseStats {
    pub format: String,
    pub sheets_parsed: Vec<String>,
    pub rows_processed: usize,
    pub vms_imported: usize,
    pub disks_imported: usize,
    pub nics_imported: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParseResult {
    pub plan: MigrationPlan,
    pub diagnostics: Vec<Diagnostic>,
    pub stats: ParseStats,
}
