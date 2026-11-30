import type {
  ClusterPlacementConfig,
  CutoverPlanningSettings,
  HaPolicy,
  PlacementRule,
  VmHaSettings,
} from './cluster';

export const SOURCE_PROVIDER_TYPES = [
  'vmware_vcenter',
  'vmware_esxi',
  'rvtools_import',
  'vmx_import',
  'unknown',
] as const;
export type SourceProviderType = (typeof SOURCE_PROVIDER_TYPES)[number];

export const LICENSE_STATUSES = [
  'supported',
  'restricted_free_esxi',
  'unverified',
  'unknown',
] as const;
export type LicenseStatus = (typeof LICENSE_STATUSES)[number];

export const TARGET_PROVIDER_TYPES = ['proxmox_ve', 'unknown'] as const;
export type TargetProviderType = (typeof TARGET_PROVIDER_TYPES)[number];

export const TARGET_STORAGE_TYPES = [
  'dir',
  'nfs',
  'cifs',
  'lvmthin',
  'zfspool',
  'rbd',
  'pbs',
  'unknown',
] as const;
export type TargetStorageType = (typeof TARGET_STORAGE_TYPES)[number];

export const BACKUP_BACKEND_TYPES = [
  'nfs',
  'smb',
  'local_directory',
  's3_local',
  'pbs',
] as const;
export type BackupBackendType = (typeof BACKUP_BACKEND_TYPES)[number];

export const EXECUTION_MODES = ['cold', 'warm'] as const;
export type ExecutionMode = (typeof EXECUTION_MODES)[number];

export const SHUTDOWN_POLICIES = [
  'graceful_only',
  'graceful_then_prompt_hard',
] as const;
export type ShutdownPolicy = (typeof SHUTDOWN_POLICIES)[number];

export const MAC_POLICIES = ['preserve', 'regenerate'] as const;
export type MacPolicy = (typeof MAC_POLICIES)[number];

export const VLAN_MODES = ['untagged', 'access', 'trunk', 'unknown'] as const;
export type VlanMode = (typeof VLAN_MODES)[number];

export const DISK_FORMATS = ['raw', 'qcow2'] as const;
export type DiskFormat = (typeof DISK_FORMATS)[number];

export const DISK_CONTROLLER_TYPES = [
  'scsi_lsilogic',
  'scsi_lsisas',
  'scsi_pvscsi',
  'sata',
  'ide',
  'nvme',
  'unknown',
] as const;
export type DiskControllerType = (typeof DISK_CONTROLLER_TYPES)[number];

export const POWER_STATES = [
  'powered_on',
  'powered_off',
  'suspended',
  'unknown',
] as const;
export type PowerState = (typeof POWER_STATES)[number];

export const VMWARE_TOOLS_STATUSES = [
  'running',
  'not_running',
  'not_installed',
  'unknown',
] as const;
export type VmwareToolsStatus = (typeof VMWARE_TOOLS_STATUSES)[number];

export const GUEST_OS_FAMILIES = [
  'linux',
  'windows',
  'bsd',
  'other',
  'unknown',
] as const;
export type GuestOsFamily = (typeof GUEST_OS_FAMILIES)[number];

export const FIRMWARE_TYPES = ['bios', 'uefi', 'unknown'] as const;
export type FirmwareType = (typeof FIRMWARE_TYPES)[number];

export const SPECIAL_WORKLOADS = [
  'none',
  'domain_controller',
  'database',
  'cluster_node',
  'license_server',
  'unknown',
] as const;
export type SpecialWorkload = (typeof SPECIAL_WORKLOADS)[number];

export const EFI_POLICIES = [
  'none',
  'preserve_uefi_no_secure_boot',
  'preserve_uefi_secure_boot',
  'manual_review',
] as const;
export type EfiPolicy = (typeof EFI_POLICIES)[number];

export const TPM_POLICIES = ['none', 'manual_review'] as const;
export type TpmPolicy = (typeof TPM_POLICIES)[number];

export const GUEST_ADAPTATION_POLICIES = [
  'none',
  'emulated_fallback',
  'virtio_verified_drivers',
  'linux_initramfs_policy',
  'virtio_preinstalled_drivers',
] as const;
export type GuestAdaptationPolicy = (typeof GUEST_ADAPTATION_POLICIES)[number];

export const TARGET_DISK_BUSES = ['scsi', 'sata', 'virtio'] as const;
export type TargetDiskBus = (typeof TARGET_DISK_BUSES)[number];

export const TARGET_NIC_MODELS = ['virtio', 'e1000', 'e1000e'] as const;
export type TargetNicModel = (typeof TARGET_NIC_MODELS)[number];

export const DIAGNOSTIC_SEVERITIES = ['blocker', 'warning', 'info'] as const;
export type DiagnosticSeverity = (typeof DIAGNOSTIC_SEVERITIES)[number];

export const PLAN_REQUIRED_FIELDS = [
  'schema_version',
  'plan_id',
  'created_at',
  'source',
  'target',
  'backup_policy',
  'execution_settings',
  'network_mappings',
  'storage_mappings',
  'vms',
] as const;

export interface SourceInfo {
  provider_type: SourceProviderType;
  instance_uuid?: string | null;
  endpoint_label?: string | null;
  vmware_version?: string | null;
  vmware_build?: string | null;
  license_status: LicenseStatus;
  capabilities: string[];
}

export interface TargetNode {
  node_id: string;
  name: string;
  online: boolean;
  cpu_cores?: number | null;
  memory_total_bytes?: number | null;
  memory_free_bytes?: number | null;
  cpu_features: string[];
  existing_vmids: number[];
  existing_macs: string[];
}

export interface TargetStorage {
  storage_id: string;
  storage_type: TargetStorageType;
  shared: boolean;
  nodes: string[];
  content_types: string[];
  supported_formats: string[];
  total_bytes?: number | null;
  available_bytes?: number | null;
  thin_provisioned?: boolean | null;
  mount_path?: string | null;
}

export interface TargetNetwork {
  bridge: string;
  sdn_zone?: string | null;
  nodes: string[];
  vlan_aware?: boolean | null;
  mtu?: number | null;
  is_management: boolean;
}

export interface TargetInfo {
  provider_type: TargetProviderType;
  cluster_name?: string | null;
  endpoint_label?: string | null;
  pve_version?: string | null;
  quorum_ok?: boolean | null;
  storage_allowlist: string[];
  storage_denylist: string[];
  nodes: TargetNode[];
  storages: TargetStorage[];
  networks: TargetNetwork[];
}

export interface BackupPolicy {
  enabled: boolean;
  backend_type?: BackupBackendType | null;
  target_ref?: string | null;
  target_label?: string | null;
  verify_after_write: boolean;
  skip_acknowledged: boolean;
}

export interface MaintenanceWindow {
  start_utc: string;
  end_utc: string;
}

export interface ExecutionSettings {
  mode: ExecutionMode;
  max_parallel_global: number;
  max_parallel_per_host: number;
  max_parallel_per_datastore: number;
  bandwidth_limit_mbps?: number | null;
  storage_reserve_percent: number;
  power_on_target: boolean;
  shutdown_policy: ShutdownPolicy;
  shutdown_timeout_seconds: number;
  mac_policy: MacPolicy;
  isolated_test_bridge?: string | null;
  continue_on_independent_failure: boolean;
  maintenance_window?: MaintenanceWindow | null;
}

export interface NetworkMapping {
  source_network_id: string;
  source_name: string;
  target_bridge: string;
  target_sdn_zone?: string | null;
  vlan_mode: VlanMode;
  target_vlan_id?: number | null;
  mtu?: number | null;
  auto_mapped: boolean;
  justification?: string | null;
}

export interface StorageMapping {
  source_datastore_id: string;
  source_name: string;
  target_storage_id: string;
  target_format?: DiskFormat | null;
  staging_storage_id?: string | null;
  auto_mapped: boolean;
  justification?: string | null;
}

export interface MigrationGroup {
  group_id: string;
  name: string;
  order: number;
  depends_on_groups: string[];
}

export interface SourceDisk {
  device_key: string;
  label?: string | null;
  datastore_id?: string | null;
  datastore_name?: string | null;
  controller_type: DiskControllerType;
  controller_bus?: number | null;
  unit_number?: number | null;
  virtual_size_bytes?: number | null;
  size_gb?: number | null;
  used_bytes?: number | null;
  thin_provisioned?: boolean | null;
  rdm: boolean;
  shared: boolean;
  multiwriter: boolean;
  external_backing?: string | null;
}

export interface SourceNic {
  device_key: string;
  label?: string | null;
  adapter_type?: string | null;
  mac_address?: string | null;
  network_id?: string | null;
  network_name?: string | null;
  vlan_mode: VlanMode;
  vlan_id?: number | null;
  connected?: boolean | null;
  ip_addresses: string[];
}

export interface DiskOverride {
  device_key: string;
  target_storage_id: string;
  target_format?: DiskFormat | null;
  target_bus: TargetDiskBus;
  target_slot?: number | null;
}

export interface NicOverride {
  device_key: string;
  target_bridge: string;
  target_vlan_id?: number | null;
  model: TargetNicModel;
}

export interface VmTargetConfig {
  target_node?: string | null;
  vmid?: number | null;
  cpu_model: string;
  machine_type: string;
  efi_policy: EfiPolicy;
  tpm_policy: TpmPolicy;
  boot_order: string[];
  start_order?: number | null;
  priority: number;
  depends_on_vms: string[];
  migration_group_id?: string | null;
  guest_adaptation_policy: GuestAdaptationPolicy;
  health_checks: string[];
  disk_overrides: DiskOverride[];
  nic_overrides: NicOverride[];
  /** Nur fuer `virtio_preinstalled_drivers` (Windows); fehlt = Standardwerte, aktiv. */
  virtio_activation?: VirtioActivationSettings | null;
}

/** Zweiphasige VirtIO-Treiberaktivierung (SATA-Boot mit Dummy-Disk, dann Umzug nach SCSI). */
export interface VirtioActivationSettings {
  enabled?: boolean;
  activation_timeout_seconds?: number;
  activation_settle_seconds?: number;
  activation_fallback_seconds?: number;
  shutdown_timeout_seconds?: number;
  poll_interval_ms?: number;
  guest_agent?: boolean;
}

export interface VmPlan {
  stable_id: string;
  vcenter_instance_uuid?: string | null;
  moref?: string | null;
  vm_uuid?: string | null;
  name: string;
  selected: boolean;
  datacenter_id?: string | null;
  cluster_id?: string | null;
  host_id?: string | null;
  resource_pool?: string | null;
  tags: string[];
  power_state: PowerState;
  vmware_tools_status: VmwareToolsStatus;
  guest_os?: string | null;
  guest_os_family: GuestOsFamily;
  cpu_sockets?: number | null;
  cpu_cores_per_socket?: number | null;
  numa_nodes?: number | null;
  memory_bytes?: number | null;
  memory_mb?: number | null;
  firmware: FirmwareType;
  secure_boot?: boolean | null;
  tpm_present?: boolean | null;
  encrypted?: boolean | null;
  bitlocker_detected?: boolean | null;
  has_snapshots?: boolean | null;
  snapshot_count?: number | null;
  snapshot_total_bytes?: number | null;
  has_iso_attached?: boolean | null;
  omit_iso_on_target: boolean;
  has_usb_passthrough?: boolean | null;
  has_pci_passthrough?: boolean | null;
  has_vgpu?: boolean | null;
  ha_automation_active?: boolean | null;
  /** vSphere-HA-Einstellungen der VM (optional, Phase 3). */
  ha?: VmHaSettings | null;
  /** Changed Block Tracking an der Quell-VM (Voraussetzung fuer Warm-Sync). */
  change_tracking_enabled?: boolean | null;
  special_workload: SpecialWorkload;
  disks: SourceDisk[];
  nics: SourceNic[];
  target_config: VmTargetConfig;
}

export interface Diagnostic {
  code: string;
  severity: DiagnosticSeverity;
  object_id: string;
  object_type: string;
  message: string;
  cause: string;
  remediation: string;
}

export interface MigrationPlan {
  schema_version: string;
  plan_id: string;
  plan_digest?: string | null;
  created_at: string;
  inventory_captured_at?: string | null;
  inventory_fingerprint?: string | null;
  validation_expires_at?: string | null;
  source: SourceInfo;
  target: TargetInfo;
  backup_policy: BackupPolicy;
  execution_settings: ExecutionSettings;
  network_mappings: NetworkMapping[];
  storage_mappings: StorageMapping[];
  migration_groups: MigrationGroup[];
  vms: VmPlan[];
  diagnostics: Diagnostic[];
  cluster_placement?: ClusterPlacementConfig | null;
  placement_rules?: PlacementRule[];
  ha_policy?: HaPolicy | null;
  cutover_planning?: CutoverPlanningSettings | null;
}

export interface NodeCapacityReport {
  node_id: string;
  node_name: string;
  online: boolean;
  assigned_vm_count: number;
  required_vcpus: number;
  available_cpu_cores?: number | null;
  required_memory_bytes: number;
  memory_total_bytes?: number | null;
  memory_free_bytes?: number | null;
  memory_overcommitted: boolean;
  cpu_overcommit_ratio?: number | null;
}

export interface StorageCapacityReport {
  storage_id: string;
  storage_type: TargetStorageType;
  thin_provisioned?: boolean | null;
  total_bytes?: number | null;
  available_bytes?: number | null;
  virtual_disk_bytes: number;
  actual_used_bytes: number;
  guaranteed_worst_case_bytes: number;
  staging_overhead_bytes: number;
  backup_overhead_bytes: number;
  conversion_overhead_bytes: number;
  reserve_bytes: number;
  total_required_bytes: number;
  exceeds_available: boolean;
  unknown_disk_size_count: number;
}

export interface CapacityReport {
  nodes: NodeCapacityReport[];
  storages: StorageCapacityReport[];
  total_selected_vms: number;
  total_vcpus: number;
  total_memory_bytes: number;
  total_virtual_disk_bytes: number;
  total_used_disk_bytes: number;
  total_worst_case_disk_bytes: number;
  total_overhead_bytes: number;
  storage_reserve_percent: number;
}

export interface ValidationResult {
  diagnostics: Diagnostic[];
  capacity: CapacityReport;
  has_blockers: boolean;
  blocker_count: number;
  warning_count: number;
  info_count: number;
  plan_digest: string;
}

export interface GeneratedVmCommands {
  vm_stable_id: string;
  vm_name: string;
  target_node?: string | null;
  vmid?: number | null;
  commands: string[];
  script: string;
}

export interface GeneratedConfigs {
  vm_commands: GeneratedVmCommands[];
  network_interfaces_proposed: string;
  network_interfaces_diff: string;
  warnings: Diagnostic[];
}

export interface ParseStats {
  format: string;
  sheets_parsed: string[];
  rows_processed: number;
  vms_imported: number;
  disks_imported: number;
  nics_imported: number;
}

export interface ParseResult {
  plan: MigrationPlan;
  diagnostics: Diagnostic[];
  stats: ParseStats;
}

export interface AutoMapResponse {
  plan: MigrationPlan;
  diagnostics: Diagnostic[];
}

export const VM_PHASES = [
  'DRAFT',
  'VALIDATED',
  'AWAITING_APPROVAL',
  'QUEUED',
  'PREFLIGHT',
  'SHUTDOWN',
  'EXPORT',
  'BACKUP',
  'CONVERT',
  'CREATE_TARGET',
  'IMPORT_DISKS',
  'VERIFY_ISOLATED',
  'AWAITING_CUTOVER',
  'CUTOVER',
  'VERIFY_SERVICE',
  'AWAITING_ACCEPTANCE',
  'COMPLETED',
  'PAUSE_REQUESTED',
  'PAUSED',
  'CANCEL_REQUESTED',
  'CANCELLED',
  'FAILED',
  'RECOVERY_REQUIRED',
  'ROLLBACK_REQUESTED',
  'ROLLING_BACK',
  'ROLLED_BACK',
] as const;
export type VmPhase = (typeof VM_PHASES)[number];

export interface Capabilities {
  runner_version: string;
  core_version: string;
  cold_migration_supported: boolean;
  warm_migration_supported: boolean;
  warm_migration_reason: string;
  qemu_img_available: boolean;
  virt_v2v_available: boolean;
  storage_allowlist: string[];
  storage_denylist: string[];
  lan_mode: boolean;
}

export interface RunnerVmState {
  vm_stable_id: string;
  vm_name: string;
  phase: VmPhase;
  progress_percent: number;
  target_node?: string | null;
  target_vmid?: number | null;
  throughput_bytes_per_sec?: number | null;
  eta_min_seconds?: number | null;
  eta_max_seconds?: number | null;
  active_upid?: string | null;
  upids: string[];
  backup_status: 'pending' | 'running' | 'verified' | 'skipped' | 'failed';
  skipped_reason?: string | null;
  last_error?: string | null;
  source_was_powered_on?: boolean | null;
}

export interface RunnerJob {
  job_id: string;
  plan_id: string;
  plan_digest: string;
  phase: VmPhase;
  created_at: string;
  updated_at: string;
  paused: boolean;
  vms: RunnerVmState[];
  last_seq: number;
}

export interface DryRunWriteAction {
  target: 'vmware' | 'proxmox' | 'backup' | 'local_staging';
  object_id: string;
  action: string;
  details: string;
}

export interface DryRunReport {
  plan_digest: string;
  can_start: boolean;
  validation: ValidationResult;
  expected_writes: DryRunWriteAction[];
  estimated_downtime_min_seconds: number;
  estimated_downtime_max_seconds: number;
  backup_required: boolean;
  backup_skip_token_valid: boolean;
}

export interface RunnerEvent {
  seq: number;
  timestamp: string;
  job_id?: string | null;
  vm_stable_id?: string | null;
  level: 'info' | 'warn' | 'error';
  code?: string | null;
  message: string;
  phase?: VmPhase | null;
}

export interface BackupSkipGateRequest {
  plan_digest: string;
  vm_stable_ids: string[];
  risk_acknowledged: boolean;
  reason: string;
}

export interface BackupSkipGateResponse {
  skip_token: string;
  plan_digest: string;
  vm_stable_ids: string[];
  expires_at: string;
}

export interface RunnerConnectionConfig {
  source: {
    provider_type: 'vmware_vcenter' | 'vmware_esxi';
    endpoint: string;
    username: string;
    password: string;
    tls_fingerprint_sha256?: string;
  };
  target: {
    endpoint: string;
    api_token_id: string;
    api_token_secret: string;
    tls_fingerprint_sha256?: string;
  };
}

export interface ConnectionCheckResult {
  endpoint: string;
  ok: boolean;
  tls_verified: boolean;
  observed_fingerprint_sha256?: string | null;
  tls_pin_required: boolean;
  permissions: Array<{ name: string; granted: boolean; detail: string }>;
  error?: string | null;
}

export interface DiscoveryResult {
  plan: MigrationPlan;
  diagnostics: Diagnostic[];
}

export interface SupportBundlePreview {
  job_id: string;
  generated_at: string;
  redacted_fields_count: number;
  files: string[];
  summary_text: string;
}
