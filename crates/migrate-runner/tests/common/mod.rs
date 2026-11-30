#![allow(dead_code)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use migrate_core::models::{
    BackupBackendType, BackupPolicy, DiskControllerType, DiskFormat, EfiPolicy, ExecutionMode,
    ExecutionSettings, FirmwareType, GuestAdaptationPolicy, GuestOsFamily, LicenseStatus,
    MacPolicy, MigrationPlan, NetworkMapping, PowerState, ShutdownPolicy, SourceDisk, SourceInfo,
    SourceNic, SourceProviderType, SpecialWorkload, StorageMapping, TargetInfo, TargetNetwork,
    TargetNode, TargetProviderType, TargetStorage, TargetStorageType, TpmPolicy, VlanMode, VmPlan,
    VmTargetConfig, VmwareToolsStatus,
};
use migrate_core::plan::compute_plan_digest;
use tempfile::TempDir;

pub fn real_vmdk_bytes() -> Vec<u8> {
    let tmp = TempDir::new().unwrap();
    let p = tmp.path().join("seed.vmdk");
    let status = Command::new("qemu-img")
        .arg("create")
        .arg("-f")
        .arg("vmdk")
        .arg(&p)
        .arg("1M")
        .status()
        .expect("qemu-img must be installed");
    assert!(status.success());
    fs::read(&p).unwrap()
}

pub fn make_vm(
    id: &str,
    name: &str,
    vmid: u32,
    power: PowerState,
    depends_on: Vec<&str>,
) -> VmPlan {
    VmPlan {
        stable_id: id.to_string(),
        vcenter_instance_uuid: Some("vc-lab-uuid-0001".to_string()),
        moref: Some(format!("vm-{id}")),
        vm_uuid: Some(format!("uuid-{id}")),
        name: name.to_string(),
        selected: true,
        datacenter_id: Some("dc-1".to_string()),
        cluster_id: Some("cluster-1".to_string()),
        host_id: Some("esxi-01.lab.local".to_string()),
        resource_pool: None,
        tags: Vec::new(),
        power_state: power,
        vmware_tools_status: VmwareToolsStatus::Running,
        guest_os: Some("Debian GNU/Linux 12 (64-bit)".to_string()),
        guest_os_family: GuestOsFamily::Linux,
        cpu_sockets: Some(1),
        cpu_cores_per_socket: Some(2),
        numa_nodes: Some(1),
        memory_bytes: Some(2 * 1024 * 1024 * 1024),
        memory_mb: Some(2048),
        firmware: FirmwareType::Uefi,
        secure_boot: Some(false),
        tpm_present: Some(false),
        encrypted: Some(false),
        bitlocker_detected: Some(false),
        has_snapshots: Some(false),
        snapshot_count: Some(0),
        snapshot_total_bytes: Some(0),
        has_iso_attached: Some(false),
        omit_iso_on_target: false,
        has_usb_passthrough: Some(false),
        has_pci_passthrough: Some(false),
        has_vgpu: Some(false),
        ha_automation_active: Some(false),
        special_workload: SpecialWorkload::None,
        disks: vec![SourceDisk {
            device_key: "2000".to_string(),
            label: Some("Hard disk 1".to_string()),
            datastore_id: Some("ds-main".to_string()),
            datastore_name: Some("ds-main".to_string()),
            controller_type: DiskControllerType::ScsiPvscsi,
            controller_bus: Some(0),
            unit_number: Some(0),
            virtual_size_bytes: Some(1024 * 1024),
            size_gb: Some(0.001),
            used_bytes: Some(64 * 1024),
            thin_provisioned: Some(true),
            rdm: false,
            shared: false,
            multiwriter: false,
            external_backing: None,
        }],
        nics: vec![SourceNic {
            device_key: "4000".to_string(),
            label: Some("Network adapter 1".to_string()),
            adapter_type: Some("vmxnet3".to_string()),
            mac_address: Some(format!(
                "00:50:56:00:{:02x}:{:02x}",
                (vmid >> 8) & 0xff,
                vmid & 0xff
            )),
            network_id: Some("dvpg-10".to_string()),
            network_name: Some("prod-net".to_string()),
            vlan_mode: VlanMode::Access,
            vlan_id: Some(10),
            connected: Some(true),
            ip_addresses: Vec::new(),
        }],
        target_config: VmTargetConfig {
            target_node: Some("pve-01".to_string()),
            vmid: Some(vmid),
            cpu_model: "x86-64-v2-AES".to_string(),
            machine_type: "q35".to_string(),
            efi_policy: EfiPolicy::PreserveUefiNoSecureBoot,
            tpm_policy: TpmPolicy::None,
            boot_order: Vec::new(),
            start_order: None,
            priority: 50,
            depends_on_vms: depends_on.into_iter().map(String::from).collect(),
            migration_group_id: None,
            guest_adaptation_policy: GuestAdaptationPolicy::LinuxInitramfsPolicy,
            health_checks: Vec::new(),
            disk_overrides: Vec::new(),
            nic_overrides: Vec::new(),
            virtio_activation: None,
        },
        ha: None,
        change_tracking_enabled: None,
    }
}

pub fn make_plan(
    vms: Vec<VmPlan>,
    backup_enabled: bool,
    backup_dir: Option<PathBuf>,
) -> MigrationPlan {
    let mut plan = MigrationPlan {
        schema_version: migrate_core::SCHEMA_VERSION_V1.to_string(),
        plan_id: "plan-test-01".to_string(),
        plan_digest: None,
        created_at: "2026-11-27T12:00:00Z".to_string(),
        inventory_captured_at: Some("2026-11-27T12:00:00Z".to_string()),
        inventory_fingerprint: Some(
            "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
        ),
        validation_expires_at: None,
        source: SourceInfo {
            provider_type: SourceProviderType::VmwareVcenter,
            instance_uuid: Some("vc-lab-uuid-0001".to_string()),
            endpoint_label: Some("vcenter.lab.local".to_string()),
            vmware_version: Some("8.0.2".to_string()),
            vmware_build: Some("22617221".to_string()),
            license_status: LicenseStatus::Supported,
            capabilities: vec!["http_nfc_lease".to_string()],
        },
        target: TargetInfo {
            provider_type: TargetProviderType::ProxmoxVe,
            cluster_name: Some("lab-pve".to_string()),
            endpoint_label: Some("pve-01.lab.local".to_string()),
            pve_version: Some("8.3.2".to_string()),
            quorum_ok: Some(true),
            storage_allowlist: vec!["local-dir".to_string()],
            storage_denylist: Vec::new(),
            nodes: vec![TargetNode {
                node_id: "pve-01".to_string(),
                name: "pve-01".to_string(),
                online: true,
                cpu_cores: Some(16),
                memory_total_bytes: Some(64 * 1024 * 1024 * 1024),
                memory_free_bytes: Some(48 * 1024 * 1024 * 1024),
                cpu_features: vec!["aes".to_string()],
                existing_vmids: vec![100],
                existing_macs: Vec::new(),
            }],
            storages: vec![TargetStorage {
                storage_id: "local-dir".to_string(),
                storage_type: TargetStorageType::Dir,
                shared: false,
                nodes: vec!["pve-01".to_string()],
                content_types: vec!["images".to_string()],
                supported_formats: vec!["qcow2".to_string(), "raw".to_string()],
                total_bytes: Some(500 * 1024 * 1024 * 1024),
                available_bytes: Some(400 * 1024 * 1024 * 1024),
                thin_provisioned: Some(true),
                mount_path: Some("/var/lib/vz".to_string()),
            }],
            networks: vec![
                TargetNetwork {
                    bridge: "vmbr0".to_string(),
                    sdn_zone: None,
                    nodes: vec!["pve-01".to_string()],
                    vlan_aware: Some(true),
                    mtu: Some(1500),
                    is_management: true,
                },
                TargetNetwork {
                    bridge: "vmbr1".to_string(),
                    sdn_zone: None,
                    nodes: vec!["pve-01".to_string()],
                    vlan_aware: Some(true),
                    mtu: Some(1500),
                    is_management: false,
                },
            ],
        },
        backup_policy: BackupPolicy {
            enabled: backup_enabled,
            backend_type: if backup_enabled {
                Some(BackupBackendType::LocalDirectory)
            } else {
                None
            },
            target_ref: backup_dir.map(|p| p.to_string_lossy().to_string()),
            target_label: Some("Lokales Test-Backup".to_string()),
            verify_after_write: true,
            skip_acknowledged: false,
        },
        execution_settings: ExecutionSettings {
            mode: ExecutionMode::Cold,
            max_parallel_global: 2,
            max_parallel_per_host: 2,
            max_parallel_per_datastore: 2,
            bandwidth_limit_mbps: None,
            storage_reserve_percent: 15,
            power_on_target: true,
            shutdown_policy: ShutdownPolicy::GracefulOnly,
            shutdown_timeout_seconds: 60,
            mac_policy: MacPolicy::Preserve,
            isolated_test_bridge: None,
            continue_on_independent_failure: true,
            maintenance_window: None,
        },
        network_mappings: vec![NetworkMapping {
            source_network_id: "dvpg-10".to_string(),
            source_name: "prod-net".to_string(),
            target_bridge: "vmbr1".to_string(),
            target_sdn_zone: None,
            vlan_mode: VlanMode::Access,
            target_vlan_id: Some(10),
            mtu: Some(1500),
            auto_mapped: false,
            justification: None,
        }],
        storage_mappings: vec![StorageMapping {
            source_datastore_id: "ds-main".to_string(),
            source_name: "ds-main".to_string(),
            target_storage_id: "local-dir".to_string(),
            target_format: Some(DiskFormat::Qcow2),
            staging_storage_id: None,
            auto_mapped: false,
            justification: None,
        }],
        migration_groups: Vec::new(),
        vms,
        diagnostics: Vec::new(),
        cluster_placement: None,
        placement_rules: Vec::new(),
        ha_policy: None,
        cutover_planning: None,
    };
    plan.plan_digest = Some(compute_plan_digest(&plan));
    plan
}
