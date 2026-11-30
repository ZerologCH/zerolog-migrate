use std::io::{Cursor, Write};
use std::path::PathBuf;

use migrate_core::capabilities::{
    assess_offline_format, assess_proxmox_version, assess_vmware_version,
    default_compatibility_matrix, SupportLevel,
};
use migrate_core::diagnostics::{
    self, MIG_CAP_STORAGE_INSUFFICIENT, MIG_CAP_STORAGE_UNKNOWN, MIG_DEP_CYCLE,
    MIG_DEP_UNKNOWN_REF, MIG_MODE_WARM_UNSUPPORTED, MIG_NET_AUTOMAP_AMBIGUOUS,
    MIG_NET_MAC_COLLISION, MIG_NET_MANAGEMENT_BRIDGE, MIG_NET_MTU_MISMATCH,
    MIG_NET_TRUNK_UNSUPPORTED, MIG_NET_VLAN_UNSUPPORTED, MIG_PARSE_AMBIGUOUS_ID,
    MIG_PARSE_ENCODING_FALLBACK, MIG_PARSE_EXTERNAL_BACKING, MIG_PARSE_ZIP_BOMB,
    MIG_PLAN_LEGACY_MIGRATED, MIG_PLAN_NO_QUORUM, MIG_STOR_AUTOMAP_AMBIGUOUS, MIG_STOR_DENYLISTED,
    MIG_STOR_NOT_ALLOWLISTED, MIG_VM_BITLOCKER, MIG_VM_DISK_MULTIWRITER, MIG_VM_DISK_RDM,
    MIG_VM_DISK_SHARED, MIG_VM_ENCRYPTED, MIG_VM_ISO_ATTACHED, MIG_VM_ISO_OMITTED_ON_TARGET,
    MIG_VM_NODE_OFFLINE, MIG_VM_PCI_PASSTHROUGH, MIG_VM_SNAPSHOTS_PRESENT, MIG_VM_SPECIAL_WORKLOAD,
    MIG_VM_SUSPENDED, MIG_VM_TPM_PRESENT, MIG_VM_VGPU_UNSUPPORTED, MIG_VM_VMID_COLLISION,
};
use migrate_core::generators::generate_configs;
use migrate_core::mapping::auto_map_plan;
use migrate_core::models::{
    Diagnostic, DiagnosticSeverity, ExecutionMode, FirmwareType, MacPolicy, MigrationGroup,
    PowerState, TargetNetwork, TargetStorage, TargetStorageType, TpmPolicy, VlanMode,
};
use migrate_core::parsers::{
    export_inventory_csv, parse_rvtools_csv_bundle, parse_rvtools_csv_single, parse_rvtools_xlsx,
    parse_vmx, ParserLimits,
};
use migrate_core::plan::{
    compute_inventory_fingerprint, compute_plan_digest, export_plan_json, parse_plan_json,
    sample_inventory_plan,
};
use migrate_core::validator::validate_plan;
use migrate_core::CoreError;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn fixture_path(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(rel)
}

fn assert_swiss_german_diagnostics(diags: &[Diagnostic]) {
    for d in diags {
        assert!(
            diagnostics::is_valid_code(&d.code),
            "Ungueltiger Diagnosecode: {}",
            d.code
        );
        for field in [&d.message, &d.cause, &d.remediation] {
            assert!(
                !field.trim().is_empty(),
                "Leeres Diagnosefeld bei {}",
                d.code
            );
            assert!(
                !field.contains('ß'),
                "Deutsches Eszett gefunden in {}: {}",
                d.code,
                field
            );
            assert!(
                !field.contains('—') && !field.contains('–'),
                "Em/En-Dash gefunden in {}: {}",
                d.code,
                field
            );
        }
    }
}

#[test]
fn parse_synthetic_rvtools_xlsx_fixture() {
    let bytes = std::fs::read(fixture_path("rvtools_xlsx/sample_rvtools.xlsx")).expect("read xlsx");
    let res = parse_rvtools_xlsx(&bytes, &ParserLimits::default()).expect("parse xlsx");
    assert_eq!(res.stats.vms_imported, 3);
    assert_eq!(res.stats.disks_imported, 3);
    assert_eq!(res.stats.nics_imported, 3);
    assert!(res.stats.sheets_parsed.contains(&"vInfo".to_string()));
    assert!(res.stats.sheets_parsed.contains(&"vDisk".to_string()));
    assert!(res.stats.sheets_parsed.contains(&"vNetwork".to_string()));
    assert!(res.stats.sheets_parsed.contains(&"vSnapshot".to_string()));

    let web = res
        .plan
        .vms
        .iter()
        .find(|v| v.name == "xlsx-web-01")
        .expect("xlsx-web-01");
    assert_eq!(web.stable_id, "vc-xlsx-01:vm-701");
    assert_eq!(web.firmware, FirmwareType::Uefi);
    assert_eq!(web.memory_mb, Some(8192));
    assert_eq!(web.disks[0].datastore_name.as_deref(), Some("DS-NVME"));
    assert_eq!(web.nics[0].vlan_mode, VlanMode::Access);
    assert_eq!(web.nics[0].vlan_id, Some(100));

    let legacy = res
        .plan
        .vms
        .iter()
        .find(|v| v.name == "xlsx-legacy-01")
        .expect("xlsx-legacy-01");
    assert_eq!(legacy.has_snapshots, Some(true));
    assert_eq!(legacy.snapshot_count, Some(1));
    assert_swiss_german_diagnostics(&res.diagnostics);
}

#[test]
fn reject_zip_bomb_and_path_traversal_before_calamine() {
    // 1. Extreme compression ratio zip bomb (4 MiB zeros compressed to ~4 KiB)
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut buf);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
        zw.write_all(&vec![b'0'; 4 * 1024 * 1024]).unwrap();
        zw.finish().unwrap();
    }
    let err = parse_rvtools_xlsx(buf.get_ref(), &ParserLimits::default())
        .expect_err("zip bomb must be rejected");
    match err {
        CoreError::ParserLimitExceeded { code, .. } => assert_eq!(code, MIG_PARSE_ZIP_BOMB),
        other => panic!("unexpected error: {other:?}"),
    }

    // 2. Path traversal entry inside zip
    let mut trav_buf = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut trav_buf);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        zw.start_file("../../etc/passwd", opts).unwrap();
        zw.write_all(b"evil").unwrap();
        zw.finish().unwrap();
    }
    let err2 = parse_rvtools_xlsx(trav_buf.get_ref(), &ParserLimits::default())
        .expect_err("path traversal zip must be rejected");
    match err2 {
        CoreError::ParserLimitExceeded { code, .. } => assert_eq!(code, MIG_PARSE_ZIP_BOMB),
        other => panic!("unexpected error: {other:?}"),
    }

    // 3. Entry count limit
    let mut many_buf = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut many_buf);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        for i in 0..10 {
            zw.start_file(format!("file_{i}.xml"), opts).unwrap();
            zw.write_all(b"x").unwrap();
        }
        zw.finish().unwrap();
    }
    let tight_limits = ParserLimits {
        max_zip_entries: 5,
        ..ParserLimits::default()
    };
    let err3 = parse_rvtools_xlsx(many_buf.get_ref(), &tight_limits)
        .expect_err("too many zip entries must be rejected");
    match err3 {
        CoreError::ParserLimitExceeded { code, .. } => assert_eq!(code, MIG_PARSE_ZIP_BOMB),
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn parse_rvtools_csv_multi_file_strict_id_linking_and_encodings() {
    let vinfo = std::fs::read(fixture_path("rvtools_csv/vInfo.csv")).unwrap();
    let vdisk = std::fs::read(fixture_path("rvtools_csv/vDisk.csv")).unwrap();
    let vnet = std::fs::read(fixture_path("rvtools_csv/vNetwork.csv")).unwrap();
    let vsnap = std::fs::read(fixture_path("rvtools_csv/vSnapshot.csv")).unwrap();
    let vusb = std::fs::read(fixture_path("rvtools_csv/vUSB.csv")).unwrap();

    let res = parse_rvtools_csv_bundle(
        &[
            ("vInfo.csv", &vinfo),
            ("vDisk.csv", &vdisk),
            ("vNetwork.csv", &vnet),
            ("vSnapshot.csv", &vsnap),
            ("vUSB.csv", &vusb),
        ],
        &ParserLimits::default(),
    )
    .expect("parse csv bundle");

    assert_eq!(res.stats.vms_imported, 4);
    assert_eq!(res.stats.disks_imported, 5);
    assert_eq!(res.stats.nics_imported, 4);
    assert!(res.diagnostics.is_empty());

    // Duplicate display names WITH distinct VM IDs must stay distinct and link accurately!
    let vm103 = res
        .plan
        .vms
        .iter()
        .find(|v| v.stable_id == "vc-uuid-ch-01:vm-103")
        .unwrap();
    let vm104 = res
        .plan
        .vms
        .iter()
        .find(|v| v.stable_id == "vc-uuid-ch-01:vm-104")
        .unwrap();
    assert_eq!(vm103.name, "shared-name-app");
    assert_eq!(vm104.name, "shared-name-app");
    assert_eq!(vm103.has_snapshots, Some(true));
    assert_eq!(vm103.snapshot_count, Some(2));
    assert_eq!(vm103.has_usb_passthrough, Some(true));
    assert_eq!(vm103.nics[0].vlan_mode, VlanMode::Trunk);
    assert_eq!(vm103.nics[0].vlan_id, None);
    assert_eq!(vm104.firmware, FirmwareType::Unknown); // NEVER defaults to BIOS
    assert_eq!(vm104.nics[0].vlan_mode, VlanMode::Unknown); // NEVER defaults to VLAN 0
    assert_eq!(vm104.nics[0].vlan_id, None);
    assert!(vm104.disks[0].rdm);
    assert!(vm104.disks[0].multiwriter);

    // UTF-8 BOM + CRLF fixture
    let bom_bytes = std::fs::read(fixture_path("rvtools_csv/vInfo_utf8_bom_crlf.csv")).unwrap();
    let bom_res =
        parse_rvtools_csv_single("vInfo.csv", &bom_bytes, &ParserLimits::default()).unwrap();
    assert_eq!(bom_res.stats.vms_imported, 2);
    assert_eq!(bom_res.plan.vms[0].name, "bom-linux-01");

    // UTF-16 LE BOM
    let utf16_text = "VM,VM ID,VI SDK UUID,Memory,Firmware\r\nutf16-vm,vm-9,vc-9,2048,efi\r\n";
    let mut utf16_bytes = vec![0xFF, 0xFE];
    for unit in utf16_text.encode_utf16() {
        utf16_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let u16_res =
        parse_rvtools_csv_single("vInfo.csv", &utf16_bytes, &ParserLimits::default()).unwrap();
    assert_eq!(u16_res.plan.vms[0].name, "utf16-vm");
    assert_eq!(u16_res.plan.vms[0].stable_id, "vc-9:vm-9");

    // Windows-1252 fallback (0xFC = 'ü' in Win-1252, invalid UTF-8)
    let mut win1252 = b"VM,VM ID,VI SDK UUID,Memory\nZ".to_vec();
    win1252.push(0xFC);
    win1252.extend_from_slice(b"rich-vm,vm-8,vc-8,4096\n");
    let w_res = parse_rvtools_csv_single("vInfo.csv", &win1252, &ParserLimits::default()).unwrap();
    assert_eq!(w_res.plan.vms[0].name, "Zürich-vm");
    assert!(w_res
        .diagnostics
        .iter()
        .any(|d| d.code == MIG_PARSE_ENCODING_FALLBACK));
}

#[test]
fn duplicate_display_names_without_ids_never_merge_and_block() {
    let bytes = std::fs::read(fixture_path("adversarial/duplicate_names_no_id_vInfo.csv")).unwrap();
    let res = parse_rvtools_csv_single("vInfo.csv", &bytes, &ParserLimits::default()).unwrap();
    assert_eq!(res.plan.vms.len(), 2);
    assert_ne!(res.plan.vms[0].stable_id, res.plan.vms[1].stable_id);
    assert!(res
        .diagnostics
        .iter()
        .any(|d| d.code == MIG_PARSE_AMBIGUOUS_ID && d.severity == DiagnosticSeverity::Blocker));
    assert_swiss_german_diagnostics(&res.diagnostics);
}

#[test]
fn parse_vmx_multi_controller_escapes_and_external_backing() {
    let raw = std::fs::read_to_string(fixture_path("vmx/sample_uefi_multi.vmx")).unwrap();
    let res = parse_vmx(&raw, &ParserLimits::default()).expect("parse vmx");
    assert_eq!(res.plan.vms.len(), 1);
    let vm = &res.plan.vms[0];
    assert_eq!(vm.name, "srv-app-\"ch\"-01");
    assert_eq!(vm.firmware, FirmwareType::Uefi);
    assert_eq!(vm.secure_boot, Some(true));
    assert_eq!(vm.tpm_present, Some(true));
    assert_eq!(vm.has_iso_attached, Some(true));
    assert_eq!(vm.cpu_sockets, Some(2));
    assert_eq!(vm.cpu_cores_per_socket, Some(4));
    assert_eq!(vm.memory_mb, Some(16384));
    assert_eq!(vm.disks.len(), 2);
    let scsi_disk = vm.disks.iter().find(|d| d.device_key == "scsi0:0").unwrap();
    let nvme_disk = vm.disks.iter().find(|d| d.device_key == "nvme0:0").unwrap();
    assert_eq!(scsi_disk.virtual_size_bytes, None); // VMX has no disk size -> never 0
    assert_eq!(nvme_disk.virtual_size_bytes, None);
    assert_eq!(nvme_disk.datastore_name.as_deref(), Some("DS-PROD-NVME"));
    assert!(nvme_disk.external_backing.is_some());
    assert_eq!(vm.nics.len(), 2);
    assert_eq!(vm.nics[0].vlan_id, Some(100));
    assert_eq!(vm.nics[1].vlan_id, None);
    assert!(res
        .diagnostics
        .iter()
        .any(|d| d.code == MIG_PARSE_EXTERNAL_BACKING));
    assert_swiss_german_diagnostics(&res.diagnostics);
}

#[test]
fn plan_legacy_migration_version_rejection_secret_protection_and_digest() {
    // 1. Legacy v0.9.0 deterministic migration
    let legacy_raw = std::fs::read_to_string(fixture_path("plans/legacy_v0_9_plan.json")).unwrap();
    let migrated_a = parse_plan_json(&legacy_raw).expect("migrate v0.9");
    let migrated_b = parse_plan_json(&legacy_raw).expect("migrate v0.9 deterministic");
    assert_eq!(migrated_a.schema_version, "1.0.0");
    assert_eq!(migrated_a.plan_id, migrated_b.plan_id);
    assert_eq!(migrated_a.vms[0].stable_id, "vc-old:vm-42");
    assert_eq!(migrated_a.vms[0].memory_bytes, Some(4096 * 1024 * 1024));
    assert_eq!(
        migrated_a.vms[0].disks[0].virtual_size_bytes,
        Some(50_000_000_000)
    );
    assert!(migrated_a
        .diagnostics
        .iter()
        .any(|d| d.code == MIG_PLAN_LEGACY_MIGRATED));
    assert_eq!(
        compute_plan_digest(&migrated_a),
        compute_plan_digest(&migrated_b)
    );

    // 2. Reject unknown major version 2.0.0
    let v2_raw =
        std::fs::read_to_string(fixture_path("adversarial/unknown_major_v2_plan.json")).unwrap();
    let v2_err = parse_plan_json(&v2_raw).expect_err("v2 must be rejected");
    assert!(matches!(v2_err, CoreError::UnsupportedSchemaVersion { .. }));

    // 3. Reject embedded secrets
    let secret_raw =
        std::fs::read_to_string(fixture_path("adversarial/secret_leak_plan.json")).unwrap();
    let sec_err = parse_plan_json(&secret_raw).expect_err("secrets must be rejected");
    assert!(matches!(sec_err, CoreError::SecretDetected { .. }));

    // 4. Reject unknown security-relevant field
    let mut sample = sample_inventory_plan();
    let mut val = serde_json::to_value(&sample).unwrap();
    val.as_object_mut()
        .unwrap()
        .insert("tls_insecure".to_string(), serde_json::json!(true));
    let sec_field_err = parse_plan_json(&val.to_string()).expect_err("tls_insecure rejected");
    assert!(matches!(
        sec_field_err,
        CoreError::UnknownSecurityField { .. }
    ));

    // 5. Digest excludes diagnostics and plan_digest; roundtrip preserves exact digest
    let d1 = compute_plan_digest(&sample);
    sample.diagnostics.push(diagnostics::info(
        "MIG-PLAN-TEST",
        "plan",
        "plan",
        "Test",
        "Test",
        "Test",
    ));
    let d2 = compute_plan_digest(&sample);
    assert_eq!(d1, d2);

    let exported = export_plan_json(&sample).expect("export");
    let reimported = parse_plan_json(&exported).expect("reimport");
    assert_eq!(reimported.plan_digest.as_deref(), Some(d1.as_str()));
    assert_eq!(
        reimported.inventory_fingerprint.as_deref(),
        Some(compute_inventory_fingerprint(&sample.vms).as_str())
    );
}

#[test]
fn auto_map_respects_management_bridge_and_storage_lists() {
    let mut plan = sample_inventory_plan();
    plan.network_mappings.clear();
    plan.storage_mappings.clear();

    // Remove vmbr2 and nfs-prod-01 so there is only 1 eligible non-mgmt bridge (vmbr1)
    // and 1 eligible allowed storage (nvme-zfs); restricted-storage is denylisted, vmbr0 is management!
    plan.target.networks.retain(|n| n.bridge != "vmbr2");
    plan.target
        .storages
        .retain(|s| s.storage_id != "nfs-prod-01");

    let diags = auto_map_plan(&mut plan);
    assert!(diags.is_empty(), "unexpected diags: {diags:?}");
    assert!(!plan.network_mappings.is_empty());
    assert!(!plan.storage_mappings.is_empty());

    for nm in &plan.network_mappings {
        assert!(nm.auto_mapped);
        assert!(nm.justification.as_deref().is_some_and(|j| !j.is_empty()));
        assert_ne!(nm.target_bridge, "vmbr0");
        assert_eq!(nm.target_bridge, "vmbr1");
    }
    for sm in &plan.storage_mappings {
        assert!(sm.auto_mapped);
        assert!(sm.justification.as_deref().is_some_and(|j| !j.is_empty()));
        assert_ne!(sm.target_storage_id, "restricted-storage");
        assert_eq!(sm.target_storage_id, "nvme-zfs");
    }

    // Ambiguous case: 2 eligible bridges + 2 eligible storages -> no guessing!
    let mut ambig_plan = sample_inventory_plan();
    ambig_plan.network_mappings.clear();
    ambig_plan.storage_mappings.clear();
    let ambig_diags = auto_map_plan(&mut ambig_plan);
    assert!(ambig_plan.network_mappings.is_empty());
    assert!(ambig_plan.storage_mappings.is_empty());
    assert!(ambig_diags
        .iter()
        .any(|d| d.code == MIG_NET_AUTOMAP_AMBIGUOUS));
    assert!(ambig_diags
        .iter()
        .any(|d| d.code == MIG_STOR_AUTOMAP_AMBIGUOUS));
    assert_swiss_german_diagnostics(&ambig_diags);
}

#[test]
fn validator_catches_sample_blockers_capacity_policies_cycles_and_warm_mode() {
    // 1. Sample 6-VM plan validation
    let mut plan = sample_inventory_plan();
    let res = validate_plan(&plan);
    assert!(res.has_blockers);
    assert_eq!(res.capacity.total_selected_vms, 6);
    assert!(res
        .diagnostics
        .iter()
        .any(|d| d.code == MIG_VM_SNAPSHOTS_PRESENT));
    assert!(res
        .diagnostics
        .iter()
        .any(|d| d.code == MIG_VM_ISO_ATTACHED));
    assert!(res.diagnostics.iter().any(|d| d.code == MIG_VM_ENCRYPTED));
    assert!(res.diagnostics.iter().any(|d| d.code == MIG_VM_BITLOCKER));
    assert!(res
        .diagnostics
        .iter()
        .any(|d| d.code == MIG_VM_SPECIAL_WORKLOAD));
    assert_swiss_german_diagnostics(&res.diagnostics);

    // 2. omit_iso_on_target turns ISO blocker into info
    let erp = plan
        .vms
        .iter_mut()
        .find(|v| v.name == "legacy-erp-01")
        .unwrap();
    erp.omit_iso_on_target = true;
    let res_iso = validate_plan(&plan);
    assert!(!res_iso
        .diagnostics
        .iter()
        .any(|d| d.code == MIG_VM_ISO_ATTACHED));
    assert!(res_iso
        .diagnostics
        .iter()
        .any(|d| d.code == MIG_VM_ISO_OMITTED_ON_TARGET && d.severity == DiagnosticSeverity::Info));

    // 3. Storage denylist, allowlist, quorum, offline node, warm mode, VMID/MAC collision
    plan.target.quorum_ok = Some(false);
    plan.target.nodes[1].online = false;
    plan.execution_settings.mode = ExecutionMode::Warm;
    plan.storage_mappings[0].target_storage_id = "restricted-storage".to_string();
    plan.target.storages.push(TargetStorage {
        storage_id: "unlisted-store".to_string(),
        storage_type: TargetStorageType::Nfs,
        shared: true,
        nodes: vec!["pve-01".to_string()],
        content_types: vec!["images".to_string()],
        supported_formats: vec!["qcow2".to_string()],
        total_bytes: None,
        available_bytes: None,
        thin_provisioned: Some(true),
        mount_path: None,
    });
    plan.storage_mappings[1].target_storage_id = "unlisted-store".to_string();
    plan.vms[0].target_config.vmid = Some(100); // collides with existing_vmids
    plan.vms[1].nics[0].mac_address = plan.vms[0].nics[0].mac_address.clone(); // MAC collision
    plan.vms[0].has_pci_passthrough = Some(true);
    plan.vms[0].has_vgpu = Some(true);
    plan.vms[0].power_state = PowerState::Suspended;
    plan.vms[0].tpm_present = Some(true);
    plan.vms[0].target_config.tpm_policy = TpmPolicy::None;
    plan.vms[0].disks[0].rdm = true;
    plan.vms[0].disks[0].shared = true;
    plan.vms[0].disks[0].multiwriter = true;

    let res_all = validate_plan(&plan);
    let codes: Vec<&str> = res_all
        .diagnostics
        .iter()
        .map(|d| d.code.as_str())
        .collect();
    for expected in [
        MIG_PLAN_NO_QUORUM,
        MIG_VM_NODE_OFFLINE,
        MIG_MODE_WARM_UNSUPPORTED,
        MIG_STOR_DENYLISTED,
        MIG_STOR_NOT_ALLOWLISTED,
        MIG_CAP_STORAGE_UNKNOWN,
        MIG_VM_VMID_COLLISION,
        MIG_NET_MAC_COLLISION,
        MIG_VM_PCI_PASSTHROUGH,
        MIG_VM_VGPU_UNSUPPORTED,
        MIG_VM_SUSPENDED,
        MIG_VM_TPM_PRESENT,
        MIG_VM_DISK_RDM,
        MIG_VM_DISK_SHARED,
        MIG_VM_DISK_MULTIWRITER,
    ] {
        assert!(
            codes.contains(&expected),
            "erwarteter Diagnosecode {expected} fehlt in {codes:?}"
        );
    }

    // Regenerate MAC policy clears MAC collision
    plan.execution_settings.mac_policy = MacPolicy::Regenerate;
    let res_regen = validate_plan(&plan);
    assert!(!res_regen
        .diagnostics
        .iter()
        .any(|d| d.code == MIG_NET_MAC_COLLISION));
}

#[test]
fn validator_storage_capacity_network_checks_and_dag_cycles() {
    let mut plan = sample_inventory_plan();

    // Force storage insufficient on nvme-zfs
    plan.target.storages[0].available_bytes = Some(100_000_000_000); // 100 GB < required
                                                                     // Map VLAN100 to management bridge vmbr0 (vlan_aware: false, is_management: true)
    plan.network_mappings[0].target_bridge = "vmbr0".to_string();
    plan.network_mappings[0].mtu = Some(9000); // > vmbr0 mtu 1500
                                               // Map trunk to non-vlan-aware bridge
    plan.target.networks.push(TargetNetwork {
        bridge: "vmbr9".to_string(),
        sdn_zone: None,
        nodes: vec!["pve-01".to_string(), "pve-02".to_string()],
        vlan_aware: Some(false),
        mtu: Some(1500),
        is_management: false,
    });
    plan.network_mappings[1].target_bridge = "vmbr9".to_string();

    // Introduce VM dependency cycle + group cycle + unknown ref
    let vm0_id = plan.vms[0].stable_id.clone();
    let vm1_id = plan.vms[1].stable_id.clone();
    plan.vms[1].target_config.depends_on_vms.push(vm0_id); // vm0 -> vm1 -> vm0
    plan.vms[2]
        .target_config
        .depends_on_vms
        .push("non-existent-vm".to_string());
    plan.migration_groups.push(MigrationGroup {
        group_id: "group-cycle".to_string(),
        name: "Cycle".to_string(),
        order: 3,
        depends_on_groups: vec!["group-apps".to_string()],
    });
    plan.migration_groups[0]
        .depends_on_groups
        .push("group-cycle".to_string());

    let res = validate_plan(&plan);
    let codes: Vec<&str> = res.diagnostics.iter().map(|d| d.code.as_str()).collect();
    assert!(codes.contains(&MIG_CAP_STORAGE_INSUFFICIENT));
    assert!(codes.contains(&MIG_NET_MANAGEMENT_BRIDGE));
    assert!(codes.contains(&MIG_NET_VLAN_UNSUPPORTED));
    assert!(codes.contains(&MIG_NET_TRUNK_UNSUPPORTED));
    assert!(codes.contains(&MIG_NET_MTU_MISMATCH));
    assert!(codes.contains(&MIG_DEP_CYCLE));
    assert!(codes.contains(&MIG_DEP_UNKNOWN_REF));
    assert!(res
        .capacity
        .storages
        .iter()
        .any(|s| s.storage_id == "nvme-zfs" && s.exceeds_available));
    let _ = vm1_id;
    assert_swiss_german_diagnostics(&res.diagnostics);
}

#[test]
fn generators_qm_commands_shell_safety_and_non_management_interfaces_diff() {
    let plan = sample_inventory_plan();
    let current_ifaces = "auto lo\niface lo inet loopback\n\nauto vmbr0\niface vmbr0 inet static\n\taddress 10.0.0.10/24\n\tgateway 10.0.0.1\n\tbridge-ports eno1\n";

    let gen = generate_configs(&plan, Some(current_ifaces)).expect("generate configs");
    assert_eq!(gen.vm_commands.len(), 6);
    assert!(gen.vm_commands[0].script.contains("qm create 201"));
    assert!(gen.vm_commands[0].script.contains("--bios ovmf"));
    assert!(gen.vm_commands[0].script.contains("link_down=1"));
    assert!(gen
        .network_interfaces_proposed
        .contains("iface vmbr0 inet static"));
    assert!(gen
        .network_interfaces_proposed
        .contains("iface vmbr1 inet manual"));
    assert!(gen
        .network_interfaces_proposed
        .contains("bridge-vlan-aware yes"));
    assert!(gen
        .network_interfaces_proposed
        .contains("iface vmbr2 inet manual"));
    assert!(gen.network_interfaces_diff.contains("+auto vmbr1"));
    assert!(!gen.network_interfaces_diff.contains("-iface vmbr0"));

    // Command injection VM name must be rejected strictly
    let mut evil = sample_inventory_plan();
    evil.vms[0].name = "web; rm -rf /".to_string();
    let err = generate_configs(&evil, None).expect_err("injection name must be rejected");
    assert!(matches!(err, CoreError::InvalidGeneratorInput { .. }));
}

#[test]
fn csv_export_neutralizes_formula_injection() {
    let raw_vmx =
        std::fs::read_to_string(fixture_path("adversarial/formula_injection.vmx")).unwrap();
    let parsed = parse_vmx(&raw_vmx, &ParserLimits::default()).unwrap();
    let csv = export_inventory_csv(&parsed.plan);
    assert!(csv.contains("'=cmd|' /C calc'!A0"));
    assert!(!csv.contains("\n=cmd|"));
}

#[test]
fn capability_matrix_never_claims_untested_hypervisors_as_supported() {
    assert_eq!(
        assess_vmware_version(Some("8.0.2")).level,
        SupportLevel::Unverified
    );
    assert_eq!(
        assess_vmware_version(Some("6.0")).level,
        SupportLevel::Unsupported
    );
    assert_eq!(
        assess_proxmox_version(Some("8.2")).level,
        SupportLevel::Unverified
    );
    assert_eq!(
        assess_proxmox_version(Some("6.4")).level,
        SupportLevel::Unsupported
    );
    assert_eq!(
        assess_offline_format("rvtools_xlsx").level,
        SupportLevel::Supported
    );
    let matrix = default_compatibility_matrix();
    for entry in &matrix {
        if entry.component == "vmware" || entry.component == "proxmox_ve" {
            assert_ne!(entry.level, SupportLevel::Supported);
        }
    }
}

/// Regression (Phase-3-Lab, Windows Server 2022 UEFI + Secure Boot): `pre-enrolled-keys`
/// folgt ausschliesslich der `efi_policy`.
#[test]
fn generator_efi_pre_enrolled_keys_follow_efi_policy() {
    use migrate_core::models::EfiPolicy;
    let mut plan = sample_inventory_plan();
    plan.vms[0].target_config.efi_policy = EfiPolicy::PreserveUefiSecureBoot;
    let gen = generate_configs(&plan, None).expect("generate configs");
    assert!(gen.vm_commands[0].script.contains("pre-enrolled-keys=1"));

    plan.vms[0].target_config.efi_policy = EfiPolicy::PreserveUefiNoSecureBoot;
    let gen = generate_configs(&plan, None).expect("generate configs");
    assert!(gen.vm_commands[0].script.contains("pre-enrolled-keys=0"));
}

/// Live-Lab (Windows Server 2022, VMware -> PVE): vorinstallierte VirtIO-Treiber ohne
/// Boot-Start-Eintrag. `virtio_preinstalled_drivers` braucht kein virt-v2v, erzeugt nur eine
/// Warnung mit Hinweis auf die zweiphasige Aktivierung und laesst `virtio_verified_drivers`
/// unveraendert.
#[test]
fn validator_and_generator_windows_virtio_preinstalled_drivers() {
    use migrate_core::diagnostics::{
        MIG_VM_WINDOWS_VIRTIO_PREINSTALLED, MIG_VM_WINDOWS_VIRTIO_UNVERIFIED,
    };
    use migrate_core::models::{
        GuestAdaptationPolicy, GuestOsFamily, NicOverride, TargetNicModel, VirtioActivationSettings,
    };

    let mut plan = sample_inventory_plan();
    let idx = plan
        .vms
        .iter()
        .position(|v| v.guest_os_family == GuestOsFamily::Windows)
        .expect("Beispielplan enthaelt eine Windows-VM");
    let win_id = plan.vms[idx].stable_id.clone();
    plan.vms[idx].target_config.guest_adaptation_policy =
        GuestAdaptationPolicy::VirtioPreinstalledDrivers;
    plan.vms[idx].target_config.nic_overrides = vec![NicOverride {
        device_key: plan.vms[idx].nics[0].device_key.clone(),
        target_bridge: "vmbr1".to_string(),
        target_vlan_id: Some(100),
        model: TargetNicModel::Virtio,
    }];

    let res = validate_plan(&plan);
    let win_diags: Vec<&Diagnostic> = res
        .diagnostics
        .iter()
        .filter(|d| d.object_id == win_id)
        .collect();
    let pre = win_diags
        .iter()
        .find(|d| d.code == MIG_VM_WINDOWS_VIRTIO_PREINSTALLED)
        .expect("Warnung fuer vorinstallierte Treiber");
    assert_eq!(pre.severity, DiagnosticSeverity::Warning);
    assert!(pre.cause.contains("Zweiphasige Aktivierung"));
    assert!(pre.cause.contains("600 s"));
    assert!(pre.remediation.contains("pnputil"));
    assert!(
        !win_diags
            .iter()
            .any(|d| d.code == MIG_VM_WINDOWS_VIRTIO_UNVERIFIED),
        "VirtIO-Override mit neuer Policy darf nicht als unverifiziert gelten"
    );
    assert!(
        !win_diags
            .iter()
            .any(|d| d.severity == DiagnosticSeverity::Blocker
                && d.code.starts_with("MIG-VM-WINDOWS"))
    );

    // virtio_verified_drivers: Semantik unveraendert (keine neue Warnung, keine Unverified-Warnung).
    let mut verified = plan.clone();
    verified.vms[idx].target_config.guest_adaptation_policy =
        GuestAdaptationPolicy::VirtioVerifiedDrivers;
    let res = validate_plan(&verified);
    assert!(!res.diagnostics.iter().any(|d| d.object_id == win_id
        && (d.code == MIG_VM_WINDOWS_VIRTIO_PREINSTALLED
            || d.code == MIG_VM_WINDOWS_VIRTIO_UNVERIFIED)));

    // Abgeschaltete Aktivierung: Warnung nennt das INACCESSIBLE_BOOT_DEVICE-Risiko.
    let mut disabled = plan.clone();
    disabled.vms[idx].target_config.virtio_activation = Some(VirtioActivationSettings {
        enabled: false,
        ..VirtioActivationSettings::default()
    });
    let res = validate_plan(&disabled);
    let d = res
        .diagnostics
        .iter()
        .find(|d| d.object_id == win_id && d.code == MIG_VM_WINDOWS_VIRTIO_PREINSTALLED)
        .unwrap();
    assert!(d.cause.contains("INACCESSIBLE_BOOT_DEVICE"));

    // Generator: Phase 1 auf sata0 + Dummy scsi30 + Agent, Phase 2 Umzug nach scsi0.
    let gen = generate_configs(&plan, None).expect("generate configs");
    let script = &gen
        .vm_commands
        .iter()
        .find(|c| c.vm_stable_id == win_id)
        .unwrap()
        .script;
    let vmid = plan.vms[idx].target_config.vmid.unwrap();
    let pos = |needle: &str| {
        script
            .find(needle)
            .unwrap_or_else(|| panic!("'{needle}' fehlt im Skript:\n{script}"))
    };
    let attach_sata = pos(&format!("qm set {vmid} --sata0 "));
    let dummy = pos(&format!("qm set {vmid} --scsi30 "));
    let agent = pos(&format!("qm set {vmid} --agent 1"));
    let start = pos(&format!("qm start {vmid}"));
    let ping = pos(&format!("qm guest cmd {vmid} ping"));
    let shutdown = pos(&format!("qm shutdown {vmid} --timeout 300 --forceStop 0"));
    let mv = pos("--delete sata0");
    let del_dummy = pos(&format!("qm set {vmid} --delete scsi30"));
    let boot_final = pos(&format!("qm set {vmid} --boot 'order=scsi0'"));
    assert!(attach_sata < dummy && dummy < agent && agent < start);
    assert!(start < ping && ping < shutdown && shutdown < mv);
    assert!(mv < del_dummy && del_dummy < boot_final);
    assert!(script.contains(&format!("qm set {vmid} --scsi0 ")));
    assert!(script.contains(&format!("qm set {vmid} --net0 'virtio")));
    assert!(script.contains(&format!("qm set {vmid} --boot 'order=sata0'")));
}
