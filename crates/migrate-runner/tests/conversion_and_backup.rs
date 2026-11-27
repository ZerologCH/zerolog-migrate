mod common;

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use migrate_core::diagnostics::MIG_VM_WINDOWS_VIRTIO_UNVERIFIED;
use migrate_core::models::{
    DiskFormat, GuestAdaptationPolicy, GuestOsFamily, PowerState, TargetDiskBus, TargetNicModel,
};
use migrate_runner::backup::{
    BackupSkipGate, LocalDirectoryBackupBackend, LocalS3BackupBackend, PbsBackupBackend,
    SkipGateRequest,
};
use migrate_runner::conversion::{
    compute_file_sha256_and_size, detect_conversion_capabilities, inspect_vmdk_safety,
    QemuImgConverter,
};
use migrate_runner::error::{
    MIG_BACKUP_EXTERNAL_S3_BLOCKED, MIG_BACKUP_SKIP_INVALID, MIG_SEC_VMDK_UNSAFE,
    MIG_STOR_GUARD_DENYLISTED, MIG_STOR_GUARD_NOT_ALLOWLISTED, MIG_STOR_GUARD_PATH_UNSAFE,
};
use migrate_runner::providers::fake::FakeSourceProvider;
use migrate_runner::providers::traits::{
    BackupBackend, BackupRestoreRequest, BackupRestoreTarget, BackupSourceDisk, BackupWriteRequest,
    ConversionRequest, Converter, GuestAdaptationRequest, SourceExport,
};
use migrate_runner::security::StoragePathGuard;
use migrate_runner::state::StateStore;
use migrate_runner::transport::{stream_disk_to_staging, TokenBucketLimiter};
use tempfile::TempDir;

fn create_real_vmdk(path: &PathBuf) {
    let status = Command::new("qemu-img")
        .arg("create")
        .arg("-f")
        .arg("vmdk")
        .arg(path)
        .arg("1M")
        .status()
        .expect("qemu-img create failed to launch");
    assert!(status.success(), "qemu-img create -f vmdk failed");
}

#[tokio::test]
async fn real_qemu_img_converts_and_verifies_qcow2_and_raw() {
    let caps = detect_conversion_capabilities(None);
    assert!(
        caps.qemu_img_available,
        "qemu-img muss auf der Build-Maschine verfuegbar sein"
    );

    let tmp = TempDir::new().unwrap();
    let staging = tmp.path().join("staging");
    fs::create_dir_all(&staging).unwrap();
    let vmdk_path = staging.join("disk-0.vmdk");
    create_real_vmdk(&vmdk_path);

    let safety = inspect_vmdk_safety(&vmdk_path, Some(&staging)).unwrap();
    assert!(safety.is_sparse_kdmv);

    let converter = QemuImgConverter::detect(
        staging.clone(),
        Some(StoragePathGuard::new(Vec::new(), Vec::new())),
    );

    let inspected = converter.inspect(&vmdk_path).await.unwrap();
    assert_eq!(inspected.format, "vmdk");
    assert_eq!(inspected.virtual_size_bytes, 1024 * 1024);

    // 1. Konvertierung nach qcow2 + qemu-img check + SHA-256
    let qcow2_target = staging.join("disk-0.qcow2");
    let qcow2_res = converter
        .convert(&ConversionRequest {
            source_vmdk: vmdk_path.clone(),
            target_file: qcow2_target.clone(),
            target_format: DiskFormat::Qcow2,
        })
        .await
        .unwrap();
    assert_eq!(qcow2_res.format, DiskFormat::Qcow2);
    assert!(qcow2_res.size_bytes > 0);
    assert_eq!(qcow2_res.sha256.len(), 64);
    assert!(!staging.join("disk-0.qcow2.partial").exists());

    let verify_qcow2 = converter
        .verify(&qcow2_target, DiskFormat::Qcow2)
        .await
        .unwrap();
    assert!(verify_qcow2.valid);
    assert_eq!(verify_qcow2.sha256, qcow2_res.sha256);

    // 2. Konvertierung nach raw + qemu-img info + SHA-256
    let raw_target = staging.join("disk-0.raw");
    let raw_res = converter
        .convert(&ConversionRequest {
            source_vmdk: vmdk_path.clone(),
            target_file: raw_target.clone(),
            target_format: DiskFormat::Raw,
        })
        .await
        .unwrap();
    assert_eq!(raw_res.format, DiskFormat::Raw);
    assert_eq!(raw_res.size_bytes, 1024 * 1024);
    let verify_raw = converter
        .verify(&raw_target, DiskFormat::Raw)
        .await
        .unwrap();
    assert!(verify_raw.valid);
    assert_eq!(verify_raw.sha256, raw_res.sha256);
}

#[tokio::test]
async fn malicious_vmdk_payloads_are_rejected_before_qemu_img_runs() {
    let tmp = TempDir::new().unwrap();
    let staging = tmp.path().join("staging");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&staging).unwrap();
    fs::create_dir_all(&outside).unwrap();

    // 1. parentFileNameHint mit Path-Traversal
    let traversal_vmdk = staging.join("traversal.vmdk");
    fs::write(
        &traversal_vmdk,
        "# Disk DescriptorFile\nversion=1\nparentFileNameHint=\"../../etc/passwd\"\nRW 2048 FLAT \"a.flat\" 0\n",
    )
    .unwrap();
    let err = inspect_vmdk_safety(&traversal_vmdk, Some(&staging)).unwrap_err();
    assert_eq!(err.code(), MIG_SEC_VMDK_UNSAFE);

    // 2. Netzwerk-Backing (nbd://)
    let nbd_vmdk = staging.join("nbd.vmdk");
    fs::write(
        &nbd_vmdk,
        "# Disk DescriptorFile\nversion=1\nRW 2048 FLAT \"nbd://127.0.0.1:10809/export\" 0\n",
    )
    .unwrap();
    let err = inspect_vmdk_safety(&nbd_vmdk, Some(&staging)).unwrap_err();
    assert_eq!(err.code(), MIG_SEC_VMDK_UNSAFE);

    // 3. Symlink als VMDK
    let real_outside = outside.join("secret.vmdk");
    create_real_vmdk(&real_outside);
    let sym_vmdk = staging.join("link.vmdk");
    symlink(&real_outside, &sym_vmdk).unwrap();
    let err = inspect_vmdk_safety(&sym_vmdk, Some(&staging)).unwrap_err();
    assert_eq!(err.code(), MIG_SEC_VMDK_UNSAFE);

    // 4. VMDK ausserhalb des Staging-Verzeichnisses
    let err = inspect_vmdk_safety(&real_outside, Some(&staging)).unwrap_err();
    assert_eq!(err.code(), MIG_SEC_VMDK_UNSAFE);

    // 5. ELF-Binary oder qcow2 als .vmdk getarnt
    let fake_elf = staging.join("elf.vmdk");
    fs::write(&fake_elf, b"\x7fELFfakebinarydata").unwrap();
    let err = inspect_vmdk_safety(&fake_elf, Some(&staging)).unwrap_err();
    assert_eq!(err.code(), MIG_SEC_VMDK_UNSAFE);

    let fake_qcow2 = staging.join("qcow.vmdk");
    fs::write(&fake_qcow2, b"QFI\xfb000000000000").unwrap();
    let err = inspect_vmdk_safety(&fake_qcow2, Some(&staging)).unwrap_err();
    assert_eq!(err.code(), MIG_SEC_VMDK_UNSAFE);
}

#[tokio::test]
async fn windows_virtio_guard_blocks_unverified_and_allows_emulated_fallback() {
    let tmp = TempDir::new().unwrap();
    let converter = QemuImgConverter::detect(tmp.path().to_path_buf(), None);

    // Ohne verifizierte VirtIO-ISO / virt-v2v blockiert!
    let err = converter
        .guest_adaptation(&GuestAdaptationRequest {
            vm_stable_id: "vm-win-01".to_string(),
            guest_os_family: GuestOsFamily::Windows,
            policy: GuestAdaptationPolicy::VirtioVerifiedDrivers,
            disk_path: tmp.path().join("disk.qcow2"),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), MIG_VM_WINDOWS_VIRTIO_UNVERIFIED);

    // Dokumentierter Emulated-Fallback (SATA + e1000e) erlaubt!
    let fallback = converter
        .guest_adaptation(&GuestAdaptationRequest {
            vm_stable_id: "vm-win-01".to_string(),
            guest_os_family: GuestOsFamily::Windows,
            policy: GuestAdaptationPolicy::EmulatedFallback,
            disk_path: tmp.path().join("disk.qcow2"),
        })
        .await
        .unwrap();
    assert!(fallback.applied);
    assert_eq!(fallback.target_disk_bus, TargetDiskBus::Sata);
    assert_eq!(fallback.target_nic_model, TargetNicModel::E1000e);
}

#[tokio::test]
async fn backup_write_verify_bitflip_detection_and_dual_restore_modes() {
    let tmp = TempDir::new().unwrap();
    let staging = tmp.path().join("staging");
    let backup_root = tmp.path().join("backups");
    fs::create_dir_all(&staging).unwrap();
    fs::create_dir_all(&backup_root).unwrap();

    let disk_path = staging.join("disk-0.vmdk");
    create_real_vmdk(&disk_path);
    let (_, original_sha) = compute_file_sha256_and_size(&disk_path).unwrap();

    let vm = common::make_vm("vm-bkp-1", "app-srv-01", 200, PowerState::PoweredOn, vec![]);
    let backend = LocalDirectoryBackupBackend::new(
        backup_root.clone(),
        Some(StoragePathGuard::new(Vec::new(), Vec::new())),
        Some(staging.clone()),
    );

    let write_res = backend
        .write(&BackupWriteRequest {
            job_id: "job_test_01".to_string(),
            plan_digest: "sha256:abcdef0123456789".to_string(),
            vm: vm.clone(),
            disks: vec![BackupSourceDisk {
                device_key: "2000".to_string(),
                file_name: "disk-0.vmdk".to_string(),
                path: disk_path.clone(),
                expected_sha256: Some(original_sha.clone()),
            }],
            verify_after_write: true,
        })
        .await
        .unwrap();

    assert!(write_res.verified);
    assert!(write_res.archive_dir.join("manifest.json").is_file());
    assert!(write_res.archive_dir.join("vm-config.json").is_file());

    // Verify vor Manipulation: gueltig (vm-config.json + disk-0.vmdk)
    let verify_ok = backend.verify(&write_res.archive_dir).await.unwrap();
    assert!(verify_ok.valid);
    assert_eq!(verify_ok.files_checked, 2);

    // Restore Mode A: NeutralVmware
    let restore_vmware = tmp.path().join("restore-vmware");
    let res_a = backend
        .restore(&BackupRestoreRequest {
            archive_dir: write_res.archive_dir.clone(),
            destination_dir: restore_vmware.clone(),
            target_mode: BackupRestoreTarget::NeutralVmware,
        })
        .await
        .unwrap();
    assert!(res_a.verified_before_restore);
    assert!(!res_a.next_steps.is_empty());
    let (_, restored_sha_a) =
        compute_file_sha256_and_size(&restore_vmware.join("disk-0.vmdk")).unwrap();
    assert_eq!(restored_sha_a, original_sha);

    // Restore Mode B: ProxmoxStaging
    let restore_pve = tmp.path().join("restore-pve");
    let res_b = backend
        .restore(&BackupRestoreRequest {
            archive_dir: write_res.archive_dir.clone(),
            destination_dir: restore_pve.clone(),
            target_mode: BackupRestoreTarget::ProxmoxStaging,
        })
        .await
        .unwrap();
    assert!(res_b.verified_before_restore);
    assert!(!res_b.next_steps.is_empty());
    let (_, restored_sha_b) =
        compute_file_sha256_and_size(&restore_pve.join("disk-0.vmdk")).unwrap();
    assert_eq!(restored_sha_b, original_sha);

    // Bitflip in Backup-Disk injizieren -> Verify MUSS Korruption erkennen und Restore blockieren!
    let backup_disk = write_res.archive_dir.join("disk-0.vmdk");
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&backup_disk)
            .unwrap();
        f.seek(SeekFrom::Start(0)).unwrap();
        f.write_all(b"XXXX").unwrap();
        f.sync_all().unwrap();
    }
    let verify_corrupt = backend.verify(&write_res.archive_dir).await.unwrap();
    assert!(!verify_corrupt.valid);
    assert!(!verify_corrupt.errors.is_empty());

    let corrupt_restore = backend
        .restore(&BackupRestoreRequest {
            archive_dir: write_res.archive_dir.clone(),
            destination_dir: tmp.path().join("restore-corrupt"),
            target_mode: BackupRestoreTarget::NeutralVmware,
        })
        .await
        .unwrap_err();
    assert_eq!(
        corrupt_restore.code(),
        migrate_runner::error::MIG_BACKUP_VERIFY_FAILED
    );

    // Backup-Ziel innerhalb von Staging wird strikt blockiert
    let unsafe_backend = LocalDirectoryBackupBackend::new(
        staging.join("nested-backup"),
        Some(StoragePathGuard::new(Vec::new(), Vec::new())),
        Some(staging.clone()),
    );
    let err = unsafe_backend.estimate(1024).await.unwrap_err();
    assert_eq!(err.code(), MIG_STOR_GUARD_PATH_UNSAFE);
}

#[test]
fn storage_guard_s3_lan_policy_and_pbs_classification() {
    let tmp = TempDir::new().unwrap();
    let allowed_dir = tmp.path().join("nvme-pool");
    let denied_dir = tmp.path().join("forbidden-disk");
    fs::create_dir_all(&allowed_dir).unwrap();
    fs::create_dir_all(&denied_dir).unwrap();

    let guard = StoragePathGuard::new(
        vec![
            allowed_dir.to_string_lossy().to_string(),
            "nvme-pool".to_string(),
        ],
        vec![
            "forbidden-disk".to_string(),
            denied_dir.to_string_lossy().to_string(),
        ],
    );

    assert!(guard
        .check_write_target(Some("nvme-pool"), Some(&allowed_dir), Some(&allowed_dir))
        .is_ok());

    let deny_err = guard
        .check_write_target(Some("forbidden-disk"), Some(&denied_dir), Some(&denied_dir))
        .unwrap_err();
    assert_eq!(deny_err.code(), MIG_STOR_GUARD_DENYLISTED);

    let other_dir = tmp.path().join("unlisted-pool");
    fs::create_dir_all(&other_dir).unwrap();
    let not_allowed = guard
        .check_write_target(Some("unlisted-pool"), Some(&other_dir), Some(&other_dir))
        .unwrap_err();
    assert_eq!(not_allowed.code(), MIG_STOR_GUARD_NOT_ALLOWLISTED);

    // LocalS3BackupBackend: Public Cloud blockiert, LAN-IP erlaubt
    let aws = LocalS3BackupBackend {
        endpoint: "https://s3.eu-central-1.amazonaws.com".to_string(),
        bucket: "mig-bkp".to_string(),
        allow_external_s3: false,
    };
    let s3_err = aws.validate_endpoint().unwrap_err();
    assert_eq!(s3_err.code(), MIG_BACKUP_EXTERNAL_S3_BLOCKED);

    let minio_lan = LocalS3BackupBackend {
        endpoint: "https://192.168.10.20:9000".to_string(),
        bucket: "mig-bkp".to_string(),
        allow_external_s3: false,
    };
    assert!(minio_lan.validate_endpoint().is_ok());

    // PBS klassifiziert Exporte ehrlich als neutrales VMware-Export-Archiv
    let pbs = PbsBackupBackend {
        repository: "backup@pbs@10.0.0.5:datastore1".to_string(),
        namespace: None,
    };
    let status = pbs.inspect_capabilities();
    assert_eq!(
        status.archive_classification,
        "neutral_vmware_export_not_native_pve_vm"
    );
}

#[test]
fn backup_skip_gate_enforces_one_time_digest_vm_and_ttl_binding() {
    let tmp = TempDir::new().unwrap();
    let state = StateStore::open(&tmp.path().join("migrate.db")).unwrap();
    let digest = "sha256:111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0000";
    let vms = vec!["vm-a".to_string(), "vm-b".to_string()];

    // Ohne risk_acknowledged abgelehnt
    let err = BackupSkipGate::issue_token(
        &state,
        "sess-1",
        &SkipGateRequest {
            plan_digest: digest.to_string(),
            vm_ids: vms.clone(),
            risk_acknowledged: false,
            reason: "Externes Backup vorhanden".to_string(),
        },
        300,
    )
    .unwrap_err();
    assert_eq!(err.code(), MIG_BACKUP_SKIP_INVALID);

    // Kurze Begruendung abgelehnt
    let err = BackupSkipGate::issue_token(
        &state,
        "sess-1",
        &SkipGateRequest {
            plan_digest: digest.to_string(),
            vm_ids: vms.clone(),
            risk_acknowledged: true,
            reason: "ok".to_string(),
        },
        300,
    )
    .unwrap_err();
    assert_eq!(err.code(), MIG_BACKUP_SKIP_INVALID);

    // Gueltiges Token ausstellen
    let issued = BackupSkipGate::issue_token(
        &state,
        "sess-1",
        &SkipGateRequest {
            plan_digest: digest.to_string(),
            vm_ids: vms.clone(),
            risk_acknowledged: true,
            reason: "Externes Backup vor 10 Minuten verifiziert".to_string(),
        },
        300,
    )
    .unwrap();

    // Anderer Plan-Digest wird abgelehnt
    assert!(BackupSkipGate::consume_token(
        &state,
        &issued.skip_token,
        "sess-1",
        "sha256:mutated_digest",
        &vms,
    )
    .is_err());

    // Andere VM-Liste wird abgelehnt
    assert!(BackupSkipGate::consume_token(
        &state,
        &issued.skip_token,
        "sess-1",
        digest,
        &["vm-a".to_string()],
    )
    .is_err());

    // Andere Session wird abgelehnt
    assert!(
        BackupSkipGate::consume_token(&state, &issued.skip_token, "sess-other", digest, &vms,)
            .is_err()
    );

    // Abgelaufenes Token wird abgelehnt
    let future = Utc::now() + ChronoDuration::seconds(600);
    assert!(BackupSkipGate::consume_token_at(
        &state,
        &issued.skip_token,
        "sess-1",
        digest,
        &vms,
        future,
    )
    .is_err());

    // Einmaliger gueltiger Verbrauch gelingt
    let consumed =
        BackupSkipGate::consume_token(&state, &issued.skip_token, "sess-1", digest, &vms).unwrap();
    assert_eq!(consumed.token_id, issued.token_id);

    // Replay desselben Tokens wird abgelehnt!
    assert!(
        BackupSkipGate::consume_token(&state, &issued.skip_token, "sess-1", digest, &vms).is_err()
    );

    let audits = state.list_audit(20).unwrap();
    assert!(audits.iter().any(|a| a.action == "backup_skip_gate_issued"));
    assert!(audits
        .iter()
        .any(|a| a.action == "backup_skip_gate_consumed"));
}

#[tokio::test]
async fn transport_streams_via_partial_computes_sha256_and_heartbeats() {
    let tmp = TempDir::new().unwrap();
    let staging = tmp.path().join("staging");
    let vm = common::make_vm(
        "vm-stream-1",
        "stream-vm",
        205,
        PowerState::PoweredOn,
        vec![],
    );
    let source = FakeSourceProvider::new(vec![vm]);
    let payload = vec![0xABu8; 96 * 1024];
    source.set_disk_payload("vm-stream-1", "2000", payload.clone());

    let lease = source.prepare_export("vm-stream-1").await.unwrap();
    let disk = &lease.disks[0];

    let lim = TokenBucketLimiter::from_mbps(8);
    assert_eq!(lim.bytes_per_sec(), 1_000_000);

    let staged = stream_disk_to_staging(
        &source,
        &lease,
        disk,
        &staging,
        "disk-0",
        Some(800),
        Some(&StoragePathGuard::new(Vec::new(), Vec::new())),
        Duration::from_millis(1),
    )
    .await
    .unwrap();

    assert_eq!(staged.bytes_written, payload.len() as u64);
    assert!(staged.final_path.is_file());
    assert!(!staging.join("disk-0.vmdk.partial").exists());
    assert!(staged.heartbeats_sent >= 2);
    assert!(source.heartbeat_count(&lease.lease_id) >= 2);

    let (sz, sha) = compute_file_sha256_and_size(&staged.final_path).unwrap();
    assert_eq!(sz, payload.len() as u64);
    assert_eq!(sha, staged.sha256);

    // Unsicherer Dateiname mit Path-Traversal wird abgelehnt
    let err = stream_disk_to_staging(
        &source,
        &lease,
        disk,
        &staging,
        "../escape",
        None,
        None,
        Duration::from_secs(10),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), MIG_STOR_GUARD_PATH_UNSAFE);
}
