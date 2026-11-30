mod common;

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use common::{make_plan, make_vm, real_vmdk_bytes};
use migrate_core::models::{ExecutionMode, MigrationPlan, PowerState, SourceProviderType};
use migrate_core::plan::compute_plan_digest;
use migrate_core::validator::validate_plan;
use migrate_runner::backup::LocalDirectoryBackupBackend;
use migrate_runner::config::RunnerConfig;
use migrate_runner::conversion::QemuImgConverter;
use migrate_runner::error::{
    MIG_BACKUP_SKIP_REQUIRED, MIG_ORCH_PLAN_DRIFT, MIG_ORCH_RECOVERY_REQUIRED,
    MIG_ROLLBACK_CONFIRM_REQUIRED, MIG_ROLLBACK_PROD_BLOCKED, MIG_SRC_STILL_RUNNING,
};
use migrate_runner::orchestrator::{
    compute_eta_range, DagScheduler, Orchestrator, ProviderBundle, RollbackOptions, VmPhase,
};
use migrate_runner::providers::fake::{FakeSourceProvider, FakeTargetProvider, FaultAction};
use migrate_runner::providers::traits::SourceInventory;
use migrate_runner::security::StoragePathGuard;
use migrate_runner::state::{IntentStatus, StateStore};
use tempfile::TempDir;

fn build_env(
    tmp: &TempDir,
    plan: &MigrationPlan,
    vmdk_bytes: &[u8],
) -> (
    Orchestrator,
    Arc<FakeSourceProvider>,
    Arc<FakeTargetProvider>,
    Arc<ProviderBundle>,
    PathBuf,
) {
    let data_dir = tmp.path().join("data");
    let staging_dir = tmp.path().join("staging");
    let backup_dir = tmp.path().join("backups");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&staging_dir).unwrap();
    fs::create_dir_all(&backup_dir).unwrap();

    let cfg = RunnerConfig {
        data_dir: data_dir.clone(),
        staging_dir: staging_dir.clone(),
        ..RunnerConfig::default()
    };
    let state = StateStore::open(&data_dir.join("migrate.db")).unwrap();
    let orch = Orchestrator::new(cfg, state);

    let source = Arc::new(FakeSourceProvider::new(plan.vms.clone()));
    for vm in &plan.vms {
        for d in &vm.disks {
            source.set_disk_payload(&vm.stable_id, &d.device_key, vmdk_bytes.to_vec());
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
        backup_dir.clone(),
        Some(StoragePathGuard::new(Vec::new(), Vec::new())),
        Some(staging_dir.clone()),
    ));

    let converter = Arc::new(QemuImgConverter::detect(
        staging_dir,
        Some(StoragePathGuard::new(Vec::new(), Vec::new())),
    ));

    let bundle = Arc::new(ProviderBundle {
        source_inventory: source.clone(),
        source_control: source.clone(),
        source_export: source.clone(),
        target_inventory: target.clone(),
        target_provisioning: target.clone(),
        backup,
        converter,
    });

    (orch, source, target, bundle, backup_dir)
}

#[tokio::test]
async fn full_cold_migration_lifecycle_backup_cutover_and_acceptance() {
    let tmp = TempDir::new().unwrap();
    let vmdk = real_vmdk_bytes();
    let vm1 = make_vm("vm-db", "db-01", 201, PowerState::PoweredOn, vec![]);
    let vm2 = make_vm(
        "vm-app",
        "app-01",
        202,
        PowerState::PoweredOn,
        vec!["vm-db"],
    );
    let plan = make_plan(vec![vm1, vm2], true, Some(tmp.path().join("backups")));
    let (orch, source, target, bundle, backup_dir) = build_env(&tmp, &plan, &vmdk);

    // 1. Dry-Run fuehrt KEINE schreibenden Aktionen auf Quelle oder Ziel aus
    let dry = orch
        .dry_run(&plan, source.as_ref(), target.as_ref(), Some("s1"), None)
        .await
        .unwrap();
    assert!(dry.can_start);
    assert!(!source.has_mutating_calls());
    assert!(!target.has_mutating_calls());
    assert!(!dry.expected_writes.is_empty());

    // 2. Job anlegen und bis AWAITING_CUTOVER ausfuehren
    let (job_id, _digest) = orch.create_and_prepare_job(&plan, "s1", None).unwrap();
    orch.run_job_until_cutover(&job_id, &plan, bundle.clone())
        .await
        .unwrap();

    // Beide VMs stehen bei AWAITING_CUTOVER, Fortschritt strikt < 100 %, Backup verifiziert
    for vm_id in ["vm-db", "vm-app"] {
        let rec = orch.state.get_vm_job(&job_id, vm_id).unwrap().unwrap();
        assert_eq!(VmPhase::parse(&rec.phase), VmPhase::AwaitingCutover);
        assert!(rec.progress_pct < 100.0);
        let det: migrate_runner::orchestrator::VmRuntimeDetails =
            serde_json::from_str(rec.details_json.as_deref().unwrap()).unwrap();
        assert_eq!(det.backup_status, "verified");
        assert!(det.backup_archive_dir.is_some());
        assert!(backup_dir
            .join(&job_id)
            .join(vm_id)
            .join("manifest.json")
            .is_file());
    }

    // Ziel-VMs wurden gestoppt angelegt und NICs sind isoliert (link_down == true)
    let tgt_db = target.get_vm(201).unwrap();
    assert!(!tgt_db.running);
    assert!(tgt_db.nics.iter().all(|n| n.link_down));

    // 3. Doppelte Quelle-Off-Pruefung beim Cutover: wenn Quelle wieder eingeschaltet wurde -> BLOCKIERT!
    source.set_power_state("vm-db", PowerState::PoweredOn);
    let err = orch
        .approve_cutover(&job_id, "vm-db", &plan, &bundle)
        .await
        .unwrap_err();
    assert_eq!(err.code(), MIG_SRC_STILL_RUNNING);
    source.set_power_state("vm-db", PowerState::PoweredOff);

    // 4. Freigegebener Cutover -> AWAITING_ACCEPTANCE (immer noch < 100 %)
    let after_cutover = orch
        .approve_cutover(&job_id, "vm-db", &plan, &bundle)
        .await
        .unwrap();
    assert_eq!(
        VmPhase::parse(&after_cutover.phase),
        VmPhase::AwaitingAcceptance
    );
    assert!(after_cutover.progress_pct < 100.0);
    let tgt_db_live = target.get_vm(201).unwrap();
    assert!(tgt_db_live.running);
    assert!(tgt_db_live.nics.iter().all(|n| !n.link_down));

    // 5. Explizite Abnahme -> erst jetzt COMPLETED (100 %)
    let accepted = orch.accept_vm(&job_id, "vm-db").unwrap();
    assert_eq!(VmPhase::parse(&accepted.phase), VmPhase::Completed);
    assert_eq!(accepted.progress_pct, 100.0);

    // Quell-VM und Backup sind weiterhin intakt
    assert_eq!(
        source.power_state("vm-db").await.unwrap(),
        PowerState::PoweredOff
    );
    assert!(backup_dir
        .join(&job_id)
        .join("vm-db")
        .join("disk-0.vmdk")
        .is_file());

    // ETA-Range Berechnung liefert sinnvolle Unsicherheitsspanne
    let eta = compute_eta_range(100_000_000, 10_000_000.0).unwrap();
    assert!(eta.min_seconds <= 10 && eta.max_seconds >= 14);
}

#[tokio::test]
async fn backup_skip_without_server_token_warm_mode_gating_and_plan_drift() {
    let tmp = TempDir::new().unwrap();
    let vmdk = real_vmdk_bytes();
    let vm = make_vm("vm-1", "srv-1", 210, PowerState::PoweredOn, vec![]);
    let mut plan = make_plan(vec![vm], false, None);
    // Manipuliertes importiertes skip_acknowledged=true zaehlt NIEMALS allein!
    plan.backup_policy.skip_acknowledged = true;
    plan.plan_digest = Some(compute_plan_digest(&plan));

    let (orch, _src, _tgt, bundle, _bkp) = build_env(&tmp, &plan, &vmdk);

    let err = orch
        .create_and_prepare_job(&plan, "sess-1", None)
        .unwrap_err();
    assert_eq!(err.code(), MIG_BACKUP_SKIP_REQUIRED);

    // Warm-Mode: fuer Nicht-VMware-Quellen weiterhin blockiert ...
    let mut warm_plan = make_plan(
        vec![make_vm("vm-1", "srv-1", 210, PowerState::PoweredOn, vec![])],
        true,
        Some(tmp.path().join("backups")),
    );
    warm_plan.execution_settings.mode = ExecutionMode::Warm;
    warm_plan.source.provider_type = SourceProviderType::RvtoolsImport;
    let err = orch
        .create_and_prepare_job(&warm_plan, "sess-1", None)
        .unwrap_err();
    assert_eq!(err.code(), "MIG-MODE-WARM-UNSUPPORTED");

    // ... fuer VMware-Quellen (CBT-Pfad, M5) nicht mehr durch den Runner blockiert.
    let mut vmware_warm = make_plan(
        vec![make_vm("vm-w", "srv-w", 211, PowerState::PoweredOn, vec![])],
        true,
        Some(tmp.path().join("backups")),
    );
    vmware_warm.execution_settings.mode = ExecutionMode::Warm;
    vmware_warm
        .source
        .capabilities
        .push("cbt_verified".to_string());
    vmware_warm
        .source
        .capabilities
        .push("vddk_available".to_string());
    vmware_warm.plan_digest = Some(compute_plan_digest(&vmware_warm));
    let tmp_w = TempDir::new().unwrap();
    let (orch_w, _src_w, _tgt_w, bundle_w, _bkp_w) = build_env(&tmp_w, &vmware_warm, &vmdk);
    let (warm_job, _) = orch_w
        .create_and_prepare_job(&vmware_warm, "sess-1", None)
        .unwrap();
    // Ohne registrierte Warm-Quelle: automatischer Cold-Fallback mit Diagnose.
    orch_w
        .run_job_until_cutover(&warm_job, &vmware_warm, bundle_w)
        .await
        .unwrap();
    let rec = orch_w.state.get_vm_job(&warm_job, "vm-w").unwrap().unwrap();
    assert_eq!(VmPhase::parse(&rec.phase), VmPhase::AwaitingCutover);
    assert!(orch_w
        .state
        .events_since(Some(&warm_job), 0, 1000)
        .unwrap()
        .iter()
        .any(|e| e.code == "MIG-WARM-FALLBACK-COLD"));

    // Plan-Drift blockiert Ausfuehrung
    let good_plan = make_plan(
        vec![make_vm("vm-1", "srv-1", 210, PowerState::PoweredOn, vec![])],
        true,
        Some(tmp.path().join("backups")),
    );
    let (job_id, _) = orch
        .create_and_prepare_job(&good_plan, "sess-1", None)
        .unwrap();
    let mut mutated = good_plan.clone();
    mutated.vms[0].cpu_cores_per_socket = Some(8);
    let drift_err = orch
        .run_job_until_cutover(&job_id, &mutated, bundle)
        .await
        .unwrap_err();
    assert_eq!(drift_err.code(), MIG_ORCH_PLAN_DRIFT);
}

#[tokio::test]
async fn dag_cycles_rejected_and_dependent_failure_isolates_independent_vms() {
    let tmp = TempDir::new().unwrap();
    let vmdk = real_vmdk_bytes();

    // 1. Zyklus A -> B -> A abgelehnt
    let cyc_a = make_vm("vm-a", "a", 220, PowerState::PoweredOn, vec!["vm-b"]);
    let cyc_b = make_vm("vm-b", "b", 221, PowerState::PoweredOn, vec!["vm-a"]);
    let cyc_plan = make_plan(vec![cyc_a, cyc_b], true, Some(tmp.path().join("backups")));
    let cyc_err = DagScheduler::build_schedule(&cyc_plan).unwrap_err();
    assert_eq!(cyc_err.code(), "MIG-DEP-CYCLE");

    // 2. db (Welle 0) schlaegt fehl -> app (Welle 1, abhaengig von db) wird blockiert,
    //    waehrend unabhaengige util (Welle 0) erfolgreich bis AWAITING_CUTOVER laeuft!
    let db = make_vm("vm-db", "db", 222, PowerState::PoweredOn, vec![]);
    let app = make_vm("vm-app", "app", 223, PowerState::PoweredOn, vec!["vm-db"]);
    let util = make_vm("vm-util", "util", 224, PowerState::PoweredOn, vec![]);
    let plan = make_plan(vec![db, app, util], true, Some(tmp.path().join("backups")));
    let (orch, source, _target, bundle, _bkp) = build_env(&tmp, &plan, &vmdk);

    source.inject_fault("prepare_export:vm-db", FaultAction::LeaseExpired, true);

    let (job_id, _) = orch.create_and_prepare_job(&plan, "sess-1", None).unwrap();
    orch.run_job_until_cutover(&job_id, &plan, bundle)
        .await
        .unwrap();

    let rec_db = orch.state.get_vm_job(&job_id, "vm-db").unwrap().unwrap();
    let rec_app = orch.state.get_vm_job(&job_id, "vm-app").unwrap().unwrap();
    let rec_util = orch.state.get_vm_job(&job_id, "vm-util").unwrap().unwrap();

    assert_eq!(VmPhase::parse(&rec_db.phase), VmPhase::Failed);
    assert_eq!(
        rec_db.last_error_code.as_deref(),
        Some("MIG-SRC-LEASE-EXPIRED")
    );
    assert_eq!(VmPhase::parse(&rec_app.phase), VmPhase::Failed);
    assert_eq!(VmPhase::parse(&rec_util.phase), VmPhase::AwaitingCutover);
}

#[tokio::test]
async fn fault_injection_and_crash_reconciliation_across_all_write_phases() {
    let tmp = TempDir::new().unwrap();
    let vmdk = real_vmdk_bytes();
    let vm = make_vm("vm-rec", "rec-01", 230, PowerState::PoweredOn, vec![]);
    let plan = make_plan(vec![vm], true, Some(tmp.path().join("backups")));
    let (orch, source, target, bundle, _bkp) = build_env(&tmp, &plan, &vmdk);

    // 1. Absturz NACH externer Mutation bei create_stopped_vm
    target.inject_fault(
        "create_stopped_vm",
        FaultAction::CrashAfterExternalMutation,
        true,
    );
    let (job_id, _) = orch.create_and_prepare_job(&plan, "sess-1", None).unwrap();
    orch.run_job_until_cutover(&job_id, &plan, bundle.clone())
        .await
        .unwrap();

    let vm_after_crash = orch.state.get_vm_job(&job_id, "vm-rec").unwrap().unwrap();
    assert_eq!(
        VmPhase::parse(&vm_after_crash.phase),
        VmPhase::RecoveryRequired
    );
    assert!(target.get_vm(230).is_some());

    // 2. Crash-Reconciliation ueber ALLE 7 kritischen Schreib-/Cutover-Phasen
    let write_phases = [
        VmPhase::Shutdown,
        VmPhase::Export,
        VmPhase::Backup,
        VmPhase::Convert,
        VmPhase::CreateTarget,
        VmPhase::ImportDisks,
        VmPhase::Cutover,
    ];
    for (idx, ph) in write_phases.iter().enumerate() {
        let intent = orch
            .state
            .record_intent(
                &job_id,
                "vm-rec",
                ph.as_str(),
                &format!("op_{idx}"),
                &format!("idem-{job_id}-{idx}"),
                None,
            )
            .unwrap();
        let reconciled = orch
            .reconcile_after_restart(source.as_ref(), target.as_ref())
            .await
            .unwrap();
        let hit = reconciled
            .iter()
            .find(|r| r.intent_id == intent.intent_id)
            .expect("Intent muss reconciliert worden sein");
        assert_eq!(hit.new_vm_phase, VmPhase::RecoveryRequired);
        assert_eq!(hit.previous_status, IntentStatus::Pending);
    }

    // Nach Reconciliation duerfen keine Pending-Intents verbleiben; alle 8 Schreib-Intents
    // (1x CrashAfterExternalMutation + 7 Phasen) muessen als Ambiguous markiert sein.
    let open = orch.state.list_open_intents().unwrap();
    assert_eq!(open.len(), 8);
    assert!(open.iter().all(|i| i.status == IntentStatus::Ambiguous));
}

#[tokio::test]
async fn rollback_enforces_all_four_phases_and_preserves_original_power_state() {
    let tmp = TempDir::new().unwrap();
    let vmdk = real_vmdk_bytes();

    // VM A: urspruenglich powered_on -> Rollback Phase 2 (AwaitingCutover)
    // VM B: urspruenglich powered_off -> Rollback Phase 2 darf Quelle NICHT starten!
    let vm_on = make_vm("vm-on", "srv-on", 240, PowerState::PoweredOn, vec![]);
    let vm_off = make_vm("vm-off", "srv-off", 241, PowerState::PoweredOff, vec![]);
    let plan = make_plan(vec![vm_on, vm_off], true, Some(tmp.path().join("backups")));
    let (orch, source, target, bundle, _bkp) = build_env(&tmp, &plan, &vmdk);

    let (job_id, _) = orch.create_and_prepare_job(&plan, "sess-1", None).unwrap();
    orch.run_job_until_cutover(&job_id, &plan, bundle.clone())
        .await
        .unwrap();

    // Phase 2 ohne confirm_discard_isolated_test -> BLOCKIERT!
    let err = orch
        .rollback_vm(
            &job_id,
            "vm-on",
            RollbackOptions {
                confirm_discard_isolated_test: false,
            },
            &bundle,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), MIG_ROLLBACK_CONFIRM_REQUIRED);

    // Phase 2 mit Bestaetigung fuer vm-on -> Quelle wieder AN, Ziel gestoppt, NICHT geloescht!
    let rb_on = orch
        .rollback_vm(
            &job_id,
            "vm-on",
            RollbackOptions {
                confirm_discard_isolated_test: true,
            },
            &bundle,
        )
        .await
        .unwrap();
    assert_eq!(VmPhase::parse(&rb_on.phase), VmPhase::RolledBack);
    assert_eq!(
        source.power_state("vm-on").await.unwrap(),
        PowerState::PoweredOn
    );
    assert!(target.get_vm(240).is_some());

    // Phase 2 mit Bestaetigung fuer vm-off -> Quelle bleibt AUS!
    let rb_off = orch
        .rollback_vm(
            &job_id,
            "vm-off",
            RollbackOptions {
                confirm_discard_isolated_test: true,
            },
            &bundle,
        )
        .await
        .unwrap();
    assert_eq!(VmPhase::parse(&rb_off.phase), VmPhase::RolledBack);
    assert_eq!(
        source.power_state("vm-off").await.unwrap(),
        PowerState::PoweredOff
    );

    // Phase 3: Nach produktivem Cutover ist automatischer Rollback STRIKT GESPERRT!
    let vm_prod = make_vm("vm-prod", "srv-prod", 242, PowerState::PoweredOn, vec![]);
    let prod_plan = make_plan(vec![vm_prod], true, Some(tmp.path().join("backups")));
    let (orch2, _s2, _t2, bundle2, _) = build_env(&tmp, &prod_plan, &vmdk);
    let (job2, _) = orch2
        .create_and_prepare_job(&prod_plan, "sess-2", None)
        .unwrap();
    orch2
        .run_job_until_cutover(&job2, &prod_plan, bundle2.clone())
        .await
        .unwrap();
    orch2
        .approve_cutover(&job2, "vm-prod", &prod_plan, &bundle2)
        .await
        .unwrap();

    let prod_err = orch2
        .rollback_vm(
            &job2,
            "vm-prod",
            RollbackOptions {
                confirm_discard_isolated_test: true,
            },
            &bundle2,
        )
        .await
        .unwrap_err();
    assert_eq!(prod_err.code(), MIG_ROLLBACK_PROD_BLOCKED);

    // Phase 4: Bei RECOVERY_REQUIRED ist automatischer Rollback gesperrt!
    let mut rec = orch2.state.get_vm_job(&job2, "vm-prod").unwrap().unwrap();
    rec.phase = VmPhase::RecoveryRequired.as_str().to_string();
    orch2.state.upsert_vm_job(&rec).unwrap();
    let rec_err = orch2
        .rollback_vm(
            &job2,
            "vm-prod",
            RollbackOptions {
                confirm_discard_isolated_test: true,
            },
            &bundle2,
        )
        .await
        .unwrap_err();
    assert_eq!(rec_err.code(), MIG_ORCH_RECOVERY_REQUIRED);
}

#[tokio::test]
async fn pause_and_cancel_halt_safely_at_checkpoints() {
    let tmp = TempDir::new().unwrap();
    let vmdk = real_vmdk_bytes();
    let vm = make_vm("vm-p", "srv-p", 250, PowerState::PoweredOn, vec![]);
    let plan = make_plan(vec![vm], true, Some(tmp.path().join("backups")));
    let (orch, _src, _tgt, bundle, _bkp) = build_env(&tmp, &plan, &vmdk);

    let (job_id, _) = orch.create_and_prepare_job(&plan, "sess-1", None).unwrap();
    orch.request_pause(&job_id).unwrap();
    orch.run_job_until_cutover(&job_id, &plan, bundle.clone())
        .await
        .unwrap();
    let rec = orch.state.get_vm_job(&job_id, "vm-p").unwrap().unwrap();
    assert_eq!(VmPhase::parse(&rec.phase), VmPhase::Paused);

    // Neuer Job mit Cancel vor Start
    let vm2 = make_vm("vm-c", "srv-c", 251, PowerState::PoweredOn, vec![]);
    let plan2 = make_plan(vec![vm2], true, Some(tmp.path().join("backups")));
    let (job_id2, _) = orch.create_and_prepare_job(&plan2, "sess-1", None).unwrap();
    orch.request_cancel(&job_id2).unwrap();
    orch.run_job_until_cutover(&job_id2, &plan2, bundle)
        .await
        .unwrap();
    let rec2 = orch.state.get_vm_job(&job_id2, "vm-c").unwrap().unwrap();
    assert_eq!(VmPhase::parse(&rec2.phase), VmPhase::Cancelled);
}

#[test]
fn scale_validation_and_dag_scheduling_for_100_and_1000_vms() {
    for count in [100usize, 1000usize] {
        let mut vms = Vec::with_capacity(count);
        for i in 0..count {
            let id = format!("vm-{i:04}");
            let name = format!("scale-vm-{i:04}");
            let dep = if i > 0 && i % 10 != 0 {
                vec![format!("vm-{:04}", i - 1)]
            } else {
                Vec::new()
            };
            let mut vm = make_vm(&id, &name, 1000 + i as u32, PowerState::PoweredOn, vec![]);
            vm.target_config.depends_on_vms = dep;
            vms.push(vm);
        }
        let mut plan = make_plan(vms, true, Some(PathBuf::from("/var/backups/migrate")));
        plan.target.nodes[0].memory_total_bytes = Some(4 * 1024 * 1024 * 1024 * 1024);
        plan.target.nodes[0].memory_free_bytes = Some(3 * 1024 * 1024 * 1024 * 1024);
        plan.target.storages[0].total_bytes = Some(100 * 1024 * 1024 * 1024 * 1024);
        plan.target.storages[0].available_bytes = Some(90 * 1024 * 1024 * 1024 * 1024);

        let start = Instant::now();
        let val = validate_plan(&plan);
        let sched = DagScheduler::build_schedule(&plan).unwrap();
        let elapsed = start.elapsed();

        assert!(
            !val.has_blockers,
            "Scale-Plan ({count} VMs) sollte keine Blocker haben: {:?}",
            val.diagnostics
        );
        assert_eq!(sched.waves.len(), 10);
        let total_scheduled: usize = sched.waves.iter().map(Vec::len).sum();
        assert_eq!(total_scheduled, count);
        assert!(
            elapsed.as_secs_f64() < 5.0,
            "Scale-Test ({count} VMs) dauerte zu lange: {elapsed:?}"
        );
    }
}
