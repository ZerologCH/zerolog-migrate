use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use chrono::Utc;
use migrate_core::models::{
    DiskFormat, ExecutionMode, MigrationPlan, PowerState, TargetDiskBus, TargetNicModel,
    ValidationResult, VmPlan,
};
use migrate_core::plan::compute_plan_digest;
use migrate_core::validator::validate_plan;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, Semaphore};
use uuid::Uuid;

use crate::backup::BackupSkipGate;
use crate::config::RunnerConfig;
use crate::conversion::detect_conversion_capabilities;
use crate::error::{
    RunnerError, MIG_BACKUP_SKIP_REQUIRED, MIG_BACKUP_VERIFY_FAILED, MIG_ORCH_INVALID_STATE,
    MIG_ORCH_PLAN_DRIFT, MIG_ORCH_RECOVERY_REQUIRED, MIG_ROLLBACK_CONFIRM_REQUIRED,
    MIG_ROLLBACK_PROD_BLOCKED, MIG_SRC_STILL_RUNNING, MIG_TGT_ISOLATION_UNVERIFIED,
    MIG_TGT_TASK_FAILED, MIG_TGT_VMID_FOREIGN, MIG_WIN_VIRTIO_ACTIVATION_DUMMY_LEFT,
    MIG_WIN_VIRTIO_ACTIVATION_TIME_BASED,
};
use crate::providers::traits::{
    pve_volume_id, AttachDiskSpec, BackupBackend, BackupSourceDisk, BackupWriteRequest,
    ConversionRequest, Converter, CreateVmSpec, DummyDiskSpec, GuestAdaptationRequest,
    ImportDiskSpec, SourceControl, SourceExport, SourceInventory, TargetInventory, TargetNicSpec,
    TargetProvisioning, TargetTaskStatus, VmConfigPatch, VmidCheckResult,
};
use crate::security::StoragePathGuard;
use crate::state::{IntentStatus, StateStore, VmJobRecord};
use crate::transport::stream_disk_to_staging;

pub mod virtio_activation;
pub mod warm;

pub use virtio_activation::{
    run_virtio_activation, DiskSlotMove, VirtioActivationParams, VirtioActivationPhase,
    VirtioActivationState,
};
pub use warm::{WarmCleanupReport, WarmOptions, WarmRuntimeState};

/// Explizite Zustandsmaschine pro Job und VM (26 Zustaende, ADR-0003, plus 3 Warm-Zustaende M5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VmPhase {
    Draft,
    Validated,
    AwaitingApproval,
    Queued,
    Preflight,
    /// Warm: CBT pruefen/aktivieren, Basis-Snapshot, Voll-Pre-Copy bei laufender Quelle.
    WarmPrecopy,
    /// Warm: Delta-Runde(n) ueber CBT bei laufender Quelle.
    WarmDeltaSync,
    /// Warm: Downtime-Fenster (Shutdown, letztes Delta, Snapshot-Konsolidierung).
    WarmCutover,
    Shutdown,
    Export,
    Backup,
    Convert,
    CreateTarget,
    ImportDisks,
    VerifyIsolated,
    AwaitingCutover,
    Cutover,
    VerifyService,
    AwaitingAcceptance,
    Completed,
    PauseRequested,
    Paused,
    CancelRequested,
    Cancelled,
    Failed,
    RecoveryRequired,
    RollbackRequested,
    RollingBack,
    RolledBack,
}

impl VmPhase {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Draft => "DRAFT",
            Self::Validated => "VALIDATED",
            Self::AwaitingApproval => "AWAITING_APPROVAL",
            Self::Queued => "QUEUED",
            Self::Preflight => "PREFLIGHT",
            Self::WarmPrecopy => "WARM_PRECOPY",
            Self::WarmDeltaSync => "WARM_DELTA_SYNC",
            Self::WarmCutover => "WARM_CUTOVER",
            Self::Shutdown => "SHUTDOWN",
            Self::Export => "EXPORT",
            Self::Backup => "BACKUP",
            Self::Convert => "CONVERT",
            Self::CreateTarget => "CREATE_TARGET",
            Self::ImportDisks => "IMPORT_DISKS",
            Self::VerifyIsolated => "VERIFY_ISOLATED",
            Self::AwaitingCutover => "AWAITING_CUTOVER",
            Self::Cutover => "CUTOVER",
            Self::VerifyService => "VERIFY_SERVICE",
            Self::AwaitingAcceptance => "AWAITING_ACCEPTANCE",
            Self::Completed => "COMPLETED",
            Self::PauseRequested => "PAUSE_REQUESTED",
            Self::Paused => "PAUSED",
            Self::CancelRequested => "CANCEL_REQUESTED",
            Self::Cancelled => "CANCELLED",
            Self::Failed => "FAILED",
            Self::RecoveryRequired => "RECOVERY_REQUIRED",
            Self::RollbackRequested => "ROLLBACK_REQUESTED",
            Self::RollingBack => "ROLLING_BACK",
            Self::RolledBack => "ROLLED_BACK",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "DRAFT" => Self::Draft,
            "VALIDATED" => Self::Validated,
            "AWAITING_APPROVAL" => Self::AwaitingApproval,
            "QUEUED" => Self::Queued,
            "PREFLIGHT" => Self::Preflight,
            "WARM_PRECOPY" => Self::WarmPrecopy,
            "WARM_DELTA_SYNC" => Self::WarmDeltaSync,
            "WARM_CUTOVER" => Self::WarmCutover,
            "SHUTDOWN" => Self::Shutdown,
            "EXPORT" => Self::Export,
            "BACKUP" => Self::Backup,
            "CONVERT" => Self::Convert,
            "CREATE_TARGET" => Self::CreateTarget,
            "IMPORT_DISKS" => Self::ImportDisks,
            "VERIFY_ISOLATED" => Self::VerifyIsolated,
            "AWAITING_CUTOVER" => Self::AwaitingCutover,
            "CUTOVER" => Self::Cutover,
            "VERIFY_SERVICE" => Self::VerifyService,
            "AWAITING_ACCEPTANCE" => Self::AwaitingAcceptance,
            "COMPLETED" => Self::Completed,
            "PAUSE_REQUESTED" => Self::PauseRequested,
            "PAUSED" => Self::Paused,
            "CANCEL_REQUESTED" => Self::CancelRequested,
            "CANCELLED" => Self::Cancelled,
            "FAILED" => Self::Failed,
            "RECOVERY_REQUIRED" => Self::RecoveryRequired,
            "ROLLBACK_REQUESTED" => Self::RollbackRequested,
            "ROLLING_BACK" => Self::RollingBack,
            "ROLLED_BACK" => Self::RolledBack,
            _ => Self::RecoveryRequired,
        }
    }

    /// Fortschritt in Prozent; niemals 100 % vor `COMPLETED` nach Verifikation und Abnahme.
    pub fn nominal_progress_pct(&self) -> f64 {
        match self {
            Self::Draft => 0.0,
            Self::Validated | Self::AwaitingApproval => 2.0,
            Self::Queued => 5.0,
            Self::Preflight => 10.0,
            Self::WarmPrecopy => 20.0,
            Self::WarmDeltaSync => 28.0,
            Self::WarmCutover => 32.0,
            Self::Shutdown => 15.0,
            Self::Export => 35.0,
            Self::Backup => 50.0,
            Self::Convert => 65.0,
            Self::CreateTarget => 72.0,
            Self::ImportDisks => 82.0,
            Self::VerifyIsolated => 88.0,
            Self::AwaitingCutover => 90.0,
            Self::Cutover => 94.0,
            Self::VerifyService => 96.0,
            Self::AwaitingAcceptance => 98.0,
            Self::Completed => 100.0,
            Self::PauseRequested
            | Self::Paused
            | Self::CancelRequested
            | Self::Cancelled
            | Self::Failed
            | Self::RecoveryRequired
            | Self::RollbackRequested
            | Self::RollingBack
            | Self::RolledBack => 0.0,
        }
    }

    pub fn is_post_cutover_productive(&self) -> bool {
        matches!(
            self,
            Self::Cutover | Self::VerifyService | Self::AwaitingAcceptance | Self::Completed
        )
    }

    pub fn is_isolated_test_phase(&self) -> bool {
        matches!(self, Self::VerifyIsolated | Self::AwaitingCutover)
    }
}

/// Einzelne erwartete Schreibaktion im Dry-Run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DryRunWriteAction {
    pub target: String,
    pub object_id: String,
    pub action: String,
    pub details: String,
}

/// Ergebnis eines read-only Dry-Runs (erzeugt keine VMs, Disks oder Power-Aenderungen).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DryRunReport {
    pub plan_digest: String,
    pub can_start: bool,
    pub validation: ValidationResult,
    pub expected_writes: Vec<DryRunWriteAction>,
    pub estimated_downtime_min_seconds: u64,
    pub estimated_downtime_max_seconds: u64,
    pub backup_required: bool,
    pub backup_skip_token_valid: bool,
    pub unverified_capabilities: Vec<String>,
    pub expires_at: String,
}

/// Laufzeit-ETA mit Unsicherheitsbereich (keine falsche Garantie).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct EtaRange {
    pub min_seconds: u64,
    pub max_seconds: u64,
}

/// Berechnet ETA-Bereich aus gemessenem Durchsatz und verbleibenden Bytes.
pub fn compute_eta_range(remaining_bytes: u64, measured_bytes_per_sec: f64) -> Option<EtaRange> {
    if remaining_bytes == 0 {
        return Some(EtaRange {
            min_seconds: 0,
            max_seconds: 0,
        });
    }
    if measured_bytes_per_sec <= 1.0 {
        return None;
    }
    let base = (remaining_bytes as f64) / measured_bytes_per_sec;
    let min_seconds = (base * 0.85).floor().max(1.0) as u64;
    let max_seconds = (base * 1.45).ceil().max(min_seconds as f64) as u64;
    Some(EtaRange {
        min_seconds,
        max_seconds,
    })
}

/// Optionen fuer phasengebundenen Rollback.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RollbackOptions {
    /// Zwingend `true`, wenn Ziel bereits isoliert gestartet/getestet wurde.
    pub confirm_discard_isolated_test: bool,
}

/// Ergebnis einer Crash-Reconciliation beim Runner-Neustart.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconciliationEntry {
    pub job_id: String,
    pub vm_id: String,
    pub intent_id: String,
    pub phase: String,
    pub previous_status: IntentStatus,
    pub new_vm_phase: VmPhase,
    pub detail: String,
}

/// Persisted Metadata in `VmJobRecord::details_json` fuer UI & Reconcile.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VmRuntimeDetails {
    pub upids: Vec<String>,
    pub active_upid: Option<String>,
    pub backup_status: String,
    pub skipped_reason: Option<String>,
    pub throughput_bytes_per_sec: Option<f64>,
    pub eta_min_seconds: Option<u64>,
    pub eta_max_seconds: Option<u64>,
    pub staged_disks: Vec<StagedDiskRecord>,
    pub converted_disks: Vec<ConvertedDiskRecord>,
    pub backup_archive_dir: Option<String>,
    pub isolated_nic_verified: bool,
    /// Warm-Migration: Snapshot-MoRefs, changeIds, Byte-Bilanz (fuer Resume-Cleanup persistiert).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm: Option<warm::WarmRuntimeState>,
    /// Windows-VirtIO-Aktivierung: Phase, Dummy-Volume, Slot-Umzug (fuer Recovery/Rollback).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtio_activation: Option<VirtioActivationState>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedDiskRecord {
    pub device_key: String,
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConvertedDiskRecord {
    pub device_key: String,
    pub path: String,
    pub format: DiskFormat,
    pub size_bytes: u64,
    pub sha256: String,
}

/// Konkreter Ablaufplan aus dem DAG-Scheduler (Wellen von parallel ausführbaren VMs).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduledPlan {
    /// Topologisch geordnete Wellen (innerhalb jeder Welle bestehen keine Abhaengigkeiten).
    pub waves: Vec<Vec<String>>,
    /// Vollstaendige Abhaengigkeitsliste je VM (inkl. ueber Migrationsgruppen).
    pub dependencies: BTreeMap<String, Vec<String>>,
}

/// DAG-Abhaengigkeits-Scheduler fuer VMs und Migrationsgruppen.
pub struct DagScheduler;

impl DagScheduler {
    /// Berechnet topologische Ausfuehrungswellen ueber `depends_on_vms` und `migration_groups`.
    /// Erkennt Zyklen deterministisch und lehnt sie ab.
    pub fn build_schedule(plan: &MigrationPlan) -> Result<ScheduledPlan, RunnerError> {
        let selected: Vec<&VmPlan> = plan.vms.iter().filter(|v| v.selected).collect();
        let selected_ids: BTreeSet<String> = selected.iter().map(|v| v.stable_id.clone()).collect();

        // Gruppenzugehoerigkeit und Gruppen-Abhaengigkeiten aufloesen.
        let mut group_members: HashMap<String, Vec<String>> = HashMap::new();
        for vm in &selected {
            if let Some(ref gid) = vm.target_config.migration_group_id {
                group_members
                    .entry(gid.clone())
                    .or_default()
                    .push(vm.stable_id.clone());
            }
        }
        let group_deps: HashMap<String, Vec<String>> = plan
            .migration_groups
            .iter()
            .map(|g| (g.group_id.clone(), g.depends_on_groups.clone()))
            .collect();

        let mut deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for vm in &selected {
            let entry = deps.entry(vm.stable_id.clone()).or_default();
            for dep in &vm.target_config.depends_on_vms {
                if dep == &vm.stable_id {
                    return Err(RunnerError::coded(
                        "MIG-DEP-CYCLE",
                        format!("VM '{}' haengt zyklisch von sich selbst ab.", vm.stable_id),
                        Some("Selbstabhaengigkeit entfernen.".into()),
                        StatusCode::BAD_REQUEST,
                    ));
                }
                if !selected_ids.contains(dep) {
                    return Err(RunnerError::coded(
                        "MIG-DEP-UNKNOWN",
                        format!(
                            "VM '{}' referenziert nicht ausgewaehlte oder unbekannte Abhaengigkeit '{}'.",
                            vm.stable_id, dep
                        ),
                        Some("Abhaengigkeit korrigieren oder Ziel-VM auswaehlen.".into()),
                        StatusCode::BAD_REQUEST,
                    ));
                }
                entry.insert(dep.clone());
            }
            if let Some(ref gid) = vm.target_config.migration_group_id {
                if let Some(parent_groups) = group_deps.get(gid) {
                    for pg in parent_groups {
                        if pg == gid {
                            return Err(RunnerError::coded(
                                "MIG-DEP-CYCLE",
                                format!(
                                    "Migrationsgruppe '{gid}' haengt zyklisch von sich selbst ab."
                                ),
                                Some("Gruppenabhaengigkeit korrigieren.".into()),
                                StatusCode::BAD_REQUEST,
                            ));
                        }
                        if let Some(members) = group_members.get(pg) {
                            for m in members {
                                if m != &vm.stable_id {
                                    entry.insert(m.clone());
                                }
                            }
                        }
                    }
                }
            }
        }

        // Prioritaet fuer deterministische Sortierung (hoehere Prioritaet zuerst, dann stable_id).
        let priority_map: HashMap<String, u32> = selected
            .iter()
            .map(|v| (v.stable_id.clone(), v.target_config.priority))
            .collect();

        // Kahn-Algorithmus mit Wellenbildung.
        let mut indegree: BTreeMap<String, usize> = BTreeMap::new();
        let mut dependents: HashMap<String, Vec<String>> = HashMap::new();
        for (vm_id, dset) in &deps {
            indegree.insert(vm_id.clone(), dset.len());
            for d in dset {
                dependents.entry(d.clone()).or_default().push(vm_id.clone());
            }
        }

        let mut waves = Vec::new();
        let mut remaining: BTreeSet<String> = selected_ids.clone();

        while !remaining.is_empty() {
            let mut ready: Vec<String> = remaining
                .iter()
                .filter(|id| *indegree.get(*id).unwrap_or(&0) == 0)
                .cloned()
                .collect();

            if ready.is_empty() {
                return Err(RunnerError::coded(
                    "MIG-DEP-CYCLE",
                    "Zyklische Abhaengigkeit im Migrations-DAG erkannt.",
                    Some("Zyklus in depends_on_vms oder migration_groups aufloesen.".into()),
                    StatusCode::BAD_REQUEST,
                ));
            }

            ready.sort_by(|a, b| {
                let pa = *priority_map.get(a).unwrap_or(&50);
                let pb = *priority_map.get(b).unwrap_or(&50);
                pb.cmp(&pa).then_with(|| a.cmp(b))
            });

            for id in &ready {
                remaining.remove(id);
                if let Some(children) = dependents.get(id) {
                    for child in children {
                        if let Some(deg) = indegree.get_mut(child) {
                            *deg = deg.saturating_sub(1);
                        }
                    }
                }
            }
            waves.push(ready);
        }

        let dependencies = deps
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect();

        Ok(ScheduledPlan {
            waves,
            dependencies,
        })
    }
}

/// Ziel-Disk-Zuordnung: (device_key, storage_id, mount_path, format, bus, slot).
type DiskTarget = (
    String,
    String,
    Option<PathBuf>,
    DiskFormat,
    TargetDiskBus,
    u32,
);

/// Ergebnis des Preflights einer VM (gemeinsam fuer Cold und Warm).
#[derive(Debug, Clone)]
struct VmPreflight {
    target_node: String,
    target_vmid: u32,
    originally_powered_on: bool,
    disk_targets: Vec<DiskTarget>,
}

/// Buendel aller Provider-Schnittstellen fuer einen Migrationslauf.
pub struct ProviderBundle {
    pub source_inventory: Arc<dyn SourceInventory>,
    pub source_control: Arc<dyn SourceControl>,
    pub source_export: Arc<dyn SourceExport>,
    pub target_inventory: Arc<dyn TargetInventory>,
    pub target_provisioning: Arc<dyn TargetProvisioning>,
    pub backup: Arc<dyn BackupBackend>,
    pub converter: Arc<dyn Converter>,
}

/// Event-Payload fuer WebSocket-Broadcast.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BroadcastEvent {
    pub seq: i64,
    pub timestamp: String,
    pub job_id: String,
    pub vm_stable_id: Option<String>,
    pub level: String,
    pub code: String,
    pub message: String,
    pub phase: Option<VmPhase>,
}

/// Zentrale Migrations-Orchestrator-Engine.
pub struct Orchestrator {
    pub config: RunnerConfig,
    pub state: StateStore,
    pub storage_guard: StoragePathGuard,
    pub event_tx: broadcast::Sender<BroadcastEvent>,
    /// Optional registrierte Warm-Quelle (VMware CBT); ohne Registrierung faellt Warm auf Cold zurueck.
    warm: std::sync::RwLock<Option<warm::WarmRegistration>>,
}

impl Orchestrator {
    pub fn new(config: RunnerConfig, state: StateStore) -> Self {
        let storage_guard = StoragePathGuard::new(
            config.storage_allowlist.clone(),
            config.storage_denylist.clone(),
        );
        let (event_tx, _) = broadcast::channel(512);
        Self {
            config,
            state,
            storage_guard,
            event_tx,
            warm: std::sync::RwLock::new(None),
        }
    }

    pub fn emit(
        &self,
        job_id: &str,
        vm_id: Option<&str>,
        level: &str,
        code: &str,
        message: &str,
        phase: Option<VmPhase>,
    ) -> Result<BroadcastEvent, RunnerError> {
        let rec = self.state.emit_event(job_id, vm_id, level, code, message)?;
        let ev = BroadcastEvent {
            seq: rec.seq,
            timestamp: rec.created_at,
            job_id: rec.job_id,
            vm_stable_id: rec.vm_id,
            level: rec.level,
            code: rec.code,
            message: rec.message,
            phase,
        };
        let _ = self.event_tx.send(ev.clone());
        Ok(ev)
    }

    /// Fuehrt einen streng read-only Dry-Run gegen Live-Provider durch (keine VMs, Disks oder Power-Aenderungen).
    pub async fn dry_run(
        &self,
        plan: &MigrationPlan,
        source_inv: &dyn SourceInventory,
        target_inv: &dyn TargetInventory,
        session_id: Option<&str>,
        skip_gate_token: Option<&str>,
    ) -> Result<DryRunReport, RunnerError> {
        let mut live_plan = plan.clone();

        // Storage Allow/Denylist aus Runner-Konfiguration ergaenzen.
        for allow in &self.config.storage_allowlist {
            if !live_plan.target.storage_allowlist.contains(allow) {
                live_plan.target.storage_allowlist.push(allow.clone());
            }
        }
        for deny in &self.config.storage_denylist {
            if !live_plan.target.storage_denylist.contains(deny) {
                live_plan.target.storage_denylist.push(deny.clone());
            }
        }

        // Read-only Live-Abfrage der Quelle & Ziel-Capabilities/Permissions.
        let src_caps = source_inv.capabilities().await?;
        let tgt_caps = target_inv.capabilities().await?;
        let tgt_perms = target_inv.permissions().await?;
        let live_nodes = target_inv.nodes().await?;
        let live_storages = target_inv.storage().await?;
        let live_networks = target_inv.networks().await?;

        if !live_nodes.is_empty() {
            live_plan.target.nodes = live_nodes;
        }
        if !live_storages.is_empty() {
            live_plan.target.storages = live_storages;
        }
        if !live_networks.is_empty() {
            live_plan.target.networks = live_networks;
        }
        if tgt_caps.quorum_ok.is_some() {
            live_plan.target.quorum_ok = tgt_caps.quorum_ok;
        }

        let mut validation = validate_plan(&live_plan);
        let plan_digest = compute_plan_digest(plan);
        validation.plan_digest = plan_digest.clone();

        // DAG-Pruefung.
        if let Err(err) = DagScheduler::build_schedule(&live_plan) {
            validation
                .diagnostics
                .push(migrate_core::models::Diagnostic {
                    code: err.code().to_string(),
                    severity: migrate_core::models::DiagnosticSeverity::Blocker,
                    object_id: live_plan.plan_id.clone(),
                    object_type: "plan".to_string(),
                    message: err.to_string(),
                    cause: "Abhaengigkeitsgraph ist fehlerhaft oder zyklisch.".to_string(),
                    remediation: "Abhaengigkeiten zwischen VMs und Gruppen pruefen.".to_string(),
                });
            validation.has_blockers = true;
            validation.blocker_count += 1;
        }

        // Rechtepruefung auf Proxmox.
        if !tgt_perms.can_allocate_vm || !tgt_perms.can_allocate_datastore {
            validation
                .diagnostics
                .push(migrate_core::models::Diagnostic {
                    code: "MIG-TGT-PERMISSIONS-MISSING".to_string(),
                    severity: migrate_core::models::DiagnosticSeverity::Blocker,
                    object_id: "target".to_string(),
                    object_type: "target".to_string(),
                    message: format!(
                        "Fehlende Proxmox-Berechtigungen: {}",
                        tgt_perms.missing_privileges.join(", ")
                    ),
                    cause: "API-Token verfuegt nicht ueber die benoetigten Ausfuehrungsrechte."
                        .to_string(),
                    remediation:
                        "Minimalrechte gem. docs/security/MINIMAL-PERMISSIONS.md zuweisen."
                            .to_string(),
                });
            validation.has_blockers = true;
            validation.blocker_count += 1;
        }

        // Unverifizierte Faehigkeiten transparent ausweisen.
        let mut unverified = Vec::new();
        unverified.extend(src_caps.unverified_capabilities);
        unverified.extend(tgt_caps.unverified_capabilities);
        let conv_caps = detect_conversion_capabilities(None);
        if !conv_caps.virt_v2v_available {
            unverified.push(
                "virt-v2v nicht installiert (Windows-VirtIO-Konvertierung unverifiziert)"
                    .to_string(),
            );
        }
        unverified.push(
            "Write-Operationen auf Zielstorage erst nach explizitem Write-Probe verifiziert"
                .to_string(),
        );

        // Erwartete Schreib- und Power-Aktionen sowie Downtime-Schaetzung inkl. Backup.
        let mut expected_writes = Vec::new();
        let mut total_bytes = 0u64;
        let selected_vm_ids: Vec<String> = live_plan
            .vms
            .iter()
            .filter(|v| v.selected)
            .map(|v| v.stable_id.clone())
            .collect();

        for vm in live_plan.vms.iter().filter(|v| v.selected) {
            let vm_bytes: u64 = vm
                .disks
                .iter()
                .map(|d| d.used_bytes.or(d.virtual_size_bytes).unwrap_or(0))
                .sum();
            total_bytes = total_bytes.saturating_add(vm_bytes);

            if vm.power_state == PowerState::PoweredOn {
                expected_writes.push(DryRunWriteAction {
                    target: "vmware".to_string(),
                    object_id: vm.stable_id.clone(),
                    action: "ShutdownGuest".to_string(),
                    details: format!(
                        "Kontrolliertes Herunterfahren von '{}' vor Cold-Export.",
                        vm.name
                    ),
                });
            }
            expected_writes.push(DryRunWriteAction {
                target: "local_staging".to_string(),
                object_id: vm.stable_id.clone(),
                action: "ExportAndConvert".to_string(),
                details: format!("{} Disk(s) exportieren und konvertieren.", vm.disks.len()),
            });
            if live_plan.backup_policy.enabled {
                expected_writes.push(DryRunWriteAction {
                    target: "backup".to_string(),
                    object_id: vm.stable_id.clone(),
                    action: "WriteAndVerifyBackup".to_string(),
                    details: "Unveraendertes Exportarchiv schreiben und per SHA-256 pruefen (erhoeht Cold-Downtime)."
                        .to_string(),
                });
            }
            expected_writes.push(DryRunWriteAction {
                target: "proxmox".to_string(),
                object_id: vm
                    .target_config
                    .vmid
                    .map(|id| format!("vmid:{id}"))
                    .unwrap_or_else(|| vm.stable_id.clone()),
                action: "CreateStoppedVmAndImportDisks".to_string(),
                details: format!(
                    "Gestoppte Ziel-VM auf Node '{}' anlegen, Disks importieren, NICs initial getrennt.",
                    vm.target_config.target_node.as_deref().unwrap_or("unbekannt")
                ),
            });
        }

        // Bandbreitenbasierte Downtime-Schaetzung (inkl. Backup-Overhead im Cold-Modus).
        let eff_bps = live_plan
            .execution_settings
            .bandwidth_limit_mbps
            .map(|m| (m as u64).saturating_mul(125_000))
            .unwrap_or(100_000_000)
            .max(1_000_000) as f64;
        let multiplier = if live_plan.backup_policy.enabled {
            2.1
        } else {
            1.4
        };
        let base_secs =
            ((total_bytes as f64) / eff_bps * multiplier) + (selected_vm_ids.len() as f64 * 45.0);
        let min_secs = (base_secs * 0.8).max(30.0) as u64;
        let max_secs = (base_secs * 1.6).max(min_secs as f64 + 30.0) as u64;

        let backup_required = live_plan.backup_policy.enabled;
        let backup_skip_token_valid = if backup_required {
            true
        } else if let (Some(sess), Some(tok)) = (session_id, skip_gate_token) {
            BackupSkipGate::is_token_valid(&self.state, tok, sess, &plan_digest, &selected_vm_ids)?
        } else {
            false
        };

        let can_start = !validation.has_blockers
            && !selected_vm_ids.is_empty()
            && (backup_required || backup_skip_token_valid);

        let expires_at = (Utc::now()
            + chrono::Duration::seconds(self.config.dry_run_ttl_seconds as i64))
        .to_rfc3339();

        Ok(DryRunReport {
            plan_digest,
            can_start,
            validation,
            expected_writes,
            estimated_downtime_min_seconds: min_secs,
            estimated_downtime_max_seconds: max_secs,
            backup_required,
            backup_skip_token_valid,
            unverified_capabilities: unverified,
            expires_at,
        })
    }

    /// Legt einen neuen Job transaktional an, prueft Backup-Skip-Gate und erwirbt VM-Locks.
    pub fn create_and_prepare_job(
        &self,
        plan: &MigrationPlan,
        session_id: &str,
        skip_gate_token: Option<&str>,
    ) -> Result<(String, String), RunnerError> {
        // Warm (CBT/Pre-Copy) gibt es nur fuer VMware-Quellen; alle anderen bleiben blockiert.
        if plan.execution_settings.mode == ExecutionMode::Warm
            && !warm::source_supports_warm(plan.source.provider_type)
        {
            return Err(RunnerError::coded(
                "MIG-MODE-WARM-UNSUPPORTED",
                format!(
                    "Warm-Migration wird fuer Quelltyp '{:?}' nicht unterstuetzt (nur VMware ESXi/vCenter mit CBT).",
                    plan.source.provider_type
                ),
                Some("Modus auf 'cold' stellen.".into()),
                StatusCode::BAD_REQUEST,
            ));
        }

        let validation = validate_plan(plan);
        if validation.has_blockers {
            return Err(RunnerError::coded(
                "MIG-ORCH-PLAN-BLOCKED",
                format!(
                    "Migrationsplan enthaelt {} Blocker und darf nicht gestartet werden.",
                    validation.blocker_count
                ),
                Some("Alle Blocker im Validierungsbericht beheben.".into()),
                StatusCode::BAD_REQUEST,
            ));
        }

        // DAG-Zyklen pruefen.
        let _ = DagScheduler::build_schedule(plan)?;

        let plan_digest = compute_plan_digest(plan);
        let selected_vms: Vec<&VmPlan> = plan.vms.iter().filter(|v| v.selected).collect();
        if selected_vms.is_empty() {
            return Err(RunnerError::coded(
                "MIG-ORCH-NO-VMS",
                "Keine VMs fuer die Migration ausgewaehlt.",
                None,
                StatusCode::BAD_REQUEST,
            ));
        }
        let selected_ids: Vec<String> = selected_vms.iter().map(|v| v.stable_id.clone()).collect();

        // Backup-Skip-Gate: importiertes `skip_acknowledged: true` zaehlt NIEMALS allein!
        let mut consumed_skip_id: Option<String> = None;
        let mut skip_reason: Option<String> = None;
        if !plan.backup_policy.enabled {
            let raw_tok = skip_gate_token.ok_or_else(|| {
                RunnerError::coded(
                    MIG_BACKUP_SKIP_REQUIRED,
                    "Backup ist deaktiviert. Importiertes skip_acknowledged reicht nicht aus; gueltiges serverseitiges Skip-Gate-Token erforderlich.",
                    Some("POST /api/v1/backup/skip-gate mit Risikobestaetigung und VM-Liste aufrufen.".into()),
                    StatusCode::PRECONDITION_REQUIRED,
                )
            })?;
            let consumed = BackupSkipGate::consume_token(
                &self.state,
                raw_tok,
                session_id,
                &plan_digest,
                &selected_ids,
            )?;
            consumed_skip_id = Some(consumed.token_id);
            skip_reason = Some(consumed.reason);
        }

        let plan_json = serde_json::to_string(plan)?;
        self.state
            .save_plan(&plan.plan_id, &plan_digest, &plan_json)?;

        let job_id = format!("job_{}", Uuid::new_v4().simple());

        // Pro-VM-Lock erwerben (verhindert konkurrierende Jobs derselben VM).
        let mut locked: Vec<String> = Vec::new();
        for vm in &selected_vms {
            if let Err(e) = self.state.acquire_vm_lock(&vm.stable_id, &job_id) {
                for already in &locked {
                    let _ = self.state.release_vm_lock(already, &job_id);
                }
                return Err(e);
            }
            locked.push(vm.stable_id.clone());
        }

        self.state.create_job(
            &job_id,
            &plan.plan_id,
            &plan_digest,
            VmPhase::Queued.as_str(),
            Some(&plan_digest),
            consumed_skip_id.as_deref(),
        )?;

        let now = Utc::now().to_rfc3339();
        for vm in &selected_vms {
            let total_bytes: u64 = vm
                .disks
                .iter()
                .map(|d| d.virtual_size_bytes.or(d.used_bytes).unwrap_or(0))
                .sum();
            let details = VmRuntimeDetails {
                backup_status: if plan.backup_policy.enabled {
                    "pending".to_string()
                } else {
                    "skipped".to_string()
                },
                skipped_reason: skip_reason.clone(),
                ..Default::default()
            };
            let rec = VmJobRecord {
                job_id: job_id.clone(),
                vm_id: vm.stable_id.clone(),
                vm_name: vm.name.clone(),
                phase: VmPhase::Queued.as_str().to_string(),
                originally_powered_on: vm.power_state == PowerState::PoweredOn,
                target_node: vm.target_config.target_node.clone(),
                target_vmid: vm.target_config.vmid,
                progress_pct: VmPhase::Queued.nominal_progress_pct(),
                bytes_transferred: 0,
                bytes_total: total_bytes,
                last_error_code: None,
                last_error_message: None,
                details_json: Some(serde_json::to_string(&details)?),
                updated_at: now.clone(),
            };
            self.state.upsert_vm_job(&rec)?;
        }

        self.emit(
            &job_id,
            None,
            "info",
            "MIG-JOB-QUEUED",
            &format!(
                "Migrationsjob '{}' fuer {} VM(s) eingereiht (Plan-Digest {}).",
                job_id,
                selected_vms.len(),
                plan_digest
            ),
            Some(VmPhase::Queued),
        )?;

        Ok((job_id, plan_digest))
    }

    /// Fuehrt einen eingereihten Job bis `AWAITING_CUTOVER` (fuer jede VM gemaess DAG & Concurrency-Caps) aus.
    pub async fn run_job_until_cutover(
        &self,
        job_id: &str,
        plan: &MigrationPlan,
        providers: Arc<ProviderBundle>,
    ) -> Result<(), RunnerError> {
        let job = self
            .state
            .get_job(job_id)?
            .ok_or_else(|| RunnerError::NotFound(format!("Job '{job_id}' nicht gefunden.")))?;

        // Plan-Drift-Pruefung vor Ausfuehrung.
        let current_digest = compute_plan_digest(plan);
        if current_digest != job.plan_digest {
            self.state
                .update_job_state(job_id, VmPhase::Failed.as_str())?;
            return Err(RunnerError::coded(
                MIG_ORCH_PLAN_DRIFT,
                "Plan-Digest weicht vom freigegebenen Job-Plan ab. Freigabe ungueltig.",
                Some("Neuen Dry-Run durchfuehren und Plan erneut freigeben.".into()),
                StatusCode::CONFLICT,
            ));
        }

        let schedule = DagScheduler::build_schedule(plan)?;
        let vm_map: HashMap<String, VmPlan> = plan
            .vms
            .iter()
            .filter(|v| v.selected)
            .map(|v| (v.stable_id.clone(), v.clone()))
            .collect();

        let global_sem = Arc::new(Semaphore::new(
            plan.execution_settings.max_parallel_global.max(1) as usize,
        ));
        let mut host_sems: HashMap<String, Arc<Semaphore>> = HashMap::new();
        let mut ds_sems: HashMap<String, Arc<Semaphore>> = HashMap::new();
        let per_host = plan.execution_settings.max_parallel_per_host.max(1) as usize;
        let per_ds = plan.execution_settings.max_parallel_per_datastore.max(1) as usize;

        for vm in vm_map.values() {
            if let Some(ref h) = vm.host_id {
                host_sems
                    .entry(h.clone())
                    .or_insert_with(|| Arc::new(Semaphore::new(per_host)));
            }
            for d in &vm.disks {
                if let Some(ref ds) = d.datastore_id {
                    ds_sems
                        .entry(ds.clone())
                        .or_insert_with(|| Arc::new(Semaphore::new(per_ds)));
                }
            }
        }

        self.state
            .update_job_state(job_id, VmPhase::Preflight.as_str())?;

        let mut failed_vms: BTreeSet<String> = BTreeSet::new();
        let mut any_failed = false;

        for wave in &schedule.waves {
            // Kontrollierter Checkpoint fuer Pause/Cancel zwischen Wellen.
            if let Some(latest_job) = self.state.get_job(job_id)? {
                if latest_job.cancel_requested {
                    self.mark_remaining_vms(
                        job_id,
                        VmPhase::Cancelled,
                        "Job kontrolliert abgebrochen.",
                    )?;
                    self.state
                        .update_job_state(job_id, VmPhase::Cancelled.as_str())?;
                    self.state.release_job_locks(job_id)?;
                    return Ok(());
                }
                if latest_job.pause_requested {
                    self.mark_remaining_vms(
                        job_id,
                        VmPhase::Paused,
                        "VM-Migration am sicheren Checkpoint pausiert.",
                    )?;
                    self.state
                        .update_job_state(job_id, VmPhase::Paused.as_str())?;
                    self.emit(
                        job_id,
                        None,
                        "info",
                        "MIG-JOB-PAUSED",
                        "Job am sicheren Checkpoint pausiert.",
                        Some(VmPhase::Paused),
                    )?;
                    return Ok(());
                }
            }

            let mut wave_queue: VecDeque<String> = wave.iter().cloned().collect();
            while let Some(vm_id) = wave_queue.pop_front() {
                // Abhaengigkeitspruefung: Fehler in Vorgaenger-VM blockiert Folge-VM zwingend!
                let deps = schedule
                    .dependencies
                    .get(&vm_id)
                    .cloned()
                    .unwrap_or_default();
                if let Some(failed_dep) = deps.iter().find(|d| failed_vms.contains(*d)) {
                    failed_vms.insert(vm_id.clone());
                    any_failed = true;
                    self.fail_vm(
                        job_id,
                        &vm_id,
                        "MIG-DEP-UPSTREAM-FAILED",
                        &format!("Blockiert durch fehlgeschlagene Abhaengigkeit '{failed_dep}'."),
                    )?;
                    continue;
                }

                // Policy fuer unabhaengige Fehler respektieren.
                if any_failed && !plan.execution_settings.continue_on_independent_failure {
                    self.fail_vm(
                        job_id,
                        &vm_id,
                        "MIG-ORCH-STOPPED-ON-ERROR",
                        "Ausfuehrung gestoppt wegen Fehler in anderem Job-Teil (continue_on_independent_failure=false).",
                    )?;
                    failed_vms.insert(vm_id.clone());
                    continue;
                }

                let vm = match vm_map.get(&vm_id) {
                    Some(v) => v.clone(),
                    None => continue,
                };

                let _g_permit = global_sem
                    .acquire()
                    .await
                    .map_err(|e| RunnerError::Internal(format!("Global semaphore error: {e}")))?;
                let _h_permit = match vm.host_id.as_ref().and_then(|h| host_sems.get(h)) {
                    Some(s) => Some(s.acquire().await.map_err(|e| {
                        RunnerError::Internal(format!("Host semaphore error: {e}"))
                    })?),
                    None => None,
                };
                let _d_permit = match vm
                    .disks
                    .first()
                    .and_then(|d| d.datastore_id.as_ref())
                    .and_then(|ds| ds_sems.get(ds))
                {
                    Some(s) => Some(s.acquire().await.map_err(|e| {
                        RunnerError::Internal(format!("Datastore semaphore error: {e}"))
                    })?),
                    None => None,
                };

                let vm_result = if plan.execution_settings.mode == ExecutionMode::Warm {
                    self.execute_single_vm_warm(job_id, plan, &vm, &providers)
                        .await
                } else {
                    self.execute_single_vm_until_cutover(job_id, plan, &vm, &providers)
                        .await
                };
                if let Err(err) = vm_result {
                    failed_vms.insert(vm.stable_id.clone());
                    any_failed = true;
                    let is_ambiguous = matches!(err, RunnerError::AmbiguousState(_))
                        || err.code() == MIG_ORCH_RECOVERY_REQUIRED;
                    let target_phase = if is_ambiguous {
                        VmPhase::RecoveryRequired
                    } else {
                        VmPhase::Failed
                    };
                    self.set_vm_error(
                        job_id,
                        &vm.stable_id,
                        target_phase,
                        err.code(),
                        &err.to_string(),
                    )?;
                }
            }
        }

        self.refresh_aggregate_job_state(job_id)?;
        Ok(())
    }

    /// Phase 1 (Cold und Warm): Ziel aufloesen, Live-Power-State erfassen, VMID- und Storage-Schutz.
    async fn preflight_vm(
        &self,
        job_id: &str,
        plan: &MigrationPlan,
        vm: &VmPlan,
        providers: &ProviderBundle,
    ) -> Result<VmPreflight, RunnerError> {
        let target_node = vm.target_config.target_node.clone().ok_or_else(|| {
            RunnerError::coded(
                "MIG-ORCH-NO-TARGET-NODE",
                format!("Kein Ziel-Node fuer VM '{}' definiert.", vm.stable_id),
                None,
                StatusCode::BAD_REQUEST,
            )
        })?;
        let target_vmid = vm.target_config.vmid.ok_or_else(|| {
            RunnerError::coded(
                "MIG-ORCH-NO-VMID",
                format!("Keine Ziel-VMID fuer VM '{}' definiert.", vm.stable_id),
                None,
                StatusCode::BAD_REQUEST,
            )
        })?;

        // --------------------------------------------------------------------
        // Phase 1: PREFLIGHT (Live-State pruefen, Urspruenglichen Power-State erfassen)
        // --------------------------------------------------------------------
        self.transition_vm(
            job_id,
            &vm.stable_id,
            VmPhase::Preflight,
            "Preflight-Pruefung gestartet.",
        )?;
        let live_power = providers
            .source_inventory
            .power_state(&vm.stable_id)
            .await?;
        let originally_powered_on = live_power == PowerState::PoweredOn;
        self.update_vm_original_power(job_id, &vm.stable_id, originally_powered_on)?;

        // Fremd-VMID-Schutz: niemals eine bestehende fremde VMID ueberschreiben!
        match providers
            .target_provisioning
            .check_vmid(&target_node, target_vmid, job_id)
            .await?
        {
            VmidCheckResult::Free => {}
            VmidCheckResult::OwnedByJob { .. } => {}
            VmidCheckResult::Foreign { node, owner_hint } => {
                return Err(RunnerError::coded(
                    MIG_TGT_VMID_FOREIGN,
                    format!(
                        "Ziel-VMID {} auf Node '{}' gehoert bereits einer fremden VM ({}).",
                        target_vmid,
                        node,
                        owner_hint.unwrap_or_else(|| "unbekannt".into())
                    ),
                    Some("Freie Ziel-VMID im Plan zuweisen.".into()),
                    StatusCode::CONFLICT,
                ));
            }
        }

        // Storage-Allow/Denylist fuer alle Ziel-Storages dieser VM pruefen.
        let mut disk_targets: Vec<DiskTarget> = Vec::new();
        for (idx, disk) in vm.disks.iter().enumerate() {
            let ov = vm
                .target_config
                .disk_overrides
                .iter()
                .find(|o| o.device_key == disk.device_key);
            let mapped = disk.datastore_id.as_ref().and_then(|ds_id| {
                plan.storage_mappings
                    .iter()
                    .find(|m| &m.source_datastore_id == ds_id)
            });
            let storage_id = ov
                .map(|o| o.target_storage_id.clone())
                .or_else(|| mapped.map(|m| m.target_storage_id.clone()))
                .ok_or_else(|| {
                    RunnerError::coded(
                        "MIG-STOR-UNMAPPED",
                        format!(
                            "Disk '{}' von VM '{}' besitzt kein gueltiges Storage-Mapping.",
                            disk.device_key, vm.stable_id
                        ),
                        None,
                        StatusCode::BAD_REQUEST,
                    )
                })?;

            let target_storage_meta = plan
                .target
                .storages
                .iter()
                .find(|s| s.storage_id == storage_id);
            let mount_path = target_storage_meta
                .and_then(|s| s.mount_path.as_ref())
                .map(PathBuf::from);
            self.storage_guard.check_write_target(
                Some(&storage_id),
                mount_path.as_deref(),
                None,
            )?;

            let format = ov
                .and_then(|o| o.target_format)
                .or_else(|| mapped.and_then(|m| m.target_format))
                .unwrap_or(DiskFormat::Qcow2);
            let bus = ov.map(|o| o.target_bus).unwrap_or(TargetDiskBus::Scsi);
            let slot = ov.and_then(|o| o.target_slot).unwrap_or(idx as u32);
            disk_targets.push((
                disk.device_key.clone(),
                storage_id,
                mount_path,
                format,
                bus,
                slot,
            ));
        }

        Ok(VmPreflight {
            target_node,
            target_vmid,
            originally_powered_on,
            disk_targets,
        })
    }

    /// Kontrolliertes Herunterfahren (ShutdownGuest + Polling bis poweredOff, nie Hard-Off).
    async fn shutdown_source(
        &self,
        job_id: &str,
        vm: &VmPlan,
        providers: &ProviderBundle,
        phase: VmPhase,
    ) -> Result<(), RunnerError> {
        let intent = self.state.record_intent(
            job_id,
            &vm.stable_id,
            phase.as_str(),
            "graceful_shutdown",
            &format!("{job_id}:{}:shutdown", vm.stable_id),
            None,
        )?;
        match providers
            .source_control
            .graceful_shutdown(&vm.stable_id)
            .await
        {
            Ok(()) => {
                let mut after = providers
                    .source_inventory
                    .power_state(&vm.stable_id)
                    .await?;
                for _ in 0..60 {
                    if after == PowerState::PoweredOff {
                        break;
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    after = providers
                        .source_inventory
                        .power_state(&vm.stable_id)
                        .await?;
                }
                if after != PowerState::PoweredOff {
                    self.state.complete_intent(
                        &intent.intent_id,
                        IntentStatus::Failed,
                        None,
                        None,
                        Some("{\"reason\":\"still_running\"}"),
                    )?;
                    return Err(RunnerError::coded(
                        MIG_SRC_STILL_RUNNING,
                        format!(
                            "Quell-VM '{}' ist nach ShutdownGuest nicht im Zustand poweredOff.",
                            vm.stable_id
                        ),
                        Some("VM manuell herunterfahren oder explizite Hard-Poweroff-Freigabe erteilen.".into()),
                        StatusCode::CONFLICT,
                    ));
                }
                self.state.complete_intent(
                    &intent.intent_id,
                    IntentStatus::Committed,
                    None,
                    None,
                    None,
                )?;
            }
            Err(e) => {
                self.state.complete_intent(
                    &intent.intent_id,
                    IntentStatus::Failed,
                    None,
                    None,
                    Some(&serde_json::json!({"error": e.to_string()}).to_string()),
                )?;
                return Err(e);
            }
        }
        Ok(())
    }

    async fn execute_single_vm_until_cutover(
        &self,
        job_id: &str,
        plan: &MigrationPlan,
        vm: &VmPlan,
        providers: &ProviderBundle,
    ) -> Result<(), RunnerError> {
        let pre = self.preflight_vm(job_id, plan, vm, providers).await?;

        if self.check_pause_or_cancel(job_id, &vm.stable_id)? {
            return Ok(());
        }

        // --------------------------------------------------------------------
        // Phase 2: SHUTDOWN (nur wenn Quelle laeuft; bereits ausgeschaltete VM bleibt aus)
        // --------------------------------------------------------------------
        if pre.originally_powered_on {
            self.transition_vm(
                job_id,
                &vm.stable_id,
                VmPhase::Shutdown,
                "Kontrolliertes Herunterfahren der Quell-VM (ShutdownGuest).",
            )?;
            self.shutdown_source(job_id, vm, providers, VmPhase::Shutdown)
                .await?;
        }

        if self.check_pause_or_cancel(job_id, &vm.stable_id)? {
            return Ok(());
        }

        // --------------------------------------------------------------------
        // Phase 3: EXPORT (HttpNfcLease + Heartbeat + SHA-256 + .partial)
        // --------------------------------------------------------------------
        self.transition_vm(
            job_id,
            &vm.stable_id,
            VmPhase::Export,
            "Cold-Export der Quell-Disks in kontrolliertes Staging gestartet.",
        )?;
        let export_intent = self.state.record_intent(
            job_id,
            &vm.stable_id,
            VmPhase::Export.as_str(),
            "export_vm",
            &format!("{job_id}:{}:export", vm.stable_id),
            None,
        )?;

        let lease = match providers.source_export.prepare_export(&vm.stable_id).await {
            Ok(l) => {
                self.state
                    .set_intent_provider_task(&export_intent.intent_id, &l.lease_id)?;
                l
            }
            Err(e) => {
                self.state.complete_intent(
                    &export_intent.intent_id,
                    IntentStatus::Failed,
                    None,
                    None,
                    None,
                )?;
                return Err(e);
            }
        };

        let vm_staging_dir = self
            .config
            .staging_dir
            .join(job_id)
            .join(crate::backup::sanitize_archive_segment(&vm.stable_id)?);
        let staging_guard = StoragePathGuard::new(
            vec![self.config.staging_dir.to_string_lossy().to_string()],
            self.config.storage_denylist.clone(),
        );
        let export_start = Instant::now();
        let mut staged_disks = Vec::new();
        let mut total_exported = 0u64;

        for (idx, disk_desc) in lease.disks.iter().enumerate() {
            let stem = format!(
                "disk-{idx}-{}",
                crate::backup::sanitize_archive_segment(&disk_desc.device_key)?
            );
            let staged = match stream_disk_to_staging(
                providers.source_export.as_ref(),
                &lease,
                disk_desc,
                &vm_staging_dir,
                &stem,
                plan.execution_settings.bandwidth_limit_mbps,
                Some(&staging_guard),
                Duration::from_millis(250),
            )
            .await
            {
                Ok(s) => s,
                Err(e) => {
                    let _ = providers.source_export.abort(&lease, &e.to_string()).await;
                    self.state.complete_intent(
                        &export_intent.intent_id,
                        IntentStatus::Failed,
                        Some(&lease.lease_id),
                        None,
                        Some(&serde_json::json!({"error": e.to_string()}).to_string()),
                    )?;
                    return Err(e);
                }
            };
            total_exported = total_exported.saturating_add(staged.bytes_written);
            staged_disks.push(StagedDiskRecord {
                device_key: staged.device_key,
                path: staged.final_path.display().to_string(),
                size_bytes: staged.bytes_written,
                sha256: staged.sha256,
            });
        }

        providers.source_export.finish(&lease).await?;
        let elapsed_secs = export_start.elapsed().as_secs_f64().max(0.001);
        let measured_bps = (total_exported as f64) / elapsed_secs;
        self.state.complete_intent(
            &export_intent.intent_id,
            IntentStatus::Committed,
            Some(&lease.lease_id),
            staged_disks.first().map(|d| d.sha256.as_str()),
            None,
        )?;
        self.update_vm_runtime(job_id, &vm.stable_id, |rec, det| {
            rec.bytes_transferred = total_exported;
            det.throughput_bytes_per_sec = Some(measured_bps);
            det.staged_disks = staged_disks.clone();
            if let Some(eta) =
                compute_eta_range(rec.bytes_total.saturating_sub(total_exported), measured_bps)
            {
                det.eta_min_seconds = Some(eta.min_seconds);
                det.eta_max_seconds = Some(eta.max_seconds);
            }
        })?;

        if self.check_pause_or_cancel(job_id, &vm.stable_id)? {
            return Ok(());
        }

        let conversion_sources: Vec<PathBuf> = staged_disks
            .iter()
            .map(|s| PathBuf::from(&s.path))
            .collect();
        self.finish_from_staging(
            job_id,
            plan,
            vm,
            providers,
            &pre,
            staged_disks,
            conversion_sources,
            &vm_staging_dir,
        )
        .await
    }

    /// Gemeinsamer Zielpfad ab verifiziertem Staging (Cold und Warm): Backup, Konvertierung,
    /// Ziel-VM, Import, isolierte Verifikation bis `AWAITING_CUTOVER`.
    #[allow(clippy::too_many_arguments)]
    async fn finish_from_staging(
        &self,
        job_id: &str,
        plan: &MigrationPlan,
        vm: &VmPlan,
        providers: &ProviderBundle,
        pre: &VmPreflight,
        staged_disks: Vec<StagedDiskRecord>,
        conversion_sources: Vec<PathBuf>,
        vm_staging_dir: &std::path::Path,
    ) -> Result<(), RunnerError> {
        let target_node = pre.target_node.clone();
        let target_vmid = pre.target_vmid;
        let disk_targets = pre.disk_targets.clone();

        // --------------------------------------------------------------------
        // Phase 4: BACKUP (Standard aktiv; bei Fehler NIEMALS automatisch ueberspringen!)
        // --------------------------------------------------------------------
        if plan.backup_policy.enabled {
            self.transition_vm(
                job_id,
                &vm.stable_id,
                VmPhase::Backup,
                "Schreibe und verifiziere unveraendertes Exportarchiv vor Zielkonvertierung.",
            )?;
            let backup_intent = self.state.record_intent(
                job_id,
                &vm.stable_id,
                VmPhase::Backup.as_str(),
                "backup_write_and_verify",
                &format!("{job_id}:{}:backup", vm.stable_id),
                None,
            )?;

            self.update_vm_runtime(job_id, &vm.stable_id, |_, det| {
                det.backup_status = "running".to_string();
            })?;

            let backup_req = BackupWriteRequest {
                job_id: job_id.to_string(),
                plan_digest: compute_plan_digest(plan),
                vm: vm.clone(),
                disks: staged_disks
                    .iter()
                    .enumerate()
                    .map(|(i, s)| BackupSourceDisk {
                        device_key: s.device_key.clone(),
                        file_name: format!(
                            "disk-{i}.{}",
                            std::path::Path::new(&s.path)
                                .extension()
                                .and_then(|e| e.to_str())
                                .unwrap_or("vmdk")
                        ),
                        path: PathBuf::from(&s.path),
                        expected_sha256: Some(s.sha256.clone()),
                    })
                    .collect(),
                verify_after_write: plan.backup_policy.verify_after_write,
            };

            let write_res = match providers.backup.write(&backup_req).await {
                Ok(r) => r,
                Err(e) => {
                    self.update_vm_runtime(job_id, &vm.stable_id, |_, det| {
                        det.backup_status = "failed".to_string();
                    })?;
                    self.state.complete_intent(
                        &backup_intent.intent_id,
                        IntentStatus::Failed,
                        None,
                        None,
                        None,
                    )?;
                    return Err(e);
                }
            };

            let verify_report = providers.backup.verify(&write_res.archive_dir).await?;
            if !verify_report.valid {
                self.update_vm_runtime(job_id, &vm.stable_id, |_, det| {
                    det.backup_status = "failed".to_string();
                })?;
                self.state.complete_intent(
                    &backup_intent.intent_id,
                    IntentStatus::Failed,
                    None,
                    None,
                    None,
                )?;
                return Err(RunnerError::coded(
                    MIG_BACKUP_VERIFY_FAILED,
                    format!(
                        "Backup-Verifikation fuer VM '{}' fehlgeschlagen: {}",
                        vm.stable_id,
                        verify_report.errors.join("; ")
                    ),
                    Some("Backup-Ziel pruefen; Migration wird nicht ohne gueltiges Backup fortgesetzt.".into()),
                    StatusCode::INTERNAL_SERVER_ERROR,
                ));
            }

            self.state.complete_intent(
                &backup_intent.intent_id,
                IntentStatus::Committed,
                None,
                write_res.manifest.files.first().map(|f| f.sha256.as_str()),
                Some(
                    &serde_json::json!({"archive_dir": write_res.archive_dir.display().to_string()})
                        .to_string(),
                ),
            )?;
            self.update_vm_runtime(job_id, &vm.stable_id, |_, det| {
                det.backup_status = "verified".to_string();
                det.backup_archive_dir = Some(write_res.archive_dir.display().to_string());
            })?;
        } else {
            self.emit(
                job_id,
                Some(&vm.stable_id),
                "warn",
                "MIG-BACKUP-SKIPPED-APPROVED",
                "Backup uebersprungen auf Basis eines gueltigen serverseitigen Skip-Gate-Tokens.",
                Some(VmPhase::Backup),
            )?;
        }

        if self.check_pause_or_cancel(job_id, &vm.stable_id)? {
            return Ok(());
        }

        // --------------------------------------------------------------------
        // Phase 5: CONVERT (nur auf Staging-Kopien; Gastanpassung nach Policy)
        // --------------------------------------------------------------------
        self.transition_vm(
            job_id,
            &vm.stable_id,
            VmPhase::Convert,
            "Konvertierung der exportierten Disks gemaess Zielstorage-Format.",
        )?;
        let mut converted_disks = Vec::new();
        let mut adapted_bus: Option<TargetDiskBus> = None;
        let mut adapted_nic: Option<TargetNicModel> = None;

        for (idx, staged) in staged_disks.iter().enumerate() {
            let target_format = disk_targets
                .iter()
                .find(|(dk, ..)| dk == &staged.device_key)
                .or_else(|| disk_targets.get(idx))
                .or_else(|| disk_targets.first())
                .map(|(_, _, _, fmt, _, _)| *fmt)
                .unwrap_or(DiskFormat::Qcow2);
            let ext = match target_format {
                DiskFormat::Raw => "raw",
                DiskFormat::Qcow2 => "qcow2",
            };
            let dst = vm_staging_dir.join(format!("converted-{idx}.{ext}"));

            let conv_intent = self.state.record_intent(
                job_id,
                &vm.stable_id,
                VmPhase::Convert.as_str(),
                "convert_disk",
                &format!("{job_id}:{}:convert:{idx}", vm.stable_id),
                None,
            )?;

            let conv = match providers
                .converter
                .convert(&ConversionRequest {
                    source_vmdk: conversion_sources
                        .get(idx)
                        .cloned()
                        .unwrap_or_else(|| PathBuf::from(&staged.path)),
                    target_file: dst,
                    target_format,
                })
                .await
            {
                Ok(c) => c,
                Err(e) => {
                    self.state.complete_intent(
                        &conv_intent.intent_id,
                        IntentStatus::Failed,
                        None,
                        None,
                        None,
                    )?;
                    return Err(e);
                }
            };

            let verify = providers
                .converter
                .verify(&conv.output_path, target_format)
                .await?;
            if !verify.valid {
                self.state.complete_intent(
                    &conv_intent.intent_id,
                    IntentStatus::Failed,
                    None,
                    None,
                    None,
                )?;
                return Err(RunnerError::coded(
                    "MIG-CONV-VERIFY-FAILED",
                    format!(
                        "Konvertierte Disk '{}' ist nicht valide.",
                        conv.output_path.display()
                    ),
                    None,
                    StatusCode::INTERNAL_SERVER_ERROR,
                ));
            }

            if idx == 0 {
                let adapt = providers
                    .converter
                    .guest_adaptation(&GuestAdaptationRequest {
                        vm_stable_id: vm.stable_id.clone(),
                        guest_os_family: vm.guest_os_family,
                        policy: vm.target_config.guest_adaptation_policy,
                        disk_path: conv.output_path.clone(),
                    })
                    .await?;
                adapted_bus = Some(adapt.target_disk_bus);
                adapted_nic = Some(adapt.target_nic_model);
            }

            self.state.complete_intent(
                &conv_intent.intent_id,
                IntentStatus::Committed,
                None,
                Some(&conv.sha256),
                None,
            )?;

            converted_disks.push(ConvertedDiskRecord {
                device_key: staged.device_key.clone(),
                path: conv.output_path.display().to_string(),
                format: conv.format,
                size_bytes: conv.size_bytes,
                sha256: conv.sha256,
            });
        }

        self.update_vm_runtime(job_id, &vm.stable_id, |_, det| {
            det.converted_disks = converted_disks.clone();
        })?;

        if self.check_pause_or_cancel(job_id, &vm.stable_id)? {
            return Ok(());
        }

        // --------------------------------------------------------------------
        // Phase 6: CREATE_TARGET (gestoppte Ziel-VM mit getrennten/isolierten NICs)
        // --------------------------------------------------------------------
        self.transition_vm(
            job_id,
            &vm.stable_id,
            VmPhase::CreateTarget,
            &format!("Lege gestoppte Ziel-VM {target_vmid} auf Node '{target_node}' an."),
        )?;

        // Zweiphasige VirtIO-Aktivierung (Windows + `virtio_preinstalled_drivers`): Boot-Disk
        // zuerst an SATA, Dummy-Disk am virtio-scsi-Controller.
        let activation_layout = vm
            .target_config
            .effective_virtio_activation(vm.guest_os_family)
            .filter(|_| adapted_bus == Some(TargetDiskBus::Scsi))
            .and_then(|settings| {
                ActivationLayout::plan(
                    settings,
                    &disk_targets,
                    converted_disks.first().map(|c| c.device_key.as_str()),
                    vm.target_config.boot_order.first().cloned(),
                )
            });

        let isolated_bridge = plan.execution_settings.isolated_test_bridge.clone();
        let initial_nics = build_target_nics(
            plan,
            vm,
            adapted_nic.unwrap_or(TargetNicModel::Virtio),
            isolated_bridge.as_deref(),
            true,
        );

        let create_intent = self.state.record_intent(
            job_id,
            &vm.stable_id,
            VmPhase::CreateTarget.as_str(),
            "create_stopped_vm",
            &format!("{job_id}:{}:create:{target_vmid}", vm.stable_id),
            Some(&serde_json::json!({"node": target_node, "vmid": target_vmid}).to_string()),
        )?;

        let sockets = vm.cpu_sockets.unwrap_or(1).max(1);
        let cores = vm.cpu_cores_per_socket.unwrap_or(1).max(1);
        let memory_mb = vm
            .memory_bytes
            .map(|b| (b / (1024 * 1024)).max(256))
            .or(vm.memory_mb)
            .unwrap_or(1024);

        let bios = match vm.firmware {
            migrate_core::models::FirmwareType::Uefi => "ovmf".to_string(),
            _ => "seabios".to_string(),
        };
        let os_type = match vm.guest_os_family {
            migrate_core::models::GuestOsFamily::Windows => "win11".to_string(),
            _ => "l26".to_string(),
        };

        let create_upid = match providers
            .target_provisioning
            .create_stopped_vm(&CreateVmSpec {
                node: target_node.clone(),
                vmid: target_vmid,
                name: vm.name.clone(),
                job_id: job_id.to_string(),
                vm_stable_id: vm.stable_id.clone(),
                sockets,
                cores,
                memory_mb,
                cpu_model: vm.target_config.cpu_model.clone(),
                machine_type: vm.target_config.machine_type.clone(),
                os_type,
                bios,
                efi_storage: if vm.firmware == migrate_core::models::FirmwareType::Uefi {
                    disk_targets.first().map(|(_, s, ..)| s.clone())
                } else {
                    None
                },
                // Secure Boot auf dem Ziel nur, wenn die EFI-Policy es ausdruecklich verlangt;
                // `preserve_uefi_no_secure_boot`/`manual_review` starten ohne vorinstallierte Keys.
                secure_boot: vm.secure_boot.unwrap_or(false)
                    && vm.target_config.efi_policy
                        == migrate_core::models::EfiPolicy::PreserveUefiSecureBoot,
                tpm_storage: if vm.tpm_present == Some(true) {
                    disk_targets.first().map(|(_, s, ..)| s.clone())
                } else {
                    None
                },
                nics: initial_nics,
                guest_agent: activation_layout
                    .as_ref()
                    .is_some_and(|l| l.settings.guest_agent),
                activation_dummy_disk: activation_layout.as_ref().map(|l| DummyDiskSpec {
                    storage_id: l.dummy_storage.clone(),
                    slot: l.dummy_slot,
                    size_gib: virtio_activation::ACTIVATION_DUMMY_DISK_GIB,
                }),
            })
            .await
        {
            Ok(upid) => {
                self.state
                    .set_intent_provider_task(&create_intent.intent_id, &upid)?;
                self.record_upid(job_id, &vm.stable_id, &upid)?;
                upid
            }
            Err(e) => {
                let status = if matches!(e, RunnerError::AmbiguousState(_)) {
                    IntentStatus::Ambiguous
                } else {
                    IntentStatus::Failed
                };
                self.state.complete_intent(
                    &create_intent.intent_id,
                    status,
                    None,
                    None,
                    Some(&serde_json::json!({"error": e.to_string()}).to_string()),
                )?;
                return Err(e);
            }
        };

        self.wait_pve_task(
            providers.target_provisioning.as_ref(),
            &target_node,
            &create_upid,
            &create_intent.intent_id,
        )
        .await?;

        if let Some(layout) = activation_layout.as_ref() {
            // Dummy-Volume sofort festhalten, damit ein Rollback es auch nach einem
            // Importfehler gezielt (per Volume-ID) entfernen kann.
            let mut act_state = layout.initial_state();
            if let Ok(cfg) = providers
                .target_provisioning
                .vm_config(&target_node, target_vmid)
                .await
            {
                act_state.dummy_volume_id = cfg
                    .get(&act_state.dummy_dev)
                    .map(|v| pve_volume_id(v).to_string());
            }
            self.update_vm_runtime(job_id, &vm.stable_id, |_, det| {
                det.virtio_activation = Some(act_state);
            })?;
        }

        // --------------------------------------------------------------------
        // Phase 7: IMPORT_DISKS (importieren + explizit an Controller-Slots anschliessen)
        // --------------------------------------------------------------------
        self.transition_vm(
            job_id,
            &vm.stable_id,
            VmPhase::ImportDisks,
            "Importiere konvertierte Disks in Proxmox-Storage und verbinde Controller-Slots.",
        )?;

        for (idx, conv) in converted_disks.iter().enumerate() {
            let (_, storage_id, mount_path, fmt, bus, slot) = disk_targets
                .iter()
                .find(|(dk, ..)| dk == &conv.device_key)
                .or_else(|| disk_targets.get(idx))
                .cloned()
                .unwrap_or_else(|| {
                    (
                        conv.device_key.clone(),
                        disk_targets[0].1.clone(),
                        disk_targets[0].2.clone(),
                        conv.format,
                        TargetDiskBus::Scsi,
                        idx as u32,
                    )
                });

            let (eff_bus, slot) = match (idx, activation_layout.as_ref()) {
                (0, Some(layout)) => (TargetDiskBus::Sata, layout.sata_slot),
                (0, None) => (adapted_bus.unwrap_or(bus), slot),
                _ => (bus, slot),
            };

            let import_intent = self.state.record_intent(
                job_id,
                &vm.stable_id,
                VmPhase::ImportDisks.as_str(),
                "import_disk",
                &format!("{job_id}:{}:import:{idx}", vm.stable_id),
                Some(&serde_json::json!({"storage_id": storage_id, "slot": slot}).to_string()),
            )?;

            let imported = match providers
                .target_provisioning
                .import_disk(&ImportDiskSpec {
                    node: target_node.clone(),
                    vmid: target_vmid,
                    device_key: conv.device_key.clone(),
                    source_file: PathBuf::from(&conv.path),
                    target_storage_id: storage_id,
                    target_mount_path: mount_path,
                    format: fmt,
                    expected_sha256: conv.sha256.clone(),
                })
                .await
            {
                Ok(r) => {
                    self.state
                        .set_intent_provider_task(&import_intent.intent_id, &r.upid)?;
                    self.record_upid(job_id, &vm.stable_id, &r.upid)?;
                    r
                }
                Err(e) => {
                    let st = if matches!(e, RunnerError::AmbiguousState(_)) {
                        IntentStatus::Ambiguous
                    } else {
                        IntentStatus::Failed
                    };
                    self.state
                        .complete_intent(&import_intent.intent_id, st, None, None, None)?;
                    return Err(e);
                }
            };

            self.wait_pve_task(
                providers.target_provisioning.as_ref(),
                &target_node,
                &imported.upid,
                &import_intent.intent_id,
            )
            .await?;

            let attach_upid = providers
                .target_provisioning
                .attach_disk(&AttachDiskSpec {
                    node: target_node.clone(),
                    vmid: target_vmid,
                    bus: eff_bus,
                    slot,
                    volume_id: imported.volume_id,
                    bootable: idx == 0,
                })
                .await?;
            self.record_upid(job_id, &vm.stable_id, &attach_upid)?;
            self.wait_pve_task_simple(
                providers.target_provisioning.as_ref(),
                &target_node,
                &attach_upid,
            )
            .await?;
        }

        // --------------------------------------------------------------------
        // Phase 8: VERIFY_ISOLATED (nur mit nachweisbarer Isolation / getrennten NICs!)
        // --------------------------------------------------------------------
        self.transition_vm(
            job_id,
            &vm.stable_id,
            VmPhase::VerifyIsolated,
            "Pruefe isolierte Netzwerkkonfiguration vor Teststart.",
        )?;

        if let Some(layout) = activation_layout.as_ref() {
            self.run_windows_virtio_activation(
                job_id,
                plan,
                vm,
                providers,
                &target_node,
                target_vmid,
                layout,
            )
            .await?;
        }

        let isolation_verified =
            plan.execution_settings.isolated_test_bridge.is_some() || vm.nics.is_empty();
        self.update_vm_runtime(job_id, &vm.stable_id, |_, det| {
            det.isolated_nic_verified = isolation_verified;
        })?;

        if isolation_verified {
            let boot_upid = providers
                .target_provisioning
                .boot(&target_node, target_vmid)
                .await?;
            self.record_upid(job_id, &vm.stable_id, &boot_upid)?;
            self.wait_pve_task_simple(
                providers.target_provisioning.as_ref(),
                &target_node,
                &boot_upid,
            )
            .await?;
            // Nach isoliertem Test sauber stoppen vor Cutover-Freigabe.
            let stop_upid = providers
                .target_provisioning
                .stop(&target_node, target_vmid)
                .await?;
            self.record_upid(job_id, &vm.stable_id, &stop_upid)?;
            self.wait_pve_task_simple(
                providers.target_provisioning.as_ref(),
                &target_node,
                &stop_upid,
            )
            .await?;
        } else {
            self.emit(
                job_id,
                Some(&vm.stable_id),
                "warn",
                MIG_TGT_ISOLATION_UNVERIFIED,
                "Kein isoliertes Testnetz konfiguriert: automatischer Test-Boot uebersprungen; Ziel-NICs bleiben bis Cutover getrennt.",
                Some(VmPhase::VerifyIsolated),
            )?;
        }

        // --------------------------------------------------------------------
        // Phase 9: AWAITING_CUTOVER (wartet auf explizite Betreiberfreigabe)
        // --------------------------------------------------------------------
        self.transition_vm(
            job_id,
            &vm.stable_id,
            VmPhase::AwaitingCutover,
            "Bereit fuer Cutover. Warte auf explizite Freigabe (approve-cutover).",
        )?;
        Ok(())
    }

    /// Zweiphasige Windows-VirtIO-Aktivierung; Phase wird laufend in den Job-Details abgelegt.
    #[allow(clippy::too_many_arguments)]
    async fn run_windows_virtio_activation(
        &self,
        job_id: &str,
        plan: &MigrationPlan,
        vm: &VmPlan,
        providers: &ProviderBundle,
        target_node: &str,
        target_vmid: u32,
        layout: &ActivationLayout,
    ) -> Result<(), RunnerError> {
        self.emit(
            job_id,
            Some(&vm.stable_id),
            "info",
            "MIG-WIN-VIRTIO-ACTIVATION-START",
            &format!(
                "Windows-VirtIO-Aktivierung: isolierter Start von sata{} mit Dummy-Disk scsi{}, danach Umzug nach scsi{}.",
                layout.sata_slot, layout.dummy_slot, layout.boot_final_slot
            ),
            Some(VmPhase::VerifyIsolated),
        )?;
        let mut state = self
            .load_runtime_details(job_id, &vm.stable_id)?
            .and_then(|d| d.virtio_activation)
            .unwrap_or_else(|| layout.initial_state());
        let params = VirtioActivationParams {
            node: target_node,
            vmid: target_vmid,
            isolated_bridge: plan.execution_settings.isolated_test_bridge.as_deref(),
            settings: &layout.settings,
        };
        let vm_id = vm.stable_id.clone();
        let mut persist = |st: &VirtioActivationState| -> Result<(), RunnerError> {
            let snapshot = st.clone();
            self.update_vm_runtime(job_id, &vm_id, move |_, det| {
                for upid in &snapshot.upids {
                    if !det.upids.iter().any(|u| u == upid) {
                        det.upids.push(upid.clone());
                    }
                }
                det.virtio_activation = Some(snapshot);
            })
        };
        run_virtio_activation(
            providers.target_provisioning.as_ref(),
            &params,
            &mut state,
            &mut persist,
        )
        .await?;

        if state.time_based {
            self.emit(
                job_id,
                Some(&vm.stable_id),
                "warn",
                MIG_WIN_VIRTIO_ACTIVATION_TIME_BASED,
                &format!(
                    "Kein QEMU-Guest-Agent-Ping innerhalb von {} s: VirtIO-Aktivierung nur zeitbasiert ({} s) abgewartet. Isolierten Testboot genau pruefen.",
                    layout.settings.activation_timeout_seconds,
                    layout.settings.activation_fallback_seconds
                ),
                Some(VmPhase::VerifyIsolated),
            )?;
        }
        self.emit(
            job_id,
            Some(&vm.stable_id),
            "info",
            "MIG-WIN-VIRTIO-ACTIVATION-DONE",
            &format!(
                "Windows-VirtIO-Aktivierung abgeschlossen: Boot-Disk an scsi{}, Dummy-Disk entfernt, Boot-Reihenfolge {}.",
                layout.boot_final_slot, state.final_boot_order
            ),
            Some(VmPhase::VerifyIsolated),
        )?;
        Ok(())
    }

    fn load_runtime_details(
        &self,
        job_id: &str,
        vm_id: &str,
    ) -> Result<Option<VmRuntimeDetails>, RunnerError> {
        Ok(self.state.get_vm_job(job_id, vm_id)?.and_then(|rec| {
            rec.details_json
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
        }))
    }

    /// Fuehrt den freigegebenen Cutover einer VM aus (doppelte Quelle-Off-Pruefung, produktive NICs, optional Boot).
    pub async fn approve_cutover(
        &self,
        job_id: &str,
        vm_id: &str,
        plan: &MigrationPlan,
        providers: &ProviderBundle,
    ) -> Result<VmJobRecord, RunnerError> {
        let job = self
            .state
            .get_job(job_id)?
            .ok_or_else(|| RunnerError::NotFound(format!("Job '{job_id}' nicht gefunden.")))?;
        if compute_plan_digest(plan) != job.plan_digest {
            return Err(RunnerError::coded(
                MIG_ORCH_PLAN_DRIFT,
                "Plan wurde seit Job-Erstellung geaendert. Cutover blockiert.",
                None,
                StatusCode::CONFLICT,
            ));
        }

        let vm_rec = self.state.get_vm_job(job_id, vm_id)?.ok_or_else(|| {
            RunnerError::NotFound(format!("VM '{vm_id}' in Job '{job_id}' nicht gefunden."))
        })?;
        let phase = VmPhase::parse(&vm_rec.phase);
        if phase != VmPhase::AwaitingCutover {
            return Err(RunnerError::coded(
                MIG_ORCH_INVALID_STATE,
                format!(
                    "Cutover nur im Zustand AWAITING_CUTOVER zulaessig (aktuell: {}).",
                    phase.as_str()
                ),
                None,
                StatusCode::CONFLICT,
            ));
        }

        let vm = plan
            .vms
            .iter()
            .find(|v| v.stable_id == vm_id)
            .ok_or_else(|| RunnerError::NotFound(format!("VM '{vm_id}' nicht im Plan.")))?;
        let target_node = vm_rec
            .target_node
            .clone()
            .or_else(|| vm.target_config.target_node.clone())
            .ok_or_else(|| RunnerError::Internal("Fehlender Ziel-Node.".into()))?;
        let target_vmid = vm_rec
            .target_vmid
            .or(vm.target_config.vmid)
            .ok_or_else(|| RunnerError::Internal("Fehlende Ziel-VMID.".into()))?;

        // Split-Brain-Schutz: Quelle NOCHMALS als poweredOff bestaetigen!
        let src_power = providers.source_inventory.power_state(vm_id).await?;
        if src_power != PowerState::PoweredOff {
            return Err(RunnerError::coded(
                MIG_SRC_STILL_RUNNING,
                format!(
                    "Cutover abgebrochen: Quell-VM '{vm_id}' ist nicht ausgeschaltet ({src_power:?}). Split-Brain-Schutz aktiv."
                ),
                Some("Quell-VM ausschalten und erneut pruefen.".into()),
                StatusCode::CONFLICT,
            ));
        }

        // Ziel-VMID-Ownership nochmals pruefen.
        match providers
            .target_provisioning
            .check_vmid(&target_node, target_vmid, job_id)
            .await?
        {
            VmidCheckResult::OwnedByJob { .. } => {}
            _ => {
                return Err(RunnerError::coded(
                    MIG_TGT_VMID_FOREIGN,
                    format!("Ziel-VM {target_vmid} gehoert nicht eindeutig zu Job '{job_id}'."),
                    None,
                    StatusCode::CONFLICT,
                ));
            }
        }

        self.transition_vm(
            job_id,
            vm_id,
            VmPhase::Cutover,
            "Cutover freigegeben: aktiviere produktive Ziel-NICs.",
        )?;
        let cutover_intent = self.state.record_intent(
            job_id,
            vm_id,
            VmPhase::Cutover.as_str(),
            "cutover_enable_productive_nics",
            &format!("{job_id}:{vm_id}:cutover"),
            Some(&serde_json::json!({"node": target_node, "vmid": target_vmid}).to_string()),
        )?;

        let prod_nics = build_target_nics(plan, vm, TargetNicModel::Virtio, None, false);
        let cfg_upid = match providers
            .target_provisioning
            .apply_config(
                &target_node,
                target_vmid,
                &VmConfigPatch {
                    nics: prod_nics,
                    // Boot-Reihenfolge wurde beim Import (bzw. nach der VirtIO-Aktivierung)
                    // gesetzt und verifiziert; `apply_config` stellt selbst `order=` voran.
                    boot_order: None,
                    onboot: Some(plan.execution_settings.power_on_target),
                },
            )
            .await
        {
            Ok(u) => {
                self.state
                    .set_intent_provider_task(&cutover_intent.intent_id, &u)?;
                self.record_upid(job_id, vm_id, &u)?;
                u
            }
            Err(e) => {
                let st = if matches!(e, RunnerError::AmbiguousState(_)) {
                    IntentStatus::Ambiguous
                } else {
                    IntentStatus::Failed
                };
                self.state
                    .complete_intent(&cutover_intent.intent_id, st, None, None, None)?;
                self.set_vm_error(
                    job_id,
                    vm_id,
                    VmPhase::RecoveryRequired,
                    e.code(),
                    &e.to_string(),
                )?;
                return Err(e);
            }
        };
        self.wait_pve_task(
            providers.target_provisioning.as_ref(),
            &target_node,
            &cfg_upid,
            &cutover_intent.intent_id,
        )
        .await?;

        if plan.execution_settings.power_on_target {
            let boot_upid = providers
                .target_provisioning
                .boot(&target_node, target_vmid)
                .await?;
            self.record_upid(job_id, vm_id, &boot_upid)?;
            self.wait_pve_task_simple(
                providers.target_provisioning.as_ref(),
                &target_node,
                &boot_upid,
            )
            .await?;
        }

        self.transition_vm(
            job_id,
            vm_id,
            VmPhase::VerifyService,
            "Pruefe Dienst- und Zielzustand nach Cutover.",
        )?;
        self.transition_vm(
            job_id,
            vm_id,
            VmPhase::AwaitingAcceptance,
            "Cutover abgeschlossen. Warte auf explizite Abnahme (accept). Quell-VM und Backup bleiben erhalten.",
        )?;
        self.refresh_aggregate_job_state(job_id)?;
        self.state
            .get_vm_job(job_id, vm_id)?
            .ok_or_else(|| RunnerError::NotFound(vm_id.to_string()))
    }

    /// Explizite Abnahme nach erfolgreichem Cutover: erst jetzt erreicht die VM `COMPLETED` (100 %).
    pub fn accept_vm(&self, job_id: &str, vm_id: &str) -> Result<VmJobRecord, RunnerError> {
        let vm_rec = self
            .state
            .get_vm_job(job_id, vm_id)?
            .ok_or_else(|| RunnerError::NotFound(format!("VM '{vm_id}' nicht gefunden.")))?;
        let phase = VmPhase::parse(&vm_rec.phase);
        if phase != VmPhase::AwaitingAcceptance {
            return Err(RunnerError::coded(
                MIG_ORCH_INVALID_STATE,
                format!(
                    "Abnahme nur im Zustand AWAITING_ACCEPTANCE zulaessig (aktuell: {}).",
                    phase.as_str()
                ),
                None,
                StatusCode::CONFLICT,
            ));
        }

        self.transition_vm(
            job_id,
            vm_id,
            VmPhase::Completed,
            "Migration explizit abgenommen. Quell-VM bleibt unveraendert ausgeschaltet; Backup bleibt erhalten.",
        )?;
        self.state.release_vm_lock(vm_id, job_id)?;
        self.refresh_aggregate_job_state(job_id)?;
        self.state
            .get_vm_job(job_id, vm_id)?
            .ok_or_else(|| RunnerError::NotFound(vm_id.to_string()))
    }

    /// Phasengebundener Rollback (ADR-0003 & Abschnitt 7).
    /// Loescht NIEMALS automatisch Quell- oder Ziel-VMs oder Backups!
    pub async fn rollback_vm(
        &self,
        job_id: &str,
        vm_id: &str,
        options: RollbackOptions,
        providers: &ProviderBundle,
    ) -> Result<VmJobRecord, RunnerError> {
        let vm_rec = self
            .state
            .get_vm_job(job_id, vm_id)?
            .ok_or_else(|| RunnerError::NotFound(format!("VM '{vm_id}' nicht gefunden.")))?;
        let phase = VmPhase::parse(&vm_rec.phase);

        // Phase 3: Ab produktivem Zielbetrieb (>= CUTOVER) ist automatischer Rueckstart gesperrt!
        if phase.is_post_cutover_productive() {
            self.emit(
                job_id,
                Some(vm_id),
                "error",
                MIG_ROLLBACK_PROD_BLOCKED,
                "Automatischer Rollback gesperrt: Ziel-VM war bereits produktiv beschreibbar. Manuelles Failback-Runbook erforderlich.",
                Some(phase),
            )?;
            return Err(RunnerError::coded(
                MIG_ROLLBACK_PROD_BLOCKED,
                "Automatischer Rollback nach produktivem Cutover ist strikt gesperrt, da produktive Datenaenderungen auf dem Ziel vorliegen koennen.",
                Some("Zielzustand sichern, Datenaenderungen pruefen und docs/operations/RECOVERY-ROLLBACK-RUNBOOK.md befolgen.".into()),
                StatusCode::CONFLICT,
            ));
        }

        // Phase 4: Unbekannter Zustand / RecoveryRequired -> keine Seite blind starten!
        if phase == VmPhase::RecoveryRequired {
            return Err(RunnerError::coded(
                MIG_ORCH_RECOVERY_REQUIRED,
                "Zustand ist unklar (RECOVERY_REQUIRED). Keine Seite wird automatisch gestartet.",
                Some("Zustand auf Quelle und Ziel manuell klaeren.".into()),
                StatusCode::CONFLICT,
            ));
        }

        // Phase 2: Nach isoliertem Test -> explizite Bestaetigung erforderlich!
        if phase.is_isolated_test_phase() && !options.confirm_discard_isolated_test {
            return Err(RunnerError::coded(
                MIG_ROLLBACK_CONFIRM_REQUIRED,
                "Ziel-VM wurde isoliert getestet. Explizite Bestaetigung zum Verwerfen von Testdaten erforderlich (confirm_discard_isolated_test=true).",
                Some("Bestaetigen, dass isolierte Testaenderungen verworfen werden duerfen.".into()),
                StatusCode::PRECONDITION_REQUIRED,
            ));
        }

        self.transition_vm(
            job_id,
            vm_id,
            VmPhase::RollingBack,
            "Rollback gestartet: stoppe Ziel-VM, belasse Artefakte und stelle Quell-Power-State her.",
        )?;

        // Ziel nachweislich stoppen (wenn bereits angelegt). Bei Erreichbarkeitsfehler -> RECOVERY_REQUIRED!
        if let (Some(node), Some(vmid)) = (vm_rec.target_node.as_deref(), vm_rec.target_vmid) {
            match providers
                .target_provisioning
                .check_vmid(node, vmid, job_id)
                .await
            {
                Ok(VmidCheckResult::OwnedByJob { running: true, .. }) => {
                    match providers.target_provisioning.stop(node, vmid).await {
                        Ok(upid) => {
                            if let Err(e) = self
                                .wait_pve_task_simple(
                                    providers.target_provisioning.as_ref(),
                                    node,
                                    &upid,
                                )
                                .await
                            {
                                self.set_vm_error(
                                    job_id,
                                    vm_id,
                                    VmPhase::RecoveryRequired,
                                    MIG_ORCH_RECOVERY_REQUIRED,
                                    &format!("Ziel-VM konnte nicht sicher gestoppt werden: {e}"),
                                )?;
                                return Err(e);
                            }
                        }
                        Err(e) => {
                            self.set_vm_error(
                                job_id,
                                vm_id,
                                VmPhase::RecoveryRequired,
                                MIG_ORCH_RECOVERY_REQUIRED,
                                &format!("Ziel-VM nicht erreichbar beim Rollback: {e}"),
                            )?;
                            return Err(RunnerError::AmbiguousState(e.to_string()));
                        }
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    self.set_vm_error(
                        job_id,
                        vm_id,
                        VmPhase::RecoveryRequired,
                        MIG_ORCH_RECOVERY_REQUIRED,
                        &format!("Ziel-Provider nicht erreichbar: {e}"),
                    )?;
                    return Err(RunnerError::AmbiguousState(e.to_string()));
                }
            }
        }

        // Windows-VirtIO-Aktivierung: selbst angelegte Dummy-Disk nur per Volume-ID-Abgleich
        // entfernen. Fehler blockieren den Rollback nicht, sondern werden gemeldet.
        self.rollback_remove_activation_dummy(job_id, vm_id, &vm_rec, providers)
            .await?;

        // Warm: eigene Snapshots entfernen (Kompensation). Fehler blockieren den Rueckstart nicht,
        // die MoRefs bleiben persistiert und werden beim Resume erneut bereinigt.
        let warm_job = self.load_warm_state(job_id, vm_id)?.is_some();
        if warm_job && self.warm_options().is_some() {
            if let Err(e) = self.cleanup_warm_snapshots(job_id, vm_id).await {
                tracing::warn!("Warm-Snapshot-Bereinigung im Rollback fehlgeschlagen: {e}");
            }
        }
        // Warm-Fehler vor dem Cutover-Fenster: Quelle laeuft noch und wird nicht erneut gestartet.
        let source_running = warm_job
            && matches!(
                providers.source_inventory.power_state(vm_id).await,
                Ok(PowerState::PoweredOn)
            );

        // Quelle NUR starten, wenn sie urspruenglich `powered_on` war!
        if source_running {
            self.emit(
                job_id,
                Some(vm_id),
                "info",
                "MIG-ROLLBACK-SOURCE-STILL-RUNNING",
                "Quell-VM laeuft noch (Warm-Pre-Copy ohne Downtime) und bleibt unveraendert eingeschaltet.",
                Some(VmPhase::RolledBack),
            )?;
        } else if vm_rec.originally_powered_on {
            providers.source_control.start(vm_id).await?;
            self.emit(
                job_id,
                Some(vm_id),
                "info",
                "MIG-ROLLBACK-SOURCE-STARTED",
                "Quell-VM entsprechend urspruenglichem Zustand (powered_on) gestartet.",
                Some(VmPhase::RolledBack),
            )?;
        } else {
            self.emit(
                job_id,
                Some(vm_id),
                "info",
                "MIG-ROLLBACK-SOURCE-KEPT-OFF",
                "Quell-VM war urspruenglich ausgeschaltet und bleibt ausgeschaltet.",
                Some(VmPhase::RolledBack),
            )?;
        }

        self.transition_vm(
            job_id,
            vm_id,
            VmPhase::RolledBack,
            "Rollback abgeschlossen. Ziel-Artefakte und Backups wurden nicht automatisch geloescht.",
        )?;
        self.state.release_vm_lock(vm_id, job_id)?;
        self.refresh_aggregate_job_state(job_id)?;
        self.state
            .get_vm_job(job_id, vm_id)?
            .ok_or_else(|| RunnerError::NotFound(vm_id.to_string()))
    }

    async fn rollback_remove_activation_dummy(
        &self,
        job_id: &str,
        vm_id: &str,
        vm_rec: &VmJobRecord,
        providers: &ProviderBundle,
    ) -> Result<(), RunnerError> {
        let (Some(node), Some(vmid)) = (vm_rec.target_node.as_deref(), vm_rec.target_vmid) else {
            return Ok(());
        };
        let Some(act) = self
            .load_runtime_details(job_id, vm_id)?
            .and_then(|d| d.virtio_activation)
        else {
            return Ok(());
        };
        if act.dummy_removed {
            return Ok(());
        }
        let Some(volume_id) = act.dummy_volume_id.clone() else {
            self.emit(
                job_id,
                Some(vm_id),
                "warn",
                MIG_WIN_VIRTIO_ACTIVATION_DUMMY_LEFT,
                &format!(
                    "Volume-ID der Aktivierungs-Dummy-Disk '{}' unbekannt: Disk bleibt an VM {vmid} und muss manuell geprueft werden.",
                    act.dummy_dev
                ),
                Some(VmPhase::RollingBack),
            )?;
            return Ok(());
        };
        let prov = providers.target_provisioning.as_ref();
        let stopped = matches!(
            prov.vm_run_state(node, vmid).await,
            Ok(crate::providers::traits::TargetVmRunState::Stopped)
        );
        let result = if stopped {
            prov.remove_activation_dummy_disk(node, vmid, &act.dummy_dev, &volume_id)
                .await
        } else {
            Err(RunnerError::Provider(format!(
                "Ziel-VM {vmid} ist nicht nachweislich gestoppt."
            )))
        };
        match result {
            Ok(_) => {
                self.update_vm_runtime(job_id, vm_id, |_, det| {
                    if let Some(a) = det.virtio_activation.as_mut() {
                        a.dummy_removed = true;
                    }
                })?;
                self.emit(
                    job_id,
                    Some(vm_id),
                    "info",
                    "MIG-WIN-VIRTIO-ACTIVATION-DUMMY-REMOVED",
                    &format!("Aktivierungs-Dummy-Disk '{volume_id}' entfernt."),
                    Some(VmPhase::RollingBack),
                )?;
            }
            Err(e) => {
                self.emit(
                    job_id,
                    Some(vm_id),
                    "warn",
                    MIG_WIN_VIRTIO_ACTIVATION_DUMMY_LEFT,
                    &format!(
                        "Aktivierungs-Dummy-Disk '{volume_id}' ({}) nicht entfernt: {e}",
                        act.dummy_dev
                    ),
                    Some(VmPhase::RollingBack),
                )?;
            }
        }
        Ok(())
    }

    /// Crash-Reconciliation nach Runner-Neustart: prueft offene Intents read-only gegen Live-Provider.
    /// Fuehrt NIEMALS blinde Retries fuer Create/Import/Shutdown/Cutover durch!
    pub async fn reconcile_after_restart(
        &self,
        source_inv: &dyn SourceInventory,
        target_prov: &dyn TargetProvisioning,
    ) -> Result<Vec<ReconciliationEntry>, RunnerError> {
        let open_intents = self.state.list_open_intents()?;
        let mut results = Vec::new();

        for intent in open_intents {
            let phase = VmPhase::parse(&intent.phase);
            let mut detail = format!(
                "Offener Intent '{}' ({}) nach Neustart gefunden.",
                intent.operation, intent.phase
            );

            // Read-only Sondierung auf Quelle/Ziel fuer klare Diagnose.
            if let Ok(src_state) = source_inv.power_state(&intent.vm_id).await {
                detail.push_str(&format!(" Quelle: {src_state:?}."));
            }
            if let Ok(Some(vm_rec)) = self.state.get_vm_job(&intent.job_id, &intent.vm_id) {
                if let (Some(node), Some(vmid)) =
                    (vm_rec.target_node.as_deref(), vm_rec.target_vmid)
                {
                    if let Ok(check) = target_prov.check_vmid(node, vmid, &intent.job_id).await {
                        detail.push_str(&format!(" Ziel-VMID {vmid}: {check:?}."));
                    }
                }
            }

            // Jede unterbrochene Schreib- oder Cutover-Phase erzwingt RECOVERY_REQUIRED (kein blinder Retry).
            let new_phase = match phase {
                VmPhase::Shutdown
                | VmPhase::Export
                | VmPhase::Backup
                | VmPhase::Convert
                | VmPhase::CreateTarget
                | VmPhase::ImportDisks
                | VmPhase::WarmCutover
                | VmPhase::Cutover => VmPhase::RecoveryRequired,
                _ => VmPhase::Paused,
            };

            self.state.complete_intent(
                &intent.intent_id,
                IntentStatus::Ambiguous,
                intent.provider_task_id.as_deref(),
                intent.checksum.as_deref(),
                Some(&serde_json::json!({"reconcile": detail}).to_string()),
            )?;

            self.set_vm_error(
                &intent.job_id,
                &intent.vm_id,
                new_phase,
                MIG_ORCH_RECOVERY_REQUIRED,
                &detail,
            )?;
            let _ = self.refresh_aggregate_job_state(&intent.job_id);

            results.push(ReconciliationEntry {
                job_id: intent.job_id,
                vm_id: intent.vm_id,
                intent_id: intent.intent_id,
                phase: intent.phase,
                previous_status: intent.status,
                new_vm_phase: new_phase,
                detail,
            });
        }

        Ok(results)
    }

    pub fn request_pause(&self, job_id: &str) -> Result<(), RunnerError> {
        self.state.set_job_pause_requested(job_id, true)?;
        self.emit(
            job_id,
            None,
            "info",
            "MIG-JOB-PAUSE-REQUESTED",
            "Pause angefordert. Laufende Schritte werden am naechsten sicheren Checkpoint angehalten.",
            Some(VmPhase::PauseRequested),
        )?;
        Ok(())
    }

    pub fn request_resume(&self, job_id: &str) -> Result<(), RunnerError> {
        self.state.set_job_pause_requested(job_id, false)?;
        self.emit(
            job_id,
            None,
            "info",
            "MIG-JOB-RESUMED",
            "Job fortgesetzt.",
            Some(VmPhase::Queued),
        )?;
        Ok(())
    }

    pub fn request_cancel(&self, job_id: &str) -> Result<(), RunnerError> {
        self.state.set_job_cancel_requested(job_id, true)?;
        self.emit(
            job_id,
            None,
            "warn",
            "MIG-JOB-CANCEL-REQUESTED",
            "Kontrollierter Abbruch angefordert. Keine destruktive Loeschung von Quelle oder Ziel.",
            Some(VmPhase::CancelRequested),
        )?;
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Interne Hilfsfunktionen
    // ------------------------------------------------------------------------

    fn check_pause_or_cancel(&self, job_id: &str, vm_id: &str) -> Result<bool, RunnerError> {
        if let Some(job) = self.state.get_job(job_id)? {
            if job.cancel_requested {
                self.transition_vm(
                    job_id,
                    vm_id,
                    VmPhase::Cancelled,
                    "VM-Migration am sicheren Checkpoint kontrolliert abgebrochen.",
                )?;
                return Ok(true);
            }
            if job.pause_requested {
                self.transition_vm(
                    job_id,
                    vm_id,
                    VmPhase::Paused,
                    "VM-Migration am sicheren Checkpoint pausiert.",
                )?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn wait_pve_task(
        &self,
        prov: &dyn TargetProvisioning,
        node: &str,
        upid: &str,
        intent_id: &str,
    ) -> Result<(), RunnerError> {
        let mut attempts = 0u32;
        loop {
            attempts += 1;
            match prov.task_status(node, upid).await {
                Ok(TargetTaskStatus::Succeeded) => {
                    self.state.complete_intent(
                        intent_id,
                        IntentStatus::Committed,
                        Some(upid),
                        None,
                        None,
                    )?;
                    return Ok(());
                }
                Ok(TargetTaskStatus::Failed { exit_status }) => {
                    self.state.complete_intent(
                        intent_id,
                        IntentStatus::Failed,
                        Some(upid),
                        None,
                        Some(&serde_json::json!({"exit_status": exit_status}).to_string()),
                    )?;
                    return Err(RunnerError::coded(
                        MIG_TGT_TASK_FAILED,
                        format!("Proxmox-Task '{upid}' fehlgeschlagen: {exit_status}"),
                        None,
                        StatusCode::BAD_GATEWAY,
                    ));
                }
                Ok(TargetTaskStatus::Running) => {
                    if attempts >= 20 {
                        self.state.complete_intent(
                            intent_id,
                            IntentStatus::Ambiguous,
                            Some(upid),
                            None,
                            Some("{\"reason\":\"task_poll_timeout\"}"),
                        )?;
                        return Err(RunnerError::AmbiguousState(format!(
                            "Proxmox-Task '{upid}' hat das Polling-Limit ueberschritten."
                        )));
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(e) => {
                    self.state.complete_intent(
                        intent_id,
                        IntentStatus::Ambiguous,
                        Some(upid),
                        None,
                        Some(&serde_json::json!({"error": e.to_string()}).to_string()),
                    )?;
                    return Err(RunnerError::AmbiguousState(format!(
                        "Task-Status fuer '{upid}' nicht abrufbar: {e}"
                    )));
                }
            }
        }
    }

    async fn wait_pve_task_simple(
        &self,
        prov: &dyn TargetProvisioning,
        node: &str,
        upid: &str,
    ) -> Result<(), RunnerError> {
        let mut attempts = 0u32;
        loop {
            attempts += 1;
            match prov.task_status(node, upid).await? {
                TargetTaskStatus::Succeeded => return Ok(()),
                TargetTaskStatus::Failed { exit_status } => {
                    return Err(RunnerError::coded(
                        MIG_TGT_TASK_FAILED,
                        format!("Proxmox-Task '{upid}' fehlgeschlagen: {exit_status}"),
                        None,
                        StatusCode::BAD_GATEWAY,
                    ));
                }
                TargetTaskStatus::Running => {
                    if attempts >= 20 {
                        return Err(RunnerError::AmbiguousState(format!(
                            "Proxmox-Task '{upid}' ueberschritt Polling-Limit."
                        )));
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }
    }

    fn transition_vm(
        &self,
        job_id: &str,
        vm_id: &str,
        phase: VmPhase,
        message: &str,
    ) -> Result<(), RunnerError> {
        let mut rec = self
            .state
            .get_vm_job(job_id, vm_id)?
            .ok_or_else(|| RunnerError::NotFound(format!("VM '{vm_id}' nicht gefunden.")))?;
        rec.phase = phase.as_str().to_string();
        if phase == VmPhase::Completed {
            rec.progress_pct = 100.0;
        } else {
            let nominal = phase.nominal_progress_pct();
            if nominal > 0.0 {
                rec.progress_pct = nominal.min(99.0);
            }
        }
        rec.updated_at = Utc::now().to_rfc3339();
        self.state.upsert_vm_job(&rec)?;
        self.emit(
            job_id,
            Some(vm_id),
            "info",
            &format!("MIG-PHASE-{}", phase.as_str()),
            message,
            Some(phase),
        )?;
        Ok(())
    }

    fn set_vm_error(
        &self,
        job_id: &str,
        vm_id: &str,
        phase: VmPhase,
        code: &str,
        message: &str,
    ) -> Result<(), RunnerError> {
        if let Some(mut rec) = self.state.get_vm_job(job_id, vm_id)? {
            rec.phase = phase.as_str().to_string();
            rec.progress_pct = rec.progress_pct.min(99.0);
            rec.last_error_code = Some(code.to_string());
            rec.last_error_message = Some(crate::security::redact_sensitive(message));
            rec.updated_at = Utc::now().to_rfc3339();
            self.state.upsert_vm_job(&rec)?;
        }
        self.emit(job_id, Some(vm_id), "error", code, message, Some(phase))?;
        Ok(())
    }

    fn fail_vm(&self, job_id: &str, vm_id: &str, code: &str, msg: &str) -> Result<(), RunnerError> {
        self.set_vm_error(job_id, vm_id, VmPhase::Failed, code, msg)
    }

    fn update_vm_original_power(
        &self,
        job_id: &str,
        vm_id: &str,
        powered_on: bool,
    ) -> Result<(), RunnerError> {
        if let Some(mut rec) = self.state.get_vm_job(job_id, vm_id)? {
            rec.originally_powered_on = powered_on;
            rec.updated_at = Utc::now().to_rfc3339();
            self.state.upsert_vm_job(&rec)?;
        }
        Ok(())
    }

    fn update_vm_runtime<F>(&self, job_id: &str, vm_id: &str, f: F) -> Result<(), RunnerError>
    where
        F: FnOnce(&mut VmJobRecord, &mut VmRuntimeDetails),
    {
        if let Some(mut rec) = self.state.get_vm_job(job_id, vm_id)? {
            let mut det: VmRuntimeDetails = rec
                .details_json
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default();
            f(&mut rec, &mut det);
            rec.details_json = Some(serde_json::to_string(&det)?);
            rec.updated_at = Utc::now().to_rfc3339();
            self.state.upsert_vm_job(&rec)?;
        }
        Ok(())
    }

    fn record_upid(&self, job_id: &str, vm_id: &str, upid: &str) -> Result<(), RunnerError> {
        self.update_vm_runtime(job_id, vm_id, |_, det| {
            det.active_upid = Some(upid.to_string());
            if !det.upids.iter().any(|u| u == upid) {
                det.upids.push(upid.to_string());
            }
        })
    }

    fn mark_remaining_vms(
        &self,
        job_id: &str,
        phase: VmPhase,
        msg: &str,
    ) -> Result<(), RunnerError> {
        for vm in self.state.list_vm_jobs(job_id)? {
            let cur = VmPhase::parse(&vm.phase);
            if matches!(cur, VmPhase::Queued | VmPhase::Draft | VmPhase::Validated) {
                self.transition_vm(job_id, &vm.vm_id, phase, msg)?;
            }
        }
        Ok(())
    }

    pub fn refresh_aggregate_job_state(&self, job_id: &str) -> Result<(), RunnerError> {
        let vms = self.state.list_vm_jobs(job_id)?;
        if vms.is_empty() {
            return Ok(());
        }
        let phases: Vec<VmPhase> = vms.iter().map(|v| VmPhase::parse(&v.phase)).collect();
        let agg = if phases.iter().all(|p| *p == VmPhase::Completed) {
            VmPhase::Completed
        } else if phases.iter().all(|p| *p == VmPhase::RolledBack) {
            VmPhase::RolledBack
        } else if phases.contains(&VmPhase::RecoveryRequired) {
            VmPhase::RecoveryRequired
        } else if phases.contains(&VmPhase::Failed) {
            VmPhase::Failed
        } else if phases.contains(&VmPhase::AwaitingCutover) {
            VmPhase::AwaitingCutover
        } else if phases.contains(&VmPhase::AwaitingAcceptance) {
            VmPhase::AwaitingAcceptance
        } else if phases.contains(&VmPhase::Paused) {
            VmPhase::Paused
        } else if phases.iter().all(|p| *p == VmPhase::Cancelled) {
            VmPhase::Cancelled
        } else {
            phases[0]
        };
        self.state.update_job_state(job_id, agg.as_str())?;
        Ok(())
    }
}

/// Slot-Belegung der zweiphasigen VirtIO-Aktivierung.
#[derive(Debug, Clone)]
struct ActivationLayout {
    settings: migrate_core::models::VirtioActivationSettings,
    /// Phase-1-Slot der Boot-Disk (`sataX`).
    sata_slot: u32,
    /// Endgueltiger Slot der Boot-Disk (`scsiX`).
    boot_final_slot: u32,
    dummy_slot: u32,
    dummy_storage: String,
    final_boot_order: String,
}

impl ActivationLayout {
    fn plan(
        settings: migrate_core::models::VirtioActivationSettings,
        disk_targets: &[DiskTarget],
        boot_device_key: Option<&str>,
        planned_boot_order: Option<String>,
    ) -> Option<Self> {
        let boot_idx = boot_device_key
            .and_then(|dk| disk_targets.iter().position(|(k, ..)| k == dk))
            .unwrap_or(0);
        let boot = disk_targets.get(boot_idx)?;
        let boot_final_slot = boot.5;
        let others = disk_targets
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != boot_idx)
            .map(|(_, t)| t);
        let mut used_scsi: BTreeSet<u32> = BTreeSet::from([boot_final_slot]);
        let mut used_sata: BTreeSet<u32> = BTreeSet::new();
        for t in others {
            match t.4 {
                TargetDiskBus::Scsi => {
                    used_scsi.insert(t.5);
                }
                TargetDiskBus::Sata => {
                    used_sata.insert(t.5);
                }
                TargetDiskBus::Virtio => {}
            }
        }
        let sata_slot = (0..=5u32).find(|s| !used_sata.contains(s))?;
        let dummy_slot = (0..=30u32).rev().find(|s| !used_scsi.contains(s))?;
        Some(Self {
            settings,
            sata_slot,
            boot_final_slot,
            dummy_slot,
            dummy_storage: boot.1.clone(),
            final_boot_order: planned_boot_order
                .unwrap_or_else(|| format!("scsi{boot_final_slot}")),
        })
    }

    fn initial_state(&self) -> VirtioActivationState {
        VirtioActivationState::new(
            format!("scsi{}", self.dummy_slot),
            vec![DiskSlotMove {
                from_dev: format!("sata{}", self.sata_slot),
                to_dev: format!("scsi{}", self.boot_final_slot),
                volume_id: None,
            }],
            self.final_boot_order.clone(),
        )
    }
}

fn build_target_nics(
    plan: &MigrationPlan,
    vm: &VmPlan,
    default_model: TargetNicModel,
    isolated_bridge: Option<&str>,
    initial_isolated: bool,
) -> Vec<TargetNicSpec> {
    vm.nics
        .iter()
        .enumerate()
        .map(|(idx, nic)| {
            let ov = vm
                .target_config
                .nic_overrides
                .iter()
                .find(|o| o.device_key == nic.device_key);
            let mapped = nic.network_id.as_ref().and_then(|nid| {
                plan.network_mappings
                    .iter()
                    .find(|m| &m.source_network_id == nid)
            });

            let bridge = if initial_isolated {
                isolated_bridge
                    .map(String::from)
                    .or_else(|| ov.map(|o| o.target_bridge.clone()))
                    .or_else(|| mapped.map(|m| m.target_bridge.clone()))
                    .unwrap_or_else(|| "vmbr0".to_string())
            } else {
                ov.map(|o| o.target_bridge.clone())
                    .or_else(|| mapped.map(|m| m.target_bridge.clone()))
                    .unwrap_or_else(|| "vmbr0".to_string())
            };

            let vlan_id = if initial_isolated && isolated_bridge.is_some() {
                None
            } else {
                ov.and_then(|o| o.target_vlan_id)
                    .or_else(|| mapped.and_then(|m| m.target_vlan_id))
            };

            let model = ov.map(|o| o.model).unwrap_or(default_model);
            let mac_address = match plan.execution_settings.mac_policy {
                migrate_core::models::MacPolicy::Preserve => nic.mac_address.clone(),
                migrate_core::models::MacPolicy::Regenerate => None,
            };

            // Wenn kein dediziertes isoliertes Testnetz vorhanden ist, bleibt link_down=true bis Cutover!
            let link_down = initial_isolated && isolated_bridge.is_none();

            TargetNicSpec {
                index: idx as u32,
                model,
                bridge,
                vlan_id,
                mac_address,
                link_down,
            }
        })
        .collect()
}
