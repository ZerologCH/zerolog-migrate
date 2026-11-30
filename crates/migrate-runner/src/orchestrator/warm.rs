//! Warm-Migration (M5): CBT-gestuetzter Pre-Copy mit Delta-Runden und kurzem Cutover-Fenster.
//!
//! Ablauf je VM (ohne VDDK, nur vSphere SOAP + HTTP):
//! - Phase A `WARM_PRECOPY`: CBT pruefen/aktivieren, Basis-Snapshot, Voll-Pre-Copy ueber
//!   `ExportSnapshot` (Fallback: belegte Bereiche per `QueryChangedDiskAreas("*")` + Range-GET)
//!   in je eine lokale RAW-Staging-Datei (Patch-Ziel).
//! - Phase B `WARM_DELTA_SYNC`: neuer Snapshot, CBT-Bereiche seit der letzten changeId, Daten
//!   aus der eingefrorenen Delta-Disk ueber eine lokal nachgebaute VMDK-Kette (Fallback:
//!   `ExportSnapshot` voll, nur CBT-Bereiche uebernehmen).
//! - Phase C `WARM_CUTOVER`: Shutdown (bestehende Policy), finales Delta, Konsolidierung der
//!   eigenen Snapshots, Verifikation, danach gemeinsamer Zielpfad wie Cold.
//!
//! Jeder Fehler vor Phase C raeumt die eigenen Snapshots auf und faellt automatisch auf Cold
//! zurueck. Fremde Snapshots werden nie angefasst (Abgleich ueber persistierte MoRefs und
//! Namenspraefix + Job-ID).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use chrono::Utc;
use futures_util::StreamExt;
use migrate_core::models::{MigrationPlan, PowerState, SourceProviderType, VmPlan};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

use super::{Orchestrator, ProviderBundle, StagedDiskRecord, VmPhase};
use crate::conversion::{
    clamp_extents, coalesce_extents, compute_file_sha256_and_size, convert_vmdk_to_raw,
    create_sparse_raw, descriptor_value, is_valid_change_id, parse_descriptor_extents,
    patch_raw_from_raw, patch_raw_from_vmdk_chain, rewrite_delta_descriptor, total_extent_bytes,
    verify_raw_image, write_at, write_flat_descriptor,
};
use crate::error::RunnerError;
use crate::providers::traits::{DiskByteStream, ExportDiskDescriptor, ExportLease};
use crate::providers::vmware::cbt::split_datastore_path;
use crate::providers::vmware::VsphereVersion;
use crate::providers::warm_traits::{ChangedArea, SourceWarm, WarmDiskInfo};
use crate::security::StoragePathGuard;
use crate::state::IntentStatus;
use crate::transport::stream_disk_to_staging;

pub const MIG_WARM_CBT_UNAVAILABLE: &str = "MIG-WARM-CBT-UNAVAILABLE";
pub const MIG_WARM_FALLBACK_COLD: &str = "MIG-WARM-FALLBACK-COLD";
pub const MIG_WARM_DELTA_FALLBACK_FULL: &str = "MIG-WARM-DELTA-FALLBACK-FULL";
pub const MIG_WARM_SNAPSHOT_CLEANUP_FAILED: &str = "MIG-WARM-SNAPSHOT-CLEANUP-FAILED";
pub const MIG_WARM_BASE_FALLBACK_RANGE: &str = "MIG-WARM-BASE-FALLBACK-RANGE";
pub const MIG_WARM_EXISTING_SNAPSHOTS: &str = "MIG-WARM-EXISTING-SNAPSHOTS";
pub const MIG_WARM_DISK_UNSUPPORTED: &str = "MIG-WARM-DISK-UNSUPPORTED";
pub const MIG_WARM_DELTA_CHAIN_MISMATCH: &str = "MIG-WARM-DELTA-CHAIN-MISMATCH";
pub const MIG_WARM_FINAL_DELTA_LARGE: &str = "MIG-WARM-FINAL-DELTA-LARGE";
pub const MIG_WARM_CBT_REVERTED: &str = "MIG-WARM-CBT-REVERTED";
pub const MIG_WARM_CBT_KEPT: &str = "MIG-WARM-CBT-KEPT";
pub const MIG_WARM_ROUND_DONE: &str = "MIG-WARM-ROUND-DONE";
pub const MIG_WARM_CLONE_RANGE: &str = "MIG-WARM-CLONE-RANGE";
pub const MIG_WARM_DATASTORE_SPACE_LOW: &str = "MIG-WARM-DATASTORE-SPACE-LOW";
pub const MIG_WARM_CLONE_CLEANUP_FAILED: &str = "MIG-WARM-CLONE-CLEANUP-FAILED";

/// Namenspraefix aller vom Runner erzeugten Snapshots (`zlm-warm-<rolle>-<job>`).
pub const WARM_SNAPSHOT_PREFIX: &str = "zlm-warm-";

/// Runner-seitige Warm-Optionen (bewusst nicht im Plan-Schema).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WarmOptions {
    /// Anzahl Delta-Runden bei laufender Quelle vor dem Cutover (Standard 1).
    pub delta_iterations: u32,
    /// Ziel fuer das letzte Online-Delta; darueber werden Zusatzrunden gefahren.
    pub max_final_delta_bytes: Option<u64>,
    /// Hoechstzahl Zusatzrunden, um `max_final_delta_bytes` zu erreichen.
    pub max_extra_delta_iterations: u32,
    /// CBT darf per `ReconfigVM_Task` aktiviert werden (Standard true).
    pub allow_enable_cbt: bool,
    /// Selbst aktiviertes CBT nach Cutover/Rollback wieder abschalten (Standard false: behalten und melden).
    pub revert_cbt_after: bool,
    /// Warm trotz vorhandener Kunden-Snapshots (Standard false -> Cold).
    pub allow_existing_snapshots: bool,
    /// Stichproben-Vergleiche je gepatchter Disk und Runde.
    pub verify_samples: usize,
}

impl Default for WarmOptions {
    fn default() -> Self {
        Self {
            delta_iterations: 1,
            max_final_delta_bytes: None,
            max_extra_delta_iterations: 2,
            allow_enable_cbt: true,
            revert_cbt_after: false,
            allow_existing_snapshots: false,
            verify_samples: 4,
        }
    }
}

#[derive(Clone)]
pub(super) struct WarmRegistration {
    pub source: Arc<dyn SourceWarm>,
    pub options: WarmOptions,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WarmSnapshotRecord {
    pub moref: String,
    pub name: String,
    pub created_at: String,
    pub removed: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WarmDiskState {
    pub device_key: String,
    pub capacity_bytes: u64,
    pub raw_path: String,
    pub last_change_id: Option<String>,
    /// Datastore-Datei der Disk im zuletzt synchronisierten Snapshot (Parent der naechsten Delta).
    pub last_snapshot_file: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WarmRoundReport {
    pub round: String,
    pub device_key: String,
    pub changed_bytes: u64,
    pub transferred_bytes: u64,
    /// `export_snapshot`, `cbt_range_download`, `delta_file`, `export_snapshot_fallback`, `none`.
    pub method: String,
}

/// Persistierter Warm-Zustand je VM (in `VmRuntimeDetails::warm`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WarmRuntimeState {
    pub cbt_enabled_by_runner: bool,
    pub cbt_reverted: bool,
    pub preexisting_snapshots: Vec<String>,
    pub snapshots: Vec<WarmSnapshotRecord>,
    pub iterations_done: u32,
    pub disks: Vec<WarmDiskState>,
    pub bytes_transferred: u64,
    pub bytes_disk_total: u64,
    pub rounds: Vec<WarmRoundReport>,
    pub fallback_reason: Option<String>,
    pub phase_c_completed: bool,
    /// Noch nicht geloeschte datastore-lokale Clones (`clone_range`), fuer Resume-Cleanup.
    #[serde(default)]
    pub pending_clones: Vec<String>,
    /// Eigene `zlm-warm-<job>`-Ordner auf Datastores, die am Ende entfernt werden.
    #[serde(default)]
    pub clone_folders: Vec<String>,
}

impl WarmRuntimeState {
    fn has_source_leftovers(&self) -> bool {
        !self.open_snapshots().is_empty()
            || !self.pending_clones.is_empty()
            || !self.clone_folders.is_empty()
    }

    fn open_snapshots(&self) -> Vec<&WarmSnapshotRecord> {
        self.snapshots.iter().filter(|s| !s.removed).collect()
    }
}

/// Ergebnis einer Snapshot-Bereinigung (Fallback, Rollback oder Resume).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WarmCleanupReport {
    pub job_id: String,
    pub vm_id: String,
    pub removed_snapshots: Vec<String>,
    pub kept_foreign_snapshots: Vec<String>,
    pub used_remove_all: bool,
    pub cbt_reverted: bool,
}

/// Warm ist nur fuer VMware-Quellen implementiert.
pub fn source_supports_warm(provider: SourceProviderType) -> bool {
    matches!(
        provider,
        SourceProviderType::VmwareEsxi | SourceProviderType::VmwareVcenter
    )
}

fn warm_err(code: &str, msg: impl Into<String>) -> RunnerError {
    RunnerError::coded(code, msg, None, StatusCode::CONFLICT)
}

fn snapshot_name(role: &str, job_id: &str) -> String {
    format!("{WARM_SNAPSHOT_PREFIX}{role}-{job_id}")
}

fn is_own_snapshot_name(name: &str, job_id: &str) -> bool {
    name.starts_with(WARM_SNAPSHOT_PREFIX) && name.ends_with(job_id)
}

fn basename(path: &str) -> &str {
    let p = path.trim();
    let p = p.rsplit(']').next().unwrap_or(p);
    p.rsplit('/').next().unwrap_or(p).trim()
}

async fn stream_to_vec(mut stream: DiskByteStream, limit: usize) -> Result<Vec<u8>, RunnerError> {
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if out.len() + chunk.len() > limit {
            return Err(RunnerError::Provider(format!(
                "Datastore-Antwort ueberschreitet {limit} Bytes."
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

async fn stream_to_file(mut stream: DiskByteStream, path: &Path) -> Result<u64, RunnerError> {
    let mut f = tokio::fs::File::create(path).await?;
    let mut n = 0u64;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        f.write_all(&chunk).await?;
        n += chunk.len() as u64;
    }
    f.flush().await?;
    f.sync_all().await?;
    Ok(n)
}

fn remove_quietly(paths: &[PathBuf]) {
    for p in paths {
        let _ = std::fs::remove_file(p);
    }
}

/// Lease-Disk zur Device-Key zuordnen: direkter Key-Treffer, sonst Reihenfolge der Snapshot-Disks.
fn lease_disk_for<'a>(
    lease: &'a ExportLease,
    device_key: &str,
    disk_index: usize,
) -> Option<&'a ExportDiskDescriptor> {
    lease
        .disks
        .iter()
        .find(|d| d.device_key == device_key)
        .or_else(|| lease.disks.get(disk_index))
}

/// Ausgang der Phasen A/B.
enum OnlineOutcome {
    Ready,
    Stopped,
}

impl Orchestrator {
    /// Registriert die Warm-Quelle (VMware) samt Optionen. Ohne Registrierung laufen
    /// Warm-Plaene mit `MIG-WARM-FALLBACK-COLD` als Cold-Migration.
    pub fn set_warm_source(&self, source: Arc<dyn SourceWarm>, options: WarmOptions) {
        *self.warm.write().unwrap_or_else(|e| e.into_inner()) =
            Some(WarmRegistration { source, options });
    }

    pub fn warm_options(&self) -> Option<WarmOptions> {
        self.warm
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|r| r.options.clone())
    }

    fn warm_registration(&self) -> Option<WarmRegistration> {
        self.warm.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub(super) fn load_warm_state(
        &self,
        job_id: &str,
        vm_id: &str,
    ) -> Result<Option<WarmRuntimeState>, RunnerError> {
        Ok(self.state.get_vm_job(job_id, vm_id)?.and_then(|rec| {
            rec.details_json
                .as_deref()
                .and_then(|s| serde_json::from_str::<super::VmRuntimeDetails>(s).ok())
                .and_then(|d| d.warm)
        }))
    }

    fn save_warm_state(
        &self,
        job_id: &str,
        vm_id: &str,
        ws: &WarmRuntimeState,
    ) -> Result<(), RunnerError> {
        let snapshot = ws.clone();
        self.update_vm_runtime(job_id, vm_id, move |rec, det| {
            rec.bytes_transferred = snapshot.bytes_transferred;
            det.warm = Some(snapshot);
        })
    }

    /// Warm-Pfad einer VM bis `AWAITING_CUTOVER` (mit automatischem Cold-Fallback vor Phase C).
    pub(super) async fn execute_single_vm_warm(
        &self,
        job_id: &str,
        plan: &MigrationPlan,
        vm: &VmPlan,
        providers: &ProviderBundle,
    ) -> Result<(), RunnerError> {
        let Some(reg) = self.warm_registration() else {
            self.emit(
                job_id,
                Some(&vm.stable_id),
                "warn",
                MIG_WARM_FALLBACK_COLD,
                "Warm-Modus angefordert, aber keine Warm-Quelle registriert: Cold-Migration wird ausgefuehrt.",
                Some(VmPhase::Preflight),
            )?;
            return self
                .execute_single_vm_until_cutover(job_id, plan, vm, providers)
                .await;
        };

        let pre = self.preflight_vm(job_id, plan, vm, providers).await?;
        if self.check_pause_or_cancel(job_id, &vm.stable_id)? {
            return Ok(());
        }
        if !pre.originally_powered_on {
            self.emit(
                job_id,
                Some(&vm.stable_id),
                "info",
                MIG_WARM_FALLBACK_COLD,
                "Quell-VM ist ausgeschaltet: Warm-Pre-Copy bringt keinen Vorteil, Cold-Migration wird ausgefuehrt.",
                Some(VmPhase::Preflight),
            )?;
            return self
                .execute_single_vm_until_cutover(job_id, plan, vm, providers)
                .await;
        }

        let vm_staging_dir = self
            .config
            .staging_dir
            .join(job_id)
            .join(crate::backup::sanitize_archive_segment(&vm.stable_id)?);
        std::fs::create_dir_all(&vm_staging_dir)?;
        let mut ws = WarmRuntimeState::default();

        // Phase A + B: jeder Fehler -> eigene Snapshots entfernen, dann Cold.
        match self
            .warm_online_phases(job_id, plan, vm, &reg, &vm_staging_dir, &mut ws)
            .await
        {
            Ok(OnlineOutcome::Ready) => {}
            Ok(OnlineOutcome::Stopped) => {
                self.compensate_warm(&reg, job_id, &vm.stable_id, &mut ws)
                    .await?;
                return Ok(());
            }
            Err(err) => {
                let reason = format!("{}: {}", err.code(), err);
                ws.fallback_reason = Some(reason.clone());
                self.save_warm_state(job_id, &vm.stable_id, &ws)?;
                self.compensate_warm(&reg, job_id, &vm.stable_id, &mut ws)
                    .await?;
                self.emit(
                    job_id,
                    Some(&vm.stable_id),
                    "warn",
                    MIG_WARM_FALLBACK_COLD,
                    &format!(
                        "Warm-Pre-Copy abgebrochen ({reason}); eigene Snapshots entfernt, automatischer Rueckfall auf Cold-Migration."
                    ),
                    Some(VmPhase::Preflight),
                )?;
                return self
                    .execute_single_vm_until_cutover(job_id, plan, vm, providers)
                    .await;
            }
        }

        // Phase C: Downtime-Fenster. Kein Cold-Fallback mehr, aber Snapshot-Kompensation.
        let staged = match self
            .warm_cutover_phase(job_id, plan, vm, providers, &reg, &vm_staging_dir, &mut ws)
            .await
        {
            Ok(s) => s,
            Err(err) => {
                let _ = self.save_warm_state(job_id, &vm.stable_id, &ws);
                if let Err(cleanup) = self
                    .compensate_warm(&reg, job_id, &vm.stable_id, &mut ws)
                    .await
                {
                    tracing::warn!("Warm-Kompensation nach Phase-C-Fehler: {cleanup}");
                }
                return Err(err);
            }
        };

        let conversion_sources: Vec<PathBuf> = ws
            .disks
            .iter()
            .enumerate()
            .map(|(idx, _)| vm_staging_dir.join(format!("warm-disk-{idx}.vmdk")))
            .collect();
        self.finish_from_staging(
            job_id,
            plan,
            vm,
            providers,
            &pre,
            staged,
            conversion_sources,
            &vm_staging_dir,
        )
        .await
    }

    /// Phase A (Pre-Copy) und Phase B (Delta-Runden) bei laufender Quelle.
    async fn warm_online_phases(
        &self,
        job_id: &str,
        plan: &MigrationPlan,
        vm: &VmPlan,
        reg: &WarmRegistration,
        dir: &Path,
        ws: &mut WarmRuntimeState,
    ) -> Result<OnlineOutcome, RunnerError> {
        let src = reg.source.as_ref();
        let opts = &reg.options;
        let vm_id = vm.stable_id.as_str();

        self.transition_vm(
            job_id,
            vm_id,
            VmPhase::WarmPrecopy,
            "Warm-Pre-Copy: pruefe CBT, Snapshots und Disks der laufenden Quell-VM.",
        )?;
        let live = src.warm_vm_state(vm_id).await?;

        let api_ok = live
            .api_version
            .as_deref()
            .and_then(VsphereVersion::parse)
            .map(|v| v.at_least(4, 0))
            .unwrap_or(false);
        if !api_ok {
            return Err(warm_err(
                MIG_WARM_CBT_UNAVAILABLE,
                format!(
                    "vSphere-API '{}' unterstuetzt kein CBT/QueryChangedDiskAreas (mind. 4.0).",
                    live.api_version.as_deref().unwrap_or("unbekannt")
                ),
            ));
        }
        if live.disks.is_empty() {
            return Err(warm_err(
                MIG_WARM_DISK_UNSUPPORTED,
                "Quell-VM meldet keine virtuellen Disks.",
            ));
        }
        if let Some(d) = live.disks.iter().find(|d| d.is_rdm || d.is_independent()) {
            return Err(warm_err(
                MIG_WARM_DISK_UNSUPPORTED,
                format!(
                    "Disk {} ist RDM oder independent und wird von Snapshots/CBT nicht erfasst.",
                    d.device_key
                ),
            ));
        }
        if !live.snapshots.is_empty() && !opts.allow_existing_snapshots {
            return Err(warm_err(
                MIG_WARM_EXISTING_SNAPSHOTS,
                format!(
                    "Quell-VM hat {} bestehende Snapshot(s); Policy erlaubt Warm nur ohne Kunden-Snapshots.",
                    live.snapshots.len()
                ),
            ));
        }
        ws.preexisting_snapshots = live.snapshots.iter().map(|s| s.moref.clone()).collect();
        ws.bytes_disk_total = live.disks.iter().map(|d| d.capacity_bytes).sum();

        // CBT aktivieren (wirksam ab dem naechsten Snapshot, also ab dem Basis-Snapshot).
        if live.change_tracking_enabled != Some(true) {
            if !opts.allow_enable_cbt {
                return Err(warm_err(
                    MIG_WARM_CBT_UNAVAILABLE,
                    "CBT ist auf der Quell-VM deaktiviert und darf laut Optionen nicht aktiviert werden.",
                ));
            }
            if let Err(e) = src.set_change_tracking(vm_id, true).await {
                self.emit(
                    job_id,
                    Some(vm_id),
                    "warn",
                    MIG_WARM_CBT_UNAVAILABLE,
                    &format!("CBT konnte nicht aktiviert werden: {e}"),
                    Some(VmPhase::WarmPrecopy),
                )?;
                return Err(warm_err(
                    MIG_WARM_CBT_UNAVAILABLE,
                    format!("ReconfigVM_Task(changeTrackingEnabled=true) fehlgeschlagen: {e}"),
                ));
            }
            ws.cbt_enabled_by_runner = true;
            self.save_warm_state(job_id, vm_id, ws)?;
            self.emit(
                job_id,
                Some(vm_id),
                "info",
                "MIG-WARM-CBT-ENABLED",
                "CBT auf der Quell-VM aktiviert (wird mit dem Basis-Snapshot wirksam).",
                Some(VmPhase::WarmPrecopy),
            )?;
        }

        // Basis-Snapshot; ohne gueltige changeId einmal neu anlegen (CBT erst nach Stun aktiv).
        let mut base = self
            .warm_create_snapshot(src, job_id, vm_id, "base", ws)
            .await?;
        let mut base_disks = src.snapshot_disks(&base).await?;
        if !all_change_ids_valid(&base_disks) {
            self.warm_remove_one(src, &base, ws).await?;
            self.save_warm_state(job_id, vm_id, ws)?;
            base = self
                .warm_create_snapshot(src, job_id, vm_id, "base", ws)
                .await?;
            base_disks = src.snapshot_disks(&base).await?;
            if !all_change_ids_valid(&base_disks) {
                return Err(warm_err(
                    MIG_WARM_CBT_UNAVAILABLE,
                    "Basis-Snapshot liefert keine gueltige CBT-changeId (CBT nicht aktiv).",
                ));
            }
        }

        // Voll-Pre-Copy in RAW-Staging (Patch-Ziel).
        self.warm_full_precopy(plan, job_id, vm_id, src, &base, &base_disks, dir, ws)
            .await?;

        // Phase B: Delta-Runden bei laufender Quelle.
        let mut round = 0u32;
        let mut last_changed = u64::MAX;
        loop {
            // Geplante Runden immer; Zusatzrunden nur, solange das letzte Delta ueber dem Ziel liegt.
            let more = round < opts.delta_iterations
                || (round > 0
                    && round < opts.delta_iterations + opts.max_extra_delta_iterations
                    && opts
                        .max_final_delta_bytes
                        .map(|limit| last_changed > limit)
                        .unwrap_or(false));
            if !more {
                break;
            }
            if self.check_pause_or_cancel(job_id, vm_id)? {
                return Ok(OnlineOutcome::Stopped);
            }
            round += 1;
            self.transition_vm(
                job_id,
                vm_id,
                VmPhase::WarmDeltaSync,
                &format!(
                    "Warm-Delta-Runde {round}: CBT-Aenderungen der laufenden Quelle uebertragen."
                ),
            )?;
            let snap = self
                .warm_create_snapshot(src, job_id, vm_id, &format!("delta{round}"), ws)
                .await?;
            last_changed = self
                .warm_sync_round(
                    plan,
                    job_id,
                    vm_id,
                    src,
                    &snap,
                    &format!("delta-{round}"),
                    dir,
                    ws,
                )
                .await?;
            ws.iterations_done = round;
            self.save_warm_state(job_id, vm_id, ws)?;
        }
        if let Some(limit) = opts.max_final_delta_bytes {
            if round > 0 && last_changed > limit {
                self.emit(
                    job_id,
                    Some(vm_id),
                    "warn",
                    MIG_WARM_FINAL_DELTA_LARGE,
                    &format!(
                        "Letztes Online-Delta {last_changed} Bytes liegt ueber dem Ziel {limit} Bytes; Cutover-Fenster wird laenger."
                    ),
                    Some(VmPhase::WarmDeltaSync),
                )?;
            }
        }
        if self.check_pause_or_cancel(job_id, vm_id)? {
            return Ok(OnlineOutcome::Stopped);
        }
        Ok(OnlineOutcome::Ready)
    }

    /// Phase C: Shutdown, finales Delta, Konsolidierung, Verifikation -> Staging-Records.
    #[allow(clippy::too_many_arguments)]
    async fn warm_cutover_phase(
        &self,
        job_id: &str,
        plan: &MigrationPlan,
        vm: &VmPlan,
        providers: &ProviderBundle,
        reg: &WarmRegistration,
        dir: &Path,
        ws: &mut WarmRuntimeState,
    ) -> Result<Vec<StagedDiskRecord>, RunnerError> {
        let src = reg.source.as_ref();
        let vm_id = vm.stable_id.as_str();
        self.transition_vm(
            job_id,
            vm_id,
            VmPhase::WarmCutover,
            "Warm-Cutover: kontrolliertes Herunterfahren und finales Delta.",
        )?;
        if providers.source_inventory.power_state(vm_id).await? != PowerState::PoweredOff {
            self.shutdown_source(job_id, vm, providers, VmPhase::WarmCutover)
                .await?;
        }

        let final_snap = self
            .warm_create_snapshot(src, job_id, vm_id, "final", ws)
            .await?;
        self.warm_sync_round(plan, job_id, vm_id, src, &final_snap, "final", dir, ws)
            .await?;

        // Quelle in die Original-Kette zurueckfuehren (nur eigene Snapshots).
        let report = self.warm_remove_snapshots(src, job_id, vm_id, ws).await?;
        // Reste im eigenen Clone-Ordner blockieren die Migration nicht (Resume raeumt nach).
        if let Err(e) = self.warm_cleanup_clones(src, job_id, vm_id, ws).await {
            self.emit(
                job_id,
                Some(vm_id),
                "warn",
                MIG_WARM_CLONE_CLEANUP_FAILED,
                &e.to_string(),
                Some(VmPhase::WarmCutover),
            )?;
        }
        self.save_warm_state(job_id, vm_id, ws)?;
        self.emit(
            job_id,
            Some(vm_id),
            "info",
            "MIG-WARM-SNAPSHOTS-CONSOLIDATED",
            &format!(
                "{} eigene Snapshot(s) konsolidiert{}.",
                report.removed_snapshots.len(),
                if report.used_remove_all {
                    " (RemoveAllSnapshots_Task)"
                } else {
                    ""
                }
            ),
            Some(VmPhase::WarmCutover),
        )?;
        self.warm_cbt_after(src, job_id, vm_id, ws, &reg.options)
            .await?;

        let mut staged = Vec::new();
        for (idx, disk) in ws.disks.iter().enumerate() {
            let raw = PathBuf::from(&disk.raw_path);
            let cap = disk.capacity_bytes;
            let raw_c = raw.clone();
            tokio::task::spawn_blocking(move || verify_raw_image(&raw_c, cap))
                .await
                .map_err(|e| RunnerError::Internal(format!("Join-Fehler: {e}")))??;
            let raw_name = raw
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_string();
            write_flat_descriptor(
                &dir.join(format!("warm-disk-{idx}.vmdk")),
                &raw_name,
                cap,
                None,
            )?;
            let raw_s = raw.clone();
            let (size, sha) =
                tokio::task::spawn_blocking(move || compute_file_sha256_and_size(&raw_s))
                    .await
                    .map_err(|e| RunnerError::Internal(format!("Join-Fehler: {e}")))??;
            staged.push(StagedDiskRecord {
                device_key: disk.device_key.clone(),
                path: raw.display().to_string(),
                size_bytes: size,
                sha256: sha,
            });
        }
        ws.phase_c_completed = true;
        self.save_warm_state(job_id, vm_id, ws)?;
        let staged_c = staged.clone();
        self.update_vm_runtime(job_id, vm_id, move |_, det| {
            det.staged_disks = staged_c;
        })?;
        self.emit(
            job_id,
            Some(vm_id),
            "info",
            "MIG-WARM-STAGING-READY",
            &format!(
                "Warm-Staging verifiziert: {} von {} Bytes Disk-Kapazitaet uebertragen.",
                ws.bytes_transferred, ws.bytes_disk_total
            ),
            Some(VmPhase::WarmCutover),
        )?;
        Ok(staged)
    }

    async fn warm_create_snapshot(
        &self,
        src: &dyn SourceWarm,
        job_id: &str,
        vm_id: &str,
        role: &str,
        ws: &mut WarmRuntimeState,
    ) -> Result<String, RunnerError> {
        let name = snapshot_name(role, job_id);
        let intent = self.state.record_intent(
            job_id,
            vm_id,
            "WARM_SNAPSHOT",
            "create_snapshot",
            &format!("{job_id}:{vm_id}:snapshot:{role}:{}", ws.snapshots.len()),
            Some(&serde_json::json!({ "name": name }).to_string()),
        )?;
        match src
            .create_snapshot(
                vm_id,
                &name,
                "ZeroLog Migrate Warm-Migration (wird automatisch entfernt)",
            )
            .await
        {
            Ok(moref) => {
                ws.snapshots.push(WarmSnapshotRecord {
                    moref: moref.clone(),
                    name,
                    created_at: Utc::now().to_rfc3339(),
                    removed: false,
                });
                self.save_warm_state(job_id, vm_id, ws)?;
                self.state.complete_intent(
                    &intent.intent_id,
                    IntentStatus::Committed,
                    Some(&moref),
                    None,
                    None,
                )?;
                Ok(moref)
            }
            Err(e) => {
                self.state.complete_intent(
                    &intent.intent_id,
                    IntentStatus::Failed,
                    None,
                    None,
                    Some(&serde_json::json!({ "error": e.to_string() }).to_string()),
                )?;
                Err(e)
            }
        }
    }

    async fn warm_remove_one(
        &self,
        src: &dyn SourceWarm,
        moref: &str,
        ws: &mut WarmRuntimeState,
    ) -> Result<(), RunnerError> {
        src.remove_snapshot(moref, true).await?;
        for s in ws.snapshots.iter_mut().filter(|s| s.moref == moref) {
            s.removed = true;
        }
        Ok(())
    }

    /// Entfernt ausschliesslich eigene Snapshots (persistierte MoRefs oder Praefix + Job-ID).
    /// `RemoveAllSnapshots_Task` nur, wenn keine fremden Snapshots existieren.
    async fn warm_remove_snapshots(
        &self,
        src: &dyn SourceWarm,
        job_id: &str,
        vm_id: &str,
        ws: &mut WarmRuntimeState,
    ) -> Result<WarmCleanupReport, RunnerError> {
        let mut report = WarmCleanupReport {
            job_id: job_id.to_string(),
            vm_id: vm_id.to_string(),
            ..Default::default()
        };
        let live = src.warm_vm_state(vm_id).await?;
        let tracked: Vec<String> = ws
            .open_snapshots()
            .iter()
            .map(|s| s.moref.clone())
            .collect();
        let (ours, foreign): (Vec<_>, Vec<_>) = live.snapshots.iter().partition(|s| {
            !ws.preexisting_snapshots.contains(&s.moref)
                && (tracked.contains(&s.moref) || is_own_snapshot_name(&s.name, job_id))
        });
        report.kept_foreign_snapshots = foreign.iter().map(|s| s.moref.clone()).collect();

        if !ours.is_empty() {
            if foreign.is_empty() {
                src.remove_all_snapshots(vm_id).await?;
                report.used_remove_all = true;
            } else {
                // Juengste zuerst, damit jede Konsolidierung nur eine Ebene zusammenfuehrt.
                for s in ours.iter().rev() {
                    src.remove_snapshot(&s.moref, true).await?;
                }
            }
            report.removed_snapshots = ours.iter().map(|s| s.moref.clone()).collect();
        }

        let after = src.warm_vm_state(vm_id).await?;
        let remaining: Vec<&str> = after
            .snapshots
            .iter()
            .filter(|s| ours.iter().any(|o| o.moref == s.moref))
            .map(|s| s.moref.as_str())
            .collect();
        if !remaining.is_empty() {
            return Err(warm_err(
                MIG_WARM_SNAPSHOT_CLEANUP_FAILED,
                format!("Eigene Snapshots nach Bereinigung noch vorhanden: {remaining:?}"),
            ));
        }
        // Alles Getrackte, das live nicht mehr existiert, gilt als entfernt.
        for s in ws.snapshots.iter_mut() {
            if !after.snapshots.iter().any(|l| l.moref == s.moref) {
                s.removed = true;
            }
        }
        Ok(report)
    }

    /// CBT-Abschluss: zuruecksetzen (wenn selbst aktiviert und gewuenscht) oder Status melden.
    async fn warm_cbt_after(
        &self,
        src: &dyn SourceWarm,
        job_id: &str,
        vm_id: &str,
        ws: &mut WarmRuntimeState,
        opts: &WarmOptions,
    ) -> Result<(), RunnerError> {
        if !ws.cbt_enabled_by_runner || ws.cbt_reverted {
            return Ok(());
        }
        if opts.revert_cbt_after {
            match src.set_change_tracking(vm_id, false).await {
                Ok(()) => {
                    ws.cbt_reverted = true;
                    self.save_warm_state(job_id, vm_id, ws)?;
                    self.emit(
                        job_id,
                        Some(vm_id),
                        "info",
                        MIG_WARM_CBT_REVERTED,
                        "Vom Runner aktiviertes CBT wurde wieder deaktiviert.",
                        None,
                    )?;
                }
                Err(e) => {
                    self.emit(
                        job_id,
                        Some(vm_id),
                        "warn",
                        MIG_WARM_CBT_REVERTED,
                        &format!("CBT konnte nicht zurueckgesetzt werden (bleibt aktiv): {e}"),
                        None,
                    )?;
                }
            }
        } else {
            self.emit(
                job_id,
                Some(vm_id),
                "info",
                MIG_WARM_CBT_KEPT,
                "CBT wurde vom Runner aktiviert und bleibt aktiv (revert_cbt_after=false).",
                None,
            )?;
        }
        Ok(())
    }

    /// Kompensation: eigene Snapshots entfernen, CBT nach Option zuruecksetzen.
    async fn compensate_warm(
        &self,
        reg: &WarmRegistration,
        job_id: &str,
        vm_id: &str,
        ws: &mut WarmRuntimeState,
    ) -> Result<WarmCleanupReport, RunnerError> {
        let src = reg.source.as_ref();
        if let Err(e) = self.warm_cleanup_clones(src, job_id, vm_id, ws).await {
            self.emit(
                job_id,
                Some(vm_id),
                "error",
                MIG_WARM_CLONE_CLEANUP_FAILED,
                &format!("Warm-Clones konnten nicht entfernt werden: {e}. Pfade bleiben im State fuer das Resume."),
                None,
            )?;
        }
        let mut report = match self.warm_remove_snapshots(src, job_id, vm_id, ws).await {
            Ok(r) => r,
            Err(e) => {
                let _ = self.save_warm_state(job_id, vm_id, ws);
                self.emit(
                    job_id,
                    Some(vm_id),
                    "error",
                    MIG_WARM_SNAPSHOT_CLEANUP_FAILED,
                    &format!(
                        "Eigene Warm-Snapshots konnten nicht entfernt werden: {e}. MoRefs bleiben im State fuer die Bereinigung beim Resume."
                    ),
                    None,
                )?;
                return Err(RunnerError::coded(
                    MIG_WARM_SNAPSHOT_CLEANUP_FAILED,
                    format!("Warm-Snapshot-Bereinigung fehlgeschlagen: {e}"),
                    Some("Snapshots 'zlm-warm-*' der Quell-VM pruefen; Runner-Resume bereinigt persistierte MoRefs.".into()),
                    StatusCode::CONFLICT,
                ));
            }
        };
        self.warm_cbt_after(src, job_id, vm_id, ws, &reg.options)
            .await?;
        report.cbt_reverted = ws.cbt_reverted;
        self.save_warm_state(job_id, vm_id, ws)?;
        Ok(report)
    }

    /// Bereinigt eigene Warm-Snapshots einer VM (z.B. nach Rollback oder manuell).
    pub async fn cleanup_warm_snapshots(
        &self,
        job_id: &str,
        vm_id: &str,
    ) -> Result<WarmCleanupReport, RunnerError> {
        let reg = self.warm_registration().ok_or_else(|| {
            RunnerError::Config("Keine Warm-Quelle registriert (set_warm_source).".to_string())
        })?;
        let mut ws = self.load_warm_state(job_id, vm_id)?.unwrap_or_default();
        self.compensate_warm(&reg, job_id, vm_id, &mut ws).await
    }

    /// Resume nach Absturz: entfernt alle persistierten, noch offenen Warm-Snapshots aller Jobs.
    pub async fn reconcile_warm_after_restart(
        &self,
    ) -> Result<Vec<WarmCleanupReport>, RunnerError> {
        let reg = self.warm_registration().ok_or_else(|| {
            RunnerError::Config("Keine Warm-Quelle registriert (set_warm_source).".to_string())
        })?;
        let mut out = Vec::new();
        for job in self.state.list_jobs()? {
            for vm in self.state.list_vm_jobs(&job.job_id)? {
                let Some(mut ws) = self.load_warm_state(&job.job_id, &vm.vm_id)? else {
                    continue;
                };
                if !ws.has_source_leftovers() {
                    continue;
                }
                let report = self
                    .compensate_warm(&reg, &job.job_id, &vm.vm_id, &mut ws)
                    .await?;
                self.emit(
                    &job.job_id,
                    Some(&vm.vm_id),
                    "info",
                    "MIG-WARM-RESUME-CLEANUP",
                    &format!(
                        "Resume: {} verwaiste Warm-Snapshot(s) entfernt, {} fremde belassen.",
                        report.removed_snapshots.len(),
                        report.kept_foreign_snapshots.len()
                    ),
                    None,
                )?;
                out.push(report);
            }
        }
        Ok(out)
    }

    /// Voll-Pre-Copy: `ExportSnapshot` -> streamOptimized -> RAW; Fallback CBT-"*" + Range-GET.
    #[allow(clippy::too_many_arguments)]
    async fn warm_full_precopy(
        &self,
        plan: &MigrationPlan,
        job_id: &str,
        vm_id: &str,
        src: &dyn SourceWarm,
        base: &str,
        base_disks: &[WarmDiskInfo],
        dir: &Path,
        ws: &mut WarmRuntimeState,
    ) -> Result<(), RunnerError> {
        ws.disks = base_disks
            .iter()
            .enumerate()
            .map(|(idx, d)| WarmDiskState {
                device_key: d.device_key.clone(),
                capacity_bytes: d.capacity_bytes,
                raw_path: dir
                    .join(format!("warm-disk-{idx}.raw"))
                    .display()
                    .to_string(),
                last_change_id: d.change_id.clone(),
                last_snapshot_file: Some(d.file_name.clone()),
            })
            .collect();
        self.save_warm_state(job_id, vm_id, ws)?;

        match self
            .warm_precopy_export(plan, vm_id, src, base, dir, ws)
            .await
        {
            Ok(()) => {}
            Err(e) => {
                // Standalone-ESXi: ExportSnapshot NotSupported -> datastore-lokaler Clone + Range.
                self.emit(
                    job_id,
                    Some(vm_id),
                    "info",
                    MIG_WARM_CLONE_RANGE,
                    &format!(
                        "ExportSnapshot fuer den Pre-Copy nicht verfuegbar ({e}); nutze datastore-lokalen Thin-Clone + HTTP-Range."
                    ),
                    Some(VmPhase::WarmPrecopy),
                )?;
                ws.rounds.retain(|r| r.round != "precopy");
                if let Err(clone_err) = self
                    .warm_precopy_clone(job_id, vm_id, src, base, base_disks, ws)
                    .await
                {
                    if clone_err.code() == MIG_WARM_DATASTORE_SPACE_LOW {
                        return Err(clone_err);
                    }
                    self.emit(
                        job_id,
                        Some(vm_id),
                        "warn",
                        MIG_WARM_BASE_FALLBACK_RANGE,
                        &format!(
                            "Clone-Pfad fehlgeschlagen ({clone_err}); versuche Range-Download direkt aus der Basis-Disk."
                        ),
                        Some(VmPhase::WarmPrecopy),
                    )?;
                    ws.rounds.retain(|r| r.round != "precopy");
                    if self
                        .warm_precopy_ranges(vm_id, src, base, base_disks, ws)
                        .await
                        .is_err()
                    {
                        // Bevorzugter Pfad liefert die aussagekraeftigere Diagnose.
                        return Err(clone_err);
                    }
                }
            }
        }
        self.save_warm_state(job_id, vm_id, ws)?;
        self.emit(
            job_id,
            Some(vm_id),
            "info",
            MIG_WARM_ROUND_DONE,
            &format!(
                "Pre-Copy abgeschlossen: {} Bytes uebertragen ({} Bytes Kapazitaet).",
                ws.bytes_transferred, ws.bytes_disk_total
            ),
            Some(VmPhase::WarmPrecopy),
        )?;
        Ok(())
    }

    async fn warm_precopy_export(
        &self,
        plan: &MigrationPlan,
        vm_id: &str,
        src: &dyn SourceWarm,
        snapshot: &str,
        dir: &Path,
        ws: &mut WarmRuntimeState,
    ) -> Result<(), RunnerError> {
        let lease = src.export_snapshot(vm_id, snapshot).await?;
        let guard = self.staging_guard();
        let mut staged: Vec<(usize, PathBuf, u64)> = Vec::new();
        for (idx, disk) in ws.disks.iter().enumerate() {
            let Some(desc) = lease_disk_for(&lease, &disk.device_key, idx) else {
                let _ = src
                    .abort(&lease, "Disk fehlt in ExportSnapshot-Lease")
                    .await;
                return Err(RunnerError::Provider(format!(
                    "ExportSnapshot-Lease enthaelt keine Disk fuer Device {}.",
                    disk.device_key
                )));
            };
            let res = stream_disk_to_staging(
                src,
                &lease,
                desc,
                dir,
                &format!("warm-precopy-{idx}"),
                plan.execution_settings.bandwidth_limit_mbps,
                Some(&guard),
                Duration::from_millis(250),
            )
            .await;
            match res {
                Ok(s) => staged.push((idx, s.final_path, s.bytes_written)),
                Err(e) => {
                    let _ = src.abort(&lease, &e.to_string()).await;
                    return Err(e);
                }
            }
        }
        src.finish(&lease).await?;
        for (idx, vmdk, bytes) in staged {
            let raw = PathBuf::from(&ws.disks[idx].raw_path);
            let root = self.config.staging_dir.clone();
            let vmdk_c = vmdk.clone();
            let raw_c = raw.clone();
            tokio::task::spawn_blocking(move || convert_vmdk_to_raw(&vmdk_c, &raw_c, &root))
                .await
                .map_err(|e| RunnerError::Internal(format!("Join-Fehler: {e}")))??;
            // RAW auf exakte Kapazitaet bringen (streamOptimized kann kuerzer enden).
            create_sparse_raw(&raw, ws.disks[idx].capacity_bytes)?;
            remove_quietly(&[vmdk]);
            ws.bytes_transferred += bytes;
            ws.rounds.push(WarmRoundReport {
                round: "precopy".into(),
                device_key: ws.disks[idx].device_key.clone(),
                changed_bytes: ws.disks[idx].capacity_bytes,
                transferred_bytes: bytes,
                method: "export_snapshot".into(),
            });
        }
        Ok(())
    }

    /// Basis ohne ExportSnapshot: belegte Bereiche (changeId `*`) aus der Flat-Datei per Range.
    async fn warm_precopy_ranges(
        &self,
        vm_id: &str,
        src: &dyn SourceWarm,
        snapshot: &str,
        base_disks: &[WarmDiskInfo],
        ws: &mut WarmRuntimeState,
    ) -> Result<(), RunnerError> {
        for idx in 0..ws.disks.len() {
            let disk = ws.disks[idx].clone();
            let info = base_disks
                .iter()
                .find(|d| d.device_key == disk.device_key)
                .ok_or_else(|| RunnerError::Provider("Basis-Disk nicht gefunden.".into()))?;
            let areas = allocated_areas(src, vm_id, snapshot, &disk).await?;
            let raw = PathBuf::from(&disk.raw_path);
            create_sparse_raw(&raw, disk.capacity_bytes)?;
            let transferred =
                range_patch_from_flat(src, vm_id, &info.file_name, &raw, &areas).await?;
            ws.bytes_transferred += transferred;
            ws.rounds.push(WarmRoundReport {
                round: "precopy".into(),
                device_key: disk.device_key.clone(),
                changed_bytes: total_extent_bytes(&areas),
                transferred_bytes: transferred,
                method: "cbt_range_download".into(),
            });
        }
        Ok(())
    }

    /// Pre-Copy ueber datastore-lokalen Clone der eingefrorenen Basis (belegte Bereiche).
    async fn warm_precopy_clone(
        &self,
        job_id: &str,
        vm_id: &str,
        src: &dyn SourceWarm,
        snapshot: &str,
        base_disks: &[WarmDiskInfo],
        ws: &mut WarmRuntimeState,
    ) -> Result<(), RunnerError> {
        for idx in 0..ws.disks.len() {
            let disk = ws.disks[idx].clone();
            let info = base_disks
                .iter()
                .find(|d| d.device_key == disk.device_key)
                .ok_or_else(|| RunnerError::Provider("Basis-Disk nicht gefunden.".into()))?;
            let areas = allocated_areas(src, vm_id, snapshot, &disk).await?;
            let raw = PathBuf::from(&disk.raw_path);
            create_sparse_raw(&raw, disk.capacity_bytes)?;
            let transferred = self
                .warm_clone_range(
                    job_id,
                    vm_id,
                    src,
                    snapshot,
                    idx,
                    &info.file_name,
                    &raw,
                    &areas,
                    "precopy",
                    ws,
                )
                .await?;
            ws.bytes_transferred += transferred;
            ws.rounds.push(WarmRoundReport {
                round: "precopy".into(),
                device_key: disk.device_key.clone(),
                changed_bytes: total_extent_bytes(&areas),
                transferred_bytes: transferred,
                method: "clone_range".into(),
            });
            self.save_warm_state(job_id, vm_id, ws)?;
        }
        Ok(())
    }

    /// `clone_range`: Thin-Clone der eingefrorenen Disk von `snapshot` im eigenen Ordner
    /// `[ds] zlm-warm-<job>/`, Range-GET nur der `areas` aus der Clone-Flat-Datei, danach
    /// Clone immer loeschen. Liefert die uebertragenen Bytes (= Summe der Bereiche).
    #[allow(clippy::too_many_arguments)]
    async fn warm_clone_range(
        &self,
        job_id: &str,
        vm_id: &str,
        src: &dyn SourceWarm,
        snapshot: &str,
        idx: usize,
        frozen_path: &str,
        raw: &Path,
        areas: &[ChangedArea],
        round: &str,
        ws: &mut WarmRuntimeState,
    ) -> Result<u64, RunnerError> {
        let (ds, _) = split_datastore_path(frozen_path).ok_or_else(|| {
            RunnerError::Provider(format!("Ungueltiger Disk-Pfad '{frozen_path}'."))
        })?;
        let disk = ws.disks[idx].clone();

        // Platzbedarf ~ belegte Groesse der Kette (Thin-Clone), plus 10 % und 64 MiB Reserve.
        let used = total_extent_bytes(&allocated_areas(src, vm_id, snapshot, &disk).await?);
        let required = used + used / 10 + 64 * 1024 * 1024;
        match src.datastore_free_space(vm_id, &ds).await {
            Ok(Some(free)) if free < required => {
                return Err(warm_err(
                    MIG_WARM_DATASTORE_SPACE_LOW,
                    format!(
                        "Datastore '{ds}' hat {free} Bytes frei, Clone-Pfad braucht ca. {required} Bytes."
                    ),
                ));
            }
            Ok(_) => {}
            Err(e) => tracing::warn!("freeSpace von Datastore '{ds}' nicht lesbar: {e}"),
        }

        let job_seg = crate::backup::sanitize_archive_segment(job_id)?;
        let round_seg = crate::backup::sanitize_archive_segment(round)?;
        let folder = format!("[{ds}] {WARM_SNAPSHOT_PREFIX}{job_seg}");
        let clone = format!("{folder}/disk{idx}-{round_seg}.vmdk");
        if !ws.clone_folders.contains(&folder) {
            ws.clone_folders.push(folder.clone());
        }
        ws.pending_clones.push(clone.clone());
        self.save_warm_state(job_id, vm_id, ws)?;

        src.make_datastore_directory(vm_id, &folder).await?;
        let copied = src
            .copy_virtual_disk_thin(
                vm_id,
                frozen_path,
                &clone,
                disk.capacity_bytes.div_ceil(1024),
            )
            .await;
        let result = match copied {
            Ok(()) => range_patch_from_flat(src, vm_id, &clone, raw, areas).await,
            Err(e) => Err(e),
        };
        // Clone immer loeschen, auch nach Fehlern (ein halb kopierter Clone belegt Platz).
        match src.delete_virtual_disk(vm_id, &clone).await {
            Ok(()) => ws.pending_clones.retain(|c| c != &clone),
            Err(e) => {
                tracing::warn!("Warm-Clone '{clone}' nicht geloescht: {e}");
                if copied_failed_before_create(&result) {
                    ws.pending_clones.retain(|c| c != &clone);
                }
            }
        }
        self.save_warm_state(job_id, vm_id, ws)?;
        result
    }

    /// Loescht verbliebene Clones und die eigenen `zlm-warm-<job>`-Ordner.
    async fn warm_cleanup_clones(
        &self,
        src: &dyn SourceWarm,
        job_id: &str,
        vm_id: &str,
        ws: &mut WarmRuntimeState,
    ) -> Result<(), RunnerError> {
        let mut first_err: Option<RunnerError> = None;
        for clone in ws.pending_clones.clone() {
            match src.delete_virtual_disk(vm_id, &clone).await {
                Ok(()) => ws.pending_clones.retain(|c| c != &clone),
                Err(e) if e.to_string().to_ascii_lowercase().contains("not found") => {
                    ws.pending_clones.retain(|c| c != &clone)
                }
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }
        if ws.pending_clones.is_empty() {
            for folder in ws.clone_folders.clone() {
                match src.delete_datastore_file(vm_id, &folder).await {
                    Ok(()) => ws.clone_folders.retain(|f| f != &folder),
                    Err(e) if e.to_string().to_ascii_lowercase().contains("not found") => {
                        ws.clone_folders.retain(|f| f != &folder)
                    }
                    Err(e) => {
                        first_err.get_or_insert(e);
                    }
                }
            }
        }
        self.save_warm_state(job_id, vm_id, ws)?;
        match first_err {
            Some(e) => Err(warm_err(
                MIG_WARM_CLONE_CLEANUP_FAILED,
                format!("Warm-Clone-Bereinigung unvollstaendig: {e}"),
            )),
            None => Ok(()),
        }
    }

    /// Eine Delta-Runde fuer alle Disks gegen `snapshot`; liefert die geaenderten Bytes.
    #[allow(clippy::too_many_arguments)]
    async fn warm_sync_round(
        &self,
        plan: &MigrationPlan,
        job_id: &str,
        vm_id: &str,
        src: &dyn SourceWarm,
        snapshot: &str,
        round: &str,
        dir: &Path,
        ws: &mut WarmRuntimeState,
    ) -> Result<u64, RunnerError> {
        let snap_disks = src.snapshot_disks(snapshot).await?;
        let mut changed_total = 0u64;
        for idx in 0..ws.disks.len() {
            let disk = ws.disks[idx].clone();
            let new = snap_disks
                .iter()
                .find(|d| d.device_key == disk.device_key)
                .ok_or_else(|| {
                    RunnerError::Provider(format!(
                        "Disk {} fehlt im Snapshot {snapshot}.",
                        disk.device_key
                    ))
                })?;
            let prev_cid = disk
                .last_change_id
                .clone()
                .filter(|c| is_valid_change_id(c))
                .ok_or_else(|| {
                    warm_err(
                        MIG_WARM_CBT_UNAVAILABLE,
                        format!(
                            "Keine gueltige vorherige changeId fuer Disk {}.",
                            disk.device_key
                        ),
                    )
                })?;
            let new_cid = new
                .change_id
                .clone()
                .filter(|c| is_valid_change_id(c))
                .ok_or_else(|| {
                    warm_err(
                        MIG_WARM_CBT_UNAVAILABLE,
                        format!("Snapshot {snapshot} liefert keine gueltige changeId."),
                    )
                })?;
            let areas = query_all_changes(
                src,
                vm_id,
                snapshot,
                &disk.device_key,
                &prev_cid,
                disk.capacity_bytes,
            )
            .await?;
            let areas = coalesce_extents(&clamp_extents(&areas, disk.capacity_bytes), 0);
            let changed = total_extent_bytes(&areas);
            changed_total += changed;
            let raw = PathBuf::from(&disk.raw_path);

            let (transferred, method) = if changed == 0 {
                (0, "none")
            } else {
                match self
                    .warm_patch_from_delta(
                        vm_id,
                        src,
                        &new.file_name,
                        disk.last_snapshot_file.as_deref().unwrap_or_default(),
                        &raw,
                        &areas,
                        dir,
                        &format!("{idx}-{round}"),
                    )
                    .await
                {
                    Ok(n) => (n, "delta_file"),
                    Err(e) => {
                        self.emit(
                            job_id,
                            Some(vm_id),
                            "info",
                            MIG_WARM_CLONE_RANGE,
                            &format!(
                                "Delta-Disk von Disk {} nicht lesbar ({e}); nutze datastore-lokalen Thin-Clone + HTTP-Range.",
                                disk.device_key
                            ),
                            None,
                        )?;
                        match self
                            .warm_clone_range(
                                job_id,
                                vm_id,
                                src,
                                snapshot,
                                idx,
                                &new.file_name,
                                &raw,
                                &areas,
                                round,
                                ws,
                            )
                            .await
                        {
                            Ok(n) => (n, "clone_range"),
                            Err(clone_err) => {
                                self.emit(
                                    job_id,
                                    Some(vm_id),
                                    "warn",
                                    MIG_WARM_DELTA_FALLBACK_FULL,
                                    &format!(
                                        "Clone-Pfad fuer Disk {} fehlgeschlagen ({clone_err}); Fallback: ExportSnapshot voll, nur CBT-Bereiche werden uebernommen (Transfer nicht reduziert).",
                                        disk.device_key
                                    ),
                                    None,
                                )?;
                                match self
                                    .warm_patch_from_export(
                                        plan, vm_id, src, snapshot, &disk, idx, &raw, &areas, dir,
                                        round,
                                    )
                                    .await
                                {
                                    Ok(n) => (n, "export_snapshot_fallback"),
                                    Err(_) => return Err(clone_err),
                                }
                            }
                        }
                    }
                }
            };
            ws.bytes_transferred += transferred;
            ws.rounds.push(WarmRoundReport {
                round: round.to_string(),
                device_key: disk.device_key.clone(),
                changed_bytes: changed,
                transferred_bytes: transferred,
                method: method.to_string(),
            });
            ws.disks[idx].last_change_id = Some(new_cid);
            ws.disks[idx].last_snapshot_file = Some(new.file_name.clone());
            self.save_warm_state(job_id, vm_id, ws)?;
        }
        self.emit(
            job_id,
            Some(vm_id),
            "info",
            MIG_WARM_ROUND_DONE,
            &format!(
                "Warm-Runde '{round}': {changed_total} Bytes geaendert, gesamt {} Bytes uebertragen.",
                ws.bytes_transferred
            ),
            None,
        )?;
        Ok(changed_total)
    }

    /// Laedt die eingefrorene Delta-Disk, baut die lokale Kette (Delta -> Flat -> Staging-RAW)
    /// und patcht die CBT-Bereiche. Liefert die heruntergeladenen Bytes.
    #[allow(clippy::too_many_arguments)]
    async fn warm_patch_from_delta(
        &self,
        vm_id: &str,
        src: &dyn SourceWarm,
        delta_path: &str,
        expected_parent: &str,
        raw: &Path,
        areas: &[ChangedArea],
        dir: &Path,
        tag: &str,
    ) -> Result<u64, RunnerError> {
        let tag = crate::backup::sanitize_archive_segment(tag)?;
        let (ds, rel) = split_datastore_path(delta_path).ok_or_else(|| {
            RunnerError::Provider(format!("Ungueltiger Delta-Pfad '{delta_path}'."))
        })?;
        let desc = stream_to_vec(
            src.open_datastore_file(vm_id, delta_path, None).await?,
            1024 * 1024,
        )
        .await?;
        let desc = String::from_utf8_lossy(&desc).into_owned();
        let parent_hint = descriptor_value(&desc, "parentFileNameHint").unwrap_or_default();
        if expected_parent.is_empty() || basename(&parent_hint) != basename(expected_parent) {
            return Err(warm_err(
                MIG_WARM_DELTA_CHAIN_MISMATCH,
                format!(
                    "Delta '{delta_path}' verweist auf Parent '{parent_hint}', erwartet '{}'.",
                    basename(expected_parent)
                ),
            ));
        }
        let extents = parse_descriptor_extents(&desc);
        let folder = rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        let mut local_names = Vec::new();
        let mut cleanup: Vec<PathBuf> = Vec::new();
        let mut downloaded = desc.len() as u64;
        for (k, e) in extents.iter().enumerate() {
            let f = e.file.clone().unwrap_or_default();
            if f.is_empty() || f.contains('/') || f.contains("..") {
                return Err(warm_err(
                    MIG_WARM_DELTA_CHAIN_MISMATCH,
                    format!("Unzulaessiger Delta-Extent '{f}'."),
                ));
            }
            let remote = if folder.is_empty() {
                format!("[{ds}] {f}")
            } else {
                format!("[{ds}] {folder}/{f}")
            };
            let local = format!("warm-{tag}-x{k}.vmdk");
            let local_path = dir.join(&local);
            cleanup.push(local_path.clone());
            match async {
                let stream = src.open_datastore_file(vm_id, &remote, None).await?;
                stream_to_file(stream, &local_path).await
            }
            .await
            {
                Ok(n) => downloaded += n,
                Err(err) => {
                    remove_quietly(&cleanup);
                    return Err(err);
                }
            }
            local_names.push(local);
        }
        let base_name = format!("warm-{tag}-base.vmdk");
        let delta_name = format!("warm-{tag}-delta.vmdk");
        let rewritten = match rewrite_delta_descriptor(&desc, &base_name, &local_names) {
            Ok(t) => t,
            Err(e) => {
                remove_quietly(&cleanup);
                return Err(e);
            }
        };
        let base_path = dir.join(&base_name);
        let delta_local = dir.join(&delta_name);
        cleanup.push(base_path.clone());
        cleanup.push(delta_local.clone());
        let raw_name = raw
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        let cap = std::fs::metadata(raw)?.len();
        let parent_cid = descriptor_value(&desc, "parentCID");
        if let Err(e) = write_flat_descriptor(&base_path, &raw_name, cap, parent_cid.as_deref())
            .and_then(|_| std::fs::write(&delta_local, rewritten).map_err(RunnerError::from))
        {
            remove_quietly(&cleanup);
            return Err(e);
        }

        let samples = self.warm_options().map(|o| o.verify_samples).unwrap_or(4);
        let (dl, raw_c, areas_c, dir_c) = (
            delta_local.clone(),
            raw.to_path_buf(),
            areas.to_vec(),
            dir.to_path_buf(),
        );
        let res = tokio::task::spawn_blocking(move || {
            patch_raw_from_vmdk_chain(&dl, &raw_c, &areas_c, &dir_c, samples)
        })
        .await
        .map_err(|e| RunnerError::Internal(format!("Join-Fehler: {e}")))?;
        remove_quietly(&cleanup);
        res?;
        Ok(downloaded)
    }

    /// Fallback: Snapshot voll exportieren und nur die CBT-Bereiche uebernehmen.
    #[allow(clippy::too_many_arguments)]
    async fn warm_patch_from_export(
        &self,
        plan: &MigrationPlan,
        vm_id: &str,
        src: &dyn SourceWarm,
        snapshot: &str,
        disk: &WarmDiskState,
        idx: usize,
        raw: &Path,
        areas: &[ChangedArea],
        dir: &Path,
        round: &str,
    ) -> Result<u64, RunnerError> {
        let lease = src.export_snapshot(vm_id, snapshot).await?;
        let Some(desc) = lease_disk_for(&lease, &disk.device_key, idx) else {
            let _ = src
                .abort(&lease, "Disk fehlt in ExportSnapshot-Lease")
                .await;
            return Err(RunnerError::Provider(format!(
                "ExportSnapshot-Lease ohne Disk {}.",
                disk.device_key
            )));
        };
        let guard = self.staging_guard();
        let stem = format!(
            "warm-full-{idx}-{}",
            crate::backup::sanitize_archive_segment(round)?
        );
        let staged = match stream_disk_to_staging(
            src,
            &lease,
            desc,
            dir,
            &stem,
            plan.execution_settings.bandwidth_limit_mbps,
            Some(&guard),
            Duration::from_millis(250),
        )
        .await
        {
            Ok(s) => s,
            Err(e) => {
                let _ = src.abort(&lease, &e.to_string()).await;
                return Err(e);
            }
        };
        src.finish(&lease).await?;
        let tmp_raw = dir.join(format!("{stem}.raw"));
        let samples = self.warm_options().map(|o| o.verify_samples).unwrap_or(4);
        let (vmdk, tmp_c, raw_c, areas_c, root) = (
            staged.final_path.clone(),
            tmp_raw.clone(),
            raw.to_path_buf(),
            areas.to_vec(),
            self.config.staging_dir.clone(),
        );
        let res = tokio::task::spawn_blocking(move || {
            convert_vmdk_to_raw(&vmdk, &tmp_c, &root)?;
            patch_raw_from_raw(&tmp_c, &raw_c, &areas_c, samples)
        })
        .await
        .map_err(|e| RunnerError::Internal(format!("Join-Fehler: {e}")))?;
        remove_quietly(&[staged.final_path.clone(), tmp_raw]);
        res?;
        Ok(staged.bytes_written)
    }

    fn staging_guard(&self) -> StoragePathGuard {
        StoragePathGuard::new(
            vec![self.config.staging_dir.to_string_lossy().to_string()],
            self.config.storage_denylist.clone(),
        )
    }
}

/// Ein fehlgeschlagener Copy-Task hat ggf. gar keinen Clone angelegt; dann gibt es nichts
/// fuer das Resume aufzuheben. Bei erfolgreichem Copy bleibt der Pfad persistiert.
fn copied_failed_before_create(result: &Result<u64, RunnerError>) -> bool {
    matches!(result, Err(e) if e.code() == crate::providers::vmware::cbt::MIG_WARM_TASK_FAILED)
}

/// Belegte Bereiche (changeId `*`) einer Disk im Snapshot, gekappt und verschmolzen.
async fn allocated_areas(
    src: &dyn SourceWarm,
    vm_id: &str,
    snapshot: &str,
    disk: &WarmDiskState,
) -> Result<Vec<ChangedArea>, RunnerError> {
    let areas = query_all_changes(
        src,
        vm_id,
        snapshot,
        &disk.device_key,
        "*",
        disk.capacity_bytes,
    )
    .await?;
    Ok(coalesce_extents(
        &clamp_extents(&areas, disk.capacity_bytes),
        0,
    ))
}

/// Laedt `areas` per HTTP-Range aus den FLAT/VMFS-Extents einer Datastore-Disk in die RAW.
async fn range_patch_from_flat(
    src: &dyn SourceWarm,
    vm_id: &str,
    disk_path: &str,
    raw: &Path,
    areas: &[ChangedArea],
) -> Result<u64, RunnerError> {
    let (ds, rel) = split_datastore_path(disk_path)
        .ok_or_else(|| RunnerError::Provider(format!("Ungueltiger Disk-Pfad '{disk_path}'.")))?;
    let desc = stream_to_vec(
        src.open_datastore_file(vm_id, disk_path, None).await?,
        1024 * 1024,
    )
    .await?;
    let desc = String::from_utf8_lossy(&desc).into_owned();
    let extents = parse_descriptor_extents(&desc);
    if extents.is_empty()
        || extents
            .iter()
            .any(|e| !(e.kind == "FLAT" || e.kind == "VMFS") || e.file.is_none())
    {
        return Err(warm_err(
            MIG_WARM_BASE_FALLBACK_RANGE,
            format!("'{disk_path}' ist keine Flat-Disk; Range-Download nicht moeglich."),
        ));
    }
    let folder = rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    // (virtueller Start, Laenge, Datastore-Pfad, Datei-Offset)
    let mut map: Vec<(u64, u64, String, u64)> = Vec::new();
    let mut vstart = 0u64;
    for e in &extents {
        let f = e.file.clone().unwrap_or_default();
        if f.contains('/') || f.contains("..") {
            return Err(warm_err(
                MIG_WARM_BASE_FALLBACK_RANGE,
                format!("Unzulaessiger Extent-Pfad '{f}'."),
            ));
        }
        let path = if folder.is_empty() {
            format!("[{ds}] {f}")
        } else {
            format!("[{ds}] {folder}/{f}")
        };
        map.push((vstart, e.sectors * 512, path, e.offset * 512));
        vstart += e.sectors * 512;
    }
    let mut transferred = 0u64;
    for area in split_area(areas, 16 * 1024 * 1024) {
        let mut pos = area.start;
        while pos < area.end() {
            let (ext_start, ext_len, path, file_off) = map
                .iter()
                .find(|(s, l, _, _)| pos >= *s && pos < s + l)
                .ok_or_else(|| {
                    RunnerError::Provider(format!("Offset {pos} ausserhalb der Extents."))
                })?;
            let len = (area.end() - pos).min(ext_start + ext_len - pos);
            let from = file_off + (pos - ext_start);
            let data = stream_to_vec(
                src.open_datastore_file(vm_id, path, Some((from, from + len - 1)))
                    .await?,
                len as usize,
            )
            .await?;
            if data.len() as u64 != len {
                return Err(RunnerError::Provider(format!(
                    "Range-Download lieferte {} statt {len} Bytes.",
                    data.len()
                )));
            }
            write_at(raw, pos, &data)?;
            transferred += len;
            pos += len;
        }
    }
    Ok(transferred)
}

fn all_change_ids_valid(disks: &[WarmDiskInfo]) -> bool {
    !disks.is_empty()
        && disks.iter().all(|d| {
            d.change_id
                .as_deref()
                .map(is_valid_change_id)
                .unwrap_or(false)
        })
}

fn split_area(areas: &[ChangedArea], max: u64) -> Vec<ChangedArea> {
    let mut out = Vec::new();
    for a in areas {
        let mut s = a.start;
        while s < a.end() {
            let l = (a.end() - s).min(max);
            out.push(ChangedArea {
                start: s,
                length: l,
            });
            s += l;
        }
    }
    out
}

/// Fragt `QueryChangedDiskAreas` so lange ab, bis die gesamte Kapazitaet abgedeckt ist.
pub async fn query_all_changes(
    src: &dyn SourceWarm,
    vm_id: &str,
    snapshot: &str,
    device_key: &str,
    change_id: &str,
    capacity: u64,
) -> Result<Vec<ChangedArea>, RunnerError> {
    let mut offset = 0u64;
    let mut out = Vec::new();
    let mut calls = 0u32;
    while offset < capacity {
        let info = src
            .query_changed_disk_areas(vm_id, snapshot, device_key, offset, change_id)
            .await
            .map_err(|e| {
                warm_err(
                    MIG_WARM_CBT_UNAVAILABLE,
                    format!("QueryChangedDiskAreas (Disk {device_key}, Offset {offset}) fehlgeschlagen: {e}"),
                )
            })?;
        out.extend(info.changed_areas.iter().copied());
        let next = info.start_offset.saturating_add(info.length);
        if next <= offset {
            break;
        }
        offset = next;
        calls += 1;
        if calls > 1_000_000 {
            return Err(warm_err(
                MIG_WARM_CBT_UNAVAILABLE,
                "QueryChangedDiskAreas terminiert nicht.",
            ));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_snapshot_matching_is_strict() {
        let job = "job_abc";
        assert!(is_own_snapshot_name(&snapshot_name("base", job), job));
        assert!(!is_own_snapshot_name("nightly", job));
        assert!(!is_own_snapshot_name("zlm-warm-base-job_other", job));
    }

    #[test]
    fn basename_handles_datastore_and_vmfs_paths() {
        assert_eq!(basename("[ds1] vm/vm-000001.vmdk"), "vm-000001.vmdk");
        assert_eq!(basename("/vmfs/volumes/abc/vm/vm.vmdk"), "vm.vmdk");
        assert_eq!(basename("vm.vmdk"), "vm.vmdk");
    }

    #[test]
    fn split_area_respects_max() {
        let got = split_area(
            &[ChangedArea {
                start: 0,
                length: 10,
            }],
            4,
        );
        assert_eq!(got.len(), 3);
        assert_eq!(got[2].length, 2);
    }

    #[test]
    fn warm_only_for_vmware() {
        assert!(source_supports_warm(SourceProviderType::VmwareEsxi));
        assert!(source_supports_warm(SourceProviderType::VmwareVcenter));
        assert!(!source_supports_warm(SourceProviderType::RvtoolsImport));
    }
}
