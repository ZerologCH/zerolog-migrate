//! Warm-Migration (M5): CBT-, Snapshot- und Delta-Schnittstelle der Quelle.
//!
//! Bewusst als eigener Trait neben den 7 Basis-Traits (ADR-0001), damit Cold-Provider
//! unveraendert bleiben. Der Trait erbt `SourceExport`, weil der Voll-Pre-Copy ueber
//! `ExportSnapshot` denselben HttpNfcLease-Streamingpfad nutzt wie der Cold-Export.
//!
//! BEWUSST KEIN Loeschen von Fremd-Snapshots: `remove_snapshot` wird vom Orchestrator nur
//! mit selbst erzeugten und im State persistierten Snapshot-MoRefs aufgerufen.

use async_trait::async_trait;
use migrate_core::models::PowerState;
use serde::{Deserialize, Serialize};

use crate::error::RunnerError;
use crate::providers::traits::{DiskByteStream, ExportLease, SourceExport};

/// Ein Byte-Bereich auf einer virtuellen Disk (CBT `DiskChangeExtent`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ChangedArea {
    pub start: u64,
    pub length: u64,
}

impl ChangedArea {
    pub fn end(&self) -> u64 {
        self.start.saturating_add(self.length)
    }
}

/// Antwort von `QueryChangedDiskAreas` (`DiskChangeInfo`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskChangeInfo {
    /// Beginn des von dieser Antwort abgedeckten Bereichs.
    pub start_offset: u64,
    /// Laenge des abgedeckten Bereichs (kann kleiner als die Disk sein -> erneut abfragen).
    pub length: u64,
    pub changed_areas: Vec<ChangedArea>,
}

/// Disk-Sicht aus `config.hardware.device` (VM oder Snapshot).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarmDiskInfo {
    pub device_key: String,
    /// Datastore-Pfad, z.B. `[datastore1] vm/vm-000001.vmdk`.
    pub file_name: String,
    /// `backing.changeId` (leer/None, wenn CBT fuer diese Disk noch nicht aktiv ist).
    pub change_id: Option<String>,
    pub capacity_bytes: u64,
    /// xsi:type des Backings, z.B. `VirtualDiskFlatVer2BackingInfo`.
    pub backing_type: String,
    pub disk_mode: Option<String>,
    pub is_rdm: bool,
}

impl WarmDiskInfo {
    /// `independent_persistent`/`independent_nonpersistent` werden von Snapshots nicht erfasst.
    pub fn is_independent(&self) -> bool {
        self.disk_mode
            .as_deref()
            .map(|m| m.to_ascii_lowercase().starts_with("independent"))
            .unwrap_or(false)
    }
}

/// Snapshot aus dem `snapshot.rootSnapshotList`-Baum.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRef {
    pub moref: String,
    pub name: String,
}

/// Warm-relevanter Live-Zustand einer Quell-VM.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WarmVmState {
    pub api_version: Option<String>,
    pub is_vcenter: bool,
    pub change_tracking_enabled: Option<bool>,
    pub power_state: PowerState,
    pub snapshots: Vec<SnapshotRef>,
    pub disks: Vec<WarmDiskInfo>,
}

/// Quellseitige Warm-Operationen (vSphere SOAP + HTTP, ohne VDDK).
#[async_trait]
pub trait SourceWarm: SourceExport {
    /// Read-only: CBT-Flag, Snapshots, Disks, API-Version.
    async fn warm_vm_state(&self, vm_stable_id: &str) -> Result<WarmVmState, RunnerError>;
    /// `ReconfigVM_Task` mit `changeTrackingEnabled` (wartet auf den Task).
    async fn set_change_tracking(
        &self,
        vm_stable_id: &str,
        enabled: bool,
    ) -> Result<(), RunnerError>;
    /// `CreateSnapshot_Task(memory=false, quiesce=false)`; liefert den Snapshot-MoRef.
    async fn create_snapshot(
        &self,
        vm_stable_id: &str,
        name: &str,
        description: &str,
    ) -> Result<String, RunnerError>;
    /// Disks aus `config.hardware.device` des Snapshots (eingefrorene Datei + changeId).
    async fn snapshot_disks(&self, snapshot_moref: &str) -> Result<Vec<WarmDiskInfo>, RunnerError>;
    /// `QueryChangedDiskAreas(vm, snapshot, deviceKey, startOffset, changeId)`.
    async fn query_changed_disk_areas(
        &self,
        vm_stable_id: &str,
        snapshot_moref: &str,
        device_key: &str,
        start_offset: u64,
        change_id: &str,
    ) -> Result<DiskChangeInfo, RunnerError>;
    /// `VirtualMachineSnapshot.ExportSnapshot` -> bereite HttpNfcLease.
    async fn export_snapshot(
        &self,
        vm_stable_id: &str,
        snapshot_moref: &str,
    ) -> Result<ExportLease, RunnerError>;
    /// HTTP-GET auf `/folder/<pfad>?dcPath=..&dsName=..`, optional mit `Range` (inklusive Ende).
    async fn open_datastore_file(
        &self,
        vm_stable_id: &str,
        datastore_path: &str,
        range: Option<(u64, u64)>,
    ) -> Result<DiskByteStream, RunnerError>;
    /// `RemoveSnapshot_Task(removeChildren=false, consolidate)`.
    async fn remove_snapshot(
        &self,
        snapshot_moref: &str,
        consolidate: bool,
    ) -> Result<(), RunnerError>;
    /// `RemoveAllSnapshots_Task` (nur erlaubt, wenn ausschliesslich eigene Snapshots existieren).
    async fn remove_all_snapshots(&self, vm_stable_id: &str) -> Result<(), RunnerError>;

    // ------------------------------------------------------------------------
    // Standalone-ESXi-Datenpfad (`clone_range`): ExportSnapshot ist dort NotSupported und
    // eingefrorene Snapshot-Disks sind gesperrt. Ein datastore-lokaler Thin-Clone der
    // eingefrorenen Kette ist dagegen per `/folder` + Range lesbar.
    // ------------------------------------------------------------------------

    /// `FileManager.MakeDirectory` (bereits vorhandene Ordner sind kein Fehler).
    async fn make_datastore_directory(
        &self,
        _vm_stable_id: &str,
        _datastore_path: &str,
    ) -> Result<(), RunnerError> {
        Err(clone_unsupported())
    }
    /// `VirtualDiskManager.CopyVirtualDisk_Task` als Thin-Disk (wartet auf den Task).
    async fn copy_virtual_disk_thin(
        &self,
        _vm_stable_id: &str,
        _source_path: &str,
        _dest_path: &str,
        _capacity_kb: u64,
    ) -> Result<(), RunnerError> {
        Err(clone_unsupported())
    }
    /// `VirtualDiskManager.DeleteVirtualDisk_Task` (nur fuer eigene Clones).
    async fn delete_virtual_disk(
        &self,
        _vm_stable_id: &str,
        _disk_path: &str,
    ) -> Result<(), RunnerError> {
        Err(clone_unsupported())
    }
    /// `FileManager.DeleteDatastoreFile_Task` (nur fuer den eigenen `zlm-warm-<job>`-Ordner).
    async fn delete_datastore_file(
        &self,
        _vm_stable_id: &str,
        _datastore_path: &str,
    ) -> Result<(), RunnerError> {
        Err(clone_unsupported())
    }
    /// `summary.freeSpace` des Datastores mit diesem Namen (None = unbekannt).
    async fn datastore_free_space(
        &self,
        _vm_stable_id: &str,
        _datastore_name: &str,
    ) -> Result<Option<u64>, RunnerError> {
        Ok(None)
    }
}

fn clone_unsupported() -> RunnerError {
    RunnerError::Provider("Quelle unterstuetzt keinen datastore-lokalen Disk-Clone.".to_string())
}
