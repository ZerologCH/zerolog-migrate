//! Zweiphasige Windows-VirtIO-Treiberaktivierung (`virtio_preinstalled_drivers`).
//!
//! Ausgangslage (Live-Lab, Windows Server 2022 von VMware): die VirtIO-Treiber liegen per
//! `pnputil /add-driver ... /install` im Driver Store, aber ohne VirtIO-Geraet existiert kein
//! `Services\vioscsi`-Schluessel. Ein direkter Boot von virtio-scsi endet daher mit
//! INACCESSIBLE_BOOT_DEVICE. Der dokumentierte Proxmox-Weg:
//!
//! 1. Boot-Disk an `sataX`, temporaere Dummy-Disk an `scsiN` (virtio-scsi-single), VirtIO-NICs
//!    (isoliert/`link_down=1`), `agent: 1`.
//! 2. Isoliert starten, bis Windows `vioscsi`/`netkvm` per PnP gebunden hat (Guest-Agent-Ping
//!    plus Wartezeit, ohne Agent zeitbasiert).
//! 3. ACPI-Shutdown ohne Hard-Stop.
//! 4. Boot-Disk `sataX` -> `scsiX`, Dummy-Disk entfernen, Boot-Reihenfolge `scsiX`.
//!
//! Jede Phase wird ueber `persist` in den Job-Details abgelegt; ein erneuter Aufruf mit dem
//! gespeicherten Zustand setzt nach der letzten abgeschlossenen Phase fort.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use chrono::Utc;
use migrate_core::models::VirtioActivationSettings;
use serde::{Deserialize, Serialize};

use crate::error::{
    RunnerError, MIG_TGT_ISOLATION_UNVERIFIED, MIG_WIN_VIRTIO_ACTIVATION_DUMMY_MISMATCH,
    MIG_WIN_VIRTIO_ACTIVATION_RECONFIG_FAILED, MIG_WIN_VIRTIO_ACTIVATION_SHUTDOWN_TIMEOUT,
};
use crate::providers::traits::{
    pve_volume_id, TargetProvisioning, TargetVmRunState, VmConfigPatch,
};

/// Groesse der temporaeren Dummy-Disk.
pub const ACTIVATION_DUMMY_DISK_GIB: u32 = 1;

/// Fortschritt der Aktivierung; die Reihenfolge der Varianten ist die Ablaufreihenfolge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VirtioActivationPhase {
    /// VM mit SATA-Boot-Disk und Dummy-Disk angelegt.
    Prepared,
    /// Isolierter Aktivierungsstart ausgefuehrt.
    Booted,
    /// Agent + Wartezeit oder zeitbasierter Fallback abgewartet.
    DriversSettled,
    ShutdownRequested,
    Stopped,
    DisksMoved,
    DummyRemoved,
    Completed,
}

impl VirtioActivationPhase {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Booted => "booted",
            Self::DriversSettled => "drivers_settled",
            Self::ShutdownRequested => "shutdown_requested",
            Self::Stopped => "stopped",
            Self::DisksMoved => "disks_moved",
            Self::DummyRemoved => "dummy_removed",
            Self::Completed => "completed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskSlotMove {
    pub from_dev: String,
    pub to_dev: String,
    /// Wird aus der VM-Konfiguration aufgeloest, falls beim Anlegen noch unbekannt.
    pub volume_id: Option<String>,
}

/// Persistierter Zustand in `VmRuntimeDetails::virtio_activation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtioActivationState {
    pub phase: VirtioActivationPhase,
    pub dummy_dev: String,
    /// Volume-ID der selbst angelegten Dummy-Disk; nur dieses Volume wird je geloescht.
    pub dummy_volume_id: Option<String>,
    #[serde(default)]
    pub dummy_removed: bool,
    pub moves: Vec<DiskSlotMove>,
    pub final_boot_order: String,
    /// `Some(true)`: Agent hat geantwortet; `Some(false)`: zeitbasiert abgewartet.
    #[serde(default)]
    pub agent_answered: Option<bool>,
    #[serde(default)]
    pub time_based: bool,
    #[serde(default)]
    pub upids: Vec<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

impl VirtioActivationState {
    pub fn new(dummy_dev: String, moves: Vec<DiskSlotMove>, final_boot_order: String) -> Self {
        Self {
            phase: VirtioActivationPhase::Prepared,
            dummy_dev,
            dummy_volume_id: None,
            dummy_removed: false,
            moves,
            final_boot_order,
            agent_answered: None,
            time_based: false,
            upids: Vec::new(),
            updated_at: None,
        }
    }
}

/// Ziel-VM und Einstellungen eines Aktivierungslaufs.
pub struct VirtioActivationParams<'a> {
    pub node: &'a str,
    pub vmid: u32,
    /// Dediziertes isoliertes Testnetz; ohne Testnetz muessen alle NICs `link_down=1` haben.
    pub isolated_bridge: Option<&'a str>,
    pub settings: &'a VirtioActivationSettings,
}

pub type PersistFn<'a> = dyn FnMut(&VirtioActivationState) -> Result<(), RunnerError> + Send + 'a;

/// Fuehrt die Aktivierung ab `state.phase` bis `Completed` aus.
pub async fn run_virtio_activation(
    prov: &dyn TargetProvisioning,
    p: &VirtioActivationParams<'_>,
    state: &mut VirtioActivationState,
    persist: &mut PersistFn<'_>,
) -> Result<(), RunnerError> {
    let node = p.node;
    let vmid = p.vmid;
    let settings = p.settings;

    // Volumes aufloesen (Dummy + Boot-Disk) solange die Disks noch an den Phase-1-Slots haengen.
    if state.phase < VirtioActivationPhase::DisksMoved
        && (state.dummy_volume_id.is_none() || state.moves.iter().any(|m| m.volume_id.is_none()))
    {
        let cfg = prov.vm_config(node, vmid).await?;
        resolve_volumes(&cfg, vmid, state)?;
        save(state, persist)?;
    }

    if state.phase < VirtioActivationPhase::DriversSettled {
        if state.phase < VirtioActivationPhase::Booted {
            let cfg = prov.vm_config(node, vmid).await?;
            verify_isolation(&cfg, vmid, p.isolated_bridge)?;
            if prov.vm_run_state(node, vmid).await? != TargetVmRunState::Running {
                let upid = prov.boot(node, vmid).await?;
                state.upids.push(upid);
            }
            state.phase = VirtioActivationPhase::Booted;
            save(state, persist)?;
        }

        let answered = wait_for_drivers(prov, node, vmid, settings).await;
        state.agent_answered = Some(answered);
        state.time_based = !answered;
        state.phase = VirtioActivationPhase::DriversSettled;
        save(state, persist)?;
    }

    if state.phase < VirtioActivationPhase::Stopped {
        if prov.vm_run_state(node, vmid).await? != TargetVmRunState::Stopped {
            if state.phase < VirtioActivationPhase::ShutdownRequested {
                let upid = prov
                    .shutdown(node, vmid, settings.shutdown_timeout_seconds.max(1))
                    .await?;
                state.upids.push(upid);
                state.phase = VirtioActivationPhase::ShutdownRequested;
                save(state, persist)?;
            }
            wait_until_stopped(prov, node, vmid, settings).await?;
        }
        state.phase = VirtioActivationPhase::Stopped;
        save(state, persist)?;
    }

    if state.phase < VirtioActivationPhase::DisksMoved {
        for mv in &state.moves {
            let volume_id = mv.volume_id.as_deref().ok_or_else(|| {
                reconfig_failed(format!(
                    "Volume fuer '{}' von VM {vmid} ist unbekannt.",
                    mv.from_dev
                ))
            })?;
            prov.move_disk_slot(node, vmid, &mv.from_dev, &mv.to_dev, volume_id)
                .await?;
        }
        state.phase = VirtioActivationPhase::DisksMoved;
        save(state, persist)?;
    }

    if state.phase < VirtioActivationPhase::DummyRemoved {
        let volume_id = state.dummy_volume_id.clone().ok_or_else(|| {
            dummy_mismatch(format!(
                "Volume-ID der Dummy-Disk '{}' von VM {vmid} ist unbekannt; nichts geloescht.",
                state.dummy_dev
            ))
        })?;
        prov.remove_activation_dummy_disk(node, vmid, &state.dummy_dev, &volume_id)
            .await?;
        state.dummy_removed = true;
        state.phase = VirtioActivationPhase::DummyRemoved;
        save(state, persist)?;
    }

    if state.phase < VirtioActivationPhase::Completed {
        let upid = prov
            .apply_config(
                node,
                vmid,
                &VmConfigPatch {
                    nics: Vec::new(),
                    boot_order: Some(state.final_boot_order.clone()),
                    onboot: None,
                },
            )
            .await?;
        state.upids.push(upid);
        let cfg = prov.vm_config(node, vmid).await?;
        if let Some(boot) = cfg.get("boot") {
            if let Some(order) = boot.strip_prefix("order=") {
                if order.split(';').next() != Some(state.final_boot_order.as_str()) {
                    return Err(reconfig_failed(format!(
                        "Boot-Reihenfolge von VM {vmid} ist '{boot}' statt 'order={}'.",
                        state.final_boot_order
                    )));
                }
            }
        }
        state.phase = VirtioActivationPhase::Completed;
        save(state, persist)?;
    }
    Ok(())
}

fn save(state: &mut VirtioActivationState, persist: &mut PersistFn<'_>) -> Result<(), RunnerError> {
    state.updated_at = Some(Utc::now().to_rfc3339());
    persist(state)
}

fn resolve_volumes(
    cfg: &BTreeMap<String, String>,
    vmid: u32,
    state: &mut VirtioActivationState,
) -> Result<(), RunnerError> {
    if state.dummy_volume_id.is_none() {
        let v = cfg.get(&state.dummy_dev).ok_or_else(|| {
            dummy_mismatch(format!(
                "Dummy-Disk '{}' fehlt in der Konfiguration von VM {vmid}.",
                state.dummy_dev
            ))
        })?;
        state.dummy_volume_id = Some(pve_volume_id(v).to_string());
    }
    for mv in &mut state.moves {
        if mv.volume_id.is_none() {
            let v = cfg.get(&mv.from_dev).ok_or_else(|| {
                reconfig_failed(format!(
                    "Boot-Disk '{}' fehlt in der Konfiguration von VM {vmid}.",
                    mv.from_dev
                ))
            })?;
            mv.volume_id = Some(pve_volume_id(v).to_string());
        }
    }
    Ok(())
}

/// Aktivierungsstart nur mit nachweisbarer Isolation: jede NIC haengt am isolierten Testnetz
/// oder ist mit `link_down=1` getrennt.
fn verify_isolation(
    cfg: &BTreeMap<String, String>,
    vmid: u32,
    isolated_bridge: Option<&str>,
) -> Result<(), RunnerError> {
    let exposed: Vec<&String> = cfg
        .iter()
        .filter(|(k, _)| k.starts_with("net") && k[3..].chars().all(|c| c.is_ascii_digit()))
        .filter(|(_, v)| {
            let parts: Vec<&str> = v.split(',').map(str::trim).collect();
            let link_down = parts.contains(&"link_down=1");
            let on_isolated =
                isolated_bridge.is_some_and(|b| parts.iter().any(|p| *p == format!("bridge={b}")));
            !(link_down || on_isolated)
        })
        .map(|(k, _)| k)
        .collect();
    if exposed.is_empty() {
        return Ok(());
    }
    Err(RunnerError::coded(
        MIG_TGT_ISOLATION_UNVERIFIED,
        format!(
            "Aktivierungsstart von VM {vmid} abgebrochen: NIC(s) {exposed:?} sind weder getrennt (link_down=1) noch am isolierten Testnetz."
        ),
        Some("Ziel-NICs vor dem Aktivierungsstart trennen oder isolated_test_bridge setzen.".into()),
        StatusCode::PRECONDITION_FAILED,
    ))
}

/// Liefert `true`, wenn der Guest Agent geantwortet hat (danach Settle-Zeit), sonst `false`
/// nach Polling-Fenster plus festem Fallback.
async fn wait_for_drivers(
    prov: &dyn TargetProvisioning,
    node: &str,
    vmid: u32,
    s: &VirtioActivationSettings,
) -> bool {
    let poll = Duration::from_millis(s.poll_interval_ms.max(1));
    let deadline = Instant::now() + Duration::from_secs(s.activation_timeout_seconds);
    let mut answered = false;
    if s.activation_timeout_seconds > 0 {
        loop {
            match prov.agent_ping(node, vmid).await {
                Ok(true) => {
                    answered = true;
                    break;
                }
                Ok(false) => {}
                Err(e) => {
                    // Rechte-/Verbindungsfehler: weiter abwarten, Aktivierung wird zeitbasiert.
                    tracing::warn!(vmid, "Guest-Agent-Ping fehlgeschlagen: {e}");
                }
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            tokio::time::sleep(poll.min(deadline - now)).await;
        }
    }
    let wait = if answered {
        s.activation_settle_seconds
    } else {
        s.activation_fallback_seconds
    };
    tokio::time::sleep(Duration::from_secs(wait)).await;
    answered
}

/// Wartet nach dem Shutdown-Request, bis die VM gestoppt ist. Niemals Hard-Stop.
async fn wait_until_stopped(
    prov: &dyn TargetProvisioning,
    node: &str,
    vmid: u32,
    s: &VirtioActivationSettings,
) -> Result<(), RunnerError> {
    let poll = Duration::from_millis(s.poll_interval_ms.max(1));
    let timeout = s.shutdown_timeout_seconds.max(1);
    let deadline = Instant::now() + Duration::from_secs(timeout);
    loop {
        if prov.vm_run_state(node, vmid).await? == TargetVmRunState::Stopped {
            return Ok(());
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(RunnerError::coded(
                MIG_WIN_VIRTIO_ACTIVATION_SHUTDOWN_TIMEOUT,
                format!(
                    "Ziel-VM {vmid} hat den ACPI-Shutdown der VirtIO-Aktivierung nicht innerhalb von {timeout} s abgeschlossen; kein Hard-Stop ausgefuehrt."
                ),
                Some("Konsole der Ziel-VM pruefen (Windows-Update, Anmeldedialog, Bluescreen). VM manuell sauber herunterfahren und Job zurueckrollen oder shutdown_timeout_seconds erhoehen.".into()),
                StatusCode::GATEWAY_TIMEOUT,
            ));
        }
        tokio::time::sleep(poll.min(deadline - now)).await;
    }
}

fn reconfig_failed(msg: String) -> RunnerError {
    RunnerError::coded(
        MIG_WIN_VIRTIO_ACTIVATION_RECONFIG_FAILED,
        msg,
        Some("VM-Konfiguration pruefen (qm config) und Boot-Disk manuell an den geplanten scsi-Slot haengen.".into()),
        StatusCode::CONFLICT,
    )
}

fn dummy_mismatch(msg: String) -> RunnerError {
    RunnerError::coded(
        MIG_WIN_VIRTIO_ACTIVATION_DUMMY_MISMATCH,
        msg,
        Some(
            "Dummy-Disk manuell pruefen; es wird nur das selbst angelegte Volume entfernt.".into(),
        ),
        StatusCode::CONFLICT,
    )
}
