//! Cutover-/Wellenplanung.
//!
//! Schaetzt je Welle (= `migration_groups`) die Downtime fuer Cold und Warm. Innerhalb
//! einer Welle laufen `parallel_streams` Streams; die VMs werden per LPT-Heuristik
//! (Longest Processing Time first) auf den am wenigsten belasteten Stream gelegt.
//! Alle Rechnungen sind ganzzahlig (aufgerundet) und damit deterministisch.

use std::collections::BTreeMap;

use super::{CutoverPlan, CutoverPlanningSettings, VmCutoverEstimate, WaveEstimate};
use crate::diagnostics::{
    self, MIG_CUTOVER_CBT_ENABLE, MIG_CUTOVER_NO_DISK_SIZE, MIG_CUTOVER_UNGROUPED,
    MIG_CUTOVER_WAVE_OVER_WINDOW,
};
use crate::models::{Diagnostic, ExecutionMode, MigrationPlan, SourceProviderType, VmPlan};

const UNGROUPED_ID: &str = "ungrouped";

fn ceil_div(a: u128, b: u128) -> u64 {
    let b = b.max(1);
    a.div_ceil(b).min(u64::MAX as u128) as u64
}

/// Bytes pro Sekunde und Stream (Nennbandbreite x Effizienz / Streams).
pub(crate) fn stream_rate_bytes_per_sec(s: &CutoverPlanningSettings) -> u64 {
    let r = s.bandwidth_mbps as u128 * 1_000_000 / 8 * s.efficiency_percent as u128
        / 100
        / s.parallel_streams.max(1) as u128;
    r.max(1).min(u64::MAX as u128) as u64
}

/// Importrate Runner -> PVE in Bytes pro Sekunde.
pub(crate) fn import_rate_bytes_per_sec(s: &CutoverPlanningSettings) -> u64 {
    let r = s.target_import_mbps as u128 * 1_000_000 / 8;
    r.max(1).min(u64::MAX as u128) as u64
}

fn disk_bytes(vm: &VmPlan) -> u64 {
    vm.disks
        .iter()
        .map(|d| d.effective_virtual_size_bytes().unwrap_or(0))
        .fold(0u64, |a, b| a.saturating_add(b))
}

/// LPT: gibt je Item `(stream, start_offset)` und das Makespan zurueck. `items` =
/// `(sortier-id, dauer)`; Reihenfolge der Ergebnisse folgt der Eingabe.
fn lpt(items: &[(String, u64)], streams: usize) -> (Vec<(u32, u64)>, u64) {
    let streams = streams.max(1);
    let mut order: Vec<usize> = (0..items.len()).collect();
    order.sort_by(|&a, &b| {
        items[b]
            .1
            .cmp(&items[a].1)
            .then_with(|| items[a].0.cmp(&items[b].0))
    });
    let mut load = vec![0u64; streams];
    let mut out = vec![(0u32, 0u64); items.len()];
    for i in order {
        let (s, _) = load
            .iter()
            .enumerate()
            .min_by_key(|&(idx, l)| (*l, idx))
            .map(|(idx, l)| (idx, *l))
            .unwrap_or((0, 0));
        out[i] = (s as u32, load[s]);
        load[s] = load[s].saturating_add(items[i].1);
    }
    let makespan = load.iter().copied().max().unwrap_or(0);
    (out, makespan)
}

/// Schaetzt Cold-/Warm-Downtime pro Welle und den Gesamt-Cutover-Zeitplan.
pub fn plan_cutover(plan: &MigrationPlan) -> CutoverPlan {
    let settings = plan.cutover_planning.clone().unwrap_or_default();
    let rate = stream_rate_bytes_per_sec(&settings);
    let import_rate = import_rate_bytes_per_sec(&settings);
    let boot = settings.boot_overhead_minutes as u64 * 60;
    let streams = settings.parallel_streams.max(1) as usize;
    let window = settings.max_wave_downtime_minutes as u64 * 60;
    let source_can_warm = !matches!(plan.source.provider_type, SourceProviderType::VmxImport);

    let mut diags: Vec<Diagnostic> = Vec::new();

    // Wellen = Gruppen nach order, dann group_id.
    let mut groups: Vec<&crate::models::MigrationGroup> = plan.migration_groups.iter().collect();
    groups.sort_by(|a, b| {
        a.order
            .cmp(&b.order)
            .then_with(|| a.group_id.cmp(&b.group_id))
    });
    groups.dedup_by(|a, b| a.group_id == b.group_id);

    let mut by_group: BTreeMap<String, Vec<&VmPlan>> = BTreeMap::new();
    let mut ungrouped: Vec<&VmPlan> = Vec::new();
    for vm in plan.vms.iter().filter(|v| v.selected) {
        match vm.target_config.migration_group_id.as_deref() {
            Some(g) if groups.iter().any(|x| x.group_id == g) => {
                by_group.entry(g.to_string()).or_default().push(vm);
            }
            _ => ungrouped.push(vm),
        }
    }

    let mut wave_inputs: Vec<(String, String, u32, Vec<&VmPlan>)> = groups
        .iter()
        .map(|g| {
            (
                g.group_id.clone(),
                g.name.clone(),
                g.order,
                by_group.remove(&g.group_id).unwrap_or_default(),
            )
        })
        .collect();
    if !ungrouped.is_empty() {
        let next_order = groups.iter().map(|g| g.order).max().map_or(0, |m| m + 1);
        if !groups.is_empty() {
            diags.push(diagnostics::info(
                MIG_CUTOVER_UNGROUPED,
                plan.plan_id.clone(),
                "plan",
                format!(
                    "{} VMs gehoeren keiner Migrationsgruppe an und bilden die letzte Welle 'ungrouped'.",
                    ungrouped.len()
                ),
                "Die VMs haben keine oder eine unbekannte 'migration_group_id'.",
                "VMs einer Welle zuordnen, um die Reihenfolge selbst zu steuern.",
            ));
        }
        wave_inputs.push((
            UNGROUPED_ID.to_string(),
            "Ohne Gruppe".to_string(),
            next_order,
            ungrouped,
        ));
    }

    let mut waves: Vec<WaveEstimate> = Vec::new();
    let mut offset = 0u64;
    let mut total_cold = 0u64;
    let mut total_warm = 0u64;
    let mut unknown_cbt = 0usize;
    let mut no_disk: Vec<String> = Vec::new();

    for (group_id, name, order, mut vms) in wave_inputs {
        vms.sort_by(|a, b| a.stable_id.cmp(&b.stable_id));

        struct Row {
            id: String,
            name: String,
            bytes: u64,
            capable: bool,
            cold: u64,
            precopy: u64,
            delta: u64,
            warm: u64,
        }
        let mut rows: Vec<Row> = Vec::new();
        for vm in &vms {
            let bytes = disk_bytes(vm);
            if bytes == 0 {
                no_disk.push(vm.name.clone());
            }
            let capable = vm.change_tracking_enabled != Some(false) && source_can_warm;
            if capable && vm.change_tracking_enabled.is_none() {
                unknown_cbt += 1;
            }
            let transfer = ceil_div(bytes as u128, rate as u128);
            let import = ceil_div(bytes as u128, import_rate as u128);
            let cold = transfer.saturating_add(import).saturating_add(boot);
            let (precopy, delta, warm) = if capable {
                let delta = (bytes as u128
                    * settings.change_rate_percent_per_day as u128
                    * settings.warm_sync_interval_minutes as u128
                    / (100 * 1440))
                    .min(u64::MAX as u128) as u64;
                let w = ceil_div(delta as u128, rate as u128)
                    .saturating_add(import)
                    .saturating_add(boot);
                (transfer, delta, w)
            } else {
                (0, 0, cold)
            };
            rows.push(Row {
                id: vm.stable_id.clone(),
                name: vm.name.clone(),
                bytes,
                capable,
                cold,
                precopy,
                delta,
                warm,
            });
        }

        let cold_items: Vec<(String, u64)> = rows.iter().map(|r| (r.id.clone(), r.cold)).collect();
        let warm_items: Vec<(String, u64)> = rows.iter().map(|r| (r.id.clone(), r.warm)).collect();
        let pre_items: Vec<(String, u64)> =
            rows.iter().map(|r| (r.id.clone(), r.precopy)).collect();
        let (cold_sched, cold_dt) = lpt(&cold_items, streams);
        let (_, warm_dt) = lpt(&warm_items, streams);
        let (_, precopy_dt) = lpt(&pre_items, streams);

        let any_capable = rows.iter().any(|r| r.capable);
        let exceeds_cold = cold_dt > window;
        let exceeds_warm = warm_dt > window;
        let recommended = match settings.mode_override {
            Some(m) => m,
            None => {
                if any_capable
                    && ((exceeds_cold && !exceeds_warm)
                        || (warm_dt as u128 * 10 <= cold_dt as u128 * 8 && warm_dt < cold_dt))
                {
                    ExecutionMode::Warm
                } else {
                    ExecutionMode::Cold
                }
            }
        };
        let duration = match recommended {
            ExecutionMode::Cold => cold_dt,
            ExecutionMode::Warm => warm_dt,
        };
        let best = match settings.mode_override {
            Some(_) => duration,
            None => cold_dt.min(if any_capable { warm_dt } else { cold_dt }),
        };
        if !rows.is_empty() && best > window {
            diags.push(diagnostics::warning(
                MIG_CUTOVER_WAVE_OVER_WINDOW,
                group_id.clone(),
                "wave",
                format!(
                    "Welle '{name}' ueberschreitet das Downtime-Fenster: geschaetzt {} Min. bei erlaubten {} Min. (auch mit dem besten Modus).",
                    best.div_ceil(60),
                    settings.max_wave_downtime_minutes
                ),
                "Die Disk-Menge der Welle ist fuer Bandbreite, Streams und Importrate zu gross.",
                "Welle aufteilen, Bandbreite/Streams erhoehen oder das Fenster verlaengern.",
            ));
        }

        let start = offset;
        let end = start.saturating_add(duration);
        offset = end;
        total_cold = total_cold.saturating_add(cold_dt);
        total_warm = total_warm.saturating_add(warm_dt);

        let vm_estimates: Vec<VmCutoverEstimate> = rows
            .iter()
            .enumerate()
            .map(|(i, r)| VmCutoverEstimate {
                stable_id: r.id.clone(),
                vm_name: r.name.clone(),
                disk_bytes: r.bytes,
                warm_capable: r.capable,
                stream: cold_sched[i].0,
                cold_start_offset_seconds: cold_sched[i].1,
                cold_seconds: r.cold,
                warm_precopy_seconds: r.precopy,
                warm_delta_bytes: r.delta,
                warm_downtime_seconds: r.warm,
            })
            .collect();

        waves.push(WaveEstimate {
            group_id,
            name,
            order,
            vm_count: vm_estimates.len() as u32,
            total_disk_bytes: rows.iter().fold(0u64, |a, r| a.saturating_add(r.bytes)),
            cold_downtime_seconds: cold_dt,
            warm_precopy_seconds: precopy_dt,
            warm_downtime_seconds: warm_dt,
            exceeds_max_downtime_cold: exceeds_cold,
            exceeds_max_downtime_warm: exceeds_warm,
            recommended_mode: recommended,
            start_offset_seconds: start,
            end_offset_seconds: end,
            vms: vm_estimates,
        });
    }

    if unknown_cbt > 0 {
        diags.push(diagnostics::info(
            MIG_CUTOVER_CBT_ENABLE,
            plan.plan_id.clone(),
            "plan",
            format!(
                "Fuer {unknown_cbt} VMs ist der CBT-Status unbekannt; CBT wird beim Pre-Copy aktiviert."
            ),
            "Der Inventar-Import enthaelt keine Angabe zu Changed Block Tracking.",
            "Fuer Warm-Migration CBT pro VM pruefen; ohne CBT faellt der Runner auf Cold zurueck.",
        ));
    }
    if !no_disk.is_empty() {
        diags.push(diagnostics::warning(
            MIG_CUTOVER_NO_DISK_SIZE,
            plan.plan_id.clone(),
            "plan",
            format!(
                "Fuer {} VMs fehlt die Disk-Groesse; ihre Transferzeit wird mit 0 geschaetzt ({}).",
                no_disk.len(),
                no_disk
                    .iter()
                    .take(5)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            "Das Inventar enthaelt keine virtuelle Disk-Groesse fuer diese VMs.",
            "Inventar mit Disk-Groessen erneut importieren.",
        ));
    }

    CutoverPlan {
        settings,
        waves,
        total_cold_downtime_seconds: total_cold,
        total_warm_downtime_seconds: total_warm,
        total_schedule_seconds: offset,
        diagnostics: diags,
    }
}
