//! Offline-Unterbefehle fuer die Cluster-Planung (Phase 3): `placement`, `ha-translate`
//! und `cutover-plan`. Rein lesend/rechnend; es werden keine Befehle ausgefuehrt.

use std::path::{Path, PathBuf};

use migrate_core::cluster::cutover::plan_cutover;
use migrate_core::cluster::ha::translate_ha;
use migrate_core::cluster::placement::{apply_placement, solve_placement};
use migrate_core::cluster::{CutoverPlan, HaTranslation, HaTranslationMode, PlacementResult};
use migrate_core::models::{ExecutionMode, MigrationPlan};
use migrate_core::plan::{export_plan_json, parse_plan_json};

type CmdResult = Result<(), Box<dyn std::error::Error>>;

fn load_plan(path: &Path) -> Result<MigrationPlan, Box<dyn std::error::Error>> {
    let raw = std::fs::read_to_string(path)?;
    Ok(parse_plan_json(&raw)?)
}

/// `placement --plan <file> [--apply --out <file>] [--json]`
pub fn run_placement(plan: PathBuf, apply: bool, out: Option<PathBuf>, json: bool) -> CmdResult {
    let mut parsed = load_plan(&plan)?;
    let result = solve_placement(&parsed);
    if apply {
        let Some(out) = out else {
            return Err("--apply benoetigt --out <Datei> fuer den aktualisierten Plan.".into());
        };
        apply_placement(&mut parsed, &result);
        std::fs::write(&out, export_plan_json(&parsed)?)?;
        eprintln!("Plan mit Platzierung geschrieben: {}", out.display());
    } else if out.is_some() {
        return Err("--out ist nur zusammen mit --apply erlaubt.".into());
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        print!("{}", render_placement(&result));
    }
    if !result.unplaced.is_empty() {
        std::process::exit(2);
    }
    Ok(())
}

pub fn render_placement(r: &PlacementResult) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "Platzierung: {} VMs zugewiesen, {} nicht platzierbar\n\n",
        r.assignments.len(),
        r.unplaced.len()
    ));
    s.push_str(&format!(
        "{:<14} {:>5} {:>18} {:>12} {:>18}\n",
        "Node", "VMs", "RAM MiB (belegt/Kap)", "vCPU", "Storage GiB"
    ));
    for n in &r.nodes {
        s.push_str(&format!(
            "{:<14} {:>5} {:>18} {:>12} {:>18}{}\n",
            n.name,
            n.vm_count,
            format!("{}/{}", n.ram_mb_used, n.ram_mb_capacity),
            format!("{}/{}", n.vcpu_used, n.vcpu_capacity),
            format!("{}/{}", n.storage_gb_used, n.storage_gb_capacity),
            if n.online { "" } else { "  (offline)" }
        ));
    }
    s.push_str("\nZuweisungen:\n");
    for a in &r.assignments {
        s.push_str(&format!(
            "  {:<28} -> {:<12} ({})\n",
            a.vm_name, a.node, a.reason
        ));
    }
    if !r.unplaced.is_empty() {
        s.push_str("\nNicht platziert:\n");
        for u in &r.unplaced {
            s.push_str(&format!("  {:<28} {}: {}\n", u.vm_name, u.code, u.reason));
        }
    }
    let n1 = &r.n_plus_one;
    s.push_str(&format!(
        "\nN+1: {} (groesster Node: {})\n",
        if n1.satisfied {
            "erfuellt"
        } else {
            "NICHT erfuellt"
        },
        n1.largest_node.as_deref().unwrap_or("-")
    ));
    s.push_str(&format!(
        "  RAM      Bedarf {:>9} MiB / Kapazitaet N-1 {:>9} MiB  Reserve {}%\n",
        n1.ram_mb_demand, n1.ram_mb_capacity_n_minus_1, n1.ram_headroom_percent
    ));
    s.push_str(&format!(
        "  vCPU     Bedarf {:>9}     / Kapazitaet N-1 {:>9}      Reserve {}%\n",
        n1.vcpu_demand, n1.vcpu_capacity_n_minus_1, n1.vcpu_headroom_percent
    ));
    s.push_str(&format!(
        "  Storage  Bedarf {:>9} GiB / Kapazitaet N-1 {:>9} GiB  Reserve {}%\n",
        n1.storage_gb_demand, n1.storage_gb_capacity_n_minus_1, n1.storage_headroom_percent
    ));
    for sim in &n1.simulations {
        s.push_str(&format!(
            "  Ausfall {:<12} {}{}\n",
            sim.failed_node,
            if sim.evacuable {
                "alle VMs neu platzierbar"
            } else {
                "VMs gestrandet: "
            },
            sim.stranded_vm_ids.join(", ")
        ));
    }
    s
}

/// `ha-translate --plan <file> --pve-major <n> [--json]`
pub fn run_ha_translate(plan: PathBuf, pve_major: u32, json: bool) -> CmdResult {
    let parsed = load_plan(&plan)?;
    let t = translate_ha(&parsed, pve_major);
    if json {
        println!("{}", serde_json::to_string_pretty(&t)?);
    } else {
        print!("{}", render_ha(&t));
    }
    Ok(())
}

pub fn render_ha(t: &HaTranslation) -> String {
    let mut s = format!(
        "HA-Uebersetzung fuer Proxmox VE {} ({})\n",
        t.pve_major,
        match t.mode {
            HaTranslationMode::NativeRules => "native HA-Regeln",
            HaTranslationMode::Groups => "HA-Gruppen",
        }
    );
    s.push_str(&format!(
        "{} Ressourcen, {} Gruppen, {} Regeln\n\n",
        t.resources.len(),
        t.groups.len(),
        t.rules.len()
    ));
    s.push_str(&format!(
        "{:<10} {:<10} {:<24} {}\n",
        "Ressource", "Status", "Gruppe", "Kommentar"
    ));
    for r in &t.resources {
        s.push_str(&format!(
            "{:<10} {:<10} {:<24} {}\n",
            r.sid,
            format!("{:?}", r.state).to_lowercase(),
            r.group.as_deref().unwrap_or("-"),
            r.comment
        ));
    }
    s.push_str("\nBefehle (Vorschau, werden nicht ausgefuehrt):\n");
    for c in &t.commands {
        s.push_str(&format!("  {c}\n"));
    }
    let mut out = s;
    for d in &t.diagnostics {
        out.push_str(&format!(
            "\n[{:?}] {} ({}): {}",
            d.severity, d.code, d.object_id, d.message
        ));
    }
    out.push('\n');
    out
}

/// `cutover-plan --plan <file> [--json]`
pub fn run_cutover_plan(plan: PathBuf, json: bool) -> CmdResult {
    let parsed = load_plan(&plan)?;
    let c = plan_cutover(&parsed);
    if json {
        println!("{}", serde_json::to_string_pretty(&c)?);
    } else {
        print!("{}", render_cutover(&c));
    }
    Ok(())
}

fn fmt_dur(secs: u64) -> String {
    format!(
        "{}h{:02}m{:02}s",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

pub fn render_cutover(c: &CutoverPlan) -> String {
    let st = &c.settings;
    let mut s = format!(
        "Cutover-Plan: {} Mbit/s, {} Streams, Fenster {} Min.\n\n",
        st.bandwidth_mbps, st.parallel_streams, st.max_wave_downtime_minutes
    );
    s.push_str(&format!(
        "{:<18} {:>4} {:>10} {:>10} {:>10} {:>10}  {:<5} {:>10} {:>10}\n",
        "Welle", "VMs", "Disk GB", "Cold", "Warm", "Pre-Copy", "Modus", "Start", "Ende"
    ));
    for w in &c.waves {
        s.push_str(&format!(
            "{:<18} {:>4} {:>10} {:>10} {:>10} {:>10}  {:<5} {:>10} {:>10}{}\n",
            w.name.chars().take(18).collect::<String>(),
            w.vm_count,
            w.total_disk_bytes / 1_000_000_000,
            fmt_dur(w.cold_downtime_seconds),
            fmt_dur(w.warm_downtime_seconds),
            fmt_dur(w.warm_precopy_seconds),
            match w.recommended_mode {
                ExecutionMode::Cold => "cold",
                ExecutionMode::Warm => "warm",
            },
            fmt_dur(w.start_offset_seconds),
            fmt_dur(w.end_offset_seconds),
            if w.exceeds_max_downtime_cold && w.exceeds_max_downtime_warm {
                "  UEBER FENSTER"
            } else {
                ""
            }
        ));
    }
    s.push_str(&format!(
        "\nSumme Downtime: cold {} / warm {}; Gesamtdauer mit empfohlenem Modus {}\n",
        fmt_dur(c.total_cold_downtime_seconds),
        fmt_dur(c.total_warm_downtime_seconds),
        fmt_dur(c.total_schedule_seconds)
    ));
    for d in &c.diagnostics {
        s.push_str(&format!(
            "[{:?}] {} ({}): {}\n",
            d.severity, d.code, d.object_id, d.message
        ));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use migrate_core::plan::sample_cluster_plan;

    #[test]
    fn renders_readable_tables_for_cluster_sample() {
        let plan = sample_cluster_plan();
        let placement = render_placement(&solve_placement(&plan));
        assert!(placement.contains("pve-01") && placement.contains("N+1: erfuellt"));
        assert!(placement.contains("dc-01"));

        let ha9 = render_ha(&translate_ha(&plan, 9));
        assert!(ha9.contains("native HA-Regeln"));
        assert!(ha9.contains("ha-manager rules add resource-affinity"));
        let ha8 = render_ha(&translate_ha(&plan, 8));
        assert!(ha8.contains("HA-Gruppen") && ha8.contains("MIG-HA-NEG-AFFINITY-DEGRADED"));

        let cutover = render_cutover(&plan_cutover(&plan));
        assert!(cutover.contains("Welle") && cutover.contains("Gesamtdauer"));
    }

    #[test]
    fn fmt_dur_formats_hours_minutes_seconds() {
        assert_eq!(fmt_dur(3_725), "1h02m05s");
    }
}
