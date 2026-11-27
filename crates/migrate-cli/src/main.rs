use std::io::{self, Write};
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use migrate_core::generators::generate_configs;
use migrate_core::mapping::auto_map_plan;
use migrate_core::parsers::{
    export_inventory_csv, parse_rvtools_csv_bundle, parse_rvtools_xlsx, parse_vmx, ParserLimits,
};
use migrate_core::plan::{compute_plan_digest, export_plan_json, parse_plan_json};
use migrate_core::validator::validate_plan;
use migrate_runner::api::{build_router, AppState};
use migrate_runner::backup::{BackupSkipGate, LocalDirectoryBackupBackend, SkipGateRequest};
use migrate_runner::config::RunnerConfig;
use migrate_runner::conversion::detect_conversion_capabilities;
use migrate_runner::providers::traits::{BackupBackend, BackupRestoreRequest, BackupRestoreTarget};
use migrate_runner::security::StoragePathGuard;
use migrate_runner::state::StateStore;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "zerolog-migrate",
    version,
    about = "ZeroLog Migrate CLI (Planung, Validierung, Backup/Restore und lokaler Runner)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Prueft lokale Faehigkeiten (qemu-img, virt-v2v, Storage-Policies)
    Doctor {
        #[arg(long, value_delimiter = ',')]
        storage_allowlist: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        storage_denylist: Vec<String>,
    },
    /// Startet den lokalen Runner (Standard: 127.0.0.1:8080)
    Serve {
        #[arg(long, env = "MIGRATE_LISTEN_ADDR", default_value = "127.0.0.1:8080")]
        listen: String,
        #[arg(long, env = "MIGRATE_LAN_MODE", default_value_t = false)]
        lan_mode: bool,
        #[arg(long, env = "MIGRATE_TLS_CERT")]
        tls_cert: Option<PathBuf>,
        #[arg(long, env = "MIGRATE_TLS_KEY")]
        tls_key: Option<PathBuf>,
        #[arg(long, env = "MIGRATE_DATA_DIR", default_value = "./data")]
        data_dir: PathBuf,
        #[arg(long, env = "MIGRATE_STAGING_DIR", default_value = "./staging")]
        staging_dir: PathBuf,
        #[arg(long, env = "MIGRATE_STORAGE_ALLOWLIST", value_delimiter = ',')]
        storage_allowlist: Vec<String>,
        #[arg(long, env = "MIGRATE_STORAGE_DENYLIST", value_delimiter = ',')]
        storage_denylist: Vec<String>,
    },
    /// Parst RVTools XLSX, RVTools CSV-Dateien oder VMX in einen kanonischen Plan v1
    Parse {
        /// Format: xlsx, csv oder vmx
        #[arg(long)]
        format: String,
        /// Eine oder mehrere Eingabedateien
        #[arg(long, required = true)]
        input: Vec<PathBuf>,
        /// Optionaler Ausgabepfad fuer Plan-JSON
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Validiert einen Migrationsplan (Schema, Kapazitaet, Konflikte, DAG)
    Validate {
        #[arg(long)]
        plan: PathBuf,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Fuehrt eindeutiges Auto-Mapping auf einem Plan aus
    AutoMap {
        #[arg(long)]
        plan: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Generiert Proxmox qm-Befehle und /etc/network/interfaces-Diff (nur Vorschau)
    Generate {
        #[arg(long)]
        plan: PathBuf,
        #[arg(long)]
        current_interfaces: Option<PathBuf>,
    },
    /// Exportiert ein Inventar-CSV mit Spreadsheet-Formula-Injection-Schutz
    ExportCsv {
        #[arg(long)]
        plan: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Read-only Dry-Run eines Plans (keine VMs, Disks oder Power-Aenderungen)
    DryRun {
        #[arg(long)]
        plan: PathBuf,
        #[arg(long, value_delimiter = ',')]
        storage_allowlist: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        storage_denylist: Vec<String>,
    },
    /// Interaktive Skip-Gate-Pruefung fuer deaktiviertes Backup (CLI-Aequivalent zum UI-Gate)
    VerifyBackupSkip {
        #[arg(long)]
        plan: PathBuf,
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
    },
    /// Backup-Verifikation und Restore-Operationen
    Backup {
        #[command(subcommand)]
        action: BackupAction,
    },
}

#[derive(Debug, Subcommand)]
enum BackupAction {
    /// Verifiziert SHA-256-Pruefsummen eines Backup-Archivs gegen manifest.json
    Verify {
        #[arg(long)]
        archive_dir: PathBuf,
    },
    /// Stellt ein verifiziertes Backup-Archiv nach neutral/VMware oder Proxmox-Staging wieder her
    Restore {
        #[arg(long)]
        archive_dir: PathBuf,
        #[arg(long)]
        destination_dir: PathBuf,
        /// Zielmodus: neutral_vmware oder proxmox_staging
        #[arg(long, default_value = "neutral_vmware")]
        target_mode: String,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Doctor {
            storage_allowlist,
            storage_denylist,
        } => {
            let conv = detect_conversion_capabilities(None);
            let report = serde_json::json!({
                "cli_version": env!("CARGO_PKG_VERSION"),
                "core_version": migrate_core::CORE_VERSION,
                "cold_migration_supported": true,
                "warm_migration_supported": false,
                "qemu_img_available": conv.qemu_img_available,
                "qemu_img_version": conv.qemu_img_version,
                "virt_v2v_available": conv.virt_v2v_available,
                "virtio_iso_available": conv.virtio_iso_path.is_some(),
                "storage_allowlist": storage_allowlist,
                "storage_denylist": storage_denylist,
            });
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::Serve {
            listen,
            lan_mode,
            tls_cert,
            tls_key,
            data_dir,
            staging_dir,
            storage_allowlist,
            storage_denylist,
        } => {
            let cfg = RunnerConfig {
                listen_addr: listen,
                lan_mode,
                auth_enabled: true,
                tls_cert_path: tls_cert,
                tls_key_path: tls_key,
                data_dir,
                staging_dir,
                storage_allowlist,
                storage_denylist,
                ..RunnerConfig::default()
            };
            let app_state = AppState::initialize(cfg.clone())?;
            let token_file = app_state.bootstrap.token_file().to_path_buf();
            let router = build_router(app_state);
            let listener = tokio::net::TcpListener::bind(&cfg.listen_addr).await?;
            eprintln!(
                "ZeroLog Migrate Runner aktiv auf {} (Bootstrap-Token-Datei: {})",
                cfg.listen_addr,
                token_file.display()
            );
            axum::serve(listener, router).await?;
        }
        Commands::Parse {
            format,
            input,
            output,
        } => {
            let limits = ParserLimits::default();
            let parsed = match format.to_lowercase().as_str() {
                "xlsx" => {
                    let bytes = std::fs::read(&input[0])?;
                    parse_rvtools_xlsx(&bytes, &limits)?
                }
                "csv" => {
                    let mut owned: Vec<(String, Vec<u8>)> = Vec::new();
                    for p in &input {
                        let name = p
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("input.csv")
                            .to_string();
                        owned.push((name, std::fs::read(p)?));
                    }
                    let refs: Vec<(&str, &[u8])> = owned
                        .iter()
                        .map(|(n, b)| (n.as_str(), b.as_slice()))
                        .collect();
                    parse_rvtools_csv_bundle(&refs, &limits)?
                }
                "vmx" => {
                    let text = std::fs::read_to_string(&input[0])?;
                    parse_vmx(&text, &limits)?
                }
                other => {
                    return Err(
                        format!("Unbekanntes Format '{other}'. Erlaubt: xlsx, csv, vmx.").into(),
                    );
                }
            };
            let json = export_plan_json(&parsed.plan)?;
            if let Some(out) = output {
                std::fs::write(&out, json)?;
                eprintln!(
                    "Plan geschrieben: {} ({} VMs, {} Diagnosen)",
                    out.display(),
                    parsed.stats.vms_imported,
                    parsed.diagnostics.len()
                );
            } else {
                println!("{json}");
            }
        }
        Commands::Validate { plan, json } => {
            let raw = std::fs::read_to_string(&plan)?;
            let parsed = parse_plan_json(&raw)?;
            let res = validate_plan(&parsed);
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!(
                    "Plan-Digest: {}\nBlocker: {}, Warnungen: {}, Hinweise: {}",
                    res.plan_digest, res.blocker_count, res.warning_count, res.info_count
                );
                for d in &res.diagnostics {
                    println!(
                        "[{:?}] {} ({}): {}",
                        d.severity, d.code, d.object_id, d.message
                    );
                }
            }
            if res.has_blockers {
                std::process::exit(2);
            }
        }
        Commands::AutoMap { plan, output } => {
            let raw = std::fs::read_to_string(&plan)?;
            let mut parsed = parse_plan_json(&raw)?;
            let diags = auto_map_plan(&mut parsed);
            let out_json = export_plan_json(&parsed)?;
            std::fs::write(&output, out_json)?;
            eprintln!(
                "Auto-Mapping abgeschlossen: {} ({} Hinweise/Diagnosen)",
                output.display(),
                diags.len()
            );
        }
        Commands::Generate {
            plan,
            current_interfaces,
        } => {
            let raw = std::fs::read_to_string(&plan)?;
            let parsed = parse_plan_json(&raw)?;
            let cur = match current_interfaces {
                Some(p) => Some(std::fs::read_to_string(p)?),
                None => None,
            };
            let gen = generate_configs(&parsed, cur.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&gen)?);
        }
        Commands::ExportCsv { plan, output } => {
            let raw = std::fs::read_to_string(&plan)?;
            let parsed = parse_plan_json(&raw)?;
            let csv = export_inventory_csv(&parsed);
            std::fs::write(&output, csv)?;
            eprintln!("CSV exportiert: {}", output.display());
        }
        Commands::DryRun {
            plan,
            storage_allowlist,
            storage_denylist,
        } => {
            let raw = std::fs::read_to_string(&plan)?;
            let mut parsed = parse_plan_json(&raw)?;
            for a in storage_allowlist {
                if !parsed.target.storage_allowlist.contains(&a) {
                    parsed.target.storage_allowlist.push(a);
                }
            }
            for d in storage_denylist {
                if !parsed.target.storage_denylist.contains(&d) {
                    parsed.target.storage_denylist.push(d);
                }
            }
            let res = validate_plan(&parsed);
            let digest = compute_plan_digest(&parsed);
            let out = serde_json::json!({
                "mode": "offline_dry_run",
                "plan_digest": digest,
                "can_start": !res.has_blockers && parsed.backup_policy.enabled,
                "backup_required": parsed.backup_policy.enabled,
                "validation": res,
                "unverified_capabilities": [
                    "Live-Provider-Permissions (erfordern verbundenen Runner)",
                    "Zielstorage-Write-Probe"
                ],
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
            if res.has_blockers {
                std::process::exit(2);
            }
        }
        Commands::VerifyBackupSkip { plan, data_dir } => {
            let raw = std::fs::read_to_string(&plan)?;
            let parsed = parse_plan_json(&raw)?;
            if parsed.backup_policy.enabled {
                eprintln!("Backup ist im Plan aktiviert; kein Skip-Gate erforderlich.");
                return Ok(());
            }
            let digest = compute_plan_digest(&parsed);
            let vm_ids: Vec<String> = parsed
                .vms
                .iter()
                .filter(|v| v.selected)
                .map(|v| v.stable_id.clone())
                .collect();
            eprintln!("WARNUNG: Backup ist fuer Plan {digest} deaktiviert.");
            eprintln!("Betroffene VMs ({}): {}", vm_ids.len(), vm_ids.join(", "));
            eprint!("Bitte tippen Sie exakt 'SKIP OHNE BACKUP' zur Bestaetigung: ");
            io::stdout().flush()?;
            let mut line = String::new();
            io::stdin().read_line(&mut line)?;
            if line.trim() != "SKIP OHNE BACKUP" {
                return Err("Backup-Skip-Bestaetigung abgelehnt.".into());
            }
            let state = StateStore::open(&data_dir.join("migrate.db"))?;
            let issued = BackupSkipGate::issue_token(
                &state,
                "cli_interactive_session",
                &SkipGateRequest {
                    plan_digest: digest,
                    vm_ids,
                    risk_acknowledged: true,
                    reason: "Interaktive CLI-Bestaetigung durch Betreiber".to_string(),
                },
                900,
            )?;
            println!("{}", serde_json::to_string_pretty(&issued)?);
        }
        Commands::Backup { action } => match action {
            BackupAction::Verify { archive_dir } => {
                let root = archive_dir
                    .parent()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."));
                let backend = LocalDirectoryBackupBackend::new(
                    root,
                    Some(StoragePathGuard::new(Vec::new(), Vec::new())),
                    None,
                );
                let report = backend.verify(&archive_dir).await?;
                println!("{}", serde_json::to_string_pretty(&report)?);
                if !report.valid {
                    std::process::exit(2);
                }
            }
            BackupAction::Restore {
                archive_dir,
                destination_dir,
                target_mode,
            } => {
                let mode = match target_mode.as_str() {
                    "neutral_vmware" => BackupRestoreTarget::NeutralVmware,
                    "proxmox_staging" => BackupRestoreTarget::ProxmoxStaging,
                    other => {
                        return Err(format!(
                            "Unbekannter target_mode '{other}'. Erlaubt: neutral_vmware, proxmox_staging."
                        )
                        .into())
                    }
                };
                let root = archive_dir
                    .parent()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."));
                let backend = LocalDirectoryBackupBackend::new(
                    root,
                    Some(StoragePathGuard::new(Vec::new(), Vec::new())),
                    None,
                );
                let report = backend
                    .restore(&BackupRestoreRequest {
                        archive_dir,
                        destination_dir,
                        target_mode: mode,
                    })
                    .await?;
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
        },
    }
    Ok(())
}
