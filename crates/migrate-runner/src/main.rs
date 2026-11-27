use std::path::PathBuf;

use clap::Parser;
use migrate_runner::api::{build_router, AppState};
use migrate_runner::config::RunnerConfig;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "migrate-runner",
    version,
    about = "ZeroLog Migrate Local Runner (unabhaengiger Migrationsdienst)"
)]
struct RunnerArgs {
    /// Listen-Adresse (Standard: 127.0.0.1:8080 ausserhalb Docker)
    #[arg(long, env = "MIGRATE_LISTEN_ADDR", default_value = "127.0.0.1:8080")]
    listen: String,

    /// Expliziter LAN-Modus (erfordert --tls-cert, --tls-key und Authentifizierung)
    #[arg(long, env = "MIGRATE_LAN_MODE", default_value_t = false)]
    lan_mode: bool,

    /// Pfad zum TLS-Zertifikat (PEM) im LAN-Modus
    #[arg(long, env = "MIGRATE_TLS_CERT")]
    tls_cert: Option<PathBuf>,

    /// Pfad zum TLS-Private-Key (PEM) im LAN-Modus
    #[arg(long, env = "MIGRATE_TLS_KEY")]
    tls_key: Option<PathBuf>,

    /// Erlaubte LAN-Hostnamen fuer Host-/Origin-Pruefung (kommagetrennt)
    #[arg(long, env = "MIGRATE_ALLOWED_LAN_HOSTS", value_delimiter = ',')]
    allowed_lan_hosts: Vec<String>,

    /// Datenverzeichnis fuer SQLite-Journal und 0600 bootstrap.token
    #[arg(long, env = "MIGRATE_DATA_DIR", default_value = "./data")]
    data_dir: PathBuf,

    /// Kontrolliertes Staging-Verzeichnis fuer Disk-Exporte und Konvertierungen
    #[arg(long, env = "MIGRATE_STAGING_DIR", default_value = "./staging")]
    staging_dir: PathBuf,

    /// Konfigurierbare Storage-Allowlist (kommagetrennt)
    #[arg(long, env = "MIGRATE_STORAGE_ALLOWLIST", value_delimiter = ',')]
    storage_allowlist: Vec<String>,

    /// Konfigurierbare Storage-Denylist (kommagetrennt)
    #[arg(long, env = "MIGRATE_STORAGE_DENYLIST", value_delimiter = ',')]
    storage_denylist: Vec<String>,

    /// Optionales externes Web-UI-Verzeichnis
    #[arg(long, env = "MIGRATE_STATIC_WEB_DIR")]
    static_web_dir: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = RunnerArgs::parse();
    let cfg = RunnerConfig {
        listen_addr: args.listen,
        lan_mode: args.lan_mode,
        auth_enabled: true,
        tls_cert_path: args.tls_cert,
        tls_key_path: args.tls_key,
        allowed_lan_hosts: args.allowed_lan_hosts,
        data_dir: args.data_dir,
        staging_dir: args.staging_dir,
        storage_allowlist: args.storage_allowlist,
        storage_denylist: args.storage_denylist,
        static_web_dir: args.static_web_dir,
        ..RunnerConfig::default()
    };

    let app_state = AppState::initialize(cfg.clone())?;
    let token_path = app_state.bootstrap.token_file().to_path_buf();
    let router = build_router(app_state);

    let listener = tokio::net::TcpListener::bind(&cfg.listen_addr).await?;
    tracing::info!(
        listen = %cfg.listen_addr,
        lan_mode = cfg.lan_mode,
        bootstrap_token_file = %token_path.display(),
        "ZeroLog Migrate Runner gestartet (Bootstrap-Token in 0600-Datei, nicht in Logs)"
    );
    axum::serve(listener, router).await?;
    Ok(())
}
