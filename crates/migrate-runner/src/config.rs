use std::net::SocketAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::RunnerError;

/// Konfiguration des lokalen ZeroLog-Migrate-Runners.
/// Enthaelt bewusst keine hartcodierten internen Storage-Namen als Produkt-Defaults.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerConfig {
    /// Listen-Adresse (Standard: `127.0.0.1:8080`).
    pub listen_addr: String,
    /// Expliziter LAN-Modus (Standard: `false`).
    /// Darf nur mit gueltigem TLS-Zertifikat, TLS-Key und aktivierter Authentifizierung starten.
    pub lan_mode: bool,
    /// Authentifizierung aktiv (Standard: `true`; im LAN-Modus zwingend).
    pub auth_enabled: bool,
    /// Pfad zum TLS-Zertifikat (PEM) fuer LAN-Modus.
    pub tls_cert_path: Option<PathBuf>,
    /// Pfad zum TLS-Private-Key (PEM) fuer LAN-Modus.
    pub tls_key_path: Option<PathBuf>,
    /// Explizit erlaubte Hostnamen/IPs im LAN-Modus fuer Host-/Origin-Pruefung.
    pub allowed_lan_hosts: Vec<String>,
    /// Datenverzeichnis fuer SQLite-Journal (`migrate.db`) und `bootstrap.token` (`0600`).
    pub data_dir: PathBuf,
    /// Kontrolliertes Staging-Verzeichnis fuer Exporte und Konvertierungen.
    pub staging_dir: PathBuf,
    /// Optionale Storage-Allowlist (IDs, Mountpoints oder Pfade). Leer = keine Einschraenkung ausser Denylist.
    pub storage_allowlist: Vec<String>,
    /// Konfigurierbare Storage-Denylist (IDs, Mountpoints oder Pfade).
    pub storage_denylist: Vec<String>,
    /// Ob externe / Public-Cloud-S3-Endpoints erlaubt sind (Standard: `false`, nur lokales LAN-S3).
    pub allow_external_s3: bool,
    /// Optionales Verzeichnis fuer statische Web-UI-Dateien.
    pub static_web_dir: Option<PathBuf>,
    /// Optionale Session-TTL in Sekunden (Standard: 8 Stunden).
    pub session_ttl_seconds: u64,
    /// Optionale Backup-Skip-Token-TTL in Sekunden (Standard: 15 Minuten).
    pub skip_token_ttl_seconds: u64,
    /// Optionale Dry-Run-Gueltigkeitsdauer in Sekunden (Standard: 30 Minuten).
    pub dry_run_ttl_seconds: u64,
    /// Nur fuer lokale Test-Stubs: erlaubt HTTP auf Loopback (Standard: `false`).
    pub allow_local_http_for_tests: bool,
}

impl Default for RunnerConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:8080".to_string(),
            lan_mode: false,
            auth_enabled: true,
            tls_cert_path: None,
            tls_key_path: None,
            allowed_lan_hosts: Vec::new(),
            data_dir: PathBuf::from("./data"),
            staging_dir: PathBuf::from("./staging"),
            storage_allowlist: Vec::new(),
            storage_denylist: Vec::new(),
            allow_external_s3: false,
            static_web_dir: None,
            session_ttl_seconds: 8 * 3600,
            skip_token_ttl_seconds: 15 * 60,
            dry_run_ttl_seconds: 30 * 60,
            allow_local_http_for_tests: false,
        }
    }
}

impl RunnerConfig {
    /// Validiert die Runner-Konfiguration gegen alle Sicherheitsregeln (ADR-0004).
    pub fn validate(&self) -> Result<(), RunnerError> {
        let addr: SocketAddr = self.listen_addr.parse().map_err(|e| {
            RunnerError::Config(format!(
                "Ungueltige listen_addr '{}': {e}",
                self.listen_addr
            ))
        })?;

        if self.lan_mode {
            if !self.auth_enabled {
                return Err(RunnerError::Config(
                    "LAN-Modus ohne Authentifizierung ist strikt verboten.".to_string(),
                ));
            }
            let cert_path = self.tls_cert_path.as_ref().ok_or_else(|| {
                RunnerError::Config(
                    "LAN-Modus erfordert ein konfiguriertes TLS-Zertifikat (--tls-cert)."
                        .to_string(),
                )
            })?;
            let key_path = self.tls_key_path.as_ref().ok_or_else(|| {
                RunnerError::Config(
                    "LAN-Modus erfordert einen konfigurierten TLS-Schluessel (--tls-key)."
                        .to_string(),
                )
            })?;
            if !cert_path.is_file() {
                return Err(RunnerError::Config(format!(
                    "TLS-Zertifikat '{}' existiert nicht oder ist keine Datei.",
                    cert_path.display()
                )));
            }
            if !key_path.is_file() {
                return Err(RunnerError::Config(format!(
                    "TLS-Schluessel '{}' existiert nicht oder ist keine Datei.",
                    key_path.display()
                )));
            }
        } else if !addr.ip().is_loopback() && !addr.ip().is_unspecified() {
            return Err(RunnerError::Config(format!(
                "Nicht-Loopback-Adresse '{}' erfordert expliziten --lan-mode mit TLS und Authentifizierung.",
                self.listen_addr
            )));
        }

        if self.session_ttl_seconds == 0 || self.skip_token_ttl_seconds == 0 {
            return Err(RunnerError::Config(
                "Session- und Skip-Token-TTL muessen groesser als 0 sein.".to_string(),
            ));
        }

        if self.data_dir.as_os_str().is_empty() || self.staging_dir.as_os_str().is_empty() {
            return Err(RunnerError::Config(
                "data_dir und staging_dir duerfen nicht leer sein.".to_string(),
            ));
        }

        Ok(())
    }

    /// Erzeugt das Daten- und Staging-Verzeichnis, falls noch nicht vorhanden.
    pub fn ensure_dirs(&self) -> Result<(), RunnerError> {
        std::fs::create_dir_all(&self.data_dir)?;
        std::fs::create_dir_all(&self.staging_dir)?;
        Ok(())
    }
}
