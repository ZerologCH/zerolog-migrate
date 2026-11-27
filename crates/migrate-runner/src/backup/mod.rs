use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use axum::http::StatusCode;
use chrono::{Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;

use crate::conversion::{compute_file_sha256_and_size, detect_conversion_capabilities};
use crate::error::{
    RunnerError, MIG_BACKUP_EXTERNAL_S3_BLOCKED, MIG_BACKUP_SKIP_INVALID, MIG_BACKUP_VERIFY_FAILED,
    MIG_STOR_GUARD_PATH_UNSAFE,
};
use crate::providers::traits::{
    BackupBackend, BackupEstimate, BackupFileEntry, BackupManifest, BackupRestoreReport,
    BackupRestoreRequest, BackupRestoreTarget, BackupSummary, BackupVerifyReport,
    BackupWriteRequest, BackupWriteResult,
};
use crate::security::{
    ensure_no_traversal_or_symlink, generate_random_hex_32, sha256_hex, StoragePathGuard,
};
use crate::state::{ConsumedSkipToken, StateStore};

/// Bereinigt eine VM-ID sicher fuer Verzeichnisnamen (nur ASCII-Alphanumerisch, `-`, `_`).
pub fn sanitize_archive_segment(raw: &str) -> Result<String, RunnerError> {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_').to_string();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return Err(RunnerError::coded(
            MIG_STOR_GUARD_PATH_UNSAFE,
            format!("Ungueltiges Archiv-Pfadsegment '{raw}'."),
            None,
            StatusCode::BAD_REQUEST,
        ));
    }
    Ok(trimmed)
}

// ============================================================================
// LocalDirectoryBackupBackend (lokales Verzeichnis, NFS-, SMB-Mount)
// ============================================================================

#[derive(Debug, Clone)]
pub struct LocalDirectoryBackupBackend {
    root_dir: PathBuf,
    storage_guard: Option<StoragePathGuard>,
    staging_dir: Option<PathBuf>,
}

impl LocalDirectoryBackupBackend {
    pub fn new(
        root_dir: PathBuf,
        storage_guard: Option<StoragePathGuard>,
        staging_dir: Option<PathBuf>,
    ) -> Self {
        Self {
            root_dir,
            storage_guard,
            staging_dir,
        }
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    fn ensure_root_safe(&self) -> Result<(), RunnerError> {
        ensure_no_traversal_or_symlink(&self.root_dir)?;
        fs::create_dir_all(&self.root_dir)?;
        if let Some(guard) = &self.storage_guard {
            guard.check_write_target(None, Some(&self.root_dir), Some(&self.root_dir))?;
        }
        if let Some(staging) = &self.staging_dir {
            if let (Ok(c_root), Ok(c_stage)) =
                (fs::canonicalize(&self.root_dir), fs::canonicalize(staging))
            {
                if c_root == c_stage || c_root.starts_with(&c_stage) {
                    return Err(RunnerError::coded(
                        MIG_STOR_GUARD_PATH_UNSAFE,
                        "Backup-Zielverzeichnis darf nicht innerhalb des Staging-Verzeichnisses liegen.",
                        Some("Dediziertes Backup-Verzeichnis oder separates NFS/SMB-Share konfigurieren.".into()),
                        StatusCode::BAD_REQUEST,
                    ));
                }
            }
        }
        Ok(())
    }
}

#[async_trait]
impl BackupBackend for LocalDirectoryBackupBackend {
    async fn estimate(&self, required_bytes: u64) -> Result<BackupEstimate, RunnerError> {
        self.ensure_root_safe()?;
        Ok(BackupEstimate {
            required_bytes,
            available_bytes: None,
            sufficient: true,
        })
    }

    async fn write(&self, req: &BackupWriteRequest) -> Result<BackupWriteResult, RunnerError> {
        self.ensure_root_safe()?;
        let job_seg = sanitize_archive_segment(&req.job_id)?;
        let vm_seg = sanitize_archive_segment(&req.vm.stable_id)?;
        let archive_dir = self.root_dir.join(job_seg).join(vm_seg);

        if let Some(guard) = &self.storage_guard {
            guard.check_write_target(None, Some(&self.root_dir), Some(&archive_dir))?;
        }
        fs::create_dir_all(&archive_dir)?;

        let mut files: Vec<BackupFileEntry> = Vec::new();

        // 1. VM-Metadaten-Snapshot (`vm-config.json`) ohne Geheimnisse schreiben
        let vm_meta_value = serde_json::to_value(&req.vm)?;
        migrate_core::plan::scan_value_for_secrets(&vm_meta_value, "$")?;
        let vm_meta_bytes = serde_json::to_vec_pretty(&vm_meta_value)?;
        let vm_config_path = archive_dir.join("vm-config.json");
        atomic_write_fsync(&vm_config_path, &vm_meta_bytes)?;
        files.push(BackupFileEntry {
            path: "vm-config.json".to_string(),
            device_key: None,
            size_bytes: vm_meta_bytes.len() as u64,
            sha256: sha256_hex(&vm_meta_bytes),
        });

        // 2. Jede exportierte Original-Disk atomar kopieren + fsync + SHA-256
        for disk in &req.disks {
            if disk.file_name.contains('/')
                || disk.file_name.contains('\\')
                || disk.file_name.contains("..")
            {
                return Err(RunnerError::coded(
                    MIG_STOR_GUARD_PATH_UNSAFE,
                    format!("Unsicherer Backup-Dateiname '{}'.", disk.file_name),
                    None,
                    StatusCode::BAD_REQUEST,
                ));
            }
            ensure_no_traversal_or_symlink(&disk.path)?;
            let dest_path = archive_dir.join(&disk.file_name);
            let (written_size, written_sha) = atomic_copy_fsync_sha256(&disk.path, &dest_path)?;

            if let Some(expected_sha) = &disk.expected_sha256 {
                if !written_sha.eq_ignore_ascii_case(expected_sha) {
                    return Err(RunnerError::coded(
                        MIG_BACKUP_VERIFY_FAILED,
                        format!(
                            "SHA-256-Abweichung beim Schreiben der Backup-Disk '{}' (erwartet {expected_sha}, erhalten {written_sha}).",
                            disk.file_name
                        ),
                        Some("Backup-Speicher pruefen; Konvertierung und Import wurden blockiert.".into()),
                        StatusCode::INTERNAL_SERVER_ERROR,
                    ));
                }
            }

            files.push(BackupFileEntry {
                path: disk.file_name.clone(),
                device_key: Some(disk.device_key.clone()),
                size_bytes: written_size,
                sha256: written_sha,
            });
        }

        // 3. Kanonisches `manifest.json` atomar + fsync schreiben
        let manifest = BackupManifest {
            schema_version: "1.0.0".to_string(),
            archive_kind: "neutral_vmware_export".to_string(),
            job_id: req.job_id.clone(),
            plan_digest: req.plan_digest.clone(),
            vm_id: req.vm.stable_id.clone(),
            vm_name: req.vm.name.clone(),
            created_at: Utc::now().to_rfc3339(),
            files,
            vm_metadata: vm_meta_value,
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
        let manifest_path = archive_dir.join("manifest.json");
        atomic_write_fsync(&manifest_path, &manifest_bytes)?;

        // 4. Optional (Standard: true) sofortige Read-Back-Verifikation vom Zielspeicher
        let verified = if req.verify_after_write {
            let report = self.verify(&archive_dir).await?;
            if !report.valid {
                return Err(RunnerError::coded(
                    MIG_BACKUP_VERIFY_FAILED,
                    format!(
                        "Backup-Verifikation nach dem Schreiben fehlgeschlagen: {}",
                        report.errors.join("; ")
                    ),
                    Some(
                        "Backup-Ziel pruefen; Job darf nicht ohne gueltiges Backup fortfahren."
                            .into(),
                    ),
                    StatusCode::INTERNAL_SERVER_ERROR,
                ));
            }
            true
        } else {
            false
        };

        Ok(BackupWriteResult {
            archive_dir,
            manifest,
            verified,
        })
    }

    async fn verify(&self, archive_dir: &Path) -> Result<BackupVerifyReport, RunnerError> {
        ensure_no_traversal_or_symlink(archive_dir)?;
        let canonical_archive = fs::canonicalize(archive_dir)?;
        let manifest_path = canonical_archive.join("manifest.json");
        if !manifest_path.is_file() {
            return Ok(BackupVerifyReport {
                archive_dir: archive_dir.to_path_buf(),
                valid: false,
                files_checked: 0,
                total_bytes: 0,
                errors: vec!["manifest.json fehlt im Backup-Archiv.".to_string()],
            });
        }

        let manifest_raw = fs::read(&manifest_path)?;
        let manifest: BackupManifest = serde_json::from_slice(&manifest_raw)?;

        let mut errors = Vec::new();
        let mut files_checked = 0usize;
        let mut total_bytes = 0u64;

        for entry in &manifest.files {
            if entry.path.contains('/') || entry.path.contains('\\') || entry.path.contains("..") {
                errors.push(format!(
                    "Unsicherer Dateipfad im Manifest: '{}'",
                    entry.path
                ));
                continue;
            }
            let file_path = canonical_archive.join(&entry.path);
            let meta = match fs::symlink_metadata(&file_path) {
                Ok(m) => m,
                Err(e) => {
                    errors.push(format!(
                        "Archivdatei '{}' fehlt oder unlesbar: {e}",
                        entry.path
                    ));
                    continue;
                }
            };
            if meta.file_type().is_symlink() {
                errors.push(format!(
                    "Archivdatei '{}' ist ein unzulaessiger Symlink.",
                    entry.path
                ));
                continue;
            }
            match compute_file_sha256_and_size(&file_path) {
                Ok((actual_size, actual_sha)) => {
                    files_checked += 1;
                    total_bytes = total_bytes.saturating_add(actual_size);
                    if actual_size != entry.size_bytes {
                        errors.push(format!(
                            "Groessenabweichung fuer '{}': erwartet {} Bytes, gefunden {} Bytes.",
                            entry.path, entry.size_bytes, actual_size
                        ));
                    }
                    if !actual_sha.eq_ignore_ascii_case(&entry.sha256) {
                        errors.push(format!(
                            "SHA-256-Abweichung fuer '{}': erwartet {}, gefunden {}.",
                            entry.path, entry.sha256, actual_sha
                        ));
                    }
                }
                Err(e) => {
                    errors.push(format!("Lesefehler bei '{}': {e}", entry.path));
                }
            }
        }

        Ok(BackupVerifyReport {
            archive_dir: archive_dir.to_path_buf(),
            valid: errors.is_empty() && files_checked == manifest.files.len(),
            files_checked,
            total_bytes,
            errors,
        })
    }

    async fn restore(
        &self,
        req: &BackupRestoreRequest,
    ) -> Result<BackupRestoreReport, RunnerError> {
        // 1. Integritaetspruefung ZWINGEND vor jedem Restore
        let verify_report = self.verify(&req.archive_dir).await?;
        if !verify_report.valid {
            return Err(RunnerError::coded(
                MIG_BACKUP_VERIFY_FAILED,
                format!(
                    "Restore abgebrochen: Backup-Archiv ist beschaedigt oder manipuliert ({}).",
                    verify_report.errors.join("; ")
                ),
                Some("Backup-Archiv pruefen und intaktes Archiv verwenden.".into()),
                StatusCode::CONFLICT,
            ));
        }

        ensure_no_traversal_or_symlink(&req.destination_dir)?;
        fs::create_dir_all(&req.destination_dir)?;
        if let Some(guard) = &self.storage_guard {
            guard.check_write_target(
                None,
                Some(&req.destination_dir),
                Some(&req.destination_dir),
            )?;
        }

        let manifest_raw = fs::read(req.archive_dir.join("manifest.json"))?;
        let manifest: BackupManifest = serde_json::from_slice(&manifest_raw)?;

        let mut restored_files = Vec::new();
        for entry in &manifest.files {
            let src = req.archive_dir.join(&entry.path);
            let dst = req.destination_dir.join(&entry.path);
            let (_, sha) = atomic_copy_fsync_sha256(&src, &dst)?;
            if !sha.eq_ignore_ascii_case(&entry.sha256) {
                return Err(RunnerError::coded(
                    MIG_BACKUP_VERIFY_FAILED,
                    format!(
                        "Pruefsummenfehler nach Restore-Kopie fuer '{}'.",
                        entry.path
                    ),
                    None,
                    StatusCode::INTERNAL_SERVER_ERROR,
                ));
            }
            restored_files.push(dst);
        }

        // Manifest als Referenz mitkopieren (Original-Archiv bleibt unveraendert!)
        let dst_manifest = req.destination_dir.join("manifest.json");
        atomic_write_fsync(&dst_manifest, &manifest_raw)?;
        restored_files.push(dst_manifest);

        let next_steps = match req.target_mode {
            BackupRestoreTarget::NeutralVmware => vec![
                "1. VMDK-Dateien und vm-config.json auf den Ziel-ESXi/vCenter-Datastore uebertragen."
                    .to_string(),
                "2. VM mit den Parametern aus vm-config.json registrieren (NIC initial getrennt)."
                    .to_string(),
                "3. Isoliert booten, Dienste pruefen und danach kontrolliert vernetzen.".to_string(),
            ],
            BackupRestoreTarget::ProxmoxStaging => vec![
                "1. VMDKs im Staging-Verzeichnis mit `qemu-img convert -f vmdk -O <raw|qcow2>` konvertieren."
                    .to_string(),
                "2. Neue gestoppte PVE-VM mit freier VMID und `link_down=1` anlegen und Disks auf freigegebenen Storage importieren."
                    .to_string(),
                "3. Isoliert testen und erst nach Split-Brain-Pruefung produktiv schalten.".to_string(),
            ],
        };

        Ok(BackupRestoreReport {
            archive_dir: req.archive_dir.clone(),
            destination_dir: req.destination_dir.clone(),
            target_mode: req.target_mode,
            restored_files,
            verified_before_restore: true,
            next_steps,
        })
    }

    async fn list(&self) -> Result<Vec<BackupSummary>, RunnerError> {
        if !self.root_dir.exists() {
            return Ok(Vec::new());
        }
        let mut summaries = Vec::new();
        collect_manifests(&self.root_dir, &mut summaries)?;
        summaries.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(summaries)
    }
}

fn collect_manifests(dir: &Path, out: &mut Vec<BackupSummary>) -> Result<(), RunnerError> {
    let manifest_path = dir.join("manifest.json");
    if manifest_path.is_file() {
        if let Ok(raw) = fs::read(&manifest_path) {
            if let Ok(m) = serde_json::from_slice::<BackupManifest>(&raw) {
                let total_bytes = m.files.iter().map(|f| f.size_bytes).sum();
                out.push(BackupSummary {
                    archive_dir: dir.to_path_buf(),
                    job_id: m.job_id,
                    vm_id: m.vm_id,
                    vm_name: m.vm_name,
                    plan_digest: m.plan_digest,
                    created_at: m.created_at,
                    file_count: m.files.len(),
                    total_bytes,
                });
            }
        }
        return Ok(());
    }

    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            collect_manifests(&path, out)?;
        }
    }
    Ok(())
}

fn atomic_write_fsync(dest: &Path, data: &[u8]) -> Result<(), RunnerError> {
    let partial = PathBuf::from(format!("{}.partial", dest.display()));
    let mut f = File::create(&partial)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&partial, dest)?;
    Ok(())
}

fn atomic_copy_fsync_sha256(src: &Path, dest: &Path) -> Result<(u64, String), RunnerError> {
    let partial = PathBuf::from(format!("{}.partial", dest.display()));
    let mut reader = File::open(src)?;
    let mut writer = File::create(&partial)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }

    writer.flush()?;
    writer.sync_all()?;
    drop(writer);
    fs::rename(&partial, dest)?;

    Ok((total, hex::encode(hasher.finalize())))
}

// ============================================================================
// LocalS3BackupBackend (Standard: nur lokales LAN-S3, D-007)
// ============================================================================

#[derive(Debug, Clone)]
pub struct LocalS3BackupBackend {
    pub endpoint: String,
    pub bucket: String,
    pub allow_external_s3: bool,
}

impl LocalS3BackupBackend {
    /// Validiert den S3-Endpoint gemaess LAN-Only-Richtlinie (D-007).
    /// Blockiert Public-Cloud- und externe Endpoints, ausser `allow_external_s3 == true`.
    pub fn validate_endpoint(&self) -> Result<Url, RunnerError> {
        let url = Url::parse(&self.endpoint).map_err(|e| {
            RunnerError::Config(format!("Ungueltiger S3-Endpoint '{}': {e}", self.endpoint))
        })?;
        let host = url.host_str().ok_or_else(|| {
            RunnerError::Config("S3-Endpoint enthaelt keinen gueltigen Host.".to_string())
        })?;

        if !self.allow_external_s3 && !is_local_or_lan_host(host) {
            return Err(RunnerError::coded(
                MIG_BACKUP_EXTERNAL_S3_BLOCKED,
                format!(
                    "Externer / Public-Cloud-S3-Endpoint '{host}' ist im Standardbetrieb blockiert (LAN-only Richtlinie)."
                ),
                Some("Lokales S3 (z.B. MinIO/Ceph RGW im LAN) verwenden oder explizit --allow-external-s3 setzen.".into()),
                StatusCode::FORBIDDEN,
            ));
        }

        Ok(url)
    }
}

fn is_local_or_lan_host(host: &str) -> bool {
    let clean = host
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    let public_cloud_suffixes = [
        ".amazonaws.com",
        ".googleapis.com",
        ".core.windows.net",
        ".digitaloceanspaces.com",
        ".backblazeb2.com",
        ".r2.cloudflarestorage.com",
        ".wasabisys.com",
    ];
    if public_cloud_suffixes.iter().any(|s| clean.ends_with(s)) {
        return false;
    }
    if clean == "localhost"
        || clean.ends_with(".local")
        || clean.ends_with(".internal")
        || clean.ends_with(".lan")
    {
        return true;
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback() || v4.is_private() // 10/8, 172.16/12, 192.168/16
            }
            IpAddr::V6(v6) => {
                let seg0 = v6.segments()[0];
                v6.is_loopback() || (seg0 & 0xfe00) == 0xfc00 // ULA fc00::/7
            }
        };
    }
    false
}

// ============================================================================
// PbsBackupBackend (Proxmox Backup Server, neutraler VMware-Export)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PbsStatus {
    pub client_available: bool,
    pub client_path: Option<PathBuf>,
    pub archive_classification: String,
    pub note: String,
}

#[derive(Debug, Clone)]
pub struct PbsBackupBackend {
    pub repository: String,
    pub namespace: Option<String>,
}

impl PbsBackupBackend {
    pub fn inspect_capabilities(&self) -> PbsStatus {
        let caps = detect_conversion_capabilities(None);
        PbsStatus {
            client_available: caps.pbs_client_available,
            client_path: caps.pbs_client_path,
            archive_classification: "neutral_vmware_export_not_native_pve_vm".to_string(),
            note: "PBS-Archive aus dem Pre-Migration-Export sind neutrale VMware-Export-Archive (Host/Datei-Backup), kein natives Proxmox-VE-VM-Backup. Automatische Prune-/Loeschfunktionen sind deaktiviert.".to_string(),
        }
    }
}

// ============================================================================
// BackupSkipGate (Serverseitiges einmaliges, zeitbegrenztes Skip-Token)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkipGateRequest {
    pub plan_digest: String,
    pub vm_ids: Vec<String>,
    pub risk_acknowledged: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkipGateIssued {
    pub token_id: String,
    pub skip_token: String,
    pub plan_digest: String,
    pub vm_ids: Vec<String>,
    pub expires_at: String,
}

pub struct BackupSkipGate;

impl BackupSkipGate {
    /// Stellt ein einmaliges, zeitlich begrenztes Skip-Token aus, gebunden an
    /// `session_id`, `plan_digest` und sortierte `vm_ids`.
    /// Ignoriert ausdruecklich `plan.backup_policy.skip_acknowledged`!
    pub fn issue_token(
        state: &StateStore,
        session_id: &str,
        req: &SkipGateRequest,
        ttl_seconds: u64,
    ) -> Result<SkipGateIssued, RunnerError> {
        if !req.risk_acknowledged {
            return Err(RunnerError::coded(
                MIG_BACKUP_SKIP_INVALID,
                "Explizite Risikobestaetigung (risk_acknowledged=true) ist fuer Backup-Skip zwingend erforderlich.",
                Some("Risiko bestaetigen und Begruendung angeben.".into()),
                StatusCode::BAD_REQUEST,
            ));
        }
        if req.reason.trim().len() < 5 {
            return Err(RunnerError::coded(
                MIG_BACKUP_SKIP_INVALID,
                "Fuer das Ueberspringen des Backups muss eine nachvollziehbare Begruendung (mind. 5 Zeichen) angegeben werden.",
                None,
                StatusCode::BAD_REQUEST,
            ));
        }
        if req.plan_digest.trim().is_empty() || !req.plan_digest.starts_with("sha256:") {
            return Err(RunnerError::coded(
                MIG_BACKUP_SKIP_INVALID,
                "Gueltiger 'plan_digest' (sha256:...) ist erforderlich.",
                None,
                StatusCode::BAD_REQUEST,
            ));
        }

        let mut sorted_vms = req.vm_ids.clone();
        sorted_vms.sort();
        sorted_vms.dedup();
        if sorted_vms.is_empty() {
            return Err(RunnerError::coded(
                MIG_BACKUP_SKIP_INVALID,
                "Mindestens eine VM-ID muss fuer das Backup-Skip-Gate angegeben werden.",
                None,
                StatusCode::BAD_REQUEST,
            ));
        }

        let token_id = format!("skip_{}", Uuid::new_v4().simple());
        let raw_token = generate_random_hex_32();
        let token_hash = sha256_hex(raw_token.as_bytes());
        let expires_at = Utc::now() + ChronoDuration::seconds(ttl_seconds as i64);

        state.store_backup_skip_token(
            &token_id,
            &token_hash,
            session_id,
            &req.plan_digest,
            &sorted_vms,
            req.reason.trim(),
            expires_at,
        )?;

        state.append_audit(
            Some(session_id),
            "backup_skip_gate_issued",
            Some(&token_id),
            "issued",
            Some(
                &serde_json::json!({
                    "plan_digest": req.plan_digest,
                    "vm_ids": sorted_vms,
                    "reason": req.reason.trim(),
                    "expires_at": expires_at.to_rfc3339(),
                })
                .to_string(),
            ),
        )?;

        Ok(SkipGateIssued {
            token_id,
            skip_token: raw_token.to_string(),
            plan_digest: req.plan_digest.clone(),
            vm_ids: sorted_vms,
            expires_at: expires_at.to_rfc3339(),
        })
    }

    /// Prueft und verbraucht ein Backup-Skip-Token atomar.
    pub fn consume_token(
        state: &StateStore,
        raw_token: &str,
        session_id: &str,
        plan_digest: &str,
        vm_ids: &[String],
    ) -> Result<ConsumedSkipToken, RunnerError> {
        Self::consume_token_at(
            state,
            raw_token,
            session_id,
            plan_digest,
            vm_ids,
            Utc::now(),
        )
    }

    /// Zeit-injizierbare Variante fuer deterministische Ablauf-Tests.
    pub fn consume_token_at(
        state: &StateStore,
        raw_token: &str,
        session_id: &str,
        plan_digest: &str,
        vm_ids: &[String],
        now: chrono::DateTime<Utc>,
    ) -> Result<ConsumedSkipToken, RunnerError> {
        let mut sorted_vms = vm_ids.to_vec();
        sorted_vms.sort();
        sorted_vms.dedup();
        let token_hash = sha256_hex(raw_token.trim().as_bytes());

        let consumed = state.consume_backup_skip_token(
            &token_hash,
            session_id,
            plan_digest,
            &sorted_vms,
            now,
        )?;

        state.append_audit(
            Some(session_id),
            "backup_skip_gate_consumed",
            Some(&consumed.token_id),
            "consumed",
            Some(
                &serde_json::json!({
                    "plan_digest": consumed.plan_digest,
                    "vm_ids": consumed.vm_ids,
                    "reason": consumed.reason,
                })
                .to_string(),
            ),
        )?;

        Ok(consumed)
    }

    /// Read-only Pruefung (ohne Verbrauch), ob ein Skip-Token aktuell gueltig ist.
    pub fn is_token_valid(
        state: &StateStore,
        raw_token: &str,
        session_id: &str,
        plan_digest: &str,
        vm_ids: &[String],
    ) -> Result<bool, RunnerError> {
        let mut sorted_vms = vm_ids.to_vec();
        sorted_vms.sort();
        sorted_vms.dedup();
        let token_hash = sha256_hex(raw_token.trim().as_bytes());
        state.peek_backup_skip_token_valid(
            &token_hash,
            session_id,
            plan_digest,
            &sorted_vms,
            Utc::now(),
        )
    }
}
