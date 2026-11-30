use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;

use async_trait::async_trait;
use axum::http::StatusCode;
use migrate_core::diagnostics::MIG_VM_WINDOWS_VIRTIO_UNVERIFIED;
use migrate_core::models::{
    DiskFormat, GuestAdaptationPolicy, GuestOsFamily, TargetDiskBus, TargetNicModel,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::{RunnerError, MIG_CONV_FAILED, MIG_CONV_TOOL_MISSING, MIG_SEC_VMDK_UNSAFE};
use crate::providers::traits::{
    ConversionEstimate, ConversionInspection, ConversionRequest, ConversionResult,
    ConversionVerifyReport, Converter, GuestAdaptationReport, GuestAdaptationRequest,
};
use crate::security::{ensure_no_traversal_or_symlink, StoragePathGuard};

const MAX_DESCRIPTOR_READ_BYTES: usize = 64 * 1024;

const FORBIDDEN_BACKING_SCHEMES: &[&str] = &[
    "http://",
    "https://",
    "nbd://",
    "nbd+unix://",
    "rbd://",
    "iscsi://",
    "ssh://",
    "ftp://",
    "ftps://",
    "gluster://",
    "sheepdog://",
    "json:",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmdkSafetyReport {
    pub path: PathBuf,
    pub canonical_path: PathBuf,
    pub is_sparse_kdmv: bool,
    pub descriptor_checked: bool,
    pub warnings: Vec<String>,
}

/// Prueft eine VMDK-Datei vor jedem `qemu-img`-Aufruf auf Symlinks, Staging-Ausbruch,
/// `parentFileNameHint`-Traversal, Netzwerk-Backings und Format-Manipulation.
pub fn inspect_vmdk_safety(
    path: &Path,
    staging_root: Option<&Path>,
) -> Result<VmdkSafetyReport, RunnerError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        RunnerError::coded(
            MIG_SEC_VMDK_UNSAFE,
            format!("VMDK-Datei '{}' nicht lesbar: {e}", path.display()),
            None,
            StatusCode::BAD_REQUEST,
        )
    })?;

    if meta.file_type().is_symlink() {
        return Err(RunnerError::coded(
            MIG_SEC_VMDK_UNSAFE,
            format!(
                "VMDK-Pfad '{}' ist ein Symlink und wird blockiert.",
                path.display()
            ),
            Some("Nur reale kopierte Dateien im Staging-Verzeichnis konvertieren.".into()),
            StatusCode::FORBIDDEN,
        ));
    }

    if !meta.is_file() {
        return Err(RunnerError::coded(
            MIG_SEC_VMDK_UNSAFE,
            format!("VMDK-Pfad '{}' ist keine regulaere Datei.", path.display()),
            None,
            StatusCode::BAD_REQUEST,
        ));
    }

    ensure_no_traversal_or_symlink(path)?;
    let canonical_path = fs::canonicalize(path)?;

    if let Some(root) = staging_root {
        let canonical_root = fs::canonicalize(root)?;
        if !canonical_path.starts_with(&canonical_root) {
            return Err(RunnerError::coded(
                MIG_SEC_VMDK_UNSAFE,
                format!(
                    "VMDK-Pfad '{}' liegt ausserhalb des verifizierten Staging-Verzeichnisses '{}'.",
                    canonical_path.display(),
                    canonical_root.display()
                ),
                Some("Konvertierung ist ausschliesslich auf Staging-Kopien erlaubt.".into()),
                StatusCode::FORBIDDEN,
            ));
        }
    }

    let mut file = File::open(&canonical_path)?;
    let mut head = vec![0u8; MAX_DESCRIPTOR_READ_BYTES];
    let n = file.read(&mut head)?;
    head.truncate(n);

    if head.is_empty() {
        return Err(RunnerError::coded(
            MIG_SEC_VMDK_UNSAFE,
            "Leere VMDK-Datei ist ungueltig.",
            None,
            StatusCode::BAD_REQUEST,
        ));
    }

    // Format-Mismatch erkennen: z.B. qcow2 ("QFI\xfb") oder ELF ("\x7fELF") als .vmdk getarnt
    if head.len() >= 4 && (&head[..4] == b"QFI\xfb" || &head[..4] == b"\x7fELF") {
        return Err(RunnerError::coded(
            MIG_SEC_VMDK_UNSAFE,
            "Dateiformat stimmt nicht mit VMDK ueberein (moegliche Format-Verwechslung/Manipulation).",
            Some("Exportierte Original-VMDK pruefen.".into()),
            StatusCode::BAD_REQUEST,
        ));
    }

    let mut is_sparse_kdmv = false;
    let descriptor_text = if head.len() >= 44 && &head[..4] == b"KDMV" {
        is_sparse_kdmv = true;
        // SparseExtentHeader: descriptorOffset @ byte 28 (u64 LE), descriptorSize @ byte 36 (u64 LE) in Sektoren (512B)
        let desc_offset_sectors = u64::from_le_bytes(head[28..36].try_into().unwrap());
        let desc_size_sectors = u64::from_le_bytes(head[36..44].try_into().unwrap());
        if desc_offset_sectors > 0 && desc_size_sectors > 0 {
            let offset_bytes = desc_offset_sectors.saturating_mul(512);
            let read_len =
                (desc_size_sectors.saturating_mul(512) as usize).min(MAX_DESCRIPTOR_READ_BYTES);
            file.seek(SeekFrom::Start(offset_bytes))?;
            let mut desc_buf = vec![0u8; read_len];
            let dn = file.read(&mut desc_buf)?;
            desc_buf.truncate(dn);
            // Null-Padding abschneiden
            let end = desc_buf
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(desc_buf.len());
            String::from_utf8_lossy(&desc_buf[..end]).into_owned()
        } else {
            String::new()
        }
    } else {
        // Text-Deskriptor pruefen
        let text = String::from_utf8_lossy(&head);
        if !text.contains("# Disk DescriptorFile") && !text.contains("createType=") {
            return Err(RunnerError::coded(
                MIG_SEC_VMDK_UNSAFE,
                "Datei enthaelt weder einen gueltigen KDMV-Header noch einen VMDK-Disk-Descriptor.",
                Some("Dateiformat verifizieren; unvalidiertes Autodetect ist deaktiviert.".into()),
                StatusCode::BAD_REQUEST,
            ));
        }
        text.into_owned()
    };

    if !descriptor_text.is_empty() {
        validate_vmdk_descriptor_text(&descriptor_text, staging_root)?;
    }

    Ok(VmdkSafetyReport {
        path: path.to_path_buf(),
        canonical_path,
        is_sparse_kdmv,
        descriptor_checked: !descriptor_text.is_empty(),
        warnings: Vec::new(),
    })
}

fn validate_vmdk_descriptor_text(
    descriptor: &str,
    staging_root: Option<&Path>,
) -> Result<(), RunnerError> {
    let lower_full = descriptor.to_ascii_lowercase();
    for scheme in FORBIDDEN_BACKING_SCHEMES {
        if lower_full.contains(scheme) {
            return Err(RunnerError::coded(
                MIG_SEC_VMDK_UNSAFE,
                format!("VMDK-Deskriptor enthaelt verbotenes Netzwerk-/Backing-Schema '{scheme}'."),
                Some(
                    "Externe Netzwerk-Backings sind aus Sicherheitsgruenden strikt verboten."
                        .into(),
                ),
                StatusCode::FORBIDDEN,
            ));
        }
    }

    for line in descriptor.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // parentFileNameHint pruefen
        if let Some((key, val)) = trimmed.split_once('=') {
            if key.trim().eq_ignore_ascii_case("parentFileNameHint") {
                let target = val.trim().trim_matches('"');
                validate_descriptor_path_ref("parentFileNameHint", target, staging_root)?;
            }
        }

        // Extent-Zeilen: z.B. `RW 102400 FLAT "disk-flat.vmdk" 0` oder `RDONLY ...`
        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("RW ") || upper.starts_with("RDONLY ") {
            if let Some(quoted) = extract_first_quoted(trimmed) {
                validate_descriptor_path_ref("extent", quoted, staging_root)?;
            }
        }
    }

    Ok(())
}

fn validate_descriptor_path_ref(
    kind: &str,
    raw_ref: &str,
    staging_root: Option<&Path>,
) -> Result<(), RunnerError> {
    if raw_ref.is_empty() {
        return Ok(());
    }
    let lower = raw_ref.to_ascii_lowercase();
    for scheme in FORBIDDEN_BACKING_SCHEMES {
        if lower.contains(scheme) {
            return Err(RunnerError::coded(
                MIG_SEC_VMDK_UNSAFE,
                format!("VMDK {kind} verweist auf verbotenes Schema '{scheme}'."),
                None,
                StatusCode::FORBIDDEN,
            ));
        }
    }
    if raw_ref.contains("..") || raw_ref.starts_with('/') || raw_ref.starts_with('\\') {
        return Err(RunnerError::coded(
            MIG_SEC_VMDK_UNSAFE,
            format!("VMDK {kind} enthaelt unsicheren Pfad '{raw_ref}' (Traversal oder absoluter Pfad)."),
            Some("Nur eigenstaendige, konsolidierte VMDK-Dateien innerhalb des Staging-Verzeichnisses sind zulaessig.".into()),
            StatusCode::FORBIDDEN,
        ));
    }
    if let Some(root) = staging_root {
        let candidate = root.join(raw_ref);
        if let Ok(meta) = fs::symlink_metadata(&candidate) {
            if meta.file_type().is_symlink() {
                return Err(RunnerError::coded(
                    MIG_SEC_VMDK_UNSAFE,
                    format!("VMDK {kind} verweist auf einen Symlink '{raw_ref}'."),
                    None,
                    StatusCode::FORBIDDEN,
                ));
            }
        }
    }
    Ok(())
}

fn extract_first_quoted(line: &str) -> Option<&str> {
    let start = line.find('"')?;
    let rest = &line[start + 1..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

// ============================================================================
// Capability-Erkennung (ehrlich, ohne Shell)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversionCapabilities {
    pub qemu_img_available: bool,
    pub qemu_img_path: Option<PathBuf>,
    pub qemu_img_version: Option<String>,
    pub virt_v2v_available: bool,
    pub virt_v2v_path: Option<PathBuf>,
    pub virtio_iso_path: Option<PathBuf>,
    pub pbs_client_available: bool,
    pub pbs_client_path: Option<PathBuf>,
    pub vddk_available: bool,
}

pub fn detect_conversion_capabilities(
    virtio_iso_override: Option<&Path>,
) -> ConversionCapabilities {
    let qemu_path = find_binary(&["/usr/bin/qemu-img", "/usr/local/bin/qemu-img", "qemu-img"]);
    let qemu_version = qemu_path.as_ref().and_then(|p| {
        Command::new(p)
            .arg("--version")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .next()
                    .map(|l| l.trim().to_string())
            })
    });

    let v2v_path = find_binary(&["/usr/bin/virt-v2v", "/usr/local/bin/virt-v2v", "virt-v2v"]);
    let pbs_path = find_binary(&[
        "/usr/bin/proxmox-backup-client",
        "/usr/local/bin/proxmox-backup-client",
        "proxmox-backup-client",
    ]);

    let virtio_iso_path = virtio_iso_override
        .filter(|p| p.is_file())
        .map(Path::to_path_buf)
        .or_else(|| {
            [
                "/usr/share/virtio-win/virtio-win.iso",
                "/var/lib/zerolog-migrate/drivers/virtio-win.iso",
            ]
            .iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
        });

    ConversionCapabilities {
        qemu_img_available: qemu_path.is_some(),
        qemu_img_path: qemu_path,
        qemu_img_version: qemu_version,
        virt_v2v_available: v2v_path.is_some(),
        virt_v2v_path: v2v_path,
        virtio_iso_path,
        pbs_client_available: pbs_path.is_some(),
        pbs_client_path: pbs_path,
        vddk_available: false,
    }
}

fn find_binary(candidates: &[&str]) -> Option<PathBuf> {
    for c in candidates {
        let p = Path::new(c);
        if p.is_absolute() {
            if p.is_file() {
                return Some(p.to_path_buf());
            }
        } else if let Ok(path_env) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_env) {
                let full = dir.join(c);
                if full.is_file() {
                    return Some(full);
                }
            }
        }
    }
    None
}

// ============================================================================
// QemuImgConverter (explizite Argumentlisten, niemals Shell!)
// ============================================================================

#[derive(Debug, Clone)]
pub struct QemuImgConverter {
    qemu_img_path: Option<PathBuf>,
    virt_v2v_path: Option<PathBuf>,
    virtio_iso_path: Option<PathBuf>,
    staging_root: PathBuf,
    storage_guard: Option<StoragePathGuard>,
}

impl QemuImgConverter {
    pub fn detect(staging_root: PathBuf, storage_guard: Option<StoragePathGuard>) -> Self {
        let caps = detect_conversion_capabilities(None);
        Self {
            qemu_img_path: caps.qemu_img_path,
            virt_v2v_path: caps.virt_v2v_path,
            virtio_iso_path: caps.virtio_iso_path,
            staging_root,
            storage_guard,
        }
    }

    pub fn with_virtio_iso(mut self, iso_path: Option<PathBuf>) -> Self {
        self.virtio_iso_path = iso_path;
        self
    }

    fn require_qemu_img(&self) -> Result<&Path, RunnerError> {
        self.qemu_img_path.as_deref().ok_or_else(|| {
            RunnerError::coded(
                MIG_CONV_TOOL_MISSING,
                "Das Werkzeug 'qemu-img' wurde auf diesem Host nicht gefunden.",
                Some("Paket 'qemu-utils' installieren (z.B. apt install qemu-utils).".into()),
                StatusCode::PRECONDITION_FAILED,
            )
        })
    }
}

#[async_trait]
impl Converter for QemuImgConverter {
    async fn inspect(&self, source_path: &Path) -> Result<ConversionInspection, RunnerError> {
        // 1. Sicherheitspruefung VOR jedem qemu-img-Aufruf
        inspect_vmdk_safety(source_path, Some(&self.staging_root))?;

        let qemu = self.require_qemu_img()?.to_path_buf();
        let src = source_path.to_path_buf();

        let output = tokio::task::spawn_blocking(move || {
            Command::new(&qemu)
                .arg("info")
                .arg("--output=json")
                .arg("-f")
                .arg("vmdk")
                .arg(&src)
                .output()
        })
        .await
        .map_err(|e| RunnerError::Internal(format!("Join-Fehler bei qemu-img info: {e}")))??;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(RunnerError::coded(
                MIG_CONV_FAILED,
                format!("qemu-img info fehlgeschlagen: {}", stderr.trim()),
                Some("Exportierte VMDK auf Beschaedigung pruefen.".into()),
                StatusCode::BAD_REQUEST,
            ));
        }

        let parsed: Value = serde_json::from_slice(&output.stdout)?;
        let format = parsed
            .get("format")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let virtual_size = parsed
            .get("virtual-size")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let actual_size = parsed
            .get("actual-size")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let has_backing = parsed.get("backing-filename").is_some();

        if has_backing {
            return Err(RunnerError::coded(
                MIG_SEC_VMDK_UNSAFE,
                "VMDK verweist laut qemu-img info auf ein externes Backing-File (blockiert).",
                Some(
                    "Snapshots auf VMware konsolidieren und eigenstaendige VMDK exportieren."
                        .into(),
                ),
                StatusCode::FORBIDDEN,
            ));
        }

        Ok(ConversionInspection {
            format,
            virtual_size_bytes: virtual_size,
            actual_size_bytes: actual_size,
            has_backing_file: has_backing,
            safe: true,
        })
    }

    async fn estimate(
        &self,
        source_path: &Path,
        target_format: DiskFormat,
    ) -> Result<ConversionEstimate, RunnerError> {
        let info = self.inspect(source_path).await?;
        let est_bytes = match target_format {
            DiskFormat::Raw => info.virtual_size_bytes.max(info.actual_size_bytes),
            DiskFormat::Qcow2 => info.actual_size_bytes.max(1024 * 1024),
        };
        // Konservative Schaetzung: 100 MB/s
        let est_secs = (est_bytes / 100_000_000).max(1);
        Ok(ConversionEstimate {
            estimated_output_bytes: est_bytes,
            estimated_seconds: est_secs,
        })
    }

    async fn convert(&self, req: &ConversionRequest) -> Result<ConversionResult, RunnerError> {
        // 1. VMDK-Sicherheit und Staging-Grenze pruefen (arbeitet NUR auf verifizierten Kopien)
        inspect_vmdk_safety(&req.source_vmdk, Some(&self.staging_root))?;

        // 2. Zielpfad pruefen (kein Traversal/Symlink, StoragePathGuard)
        ensure_no_traversal_or_symlink(&req.target_file)?;
        if let Some(parent) = req.target_file.parent() {
            fs::create_dir_all(parent)?;
        }
        let partial_target = PathBuf::from(format!("{}.partial", req.target_file.display()));
        if let Some(guard) = &self.storage_guard {
            guard.check_write_target(None, Some(&self.staging_root), Some(&partial_target))?;
            guard.check_write_target(None, Some(&self.staging_root), Some(&req.target_file))?;
        }

        let qemu = self.require_qemu_img()?.to_path_buf();
        let src = req.source_vmdk.clone();
        let dst_partial = partial_target.clone();
        let target_fmt = req.target_format;

        let output = tokio::task::spawn_blocking(move || {
            Command::new(&qemu)
                .arg("convert")
                .arg("-f")
                .arg("vmdk")
                .arg("-O")
                .arg(target_fmt.as_str())
                .arg(&src)
                .arg(&dst_partial)
                .output()
        })
        .await
        .map_err(|e| RunnerError::Internal(format!("Join-Fehler bei qemu-img convert: {e}")))??;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(RunnerError::coded(
                MIG_CONV_FAILED,
                format!("qemu-img convert fehlgeschlagen: {}", stderr.trim()),
                Some("Staging-Speicherplatz und Quell-VMDK pruefen.".into()),
                StatusCode::INTERNAL_SERVER_ERROR,
            ));
        }

        // Atomar nach finalem Zielpfad umbenennen
        fs::rename(&partial_target, &req.target_file)?;

        let verify = self.verify(&req.target_file, req.target_format).await?;
        if !verify.valid {
            return Err(RunnerError::coded(
                MIG_CONV_FAILED,
                format!(
                    "Integritaetspruefung nach Konvertierung fehlgeschlagen: {}",
                    verify.details
                ),
                None,
                StatusCode::INTERNAL_SERVER_ERROR,
            ));
        }

        Ok(ConversionResult {
            output_path: req.target_file.clone(),
            format: req.target_format,
            size_bytes: verify.size_bytes,
            sha256: verify.sha256,
        })
    }

    async fn guest_adaptation(
        &self,
        req: &GuestAdaptationRequest,
    ) -> Result<GuestAdaptationReport, RunnerError> {
        match req.guest_os_family {
            GuestOsFamily::Windows => match req.policy {
                GuestAdaptationPolicy::VirtioVerifiedDrivers => {
                    if self.virtio_iso_path.is_none() || self.virt_v2v_path.is_none() {
                        return Err(RunnerError::coded(
                            MIG_VM_WINDOWS_VIRTIO_UNVERIFIED,
                            format!(
                                "Windows-VirtIO-Wechsel fuer VM '{}' blockiert: verifizierte VirtIO-Treiber-ISO oder virt-v2v fehlt.",
                                req.vm_stable_id
                            ),
                            Some("Entweder verifizierte VirtIO-Treiber im Gast/Host bereitstellen oder guest_adaptation_policy='emulated_fallback' (SATA + e1000e) waehlen.".into()),
                            StatusCode::PRECONDITION_FAILED,
                        ));
                    }
                    Ok(GuestAdaptationReport {
                        applied: true,
                        policy: req.policy,
                        target_disk_bus: TargetDiskBus::Scsi,
                        target_nic_model: TargetNicModel::Virtio,
                        notes: vec![
                            "Verifizierte Windows-VirtIO-Treiber vorhanden; SCSI/VirtIO freigegeben."
                                .to_string(),
                        ],
                    })
                }
                // Keine Host-Werkzeuge: Treiber liegen im Driver Store des Gasts; der
                // Orchestrator aktiviert sie zweiphasig (SATA-Boot mit VirtIO-Dummy-Disk).
                GuestAdaptationPolicy::VirtioPreinstalledDrivers => Ok(GuestAdaptationReport {
                    applied: true,
                    policy: req.policy,
                    target_disk_bus: TargetDiskBus::Scsi,
                    target_nic_model: TargetNicModel::Virtio,
                    notes: vec![
                        "Vorinstallierte Windows-VirtIO-Treiber: Ziel virtio-scsi-single + VirtIO-NIC, Aktivierung zweiphasig ueber SATA-Boot mit Dummy-Disk."
                            .to_string(),
                    ],
                }),
                GuestAdaptationPolicy::EmulatedFallback => Ok(GuestAdaptationReport {
                    applied: true,
                    policy: req.policy,
                    target_disk_bus: TargetDiskBus::Sata,
                    target_nic_model: TargetNicModel::E1000e,
                    notes: vec![
                        "Dokumentierter Emulated-Fallback aktiv: Windows bootet mit SATA-Disk und e1000e-NIC ohne ungetestete VirtIO-Umstellung."
                            .to_string(),
                    ],
                }),
                _ => Err(RunnerError::coded(
                    MIG_VM_WINDOWS_VIRTIO_UNVERIFIED,
                    format!(
                        "Windows-VM '{}' hat keine freigegebene Gastanpassungs-Richtlinie.",
                        req.vm_stable_id
                    ),
                    Some("'virtio_preinstalled_drivers', 'virtio_verified_drivers' oder 'emulated_fallback' setzen.".into()),
                    StatusCode::PRECONDITION_FAILED,
                )),
            },
            GuestOsFamily::Linux => Ok(GuestAdaptationReport {
                applied: true,
                policy: req.policy,
                target_disk_bus: TargetDiskBus::Scsi,
                target_nic_model: TargetNicModel::Virtio,
                notes: vec![
                    "Linux-Gast: virtio-scsi-single und VirtIO-NIC konfiguriert; Initramfs-Pruefung empfohlen."
                        .to_string(),
                ],
            }),
            _ => Ok(GuestAdaptationReport {
                applied: false,
                policy: req.policy,
                target_disk_bus: TargetDiskBus::Sata,
                target_nic_model: TargetNicModel::E1000,
                notes: vec![
                    "Konservativer Fallback (SATA + e1000) fuer unbekannte/andere Gast-OS-Familie."
                        .to_string(),
                ],
            }),
        }
    }

    async fn verify(
        &self,
        converted_path: &Path,
        expected_format: DiskFormat,
    ) -> Result<ConversionVerifyReport, RunnerError> {
        let qemu = self.require_qemu_img()?.to_path_buf();
        let path_buf = converted_path.to_path_buf();

        let (size_bytes, sha256) = tokio::task::spawn_blocking({
            let p = path_buf.clone();
            move || compute_file_sha256_and_size(&p)
        })
        .await
        .map_err(|e| RunnerError::Internal(format!("Join-Fehler bei SHA-256: {e}")))??;

        let details = match expected_format {
            DiskFormat::Qcow2 => {
                let p = path_buf.clone();
                let out = tokio::task::spawn_blocking(move || {
                    Command::new(&qemu)
                        .arg("check")
                        .arg("-f")
                        .arg("qcow2")
                        .arg(&p)
                        .output()
                })
                .await
                .map_err(|e| {
                    RunnerError::Internal(format!("Join-Fehler bei qemu-img check: {e}"))
                })??;
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    return Ok(ConversionVerifyReport {
                        path: path_buf,
                        format: expected_format,
                        valid: false,
                        size_bytes,
                        sha256,
                        details: format!("qemu-img check fehlgeschlagen: {}", stderr.trim()),
                    });
                }
                String::from_utf8_lossy(&out.stdout).trim().to_string()
            }
            DiskFormat::Raw => {
                let p = path_buf.clone();
                let out = tokio::task::spawn_blocking(move || {
                    Command::new(&qemu)
                        .arg("info")
                        .arg("--output=json")
                        .arg("-f")
                        .arg("raw")
                        .arg(&p)
                        .output()
                })
                .await
                .map_err(|e| {
                    RunnerError::Internal(format!("Join-Fehler bei qemu-img info: {e}"))
                })??;
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    return Ok(ConversionVerifyReport {
                        path: path_buf,
                        format: expected_format,
                        valid: false,
                        size_bytes,
                        sha256,
                        details: format!("qemu-img info (raw) fehlgeschlagen: {}", stderr.trim()),
                    });
                }
                "raw image verified".to_string()
            }
        };

        Ok(ConversionVerifyReport {
            path: path_buf,
            format: expected_format,
            valid: true,
            size_bytes,
            sha256,
            details,
        })
    }
}

/// Berechnet SHA-256 und Dateigroesse streaming-basiert ohne gesamte Datei in den RAM zu laden.
pub fn compute_file_sha256_and_size(path: &Path) -> Result<(u64, String), RunnerError> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((total, hex::encode(hasher.finalize())))
}

// ============================================================================
// Warm-Migration (M5): Delta-Patching der lokalen RAW-Staging-Images
// ============================================================================
//
// Die Staging-RAW-Datei je Disk ist das Patch-Ziel: Pre-Copy fuellt sie vollstaendig,
// jede Delta-Runde schreibt nur die per CBT gemeldeten Bereiche an denselben Offsets.
// Gelesen wird aus einer lokal nachgebauten VMDK-Kette (heruntergeladene Delta-Disk ->
// monolithicFlat-Deskriptor -> Staging-RAW) mit `qemu-img dd`, niemals ueber eine Shell.

use crate::providers::warm_traits::ChangedArea;

/// Maximale Blockgroesse fuer einen einzelnen `qemu-img dd`-Lesevorgang.
const WARM_READ_CHUNK: u64 = 64 * 1024 * 1024;

/// Erlaubte `createType`-Werte fuer heruntergeladene Delta-Deskriptoren.
const DELTA_CREATE_TYPES: &[&str] = &[
    "vmfssparse",
    "sesparse",
    "monolithicsparse",
    "twogbmaxextentsparse",
];

/// Erlaubte Extent-Typen in Delta-Deskriptoren.
const DELTA_EXTENT_KINDS: &[&str] = &["VMFSSPARSE", "SESPARSE", "SPARSE"];

/// Sortiert, schneidet und verschmilzt ueberlappende oder angrenzende Bereiche.
/// `max_gap` > 0 verbindet auch Bereiche mit kleiner Luecke (weniger `qemu-img`-Aufrufe).
pub fn coalesce_extents(areas: &[ChangedArea], max_gap: u64) -> Vec<ChangedArea> {
    let mut sorted: Vec<ChangedArea> = areas.iter().copied().filter(|a| a.length > 0).collect();
    sorted.sort();
    let mut out: Vec<ChangedArea> = Vec::with_capacity(sorted.len());
    for a in sorted {
        if let Some(last) = out.last_mut() {
            if a.start <= last.end().saturating_add(max_gap) {
                let end = last.end().max(a.end());
                last.length = end - last.start;
                continue;
            }
        }
        out.push(a);
    }
    out
}

/// Beschraenkt Bereiche auf die Disk-Kapazitaet (CBT darf nie ueber das Disk-Ende hinaus schreiben).
pub fn clamp_extents(areas: &[ChangedArea], capacity: u64) -> Vec<ChangedArea> {
    areas
        .iter()
        .filter(|a| a.start < capacity)
        .map(|a| ChangedArea {
            start: a.start,
            length: a.length.min(capacity - a.start),
        })
        .filter(|a| a.length > 0)
        .collect()
}

pub fn total_extent_bytes(areas: &[ChangedArea]) -> u64 {
    areas.iter().map(|a| a.length).sum()
}

/// Sequenznummer einer vSphere-changeId (`<uuid>/<seq>`), z.B. `52 de ... 4f/12` -> 12.
pub fn change_id_sequence(change_id: &str) -> Option<u64> {
    let (_, seq) = change_id.trim().rsplit_once('/')?;
    seq.trim().parse().ok()
}

/// Gueltige changeId fuer Delta-Abfragen: nicht leer, nicht `*`, mit `/<seq>`-Suffix.
pub fn is_valid_change_id(change_id: &str) -> bool {
    let t = change_id.trim();
    !t.is_empty()
        && t != "*"
        && !t.chars().any(|c| c.is_control() || c == '<' || c == '>')
        && change_id_sequence(t).is_some()
}

/// Eine Extent-Zeile eines VMDK-Text-Deskriptors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DescriptorExtent {
    pub access: String,
    pub sectors: u64,
    pub kind: String,
    pub file: Option<String>,
    pub offset: u64,
}

/// Liest `key=value` (Anfuehrungszeichen entfernt) aus einem Text-Deskriptor.
pub fn descriptor_value(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let (k, v) = l.trim().split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case(key)
            .then(|| v.trim().trim_matches('"').to_string())
    })
}

/// Parst alle Extent-Zeilen (`RW 2048 FLAT "x-flat.vmdk" 0`).
pub fn parse_descriptor_extents(text: &str) -> Vec<DescriptorExtent> {
    text.lines()
        .filter_map(|l| {
            let t = l.trim();
            let upper = t.to_ascii_uppercase();
            if !(upper.starts_with("RW ")
                || upper.starts_with("RDONLY ")
                || upper.starts_with("NOACCESS "))
            {
                return None;
            }
            let mut parts = t.split_whitespace();
            let access = parts.next()?.to_string();
            let sectors = parts.next()?.parse().ok()?;
            let kind = parts.next()?.to_ascii_uppercase();
            let file = extract_first_quoted(t).map(String::from);
            let offset = t
                .rsplit('"')
                .next()
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|o| o.parse().ok())
                .unwrap_or(0);
            Some(DescriptorExtent {
                access,
                sectors,
                kind,
                file,
                offset,
            })
        })
        .collect()
}

fn ensure_text_descriptor(text: &str, what: &str) -> Result<(), RunnerError> {
    if !text.contains("createType") {
        return Err(RunnerError::coded(
            MIG_SEC_VMDK_UNSAFE,
            format!("{what}: kein VMDK-Text-Deskriptor."),
            None,
            StatusCode::BAD_REQUEST,
        ));
    }
    let lower = text.to_ascii_lowercase();
    if let Some(scheme) = FORBIDDEN_BACKING_SCHEMES
        .iter()
        .find(|s| lower.contains(*s))
    {
        return Err(RunnerError::coded(
            MIG_SEC_VMDK_UNSAFE,
            format!("{what} enthaelt verbotenes Schema '{scheme}'."),
            None,
            StatusCode::FORBIDDEN,
        ));
    }
    Ok(())
}

/// Validiert einen heruntergeladenen Delta-Deskriptor und schreibt Parent-Hinweis und
/// Extent-Dateinamen auf lokale, fest vorgegebene Namen um (kein Pfad aus der Quelle
/// wird uebernommen, damit kein Traversal und kein Netzwerk-Backing moeglich ist).
pub fn rewrite_delta_descriptor(
    text: &str,
    local_parent: &str,
    local_extents: &[String],
) -> Result<String, RunnerError> {
    ensure_text_descriptor(text, "Delta-Deskriptor")?;
    let create_type = descriptor_value(text, "createType")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if !DELTA_CREATE_TYPES.contains(&create_type.as_str()) {
        return Err(RunnerError::coded(
            MIG_SEC_VMDK_UNSAFE,
            format!("Delta-Deskriptor hat nicht unterstuetzten createType '{create_type}'."),
            Some("Erwartet vmfsSparse oder seSparse (Snapshot-Delta).".into()),
            StatusCode::BAD_REQUEST,
        ));
    }
    if descriptor_value(text, "parentFileNameHint").is_none() {
        return Err(RunnerError::coded(
            MIG_SEC_VMDK_UNSAFE,
            "Delta-Deskriptor ohne parentFileNameHint (keine Snapshot-Delta-Disk).",
            None,
            StatusCode::BAD_REQUEST,
        ));
    }
    let extents = parse_descriptor_extents(text);
    if extents.is_empty() || extents.len() != local_extents.len() {
        return Err(RunnerError::coded(
            MIG_SEC_VMDK_UNSAFE,
            format!(
                "Delta-Deskriptor: {} Extents, {} lokale Namen.",
                extents.len(),
                local_extents.len()
            ),
            None,
            StatusCode::BAD_REQUEST,
        ));
    }
    for name in local_extents
        .iter()
        .map(String::as_str)
        .chain([local_parent])
    {
        if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
            return Err(RunnerError::coded(
                MIG_SEC_VMDK_UNSAFE,
                format!("Unsicherer lokaler Kettenname '{name}'."),
                None,
                StatusCode::BAD_REQUEST,
            ));
        }
    }
    let mut out = String::with_capacity(text.len() + 64);
    let mut idx = 0usize;
    for line in text.lines() {
        let t = line.trim();
        if let Some((k, _)) = t.split_once('=') {
            if k.trim().eq_ignore_ascii_case("parentFileNameHint") {
                out.push_str(&format!("parentFileNameHint=\"{local_parent}\"\n"));
                continue;
            }
        }
        let upper = t.to_ascii_uppercase();
        if upper.starts_with("RW ")
            || upper.starts_with("RDONLY ")
            || upper.starts_with("NOACCESS ")
        {
            let ext = &extents[idx];
            if !DELTA_EXTENT_KINDS.contains(&ext.kind.as_str()) {
                return Err(RunnerError::coded(
                    MIG_SEC_VMDK_UNSAFE,
                    format!("Delta-Extent-Typ '{}' wird nicht unterstuetzt.", ext.kind),
                    None,
                    StatusCode::BAD_REQUEST,
                ));
            }
            out.push_str(&format!(
                "{} {} {} \"{}\"\n",
                ext.access, ext.sectors, ext.kind, local_extents[idx]
            ));
            idx += 1;
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    Ok(out)
}

/// Schreibt einen monolithicFlat-Deskriptor, der eine lokale RAW-Datei (gleiches Verzeichnis)
/// als VMDK zugaenglich macht: Parent der lokalen Delta-Kette und Quelle fuer `convert`.
pub fn write_flat_descriptor(
    descriptor_path: &Path,
    raw_file_name: &str,
    size_bytes: u64,
    cid: Option<&str>,
) -> Result<(), RunnerError> {
    if raw_file_name.contains('/') || raw_file_name.contains("..") || raw_file_name.is_empty() {
        return Err(RunnerError::coded(
            MIG_SEC_VMDK_UNSAFE,
            format!("Unsicherer RAW-Dateiname '{raw_file_name}'."),
            None,
            StatusCode::BAD_REQUEST,
        ));
    }
    if size_bytes % 512 != 0 {
        return Err(RunnerError::coded(
            MIG_CONV_FAILED,
            format!("Disk-Groesse {size_bytes} ist kein Vielfaches von 512 Byte."),
            None,
            StatusCode::BAD_REQUEST,
        ));
    }
    let cid = cid
        .filter(|c| !c.is_empty() && c.chars().all(|ch| ch.is_ascii_hexdigit()))
        .unwrap_or("fffffffe");
    let sectors = size_bytes / 512;
    let text = format!(
        "# Disk DescriptorFile\nversion=1\nCID={cid}\nparentCID=ffffffff\ncreateType=\"monolithicFlat\"\n\n# Extent description\nRW {sectors} FLAT \"{raw_file_name}\" 0\n\n# The Disk Data Base\n#DDB\n\nddb.virtualHWVersion = \"4\"\nddb.adapterType = \"lsilogic\"\n"
    );
    ensure_no_traversal_or_symlink(descriptor_path)?;
    fs::write(descriptor_path, text)?;
    Ok(())
}

/// Legt eine duenn belegte RAW-Datei der Zielgroesse an (bzw. passt die Groesse an).
pub fn create_sparse_raw(path: &Path, size_bytes: u64) -> Result<(), RunnerError> {
    ensure_no_traversal_or_symlink(path)?;
    let f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(path)?;
    f.set_len(size_bytes)?;
    Ok(())
}

/// Schreibt `data` an `offset` in eine bestehende Datei (ohne Kuerzen).
pub fn write_at(path: &Path, offset: u64, data: &[u8]) -> Result<(), RunnerError> {
    use std::io::Write;
    let mut f = fs::OpenOptions::new().write(true).open(path)?;
    f.seek(SeekFrom::Start(offset))?;
    f.write_all(data)?;
    Ok(())
}

fn read_at(path: &Path, offset: u64, len: u64) -> Result<Vec<u8>, RunnerError> {
    let mut f = File::open(path)?;
    f.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; len as usize];
    f.read_exact(&mut buf)?;
    Ok(buf)
}

/// Pfad zu `qemu-img` (gleiche Suchreihenfolge wie die Capability-Erkennung).
pub fn qemu_img_path() -> Option<PathBuf> {
    find_binary(&["/usr/bin/qemu-img", "/usr/local/bin/qemu-img", "qemu-img"])
}

fn require_qemu_img_path() -> Result<PathBuf, RunnerError> {
    qemu_img_path().ok_or_else(|| {
        RunnerError::coded(
            MIG_CONV_TOOL_MISSING,
            "Das Werkzeug 'qemu-img' wurde auf diesem Host nicht gefunden.",
            Some("Paket 'qemu-utils' installieren (z.B. apt install qemu-utils).".into()),
            StatusCode::PRECONDITION_FAILED,
        )
    })
}

/// Groesste Zweierpotenz <= 1 MiB, die Start und Laenge teilt (mind. 512 Byte).
fn dd_block_size(area: ChangedArea) -> Option<u64> {
    if area.start % 512 != 0 || area.length % 512 != 0 || area.length == 0 {
        return None;
    }
    let mut bs = 1024 * 1024u64;
    while bs > 512 && (area.start % bs != 0 || area.length % bs != 0) {
        bs /= 2;
    }
    Some(bs)
}

/// Teilt Bereiche in Stuecke von hoechstens `WARM_READ_CHUNK` Bytes.
fn split_chunks(areas: &[ChangedArea]) -> Vec<ChangedArea> {
    let mut out = Vec::new();
    for a in areas {
        let mut start = a.start;
        let end = a.end();
        while start < end {
            let len = (end - start).min(WARM_READ_CHUNK);
            out.push(ChangedArea { start, length: len });
            start += len;
        }
    }
    out
}

/// Liest einen Bereich aus einer lokalen VMDK-Kette ueber `qemu-img dd`.
pub fn read_vmdk_chain_range(
    chain_vmdk: &Path,
    area: ChangedArea,
    tmp_dir: &Path,
) -> Result<Vec<u8>, RunnerError> {
    let qemu = require_qemu_img_path()?;
    let bs = dd_block_size(area).ok_or_else(|| {
        RunnerError::coded(
            MIG_CONV_FAILED,
            format!(
                "CBT-Bereich {}+{} ist nicht sektorausgerichtet.",
                area.start, area.length
            ),
            None,
            StatusCode::BAD_REQUEST,
        )
    })?;
    let tmp = tmp_dir.join(format!(
        "warm-read-{}-{}.part",
        area.start,
        uuid::Uuid::new_v4().simple()
    ));
    let out = Command::new(&qemu)
        .arg("dd")
        .arg("-f")
        .arg("vmdk")
        .arg("-O")
        .arg("raw")
        .arg(format!("bs={bs}"))
        .arg(format!("skip={}", area.start / bs))
        // qemu-img dd zaehlt `count` ab Imagebeginn (inkl. `skip`), nicht ab dem Skip-Offset.
        .arg(format!("count={}", area.end() / bs))
        .arg(format!("if={}", chain_vmdk.display()))
        .arg(format!("of={}", tmp.display()))
        .output()?;
    if !out.status.success() {
        let _ = fs::remove_file(&tmp);
        return Err(RunnerError::coded(
            MIG_CONV_FAILED,
            format!(
                "qemu-img dd aus Delta-Kette fehlgeschlagen: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
            Some("Heruntergeladene Delta-Disk und lokale Kette pruefen.".into()),
            StatusCode::INTERNAL_SERVER_ERROR,
        ));
    }
    let data = read_at(&tmp, 0, area.length);
    let _ = fs::remove_file(&tmp);
    data
}

/// Indizes fuer Stichproben, gleichmaessig ueber die Bereiche verteilt.
fn sample_indices(n: usize, samples: usize) -> Vec<usize> {
    if n == 0 || samples == 0 {
        return Vec::new();
    }
    let k = samples.min(n);
    let mut idx: Vec<usize> = (0..k).map(|i| i * n / k).collect();
    idx.push(n - 1);
    idx.sort_unstable();
    idx.dedup();
    idx
}

fn sample_mismatch(start: u64) -> RunnerError {
    RunnerError::coded(
        "MIG-WARM-PATCH-VERIFY-FAILED",
        format!("Stichprobe nach Delta-Patch bei Offset {start} weicht von der Quelle ab."),
        Some("Staging verwerfen und Warm-Lauf bzw. Cold-Migration neu starten.".into()),
        StatusCode::INTERNAL_SERVER_ERROR,
    )
}

/// Patcht die per CBT gemeldeten Bereiche aus einer lokalen VMDK-Kette in die Staging-RAW.
/// Jeder Bereich wird vollstaendig gelesen, bevor geschrieben wird: die RAW ist zugleich
/// unterstes Glied der Kette, unbelegte Grains liefern also unveraenderte Daten zurueck.
/// Liefert die Anzahl gepatchter Bytes.
pub fn patch_raw_from_vmdk_chain(
    chain_vmdk: &Path,
    raw_target: &Path,
    areas: &[ChangedArea],
    tmp_dir: &Path,
    verify_samples: usize,
) -> Result<u64, RunnerError> {
    let chunks = split_chunks(areas);
    let mut written = 0u64;
    for c in &chunks {
        let data = read_vmdk_chain_range(chain_vmdk, *c, tmp_dir)?;
        write_at(raw_target, c.start, &data)?;
        written += data.len() as u64;
    }
    File::open(raw_target)?.sync_all()?;
    for i in sample_indices(chunks.len(), verify_samples) {
        let c = chunks[i];
        let window = ChangedArea {
            start: c.start,
            length: c.length.min(64 * 1024),
        };
        let expected = read_vmdk_chain_range(chain_vmdk, window, tmp_dir)?;
        if read_at(raw_target, window.start, window.length)? != expected {
            return Err(sample_mismatch(window.start));
        }
    }
    Ok(written)
}

/// Kopiert nur die CBT-Bereiche aus einer vollstaendigen RAW (Fallback ueber ExportSnapshot).
pub fn patch_raw_from_raw(
    source_raw: &Path,
    raw_target: &Path,
    areas: &[ChangedArea],
    verify_samples: usize,
) -> Result<u64, RunnerError> {
    let chunks = split_chunks(areas);
    let mut written = 0u64;
    for c in &chunks {
        let data = read_at(source_raw, c.start, c.length)?;
        write_at(raw_target, c.start, &data)?;
        written += data.len() as u64;
    }
    File::open(raw_target)?.sync_all()?;
    for i in sample_indices(chunks.len(), verify_samples) {
        let c = chunks[i];
        let len = c.length.min(64 * 1024);
        if read_at(source_raw, c.start, len)? != read_at(raw_target, c.start, len)? {
            return Err(sample_mismatch(c.start));
        }
    }
    Ok(written)
}

/// Konvertiert eine verifizierte Staging-VMDK (z.B. streamOptimized aus ExportSnapshot) nach RAW.
pub fn convert_vmdk_to_raw(
    source_vmdk: &Path,
    target_raw: &Path,
    staging_root: &Path,
) -> Result<(), RunnerError> {
    inspect_vmdk_safety(source_vmdk, Some(staging_root))?;
    ensure_no_traversal_or_symlink(target_raw)?;
    let qemu = require_qemu_img_path()?;
    let partial = PathBuf::from(format!("{}.partial", target_raw.display()));
    let out = Command::new(&qemu)
        .arg("convert")
        .arg("-f")
        .arg("vmdk")
        .arg("-O")
        .arg("raw")
        .arg(source_vmdk)
        .arg(&partial)
        .output()?;
    if !out.status.success() {
        let _ = fs::remove_file(&partial);
        return Err(RunnerError::coded(
            MIG_CONV_FAILED,
            format!(
                "qemu-img convert (VMDK -> RAW-Staging) fehlgeschlagen: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
            None,
            StatusCode::INTERNAL_SERVER_ERROR,
        ));
    }
    fs::rename(&partial, target_raw)?;
    Ok(())
}

/// Prueft eine Staging-RAW: lesbar fuer `qemu-img info -f raw` und exakt `expected_size` gross.
pub fn verify_raw_image(path: &Path, expected_size: u64) -> Result<(), RunnerError> {
    let qemu = require_qemu_img_path()?;
    let out = Command::new(&qemu)
        .arg("info")
        .arg("--output=json")
        .arg("-f")
        .arg("raw")
        .arg(path)
        .output()?;
    if !out.status.success() {
        return Err(RunnerError::coded(
            MIG_CONV_FAILED,
            format!(
                "qemu-img info (Staging-RAW) fehlgeschlagen: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
            None,
            StatusCode::INTERNAL_SERVER_ERROR,
        ));
    }
    let parsed: Value = serde_json::from_slice(&out.stdout)?;
    let size = parsed
        .get("virtual-size")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if size != expected_size {
        return Err(RunnerError::coded(
            "MIG-WARM-PATCH-VERIFY-FAILED",
            format!(
                "Staging-RAW '{}' hat {size} Bytes, erwartet {expected_size}.",
                path.display()
            ),
            None,
            StatusCode::INTERNAL_SERVER_ERROR,
        ));
    }
    Ok(())
}

#[cfg(test)]
mod warm_tests {
    use super::*;

    fn a(start: u64, length: u64) -> ChangedArea {
        ChangedArea { start, length }
    }

    #[test]
    fn coalesce_merges_overlaps_and_adjacent() {
        let got = coalesce_extents(
            &[
                a(4096, 4096),
                a(0, 4096),
                a(10_000, 0),
                a(6000, 4000),
                a(65536, 512),
            ],
            0,
        );
        assert_eq!(got, vec![a(0, 10_000), a(65536, 512)]);
        let gapped = coalesce_extents(&[a(0, 512), a(1024, 512)], 512);
        assert_eq!(gapped, vec![a(0, 1536)]);
        assert!(coalesce_extents(&[], 0).is_empty());
    }

    #[test]
    fn clamp_and_total() {
        let got = clamp_extents(&[a(0, 100), a(900, 400), a(2000, 10)], 1000);
        assert_eq!(got, vec![a(0, 100), a(900, 100)]);
        assert_eq!(total_extent_bytes(&got), 200);
    }

    #[test]
    fn change_id_handling() {
        assert_eq!(
            change_id_sequence("52 de 7a 4f 11 22 33 44-55 66 77 88 99 aa bb cc/12"),
            Some(12)
        );
        assert!(is_valid_change_id("52 aa/3"));
        assert!(!is_valid_change_id("*"));
        assert!(!is_valid_change_id(""));
        assert!(!is_valid_change_id("52 aa"));
        assert!(!is_valid_change_id("52<x>/1"));
    }

    #[test]
    fn dd_block_size_alignment() {
        assert_eq!(dd_block_size(a(0, 2 * 1024 * 1024)), Some(1024 * 1024));
        assert_eq!(dd_block_size(a(65536, 65536)), Some(65536));
        assert_eq!(dd_block_size(a(512, 1024)), Some(512));
        assert_eq!(dd_block_size(a(100, 512)), None);
    }

    #[test]
    fn delta_descriptor_rewrite_is_strict() {
        let esxi = "# Disk DescriptorFile\nversion=1\nCID=aaaa\nparentCID=bbbb\ncreateType=\"seSparse\"\nparentFileNameHint=\"/vmfs/volumes/uuid/vm/vm.vmdk\"\n# Extent description\nRW 2048 SESPARSE \"vm-000001-sesparse.vmdk\"\n";
        let out = rewrite_delta_descriptor(esxi, "base.vmdk", &["d-x0.vmdk".to_string()]).unwrap();
        assert!(out.contains("parentFileNameHint=\"base.vmdk\""));
        assert!(out.contains("RW 2048 SESPARSE \"d-x0.vmdk\""));
        assert!(!out.contains("/vmfs/"));
        assert_eq!(descriptor_value(esxi, "parentCID").as_deref(), Some("bbbb"));

        let flat = "createType=\"vmfs\"\nRW 2048 VMFS \"vm-flat.vmdk\"\n";
        assert!(rewrite_delta_descriptor(flat, "b.vmdk", &["x".into()]).is_err());
        let net = esxi.replace("vm-000001-sesparse.vmdk", "nbd://evil/x");
        assert!(rewrite_delta_descriptor(&net, "b.vmdk", &["x".into()]).is_err());
        assert!(rewrite_delta_descriptor(esxi, "../b.vmdk", &["x".into()]).is_err());
        let ext = parse_descriptor_extents(
            "RW 100 FLAT \"a-flat.vmdk\" 0\nRW 50 FLAT \"b-flat.vmdk\" 7\n",
        );
        assert_eq!(ext.len(), 2);
        assert_eq!(ext[1].offset, 7);
        assert_eq!(ext[1].file.as_deref(), Some("b-flat.vmdk"));
    }
}
