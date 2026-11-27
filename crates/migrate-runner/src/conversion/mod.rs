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
                    Some("Entweder 'virtio_verified_drivers' oder 'emulated_fallback' setzen.".into()),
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
