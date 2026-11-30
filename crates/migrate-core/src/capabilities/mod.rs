use serde::{Deserialize, Serialize};

/// Unterstuetzungsstatus einer Plattform, Version oder Funktion.
/// Ungetestete Hypervisor-Versionen werden niemals als `supported` deklariert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportLevel {
    Supported,
    Unverified,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SourceCapabilities {
    pub inventory_read: bool,
    pub graceful_shutdown: bool,
    pub hard_poweroff: bool,
    pub http_nfc_export: bool,
    pub cbt_verified: bool,
    pub vddk_available: bool,
    pub resume_supported: bool,
    pub free_esxi_restricted: bool,
}

impl SourceCapabilities {
    /// Konvertiert die Faehigkeiten in kanonische Capability-Strings fuer `SourceInfo.capabilities`.
    pub fn to_strings(&self) -> Vec<String> {
        let mut caps = Vec::new();
        if self.inventory_read {
            caps.push("inventory_read".to_string());
        }
        if self.graceful_shutdown {
            caps.push("graceful_shutdown".to_string());
        }
        if self.hard_poweroff {
            caps.push("hard_poweroff".to_string());
        }
        if self.http_nfc_export {
            caps.push("http_nfc_export".to_string());
        }
        if self.cbt_verified {
            caps.push("cbt_verified".to_string());
        }
        if self.vddk_available {
            caps.push("vddk_available".to_string());
        }
        if self.resume_supported {
            caps.push("resume_supported".to_string());
        }
        if self.free_esxi_restricted {
            caps.push("free_esxi_restricted".to_string());
        }
        caps
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TargetCapabilities {
    pub api_token_auth: bool,
    pub vm_create: bool,
    pub disk_import: bool,
    pub storage_types: Vec<String>,
    pub sdn_zones: bool,
    pub pbs_backup_target: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ConverterCapabilities {
    pub qemu_img_available: bool,
    pub virt_v2v_available: bool,
    pub supported_input_formats: Vec<String>,
    pub supported_output_formats: Vec<String>,
    pub guest_adaptation_linux: bool,
    pub guest_adaptation_windows_virtio: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RunnerCapabilities {
    pub cold_migration: bool,
    pub warm_migration: bool,
    pub offline_planning: bool,
    pub backup_verify: bool,
    pub resumable_jobs: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityAssessment {
    pub component: String,
    pub version: Option<String>,
    pub level: SupportLevel,
    pub note: String,
}

fn parse_major_minor(version: &str) -> Option<(u32, u32)> {
    let cleaned = version.trim().trim_start_matches(['v', 'V']);
    let mut parts = cleaned.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts
        .next()
        .and_then(|p| {
            p.chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse()
                .ok()
        })
        .unwrap_or(0);
    Some((major, minor))
}

/// Bewertet eine VMware vCenter/ESXi Version ehrlich anhand nachgewiesener Kompatibilitaet.
/// Da kein externes VMware-Lab automatisiert verifiziert ist, werden bekannte Zielversionen
/// als `unverified` (nicht als `supported`) und EOL-Versionen (< 6.5) als `unsupported` eingestuft.
pub fn assess_vmware_version(version: Option<&str>) -> CompatibilityAssessment {
    let Some(ver) = version.map(str::trim).filter(|v| !v.is_empty()) else {
        return CompatibilityAssessment {
            component: "vmware".to_string(),
            version: None,
            level: SupportLevel::Unverified,
            note: "Keine VMware-Version angegeben. Kompatibilitaet muss vor dem Lauf im Ziel-Lab geprueft werden.".to_string(),
        };
    };

    match parse_major_minor(ver) {
        Some((major, minor)) if major < 6 || (major == 6 && minor < 5) => CompatibilityAssessment {
            component: "vmware".to_string(),
            version: Some(ver.to_string()),
            level: SupportLevel::Unsupported,
            note: "VMware-Versionen vor 6.5 werden nicht unterstuetzt (fehlende moderne TLS- und API-Standards).".to_string(),
        },
        Some((6, 5..=7)) | Some((7, _)) | Some((8, _)) => CompatibilityAssessment {
            component: "vmware".to_string(),
            version: Some(ver.to_string()),
            level: SupportLevel::Unverified,
            note: "Zielversion fuer SOAP/HTTP-NFC-Export implementiert, aber noch nicht gegen ein reales Lab dieser Version abgenommen.".to_string(),
        },
        _ => CompatibilityAssessment {
            component: "vmware".to_string(),
            version: Some(ver.to_string()),
            level: SupportLevel::Unverified,
            note: "Unbekannte oder neuere VMware-Version. Vor produktiver Migration ist ein Lab-Test erforderlich.".to_string(),
        },
    }
}

/// Bewertet eine Proxmox VE Version ehrlich anhand nachgewiesener Kompatibilitaet.
pub fn assess_proxmox_version(version: Option<&str>) -> CompatibilityAssessment {
    let Some(ver) = version.map(str::trim).filter(|v| !v.is_empty()) else {
        return CompatibilityAssessment {
            component: "proxmox_ve".to_string(),
            version: None,
            level: SupportLevel::Unverified,
            note:
                "Keine Proxmox-VE-Version angegeben. Zielcluster muss vor dem Lauf geprueft werden."
                    .to_string(),
        };
    };

    match parse_major_minor(ver) {
        Some((major, _)) if major < 7 => CompatibilityAssessment {
            component: "proxmox_ve".to_string(),
            version: Some(ver.to_string()),
            level: SupportLevel::Unsupported,
            note: "Proxmox VE Versionen vor 7.0 werden nicht unterstuetzt.".to_string(),
        },
        Some((7..=9, _)) => CompatibilityAssessment {
            component: "proxmox_ve".to_string(),
            version: Some(ver.to_string()),
            level: SupportLevel::Unverified,
            note: "Proxmox-VE-REST-API implementiert, aber noch nicht gegen ein reales Cluster dieser Version abgenommen.".to_string(),
        },
        _ => CompatibilityAssessment {
            component: "proxmox_ve".to_string(),
            version: Some(ver.to_string()),
            level: SupportLevel::Unverified,
            note: "Unbekannte Proxmox-VE-Version. Vor produktiver Migration ist ein Lab-Test erforderlich.".to_string(),
        },
    }
}

/// Bewertet Offline-Import- und Plan-Formate, die deterministisch getestet sind.
pub fn assess_offline_format(format: &str) -> CompatibilityAssessment {
    match format.trim().to_ascii_lowercase().as_str() {
        "rvtools_xlsx" | "rvtools_csv" | "vmx" | "plan_json_v1" => CompatibilityAssessment {
            component: format.to_string(),
            version: Some("1.0".to_string()),
            level: SupportLevel::Supported,
            note: "Deterministisch im Offline-Kern implementiert und automatisiert getestet."
                .to_string(),
        },
        "ovf" | "ova" => CompatibilityAssessment {
            component: format.to_string(),
            version: None,
            level: SupportLevel::Unsupported,
            note: "OVF/OVA-Direktimport ist in dieser Version nicht freigegeben.".to_string(),
        },
        _ => CompatibilityAssessment {
            component: format.to_string(),
            version: None,
            level: SupportLevel::Unverified,
            note: "Format ist nicht in der geprueften Offline-Kompatibilitaetsmatrix enthalten."
                .to_string(),
        },
    }
}

/// Liefert die vollstaendige Standard-Kompatibilitaetsmatrix fuer die Dokumentation und UI.
pub fn default_compatibility_matrix() -> Vec<CompatibilityAssessment> {
    vec![
        assess_offline_format("rvtools_xlsx"),
        assess_offline_format("rvtools_csv"),
        assess_offline_format("vmx"),
        assess_offline_format("plan_json_v1"),
        assess_vmware_version(Some("6.0")),
        assess_vmware_version(Some("7.0")),
        assess_vmware_version(Some("8.0")),
        assess_proxmox_version(Some("6.4")),
        assess_proxmox_version(Some("8.2")),
        CompatibilityAssessment {
            component: "migration_mode_cold".to_string(),
            version: Some("v1".to_string()),
            level: SupportLevel::Unverified,
            note: "Cold-Migration lokal gegen Fakes und reales qemu-img verifiziert; End-to-End Hypervisor-Lab steht aus.".to_string(),
        },
        CompatibilityAssessment {
            component: "migration_mode_warm".to_string(),
            version: Some("v1".to_string()),
            level: SupportLevel::Unverified,
            note: "Warm-Migration (CBT + Snapshots, automatischer Cold-Fallback) ist im Runner implementiert, aber noch nicht gegen ein reales vCenter abgenommen; nur mit Live-Quelle (vCenter/ESXi) verfuegbar.".to_string(),
        },
    ]
}
