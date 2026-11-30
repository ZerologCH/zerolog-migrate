use crate::models::{Diagnostic, DiagnosticSeverity};

/// Stabile Diagnosecodes fuer Plan-Schema und Migration.
pub const MIG_PLAN_LEGACY_MIGRATED: &str = "MIG-PLAN-LEGACY-MIGRATED";
pub const MIG_PLAN_NO_SELECTED_VMS: &str = "MIG-PLAN-NO-SELECTED-VMS";
pub const MIG_PLAN_INVALID_SETTINGS: &str = "MIG-PLAN-INVALID-SETTINGS";
pub const MIG_PLAN_NO_QUORUM: &str = "MIG-PLAN-NO-QUORUM";
pub const MIG_PLAN_STALE_VALIDATION: &str = "MIG-PLAN-STALE-VALIDATION";

/// Stabile Diagnosecodes fuer Parser (RVTools XLSX/CSV, VMX).
pub const MIG_PARSE_LIMIT_EXCEEDED: &str = "MIG-PARSE-LIMIT-EXCEEDED";
pub const MIG_PARSE_ZIP_BOMB: &str = "MIG-PARSE-ZIP-BOMB";
pub const MIG_PARSE_AMBIGUOUS_ID: &str = "MIG-PARSE-AMBIGUOUS-ID";
pub const MIG_PARSE_MISSING_SHEET: &str = "MIG-PARSE-MISSING-SHEET";
pub const MIG_PARSE_UNMAPPED_COLUMN: &str = "MIG-PARSE-UNMAPPED-COLUMN";
pub const MIG_PARSE_ENCODING_FALLBACK: &str = "MIG-PARSE-ENCODING-FALLBACK";
pub const MIG_PARSE_EXTERNAL_BACKING: &str = "MIG-PARSE-EXTERNAL-BACKING";
pub const MIG_PARSE_PARTIAL_DATA: &str = "MIG-PARSE-PARTIAL-DATA";

/// Stabile Diagnosecodes fuer Kapazitaetspruefungen.
pub const MIG_CAP_STORAGE_INSUFFICIENT: &str = "MIG-CAP-STORAGE-INSUFFICIENT";
pub const MIG_CAP_STORAGE_UNKNOWN: &str = "MIG-CAP-STORAGE-UNKNOWN";
pub const MIG_CAP_THIN_OVERCOMMIT: &str = "MIG-CAP-THIN-OVERCOMMIT";
pub const MIG_CAP_NODE_RAM_INSUFFICIENT: &str = "MIG-CAP-NODE-RAM-INSUFFICIENT";
pub const MIG_CAP_NODE_CPU_OVERCOMMIT: &str = "MIG-CAP-NODE-CPU-OVERCOMMIT";
pub const MIG_CAP_DISK_SIZE_UNKNOWN: &str = "MIG-CAP-DISK-SIZE-UNKNOWN";

/// Stabile Diagnosecodes fuer Netzwerk-Mapping und Zielnetzwerke.
pub const MIG_NET_UNMAPPED: &str = "MIG-NET-UNMAPPED";
pub const MIG_NET_BRIDGE_MISSING: &str = "MIG-NET-BRIDGE-MISSING";
pub const MIG_NET_BRIDGE_NOT_ON_NODE: &str = "MIG-NET-BRIDGE-NOT-ON-NODE";
pub const MIG_NET_VLAN_UNSUPPORTED: &str = "MIG-NET-VLAN-UNSUPPORTED";
pub const MIG_NET_TRUNK_UNSUPPORTED: &str = "MIG-NET-TRUNK-UNSUPPORTED";
pub const MIG_NET_MTU_MISMATCH: &str = "MIG-NET-MTU-MISMATCH";
pub const MIG_NET_MANAGEMENT_BRIDGE: &str = "MIG-NET-MANAGEMENT-BRIDGE";
pub const MIG_NET_MAC_COLLISION: &str = "MIG-NET-MAC-COLLISION";
pub const MIG_NET_AUTOMAP_AMBIGUOUS: &str = "MIG-NET-AUTOMAP-AMBIGUOUS";

/// Stabile Diagnosecodes fuer Storage-Mapping und Ziel-Storage.
pub const MIG_STOR_UNMAPPED: &str = "MIG-STOR-UNMAPPED";
pub const MIG_STOR_MISSING: &str = "MIG-STOR-MISSING";
pub const MIG_STOR_NOT_ON_NODE: &str = "MIG-STOR-NOT-ON-NODE";
pub const MIG_STOR_DENYLISTED: &str = "MIG-STOR-DENYLISTED";
pub const MIG_STOR_NOT_ALLOWLISTED: &str = "MIG-STOR-NOT-ALLOWLISTED";
pub const MIG_STOR_CONTENT_UNSUPPORTED: &str = "MIG-STOR-CONTENT-UNSUPPORTED";
pub const MIG_STOR_FORMAT_UNSUPPORTED: &str = "MIG-STOR-FORMAT-UNSUPPORTED";
pub const MIG_STOR_AUTOMAP_AMBIGUOUS: &str = "MIG-STOR-AUTOMAP-AMBIGUOUS";

/// Stabile Diagnosecodes fuer VM-Risiken, Hardware und Zielkonfiguration.
pub const MIG_VM_NODE_MISSING: &str = "MIG-VM-NODE-MISSING";
pub const MIG_VM_NODE_OFFLINE: &str = "MIG-VM-NODE-OFFLINE";
pub const MIG_VM_VMID_COLLISION: &str = "MIG-VM-VMID-COLLISION";
pub const MIG_VM_VMID_INVALID: &str = "MIG-VM-VMID-INVALID";
pub const MIG_VM_SNAPSHOTS_PRESENT: &str = "MIG-VM-SNAPSHOTS-PRESENT";
pub const MIG_VM_ISO_ATTACHED: &str = "MIG-VM-ISO-ATTACHED";
pub const MIG_VM_ISO_OMITTED_ON_TARGET: &str = "MIG-VM-ISO-OMITTED-ON-TARGET";
pub const MIG_VM_USB_PASSTHROUGH: &str = "MIG-VM-USB-PASSTHROUGH";
pub const MIG_VM_PCI_PASSTHROUGH: &str = "MIG-VM-PCI-PASSTHROUGH";
pub const MIG_VM_VGPU_UNSUPPORTED: &str = "MIG-VM-VGPU-UNSUPPORTED";
pub const MIG_VM_DISK_RDM: &str = "MIG-VM-DISK-RDM";
pub const MIG_VM_DISK_SHARED: &str = "MIG-VM-DISK-SHARED";
pub const MIG_VM_DISK_MULTIWRITER: &str = "MIG-VM-DISK-MULTIWRITER";
pub const MIG_VM_TPM_PRESENT: &str = "MIG-VM-TPM-PRESENT";
pub const MIG_VM_ENCRYPTED: &str = "MIG-VM-ENCRYPTED";
pub const MIG_VM_BITLOCKER: &str = "MIG-VM-BITLOCKER";
pub const MIG_VM_SECURE_BOOT: &str = "MIG-VM-SECURE-BOOT";
pub const MIG_VM_SUSPENDED: &str = "MIG-VM-SUSPENDED";
pub const MIG_VM_FIRMWARE_UNKNOWN: &str = "MIG-VM-FIRMWARE-UNKNOWN";
pub const MIG_VM_OS_UNKNOWN: &str = "MIG-VM-OS-UNKNOWN";
pub const MIG_VM_HA_ACTIVE: &str = "MIG-VM-HA-ACTIVE";
pub const MIG_VM_WINDOWS_VIRTIO_UNVERIFIED: &str = "MIG-VM-WINDOWS-VIRTIO-UNVERIFIED";
pub const MIG_VM_WINDOWS_VIRTIO_PREINSTALLED: &str = "MIG-VM-WINDOWS-VIRTIO-PREINSTALLED";
pub const MIG_VM_SPECIAL_WORKLOAD: &str = "MIG-VM-SPECIAL-WORKLOAD";
pub const MIG_VM_EXTERNAL_BACKING: &str = "MIG-VM-EXTERNAL-BACKING";

/// Stabile Diagnosecodes fuer Abhaengigkeiten und Migrationsgruppen.
pub const MIG_DEP_CYCLE: &str = "MIG-DEP-CYCLE";
pub const MIG_DEP_UNKNOWN_REF: &str = "MIG-DEP-UNKNOWN-REF";
pub const MIG_DEP_UNSELECTED_REF: &str = "MIG-DEP-UNSELECTED-REF";

/// Stabile Diagnosecodes fuer Sicherheit, Quelle, Backup und Modus.
pub const MIG_SEC_SECRET_BLOCKED: &str = "MIG-SEC-SECRET-BLOCKED";
pub const MIG_SEC_INVALID_IDENTIFIER: &str = "MIG-SEC-INVALID-IDENTIFIER";
pub const MIG_SRC_FREE_ESXI: &str = "MIG-SRC-FREE-ESXI";
pub const MIG_SRC_UNVERIFIED_VERSION: &str = "MIG-SRC-UNVERIFIED-VERSION";
pub const MIG_BACKUP_DISABLED: &str = "MIG-BACKUP-DISABLED";
pub const MIG_BACKUP_TARGET_MISSING: &str = "MIG-BACKUP-TARGET-MISSING";
pub const MIG_MODE_WARM_UNSUPPORTED: &str = "MIG-MODE-WARM-UNSUPPORTED";

/// Stabile Diagnosecodes fuer die Mehrmodus-/Warm-Migration (Phase 3).
pub const MIG_MODE_WARM_CBT_DISABLED: &str = "MIG-MODE-WARM-CBT-DISABLED";

/// Stabile Diagnosecodes fuer den N+1-Placement-Solver (Phase 3).
pub const MIG_PLACE_NO_CAPACITY: &str = "MIG-PLACE-NO-CAPACITY";
pub const MIG_PLACE_RULE_CONFLICT: &str = "MIG-PLACE-RULE-CONFLICT";
pub const MIG_PLACE_NO_NODES: &str = "MIG-PLACE-NO-NODES";
pub const MIG_PLACE_N1_VIOLATION: &str = "MIG-PLACE-N1-VIOLATION";
pub const MIG_PLACE_UNKNOWN_VM: &str = "MIG-PLACE-UNKNOWN-VM";
pub const MIG_PLACE_UNKNOWN_NODE: &str = "MIG-PLACE-UNKNOWN-NODE";
pub const MIG_PLACE_NO_CLUSTER: &str = "MIG-PLACE-NO-CLUSTER";

/// Stabile Diagnosecodes fuer die HA/DRS-Uebersetzung (Phase 3).
pub const MIG_HA_NO_VMID: &str = "MIG-HA-NO-VMID";
pub const MIG_HA_HOST_UNMAPPED: &str = "MIG-HA-HOST-UNMAPPED";
pub const MIG_HA_NEG_AFFINITY_DEGRADED: &str = "MIG-HA-NEG-AFFINITY-DEGRADED";
pub const MIG_HA_RESTART_PRIORITY: &str = "MIG-HA-RESTART-PRIORITY";
pub const MIG_HA_ISOLATION_RESPONSE: &str = "MIG-HA-ISOLATION-RESPONSE";
pub const MIG_HA_VM_DISABLED: &str = "MIG-HA-VM-DISABLED";
pub const MIG_HA_GROUP_CONFLICT: &str = "MIG-HA-GROUP-CONFLICT";
pub const MIG_HA_HOST_ANTI_AS_AFFINITY: &str = "MIG-HA-HOST-ANTI-AS-AFFINITY";
pub const MIG_HA_RULE_UNKNOWN_VM: &str = "MIG-HA-RULE-UNKNOWN-VM";

/// Stabile Diagnosecodes fuer die Cutover-/Wellenplanung (Phase 3).
pub const MIG_CUTOVER_WAVE_OVER_WINDOW: &str = "MIG-CUTOVER-WAVE-OVER-WINDOW";
pub const MIG_CUTOVER_CBT_ENABLE: &str = "MIG-CUTOVER-CBT-ENABLE";
pub const MIG_CUTOVER_UNGROUPED: &str = "MIG-CUTOVER-UNGROUPED";
pub const MIG_CUTOVER_NO_DISK_SIZE: &str = "MIG-CUTOVER-NO-DISK-SIZE";

/// Erstellt eine Diagnose mit allen Pflichtfeldern.
pub fn diagnostic(
    code: impl Into<String>,
    severity: DiagnosticSeverity,
    object_id: impl Into<String>,
    object_type: impl Into<String>,
    message: impl Into<String>,
    cause: impl Into<String>,
    remediation: impl Into<String>,
) -> Diagnostic {
    Diagnostic {
        code: code.into(),
        severity,
        object_id: object_id.into(),
        object_type: object_type.into(),
        message: message.into(),
        cause: cause.into(),
        remediation: remediation.into(),
    }
}

/// Erstellt eine Blocker-Diagnose.
pub fn blocker(
    code: impl Into<String>,
    object_id: impl Into<String>,
    object_type: impl Into<String>,
    message: impl Into<String>,
    cause: impl Into<String>,
    remediation: impl Into<String>,
) -> Diagnostic {
    diagnostic(
        code,
        DiagnosticSeverity::Blocker,
        object_id,
        object_type,
        message,
        cause,
        remediation,
    )
}

/// Erstellt eine Warnungs-Diagnose.
pub fn warning(
    code: impl Into<String>,
    object_id: impl Into<String>,
    object_type: impl Into<String>,
    message: impl Into<String>,
    cause: impl Into<String>,
    remediation: impl Into<String>,
) -> Diagnostic {
    diagnostic(
        code,
        DiagnosticSeverity::Warning,
        object_id,
        object_type,
        message,
        cause,
        remediation,
    )
}

/// Erstellt eine Informations-Diagnose.
pub fn info(
    code: impl Into<String>,
    object_id: impl Into<String>,
    object_type: impl Into<String>,
    message: impl Into<String>,
    cause: impl Into<String>,
    remediation: impl Into<String>,
) -> Diagnostic {
    diagnostic(
        code,
        DiagnosticSeverity::Info,
        object_id,
        object_type,
        message,
        cause,
        remediation,
    )
}

/// Prueft, ob ein Diagnosecode dem kanonischen Muster `^MIG-[A-Z0-9-]+$` entspricht.
pub fn is_valid_code(code: &str) -> bool {
    if !code.starts_with("MIG-") || code.len() <= 4 {
        return false;
    }
    code[4..]
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
}
