use std::io::Cursor;

use zip::ZipArchive;

use crate::diagnostics::{MIG_PARSE_LIMIT_EXCEEDED, MIG_PARSE_ZIP_BOMB};
use crate::error::CoreError;

/// Harte Sicherheitslimits fuer alle Offline-Parser (XLSX, CSV, VMX).
#[derive(Debug, Clone, PartialEq)]
pub struct ParserLimits {
    pub max_input_bytes: usize,
    pub max_uncompressed_bytes: u64,
    pub max_zip_entries: usize,
    pub max_compression_ratio: f64,
    pub max_rows_per_sheet: usize,
    pub max_vms: usize,
}

impl Default for ParserLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 32 * 1024 * 1024,         // 32 MiB
            max_uncompressed_bytes: 128 * 1024 * 1024, // 128 MiB
            max_zip_entries: 256,
            max_compression_ratio: 100.0,
            max_rows_per_sheet: 50_000,
            max_vms: 10_000,
        }
    }
}

/// Prueft die Eingabegroesse gegen `limits.max_input_bytes`.
pub fn check_input_size(bytes: &[u8], limits: &ParserLimits) -> Result<(), CoreError> {
    if bytes.len() > limits.max_input_bytes {
        return Err(CoreError::ParserLimitExceeded {
            code: MIG_PARSE_LIMIT_EXCEEDED.to_string(),
            message: format!(
                "Eingabedatei ist {} Bytes gross und ueberschreitet das Limit von {} Bytes.",
                bytes.len(),
                limits.max_input_bytes
            ),
        });
    }
    Ok(())
}

/// Prueft das ZIP Central Directory eines XLSX-Archivs vor dem Oeffnen durch `calamine`.
/// Verhindert Zip-Bombs, uebermaessige Entry-Anzahl, Path Traversal und extreme Kompressionsraten.
pub fn inspect_zip_limits(bytes: &[u8], limits: &ParserLimits) -> Result<(), CoreError> {
    check_input_size(bytes, limits)?;

    let cursor = Cursor::new(bytes);
    let mut archive = ZipArchive::new(cursor).map_err(|e| CoreError::ParseError {
        format: "rvtools_xlsx".to_string(),
        message: format!("Ungueltiges ZIP/XLSX-Archiv: {e}"),
    })?;

    if archive.len() > limits.max_zip_entries {
        return Err(CoreError::ParserLimitExceeded {
            code: MIG_PARSE_ZIP_BOMB.to_string(),
            message: format!(
                "ZIP-Archiv enthaelt {} Eintraege (Limit: {}).",
                archive.len(),
                limits.max_zip_entries
            ),
        });
    }

    let mut total_uncompressed: u64 = 0;

    for idx in 0..archive.len() {
        let entry = archive
            .by_index_raw(idx)
            .map_err(|e| CoreError::ParseError {
                format: "rvtools_xlsx".to_string(),
                message: format!("ZIP-Eintrag {idx} konnte nicht gelesen werden: {e}"),
            })?;

        let name = entry.name();
        if has_unsafe_zip_path(name) {
            return Err(CoreError::ParserLimitExceeded {
                code: MIG_PARSE_ZIP_BOMB.to_string(),
                message: format!("Unsicherer ZIP-Pfad abgelehnt (Path Traversal): '{name}'."),
            });
        }

        let uncompressed = entry.size();
        let compressed = entry.compressed_size();

        if uncompressed > 0 && compressed == 0 {
            return Err(CoreError::ParserLimitExceeded {
                code: MIG_PARSE_ZIP_BOMB.to_string(),
                message: format!(
                    "Verdaechtiger ZIP-Eintrag '{name}' mit komprimierter Groesse 0 bei {uncompressed} Bytes unkomprimiert."
                ),
            });
        }

        total_uncompressed = total_uncompressed.saturating_add(uncompressed);
        if total_uncompressed > limits.max_uncompressed_bytes {
            return Err(CoreError::ParserLimitExceeded {
                code: MIG_PARSE_ZIP_BOMB.to_string(),
                message: format!(
                    "Unkomprimierte Gesamtgroesse ({total_uncompressed} Bytes) ueberschreitet das Limit von {} Bytes.",
                    limits.max_uncompressed_bytes
                ),
            });
        }

        if uncompressed > 16 * 1024 {
            let ratio = uncompressed as f64 / compressed.max(1) as f64;
            if ratio > limits.max_compression_ratio {
                return Err(CoreError::ParserLimitExceeded {
                    code: MIG_PARSE_ZIP_BOMB.to_string(),
                    message: format!(
                        "ZIP-Eintrag '{name}' ueberschreitet die maximale Kompressionsrate ({ratio:.1}x > {:.1}x).",
                        limits.max_compression_ratio
                    ),
                });
            }
        }
    }

    if total_uncompressed > 32 * 1024 {
        let overall_ratio = total_uncompressed as f64 / bytes.len().max(1) as f64;
        if overall_ratio > limits.max_compression_ratio {
            return Err(CoreError::ParserLimitExceeded {
                code: MIG_PARSE_ZIP_BOMB.to_string(),
                message: format!(
                    "Gesamt-Kompressionsrate des Archivs ({overall_ratio:.1}x) ueberschreitet das Limit ({:.1}x).",
                    limits.max_compression_ratio
                ),
            });
        }
    }

    Ok(())
}

fn has_unsafe_zip_path(name: &str) -> bool {
    if name.contains('\0') || name.starts_with('/') || name.starts_with('\\') {
        return true;
    }
    if name.len() >= 2 && name.as_bytes()[1] == b':' {
        return true;
    }
    name.split(['/', '\\']).any(|seg| seg == "..")
}
