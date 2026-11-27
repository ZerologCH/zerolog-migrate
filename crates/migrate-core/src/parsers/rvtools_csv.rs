use encoding_rs::{UTF_16BE, UTF_16LE, WINDOWS_1252};

use crate::diagnostics::{self, MIG_PARSE_ENCODING_FALLBACK, MIG_PARSE_LIMIT_EXCEEDED};
use crate::error::CoreError;
use crate::models::{Diagnostic, ParseResult};
use crate::parsers::limits::ParserLimits;
use crate::parsers::rvtools_common::{build_plan_from_tables, RvToolsSheetKind, SheetTable};

/// Parst eine oder mehrere benannte RVTools-CSV-Dateien (`Vec<(&str, &[u8])>`).
/// Unterstuetzt UTF-8 BOM, UTF-16 LE/BE BOM, Windows-1252 Fallback, CRLF/LF,
/// automatische Trennzeichenerkennung (`,`, `;`, `\t`) und korrektes CSV-Quoting.
pub fn parse_rvtools_csv_bundle(
    files: &[(&str, &[u8])],
    limits: &ParserLimits,
) -> Result<ParseResult, CoreError> {
    if files.is_empty() {
        return Err(CoreError::ParseError {
            format: "rvtools_csv".to_string(),
            message: "Keine CSV-Dateien fuer den Import uebergeben.".to_string(),
        });
    }

    let total_bytes: usize = files.iter().map(|(_, b)| b.len()).sum();
    if total_bytes > limits.max_input_bytes {
        return Err(CoreError::ParserLimitExceeded {
            code: MIG_PARSE_LIMIT_EXCEEDED.to_string(),
            message: format!(
                "CSV-Gesamtgroesse ({total_bytes} Bytes) ueberschreitet das Limit ({} Bytes).",
                limits.max_input_bytes
            ),
        });
    }

    let mut tables = Vec::new();
    let mut diagnostics_out = Vec::new();

    for &(filename, raw_bytes) in files {
        let (decoded, used_fallback) = decode_text_bytes(raw_bytes);
        if used_fallback {
            diagnostics_out.push(diagnostics::info(
                MIG_PARSE_ENCODING_FALLBACK,
                filename.to_string(),
                "parser",
                format!("Datei '{filename}' wurde mit Windows-1252-Fallback dekodiert."),
                "Die CSV-Datei war kein gueltiges UTF-8/UTF-16 und wurde deterministisch als Windows-1252 interpretiert.",
                "Sonderzeichen in VM- oder Datastore-Namen pruefen; bei Bedarf Export als UTF-8 wiederholen.",
            ));
        }

        let normalized = decoded.replace("\r\n", "\n").replace('\r', "\n");
        let delimiter = detect_delimiter(&normalized);

        let mut reader = csv::ReaderBuilder::new()
            .delimiter(delimiter)
            .flexible(true)
            .has_headers(true)
            .from_reader(normalized.as_bytes());

        let headers_rec = reader.headers().map_err(|e| CoreError::ParseError {
            format: "rvtools_csv".to_string(),
            message: format!("CSV-Header in '{filename}' fehlerhaft: {e}"),
        })?;
        let headers: Vec<String> = headers_rec.iter().map(|s| s.trim().to_string()).collect();
        if headers.iter().all(|h| h.is_empty()) {
            continue;
        }

        let Some(kind) = RvToolsSheetKind::from_name(filename)
            .or_else(|| RvToolsSheetKind::infer_from_headers(&headers))
        else {
            continue;
        };

        let mut rows = Vec::new();
        for rec in reader.records() {
            if rows.len() >= limits.max_rows_per_sheet {
                return Err(CoreError::ParserLimitExceeded {
                    code: MIG_PARSE_LIMIT_EXCEEDED.to_string(),
                    message: format!(
                        "CSV-Datei '{filename}' ueberschreitet das Zeilenlimit von {} Zeilen.",
                        limits.max_rows_per_sheet
                    ),
                });
            }
            let record = rec.map_err(|e| CoreError::ParseError {
                format: "rvtools_csv".to_string(),
                message: format!("Fehlerhafte CSV-Zeile in '{filename}': {e}"),
            })?;
            rows.push(record.iter().map(|s| s.to_string()).collect());
        }

        tables.push(SheetTable {
            kind,
            headers,
            rows,
        });
    }

    build_plan_from_tables(tables, "rvtools_csv", limits, diagnostics_out)
}

/// Dekodiert Bytes mit BOM-Erkennung (UTF-8, UTF-16 LE, UTF-16 BE) und Windows-1252 Fallback.
pub fn decode_text_bytes(bytes: &[u8]) -> (String, bool) {
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        if let Ok(s) = std::str::from_utf8(rest) {
            return (s.to_string(), false);
        }
    } else if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let (cow, _, _) = UTF_16LE.decode(rest);
        return (cow.into_owned(), false);
    } else if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        let (cow, _, _) = UTF_16BE.decode(rest);
        return (cow.into_owned(), false);
    }

    if let Ok(s) = std::str::from_utf8(bytes) {
        return (s.to_string(), false);
    }

    let (cow, _, _) = WINDOWS_1252.decode(bytes);
    (cow.into_owned(), true)
}

/// Erkennt das wahrscheinlichste CSV-Trennzeichen (`,`, `;`, `\t`) aus der ersten nicht-leeren Zeile
/// unter Beruecksichtigung von Anfuehrungszeichen.
pub fn detect_delimiter(text: &str) -> u8 {
    let header_line = text
        .lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("");

    let mut counts = [(b',', 0usize), (b';', 0usize), (b'\t', 0usize)];
    let mut in_quotes = false;
    for byte in header_line.bytes() {
        if byte == b'"' {
            in_quotes = !in_quotes;
        } else if !in_quotes {
            for (delim, count) in &mut counts {
                if byte == *delim {
                    *count += 1;
                }
            }
        }
    }

    counts
        .into_iter()
        .max_by_key(|&(_, count)| count)
        .filter(|&(_, count)| count > 0)
        .map(|(delim, _)| delim)
        .unwrap_or(b',')
}

/// Hilfsfunktion fuer Einzel-CSV-Parsing.
pub fn parse_rvtools_csv_single(
    filename: &str,
    bytes: &[u8],
    limits: &ParserLimits,
) -> Result<ParseResult, CoreError> {
    parse_rvtools_csv_bundle(&[(filename, bytes)], limits)
}

#[allow(dead_code)]
fn _assert_diag_type(_: &Diagnostic) {}
