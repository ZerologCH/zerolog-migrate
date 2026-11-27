use std::io::Cursor;

use calamine::{Data, Reader, Xlsx};

use crate::diagnostics::MIG_PARSE_LIMIT_EXCEEDED;
use crate::error::CoreError;
use crate::models::ParseResult;
use crate::parsers::limits::{inspect_zip_limits, ParserLimits};
use crate::parsers::rvtools_common::{build_plan_from_tables, RvToolsSheetKind, SheetTable};

/// Parst ein RVTools `.xlsx`-Workbook sicher aus einem Byte-Slice.
/// Prueft das ZIP Central Directory strikt vor dem Oeffnen mit `calamine`
/// und wertet keinerlei Formeln oder externe Links aus.
pub fn parse_rvtools_xlsx(bytes: &[u8], limits: &ParserLimits) -> Result<ParseResult, CoreError> {
    inspect_zip_limits(bytes, limits)?;

    let cursor = Cursor::new(bytes);
    let mut workbook: Xlsx<Cursor<&[u8]>> =
        calamine::open_workbook_from_rs(cursor).map_err(|e| CoreError::ParseError {
            format: "rvtools_xlsx".to_string(),
            message: format!("XLSX-Workbook konnte nicht geoeffnet werden: {e}"),
        })?;

    let sheet_names = workbook.sheet_names();
    let mut tables = Vec::new();

    for name in sheet_names {
        let range = match workbook.worksheet_range(&name) {
            Ok(r) => r,
            Err(e) => {
                return Err(CoreError::ParseError {
                    format: "rvtools_xlsx".to_string(),
                    message: format!("Tabellenblatt '{name}' konnte nicht gelesen werden: {e}"),
                });
            }
        };

        let mut rows_iter = range.rows();
        let Some(header_row) = rows_iter.next() else {
            continue;
        };
        let headers: Vec<String> = header_row.iter().map(cell_to_string).collect();
        if headers.iter().all(|h| h.trim().is_empty()) {
            continue;
        }

        let Some(kind) = RvToolsSheetKind::from_name(&name)
            .or_else(|| RvToolsSheetKind::infer_from_headers(&headers))
        else {
            continue;
        };

        let mut rows = Vec::new();
        for row in rows_iter {
            if rows.len() >= limits.max_rows_per_sheet {
                return Err(CoreError::ParserLimitExceeded {
                    code: MIG_PARSE_LIMIT_EXCEEDED.to_string(),
                    message: format!(
                        "Tabellenblatt '{name}' ueberschreitet das Zeilenlimit von {} Zeilen.",
                        limits.max_rows_per_sheet
                    ),
                });
            }
            rows.push(row.iter().map(cell_to_string).collect());
        }

        tables.push(SheetTable {
            kind,
            headers,
            rows,
        });
    }

    build_plan_from_tables(tables, "rvtools_xlsx", limits, Vec::new())
}

fn cell_to_string(cell: &Data) -> String {
    match cell {
        Data::Empty => String::new(),
        Data::String(s) => s.clone(),
        Data::Int(i) => i.to_string(),
        Data::Float(f) => {
            if f.fract() == 0.0 && f.abs() < 1e15 {
                format!("{}", *f as i64)
            } else {
                f.to_string()
            }
        }
        Data::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Data::DateTime(dt) => dt.to_string(),
        Data::DateTimeIso(s) | Data::DurationIso(s) => s.clone(),
        Data::Error(_) => String::new(),
    }
}
