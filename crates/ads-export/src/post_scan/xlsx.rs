//! Post-scan streaming `XLSX` exporter powered by `rust_xlsxwriter` in `constant_memory` mode.
//!
//! Produces 4 localized worksheets (`Summary`, `Affected Objects`, `Distinct Values`, `Findings`),
//! automatically rolling `Findings` overflow onto `Findings (2)`, `Findings (3)`, ... when
//! `options.xlsx_max_rows_per_sheet` (default [`super::XLSX_MAX_ROWS_PER_SHEET`]) is reached.

use std::io::Write;

use ads_config::Localizer;
use ads_store::{DistinctStreamError, ScanMeta, ScanStore};
use rust_xlsxwriter::{Workbook, Worksheet};

use crate::error::ExportError;
use crate::format_util::{
    csv_context_header, format_hmac_hex, format_locator, is_ru_locale, localized_object_status,
    localized_scan_status, localized_severity,
};

use super::{
    ManifestMetaTable, PostScanExportOptions, VisibleExportCounts, XLSX_MAX_ROWS_PER_SHEET,
    completed_distinct_count, compute_visible_export_counts, for_each_affected_finding,
    for_each_affected_object, resolve_distinct_raw_value, resolve_finding_raw_value,
};

const EXCEL_MAX_SHEET_NAME_CHARS: usize = 31;
const EXCEL_MAX_CELL_CHARS: usize = 32_767;

fn sanitize_sheet_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| match c {
            '[' | ']' | ':' | '*' | '?' | '/' | '\\' => '_',
            _ => c,
        })
        .take(EXCEL_MAX_SHEET_NAME_CHARS)
        .collect();
    if cleaned.is_empty() {
        String::from("Sheet")
    } else {
        cleaned
    }
}

fn format_overflow_sheet_name(base: &str, part: usize) -> String {
    let cleaned_base: String = base
        .chars()
        .map(|c| match c {
            '[' | ']' | ':' | '*' | '?' | '/' | '\\' => '_',
            _ => c,
        })
        .collect();
    if part <= 1 {
        let truncated: String = cleaned_base
            .chars()
            .take(EXCEL_MAX_SHEET_NAME_CHARS)
            .collect();
        return if truncated.is_empty() {
            String::from("Findings")
        } else {
            truncated
        };
    }
    let suffix = format!(" ({part})");
    let suffix_chars = suffix.chars().count();
    let max_base_chars = EXCEL_MAX_SHEET_NAME_CHARS.saturating_sub(suffix_chars);
    let prefix: String = cleaned_base.chars().take(max_base_chars).collect();
    format!("{prefix}{suffix}")
}

fn write_cell_str(
    sheet: &mut Worksheet,
    row: u32,
    col: u16,
    value: &str,
) -> Result<(), ExportError> {
    if value.chars().count() <= EXCEL_MAX_CELL_CHARS {
        sheet.write_string(row, col, value)?;
    } else {
        let truncated: String = value.chars().take(EXCEL_MAX_CELL_CHARS).collect();
        sheet.write_string(row, col, truncated)?;
    }
    Ok(())
}

fn write_header_row(sheet: &mut Worksheet, headers: &[String]) -> Result<(), ExportError> {
    for (idx, h) in headers.iter().enumerate() {
        let col = u16::try_from(idx).unwrap_or(u16::MAX);
        write_cell_str(sheet, 0, col, h)?;
    }
    Ok(())
}

fn write_str_row(sheet: &mut Worksheet, row: u32, cells: &[&str]) -> Result<(), ExportError> {
    for (idx, cell) in cells.iter().enumerate() {
        let col = u16::try_from(idx).unwrap_or(u16::MAX);
        write_cell_str(sheet, row, col, cell)?;
    }
    Ok(())
}

fn write_summary_sheet(
    workbook: &mut Workbook,
    store: &ScanStore,
    meta: &ScanMeta,
    l: &Localizer,
    visible: Option<&VisibleExportCounts>,
) -> Result<(), ExportError> {
    let ru = is_ru_locale(l);
    let summary = store.scan_summary();
    let discovery = store.discovery_stats();
    let faults = store.plugin_faults();
    let affected_objects = visible.map_or(summary.affected_objects, |v| v.affected_objects);
    let clean_objects = visible.map_or(summary.clean_objects, |v| {
        summary
            .clean_objects
            .saturating_add(summary.affected_objects.saturating_sub(v.affected_objects))
    });
    let total_findings = visible.map_or(summary.total_occurrences, |v| v.total_findings);
    let distinct_count = match visible {
        Some(v) => v.distinct_values,
        None => completed_distinct_count(store, meta),
    };

    let sheet = workbook.add_worksheet_with_constant_memory();
    sheet.set_name(sanitize_sheet_name(&l.t("report-sheet-summary")))?;

    let mut row = 0u32;
    let title = l.t("report-title");
    write_str_row(sheet, row, &[&title])?;
    row += 1;

    let read_plan = format!("{:?}", meta.read_plan);
    let status_str = localized_scan_status(l, meta.status);
    let untrusted_label = if ru {
        "Разрешены недоверенные паки"
    } else {
        "Untrusted Packs Allowed"
    };
    let untrusted_val = if meta.untrusted_packs_allowed {
        if meta.untrusted_pack_ids.is_empty() {
            String::from("true")
        } else {
            format!("true ({})", meta.untrusted_pack_ids.join(", "))
        }
    } else {
        String::from("false")
    };

    let kv_rows: Vec<(String, String)> = vec![
        (l.t("report-scan-ulid"), meta.scan_ulid.clone()),
        (l.t("cli-summary-status"), status_str),
        (l.t("report-scan-profile"), meta.scan_profile.clone()),
        (l.t("report-read-plan"), read_plan),
        (String::from(untrusted_label), untrusted_val),
        (
            l.t("report-kpi-total-objects"),
            summary.stats.discovered_total.count.to_string(),
        ),
        (
            l.t("report-kpi-affected-objects"),
            affected_objects.to_string(),
        ),
        (l.t("report-kpi-clean-objects"), clean_objects.to_string()),
        (
            l.t("report-kpi-skipped-objects"),
            summary.skipped_objects.to_string(),
        ),
        (
            l.t("report-kpi-errored-objects"),
            summary.errored_objects.to_string(),
        ),
        (l.t("report-kpi-total-findings"), total_findings.to_string()),
        (
            l.t("report-kpi-distinct-values"),
            distinct_count.map_or_else(|| l.t("report-distinct-paused-note"), |v| v.to_string()),
        ),
    ];

    for (k, v) in &kv_rows {
        write_str_row(sheet, row, &[k, v])?;
        row += 1;
    }

    if let Some(ds) = discovery {
        let selected_label = if ru {
            "Выбрано для скана"
        } else {
            "Selected for Scan"
        };
        let selected_val = format!(
            "{} ({} B)",
            ds.selected_for_scan.count, ds.selected_for_scan.bytes
        );
        write_str_row(sheet, row, &[selected_label, &selected_val])?;
        row += 1;
    }

    write_summary_faults(sheet, row, &faults, l, ru)
}

fn write_summary_faults(
    sheet: &mut Worksheet,
    mut row: u32,
    faults: &[ads_types::PluginFaultSummary],
    l: &Localizer,
    ru: bool,
) -> Result<(), ExportError> {
    if faults.is_empty() {
        return Ok(());
    }
    row += 1;
    let plugin_hdr = if ru { "Плагин" } else { "Plugin" };
    let count_hdr = l.t("report-col-count");
    let disabled_hdr = if ru { "Отключён" } else { "Disabled" };
    let err_hdr = if ru {
        "Последняя ошибка"
    } else {
        "Last Error"
    };
    write_str_row(sheet, row, &[plugin_hdr, &count_hdr, disabled_hdr, err_hdr])?;
    row += 1;
    for fault in faults {
        let count_str = fault.fault_count.to_string();
        let disabled_str = fault.disabled_faulted.to_string();
        let err_str = fault.last_error.as_deref().unwrap_or("");
        write_str_row(
            sheet,
            row,
            &[&fault.plugin_id, &count_str, &disabled_str, err_str],
        )?;
        row += 1;
    }
    Ok(())
}

struct PagedXlsxSheet<'w> {
    workbook: &'w mut Workbook,
    base_name: String,
    headers: Vec<String>,
    max_rows_per_sheet: u32,
    sheet_part: usize,
    next_row: u32,
}

impl<'w> PagedXlsxSheet<'w> {
    fn open(
        workbook: &'w mut Workbook,
        base_name: String,
        headers: Vec<String>,
        max_rows_per_sheet: u32,
    ) -> Result<Self, ExportError> {
        let mut paged = Self {
            workbook,
            base_name,
            headers,
            max_rows_per_sheet: max_rows_per_sheet.clamp(2, XLSX_MAX_ROWS_PER_SHEET),
            sheet_part: 0,
            next_row: 0,
        };
        paged.start_next_sheet()?;
        Ok(paged)
    }

    fn start_next_sheet(&mut self) -> Result<(), ExportError> {
        self.sheet_part += 1;
        let name = format_overflow_sheet_name(&self.base_name, self.sheet_part);
        let sheet = self.workbook.add_worksheet_with_constant_memory();
        sheet.set_name(name)?;
        write_header_row(sheet, &self.headers)?;
        self.next_row = 1;
        Ok(())
    }

    fn write_row(&mut self, cells: &[&str]) -> Result<(), ExportError> {
        if self.next_row >= self.max_rows_per_sheet {
            self.start_next_sheet()?;
        }
        let sheet =
            self.workbook.worksheets_mut().last_mut().ok_or_else(|| {
                ExportError::Io(std::io::Error::other("missing active worksheet"))
            })?;
        write_str_row(sheet, self.next_row, cells)?;
        self.next_row += 1;
        Ok(())
    }
}

fn write_affected_objects_sheet(
    workbook: &mut Workbook,
    store: &ScanStore,
    l: &Localizer,
    visible: Option<&VisibleExportCounts>,
) -> Result<(), ExportError> {
    let headers = vec![
        l.t("report-col-object-id"),
        l.t("report-col-path"),
        l.t("report-col-format"),
        l.t("report-col-encoding"),
        l.t("report-col-severity"),
        l.t("report-col-count"),
        l.t("report-kpi-distinct-values"),
        l.t("report-col-status"),
    ];
    let mut paged = PagedXlsxSheet::open(
        workbook,
        l.t("report-sheet-affected-objects"),
        headers,
        XLSX_MAX_ROWS_PER_SHEET,
    )?;

    for_each_affected_object(store, |obj_row, obj_sum| {
        let (finding_count, distinct_count, max_severity) = match visible {
            Some(v) => {
                let Some(stats) = v.per_object.get(&obj_row.object_id) else {
                    return Ok(());
                };
                (
                    stats.finding_count,
                    stats.distinct_count,
                    stats.max_severity,
                )
            }
            None => (
                obj_row.finding_count,
                obj_sum.map_or(0, |s| s.distinct_value_count),
                obj_row.max_severity,
            ),
        };
        let id_str = obj_row.object_id.to_string();
        let format_str = obj_row.format.as_deref().unwrap_or("");
        let enc_str = obj_sum.and_then(|s| s.encoding.as_deref()).unwrap_or("");
        let sev_str = max_severity.map_or_else(String::new, |s| localized_severity(l, s));
        let occ_str = finding_count.to_string();
        let distinct_str = distinct_count.to_string();
        let status_str = localized_object_status(l, obj_row.status);

        paged.write_row(&[
            &id_str,
            &obj_row.uri,
            format_str,
            enc_str,
            &sev_str,
            &occ_str,
            &distinct_str,
            &status_str,
        ])
    })
}

fn write_distinct_values_sheet(
    workbook: &mut Workbook,
    store: &ScanStore,
    meta: &ScanMeta,
    table: &ManifestMetaTable,
    options: &PostScanExportOptions<'_>,
) -> Result<(), ExportError> {
    let l = &options.localizer;
    let base_name = l.t("report-sheet-distinct-values");

    let stream = match store.iter_distinct_values_streaming() {
        Ok(stream) => stream,
        Err(DistinctStreamError::NotFinalized) => {
            let sheet = workbook.add_worksheet_with_constant_memory();
            sheet.set_name(sanitize_sheet_name(&base_name))?;
            write_cell_str(sheet, 0, 0, &l.t("report-distinct-paused-note"))?;
            return Ok(());
        }
        Err(DistinctStreamError::Sink(err)) => return Err(ExportError::Sink(err)),
    };

    let mut headers = vec![
        l.t("report-col-detector-key"),
        l.t("report-col-detector"),
        l.t("report-col-category"),
        l.t("report-col-severity"),
        l.t("report-col-preview"),
        l.t("report-col-count"),
        l.t("report-kpi-affected-objects"),
    ];
    if options.include_raw_values {
        headers.push(l.t("report-col-value"));
        headers.push(l.t("report-col-reveal-status"));
    }
    if options.include_value_hmac {
        headers.push(l.t("report-col-value-hmac"));
    }

    let mut paged = PagedXlsxSheet::open(workbook, base_name, headers, XLSX_MAX_ROWS_PER_SHEET)?;

    for item in stream {
        let distinct = item?;
        let resolved = table.resolve(distinct.detector_id, &distinct.detector_key, options);
        let detector_key = if distinct.detector_key.is_empty() {
            resolved.key
        } else {
            distinct.detector_key.as_str()
        };
        if options.is_value_suppressed(
            &distinct.value_hmac,
            (!detector_key.is_empty()).then_some(detector_key),
        ) {
            continue;
        }
        let sev_str = localized_severity(l, distinct.severity);
        let total_str = distinct.total_count.to_string();
        let affected_str = distinct.affected_object_count.to_string();
        let (raw_val, reveal_status) =
            resolve_distinct_raw_value(store, meta, &distinct, table, options)?;
        let reveal_str = reveal_status.map_or_else(String::new, |s| s.to_string());
        let hmac_str = options
            .include_value_hmac
            .then(|| format_hmac_hex(&distinct.value_hmac));

        let mut cells: Vec<&str> = vec![
            detector_key,
            &resolved.name,
            resolved.category,
            &sev_str,
            distinct.masked_preview.as_str(),
            &total_str,
            &affected_str,
        ];
        if options.include_raw_values {
            cells.push(raw_val.as_deref().map_or("", String::as_str));
            cells.push(&reveal_str);
        }
        if let Some(ref hmac) = hmac_str {
            cells.push(hmac.as_str());
        }
        paged.write_row(&cells)?;
    }

    Ok(())
}

fn write_findings_sheets(
    workbook: &mut Workbook,
    store: &ScanStore,
    meta: &ScanMeta,
    table: &ManifestMetaTable,
    options: &PostScanExportOptions<'_>,
) -> Result<(), ExportError> {
    let l = &options.localizer;
    let mut headers = vec![
        l.t("report-col-object-id"),
        l.t("report-col-path"),
        l.t("report-col-format"),
        l.t("report-col-detector-key"),
        l.t("report-col-detector"),
        l.t("report-col-category"),
        l.t("report-col-jurisdiction"),
        l.t("report-col-severity"),
        l.t("report-col-preview"),
        l.t("report-col-locator"),
        String::from(csv_context_header(l)),
    ];
    if options.include_raw_values {
        headers.push(l.t("report-col-value"));
        headers.push(l.t("report-col-reveal-status"));
    }
    if options.include_value_hmac {
        headers.push(l.t("report-col-value-hmac"));
    }

    let mut paged = PagedXlsxSheet::open(
        workbook,
        l.t("report-sheet-findings"),
        headers,
        options.xlsx_max_rows_per_sheet,
    )?;

    for_each_affected_finding(store, |obj_row, obj_sum, finding| {
        let resolved = table.resolve(finding.detector_id, &finding.detector_key, options);
        let detector_key = if finding.detector_key.is_empty() {
            resolved.key
        } else {
            finding.detector_key.as_str()
        };
        if options.is_value_suppressed(
            &finding.value_hmac,
            (!detector_key.is_empty()).then_some(detector_key),
        ) {
            return Ok(());
        }
        let obj_id = finding.object_id.to_string();
        let format_str = obj_row.format.as_deref().unwrap_or("");
        let jurisdiction = resolved.jurisdiction.unwrap_or("");
        let sev_str = localized_severity(l, finding.severity);
        let locator_str = format_locator(&finding.locator);
        let context = finding.sanitized_context.as_deref().unwrap_or("");
        let encoding = obj_sum.and_then(|s| s.encoding.as_deref());
        let (raw_val, reveal_status) =
            resolve_finding_raw_value(meta, encoding, detector_key, finding, options);
        let reveal_str = reveal_status.map_or_else(String::new, |s| s.to_string());
        let hmac_str = options
            .include_value_hmac
            .then(|| format_hmac_hex(&finding.value_hmac));

        let mut cells: Vec<&str> = vec![
            &obj_id,
            &finding.locator.source_uri,
            format_str,
            detector_key,
            &resolved.name,
            resolved.category,
            jurisdiction,
            &sev_str,
            finding.masked_preview.as_str(),
            &locator_str,
            context,
        ];
        if options.include_raw_values {
            cells.push(raw_val.as_deref().map_or("", String::as_str));
            cells.push(&reveal_str);
        }
        if let Some(ref hmac) = hmac_str {
            cells.push(hmac.as_str());
        }
        paged.write_row(&cells)
    })
}

pub(crate) fn write_post_scan_xlsx<W: Write + Send>(
    store: &ScanStore,
    meta: &ScanMeta,
    writer: W,
    options: &PostScanExportOptions<'_>,
) -> Result<(), ExportError> {
    let table = ManifestMetaTable::build(meta, options);
    let visible = compute_visible_export_counts(store, meta, &table, options)?;
    let mut workbook = Workbook::new();

    write_summary_sheet(
        &mut workbook,
        store,
        meta,
        &options.localizer,
        visible.as_ref(),
    )?;
    write_affected_objects_sheet(&mut workbook, store, &options.localizer, visible.as_ref())?;
    write_distinct_values_sheet(&mut workbook, store, meta, &table, options)?;
    write_findings_sheets(&mut workbook, store, meta, &table, options)?;

    workbook.save_to_writer(writer)?;
    Ok(())
}
