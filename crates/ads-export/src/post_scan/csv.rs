//! Post-scan streaming `CSV` exporter (`Occurrence` and `--group-by value`) with
//! localized headers, optional UTF-8 BOM, and formula-injection escaping.

use std::io::{BufWriter, Write};

use ads_store::{ScanMeta, ScanStore};

use crate::error::ExportError;
use crate::format_util::{
    csv_context_header, format_hmac_hex, format_locator, localized_severity, write_csv_row,
};

use super::{
    ExportGroupBy, ManifestMetaTable, PostScanExportOptions, for_each_affected_finding,
    resolve_distinct_raw_value, resolve_finding_raw_value,
};

pub(crate) fn write_post_scan_csv<W: Write>(
    store: &ScanStore,
    meta: &ScanMeta,
    writer: W,
    options: &PostScanExportOptions<'_>,
) -> Result<(), ExportError> {
    let table = ManifestMetaTable::build(meta, options);
    let mut out = BufWriter::new(writer);

    if options.excel_bom {
        out.write_all(&[0xEF, 0xBB, 0xBF])?;
    }

    match options.group_by {
        ExportGroupBy::Occurrence => write_csv_occurrences(store, meta, &table, &mut out, options)?,
        ExportGroupBy::Value => write_csv_distinct(store, meta, &table, &mut out, options)?,
    }

    out.flush()?;
    Ok(())
}

fn write_csv_occurrences<W: Write>(
    store: &ScanStore,
    meta: &ScanMeta,
    table: &ManifestMetaTable,
    out: &mut W,
    options: &PostScanExportOptions<'_>,
) -> Result<(), ExportError> {
    let l = &options.localizer;
    let mut headers = vec![
        l.t("report-col-object-id"),
        l.t("report-col-path"),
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
    write_csv_row(out, &headers)?;

    for_each_affected_finding(store, |_row, summary, finding| {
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
        let severity_label = localized_severity(l, finding.severity);
        let locator_str = format_locator(&finding.locator);
        let jurisdiction = resolved.jurisdiction.unwrap_or("");
        let context = finding.sanitized_context.as_deref().unwrap_or("");
        let encoding = summary.and_then(|s| s.encoding.as_deref());
        let (raw_val, reveal_status) =
            resolve_finding_raw_value(meta, encoding, detector_key, finding, options);
        let reveal_str = reveal_status.map_or_else(String::new, |s| s.to_string());
        let hmac_str = options
            .include_value_hmac
            .then(|| format_hmac_hex(&finding.value_hmac));

        let mut cells: Vec<&str> = vec![
            &obj_id,
            &finding.locator.source_uri,
            detector_key,
            &resolved.name,
            resolved.category,
            jurisdiction,
            &severity_label,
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
        write_csv_row(out, &cells)?;
        Ok(())
    })
}

fn write_csv_distinct<W: Write>(
    store: &ScanStore,
    meta: &ScanMeta,
    table: &ManifestMetaTable,
    out: &mut W,
    options: &PostScanExportOptions<'_>,
) -> Result<(), ExportError> {
    let l = &options.localizer;
    let stream = store.iter_distinct_values_streaming()?;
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
    write_csv_row(out, &headers)?;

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
        let severity_label = localized_severity(l, distinct.severity);
        let total_count = distinct.total_count.to_string();
        let affected_count = distinct.affected_object_count.to_string();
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
            &severity_label,
            distinct.masked_preview.as_str(),
            &total_count,
            &affected_count,
        ];
        if options.include_raw_values {
            cells.push(raw_val.as_deref().map_or("", String::as_str));
            cells.push(&reveal_str);
        }
        if let Some(ref hmac) = hmac_str {
            cells.push(hmac.as_str());
        }
        write_csv_row(out, &cells)?;
    }
    Ok(())
}
