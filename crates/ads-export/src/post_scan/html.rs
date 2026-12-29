//! Single-file 100% offline `HTML` report exporter with Stage A KPI cards,
//! inline SVG charts, localized `.ftl` labels, and zero external CDN links.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{BufWriter, Write};

use ads_config::Localizer;
use ads_store::{ScanMeta, ScanStore};
use ads_types::Severity;

use crate::error::ExportError;
use crate::format_util::{
    csv_context_header, format_hmac_hex, format_locator, is_ru_locale, localized_object_status,
    localized_scan_status, localized_severity,
};

use super::{
    ManifestMetaTable, PostScanExportOptions, VisibleExportCounts, completed_distinct_count,
    compute_visible_export_counts, for_each_affected_finding, for_each_affected_object,
    resolve_finding_raw_value,
};

const MAX_SVG_DETECTORS: usize = 10;

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn write_escaped_html<W: Write>(out: &mut W, input: &str) -> std::io::Result<()> {
    let mut start = 0;
    for (idx, ch) in input.char_indices() {
        let escaped = match ch {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            '"' => "&quot;",
            '\'' => "&#x27;",
            _ => continue,
        };
        if idx > start {
            out.write_all(&input.as_bytes()[start..idx])?;
        }
        out.write_all(escaped.as_bytes())?;
        start = idx + ch.len_utf8();
    }
    if start < input.len() {
        out.write_all(&input.as_bytes()[start..])?;
    }
    Ok(())
}

fn html_lang_attr(localizer: &Localizer) -> &'static str {
    if is_ru_locale(localizer) { "ru" } else { "en" }
}

fn render_bar_svg(title: &str, items: &[(String, u64, &str)]) -> String {
    let width = 560usize;
    let bar_x = 180usize;
    let bar_max_w = 300usize;
    let row_h = 28usize;
    let top_pad = 36usize;
    let height = top_pad + items.len().max(1) * row_h + 16;
    let max_val = items.iter().map(|(_, v, _)| *v).max().unwrap_or(0).max(1);

    let mut svg = String::with_capacity(1024);
    let _ = write!(
        svg,
        "<svg viewBox=\"0 0 {width} {height}\" role=\"img\" aria-label=\"{}\">",
        escape_html(title)
    );
    let _ = write!(
        svg,
        "<text x=\"12\" y=\"22\" class=\"svg-title\">{}</text>",
        escape_html(title)
    );
    for (idx, (label, count, color)) in items.iter().enumerate() {
        let y = top_pad + idx * row_h;
        let bar_w = if *count > 0 {
            let num = u128::from(*count) * (bar_max_w as u128) + u128::from(max_val / 2);
            let scaled = usize::try_from(num / u128::from(max_val)).unwrap_or(bar_max_w);
            scaled.clamp(3, bar_max_w)
        } else {
            0
        };
        let short_label = if label.chars().count() > 24 {
            let mut s: String = label.chars().take(21).collect();
            s.push_str("...");
            s
        } else {
            label.clone()
        };
        let _ = write!(
            svg,
            "<text x=\"12\" y=\"{}\" class=\"svg-label\">{}</text>",
            y + 15,
            escape_html(&short_label)
        );
        let _ = write!(
            svg,
            "<rect x=\"{bar_x}\" y=\"{}\" width=\"{bar_max_w}\" height=\"16\" rx=\"4\" class=\"svg-track\"/>",
            y + 3
        );
        if bar_w > 0 {
            let _ = write!(
                svg,
                "<rect x=\"{bar_x}\" y=\"{}\" width=\"{bar_w}\" height=\"16\" rx=\"4\" fill=\"{color}\"/>",
                y + 3
            );
        }
        let _ = write!(
            svg,
            "<text x=\"{}\" y=\"{}\" class=\"svg-val\">{count}</text>",
            bar_x + bar_max_w + 10,
            y + 15
        );
    }
    svg.push_str("</svg>");
    svg
}

pub(crate) fn write_post_scan_html<W: Write>(
    store: &ScanStore,
    meta: &ScanMeta,
    writer: W,
    options: &PostScanExportOptions<'_>,
) -> Result<(), ExportError> {
    let l = &options.localizer;
    let ru = is_ru_locale(l);
    let table = ManifestMetaTable::build(meta, options);
    let visible = compute_visible_export_counts(store, meta, &table, options)?;
    let (sev_counts, det_counts) = collect_chart_counts(store, &table, options)?;
    let mut out = BufWriter::new(writer);

    write_html_header_and_kpis(&mut out, store, meta, l, ru, visible.as_ref())?;
    write_html_charts(&mut out, l, ru, sev_counts, det_counts)?;
    write_html_plugin_faults(&mut out, store, l, ru)?;
    write_html_affected_objects_table(&mut out, store, l, visible.as_ref())?;
    write_html_findings_table(&mut out, store, meta, &table, options)?;

    out.write_all(b"</div></body></html>")?;
    out.flush()?;
    Ok(())
}

fn collect_chart_counts(
    store: &ScanStore,
    table: &ManifestMetaTable,
    options: &PostScanExportOptions<'_>,
) -> Result<([u64; 4], BTreeMap<String, u64>), ExportError> {
    let mut sev_counts = [0u64; 4];
    let mut det_counts: BTreeMap<String, u64> = BTreeMap::new();
    for_each_affected_finding(store, |_row, _obj_sum, finding| {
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
        let slot = match finding.severity {
            Severity::Critical => 0,
            Severity::High => 1,
            Severity::Medium => 2,
            Severity::Low => 3,
        };
        sev_counts[slot] = sev_counts[slot].saturating_add(1);
        *det_counts.entry(resolved.name).or_insert(0) += 1;
        Ok(())
    })?;
    Ok((sev_counts, det_counts))
}

fn write_html_header_and_kpis<W: Write>(
    out: &mut W,
    store: &ScanStore,
    meta: &ScanMeta,
    l: &Localizer,
    ru: bool,
    visible: Option<&VisibleExportCounts>,
) -> Result<(), ExportError> {
    let discovery = store.discovery_stats();
    let title = l.t("report-title");
    let lang = html_lang_attr(l);

    write!(
        out,
        "<!DOCTYPE html><html lang=\"{lang}\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>{}</title><style>\
body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;margin:0;padding:24px;background:#f8fafc;color:#0f172a;line-height:1.45;}}\
.wrap{{max-width:1280px;margin:0 auto;}}\
h1{{font-size:1.6rem;margin:0 0 8px;}}\
h2{{font-size:1.15rem;margin:28px 0 12px;border-bottom:1px solid #cbd5e1;padding-bottom:6px;}}\
.meta{{display:flex;flex-wrap:wrap;gap:12px 24px;font-size:.9rem;color:#475569;margin-bottom:20px;}}\
.kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:24px;}}\
.card{{background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:12px 14px;}}\
.card .k{{font-size:.78rem;color:#64748b;text-transform:uppercase;letter-spacing:.03em;}}\
.card .v{{font-size:1.45rem;font-weight:700;margin-top:4px;}}\
.charts{{display:grid;grid-template-columns:repeat(auto-fit,minmax(360px,1fr));gap:16px;margin-bottom:24px;}}\
.chart-box{{background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:12px;}}\
svg{{width:100%;height:auto;display:block;}}\
.svg-title{{font-size:13px;font-weight:700;fill:#0f172a;}}\
.svg-label{{font-size:12px;fill:#334155;}}\
.svg-val{{font-size:12px;font-weight:600;fill:#0f172a;}}\
.svg-track{{fill:#e2e8f0;}}\
table{{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e2e8f0;font-size:.86rem;}}\
th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid #e2e8f0;vertical-align:top;word-break:break-word;}}\
th{{background:#f1f5f9;font-weight:600;color:#1e293b;}}\
code{{background:#f1f5f9;padding:1px 4px;border-radius:3px;font-size:.82rem;}}\
.note{{background:#fef3c7;border:1px solid #f59e0b;border-radius:6px;padding:10px 12px;margin:12px 0;font-size:.9rem;}}\
</style></head><body><div class=\"wrap\">",
        escape_html(&title)
    )?;

    write!(out, "<h1>{}</h1><div class=\"meta\">", escape_html(&title))?;
    write!(
        out,
        "<span><strong>{}:</strong> <code>{}</code></span>",
        escape_html(&l.t("report-scan-ulid")),
        escape_html(&meta.scan_ulid)
    )?;
    write!(
        out,
        "<span><strong>{}:</strong> {}</span>",
        escape_html(&l.t("cli-summary-status")),
        escape_html(&localized_scan_status(l, meta.status))
    )?;
    write!(
        out,
        "<span><strong>{}:</strong> <code>{}</code></span>",
        escape_html(&l.t("report-scan-profile")),
        escape_html(&meta.scan_profile)
    )?;
    write!(
        out,
        "<span><strong>{}:</strong> <code>{:?}</code></span>",
        escape_html(&l.t("report-read-plan")),
        meta.read_plan
    )?;
    if let Some(ds) = discovery {
        let selected_label = if ru { "Выбрано" } else { "Selected" };
        write!(
            out,
            "<span><strong>{selected_label}:</strong> {} ({} B)</span>",
            ds.selected_for_scan.count, ds.selected_for_scan.bytes
        )?;
    }
    out.write_all(b"</div>")?;
    write_html_kpis(out, store, meta, l, visible)
}

fn write_html_kpis<W: Write>(
    out: &mut W,
    store: &ScanStore,
    meta: &ScanMeta,
    l: &Localizer,
    visible: Option<&VisibleExportCounts>,
) -> Result<(), ExportError> {
    let summary = store.scan_summary();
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
    let distinct_display = distinct_count.map_or_else(|| String::from("-"), |v| v.to_string());
    let kpis = [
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
        (l.t("report-kpi-distinct-values"), distinct_display),
    ];
    out.write_all(b"<section class=\"kpis\">")?;
    for (label, value) in kpis {
        write!(
            out,
            "<div class=\"card\"><div class=\"k\">{}</div><div class=\"v\">{}</div></div>",
            escape_html(&label),
            escape_html(&value)
        )?;
    }
    out.write_all(b"</section>")?;

    if distinct_count.is_none() {
        write!(
            out,
            "<div class=\"note\">{}</div>",
            escape_html(&l.t("report-distinct-paused-note"))
        )?;
    }
    Ok(())
}

fn write_html_charts<W: Write>(
    out: &mut W,
    l: &Localizer,
    ru: bool,
    sev_counts: [u64; 4],
    det_counts: BTreeMap<String, u64>,
) -> Result<(), ExportError> {
    let sev_items = vec![
        (
            localized_severity(l, Severity::Critical),
            sev_counts[0],
            "#b91c1c",
        ),
        (
            localized_severity(l, Severity::High),
            sev_counts[1],
            "#d97706",
        ),
        (
            localized_severity(l, Severity::Medium),
            sev_counts[2],
            "#2563eb",
        ),
        (
            localized_severity(l, Severity::Low),
            sev_counts[3],
            "#0f766e",
        ),
    ];
    let mut top_detectors: Vec<(String, u64)> = det_counts.into_iter().collect();
    top_detectors.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    top_detectors.truncate(MAX_SVG_DETECTORS);
    let det_svg_items: Vec<(String, u64, &str)> = top_detectors
        .into_iter()
        .map(|(name, count)| (name, count, "#1d4ed8"))
        .collect();

    let sev_chart_title = if ru {
        "Распределение по серьёзности"
    } else {
        "Severity Distribution"
    };
    let det_chart_title = if ru {
        "Топ детекторов"
    } else {
        "Top Detectors"
    };
    out.write_all(b"<section class=\"charts\">")?;
    write!(
        out,
        "<div class=\"chart-box\">{}</div>",
        render_bar_svg(sev_chart_title, &sev_items)
    )?;
    write!(
        out,
        "<div class=\"chart-box\">{}</div>",
        render_bar_svg(det_chart_title, &det_svg_items)
    )?;
    out.write_all(b"</section>")?;
    Ok(())
}

fn write_html_plugin_faults<W: Write>(
    out: &mut W,
    store: &ScanStore,
    l: &Localizer,
    ru: bool,
) -> Result<(), ExportError> {
    let faults = store.plugin_faults();
    if faults.is_empty() {
        return Ok(());
    }
    let faults_title = if ru {
        "Ошибки плагинов"
    } else {
        "Plugin Faults"
    };
    let col_plugin = if ru { "Плагин" } else { "Plugin" };
    let col_err = if ru {
        "Последняя ошибка"
    } else {
        "Last Error"
    };
    write!(
        out,
        "<h2>{}</h2><table><thead><tr><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
        escape_html(faults_title),
        escape_html(col_plugin),
        escape_html(&l.t("report-col-count")),
        escape_html(col_err)
    )?;
    for fault in &faults {
        write!(
            out,
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
            escape_html(&fault.plugin_id),
            fault.fault_count,
            escape_html(fault.last_error.as_deref().unwrap_or(""))
        )?;
    }
    out.write_all(b"</tbody></table>")?;
    Ok(())
}

fn write_html_affected_objects_table<W: Write>(
    out: &mut W,
    store: &ScanStore,
    l: &Localizer,
    visible: Option<&VisibleExportCounts>,
) -> Result<(), ExportError> {
    write!(
        out,
        "<h2>{}</h2><table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
        escape_html(&l.t("report-sheet-affected-objects")),
        escape_html(&l.t("report-col-object-id")),
        escape_html(&l.t("report-col-path")),
        escape_html(&l.t("report-col-format")),
        escape_html(&l.t("report-col-encoding")),
        escape_html(&l.t("report-col-severity")),
        escape_html(&l.t("report-col-count")),
        escape_html(&l.t("report-col-status")),
    )?;
    for_each_affected_object(store, |row, obj_sum| {
        let (finding_count, max_severity) = match visible {
            Some(v) => {
                let Some(stats) = v.per_object.get(&row.object_id) else {
                    return Ok(());
                };
                (stats.finding_count, stats.max_severity)
            }
            None => (row.finding_count, row.max_severity),
        };
        let sev = max_severity.map_or_else(String::new, |s| localized_severity(l, s));
        let enc = obj_sum.and_then(|s| s.encoding.as_deref()).unwrap_or("");
        write!(
            out,
            "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            row.object_id,
            escape_html(&row.uri),
            escape_html(row.format.as_deref().unwrap_or("")),
            escape_html(enc),
            escape_html(&sev),
            finding_count,
            escape_html(&localized_object_status(l, row.status)),
        )?;
        Ok(())
    })?;
    out.write_all(b"</tbody></table>")?;
    Ok(())
}

fn write_html_findings_table<W: Write>(
    out: &mut W,
    store: &ScanStore,
    meta: &ScanMeta,
    table: &ManifestMetaTable,
    options: &PostScanExportOptions<'_>,
) -> Result<(), ExportError> {
    let l = &options.localizer;
    write!(
        out,
        "<h2>{}</h2><table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th>",
        escape_html(&l.t("report-sheet-findings")),
        escape_html(&l.t("report-col-object-id")),
        escape_html(&l.t("report-col-path")),
        escape_html(&l.t("report-col-detector")),
        escape_html(&l.t("report-col-category")),
        escape_html(&l.t("report-col-severity")),
        escape_html(&l.t("report-col-preview")),
        escape_html(&l.t("report-col-locator")),
        escape_html(csv_context_header(l)),
    )?;
    if options.include_raw_values {
        write!(
            out,
            "<th>{}</th><th>{}</th>",
            escape_html(&l.t("report-col-value")),
            escape_html(&l.t("report-col-reveal-status"))
        )?;
    }
    if options.include_value_hmac {
        write!(
            out,
            "<th>{}</th>",
            escape_html(&l.t("report-col-value-hmac"))
        )?;
    }
    out.write_all(b"</tr></thead><tbody>")?;

    for_each_affected_finding(store, |_row, obj_sum, finding| {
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
        let sev = localized_severity(l, finding.severity);
        let locator_str = format_locator(&finding.locator);
        let context = finding.sanitized_context.as_deref().unwrap_or("");
        write!(
            out,
            "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td>",
            finding.object_id,
            escape_html(&finding.locator.source_uri),
            escape_html(&resolved.name),
            escape_html(resolved.category),
            escape_html(&sev),
            escape_html(finding.masked_preview.as_str()),
            escape_html(&locator_str),
            escape_html(context),
        )?;
        if options.include_raw_values {
            let encoding = obj_sum.and_then(|s| s.encoding.as_deref());
            let (raw_val, reveal_status) =
                resolve_finding_raw_value(meta, encoding, detector_key, finding, options);
            let reveal_str = reveal_status.map_or_else(String::new, |s| s.to_string());
            out.write_all(b"<td><code>")?;
            if let Some(raw) = raw_val.as_deref() {
                write_escaped_html(out, raw)?;
            }
            out.write_all(b"</code></td><td>")?;
            write_escaped_html(out, &reveal_str)?;
            out.write_all(b"</td>")?;
        }
        if options.include_value_hmac {
            let hmac_str = format_hmac_hex(&finding.value_hmac);
            out.write_all(b"<td><code>")?;
            out.write_all(hmac_str.as_bytes())?;
            out.write_all(b"</code></td>")?;
        }
        out.write_all(b"</tr>")?;
        Ok(())
    })?;

    out.write_all(b"</tbody></table>")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{escape_html, write_escaped_html};

    #[test]
    fn write_escaped_html_matches_escape_html_without_allocating() {
        for input in [
            "",
            "4276-3800-1234-5679",
            "<script>alert(\"x\" & 'y')</script>",
            "секрет & <тег> \"кавычка\" 'апостроф' конец",
        ] {
            let mut streamed = Vec::new();
            write_escaped_html(&mut streamed, input).unwrap();
            let streamed_str = String::from_utf8(streamed).unwrap();
            assert_eq!(streamed_str, escape_html(input));
        }
    }
}
