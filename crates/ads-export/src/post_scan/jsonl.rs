//! Post-scan streaming `JSONL` exporter (`Occurrence` and `--group-by value`).

use std::io::{BufWriter, Write};

use ads_store::{ScanMeta, ScanStore};

use crate::error::ExportError;

use super::{
    ExportGroupBy, ManifestMetaTable, PostScanExportOptions, build_export_distinct_dto,
    build_export_finding_dto, for_each_affected_finding,
};

pub(crate) fn write_post_scan_jsonl<W: Write>(
    store: &ScanStore,
    meta: &ScanMeta,
    writer: W,
    options: &PostScanExportOptions<'_>,
) -> Result<(), ExportError> {
    let table = ManifestMetaTable::build(meta, options);
    let mut out = BufWriter::new(writer);

    match options.group_by {
        ExportGroupBy::Occurrence => {
            for_each_affected_finding(store, |row, summary, finding| {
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
                let dto = build_export_finding_dto(meta, row, summary, finding, &table, options);
                serde_json::to_writer(&mut out, &dto)?;
                out.write_all(b"\n")?;
                Ok(())
            })?;
        }
        ExportGroupBy::Value => {
            let stream = store.iter_distinct_values_streaming()?;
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
                let dto = build_export_distinct_dto(store, meta, &distinct, &table, options)?;
                serde_json::to_writer(&mut out, &dto)?;
                out.write_all(b"\n")?;
            }
        }
    }

    out.flush()?;
    Ok(())
}
