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
    let table = ManifestMetaTable::build(meta, options.packs, &options.localizer);
    let mut out = BufWriter::new(writer);

    match options.group_by {
        ExportGroupBy::Occurrence => {
            for_each_affected_finding(store, |row, summary, finding| {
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
                let dto = build_export_distinct_dto(store, meta, &distinct, &table, options)?;
                serde_json::to_writer(&mut out, &dto)?;
                out.write_all(b"\n")?;
            }
        }
    }

    out.flush()?;
    Ok(())
}
