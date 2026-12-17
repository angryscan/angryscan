//! Bounded-batch `FindingBatch` buffering and byte-size accounting for `FindingsStream`.

use std::mem::size_of;

use ads_mem::{MemoryGovernor, PoolKind};
use ads_sink::{FindingBatch, FindingRecord, ObjectScanSummary, SinkError, WorkerResultWriter};
use ads_types::{LocatorSegment, PluginFaultSummary};

use super::config::ObjectTelemetryWriter;

/// Maximum `FindingBatch` byte target when `FindingsStream` capacity is large.
const MAX_BATCH_TARGET_BYTES: u64 = 256 * 1024;

pub(crate) fn max_batch_target(governor: &MemoryGovernor) -> u64 {
    let cap = governor.pool_stats(PoolKind::FindingsStream).capacity_bytes;
    (cap / 2).clamp(1, MAX_BATCH_TARGET_BYTES)
}

pub(crate) struct BatchEmitter<'a> {
    pub(crate) writer: &'a mut dyn WorkerResultWriter,
    pub(crate) max_batch_bytes: u64,
    pub(crate) pending_findings: Vec<FindingRecord>,
    pub(crate) pending_bytes: u64,
    pub(crate) pending_faults: Vec<PluginFaultSummary>,
    pub(crate) findings_emitted: u64,
}

impl<'a> BatchEmitter<'a> {
    pub(crate) fn new(writer: &'a mut dyn WorkerResultWriter, max_batch_bytes: u64) -> Self {
        Self {
            writer,
            max_batch_bytes,
            pending_findings: Vec::new(),
            pending_bytes: 0,
            pending_faults: Vec::new(),
            findings_emitted: 0,
        }
    }

    pub(crate) fn push_finding(
        &mut self,
        record: FindingRecord,
        flush_when_full: bool,
    ) -> Result<(), SinkError> {
        let rec_bytes = estimate_finding_record_bytes(&record);
        if flush_when_full
            && (!self.pending_findings.is_empty() || !self.pending_faults.is_empty())
            && self.pending_bytes.saturating_add(rec_bytes) > self.max_batch_bytes
        {
            self.flush_pending_batches()?;
        }
        self.pending_bytes = self.pending_bytes.saturating_add(rec_bytes);
        self.pending_findings.push(record);
        Ok(())
    }

    pub(crate) fn push_faults(&mut self, faults: Vec<PluginFaultSummary>) {
        for fault in faults {
            let fault_bytes = estimate_plugin_fault_bytes(&fault);
            self.pending_bytes = self.pending_bytes.saturating_add(fault_bytes);
            self.pending_faults.push(fault);
        }
    }

    pub(crate) fn clear_pending(&mut self) {
        self.pending_findings.clear();
        self.pending_faults.clear();
        self.pending_bytes = 0;
    }

    pub(crate) fn recompute_pending_bytes(&mut self) {
        let findings_bytes = self
            .pending_findings
            .iter()
            .map(estimate_finding_record_bytes)
            .fold(0u64, u64::saturating_add);
        let faults_bytes = self
            .pending_faults
            .iter()
            .map(estimate_plugin_fault_bytes)
            .fold(0u64, u64::saturating_add);
        self.pending_bytes = findings_bytes.saturating_add(faults_bytes);
    }

    pub(crate) fn flush_pending_batches(&mut self) -> Result<(), SinkError> {
        let findings = std::mem::take(&mut self.pending_findings);
        let faults = std::mem::take(&mut self.pending_faults);
        self.pending_bytes = 0;

        if findings.is_empty() && faults.is_empty() {
            return Ok(());
        }

        let mut batch_findings = Vec::new();
        let mut batch_bytes = 0u64;

        for rec in findings {
            let rec_bytes = estimate_finding_record_bytes(&rec);
            if !batch_findings.is_empty()
                && batch_bytes.saturating_add(rec_bytes) > self.max_batch_bytes
            {
                let count = u64::try_from(batch_findings.len()).unwrap_or(u64::MAX);
                let batch =
                    FindingBatch::new(std::mem::take(&mut batch_findings), Vec::new(), Vec::new());
                self.writer.emit_batch(batch)?;
                self.findings_emitted = self.findings_emitted.saturating_add(count);
                batch_bytes = 0;
            }
            batch_bytes = batch_bytes.saturating_add(rec_bytes);
            batch_findings.push(rec);
        }

        let mut batch_faults = Vec::new();
        for fault in faults {
            let fault_bytes = estimate_plugin_fault_bytes(&fault);
            if (!batch_findings.is_empty() || !batch_faults.is_empty())
                && batch_bytes.saturating_add(fault_bytes) > self.max_batch_bytes
            {
                let count = u64::try_from(batch_findings.len()).unwrap_or(u64::MAX);
                let batch = FindingBatch::new(
                    std::mem::take(&mut batch_findings),
                    Vec::new(),
                    std::mem::take(&mut batch_faults),
                );
                self.writer.emit_batch(batch)?;
                self.findings_emitted = self.findings_emitted.saturating_add(count);
                batch_bytes = 0;
            }
            batch_bytes = batch_bytes.saturating_add(fault_bytes);
            batch_faults.push(fault);
        }

        if !batch_findings.is_empty() || !batch_faults.is_empty() {
            let count = u64::try_from(batch_findings.len()).unwrap_or(u64::MAX);
            let batch = FindingBatch::new(batch_findings, Vec::new(), batch_faults);
            self.writer.emit_batch(batch)?;
            self.findings_emitted = self.findings_emitted.saturating_add(count);
        }

        Ok(())
    }

    pub(crate) fn emit_summary(
        mut self,
        summary: ObjectScanSummary,
        object_telemetry: Option<&ObjectTelemetryWriter>,
    ) -> Result<u64, SinkError> {
        self.flush_pending_batches()?;
        if let Some(telem) = object_telemetry {
            telem.record(&summary)?;
        }
        let batch = FindingBatch::new(Vec::new(), vec![summary], Vec::new());
        self.writer.emit_batch(batch)?;
        Ok(self.findings_emitted)
    }
}

pub(crate) fn estimate_finding_record_bytes(record: &FindingRecord) -> u64 {
    let seg_bytes: u64 = record
        .locator
        .segments
        .iter()
        .map(|seg| {
            let base = u64::try_from(size_of::<LocatorSegment>()).unwrap_or(64);
            let extra = match seg {
                LocatorSegment::FileByteRange { .. }
                | LocatorSegment::DocumentPage { .. }
                | LocatorSegment::Utf8Span { .. } => 0,
                LocatorSegment::ArchiveEntry { path } | LocatorSegment::JsonPath { path } => {
                    u64::try_from(path.len()).unwrap_or(u64::MAX)
                }
                LocatorSegment::SpreadsheetCell { sheet, .. } => {
                    u64::try_from(sheet.len()).unwrap_or(u64::MAX)
                }
                LocatorSegment::DbCell { table, column, .. } => {
                    u64::try_from(table.len().saturating_add(column.len())).unwrap_or(u64::MAX)
                }
                LocatorSegment::DbRecord {
                    schema,
                    table,
                    row_locator,
                    column,
                    ..
                } => {
                    let total = schema
                        .as_ref()
                        .map_or(0usize, String::len)
                        .saturating_add(table.len())
                        .saturating_add(row_locator.len())
                        .saturating_add(column.len());
                    u64::try_from(total).unwrap_or(u64::MAX)
                }
            };
            base.saturating_add(extra)
        })
        .fold(0u64, u64::saturating_add);

    u64::try_from(size_of::<FindingRecord>())
        .unwrap_or(256)
        .saturating_add(u64::try_from(record.masked_preview.as_str().len()).unwrap_or(0))
        .saturating_add(u64::try_from(record.locator.source_uri.len()).unwrap_or(0))
        .saturating_add(seg_bytes)
        .saturating_add(u64::try_from(record.detector_key.len()).unwrap_or(0))
        .saturating_add(
            record
                .raw_value
                .as_ref()
                .map_or(0, |s| u64::try_from(s.len()).unwrap_or(0)),
        )
        .saturating_add(
            record
                .sanitized_context
                .as_ref()
                .map_or(0, |s| u64::try_from(s.len()).unwrap_or(0)),
        )
}

pub(crate) fn estimate_plugin_fault_bytes(fault: &PluginFaultSummary) -> u64 {
    u64::try_from(size_of::<PluginFaultSummary>())
        .unwrap_or(64)
        .saturating_add(u64::try_from(fault.plugin_id.len()).unwrap_or(0))
        .saturating_add(
            fault
                .last_error
                .as_ref()
                .map_or(0, |s| u64::try_from(s.len()).unwrap_or(0)),
        )
}

#[cfg(test)]
mod tests {
    use ads_types::{
        DetectorId, FindingFlags, Hmac256, Locator, MaskedPreview, NORMALIZER_VERSION_V1,
        Normalizer, Severity,
    };

    use super::*;

    struct RecordingWriter {
        batches: Vec<FindingBatch>,
    }

    impl WorkerResultWriter for RecordingWriter {
        fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            self.batches.push(batch);
            Ok(())
        }

        fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            self.batches.push(batch);
            Ok(())
        }

        fn flush(&mut self) -> Result<(), SinkError> {
            Ok(())
        }
    }

    fn dummy_finding(i: u64) -> FindingRecord {
        FindingRecord {
            object_id: 1,
            detector_id: DetectorId(0),
            severity: Severity::Medium,
            flags: FindingFlags::EMPTY,
            value_hmac: Hmac256([u8::try_from(i % 250).unwrap_or(0); 32]),
            masked_preview: MaskedPreview::new("***"),
            locator: Locator::file_byte_range("file:///x", i, i + 5),
            confidence_bp: 9000,
            detector_key: String::from("pii.email"),
            normalizer: Normalizer::Raw,
            normalizer_version: NORMALIZER_VERSION_V1,
            raw_value: None,
            sanitized_context: None,
        }
    }

    #[test]
    fn flush_pending_batches_accounts_for_fault_bytes_and_chunks_linearly() {
        let mut writer = RecordingWriter {
            batches: Vec::new(),
        };
        let max_batch_bytes = 900u64;
        let mut emitter = BatchEmitter::new(&mut writer, max_batch_bytes);

        for i in 0..10 {
            emitter.push_finding(dummy_finding(i), false).unwrap();
        }
        emitter.push_faults(vec![
            PluginFaultSummary {
                plugin_id: String::from("plugin.alpha"),
                fault_count: 1,
                disabled_faulted: false,
                last_error: Some("e".repeat(400)),
            },
            PluginFaultSummary {
                plugin_id: String::from("plugin.beta"),
                fault_count: 2,
                disabled_faulted: true,
                last_error: Some("f".repeat(400)),
            },
        ]);

        emitter.flush_pending_batches().unwrap();
        assert_eq!(emitter.findings_emitted, 10);
        assert!(writer.batches.len() >= 4);
        for batch in &writer.batches {
            assert!(
                batch.byte_size() <= max_batch_bytes,
                "batch byte_size {} exceeded max_batch_bytes {}",
                batch.byte_size(),
                max_batch_bytes
            );
        }
    }
}
