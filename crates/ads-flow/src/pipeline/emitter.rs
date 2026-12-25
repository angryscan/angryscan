//! Bounded-batch `FindingBatch` buffering and byte-size accounting for `FindingsStream`.

use std::mem::size_of;

use ads_mem::{MemoryGovernor, PoolKind};
use ads_sink::{
    FindingBatch, FindingRecord, ObjectScanSummary, SinkError, SkipReason, WorkerResultWriter,
};
use ads_types::{DetectorId, LocatorSegment, PluginFaultSummary};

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
        let (tail_findings, tail_faults, _) = self.drain_full_chunks()?;
        if !tail_findings.is_empty() || !tail_faults.is_empty() {
            let count = u64::try_from(tail_findings.len()).unwrap_or(u64::MAX);
            let batch = FindingBatch::new(tail_findings, Vec::new(), tail_faults);
            self.writer.emit_batch(batch)?;
            self.findings_emitted = self.findings_emitted.saturating_add(count);
        }
        Ok(())
    }

    fn drain_full_chunks(
        &mut self,
    ) -> Result<(Vec<FindingRecord>, Vec<PluginFaultSummary>, u64), SinkError> {
        let findings = std::mem::take(&mut self.pending_findings);
        let faults = std::mem::take(&mut self.pending_faults);
        self.pending_bytes = 0;

        if findings.is_empty() && faults.is_empty() {
            return Ok((Vec::new(), Vec::new(), 0));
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

        Ok((batch_findings, batch_faults, batch_bytes))
    }

    pub(crate) fn emit_summary(
        mut self,
        summary: ObjectScanSummary,
        object_telemetry: Option<&ObjectTelemetryWriter>,
    ) -> Result<u64, SinkError> {
        let summary_bytes = estimate_object_summary_bytes(&summary);
        if (self.pending_findings.is_empty() && self.pending_faults.is_empty())
            || self.pending_bytes.saturating_add(summary_bytes) <= self.max_batch_bytes
        {
            if let Some(telem) = object_telemetry {
                telem.record(&summary)?;
            }
            let count = u64::try_from(self.pending_findings.len()).unwrap_or(u64::MAX);
            let batch =
                FindingBatch::new(self.pending_findings, vec![summary], self.pending_faults);
            self.writer.emit_batch(batch)?;
            self.findings_emitted = self.findings_emitted.saturating_add(count);
            return Ok(self.findings_emitted);
        }

        let (mut tail_findings, mut tail_faults, tail_bytes) = self.drain_full_chunks()?;
        if (!tail_findings.is_empty() || !tail_faults.is_empty())
            && tail_bytes.saturating_add(summary_bytes) > self.max_batch_bytes
        {
            let count = u64::try_from(tail_findings.len()).unwrap_or(u64::MAX);
            let batch = FindingBatch::new(
                std::mem::take(&mut tail_findings),
                Vec::new(),
                std::mem::take(&mut tail_faults),
            );
            self.writer.emit_batch(batch)?;
            self.findings_emitted = self.findings_emitted.saturating_add(count);
        }

        if let Some(telem) = object_telemetry {
            telem.record(&summary)?;
        }
        let tail_count = u64::try_from(tail_findings.len()).unwrap_or(u64::MAX);
        let batch = FindingBatch::new(tail_findings, vec![summary], tail_faults);
        self.writer.emit_batch(batch)?;
        self.findings_emitted = self.findings_emitted.saturating_add(tail_count);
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

fn estimate_skip_reason_bytes(reason: &SkipReason) -> u64 {
    match reason {
        SkipReason::EscalationUnavailable {
            format,
            reason,
            suggested_plugin,
        } => u64::try_from(format.len())
            .unwrap_or(0)
            .saturating_add(u64::try_from(reason.len()).unwrap_or(0))
            .saturating_add(
                suggested_plugin
                    .as_ref()
                    .map_or(0, |s| u64::try_from(s.len()).unwrap_or(0)),
            ),
        SkipReason::Encrypted
        | SkipReason::BinaryUnsupported
        | SkipReason::PreScanFiltered
        | SkipReason::UnchangedIncremental => 0,
    }
}

fn estimate_object_summary_bytes(summary: &ObjectScanSummary) -> u64 {
    u64::try_from(size_of::<ObjectScanSummary>())
        .unwrap_or(256)
        .saturating_add(u64::try_from(summary.uri.len()).unwrap_or(0))
        .saturating_add(
            u64::try_from(
                summary
                    .detector_ids
                    .len()
                    .saturating_mul(size_of::<DetectorId>()),
            )
            .unwrap_or(0),
        )
        .saturating_add(
            summary
                .error_message
                .as_ref()
                .map_or(0, |s| u64::try_from(s.len()).unwrap_or(0)),
        )
        .saturating_add(
            summary
                .format
                .as_ref()
                .map_or(0, |s| u64::try_from(s.len()).unwrap_or(0)),
        )
        .saturating_add(
            summary
                .source_id
                .as_ref()
                .map_or(0, |s| u64::try_from(s.len()).unwrap_or(0)),
        )
        .saturating_add(
            summary
                .source_fingerprint
                .as_ref()
                .and_then(|fp| fp.etag_or_inode.as_ref())
                .map_or(0, |s| u64::try_from(s.len()).unwrap_or(0)),
        )
        .saturating_add(
            summary
                .encoding
                .as_ref()
                .map_or(0, |s| u64::try_from(s.len()).unwrap_or(0)),
        )
        .saturating_add(
            summary
                .skip_reason
                .as_ref()
                .map_or(0, estimate_skip_reason_bytes),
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

    #[test]
    fn emit_summary_combines_pending_findings_into_single_batch_when_within_budget() {
        use ads_sink::ObjectStatus;

        let mut writer = RecordingWriter {
            batches: Vec::new(),
        };
        let mut emitter = BatchEmitter::new(&mut writer, 64 * 1024);
        emitter.push_finding(dummy_finding(0), false).unwrap();
        emitter.push_finding(dummy_finding(1), false).unwrap();

        let summary = ObjectScanSummary::new(1, String::from("file:///x"), ObjectStatus::Affected);
        let sent_count = emitter.emit_summary(summary, None).unwrap();
        assert_eq!(sent_count, 2);
        assert_eq!(
            writer.batches.len(),
            1,
            "pending findings and terminal summary must combine into a single emit_batch call"
        );
        assert_eq!(writer.batches[0].findings.len(), 2);
        assert_eq!(writer.batches[0].object_summaries.len(), 1);
    }

    #[test]
    fn emit_summary_respects_max_batch_bytes_when_pending_plus_summary_exceeds_budget() {
        use ads_sink::ObjectStatus;

        let mut writer = RecordingWriter {
            batches: Vec::new(),
        };
        let max_batch_bytes = 900u64;
        let mut emitter = BatchEmitter::new(&mut writer, max_batch_bytes);
        for i in 0..8 {
            emitter.push_finding(dummy_finding(i), false).unwrap();
        }
        let summary = ObjectScanSummary::new(1, String::from("file:///x"), ObjectStatus::Affected);
        let sent_count = emitter.emit_summary(summary, None).unwrap();
        assert_eq!(sent_count, 8);
        assert_eq!(
            writer
                .batches
                .iter()
                .map(|b| b.object_summaries.len())
                .sum::<usize>(),
            1
        );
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
