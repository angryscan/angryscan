//! Coordinated `ScanStore` + `StreamingExportSink` multi-sink and worker writers.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

use ads_export::{StreamingExportConfig, StreamingExportSink};
use ads_mem::MemoryGovernor;
use ads_sink::{
    FindingBatch, GiantFileCheckpoint, ObjectStatus, ResultSink, ScanLifecycleState,
    ScanProgressSnapshot, ScanSummary, ScanTrigger, SinkError, SourceCheckpoint, TelemetryTracker,
    WorkerResultWriter,
};
use ads_types::{PluginFaultSummary, ReadPlan, Severity};

use crate::error::AppError;
use crate::workspace::Workspace;

use super::types::ScanOutputTarget;

pub(super) struct StoreCreateParams {
    pub(super) scan_ulid: Option<String>,
    pub(super) started_at_ns: u64,
    pub(super) key_id: [u8; 32],
    pub(super) plan_fingerprint: [u8; 32],
    pub(super) read_plan: ReadPlan,
    pub(super) scan_profile_id: String,
    pub(super) include_raw_bool: bool,
    pub(super) distinct_spill_threshold_bytes: usize,
    pub(super) detector_manifest: Vec<ads_store::DetectorManifestEntry>,
    pub(super) untrusted_packs_allowed: bool,
    pub(super) untrusted_pack_ids: Vec<String>,
    pub(super) targets: Vec<String>,
    pub(super) job_id: Option<String>,
    pub(super) trigger: ScanTrigger,
    pub(super) active_analyzers: Vec<ads_store::ActiveAnalyzerMeta>,
    pub(super) active_engines: Vec<ads_store::ActiveEngineMeta>,
    pub(super) display_name: Option<String>,
    pub(super) retry_of_scan_ulid: Option<String>,
}

pub(super) type BuiltSinks = (
    Option<Arc<ads_store::ScanStore>>,
    Option<Arc<StreamingExportSink>>,
);

pub(super) fn build_sinks(
    workspace: &Workspace,
    output: ScanOutputTarget,
    plan: &ads_detect::DetectionPlan,
    packs: &[Arc<ads_pack::Pack>],
    governor: &Arc<MemoryGovernor>,
    telemetry: &Arc<TelemetryTracker>,
    params: StoreCreateParams,
) -> Result<BuiltSinks, AppError> {
    match output {
        ScanOutputTarget::Store => {
            let store = create_scan_store(workspace, governor, telemetry, params)?;
            Ok((Some(store), None))
        }
        ScanOutputTarget::Streaming {
            format,
            writer,
            excel_bom,
            tool_version,
            include_value_hmac,
        } => {
            let cfg = StreamingExportConfig {
                format,
                localizer: (*workspace.localizer()).clone(),
                include_raw_values: params.include_raw_bool,
                include_value_hmac,
                excel_bom,
                tool_version: tool_version
                    .unwrap_or_else(|| String::from(env!("CARGO_PKG_VERSION"))),
            };
            let sink = Arc::new(StreamingExportSink::with_telemetry_packs(
                writer,
                plan,
                packs,
                Arc::clone(governor),
                Arc::clone(telemetry),
                cfg,
            )?);
            Ok((None, Some(sink)))
        }
        ScanOutputTarget::StoreAndStreaming {
            format,
            writer,
            excel_bom,
            tool_version,
            include_value_hmac,
        } => {
            let store = create_scan_store(workspace, governor, telemetry, params)?;
            let include_raw = store.meta().include_raw_values;
            let cfg = StreamingExportConfig {
                format,
                localizer: (*workspace.localizer()).clone(),
                include_raw_values: include_raw,
                include_value_hmac,
                excel_bom,
                tool_version: tool_version
                    .unwrap_or_else(|| String::from(env!("CARGO_PKG_VERSION"))),
            };
            let sink = Arc::new(StreamingExportSink::with_telemetry_packs(
                writer,
                plan,
                packs,
                Arc::clone(governor),
                Arc::clone(telemetry),
                cfg,
            )?);
            Ok((Some(store), Some(sink)))
        }
    }
}

fn create_scan_store(
    workspace: &Workspace,
    governor: &Arc<MemoryGovernor>,
    telemetry: &Arc<TelemetryTracker>,
    params: StoreCreateParams,
) -> Result<Arc<ads_store::ScanStore>, AppError> {
    let cfg = ads_store::ScanStoreConfig {
        scan_ulid: params.scan_ulid,
        started_at_ns: params.started_at_ns,
        key_id: params.key_id,
        plan_fingerprint: params.plan_fingerprint,
        read_plan: params.read_plan,
        scan_profile: params.scan_profile_id,
        include_raw_values: params.include_raw_bool,
        distinct_spill_threshold_bytes: params.distinct_spill_threshold_bytes,
        detector_manifest: params.detector_manifest,
        untrusted_packs_allowed: params.untrusted_packs_allowed,
        untrusted_pack_ids: params.untrusted_pack_ids,
        targets: params.targets,
        job_id: params.job_id,
        trigger: params.trigger,
        active_analyzers: params.active_analyzers,
        active_engines: params.active_engines,
        display_name: params.display_name,
        retry_of_scan_ulid: params.retry_of_scan_ulid,
    };
    let store = ads_store::ScanStore::create_with_telemetry(
        workspace.paths().data_dir(),
        cfg,
        Arc::clone(governor),
        Arc::clone(telemetry),
    )?;
    Ok(Arc::new(store))
}

pub(super) struct StreamStats {
    max_severity: AtomicU8,
    errored_objects: AtomicU64,
}

impl StreamStats {
    const fn new() -> Self {
        Self {
            max_severity: AtomicU8::new(0),
            errored_objects: AtomicU64::new(0),
        }
    }

    fn record(&self, max_sev: Option<Severity>, errored: u64) {
        if let Some(sev) = max_sev {
            let val = u8::try_from(sev.as_u16()).unwrap_or(0);
            self.max_severity.fetch_max(val, Ordering::AcqRel);
        }
        if errored > 0 {
            self.errored_objects.fetch_add(errored, Ordering::AcqRel);
        }
    }

    fn snapshot(&self) -> (Option<Severity>, u64) {
        let raw = self.max_severity.load(Ordering::Acquire);
        let sev = Severity::from_u16(u16::from(raw));
        let errored = self.errored_objects.load(Ordering::Acquire);
        (sev, errored)
    }
}

/// [`ResultSink`] wrapper ensuring `DiscoveryCheckpoint` is recorded **before** `finalize()`
/// or terminal `record_state_transition()` (preserving `index/manifest.json` `wal_valid_len`),
/// and tracking `max_severity` / `errored_objects` lock-free when `store.is_none()`.
pub(super) struct CoordinatedSink {
    store: Option<Arc<ads_store::ScanStore>>,
    streaming: Option<Arc<StreamingExportSink>>,
    telemetry: Arc<TelemetryTracker>,
    checkpoint_written: AtomicBool,
    stream_stats: Option<Arc<StreamStats>>,
    hybrid_gave_up_count: AtomicU64,
}

impl CoordinatedSink {
    pub(super) fn new(
        store: Option<Arc<ads_store::ScanStore>>,
        streaming: Option<Arc<StreamingExportSink>>,
        telemetry: Arc<TelemetryTracker>,
    ) -> Self {
        let stream_stats = store.is_none().then(|| Arc::new(StreamStats::new()));
        Self {
            store,
            streaming,
            telemetry,
            checkpoint_written: AtomicBool::new(false),
            stream_stats,
            hybrid_gave_up_count: AtomicU64::new(0),
        }
    }

    pub(super) fn hybrid_gave_up_count(&self) -> u64 {
        self.hybrid_gave_up_count.load(Ordering::Acquire)
    }

    pub(super) fn ensure_discovery_checkpoint(&self) -> Result<(), SinkError> {
        if let Some(store) = &self.store
            && !self.checkpoint_written.swap(true, Ordering::AcqRel)
        {
            store.record_discovery_checkpoint(self.telemetry.stats())?;
        }
        Ok(())
    }

    pub(super) fn tracked_max_severity_and_errors(&self) -> (Option<Severity>, u64) {
        self.stream_stats
            .as_ref()
            .map_or((None, 0), |stats| stats.snapshot())
    }
}

fn compute_batch_stats(batch: &FindingBatch) -> (Option<Severity>, u64) {
    let mut max_sev: Option<Severity> = None;
    for f in &batch.findings {
        max_sev = Some(max_sev.map_or(f.severity, |cur| cur.max(f.severity)));
    }
    let mut errored = 0u64;
    for s in &batch.object_summaries {
        if let Some(sev) = s.max_severity {
            max_sev = Some(max_sev.map_or(sev, |cur| cur.max(sev)));
        }
        if s.status == ObjectStatus::Errored {
            errored = errored.saturating_add(1);
        }
    }
    (max_sev, errored)
}

fn finish_emit(
    stream_stats: Option<&Arc<StreamStats>>,
    local_stats: Option<(Option<Severity>, u64)>,
    res: Result<(), SinkError>,
) -> Result<(), SinkError> {
    res?;
    if let (Some(stats), Some((max_sev, errored))) = (stream_stats, local_stats) {
        stats.record(max_sev, errored);
    }
    Ok(())
}

struct CoordinatedWorkerWriter {
    stream_stats: Option<Arc<StreamStats>>,
    store_writer: Option<Box<dyn WorkerResultWriter>>,
    stream_writer: Option<Box<dyn WorkerResultWriter>>,
}

impl WorkerResultWriter for CoordinatedWorkerWriter {
    fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        let local_stats = self
            .stream_stats
            .as_ref()
            .map(|_| compute_batch_stats(&batch));
        let res = (|| {
            if let Some(w) = &mut self.store_writer {
                if self.stream_writer.is_some() {
                    w.try_emit_batch(batch.clone())?;
                } else {
                    return w.try_emit_batch(batch);
                }
            }
            if let Some(w) = &mut self.stream_writer {
                w.try_emit_batch(batch)?;
            }
            Ok(())
        })();
        finish_emit(self.stream_stats.as_ref(), local_stats, res)
    }

    fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        let local_stats = self
            .stream_stats
            .as_ref()
            .map(|_| compute_batch_stats(&batch));
        let res = (|| {
            if let Some(w) = &mut self.store_writer {
                if self.stream_writer.is_some() {
                    w.emit_batch(batch.clone())?;
                } else {
                    return w.emit_batch(batch);
                }
            }
            if let Some(w) = &mut self.stream_writer {
                w.emit_batch(batch)?;
            }
            Ok(())
        })();
        finish_emit(self.stream_stats.as_ref(), local_stats, res)
    }

    fn flush(&mut self) -> Result<(), SinkError> {
        if let Some(w) = &mut self.store_writer {
            w.flush()?;
        }
        if let Some(w) = &mut self.stream_writer {
            w.flush()?;
        }
        Ok(())
    }
}

impl ResultSink for CoordinatedSink {
    fn open_worker_writer(
        &self,
        worker_id: usize,
    ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
        let store_writer = match &self.store {
            Some(s) => Some(s.open_worker_writer(worker_id)?),
            None => None,
        };
        let stream_writer = match &self.streaming {
            Some(s) => Some(s.open_worker_writer(worker_id)?),
            None => None,
        };
        Ok(Box::new(CoordinatedWorkerWriter {
            stream_stats: self.stream_stats.clone(),
            store_writer,
            stream_writer,
        }))
    }

    fn report_plugin_fault(&self, fault: PluginFaultSummary) -> Result<(), SinkError> {
        if let Some(s) = &self.store {
            s.report_plugin_fault(fault.clone())?;
        }
        if let Some(s) = &self.streaming {
            s.report_plugin_fault(fault)?;
        }
        Ok(())
    }

    fn progress_snapshot(&self) -> ScanProgressSnapshot {
        self.telemetry.snapshot()
    }

    fn finalize(&self) -> Result<ScanSummary, SinkError> {
        self.ensure_discovery_checkpoint()?;
        let store_summary = match &self.store {
            Some(s) => Some(s.finalize()?),
            None => None,
        };
        let stream_summary = match &self.streaming {
            Some(s) => Some(s.finalize()?),
            None => None,
        };
        Ok(store_summary
            .or(stream_summary)
            .unwrap_or_else(|| ScanSummary {
                stats: self.telemetry.stats(),
                hybrid_gave_up_count: self.hybrid_gave_up_count(),
                ..ScanSummary::default()
            }))
    }

    fn close(&self) {
        if let Some(s) = &self.store {
            s.close();
        }
        if let Some(s) = &self.streaming {
            s.close();
        }
    }

    fn record_giant_file_checkpoint(
        &self,
        checkpoint: &GiantFileCheckpoint,
    ) -> Result<(), SinkError> {
        if let Some(s) = &self.store {
            s.record_giant_file_checkpoint(checkpoint)?;
        }
        if let Some(s) = &self.streaming {
            s.record_giant_file_checkpoint(checkpoint)?;
        }
        Ok(())
    }

    fn record_source_checkpoint(&self, checkpoint: &SourceCheckpoint) -> Result<(), SinkError> {
        if let Some(s) = &self.store {
            s.record_source_checkpoint(checkpoint)?;
        }
        if let Some(s) = &self.streaming {
            s.record_source_checkpoint(checkpoint)?;
        }
        Ok(())
    }

    fn discard_staged_object(&self, object_id: u64) -> Result<(), SinkError> {
        if let Some(s) = &self.store {
            s.discard_staged_object(object_id)?;
        }
        if let Some(s) = &self.streaming {
            s.discard_staged_object(object_id)?;
        }
        Ok(())
    }

    fn record_state_transition(&self, state: ScanLifecycleState) -> Result<(), SinkError> {
        if matches!(
            state,
            ScanLifecycleState::Paused { .. }
                | ScanLifecycleState::Interrupted { .. }
                | ScanLifecycleState::Completed
                | ScanLifecycleState::Cancelled
                | ScanLifecycleState::Failed
        ) {
            self.ensure_discovery_checkpoint()?;
        }
        if let Some(s) = &self.store {
            s.record_state_transition(state)?;
        }
        if let Some(s) = &self.streaming {
            s.record_state_transition(state)?;
        }
        Ok(())
    }

    fn report_hybrid_gave_up(&self, delta: u64) -> Result<(), SinkError> {
        if let Some(s) = &self.store {
            s.report_hybrid_gave_up(delta)?;
        }
        if let Some(s) = &self.streaming {
            s.report_hybrid_gave_up(delta)?;
        }
        if delta > 0 {
            let mut cur = self.hybrid_gave_up_count.load(Ordering::Acquire);
            while let Err(next) = self.hybrid_gave_up_count.compare_exchange_weak(
                cur,
                cur.saturating_add(delta),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                cur = next;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use ads_sink::ObjectScanSummary;

    use super::*;

    struct FailOnceWriter {
        attempts: AtomicUsize,
    }

    impl WorkerResultWriter for FailOnceWriter {
        fn try_emit_batch(&mut self, _batch: FindingBatch) -> Result<(), SinkError> {
            if self.attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                Err(SinkError::BackpressureFull {
                    batch_bytes: 64,
                    available_bytes: 0,
                })
            } else {
                Ok(())
            }
        }

        fn emit_batch(&mut self, _batch: FindingBatch) -> Result<(), SinkError> {
            Ok(())
        }

        fn flush(&mut self) -> Result<(), SinkError> {
            Ok(())
        }
    }

    #[test]
    fn coordinated_worker_writer_does_not_double_count_on_backpressure_retry() {
        let sink = CoordinatedSink::new(None, None, Arc::new(TelemetryTracker::new()));
        let mut writer = CoordinatedWorkerWriter {
            stream_stats: sink.stream_stats.clone(),
            store_writer: None,
            stream_writer: Some(Box::new(FailOnceWriter {
                attempts: AtomicUsize::new(0),
            })),
        };

        let mut summary = ObjectScanSummary::new(1, "file:///err.txt", ObjectStatus::Errored);
        summary.max_severity = Some(Severity::High);
        let batch = FindingBatch::new(Vec::new(), vec![summary], Vec::new());

        let first = writer.try_emit_batch(batch.clone());
        assert!(matches!(first, Err(SinkError::BackpressureFull { .. })));

        writer.try_emit_batch(batch).expect("retry succeeds");

        let (max_sev, errored) = sink.tracked_max_severity_and_errors();
        assert_eq!(max_sev, Some(Severity::High));
        assert_eq!(errored, 1);
    }

    #[test]
    fn coordinated_sink_forwards_hybrid_gave_up_to_store_streaming_and_fallback() {
        use std::collections::BTreeSet;
        use std::io::Write;
        use std::sync::Mutex;

        use ads_detect::DetectionPlan;
        use ads_export::StreamExportFormat;
        use ads_mem::{MemoryGovernor, MemoryProfile};
        use ads_store::{ScanStore, ScanStoreConfig};
        use tempfile::TempDir;

        struct SharedBuf(Arc<Mutex<Vec<u8>>>);
        impl Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        // 1. Fallback (no store, no streaming)
        let fallback = CoordinatedSink::new(None, None, Arc::new(TelemetryTracker::new()));
        fallback.report_hybrid_gave_up(4).expect("fallback delta 1");
        fallback.report_hybrid_gave_up(3).expect("fallback delta 2");
        let fallback_summary = fallback.finalize().expect("finalize fallback");
        assert_eq!(fallback_summary.hybrid_gave_up_count, 7);

        // 2. Store + Streaming
        let tmp = TempDir::new().expect("tempdir");
        let gov = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
        let telemetry = Arc::new(TelemetryTracker::new());
        let store = Arc::new(
            ScanStore::create_with_telemetry(
                tmp.path(),
                ScanStoreConfig::default(),
                Arc::clone(&gov),
                Arc::clone(&telemetry),
            )
            .expect("create store"),
        );
        let scan_dir = store.scan_dir().to_path_buf();

        let plan = DetectionPlan::from_sources(Vec::new(), &BTreeSet::new()).expect("empty plan");
        let buf = Arc::new(Mutex::new(Vec::new()));
        let streaming = Arc::new(
            StreamingExportSink::with_telemetry_packs(
                Box::new(SharedBuf(Arc::clone(&buf))),
                &plan,
                &[] as &[Arc<ads_pack::Pack>],
                Arc::clone(&gov),
                Arc::clone(&telemetry),
                StreamingExportConfig {
                    format: StreamExportFormat::Jsonl,
                    ..StreamingExportConfig::default()
                },
            )
            .expect("streaming sink"),
        );

        let coord = CoordinatedSink::new(
            Some(Arc::clone(&store)),
            Some(Arc::clone(&streaming)),
            Arc::clone(&telemetry),
        );
        coord.report_hybrid_gave_up(5).expect("coord delta 1");
        coord.report_hybrid_gave_up(6).expect("coord delta 2");
        assert_eq!(coord.hybrid_gave_up_count(), 11);

        // Finalize streaming directly to assert it received the forwarded deltas too
        let stream_only =
            CoordinatedSink::new(None, Some(Arc::clone(&streaming)), Arc::clone(&telemetry));
        let stream_summary = stream_only.finalize().expect("finalize streaming");
        assert_eq!(stream_summary.hybrid_gave_up_count, 11);

        let store_only = CoordinatedSink::new(Some(Arc::clone(&store)), None, telemetry);
        let store_summary = store_only.finalize().expect("finalize store");
        assert_eq!(store_summary.hybrid_gave_up_count, 11);

        drop(coord);
        drop(store_only);
        drop(store);
        let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
        assert_eq!(ro.scan_summary().hybrid_gave_up_count, 11);
    }
}
