//! Host adapters bridging live plugin runtimes (`NativeInProcess`, `OutOfProcessPool`,
//! `WasmSandbox`) into `ads-extract` (`FormatExtractor`, `LocatorResolverDelegate`) and
//! `ads-export` (`PostScanExporter`).

mod analyzer;
mod connector;
mod engine;
mod exporter;
mod extractor;
mod lazy_extractor;
mod reveal;
mod supervisor_observer;
mod validator;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use ads_export::stage_b::RevealExportStatus;
use ads_extract::text::OffsetRun;
use ads_extract::{
    BoundedChildSpillWriter, ContainerQuotaState, EscalateReason, ExtractContext, ExtractError,
    OffsetMap, ProbeInfo, ProbeMatch,
};
use ads_plugin::{
    ADS_ERR_INVALID_ARGUMENT, ADS_ERR_RESOURCE_LIMIT, ADS_ESCALATE_REASON_COMPLEX_LAYOUT,
    ADS_ESCALATE_REASON_CORRUPT_STRUCTURE, ADS_ESCALATE_REASON_ENCRYPTED,
    ADS_ESCALATE_REASON_SCANNED_IMAGE_ONLY, ADS_ESCALATE_REASON_UNMAPPABLE_FONT,
    ADS_ESCALATE_REASON_UNSUPPORTED_FILTER, ADS_ESCALATE_REASON_XFA_FORM,
    ADS_SKIP_REASON_ENCRYPTED, ADS_SKIP_REASON_ESCALATION_UNAVAILABLE,
    ADS_SKIP_REASON_PRE_SCAN_FILTERED, ADS_SKIP_REASON_UNCHANGED_INCREMENTAL, PluginError,
    PluginState,
};
use ads_sink::{ErrorKind, SkipReason, StructuralUnit};
use ads_types::{LocatorSegment, PluginFaultSummary, ReadPlan};

use crate::native_in_process::{LoadedNativePlugin, NativeExportSession};
use crate::oop::{OutOfProcessExportSession, OutOfProcessPool};
use crate::types::{
    CancelSignal, RuntimeAntiBombLimits, RuntimeChildStream, RuntimeExportDistinct,
    RuntimeExportFinding, RuntimeExportObject, RuntimeExportSink, RuntimeExtractContext,
    RuntimeExtractOutcome, RuntimeExtractorCapabilities, RuntimeExtractorSink,
    RuntimeExtractorSource, RuntimeExtractorTierScore, RuntimeOffsetMap, RuntimeProbeInfo,
    RuntimeProbeMatch, RuntimeReadPlan, RuntimeResolvedLocatorText,
};
use crate::wasm_sandbox::WasmSandbox;

pub use analyzer::{
    AnalyzerLaunchMode, AnalyzerRuntimeBackend, AnalyzerSanitizationStats,
    DEFAULT_MAX_CONCURRENT_INFERENCES, MAX_CONCURRENT_INFERENCES, MAX_EXTERNAL_LLR,
    MIN_CONCURRENT_INFERENCES, MIN_EXTERNAL_LLR, PluginAnalyzerAdapter, PluginAnalyzerBackend,
    PluginAnalyzerConfig, parse_max_concurrent_inferences_from_json,
};
pub(crate) use connector::validate_and_normalize_selected_roots_with_json;
pub use connector::{
    ConnectorCapabilities, ConnectorChildEntry, ConnectorChildKind, ConnectorDiscoverContext,
    ConnectorHasChildrenHint, ConnectorListPage, ConnectorListRequest, ConnectorObjectMeta,
    ConnectorOpError, ConnectorOpenMode, ConnectorOpenOptions, ConnectorRecordBatch,
    ConnectorRuntimeBackend, ConnectorRuntimeHandle, ConnectorWriteRequest, ConnectorWriteResult,
    DEFAULT_LIST_PAGE_SIZE, MAX_LIST_CURSOR_BYTES, MAX_LIST_PAGE_SIZE, MAX_SELECTED_ROOTS,
    MAX_SELECTED_ROOTS_JSON_BYTES, PluginConnectorAdapter, RemoteObjectWriteBackend,
    validate_and_normalize_list_request, validate_and_normalize_selected_roots,
};
pub use engine::PluginEngineAdapter;
pub use exporter::PluginExporterAdapter;
pub use extractor::PluginExtractorAdapter;
pub use lazy_extractor::{ExtractorLaunchMode, LazyExtractorBackend};
pub use reveal::PluginLocatorDelegate;
pub use supervisor_observer::{SharedSupervisorAttemptObserver, SupervisorAttemptObserver};
pub use validator::{
    PluginValidatorBackend, ValidatorRuntimeBackend, map_plugin_error_to_supervisor,
    register_oop_validator,
};

pub(crate) const ADS_ERR_CANCELLED_STATUS: i32 = ads_plugin::ADS_ERR_CANCELLED;

// ---------------------------------------------------------------------------
// Abstract runtime backends
// ---------------------------------------------------------------------------

/// Abstract extractor runtime backend implemented uniformly by `LoadedNativePlugin`
/// (`NativeInProcess`), `OutOfProcessPool` (`NativeOutOfProcess`), and `WasmSandbox`.
pub trait ExtractorRuntimeBackend: Send + Sync {
    /// Returns `true` when the underlying plugin supervisor has tripped into `DisabledFaulted`.
    fn is_disabled_faulted(&self) -> bool {
        false
    }

    /// Returns a fault summary from the underlying runtime supervisor when `DisabledFaulted`.
    fn runtime_fault_summary(&self) -> Option<PluginFaultSummary> {
        None
    }

    /// Records a host-verified application-level plugin invocation fault on the backend's
    /// supervisor. Called strictly after the host adapter has ruled out cancellation and
    /// host-side source/sink/child callback errors.
    fn record_application_fault(&self, _reason: &str) {}

    /// Returns `true` when host-side metadata probing should be used instead of invoking the
    /// plugin backend's `probe()` (e.g. for lazily initialized out-of-process extractors).
    fn uses_host_side_probe(&self) -> bool {
        false
    }

    /// Queries v1.2 extractor capabilities (`Ok(None)` for v1.1 plugins).
    fn extractor_capabilities(
        &self,
        cancel: Option<&AtomicBool>,
    ) -> Result<Option<RuntimeExtractorCapabilities>, PluginError>;

    /// Evaluates format match strength for `info`.
    fn probe(
        &self,
        info: &RuntimeProbeInfo,
        cancel: Option<&AtomicBool>,
    ) -> Result<RuntimeExtractorTierScore, PluginError>;

    /// Runs streaming extraction (`extract_stream_v2` / `open-stream`).
    fn extract_stream(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        ctx: &RuntimeExtractContext,
        sink: &mut dyn RuntimeExtractorSink<'_>,
        cancel: Option<&AtomicBool>,
    ) -> Result<RuntimeExtractOutcome, PluginError>;

    /// Runs streaming extraction with a live cooperative cancellation predicate
    /// (used for `CancelToken::Callback` such as `Pause` / `Cancel` / stall watchdog).
    fn extract_stream_with_cancel_fn(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        ctx: &RuntimeExtractContext,
        sink: &mut dyn RuntimeExtractorSink<'_>,
        _cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<RuntimeExtractOutcome, PluginError> {
        self.extract_stream(source, ctx, sink, None)
    }

    /// Resolves leaf UTF-8 text and structural metadata for Reveal without keys or catalog.
    fn resolve_locator_text(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        segments: &[LocatorSegment],
        cancel: Option<&AtomicBool>,
    ) -> Result<Option<RuntimeResolvedLocatorText>, PluginError>;

    /// Resolves leaf UTF-8 text with a live cooperative cancellation predicate.
    fn resolve_locator_text_with_cancel_fn(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        segments: &[LocatorSegment],
        _cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<Option<RuntimeResolvedLocatorText>, PluginError> {
        self.resolve_locator_text(source, segments, None)
    }

    /// Streams a single container archive entry into `child_stream` for Reveal.
    fn resolve_archive_entry<'a>(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        entry_path: &str,
        child_stream: Box<dyn RuntimeChildStream + 'a>,
        cancel: Option<&AtomicBool>,
    ) -> Result<(), PluginError>;

    /// Streams a single container archive entry with a live cooperative cancellation predicate.
    fn resolve_archive_entry_with_cancel_fn<'a>(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        entry_path: &str,
        child_stream: Box<dyn RuntimeChildStream + 'a>,
        _cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<(), PluginError> {
        self.resolve_archive_entry(source, entry_path, child_stream, None)
    }
}

impl ExtractorRuntimeBackend for LoadedNativePlugin {
    fn extractor_capabilities(
        &self,
        _cancel: Option<&AtomicBool>,
    ) -> Result<Option<RuntimeExtractorCapabilities>, PluginError> {
        Self::extractor_capabilities(self)
    }

    fn probe(
        &self,
        info: &RuntimeProbeInfo,
        _cancel: Option<&AtomicBool>,
    ) -> Result<RuntimeExtractorTierScore, PluginError> {
        Self::probe(self, info)
    }

    fn extract_stream(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        ctx: &RuntimeExtractContext,
        sink: &mut dyn RuntimeExtractorSink<'_>,
        _cancel: Option<&AtomicBool>,
    ) -> Result<RuntimeExtractOutcome, PluginError> {
        Self::extract_stream(self, source, ctx, sink)
    }

    fn resolve_locator_text(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        segments: &[LocatorSegment],
        _cancel: Option<&AtomicBool>,
    ) -> Result<Option<RuntimeResolvedLocatorText>, PluginError> {
        Self::resolve_locator_text(self, source, segments)
    }

    fn resolve_archive_entry<'a>(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        entry_path: &str,
        child_stream: Box<dyn RuntimeChildStream + 'a>,
        _cancel: Option<&AtomicBool>,
    ) -> Result<(), PluginError> {
        Self::resolve_archive_entry(self, source, entry_path, child_stream)
    }
}

impl ExtractorRuntimeBackend for OutOfProcessPool {
    fn is_disabled_faulted(&self) -> bool {
        self.supervisor_state() == PluginState::DisabledFaulted
    }

    fn runtime_fault_summary(&self) -> Option<PluginFaultSummary> {
        let summary = self.fault_summary();
        summary.disabled_faulted.then_some(summary)
    }

    fn extractor_capabilities(
        &self,
        cancel: Option<&AtomicBool>,
    ) -> Result<Option<RuntimeExtractorCapabilities>, PluginError> {
        Self::extractor_capabilities(self, cancel)
    }

    fn probe(
        &self,
        info: &RuntimeProbeInfo,
        cancel: Option<&AtomicBool>,
    ) -> Result<RuntimeExtractorTierScore, PluginError> {
        Self::probe(self, info, cancel)
    }

    fn extract_stream(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        ctx: &RuntimeExtractContext,
        sink: &mut dyn RuntimeExtractorSink<'_>,
        cancel: Option<&AtomicBool>,
    ) -> Result<RuntimeExtractOutcome, PluginError> {
        Self::extract_stream(self, source, ctx, sink, cancel)
    }

    fn extract_stream_with_cancel_fn(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        ctx: &RuntimeExtractContext,
        sink: &mut dyn RuntimeExtractorSink<'_>,
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<RuntimeExtractOutcome, PluginError> {
        self.extract_stream_with_cancel(source, ctx, sink, cancel.map(CancelSignal::Callback))
    }

    fn resolve_locator_text(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        segments: &[LocatorSegment],
        cancel: Option<&AtomicBool>,
    ) -> Result<Option<RuntimeResolvedLocatorText>, PluginError> {
        Self::resolve_locator_text(self, source, segments, cancel)
    }

    fn resolve_locator_text_with_cancel_fn(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        segments: &[LocatorSegment],
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<Option<RuntimeResolvedLocatorText>, PluginError> {
        self.resolve_locator_text_with_cancel(source, segments, cancel.map(CancelSignal::Callback))
    }

    fn resolve_archive_entry<'a>(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        entry_path: &str,
        child_stream: Box<dyn RuntimeChildStream + 'a>,
        cancel: Option<&AtomicBool>,
    ) -> Result<(), PluginError> {
        Self::resolve_archive_entry(self, source, entry_path, child_stream, cancel)
    }

    fn resolve_archive_entry_with_cancel_fn<'a>(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        entry_path: &str,
        child_stream: Box<dyn RuntimeChildStream + 'a>,
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<(), PluginError> {
        self.resolve_archive_entry_with_cancel(
            source,
            entry_path,
            child_stream,
            cancel.map(CancelSignal::Callback),
        )
    }
}

impl ExtractorRuntimeBackend for WasmSandbox {
    fn is_disabled_faulted(&self) -> bool {
        self.supervisor_state() == PluginState::DisabledFaulted
    }

    fn runtime_fault_summary(&self) -> Option<PluginFaultSummary> {
        let summary = self.fault_summary();
        summary.disabled_faulted.then_some(summary)
    }

    fn extractor_capabilities(
        &self,
        cancel: Option<&AtomicBool>,
    ) -> Result<Option<RuntimeExtractorCapabilities>, PluginError> {
        Self::extractor_capabilities(self, cancel).map(Some)
    }

    fn probe(
        &self,
        info: &RuntimeProbeInfo,
        cancel: Option<&AtomicBool>,
    ) -> Result<RuntimeExtractorTierScore, PluginError> {
        Self::probe(self, info, cancel)
    }

    fn extract_stream(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        ctx: &RuntimeExtractContext,
        sink: &mut dyn RuntimeExtractorSink<'_>,
        cancel: Option<&AtomicBool>,
    ) -> Result<RuntimeExtractOutcome, PluginError> {
        Self::extract_stream(self, source, ctx, sink, cancel)
    }

    fn extract_stream_with_cancel_fn(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        ctx: &RuntimeExtractContext,
        sink: &mut dyn RuntimeExtractorSink<'_>,
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<RuntimeExtractOutcome, PluginError> {
        self.extract_stream_with_cancel(source, ctx, sink, cancel.map(CancelSignal::Callback))
    }

    fn resolve_locator_text(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        segments: &[LocatorSegment],
        cancel: Option<&AtomicBool>,
    ) -> Result<Option<RuntimeResolvedLocatorText>, PluginError> {
        Self::resolve_locator_text(self, source, segments, cancel)
    }

    fn resolve_locator_text_with_cancel_fn(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        segments: &[LocatorSegment],
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<Option<RuntimeResolvedLocatorText>, PluginError> {
        self.resolve_locator_text_with_cancel(source, segments, cancel.map(CancelSignal::Callback))
    }

    fn resolve_archive_entry<'a>(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        entry_path: &str,
        child_stream: Box<dyn RuntimeChildStream + 'a>,
        cancel: Option<&AtomicBool>,
    ) -> Result<(), PluginError> {
        Self::resolve_archive_entry(self, source, entry_path, child_stream, cancel)
    }

    fn resolve_archive_entry_with_cancel_fn<'a>(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        entry_path: &str,
        child_stream: Box<dyn RuntimeChildStream + 'a>,
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<(), PluginError> {
        self.resolve_archive_entry_with_cancel(
            source,
            entry_path,
            child_stream,
            cancel.map(CancelSignal::Callback),
        )
    }
}

/// Unified enum wrapping any of the 3 live extractor execution runtimes.
#[derive(Debug, Clone)]
pub enum PluginExtractorBackend {
    /// Native `cdylib` loaded in-process via `libloading`.
    NativeInProcess(Arc<LoadedNativePlugin>),
    /// Native `cdylib` isolated in an `OutOfProcessPool` of `ads-plugin-host` workers.
    OutOfProcess(Arc<OutOfProcessPool>),
    /// Capability-restricted `WasmSandbox` (`ads:plugin@1.2.0`).
    Wasm(Arc<WasmSandbox>),
}

impl ExtractorRuntimeBackend for PluginExtractorBackend {
    fn is_disabled_faulted(&self) -> bool {
        match self {
            Self::NativeInProcess(p) => ExtractorRuntimeBackend::is_disabled_faulted(&**p),
            Self::OutOfProcess(p) => ExtractorRuntimeBackend::is_disabled_faulted(&**p),
            Self::Wasm(p) => ExtractorRuntimeBackend::is_disabled_faulted(&**p),
        }
    }

    fn runtime_fault_summary(&self) -> Option<PluginFaultSummary> {
        match self {
            Self::NativeInProcess(p) => ExtractorRuntimeBackend::runtime_fault_summary(&**p),
            Self::OutOfProcess(p) => ExtractorRuntimeBackend::runtime_fault_summary(&**p),
            Self::Wasm(p) => ExtractorRuntimeBackend::runtime_fault_summary(&**p),
        }
    }

    fn uses_host_side_probe(&self) -> bool {
        match self {
            Self::NativeInProcess(p) => ExtractorRuntimeBackend::uses_host_side_probe(&**p),
            Self::OutOfProcess(p) => ExtractorRuntimeBackend::uses_host_side_probe(&**p),
            Self::Wasm(p) => ExtractorRuntimeBackend::uses_host_side_probe(&**p),
        }
    }

    fn extractor_capabilities(
        &self,
        cancel: Option<&AtomicBool>,
    ) -> Result<Option<RuntimeExtractorCapabilities>, PluginError> {
        match self {
            Self::NativeInProcess(p) => {
                ExtractorRuntimeBackend::extractor_capabilities(&**p, cancel)
            }
            Self::OutOfProcess(p) => ExtractorRuntimeBackend::extractor_capabilities(&**p, cancel),
            Self::Wasm(p) => ExtractorRuntimeBackend::extractor_capabilities(&**p, cancel),
        }
    }

    fn probe(
        &self,
        info: &RuntimeProbeInfo,
        cancel: Option<&AtomicBool>,
    ) -> Result<RuntimeExtractorTierScore, PluginError> {
        match self {
            Self::NativeInProcess(p) => ExtractorRuntimeBackend::probe(&**p, info, cancel),
            Self::OutOfProcess(p) => ExtractorRuntimeBackend::probe(&**p, info, cancel),
            Self::Wasm(p) => ExtractorRuntimeBackend::probe(&**p, info, cancel),
        }
    }

    fn extract_stream(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        ctx: &RuntimeExtractContext,
        sink: &mut dyn RuntimeExtractorSink<'_>,
        cancel: Option<&AtomicBool>,
    ) -> Result<RuntimeExtractOutcome, PluginError> {
        match self {
            Self::NativeInProcess(p) => {
                ExtractorRuntimeBackend::extract_stream(&**p, source, ctx, sink, cancel)
            }
            Self::OutOfProcess(p) => {
                ExtractorRuntimeBackend::extract_stream(&**p, source, ctx, sink, cancel)
            }
            Self::Wasm(p) => {
                ExtractorRuntimeBackend::extract_stream(&**p, source, ctx, sink, cancel)
            }
        }
    }

    fn extract_stream_with_cancel_fn(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        ctx: &RuntimeExtractContext,
        sink: &mut dyn RuntimeExtractorSink<'_>,
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<RuntimeExtractOutcome, PluginError> {
        match self {
            Self::NativeInProcess(p) => ExtractorRuntimeBackend::extract_stream_with_cancel_fn(
                &**p, source, ctx, sink, cancel,
            ),
            Self::OutOfProcess(p) => ExtractorRuntimeBackend::extract_stream_with_cancel_fn(
                &**p, source, ctx, sink, cancel,
            ),
            Self::Wasm(p) => ExtractorRuntimeBackend::extract_stream_with_cancel_fn(
                &**p, source, ctx, sink, cancel,
            ),
        }
    }

    fn resolve_locator_text(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        segments: &[LocatorSegment],
        cancel: Option<&AtomicBool>,
    ) -> Result<Option<RuntimeResolvedLocatorText>, PluginError> {
        match self {
            Self::NativeInProcess(p) => {
                ExtractorRuntimeBackend::resolve_locator_text(&**p, source, segments, cancel)
            }
            Self::OutOfProcess(p) => {
                ExtractorRuntimeBackend::resolve_locator_text(&**p, source, segments, cancel)
            }
            Self::Wasm(p) => {
                ExtractorRuntimeBackend::resolve_locator_text(&**p, source, segments, cancel)
            }
        }
    }

    fn resolve_locator_text_with_cancel_fn(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        segments: &[LocatorSegment],
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<Option<RuntimeResolvedLocatorText>, PluginError> {
        match self {
            Self::NativeInProcess(p) => {
                ExtractorRuntimeBackend::resolve_locator_text_with_cancel_fn(
                    &**p, source, segments, cancel,
                )
            }
            Self::OutOfProcess(p) => ExtractorRuntimeBackend::resolve_locator_text_with_cancel_fn(
                &**p, source, segments, cancel,
            ),
            Self::Wasm(p) => ExtractorRuntimeBackend::resolve_locator_text_with_cancel_fn(
                &**p, source, segments, cancel,
            ),
        }
    }

    fn resolve_archive_entry<'a>(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        entry_path: &str,
        child_stream: Box<dyn RuntimeChildStream + 'a>,
        cancel: Option<&AtomicBool>,
    ) -> Result<(), PluginError> {
        match self {
            Self::NativeInProcess(p) => ExtractorRuntimeBackend::resolve_archive_entry(
                &**p,
                source,
                entry_path,
                child_stream,
                cancel,
            ),
            Self::OutOfProcess(p) => ExtractorRuntimeBackend::resolve_archive_entry(
                &**p,
                source,
                entry_path,
                child_stream,
                cancel,
            ),
            Self::Wasm(p) => ExtractorRuntimeBackend::resolve_archive_entry(
                &**p,
                source,
                entry_path,
                child_stream,
                cancel,
            ),
        }
    }

    fn resolve_archive_entry_with_cancel_fn<'a>(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        entry_path: &str,
        child_stream: Box<dyn RuntimeChildStream + 'a>,
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<(), PluginError> {
        match self {
            Self::NativeInProcess(p) => {
                ExtractorRuntimeBackend::resolve_archive_entry_with_cancel_fn(
                    &**p,
                    source,
                    entry_path,
                    child_stream,
                    cancel,
                )
            }
            Self::OutOfProcess(p) => ExtractorRuntimeBackend::resolve_archive_entry_with_cancel_fn(
                &**p,
                source,
                entry_path,
                child_stream,
                cancel,
            ),
            Self::Wasm(p) => ExtractorRuntimeBackend::resolve_archive_entry_with_cancel_fn(
                &**p,
                source,
                entry_path,
                child_stream,
                cancel,
            ),
        }
    }
}

/// Active Stage B export session backed by either an in-process or out-of-process plugin.
pub trait ExporterRuntimeSession {
    /// Writes a scanned object summary (`Affected`/`Clean`/`Skipped`/`Errored`).
    fn write_object(&mut self, obj: &RuntimeExportObject) -> Result<(), PluginError>;
    /// Writes an owned scanned object summary without extra cloning when buffered.
    fn write_object_owned(&mut self, obj: RuntimeExportObject) -> Result<(), PluginError> {
        self.write_object(&obj)
    }
    /// Writes an occurrence finding record (`value_hmac` strictly opt-in).
    fn write_finding(&mut self, finding: &RuntimeExportFinding) -> Result<(), PluginError>;
    /// Writes an owned occurrence finding record without extra cloning when buffered.
    fn write_finding_owned(&mut self, finding: RuntimeExportFinding) -> Result<(), PluginError> {
        self.write_finding(&finding)
    }
    /// Writes a distinct-value record (`value_hmac` strictly opt-in).
    fn write_distinct(&mut self, distinct: &RuntimeExportDistinct) -> Result<(), PluginError>;
    /// Writes an owned distinct-value record without extra cloning when buffered.
    fn write_distinct_owned(&mut self, distinct: RuntimeExportDistinct) -> Result<(), PluginError> {
        self.write_distinct(&distinct)
    }
    /// Finalizes and flushes the export stream.
    fn finish(self: Box<Self>) -> Result<(), PluginError>;
    /// Aborts and cleans up an interrupted/cancelled export session.
    fn abort(self: Box<Self>);
}

impl ExporterRuntimeSession for NativeExportSession<'_> {
    fn write_object(&mut self, obj: &RuntimeExportObject) -> Result<(), PluginError> {
        Self::write_object(self, obj)
    }

    fn write_finding(&mut self, finding: &RuntimeExportFinding) -> Result<(), PluginError> {
        Self::write_finding(self, finding)
    }

    fn write_distinct(&mut self, distinct: &RuntimeExportDistinct) -> Result<(), PluginError> {
        Self::write_distinct(self, distinct)
    }

    fn finish(self: Box<Self>) -> Result<(), PluginError> {
        (*self).finish()
    }

    fn abort(self: Box<Self>) {
        (*self).abort();
    }
}

impl ExporterRuntimeSession for OutOfProcessExportSession<'_> {
    fn write_object(&mut self, obj: &RuntimeExportObject) -> Result<(), PluginError> {
        Self::write_object(self, obj)
    }

    fn write_object_owned(&mut self, obj: RuntimeExportObject) -> Result<(), PluginError> {
        Self::write_object_owned(self, obj)
    }

    fn write_finding(&mut self, finding: &RuntimeExportFinding) -> Result<(), PluginError> {
        Self::write_finding(self, finding)
    }

    fn write_finding_owned(&mut self, finding: RuntimeExportFinding) -> Result<(), PluginError> {
        Self::write_finding_owned(self, finding)
    }

    fn write_distinct(&mut self, distinct: &RuntimeExportDistinct) -> Result<(), PluginError> {
        Self::write_distinct(self, distinct)
    }

    fn write_distinct_owned(&mut self, distinct: RuntimeExportDistinct) -> Result<(), PluginError> {
        Self::write_distinct_owned(self, distinct)
    }

    fn finish(self: Box<Self>) -> Result<(), PluginError> {
        (*self).finish()
    }

    fn abort(self: Box<Self>) {
        (*self).abort();
    }
}

/// Abstract Stage B exporter runtime backend implemented by `LoadedNativePlugin` and `OutOfProcessPool`.
pub trait ExporterRuntimeBackend: Send + Sync {
    /// Opens a Stage B v1.2 export session streaming directly into `sink`.
    fn begin_export<'a>(
        &'a self,
        meta_json: &[u8],
        sink: Box<dyn RuntimeExportSink + 'a>,
        cancel: Option<&'a AtomicBool>,
    ) -> Result<Box<dyn ExporterRuntimeSession + 'a>, PluginError>;
}

impl ExporterRuntimeBackend for LoadedNativePlugin {
    fn begin_export<'a>(
        &'a self,
        meta_json: &[u8],
        sink: Box<dyn RuntimeExportSink + 'a>,
        _cancel: Option<&'a AtomicBool>,
    ) -> Result<Box<dyn ExporterRuntimeSession + 'a>, PluginError> {
        Self::begin_export(self, meta_json, sink)
            .map(|s| Box::new(s) as Box<dyn ExporterRuntimeSession + 'a>)
    }
}

impl ExporterRuntimeBackend for OutOfProcessPool {
    fn begin_export<'a>(
        &'a self,
        meta_json: &[u8],
        sink: Box<dyn RuntimeExportSink + 'a>,
        cancel: Option<&'a AtomicBool>,
    ) -> Result<Box<dyn ExporterRuntimeSession + 'a>, PluginError> {
        Self::begin_export(self, meta_json, sink, cancel)
            .map(|s| Box::new(s) as Box<dyn ExporterRuntimeSession + 'a>)
    }
}

/// Unified enum wrapping native in-process or out-of-process exporter runtimes.
#[derive(Debug, Clone)]
pub enum PluginExporterBackend {
    /// Native `cdylib` loaded in-process via `libloading`.
    NativeInProcess(Arc<LoadedNativePlugin>),
    /// Native `cdylib` isolated in an `OutOfProcessPool`.
    OutOfProcess(Arc<OutOfProcessPool>),
}

impl ExporterRuntimeBackend for PluginExporterBackend {
    fn begin_export<'a>(
        &'a self,
        meta_json: &[u8],
        sink: Box<dyn RuntimeExportSink + 'a>,
        cancel: Option<&'a AtomicBool>,
    ) -> Result<Box<dyn ExporterRuntimeSession + 'a>, PluginError> {
        match self {
            Self::NativeInProcess(p) => {
                ExporterRuntimeBackend::begin_export(&**p, meta_json, sink, cancel)
            }
            Self::OutOfProcess(p) => {
                ExporterRuntimeBackend::begin_export(&**p, meta_json, sink, cancel)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Shared quota-metered child stream (used by both Extraction and Reveal)
// ---------------------------------------------------------------------------

pub(crate) struct MeteredChildStream<'a, F>
where
    F: FnOnce(BoundedChildSpillWriter) -> Result<(), ExtractError> + Send,
{
    pub(crate) depth: u32,
    pub(crate) quota: Arc<ContainerQuotaState>,
    pub(crate) unreported_compressed: Arc<AtomicU64>,
    pub(crate) writer: BoundedChildSpillWriter,
    pub(crate) child_error: Arc<Mutex<Option<ExtractError>>>,
    pub(crate) cancel_signal: Option<CancelSignal<'a>>,
    pub(crate) cancel_bridge: Arc<AtomicBool>,
    pub(crate) on_finish: F,
}

impl<F> MeteredChildStream<'_, F>
where
    F: FnOnce(BoundedChildSpillWriter) -> Result<(), ExtractError> + Send,
{
    fn record_error(
        child_error: &Arc<Mutex<Option<ExtractError>>>,
        err: ExtractError,
    ) -> PluginError {
        let status = match &err {
            ExtractError::Cancelled => ADS_ERR_CANCELLED_STATUS,
            ExtractError::Quota(_) | ExtractError::Pool(_) => ADS_ERR_RESOURCE_LIMIT,
            _ => ADS_ERR_INVALID_ARGUMENT,
        };
        let msg = err.to_string();
        let mut guard = child_error.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.is_none() {
            *guard = Some(err);
        }
        PluginError::PluginInvocationFailed {
            status,
            message: msg,
        }
    }
}

impl<F> RuntimeChildStream for MeteredChildStream<'_, F>
where
    F: FnOnce(BoundedChildSpillWriter) -> Result<(), ExtractError> + Send,
{
    fn write(&mut self, data: &[u8]) -> Result<(), PluginError> {
        if self.cancel_signal.is_some_and(CancelSignal::is_cancelled)
            || self.cancel_bridge.load(Ordering::Relaxed)
        {
            self.cancel_bridge.store(true, Ordering::Relaxed);
            return Err(Self::record_error(
                &self.child_error,
                ExtractError::Cancelled,
            ));
        }
        // Atomically claim all compressed bytes read since the previous child write across
        // all open child streams (including pre-buffered headers/solid blocks/read-ahead).
        let compressed_delta = self.unreported_compressed.swap(0, Ordering::Relaxed);
        let expanded_delta = u64::try_from(data.len()).unwrap_or(u64::MAX);

        if let Err(err) = self
            .quota
            .record_expansion(self.depth, compressed_delta, expanded_delta)
        {
            return Err(Self::record_error(&self.child_error, err));
        }
        if let Err(err) = self.writer.write_chunk(data) {
            return Err(Self::record_error(&self.child_error, err));
        }
        Ok(())
    }

    fn finish(self: Box<Self>) -> Result<(), PluginError> {
        let Self {
            writer,
            child_error,
            on_finish,
            ..
        } = *self;
        if let Err(err) = on_finish(writer) {
            return Err(Self::record_error(&child_error, err));
        }
        Ok(())
    }

    fn abort(self: Box<Self>) {
        // Dropping `BoundedChildSpillWriter` releases any in-memory lease and deletes any temp file.
        drop(self);
    }
}

// ---------------------------------------------------------------------------
// Conversion helpers
// ---------------------------------------------------------------------------

pub(crate) fn probe_info_to_runtime(info: &ProbeInfo<'_>) -> RuntimeProbeInfo {
    RuntimeProbeInfo {
        head: info.head.to_vec(),
        tail: info.tail.map(<[u8]>::to_vec),
        file_name: info.file_name.map(str::to_owned),
        extension: info.effective_extension().map(str::to_owned),
        mime_hint: info.mime_hint.map(str::to_owned),
        total_len: info.total_len,
    }
}

pub(crate) const fn map_probe_match(m: RuntimeProbeMatch) -> ProbeMatch {
    match m {
        RuntimeProbeMatch::None => ProbeMatch::None,
        RuntimeProbeMatch::ExtensionOnly => ProbeMatch::ExtensionOnly,
        RuntimeProbeMatch::Magic => ProbeMatch::Magic,
        RuntimeProbeMatch::ContainerSpecialized => ProbeMatch::ContainerSpecialized,
    }
}

pub(crate) fn build_runtime_extract_context(ctx: &ExtractContext<'_>) -> RuntimeExtractContext {
    let read_plan = match ctx.read_plan {
        ReadPlan::Full => RuntimeReadPlan::Full,
        ReadPlan::FastScan {
            seed,
            num_windows,
            window_size,
            ..
        } => RuntimeReadPlan::FastScan {
            seed,
            num_windows: u64::try_from(num_windows).unwrap_or(u64::MAX),
            window_size,
        },
    };
    let limits = RuntimeAntiBombLimits {
        max_depth: ctx.container_limits.max_depth,
        current_depth: ctx.depth,
        max_entries: RuntimeAntiBombLimits::default().max_entries,
        max_expanded_bytes: ctx.container_limits.max_expanded_bytes,
        min_ratio_check_bytes: ctx.container_limits.min_ratio_check_bytes,
        max_expansion_ratio: ctx.container_limits.max_expansion_ratio,
    };
    RuntimeExtractContext {
        file_name: None,
        extension: ctx.extension.clone(),
        mime_hint: ctx.mime_hint.clone(),
        read_plan,
        limits,
        max_cpu_threads: u32::try_from(ctx.max_cpu_threads).unwrap_or(1),
        ocr_available: ctx.ocr_available,
    }
}

pub(crate) fn convert_offset_map(map: &RuntimeOffsetMap) -> OffsetMap {
    match map {
        RuntimeOffsetMap::Identity { raw_start, len } => OffsetMap::Identity {
            raw_start: *raw_start,
            len: usize::try_from(*len).unwrap_or(usize::MAX),
        },
        RuntimeOffsetMap::Runs {
            raw_start,
            raw_end,
            utf8_len,
            runs,
        } => OffsetMap::Runs {
            raw_start: *raw_start,
            raw_end: *raw_end,
            utf8_len: usize::try_from(*utf8_len).unwrap_or(usize::MAX),
            runs: runs
                .iter()
                .map(|r| OffsetRun {
                    utf8_start: usize::try_from(r.utf8_start).unwrap_or(usize::MAX),
                    utf8_end: usize::try_from(r.utf8_end).unwrap_or(usize::MAX),
                    raw_start: r.raw_start,
                    raw_unit_len: r.raw_unit_len,
                    utf8_unit_len: r.utf8_unit_len,
                })
                .collect(),
        },
    }
}

pub(crate) fn parse_structural_unit(unit: &str) -> StructuralUnit {
    match unit.trim().to_ascii_lowercase().as_str() {
        "pages" | "page" => StructuralUnit::Pages,
        "rows" | "row" => StructuralUnit::Rows,
        "entries" | "entry" => StructuralUnit::Entries,
        "sheets" | "sheet" => StructuralUnit::Sheets,
        _ => StructuralUnit::None,
    }
}

pub(crate) fn map_skip_reason(code: u32) -> SkipReason {
    match code {
        ADS_SKIP_REASON_ENCRYPTED => SkipReason::Encrypted,
        ADS_SKIP_REASON_PRE_SCAN_FILTERED => SkipReason::PreScanFiltered,
        ADS_SKIP_REASON_UNCHANGED_INCREMENTAL => SkipReason::UnchangedIncremental,
        ADS_SKIP_REASON_ESCALATION_UNAVAILABLE => SkipReason::EscalationUnavailable {
            format: String::from("unknown"),
            reason: String::from("plugin_skip"),
            suggested_plugin: None,
        },
        _ => SkipReason::BinaryUnsupported,
    }
}

pub(crate) fn map_escalate_reason(code: u32, detail: String) -> EscalateReason {
    match code {
        ADS_ESCALATE_REASON_ENCRYPTED => EscalateReason::Encrypted,
        ADS_ESCALATE_REASON_UNSUPPORTED_FILTER => EscalateReason::UnsupportedFilter(detail),
        ADS_ESCALATE_REASON_UNMAPPABLE_FONT => EscalateReason::UnmappableFont(detail),
        ADS_ESCALATE_REASON_SCANNED_IMAGE_ONLY => EscalateReason::ScannedImageOnly,
        ADS_ESCALATE_REASON_XFA_FORM => EscalateReason::XfaForm,
        ADS_ESCALATE_REASON_COMPLEX_LAYOUT => EscalateReason::ComplexLayout(detail),
        ADS_ESCALATE_REASON_CORRUPT_STRUCTURE => EscalateReason::CorruptStructure(detail),
        _ => EscalateReason::FormatSpecific {
            code: format!("plugin_escalate_{code}"),
            detail,
        },
    }
}

pub(crate) fn map_plugin_error_to_extract_error(
    err: PluginError,
    ctx: &ExtractContext<'_>,
) -> ExtractError {
    if ctx.is_cancelled() {
        return ExtractError::Cancelled;
    }
    match err {
        PluginError::PluginInvocationFailed {
            status: ADS_ERR_CANCELLED_STATUS,
            ..
        } => ExtractError::Cancelled,
        PluginError::Ipc(fault) => ExtractError::Io(fault.to_string()),
        _ => ExtractError::Aborted(ErrorKind::PluginError),
    }
}

pub(crate) fn extract_ext_from_name(name: &str) -> Option<&str> {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let (stem, ext) = base.rsplit_once('.')?;
    (!stem.is_empty() && !ext.is_empty()).then_some(ext)
}

pub(crate) const fn encode_reveal_status(status: Option<RevealExportStatus>) -> u32 {
    match status {
        None | Some(RevealExportStatus::NotRequested) => 0,
        Some(RevealExportStatus::Revealed) => 1,
        Some(RevealExportStatus::ValueChanged) => 2,
        Some(RevealExportStatus::BoundaryBroken) => 3,
        Some(RevealExportStatus::OutOfBounds) => 4,
        Some(RevealExportStatus::SourceMissing) => 5,
        Some(RevealExportStatus::UnsupportedLocator) => 6,
        Some(RevealExportStatus::UnsupportedDetector) => 7,
        Some(RevealExportStatus::KeyUnavailable) => 8,
        Some(RevealExportStatus::IoError) => 9,
        Some(RevealExportStatus::Unverifiable) => 10,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ads_mem::{MemoryGovernor, MemoryPlan, MemoryProfile};
    use ads_plugin::BundleError;

    fn test_governor() -> Arc<MemoryGovernor> {
        Arc::new(MemoryGovernor::from_plan(MemoryPlan::compute(
            MemoryProfile::Balanced,
            256 * 1024 * 1024,
            None,
            4,
        )))
    }

    #[test]
    fn map_plugin_error_bundle_maps_to_aborted_plugin_error() {
        let ctx = ExtractContext::new(test_governor());
        let err = PluginError::Bundle(BundleError::ArtifactDigestMismatch {
            filename: String::from("ads-extractor-ocr.so"),
            expected: String::from("1111"),
            actual: String::from("2222"),
        });
        assert_eq!(
            map_plugin_error_to_extract_error(err, &ctx),
            ExtractError::Aborted(ErrorKind::PluginError)
        );
    }

    #[test]
    fn build_runtime_extract_context_propagates_ocr_available() {
        let ctx_false = ExtractContext::new(test_governor());
        assert!(!build_runtime_extract_context(&ctx_false).ocr_available);

        let ctx_true = ExtractContext::new(test_governor()).with_ocr_available(true);
        assert!(build_runtime_extract_context(&ctx_true).ocr_available);
    }
}
