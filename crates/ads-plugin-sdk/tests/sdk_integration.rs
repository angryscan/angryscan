use std::ffi::{CStr, c_char, c_void};
use std::mem::size_of;
use std::ptr;
use std::slice;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ads_mem::{MIB, MemoryGovernor, MemoryProfile, PoolKind};
use ads_plugin::native_abi::{
    ADS_ABI_MINOR_V1_1, ADS_ABI_MINOR_V1_2, ADS_ABI_MINOR_V1_3, ADS_ABI_V1,
    ADS_CONNECTOR_OPEN_RANDOM_ACCESS, ADS_CONNECTOR_OPEN_READ, ADS_CONNECTOR_OPEN_RECORD_STREAM,
    ADS_ENGINE_MATCH_END_ONLY, ADS_ENGINE_OPS_V1_3_STRUCT_SIZE,
    ADS_ENGINE_PROGRAM_INFO_V1_STRUCT_SIZE, ADS_ENGINE_RULE_STATUS_END_ONLY,
    ADS_ENGINE_RULE_STATUS_REJECTED, ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST,
    ADS_EXPORT_DISTINCT_V1_2_STRUCT_SIZE, ADS_EXPORT_FINDING_V1_2_STRUCT_SIZE,
    ADS_EXPORT_OBJECT_STATUS_ERRORED, ADS_EXPORT_OBJECT_V1_2_STRUCT_SIZE,
    ADS_EXPORT_SINK_MIN_V1_1_STRUCT_SIZE, ADS_EXPORT_SINK_V1_2_STRUCT_SIZE,
    ADS_EXTRACT_CONTEXT_V1_2_STRUCT_SIZE, ADS_EXTRACT_OUTCOME_COMPLETED,
    ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE, ADS_EXTRACTOR_CAPABILITIES_V1_2_STRUCT_SIZE,
    ADS_EXTRACTOR_SINK_MIN_V1_1_STRUCT_SIZE, ADS_EXTRACTOR_SINK_V1_2_STRUCT_SIZE,
    ADS_HOST_API_MIN_V1_1_STRUCT_SIZE, ADS_LOCATOR_DB_RECORD, ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE,
    ADS_OFFSET_MAP_IDENTITY, ADS_OFFSET_MAP_RUNS, ADS_OFFSET_MAP_V1_2_STRUCT_SIZE,
    ADS_PLUGIN_MIN_V1_STRUCT_SIZE, ADS_READ_PLAN_FULL, ADS_RECORD_FIELD_V1_2_STRUCT_SIZE,
    AdsChunkInputV1, AdsDiscoverCallbacksV1, AdsDiscoveredObjectV1, AdsEngineMatchV1,
    AdsEngineProgramInfoV1, AdsExportDistinctV1, AdsExportDistinctV1_2, AdsExportFindingV1,
    AdsExportFindingV1_2, AdsExportObjectV1, AdsExportObjectV1_2, AdsExportSinkV1,
    AdsExtractContextV1_2, AdsExtractOutcomeV1_2, AdsExtractorCapabilitiesV1_2, AdsExtractorSinkV1,
    AdsExtractorSourceV1, AdsExtractorTierScoreV1, AdsHostApi, AdsHostApiV1, AdsLocatorSegmentV1,
    AdsLocatorSegmentV1_2, AdsMutableSliceV1, AdsOffsetMapV1_2, AdsPluginDescriptorV1,
    AdsPluginOpsV1, AdsProbeInfoV1, AdsRecordFieldV1, AdsRecordFieldV1_2, AdsRecordRowV1, AdsSlice,
    AdsSpanFindingV1, NativeValidatorPlugin, decode_locator_segment_v1_2,
    validate_plugin_descriptor_v1_1, validate_plugin_descriptor_v1_2,
    validate_plugin_descriptor_v1_3,
};
use ads_plugin::{PluginError, PluginKind};
use ads_plugin_sdk::{
    ADS_ERR_ABI_VERSION, ADS_ERR_BUFFER_TOO_SMALL, ADS_ERR_INTERNAL_PANIC,
    ADS_ERR_INVALID_ARGUMENT, ADS_ERR_INVALID_STRUCT_SIZE, ADS_ERR_IO, ADS_ERR_UNSUPPORTED, ADS_OK,
    AnalyzerPlugin, ChildStream, ChunkInput, ConnectorOpenMode, ConnectorPlugin, DiscoverCallbacks,
    DiscoveredObject, EngineMatch, EnginePlugin, EngineProgramInfo, EngineRuleStatus,
    ExportDistinct, ExportDistinctV2, ExportFinding, ExportFindingV2, ExportObject, ExportObjectV2,
    ExportSink, ExporterPlugin, ExtractContext, ExtractOutcome, ExtractorCapabilities,
    ExtractorPlugin, ExtractorSink, ExtractorSource, ExtractorTierScore, HostAllocator,
    HostContext, HostLogger, LocatorSegment, LogLevel, MutableSlice, NativePlugin, OffsetMap,
    OffsetRun, OwnedLocatorSegment, OwnedRecordField, OwnedRecordRow, ProbeInfo, ProbeMatch,
    ReadPlan, RecordField, RecordFieldV2, ResolvedLocatorText, SdkError, SdkResult, Severity,
    SpanFinding, ValidatorPlugin, Verdict, export_native_plugin,
};

fn governor_with_1mib_compute_scratch() -> Arc<MemoryGovernor> {
    // EmbeddedUdf allocates 25% to ComputeScratch: 4 MiB total -> 1 MiB ComputeScratch.
    Arc::new(MemoryGovernor::new(
        MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: Some(4 * MIB),
        },
        64 * MIB,
        None,
        1,
    ))
}

#[allow(unsafe_code)]
unsafe fn cstr_to_str<'a>(ptr: *const c_char) -> &'a str {
    assert!(!ptr.is_null());
    // SAFETY: Caller guarantees `ptr` points to a valid NUL-terminated UTF-8 C string.
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("valid utf8 cstr")
}

#[allow(unsafe_code)]
unsafe fn slice_to_str<'a>(ptr: *const c_char, len: usize) -> &'a str {
    if len == 0 {
        return "";
    }
    assert!(!ptr.is_null());
    // SAFETY: Caller guarantees `[ptr, ptr + len)` is readable UTF-8.
    let bytes = unsafe { slice::from_raw_parts(ptr.cast::<u8>(), len) };
    std::str::from_utf8(bytes).expect("valid utf8 slice")
}

// ---------------------------------------------------------------------------
// 1. Sample Plugins for All 6 Roles
// ---------------------------------------------------------------------------

struct SampleValidator {
    pass_prefix: Vec<u8>,
}

impl NativePlugin for SampleValidator {
    fn init(host: &HostContext<'_>, cfg_json: &[u8]) -> SdkResult<Self> {
        if let Some(alloc) = host.allocator() {
            let mut scratch = alloc
                .alloc(1024, 16)
                .ok_or_else(|| SdkError::resource_limit("failed host scratch alloc"))?;
            scratch[0] = 0x42;
            assert_eq!(scratch[0], 0x42);
        }
        host.log(LogLevel::Info, "sample validator initialized");
        let prefix = if cfg_json.is_empty() {
            b"PASS".to_vec()
        } else {
            cfg_json.to_vec()
        };
        Ok(Self {
            pass_prefix: prefix,
        })
    }
}

impl ValidatorPlugin for SampleValidator {
    fn validate_batch(
        &self,
        detector_key: &str,
        items: &[&[u8]],
        out_verdicts: &mut [Verdict],
    ) -> SdkResult<()> {
        if detector_key == "unknown.key" {
            out_verdicts.fill(Verdict::Unknown);
            return Ok(());
        }
        for (item, dst) in items.iter().zip(out_verdicts.iter_mut()) {
            if item.starts_with(&self.pass_prefix) {
                *dst = Verdict::Pass;
            } else if *item == b"UNKN" {
                *dst = Verdict::Unknown;
            } else {
                *dst = Verdict::Fail;
            }
        }
        Ok(())
    }
}

export_native_plugin!(
    kind: validator,
    plugin: SampleValidator,
    id: "sdk.sample.validator",
    version: "1.1.0",
);

struct SampleAnalyzer;

impl NativePlugin for SampleAnalyzer {
    fn init(_host: &HostContext<'_>, _cfg_json: &[u8]) -> SdkResult<Self> {
        Ok(Self)
    }
}

impl AnalyzerPlugin for SampleAnalyzer {
    fn analyze_batch(&self, chunks: &[ChunkInput<'_>]) -> SdkResult<Vec<SpanFinding>> {
        let mut out = Vec::new();
        for chunk in chunks {
            let text = std::str::from_utf8(chunk.data)
                .map_err(|_| SdkError::invalid_argument("chunk is not valid UTF-8"))?;
            if let Some(idx) = text.find("Alice") {
                out.push(
                    SpanFinding {
                        chunk_id: chunk.chunk_id,
                        detector_key: String::from("pii.person_name"),
                        start: u32::try_from(idx).unwrap_or(0),
                        end: u32::try_from(idx + 5).unwrap_or(0),
                        confidence_bp: 9200,
                        external_llr: chunk.field_name.map(|_| 3.25),
                        signal_flags: 0,
                    }
                    .with_boost_only(chunk.field_name == Some("boost_field")),
                );
            }
        }
        Ok(out)
    }
}

export_native_plugin!(
    entry: test_analyzer_entry_v1,
    kind: analyzer,
    plugin: SampleAnalyzer,
    id: "sdk.sample.analyzer",
    version: "1.1.0",
);

struct SampleEngine;

struct SampleProgram {
    needle: Vec<u8>,
}

struct SampleScratch {
    scans: usize,
}

impl NativePlugin for SampleEngine {
    fn init(_host: &HostContext<'_>, _cfg_json: &[u8]) -> SdkResult<Self> {
        Ok(Self)
    }
}

impl EnginePlugin for SampleEngine {
    type Program = SampleProgram;
    type Scratch = SampleScratch;

    fn compile_rules(&self, host: &HostContext<'_>, rules_json: &[u8]) -> SdkResult<Self::Program> {
        host.log(LogLevel::Debug, "compiling engine rules");
        if rules_json.is_empty() {
            return Err(SdkError::invalid_argument("empty rules"));
        }
        Ok(SampleProgram {
            needle: rules_json.to_vec(),
        })
    }

    fn new_scratch(&self, _program: &Self::Program) -> SdkResult<Self::Scratch> {
        Ok(SampleScratch { scans: 0 })
    }

    fn scan_window(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        data: &[u8],
        out_matches: &mut Vec<EngineMatch>,
    ) -> SdkResult<()> {
        scratch.scans += 1;
        let len = program.needle.len();
        if len == 0 || data.len() < len {
            return Ok(());
        }
        let mut pos = 0;
        while pos + len <= data.len() {
            if &data[pos..pos + len] == program.needle.as_slice() {
                out_matches.push(EngineMatch {
                    rule_index: 0,
                    match_flags: 0,
                    start: pos,
                    end: pos + len,
                });
                pos += len;
            } else {
                pos += 1;
            }
        }
        Ok(())
    }
}

export_native_plugin!(
    entry: test_engine_entry_v1,
    kind: engine,
    plugin: SampleEngine,
    id: "sdk.sample.engine",
    version: "1.1.0",
);

struct SampleExtractor;

impl NativePlugin for SampleExtractor {
    fn init(_host: &HostContext<'_>, _cfg_json: &[u8]) -> SdkResult<Self> {
        Ok(Self)
    }
}

impl ExtractorPlugin for SampleExtractor {
    fn probe(&self, info: &ProbeInfo<'_>) -> SdkResult<ExtractorTierScore> {
        if info.head.starts_with(b"%PDF-") || info.extension == Some("pdf") {
            Ok(ExtractorTierScore::supported(ProbeMatch::Magic, 95))
        } else {
            Ok(ExtractorTierScore::unsupported())
        }
    }

    fn extract_stream(
        &self,
        host: &HostContext<'_>,
        source: &mut ExtractorSource<'_>,
        sink: &mut ExtractorSink<'_>,
    ) -> SdkResult<()> {
        host.log(LogLevel::Info, "extracting stream");
        let mut head_buf = [0u8; 8];
        let n = source.read(&mut head_buf)?;
        let mut tail_buf = [0u8; 4];
        let tail_n = if source.is_random_access() {
            source.read_at(4, &mut tail_buf)?
        } else {
            0
        };

        sink.push_locator(LocatorSegment::DocumentPage { page: 1 })?;
        let text = format!(
            "head={} tail={}",
            String::from_utf8_lossy(&head_buf[..n]),
            String::from_utf8_lossy(&tail_buf[..tail_n])
        );
        sink.emit_chunk(&text, Some(0), Some("utf-8"))?;

        let mut child = sink.open_child_stream(
            "embedded.txt",
            Some(5),
            Some(LocatorSegment::ArchiveEntry {
                path: "embedded.txt",
            }),
        )?;
        child.write(b"hello")?;
        child.finish()?;

        let seg = LocatorSegment::DbRecord {
            schema: Some("public"),
            table: "docs",
            row_locator: "id=1",
            column: "body",
            byte_range: Some((0, 5)),
        };
        sink.emit_record_batch(&[RecordField {
            name: "body",
            value: "hello",
            locator_segments: &[seg],
        }])?;
        sink.pop_locator();
        if sink.is_cancelled() {
            sink.escalate(1, "cancelled")?;
        }
        Ok(())
    }
}

export_native_plugin!(
    entry: test_extractor_entry_v1,
    kind: extractor,
    plugin: SampleExtractor,
    id: "sdk.sample.extractor",
    version: "1.1.0",
);

struct SampleConnector;

struct SampleRowCursor {
    batch_idx: usize,
}

impl NativePlugin for SampleConnector {
    fn init(_host: &HostContext<'_>, _cfg_json: &[u8]) -> SdkResult<Self> {
        Ok(Self)
    }
}

impl ConnectorPlugin for SampleConnector {
    type ObjectHandle = SampleRowCursor;

    fn discover(&self, callbacks: &mut DiscoverCallbacks<'_>) -> SdkResult<()> {
        if callbacks.is_cancelled() {
            return Ok(());
        }
        callbacks.emit_object(&DiscoveredObject {
            uri: "postgres://db.local/public/users",
            source_id: "pg-main",
            total_bytes: 0,
            mtime_ns: None,
            file_name: Some("users"),
            extension: None,
            mime_hint: Some("application/x-ads-record-stream"),
            opaque_key: "public.users",
            etag_or_inode: Some("v1"),
            content_sha256: None,
        })?;
        callbacks.emit_skipped(128, 2)?;
        callbacks.emit_error(
            "postgres://db.local/public/restricted",
            4,
            "permission denied",
        )?;
        Ok(())
    }

    fn open_object(
        &self,
        opaque_key: &str,
        mode: ConnectorOpenMode,
    ) -> SdkResult<Self::ObjectHandle> {
        match mode {
            ConnectorOpenMode::RecordStream => {
                if opaque_key != "public.users" {
                    return Err(SdkError::invalid_argument("unknown opaque_key"));
                }
                Ok(SampleRowCursor { batch_idx: 0 })
            }
            ConnectorOpenMode::Read | ConnectorOpenMode::RandomAccess => {
                Err(SdkError::unsupported_dialect(
                    "structured connector only supports RecordStream in ABI v1.1",
                ))
            }
        }
    }

    fn next_row_batch(
        &self,
        handle: &mut Self::ObjectHandle,
    ) -> SdkResult<Option<Vec<OwnedRecordRow>>> {
        if handle.batch_idx >= 1 {
            return Ok(None);
        }
        handle.batch_idx += 1;
        Ok(Some(vec![OwnedRecordRow {
            fields: vec![OwnedRecordField {
                name: String::from("email"),
                value: String::from("alice@example.com"),
                locator_segments: vec![OwnedLocatorSegment::DbRecord {
                    schema: Some(String::from("public")),
                    table: String::from("users"),
                    row_locator: String::from("id=42"),
                    column: String::from("email"),
                    byte_range: Some((0, 17)),
                }],
            }],
        }]))
    }

    fn fetch_locator_slice(
        &self,
        uri: &str,
        _segments_json: &[u8],
        out_buf: &mut MutableSlice<'_>,
    ) -> SdkResult<()> {
        if uri == "postgres://db.local/public/users" {
            out_buf.write_bytes(b"alice@example.com")
        } else {
            Err(SdkError::invalid_argument("unknown uri"))
        }
    }
}

export_native_plugin!(
    entry: test_connector_entry_v1,
    kind: connector,
    plugin: SampleConnector,
    id: "sdk.sample.connector",
    version: "1.1.0",
);

struct SampleExporter;

struct SampleExportSession {
    count: usize,
}

impl NativePlugin for SampleExporter {
    fn init(_host: &HostContext<'_>, _cfg_json: &[u8]) -> SdkResult<Self> {
        Ok(Self)
    }
}

impl ExporterPlugin for SampleExporter {
    type ExportSession = SampleExportSession;

    const FORMAT_ID: &'static CStr = c"parquet";
    const SUPPORTS_STREAMING: bool = true;

    fn begin_export(
        &self,
        meta_json: &[u8],
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<Self::ExportSession> {
        sink.write_all(b"META:")?;
        sink.write_all(meta_json)?;
        sink.write_all(b";")?;
        Ok(SampleExportSession { count: 0 })
    }

    fn write_object(
        &self,
        session: &mut Self::ExportSession,
        object: &ExportObject<'_>,
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<()> {
        session.count += 1;
        sink.write_all(format!("OBJ:{};", object.source_uri).as_bytes())
    }

    fn write_finding(
        &self,
        session: &mut Self::ExportSession,
        finding: &ExportFinding<'_>,
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<()> {
        session.count += 1;
        sink.write_all(format!("FIND:{}:{};", finding.detector_key, finding.severity).as_bytes())
    }

    fn write_distinct(
        &self,
        session: &mut Self::ExportSession,
        distinct: &ExportDistinct<'_>,
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<()> {
        session.count += 1;
        sink.write_all(
            format!("DIST:{}:{};", distinct.detector_key, distinct.total_count).as_bytes(),
        )
    }

    fn finish_export(
        &self,
        session: Self::ExportSession,
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<()> {
        sink.write_all(format!("DONE:{};", session.count).as_bytes())?;
        sink.flush()
    }
}

export_native_plugin!(
    entry: test_exporter_entry_v1,
    kind: exporter,
    plugin: SampleExporter,
    id: "sdk.sample.exporter",
    version: "1.1.0",
);

// ---------------------------------------------------------------------------
// 2. Descriptor Validation & Functional Round-Trips for All 6 Roles
// ---------------------------------------------------------------------------

#[test]
fn validates_all_six_exported_plugin_descriptors_v1_1() {
    let governor = governor_with_1mib_compute_scratch();
    let entries: [(
        unsafe extern "C" fn(
            *const ads_plugin::native_abi::AdsHostApiV1,
            *mut AdsPluginDescriptorV1,
        ) -> i32,
        PluginKind,
        &str,
    ); 6] = [
        (
            ads_plugin_entry_v1,
            PluginKind::Validator,
            "sdk.sample.validator",
        ),
        (
            test_analyzer_entry_v1,
            PluginKind::Analyzer,
            "sdk.sample.analyzer",
        ),
        (
            test_engine_entry_v1,
            PluginKind::Engine,
            "sdk.sample.engine",
        ),
        (
            test_extractor_entry_v1,
            PluginKind::Extractor,
            "sdk.sample.extractor",
        ),
        (
            test_connector_entry_v1,
            PluginKind::Connector,
            "sdk.sample.connector",
        ),
        (
            test_exporter_entry_v1,
            PluginKind::Exporter,
            "sdk.sample.exporter",
        ),
    ];

    for (entry, kind, expected_id) in entries {
        let host = AdsHostApi::for_kind(Arc::clone(&governor), kind);
        let host_table = host.v1_table();
        let mut desc = AdsPluginDescriptorV1::pre_populated();
        #[allow(unsafe_code)]
        let status = unsafe { entry(&raw const host_table, &raw mut desc) };
        assert_eq!(status, ADS_OK);
        let expected_flags = if kind == PluginKind::Connector {
            ads_plugin_sdk::ADS_ABI_MINOR_V1_5
        } else {
            ADS_ABI_MINOR_V1_1
        };
        assert_eq!(desc.flags, expected_flags);

        #[allow(unsafe_code)]
        let id = unsafe { cstr_to_str(desc.id_utf8) };
        #[allow(unsafe_code)]
        let version = unsafe { cstr_to_str(desc.version_utf8) };
        assert_eq!(id, expected_id);
        assert_eq!(version, "1.1.0");

        #[allow(unsafe_code)]
        let ops = unsafe { validate_plugin_descriptor_v1_1(&desc, kind) }
            .unwrap_or_else(|e| panic!("descriptor validation failed for {kind:?}: {e}"));

        match (kind, ops) {
            (PluginKind::Validator, AdsPluginOpsV1::Validator(_))
            | (PluginKind::Analyzer, AdsPluginOpsV1::Analyzer(_))
            | (PluginKind::Engine, AdsPluginOpsV1::Engine(_))
            | (PluginKind::Extractor, AdsPluginOpsV1::Extractor(_))
            | (PluginKind::Connector, AdsPluginOpsV1::Connector(_)) => {}
            (PluginKind::Exporter, AdsPluginOpsV1::Exporter(exp_ops)) => {
                #[allow(unsafe_code)]
                let fmt = unsafe { cstr_to_str(exp_ops.format_id_utf8) };
                assert_eq!(fmt, "parquet");
                assert_eq!(exp_ops.supports_streaming, 1);
            }
            (k, other) => panic!("unexpected ops {other:?} for {k:?}"),
        }
    }
}

#[test]
fn validator_loads_via_native_validator_plugin_and_validates_batch() {
    let governor = governor_with_1mib_compute_scratch();
    let host = AdsHostApi::for_kind(Arc::clone(&governor), PluginKind::Validator);

    #[allow(unsafe_code)]
    let plugin = unsafe {
        NativeValidatorPlugin::load_with_entry(
            ads_plugin_entry_v1,
            PluginKind::Validator,
            b"OK:",
            host,
        )
    }
    .expect("load native validator");

    assert_eq!(plugin.plugin_id(), Some("sdk.sample.validator"));
    assert_eq!(plugin.plugin_version(), Some("1.1.0"));

    let verdicts = plugin
        .validate_batch("pii.test", &[b"OK:123", b"NOPE", b"UNKN"])
        .expect("validate_batch");
    assert_eq!(
        verdicts,
        vec![Verdict::Pass, Verdict::Fail, Verdict::Unknown]
    );
    assert!(
        plugin
            .host()
            .logs()
            .iter()
            .any(|(lvl, msg)| *lvl == LogLevel::Info.as_u32()
                && msg == "sample validator initialized")
    );
    assert_eq!(plugin.host().allocated_bytes(), 0);
}

#[test]
#[allow(clippy::too_many_lines)]
fn analyzer_round_trip_and_free_findings() {
    let governor = governor_with_1mib_compute_scratch();
    let host = AdsHostApi::for_kind(governor, PluginKind::Analyzer);
    let host_table = host.v1_table();
    let mut desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let status = unsafe { test_analyzer_entry_v1(&raw const host_table, &raw mut desc) };
    assert_eq!(status, ADS_OK);
    #[allow(unsafe_code)]
    let AdsPluginOpsV1::Analyzer(ops) =
        (unsafe { validate_plugin_descriptor_v1_1(&desc, PluginKind::Analyzer).unwrap() })
    else {
        panic!("expected analyzer ops");
    };

    let mut state = ptr::null_mut();
    #[allow(unsafe_code)]
    let init_status =
        unsafe { desc.init.unwrap()(&raw const host_table, ptr::null(), 0, &raw mut state) };
    assert_eq!(init_status, ADS_OK);

    let text = b"Hello Alice!";
    let field = b"full_name";
    let chunk = AdsChunkInputV1 {
        chunk_id: 7,
        data: AdsSlice {
            ptr: text.as_ptr(),
            len: text.len(),
        },
        field_name_utf8: field.as_ptr().cast::<c_char>(),
        field_name_len: field.len(),
    };

    let mut out_ptr: *mut AdsSpanFindingV1 = ptr::null_mut();
    let mut out_count: usize = 0;
    #[allow(unsafe_code)]
    let st = unsafe {
        ops.analyze_batch.unwrap()(
            state,
            &raw const chunk,
            1,
            &raw mut out_ptr,
            &raw mut out_count,
        )
    };
    assert_eq!(st, ADS_OK);
    assert_eq!(out_count, 1);
    #[allow(unsafe_code)]
    let findings = unsafe { slice::from_raw_parts(out_ptr, out_count) };
    assert_eq!(findings[0].chunk_id, 7);
    assert_eq!(findings[0].start, 6);
    assert_eq!(findings[0].end, 11);
    assert_eq!(findings[0].confidence_bp, 9200);
    assert_eq!(findings[0].has_external_llr, 1);
    assert_eq!(findings[0].signal_flags, 0);
    assert_eq!(findings[0].reserved, [0; 4]);
    assert!((findings[0].external_llr - 3.25).abs() < f64::EPSILON);
    #[allow(unsafe_code)]
    let key = unsafe { slice_to_str(findings[0].detector_key_utf8, findings[0].detector_key_len) };
    assert_eq!(key, "pii.person_name");

    #[allow(unsafe_code)]
    unsafe {
        ops.free_findings.unwrap()(state, out_ptr, out_count);
    }

    // Verify boost_only helper and FFI propagation of ADS_SPAN_SIGNAL_BOOST_ONLY.
    let helper_finding = SpanFinding {
        chunk_id: 1,
        detector_key: String::from("ru.address"),
        start: 0,
        end: 6,
        confidence_bp: 8000,
        external_llr: Some(1.5),
        signal_flags: 0,
    };
    assert!(!helper_finding.is_boost_only());
    let boosted = helper_finding.with_boost_only(true);
    assert!(boosted.is_boost_only());
    assert_eq!(boosted.signal_flags, ads_plugin::ADS_SPAN_SIGNAL_BOOST_ONLY);
    let cleared = boosted.with_boost_only(false);
    assert!(!cleared.is_boost_only());
    assert_eq!(cleared.signal_flags, 0);

    let boost_field = "boost_field";
    let boost_chunk = AdsChunkInputV1 {
        chunk_id: 8,
        data: AdsSlice {
            ptr: text.as_ptr(),
            len: text.len(),
        },
        field_name_utf8: boost_field.as_ptr().cast::<c_char>(),
        field_name_len: boost_field.len(),
    };
    let mut boost_ptr: *mut AdsSpanFindingV1 = ptr::null_mut();
    let mut boost_count: usize = 0;
    #[allow(unsafe_code)]
    let st2 = unsafe {
        ops.analyze_batch.unwrap()(
            state,
            &raw const boost_chunk,
            1,
            &raw mut boost_ptr,
            &raw mut boost_count,
        )
    };
    assert_eq!(st2, ADS_OK);
    assert_eq!(boost_count, 1);
    #[allow(unsafe_code)]
    let boost_findings = unsafe { slice::from_raw_parts(boost_ptr, boost_count) };
    assert_eq!(
        boost_findings[0].signal_flags,
        ads_plugin::ADS_SPAN_SIGNAL_BOOST_ONLY
    );
    assert_eq!(boost_findings[0].reserved, [0; 4]);

    #[allow(unsafe_code)]
    unsafe {
        ops.free_findings.unwrap()(state, boost_ptr, boost_count);
        desc.shutdown.unwrap()(state);
    }
}

#[test]
fn engine_round_trip_including_buffer_too_small() {
    let governor = governor_with_1mib_compute_scratch();
    let host = AdsHostApi::for_kind(governor, PluginKind::Engine);
    let host_table = host.v1_table();
    let mut desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let status = unsafe { test_engine_entry_v1(&raw const host_table, &raw mut desc) };
    assert_eq!(status, ADS_OK);
    #[allow(unsafe_code)]
    let AdsPluginOpsV1::Engine(ops) =
        (unsafe { validate_plugin_descriptor_v1_1(&desc, PluginKind::Engine).unwrap() })
    else {
        panic!("expected engine ops");
    };

    let mut state = ptr::null_mut();
    #[allow(unsafe_code)]
    let init_status =
        unsafe { desc.init.unwrap()(&raw const host_table, ptr::null(), 0, &raw mut state) };
    assert_eq!(init_status, ADS_OK);

    let rules = b"SSN";
    let mut prog = ptr::null_mut();
    #[allow(unsafe_code)]
    let comp_st = unsafe {
        ops.compile_rules.unwrap()(
            state,
            &raw const host_table,
            rules.as_ptr(),
            rules.len(),
            &raw mut prog,
        )
    };
    assert_eq!(comp_st, ADS_OK);

    let mut scratch = ptr::null_mut();
    #[allow(unsafe_code)]
    let scr_st = unsafe { ops.new_scratch.unwrap()(state, prog, &raw mut scratch) };
    assert_eq!(scr_st, ADS_OK);

    let hay = b"SSN-1 SSN-2";
    let mut small_matches = [AdsEngineMatchV1 {
        rule_index: 0,
        match_flags: 0,
        reserved: [0; 3],
        start: 0,
        end: 0,
    }; 1];
    let mut match_count = 0usize;
    #[allow(unsafe_code)]
    let scan_small = unsafe {
        ops.scan_window.unwrap()(
            state,
            prog,
            scratch,
            hay.as_ptr(),
            hay.len(),
            small_matches.as_mut_ptr(),
            small_matches.len(),
            &raw mut match_count,
        )
    };
    assert_eq!(scan_small, ADS_ERR_BUFFER_TOO_SMALL);
    assert_eq!(match_count, 2);

    let mut full_matches = [AdsEngineMatchV1 {
        rule_index: 0,
        match_flags: 0,
        reserved: [0; 3],
        start: 0,
        end: 0,
    }; 4];
    #[allow(unsafe_code)]
    let scan_ok = unsafe {
        ops.scan_window.unwrap()(
            state,
            prog,
            scratch,
            hay.as_ptr(),
            hay.len(),
            full_matches.as_mut_ptr(),
            full_matches.len(),
            &raw mut match_count,
        )
    };
    assert_eq!(scan_ok, ADS_OK);
    assert_eq!(match_count, 2);
    assert_eq!(full_matches[0].start, 0);
    assert_eq!(full_matches[0].end, 3);
    assert_eq!(full_matches[1].start, 6);
    assert_eq!(full_matches[1].end, 9);

    #[allow(unsafe_code)]
    unsafe {
        ops.destroy_scratch.unwrap()(state, scratch);
        ops.destroy_program.unwrap()(state, prog);
        desc.shutdown.unwrap()(state);
    }
}

#[derive(Default)]
struct SinkRecorder {
    chunks: Vec<String>,
    child_data: Vec<u8>,
    child_finished: bool,
    child_aborted: bool,
    records: Vec<(String, String)>,
    locator_depth: usize,
    escalated: bool,
}

#[allow(unsafe_code)]
unsafe extern "C" fn mock_read(
    ctx: *mut c_void,
    out_buf: *mut u8,
    max_bytes: usize,
    out_read: *mut usize,
) -> i32 {
    let pos = unsafe { &mut *(ctx.cast::<usize>()) };
    let data = b"%PDF-1.7";
    if *pos >= data.len() {
        unsafe {
            *out_read = 0;
        }
        return ADS_OK;
    }
    let n = max_bytes.min(data.len() - *pos);
    unsafe {
        ptr::copy_nonoverlapping(data.as_ptr().add(*pos), out_buf, n);
        *out_read = n;
    }
    *pos += n;
    ADS_OK
}

#[allow(unsafe_code)]
unsafe extern "C" fn mock_read_at(
    _ctx: *mut c_void,
    offset: u64,
    out_buf: *mut u8,
    max_bytes: usize,
    out_read: *mut usize,
) -> i32 {
    let data = b"%PDF-1.7";
    let off = usize::try_from(offset).unwrap_or(data.len());
    if off >= data.len() {
        unsafe {
            *out_read = 0;
        }
        return ADS_OK;
    }
    let n = max_bytes.min(data.len() - off);
    unsafe {
        ptr::copy_nonoverlapping(data.as_ptr().add(off), out_buf, n);
        *out_read = n;
    }
    ADS_OK
}

#[allow(unsafe_code)]
unsafe extern "C" fn mock_emit_chunk(
    ctx: *mut c_void,
    utf8_ptr: *const u8,
    utf8_len: usize,
    _base_offset: u64,
    _has_base_offset: u8,
    _encoding_utf8: *const c_char,
    _encoding_len: usize,
) -> i32 {
    let rec = unsafe { &mut *(ctx.cast::<SinkRecorder>()) };
    let bytes = unsafe { slice::from_raw_parts(utf8_ptr, utf8_len) };
    rec.chunks.push(String::from_utf8_lossy(bytes).into_owned());
    ADS_OK
}

#[allow(unsafe_code)]
unsafe extern "C" fn mock_push_locator(
    ctx: *mut c_void,
    _segment: *const AdsLocatorSegmentV1,
) -> i32 {
    let rec = unsafe { &mut *(ctx.cast::<SinkRecorder>()) };
    rec.locator_depth += 1;
    ADS_OK
}

#[allow(unsafe_code)]
unsafe extern "C" fn mock_pop_locator(ctx: *mut c_void) {
    let rec = unsafe { &mut *(ctx.cast::<SinkRecorder>()) };
    rec.locator_depth = rec.locator_depth.saturating_sub(1);
}

#[allow(unsafe_code)]
unsafe extern "C" fn child_write(ctx: *mut c_void, ptr: *const u8, len: usize) -> i32 {
    let rec = unsafe { &mut *(ctx.cast::<SinkRecorder>()) };
    let bytes = unsafe { slice::from_raw_parts(ptr, len) };
    rec.child_data.extend_from_slice(bytes);
    ADS_OK
}

#[allow(unsafe_code)]
unsafe extern "C" fn child_finish(ctx: *mut c_void) -> i32 {
    let rec = unsafe { &mut *(ctx.cast::<SinkRecorder>()) };
    rec.child_finished = true;
    ADS_OK
}

#[allow(unsafe_code)]
unsafe extern "C" fn child_abort(ctx: *mut c_void) {
    let rec = unsafe { &mut *(ctx.cast::<SinkRecorder>()) };
    rec.child_aborted = true;
}

#[allow(unsafe_code)]
unsafe extern "C" fn mock_open_child_stream(
    ctx: *mut c_void,
    _entry_path_utf8: *const c_char,
    _entry_path_len: usize,
    _known_len: u64,
    _has_known_len: u8,
    _locator: *const AdsLocatorSegmentV1,
    out_child: *mut ads_plugin::native_abi::AdsChildStreamV1,
) -> i32 {
    unsafe {
        *out_child = ads_plugin::native_abi::AdsChildStreamV1 {
            struct_size: u32::try_from(size_of::<ads_plugin::native_abi::AdsChildStreamV1>())
                .unwrap(),
            reserved: 0,
            child_ctx: ctx,
            write: Some(child_write),
            finish: Some(child_finish),
            abort: Some(child_abort),
        };
    }
    ADS_OK
}

#[allow(unsafe_code)]
unsafe extern "C" fn mock_emit_record_batch(
    ctx: *mut c_void,
    fields: *const AdsRecordFieldV1,
    field_count: usize,
) -> i32 {
    let rec = unsafe { &mut *(ctx.cast::<SinkRecorder>()) };
    let slice_fields = unsafe { slice::from_raw_parts(fields, field_count) };
    for f in slice_fields {
        let k = unsafe { slice_to_str(f.name_utf8, f.name_len) }.to_owned();
        let v = unsafe { slice_to_str(f.value_utf8, f.value_len) }.to_owned();
        rec.records.push((k, v));
    }
    ADS_OK
}

#[allow(unsafe_code)]
unsafe extern "C" fn mock_escalate(
    ctx: *mut c_void,
    _reason_code: u32,
    _detail_utf8: *const c_char,
    _detail_len: usize,
) -> i32 {
    let rec = unsafe { &mut *(ctx.cast::<SinkRecorder>()) };
    rec.escalated = true;
    ADS_OK
}

#[allow(unsafe_code)]
unsafe extern "C" fn mock_check_cancelled(_ctx: *mut c_void) -> u8 {
    0
}

#[test]
#[allow(clippy::too_many_lines)]
fn extractor_round_trip_probe_and_extract_stream() {
    let governor = governor_with_1mib_compute_scratch();
    let host = AdsHostApi::for_kind(governor, PluginKind::Extractor);
    let host_table = host.v1_table();
    let mut desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let status = unsafe { test_extractor_entry_v1(&raw const host_table, &raw mut desc) };
    assert_eq!(status, ADS_OK);
    #[allow(unsafe_code)]
    let AdsPluginOpsV1::Extractor(ops) =
        (unsafe { validate_plugin_descriptor_v1_1(&desc, PluginKind::Extractor).unwrap() })
    else {
        panic!("expected extractor ops");
    };

    let mut state = ptr::null_mut();
    #[allow(unsafe_code)]
    let init_status =
        unsafe { desc.init.unwrap()(&raw const host_table, ptr::null(), 0, &raw mut state) };
    assert_eq!(init_status, ADS_OK);

    let head = b"%PDF-1.7";
    let probe_info = AdsProbeInfoV1 {
        struct_size: u32::try_from(size_of::<AdsProbeInfoV1>()).unwrap(),
        has_tail: 0,
        has_total_len: 1,
        reserved: [0; 2],
        head: AdsSlice {
            ptr: head.as_ptr(),
            len: head.len(),
        },
        tail: AdsSlice {
            ptr: ptr::null(),
            len: 0,
        },
        file_name_utf8: ptr::null(),
        file_name_len: 0,
        extension_utf8: ptr::null(),
        extension_len: 0,
        mime_hint_utf8: ptr::null(),
        mime_hint_len: 0,
        total_len: 8,
    };
    let mut score = AdsExtractorTierScoreV1 {
        supported: 0,
        probe_match: 0,
        confidence: 0,
        tier: 0,
        priority: 0,
        reserved: 0,
    };
    #[allow(unsafe_code)]
    let probe_st = unsafe { ops.probe.unwrap()(state, &raw const probe_info, &raw mut score) };
    assert_eq!(probe_st, ADS_OK);
    assert_eq!(score.supported, 1);
    assert_eq!(score.probe_match, ProbeMatch::Magic.as_u8());
    assert_eq!(score.confidence, 95);
    assert_eq!(score.tier, 150);

    let mut read_pos = 0usize;
    let source = AdsExtractorSourceV1 {
        struct_size: u32::try_from(size_of::<AdsExtractorSourceV1>()).unwrap(),
        has_total_len: 1,
        is_random_access: 1,
        reserved: [0; 2],
        source_ctx: (&raw mut read_pos).cast::<c_void>(),
        total_len: 8,
        read: Some(mock_read),
        read_at: Some(mock_read_at),
    };
    let mut recorder = SinkRecorder::default();
    let sink = AdsExtractorSinkV1 {
        struct_size: u32::try_from(size_of::<AdsExtractorSinkV1>()).unwrap(),
        reserved: 0,
        sink_ctx: (&raw mut recorder).cast::<c_void>(),
        emit_chunk: Some(mock_emit_chunk),
        push_locator: Some(mock_push_locator),
        pop_locator: Some(mock_pop_locator),
        open_child_stream: Some(mock_open_child_stream),
        emit_record_batch: Some(mock_emit_record_batch),
        escalate: Some(mock_escalate),
        check_cancelled: Some(mock_check_cancelled),
        emit_chunk_v2: None,
        push_locator_v2: None,
        open_child_stream_v2: None,
        emit_record_batch_v2: None,
        emit_progress: None,
        skip: None,
    };
    #[allow(unsafe_code)]
    let ext_st = unsafe {
        ops.extract_stream.unwrap()(
            state,
            &raw const host_table,
            &raw const source,
            &raw const sink,
        )
    };
    assert_eq!(ext_st, ADS_OK);
    assert_eq!(recorder.chunks, vec!["head=%PDF-1.7 tail=-1.7"]);
    assert_eq!(recorder.child_data, b"hello");
    assert!(recorder.child_finished);
    assert_eq!(
        recorder.records,
        vec![(String::from("body"), String::from("hello"))]
    );
    assert_eq!(recorder.locator_depth, 0);
    assert!(!recorder.escalated);

    #[allow(unsafe_code)]
    unsafe {
        desc.shutdown.unwrap()(state);
    }
}

#[derive(Default)]
struct DiscoverRecorder {
    uris: Vec<String>,
    skipped: Vec<(u64, u32)>,
    errors: Vec<String>,
}

#[allow(unsafe_code)]
unsafe extern "C" fn mock_on_object(ctx: *mut c_void, obj: *const AdsDiscoveredObjectV1) -> i32 {
    let rec = unsafe { &mut *(ctx.cast::<DiscoverRecorder>()) };
    let obj_ref = unsafe { &*obj };
    let uri = unsafe { slice_to_str(obj_ref.uri_utf8, obj_ref.uri_len) }.to_owned();
    rec.uris.push(uri);
    ADS_OK
}

#[allow(unsafe_code)]
unsafe extern "C" fn mock_on_skipped(ctx: *mut c_void, bytes: u64, code: u32) -> i32 {
    let rec = unsafe { &mut *(ctx.cast::<DiscoverRecorder>()) };
    rec.skipped.push((bytes, code));
    ADS_OK
}

#[allow(unsafe_code)]
unsafe extern "C" fn mock_on_error(
    ctx: *mut c_void,
    uri_utf8: *const c_char,
    uri_len: usize,
    _code: u32,
    _msg_utf8: *const c_char,
    _msg_len: usize,
) -> i32 {
    let rec = unsafe { &mut *(ctx.cast::<DiscoverRecorder>()) };
    let uri = unsafe { slice_to_str(uri_utf8, uri_len) }.to_owned();
    rec.errors.push(uri);
    ADS_OK
}

fn load_connector_for_test() -> (
    AdsHostApi,
    AdsPluginDescriptorV1,
    ads_plugin::native_abi::AdsConnectorOpsV1,
    *mut c_void,
) {
    let governor = governor_with_1mib_compute_scratch();
    let host = AdsHostApi::for_kind(governor, PluginKind::Connector);
    let host_table = host.v1_table();
    let mut desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let status = unsafe { test_connector_entry_v1(&raw const host_table, &raw mut desc) };
    assert_eq!(status, ADS_OK);
    #[allow(unsafe_code)]
    let AdsPluginOpsV1::Connector(ops) =
        (unsafe { validate_plugin_descriptor_v1_1(&desc, PluginKind::Connector).unwrap() })
    else {
        panic!("expected connector ops");
    };
    let mut state = ptr::null_mut();
    #[allow(unsafe_code)]
    let init_status =
        unsafe { desc.init.unwrap()(&raw const host_table, ptr::null(), 0, &raw mut state) };
    assert_eq!(init_status, ADS_OK);
    (host, desc, ops, state)
}

#[test]
fn connector_round_trip_discover_and_record_stream() {
    let (_host, desc, ops, state) = load_connector_for_test();

    let mut rec = DiscoverRecorder::default();
    let cb = AdsDiscoverCallbacksV1 {
        struct_size: u32::try_from(size_of::<AdsDiscoverCallbacksV1>()).unwrap(),
        reserved: 0,
        ctx: (&raw mut rec).cast::<c_void>(),
        on_object: Some(mock_on_object),
        on_skipped: Some(mock_on_skipped),
        on_error: Some(mock_on_error),
        check_cancelled: Some(mock_check_cancelled),
    };
    #[allow(unsafe_code)]
    let disc_st = unsafe { ops.discover.unwrap()(state, &raw const cb) };
    assert_eq!(disc_st, ADS_OK);
    assert_eq!(rec.uris, vec!["postgres://db.local/public/users"]);
    assert_eq!(rec.skipped, vec![(128, 2)]);
    assert_eq!(rec.errors, vec!["postgres://db.local/public/restricted"]);

    let key = b"public.users";
    let mut dummy_handle = ptr::null_mut();
    #[allow(unsafe_code)]
    let read_mode_st = unsafe {
        ops.open_object.unwrap()(
            state,
            key.as_ptr().cast::<c_char>(),
            key.len(),
            ADS_CONNECTOR_OPEN_READ,
            &raw mut dummy_handle,
        )
    };
    assert_ne!(read_mode_st, ADS_OK);
    #[allow(unsafe_code)]
    let rand_mode_st = unsafe {
        ops.open_object.unwrap()(
            state,
            key.as_ptr().cast::<c_char>(),
            key.len(),
            ADS_CONNECTOR_OPEN_RANDOM_ACCESS,
            &raw mut dummy_handle,
        )
    };
    assert_ne!(rand_mode_st, ADS_OK);

    let mut handle = ptr::null_mut();
    #[allow(unsafe_code)]
    let open_st = unsafe {
        ops.open_object.unwrap()(
            state,
            key.as_ptr().cast::<c_char>(),
            key.len(),
            ADS_CONNECTOR_OPEN_RECORD_STREAM,
            &raw mut handle,
        )
    };
    assert_eq!(open_st, ADS_OK);

    let mut rows_ptr: *const AdsRecordRowV1 = ptr::null();
    let mut row_count = 0usize;
    #[allow(unsafe_code)]
    let batch_st = unsafe {
        ops.next_row_batch.unwrap()(state, handle, &raw mut rows_ptr, &raw mut row_count)
    };
    assert_eq!(batch_st, ADS_OK);
    assert_eq!(row_count, 1);
    #[allow(unsafe_code)]
    let row = unsafe { &*rows_ptr };
    assert_eq!(row.field_count, 1);
    #[allow(unsafe_code)]
    let field = unsafe { &*row.fields };
    #[allow(unsafe_code)]
    let col_name = unsafe { slice_to_str(field.name_utf8, field.name_len) };
    #[allow(unsafe_code)]
    let col_val = unsafe { slice_to_str(field.value_utf8, field.value_len) };
    assert_eq!(col_name, "email");
    assert_eq!(col_val, "alice@example.com");
    assert_eq!(field.locator_segment_count, 1);

    // Second call returns EOF (row_count == 0).
    #[allow(unsafe_code)]
    let eof_st = unsafe {
        ops.next_row_batch.unwrap()(state, handle, &raw mut rows_ptr, &raw mut row_count)
    };
    assert_eq!(eof_st, ADS_OK);
    assert_eq!(row_count, 0);

    #[allow(unsafe_code)]
    unsafe {
        ops.close_object.unwrap()(state, handle);
        desc.shutdown.unwrap()(state);
    }
}

#[test]
fn connector_fetch_locator_slice_respects_buffer_capacity() {
    let (_host, desc, ops, state) = load_connector_for_test();

    let uri = b"postgres://db.local/public/users";
    let mut small = [0u8; 4];
    let mut mut_slice = AdsMutableSliceV1 {
        ptr: small.as_mut_ptr(),
        cap: small.len(),
        len: 0,
    };
    #[allow(unsafe_code)]
    let small_st = unsafe {
        ops.fetch_locator_slice.unwrap()(
            state,
            uri.as_ptr().cast::<c_char>(),
            uri.len(),
            b"[]".as_ptr(),
            2,
            &raw mut mut_slice,
        )
    };
    assert_eq!(small_st, ADS_ERR_BUFFER_TOO_SMALL);
    assert_eq!(mut_slice.len, 17);

    let mut exact = vec![0u8; mut_slice.len];
    let mut mut_slice_exact = AdsMutableSliceV1 {
        ptr: exact.as_mut_ptr(),
        cap: exact.len(),
        len: 0,
    };
    #[allow(unsafe_code)]
    let ok_st = unsafe {
        ops.fetch_locator_slice.unwrap()(
            state,
            uri.as_ptr().cast::<c_char>(),
            uri.len(),
            b"[]".as_ptr(),
            2,
            &raw mut mut_slice_exact,
        )
    };
    assert_eq!(ok_st, ADS_OK);
    assert_eq!(&exact[..mut_slice_exact.len], b"alice@example.com");

    #[allow(unsafe_code)]
    unsafe {
        desc.shutdown.unwrap()(state);
    }
}

#[derive(Default)]
struct ExportSinkBuf {
    bytes: Vec<u8>,
    flushed: bool,
}

#[allow(unsafe_code)]
unsafe extern "C" fn mock_sink_write(ctx: *mut c_void, ptr: *const u8, len: usize) -> i32 {
    let buf = unsafe { &mut *(ctx.cast::<ExportSinkBuf>()) };
    let data = unsafe { slice::from_raw_parts(ptr, len) };
    buf.bytes.extend_from_slice(data);
    ADS_OK
}

#[allow(unsafe_code)]
unsafe extern "C" fn mock_sink_flush(ctx: *mut c_void) -> i32 {
    let buf = unsafe { &mut *(ctx.cast::<ExportSinkBuf>()) };
    buf.flushed = true;
    ADS_OK
}

fn make_sample_export_finding(
    uri: &[u8],
    key: &[u8],
    name: &[u8],
    cat: &[u8],
    masked: &[u8],
    loc: &[u8],
) -> AdsExportFindingV1 {
    AdsExportFindingV1 {
        struct_size: u32::try_from(size_of::<AdsExportFindingV1>()).unwrap(),
        severity: Severity::High.as_u16(),
        confidence_bp: 9000,
        object_id: 1,
        source_uri_utf8: uri.as_ptr().cast::<c_char>(),
        source_uri_len: uri.len(),
        format_utf8: ptr::null(),
        format_len: 0,
        detector_key_utf8: key.as_ptr().cast::<c_char>(),
        detector_key_len: key.len(),
        detector_name_utf8: name.as_ptr().cast::<c_char>(),
        detector_name_len: name.len(),
        category_utf8: cat.as_ptr().cast::<c_char>(),
        category_len: cat.len(),
        jurisdiction_utf8: ptr::null(),
        jurisdiction_len: 0,
        masked_preview_utf8: masked.as_ptr().cast::<c_char>(),
        masked_preview_len: masked.len(),
        locator_utf8: loc.as_ptr().cast::<c_char>(),
        locator_len: loc.len(),
        sanitized_context_utf8: ptr::null(),
        sanitized_context_len: 0,
        raw_value_utf8: ptr::null(),
        raw_value_len: 0,
        reveal_status: 0,
        reserved: 0,
    }
}

#[test]
fn exporter_round_trip_streams_objects_findings_and_distinct() {
    let governor = governor_with_1mib_compute_scratch();
    let host = AdsHostApi::for_kind(governor, PluginKind::Exporter);
    let host_table = host.v1_table();
    let mut desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let status = unsafe { test_exporter_entry_v1(&raw const host_table, &raw mut desc) };
    assert_eq!(status, ADS_OK);
    #[allow(unsafe_code)]
    let AdsPluginOpsV1::Exporter(ops) =
        (unsafe { validate_plugin_descriptor_v1_1(&desc, PluginKind::Exporter).unwrap() })
    else {
        panic!("expected exporter ops");
    };

    let mut state = ptr::null_mut();
    #[allow(unsafe_code)]
    let init_status =
        unsafe { desc.init.unwrap()(&raw const host_table, ptr::null(), 0, &raw mut state) };
    assert_eq!(init_status, ADS_OK);

    let mut out_buf = ExportSinkBuf::default();
    let sink_cb = AdsExportSinkV1 {
        struct_size: u32::try_from(size_of::<AdsExportSinkV1>()).unwrap(),
        reserved: 0,
        sink_ctx: (&raw mut out_buf).cast::<c_void>(),
        write: Some(mock_sink_write),
        flush: Some(mock_sink_flush),
        check_cancelled: None,
    };

    let mut export_ctx = ptr::null_mut();
    let meta = b"{}";
    #[allow(unsafe_code)]
    let begin_st = unsafe {
        ops.begin_export.unwrap()(
            state,
            meta.as_ptr(),
            meta.len(),
            &raw const sink_cb,
            &raw mut export_ctx,
        )
    };
    assert_eq!(begin_st, ADS_OK);

    let uri = b"file:///tmp/a.txt";
    let obj = AdsExportObjectV1 {
        struct_size: u32::try_from(size_of::<AdsExportObjectV1>()).unwrap(),
        reserved: 0,
        object_id: 1,
        source_uri_utf8: uri.as_ptr().cast::<c_char>(),
        source_uri_len: uri.len(),
        format_utf8: ptr::null(),
        format_len: 0,
        total_bytes: 100,
        finding_count: 1,
    };
    #[allow(unsafe_code)]
    let obj_st = unsafe { ops.write_object.unwrap()(state, export_ctx, &raw const obj) };
    assert_eq!(obj_st, ADS_OK);

    let (key, name, cat, masked, loc) = (
        b"pii.email",
        b"Email",
        b"pii",
        b"a***@example.com",
        b"bytes:0..17",
    );
    let finding = make_sample_export_finding(uri, key, name, cat, masked, loc);
    #[allow(unsafe_code)]
    let find_st = unsafe { ops.write_finding.unwrap()(state, export_ctx, &raw const finding) };
    assert_eq!(find_st, ADS_OK);

    let distinct = AdsExportDistinctV1 {
        struct_size: u32::try_from(size_of::<AdsExportDistinctV1>()).unwrap(),
        severity: Severity::High.as_u16(),
        reserved: 0,
        total_count: 3,
        affected_object_count: 2,
        detector_key_utf8: key.as_ptr().cast::<c_char>(),
        detector_key_len: key.len(),
        detector_name_utf8: name.as_ptr().cast::<c_char>(),
        detector_name_len: name.len(),
        category_utf8: cat.as_ptr().cast::<c_char>(),
        category_len: cat.len(),
        masked_preview_utf8: masked.as_ptr().cast::<c_char>(),
        masked_preview_len: masked.len(),
        raw_value_utf8: ptr::null(),
        raw_value_len: 0,
        reveal_status: 0,
        reserved2: 0,
    };
    #[allow(unsafe_code)]
    let dist_st = unsafe { ops.write_distinct.unwrap()(state, export_ctx, &raw const distinct) };
    assert_eq!(dist_st, ADS_OK);

    #[allow(unsafe_code)]
    let finish_st = unsafe { ops.finish_export.unwrap()(state, export_ctx) };
    assert_eq!(finish_st, ADS_OK);
    assert!(out_buf.flushed);
    assert_eq!(
        String::from_utf8(out_buf.bytes).unwrap(),
        "META:{};OBJ:file:///tmp/a.txt;FIND:pii.email:high;DIST:pii.email:3;DONE:3;"
    );

    #[allow(unsafe_code)]
    unsafe {
        desc.shutdown.unwrap()(state);
    }
}

// ---------------------------------------------------------------------------
// 3. HostAllocator & HostLogger Tests (Real MemoryGovernor Quota Accounting)
// ---------------------------------------------------------------------------

#[test]
fn host_allocator_respects_memory_governor_quota_and_releases_on_drop() {
    let governor = governor_with_1mib_compute_scratch();
    let host = AdsHostApi::for_kind(Arc::clone(&governor), PluginKind::Validator);
    let table = host.v1_table();

    #[allow(unsafe_code)]
    let alloc = unsafe { HostAllocator::new(&table) }.expect("valid HostAllocator");

    // Invalid sizes / alignments / over-budget allocations return None.
    assert!(alloc.alloc(0, 8).is_none());
    assert!(alloc.alloc(64, 0).is_none());
    assert!(alloc.alloc(64, 3).is_none());
    assert!(alloc.alloc(64, 4).is_none());
    assert!(alloc.alloc(2 * 1024 * 1024, 8).is_none());
    assert_eq!(host.active_allocations(), 0);
    assert_eq!(host.allocated_bytes(), 0);

    // 512 KiB allocation succeeds and charges MemoryGovernor.
    let mut buf = alloc.alloc(512 * 1024, 16).expect("512 KiB fits in 1 MiB");
    assert_eq!(buf.len(), 512 * 1024);
    assert!(!buf.is_empty());
    assert_eq!(buf.align(), 16);
    assert!(buf.iter().all(|&b| b == 0));
    let last = buf.len() - 1;
    buf[0] = 0xAA;
    buf[last] = 0x55;
    assert_eq!(host.active_allocations(), 1);
    assert_eq!(host.allocated_bytes(), 512 * 1024);
    assert_eq!(
        governor.pool_stats(PoolKind::ComputeScratch).used_bytes,
        512 * 1024
    );

    // Exhausting remaining quota returns None without leaking.
    assert!(alloc.alloc(600 * 1024, 8).is_none());
    assert_eq!(host.active_allocations(), 1);

    // Dropping HostBuffer returns quota to MemoryGovernor so subsequent allocation succeeds.
    drop(buf);
    assert_eq!(host.active_allocations(), 0);
    assert_eq!(host.allocated_bytes(), 0);
    assert_eq!(governor.pool_stats(PoolKind::ComputeScratch).used_bytes, 0);

    let buf2 = alloc
        .alloc_bytes(600 * 1024)
        .expect("600 KiB fits after drop");
    assert_eq!(host.allocated_bytes(), 600 * 1024);
    drop(buf2);
    assert_eq!(host.allocated_bytes(), 0);
}

#[test]
fn host_logger_forwards_messages_and_ignores_empty() {
    let governor = governor_with_1mib_compute_scratch();
    let host = AdsHostApi::for_kind(governor, PluginKind::Analyzer);
    let table = host.v1_table();
    #[allow(unsafe_code)]
    let logger = unsafe { HostLogger::new(&table) }.expect("valid HostLogger");

    logger.info("");
    logger.error("err msg");
    logger.warn("warn msg");
    logger.info("info msg");
    logger.debug("debug msg");
    logger.log_raw(42, "custom msg");

    assert_eq!(
        host.logs(),
        vec![
            (0, String::from("err msg")),
            (1, String::from("warn msg")),
            (2, String::from("info msg")),
            (3, String::from("debug msg")),
            (42, String::from("custom msg")),
        ]
    );
}

// ---------------------------------------------------------------------------
// 4. Panic Isolation (catch_unwind -> ADS_ERR_INTERNAL_PANIC = 255)
// ---------------------------------------------------------------------------

struct PanicOnInitPlugin;

impl NativePlugin for PanicOnInitPlugin {
    fn init(_host: &HostContext<'_>, _cfg_json: &[u8]) -> SdkResult<Self> {
        panic!("boom in init");
    }
}

impl ValidatorPlugin for PanicOnInitPlugin {
    fn validate_batch(
        &self,
        _detector_key: &str,
        _items: &[&[u8]],
        _out_verdicts: &mut [Verdict],
    ) -> SdkResult<()> {
        Ok(())
    }
}

export_native_plugin!(
    entry: panic_init_entry_v1,
    kind: validator,
    plugin: PanicOnInitPlugin,
    id: "sdk.panic.init",
    version: "1.0.0",
);

struct PanicOnOpValidator;

impl NativePlugin for PanicOnOpValidator {
    fn init(_host: &HostContext<'_>, _cfg_json: &[u8]) -> SdkResult<Self> {
        Ok(Self)
    }
}

impl ValidatorPlugin for PanicOnOpValidator {
    fn validate_batch(
        &self,
        _detector_key: &str,
        _items: &[&[u8]],
        _out_verdicts: &mut [Verdict],
    ) -> SdkResult<()> {
        panic!("boom in validate_batch");
    }
}

export_native_plugin!(
    entry: panic_op_validator_entry_v1,
    kind: validator,
    plugin: PanicOnOpValidator,
    id: "sdk.panic.validator",
    version: "1.0.0",
);

static PANIC_SHUTDOWN_DROPPED: AtomicBool = AtomicBool::new(false);

struct PanicOnShutdownPlugin;

impl Drop for PanicOnShutdownPlugin {
    fn drop(&mut self) {
        PANIC_SHUTDOWN_DROPPED.store(true, Ordering::SeqCst);
        panic!("boom in drop/shutdown");
    }
}

impl NativePlugin for PanicOnShutdownPlugin {
    fn init(_host: &HostContext<'_>, _cfg_json: &[u8]) -> SdkResult<Self> {
        Ok(Self)
    }
}

impl AnalyzerPlugin for PanicOnShutdownPlugin {
    fn analyze_batch(&self, _chunks: &[ChunkInput<'_>]) -> SdkResult<Vec<SpanFinding>> {
        panic!("boom in analyze_batch");
    }
}

export_native_plugin!(
    entry: panic_analyzer_entry_v1,
    kind: analyzer,
    plugin: PanicOnShutdownPlugin,
    id: "sdk.panic.analyzer",
    version: "1.0.0",
);

#[test]
fn catch_unwind_converts_init_op_and_shutdown_panics_without_abort() {
    let governor = governor_with_1mib_compute_scratch();

    // 1. Panic in init via raw descriptor init callback and via NativeValidatorPlugin::load_with_entry.
    let host = AdsHostApi::for_kind(Arc::clone(&governor), PluginKind::Validator);
    let table = host.v1_table();
    let mut desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let entry_st = unsafe { panic_init_entry_v1(&raw const table, &raw mut desc) };
    assert_eq!(entry_st, ADS_OK);
    let mut state = ptr::null_mut();
    #[allow(unsafe_code)]
    let init_st = unsafe { desc.init.unwrap()(&raw const table, ptr::null(), 0, &raw mut state) };
    assert_eq!(init_st, ADS_ERR_INTERNAL_PANIC);
    assert!(state.is_null());

    #[allow(unsafe_code)]
    let load_err = unsafe {
        NativeValidatorPlugin::load_with_entry(
            panic_init_entry_v1,
            PluginKind::Validator,
            b"{}",
            AdsHostApi::for_kind(Arc::clone(&governor), PluginKind::Validator),
        )
    }
    .expect_err("panic in init must map to PluginInitFailed(255)");
    assert!(matches!(
        load_err,
        PluginError::PluginInitFailed {
            status: ADS_ERR_INTERNAL_PANIC,
            ..
        }
    ));

    // 2. Panic in validate_batch -> ADS_ERR_INTERNAL_PANIC (255).
    #[allow(unsafe_code)]
    let loaded = unsafe {
        NativeValidatorPlugin::load_with_entry(
            panic_op_validator_entry_v1,
            PluginKind::Validator,
            b"{}",
            AdsHostApi::for_kind(Arc::clone(&governor), PluginKind::Validator),
        )
    }
    .expect("load panic_op_validator");
    let inv_err = loaded
        .validate_batch("k", &[b"abc"])
        .expect_err("panic in validate_batch must map to PluginInvocationFailed(255)");
    assert!(matches!(
        inv_err,
        PluginError::PluginInvocationFailed {
            status: ADS_ERR_INTERNAL_PANIC,
            ..
        }
    ));

    // 3. Panic in analyzer op & shutdown -> ADS_ERR_INTERNAL_PANIC and safe Drop without abort.
    let mut analyzer_desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let ast = unsafe { panic_analyzer_entry_v1(&raw const table, &raw mut analyzer_desc) };
    assert_eq!(ast, ADS_OK);
    #[allow(unsafe_code)]
    let AdsPluginOpsV1::Analyzer(a_ops) =
        (unsafe { validate_plugin_descriptor_v1_1(&analyzer_desc, PluginKind::Analyzer).unwrap() })
    else {
        panic!("expected analyzer ops");
    };
    let mut a_state = ptr::null_mut();
    #[allow(unsafe_code)]
    let a_init =
        unsafe { analyzer_desc.init.unwrap()(&raw const table, ptr::null(), 0, &raw mut a_state) };
    assert_eq!(a_init, ADS_OK);
    let mut out_f = ptr::null_mut();
    let mut out_c = 0usize;
    #[allow(unsafe_code)]
    let analyze_st = unsafe {
        a_ops.analyze_batch.unwrap()(a_state, ptr::null(), 0, &raw mut out_f, &raw mut out_c)
    };
    assert_eq!(analyze_st, ADS_ERR_INTERNAL_PANIC);

    #[allow(unsafe_code)]
    unsafe {
        analyzer_desc.shutdown.unwrap()(a_state);
    }
    assert!(PANIC_SHUTDOWN_DROPPED.load(Ordering::SeqCst));
}

// ---------------------------------------------------------------------------
// 5. Pre-population Contract: min(host_cap, plugin_struct_size)
// ---------------------------------------------------------------------------

#[test]
fn entry_enforces_pre_population_and_min_host_cap_contract() {
    #[repr(C)]
    struct OversizedDescriptorBuffer {
        desc: AdsPluginDescriptorV1,
        trailing_canary: [u8; 32],
    }

    #[repr(C, align(8))]
    struct CanarySmallBuffer {
        abi_version: u32,
        struct_size: u32,
        canary: [u8; 64],
    }

    // Null out_desc -> ADS_ERR_INVALID_ARGUMENT.
    #[allow(unsafe_code)]
    let null_st = unsafe { ads_plugin_entry_v1(ptr::null(), ptr::null_mut()) };
    assert_eq!(null_st, ADS_ERR_INVALID_ARGUMENT);

    // Wrong abi_version -> ADS_ERR_ABI_VERSION.
    let mut bad_abi = AdsPluginDescriptorV1::pre_populated();
    bad_abi.abi_version = 99;
    #[allow(unsafe_code)]
    let abi_st = unsafe { ads_plugin_entry_v1(ptr::null(), &raw mut bad_abi) };
    assert_eq!(abi_st, ADS_ERR_ABI_VERSION);

    // Smaller host struct_size (e.g. 16 < ADS_PLUGIN_MIN_V1_STRUCT_SIZE) ->
    // returns ADS_ERR_INVALID_STRUCT_SIZE and writes 0 bytes beyond (or inside) buffer.
    let mut small_buf = CanarySmallBuffer {
        abi_version: ADS_ABI_V1,
        struct_size: 16,
        canary: [0xA5; 64],
    };
    #[allow(unsafe_code)]
    let small_st = unsafe {
        ads_plugin_entry_v1(
            ptr::null(),
            (&raw mut small_buf).cast::<AdsPluginDescriptorV1>(),
        )
    };
    assert_eq!(small_st, ADS_ERR_INVALID_STRUCT_SIZE);
    assert_eq!(small_buf.abi_version, ADS_ABI_V1);
    assert_eq!(small_buf.struct_size, 16);
    assert!(small_buf.canary.iter().all(|&b| b == 0xA5));

    // Larger host struct_size (host_cap = min_size + 32) ->
    // writes at most min(host_cap, plugin_struct_size) == ADS_PLUGIN_MIN_V1_STRUCT_SIZE bytes,
    // leaving trailing 32 canary bytes untouched.
    let mut big_buf = OversizedDescriptorBuffer {
        desc: AdsPluginDescriptorV1::zeroed(),
        trailing_canary: [0x5A; 32],
    };
    big_buf.desc.abi_version = ADS_ABI_V1;
    big_buf.desc.struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE + 32;
    #[allow(unsafe_code)]
    let big_st = unsafe { ads_plugin_entry_v1(ptr::null(), &raw mut big_buf.desc) };
    assert_eq!(big_st, ADS_OK);
    assert_eq!(big_buf.desc.struct_size, ADS_PLUGIN_MIN_V1_STRUCT_SIZE);
    assert!(big_buf.trailing_canary.iter().all(|&b| b == 0x5A));
}

// ---------------------------------------------------------------------------
// 6. Review-Regression Coverage (F1, F3, F5, F8, F9)
// ---------------------------------------------------------------------------

struct AbortOnDropExtractor;

impl NativePlugin for AbortOnDropExtractor {
    fn init(_host: &HostContext<'_>, _cfg_json: &[u8]) -> SdkResult<Self> {
        Ok(Self)
    }
}

impl ExtractorPlugin for AbortOnDropExtractor {
    fn probe(&self, _info: &ProbeInfo<'_>) -> SdkResult<ExtractorTierScore> {
        Ok(ExtractorTierScore::supported(ProbeMatch::Magic, 80))
    }

    fn extract_stream(
        &self,
        _host: &HostContext<'_>,
        _source: &mut ExtractorSource<'_>,
        sink: &mut ExtractorSink<'_>,
    ) -> SdkResult<()> {
        let mut child = sink.open_child_stream("incomplete.bin", None, None)?;
        child.write(b"partial")?;
        // Intentionally drop without calling `finish()` to verify RAII `abort` invocation.
        Ok(())
    }
}

export_native_plugin!(
    entry: abort_on_drop_extractor_entry_v1,
    kind: extractor,
    plugin: AbortOnDropExtractor,
    id: "sdk.test.abort_on_drop_extractor",
    version: "1.0.0",
);

#[test]
fn child_stream_auto_aborts_on_drop_without_finish() {
    let governor = governor_with_1mib_compute_scratch();
    let host = AdsHostApi::for_kind(governor, PluginKind::Extractor);
    let host_table = host.v1_table();
    let mut desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let status = unsafe { abort_on_drop_extractor_entry_v1(&raw const host_table, &raw mut desc) };
    assert_eq!(status, ADS_OK);
    #[allow(unsafe_code)]
    let AdsPluginOpsV1::Extractor(ops) =
        (unsafe { validate_plugin_descriptor_v1_1(&desc, PluginKind::Extractor).unwrap() })
    else {
        panic!("expected extractor ops");
    };
    let mut state = ptr::null_mut();
    #[allow(unsafe_code)]
    let init_st =
        unsafe { desc.init.unwrap()(&raw const host_table, ptr::null(), 0, &raw mut state) };
    assert_eq!(init_st, ADS_OK);

    let mut read_pos = 0usize;
    let source = AdsExtractorSourceV1 {
        struct_size: u32::try_from(size_of::<AdsExtractorSourceV1>()).unwrap(),
        has_total_len: 0,
        is_random_access: 0,
        reserved: [0; 2],
        source_ctx: (&raw mut read_pos).cast::<c_void>(),
        total_len: 0,
        read: Some(mock_read),
        read_at: None,
    };
    let mut recorder = SinkRecorder::default();
    let sink = AdsExtractorSinkV1 {
        struct_size: u32::try_from(size_of::<AdsExtractorSinkV1>()).unwrap(),
        reserved: 0,
        sink_ctx: (&raw mut recorder).cast::<c_void>(),
        emit_chunk: Some(mock_emit_chunk),
        push_locator: Some(mock_push_locator),
        pop_locator: Some(mock_pop_locator),
        open_child_stream: Some(mock_open_child_stream),
        emit_record_batch: Some(mock_emit_record_batch),
        escalate: Some(mock_escalate),
        check_cancelled: Some(mock_check_cancelled),
        emit_chunk_v2: None,
        push_locator_v2: None,
        open_child_stream_v2: None,
        emit_record_batch_v2: None,
        emit_progress: None,
        skip: None,
    };

    #[allow(unsafe_code)]
    let ext_st = unsafe {
        ops.extract_stream.unwrap()(
            state,
            &raw const host_table,
            &raw const source,
            &raw const sink,
        )
    };
    assert_eq!(ext_st, ADS_OK);
    assert_eq!(recorder.child_data, b"partial");
    assert!(!recorder.child_finished);
    assert!(recorder.child_aborted);

    #[allow(unsafe_code)]
    unsafe {
        desc.shutdown.unwrap()(state);
    }
}

#[repr(C, align(8))]
struct ShortStructHeader {
    struct_size: u32,
}

#[repr(C, align(8))]
struct ShortHostHeader {
    abi_version: u32,
    struct_size: u32,
}

#[test]
#[allow(clippy::too_many_lines)]
fn truncated_host_and_extractor_struct_headers_are_rejected() {
    let governor = governor_with_1mib_compute_scratch();
    let host = AdsHostApi::for_kind(governor, PluginKind::Extractor);
    let host_table = host.v1_table();

    let empty_ctx = HostContext::empty();
    assert!(empty_ctx.allocator().is_none());
    assert!(empty_ctx.logger().is_none());
    let mut bad_host = host_table;
    bad_host.struct_size = 4;
    #[allow(unsafe_code)]
    let rejected_host = unsafe { HostContext::new(&bad_host) };
    assert!(rejected_host.is_none());

    let short_hdr = ShortStructHeader { struct_size: 4 };
    let short_host = ShortHostHeader {
        abi_version: ADS_ABI_V1,
        struct_size: 8,
    };

    let mut val_desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let val_entry = unsafe { ads_plugin_entry_v1(&raw const host_table, &raw mut val_desc) };
    assert_eq!(val_entry, ADS_OK);
    let mut val_state = ptr::null_mut();
    #[allow(unsafe_code)]
    let val_init = unsafe {
        val_desc.init.unwrap()(
            (&raw const short_host).cast::<ads_plugin::native_abi::AdsHostApiV1>(),
            ptr::null(),
            0,
            &raw mut val_state,
        )
    };
    assert_eq!(val_init, ADS_OK);
    #[allow(unsafe_code)]
    unsafe {
        val_desc.shutdown.unwrap()(val_state);
    }

    let mut desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let entry_st = unsafe { test_extractor_entry_v1(&raw const host_table, &raw mut desc) };
    assert_eq!(entry_st, ADS_OK);
    #[allow(unsafe_code)]
    let AdsPluginOpsV1::Extractor(ops) =
        (unsafe { validate_plugin_descriptor_v1_1(&desc, PluginKind::Extractor).unwrap() })
    else {
        panic!("expected extractor ops");
    };
    let mut state = ptr::null_mut();
    #[allow(unsafe_code)]
    let init_st =
        unsafe { desc.init.unwrap()(&raw const host_table, ptr::null(), 0, &raw mut state) };
    assert_eq!(init_st, ADS_OK);

    let mut score = AdsExtractorTierScoreV1 {
        supported: 0,
        probe_match: 0,
        confidence: 0,
        tier: 0,
        priority: 0,
        reserved: 0,
    };
    #[allow(unsafe_code)]
    let probe_err = unsafe {
        ops.probe.unwrap()(
            state,
            (&raw const short_hdr).cast::<AdsProbeInfoV1>(),
            &raw mut score,
        )
    };
    assert_eq!(probe_err, ADS_ERR_INVALID_STRUCT_SIZE);

    let dummy_source = AdsExtractorSourceV1 {
        struct_size: u32::try_from(size_of::<AdsExtractorSourceV1>()).unwrap(),
        has_total_len: 0,
        is_random_access: 0,
        reserved: [0; 2],
        source_ctx: ptr::null_mut(),
        total_len: 0,
        read: None,
        read_at: None,
    };
    #[allow(unsafe_code)]
    let src_err = unsafe {
        ops.extract_stream.unwrap()(
            state,
            ptr::null(),
            (&raw const short_hdr).cast::<AdsExtractorSourceV1>(),
            (&raw const short_hdr).cast::<AdsExtractorSinkV1>(),
        )
    };
    assert_eq!(src_err, ADS_ERR_INVALID_STRUCT_SIZE);
    #[allow(unsafe_code)]
    let sink_err = unsafe {
        ops.extract_stream.unwrap()(
            state,
            ptr::null(),
            &raw const dummy_source,
            (&raw const short_hdr).cast::<AdsExtractorSinkV1>(),
        )
    };
    assert_eq!(sink_err, ADS_ERR_INVALID_STRUCT_SIZE);
    #[allow(unsafe_code)]
    unsafe {
        desc.shutdown.unwrap()(state);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn truncated_connector_and_exporter_struct_headers_are_rejected() {
    let short_hdr = ShortStructHeader { struct_size: 4 };

    let (_conn_host, conn_desc, conn_ops, conn_state) = load_connector_for_test();
    #[allow(unsafe_code)]
    let disc_err = unsafe {
        conn_ops.discover.unwrap()(
            conn_state,
            (&raw const short_hdr).cast::<AdsDiscoverCallbacksV1>(),
        )
    };
    assert_eq!(disc_err, ADS_ERR_INVALID_STRUCT_SIZE);
    #[allow(unsafe_code)]
    unsafe {
        conn_desc.shutdown.unwrap()(conn_state);
    }

    let governor = governor_with_1mib_compute_scratch();
    let host = AdsHostApi::for_kind(governor, PluginKind::Exporter);
    let host_table = host.v1_table();
    let mut desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let entry_st = unsafe { test_exporter_entry_v1(&raw const host_table, &raw mut desc) };
    assert_eq!(entry_st, ADS_OK);
    #[allow(unsafe_code)]
    let AdsPluginOpsV1::Exporter(ops) =
        (unsafe { validate_plugin_descriptor_v1_1(&desc, PluginKind::Exporter).unwrap() })
    else {
        panic!("expected exporter ops");
    };
    let mut state = ptr::null_mut();
    #[allow(unsafe_code)]
    let init_st =
        unsafe { desc.init.unwrap()(&raw const host_table, ptr::null(), 0, &raw mut state) };
    assert_eq!(init_st, ADS_OK);

    let mut export_ctx = ptr::null_mut();
    #[allow(unsafe_code)]
    let begin_err = unsafe {
        ops.begin_export.unwrap()(
            state,
            ptr::null(),
            0,
            (&raw const short_hdr).cast::<AdsExportSinkV1>(),
            &raw mut export_ctx,
        )
    };
    assert_eq!(begin_err, ADS_ERR_INVALID_STRUCT_SIZE);

    let mut out_buf = ExportSinkBuf::default();
    let valid_sink = AdsExportSinkV1 {
        struct_size: u32::try_from(size_of::<AdsExportSinkV1>()).unwrap(),
        reserved: 0,
        sink_ctx: (&raw mut out_buf).cast::<c_void>(),
        write: Some(mock_sink_write),
        flush: Some(mock_sink_flush),
        check_cancelled: None,
    };
    #[allow(unsafe_code)]
    let begin_ok = unsafe {
        ops.begin_export.unwrap()(
            state,
            b"{}".as_ptr(),
            2,
            &raw const valid_sink,
            &raw mut export_ctx,
        )
    };
    assert_eq!(begin_ok, ADS_OK);

    #[allow(unsafe_code)]
    {
        assert_eq!(
            unsafe {
                ops.write_object.unwrap()(
                    state,
                    export_ctx,
                    (&raw const short_hdr).cast::<AdsExportObjectV1>(),
                )
            },
            ADS_ERR_INVALID_STRUCT_SIZE
        );
        assert_eq!(
            unsafe {
                ops.write_finding.unwrap()(
                    state,
                    export_ctx,
                    (&raw const short_hdr).cast::<AdsExportFindingV1>(),
                )
            },
            ADS_ERR_INVALID_STRUCT_SIZE
        );
        assert_eq!(
            unsafe {
                ops.write_distinct.unwrap()(
                    state,
                    export_ctx,
                    (&raw const short_hdr).cast::<AdsExportDistinctV1>(),
                )
            },
            ADS_ERR_INVALID_STRUCT_SIZE
        );
        assert_eq!(
            unsafe { ops.finish_export.unwrap()(state, export_ctx) },
            ADS_OK
        );
        unsafe { desc.shutdown.unwrap()(state) };
    }
}

#[test]
fn uninit_validator_and_connector_output_buffers_work_cleanly() {
    use std::mem::MaybeUninit;

    let governor = governor_with_1mib_compute_scratch();
    let val_host = AdsHostApi::for_kind(governor, PluginKind::Validator);
    let val_table = val_host.v1_table();
    let mut val_desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let _ = unsafe { ads_plugin_entry_v1(&raw const val_table, &raw mut val_desc) };
    #[allow(unsafe_code)]
    let AdsPluginOpsV1::Validator(val_ops) =
        (unsafe { validate_plugin_descriptor_v1_1(&val_desc, PluginKind::Validator).unwrap() })
    else {
        panic!("expected validator ops");
    };
    let mut val_state = ptr::null_mut();
    #[allow(unsafe_code)]
    let _ =
        unsafe { val_desc.init.unwrap()(&raw const val_table, ptr::null(), 0, &raw mut val_state) };
    let items = [
        AdsSlice {
            ptr: b"PASS1".as_ptr(),
            len: 5,
        },
        AdsSlice {
            ptr: b"FAIL1".as_ptr(),
            len: 5,
        },
    ];
    let mut uninit_verdicts = [MaybeUninit::<u8>::uninit(); 2];
    #[allow(unsafe_code)]
    let vst = unsafe {
        val_ops.validate_batch.unwrap()(
            val_state,
            b"k".as_ptr().cast::<c_char>(),
            1,
            items.as_ptr(),
            items.len(),
            uninit_verdicts.as_mut_ptr().cast::<u8>(),
        )
    };
    assert_eq!(vst, ADS_OK);
    #[allow(unsafe_code)]
    let verdicts = unsafe {
        [
            uninit_verdicts[0].assume_init(),
            uninit_verdicts[1].assume_init(),
        ]
    };
    assert_eq!(verdicts, [1, 0]);
    #[allow(unsafe_code)]
    unsafe {
        val_desc.shutdown.unwrap()(val_state);
    }

    let (_conn_host, conn_desc, conn_ops, conn_state) = load_connector_for_test();
    let mut uninit_slice = [MaybeUninit::<u8>::uninit(); 32];
    let mut mut_slice = AdsMutableSliceV1 {
        ptr: uninit_slice.as_mut_ptr().cast::<u8>(),
        cap: uninit_slice.len(),
        len: 0,
    };
    let uri = b"postgres://db.local/public/users";
    #[allow(unsafe_code)]
    let fst = unsafe {
        conn_ops.fetch_locator_slice.unwrap()(
            conn_state,
            uri.as_ptr().cast::<c_char>(),
            uri.len(),
            b"[]".as_ptr(),
            2,
            &raw mut mut_slice,
        )
    };
    assert_eq!(fst, ADS_OK);
    assert_eq!(mut_slice.len, 17);
    #[allow(unsafe_code)]
    let initialized =
        unsafe { slice::from_raw_parts(uninit_slice.as_ptr().cast::<u8>(), mut_slice.len) };
    assert_eq!(initialized, b"alice@example.com");
    #[allow(unsafe_code)]
    unsafe {
        conn_desc.shutdown.unwrap()(conn_state);
    }
}

#[test]
fn engine_scratch_reuse_and_uninit_matches_work_cleanly() {
    use std::mem::MaybeUninit;

    let governor = governor_with_1mib_compute_scratch();
    let eng_host = AdsHostApi::for_kind(governor, PluginKind::Engine);
    let eng_table = eng_host.v1_table();
    let mut eng_desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let _ = unsafe { test_engine_entry_v1(&raw const eng_table, &raw mut eng_desc) };
    #[allow(unsafe_code)]
    let AdsPluginOpsV1::Engine(eng_ops) =
        (unsafe { validate_plugin_descriptor_v1_1(&eng_desc, PluginKind::Engine).unwrap() })
    else {
        panic!("expected engine ops");
    };
    let mut eng_state = ptr::null_mut();
    #[allow(unsafe_code)]
    let _ =
        unsafe { eng_desc.init.unwrap()(&raw const eng_table, ptr::null(), 0, &raw mut eng_state) };
    let mut prog = ptr::null_mut();
    #[allow(unsafe_code)]
    let _ = unsafe {
        eng_ops.compile_rules.unwrap()(
            eng_state,
            &raw const eng_table,
            b"KEY".as_ptr(),
            3,
            &raw mut prog,
        )
    };
    let mut scratch = ptr::null_mut();
    #[allow(unsafe_code)]
    let _ = unsafe { eng_ops.new_scratch.unwrap()(eng_state, prog, &raw mut scratch) };

    let mut uninit_matches = [MaybeUninit::<AdsEngineMatchV1>::uninit(); 4];
    let mut count = 0usize;
    #[allow(unsafe_code)]
    let st1 = unsafe {
        eng_ops.scan_window.unwrap()(
            eng_state,
            prog,
            scratch,
            b"KEY-1 KEY-2".as_ptr(),
            11,
            uninit_matches.as_mut_ptr().cast::<AdsEngineMatchV1>(),
            uninit_matches.len(),
            &raw mut count,
        )
    };
    assert_eq!(st1, ADS_OK);
    assert_eq!(count, 2);

    // Second window has 0 matches; reused scratch buffer must report 0 (not stale 2).
    #[allow(unsafe_code)]
    let st2 = unsafe {
        eng_ops.scan_window.unwrap()(
            eng_state,
            prog,
            scratch,
            b"nothing here".as_ptr(),
            12,
            uninit_matches.as_mut_ptr().cast::<AdsEngineMatchV1>(),
            uninit_matches.len(),
            &raw mut count,
        )
    };
    assert_eq!(st2, ADS_OK);
    assert_eq!(count, 0);

    #[allow(unsafe_code)]
    unsafe {
        eng_ops.destroy_scratch.unwrap()(eng_state, scratch);
        eng_ops.destroy_program.unwrap()(eng_state, prog);
        eng_desc.shutdown.unwrap()(eng_state);
    }
}

struct MisbehavingSliceConnector;

impl NativePlugin for MisbehavingSliceConnector {
    fn init(_host: &HostContext<'_>, _cfg_json: &[u8]) -> SdkResult<Self> {
        Ok(Self)
    }
}

impl ConnectorPlugin for MisbehavingSliceConnector {
    type ObjectHandle = ();

    fn discover(&self, _callbacks: &mut DiscoverCallbacks<'_>) -> SdkResult<()> {
        Ok(())
    }

    fn open_object(
        &self,
        _opaque_key: &str,
        _mode: ConnectorOpenMode,
    ) -> SdkResult<Self::ObjectHandle> {
        Ok(())
    }

    fn next_row_batch(
        &self,
        _handle: &mut Self::ObjectHandle,
    ) -> SdkResult<Option<Vec<OwnedRecordRow>>> {
        Ok(None)
    }

    fn fetch_locator_slice(
        &self,
        uri: &str,
        _segments_json: &[u8],
        out_buf: &mut MutableSlice<'_>,
    ) -> SdkResult<()> {
        match uri {
            "ignore-write-err" => {
                // Intentionally ignore Err from write_bytes and return Ok(()).
                let _ = out_buf.write_bytes(b"0123456789abcdef");
                Ok(())
            }
            "ignore-report-required-small" => {
                // Intentionally ignore returned SdkError even when required_len <= capacity.
                let _ = out_buf.report_required_len(2);
                Ok(())
            }
            "ignore-report-required-large" => {
                let _ = out_buf.report_required_len(32);
                Ok(())
            }
            "write-then-io-err" => {
                out_buf.write_bytes(b"abcd")?;
                Err(SdkError::io("transient read failure"))
            }
            "report-then-arg-err" => {
                let _ = out_buf.report_required_len(64);
                Err(SdkError::invalid_argument("invalid locator"))
            }
            "append-stream" => {
                out_buf.append_bytes(b"ab")?;
                out_buf.append_bytes(b"cd")?;
                Ok(())
            }
            "append-overflow-ignore" => {
                out_buf.append_bytes(b"ab")?;
                let _ = out_buf.append_bytes(b"cdef");
                Ok(())
            }
            _ => Err(SdkError::invalid_argument("unknown uri")),
        }
    }
}

export_native_plugin!(
    entry: misbehaving_slice_connector_entry_v1,
    kind: connector,
    plugin: MisbehavingSliceConnector,
    id: "sdk.test.misbehaving_slice_connector",
    version: "1.0.0",
);

#[allow(unsafe_code)]
fn invoke_fetch_slice(
    ops: &ads_plugin::native_abi::AdsConnectorOpsV1,
    state: *mut c_void,
    uri: &[u8],
    raw: &mut AdsMutableSliceV1,
) -> i32 {
    unsafe {
        ops.fetch_locator_slice.unwrap()(
            state,
            uri.as_ptr().cast::<c_char>(),
            uri.len(),
            b"[]".as_ptr(),
            2,
            raw,
        )
    }
}

#[test]
fn fetch_locator_slice_trampoline_enforces_required_len_and_clears_len_on_error() {
    use std::mem::MaybeUninit;

    let governor = governor_with_1mib_compute_scratch();
    let host = AdsHostApi::for_kind(governor, PluginKind::Connector);
    let host_table = host.v1_table();
    let mut desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let entry_st =
        unsafe { misbehaving_slice_connector_entry_v1(&raw const host_table, &raw mut desc) };
    assert_eq!(entry_st, ADS_OK);
    #[allow(unsafe_code)]
    let AdsPluginOpsV1::Connector(ops) =
        (unsafe { validate_plugin_descriptor_v1_1(&desc, PluginKind::Connector).unwrap() })
    else {
        panic!("expected connector ops");
    };
    let mut state = ptr::null_mut();
    #[allow(unsafe_code)]
    let init_st =
        unsafe { desc.init.unwrap()(&raw const host_table, ptr::null(), 0, &raw mut state) };
    assert_eq!(init_st, ADS_OK);

    // 1. Plugin ignores Err from write_bytes and returns Ok(()) -> ADS_ERR_BUFFER_TOO_SMALL.
    let mut buf = [MaybeUninit::<u8>::uninit(); 4];
    let mut raw = AdsMutableSliceV1 {
        ptr: buf.as_mut_ptr().cast::<u8>(),
        cap: buf.len(),
        len: 0,
    };
    assert_eq!(
        invoke_fetch_slice(&ops, state, b"ignore-write-err", &mut raw),
        ADS_ERR_BUFFER_TOO_SMALL
    );
    assert_eq!(raw.len, 16);

    // 2. Plugin calls report_required_len(2) (<= cap) and returns Ok(()) -> ADS_ERR_BUFFER_TOO_SMALL.
    raw.len = 0;
    assert_eq!(
        invoke_fetch_slice(&ops, state, b"ignore-report-required-small", &mut raw),
        ADS_ERR_BUFFER_TOO_SMALL
    );
    assert_eq!(raw.len, 2);

    // 3. Plugin calls report_required_len(32) (> cap) and returns Ok(()) -> ADS_ERR_BUFFER_TOO_SMALL.
    raw.len = 0;
    assert_eq!(
        invoke_fetch_slice(&ops, state, b"ignore-report-required-large", &mut raw),
        ADS_ERR_BUFFER_TOO_SMALL
    );
    assert_eq!(raw.len, 32);

    // 4. Plugin writes bytes then returns Err(Io) -> ADS_ERR_IO and raw.len == 0.
    raw.len = 99;
    assert_eq!(
        invoke_fetch_slice(&ops, state, b"write-then-io-err", &mut raw),
        ADS_ERR_IO
    );
    assert_eq!(raw.len, 0);

    // 5. Plugin calls report_required_len then returns Err(InvalidArgument) -> ADS_ERR_INVALID_ARGUMENT and raw.len == 0.
    raw.len = 99;
    assert_eq!(
        invoke_fetch_slice(&ops, state, b"report-then-arg-err", &mut raw),
        ADS_ERR_INVALID_ARGUMENT
    );
    assert_eq!(raw.len, 0);

    // 6. Streaming append_bytes fits exact capacity -> ADS_OK with concatenated bytes.
    let mut append_buf = [MaybeUninit::<u8>::uninit(); 4];
    let mut raw_append = AdsMutableSliceV1 {
        ptr: append_buf.as_mut_ptr().cast::<u8>(),
        cap: append_buf.len(),
        len: 0,
    };
    assert_eq!(
        invoke_fetch_slice(&ops, state, b"append-stream", &mut raw_append),
        ADS_OK
    );
    assert_eq!(raw_append.len, 4);
    #[allow(unsafe_code)]
    let appended =
        unsafe { slice::from_raw_parts(append_buf.as_ptr().cast::<u8>(), raw_append.len) };
    assert_eq!(appended, b"abcd");

    // 7. Streaming append_bytes overflow ignored -> ADS_ERR_BUFFER_TOO_SMALL with total required len (2 + 4 = 6).
    raw_append.len = 0;
    assert_eq!(
        invoke_fetch_slice(&ops, state, b"append-overflow-ignore", &mut raw_append),
        ADS_ERR_BUFFER_TOO_SMALL
    );
    assert_eq!(raw_append.len, 6);

    #[allow(unsafe_code)]
    unsafe {
        desc.shutdown.unwrap()(state);
    }
}

// ---------------------------------------------------------------------------
// 7. ABI v1.2 Support & Backwards Compatibility on v1.1 Hosts
// ---------------------------------------------------------------------------

struct SampleV12Extractor;

impl NativePlugin for SampleV12Extractor {
    fn init(host: &HostContext<'_>, _cfg_json: &[u8]) -> SdkResult<Self> {
        let mut buf = host
            .alloc(128, 8)
            .ok_or_else(|| SdkError::resource_limit("host alloc failed"))?;
        buf[0] = 7;
        host.log(LogLevel::Info, "v12 extractor init");
        host.log(
            LogLevel::Info,
            &format!("module_dir={}", host.module_dir().unwrap_or("<none>")),
        );
        Ok(Self)
    }
}

impl ExtractorPlugin for SampleV12Extractor {
    fn probe(&self, info: &ProbeInfo<'_>) -> SdkResult<ExtractorTierScore> {
        if info.head.starts_with(b"SQLite format 3") {
            Ok(ExtractorTierScore::supported(ProbeMatch::Magic, 100))
        } else {
            Ok(ExtractorTierScore::unsupported())
        }
    }

    fn capabilities(&self) -> Option<ExtractorCapabilities> {
        Some(ExtractorCapabilities {
            format_name: "sqlite".to_owned(),
            supported_formats: vec!["sqlite".to_owned(), "sqlite3".to_owned()],
            is_container: true,
            supports_fast_scan: true,
            supports_structured_records: true,
            supports_random_access_striping: false,
            requires_random_access: true,
            supports_reveal_resolve: true,
        })
    }

    fn extract_stream(
        &self,
        _host: &HostContext<'_>,
        _source: &mut ExtractorSource<'_>,
        sink: &mut ExtractorSink<'_>,
    ) -> SdkResult<()> {
        sink.emit_chunk("legacy-chunk", Some(0), Some("UTF-8"))
    }

    fn extract_stream_v2(
        &self,
        _host: &HostContext<'_>,
        _source: &mut ExtractorSource<'_>,
        ctx: &ExtractContext<'_>,
        sink: &mut ExtractorSink<'_>,
    ) -> SdkResult<ExtractOutcome> {
        let map = OffsetMap::Identity {
            raw_start: 10,
            len: 5,
        };
        sink.emit_chunk_v2("hello", Some(10), Some("UTF-8"), Some(&map))?;
        sink.emit_progress(5, Some("rows"), 1, Some(2))?;
        let seg = LocatorSegment::DbRecord {
            schema: Some("main"),
            table: "users",
            row_locator: "5000000000",
            column: "email",
            byte_range: Some((0, 5)),
        };
        sink.push_locator_v2(seg)?;
        let mut child = sink.open_child_stream_v2(
            "part-01.txt",
            Some(4),
            Some(LocatorSegment::ArchiveEntry {
                path: "part-01.txt",
            }),
            Some("text/plain"),
        )?;
        child.write(b"body")?;
        child.finish()?;
        sink.pop_locator();
        let rec_segs = [seg];
        let fields = [RecordFieldV2 {
            name: "email",
            value: "a@b.c",
            locator_segments: &rec_segs,
            offset_map: Some(&map),
        }];
        sink.emit_record_batch_v2(&fields)?;
        Ok(ExtractOutcome::Completed {
            estimated: matches!(ctx.read_plan, ReadPlan::FastScan { .. }),
            encoding: Some("UTF-8".to_owned()),
            detected_format: Some("sqlite".to_owned()),
        })
    }

    fn resolve_locator_text(
        &self,
        _host: &HostContext<'_>,
        _source: &mut ExtractorSource<'_>,
        segments: &[LocatorSegment<'_>],
    ) -> SdkResult<Option<ResolvedLocatorText>> {
        let Some(LocatorSegment::DbRecord {
            schema,
            table,
            row_locator,
            column,
            ..
        }) = segments.first()
        else {
            return Ok(None);
        };
        Ok(Some(ResolvedLocatorText {
            text: format!("resolved:{table}:{row_locator}"),
            format: Some("sqlite".to_owned()),
            schema: schema.map(str::to_owned),
            table: Some((*table).to_owned()),
            row_locator: Some((*row_locator).to_owned()),
            column_name: Some((*column).to_owned()),
            header_line: None,
        }))
    }

    fn resolve_archive_entry(
        &self,
        _host: &HostContext<'_>,
        _source: &mut ExtractorSource<'_>,
        entry_path: &str,
        mut out_child: ChildStream<'_>,
    ) -> SdkResult<()> {
        out_child.write(format!("entry:{entry_path}").as_bytes())?;
        out_child.finish()
    }
}

export_native_plugin!(
    entry: test_v12_extractor_entry_v1,
    kind: extractor,
    plugin: SampleV12Extractor,
    id: "sdk.sample.v12.extractor",
    version: "1.2.0",
    flags: ADS_ABI_MINOR_V1_2,
);

#[repr(C)]
struct HostApiV11Prefix {
    abi_version: u32,
    struct_size: u32,
    host_ctx: *mut c_void,
    alloc: Option<unsafe extern "C" fn(*mut c_void, usize, usize) -> *mut c_void>,
    free: Option<unsafe extern "C" fn(*mut c_void, *mut c_void, usize, usize)>,
    log: Option<unsafe extern "C" fn(*mut c_void, u32, *const u8, usize)>,
    // Canary bytes right after v1.1 struct to prove v1.2 plugin never reads past struct_size!
    poison_canary: [u64; 2],
}

#[repr(C)]
struct ExtractorSinkV11Prefix {
    struct_size: u32,
    reserved: u32,
    sink_ctx: *mut c_void,
    emit_chunk: Option<
        unsafe extern "C" fn(*mut c_void, *const u8, usize, u64, u8, *const c_char, usize) -> i32,
    >,
    push_locator: Option<unsafe extern "C" fn(*mut c_void, *const AdsLocatorSegmentV1) -> i32>,
    pop_locator: Option<unsafe extern "C" fn(*mut c_void)>,
    open_child_stream: Option<
        unsafe extern "C" fn(
            *mut c_void,
            *const c_char,
            usize,
            u64,
            u8,
            *const AdsLocatorSegmentV1,
            *mut ads_plugin::native_abi::AdsChildStreamV1,
        ) -> i32,
    >,
    emit_record_batch:
        Option<unsafe extern "C" fn(*mut c_void, *const AdsRecordFieldV1, usize) -> i32>,
    escalate: Option<unsafe extern "C" fn(*mut c_void, u32, *const c_char, usize) -> i32>,
    check_cancelled: Option<unsafe extern "C" fn(*mut c_void) -> u8>,
}

#[test]
#[allow(clippy::too_many_lines)]
fn v12_extractor_works_with_v12_and_v11_hosts() {
    let governor = governor_with_1mib_compute_scratch();
    let host = AdsHostApi::for_kind(Arc::clone(&governor), PluginKind::Extractor)
        .with_module_dir("/opt/ads/modules/sqlite");
    let host_table = host.v1_table();

    let mut desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let st = unsafe { test_v12_extractor_entry_v1(&raw const host_table, &raw mut desc) };
    assert_eq!(st, ADS_OK);
    assert_eq!(desc.flags, ADS_ABI_MINOR_V1_2);

    #[allow(unsafe_code)]
    let AdsPluginOpsV1::Extractor(ops) =
        (unsafe { validate_plugin_descriptor_v1_2(&desc, PluginKind::Extractor).unwrap() })
    else {
        panic!("expected extractor ops");
    };

    // 1. Initialize on v1.2 host -> module_dir is preserved.
    let mut state = ptr::null_mut();
    #[allow(unsafe_code)]
    let init_st =
        unsafe { desc.init.unwrap()(&raw const host_table, ptr::null(), 0, &raw mut state) };
    assert_eq!(init_st, ADS_OK);
    assert!(
        host.logs()
            .iter()
            .any(|(_, m)| m == "module_dir=/opt/ads/modules/sqlite")
    );
    assert!(host.logs().iter().any(|(_, m)| m == "v12 extractor init"));

    // 2. get_capabilities works.
    let mut caps = AdsExtractorCapabilitiesV1_2 {
        struct_size: ADS_EXTRACTOR_CAPABILITIES_V1_2_STRUCT_SIZE,
        is_container: 0,
        supports_fast_scan: 0,
        supports_structured_records: 0,
        supports_random_access_striping: 0,
        requires_random_access: 0,
        supports_reveal_resolve: 0,
        reserved: [0; 6],
        format_name_utf8: ptr::null(),
        format_name_len: 0,
        supported_formats_utf8: ptr::null(),
        supported_formats_len: 0,
    };
    #[allow(unsafe_code)]
    let cap_st = unsafe { ops.get_capabilities.unwrap()(state, &raw mut caps) };
    assert_eq!(cap_st, ADS_OK);
    #[allow(unsafe_code)]
    let fmt_name = unsafe { slice_to_str(caps.format_name_utf8, caps.format_name_len) };
    #[allow(unsafe_code)]
    let supp_fmts =
        unsafe { slice_to_str(caps.supported_formats_utf8, caps.supported_formats_len) };
    assert_eq!(fmt_name, "sqlite");
    assert_eq!(supp_fmts, "sqlite;sqlite3");
    assert_eq!(caps.requires_random_access, 1);
    assert_eq!(caps.supports_reveal_resolve, 1);

    // 3. resolve_locator_text returns JSON (<= 1 MiB) and handles ADS_ERR_BUFFER_TOO_SMALL.
    let mut read_pos = 0usize;
    let source = AdsExtractorSourceV1 {
        struct_size: u32::try_from(size_of::<AdsExtractorSourceV1>()).unwrap(),
        has_total_len: 1,
        is_random_access: 1,
        reserved: [0; 2],
        source_ctx: (&raw mut read_pos).cast::<c_void>(),
        total_len: 8,
        read: Some(mock_read),
        read_at: Some(mock_read_at),
    };
    let tbl = b"users";
    let row_loc = b"5000000000";
    let col = b"email";
    let seg_v2 = AdsLocatorSegmentV1_2 {
        struct_size: ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE,
        kind: ADS_LOCATOR_DB_RECORD,
        page_or_row: 5_000_000_000,
        col: 0,
        has_byte_range: 0,
        reserved: [0; 7],
        start: 0,
        end: 0,
        primary_utf8: tbl.as_ptr().cast(),
        primary_len: tbl.len(),
        secondary_utf8: row_loc.as_ptr().cast(),
        secondary_len: row_loc.len(),
        schema_utf8: ptr::null(),
        schema_len: 0,
        column_utf8: col.as_ptr().cast(),
        column_len: col.len(),
        pk_hash: [0; 16],
    };
    let mut tiny_buf = [0u8; 4];
    let mut tiny_slice = AdsMutableSliceV1 {
        ptr: tiny_buf.as_mut_ptr(),
        cap: tiny_buf.len(),
        len: 0,
    };
    #[allow(unsafe_code)]
    let tiny_st = unsafe {
        ops.resolve_locator_text.unwrap()(
            state,
            &raw const host_table,
            &raw const source,
            &raw const seg_v2,
            1,
            &raw mut tiny_slice,
        )
    };
    assert_eq!(tiny_st, ADS_ERR_BUFFER_TOO_SMALL);
    assert!(tiny_slice.len > 4);

    let mut json_buf = vec![0u8; tiny_slice.len];
    let mut json_slice = AdsMutableSliceV1 {
        ptr: json_buf.as_mut_ptr(),
        cap: json_buf.len(),
        len: 0,
    };
    #[allow(unsafe_code)]
    let ok_json_st = unsafe {
        ops.resolve_locator_text.unwrap()(
            state,
            &raw const host_table,
            &raw const source,
            &raw const seg_v2,
            1,
            &raw mut json_slice,
        )
    };
    assert_eq!(ok_json_st, ADS_OK);
    let json_str = std::str::from_utf8(&json_buf[..json_slice.len]).unwrap();
    assert!(json_str.contains("\"text\":\"resolved:users:5000000000\""));
    assert!(json_str.contains("\"row_locator\":\"5000000000\""));
    assert!(json_str.contains("\"table\":\"users\""));
    assert!(json_str.contains("\"column_name\":\"email\""));

    // 4. resolve_archive_entry streams entry bytes into child_stream.
    let mut arc_rec = SinkRecorder::default();
    let child_stream = ads_plugin::native_abi::AdsChildStreamV1 {
        struct_size: u32::try_from(size_of::<ads_plugin::native_abi::AdsChildStreamV1>()).unwrap(),
        reserved: 0,
        child_ctx: (&raw mut arc_rec).cast::<c_void>(),
        write: Some(child_write),
        finish: Some(child_finish),
        abort: Some(child_abort),
    };
    let entry_p = b"dir/a.txt";
    #[allow(unsafe_code)]
    let arc_st = unsafe {
        ops.resolve_archive_entry.unwrap()(
            state,
            &raw const host_table,
            &raw const source,
            entry_p.as_ptr().cast(),
            entry_p.len(),
            &raw const child_stream,
        )
    };
    assert_eq!(arc_st, ADS_OK);
    assert_eq!(arc_rec.child_data, b"entry:dir/a.txt");
    assert!(arc_rec.child_finished);

    // 5. extract_stream_v2 works on a v1.1-sized host AND v1.1-sized sink (module_dir == None, alloc/free/log still work!).
    let v11_host = HostApiV11Prefix {
        abi_version: ADS_ABI_V1,
        struct_size: ADS_HOST_API_MIN_V1_1_STRUCT_SIZE,
        host_ctx: host_table.host_ctx,
        alloc: host_table.alloc,
        free: host_table.free,
        log: host_table.log,
        poison_canary: [0xDEAD_BEEF_DEAD_BEEF, 0xCAFE_BABE_CAFE_BABE],
    };
    let mut v11_state = ptr::null_mut();
    #[allow(unsafe_code)]
    let v11_init_st = unsafe {
        desc.init.unwrap()(
            (&raw const v11_host).cast::<AdsHostApiV1>(),
            ptr::null(),
            0,
            &raw mut v11_state,
        )
    };
    assert_eq!(v11_init_st, ADS_OK);
    assert!(host.logs().iter().any(|(_, m)| m == "module_dir=<none>"));

    let mut v11_rec = SinkRecorder::default();
    let v11_sink = ExtractorSinkV11Prefix {
        struct_size: ADS_EXTRACTOR_SINK_MIN_V1_1_STRUCT_SIZE,
        reserved: 0,
        sink_ctx: (&raw mut v11_rec).cast::<c_void>(),
        emit_chunk: Some(mock_emit_chunk),
        push_locator: Some(mock_push_locator),
        pop_locator: Some(mock_pop_locator),
        open_child_stream: Some(mock_open_child_stream),
        emit_record_batch: Some(mock_emit_record_batch),
        escalate: Some(mock_escalate),
        check_cancelled: Some(mock_check_cancelled),
    };
    let ctx = AdsExtractContextV1_2 {
        struct_size: ADS_EXTRACT_CONTEXT_V1_2_STRUCT_SIZE,
        read_plan_kind: ADS_READ_PLAN_FULL,
        fast_scan_seed: 0,
        fast_scan_num_windows: 0,
        fast_scan_window_size: 0,
        max_depth: 8,
        current_depth: 0,
        max_entries: 1000,
        max_expanded_bytes: 1024 * 1024,
        min_ratio_check_bytes: 1024,
        max_expansion_ratio: 100,
        max_cpu_threads: 1,
        flags: 0,
        file_name_utf8: ptr::null(),
        file_name_len: 0,
        extension_utf8: ptr::null(),
        extension_len: 0,
        mime_hint_utf8: ptr::null(),
        mime_hint_len: 0,
    };
    let mut outcome = AdsExtractOutcomeV1_2 {
        struct_size: ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE,
        kind: 0,
        estimated: 0,
        reserved: [0; 3],
        skip_reason_code: 0,
        escalate_reason_code: 0,
        reserved2: 0,
        encoding_utf8: ptr::null(),
        encoding_len: 0,
        detected_format_utf8: ptr::null(),
        detected_format_len: 0,
        detail_utf8: ptr::null(),
        detail_len: 0,
    };
    #[allow(unsafe_code)]
    let ext_v2_st = unsafe {
        ops.extract_stream_v2.unwrap()(
            v11_state,
            (&raw const v11_host).cast::<AdsHostApiV1>(),
            &raw const source,
            &raw const ctx,
            (&raw const v11_sink).cast::<AdsExtractorSinkV1>(),
            &raw mut outcome,
        )
    };
    assert_eq!(ext_v2_st, ADS_OK);
    assert_eq!(outcome.kind, ADS_EXTRACT_OUTCOME_COMPLETED);
    assert_eq!(v11_rec.chunks, vec!["hello"]);
    assert_eq!(v11_rec.child_data, b"body");
    assert_eq!(
        v11_rec.records,
        vec![(String::from("email"), String::from("a@b.c"))]
    );

    #[allow(unsafe_code)]
    unsafe {
        desc.shutdown.unwrap()(v11_state);
        desc.shutdown.unwrap()(state);
    }
}

struct SampleV12Exporter;

struct SampleV12ExportSession {
    module_dir: Option<String>,
    aborted: bool,
}

impl NativePlugin for SampleV12Exporter {
    fn init(_host: &HostContext<'_>, _cfg_json: &[u8]) -> SdkResult<Self> {
        Ok(Self)
    }
}

impl ExporterPlugin for SampleV12Exporter {
    type ExportSession = SampleV12ExportSession;
    const FORMAT_ID: &'static CStr = c"parquet";

    fn begin_export(
        &self,
        _meta_json: &[u8],
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<Self::ExportSession> {
        sink.write_all(b"BEGIN;")?;
        Ok(SampleV12ExportSession {
            module_dir: None,
            aborted: false,
        })
    }

    fn begin_export_v2(
        &self,
        host: &HostContext<'_>,
        _meta_json: &[u8],
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<Self::ExportSession> {
        let dir = host.module_dir().map(str::to_owned);
        sink.write_all(format!("BEGINV2:{};", dir.as_deref().unwrap_or("none")).as_bytes())?;
        Ok(SampleV12ExportSession {
            module_dir: dir,
            aborted: false,
        })
    }

    fn write_object(
        &self,
        _session: &mut Self::ExportSession,
        _object: &ExportObject<'_>,
        _sink: &mut ExportSink<'_>,
    ) -> SdkResult<()> {
        Ok(())
    }

    fn write_object_v2(
        &self,
        _session: &mut Self::ExportSession,
        object: &ExportObjectV2<'_>,
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<()> {
        if sink.is_cancelled() {
            return Err(SdkError::io("cancelled"));
        }
        sink.write_all(
            format!(
                "OBJV2:{:?}:{};",
                object.status,
                object.error_message.unwrap_or("")
            )
            .as_bytes(),
        )
    }

    fn write_finding(
        &self,
        _session: &mut Self::ExportSession,
        _finding: &ExportFinding<'_>,
        _sink: &mut ExportSink<'_>,
    ) -> SdkResult<()> {
        Ok(())
    }

    fn write_finding_v2(
        &self,
        _session: &mut Self::ExportSession,
        finding: &ExportFindingV2<'_>,
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<()> {
        sink.write_all(format!("FINDV2:{};", finding.value_hmac.unwrap_or("no_hmac")).as_bytes())
    }

    fn write_distinct(
        &self,
        _session: &mut Self::ExportSession,
        _distinct: &ExportDistinct<'_>,
        _sink: &mut ExportSink<'_>,
    ) -> SdkResult<()> {
        Ok(())
    }

    fn write_distinct_v2(
        &self,
        _session: &mut Self::ExportSession,
        distinct: &ExportDistinctV2<'_>,
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<()> {
        sink.write_all(format!("DISTV2:{};", distinct.value_hmac.unwrap_or("no_hmac")).as_bytes())
    }

    fn finish_export(
        &self,
        _session: Self::ExportSession,
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<()> {
        sink.write_all(b"DONE;")?;
        sink.flush()
    }

    fn abort_export(&self, mut session: Self::ExportSession, sink: &mut ExportSink<'_>) {
        session.aborted = true;
        let _ = session.module_dir.take();
        let _ = sink.write_all(b"ABORT;");
    }
}

export_native_plugin!(
    entry: test_v12_exporter_entry_v1,
    kind: exporter,
    plugin: SampleV12Exporter,
    id: "sdk.sample.v12.exporter",
    version: "1.2.0",
    flags: ADS_ABI_MINOR_V1_2,
);

#[repr(C)]
struct ExportSinkV11Prefix {
    struct_size: u32,
    reserved: u32,
    sink_ctx: *mut c_void,
    write: Option<unsafe extern "C" fn(*mut c_void, *const u8, usize) -> i32>,
    flush: Option<unsafe extern "C" fn(*mut c_void) -> i32>,
}

#[test]
#[allow(clippy::too_many_lines)]
fn v12_exporter_supports_v2_ops_check_cancelled_value_hmac_and_abort() {
    #[allow(unsafe_code)]
    unsafe extern "C" fn sink_write_with_cancel(
        ctx: *mut c_void,
        ptr: *const u8,
        len: usize,
    ) -> i32 {
        let pair = unsafe { &mut *(ctx.cast::<(&mut ExportSinkBuf, &AtomicBool)>()) };
        let data = unsafe { slice::from_raw_parts(ptr, len) };
        pair.0.bytes.extend_from_slice(data);
        ADS_OK
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn sink_flush_with_cancel(ctx: *mut c_void) -> i32 {
        let pair = unsafe { &mut *(ctx.cast::<(&mut ExportSinkBuf, &AtomicBool)>()) };
        pair.0.flushed = true;
        ADS_OK
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn sink_check_cancel_pair(ctx: *mut c_void) -> u8 {
        let pair = unsafe { &*(ctx.cast::<(&mut ExportSinkBuf, &AtomicBool)>()) };
        u8::from(pair.1.load(Ordering::Relaxed))
    }

    let governor = governor_with_1mib_compute_scratch();
    let host = AdsHostApi::for_kind(Arc::clone(&governor), PluginKind::Exporter)
        .with_module_dir("/opt/ads/modules/parquet");
    let host_table = host.v1_table();

    let mut desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let st = unsafe { test_v12_exporter_entry_v1(&raw const host_table, &raw mut desc) };
    assert_eq!(st, ADS_OK);
    #[allow(unsafe_code)]
    let AdsPluginOpsV1::Exporter(ops) =
        (unsafe { validate_plugin_descriptor_v1_2(&desc, PluginKind::Exporter).unwrap() })
    else {
        panic!("expected exporter ops");
    };
    let mut state = ptr::null_mut();
    #[allow(unsafe_code)]
    let init_st =
        unsafe { desc.init.unwrap()(&raw const host_table, ptr::null(), 0, &raw mut state) };
    assert_eq!(init_st, ADS_OK);

    // 1. v1.2 export sink with check_cancelled == false -> writes object/finding/distinct with hmac, then abort_export.
    let mut out_buf = ExportSinkBuf::default();
    let cancelled_flag = AtomicBool::new(false);

    let mut pair = (&mut out_buf, &cancelled_flag);
    let sink_v2 = AdsExportSinkV1 {
        struct_size: ADS_EXPORT_SINK_V1_2_STRUCT_SIZE,
        reserved: 0,
        sink_ctx: (&raw mut pair).cast::<c_void>(),
        write: Some(sink_write_with_cancel),
        flush: Some(sink_flush_with_cancel),
        check_cancelled: Some(sink_check_cancel_pair),
    };
    let mut export_ctx = ptr::null_mut();
    #[allow(unsafe_code)]
    let beg_st = unsafe {
        ops.begin_export_v2.unwrap()(
            state,
            &raw const host_table,
            b"{}".as_ptr(),
            2,
            &raw const sink_v2,
            &raw mut export_ctx,
        )
    };
    assert_eq!(beg_st, ADS_OK);

    let uri = b"file:///a";
    let err_msg = b"io boom";
    let obj_v2 = AdsExportObjectV1_2 {
        struct_size: ADS_EXPORT_OBJECT_V1_2_STRUCT_SIZE,
        status: ADS_EXPORT_OBJECT_STATUS_ERRORED,
        object_id: 1,
        source_uri_utf8: uri.as_ptr().cast(),
        source_uri_len: uri.len(),
        format_utf8: ptr::null(),
        format_len: 0,
        total_bytes: 100,
        finding_count: 0,
        scanned_bytes: 50,
        distinct_value_count: 0,
        skip_reason_utf8: ptr::null(),
        skip_reason_len: 0,
        error_message_utf8: err_msg.as_ptr().cast(),
        error_message_len: err_msg.len(),
    };
    #[allow(unsafe_code)]
    let obj_st = unsafe { ops.write_object_v2.unwrap()(state, export_ctx, &raw const obj_v2) };
    assert_eq!(obj_st, ADS_OK);

    let (key, name, cat, masked, loc, hmac) = (b"k", b"n", b"c", b"m", b"l", b"deadbeef");
    let find_v2 = AdsExportFindingV1_2 {
        struct_size: ADS_EXPORT_FINDING_V1_2_STRUCT_SIZE,
        severity: Severity::High.as_u16(),
        confidence_bp: 9000,
        object_id: 1,
        source_uri_utf8: uri.as_ptr().cast(),
        source_uri_len: uri.len(),
        format_utf8: ptr::null(),
        format_len: 0,
        detector_key_utf8: key.as_ptr().cast(),
        detector_key_len: key.len(),
        detector_name_utf8: name.as_ptr().cast(),
        detector_name_len: name.len(),
        category_utf8: cat.as_ptr().cast(),
        category_len: cat.len(),
        jurisdiction_utf8: ptr::null(),
        jurisdiction_len: 0,
        masked_preview_utf8: masked.as_ptr().cast(),
        masked_preview_len: masked.len(),
        locator_utf8: loc.as_ptr().cast(),
        locator_len: loc.len(),
        sanitized_context_utf8: ptr::null(),
        sanitized_context_len: 0,
        raw_value_utf8: ptr::null(),
        raw_value_len: 0,
        reveal_status: 0,
        reserved: 0,
        value_hmac_utf8: hmac.as_ptr().cast(),
        value_hmac_len: hmac.len(),
    };
    #[allow(unsafe_code)]
    let f_st = unsafe { ops.write_finding_v2.unwrap()(state, export_ctx, &raw const find_v2) };
    assert_eq!(f_st, ADS_OK);

    let dist_v2 = AdsExportDistinctV1_2 {
        struct_size: ADS_EXPORT_DISTINCT_V1_2_STRUCT_SIZE,
        severity: Severity::High.as_u16(),
        reserved: 0,
        total_count: 1,
        affected_object_count: 1,
        detector_key_utf8: key.as_ptr().cast(),
        detector_key_len: key.len(),
        detector_name_utf8: name.as_ptr().cast(),
        detector_name_len: name.len(),
        category_utf8: cat.as_ptr().cast(),
        category_len: cat.len(),
        masked_preview_utf8: masked.as_ptr().cast(),
        masked_preview_len: masked.len(),
        raw_value_utf8: ptr::null(),
        raw_value_len: 0,
        reveal_status: 0,
        reserved2: 0,
        value_hmac_utf8: hmac.as_ptr().cast(),
        value_hmac_len: hmac.len(),
    };
    #[allow(unsafe_code)]
    let d_st = unsafe { ops.write_distinct_v2.unwrap()(state, export_ctx, &raw const dist_v2) };
    assert_eq!(d_st, ADS_OK);

    // Trigger cancellation -> write_object_v2 returns error, abort_export cleans up session.
    cancelled_flag.store(true, Ordering::Relaxed);
    #[allow(unsafe_code)]
    let cancel_st = unsafe { ops.write_object_v2.unwrap()(state, export_ctx, &raw const obj_v2) };
    assert_eq!(cancel_st, ADS_ERR_IO);
    #[allow(unsafe_code)]
    unsafe {
        ops.abort_export.unwrap()(state, export_ctx);
    }

    assert_eq!(
        String::from_utf8(out_buf.bytes).unwrap(),
        "BEGINV2:/opt/ads/modules/parquet;OBJV2:Errored:io boom;FINDV2:deadbeef;DISTV2:deadbeef;ABORT;"
    );

    // 2. v1.1-sized export sink (no check_cancelled) is also accepted!
    let mut v11_out = ExportSinkBuf::default();
    let v11_sink = ExportSinkV11Prefix {
        struct_size: ADS_EXPORT_SINK_MIN_V1_1_STRUCT_SIZE,
        reserved: 0,
        sink_ctx: (&raw mut v11_out).cast::<c_void>(),
        write: Some(mock_sink_write),
        flush: Some(mock_sink_flush),
    };
    let mut v11_ctx = ptr::null_mut();
    #[allow(unsafe_code)]
    let v11_beg = unsafe {
        ops.begin_export_v2.unwrap()(
            state,
            ptr::null(),
            b"{}".as_ptr(),
            2,
            (&raw const v11_sink).cast::<AdsExportSinkV1>(),
            &raw mut v11_ctx,
        )
    };
    assert_eq!(v11_beg, ADS_OK);
    #[allow(unsafe_code)]
    let v11_obj_st = unsafe { ops.write_object_v2.unwrap()(state, v11_ctx, &raw const obj_v2) };
    assert_eq!(v11_obj_st, ADS_OK);
    #[allow(unsafe_code)]
    let v11_fin = unsafe { ops.finish_export.unwrap()(state, v11_ctx) };
    assert_eq!(v11_fin, ADS_OK);
    assert_eq!(
        String::from_utf8(v11_out.bytes).unwrap(),
        "BEGINV2:none;OBJV2:Errored:io boom;DONE;"
    );

    #[allow(unsafe_code)]
    unsafe {
        desc.shutdown.unwrap()(state);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn v12_extractor_rejects_unknown_read_plan_kind() {
    let governor = governor_with_1mib_compute_scratch();
    let host = AdsHostApi::for_kind(Arc::clone(&governor), PluginKind::Extractor)
        .with_module_dir("/opt/ads/modules/sqlite");
    let host_table = host.v1_table();

    let mut desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let st = unsafe { test_v12_extractor_entry_v1(&raw const host_table, &raw mut desc) };
    assert_eq!(st, ADS_OK);
    #[allow(unsafe_code)]
    let AdsPluginOpsV1::Extractor(ops) =
        (unsafe { validate_plugin_descriptor_v1_2(&desc, PluginKind::Extractor) }).unwrap()
    else {
        panic!("expected extractor ops");
    };

    let mut state = ptr::null_mut();
    #[allow(unsafe_code)]
    let init_st =
        unsafe { desc.init.unwrap()(&raw const host_table, ptr::null(), 0, &raw mut state) };
    assert_eq!(init_st, ADS_OK);

    let mut read_pos = 0usize;
    let source = AdsExtractorSourceV1 {
        struct_size: u32::try_from(size_of::<AdsExtractorSourceV1>()).unwrap(),
        has_total_len: 1,
        is_random_access: 1,
        reserved: [0; 2],
        source_ctx: (&raw mut read_pos).cast::<c_void>(),
        total_len: 8,
        read: Some(mock_read),
        read_at: Some(mock_read_at),
    };
    let mut rec = SinkRecorder::default();
    let sink = AdsExtractorSinkV1 {
        struct_size: ADS_EXTRACTOR_SINK_MIN_V1_1_STRUCT_SIZE,
        reserved: 0,
        sink_ctx: (&raw mut rec).cast::<c_void>(),
        emit_chunk: Some(mock_emit_chunk),
        push_locator: Some(mock_push_locator),
        pop_locator: Some(mock_pop_locator),
        open_child_stream: Some(mock_open_child_stream),
        emit_record_batch: Some(mock_emit_record_batch),
        escalate: Some(mock_escalate),
        check_cancelled: Some(mock_check_cancelled),
        emit_chunk_v2: None,
        push_locator_v2: None,
        open_child_stream_v2: None,
        emit_record_batch_v2: None,
        emit_progress: None,
        skip: None,
    };
    let bad_ctx = AdsExtractContextV1_2 {
        struct_size: ADS_EXTRACT_CONTEXT_V1_2_STRUCT_SIZE,
        read_plan_kind: 99,
        fast_scan_seed: 0,
        fast_scan_num_windows: 0,
        fast_scan_window_size: 0,
        max_depth: 8,
        current_depth: 0,
        max_entries: 1000,
        max_expanded_bytes: 1024,
        min_ratio_check_bytes: 512,
        max_expansion_ratio: 100,
        max_cpu_threads: 1,
        flags: 0,
        file_name_utf8: ptr::null(),
        file_name_len: 0,
        extension_utf8: ptr::null(),
        extension_len: 0,
        mime_hint_utf8: ptr::null(),
        mime_hint_len: 0,
    };
    let mut outcome = AdsExtractOutcomeV1_2 {
        struct_size: ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE,
        kind: 0,
        estimated: 0,
        reserved: [0; 3],
        skip_reason_code: 0,
        escalate_reason_code: 0,
        reserved2: 0,
        encoding_utf8: ptr::null(),
        encoding_len: 0,
        detected_format_utf8: ptr::null(),
        detected_format_len: 0,
        detail_utf8: ptr::null(),
        detail_len: 0,
    };
    #[allow(unsafe_code)]
    let bad_st = unsafe {
        ops.extract_stream_v2.unwrap()(
            state,
            ptr::null(),
            &raw const source,
            &raw const bad_ctx,
            &raw const sink,
            &raw mut outcome,
        )
    };
    assert_eq!(bad_st, ADS_ERR_INVALID_ARGUMENT);

    #[allow(unsafe_code)]
    unsafe {
        desc.shutdown.unwrap()(state);
    }
}

struct ConfigurableCapsExtractor {
    format_name: String,
    supported_formats: Vec<String>,
}

impl NativePlugin for ConfigurableCapsExtractor {
    fn init(_host: &HostContext<'_>, cfg_json: &[u8]) -> SdkResult<Self> {
        let format_name = std::str::from_utf8(cfg_json)
            .unwrap_or("default")
            .to_owned();
        let supported_formats = vec![format_name.clone(), format!("{format_name}-alt")];
        Ok(Self {
            format_name,
            supported_formats,
        })
    }
}

impl ExtractorPlugin for ConfigurableCapsExtractor {
    fn probe(&self, _info: &ProbeInfo<'_>) -> SdkResult<ExtractorTierScore> {
        Ok(ExtractorTierScore::unsupported())
    }

    fn extract_stream(
        &self,
        _host: &HostContext<'_>,
        _source: &mut ExtractorSource<'_>,
        _sink: &mut ExtractorSink<'_>,
    ) -> SdkResult<()> {
        Ok(())
    }

    fn capabilities(&self) -> Option<ExtractorCapabilities> {
        Some(ExtractorCapabilities {
            format_name: self.format_name.clone(),
            supported_formats: self.supported_formats.clone(),
            is_container: false,
            supports_fast_scan: true,
            supports_structured_records: false,
            supports_random_access_striping: false,
            requires_random_access: false,
            supports_reveal_resolve: false,
        })
    }
}

export_native_plugin!(
    entry: test_v12_caps_extractor_entry_v1,
    kind: extractor,
    plugin: ConfigurableCapsExtractor,
    id: "sdk.sample.v12.caps_extractor",
    version: "1.2.0",
    flags: ADS_ABI_MINOR_V1_2,
);

#[test]
fn v12_extractor_get_capabilities_pointers_survive_second_instance_on_same_thread() {
    let governor = governor_with_1mib_compute_scratch();
    let host = AdsHostApi::for_kind(governor, PluginKind::Extractor);
    let host_table = host.v1_table();

    let mut desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let st = unsafe { test_v12_caps_extractor_entry_v1(&raw const host_table, &raw mut desc) };
    assert_eq!(st, ADS_OK);
    #[allow(unsafe_code)]
    let AdsPluginOpsV1::Extractor(ops) =
        (unsafe { validate_plugin_descriptor_v1_2(&desc, PluginKind::Extractor) }).unwrap()
    else {
        panic!("expected extractor ops");
    };

    let cfg_a = b"alpha_format_name_long_buffer";
    let cfg_b = b"beta_format_name_different_length_buffer";
    let mut state_a = ptr::null_mut();
    let mut state_b = ptr::null_mut();
    #[allow(unsafe_code)]
    unsafe {
        assert_eq!(
            desc.init.unwrap()(
                &raw const host_table,
                cfg_a.as_ptr(),
                cfg_a.len(),
                &raw mut state_a
            ),
            ADS_OK
        );
        assert_eq!(
            desc.init.unwrap()(
                &raw const host_table,
                cfg_b.as_ptr(),
                cfg_b.len(),
                &raw mut state_b
            ),
            ADS_OK
        );
    }

    let empty_caps = || AdsExtractorCapabilitiesV1_2 {
        struct_size: ADS_EXTRACTOR_CAPABILITIES_V1_2_STRUCT_SIZE,
        is_container: 0,
        supports_fast_scan: 0,
        supports_structured_records: 0,
        supports_random_access_striping: 0,
        requires_random_access: 0,
        supports_reveal_resolve: 0,
        reserved: [0; 6],
        format_name_utf8: ptr::null(),
        format_name_len: 0,
        supported_formats_utf8: ptr::null(),
        supported_formats_len: 0,
    };

    let mut caps_a = empty_caps();
    let mut caps_b = empty_caps();
    #[allow(unsafe_code)]
    unsafe {
        assert_eq!(
            ops.get_capabilities.unwrap()(state_a, &raw mut caps_a),
            ADS_OK
        );
        assert_eq!(
            ops.get_capabilities.unwrap()(state_b, &raw mut caps_b),
            ADS_OK
        );
    }

    // Both `caps_a` and `caps_b` pointers must remain valid and point to their own instance strings.
    #[allow(unsafe_code)]
    let (fmt_a, supp_a, fmt_b, supp_b) = unsafe {
        (
            slice_to_str(caps_a.format_name_utf8, caps_a.format_name_len),
            slice_to_str(caps_a.supported_formats_utf8, caps_a.supported_formats_len),
            slice_to_str(caps_b.format_name_utf8, caps_b.format_name_len),
            slice_to_str(caps_b.supported_formats_utf8, caps_b.supported_formats_len),
        )
    };
    assert_eq!(fmt_a, "alpha_format_name_long_buffer");
    assert_eq!(
        supp_a,
        "alpha_format_name_long_buffer;alpha_format_name_long_buffer-alt"
    );
    assert_eq!(fmt_b, "beta_format_name_different_length_buffer");
    assert_eq!(
        supp_b,
        "beta_format_name_different_length_buffer;beta_format_name_different_length_buffer-alt"
    );

    #[allow(unsafe_code)]
    unsafe {
        desc.shutdown.unwrap()(state_b);
        desc.shutdown.unwrap()(state_a);
    }
}

struct FullV12CallbacksExtractor;

impl NativePlugin for FullV12CallbacksExtractor {
    fn init(_host: &HostContext<'_>, _cfg_json: &[u8]) -> SdkResult<Self> {
        Ok(Self)
    }
}

impl ExtractorPlugin for FullV12CallbacksExtractor {
    fn probe(&self, _info: &ProbeInfo<'_>) -> SdkResult<ExtractorTierScore> {
        Ok(ExtractorTierScore::supported(ProbeMatch::Magic, 100))
    }

    fn extract_stream(
        &self,
        _host: &HostContext<'_>,
        _source: &mut ExtractorSource<'_>,
        _sink: &mut ExtractorSink<'_>,
    ) -> SdkResult<()> {
        Ok(())
    }

    fn extract_stream_v2(
        &self,
        _host: &HostContext<'_>,
        _source: &mut ExtractorSource<'_>,
        _ctx: &ExtractContext<'_>,
        sink: &mut ExtractorSink<'_>,
    ) -> SdkResult<ExtractOutcome> {
        let identity_map = OffsetMap::Identity {
            raw_start: 100,
            len: 5,
        };
        sink.emit_chunk_v2("ascii", Some(100), Some("UTF-8"), Some(&identity_map))?;

        let runs_map = OffsetMap::Runs {
            raw_start: 200,
            raw_end: 212,
            utf8_len: 12,
            runs: vec![OffsetRun {
                utf8_start: 0,
                utf8_end: 12,
                raw_start: 200,
                raw_unit_len: 2,
                utf8_unit_len: 2,
            }],
        };
        sink.emit_chunk_v2("юникод", Some(200), Some("UTF-16LE"), Some(&runs_map))?;

        let db_seg = LocatorSegment::DbRecord {
            schema: Some("analytics"),
            table: "events",
            row_locator: "5000000001",
            column: "payload",
            byte_range: Some((10, 42)),
        };
        sink.push_locator_v2(db_seg)?;

        let mut child = sink.open_child_stream_v2(
            "nested/doc.pdf",
            Some(7),
            Some(LocatorSegment::ArchiveEntry {
                path: "nested/doc.pdf",
            }),
            Some("application/pdf"),
        )?;
        child.write(b"pdfdata")?;
        child.finish()?;

        let rec_segs = [db_seg];
        let fields = [
            RecordFieldV2 {
                name: "payload",
                value: "secret",
                locator_segments: &rec_segs,
                offset_map: Some(&runs_map),
            },
            RecordFieldV2 {
                name: "plain",
                value: "ok",
                locator_segments: &[],
                offset_map: None,
            },
        ];
        sink.emit_record_batch_v2(&fields)?;
        sink.emit_progress(1024, Some("rows"), 50, Some(100))?;
        sink.skip(3)?;
        sink.pop_locator();

        Ok(ExtractOutcome::Completed {
            estimated: false,
            encoding: Some("UTF-8".to_owned()),
            detected_format: Some("full-v12".to_owned()),
        })
    }
}

export_native_plugin!(
    entry: test_full_v12_callbacks_extractor_entry_v1,
    kind: extractor,
    plugin: FullV12CallbacksExtractor,
    id: "sdk.sample.v12.full_callbacks",
    version: "1.2.0",
    flags: ADS_ABI_MINOR_V1_2,
);

type RecordedOffsetMapSummary = (u32, u64, u64, u64, usize);
type RecordedChunkV2 = (
    String,
    Option<u64>,
    Option<String>,
    Option<RecordedOffsetMapSummary>,
);
type RecordedChildOpenV2 = (
    String,
    Option<u64>,
    Option<ads_types::LocatorSegment>,
    Option<String>,
);
type RecordedOffsetRun = (u64, u64, u64, u8, u8);
type RecordedOffsetMapDetail = (u32, u64, u64, u64, Vec<RecordedOffsetRun>);
type RecordedFieldV2 = (
    String,
    String,
    Vec<ads_types::LocatorSegment>,
    Option<RecordedOffsetMapDetail>,
);

#[derive(Default)]
struct V12SinkRecorder {
    v11_fallback_calls: usize,
    chunks_v2: Vec<RecordedChunkV2>,
    pushed_locators_v2: Vec<ads_types::LocatorSegment>,
    pop_count: usize,
    child_opens_v2: Vec<RecordedChildOpenV2>,
    child_data: Vec<u8>,
    child_finished: bool,
    records_v2: Vec<RecordedFieldV2>,
    progress_events: Vec<(u64, Option<String>, u64, Option<u64>)>,
    skip_reasons: Vec<u32>,
}

#[test]
#[allow(clippy::too_many_lines)]
fn v12_extractor_sink_dispatches_all_six_v12_callbacks_without_v11_fallback() {
    #[allow(unsafe_code)]
    unsafe extern "C" fn fail_v11_emit_chunk(
        ctx: *mut c_void,
        _: *const u8,
        _: usize,
        _: u64,
        _: u8,
        _: *const c_char,
        _: usize,
    ) -> i32 {
        unsafe { &mut *(ctx.cast::<V12SinkRecorder>()) }.v11_fallback_calls += 1;
        ADS_OK
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn fail_v11_push_locator(
        ctx: *mut c_void,
        _: *const AdsLocatorSegmentV1,
    ) -> i32 {
        unsafe { &mut *(ctx.cast::<V12SinkRecorder>()) }.v11_fallback_calls += 1;
        ADS_OK
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn v12_pop_locator(ctx: *mut c_void) {
        unsafe { &mut *(ctx.cast::<V12SinkRecorder>()) }.pop_count += 1;
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn fail_v11_open_child(
        ctx: *mut c_void,
        _: *const c_char,
        _: usize,
        _: u64,
        _: u8,
        _: *const AdsLocatorSegmentV1,
        _: *mut ads_plugin::native_abi::AdsChildStreamV1,
    ) -> i32 {
        unsafe { &mut *(ctx.cast::<V12SinkRecorder>()) }.v11_fallback_calls += 1;
        ADS_ERR_INVALID_ARGUMENT
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn fail_v11_emit_record_batch(
        ctx: *mut c_void,
        _: *const AdsRecordFieldV1,
        _: usize,
    ) -> i32 {
        unsafe { &mut *(ctx.cast::<V12SinkRecorder>()) }.v11_fallback_calls += 1;
        ADS_OK
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn v12_child_write(ctx: *mut c_void, ptr: *const u8, len: usize) -> i32 {
        let rec = unsafe { &mut *(ctx.cast::<V12SinkRecorder>()) };
        let data = unsafe { slice::from_raw_parts(ptr, len) };
        rec.child_data.extend_from_slice(data);
        ADS_OK
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn v12_child_finish(ctx: *mut c_void) -> i32 {
        let rec = unsafe { &mut *(ctx.cast::<V12SinkRecorder>()) };
        rec.child_finished = true;
        ADS_OK
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn v12_child_abort(_ctx: *mut c_void) {}
    #[allow(unsafe_code)]
    unsafe extern "C" fn mock_emit_chunk_v2(
        ctx: *mut c_void,
        utf8_ptr: *const u8,
        utf8_len: usize,
        base_offset: u64,
        has_base_offset: u8,
        encoding_utf8: *const c_char,
        encoding_len: usize,
        offset_map: *const AdsOffsetMapV1_2,
    ) -> i32 {
        let rec = unsafe { &mut *(ctx.cast::<V12SinkRecorder>()) };
        let text = unsafe { slice_to_str(utf8_ptr.cast::<c_char>(), utf8_len) }.to_owned();
        let base = (has_base_offset != 0).then_some(base_offset);
        let enc = (!encoding_utf8.is_null())
            .then(|| unsafe { slice_to_str(encoding_utf8, encoding_len) }.to_owned());
        let map_summary = (!offset_map.is_null()).then(|| {
            let m = unsafe { &*offset_map };
            assert_eq!(m.struct_size, ADS_OFFSET_MAP_V1_2_STRUCT_SIZE);
            (m.kind, m.raw_start, m.raw_end, m.utf8_len, m.entry_count)
        });
        rec.chunks_v2.push((text, base, enc, map_summary));
        ADS_OK
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn mock_push_locator_v2(
        ctx: *mut c_void,
        seg: *const AdsLocatorSegmentV1_2,
    ) -> i32 {
        let rec = unsafe { &mut *(ctx.cast::<V12SinkRecorder>()) };
        let decoded = unsafe { decode_locator_segment_v1_2(&*seg) }.expect("valid v1.2 locator");
        rec.pushed_locators_v2.push(decoded);
        ADS_OK
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn mock_open_child_stream_v2(
        ctx: *mut c_void,
        entry_path_utf8: *const c_char,
        entry_path_len: usize,
        known_len: u64,
        has_known_len: u8,
        locator: *const AdsLocatorSegmentV1_2,
        mime_hint_utf8: *const c_char,
        mime_hint_len: usize,
        out_child: *mut ads_plugin::native_abi::AdsChildStreamV1,
    ) -> i32 {
        let rec = unsafe { &mut *(ctx.cast::<V12SinkRecorder>()) };
        let path = unsafe { slice_to_str(entry_path_utf8, entry_path_len) }.to_owned();
        let klen = (has_known_len != 0).then_some(known_len);
        let loc = (!locator.is_null())
            .then(|| unsafe { decode_locator_segment_v1_2(&*locator) }.expect("valid child loc"));
        let mime = (!mime_hint_utf8.is_null())
            .then(|| unsafe { slice_to_str(mime_hint_utf8, mime_hint_len) }.to_owned());
        rec.child_opens_v2.push((path, klen, loc, mime));
        unsafe {
            *out_child = ads_plugin::native_abi::AdsChildStreamV1 {
                struct_size: u32::try_from(size_of::<ads_plugin::native_abi::AdsChildStreamV1>())
                    .unwrap(),
                reserved: 0,
                child_ctx: ctx,
                write: Some(v12_child_write),
                finish: Some(v12_child_finish),
                abort: Some(v12_child_abort),
            };
        }
        ADS_OK
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn mock_emit_record_batch_v2(
        ctx: *mut c_void,
        fields: *const AdsRecordFieldV1_2,
        field_count: usize,
    ) -> i32 {
        let rec = unsafe { &mut *(ctx.cast::<V12SinkRecorder>()) };
        let raw_fields = unsafe { slice::from_raw_parts(fields, field_count) };
        for f in raw_fields {
            assert_eq!(f.struct_size, ADS_RECORD_FIELD_V1_2_STRUCT_SIZE);
            let name = unsafe { slice_to_str(f.name_utf8, f.name_len) }.to_owned();
            let value = unsafe { slice_to_str(f.value_utf8, f.value_len) }.to_owned();
            let mut segs = Vec::new();
            if f.locator_segment_count > 0 {
                let raw_segs =
                    unsafe { slice::from_raw_parts(f.locator_segments, f.locator_segment_count) };
                for s in raw_segs {
                    segs.push(unsafe { decode_locator_segment_v1_2(s) }.expect("valid field loc"));
                }
            }
            let map = (!f.offset_map.is_null()).then(|| {
                let m = unsafe { &*f.offset_map };
                assert_eq!(m.struct_size, ADS_OFFSET_MAP_V1_2_STRUCT_SIZE);
                let entries = if m.entry_count == 0 {
                    Vec::new()
                } else {
                    unsafe { slice::from_raw_parts(m.entries, m.entry_count) }
                        .iter()
                        .map(|e| {
                            (
                                e.utf8_start,
                                e.utf8_end,
                                e.raw_start,
                                e.raw_unit_len,
                                e.utf8_unit_len,
                            )
                        })
                        .collect()
                };
                (m.kind, m.raw_start, m.raw_end, m.utf8_len, entries)
            });
            rec.records_v2.push((name, value, segs, map));
        }
        ADS_OK
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn mock_emit_progress(
        ctx: *mut c_void,
        scanned_bytes_delta: u64,
        structural_unit_utf8: *const c_char,
        structural_unit_len: usize,
        current: u64,
        has_total: u8,
        total: u64,
    ) -> i32 {
        let rec = unsafe { &mut *(ctx.cast::<V12SinkRecorder>()) };
        let unit = (!structural_unit_utf8.is_null())
            .then(|| unsafe { slice_to_str(structural_unit_utf8, structural_unit_len) }.to_owned());
        let total_opt = (has_total != 0).then_some(total);
        rec.progress_events
            .push((scanned_bytes_delta, unit, current, total_opt));
        ADS_OK
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn mock_skip(ctx: *mut c_void, reason_code: u32) -> i32 {
        let rec = unsafe { &mut *(ctx.cast::<V12SinkRecorder>()) };
        rec.skip_reasons.push(reason_code);
        ADS_OK
    }

    let governor = governor_with_1mib_compute_scratch();
    let host = AdsHostApi::for_kind(governor, PluginKind::Extractor);
    let host_table = host.v1_table();

    let mut desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let entry_st =
        unsafe { test_full_v12_callbacks_extractor_entry_v1(&raw const host_table, &raw mut desc) };
    assert_eq!(entry_st, ADS_OK);
    #[allow(unsafe_code)]
    let AdsPluginOpsV1::Extractor(ops) =
        (unsafe { validate_plugin_descriptor_v1_2(&desc, PluginKind::Extractor) }).unwrap()
    else {
        panic!("expected extractor ops");
    };

    let mut state = ptr::null_mut();
    #[allow(unsafe_code)]
    let init_st =
        unsafe { desc.init.unwrap()(&raw const host_table, ptr::null(), 0, &raw mut state) };
    assert_eq!(init_st, ADS_OK);

    let mut read_pos = 0usize;
    let source = AdsExtractorSourceV1 {
        struct_size: u32::try_from(size_of::<AdsExtractorSourceV1>()).unwrap(),
        has_total_len: 1,
        is_random_access: 1,
        reserved: [0; 2],
        source_ctx: (&raw mut read_pos).cast::<c_void>(),
        total_len: 8,
        read: Some(mock_read),
        read_at: Some(mock_read_at),
    };
    let mut rec = V12SinkRecorder::default();
    let sink_v2 = AdsExtractorSinkV1 {
        struct_size: ADS_EXTRACTOR_SINK_V1_2_STRUCT_SIZE,
        reserved: 0,
        sink_ctx: (&raw mut rec).cast::<c_void>(),
        emit_chunk: Some(fail_v11_emit_chunk),
        push_locator: Some(fail_v11_push_locator),
        pop_locator: Some(v12_pop_locator),
        open_child_stream: Some(fail_v11_open_child),
        emit_record_batch: Some(fail_v11_emit_record_batch),
        escalate: Some(mock_escalate),
        check_cancelled: Some(mock_check_cancelled),
        emit_chunk_v2: Some(mock_emit_chunk_v2),
        push_locator_v2: Some(mock_push_locator_v2),
        open_child_stream_v2: Some(mock_open_child_stream_v2),
        emit_record_batch_v2: Some(mock_emit_record_batch_v2),
        emit_progress: Some(mock_emit_progress),
        skip: Some(mock_skip),
    };
    let ctx = AdsExtractContextV1_2 {
        struct_size: ADS_EXTRACT_CONTEXT_V1_2_STRUCT_SIZE,
        read_plan_kind: ADS_READ_PLAN_FULL,
        fast_scan_seed: 0,
        fast_scan_num_windows: 0,
        fast_scan_window_size: 0,
        max_depth: 8,
        current_depth: 0,
        max_entries: 1000,
        max_expanded_bytes: 1024 * 1024,
        min_ratio_check_bytes: 1024,
        max_expansion_ratio: 100,
        max_cpu_threads: 1,
        flags: 0,
        file_name_utf8: ptr::null(),
        file_name_len: 0,
        extension_utf8: ptr::null(),
        extension_len: 0,
        mime_hint_utf8: ptr::null(),
        mime_hint_len: 0,
    };
    let mut outcome = AdsExtractOutcomeV1_2 {
        struct_size: ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE,
        kind: 0,
        estimated: 0,
        reserved: [0; 3],
        skip_reason_code: 0,
        escalate_reason_code: 0,
        reserved2: 0,
        encoding_utf8: ptr::null(),
        encoding_len: 0,
        detected_format_utf8: ptr::null(),
        detected_format_len: 0,
        detail_utf8: ptr::null(),
        detail_len: 0,
    };

    #[allow(unsafe_code)]
    let status = unsafe {
        ops.extract_stream_v2.unwrap()(
            state,
            &raw const host_table,
            &raw const source,
            &raw const ctx,
            &raw const sink_v2,
            &raw mut outcome,
        )
    };
    assert_eq!(status, ADS_OK);
    assert_eq!(outcome.kind, ADS_EXTRACT_OUTCOME_COMPLETED);
    assert_eq!(
        rec.v11_fallback_calls, 0,
        "v1.2 sink must invoke v1.2 callbacks, never v1.1 fallbacks"
    );

    // 1. emit_chunk_v2 (Identity + Runs)
    assert_eq!(
        rec.chunks_v2,
        vec![
            (
                String::from("ascii"),
                Some(100),
                Some(String::from("UTF-8")),
                Some((ADS_OFFSET_MAP_IDENTITY, 100, 105, 5, 0)),
            ),
            (
                String::from("юникод"),
                Some(200),
                Some(String::from("UTF-16LE")),
                Some((ADS_OFFSET_MAP_RUNS, 200, 212, 12, 1)),
            ),
        ]
    );

    // 2. push_locator_v2 (64-bit DbRecord)
    let expected_db_seg = ads_types::LocatorSegment::DbRecord {
        schema: Some(String::from("analytics")),
        table: String::from("events"),
        row_locator: String::from("5000000001"),
        column: String::from("payload"),
        byte_range: Some((10, 42)),
    };
    assert_eq!(rec.pushed_locators_v2, vec![expected_db_seg.clone()]);
    assert_eq!(rec.pop_count, 1);

    // 3. open_child_stream_v2 (with mime_hint + 64-bit locator)
    assert_eq!(
        rec.child_opens_v2,
        vec![(
            String::from("nested/doc.pdf"),
            Some(7),
            Some(ads_types::LocatorSegment::ArchiveEntry {
                path: String::from("nested/doc.pdf"),
            }),
            Some(String::from("application/pdf")),
        )]
    );
    assert_eq!(rec.child_data, b"pdfdata");
    assert!(rec.child_finished);

    // 4. emit_record_batch_v2 (with non-null OffsetMap::Runs and None)
    assert_eq!(
        rec.records_v2,
        vec![
            (
                String::from("payload"),
                String::from("secret"),
                vec![expected_db_seg],
                Some((ADS_OFFSET_MAP_RUNS, 200, 212, 12, vec![(0, 12, 200, 2, 2)],)),
            ),
            (String::from("plain"), String::from("ok"), vec![], None),
        ]
    );

    // 5. emit_progress
    assert_eq!(
        rec.progress_events,
        vec![(1024, Some(String::from("rows")), 50, Some(100))]
    );

    // 6. skip
    assert_eq!(rec.skip_reasons, vec![3]);

    #[allow(unsafe_code)]
    unsafe {
        desc.shutdown.unwrap()(state);
    }
}

// ---------------------------------------------------------------------------
// Engine ABI v1.3: probe_platform, get_program_info, match_flags, shrink guard
// ---------------------------------------------------------------------------

struct V13EnginePlugin {
    unsupported_platform: bool,
    return_program_info: bool,
}

struct V13EngineProgram;

struct V13EngineScratch {
    last_observed_capacity: usize,
}

impl NativePlugin for V13EnginePlugin {
    fn init(_host: &HostContext<'_>, cfg_json: &[u8]) -> SdkResult<Self> {
        let cfg = std::str::from_utf8(cfg_json).unwrap_or("");
        Ok(Self {
            unsupported_platform: cfg.contains("no_cpu"),
            return_program_info: !cfg.contains("no_info"),
        })
    }
}

impl EnginePlugin for V13EnginePlugin {
    type Program = V13EngineProgram;
    type Scratch = V13EngineScratch;

    fn compile_rules(
        &self,
        _host: &HostContext<'_>,
        _rules_json: &[u8],
    ) -> SdkResult<Self::Program> {
        Ok(V13EngineProgram)
    }

    fn new_scratch(&self, _program: &Self::Program) -> SdkResult<Self::Scratch> {
        Ok(V13EngineScratch {
            last_observed_capacity: 0,
        })
    }

    fn scan_window(
        &self,
        _program: &Self::Program,
        scratch: &mut Self::Scratch,
        data: &[u8],
        out_matches: &mut Vec<EngineMatch>,
    ) -> SdkResult<()> {
        scratch.last_observed_capacity = out_matches.capacity();
        match data {
            b"end_only" => {
                out_matches.push(
                    EngineMatch {
                        rule_index: 7,
                        match_flags: 0,
                        start: 0,
                        end: 8,
                    }
                    .with_end_only(),
                );
                Ok(())
            }
            b"burst_ok" => {
                for i in 0..5000usize {
                    out_matches.push(EngineMatch {
                        rule_index: 0,
                        match_flags: 0,
                        start: i,
                        end: i + 1,
                    });
                }
                Ok(())
            }
            b"burst_err" => {
                for i in 0..5000usize {
                    out_matches.push(EngineMatch {
                        rule_index: 0,
                        match_flags: 0,
                        start: i,
                        end: i + 1,
                    });
                }
                Err(SdkError::io("forced scan failure"))
            }
            b"burst_panic" => {
                for i in 0..5000usize {
                    out_matches.push(EngineMatch {
                        rule_index: 0,
                        match_flags: 0,
                        start: i,
                        end: i + 1,
                    });
                }
                panic!("forced scan panic");
            }
            b"observe_cap" => {
                out_matches.push(EngineMatch {
                    rule_index: u32::try_from(scratch.last_observed_capacity).unwrap_or(u32::MAX),
                    match_flags: 0,
                    start: 0,
                    end: 0,
                });
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn probe_platform(&self) -> SdkResult<()> {
        if self.unsupported_platform {
            Err(SdkError::unsupported("missing SSE4.2"))
        } else {
            Ok(())
        }
    }

    fn program_info(&self, _prog: &Self::Program) -> SdkResult<Option<EngineProgramInfo>> {
        if !self.return_program_info {
            return Ok(None);
        }
        Ok(Some(EngineProgramInfo {
            database_bytes: 16_384,
            scratch_bytes: 4_096,
            rule_statuses: vec![
                EngineRuleStatus::SomLeftmost,
                EngineRuleStatus::EndOnly,
                EngineRuleStatus::Rejected,
                EngineRuleStatus::SomLeftmost,
            ],
        }))
    }
}

export_native_plugin!(
    entry: test_v13_engine_entry_v1,
    kind: engine,
    plugin: V13EnginePlugin,
    id: "sdk.v13.engine",
    version: "1.3.0",
    flags: ADS_ABI_MINOR_V1_3,
);

#[test]
#[allow(clippy::too_many_lines)]
fn engine_v1_3_probe_platform_program_info_match_flags_and_shrink_guard() {
    #[repr(C, align(8))]
    struct GuardedInfo {
        bytes: [u8; 40],
    }

    let m_default = EngineMatch {
        rule_index: 1,
        match_flags: 0,
        start: 2,
        end: 5,
    };
    assert!(!m_default.is_end_only());
    let m_end = m_default.with_end_only();
    assert!(m_end.is_end_only());
    assert_eq!(m_end.match_flags, ADS_ENGINE_MATCH_END_ONLY);

    let governor = governor_with_1mib_compute_scratch();
    let host = AdsHostApi::for_kind(governor, PluginKind::Engine);
    let host_table = host.v1_table();

    let mut desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let st = unsafe { test_v13_engine_entry_v1(&raw const host_table, &raw mut desc) };
    assert_eq!(st, ADS_OK);
    assert_eq!(desc.flags, ADS_ABI_MINOR_V1_3);
    #[allow(unsafe_code)]
    let AdsPluginOpsV1::Engine(ops) =
        (unsafe { validate_plugin_descriptor_v1_3(&desc, PluginKind::Engine).unwrap() })
    else {
        panic!("expected engine ops");
    };
    assert_eq!(ops.struct_size, ADS_ENGINE_OPS_V1_3_STRUCT_SIZE);
    let probe_fn = ops.probe_platform.expect("v1.3 probe_platform");
    let info_fn = ops.get_program_info.expect("v1.3 get_program_info");

    // 1. probe_platform: unsupported returns ADS_ERR_UNSUPPORTED
    let mut unsupported_state = ptr::null_mut();
    let cfg_no_cpu = b"no_cpu";
    #[allow(unsafe_code)]
    let init_st = unsafe {
        desc.init.unwrap()(
            &raw const host_table,
            cfg_no_cpu.as_ptr(),
            cfg_no_cpu.len(),
            &raw mut unsupported_state,
        )
    };
    assert_eq!(init_st, ADS_OK);
    #[allow(unsafe_code)]
    let probe_err = unsafe { probe_fn(unsupported_state) };
    assert_eq!(probe_err, ADS_ERR_UNSUPPORTED);
    #[allow(unsafe_code)]
    unsafe {
        desc.shutdown.unwrap()(unsupported_state);
    }

    // 2. get_program_info: Ok(None) strictly returns ADS_ERR_UNSUPPORTED (never ADS_OK)
    let mut no_info_state = ptr::null_mut();
    let cfg_no_info = b"no_info";
    #[allow(unsafe_code)]
    let init_st = unsafe {
        desc.init.unwrap()(
            &raw const host_table,
            cfg_no_info.as_ptr(),
            cfg_no_info.len(),
            &raw mut no_info_state,
        )
    };
    assert_eq!(init_st, ADS_OK);
    let mut no_info_prog = ptr::null_mut();
    #[allow(unsafe_code)]
    let comp_st = unsafe {
        ops.compile_rules.unwrap()(
            no_info_state,
            &raw const host_table,
            b"{}".as_ptr(),
            2,
            &raw mut no_info_prog,
        )
    };
    assert_eq!(comp_st, ADS_OK);
    let mut info = AdsEngineProgramInfoV1 {
        struct_size: ADS_ENGINE_PROGRAM_INFO_V1_STRUCT_SIZE,
        compiled_rule_count: 0,
        som_rule_count: 0,
        end_only_rule_count: 0,
        rejected_rule_count: 0,
        reserved: 0,
        database_bytes: 0,
        scratch_bytes: 0,
    };
    let mut status_count = 99usize;
    #[allow(unsafe_code)]
    let none_st = unsafe {
        info_fn(
            no_info_state,
            no_info_prog,
            &raw mut info,
            ptr::null_mut(),
            0,
            &raw mut status_count,
        )
    };
    assert_eq!(none_st, ADS_ERR_UNSUPPORTED);
    assert_eq!(status_count, 0);
    #[allow(unsafe_code)]
    unsafe {
        ops.destroy_program.unwrap()(no_info_state, no_info_prog);
        desc.shutdown.unwrap()(no_info_state);
    }

    // 3. Full v1.3 engine: probe_platform Ok, get_program_info Ok/BufferTooSmall/truncated host struct_size
    let mut state = ptr::null_mut();
    #[allow(unsafe_code)]
    let init_st =
        unsafe { desc.init.unwrap()(&raw const host_table, ptr::null(), 0, &raw mut state) };
    assert_eq!(init_st, ADS_OK);
    #[allow(unsafe_code)]
    let probe_ok = unsafe { probe_fn(state) };
    assert_eq!(probe_ok, ADS_OK);

    let mut prog = ptr::null_mut();
    #[allow(unsafe_code)]
    let comp_st = unsafe {
        ops.compile_rules.unwrap()(
            state,
            &raw const host_table,
            b"{}".as_ptr(),
            2,
            &raw mut prog,
        )
    };
    assert_eq!(comp_st, ADS_OK);

    // 3a. Too-small rule_statuses_cap -> ADS_ERR_BUFFER_TOO_SMALL with exact out_rule_status_count
    let mut small_statuses = [0u8; 2];
    let mut out_status_count = 0usize;
    info.struct_size = ADS_ENGINE_PROGRAM_INFO_V1_STRUCT_SIZE;
    #[allow(unsafe_code)]
    let small_info_st = unsafe {
        info_fn(
            state,
            prog,
            &raw mut info,
            small_statuses.as_mut_ptr(),
            small_statuses.len(),
            &raw mut out_status_count,
        )
    };
    assert_eq!(small_info_st, ADS_ERR_BUFFER_TOO_SMALL);
    assert_eq!(out_status_count, 4);
    assert_eq!(info.compiled_rule_count, 3);
    assert_eq!(info.som_rule_count, 2);
    assert_eq!(info.end_only_rule_count, 1);
    assert_eq!(info.rejected_rule_count, 1);
    assert_eq!(info.database_bytes, 16_384);
    assert_eq!(info.scratch_bytes, 4_096);

    // 3b. Full buffer -> ADS_OK with exact statuses
    let mut full_statuses = [0u8; 4];
    info.struct_size = ADS_ENGINE_PROGRAM_INFO_V1_STRUCT_SIZE;
    #[allow(unsafe_code)]
    let ok_info_st = unsafe {
        info_fn(
            state,
            prog,
            &raw mut info,
            full_statuses.as_mut_ptr(),
            full_statuses.len(),
            &raw mut out_status_count,
        )
    };
    assert_eq!(ok_info_st, ADS_OK);
    assert_eq!(out_status_count, 4);
    assert_eq!(
        full_statuses,
        [
            ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST,
            ADS_ENGINE_RULE_STATUS_END_ONLY,
            ADS_ENGINE_RULE_STATUS_REJECTED,
            ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST,
        ]
    );

    // 3c. Smaller host struct_size (16 bytes) -> writes strictly <= 16 bytes without clobbering canary
    let mut guarded = GuardedInfo { bytes: [0xCC; 40] };
    guarded.bytes[..4].copy_from_slice(&16u32.to_ne_bytes());
    #[allow(unsafe_code)]
    let trunc_st = unsafe {
        info_fn(
            state,
            prog,
            (&raw mut guarded).cast::<AdsEngineProgramInfoV1>(),
            full_statuses.as_mut_ptr(),
            full_statuses.len(),
            &raw mut out_status_count,
        )
    };
    assert_eq!(trunc_st, ADS_OK);
    assert_eq!(
        u32::from_ne_bytes(guarded.bytes[0..4].try_into().unwrap()),
        16
    );
    assert_eq!(
        u32::from_ne_bytes(guarded.bytes[4..8].try_into().unwrap()),
        3
    );
    assert_eq!(
        u32::from_ne_bytes(guarded.bytes[8..12].try_into().unwrap()),
        2
    );
    assert_eq!(
        u32::from_ne_bytes(guarded.bytes[12..16].try_into().unwrap()),
        1
    );
    assert!(
        guarded.bytes[16..].iter().all(|&b| b == 0xCC),
        "bytes beyond host struct_size must not be overwritten"
    );

    // 3d. Invalid struct_size (< 4) -> ADS_ERR_INVALID_STRUCT_SIZE
    info.struct_size = 0;
    #[allow(unsafe_code)]
    let bad_sz_st = unsafe {
        info_fn(
            state,
            prog,
            &raw mut info,
            full_statuses.as_mut_ptr(),
            full_statuses.len(),
            &raw mut out_status_count,
        )
    };
    assert_eq!(bad_sz_st, ADS_ERR_INVALID_STRUCT_SIZE);

    // 4. scan_window: match_flags propagation & shrink-to-256 on Ok, Err, BufferTooSmall, Panic
    let mut scratch = ptr::null_mut();
    #[allow(unsafe_code)]
    let scr_st = unsafe { ops.new_scratch.unwrap()(state, prog, &raw mut scratch) };
    assert_eq!(scr_st, ADS_OK);

    let mut out_matches = [AdsEngineMatchV1 {
        rule_index: 0,
        match_flags: 0xFF,
        reserved: [0xAA; 3],
        start: 0,
        end: 0,
    }; 4];
    let mut match_count = 0usize;
    #[allow(unsafe_code)]
    let end_only_st = unsafe {
        ops.scan_window.unwrap()(
            state,
            prog,
            scratch,
            b"end_only".as_ptr(),
            8,
            out_matches.as_mut_ptr(),
            out_matches.len(),
            &raw mut match_count,
        )
    };
    assert_eq!(end_only_st, ADS_OK);
    assert_eq!(match_count, 1);
    assert_eq!(out_matches[0].rule_index, 7);
    assert_eq!(out_matches[0].match_flags, ADS_ENGINE_MATCH_END_ONLY);
    assert_eq!(out_matches[0].reserved, [0; 3]);
    assert_eq!(out_matches[0].end, 8);

    let observe_cap = |scratch: *mut c_void| -> usize {
        let mut obs = [AdsEngineMatchV1 {
            rule_index: 0,
            match_flags: 0,
            reserved: [0; 3],
            start: 0,
            end: 0,
        }; 1];
        let mut cnt = 0usize;
        #[allow(unsafe_code)]
        let s = unsafe {
            ops.scan_window.unwrap()(
                state,
                prog,
                scratch,
                b"observe_cap".as_ptr(),
                11,
                obs.as_mut_ptr(),
                obs.len(),
                &raw mut cnt,
            )
        };
        assert_eq!(s, ADS_OK);
        assert_eq!(cnt, 1);
        obs[0].rule_index as usize
    };

    // 4a. Burst -> ADS_OK path shrinks capacity back down (<= 256)
    let mut big_out = vec![
        AdsEngineMatchV1 {
            rule_index: 0,
            match_flags: 0,
            reserved: [0; 3],
            start: 0,
            end: 0,
        };
        5000
    ];
    #[allow(unsafe_code)]
    let ok_burst = unsafe {
        ops.scan_window.unwrap()(
            state,
            prog,
            scratch,
            b"burst_ok".as_ptr(),
            8,
            big_out.as_mut_ptr(),
            big_out.len(),
            &raw mut match_count,
        )
    };
    assert_eq!(ok_burst, ADS_OK);
    assert_eq!(match_count, 5000);
    assert!(
        observe_cap(scratch) <= 256,
        "Ok path must shrink matches vec to <= 256"
    );

    // 4b. Burst -> ADS_ERR_BUFFER_TOO_SMALL without retry shrinks capacity back down (<= 256)
    #[allow(unsafe_code)]
    let small_burst = unsafe {
        ops.scan_window.unwrap()(
            state,
            prog,
            scratch,
            b"burst_ok".as_ptr(),
            8,
            out_matches.as_mut_ptr(),
            1,
            &raw mut match_count,
        )
    };
    assert_eq!(small_burst, ADS_ERR_BUFFER_TOO_SMALL);
    assert_eq!(match_count, 5000);
    assert!(
        observe_cap(scratch) <= 256,
        "BufferTooSmall path without retry must shrink matches vec to <= 256"
    );

    // 4c. Burst -> Err path shrinks capacity back down (<= 256)
    #[allow(unsafe_code)]
    let err_burst = unsafe {
        ops.scan_window.unwrap()(
            state,
            prog,
            scratch,
            b"burst_err".as_ptr(),
            9,
            out_matches.as_mut_ptr(),
            out_matches.len(),
            &raw mut match_count,
        )
    };
    assert_eq!(err_burst, ADS_ERR_IO);
    assert!(
        observe_cap(scratch) <= 256,
        "Err path must shrink matches vec to <= 256"
    );

    // 4d. Burst -> Panic path shrinks capacity back down (<= 256)
    #[allow(unsafe_code)]
    let panic_burst = unsafe {
        ops.scan_window.unwrap()(
            state,
            prog,
            scratch,
            b"burst_panic".as_ptr(),
            11,
            out_matches.as_mut_ptr(),
            out_matches.len(),
            &raw mut match_count,
        )
    };
    assert_eq!(panic_burst, ADS_ERR_INTERNAL_PANIC);
    assert!(
        observe_cap(scratch) <= 256,
        "Panic path must shrink matches vec to <= 256"
    );

    #[allow(unsafe_code)]
    unsafe {
        ops.destroy_scratch.unwrap()(state, scratch);
        ops.destroy_program.unwrap()(state, prog);
        desc.shutdown.unwrap()(state);
    }
}

// ===========================================================================
// C-ABI v1.4 Connector SDK & Error Mapping Integration Tests
// ===========================================================================

#[test]
fn sdk_error_v1_4_status_codes_roundtrip_without_collisions() {
    use ads_plugin_sdk::{
        ADS_ERR_ALREADY_EXISTS, ADS_ERR_AUTH_FAILED, ADS_ERR_CANCELLED, ADS_ERR_CURSOR_INVALID,
        ADS_ERR_LOCKED, ADS_ERR_NOT_FOUND, ADS_ERR_PERMISSION_DENIED, ADS_ERR_PRECONDITION_FAILED,
        ADS_ERR_UNSUPPORTED, SdkError, SdkErrorKind,
    };

    let cases = [
        (
            SdkError::precondition_failed("etag mismatch"),
            SdkErrorKind::PreconditionFailed,
            ADS_ERR_PRECONDITION_FAILED,
            16,
        ),
        (
            SdkError::permission_denied("403"),
            SdkErrorKind::PermissionDenied,
            ADS_ERR_PERMISSION_DENIED,
            17,
        ),
        (
            SdkError::cancelled("stopped"),
            SdkErrorKind::Cancelled,
            ADS_ERR_CANCELLED,
            18,
        ),
        (
            SdkError::not_found("missing"),
            SdkErrorKind::NotFound,
            ADS_ERR_NOT_FOUND,
            19,
        ),
        (
            SdkError::auth_failed("401"),
            SdkErrorKind::AuthFailed,
            ADS_ERR_AUTH_FAILED,
            20,
        ),
        (
            SdkError::locked("sharing violation"),
            SdkErrorKind::Locked,
            ADS_ERR_LOCKED,
            21,
        ),
        (
            SdkError::already_exists("backup exists"),
            SdkErrorKind::AlreadyExists,
            ADS_ERR_ALREADY_EXISTS,
            22,
        ),
        (
            SdkError::cursor_invalid("stale cursor"),
            SdkErrorKind::CursorInvalid,
            ADS_ERR_CURSOR_INVALID,
            23,
        ),
    ];

    // Ensure Cancelled (18) does not collide with Unsupported (15).
    assert_ne!(ADS_ERR_CANCELLED, ADS_ERR_UNSUPPORTED);

    for (err, kind, constant, expected_code) in cases {
        assert_eq!(constant, expected_code);
        assert_eq!(err.status(), expected_code);
        assert_eq!(err.kind(), Some(kind));
        assert_eq!(kind.as_status(), expected_code);
        assert_eq!(SdkErrorKind::from_status(expected_code), Some(kind));
        assert_eq!(SdkErrorKind::try_from(expected_code), Ok(kind));
        assert_eq!(i32::from(kind), expected_code);
        let rebuilt = SdkError::from_kind(kind, "rebuilt");
        assert_eq!(rebuilt.status(), expected_code);
        assert_eq!(rebuilt.kind(), Some(kind));
    }
    assert_eq!(SdkErrorKind::from_status(0), None);
    assert_eq!(SdkErrorKind::from_status(999), None);
}

struct V14ConnectorState {
    writes_committed: std::sync::atomic::AtomicUsize,
    leaked_cancel: std::sync::Mutex<Option<ads_plugin_sdk::ConnectorCancelToken>>,
}

struct V14ConnectorHandle {
    data: Vec<u8>,
    pos: usize,
    rows_emitted: bool,
    etag: String,
    content_type: String,
    cancel: ads_plugin_sdk::ConnectorCancelToken,
}

impl NativePlugin for V14ConnectorState {
    fn init(_host: &HostContext<'_>, _cfg_json: &[u8]) -> SdkResult<Self> {
        Ok(Self {
            writes_committed: std::sync::atomic::AtomicUsize::new(0),
            leaked_cancel: std::sync::Mutex::new(None),
        })
    }
}

impl ConnectorPlugin for V14ConnectorState {
    type ObjectHandle = V14ConnectorHandle;

    fn discover(&self, _callbacks: &mut DiscoverCallbacks<'_>) -> SdkResult<()> {
        Ok(())
    }

    fn open_object(
        &self,
        _opaque_key: &str,
        _mode: ConnectorOpenMode,
    ) -> SdkResult<Self::ObjectHandle> {
        Err(SdkError::unsupported("use open_object_v2"))
    }

    fn next_row_batch(
        &self,
        _handle: &mut Self::ObjectHandle,
    ) -> SdkResult<Option<Vec<OwnedRecordRow>>> {
        Ok(None)
    }

    fn fetch_locator_slice(
        &self,
        _uri: &str,
        _segments_json: &[u8],
        _out_buf: &mut MutableSlice<'_>,
    ) -> SdkResult<()> {
        Err(SdkError::unsupported("not used"))
    }

    fn capabilities(&self) -> ads_plugin_sdk::ConnectorCapabilities {
        use ads_plugin_sdk::{
            ADS_CONNECTOR_CAP_BYTE_READ, ADS_CONNECTOR_CAP_CURSOR_RESUME,
            ADS_CONNECTOR_CAP_FAST_SCAN_PUSHDOWN, ADS_CONNECTOR_CAP_RANDOM_ACCESS,
            ADS_CONNECTOR_CAP_RECORD_STREAM, ADS_CONNECTOR_CAP_TEST_CONNECTION,
            ADS_CONNECTOR_CAP_WRITE_BACK,
        };
        ads_plugin_sdk::ConnectorCapabilities {
            cap_flags: ADS_CONNECTOR_CAP_RECORD_STREAM
                | ADS_CONNECTOR_CAP_BYTE_READ
                | ADS_CONNECTOR_CAP_RANDOM_ACCESS
                | ADS_CONNECTOR_CAP_WRITE_BACK
                | ADS_CONNECTOR_CAP_CURSOR_RESUME
                | ADS_CONNECTOR_CAP_TEST_CONNECTION
                | ADS_CONNECTOR_CAP_FAST_SCAN_PUSHDOWN,
            max_concurrent_opens: 8,
            uri_schemes: vec![String::from("s3"), String::from("s3a")],
        }
    }

    fn test_connection(
        &self,
        _host: &HostContext<'_>,
        cancel: &ads_plugin_sdk::ConnectorCallCancel<'_>,
        out_detail: &mut MutableSlice<'_>,
    ) -> SdkResult<()> {
        if cancel.is_cancelled() {
            return Err(SdkError::cancelled("test_connection cancelled"));
        }
        out_detail.write_bytes(b"s3://bucket ok (region=us-east-1)")
    }

    fn discover_v2(
        &self,
        _host: &HostContext<'_>,
        ctx: &ads_plugin_sdk::ConnectorDiscoverContext<'_>,
        callbacks: &mut DiscoverCallbacks<'_>,
    ) -> SdkResult<()> {
        if ctx.max_file_size_bytes == 1 {
            return callbacks.emit_skipped(999, 3);
        }
        callbacks.emit_object(&DiscoveredObject {
            uri: "s3://bucket/report.txt",
            source_id: "src-s3",
            total_bytes: 16,
            mtime_ns: Some(1_700_000_000),
            file_name: Some("report.txt"),
            extension: Some("txt"),
            mime_hint: Some("text/plain"),
            opaque_key: "bucket/report.txt",
            etag_or_inode: Some("\"etag-v1\""),
            content_sha256: None,
        })
    }

    fn open_object_v2(
        &self,
        _host: &HostContext<'_>,
        opaque_key: &str,
        opts: &ads_plugin_sdk::ConnectorOpenOptions<'_>,
    ) -> SdkResult<Self::ObjectHandle> {
        if opts.cancel.is_cancelled() {
            return Err(SdkError::cancelled("open cancelled"));
        }
        if opts.resume_cursor == Some("stale-cursor") {
            return Err(SdkError::cursor_invalid("cursor expired"));
        }
        if opaque_key == "missing" {
            return Err(SdkError::not_found("object not found"));
        }
        if opaque_key == "leak-cancel-token" {
            *self.leaked_cancel.lock().unwrap() = Some(opts.cancel.clone());
        }
        Ok(V14ConnectorHandle {
            data: b"0123456789ABCDEF".to_vec(),
            pos: 0,
            rows_emitted: false,
            etag: String::from("\"etag-v1\""),
            content_type: String::from("text/plain"),
            cancel: opts.cancel.clone(),
        })
    }

    fn get_object_meta(
        &self,
        handle: &Self::ObjectHandle,
    ) -> SdkResult<ads_plugin_sdk::ConnectorObjectMeta> {
        Ok(ads_plugin_sdk::ConnectorObjectMeta {
            total_len: Some(handle.data.len() as u64),
            mtime_ns: Some(1_700_000_000),
            supports_random_access: true,
            etag_or_inode: Some(handle.etag.clone()),
            content_type: Some(handle.content_type.clone()),
        })
    }

    fn read_bytes(&self, handle: &mut Self::ObjectHandle, out_buf: &mut [u8]) -> SdkResult<usize> {
        if handle.cancel.is_cancelled() {
            return Err(SdkError::cancelled("read cancelled"));
        }
        if handle.pos >= handle.data.len() {
            return Ok(0);
        }
        let n = (handle.data.len() - handle.pos).min(out_buf.len());
        out_buf[..n].copy_from_slice(&handle.data[handle.pos..handle.pos + n]);
        handle.pos += n;
        Ok(n)
    }

    fn read_bytes_at(
        &self,
        handle: &Self::ObjectHandle,
        offset: u64,
        out_buf: &mut [u8],
    ) -> SdkResult<usize> {
        let off = usize::try_from(offset).unwrap_or(usize::MAX);
        if off >= handle.data.len() {
            return Ok(0);
        }
        let n = (handle.data.len() - off).min(out_buf.len());
        out_buf[..n].copy_from_slice(&handle.data[off..off + n]);
        Ok(n)
    }

    fn next_row_batch_v2(
        &self,
        handle: &mut Self::ObjectHandle,
    ) -> SdkResult<Option<ads_plugin_sdk::ConnectorRowBatchV2>> {
        if handle.cancel.is_cancelled() {
            return Err(SdkError::cancelled("batch cancelled"));
        }
        if handle.rows_emitted {
            return Ok(None);
        }
        handle.rows_emitted = true;
        Ok(Some(ads_plugin_sdk::ConnectorRowBatchV2 {
            rows: vec![OwnedRecordRow {
                fields: vec![OwnedRecordField {
                    name: String::from("email"),
                    value: String::from("alice@example.com"),
                    locator_segments: vec![OwnedLocatorSegment::DbRecord {
                        schema: Some(String::from("public")),
                        table: String::from("users"),
                        row_locator: String::from("42"),
                        column: String::from("email"),
                        byte_range: Some((0, 17)),
                    }],
                }],
            }],
            cursor: Some(String::from("cursor-row-42")),
        }))
    }

    fn write_object(
        &self,
        _host: &HostContext<'_>,
        req: &ads_plugin_sdk::ConnectorWriteRequest<'_>,
        reader: &mut ads_plugin_sdk::ConnectorWriteReader<'_>,
        backup_uri: &mut MutableSlice<'_>,
    ) -> SdkResult<ads_plugin_sdk::ConnectorWriteResult> {
        // Verify F1: calling a leaked cancel token after close_object must safely return false.
        if req.opaque_key == "check-leaked-cancel" {
            if let Some(tok) = self.leaked_cancel.lock().unwrap().as_ref()
                && tok.is_cancelled()
            {
                return Err(SdkError::cancelled("leaked token was not revoked"));
            }
            return Ok(ads_plugin_sdk::ConnectorWriteResult {
                new_size_bytes: 0,
                new_mtime_ns: None,
                new_etag: None,
                new_content_sha256: None,
            });
        }
        // Verify F2: plugin ignores BUFFER_TOO_SMALL on backup_uri and returns Ok.
        if req.opaque_key == "ignore-backup-overflow" {
            let _ = backup_uri.write_bytes(b"s3://much-longer-than-caller-buffer");
            return Ok(ads_plugin_sdk::ConnectorWriteResult {
                new_size_bytes: 0,
                new_mtime_ns: None,
                new_etag: None,
                new_content_sha256: None,
            });
        }
        // Precondition check before mutation.
        if let Some(expected) = req.expected_etag
            && expected != "\"etag-v1\""
        {
            return Err(SdkError::precondition_failed("If-Match mismatch"));
        }
        // Strictly validate backup_uri_buf.cap BEFORE any remote mutation!
        if req.create_backup_copy {
            let ext = req.backup_ext.unwrap_or(".bak");
            let uri = format!("s3://{}{ext}", req.opaque_key);
            backup_uri.write_bytes(uri.as_bytes())?;
        }
        // Stream payload from reader.
        let mut received = Vec::new();
        let mut chunk = [0u8; 8];
        loop {
            if reader.is_cancelled() {
                return Err(SdkError::cancelled("write cancelled"));
            }
            let n = reader.read_chunk(&mut chunk)?;
            if n == 0 {
                break;
            }
            received.extend_from_slice(&chunk[..n]);
        }
        // Commit mutation.
        self.writes_committed
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);

        let new_etag = if req.opaque_key == "oversized-etag" {
            Some("E".repeat(64))
        } else if req.opaque_key == "multibyte-etag" {
            Some(String::from("ééé"))
        } else {
            Some(String::from("\"etag-v2\""))
        };

        Ok(ads_plugin_sdk::ConnectorWriteResult {
            new_size_bytes: received.len() as u64,
            new_mtime_ns: Some(1_700_000_123),
            new_etag,
            new_content_sha256: Some([0xAB; 32]),
        })
    }

    fn resolve_uri_to_key(
        &self,
        uri: &str,
        out_opaque_key: &mut MutableSlice<'_>,
    ) -> SdkResult<()> {
        let key = uri
            .strip_prefix("s3://")
            .ok_or_else(|| SdkError::invalid_argument("unsupported URI scheme"))?;
        out_opaque_key.write_bytes(key.as_bytes())
    }
}

ads_plugin_sdk::export_native_plugin!(
    entry: v14_connector_entry_v1,
    kind: connector,
    plugin: V14ConnectorState,
    id: "test.v14.sdk.connector",
    version: "1.4.0",
    flags: ads_plugin_sdk::ADS_ABI_MINOR_V1_4,
);

struct PanickingV14Connector;

impl NativePlugin for PanickingV14Connector {
    fn init(_host: &HostContext<'_>, _cfg_json: &[u8]) -> SdkResult<Self> {
        Ok(Self)
    }
}

impl ConnectorPlugin for PanickingV14Connector {
    type ObjectHandle = ();

    fn discover(&self, _callbacks: &mut DiscoverCallbacks<'_>) -> SdkResult<()> {
        panic!("boom discover");
    }

    fn open_object(&self, _opaque_key: &str, _mode: ConnectorOpenMode) -> SdkResult<()> {
        panic!("boom open");
    }

    fn next_row_batch(&self, _handle: &mut ()) -> SdkResult<Option<Vec<OwnedRecordRow>>> {
        panic!("boom batch");
    }

    fn fetch_locator_slice(
        &self,
        _uri: &str,
        _segments_json: &[u8],
        _out_buf: &mut MutableSlice<'_>,
    ) -> SdkResult<()> {
        panic!("boom slice");
    }

    fn capabilities(&self) -> ads_plugin_sdk::ConnectorCapabilities {
        panic!("boom capabilities");
    }

    fn test_connection(
        &self,
        _host: &HostContext<'_>,
        _cancel: &ads_plugin_sdk::ConnectorCallCancel<'_>,
        _out_detail: &mut MutableSlice<'_>,
    ) -> SdkResult<()> {
        panic!("boom test_connection");
    }

    fn discover_v2(
        &self,
        _host: &HostContext<'_>,
        _ctx: &ads_plugin_sdk::ConnectorDiscoverContext<'_>,
        _callbacks: &mut DiscoverCallbacks<'_>,
    ) -> SdkResult<()> {
        panic!("boom discover_v2");
    }

    fn open_object_v2(
        &self,
        _host: &HostContext<'_>,
        opaque_key: &str,
        _opts: &ads_plugin_sdk::ConnectorOpenOptions<'_>,
    ) -> SdkResult<()> {
        if opaque_key == "ok-handle" {
            return Ok(());
        }
        panic!("boom open_object_v2");
    }

    fn get_object_meta(&self, _handle: &()) -> SdkResult<ads_plugin_sdk::ConnectorObjectMeta> {
        panic!("boom get_object_meta");
    }

    fn read_bytes(&self, _handle: &mut (), _out_buf: &mut [u8]) -> SdkResult<usize> {
        panic!("boom read_bytes");
    }

    fn read_bytes_at(&self, _handle: &(), _offset: u64, _out_buf: &mut [u8]) -> SdkResult<usize> {
        panic!("boom read_bytes_at");
    }

    fn next_row_batch_v2(
        &self,
        _handle: &mut (),
    ) -> SdkResult<Option<ads_plugin_sdk::ConnectorRowBatchV2>> {
        panic!("boom next_row_batch_v2");
    }

    fn write_object(
        &self,
        _host: &HostContext<'_>,
        _req: &ads_plugin_sdk::ConnectorWriteRequest<'_>,
        _reader: &mut ads_plugin_sdk::ConnectorWriteReader<'_>,
        _backup_uri: &mut MutableSlice<'_>,
    ) -> SdkResult<ads_plugin_sdk::ConnectorWriteResult> {
        panic!("boom write_object");
    }

    fn resolve_uri_to_key(
        &self,
        _uri: &str,
        _out_opaque_key: &mut MutableSlice<'_>,
    ) -> SdkResult<()> {
        panic!("boom resolve_uri");
    }
}

ads_plugin_sdk::export_native_plugin!(
    entry: panicking_v14_connector_entry_v1,
    kind: connector,
    plugin: PanickingV14Connector,
    id: "test.v14.panicking.connector",
    version: "1.4.0",
    flags: ads_plugin_sdk::ADS_ABI_MINOR_V1_4,
);

#[test]
#[allow(
    clippy::too_many_lines,
    clippy::items_after_statements,
    clippy::similar_names,
    clippy::cast_possible_truncation
)]
fn connector_v1_4_ffi_trampolines_end_to_end_and_catch_unwind() {
    use ads_plugin::native_abi::{
        ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE, ADS_CONNECTOR_DISCOVER_CTX_V1_4_STRUCT_SIZE,
        ADS_CONNECTOR_OBJECT_META_V1_4_STRUCT_SIZE, ADS_CONNECTOR_OPEN_OPTS_V1_4_STRUCT_SIZE,
        ADS_CONNECTOR_WRITE_REQ_V1_4_STRUCT_SIZE, ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE,
        ADS_ERR_CANCELLED, ADS_ERR_CURSOR_INVALID, ADS_ERR_PRECONDITION_FAILED, ADS_READ_PLAN_FULL,
        AdsConnectorCapabilitiesV1_4, AdsConnectorDiscoverCtxV1_4, AdsConnectorObjectMetaV1_4,
        AdsConnectorOpenOptsV1_4, AdsConnectorWriteReqV1_4, AdsConnectorWriteResultV1_4,
        AdsRecordRowV1_4, validate_connector_ops_for_capabilities, validate_plugin_descriptor_v1_4,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    let host = AdsHostApi::for_kind(governor_with_1mib_compute_scratch(), PluginKind::Connector);
    let host_table = host.v1_table();

    let mut desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let entry_st = unsafe { v14_connector_entry_v1(&raw const host_table, &raw mut desc) };
    assert_eq!(entry_st, ADS_OK);
    assert_eq!(desc.flags, ads_plugin_sdk::ADS_ABI_MINOR_V1_4);

    #[allow(unsafe_code)]
    let AdsPluginOpsV1::Connector(ops) =
        (unsafe { validate_plugin_descriptor_v1_4(&desc, PluginKind::Connector) })
            .expect("v1.4 connector descriptor must validate")
    else {
        panic!("expected connector ops");
    };
    assert_eq!(
        ops.struct_size,
        ads_plugin_sdk::ADS_CONNECTOR_OPS_V1_5_STRUCT_SIZE
    );

    let mut state = ptr::null_mut();
    #[allow(unsafe_code)]
    let init_st =
        unsafe { desc.init.unwrap()(&raw const host_table, ptr::null(), 0, &raw mut state) };
    assert_eq!(init_st, ADS_OK);

    // 1. get_capabilities (also verifies F3: struct_size == 0 is accepted for pure out struct)
    let mut caps = AdsConnectorCapabilitiesV1_4 {
        struct_size: 0,
        cap_flags: 0,
        max_concurrent_opens: 0,
        reserved: 0,
        uri_schemes_utf8: ptr::null(),
        uri_schemes_len: 0,
    };
    #[allow(unsafe_code)]
    let caps_st = unsafe { ops.get_capabilities.unwrap()(state, &raw mut caps) };
    assert_eq!(caps_st, ADS_OK);
    assert_eq!(
        caps.struct_size,
        ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE
    );
    assert_eq!(caps.max_concurrent_opens, 8);
    #[allow(unsafe_code)]
    let schemes = unsafe {
        std::str::from_utf8(std::slice::from_raw_parts(
            caps.uri_schemes_utf8.cast::<u8>(),
            caps.uri_schemes_len,
        ))
        .unwrap()
    };
    assert_eq!(schemes, "s3;s3a");
    validate_connector_ops_for_capabilities(&ops, caps.cap_flags)
        .expect("vtable must satisfy all advertised cap_flags");

    // 2. test_connection: buffer too small -> retry -> ok, plus cancellation
    let mut tiny_buf = [0u8; 4];
    let mut detail_slice = AdsMutableSliceV1 {
        ptr: tiny_buf.as_mut_ptr(),
        cap: tiny_buf.len(),
        len: 0,
    };
    #[allow(unsafe_code)]
    let tc_small = unsafe {
        ops.test_connection.unwrap()(
            state,
            &raw const host_table,
            ptr::null_mut(),
            None,
            &raw mut detail_slice,
        )
    };
    assert_eq!(tc_small, ADS_ERR_BUFFER_TOO_SMALL);
    assert!(detail_slice.len > tiny_buf.len());

    let mut big_buf = vec![0u8; detail_slice.len];
    detail_slice.ptr = big_buf.as_mut_ptr();
    detail_slice.cap = big_buf.len();
    detail_slice.len = 0;
    #[allow(unsafe_code)]
    let tc_ok = unsafe {
        ops.test_connection.unwrap()(
            state,
            &raw const host_table,
            ptr::null_mut(),
            None,
            &raw mut detail_slice,
        )
    };
    assert_eq!(tc_ok, ADS_OK);
    assert_eq!(
        std::str::from_utf8(&big_buf[..detail_slice.len]).unwrap(),
        "s3://bucket ok (region=us-east-1)"
    );

    #[allow(unsafe_code)]
    unsafe extern "C" fn check_flag_cancelled(ctx: *mut c_void) -> u8 {
        let flag = unsafe { &*(ctx.cast::<AtomicBool>()) };
        u8::from(flag.load(Ordering::SeqCst))
    }

    let cancelled_flag = Box::new(AtomicBool::new(true));
    #[allow(unsafe_code)]
    let tc_cancel = unsafe {
        ops.test_connection.unwrap()(
            state,
            &raw const host_table,
            (&raw const *cancelled_flag).cast_mut().cast(),
            Some(check_flag_cancelled),
            &raw mut detail_slice,
        )
    };
    assert_eq!(tc_cancel, ADS_ERR_CANCELLED);

    // 3. discover_v2
    let mut discovered = Vec::<String>::new();
    #[allow(unsafe_code)]
    unsafe extern "C" fn on_obj_cb(ctx: *mut c_void, obj: *const AdsDiscoveredObjectV1) -> i32 {
        let vec = unsafe { &mut *(ctx.cast::<Vec<String>>()) };
        let o = unsafe { &*obj };
        let uri = unsafe {
            std::str::from_utf8(std::slice::from_raw_parts(
                o.uri_utf8.cast::<u8>(),
                o.uri_len,
            ))
            .unwrap()
        };
        vec.push(uri.to_owned());
        ADS_OK
    }
    let dctx = AdsConnectorDiscoverCtxV1_4 {
        struct_size: ADS_CONNECTOR_DISCOVER_CTX_V1_4_STRUCT_SIZE,
        read_plan_kind: ADS_READ_PLAN_FULL,
        max_file_size_bytes: 0,
        include_globs_json_utf8: ptr::null(),
        include_globs_json_len: 0,
        exclude_globs_json_utf8: ptr::null(),
        exclude_globs_json_len: 0,
        selected_roots_json_utf8: ptr::null(),
        selected_roots_json_len: 0,
    };
    let dcb = AdsDiscoverCallbacksV1 {
        struct_size: std::mem::size_of::<AdsDiscoverCallbacksV1>() as u32,
        reserved: 0,
        ctx: (&raw mut discovered).cast(),
        on_object: Some(on_obj_cb),
        on_skipped: None,
        on_error: None,
        check_cancelled: None,
    };
    #[allow(unsafe_code)]
    let disc_st = unsafe {
        ops.discover_v2.unwrap()(
            state,
            &raw const host_table,
            &raw const dctx,
            &raw const dcb,
        )
    };
    assert_eq!(disc_st, ADS_OK);
    assert_eq!(discovered, vec!["s3://bucket/report.txt"]);

    // 4. open_object_v2 (invalid cursor -> ADS_ERR_CURSOR_INVALID; valid open -> handle)
    let key = "bucket/report.txt";
    let stale = "stale-cursor";
    let bad_opts = AdsConnectorOpenOptsV1_4 {
        struct_size: ADS_CONNECTOR_OPEN_OPTS_V1_4_STRUCT_SIZE,
        mode: ConnectorOpenMode::Read as u32,
        read_plan_kind: ADS_READ_PLAN_FULL,
        reserved: 0,
        fast_scan_max_rows: 0,
        fast_scan_max_bytes: 0,
        resume_cursor_utf8: stale.as_ptr().cast(),
        resume_cursor_len: stale.len(),
        cancel_ctx: ptr::null_mut(),
        check_cancelled: None,
    };
    let mut handle = ptr::null_mut();
    #[allow(unsafe_code)]
    let stale_st = unsafe {
        ops.open_object_v2.unwrap()(
            state,
            &raw const host_table,
            key.as_ptr().cast(),
            key.len(),
            &raw const bad_opts,
            &raw mut handle,
        )
    };
    assert_eq!(stale_st, ADS_ERR_CURSOR_INVALID);
    assert!(handle.is_null());

    let handle_cancel = Box::new(AtomicBool::new(false));
    let good_opts = AdsConnectorOpenOptsV1_4 {
        struct_size: ADS_CONNECTOR_OPEN_OPTS_V1_4_STRUCT_SIZE,
        mode: ConnectorOpenMode::Read as u32,
        read_plan_kind: ADS_READ_PLAN_FULL,
        reserved: 0,
        fast_scan_max_rows: 0,
        fast_scan_max_bytes: 0,
        resume_cursor_utf8: ptr::null(),
        resume_cursor_len: 0,
        cancel_ctx: (&raw const *handle_cancel).cast_mut().cast(),
        check_cancelled: Some(check_flag_cancelled),
    };
    #[allow(unsafe_code)]
    let open_st = unsafe {
        ops.open_object_v2.unwrap()(
            state,
            &raw const host_table,
            key.as_ptr().cast(),
            key.len(),
            &raw const good_opts,
            &raw mut handle,
        )
    };
    assert_eq!(open_st, ADS_OK);
    assert!(!handle.is_null());

    // 5. get_object_meta (also verifies F3: struct_size == 0 is accepted for pure out struct)
    let mut meta = AdsConnectorObjectMetaV1_4 {
        struct_size: 0,
        has_total_len: 0,
        has_mtime_ns: 0,
        supports_random_access: 0,
        reserved: 0,
        total_len: 0,
        mtime_ns: 0,
        etag_or_inode_utf8: ptr::null(),
        etag_or_inode_len: 0,
        content_type_utf8: ptr::null(),
        content_type_len: 0,
    };
    #[allow(unsafe_code)]
    let meta_st = unsafe { ops.get_object_meta.unwrap()(state, handle, &raw mut meta) };
    assert_eq!(meta_st, ADS_OK);
    assert_eq!(meta.struct_size, ADS_CONNECTOR_OBJECT_META_V1_4_STRUCT_SIZE);
    assert_eq!(meta.has_total_len, 1);
    assert_eq!(meta.total_len, 16);
    assert_eq!(meta.has_mtime_ns, 1);
    assert_eq!(meta.supports_random_access, 1);
    #[allow(unsafe_code)]
    let meta_etag = unsafe {
        std::str::from_utf8(std::slice::from_raw_parts(
            meta.etag_or_inode_utf8.cast::<u8>(),
            meta.etag_or_inode_len,
        ))
        .unwrap()
    };
    assert_eq!(meta_etag, "\"etag-v1\"");

    // 6. read_bytes (sequential)
    let mut read_buf = [0u8; 6];
    let mut nread = 0usize;
    #[allow(unsafe_code)]
    let r1 =
        unsafe { ops.read_bytes.unwrap()(state, handle, read_buf.as_mut_ptr(), 6, &raw mut nread) };
    assert_eq!(r1, ADS_OK);
    assert_eq!(&read_buf[..nread], b"012345");

    // 7. read_bytes_at (thread-safe concurrent &self reads on the same handle)
    let state_addr = state as usize;
    let handle_addr = handle as usize;
    let read_at_fn = ops.read_bytes_at.unwrap();
    let threads: Vec<_> = (0u64..4)
        .map(|tid| {
            std::thread::spawn(move || {
                let mut buf = [0u8; 4];
                let mut got = 0usize;
                let off = tid * 4;
                #[allow(unsafe_code)]
                let st = unsafe {
                    read_at_fn(
                        state_addr as *mut c_void,
                        handle_addr as *mut c_void,
                        off,
                        buf.as_mut_ptr(),
                        buf.len(),
                        &raw mut got,
                    )
                };
                assert_eq!(st, ADS_OK);
                assert_eq!(got, 4);
                buf
            })
        })
        .collect();
    let results: Vec<[u8; 4]> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert_eq!(results, vec![*b"0123", *b"4567", *b"89AB", *b"CDEF"]);

    // 8. next_row_batch_v2 (64-bit rows + cursor, then EOF)
    let mut rows_ptr: *const AdsRecordRowV1_4 = ptr::null();
    let mut row_count = 0usize;
    let mut cursor_ptr: *const std::ffi::c_char = ptr::null();
    let mut cursor_len = 0usize;
    #[allow(unsafe_code)]
    let b1 = unsafe {
        ops.next_row_batch_v2.unwrap()(
            state,
            handle,
            &raw mut rows_ptr,
            &raw mut row_count,
            &raw mut cursor_ptr,
            &raw mut cursor_len,
        )
    };
    assert_eq!(b1, ADS_OK);
    assert_eq!(row_count, 1);
    #[allow(unsafe_code)]
    let cursor_str = unsafe {
        std::str::from_utf8(std::slice::from_raw_parts(
            cursor_ptr.cast::<u8>(),
            cursor_len,
        ))
        .unwrap()
    };
    assert_eq!(cursor_str, "cursor-row-42");

    #[allow(unsafe_code)]
    let b2 = unsafe {
        ops.next_row_batch_v2.unwrap()(
            state,
            handle,
            &raw mut rows_ptr,
            &raw mut row_count,
            &raw mut cursor_ptr,
            &raw mut cursor_len,
        )
    };
    assert_eq!(b2, ADS_OK);
    assert_eq!(row_count, 0);

    #[allow(unsafe_code)]
    unsafe {
        ops.close_object.unwrap()(state, handle);
    }

    // 9. write_object: pre-mutation backup_uri_buf too small, retry, precondition failure,
    //    and post-mutation oversized new_etag truncation (NEVER ADS_ERR_BUFFER_TOO_SMALL!).
    struct SliceReader<'a> {
        data: &'a [u8],
        pos: usize,
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn slice_read_cb(
        ctx: *mut c_void,
        out: *mut u8,
        max: usize,
        out_read: *mut usize,
    ) -> i32 {
        let r = unsafe { &mut *(ctx.cast::<SliceReader<'_>>()) };
        if r.pos >= r.data.len() {
            unsafe { *out_read = 0 };
            return ADS_OK;
        }
        let n = (r.data.len() - r.pos).min(max);
        unsafe {
            ptr::copy_nonoverlapping(r.data.as_ptr().add(r.pos), out, n);
            *out_read = n;
        }
        r.pos += n;
        ADS_OK
    }

    let payload = b"masked-payload";
    let mut reader = SliceReader {
        data: payload,
        pos: 0,
    };
    let backup_ext = ".bak";
    let bad_etag = "\"wrong\"";
    let mut write_req = AdsConnectorWriteReqV1_4 {
        struct_size: ADS_CONNECTOR_WRITE_REQ_V1_4_STRUCT_SIZE,
        has_expected_mtime_ns: 0,
        has_expected_size_bytes: 0,
        has_expected_etag: 1,
        has_content_sha256: 0,
        create_backup_copy: 1,
        reserved: [0; 7],
        total_bytes: payload.len() as u64,
        expected_size_bytes: 0,
        expected_mtime_ns: 0,
        content_sha256: [0; 32],
        opaque_key_utf8: key.as_ptr().cast(),
        opaque_key_len: key.len(),
        expected_etag_utf8: bad_etag.as_ptr().cast(),
        expected_etag_len: bad_etag.len(),
        content_type_utf8: ptr::null(),
        content_type_len: 0,
        backup_ext_utf8: backup_ext.as_ptr().cast(),
        backup_ext_len: backup_ext.len(),
        reader_ctx: (&raw mut reader).cast(),
        read: Some(slice_read_cb),
        check_cancelled: None,
    };
    let mut etag_buf = [0u8; 64];
    let mut tiny_backup_buf = [0u8; 4];
    let mut write_res = AdsConnectorWriteResultV1_4 {
        struct_size: ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE,
        has_new_mtime_ns: 0,
        has_new_sha256: 0,
        new_etag_truncated: 0,
        reserved: 0,
        new_size_bytes: 0,
        new_mtime_ns: 0,
        new_etag_buf: AdsMutableSliceV1 {
            ptr: etag_buf.as_mut_ptr(),
            cap: etag_buf.len(),
            len: 0,
        },
        backup_uri_buf: AdsMutableSliceV1 {
            ptr: tiny_backup_buf.as_mut_ptr(),
            cap: tiny_backup_buf.len(),
            len: 0,
        },
        new_content_sha256: [0; 32],
    };

    // 9a. Precondition failure
    #[allow(unsafe_code)]
    let w_precond = unsafe {
        ops.write_object.unwrap()(
            state,
            &raw const host_table,
            &raw const write_req,
            &raw mut write_res,
        )
    };
    assert_eq!(w_precond, ADS_ERR_PRECONDITION_FAILED);

    // 9b. has_expected_etag == 0 ignores expected_etag_utf8; tiny backup_uri_buf fails BEFORE mutation
    write_req.has_expected_etag = 0;
    #[allow(unsafe_code)]
    let w_small_backup = unsafe {
        ops.write_object.unwrap()(
            state,
            &raw const host_table,
            &raw const write_req,
            &raw mut write_res,
        )
    };
    assert_eq!(w_small_backup, ADS_ERR_BUFFER_TOO_SMALL);
    assert_eq!(
        write_res.backup_uri_buf.len,
        "s3://bucket/report.txt.bak".len()
    );
    // Reader was not consumed (no mutation happened).
    assert_eq!(reader.pos, 0);

    // 9c. Retry with sufficient backup_uri_buf -> ADS_OK
    let mut backup_buf = vec![0u8; write_res.backup_uri_buf.len];
    write_res.backup_uri_buf.ptr = backup_buf.as_mut_ptr();
    write_res.backup_uri_buf.cap = backup_buf.len();
    #[allow(unsafe_code)]
    let w_ok = unsafe {
        ops.write_object.unwrap()(
            state,
            &raw const host_table,
            &raw const write_req,
            &raw mut write_res,
        )
    };
    assert_eq!(w_ok, ADS_OK);
    assert_eq!(write_res.new_size_bytes, payload.len() as u64);
    assert_eq!(write_res.has_new_mtime_ns, 1);
    assert_eq!(write_res.has_new_sha256, 1);
    assert_eq!(write_res.new_etag_truncated, 0);
    assert_eq!(
        std::str::from_utf8(&etag_buf[..write_res.new_etag_buf.len]).unwrap(),
        "\"etag-v2\""
    );
    assert_eq!(
        std::str::from_utf8(&backup_buf[..write_res.backup_uri_buf.len]).unwrap(),
        "s3://bucket/report.txt.bak"
    );

    // 9d. Post-mutation oversized new_etag -> truncated prefix + new_etag_truncated = 1 + ADS_OK!
    let oversized_key = "oversized-etag";
    reader.pos = 0;
    write_req.opaque_key_utf8 = oversized_key.as_ptr().cast();
    write_req.opaque_key_len = oversized_key.len();
    write_req.create_backup_copy = 0;
    let mut small_etag_buf = [0u8; 8];
    write_res.new_etag_buf = AdsMutableSliceV1 {
        ptr: small_etag_buf.as_mut_ptr(),
        cap: small_etag_buf.len(),
        len: 0,
    };
    #[allow(unsafe_code)]
    let w_trunc = unsafe {
        ops.write_object.unwrap()(
            state,
            &raw const host_table,
            &raw const write_req,
            &raw mut write_res,
        )
    };
    assert_eq!(w_trunc, ADS_OK);
    assert_eq!(reader.pos, payload.len());
    assert_eq!(write_res.new_etag_truncated, 1);
    assert_eq!(write_res.new_etag_buf.len, 8);
    assert_eq!(&small_etag_buf, b"EEEEEEEE");

    // 9e (F5): Multi-byte UTF-8 new_etag truncation respects char boundary, and cap == 0 works.
    let mb_key = "multibyte-etag";
    reader.pos = 0;
    write_req.opaque_key_utf8 = mb_key.as_ptr().cast();
    write_req.opaque_key_len = mb_key.len();
    let mut mb_etag_buf = [0u8; 3];
    write_res.new_etag_buf = AdsMutableSliceV1 {
        ptr: mb_etag_buf.as_mut_ptr(),
        cap: mb_etag_buf.len(),
        len: 0,
    };
    #[allow(unsafe_code)]
    let w_mb = unsafe {
        ops.write_object.unwrap()(
            state,
            &raw const host_table,
            &raw const write_req,
            &raw mut write_res,
        )
    };
    assert_eq!(w_mb, ADS_OK);
    assert_eq!(reader.pos, payload.len());
    assert_eq!(write_res.new_etag_truncated, 1);
    assert_eq!(write_res.new_etag_buf.len, 2);
    assert_eq!(std::str::from_utf8(&mb_etag_buf[..2]).unwrap(), "é");

    reader.pos = 0;
    write_res.new_etag_buf = AdsMutableSliceV1 {
        ptr: ptr::null_mut(),
        cap: 0,
        len: 0,
    };
    #[allow(unsafe_code)]
    let w_zero_cap = unsafe {
        ops.write_object.unwrap()(
            state,
            &raw const host_table,
            &raw const write_req,
            &raw mut write_res,
        )
    };
    assert_eq!(w_zero_cap, ADS_OK);
    assert_eq!(reader.pos, payload.len());
    assert_eq!(write_res.new_etag_truncated, 1);
    assert_eq!(write_res.new_etag_buf.len, 0);

    // 9f (F5): has_expected_etag == 0 ignores invalid non-UTF-8 expected_etag_utf8 bytes.
    let invalid_utf8: [u8; 2] = [0xFF, 0xFE];
    reader.pos = 0;
    write_req.has_expected_etag = 0;
    write_req.expected_etag_utf8 = invalid_utf8.as_ptr().cast();
    write_req.expected_etag_len = invalid_utf8.len();
    #[allow(unsafe_code)]
    let w_ignored_etag = unsafe {
        ops.write_object.unwrap()(
            state,
            &raw const host_table,
            &raw const write_req,
            &raw mut write_res,
        )
    };
    assert_eq!(w_ignored_etag, ADS_OK);
    assert_eq!(reader.pos, payload.len());
    write_req.expected_etag_utf8 = ptr::null();
    write_req.expected_etag_len = 0;

    // 9g (F2): If plugin ignores Err from backup_uri.write_bytes(too_big) and returns Ok,
    // backup_uri_buf.len MUST be 0 (never exposing uninitialized bytes).
    let ignore_key = "ignore-backup-overflow";
    write_req.opaque_key_utf8 = ignore_key.as_ptr().cast();
    write_req.opaque_key_len = ignore_key.len();
    let mut uninit_backup_buf = [0xCCu8; 4];
    write_res.backup_uri_buf = AdsMutableSliceV1 {
        ptr: uninit_backup_buf.as_mut_ptr(),
        cap: uninit_backup_buf.len(),
        len: 99,
    };
    #[allow(unsafe_code)]
    let w_ignore_err = unsafe {
        ops.write_object.unwrap()(
            state,
            &raw const host_table,
            &raw const write_req,
            &raw mut write_res,
        )
    };
    assert_eq!(w_ignore_err, ADS_OK);
    assert_eq!(write_res.backup_uri_buf.len, 0);

    // 9h (F3): in-out out_result with struct_size == 0 is rejected.
    write_res.struct_size = 0;
    #[allow(unsafe_code)]
    let w_bad_res_size = unsafe {
        ops.write_object.unwrap()(
            state,
            &raw const host_table,
            &raw const write_req,
            &raw mut write_res,
        )
    };
    assert_eq!(w_bad_res_size, ads_plugin_sdk::ADS_ERR_INVALID_STRUCT_SIZE);
    write_res.struct_size = ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE;

    // 9i (F4): host write reader returning out_read > max_bytes returns ADS_ERR_INVALID_ARGUMENT.
    #[allow(unsafe_code)]
    unsafe extern "C" fn overread_cb(
        _ctx: *mut c_void,
        _out: *mut u8,
        max: usize,
        out_read: *mut usize,
    ) -> i32 {
        unsafe {
            *out_read = max + 1;
        }
        ADS_OK
    }
    write_req.opaque_key_utf8 = key.as_ptr().cast();
    write_req.opaque_key_len = key.len();
    write_req.read = Some(overread_cb);
    #[allow(unsafe_code)]
    let w_overread = unsafe {
        ops.write_object.unwrap()(
            state,
            &raw const host_table,
            &raw const write_req,
            &raw mut write_res,
        )
    };
    assert_eq!(w_overread, ADS_ERR_INVALID_ARGUMENT);
    write_req.read = Some(slice_read_cb);

    // 9j (F1): leaked ConnectorCancelToken from open_object_v2 is revoked on close_object
    // before the host frees cancel_ctx (no UAF, returns false even though flag was set to true).
    {
        let leak_flag = Box::new(AtomicBool::new(false));
        let leak_key = "leak-cancel-token";
        let leak_opts = AdsConnectorOpenOptsV1_4 {
            struct_size: ADS_CONNECTOR_OPEN_OPTS_V1_4_STRUCT_SIZE,
            mode: ConnectorOpenMode::Read as u32,
            read_plan_kind: ADS_READ_PLAN_FULL,
            reserved: 0,
            fast_scan_max_rows: 0,
            fast_scan_max_bytes: 0,
            resume_cursor_utf8: ptr::null(),
            resume_cursor_len: 0,
            cancel_ctx: (&raw const *leak_flag).cast_mut().cast(),
            check_cancelled: Some(check_flag_cancelled),
        };
        let mut leak_handle = ptr::null_mut();
        #[allow(unsafe_code)]
        let st_open = unsafe {
            ops.open_object_v2.unwrap()(
                state,
                &raw const host_table,
                leak_key.as_ptr().cast(),
                leak_key.len(),
                &raw const leak_opts,
                &raw mut leak_handle,
            )
        };
        assert_eq!(st_open, ADS_OK);
        leak_flag.store(true, Ordering::SeqCst);
        #[allow(unsafe_code)]
        unsafe {
            ops.close_object.unwrap()(state, leak_handle);
        }
        drop(leak_flag);
    }
    let check_leaked_key = "check-leaked-cancel";
    write_req.opaque_key_utf8 = check_leaked_key.as_ptr().cast();
    write_req.opaque_key_len = check_leaked_key.len();
    #[allow(unsafe_code)]
    let w_leaked_check = unsafe {
        ops.write_object.unwrap()(
            state,
            &raw const host_table,
            &raw const write_req,
            &raw mut write_res,
        )
    };
    assert_eq!(w_leaked_check, ADS_OK);

    // 10. resolve_uri_to_key (buffer too small -> retry -> ok)
    let uri = "s3://bucket/path/file.csv";
    let mut small_key = [0u8; 4];
    let mut key_slice = AdsMutableSliceV1 {
        ptr: small_key.as_mut_ptr(),
        cap: small_key.len(),
        len: 0,
    };
    #[allow(unsafe_code)]
    let r_small = unsafe {
        ops.resolve_uri_to_key.unwrap()(state, uri.as_ptr().cast(), uri.len(), &raw mut key_slice)
    };
    assert_eq!(r_small, ADS_ERR_BUFFER_TOO_SMALL);
    assert_eq!(key_slice.len, "bucket/path/file.csv".len());

    let mut key_buf = vec![0u8; key_slice.len];
    key_slice.ptr = key_buf.as_mut_ptr();
    key_slice.cap = key_buf.len();
    #[allow(unsafe_code)]
    let r_ok = unsafe {
        ops.resolve_uri_to_key.unwrap()(state, uri.as_ptr().cast(), uri.len(), &raw mut key_slice)
    };
    assert_eq!(r_ok, ADS_OK);
    assert_eq!(
        std::str::from_utf8(&key_buf[..key_slice.len]).unwrap(),
        "bucket/path/file.csv"
    );

    #[allow(unsafe_code)]
    unsafe {
        desc.shutdown.unwrap()(state);
    }

    // 11 (F5): catch_unwind panic safety on ALL 10 v1.4 connector trampolines.
    let mut p_desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let p_entry =
        unsafe { panicking_v14_connector_entry_v1(&raw const host_table, &raw mut p_desc) };
    assert_eq!(p_entry, ADS_OK);
    #[allow(unsafe_code)]
    let AdsPluginOpsV1::Connector(p_ops) =
        (unsafe { validate_plugin_descriptor_v1_4(&p_desc, PluginKind::Connector) }).unwrap()
    else {
        panic!("expected connector ops");
    };
    let mut p_state = ptr::null_mut();
    #[allow(unsafe_code)]
    let p_init_st =
        unsafe { p_desc.init.unwrap()(&raw const host_table, ptr::null(), 0, &raw mut p_state) };
    assert_eq!(p_init_st, ADS_OK);
    #[allow(unsafe_code)]
    let p_caps_st = unsafe { p_ops.get_capabilities.unwrap()(p_state, &raw mut caps) };
    assert_eq!(p_caps_st, ADS_ERR_INTERNAL_PANIC);
    #[allow(unsafe_code)]
    let p_tc_st = unsafe {
        p_ops.test_connection.unwrap()(
            p_state,
            &raw const host_table,
            ptr::null_mut(),
            None,
            &raw mut detail_slice,
        )
    };
    assert_eq!(p_tc_st, ADS_ERR_INTERNAL_PANIC);
    #[allow(unsafe_code)]
    let p_disc_st = unsafe {
        p_ops.discover_v2.unwrap()(
            p_state,
            &raw const host_table,
            &raw const dctx,
            &raw const dcb,
        )
    };
    assert_eq!(p_disc_st, ADS_ERR_INTERNAL_PANIC);
    let mut p_handle = ptr::null_mut();
    #[allow(unsafe_code)]
    let p_open_panic_st = unsafe {
        p_ops.open_object_v2.unwrap()(
            p_state,
            &raw const host_table,
            key.as_ptr().cast(),
            key.len(),
            &raw const good_opts,
            &raw mut p_handle,
        )
    };
    assert_eq!(p_open_panic_st, ADS_ERR_INTERNAL_PANIC);
    assert!(p_handle.is_null());

    // Open a valid handle on the panicking connector to test handle-bound panicking trampolines.
    let ok_handle_key = "ok-handle";
    #[allow(unsafe_code)]
    let p_open_ok_st = unsafe {
        p_ops.open_object_v2.unwrap()(
            p_state,
            &raw const host_table,
            ok_handle_key.as_ptr().cast(),
            ok_handle_key.len(),
            &raw const good_opts,
            &raw mut p_handle,
        )
    };
    assert_eq!(p_open_ok_st, ADS_OK);
    #[allow(unsafe_code)]
    let p_meta_st = unsafe { p_ops.get_object_meta.unwrap()(p_state, p_handle, &raw mut meta) };
    assert_eq!(p_meta_st, ADS_ERR_INTERNAL_PANIC);
    #[allow(unsafe_code)]
    let p_read_st = unsafe {
        p_ops.read_bytes.unwrap()(p_state, p_handle, read_buf.as_mut_ptr(), 4, &raw mut nread)
    };
    assert_eq!(p_read_st, ADS_ERR_INTERNAL_PANIC);
    #[allow(unsafe_code)]
    let p_read_at_st = unsafe {
        p_ops.read_bytes_at.unwrap()(
            p_state,
            p_handle,
            0,
            read_buf.as_mut_ptr(),
            4,
            &raw mut nread,
        )
    };
    assert_eq!(p_read_at_st, ADS_ERR_INTERNAL_PANIC);
    #[allow(unsafe_code)]
    let p_batch_st = unsafe {
        p_ops.next_row_batch_v2.unwrap()(
            p_state,
            p_handle,
            &raw mut rows_ptr,
            &raw mut row_count,
            &raw mut cursor_ptr,
            &raw mut cursor_len,
        )
    };
    assert_eq!(p_batch_st, ADS_ERR_INTERNAL_PANIC);
    #[allow(unsafe_code)]
    unsafe {
        p_ops.close_object.unwrap()(p_state, p_handle);
    }
    #[allow(unsafe_code)]
    let p_write_st = unsafe {
        p_ops.write_object.unwrap()(
            p_state,
            &raw const host_table,
            &raw const write_req,
            &raw mut write_res,
        )
    };
    assert_eq!(p_write_st, ADS_ERR_INTERNAL_PANIC);
    #[allow(unsafe_code)]
    let p_res_st = unsafe {
        p_ops.resolve_uri_to_key.unwrap()(
            p_state,
            uri.as_ptr().cast(),
            uri.len(),
            &raw mut key_slice,
        )
    };
    assert_eq!(p_res_st, ADS_ERR_INTERNAL_PANIC);
    #[allow(unsafe_code)]
    unsafe {
        p_desc.shutdown.unwrap()(p_state);
    }
}

struct OcrFlagInspectExtractor;

impl NativePlugin for OcrFlagInspectExtractor {
    fn init(_host: &HostContext<'_>, _cfg_json: &[u8]) -> SdkResult<Self> {
        Ok(Self)
    }
}

impl ExtractorPlugin for OcrFlagInspectExtractor {
    fn probe(&self, _info: &ProbeInfo<'_>) -> SdkResult<ExtractorTierScore> {
        Ok(ExtractorTierScore::supported(ProbeMatch::Magic, 100))
    }

    fn extract_stream(
        &self,
        _host: &HostContext<'_>,
        _source: &mut ExtractorSource<'_>,
        _sink: &mut ExtractorSink<'_>,
    ) -> SdkResult<()> {
        Ok(())
    }

    fn extract_stream_v2(
        &self,
        _host: &HostContext<'_>,
        _source: &mut ExtractorSource<'_>,
        ctx: &ExtractContext<'_>,
        sink: &mut ExtractorSink<'_>,
    ) -> SdkResult<ExtractOutcome> {
        let text = if ctx.ocr_available {
            "ocr=true"
        } else {
            "ocr=false"
        };
        sink.emit_chunk_v2(text, Some(0), Some("utf-8"), None)?;
        Ok(ExtractOutcome::Completed {
            estimated: false,
            encoding: Some(String::from("utf-8")),
            detected_format: None,
        })
    }
}

ads_plugin_sdk::export_native_plugin!(
    entry: test_ocr_flag_extractor_entry_v1,
    kind: extractor,
    plugin: OcrFlagInspectExtractor,
    id: "test.extractor.ocr-flag",
    version: "1.2.0",
    flags: ads_plugin_sdk::ADS_ABI_MINOR_V1_2,
);

#[test]
#[allow(clippy::too_many_lines)]
fn extractor_v1_2_decodes_ocr_available_flag_from_extract_context() {
    #[allow(unsafe_code)]
    unsafe extern "C" fn capture_emit_chunk_v2(
        ctx: *mut c_void,
        utf8_ptr: *const u8,
        utf8_len: usize,
        _base_offset: u64,
        _has_base_offset: u8,
        _encoding_utf8: *const c_char,
        _encoding_len: usize,
        _offset_map: *const ads_plugin::AdsOffsetMapV1_2,
    ) -> i32 {
        let chunks = unsafe { &mut *(ctx.cast::<Vec<String>>()) };
        let bytes = unsafe { std::slice::from_raw_parts(utf8_ptr, utf8_len) };
        chunks.push(String::from_utf8(bytes.to_vec()).expect("utf-8"));
        ADS_OK
    }

    let gov = governor_with_1mib_compute_scratch();
    let host = AdsHostApi::for_kind(gov, PluginKind::Extractor);
    let host_table = host.v1_table();

    let mut desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let entry_st =
        unsafe { test_ocr_flag_extractor_entry_v1(&raw const host_table, &raw mut desc) };
    assert_eq!(entry_st, ADS_OK);
    #[allow(unsafe_code)]
    let AdsPluginOpsV1::Extractor(ops) =
        // SAFETY: descriptor was populated by our own `export_native_plugin!`.
        (unsafe { validate_plugin_descriptor_v1_2(&desc, PluginKind::Extractor) })
            .expect("valid v1.2 extractor descriptor")
    else {
        panic!("expected extractor ops");
    };

    let mut state: *mut c_void = ptr::null_mut();
    #[allow(unsafe_code)]
    let init_st =
        unsafe { desc.init.unwrap()(&raw const host_table, ptr::null(), 0, &raw mut state) };
    assert_eq!(init_st, ADS_OK);

    let mut read_pos = 0usize;
    #[allow(clippy::cast_possible_truncation)]
    let source = AdsExtractorSourceV1 {
        struct_size: size_of::<AdsExtractorSourceV1>() as u32,
        has_total_len: 1,
        is_random_access: 1,
        reserved: [0; 2],
        source_ctx: (&raw mut read_pos).cast(),
        total_len: 5,
        read: Some(mock_read),
        read_at: Some(mock_read_at),
    };

    for (flags, expected) in [
        (0u32, "ocr=false"),
        (
            ads_plugin_sdk::ADS_EXTRACT_CTX_FLAG_OCR_AVAILABLE,
            "ocr=true",
        ),
    ] {
        let mut chunks: Vec<String> = Vec::new();
        let sink = AdsExtractorSinkV1 {
            struct_size: ADS_EXTRACTOR_SINK_V1_2_STRUCT_SIZE,
            reserved: 0,
            sink_ctx: (&raw mut chunks).cast(),
            emit_chunk: Some(mock_emit_chunk),
            push_locator: Some(mock_push_locator),
            pop_locator: Some(mock_pop_locator),
            open_child_stream: Some(mock_open_child_stream),
            emit_record_batch: Some(mock_emit_record_batch),
            escalate: Some(mock_escalate),
            check_cancelled: Some(mock_check_cancelled),
            emit_chunk_v2: Some(capture_emit_chunk_v2),
            push_locator_v2: None,
            open_child_stream_v2: None,
            emit_record_batch_v2: None,
            emit_progress: None,
            skip: None,
        };
        let ctx = AdsExtractContextV1_2 {
            struct_size: ADS_EXTRACT_CONTEXT_V1_2_STRUCT_SIZE,
            read_plan_kind: ADS_READ_PLAN_FULL,
            fast_scan_seed: 0,
            fast_scan_num_windows: 0,
            fast_scan_window_size: 0,
            max_depth: 8,
            current_depth: 0,
            max_entries: 1000,
            max_expanded_bytes: 1024 * 1024,
            min_ratio_check_bytes: 1024,
            max_expansion_ratio: 100,
            max_cpu_threads: 1,
            flags,
            file_name_utf8: ptr::null(),
            file_name_len: 0,
            extension_utf8: ptr::null(),
            extension_len: 0,
            mime_hint_utf8: ptr::null(),
            mime_hint_len: 0,
        };
        let mut outcome = AdsExtractOutcomeV1_2 {
            struct_size: ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE,
            kind: 0,
            estimated: 0,
            reserved: [0; 3],
            skip_reason_code: 0,
            escalate_reason_code: 0,
            reserved2: 0,
            encoding_utf8: ptr::null(),
            encoding_len: 0,
            detected_format_utf8: ptr::null(),
            detected_format_len: 0,
            detail_utf8: ptr::null(),
            detail_len: 0,
        };

        #[allow(unsafe_code)]
        let st = unsafe {
            ops.extract_stream_v2.unwrap()(
                state,
                &raw const host_table,
                &raw const source,
                &raw const ctx,
                &raw const sink,
                &raw mut outcome,
            )
        };
        assert_eq!(st, ADS_OK);
        assert_eq!(chunks, vec![String::from(expected)]);
    }

    #[allow(unsafe_code)]
    unsafe {
        desc.shutdown.unwrap()(state);
    }
}

// ---------------------------------------------------------------------------
// Connector ABI v1.5 Tests (list_children + selected_roots_json)
// ---------------------------------------------------------------------------

static LAST_V15_PAGE_SIZE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

struct V15ConnectorState {
    last_selected_roots: std::sync::Mutex<Vec<String>>,
}

impl NativePlugin for V15ConnectorState {
    fn init(_host: &HostContext<'_>, _cfg_json: &[u8]) -> SdkResult<Self> {
        Ok(Self {
            last_selected_roots: std::sync::Mutex::new(Vec::new()),
        })
    }
}

impl ConnectorPlugin for V15ConnectorState {
    type ObjectHandle = ();

    fn discover(&self, _callbacks: &mut DiscoverCallbacks<'_>) -> SdkResult<()> {
        Ok(())
    }

    fn open_object(&self, _opaque_key: &str, _mode: ConnectorOpenMode) -> SdkResult<()> {
        Ok(())
    }

    fn next_row_batch(&self, _handle: &mut ()) -> SdkResult<Option<Vec<OwnedRecordRow>>> {
        Ok(None)
    }

    fn fetch_locator_slice(
        &self,
        _uri: &str,
        _segments_json: &[u8],
        _out_buf: &mut MutableSlice<'_>,
    ) -> SdkResult<()> {
        Err(SdkError::unsupported("not used"))
    }

    fn capabilities(&self) -> ads_plugin_sdk::ConnectorCapabilities {
        ads_plugin_sdk::ConnectorCapabilities::default()
            .with_list_children(true)
            .with_multi_root(true)
    }

    fn discover_v2(
        &self,
        _host: &HostContext<'_>,
        ctx: &ads_plugin_sdk::ConnectorDiscoverContext<'_>,
        callbacks: &mut DiscoverCallbacks<'_>,
    ) -> SdkResult<()> {
        (*self.last_selected_roots.lock().unwrap()).clone_from(&ctx.selected_roots);
        for root in &ctx.selected_roots {
            callbacks.emit_object(&DiscoveredObject {
                uri: root,
                source_id: "src-v15",
                total_bytes: 10,
                mtime_ns: None,
                file_name: None,
                extension: None,
                mime_hint: None,
                opaque_key: root,
                etag_or_inode: None,
                content_sha256: None,
            })?;
        }
        Ok(())
    }

    fn list_children(
        &self,
        _host: &HostContext<'_>,
        req: &ads_plugin_sdk::ConnectorListRequest<'_>,
        cancel: &ads_plugin_sdk::ConnectorCallCancel<'_>,
    ) -> SdkResult<ads_plugin_sdk::ConnectorListPage> {
        LAST_V15_PAGE_SIZE.store(req.page_size, Ordering::SeqCst);
        assert!(req.parent_key != Some("panic_now"), "boom list_children");
        if cancel.is_cancelled() {
            return Err(SdkError::cancelled("list_children cancelled"));
        }

        let all = vec![
            ads_plugin_sdk::ConnectorChildEntry {
                kind: ads_plugin_sdk::ConnectorChildKind::Dir,
                has_children_hint: ads_plugin_sdk::ConnectorHasChildrenHint::True,
                item_count_hint: Some(12),
                size_bytes: None,
                opaque_key: String::from("hr/"),
                display_name: String::from("hr"),
            },
            ads_plugin_sdk::ConnectorChildEntry {
                kind: ads_plugin_sdk::ConnectorChildKind::Dir,
                has_children_hint: ads_plugin_sdk::ConnectorHasChildrenHint::True,
                item_count_hint: Some(5),
                size_bytes: None,
                opaque_key: String::from("finance/"),
                display_name: String::from("finance"),
            },
            ads_plugin_sdk::ConnectorChildEntry {
                kind: ads_plugin_sdk::ConnectorChildKind::File,
                has_children_hint: ads_plugin_sdk::ConnectorHasChildrenHint::False,
                item_count_hint: None,
                size_bytes: Some(4096),
                opaque_key: String::from("readme.txt"),
                display_name: String::from("readme.txt"),
            },
        ];

        let filtered: Vec<_> = all
            .into_iter()
            .filter(|e| {
                req.prefix_filter
                    .is_none_or(|pfx| e.display_name.starts_with(pfx))
            })
            .collect();

        let start = req
            .cursor
            .and_then(|c| c.parse::<usize>().ok())
            .unwrap_or(0);
        let limit = req.page_size as usize;
        let end = (start + limit).min(filtered.len());
        let entries = if start < filtered.len() {
            filtered[start..end].to_vec()
        } else {
            Vec::new()
        };
        let truncated = end < filtered.len();
        let next_cursor = truncated.then(|| end.to_string());

        Ok(ads_plugin_sdk::ConnectorListPage {
            entries,
            next_cursor,
            truncated,
        })
    }
}

ads_plugin_sdk::export_native_plugin!(
    entry: v15_connector_entry_v1,
    kind: connector,
    plugin: V15ConnectorState,
    id: "test.v15.sdk.connector",
    version: "1.5.0",
);

#[test]
#[allow(
    unsafe_code,
    clippy::too_many_lines,
    clippy::items_after_statements,
    clippy::similar_names
)]
fn connector_v1_5_list_children_and_selected_roots_end_to_end() {
    use ads_plugin::native_abi::{
        ADS_ABI_MINOR_V1_5, ADS_CONNECTOR_CAP_LIST_CHILDREN, ADS_CONNECTOR_CAP_MULTI_ROOT,
        ADS_CONNECTOR_CHILD_KIND_DIR, ADS_CONNECTOR_CHILD_KIND_FILE,
        ADS_CONNECTOR_DISCOVER_CTX_V1_4_STRUCT_SIZE, ADS_CONNECTOR_DISCOVER_CTX_V1_5_STRUCT_SIZE,
        ADS_CONNECTOR_HAS_CHILDREN_FALSE, ADS_CONNECTOR_HAS_CHILDREN_TRUE,
        ADS_CONNECTOR_LIST_CALLBACKS_V1_5_STRUCT_SIZE, ADS_CONNECTOR_LIST_REQ_V1_5_STRUCT_SIZE,
        ADS_CONNECTOR_OPS_V1_5_STRUCT_SIZE, ADS_ERR_CANCELLED, AdsConnectorCapabilitiesV1_4,
        AdsConnectorChildEntryV1_5, AdsConnectorDiscoverCtxV1_4, AdsConnectorListCallbacksV1_5,
        AdsConnectorListReqV1_5, validate_connector_ops_for_capabilities,
        validate_plugin_descriptor_v1_5,
    };

    type CapturedEntry = (u32, u8, Option<u64>, Option<u64>, String, String);

    struct ListCapture {
        entries: Vec<CapturedEntry>,
        next_cursor: Option<String>,
        truncated: bool,
        stop_after: Option<usize>,
    }

    #[allow(unsafe_code)]
    unsafe extern "C" fn on_entry_cb(
        ctx: *mut c_void,
        entry: *const AdsConnectorChildEntryV1_5,
    ) -> u8 {
        let cap = unsafe { &mut *ctx.cast::<ListCapture>() };
        let e = unsafe { &*entry };
        let key = unsafe { slice_to_str(e.opaque_key_utf8, e.opaque_key_len) }.to_owned();
        let name = unsafe { slice_to_str(e.display_name_utf8, e.display_name_len) }.to_owned();
        let count = (e.has_item_count_hint != 0).then_some(e.item_count_hint);
        let size = (e.has_size_bytes != 0).then_some(e.size_bytes);
        cap.entries
            .push((e.entry_kind, e.has_children_hint, count, size, key, name));
        u8::from(cap.stop_after.is_none_or(|n| cap.entries.len() < n))
    }

    #[allow(unsafe_code)]
    unsafe extern "C" fn on_page_end_cb(
        ctx: *mut c_void,
        next_cursor_utf8: *const c_char,
        next_cursor_len: usize,
        truncated: u8,
    ) {
        let cap = unsafe { &mut *ctx.cast::<ListCapture>() };
        cap.next_cursor = if next_cursor_utf8.is_null() || next_cursor_len == 0 {
            None
        } else {
            Some(unsafe { slice_to_str(next_cursor_utf8, next_cursor_len) }.to_owned())
        };
        cap.truncated = truncated != 0;
    }

    #[allow(unsafe_code)]
    unsafe extern "C" fn cancel_cb(ctx: *mut c_void) -> u8 {
        let flag = unsafe { &*ctx.cast::<AtomicBool>() };
        u8::from(flag.load(Ordering::SeqCst))
    }

    let host = AdsHostApi::for_kind(governor_with_1mib_compute_scratch(), PluginKind::Connector);
    let host_table = host.v1_table();

    let mut desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let entry_st = unsafe { v15_connector_entry_v1(&raw const host_table, &raw mut desc) };
    assert_eq!(entry_st, ADS_OK);
    assert_eq!(desc.flags, ADS_ABI_MINOR_V1_5);

    #[allow(unsafe_code)]
    let AdsPluginOpsV1::Connector(ops) =
        (unsafe { validate_plugin_descriptor_v1_5(&desc, PluginKind::Connector) })
            .expect("v1.5 descriptor must validate")
    else {
        panic!("expected connector ops");
    };
    assert_eq!(ops.struct_size, ADS_CONNECTOR_OPS_V1_5_STRUCT_SIZE);
    assert!(ops.list_children.is_some());

    let mut state = ptr::null_mut();
    #[allow(unsafe_code)]
    let init_st =
        unsafe { desc.init.unwrap()(&raw const host_table, ptr::null(), 0, &raw mut state) };
    assert_eq!(init_st, ADS_OK);

    // Capabilities include LIST_CHILDREN and MULTI_ROOT
    let mut caps = AdsConnectorCapabilitiesV1_4 {
        struct_size: 0,
        cap_flags: 0,
        max_concurrent_opens: 0,
        reserved: 0,
        uri_schemes_utf8: ptr::null(),
        uri_schemes_len: 0,
    };
    assert_eq!(
        unsafe { ops.get_capabilities.unwrap()(state, &raw mut caps) },
        ADS_OK
    );
    assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_LIST_CHILDREN, 0);
    assert_ne!(caps.cap_flags & ADS_CONNECTOR_CAP_MULTI_ROOT, 0);
    validate_connector_ops_for_capabilities(&ops, caps.cap_flags).expect("v1.5 caps must validate");

    let list_fn = ops.list_children.unwrap();

    // 1. page_size = 0 normalizes to 200 and returns all 3 entries
    let mut cap = ListCapture {
        entries: Vec::new(),
        next_cursor: None,
        truncated: false,
        stop_after: None,
    };
    let req = AdsConnectorListReqV1_5 {
        struct_size: ADS_CONNECTOR_LIST_REQ_V1_5_STRUCT_SIZE,
        page_size: 0,
        parent_key_utf8: ptr::null(),
        parent_key_len: 0,
        prefix_filter_utf8: ptr::null(),
        prefix_filter_len: 0,
        cursor_utf8: ptr::null(),
        cursor_len: 0,
        cancel_ctx: ptr::null_mut(),
        check_cancelled: None,
    };
    let cb = AdsConnectorListCallbacksV1_5 {
        struct_size: ADS_CONNECTOR_LIST_CALLBACKS_V1_5_STRUCT_SIZE,
        _reserved: 0,
        ctx: (&raw mut cap).cast::<c_void>(),
        on_entry: Some(on_entry_cb),
        on_page_end: Some(on_page_end_cb),
    };
    LAST_V15_PAGE_SIZE.store(0, Ordering::SeqCst);
    assert_eq!(
        unsafe { list_fn(state, &raw const host_table, &raw const req, &raw const cb) },
        ADS_OK
    );
    assert_eq!(LAST_V15_PAGE_SIZE.load(Ordering::SeqCst), 200);
    assert_eq!(cap.entries.len(), 3);

    // 1b. NULL host pointer is accepted (matching v1.4 trampolines where HostContext::from_raw accepts NULL)
    let mut cap_null_host = ListCapture {
        entries: Vec::new(),
        next_cursor: None,
        truncated: false,
        stop_after: None,
    };
    let cb_null_host = AdsConnectorListCallbacksV1_5 {
        ctx: (&raw mut cap_null_host).cast::<c_void>(),
        ..cb
    };
    assert_eq!(
        unsafe { list_fn(state, ptr::null(), &raw const req, &raw const cb_null_host) },
        ADS_OK
    );
    assert_eq!(cap_null_host.entries.len(), 3);
    assert_eq!(cap.entries[0].0, ADS_CONNECTOR_CHILD_KIND_DIR);
    assert_eq!(cap.entries[0].1, ADS_CONNECTOR_HAS_CHILDREN_TRUE);
    assert_eq!(cap.entries[0].2, Some(12));
    assert_eq!(cap.entries[0].4, "hr/");
    assert_eq!(cap.entries[2].0, ADS_CONNECTOR_CHILD_KIND_FILE);
    assert_eq!(cap.entries[2].1, ADS_CONNECTOR_HAS_CHILDREN_FALSE);
    assert_eq!(cap.entries[2].3, Some(4096));
    assert!(!cap.truncated);
    assert!(cap.next_cursor.is_none());

    // 2. Pagination: page_size = 2 -> first 2 entries + next_cursor "2" -> second page returns 1
    let mut cap1 = ListCapture {
        entries: Vec::new(),
        next_cursor: None,
        truncated: false,
        stop_after: None,
    };
    let req1 = AdsConnectorListReqV1_5 {
        page_size: 2,
        ..req
    };
    let cb1 = AdsConnectorListCallbacksV1_5 {
        ctx: (&raw mut cap1).cast::<c_void>(),
        ..cb
    };
    assert_eq!(
        unsafe {
            list_fn(
                state,
                &raw const host_table,
                &raw const req1,
                &raw const cb1,
            )
        },
        ADS_OK
    );
    assert_eq!(cap1.entries.len(), 2);
    assert!(cap1.truncated);
    assert_eq!(cap1.next_cursor.as_deref(), Some("2"));

    let cursor_str = cap1.next_cursor.as_deref().unwrap();
    let mut cap2 = ListCapture {
        entries: Vec::new(),
        next_cursor: None,
        truncated: false,
        stop_after: None,
    };
    let req2 = AdsConnectorListReqV1_5 {
        page_size: 2,
        cursor_utf8: cursor_str.as_ptr().cast::<c_char>(),
        cursor_len: cursor_str.len(),
        ..req
    };
    let cb2 = AdsConnectorListCallbacksV1_5 {
        ctx: (&raw mut cap2).cast::<c_void>(),
        ..cb
    };
    assert_eq!(
        unsafe {
            list_fn(
                state,
                &raw const host_table,
                &raw const req2,
                &raw const cb2,
            )
        },
        ADS_OK
    );
    assert_eq!(cap2.entries.len(), 1);
    assert_eq!(cap2.entries[0].4, "readme.txt");
    assert!(!cap2.truncated);

    // 3. prefix_filter
    let pfx = "fin";
    let mut cap_pfx = ListCapture {
        entries: Vec::new(),
        next_cursor: None,
        truncated: false,
        stop_after: None,
    };
    let req_pfx = AdsConnectorListReqV1_5 {
        prefix_filter_utf8: pfx.as_ptr().cast::<c_char>(),
        prefix_filter_len: pfx.len(),
        ..req
    };
    let cb_pfx = AdsConnectorListCallbacksV1_5 {
        ctx: (&raw mut cap_pfx).cast::<c_void>(),
        ..cb
    };
    assert_eq!(
        unsafe {
            list_fn(
                state,
                &raw const host_table,
                &raw const req_pfx,
                &raw const cb_pfx,
            )
        },
        ADS_OK
    );
    assert_eq!(cap_pfx.entries.len(), 1);
    assert_eq!(cap_pfx.entries[0].4, "finance/");

    // 4. Early stop when on_entry returns 0 (even when plugin page has next_cursor, cursor is cleared)
    let mut cap_early = ListCapture {
        entries: Vec::new(),
        next_cursor: None,
        truncated: false,
        stop_after: Some(1),
    };
    let req_early = AdsConnectorListReqV1_5 {
        page_size: 2,
        ..req
    };
    let cb_early = AdsConnectorListCallbacksV1_5 {
        ctx: (&raw mut cap_early).cast::<c_void>(),
        ..cb
    };
    assert_eq!(
        unsafe {
            list_fn(
                state,
                &raw const host_table,
                &raw const req_early,
                &raw const cb_early,
            )
        },
        ADS_OK
    );
    assert_eq!(cap_early.entries.len(), 1);
    assert!(cap_early.truncated);
    assert!(
        cap_early.next_cursor.is_none(),
        "early stop must clear next_cursor so host does not skip un-emitted entries"
    );

    // 5. Validation errors: page_size = 1001, cursor > 4096, null callbacks, bad struct_size
    let req_big_page = AdsConnectorListReqV1_5 {
        page_size: 1001,
        ..req
    };
    assert_eq!(
        unsafe {
            list_fn(
                state,
                &raw const host_table,
                &raw const req_big_page,
                &raw const cb,
            )
        },
        ADS_ERR_INVALID_ARGUMENT
    );

    let big_cursor = "c".repeat(4097);
    let req_big_cursor = AdsConnectorListReqV1_5 {
        cursor_utf8: big_cursor.as_ptr().cast::<c_char>(),
        cursor_len: big_cursor.len(),
        ..req
    };
    assert_eq!(
        unsafe {
            list_fn(
                state,
                &raw const host_table,
                &raw const req_big_cursor,
                &raw const cb,
            )
        },
        ADS_ERR_INVALID_ARGUMENT
    );

    let cb_null_entry = AdsConnectorListCallbacksV1_5 {
        on_entry: None,
        ..cb
    };
    assert_eq!(
        unsafe {
            list_fn(
                state,
                &raw const host_table,
                &raw const req,
                &raw const cb_null_entry,
            )
        },
        ADS_ERR_INVALID_ARGUMENT
    );

    let req_bad_size = AdsConnectorListReqV1_5 {
        struct_size: 8,
        ..req
    };
    assert_eq!(
        unsafe {
            list_fn(
                state,
                &raw const host_table,
                &raw const req_bad_size,
                &raw const cb,
            )
        },
        ADS_ERR_INVALID_STRUCT_SIZE
    );

    // 6. Cancellation -> ADS_ERR_CANCELLED
    let cancelled = AtomicBool::new(true);
    let req_cancel = AdsConnectorListReqV1_5 {
        cancel_ctx: (&raw const cancelled).cast_mut().cast::<c_void>(),
        check_cancelled: Some(cancel_cb),
        ..req
    };
    assert_eq!(
        unsafe {
            list_fn(
                state,
                &raw const host_table,
                &raw const req_cancel,
                &raw const cb,
            )
        },
        ADS_ERR_CANCELLED
    );

    // 7. catch_unwind on panic -> ADS_ERR_INTERNAL_PANIC
    let panic_key = "panic_now";
    let req_panic = AdsConnectorListReqV1_5 {
        parent_key_utf8: panic_key.as_ptr().cast::<c_char>(),
        parent_key_len: panic_key.len(),
        ..req
    };
    assert_eq!(
        unsafe {
            list_fn(
                state,
                &raw const host_table,
                &raw const req_panic,
                &raw const cb,
            )
        },
        ADS_ERR_INTERNAL_PANIC
    );

    // 8. Default list_children on V14ConnectorState -> ADS_ERR_UNSUPPORTED
    let mut v14_desc = AdsPluginDescriptorV1::pre_populated();
    assert_eq!(
        unsafe { v14_connector_entry_v1(&raw const host_table, &raw mut v14_desc) },
        ADS_OK
    );
    let AdsPluginOpsV1::Connector(v14_ops) =
        (unsafe { validate_plugin_descriptor_v1_5(&v14_desc, PluginKind::Connector) }).unwrap()
    else {
        panic!("expected connector ops");
    };
    let mut v14_state = ptr::null_mut();
    assert_eq!(
        unsafe {
            v14_desc.init.unwrap()(&raw const host_table, ptr::null(), 0, &raw mut v14_state)
        },
        ADS_OK
    );
    assert_eq!(
        unsafe {
            v14_ops.list_children.unwrap()(
                v14_state,
                &raw const host_table,
                &raw const req,
                &raw const cb,
            )
        },
        ADS_ERR_UNSUPPORTED
    );
    unsafe {
        v14_desc.shutdown.unwrap()(v14_state);
    }

    // 9. discover_v2 reading selected_roots_json (v1.4 host vs v1.5 host vs invalid JSON/limits)
    let mut emitted_roots: Vec<String> = Vec::new();
    unsafe extern "C" fn capture_root_obj(
        ctx: *mut c_void,
        obj: *const AdsDiscoveredObjectV1,
    ) -> i32 {
        let out = unsafe { &mut *ctx.cast::<Vec<String>>() };
        let o = unsafe { &*obj };
        out.push(unsafe { slice_to_str(o.opaque_key_utf8, o.opaque_key_len) }.to_owned());
        ADS_OK
    }
    let discover_cb = AdsDiscoverCallbacksV1 {
        struct_size: u32::try_from(size_of::<AdsDiscoverCallbacksV1>()).unwrap(),
        reserved: 0,
        ctx: (&raw mut emitted_roots).cast::<c_void>(),
        on_object: Some(capture_root_obj),
        on_skipped: None,
        on_error: None,
        check_cancelled: None,
    };

    // 9a. v1.4 host (struct_size == V1_4): ignores tail even if non-null garbage
    let roots_json = r#"["hr/","finance/2026","dir\"quoted"]"#;
    let ctx_v14 = AdsConnectorDiscoverCtxV1_4 {
        struct_size: ADS_CONNECTOR_DISCOVER_CTX_V1_4_STRUCT_SIZE,
        read_plan_kind: ADS_READ_PLAN_FULL,
        max_file_size_bytes: 0,
        include_globs_json_utf8: ptr::null(),
        include_globs_json_len: 0,
        exclude_globs_json_utf8: ptr::null(),
        exclude_globs_json_len: 0,
        selected_roots_json_utf8: roots_json.as_ptr().cast::<c_char>(),
        selected_roots_json_len: roots_json.len(),
    };
    assert_eq!(
        unsafe {
            ops.discover_v2.unwrap()(
                state,
                &raw const host_table,
                &raw const ctx_v14,
                &raw const discover_cb,
            )
        },
        ADS_OK
    );
    assert_eq!(emitted_roots, Vec::<String>::new());

    // 9b. v1.5 host (struct_size == V1_5): parses selected_roots_json
    let ctx_v15 = AdsConnectorDiscoverCtxV1_4 {
        struct_size: ADS_CONNECTOR_DISCOVER_CTX_V1_5_STRUCT_SIZE,
        ..ctx_v14
    };
    assert_eq!(
        unsafe {
            ops.discover_v2.unwrap()(
                state,
                &raw const host_table,
                &raw const ctx_v15,
                &raw const discover_cb,
            )
        },
        ADS_OK
    );
    assert_eq!(emitted_roots, vec!["hr/", "finance/2026", "dir\"quoted"]);

    // 9c. Invalid JSON -> ADS_ERR_INVALID_ARGUMENT
    let bad_json = r#"{"not":"an array"}"#;
    let ctx_bad_json = AdsConnectorDiscoverCtxV1_4 {
        selected_roots_json_utf8: bad_json.as_ptr().cast::<c_char>(),
        selected_roots_json_len: bad_json.len(),
        ..ctx_v15
    };
    assert_eq!(
        unsafe {
            ops.discover_v2.unwrap()(
                state,
                &raw const host_table,
                &raw const ctx_bad_json,
                &raw const discover_cb,
            )
        },
        ADS_ERR_INVALID_ARGUMENT
    );

    // 9d. > 256 roots -> ADS_ERR_INVALID_ARGUMENT
    let too_many_roots = format!(
        "[{}]",
        (0..257)
            .map(|i| format!("\"r{i}\""))
            .collect::<Vec<_>>()
            .join(",")
    );
    let ctx_too_many = AdsConnectorDiscoverCtxV1_4 {
        selected_roots_json_utf8: too_many_roots.as_ptr().cast::<c_char>(),
        selected_roots_json_len: too_many_roots.len(),
        ..ctx_v15
    };
    assert_eq!(
        unsafe {
            ops.discover_v2.unwrap()(
                state,
                &raw const host_table,
                &raw const ctx_too_many,
                &raw const discover_cb,
            )
        },
        ADS_ERR_INVALID_ARGUMENT
    );

    // 9e. > 64 KiB JSON -> ADS_ERR_INVALID_ARGUMENT
    let huge_json = format!("[\"{}\"]", "a".repeat(65 * 1024));
    let ctx_huge = AdsConnectorDiscoverCtxV1_4 {
        selected_roots_json_utf8: huge_json.as_ptr().cast::<c_char>(),
        selected_roots_json_len: huge_json.len(),
        ..ctx_v15
    };
    assert_eq!(
        unsafe {
            ops.discover_v2.unwrap()(
                state,
                &raw const host_table,
                &raw const ctx_huge,
                &raw const discover_cb,
            )
        },
        ADS_ERR_INVALID_ARGUMENT
    );

    #[allow(unsafe_code)]
    unsafe {
        desc.shutdown.unwrap()(state);
    }
}
