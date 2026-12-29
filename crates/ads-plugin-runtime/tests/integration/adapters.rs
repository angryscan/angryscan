use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use ads_config::Localizer;
use ads_detect::DetectionPlan;
use ads_export::{ExportFormatSelector, ExporterRegistry, PostScanExportOptions, PostScanExporter};
use ads_extract::{
    AttemptEmitter, ChildStreamData, ExtractContext, ExtractError, ExtractEvent, ExtractInput,
    ExtractOutcome, ExtractRouteOutcome, ExtractSink, ExtractorRegistry, ExtractorTier,
    FormatExtractor, ProbeInfo, RandomAccessSource,
};
use ads_extract_reveal::FormatLocatorResolver;
use ads_mask::MaskConfig;
use ads_mem::{AntiBombLimits, MemoryGovernor, MemoryProfile, QuotaError};
use ads_pack::{
    ADSPACK_MAGIC, Pack, PackLoadLimits, PackSourceKind, RecognizerSpec, ScoringConfig, TrustStore,
    compute_pack_key_id,
};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_plugin::PluginError;
use ads_plugin_runtime::{
    ExporterRuntimeBackend, ExporterRuntimeSession, ExtractorRuntimeBackend, PluginExporterAdapter,
    PluginExtractorAdapter, PluginLocatorDelegate, RuntimeChildStream, RuntimeExportDistinct,
    RuntimeExportFinding, RuntimeExportObject, RuntimeExportObjectStatus, RuntimeExportSink,
    RuntimeExtractContext, RuntimeExtractOutcome, RuntimeExtractorCapabilities,
    RuntimeExtractorSink, RuntimeExtractorSource, RuntimeExtractorTierScore, RuntimeProbeInfo,
    RuntimeProbeMatch, RuntimeProgressInfo, RuntimeResolvedLocatorText,
};
use ads_reveal::{
    ContextDisplayMode, LedgerMasterKey, RevealContextOutcome, RevealContextRequest,
    RevealContextService, SpanVerifyStatus,
};
use ads_sink::{
    ErrorKind, FindingBatch, FindingRecord, ObjectScanSummary, ObjectStatus, ResultSink, SkipReason,
};
use ads_store::{
    DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES, DetectorManifestEntry, ScanStore, ScanStoreConfig,
    ScanTrigger,
};
use ads_types::{
    FindingFlags, Hmac256, Locator, LocatorSegment, MaskedPreview, NORMALIZER_VERSION_V1,
    Normalizer, ReadPlan, Severity,
};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tempfile::TempDir;

fn test_governor() -> Arc<MemoryGovernor> {
    Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        64 * 1024 * 1024,
        None,
        2,
    ))
}

fn build_test_plan() -> (Arc<DetectionPlan>, Vec<Arc<Pack>>) {
    let sk = SigningKey::from_bytes(&[42u8; 32]);
    let scoring = ScoringConfig {
        prior: -1.0,
        report_threshold: 0.5,
        pattern_llr: 4.0,
        field_weights: BTreeMap::new(),
        context_weights: BTreeMap::new(),
        left_ctx: 0,
        right_ctx: 0,
        full_cell_llr: 0.0,
        field_token_weights: BTreeMap::new(),
        peer_detector_weights: BTreeMap::new(),
        high_recall_threshold: None,
        external_llr_weight: 1.0,
    };
    let dets = [
        cbor!({
            "key" => "global.contact.email",
            "version" => "1.0.0",
            "severity" => "medium",
            "category" => "contact",
            "jurisdiction" => "global",
            "pattern" => "[a-zA-Z0-9._-]{1,32}@[a-zA-Z0-9.-]{1,32}\\.[a-zA-Z]{2,8}",
            "capabilities_required" => [],
            "boundary" => ciborium::Value::serialized(&BoundaryRule::symmetric(BoundarySpec::None)).unwrap(),
            "normalizer" => ciborium::Value::serialized(&Normalizer::AsciiLower).unwrap(),
            "normalizer_version" => 1u64,
            "validators" => ciborium::Value::serialized(&Vec::<ValidatorSpec>::new()).unwrap(),
            "recognizer" => ciborium::Value::serialized(&RecognizerSpec::Regex).unwrap(),
            "scoring" => ciborium::Value::serialized(&scoring).unwrap(),
            "mask_default" => ciborium::Value::serialized(&MaskConfig::redact('*')).unwrap()
        })
        .unwrap(),
        cbor!({
            "key" => "global.payment.card",
            "version" => "1.0.0",
            "severity" => "high",
            "category" => "financial",
            "jurisdiction" => "global",
            "pattern" => "4276-[0-9]{4}-[0-9]{4}-[0-9]{4}",
            "capabilities_required" => [],
            "boundary" => ciborium::Value::serialized(&BoundaryRule::symmetric(BoundarySpec::None)).unwrap(),
            "normalizer" => ciborium::Value::serialized(&Normalizer::DigitsOnly).unwrap(),
            "normalizer_version" => 1u64,
            "validators" => ciborium::Value::serialized(&Vec::<ValidatorSpec>::new()).unwrap(),
            "recognizer" => ciborium::Value::serialized(&RecognizerSpec::Regex).unwrap(),
            "scoring" => ciborium::Value::serialized(&scoring).unwrap(),
            "mask_default" => ciborium::Value::serialized(&MaskConfig::redact('*')).unwrap()
        })
        .unwrap(),
    ];
    let dicts = InMemoryDictionaryProvider::new();
    let payload = cbor!({
        "pack_id" => "ads.test.runtime.adapters",
        "pack_version" => "1.0.0",
        "min_engine_abi" => 1u64,
        "detectors" => dets,
        "dictionaries" => ciborium::Value::serialized(&dicts).unwrap(),
        "locales" => ciborium::Value::serialized(&BTreeMap::<String, String>::new()).unwrap()
    })
    .unwrap();
    let mut cbor_bytes = Vec::new();
    ciborium::into_writer(&payload, &mut cbor_bytes).unwrap();
    let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);
    let vk = sk.verifying_key();
    let key_id = compute_pack_key_id(vk.as_bytes());
    let mut header = Vec::with_capacity(64);
    header.extend_from_slice(ADSPACK_MAGIC);
    header.extend_from_slice(&64u32.to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes());
    header.extend_from_slice(&key_id);
    header.extend_from_slice(&(cbor_bytes.len() as u64).to_le_bytes());
    header.extend_from_slice(&(compressed.len() as u64).to_le_bytes());
    let mut sign_input = Vec::with_capacity(header.len() + compressed.len());
    sign_input.extend_from_slice(&header);
    sign_input.extend_from_slice(&compressed);
    let sig = sk.sign(&sign_input);
    let mut pack_bytes = Vec::with_capacity(sign_input.len() + 64);
    pack_bytes.extend_from_slice(&header);
    pack_bytes.extend_from_slice(&sig.to_bytes());
    pack_bytes.extend_from_slice(&compressed);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(vk.as_bytes()).unwrap();
    let pack = Arc::new(Pack::from_bytes(&pack_bytes, &trust, &PackLoadLimits::default()).unwrap());
    let plan = Arc::new(
        DetectionPlan::from_sources(
            vec![(PackSourceKind::Builtin, Arc::clone(&pack))],
            &BTreeSet::new(),
        )
        .unwrap(),
    );
    (plan, vec![pack])
}

#[derive(Default)]
struct CaptureSink {
    chunks: Vec<String>,
    children: Vec<(String, u64)>,
    progress_count: usize,
}

impl ExtractSink for CaptureSink {
    fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        match event {
            ExtractEvent::TextChunk { text, .. } => self.chunks.push(text.into_owned()),
            ExtractEvent::ChildStream {
                entry_path, data, ..
            } => {
                let len = match data {
                    ChildStreamData::Bytes(b) => b.len() as u64,
                    ChildStreamData::RandomAccess(ra) => ra.len(),
                    ChildStreamData::Reader(_) => 0,
                };
                self.children.push((entry_path, len));
            }
            ExtractEvent::Progress { .. } => {
                self.progress_count += 1;
            }
            ExtractEvent::RecordBatch { .. } => {}
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 1. PluginExtractorAdapter: >4 MiB spill, ArchiveQuotaSession bomb, traversal
// ---------------------------------------------------------------------------

struct MockArchiveBackend {
    mode: MockArchiveMode,
}

#[derive(Clone, Copy)]
enum MockArchiveMode {
    LargeChild5MiB,
    TraversalEntry,
    BombExceedingRatio,
}

impl ExtractorRuntimeBackend for MockArchiveBackend {
    fn extractor_capabilities(
        &self,
        _cancel: Option<&AtomicBool>,
    ) -> Result<Option<RuntimeExtractorCapabilities>, PluginError> {
        Ok(Some(RuntimeExtractorCapabilities {
            format_name: String::from("rar"),
            supported_formats: vec![String::from("rar"), String::from("cab"), String::from("7z")],
            is_container: true,
            supports_fast_scan: false,
            supports_structured_records: false,
            supports_random_access_striping: false,
            requires_random_access: false,
            supports_reveal_resolve: true,
            supports_ocr: false,
        }))
    }

    fn probe(
        &self,
        info: &RuntimeProbeInfo,
        _cancel: Option<&AtomicBool>,
    ) -> Result<RuntimeExtractorTierScore, PluginError> {
        let matched = info.head.starts_with(b"Rar!");
        Ok(RuntimeExtractorTierScore {
            supported: matched,
            probe_match: if matched {
                RuntimeProbeMatch::Magic
            } else {
                RuntimeProbeMatch::None
            },
            confidence: if matched { 100 } else { 0 },
            tier: 150,
            priority: 100,
        })
    }

    fn extract_stream(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        _ctx: &RuntimeExtractContext,
        sink: &mut dyn RuntimeExtractorSink<'_>,
        _cancel: Option<&AtomicBool>,
    ) -> Result<RuntimeExtractOutcome, PluginError> {
        let mut buf = [0u8; 64];
        let _ = source.read(&mut buf)?;
        sink.emit_progress(&RuntimeProgressInfo {
            scanned_bytes_delta: 64,
            structural_unit: Some(String::from("entries")),
            current: 0,
            total: Some(1),
        })?;

        match self.mode {
            MockArchiveMode::LargeChild5MiB => {
                // Emit a 5 MiB (> 4 MiB spill threshold) child stream in 256 KiB chunks.
                let total = 5 * 1024 * 1024u64;
                let mut child = sink.open_child_stream("big.txt", Some(total), None, None)?;
                let chunk = vec![b'X'; 256 * 1024];
                for _ in 0..20 {
                    child.write(&chunk)?;
                }
                child.finish()?;
            }
            MockArchiveMode::TraversalEntry => {
                let _child = sink.open_child_stream("../evil.txt", Some(4), None, None)?;
            }
            MockArchiveMode::BombExceedingRatio => {
                // Only 64 bytes read from source, but write 2 MiB expanded -> ratio > 30,000x!
                let mut child = sink.open_child_stream("bomb.txt", None, None, None)?;
                let chunk = vec![0u8; 64 * 1024];
                for _ in 0..32 {
                    child.write(&chunk)?;
                }
                child.finish()?;
            }
        }

        Ok(RuntimeExtractOutcome::Completed {
            estimated: false,
            encoding: None,
            detected_format: Some(String::from("rar")),
        })
    }

    fn resolve_locator_text(
        &self,
        _source: &mut dyn RuntimeExtractorSource,
        _segments: &[LocatorSegment],
        _cancel: Option<&AtomicBool>,
    ) -> Result<Option<RuntimeResolvedLocatorText>, PluginError> {
        Ok(None)
    }

    fn resolve_archive_entry<'a>(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        entry_path: &str,
        mut child_stream: Box<dyn RuntimeChildStream + 'a>,
        _cancel: Option<&AtomicBool>,
    ) -> Result<(), PluginError> {
        let mut tmp = [0u8; 64];
        let _ = source.read(&mut tmp)?;
        if entry_path == "secret.txt" {
            child_stream.write(b"contact: rar.reveal@example.com")?;
            child_stream.finish()?;
            Ok(())
        } else {
            child_stream.abort();
            Err(PluginError::PluginInvocationFailed {
                status: 1,
                message: format!("entry not found: {entry_path}"),
            })
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn plugin_extractor_adapter_spills_over_4mib_blocks_traversal_and_enforces_bomb_quota() {
    let rar_stub = b"Rar!\x1A\x07\x00dummy-rar-header-payload-0123456789abcdef";
    let probe = ProbeInfo::new(rar_stub).with_file_name("archive.rar");

    // 1. > 4 MiB child spills to disk under ArchiveQuotaSession (ratio relaxed so 5 MiB fits)
    {
        let backend = Arc::new(MockArchiveBackend {
            mode: MockArchiveMode::LargeChild5MiB,
        });
        let adapter = PluginExtractorAdapter::from_backend(
            "ads-extractor-libarchive",
            ExtractorTier::PluginNative,
            "rar",
            backend,
        )
        .unwrap()
        .with_extensions(["rar", "cab", "7z"]);

        let mut reg = ExtractorRegistry::new();
        reg.register(Arc::new(adapter));

        let limits = AntiBombLimits {
            max_expansion_ratio: 1_000_000,
            max_expanded_bytes: 16 * 1024 * 1024,
            ..AntiBombLimits::default()
        };
        let ctx = ExtractContext::new(test_governor()).with_container_limits(limits);
        let mut sink = CaptureSink::default();
        let out = reg
            .extract_with_escalation(
                &probe,
                &mut ExtractInput::from_slice(rar_stub),
                &ctx,
                &mut sink,
            )
            .expect("5 MiB child spills cleanly");
        assert!(matches!(
            out,
            ExtractRouteOutcome::Completed { ref format, .. } if format == "rar"
        ));
        assert_eq!(
            sink.children,
            vec![(String::from("big.txt"), 5 * 1024 * 1024)]
        );
        assert!(sink.progress_count >= 1);
    }

    // 2. Traversal "../evil.txt" is rejected with UnsafeArchivePath
    {
        let backend = Arc::new(MockArchiveBackend {
            mode: MockArchiveMode::TraversalEntry,
        });
        let adapter = PluginExtractorAdapter::from_backend(
            "ads-extractor-libarchive",
            ExtractorTier::PluginNative,
            "rar",
            backend,
        )
        .unwrap();
        let mut reg = ExtractorRegistry::new();
        reg.register(Arc::new(adapter));
        let ctx = ExtractContext::new(test_governor());
        let mut sink = CaptureSink::default();
        let err = reg
            .extract_with_escalation(
                &probe,
                &mut ExtractInput::from_slice(rar_stub),
                &ctx,
                &mut sink,
            )
            .unwrap_err();
        assert!(
            matches!(err, ExtractError::Corrupt(ref msg) if msg.contains("UnsafeArchivePath")),
            "expected UnsafeArchivePath error, got {err:?}"
        );
    }

    // 3. RAR-bomb aborts with ArchiveBombSuspected under ArchiveQuotaSession
    {
        let backend = Arc::new(MockArchiveBackend {
            mode: MockArchiveMode::BombExceedingRatio,
        });
        let adapter = PluginExtractorAdapter::from_backend(
            "ads-extractor-libarchive",
            ExtractorTier::PluginNative,
            "rar",
            backend,
        )
        .unwrap();
        let mut reg = ExtractorRegistry::new();
        reg.register(Arc::new(adapter));
        let limits = AntiBombLimits {
            max_expansion_ratio: 100,
            min_ratio_check_bytes: 64 * 1024,
            max_expanded_bytes: 16 * 1024 * 1024,
            ..AntiBombLimits::default()
        };
        let ctx = ExtractContext::new(test_governor()).with_container_limits(limits);
        let mut sink = CaptureSink::default();
        let err = reg
            .extract_with_escalation(
                &probe,
                &mut ExtractInput::from_slice(rar_stub),
                &ctx,
                &mut sink,
            )
            .unwrap_err();
        assert!(
            matches!(
                err,
                ExtractError::Quota(QuotaError::ArchiveBombSuspected { .. })
            ),
            "expected ArchiveBombSuspected, got {err:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// 2. PluginLocatorDelegate: streaming resolve_archive_entry + DbRecord 64-bit
//    row_locator + host-side HMAC verification & MaskAllFindings
// ---------------------------------------------------------------------------

struct MockParquetRevealBackend {
    cell_text: String,
}

impl ExtractorRuntimeBackend for MockParquetRevealBackend {
    fn extractor_capabilities(
        &self,
        _cancel: Option<&AtomicBool>,
    ) -> Result<Option<RuntimeExtractorCapabilities>, PluginError> {
        Ok(Some(RuntimeExtractorCapabilities {
            format_name: String::from("parquet"),
            supported_formats: vec![String::from("parquet")],
            is_container: false,
            supports_fast_scan: true,
            supports_structured_records: true,
            supports_random_access_striping: false,
            requires_random_access: true,
            supports_reveal_resolve: true,
            supports_ocr: false,
        }))
    }

    fn probe(
        &self,
        info: &RuntimeProbeInfo,
        _cancel: Option<&AtomicBool>,
    ) -> Result<RuntimeExtractorTierScore, PluginError> {
        let matched = info.head.starts_with(b"PAR1");
        Ok(RuntimeExtractorTierScore {
            supported: matched,
            probe_match: if matched {
                RuntimeProbeMatch::Magic
            } else {
                RuntimeProbeMatch::None
            },
            confidence: if matched { 100 } else { 0 },
            tier: 150,
            priority: 100,
        })
    }

    fn extract_stream(
        &self,
        _source: &mut dyn RuntimeExtractorSource,
        _ctx: &RuntimeExtractContext,
        _sink: &mut dyn RuntimeExtractorSink<'_>,
        _cancel: Option<&AtomicBool>,
    ) -> Result<RuntimeExtractOutcome, PluginError> {
        Ok(RuntimeExtractOutcome::Completed {
            estimated: false,
            encoding: None,
            detected_format: Some(String::from("parquet")),
        })
    }

    fn resolve_locator_text(
        &self,
        _source: &mut dyn RuntimeExtractorSource,
        segments: &[LocatorSegment],
        _cancel: Option<&AtomicBool>,
    ) -> Result<Option<RuntimeResolvedLocatorText>, PluginError> {
        if let [
            LocatorSegment::DbRecord {
                schema,
                table,
                row_locator,
                column,
                ..
            },
        ] = segments
        {
            return Ok(Some(RuntimeResolvedLocatorText {
                text: self.cell_text.clone(),
                format: Some(String::from("parquet")),
                schema: schema.clone(),
                table: Some(table.clone()),
                row_locator: Some(row_locator.clone()),
                column_name: Some(column.clone()),
                header_line: None,
            }));
        }
        Ok(None)
    }

    fn resolve_archive_entry<'a>(
        &self,
        _source: &mut dyn RuntimeExtractorSource,
        _entry_path: &str,
        _child_stream: Box<dyn RuntimeChildStream + 'a>,
        _cancel: Option<&AtomicBool>,
    ) -> Result<(), PluginError> {
        Ok(())
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn plugin_locator_delegate_resolves_rar_archive_entry_and_parquet_64bit_row_with_host_hmac() {
    let dir = TempDir::new().unwrap();
    let (plan, _) = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x99u8; 32]);

    // 1. Streaming resolve_archive_entry via PluginLocatorDelegate (.rar -> secret.txt)
    let rar_path = dir.path().join("vault.rar");
    fs::write(&rar_path, b"Rar!\x1A\x07\x00dummy-rar-archive-bytes").unwrap();
    let rar_backend = Arc::new(MockArchiveBackend {
        mode: MockArchiveMode::LargeChild5MiB,
    });
    let rar_caps = rar_backend.extractor_capabilities(None).unwrap().unwrap();
    let rar_delegate = Arc::new(
        PluginLocatorDelegate::new("ads-extractor-libarchive", rar_caps, rar_backend)
            .with_extensions(["rar"]),
    );

    // 2. DbRecord 64-bit row_locator via PluginLocatorDelegate (.parquet)
    let email = "row5b@example.com";
    let card = "4276-3800-1234-5679";
    let pq_path = dir.path().join("events.parquet");
    fs::write(&pq_path, b"PAR1dummyparquetbytesPAR1").unwrap();
    let pq_backend = Arc::new(MockParquetRevealBackend {
        cell_text: format!("email={email} card={card}"),
    });
    let pq_caps = pq_backend.extractor_capabilities(None).unwrap().unwrap();
    let pq_delegate = Arc::new(
        PluginLocatorDelegate::new("ads-extractor-parquet", pq_caps, pq_backend)
            .with_extensions(["parquet"]),
    );

    let resolver = FormatLocatorResolver::new()
        .with_delegate(rar_delegate)
        .with_delegate(pq_delegate);
    let svc = RevealContextService::new(Arc::clone(&plan)).with_resolver(Box::new(resolver));

    // Verify .rar -> secret.txt
    let rar_email = "rar.reveal@example.com";
    let rar_hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        rar_email.as_bytes(),
    );
    let rar_loc = Locator::new(
        format!("file:///{}", rar_path.display()),
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("secret.txt"),
            },
            LocatorSegment::FileByteRange {
                start: 9,
                end: 9 + rar_email.len() as u64,
            },
        ],
    );
    let rar_req = RevealContextRequest::new(
        &rar_path,
        &rar_loc,
        "global.contact.email",
        *key.key_id(),
        rar_hmac,
    );
    match svc.reveal_context(&rar_req, &key) {
        RevealContextOutcome::Revealed {
            status, metadata, ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert_eq!(metadata.archive_path.as_deref(), Some("secret.txt"));
        }
        other => panic!("expected Verified for .rar archive entry, got {other:?}"),
    }

    // Verify .parquet DbRecord with 64-bit row_locator + MaskAllFindings on host
    let pq_hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        email.as_bytes(),
    );
    let pq_loc = Locator::new(
        format!("file:///{}", pq_path.display()),
        vec![LocatorSegment::DbRecord {
            schema: Some(String::from("analytics")),
            table: String::from("events"),
            row_locator: String::from("rg=0:row=5000000000"),
            column: String::from("payload"),
            byte_range: None,
        }],
    );
    let mut pq_req = RevealContextRequest::new(
        &pq_path,
        &pq_loc,
        "global.contact.email",
        *key.key_id(),
        pq_hmac,
    );
    pq_req.mode = ContextDisplayMode::MaskAllFindings;
    match svc.reveal_context(&pq_req, &key) {
        RevealContextOutcome::Revealed {
            snippet,
            status,
            metadata,
            ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert_eq!(metadata.format.as_deref(), Some("parquet"));
            assert_eq!(metadata.schema.as_deref(), Some("analytics"));
            assert_eq!(metadata.table.as_deref(), Some("events"));
            assert_eq!(metadata.row_locator.as_deref(), Some("rg=0:row=5000000000"));
            assert_eq!(metadata.column_name.as_deref(), Some("payload"));
            assert!(!snippet.contains(email), "target email must be masked");
            assert!(!snippet.contains(card), "neighbor card must be masked");
        }
        other => panic!("expected Verified for .parquet DbRecord, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// 3. PluginExporterAdapter: Affected/Clean/Skipped/Errored, value_hmac opt-in,
//    and cancel -> check_cancelled + abort_export (no partial file)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct RecordedExportState {
    objects: Vec<RuntimeExportObject>,
    findings: Vec<RuntimeExportFinding>,
    distincts: Vec<RuntimeExportDistinct>,
    finished: usize,
    aborted: usize,
    cancel_checks: usize,
}

struct MockExporterBackend {
    state: Arc<Mutex<RecordedExportState>>,
    trigger_cancel_on_object: Option<(usize, Arc<AtomicBool>)>,
}

struct MockExportSession<'a> {
    state: Arc<Mutex<RecordedExportState>>,
    sink: Box<dyn RuntimeExportSink + 'a>,
    trigger_cancel_on_object: Option<(usize, Arc<AtomicBool>)>,
    obj_count: usize,
}

impl ExporterRuntimeSession for MockExportSession<'_> {
    fn write_object(&mut self, obj: &RuntimeExportObject) -> Result<(), PluginError> {
        self.obj_count += 1;
        {
            let mut g = self.state.lock().unwrap();
            g.cancel_checks += 1;
            let _ = self.sink.is_cancelled();
            g.objects.push(obj.clone());
        }
        self.sink
            .write(format!("OBJ:{}:{:?}\n", obj.object_id, obj.status).as_bytes())?;
        if let Some((n, flag)) = &self.trigger_cancel_on_object
            && self.obj_count == *n
        {
            flag.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    fn write_finding(&mut self, finding: &RuntimeExportFinding) -> Result<(), PluginError> {
        self.state.lock().unwrap().findings.push(finding.clone());
        self.sink
            .write(format!("FIND:{}\n", finding.detector_key).as_bytes())
    }

    fn write_distinct(&mut self, distinct: &RuntimeExportDistinct) -> Result<(), PluginError> {
        self.state.lock().unwrap().distincts.push(distinct.clone());
        self.sink
            .write(format!("DIST:{}\n", distinct.detector_key).as_bytes())
    }

    fn finish(mut self: Box<Self>) -> Result<(), PluginError> {
        self.sink.flush()?;
        self.state.lock().unwrap().finished += 1;
        Ok(())
    }

    fn abort(self: Box<Self>) {
        self.state.lock().unwrap().aborted += 1;
    }
}

impl ExporterRuntimeBackend for MockExporterBackend {
    fn begin_export<'a>(
        &'a self,
        _meta_json: &[u8],
        sink: Box<dyn RuntimeExportSink + 'a>,
        _cancel: Option<&'a AtomicBool>,
    ) -> Result<Box<dyn ExporterRuntimeSession + 'a>, PluginError> {
        Ok(Box::new(MockExportSession {
            state: Arc::clone(&self.state),
            sink,
            trigger_cancel_on_object: self.trigger_cancel_on_object.clone(),
            obj_count: 0,
        }))
    }
}

fn create_populated_scan_store(dir: &Path) -> (ScanStore, Vec<Arc<Pack>>) {
    let (plan, packs) = build_test_plan();
    let det_id = plan.find_detector("global.payment.card").unwrap();
    let cfg = ScanStoreConfig {
        scan_ulid: Some(String::from("01JTESTADAPTEREXPORT000001")),
        started_at_ns: 1_750_000_000_000,
        key_id: [0xAB; 32],
        plan_fingerprint: [0xCD; 32],
        read_plan: ReadPlan::Full,
        scan_profile: String::from("default"),
        include_raw_values: false,
        distinct_spill_threshold_bytes: DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES,
        detector_manifest: vec![DetectorManifestEntry {
            detector_id: det_id,
            key: String::from("global.payment.card"),
            category: String::from("financial"),
            jurisdiction: Some(String::from("global")),
            severity: Severity::High,
            normalizer: Normalizer::DigitsOnly,
            normalizer_version: NORMALIZER_VERSION_V1,
        }],
        untrusted_packs_allowed: false,
        untrusted_pack_ids: Vec::new(),
        targets: Vec::new(),
        job_id: None,
        trigger: ScanTrigger::default(),
        active_analyzers: Vec::new(),
        active_engines: Vec::new(),
        display_name: None,
        retry_of_scan_ulid: None,
    };
    let store = ScanStore::create(dir.join("scans"), cfg, test_governor()).unwrap();
    let scan_dir = store.scan_dir().to_path_buf();

    let mut w = store.open_worker_writer(0).unwrap();
    let finding = FindingRecord {
        object_id: 1,
        detector_id: det_id,
        severity: Severity::High,
        flags: FindingFlags::EMPTY,
        value_hmac: Hmac256([0x42; 32]),
        masked_preview: MaskedPreview::new("4276********5679"),
        locator: Locator::new(
            "file:///affected.txt",
            vec![LocatorSegment::FileByteRange { start: 0, end: 19 }],
        ),
        confidence_bp: 9500,
        detector_key: String::from("global.payment.card"),
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: NORMALIZER_VERSION_V1,
        raw_value: None,
        sanitized_context: None,
    };
    let mut s1 = ObjectScanSummary::new(1, "file:///affected.txt", ObjectStatus::Affected);
    s1.total_bytes = 100;
    s1.scanned_bytes = 100;
    s1.occurrence_count = 1;
    s1.distinct_value_count = 1;
    s1.format = Some(String::from("text"));

    let mut s2 = ObjectScanSummary::new(2, "file:///clean.txt", ObjectStatus::Clean);
    s2.total_bytes = 50;
    s2.scanned_bytes = 50;
    s2.format = Some(String::from("text"));

    let mut s3 = ObjectScanSummary::new(3, "file:///enc.7z", ObjectStatus::Skipped);
    s3.total_bytes = 200;
    s3.skip_reason = Some(SkipReason::Encrypted);

    let mut s4 = ObjectScanSummary::new(4, "file:///bad.bin", ObjectStatus::Errored);
    s4.total_bytes = 300;
    s4.error_kind = Some(ErrorKind::CorruptFormat);
    s4.error_message = Some(String::from("bad magic"));

    w.emit_batch(FindingBatch::new(
        vec![finding],
        vec![s1, s2, s3, s4],
        vec![],
    ))
    .unwrap();
    w.flush().unwrap();
    drop(w);
    store.finalize().unwrap();
    drop(store);

    (ScanStore::open_readonly(&scan_dir).unwrap(), packs)
}

#[test]
#[allow(clippy::too_many_lines)]
fn plugin_exporter_adapter_exports_all_statuses_gates_value_hmac_and_aborts_on_cancel() {
    let dir = TempDir::new().unwrap();
    let (store, packs) = create_populated_scan_store(dir.path());
    let expected_hmac = hex::encode([0x42u8; 32]);

    // 1. include_value_hmac = false -> value_hmac MUST be None
    {
        let state = Arc::new(Mutex::new(RecordedExportState::default()));
        let backend = Arc::new(MockExporterBackend {
            state: Arc::clone(&state),
            trigger_cancel_on_object: None,
        });
        let adapter = PluginExporterAdapter::new("parquet", false, backend);
        let mut out = Vec::new();
        adapter
            .export_post_scan(
                &store,
                &mut out,
                &PostScanExportOptions {
                    localizer: Localizer::new("en"),
                    shared_packs: packs.as_slice(),
                    include_value_hmac: false,
                    ..PostScanExportOptions::default()
                },
            )
            .unwrap();

        let g = state.lock().unwrap();
        assert_eq!(g.objects.len(), 4);
        assert_eq!(g.objects[0].status, RuntimeExportObjectStatus::Affected);
        assert_eq!(g.objects[1].status, RuntimeExportObjectStatus::Clean);
        assert_eq!(g.objects[2].status, RuntimeExportObjectStatus::Skipped);
        assert_eq!(g.objects[2].skip_reason.as_deref(), Some("encrypted"));
        assert_eq!(g.objects[3].status, RuntimeExportObjectStatus::Errored);
        assert_eq!(g.objects[3].error_message.as_deref(), Some("bad magic"));
        assert_eq!(g.findings.len(), 1);
        assert_eq!(g.findings[0].value_hmac, None);
        assert_eq!(g.findings[0].raw_value, None);
        assert_eq!(g.distincts.len(), 1);
        assert_eq!(g.distincts[0].value_hmac, None);
        assert_eq!(g.finished, 1);
        assert_eq!(g.aborted, 0);
    }

    // 2. include_value_hmac = true -> 64-hex value_hmac present on finding & distinct, raw_value still None
    {
        let state = Arc::new(Mutex::new(RecordedExportState::default()));
        let backend = Arc::new(MockExporterBackend {
            state: Arc::clone(&state),
            trigger_cancel_on_object: None,
        });
        let adapter = PluginExporterAdapter::new("parquet", false, backend);
        let mut out = Vec::new();
        adapter
            .export_post_scan(
                &store,
                &mut out,
                &PostScanExportOptions {
                    localizer: Localizer::new("en"),
                    shared_packs: packs.as_slice(),
                    include_value_hmac: true,
                    ..PostScanExportOptions::default()
                },
            )
            .unwrap();

        let g = state.lock().unwrap();
        assert_eq!(
            g.findings[0].value_hmac.as_deref(),
            Some(expected_hmac.as_str())
        );
        assert_eq!(
            g.distincts[0].value_hmac.as_deref(),
            Some(expected_hmac.as_str())
        );
        assert_eq!(g.findings[0].raw_value, None);
    }

    // 3. cancel mid-export via ExporterRegistry::export_to_path -> calls abort_export and leaves NO partial file!
    {
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let state = Arc::new(Mutex::new(RecordedExportState::default()));
        let backend = Arc::new(MockExporterBackend {
            state: Arc::clone(&state),
            trigger_cancel_on_object: Some((2, Arc::clone(&cancel_flag))),
        });
        let adapter = Arc::new(PluginExporterAdapter::new("parquet", false, backend));
        let mut reg = ExporterRegistry::with_builtin_exporters();
        reg.register(adapter);

        let out_path = dir.path().join("cancelled_export.parquet");
        let err = reg
            .export_to_path(
                &store,
                &ExportFormatSelector::Plugin(String::from("parquet")),
                &out_path,
                &PostScanExportOptions {
                    localizer: Localizer::new("en"),
                    shared_packs: packs.as_slice(),
                    cancel: Some(cancel_flag),
                    ..PostScanExportOptions::default()
                },
            )
            .unwrap_err();
        assert!(
            err.to_string().contains("cancelled"),
            "expected cancelled error, got {err:?}"
        );
        assert!(
            !out_path.exists(),
            "cancelled export MUST NOT leave a partial file on disk"
        );
        let g = state.lock().unwrap();
        assert_eq!(g.aborted, 1, "abort_export must be invoked on cancel");
        assert_eq!(g.finished, 0, "finish_export must not be invoked on cancel");
        assert!(g.cancel_checks >= 1);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn plugin_extractor_adapter_progress_commits_and_resets_stall_watchdog_in_scan_pipeline() {
    use ads_flow::{FsDataSource, FsDiscoveryConfig, PipelineConfig, ScanPipeline};
    use ads_sink::TelemetryTracker;
    use std::time::Duration;

    struct SlowProgressBackend;

    impl ExtractorRuntimeBackend for SlowProgressBackend {
        fn extractor_capabilities(
            &self,
            _cancel: Option<&AtomicBool>,
        ) -> Result<Option<RuntimeExtractorCapabilities>, PluginError> {
            Ok(Some(RuntimeExtractorCapabilities {
                format_name: String::from("slowprog"),
                supported_formats: vec![String::from("slowprog")],
                ..RuntimeExtractorCapabilities::default()
            }))
        }

        fn probe(
            &self,
            info: &RuntimeProbeInfo,
            _cancel: Option<&AtomicBool>,
        ) -> Result<RuntimeExtractorTierScore, PluginError> {
            let matched = info
                .extension
                .as_deref()
                .is_some_and(|e| e.eq_ignore_ascii_case("slowprog"));
            Ok(RuntimeExtractorTierScore {
                supported: matched,
                probe_match: if matched {
                    RuntimeProbeMatch::Magic
                } else {
                    RuntimeProbeMatch::None
                },
                confidence: if matched { 95 } else { 0 },
                tier: 3,
                priority: 10,
            })
        }

        fn extract_stream(
            &self,
            _source: &mut dyn RuntimeExtractorSource,
            _ctx: &RuntimeExtractContext,
            sink: &mut dyn RuntimeExtractorSink<'_>,
            _cancel: Option<&AtomicBool>,
        ) -> Result<RuntimeExtractOutcome, PluginError> {
            // Exceed 100ms stall timeout via 10 x 25ms steps, emitting progress each step.
            for step in 1..=10 {
                std::thread::sleep(Duration::from_millis(25));
                sink.emit_progress(&RuntimeProgressInfo {
                    scanned_bytes_delta: 16,
                    structural_unit: Some(String::from("pages")),
                    current: step,
                    total: Some(10),
                })?;
            }
            sink.emit_chunk("card=4276-1234-5678-9012", Some(0), Some("utf-8"), None)?;
            Ok(RuntimeExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: Some(String::from("slowprog")),
            })
        }

        fn resolve_locator_text(
            &self,
            _source: &mut dyn RuntimeExtractorSource,
            _segments: &[LocatorSegment],
            _cancel: Option<&AtomicBool>,
        ) -> Result<Option<RuntimeResolvedLocatorText>, PluginError> {
            Ok(None)
        }

        fn resolve_archive_entry<'a>(
            &self,
            _source: &mut dyn RuntimeExtractorSource,
            _entry_path: &str,
            _child_stream: Box<dyn RuntimeChildStream + 'a>,
            _cancel: Option<&AtomicBool>,
        ) -> Result<(), PluginError> {
            Ok(())
        }
    }

    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let sample = data_dir.join("report.slowprog");
    fs::write(&sample, b"SLOWPROG-DUMMY").unwrap();

    let (plan, _packs) = build_test_plan();
    let det_id = plan.find_detector("global.payment.card").unwrap();
    let adapter = Arc::new(
        PluginExtractorAdapter::new(
            "plugin.slowprog",
            ExtractorTier::PluginNative,
            RuntimeExtractorCapabilities {
                format_name: String::from("slowprog"),
                supported_formats: vec![String::from("slowprog")],
                ..RuntimeExtractorCapabilities::default()
            },
            Arc::new(SlowProgressBackend),
        )
        .with_extensions(["slowprog"]),
    );

    let mut registry = ExtractorRegistry::with_builtin_extractors();
    registry.register(adapter);

    let governor = test_governor();
    let telemetry = Arc::new(TelemetryTracker::new());
    let store_cfg = ScanStoreConfig {
        scan_ulid: Some(String::from("01JTESTSLOWPROG00000000001")),
        started_at_ns: 1_750_000_000_000,
        key_id: [0x55; 32],
        plan_fingerprint: [0x66; 32],
        read_plan: ReadPlan::Full,
        scan_profile: String::from("default"),
        include_raw_values: false,
        distinct_spill_threshold_bytes: DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES,
        detector_manifest: vec![DetectorManifestEntry {
            detector_id: det_id,
            key: String::from("global.payment.card"),
            category: String::from("financial"),
            jurisdiction: Some(String::from("global")),
            severity: Severity::High,
            normalizer: Normalizer::DigitsOnly,
            normalizer_version: NORMALIZER_VERSION_V1,
        }],
        untrusted_packs_allowed: false,
        untrusted_pack_ids: Vec::new(),
        targets: Vec::new(),
        job_id: None,
        trigger: ScanTrigger::default(),
        active_analyzers: Vec::new(),
        active_engines: Vec::new(),
        display_name: None,
        retry_of_scan_ulid: None,
    };
    let store = Arc::new(
        ScanStore::create_with_telemetry(
            dir.path().join("scans"),
            store_cfg,
            Arc::clone(&governor),
            Arc::clone(&telemetry),
        )
        .unwrap(),
    );

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![data_dir])).unwrap();
    let report = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 1,
        object_stall_timeout: Some(Duration::from_millis(100)),
        master_key: [0x55; 32],
        plan_fingerprint: [0x66; 32],
        ..PipelineConfig::default()
    })
    .run(
        &source,
        Arc::clone(&plan),
        Arc::new(registry),
        governor,
        Arc::clone(&store) as Arc<dyn ResultSink>,
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("pipeline must succeed without false StallTimeout");

    assert_eq!(report.objects_processed, 1);
    assert!(
        report.findings_emitted >= 1,
        "finding from PluginExtractorAdapter must be committed"
    );
    let summary = store.object_summary(1).expect("object summary present");
    assert_eq!(
        summary.status,
        ObjectStatus::Affected,
        "must complete as Affected without StallTimeout"
    );
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn plugin_extractor_adapter_oop_pause_via_cancel_callback_does_not_penalize_supervisor() {
    use ads_plugin_runtime::{OutOfProcessPool, OutOfProcessPoolConfig};
    use std::time::{Duration, Instant};

    let tmp = TempDir::new().unwrap();
    let host_bin = crate::native_out_of_process::plugin_host_bin_path();
    let so_path = crate::c_fixtures::extractor_cdylib_path().to_path_buf();

    // 1. Cooperative plugin (`cancel_wait`) with `frame_deadline = 5s`: Pause via `CancelToken::Callback`
    //    sets `ShmHeader::call_cancelled` cooperatively without SIGKILL, interrupting promptly (< 1s)
    //    and keeping the single worker process alive for subsequent calls!
    let coop_cfg = OutOfProcessPoolConfig {
        effective_cpu_threads: 1,
        max_oop_workers: 1,
        frame_deadline: Duration::from_secs(5),
        host_binary_override: Some(host_bin.clone()),
        ..OutOfProcessPoolConfig::default()
    };
    let coop_pool = Arc::new(
        OutOfProcessPool::new(
            "test.oop.pause.coop",
            ads_plugin::PluginKind::Extractor,
            so_path.clone(),
            tmp.path().to_path_buf(),
            b"{}".to_vec(),
            test_governor(),
            coop_cfg,
        )
        .expect("create cooperative OutOfProcessPool"),
    );
    let coop_adapter = PluginExtractorAdapter::from_backend(
        "test.oop.pause.coop",
        ExtractorTier::PluginNative,
        "mock",
        Arc::clone(&coop_pool) as Arc<dyn ExtractorRuntimeBackend>,
    )
    .expect("from_backend");

    let coop_paused = Arc::new(AtomicBool::new(false));
    let coop_trigger = Arc::clone(&coop_paused);
    let t_coop = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(60));
        coop_trigger.store(true, Ordering::SeqCst);
    });
    let coop_cb = || coop_paused.load(Ordering::Acquire);
    let mut coop_input = ExtractInput::from_slice(b"TESTFMT");
    let coop_ctx = ExtractContext::new(test_governor())
        .with_extension("cancel_wait")
        .with_cancel_callback(&coop_cb);
    let mut coop_sink = CaptureSink::default();
    let mut coop_emitter = AttemptEmitter::new(&mut coop_sink, None);

    let coop_started = Instant::now();
    let coop_err = coop_adapter
        .extract(&mut coop_input, &coop_ctx, &mut coop_emitter)
        .expect_err("Pause via CancelToken::Callback must cancel cooperative OOP worker");
    let coop_elapsed = coop_started.elapsed();
    t_coop.join().unwrap();

    assert!(matches!(coop_err, ExtractError::Cancelled));
    assert!(
        coop_elapsed < Duration::from_secs(1),
        "Cooperative cancel must complete well before 5s frame_deadline, took {coop_elapsed:?}"
    );
    assert_eq!(coop_pool.fault_summary().fault_count, 0);
    assert_eq!(
        coop_pool.spawned_worker_count(),
        1,
        "cooperative cancel must NOT SIGKILL/respawn the worker"
    );

    // Subsequent extraction reuses the same live worker cleanly (`call_cancelled` reset to 0).
    let mut ok_input = ExtractInput::from_slice(b"TESTFMT:after-pause");
    let ok_ctx = ExtractContext::new(test_governor());
    let mut ok_sink = CaptureSink::default();
    let mut ok_emitter = AttemptEmitter::new(&mut ok_sink, None);
    coop_adapter
        .extract(&mut ok_input, &ok_ctx, &mut ok_emitter)
        .expect("worker must remain healthy and reusable after cooperative pause");
    assert_eq!(coop_pool.spawned_worker_count(), 1);

    // 2. Uncooperative hung plugin (`hang` infinite sleep loop): SIGKILL is reserved strictly for
    //    `frame_deadline`, and still records 0 supervisor faults when Pause/Cancel is active.
    let cfg = OutOfProcessPoolConfig {
        effective_cpu_threads: 1,
        max_oop_workers: 1,
        frame_deadline: Duration::from_millis(250),
        host_binary_override: Some(host_bin),
        ..OutOfProcessPoolConfig::default()
    };

    let pool = Arc::new(
        OutOfProcessPool::new(
            "test.oop.pause",
            ads_plugin::PluginKind::Extractor,
            so_path,
            tmp.path().to_path_buf(),
            b"{}".to_vec(),
            test_governor(),
            cfg,
        )
        .expect("create OutOfProcessPool"),
    );

    let adapter = PluginExtractorAdapter::from_backend(
        "test.oop.pause",
        ExtractorTier::PluginNative,
        "mock",
        Arc::clone(&pool) as Arc<dyn ExtractorRuntimeBackend>,
    )
    .expect("from_backend");

    let paused = Arc::new(AtomicBool::new(false));
    let paused_trigger = Arc::clone(&paused);
    let trigger_thread = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(60));
        paused_trigger.store(true, Ordering::SeqCst);
    });

    let cancel_cb = || paused.load(Ordering::Acquire);
    let mut input = ExtractInput::from_slice(b"MOCK-HANG-PAYLOAD");
    // `c_fixtures` enters an infinite `sleep_ms(50)` loop with zero callbacks when extension == "hang".
    let ctx = ExtractContext::new(test_governor())
        .with_extension("hang")
        .with_cancel_callback(&cancel_cb);
    let mut sink = CaptureSink::default();
    let mut emitter = AttemptEmitter::new(&mut sink, None);

    let started = Instant::now();
    let err = adapter.extract(&mut input, &ctx, &mut emitter).expect_err(
        "Pause via CancelToken::Callback must cancel hung OOP worker at frame_deadline",
    );
    let elapsed = started.elapsed();
    trigger_thread.join().unwrap();

    assert!(
        matches!(err, ExtractError::Cancelled),
        "expected ExtractError::Cancelled, got {err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "Hung OOP wait must terminate at frame_deadline, took {elapsed:?}"
    );
    assert_eq!(
        pool.fault_summary().fault_count,
        0,
        "Pause via CancelToken::Callback must NOT record a supervisor fault"
    );
    assert_eq!(pool.supervisor_state(), ads_plugin::PluginState::Active);
}

#[test]
#[allow(clippy::too_many_lines)]
fn plugin_extractor_adapter_child_stream_accounts_prebuffered_and_concurrent_compressed_bytes() {
    struct PrebufferedContainerBackend {
        bomb: bool,
    }

    impl ExtractorRuntimeBackend for PrebufferedContainerBackend {
        fn extractor_capabilities(
            &self,
            _cancel: Option<&AtomicBool>,
        ) -> Result<Option<RuntimeExtractorCapabilities>, PluginError> {
            Ok(Some(RuntimeExtractorCapabilities {
                format_name: String::from("solidarc"),
                supported_formats: vec![String::from("solidarc")],
                is_container: true,
                ..RuntimeExtractorCapabilities::default()
            }))
        }

        fn probe(
            &self,
            _info: &RuntimeProbeInfo,
            _cancel: Option<&AtomicBool>,
        ) -> Result<RuntimeExtractorTierScore, PluginError> {
            Ok(RuntimeExtractorTierScore {
                supported: true,
                probe_match: RuntimeProbeMatch::Magic,
                confidence: 95,
                tier: 3,
                priority: 10,
            })
        }

        fn extract_stream(
            &self,
            source: &mut dyn RuntimeExtractorSource,
            _ctx: &RuntimeExtractContext,
            sink: &mut dyn RuntimeExtractorSink<'_>,
            _cancel: Option<&AtomicBool>,
        ) -> Result<RuntimeExtractOutcome, PluginError> {
            // Read the entire compressed solid block BEFORE opening any child stream.
            let mut buf = vec![0u8; 64 * 1024];
            while source.read(&mut buf)? > 0 {}

            // Open two concurrent child streams.
            let mut c1 = sink.open_child_stream("a.txt", None, None, None)?;
            let mut c2 = sink.open_child_stream("b.txt", None, None, None)?;
            let chunk = vec![b'Z'; 64 * 1024];
            if self.bomb {
                // Source is 128 KiB; writing 16 MiB across c1 + c2 = 128:1 > 100:1 -> bomb!
                for _ in 0..128 {
                    c1.write(&chunk)?;
                    c2.write(&chunk)?;
                }
            } else {
                // Source is 256 KiB; writing 12 MiB across c1 + c2 = 48:1 < 100:1 -> allowed!
                for _ in 0..96 {
                    c1.write(&chunk)?;
                    c2.write(&chunk)?;
                }
            }
            c1.finish()?;
            c2.finish()?;
            Ok(RuntimeExtractOutcome::Completed {
                estimated: false,
                encoding: None,
                detected_format: Some(String::from("solidarc")),
            })
        }

        fn resolve_locator_text(
            &self,
            _source: &mut dyn RuntimeExtractorSource,
            _segments: &[LocatorSegment],
            _cancel: Option<&AtomicBool>,
        ) -> Result<Option<RuntimeResolvedLocatorText>, PluginError> {
            Ok(None)
        }

        fn resolve_archive_entry<'a>(
            &self,
            _source: &mut dyn RuntimeExtractorSource,
            _entry_path: &str,
            _child_stream: Box<dyn RuntimeChildStream + 'a>,
            _cancel: Option<&AtomicBool>,
        ) -> Result<(), PluginError> {
            Ok(())
        }
    }

    let limits = AntiBombLimits {
        max_depth: 5,
        max_expanded_bytes: 64 * 1024 * 1024,
        min_ratio_check_bytes: 10 * 1024 * 1024,
        max_expansion_ratio: 100,
    };

    // 1. Pre-buffered 256 KiB compressed -> 12 MiB expanded (48:1 < 100:1) MUST succeed.
    {
        let adapter = PluginExtractorAdapter::new(
            "plugin.solidarc",
            ExtractorTier::PluginNative,
            RuntimeExtractorCapabilities {
                format_name: String::from("solidarc"),
                supported_formats: vec![String::from("solidarc")],
                is_container: true,
                ..RuntimeExtractorCapabilities::default()
            },
            Arc::new(PrebufferedContainerBackend { bomb: false }),
        );
        let compressed = vec![0xAAu8; 256 * 1024];
        let mut input = ExtractInput::from_slice(&compressed);
        let ctx = ExtractContext::new(test_governor()).with_container_limits(limits);
        let mut sink = CaptureSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = adapter
            .extract(&mut input, &ctx, &mut emitter)
            .expect("pre-buffered compressed bytes must be credited to child stream quota");
        assert!(matches!(out, ExtractOutcome::Completed { .. }));
        assert_eq!(sink.children.len(), 2);
    }

    // 2. Concurrent child streams MUST NOT double-count compressed bytes (128 KiB -> 16 MiB = 128:1 -> bomb).
    {
        let adapter = PluginExtractorAdapter::new(
            "plugin.solidarc.bomb",
            ExtractorTier::PluginNative,
            RuntimeExtractorCapabilities {
                format_name: String::from("solidarc"),
                supported_formats: vec![String::from("solidarc")],
                is_container: true,
                ..RuntimeExtractorCapabilities::default()
            },
            Arc::new(PrebufferedContainerBackend { bomb: true }),
        );
        let compressed = vec![0xBBu8; 128 * 1024];
        let mut input = ExtractInput::from_slice(&compressed);
        let ctx = ExtractContext::new(test_governor()).with_container_limits(limits);
        let mut sink = CaptureSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let err = adapter.extract(&mut input, &ctx, &mut emitter).expect_err(
            "128:1 bomb across 2 concurrent child streams must trip ArchiveBombSuspected",
        );
        assert!(
            matches!(
                err,
                ExtractError::Quota(ads_mem::QuotaError::ArchiveBombSuspected { .. })
            ),
            "expected ArchiveBombSuspected, got {err:?}"
        );
    }
}

#[test]
fn plugin_extractor_adapter_disabled_faulted_never_falls_through_to_text_clean() {
    struct FaultedCpioBackend;

    impl ExtractorRuntimeBackend for FaultedCpioBackend {
        fn is_disabled_faulted(&self) -> bool {
            true
        }

        fn extractor_capabilities(
            &self,
            _cancel: Option<&AtomicBool>,
        ) -> Result<Option<RuntimeExtractorCapabilities>, PluginError> {
            Ok(Some(RuntimeExtractorCapabilities {
                format_name: String::from("cpio"),
                supported_formats: vec![String::from("cpio")],
                is_container: true,
                ..RuntimeExtractorCapabilities::default()
            }))
        }

        fn probe(
            &self,
            _info: &RuntimeProbeInfo,
            _cancel: Option<&AtomicBool>,
        ) -> Result<RuntimeExtractorTierScore, PluginError> {
            Err(PluginError::PluginInvocationFailed {
                status: 1,
                message: String::from("plugin 'cpio' is DisabledFaulted and bypassed"),
            })
        }

        fn extract_stream(
            &self,
            _source: &mut dyn RuntimeExtractorSource,
            _ctx: &RuntimeExtractContext,
            _sink: &mut dyn RuntimeExtractorSink<'_>,
            _cancel: Option<&AtomicBool>,
        ) -> Result<RuntimeExtractOutcome, PluginError> {
            Err(PluginError::PluginInvocationFailed {
                status: 1,
                message: String::from("plugin 'cpio' is DisabledFaulted and bypassed"),
            })
        }

        fn resolve_locator_text(
            &self,
            _source: &mut dyn RuntimeExtractorSource,
            _segments: &[LocatorSegment],
            _cancel: Option<&AtomicBool>,
        ) -> Result<Option<RuntimeResolvedLocatorText>, PluginError> {
            Ok(None)
        }

        fn resolve_archive_entry<'a>(
            &self,
            _source: &mut dyn RuntimeExtractorSource,
            _entry_path: &str,
            _child_stream: Box<dyn RuntimeChildStream + 'a>,
            _cancel: Option<&AtomicBool>,
        ) -> Result<(), PluginError> {
            Ok(())
        }
    }

    let adapter = Arc::new(
        PluginExtractorAdapter::new(
            "plugin.libarchive",
            ExtractorTier::PluginNative,
            RuntimeExtractorCapabilities {
                format_name: String::from("cpio"),
                supported_formats: vec![String::from("cpio")],
                is_container: true,
                ..RuntimeExtractorCapabilities::default()
            },
            Arc::new(FaultedCpioBackend),
        )
        .with_extensions(["cpio"]),
    );

    let mut registry = ExtractorRegistry::with_builtin_extractors();
    registry.register(adapter);

    // ASCII cpio header looks like valid UTF-8 text to `TextExtractor::probe` (`ExtensionOnly`).
    let ascii_cpio = b"07070100000001000081A40000000000000000000000010000000000000005000000000000000000000000000000000000000600000000a.txt\0hello\0";
    let probe = ProbeInfo::new(ascii_cpio).with_file_name("archive.cpio");
    let mut input = ExtractInput::from_slice(ascii_cpio);
    let ctx = ExtractContext::new(test_governor());
    let mut sink = CaptureSink::default();

    let res = registry.extract_with_escalation(&probe, &mut input, &ctx, &mut sink);
    assert!(
        matches!(
            res,
            Err(ExtractError::Aborted(ads_sink::ErrorKind::PluginError))
        ),
        "DisabledFaulted plugin MUST fail with PluginError and never fall through to builtin.text Clean; got {res:?}"
    );
}

#[test]
fn plugin_extractor_adapter_discards_finished_children_when_source_errors() {
    struct FinishThenFailSourceBackend;

    impl ExtractorRuntimeBackend for FinishThenFailSourceBackend {
        fn extractor_capabilities(
            &self,
            _cancel: Option<&AtomicBool>,
        ) -> Result<Option<RuntimeExtractorCapabilities>, PluginError> {
            Ok(Some(RuntimeExtractorCapabilities {
                format_name: String::from("errarc"),
                supported_formats: vec![String::from("errarc")],
                is_container: true,
                ..RuntimeExtractorCapabilities::default()
            }))
        }

        fn probe(
            &self,
            _info: &RuntimeProbeInfo,
            _cancel: Option<&AtomicBool>,
        ) -> Result<RuntimeExtractorTierScore, PluginError> {
            Ok(RuntimeExtractorTierScore {
                supported: true,
                probe_match: RuntimeProbeMatch::Magic,
                confidence: 95,
                tier: 3,
                priority: 10,
            })
        }

        fn extract_stream(
            &self,
            source: &mut dyn RuntimeExtractorSource,
            _ctx: &RuntimeExtractContext,
            sink: &mut dyn RuntimeExtractorSink<'_>,
            _cancel: Option<&AtomicBool>,
        ) -> Result<RuntimeExtractOutcome, PluginError> {
            let mut child = sink.open_child_stream("partial.txt", None, None, None)?;
            child.write(b"partial-child-bytes")?;
            child.finish()?;
            // Now trigger a hard source read error.
            let mut buf = [0u8; 16];
            let _ = source.read(&mut buf)?;
            Ok(RuntimeExtractOutcome::Completed {
                estimated: false,
                encoding: None,
                detected_format: Some(String::from("errarc")),
            })
        }

        fn resolve_locator_text(
            &self,
            _source: &mut dyn RuntimeExtractorSource,
            _segments: &[LocatorSegment],
            _cancel: Option<&AtomicBool>,
        ) -> Result<Option<RuntimeResolvedLocatorText>, PluginError> {
            Ok(None)
        }

        fn resolve_archive_entry<'a>(
            &self,
            _source: &mut dyn RuntimeExtractorSource,
            _entry_path: &str,
            _child_stream: Box<dyn RuntimeChildStream + 'a>,
            _cancel: Option<&AtomicBool>,
        ) -> Result<(), PluginError> {
            Ok(())
        }
    }

    struct FailingReader;
    impl std::io::Read for FailingReader {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "simulated source failure",
            ))
        }
    }

    let adapter = PluginExtractorAdapter::new(
        "plugin.errarc",
        ExtractorTier::PluginNative,
        RuntimeExtractorCapabilities {
            format_name: String::from("errarc"),
            supported_formats: vec![String::from("errarc")],
            is_container: true,
            ..RuntimeExtractorCapabilities::default()
        },
        Arc::new(FinishThenFailSourceBackend),
    );
    let mut reader = FailingReader;
    let mut input = ExtractInput::from_sequential(&mut reader, None);
    let ctx = ExtractContext::new(test_governor());
    let mut sink = CaptureSink::default();
    let mut emitter = AttemptEmitter::new(&mut sink, None);

    let err = adapter
        .extract(&mut input, &ctx, &mut emitter)
        .expect_err("source I/O error must propagate");
    assert!(matches!(err, ExtractError::Io(_)), "got {err:?}");
    assert!(
        sink.children.is_empty(),
        "finished children must be discarded when source errors, got {} children",
        sink.children.len()
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn plugin_locator_delegate_supports_filtering_and_xls_cell_byte_range_reveal() {
    use ads_extract_reveal::FormatLocatorResolver;
    use ads_mask::MaskConfig;
    use ads_reveal::{
        InMemoryDetectorCatalog, LedgerMasterKey, LocatorResolver, ResolveLocatorRequest,
        ResolveOutcome, SpanVerifyStatus, UserSigBoundary, UserSignatureSpec,
    };
    use ads_types::Locator;

    struct MockDbAndXlsBackend;

    impl ExtractorRuntimeBackend for MockDbAndXlsBackend {
        fn extractor_capabilities(
            &self,
            _cancel: Option<&AtomicBool>,
        ) -> Result<Option<RuntimeExtractorCapabilities>, PluginError> {
            Ok(Some(RuntimeExtractorCapabilities {
                format_name: String::from("xls"),
                supported_formats: vec![String::from("xls"), String::from("sqlite")],
                supports_structured_records: true,
                supports_reveal_resolve: true,
                ..RuntimeExtractorCapabilities::default()
            }))
        }

        fn probe(
            &self,
            info: &RuntimeProbeInfo,
            _cancel: Option<&AtomicBool>,
        ) -> Result<RuntimeExtractorTierScore, PluginError> {
            let matched = matches!(info.extension.as_deref(), Some("xls" | "sqlite"));
            Ok(RuntimeExtractorTierScore {
                supported: matched,
                probe_match: if matched {
                    RuntimeProbeMatch::ExtensionOnly
                } else {
                    RuntimeProbeMatch::None
                },
                confidence: 100,
                tier: 150,
                priority: 100,
            })
        }

        fn extract_stream(
            &self,
            _source: &mut dyn RuntimeExtractorSource,
            _ctx: &RuntimeExtractContext,
            _sink: &mut dyn RuntimeExtractorSink<'_>,
            _cancel: Option<&AtomicBool>,
        ) -> Result<RuntimeExtractOutcome, PluginError> {
            Ok(RuntimeExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: Some(String::from("xls")),
            })
        }

        fn resolve_locator_text(
            &self,
            _source: &mut dyn RuntimeExtractorSource,
            segments: &[LocatorSegment],
            _cancel: Option<&AtomicBool>,
        ) -> Result<Option<RuntimeResolvedLocatorText>, PluginError> {
            if matches!(
                segments,
                [
                    LocatorSegment::SpreadsheetCell {
                        sheet,
                        row: 2,
                        col: 3,
                    },
                    LocatorSegment::FileByteRange { .. }
                ] if sheet == "Sheet1"
            ) {
                return Ok(Some(RuntimeResolvedLocatorText {
                    text: String::from("prefix SECRET-CELL-TOKEN suffix"),
                    format: Some(String::from("xls")),
                    ..RuntimeResolvedLocatorText::default()
                }));
            }
            Ok(None)
        }

        fn resolve_archive_entry<'a>(
            &self,
            _source: &mut dyn RuntimeExtractorSource,
            _entry_path: &str,
            _child_stream: Box<dyn RuntimeChildStream + 'a>,
            _cancel: Option<&AtomicBool>,
        ) -> Result<(), PluginError> {
            Ok(())
        }
    }

    let delegate = Arc::new(
        PluginLocatorDelegate::new(
            "plugin.xls_sqlite",
            RuntimeExtractorCapabilities {
                format_name: String::from("xls"),
                supported_formats: vec![String::from("xls"), String::from("sqlite")],
                supports_structured_records: true,
                supports_reveal_resolve: true,
                ..RuntimeExtractorCapabilities::default()
            },
            Arc::new(MockDbAndXlsBackend),
        )
        .with_extensions(["xls", "sqlite"]),
    );

    let resolver = FormatLocatorResolver::new().with_delegate(delegate);

    // (a) Foreign DbRecord with empty file_path (e.g. non-file database URI) must NOT be intercepted.
    let foreign_db_loc = Locator::new(
        "postgres://db.internal/app",
        vec![LocatorSegment::DbRecord {
            schema: Some(String::from("public")),
            table: String::from("users"),
            row_locator: String::from("42"),
            column: String::from("email"),
            byte_range: None,
        }],
    );
    assert!(
        !resolver.supports(std::path::Path::new(""), &foreign_db_loc),
        "PluginLocatorDelegate must not intercept foreign DbRecord with empty file_path"
    );

    // (b) Standalone [FileByteRange] on a file with plugin extension must NOT be intercepted.
    let standalone_range_loc = Locator::new(
        "file:///report.xls",
        vec![LocatorSegment::FileByteRange { start: 0, end: 10 }],
    );
    assert!(
        !resolver.supports(std::path::Path::new("report.xls"), &standalone_range_loc),
        "PluginLocatorDelegate must not intercept standalone [FileByteRange]"
    );

    // (c) [SpreadsheetCell, FileByteRange] on `.xls` MUST be supported and resolved via delegate.
    let xls_cell_range_loc = Locator::new(
        "file:///report.xls",
        vec![
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("Sheet1"),
                row: 2,
                col: 3,
            },
            LocatorSegment::FileByteRange { start: 7, end: 24 },
        ],
    );
    assert!(
        resolver.supports(std::path::Path::new("report.xls"), &xls_cell_range_loc),
        "PluginLocatorDelegate must support [SpreadsheetCell, FileByteRange] on .xls"
    );

    let sig = UserSignatureSpec {
        key: String::from("user.sig.xls"),
        literal: String::from("SECRET-CELL-TOKEN"),
        boundary_mode: UserSigBoundary::Substring,
        case_insensitive: false,
        mask_default: MaskConfig::redact_label(),
    };
    let mut catalog = InMemoryDetectorCatalog::new();
    catalog.insert_user_signature(sig.clone());
    let key = LedgerMasterKey::from_bytes([0x77u8; 32]);
    let expected_hmac = key.compute_value_hmac(
        &sig.key,
        NORMALIZER_VERSION_V1,
        sig.normalizer().normalize(&sig.literal).as_bytes(),
    );

    let req = ResolveLocatorRequest::new(
        std::path::Path::new("report.xls"),
        &xls_cell_range_loc,
        &sig.key,
        *key.key_id(),
        expected_hmac,
    );
    let fake_xls: Arc<dyn ads_extract::RandomAccessSource> =
        Arc::new(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1dummy-xls".to_vec());
    let outcome = resolver.resolve_with_source(fake_xls, &req, &catalog, &key);
    match outcome {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), "SECRET-CELL-TOKEN");
            assert_eq!(span.metadata.sheet_name.as_deref(), Some("Sheet1"));
            assert_eq!(span.metadata.row, Some(2));
            assert_eq!(span.metadata.col, Some(3));
        }
        other => panic!(
            "expected Verified span for .xls [SpreadsheetCell, FileByteRange], got: {other:?}"
        ),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn repeated_read_at_zero_cannot_bypass_max_expansion_ratio() {
    use ads_extract_reveal::LocatorResolverDelegate;
    use ads_mem::{AntiBombLimits, QuotaError};

    struct RepeatedReadAtBombBackend;

    impl ExtractorRuntimeBackend for RepeatedReadAtBombBackend {
        fn extractor_capabilities(
            &self,
            _cancel: Option<&AtomicBool>,
        ) -> Result<Option<RuntimeExtractorCapabilities>, PluginError> {
            Ok(Some(RuntimeExtractorCapabilities {
                format_name: String::from("bomb"),
                supported_formats: vec![String::from("bomb")],
                is_container: true,
                supports_reveal_resolve: true,
                ..RuntimeExtractorCapabilities::default()
            }))
        }

        fn probe(
            &self,
            _info: &RuntimeProbeInfo,
            _cancel: Option<&AtomicBool>,
        ) -> Result<RuntimeExtractorTierScore, PluginError> {
            Ok(RuntimeExtractorTierScore {
                supported: true,
                probe_match: RuntimeProbeMatch::Magic,
                confidence: 100,
                tier: 150,
                priority: 100,
            })
        }

        fn extract_stream(
            &self,
            source: &mut dyn RuntimeExtractorSource,
            _ctx: &RuntimeExtractContext,
            sink: &mut dyn RuntimeExtractorSink<'_>,
            _cancel: Option<&AtomicBool>,
        ) -> Result<RuntimeExtractOutcome, PluginError> {
            // Re-read the 1 KiB archive 200 times via read_at(0) trying to inflate compressed_bytes.
            let mut buf = [0u8; 1024];
            for _ in 0..200 {
                let _ = source.read_at(0, &mut buf)?;
            }
            let mut child = sink.open_child_stream("bomb.txt", None, None, None)?;
            let chunk = vec![0u8; 32 * 1024];
            for _ in 0..4 {
                child.write(&chunk)?;
            }
            child.finish()?;
            Ok(RuntimeExtractOutcome::Completed {
                estimated: false,
                encoding: None,
                detected_format: Some(String::from("bomb")),
            })
        }

        fn resolve_locator_text(
            &self,
            _source: &mut dyn RuntimeExtractorSource,
            _segments: &[LocatorSegment],
            _cancel: Option<&AtomicBool>,
        ) -> Result<Option<RuntimeResolvedLocatorText>, PluginError> {
            Ok(None)
        }

        fn resolve_archive_entry<'a>(
            &self,
            source: &mut dyn RuntimeExtractorSource,
            _entry_path: &str,
            mut child_stream: Box<dyn RuntimeChildStream + 'a>,
            _cancel: Option<&AtomicBool>,
        ) -> Result<(), PluginError> {
            let mut buf = [0u8; 1024];
            for _ in 0..200 {
                let _ = source.read_at(0, &mut buf)?;
            }
            let chunk = vec![0u8; 32 * 1024];
            for _ in 0..4 {
                child_stream.write(&chunk)?;
            }
            child_stream.finish()
        }
    }

    let limits = AntiBombLimits {
        max_expansion_ratio: 50,
        min_ratio_check_bytes: 64 * 1024,
        max_expanded_bytes: 16 * 1024 * 1024,
        ..AntiBombLimits::default()
    };
    let payload = vec![0x42u8; 1024];

    // 1. Extraction path (`AdapterExtractSource`)
    let adapter = PluginExtractorAdapter::new(
        "plugin.bomb",
        ExtractorTier::PluginNative,
        RuntimeExtractorCapabilities {
            format_name: String::from("bomb"),
            supported_formats: vec![String::from("bomb")],
            is_container: true,
            supports_reveal_resolve: true,
            ..RuntimeExtractorCapabilities::default()
        },
        Arc::new(RepeatedReadAtBombBackend),
    );
    let mut input = ExtractInput::from_slice(&payload);
    let ctx = ExtractContext::new(test_governor()).with_container_limits(limits);
    let mut sink = CaptureSink::default();
    let mut emitter = AttemptEmitter::new(&mut sink, None);
    let err = adapter
        .extract(&mut input, &ctx, &mut emitter)
        .expect_err("repeated read_at(0) must not bypass max_expansion_ratio in extract");
    assert!(
        matches!(
            err,
            ExtractError::Quota(QuotaError::ArchiveBombSuspected { .. })
        ),
        "expected ArchiveBombSuspected in extract, got: {err:?}"
    );

    // 2. Reveal path (`RandomAccessPluginSource`)
    let delegate = PluginLocatorDelegate::new(
        "plugin.bomb",
        RuntimeExtractorCapabilities {
            format_name: String::from("bomb"),
            supported_formats: vec![String::from("bomb")],
            is_container: true,
            supports_reveal_resolve: true,
            ..RuntimeExtractorCapabilities::default()
        },
        Arc::new(RepeatedReadAtBombBackend),
    );
    let ra_src: Arc<dyn ads_extract::RandomAccessSource> = Arc::new(payload);
    let Err(reveal_err) = delegate.resolve_archive_entry(&ra_src, Some("x.bomb"), "bomb.txt", &ctx)
    else {
        panic!("repeated read_at(0) must not bypass max_expansion_ratio in reveal");
    };
    assert!(
        matches!(
            reveal_err,
            ExtractError::Quota(QuotaError::ArchiveBombSuspected { .. })
        ),
        "expected ArchiveBombSuspected in reveal, got: {reveal_err:?}"
    );
}

#[test]
fn metered_child_stream_write_observes_live_cancel_callback_without_source_or_sink_calls() {
    struct InProcessDecompressLoopBackend {
        cancel_flag: Arc<AtomicBool>,
    }

    impl ExtractorRuntimeBackend for InProcessDecompressLoopBackend {
        fn extractor_capabilities(
            &self,
            _cancel: Option<&AtomicBool>,
        ) -> Result<Option<RuntimeExtractorCapabilities>, PluginError> {
            Ok(Some(RuntimeExtractorCapabilities {
                format_name: String::from("looparc"),
                supported_formats: vec![String::from("looparc")],
                is_container: true,
                ..RuntimeExtractorCapabilities::default()
            }))
        }

        fn probe(
            &self,
            _info: &RuntimeProbeInfo,
            _cancel: Option<&AtomicBool>,
        ) -> Result<RuntimeExtractorTierScore, PluginError> {
            Ok(RuntimeExtractorTierScore {
                supported: true,
                probe_match: RuntimeProbeMatch::Magic,
                confidence: 100,
                tier: 150,
                priority: 100,
            })
        }

        fn extract_stream(
            &self,
            _source: &mut dyn RuntimeExtractorSource,
            _ctx: &RuntimeExtractContext,
            sink: &mut dyn RuntimeExtractorSink<'_>,
            _cancel: Option<&AtomicBool>,
        ) -> Result<RuntimeExtractOutcome, PluginError> {
            let mut child = sink.open_child_stream("entry.bin", None, None, None)?;
            // Flip cancellation mid-decompression without touching `source` or `sink` again.
            self.cancel_flag.store(true, Ordering::SeqCst);
            let write_res = child.write(b"decompressed-chunk");
            assert!(
                write_res.is_err(),
                "MeteredChildStream::write must fail immediately when live CancelToken fires"
            );
            child.abort();
            Ok(RuntimeExtractOutcome::Completed {
                estimated: false,
                encoding: None,
                detected_format: Some(String::from("looparc")),
            })
        }

        fn resolve_locator_text(
            &self,
            _source: &mut dyn RuntimeExtractorSource,
            _segments: &[LocatorSegment],
            _cancel: Option<&AtomicBool>,
        ) -> Result<Option<RuntimeResolvedLocatorText>, PluginError> {
            Ok(None)
        }

        fn resolve_archive_entry<'a>(
            &self,
            _source: &mut dyn RuntimeExtractorSource,
            _entry_path: &str,
            _child_stream: Box<dyn RuntimeChildStream + 'a>,
            _cancel: Option<&AtomicBool>,
        ) -> Result<(), PluginError> {
            Ok(())
        }
    }

    let cancel_flag = Arc::new(AtomicBool::new(false));
    let backend = Arc::new(InProcessDecompressLoopBackend {
        cancel_flag: Arc::clone(&cancel_flag),
    });
    let adapter = PluginExtractorAdapter::new(
        "plugin.looparc",
        ExtractorTier::PluginNative,
        RuntimeExtractorCapabilities {
            format_name: String::from("looparc"),
            supported_formats: vec![String::from("looparc")],
            is_container: true,
            ..RuntimeExtractorCapabilities::default()
        },
        backend,
    );

    let cancel_cb = || cancel_flag.load(Ordering::Acquire);
    let mut input = ExtractInput::from_slice(b"LOOPARC");
    let ctx = ExtractContext::new(test_governor()).with_cancel_callback(&cancel_cb);
    let mut sink = CaptureSink::default();
    let mut emitter = AttemptEmitter::new(&mut sink, None);

    let err = adapter
        .extract(&mut input, &ctx, &mut emitter)
        .expect_err("live cancel callback must abort MeteredChildStream::write");
    assert!(matches!(err, ExtractError::Cancelled), "got: {err:?}");
}

#[test]
fn plugin_extractor_adapter_with_supports_ocr_updates_runtime_and_extract_capabilities() {
    let backend = Arc::new(MockParquetRevealBackend {
        cell_text: String::new(),
    });
    assert!(!backend.uses_host_side_probe());
    let adapter = PluginExtractorAdapter::new(
        "ads-extractor-ocr",
        ExtractorTier::PluginNative,
        RuntimeExtractorCapabilities {
            format_name: String::from("image"),
            supported_formats: vec![String::from("image"), String::from("pdf")],
            ..RuntimeExtractorCapabilities::default()
        },
        backend,
    );
    assert!(!adapter.runtime_capabilities().supports_ocr);
    assert!(!adapter.capabilities().supports_ocr);

    let ocr_adapter = adapter.with_supports_ocr(true);
    assert!(ocr_adapter.runtime_capabilities().supports_ocr);
    assert!(ocr_adapter.capabilities().supports_ocr);
}

#[test]
fn plugin_extractor_adapter_propagates_ocr_available_to_native_c_abi_flags() {
    let lib = crate::c_fixtures::extractor_cdylib_path();
    let loaded = Arc::new(
        ads_plugin_runtime::NativeInProcessRuntime::load_from_path(
            lib,
            lib.parent().expect("fixture dir"),
            ads_plugin::PluginKind::Extractor,
            b"{}",
            test_governor(),
        )
        .expect("load extractor_v1_2 fixture"),
    );
    let adapter = PluginExtractorAdapter::from_backend(
        "fixture.ocr_flag",
        ExtractorTier::PluginNative,
        "dummy",
        Arc::new(ads_plugin_runtime::PluginExtractorBackend::NativeInProcess(
            loaded,
        )),
    )
    .expect("build adapter");

    for (ocr_available, expected) in [(false, "ocr_flag=0"), (true, "ocr_flag=1")] {
        let mut input = ExtractInput::from_slice(b"dummy");
        let ctx = ExtractContext::new(test_governor())
            .with_extension("ocr_flag_probe")
            .with_ocr_available(ocr_available);
        let mut sink = CaptureSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let outcome = adapter
            .extract(&mut input, &ctx, &mut emitter)
            .expect("extract must succeed");
        assert!(matches!(outcome, ExtractOutcome::Completed { .. }));
        assert_eq!(sink.chunks, vec![String::from(expected)]);
    }
}
