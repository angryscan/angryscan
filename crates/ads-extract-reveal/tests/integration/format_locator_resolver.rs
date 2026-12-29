#![allow(
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::too_many_lines
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use ads_detect::{
    DetectionPlan, DetectionScratch, PlanOptions, ScanProfile, ScratchBudget, UserSignature,
    scan_record_with_profile, scan_text_with_profile,
};
use ads_extract::{
    ExtractContext, ExtractError, ExtractEvent, ExtractInput, ExtractRouteOutcome, ExtractSink,
    ExtractorRegistry, OffsetMap, OwnedRecordField, ProbeInfo, RandomAccessSource, ZipWriter,
    extract_recursive,
};
use ads_extract_reveal::{FormatLocatorResolver, LocatorResolverDelegate};
use ads_mask::MaskConfig;
use ads_mem::{AntiBombLimits, MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities};
use ads_pack::{ADSPACK_MAGIC, Pack, PackLoadLimits, TrustStore, compute_pack_key_id};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_reveal::{
    ContextDisplayMode, LedgerMasterKey, LocatorResolver, OnDemandReveal, ResolveOutcome,
    RevealContextOutcome, RevealContextRequest, RevealContextService, RevealOutcome, RevealRequest,
    SpanVerifyStatus, UserSigBoundary,
};
use ads_types::{Locator, LocatorSegment, NORMALIZER_VERSION_V1, Normalizer, Severity};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use encoding_rs::WINDOWS_1251;
use flate2::Compression;
use flate2::write::GzEncoder;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tempfile::tempdir;

#[allow(clippy::too_many_arguments)]
fn cbor_detector(
    key: &str,
    pattern: &str,
    boundary: &BoundaryRule,
    normalizer: Normalizer,
    validators: &[ValidatorSpec],
    prior: f64,
    report_threshold: f64,
    high_recall_threshold: Option<f64>,
    pattern_llr: f64,
    mask_default: MaskConfig,
) -> ciborium::Value {
    let validators_val = ciborium::Value::serialized(&validators.to_vec()).unwrap();
    let boundary_val = ciborium::Value::serialized(boundary).unwrap();
    let normalizer_val = ciborium::Value::serialized(&normalizer).unwrap();
    let mask_val = ciborium::Value::serialized(&mask_default).unwrap();
    let hr_val = match high_recall_threshold {
        Some(t) => ciborium::Value::Float(t),
        None => ciborium::Value::Null,
    };

    cbor!({
        "key" => key,
        "version" => "1.0.0",
        "severity" => "high",
        "category" => "pii",
        "pattern" => pattern,
        "capabilities_required" => Vec::<String>::new(),
        "max_match_bytes" => ciborium::Value::Null,
        "boundary" => boundary_val,
        "normalizer" => normalizer_val,
        "normalizer_version" => 1u64,
        "validators" => validators_val,
        "scoring" => {
            "prior" => prior,
            "report_threshold" => report_threshold,
            "high_recall_threshold" => hr_val,
            "pattern_llr" => pattern_llr,
            "field_weights" => BTreeMap::<String, f64>::new(),
            "context_weights" => BTreeMap::<String, f64>::new(),
            "left_ctx" => 32u64,
            "right_ctx" => 32u64
        },
        "mask_default" => mask_val
    })
    .unwrap()
}

fn build_signed_pack(detectors: &[ciborium::Value]) -> Arc<Pack> {
    let sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let dict_val = ciborium::Value::serialized(&InMemoryDictionaryProvider::new()).unwrap();
    let locales_val = ciborium::Value::serialized(&BTreeMap::<String, String>::new()).unwrap();
    let payload = cbor!({
        "pack_version" => "1.0.0",
        "detectors" => detectors,
        "dictionaries" => dict_val,
        "locales" => locales_val
    })
    .unwrap();
    let mut cbor_bytes = Vec::new();
    ciborium::into_writer(&payload, &mut cbor_bytes).unwrap();
    let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);

    let vk = sk.verifying_key();
    let key_id = compute_pack_key_id(vk.as_bytes());
    let header_len: u32 = 64;
    let uncompressed_len = cbor_bytes.len() as u64;
    let compressed_len = compressed.len() as u64;

    let mut header = Vec::with_capacity(64);
    header.extend_from_slice(ADSPACK_MAGIC);
    header.extend_from_slice(&header_len.to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes());
    header.extend_from_slice(&key_id);
    header.extend_from_slice(&uncompressed_len.to_le_bytes());
    header.extend_from_slice(&compressed_len.to_le_bytes());

    let mut signed_msg = Vec::with_capacity(header.len() + compressed.len());
    signed_msg.extend_from_slice(&header);
    signed_msg.extend_from_slice(&compressed);
    let sig = sk.sign(&signed_msg);

    let mut container = Vec::with_capacity(header.len() + 64 + compressed.len());
    container.extend_from_slice(&header);
    container.extend_from_slice(&sig.to_bytes());
    container.extend_from_slice(&compressed);

    let mut trust = TrustStore::empty();
    trust.add_pubkey(vk.as_bytes()).unwrap();
    Arc::new(Pack::from_bytes(&container, &trust, &PackLoadLimits::default()).unwrap())
}

fn build_test_plan() -> Arc<DetectionPlan> {
    let card_det = cbor_detector(
        "global.payment.card",
        r"\d{4}[- ]\d{4}[- ]\d{4}[- ]\d{4}",
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        Normalizer::DigitsOnly,
        &[ValidatorSpec::NotDegenerate, ValidatorSpec::Luhn],
        -2.0,
        0.5,
        None,
        3.0,
        MaskConfig::preserve_format(4, 4, '*'),
    );
    let snils_det = cbor_detector(
        "ru.gov.snils",
        r"\d{3}-\d{3}-\d{3}[ -]\d{2}",
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        Normalizer::DigitsOnly,
        &[],
        -2.0,
        0.5,
        Some(0.3),
        3.0,
        MaskConfig::preserve_format(3, 2, '*'),
    );
    let email_det = cbor_detector(
        "global.contact.email",
        r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,64}\.[A-Za-z]{2,10}",
        &BoundaryRule::symmetric(BoundarySpec::Alnum),
        Normalizer::AsciiLower,
        &[],
        -2.0,
        0.5,
        None,
        3.0,
        MaskConfig::preserve_format(2, 4, '*'),
    );
    let pack = build_signed_pack(&[card_det, snils_det, email_det]);
    let mut opts = PlanOptions::default();
    opts.user_signatures.push(UserSignature {
        key: String::from("user.sig.secret"),
        literal: String::from("СекретПроекта"),
        severity: Severity::High,
        boundary_mode: UserSigBoundary::WholeWord,
        case_insensitive: true,
        mask_default: MaskConfig::redact('*'),
    });
    Arc::new(
        DetectionPlan::from_sources_with_options(
            [(ads_pack::PackSourceKind::Builtin, pack)],
            &BTreeSet::new(),
            &opts,
        )
        .unwrap(),
    )
}

fn test_governor() -> Arc<MemoryGovernor> {
    let plan = MemoryPlan {
        profile: MemoryProfile::Balanced,
        host_ram_bytes: 64 * 1024 * 1024,
        cgroup_v2_max_bytes: None,
        effective_ceiling_bytes: 64 * 1024 * 1024,
        total_budget_bytes: 16 * 1024 * 1024,
        pools: PoolCapacities {
            compute_scratch: 2 * 1024 * 1024,
            chunk_slab_arena: 4 * 1024 * 1024,
            container_state: 8 * 1024 * 1024,
            findings_stream: 2 * 1024 * 1024,
        },
        io_threads: 1,
        cpu_threads: 1,
        container_admission_slots: 4,
    };
    Arc::new(MemoryGovernor::from_plan(plan))
}

fn make_service(plan: &Arc<DetectionPlan>) -> RevealContextService {
    RevealContextService::new(Arc::clone(plan))
        .with_resolver(Box::new(FormatLocatorResolver::new()))
}

#[derive(Clone)]
struct ScannedFinding {
    detector_key: String,
    value_hmac: ads_types::Hmac256,
    locator: Locator,
    encoding: Option<String>,
    matched_text: String,
}

type TextChunkTuple = (String, Vec<LocatorSegment>, Option<u64>, Option<OffsetMap>);

#[derive(Default)]
struct CollectEventsSink {
    text_chunks: Vec<TextChunkTuple>,
    record_batches: Vec<Vec<OwnedRecordField>>,
}

impl ExtractSink for CollectEventsSink {
    fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        match event {
            ExtractEvent::TextChunk {
                text,
                locator_segments,
                base_offset,
                offset_map,
                ..
            } => {
                self.text_chunks.push((
                    text.into_owned(),
                    locator_segments,
                    base_offset,
                    offset_map,
                ));
            }
            ExtractEvent::RecordBatch { fields } => {
                self.record_batches.push(fields);
            }
            ExtractEvent::Progress { .. } | ExtractEvent::ChildStream { .. } => {}
        }
        Ok(())
    }
}

fn narrow_trailing_range(
    segs: &mut [LocatorSegment],
    utf8_len: usize,
    base_offset: Option<u64>,
    offset_map: Option<&OffsetMap>,
    start: usize,
    end: usize,
) {
    if let Some(LocatorSegment::DbRecord { byte_range, .. }) = segs.last_mut() {
        let f_start = start as u64;
        let f_end = end as u64;
        *byte_range = match *byte_range {
            Some((base_start, base_end))
                if base_end.saturating_sub(base_start) == utf8_len as u64 =>
            {
                Some((
                    base_start.saturating_add(f_start),
                    base_start.saturating_add(f_end),
                ))
            }
            _ => Some((f_start, f_end)),
        };
        return;
    }
    let Some(LocatorSegment::FileByteRange { start: s, end: e }) = segs.last_mut() else {
        return;
    };
    if let Some(map) = offset_map {
        if let Some((rs, re)) = map.try_map_utf8_span_to_raw(start, end) {
            *s = rs;
            *e = re;
        }
        return;
    }
    if e.saturating_sub(*s) == utf8_len as u64 {
        let base = base_offset.unwrap_or(*s);
        *s = base + start as u64;
        *e = base + end as u64;
    }
}

fn compute_hmac_for_finding(
    plan: &DetectionPlan,
    key: &LedgerMasterKey,
    detector_id: ads_types::DetectorId,
    detector_key: &str,
    matched_raw: &str,
) -> ads_types::Hmac256 {
    let (normalizer, version) = if let Some(det) = plan.detector(detector_id) {
        (det.detector.normalizer, det.detector.normalizer_version)
    } else if let Some(sig) = plan.user_signature(detector_id) {
        let norm = if sig.case_insensitive {
            Normalizer::UnicodeLowerCollapseWs
        } else {
            Normalizer::Raw
        };
        (norm, NORMALIZER_VERSION_V1)
    } else if let Some(regex) = plan.user_regex(detector_id) {
        (regex.normalizer(), NORMALIZER_VERSION_V1)
    } else {
        (Normalizer::Raw, NORMALIZER_VERSION_V1)
    };
    let normalized = normalizer.normalize(matched_raw);
    key.compute_value_hmac(detector_key, version, normalized.as_bytes())
}

fn scan_bytes_to_findings(
    plan: &DetectionPlan,
    key: &LedgerMasterKey,
    file_name: &str,
    bytes: &[u8],
) -> Vec<ScannedFinding> {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let head = &bytes[..bytes.len().min(8192)];
    let mut probe = ProbeInfo::new(head)
        .with_file_name(file_name)
        .with_total_len(bytes.len() as u64);
    let tail_slice;
    if bytes.len() > 8192 {
        tail_slice = &bytes[bytes.len().saturating_sub(8192)..];
        probe = probe.with_tail(tail_slice);
    }
    let mut input = ExtractInput::from_slice(bytes);
    let ctx = ExtractContext::new(test_governor());
    let mut sink = CollectEventsSink::default();
    let outcome = extract_recursive(&registry, &probe, &mut input, &ctx, &mut sink).unwrap();
    let encoding = match outcome {
        ExtractRouteOutcome::Completed { encoding, .. } => encoding,
        other @ ExtractRouteOutcome::Skipped(_) => {
            panic!("expected Completed, got {other:?}")
        }
    };

    let mut scratch = DetectionScratch::new(plan, ScratchBudget::default()).unwrap();
    let mut out = Vec::new();
    let uri = format!("file:///{file_name}");

    for (text, base_segs, base_offset, offset_map) in sink.text_chunks {
        let res =
            scan_text_with_profile(plan, &mut scratch, &text, ScanProfile::Balanced, None).unwrap();
        for f in res.findings {
            let mut segs = base_segs.clone();
            narrow_trailing_range(
                &mut segs,
                text.len(),
                base_offset,
                offset_map.as_ref(),
                f.start,
                f.end,
            );
            let matched = &text[f.start..f.end];
            let hmac = compute_hmac_for_finding(plan, key, f.detector_id, &f.detector_key, matched);
            out.push(ScannedFinding {
                detector_key: f.detector_key,
                value_hmac: hmac,
                locator: Locator::new(uri.clone(), segs),
                encoding: encoding.clone(),
                matched_text: matched.to_owned(),
            });
        }
    }

    for batch in sink.record_batches {
        let detect_fields: Vec<_> = batch
            .iter()
            .map(OwnedRecordField::as_detect_field)
            .collect();
        let res = scan_record_with_profile(
            plan,
            &mut scratch,
            &detect_fields,
            ScanProfile::Balanced,
            None,
        )
        .unwrap();
        for f in res.findings {
            let idx = usize::try_from(f.field_index.unwrap_or(0)).unwrap();
            let field = &batch[idx];
            let mut segs = field.locator_segments.clone();
            let is_csv_escaped = matches!(
                segs.iter().rev().nth(1),
                Some(LocatorSegment::SpreadsheetCell { sheet, .. }) if sheet == "csv"
            );
            if !is_csv_escaped {
                narrow_trailing_range(
                    &mut segs,
                    field.value.len(),
                    None,
                    field.offset_map.as_ref(),
                    f.start,
                    f.end,
                );
            }
            let matched = &field.value[f.start..f.end];
            let hmac = compute_hmac_for_finding(plan, key, f.detector_id, &f.detector_key, matched);
            out.push(ScannedFinding {
                detector_key: f.detector_key,
                value_hmac: hmac,
                locator: Locator::new(uri.clone(), segs),
                encoding: encoding.clone(),
                matched_text: matched.to_owned(),
            });
        }
    }

    out
}

fn build_zip(entries: &[(&str, &[u8], u16)]) -> Vec<u8> {
    let mut writer = ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for &(name, data, method) in entries {
        if method == 0 {
            writer.write_stored_bytes(name, None, data).unwrap();
        } else {
            writer.write_deflated_bytes(name, None, data).unwrap();
        }
    }
    writer.finish().unwrap().into_inner()
}

struct CountingSource {
    inner: Arc<dyn RandomAccessSource>,
    reads: AtomicUsize,
}

impl CountingSource {
    fn new(inner: Arc<dyn RandomAccessSource>) -> Self {
        Self {
            inner,
            reads: AtomicUsize::new(0),
        }
    }

    fn read_count(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }
}

impl RandomAccessSource for CountingSource {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.read_at(offset, buf)
    }
}

fn assert_context_verified(
    service: &RevealContextService,
    key: &LedgerMasterKey,
    path: &Path,
    finding: &ScannedFinding,
    mode: ContextDisplayMode,
) -> (String, Option<String>, ads_reveal::ResolvedContextMeta) {
    let mut req = RevealContextRequest::new(
        path,
        &finding.locator,
        &finding.detector_key,
        *key.key_id(),
        finding.value_hmac,
    );
    req.encoding.clone_from(&finding.encoding);
    req.mode = mode;
    match service.reveal_context(&req, key) {
        RevealContextOutcome::Revealed {
            snippet,
            matched_value,
            status,
            metadata,
            ..
        } => {
            assert_eq!(
                status,
                SpanVerifyStatus::Verified,
                "expected Verified for {:?} ({})",
                finding.locator,
                finding.detector_key
            );
            (
                snippet.as_str().to_owned(),
                matched_value.map(|v| v.as_str().to_owned()),
                metadata,
            )
        }
        other => panic!(
            "expected Revealed for {:?} ({}), got {other:?}",
            finding.locator, finding.detector_key
        ),
    }
}

#[test]
fn csv_32mib_o1_two_seek_header_and_mask_all_findings() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("giant.csv");

    let mut csv_bytes = Vec::with_capacity(33 * 1024 * 1024);
    csv_bytes.extend_from_slice(b"customer_name,card_pan,snils_num\n");
    let filler_row = b"Regular User,not-a-card,no-snils\n";
    while csv_bytes.len() < 32 * 1024 * 1024 {
        csv_bytes.extend_from_slice(filler_row);
    }
    let target_row_start = csv_bytes.len();
    csv_bytes.extend_from_slice(b"Alice,4276-3800-1234-5679,112-233-445 95\n");
    csv_bytes.extend_from_slice(b"Bob,none,none\n");

    fs::write(&path, &csv_bytes).unwrap();

    let card_offset = target_row_start + "Alice,".len();
    let card_end = card_offset + "4276-3800-1234-5679".len();

    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x21u8; 32]);
    let card_hmac = key.compute_value_hmac(
        "global.payment.card",
        NORMALIZER_VERSION_V1,
        b"4276380012345679",
    );

    let finding = ScannedFinding {
        detector_key: String::from("global.payment.card"),
        value_hmac: card_hmac,
        locator: Locator::file_byte_range("file:///giant.csv", card_offset as u64, card_end as u64),
        encoding: Some(String::from("UTF-8")),
        matched_text: String::from("4276-3800-1234-5679"),
    };

    // 1. Verify exact 2-read O(1) via CountingSource.
    let resolver = FormatLocatorResolver::new();
    let counting = Arc::new(CountingSource::new(Arc::new(csv_bytes)));
    let catalog = ads_reveal::DetectionPlanCatalog::new(Arc::clone(&plan));
    let mut resolve_req = ads_reveal::ResolveLocatorRequest::new(
        &path,
        &finding.locator,
        &finding.detector_key,
        *key.key_id(),
        finding.value_hmac,
    );
    resolve_req.encoding = Some(String::from("UTF-8"));
    let res =
        resolver.resolve_with_source(Arc::clone(&counting) as _, &resolve_req, &catalog, &key);
    assert_eq!(
        counting.read_count(),
        2,
        "CSV resolver MUST perform exactly 2 reads (header + window)"
    );
    match res {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), "4276-3800-1234-5679");
            assert_eq!(span.metadata.format.as_deref(), Some("csv"));
            assert_eq!(span.metadata.column_name.as_deref(), Some("card_pan"));
            assert_eq!(span.metadata.col, Some(1));
            assert_eq!(
                span.metadata.header_line.as_deref(),
                Some("customer_name,card_pan,snils_num")
            );
        }
        other => panic!("expected Resolved, got {other:?}"),
    }

    // 2. Verify RevealContextService (MaskAllFindings and Raw) on the 32 MiB file on disk in O(1) time.
    let service = make_service(&plan);
    let t0 = Instant::now();
    let (masked_snippet, masked_raw, meta) = assert_context_verified(
        &service,
        &key,
        &path,
        &finding,
        ContextDisplayMode::MaskAllFindings,
    );
    let elapsed = t0.elapsed();
    assert!(
        elapsed.as_millis() < 500,
        "O(1) CSV reveal took too long: {elapsed:?}"
    );
    assert!(masked_raw.is_none());
    assert_eq!(meta.column_name.as_deref(), Some("card_pan"));
    assert!(masked_snippet.contains("4276-****-****-5679"));
    assert!(!masked_snippet.contains("4276-3800-1234-5679"));
    assert!(
        !masked_snippet.contains("112-233-445 95"),
        "neighboring SNILS in CSV row MUST be masked in MaskAllFindings: {masked_snippet}"
    );

    let (raw_snippet, raw_val, _) =
        assert_context_verified(&service, &key, &path, &finding, ContextDisplayMode::Raw);
    assert_eq!(raw_val.as_deref(), Some("4276-3800-1234-5679"));
    assert!(raw_snippet.contains("4276-3800-1234-5679"));
    assert!(raw_snippet.contains("112-233-445 95"));
}

#[test]
fn csv_escaped_quotes_and_cp1251_mask_all_findings() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x22u8; 32]);
    let service = make_service(&plan);

    // Escaped quotes CSV ("" -> ") + neighboring PII in same row.
    let csv_path = dir.path().join("escaped.csv");
    let csv_text =
        "owner,note,snils\nAlice,\"He said \"\"4276-3800-1234-5679\"\" ok\",112-233-445 95\n";
    fs::write(&csv_path, csv_text.as_bytes()).unwrap();
    let findings = scan_bytes_to_findings(&plan, &key, "escaped.csv", csv_text.as_bytes());
    let card_f = findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("card finding");
    assert!(
        matches!(
            card_f.locator.segments.as_slice(),
            [
                LocatorSegment::SpreadsheetCell {
                    sheet,
                    row: 1,
                    col: 1
                },
                LocatorSegment::FileByteRange { .. }
            ] if sheet == "csv"
        ),
        "unexpected CSV escaped locator: {:?}",
        card_f.locator
    );
    let (snippet, _, meta) = assert_context_verified(
        &service,
        &key,
        &csv_path,
        card_f,
        ContextDisplayMode::MaskAllFindings,
    );
    assert_eq!(meta.format.as_deref(), Some("csv"));
    assert_eq!(meta.column_name.as_deref(), Some("note"));
    assert_eq!(meta.row, Some(1));
    assert_eq!(meta.col, Some(1));
    assert!(snippet.contains("4276-****-****-5679"));
    assert!(!snippet.contains("112-233-445 95"));

    // CP1251 CSV with Cyrillic header and UserSignature ("СекретПроекта") + card.
    let cp_path = dir.path().join("cp1251.csv");
    let cp_utf8 =
        "Имя,Карта,Заметка\nИван,4276-3800-1234-5679,\"Тест \"\"СекретПроекта\"\" тут\"\n";
    let (cp_bytes, _, _) = WINDOWS_1251.encode(cp_utf8);
    fs::write(&cp_path, cp_bytes.as_ref()).unwrap();
    let cp_findings = scan_bytes_to_findings(&plan, &key, "cp1251.csv", cp_bytes.as_ref());
    let cp_card = cp_findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("cp1251 card");
    let cp_sig = cp_findings
        .iter()
        .find(|f| f.detector_key == "user.sig.secret")
        .expect("cp1251 user sig");

    let (card_snip, _, card_meta) = assert_context_verified(
        &service,
        &key,
        &cp_path,
        cp_card,
        ContextDisplayMode::MaskAllFindings,
    );
    assert_eq!(card_meta.column_name.as_deref(), Some("Карта"));
    assert!(card_snip.contains("4276-****-****-5679"));
    assert!(!card_snip.contains("СекретПроекта"));

    let (sig_snip, sig_raw, sig_meta) =
        assert_context_verified(&service, &key, &cp_path, cp_sig, ContextDisplayMode::Raw);
    assert_eq!(sig_meta.column_name.as_deref(), Some("Заметка"));
    assert_eq!(sig_meta.row, Some(1));
    assert_eq!(sig_meta.col, Some(2));
    assert_eq!(sig_raw.as_deref(), Some("СекретПроекта"));
    assert!(sig_snip.contains("СекретПроекта"));
}

#[test]
fn structured_formats_jsonl_json_yaml_xml_html_resolve_and_verify() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x23u8; 32]);
    let service = make_service(&plan);

    // 1. JSONL: [FileByteRange, JsonPath]
    let jsonl_path = dir.path().join("records.jsonl");
    let jsonl_bytes =
        b"{\"id\":1,\"email\":\"alpha@example.com\"}\n{\"id\":2,\"card\":\"4276-3800-1234-5679\",\"snils\":\"112-233-445 95\"}\n";
    fs::write(&jsonl_path, jsonl_bytes).unwrap();
    let jsonl_findings = scan_bytes_to_findings(&plan, &key, "records.jsonl", jsonl_bytes);
    let jl_card = jsonl_findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("jsonl card");
    assert!(matches!(
        jl_card.locator.segments.as_slice(),
        [
            LocatorSegment::FileByteRange { .. },
            LocatorSegment::JsonPath { .. }
        ]
    ));
    let (jl_snip, _, jl_meta) = assert_context_verified(
        &service,
        &key,
        &jsonl_path,
        jl_card,
        ContextDisplayMode::MaskAllFindings,
    );
    assert_eq!(jl_meta.format.as_deref(), Some("jsonl"));
    assert!(jl_snip.contains("4276-****-****-5679"));

    // 2. JSON: [JsonPath]
    let json_path = dir.path().join("doc.json");
    let json_bytes =
        br#"{"users":[{"name":"Alice","email":"alice@example.com","card":"4276-3800-1234-5679"}]}"#;
    fs::write(&json_path, json_bytes).unwrap();
    let json_findings = scan_bytes_to_findings(&plan, &key, "doc.json", json_bytes);
    let j_email = json_findings
        .iter()
        .find(|f| f.detector_key == "global.contact.email")
        .expect("json email");
    assert!(matches!(
        j_email.locator.segments.as_slice(),
        [LocatorSegment::JsonPath { .. }]
    ));
    let (j_snip, _, j_meta) = assert_context_verified(
        &service,
        &key,
        &json_path,
        j_email,
        ContextDisplayMode::MaskAllFindings,
    );
    assert_eq!(j_meta.format.as_deref(), Some("json"));
    assert!(j_snip.contains("al***@*****.com") || !j_snip.contains("alice@example.com"));

    // 3. YAML: [JsonPath]
    let yaml_path = dir.path().join("config.yaml");
    let yaml_bytes =
        b"service:\n  contact: ops@corp.example\n  backup_card: \"4276-3800-1234-5679\"\n";
    fs::write(&yaml_path, yaml_bytes).unwrap();
    let yaml_findings = scan_bytes_to_findings(&plan, &key, "config.yaml", yaml_bytes);
    let y_card = yaml_findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("yaml card");
    let (y_snip, _, y_meta) = assert_context_verified(
        &service,
        &key,
        &yaml_path,
        y_card,
        ContextDisplayMode::MaskAllFindings,
    );
    assert_eq!(y_meta.format.as_deref(), Some("yaml"));
    assert!(y_snip.contains("4276-****-****-5679"));

    // 4. XML: [JsonPath, FileByteRange]
    let xml_path = dir.path().join("data.xml");
    let xml_bytes =
        br#"<?xml version="1.0" encoding="UTF-8"?><root><item id="1"><card>4276-3800-1234-5679</card></item><item attr="sec@example.com"/></root>"#;
    fs::write(&xml_path, xml_bytes).unwrap();
    let xml_findings = scan_bytes_to_findings(&plan, &key, "data.xml", xml_bytes);
    let x_card = xml_findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("xml card");
    let x_email = xml_findings
        .iter()
        .find(|f| f.detector_key == "global.contact.email")
        .expect("xml attr email");
    let (xc_snip, _, xc_meta) = assert_context_verified(
        &service,
        &key,
        &xml_path,
        x_card,
        ContextDisplayMode::MaskAllFindings,
    );
    assert_eq!(xc_meta.format.as_deref(), Some("xml"));
    assert!(xc_snip.contains("4276-****-****-5679"));
    let (xe_snip, _, _) = assert_context_verified(
        &service,
        &key,
        &xml_path,
        x_email,
        ContextDisplayMode::MaskAllFindings,
    );
    assert!(!xe_snip.contains("sec@example.com"));

    // 5. HTML: 0-based SpreadsheetCell and FileByteRange
    let html_path = dir.path().join("report.html");
    let html_bytes = br"<html><body><p>Contact: admin@example.com</p><table><tr><th>Owner</th><th>Card</th></tr><tr><td>Bob</td><td>4276-3800-1234-5679</td></tr></table></body></html>";
    fs::write(&html_path, html_bytes).unwrap();
    let html_findings = scan_bytes_to_findings(&plan, &key, "report.html", html_bytes);
    let h_card = html_findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("html table card");
    let h_email = html_findings
        .iter()
        .find(|f| f.detector_key == "global.contact.email")
        .expect("html text email");
    assert!(matches!(
        h_card.locator.segments.as_slice(),
        [LocatorSegment::SpreadsheetCell { row: 0, col: 1, .. }]
    ));
    let (hc_snip, _, hc_meta) = assert_context_verified(
        &service,
        &key,
        &html_path,
        h_card,
        ContextDisplayMode::MaskAllFindings,
    );
    assert_eq!(hc_meta.format.as_deref(), Some("html"));
    assert_eq!(hc_meta.row, Some(0));
    assert_eq!(hc_meta.col, Some(1));
    assert_eq!(hc_meta.column_name.as_deref(), Some("Card"));
    assert!(hc_snip.contains("4276-****-****-5679"));

    let (he_snip, _, _) = assert_context_verified(
        &service,
        &key,
        &html_path,
        h_email,
        ContextDisplayMode::MaskAllFindings,
    );
    assert!(!he_snip.contains("admin@example.com"));
}

#[test]
fn xlsx_and_ods_cells_shared_strings_revisions_comments_and_pivot_caches() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x24u8; 32]);
    let service = make_service(&plan);

    // Build XLSX with sharedStrings substring, comments, revisionLog, pivotCacheDefinition & pivotCacheRecords
    let workbook_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="Main" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#;
    let rels_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Target="worksheets/sheet1.xml"/>
</Relationships>"#;
    let sst_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="2" uniqueCount="2">
  <si><t>CardCol</t></si>
  <si><t>Primary card: 4276-3800-1234-5679 holder</t></si>
</sst>"#;
    let sheet1_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1" t="s"><v>0</v></c></row>
    <row r="2"><c r="A2" t="s"><v>1</v></c></row>
  </sheetData>
</worksheet>"#;
    let comments_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <commentList><comment ref="A2" authorId="0"><text><t>Comment: comment@example.com</t></text></comment></commentList>
</comments>"#;
    let rev_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<revisions xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <rcc rId="1" sId="1"><nc r="B2" t="str"><v>rev@example.com</v></nc></rcc>
</revisions>"#;
    let pivot_def_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<pivotCacheDefinition xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <cacheFields count="1"><cacheField name="Notes"><sharedItems count="1"><s v="pivot@example.com"/></sharedItems></cacheField></cacheFields>
</pivotCacheDefinition>"#;

    let xlsx_bytes = build_zip(&[
        ("xl/workbook.xml", workbook_xml, 8),
        ("xl/_rels/workbook.xml.rels", rels_xml, 8),
        ("xl/sharedStrings.xml", sst_xml, 8),
        ("xl/worksheets/sheet1.xml", sheet1_xml, 8),
        ("xl/comments1.xml", comments_xml, 8),
        ("xl/revisions/revisionLog1.xml", rev_xml, 8),
        ("xl/pivotCache/pivotCacheDefinition1.xml", pivot_def_xml, 8),
    ]);
    let xlsx_path = dir.path().join("book.xlsx");
    fs::write(&xlsx_path, &xlsx_bytes).unwrap();

    let xlsx_findings = scan_bytes_to_findings(&plan, &key, "book.xlsx", &xlsx_bytes);
    let x_cell = xlsx_findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("xlsx cell card");
    assert!(matches!(
        x_cell.locator.segments.as_slice(),
        [
            LocatorSegment::ArchiveEntry { path },
            LocatorSegment::SpreadsheetCell { sheet, row: 2, col: 1 }
        ] if path == "xl/worksheets/sheet1.xml" && sheet == "Main"
    ));

    let (xc_snip, xc_raw, xc_meta) =
        assert_context_verified(&service, &key, &xlsx_path, x_cell, ContextDisplayMode::Raw);
    assert_eq!(xc_raw.as_deref(), Some("4276-3800-1234-5679"));
    assert!(xc_snip.contains("Primary card: 4276-3800-1234-5679 holder"));
    assert_eq!(xc_meta.format.as_deref(), Some("xlsx"));
    assert_eq!(xc_meta.sheet_name.as_deref(), Some("Main"));
    assert_eq!(xc_meta.row, Some(2));
    assert_eq!(xc_meta.col, Some(1));
    assert_eq!(xc_meta.column_name.as_deref(), Some("CardCol"));

    for expected_email in [
        "comment@example.com",
        "rev@example.com",
        "pivot@example.com",
    ] {
        let f = xlsx_findings
            .iter()
            .find(|f| f.matched_text == expected_email)
            .unwrap_or_else(|| panic!("missing xlsx aux finding {expected_email}"));
        let (snip, _, meta) = assert_context_verified(
            &service,
            &key,
            &xlsx_path,
            f,
            ContextDisplayMode::MaskAllFindings,
        );
        assert_eq!(meta.format.as_deref(), Some("xlsx"));
        assert!(!snip.contains(expected_email));
    }

    // Build ODS with 1-based cell + <table:tracked-changes> + <office:annotation>
    let ods_mime = b"application/vnd.oasis.opendocument.spreadsheet";
    let ods_content = br#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
                         xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0"
                         xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
  <office:body><office:spreadsheet>
    <table:tracked-changes>
      <table:cell-content-change table:id="1">
        <table:previous><table:change-track-table-cell><text:p>tracked@example.com</text:p></table:change-track-table-cell></table:previous>
      </table:cell-content-change>
    </table:tracked-changes>
    <table:table table:name="Data">
      <table:table-row><table:table-cell><text:p>CardCol</text:p></table:table-cell></table:table-row>
      <table:table-row>
        <table:table-cell>
          <office:annotation><text:p>note@example.com</text:p></office:annotation>
          <text:p>4276-3800-1234-5679</text:p>
        </table:table-cell>
      </table:table-row>
    </table:table>
  </office:spreadsheet></office:body>
</office:document-content>"#;
    let ods_bytes = build_zip(&[("mimetype", ods_mime, 0), ("content.xml", ods_content, 8)]);
    let ods_path = dir.path().join("sheet.ods");
    fs::write(&ods_path, &ods_bytes).unwrap();

    let ods_findings = scan_bytes_to_findings(&plan, &key, "sheet.ods", &ods_bytes);
    let o_cell = ods_findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("ods card");
    let (_, _, o_meta) = assert_context_verified(
        &service,
        &key,
        &ods_path,
        o_cell,
        ContextDisplayMode::MaskAllFindings,
    );
    assert_eq!(o_meta.format.as_deref(), Some("ods"));
    assert_eq!(o_meta.sheet_name.as_deref(), Some("Data"));
    assert_eq!(o_meta.row, Some(2));
    assert_eq!(o_meta.col, Some(1));
    assert_eq!(o_meta.column_name.as_deref(), Some("CardCol"));

    for expected_email in ["tracked@example.com", "note@example.com"] {
        let f = ods_findings
            .iter()
            .find(|f| f.matched_text == expected_email)
            .unwrap_or_else(|| panic!("missing ods aux finding {expected_email}"));
        assert_context_verified(
            &service,
            &key,
            &ods_path,
            f,
            ContextDisplayMode::MaskAllFindings,
        );
    }
}

#[test]
fn docx_odt_pptx_and_nested_embedding_resolve_and_verify() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x25u8; 32]);
    let service = make_service(&plan);

    // Nested XLSX inside DOCX word/embeddings/nested.xlsx
    let nested_wb = br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="Embed" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#;
    let nested_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Target="worksheets/sheet1.xml"/>
</Relationships>"#;
    let nested_sheet = br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1" t="inlineStr"><is><t>Email</t></is></c></row>
    <row r="2"><c r="A2" t="inlineStr"><is><t>nested@example.com</t></is></c></row>
  </sheetData>
</worksheet>"#;
    let nested_xlsx = build_zip(&[
        ("xl/workbook.xml", nested_wb, 8),
        ("xl/_rels/workbook.xml.rels", nested_rels, 8),
        ("xl/worksheets/sheet1.xml", nested_sheet, 8),
    ]);

    let docx_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:r><w:t>Live card: 4276-3800-1234-5679</w:t></w:r>
      <w:del w:id="1"><w:r><w:delText>deleted@example.com</w:delText></w:r></w:del>
    </w:p>
  </w:body>
</w:document>"#;
    let docx_bytes = build_zip(&[
        ("word/document.xml", docx_xml, 8),
        ("word/embeddings/nested.xlsx", &nested_xlsx, 8),
    ]);
    let docx_path = dir.path().join("doc.docx");
    fs::write(&docx_path, &docx_bytes).unwrap();

    let docx_findings = scan_bytes_to_findings(&plan, &key, "doc.docx", &docx_bytes);
    let d_live = docx_findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("docx live card");
    let d_del = docx_findings
        .iter()
        .find(|f| f.matched_text == "deleted@example.com")
        .expect("docx deleted email");
    let d_embed = docx_findings
        .iter()
        .find(|f| f.matched_text == "nested@example.com")
        .expect("docx embedded xlsx email");

    let (dl_snip, _, dl_meta) = assert_context_verified(
        &service,
        &key,
        &docx_path,
        d_live,
        ContextDisplayMode::MaskAllFindings,
    );
    assert_eq!(dl_meta.format.as_deref(), Some("docx"));
    assert_eq!(dl_meta.part_path.as_deref(), Some("word/document.xml"));
    assert!(dl_snip.contains("4276-****-****-5679"));

    let (dd_snip, _, _) = assert_context_verified(
        &service,
        &key,
        &docx_path,
        d_del,
        ContextDisplayMode::MaskAllFindings,
    );
    assert!(!dd_snip.contains("deleted@example.com"));

    let (de_snip, _, de_meta) = assert_context_verified(
        &service,
        &key,
        &docx_path,
        d_embed,
        ContextDisplayMode::MaskAllFindings,
    );
    assert_eq!(de_meta.sheet_name.as_deref(), Some("Embed"));
    assert!(!de_snip.contains("nested@example.com"));

    // ODT
    let odt_mime = b"application/vnd.oasis.opendocument.text";
    let odt_content = br#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
                         xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
  <office:body><office:text>
    <text:p>ODT card 4276-3800-1234-5679 end</text:p>
  </office:text></office:body>
</office:document-content>"#;
    let odt_bytes = build_zip(&[("mimetype", odt_mime, 0), ("content.xml", odt_content, 8)]);
    let odt_path = dir.path().join("doc.odt");
    fs::write(&odt_path, &odt_bytes).unwrap();
    let odt_findings = scan_bytes_to_findings(&plan, &key, "doc.odt", &odt_bytes);
    let odt_card = odt_findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("odt card");
    let (_, _, odt_meta) = assert_context_verified(
        &service,
        &key,
        &odt_path,
        odt_card,
        ContextDisplayMode::MaskAllFindings,
    );
    assert_eq!(odt_meta.format.as_deref(), Some("odt"));

    // PPTX
    let pptx_pres = br#"<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"/>"#;
    let slide1 = br#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
       xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Slide email: slide@example.com</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld>
</p:sld>"#;
    let pptx_bytes = build_zip(&[
        ("ppt/presentation.xml", pptx_pres, 8),
        ("ppt/slides/slide1.xml", slide1, 8),
    ]);
    let pptx_path = dir.path().join("deck.pptx");
    fs::write(&pptx_path, &pptx_bytes).unwrap();
    let pptx_findings = scan_bytes_to_findings(&plan, &key, "deck.pptx", &pptx_bytes);
    let pptx_email = pptx_findings
        .iter()
        .find(|f| f.detector_key == "global.contact.email")
        .expect("pptx email");
    let (_, _, pptx_meta) = assert_context_verified(
        &service,
        &key,
        &pptx_path,
        pptx_email,
        ContextDisplayMode::MaskAllFindings,
    );
    assert_eq!(pptx_meta.format.as_deref(), Some("pptx"));
    assert_eq!(
        pptx_meta.part_path.as_deref(),
        Some("ppt/slides/slide1.xml")
    );
}

fn build_minimal_pdf_with_text(line: &str) -> Vec<u8> {
    let stream_body = format!("BT /F1 12 Tf 72 720 Td ({line}) Tj ET\n");
    let objs = [
        "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_string(),
        "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n".to_string(),
        "3 0 obj\n<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n".to_string(),
        "4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n".to_string(),
        format!(
            "5 0 obj\n<< /Length {} >>\nstream\n{}endstream\nendobj\n",
            stream_body.len(),
            stream_body
        ),
    ];

    let mut out = Vec::from(b"%PDF-1.4\n".as_slice());
    let mut offsets = Vec::new();
    for obj in &objs {
        offsets.push(out.len());
        out.extend_from_slice(obj.as_bytes());
    }
    let xref_off = out.len();
    out.extend_from_slice(b"xref\n0 6\n0000000000 65535 f \n");
    for off in offsets {
        out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(b"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n");
    out.extend_from_slice(format!("{xref_off}\n%%EOF\n").as_bytes());
    out
}

#[test]
fn pdf_resolves_via_pdf_fast_extractor_and_explicit_range() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x26u8; 32]);
    let service = make_service(&plan);

    let pdf_bytes = build_minimal_pdf_with_text("Owner card 4276-3800-1234-5679 end");
    let pdf_path = dir.path().join("statement.pdf");
    fs::write(&pdf_path, &pdf_bytes).unwrap();

    let pdf_findings = scan_bytes_to_findings(&plan, &key, "statement.pdf", &pdf_bytes);
    let p_card = pdf_findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("pdf card");
    assert!(matches!(
        p_card.locator.segments.as_slice(),
        [LocatorSegment::DocumentPage { page: 1 }]
    ));

    let (snip, _, meta) = assert_context_verified(
        &service,
        &key,
        &pdf_path,
        p_card,
        ContextDisplayMode::MaskAllFindings,
    );
    assert_eq!(meta.format.as_deref(), Some("pdf"));
    assert!(snip.contains("4276-****-****-5679"));

    // Also test explicit [DocumentPage, FileByteRange] locator convention
    let start = "Owner card ".len() as u64;
    let end = start + "4276-3800-1234-5679".len() as u64;
    let explicit = ScannedFinding {
        detector_key: p_card.detector_key.clone(),
        value_hmac: p_card.value_hmac,
        locator: Locator::new(
            "file:///statement.pdf",
            vec![
                LocatorSegment::DocumentPage { page: 1 },
                LocatorSegment::FileByteRange { start, end },
            ],
        ),
        encoding: None,
        matched_text: p_card.matched_text.clone(),
    };
    let (exp_snip, exp_raw, _) = assert_context_verified(
        &service,
        &key,
        &pdf_path,
        &explicit,
        ContextDisplayMode::Raw,
    );
    assert_eq!(exp_raw.as_deref(), Some("4276-3800-1234-5679"));
    assert!(exp_snip.contains("4276-3800-1234-5679"));
}

#[test]
fn archives_zip_tar_gz_nested_and_antibomb_limits() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x27u8; 32]);
    let service = make_service(&plan);

    // 1. Nested ZIP -> CSV & DOCX
    let inner_csv = b"user,card\nBob,4276-3800-1234-5679\n";
    let docx_xml = br#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>zipdocx@example.com</w:t></w:r></w:p></w:body></w:document>"#;
    let inner_docx = build_zip(&[("word/document.xml", docx_xml, 8)]);
    let outer_zip = build_zip(&[
        ("nested/data.csv", inner_csv, 8),
        ("nested/doc.docx", &inner_docx, 8),
    ]);
    let zip_path = dir.path().join("bundle.zip");
    fs::write(&zip_path, &outer_zip).unwrap();

    let zip_findings = scan_bytes_to_findings(&plan, &key, "bundle.zip", &outer_zip);
    let z_csv = zip_findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("zip->csv card");
    let z_docx = zip_findings
        .iter()
        .find(|f| f.detector_key == "global.contact.email")
        .expect("zip->docx email");

    let (zc_snip, _, zc_meta) = assert_context_verified(
        &service,
        &key,
        &zip_path,
        z_csv,
        ContextDisplayMode::MaskAllFindings,
    );
    assert_eq!(zc_meta.column_name.as_deref(), Some("card"));
    assert!(zc_snip.contains("4276-****-****-5679"));

    let (zd_snip, _, _) = assert_context_verified(
        &service,
        &key,
        &zip_path,
        z_docx,
        ContextDisplayMode::MaskAllFindings,
    );
    assert!(!zd_snip.contains("zipdocx@example.com"));

    // 2. TAR.GZ -> CSV
    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        let mut header = tar::Header::new_gnu();
        header.set_size(inner_csv.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "dir/inner.csv", &inner_csv[..])
            .unwrap();
        builder.finish().unwrap();
    }
    let mut gz_enc = GzEncoder::new(Vec::new(), Compression::default());
    gz_enc.write_all(&tar_buf).unwrap();
    let tgz_bytes = gz_enc.finish().unwrap();
    let tgz_path = dir.path().join("archive.tar.gz");
    fs::write(&tgz_path, &tgz_bytes).unwrap();

    let tgz_findings = scan_bytes_to_findings(&plan, &key, "archive.tar.gz", &tgz_bytes);
    let tgz_card = tgz_findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("tar.gz->csv card");
    let (tgz_snip, _, tgz_meta) = assert_context_verified(
        &service,
        &key,
        &tgz_path,
        tgz_card,
        ContextDisplayMode::MaskAllFindings,
    );
    assert_eq!(tgz_meta.column_name.as_deref(), Some("card"));
    assert!(tgz_snip.contains("4276-****-****-5679"));

    // 3. AntiBombLimits enforcement (tiny max_expanded_bytes rejects large entry)
    let big_payload = format!("4276-3800-1234-5679 {}", "A".repeat(4096));
    let bomb_zip = build_zip(&[("big.txt", big_payload.as_bytes(), 8)]);
    let bomb_path = dir.path().join("bomb.zip");
    fs::write(&bomb_path, &bomb_zip).unwrap();
    let bomb_loc = Locator::new(
        "file:///bomb.zip",
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("big.txt"),
            },
            LocatorSegment::FileByteRange { start: 0, end: 19 },
        ],
    );
    let strict_resolver = FormatLocatorResolver::with_limits(AntiBombLimits {
        max_depth: 2,
        max_expanded_bytes: 1024,
        min_ratio_check_bytes: 512,
        max_expansion_ratio: 2,
    });
    let strict_service =
        RevealContextService::new(Arc::clone(&plan)).with_resolver(Box::new(strict_resolver));
    let bomb_req = RevealContextRequest::new(
        &bomb_path,
        &bomb_loc,
        "global.payment.card",
        *key.key_id(),
        z_csv.value_hmac,
    );
    assert!(
        matches!(
            strict_service.reveal_context(&bomb_req, &key),
            RevealContextOutcome::IoError(_)
        ),
        "exceeding AntiBombLimits must fail safely with IoError"
    );

    // 4. Path traversal guard in ArchiveEntry
    let trav_loc = Locator::new(
        "file:///bundle.zip",
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("../../etc/passwd"),
            },
            LocatorSegment::FileByteRange { start: 0, end: 19 },
        ],
    );
    let trav_req = RevealContextRequest::new(
        &zip_path,
        &trav_loc,
        "global.payment.card",
        *key.key_id(),
        z_csv.value_hmac,
    );
    assert!(
        !matches!(
            service.reveal_context(&trav_req, &key),
            RevealContextOutcome::Revealed { .. }
        ),
        "path traversal archive entry must be rejected"
    );
}

#[test]
fn flat_on_demand_reveal_still_rejects_composite_and_txt_delegates_to_flat_resolver() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x28u8; 32]);
    let service = make_service(&plan);

    let txt_path = dir.path().join("plain.txt");
    fs::write(&txt_path, b"card=4276-3800-1234-5679").unwrap();
    let flat_loc = Locator::file_byte_range("file:///plain.txt", 5, 24);
    let card_hmac = key.compute_value_hmac(
        "global.payment.card",
        NORMALIZER_VERSION_V1,
        b"4276380012345679",
    );

    // FormatLocatorResolver MUST NOT hijack flat .txt [FileByteRange]; RevealContextService delegates to FlatFileLocatorResolver.
    let resolver = FormatLocatorResolver::new();
    assert!(!resolver.supports(&txt_path, &flat_loc));

    let txt_req = RevealContextRequest::new(
        &txt_path,
        &flat_loc,
        "global.payment.card",
        *key.key_id(),
        card_hmac,
    );
    match service.reveal_context(&txt_req, &key) {
        RevealContextOutcome::Revealed {
            status, snippet, ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert!(snippet.contains("4276-****-****-5679"));
        }
        other => panic!("expected flat delegation to succeed, got {other:?}"),
    }

    // Invariant: OnDemandReveal::reveal MUST still return UnsupportedLocator for composite locators!
    let composite_loc = Locator::new(
        "file:///bundle.zip",
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("inner.csv"),
            },
            LocatorSegment::FileByteRange { start: 0, end: 19 },
        ],
    );
    assert_eq!(
        OnDemandReveal::reveal(
            &RevealRequest {
                file_path: &txt_path,
                source_uri: None,
                locator: &composite_loc,
                detector_key: "global.payment.card",
                key_id: *key.key_id(),
                expected_value_hmac: card_hmac,
                encoding: None,
            },
            service.catalog(),
            &key,
            None,
        ),
        RevealOutcome::UnsupportedLocator
    );
}

#[test]
fn docx_many_deletions_in_single_paragraph_flush_without_exceeding_buffer_limit() {
    use std::fmt::Write as _;

    // 180 deletions * 8 KiB = ~1.44 MiB (> 1 MiB MAX_PARAGRAPH_BUFFER_BYTES) inside one <w:p>
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>LiveStart-</w:t></w:r>"#,
    );
    for i in 0..180 {
        let payload = "X".repeat(8 * 1024);
        let _ = write!(
            xml,
            r#"<w:del w:id="{i}"><w:r><w:delText>DEL_{i:03}_{payload}</w:delText></w:r></w:del>"#
        );
    }
    xml.push_str(r"<w:r><w:t>LiveEnd</w:t></w:r></w:p></w:body></w:document>");

    let docx = build_zip(&[("word/document.xml", xml.as_bytes(), 8)]);
    let probe = ProbeInfo::new(&docx).with_file_name("many_dels.docx");
    let ctx = ExtractContext::new(test_governor());
    let mut sink2 = CollectEventsSink::default();
    let mut input2 = ExtractInput::from_slice(&docx);
    let registry = ExtractorRegistry::with_builtin_extractors();
    let res = extract_recursive(&registry, &probe, &mut input2, &ctx, &mut sink2).unwrap();
    assert!(matches!(res, ExtractRouteOutcome::Completed { .. }));

    let full_stream: String = sink2.text_chunks.iter().map(|(t, ..)| t.as_str()).collect();
    assert!(
        full_stream.contains("LiveStart-LiveEnd"),
        "live paragraph text must remain contiguous"
    );
    let live_pos = full_stream.find("LiveStart-LiveEnd").unwrap();
    let first_del_pos = full_stream.find("DEL_000_").unwrap();
    let last_del_pos = full_stream.find("DEL_179_").unwrap();
    assert!(
        first_del_pos < live_pos,
        "early deletions must flush before live paragraph end once 1 MiB threshold is exceeded"
    );
    assert!(
        last_del_pos > live_pos,
        "trailing deletions under 1 MiB flush after live paragraph end"
    );
}

#[test]
fn review_f1_nested_zip_shares_quota_session_for_cumulative_expanded_bytes() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x41u8; 32]);

    // Each payload alone (~36 KiB) is under max_expanded_bytes (50 KiB),
    // but outer ZIP (inner.zip ~36 KiB stored) + inner ZIP (note.txt ~36 KiB) = ~72 KiB > 50 KiB.
    let mut txt = "0123456789abcdef".repeat(2300);
    txt.push_str(" secret 4276-3800-1234-5679 end");
    let inner_zip = build_zip(&[("note.txt", txt.as_bytes(), 8)]);
    assert!(inner_zip.len() < 45 * 1024);
    // Pad inner_zip or use stored inner_zip (~37 KiB incompressible or uncompressed)
    let mut inner_uncompressed = build_zip(&[("note.txt", txt.as_bytes(), 0)]);
    let _ = &mut inner_uncompressed;
    let outer_zip = build_zip(&[("inner.zip", &inner_uncompressed, 0)]);

    let zip_path = dir.path().join("nested_quota.zip");
    fs::write(&zip_path, &outer_zip).unwrap();

    let findings = scan_bytes_to_findings(&plan, &key, "nested_quota.zip", &outer_zip);
    let card = findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("card in nested zip");

    let limits = AntiBombLimits {
        max_expanded_bytes: 50 * 1024,
        ..AntiBombLimits::default()
    };
    let resolver = FormatLocatorResolver::with_limits(limits);
    let catalog = ads_reveal::DetectionPlanCatalog::new(Arc::clone(&plan));
    let req = ads_reveal::ResolveLocatorRequest::new(
        &zip_path,
        &card.locator,
        &card.detector_key,
        *key.key_id(),
        card.value_hmac,
    );
    let outcome = resolver.resolve(&req, &catalog, &key);
    assert!(
        matches!(outcome, ResolveOutcome::IoError(ref msg) if msg.contains("quota") || msg.contains("limit")),
        "cumulative nested expanded bytes (>50 KiB) must fail quota, got {outcome:?}"
    );
}

#[test]
fn review_f2_html_file_byte_range_preserves_boundary_broken_and_value_changed_context() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x42u8; 32]);
    let service = make_service(&plan);

    let orig_html = b"<html><body><p>4276-3800-1234-5679</p></body></html>";
    let html_path = dir.path().join("page.html");
    fs::write(&html_path, orig_html).unwrap();

    let findings = scan_bytes_to_findings(&plan, &key, "page.html", orig_html);
    let card = findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("html card");

    // Mutate trailing digit boundary without changing bytes in [raw_start..raw_end]
    let broken_html = b"<html><body><p>4276-3800-1234-56799</p></body></html>";
    fs::write(&html_path, broken_html).unwrap();
    let mut req_broken = RevealContextRequest::new(
        &html_path,
        &card.locator,
        &card.detector_key,
        *key.key_id(),
        card.value_hmac,
    );
    req_broken.encoding.clone_from(&card.encoding);
    req_broken.context_radius_chars = 64;
    req_broken.mode = ContextDisplayMode::Raw;
    match service.reveal_context(&req_broken, &key) {
        RevealContextOutcome::Revealed { status, .. } => {
            assert_eq!(
                status,
                SpanVerifyStatus::BoundaryBroken,
                "HTML FileByteRange MUST return BoundaryBroken when trailing boundary breaks"
            );
        }
        other => panic!("expected Revealed(BoundaryBroken), got {other:?}"),
    }

    // Mutate digits inside span to another Luhn-valid card -> ValueChanged must preserve surrounding `<p>...</p>` context
    let changed_html = b"<html><body><p>4276-3800-1234-5661</p></body></html>";
    fs::write(&html_path, changed_html).unwrap();
    match service.reveal_context(&req_broken, &key) {
        RevealContextOutcome::Revealed {
            status, snippet, ..
        } => {
            assert_eq!(status, SpanVerifyStatus::ValueChanged);
            assert!(
                snippet.contains("<p>") && snippet.contains("</p>"),
                "ValueChanged should preserve surrounding HTML context, got {snippet:?}"
            );
        }
        other => panic!("expected Revealed(ValueChanged), got {other:?}"),
    }
}

#[test]
fn review_f3_ods_cell_after_large_tracked_changes_does_not_panic() {
    use std::fmt::Write as _;

    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x43u8; 32]);
    let service = make_service(&plan);

    let mut content = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
<office:body><office:spreadsheet><table:tracked-changes>"#,
    );
    // 4 tracked-change paragraphs of ~40 KiB each (~160 KiB) trigger >= 2 flushes of 64 KiB chunks
    for i in 0..4 {
        let pad = "A".repeat(40 * 1024);
        let _ = write!(
            content,
            "<table:cell-content-change><table:previous><text:p>TRACKED_{i:02}_{pad}</text:p></table:previous></table:cell-content-change>"
        );
    }
    content.push_str(
        r#"</table:tracked-changes>
<table:table table:name="Sheet1">
<table:table-row><table:table-cell><text:p>CardCol</text:p></table:table-cell></table:table-row>
<table:table-row><table:table-cell><text:p>4276-3800-1234-5679</text:p></table:table-cell></table:table-row>
</table:table></office:spreadsheet></office:body></office:document-content>"#,
    );

    let ods = build_zip(&[
        (
            "mimetype",
            b"application/vnd.oasis.opendocument.spreadsheet",
            0,
        ),
        ("content.xml", content.as_bytes(), 8),
    ]);
    let ods_path = dir.path().join("tracked.ods");
    fs::write(&ods_path, &ods).unwrap();

    let findings = scan_bytes_to_findings(&plan, &key, "tracked.ods", &ods);
    let cell_card = findings
        .iter()
        .find(|f| {
            f.detector_key == "global.payment.card"
                && matches!(
                    f.locator.segments.as_slice(),
                    [
                        LocatorSegment::ArchiveEntry { .. },
                        LocatorSegment::SpreadsheetCell { .. }
                    ]
                )
        })
        .expect("ods cell card");

    let (snip, raw, meta) = assert_context_verified(
        &service,
        &key,
        &ods_path,
        cell_card,
        ContextDisplayMode::Raw,
    );
    assert_eq!(raw.as_deref(), Some("4276-3800-1234-5679"));
    assert_eq!(meta.column_name.as_deref(), Some("CardCol"));
    assert!(snip.contains("4276-3800-1234-5679"));
}

#[test]
fn review_f4_csv_pre_bom_locator_returns_not_a_match_and_utf16_csv_resolves() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x44u8; 32]);
    let service = make_service(&plan);

    // 1. Pre-BOM FileByteRange on UTF-8 BOM CSV must return NotAMatch (not underflow panic)
    let mut bom_csv = vec![0xEF, 0xBB, 0xBF];
    bom_csv.extend_from_slice(b"name,card\nAlice,4276-3800-1234-5679\n");
    let bom_path = dir.path().join("bom.csv");
    fs::write(&bom_path, &bom_csv).unwrap();
    let valid_findings = scan_bytes_to_findings(&plan, &key, "bom.csv", &bom_csv);
    let card_hmac = valid_findings[0].value_hmac;

    let resolver = FormatLocatorResolver::new();
    let catalog = ads_reveal::DetectionPlanCatalog::new(Arc::clone(&plan));
    let pre_bom_loc = Locator::new(
        "file:///bom.csv",
        vec![LocatorSegment::FileByteRange { start: 0, end: 2 }],
    );
    let pre_bom_req = ads_reveal::ResolveLocatorRequest::new(
        &bom_path,
        &pre_bom_loc,
        "global.payment.card",
        *key.key_id(),
        card_hmac,
    );
    match resolver.resolve(&pre_bom_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => assert_eq!(span.status, SpanVerifyStatus::NotAMatch),
        other => panic!("expected Resolved(NotAMatch), got {other:?}"),
    }

    // 2. UTF-16LE CSV with BOM + [FileByteRange]
    let utf16_text = "name,card\r\nAlice,4276-3800-1234-5679\r\nBob,admin@example.com\r\n";
    let mut utf16_csv = vec![0xFF, 0xFE];
    for u in utf16_text.encode_utf16() {
        utf16_csv.extend_from_slice(&u.to_le_bytes());
    }
    let utf16_path = dir.path().join("utf16.csv");
    fs::write(&utf16_path, &utf16_csv).unwrap();

    let findings = scan_bytes_to_findings(&plan, &key, "utf16.csv", &utf16_csv);
    let card = findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("utf16 csv card via TextExtractor");
    let (snip, raw, meta) =
        assert_context_verified(&service, &key, &utf16_path, card, ContextDisplayMode::Raw);
    assert_eq!(raw.as_deref(), Some("4276-3800-1234-5679"));
    assert_eq!(meta.format.as_deref(), Some("csv"));
    assert_eq!(meta.column_name.as_deref(), Some("card"));
    assert_eq!(meta.header_line.as_deref(), Some("name,card"));
    assert!(snip.contains("Alice,4276-3800-1234-5679"));
}

#[test]
fn review_f5_utf16_xml_with_encoding_declaration_resolves_without_double_decode() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x45u8; 32]);
    let service = make_service(&plan);

    let xml_str =
        r#"<?xml version="1.0" encoding="UTF-16"?><root><card>4276-3800-1234-5679</card></root>"#;
    let mut xml_u16 = vec![0xFF, 0xFE];
    for u in xml_str.encode_utf16() {
        xml_u16.extend_from_slice(&u.to_le_bytes());
    }
    let xml_path = dir.path().join("utf16.xml");
    fs::write(&xml_path, &xml_u16).unwrap();

    let findings = scan_bytes_to_findings(&plan, &key, "utf16.xml", &xml_u16);
    let card = findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("utf16 xml card");

    let (snip, raw, meta) =
        assert_context_verified(&service, &key, &xml_path, card, ContextDisplayMode::Raw);
    assert_eq!(raw.as_deref(), Some("4276-3800-1234-5679"));
    assert_eq!(meta.format.as_deref(), Some("xml"));
    assert!(snip.contains("4276-3800-1234-5679"));
}

#[test]
fn review_f6_yaml_io_error_propagates_instead_of_not_a_match() {
    struct FailingYamlSource(AtomicUsize);
    impl RandomAccessSource for FailingYamlSource {
        fn len(&self) -> u64 {
            64
        }
        fn read_at(&self, _offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.0.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                // Succeed on initial encoding probe (`read_head_and_detect`) in a single read
                let prefix = b"name: alice\n";
                buf.fill(b' ');
                let copy = prefix.len().min(buf.len());
                buf[..copy].copy_from_slice(&prefix[..copy]);
                return Ok(buf.len());
            }
            // Fail inside `SourceUtf8Transcoder::refill` -> `TranscodedChars::next()`
            Err(std::io::Error::other("simulated yaml disk read error"))
        }
    }

    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x46u8; 32]);
    let resolver = FormatLocatorResolver::new();
    let catalog = ads_reveal::DetectionPlanCatalog::new(plan);
    let loc = Locator::new(
        "file:///fault.yaml",
        vec![LocatorSegment::JsonPath {
            path: String::from("$.card"),
        }],
    );
    let req = ads_reveal::ResolveLocatorRequest::new(
        Path::new("fault.yaml"),
        &loc,
        "global.payment.card",
        *key.key_id(),
        ads_types::Hmac256([0u8; 32]),
    );
    let outcome = resolver.resolve_with_source(
        Arc::new(FailingYamlSource(AtomicUsize::new(0))),
        &req,
        &catalog,
        &key,
    );
    assert!(
        matches!(outcome, ResolveOutcome::IoError(_)),
        "YAML read I/O failure must return IoError, got {outcome:?}"
    );
}

#[test]
fn review_f7_html_unclosed_table_and_textarea_at_eof_resolve() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x47u8; 32]);
    let service = make_service(&plan);

    // 1. Unclosed table/tr/td at EOF (CP1251 -> HtmlExtractor emits 0-based SpreadsheetCell)
    let html_unclosed_table =
        b"<html><body><table><tr><th>Card</th></tr><tr><td>4276-3800-1234-5679";
    let t_path = dir.path().join("unclosed_table.html");
    fs::write(&t_path, html_unclosed_table).unwrap();
    let mut table_findings =
        scan_bytes_to_findings(&plan, &key, "unclosed_table.html", html_unclosed_table);
    let card_cell = table_findings
        .iter()
        .find(|f| {
            f.detector_key == "global.payment.card"
                && matches!(
                    f.locator.segments.as_slice(),
                    [LocatorSegment::SpreadsheetCell { .. }]
                )
        })
        .expect("unclosed table cell finding");
    let (_, raw_t, _) =
        assert_context_verified(&service, &key, &t_path, card_cell, ContextDisplayMode::Raw);
    assert_eq!(raw_t.as_deref(), Some("4276-3800-1234-5679"));
    let _ = &mut table_findings;

    // 2. Non-UTF-8 (CP1251) unclosed <textarea> at EOF -> JsonPath $.form.notes
    let (cp_textarea, _, _) = WINDOWS_1251
        .encode("<html><body><p>Привет</p><textarea name=\"notes\">4276-3800-1234-5679");
    let ta_path = dir.path().join("unclosed_ta.html");
    fs::write(&ta_path, cp_textarea.as_ref()).unwrap();
    let ta_findings = scan_bytes_to_findings(&plan, &key, "unclosed_ta.html", cp_textarea.as_ref());
    let ta_card = ta_findings
        .iter()
        .find(|f| {
            f.detector_key == "global.payment.card"
                && matches!(
                    f.locator.segments.as_slice(),
                    [LocatorSegment::JsonPath { .. }]
                )
        })
        .expect("unclosed cp1251 textarea JsonPath finding");
    let (_, raw_ta, _) =
        assert_context_verified(&service, &key, &ta_path, ta_card, ContextDisplayMode::Raw);
    assert_eq!(raw_ta.as_deref(), Some("4276-3800-1234-5679"));
}

#[test]
fn review_f8_supports_rejects_double_jsonpath_and_zip_cp1251_txt_decodes_without_hint() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x48u8; 32]);
    let resolver = FormatLocatorResolver::new();
    let service = make_service(&plan);

    let bad_loc = Locator::new(
        "file:///a.json",
        vec![
            LocatorSegment::JsonPath {
                path: String::from("$.a"),
            },
            LocatorSegment::JsonPath {
                path: String::from("$.b"),
            },
        ],
    );
    assert!(
        !resolver.supports(Path::new("a.json"), &bad_loc),
        "[JsonPath, JsonPath] must not be claimed by supports()"
    );
    let nested_bad_loc = Locator::new(
        "file:///a.zip",
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("a.json"),
            },
            LocatorSegment::JsonPath {
                path: String::from("$.a"),
            },
            LocatorSegment::JsonPath {
                path: String::from("$.b"),
            },
        ],
    );
    assert!(
        !resolver.supports(Path::new("a.zip"), &nested_bad_loc),
        "[ArchiveEntry, JsonPath, JsonPath] must not be claimed by supports()"
    );

    // ZIP -> CP1251 notes.txt with encoding = None on RevealContextRequest
    let (cp_bytes, _, _) =
        WINDOWS_1251.encode("Клиент Иван карта: 4276-3800-1234-5679 подтверждено.\n");
    let zip_bytes = build_zip(&[("notes.txt", cp_bytes.as_ref(), 8)]);
    let zip_path = dir.path().join("cp1251_text.zip");
    fs::write(&zip_path, &zip_bytes).unwrap();

    let mut findings = scan_bytes_to_findings(&plan, &key, "cp1251_text.zip", &zip_bytes);
    let card = findings
        .iter_mut()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("cp1251 card in zip");
    // Simulate persisted ledger finding where ZipExtractor didn't forward inner encoding
    card.encoding = None;

    let (snip, raw, _) =
        assert_context_verified(&service, &key, &zip_path, card, ContextDisplayMode::Raw);
    assert_eq!(raw.as_deref(), Some("4276-3800-1234-5679"));
    assert!(
        snip.contains("Клиент Иван"),
        "expected CP1251 Russian text in context_window without encoding hint, got {snip:?}"
    );
}

#[test]
fn gate6_f2_html_cyrillic_boundary_and_textarea() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x52u8; 32]);
    let service = make_service(&plan);
    let card_hmac = key.compute_value_hmac(
        "global.payment.card",
        NORMALIZER_VERSION_V1,
        b"4276380012345679",
    );

    // (a) Multi-byte Cyrillic around an entity-encoded span -> read_adjacent_char_left / right
    // must trim partial UTF-8 bytes and catch adjacent '1' digits as BoundaryBroken.
    let entity_span = "4276&#45;3800-1234-5679";
    for (name, html) in [
        (
            "left_and_right.html",
            format!("<html><body><p>аб1{entity_span}1ая</p></body></html>"),
        ),
        (
            "left_only.html",
            format!("<html><body><p>аб1{entity_span}</p></body></html>"),
        ),
        (
            "right_only.html",
            format!("<html><body><p>{entity_span}1ая</p></body></html>"),
        ),
    ] {
        let path = dir.path().join(name);
        fs::write(&path, html.as_bytes()).unwrap();
        let start = html.find(entity_span).unwrap() as u64;
        let end = start + entity_span.len() as u64;
        let loc = Locator::file_byte_range(format!("file:///{name}"), start, end);
        let mut req =
            RevealContextRequest::new(&path, &loc, "global.payment.card", *key.key_id(), card_hmac);
        req.encoding = Some(String::from("UTF-8"));
        match service.reveal_context(&req, &key) {
            RevealContextOutcome::Revealed { status, .. } => {
                assert_eq!(
                    status,
                    SpanVerifyStatus::BoundaryBroken,
                    "expected BoundaryBroken for {name}"
                );
            }
            other => panic!("expected Revealed(BoundaryBroken) for {name}, got {other:?}"),
        }
    }

    // (b) 1<textarea>4276-3800-1234-5679</textarea>2 -> Verified (not BoundaryBroken/NotAMatch).
    let ta_html = b"1<textarea>4276-3800-1234-5679</textarea>2";
    let ta_path = dir.path().join("textarea_adj.html");
    fs::write(&ta_path, ta_html).unwrap();
    let ta_findings = scan_bytes_to_findings(&plan, &key, "textarea_adj.html", ta_html);
    let ta_card = ta_findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("textarea card finding");
    let (_, raw_ta, _) =
        assert_context_verified(&service, &key, &ta_path, ta_card, ContextDisplayMode::Raw);
    assert_eq!(raw_ta.as_deref(), Some("4276-3800-1234-5679"));
}

#[test]
fn gate6_f4_office_preflight_rejects_oversized_range_before_decompression() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x54u8; 32]);
    let catalog = ads_reveal::DetectionPlanCatalog::new(plan);
    let limits = AntiBombLimits {
        max_expanded_bytes: 512,
        ..AntiBombLimits::default()
    };
    let resolver = FormatLocatorResolver::with_limits(limits);
    let card_hmac = key.compute_value_hmac(
        "global.payment.card",
        NORMALIZER_VERSION_V1,
        b"4276380012345679",
    );

    let big_pad = "X".repeat(8 * 1024);

    // 1. DOCX word/document.xml
    let docx_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{big_pad}</w:t></w:r></w:p></w:body></w:document>"#
    );
    let docx_bytes = build_zip(&[("word/document.xml", docx_xml.as_bytes(), 8)]);
    let docx_path = dir.path().join("preflight.docx");
    fs::write(&docx_path, &docx_bytes).unwrap();
    let docx_loc = Locator::new(
        "file:///preflight.docx",
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("word/document.xml"),
            },
            LocatorSegment::FileByteRange {
                start: 0,
                end: u64::MAX,
            },
        ],
    );
    let docx_req = ads_reveal::ResolveLocatorRequest::new(
        &docx_path,
        &docx_loc,
        "global.payment.card",
        *key.key_id(),
        card_hmac,
    );
    match resolver.resolve(&docx_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => assert_eq!(span.status, SpanVerifyStatus::NotAMatch),
        other => panic!("DOCX 0..u64::MAX must short-circuit to NotAMatch, got {other:?}"),
    }

    // 2. XLSX aux part (xl/comments1.xml)
    let wb_xml = br#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"/>"#;
    let comments_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><commentList><comment ref="A1"><text><t>{big_pad}</t></text></comment></commentList></comments>"#
    );
    let xlsx_bytes = build_zip(&[
        ("xl/workbook.xml", wb_xml, 8),
        ("xl/comments1.xml", comments_xml.as_bytes(), 8),
    ]);
    let xlsx_path = dir.path().join("preflight.xlsx");
    fs::write(&xlsx_path, &xlsx_bytes).unwrap();
    let xlsx_loc = Locator::new(
        "file:///preflight.xlsx",
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("xl/comments1.xml"),
            },
            LocatorSegment::FileByteRange {
                start: 0,
                end: u64::MAX,
            },
        ],
    );
    let xlsx_req = ads_reveal::ResolveLocatorRequest::new(
        &xlsx_path,
        &xlsx_loc,
        "global.payment.card",
        *key.key_id(),
        card_hmac,
    );
    match resolver.resolve(&xlsx_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => assert_eq!(span.status, SpanVerifyStatus::NotAMatch),
        other => panic!("XLSX aux 0..u64::MAX must short-circuit to NotAMatch, got {other:?}"),
    }

    // 3. ODS content.xml
    let ods_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><office:body><office:spreadsheet><text:p>{big_pad}</text:p></office:spreadsheet></office:body></office:document-content>"#
    );
    let ods_bytes = build_zip(&[
        (
            "mimetype",
            b"application/vnd.oasis.opendocument.spreadsheet",
            0,
        ),
        ("content.xml", ods_xml.as_bytes(), 8),
    ]);
    let ods_path = dir.path().join("preflight.ods");
    fs::write(&ods_path, &ods_bytes).unwrap();
    let ods_loc = Locator::new(
        "file:///preflight.ods",
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("content.xml"),
            },
            LocatorSegment::FileByteRange {
                start: 0,
                end: u64::MAX,
            },
        ],
    );
    let ods_req = ads_reveal::ResolveLocatorRequest::new(
        &ods_path,
        &ods_loc,
        "global.payment.card",
        *key.key_id(),
        card_hmac,
    );
    match resolver.resolve(&ods_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => assert_eq!(span.status, SpanVerifyStatus::NotAMatch),
        other => panic!("ODS 0..u64::MAX must short-circuit to NotAMatch, got {other:?}"),
    }
}

#[test]
fn gate6_f5_xml_element_exceeding_max_inline_scalar_bytes_resolves() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x55u8; 32]);
    let service = make_service(&plan);

    let padding = "A".repeat(70 * 1024);
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><root><note>{padding} 4276-3800-1234-5679</note></root>"#
    );
    let xml_path = dir.path().join("giant_note.xml");
    fs::write(&xml_path, xml.as_bytes()).unwrap();

    let findings = scan_bytes_to_findings(&plan, &key, "giant_note.xml", xml.as_bytes());
    let card = findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("card in >64 KiB XML element");
    assert!(
        matches!(
            card.locator.segments.first(),
            Some(LocatorSegment::JsonPath { path }) if path == "$.root.note[0]"
        ),
        "expected $.root.note[0] for >64 KiB XML element, got {:?}",
        card.locator
    );

    let (snip, raw, meta) =
        assert_context_verified(&service, &key, &xml_path, card, ContextDisplayMode::Raw);
    assert_eq!(raw.as_deref(), Some("4276-3800-1234-5679"));
    assert_eq!(meta.format.as_deref(), Some("xml"));
    assert_eq!(meta.column_name.as_deref(), Some("note"));
    assert!(snip.contains("4276-3800-1234-5679"));
}

#[test]
fn format_locator_resolver_supports_user_regex_without_pack() {
    use ads_detect::UserRegexRule;

    let dir = tempdir().unwrap();
    let opts = PlanOptions {
        user_regexes: vec![UserRegexRule {
            key: String::from("user.emp_id"),
            pattern: String::from(r"EMP-\d{6}"),
            severity: Severity::High,
            boundary_mode: UserSigBoundary::WholeWord,
            case_insensitive: true,
            mask_default: MaskConfig::keep_first(4, '#'),
        }],
        ..PlanOptions::default()
    };
    let plan = Arc::new(
        DetectionPlan::from_sources_with_options(Vec::new(), &BTreeSet::new(), &opts).unwrap(),
    );
    let key = LedgerMasterKey::from_bytes([0x66u8; 32]);
    let service = make_service(&plan);

    let csv_bytes = b"name,emp_code\nAlice,EMP-123456\n";
    let csv_path = dir.path().join("emp.csv");
    fs::write(&csv_path, csv_bytes).unwrap();

    let findings = scan_bytes_to_findings(&plan, &key, "emp.csv", csv_bytes);
    let emp = findings
        .iter()
        .find(|f| f.detector_key == "user.emp_id")
        .expect("user.emp_id finding in csv");
    let (snip, raw, meta) =
        assert_context_verified(&service, &key, &csv_path, emp, ContextDisplayMode::Raw);
    assert_eq!(raw.as_deref(), Some("EMP-123456"));
    assert_eq!(meta.format.as_deref(), Some("csv"));
    assert!(snip.contains("EMP-123456"));

    // Structured JSON path goes through `CatalogRule::UserRegex` + `search_and_verify_in_text`.
    let json_bytes = br#"{"employee": {"id": "emp-123456"}}"#;
    let json_path = dir.path().join("emp.json");
    fs::write(&json_path, json_bytes).unwrap();
    let json_findings = scan_bytes_to_findings(&plan, &key, "emp.json", json_bytes);
    let json_emp = json_findings
        .iter()
        .find(|f| f.detector_key == "user.emp_id")
        .expect("user.emp_id finding in json");
    let (jsnip, jraw, jmeta) = assert_context_verified(
        &service,
        &key,
        &json_path,
        json_emp,
        ContextDisplayMode::Raw,
    );
    assert_eq!(jraw.as_deref(), Some("emp-123456"));
    assert_eq!(jmeta.format.as_deref(), Some("json"));
    assert!(jsnip.contains("emp-123456"));
}

struct MockPdfiumAndRarDelegate {
    pdf_page_calls: AtomicUsize,
    archive_entry_calls: AtomicUsize,
    page_text: String,
    rar_entry_bytes: Vec<u8>,
}

impl LocatorResolverDelegate for MockPdfiumAndRarDelegate {
    fn delegate_name(&self) -> &'static str {
        "mock-pdfium-and-rar"
    }

    fn resolve_document_page_text(
        &self,
        source: &Arc<dyn RandomAccessSource>,
        _name_hint: Option<&str>,
        page: u32,
        _ctx: &ExtractContext<'_>,
    ) -> Result<Option<String>, ExtractError> {
        let mut head = [0u8; 5];
        if source.len() >= 5 && source.read_exact_at(0, &mut head).is_ok() && &head == b"%PDF-" {
            self.pdf_page_calls.fetch_add(1, Ordering::SeqCst);
            if page == 2 {
                return Ok(Some(self.page_text.clone()));
            }
            return Ok(None);
        }
        Ok(None)
    }

    fn resolve_archive_entry(
        &self,
        source: &Arc<dyn RandomAccessSource>,
        _name_hint: Option<&str>,
        entry_path: &str,
        _ctx: &ExtractContext<'_>,
    ) -> Result<Option<Arc<dyn RandomAccessSource>>, ExtractError> {
        let mut head = [0u8; 4];
        if source.len() >= 4
            && source.read_exact_at(0, &mut head).is_ok()
            && &head == b"Rar!"
            && entry_path == "inner.pdf"
        {
            self.archive_entry_calls.fetch_add(1, Ordering::SeqCst);
            return Ok(Some(Arc::new(self.rar_entry_bytes.clone())));
        }
        Ok(None)
    }
}

#[test]
fn format_locator_resolver_delegates_document_page_and_archive_entry() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x77u8; 32]);
    let email = "pdfium.delegate@example.com";
    let page_text = format!("Scanned page two contact: {email} end.");

    // Create a PDF stub that PdfFastExtractor cannot parse on its own.
    let pdf_stub = b"%PDF-1.7\n%mock-scanned-image-only\n";
    let pdf_path = dir.path().join("scanned.pdf");
    fs::write(&pdf_path, pdf_stub).unwrap();

    // Create a RAR stub containing the PDF stub.
    let rar_stub = b"Rar!\x1A\x07\x00mock-rar-payload";
    let rar_path = dir.path().join("bundle.rar");
    fs::write(&rar_path, rar_stub).unwrap();

    let delegate = Arc::new(MockPdfiumAndRarDelegate {
        pdf_page_calls: AtomicUsize::new(0),
        archive_entry_calls: AtomicUsize::new(0),
        page_text,
        rar_entry_bytes: pdf_stub.to_vec(),
    });

    let mut resolver = FormatLocatorResolver::new();
    resolver.register_delegate(Arc::clone(&delegate) as Arc<dyn LocatorResolverDelegate>);
    assert_eq!(resolver.delegates().len(), 1);

    let service = RevealContextService::new(Arc::clone(&plan)).with_resolver(Box::new(resolver));

    let expected_hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        email.as_bytes(),
    );

    // 1. Top-level DocumentPage { page: 2 } routed to delegate.
    let loc_pdf = Locator::new(
        "file:///scanned.pdf",
        vec![LocatorSegment::DocumentPage { page: 2 }],
    );
    let mut req_pdf = RevealContextRequest::new(
        &pdf_path,
        &loc_pdf,
        "global.contact.email",
        *key.key_id(),
        expected_hmac,
    );
    req_pdf.mode = ContextDisplayMode::Raw;
    req_pdf.context_radius_chars = 32;
    let out_pdf = service.reveal_context(&req_pdf, &key);
    let RevealContextOutcome::Revealed {
        matched_value: raw_pdf,
        status: status_pdf,
        metadata: meta_pdf,
        ..
    } = out_pdf
    else {
        panic!("expected delegated DocumentPage reveal, got: {out_pdf:?}");
    };
    assert_eq!(status_pdf, SpanVerifyStatus::Verified);
    assert_eq!(raw_pdf.as_deref().map(String::as_str), Some(email));
    assert_eq!(meta_pdf.format.as_deref(), Some("pdf"));
    assert_eq!(meta_pdf.part_path.as_deref(), Some("page/2"));
    assert_eq!(delegate.pdf_page_calls.load(Ordering::SeqCst), 1);

    // 2. Nested [ArchiveEntry("inner.pdf"), DocumentPage { page: 2 }] inside RAR stub.
    let loc_rar = Locator::new(
        "file:///bundle.rar",
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("inner.pdf"),
            },
            LocatorSegment::DocumentPage { page: 2 },
        ],
    );
    let mut req_rar = RevealContextRequest::new(
        &rar_path,
        &loc_rar,
        "global.contact.email",
        *key.key_id(),
        expected_hmac,
    );
    req_rar.mode = ContextDisplayMode::Raw;
    req_rar.context_radius_chars = 32;
    let out_rar = service.reveal_context(&req_rar, &key);
    let RevealContextOutcome::Revealed {
        matched_value: raw_rar,
        status: status_rar,
        metadata: meta_rar,
        ..
    } = out_rar
    else {
        panic!("expected delegated RAR+DocumentPage reveal, got: {out_rar:?}");
    };
    assert_eq!(status_rar, SpanVerifyStatus::Verified);
    assert_eq!(raw_rar.as_deref().map(String::as_str), Some(email));
    assert_eq!(meta_rar.archive_path.as_deref(), Some("inner.pdf"));
    assert_eq!(meta_rar.format.as_deref(), Some("pdf"));
    assert_eq!(meta_rar.part_path.as_deref(), Some("page/2"));
    assert_eq!(delegate.archive_entry_calls.load(Ordering::SeqCst), 1);
    assert_eq!(delegate.pdf_page_calls.load(Ordering::SeqCst), 2);
}

#[test]
fn format_locator_resolver_delegates_pdf_embedded_ok_none_and_unopenable_zip() {
    struct FallbackArchiveDelegate {
        calls: AtomicUsize,
        child_bytes: Vec<u8>,
    }

    impl LocatorResolverDelegate for FallbackArchiveDelegate {
        fn delegate_name(&self) -> &'static str {
            "mock-fallback-archive"
        }

        fn resolve_archive_entry(
            &self,
            _source: &Arc<dyn RandomAccessSource>,
            _name_hint: Option<&str>,
            entry_path: &str,
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<Arc<dyn RandomAccessSource>>, ExtractError> {
            if entry_path == "attached.txt" {
                self.calls.fetch_add(1, Ordering::SeqCst);
                return Ok(Some(Arc::new(self.child_bytes.clone())));
            }
            Ok(None)
        }
    }

    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x88u8; 32]);
    let email = "embedded.fallback@example.com";
    let child_text = format!("hello {email} world");
    let email_start = child_text.find(email).unwrap() as u64;
    let email_end = email_start + email.len() as u64;
    let expected_hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        email.as_bytes(),
    );

    // Valid PDF without /EmbeddedFiles -> extract_pdf_embedded_file returns Ok(None).
    let minimal_pdf = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF";
    let pdf_path = dir.path().join("no_embedded.pdf");
    fs::write(&pdf_path, minimal_pdf).unwrap();

    // Malformed ZIP header -> ZipArchive::open_with_cancel returns Err.
    let bad_zip = b"PK\x03\x04\x14\x00not-a-valid-central-directory";
    let zip_path = dir.path().join("custom.zip");
    fs::write(&zip_path, bad_zip).unwrap();

    let delegate = Arc::new(FallbackArchiveDelegate {
        calls: AtomicUsize::new(0),
        child_bytes: child_text.into_bytes(),
    });
    let mut resolver = FormatLocatorResolver::new();
    resolver.register_delegate(Arc::clone(&delegate) as Arc<dyn LocatorResolverDelegate>);
    let service = RevealContextService::new(Arc::clone(&plan)).with_resolver(Box::new(resolver));

    for (path, uri) in [
        (&pdf_path, "file:///no_embedded.pdf"),
        (&zip_path, "file:///custom.zip"),
    ] {
        let loc = Locator::new(
            uri,
            vec![
                LocatorSegment::ArchiveEntry {
                    path: String::from("attached.txt"),
                },
                LocatorSegment::FileByteRange {
                    start: email_start,
                    end: email_end,
                },
            ],
        );
        let mut req = RevealContextRequest::new(
            path,
            &loc,
            "global.contact.email",
            *key.key_id(),
            expected_hmac,
        );
        req.mode = ContextDisplayMode::Raw;
        req.context_radius_chars = 16;
        let out = service.reveal_context(&req, &key);
        let RevealContextOutcome::Revealed {
            matched_value,
            status,
            ..
        } = out
        else {
            panic!("expected delegated reveal for {uri}, got: {out:?}");
        };
        assert_eq!(status, SpanVerifyStatus::Verified);
        assert_eq!(matched_value.as_deref().map(String::as_str), Some(email));
    }
    assert_eq!(delegate.calls.load(Ordering::SeqCst), 2);
}

#[test]
fn gate5_f4_validate_archive_entry_path_runs_before_delegate_resolve_custom() {
    struct SpyCustomDelegate {
        resolve_custom_calls: AtomicUsize,
    }

    impl LocatorResolverDelegate for SpyCustomDelegate {
        fn delegate_name(&self) -> &'static str {
            "spy-custom-delegate"
        }

        fn supports(&self, _file_path: &Path, _locator: &Locator) -> bool {
            true
        }

        fn resolve_custom(
            &self,
            _source: &Arc<dyn RandomAccessSource>,
            _name_hint: Option<&str>,
            _segments: &[LocatorSegment],
            _archive_path: Option<&str>,
            _ctx: &ExtractContext<'_>,
            _req: &ads_reveal::ResolveLocatorRequest<'_>,
            _catalog: &dyn ads_reveal::DetectorCatalog,
            _keys: &dyn ads_reveal::KeyLookup,
        ) -> Option<ResolveOutcome> {
            self.resolve_custom_calls.fetch_add(1, Ordering::SeqCst);
            Some(ResolveOutcome::UnsupportedLocator)
        }
    }

    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x99u8; 32]);
    let catalog = ads_reveal::DetectionPlanCatalog::new(plan);

    let archive_path = dir.path().join("dummy.zip");
    fs::write(
        &archive_path,
        b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
    )
    .unwrap();

    let delegate = Arc::new(SpyCustomDelegate {
        resolve_custom_calls: AtomicUsize::new(0),
    });
    let mut resolver = FormatLocatorResolver::new();
    resolver.register_delegate(Arc::clone(&delegate) as Arc<dyn LocatorResolverDelegate>);

    let traversal_loc = Locator::new(
        "file:///dummy.zip",
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("../escape.txt"),
            },
            LocatorSegment::FileByteRange { start: 0, end: 5 },
        ],
    );
    let req = ads_reveal::ResolveLocatorRequest::new(
        &archive_path,
        &traversal_loc,
        "global.contact.email",
        *key.key_id(),
        key.compute_value_hmac("global.contact.email", NORMALIZER_VERSION_V1, b"a@b.c"),
    );

    let outcome = resolver.resolve(&req, &catalog, &key);
    assert!(
        matches!(outcome, ResolveOutcome::IoError(ref msg) if msg.contains("path traversal")),
        "expected IoError rejecting unsafe ArchiveEntry path before delegates, got {outcome:?}"
    );
    assert_eq!(
        delegate.resolve_custom_calls.load(Ordering::SeqCst),
        0,
        "delegate.resolve_custom must NOT be called for unsafe ArchiveEntry path"
    );

    let nested_traversal_loc = Locator::new(
        "file:///dummy.zip",
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("outer.rar"),
            },
            LocatorSegment::ArchiveEntry {
                path: String::from("../escape.txt"),
            },
            LocatorSegment::FileByteRange { start: 0, end: 5 },
        ],
    );
    let nested_req = ads_reveal::ResolveLocatorRequest::new(
        &archive_path,
        &nested_traversal_loc,
        "global.contact.email",
        *key.key_id(),
        key.compute_value_hmac("global.contact.email", NORMALIZER_VERSION_V1, b"a@b.c"),
    );

    let nested_outcome = resolver.resolve(&nested_req, &catalog, &key);
    assert!(
        matches!(nested_outcome, ResolveOutcome::IoError(ref msg) if msg.contains("path traversal")),
        "expected IoError rejecting nested unsafe ArchiveEntry path before delegates, got {nested_outcome:?}"
    );
    assert_eq!(
        delegate.resolve_custom_calls.load(Ordering::SeqCst),
        0,
        "delegate.resolve_custom must NOT be called when nested ArchiveEntry path is unsafe"
    );
}

#[test]
fn format_locator_resolver_routes_non_file_uri_through_source_provider() {
    use ads_reveal::{SourceLocatorProvider, SourceProviderError, SourceSlice};

    struct PgMockProvider;

    impl SourceLocatorProvider for PgMockProvider {
        #[allow(clippy::unnecessary_literal_bound)]
        fn provider_name(&self) -> &str {
            "pg-mock"
        }

        fn supports(&self, uri: &str, locator: &Locator) -> bool {
            uri.starts_with("postgres://")
                && matches!(
                    locator.segments.as_slice(),
                    [LocatorSegment::DbRecord { .. }]
                )
        }

        fn read_locator_slice(
            &self,
            uri: &str,
            locator: &Locator,
            _context_bytes: usize,
        ) -> Result<SourceSlice, SourceProviderError> {
            if !self.supports(uri, locator) {
                return Err(SourceProviderError::UnsupportedLocator);
            }
            Ok(SourceSlice::from_text("contact alice@example.com in db"))
        }
    }

    let plan = build_test_plan();
    let catalog = ads_reveal::DetectionPlanCatalog::new(plan);
    let key = LedgerMasterKey::from_bytes([0x59u8; 32]);
    let email = "alice@example.com";
    let hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        email.as_bytes(),
    );
    let text = "contact alice@example.com in db";
    let start = text.find(email).unwrap() as u64;
    let end = start + email.len() as u64;

    let pg_uri = "postgres://db/app#public.users";
    let loc = Locator::new(
        pg_uri,
        vec![LocatorSegment::DbRecord {
            schema: Some(String::from("public")),
            table: String::from("users"),
            row_locator: String::from("id=42"),
            column: String::from("email"),
            byte_range: Some((start, end)),
        }],
    );

    let resolver = FormatLocatorResolver::new();
    let mut req = ads_reveal::ResolveLocatorRequest::new(
        Path::new(""),
        &loc,
        "global.contact.email",
        *key.key_id(),
        hmac,
    );
    req.source_uri = Some(pg_uri);
    assert_eq!(
        resolver.resolve(&req, &catalog, &key),
        ResolveOutcome::UnsupportedLocator
    );

    req.source_provider = Some(Arc::new(PgMockProvider));
    match resolver.resolve(&req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), email);
            assert_eq!(span.metadata.column_name.as_deref(), Some("email"));
        }
        other => panic!("expected Resolved via FormatLocatorResolver, got {other:?}"),
    }
}

#[test]
fn gate6_f3_pdf_archive_entry_delegate_enforces_quota_and_releases_admission_before_fallback() {
    struct QuotaInspectingPdfDelegate {
        calls: AtomicUsize,
        observed_active_permits: AtomicUsize,
        return_child: Option<Vec<u8>>,
    }

    impl LocatorResolverDelegate for QuotaInspectingPdfDelegate {
        fn delegate_name(&self) -> &'static str {
            "quota-inspecting-pdf-delegate"
        }

        fn resolve_archive_entry(
            &self,
            _source: &Arc<dyn RandomAccessSource>,
            _name_hint: Option<&str>,
            entry_path: &str,
            ctx: &ExtractContext<'_>,
        ) -> Result<Option<Arc<dyn RandomAccessSource>>, ExtractError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.observed_active_permits
                .store(ctx.governor.admission_stats().active, Ordering::SeqCst);
            if entry_path == "attached.txt"
                && let Some(bytes) = &self.return_child
            {
                return Ok(Some(Arc::new(bytes.clone())));
            }
            Ok(None)
        }
    }

    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let catalog = ads_reveal::DetectionPlanCatalog::new(plan);
    let key = LedgerMasterKey::from_bytes([0xA1u8; 32]);
    let email = "pdf.quota@example.com";
    let child_text = format!("hello {email} world");
    let email_start = child_text.find(email).unwrap() as u64;
    let email_end = email_start + email.len() as u64;
    let hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        email.as_bytes(),
    );

    let minimal_pdf = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF";
    let pdf_path = dir.path().join("doc.pdf");
    fs::write(&pdf_path, minimal_pdf).unwrap();

    // 1. Nested PDF at depth=1 inside ZIP with max_depth=0:
    // ContainerQuotaState::from_context must reject BEFORE invoking the %PDF- delegate.
    let zip_buf = build_zip(&[("inner.pdf", minimal_pdf, 0)]);
    let zip_path = dir.path().join("outer.zip");
    fs::write(&zip_path, &zip_buf).unwrap();

    let nested_delegate = Arc::new(QuotaInspectingPdfDelegate {
        calls: AtomicUsize::new(0),
        observed_active_permits: AtomicUsize::new(0),
        return_child: Some(child_text.as_bytes().to_vec()),
    });
    let max_depth_zero_resolver = FormatLocatorResolver::with_limits(AntiBombLimits {
        max_depth: 0,
        ..AntiBombLimits::default()
    })
    .with_delegate(Arc::clone(&nested_delegate) as Arc<dyn LocatorResolverDelegate>);

    let nested_loc = Locator::new(
        "file:///outer.zip",
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("inner.pdf"),
            },
            LocatorSegment::ArchiveEntry {
                path: String::from("attached.txt"),
            },
            LocatorSegment::FileByteRange {
                start: email_start,
                end: email_end,
            },
        ],
    );
    let nested_req = ads_reveal::ResolveLocatorRequest::new(
        &zip_path,
        &nested_loc,
        "global.contact.email",
        *key.key_id(),
        hmac,
    );
    let nested_out = max_depth_zero_resolver.resolve(&nested_req, &catalog, &key);
    assert!(
        matches!(nested_out, ResolveOutcome::IoError(ref msg) if msg.contains("depth")),
        "expected max_depth quota error before %PDF- delegate, got: {nested_out:?}"
    );
    assert_eq!(
        nested_delegate.calls.load(Ordering::SeqCst),
        0,
        "%PDF- delegate must NOT run when ContainerQuotaState::from_context fails max_depth"
    );

    // 2. Top-level %PDF- (depth == 0) must hold root admission permit during delegate call.
    let root_delegate = Arc::new(QuotaInspectingPdfDelegate {
        calls: AtomicUsize::new(0),
        observed_active_permits: AtomicUsize::new(0),
        return_child: Some(child_text.into_bytes()),
    });
    let root_resolver = FormatLocatorResolver::new()
        .with_delegate(Arc::clone(&root_delegate) as Arc<dyn LocatorResolverDelegate>);
    let root_loc = Locator::new(
        "file:///doc.pdf",
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("attached.txt"),
            },
            LocatorSegment::FileByteRange {
                start: email_start,
                end: email_end,
            },
        ],
    );
    let root_req = ads_reveal::ResolveLocatorRequest::new(
        &pdf_path,
        &root_loc,
        "global.contact.email",
        *key.key_id(),
        hmac,
    );
    let root_out = root_resolver.resolve(&root_req, &catalog, &key);
    assert!(
        matches!(root_out, ResolveOutcome::Resolved(ref s) if s.status == SpanVerifyStatus::Verified),
        "expected delegated reveal to succeed, got: {root_out:?}"
    );
    assert_eq!(root_delegate.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        root_delegate.observed_active_permits.load(Ordering::SeqCst),
        1,
        "root admission permit must be held while %PDF- delegate executes"
    );
}

#[test]
fn headerless_csv_xlsx_ods_and_tab_resolve_without_header_leakage_and_utf16_csv_reveals() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x55u8; 32]);
    let service = make_service(&plan);

    // 1. Headerless CSV (SNILS + email + ""-quoted cell in row 0) -> header_line = None, column_name = None
    let hl_csv = b"112-233-445 95,alice@example.com,\"\"\"VIP\"\" 4276-3800-1234-5679\"\n223-344-556 12,bob@example.org,clean\n";
    let hl_csv_path = dir.path().join("hl.csv");
    fs::write(&hl_csv_path, hl_csv).unwrap();
    let csv_findings = scan_bytes_to_findings(&plan, &key, "hl.csv", hl_csv);
    assert!(
        csv_findings
            .iter()
            .any(|f| f.matched_text == "112-233-445 95"),
        "row 0 SNILS must be scanned: {:?}",
        csv_findings
            .iter()
            .map(|f| &f.matched_text)
            .collect::<Vec<_>>()
    );
    assert!(
        csv_findings
            .iter()
            .any(|f| f.matched_text == "4276-3800-1234-5679"),
        "row 0 quoted card must be scanned"
    );
    for finding in &csv_findings {
        let (_snip, raw, meta) = assert_context_verified(
            &service,
            &key,
            &hl_csv_path,
            finding,
            ContextDisplayMode::Raw,
        );
        assert_eq!(raw.as_deref(), Some(finding.matched_text.as_str()));
        assert_eq!(meta.format.as_deref(), Some("csv"));
        assert_eq!(
            meta.header_line, None,
            "headerless CSV must NOT leak row 0 into header_line"
        );
        assert_eq!(
            meta.column_name, None,
            "headerless CSV must have column_name = None"
        );
    }

    // 2. `.tab` with commas inside cells -> split on `\t`, col = 1
    let tab_bytes = b"full, name\tcard, num\n\"Alice, A\"\t4276-3800-1234-5679\n";
    let tab_path = dir.path().join("data.tab");
    fs::write(&tab_path, tab_bytes).unwrap();
    let tab_findings = scan_bytes_to_findings(&plan, &key, "data.tab", tab_bytes);
    let tab_card = tab_findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("card in .tab");
    let (_snip, raw, meta) =
        assert_context_verified(&service, &key, &tab_path, tab_card, ContextDisplayMode::Raw);
    assert_eq!(raw.as_deref(), Some("4276-3800-1234-5679"));
    assert_eq!(meta.col, Some(1));
    assert_eq!(meta.column_name.as_deref(), Some("card, num"));

    // 3. Headerless XLSX with SharedString row 1 (SST resolved BEFORE looks_like_header_row)
    let hl_sst = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>112-233-445 95</t></si><si><t>4276-3800-1234-5679</t></si><si><t>alice@example.com</t></si></sst>"#;
    let workbook = br#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
    let rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;
    let hl_sheet = br#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
        <row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row>
        <row r="2"><c r="A2" t="s"><v>2</v></c><c r="B2"><v>42</v></c></row>
    </sheetData></worksheet>"#;
    let hl_xlsx = build_zip(&[
        ("[Content_Types].xml", b"<Types/>", 8),
        ("xl/workbook.xml", workbook, 8),
        ("xl/_rels/workbook.xml.rels", rels, 8),
        ("xl/sharedStrings.xml", hl_sst, 8),
        ("xl/worksheets/sheet1.xml", hl_sheet, 8),
    ]);
    let hl_xlsx_path = dir.path().join("hl.xlsx");
    fs::write(&hl_xlsx_path, &hl_xlsx).unwrap();
    let xlsx_findings = scan_bytes_to_findings(&plan, &key, "hl.xlsx", &hl_xlsx);
    assert_eq!(xlsx_findings.len(), 3, "expected row 1 + row 2 findings");
    for finding in &xlsx_findings {
        let (_snip, raw, meta) = assert_context_verified(
            &service,
            &key,
            &hl_xlsx_path,
            finding,
            ContextDisplayMode::Raw,
        );
        assert_eq!(raw.as_deref(), Some(finding.matched_text.as_str()));
        assert_eq!(meta.format.as_deref(), Some("xlsx"));
        assert_eq!(
            meta.column_name, None,
            "headerless XLSX must have column_name = None (no row 1 SST leak)"
        );
    }

    // 4. Headerless ODS (row 1 SNILS + card)
    let hl_ods_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
  <office:body><office:spreadsheet>
    <table:table table:name="Data">
      <table:table-row>
        <table:table-cell><text:p>112-233-445 95</text:p></table:table-cell>
        <table:table-cell><text:p>4276-3800-1234-5679</text:p></table:table-cell>
      </table:table-row>
      <table:table-row>
        <table:table-cell><text:p>bob@example.org</text:p></table:table-cell>
        <table:table-cell><text:p>clean</text:p></table:table-cell>
      </table:table-row>
    </table:table>
  </office:spreadsheet></office:body>
</office:document-content>"#;
    let hl_ods = build_zip(&[
        (
            "mimetype",
            b"application/vnd.oasis.opendocument.spreadsheet",
            0,
        ),
        ("content.xml", hl_ods_xml, 8),
    ]);
    let hl_ods_path = dir.path().join("hl.ods");
    fs::write(&hl_ods_path, &hl_ods).unwrap();
    let ods_findings = scan_bytes_to_findings(&plan, &key, "hl.ods", &hl_ods);
    assert_eq!(ods_findings.len(), 3, "expected row 1 + row 2 findings");
    for finding in &ods_findings {
        let (_snip, raw, meta) = assert_context_verified(
            &service,
            &key,
            &hl_ods_path,
            finding,
            ContextDisplayMode::Raw,
        );
        assert_eq!(raw.as_deref(), Some(finding.matched_text.as_str()));
        assert_eq!(meta.format.as_deref(), Some("ods"));
        assert_eq!(
            meta.column_name, None,
            "headerless ODS must have column_name = None"
        );
    }

    // 5. Headerless UTF-16LE CSV -> exact OffsetMap + OnDemandReveal with header_line = None
    let u16_hl_text = "112-233-445 95,4276-3800-1234-5679\r\nbob@example.org,clean\r\n";
    let mut u16_hl = vec![0xFFu8, 0xFE];
    for u in u16_hl_text.encode_utf16() {
        u16_hl.extend_from_slice(&u.to_le_bytes());
    }
    let u16_hl_path = dir.path().join("hl_u16.csv");
    fs::write(&u16_hl_path, &u16_hl).unwrap();
    let u16_findings = scan_bytes_to_findings(&plan, &key, "hl_u16.csv", &u16_hl);
    assert_eq!(u16_findings.len(), 3);
    for finding in &u16_findings {
        let (_snip, raw, meta) = assert_context_verified(
            &service,
            &key,
            &u16_hl_path,
            finding,
            ContextDisplayMode::Raw,
        );
        assert_eq!(raw.as_deref(), Some(finding.matched_text.as_str()));
        assert_eq!(meta.header_line, None);
        assert_eq!(meta.column_name, None);
    }
}

#[test]
fn utf16le_escaped_cell_over_half_mib_and_wide_xlsx_sst_row1_resolve_cleanly() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x56u8; 32]);
    let service = make_service(&plan);

    // 1. F3: UTF-16LE CSV with ""-escaped cell whose UTF-8 content is ~600 KiB (~1.2 MiB raw UTF-16 > 1 MiB + 64)
    let card = "4276-3800-1234-5679";
    let pad = "A".repeat(600 * 1024);
    let csv_text = format!("name,note\r\nAlice,\"\"\"VIP\"\" {card} {pad}\"\r\n");
    let mut csv_u16 = vec![0xFFu8, 0xFE];
    for u in csv_text.encode_utf16() {
        csv_u16.extend_from_slice(&u.to_le_bytes());
    }
    let csv_path = dir.path().join("wide_cell_u16.csv");
    fs::write(&csv_path, &csv_u16).unwrap();
    let csv_findings = scan_bytes_to_findings(&plan, &key, "wide_cell_u16.csv", &csv_u16);
    let card_finding = csv_findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("card inside >512KiB UTF-16LE quoted cell");
    let (_snip, raw, meta) = assert_context_verified(
        &service,
        &key,
        &csv_path,
        card_finding,
        ContextDisplayMode::Raw,
    );
    assert_eq!(raw.as_deref(), Some(card));
    assert_eq!(meta.column_name.as_deref(), Some("note"));

    // 2. F1: XLSX with 2000 row-1 SharedString cells referencing the same large SST[0]
    let large_label = format!("Col_{}", "X".repeat(8 * 1024));
    let sst_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>{large_label}</t></si><si><t>{card}</t></si></sst>"#
    );
    let workbook = br#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
    let rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;
    let mut row1_cells = String::new();
    for c in 1..=2000 {
        use std::fmt::Write as _;
        let _ = write!(row1_cells, r#"<c r="{}1" t="s"><v>0</v></c>"#, col_to_a1(c));
    }
    let sheet_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1">{row1_cells}</row><row r="2"><c r="A2" t="s"><v>1</v></c></row></sheetData></worksheet>"#
    );
    let xlsx = build_zip(&[
        ("[Content_Types].xml", b"<Types/>", 8),
        ("xl/workbook.xml", workbook, 8),
        ("xl/_rels/workbook.xml.rels", rels, 8),
        ("xl/sharedStrings.xml", sst_xml.as_bytes(), 8),
        ("xl/worksheets/sheet1.xml", sheet_xml.as_bytes(), 8),
    ]);
    let xlsx_path = dir.path().join("wide_sst.xlsx");
    fs::write(&xlsx_path, &xlsx).unwrap();
    let xlsx_findings = scan_bytes_to_findings(&plan, &key, "wide_sst.xlsx", &xlsx);
    assert_eq!(xlsx_findings.len(), 1);
    let (_snip, x_raw, x_meta) = assert_context_verified(
        &service,
        &key,
        &xlsx_path,
        &xlsx_findings[0],
        ContextDisplayMode::Raw,
    );
    assert_eq!(x_raw.as_deref(), Some(card));
    assert_eq!(x_meta.column_name, None);
}

fn col_to_a1(mut col: u32) -> String {
    let mut chars = Vec::new();
    while col > 0 {
        let rem = ((col - 1) % 26) as u8;
        chars.push((b'A' + rem) as char);
        col = (col - 1) / 26;
    }
    chars.into_iter().rev().collect()
}

fn build_card_cvv_test_plan() -> Arc<DetectionPlan> {
    let card_det = cbor_detector(
        "global.payment.card",
        r"\d{4}[- ]\d{4}[- ]\d{4}[- ]\d{4}",
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        Normalizer::DigitsOnly,
        &[ValidatorSpec::NotDegenerate, ValidatorSpec::Luhn],
        -2.0,
        0.5,
        None,
        3.0,
        MaskConfig::preserve_format(4, 4, '*'),
    );
    let mut peers = BTreeMap::new();
    peers.insert("global.payment.card", ciborium::Value::Float(3.5));
    let cvv_det = cbor!({
        "key" => "card.cvv",
        "version" => "1.0.0",
        "severity" => "high",
        "category" => "pii",
        "pattern" => r"\d{3,4}",
        "capabilities_required" => Vec::<String>::new(),
        "max_match_bytes" => ciborium::Value::Null,
        "boundary" => ciborium::Value::serialized(&BoundaryRule::symmetric(BoundarySpec::Digit)).unwrap(),
        "normalizer" => ciborium::Value::serialized(&Normalizer::Raw).unwrap(),
        "normalizer_version" => 1u64,
        "validators" => ciborium::Value::serialized(&Vec::<ValidatorSpec>::new()).unwrap(),
        "recognizer" => ciborium::Value::serialized(&ads_pack::RecognizerSpec::CellValueOnly).unwrap(),
        "scoring" => {
            "prior" => -4.5,
            "report_threshold" => 0.5,
            "high_recall_threshold" => ciborium::Value::Null,
            "pattern_llr" => 0.0,
            "full_cell_llr" => 2.5,
            "field_weights" => BTreeMap::<String, f64>::new(),
            "context_weights" => BTreeMap::<String, f64>::new(),
            "peer_detector_weights" => peers,
            "left_ctx" => 32u64,
            "right_ctx" => 32u64
        },
        "mask_default" => ciborium::Value::serialized(&MaskConfig::redact('*')).unwrap()
    })
    .unwrap();

    let pack = build_signed_pack(&[card_det, cvv_det]);
    Arc::new(
        DetectionPlan::from_sources_with_options(
            [(ads_pack::PackSourceKind::Builtin, pack)],
            &BTreeSet::new(),
            &PlanOptions::default(),
        )
        .unwrap(),
    )
}

#[test]
fn utf16_json_jsonl_and_nested_arrays_resolve_and_verify() {
    let dir = tempdir().unwrap();
    let plan = build_card_cvv_test_plan();
    let key = LedgerMasterKey::from_bytes([0x77u8; 32]);
    let service = make_service(&plan);

    let encode_u16 = |s: &str, be: bool, bom: bool| -> Vec<u8> {
        let mut out = Vec::new();
        if bom {
            out.extend_from_slice(if be { &[0xFE, 0xFF] } else { &[0xFF, 0xFE] });
        }
        for u in s.encode_utf16() {
            out.extend_from_slice(&if be { u.to_be_bytes() } else { u.to_le_bytes() });
        }
        out
    };

    // 1. UTF-16LE (with and without BOM) & UTF-16BE JSON + OnDemandReveal
    let json_text = r#"{"account":{"card":"4276-3800-1234-5679","cvv":"742"}}"#;
    for (fname, bytes) in [
        ("doc_le_bom.json", encode_u16(json_text, false, true)),
        ("doc_le_nobom.json", encode_u16(json_text, false, false)),
        ("doc_be_bom.json", encode_u16(json_text, true, true)),
    ] {
        let path = dir.path().join(fname);
        fs::write(&path, &bytes).unwrap();
        let findings = scan_bytes_to_findings(&plan, &key, fname, &bytes);
        let cvv = findings
            .iter()
            .find(|f| f.detector_key == "card.cvv")
            .unwrap_or_else(|| panic!("expected card.cvv in {fname}"));
        let (_snip, raw, meta) =
            assert_context_verified(&service, &key, &path, cvv, ContextDisplayMode::Raw);
        assert_eq!(raw.as_deref(), Some("742"));
        assert_eq!(meta.format.as_deref(), Some("json"));
    }

    // 2. UTF-16LE & UTF-16BE JSONL + OnDemandReveal (both with and without explicit encoding hint)
    let jsonl_text = "{\"card\":\"4276-3800-1234-5679\",\"cvv\":\"742\"}\n{\"note\":\"clean\"}\n";
    for (fname, bytes) in [
        ("rows_le.jsonl", encode_u16(jsonl_text, false, true)),
        ("rows_le_nobom.jsonl", encode_u16(jsonl_text, false, false)),
        ("rows_be.jsonl", encode_u16(jsonl_text, true, true)),
    ] {
        let path = dir.path().join(fname);
        fs::write(&path, &bytes).unwrap();
        let findings = scan_bytes_to_findings(&plan, &key, fname, &bytes);
        let cvv = findings
            .iter()
            .find(|f| f.detector_key == "card.cvv")
            .unwrap_or_else(|| panic!("expected card.cvv in {fname}"));
        let (snip, raw, meta) =
            assert_context_verified(&service, &key, &path, cvv, ContextDisplayMode::Raw);
        assert_eq!(raw.as_deref(), Some("742"));
        assert_eq!(meta.format.as_deref(), Some("jsonl"));
        assert!(snip.contains("4276-3800-1234-5679"));

        // Also verify reveal when `encoding` hint on request is None (auto-detected from source).
        let mut without_enc = cvv.clone();
        without_enc.encoding = None;
        let (_snip2, raw2, _) =
            assert_context_verified(&service, &key, &path, &without_enc, ContextDisplayMode::Raw);
        assert_eq!(raw2.as_deref(), Some("742"));
    }

    // 3. Nested arrays [[...]] and {"rows": [[...]]} detect card.cvv via is_cell=true + peer, and reveal succeeds
    for (fname, json_bytes) in [
        (
            "nested_2d.json",
            br#"[["4276-3800-1234-5679","742"],["clean","row"]]"#.as_slice(),
        ),
        (
            "rows_2d.json",
            br#"{"rows":[["4276-3800-1234-5679","742"]]}"#.as_slice(),
        ),
        (
            "rows_jsonl.jsonl",
            b"[\"4276-3800-1234-5679\",\"742\"]\n[\"clean\",\"row\"]\n".as_slice(),
        ),
    ] {
        let path = dir.path().join(fname);
        fs::write(&path, json_bytes).unwrap();
        let findings = scan_bytes_to_findings(&plan, &key, fname, json_bytes);
        let cvv = findings
            .iter()
            .find(|f| f.detector_key == "card.cvv")
            .unwrap_or_else(|| panic!("expected card.cvv in {fname}"));
        let (_snip, raw, _) =
            assert_context_verified(&service, &key, &path, cvv, ContextDisplayMode::Raw);
        assert_eq!(raw.as_deref(), Some("742"));
    }

    // 4. Flat 1D root array ["card", "742"] must NOT produce card.cvv FP
    let flat_1d = br#"["4276-3800-1234-5679","742"]"#;
    let flat_findings = scan_bytes_to_findings(&plan, &key, "flat_1d.json", flat_1d);
    assert!(
        flat_findings.iter().all(|f| f.detector_key != "card.cvv"),
        "flat 1D root array must not trigger cross-element card.cvv: {:?}",
        flat_findings
            .iter()
            .map(|f| &f.detector_key)
            .collect::<Vec<_>>()
    );
}

#[test]
fn xml_prose_paragraph_isolates_cvv_and_verifies_on_demand_reveal() {
    let dir = tempdir().unwrap();
    let plan = build_card_cvv_test_plan();
    let key = LedgerMasterKey::from_bytes([0x78u8; 32]);
    let service = make_service(&plan);

    let xml_bytes = br#"<?xml version="1.0" encoding="UTF-8"?>
<document xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
  <paragraph>Customer card 4276-3800-1234-5679 billed yesterday.</paragraph>
  <paragraph>742</paragraph>
  <para>853</para>
  <text:p>964</text:p>
  <row><card>4276-3800-1234-5679</card><cvv>742</cvv></row>
</document>"#;
    let xml_path = dir.path().join("prose.xml");
    fs::write(&xml_path, xml_bytes).unwrap();

    let findings = scan_bytes_to_findings(&plan, &key, "prose.xml", xml_bytes);

    // Zero cross-paragraph card.cvv FPs across <paragraph>/<para>/<text:p>: only <row><cvv>742</cvv></row> matches.
    let cvv_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.detector_key == "card.cvv")
        .collect();
    assert_eq!(
        cvv_findings.len(),
        1,
        "expected only 1 card.cvv (from <row>), got {}",
        cvv_findings.len()
    );
    assert!(cvv_findings[0].locator.segments.iter().any(|seg| {
        matches!(seg, LocatorSegment::JsonPath { path } if path == "$.document.row[0].cvv")
    }));

    // Verify OnDemandReveal on both <paragraph> card and <row> cvv.
    let para_card = findings
        .iter()
        .find(|f| {
            f.detector_key == "global.payment.card"
                && f.locator.segments.iter().any(|s| {
                    matches!(s, LocatorSegment::JsonPath { path } if path == "$.document.paragraph[0]")
                })
        })
        .expect("card in $.document.paragraph[0]");
    let (snip, raw, meta) = assert_context_verified(
        &service,
        &key,
        &xml_path,
        para_card,
        ContextDisplayMode::Raw,
    );
    assert_eq!(raw.as_deref(), Some("4276-3800-1234-5679"));
    assert_eq!(meta.format.as_deref(), Some("xml"));
    assert_eq!(meta.column_name.as_deref(), Some("paragraph"));
    assert!(snip.contains("Customer card 4276-3800-1234-5679"));

    let (_cvv_snip, cvv_raw, _) = assert_context_verified(
        &service,
        &key,
        &xml_path,
        cvv_findings[0],
        ContextDisplayMode::Raw,
    );
    assert_eq!(cvv_raw.as_deref(), Some("742"));

    // Verify resolver respects is_cell = false on prose leaf $.document.paragraph[1] (742).
    let resolver = FormatLocatorResolver::new();
    let catalog = ads_reveal::DetectionPlanCatalog::new(Arc::clone(&plan));
    let cvv_hmac = key.compute_value_hmac("card.cvv", NORMALIZER_VERSION_V1, b"742");
    let prose_cvv_loc = Locator::new(
        format!("file:///{}", xml_path.display()),
        vec![LocatorSegment::JsonPath {
            path: String::from("$.document.paragraph[1]"),
        }],
    );
    let prose_req = ads_reveal::ResolveLocatorRequest::new(
        &xml_path,
        &prose_cvv_loc,
        "card.cvv",
        *key.key_id(),
        cvv_hmac,
    );
    match resolver.resolve(&prose_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => assert_eq!(span.status, SpanVerifyStatus::NotAMatch),
        other => panic!("expected NotAMatch for CellValueOnly on prose leaf, got {other:?}"),
    }
}

#[test]
fn pdf_embedded_file_with_ascii85_flate_resolves_via_on_demand_reveal() {
    use flate2::write::ZlibEncoder;

    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x79u8; 32]);
    let service = make_service(&plan);

    let ef_plain = b"Embedded card: 4276-3800-1234-5679\n";
    let mut zenc = ZlibEncoder::new(Vec::new(), Compression::default());
    zenc.write_all(ef_plain).unwrap();
    let zlib = zenc.finish().unwrap();

    // Encode zlib with ASCII85 + ~>
    let mut a85 = Vec::new();
    for chunk in zlib.chunks(4) {
        if chunk.len() == 4 && chunk == [0, 0, 0, 0] {
            a85.push(b'z');
            continue;
        }
        let mut padded = [0u8; 4];
        padded[..chunk.len()].copy_from_slice(chunk);
        let mut val = u32::from_be_bytes(padded);
        let mut digits = [0u8; 5];
        for i in (0..5).rev() {
            digits[i] = b'!' + (val % 85) as u8;
            val /= 85;
        }
        a85.extend_from_slice(&digits[..=chunk.len()]);
    }
    a85.extend_from_slice(b"~>");

    // Minimal PDF with /EmbeddedFiles encoded via [/ASCII85Decode /FlateDecode]
    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.4\n");
    let mut offs = Vec::new();
    let push_obj = |pdf: &mut Vec<u8>, offs: &mut Vec<usize>, id: usize, body: &[u8]| {
        offs.push(pdf.len());
        pdf.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
    };
    push_obj(
        &mut pdf,
        &mut offs,
        1,
        b"<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles << /Names [(secret.txt) 4 0 R] >> >> >>",
    );
    push_obj(
        &mut pdf,
        &mut offs,
        2,
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    );
    push_obj(&mut pdf, &mut offs, 3, b"<< /Type /Page /Parent 2 0 R >>");
    push_obj(
        &mut pdf,
        &mut offs,
        4,
        b"<< /Type /Filespec /F (secret.txt) /EF << /F 5 0 R >> >>",
    );
    let mut ef_obj = format!(
        "<< /Type /EmbeddedFile /Filter [/ASCII85Decode /FlateDecode] /Length {} >>\nstream\n",
        a85.len()
    )
    .into_bytes();
    ef_obj.extend_from_slice(&a85);
    ef_obj.extend_from_slice(b"\nendstream");
    push_obj(&mut pdf, &mut offs, 5, &ef_obj);

    let xref_off = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", offs.len() + 1).as_bytes());
    for off in &offs {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_off}\n%%EOF\n",
            offs.len() + 1
        )
        .as_bytes(),
    );

    let pdf_path = dir.path().join("ef_a85.pdf");
    fs::write(&pdf_path, &pdf).unwrap();
    let findings = scan_bytes_to_findings(&plan, &key, "ef_a85.pdf", &pdf);
    let card = findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("card in ASCII85+Flate embedded file");
    assert!(matches!(
        card.locator.segments.as_slice(),
        [
            LocatorSegment::ArchiveEntry { path },
            LocatorSegment::FileByteRange { .. }
        ] if path == "secret.txt"
    ));
    let (_snip, raw, meta) =
        assert_context_verified(&service, &key, &pdf_path, card, ContextDisplayMode::Raw);
    assert_eq!(raw.as_deref(), Some("4276-3800-1234-5679"));
    assert_eq!(meta.archive_path.as_deref(), Some("secret.txt"));
}

#[test]
fn reveal_eml_mbox_rtf_and_sevenz_verified_with_mask_all_findings() {
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x66u8; 32]);
    let service = make_service(&plan);
    let dir = tempdir().unwrap();

    // Verify all 4 new built-ins are registered and not hijacked by csv/html/xml/yaml
    let reg = ExtractorRegistry::with_builtin_extractors();
    assert_eq!(
        reg.route_candidates(&ProbeInfo::new(b"a,b,c\n1,2,3\n").with_file_name("msg.eml"))[0]
            .capabilities
            .id,
        "builtin.eml"
    );
    assert_eq!(
        reg.route_candidates(&ProbeInfo::new(b"a,b,c\n1,2,3\n").with_file_name("mail.mbox"))[0]
            .capabilities
            .id,
        "builtin.mbox"
    );
    assert_eq!(
        reg.route_candidates(&ProbeInfo::new(b"a,b,c\n1,2,3\n").with_file_name("note.rtf"))[0]
            .capabilities
            .id,
        "builtin.rtf"
    );

    // 1. EML: RFC 2047 Subject (DbRecord), QP text/plain with =\r\n inside card, and base64 CSV attachment
    // Subject: "Карта 4276-3800-1234-5679 user@example.com"
    // Base64 of "col,val\nemail,bob@example.org\n" = "Y29sLHZhbAplbWFpbCxib2JAZXhhbXBsZS5vcmcK"
    let eml = concat!(
        "From: sender@example.com\r\n",
        "To: dest@example.com\r\n",
        "Subject: =?UTF-8?Q?4276-3800-1234-5679?= alice@example.com\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=\"BOUND\"\r\n",
        "\r\n",
        "--BOUND\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "Content-Transfer-Encoding: quoted-printable\r\n",
        "\r\n",
        "Pay 4276-3800-=\r\n1234-5679 or mail neighbor@example.com\r\n",
        "--BOUND\r\n",
        "Content-Type: text/csv; name=\"report.csv\"\r\n",
        "Content-Disposition: attachment; filename=\"report.csv\"\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "Y29sLHZhbAplbWFpbCxib2JAZXhhbXBsZS5vcmcK\r\n",
        "--BOUND--\r\n"
    );
    let eml_path = dir.path().join("sample.eml");
    fs::write(&eml_path, eml.as_bytes()).unwrap();
    let eml_findings = scan_bytes_to_findings(&plan, &key, "sample.eml", eml.as_bytes());

    let hdr_card = eml_findings
        .iter()
        .find(|f| {
            f.detector_key == "global.payment.card"
                && matches!(
                    f.locator.segments.as_slice(),
                    [LocatorSegment::DbRecord { table, column, .. }]
                        if table == "headers" && column == "Subject"
                )
        })
        .expect("card in EML Subject header");
    let (hdr_snip, _, hdr_meta) = assert_context_verified(
        &service,
        &key,
        &eml_path,
        hdr_card,
        ContextDisplayMode::MaskAllFindings,
    );
    assert_eq!(hdr_meta.format.as_deref(), Some("eml"));
    assert!(
        !hdr_snip.contains("alice@example.com"),
        "neighbor email must be redacted: {hdr_snip:?}"
    );

    let body_card = eml_findings
        .iter()
        .find(|f| {
            f.detector_key == "global.payment.card"
                && matches!(
                    f.locator.segments.as_slice(),
                    [LocatorSegment::ArchiveEntry { path }, LocatorSegment::FileByteRange { .. }]
                        if path == "part-001.txt"
                )
        })
        .expect("card in EML QP body");
    let (body_snip, _, _) = assert_context_verified(
        &service,
        &key,
        &eml_path,
        body_card,
        ContextDisplayMode::MaskAllFindings,
    );
    assert!(
        !body_snip.contains("neighbor@example.com"),
        "neighbor email in QP body must be redacted: {body_snip:?}"
    );

    let att_email = eml_findings
        .iter()
        .find(|f| {
            f.detector_key == "global.contact.email"
                && f.locator
                    .segments
                    .first()
                    .is_some_and(|s| matches!(s, LocatorSegment::ArchiveEntry { path } if path == "att-002-report.csv"))
        })
        .expect("email in base64 CSV attachment");
    let (_att_snip, att_raw, _) = assert_context_verified(
        &service,
        &key,
        &eml_path,
        att_email,
        ContextDisplayMode::Raw,
    );
    assert_eq!(att_raw.as_deref(), Some("bob@example.org"));

    // 2. MBOX: msg-000001.eml -> part-001.txt
    let mbox = format!("From - Mon Jan 1 00:00:00 2024\n{eml}");
    let mbox_path = dir.path().join("archive.mbox");
    fs::write(&mbox_path, mbox.as_bytes()).unwrap();
    let mbox_findings = scan_bytes_to_findings(&plan, &key, "archive.mbox", mbox.as_bytes());
    let mbox_card = mbox_findings
        .iter()
        .find(|f| {
            f.detector_key == "global.payment.card"
                && matches!(
                    f.locator.segments.as_slice(),
                    [
                        LocatorSegment::ArchiveEntry { path: m },
                        LocatorSegment::ArchiveEntry { path: p },
                        LocatorSegment::FileByteRange { .. }
                    ] if m == "msg-000001.eml" && p == "part-001.txt"
                )
        })
        .expect("card inside mbox -> eml -> part-001.txt");
    let (mbox_snip, _, _) = assert_context_verified(
        &service,
        &key,
        &mbox_path,
        mbox_card,
        ContextDisplayMode::MaskAllFindings,
    );
    assert!(!mbox_snip.contains("neighbor@example.com"));

    // 3. RTF: CP1251 \'hh Cyrillic string with neighboring PII
    // CP1251 "Карта: " = CA E0 F0 F2 E0 3A 20
    let rtf = concat!(
        r"{\rtf1\ansi\ansicpg1251 ",
        r"\'ca\'e0\'f0\'f2\'e0: 4276-3800-1234-5679 ",
        r"other@example.com}"
    );
    let rtf_path = dir.path().join("cyrillic.rtf");
    fs::write(&rtf_path, rtf.as_bytes()).unwrap();
    let rtf_findings = scan_bytes_to_findings(&plan, &key, "cyrillic.rtf", rtf.as_bytes());
    let rtf_card = rtf_findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("card in RTF");
    let (rtf_snip, _, rtf_meta) = assert_context_verified(
        &service,
        &key,
        &rtf_path,
        rtf_card,
        ContextDisplayMode::MaskAllFindings,
    );
    assert_eq!(rtf_meta.format.as_deref(), Some("rtf"));
    assert!(
        rtf_snip.contains("Карта:"),
        "expected Cyrillic prefix: {rtf_snip:?}"
    );
    assert!(
        !rtf_snip.contains("other@example.com"),
        "neighbor email in RTF must be redacted: {rtf_snip:?}"
    );

    // 3b. RTF magic with non-.rtf extension (e.g. .html) at depth == 0 still routes to RTF decoder
    let rtf_as_html_path = dir.path().join("disguised.html");
    fs::write(&rtf_as_html_path, rtf.as_bytes()).unwrap();
    let rtf_as_html_findings =
        scan_bytes_to_findings(&plan, &key, "disguised.html", rtf.as_bytes());
    let rtf_as_html_card = rtf_as_html_findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("card in RTF with .html extension");
    let (_disguised_snip, _, disguised_meta) = assert_context_verified(
        &service,
        &key,
        &rtf_as_html_path,
        rtf_as_html_card,
        ContextDisplayMode::MaskAllFindings,
    );
    assert_eq!(disguised_meta.format.as_deref(), Some("rtf"));

    // 4. 7z: ArchiveEntry -> FileByteRange
    let mut sz_cursor = std::io::Cursor::new(Vec::new());
    {
        let mut writer = sevenz_rust2::ArchiveWriter::new(&mut sz_cursor).unwrap();
        writer
            .push_archive_entry(
                sevenz_rust2::ArchiveEntry::new_file("secret.txt"),
                Some(std::io::Cursor::new(
                    b"Card 4276-3800-1234-5679 and secret@example.com".as_slice(),
                )),
            )
            .unwrap();
        writer.finish().unwrap();
    }
    let sz_bytes = sz_cursor.into_inner();
    let sz_path = dir.path().join("bundle.7z");
    fs::write(&sz_path, &sz_bytes).unwrap();
    let sz_findings = scan_bytes_to_findings(&plan, &key, "bundle.7z", &sz_bytes);
    let sz_card = sz_findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("card in 7z");
    let (sz_snip, _, sz_meta) = assert_context_verified(
        &service,
        &key,
        &sz_path,
        sz_card,
        ContextDisplayMode::MaskAllFindings,
    );
    assert_eq!(sz_meta.archive_path.as_deref(), Some("secret.txt"));
    assert!(
        !sz_snip.contains("secret@example.com"),
        "neighbor email in 7z must be redacted: {sz_snip:?}"
    );
}

#[test]
fn sevenz_multiblock_reveal_verified_without_touching_subsequent_blocks() {
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x67u8; 32]);
    let limits = AntiBombLimits {
        max_expanded_bytes: 4096,
        ..AntiBombLimits::default()
    };
    let service = RevealContextService::new(Arc::clone(&plan))
        .with_resolver(Box::new(FormatLocatorResolver::with_limits(limits)));
    let dir = tempdir().unwrap();

    // Non-solid multi-block .7z: block 0 has the target file, block 1 has a duplicate name
    // with 256 KiB of zeros that exceeds `max_expanded_bytes: 4096`.
    let mut sz_cursor = std::io::Cursor::new(Vec::new());
    {
        let mut writer = sevenz_rust2::ArchiveWriter::new(&mut sz_cursor).unwrap();
        writer
            .push_archive_entry(
                sevenz_rust2::ArchiveEntry::new_file("first.txt"),
                Some(std::io::Cursor::new(
                    b"Card 4276-3800-1234-5679 ok".as_slice(),
                )),
            )
            .unwrap();
        writer
            .push_archive_entry(
                sevenz_rust2::ArchiveEntry::new_file("first.txt"),
                Some(std::io::Cursor::new(vec![0u8; 256 * 1024])),
            )
            .unwrap();
        writer.finish().unwrap();
    }
    let sz_bytes = sz_cursor.into_inner();
    let sz_path = dir.path().join("multiblock.7z");
    fs::write(&sz_path, &sz_bytes).unwrap();

    let card = "4276-3800-1234-5679";
    let start = "Card ".len() as u64;
    let end = start + card.len() as u64;
    let hmac = key.compute_value_hmac(
        "global.payment.card",
        NORMALIZER_VERSION_V1,
        b"4276380012345679",
    );
    let finding = ScannedFinding {
        detector_key: String::from("global.payment.card"),
        value_hmac: hmac,
        locator: Locator::new(
            format!("file:///{}", sz_path.display()),
            vec![
                LocatorSegment::ArchiveEntry {
                    path: String::from("first.txt"),
                },
                LocatorSegment::FileByteRange { start, end },
            ],
        ),
        encoding: Some(String::from("UTF-8")),
        matched_text: String::from(card),
    };

    let (_snip, raw, meta) =
        assert_context_verified(&service, &key, &sz_path, &finding, ContextDisplayMode::Raw);
    assert_eq!(raw.as_deref(), Some(card));
    assert_eq!(meta.archive_path.as_deref(), Some("first.txt"));
}

#[test]
fn non_eml_db_record_is_not_supported_without_delegate_and_falls_back_to_source_provider() {
    use ads_reveal::{SourceLocatorProvider, SourceProviderError, SourceSlice};

    struct SqliteMockProvider;

    impl SourceLocatorProvider for SqliteMockProvider {
        #[allow(clippy::unnecessary_literal_bound)]
        fn provider_name(&self) -> &str {
            "sqlite-mock"
        }

        fn supports(&self, uri: &str, locator: &Locator) -> bool {
            uri.ends_with(".sqlite")
                && matches!(
                    locator.segments.as_slice(),
                    [LocatorSegment::DbRecord { table, .. }] if table == "users"
                )
        }

        fn read_locator_slice(
            &self,
            uri: &str,
            locator: &Locator,
            _context_bytes: usize,
        ) -> Result<SourceSlice, SourceProviderError> {
            if !self.supports(uri, locator) {
                return Err(SourceProviderError::UnsupportedLocator);
            }
            Ok(SourceSlice::from_text("alice@example.com"))
        }
    }

    let resolver = FormatLocatorResolver::new();
    let sqlite_path = Path::new("/tmp/app.sqlite");
    let sqlite_uri = "file:///tmp/app.sqlite";
    let db_loc = Locator::new(
        sqlite_uri,
        vec![LocatorSegment::DbRecord {
            schema: Some(String::from("main")),
            table: String::from("users"),
            row_locator: String::from("rowid=1"),
            column: String::from("email"),
            byte_range: Some((0, 17)),
        }],
    );
    let nested_db_loc = Locator::new(
        "file:///tmp/bundle.zip",
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("app.sqlite"),
            },
            LocatorSegment::DbRecord {
                schema: Some(String::from("main")),
                table: String::from("users"),
                row_locator: String::from("rowid=1"),
                column: String::from("email"),
                byte_range: Some((0, 17)),
            },
        ],
    );
    let eml_hdr_loc = Locator::new(
        "file:///tmp/mail.eml",
        vec![LocatorSegment::DbRecord {
            schema: Some(String::from("eml")),
            table: String::from("headers"),
            row_locator: String::from("0"),
            column: String::from("Subject"),
            byte_range: Some((0, 17)),
        }],
    );

    assert!(
        !resolver.supports(sqlite_path, &db_loc),
        "non-EML DbRecord at depth 0 must not be claimed without a delegate"
    );
    assert!(
        !resolver.supports(Path::new("/tmp/bundle.zip"), &nested_db_loc),
        "non-EML DbRecord at depth > 0 must not be claimed without a delegate"
    );
    assert!(
        resolver.supports(Path::new("/tmp/mail.eml"), &eml_hdr_loc),
        "EML headers DbRecord must remain supported"
    );

    // Without a delegate, FormatLocatorResolver::resolve must fall back to SourceLocatorProvider.
    let plan = build_test_plan();
    let catalog = ads_reveal::DetectionPlanCatalog::new(plan);
    let key = LedgerMasterKey::from_bytes([0x68u8; 32]);
    let email = "alice@example.com";
    let hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        email.as_bytes(),
    );
    let provider = SqliteMockProvider;
    let mut req = ads_reveal::ResolveLocatorRequest::new(
        sqlite_path,
        &db_loc,
        "global.contact.email",
        *key.key_id(),
        hmac,
    );
    req.source_uri = Some(sqlite_uri);
    req.source_provider = Some(Arc::new(provider));

    match resolver.resolve(&req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), email);
        }
        other => panic!("expected SourceLocatorProvider fallback Resolved, got {other:?}"),
    }
}

#[test]
fn disguised_rtf_with_doc_or_txt_extension_at_depth_zero_supported_and_verified() {
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x69u8; 32]);
    let service = make_service(&plan);
    let resolver = FormatLocatorResolver::new();
    let dir = tempdir().unwrap();

    // CP1251 RTF disguised with .doc and .txt extensions
    let rtf = concat!(
        r"{\rtf1\ansi\ansicpg1251 ",
        r"\'ca\'e0\'f0\'f2\'e0: 4276-3800-1234-5679 ",
        r"other@example.com}"
    );

    for fname in ["resume.doc", "note.txt"] {
        let path = dir.path().join(fname);
        fs::write(&path, rtf.as_bytes()).unwrap();
        let findings = scan_bytes_to_findings(&plan, &key, fname, rtf.as_bytes());
        let card = findings
            .iter()
            .find(|f| f.detector_key == "global.payment.card")
            .unwrap_or_else(|| panic!("expected card in disguised RTF {fname}"));

        assert!(
            resolver.supports(&path, &card.locator),
            "FormatLocatorResolver::supports must return true for disguised RTF {fname}"
        );
        let (snip, _, meta) = assert_context_verified(
            &service,
            &key,
            &path,
            card,
            ContextDisplayMode::MaskAllFindings,
        );
        assert_eq!(meta.format.as_deref(), Some("rtf"));
        assert!(
            snip.contains("Карта:"),
            "expected Cyrillic prefix: {snip:?}"
        );
        assert!(!snip.contains("other@example.com"));
    }

    // Plain .txt without RTF magic must NOT be claimed by FormatLocatorResolver
    let plain_path = dir.path().join("plain.txt");
    fs::write(&plain_path, b"Card 4276-3800-1234-5679\n").unwrap();
    let plain_loc = Locator::file_byte_range("file:///plain.txt", 5, 24);
    assert!(
        !resolver.supports(&plain_path, &plain_loc),
        "plain .txt must remain handled by FlatFileLocatorResolver"
    );
}

#[test]
fn eml_header_db_record_respects_byte_range_for_duplicate_values_and_mutations() {
    let plan = build_test_plan();
    let catalog = ads_reveal::DetectionPlanCatalog::new(Arc::clone(&plan));
    let key = LedgerMasterKey::from_bytes([0x6Au8; 32]);
    let resolver = FormatLocatorResolver::new();
    let dir = tempdir().unwrap();

    let card = "4276-3800-1234-5679";
    let pad = " ".repeat(64);
    let subject_val = format!("ALPHA_CTX {card} ALPHA_END{pad}OMEGA_CTX {card} OMEGA_END");
    let second_start = subject_val.rfind(card).unwrap() as u64;
    let second_end = second_start + card.len() as u64;

    let eml = format!(
        "From: a@example.com\r\nSubject: {subject_val}\r\nMIME-Version: 1.0\r\n\r\nbody\r\n"
    );
    let eml_path = dir.path().join("dup_header.eml");
    fs::write(&eml_path, eml.as_bytes()).unwrap();

    let hmac = key.compute_value_hmac(
        "global.payment.card",
        NORMALIZER_VERSION_V1,
        b"4276380012345679",
    );
    let loc_second = Locator::new(
        format!("file:///{}", eml_path.display()),
        vec![LocatorSegment::DbRecord {
            schema: Some(String::from("eml")),
            table: String::from("headers"),
            row_locator: String::from("0"),
            column: String::from("Subject"),
            byte_range: Some((second_start, second_end)),
        }],
    );

    let mut req = ads_reveal::ResolveLocatorRequest::new(
        &eml_path,
        &loc_second,
        "global.payment.card",
        *key.key_id(),
        hmac,
    );
    req.context_radius_chars = 16;

    match resolver.resolve(&req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), card);
            assert!(
                span.context_window.contains("OMEGA_CTX"),
                "expected second occurrence context (OMEGA_CTX), got: {:?}",
                span.context_window.as_str()
            );
            assert!(
                !span.context_window.contains("ALPHA_CTX"),
                "must not return first occurrence context: {:?}",
                span.context_window.as_str()
            );
        }
        other => panic!("expected Verified for second occurrence, got {other:?}"),
    }

    // Mutate only the second occurrence to another valid Luhn card while keeping the first intact.
    let mutated_subject =
        format!("ALPHA_CTX {card} ALPHA_END{pad}OMEGA_CTX 4111-1111-1111-1111 OMEGA_END");
    let mutated_eml = format!(
        "From: a@example.com\r\nSubject: {mutated_subject}\r\nMIME-Version: 1.0\r\n\r\nbody\r\n"
    );
    fs::write(&eml_path, mutated_eml.as_bytes()).unwrap();

    match resolver.resolve(&req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(
                span.status,
                SpanVerifyStatus::ValueChanged,
                "mutating value at byte_range must report ValueChanged, not match earlier occurrence"
            );
        }
        other => panic!("expected ValueChanged after mutation, got {other:?}"),
    }

    // byte_range: None falls back to scanning the header text and still finds the intact first card.
    let loc_none = Locator::new(
        format!("file:///{}", eml_path.display()),
        vec![LocatorSegment::DbRecord {
            schema: Some(String::from("eml")),
            table: String::from("headers"),
            row_locator: String::from("0"),
            column: String::from("Subject"),
            byte_range: None,
        }],
    );
    let req_none = ads_reveal::ResolveLocatorRequest::new(
        &eml_path,
        &loc_none,
        "global.payment.card",
        *key.key_id(),
        hmac,
    );
    match resolver.resolve(&req_none, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), card);
        }
        other => panic!("expected Verified for byte_range: None, got {other:?}"),
    }
}

#[test]
fn document_page_non_pdf_skips_pdf_resolver_and_uses_leaf_delegate() {
    struct PdfGuardAndLegacyDocDelegate {
        pdf_doc_page_calls: AtomicUsize,
        leaf_calls: AtomicUsize,
        doc_text: String,
    }

    impl LocatorResolverDelegate for PdfGuardAndLegacyDocDelegate {
        fn delegate_name(&self) -> &'static str {
            "pdf-guard-and-legacy-doc"
        }

        fn supports(&self, file_path: &Path, locator: &Locator) -> bool {
            file_path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("doc"))
                && matches!(
                    locator.segments.as_slice(),
                    [LocatorSegment::DocumentPage { .. }]
                )
        }

        fn resolve_document_page_text(
            &self,
            _source: &Arc<dyn RandomAccessSource>,
            _name_hint: Option<&str>,
            _page: u32,
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<String>, ExtractError> {
            self.pdf_doc_page_calls.fetch_add(1, Ordering::SeqCst);
            Ok(None)
        }

        fn resolve_locator_text_leaf(
            &self,
            source: &mut dyn RandomAccessSource,
            _name_hint: &str,
            segments: &[LocatorSegment],
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<ads_extract_reveal::ResolvedPluginLeafText>, ExtractError> {
            let mut magic = [0u8; 8];
            if source.len() >= 8
                && source.read_exact_at(0, &mut magic).is_ok()
                && magic == [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]
                && matches!(segments, [LocatorSegment::DocumentPage { page: 1 }])
            {
                self.leaf_calls.fetch_add(1, Ordering::SeqCst);
                return Ok(Some(ads_extract_reveal::ResolvedPluginLeafText {
                    text: self.doc_text.clone(),
                    metadata: ads_reveal::ResolvedContextMeta {
                        format: Some(String::from("doc")),
                        ..ads_reveal::ResolvedContextMeta::default()
                    },
                }));
            }
            Ok(None)
        }
    }

    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x55u8; 32]);
    let email = "legacy.doc@example.com";
    let card = "4276-3800-1234-5679";
    let doc_text = format!("Owner email: {email}, backup card: {card}");

    let mut ole2_stub = vec![0u8; 512];
    ole2_stub[..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    let doc_path = dir.path().join("contract.doc");
    fs::write(&doc_path, &ole2_stub).unwrap();

    let delegate = Arc::new(PdfGuardAndLegacyDocDelegate {
        pdf_doc_page_calls: AtomicUsize::new(0),
        leaf_calls: AtomicUsize::new(0),
        doc_text,
    });
    let resolver = FormatLocatorResolver::new().with_delegate(Arc::clone(&delegate) as _);
    let svc = RevealContextService::new(Arc::clone(&plan)).with_resolver(Box::new(resolver));

    let loc = Locator::new(
        format!("file:///{}", doc_path.display()),
        vec![LocatorSegment::DocumentPage { page: 1 }],
    );
    let email_hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        email.as_bytes(),
    );
    let req = RevealContextRequest::new(
        &doc_path,
        &loc,
        "global.contact.email",
        *key.key_id(),
        email_hmac,
    );

    match svc.reveal_context(&req, &key) {
        RevealContextOutcome::Revealed {
            snippet,
            status,
            metadata,
            ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert_eq!(metadata.format.as_deref(), Some("doc"));
            assert_eq!(metadata.part_path.as_deref(), Some("page/1"));
            assert!(
                !snippet.contains(email),
                "target email must be masked in MaskAllFindings: {:?}",
                snippet.as_str()
            );
            assert!(
                !snippet.contains(card),
                "neighboring card must be masked in MaskAllFindings: {:?}",
                snippet.as_str()
            );
        }
        other => panic!("expected Revealed for .doc DocumentPage, got {other:?}"),
    }

    assert_eq!(
        delegate.pdf_doc_page_calls.load(Ordering::SeqCst),
        0,
        "non-PDF .doc must NEVER invoke PDF resolve_document_page_text"
    );
    assert_eq!(delegate.leaf_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn db_record_64bit_row_locator_and_zip_nested_delegate_and_no_foreign_interception() {
    struct MockParquetLeafDelegate {
        cell_text: String,
    }

    impl LocatorResolverDelegate for MockParquetLeafDelegate {
        fn delegate_name(&self) -> &'static str {
            "mock-parquet-leaf"
        }

        fn supports(&self, _file_path: &Path, locator: &Locator) -> bool {
            matches!(
                locator.segments.last(),
                Some(LocatorSegment::DbRecord { table, .. }) if table == "parquet_events"
            )
        }

        fn resolve_locator_text_leaf(
            &self,
            source: &mut dyn RandomAccessSource,
            _name_hint: &str,
            segments: &[LocatorSegment],
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<ads_extract_reveal::ResolvedPluginLeafText>, ExtractError> {
            let mut magic = [0u8; 4];
            if source.len() >= 4
                && source.read_exact_at(0, &mut magic).is_ok()
                && &magic == b"PAR1"
                && let [
                    LocatorSegment::DbRecord {
                        schema,
                        table,
                        row_locator,
                        column,
                        ..
                    },
                ] = segments
                && table == "parquet_events"
            {
                return Ok(Some(ads_extract_reveal::ResolvedPluginLeafText {
                    text: self.cell_text.clone(),
                    metadata: ads_reveal::ResolvedContextMeta {
                        format: Some(String::from("parquet")),
                        schema: schema.clone(),
                        table: Some(table.clone()),
                        row_locator: Some(row_locator.clone()),
                        column_name: Some(column.clone()),
                        ..ads_reveal::ResolvedContextMeta::default()
                    },
                }));
            }
            Ok(None)
        }
    }

    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x66u8; 32]);
    let email = "bigrow@example.com";
    let cell_text = format!("user={email}");
    let email_hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        email.as_bytes(),
    );

    // 1. Without delegate, foreign DbRecord is NOT supported (no interception).
    let bare_resolver = FormatLocatorResolver::new();
    let foreign_loc = Locator::new(
        "file:///events.parquet",
        vec![LocatorSegment::DbRecord {
            schema: Some(String::from("analytics")),
            table: String::from("parquet_events"),
            row_locator: String::from("rg=0:row=5000000000"),
            column: String::from("contact"),
            byte_range: None,
        }],
    );
    assert!(
        !bare_resolver.supports(Path::new("events.parquet"), &foreign_loc),
        "FormatLocatorResolver must not intercept foreign DbRecord without delegate"
    );

    // 2. Nested .zip -> data.parquet with 64-bit row_locator "rg=0:row=5000000000"
    let zip_bytes = build_zip(&[("data.parquet", b"PAR1dummyparquetdataPAR1", 0)]);
    let zip_path = dir.path().join("bundle.zip");
    fs::write(&zip_path, &zip_bytes).unwrap();

    let delegate = Arc::new(MockParquetLeafDelegate { cell_text });
    let resolver = FormatLocatorResolver::new().with_delegate(delegate);
    let svc = RevealContextService::new(Arc::clone(&plan)).with_resolver(Box::new(resolver));

    let nested_loc = Locator::new(
        format!("file:///{}", zip_path.display()),
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("data.parquet"),
            },
            LocatorSegment::DbRecord {
                schema: Some(String::from("analytics")),
                table: String::from("parquet_events"),
                row_locator: String::from("rg=0:row=5000000000"),
                column: String::from("contact"),
                byte_range: None,
            },
        ],
    );
    let req = RevealContextRequest::new(
        &zip_path,
        &nested_loc,
        "global.contact.email",
        *key.key_id(),
        email_hmac,
    );

    match svc.reveal_context(&req, &key) {
        RevealContextOutcome::Revealed {
            status, metadata, ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert_eq!(metadata.format.as_deref(), Some("parquet"));
            assert_eq!(metadata.archive_path.as_deref(), Some("data.parquet"));
            assert_eq!(metadata.schema.as_deref(), Some("analytics"));
            assert_eq!(metadata.table.as_deref(), Some("parquet_events"));
            assert_eq!(metadata.row_locator.as_deref(), Some("rg=0:row=5000000000"));
            assert_eq!(metadata.column_name.as_deref(), Some("contact"));
        }
        other => panic!("expected Verified for nested .zip -> .parquet DbRecord, got {other:?}"),
    }
}

#[test]
fn pdf_page_resolver_falls_back_to_delegate_when_builtin_text_fails_hmac_verification() {
    struct MockPdfiumDelegate {
        page_text: String,
    }

    impl LocatorResolverDelegate for MockPdfiumDelegate {
        fn delegate_name(&self) -> &'static str {
            "mock.pdfium.delegate"
        }

        fn supports(&self, _file_path: &Path, _locator: &Locator) -> bool {
            true
        }

        fn resolve_document_page_text(
            &self,
            _source: &Arc<dyn RandomAccessSource>,
            _name_hint: Option<&str>,
            page: u32,
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<String>, ExtractError> {
            if page == 1 {
                Ok(Some(self.page_text.clone()))
            } else {
                Ok(None)
            }
        }
    }

    let pdf_bytes = build_minimal_pdf_with_text("builtin-only-text");
    let dir = tempdir().unwrap();
    let pdf_path = dir.path().join("pdfium_scanned.pdf");
    fs::write(&pdf_path, &pdf_bytes).unwrap();

    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x77u8; 32]);
    let email = "pdfium@example.com";
    let email_hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        email.as_bytes(),
    );

    let delegate = Arc::new(MockPdfiumDelegate {
        page_text: format!("Rendered via PDFium: {email}"),
    });
    let resolver = FormatLocatorResolver::new().with_delegate(delegate);
    let svc = RevealContextService::new(Arc::clone(&plan)).with_resolver(Box::new(resolver));

    let loc = Locator::new(
        format!("file:///{}", pdf_path.display()),
        vec![LocatorSegment::DocumentPage { page: 1 }],
    );
    let mut req = RevealContextRequest::new(
        &pdf_path,
        &loc,
        "global.contact.email",
        *key.key_id(),
        email_hmac,
    );
    req.mode = ContextDisplayMode::Raw;

    match svc.reveal_context(&req, &key) {
        RevealContextOutcome::Revealed {
            status,
            matched_value,
            ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert_eq!(matched_value.as_deref().map(String::as_str), Some(email));
        }
        other => panic!("expected Verified fallback from PDFium delegate, got {other:?}"),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn external_analyzer_400b_offline_reveal_and_rewriters_csv_xlsx_docx() {
    use ads_extract_reveal::default_mask_dispatcher;
    use ads_pack::{Detector, ExternalPolicy, RecognizerSpec, ScoringConfig};
    use ads_pattern::{BoundaryRule, BoundarySpec, LinearPattern, PatternSpec};
    use ads_reveal::{
        InMemoryDetectorCatalog, MaskItem, MaskOptions, MaskOutcome, ResolveLocatorRequest,
        ResolveOutcome,
    };
    use ads_types::{FindingFlags, ObjectFlags};

    let ml_det = Detector {
        id: ads_types::DetectorId(91),
        key: String::from("ml.person.name"),
        version: "1.0.0".parse().unwrap(),
        severity: Severity::High,
        category: String::from("pii"),
        jurisdiction: String::from("global"),
        tags: Vec::new(),
        pattern: PatternSpec::Linear(LinearPattern::parse(r"TINY[0-9]{2}").unwrap()),
        capabilities_required: Vec::new(),
        boundary: BoundaryRule::new(BoundarySpec::WordUnicode, BoundarySpec::WordUnicode),
        normalizer: Normalizer::Raw,
        normalizer_version: NORMALIZER_VERSION_V1,
        validators: Vec::new(),
        recognizer: RecognizerSpec::Regex,
        scoring: ScoringConfig {
            prior: 0.0,
            report_threshold: 0.5,
            pattern_llr: 1.0,
            field_weights: BTreeMap::new(),
            context_weights: BTreeMap::new(),
            left_ctx: 0,
            right_ctx: 0,
            full_cell_llr: 0.0,
            field_token_weights: BTreeMap::new(),
            peer_detector_weights: BTreeMap::new(),
            high_recall_threshold: None,
            external_llr_weight: 1.0,
        },
        mask_default: MaskConfig::redact_label(),
        external: Some(ExternalPolicy {
            allow_standalone: true,
            ..ExternalPolicy::default()
        }),
    };
    let mut catalog = InMemoryDetectorCatalog::new();
    catalog.insert(ml_det);
    let key = LedgerMasterKey::from_bytes([0x66u8; 32]);
    let resolver = FormatLocatorResolver::new();
    let dispatcher = default_mask_dispatcher();

    let long_name = format!("John {}", "M".repeat(395));
    assert_eq!(long_name.len(), 400);
    let hmac = key.compute_value_hmac(
        "ml.person.name",
        NORMALIZER_VERSION_V1,
        long_name.as_bytes(),
    );
    let dir = tempdir().unwrap();

    // 1. Escaped CSV cell: [SpreadsheetCell("csv"), FileByteRange { raw_cell }, Utf8Span]
    let csv_path = dir.path().join("escaped.csv");
    let raw_cell = format!("\"Note \"\"quote\"\" {long_name} tail\"");
    let csv_body = format!("id,notes\n1,{raw_cell}\n");
    fs::write(&csv_path, &csv_body).unwrap();
    let cell_start = csv_body.find(&raw_cell).unwrap() as u64;
    let cell_end = cell_start + raw_cell.len() as u64;
    let unescaped_cell = format!("Note \"quote\" {long_name} tail");
    let u_start = unescaped_cell.find(&long_name).unwrap() as u64;
    let u_end = u_start + long_name.len() as u64;

    let csv_loc = Locator::new(
        format!("file://{}", csv_path.display()),
        vec![
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("csv"),
                row: 1,
                col: 1,
            },
            LocatorSegment::FileByteRange {
                start: cell_start,
                end: cell_end,
            },
            LocatorSegment::Utf8Span {
                start: u_start,
                end: u_end,
            },
        ],
    );
    let mut csv_req =
        ResolveLocatorRequest::new(&csv_path, &csv_loc, "ml.person.name", *key.key_id(), hmac);
    csv_req.finding_flags = FindingFlags::EXTERNAL_ANALYZER;
    match resolver.resolve(&csv_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), long_name);
        }
        other => panic!("expected Verified for escaped CSV Utf8Span, got {other:?}"),
    }

    // CSV missing Utf8Span with EXTERNAL_ANALYZER -> Unverifiable / AbortedUnverifiable
    let csv_loc_no_span = Locator::new(
        format!("file://{}", csv_path.display()),
        vec![
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("csv"),
                row: 1,
                col: 1,
            },
            LocatorSegment::FileByteRange {
                start: cell_start,
                end: cell_end,
            },
        ],
    );
    let mut csv_no_span_req = ResolveLocatorRequest::new(
        &csv_path,
        &csv_loc_no_span,
        "ml.person.name",
        *key.key_id(),
        hmac,
    );
    csv_no_span_req.finding_flags = FindingFlags::EXTERNAL_ANALYZER;
    match resolver.resolve(&csv_no_span_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => assert_eq!(span.status, SpanVerifyStatus::Unverifiable),
        other => panic!("expected Unverifiable for CSV without Utf8Span, got {other:?}"),
    }

    let csv_item_no_span = MaskItem::new(csv_loc_no_span, "ml.person.name", *key.key_id(), hmac)
        .with_finding_flags(FindingFlags::EXTERNAL_ANALYZER);
    assert_eq!(
        dispatcher.mask_single(
            &csv_path,
            &csv_item_no_span,
            &catalog,
            &key,
            &MaskOptions::default()
        ),
        MaskOutcome::AbortedUnverifiable
    );

    // CSV LOCATORS_TRUNCATED -> AbortedUnverifiable without modifying file
    let csv_item = MaskItem::new(csv_loc, "ml.person.name", *key.key_id(), hmac)
        .with_finding_flags(FindingFlags::EXTERNAL_ANALYZER);
    let trunc_opts = MaskOptions {
        object_flags: ObjectFlags::LOCATORS_TRUNCATED,
        ..Default::default()
    };
    assert_eq!(
        dispatcher.mask_single(&csv_path, &csv_item, &catalog, &key, &trunc_opts),
        MaskOutcome::AbortedUnverifiable
    );
    assert_eq!(fs::read_to_string(&csv_path).unwrap(), csv_body);

    // CSV with exact Utf8Span -> Masked, preserving RFC-4180 quote escaping
    assert!(matches!(
        dispatcher.mask_single(
            &csv_path,
            &csv_item,
            &catalog,
            &key,
            &MaskOptions::default()
        ),
        MaskOutcome::Masked {
            replaced_count: 1,
            ..
        }
    ));
    let masked_csv = fs::read_to_string(&csv_path).unwrap();
    assert!(!masked_csv.contains(&long_name));
    assert!(masked_csv.contains("\"Note \"\"quote\"\" [ML_PERSON_NAME] tail\""));

    // 2. XLSX: [ArchiveEntry("xl/worksheets/sheet1.xml"), SpreadsheetCell, Utf8Span]
    let xlsx_cell_text = format!("Owner: {long_name} end");
    let xu_start = xlsx_cell_text.find(&long_name).unwrap() as u64;
    let xu_end = xu_start + long_name.len() as u64;
    let xlsx_bytes = build_zip(&[
        (
            "xl/workbook.xml",
            br#"<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#,
            0,
        ),
        (
            "xl/worksheets/sheet1.xml",
            format!(
                r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>owner</t></is></c></row><row r="2"><c r="A2" t="inlineStr"><is><t>{xlsx_cell_text}</t></is></c></row></sheetData></worksheet>"#
            )
            .as_bytes(),
            0,
        ),
    ]);
    let xlsx_path = dir.path().join("ml.xlsx");
    fs::write(&xlsx_path, &xlsx_bytes).unwrap();
    let xlsx_loc = Locator::new(
        format!("file://{}", xlsx_path.display()),
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("xl/worksheets/sheet1.xml"),
            },
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("Sheet1"),
                row: 2,
                col: 1,
            },
            LocatorSegment::Utf8Span {
                start: xu_start,
                end: xu_end,
            },
        ],
    );
    let mut xlsx_req =
        ResolveLocatorRequest::new(&xlsx_path, &xlsx_loc, "ml.person.name", *key.key_id(), hmac);
    xlsx_req.finding_flags = FindingFlags::EXTERNAL_ANALYZER;
    match resolver.resolve(&xlsx_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), long_name);
        }
        other => panic!("expected Verified for XLSX Utf8Span, got {other:?}"),
    }
    let xlsx_item = MaskItem::new(xlsx_loc, "ml.person.name", *key.key_id(), hmac)
        .with_finding_flags(FindingFlags::EXTERNAL_ANALYZER);
    assert!(matches!(
        dispatcher.mask_single(
            &xlsx_path,
            &xlsx_item,
            &catalog,
            &key,
            &MaskOptions::default()
        ),
        MaskOutcome::Masked {
            replaced_count: 1,
            ..
        }
    ));

    // 3. DOCX: [ArchiveEntry("word/document.xml"), FileByteRange] with EXTERNAL_ANALYZER
    let docx_text = format!("Signer: {long_name} ok");
    let d_start = docx_text.find(&long_name).unwrap() as u64;
    let d_end = d_start + long_name.len() as u64;
    let docx_bytes = build_zip(&[(
        "word/document.xml",
        format!(
            r#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{docx_text}</w:t></w:r></w:p></w:body></w:document>"#
        )
        .as_bytes(),
        0,
    )]);
    let docx_path = dir.path().join("ml.docx");
    fs::write(&docx_path, &docx_bytes).unwrap();
    let docx_loc = Locator::new(
        format!("file://{}", docx_path.display()),
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("word/document.xml"),
            },
            LocatorSegment::FileByteRange {
                start: d_start,
                end: d_end,
            },
        ],
    );
    let mut docx_req =
        ResolveLocatorRequest::new(&docx_path, &docx_loc, "ml.person.name", *key.key_id(), hmac);
    docx_req.finding_flags = FindingFlags::EXTERNAL_ANALYZER;
    match resolver.resolve(&docx_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), long_name);
        }
        other => panic!("expected Verified for DOCX EXTERNAL_ANALYZER, got {other:?}"),
    }
    let docx_item = MaskItem::new(docx_loc.clone(), "ml.person.name", *key.key_id(), hmac)
        .with_finding_flags(FindingFlags::EXTERNAL_ANALYZER);
    assert!(matches!(
        dispatcher.mask_single(
            &docx_path,
            &docx_item,
            &catalog,
            &key,
            &MaskOptions::default()
        ),
        MaskOutcome::Masked {
            replaced_count: 1,
            ..
        }
    ));

    // 4. DOCX with <w:delText> tracked changes + EXTERNAL_ANALYZER -> AbortedUnverifiable without modifying file
    let docx_del_bytes = build_zip(&[(
        "word/document.xml",
        format!(
            r#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{docx_text}</w:t></w:r><w:del><w:r><w:delText>old tracked text</w:delText></w:r></w:del></w:p></w:body></w:document>"#
        )
        .as_bytes(),
        0,
    )]);
    let docx_del_path = dir.path().join("ml_tracked.docx");
    fs::write(&docx_del_path, &docx_del_bytes).unwrap();
    let docx_del_item = MaskItem::new(
        Locator::new(
            format!("file://{}", docx_del_path.display()),
            vec![
                LocatorSegment::ArchiveEntry {
                    path: String::from("word/document.xml"),
                },
                LocatorSegment::FileByteRange {
                    start: d_start,
                    end: d_end,
                },
            ],
        ),
        "ml.person.name",
        *key.key_id(),
        hmac,
    )
    .with_finding_flags(FindingFlags::EXTERNAL_ANALYZER);
    assert_eq!(
        dispatcher.mask_single(
            &docx_del_path,
            &docx_del_item,
            &catalog,
            &key,
            &MaskOptions::default()
        ),
        MaskOutcome::AbortedUnverifiable
    );
    assert_eq!(fs::read(&docx_del_path).unwrap(), docx_del_bytes);
}

#[test]
#[allow(clippy::too_many_lines)]
fn mask_all_findings_restricts_csv_escaped_and_jsonl_to_leaf_and_html_ml_not_a_match() {
    use ads_mask::MaskConfig;
    use ads_pack::{Detector, ExternalPolicy, RecognizerSpec, ScoringConfig};
    use ads_pattern::{BoundaryRule, BoundarySpec, LinearPattern, PatternSpec};
    use ads_reveal::{
        ContextDisplayMode, InMemoryDetectorCatalog, LedgerMasterKey, LocatorResolver,
        ResolveLocatorRequest, ResolveOutcome, RevealContextOutcome, RevealContextRequest,
        RevealContextService, SiblingFindingSpan, SpanVerifyStatus,
    };
    use ads_types::{FindingFlags, NORMALIZER_VERSION_V1, Normalizer, Severity};
    use ads_validate::ValidatorSpec;

    let plan = build_test_plan();
    let service =
        RevealContextService::new(plan).with_resolver(Box::new(FormatLocatorResolver::new()));
    let key = LedgerMasterKey::from_bytes([0x66u8; 32]);
    let dir = tempdir().unwrap();

    // 1. Escaped CSV cell with adjacent columns + sibling ML finding in same cell
    let csv_body = "left_secret,note,right_secret\n\"Alice Secret\",\"Card 4276-3800-1234-5679 for \"\"John Smith\"\"\",\"Bob Secret\"\n";
    let csv_path = dir.path().join("escaped_ml.csv");
    fs::write(&csv_path, csv_body).unwrap();
    let raw_cell = "\"Card 4276-3800-1234-5679 for \"\"John Smith\"\"\"";
    let raw_cell_start = csv_body.find(raw_cell).unwrap() as u64;
    let raw_cell_end = raw_cell_start + raw_cell.len() as u64;
    let unescaped_cell = "Card 4276-3800-1234-5679 for \"John Smith\"";
    let john_start = unescaped_cell.find("John Smith").unwrap() as u64;
    let john_end = john_start + "John Smith".len() as u64;
    let pan_hmac = key.compute_value_hmac(
        "global.payment.card",
        NORMALIZER_VERSION_V1,
        b"4276380012345679",
    );
    let csv_leaf = vec![
        LocatorSegment::SpreadsheetCell {
            sheet: String::from("csv"),
            row: 1,
            col: 1,
        },
        LocatorSegment::FileByteRange {
            start: raw_cell_start,
            end: raw_cell_end,
        },
    ];
    let csv_loc = Locator::new(format!("file://{}", csv_path.display()), csv_leaf.clone());
    let mut csv_req = RevealContextRequest::new(
        &csv_path,
        &csv_loc,
        "global.payment.card",
        *key.key_id(),
        pan_hmac,
    );
    csv_req.mode = ContextDisplayMode::MaskAllFindings;
    csv_req.context_radius_chars = 64;
    csv_req.scan_had_analyzers = true;
    let csv_siblings = [SiblingFindingSpan {
        detector_key: String::from("ml.person.name"),
        leaf_segments: csv_leaf,
        byte_range: (john_start, john_end),
        mask_default: MaskConfig::redact_label(),
    }];
    csv_req.sibling_findings = &csv_siblings;
    match service.reveal_context(&csv_req, &key) {
        RevealContextOutcome::Revealed {
            snippet, status, ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert!(
                !snippet.contains("John Smith"),
                "sibling ML span in escaped CSV cell leaked: {}",
                snippet.as_str()
            );
            assert!(
                snippet.contains("[ML_PERSON_NAME]"),
                "expected redacted label in CSV snippet: {}",
                snippet.as_str()
            );
            assert!(
                !snippet.contains("Alice Secret") && !snippet.contains("Bob Secret"),
                "adjacent CSV columns must not leak in ML MaskAllFindings: {}",
                snippet.as_str()
            );
        }
        other => panic!("expected Revealed for escaped CSV, got {other:?}"),
    }

    // 2. JSONL line with regex PAN target + sibling ML finding in same scalar + ML PII in adjacent field
    let jsonl_line =
        "{\"other\":\"Hidden Neighbor\",\"msg\":\"Card 4276-3800-1234-5679 for John Smith\"}\n";
    let jsonl_path = dir.path().join("events.jsonl");
    fs::write(&jsonl_path, jsonl_line).unwrap();
    let msg_scalar = "Card 4276-3800-1234-5679 for John Smith";
    let j_john_start = msg_scalar.find("John Smith").unwrap() as u64;
    let j_john_end = j_john_start + "John Smith".len() as u64;
    let jsonl_leaf = vec![
        LocatorSegment::FileByteRange {
            start: 0,
            end: (jsonl_line.len() - 1) as u64,
        },
        LocatorSegment::JsonPath {
            path: String::from("$.msg"),
        },
    ];
    let jsonl_loc = Locator::new(
        format!("file://{}", jsonl_path.display()),
        jsonl_leaf.clone(),
    );
    let mut jsonl_req = RevealContextRequest::new(
        &jsonl_path,
        &jsonl_loc,
        "global.payment.card",
        *key.key_id(),
        pan_hmac,
    );
    jsonl_req.mode = ContextDisplayMode::MaskAllFindings;
    jsonl_req.context_radius_chars = 64;
    jsonl_req.scan_had_analyzers = true;
    let jsonl_siblings = [SiblingFindingSpan {
        detector_key: String::from("ml.person.name"),
        leaf_segments: jsonl_leaf,
        byte_range: (j_john_start, j_john_end),
        mask_default: MaskConfig::redact_label(),
    }];
    jsonl_req.sibling_findings = &jsonl_siblings;
    match service.reveal_context(&jsonl_req, &key) {
        RevealContextOutcome::Revealed {
            snippet, status, ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert!(
                !snippet.contains("John Smith"),
                "sibling ML span in JSONL scalar leaked: {}",
                snippet.as_str()
            );
            assert!(
                snippet.contains("[ML_PERSON_NAME]"),
                "expected redacted label in JSONL snippet: {}",
                snippet.as_str()
            );
            assert!(
                !snippet.contains("Hidden Neighbor"),
                "adjacent JSONL field must not leak in ML MaskAllFindings: {}",
                snippet.as_str()
            );
        }
        other => panic!("expected Revealed for JSONL, got {other:?}"),
    }

    // 3. HTML EXTERNAL_ANALYZER with failing standalone_validators -> NotAMatch (not Unverifiable)
    let ml_det = Detector {
        id: ads_types::DetectorId(79),
        key: String::from("ml.html.entity"),
        version: "1.0.0".parse().unwrap(),
        severity: Severity::High,
        category: String::from("pii"),
        jurisdiction: String::from("global"),
        tags: Vec::new(),
        pattern: PatternSpec::Linear(LinearPattern::parse(r"TINY[0-9]{2}").unwrap()),
        capabilities_required: Vec::new(),
        boundary: BoundaryRule::new(BoundarySpec::WordUnicode, BoundarySpec::WordUnicode),
        normalizer: Normalizer::Raw,
        normalizer_version: NORMALIZER_VERSION_V1,
        validators: Vec::new(),
        recognizer: RecognizerSpec::Regex,
        scoring: ScoringConfig {
            prior: 0.0,
            report_threshold: 0.5,
            pattern_llr: 1.0,
            field_weights: BTreeMap::new(),
            context_weights: BTreeMap::new(),
            left_ctx: 0,
            right_ctx: 0,
            full_cell_llr: 0.0,
            field_token_weights: BTreeMap::new(),
            peer_detector_weights: BTreeMap::new(),
            high_recall_threshold: None,
            external_llr_weight: 1.0,
        },
        mask_default: MaskConfig::redact_label(),
        external: Some(ExternalPolicy {
            standalone_validators: vec![ValidatorSpec::NotDegenerate],
            ..ExternalPolicy::default()
        }),
    };
    let mut catalog = InMemoryDetectorCatalog::new();
    catalog.insert(ml_det);
    let html_body = "<html><body><p>Value aaaaaa here</p></body></html>";
    let html_path = dir.path().join("ml_fail.html");
    fs::write(&html_path, html_body).unwrap();
    let h_start = html_body.find("aaaaaa").unwrap() as u64;
    let h_end = h_start + "aaaaaa".len() as u64;
    let html_hmac = key.compute_value_hmac("ml.html.entity", NORMALIZER_VERSION_V1, b"aaaaaa");
    let html_loc =
        Locator::file_byte_range(format!("file://{}", html_path.display()), h_start, h_end);
    let mut html_req = ResolveLocatorRequest::new(
        &html_path,
        &html_loc,
        "ml.html.entity",
        *key.key_id(),
        html_hmac,
    );
    html_req.finding_flags = FindingFlags::EXTERNAL_ANALYZER;
    let resolver = FormatLocatorResolver::new();
    match resolver.resolve(&html_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::NotAMatch);
        }
        other => panic!("expected NotAMatch for HTML ML standalone_validators fail, got {other:?}"),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn gate5_f1_xml_json_path_file_range_reveal_and_mask_all_findings() {
    use ads_mask::MaskConfig;
    use ads_pack::{Detector, ExternalPolicy, RecognizerSpec, ScoringConfig};
    use ads_pattern::{BoundaryRule, BoundarySpec, LinearPattern, PatternSpec};
    use ads_reveal::{
        ContextDisplayMode, InMemoryDetectorCatalog, LedgerMasterKey, LocatorResolver,
        ResolveLocatorRequest, ResolveOutcome, RevealContextOutcome, RevealContextRequest,
        RevealContextService, SiblingFindingSpan, SpanVerifyStatus, extract_leaf_and_byte_range,
    };
    use ads_types::{FindingFlags, NORMALIZER_VERSION_V1, Normalizer, Severity};

    let dir = tempdir().unwrap();
    let key = LedgerMasterKey::from_bytes([0x71u8; 32]);
    let xml_body = "<root><record><note>Prefix ok Card 4276-3800-1234-5679 for John Smith suffix</note></record></root>";
    let xml_path = dir.path().join("doc.xml");
    fs::write(&xml_path, xml_body).unwrap();

    let elem_start = xml_body.find("<note>").unwrap() as u64;
    let elem_end = (xml_body.find("</note>").unwrap() + "</note>".len()) as u64;
    let node_text = "Prefix ok Card 4276-3800-1234-5679 for John Smith suffix";
    let john_start = node_text.find("John Smith").unwrap() as u64;
    let john_end = john_start + "John Smith".len() as u64;

    let xml_base_segs = vec![
        LocatorSegment::JsonPath {
            path: String::from("$.root.record[0].note"),
        },
        LocatorSegment::FileByteRange {
            start: elem_start,
            end: elem_end,
        },
    ];
    // 1. extract_leaf_and_byte_range must NOT treat XML raw FileByteRange as node-text byte range.
    assert_eq!(
        extract_leaf_and_byte_range(&xml_base_segs),
        (xml_base_segs.clone(), None)
    );

    let mut xml_ml_segs = xml_base_segs.clone();
    xml_ml_segs.push(LocatorSegment::Utf8Span {
        start: john_start,
        end: john_end,
    });
    assert_eq!(
        extract_leaf_and_byte_range(&xml_ml_segs),
        (xml_base_segs.clone(), Some((john_start, john_end)))
    );

    // 2. MaskAllFindings on XML [JsonPath, FileByteRange] does NOT over-mask arbitrary text,
    //    while properly masking an ML sibling with [JsonPath, FileByteRange, Utf8Span].
    let plan = build_test_plan();
    let service =
        RevealContextService::new(plan).with_resolver(Box::new(FormatLocatorResolver::new()));
    let pan_hmac = key.compute_value_hmac(
        "global.payment.card",
        NORMALIZER_VERSION_V1,
        b"4276380012345679",
    );
    let xml_pan_loc = Locator::new(
        format!("file://{}", xml_path.display()),
        xml_base_segs.clone(),
    );
    let mut siblings = Vec::new();
    if let (leaf, Some(range)) = extract_leaf_and_byte_range(&xml_base_segs) {
        siblings.push(SiblingFindingSpan {
            detector_key: String::from("global.payment.card"),
            leaf_segments: leaf,
            byte_range: range,
            mask_default: MaskConfig::redact_label(),
        });
    }
    if let (leaf, Some(range)) = extract_leaf_and_byte_range(&xml_ml_segs) {
        siblings.push(SiblingFindingSpan {
            detector_key: String::from("ml.person.name"),
            leaf_segments: leaf,
            byte_range: range,
            mask_default: MaskConfig::redact_label(),
        });
    }
    assert_eq!(siblings.len(), 1);

    let mut req = RevealContextRequest::new(
        &xml_path,
        &xml_pan_loc,
        "global.payment.card",
        *key.key_id(),
        pan_hmac,
    );
    req.mode = ContextDisplayMode::MaskAllFindings;
    req.context_radius_chars = 64;
    req.scan_had_analyzers = true;
    req.sibling_findings = &siblings;

    match service.reveal_context(&req, &key) {
        RevealContextOutcome::Revealed {
            snippet, status, ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert!(
                snippet.contains("Prefix ok Card ") && snippet.contains(" suffix"),
                "XML MaskAllFindings over-masked non-PII context: {}",
                snippet.as_str()
            );
            assert!(
                !snippet.contains("John Smith") && snippet.contains("[ML_PERSON_NAME]"),
                "expected ML sibling to be masked in XML snippet: {}",
                snippet.as_str()
            );
        }
        other => panic!("expected Revealed for XML MaskAllFindings, got {other:?}"),
    }

    // 3. EXTERNAL_ANALYZER in UTF-8 XML with [JsonPath, FileByteRange, Utf8Span] -> Verified.
    let ml_det = Detector {
        id: ads_types::DetectorId(81),
        key: String::from("ml.person.name"),
        version: "1.0.0".parse().unwrap(),
        severity: Severity::High,
        category: String::from("pii"),
        jurisdiction: String::from("global"),
        tags: Vec::new(),
        pattern: PatternSpec::Linear(LinearPattern::parse(r"UNUSED[0-9]{2}").unwrap()),
        capabilities_required: Vec::new(),
        boundary: BoundaryRule::new(BoundarySpec::WordUnicode, BoundarySpec::WordUnicode),
        normalizer: Normalizer::Raw,
        normalizer_version: NORMALIZER_VERSION_V1,
        validators: Vec::new(),
        recognizer: RecognizerSpec::Regex,
        scoring: ScoringConfig {
            prior: 0.0,
            report_threshold: 0.5,
            pattern_llr: 1.0,
            field_weights: BTreeMap::new(),
            context_weights: BTreeMap::new(),
            left_ctx: 0,
            right_ctx: 0,
            full_cell_llr: 0.0,
            field_token_weights: BTreeMap::new(),
            peer_detector_weights: BTreeMap::new(),
            high_recall_threshold: None,
            external_llr_weight: 1.0,
        },
        mask_default: MaskConfig::redact_label(),
        external: Some(ExternalPolicy::default()),
    };
    let mut catalog = InMemoryDetectorCatalog::new();
    catalog.insert(ml_det);
    let john_hmac = key.compute_value_hmac("ml.person.name", NORMALIZER_VERSION_V1, b"John Smith");
    let xml_ml_loc = Locator::new(format!("file://{}", xml_path.display()), xml_ml_segs);
    let mut ml_req = ResolveLocatorRequest::new(
        &xml_path,
        &xml_ml_loc,
        "ml.person.name",
        *key.key_id(),
        john_hmac,
    );
    ml_req.finding_flags = FindingFlags::EXTERNAL_ANALYZER;
    let resolver = FormatLocatorResolver::new();
    match resolver.resolve(&ml_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), "John Smith");
        }
        other => panic!("expected Verified for XML EXTERNAL_ANALYZER with Utf8Span, got {other:?}"),
    }
}

#[test]
fn gate5_f2_csv_flat_span_restrict_context_to_leaf_blocks_adjacent_escaped_ml_cell() {
    use ads_reveal::{
        ContextDisplayMode, LedgerMasterKey, RevealContextOutcome, RevealContextRequest,
        RevealContextService, SpanVerifyStatus,
    };
    use ads_types::NORMALIZER_VERSION_V1;

    let plan = build_test_plan();
    let service =
        RevealContextService::new(plan).with_resolver(Box::new(FormatLocatorResolver::new()));
    let key = LedgerMasterKey::from_bytes([0x72u8; 32]);
    let dir = tempdir().unwrap();

    // Row contains a flat unescaped cell with a PAN and an adjacent RFC-4180 ""-escaped cell
    // containing ML PII ("John Secret") which has a different leaf_segments shape.
    let csv_body = "card_col,escaped_note,tail\nCard 4276-3800-1234-5679 ok,\"He said \"\"John Secret\"\" here\",RightNeighbor\n";
    let csv_path = dir.path().join("flat_and_escaped.csv");
    fs::write(&csv_path, csv_body).unwrap();

    let pan = "4276-3800-1234-5679";
    let pan_start = csv_body.find(pan).unwrap() as u64;
    let pan_end = pan_start + pan.len() as u64;
    let pan_hmac = key.compute_value_hmac(
        "global.payment.card",
        NORMALIZER_VERSION_V1,
        b"4276380012345679",
    );
    let loc =
        Locator::file_byte_range(format!("file://{}", csv_path.display()), pan_start, pan_end);
    let mut req = RevealContextRequest::new(
        &csv_path,
        &loc,
        "global.payment.card",
        *key.key_id(),
        pan_hmac,
    );
    req.mode = ContextDisplayMode::MaskAllFindings;
    req.context_radius_chars = 64;
    req.scan_had_analyzers = true;

    match service.reveal_context(&req, &key) {
        RevealContextOutcome::Revealed {
            snippet,
            status,
            metadata,
            ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert_eq!(metadata.col, Some(0));
            assert_eq!(metadata.column_name.as_deref(), Some("card_col"));
            assert!(
                snippet.contains("Card ") && snippet.contains(" ok"),
                "current CSV cell context should be preserved: {}",
                snippet.as_str()
            );
            assert!(
                !snippet.contains("John Secret") && !snippet.contains("RightNeighbor"),
                "adjacent CSV escaped ML cell leaked into flat cell context_window: {}",
                snippet.as_str()
            );
        }
        other => panic!("expected Revealed for CSV flat span, got {other:?}"),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn gate5_f3_xlsx_external_analyzer_allows_comments_and_blocks_pivot_or_revisions() {
    use ads_mask::MaskConfig;
    use ads_pack::{Detector, ExternalPolicy, RecognizerSpec, ScoringConfig};
    use ads_pattern::{BoundaryRule, BoundarySpec, LinearPattern, PatternSpec};
    use ads_reveal::{
        InMemoryDetectorCatalog, LedgerMasterKey, MaskItem, MaskOptions, MaskOutcome,
    };
    use ads_types::{FindingFlags, NORMALIZER_VERSION_V1, Normalizer, Severity};

    let ml_det = Detector {
        id: ads_types::DetectorId(82),
        key: String::from("ml.person.name"),
        version: "1.0.0".parse().unwrap(),
        severity: Severity::High,
        category: String::from("pii"),
        jurisdiction: String::from("global"),
        tags: Vec::new(),
        pattern: PatternSpec::Linear(LinearPattern::parse(r"UNUSED[0-9]{2}").unwrap()),
        capabilities_required: Vec::new(),
        boundary: BoundaryRule::new(BoundarySpec::WordUnicode, BoundarySpec::WordUnicode),
        normalizer: Normalizer::Raw,
        normalizer_version: NORMALIZER_VERSION_V1,
        validators: Vec::new(),
        recognizer: RecognizerSpec::Regex,
        scoring: ScoringConfig {
            prior: 0.0,
            report_threshold: 0.5,
            pattern_llr: 1.0,
            field_weights: BTreeMap::new(),
            context_weights: BTreeMap::new(),
            left_ctx: 0,
            right_ctx: 0,
            full_cell_llr: 0.0,
            field_token_weights: BTreeMap::new(),
            peer_detector_weights: BTreeMap::new(),
            high_recall_threshold: None,
            external_llr_weight: 1.0,
        },
        mask_default: MaskConfig::redact_label(),
        external: Some(ExternalPolicy::default()),
    };
    let mut catalog = InMemoryDetectorCatalog::new();
    catalog.insert(ml_det);
    let key = LedgerMasterKey::from_bytes([0x73u8; 32]);
    let dispatcher = ads_extract_reveal::default_mask_dispatcher();
    let dir = tempdir().unwrap();

    let name = "Ivan Petrov";
    let cell_text = format!("Owner: {name} ok");
    let u_start = cell_text.find(name).unwrap() as u64;
    let u_end = u_start + name.len() as u64;
    let hmac = key.compute_value_hmac("ml.person.name", NORMALIZER_VERSION_V1, name.as_bytes());
    let workbook_xml = br#"<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
    let sheet_xml = format!(
        r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>{cell_text}</t></is></c></row></sheetData></worksheet>"#
    );

    // 1. XLSX with non-empty xl/comments1.xml: masking worksheet EXTERNAL_ANALYZER cell succeeds!
    let comments_xml = br#"<comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><authors><author>Reviewer</author></authors><commentList><comment ref="A1" authorId="0"><text><t>General review note</t></text></comment></commentList></comments>"#;
    let with_comments = build_zip(&[
        ("xl/workbook.xml", workbook_xml, 0),
        ("xl/worksheets/sheet1.xml", sheet_xml.as_bytes(), 0),
        ("xl/comments1.xml", comments_xml, 0),
    ]);
    let comments_path = dir.path().join("with_comments.xlsx");
    fs::write(&comments_path, &with_comments).unwrap();
    let cell_loc = |path: &Path| {
        Locator::new(
            format!("file://{}", path.display()),
            vec![
                LocatorSegment::ArchiveEntry {
                    path: String::from("xl/worksheets/sheet1.xml"),
                },
                LocatorSegment::SpreadsheetCell {
                    sheet: String::from("Sheet1"),
                    row: 1,
                    col: 1,
                },
                LocatorSegment::Utf8Span {
                    start: u_start,
                    end: u_end,
                },
            ],
        )
    };
    let item_comments = MaskItem::new(
        cell_loc(&comments_path),
        "ml.person.name",
        *key.key_id(),
        hmac,
    )
    .with_finding_flags(FindingFlags::EXTERNAL_ANALYZER);
    assert!(matches!(
        dispatcher.mask_single(
            &comments_path,
            &item_comments,
            &catalog,
            &key,
            &MaskOptions::default()
        ),
        MaskOutcome::Masked {
            replaced_count: 1,
            ..
        }
    ));

    // 2. XLSX with PivotCache: masking worksheet EXTERNAL_ANALYZER cell fails closed -> AbortedUnverifiable.
    let pivot_def = br#"<pivotCacheDefinition xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><cacheFields count="1"><cacheField name="Owner"><sharedItems count="1"><s v="Ivan Petrov"/></sharedItems></cacheField></cacheFields></pivotCacheDefinition>"#;
    let with_pivot = build_zip(&[
        ("xl/workbook.xml", workbook_xml, 0),
        ("xl/worksheets/sheet1.xml", sheet_xml.as_bytes(), 0),
        ("xl/pivotCache/pivotCacheDefinition1.xml", pivot_def, 0),
    ]);
    let pivot_path = dir.path().join("with_pivot.xlsx");
    fs::write(&pivot_path, &with_pivot).unwrap();
    let item_pivot = MaskItem::new(cell_loc(&pivot_path), "ml.person.name", *key.key_id(), hmac)
        .with_finding_flags(FindingFlags::EXTERNAL_ANALYZER);
    assert_eq!(
        dispatcher.mask_single(
            &pivot_path,
            &item_pivot,
            &catalog,
            &key,
            &MaskOptions::default()
        ),
        MaskOutcome::AbortedUnverifiable
    );

    // 3. XLSX with RevisionLog: masking worksheet EXTERNAL_ANALYZER cell fails closed -> AbortedUnverifiable.
    let rev_log = br#"<revisions xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><rcc rId="1" sId="1"><nc r="A1" t="inlineStr"><is><t>Owner: Ivan Petrov ok</t></is></nc></rcc></revisions>"#;
    let with_rev = build_zip(&[
        ("xl/workbook.xml", workbook_xml, 0),
        ("xl/worksheets/sheet1.xml", sheet_xml.as_bytes(), 0),
        ("xl/revisions/revisionLog1.xml", rev_log, 0),
    ]);
    let rev_path = dir.path().join("with_rev.xlsx");
    fs::write(&rev_path, &with_rev).unwrap();
    let item_rev = MaskItem::new(cell_loc(&rev_path), "ml.person.name", *key.key_id(), hmac)
        .with_finding_flags(FindingFlags::EXTERNAL_ANALYZER);
    assert_eq!(
        dispatcher.mask_single(
            &rev_path,
            &item_rev,
            &catalog,
            &key,
            &MaskOptions::default()
        ),
        MaskOutcome::AbortedUnverifiable
    );
}

#[test]
fn gate5_f4_out_of_bounds_external_analyzer_returns_unverifiable_consistently() {
    use ads_mask::MaskConfig;
    use ads_pack::{Detector, ExternalPolicy, RecognizerSpec, ScoringConfig};
    use ads_pattern::{BoundaryRule, BoundarySpec, LinearPattern, PatternSpec};
    use ads_reveal::{
        InMemoryDetectorCatalog, LedgerMasterKey, LocatorResolver, MaskItem, MaskOptions,
        MaskOutcome, ResolveLocatorRequest, ResolveOutcome, SpanVerifyStatus,
    };
    use ads_types::{FindingFlags, NORMALIZER_VERSION_V1, Normalizer, Severity};

    let ml_det = Detector {
        id: ads_types::DetectorId(83),
        key: String::from("ml.person.name"),
        version: "1.0.0".parse().unwrap(),
        severity: Severity::High,
        category: String::from("pii"),
        jurisdiction: String::from("global"),
        tags: Vec::new(),
        pattern: PatternSpec::Linear(LinearPattern::parse(r"UNUSED[0-9]{2}").unwrap()),
        capabilities_required: Vec::new(),
        boundary: BoundaryRule::new(BoundarySpec::WordUnicode, BoundarySpec::WordUnicode),
        normalizer: Normalizer::Raw,
        normalizer_version: NORMALIZER_VERSION_V1,
        validators: Vec::new(),
        recognizer: RecognizerSpec::Regex,
        scoring: ScoringConfig {
            prior: 0.0,
            report_threshold: 0.5,
            pattern_llr: 1.0,
            field_weights: BTreeMap::new(),
            context_weights: BTreeMap::new(),
            left_ctx: 0,
            right_ctx: 0,
            full_cell_llr: 0.0,
            field_token_weights: BTreeMap::new(),
            peer_detector_weights: BTreeMap::new(),
            high_recall_threshold: None,
            external_llr_weight: 1.0,
        },
        mask_default: MaskConfig::redact_label(),
        external: Some(ExternalPolicy::default()),
    };
    let mut catalog = InMemoryDetectorCatalog::new();
    catalog.insert(ml_det);
    let key = LedgerMasterKey::from_bytes([0x74u8; 32]);
    let hmac = key.compute_value_hmac("ml.person.name", NORMALIZER_VERSION_V1, b"Ivan Petrov");
    let dir = tempdir().unwrap();

    // 1. In-memory CsvFormatRewriter plan_escaped_csv_replacement OOB + EXTERNAL_ANALYZER -> AbortedUnverifiable
    let csv_path = dir.path().join("oob.csv");
    fs::write(&csv_path, "a,b\n1,\"\"\"hello\"\"\"\n").unwrap();
    let oob_csv_loc = Locator::new(
        format!("file://{}", csv_path.display()),
        vec![
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("csv"),
                row: 1,
                col: 1,
            },
            LocatorSegment::FileByteRange {
                start: 1000,
                end: 1050,
            },
            LocatorSegment::Utf8Span { start: 0, end: 5 },
        ],
    );
    let oob_csv_item = MaskItem::new(oob_csv_loc, "ml.person.name", *key.key_id(), hmac)
        .with_finding_flags(FindingFlags::EXTERNAL_ANALYZER);
    let dispatcher = ads_extract_reveal::default_mask_dispatcher();
    assert_eq!(
        dispatcher.mask_single(
            &csv_path,
            &oob_csv_item,
            &catalog,
            &key,
            &MaskOptions::default()
        ),
        MaskOutcome::AbortedUnverifiable
    );

    // 2. JSONL resolver OOB + EXTERNAL_ANALYZER -> SpanVerifyStatus::Unverifiable (not NotAMatch)
    let jsonl_path = dir.path().join("oob.jsonl");
    fs::write(&jsonl_path, "{\"name\":\"Ivan Petrov\"}\n").unwrap();
    let oob_jsonl_loc = Locator::new(
        format!("file://{}", jsonl_path.display()),
        vec![
            LocatorSegment::FileByteRange {
                start: 500,
                end: 550,
            },
            LocatorSegment::JsonPath {
                path: String::from("$.name"),
            },
            LocatorSegment::Utf8Span { start: 0, end: 11 },
        ],
    );
    let mut oob_jsonl_req = ResolveLocatorRequest::new(
        &jsonl_path,
        &oob_jsonl_loc,
        "ml.person.name",
        *key.key_id(),
        hmac,
    );
    oob_jsonl_req.finding_flags = FindingFlags::EXTERNAL_ANALYZER;
    let resolver = FormatLocatorResolver::new();
    match resolver.resolve(&oob_jsonl_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Unverifiable);
        }
        other => panic!("expected Unverifiable for JSONL OOB EXTERNAL_ANALYZER, got {other:?}"),
    }
}

#[test]
fn source_byte_reader_lru_cache_short_reads_bounds_and_concurrent_reads() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    use ads_extract_reveal::SourceByteReader;
    use ads_reveal::{SourceLocatorProvider, SourceProviderError, SourceSlice};

    struct ShortReadProvider {
        uri: String,
        data: Vec<u8>,
        max_chunk: usize,
        calls: AtomicUsize,
    }

    impl SourceLocatorProvider for ShortReadProvider {
        fn provider_name(&self) -> &'static str {
            "short-read-test"
        }

        fn supports(&self, uri: &str, _locator: &Locator) -> bool {
            uri == self.uri
        }

        fn read_locator_slice(
            &self,
            _uri: &str,
            _locator: &Locator,
            _context_bytes: usize,
        ) -> Result<SourceSlice, SourceProviderError> {
            Err(SourceProviderError::UnsupportedLocator)
        }

        fn read_at(
            &self,
            uri: &str,
            offset: u64,
            len: usize,
        ) -> Result<Option<Vec<u8>>, SourceProviderError> {
            if uri != self.uri {
                return Ok(None);
            }
            self.calls.fetch_add(1, Ordering::SeqCst);
            let Ok(start) = usize::try_from(offset) else {
                return Ok(Some(Vec::new()));
            };
            if start >= self.data.len() || len == 0 {
                return Ok(Some(Vec::new()));
            }
            let take = (self.data.len() - start).min(len).min(self.max_chunk);
            Ok(Some(self.data[start..start + take].to_vec()))
        }

        fn content_len(&self, uri: &str) -> Result<Option<u64>, SourceProviderError> {
            if uri == self.uri {
                Ok(Some(self.data.len() as u64))
            } else {
                Ok(None)
            }
        }
    }

    let total_len = 200 * 1024usize; // > 3 blocks of 64 KiB
    let data: Vec<u8> = (0..total_len).map(|i| (i % 251) as u8).collect();
    let provider = Arc::new(ShortReadProvider {
        uri: String::from("s3://bucket/blob.bin"),
        data: data.clone(),
        max_chunk: 11_000, // forces multiple short reads per 64 KiB block
        calls: AtomicUsize::new(0),
    });

    let reader = Arc::new(SourceByteReader::new(
        Arc::clone(&provider) as Arc<dyn SourceLocatorProvider>,
        String::from("s3://bucket/blob.bin"),
        data.len() as u64,
    ));
    assert_eq!(reader.len(), data.len() as u64);

    // First read populates block 0 via short reads
    let mut buf = vec![0u8; 4096];
    let n = reader.read_at(123, &mut buf).unwrap();
    assert_eq!(n, 4096);
    assert_eq!(&buf[..], &data[123..123 + 4096]);
    let calls_after_first = provider.calls.load(Ordering::SeqCst);
    assert!(
        calls_after_first >= 6,
        "64 KiB block with 11_000 max_chunk requires >= 6 short reads"
    );

    // Second read in block 0 hits LRU cache (zero extra provider calls)
    let mut buf2 = vec![0u8; 1024];
    assert_eq!(reader.read_at(40_000, &mut buf2).unwrap(), 1024);
    assert_eq!(&buf2[..], &data[40_000..41_024]);
    assert_eq!(provider.calls.load(Ordering::SeqCst), calls_after_first);

    // Cross-block read spanning block 0 and block 1
    let mut cross = vec![0u8; 8192];
    reader.read_exact_at(65_536 - 4096, &mut cross).unwrap();
    assert_eq!(&cross[..], &data[65_536 - 4096..65_536 + 4096]);

    // EOF / out-of-bounds
    let mut tail = vec![0u8; 64];
    let tail_n = reader.read_at(data.len() as u64 - 10, &mut tail).unwrap();
    assert_eq!(tail_n, 10);
    assert_eq!(&tail[..10], &data[data.len() - 10..]);
    assert_eq!(reader.read_at(data.len() as u64, &mut tail).unwrap(), 0);
    assert_eq!(
        reader.read_at(data.len() as u64 + 100, &mut tail).unwrap(),
        0
    );

    // Concurrent &self reads across threads
    let mut handles = Vec::new();
    for t in 0..4usize {
        let r = Arc::clone(&reader);
        let expected = data.clone();
        handles.push(thread::spawn(move || {
            for step in 0..8usize {
                let off = ((t * 17 + step * 31) * 512) % (expected.len() - 2048);
                let mut local = vec![0u8; 2048];
                r.read_exact_at(off as u64, &mut local).unwrap();
                assert_eq!(&local[..], &expected[off..off + 2048]);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn format_locator_resolver_remote_random_access_sequential_staging_and_fallback() {
    use std::io::Cursor;

    use ads_reveal::{
        ResolveLocatorRequest, RevealContextService, SourceLocatorProvider, SourceProviderError,
        SourceSlice,
    };

    struct RemoteBytesProvider {
        uri: String,
        bytes: Vec<u8>,
        allow_random_access: bool,
        allow_sequential: bool,
    }

    impl SourceLocatorProvider for RemoteBytesProvider {
        fn provider_name(&self) -> &'static str {
            "remote-bytes-test"
        }

        fn supports(&self, uri: &str, _locator: &Locator) -> bool {
            uri == self.uri
        }

        fn read_locator_slice(
            &self,
            uri: &str,
            locator: &Locator,
            context_bytes: usize,
        ) -> Result<SourceSlice, SourceProviderError> {
            if uri != self.uri {
                return Err(SourceProviderError::UnsupportedLocator);
            }
            let Some((start, end)) = ads_reveal::extract_flat_file_range(locator) else {
                return Err(SourceProviderError::UnsupportedLocator);
            };
            let s = usize::try_from(start.saturating_sub(context_bytes as u64)).unwrap_or(0);
            let e = usize::try_from(end.saturating_add(context_bytes as u64))
                .unwrap_or(self.bytes.len())
                .min(self.bytes.len());
            Ok(SourceSlice::from_bytes(self.bytes[s..e].to_vec())
                .with_base_offset(s as u64)
                .with_total_len(self.bytes.len() as u64))
        }

        fn read_at(
            &self,
            uri: &str,
            offset: u64,
            len: usize,
        ) -> Result<Option<Vec<u8>>, SourceProviderError> {
            if !self.allow_random_access || uri != self.uri {
                return Ok(None);
            }
            let Ok(start) = usize::try_from(offset) else {
                return Ok(Some(Vec::new()));
            };
            if start >= self.bytes.len() {
                return Ok(Some(Vec::new()));
            }
            let end = start.saturating_add(len).min(self.bytes.len());
            Ok(Some(self.bytes[start..end].to_vec()))
        }

        fn content_len(&self, uri: &str) -> Result<Option<u64>, SourceProviderError> {
            if !self.allow_random_access || uri != self.uri {
                return Ok(None);
            }
            Ok(Some(self.bytes.len() as u64))
        }

        fn open_sequential(
            &self,
            uri: &str,
        ) -> Result<Option<Box<dyn std::io::Read + Send>>, SourceProviderError> {
            if !self.allow_sequential || uri != self.uri {
                return Ok(None);
            }
            Ok(Some(Box::new(Cursor::new(self.bytes.clone()))))
        }
    }

    let plan = build_test_plan();
    let catalog = ads_reveal::DetectionPlanCatalog::new(Arc::clone(&plan));
    let key = LedgerMasterKey::from_bytes([0x71u8; 32]);
    let resolver = FormatLocatorResolver::new();

    // 1. supports_remote accepts remote [FileByteRange] without local file, while local supports() does not claim .txt
    let txt_loc = Locator::file_byte_range("s3://bucket/note.txt", 0, 10);
    assert!(resolver.supports_remote("s3://bucket/note.txt", Path::new("note.txt"), &txt_loc));
    assert!(!resolver.supports(Path::new("/nonexistent/note.txt"), &txt_loc));

    // 2. Remote CSV resolved via SourceByteReader (no local file on disk!)
    let csv_bytes = b"id,email,note\n1,alice@example.com,ok\n".to_vec();
    let csv_uri = "s3://bucket/exports/users.csv?versionId=42#top";
    let csv_findings = scan_bytes_to_findings(&plan, &key, "users.csv", &csv_bytes);
    let csv_email = csv_findings
        .iter()
        .find(|f| f.detector_key == "global.contact.email")
        .expect("csv email finding");
    let mut remote_csv_loc = csv_email.locator.clone();
    remote_csv_loc.source_uri = String::from(csv_uri);

    let csv_provider: Arc<dyn SourceLocatorProvider> = Arc::new(RemoteBytesProvider {
        uri: String::from(csv_uri),
        bytes: csv_bytes.clone(),
        allow_random_access: true,
        allow_sequential: false,
    });
    let mut csv_req = ResolveLocatorRequest::new(
        Path::new(""),
        &remote_csv_loc,
        "global.contact.email",
        *key.key_id(),
        csv_email.value_hmac,
    );
    csv_req.source_uri = Some(csv_uri);
    csv_req.source_provider = Some(Arc::clone(&csv_provider));

    match resolver.resolve(&csv_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), "alice@example.com");
            assert_eq!(span.metadata.format.as_deref(), Some("csv"));
        }
        other => panic!("expected remote CSV Resolved via SourceByteReader, got {other:?}"),
    }

    // Also verify end-to-end via RevealContextService with supports_remote
    let service = RevealContextService::new(Arc::clone(&plan))
        .with_resolver(Box::new(FormatLocatorResolver::new()));
    let mut ctx_req = ads_reveal::RevealContextRequest::new(
        Path::new(""),
        &remote_csv_loc,
        "global.contact.email",
        *key.key_id(),
        csv_email.value_hmac,
    );
    ctx_req.source_uri = Some(csv_uri);
    ctx_req.mode = ads_reveal::ContextDisplayMode::Raw;
    match service.reveal_context_with_provider(&ctx_req, &key, Some(Arc::clone(&csv_provider))) {
        ads_reveal::RevealContextOutcome::Revealed {
            matched_value,
            status,
            metadata,
            ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert_eq!(
                matched_value.as_deref().map(String::as_str),
                Some("alice@example.com")
            );
            assert_eq!(metadata.format.as_deref(), Some("csv"));
        }
        other => panic!("expected remote CSV Revealed via RevealContextService, got {other:?}"),
    }

    // 3. Remote disguised RTF (no .rtf extension!) resolved via SourceByteReader magic probe
    let rtf_bytes = br"{\rtf1\ansi Contact alice@example.com now}".to_vec();
    let rtf_uri = "https://files.example.com/download/blob_without_ext?token=1";
    let rtf_findings = scan_bytes_to_findings(&plan, &key, "blob_without_ext", &rtf_bytes);
    let rtf_email = rtf_findings
        .iter()
        .find(|f| f.detector_key == "global.contact.email")
        .expect("rtf email finding");
    let mut remote_rtf_loc = rtf_email.locator.clone();
    remote_rtf_loc.source_uri = String::from(rtf_uri);
    let rtf_provider: Arc<dyn SourceLocatorProvider> = Arc::new(RemoteBytesProvider {
        uri: String::from(rtf_uri),
        bytes: rtf_bytes,
        allow_random_access: true,
        allow_sequential: false,
    });
    let mut rtf_req = ResolveLocatorRequest::new(
        Path::new(""),
        &remote_rtf_loc,
        "global.contact.email",
        *key.key_id(),
        rtf_email.value_hmac,
    );
    rtf_req.source_uri = Some(rtf_uri);
    rtf_req.source_provider = Some(rtf_provider);
    match resolver.resolve(&rtf_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), "alice@example.com");
            assert_eq!(span.metadata.format.as_deref(), Some("rtf"));
        }
        other => panic!("expected remote disguised RTF Resolved, got {other:?}"),
    }

    // 4. Sequential temp staging when read_at/content_len unavailable, plus limit rejection
    let seq_provider: Arc<dyn SourceLocatorProvider> = Arc::new(RemoteBytesProvider {
        uri: String::from(csv_uri),
        bytes: csv_bytes.clone(),
        allow_random_access: false,
        allow_sequential: true,
    });
    let mut seq_req = csv_req.clone();
    seq_req.source_provider = Some(Arc::clone(&seq_provider));
    match resolver.resolve(&seq_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), "alice@example.com");
            assert_eq!(span.metadata.format.as_deref(), Some("csv"));
        }
        other => panic!("expected sequential staged CSV Resolved, got {other:?}"),
    }

    let tight_resolver = FormatLocatorResolver::new().with_max_reveal_stage_bytes(10);
    match tight_resolver.resolve(&seq_req, &catalog, &key) {
        ResolveOutcome::IoError(msg) => {
            assert!(
                msg.contains("limit") || msg.contains("exceeded"),
                "expected stage limit error message, got: {msg}"
            );
        }
        other => panic!("expected IoError when exceeding max_reveal_stage_bytes, got {other:?}"),
    }

    // 5. Non-format non-file:// URI (.txt without RTF magic) falls back to resolve_with_source_provider
    let txt_bytes = b"hello alice@example.com world".to_vec();
    let txt_uri = "s3://bucket/readme.txt";
    let start = 6u64;
    let end = start + "alice@example.com".len() as u64;
    let txt_email_loc = Locator::file_byte_range(txt_uri, start, end);
    let txt_hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        b"alice@example.com",
    );
    let txt_provider: Arc<dyn SourceLocatorProvider> = Arc::new(RemoteBytesProvider {
        uri: String::from(txt_uri),
        bytes: txt_bytes,
        allow_random_access: true,
        allow_sequential: false,
    });
    let mut txt_req = ResolveLocatorRequest::new(
        Path::new(""),
        &txt_email_loc,
        "global.contact.email",
        *key.key_id(),
        txt_hmac,
    );
    txt_req.source_uri = Some(txt_uri);
    txt_req.source_provider = Some(txt_provider);
    match resolver.resolve(&txt_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), "alice@example.com");
            assert_eq!(span.metadata.format, None);
        }
        other => panic!("expected non-format .txt fallback Resolved, got {other:?}"),
    }
}

#[test]
fn default_mask_dispatcher_can_handle_rejects_pdf_and_accepts_csv_without_disk_io() {
    use ads_reveal::{MaskItem, MaskOptions};
    use ads_types::Hmac256;

    let dispatcher = ads_extract_reveal::default_mask_dispatcher();
    let opts = MaskOptions::default();

    let pdf_item = MaskItem::new(
        Locator::file_byte_range("s3://bucket/nonexistent.pdf", 0, 10),
        "global.contact.email",
        [0u8; 32],
        Hmac256([0u8; 32]),
    );
    assert!(!dispatcher.can_handle(
        Path::new("nonexistent.pdf"),
        std::slice::from_ref(&pdf_item),
        &opts
    ));

    let csv_item = MaskItem::new(
        Locator::file_byte_range("s3://bucket/nonexistent.csv", 0, 10),
        "global.contact.email",
        [0u8; 32],
        Hmac256([0u8; 32]),
    );
    assert!(dispatcher.can_handle(
        Path::new("nonexistent.csv"),
        std::slice::from_ref(&csv_item),
        &opts
    ));
}

#[test]
fn source_byte_reader_evicts_lru_blocks_beyond_4_mib_cap() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ads_extract_reveal::SourceByteReader;
    use ads_reveal::{SourceLocatorProvider, SourceProviderError, SourceSlice};

    struct BlockCountingProvider {
        total_len: u64,
        calls: AtomicUsize,
    }

    impl SourceLocatorProvider for BlockCountingProvider {
        fn provider_name(&self) -> &'static str {
            "block-counting"
        }
        fn supports(&self, _uri: &str, _locator: &Locator) -> bool {
            true
        }
        fn read_locator_slice(
            &self,
            _uri: &str,
            _locator: &Locator,
            _context_bytes: usize,
        ) -> Result<SourceSlice, SourceProviderError> {
            Err(SourceProviderError::UnsupportedLocator)
        }
        fn read_at(
            &self,
            _uri: &str,
            offset: u64,
            len: usize,
        ) -> Result<Option<Vec<u8>>, SourceProviderError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let avail = usize::try_from(self.total_len.saturating_sub(offset)).unwrap_or(0);
            let take = avail.min(len);
            let block_tag = ((offset / 65_536) % 251) as u8;
            Ok(Some(vec![block_tag; take]))
        }
        fn content_len(&self, _uri: &str) -> Result<Option<u64>, SourceProviderError> {
            Ok(Some(self.total_len))
        }
    }

    // 66 blocks * 64 KiB > 64-block (4 MiB) LRU cap
    let total_blocks = 66u64;
    let provider = Arc::new(BlockCountingProvider {
        total_len: total_blocks * 65_536,
        calls: AtomicUsize::new(0),
    });
    let reader = SourceByteReader::new(
        Arc::clone(&provider) as Arc<dyn SourceLocatorProvider>,
        String::from("s3://bucket/large.bin"),
        total_blocks * 65_536,
    );

    let mut byte = [0u8; 1];
    for blk in 0..total_blocks {
        reader.read_exact_at(blk * 65_536, &mut byte).unwrap();
        assert_eq!(byte[0], (blk % 251) as u8);
    }
    let calls_after_fill = provider.calls.load(Ordering::SeqCst);
    assert_eq!(calls_after_fill, total_blocks as usize);

    // Most recently used block (65) is still cached -> 0 extra provider calls
    reader.read_exact_at(65 * 65_536 + 100, &mut byte).unwrap();
    assert_eq!(provider.calls.load(Ordering::SeqCst), calls_after_fill);

    // Least recently used block (0) was evicted -> re-reading triggers a provider call
    reader.read_exact_at(0, &mut byte).unwrap();
    assert_eq!(byte[0], 0);
    assert_eq!(provider.calls.load(Ordering::SeqCst), calls_after_fill + 1);
}

#[test]
#[allow(clippy::too_many_lines)]
fn remote_resolver_short_read_rtf_sequential_txt_fallback_and_preflight_order() {
    use std::io::Cursor;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ads_reveal::{
        ResolveLocatorRequest, SourceLocatorProvider, SourceProviderError, SourceSlice,
    };

    struct InstrumentedProvider {
        uri: String,
        bytes: Vec<u8>,
        max_read_at_chunk: usize,
        allow_random_access: bool,
        allow_sequential: bool,
        io_calls: AtomicUsize,
    }

    impl SourceLocatorProvider for InstrumentedProvider {
        fn provider_name(&self) -> &'static str {
            "instrumented-remote"
        }
        fn supports(&self, uri: &str, _locator: &Locator) -> bool {
            uri == self.uri
        }
        fn read_locator_slice(
            &self,
            uri: &str,
            locator: &Locator,
            context_bytes: usize,
        ) -> Result<SourceSlice, SourceProviderError> {
            if uri != self.uri {
                return Err(SourceProviderError::UnsupportedLocator);
            }
            let Some((start, end)) = ads_reveal::extract_flat_file_range(locator) else {
                return Err(SourceProviderError::UnsupportedLocator);
            };
            let s = usize::try_from(start.saturating_sub(context_bytes as u64)).unwrap_or(0);
            let e = usize::try_from(end.saturating_add(context_bytes as u64))
                .unwrap_or(self.bytes.len())
                .min(self.bytes.len());
            Ok(SourceSlice::from_bytes(self.bytes[s..e].to_vec())
                .with_base_offset(s as u64)
                .with_total_len(self.bytes.len() as u64))
        }
        fn read_at(
            &self,
            uri: &str,
            offset: u64,
            len: usize,
        ) -> Result<Option<Vec<u8>>, SourceProviderError> {
            self.io_calls.fetch_add(1, Ordering::SeqCst);
            if !self.allow_random_access || uri != self.uri {
                return Ok(None);
            }
            let Ok(start) = usize::try_from(offset) else {
                return Ok(Some(Vec::new()));
            };
            if start >= self.bytes.len() {
                return Ok(Some(Vec::new()));
            }
            let take = (self.bytes.len() - start)
                .min(len)
                .min(self.max_read_at_chunk);
            Ok(Some(self.bytes[start..start + take].to_vec()))
        }
        fn content_len(&self, uri: &str) -> Result<Option<u64>, SourceProviderError> {
            self.io_calls.fetch_add(1, Ordering::SeqCst);
            if !self.allow_random_access || uri != self.uri {
                return Ok(None);
            }
            Ok(Some(self.bytes.len() as u64))
        }
        fn open_sequential(
            &self,
            uri: &str,
        ) -> Result<Option<Box<dyn std::io::Read + Send>>, SourceProviderError> {
            self.io_calls.fetch_add(1, Ordering::SeqCst);
            if !self.allow_sequential || uri != self.uri {
                return Ok(None);
            }
            Ok(Some(Box::new(Cursor::new(self.bytes.clone()))))
        }
    }

    let plan = build_test_plan();
    let catalog = ads_reveal::DetectionPlanCatalog::new(Arc::clone(&plan));
    let key = LedgerMasterKey::from_bytes([0x72u8; 32]);

    // F2: short-read provider returning only 3 bytes per read_at still detects RTF magic
    let rtf_bytes = br"{\rtf1\ansi Contact alice@example.com now}".to_vec();
    let rtf_uri = "https://files.example.com/no_ext_short_read";
    let rtf_findings = scan_bytes_to_findings(&plan, &key, "no_ext_short_read", &rtf_bytes);
    let rtf_email = rtf_findings
        .iter()
        .find(|f| f.detector_key == "global.contact.email")
        .expect("rtf email");
    let mut rtf_loc = rtf_email.locator.clone();
    rtf_loc.source_uri = String::from(rtf_uri);
    let short_rtf_prov = Arc::new(InstrumentedProvider {
        uri: String::from(rtf_uri),
        bytes: rtf_bytes.clone(),
        max_read_at_chunk: 3, // shorter than "{\rtf" (5 bytes)!
        allow_random_access: true,
        allow_sequential: false,
        io_calls: AtomicUsize::new(0),
    });
    let mut rtf_req = ResolveLocatorRequest::new(
        Path::new(""),
        &rtf_loc,
        "global.contact.email",
        *key.key_id(),
        rtf_email.value_hmac,
    );
    rtf_req.source_uri = Some(rtf_uri);
    rtf_req.source_provider = Some(Arc::clone(&short_rtf_prov) as Arc<dyn SourceLocatorProvider>);
    match FormatLocatorResolver::new().resolve(&rtf_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), "alice@example.com");
            assert_eq!(span.metadata.format.as_deref(), Some("rtf"));
        }
        other => panic!("expected short-read RTF Resolved, got {other:?}"),
    }

    // F1: sequential-only .txt larger than max_reveal_stage_bytes falls back without staging
    let txt_bytes = b"prefix padding hello alice@example.com trailing padding".to_vec();
    let txt_uri = "https://files.example.com/large_note.txt";
    let start = txt_bytes
        .windows(b"alice@example.com".len())
        .position(|w| w == b"alice@example.com")
        .unwrap() as u64;
    let end = start + b"alice@example.com".len() as u64;
    let txt_loc = Locator::file_byte_range(txt_uri, start, end);
    let txt_hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        b"alice@example.com",
    );
    let seq_txt_prov = Arc::new(InstrumentedProvider {
        uri: String::from(txt_uri),
        bytes: txt_bytes,
        max_read_at_chunk: 64,
        allow_random_access: false,
        allow_sequential: true,
        io_calls: AtomicUsize::new(0),
    });
    let mut txt_req = ResolveLocatorRequest::new(
        Path::new(""),
        &txt_loc,
        "global.contact.email",
        *key.key_id(),
        txt_hmac,
    );
    txt_req.source_uri = Some(txt_uri);
    txt_req.source_provider = Some(Arc::clone(&seq_txt_prov) as Arc<dyn SourceLocatorProvider>);
    // Tight limit (10 bytes) < txt_bytes.len() — must fall back to resolve_with_source_provider, NOT IoError!
    let tight = FormatLocatorResolver::new().with_max_reveal_stage_bytes(10);
    match tight.resolve(&txt_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), "alice@example.com");
        }
        other => panic!("expected sequential .txt > stage limit to fall back, got {other:?}"),
    }

    // F1 (RTF chained prefix): sequential-only disguised RTF probes 64B and chains prefix into stage
    let seq_rtf_prov = Arc::new(InstrumentedProvider {
        uri: String::from(rtf_uri),
        bytes: rtf_bytes,
        max_read_at_chunk: 64,
        allow_random_access: false,
        allow_sequential: true,
        io_calls: AtomicUsize::new(0),
    });
    let mut seq_rtf_req = rtf_req.clone();
    seq_rtf_req.source_provider = Some(Arc::clone(&seq_rtf_prov) as Arc<dyn SourceLocatorProvider>);
    match FormatLocatorResolver::new().resolve(&seq_rtf_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), "alice@example.com");
            assert_eq!(span.metadata.format.as_deref(), Some("rtf"));
        }
        other => panic!("expected sequential chained RTF Resolved, got {other:?}"),
    }

    // F3: preflight fails fast on KeyUnavailable / DetectorNotFound with 0 remote I/O calls
    let preflight_prov = Arc::new(InstrumentedProvider {
        uri: String::from(txt_uri),
        bytes: Vec::new(),
        max_read_at_chunk: 64,
        allow_random_access: true,
        allow_sequential: true,
        io_calls: AtomicUsize::new(0),
    });
    let mut bad_key_req = txt_req.clone();
    bad_key_req.key_id = [0xFF; 32];
    bad_key_req.source_provider =
        Some(Arc::clone(&preflight_prov) as Arc<dyn SourceLocatorProvider>);
    assert_eq!(
        FormatLocatorResolver::new().resolve(&bad_key_req, &catalog, &key),
        ResolveOutcome::KeyUnavailable
    );
    assert_eq!(
        preflight_prov.io_calls.load(Ordering::SeqCst),
        0,
        "preflight must reject KeyUnavailable before any remote I/O"
    );

    let mut bad_det_req = txt_req;
    bad_det_req.detector_key = "nonexistent.detector";
    bad_det_req.source_provider =
        Some(Arc::clone(&preflight_prov) as Arc<dyn SourceLocatorProvider>);
    assert_eq!(
        FormatLocatorResolver::new().resolve(&bad_det_req, &catalog, &key),
        ResolveOutcome::DetectorNotFound
    );
    assert_eq!(
        preflight_prov.io_calls.load(Ordering::SeqCst),
        0,
        "preflight must reject DetectorNotFound before any remote I/O"
    );
}

#[test]
fn remote_non_format_uri_rtf_probe_io_error_falls_back_to_source_provider() {
    use ads_reveal::{
        ResolveLocatorRequest, SourceLocatorProvider, SourceProviderError, SourceSlice,
    };

    #[derive(Clone, Copy)]
    enum ProbeFault {
        ContentLen,
        ReadAt,
        OpenSequential,
        ReadSequentialHead,
    }

    struct FailingHeadReader;
    impl std::io::Read for FailingHeadReader {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other(
                "simulated sequential head read error",
            ))
        }
    }

    struct FailingProbeProvider {
        uri: String,
        bytes: Vec<u8>,
        fault: ProbeFault,
    }

    impl SourceLocatorProvider for FailingProbeProvider {
        fn provider_name(&self) -> &'static str {
            "failing-probe-provider"
        }

        fn supports(&self, uri: &str, _locator: &Locator) -> bool {
            uri == self.uri
        }

        fn read_locator_slice(
            &self,
            uri: &str,
            _locator: &Locator,
            _context_bytes: usize,
        ) -> Result<SourceSlice, SourceProviderError> {
            if uri != self.uri {
                return Err(SourceProviderError::UnsupportedLocator);
            }
            Ok(SourceSlice::from_bytes(self.bytes.clone())
                .with_base_offset(0)
                .with_total_len(self.bytes.len() as u64))
        }

        fn content_len(&self, uri: &str) -> Result<Option<u64>, SourceProviderError> {
            if uri != self.uri {
                return Ok(None);
            }
            match self.fault {
                ProbeFault::ContentLen => Err(SourceProviderError::Io(String::from(
                    "simulated HEAD error",
                ))),
                ProbeFault::ReadAt => Ok(Some(self.bytes.len() as u64)),
                ProbeFault::OpenSequential | ProbeFault::ReadSequentialHead => Ok(None),
            }
        }

        fn read_at(
            &self,
            uri: &str,
            _offset: u64,
            _len: usize,
        ) -> Result<Option<Vec<u8>>, SourceProviderError> {
            if uri != self.uri {
                return Ok(None);
            }
            match self.fault {
                ProbeFault::ReadAt => Err(SourceProviderError::Io(String::from(
                    "simulated range GET error",
                ))),
                _ => Ok(None),
            }
        }

        fn open_sequential(
            &self,
            uri: &str,
        ) -> Result<Option<Box<dyn std::io::Read + Send>>, SourceProviderError> {
            if uri != self.uri {
                return Ok(None);
            }
            match self.fault {
                ProbeFault::OpenSequential => Err(SourceProviderError::Io(String::from(
                    "simulated stream open error",
                ))),
                ProbeFault::ReadSequentialHead => Ok(Some(Box::new(FailingHeadReader))),
                _ => Ok(None),
            }
        }
    }

    let plan = build_test_plan();
    let catalog = ads_reveal::DetectionPlanCatalog::new(Arc::clone(&plan));
    let key = LedgerMasterKey::from_bytes([0x55; 32]);

    let txt_uri = "https://files.example.com/report.txt";
    let txt_bytes = b"hello alice@example.com world".to_vec();
    let start = txt_bytes
        .windows(b"alice@example.com".len())
        .position(|w| w == b"alice@example.com")
        .unwrap() as u64;
    let end = start + b"alice@example.com".len() as u64;
    let loc = Locator::file_byte_range(txt_uri, start, end);
    let hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        b"alice@example.com",
    );

    let resolver = FormatLocatorResolver::new();
    for fault in [
        ProbeFault::ContentLen,
        ProbeFault::ReadAt,
        ProbeFault::OpenSequential,
        ProbeFault::ReadSequentialHead,
    ] {
        let provider: Arc<dyn SourceLocatorProvider> = Arc::new(FailingProbeProvider {
            uri: String::from(txt_uri),
            bytes: txt_bytes.clone(),
            fault,
        });
        let mut req = ResolveLocatorRequest::new(
            Path::new(""),
            &loc,
            "global.contact.email",
            *key.key_id(),
            hmac,
        );
        req.source_uri = Some(txt_uri);
        req.source_provider = Some(provider);

        match resolver.resolve(&req, &catalog, &key) {
            ResolveOutcome::Resolved(span) => {
                assert_eq!(span.status, SpanVerifyStatus::Verified);
                assert_eq!(span.matched_value.as_str(), "alice@example.com");
            }
            other => panic!(
                "expected fallback to resolve_with_source_provider on RTF probe I/O error, got {other:?}"
            ),
        }
    }
}

#[test]
#[allow(clippy::items_after_statements)]
fn pdf_page_delegate_fallthrough_from_none_empty_and_not_a_match_to_verified() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let catalog = ads_reveal::DetectionPlanCatalog::new(Arc::clone(&plan));
    let key = LedgerMasterKey::from_bytes([0x61; 32]);
    let email = "ocr.target@example.com";
    let hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        email.as_bytes(),
    );

    // Scanned/stub PDF where built-in fast PDF resolver escalates.
    let pdf_path = dir.path().join("scanned.pdf");
    fs::write(&pdf_path, b"%PDF-1.7\n%stub-escalate\n").unwrap();

    enum FirstBehavior {
        None,
        Empty,
        WrongText,
    }

    struct StubPdfDelegate {
        name: &'static str,
        calls: AtomicUsize,
        response: Option<String>,
    }

    impl LocatorResolverDelegate for StubPdfDelegate {
        fn delegate_name(&self) -> &str {
            self.name
        }

        fn supports(&self, _file_path: &Path, _locator: &Locator) -> bool {
            true
        }

        fn resolve_document_page_text(
            &self,
            _source: &Arc<dyn RandomAccessSource>,
            _name_hint: Option<&str>,
            _page: u32,
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<String>, ExtractError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.response.clone())
        }
    }

    for behavior in [
        FirstBehavior::None,
        FirstBehavior::Empty,
        FirstBehavior::WrongText,
    ] {
        let first = Arc::new(StubPdfDelegate {
            name: "pdfium",
            calls: AtomicUsize::new(0),
            response: match behavior {
                FirstBehavior::None => None,
                FirstBehavior::Empty => Some(String::from("   \n\t ")),
                FirstBehavior::WrongText => Some(String::from("no matching email here")),
            },
        });
        let second = Arc::new(StubPdfDelegate {
            name: "ocr",
            calls: AtomicUsize::new(0),
            response: Some(format!("OCR text: {email} end")),
        });

        let resolver = FormatLocatorResolver::new()
            .with_delegate(Arc::clone(&first) as Arc<dyn LocatorResolverDelegate>)
            .with_delegate(Arc::clone(&second) as Arc<dyn LocatorResolverDelegate>);
        let loc = Locator::new(
            format!("file://{}", pdf_path.display()),
            vec![LocatorSegment::DocumentPage { page: 1 }],
        );
        let req = ads_reveal::ResolveLocatorRequest::new(
            &pdf_path,
            &loc,
            "global.contact.email",
            *key.key_id(),
            hmac,
        );
        match resolver.resolve(&req, &catalog, &key) {
            ResolveOutcome::Resolved(span) => {
                assert_eq!(span.status, SpanVerifyStatus::Verified);
                assert_eq!(span.matched_value.as_str(), email);
            }
            other => panic!("expected Verified via second (OCR) delegate, got {other:?}"),
        }
        assert_eq!(first.calls.load(Ordering::SeqCst), 1);
        assert_eq!(second.calls.load(Ordering::SeqCst), 1);
    }
}

#[test]
#[allow(clippy::items_after_statements)]
fn pdf_page_delegate_fallthrough_on_non_cancel_error_and_immediate_stop_on_cancel() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let catalog = ads_reveal::DetectionPlanCatalog::new(Arc::clone(&plan));
    let key = LedgerMasterKey::from_bytes([0x62; 32]);
    let email = "recover.ocr@example.com";
    let hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        email.as_bytes(),
    );

    let pdf_path = dir.path().join("err_fallthrough.pdf");
    fs::write(&pdf_path, b"%PDF-1.7\n%stub-escalate\n").unwrap();

    struct ErrorPdfDelegate {
        cancel: bool,
        calls: AtomicUsize,
    }

    impl LocatorResolverDelegate for ErrorPdfDelegate {
        fn delegate_name(&self) -> &'static str {
            "failing-first"
        }

        fn supports(&self, _file_path: &Path, _locator: &Locator) -> bool {
            true
        }

        fn resolve_document_page_text(
            &self,
            _source: &Arc<dyn RandomAccessSource>,
            _name_hint: Option<&str>,
            _page: u32,
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<String>, ExtractError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.cancel {
                Err(ExtractError::Cancelled)
            } else {
                Err(ExtractError::Corrupt(String::from("worker failed")))
            }
        }
    }

    struct OkPdfDelegate {
        text: String,
        calls: AtomicUsize,
    }

    impl LocatorResolverDelegate for OkPdfDelegate {
        fn delegate_name(&self) -> &'static str {
            "ok-second"
        }

        fn supports(&self, _file_path: &Path, _locator: &Locator) -> bool {
            true
        }

        fn resolve_document_page_text(
            &self,
            _source: &Arc<dyn RandomAccessSource>,
            _name_hint: Option<&str>,
            _page: u32,
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<String>, ExtractError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(Some(self.text.clone()))
        }
    }

    let loc = Locator::new(
        format!("file://{}", pdf_path.display()),
        vec![LocatorSegment::DocumentPage { page: 1 }],
    );

    // 1. Non-cancel error falls through to second delegate.
    let err_first = Arc::new(ErrorPdfDelegate {
        cancel: false,
        calls: AtomicUsize::new(0),
    });
    let ok_second = Arc::new(OkPdfDelegate {
        text: format!("found {email}"),
        calls: AtomicUsize::new(0),
    });
    let resolver = FormatLocatorResolver::new()
        .with_delegate(Arc::clone(&err_first) as Arc<dyn LocatorResolverDelegate>)
        .with_delegate(Arc::clone(&ok_second) as Arc<dyn LocatorResolverDelegate>);
    let req = ads_reveal::ResolveLocatorRequest::new(
        &pdf_path,
        &loc,
        "global.contact.email",
        *key.key_id(),
        hmac,
    );
    match resolver.resolve(&req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), email);
        }
        other => panic!("expected Verified after non-cancel error fallthrough, got {other:?}"),
    }
    assert_eq!(err_first.calls.load(Ordering::SeqCst), 1);
    assert_eq!(ok_second.calls.load(Ordering::SeqCst), 1);

    // 2. Cancelled stops immediately without calling second delegate.
    let cancel_first = Arc::new(ErrorPdfDelegate {
        cancel: true,
        calls: AtomicUsize::new(0),
    });
    let uncalled_second = Arc::new(OkPdfDelegate {
        text: format!("found {email}"),
        calls: AtomicUsize::new(0),
    });
    let cancel_resolver = FormatLocatorResolver::new()
        .with_delegate(Arc::clone(&cancel_first) as Arc<dyn LocatorResolverDelegate>)
        .with_delegate(Arc::clone(&uncalled_second) as Arc<dyn LocatorResolverDelegate>);
    let out = cancel_resolver.resolve(&req, &catalog, &key);
    assert!(
        matches!(out, ResolveOutcome::IoError(ref msg) if msg.to_lowercase().contains("cancel")),
        "expected immediate Cancelled IoError, got {out:?}"
    );
    assert_eq!(cancel_first.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        uncalled_second.calls.load(Ordering::SeqCst),
        0,
        "second delegate must NOT be called after ExtractError::Cancelled"
    );

    // 3. v1.2 resolve_locator_text_leaf non-cancel error falls through, while Cancelled stops immediately.
    struct LeafErrorPdfDelegate {
        cancel: bool,
        calls: AtomicUsize,
    }
    impl LocatorResolverDelegate for LeafErrorPdfDelegate {
        fn delegate_name(&self) -> &'static str {
            "leaf-err-first"
        }
        fn supports(&self, _file_path: &Path, _locator: &Locator) -> bool {
            true
        }
        fn resolve_locator_text_leaf(
            &self,
            _source: &mut dyn RandomAccessSource,
            _name_hint: &str,
            _segments: &[LocatorSegment],
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<ads_extract_reveal::ResolvedPluginLeafText>, ExtractError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.cancel {
                Err(ExtractError::Cancelled)
            } else {
                Err(ExtractError::Corrupt(String::from("v1.2 leaf failed")))
            }
        }
    }

    let leaf_err_first = Arc::new(LeafErrorPdfDelegate {
        cancel: false,
        calls: AtomicUsize::new(0),
    });
    let leaf_ok_second = Arc::new(OkPdfDelegate {
        text: format!("found {email}"),
        calls: AtomicUsize::new(0),
    });
    let leaf_err_resolver = FormatLocatorResolver::new()
        .with_delegate(Arc::clone(&leaf_err_first) as Arc<dyn LocatorResolverDelegate>)
        .with_delegate(Arc::clone(&leaf_ok_second) as Arc<dyn LocatorResolverDelegate>);
    match leaf_err_resolver.resolve(&req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), email);
        }
        other => panic!("expected Verified after v1.2 leaf error fallthrough, got {other:?}"),
    }
    assert_eq!(leaf_err_first.calls.load(Ordering::SeqCst), 1);
    assert_eq!(leaf_ok_second.calls.load(Ordering::SeqCst), 1);

    let leaf_cancel_first = Arc::new(LeafErrorPdfDelegate {
        cancel: true,
        calls: AtomicUsize::new(0),
    });
    let leaf_uncalled_second = Arc::new(OkPdfDelegate {
        text: format!("found {email}"),
        calls: AtomicUsize::new(0),
    });
    let leaf_cancel_resolver = FormatLocatorResolver::new()
        .with_delegate(Arc::clone(&leaf_cancel_first) as Arc<dyn LocatorResolverDelegate>)
        .with_delegate(Arc::clone(&leaf_uncalled_second) as Arc<dyn LocatorResolverDelegate>);
    let out = leaf_cancel_resolver.resolve(&req, &catalog, &key);
    assert!(
        matches!(out, ResolveOutcome::IoError(ref msg) if msg.to_lowercase().contains("cancel")),
        "expected immediate Cancelled IoError from v1.2 leaf, got {out:?}"
    );
    assert_eq!(leaf_cancel_first.calls.load(Ordering::SeqCst), 1);
    assert_eq!(leaf_uncalled_second.calls.load(Ordering::SeqCst), 0);
}

#[test]
#[allow(clippy::items_after_statements)]
fn pdf_page_builtin_ok_preserves_primary_when_delegates_do_not_verify() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let catalog = ads_reveal::DetectionPlanCatalog::new(Arc::clone(&plan));
    let key = LedgerMasterKey::from_bytes([0x63; 32]);

    // Real digital PDF whose page 1 has "other@example.com", while we search for "missing@example.com".
    let pdf_bytes = build_minimal_pdf_with_text("Contact other@example.com");
    let pdf_path = dir.path().join("digital.pdf");
    fs::write(&pdf_path, &pdf_bytes).unwrap();

    let missing_hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        b"missing@example.com",
    );

    struct NonVerifyingPdfDelegate;
    impl LocatorResolverDelegate for NonVerifyingPdfDelegate {
        fn delegate_name(&self) -> &'static str {
            "failing-delegate"
        }
        fn supports(&self, _file_path: &Path, _locator: &Locator) -> bool {
            true
        }
        fn resolve_document_page_text(
            &self,
            _source: &Arc<dyn RandomAccessSource>,
            _name_hint: Option<&str>,
            _page: u32,
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<String>, ExtractError> {
            Err(ExtractError::Corrupt(String::from("delegate error")))
        }
    }

    let resolver = FormatLocatorResolver::new().with_delegate(Arc::new(NonVerifyingPdfDelegate));
    let loc = Locator::new(
        format!("file://{}", pdf_path.display()),
        vec![LocatorSegment::DocumentPage { page: 1 }],
    );
    let req = ads_reveal::ResolveLocatorRequest::new(
        &pdf_path,
        &loc,
        "global.contact.email",
        *key.key_id(),
        missing_hmac,
    );
    match resolver.resolve(&req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(
                span.status,
                SpanVerifyStatus::ValueChanged,
                "must preserve primary builtin outcome when no delegate verifies"
            );
        }
        other => panic!("expected primary Resolved(ValueChanged), got {other:?}"),
    }
}

#[test]
#[allow(clippy::items_after_statements)]
fn leaf_delegate_fallthrough_on_not_a_match_and_error_and_cancel_stops_immediately() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let catalog = ads_reveal::DetectionPlanCatalog::new(Arc::clone(&plan));
    let key = LedgerMasterKey::from_bytes([0x64; 32]);
    let email = "leaf.ocr@example.com";
    let hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        email.as_bytes(),
    );

    // Non-PDF raster image -> routes directly to try_resolve_leaf_via_delegates for DocumentPage.
    let img_path = dir.path().join("scan.png");
    fs::write(&img_path, b"\x89PNG\r\n\x1a\nFAKEPNG").unwrap();

    enum LeafBehavior {
        WrongText,
        Error,
        Cancel,
        Match(String),
    }

    struct StubLeafDelegate {
        behavior: LeafBehavior,
        calls: AtomicUsize,
    }

    impl LocatorResolverDelegate for StubLeafDelegate {
        fn delegate_name(&self) -> &'static str {
            "stub-leaf"
        }

        fn supports(&self, _file_path: &Path, _locator: &Locator) -> bool {
            true
        }

        fn resolve_locator_text_leaf(
            &self,
            _source: &mut dyn RandomAccessSource,
            _name_hint: &str,
            _segments: &[LocatorSegment],
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<ads_extract_reveal::ResolvedPluginLeafText>, ExtractError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            match &self.behavior {
                LeafBehavior::WrongText => Ok(Some(ads_extract_reveal::ResolvedPluginLeafText {
                    text: String::from("wrong text"),
                    metadata: ads_reveal::ResolvedContextMeta::default(),
                })),
                LeafBehavior::Error => Err(ExtractError::Corrupt(String::from("leaf error"))),
                LeafBehavior::Cancel => Err(ExtractError::Cancelled),
                LeafBehavior::Match(s) => Ok(Some(ads_extract_reveal::ResolvedPluginLeafText {
                    text: s.clone(),
                    metadata: ads_reveal::ResolvedContextMeta::default(),
                })),
            }
        }
    }

    let loc = Locator::new(
        format!("file://{}", img_path.display()),
        vec![LocatorSegment::DocumentPage { page: 1 }],
    );
    let req = ads_reveal::ResolveLocatorRequest::new(
        &img_path,
        &loc,
        "global.contact.email",
        *key.key_id(),
        hmac,
    );

    // 1. NotAMatch -> falls through to second delegate -> Verified.
    for first_beh in [LeafBehavior::WrongText, LeafBehavior::Error] {
        let d1 = Arc::new(StubLeafDelegate {
            behavior: first_beh,
            calls: AtomicUsize::new(0),
        });
        let d2 = Arc::new(StubLeafDelegate {
            behavior: LeafBehavior::Match(format!("hello {email}")),
            calls: AtomicUsize::new(0),
        });
        let resolver = FormatLocatorResolver::new()
            .with_delegate(Arc::clone(&d1) as Arc<dyn LocatorResolverDelegate>)
            .with_delegate(Arc::clone(&d2) as Arc<dyn LocatorResolverDelegate>);
        match resolver.resolve(&req, &catalog, &key) {
            ResolveOutcome::Resolved(span) => {
                assert_eq!(span.status, SpanVerifyStatus::Verified);
                assert_eq!(span.matched_value.as_str(), email);
            }
            other => panic!("expected Verified via second leaf delegate, got {other:?}"),
        }
        assert_eq!(d1.calls.load(Ordering::SeqCst), 1);
        assert_eq!(d2.calls.load(Ordering::SeqCst), 1);
    }

    // 2. Cancelled stops immediately without calling second delegate.
    let d_cancel = Arc::new(StubLeafDelegate {
        behavior: LeafBehavior::Cancel,
        calls: AtomicUsize::new(0),
    });
    let d_uncalled = Arc::new(StubLeafDelegate {
        behavior: LeafBehavior::Match(format!("hello {email}")),
        calls: AtomicUsize::new(0),
    });
    let resolver = FormatLocatorResolver::new()
        .with_delegate(Arc::clone(&d_cancel) as Arc<dyn LocatorResolverDelegate>)
        .with_delegate(Arc::clone(&d_uncalled) as Arc<dyn LocatorResolverDelegate>);
    let out = resolver.resolve(&req, &catalog, &key);
    assert!(
        matches!(out, ResolveOutcome::IoError(ref msg) if msg.to_lowercase().contains("cancel")),
        "expected immediate Cancelled IoError, got {out:?}"
    );
    assert_eq!(d_cancel.calls.load(Ordering::SeqCst), 1);
    assert_eq!(d_uncalled.calls.load(Ordering::SeqCst), 0);
}

#[test]
#[allow(clippy::items_after_statements)]
fn pdf_embedded_file_prefers_pure_rust_before_delegates_and_falls_through_on_escalation() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let catalog = ads_reveal::DetectionPlanCatalog::new(Arc::clone(&plan));
    let key = LedgerMasterKey::from_bytes([0x65; 32]);
    let email = "embedded.pure@example.com";
    let child_body = format!("Embedded: {email}\n");
    let start = child_body.find(email).unwrap() as u64;
    let end = start + email.len() as u64;
    let hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        email.as_bytes(),
    );

    // Build a valid pure-Rust PDF with /EmbeddedFiles containing "note.txt".
    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.4\n");
    let mut offs = Vec::new();
    let push_obj = |pdf: &mut Vec<u8>, offs: &mut Vec<usize>, id: usize, body: &[u8]| {
        offs.push(pdf.len());
        pdf.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
    };
    push_obj(
        &mut pdf,
        &mut offs,
        1,
        b"<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles << /Names [(note.txt) 4 0 R] >> >> >>",
    );
    push_obj(
        &mut pdf,
        &mut offs,
        2,
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    );
    push_obj(&mut pdf, &mut offs, 3, b"<< /Type /Page /Parent 2 0 R >>");
    push_obj(
        &mut pdf,
        &mut offs,
        4,
        b"<< /Type /Filespec /F (note.txt) /EF << /F 5 0 R >> >>",
    );
    let ef_obj = format!(
        "<< /Type /EmbeddedFile /Length {} >>\nstream\n{}\nendstream",
        child_body.len(),
        child_body
    );
    push_obj(&mut pdf, &mut offs, 5, ef_obj.as_bytes());
    let xref_off = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", offs.len() + 1).as_bytes());
    for off in &offs {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_off}\n%%EOF\n",
            offs.len() + 1
        )
        .as_bytes(),
    );

    let digital_pdf_path = dir.path().join("digital_ef.pdf");
    fs::write(&digital_pdf_path, &pdf).unwrap();

    struct CountingArchiveDelegate {
        calls: AtomicUsize,
        fail: bool,
        child_bytes: Option<Vec<u8>>,
    }

    impl LocatorResolverDelegate for CountingArchiveDelegate {
        fn delegate_name(&self) -> &'static str {
            "counting-archive"
        }

        fn supports(&self, _file_path: &Path, _locator: &Locator) -> bool {
            true
        }

        fn resolve_archive_entry(
            &self,
            _source: &Arc<dyn RandomAccessSource>,
            _name_hint: Option<&str>,
            _entry_path: &str,
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<Arc<dyn RandomAccessSource>>, ExtractError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err(ExtractError::Corrupt(String::from("first delegate failed")));
            }
            Ok(self
                .child_bytes
                .clone()
                .map(|b| Arc::new(b) as Arc<dyn RandomAccessSource>))
        }
    }

    let uncalled = Arc::new(CountingArchiveDelegate {
        calls: AtomicUsize::new(0),
        fail: false,
        child_bytes: Some(child_body.as_bytes().to_vec()),
    });
    let resolver = FormatLocatorResolver::new()
        .with_delegate(Arc::clone(&uncalled) as Arc<dyn LocatorResolverDelegate>);
    let loc = Locator::new(
        format!("file://{}", digital_pdf_path.display()),
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("note.txt"),
            },
            LocatorSegment::FileByteRange { start, end },
        ],
    );
    let req = ads_reveal::ResolveLocatorRequest::new(
        &digital_pdf_path,
        &loc,
        "global.contact.email",
        *key.key_id(),
        hmac,
    );
    match resolver.resolve(&req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), email);
        }
        other => panic!("expected Verified via pure-Rust extract_pdf_embedded_file, got {other:?}"),
    }
    assert_eq!(
        uncalled.calls.load(Ordering::SeqCst),
        0,
        "digital PDF /EmbeddedFiles must NOT invoke any delegate (0 OOP worker spawns)"
    );

    // 2. Stub/escalating PDF falls through to delegates (and from failing delegate 1 to delegate 2).
    let complex_pdf_path = dir.path().join("complex_ef.pdf");
    fs::write(
        &complex_pdf_path,
        b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF",
    )
    .unwrap();
    let d_fail = Arc::new(CountingArchiveDelegate {
        calls: AtomicUsize::new(0),
        fail: true,
        child_bytes: None,
    });
    let d_ok = Arc::new(CountingArchiveDelegate {
        calls: AtomicUsize::new(0),
        fail: false,
        child_bytes: Some(child_body.into_bytes()),
    });
    let fallback_resolver = FormatLocatorResolver::new()
        .with_delegate(Arc::clone(&d_fail) as Arc<dyn LocatorResolverDelegate>)
        .with_delegate(Arc::clone(&d_ok) as Arc<dyn LocatorResolverDelegate>);
    let complex_loc = Locator::new(
        format!("file://{}", complex_pdf_path.display()),
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("note.txt"),
            },
            LocatorSegment::FileByteRange { start, end },
        ],
    );
    let complex_req = ads_reveal::ResolveLocatorRequest::new(
        &complex_pdf_path,
        &complex_loc,
        "global.contact.email",
        *key.key_id(),
        hmac,
    );
    match fallback_resolver.resolve(&complex_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), email);
        }
        other => panic!("expected Verified via delegate fallback on complex PDF, got {other:?}"),
    }
    assert_eq!(d_fail.calls.load(Ordering::SeqCst), 1);
    assert_eq!(d_ok.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn tar_store_zip_and_eml_with_embedded_pdf_header_not_hijacked_by_pdf_branch() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let catalog = ads_reveal::DetectionPlanCatalog::new(Arc::clone(&plan));
    let key = LedgerMasterKey::from_bytes([0x66; 32]);
    let email = "inside.container@example.com";
    let hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        email.as_bytes(),
    );

    let inner_pdf = build_minimal_pdf_with_text(&format!("Secret {email}"));

    // 1. STORE ZIP containing inner.pdf (%PDF- appears within first 1024 bytes of the ZIP).
    let zip_bytes = build_zip(&[("inner.pdf", &inner_pdf, 0)]);
    assert!(
        zip_bytes[..zip_bytes.len().min(1024)]
            .windows(5)
            .any(|w| w == b"%PDF-"),
        "STORE ZIP must contain %PDF- within first 1024 bytes"
    );
    let zip_path = dir.path().join("store_pdf.zip");
    fs::write(&zip_path, &zip_bytes).unwrap();
    let zip_loc = Locator::new(
        format!("file://{}", zip_path.display()),
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("inner.pdf"),
            },
            LocatorSegment::DocumentPage { page: 1 },
        ],
    );
    let zip_req = ads_reveal::ResolveLocatorRequest::new(
        &zip_path,
        &zip_loc,
        "global.contact.email",
        *key.key_id(),
        hmac,
    );
    let resolver = FormatLocatorResolver::new();
    match resolver.resolve(&zip_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), email);
        }
        other => panic!("STORE ZIP with embedded %PDF- must resolve via ZIP, got {other:?}"),
    }

    // 2. TAR containing inner.pdf (%PDF- appears at offset 512, within first 1024 bytes).
    let mut tar_builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(inner_pdf.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    tar_builder
        .append_data(&mut header, "inner.pdf", std::io::Cursor::new(&inner_pdf))
        .unwrap();
    let tar_bytes = tar_builder.into_inner().unwrap();
    assert!(
        tar_bytes[..tar_bytes.len().min(1024)]
            .windows(5)
            .any(|w| w == b"%PDF-"),
        "TAR must contain %PDF- within first 1024 bytes"
    );
    let tar_path = dir.path().join("archive_pdf.tar");
    fs::write(&tar_path, &tar_bytes).unwrap();
    let tar_loc = Locator::new(
        format!("file://{}", tar_path.display()),
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("inner.pdf"),
            },
            LocatorSegment::DocumentPage { page: 1 },
        ],
    );
    let tar_req = ads_reveal::ResolveLocatorRequest::new(
        &tar_path,
        &tar_loc,
        "global.contact.email",
        *key.key_id(),
        hmac,
    );
    match resolver.resolve(&tar_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), email);
        }
        other => panic!("TAR with embedded %PDF- must resolve via TAR, got {other:?}"),
    }

    // 3. EML containing an unencoded/7bit attachment with %PDF- within first 1024 bytes.
    let mut eml = Vec::new();
    eml.extend_from_slice(
        b"From: sender@example.com\r\nTo: rcpt@example.com\r\nSubject: PDF\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"bnd\"\r\n\r\n--bnd\r\nContent-Type: application/pdf; name=\"inner.pdf\"\r\nContent-Disposition: attachment; filename=\"inner.pdf\"\r\n\r\n",
    );
    eml.extend_from_slice(&inner_pdf);
    eml.extend_from_slice(b"\r\n--bnd--\r\n");
    assert!(
        eml[..eml.len().min(1024)].windows(5).any(|w| w == b"%PDF-"),
        "EML must contain %PDF- within first 1024 bytes"
    );
    let eml_path = dir.path().join("msg_pdf.eml");
    fs::write(&eml_path, &eml).unwrap();
    let eml_findings = scan_bytes_to_findings(&plan, &key, "msg_pdf.eml", &eml);
    let eml_finding = eml_findings
        .iter()
        .find(|f| f.matched_text == email)
        .expect("email inside EML PDF attachment must be scanned");
    let eml_req = ads_reveal::ResolveLocatorRequest::new(
        &eml_path,
        &eml_finding.locator,
        "global.contact.email",
        *key.key_id(),
        hmac,
    );
    match resolver.resolve(&eml_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), email);
        }
        other => panic!("EML with embedded %PDF- must resolve via EML, got {other:?}"),
    }
}

#[test]
#[allow(clippy::items_after_statements)]
fn source_has_pdf_magic_rejects_text_containers_and_raster_and_accepts_offset_binary_pdf() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let catalog = ads_reveal::DetectionPlanCatalog::new(Arc::clone(&plan));
    let key = LedgerMasterKey::from_bytes([0x67; 32]);
    let email = "offset.pdf@example.com";
    let hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        email.as_bytes(),
    );

    // 1. Offset binary header + valid PDF (%PDF- after binary junk): must be accepted as PDF
    //    and route to resolve_pdf_page_from_source (invoking resolve_document_page_text).
    let mut offset_pdf = vec![0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
    offset_pdf.extend_from_slice(b"%PDF-1.7\n%stub-offset-pdf\n");
    let offset_pdf_path = dir.path().join("offset.bin");
    fs::write(&offset_pdf_path, &offset_pdf).unwrap();

    // 2. Plain text containing "%PDF-1.4" at offset > 0: must NOT be treated as PDF!
    let text_with_pdf = b"This is a plain text log mentioning %PDF-1.4 header\n";
    let text_path = dir.path().join("log.txt");
    fs::write(&text_path, text_with_pdf).unwrap();

    // 3. PNG raster and ZIP container containing "%PDF-1.4" at offset > 0: must NOT be treated as PDF!
    let png_with_pdf = b"\x89PNG\r\n\x1a\nchunk%PDF-1.4\n";
    let png_path = dir.path().join("img.png");
    fs::write(&png_path, png_with_pdf).unwrap();

    let zip_with_pdf = b"PK\x03\x04\x14\x00\x00\x00\x00\x00%PDF-1.4\n";
    let zip_path = dir.path().join("archive.bin");
    fs::write(&zip_path, zip_with_pdf).unwrap();

    struct ProbeRouteDelegate {
        pdf_page_calls: AtomicUsize,
        leaf_calls: AtomicUsize,
        email: String,
    }

    impl LocatorResolverDelegate for ProbeRouteDelegate {
        fn delegate_name(&self) -> &'static str {
            "route-probe"
        }
        fn supports(&self, _file_path: &Path, _locator: &Locator) -> bool {
            true
        }
        fn resolve_document_page_text(
            &self,
            _source: &Arc<dyn RandomAccessSource>,
            _name_hint: Option<&str>,
            _page: u32,
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<String>, ExtractError> {
            self.pdf_page_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Some(format!("pdf-route {}", self.email)))
        }
        fn resolve_locator_text_leaf(
            &self,
            _source: &mut dyn RandomAccessSource,
            _name_hint: &str,
            _segments: &[LocatorSegment],
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<ads_extract_reveal::ResolvedPluginLeafText>, ExtractError> {
            self.leaf_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Some(ads_extract_reveal::ResolvedPluginLeafText {
                text: format!("leaf-route {}", self.email),
                metadata: ads_reveal::ResolvedContextMeta::default(),
            }))
        }
    }

    // Offset binary PDF -> routes to resolve_pdf_page_from_source (pdf_page_calls == 1).
    let d_offset = Arc::new(ProbeRouteDelegate {
        pdf_page_calls: AtomicUsize::new(0),
        leaf_calls: AtomicUsize::new(0),
        email: email.to_owned(),
    });
    let resolver_offset = FormatLocatorResolver::new()
        .with_delegate(Arc::clone(&d_offset) as Arc<dyn LocatorResolverDelegate>);
    let loc_offset = Locator::new(
        format!("file://{}", offset_pdf_path.display()),
        vec![LocatorSegment::DocumentPage { page: 1 }],
    );
    let req_offset = ads_reveal::ResolveLocatorRequest::new(
        &offset_pdf_path,
        &loc_offset,
        "global.contact.email",
        *key.key_id(),
        hmac,
    );
    match resolver_offset.resolve(&req_offset, &catalog, &key) {
        ResolveOutcome::Resolved(span) => assert_eq!(span.status, SpanVerifyStatus::Verified),
        other => panic!("expected Verified for offset binary PDF, got {other:?}"),
    }
    assert_eq!(d_offset.pdf_page_calls.load(Ordering::SeqCst), 1);

    // Plain text, PNG, & ZIP container with "%PDF-1.4" -> must NOT route to resolve_pdf_page_from_source
    // (pdf_page_calls == 0, leaf_calls == 1).
    for path in [&text_path, &png_path, &zip_path] {
        let d = Arc::new(ProbeRouteDelegate {
            pdf_page_calls: AtomicUsize::new(0),
            leaf_calls: AtomicUsize::new(0),
            email: email.to_owned(),
        });
        let resolver = FormatLocatorResolver::new()
            .with_delegate(Arc::clone(&d) as Arc<dyn LocatorResolverDelegate>);
        let loc = Locator::new(
            format!("file://{}", path.display()),
            vec![LocatorSegment::DocumentPage { page: 1 }],
        );
        let req = ads_reveal::ResolveLocatorRequest::new(
            path,
            &loc,
            "global.contact.email",
            *key.key_id(),
            hmac,
        );
        match resolver.resolve(&req, &catalog, &key) {
            ResolveOutcome::Resolved(span) => assert_eq!(span.status, SpanVerifyStatus::Verified),
            other => panic!("expected Verified via leaf delegate, got {other:?}"),
        }
        assert_eq!(
            d.pdf_page_calls.load(Ordering::SeqCst),
            0,
            "file {} must NOT be treated as PDF",
            path.display()
        );
        assert_eq!(d.leaf_calls.load(Ordering::SeqCst), 1);
    }
}

#[test]
#[allow(clippy::items_after_statements)]
fn pdf_page_empty_first_delegate_and_failing_second_delegate_returns_io_error() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let catalog = ads_reveal::DetectionPlanCatalog::new(Arc::clone(&plan));
    let key = LedgerMasterKey::from_bytes([0x68; 32]);
    let email = "ocr.crash@example.com";
    let hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        email.as_bytes(),
    );

    let pdf_path = dir.path().join("scanned_crash.pdf");
    fs::write(&pdf_path, b"%PDF-1.7\n%stub-escalate\n").unwrap();

    struct EmptyDelegate;
    impl LocatorResolverDelegate for EmptyDelegate {
        fn delegate_name(&self) -> &'static str {
            "pdfium-empty"
        }
        fn supports(&self, _file_path: &Path, _locator: &Locator) -> bool {
            true
        }
        fn resolve_document_page_text(
            &self,
            _source: &Arc<dyn RandomAccessSource>,
            _name_hint: Option<&str>,
            _page: u32,
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<String>, ExtractError> {
            Ok(Some(String::from("   \n\t ")))
        }
    }

    struct CrashingOcrDelegate;
    impl LocatorResolverDelegate for CrashingOcrDelegate {
        fn delegate_name(&self) -> &'static str {
            "ocr-crash"
        }
        fn supports(&self, _file_path: &Path, _locator: &Locator) -> bool {
            true
        }
        fn resolve_document_page_text(
            &self,
            _source: &Arc<dyn RandomAccessSource>,
            _name_hint: Option<&str>,
            _page: u32,
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<String>, ExtractError> {
            Err(ExtractError::Corrupt(String::from("ocr worker crashed")))
        }
    }

    let resolver = FormatLocatorResolver::new()
        .with_delegate(Arc::new(EmptyDelegate))
        .with_delegate(Arc::new(CrashingOcrDelegate));
    let loc = Locator::new(
        format!("file://{}", pdf_path.display()),
        vec![LocatorSegment::DocumentPage { page: 1 }],
    );
    let req = ads_reveal::ResolveLocatorRequest::new(
        &pdf_path,
        &loc,
        "global.contact.email",
        *key.key_id(),
        hmac,
    );
    let out = resolver.resolve(&req, &catalog, &key);
    assert!(
        matches!(out, ResolveOutcome::IoError(ref msg) if msg.contains("ocr worker crashed")),
        "empty PDFium response + crashing OCR must return IoError, not false NotAMatch; got {out:?}"
    );
}

#[test]
#[allow(clippy::items_after_statements)]
fn delegate_quota_error_aborts_immediately_without_calling_next_delegate() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let catalog = ads_reveal::DetectionPlanCatalog::new(Arc::clone(&plan));
    let key = LedgerMasterKey::from_bytes([0x69; 32]);
    let email = "quota.stop@example.com";
    let hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        email.as_bytes(),
    );

    struct QuotaFailingDelegate {
        calls: AtomicUsize,
    }
    impl LocatorResolverDelegate for QuotaFailingDelegate {
        fn delegate_name(&self) -> &'static str {
            "quota-first"
        }
        fn supports(&self, _file_path: &Path, _locator: &Locator) -> bool {
            true
        }
        fn resolve_document_page_text(
            &self,
            _source: &Arc<dyn RandomAccessSource>,
            _name_hint: Option<&str>,
            _page: u32,
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<String>, ExtractError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(ExtractError::Quota(
                ads_mem::QuotaError::MaxExpandedBytesExceeded {
                    expanded_bytes: 2048,
                    max_expanded_bytes: 1024,
                },
            ))
        }
        fn resolve_locator_text_leaf(
            &self,
            _source: &mut dyn RandomAccessSource,
            _name_hint: &str,
            _segments: &[LocatorSegment],
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<ads_extract_reveal::ResolvedPluginLeafText>, ExtractError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(ExtractError::Quota(
                ads_mem::QuotaError::MaxExpandedBytesExceeded {
                    expanded_bytes: 2048,
                    max_expanded_bytes: 1024,
                },
            ))
        }
        fn resolve_archive_entry(
            &self,
            _source: &Arc<dyn RandomAccessSource>,
            _name_hint: Option<&str>,
            _entry_path: &str,
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<Arc<dyn RandomAccessSource>>, ExtractError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(ExtractError::Quota(
                ads_mem::QuotaError::MaxExpandedBytesExceeded {
                    expanded_bytes: 2048,
                    max_expanded_bytes: 1024,
                },
            ))
        }
    }

    struct ShouldNotRunDelegate {
        calls: AtomicUsize,
        email: String,
    }
    impl LocatorResolverDelegate for ShouldNotRunDelegate {
        fn delegate_name(&self) -> &'static str {
            "must-not-run"
        }
        fn supports(&self, _file_path: &Path, _locator: &Locator) -> bool {
            true
        }
        fn resolve_document_page_text(
            &self,
            _source: &Arc<dyn RandomAccessSource>,
            _name_hint: Option<&str>,
            _page: u32,
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<String>, ExtractError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(Some(format!("bypass {}", self.email)))
        }
        fn resolve_locator_text_leaf(
            &self,
            _source: &mut dyn RandomAccessSource,
            _name_hint: &str,
            _segments: &[LocatorSegment],
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<ads_extract_reveal::ResolvedPluginLeafText>, ExtractError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(Some(ads_extract_reveal::ResolvedPluginLeafText {
                text: format!("bypass {}", self.email),
                metadata: ads_reveal::ResolvedContextMeta::default(),
            }))
        }
        fn resolve_archive_entry(
            &self,
            _source: &Arc<dyn RandomAccessSource>,
            _name_hint: Option<&str>,
            _entry_path: &str,
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<Arc<dyn RandomAccessSource>>, ExtractError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(Some(Arc::new(
                format!("bypass {}", self.email).into_bytes(),
            )))
        }
    }

    let pdf_path = dir.path().join("quota.pdf");
    fs::write(&pdf_path, b"%PDF-1.7\n%stub-escalate\n").unwrap();
    let img_path = dir.path().join("quota.png");
    fs::write(&img_path, b"\x89PNG\r\n\x1a\nFAKEPNG").unwrap();
    let custom_arc_path = dir.path().join("quota.rar");
    fs::write(&custom_arc_path, b"Rar!\x1A\x07\x00FAKE").unwrap();

    let cases = [
        (
            &pdf_path,
            Locator::new(
                format!("file://{}", pdf_path.display()),
                vec![LocatorSegment::DocumentPage { page: 1 }],
            ),
        ),
        (
            &img_path,
            Locator::new(
                format!("file://{}", img_path.display()),
                vec![LocatorSegment::DocumentPage { page: 1 }],
            ),
        ),
        (
            &custom_arc_path,
            Locator::new(
                format!("file://{}", custom_arc_path.display()),
                vec![
                    LocatorSegment::ArchiveEntry {
                        path: String::from("bomb.txt"),
                    },
                    LocatorSegment::FileByteRange { start: 0, end: 10 },
                ],
            ),
        ),
    ];

    for (path, loc) in cases {
        let d1 = Arc::new(QuotaFailingDelegate {
            calls: AtomicUsize::new(0),
        });
        let d2 = Arc::new(ShouldNotRunDelegate {
            calls: AtomicUsize::new(0),
            email: email.to_owned(),
        });
        let resolver = FormatLocatorResolver::new()
            .with_delegate(Arc::clone(&d1) as Arc<dyn LocatorResolverDelegate>)
            .with_delegate(Arc::clone(&d2) as Arc<dyn LocatorResolverDelegate>);
        let req = ads_reveal::ResolveLocatorRequest::new(
            path,
            &loc,
            "global.contact.email",
            *key.key_id(),
            hmac,
        );
        let out = resolver.resolve(&req, &catalog, &key);
        assert!(
            matches!(out, ResolveOutcome::IoError(_)),
            "expected Quota IoError for {}, got {out:?}",
            path.display()
        );
        assert_eq!(d1.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            d2.calls.load(Ordering::SeqCst),
            0,
            "second delegate must NOT run after QuotaError for {}",
            path.display()
        );
    }
}

#[test]
#[allow(clippy::items_after_statements)]
fn offset_pdf_embedded_file_drops_outer_admission_permit() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let catalog = ads_reveal::DetectionPlanCatalog::new(Arc::clone(&plan));
    let key = LedgerMasterKey::from_bytes([0x6A; 32]);
    let email = "offset.ef@example.com";
    let child_body = format!("Embedded: {email}\n");
    let start = child_body.find(email).unwrap() as u64;
    let end = start + email.len() as u64;
    let hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        email.as_bytes(),
    );

    // Offset > 0 binary prefix before %PDF-1.7 (stub that escalates to delegate):
    // must use `.pdf` (or extensionless) so `has_safe_pdf_header_with_hints` returns true and
    // enters the offset-PDF branch; verifies drop(admission_permit) prevents double permit.
    let mut offset_stub_pdf = vec![0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
    offset_stub_pdf.extend_from_slice(b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF");
    let offset_pdf_path = dir.path().join("offset_ef.pdf");
    fs::write(&offset_pdf_path, &offset_stub_pdf).unwrap();

    struct PermitCheckingDelegate {
        calls: AtomicUsize,
        observed_permits: AtomicUsize,
        child_bytes: Option<Vec<u8>>,
    }
    impl LocatorResolverDelegate for PermitCheckingDelegate {
        fn delegate_name(&self) -> &'static str {
            "permit-check"
        }
        fn supports(&self, _file_path: &Path, _locator: &Locator) -> bool {
            true
        }
        fn resolve_archive_entry(
            &self,
            _source: &Arc<dyn RandomAccessSource>,
            _name_hint: Option<&str>,
            _entry_path: &str,
            ctx: &ExtractContext<'_>,
        ) -> Result<Option<Arc<dyn RandomAccessSource>>, ExtractError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.observed_permits
                .store(ctx.governor.admission_stats().active, Ordering::SeqCst);
            Ok(self
                .child_bytes
                .clone()
                .map(|b| Arc::new(b) as Arc<dyn RandomAccessSource>))
        }
    }

    let d_permit = Arc::new(PermitCheckingDelegate {
        calls: AtomicUsize::new(0),
        observed_permits: AtomicUsize::new(0),
        child_bytes: Some(child_body.into_bytes()),
    });
    let resolver = FormatLocatorResolver::new()
        .with_delegate(Arc::clone(&d_permit) as Arc<dyn LocatorResolverDelegate>);
    let loc = Locator::new(
        format!("file://{}", offset_pdf_path.display()),
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("note.txt"),
            },
            LocatorSegment::FileByteRange { start, end },
        ],
    );
    let req = ads_reveal::ResolveLocatorRequest::new(
        &offset_pdf_path,
        &loc,
        "global.contact.email",
        *key.key_id(),
        hmac,
    );
    match resolver.resolve(&req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), email);
        }
        other => panic!("expected Verified for offset PDF embedded file, got {other:?}"),
    }
    assert_eq!(d_permit.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        d_permit.observed_permits.load(Ordering::SeqCst),
        1,
        "outer admission permit must be dropped before entering offset PDF branch (no double permit)"
    );

    // When delegate returns Ok(None), the offset-PDF branch returns the built-in PDF error
    // rather than UnsupportedLocator, proving the offset-PDF branch was actually taken.
    let d_none = Arc::new(PermitCheckingDelegate {
        calls: AtomicUsize::new(0),
        observed_permits: AtomicUsize::new(0),
        child_bytes: None,
    });
    let none_resolver = FormatLocatorResolver::new()
        .with_delegate(Arc::clone(&d_none) as Arc<dyn LocatorResolverDelegate>);
    let none_out = none_resolver.resolve(&req, &catalog, &key);
    assert!(
        matches!(none_out, ResolveOutcome::IoError(ref msg) if msg.contains("PDF error:")),
        "expected built-in PDF error from offset-PDF branch when delegate returns None, got {none_out:?}"
    );
    assert_eq!(d_none.calls.load(Ordering::SeqCst), 1);
    assert_eq!(d_none.observed_permits.load(Ordering::SeqCst), 1);
}

#[test]
#[allow(clippy::items_after_statements)]
fn pdf_page_builtin_quota_error_aborts_without_calling_delegates() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let catalog = ads_reveal::DetectionPlanCatalog::new(Arc::clone(&plan));
    let key = LedgerMasterKey::from_bytes([0x6B; 32]);
    let email = "pdf.page.quota@example.com";
    let hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        email.as_bytes(),
    );

    let inner_pdf = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF";
    let zip_buf = build_zip(&[("inner.pdf", inner_pdf, 0)]);
    let zip_path = dir.path().join("outer_page_quota.zip");
    fs::write(&zip_path, &zip_buf).unwrap();

    struct UncalledPageDelegate {
        calls: AtomicUsize,
    }
    impl LocatorResolverDelegate for UncalledPageDelegate {
        fn delegate_name(&self) -> &'static str {
            "uncalled-on-builtin-quota"
        }
        fn supports(&self, _file_path: &Path, _locator: &Locator) -> bool {
            true
        }
        fn resolve_document_page_text(
            &self,
            _source: &Arc<dyn RandomAccessSource>,
            _name_hint: Option<&str>,
            _page: u32,
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<String>, ExtractError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(Some(String::from("should not run")))
        }
    }

    let delegate = Arc::new(UncalledPageDelegate {
        calls: AtomicUsize::new(0),
    });
    let resolver = FormatLocatorResolver::with_limits(AntiBombLimits {
        max_depth: 0,
        ..AntiBombLimits::default()
    })
    .with_delegate(Arc::clone(&delegate) as Arc<dyn LocatorResolverDelegate>);

    let loc = Locator::new(
        format!("file://{}", zip_path.display()),
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("inner.pdf"),
            },
            LocatorSegment::DocumentPage { page: 1 },
        ],
    );
    let req = ads_reveal::ResolveLocatorRequest::new(
        &zip_path,
        &loc,
        "global.contact.email",
        *key.key_id(),
        hmac,
    );
    let out = resolver.resolve(&req, &catalog, &key);
    assert!(
        matches!(out, ResolveOutcome::IoError(ref msg) if msg.contains("depth")),
        "expected max_depth quota IoError from built-in extract_pdf_page_text, got {out:?}"
    );
    assert_eq!(
        delegate.calls.load(Ordering::SeqCst),
        0,
        "PDF page delegates must NOT run when built-in extract_pdf_page_text returns QuotaError"
    );
}

fn build_pdf_from_raw_objects(objs: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::from(b"%PDF-1.4\n".as_slice());
    let mut offsets = Vec::with_capacity(objs.len());
    for (idx, body) in objs.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", idx + 1).as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_off = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
    for off in offsets {
        out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_off}\n%%EOF\n",
            objs.len() + 1
        )
        .as_bytes(),
    );
    out
}

fn build_hybrid_pdf_digital_p1_scanned_p2(p1_line: &str) -> Vec<u8> {
    let p1_stream = format!("BT /F1 12 Tf 72 720 Td ({p1_line}) Tj ET\n");
    let p2_stream = b"q 100 0 0 100 0 0 cm /Im1 Do Q\n";
    let objs: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>"
            .to_vec(),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
            .to_vec(),
        format!(
            "<< /Length {} >>\nstream\n{}endstream",
            p1_stream.len(),
            p1_stream
        )
        .into_bytes(),
        b"<< /Type /Page /Parent 2 0 R /Resources << /XObject << /Im1 7 0 R >> >> /Contents 8 0 R >>"
            .to_vec(),
        b"<< /Type /XObject /Subtype /Image /Width 10 /Height 10 /ColorSpace /DeviceGray /BitsPerComponent 8 /Length 1 >>\nstream\n\x00\nendstream"
            .to_vec(),
        [
            format!("<< /Length {} >>\nstream\n", p2_stream.len()).as_bytes(),
            p2_stream.as_slice(),
            b"endstream",
        ]
        .concat(),
    ];
    build_pdf_from_raw_objects(&objs)
}

fn build_inline_image_only_pdf() -> Vec<u8> {
    let stream = b"q BI /W 1 /H 1 /CS /G /BPC 8 ID \x00 EI Q\n";
    let objs: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>".to_vec(),
        [
            format!("<< /Length {} >>\nstream\n", stream.len()).as_bytes(),
            stream.as_slice(),
            b"endstream",
        ]
        .concat(),
    ];
    build_pdf_from_raw_objects(&objs)
}

#[test]
#[allow(clippy::items_after_statements)]
fn hybrid_and_inline_image_pdf_scanned_page_escalates_in_reveal_resolver() {
    let dir = tempdir().unwrap();
    let plan = build_test_plan();
    let catalog = ads_reveal::DetectionPlanCatalog::new(Arc::clone(&plan));
    let key = LedgerMasterKey::from_bytes([0x6Au8; 32]);

    let p1_email = "digital.p1@example.com";
    let p1_hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        p1_email.as_bytes(),
    );
    let scanned_email = "scanned.original@example.com";
    let scanned_hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        scanned_email.as_bytes(),
    );

    let hybrid_path = dir.path().join("hybrid_p1_digital_p2_scan.pdf");
    fs::write(
        &hybrid_path,
        build_hybrid_pdf_digital_p1_scanned_p2(&format!("Contact {p1_email} on page 1")),
    )
    .unwrap();

    let inline_path = dir.path().join("inline_image_only.pdf");
    fs::write(&inline_path, build_inline_image_only_pdf()).unwrap();

    struct EmptyPdfiumDelegate {
        calls: AtomicUsize,
        return_none: bool,
    }
    impl LocatorResolverDelegate for EmptyPdfiumDelegate {
        fn delegate_name(&self) -> &'static str {
            "pdfium-empty"
        }
        fn supports(&self, _file_path: &Path, _locator: &Locator) -> bool {
            true
        }
        fn resolve_document_page_text(
            &self,
            _source: &Arc<dyn RandomAccessSource>,
            _name_hint: Option<&str>,
            _page: u32,
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<String>, ExtractError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.return_none {
                Ok(None)
            } else {
                Ok(Some(String::new()))
            }
        }
    }

    struct FailingOcrDelegate {
        calls: AtomicUsize,
    }
    impl LocatorResolverDelegate for FailingOcrDelegate {
        fn delegate_name(&self) -> &'static str {
            "ocr-fail"
        }
        fn supports(&self, _file_path: &Path, _locator: &Locator) -> bool {
            true
        }
        fn resolve_document_page_text(
            &self,
            _source: &Arc<dyn RandomAccessSource>,
            _name_hint: Option<&str>,
            _page: u32,
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<String>, ExtractError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(ExtractError::Corrupt(String::from(
                "ocr backend failed on scanned page",
            )))
        }
    }

    struct ChangedTextOcrDelegate {
        calls: AtomicUsize,
    }
    impl LocatorResolverDelegate for ChangedTextOcrDelegate {
        fn delegate_name(&self) -> &'static str {
            "ocr-changed"
        }
        fn supports(&self, _file_path: &Path, _locator: &Locator) -> bool {
            true
        }
        fn resolve_document_page_text(
            &self,
            _source: &Arc<dyn RandomAccessSource>,
            _name_hint: Option<&str>,
            _page: u32,
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<String>, ExtractError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(Some(String::from(
                "OCR text changed.email@example.com on scanned page",
            )))
        }
    }

    // Test (a), (b), (c) on both hybrid PDF page 2 and inline-image-only PDF page 1
    for (label, path, page, return_none) in [
        ("hybrid page 2", &hybrid_path, 2u32, false),
        ("inline-image-only page 1", &inline_path, 1u32, true),
    ] {
        let loc = Locator::new(
            format!("file://{}", path.display()),
            vec![LocatorSegment::DocumentPage { page }],
        );
        let req = ads_reveal::ResolveLocatorRequest::new(
            path,
            &loc,
            "global.contact.email",
            *key.key_id(),
            scanned_hmac,
        );

        // (a) pdfium returns empty / None, ocr fails -> IoError (NOT false NotAMatch)
        let pdfium_a = Arc::new(EmptyPdfiumDelegate {
            calls: AtomicUsize::new(0),
            return_none,
        });
        let ocr_a = Arc::new(FailingOcrDelegate {
            calls: AtomicUsize::new(0),
        });
        let resolver_a = FormatLocatorResolver::new()
            .with_delegate(Arc::clone(&pdfium_a) as Arc<dyn LocatorResolverDelegate>)
            .with_delegate(Arc::clone(&ocr_a) as Arc<dyn LocatorResolverDelegate>);
        let out_a = resolver_a.resolve(&req, &catalog, &key);
        assert!(
            matches!(out_a, ResolveOutcome::IoError(ref msg) if msg.contains("ocr backend failed")),
            "{label} (a): expected IoError from failing OCR delegate, got {out_a:?}"
        );
        assert_eq!(pdfium_a.calls.load(Ordering::SeqCst), 1);
        assert_eq!(ocr_a.calls.load(Ordering::SeqCst), 1);

        // (b) OCR returns changed text -> Resolved(ValueChanged) (NOT empty NotAMatch)
        let pdfium_b = Arc::new(EmptyPdfiumDelegate {
            calls: AtomicUsize::new(0),
            return_none,
        });
        let ocr_b = Arc::new(ChangedTextOcrDelegate {
            calls: AtomicUsize::new(0),
        });
        let resolver_b = FormatLocatorResolver::new()
            .with_delegate(Arc::clone(&pdfium_b) as Arc<dyn LocatorResolverDelegate>)
            .with_delegate(Arc::clone(&ocr_b) as Arc<dyn LocatorResolverDelegate>);
        let out_b = resolver_b.resolve(&req, &catalog, &key);
        match out_b {
            ResolveOutcome::Resolved(span) => {
                assert_eq!(
                    span.status,
                    SpanVerifyStatus::ValueChanged,
                    "{label} (b): expected ValueChanged, got {:?}",
                    span.status
                );
            }
            other => panic!("{label} (b): expected Resolved(ValueChanged), got {other:?}"),
        }

        // (c) no delegates -> IoError containing "ScannedImageOnly" (NOT false NotAMatch)
        let resolver_c = FormatLocatorResolver::new();
        let out_c = resolver_c.resolve(&req, &catalog, &key);
        assert!(
            matches!(out_c, ResolveOutcome::IoError(ref msg) if msg.contains("ScannedImageOnly")),
            "{label} (c): expected IoError(ScannedImageOnly), got {out_c:?}"
        );
    }

    // (d) Hybrid PDF page 1 (digital text) resolves via pure-Rust builtin.pdf.fast with 0 delegate calls
    let spy_delegate = Arc::new(FailingOcrDelegate {
        calls: AtomicUsize::new(0),
    });
    let resolver_d = FormatLocatorResolver::new()
        .with_delegate(Arc::clone(&spy_delegate) as Arc<dyn LocatorResolverDelegate>);
    let p1_loc = Locator::new(
        format!("file://{}", hybrid_path.display()),
        vec![LocatorSegment::DocumentPage { page: 1 }],
    );
    let p1_req = ads_reveal::ResolveLocatorRequest::new(
        &hybrid_path,
        &p1_loc,
        "global.contact.email",
        *key.key_id(),
        p1_hmac,
    );
    match resolver_d.resolve(&p1_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), p1_email);
        }
        other => panic!("hybrid page 1 (d): expected Verified, got {other:?}"),
    }
    assert_eq!(
        spy_delegate.calls.load(Ordering::SeqCst),
        0,
        "digital page 1 must resolve via builtin.pdf.fast with 0 delegate calls"
    );
}

fn build_xlsx_with_shared_strings(emails: &[String]) -> Vec<u8> {
    use std::fmt::Write as _;

    let mut sst = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>email</t></si>"#,
    );
    for email in emails {
        sst.push_str("<si><t>");
        sst.push_str(email);
        sst.push_str("</t></si>");
    }
    sst.push_str("</sst>");

    let mut sheet = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row>"#,
    );
    for (idx, _) in emails.iter().enumerate() {
        let row = idx + 2;
        let sst_idx = idx + 1;
        let _ = write!(
            sheet,
            r#"<row r="{row}"><c r="A{row}" t="s"><v>{sst_idx}</v></c></row>"#
        );
    }
    sheet.push_str("</sheetData></worksheet>");

    let workbook = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>"#;

    build_zip(&[
        ("xl/workbook.xml", workbook.as_bytes(), 0),
        ("xl/sharedStrings.xml", sst.as_bytes(), 0),
        ("xl/worksheets/sheet1.xml", sheet.as_bytes(), 0),
    ])
}

struct MixedExtensionlessProvider {
    uri: String,
    payload: Vec<u8>,
    seq_opens: AtomicUsize,
}

impl ads_reveal::SourceLocatorProvider for MixedExtensionlessProvider {
    #[allow(clippy::unnecessary_literal_bound)]
    fn provider_name(&self) -> &str {
        "mixed-extensionless"
    }
    fn supports(&self, uri: &str, _locator: &Locator) -> bool {
        uri == self.uri
    }
    fn read_locator_slice(
        &self,
        uri: &str,
        locator: &Locator,
        context_bytes: usize,
    ) -> Result<ads_reveal::SourceSlice, ads_reveal::SourceProviderError> {
        if uri != self.uri {
            return Err(ads_reveal::SourceProviderError::UnsupportedLocator);
        }
        let Some((raw_start, raw_end)) = ads_reveal::extract_flat_file_range(locator) else {
            return Err(ads_reveal::SourceProviderError::UnsupportedLocator);
        };
        let total = self.payload.len() as u64;
        let pad = context_bytes as u64;
        let start = usize::try_from(raw_start.saturating_sub(pad).min(total)).unwrap_or(0);
        let end =
            usize::try_from(raw_end.saturating_add(pad).min(total)).unwrap_or(self.payload.len());
        Ok(
            ads_reveal::SourceSlice::from_bytes(self.payload[start..end].to_vec())
                .with_base_offset(start as u64)
                .with_total_len(total),
        )
    }
    fn open_sequential(
        &self,
        uri: &str,
    ) -> Result<Option<Box<dyn std::io::Read + Send>>, ads_reveal::SourceProviderError> {
        if uri != self.uri {
            return Ok(None);
        }
        self.seq_opens.fetch_add(1, Ordering::SeqCst);
        Ok(Some(Box::new(std::io::Cursor::new(self.payload.clone()))))
    }
}

#[test]
fn resolve_batch_xlsx_20_findings_opens_once_cleans_private_stage_and_has_no_cross_call_cache() {
    use std::cell::Cell;
    use std::io::Read;
    use std::sync::Mutex;

    use ads_reveal::{
        REVEAL_CANCELLED_MESSAGE, ResolveLocatorRequest, SourceLocatorProvider,
        SourceProviderError, SourceSlice,
    };

    // Sequential-only provider counting opens and inspecting 0600 permissions while staging.
    struct SeqCountingProvider {
        uri: String,
        payload: Mutex<Vec<u8>>,
        open_count: AtomicUsize,
        stage_dir: std::path::PathBuf,
        observed_file_mode: Arc<std::sync::atomic::AtomicU32>,
    }

    struct AtomicModeReader {
        inner: std::io::Cursor<Vec<u8>>,
        stage_dir: std::path::PathBuf,
        observed_file_mode: Arc<std::sync::atomic::AtomicU32>,
    }

    impl Read for AtomicModeReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if self.observed_file_mode.load(Ordering::SeqCst) == 0
                    && let Ok(entries) = fs::read_dir(&self.stage_dir)
                {
                    for entry in entries.flatten() {
                        if let Ok(meta) = entry.metadata()
                            && meta.is_file()
                        {
                            self.observed_file_mode
                                .store(meta.permissions().mode() & 0o777, Ordering::SeqCst);
                            break;
                        }
                    }
                }
            }
            self.inner.read(buf)
        }
    }

    impl SourceLocatorProvider for SeqCountingProvider {
        #[allow(clippy::unnecessary_literal_bound)]
        fn provider_name(&self) -> &str {
            "seq-counting-xlsx"
        }
        fn supports(&self, uri: &str, _locator: &Locator) -> bool {
            uri == self.uri
        }
        fn read_locator_slice(
            &self,
            _uri: &str,
            _locator: &Locator,
            _context_bytes: usize,
        ) -> Result<SourceSlice, SourceProviderError> {
            Err(SourceProviderError::UnsupportedLocator)
        }
        fn open_sequential(
            &self,
            uri: &str,
        ) -> Result<Option<Box<dyn Read + Send>>, SourceProviderError> {
            if uri != self.uri {
                return Ok(None);
            }
            self.open_count.fetch_add(1, Ordering::SeqCst);
            let bytes = self.payload.lock().unwrap().clone();
            Ok(Some(Box::new(AtomicModeReader {
                inner: std::io::Cursor::new(bytes),
                stage_dir: self.stage_dir.clone(),
                observed_file_mode: Arc::clone(&self.observed_file_mode),
            })))
        }
    }

    let tmp = tempdir().expect("tempdir");
    let stage_dir = tmp.path().join("data_dir").join("tmp");

    let email_det = cbor_detector(
        "global.contact.email",
        r"[a-zA-Z0-9._%+-]{1,32}@[a-zA-Z0-9.-]{1,32}\.[a-zA-Z]{2,8}",
        &BoundaryRule::new(BoundarySpec::None, BoundarySpec::None),
        Normalizer::AsciiLower,
        &[],
        -1.0,
        1.0,
        None,
        5.0,
        MaskConfig::default(),
    );
    let pack = build_signed_pack(&[email_det]);
    let plan = Arc::new(DetectionPlan::from_pack(pack, &BTreeSet::new()).expect("compile plan"));
    let catalog = ads_reveal::DetectionPlanCatalog::new(Arc::clone(&plan));
    let key = LedgerMasterKey::from_bytes([0x5A; 32]);

    let emails: Vec<String> = (0..20)
        .map(|i| format!("user{i:02}@batch-test.example"))
        .collect();
    let xlsx_v1 = build_xlsx_with_shared_strings(&emails);

    let uri = "s3://bucket/reports/batch20.xlsx";
    let observed_file_mode = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let provider = Arc::new(SeqCountingProvider {
        uri: uri.to_owned(),
        payload: Mutex::new(xlsx_v1),
        open_count: AtomicUsize::new(0),
        stage_dir: stage_dir.clone(),
        observed_file_mode: Arc::clone(&observed_file_mode),
    });

    let locators: Vec<Locator> = (0u32..20)
        .map(|i| {
            Locator::new(
                uri,
                vec![
                    LocatorSegment::ArchiveEntry {
                        path: String::from("xl/worksheets/sheet1.xml"),
                    },
                    LocatorSegment::SpreadsheetCell {
                        sheet: String::from("Sheet1"),
                        row: i + 2,
                        col: 1,
                    },
                ],
            )
        })
        .collect();

    let reqs: Vec<ResolveLocatorRequest<'_>> = (0..20)
        .map(|i| {
            let hmac = key.compute_value_hmac(
                "global.contact.email",
                NORMALIZER_VERSION_V1,
                emails[i].as_bytes(),
            );
            let mut req = ResolveLocatorRequest::new(
                Path::new(""),
                &locators[i],
                "global.contact.email",
                *key.key_id(),
                hmac,
            );
            req.source_uri = Some(uri);
            req.source_provider = Some(Arc::clone(&provider) as Arc<dyn SourceLocatorProvider>);
            req
        })
        .collect();

    let resolver = FormatLocatorResolver::new().with_stage_dir(&stage_dir);

    // 1. Resolve all 20 findings in a single batch: source opened EXACTLY ONCE.
    let outcomes = resolver.resolve_batch(&reqs, &catalog, &key, &|| false);
    assert_eq!(
        provider.open_count.load(Ordering::SeqCst),
        1,
        "resolve_batch must open/stage the remote XLSX strictly once for all 20 findings"
    );
    assert_eq!(outcomes.len(), 20);
    for (i, outcome) in outcomes.iter().enumerate() {
        match outcome {
            ResolveOutcome::Resolved(span) => {
                assert_eq!(span.status, SpanVerifyStatus::Verified, "item {i}");
                assert_eq!(span.matched_value.as_str(), emails[i]);
                assert_eq!(span.metadata.column_name.as_deref(), Some("email"));
                assert_eq!(span.metadata.row, Some((i + 2) as u32));
            }
            other => panic!("item {i}: expected Verified, got {other:?}"),
        }
    }

    // 2. Verify private stage_dir permissions (0700) and staged file permissions (0600) on Unix,
    //    and verify ZERO lingering temp files after resolve_batch returns.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(&stage_dir)
            .expect("stage_dir exists")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "stage_dir must have 0700 permissions");
        assert_eq!(
            observed_file_mode.load(Ordering::SeqCst),
            0o600,
            "staged temp file must have 0600 permissions"
        );
    }
    let remaining: Vec<_> = fs::read_dir(&stage_dir)
        .expect("read stage_dir")
        .filter_map(Result::ok)
        .collect();
    assert!(
        remaining.is_empty(),
        "stage_dir must have 0 lingering temp files after resolve_batch, found {remaining:?}"
    );

    // 3. Cancel mid-batch after 5 items: remaining items are cancelled and 0 temp files linger.
    let checks = Cell::new(0usize);
    let cancelled = resolver.resolve_batch(&reqs, &catalog, &key, &|| {
        let c = checks.get();
        checks.set(c + 1);
        c >= 8
    });
    assert_eq!(cancelled.len(), 20);
    assert!(
        cancelled
            .iter()
            .any(|o| matches!(o, ResolveOutcome::IoError(msg) if msg == REVEAL_CANCELLED_MESSAGE)),
        "mid-batch cancel must abort remaining items"
    );
    let remaining_after_cancel: Vec<_> = fs::read_dir(&stage_dir)
        .expect("read stage_dir")
        .filter_map(Result::ok)
        .collect();
    assert!(
        remaining_after_cancel.is_empty(),
        "stage_dir must have 0 lingering temp files after mid-batch cancel"
    );

    // 4. Zero cross-call cache (0 TOCTOU): mutate cell 0 between two resolve_batch calls
    //    and verify the second call immediately sees ValueChanged.
    let mut emails_v2 = emails.clone();
    emails_v2[0] = String::from("changed00@batch-test.example");
    *provider.payload.lock().unwrap() = build_xlsx_with_shared_strings(&emails_v2);

    let outcomes_v2 = resolver.resolve_batch(&reqs[..2], &catalog, &key, &|| false);
    match &outcomes_v2[0] {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(
                span.status,
                SpanVerifyStatus::ValueChanged,
                "mutated cell must immediately report ValueChanged without cross-call cache"
            );
            assert_ne!(span.matched_value.as_str(), emails[0]);
        }
        other => panic!("expected ValueChanged for mutated cell 0, got {other:?}"),
    }
    match &outcomes_v2[1] {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), emails[1]);
        }
        other => panic!("expected Verified for unchanged cell 1, got {other:?}"),
    }

    // 5. F1 regression: tiny MemoryGovernor container_state forces BatchXlsxSst spill into
    //    private stage_dir, resolves all 20 cells accurately, and leaves 0 temp files behind.
    *provider.payload.lock().unwrap() = build_xlsx_with_shared_strings(&emails);
    let tiny_plan = MemoryPlan {
        profile: MemoryProfile::Balanced,
        host_ram_bytes: 16 * 1024 * 1024,
        cgroup_v2_max_bytes: None,
        effective_ceiling_bytes: 16 * 1024 * 1024,
        total_budget_bytes: 2 * 1024 * 1024,
        pools: PoolCapacities {
            compute_scratch: 256 * 1024,
            chunk_slab_arena: 256 * 1024,
            container_state: 1024, // smaller than INITIAL_BATCH_SST_LEASE_BYTES (64 KiB) -> forces spill
            findings_stream: 256 * 1024,
        },
        io_threads: 1,
        cpu_threads: 1,
        container_admission_slots: 4,
    };
    let tiny_governor = Arc::new(
        MemoryGovernor::from_plan(tiny_plan).with_anti_bomb_limits(AntiBombLimits::default()),
    );
    let spill_resolver = FormatLocatorResolver::new()
        .with_governor(tiny_governor)
        .with_stage_dir(&stage_dir);
    let spill_outcomes = spill_resolver.resolve_batch(&reqs, &catalog, &key, &|| false);
    assert_eq!(spill_outcomes.len(), 20);
    for (i, outcome) in spill_outcomes.iter().enumerate() {
        match outcome {
            ResolveOutcome::Resolved(span) => {
                assert_eq!(span.status, SpanVerifyStatus::Verified, "spilled item {i}");
                assert_eq!(span.matched_value.as_str(), emails[i]);
            }
            other => panic!("spilled item {i}: expected Verified, got {other:?}"),
        }
    }
    let remaining_after_spill: Vec<_> = fs::read_dir(&stage_dir)
        .expect("read stage_dir")
        .filter_map(Result::ok)
        .collect();
    assert!(
        remaining_after_spill.is_empty(),
        "stage_dir must have 0 lingering SST/stage temp files after spill"
    );

    // 6. F8 regression (Unix): symlink stage_dir is rejected before set_permissions / tempfile_in.
    #[cfg(unix)]
    {
        let real_target = tmp.path().join("real_target_dir");
        fs::create_dir_all(&real_target).expect("create target");
        let symlink_stage = tmp.path().join("symlink_tmp");
        std::os::unix::fs::symlink(&real_target, &symlink_stage).expect("create symlink");
        let sym_resolver = FormatLocatorResolver::new().with_stage_dir(&symlink_stage);
        let sym_outcomes = sym_resolver.resolve_batch(&reqs[..1], &catalog, &key, &|| false);
        assert!(
            matches!(
                &sym_outcomes[0],
                ResolveOutcome::IoError(msg) if msg.contains("symlink")
            ),
            "symlink stage_dir must be rejected, got {:?}",
            sym_outcomes[0]
        );
    }

    // 7. F2 regression: mixed [FileByteRange] + [JsonPath] on extensionless remote URI over a
    //    sequential-only provider resolves both items regardless of order.
    let blob_uri = "s3://bucket/extensionless_blob";
    let json_text = r#"{"email":"mixed@ext-free.example"}"#;
    let email_pos = json_text.find("mixed@ext-free.example").unwrap() as u64;
    let email_end = email_pos + "mixed@ext-free.example".len() as u64;
    let mixed_hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        b"mixed@ext-free.example",
    );
    let mixed_provider = Arc::new(MixedExtensionlessProvider {
        uri: blob_uri.to_owned(),
        payload: json_text.as_bytes().to_vec(),
        seq_opens: AtomicUsize::new(0),
    });
    let flat_loc = Locator::new(
        blob_uri,
        vec![LocatorSegment::FileByteRange {
            start: email_pos,
            end: email_end,
        }],
    );
    let json_loc = Locator::new(
        blob_uri,
        vec![LocatorSegment::JsonPath {
            path: String::from("$.email"),
        }],
    );
    let mut flat_req = ResolveLocatorRequest::new(
        Path::new(""),
        &flat_loc,
        "global.contact.email",
        *key.key_id(),
        mixed_hmac,
    );
    flat_req.source_uri = Some(blob_uri);
    flat_req.source_provider = Some(Arc::clone(&mixed_provider) as Arc<dyn SourceLocatorProvider>);
    let mut json_req = ResolveLocatorRequest::new(
        Path::new(""),
        &json_loc,
        "global.contact.email",
        *key.key_id(),
        mixed_hmac,
    );
    json_req.source_uri = Some(blob_uri);
    json_req.source_provider = Some(Arc::clone(&mixed_provider) as Arc<dyn SourceLocatorProvider>);

    let mixed_outcomes = resolver.resolve_batch(&[flat_req, json_req], &catalog, &key, &|| false);
    assert_eq!(mixed_provider.seq_opens.load(Ordering::SeqCst), 1);
    for (idx, out) in mixed_outcomes.iter().enumerate() {
        match out {
            ResolveOutcome::Resolved(span) => {
                assert_eq!(span.status, SpanVerifyStatus::Verified, "mixed item {idx}");
                assert_eq!(span.matched_value.as_str(), "mixed@ext-free.example");
            }
            other => panic!("mixed item {idx}: expected Verified, got {other:?}"),
        }
    }

    // 8. Round 1 audit regression: extensionless remote RTF staging failure in resolve_batch
    //    must return the staging IoError instead of falling back to raw slice (parity with resolve_remote_uri).
    let rtf_uri = "s3://bucket/extensionless_rtf";
    let rtf_payload = format!(
        r"{{\rtf1\ansi\deff0 hello {} world {} }}",
        "x".repeat(256),
        "rtf@ext-free.example"
    );
    let rtf_hmac = key.compute_value_hmac(
        "global.contact.email",
        NORMALIZER_VERSION_V1,
        b"rtf@ext-free.example",
    );
    let rtf_provider = Arc::new(MixedExtensionlessProvider {
        uri: rtf_uri.to_owned(),
        payload: rtf_payload.as_bytes().to_vec(),
        seq_opens: AtomicUsize::new(0),
    });
    let rtf_loc = Locator::new(
        rtf_uri,
        vec![LocatorSegment::FileByteRange { start: 0, end: 16 }],
    );
    let mut rtf_req = ResolveLocatorRequest::new(
        Path::new(""),
        &rtf_loc,
        "global.contact.email",
        *key.key_id(),
        rtf_hmac,
    );
    rtf_req.source_uri = Some(rtf_uri);
    rtf_req.source_provider = Some(Arc::clone(&rtf_provider) as Arc<dyn SourceLocatorProvider>);

    let tiny_stage_resolver = FormatLocatorResolver::new()
        .with_stage_dir(&stage_dir)
        .with_max_reveal_stage_bytes(64);
    let single_rtf = tiny_stage_resolver.resolve(&rtf_req, &catalog, &key);
    let batch_rtf = tiny_stage_resolver.resolve_batch(&[rtf_req], &catalog, &key, &|| false);
    assert!(
        matches!(single_rtf, ResolveOutcome::IoError(_)),
        "single resolve must return staging IoError for oversized extensionless RTF, got {single_rtf:?}"
    );
    assert!(
        matches!(batch_rtf.first(), Some(ResolveOutcome::IoError(_))),
        "batch resolve must return staging IoError (no raw slice fallback), got {:?}",
        batch_rtf.first()
    );
}
