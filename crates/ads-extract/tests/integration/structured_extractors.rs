use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use ads_detect::{
    DetectionPlan, Engine, RecordField, RustEngine, ScratchBudget, scan_record, scan_text,
};
use ads_extract::{
    AttemptEmitter, ExtractContext, ExtractError, ExtractEvent, ExtractInput, ExtractOutcome,
    ExtractRouteOutcome, ExtractSink, ExtractorRegistry, FormatExtractor, HtmlExtractor,
    JsonExtractor, OwnedRecordField, ProbeInfo, ProbeMatch, XmlExtractor, YamlExtractor,
};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_pack::{
    ADSPACK_MAGIC, Pack, PackLoadLimits, RecognizerSpec, ScoringConfig, TrustStore,
    compute_pack_key_id,
};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_types::{LocatorSegment, Normalizer, ReadPlan};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

type CapturedTextChunk = (String, Vec<LocatorSegment>, Option<u64>, Option<String>);

#[derive(Default)]
struct CapturingSink {
    chunks: Vec<CapturedTextChunk>,
    records: Vec<Vec<OwnedRecordField>>,
    progress: Vec<u64>,
}

impl ExtractSink for CapturingSink {
    fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        match event {
            ExtractEvent::TextChunk {
                text,
                locator_segments,
                base_offset,
                encoding,
                ..
            } => {
                self.chunks
                    .push((text.into_owned(), locator_segments, base_offset, encoding));
            }
            ExtractEvent::RecordBatch { fields } => {
                self.records.push(fields);
            }
            ExtractEvent::Progress {
                scanned_bytes_delta,
                ..
            } => {
                self.progress.push(scanned_bytes_delta);
            }
            ExtractEvent::ChildStream { .. } => {}
        }
        Ok(())
    }
}

/// Sink that asserts events arrive incrementally while streaming (before EOF of underlying reader).
struct IncrementalCountSink {
    record_batches: usize,
    text_chunks: usize,
    progress_events: usize,
}

impl IncrementalCountSink {
    fn new() -> Self {
        Self {
            record_batches: 0,
            text_chunks: 0,
            progress_events: 0,
        }
    }
}

impl ExtractSink for IncrementalCountSink {
    fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        match event {
            ExtractEvent::RecordBatch { .. } => self.record_batches += 1,
            ExtractEvent::TextChunk { .. } => self.text_chunks += 1,
            ExtractEvent::Progress { .. } => self.progress_events += 1,
            ExtractEvent::ChildStream { .. } => {}
        }
        Ok(())
    }
}

/// Generated multi-megabyte sequential reader that never materializes the full file in RAM.
struct RepeatingPatternReader {
    header: &'static [u8],
    item_prefix: &'static [u8],
    item_suffix: &'static [u8],
    footer: &'static [u8],
    total_items: usize,
    phase: u8,
    header_pos: usize,
    item_idx: usize,
    item_bytes: Vec<u8>,
    item_pos: usize,
    footer_pos: usize,
    total_bytes_emitted: usize,
}

impl RepeatingPatternReader {
    fn new(
        header: &'static [u8],
        item_prefix: &'static [u8],
        item_suffix: &'static [u8],
        footer: &'static [u8],
        total_items: usize,
    ) -> Self {
        Self {
            header,
            item_prefix,
            item_suffix,
            footer,
            total_items,
            phase: 0,
            header_pos: 0,
            item_idx: 0,
            item_bytes: Vec::new(),
            item_pos: 0,
            footer_pos: 0,
            total_bytes_emitted: 0,
        }
    }

    fn build_current_item(&mut self) {
        self.item_bytes.clear();
        if self.item_idx > 0 && !self.item_prefix.is_empty() {
            self.item_bytes.extend_from_slice(self.item_prefix);
        }
        let body = format!(
            "{{\"email\":\"user{}@example.com\",\"password\":\"S3cr3tPass!{}\"}}",
            self.item_idx, self.item_idx
        );
        self.item_bytes.extend_from_slice(body.as_bytes());
        self.item_bytes.extend_from_slice(self.item_suffix);
        self.item_pos = 0;
    }
}

impl Read for RepeatingPatternReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut written = 0usize;
        while written < buf.len() {
            match self.phase {
                0 => {
                    if self.header_pos < self.header.len() {
                        let avail = &self.header[self.header_pos..];
                        let n = avail.len().min(buf.len() - written);
                        buf[written..written + n].copy_from_slice(&avail[..n]);
                        self.header_pos += n;
                        written += n;
                    } else {
                        self.phase = if self.total_items == 0 { 2 } else { 1 };
                        if self.phase == 1 {
                            self.build_current_item();
                        }
                    }
                }
                1 => {
                    if self.item_pos < self.item_bytes.len() {
                        let avail = &self.item_bytes[self.item_pos..];
                        let n = avail.len().min(buf.len() - written);
                        buf[written..written + n].copy_from_slice(&avail[..n]);
                        self.item_pos += n;
                        written += n;
                    } else {
                        self.item_idx += 1;
                        if self.item_idx < self.total_items {
                            self.build_current_item();
                        } else {
                            self.phase = 2;
                        }
                    }
                }
                2 => {
                    if self.footer_pos < self.footer.len() {
                        let avail = &self.footer[self.footer_pos..];
                        let n = avail.len().min(buf.len() - written);
                        buf[written..written + n].copy_from_slice(&avail[..n]);
                        self.footer_pos += n;
                        written += n;
                    } else {
                        break;
                    }
                }
                _ => break,
            }
        }
        self.total_bytes_emitted += written;
        Ok(written)
    }
}

struct RepeatingXmlOrHtmlReader {
    header: &'static [u8],
    footer: &'static [u8],
    is_xml: bool,
    total_items: usize,
    phase: u8,
    header_pos: usize,
    item_idx: usize,
    item_bytes: Vec<u8>,
    item_pos: usize,
    footer_pos: usize,
    total_bytes_emitted: usize,
}

impl RepeatingXmlOrHtmlReader {
    fn new(header: &'static [u8], footer: &'static [u8], is_xml: bool, total_items: usize) -> Self {
        Self {
            header,
            footer,
            is_xml,
            total_items,
            phase: 0,
            header_pos: 0,
            item_idx: 0,
            item_bytes: Vec::new(),
            item_pos: 0,
            footer_pos: 0,
            total_bytes_emitted: 0,
        }
    }

    fn build_item(&mut self) {
        self.item_bytes.clear();
        let line = if self.is_xml {
            format!(
                "<user><email>user{}@example.com</email><password>SecretPass!{}</password></user>\n",
                self.item_idx, self.item_idx
            )
        } else {
            format!(
                "<tr><td>user{}@example.com</td><td>SecretPass!{}</td></tr>\n",
                self.item_idx, self.item_idx
            )
        };
        self.item_bytes.extend_from_slice(line.as_bytes());
        self.item_pos = 0;
    }
}

impl Read for RepeatingXmlOrHtmlReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut written = 0usize;
        while written < buf.len() {
            match self.phase {
                0 => {
                    if self.header_pos < self.header.len() {
                        let avail = &self.header[self.header_pos..];
                        let n = avail.len().min(buf.len() - written);
                        buf[written..written + n].copy_from_slice(&avail[..n]);
                        self.header_pos += n;
                        written += n;
                    } else {
                        self.phase = if self.total_items == 0 { 2 } else { 1 };
                        if self.phase == 1 {
                            self.build_item();
                        }
                    }
                }
                1 => {
                    if self.item_pos < self.item_bytes.len() {
                        let avail = &self.item_bytes[self.item_pos..];
                        let n = avail.len().min(buf.len() - written);
                        buf[written..written + n].copy_from_slice(&avail[..n]);
                        self.item_pos += n;
                        written += n;
                    } else {
                        self.item_idx += 1;
                        if self.item_idx < self.total_items {
                            self.build_item();
                        } else {
                            self.phase = 2;
                        }
                    }
                }
                2 => {
                    if self.footer_pos < self.footer.len() {
                        let avail = &self.footer[self.footer_pos..];
                        let n = avail.len().min(buf.len() - written);
                        buf[written..written + n].copy_from_slice(&avail[..n]);
                        self.footer_pos += n;
                        written += n;
                    } else {
                        break;
                    }
                }
                _ => break,
            }
        }
        self.total_bytes_emitted += written;
        Ok(written)
    }
}

fn tight_governor() -> Arc<MemoryGovernor> {
    Arc::new(MemoryGovernor::new(
        MemoryProfile::Quiet,
        512 * 1024,
        None,
        1,
    ))
}

struct DetSpec<'a> {
    key: &'a str,
    category: &'a str,
    jurisdiction: &'a str,
    pattern: &'a str,
    boundary: BoundaryRule,
    normalizer: Normalizer,
    validators: Vec<ValidatorSpec>,
    recognizer: RecognizerSpec,
    scoring: ScoringConfig,
}

fn make_scoring(
    prior: f64,
    report_threshold: f64,
    pattern_llr: f64,
    left_ctx: usize,
    right_ctx: usize,
) -> ScoringConfig {
    ScoringConfig {
        prior,
        report_threshold,
        pattern_llr,
        field_weights: BTreeMap::new(),
        context_weights: BTreeMap::new(),
        left_ctx,
        right_ctx,
        full_cell_llr: 0.0,
        field_token_weights: BTreeMap::new(),
        peer_detector_weights: BTreeMap::new(),
        high_recall_threshold: None,
        external_llr_weight: 1.0,
    }
}

fn build_pack_bytes(dets: &[DetSpec<'_>]) -> (Vec<u8>, TrustStore) {
    let sk = SigningKey::from_bytes(&[42u8; 32]);
    let mut cbor_dets = Vec::with_capacity(dets.len());
    for d in dets {
        let validators_val = ciborium::Value::serialized(&d.validators).unwrap();
        let boundary_val = ciborium::Value::serialized(&d.boundary).unwrap();
        let normalizer_val = ciborium::Value::serialized(&d.normalizer).unwrap();
        let recognizer_val = ciborium::Value::serialized(&d.recognizer).unwrap();
        let scoring_val = ciborium::Value::serialized(&d.scoring).unwrap();
        let mask_val = ciborium::Value::serialized(&MaskConfig {
            strategy: MaskStrategy::Redact,
            keep_first: 0,
            keep_last: 0,
            mask_char: '*',
        })
        .unwrap();
        cbor_dets.push(
            cbor!({
                "key" => d.key,
                "version" => "1.0.0",
                "severity" => "high",
                "category" => d.category,
                "jurisdiction" => d.jurisdiction,
                "pattern" => d.pattern,
                "capabilities_required" => [],
                "boundary" => boundary_val,
                "normalizer" => normalizer_val,
                "normalizer_version" => 1u64,
                "validators" => validators_val,
                "recognizer" => recognizer_val,
                "scoring" => scoring_val,
                "mask_default" => mask_val
            })
            .unwrap(),
        );
    }

    let dicts = InMemoryDictionaryProvider::new();
    let dict_val = ciborium::Value::serialized(&dicts).unwrap();
    let locales_val = ciborium::Value::serialized(&BTreeMap::<String, String>::new()).unwrap();
    let payload = cbor!({
        "pack_id" => "ads.test.structured",
        "pack_version" => "1.0.0",
        "min_engine_abi" => 1u64,
        "detectors" => cbor_dets,
        "dictionaries" => dict_val,
        "locales" => locales_val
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
    (container, trust)
}

fn build_email_password_plan() -> &'static DetectionPlan {
    static PLAN: OnceLock<DetectionPlan> = OnceLock::new();
    PLAN.get_or_init(|| {
        let mut email_scoring = make_scoring(-3.0, 0.5, 2.0, 0, 0);
        email_scoring.field_weights.insert("email".to_owned(), 3.0);

        let mut pass_scoring = make_scoring(-3.5, 0.5, 1.0, 0, 0);
        pass_scoring
            .field_weights
            .insert("password".to_owned(), 2.5);
        pass_scoring
            .peer_detector_weights
            .insert("pii.email".to_owned(), 2.0);

        let dets = [
            DetSpec {
                key: "pii.email",
                category: "pii",
                jurisdiction: "global",
                pattern: r"[a-zA-Z0-9._%+-]{2,20}@[a-zA-Z0-9.-]{2,20}\.[a-zA-Z]{2,6}",
                boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
                normalizer: Normalizer::Raw,
                validators: vec![],
                recognizer: RecognizerSpec::Regex,
                scoring: email_scoring,
            },
            DetSpec {
                key: "auth.password",
                category: "secret",
                jurisdiction: "global",
                pattern: r#"[^\s"':;<>]{6,64}"#,
                boundary: BoundaryRule::default(),
                normalizer: Normalizer::Raw,
                validators: vec![],
                recognizer: RecognizerSpec::CellValueOnly,
                scoring: pass_scoring,
            },
        ];

        let (container, trust) = build_pack_bytes(&dets);
        let pack =
            Arc::new(Pack::from_bytes(&container, &trust, &PackLoadLimits::default()).unwrap());
        RustEngine::new()
            .compile_pack(pack, &BTreeSet::new())
            .unwrap()
    })
}

fn scan_records_for_email_and_password(
    records: &[Vec<OwnedRecordField>],
) -> (usize, usize, f64, f64) {
    let plan = build_email_password_plan();
    let engine = RustEngine::new();
    let mut scratch = engine.new_scratch(plan, ScratchBudget::default()).unwrap();

    let mut email_hits = 0usize;
    let mut pass_hits = 0usize;
    let mut max_email_conf = 0.0f64;
    let mut max_pass_conf = 0.0f64;

    for batch in records {
        let borrowed: Vec<RecordField<'_>> = batch
            .iter()
            .map(OwnedRecordField::as_detect_field)
            .collect();
        let out = scan_record(plan, &mut scratch, &borrowed, None).unwrap();
        for f in out.findings {
            if f.detector_key == "pii.email" {
                email_hits += 1;
                max_email_conf = max_email_conf.max(f.confidence);
            } else if f.detector_key == "auth.password" {
                pass_hits += 1;
                max_pass_conf = max_pass_conf.max(f.confidence);
            }
        }
    }

    (email_hits, pass_hits, max_email_conf, max_pass_conf)
}

fn run_and_check_email_password(
    registry: &ExtractorRegistry,
    ctx: &ExtractContext<'_>,
    file_name: &str,
    expected_id: &str,
    bytes: &[u8],
) -> CapturingSink {
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(bytes);
    let outcome = registry
        .extract_with_escalation(
            &ProbeInfo::new(bytes).with_file_name(file_name),
            &mut input,
            ctx,
            &mut sink,
        )
        .unwrap();
    assert!(matches!(
        outcome,
        ExtractRouteOutcome::Completed { ref extractor_id, .. } if extractor_id == expected_id
    ));
    let (emails, passes, _, pass_conf) = scan_records_for_email_and_password(&sink.records);
    assert_eq!((emails, passes), (2, 2), "for {file_name}");
    assert!(
        pass_conf > ads_detect::scorer::sigmoid(1.5),
        "expected peer_detector_weights boost for {file_name}, got {pass_conf}"
    );
    sink
}

#[test]
fn all_five_formats_emit_record_batches_activating_field_and_peer_weights() {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(tight_governor());
    let plan = build_email_password_plan();
    let engine = RustEngine::new();
    let mut scratch = engine.new_scratch(plan, ScratchBudget::default()).unwrap();

    // Verify plain scan_text does NOT detect auth.password nor apply field_weights to email.
    let plain_out = scan_text(plan, &mut scratch, "alice@example.com S3cr3tPass!", None).unwrap();
    assert_eq!(plain_out.findings.len(), 0);

    let sink = run_and_check_email_password(
        &registry,
        &ctx,
        "users.json",
        "builtin.json",
        br#"{"users":[{"email":"alice@example.com","password":"S3cr3tPass!"},{"email":"bob@example.org","password":"Hunter2Pass!"}]}"#,
    );
    assert!(sink.records.iter().flatten().any(|f| {
        f.locator_segments.contains(&LocatorSegment::JsonPath {
            path: String::from("$.users[0].email"),
        })
    }));

    let ndjson_sink = run_and_check_email_password(
        &registry,
        &ctx,
        "users.jsonl",
        "builtin.json",
        b"{\"email\":\"alice@example.com\",\"password\":\"S3cr3tPass!\"}\n{\"email\":\"bob@example.org\",\"password\":\"Hunter2Pass!\"}\n",
    );
    assert!(ndjson_sink.records.iter().flatten().any(|f| {
        f.locator_segments
            .iter()
            .any(|seg| matches!(seg, LocatorSegment::JsonPath { path } if path == "$[1].password"))
    }));

    let _ = run_and_check_email_password(
        &registry,
        &ctx,
        "users.yaml",
        "builtin.yaml",
        b"---\nusers:\n  - email: alice@example.com\n    password: S3cr3tPass!\n  - email: bob@example.org\n    password: Hunter2Pass!\n",
    );

    let _ = run_and_check_email_password(
        &registry,
        &ctx,
        "users.xml",
        "builtin.xml",
        br#"<?xml version="1.0" encoding="UTF-8"?>
<users>
  <user><email>alice@example.com</email><password>S3cr3tPass!</password></user>
  <row email="bob@example.org" password="Hunter2Pass!"/>
</users>"#,
    );

    let html_sink = run_and_check_email_password(
        &registry,
        &ctx,
        "users.html",
        "builtin.html",
        br#"<!DOCTYPE html>
<html><head><title>Users</title><style>body{color:red}</style><script>const x="fake@skip.com";</script></head>
<body>
  <table>
    <thead><tr><th>email</th><th>password</th></tr></thead>
    <tbody><tr><td>alice@example.com</td><td>S3cr3tPass!</td></tr></tbody>
  </table>
  <form>
    <input type="text" name="email" value="bob@example.org">
    <input type="password" name="password" value="Hunter2Pass!">
  </form>
  <p>Visible note outside table</p>
</body></html>"#,
    );
    let combined_text: String = html_sink.chunks.iter().map(|c| c.0.as_str()).collect();
    assert!(combined_text.contains("Visible note outside table"));
    assert!(!combined_text.contains("fake@skip.com"));
    assert!(!combined_text.contains("color:red"));
}

#[test]
fn streaming_multi_megabyte_inputs_emit_incremental_batches_without_full_buffering() {
    let ctx = ExtractContext::new(tight_governor());

    // ~3 MiB JSON array
    let mut json_reader = RepeatingPatternReader::new(b"[", b",", b"", b"]", 45_000);
    let mut input = ExtractInput::from_sequential(&mut json_reader, None);
    let mut sink = IncrementalCountSink::new();
    let registry = ExtractorRegistry::with_builtin_extractors();
    let mut head_probe =
        b"[{\"email\":\"user0@example.com\",\"password\":\"S3cr3tPass!0\"}]".to_vec();
    head_probe.truncate(60);
    let outcome = registry
        .extract_with_escalation(&ProbeInfo::new(&head_probe), &mut input, &ctx, &mut sink)
        .unwrap();
    assert!(outcome.is_completed());
    assert!(sink.record_batches >= 45_000);
    assert!(sink.progress_events > 5);

    // ~3 MiB JSONL
    let mut ndjson_reader = RepeatingPatternReader::new(b"", b"", b"\n", b"", 45_000);
    let mut input = ExtractInput::from_sequential(&mut ndjson_reader, None);
    let mut sink = IncrementalCountSink::new();
    let outcome = registry
        .extract_with_escalation(
            &ProbeInfo::new(
                b"{\"email\":\"a@b.com\",\"password\":\"p\"}\n{\"email\":\"c@d.com\"}\n",
            ),
            &mut input,
            &ctx,
            &mut sink,
        )
        .unwrap();
    assert!(outcome.is_completed());
    assert_eq!(sink.record_batches, 45_000);
    assert!(sink.progress_events > 5);

    // ~3 MiB XML
    let mut xml_reader = RepeatingXmlOrHtmlReader::new(b"<users>\n", b"</users>", true, 40_000);
    let mut input = ExtractInput::from_sequential(&mut xml_reader, None);
    let mut sink = IncrementalCountSink::new();
    let outcome = registry
        .extract_with_escalation(
            &ProbeInfo::new(b"<users><user><email>a@b.com</email></user>"),
            &mut input,
            &ctx,
            &mut sink,
        )
        .unwrap();
    assert!(outcome.is_completed());
    assert_eq!(sink.record_batches, 40_000);
    assert!(sink.progress_events > 5);

    // ~3 MiB HTML table
    let mut html_reader = RepeatingXmlOrHtmlReader::new(
        b"<!DOCTYPE html><html><body><table><tr><th>email</th><th>password</th></tr>\n",
        b"</table></body></html>",
        false,
        40_000,
    );
    let mut input = ExtractInput::from_sequential(&mut html_reader, None);
    let mut sink = IncrementalCountSink::new();
    let outcome = registry
        .extract_with_escalation(
            &ProbeInfo::new(b"<!DOCTYPE html><html><body><table>"),
            &mut input,
            &ctx,
            &mut sink,
        )
        .unwrap();
    assert!(outcome.is_completed());
    assert_eq!(sink.record_batches, 40_000);
    assert!(sink.progress_events > 5);

    // ~3 MiB YAML sequence of mappings
    let yaml_header = b"---\nusers:\n";
    let mut yaml_stream = RepeatingYamlReader::new(yaml_header, 40_000);
    let mut input = ExtractInput::from_sequential(&mut yaml_stream, None);
    let mut sink = IncrementalCountSink::new();
    let outcome = registry
        .extract_with_escalation(
            &ProbeInfo::new(b"---\nusers:\n  - email: u0@example.com\n    password: p0\n"),
            &mut input,
            &ctx,
            &mut sink,
        )
        .unwrap();
    assert!(outcome.is_completed());
    assert_eq!(sink.record_batches, 40_000);
    assert!(sink.progress_events > 5);
}

struct RepeatingYamlReader {
    header: &'static [u8],
    header_pos: usize,
    item_idx: usize,
    total_items: usize,
    item_bytes: Vec<u8>,
    item_pos: usize,
}

impl RepeatingYamlReader {
    fn new(header: &'static [u8], total_items: usize) -> Self {
        Self {
            header,
            header_pos: 0,
            item_idx: 0,
            total_items,
            item_bytes: Vec::new(),
            item_pos: 0,
        }
    }
}

impl Read for RepeatingYamlReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut written = 0usize;
        while written < buf.len() {
            if self.header_pos < self.header.len() {
                let avail = &self.header[self.header_pos..];
                let n = avail.len().min(buf.len() - written);
                buf[written..written + n].copy_from_slice(&avail[..n]);
                self.header_pos += n;
                written += n;
            } else if self.item_pos < self.item_bytes.len() {
                let avail = &self.item_bytes[self.item_pos..];
                let n = avail.len().min(buf.len() - written);
                buf[written..written + n].copy_from_slice(&avail[..n]);
                self.item_pos += n;
                written += n;
            } else if self.item_idx < self.total_items {
                self.item_bytes.clear();
                let line = format!(
                    "  - email: user{}@example.com\n    password: SecretPass!{}\n",
                    self.item_idx, self.item_idx
                );
                self.item_bytes.extend_from_slice(line.as_bytes());
                self.item_pos = 0;
                self.item_idx += 1;
            } else {
                break;
            }
        }
        Ok(written)
    }
}

#[test]
fn registry_routes_by_magic_and_extension_without_csv_or_text_hijack() {
    let registry = ExtractorRegistry::with_builtin_extractors();

    let magic_cases: &[(&[u8], &str)] = &[
        (
            br#"  {"email": "a@b.com", "password": "secret"}"#,
            "builtin.json",
        ),
        (br#"[{"email": "a@b.com"}]"#, "builtin.json"),
        (
            b"{\"email\":\"a@b.com\"}\n{\"email\":\"c@d.com\"}\n",
            "builtin.json",
        ),
        (b"---\nemail: a@b.com\npassword: secret\n", "builtin.yaml"),
        (
            b"<?xml version=\"1.0\"?>\n<users><user><email>a@b.com</email></user></users>",
            "builtin.xml",
        ),
        (
            b"<users><user><email>a@b.com</email></user></users>",
            "builtin.xml",
        ),
        (
            b"<!DOCTYPE html><html><body><p>hi</p></body></html>",
            "builtin.html",
        ),
        (
            b"<html><head></head><body><table><tr><th>a</th></tr></table></body></html>",
            "builtin.html",
        ),
    ];

    for (head, expected_id) in magic_cases {
        let chain = registry.escalation_chain(&ProbeInfo::new(head));
        assert!(
            !chain.is_empty(),
            "expected match for magic {:?}",
            String::from_utf8_lossy(head)
        );
        assert_eq!(
            chain[0].capabilities.id,
            *expected_id,
            "wrong extractor for magic {:?}",
            String::from_utf8_lossy(head)
        );
    }

    let ext_cases: &[(&str, &[u8], &str)] = &[
        ("data.json", b"{}", "builtin.json"),
        ("events.jsonl", b"{}\n", "builtin.json"),
        ("events.ndjson", b"{}\n", "builtin.json"),
        ("config.yaml", b"a: 1,2,3\nb: 4,5,6\n", "builtin.yaml"),
        ("config.yml", b"a: 1\n", "builtin.yaml"),
        ("schema.xsd", b"<xs:schema/>", "builtin.xml"),
        ("service.wsdl", b"<definitions/>", "builtin.xml"),
        ("icon.svg", b"<svg/>", "builtin.xml"),
        ("page.html", b"<p>hi</p>", "builtin.html"),
        ("page.htm", b"<p>hi</p>", "builtin.html"),
        ("page.xhtml", b"<html/>", "builtin.html"),
    ];

    for (name, head, expected_id) in ext_cases {
        let info = ProbeInfo::new(head).with_file_name(name);
        let chain = registry.escalation_chain(&info);
        assert_eq!(chain[0].capabilities.id, *expected_id, "for file {name}");
    }

    // Markdown frontmatter with --- must stay with builtin.text, NOT builtin.yaml!
    let md_frontmatter = b"---\ntitle: Hello\ndate: 2026-01-01\n---\n# Heading\n";
    let md_chain =
        registry.escalation_chain(&ProbeInfo::new(md_frontmatter).with_file_name("README.md"));
    assert_eq!(md_chain[0].capabilities.id, "builtin.text");

    // OOXML/ZIP PK\x03\x04 must NOT match XML/HTML/JSON/YAML
    let zip_head = b"PK\x03\x04\x14\x00\x00\x00\x08\x00";
    assert_eq!(
        XmlExtractor::new().probe(&ProbeInfo::new(zip_head)),
        ProbeMatch::None
    );
    assert_eq!(
        HtmlExtractor::new().probe(&ProbeInfo::new(zip_head)),
        ProbeMatch::None
    );

    // Rust/JS code block `{ let x = 1; }` must NOT match JSON Magic
    let code = b"{ let x = 1; let y = 2; }";
    assert_eq!(
        JsonExtractor::new().probe(&ProbeInfo::new(code)),
        ProbeMatch::None
    );
    assert_eq!(
        YamlExtractor::new().probe(&ProbeInfo::new(br#"{"a": 1}"#)),
        ProbeMatch::None
    );
}

#[test]
fn giant_flat_json_object_flushes_in_bounded_batches_and_jsonl_fast_scan_aligns_newlines() {
    let ctx = ExtractContext::new(tight_governor());
    let mut big_obj = String::from("{");
    for i in 0..2000 {
        if i > 0 {
            big_obj.push(',');
        }
        let _ = write!(big_obj, "\"k{i}\":\"val{i}\"");
    }
    big_obj.push('}');

    let mut sink = IncrementalCountSink::new();
    let mut input = ExtractInput::from_slice(big_obj.as_bytes());
    let outcome = JsonExtractor::new()
        .extract(
            &mut input,
            &ctx,
            &mut ads_extract::AttemptEmitter::new(&mut sink, None),
        )
        .unwrap();
    assert!(matches!(outcome, ExtractOutcome::Completed { .. }));
    assert!(
        sink.record_batches > 1,
        "expected giant flat object to flush in multiple bounded batches, got {}",
        sink.record_batches
    );

    // JSONL FastScan with RandomAccess must align to '\n' boundaries and mark estimated = true.
    let mut jsonl = Vec::new();
    for i in 0..500 {
        jsonl.extend_from_slice(
            format!("{{\"email\":\"u{i}@example.com\",\"password\":\"pw{i}Secret\"}}\n").as_bytes(),
        );
    }
    let fast_ctx = ExtractContext::new(tight_governor()).with_read_plan(ReadPlan::FastScan {
        seed: 7,
        num_windows: 3,
        window_size: 512,
    });
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&jsonl);
    let registry = ExtractorRegistry::with_builtin_extractors();
    let outcome = registry
        .extract_with_escalation(
            &ProbeInfo::new(&jsonl[..jsonl.len().min(8192)])
                .with_file_name("big.jsonl")
                .with_total_len(jsonl.len() as u64),
            &mut input,
            &fast_ctx,
            &mut sink,
        )
        .unwrap();
    assert!(matches!(
        outcome,
        ExtractRouteOutcome::Completed {
            estimated: true,
            ..
        }
    ));
    assert!(
        !sink.records.is_empty(),
        "expected sampled FastScan records"
    );
    assert!(sink.records.len() < 500);
}

#[test]
fn handles_escaped_json_paths_first_tr_html_headers_textarea_and_xml_entities() {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(tight_governor());

    // Escaped JSONPath key
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(br#"{"a.b":{"user email":"alice@example.com"}}"#);
    registry
        .extract_with_escalation(
            &ProbeInfo::new(br#"{"a.b":{"user email":"alice@example.com"}}"#),
            &mut input,
            &ctx,
            &mut sink,
        )
        .unwrap();
    assert!(sink.records.iter().flatten().any(|f| {
        f.locator_segments.contains(&LocatorSegment::JsonPath {
            path: String::from("$[\"a.b\"][\"user email\"]"),
        })
    }));

    // HTML table with first <tr><td>...</td></tr> headers + <textarea>
    let html = b"<!DOCTYPE html><html><body><table><tr><td>email</td><td>password</td></tr><tr><td>alice@example.com</td><td>S3cr3tPass!</td></tr></table><form><input name=\"email\" value=\"bob@example.org\"><textarea name=\"password\">Hunter2Pass!</textarea></form></body></html>";
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(html);
    registry
        .extract_with_escalation(&ProbeInfo::new(html), &mut input, &ctx, &mut sink)
        .unwrap();
    let (emails, passes, _, _) = scan_records_for_email_and_password(&sink.records);
    assert_eq!((emails, passes), (2, 2));

    // XML predefined & numeric entities
    let xml =
        b"<users><user><email>alice&#64;example.com</email><note>A &amp; B</note></user></users>";
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(xml);
    registry
        .extract_with_escalation(&ProbeInfo::new(xml), &mut input, &ctx, &mut sink)
        .unwrap();
    assert!(
        sink.records
            .iter()
            .flatten()
            .any(|f| f.value == "alice@example.com")
    );
    assert!(sink.records.iter().flatten().any(|f| f.value == "A & B"));
}

#[test]
fn corrupt_syntax_bombs_and_cancellation_are_handled_without_panics() {
    let ctx = ExtractContext::new(tight_governor());
    let registry = ExtractorRegistry::with_builtin_extractors();

    // Corrupt JSON
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(br#"{"email": "a@b.com", bad"#);
    let res = registry.extract_with_escalation(
        &ProbeInfo::new(br#"{"email": "a@b.com", bad"#).with_file_name("bad.json"),
        &mut input,
        &ctx,
        &mut sink,
    );
    assert!(matches!(res, Err(ExtractError::Corrupt(_))));

    // Corrupt YAML
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(b"a: [1, 2\nb: : :");
    let res = registry.extract_with_escalation(
        &ProbeInfo::new(b"a: [1, 2\nb: : :").with_file_name("bad.yaml"),
        &mut input,
        &ctx,
        &mut sink,
    );
    assert!(matches!(res, Err(ExtractError::Corrupt(_))));

    // YAML billion-laughs alias bomb must NOT blow up memory or panic
    let yaml_bomb = b"---\na: &a [\"lol\", \"lol\", \"lol\", \"lol\", \"lol\"]\nb: &b [*a, *a, *a, *a, *a]\nc: &c [*b, *b, *b, *b, *b]\nd: &d [*c, *c, *c, *c, *c]\ne: &e [*d, *d, *d, *d, *d]\nemail: a@b.com\n";
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(yaml_bomb);
    let res = YamlExtractor::new().extract(
        &mut input,
        &ctx,
        &mut ads_extract::AttemptEmitter::new(&mut sink, None),
    );
    assert!(res.is_ok());

    // Corrupt XML
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(b"<users><user><email>a@b.com</wrong></users>");
    let res = registry.extract_with_escalation(
        &ProbeInfo::new(b"<users><user><email>a@b.com</wrong></users>").with_file_name("bad.xml"),
        &mut input,
        &ctx,
        &mut sink,
    );
    assert!(matches!(res, Err(ExtractError::Corrupt(_))));

    // XML XXE / billion-laughs must NOT expand DTD or read external files
    let xml_xxe = br#"<?xml version="1.0"?>
<!DOCTYPE lolz [
  <!ENTITY lol "lol">
  <!ENTITY lol2 "&lol;&lol;&lol;&lol;">
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<users><user><email>alice@example.com</email><bio>&lol2;&xxe;</bio></user></users>"#;
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(xml_xxe);
    let res = XmlExtractor::new().extract(
        &mut input,
        &ctx,
        &mut ads_extract::AttemptEmitter::new(&mut sink, None),
    );
    assert!(res.is_ok());
    assert!(
        sink.records
            .iter()
            .flatten()
            .any(|f| f.value == "alice@example.com")
    );

    // Cancellation for all 4 extractors
    let cancel_flag = AtomicBool::new(true);
    let cancel_ctx = ExtractContext::new(tight_governor()).with_cancel_flag(&cancel_flag);
    for (ext_kind, sample) in [
        ("json", br#"{"a":"1"}"#.as_slice()),
        ("yaml", b"a: 1\n".as_slice()),
        ("xml", b"<a>1</a>".as_slice()),
        ("html", b"<html><body><p>1</p></body></html>".as_slice()),
    ] {
        let mut sink = CapturingSink::default();
        let mut input = ExtractInput::from_slice(sample);
        let mut emitter = ads_extract::AttemptEmitter::new(&mut sink, None);
        let res = match ext_kind {
            "json" => JsonExtractor::new().extract(&mut input, &cancel_ctx, &mut emitter),
            "yaml" => YamlExtractor::new().extract(&mut input, &cancel_ctx, &mut emitter),
            "xml" => XmlExtractor::new().extract(&mut input, &cancel_ctx, &mut emitter),
            "html" => HtmlExtractor::new().extract(&mut input, &cancel_ctx, &mut emitter),
            _ => unreachable!(),
        };
        assert_eq!(
            res,
            Err(ExtractError::Cancelled),
            "cancel failed for {ext_kind}"
        );
    }
}

#[test]
fn review_regressions_jsonl_long_first_line_oversized_line_and_fast_scan_string_cut() {
    let ctx = ExtractContext::new(tight_governor());
    let registry = ExtractorRegistry::with_builtin_extractors();

    // F1: JSONL with first line > 8 KiB via Sequential without extension
    let pad = "x".repeat(9 * 1024);
    let mut long_first_jsonl = format!(
        "{{\"email\":\"alice@example.com\",\"password\":\"S3cr3tPass!\",\"pad\":\"{pad}\"}}\n"
    );
    long_first_jsonl.push_str("{\"email\":\"bob@example.org\",\"password\":\"Hunter2Pass!\"}\n");
    let head = &long_first_jsonl.as_bytes()[..8192];
    let mut cursor = io::Cursor::new(long_first_jsonl.as_bytes());
    let mut input = ExtractInput::from_sequential(&mut cursor, None);
    let mut sink = CapturingSink::default();
    let outcome = registry
        .extract_with_escalation(&ProbeInfo::new(head), &mut input, &ctx, &mut sink)
        .unwrap();
    assert!(outcome.is_completed());
    assert_eq!(sink.records.len(), 2);
    assert!(sink.records[1].iter().any(|f| {
        f.locator_segments.contains(&LocatorSegment::JsonPath {
            path: String::from("$[1].email"),
        })
    }));

    // F2: Oversized JSONL lines (> 4 MiB) — both `already_terminated: true` (terminated in
    // the chunk crossing 4 MiB) and `already_terminated: false` (spanning multiple 64 KiB
    // BufReader fills) — after a short line 0 so `looks_like_jsonl` enters `extract_jsonl`.
    for (label, pad_len) in [
        ("terminated_in_overflow_chunk", 4 * 1024 * 1024 + 128),
        ("multi_chunk_oversized", 4 * 1024 * 1024 + 128 * 1024),
    ] {
        let giant_pad = "y".repeat(pad_len);
        let mut oversized_jsonl = String::from("{\"email\":\"zero@example.com\"}\n");
        let _ = writeln!(
            oversized_jsonl,
            "{{\"email\":\"first@example.com\",\"pad\":\"{giant_pad}\"}}"
        );
        oversized_jsonl
            .push_str("{\"email\":\"second@example.com\",\"password\":\"SecondPass!\"}\n");
        let mut sink = CapturingSink::default();
        let mut cursor = io::Cursor::new(oversized_jsonl.as_bytes());
        let mut input = ExtractInput::from_sequential(&mut cursor, None);
        let outcome = JsonExtractor::new()
            .extract(&mut input, &ctx, &mut AttemptEmitter::new(&mut sink, None))
            .unwrap();
        assert!(
            matches!(outcome, ExtractOutcome::Completed { .. }),
            "for {label}"
        );
        assert!(
            sink.records
                .iter()
                .flatten()
                .any(|f| f.value == "zero@example.com"),
            "missing line 0 for {label}"
        );
        assert!(
            sink.records.iter().flatten().any(|f| {
                f.value == "first@example.com"
                    && f.locator_segments.contains(&LocatorSegment::JsonPath {
                        path: String::from("$[1].email"),
                    })
            }),
            "missing oversized line 1 for {label}"
        );
        assert!(
            sink.records.iter().flatten().any(|f| {
                f.value == "second@example.com"
                    && f.locator_segments.contains(&LocatorSegment::JsonPath {
                        path: String::from("$[2].email"),
                    })
            }),
            "missing line 2 after oversized line for {label}"
        );
    }

    // F3: Invalid JSON string escape & unclosed string must yield Corrupt (not Io),
    // and FastScan byte_cap cutting inside a JSON string must complete cleanly as estimated.
}

#[test]
fn review_regressions_json_corrupt_and_fast_scan_string_cut() {
    let ctx = ExtractContext::new(tight_governor());
    let registry = ExtractorRegistry::with_builtin_extractors();

    for bad_json in [
        br#"{"a":"unclosed"#.as_slice(),
        br#"{"a":"bad\z"}"#.as_slice(),
    ] {
        let mut sink = CapturingSink::default();
        let mut input = ExtractInput::from_slice(bad_json);
        let res = JsonExtractor::new().extract(
            &mut input,
            &ctx,
            &mut AttemptEmitter::new(&mut sink, None),
        );
        assert!(
            matches!(res, Err(ExtractError::Corrupt(_))),
            "for {bad_json:?}: {res:?}"
        );
    }

    let long_string_json = format!("{{\"a\":\"{}\"}}", "z".repeat(4096));
    let fast_ctx = ExtractContext::new(tight_governor()).with_read_plan(ReadPlan::FastScan {
        seed: 1,
        num_windows: 1,
        window_size: 128,
    });
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(long_string_json.as_bytes());
    let outcome = JsonExtractor::new()
        .extract(
            &mut input,
            &fast_ctx,
            &mut AttemptEmitter::new(&mut sink, None),
        )
        .unwrap();
    assert!(matches!(
        outcome,
        ExtractOutcome::Completed {
            estimated: true,
            ..
        }
    ));

    // Small corrupt JSONL under FastScan (did NOT hit byte_cap) must still fail with Corrupt.
    let bad_jsonl = b"{\"a\":1}\n{\"b\":\n";
    let mut cursor = io::Cursor::new(bad_jsonl.as_slice());
    let mut input = ExtractInput::from_sequential(&mut cursor, None);
    let mut sink = CapturingSink::default();
    let res = registry.extract_with_escalation(
        &ProbeInfo::new(bad_jsonl).with_file_name("bad.jsonl"),
        &mut input,
        &fast_ctx,
        &mut sink,
    );
    assert!(matches!(res, Err(ExtractError::Corrupt(_))));
}

#[test]
fn review_regressions_probe_non_hijack_and_utf8_split() {
    let registry = ExtractorRegistry::with_builtin_extractors();

    // F4: Markdown with HTML tag and logs with colons must stay with builtin.text
    let md_details = b"<details>\n<summary>Info</summary>\n\n# Heading\n";
    assert_eq!(
        registry.escalation_chain(&ProbeInfo::new(md_details).with_file_name("README.md"))[0]
            .capabilities
            .id,
        "builtin.text"
    );
    let log_colons = b"Error:\n  at 12:34:56\n  details: failed\n";
    assert_eq!(
        registry.escalation_chain(&ProbeInfo::new(log_colons).with_file_name("error.log"))[0]
            .capabilities
            .id,
        "builtin.text"
    );

    // F5: Probe heads (> 8 KiB total) split mid-UTF-8 Cyrillic character at byte 8192
    for (prefix, ext_id) in [
        ("---\nnote: ", "builtin.yaml"),
        ("<users><note>", "builtin.xml"),
        ("<!DOCTYPE html><body><p>", "builtin.html"),
    ] {
        let mut data = prefix.as_bytes().to_vec();
        // Push ASCII until byte 8191 so a 2-byte UTF-8 Cyrillic 'Я' (0xD0 0xAF) straddles 8192!
        while data.len() < 8191 {
            data.push(b'a');
        }
        data.extend_from_slice("Я".as_bytes());
        data.extend_from_slice(match ext_id {
            "builtin.yaml" => b"\nemail: alice@example.com\n",
            "builtin.xml" => b"</note></users>",
            "builtin.html" => b"</p></body></html>",
            _ => unreachable!(),
        });
        let head = &data[..8192];
        assert!(std::str::from_utf8(head).is_err());
        let info = ProbeInfo::new(head).with_total_len(data.len() as u64);
        assert_eq!(
            registry.escalation_chain(&info)[0].capabilities.id,
            ext_id,
            "failed UTF-8 split probe for {ext_id}"
        );
    }
}

#[test]
fn review_regressions_xml_html_yaml_limits_and_offsets() {
    let ctx = ExtractContext::new(tight_governor());

    // F6: HTML wide table row splits across bounded batches + YAML FastScan respects byte_cap
    let mut wide_html = String::from("<!DOCTYPE html><html><body><table><tr>");
    for i in 0..320 {
        let _ = write!(wide_html, "<td>val{i}</td>");
    }
    wide_html.push_str("</tr></table></body></html>");
    let mut sink = IncrementalCountSink::new();
    let mut input = ExtractInput::from_slice(wide_html.as_bytes());
    HtmlExtractor::new()
        .extract(&mut input, &ctx, &mut AttemptEmitter::new(&mut sink, None))
        .unwrap();
    assert!(sink.record_batches >= 2);

    let mut big_yaml = String::from("---\nitems:\n");
    for i in 0..400 {
        let _ = writeln!(big_yaml, "  - k{i}: v{i}");
    }
    let small_fast_ctx = ExtractContext::new(tight_governor()).with_read_plan(ReadPlan::FastScan {
        seed: 1,
        num_windows: 1,
        window_size: 256,
    });
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(big_yaml.as_bytes());
    let outcome = YamlExtractor::new()
        .extract(
            &mut input,
            &small_fast_ctx,
            &mut AttemptEmitter::new(&mut sink, None),
        )
        .unwrap();
    assert!(matches!(
        outcome,
        ExtractOutcome::Completed {
            estimated: true,
            ..
        }
    ));
    let scanned_total: u64 = sink.progress.iter().sum();
    assert!(
        scanned_total <= 256,
        "YAML FastScan exceeded byte_cap: {scanned_total}"
    );

    // F7: HTML TextChunk has base_offset: None and UTF-8 BOM adjusts FileByteRange
    let bom_html = b"\xEF\xBB\xBF<!DOCTYPE html><html><body><p>Hello</p></body></html>";
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(bom_html);
    HtmlExtractor::new()
        .extract(&mut input, &ctx, &mut AttemptEmitter::new(&mut sink, None))
        .unwrap();
    assert_ne!(sink.chunks.len(), 0);
    assert!(sink.chunks.iter().all(|c| c.2.is_none()));
    assert!(sink.chunks.iter().any(|c| {
        c.1.iter()
            .any(|seg| matches!(seg, LocatorSegment::FileByteRange { start, .. } if *start >= 3))
    }));

    // F9: XML encoding reporting + custom DTD entity in attribute doesn't error
    let xml_cp1251 = b"<?xml version=\"1.0\" encoding=\"windows-1251\"?>\n<row email=\"alice@example.com\" bio=\"&custom_dtd;\"/>";
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(xml_cp1251);
    let outcome = XmlExtractor::new()
        .extract(&mut input, &ctx, &mut AttemptEmitter::new(&mut sink, None))
        .unwrap();
    assert!(matches!(
        outcome,
        ExtractOutcome::Completed {
            encoding: Some(ref enc),
            ..
        } if enc.eq_ignore_ascii_case("windows-1251")
    ));
    assert!(
        sink.records
            .iter()
            .flatten()
            .any(|f| f.name == "bio" && f.value == "&custom_dtd;")
    );
}

#[test]
fn mid_stream_cancellation_aborts_all_structured_extractors() {
    struct ChunkCountingReader<'a> {
        data: &'a [u8],
        pos: usize,
        bytes_read: Arc<AtomicUsize>,
    }

    impl Read for ChunkCountingReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            let n = (self.data.len() - self.pos).min(buf.len()).min(512);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            self.bytes_read.fetch_add(n, Ordering::Relaxed);
            Ok(n)
        }
    }

    let json_data = format!("[{}]", vec!["{\"a\":\"b\"}"; 15_000].join(","));
    let ndjson_data = "{\"a\":\"b\"}\n".repeat(15_000);
    let yaml_data = format!("---\nitems:\n{}", "  - a: b\n".repeat(15_000));
    let xml_data = format!("<root>{}</root>", "<item><a>b</a></item>".repeat(15_000));
    let html_data = format!(
        "<!DOCTYPE html><body><table><tr><th>a</th><th>b</th></tr>{}</table></body>",
        "<tr><td>u</td><td>p</td></tr>".repeat(5_000)
    );

    for (kind, bytes) in [
        ("json", json_data.as_bytes()),
        ("jsonl", ndjson_data.as_bytes()),
        ("yaml", yaml_data.as_bytes()),
        ("xml", xml_data.as_bytes()),
        ("html", html_data.as_bytes()),
    ] {
        assert!(bytes.len() > 100 * 1024, "sample too small for {kind}");
        let bytes_read = Arc::new(AtomicUsize::new(0));
        let bytes_cb = Arc::clone(&bytes_read);
        let cancel_cb = move || bytes_cb.load(Ordering::Relaxed) >= 80 * 1024;
        let cancel_ctx = ExtractContext::new(tight_governor()).with_cancel_callback(&cancel_cb);
        let mut reader = ChunkCountingReader {
            data: bytes,
            pos: 0,
            bytes_read: Arc::clone(&bytes_read),
        };
        let mut input = ExtractInput::from_sequential(&mut reader, None);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let res = match kind {
            "json" | "jsonl" => JsonExtractor::new().extract(&mut input, &cancel_ctx, &mut emitter),
            "yaml" => YamlExtractor::new().extract(&mut input, &cancel_ctx, &mut emitter),
            "xml" => XmlExtractor::new().extract(&mut input, &cancel_ctx, &mut emitter),
            "html" => HtmlExtractor::new().extract(&mut input, &cancel_ctx, &mut emitter),
            _ => unreachable!(),
        };
        assert_eq!(
            res,
            Err(ExtractError::Cancelled),
            "mid-stream cancel failed for {kind}"
        );
        assert!(
            bytes_read.load(Ordering::Relaxed) >= 80 * 1024,
            "cancelled too early (before 80 KiB) for {kind}"
        );
        assert!(
            !sink.records.is_empty() || !sink.chunks.is_empty(),
            "expected incremental events before cancellation for {kind}"
        );
    }

    // N1 regression: cancellation inside `OversizedLineReader` (> 4 MiB JSONL line) must return
    // `ExtractError::Cancelled`, not `ExtractError::Io`.
    let oversized_pad = "z".repeat(4 * 1024 * 1024 + 128 * 1024);
    let mut oversized_jsonl = String::from("{\"a\":\"1\"}\n");
    let _ = writeln!(oversized_jsonl, "{{\"pad\":\"{oversized_pad}\"}}");
    let bytes_read = Arc::new(AtomicUsize::new(0));
    let bytes_cb = Arc::clone(&bytes_read);
    let cancel_cb = move || bytes_cb.load(Ordering::Relaxed) >= 4 * 1024 * 1024 + 32 * 1024;
    let cancel_ctx = ExtractContext::new(tight_governor()).with_cancel_callback(&cancel_cb);
    let mut reader = ChunkCountingReader {
        data: oversized_jsonl.as_bytes(),
        pos: 0,
        bytes_read,
    };
    let mut input = ExtractInput::from_sequential(&mut reader, None);
    let mut sink = CapturingSink::default();
    let res = JsonExtractor::new().extract(
        &mut input,
        &cancel_ctx,
        &mut AttemptEmitter::new(&mut sink, None),
    );
    assert_eq!(res, Err(ExtractError::Cancelled));
}

#[test]
fn gate4_f1_iso2022jp_stateful_across_16k_boundary_and_escape_stream_forward_progress() {
    let ctx = ExtractContext::new(tight_governor());
    // 10_000 JIS X 0208 'あ' (0x24 0x22) chars = 20_000 bytes inside a single ESC $ B ... ESC ( B block
    // crossing the 16 KiB TRANSCODE_CHUNK_BYTES boundary without resetting shift state.
    let mut jis_block = Vec::with_capacity(20_010);
    jis_block.extend_from_slice(b"\x1b$B");
    for _ in 0..10_000 {
        jis_block.extend_from_slice(b"\x24\x22");
    }
    jis_block.extend_from_slice(b"\x1b(B");
    let expected_kanas: String = std::iter::repeat_n('あ', 10_000).collect();

    // YAML > 16 KiB ISO-2022-JP
    let mut yaml_bytes = Vec::from(b"---\nnote: ".as_slice());
    yaml_bytes.extend_from_slice(&jis_block);
    yaml_bytes.extend_from_slice(b"\nemail: alice@example.com\n");
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&yaml_bytes);
    let outcome = YamlExtractor::new()
        .extract(
            &mut input,
            &ctx,
            &mut ads_extract::AttemptEmitter::new(&mut sink, None),
        )
        .unwrap();
    assert!(matches!(outcome, ExtractOutcome::Completed { .. }));
    assert!(
        sink.records
            .iter()
            .flatten()
            .any(|f| f.name == "note" && f.value == expected_kanas),
        "expected full 10,000 'あ' characters across 16 KiB boundary in YAML"
    );
    assert!(
        sink.records
            .iter()
            .flatten()
            .any(|f| f.name == "email" && f.value == "alice@example.com")
    );

    // HTML > 16 KiB ISO-2022-JP
    let mut html_bytes = Vec::from(b"<!DOCTYPE html><html><body><p>".as_slice());
    html_bytes.extend_from_slice(&jis_block);
    html_bytes.extend_from_slice(b"</p><p>alice@example.com</p></body></html>");
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&html_bytes);
    let outcome = HtmlExtractor::new()
        .extract(
            &mut input,
            &ctx,
            &mut ads_extract::AttemptEmitter::new(&mut sink, None),
        )
        .unwrap();
    assert!(matches!(outcome, ExtractOutcome::Completed { .. }));
    let combined: String = sink.chunks.iter().map(|c| c.0.as_str()).collect();
    assert!(
        combined.contains(&expected_kanas),
        "expected full 10,000 'あ' characters across 16 KiB boundary in HTML"
    );
    assert!(combined.contains("alice@example.com"));

    // >= 16 KiB of ISO-2022-JP escape-only sequences (`\x1b(B`) with zero character output
    // must advance forward without hanging in an infinite loop.
    let mut esc_only = Vec::with_capacity(20_000);
    for _ in 0..6_000 {
        esc_only.extend_from_slice(b"\x1b(B");
    }
    let mut esc_yaml = Vec::from(b"---\nnote: \x1b$B\x24\x22".as_slice());
    esc_yaml.extend_from_slice(&esc_only);
    esc_yaml.extend_from_slice(b"\nemail: alice@example.com\n");
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&esc_yaml);
    YamlExtractor::new()
        .extract(
            &mut input,
            &ctx,
            &mut ads_extract::AttemptEmitter::new(&mut sink, None),
        )
        .unwrap();
    assert!(
        sink.records
            .iter()
            .flatten()
            .any(|f| f.name == "email" && f.value == "alice@example.com")
    );

    let mut esc_html = Vec::from(b"<!DOCTYPE html><html><body><p>\x1b$B\x24\x22".as_slice());
    esc_html.extend_from_slice(&esc_only);
    esc_html.extend_from_slice(b"</p><p>alice@example.com</p></body></html>");
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&esc_html);
    HtmlExtractor::new()
        .extract(
            &mut input,
            &ctx,
            &mut ads_extract::AttemptEmitter::new(&mut sink, None),
        )
        .unwrap();
    assert!(
        sink.chunks
            .iter()
            .any(|c| c.0.contains("alice@example.com"))
    );
}

#[test]
fn gate4_f2_json_with_over_8k_leading_whitespace_extracts_all_fields() {
    let ctx = ExtractContext::new(tight_governor());
    let mut data = vec![b' '; 9000];
    data.extend_from_slice(br#"{"email":"alice@example.com","password":"S3cr3tPass!"}"#);

    // RandomAccess
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&data);
    let outcome = JsonExtractor::new()
        .extract(
            &mut input,
            &ctx,
            &mut ads_extract::AttemptEmitter::new(&mut sink, None),
        )
        .unwrap();
    assert!(matches!(
        outcome,
        ExtractOutcome::Completed {
            estimated: false,
            ..
        }
    ));
    let (emails, passes, _, _) = scan_records_for_email_and_password(&sink.records);
    assert_eq!(
        (emails, passes),
        (1, 1),
        "RandomAccess missed fields after 9000 spaces"
    );

    // Sequential
    let mut cursor = io::Cursor::new(data.as_slice());
    let mut input = ExtractInput::from_sequential(&mut cursor, None);
    let mut sink = CapturingSink::default();
    let outcome = JsonExtractor::new()
        .extract(
            &mut input,
            &ctx,
            &mut ads_extract::AttemptEmitter::new(&mut sink, None),
        )
        .unwrap();
    assert!(matches!(
        outcome,
        ExtractOutcome::Completed {
            estimated: false,
            ..
        }
    ));
    let (emails, passes, _, _) = scan_records_for_email_and_password(&sink.records);
    assert_eq!(
        (emails, passes),
        (1, 1),
        "Sequential missed fields after 9000 spaces"
    );
}

#[test]
fn gate4_f3_utf16le_xml_via_registry_succeeds_without_corrupt() {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(tight_governor());
    let xml_str = "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n<users><user><email>alice@example.com</email><password>S3cr3tPass!</password></user><row email=\"bob@example.org\" password=\"Hunter2Pass!\"/></users>";
    let mut utf16le = vec![0xFF, 0xFE];
    for unit in xml_str.encode_utf16() {
        utf16le.extend_from_slice(&unit.to_le_bytes());
    }

    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&utf16le);
    let head = &utf16le[..utf16le.len().min(8192)];
    let outcome = registry
        .extract_with_escalation(
            &ProbeInfo::new(head).with_file_name("users.xml"),
            &mut input,
            &ctx,
            &mut sink,
        )
        .unwrap();
    assert!(matches!(
        outcome,
        ExtractRouteOutcome::Completed {
            encoding: Some(ref enc),
            ..
        } if enc.eq_ignore_ascii_case("UTF-16LE")
    ));
    let has_alice = sink
        .records
        .iter()
        .flatten()
        .any(|f| f.value == "alice@example.com")
        || sink
            .chunks
            .iter()
            .any(|c| c.0.contains("alice@example.com"));
    let has_bob = sink
        .records
        .iter()
        .flatten()
        .any(|f| f.value == "bob@example.org")
        || sink.chunks.iter().any(|c| c.0.contains("bob@example.org"));
    assert!(has_alice, "missing alice@example.com from UTF-16LE XML");
    assert!(has_bob, "missing bob@example.org from UTF-16LE XML");
}

#[test]
fn gate4_f4_json_fast_scan_truncation_flushes_preceding_fields_and_limits_depth() {
    let pad = "z".repeat(4096);
    let json =
        format!("{{\"email\":\"alice@example.com\",\"password\":\"Secret!\",\"pad\":\"{pad}\"}}");
    let fast_ctx = ExtractContext::new(tight_governor()).with_read_plan(ReadPlan::FastScan {
        seed: 1,
        num_windows: 1,
        window_size: 128,
    });
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(json.as_bytes());
    let outcome = JsonExtractor::new()
        .extract(
            &mut input,
            &fast_ctx,
            &mut ads_extract::AttemptEmitter::new(&mut sink, None),
        )
        .unwrap();
    assert!(matches!(
        outcome,
        ExtractOutcome::Completed {
            estimated: true,
            ..
        }
    ));
    let (emails, passes, _, _) = scan_records_for_email_and_password(&sink.records);
    assert_eq!(
        (emails, passes),
        (1, 1),
        "expected buffered email and password fields to flush on FastScan truncation"
    );

    // Excessive nesting depth must fail cleanly with Corrupt rather than overflowing the stack.
    let mut deep_json = "[".repeat(300);
    deep_json.push('1');
    deep_json.push_str(&"]".repeat(300));
    let ctx = ExtractContext::new(tight_governor());
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(deep_json.as_bytes());
    let res = JsonExtractor::new().extract(
        &mut input,
        &ctx,
        &mut ads_extract::AttemptEmitter::new(&mut sink, None),
    );
    assert!(matches!(res, Err(ExtractError::Corrupt(_))));
}

#[test]
fn gate4_f5_fast_scan_estimated_reflects_actual_truncation_across_all_formats() {
    let budget_ctx = ExtractContext::new(tight_governor()).with_read_plan(ReadPlan::FastScan {
        seed: 1,
        num_windows: 2,
        window_size: 2048,
    });

    // Small inputs well under the 4096-byte budget must report estimated == false.
    let small_cases: &[(&str, &[u8])] = &[
        ("small.json", br#"{"email":"a@b.com","password":"Secret!"}"#),
        (
            "small.jsonl",
            b"{\"email\":\"a@b.com\"}\n{\"email\":\"c@d.com\"}\n",
        ),
        ("small.yaml", b"---\nemail: a@b.com\npassword: Secret!\n"),
        (
            "small.xml",
            b"<users><user><email>a@b.com</email></user></users>",
        ),
        (
            "small.html",
            b"<!DOCTYPE html><html><body><p>a@b.com</p></body></html>",
        ),
    ];

    let registry = ExtractorRegistry::with_builtin_extractors();
    for (name, bytes) in small_cases {
        // RandomAccess
        let mut sink = CapturingSink::default();
        let mut input = ExtractInput::from_slice(bytes);
        let outcome = registry
            .extract_with_escalation(
                &ProbeInfo::new(bytes).with_file_name(name),
                &mut input,
                &budget_ctx,
                &mut sink,
            )
            .unwrap();
        assert!(
            matches!(
                outcome,
                ExtractRouteOutcome::Completed {
                    estimated: false,
                    ..
                }
            ),
            "expected estimated: false for small RandomAccess {name}, got {outcome:?}"
        );

        // Sequential
        let mut cursor = io::Cursor::new(*bytes);
        let mut input = ExtractInput::from_sequential(&mut cursor, None);
        let mut sink = CapturingSink::default();
        let outcome = registry
            .extract_with_escalation(
                &ProbeInfo::new(bytes).with_file_name(name),
                &mut input,
                &budget_ctx,
                &mut sink,
            )
            .unwrap();
        assert!(
            matches!(
                outcome,
                ExtractRouteOutcome::Completed {
                    estimated: false,
                    ..
                }
            ),
            "expected estimated: false for small Sequential {name}, got {outcome:?}"
        );
    }

    // Exact-budget inputs (length == cap == 128) must also report estimated == false.
    let exact_ctx = ExtractContext::new(tight_governor()).with_read_plan(ReadPlan::FastScan {
        seed: 1,
        num_windows: 1,
        window_size: 128,
    });
    let mut exact_html = b"<!DOCTYPE html><html><body><p>".to_vec();
    exact_html.resize(128 - b"</p></body></html>".len(), b'a');
    exact_html.extend_from_slice(b"</p></body></html>");
    assert_eq!(exact_html.len(), 128);
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&exact_html);
    let outcome = HtmlExtractor::new()
        .extract(
            &mut input,
            &exact_ctx,
            &mut ads_extract::AttemptEmitter::new(&mut sink, None),
        )
        .unwrap();
    assert!(matches!(
        outcome,
        ExtractOutcome::Completed {
            estimated: false,
            ..
        }
    ));

    // Large inputs (> 256-byte budget) must report estimated == true.
}

#[test]
fn gate4_f5_fast_scan_estimated_is_true_when_inputs_exceed_budget() {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let tiny_budget_ctx =
        ExtractContext::new(tight_governor()).with_read_plan(ReadPlan::FastScan {
            seed: 1,
            num_windows: 1,
            window_size: 256,
        });
    let big_json = format!("{{\"items\":[{}]}}", vec!["\"x\""; 400].join(","));
    let big_jsonl = "{\"email\":\"a@b.com\"}\n".repeat(400);
    let big_yaml = format!("---\nitems:\n{}", "  - a: b\n".repeat(400));
    let big_xml = format!("<root>{}</root>", "<a>b</a>".repeat(400));
    let big_html = format!("<!DOCTYPE html><body>{}</body>", "<p>hello</p>".repeat(400));
    for (name, bytes) in [
        ("big.json", big_json.as_bytes()),
        ("big.jsonl", big_jsonl.as_bytes()),
        ("big.yaml", big_yaml.as_bytes()),
        ("big.xml", big_xml.as_bytes()),
        ("big.html", big_html.as_bytes()),
    ] {
        let mut cursor = io::Cursor::new(bytes);
        let mut input = ExtractInput::from_sequential(&mut cursor, None);
        let mut sink = CapturingSink::default();
        let outcome = registry
            .extract_with_escalation(
                &ProbeInfo::new(&bytes[..bytes.len().min(8192)]).with_file_name(name),
                &mut input,
                &tiny_budget_ctx,
                &mut sink,
            )
            .unwrap();
        assert!(
            matches!(
                outcome,
                ExtractRouteOutcome::Completed {
                    estimated: true,
                    ..
                }
            ),
            "expected estimated: true for oversized Sequential {name}, got {outcome:?}"
        );
    }
}

#[test]
fn gate4_minors_f6_f7_f9_f10_regressions() {
    let ctx = ExtractContext::new(tight_governor());
    let registry = ExtractorRegistry::with_builtin_extractors();

    // F6: Giant XML text node (> 64 KiB) emits base_offset: None and valid pending FileByteRange
    let mut big_xml = String::from("<root><bio>");
    let first_part = "a".repeat(60 * 1024);
    let second_part = "b".repeat(10 * 1024);
    big_xml.push_str(&first_part);
    big_xml.push_str("&amp;");
    big_xml.push_str(&second_part);
    big_xml.push_str("</bio></root>");
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(big_xml.as_bytes());
    XmlExtractor::new()
        .extract(
            &mut input,
            &ctx,
            &mut ads_extract::AttemptEmitter::new(&mut sink, None),
        )
        .unwrap();
    assert!(
        sink.chunks.len() >= 2,
        "expected spilled giant XML text chunks"
    );
    assert!(
        sink.chunks.iter().all(|c| c.2.is_none()),
        "expected base_offset: None"
    );
    assert!(
        sink.chunks[0].1.iter().any(|seg| matches!(
            seg,
            LocatorSegment::FileByteRange { start, end } if *start < 64 && *end > *start
        )),
        "expected pending chunk FileByteRange to start at text start, got {:?}",
        sink.chunks[0].1
    );

    // F7: Sequential JSONL with UTF-8 BOM accounts for 3-byte BOM in FileByteRange and Progress
    let bom_jsonl =
        b"\xEF\xBB\xBF{\"email\":\"alice@example.com\"}\n{\"email\":\"bob@example.org\"}\n";
    let mut cursor = io::Cursor::new(bom_jsonl.as_slice());
    let mut input = ExtractInput::from_sequential(&mut cursor, None);
    let mut sink = CapturingSink::default();
    JsonExtractor::new()
        .extract(
            &mut input,
            &ctx,
            &mut ads_extract::AttemptEmitter::new(&mut sink, None),
        )
        .unwrap();
    assert!(
        sink.records[0][0]
            .locator_segments
            .contains(&LocatorSegment::FileByteRange { start: 3, end: 32 })
    );
    let total_progress: u64 = sink.progress.iter().sum();
    assert_eq!(total_progress, bom_jsonl.len() as u64);

    // F9: Markdown / text/plain starting with <table> must NOT be hijacked by HtmlExtractor
    let md_table = b"<table><tr><th>Name</th></tr></table>\n# README\n";
    assert_eq!(
        HtmlExtractor::new().probe(&ProbeInfo::new(md_table).with_file_name("README.md")),
        ProbeMatch::None
    );
    assert_eq!(
        HtmlExtractor::new().probe(&ProbeInfo::new(md_table).with_mime_hint("text/plain")),
        ProbeMatch::None
    );
    assert_eq!(
        HtmlExtractor::new().probe(&ProbeInfo::new(md_table).with_mime_hint("text/markdown")),
        ProbeMatch::None
    );
    assert_eq!(
        registry.escalation_chain(&ProbeInfo::new(md_table).with_file_name("README.md"))[0]
            .capabilities
            .id,
        "builtin.text"
    );

    // F10: Unclosed <textarea> in HTML flushes in finish()
    let unclosed_textarea =
        b"<!DOCTYPE html><html><body><form><textarea name=\"password\">Hunter2Pass!";
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(unclosed_textarea);
    HtmlExtractor::new()
        .extract(
            &mut input,
            &ctx,
            &mut ads_extract::AttemptEmitter::new(&mut sink, None),
        )
        .unwrap();
    assert!(
        sink.records
            .iter()
            .flatten()
            .any(|f| f.name == "password" && f.value == "Hunter2Pass!"),
        "expected unclosed <textarea> value to flush in finish()"
    );
}

fn encode_utf16(s: &str, big_endian: bool, with_bom: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len().saturating_mul(2) + 2);
    if with_bom {
        out.extend_from_slice(if big_endian {
            &[0xFE, 0xFF]
        } else {
            &[0xFF, 0xFE]
        });
    }
    for u in s.encode_utf16() {
        out.extend_from_slice(&if big_endian {
            u.to_be_bytes()
        } else {
            u.to_le_bytes()
        });
    }
    out
}

#[allow(clippy::too_many_lines)]
#[test]
fn utf16le_and_utf16be_json_and_jsonl_probe_extract_and_fast_scan() {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(tight_governor());
    let json_text = r#"{"email":"alice@example.com","password":"S3cr3tPass!"}"#;

    for (big_endian, with_bom, expected_enc) in [
        (false, true, "UTF-16LE"),
        (false, false, "UTF-16LE"),
        (true, true, "UTF-16BE"),
        (true, false, "UTF-16BE"),
    ] {
        let bytes = encode_utf16(json_text, big_endian, with_bom);
        let probe = ProbeInfo::new(&bytes[..bytes.len().min(8192)]);
        assert_eq!(
            JsonExtractor::new().probe(&probe),
            ProbeMatch::Magic,
            "JSON probe failed for {expected_enc} bom={with_bom}"
        );
        assert_eq!(
            registry.escalation_chain(&probe)[0].capabilities.id,
            "builtin.json"
        );

        // RandomAccess
        let mut sink = CapturingSink::default();
        let mut input = ExtractInput::from_slice(&bytes);
        let outcome = JsonExtractor::new()
            .extract(
                &mut input,
                &ctx,
                &mut ads_extract::AttemptEmitter::new(&mut sink, None),
            )
            .unwrap();
        assert!(
            matches!(
                outcome,
                ExtractOutcome::Completed {
                    estimated: false,
                    encoding: Some(ref enc),
                    ..
                } if enc.eq_ignore_ascii_case(expected_enc)
            ),
            "unexpected outcome for {expected_enc} bom={with_bom}: {outcome:?}"
        );
        let (emails, passes, _, _) = scan_records_for_email_and_password(&sink.records);
        assert_eq!((emails, passes), (1, 1));
        assert!(sink.records.iter().flatten().any(|f| {
            f.locator_segments.contains(&LocatorSegment::JsonPath {
                path: String::from("$.email"),
            })
        }));

        // Sequential
        let mut cursor = io::Cursor::new(bytes.as_slice());
        let mut input = ExtractInput::from_sequential(&mut cursor, None);
        let mut sink = CapturingSink::default();
        let outcome = JsonExtractor::new()
            .extract(
                &mut input,
                &ctx,
                &mut ads_extract::AttemptEmitter::new(&mut sink, None),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(ref enc),
                ..
            } if enc.eq_ignore_ascii_case(expected_enc)
        ));
        let (emails, passes, _, _) = scan_records_for_email_and_password(&sink.records);
        assert_eq!((emails, passes), (1, 1));
    }

    // UTF-16LE / UTF-16BE JSONL (Sequential + RandomAccess + FastScan)
    let mut jsonl_lines = String::new();
    for i in 0..80 {
        let _ = writeln!(
            jsonl_lines,
            r#"{{"email":"u{i}@example.com","password":"SecretPass!{i}","pad":"{}"}}"#,
            "p".repeat(64)
        );
    }
    for (big_endian, with_bom, expected_enc) in [
        (false, true, "UTF-16LE"),
        (false, false, "UTF-16LE"),
        (true, true, "UTF-16BE"),
    ] {
        let bytes = encode_utf16(&jsonl_lines, big_endian, with_bom);
        let probe =
            ProbeInfo::new(&bytes[..bytes.len().min(8192)]).with_total_len(bytes.len() as u64);
        assert_eq!(
            JsonExtractor::new().probe(&probe),
            ProbeMatch::Magic,
            "JSONL probe failed for {expected_enc} bom={with_bom}"
        );

        // Full Sequential
        let mut cursor = io::Cursor::new(bytes.as_slice());
        let mut input = ExtractInput::from_sequential(&mut cursor, None);
        let mut sink = CapturingSink::default();
        let outcome = JsonExtractor::new()
            .extract(
                &mut input,
                &ctx,
                &mut ads_extract::AttemptEmitter::new(&mut sink, None),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(ref enc),
                ..
            } if enc.eq_ignore_ascii_case(expected_enc)
        ));
        assert_eq!(sink.records.len(), 80);
        let bom_len = if with_bom { 2u64 } else { 0u64 };
        assert!(sink.records[0][0].locator_segments.iter().any(|seg| {
            matches!(seg, LocatorSegment::FileByteRange { start, end } if *start == bom_len && *end > *start)
        }));
        assert!(
            sink.records[0][0]
                .locator_segments
                .contains(&LocatorSegment::JsonPath {
                    path: String::from("$[0].email"),
                })
        );

        // RandomAccess FastScan
        let fast_ctx = ExtractContext::new(tight_governor()).with_read_plan(ReadPlan::FastScan {
            seed: 7,
            num_windows: 2,
            window_size: 1024,
        });
        let mut sink = CapturingSink::default();
        let mut input = ExtractInput::from_slice(&bytes);
        let outcome = JsonExtractor::new()
            .extract(
                &mut input,
                &fast_ctx,
                &mut ads_extract::AttemptEmitter::new(&mut sink, None),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            ExtractOutcome::Completed {
                estimated: true,
                encoding: Some(ref enc),
                ..
            } if enc.eq_ignore_ascii_case(expected_enc)
        ));
        assert_ne!(sink.records.len(), 0);
        assert!(sink.records.len() < 80);
    }
}

#[allow(clippy::too_many_lines)]
#[test]
fn nested_keyless_arrays_group_rows_into_record_batches_while_root_1d_array_stays_text_chunks() {
    let ctx = ExtractContext::new(tight_governor());
    let mut email_scoring = make_scoring(-2.0, 0.5, 1.0, 0, 0);
    email_scoring.full_cell_llr = 2.0;

    let mut pass_scoring = make_scoring(-3.5, 0.5, 1.0, 0, 0);
    pass_scoring.full_cell_llr = 1.5;
    pass_scoring
        .peer_detector_weights
        .insert("pii.email".to_owned(), 2.0);

    let dets = [
        DetSpec {
            key: "pii.email",
            category: "pii",
            jurisdiction: "global",
            pattern: r"[a-zA-Z0-9._%+-]{2,20}@[a-zA-Z0-9.-]{2,20}\.[a-zA-Z]{2,6}",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
            normalizer: Normalizer::Raw,
            validators: vec![],
            recognizer: RecognizerSpec::Regex,
            scoring: email_scoring,
        },
        DetSpec {
            key: "auth.password",
            category: "secret",
            jurisdiction: "global",
            pattern: r#"[^\s"':;<>]{6,64}"#,
            boundary: BoundaryRule::default(),
            normalizer: Normalizer::Raw,
            validators: vec![],
            recognizer: RecognizerSpec::CellValueOnly,
            scoring: pass_scoring,
        },
    ];
    let (container, trust) = build_pack_bytes(&dets);
    let pack = Arc::new(Pack::from_bytes(&container, &trust, &PackLoadLimits::default()).unwrap());
    let engine = RustEngine::new();
    let plan = engine.compile_pack(pack, &BTreeSet::new()).unwrap();
    let mut scratch = engine.new_scratch(&plan, ScratchBudget::default()).unwrap();

    let count_cell_hits = |records: &[Vec<OwnedRecordField>], scratch: &mut _| -> (usize, usize) {
        let mut emails = 0usize;
        let mut passes = 0usize;
        for batch in records {
            let borrowed: Vec<RecordField<'_>> = batch
                .iter()
                .map(OwnedRecordField::as_detect_field)
                .collect();
            let out = scan_record(&plan, scratch, &borrowed, None).unwrap();
            for f in out.findings {
                if f.detector_key == "pii.email" {
                    emails += 1;
                } else if f.detector_key == "auth.password" {
                    passes += 1;
                }
            }
        }
        (emails, passes)
    };

    // 1. Root 2D array [[...], [...]] -> row-by-row RecordBatch with name = ""
    let arr_2d = br#"[["alice@example.com","S3cr3tPass!"],["bob@example.org","Hunter2Pass!"]]"#;
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(arr_2d);
    JsonExtractor::new()
        .extract(
            &mut input,
            &ctx,
            &mut ads_extract::AttemptEmitter::new(&mut sink, None),
        )
        .unwrap();
    assert_eq!(
        sink.records.len(),
        2,
        "expected 2 row RecordBatches for [[...]]"
    );
    assert_eq!(sink.chunks.len(), 0);
    assert_eq!(sink.records[0].len(), 2);
    assert!(sink.records[0].iter().all(|f| f.name.is_empty()));
    assert!(
        sink.records[0][0]
            .locator_segments
            .contains(&LocatorSegment::JsonPath {
                path: String::from("$[0][0]"),
            })
    );
    assert!(
        sink.records[1][1]
            .locator_segments
            .contains(&LocatorSegment::JsonPath {
                path: String::from("$[1][1]"),
            })
    );
    assert_eq!(count_cell_hits(&sink.records, &mut scratch), (2, 2));

    // 2. Object-wrapped 2D array {"rows": [[...], [...]]} -> row-by-row RecordBatch with name = ""
    let obj_2d =
        br#"{"rows":[["alice@example.com","S3cr3tPass!"],["bob@example.org","Hunter2Pass!"]]}"#;
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(obj_2d);
    JsonExtractor::new()
        .extract(
            &mut input,
            &ctx,
            &mut ads_extract::AttemptEmitter::new(&mut sink, None),
        )
        .unwrap();
    assert_eq!(
        sink.records.len(),
        2,
        "expected 2 row RecordBatches for rows:[[...]]"
    );
    assert!(sink.records[0].iter().all(|f| f.name.is_empty()));
    assert!(
        sink.records[0][0]
            .locator_segments
            .contains(&LocatorSegment::JsonPath {
                path: String::from("$.rows[0][0]"),
            })
    );
    assert_eq!(count_cell_hits(&sink.records, &mut scratch), (2, 2));

    // 3. JSONL top-level arrays ["...", "..."]\n["...", "..."]\n -> row RecordBatch with name = ""
    let jsonl_rows =
        b"[\"alice@example.com\",\"S3cr3tPass!\"]\n[\"bob@example.org\",\"Hunter2Pass!\"]\n";
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(jsonl_rows);
    JsonExtractor::new()
        .extract(
            &mut input,
            &ctx,
            &mut ads_extract::AttemptEmitter::new(&mut sink, None),
        )
        .unwrap();
    assert_eq!(
        sink.records.len(),
        2,
        "expected 2 row RecordBatches for JSONL [...]"
    );
    assert!(sink.records[0].iter().all(|f| f.name.is_empty()));
    assert!(
        sink.records[1][1]
            .locator_segments
            .contains(&LocatorSegment::JsonPath {
                path: String::from("$[1][1]"),
            })
    );
    assert_eq!(count_cell_hits(&sink.records, &mut scratch), (2, 2));

    // 4. Flat 1D root array ["p1", "p2"] must remain isolated TextChunks (is_cell = false)
    let flat_1d = br#"["alice@example.com","S3cr3tPass!"]"#;
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(flat_1d);
    JsonExtractor::new()
        .extract(
            &mut input,
            &ctx,
            &mut ads_extract::AttemptEmitter::new(&mut sink, None),
        )
        .unwrap();
    assert!(
        sink.records.is_empty(),
        "flat 1D root array must NOT emit RecordBatch: {:?}",
        sink.records
    );
    assert_eq!(sink.chunks.len(), 2);
    for (chunk_text, _, _, _) in &sink.chunks {
        let out = scan_text(&plan, &mut scratch, chunk_text, None).unwrap();
        assert_eq!(
            out.findings.len(),
            0,
            "1D root array element must not trigger full_cell_llr/CellValueOnly: {chunk_text}"
        );
    }
}

#[test]
fn xml_prose_leaves_emit_text_chunks_and_isolate_from_record_batches() {
    let ctx = ExtractContext::new(tight_governor());
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<document xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
  <user><email>alice@example.com</email><password>S3cr3tPass!</password></user>
  <item>before_para</item>
  <paragraph>First prose paragraph</paragraph>
  <para>Second prose para</para>
  <p>Third prose p</p>
  <text:p>Fourth namespaced p</text:p>
  <P>Fifth uppercase P</P>
  <p id="attr_p">With attr stays record</p>
  <paragraph>With child <b>bold</b></paragraph>
  <note>Domain note stays record</note>
</document>"#;

    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(xml);
    XmlExtractor::new()
        .extract(
            &mut input,
            &ctx,
            &mut ads_extract::AttemptEmitter::new(&mut sink, None),
        )
        .unwrap();

    // All 5 plain prose leaves must be emitted as TextChunks with indexed JsonPath.
    let chunk_paths: Vec<(&str, &str)> = sink
        .chunks
        .iter()
        .map(|(text, segs, _, _)| {
            let path = segs
                .iter()
                .find_map(|s| match s {
                    LocatorSegment::JsonPath { path } => Some(path.as_str()),
                    _ => None,
                })
                .expect("JsonPath on XML TextChunk");
            (text.as_str(), path)
        })
        .collect();
    assert_eq!(
        chunk_paths,
        vec![
            ("First prose paragraph", "$.document.paragraph[0]"),
            ("Second prose para", "$.document.para[0]"),
            ("Third prose p", "$.document.p[0]"),
            ("Fourth namespaced p", "$.document.p[1]"),
            ("Fifth uppercase P", "$.document.P[0]"),
        ]
    );

    // <item>before_para</item> must have been flushed into its RecordBatch BEFORE <paragraph>
    // (isolated from trailing <note>), and domain tags stay in RecordBatch.
    assert!(
        sink.records.iter().any(|batch| {
            batch
                .iter()
                .any(|f| f.name == "item" && f.value == "before_para")
                && batch.iter().all(|f| f.name != "note")
        }),
        "expected parent <item> to flush before prose leaf: {:?}",
        sink.records
    );
    let (emails, passes, _, _) = scan_records_for_email_and_password(&sink.records);
    assert_eq!((emails, passes), (1, 1));
    assert!(
        sink.records
            .iter()
            .flatten()
            .any(|f| f.name == "note" && f.value == "Domain note stays record")
    );
    assert!(
        sink.records
            .iter()
            .flatten()
            .any(|f| f.name == "p" && f.value == "With attr stays record")
    );
}

#[test]
fn oversized_jsonl_fast_scan_flushes_fields_and_preserves_io_errors() {
    struct FailAtReader<'a> {
        data: &'a [u8],
        pos: usize,
        fail_at: usize,
        kind: io::ErrorKind,
    }

    impl Read for FailAtReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.fail_at {
                return Err(io::Error::new(self.kind, "injected i/o error"));
            }
            let avail = &self.data[self.pos..self.data.len().min(self.fail_at)];
            let n = avail.len().min(buf.len()).min(8192);
            buf[..n].copy_from_slice(&avail[..n]);
            self.pos += n;
            Ok(n)
        }
    }

    let pad_utf8 = "z".repeat(4 * 1024 * 1024 + 32 * 1024);
    let tail_utf8 = "t".repeat(64 * 1024);
    let oversized_utf8 = format!(
        "{{\"a\":\"1\"}}\n{{\"pad\":\"{pad_utf8}\",\"email\":\"alice@example.com\",\"password\":\"S3cr3tPass!\",\"tail\":\"{tail_utf8}\"}}\n"
    );
    let pad_u16 = "z".repeat(2 * 1024 * 1024 + 16 * 1024);
    let tail_u16 = "t".repeat(32 * 1024);
    let oversized_u16_str = format!(
        "{{\"a\":\"1\"}}\n{{\"pad\":\"{pad_u16}\",\"email\":\"alice@example.com\",\"password\":\"S3cr3tPass!\",\"tail\":\"{tail_u16}\"}}\n"
    );
    let oversized_u16 = encode_utf16(&oversized_u16_str, false, true);

    let fast_ctx = ExtractContext::new(tight_governor()).with_read_plan(ReadPlan::FastScan {
        seed: 1,
        num_windows: 1,
        window_size: 4 * 1024 * 1024 + 64 * 1024,
    });

    // 1. FastScan truncation inside >4 MiB JSONL line must flush buffered email/password fields.
    for (label, bytes) in [
        ("utf8", oversized_utf8.as_bytes()),
        ("utf16le", oversized_u16.as_slice()),
    ] {
        let mut cursor = io::Cursor::new(bytes);
        let mut input = ExtractInput::from_sequential(&mut cursor, None);
        let mut sink = CapturingSink::default();
        let outcome = JsonExtractor::new()
            .extract(
                &mut input,
                &fast_ctx,
                &mut AttemptEmitter::new(&mut sink, None),
            )
            .unwrap_or_else(|e| panic!("FastScan truncation failed for {label}: {e:?}"));
        assert!(
            matches!(
                outcome,
                ExtractOutcome::Completed {
                    estimated: true,
                    ..
                }
            ),
            "expected estimated: true for truncated oversized {label}: {outcome:?}"
        );
        let (emails, passes, _, _) = scan_records_for_email_and_password(&sink.records);
        assert_eq!(
            (emails, passes),
            (1, 1),
            "lost fields on truncated oversized JSONL line for {label}"
        );
    }

    // 2. PermissionDenied inside OversizedLineReader must propagate as Aborted(PermissionDenied), not Corrupt.
    let ctx = ExtractContext::new(tight_governor());
    for (label, bytes) in [
        ("utf8", oversized_utf8.as_bytes()),
        ("utf16le", oversized_u16.as_slice()),
    ] {
        let mut reader = FailAtReader {
            data: bytes,
            pos: 0,
            fail_at: 4 * 1024 * 1024 + 32 * 1024,
            kind: io::ErrorKind::PermissionDenied,
        };
        let mut input = ExtractInput::from_sequential(&mut reader, None);
        let mut sink = CapturingSink::default();
        let res = JsonExtractor::new().extract(
            &mut input,
            &ctx,
            &mut AttemptEmitter::new(&mut sink, None),
        );
        assert_eq!(
            res,
            Err(ExtractError::Aborted(ads_sink::ErrorKind::PermissionDenied)),
            "expected PermissionDenied to be preserved for {label}, got {res:?}"
        );
    }
}
