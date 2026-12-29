use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use ads_detect::{DetectionPlan, PlanOptions, ScanProfile, UserSignature, scan_text_with_profile};
use ads_mask::MaskConfig;
use ads_pack::{ADSPACK_MAGIC, Pack, PackLoadLimits, TrustStore, compute_pack_key_id};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_reveal::{
    ContextDisplayMode, FlatFileLocatorResolver, FlatFileRewriter, FormatRewriter, KeyLookup,
    KeyStore, LedgerMasterKey, LocatorResolver, MaskDispatcher, MaskItem, MaskOptions, MaskOutcome,
    OnDemandReveal, ResolveLocatorRequest, ResolveOutcome, ResolvedContextMeta,
    ResolvedLocatorSpan, RevealContextOutcome, RevealContextRequest, RevealContextService,
    RevealOutcome, RevealRequest, SpanVerifyStatus, UserSigBoundary,
};
use ads_types::{
    Locator, LocatorSegment, NORMALIZER_VERSION_V1, Normalizer, ObjectFlags, Severity,
};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tempfile::tempdir;
use zeroize::Zeroizing;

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
    // SNILS requires HighRecall on flat windows without column header (`sigmoid(1.0) ≈ 0.73 < 0.85`).
    let snils_det = cbor_detector(
        "ru.gov.snils",
        r"\d{3}-\d{3}-\d{3}[ -]\d{2}",
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        Normalizer::DigitsOnly,
        &[ValidatorSpec::NotDegenerate],
        -2.0,
        0.85,
        Some(0.5),
        3.0,
        MaskConfig::redact('*'),
    );
    let pack = build_signed_pack(&[card_det, snils_det]);

    let options = PlanOptions {
        user_signatures: vec![UserSignature {
            key: String::from("user.sig.fio"),
            literal: String::from("Иванов Иван Иванович"),
            severity: Severity::High,
            boundary_mode: UserSigBoundary::WholeWord,
            case_insensitive: true,
            mask_default: MaskConfig::redact('*'),
        }],
        ..PlanOptions::default()
    };

    Arc::new(
        DetectionPlan::from_sources_with_options(
            [(ads_pack::PackSourceKind::Builtin, pack)],
            &BTreeSet::new(),
            &options,
        )
        .expect("valid detection plan"),
    )
}

fn encode_cp1251(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for ch in s.chars() {
        let b = match ch {
            '\u{0000}'..='\u{007F}' => ch as u8,
            'Ё' => 0xA8,
            'ё' => 0xB8,
            'А'..='Я' => 0xC0 + u8::try_from(ch as u32 - 'А' as u32).unwrap(),
            'а'..='я' => 0xE0 + u8::try_from(ch as u32 - 'а' as u32).unwrap(),
            other => panic!("unsupported CP1251 test char: {other:?}"),
        };
        out.push(b);
    }
    out
}

fn encode_utf16le_with_bom(s: &str) -> Vec<u8> {
    let mut out = vec![0xFF, 0xFE];
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

#[test]
fn reveal_context_modes_protect_neighboring_pii_and_support_raw_with_key_check() {
    let dir = tempdir().expect("tempdir");
    let csv_line = "Иванов Иван Иванович,4276-3800-1234-5679,112-233-445 95\n";
    let csv_path = dir.path().join("row.csv");
    fs::write(&csv_path, csv_line.as_bytes()).unwrap();

    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x11u8; 32]);

    // Sanity check: HighRecall detects SNILS on flat text while Balanced skips it.
    let mut scratch =
        ads_detect::DetectionScratch::new(&plan, ads_detect::ScratchBudget::default()).unwrap();
    let balanced_out =
        scan_text_with_profile(&plan, &mut scratch, csv_line, ScanProfile::Balanced, None).unwrap();
    assert!(
        !balanced_out
            .findings
            .iter()
            .any(|f| f.detector_key == "ru.gov.snils")
    );
    let hr_out =
        scan_text_with_profile(&plan, &mut scratch, csv_line, ScanProfile::HighRecall, None)
            .unwrap();
    assert!(
        hr_out
            .findings
            .iter()
            .any(|f| f.detector_key == "ru.gov.snils")
    );

    let card_start = csv_line.find("4276-3800-1234-5679").unwrap() as u64;
    let card_end = card_start + "4276-3800-1234-5679".len() as u64;
    let card_loc = Locator::file_byte_range("file:///row.csv", card_start, card_end);
    let card_hmac = key.compute_value_hmac(
        "global.payment.card",
        NORMALIZER_VERSION_V1,
        b"4276380012345679",
    );

    let service = RevealContextService::new(Arc::clone(&plan));
    let default_req = RevealContextRequest::new(
        &csv_path,
        &card_loc,
        "global.payment.card",
        *key.key_id(),
        card_hmac,
    );
    assert_eq!(default_req.mode, ContextDisplayMode::MaskAllFindings);

    assert_mask_all_and_target_only(&service, &default_req, &key);
    assert_raw_mode_and_missing_key(&service, &default_req, &key, csv_line);
}

fn assert_mask_all_and_target_only(
    service: &RevealContextService,
    default_req: &RevealContextRequest<'_>,
    key: &LedgerMasterKey,
) {
    let masked_all = service.reveal_context(default_req, key);
    let dbg_str = format!("{masked_all:?}");
    assert!(!dbg_str.contains("Иванов"));
    assert!(!dbg_str.contains("4276-3800"));
    assert!(!dbg_str.contains("112-233-445"));

    match masked_all {
        RevealContextOutcome::Revealed {
            snippet,
            matched_value,
            masked_preview,
            status,
            mode,
            ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert_eq!(mode, ContextDisplayMode::MaskAllFindings);
            assert_eq!(matched_value, None);
            assert_eq!(masked_preview, "4276-****-****-5679");
            assert!(snippet.contains("4276-****-****-5679"));
            assert!(!snippet.contains("Иванов"));
            assert!(!snippet.contains("3800-1234"));
            assert!(!snippet.contains("112-233-445 95"));
            assert!(!snippet.contains("112-233"));
        }
        other => panic!("expected Revealed in MaskAllFindings, got {other:?}"),
    }

    let mut target_only_req = default_req.clone();
    target_only_req.mode = ContextDisplayMode::MaskTargetOnly;
    match service.reveal_context(&target_only_req, key) {
        RevealContextOutcome::Revealed {
            snippet,
            matched_value,
            masked_preview,
            status,
            mode,
            ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert_eq!(mode, ContextDisplayMode::MaskTargetOnly);
            assert_eq!(matched_value, None);
            assert_eq!(masked_preview, "4276-****-****-5679");
            assert!(snippet.contains("Иванов Иван Иванович"));
            assert!(snippet.contains("4276-****-****-5679"));
            assert!(snippet.contains("112-233-445 95"));
        }
        other => panic!("expected Revealed in MaskTargetOnly, got {other:?}"),
    }
}

fn assert_raw_mode_and_missing_key(
    service: &RevealContextService,
    default_req: &RevealContextRequest<'_>,
    key: &LedgerMasterKey,
    expected_raw: &str,
) {
    let mut raw_req = default_req.clone();
    raw_req.mode = ContextDisplayMode::Raw;
    match service.reveal_context(&raw_req, key) {
        RevealContextOutcome::Revealed {
            snippet,
            matched_value,
            masked_preview,
            status,
            mode,
            ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert_eq!(mode, ContextDisplayMode::Raw);
            assert_eq!(
                matched_value,
                Some(Zeroizing::new(String::from("4276-3800-1234-5679")))
            );
            assert_eq!(masked_preview, "4276-****-****-5679");
            assert_eq!(snippet.as_str(), expected_raw);
        }
        other => panic!("expected Revealed in Raw mode, got {other:?}"),
    }

    let empty_keys = KeyStore::new();
    assert_eq!(
        service.reveal_context(&raw_req, &empty_keys),
        RevealContextOutcome::KeyUnavailable
    );
}

#[test]
fn mask_all_findings_edge_protection_masks_partial_neighbor_at_radius_boundary() {
    let dir = tempdir().expect("tempdir");
    // Radius = 12 chars on each side of the target card.
    // Neighboring SNILS "112-233-445 95" starts 6 chars after the target card:
    // chars 0..6 = ", текст" -> wait, let's place 6 filler chars + SNILS (14 chars):
    // Only the first 6 chars of SNILS ("112-23") fall inside +12 chars; the tail ("3-445 95") is outside!
    // Left side also has user signature "Иванов Иван Иванович" straddling the -12 char boundary.
    let content = "начало Иванов Иван Иванович abcd4276-3800-1234-5679 xyz12 112-233-445 95 конец";
    let path = dir.path().join("edge.txt");
    fs::write(&path, content.as_bytes()).unwrap();

    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x12u8; 32]);
    let card_start = content.find("4276-3800-1234-5679").unwrap() as u64;
    let card_end = card_start + "4276-3800-1234-5679".len() as u64;
    let loc = Locator::file_byte_range("file:///edge.txt", card_start, card_end);
    let card_hmac = key.compute_value_hmac(
        "global.payment.card",
        NORMALIZER_VERSION_V1,
        b"4276380012345679",
    );

    let service = RevealContextService::new(plan);
    let mut req =
        RevealContextRequest::new(&path, &loc, "global.payment.card", *key.key_id(), card_hmac);
    req.context_radius_chars = 12;

    match service.reveal_context(&req, &key) {
        RevealContextOutcome::Revealed {
            snippet,
            matched_value,
            status,
            ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert_eq!(matched_value, None);
            // Both partial edge PIIs must be completely masked in the sliced snippet:
            assert!(
                !snippet.contains("Иванович"),
                "left edge leaked: {snippet:?}"
            );
            assert!(!snippet.contains("Иван"), "left edge leaked: {snippet:?}");
            assert!(!snippet.contains("112"), "right edge leaked: {snippet:?}");
            assert!(!snippet.contains("23"), "right edge leaked: {snippet:?}");
            assert!(snippet.contains("4276-****-****-5679"));
            assert!(snippet.contains("******* abcd"));
            assert!(snippet.contains(" xyz12 *****"));
        }
        other => panic!("expected Revealed, got {other:?}"),
    }
}

#[test]
fn flat_resolver_and_context_service_support_cp1251_and_utf16le_bom() {
    let dir = tempdir().expect("tempdir");
    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x13u8; 32]);
    let card_hmac = key.compute_value_hmac(
        "global.payment.card",
        NORMALIZER_VERSION_V1,
        b"4276380012345679",
    );

    let text = "Иванов Иван Иванович; 4276-3800-1234-5679; 112-233-445 95";
    let service = RevealContextService::new(Arc::clone(&plan));
    let resolver = FlatFileLocatorResolver;

    // 1. CP1251
    let cp1251_bytes = encode_cp1251(text);
    let cp1251_path = dir.path().join("cp1251.csv");
    fs::write(&cp1251_path, &cp1251_bytes).unwrap();
    let cp_prefix_len = encode_cp1251("Иванов Иван Иванович; ").len() as u64;
    let cp_card_end = cp_prefix_len + "4276-3800-1234-5679".len() as u64;
    let cp_loc = Locator::file_byte_range("file:///cp1251.csv", cp_prefix_len, cp_card_end);

    let mut resolve_req = ResolveLocatorRequest::new(
        &cp1251_path,
        &cp_loc,
        "global.payment.card",
        *key.key_id(),
        card_hmac,
    );
    resolve_req.encoding = Some(String::from("CP1251"));
    match resolver.resolve(&resolve_req, service.catalog(), &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), "4276-3800-1234-5679");
            assert_eq!(
                &span.context_window[span.match_range_in_window.clone()],
                span.matched_value.as_str()
            );
            let span_dbg = format!("{span:?}");
            assert!(!span_dbg.contains("Иванов"));
            assert!(!span_dbg.contains("4276-3800"));
        }
        other => panic!("expected Resolved for CP1251, got {other:?}"),
    }

    let mut ctx_req = RevealContextRequest::new(
        &cp1251_path,
        &cp_loc,
        "global.payment.card",
        *key.key_id(),
        card_hmac,
    );
    ctx_req.encoding = Some(String::from("CP1251"));
    match service.reveal_context(&ctx_req, &key) {
        RevealContextOutcome::Revealed {
            snippet,
            matched_value,
            status,
            ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert_eq!(matched_value, None);
            assert!(snippet.contains("4276-****-****-5679"));
            assert!(!snippet.contains("Иванов"));
            assert!(!snippet.contains("112-233-445 95"));
        }
        other => panic!("expected Revealed for CP1251, got {other:?}"),
    }

    // 2. UTF-16LE with BOM (encoding: None -> BOM autodetect)
    let utf16_bytes = encode_utf16le_with_bom(text);
    let utf16_path = dir.path().join("utf16le.txt");
    fs::write(&utf16_path, &utf16_bytes).unwrap();
    let prefix_chars = "Иванов Иван Иванович; ".chars().count() as u64;
    let u16_start = 2 + prefix_chars * 2;
    let u16_end = u16_start + ("4276-3800-1234-5679".chars().count() as u64) * 2;
    let u16_loc = Locator::file_byte_range("file:///utf16le.txt", u16_start, u16_end);

    let u16_req = RevealContextRequest::new(
        &utf16_path,
        &u16_loc,
        "global.payment.card",
        *key.key_id(),
        card_hmac,
    );
    match service.reveal_context(&u16_req, &key) {
        RevealContextOutcome::Revealed {
            snippet,
            matched_value,
            status,
            ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert_eq!(matched_value, None);
            assert!(snippet.contains("4276-****-****-5679"));
            assert!(!snippet.contains("Иванов"));
            assert!(!snippet.contains("112-233-445 95"));
        }
        other => panic!("expected Revealed for UTF-16LE BOM, got {other:?}"),
    }
}

struct MockArchiveResolver {
    hits: AtomicUsize,
}

impl LocatorResolver for MockArchiveResolver {
    fn resolver_name(&self) -> &'static str {
        "mock-archive"
    }

    fn supports(&self, _file_path: &Path, locator: &Locator) -> bool {
        matches!(
            locator.segments.as_slice(),
            [
                LocatorSegment::ArchiveEntry { .. },
                LocatorSegment::FileByteRange { .. }
            ]
        )
    }

    fn resolve(
        &self,
        req: &ResolveLocatorRequest<'_>,
        _catalog: &dyn ads_reveal::DetectorCatalog,
        keys: &dyn KeyLookup,
    ) -> ResolveOutcome {
        self.hits.fetch_add(1, Ordering::Relaxed);
        if keys.lookup_key(&req.key_id).is_none() {
            return ResolveOutcome::KeyUnavailable;
        }
        let archive_path = match req.locator.segments.first() {
            Some(LocatorSegment::ArchiveEntry { path }) => Some(path.clone()),
            _ => None,
        };
        let text = "Иванов Иван Иванович; 4276-3800-1234-5679";
        let start = text.find("4276-3800-1234-5679").unwrap();
        let end = start + "4276-3800-1234-5679".len();
        ResolveOutcome::Resolved(ResolvedLocatorSpan {
            matched_value: Zeroizing::new(String::from("4276-3800-1234-5679")),
            status: SpanVerifyStatus::Verified,
            context_window: Zeroizing::new(String::from(text)),
            match_range_in_window: start..end,
            leaf_window_byte_offset: 0,
            leaf_coordinates_non_utf8: false,
            metadata: ResolvedContextMeta {
                format: Some(String::from("zip")),
                archive_path,
                ..ResolvedContextMeta::default()
            },
        })
    }
}

struct MockPriorityFlatResolver {
    hits: AtomicUsize,
}

impl LocatorResolver for MockPriorityFlatResolver {
    fn resolver_name(&self) -> &'static str {
        "mock-priority-flat"
    }

    fn supports(&self, _file_path: &Path, locator: &Locator) -> bool {
        ads_reveal::extract_flat_file_range(locator).is_some()
    }

    fn resolve(
        &self,
        _req: &ResolveLocatorRequest<'_>,
        _catalog: &dyn ads_reveal::DetectorCatalog,
        _keys: &dyn KeyLookup,
    ) -> ResolveOutcome {
        self.hits.fetch_add(1, Ordering::Relaxed);
        ResolveOutcome::Resolved(ResolvedLocatorSpan {
            matched_value: Zeroizing::new(String::from("4276-3800-1234-5679")),
            status: SpanVerifyStatus::Verified,
            context_window: Zeroizing::new(String::from("custom: 4276-3800-1234-5679")),
            match_range_in_window: 8..27,
            leaf_window_byte_offset: 0,
            leaf_coordinates_non_utf8: false,
            metadata: ResolvedContextMeta {
                format: Some(String::from("mock-priority")),
                ..ResolvedContextMeta::default()
            },
        })
    }
}

struct MockArchiveRewriter {
    hits: AtomicUsize,
}

impl FormatRewriter for MockArchiveRewriter {
    fn rewriter_name(&self) -> &'static str {
        "mock-archive"
    }

    fn supports(&self, _file_path: &Path, items: &[MaskItem], _options: &MaskOptions<'_>) -> bool {
        !items.is_empty()
            && items.iter().all(|item| {
                matches!(
                    item.locator.segments.as_slice(),
                    [
                        LocatorSegment::ArchiveEntry { .. },
                        LocatorSegment::FileByteRange { .. }
                    ]
                )
            })
    }

    fn mask_batch(
        &self,
        file_path: &Path,
        items: &[MaskItem],
        _catalog: &dyn ads_reveal::DetectorCatalog,
        _keys: &dyn KeyLookup,
        _options: &MaskOptions<'_>,
    ) -> MaskOutcome {
        self.hits.fetch_add(1, Ordering::Relaxed);
        MaskOutcome::Masked {
            resolved_path: file_path.to_path_buf(),
            replaced_count: items.len(),
            used_streaming_pass: false,
            new_fingerprint: ads_types::SourceFingerprint::default(),
            warnings: Vec::new(),
        }
    }
}

#[test]
fn custom_resolver_and_rewriter_respect_priority_and_preserve_flat_on_demand_reveal() {
    let dir = tempdir().expect("tempdir");
    let file_path = dir.path().join("bundle.zip");
    fs::write(&file_path, b"4276-3800-1234-5679").unwrap();

    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x14u8; 32]);
    let card_hmac = key.compute_value_hmac(
        "global.payment.card",
        NORMALIZER_VERSION_V1,
        b"4276380012345679",
    );

    let composite_loc = Locator::new(
        "file:///bundle.zip",
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("inner.csv"),
            },
            LocatorSegment::FileByteRange { start: 0, end: 19 },
        ],
    );
    let flat_loc = Locator::file_byte_range("file:///bundle.zip", 0, 19);

    // 1. Flat OnDemandReveal::reveal MUST still return UnsupportedLocator for composite locators!
    let flat_service = RevealContextService::new(Arc::clone(&plan));
    assert_eq!(
        OnDemandReveal::reveal(
            &RevealRequest {
                file_path: &file_path,
                source_uri: None,
                locator: &composite_loc,
                detector_key: "global.payment.card",
                key_id: *key.key_id(),
                expected_value_hmac: card_hmac,
                encoding: None,
            },
            flat_service.catalog(),
            &key,
            None,
        ),
        RevealOutcome::UnsupportedLocator
    );

    // Without custom resolver, RevealContextService returns UnsupportedLocator for composite.
    let comp_req = RevealContextRequest::new(
        &file_path,
        &composite_loc,
        "global.payment.card",
        *key.key_id(),
        card_hmac,
    );
    assert_eq!(
        flat_service.reveal_context(&comp_req, &key),
        RevealContextOutcome::UnsupportedLocator
    );

    // 2. Registering mock archive resolver allows RevealContextService to resolve + MaskAllFindings.
    let service =
        RevealContextService::new(Arc::clone(&plan)).with_resolver(Box::new(MockArchiveResolver {
            hits: AtomicUsize::new(0),
        }));
    assert_eq!(service.resolver_names(), vec!["mock-archive", "flat-file"]);

    match service.reveal_context(&comp_req, &key) {
        RevealContextOutcome::Revealed {
            snippet,
            matched_value,
            metadata,
            ..
        } => {
            assert_eq!(matched_value, None);
            assert!(snippet.contains("4276-****-****-5679"));
            assert!(!snippet.contains("Иванов"));
            assert_eq!(metadata.archive_path.as_deref(), Some("inner.csv"));
        }
        other => panic!("expected Revealed via MockArchiveResolver, got {other:?}"),
    }

    // 3. Priority order: prepended resolver handling flat locators runs before FlatFileLocatorResolver.
    let prioritized = RevealContextService::new(Arc::clone(&plan)).with_resolver(Box::new(
        MockPriorityFlatResolver {
            hits: AtomicUsize::new(0),
        },
    ));
    assert_eq!(
        prioritized.resolver_names(),
        vec!["mock-priority-flat", "flat-file"]
    );
    let flat_req = RevealContextRequest::new(
        &file_path,
        &flat_loc,
        "global.payment.card",
        *key.key_id(),
        card_hmac,
    );
    match prioritized.reveal_context(&flat_req, &key) {
        RevealContextOutcome::Revealed { metadata, .. } => {
            assert_eq!(metadata.format.as_deref(), Some("mock-priority"));
        }
        other => panic!("expected mock-priority resolver to win, got {other:?}"),
    }
}

#[test]
fn mask_dispatcher_prioritizes_custom_rewriter_and_delegates_flat_and_truncated() {
    let dir = tempdir().expect("tempdir");
    let file_path = dir.path().join("bundle.zip");
    fs::write(&file_path, b"4276-3800-1234-5679").unwrap();

    let plan = build_test_plan();
    let catalog = ads_reveal::DetectionPlanCatalog::new(plan);
    let key = LedgerMasterKey::from_bytes([0x15u8; 32]);
    let card_hmac = key.compute_value_hmac(
        "global.payment.card",
        NORMALIZER_VERSION_V1,
        b"4276380012345679",
    );

    let composite_loc = Locator::new(
        "file:///bundle.zip",
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("inner.csv"),
            },
            LocatorSegment::FileByteRange { start: 0, end: 19 },
        ],
    );

    let default_dispatcher = MaskDispatcher::new();
    assert_eq!(default_dispatcher.rewriter_names(), vec!["flat-file"]);
    let composite_item = MaskItem::new(
        composite_loc,
        "global.payment.card",
        *key.key_id(),
        card_hmac,
    );
    assert_eq!(
        default_dispatcher.mask_single(
            &file_path,
            &composite_item,
            &catalog,
            &key,
            &MaskOptions::default(),
        ),
        MaskOutcome::UnsupportedLocator
    );

    let custom_dispatcher = MaskDispatcher::new().with_rewriter(Box::new(MockArchiveRewriter {
        hits: AtomicUsize::new(0),
    }));
    assert_eq!(
        custom_dispatcher.rewriter_names(),
        vec!["mock-archive", "flat-file"]
    );
    assert!(matches!(
        custom_dispatcher.mask_single(
            &file_path,
            &composite_item,
            &catalog,
            &key,
            &MaskOptions::default(),
        ),
        MaskOutcome::Masked {
            replaced_count: 1,
            ..
        }
    ));

    let flat_file = dir.path().join("flat_dispatch.txt");
    let mut f = File::create(&flat_file).unwrap();
    f.write_all(b"card: 4276-3800-1234-5679").unwrap();
    f.sync_all().unwrap();
    drop(f);
    let flat_item = MaskItem::new(
        Locator::file_byte_range("file:///flat_dispatch.txt", 6, 25),
        "global.payment.card",
        *key.key_id(),
        card_hmac,
    );
    let dispatched_flat = custom_dispatcher.mask_single(
        &flat_file,
        &flat_item,
        &catalog,
        &key,
        &MaskOptions {
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            ..MaskOptions::default()
        },
    );
    assert!(matches!(
        dispatched_flat,
        MaskOutcome::Masked {
            replaced_count: 1,
            used_streaming_pass: true,
            ..
        }
    ));
    assert_eq!(
        fs::read_to_string(&flat_file).unwrap(),
        "card: 4276-****-****-5679"
    );
    assert!(FlatFileRewriter.supports(&flat_file, &[flat_item], &MaskOptions::default()));
}

fn build_redact_label_test_plan() -> Arc<DetectionPlan> {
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
        MaskConfig::redact_label(),
    );
    let snils_det = cbor_detector(
        "ru.gov.snils",
        r"\d{3}-\d{3}-\d{3}[ -]\d{2}",
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        Normalizer::DigitsOnly,
        &[ValidatorSpec::NotDegenerate],
        -2.0,
        0.85,
        Some(0.5),
        3.0,
        MaskConfig::redact_label(),
    );
    let pack = build_signed_pack(&[card_det, snils_det]);
    let options = PlanOptions {
        user_signatures: vec![UserSignature {
            key: String::from("user.sig.fio"),
            literal: String::from("Иванов Иван Иванович"),
            severity: Severity::High,
            boundary_mode: UserSigBoundary::WholeWord,
            case_insensitive: true,
            mask_default: MaskConfig::redact_label(),
        }],
        ..PlanOptions::default()
    };
    Arc::new(
        DetectionPlan::from_sources_with_options(
            [(ads_pack::PackSourceKind::Builtin, pack)],
            &BTreeSet::new(),
            &options,
        )
        .expect("valid plan"),
    )
}

#[test]
fn reveal_context_supports_redact_label_in_target_only_and_mask_all_modes() {
    let dir = tempdir().expect("tempdir");
    let line = "Иванов Иван Иванович,4276-3800-1234-5679,112-233-445 95\n";
    let path = dir.path().join("redact_label.csv");
    fs::write(&path, line.as_bytes()).unwrap();

    let plan = build_redact_label_test_plan();

    let key = LedgerMasterKey::from_bytes([0x21u8; 32]);
    let card_start = line.find("4276-3800-1234-5679").unwrap() as u64;
    let card_end = card_start + "4276-3800-1234-5679".len() as u64;
    let card_loc = Locator::file_byte_range("file:///redact_label.csv", card_start, card_end);
    let card_hmac = key.compute_value_hmac(
        "global.payment.card",
        NORMALIZER_VERSION_V1,
        b"4276380012345679",
    );

    assert_eq!(
        ads_reveal::apply_mask_for_detector(
            "4276-3800-1234-5679",
            &MaskConfig::redact_label(),
            "global.payment.card",
        )
        .as_str(),
        "[GLOBAL_PAYMENT_CARD]"
    );

    let service = RevealContextService::new(plan);

    let mut req_target_only = RevealContextRequest::new(
        &path,
        &card_loc,
        "global.payment.card",
        *key.key_id(),
        card_hmac,
    );
    req_target_only.mode = ContextDisplayMode::MaskTargetOnly;
    match service.reveal_context(&req_target_only, &key) {
        RevealContextOutcome::Revealed {
            snippet,
            masked_preview,
            ..
        } => {
            assert_eq!(masked_preview, "[GLOBAL_PAYMENT_CARD]");
            assert!(snippet.contains("[GLOBAL_PAYMENT_CARD]"));
            assert!(snippet.contains("Иванов Иван Иванович"));
        }
        other => panic!("expected Revealed for MaskTargetOnly, got {other:?}"),
    }

    let req_all = RevealContextRequest::new(
        &path,
        &card_loc,
        "global.payment.card",
        *key.key_id(),
        card_hmac,
    );
    match service.reveal_context(&req_all, &key) {
        RevealContextOutcome::Revealed {
            snippet,
            masked_preview,
            ..
        } => {
            assert_eq!(masked_preview, "[GLOBAL_PAYMENT_CARD]");
            assert_eq!(
                snippet.as_str(),
                "[USER_SIG_FIO],[GLOBAL_PAYMENT_CARD],[RU_GOV_SNILS]\n"
            );
        }
        other => panic!("expected Revealed for MaskAllFindings, got {other:?}"),
    }
}

#[test]
fn detection_plan_catalog_and_reveal_context_support_user_regexes() {
    use ads_detect::UserRegexRule;
    use ads_reveal::DetectorCatalog;

    let dir = tempdir().expect("tempdir");
    let line = "first emp-123456, second EMP-123456\n";
    let path = dir.path().join("emp_ctx.txt");
    fs::write(&path, line.as_bytes()).unwrap();

    let options = PlanOptions {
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
        DetectionPlan::from_sources_with_options(Vec::new(), &BTreeSet::new(), &options)
            .expect("plan with user regex"),
    );

    let catalog = ads_reveal::DetectionPlanCatalog::new(Arc::clone(&plan));
    assert!(catalog.get_user_regex("user.emp_id").is_some());

    let key = LedgerMasterKey::from_bytes([0x33u8; 32]);
    let hmac = key.compute_value_hmac("user.emp_id", NORMALIZER_VERSION_V1, b"emp-123456");
    let start = line.find("emp-123456").unwrap() as u64;
    let end = start + "emp-123456".len() as u64;
    let loc = Locator::file_byte_range("file:///emp_ctx.txt", start, end);

    let service = RevealContextService::new(plan);
    let mut req = RevealContextRequest::new(&path, &loc, "user.emp_id", *key.key_id(), hmac);
    req.mode = ContextDisplayMode::MaskAllFindings;
    match service.reveal_context(&req, &key) {
        RevealContextOutcome::Revealed {
            snippet,
            masked_preview,
            status,
            ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert_eq!(masked_preview, "emp-######");
            assert_eq!(snippet.as_str(), "first emp-######, second EMP-######\n");
        }
        other => panic!("expected Revealed, got {other:?}"),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn reveal_context_and_flat_resolver_route_non_file_uri_through_source_provider() {
    use ads_reveal::{
        FlatFileLocatorResolver, LocatorResolver, SourceLocatorProvider, SourceProviderError,
        SourceSlice,
    };
    use ads_types::LocatorSegment;

    struct DbSliceProvider {
        name: String,
    }

    impl SourceLocatorProvider for DbSliceProvider {
        fn provider_name(&self) -> &str {
            &self.name
        }

        fn supports(&self, uri: &str, locator: &Locator) -> bool {
            uri.starts_with("postgres://")
                && matches!(
                    locator.segments.as_slice(),
                    [LocatorSegment::DbRecord { .. } | LocatorSegment::FileByteRange { .. }]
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
            let meta = ResolvedContextMeta {
                format: Some(String::from("postgres")),
                column_name: Some(String::from("notes")),
                ..ResolvedContextMeta::default()
            };
            Ok(
                SourceSlice::from_text("row id=7 card 4276 3800 1234 5679 and 4276 3800 1234 5679")
                    .with_metadata(meta),
            )
        }
    }

    struct FileMemProvider;
    impl SourceLocatorProvider for FileMemProvider {
        #[allow(clippy::unnecessary_literal_bound)]
        fn provider_name(&self) -> &str {
            "file-mem-mock"
        }
        fn supports(&self, uri: &str, locator: &Locator) -> bool {
            uri == "file:///mem_only/doc.txt"
                && ads_reveal::extract_flat_file_range(locator).is_some()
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
            Ok(SourceSlice::from_text(
                "row id=7 card 4276 3800 1234 5679 and 4276 3800 1234 5679",
            ))
        }
    }

    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x77u8; 32]);
    let det_id = plan.find_detector("global.payment.card").expect("card");
    let det = &plan.detector(det_id).expect("resolved").detector;
    let hmac = key.compute_value_hmac(
        &det.key,
        det.normalizer_version,
        det.normalizer.normalize("4276 3800 1234 5679").as_bytes(),
    );
    let text = "row id=7 card 4276 3800 1234 5679 and 4276 3800 1234 5679";
    let start = text.find("4276 3800 1234 5679").unwrap() as u64;
    let end = start + "4276 3800 1234 5679".len() as u64;
    let pg_uri = "postgres://db/app#public.users";
    let loc = Locator::new(
        pg_uri,
        vec![LocatorSegment::DbRecord {
            schema: Some(String::from("public")),
            table: String::from("users"),
            row_locator: String::from("id=7"),
            column: String::from("notes"),
            byte_range: Some((start, end)),
        }],
    );

    // Without provider -> UnsupportedLocator
    let service = RevealContextService::new(Arc::clone(&plan));
    let mut req = RevealContextRequest::new(
        Path::new(""),
        &loc,
        "global.payment.card",
        *key.key_id(),
        hmac,
    );
    req.source_uri = Some(pg_uri);
    req.mode = ContextDisplayMode::MaskAllFindings;
    assert_eq!(
        service.reveal_context(&req, &key),
        RevealContextOutcome::UnsupportedLocator
    );

    // With provider -> Revealed and masks neighboring card in MaskAllFindings
    let provider: Arc<dyn SourceLocatorProvider> = Arc::new(DbSliceProvider {
        name: String::from("pg-mock"),
    });
    let service_with_provider =
        RevealContextService::new(Arc::clone(&plan)).with_source_provider(Arc::clone(&provider));
    match service_with_provider.reveal_context(&req, &key) {
        RevealContextOutcome::Revealed {
            snippet,
            matched_value,
            masked_preview,
            status,
            metadata,
            ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert!(matched_value.is_none());
            assert_eq!(masked_preview, "4276 **** **** 5679");
            assert_eq!(
                snippet.as_str(),
                "row id=7 card 4276 **** **** 5679 and 4276 **** **** 5679"
            );
            assert_eq!(metadata.format.as_deref(), Some("postgres"));
            assert_eq!(metadata.column_name.as_deref(), Some("notes"));
        }
        other => panic!("expected Revealed via source provider, got {other:?}"),
    }

    // FlatFileLocatorResolver with FileByteRange + source_uri + source_provider
    let flat_loc = Locator::file_byte_range(pg_uri, start, end);
    let mut resolve_req = ResolveLocatorRequest::new(
        Path::new(""),
        &flat_loc,
        "global.payment.card",
        *key.key_id(),
        hmac,
    );
    resolve_req.source_uri = Some(pg_uri);
    resolve_req.source_provider = Some(Arc::clone(&provider));
    let catalog = ads_reveal::DetectionPlanCatalog::new(plan);
    match FlatFileLocatorResolver.resolve(&resolve_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), "4276 3800 1234 5679");
        }
        other => panic!("expected Resolved from FlatFileLocatorResolver, got {other:?}"),
    }

    // F1: file:// URI with a supporting source_provider routes through the provider without File::open
    let mem_uri = "file:///mem_only/doc.txt";
    let mem_loc = Locator::file_byte_range(mem_uri, start, end);
    let mut mem_resolve_req = ResolveLocatorRequest::new(
        Path::new(""),
        &mem_loc,
        "global.payment.card",
        *key.key_id(),
        hmac,
    );
    mem_resolve_req.source_uri = Some(mem_uri);
    mem_resolve_req.source_provider = Some(Arc::new(FileMemProvider));
    match FlatFileLocatorResolver.resolve(&mem_resolve_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), "4276 3800 1234 5679");
        }
        other => panic!("expected Resolved for file:// via source_provider, got {other:?}"),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn external_analyzer_offline_verify_mask_400b_and_error_statuses() {
    use ads_pack::{Detector, ExternalPolicy, RecognizerSpec, ScoringConfig};
    use ads_pattern::{BoundaryRule, BoundarySpec, LinearPattern, PatternSpec};
    use ads_reveal::{
        MaskItem, MaskOptions, MaskOutcome, TransactionalMasker, verify_live_span_with_flags,
    };
    use ads_types::{FindingFlags, ObjectFlags};
    use ads_validate::ValidatorSpec;

    let ml_det = Detector {
        id: ads_types::DetectorId(77),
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
        validators: vec![ValidatorSpec::Luhn],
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
            standalone_validators: vec![ValidatorSpec::NotDegenerate],
            ..ExternalPolicy::default()
        }),
    };

    let key = LedgerMasterKey::from_bytes([0x33u8; 32]);
    let mut catalog = ads_reveal::InMemoryDetectorCatalog::new();
    catalog.insert(ml_det.clone());

    // 400 B span (> rule_max_match_bytes = 16, <= 4096 B)
    let long_val = format!("Ivanov {}", "X".repeat(393));
    assert_eq!(long_val.len(), 400);
    let content = format!("Client: {long_val} signed.");
    let start = content.find(&long_val).unwrap();
    let end = start + long_val.len();
    let hmac = key.compute_value_hmac("ml.person.name", NORMALIZER_VERSION_V1, long_val.as_bytes());

    let dir = tempdir().unwrap();
    let txt_path = dir.path().join("ml_note.txt");
    fs::write(&txt_path, &content).unwrap();

    // 1. Offline verify -> Verified (bypasses is_anchored_match & 16 B cap)
    let loc = Locator::file_byte_range(
        format!("file://{}", txt_path.display()),
        start as u64,
        end as u64,
    );
    let mut req =
        ResolveLocatorRequest::new(&txt_path, &loc, "ml.person.name", *key.key_id(), hmac);
    req.finding_flags = FindingFlags::EXTERNAL_ANALYZER;
    match FlatFileLocatorResolver.resolve(&req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), long_val);
        }
        other => panic!("expected Verified for 400 B ML span, got {other:?}"),
    }

    // 2. Boundary broken -> BoundaryBroken / AbortedSourceModified
    let broken_boundary = format!("Client:Z{long_val} signed.");
    let b_start = broken_boundary.find(&long_val).unwrap();
    let b_end = b_start + long_val.len();
    assert_eq!(
        verify_live_span_with_flags(
            broken_boundary.as_bytes(),
            b_start..b_end,
            &ml_det,
            FindingFlags::EXTERNAL_ANALYZER,
            None,
            None,
            &key,
            hmac,
        )
        .unwrap(),
        SpanVerifyStatus::BoundaryBroken
    );

    // 3. Value changed (still passes standalone_validators MinLength(10)) -> ValueChanged
    let changed_val = format!("Petrov {}", "Y".repeat(393));
    let changed_text = format!("Client: {changed_val} signed.");
    assert_eq!(
        verify_live_span_with_flags(
            changed_text.as_bytes(),
            start..end,
            &ml_det,
            FindingFlags::EXTERNAL_ANALYZER,
            None,
            None,
            &key,
            hmac,
        )
        .unwrap(),
        SpanVerifyStatus::ValueChanged
    );

    // 4. standalone_validators fail (NotDegenerate fails on "aaaaaa") -> NotAMatch
    let short_text = "Client: aaaaaa signed.";
    let short_hmac = key.compute_value_hmac("ml.person.name", NORMALIZER_VERSION_V1, b"aaaaaa");
    assert_eq!(
        verify_live_span_with_flags(
            short_text.as_bytes(),
            8..14,
            &ml_det,
            FindingFlags::EXTERNAL_ANALYZER,
            None,
            None,
            &key,
            short_hmac,
        )
        .unwrap(),
        SpanVerifyStatus::NotAMatch
    );

    // 5. Invalid UTF-8 boundary / out of bounds -> Unverifiable
    let cyr = "Имя: Иван";
    let bad_utf8_start = 1; // middle of 'И'
    assert_eq!(
        verify_live_span_with_flags(
            cyr.as_bytes(),
            bad_utf8_start..cyr.len(),
            &ml_det,
            FindingFlags::EXTERNAL_ANALYZER,
            None,
            None,
            &key,
            hmac,
        )
        .unwrap(),
        SpanVerifyStatus::Unverifiable
    );

    // 6. LOCATORS_TRUNCATED in TransactionalMasker -> AbortedUnverifiable without modifying file
    let item = MaskItem::new(loc.clone(), "ml.person.name", *key.key_id(), hmac)
        .with_finding_flags(FindingFlags::EXTERNAL_ANALYZER);
    let trunc_opts = MaskOptions {
        object_flags: ObjectFlags::LOCATORS_TRUNCATED,
        ..Default::default()
    };
    let trunc_out = TransactionalMasker::mask_single(&txt_path, &item, &catalog, &key, &trunc_opts);
    assert_eq!(trunc_out, MaskOutcome::AbortedUnverifiable);
    assert_eq!(fs::read_to_string(&txt_path).unwrap(), content);

    // 7. Exact span in TransactionalMasker -> Masked
    let mask_out =
        TransactionalMasker::mask_single(&txt_path, &item, &catalog, &key, &MaskOptions::default());
    assert!(
        matches!(
            mask_out,
            MaskOutcome::Masked {
                replaced_count: 1,
                ..
            }
        ),
        "expected Masked, got {mask_out:?}"
    );
    let masked_content = fs::read_to_string(&txt_path).unwrap();
    assert!(!masked_content.contains(&long_val));
    assert!(masked_content.contains("[ML_PERSON_NAME]"));
}

#[test]
#[allow(clippy::too_many_lines)]
fn mask_all_findings_projects_ml_sibling_via_leaf_window_offset_and_fail_closes() {
    use ads_reveal::{CONTEXT_REDACTED_ML_LEDGER_UNAVAILABLE, SiblingFindingSpan};

    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x44u8; 32]);
    let line = "Семён Ёлкин перевёл 4276-3800-1234-5679 Джон Смиту";
    let card_num = "4276-3800-1234-5679";
    let pan_start = line.find(card_num).unwrap() as u64;
    let pan_end = pan_start + card_num.len() as u64;
    let john = "Джон Смиту";
    let john_start = line.find(john).unwrap() as u64;
    let john_end = john_start + john.len() as u64;

    let pan_hmac = key.compute_value_hmac(
        "global.payment.card",
        NORMALIZER_VERSION_V1,
        b"4276380012345679",
    );

    let dir = tempdir().unwrap();
    let path = dir.path().join("transfer.txt");
    fs::write(&path, line).unwrap();

    let loc = Locator::file_byte_range(format!("file://{}", path.display()), pan_start, pan_end);
    let service = RevealContextService::new(plan);

    // 1. Ledger available: sibling ML finding "Джон Смиту" is masked via leaf_window_byte_offset
    let mut req =
        RevealContextRequest::new(&path, &loc, "global.payment.card", *key.key_id(), pan_hmac);
    req.mode = ContextDisplayMode::MaskAllFindings;
    req.context_radius_chars = 64;
    req.scan_had_analyzers = true;
    req.ledger_unavailable_or_truncated = false;
    let siblings = [SiblingFindingSpan {
        detector_key: String::from("ml.person.name"),
        leaf_segments: Vec::new(),
        byte_range: (john_start, john_end),
        mask_default: MaskConfig::redact_label(),
    }];
    req.sibling_findings = &siblings;

    match service.reveal_context(&req, &key) {
        RevealContextOutcome::Revealed {
            snippet,
            matched_value,
            status,
            ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert!(matched_value.is_none());
            assert!(
                !snippet.contains("Джон Смиту"),
                "sibling ML finding must be masked in snippet: {}",
                snippet.as_str()
            );
            assert!(
                snippet.contains("[ML_PERSON_NAME]"),
                "expected redacted label in snippet: {}",
                snippet.as_str()
            );
            assert!(!snippet.contains(card_num));
        }
        other => panic!("expected Revealed, got {other:?}"),
    }

    // 2. Fail-closed when scan_had_analyzers && ledger_unavailable_or_truncated
    req.ledger_unavailable_or_truncated = true;
    match service.reveal_context(&req, &key) {
        RevealContextOutcome::Revealed {
            snippet,
            matched_value,
            masked_preview,
            status,
            ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert!(matched_value.is_none());
            assert_eq!(snippet.as_str(), CONTEXT_REDACTED_ML_LEDGER_UNAVAILABLE);
            assert_ne!(masked_preview.as_str(), "");
            assert!(!masked_preview.contains("3800"));
        }
        other => panic!("expected fail-closed Revealed, got {other:?}"),
    }

    // 3. Non-UTF-8 (CP1251) flat file in MaskAllFindings with scan_had_analyzers must fail-closed
    //    (raw CP1251 FileByteRange offsets do not match UTF-8 context_window coordinates).
    let (cp1251_bytes, _, _) = encoding_rs::WINDOWS_1251.encode(line);
    let cp1251_path = dir.path().join("transfer_cp1251.txt");
    fs::write(&cp1251_path, cp1251_bytes.as_ref()).unwrap();
    let cp1251_pan_start = cp1251_bytes
        .windows(card_num.len())
        .position(|w| w == card_num.as_bytes())
        .unwrap() as u64;
    let cp1251_pan_end = cp1251_pan_start + card_num.len() as u64;
    let (cp1251_john, _, _) = encoding_rs::WINDOWS_1251.encode(john);
    let cp1251_john_start = cp1251_bytes
        .windows(cp1251_john.len())
        .position(|w| w == cp1251_john.as_ref())
        .unwrap() as u64;
    let cp1251_john_end = cp1251_john_start + cp1251_john.len() as u64;
    let cp1251_loc = Locator::file_byte_range(
        format!("file://{}", cp1251_path.display()),
        cp1251_pan_start,
        cp1251_pan_end,
    );
    let mut cp_req = RevealContextRequest::new(
        &cp1251_path,
        &cp1251_loc,
        "global.payment.card",
        *key.key_id(),
        pan_hmac,
    );
    cp_req.mode = ContextDisplayMode::MaskAllFindings;
    cp_req.encoding = Some(String::from("windows-1251"));
    cp_req.context_radius_chars = 64;
    cp_req.scan_had_analyzers = true;
    cp_req.ledger_unavailable_or_truncated = false;
    let cp_siblings = [SiblingFindingSpan {
        detector_key: String::from("ml.person.name"),
        leaf_segments: Vec::new(),
        byte_range: (cp1251_john_start, cp1251_john_end),
        mask_default: MaskConfig::redact_label(),
    }];
    cp_req.sibling_findings = &cp_siblings;
    match service.reveal_context(&cp_req, &key) {
        RevealContextOutcome::Revealed {
            snippet, status, ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert_eq!(snippet.as_str(), CONTEXT_REDACTED_ML_LEDGER_UNAVAILABLE);
        }
        other => panic!("expected CP1251 fail-closed Revealed, got {other:?}"),
    }
}

#[test]
#[allow(clippy::too_many_lines, clippy::items_after_statements)]
fn external_analyzer_custom_validator_and_db_source_provider_unverifiable() {
    use ads_pack::{Detector, ExternalPolicy, RecognizerSpec, ScoringConfig};
    use ads_pattern::{BoundaryRule, BoundarySpec, LinearPattern, PatternSpec};
    use ads_reveal::{
        MaskItem, MaskOptions, MaskOutcome, ResolveLocatorRequest, ResolveOutcome,
        SourceLocatorProvider, SourceProviderError, SourceSlice, TransactionalMasker,
        resolve_with_source_provider, verify_live_span_with_flags,
    };
    use ads_types::FindingFlags;
    use ads_validate::{CustomValidator, ValidatorSpec, Verdict};

    struct FixedCustomValidator(Verdict);
    impl CustomValidator for FixedCustomValidator {
        fn validate_batch(
            &self,
            _plugin_id: &str,
            _detector_key: &str,
            _candidates: &[&[u8]],
            out_verdicts: &mut [Verdict],
        ) {
            for slot in out_verdicts {
                *slot = self.0;
            }
        }
    }

    let ml_det = Detector {
        id: ads_types::DetectorId(78),
        key: String::from("ml.custom.entity"),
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
            standalone_validators: vec![ValidatorSpec::CustomValidator {
                plugin_id: String::from("plugin.ml.check"),
            }],
            ..ExternalPolicy::default()
        }),
    };
    let mut catalog = ads_reveal::InMemoryDetectorCatalog::new();
    catalog.insert(ml_det.clone());
    let key = LedgerMasterKey::from_bytes([0x55u8; 32]);
    let entity = "Ivan Petrov";
    let content = format!("Client: {entity} signed.");
    let start_idx = content.find(entity).unwrap();
    let end_idx = start_idx + entity.len();
    let start = start_idx as u64;
    let end = end_idx as u64;
    let hmac = key.compute_value_hmac("ml.custom.entity", NORMALIZER_VERSION_V1, entity.as_bytes());

    let dir = tempdir().unwrap();
    let txt_path = dir.path().join("custom_ml.txt");
    fs::write(&txt_path, &content).unwrap();
    let loc = Locator::file_byte_range(format!("file://{}", txt_path.display()), start, end);

    // 1. CustomValidator absent -> UnverifiedPluginError (and AbortedUnverifiedPlugin in masker)
    assert_eq!(
        verify_live_span_with_flags(
            content.as_bytes(),
            start_idx..end_idx,
            &ml_det,
            FindingFlags::EXTERNAL_ANALYZER,
            None,
            None,
            &key,
            hmac,
        )
        .unwrap(),
        SpanVerifyStatus::UnverifiedPluginError
    );
    let item = MaskItem::new(loc.clone(), "ml.custom.entity", *key.key_id(), hmac)
        .with_finding_flags(FindingFlags::EXTERNAL_ANALYZER);
    assert_eq!(
        TransactionalMasker::mask_single(&txt_path, &item, &catalog, &key, &MaskOptions::default()),
        MaskOutcome::AbortedUnverifiedPlugin
    );

    // 2. CustomValidator returns Fail -> NotAMatch
    let fail_cv = FixedCustomValidator(Verdict::Fail);
    assert_eq!(
        verify_live_span_with_flags(
            content.as_bytes(),
            start_idx..end_idx,
            &ml_det,
            FindingFlags::EXTERNAL_ANALYZER,
            None,
            Some(&fail_cv),
            &key,
            hmac,
        )
        .unwrap(),
        SpanVerifyStatus::NotAMatch
    );

    // 3. CustomValidator returns Pass -> Verified
    let pass_cv = FixedCustomValidator(Verdict::Pass);
    assert_eq!(
        verify_live_span_with_flags(
            content.as_bytes(),
            start_idx..end_idx,
            &ml_det,
            FindingFlags::EXTERNAL_ANALYZER,
            None,
            Some(&pass_cv),
            &key,
            hmac,
        )
        .unwrap(),
        SpanVerifyStatus::Verified
    );

    // 4. SourceLocatorProvider with DbRecord { byte_range: None } + EXTERNAL_ANALYZER -> Unverifiable
    //    and [DbRecord { .. }, Utf8Span] enriches DB metadata.
    struct StaticDbProvider(Vec<u8>);
    impl SourceLocatorProvider for StaticDbProvider {
        fn provider_name(&self) -> &'static str {
            "static-db"
        }
        fn supports(&self, uri: &str, _locator: &Locator) -> bool {
            uri.starts_with("pg://")
        }
        fn read_locator_slice(
            &self,
            _uri: &str,
            _locator: &Locator,
            _context_bytes: usize,
        ) -> Result<SourceSlice, SourceProviderError> {
            Ok(SourceSlice {
                bytes: Zeroizing::new(self.0.clone()),
                base_offset: 0,
                total_len: Some(self.0.len() as u64),
                span_range: None,
                metadata: ResolvedContextMeta::default(),
            })
        }
    }

    let provider = StaticDbProvider(content.as_bytes().to_vec());
    let db_no_span = Locator::new(
        "pg://db/public/clients",
        vec![LocatorSegment::DbRecord {
            schema: Some(String::from("public")),
            table: String::from("clients"),
            row_locator: String::from("id=42"),
            column: String::from("note"),
            byte_range: None,
        }],
    );
    let mut req_no_span = ResolveLocatorRequest::new(
        &txt_path,
        &db_no_span,
        "ml.custom.entity",
        *key.key_id(),
        hmac,
    );
    req_no_span.finding_flags = FindingFlags::EXTERNAL_ANALYZER;
    req_no_span.custom_validator = Some(&pass_cv);
    match resolve_with_source_provider(
        Some(&provider),
        "pg://db/public/clients",
        &req_no_span,
        &catalog,
        &key,
    ) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Unverifiable);
            assert_eq!(span.metadata.schema.as_deref(), Some("public"));
            assert_eq!(span.metadata.table.as_deref(), Some("clients"));
            assert_eq!(span.metadata.row_locator.as_deref(), Some("id=42"));
            assert_eq!(span.metadata.column_name.as_deref(), Some("note"));
        }
        other => panic!("expected Unverifiable for DbRecord without byte_range, got {other:?}"),
    }

    let db_with_utf8 = Locator::new(
        "pg://db/public/clients",
        vec![
            LocatorSegment::DbRecord {
                schema: Some(String::from("public")),
                table: String::from("clients"),
                row_locator: String::from("id=42"),
                column: String::from("note"),
                byte_range: None,
            },
            LocatorSegment::Utf8Span { start, end },
        ],
    );
    let mut req_utf8 = ResolveLocatorRequest::new(
        &txt_path,
        &db_with_utf8,
        "ml.custom.entity",
        *key.key_id(),
        hmac,
    );
    req_utf8.finding_flags = FindingFlags::EXTERNAL_ANALYZER;
    req_utf8.custom_validator = Some(&pass_cv);
    match resolve_with_source_provider(
        Some(&provider),
        "pg://db/public/clients",
        &req_utf8,
        &catalog,
        &key,
    ) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.metadata.schema.as_deref(), Some("public"));
            assert_eq!(span.metadata.table.as_deref(), Some("clients"));
            assert_eq!(span.metadata.row_locator.as_deref(), Some("id=42"));
            assert_eq!(span.metadata.column_name.as_deref(), Some("note"));
        }
        other => panic!("expected Verified for DbRecord + Utf8Span, got {other:?}"),
    }
}

#[test]
fn uri_name_hint_path_handles_query_fragment_percent_decoding_and_traversal_safety() {
    use std::path::PathBuf;

    use ads_reveal::uri_name_hint_path;

    assert_eq!(
        uri_name_hint_path("s3://bucket/dir/report%202026.xlsx?versionId=abc#sheet1"),
        PathBuf::from("report 2026.xlsx")
    );
    assert_eq!(
        uri_name_hint_path("https://example.com/a/b/data.csv#frag?ignored=1"),
        PathBuf::from("data.csv")
    );
    assert_eq!(
        uri_name_hint_path("s3://bucket/dir/%D0%BE%D1%82%D1%87%D0%B5%D1%82.docx?sig=1"),
        PathBuf::from("отчет.docx")
    );
    // Empty / directory / authority-only URIs -> empty PathBuf
    assert_eq!(uri_name_hint_path(""), PathBuf::new());
    assert_eq!(uri_name_hint_path("https://example.com"), PathBuf::new());
    assert_eq!(uri_name_hint_path("https://example.com/"), PathBuf::new());
    assert_eq!(uri_name_hint_path("s3://bucket/dir/"), PathBuf::new());
    assert_eq!(uri_name_hint_path("s3://bucket/?q=1"), PathBuf::new());
    // Traversal / separator / NUL safety
    assert_eq!(uri_name_hint_path("s3://bucket/dir/.."), PathBuf::new());
    assert_eq!(uri_name_hint_path("s3://bucket/dir/."), PathBuf::new());
    assert_eq!(
        uri_name_hint_path("s3://bucket/dir/..%2Fetc%2Fpasswd"),
        PathBuf::new()
    );
    assert_eq!(
        uri_name_hint_path("s3://bucket/dir/foo%5Cbar.csv"),
        PathBuf::new()
    );
    assert_eq!(
        uri_name_hint_path("s3://bucket/dir/evil%00.csv"),
        PathBuf::new()
    );
    assert_eq!(uri_name_hint_path("s3://bucket/dir/%2e%2e"), PathBuf::new());
}

#[test]
#[allow(clippy::too_many_lines)]
fn reveal_context_routes_non_file_uri_via_supports_remote_and_virtual_name_hint() {
    use std::sync::atomic::{AtomicBool, Ordering};

    use ads_reveal::{
        DetectorCatalog, LocatorResolver, ResolveLocatorRequest, ResolveOutcome,
        ResolvedContextMeta, ResolvedLocatorSpan, SourceLocatorProvider, SourceProviderError,
        SourceSlice,
    };
    use ads_types::Hmac256;

    struct RemoteOnlyResolver {
        saw_remote_hint: Arc<AtomicBool>,
    }

    impl LocatorResolver for RemoteOnlyResolver {
        fn resolver_name(&self) -> &'static str {
            "remote-only-test"
        }

        fn supports(&self, _file_path: &Path, _locator: &Locator) -> bool {
            false
        }

        fn supports_remote(&self, _source_uri: &str, name_hint: &Path, _locator: &Locator) -> bool {
            let matched = name_hint.file_name().and_then(|n| n.to_str()) == Some("report 1.xlsx");
            if matched {
                self.saw_remote_hint.store(true, Ordering::SeqCst);
            }
            matched
        }

        fn resolve(
            &self,
            req: &ResolveLocatorRequest<'_>,
            _catalog: &dyn DetectorCatalog,
            _keys: &dyn KeyLookup,
        ) -> ResolveOutcome {
            assert!(req.source_provider.is_some());
            ResolveOutcome::Resolved(ResolvedLocatorSpan {
                matched_value: Zeroizing::new(String::from("4276 3800 1234 5679")),
                status: SpanVerifyStatus::Verified,
                context_window: Zeroizing::new(String::from("cell 4276 3800 1234 5679 ok")),
                match_range_in_window: 5..24,
                leaf_window_byte_offset: 0,
                leaf_coordinates_non_utf8: false,
                metadata: ResolvedContextMeta {
                    format: Some(String::from("xlsx")),
                    ..ResolvedContextMeta::default()
                },
            })
        }
    }

    struct DummyProvider;
    impl SourceLocatorProvider for DummyProvider {
        fn provider_name(&self) -> &'static str {
            "dummy"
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
    }

    let plan = build_test_plan();
    let key = LedgerMasterKey::from_bytes([0x55; 32]);
    let saw_hint = Arc::new(AtomicBool::new(false));
    let service = RevealContextService::new(plan).with_resolver(Box::new(RemoteOnlyResolver {
        saw_remote_hint: Arc::clone(&saw_hint),
    }));

    let uri = "s3://bucket/folder/report%201.xlsx?versionId=9#frag";
    let loc = Locator::new(
        uri,
        vec![LocatorSegment::SpreadsheetCell {
            sheet: String::from("Sheet1"),
            row: 1,
            col: 1,
        }],
    );
    let mut req = RevealContextRequest::new(
        Path::new(""),
        &loc,
        "global.payment.card",
        *key.key_id(),
        Hmac256([0u8; 32]),
    );
    req.source_uri = Some(uri);
    req.mode = ContextDisplayMode::Raw;

    let provider: Arc<dyn SourceLocatorProvider> = Arc::new(DummyProvider);
    match service.reveal_context_with_provider(&req, &key, Some(provider)) {
        RevealContextOutcome::Revealed {
            matched_value,
            metadata,
            ..
        } => {
            assert!(saw_hint.load(Ordering::SeqCst));
            assert_eq!(
                matched_value.as_deref().map(String::as_str),
                Some("4276 3800 1234 5679")
            );
            assert_eq!(metadata.format.as_deref(), Some("xlsx"));
        }
        other => panic!("expected Revealed via supports_remote, got {other:?}"),
    }
}

#[test]
fn mask_dispatcher_can_handle_respects_rejection_guard_without_disk_io() {
    use ads_reveal::{
        DetectorCatalog, FormatRewriter, MaskDispatcher, MaskItem, MaskOptions, MaskOutcome,
    };
    use ads_types::Hmac256;

    struct PdfRejectionGuard;
    impl FormatRewriter for PdfRejectionGuard {
        fn rewriter_name(&self) -> &'static str {
            "pdf-guard"
        }
        fn is_rejection_guard(&self) -> bool {
            true
        }
        fn supports(
            &self,
            file_path: &Path,
            _items: &[MaskItem],
            _options: &MaskOptions<'_>,
        ) -> bool {
            file_path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("pdf"))
        }
        fn mask_batch(
            &self,
            _file_path: &Path,
            _items: &[MaskItem],
            _catalog: &dyn DetectorCatalog,
            _keys: &dyn KeyLookup,
            _options: &MaskOptions<'_>,
        ) -> MaskOutcome {
            MaskOutcome::UnsupportedLocator
        }
    }

    let dispatcher = MaskDispatcher::new().with_rewriter(Box::new(PdfRejectionGuard));
    let item = MaskItem::new(
        Locator::file_byte_range("s3://bucket/nonexistent.pdf", 0, 10),
        "global.payment.card",
        [0u8; 32],
        Hmac256([0u8; 32]),
    );
    let opts = MaskOptions::default();
    assert!(!dispatcher.can_handle(
        Path::new("nonexistent.pdf"),
        std::slice::from_ref(&item),
        &opts
    ));
    assert!(dispatcher.can_handle(
        Path::new("nonexistent.txt"),
        std::slice::from_ref(&item),
        &opts
    ));
}
