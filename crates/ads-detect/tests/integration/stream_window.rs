use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use ads_detect::{
    DetectError, DetectionPlan, DetectionScratch, Engine, PlanOptions, RustEngine, ScanProfile,
    ScratchBudget, StreamCandidate, StreamFinding, UserSigBoundary, UserSignature, WindowSlice,
    resolve_closed_stream_components_before, scan_text_with_profile, scan_window_candidates,
};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_pack::{
    ADSPACK_MAGIC, AnchorGroup, Pack, PackLoadLimits, PackSourceKind, RecognizerSpec,
    ScoringConfig, TokenAlphabet, TokenRule, TrustStore, compute_pack_key_id,
};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_types::{
    FindingFlags, Normalizer, Severity, StreamOverlapWindow, align_stream_stripe_window,
};
use ads_validate::{
    BinTable, CustomValidator, FstSet, InMemoryDictionaryProvider, ValidatorSpec, Verdict,
};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use proptest::prelude::*;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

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

fn simple_det(
    key: &'static str,
    category: &'static str,
    jurisdiction: &'static str,
    pattern: &'static str,
    boundary: BoundaryRule,
    recognizer: RecognizerSpec,
    pattern_llr: f64,
) -> DetSpec<'static> {
    DetSpec {
        key,
        category,
        jurisdiction,
        pattern,
        boundary,
        normalizer: Normalizer::Raw,
        validators: vec![],
        recognizer,
        scoring: make_scoring(0.0, 0.5, pattern_llr, 0, 0),
    }
}

fn build_pack(
    sk: &SigningKey,
    pack_id: &str,
    dets: &[DetSpec<'_>],
    dicts: &InMemoryDictionaryProvider,
) -> Arc<Pack> {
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

    let dict_val = ciborium::Value::serialized(dicts).unwrap();
    let locales_val = ciborium::Value::serialized(&BTreeMap::<String, String>::new()).unwrap();
    let payload = cbor!({
        "pack_id" => pack_id,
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
    Arc::new(Pack::from_bytes(&container, &trust, &PackLoadLimits::default()).unwrap())
}

fn build_pack_one() -> Arc<Pack> {
    let sk = SigningKey::from_bytes(&[19; 32]);
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_bin_table(
        "phrases",
        BinTable::from_entries(["alpha beta", "beta gamma", "alpha beta gamma"]),
    );

    let dets = vec![
        simple_det(
            "ru.phrase",
            "pii",
            "ru",
            r"[a-z ]{4,32}",
            BoundaryRule::symmetric(BoundarySpec::WordUnicode),
            RecognizerSpec::LiteralSet {
                dict_ref: "phrases".to_owned(),
                case_insensitive: true,
                word_stem_ru: false,
            },
            2.0,
        ),
        simple_det(
            "auth.kv_password",
            "secret",
            "global",
            r#"[^\s"':;<>]{4,64}"#,
            BoundaryRule::default(),
            RecognizerSpec::KeyValueAssign {
                keys: vec!["password".to_owned(), "пароль".to_owned()],
                operators: vec![":".to_owned(), "=".to_owned()],
                allow_quoted: true,
                max_gap_bytes: 8,
                also_cell_only: false,
            },
            2.0,
        ),
        simple_det(
            "auth.combo_password",
            "secret",
            "global",
            r"[A-Za-z0-9!@#]{4,16}",
            BoundaryRule::symmetric(BoundarySpec::WordAscii),
            RecognizerSpec::DelimitedPair {
                left_pattern: r"[a-z]{3,10}@[a-z]{3,10}\.[a-z]{2,4}".to_owned(),
                left_boundary: BoundarySpec::WordAscii,
                delimiters: vec![":".to_owned()],
                max_gap_bytes: 0,
            },
            2.0,
        ),
    ];
    build_pack(&sk, "ads.stream.pack1", &dets, &dicts)
}

fn build_pack_two() -> Arc<Pack> {
    let sk = SigningKey::from_bytes(&[23; 32]);
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_fst_set(
        "bip39",
        FstSet::from_entries(["abandon", "ability", "able", "about"]),
    );
    let mut overlap_scoring = make_scoring(-1.0, 0.70, 1.0, 16, 16);
    overlap_scoring
        .context_weights
        .insert("токен".to_owned(), 2.0);
    overlap_scoring.high_recall_threshold = Some(0.45);
    let dets = vec![
        simple_det(
            "crypto.bip39",
            "crypto",
            "global",
            r"[a-z ]{12,64}",
            BoundaryRule::symmetric(BoundarySpec::WordAscii),
            RecognizerSpec::TokenSequence {
                alphabet: TokenAlphabet::AsciiLower,
                word_counts: vec![3],
                min_word_len: 4,
                max_word_len: 10,
                token_rules: vec![TokenRule::Dict {
                    dict_ref: "bip39".to_owned(),
                }],
                stop_dict_ref: None,
                allow_all_caps: false,
                allow_initials: false,
                allow_hyphenated: false,
                max_hyphen_parts: 3,
                sequences: Vec::new(),
            },
            2.0,
        ),
        simple_det(
            "ru.passport_aw",
            "pii",
            "ru",
            r"\d{4} \d{6}",
            BoundaryRule::symmetric(BoundarySpec::Digit),
            RecognizerSpec::AnchoredWindow {
                anchor_groups: vec![AnchorGroup {
                    literals: vec!["паспорт".to_owned()],
                    case_insensitive: true,
                }],
                min_distinct_groups: 1,
                max_left_bytes: 32,
                max_right_bytes: 16,
            },
            2.0,
        ),
        simple_det(
            "secret.ghp",
            "secret",
            "global",
            r"ghp_[A-Za-z0-9]{8}",
            BoundaryRule::symmetric(BoundarySpec::WordAscii),
            RecognizerSpec::PrefixAnchored {
                prefixes: vec!["ghp_".to_owned()],
                case_insensitive: false,
            },
            2.0,
        ),
        simple_det(
            "misc.ci_and_cyr",
            "pii",
            "ru",
            r"(?:(?i:key)[0-9]{3})|(?:\p{Cyrillic}{5})",
            BoundaryRule::symmetric(BoundarySpec::WordUnicode),
            RecognizerSpec::Regex,
            2.0,
        ),
        DetSpec {
            key: "misc.overlap_word",
            category: "pii",
            jurisdiction: "ru",
            pattern: r"\p{Cyrillic}{5} \d{4}",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordUnicode),
            normalizer: Normalizer::Raw,
            validators: vec![],
            recognizer: RecognizerSpec::Regex,
            scoring: overlap_scoring,
        },
    ];
    build_pack(&sk, "ads.stream.pack2", &dets, &dicts)
}

fn multi_pack_plan() -> &'static DetectionPlan {
    static PLAN: OnceLock<DetectionPlan> = OnceLock::new();
    PLAN.get_or_init(|| {
        let opts = PlanOptions {
            user_signatures: vec![UserSignature {
                key: "user.sig".to_owned(),
                literal: "Токен".to_owned(),
                severity: Severity::Medium,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: true,
                mask_default: MaskConfig::redact('*'),
            }],
            ..PlanOptions::default()
        };
        let sources = vec![
            (PackSourceKind::Builtin, build_pack_one()),
            (PackSourceKind::Builtin, build_pack_two()),
        ];
        RustEngine::new()
            .compile_sources_with_options(&sources, &BTreeSet::new(), &opts)
            .unwrap()
    })
}

fn stream_fragment_strategy() -> impl Strategy<Value = String> {
    let tok = prop_oneof![
        Just("alpha beta gammaX".to_owned()),
        Just("alpha beta gamma".to_owned()),
        Just("beta gamma".to_owned()),
        Just(r#""password": "MyS3cr3t!""#.to_owned()),
        Just("пароль = Abcd1234".to_owned()),
        Just("user@mail.ru:P4ssw0rd!".to_owned()),
        Just("паспорт 4500 123456".to_owned()),
        Just("abandon ability able".to_owned()),
        Just("ghp_12345678".to_owned()),
        Just("KEY123".to_owned()),
        Just("Привет".to_owned()),
        Just("токен".to_owned()),
        Just("парол 1234".to_owned()),
        Just("🔒".to_owned()),
        Just(" ".to_owned()),
        Just("x".to_owned()),
    ];
    proptest::collection::vec(tok, 0..=80).prop_map(|v| v.concat())
}

fn make_win(
    core_start: u64,
    core_end: u64,
    window_start: u64,
    window_end: u64,
) -> StreamOverlapWindow {
    StreamOverlapWindow {
        core_start,
        core_end,
        window_start,
        window_end,
        is_bof: true,
        is_eof: true,
    }
}

#[test]
fn scan_window_candidates_rejects_invalid_window_slices_without_panicking() {
    let plan = multi_pack_plan();
    let mut scratch = DetectionScratch::new(plan, ScratchBudget::default()).unwrap();

    // Multi-byte UTF-8 text: 'п' is 2 bytes, '🔒' is 4 bytes.
    let text = "привет 🔒";
    let base = u64::from(u32::MAX) + 4096;
    let len = text.len() as u64;

    let invalid_windows = [
        // window_start > window_end
        (
            text,
            StreamOverlapWindow {
                core_start: base,
                core_end: base,
                window_start: base + 4,
                window_end: base + 2,
                is_bof: false,
                is_eof: false,
            },
        ),
        // bytes.len() != window_len() (too short)
        ("abc", make_win(base, base + 5, base, base + 5)),
        // bytes.len() != window_len() (too long)
        (text, make_win(base, base + 2, base, base + 2)),
        // core_start < window_start
        (text, make_win(base - 1, base + len, base, base + len)),
        // core_end > window_end
        (text, make_win(base, base + len + 1, base, base + len)),
        // core_start > core_end
        (text, make_win(base + 4, base + 2, base, base + len)),
        // core_start inside a multi-byte UTF-8 character ('п' occupies bytes 0..2)
        (text, make_win(base + 1, base + len, base, base + len)),
        // core_end inside '🔒' (last 4 bytes)
        (text, make_win(base, base + len - 1, base, base + len)),
    ];

    for (idx, (bytes, window)) in invalid_windows.into_iter().enumerate() {
        let err = scan_window_candidates(
            plan,
            &mut scratch,
            WindowSlice { bytes, window },
            ScanProfile::Balanced,
            None,
        )
        .unwrap_err();
        assert!(
            matches!(err, DetectError::InvalidArgument(_)),
            "case {idx}: expected InvalidArgument, got {err:?}"
        );
    }
}

#[test]
fn scan_window_candidates_respects_is_bof_and_is_eof_at_nonzero_offset() {
    let plan = multi_pack_plan();
    let mut scratch = DetectionScratch::new(plan, ScratchBudget::default()).unwrap();

    // "KEY123" requires WordUnicode boundaries on both sides.
    let text = "KEY123";
    let base = u64::from(u32::MAX) + 10_000;
    let len = text.len() as u64;

    let bof_off = WindowSlice {
        bytes: text,
        window: StreamOverlapWindow {
            core_start: base,
            core_end: base + len,
            window_start: base,
            window_end: base + len,
            is_bof: false,
            is_eof: true,
        },
    };
    assert_eq!(
        scan_window_candidates(plan, &mut scratch, bof_off, ScanProfile::Balanced, None)
            .unwrap()
            .candidates
            .len(),
        0
    );

    let eof_off = WindowSlice {
        bytes: text,
        window: StreamOverlapWindow {
            core_start: base,
            core_end: base + len,
            window_start: base,
            window_end: base + len,
            is_bof: true,
            is_eof: false,
        },
    };
    assert_eq!(
        scan_window_candidates(plan, &mut scratch, eof_off, ScanProfile::Balanced, None)
            .unwrap()
            .candidates
            .len(),
        0
    );

    let with_both = WindowSlice {
        bytes: text,
        window: make_win(base, base + len, base, base + len),
    };
    let res =
        scan_window_candidates(plan, &mut scratch, with_both, ScanProfile::Balanced, None).unwrap();
    assert_eq!(res.candidates.len(), 1);
    assert_eq!(res.candidates[0].start, base);
    assert_eq!(res.candidates[0].end, base + len);
}

struct AlwaysUnknownValidator;

impl CustomValidator for AlwaysUnknownValidator {
    fn validate_batch(
        &self,
        _plugin_id: &str,
        _detector_key: &str,
        _candidates: &[&[u8]],
        out_verdicts: &mut [Verdict],
    ) {
        out_verdicts.fill(Verdict::Unknown);
    }
}

struct CountingUnknownValidator(std::sync::atomic::AtomicUsize);

impl CountingUnknownValidator {
    const fn new() -> Self {
        Self(std::sync::atomic::AtomicUsize::new(0))
    }

    fn calls(&self) -> usize {
        self.0.load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl CustomValidator for CountingUnknownValidator {
    fn validate_batch(
        &self,
        _plugin_id: &str,
        _detector_key: &str,
        _candidates: &[&[u8]],
        out_verdicts: &mut [Verdict],
    ) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        out_verdicts.fill(Verdict::Unknown);
    }
}

fn plugin_and_nullable_plan() -> DetectionPlan {
    let sk = SigningKey::from_bytes(&[41; 32]);
    let plugin_det = DetSpec {
        key: "custom.plugin_id",
        category: "pii",
        jurisdiction: "global",
        pattern: r"ID-[0-9]{4}",
        boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
        normalizer: Normalizer::Raw,
        validators: vec![ValidatorSpec::CustomValidator {
            plugin_id: "test.plugin".to_owned(),
        }],
        recognizer: RecognizerSpec::Regex,
        scoring: make_scoring(0.0, 0.5, 2.0, 0, 0),
    };
    let nullable_det = simple_det(
        "nullable.opt",
        "pii",
        "global",
        r"a?",
        BoundaryRule::symmetric(BoundarySpec::None),
        RecognizerSpec::Regex,
        2.0,
    );
    let pack = build_pack(
        &sk,
        "ads.stream.plugin_and_null",
        &[plugin_det, nullable_det],
        &InMemoryDictionaryProvider::new(),
    );
    DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap()
}

#[test]
fn scan_window_candidates_propagates_plugin_faults_and_plan_mismatch() {
    let base_plan = multi_pack_plan();
    let mut wrong_scratch = DetectionScratch::new(base_plan, ScratchBudget::default()).unwrap();
    let plugin_plan = plugin_and_nullable_plan();
    let mut plugin_scratch = DetectionScratch::new(&plugin_plan, ScratchBudget::default()).unwrap();

    let base = u64::from(u32::MAX) + 10_000;
    let plugin_text = "ID-4242";
    let plugin_slice = WindowSlice {
        bytes: plugin_text,
        window: make_win(
            base,
            base + plugin_text.len() as u64,
            base,
            base + plugin_text.len() as u64,
        ),
    };

    let mismatch_err = scan_window_candidates(
        &plugin_plan,
        &mut wrong_scratch,
        plugin_slice,
        ScanProfile::Balanced,
        None,
    )
    .unwrap_err();
    assert!(matches!(mismatch_err, DetectError::PlanMismatch { .. }));

    let plugin_out = scan_window_candidates(
        &plugin_plan,
        &mut plugin_scratch,
        plugin_slice,
        ScanProfile::Balanced,
        Some(&AlwaysUnknownValidator),
    )
    .unwrap();
    assert_eq!(plugin_out.plugin_faults.len(), 1);
    assert_eq!(plugin_out.plugin_faults[0].plugin_id, "test.plugin");
    assert_eq!(plugin_out.plugin_faults[0].fault_count, 1);
    assert!(
        plugin_out
            .candidates
            .iter()
            .any(|c| c.flags.contains(FindingFlags::UNVERIFIED_PLUGIN_ERROR))
    );
}

#[test]
fn scan_window_candidates_preserves_nullable_eof_across_stripes() {
    let plugin_plan = plugin_and_nullable_plan();
    let mut plugin_scratch = DetectionScratch::new(&plugin_plan, ScratchBudget::default()).unwrap();
    let base = u64::from(u32::MAX) + 10_000;

    let null_text = "bbbbb";
    let expected_null = scan_text_with_profile(
        &plugin_plan,
        &mut plugin_scratch,
        null_text,
        ScanProfile::Balanced,
        None,
    )
    .unwrap();
    let w0 = align_stream_stripe_window(
        null_text.as_bytes(),
        0,
        null_text.len() as u64,
        0,
        2,
        plugin_plan.max_left_ctx(),
        plugin_plan.max_match_bytes(),
        plugin_plan.max_right_ctx(),
    );
    let w1 = align_stream_stripe_window(
        null_text.as_bytes(),
        0,
        null_text.len() as u64,
        w0.core_end,
        null_text.len() as u64,
        plugin_plan.max_left_ctx(),
        plugin_plan.max_match_bytes(),
        plugin_plan.max_right_ctx(),
    );

    let mut null_cands = Vec::new();
    for w in [w0, w1] {
        let local_start = usize::try_from(w.window_start).unwrap();
        let local_end = usize::try_from(w.window_end).unwrap();
        let out = scan_window_candidates(
            &plugin_plan,
            &mut plugin_scratch,
            WindowSlice {
                bytes: &null_text[local_start..local_end],
                window: StreamOverlapWindow {
                    core_start: base + w.core_start,
                    core_end: base + w.core_end,
                    window_start: base + w.window_start,
                    window_end: base + w.window_end,
                    is_bof: w.is_bof,
                    is_eof: w.is_eof,
                },
            },
            ScanProfile::Balanced,
            None,
        )
        .unwrap();
        null_cands.extend(out.candidates);
    }
    let flushed_null = resolve_closed_stream_components_before(&mut null_cands, None, |id| {
        plugin_plan.detector_key(id)
    });
    assert_eq!(null_cands.len(), 0);
    let actual_null_spans: Vec<_> = flushed_null
        .findings
        .iter()
        .map(|f| (f.detector_id, f.start - base, f.end - base))
        .collect();
    let expected_null_spans: Vec<_> = expected_null
        .findings
        .iter()
        .map(|f| (f.detector_id, f.start as u64, f.end as u64))
        .collect();
    assert_eq!(actual_null_spans, expected_null_spans);
}

#[test]
#[allow(clippy::too_many_lines)]
fn scan_window_candidates_skips_collapsed_eof_stripe_from_fixed_boundaries() {
    let plugin_plan = plugin_and_nullable_plan();
    let mut scratch = DetectionScratch::new(&plugin_plan, ScratchBudget::default()).unwrap();
    let base = u64::from(u32::MAX) + 10_000;

    // 4093 ASCII bytes (containing a plugin-validated match) + 4-byte '😀' = 4097 bytes total.
    // Fixed raw stripe step 4096 cuts inside the trailing '😀' (bytes 4093..4097).
    let stripe_size = 4096u64;
    let mut text = String::from("ID-4242 ");
    text.push_str(&"b".repeat(4093 - text.len()));
    text.push('😀');
    assert_eq!(text.len(), 4097);
    let total_len = text.len() as u64;

    let ref_validator = CountingUnknownValidator::new();
    let expected = scan_text_with_profile(
        &plugin_plan,
        &mut scratch,
        &text,
        ScanProfile::Balanced,
        Some(&ref_validator),
    )
    .unwrap();

    let stream_validator = CountingUnknownValidator::new();
    let mut candidates = Vec::new();
    let mut plugin_fault_counts: BTreeMap<String, u64> = BTreeMap::new();

    for k in 0..2u64 {
        let raw_start = k * stripe_size;
        let raw_end = ((k + 1) * stripe_size).min(total_len);
        let w = align_stream_stripe_window(
            text.as_bytes(),
            0,
            total_len,
            raw_start,
            raw_end,
            plugin_plan.max_left_ctx(),
            plugin_plan.max_match_bytes(),
            plugin_plan.max_right_ctx(),
        );
        if k == 1 {
            assert_eq!((w.core_start, w.core_end), (total_len, total_len));
            assert!(w.is_eof && w.window_end > w.window_start);
        }

        let local_start = usize::try_from(w.window_start).unwrap();
        let local_end = usize::try_from(w.window_end).unwrap();
        let out = scan_window_candidates(
            &plugin_plan,
            &mut scratch,
            WindowSlice {
                bytes: &text[local_start..local_end],
                window: StreamOverlapWindow {
                    core_start: base + w.core_start,
                    core_end: base + w.core_end,
                    window_start: base + w.window_start,
                    window_end: base + w.window_end,
                    is_bof: w.is_bof,
                    is_eof: w.is_eof,
                },
            },
            ScanProfile::Balanced,
            Some(&stream_validator),
        )
        .unwrap();
        candidates.extend(out.candidates);
        for fault in out.plugin_faults {
            *plugin_fault_counts.entry(fault.plugin_id).or_default() += fault.fault_count;
        }
    }

    let flushed = resolve_closed_stream_components_before(&mut candidates, None, |id| {
        plugin_plan.detector_key(id)
    });
    assert_eq!(candidates.len(), 0);

    let actual_norm: Vec<_> = flushed
        .findings
        .iter()
        .map(|f| {
            (
                f.detector_id,
                f.start - base,
                f.end - base,
                f.confidence_bp,
                f.flags,
                f.severity,
                f.detector_key.as_str(),
            )
        })
        .collect();
    let expected_norm: Vec<_> = expected
        .findings
        .iter()
        .map(|f| {
            (
                f.detector_id,
                f.start as u64,
                f.end as u64,
                f.confidence_bp,
                f.flags,
                f.severity,
                f.detector_key.as_str(),
            )
        })
        .collect();
    assert_eq!(actual_norm, expected_norm);
    assert_eq!(stream_validator.calls(), ref_validator.calls());
    let expected_fault_counts: BTreeMap<String, u64> = expected
        .plugin_faults
        .into_iter()
        .map(|f| (f.plugin_id, f.fault_count))
        .collect();
    assert_eq!(plugin_fault_counts, expected_fault_counts);
}

#[test]
fn scan_window_candidates_exercises_cross_stripe_context_scoring_and_high_recall() {
    let plan = multi_pack_plan();
    let mut scratch = DetectionScratch::new(plan, ScratchBudget::default()).unwrap();
    let base = u64::from(u32::MAX) + 10_000;

    // Without "токен" context, "парол 1234" scores 0.5: below Balanced (0.70), above HighRecall (0.45).
    let bare_sample = "парол 1234";
    let bare_slice = WindowSlice {
        bytes: bare_sample,
        window: make_win(
            base,
            base + bare_sample.len() as u64,
            base,
            base + bare_sample.len() as u64,
        ),
    };
    let bal_bare =
        scan_window_candidates(plan, &mut scratch, bare_slice, ScanProfile::Balanced, None)
            .unwrap();
    assert!(
        !bal_bare
            .candidates
            .iter()
            .any(|c| plan.detector_key(c.detector_id) == Some("misc.overlap_word"))
    );

    let hr_bare = scan_window_candidates(
        plan,
        &mut scratch,
        bare_slice,
        ScanProfile::HighRecall,
        None,
    )
    .unwrap();
    assert!(
        hr_bare
            .candidates
            .iter()
            .any(|c| plan.detector_key(c.detector_id) == Some("misc.overlap_word"))
    );

    // With "токен" in left_ctx across a stripe split, Balanced also emits "misc.overlap_word".
    let with_ctx = "токен парол 1234";
    let split = "токен ".len() as u64;
    let w1 = align_stream_stripe_window(
        with_ctx.as_bytes(),
        0,
        with_ctx.len() as u64,
        split,
        with_ctx.len() as u64,
        plan.max_left_ctx(),
        plan.max_match_bytes(),
        plan.max_right_ctx(),
    );
    let local_start = usize::try_from(w1.window_start).unwrap();
    let local_end = usize::try_from(w1.window_end).unwrap();
    let bal_ctx = scan_window_candidates(
        plan,
        &mut scratch,
        WindowSlice {
            bytes: &with_ctx[local_start..local_end],
            window: StreamOverlapWindow {
                core_start: base + w1.core_start,
                core_end: base + w1.core_end,
                window_start: base + w1.window_start,
                window_end: base + w1.window_end,
                is_bof: w1.is_bof,
                is_eof: w1.is_eof,
            },
        },
        ScanProfile::Balanced,
        None,
    )
    .unwrap();
    assert!(
        bal_ctx
            .candidates
            .iter()
            .any(|c| plan.detector_key(c.detector_id) == Some("misc.overlap_word"))
    );
}

proptest! {
    #[test]
    fn proptest_stream_window_reverse_and_arbitrary_order_matches_scan_text(
        text in stream_fragment_strategy(),
        stripe_size in prop_oneof![
            3 => 64usize..=192,
            2 => 193usize..=1024,
            1 => 1025usize..=65536,
        ],
        order_seed in any::<u64>(),
        reverse_only in any::<bool>(),
        high_recall in any::<bool>(),
    ) {
        let plan = multi_pack_plan();
        let profile = if high_recall { ScanProfile::HighRecall } else { ScanProfile::Balanced };
        let base_offset = u64::from(u32::MAX) + 10_000;

        let mut ref_scratch = DetectionScratch::new(plan, ScratchBudget::default()).unwrap();
        let expected = scan_text_with_profile(plan, &mut ref_scratch, &text, profile, None).unwrap();

        let total_len = text.len() as u64;
        let left_ctx = plan.max_left_ctx();
        let max_match_bytes = plan.max_match_bytes();
        let right_ctx = plan.max_right_ctx();

        let mut windows = Vec::new();
        if text.is_empty() {
            windows.push(make_win(base_offset, base_offset, base_offset, base_offset));
        } else {
            let mut raw_start = 0u64;
            while raw_start < total_len {
                let raw_end = raw_start.saturating_add(stripe_size as u64).min(total_len);
                let local = align_stream_stripe_window(
                    text.as_bytes(),
                    0,
                    total_len,
                    raw_start,
                    raw_end,
                    left_ctx,
                    max_match_bytes,
                    right_ctx,
                );
                let next_raw = local.core_end;
                windows.push(StreamOverlapWindow {
                    core_start: base_offset + local.core_start,
                    core_end: base_offset + local.core_end,
                    window_start: base_offset + local.window_start,
                    window_end: base_offset + local.window_end,
                    is_bof: local.is_bof,
                    is_eof: local.is_eof,
                });
                raw_start = next_raw;
            }
        }

        let mut order: Vec<usize> = (0..windows.len()).collect();
        if reverse_only {
            order.reverse();
        } else {
            let mut state = order_seed;
            for i in (1..order.len()).rev() {
                state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^= z >> 31;
                let j = usize::try_from(z % (i as u64 + 1)).unwrap();
                order.swap(i, j);
            }
        }

        let mut scratches = [
            DetectionScratch::new(plan, ScratchBudget::default()).unwrap(),
            DetectionScratch::new(plan, ScratchBudget::default()).unwrap(),
            DetectionScratch::new(plan, ScratchBudget::default()).unwrap(),
        ];
        let mut completed = vec![false; windows.len()];
        let mut next_contiguous = 0usize;
        let mut pending: Vec<StreamCandidate> = Vec::new();
        let mut streamed_findings: Vec<StreamFinding> = Vec::new();

        for (step, &win_idx) in order.iter().enumerate() {
            let win = windows[win_idx];
            let local_start = usize::try_from(win.window_start - base_offset).unwrap();
            let local_end = usize::try_from(win.window_end - base_offset).unwrap();
            let out = scan_window_candidates(
                plan,
                &mut scratches[step % scratches.len()],
                WindowSlice {
                    bytes: &text[local_start..local_end],
                    window: win,
                },
                profile,
                None,
            )
            .unwrap();
            pending.extend(out.candidates);
            completed[win_idx] = true;

            let prev_contiguous = next_contiguous;
            while next_contiguous < windows.len() && completed[next_contiguous] {
                next_contiguous += 1;
            }
            if next_contiguous > prev_contiguous {
                let watermark = windows[next_contiguous - 1].core_end;
                let flushed = resolve_closed_stream_components_before(
                    &mut pending,
                    Some(watermark),
                    |id| plan.detector_key(id),
                );
                streamed_findings.extend(flushed.findings);
            }
        }

        let flushed_tail = resolve_closed_stream_components_before(
            &mut pending,
            None,
            |id| plan.detector_key(id),
        );
        prop_assert_eq!(pending.len(), 0);
        streamed_findings.extend(flushed_tail.findings);

        let actual_norm: Vec<_> = streamed_findings
            .iter()
            .map(|f| {
                (
                    f.detector_id,
                    f.start - base_offset,
                    f.end - base_offset,
                    f.confidence_bp,
                    f.flags,
                    f.severity,
                    f.detector_key.as_str(),
                )
            })
            .collect();
        let expected_norm: Vec<_> = expected
            .findings
            .iter()
            .map(|f| {
                (
                    f.detector_id,
                    f.start as u64,
                    f.end as u64,
                    f.confidence_bp,
                    f.flags,
                    f.severity,
                    f.detector_key.as_str(),
                )
            })
            .collect();
        prop_assert_eq!(actual_norm, expected_norm);
    }
}
