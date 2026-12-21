use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ads_detect::{
    CandidateBackend, CandidateCompileWarning, CandidateRule, CompiledUserRegex, DetectError,
    DetectionPlan, Engine, PlanOptions, RuleEnginePlacement, RustEngine, ScanWindowContext,
    ScratchBudget, UserRegexRule, UserSigBoundary,
};
use ads_mask::MaskConfig;
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_pack::{
    ADSPACK_MAGIC, Pack, PackLoadLimits, PackSourceKind, RecognizerSpec, ResolvedDetector,
    ScoringConfig, TrustStore, compute_pack_key_id,
};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_plugin::{
    ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE, ADS_ENGINE_OPS_V1_3_STRUCT_SIZE, ADS_ERR_BUFFER_TOO_SMALL,
    ADS_ERR_UNSUPPORTED, NativeTrustOrigin, PluginAbi, PluginError, PluginKind,
    RegistryModuleEntry,
};
use ads_plugin_runtime::{NativeInProcessRuntime, PluginEngineAdapter, VerifiedInstalledModule};
use ads_types::{Normalizer, Severity};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tempfile::TempDir;

use crate::c_fixtures;

fn governor() -> Arc<MemoryGovernor> {
    Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        64 * 1024 * 1024,
        None,
        2,
    ))
}

fn user_regex_rule(
    key: &str,
    pattern: &str,
    boundary_mode: UserSigBoundary,
    case_insensitive: bool,
) -> CompiledUserRegex {
    CompiledUserRegex::compile(UserRegexRule {
        key: key.to_owned(),
        pattern: pattern.to_owned(),
        severity: Severity::High,
        boundary_mode,
        case_insensitive,
        mask_default: MaskConfig::default(),
    })
    .expect("compile user regex rule")
}

fn pack_detector(
    key: &str,
    recognizer: &RecognizerSpec,
    pattern: &str,
    boundary: &BoundaryRule,
) -> ResolvedDetector {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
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
    let dets = [cbor!({
        "key" => key,
        "version" => "1.0.0",
        "severity" => "high",
        "category" => "test",
        "jurisdiction" => "global",
        "pattern" => pattern,
        "capabilities_required" => [],
        "boundary" => ciborium::Value::serialized(boundary).unwrap(),
        "normalizer" => ciborium::Value::serialized(&Normalizer::Raw).unwrap(),
        "normalizer_version" => 1u64,
        "validators" => ciborium::Value::serialized(&Vec::<ValidatorSpec>::new()).unwrap(),
        "recognizer" => ciborium::Value::serialized(recognizer).unwrap(),
        "scoring" => ciborium::Value::serialized(&scoring).unwrap(),
        "mask_default" => ciborium::Value::serialized(&MaskConfig::redact('*')).unwrap()
    })
    .unwrap()];
    let dicts = InMemoryDictionaryProvider::new();
    let payload = cbor!({
        "pack_id" => "test.pack",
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
    let det = pack.detectors()[0].clone();
    ResolvedDetector {
        id: det.id,
        detector: det,
        source: PackSourceKind::Builtin,
        source_pack: pack,
    }
}

fn load_v13_adapter(
    dir: &TempDir,
    cfg_json: &str,
    max_db_budget_bytes: u64,
) -> PluginEngineAdapter {
    let loaded = NativeInProcessRuntime::load_from_path(
        c_fixtures::engine_v1_3_cdylib_path(),
        dir.path(),
        PluginKind::Engine,
        cfg_json.as_bytes(),
        governor(),
    )
    .expect("load v1.3 engine");
    PluginEngineAdapter::new(
        Arc::new(loaded),
        "test.engine.v13",
        "1.3.0",
        NativeTrustOrigin::OfficialRelease,
        max_db_budget_bytes,
    )
    .expect("construct PluginEngineAdapter")
}

#[test]
fn engine_v1_1_rejected_with_abi_too_old_before_init() {
    let dir = TempDir::new().expect("tempdir");
    let marker = dir.path().join("init_v11.marker");
    let cfg = format!(r#"{{"init_marker":"{}"}}"#, marker.display());

    let err = NativeInProcessRuntime::load_from_path(
        c_fixtures::engine_v1_1_cdylib_path(),
        dir.path(),
        PluginKind::Engine,
        cfg.as_bytes(),
        governor(),
    )
    .expect_err("pre-v1.3 engine must be rejected");

    match err {
        PluginError::EngineAbiTooOld {
            plugin_id,
            found_struct_size,
            required_struct_size,
        } => {
            assert_eq!(plugin_id, "test.engine.v11");
            assert_eq!(found_struct_size, ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE);
            assert_eq!(required_struct_size, ADS_ENGINE_OPS_V1_3_STRUCT_SIZE);
        }
        other => panic!("expected EngineAbiTooOld, got {other:?}"),
    }
    assert!(
        !marker.exists(),
        "desc.init() must NOT be called when Engine ABI is older than v1.3"
    );
}

#[test]
fn engine_v1_3_with_null_probe_rejected_before_init() {
    let dir = TempDir::new().expect("tempdir");
    let marker = dir.path().join("init_null_probe.marker");
    let cfg = format!(r#"{{"init_marker":"{}"}}"#, marker.display());

    let err = NativeInProcessRuntime::load_from_path(
        c_fixtures::engine_v1_3_null_probe_cdylib_path(),
        dir.path(),
        PluginKind::Engine,
        cfg.as_bytes(),
        governor(),
    )
    .expect_err("v1.3 engine with NULL probe_platform must be rejected");

    assert!(matches!(err, PluginError::EngineAbiTooOld { .. }));
    assert!(
        !marker.exists(),
        "desc.init() must NOT be called when probe_platform is NULL"
    );
}

#[test]
fn engine_v1_3_with_null_get_program_info_rejected_before_init() {
    let dir = TempDir::new().expect("tempdir");
    let marker = dir.path().join("init_null_info.marker");
    let cfg = format!(r#"{{"init_marker":"{}"}}"#, marker.display());

    let err = NativeInProcessRuntime::load_from_path(
        c_fixtures::engine_v1_3_null_info_cdylib_path(),
        dir.path(),
        PluginKind::Engine,
        cfg.as_bytes(),
        governor(),
    )
    .expect_err("v1.3 engine with NULL get_program_info must be rejected");

    assert!(matches!(err, PluginError::EngineAbiTooOld { .. }));
    assert!(
        !marker.exists(),
        "desc.init() must NOT be called when get_program_info is NULL"
    );
}

#[test]
fn probe_platform_unsupported_drops_plugin_cleanly() {
    let dir = TempDir::new().expect("tempdir");
    let log_path = dir.path().join("lifecycle.log");
    let cfg = format!(
        r#"{{"probe_unsupported":true,"lifecycle_log":"{}"}}"#,
        log_path.display()
    );

    let loaded = Arc::new(
        NativeInProcessRuntime::load_from_path(
            c_fixtures::engine_v1_3_cdylib_path(),
            dir.path(),
            PluginKind::Engine,
            cfg.as_bytes(),
            governor(),
        )
        .expect("load v1.3 engine"),
    );

    let err = PluginEngineAdapter::new(
        loaded,
        "test.engine.v13",
        "1.3.0",
        NativeTrustOrigin::OfficialRelease,
        16 * 1024 * 1024,
    )
    .expect_err("probe_platform ADS_ERR_UNSUPPORTED must fail adapter construction");

    assert!(
        matches!(
            err,
            PluginError::PluginInvocationFailed { status, .. } if status == ADS_ERR_UNSUPPORTED
        ),
        "expected ADS_ERR_UNSUPPORTED, got {err:?}"
    );

    let log = std::fs::read_to_string(&log_path).expect("read lifecycle log");
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(lines, vec!["init", "shutdown"]);
}

#[test]
fn untrusted_engine_rejected_by_adapter_constructor() {
    let dir = TempDir::new().expect("tempdir");
    let loaded = Arc::new(
        NativeInProcessRuntime::load_from_path(
            c_fixtures::engine_v1_3_cdylib_path(),
            dir.path(),
            PluginKind::Engine,
            b"{}",
            governor(),
        )
        .expect("load v1.3 engine"),
    );

    let err = PluginEngineAdapter::new(
        loaded,
        "test.engine.v13",
        "1.3.0",
        NativeTrustOrigin::Untrusted,
        16 * 1024 * 1024,
    )
    .expect_err("Untrusted engine must be rejected in constructor");

    assert!(matches!(err, PluginError::IsolationPolicyViolation(_)));
}

#[test]
fn get_program_info_unsupported_returns_fallback_warning_and_destroys_program() {
    let dir = TempDir::new().expect("tempdir");
    let log_path = dir.path().join("lifecycle.log");
    let cfg = format!(
        r#"{{"program_info_unsupported":true,"lifecycle_log":"{}"}}"#,
        log_path.display()
    );
    let adapter = load_v13_adapter(&dir, &cfg, 16 * 1024 * 1024);

    let r0 = user_regex_rule("u.tok", "TOK-[0-9]{4}", UserSigBoundary::WholeWord, false);
    let r1 = user_regex_rule("u.id", "ID-[0-9]{4}", UserSigBoundary::WholeWord, false);
    let rules = [CandidateRule::UserRegex(&r0), CandidateRule::UserRegex(&r1)];

    let out = adapter
        .compile_with_fallback(&rules)
        .expect("compile_with_fallback should degrade cleanly");
    assert!(out.program.is_none());
    assert_eq!(out.rejected_indices, vec![0, 1]);
    assert_eq!(
        out.warnings,
        vec![CandidateCompileWarning::EngineProgramInfoUnsupported {
            backend_id: "vectorscan".to_owned(),
            plugin_id: "test.engine.v13".to_owned(),
            version: "1.3.0".to_owned(),
        }]
    );

    drop(adapter);
    let log = std::fs::read_to_string(&log_path).expect("read lifecycle log");
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(
        lines,
        vec!["init", "compile", "destroy_program", "shutdown"]
    );
}

#[test]
fn database_exceeding_budget_emits_memory_budget_warning_and_falls_back() {
    let dir = TempDir::new().expect("tempdir");
    let log_path = dir.path().join("lifecycle.log");
    let cfg = format!(
        r#"{{"database_bytes":1048576,"lifecycle_log":"{}"}}"#,
        log_path.display()
    );
    let adapter = load_v13_adapter(&dir, &cfg, 524_288);

    let r0 = user_regex_rule("u.tok", "TOK-[0-9]{4}", UserSigBoundary::WholeWord, false);
    let out = adapter
        .compile_with_fallback(&[CandidateRule::UserRegex(&r0)])
        .expect("budget skip should degrade cleanly");

    assert!(out.program.is_none());
    assert_eq!(out.rejected_indices, vec![0]);
    assert_eq!(
        out.warnings,
        vec![CandidateCompileWarning::EngineSkippedMemoryBudget {
            backend_id: "vectorscan".to_owned(),
            plugin_id: "test.engine.v13".to_owned(),
            version: "1.3.0".to_owned(),
            database_bytes: 1_048_576,
            budget_bytes: 524_288,
        }]
    );

    drop(adapter);
    let log = std::fs::read_to_string(&log_path).expect("read lifecycle log");
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(
        lines,
        vec!["init", "compile", "destroy_program", "shutdown"]
    );
}

#[test]
fn strict_raii_teardown_order_scratch_program_shutdown() {
    let dir = TempDir::new().expect("tempdir");
    let log_path = dir.path().join("lifecycle.log");
    let cfg = format!(r#"{{"lifecycle_log":"{}"}}"#, log_path.display());

    {
        let adapter = load_v13_adapter(&dir, &cfg, 16 * 1024 * 1024);
        let r0 = user_regex_rule("u.tok", "TOK-[0-9]{4}", UserSigBoundary::WholeWord, false);
        let out = adapter
            .compile_with_fallback(&[CandidateRule::UserRegex(&r0)])
            .expect("compile");
        let program = out.program.expect("program");
        let scratch = program
            .new_scratch(ScratchBudget::new(1024 * 1024).unwrap())
            .expect("scratch");
        // Drop adapter and program BEFORE scratch to verify Arc keeps teardown strictly ordered!
        drop(adapter);
        drop(program);
        drop(scratch);
    }

    let log = std::fs::read_to_string(&log_path).expect("read lifecycle log");
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(
        lines,
        vec![
            "init",
            "compile",
            "new_scratch",
            "destroy_scratch",
            "destroy_program",
            "shutdown"
        ]
    );
}

#[test]
fn claim_rule_and_serialized_rules_json_v1_contract() {
    let dir = TempDir::new().expect("tempdir");
    let dump_path = dir.path().join("rules.json");
    let cfg = format!(r#"{{"dump_rules_json":"{}"}}"#, dump_path.display());
    let adapter = load_v13_adapter(&dir, &cfg, 16 * 1024 * 1024);

    assert_eq!(adapter.backend_id(), "vectorscan");
    assert_eq!(adapter.supported_capabilities(), &["vectorscan"]);
    let meta = adapter.engine_meta().expect("engine_meta");
    assert_eq!(meta.plugin_id, "test.engine.v13");
    assert_eq!(meta.version, "1.3.0");

    // Claimed: case-insensitive UserRegex (compiled.pattern has (?i:...) -> [Aa][Bb])
    let r_ci = user_regex_rule("u.ci", "ab[0-9]{2}", UserSigBoundary::WholeWord, true);
    assert!(adapter.claim_rule(CandidateRule::UserRegex(&r_ci)));

    // Claimed: variable-length non-ASCII pattern (utf8 = true, want_som = true)
    let r_utf8 = user_regex_rule("u.utf8", "№[0-9]{2,4}", UserSigBoundary::Substring, false);
    assert!(adapter.claim_rule(CandidateRule::UserRegex(&r_utf8)));

    // Rejected: nullable pattern (min_match_bytes == 0)
    let r_nullable = user_regex_rule("u.null", "(?:ab)?", UserSigBoundary::Substring, false);
    assert!(!adapter.claim_rule(CandidateRule::UserRegex(&r_nullable)));

    // Rejected: \p{Cyrillic} (not exportable to Vectorscan dialect)
    let r_cyr = user_regex_rule(
        "u.cyr",
        r"\p{Cyrillic}{3}",
        UserSigBoundary::WholeWord,
        false,
    );
    assert!(!adapter.claim_rule(CandidateRule::UserRegex(&r_cyr)));

    // Rejected: non-regex pack recognizer (PrefixAnchored)
    let non_regex_det = pack_detector(
        "p.pref",
        &RecognizerSpec::PrefixAnchored {
            prefixes: vec!["PREF-".to_owned()],
            case_insensitive: false,
        },
        "PREF-[0-9]{4}",
        &BoundaryRule::default(),
    );
    assert!(!adapter.claim_rule(CandidateRule::Pack(&non_regex_det)));

    // Claimed: regex pack detector
    let regex_det = pack_detector(
        "p.fixed",
        &RecognizerSpec::Regex,
        "ABCD",
        &BoundaryRule::symmetric(BoundarySpec::Alnum),
    );
    assert!(adapter.claim_rule(CandidateRule::Pack(&regex_det)));

    // Compile the 3 claimed rules and inspect dumped rules_json v1
    let claimed = [
        CandidateRule::UserRegex(&r_ci),
        CandidateRule::UserRegex(&r_utf8),
        CandidateRule::Pack(&regex_det),
    ];
    let out = adapter
        .compile_with_fallback(&claimed)
        .expect("compile claimed");
    assert!(out.program.is_some());

    let raw_json = std::fs::read_to_string(&dump_path).expect("read dumped rules json");
    let v: serde_json::Value = serde_json::from_str(&raw_json).expect("valid JSON");
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["dialect"], "vectorscan");
    let arr = v["rules"].as_array().expect("rules array");
    assert_eq!(arr.len(), 3);

    // Rule 0: case-insensitive fixed-length "ab[0-9]{2}" -> exported with [Aa][Bb], utf8=false, want_som=false
    assert_eq!(arr[0]["rule_index"], 0);
    assert!(
        arr[0]["pattern"].as_str().unwrap().contains("[Aa]")
            || arr[0]["pattern"].as_str().unwrap().contains("[aA]"),
        "expected per-character case folding from compiled.pattern, got {}",
        arr[0]["pattern"]
    );
    assert_eq!(arr[0]["min_match_bytes"], 4);
    assert_eq!(arr[0]["max_match_bytes"], 4);
    assert_eq!(arr[0]["utf8"], false);
    assert_eq!(arr[0]["want_som"], false);

    // Rule 1: "№[0-9]{2,4}" -> utf8=true, want_som=true
    assert_eq!(arr[1]["rule_index"], 1);
    assert_eq!(arr[1]["utf8"], true);
    assert_eq!(arr[1]["want_som"], true);

    // Rule 2: "ABCD" -> utf8=false, want_som=false
    assert_eq!(arr[2]["rule_index"], 2);
    assert_eq!(arr[2]["min_match_bytes"], 4);
    assert_eq!(arr[2]["max_match_bytes"], 4);
    assert_eq!(arr[2]["utf8"], false);
    assert_eq!(arr[2]["want_som"], false);
}

#[test]
fn overflow_buffer_too_small_retries_once_and_respects_budget() {
    let dir = TempDir::new().expect("tempdir");
    let cfg = r#"{"scenario":"overflow_300","rule_statuses":"1","scratch_bytes":1024}"#;
    let adapter = load_v13_adapter(&dir, cfg, 16 * 1024 * 1024);

    let r0 = user_regex_rule("u.fixed", "ABCD", UserSigBoundary::Substring, false);
    let program = adapter
        .compile_with_fallback(&[CandidateRule::UserRegex(&r0)])
        .expect("compile")
        .program
        .expect("program");

    // 1. Sufficient budget (1 MiB) -> retries once, returns 300 spans, then reset() shrinks match_buf.
    let mut scratch_ok = program
        .new_scratch(ScratchBudget::new(1024 * 1024).unwrap())
        .expect("scratch ok");
    let initial_mem = scratch_ok.memory_bytes();
    let text = "ABCD";
    let ctx = ScanWindowContext {
        text,
        core_range: 0..text.len(),
        is_bof: true,
        is_eof: true,
        is_cell: false,
    };
    let mut out = Vec::new();
    program
        .scan_window(scratch_ok.as_mut(), &ctx, &mut out)
        .expect("overflow retry should succeed with 1 MiB budget");
    assert_eq!(out.len(), 300);
    assert!(scratch_ok.memory_bytes() > initial_mem);
    scratch_ok.reset();
    assert_eq!(scratch_ok.memory_bytes(), initial_mem);

    // 2. Tight normal-mode budget through PluginEngineProgram::scan_window with 500 matches:
    //    normal_mode_threshold = 1024 + 256*24 + 1088 + 4096 = 12352 B.
    //    A 13000 B budget enters normal mode, but growing match_buf to 500 entries
    //    (1024 + 500*24 + 1088 = 14112 B) exceeds 13000 B -> ScratchLimitExceeded.
    let adapter_500 = load_v13_adapter(
        &dir,
        r#"{"scenario":"overflow_500","rule_statuses":"1","scratch_bytes":1024}"#,
        16 * 1024 * 1024,
    );
    let program_500 = adapter_500
        .compile_with_fallback(&[CandidateRule::UserRegex(&r0)])
        .expect("compile 500")
        .program
        .expect("program 500");
    let mut scratch_tight = program_500
        .new_scratch(ScratchBudget::new(13_000).unwrap())
        .expect("tight normal-mode scratch");
    out.clear();
    let err = program_500
        .scan_window(scratch_tight.as_mut(), &ctx, &mut out)
        .expect_err(
            "500-match overflow must exceed 13000 B budget in PluginEngineProgram::scan_window",
        );
    assert!(matches!(err, DetectError::ScratchLimitExceeded { .. }));
    assert!(scratch_tight.memory_bytes() <= 13_000);
}

#[test]
fn invalid_plugin_matches_return_invalid_argument() {
    let dir = TempDir::new().expect("tempdir");

    for (scenario, rule_statuses, text) in [
        ("bad_reserved", "2", "ABCD1234"),
        ("rejected_rule", "20", "ABCD1234"),
        ("som_gt_end", "2", "ABCD12345678"),
        ("som_eq_end", "2", "ABCD1234"),
        (
            "som_too_long",
            "2",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCD",
        ),
        ("som_non_utf8", "2", "Привет"),
    ] {
        let cfg = format!(r#"{{"scenario":"{scenario}","rule_statuses":"{rule_statuses}"}}"#);
        let adapter = load_v13_adapter(&dir, &cfg, 16 * 1024 * 1024);
        let r0 = user_regex_rule("u.r0", ".{2,8}", UserSigBoundary::Substring, false);
        let r1 = user_regex_rule("u.r1", "ZZZZ", UserSigBoundary::Substring, false);
        let rules = if rule_statuses.len() == 2 {
            vec![CandidateRule::UserRegex(&r0), CandidateRule::UserRegex(&r1)]
        } else {
            vec![CandidateRule::UserRegex(&r0)]
        };
        let program = adapter
            .compile_with_fallback(&rules)
            .expect("compile")
            .program
            .expect("program");
        let mut scratch = program
            .new_scratch(ScratchBudget::new(1024 * 1024).unwrap())
            .expect("scratch");
        let ctx = ScanWindowContext {
            text,
            core_range: 0..text.len(),
            is_bof: true,
            is_eof: true,
            is_cell: false,
        };
        let mut out = Vec::new();
        let err = program
            .scan_window(scratch.as_mut(), &ctx, &mut out)
            .expect_err(&format!("scenario {scenario} must return InvalidArgument"));
        assert!(
            matches!(err, DetectError::InvalidArgument(_)),
            "scenario {scenario}: expected InvalidArgument, got {err:?}"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn s1_match_resolution_end_only_and_som_overlap_stripe() {
    let dir = TempDir::new().expect("tempdir");

    // 1. EndOnly fixed-length (ignores garbage som_start even when ADS_ENGINE_MATCH_END_ONLY flag is omitted)
    {
        let adapter = load_v13_adapter(
            &dir,
            r#"{"scenario":"end_only_fixed","rule_statuses":"1"}"#,
            16 * 1024 * 1024,
        );
        let r0 = user_regex_rule("u.fixed", "ABCD", UserSigBoundary::WholeWord, false);
        let program = adapter
            .compile_with_fallback(&[CandidateRule::UserRegex(&r0)])
            .expect("compile")
            .program
            .expect("program");
        assert_eq!(
            program.rule_placement(0),
            Some(RuleEnginePlacement::ExternalEngineEndOnly)
        );
        let mut scratch = program
            .new_scratch(ScratchBudget::new(1024 * 1024).unwrap())
            .expect("scratch");
        let text = "xABCDy ABCD!";
        let ctx = ScanWindowContext {
            text,
            core_range: 0..text.len(),
            is_bof: true,
            is_eof: true,
            is_cell: false,
        };
        let mut out = Vec::new();
        program
            .scan_window(scratch.as_mut(), &ctx, &mut out)
            .expect("scan");
        assert_eq!(out.len(), 1);
        assert_eq!(&text[out[0].start..out[0].end], "ABCD");
        assert_eq!(out[0].start, 7);
    }

    // 2. Variable-length downgraded EndOnly (resolves all valid left-boundary starts via NFA)
    {
        let adapter = load_v13_adapter(
            &dir,
            r#"{"scenario":"end_only_var","rule_statuses":"1"}"#,
            16 * 1024 * 1024,
        );
        let r0 = user_regex_rule("u.var", "[a-z]{2,4}", UserSigBoundary::Substring, false);
        let program = adapter
            .compile_with_fallback(&[CandidateRule::UserRegex(&r0)])
            .expect("compile")
            .program
            .expect("program");
        let mut scratch = program
            .new_scratch(ScratchBudget::new(1024 * 1024).unwrap())
            .expect("scratch");
        let text = "abcd";
        let ctx = ScanWindowContext {
            text,
            core_range: 0..text.len(),
            is_bof: true,
            is_eof: true,
            is_cell: false,
        };
        let mut out = Vec::new();
        program
            .scan_window(scratch.as_mut(), &ctx, &mut out)
            .expect("scan");
        let starts: Vec<usize> = out.iter().map(|s| s.start).collect();
        // Matches ending at 4 with lengths 4, 3, 2 -> starts 0, 1, 2
        assert_eq!(starts, vec![0, 1, 2]);
    }

    // 3. SomLeftmost + SafeUniqueStart ("TOK-[0-9]{4}" with WholeWord)
    {
        let adapter = load_v13_adapter(
            &dir,
            r#"{"scenario":"som_safe_unique","rule_statuses":"2"}"#,
            16 * 1024 * 1024,
        );
        let r0 = user_regex_rule(
            "u.safe",
            "TOK-[0-9]{4,6}",
            UserSigBoundary::WholeWord,
            false,
        );
        let program = adapter
            .compile_with_fallback(&[CandidateRule::UserRegex(&r0)])
            .expect("compile")
            .program
            .expect("program");
        assert_eq!(
            program.rule_placement(0),
            Some(RuleEnginePlacement::ExternalEngineSom)
        );
        let mut scratch = program
            .new_scratch(ScratchBudget::new(1024 * 1024).unwrap())
            .expect("scratch");
        let text = "id=TOK-1234 ok";
        let ctx = ScanWindowContext {
            text,
            core_range: 0..text.len(),
            is_bof: true,
            is_eof: true,
            is_cell: false,
        };
        let mut out = Vec::new();
        program
            .scan_window(scratch.as_mut(), &ctx, &mut out)
            .expect("scan");
        assert_eq!(out.len(), 1);
        assert_eq!(&text[out[0].start..out[0].end], "TOK-1234");
    }

    // 4. SomLeftmost + MayHaveLeftOkOverlap striped witness:
    //    "9999 |378282246310005" with som_start = 0, core_range = 5..21.
    //    Pattern: (?:[0-9]{4} \|)?[0-9]{15} with left boundary = Digit.
    //    som_start = 0 is outside core_range, while inner start 6 ("378282246310005") is inside core_range
    //    and preceded by '|' (not a Digit), so inner-start scan MUST emit [6, 21)!
    {
        let adapter = load_v13_adapter(
            &dir,
            r#"{"scenario":"som_overlap_stripe","rule_statuses":"2"}"#,
            16 * 1024 * 1024,
        );
        let det = pack_detector(
            "p.overlap",
            &RecognizerSpec::Regex,
            r"(?:[0-9]{4} \|)?[0-9]{15}",
            &BoundaryRule::symmetric(BoundarySpec::Digit),
        );
        let program = adapter
            .compile_with_fallback(&[CandidateRule::Pack(&det)])
            .expect("compile")
            .program
            .expect("program");
        assert_eq!(
            program.rule_placement(0),
            Some(RuleEnginePlacement::ExternalEngineSomInnerCheck)
        );
        let mut scratch = program
            .new_scratch(ScratchBudget::new(1024 * 1024).unwrap())
            .expect("scratch");
        let text = "9999 |378282246310005";
        let ctx = ScanWindowContext {
            text,
            core_range: 5..text.len(),
            is_bof: true,
            is_eof: true,
            is_cell: false,
        };
        let mut out = Vec::new();
        program
            .scan_window(scratch.as_mut(), &ctx, &mut out)
            .expect("scan");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].start, 6);
        assert_eq!(out[0].end, text.len());
        assert_eq!(&text[out[0].start..out[0].end], "378282246310005");
    }
}

#[test]
fn compact_fallback_4096_budget_sparse_passes_and_dense_fails_with_limit_exceeded() {
    let dir = TempDir::new().expect("tempdir");
    let log_path = dir.path().join("compact.log");
    let cfg = format!(
        r#"{{"lifecycle_log":"{}","rule_statuses":"2","scratch_bytes":2048}}"#,
        log_path.display()
    );
    let adapter = load_v13_adapter(&dir, &cfg, 16 * 1024 * 1024);

    let r0 = user_regex_rule("u.tok", "TOK-[0-9]{4}", UserSigBoundary::WholeWord, false);
    let program = adapter
        .compile_with_fallback(&[CandidateRule::UserRegex(&r0)])
        .expect("compile")
        .program
        .expect("program");

    // Zero budget normalizes to DEFAULT_SCRATCH_MAX_BYTES -> NOT compact fallback
    let diag_default = program
        .program_diagnostics(ScratchBudget { max_bytes: 0 })
        .expect("diagnostics");
    assert!(!diag_default.compact_fallback_active);
    assert_eq!(diag_default.claimed_rule_count, 1);
    assert_eq!(diag_default.som_rule_count, 1);

    // 4096 B budget -> compact_fallback_active == true
    let budget_4k = ScratchBudget::new(4096).expect("4096 budget");
    let diag_4k = program.program_diagnostics(budget_4k).expect("diagnostics");
    assert!(diag_4k.compact_fallback_active);

    let mut scratch = program.new_scratch(budget_4k).expect("compact scratch");
    assert!(
        scratch.memory_bytes() <= 1088,
        "compact scratch must stay <= 1088 B, got {}",
        scratch.memory_bytes()
    );

    // Sparse scan passes without loss
    let sparse = "alpha TOK-1234 beta TOK-5678 gamma";
    let ctx_sparse = ScanWindowContext {
        text: sparse,
        core_range: 0..sparse.len(),
        is_bof: true,
        is_eof: true,
        is_cell: false,
    };
    let mut out = Vec::new();
    program
        .scan_window(scratch.as_mut(), &ctx_sparse, &mut out)
        .expect("sparse compact scan must succeed");
    assert_eq!(out.len(), 2);
    assert_eq!(&sparse[out[0].start..out[0].end], "TOK-1234");
    assert_eq!(&sparse[out[1].start..out[1].end], "TOK-5678");

    // Dense scan (>= 256 candidates) fails incrementally with ScratchLimitExceeded
    let dense = "TOK-1234 ".repeat(260);
    let ctx_dense = ScanWindowContext {
        text: &dense,
        core_range: 0..dense.len(),
        is_bof: true,
        is_eof: true,
        is_cell: false,
    };
    out.clear();
    let err = program
        .scan_window(scratch.as_mut(), &ctx_dense, &mut out)
        .expect_err("dense compact scan at 4096 B must exceed budget");
    assert!(matches!(err, DetectError::ScratchLimitExceeded { .. }));

    // Confirm Vectorscan hs_scratch was NEVER allocated in compact mode
    drop(scratch);
    drop(program);
    drop(adapter);
    let log = std::fs::read_to_string(&log_path).expect("read lifecycle log");
    assert!(
        !log.contains("new_scratch"),
        "compact fallback must NOT allocate Vectorscan hs_scratch; log:\n{log}"
    );
}

#[test]
fn end_to_end_detection_plan_with_plugin_engine_adapter() {
    let dir = TempDir::new().expect("tempdir");
    let adapter = Arc::new(load_v13_adapter(
        &dir,
        r#"{"scenario":"som_safe_unique","rule_statuses":"2"}"#,
        16 * 1024 * 1024,
    ));

    let options = PlanOptions {
        user_regexes: vec![UserRegexRule {
            key: "custom.tok".to_owned(),
            pattern: "TOK-[0-9]{4}".to_owned(),
            severity: Severity::High,
            boundary_mode: UserSigBoundary::WholeWord,
            case_insensitive: false,
            mask_default: MaskConfig::default(),
        }],
        ..PlanOptions::default()
    };

    let plan = DetectionPlan::from_sources_with_backends(
        std::iter::empty(),
        &BTreeSet::new(),
        &options,
        &[adapter],
    )
    .expect("compile DetectionPlan with PluginEngineAdapter");

    let mut scratch = RustEngine
        .new_scratch(&plan, ScratchBudget::default())
        .expect("new_scratch");
    let output = RustEngine
        .scan_text(&plan, &mut scratch, "hello TOK-9876 world", None)
        .expect("scan_text");
    assert_eq!(output.findings.len(), 1);
    assert_eq!(output.findings[0].detector_key, "custom.tok");
    assert_eq!(output.findings[0].start, 6);
    assert_eq!(output.findings[0].end, 14);
}

#[test]
fn compile_rules_unsupported_is_error_not_program_info_warning() {
    let dir = TempDir::new().expect("tempdir");
    let adapter = load_v13_adapter(&dir, r#"{"compile_unsupported":true}"#, 16 * 1024 * 1024);
    let r0 = user_regex_rule("u.tok", "TOK-[0-9]{4}", UserSigBoundary::WholeWord, false);

    let err = adapter
        .compile_with_fallback(&[CandidateRule::UserRegex(&r0)])
        .expect_err("compile_rules ADS_ERR_UNSUPPORTED must not be misclassified as EngineProgramInfoUnsupported");
    assert!(matches!(err, DetectError::InvalidArgument(_)));
}

#[test]
fn get_program_info_two_step_resize_over_64_rules_and_huge_count_guard() {
    let dir = TempDir::new().expect("tempdir");

    // 1. 70 rules trigger ADS_ERR_BUFFER_TOO_SMALL on the initial 64-byte buffer and succeed on retry.
    let adapter = load_v13_adapter(&dir, "{}", 16 * 1024 * 1024);
    let compiled_rules: Vec<CompiledUserRegex> = (0..70)
        .map(|i| {
            user_regex_rule(
                &format!("u.r{i}"),
                &format!("TOK{i:02}-[0-9]{{4}}"),
                UserSigBoundary::WholeWord,
                false,
            )
        })
        .collect();
    let rule_refs: Vec<CandidateRule<'_>> = compiled_rules
        .iter()
        .map(CandidateRule::UserRegex)
        .collect();
    let out = adapter
        .compile_with_fallback(&rule_refs)
        .expect("70-rule compile must succeed via 2-step resize");
    let program = out.program.expect("program");
    let diag = program
        .program_diagnostics(ScratchBudget::default())
        .expect("diag");
    assert_eq!(diag.claimed_rule_count, 70);
    assert_eq!(diag.som_rule_count, 70);

    // 2. Corrupt plugin returning huge out_rule_status_count > MAX_DETECTORS is rejected without OOM.
    let loaded = Arc::new(
        NativeInProcessRuntime::load_from_path(
            c_fixtures::engine_v1_3_cdylib_path(),
            dir.path(),
            PluginKind::Engine,
            br#"{"huge_rule_status_count":true}"#,
            governor(),
        )
        .expect("load"),
    );
    let err = loaded
        .compile_engine_rules_checked(
            br#"{"schema_version":1,"dialect":"vectorscan","rules":[{"rule_index":0,"pattern":"ABCD","min_match_bytes":4,"max_match_bytes":4,"utf8":false,"want_som":false}]}"#,
        )
        .expect_err("huge out_rule_status_count must be rejected");
    assert!(matches!(
        err,
        PluginError::PluginInvocationFailed { status, .. } if status == ADS_ERR_BUFFER_TOO_SMALL
    ));
}

#[test]
fn runtime_downgrade_som_rule_with_end_only_flag() {
    let dir = TempDir::new().expect("tempdir");
    let adapter = load_v13_adapter(
        &dir,
        r#"{"scenario":"som_runtime_downgrade_end_only","rule_statuses":"2"}"#,
        16 * 1024 * 1024,
    );
    let r0 = user_regex_rule("u.var", "[a-z]{2,4}", UserSigBoundary::Substring, false);
    let program = adapter
        .compile_with_fallback(&[CandidateRule::UserRegex(&r0)])
        .expect("compile")
        .program
        .expect("program");
    let mut scratch = program
        .new_scratch(ScratchBudget::new(1024 * 1024).unwrap())
        .expect("scratch");
    let text = "abcd";
    let ctx = ScanWindowContext {
        text,
        core_range: 0..text.len(),
        is_bof: true,
        is_eof: true,
        is_cell: false,
    };
    let mut out = Vec::new();
    program
        .scan_window(scratch.as_mut(), &ctx, &mut out)
        .expect("runtime EndOnly downgrade must resolve via NFA and ignore garbage start");
    let starts: Vec<usize> = out.iter().map(|s| s.start).collect();
    assert_eq!(starts, vec![0, 1, 2]);
}

#[test]
fn compact_fallback_16kib_budget_and_normal_mode_nfa_budget_limit() {
    let dir = TempDir::new().expect("tempdir");

    // Pattern with > 4096 NFA states (each alternation branch of 30 literals adds ~31 states;
    // 180 branches -> ~5800 NFA states -> ~2.9 KiB total PatternScratch).
    let branches: Vec<String> = (0..180)
        .map(|i| format!("ALT{i:03}XXXXXXXXXXXXXXXXXXXXXXXX"))
        .collect();
    let big_pat = format!("(?:{})", branches.join("|"));
    let big_rule = user_regex_rule("u.big", &big_pat, UserSigBoundary::Substring, false);
    assert!(big_rule.pattern.nfa_state_count() > 4096);

    // 1. Compact fallback with 16 KiB budget (hs_scratch = 16384 -> normal threshold > 16384):
    //    PatternScratch gets 12 KiB max_bytes, so ~2.9 KiB NFA succeeds cleanly.
    let adapter_compact = load_v13_adapter(
        &dir,
        r#"{"rule_statuses":"1","scratch_bytes":16384}"#,
        16 * 1024 * 1024,
    );
    let prog_compact = adapter_compact
        .compile_with_fallback(&[CandidateRule::UserRegex(&big_rule)])
        .expect("compile")
        .program
        .expect("program");
    let budget_16k = ScratchBudget::new(16 * 1024).unwrap();
    assert!(
        prog_compact
            .program_diagnostics(budget_16k)
            .expect("diag")
            .compact_fallback_active
    );
    let mut sc_16k = prog_compact.new_scratch(budget_16k).expect("16k scratch");
    let text = "ALT005XXXXXXXXXXXXXXXXXXXXXXXX";
    let ctx = ScanWindowContext {
        text,
        core_range: 0..text.len(),
        is_bof: true,
        is_eof: true,
        is_cell: false,
    };
    let mut out = Vec::new();
    prog_compact
        .scan_window(sc_16k.as_mut(), &ctx, &mut out)
        .expect("16 KiB compact fallback must handle ~2.9 KiB dynamic PatternScratch");
    assert_eq!(out.len(), 1);
    sc_16k.reset();
    assert!(sc_16k.memory_bytes() <= 1088);

    // 2. Normal mode NFA verification enforces remaining PatternScratch budget:
    //    Give a pattern with ~60_000 NFA states (~16 KiB dynamic bitsets) in variable-length EndOnly mode
    //    under a 16 KiB normal-mode budget (hs_scratch = 1024, match_buf = 6144 -> remaining = 9216 B).
    let huge_branches: Vec<String> = (0..2200)
        .map(|i| format!("H{i:04}XXXXXXXXXXXXXXXXXXXXXXXX"))
        .collect();
    let huge_pat = format!("(?:{}|Z)", huge_branches.join("|"));
    let huge_rule = user_regex_rule("u.huge", &huge_pat, UserSigBoundary::Substring, false);
    assert!(huge_rule.pattern.nfa_state_count() > 50_000);

    let adapter_normal = load_v13_adapter(
        &dir,
        r#"{"scenario":"end_only_var","rule_statuses":"1","scratch_bytes":1024}"#,
        16 * 1024 * 1024,
    );
    let prog_normal = adapter_normal
        .compile_with_fallback(&[CandidateRule::UserRegex(&huge_rule)])
        .expect("compile huge")
        .program
        .expect("program huge");
    assert!(
        !prog_normal
            .program_diagnostics(budget_16k)
            .expect("diag")
            .compact_fallback_active
    );
    let mut sc_normal = prog_normal
        .new_scratch(budget_16k)
        .expect("normal 16k scratch");
    let huge_text = "H0001XXXXXXXXXXXXXXXXXXXXXXXX";
    let huge_ctx = ScanWindowContext {
        text: huge_text,
        core_range: 0..huge_text.len(),
        is_bof: true,
        is_eof: true,
        is_cell: false,
    };
    out.clear();
    let err = prog_normal
        .scan_window(sc_normal.as_mut(), &huge_ctx, &mut out)
        .expect_err("normal-mode NFA verification exceeding remaining budget must fail with ScratchLimitExceeded");
    assert!(matches!(err, DetectError::ScratchLimitExceeded { .. }));
}

#[test]
fn load_in_process_enforces_trust_and_loads_verified_engine() {
    let dir = TempDir::new().expect("tempdir");
    let artifact_path = c_fixtures::engine_v1_3_cdylib_path().to_path_buf();
    let base_entry = RegistryModuleEntry {
        id: "test.engine.v13".to_owned(),
        version: "1.3.0".parse().unwrap(),
        kind: PluginKind::Engine,
        abi: PluginAbi::NativeCAbi,
        target_triple: ads_plugin_runtime::current_native_target_triple().to_owned(),
        filename: artifact_path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned(),
        sha256_hex: "0".repeat(64),
        size_bytes: std::fs::metadata(&artifact_path).unwrap().len(),
        requires_core: ">=0.1.0".parse().unwrap(),
        companions: Vec::new(),
    };

    // Untrusted is rejected before dlopen
    let untrusted = VerifiedInstalledModule {
        module: base_entry.clone(),
        trust_origin: NativeTrustOrigin::Untrusted,
        module_dir: dir.path().to_path_buf(),
        artifact_path: artifact_path.clone(),
        companion_paths: BTreeMap::new(),
    };
    let err = PluginEngineAdapter::load_in_process(&untrusted, b"{}", governor(), 16 * 1024 * 1024)
        .expect_err("Untrusted must be rejected by load_in_process");
    assert!(matches!(err, PluginError::IsolationPolicyViolation(_)));

    // OfficialRelease loads cleanly
    let trusted = VerifiedInstalledModule {
        module: base_entry,
        trust_origin: NativeTrustOrigin::OfficialRelease,
        module_dir: dir.path().to_path_buf(),
        artifact_path,
        companion_paths: BTreeMap::new(),
    };
    let adapter =
        PluginEngineAdapter::load_in_process(&trusted, b"{}", governor(), 16 * 1024 * 1024)
            .expect("OfficialRelease engine must load via load_in_process");
    assert_eq!(adapter.backend_id(), "vectorscan");
    let meta = adapter.engine_meta().expect("meta");
    assert_eq!(meta.plugin_id, "test.engine.v13");
    assert_eq!(meta.version, "1.3.0");
}

#[test]
#[allow(clippy::too_many_lines)]
fn normal_mode_incremental_budget_check_in_scan_normal_and_nfa_starts() {
    let dir = TempDir::new().expect("tempdir");
    let budget_13k = ScratchBudget::new(13_000).expect("13000 budget");

    // 1. EndOnly variable-length dense input triggers ScratchLimitExceeded inside emit_nfa_verified_starts
    {
        let adapter = load_v13_adapter(
            &dir,
            r#"{"scenario":"end_only_var","rule_statuses":"1","scratch_bytes":1024}"#,
            16 * 1024 * 1024,
        );
        let rule = user_regex_rule(
            "u.dense_end",
            "a[a-z]{0,500}b",
            UserSigBoundary::Substring,
            false,
        );
        let program = adapter
            .compile_with_fallback(&[CandidateRule::UserRegex(&rule)])
            .expect("compile")
            .program
            .expect("program");
        assert!(
            !program
                .program_diagnostics(budget_13k)
                .expect("diag")
                .compact_fallback_active
        );
        let mut scratch = program.new_scratch(budget_13k).expect("normal scratch");
        let text = format!("{}b", "a".repeat(400));
        let ctx = ScanWindowContext {
            text: &text,
            core_range: 0..text.len(),
            is_bof: true,
            is_eof: true,
            is_cell: false,
        };
        let mut out = Vec::new();
        let err = program
            .scan_window(scratch.as_mut(), &ctx, &mut out)
            .expect_err("dense EndOnly input must fail incrementally with ScratchLimitExceeded");
        assert!(
            matches!(err, DetectError::ScratchLimitExceeded { limit: 13_000, .. }),
            "expected ScratchLimitExceeded(limit=13000), got {err:?}"
        );
        assert!(
            out.len()
                .saturating_mul(std::mem::size_of::<ads_detect::CandidateSpan>())
                < 13_000,
            "out grew beyond budget before failing: {} spans",
            out.len()
        );
    }

    // 2. MayHaveLeftOkOverlap dense input triggers ScratchLimitExceeded inside emit_nfa_verified_starts
    {
        let adapter = load_v13_adapter(
            &dir,
            r#"{"scenario":"som_overlap_stripe","rule_statuses":"2","scratch_bytes":1024}"#,
            16 * 1024 * 1024,
        );
        let rule = user_regex_rule(
            "u.dense_overlap",
            "a[a-z]{0,500}b",
            UserSigBoundary::Substring,
            false,
        );
        let program = adapter
            .compile_with_fallback(&[CandidateRule::UserRegex(&rule)])
            .expect("compile")
            .program
            .expect("program");
        assert_eq!(
            program.rule_placement(0),
            Some(RuleEnginePlacement::ExternalEngineSomInnerCheck)
        );
        let mut scratch = program.new_scratch(budget_13k).expect("normal scratch");
        let text = format!("{}b", "a".repeat(400));
        let ctx = ScanWindowContext {
            text: &text,
            core_range: 0..text.len(),
            is_bof: true,
            is_eof: true,
            is_cell: false,
        };
        let mut out = Vec::new();
        let err = program
            .scan_window(scratch.as_mut(), &ctx, &mut out)
            .expect_err("dense MayHaveLeftOkOverlap input must fail incrementally with ScratchLimitExceeded");
        assert!(
            matches!(err, DetectError::ScratchLimitExceeded { limit: 13_000, .. }),
            "expected ScratchLimitExceeded(limit=13000), got {err:?}"
        );
        assert!(
            out.len()
                .saturating_mul(std::mem::size_of::<ads_detect::CandidateSpan>())
                < 13_000,
            "out grew beyond budget before failing: {} spans",
            out.len()
        );
    }

    // 3. scan_normal fixed-length push checks budget incrementally (overflow_300 fits match_buf in 13_000 B,
    //    but pushing 300 CandidateSpans exceeds 13_000 B).
    {
        let adapter = load_v13_adapter(
            &dir,
            r#"{"scenario":"overflow_300","rule_statuses":"1","scratch_bytes":1024}"#,
            16 * 1024 * 1024,
        );
        let rule = user_regex_rule("u.fixed", "ABCD", UserSigBoundary::Substring, false);
        let program = adapter
            .compile_with_fallback(&[CandidateRule::UserRegex(&rule)])
            .expect("compile")
            .program
            .expect("program");
        let mut scratch = program.new_scratch(budget_13k).expect("normal scratch");
        let text = "ABCD";
        let ctx = ScanWindowContext {
            text,
            core_range: 0..text.len(),
            is_bof: true,
            is_eof: true,
            is_cell: false,
        };
        let mut out = Vec::new();
        let err = program
            .scan_window(scratch.as_mut(), &ctx, &mut out)
            .expect_err("300 fixed-length pushes must exceed 13000 B budget");
        assert!(
            matches!(err, DetectError::ScratchLimitExceeded { limit: 13_000, .. }),
            "expected ScratchLimitExceeded(limit=13000), got {err:?}"
        );
        assert!(
            out.len()
                .saturating_mul(std::mem::size_of::<ads_detect::CandidateSpan>())
                < 13_000,
            "out grew beyond budget before failing: {} spans",
            out.len()
        );
    }
}

#[test]
fn compact_fallback_diagnostics_scratch_bytes_and_hybrid_rust_tier_consistency() {
    let dir = TempDir::new().expect("tempdir");
    let adapter = Arc::new(load_v13_adapter(
        &dir,
        r#"{"rule_statuses":"2","scratch_bytes":65536}"#,
        16 * 1024 * 1024,
    ));

    let r_ascii = user_regex_rule("u.tok", "TOK-[0-9]{4}", UserSigBoundary::WholeWord, false);
    let program = adapter
        .compile_with_fallback(&[CandidateRule::UserRegex(&r_ascii)])
        .expect("compile")
        .program
        .expect("program");

    let budget_64k = ScratchBudget::new(65_536).expect("64 KiB budget");
    let pdiag = program.program_diagnostics(budget_64k).expect("diag");
    assert!(pdiag.compact_fallback_active);
    assert_eq!(
        pdiag.scratch_bytes,
        std::mem::size_of::<ads_pattern::PatternScratch>() as u64
    );

    let options = PlanOptions {
        user_regexes: vec![
            UserRegexRule {
                key: "u.tok".to_owned(),
                pattern: "TOK-[0-9]{4}".to_owned(),
                severity: Severity::High,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: false,
                mask_default: MaskConfig::default(),
            },
            UserRegexRule {
                key: "u.cyr".to_owned(),
                pattern: r"\p{Cyrillic}{4}".to_owned(),
                severity: Severity::High,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: false,
                mask_default: MaskConfig::default(),
            },
        ],
        ..PlanOptions::default()
    };
    let plan = DetectionPlan::from_sources_with_backends(
        std::iter::empty(),
        &BTreeSet::new(),
        &options,
        &[adapter],
    )
    .expect("compile hybrid plan");

    let diag = plan.plan_diagnostics(budget_64k);
    assert_eq!(diag.active_backends.len(), 1);
    assert!(diag.active_backends[0].compact_fallback_active);
    assert_eq!(
        diag.active_backends[0].scratch_bytes,
        std::mem::size_of::<ads_pattern::PatternScratch>() as u64
    );
    assert_eq!(
        diag.rust_tier,
        ads_detect::EngineTier::DenseDfa,
        "compact fallback external backend must not falsely push pure-Rust lane to CompactFallback"
    );

    let scratch = plan
        .new_scratch(budget_64k)
        .expect("new_scratch at 64 KiB must succeed");
    assert!(scratch.memory_bytes() <= 65_536);
}

#[test]
fn compile_with_fallback_rejects_nullable_pattern_directly() {
    let dir = TempDir::new().expect("tempdir");
    let adapter = load_v13_adapter(&dir, "{}", 16 * 1024 * 1024);
    let r_nullable = user_regex_rule("u.nullable", "a?", UserSigBoundary::Substring, false);

    let err = adapter
        .compile_with_fallback(&[CandidateRule::UserRegex(&r_nullable)])
        .expect_err("compile_with_fallback must reject nullable pattern (min_match_bytes == 0)");
    assert!(
        matches!(err, DetectError::InvalidArgument(_)),
        "expected InvalidArgument, got {err:?}"
    );
}
