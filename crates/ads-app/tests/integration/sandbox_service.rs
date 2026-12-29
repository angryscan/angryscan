#![allow(clippy::too_many_lines, clippy::items_after_statements)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, ErrorKind};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ads_app::{
    AppError, CustomRuleGroupConfig, ExtractorRegistry, ExtractorTier, InMemoryKeystoreBackend,
    SANDBOX_FILE_TIMEOUT, SANDBOX_MAX_FILE_BYTES, SANDBOX_MAX_MATCHES, SANDBOX_MAX_PATTERN_BYTES,
    SANDBOX_MAX_TEXT_BYTES, SandboxCustomRule, SandboxFileTestOptions, ScanProfileConfig, Severity,
    TrustConfig, UserDictionaryConfig, UserRegexConfig, UserSignatureConfig, Workspace,
    WorkspaceOpenOptions, WorkspaceStore,
};
use ads_config::{CONFIG_SCHEMA_VERSION, UserSigBoundarySetting};
use ads_extract::{
    AttemptEmitter, ExtractContext, ExtractError, ExtractEvent, ExtractInput, ExtractOutcome,
    ExtractorCapabilities, FormatExtractor, ProbeInfo, ProbeMatch, ZipWriter,
};
use ads_mask::MaskConfig;
use ads_pack::{ADSPACK_MAGIC, compute_pack_key_id};
use ads_types::LocatorSegment;
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tempfile::TempDir;

// ---------------------------------------------------------------------------
// Shared test helpers
// ---------------------------------------------------------------------------

fn test_cbor_detector(key: &str, pattern: &str, severity: &str) -> ciborium::Value {
    cbor!({
        "key" => key,
        "version" => "1.0.0",
        "severity" => severity,
        "category" => "pii",
        "jurisdiction" => "GLOBAL",
        "tags" => ["test"],
        "pattern" => pattern,
        "capabilities_required" => [],
        "max_match_bytes" => null,
        "boundary" => { "left" => "None", "right" => "None" },
        "normalizer" => "Raw",
        "normalizer_version" => 1,
        "validators" => [],
        "scoring" => {
            "prior" => -2.0,
            "report_threshold" => 0.5,
            "high_recall_threshold" => 0.35,
            "pattern_llr" => 3.5,
            "field_weights" => {},
            "context_weights" => {},
            "left_ctx" => 16,
            "right_ctx" => 16
        },
        "mask_default" => {
            "strategy" => "Redact",
            "keep_first" => 0,
            "keep_last" => 0,
            "mask_char" => '*'
        }
    })
    .expect("detector cbor")
}

fn build_signed_pack(sk: &SigningKey, pack_id: &str, detectors: &[ciborium::Value]) -> Vec<u8> {
    let locales: BTreeMap<&str, &str> = BTreeMap::new();
    let payload = cbor!({
        "pack_id" => pack_id,
        "pack_version" => "1.0.0",
        "min_engine_abi" => 1,
        "detectors" => detectors,
        "dictionaries" => {
            "bin_tables" => {},
            "fst_sets" => {}
        },
        "locales" => locales
    })
    .expect("payload cbor");

    let mut cbor_bytes = Vec::new();
    ciborium::into_writer(&payload, &mut cbor_bytes).expect("encode cbor");
    let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);

    let key_id = compute_pack_key_id(sk.verifying_key().as_bytes());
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

    let mut out = Vec::with_capacity(header.len() + 64 + compressed.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&sig.to_bytes());
    out.extend_from_slice(&compressed);
    out
}

fn setup_workspace_with_pack(dir: &Path) -> Workspace {
    let sk = SigningKey::from_bytes(&[42u8; 32]);
    let store = WorkspaceStore::portable(dir);
    store.init_dirs().expect("init dirs");
    store
        .save_trust(&TrustConfig {
            schema_version: CONFIG_SCHEMA_VERSION,
            use_builtin_keys: false,
            trusted_pubkeys: vec![hex::encode(sk.verifying_key().as_bytes())],
        })
        .expect("save trust");

    let email_det = test_cbor_detector(
        "test.email",
        r"[A-Za-z0-9._%+-]{1,32}@[A-Za-z0-9.-]{1,32}\.[A-Za-z]{2,10}",
        "high",
    );
    let pack_bytes = build_signed_pack(&sk, "sandbox-test-pack", &[email_det]);
    fs::write(
        store.paths().packs_dir().join("sandbox.adspack"),
        pack_bytes,
    )
    .expect("write pack");

    let mut opts = WorkspaceOpenOptions::portable(dir);
    opts.init_dirs = true;
    opts.keystore_backend = Some(Box::new(InMemoryKeystoreBackend::new()));
    Workspace::open(opts).expect("open workspace")
}

fn build_xlsx_bytes(cells: &[&str]) -> Vec<u8> {
    use std::fmt::Write as _;

    let mut sst = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>value</t></si>"#,
    );
    for cell in cells {
        sst.push_str("<si><t>");
        sst.push_str(cell);
        sst.push_str("</t></si>");
    }
    sst.push_str("</sst>");

    let mut sheet = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row>"#,
    );
    for (idx, _) in cells.iter().enumerate() {
        let row = idx + 2;
        let sst_idx = idx + 1;
        let _ = write!(
            sheet,
            r#"<row r="{row}"><c r="A{row}" t="s"><v>{sst_idx}</v></c></row>"#
        );
    }
    sheet.push_str("</sheetData></worksheet>");

    let workbook = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>"#;

    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    writer
        .write_stored_bytes("xl/workbook.xml", None, workbook.as_bytes())
        .expect("workbook");
    writer
        .write_stored_bytes("xl/sharedStrings.xml", None, sst.as_bytes())
        .expect("sst");
    writer
        .write_stored_bytes("xl/worksheets/sheet1.xml", None, sheet.as_bytes())
        .expect("sheet");
    writer.finish().expect("finish zip").into_inner()
}

/// Slow test extractor that polls `ctx.is_cancelled()` AND emits `ExtractEvent::Progress`
/// every 5 ms (faster than the 30 ms wall-clock timeout) to prove wall-clock cancellation is
/// independent of stall watchdog progress resets.
struct SlowCancelAwareExtractor;

impl FormatExtractor for SlowCancelAwareExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        let mut caps =
            ExtractorCapabilities::new("test.sandbox.slow", "slow", ExtractorTier::BuiltinFast);
        caps.priority = 1;
        caps
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if info.effective_extension() == Some("slow") {
            ProbeMatch::ContainerSpecialized
        } else {
            ProbeMatch::None
        }
    }

    fn extract(
        &self,
        _input: &mut ExtractInput<'_>,
        ctx: &ExtractContext<'_>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError> {
        for _ in 0u64..500 {
            if ctx.is_cancelled() {
                return Err(ExtractError::Cancelled);
            }
            emitter.emit(ExtractEvent::Progress {
                scanned_bytes_delta: 8,
                structural: None,
            })?;
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(ExtractOutcome::Completed {
            detected_format: Some(String::from("slow")),
            estimated: false,
            encoding: None,
        })
    }
}

// ---------------------------------------------------------------------------
// 1. test_custom_rule_on_text tests
// ---------------------------------------------------------------------------

#[test]
fn sandbox_constants_match_spec() {
    assert_eq!(SANDBOX_MAX_TEXT_BYTES, 256 * 1024);
    assert_eq!(SANDBOX_MAX_PATTERN_BYTES, 4 * 1024);
    assert_eq!(SANDBOX_MAX_MATCHES, 500);
    assert_eq!(SANDBOX_MAX_FILE_BYTES, 32 * 1024 * 1024);
    assert_eq!(SANDBOX_FILE_TIMEOUT, Duration::from_secs(10));
}

#[test]
fn custom_rule_on_text_supports_signature_regex_and_dictionary_inline_and_path() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = setup_workspace_with_pack(&tmp.path().join("ws"));

    // 1a. Signature (including draft `enabled: false` tested in sandbox)
    let sig_rule = SandboxCustomRule::Signature(UserSignatureConfig {
        key: String::from("custom.sig"),
        literal: String::from("TOPSECRET_ALPHA"),
        severity: Severity::High,
        boundary_mode: UserSigBoundarySetting::WholeWord,
        case_insensitive: false,
        mask_default: MaskConfig::redact('*'),
        enabled: false,
    });
    let sig_text = "prefix TOPSECRET_ALPHA middle TOPSECRET_ALPHA suffix";
    let sig_res = ws
        .test_custom_rule_on_text(&sig_rule, sig_text)
        .expect("signature sandbox test");
    assert!(!sig_res.truncated);
    assert_eq!(sig_res.total_scanned_bytes, sig_text.len());
    assert_eq!(sig_res.matches.len(), 2);
    assert_eq!(sig_res.matches[0].detector_key, "custom.sig");
    assert_eq!(sig_res.matches[0].severity, Severity::High);
    assert_eq!(sig_res.matches[0].start_byte, 7);
    assert_eq!(sig_res.matches[0].end_byte, 7 + "TOPSECRET_ALPHA".len());
    assert_eq!(
        sig_res.matches[0].masked_preview,
        "*".repeat("TOPSECRET_ALPHA".len())
    );

    // Privacy invariant: serialized JSON must contain ZERO raw matches (even adjacent ones in context) and NO value_hmac
    let sig_json = serde_json::to_string(&sig_res).expect("serialize sig result");
    assert!(
        !sig_json.contains("TOPSECRET_ALPHA"),
        "raw value leaked into JSON: {sig_json}"
    );
    assert!(
        !sig_json.contains("value_hmac"),
        "value_hmac must not appear in sandbox JSON: {sig_json}"
    );
    let ctx0 = sig_res.matches[0]
        .masked_context
        .as_deref()
        .expect("masked_context present");
    assert!(
        !ctx0.contains("TOPSECRET_ALPHA"),
        "adjacent match leaked in masked_context: {ctx0}"
    );

    // 1b. Regex (normal + zero-length-capable `a*` and `\b`)
    let regex_rule = SandboxCustomRule::Regex(UserRegexConfig {
        key: String::from("custom.ticket"),
        pattern: String::from(r"PROJ-[0-9]{4}"),
        severity: Severity::Medium,
        boundary_mode: UserSigBoundarySetting::Substring,
        case_insensitive: false,
        mask_default: MaskConfig::redact('#'),
        enabled: true,
    });
    let regex_text = "refs: PROJ-1042 and PROJ-9981 done";
    let regex_res = ws
        .test_custom_rule_on_text(&regex_rule, regex_text)
        .expect("regex sandbox test");
    assert!(!regex_res.truncated);
    assert_eq!(regex_res.matches.len(), 2);
    assert_eq!(regex_res.matches[0].masked_preview, "#########");
    let regex_json = serde_json::to_string(&regex_res).expect("serialize regex result");
    assert!(!regex_json.contains("PROJ-1042"));
    assert!(!regex_json.contains("PROJ-9981"));
    assert!(!regex_json.contains("value_hmac"));

    // Zero-length-capable linear regexes `a{0,5}` and `(?:a)?` must terminate quickly and emit
    // zero empty matches; unbounded `a*` is rejected fail-closed as InvalidInput by LinearPattern.
    let nullable_rule = SandboxCustomRule::Regex(UserRegexConfig {
        key: String::from("custom.nullable"),
        pattern: String::from("a{0,5}"),
        severity: Severity::Low,
        boundary_mode: UserSigBoundarySetting::Substring,
        case_insensitive: false,
        mask_default: MaskConfig::redact('*'),
        enabled: true,
    });
    let nullable_res = ws
        .test_custom_rule_on_text(&nullable_rule, "b aa c aaa d")
        .expect("a{0,5} must not hang");
    assert_eq!(nullable_res.matches.len(), 2);
    assert!(
        nullable_res
            .matches
            .iter()
            .all(|m| m.start_byte < m.end_byte)
    );
    assert_eq!(
        (
            nullable_res.matches[0].start_byte,
            nullable_res.matches[0].end_byte
        ),
        (2, 4)
    );
    assert_eq!(
        (
            nullable_res.matches[1].start_byte,
            nullable_res.matches[1].end_byte
        ),
        (7, 10)
    );

    let optional_rule = SandboxCustomRule::Regex(UserRegexConfig {
        key: String::from("custom.optional"),
        pattern: String::from("x?"),
        severity: Severity::Low,
        boundary_mode: UserSigBoundarySetting::Substring,
        case_insensitive: false,
        mask_default: MaskConfig::redact('*'),
        enabled: true,
    });
    let optional_res = ws
        .test_custom_rule_on_text(&optional_rule, "hello world")
        .expect("x? must not hang");
    assert!(
        optional_res.matches.is_empty(),
        "zero-length matches must be filtered out: {:?}",
        optional_res.matches
    );

    let star_rule = SandboxCustomRule::Regex(UserRegexConfig {
        key: String::from("custom.star"),
        pattern: String::from("a*"),
        severity: Severity::Low,
        boundary_mode: UserSigBoundarySetting::Substring,
        case_insensitive: false,
        mask_default: MaskConfig::redact('*'),
        enabled: true,
    });
    let star_err = ws
        .test_custom_rule_on_text(&star_rule, "b aa c")
        .expect_err("unbounded a* must be rejected fail-closed");
    assert!(matches!(star_err, AppError::InvalidInput(_)));

    // 1c. Dictionary (inline)
    let dict_inline = SandboxCustomRule::Dictionary(UserDictionaryConfig {
        key: String::from("custom.dict_inline"),
        entries: Some(vec![
            String::from("CodenameFalcon"),
            String::from("CodenameHawk"),
        ]),
        path: None,
        severity: Severity::High,
        boundary_mode: UserSigBoundarySetting::WholeWord,
        case_insensitive: true,
        mask_default: MaskConfig::redact('*'),
        enabled: true,
    });
    let dict_text = "alpha codenamefalcon beta CodenameHawk gamma";
    let dict_res = ws
        .test_custom_rule_on_text(&dict_inline, dict_text)
        .expect("inline dictionary sandbox test");
    assert_eq!(dict_res.matches.len(), 2);
    let dict_json = serde_json::to_string(&dict_res).expect("serialize dict result");
    assert!(!dict_json.to_ascii_lowercase().contains("codenamefalcon"));
    assert!(!dict_json.to_ascii_lowercase().contains("codenamehawk"));
    assert!(!dict_json.contains("value_hmac"));

    // 1d. Dictionary (path relative to workspace config_dir)
    let dicts_dir = ws.paths().config_dir().join("dicts");
    fs::create_dir_all(&dicts_dir).expect("create dicts dir");
    fs::write(
        dicts_dir.join("projects.txt"),
        "# comment\nProjectNebula\nProjectOrion\n",
    )
    .expect("write dictionary file");

    let dict_path = SandboxCustomRule::Dictionary(UserDictionaryConfig {
        key: String::from("custom.dict_path"),
        entries: None,
        path: Some(String::from("dicts/projects.txt")),
        severity: Severity::Critical,
        boundary_mode: UserSigBoundarySetting::WholeWord,
        case_insensitive: false,
        mask_default: MaskConfig::redact('*'),
        enabled: true,
    });
    let dict_path_res = ws
        .test_custom_rule_on_text(&dict_path, "Launch ProjectNebula with ProjectOrion")
        .expect("path dictionary sandbox test");
    assert_eq!(dict_path_res.matches.len(), 2);
    let dict_path_json = serde_json::to_string(&dict_path_res).expect("serialize dict_path result");
    assert!(!dict_path_json.contains("ProjectNebula"));
    assert!(!dict_path_json.contains("ProjectOrion"));
}

#[test]
fn custom_rule_on_text_enforces_size_pattern_and_match_cap_limits() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = setup_workspace_with_pack(&tmp.path().join("ws"));

    let valid_sig = SandboxCustomRule::Signature(UserSignatureConfig {
        key: String::from("custom.limit"),
        literal: String::from("TOK"),
        severity: Severity::Medium,
        boundary_mode: UserSigBoundarySetting::Substring,
        case_insensitive: false,
        mask_default: MaskConfig::redact('*'),
        enabled: true,
    });

    // Text > 256 KiB -> InvalidInput
    let oversized_text = "a".repeat(SANDBOX_MAX_TEXT_BYTES + 1);
    let err = ws
        .test_custom_rule_on_text(&valid_sig, &oversized_text)
        .expect_err("oversized text must fail");
    assert!(
        matches!(err, AppError::InvalidInput(_)),
        "expected InvalidInput for oversized text, got {err:?}"
    );

    // Signature literal > 4 KiB -> InvalidInput
    let oversized_sig = SandboxCustomRule::Signature(UserSignatureConfig {
        key: String::from("custom.big_sig"),
        literal: "x".repeat(SANDBOX_MAX_PATTERN_BYTES + 1),
        severity: Severity::Medium,
        boundary_mode: UserSigBoundarySetting::Substring,
        case_insensitive: false,
        mask_default: MaskConfig::redact('*'),
        enabled: true,
    });
    let err = ws
        .test_custom_rule_on_text(&oversized_sig, "hello")
        .expect_err("oversized signature must fail");
    assert!(
        matches!(err, AppError::InvalidInput(_)),
        "expected InvalidInput for oversized signature, got {err:?}"
    );

    // Regex pattern > 4 KiB -> InvalidInput
    let oversized_regex = SandboxCustomRule::Regex(UserRegexConfig {
        key: String::from("custom.big_regex"),
        pattern: "a".repeat(SANDBOX_MAX_PATTERN_BYTES + 1),
        severity: Severity::Medium,
        boundary_mode: UserSigBoundarySetting::Substring,
        case_insensitive: false,
        mask_default: MaskConfig::redact('*'),
        enabled: true,
    });
    let err = ws
        .test_custom_rule_on_text(&oversized_regex, "hello")
        .expect_err("oversized regex must fail");
    assert!(
        matches!(err, AppError::InvalidInput(_)),
        "expected InvalidInput for oversized regex, got {err:?}"
    );

    // Dictionary entry > 4 KiB -> InvalidInput
    let oversized_dict = SandboxCustomRule::Dictionary(UserDictionaryConfig {
        key: String::from("custom.big_dict"),
        entries: Some(vec!["z".repeat(SANDBOX_MAX_PATTERN_BYTES + 1)]),
        path: None,
        severity: Severity::Medium,
        boundary_mode: UserSigBoundarySetting::Substring,
        case_insensitive: false,
        mask_default: MaskConfig::redact('*'),
        enabled: true,
    });
    let err = ws
        .test_custom_rule_on_text(&oversized_dict, "hello")
        .expect_err("oversized dictionary entry must fail");
    assert!(
        matches!(err, AppError::InvalidInput(_)),
        "expected InvalidInput for oversized dictionary entry, got {err:?}"
    );

    // 600 matches -> truncated == true, exactly 500 matches, and match #500's masked_context
    // must STILL mask match #501 (MaskAllFindings across all findings in text!).
    let mut dense_text = String::new();
    for i in 0..600 {
        use std::fmt::Write as _;
        let _ = write!(dense_text, "TOK_{i:03} ");
    }
    let dense_rule = SandboxCustomRule::Regex(UserRegexConfig {
        key: String::from("custom.tok600"),
        pattern: String::from(r"TOK_[0-9]{3}"),
        severity: Severity::High,
        boundary_mode: UserSigBoundarySetting::Substring,
        case_insensitive: false,
        mask_default: MaskConfig::redact('*'),
        enabled: true,
    });
    let dense_res = ws
        .test_custom_rule_on_text(&dense_rule, &dense_text)
        .expect("600 matches sandbox test");
    assert!(dense_res.truncated);
    assert_eq!(dense_res.matches.len(), SANDBOX_MAX_MATCHES);
    let dense_json = serde_json::to_string(&dense_res).expect("serialize dense result");
    assert!(
        !dense_json.contains("TOK_499") && !dense_json.contains("TOK_500"),
        "neighbor match beyond cap must still be masked in masked_context"
    );
    assert!(!dense_json.contains("value_hmac"));
}

// ---------------------------------------------------------------------------
// 2. test_profile_on_file tests
// ---------------------------------------------------------------------------

#[test]
fn profile_on_file_scans_xlsx_and_env_with_unsaved_profile_and_creates_no_scan_store() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = setup_workspace_with_pack(&tmp.path().join("ws"));

    // Save a custom rule group in workspace rules/
    let group = CustomRuleGroupConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("corp-secrets"),
        name: Some(String::from("Corp Secrets")),
        description: None,
        signatures: vec![UserSignatureConfig {
            key: String::from("group.api_marker"),
            literal: String::from("CORP_API_KEY_9988"),
            severity: Severity::Critical,
            boundary_mode: UserSigBoundarySetting::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
            enabled: true,
        }],
        regexes: Vec::new(),
        dictionaries: Vec::new(),
    };
    ws.store().save_rule_group(&group).expect("save rule group");

    // Unsaved profile referencing the rule group (never persisted to profiles/)
    let unsaved_profile = ScanProfileConfig {
        id: String::from("unsaved-draft"),
        enabled_rule_groups: vec![String::from("corp-secrets")],
        ..ScanProfileConfig::default()
    };

    // 2a. Real .env text file
    let env_path = tmp.path().join("app.env");
    fs::write(
        &env_path,
        "ADMIN_EMAIL=alice.secret@corp.example\nAPI_TOKEN=CORP_API_KEY_9988\n",
    )
    .expect("write .env");

    let env_res = ws
        .test_profile_on_file(&unsaved_profile, &env_path)
        .expect("sandbox test on .env");
    assert!(!env_res.truncated);
    assert!(env_res.file_size_bytes > 0);
    assert!(env_res.scanned_bytes > 0);
    assert_eq!(env_res.findings.len(), 2);
    assert!(
        env_res
            .findings
            .iter()
            .any(|f| f.detector_key == "test.email" && f.category == "pii")
    );
    assert!(
        env_res
            .findings
            .iter()
            .any(|f| f.detector_key == "group.api_marker" && f.category == "user_signature")
    );
    assert!(env_res.findings.iter().all(|f| f.masked_context.is_some()));

    let env_json = serde_json::to_string(&env_res).expect("serialize .env result");
    assert!(
        !env_json.contains("alice.secret@corp.example"),
        "raw email leaked into .env sandbox JSON: {env_json}"
    );
    assert!(
        !env_json.contains("CORP_API_KEY_9988"),
        "raw custom secret leaked into .env sandbox JSON: {env_json}"
    );
    assert!(
        !env_json.contains("value_hmac"),
        "value_hmac must not appear in sandbox file JSON: {env_json}"
    );

    // 2b. Real .xlsx file
    let xlsx_path = tmp.path().join("report.xlsx");
    let xlsx_bytes = build_xlsx_bytes(&["bob.private@corp.example", "token=CORP_API_KEY_9988"]);
    fs::write(&xlsx_path, &xlsx_bytes).expect("write .xlsx");

    let xlsx_res = ws
        .test_profile_on_file(&unsaved_profile, &xlsx_path)
        .expect("sandbox test on .xlsx");
    assert!(!xlsx_res.truncated);
    assert_eq!(xlsx_res.file_size_bytes, xlsx_bytes.len() as u64);
    assert_eq!(xlsx_res.findings.len(), 2);
    assert!(xlsx_res.findings.iter().all(|f| {
        f.locator
            .segments
            .iter()
            .any(|seg| matches!(seg, LocatorSegment::SpreadsheetCell { .. }))
    }));
    let xlsx_json = serde_json::to_string(&xlsx_res).expect("serialize .xlsx result");
    assert!(!xlsx_json.contains("bob.private@corp.example"));
    assert!(!xlsx_json.contains("CORP_API_KEY_9988"));
    assert!(!xlsx_json.contains("value_hmac"));

    // 2c. ZERO ScanStore artifacts created (check scans/ BEFORE calling list_scans(),
    // which creates index.json/.index.lock lazily on first read).
    let scans_dir = ws.paths().scans_dir();
    if scans_dir.exists() {
        let entries: Vec<_> = fs::read_dir(&scans_dir).expect("read scans dir").collect();
        assert!(
            entries.is_empty(),
            "scans/ directory must remain empty after sandbox tests, found: {entries:?}"
        );
    }
    let scans = ws.scan_view().list_scans().expect("list scans");
    assert!(
        scans.is_empty(),
        "sandbox must never create ScanStore entries, found: {scans:?}"
    );
}

#[test]
fn profile_on_file_rejects_symlink_directory_fifo_and_oversized_files() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = setup_workspace_with_pack(&tmp.path().join("ws"));
    let profile = ScanProfileConfig::default();

    // Directory -> InvalidInput
    let sub_dir = tmp.path().join("a_dir");
    fs::create_dir(&sub_dir).expect("create dir");
    let err = ws
        .test_profile_on_file(&profile, &sub_dir)
        .expect_err("directory must be rejected");
    assert!(
        matches!(err, AppError::InvalidInput(_)),
        "expected InvalidInput for directory, got {err:?}"
    );

    // Oversized file (> 32 MiB sparse file) -> InvalidInput before reading
    let huge_path = tmp.path().join("huge.txt");
    let huge_file = fs::File::create(&huge_path).expect("create sparse file");
    huge_file
        .set_len(SANDBOX_MAX_FILE_BYTES + 1)
        .expect("set_len > 32 MiB");
    drop(huge_file);
    let err = ws
        .test_profile_on_file(&profile, &huge_path)
        .expect_err("file > 32 MiB must be rejected");
    assert!(
        matches!(err, AppError::InvalidInput(_)),
        "expected InvalidInput for > 32 MiB file, got {err:?}"
    );

    // Symlink -> InvalidInput
    #[cfg(unix)]
    {
        let target_path = tmp.path().join("real.txt");
        fs::write(&target_path, "alice@corp.example").expect("write target");
        let link_path = tmp.path().join("link.txt");
        std::os::unix::fs::symlink(&target_path, &link_path).expect("create symlink");
        let err = ws
            .test_profile_on_file(&profile, &link_path)
            .expect_err("symlink must be rejected");
        assert!(
            matches!(err, AppError::InvalidInput(_)),
            "expected InvalidInput for symlink, got {err:?}"
        );

        // FIFO special file -> InvalidInput without hanging!
        let fifo_path = tmp.path().join("test.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("spawn mkfifo");
        assert!(status.success(), "mkfifo failed");
        let err = ws
            .test_profile_on_file(&profile, &fifo_path)
            .expect_err("FIFO must be rejected without hanging");
        assert!(
            matches!(err, AppError::InvalidInput(_)),
            "expected InvalidInput for FIFO, got {err:?}"
        );
    }
}

#[test]
fn profile_on_file_rejects_invalid_rule_group_and_invalid_dictionary_path() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = setup_workspace_with_pack(&tmp.path().join("ws"));
    let sample_file = tmp.path().join("sample.txt");
    fs::write(&sample_file, "hello world").expect("write sample");

    // Nonexistent rule group in unsaved profile
    let bad_group_profile = ScanProfileConfig {
        id: String::from("bad-group"),
        enabled_rule_groups: vec![String::from("does-not-exist")],
        ..ScanProfileConfig::default()
    };
    let err = ws
        .test_profile_on_file(&bad_group_profile, &sample_file)
        .expect_err("missing rule group must fail");
    assert!(
        matches!(err, AppError::Config(_) | AppError::InvalidInput(_)),
        "unexpected error for missing rule group: {err:?}"
    );

    // Path traversal in user_dictionaries[].path
    let bad_dict_profile = ScanProfileConfig {
        id: String::from("bad-dict"),
        user_dictionaries: vec![UserDictionaryConfig {
            key: String::from("custom.bad_dict"),
            entries: None,
            path: Some(String::from("../escape.txt")),
            severity: Severity::High,
            boundary_mode: UserSigBoundarySetting::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
            enabled: true,
        }],
        ..ScanProfileConfig::default()
    };
    let err = ws
        .test_profile_on_file(&bad_dict_profile, &sample_file)
        .expect_err("path traversal in user_dictionaries must fail");
    assert!(
        matches!(err, AppError::Config(_) | AppError::InvalidInput(_)),
        "unexpected error for invalid dictionary path: {err:?}"
    );
}

#[test]
fn profile_on_file_aborts_deterministically_on_wall_clock_timeout() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws_timeout");
    let store = WorkspaceStore::portable(&ws_dir);
    store.init_dirs().expect("init dirs");

    let mut reg = ExtractorRegistry::with_builtin_extractors();
    reg.register(Arc::new(SlowCancelAwareExtractor));

    let mut opts = WorkspaceOpenOptions::portable(&ws_dir);
    opts.init_dirs = true;
    opts.keystore_backend = Some(Box::new(InMemoryKeystoreBackend::new()));
    opts.extractor_registry = Some(Arc::new(reg));
    let ws = Workspace::open(opts).expect("open workspace with slow extractor");

    let slow_file = tmp.path().join("work.slow");
    fs::write(&slow_file, "payload").expect("write slow file");

    let profile = ScanProfileConfig::default();

    // 1. Deterministic 30ms timeout aborts the 2.5s slow extractor cleanly via CancelToken.
    let started = std::time::Instant::now();
    let err = ws
        .sandbox()
        .test_profile_on_file_with_options(
            &profile,
            &slow_file,
            &SandboxFileTestOptions {
                timeout: Duration::from_millis(30),
                ..SandboxFileTestOptions::default()
            },
        )
        .expect_err("slow extractor must time out");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "timeout took too long: {:?}",
        started.elapsed()
    );
    assert!(
        matches!(&err, AppError::Io(io_err) if io_err.kind() == ErrorKind::TimedOut),
        "expected Io(TimedOut), got {err:?}"
    );

    // 2. Zero timeout fails immediately with TimedOut.
    let err_zero = ws
        .sandbox()
        .test_profile_on_file_with_options(
            &profile,
            &slow_file,
            &SandboxFileTestOptions {
                timeout: Duration::ZERO,
                ..SandboxFileTestOptions::default()
            },
        )
        .expect_err("zero timeout must fail immediately");
    assert!(
        matches!(&err_zero, AppError::Io(io_err) if io_err.kind() == ErrorKind::TimedOut),
        "expected Io(TimedOut) for zero timeout, got {err_zero:?}"
    );
}

#[test]
fn profile_on_file_caps_findings_at_max_matches_and_handles_clean_files() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = setup_workspace_with_pack(&tmp.path().join("ws"));
    let profile = ScanProfileConfig::default();

    // Clean file: 0 findings, scanned_bytes > 0, format populated, truncated == false
    let clean_path = tmp.path().join("clean.txt");
    fs::write(&clean_path, "just a completely normal text document\n").expect("write clean");
    let clean_res = ws
        .test_profile_on_file(&profile, &clean_path)
        .expect("sandbox clean file");
    assert!(!clean_res.truncated);
    assert_eq!(clean_res.findings.len(), 0);
    assert!(clean_res.scanned_bytes > 0);
    assert!(clean_res.format.is_some());

    // Dense file with 550 emails -> capped at SANDBOX_MAX_MATCHES (500) with truncated == true
    let mut dense = String::new();
    for i in 0..550 {
        use std::fmt::Write as _;
        let _ = writeln!(dense, "user{i:03}@dense.example");
    }
    let dense_path = tmp.path().join("dense.txt");
    fs::write(&dense_path, &dense).expect("write dense");
    let dense_res = ws
        .test_profile_on_file(&profile, &dense_path)
        .expect("sandbox dense file");
    assert!(dense_res.truncated);
    assert_eq!(dense_res.findings.len(), SANDBOX_MAX_MATCHES);
    let dense_json = serde_json::to_string(&dense_res).expect("serialize dense file result");
    assert!(!dense_json.contains("user000@dense.example"));
    assert!(!dense_json.contains("user499@dense.example"));
    assert!(!dense_json.contains("user500@dense.example"));
    assert!(!dense_json.contains("value_hmac"));
}

#[test]
fn profile_on_file_reports_skipped_binary_and_enforces_disabled_dict_and_symlink_dict_guards() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = setup_workspace_with_pack(&tmp.path().join("ws"));
    let profile = ScanProfileConfig::default();

    // F4: Unsupported binary file triggers ObjectStatus::Skipped -> Err(AppError::InvalidInput)
    let bin_path = tmp.path().join("opaque.bin");
    fs::write(
        &bin_path,
        [0x00u8, 0x01, 0x02, 0x03, 0xFF, 0xFE, 0x00, 0x7F],
    )
    .expect("write bin");
    let err = ws
        .test_profile_on_file(&profile, &bin_path)
        .expect_err("skipped binary file must not return silent empty Ok");
    assert!(
        matches!(&err, AppError::InvalidInput(msg) if msg.contains("skipped")),
        "expected InvalidInput mentioning skipped, got {err:?}"
    );

    // F5a: Disabled dictionary with oversized entry (> 4096 bytes) must still be rejected
    let sample_txt = tmp.path().join("ok.txt");
    fs::write(&sample_txt, "hello world").expect("write ok.txt");
    let bad_disabled_dict_profile = ScanProfileConfig {
        id: String::from("bad-disabled-dict"),
        user_dictionaries: vec![UserDictionaryConfig {
            key: String::from("custom.disabled_oversized"),
            entries: Some(vec!["x".repeat(SANDBOX_MAX_PATTERN_BYTES + 1)]),
            path: None,
            severity: Severity::Low,
            boundary_mode: UserSigBoundarySetting::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
            enabled: false,
        }],
        ..ScanProfileConfig::default()
    };
    let err = ws
        .test_profile_on_file(&bad_disabled_dict_profile, &sample_txt)
        .expect_err("disabled dictionary with >4KiB entry must be rejected");
    assert!(
        matches!(err, AppError::InvalidInput(_)),
        "expected InvalidInput, got {err:?}"
    );

    // F5b: Absolute symlink or FIFO in user_dictionaries[].path must be rejected without hanging
    #[cfg(unix)]
    {
        let real_dict = tmp.path().join("real_dict.txt");
        fs::write(&real_dict, "SecretWord\n").expect("write real dict");
        let link_dict = tmp.path().join("link_dict.txt");
        std::os::unix::fs::symlink(&real_dict, &link_dict).expect("symlink dict");

        let symlink_dict_rule = SandboxCustomRule::Dictionary(UserDictionaryConfig {
            key: String::from("custom.symlink_dict"),
            entries: None,
            path: Some(link_dict.to_string_lossy().into_owned()),
            severity: Severity::High,
            boundary_mode: UserSigBoundarySetting::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
            enabled: true,
        });
        let err = ws
            .test_custom_rule_on_text(&symlink_dict_rule, "SecretWord")
            .expect_err("symlink dictionary path must be rejected");
        assert!(
            matches!(err, AppError::InvalidInput(_)),
            "expected InvalidInput for symlink dict, got {err:?}"
        );

        let fifo_dict = tmp.path().join("dict.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_dict)
            .status()
            .expect("spawn mkfifo");
        assert!(status.success(), "mkfifo failed");
        let fifo_dict_profile = ScanProfileConfig {
            id: String::from("fifo-dict"),
            user_dictionaries: vec![UserDictionaryConfig {
                key: String::from("custom.fifo_dict"),
                entries: None,
                path: Some(fifo_dict.to_string_lossy().into_owned()),
                severity: Severity::High,
                boundary_mode: UserSigBoundarySetting::Substring,
                case_insensitive: false,
                mask_default: MaskConfig::redact('*'),
                enabled: true,
            }],
            ..ScanProfileConfig::default()
        };
        let err = ws
            .test_profile_on_file(&fifo_dict_profile, &sample_txt)
            .expect_err("FIFO dictionary path must be rejected without hanging");
        assert!(
            matches!(err, AppError::InvalidInput(_)),
            "expected InvalidInput for FIFO dict, got {err:?}"
        );

        // F5c: Symlink and FIFO dictionary inside `enabled_rule_groups` must also be rejected
        // fail-closed without hanging (and a valid regular file dictionary in a group works).
        let symlink_group = CustomRuleGroupConfig {
            schema_version: CONFIG_SCHEMA_VERSION,
            id: String::from("grp-symlink-dict"),
            name: None,
            description: None,
            signatures: Vec::new(),
            regexes: Vec::new(),
            dictionaries: vec![UserDictionaryConfig {
                key: String::from("grp.symlink_dict"),
                entries: None,
                path: Some(link_dict.to_string_lossy().into_owned()),
                severity: Severity::High,
                boundary_mode: UserSigBoundarySetting::Substring,
                case_insensitive: false,
                mask_default: MaskConfig::redact('*'),
                enabled: true,
            }],
        };
        ws.store()
            .save_rule_group(&symlink_group)
            .expect("save symlink group");
        let symlink_grp_profile = ScanProfileConfig {
            id: String::from("grp-symlink"),
            enabled_rule_groups: vec![String::from("grp-symlink-dict")],
            ..ScanProfileConfig::default()
        };
        let err = ws
            .test_profile_on_file(&symlink_grp_profile, &sample_txt)
            .expect_err("symlink dict inside enabled_rule_groups must be rejected");
        assert!(
            matches!(err, AppError::InvalidInput(_)),
            "expected InvalidInput for group symlink dict, got {err:?}"
        );

        let fifo_group = CustomRuleGroupConfig {
            schema_version: CONFIG_SCHEMA_VERSION,
            id: String::from("grp-fifo-dict"),
            name: None,
            description: None,
            signatures: Vec::new(),
            regexes: Vec::new(),
            dictionaries: vec![UserDictionaryConfig {
                key: String::from("grp.fifo_dict"),
                entries: None,
                path: Some(fifo_dict.to_string_lossy().into_owned()),
                severity: Severity::High,
                boundary_mode: UserSigBoundarySetting::Substring,
                case_insensitive: false,
                mask_default: MaskConfig::redact('*'),
                enabled: true,
            }],
        };
        ws.store()
            .save_rule_group(&fifo_group)
            .expect("save fifo group");
        let fifo_grp_profile = ScanProfileConfig {
            id: String::from("grp-fifo"),
            enabled_rule_groups: vec![String::from("grp-fifo-dict")],
            ..ScanProfileConfig::default()
        };
        let err = ws
            .test_profile_on_file(&fifo_grp_profile, &sample_txt)
            .expect_err("FIFO dict inside enabled_rule_groups must be rejected without hanging");
        assert!(
            matches!(err, AppError::InvalidInput(_)),
            "expected InvalidInput for group FIFO dict, got {err:?}"
        );

        let valid_group = CustomRuleGroupConfig {
            schema_version: CONFIG_SCHEMA_VERSION,
            id: String::from("grp-valid-dict"),
            name: None,
            description: None,
            signatures: Vec::new(),
            regexes: Vec::new(),
            dictionaries: vec![UserDictionaryConfig {
                key: String::from("grp.valid_dict"),
                entries: None,
                path: Some(real_dict.to_string_lossy().into_owned()),
                severity: Severity::High,
                boundary_mode: UserSigBoundarySetting::WholeWord,
                case_insensitive: false,
                mask_default: MaskConfig::redact('*'),
                enabled: true,
            }],
        };
        ws.store()
            .save_rule_group(&valid_group)
            .expect("save valid group");
        let match_txt = tmp.path().join("match_dict.txt");
        fs::write(&match_txt, "found SecretWord here").expect("write match_dict.txt");
        let valid_grp_profile = ScanProfileConfig {
            id: String::from("grp-valid"),
            enabled_rule_groups: vec![String::from("grp-valid-dict")],
            ..ScanProfileConfig::default()
        };
        let grp_res = ws
            .test_profile_on_file(&valid_grp_profile, &match_txt)
            .expect("valid file-backed dictionary in enabled_rule_groups must succeed");
        assert_eq!(grp_res.findings.len(), 1);
        assert_eq!(grp_res.findings[0].detector_key, "grp.valid_dict");
    }

    // F6: Both active (`enabled: true`) and inactive (`enabled: false`) invalid regex rules
    // in an unsaved profile must return `AppError::InvalidInput` consistently.
    for enabled in [true, false] {
        let bad_regex_profile = ScanProfileConfig {
            id: format!("bad-regex-{enabled}"),
            user_regexes: vec![UserRegexConfig {
                key: String::from("custom.bad_regex"),
                pattern: String::from("a*"),
                severity: Severity::High,
                boundary_mode: UserSigBoundarySetting::Substring,
                case_insensitive: false,
                mask_default: MaskConfig::redact('*'),
                enabled,
            }],
            ..ScanProfileConfig::default()
        };
        let err = ws
            .test_profile_on_file(&bad_regex_profile, &sample_txt)
            .expect_err("invalid user regex must fail");
        assert!(
            matches!(err, AppError::InvalidInput(_)),
            "expected InvalidInput for invalid regex (enabled={enabled}), got {err:?}"
        );
    }
}
