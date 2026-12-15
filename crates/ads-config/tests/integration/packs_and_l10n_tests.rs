use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use ads_config::{
    ConfigError, EN_FTL, FluentArgs, Localizer, PackDiscoveryOptions, PackDiscoveryOrigin,
    PackLoadWarning, RU_FTL, TrustConfig, WorkspaceStore, build_trust_store,
    discover_and_load_packs, resolve_locale,
};
use ads_pack::{ADSPACK_MAGIC, PackError, compute_pack_key_id};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use fluent_bundle::FluentResource;
use fluent_bundle::concurrent::FluentBundle;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tempfile::TempDir;
use unic_langid::LanguageIdentifier;

fn signing_key_from_byte(seed_byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed_byte; 32])
}

fn pack_cbor_detector(key: &str, version: &str, pattern: &str) -> ciborium::Value {
    cbor!({
        "key" => key,
        "version" => version,
        "severity" => "high",
        "category" => "pii",
        "pattern" => pattern,
        "capabilities_required" => [],
        "max_match_bytes" => null,
        "boundary" => { "left" => "Digit", "right" => "Digit" },
        "normalizer" => "DigitsOnly",
        "normalizer_version" => 1,
        "validators" => [],
        "scoring" => {
            "prior" => -2.0,
            "report_threshold" => 0.7,
            "pattern_llr" => 1.5,
            "field_weights" => {},
            "context_weights" => {},
            "left_ctx" => 32,
            "right_ctx" => 32
        },
        "mask_default" => {
            "strategy" => "PreserveFormat",
            "keep_first" => 2,
            "keep_last" => 2,
            "mask_char" => '*'
        }
    })
    .expect("detector cbor")
}

fn build_signed_pack_bytes(
    sk: &SigningKey,
    pack_id: &str,
    pack_version: &str,
    detectors: &[ciborium::Value],
    locales: &BTreeMap<&str, &str>,
) -> Vec<u8> {
    let payload = cbor!({
        "pack_id" => pack_id,
        "pack_version" => pack_version,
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

fn write_test_pack(
    path: &Path,
    sk: &SigningKey,
    pack_id: &str,
    detector_key: &str,
    locales: &BTreeMap<&str, &str>,
) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create pack parent dir");
    }
    let det = pack_cbor_detector(detector_key, "1.0.0", r"\d{12}");
    let bytes = build_signed_pack_bytes(sk, pack_id, "1.0.0", &[det], locales);
    fs::write(path, bytes).expect("write .adspack");
}

fn setup_trust_store_for_key(ws_dir: &Path, sk: &SigningKey) -> WorkspaceStore {
    let store = WorkspaceStore::portable(ws_dir);
    store.init_dirs().expect("init dirs");
    store
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: vec![hex::encode(sk.verifying_key().as_bytes())],
        })
        .expect("save trust");
    store
}

fn assert_env_and_explicit_pack_discovery(
    store: &WorkspaceStore,
    env_dir: &Path,
    explicit_dir: &Path,
    bin_packs_dir: &Path,
) {
    // 3. ADS_PACKS_DIR overrides <workspace>/packs/ and <exe_dir>/packs/.
    let loaded_env = store
        .load_packs(&PackDiscoveryOptions {
            env_packs_dir_override: Some(Some(env_dir.to_path_buf())),
            binary_packs_dir_override: Some(Some(bin_packs_dir.to_path_buf())),
            ..Default::default()
        })
        .expect("load from ADS_PACKS_DIR");
    assert_eq!(loaded_env.origin, PackDiscoveryOrigin::EnvVar);
    assert_eq!(loaded_env.packs[0].pack_id(), "env.pack");

    let loaded_env_file = store
        .load_packs(&PackDiscoveryOptions {
            env_packs_dir_override: Some(Some(env_dir.join("env.adspack"))),
            binary_packs_dir_override: Some(Some(bin_packs_dir.to_path_buf())),
            ..Default::default()
        })
        .expect("load single file from ADS_PACKS_DIR");
    assert_eq!(loaded_env_file.origin, PackDiscoveryOrigin::EnvVar);
    assert_eq!(loaded_env_file.packs.len(), 1);

    // 4. --packs overrides ADS_PACKS_DIR, <workspace>/packs/, and <exe_dir>/packs/.
    let loaded_explicit = discover_and_load_packs(
        store.paths(),
        &PackDiscoveryOptions {
            explicit_packs: vec![explicit_dir.to_path_buf()],
            env_packs_dir_override: Some(Some(env_dir.to_path_buf())),
            binary_packs_dir_override: Some(Some(bin_packs_dir.to_path_buf())),
            ..Default::default()
        },
    )
    .expect("load from explicit --packs");
    assert_eq!(loaded_explicit.origin, PackDiscoveryOrigin::Explicit);
    let exp_ids: Vec<&str> = loaded_explicit
        .packs
        .iter()
        .map(ads_pack::Pack::pack_id)
        .collect();
    assert_eq!(exp_ids, vec!["explicit.one", "explicit.two"]);
}

#[test]
fn pack_discovery_chain_respects_strict_priority_and_deterministic_sorting() {
    let temp = TempDir::new().expect("temp dir");
    let sk = signing_key_from_byte(10);
    let store = setup_trust_store_for_key(&temp.path().join("ws"), &sk);

    let explicit_dir = temp.path().join("explicit");
    let env_dir = temp.path().join("env_packs");
    let bin_packs_dir = temp.path().join("bin").join("packs");

    for (path, id, det) in [
        (
            explicit_dir.join("02_explicit.adspack"),
            "explicit.two",
            "exp.two",
        ),
        (
            explicit_dir.join("01_explicit.adspack"),
            "explicit.one",
            "exp.one",
        ),
        (env_dir.join("env.adspack"), "env.pack", "env.det"),
        (bin_packs_dir.join("bin.adspack"), "bin.pack", "bin.det"),
    ] {
        write_test_pack(&path, &sk, id, det, &BTreeMap::new());
    }

    // 1. Workspace packs/ is empty -> falls back to <exe_dir>/packs/.
    let loaded_bin = store
        .load_packs(&PackDiscoveryOptions {
            env_packs_dir_override: Some(None),
            binary_packs_dir_override: Some(Some(bin_packs_dir.clone())),
            ..Default::default()
        })
        .expect("load from binary-adjacent packs");
    assert_eq!(loaded_bin.origin, PackDiscoveryOrigin::BinaryAdjacent);
    assert_eq!(loaded_bin.packs.len(), 1);
    assert_eq!(loaded_bin.packs[0].pack_id(), "bin.pack");

    // 2. Populate <workspace>/packs/ -> overrides <exe_dir>/packs/.
    write_test_pack(
        &store.paths().packs_dir().join("b_ws.adspack"),
        &sk,
        "ws.b",
        "ws.b",
        &BTreeMap::new(),
    );
    write_test_pack(
        &store.paths().packs_dir().join("a_ws.adspack"),
        &sk,
        "ws.a",
        "ws.a",
        &BTreeMap::new(),
    );
    let loaded_ws = store
        .load_packs(&PackDiscoveryOptions {
            env_packs_dir_override: Some(None),
            binary_packs_dir_override: Some(Some(bin_packs_dir.clone())),
            ..Default::default()
        })
        .expect("load from workspace packs");
    assert_eq!(loaded_ws.origin, PackDiscoveryOrigin::Workspace);
    let ws_ids: Vec<&str> = loaded_ws
        .packs
        .iter()
        .map(ads_pack::Pack::pack_id)
        .collect();
    assert_eq!(ws_ids, vec!["ws.a", "ws.b"]);

    assert_env_and_explicit_pack_discovery(&store, &env_dir, &explicit_dir, &bin_packs_dir);

    // 5. No packs anywhere -> PackDiscoveryOrigin::None.
    let empty_ws = WorkspaceStore::portable(temp.path().join("empty_ws"));
    empty_ws.init_dirs().expect("init empty ws");
    let loaded_none = empty_ws
        .load_packs(&PackDiscoveryOptions {
            env_packs_dir_override: Some(None),
            binary_packs_dir_override: Some(Some(temp.path().join("missing_bin_packs"))),
            ..Default::default()
        })
        .expect("load empty");
    assert_eq!(loaded_none.origin, PackDiscoveryOrigin::None);
    assert_eq!(loaded_none.packs.len(), 0);
    assert_eq!(loaded_none.source_paths.len(), 0);
}

fn assert_untrusted_warnings_and_tamper_check(
    store: &WorkspaceStore,
    pubkey_file: &Path,
    trusted_path: &Path,
    sk_unknown: &SigningKey,
    warnings: &[PackLoadWarning],
) {
    let (loc_ru, loc_en) = (Localizer::new("ru"), Localizer::new("en"));
    for warning in warnings {
        assert!(matches!(
            warning,
            PackLoadWarning::UntrustedPackLoaded { .. }
        ));
        assert_ne!(warning.format_localized(&loc_ru), "");
        assert_ne!(warning.format_localized(&loc_en), "");
        assert_ne!(
            warning.format_localized(&loc_ru),
            warning.format_localized(&loc_en)
        );
    }

    // 3. Passing sk_unknown via --pubkey hex string makes all packs trusted (zero warnings).
    let all_trusted = store
        .load_packs(&PackDiscoveryOptions {
            explicit_pubkeys: vec![
                pubkey_file.display().to_string(),
                hex::encode(sk_unknown.verifying_key().as_bytes()),
            ],
            allow_untrusted_packs: true,
            env_packs_dir_override: Some(None),
            binary_packs_dir_override: Some(None),
            ..Default::default()
        })
        .expect("explicit --pubkey trusts unknown key");
    assert_eq!(all_trusted.untrusted_pack_ids.len(), 0);
    assert_eq!(all_trusted.warnings.len(), 0);
    assert!(all_trusted.packs.iter().all(|p| !p.is_untrusted()));

    // 4. Tampered pack signed by a KNOWN key MUST still fail with InvalidSignature even with allow_untrusted_packs.
    let mut tampered = fs::read(trusted_path).expect("read trusted pack");
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    fs::write(trusted_path, tampered).expect("overwrite tampered pack");
    let tampered_err = store
        .load_packs(&PackDiscoveryOptions {
            explicit_pubkeys: vec![pubkey_file.display().to_string()],
            allow_untrusted_packs: true,
            env_packs_dir_override: Some(None),
            binary_packs_dir_override: Some(None),
            ..Default::default()
        })
        .expect_err("tampered pack of known key must fail even with allow_untrusted_packs");
    assert!(matches!(
        tampered_err,
        ConfigError::Pack {
            source: PackError::InvalidSignature,
            ..
        }
    ));
}

#[test]
fn strict_ed25519_vs_allow_untrusted_packs_and_pubkey_file_support() {
    let temp = TempDir::new().expect("temp dir");
    let sk_trusted = signing_key_from_byte(21);
    let sk_cli_file = signing_key_from_byte(22);
    let sk_unknown = signing_key_from_byte(23);
    let store = setup_trust_store_for_key(&temp.path().join("ws"), &sk_trusted);

    let pubkey_file = temp.path().join("extra.pub");
    fs::write(
        &pubkey_file,
        format!(
            "# extra CLI key\n{}\n",
            hex::encode(sk_cli_file.verifying_key().as_bytes())
        ),
    )
    .expect("write pubkey file");

    let trusted_path = store.paths().packs_dir().join("01_trusted.adspack");
    write_test_pack(
        &trusted_path,
        &sk_trusted,
        "trusted.pack",
        "t.det",
        &BTreeMap::new(),
    );
    write_test_pack(
        &store.paths().packs_dir().join("02_cli_trusted.adspack"),
        &sk_cli_file,
        "cli.trusted.pack",
        "c.det",
        &BTreeMap::new(),
    );
    write_test_pack(
        &store.paths().packs_dir().join("03_unknown.adspack"),
        &sk_unknown,
        "untrusted.pack",
        "u.det",
        &BTreeMap::new(),
    );
    write_test_pack(
        &store.paths().packs_dir().join("04_legacy_unknown.adspack"),
        &sk_unknown,
        "",
        "l.det",
        &BTreeMap::new(),
    );

    // 1. Default strict verification rejects unknown key with UnknownSigningKey.
    let strict_err = store
        .load_packs(&PackDiscoveryOptions {
            explicit_pubkeys: vec![pubkey_file.display().to_string()],
            env_packs_dir_override: Some(None),
            binary_packs_dir_override: Some(None),
            ..Default::default()
        })
        .expect_err("unknown key must fail when allow_untrusted_packs is false");
    assert!(matches!(
        strict_err,
        ConfigError::Pack {
            source: PackError::UnknownSigningKey(_),
            ..
        }
    ));

    // 2. With allow_untrusted_packs: true -> trusted packs remain !is_untrusted(), unknown packs load with warnings.
    let loaded = store
        .load_packs(&PackDiscoveryOptions {
            explicit_pubkeys: vec![pubkey_file.display().to_string()],
            allow_untrusted_packs: true,
            env_packs_dir_override: Some(None),
            binary_packs_dir_override: Some(None),
            ..Default::default()
        })
        .expect("allow_untrusted_packs should load unknown-key packs");
    assert_eq!(loaded.origin, PackDiscoveryOrigin::Workspace);
    assert!(loaded.untrusted_packs_allowed);
    assert!(!loaded.packs[0].is_untrusted() && !loaded.packs[1].is_untrusted());
    assert!(loaded.packs[2].is_untrusted() && loaded.packs[3].is_untrusted());
    assert_eq!(
        loaded.untrusted_pack_ids,
        vec!["04_legacy_unknown.adspack", "untrusted.pack"]
    );
    assert_eq!(loaded.warnings.len(), 2);

    assert_untrusted_warnings_and_tamper_check(
        &store,
        &pubkey_file,
        &trusted_path,
        &sk_unknown,
        &loaded.warnings,
    );
}

#[test]
fn fluent_localization_resolution_and_bcp47_fallback() {
    assert_eq!(resolve_locale("ru", None), "ru");
    assert_eq!(resolve_locale("en", None), "en");
    assert_eq!(resolve_locale("ru-RU", None), "ru-RU");
    assert_eq!(resolve_locale("auto", Some("ru_RU.UTF-8")), "ru-RU");
    assert_eq!(
        resolve_locale("auto", Some("ru_RU.UTF-8@cyrillic")),
        "ru-RU"
    );
    assert_eq!(resolve_locale("auto", Some("C")), "en");
    assert_eq!(resolve_locale("auto", Some("POSIX")), "en");
    assert_eq!(resolve_locale("auto", Some("")), "en");
    assert_eq!(resolve_locale("auto", Some("de_DE.UTF-8")), "de-DE");

    let (loc_ru, loc_ru_region, loc_en, loc_de) = (
        Localizer::from_lang_arg("ru"),
        Localizer::new("ru-RU"),
        Localizer::from_lang_arg("en"),
        Localizer::new("de-DE"),
    );
    assert_eq!(loc_ru.locale(), "ru");
    assert_eq!(loc_ru_region.locale(), "ru-RU");
    assert_eq!(loc_en.locale(), "en");
    assert_eq!(loc_de.locale(), "de-DE");

    assert_ne!(
        loc_ru.t("report-sheet-findings"),
        loc_en.t("report-sheet-findings")
    );
    assert_eq!(
        loc_ru_region.t("report-sheet-findings"),
        loc_ru.t("report-sheet-findings")
    );
    assert_eq!(
        loc_de.t("report-sheet-findings"),
        loc_en.t("report-sheet-findings")
    );
    assert_eq!(loc_en.t("nonexistent-key-xyz"), "nonexistent-key-xyz");

    let mut args = FluentArgs::new();
    args.set("pack_id", "test.pack");
    args.set("path", "/tmp/test.adspack");
    args.set("key_id", "deadbeef");
    let warn_en = loc_en.t_args("cli-warning-untrusted-pack", &args);
    let warn_ru = loc_ru.t_args("cli-warning-untrusted-pack", &args);
    assert!(warn_en.contains("test.pack") && warn_ru.contains("test.pack"));
    assert_ne!(warn_en, warn_ru);
}

#[test]
fn fluent_detector_localization_uses_runtime_pack_api() {
    let temp = TempDir::new().expect("temp dir");
    let sk = signing_key_from_byte(31);
    let store = setup_trust_store_for_key(&temp.path().join("ws"), &sk);

    let mut locales = BTreeMap::new();
    locales.insert(
        "ru",
        "detector-ru-inn-12-name = ИНН (12 цифр)\ndetector-ru-inn-12-description = Российский ИНН физлица\n",
    );
    locales.insert(
        "en",
        "detector-ru-inn-12-name = Russian INN (12 digits)\ndetector-ru-inn-12-description = Russian individual taxpayer ID\n",
    );
    write_test_pack(
        &store.paths().packs_dir().join("ru_pii.adspack"),
        &sk,
        "ru.pii",
        "ru.inn_12",
        &locales,
    );

    let loaded = store
        .load_packs(&PackDiscoveryOptions {
            env_packs_dir_override: Some(None),
            binary_packs_dir_override: Some(None),
            ..Default::default()
        })
        .expect("load pack");

    let (loc_ru, loc_ru_region, loc_en, loc_de) = (
        Localizer::from_lang_arg("ru"),
        Localizer::new("ru-RU"),
        Localizer::from_lang_arg("en"),
        Localizer::new("de-DE"),
    );
    assert_eq!(
        loc_ru.detector_name(&loaded.packs, "ru.inn_12"),
        "ИНН (12 цифр)"
    );
    assert_eq!(
        loc_ru_region.detector_name(&loaded.packs, "ru.inn_12"),
        "ИНН (12 цифр)"
    );
    assert_eq!(
        loc_ru
            .detector_description(&loaded.packs, "ru.inn_12")
            .as_deref(),
        Some("Российский ИНН физлица")
    );
    assert_eq!(
        loc_en.detector_name(&loaded.packs, "ru.inn_12"),
        "Russian INN (12 digits)"
    );
    assert_eq!(
        loc_de.detector_name(&loaded.packs, "ru.inn_12"),
        "Russian INN (12 digits)"
    );
    assert_eq!(
        loc_en.detector_name(&loaded.packs, "missing.detector"),
        "missing.detector"
    );
    assert_eq!(
        loc_en.detector_description(&loaded.packs, "missing.detector"),
        None
    );

    let shared_packs: Vec<std::sync::Arc<ads_pack::Pack>> =
        loaded.packs.into_iter().map(std::sync::Arc::new).collect();
    assert_eq!(
        loc_ru.detector_name(&shared_packs, "ru.inn_12"),
        "ИНН (12 цифр)"
    );
    assert_eq!(
        loc_ru
            .detector_description(&shared_packs, "ru.inn_12")
            .as_deref(),
        Some("Российский ИНН физлица")
    );
}

const REQUIRED_L10N_KEYS: &[&str] = &[
    "report-sheet-summary",
    "report-sheet-affected-objects",
    "report-sheet-distinct-values",
    "report-sheet-findings",
    "report-distinct-paused-note",
    "report-col-object",
    "report-col-format",
    "report-col-detector",
    "report-col-severity",
    "report-col-count",
    "report-col-preview",
    "report-col-status",
    "report-col-locator",
    "report-col-path",
    "report-col-encoding",
    "report-col-reveal-status",
    "report-kpi-total-objects",
    "report-kpi-affected-objects",
    "report-kpi-clean-objects",
    "report-kpi-skipped-objects",
    "report-kpi-errored-objects",
    "report-kpi-total-findings",
    "report-kpi-distinct-values",
    "severity-low",
    "severity-medium",
    "severity-high",
    "severity-critical",
    "object-status-affected",
    "object-status-clean",
    "object-status-skipped",
    "object-status-errored",
    "scan-status-running",
    "scan-status-paused",
    "scan-status-interrupted",
    "scan-status-completed",
    "scan-status-cancelled",
    "scan-status-failed",
    "cli-hint-resume-scan",
    "cli-hint-reveal-on-export",
    "cli-hint-allow-break-signatures",
    "cli-error-credential-required",
    "cli-error-plaintext-secret",
    "cli-error-ephemeral-vault",
    "cli-error-vault-key-mismatch",
    "cli-error-secret-not-found",
    "cli-error-connection-not-found",
    "cli-error-connector-not-installed",
];

#[test]
fn embedded_en_and_ru_ftl_have_zero_syntax_errors_and_100_percent_key_parity() {
    let en_res = FluentResource::try_new(EN_FTL.to_owned())
        .unwrap_or_else(|(_, errs)| panic!("en.ftl syntax errors: {errs:?}"));
    let ru_res = FluentResource::try_new(RU_FTL.to_owned())
        .unwrap_or_else(|(_, errs)| panic!("ru.ftl syntax errors: {errs:?}"));

    let mut en_bundle =
        FluentBundle::new_concurrent(vec!["en".parse::<LanguageIdentifier>().expect("en langid")]);
    en_bundle
        .add_resource(en_res)
        .unwrap_or_else(|errs| panic!("en.ftl duplicate keys: {errs:?}"));

    let mut ru_bundle =
        FluentBundle::new_concurrent(vec!["ru".parse::<LanguageIdentifier>().expect("ru langid")]);
    ru_bundle
        .add_resource(ru_res)
        .unwrap_or_else(|errs| panic!("ru.ftl duplicate keys: {errs:?}"));

    let extract_ids = |source: &str| -> BTreeSet<String> {
        source
            .lines()
            .filter_map(|line| {
                if line.is_empty() || line.starts_with('#') || line.starts_with(char::is_whitespace)
                {
                    return None;
                }
                let (id, _) = line.split_once('=')?;
                Some(id.trim().to_owned())
            })
            .collect()
    };

    let en_ids = extract_ids(EN_FTL);
    let ru_ids = extract_ids(RU_FTL);

    let missing_in_ru: Vec<&String> = en_ids.difference(&ru_ids).collect();
    let missing_in_en: Vec<&String> = ru_ids.difference(&en_ids).collect();
    assert!(
        missing_in_ru.is_empty() && missing_in_en.is_empty(),
        "FTL key parity mismatch! missing_in_ru={missing_in_ru:?}, missing_in_en={missing_in_en:?}"
    );
    assert!(!en_ids.is_empty());

    for id in &en_ids {
        assert!(
            en_bundle.has_message(id),
            "en bundle missing parsed message '{id}'"
        );
        assert!(
            ru_bundle.has_message(id),
            "ru bundle missing parsed message '{id}'"
        );
    }

    // Ensure key report/CLI/status keys are present and formatted non-empty in both locales
    let loc_en = Localizer::new("en");
    let loc_ru = Localizer::new("ru");
    for &key in REQUIRED_L10N_KEYS {
        assert!(en_ids.contains(key), "missing required key '{key}'");
        assert_ne!(loc_en.t(key), key, "unformatted en key '{key}'");
        assert_ne!(loc_ru.t(key), key, "unformatted ru key '{key}'");
    }
}

#[test]
fn pack_discovery_error_and_edge_cases() {
    let temp = TempDir::new().expect("temp dir");
    let store = WorkspaceStore::portable(temp.path().join("ws"));
    store.init_dirs().expect("init dirs");

    let sk = signing_key_from_byte(45);
    let bin_packs = temp.path().join("bin_packs");
    write_test_pack(
        &bin_packs.join("fallback.adspack"),
        &sk,
        "fallback.pack",
        "fb.det",
        &BTreeMap::new(),
    );

    // Empty/whitespace ADS_PACKS_DIR falls through to lower tiers, and missing trust.toml defaults to builtin keys.
    let err = store
        .load_packs(&PackDiscoveryOptions {
            env_packs_dir_override: Some(Some(std::path::PathBuf::from("   "))),
            binary_packs_dir_override: Some(Some(bin_packs.clone())),
            ..Default::default()
        })
        .expect_err("unknown key without trust.toml should fail unless builtin matches");
    assert!(matches!(
        err,
        ConfigError::Pack {
            source: PackError::UnknownSigningKey(_),
            ..
        }
    ));

    // Missing explicit --packs path returns Io error instead of falling back.
    let missing_err = store
        .load_packs(&PackDiscoveryOptions {
            explicit_packs: vec![temp.path().join("does_not_exist.adspack")],
            binary_packs_dir_override: Some(Some(bin_packs)),
            ..Default::default()
        })
        .expect_err("missing explicit --packs path must fail");
    assert!(matches!(missing_err, ConfigError::Io { .. }));

    // Invalid --pubkey string returns InvalidConfig.
    let bad_pk_err = store
        .load_packs(&PackDiscoveryOptions {
            explicit_pubkeys: vec![String::from("not-valid-hex")],
            env_packs_dir_override: Some(None),
            binary_packs_dir_override: Some(None),
            ..Default::default()
        })
        .expect_err("invalid --pubkey must fail");
    assert!(matches!(bad_pk_err, ConfigError::InvalidConfig { .. }));
}

#[test]
fn inline_pubkey_cwd_shadow_worker() {
    let Some(legit_hex) = std::env::var("ADS_TEST_LEGIT_PUBKEY_HEX").ok() else {
        return;
    };
    let attacker_hex = std::env::var("ADS_TEST_ATTACKER_PUBKEY_HEX").expect("attacker hex");
    let legit_pk = ads_pack::parse_pubkey_hex(&legit_hex).expect("parse legit");
    let attacker_pk = ads_pack::parse_pubkey_hex(&attacker_hex).expect("parse attacker");
    let legit_id = compute_pack_key_id(&legit_pk);
    let attacker_id = compute_pack_key_id(&attacker_pk);

    let trust_cfg = TrustConfig {
        schema_version: 1,
        use_builtin_keys: false,
        trusted_pubkeys: Vec::new(),
    };

    // Inline 64-hex key must NOT read the same-named file from CWD.
    let inline_store =
        build_trust_store(&trust_cfg, std::slice::from_ref(&legit_hex)).expect("inline pubkey");
    assert_eq!(inline_store.len(), 1);
    assert!(inline_store.contains_key_id(&legit_id));
    assert!(!inline_store.contains_key_id(&attacker_id));

    // Explicit relative path `./<64-hex>` MUST read the file.
    let file_store =
        build_trust_store(&trust_cfg, &[format!("./{legit_hex}")]).expect("explicit file path");
    assert_eq!(file_store.len(), 1);
    assert!(file_store.contains_key_id(&attacker_id));
    assert!(!file_store.contains_key_id(&legit_id));
}

#[test]
fn inline_hex_pubkey_is_not_shadowed_by_same_named_file_in_cwd() {
    let temp = TempDir::new().expect("temp dir");
    let sk_legit = signing_key_from_byte(91);
    let sk_attacker = signing_key_from_byte(92);
    let legit_hex = hex::encode(sk_legit.verifying_key().as_bytes());
    let attacker_hex = hex::encode(sk_attacker.verifying_key().as_bytes());

    // Place a malicious key file in CWD whose filename equals the 64-hex legit pubkey.
    fs::write(temp.path().join(&legit_hex), format!("{attacker_hex}\n"))
        .expect("write shadowed pubkey file");

    let exe = std::env::current_exe().expect("current test exe");
    let worker_name = module_path!().split_once("::").map_or_else(
        || String::from("inline_pubkey_cwd_shadow_worker"),
        |(_, rest)| format!("{rest}::inline_pubkey_cwd_shadow_worker"),
    );
    let output = Command::new(&exe)
        .arg("--exact")
        .arg(&worker_name)
        .arg("--nocapture")
        .current_dir(temp.path())
        .env("ADS_TEST_LEGIT_PUBKEY_HEX", &legit_hex)
        .env("ADS_TEST_ATTACKER_PUBKEY_HEX", &attacker_hex)
        .output()
        .expect("spawn cwd shadow worker");

    assert!(
        output.status.success(),
        "inline pubkey CWD shadow check failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
