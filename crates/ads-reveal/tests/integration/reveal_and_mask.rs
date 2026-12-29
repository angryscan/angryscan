use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;

use ads_mask::MaskConfig;
use ads_pack::{Detector, RecognizerSpec, ScoringConfig};
use ads_pattern::{BoundaryRule, BoundarySpec, PatternSpec};
use ads_reveal::{
    InMemoryDetectorCatalog, InMemoryKeystoreBackend, KeyLookup, KeyProviderConfig,
    KeyProviderError, KeyProviderWarning, KeySource, KeyStore, LedgerMasterKey, MaskItem,
    MaskOptions, MaskOutcome, ObjectRevealOutcome, ObjectRevealRequest, OnDemandReveal,
    RevealOptions, RevealOutcome, RevealRequest, STREAMING_MASK_THRESHOLD_BYTES, SpanVerifyStatus,
    TransactionalMasker, UserSigBoundary, UserSignatureSpec, WINDOWS_SID_BUILTIN_ADMINS,
    WINDOWS_SID_LOCAL_SYSTEM, WindowsAceDescriptor, WindowsAceKind, WindowsDaclDescriptor,
    evaluate_windows_dacl,
};
use ads_types::{
    DetectorId, Locator, LocatorSegment, NORMALIZER_VERSION_V1, Normalizer, ObjectFlags, Severity,
    compute_key_id,
};
use ads_validate::{CustomValidator, NoopCustomValidator, ValidatorSpec, Verdict};
use semver::Version;
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use zeroize::Zeroizing;

fn default_scoring() -> ScoringConfig {
    ScoringConfig {
        prior: -2.0,
        report_threshold: 0.5,
        pattern_llr: 3.0,
        field_weights: BTreeMap::new(),
        context_weights: BTreeMap::new(),
        left_ctx: 32,
        right_ctx: 32,
        full_cell_llr: 0.0,
        field_token_weights: BTreeMap::new(),
        peer_detector_weights: BTreeMap::new(),
        high_recall_threshold: None,
        external_llr_weight: 1.0,
    }
}

fn card_detector() -> Detector {
    Detector {
        id: DetectorId(0),
        key: String::from("global.payment.card"),
        version: Version::new(1, 0, 0),
        severity: Severity::High,
        category: String::from("pci"),
        jurisdiction: String::from("global"),
        tags: Vec::new(),
        pattern: PatternSpec::parse(r"\d{4}[- ]\d{4}[- ]\d{4}[- ]\d{4}", &[] as &[&str], None)
            .expect("valid card Pattern IR"),
        capabilities_required: Vec::new(),
        boundary: BoundaryRule::symmetric(BoundarySpec::Digit),
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: NORMALIZER_VERSION_V1,
        validators: vec![ValidatorSpec::NotDegenerate, ValidatorSpec::Luhn],
        recognizer: RecognizerSpec::Regex,
        scoring: default_scoring(),
        mask_default: MaskConfig::preserve_format(4, 4, '*'),
        external: None,
    }
}

fn name_detector() -> Detector {
    Detector {
        id: DetectorId(1),
        key: String::from("ru.person.surname"),
        version: Version::new(1, 0, 0),
        severity: Severity::Medium,
        category: String::from("pii"),
        jurisdiction: String::from("ru"),
        tags: Vec::new(),
        pattern: PatternSpec::parse(r"\p{Cyrillic}{4,16}", &[] as &[&str], None)
            .expect("valid Cyrillic Pattern IR"),
        capabilities_required: Vec::new(),
        boundary: BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        normalizer: Normalizer::Raw,
        normalizer_version: NORMALIZER_VERSION_V1,
        validators: Vec::new(),
        recognizer: RecognizerSpec::Regex,
        scoring: default_scoring(),
        mask_default: MaskConfig::keep_first(2, '*'),
        external: None,
    }
}

fn pcre2_detector() -> Detector {
    Detector {
        id: DetectorId(2),
        key: String::from("custom.pcre2.secret"),
        version: Version::new(1, 0, 0),
        severity: Severity::Critical,
        category: String::from("secret"),
        jurisdiction: String::from("global"),
        tags: Vec::new(),
        pattern: PatternSpec::parse(r"(?<=tok=)[A-Za-z0-9]{8}", &["pcre2"], Some(64))
            .expect("valid PCRE2 spec"),
        capabilities_required: vec![String::from("pcre2")],
        boundary: BoundaryRule::default(),
        normalizer: Normalizer::Raw,
        normalizer_version: NORMALIZER_VERSION_V1,
        validators: Vec::new(),
        recognizer: RecognizerSpec::Regex,
        scoring: default_scoring(),
        mask_default: MaskConfig::redact('*'),
        external: None,
    }
}

fn plugin_detector() -> Detector {
    Detector {
        id: DetectorId(3),
        key: String::from("custom.plugin.token"),
        version: Version::new(1, 0, 0),
        severity: Severity::High,
        category: String::from("secret"),
        jurisdiction: String::from("global"),
        tags: Vec::new(),
        pattern: PatternSpec::parse(r"TOK-[A-Z0-9]{6}", &[] as &[&str], None)
            .expect("valid token Pattern IR"),
        capabilities_required: Vec::new(),
        boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
        normalizer: Normalizer::Raw,
        normalizer_version: NORMALIZER_VERSION_V1,
        validators: vec![ValidatorSpec::CustomValidator {
            plugin_id: String::from("external-verifier"),
        }],
        recognizer: RecognizerSpec::Regex,
        scoring: default_scoring(),
        mask_default: MaskConfig::keep_first(4, '*'),
        external: None,
    }
}

fn build_catalog() -> InMemoryDetectorCatalog {
    let mut catalog = InMemoryDetectorCatalog::new();
    catalog.insert(card_detector());
    catalog.insert(name_detector());
    catalog.insert(pcre2_detector());
    catalog.insert(plugin_detector());
    catalog
}

fn write_file_with_mode(path: &Path, content: &[u8], mode: u32) {
    let mut f = File::create(path).expect("create file");
    f.write_all(content).expect("write content");
    #[cfg(unix)]
    f.set_permissions(fs::Permissions::from_mode(mode))
        .expect("set permissions");
    #[cfg(not(unix))]
    let _ = mode;
    f.sync_all().expect("sync file");
}

fn write_restricted_key_file(path: &Path, content: &[u8]) {
    write_file_with_mode(path, content, 0o600);
    #[cfg(windows)]
    ads_reveal::set_restricted_file_dacl(path).expect("set restricted key file DACL");
}

fn path_to_file_uri(path: &Path) -> String {
    let normalized = path.to_string_lossy().replace('\\', "/");
    if normalized.starts_with('/') {
        format!("file://{normalized}")
    } else {
        format!("file:///{normalized}")
    }
}

#[test]
fn key_id_matches_ads_types_and_debug_is_redacted() {
    let raw = [0xABu8; 32];
    let key = LedgerMasterKey::from_bytes(raw);
    assert_eq!(key.key_id(), &compute_key_id(&raw));

    let raw_hex = hex::encode(raw);
    let dbg = format!("{key:?}");
    assert!(
        !dbg.contains(&raw_hex),
        "Debug must never print raw key bytes"
    );
    assert!(dbg.contains("REDACTED"));

    let cfg = KeyProviderConfig::ExplicitPassphrase {
        passphrase: Zeroizing::new(String::from("super-secret-passphrase")),
        meta_path: Path::new("/tmp/meta.json").to_path_buf(),
    };
    let cfg_dbg = format!("{cfg:?}");
    assert!(!cfg_dbg.contains("super-secret-passphrase"));
    assert!(cfg_dbg.contains("REDACTED"));
}

#[test]
fn explicit_passphrase_creates_meta_restores_key_id_and_rejects_wrong_passphrase() {
    let dir = tempdir().expect("tempdir");
    let meta_path = dir.path().join("key_meta.json");

    let cfg_init = KeyProviderConfig::ExplicitPassphrase {
        passphrase: Zeroizing::new(String::from("correct-horse-battery-staple")),
        meta_path: meta_path.clone(),
    };
    let first = LedgerMasterKey::initialize(&cfg_init, None).expect("init passphrase key");
    assert_eq!(first.source, KeySource::ExplicitPassphrase);
    assert_eq!(first.warning, None);
    assert!(meta_path.exists());

    let meta_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&meta_path).expect("read key_meta.json"))
            .expect("parse key_meta.json");
    assert_eq!(meta_json["m_cost_kib"], 65_536);
    assert_eq!(meta_json["t_cost"], 3);
    assert_eq!(meta_json["p_cost"], 1);
    assert_eq!(meta_json["salt_hex"].as_str().map(str::len), Some(32));

    let restored = LedgerMasterKey::initialize(&cfg_init, None).expect("restore passphrase key");
    assert_eq!(restored.master_key.key_id(), first.master_key.key_id());
    assert_eq!(restored.master_key, first.master_key);

    let cfg_wrong = KeyProviderConfig::ExplicitPassphrase {
        passphrase: Zeroizing::new(String::from("wrong-passphrase")),
        meta_path,
    };
    let err =
        LedgerMasterKey::initialize(&cfg_wrong, None).expect_err("wrong passphrase must fail");
    assert_eq!(err, KeyProviderError::WrongPassphrase);
}

#[test]
fn explicit_key_file_validation_and_strict_no_fallback() {
    let dir = tempdir().expect("tempdir");

    // Missing explicit key file -> ExplicitKeyUnavailable (no fallback)
    let missing_path = dir.path().join("missing.key");
    let err = LedgerMasterKey::initialize(
        &KeyProviderConfig::ExplicitKeyFile {
            path: missing_path.clone(),
        },
        None,
    )
    .expect_err("missing explicit key file must fail");
    assert_eq!(
        err,
        KeyProviderError::ExplicitKeyUnavailable { path: missing_path }
    );

    // Valid 64-char hex with CRLF and 0600 permissions
    let key_bytes = [0x42u8; 32];
    let valid_path = dir.path().join("valid.key");
    let payload = format!("{}\r\n", hex::encode(key_bytes));
    write_restricted_key_file(&valid_path, payload.as_bytes());

    let res = LedgerMasterKey::initialize(
        &KeyProviderConfig::ExplicitKeyFile {
            path: valid_path.clone(),
        },
        None,
    )
    .expect("valid 0600 CRLF key file");
    assert_eq!(res.source, KeySource::ExplicitKeyFile);
    assert_eq!(res.warning, None);
    assert_eq!(res.master_key.key_id(), &compute_key_id(&key_bytes));

    // Insecure 0644 permissions -> InsecureKeyFilePermissions (no fallback)
    #[cfg(unix)]
    {
        let insecure_path = dir.path().join("insecure.key");
        write_file_with_mode(&insecure_path, payload.as_bytes(), 0o644);
        let err = LedgerMasterKey::initialize(
            &KeyProviderConfig::ExplicitKeyFile {
                path: insecure_path,
            },
            None,
        )
        .expect_err("0644 explicit key file must fail");
        assert!(matches!(
            err,
            KeyProviderError::InsecureKeyFilePermissions { .. }
        ));
    }

    // Invalid hex / wrong length -> InvalidKeyFile
    let bad_len_path = dir.path().join("bad_len.key");
    write_restricted_key_file(&bad_len_path, b"deadbeef\n");
    let err = LedgerMasterKey::initialize(
        &KeyProviderConfig::ExplicitKeyFile { path: bad_len_path },
        None,
    )
    .expect_err("short hex must fail");
    assert!(matches!(err, KeyProviderError::InvalidKeyFile { .. }));

    let bad_hex_path = dir.path().join("bad_hex.key");
    write_restricted_key_file(&bad_hex_path, &"z".repeat(64).into_bytes());
    let err = LedgerMasterKey::initialize(
        &KeyProviderConfig::ExplicitKeyFile { path: bad_hex_path },
        None,
    )
    .expect_err("non-hex must fail");
    assert!(matches!(err, KeyProviderError::InvalidKeyFile { .. }));
}

#[test]
fn auto_mode_runtime_chain_and_insecure_disk_key_hard_error() {
    let dir = tempdir().expect("tempdir");

    // 1. Auto with available OsKeystoreBackend -> uses keystore without creating disk key
    let disk_key_path = dir.path().join("auto_keystore.key");
    let keystore = InMemoryKeystoreBackend::new();
    let cfg = KeyProviderConfig::auto("ws-1", &disk_key_path);
    let r1 = LedgerMasterKey::initialize(&cfg, Some(&keystore)).expect("auto via keystore");
    assert_eq!(r1.source, KeySource::OsKeystore);
    assert_eq!(r1.warning, None);
    assert!(!disk_key_path.exists());

    let r2 = LedgerMasterKey::initialize(&cfg, Some(&keystore)).expect("reload via keystore");
    assert_eq!(r2.master_key.key_id(), r1.master_key.key_id());

    // 2. Auto(true) without available keystore and existing 0644 disk file -> HARD error (no silent ephemeral)
    let unavailable_ks = InMemoryKeystoreBackend::unavailable();
    #[cfg(unix)]
    {
        let insecure_disk_path = dir.path().join("existing_insecure.key");
        write_file_with_mode(
            &insecure_disk_path,
            format!("{}\n", hex::encode([0x11u8; 32])).as_bytes(),
            0o644,
        );
        let err = LedgerMasterKey::initialize(
            &KeyProviderConfig::auto("ws-2", &insecure_disk_path),
            Some(&unavailable_ks),
        )
        .expect_err("Auto(true) must hard-fail on existing 0644 disk key");
        assert!(matches!(
            err,
            KeyProviderError::InsecureKeyFilePermissions { .. }
        ));
    }

    // 3. Auto(true) without keystore -> creates 0600 local key file and reloads it
    let local_disk_path = dir.path().join("local_created.key");
    let created = LedgerMasterKey::initialize(
        &KeyProviderConfig::auto("ws-3", &local_disk_path),
        Some(&unavailable_ks),
    )
    .expect("Auto(true) creates 0600 local key");
    assert_eq!(created.source, KeySource::LocalKeyFile);
    assert_eq!(created.warning, None);
    #[cfg(unix)]
    {
        let mode = fs::metadata(&local_disk_path)
            .expect("stat local key")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let reloaded = LedgerMasterKey::initialize(
        &KeyProviderConfig::auto("ws-3", &local_disk_path),
        Some(&unavailable_ks),
    )
    .expect("Auto(true) reloads 0600 local key");
    assert_eq!(reloaded.source, KeySource::LocalKeyFile);
    assert_eq!(reloaded.master_key.key_id(), created.master_key.key_id());

    // 4. Auto(true) when disk path cannot be created -> falls back to Ephemeral with warning
    let blocker_file = dir.path().join("not_a_directory");
    write_file_with_mode(&blocker_file, b"x", 0o600);
    let unwritable_path = blocker_file.join("key.hex");
    let eph_disk_fail = LedgerMasterKey::initialize(
        &KeyProviderConfig::auto("ws-4", &unwritable_path),
        Some(&unavailable_ks),
    )
    .expect("unwritable disk path falls back to ephemeral");
    assert_eq!(eph_disk_fail.source, KeySource::Ephemeral);
    assert_eq!(
        eph_disk_fail.warning,
        Some(KeyProviderWarning::EphemeralSessionKey)
    );

    // 5. Auto(false) without keystore -> ephemeral key with EphemeralSessionKey warning
    let no_disk_path = dir.path().join("should_not_exist.key");
    let eph_disabled = LedgerMasterKey::initialize(
        &KeyProviderConfig::Auto {
            allow_disk_key_fallback: false,
            disk_key_path: no_disk_path.clone(),
            workspace_id: String::from("ws-5"),
        },
        None,
    )
    .expect("Auto(false) returns ephemeral");
    assert_eq!(eph_disabled.source, KeySource::Ephemeral);
    assert_eq!(
        eph_disabled.warning,
        Some(KeyProviderWarning::EphemeralSessionKey)
    );
    assert!(!no_disk_path.exists());
}

#[test]
fn pure_windows_dacl_evaluator_rejects_null_foreign_owner_and_foreign_allow_aces() {
    let user_sid = "S-1-5-21-1000-2000-3000-1001";

    // NULL DACL rejected
    assert!(matches!(
        evaluate_windows_dacl(None, user_sid),
        Err(KeyProviderError::InsecureKeyFilePermissions { .. })
    ));

    // Foreign owner rejected
    let wrong_owner = WindowsDaclDescriptor {
        owner_sid: String::from("S-1-5-21-1000-2000-3000-9999"),
        aces: vec![WindowsAceDescriptor {
            kind: WindowsAceKind::Allow,
            sid: String::from(user_sid),
        }],
    };
    assert!(matches!(
        evaluate_windows_dacl(Some(&wrong_owner), user_sid),
        Err(KeyProviderError::InsecureKeyFilePermissions { .. })
    ));

    // Foreign ALLOW ACE (Everyone / Users) rejected
    let foreign_allow = WindowsDaclDescriptor {
        owner_sid: String::from(user_sid),
        aces: vec![
            WindowsAceDescriptor {
                kind: WindowsAceKind::Allow,
                sid: String::from(user_sid),
            },
            WindowsAceDescriptor {
                kind: WindowsAceKind::Allow,
                sid: String::from("S-1-1-0"),
            },
        ],
    };
    assert!(matches!(
        evaluate_windows_dacl(Some(&foreign_allow), user_sid),
        Err(KeyProviderError::InsecureKeyFilePermissions { .. })
    ));

    // Non-standard / callback / object ACE (WindowsAceKind::Other) must fail closed
    let other_ace_dacl = WindowsDaclDescriptor {
        owner_sid: String::from(user_sid),
        aces: vec![
            WindowsAceDescriptor {
                kind: WindowsAceKind::Allow,
                sid: String::from(user_sid),
            },
            WindowsAceDescriptor {
                kind: WindowsAceKind::Other,
                sid: String::new(),
            },
        ],
    };
    assert!(matches!(
        evaluate_windows_dacl(Some(&other_ace_dacl), user_sid),
        Err(KeyProviderError::InsecureKeyFilePermissions { .. })
    ));

    // Current user + LocalSystem + BUILTIN\Administrators accepted
    let valid_dacl = WindowsDaclDescriptor {
        owner_sid: String::from(user_sid),
        aces: vec![
            WindowsAceDescriptor {
                kind: WindowsAceKind::Allow,
                sid: String::from(user_sid),
            },
            WindowsAceDescriptor {
                kind: WindowsAceKind::Allow,
                sid: String::from(WINDOWS_SID_LOCAL_SYSTEM),
            },
            WindowsAceDescriptor {
                kind: WindowsAceKind::Allow,
                sid: String::from(WINDOWS_SID_BUILTIN_ADMINS),
            },
            WindowsAceDescriptor {
                kind: WindowsAceKind::Deny,
                sid: String::from("S-1-1-0"),
            },
        ],
    };
    evaluate_windows_dacl(Some(&valid_dacl), user_sid).expect("valid restricted DACL");
}

#[test]
fn separator_change_reveals_verified_and_masks_preserving_0600_mode() {
    let dir = tempdir().expect("tempdir");
    let file_path = dir.path().join("cards.txt");
    // Original scan saw "4276 3800 1234 5679", then separator was edited in-place to '-'
    let content = b"card: 4276-3800-1234-5679 end";
    write_file_with_mode(&file_path, content, 0o600);

    let key = LedgerMasterKey::from_bytes([0x55u8; 32]);
    let mut keys = KeyStore::new();
    keys.insert(key.clone());

    let det = card_detector();
    let expected_hmac = key.compute_value_hmac(
        &det.key,
        det.normalizer_version,
        det.normalizer.normalize("4276 3800 1234 5679").as_bytes(),
    );
    let catalog = build_catalog();
    let start = "card: ".len() as u64;
    let end = start + "4276-3800-1234-5679".len() as u64;
    let locator = Locator::file_byte_range("file:///cards.txt", start, end);

    let reveal = OnDemandReveal::reveal(
        &RevealRequest {
            file_path: &file_path,
            source_uri: None,
            locator: &locator,
            detector_key: &det.key,
            key_id: *key.key_id(),
            expected_value_hmac: expected_hmac,
            encoding: None,
        },
        &catalog,
        &keys,
        None,
    );
    assert_eq!(
        reveal,
        RevealOutcome::Revealed {
            value: Zeroizing::new(String::from("4276-3800-1234-5679")),
            status: SpanVerifyStatus::Verified,
        }
    );

    let mask_res = TransactionalMasker::mask_single(
        &file_path,
        &MaskItem::new(locator, &det.key, *key.key_id(), expected_hmac),
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    assert!(matches!(
        mask_res,
        MaskOutcome::Masked {
            replaced_count: 1,
            used_streaming_pass: false,
            ..
        }
    ));

    let masked_content = fs::read_to_string(&file_path).expect("read masked");
    assert_eq!(masked_content, "card: 4276-****-****-5679 end");
    #[cfg(unix)]
    {
        let mode = fs::metadata(&file_path)
            .expect("stat masked")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[test]
fn boundary_broken_returns_status_in_reveal_and_aborts_masker_without_touching_file() {
    let dir = tempdir().expect("tempdir");
    let file_path = dir.path().join("boundary.txt");
    // Leading space before card replaced by '9'
    let content = b"card:94276 3800 1234 5679 end";
    write_file_with_mode(&file_path, content, 0o600);

    let key = LedgerMasterKey::from_bytes([0x66u8; 32]);
    let catalog = build_catalog();
    let det = card_detector();
    let expected_hmac =
        key.compute_value_hmac(&det.key, det.normalizer_version, b"4276380012345679");

    let start = "card:9".len() as u64;
    let end = start + "4276 3800 1234 5679".len() as u64;
    let locator = Locator::file_byte_range("file:///boundary.txt", start, end);

    let reveal = OnDemandReveal::reveal(
        &RevealRequest {
            file_path: &file_path,
            source_uri: None,
            locator: &locator,
            detector_key: &det.key,
            key_id: *key.key_id(),
            expected_value_hmac: expected_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        None,
    );
    assert_eq!(
        reveal,
        RevealOutcome::Revealed {
            value: Zeroizing::new(String::from("4276 3800 1234 5679")),
            status: SpanVerifyStatus::BoundaryBroken,
        }
    );

    let mask_res = TransactionalMasker::mask_single(
        &file_path,
        &MaskItem::new(locator, &det.key, *key.key_id(), expected_hmac),
        &catalog,
        &key,
        &MaskOptions::default(),
    );
    assert_eq!(mask_res, MaskOutcome::AbortedSourceModified);
    assert_eq!(fs::read(&file_path).expect("read unchanged"), content);
}

#[test]
fn batch_utf8_reverse_order_replacement_avoids_offset_shift() {
    let dir = tempdir().expect("tempdir");
    let file_path = dir.path().join("names.txt");
    let text = "первый: Иванов, второй: Иванов!";
    write_file_with_mode(&file_path, text.as_bytes(), 0o600);

    let key = LedgerMasterKey::from_bytes([0x77u8; 32]);
    let catalog = build_catalog();
    let det = name_detector();
    let expected_hmac =
        key.compute_value_hmac(&det.key, det.normalizer_version, "Иванов".as_bytes());

    let first_start = text.find("Иванов").expect("first Иванов");
    let first_end = first_start + "Иванов".len();
    let second_start = text.rfind("Иванов").expect("second Иванов");
    let second_end = second_start + "Иванов".len();
    assert_eq!("Иванов".len(), 12);

    // Deliberately pass items in ascending order to verify internal reverse-offset application.
    let items = [
        MaskItem::new(
            Locator::file_byte_range("file:///names.txt", first_start as u64, first_end as u64),
            &det.key,
            *key.key_id(),
            expected_hmac,
        ),
        MaskItem::new(
            Locator::file_byte_range("file:///names.txt", second_start as u64, second_end as u64),
            &det.key,
            *key.key_id(),
            expected_hmac,
        ),
    ];

    let outcome = TransactionalMasker::mask_batch(
        &file_path,
        &items,
        &catalog,
        &key,
        &MaskOptions::default(),
    );
    assert!(matches!(
        outcome,
        MaskOutcome::Masked {
            replaced_count: 2,
            used_streaming_pass: false,
            ..
        }
    ));

    let after = fs::read_to_string(&file_path).expect("read masked names");
    assert_eq!(after, "первый: Ив****, второй: Ив****!");
    assert_eq!("Ив****".len(), 8);
}

#[test]
fn overlapping_locators_aborts_without_modifying_file() {
    let dir = tempdir().expect("tempdir");
    let file_path = dir.path().join("overlap.txt");
    let content = "Иванов Петров".as_bytes();
    write_file_with_mode(&file_path, content, 0o600);

    let key = LedgerMasterKey::from_bytes([0x88u8; 32]);
    let catalog = build_catalog();
    let det = name_detector();
    let hmac = key.compute_value_hmac(&det.key, det.normalizer_version, "Иванов".as_bytes());

    let items = [
        MaskItem::new(
            Locator::file_byte_range("file:///overlap.txt", 0, 12),
            &det.key,
            *key.key_id(),
            hmac,
        ),
        MaskItem::new(
            Locator::file_byte_range("file:///overlap.txt", 8, 18),
            &det.key,
            *key.key_id(),
            hmac,
        ),
    ];

    let outcome = TransactionalMasker::mask_batch(
        &file_path,
        &items,
        &catalog,
        &key,
        &MaskOptions::default(),
    );
    assert_eq!(outcome, MaskOutcome::AbortedOverlappingLocators);
    assert_eq!(fs::read(&file_path).expect("unchanged"), content);
}

#[test]
fn concurrent_edit_between_snapshot_and_commit_aborts_without_overwriting() {
    let dir = tempdir().expect("tempdir");
    let file_path = dir.path().join("toctou.txt");
    let initial = b"card: 4276 3800 1234 5679";
    write_file_with_mode(&file_path, initial, 0o600);

    let key = LedgerMasterKey::from_bytes([0x99u8; 32]);
    let catalog = build_catalog();
    let det = card_detector();
    let expected_hmac =
        key.compute_value_hmac(&det.key, det.normalizer_version, b"4276380012345679");

    let start = b"card: ".len() as u64;
    let end = initial.len() as u64;
    let item = MaskItem::new(
        Locator::file_byte_range("file:///toctou.txt", start, end),
        &det.key,
        *key.key_id(),
        expected_hmac,
    );

    let concurrent_content = b"card: 4276 3800 1234 5679 (concurrent edit)";
    let hook = |target: &Path| {
        fs::write(target, concurrent_content).expect("simulate concurrent modification");
    };
    let options = MaskOptions {
        before_commit: Some(&hook),
        ..MaskOptions::default()
    };

    let outcome = TransactionalMasker::mask_single(&file_path, &item, &catalog, &key, &options);
    assert_eq!(outcome, MaskOutcome::AbortedSourceModified);
    assert_eq!(
        fs::read(&file_path).expect("read after abort"),
        concurrent_content
    );
}

#[cfg(unix)]
#[test]
fn multiply_linked_file_aborts_and_symlink_resolves_to_target() {
    let dir = tempdir().expect("tempdir");
    let key = LedgerMasterKey::from_bytes([0xAAu8; 32]);
    let catalog = build_catalog();
    let det = card_detector();
    let expected_hmac =
        key.compute_value_hmac(&det.key, det.normalizer_version, b"4276380012345679");

    // 1. nlink > 1 via hard_link -> AbortedMultiplyLinked
    let hl_a = dir.path().join("hard_a.txt");
    let hl_b = dir.path().join("hard_b.txt");
    let content = b"4276 3800 1234 5679";
    write_file_with_mode(&hl_a, content, 0o600);
    fs::hard_link(&hl_a, &hl_b).expect("create hard link");
    assert_eq!(fs::metadata(&hl_a).expect("stat").nlink(), 2);

    let hl_item = MaskItem::new(
        Locator::file_byte_range("file:///hard_a.txt", 0, content.len() as u64),
        &det.key,
        *key.key_id(),
        expected_hmac,
    );
    let hl_outcome =
        TransactionalMasker::mask_single(&hl_a, &hl_item, &catalog, &key, &MaskOptions::default());
    assert_eq!(hl_outcome, MaskOutcome::AbortedMultiplyLinked);
    assert_eq!(fs::read(&hl_a).expect("hard_a unchanged"), content);
    assert_eq!(fs::read(&hl_b).expect("hard_b unchanged"), content);

    // 2. symlink to target with nlink == 1 -> resolves and masks target
    let target_file = dir.path().join("real_target.txt");
    let link_file = dir.path().join("link_to_target.txt");
    write_file_with_mode(&target_file, content, 0o600);
    symlink(&target_file, &link_file).expect("create symlink");

    let link_item = MaskItem::new(
        Locator::file_byte_range("file:///link_to_target.txt", 0, content.len() as u64),
        &det.key,
        *key.key_id(),
        expected_hmac,
    );
    let link_outcome = TransactionalMasker::mask_single(
        &link_file,
        &link_item,
        &catalog,
        &key,
        &MaskOptions::default(),
    );
    let expected_resolved = fs::canonicalize(&target_file).expect("canonicalize target");
    assert!(matches!(
        link_outcome,
        MaskOutcome::Masked {
            ref resolved_path,
            replaced_count: 1,
            ..
        } if resolved_path == &expected_resolved
    ));
    assert!(
        fs::symlink_metadata(&link_file)
            .expect("symlink metadata")
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        fs::read_to_string(&target_file).expect("read target"),
        "4276 **** **** 5679"
    );
}

struct AlwaysPassValidator;

impl CustomValidator for AlwaysPassValidator {
    fn validate_batch(
        &self,
        _plugin_id: &str,
        _detector_key: &str,
        _candidates: &[&[u8]],
        out_verdicts: &mut [Verdict],
    ) {
        out_verdicts.fill(Verdict::Pass);
    }
}

#[test]
fn unsupported_locator_and_pcre2_policies() {
    let dir = tempdir().expect("tempdir");
    let file_path = dir.path().join("mixed.txt");
    let content = b"tok=AbCd1234 and TOK-XYZ987";
    write_file_with_mode(&file_path, content, 0o600);

    let key = LedgerMasterKey::from_bytes([0xBBu8; 32]);
    let catalog = build_catalog();

    // 1. ArchiveEntry locator -> UnsupportedLocator in both Reveal and Masker
    let archive_loc = Locator::new(
        "file:///archive.zip",
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("inner.txt"),
            },
            LocatorSegment::FileByteRange { start: 0, end: 10 },
        ],
    );
    let card_hmac = key.compute_value_hmac("global.payment.card", 1, b"4276380012345679");
    let rev_arch = OnDemandReveal::reveal(
        &RevealRequest {
            file_path: &file_path,
            source_uri: None,
            locator: &archive_loc,
            detector_key: "global.payment.card",
            key_id: *key.key_id(),
            expected_value_hmac: card_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        None,
    );
    assert_eq!(rev_arch, RevealOutcome::UnsupportedLocator);

    let mask_arch = TransactionalMasker::mask_single(
        &file_path,
        &MaskItem::new(archive_loc, "global.payment.card", *key.key_id(), card_hmac),
        &catalog,
        &key,
        &MaskOptions::default(),
    );
    assert_eq!(mask_arch, MaskOutcome::UnsupportedLocator);

    // 2. pcre2 detector -> UnsupportedDetector (never reveals bytes, aborts whole batch)
    let pcre_start = b"tok=".len() as u64;
    let pcre_end = pcre_start + 8;
    let pcre_loc = Locator::file_byte_range("file:///mixed.txt", pcre_start, pcre_end);
    let pcre_hmac = key.compute_value_hmac("custom.pcre2.secret", 1, b"AbCd1234");
    let rev_pcre = OnDemandReveal::reveal(
        &RevealRequest {
            file_path: &file_path,
            source_uri: None,
            locator: &pcre_loc,
            detector_key: "custom.pcre2.secret",
            key_id: *key.key_id(),
            expected_value_hmac: pcre_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        None,
    );
    assert_eq!(rev_pcre, RevealOutcome::UnsupportedDetector);

    let mask_pcre = TransactionalMasker::mask_single(
        &file_path,
        &MaskItem::new(pcre_loc, "custom.pcre2.secret", *key.key_id(), pcre_hmac),
        &catalog,
        &key,
        &MaskOptions::default(),
    );
    assert_eq!(mask_pcre, MaskOutcome::UnsupportedDetector);
    assert_eq!(fs::read(&file_path).expect("unchanged"), content);
}

#[test]
fn unknown_custom_validator_reveals_status_and_aborts_masker() {
    let dir = tempdir().expect("tempdir");
    let file_path = dir.path().join("plugin.txt");
    let content = b"tok=AbCd1234 and TOK-XYZ987";
    write_file_with_mode(&file_path, content, 0o600);

    let key = LedgerMasterKey::from_bytes([0xBBu8; 32]);
    let catalog = build_catalog();

    let tok_start = b"tok=AbCd1234 and ".len() as u64;
    let tok_end = tok_start + b"TOK-XYZ987".len() as u64;
    let tok_loc = Locator::file_byte_range("file:///plugin.txt", tok_start, tok_end);
    let tok_hmac = key.compute_value_hmac("custom.plugin.token", 1, b"TOK-XYZ987");

    let rev_unknown = OnDemandReveal::reveal(
        &RevealRequest {
            file_path: &file_path,
            source_uri: None,
            locator: &tok_loc,
            detector_key: "custom.plugin.token",
            key_id: *key.key_id(),
            expected_value_hmac: tok_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        Some(&NoopCustomValidator),
    );
    assert_eq!(
        rev_unknown,
        RevealOutcome::Revealed {
            value: Zeroizing::new(String::from("TOK-XYZ987")),
            status: SpanVerifyStatus::UnverifiedPluginError,
        }
    );

    let mask_unknown = TransactionalMasker::mask_single(
        &file_path,
        &MaskItem::new(
            tok_loc.clone(),
            "custom.plugin.token",
            *key.key_id(),
            tok_hmac,
        ),
        &catalog,
        &key,
        &MaskOptions {
            custom_validator: Some(&NoopCustomValidator),
            ..MaskOptions::default()
        },
    );
    assert_eq!(mask_unknown, MaskOutcome::AbortedUnverifiedPlugin);
    assert_eq!(fs::read(&file_path).expect("unchanged"), content);

    let mask_pass = TransactionalMasker::mask_single(
        &file_path,
        &MaskItem::new(tok_loc, "custom.plugin.token", *key.key_id(), tok_hmac),
        &catalog,
        &key,
        &MaskOptions {
            custom_validator: Some(&AlwaysPassValidator),
            ..MaskOptions::default()
        },
    );
    assert!(matches!(
        mask_pass,
        MaskOutcome::Masked {
            replaced_count: 1,
            ..
        }
    ));
    assert_eq!(
        fs::read_to_string(&file_path).expect("masked token"),
        "tok=AbCd1234 and TOK-******"
    );
}

#[test]
fn deleted_ephemeral_key_returns_key_unavailable_never_value_changed() {
    let dir = tempdir().expect("tempdir");
    let file_path = dir.path().join("eph.txt");
    let content = b"4276 3800 1234 5679";
    write_file_with_mode(&file_path, content, 0o600);

    let eph = LedgerMasterKey::initialize(
        &KeyProviderConfig::Auto {
            allow_disk_key_fallback: false,
            disk_key_path: dir.path().join("unused.key"),
            workspace_id: String::from("ws-eph"),
        },
        None,
    )
    .expect("ephemeral init");
    let key_id = *eph.master_key.key_id();

    let mut store = KeyStore::new();
    store.insert(eph.master_key.clone());

    let det = card_detector();
    let expected_hmac =
        eph.master_key
            .compute_value_hmac(&det.key, det.normalizer_version, b"4276380012345679");
    let catalog = build_catalog();
    let locator = Locator::file_byte_range("file:///eph.txt", 0, content.len() as u64);

    // Erase the ephemeral key from KeyStore
    assert!(store.remove(&key_id).is_some());
    assert!(store.lookup_key(&key_id).is_none());

    let reveal = OnDemandReveal::reveal(
        &RevealRequest {
            file_path: &file_path,
            source_uri: None,
            locator: &locator,
            detector_key: &det.key,
            key_id,
            expected_value_hmac: expected_hmac,
            encoding: None,
        },
        &catalog,
        &store,
        None,
    );
    assert_eq!(reveal, RevealOutcome::KeyUnavailable);

    let mask_res = TransactionalMasker::mask_single(
        &file_path,
        &MaskItem::new(locator, &det.key, key_id, expected_hmac),
        &catalog,
        &store,
        &MaskOptions::default(),
    );
    assert_eq!(mask_res, MaskOutcome::AbortedKeyUnavailable);
    assert_eq!(fs::read(&file_path).expect("unchanged"), content);
}

#[test]
fn locators_truncated_streaming_pass_reveals_and_masks_all_matching_occurrences() {
    let dir = tempdir().expect("tempdir");
    let file_path = dir.path().join("truncated.txt");
    // 5 occurrences of the same normalized card (with varied separators) plus a different card
    // and a boundary-broken occurrence "94276..." that must NOT match.
    let text = "A: 4276 3800 1234 5679\n\
                B: 4276-3800-1234-5679\n\
                C: 94276 3800 1234 5679\n\
                D: 4276 3800 1234 5679\n\
                Кириллица padding: проверка границ чанков\n\
                E: 4276-3800-1234-5679\n\
                F: 4276 3800 1234 5679";
    write_file_with_mode(&file_path, text.as_bytes(), 0o600);

    let key = LedgerMasterKey::from_bytes([0xCCu8; 32]);
    let catalog = build_catalog();
    let det = card_detector();
    let target_hmac = key.compute_value_hmac(&det.key, det.normalizer_version, b"4276380012345679");

    // Only 2 locators were retained (simulating max_locators_per_object = 2 + LOCATORS_TRUNCATED)
    let first_start = text.find("4276 3800 1234 5679").expect("first") as u64;
    let second_start = text.find("4276-3800-1234-5679").expect("second") as u64;
    let truncated_locators = vec![
        Locator::file_byte_range("file:///truncated.txt", first_start, first_start + 19),
        Locator::file_byte_range("file:///truncated.txt", second_start, second_start + 19),
    ];

    // Use small chunk size (32 bytes) to exercise multi-chunk boundary overlap & UTF-8 alignment!
    let reveal = OnDemandReveal::reveal_object(
        &ObjectRevealRequest {
            file_path: &file_path,
            source_uri: None,
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            locators: &truncated_locators,
            detector_key: &det.key,
            key_id: *key.key_id(),
            expected_value_hmac: target_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        &RevealOptions {
            custom_validator: None,
            streaming_chunk_bytes: Some(32),
            source_provider: None,
        },
    );

    match reveal {
        ObjectRevealOutcome::Revealed {
            occurrences,
            used_streaming_pass,
        } => {
            assert!(used_streaming_pass);
            assert_eq!(occurrences.len(), 5, "must find all 5 valid occurrences");
            assert!(
                occurrences
                    .iter()
                    .all(|o| o.status == SpanVerifyStatus::Verified)
            );
        }
        other => panic!("expected Revealed, got {other:?}"),
    }

    let truncated_items: Vec<MaskItem> = truncated_locators
        .into_iter()
        .map(|loc| MaskItem::new(loc, &det.key, *key.key_id(), target_hmac))
        .collect();

    let mask_res = TransactionalMasker::mask_batch(
        &file_path,
        &truncated_items,
        &catalog,
        &key,
        &MaskOptions {
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            streaming_chunk_bytes: Some(32),
            ..MaskOptions::default()
        },
    );
    assert!(matches!(
        mask_res,
        MaskOutcome::Masked {
            replaced_count: 5,
            used_streaming_pass: true,
            ..
        }
    ));

    let masked_text = fs::read_to_string(&file_path).expect("read masked truncated file");
    let expected_masked = "A: 4276 **** **** 5679\n\
                           B: 4276-****-****-5679\n\
                           C: 94276 3800 1234 5679\n\
                           D: 4276 **** **** 5679\n\
                           Кириллица padding: проверка границ чанков\n\
                           E: 4276-****-****-5679\n\
                           F: 4276 **** **** 5679";
    assert_eq!(masked_text, expected_masked);
}

#[test]
fn value_changed_and_not_a_match_verification_statuses() {
    let dir = tempdir().expect("tempdir");
    let file_path = dir.path().join("changed.txt");

    let key = LedgerMasterKey::from_bytes([0xDDu8; 32]);
    let catalog = build_catalog();
    let det = card_detector();
    let original_hmac =
        key.compute_value_hmac(&det.key, det.normalizer_version, b"4276380012345679");

    // 1. Different valid Luhn card at the same span -> ValueChanged in Reveal, AbortedSourceModified in Masker
    let other_valid_card = b"4276 3800 1234 5687";
    write_file_with_mode(&file_path, other_valid_card, 0o600);
    let locator = Locator::file_byte_range("file:///changed.txt", 0, other_valid_card.len() as u64);

    let rev_changed = OnDemandReveal::reveal(
        &RevealRequest {
            file_path: &file_path,
            source_uri: None,
            locator: &locator,
            detector_key: &det.key,
            key_id: *key.key_id(),
            expected_value_hmac: original_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        None,
    );
    assert_eq!(
        rev_changed,
        RevealOutcome::Revealed {
            value: Zeroizing::new(String::from("4276 3800 1234 5687")),
            status: SpanVerifyStatus::ValueChanged,
        }
    );
    assert_eq!(
        TransactionalMasker::mask_single(
            &file_path,
            &MaskItem::new(locator.clone(), &det.key, *key.key_id(), original_hmac),
            &catalog,
            &key,
            &MaskOptions::default(),
        ),
        MaskOutcome::AbortedSourceModified
    );
    assert_eq!(fs::read(&file_path).expect("unchanged"), other_valid_card);

    // 2. Broken Luhn check digit -> NotAMatch in Reveal, AbortedSourceModified in Masker
    let invalid_luhn_card = b"4276 3800 1234 5670";
    write_file_with_mode(&file_path, invalid_luhn_card, 0o600);
    let rev_invalid = OnDemandReveal::reveal(
        &RevealRequest {
            file_path: &file_path,
            source_uri: None,
            locator: &locator,
            detector_key: &det.key,
            key_id: *key.key_id(),
            expected_value_hmac: original_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        None,
    );
    assert_eq!(
        rev_invalid,
        RevealOutcome::Revealed {
            value: Zeroizing::new(String::from("4276 3800 1234 5670")),
            status: SpanVerifyStatus::NotAMatch,
        }
    );
    assert_eq!(
        TransactionalMasker::mask_single(
            &file_path,
            &MaskItem::new(locator, &det.key, *key.key_id(), original_hmac),
            &catalog,
            &key,
            &MaskOptions::default(),
        ),
        MaskOutcome::AbortedSourceModified
    );
    assert_eq!(fs::read(&file_path).expect("unchanged"), invalid_luhn_card);
}

#[test]
fn mixed_batch_all_or_nothing_aborts_on_pcre2_and_unknown_plugin() {
    let dir = tempdir().expect("tempdir");
    let file_path = dir.path().join("mixed_batch.txt");
    let content = b"card 4276 3800 1234 5679 tok=AbCd1234 TOK-XYZ987";
    write_file_with_mode(&file_path, content, 0o600);

    let key = LedgerMasterKey::from_bytes([0xEEu8; 32]);
    let catalog = build_catalog();

    let card_item = MaskItem::new(
        Locator::file_byte_range("file:///mixed_batch.txt", 5, 24),
        "global.payment.card",
        *key.key_id(),
        key.compute_value_hmac("global.payment.card", 1, b"4276380012345679"),
    );
    let pcre_item = MaskItem::new(
        Locator::file_byte_range("file:///mixed_batch.txt", 29, 37),
        "custom.pcre2.secret",
        *key.key_id(),
        key.compute_value_hmac("custom.pcre2.secret", 1, b"AbCd1234"),
    );
    let tok_item = MaskItem::new(
        Locator::file_byte_range("file:///mixed_batch.txt", 38, 48),
        "custom.plugin.token",
        *key.key_id(),
        key.compute_value_hmac("custom.plugin.token", 1, b"TOK-XYZ987"),
    );

    // 1 valid + 1 pcre2 -> UnsupportedDetector, entire file untouched
    let res_pcre = TransactionalMasker::mask_batch(
        &file_path,
        &[card_item.clone(), pcre_item],
        &catalog,
        &key,
        &MaskOptions::default(),
    );
    assert_eq!(res_pcre, MaskOutcome::UnsupportedDetector);
    assert_eq!(fs::read(&file_path).expect("unchanged"), content);

    // 1 valid + 1 CustomValidator(Unknown) -> AbortedUnverifiedPlugin, entire file untouched
    let res_unknown = TransactionalMasker::mask_batch(
        &file_path,
        &[card_item, tok_item],
        &catalog,
        &key,
        &MaskOptions {
            custom_validator: Some(&NoopCustomValidator),
            ..MaskOptions::default()
        },
    );
    assert_eq!(res_unknown, MaskOutcome::AbortedUnverifiedPlugin);
    assert_eq!(fs::read(&file_path).expect("unchanged"), content);
}

#[test]
fn reveal_object_direct_sorts_occurrences_and_handles_out_of_bounds() {
    let dir = tempdir().expect("tempdir");
    let file_path = dir.path().join("direct_sort.txt");
    let content = b"first: 4276 3800 1234 5679 second: 4276-3800-1234-5679";
    write_file_with_mode(&file_path, content, 0o600);

    let key = LedgerMasterKey::from_bytes([0xEFu8; 32]);
    let catalog = build_catalog();
    let det = card_detector();
    let hmac = key.compute_value_hmac(&det.key, det.normalizer_version, b"4276380012345679");

    // Deliberately pass locators in reverse order
    let loc_second = Locator::file_byte_range("file:///direct_sort.txt", 35, 54);
    let loc_first = Locator::file_byte_range("file:///direct_sort.txt", 7, 26);

    let outcome = OnDemandReveal::reveal_object(
        &ObjectRevealRequest {
            file_path: &file_path,
            source_uri: None,
            object_flags: ObjectFlags::EMPTY,
            locators: &[loc_second, loc_first],
            detector_key: &det.key,
            key_id: *key.key_id(),
            expected_value_hmac: hmac,
            encoding: None,
        },
        &catalog,
        &key,
        &RevealOptions::default(),
    );
    match outcome {
        ObjectRevealOutcome::Revealed {
            occurrences,
            used_streaming_pass,
        } => {
            assert!(!used_streaming_pass);
            assert_eq!(occurrences.len(), 2);
            assert_eq!(occurrences[0].start, 7);
            assert_eq!(occurrences[1].start, 35);
            assert_eq!(occurrences[0].status, SpanVerifyStatus::Verified);
            assert_eq!(occurrences[1].status, SpanVerifyStatus::Verified);
        }
        other => panic!("expected Revealed, got {other:?}"),
    }

    // Oversized / out-of-bounds locator returns NotAMatch cleanly without reading huge slice
    let oob_loc = Locator::file_byte_range("file:///direct_sort.txt", 0, 10_000_000_000);
    let rev_oob = OnDemandReveal::reveal(
        &RevealRequest {
            file_path: &file_path,
            source_uri: None,
            locator: &oob_loc,
            detector_key: &det.key,
            key_id: *key.key_id(),
            expected_value_hmac: hmac,
            encoding: None,
        },
        &catalog,
        &key,
        None,
    );
    assert_eq!(
        rev_oob,
        RevealOutcome::Revealed {
            value: Zeroizing::new(String::new()),
            status: SpanVerifyStatus::NotAMatch,
        }
    );
}

#[test]
fn truncated_mask_aborts_on_concurrent_edit_before_commit() {
    let dir = tempdir().expect("tempdir");
    let file_path = dir.path().join("trunc_toctou.txt");
    let content = b"4276 3800 1234 5679 and 4276-3800-1234-5679";
    write_file_with_mode(&file_path, content, 0o600);

    let key = LedgerMasterKey::from_bytes([0xF1u8; 32]);
    let catalog = build_catalog();
    let det = card_detector();
    let hmac = key.compute_value_hmac(&det.key, det.normalizer_version, b"4276380012345679");

    let item = MaskItem::new(
        Locator::file_byte_range("file:///trunc_toctou.txt", 0, 19),
        &det.key,
        *key.key_id(),
        hmac,
    );
    let concurrent = b"edited concurrently";
    let hook = |target: &Path| {
        fs::write(target, concurrent).expect("concurrent edit");
    };
    let res = TransactionalMasker::mask_batch(
        &file_path,
        &[item],
        &catalog,
        &key,
        &MaskOptions {
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            before_commit: Some(&hook),
            ..MaskOptions::default()
        },
    );
    assert_eq!(res, MaskOutcome::AbortedSourceModified);
    assert_eq!(
        fs::read(&file_path).expect("concurrent bytes preserved"),
        concurrent
    );
}

#[test]
fn streaming_mask_truncated_handles_large_multi_chunk_file_and_no_matches() {
    use ads_reveal::TruncatedMaskTarget;

    let dir = tempdir().expect("tempdir");
    let file_path = dir.path().join("large_truncated.txt");

    let key = LedgerMasterKey::from_bytes([0xE3u8; 32]);
    let catalog = build_catalog();
    let det = card_detector();
    let hmac = key.compute_value_hmac(&det.key, det.normalizer_version, b"4276380012345679");

    // Build a > 200 KiB payload (larger than DEFAULT_STREAMING_CHUNK_BYTES = 64 KiB)
    // with matches near BOF, across multiple 64 KiB chunk boundaries, and at EOF.
    let mut payload = String::from("4276 3800 1234 5679 header\n");
    let filler = "padding-line-without-secrets-0123456789abcdef\n";
    while payload.len() < 65_500 {
        payload.push_str(filler);
    }
    payload.push_str("boundary-hit: 4276-3800-1234-5679\n");
    while payload.len() < 140_000 {
        payload.push_str(filler);
    }
    payload.push_str("tail-hit: 4276 3800 1234 5679");
    write_file_with_mode(&file_path, payload.as_bytes(), 0o600);

    // 1. Target with non-matching HMAC leaves file completely untouched with used_streaming_pass=true
    let wrong_hmac = key.compute_value_hmac(&det.key, det.normalizer_version, b"0000000000000000");
    let no_match_outcome = TransactionalMasker::mask_truncated(
        &file_path,
        &[TruncatedMaskTarget::new(
            &det.key,
            *key.key_id(),
            wrong_hmac,
        )],
        &catalog,
        &key,
        &MaskOptions::default(),
    );
    let expected_orig_sha: [u8; 32] = Sha256::digest(payload.as_bytes()).into();
    match no_match_outcome {
        MaskOutcome::Masked {
            replaced_count,
            used_streaming_pass,
            new_fingerprint,
            ..
        } => {
            assert_eq!(replaced_count, 0);
            assert!(used_streaming_pass);
            assert_eq!(new_fingerprint.size_bytes, payload.len() as u64);
            assert_eq!(new_fingerprint.content_sha256, Some(expected_orig_sha));
        }
        other => panic!("expected Masked(0), got {other:?}"),
    }

    // 2. Real streaming mask_truncated across default 64 KiB chunks replaces all 3 occurrences
    let masked_outcome = TransactionalMasker::mask_truncated(
        &file_path,
        &[TruncatedMaskTarget::new(&det.key, *key.key_id(), hmac)],
        &catalog,
        &key,
        &MaskOptions::default(),
    );
    let after = fs::read_to_string(&file_path).expect("read masked large file");
    let expected_after = payload
        .replace("4276 3800 1234 5679", "4276 **** **** 5679")
        .replace("4276-3800-1234-5679", "4276-****-****-5679");
    assert_eq!(after, expected_after);

    let expected_masked_sha: [u8; 32] = Sha256::digest(after.as_bytes()).into();
    match masked_outcome {
        MaskOutcome::Masked {
            replaced_count,
            used_streaming_pass,
            new_fingerprint,
            ..
        } => {
            assert_eq!(replaced_count, 3);
            assert!(used_streaming_pass);
            assert_eq!(new_fingerprint.size_bytes, after.len() as u64);
            assert_eq!(new_fingerprint.content_sha256, Some(expected_masked_sha));
        }
        other => panic!("expected Masked(3), got {other:?}"),
    }

    #[cfg(unix)]
    {
        let mode = fs::metadata(&file_path)
            .expect("stat masked large file")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
}

fn build_single_detector_signed_pack(
    det: &Detector,
    raw_pattern: &str,
) -> std::sync::Arc<ads_pack::Pack> {
    use ads_pack::{ADSPACK_MAGIC, Pack, PackLoadLimits, TrustStore, compute_pack_key_id};
    use ads_validate::InMemoryDictionaryProvider;
    use ciborium::cbor;
    use ed25519_dalek::{Signer, SigningKey};
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};

    let sk = SigningKey::from_bytes(&[0x5Au8; 32]);
    let validators_val = ciborium::Value::serialized(&det.validators).unwrap();
    let boundary_val = ciborium::Value::serialized(&det.boundary).unwrap();
    let normalizer_val = ciborium::Value::serialized(&det.normalizer).unwrap();
    let recognizer_val = ciborium::Value::serialized(&det.recognizer).unwrap();
    let scoring_val = ciborium::Value::serialized(&det.scoring).unwrap();
    let mask_val = ciborium::Value::serialized(&det.mask_default).unwrap();
    let det_cbor = cbor!({
        "key" => det.key.as_str(),
        "version" => "1.0.0",
        "severity" => "high",
        "category" => det.category.as_str(),
        "jurisdiction" => det.jurisdiction.as_str(),
        "pattern" => raw_pattern,
        "capabilities_required" => [],
        "boundary" => boundary_val,
        "normalizer" => normalizer_val,
        "normalizer_version" => 1u64,
        "validators" => validators_val,
        "recognizer" => recognizer_val,
        "scoring" => scoring_val,
        "mask_default" => mask_val
    })
    .unwrap();
    let dict_val = ciborium::Value::serialized(&InMemoryDictionaryProvider::new()).unwrap();
    let locales_val = ciborium::Value::serialized(&BTreeMap::<String, String>::new()).unwrap();
    let payload = cbor!({
        "pack_id" => "ads.it-assets",
        "pack_version" => "1.0.0",
        "min_engine_abi" => 1u64,
        "detectors" => [det_cbor],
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
    std::sync::Arc::new(Pack::from_bytes(&container, &trust, &PackLoadLimits::default()).unwrap())
}

#[test]
fn key_value_assign_scan_via_rust_engine_reveals_and_masks_strictly_inside_quotes() {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use ads_detect::{DetectionPlan, DetectionScratch, ScratchBudget, scan_text};

    let dir = tempdir().expect("tempdir");
    let file_path = dir.path().join("config.json");
    let json_text = r#"{"password": "MyS3cr3t!"}"#;
    write_file_with_mode(&file_path, json_text.as_bytes(), 0o600);

    let raw_pattern = r#"[^\s"':;<>]{4,64}"#;
    let pass_det = Detector {
        id: DetectorId(0),
        key: String::from("auth.password"),
        version: Version::new(1, 0, 0),
        severity: Severity::High,
        category: String::from("secret"),
        jurisdiction: String::from("global"),
        tags: Vec::new(),
        pattern: PatternSpec::parse(raw_pattern, &[] as &[&str], None)
            .expect("valid password L0 Pattern IR"),
        capabilities_required: Vec::new(),
        boundary: BoundaryRule::default(),
        normalizer: Normalizer::Raw,
        normalizer_version: NORMALIZER_VERSION_V1,
        validators: Vec::new(),
        recognizer: RecognizerSpec::KeyValueAssign {
            keys: vec![String::from("password")],
            operators: vec![String::from(":")],
            allow_quoted: true,
            max_gap_bytes: 16,
            also_cell_only: false,
        },
        scoring: default_scoring(),
        mask_default: MaskConfig::redact('*'),
        external: None,
    };

    let pack = build_single_detector_signed_pack(&pass_det, raw_pattern);
    let plan = DetectionPlan::from_pack(Arc::clone(&pack), &BTreeSet::new()).unwrap();
    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();
    let scan_out = scan_text(&plan, &mut scratch, json_text, None).unwrap();
    assert_eq!(scan_out.findings.len(), 1);
    let finding = &scan_out.findings[0];
    assert_eq!(&json_text[finding.start..finding.end], "MyS3cr3t!");

    let master_key = LedgerMasterKey::from_bytes([0x44u8; 32]);
    let mut keys = KeyStore::new();
    keys.insert(master_key.clone());

    let expected_hmac = master_key.compute_value_hmac(
        &pass_det.key,
        pass_det.normalizer_version,
        &json_text.as_bytes()[finding.start..finding.end],
    );
    let locator = Locator::file_byte_range(
        "file:///config.json",
        finding.start as u64,
        finding.end as u64,
    );

    let reveal = OnDemandReveal::reveal(
        &RevealRequest {
            file_path: &file_path,
            source_uri: None,
            locator: &locator,
            detector_key: &pass_det.key,
            key_id: *master_key.key_id(),
            expected_value_hmac: expected_hmac,
            encoding: None,
        },
        pack.as_ref(),
        &keys,
        None,
    );
    assert_eq!(
        reveal,
        RevealOutcome::Revealed {
            value: Zeroizing::new(String::from("MyS3cr3t!")),
            status: SpanVerifyStatus::Verified,
        }
    );

    let mask_res = TransactionalMasker::mask_single(
        &file_path,
        &MaskItem::new(locator, &pass_det.key, *master_key.key_id(), expected_hmac),
        pack.as_ref(),
        &keys,
        &MaskOptions::default(),
    );
    assert!(matches!(
        mask_res,
        MaskOutcome::Masked {
            replaced_count: 1,
            ..
        }
    ));

    let masked = fs::read_to_string(&file_path).expect("read masked json");
    assert_eq!(masked, r#"{"password": "*********"}"#);
}

#[test]
fn streaming_mask_batch_over_threshold_empty_batch_returns_zero() {
    assert_eq!(STREAMING_MASK_THRESHOLD_BYTES, 4 * 1024 * 1024);

    let dir = tempdir().expect("tempdir");
    let key = LedgerMasterKey::from_bytes([0xA0u8; 32]);
    let catalog = build_catalog();
    let path = dir.path().join("stream_batch_empty.txt");
    let payload = "filler-line-without-secrets-0123456789abcdef\n".repeat(30);
    assert!(payload.len() > 1024);
    write_file_with_mode(&path, payload.as_bytes(), 0o600);

    let empty_res = TransactionalMasker::mask_batch(
        &path,
        &[],
        &catalog,
        &key,
        &MaskOptions {
            streaming_mask_threshold_bytes: Some(1024),
            ..MaskOptions::default()
        },
    );
    let orig_sha: [u8; 32] = Sha256::digest(payload.as_bytes()).into();
    match empty_res {
        MaskOutcome::Masked {
            replaced_count,
            used_streaming_pass,
            new_fingerprint,
            ..
        } => {
            assert_eq!(replaced_count, 0);
            assert!(!used_streaming_pass);
            assert_eq!(new_fingerprint.size_bytes, payload.len() as u64);
            assert_eq!(new_fingerprint.content_sha256, Some(orig_sha));
        }
        other => panic!("expected Masked(0), got {other:?}"),
    }
}

#[test]
fn streaming_mask_batch_custom_threshold_unsorted_utf8() {
    let dir = tempdir().expect("tempdir");
    let key = LedgerMasterKey::from_bytes([0xA1u8; 32]);
    let catalog = build_catalog();
    let card_det = card_detector();
    let name_det = name_detector();
    let card_hmac = key.compute_value_hmac(
        &card_det.key,
        card_det.normalizer_version,
        b"4276380012345679",
    );
    let name_hmac = key.compute_value_hmac(
        &name_det.key,
        name_det.normalizer_version,
        "Иванов".as_bytes(),
    );

    let small_path = dir.path().join("stream_batch_custom.txt");
    let mut payload = String::from("prefix card: 4276-3800-1234-5679\n");
    let filler = "filler-line-without-secrets-0123456789abcdef\n";
    while payload.len() < 1200 {
        payload.push_str(filler);
    }
    payload.push_str("tail surname: Иванов!");
    assert!(payload.len() > 1024);
    write_file_with_mode(&small_path, payload.as_bytes(), 0o600);

    let card_start = payload.find("4276-3800-1234-5679").expect("card") as u64;
    let card_end = card_start + "4276-3800-1234-5679".len() as u64;
    let name_start = payload.find("Иванов").expect("name") as u64;
    let name_end = name_start + "Иванов".len() as u64;

    // Second item has smaller offset than first; first also changes UTF-8 byte length (12B -> 8B)
    let unsorted_items = [
        MaskItem::new(
            Locator::file_byte_range("file:///stream_batch_custom.txt", name_start, name_end),
            &name_det.key,
            *key.key_id(),
            name_hmac,
        ),
        MaskItem::new(
            Locator::file_byte_range("file:///stream_batch_custom.txt", card_start, card_end),
            &card_det.key,
            *key.key_id(),
            card_hmac,
        ),
    ];

    let custom_res = TransactionalMasker::mask_batch(
        &small_path,
        &unsorted_items,
        &catalog,
        &key,
        &MaskOptions {
            streaming_mask_threshold_bytes: Some(1024),
            ..MaskOptions::default()
        },
    );
    let expected_small = payload
        .replace("4276-3800-1234-5679", "4276-****-****-5679")
        .replace("Иванов", "Ив****");
    let expected_small_sha: [u8; 32] = Sha256::digest(expected_small.as_bytes()).into();
    match custom_res {
        MaskOutcome::Masked {
            replaced_count,
            used_streaming_pass,
            new_fingerprint,
            ..
        } => {
            assert_eq!(replaced_count, 2);
            assert!(!used_streaming_pass);
            assert_eq!(new_fingerprint.size_bytes, expected_small.len() as u64);
            assert_eq!(new_fingerprint.content_sha256, Some(expected_small_sha));
        }
        other => panic!("expected Masked(2), got {other:?}"),
    }
    assert_eq!(
        fs::read_to_string(&small_path).expect("read masked custom"),
        expected_small
    );
    #[cfg(unix)]
    {
        let mode = fs::metadata(&small_path)
            .expect("stat custom")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[test]
fn streaming_mask_batch_default_4mib_threshold_unsorted() {
    let dir = tempdir().expect("tempdir");
    let key = LedgerMasterKey::from_bytes([0xA4u8; 32]);
    let catalog = build_catalog();
    let card_det = card_detector();
    let name_det = name_detector();
    let card_hmac = key.compute_value_hmac(
        &card_det.key,
        card_det.normalizer_version,
        b"4276380012345679",
    );
    let name_hmac = key.compute_value_hmac(
        &name_det.key,
        name_det.normalizer_version,
        "Иванов".as_bytes(),
    );

    let big_path = dir.path().join("stream_batch_over_4mib.txt");
    let mut big_payload = String::with_capacity(4 * 1024 * 1024 + 64 * 1024);
    big_payload.push_str("head surname: Иванов\n");
    let block = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n".repeat(64);
    while (big_payload.len() as u64) <= STREAMING_MASK_THRESHOLD_BYTES + 1024 {
        big_payload.push_str(&block);
    }
    big_payload.push_str("tail card: 4276 3800 1234 5679\n");
    assert!(big_payload.len() as u64 > STREAMING_MASK_THRESHOLD_BYTES);
    write_file_with_mode(&big_path, big_payload.as_bytes(), 0o600);

    let big_name_start = big_payload.find("Иванов").expect("big name") as u64;
    let big_name_end = big_name_start + "Иванов".len() as u64;
    let big_card_start = big_payload.rfind("4276 3800 1234 5679").expect("big card") as u64;
    let big_card_end = big_card_start + "4276 3800 1234 5679".len() as u64;

    // Pass later offset first, earlier offset second
    let big_items = [
        MaskItem::new(
            Locator::file_byte_range(
                "file:///stream_batch_over_4mib.txt",
                big_card_start,
                big_card_end,
            ),
            &card_det.key,
            *key.key_id(),
            card_hmac,
        ),
        MaskItem::new(
            Locator::file_byte_range(
                "file:///stream_batch_over_4mib.txt",
                big_name_start,
                big_name_end,
            ),
            &name_det.key,
            *key.key_id(),
            name_hmac,
        ),
    ];

    let big_res = TransactionalMasker::mask_batch(
        &big_path,
        &big_items,
        &catalog,
        &key,
        &MaskOptions::default(),
    );
    let expected_big = big_payload
        .replace("Иванов", "Ив****")
        .replace("4276 3800 1234 5679", "4276 **** **** 5679");
    let expected_big_sha: [u8; 32] = Sha256::digest(expected_big.as_bytes()).into();
    match big_res {
        MaskOutcome::Masked {
            replaced_count,
            used_streaming_pass,
            new_fingerprint,
            ..
        } => {
            assert_eq!(replaced_count, 2);
            assert!(!used_streaming_pass);
            assert_eq!(new_fingerprint.size_bytes, expected_big.len() as u64);
            assert_eq!(new_fingerprint.content_sha256, Some(expected_big_sha));
        }
        other => panic!("expected Masked(2) for >4MiB, got {other:?}"),
    }
    assert_eq!(
        fs::read_to_string(&big_path).expect("read masked >4MiB"),
        expected_big
    );
    #[cfg(unix)]
    {
        let mode = fs::metadata(&big_path)
            .expect("stat >4MiB")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[test]
fn streaming_mask_batch_toctou_before_commit_aborts() {
    let dir = tempdir().expect("tempdir");
    let file_path = dir.path().join("stream_toctou.txt");
    let mut payload = String::from("card: 4276 3800 1234 5679\n");
    while payload.len() < 1500 {
        payload.push_str("padding-text-without-cards-0123456789\n");
    }
    write_file_with_mode(&file_path, payload.as_bytes(), 0o600);

    let key = LedgerMasterKey::from_bytes([0xA2u8; 32]);
    let catalog = build_catalog();
    let det = card_detector();
    let hmac = key.compute_value_hmac(&det.key, det.normalizer_version, b"4276380012345679");

    let start = "card: ".len() as u64;
    let end = start + "4276 3800 1234 5679".len() as u64;
    let item = MaskItem::new(
        Locator::file_byte_range("file:///stream_toctou.txt", start, end),
        &det.key,
        *key.key_id(),
        hmac,
    );

    let concurrent = b"concurrently modified file before commit";
    let hook = |target: &Path| {
        fs::write(target, concurrent).expect("simulate concurrent modification");
    };
    let res = TransactionalMasker::mask_batch(
        &file_path,
        &[item],
        &catalog,
        &key,
        &MaskOptions {
            before_commit: Some(&hook),
            streaming_mask_threshold_bytes: Some(1024),
            ..MaskOptions::default()
        },
    );
    assert_eq!(res, MaskOutcome::AbortedSourceModified);
    assert_eq!(fs::read(&file_path).expect("read after abort"), concurrent);
}

#[test]
fn streaming_mask_batch_aborts_on_boundary_value_and_oob() {
    let dir = tempdir().expect("tempdir");
    let file_path = dir.path().join("stream_aborts_src.txt");
    let mut payload = String::from(
        "ok: 4276 3800 1234 5679; broken:94276 3800 1234 5679; changed: 4276 3800 1234 5687\n",
    );
    while payload.len() < 1500 {
        payload.push_str("padding-text-without-secrets-0123456789\n");
    }
    write_file_with_mode(&file_path, payload.as_bytes(), 0o600);

    let key = LedgerMasterKey::from_bytes([0xA3u8; 32]);
    let catalog = build_catalog();
    let card_det = card_detector();
    let card_hmac = key.compute_value_hmac(
        &card_det.key,
        card_det.normalizer_version,
        b"4276380012345679",
    );

    let ok_start = "ok: ".len() as u64;
    let ok_end = ok_start + "4276 3800 1234 5679".len() as u64;
    let ok_item = MaskItem::new(
        Locator::file_byte_range("file:///stream_aborts_src.txt", ok_start, ok_end),
        &card_det.key,
        *key.key_id(),
        card_hmac,
    );

    let broken_start = payload.find("broken:9").expect("broken") as u64 + "broken:9".len() as u64;
    let broken_end = broken_start + "4276 3800 1234 5679".len() as u64;
    let broken_item = MaskItem::new(
        Locator::file_byte_range("file:///stream_aborts_src.txt", broken_start, broken_end),
        &card_det.key,
        *key.key_id(),
        card_hmac,
    );

    let changed_start = payload.find("4276 3800 1234 5687").expect("changed") as u64;
    let changed_end = changed_start + "4276 3800 1234 5687".len() as u64;
    let changed_item = MaskItem::new(
        Locator::file_byte_range("file:///stream_aborts_src.txt", changed_start, changed_end),
        &card_det.key,
        *key.key_id(),
        card_hmac,
    );

    let opts = MaskOptions {
        streaming_mask_threshold_bytes: Some(1024),
        ..MaskOptions::default()
    };

    assert_eq!(
        TransactionalMasker::mask_batch(
            &file_path,
            &[ok_item.clone(), broken_item],
            &catalog,
            &key,
            &opts,
        ),
        MaskOutcome::AbortedSourceModified
    );
    assert_eq!(
        TransactionalMasker::mask_batch(
            &file_path,
            &[ok_item, changed_item],
            &catalog,
            &key,
            &opts,
        ),
        MaskOutcome::AbortedSourceModified
    );

    for (start, end) in [
        (payload.len() as u64 - 5, payload.len() as u64 + 20),
        (200, 190),
        (100, 1400),
    ] {
        let item = MaskItem::new(
            Locator::file_byte_range("file:///stream_aborts_src.txt", start, end),
            &card_det.key,
            *key.key_id(),
            card_hmac,
        );
        assert_eq!(
            TransactionalMasker::mask_batch(&file_path, &[item], &catalog, &key, &opts),
            MaskOutcome::AbortedSourceModified
        );
    }

    assert_eq!(
        fs::read(&file_path).expect("unchanged after source aborts"),
        payload.as_bytes()
    );
}

#[test]
fn streaming_mask_batch_aborts_on_unknown_plugin_all_or_nothing() {
    let dir = tempdir().expect("tempdir");
    let file_path = dir.path().join("stream_aborts_plugin.txt");
    let mut payload =
        String::from("ok: 4276 3800 1234 5679; changed: 4276 3800 1234 5687; tok: TOK-XYZ987\n");
    while payload.len() < 1500 {
        payload.push_str("padding-text-without-secrets-0123456789\n");
    }
    write_file_with_mode(&file_path, payload.as_bytes(), 0o600);

    let key = LedgerMasterKey::from_bytes([0xA5u8; 32]);
    let catalog = build_catalog();
    let card_det = card_detector();
    let tok_det = plugin_detector();
    let card_hmac = key.compute_value_hmac(
        &card_det.key,
        card_det.normalizer_version,
        b"4276380012345679",
    );
    let tok_hmac = key.compute_value_hmac(&tok_det.key, tok_det.normalizer_version, b"TOK-XYZ987");

    let ok_start = "ok: ".len() as u64;
    let ok_end = ok_start + "4276 3800 1234 5679".len() as u64;
    let ok_item = MaskItem::new(
        Locator::file_byte_range("file:///stream_aborts_plugin.txt", ok_start, ok_end),
        &card_det.key,
        *key.key_id(),
        card_hmac,
    );

    let changed_start = payload.find("4276 3800 1234 5687").expect("changed") as u64;
    let changed_end = changed_start + "4276 3800 1234 5687".len() as u64;
    let changed_item = MaskItem::new(
        Locator::file_byte_range(
            "file:///stream_aborts_plugin.txt",
            changed_start,
            changed_end,
        ),
        &card_det.key,
        *key.key_id(),
        card_hmac,
    );

    let tok_start = payload.find("TOK-XYZ987").expect("tok") as u64;
    let tok_end = tok_start + "TOK-XYZ987".len() as u64;
    let tok_item = MaskItem::new(
        Locator::file_byte_range("file:///stream_aborts_plugin.txt", tok_start, tok_end),
        &tok_det.key,
        *key.key_id(),
        tok_hmac,
    );

    let opts_unknown = MaskOptions {
        custom_validator: Some(&NoopCustomValidator),
        streaming_mask_threshold_bytes: Some(1024),
        ..MaskOptions::default()
    };

    // Valid + CustomValidator(Unknown) -> AbortedUnverifiedPlugin, file untouched
    assert_eq!(
        TransactionalMasker::mask_batch(
            &file_path,
            &[ok_item, tok_item.clone()],
            &catalog,
            &key,
            &opts_unknown,
        ),
        MaskOutcome::AbortedUnverifiedPlugin
    );
    // CustomValidator(Unknown) + ValueChanged -> AbortedSourceModified
    assert_eq!(
        TransactionalMasker::mask_batch(
            &file_path,
            &[tok_item, changed_item],
            &catalog,
            &key,
            &opts_unknown,
        ),
        MaskOutcome::AbortedSourceModified
    );
    assert_eq!(
        fs::read(&file_path).expect("unchanged after plugin aborts"),
        payload.as_bytes()
    );
}

fn kv_password_detector(report_threshold: f64) -> Detector {
    let mut scoring = default_scoring();
    scoring.report_threshold = report_threshold;
    Detector {
        id: DetectorId(0),
        key: String::from("auth.password"),
        version: Version::new(1, 0, 0),
        severity: Severity::High,
        category: String::from("secret"),
        jurisdiction: String::from("global"),
        tags: Vec::new(),
        pattern: PatternSpec::parse(r#"[^\s"':;<>]{4,64}"#, &[] as &[&str], None)
            .expect("valid password L0 Pattern IR"),
        capabilities_required: Vec::new(),
        boundary: BoundaryRule::new(BoundarySpec::WordUnicode, BoundarySpec::None),
        normalizer: Normalizer::Raw,
        normalizer_version: NORMALIZER_VERSION_V1,
        validators: Vec::new(),
        recognizer: RecognizerSpec::KeyValueAssign {
            keys: vec![String::from("password")],
            operators: vec![String::from(":")],
            allow_quoted: true,
            max_gap_bytes: 16,
            also_cell_only: false,
        },
        scoring,
        mask_default: MaskConfig::redact('*'),
        external: None,
    }
}

#[test]
fn truncated_key_value_assign_uses_engine_program_without_balanced_cutoff() {
    let dir = tempdir().expect("tempdir");
    let file_path = dir.path().join("kv_truncated.json");

    // Glued `"XMyS3cr3t!"` violates WordUnicode; `"other"` has wrong key; `"password"` spans chunk split.
    let payload = concat!(
        r#"{"noise": "XMyS3cr3t!", "#,
        r#""other": "MyS3cr3t!", "#,
        r#""password": "MyS3cr3t!"}"#,
    );
    write_file_with_mode(&file_path, payload.as_bytes(), 0o600);

    // High threshold (0.999 > sigmoid(1.0) ≈ 0.731) ensures Balanced cutoff is bypassed.
    let pass_det = kv_password_detector(0.999);
    let mut catalog = InMemoryDetectorCatalog::new();
    catalog.insert(pass_det.clone());

    let key = LedgerMasterKey::from_bytes([0x61u8; 32]);
    let expected_hmac =
        key.compute_value_hmac(&pass_det.key, pass_det.normalizer_version, b"MyS3cr3t!");
    let expected_start = payload.rfind("MyS3cr3t!").expect("password value start") as u64;
    let expected_end = expected_start + "MyS3cr3t!".len() as u64;

    let reveal = OnDemandReveal::reveal_object(
        &ObjectRevealRequest {
            file_path: &file_path,
            source_uri: None,
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            locators: &[],
            detector_key: &pass_det.key,
            key_id: *key.key_id(),
            expected_value_hmac: expected_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        &RevealOptions {
            streaming_chunk_bytes: Some(24),
            ..RevealOptions::default()
        },
    );
    match reveal {
        ObjectRevealOutcome::Revealed {
            occurrences,
            used_streaming_pass,
        } => {
            assert!(used_streaming_pass);
            assert_eq!(occurrences.len(), 1);
            assert_eq!(occurrences[0].start, expected_start);
            assert_eq!(occurrences[0].end, expected_end);
            assert_eq!(occurrences[0].value.as_str(), "MyS3cr3t!");
            assert_eq!(occurrences[0].status, SpanVerifyStatus::Verified);
        }
        other => panic!("expected Revealed(1), got {other:?}"),
    }

    let mask_res = TransactionalMasker::mask_batch(
        &file_path,
        &[MaskItem::new(
            Locator::file_byte_range("file:///kv_truncated.json", expected_start, expected_end),
            &pass_det.key,
            *key.key_id(),
            expected_hmac,
        )],
        &catalog,
        &key,
        &MaskOptions {
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            streaming_chunk_bytes: Some(24),
            ..MaskOptions::default()
        },
    );
    assert!(matches!(
        mask_res,
        MaskOutcome::Masked {
            replaced_count: 1,
            used_streaming_pass: true,
            ..
        }
    ));
    assert_eq!(
        fs::read_to_string(&file_path).expect("read masked json"),
        concat!(
            r#"{"noise": "XMyS3cr3t!", "#,
            r#""other": "MyS3cr3t!", "#,
            r#""password": "*********"}"#,
        )
    );
}

fn secret_ci_user_signature() -> UserSignatureSpec {
    UserSignatureSpec {
        key: String::from("user.sig.secret_ci"),
        literal: String::from("СЕКРЕТ"),
        boundary_mode: UserSigBoundary::WholeWord,
        case_insensitive: true,
        mask_default: MaskConfig::redact('*'),
    }
}

#[test]
fn user_signature_spec_case_insensitive_direct() {
    let dir = tempdir().expect("tempdir");
    let direct_path = dir.path().join("sig_direct.txt");

    let sig_ci = secret_ci_user_signature();
    assert_eq!(sig_ci.normalizer(), Normalizer::UnicodeLowerCollapseWs);

    let mut catalog = InMemoryDetectorCatalog::new();
    catalog.insert_user_signature(sig_ci.clone());

    let key = LedgerMasterKey::from_bytes([0x71u8; 32]);
    let expected_hmac = key.compute_value_hmac(
        &sig_ci.key,
        NORMALIZER_VERSION_V1,
        sig_ci.normalizer().normalize(&sig_ci.literal).as_bytes(),
    );

    let direct_text = "prefix секрет middle Xсекрет end";
    write_file_with_mode(&direct_path, direct_text.as_bytes(), 0o600);

    let ok_start = direct_text.find("секрет").expect("ok start") as u64;
    let ok_end = ok_start + "секрет".len() as u64;
    let ok_loc = Locator::file_byte_range("file:///sig_direct.txt", ok_start, ok_end);

    assert_eq!(
        OnDemandReveal::reveal(
            &RevealRequest {
                file_path: &direct_path,
                source_uri: None,
                locator: &ok_loc,
                detector_key: &sig_ci.key,
                key_id: *key.key_id(),
                expected_value_hmac: expected_hmac,
                encoding: None,
            },
            &catalog,
            &key,
            None,
        ),
        RevealOutcome::Revealed {
            value: Zeroizing::new(String::from("секрет")),
            status: SpanVerifyStatus::Verified,
        }
    );

    let glued_start = direct_text.find("Xсекрет").expect("glued") as u64 + 1;
    let glued_end = glued_start + "секрет".len() as u64;
    let glued_loc = Locator::file_byte_range("file:///sig_direct.txt", glued_start, glued_end);
    assert_eq!(
        OnDemandReveal::reveal(
            &RevealRequest {
                file_path: &direct_path,
                source_uri: None,
                locator: &glued_loc,
                detector_key: &sig_ci.key,
                key_id: *key.key_id(),
                expected_value_hmac: expected_hmac,
                encoding: None,
            },
            &catalog,
            &key,
            None,
        ),
        RevealOutcome::Revealed {
            value: Zeroizing::new(String::from("секрет")),
            status: SpanVerifyStatus::BoundaryBroken,
        }
    );

    let direct_mask = TransactionalMasker::mask_single(
        &direct_path,
        &MaskItem::new(ok_loc, &sig_ci.key, *key.key_id(), expected_hmac),
        &catalog,
        &key,
        &MaskOptions::default(),
    );
    assert!(matches!(
        direct_mask,
        MaskOutcome::Masked {
            replaced_count: 1,
            used_streaming_pass: false,
            ..
        }
    ));
    assert_eq!(
        fs::read_to_string(&direct_path).expect("read masked direct"),
        "prefix ****** middle Xсекрет end"
    );
}

#[test]
fn user_signature_spec_case_insensitive_truncated_across_chunks() {
    let dir = tempdir().expect("tempdir");
    let trunc_path = dir.path().join("sig_truncated.txt");

    let sig_ci = secret_ci_user_signature();
    let mut catalog = InMemoryDetectorCatalog::new();
    catalog.insert_user_signature(sig_ci.clone());

    let key = LedgerMasterKey::from_bytes([0x71u8; 32]);
    let expected_hmac = key.compute_value_hmac(
        &sig_ci.key,
        NORMALIZER_VERSION_V1,
        sig_ci.normalizer().normalize(&sig_ci.literal).as_bytes(),
    );

    let trunc_text = "0123456789abc секрет mid Xсекрет 0123456789abcdef СЕКРЕТ tail";
    write_file_with_mode(&trunc_path, trunc_text.as_bytes(), 0o600);

    let s1 = trunc_text.find("секрет").expect("first секрет") as u64;
    let e1 = s1 + "секрет".len() as u64;
    let s2 = trunc_text.rfind("СЕКРЕТ").expect("second СЕКРЕТ") as u64;
    let e2 = s2 + "СЕКРЕТ".len() as u64;

    let trunc_reveal = OnDemandReveal::reveal_object(
        &ObjectRevealRequest {
            file_path: &trunc_path,
            source_uri: None,
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            locators: &[],
            detector_key: &sig_ci.key,
            key_id: *key.key_id(),
            expected_value_hmac: expected_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        &RevealOptions {
            streaming_chunk_bytes: Some(16),
            ..RevealOptions::default()
        },
    );
    match trunc_reveal {
        ObjectRevealOutcome::Revealed {
            occurrences,
            used_streaming_pass,
        } => {
            assert!(used_streaming_pass);
            assert_eq!(occurrences.len(), 2);
            assert_eq!(
                (
                    occurrences[0].start,
                    occurrences[0].end,
                    occurrences[0].value.as_str()
                ),
                (s1, e1, "секрет")
            );
            assert_eq!(
                (
                    occurrences[1].start,
                    occurrences[1].end,
                    occurrences[1].value.as_str()
                ),
                (s2, e2, "СЕКРЕТ")
            );
        }
        other => panic!("expected Revealed(2), got {other:?}"),
    }

    let trunc_mask = TransactionalMasker::mask_batch(
        &trunc_path,
        &[MaskItem::new(
            Locator::file_byte_range("file:///sig_truncated.txt", s1, e1),
            &sig_ci.key,
            *key.key_id(),
            expected_hmac,
        )],
        &catalog,
        &key,
        &MaskOptions {
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            streaming_chunk_bytes: Some(16),
            ..MaskOptions::default()
        },
    );
    assert!(matches!(
        trunc_mask,
        MaskOutcome::Masked {
            replaced_count: 2,
            used_streaming_pass: true,
            ..
        }
    ));
    assert_eq!(
        fs::read_to_string(&trunc_path).expect("read masked truncated"),
        "0123456789abc ****** mid Xсекрет 0123456789abcdef ****** tail"
    );
}

#[test]
fn user_signature_spec_case_sensitive_raw_rejects_lowercase() {
    let dir = tempdir().expect("tempdir");
    let file_path = dir.path().join("sig_cs.txt");

    let sig_cs = UserSignatureSpec {
        key: String::from("user.sig.secret_cs"),
        literal: String::from("СЕКРЕТ"),
        boundary_mode: UserSigBoundary::WholeWord,
        case_insensitive: false,
        mask_default: MaskConfig::redact('*'),
    };
    assert_eq!(sig_cs.normalizer(), Normalizer::Raw);

    let mut catalog = InMemoryDetectorCatalog::new();
    catalog.insert_user_signature(sig_cs.clone());

    let key = LedgerMasterKey::from_bytes([0x72u8; 32]);
    let raw_hmac = key.compute_value_hmac(
        &sig_cs.key,
        NORMALIZER_VERSION_V1,
        sig_cs.normalizer().normalize(&sig_cs.literal).as_bytes(),
    );

    let text = "lower: секрет; upper: СЕКРЕТ!";
    write_file_with_mode(&file_path, text.as_bytes(), 0o600);

    let lower_start = text.find("секрет").expect("lower") as u64;
    let lower_end = lower_start + "секрет".len() as u64;
    let lower_loc = Locator::file_byte_range("file:///sig_cs.txt", lower_start, lower_end);

    assert_eq!(
        OnDemandReveal::reveal(
            &RevealRequest {
                file_path: &file_path,
                source_uri: None,
                locator: &lower_loc,
                detector_key: &sig_cs.key,
                key_id: *key.key_id(),
                expected_value_hmac: raw_hmac,
                encoding: None,
            },
            &catalog,
            &key,
            None,
        ),
        RevealOutcome::Revealed {
            value: Zeroizing::new(String::from("секрет")),
            status: SpanVerifyStatus::NotAMatch,
        }
    );

    let upper_start = text.find("СЕКРЕТ").expect("upper") as u64;
    let upper_end = upper_start + "СЕКРЕТ".len() as u64;
    let trunc_reveal = OnDemandReveal::reveal_object(
        &ObjectRevealRequest {
            file_path: &file_path,
            source_uri: None,
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            locators: &[],
            detector_key: &sig_cs.key,
            key_id: *key.key_id(),
            expected_value_hmac: raw_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        &RevealOptions {
            streaming_chunk_bytes: Some(16),
            ..RevealOptions::default()
        },
    );
    match trunc_reveal {
        ObjectRevealOutcome::Revealed {
            occurrences,
            used_streaming_pass,
        } => {
            assert!(used_streaming_pass);
            assert_eq!(occurrences.len(), 1);
            assert_eq!(occurrences[0].start, upper_start);
            assert_eq!(occurrences[0].end, upper_end);
            assert_eq!(occurrences[0].value.as_str(), "СЕКРЕТ");
        }
        other => panic!("expected Revealed(1), got {other:?}"),
    }
}

#[test]
fn truncated_streaming_handles_non_utf8_bytes_at_chunk_boundaries() {
    let dir = tempdir().expect("tempdir");
    let file_path = dir.path().join("binary_mixed.bin");

    let mut payload = Vec::new();
    payload.extend_from_slice(b"head 4276 3800 1234 5679 ");
    payload.extend_from_slice(&[0xFF, 0xFE, 0x80, 0xC2]);
    payload.extend_from_slice(b" 4276-3800-1234-5679 ");
    payload.extend_from_slice(&[0xE2, 0x82]); // truncated UTF-8 sequence before ASCII
    payload.extend_from_slice(b" tail");
    write_file_with_mode(&file_path, &payload, 0o600);

    let key = LedgerMasterKey::from_bytes([0x73u8; 32]);
    let catalog = build_catalog();
    let card_det = card_detector();
    let card_hmac = key.compute_value_hmac(
        &card_det.key,
        card_det.normalizer_version,
        b"4276380012345679",
    );

    let reveal = OnDemandReveal::reveal_object(
        &ObjectRevealRequest {
            file_path: &file_path,
            source_uri: None,
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            locators: &[],
            detector_key: &card_det.key,
            key_id: *key.key_id(),
            expected_value_hmac: card_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        &RevealOptions {
            streaming_chunk_bytes: Some(16),
            ..RevealOptions::default()
        },
    );
    match reveal {
        ObjectRevealOutcome::Revealed {
            occurrences,
            used_streaming_pass,
        } => {
            assert!(used_streaming_pass);
            assert_eq!(occurrences.len(), 2);
            assert_eq!(occurrences[0].value.as_str(), "4276 3800 1234 5679");
            assert_eq!(occurrences[1].value.as_str(), "4276-3800-1234-5679");
        }
        other => panic!("expected Revealed(2), got {other:?}"),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn user_regex_spec_reveal_and_transactional_mask_without_pack() {
    use ads_pattern::LinearPattern;
    use ads_reveal::{DetectorCatalog, UserRegexSpec};

    let dir = tempdir().expect("tempdir");
    let file_path = dir.path().join("emp_regex.txt");
    let trunc_path = dir.path().join("emp_regex_trunc.txt");

    let spec = UserRegexSpec {
        key: String::from("user.emp_id"),
        pattern: LinearPattern::parse(r"(?i:EMP-\d{6})").expect("valid linear pattern"),
        boundary_mode: UserSigBoundary::WholeWord,
        normalizer: Normalizer::AsciiLower,
        mask_default: MaskConfig::keep_first(4, '#'),
    };
    let mut catalog = InMemoryDetectorCatalog::new();
    catalog.insert_user_regex(spec.clone());
    assert_eq!(catalog.get_user_regex("user.emp_id"), Some(&spec));
    assert!(catalog.get_user_regex("missing").is_none());

    let key = LedgerMasterKey::from_bytes([0x74u8; 32]);
    let hmac = key.compute_value_hmac(
        &spec.key,
        NORMALIZER_VERSION_V1,
        spec.normalizer.normalize("emp-123456").as_bytes(),
    );

    let text = "bad xemp-123456 ok emp-123456 tail";
    write_file_with_mode(&file_path, text.as_bytes(), 0o600);

    let good_start = text.find(" ok ").expect("ok") as u64 + 4;
    let good_end = good_start + "emp-123456".len() as u64;
    let good_loc = Locator::file_byte_range("file:///emp_regex.txt", good_start, good_end);

    assert_eq!(
        OnDemandReveal::reveal(
            &RevealRequest {
                file_path: &file_path,
                source_uri: None,
                locator: &good_loc,
                detector_key: &spec.key,
                key_id: *key.key_id(),
                expected_value_hmac: hmac,
                encoding: None,
            },
            &catalog,
            &key,
            None,
        ),
        RevealOutcome::Revealed {
            value: Zeroizing::new(String::from("emp-123456")),
            status: SpanVerifyStatus::Verified,
        }
    );

    let bad_start = text.find("xemp-123456").expect("bad") as u64 + 1;
    let bad_end = bad_start + "emp-123456".len() as u64;
    let bad_loc = Locator::file_byte_range("file:///emp_regex.txt", bad_start, bad_end);
    assert_eq!(
        OnDemandReveal::reveal(
            &RevealRequest {
                file_path: &file_path,
                source_uri: None,
                locator: &bad_loc,
                detector_key: &spec.key,
                key_id: *key.key_id(),
                expected_value_hmac: hmac,
                encoding: None,
            },
            &catalog,
            &key,
            None,
        ),
        RevealOutcome::Revealed {
            value: Zeroizing::new(String::from("emp-123456")),
            status: SpanVerifyStatus::BoundaryBroken,
        }
    );

    let trunc_text = "0123456789abcdef emp-123456 mid xemp-123456 0123456789abcdef EMP-123456 tail";
    write_file_with_mode(&trunc_path, trunc_text.as_bytes(), 0o600);
    let trunc_reveal = OnDemandReveal::reveal_object(
        &ObjectRevealRequest {
            file_path: &trunc_path,
            source_uri: None,
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            locators: &[],
            detector_key: &spec.key,
            key_id: *key.key_id(),
            expected_value_hmac: hmac,
            encoding: None,
        },
        &catalog,
        &key,
        &RevealOptions {
            streaming_chunk_bytes: Some(16),
            ..RevealOptions::default()
        },
    );
    match trunc_reveal {
        ObjectRevealOutcome::Revealed {
            occurrences,
            used_streaming_pass,
        } => {
            assert!(used_streaming_pass);
            assert_eq!(occurrences.len(), 2);
            assert_eq!(occurrences[0].value.as_str(), "emp-123456");
            assert_eq!(occurrences[1].value.as_str(), "EMP-123456");
        }
        other => panic!("expected Revealed(2), got {other:?}"),
    }

    // Direct TransactionalMasker uses spec.mask_default (KeepFirst(4, '#'))
    let item = MaskItem::new(good_loc, spec.key.clone(), *key.key_id(), hmac);
    let direct_mask = TransactionalMasker::mask_batch(
        &file_path,
        &[item],
        &catalog,
        &key,
        &MaskOptions::default(),
    );
    assert!(matches!(
        direct_mask,
        MaskOutcome::Masked {
            replaced_count: 1,
            used_streaming_pass: false,
            ..
        }
    ));
    assert_eq!(
        fs::read_to_string(&file_path).expect("read masked direct"),
        "bad xemp-123456 ok emp-###### tail"
    );

    // Truncated TransactionalMasker across chunks
    let trunc_item = MaskItem::new(
        Locator::file_byte_range("file:///emp_regex_trunc.txt", 0, 0),
        spec.key.clone(),
        *key.key_id(),
        hmac,
    );
    let trunc_mask = TransactionalMasker::mask_batch(
        &trunc_path,
        &[trunc_item],
        &catalog,
        &key,
        &MaskOptions {
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            streaming_chunk_bytes: Some(16),
            ..MaskOptions::default()
        },
    );
    assert!(matches!(
        trunc_mask,
        MaskOutcome::Masked {
            replaced_count: 2,
            used_streaming_pass: true,
            ..
        }
    ));
    assert_eq!(
        fs::read_to_string(&trunc_path).expect("read masked trunc"),
        "0123456789abcdef emp-###### mid xemp-123456 0123456789abcdef EMP-###### tail"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn reveal_postgres_uri_via_source_locator_provider_and_pcre2_rejection() {
    use ads_reveal::{
        CompositeSourceLocatorProvider, LocalFileSourceProvider, SourceLocatorProvider,
        SourceProviderError, SourceSlice,
    };

    struct MockPostgresProvider {
        name: String,
        uri: String,
        cell_text: String,
    }

    impl SourceLocatorProvider for MockPostgresProvider {
        fn provider_name(&self) -> &str {
            &self.name
        }

        fn supports(&self, uri: &str, locator: &Locator) -> bool {
            uri == self.uri
                && locator.segments.iter().any(|s| {
                    matches!(
                        s,
                        LocatorSegment::DbRecord { .. } | LocatorSegment::FileByteRange { .. }
                    )
                })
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
            Ok(SourceSlice::from_text(self.cell_text.clone()))
        }
    }

    let key = LedgerMasterKey::from_bytes([0x62u8; 32]);
    let det = card_detector();
    let pcre_det = pcre2_detector();

    let mut catalog = InMemoryDetectorCatalog::new();
    catalog.insert(det.clone());
    catalog.insert(pcre_det);

    let pg_uri = "postgres://db/app#public.users";
    let cell_text = "customer card 4276 3800 1234 5679 active";
    let start = cell_text.find("4276 3800 1234 5679").unwrap() as u64;
    let end = start + "4276 3800 1234 5679".len() as u64;

    let db_loc = Locator::new(
        pg_uri,
        vec![LocatorSegment::DbRecord {
            schema: Some(String::from("public")),
            table: String::from("users"),
            row_locator: String::from("id=7"),
            column: String::from("notes"),
            byte_range: Some((start, end)),
        }],
    );

    let expected_hmac = key.compute_value_hmac(
        &det.key,
        det.normalizer_version,
        det.normalizer.normalize("4276 3800 1234 5679").as_bytes(),
    );

    let provider = MockPostgresProvider {
        name: String::from("mock-postgres"),
        uri: String::from(pg_uri),
        cell_text: String::from(cell_text),
    };
    let mut composite = CompositeSourceLocatorProvider::new();
    composite.register(std::sync::Arc::new(LocalFileSourceProvider));
    composite.register(std::sync::Arc::new(provider));

    // 1. With SourceLocatorProvider -> Revealed successfully without opening a local file
    let obj_ok = OnDemandReveal::reveal_object(
        &ObjectRevealRequest {
            file_path: Path::new("/nonexistent/should_not_be_opened"),
            source_uri: Some(pg_uri),
            object_flags: ObjectFlags::default(),
            locators: std::slice::from_ref(&db_loc),
            detector_key: &det.key,
            key_id: *key.key_id(),
            expected_value_hmac: expected_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        &RevealOptions {
            source_provider: Some(&composite),
            ..RevealOptions::default()
        },
    );
    match obj_ok {
        ObjectRevealOutcome::Revealed {
            occurrences,
            used_streaming_pass,
        } => {
            assert!(!used_streaming_pass);
            assert_eq!(occurrences.len(), 1);
            assert_eq!(occurrences[0].value.as_str(), "4276 3800 1234 5679");
            assert_eq!(occurrences[0].status, SpanVerifyStatus::Verified);
        }
        other => panic!("expected Revealed for postgres:// via provider, got {other:?}"),
    }

    // 2. Single-locator reveal_with_options works too
    let single_ok = OnDemandReveal::reveal_with_options(
        &RevealRequest {
            file_path: Path::new(""),
            source_uri: Some(pg_uri),
            locator: &db_loc,
            detector_key: &det.key,
            key_id: *key.key_id(),
            expected_value_hmac: expected_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        &RevealOptions {
            source_provider: Some(&composite),
            ..RevealOptions::default()
        },
    );
    assert_eq!(
        single_ok,
        RevealOutcome::Revealed {
            value: Zeroizing::new(String::from("4276 3800 1234 5679")),
            status: SpanVerifyStatus::Verified,
        }
    );

    // 3. Without provider -> UnsupportedLocator (no IoError / InvalidFileUri)
    let obj_no_provider = OnDemandReveal::reveal_object(
        &ObjectRevealRequest {
            file_path: Path::new(""),
            source_uri: Some(pg_uri),
            object_flags: ObjectFlags::default(),
            locators: std::slice::from_ref(&db_loc),
            detector_key: &det.key,
            key_id: *key.key_id(),
            expected_value_hmac: expected_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        &RevealOptions::default(),
    );
    assert_eq!(obj_no_provider, ObjectRevealOutcome::UnsupportedLocator);

    // 4. pcre2 detector still returns UnsupportedDetector even with a valid provider
    let pcre_res = OnDemandReveal::reveal_object(
        &ObjectRevealRequest {
            file_path: Path::new(""),
            source_uri: Some(pg_uri),
            object_flags: ObjectFlags::default(),
            locators: std::slice::from_ref(&db_loc),
            detector_key: "custom.pcre2.secret",
            key_id: *key.key_id(),
            expected_value_hmac: expected_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        &RevealOptions {
            source_provider: Some(&composite),
            ..RevealOptions::default()
        },
    );
    assert_eq!(pcre_res, ObjectRevealOutcome::UnsupportedDetector);
}

#[test]
#[allow(clippy::too_many_lines)]
fn source_provider_file_uri_routing_windowed_bom_composite_fallback_and_uri_validation() {
    use ads_reveal::{
        CompositeSourceLocatorProvider, LocalFileSourceProvider, SourceLocatorProvider,
        SourceProviderError, SourceSlice, is_non_file_uri,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingFileProvider {
        uri: String,
        text: String,
        calls: AtomicUsize,
    }
    impl SourceLocatorProvider for CountingFileProvider {
        #[allow(clippy::unnecessary_literal_bound)]
        fn provider_name(&self) -> &str {
            "counting-file-mock"
        }
        fn supports(&self, uri: &str, locator: &Locator) -> bool {
            uri == self.uri && ads_reveal::extract_flat_file_range(locator).is_some()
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
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(SourceSlice::from_text(self.text.clone()))
        }
    }

    struct AlwaysUnsupportedProvider;
    impl SourceLocatorProvider for AlwaysUnsupportedProvider {
        #[allow(clippy::unnecessary_literal_bound)]
        fn provider_name(&self) -> &str {
            "always-unsupported"
        }
        fn supports(&self, _uri: &str, _locator: &Locator) -> bool {
            false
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
            _offset: u64,
            _len: usize,
        ) -> Result<Option<Vec<u8>>, SourceProviderError> {
            Err(SourceProviderError::UnsupportedLocator)
        }
        fn content_len(&self, _uri: &str) -> Result<Option<u64>, SourceProviderError> {
            Err(SourceProviderError::UnsupportedLocator)
        }
    }

    struct WindowedFakeBomProvider;
    impl SourceLocatorProvider for WindowedFakeBomProvider {
        #[allow(clippy::unnecessary_literal_bound)]
        fn provider_name(&self) -> &str {
            "windowed-fake-bom"
        }
        fn supports(&self, uri: &str, _locator: &Locator) -> bool {
            uri == "s3://bucket/mid_window.bin"
        }
        fn read_locator_slice(
            &self,
            _uri: &str,
            _locator: &Locator,
            _context_bytes: usize,
        ) -> Result<SourceSlice, SourceProviderError> {
            let mut bytes = vec![0xFF, 0xFE, b' '];
            bytes.extend_from_slice(b"4276 3800 1234 5679 end");
            Ok(SourceSlice::from_bytes(bytes).with_base_offset(100))
        }
        fn read_at(
            &self,
            _uri: &str,
            offset: u64,
            _len: usize,
        ) -> Result<Option<Vec<u8>>, SourceProviderError> {
            if offset == 0 {
                Ok(Some(b"abc".to_vec()))
            } else {
                Ok(None)
            }
        }
    }

    // F6: malformed schemes like "://bad" must not be classified as valid non-file URIs
    assert!(!is_non_file_uri("://bad"));
    assert!(!is_non_file_uri("1abc://bad"));
    assert!(!is_non_file_uri("file:///tmp/a.txt"));
    assert!(is_non_file_uri("postgres://db/app#users"));
    assert!(is_non_file_uri("s3://bucket/key.txt"));

    let dir = tempdir().expect("tempdir");
    let key = LedgerMasterKey::from_bytes([0x63u8; 32]);
    let det = card_detector();
    let mut catalog = InMemoryDetectorCatalog::new();
    catalog.insert(det.clone());
    let expected_hmac = key.compute_value_hmac(
        &det.key,
        det.normalizer_version,
        det.normalizer.normalize("4276 3800 1234 5679").as_bytes(),
    );

    // F1: Custom provider supporting file:// must intercept reveal_with_options & reveal_object
    let mem_file_uri = "file:///virtual/not_on_disk.txt";
    let mem_text = "prefix 4276 3800 1234 5679 suffix";
    let mem_start = mem_text.find("4276 3800 1234 5679").unwrap() as u64;
    let mem_end = mem_start + "4276 3800 1234 5679".len() as u64;
    let mem_loc = Locator::file_byte_range(mem_file_uri, mem_start, mem_end);
    let counting_prov = CountingFileProvider {
        uri: String::from(mem_file_uri),
        text: String::from(mem_text),
        calls: AtomicUsize::new(0),
    };

    let single_file_prov = OnDemandReveal::reveal_with_options(
        &RevealRequest {
            file_path: Path::new(""),
            source_uri: Some(mem_file_uri),
            locator: &mem_loc,
            detector_key: &det.key,
            key_id: *key.key_id(),
            expected_value_hmac: expected_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        &RevealOptions {
            source_provider: Some(&counting_prov),
            ..RevealOptions::default()
        },
    );
    assert_eq!(
        single_file_prov,
        RevealOutcome::Revealed {
            value: Zeroizing::new(String::from("4276 3800 1234 5679")),
            status: SpanVerifyStatus::Verified,
        }
    );
    assert_eq!(counting_prov.calls.load(Ordering::SeqCst), 1);

    // F1 part 2: reveal_object (direct + LOCATORS_TRUNCATED) with empty file_path + source_uri: Some("file:///...")
    let real_path = dir.path().join("real_utf8.txt");
    write_file_with_mode(&real_path, mem_text.as_bytes(), 0o600);
    let real_uri = path_to_file_uri(&real_path);
    let real_loc = Locator::file_byte_range(&real_uri, mem_start, mem_end);

    let obj_fallback_direct = OnDemandReveal::reveal_object(
        &ObjectRevealRequest {
            file_path: Path::new(""),
            source_uri: Some(&real_uri),
            object_flags: ObjectFlags::default(),
            locators: std::slice::from_ref(&real_loc),
            detector_key: &det.key,
            key_id: *key.key_id(),
            expected_value_hmac: expected_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        &RevealOptions::default(),
    );
    assert!(matches!(
        obj_fallback_direct,
        ObjectRevealOutcome::Revealed {
            used_streaming_pass: false,
            ref occurrences,
        } if occurrences.len() == 1 && occurrences[0].value.as_str() == "4276 3800 1234 5679"
    ));

    let obj_fallback_trunc = OnDemandReveal::reveal_object(
        &ObjectRevealRequest {
            file_path: Path::new(""),
            source_uri: Some(&real_uri),
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            locators: &[],
            detector_key: &det.key,
            key_id: *key.key_id(),
            expected_value_hmac: expected_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        &RevealOptions::default(),
    );
    assert!(matches!(
        obj_fallback_trunc,
        ObjectRevealOutcome::Revealed {
            used_streaming_pass: true,
            ref occurrences,
        } if occurrences.len() == 1 && occurrences[0].value.as_str() == "4276 3800 1234 5679"
    ));

    // F3: CompositeSourceLocatorProvider must continue when first provider returns Err(UnsupportedLocator)
    let composite = CompositeSourceLocatorProvider::new()
        .with_provider(std::sync::Arc::new(AlwaysUnsupportedProvider))
        .with_provider(std::sync::Arc::new(LocalFileSourceProvider));

    let comp_trunc = OnDemandReveal::reveal_object(
        &ObjectRevealRequest {
            file_path: Path::new(""),
            source_uri: Some(&real_uri),
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            locators: &[],
            detector_key: &det.key,
            key_id: *key.key_id(),
            expected_value_hmac: expected_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        &RevealOptions {
            source_provider: Some(&composite),
            ..RevealOptions::default()
        },
    );
    assert!(matches!(
        comp_trunc,
        ObjectRevealOutcome::Revealed {
            used_streaming_pass: true,
            ref occurrences,
        } if occurrences.len() == 1 && occurrences[0].value.as_str() == "4276 3800 1234 5679"
    ));

    // F2: Windowed slice (base_offset > 0) must check BOM at offset 0 via read_at, not at base_offset
    let utf16_text = "0123456789abcdef card 4276 3800 1234 5679 end";
    let mut utf16_bytes = vec![0xFF, 0xFE]; // UTF-16LE BOM
    for unit in utf16_text.encode_utf16() {
        utf16_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let u16_path = dir.path().join("windowed_utf16le.txt");
    write_file_with_mode(&u16_path, &utf16_bytes, 0o600);
    let u16_uri = path_to_file_uri(&u16_path);
    let char_start = utf16_text[..utf16_text.find("4276 3800 1234 5679").unwrap()]
        .chars()
        .count() as u64;
    let u16_start = 2 + char_start * 2;
    let u16_end = u16_start + 19 * 2;
    let u16_loc = Locator::file_byte_range(&u16_uri, u16_start, u16_end);

    let u16_revealed = OnDemandReveal::reveal_with_options(
        &RevealRequest {
            file_path: Path::new(""),
            source_uri: Some(&u16_uri),
            locator: &u16_loc,
            detector_key: &det.key,
            key_id: *key.key_id(),
            expected_value_hmac: expected_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        &RevealOptions {
            source_provider: Some(&LocalFileSourceProvider),
            ..RevealOptions::default()
        },
    );
    assert_eq!(
        u16_revealed,
        RevealOutcome::Revealed {
            value: Zeroizing::new(String::from("4276 3800 1234 5679")),
            status: SpanVerifyStatus::Verified,
        }
    );

    // F2 converse: UTF-8 window at base_offset > 0 starting with 0xFF 0xFE must NOT be misdetected as UTF-16LE BOM
    let fake_bom_uri = "s3://bucket/mid_window.bin";
    let fake_bom_loc = Locator::file_byte_range(fake_bom_uri, 103, 122);
    let fake_bom_res = OnDemandReveal::reveal_with_options(
        &RevealRequest {
            file_path: Path::new(""),
            source_uri: Some(fake_bom_uri),
            locator: &fake_bom_loc,
            detector_key: &det.key,
            key_id: *key.key_id(),
            expected_value_hmac: expected_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        &RevealOptions {
            source_provider: Some(&WindowedFakeBomProvider),
            ..RevealOptions::default()
        },
    );
    assert_eq!(
        fake_bom_res,
        RevealOutcome::Revealed {
            value: Zeroizing::new(String::from("4276 3800 1234 5679")),
            status: SpanVerifyStatus::Verified,
        }
    );

    // F5: LocalFileSourceProvider bounds check prevents huge allocation on inverted/oversized locators
    let inverted_loc = Locator::file_byte_range(&real_uri, 20, 5);
    let inverted_slice = LocalFileSourceProvider
        .read_locator_slice(&real_uri, &inverted_loc, usize::MAX)
        .expect("inverted slice returns cleanly");
    assert!(inverted_slice.bytes.is_empty());

    let bounded_slice = LocalFileSourceProvider
        .read_locator_slice(&real_uri, &real_loc, usize::MAX)
        .expect("bounded slice");
    assert!(!bounded_slice.bytes.is_empty());
}

#[test]
#[allow(clippy::too_many_lines)]
fn reveal_object_truncated_propagates_io_error_skips_io_on_pcre2_and_calls_content_len_once() {
    use ads_reveal::{SourceLocatorProvider, SourceProviderError, SourceSlice};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingStreamProvider {
        expected_uri: String,
        body: Vec<u8>,
        content_len_calls: AtomicUsize,
        fail_io: bool,
    }

    impl SourceLocatorProvider for CountingStreamProvider {
        #[allow(clippy::unnecessary_literal_bound)]
        fn provider_name(&self) -> &str {
            "counting-stream-provider"
        }

        fn supports(&self, uri: &str, locator: &Locator) -> bool {
            uri == self.expected_uri && ads_reveal::extract_flat_file_range(locator).is_some()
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
            if uri != self.expected_uri {
                return Ok(None);
            }
            if self.fail_io {
                return Err(SourceProviderError::Io(String::from("s3 503")));
            }
            let start = usize::try_from(offset).unwrap_or(self.body.len());
            if start >= self.body.len() {
                return Ok(Some(Vec::new()));
            }
            let end = start.saturating_add(len).min(self.body.len());
            Ok(Some(self.body[start..end].to_vec()))
        }

        fn content_len(&self, uri: &str) -> Result<Option<u64>, SourceProviderError> {
            self.content_len_calls.fetch_add(1, Ordering::SeqCst);
            if uri != self.expected_uri {
                return Ok(None);
            }
            if self.fail_io {
                return Err(SourceProviderError::Io(String::from("s3 503")));
            }
            Ok(Some(self.body.len() as u64))
        }
    }

    let key = LedgerMasterKey::from_bytes([0x64u8; 32]);
    let det = card_detector();
    let pcre_det = pcre2_detector();
    let mut catalog = InMemoryDetectorCatalog::new();
    catalog.insert(det.clone());
    catalog.insert(pcre_det);
    let expected_hmac = key.compute_value_hmac(
        &det.key,
        det.normalizer_version,
        det.normalizer.normalize("4276 3800 1234 5679").as_bytes(),
    );

    let s3_uri = "s3://bucket/cards.txt";
    let body = b"prefix 4276 3800 1234 5679 suffix".to_vec();

    // (a) LOCATORS_TRUNCATED + empty locators + content_len -> Err(Io) must return IoError, not UnsupportedLocator
    let failing_provider = CountingStreamProvider {
        expected_uri: String::from(s3_uri),
        body: body.clone(),
        content_len_calls: AtomicUsize::new(0),
        fail_io: true,
    };
    let io_res = OnDemandReveal::reveal_object(
        &ObjectRevealRequest {
            file_path: Path::new(""),
            source_uri: Some(s3_uri),
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            locators: &[],
            detector_key: &det.key,
            key_id: *key.key_id(),
            expected_value_hmac: expected_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        &RevealOptions {
            source_provider: Some(&failing_provider),
            ..RevealOptions::default()
        },
    );
    assert_eq!(io_res, ObjectRevealOutcome::IoError(String::from("s3 503")));
    assert_eq!(failing_provider.content_len_calls.load(Ordering::SeqCst), 1);

    // (b) pcre2 detector in same scenario -> UnsupportedDetector with 0 content_len calls
    let pcre_res = OnDemandReveal::reveal_object(
        &ObjectRevealRequest {
            file_path: Path::new(""),
            source_uri: Some(s3_uri),
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            locators: &[],
            detector_key: "custom.pcre2.secret",
            key_id: *key.key_id(),
            expected_value_hmac: expected_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        &RevealOptions {
            source_provider: Some(&failing_provider),
            ..RevealOptions::default()
        },
    );
    assert_eq!(pcre_res, ObjectRevealOutcome::UnsupportedDetector);
    assert_eq!(
        failing_provider.content_len_calls.load(Ordering::SeqCst),
        1,
        "pcre2 must return UnsupportedDetector before calling content_len"
    );

    // (c1) Happy path non-file:// URI calls content_len exactly once
    let ok_s3 = CountingStreamProvider {
        expected_uri: String::from(s3_uri),
        body: body.clone(),
        content_len_calls: AtomicUsize::new(0),
        fail_io: false,
    };
    let ok_s3_res = OnDemandReveal::reveal_object(
        &ObjectRevealRequest {
            file_path: Path::new(""),
            source_uri: Some(s3_uri),
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            locators: &[],
            detector_key: &det.key,
            key_id: *key.key_id(),
            expected_value_hmac: expected_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        &RevealOptions {
            source_provider: Some(&ok_s3),
            ..RevealOptions::default()
        },
    );
    assert!(matches!(
        ok_s3_res,
        ObjectRevealOutcome::Revealed {
            used_streaming_pass: true,
            ref occurrences,
        } if occurrences.len() == 1 && occurrences[0].value.as_str() == "4276 3800 1234 5679"
    ));
    assert_eq!(
        ok_s3.content_len_calls.load(Ordering::SeqCst),
        1,
        "non-file:// LOCATORS_TRUNCATED must call content_len exactly once"
    );

    // (c2) Happy path file:// URI with supporting source_provider calls content_len exactly once
    let file_uri = "file:///virtual/cards.txt";
    let ok_file = CountingStreamProvider {
        expected_uri: String::from(file_uri),
        body,
        content_len_calls: AtomicUsize::new(0),
        fail_io: false,
    };
    let ok_file_res = OnDemandReveal::reveal_object(
        &ObjectRevealRequest {
            file_path: Path::new(""),
            source_uri: Some(file_uri),
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            locators: &[],
            detector_key: &det.key,
            key_id: *key.key_id(),
            expected_value_hmac: expected_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        &RevealOptions {
            source_provider: Some(&ok_file),
            ..RevealOptions::default()
        },
    );
    assert!(matches!(
        ok_file_res,
        ObjectRevealOutcome::Revealed {
            used_streaming_pass: true,
            ref occurrences,
        } if occurrences.len() == 1 && occurrences[0].value.as_str() == "4276 3800 1234 5679"
    ));
    assert_eq!(
        ok_file.content_len_calls.load(Ordering::SeqCst),
        1,
        "file:// LOCATORS_TRUNCATED must call content_len exactly once"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn reveal_object_truncated_rejects_slice_only_db_record_provider_and_falls_back_for_file_uri() {
    use ads_reveal::{SourceLocatorProvider, SourceProviderError, SourceSlice};

    struct SliceOnlyDbProvider {
        uri: String,
        text: String,
    }

    impl SourceLocatorProvider for SliceOnlyDbProvider {
        #[allow(clippy::unnecessary_literal_bound)]
        fn provider_name(&self) -> &str {
            "slice-only-db-record"
        }

        fn supports(&self, uri: &str, locator: &Locator) -> bool {
            uri == self.uri
                && locator
                    .segments
                    .iter()
                    .any(|s| matches!(s, LocatorSegment::DbRecord { .. }))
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
            Ok(SourceSlice::from_text(self.text.clone()))
        }
    }

    struct LenWithoutReadAtProvider {
        uri: String,
        len: u64,
    }

    impl SourceLocatorProvider for LenWithoutReadAtProvider {
        #[allow(clippy::unnecessary_literal_bound)]
        fn provider_name(&self) -> &str {
            "len-without-read-at"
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

        fn content_len(&self, uri: &str) -> Result<Option<u64>, SourceProviderError> {
            if uri == self.uri {
                Ok(Some(self.len))
            } else {
                Ok(None)
            }
        }
    }

    struct SliceOnlyFileSupportProvider {
        uri: String,
    }

    impl SourceLocatorProvider for SliceOnlyFileSupportProvider {
        #[allow(clippy::unnecessary_literal_bound)]
        fn provider_name(&self) -> &str {
            "slice-only-file-support"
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
    }

    let key = LedgerMasterKey::from_bytes([0x65u8; 32]);
    let det = card_detector();
    let mut catalog = InMemoryDetectorCatalog::new();
    catalog.insert(det.clone());
    let expected_hmac = key.compute_value_hmac(
        &det.key,
        det.normalizer_version,
        det.normalizer.normalize("4276 3800 1234 5679").as_bytes(),
    );

    let pg_uri = "postgres://db/app#public.users";
    let cell_text = "customer card 4276 3800 1234 5679 active";
    let start = cell_text.find("4276 3800 1234 5679").unwrap() as u64;
    let end = start + "4276 3800 1234 5679".len() as u64;
    let db_loc = Locator::new(
        pg_uri,
        vec![LocatorSegment::DbRecord {
            schema: Some(String::from("public")),
            table: String::from("users"),
            row_locator: String::from("id=7"),
            column: String::from("notes"),
            byte_range: Some((start, end)),
        }],
    );

    let db_provider = SliceOnlyDbProvider {
        uri: String::from(pg_uri),
        text: String::from(cell_text),
    };
    let db_trunc = OnDemandReveal::reveal_object(
        &ObjectRevealRequest {
            file_path: Path::new(""),
            source_uri: Some(pg_uri),
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            locators: std::slice::from_ref(&db_loc),
            detector_key: &det.key,
            key_id: *key.key_id(),
            expected_value_hmac: expected_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        &RevealOptions {
            source_provider: Some(&db_provider),
            ..RevealOptions::default()
        },
    );
    assert_eq!(
        db_trunc,
        ObjectRevealOutcome::UnsupportedLocator,
        "LOCATORS_TRUNCATED must not silently scan only the first DbRecord slice"
    );

    // Provider returning content_len=Some(_) but read_at=None must also return UnsupportedLocator
    let partial_uri = "s3://bucket/partial.txt";
    let partial_provider = LenWithoutReadAtProvider {
        uri: String::from(partial_uri),
        len: 64,
    };
    let partial_res = OnDemandReveal::reveal_object(
        &ObjectRevealRequest {
            file_path: Path::new(""),
            source_uri: Some(partial_uri),
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            locators: &[],
            detector_key: &det.key,
            key_id: *key.key_id(),
            expected_value_hmac: expected_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        &RevealOptions {
            source_provider: Some(&partial_provider),
            ..RevealOptions::default()
        },
    );
    assert_eq!(partial_res, ObjectRevealOutcome::UnsupportedLocator);

    // file:// URI with empty locators + LOCATORS_TRUNCATED falls back to local reveal_streaming
    // even when provider.supports(uri, empty_loc) is true and content_len returns Ok(None).
    let dir = tempdir().expect("tempdir");
    let local_path = dir.path().join("fallback_stream.txt");
    write_file_with_mode(&local_path, cell_text.as_bytes(), 0o600);
    let local_uri = path_to_file_uri(&local_path);
    let file_slice_provider = SliceOnlyFileSupportProvider {
        uri: local_uri.clone(),
    };
    let file_fallback = OnDemandReveal::reveal_object(
        &ObjectRevealRequest {
            file_path: Path::new(""),
            source_uri: Some(&local_uri),
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            locators: &[],
            detector_key: &det.key,
            key_id: *key.key_id(),
            expected_value_hmac: expected_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        &RevealOptions {
            source_provider: Some(&file_slice_provider),
            ..RevealOptions::default()
        },
    );
    assert!(matches!(
        file_fallback,
        ObjectRevealOutcome::Revealed {
            used_streaming_pass: true,
            ref occurrences,
        } if occurrences.len() == 1 && occurrences[0].value.as_str() == "4276 3800 1234 5679"
    ));
}

#[test]
#[allow(clippy::too_many_lines)]
fn utf16_slice_with_odd_base_offset_verifies_boundary_and_decodes_context_cleanly() {
    use ads_reveal::{
        FlatFileLocatorResolver, LocatorResolver, ResolveLocatorRequest, ResolveOutcome,
        SourceLocatorProvider, SourceProviderError, SourceSlice,
    };

    struct OddOffsetUtf16Provider {
        uri: String,
        full_bytes: Vec<u8>,
        base_offset: u64,
        slice_end: usize,
    }

    impl SourceLocatorProvider for OddOffsetUtf16Provider {
        #[allow(clippy::unnecessary_literal_bound)]
        fn provider_name(&self) -> &str {
            "odd-offset-utf16"
        }

        fn supports(&self, uri: &str, locator: &Locator) -> bool {
            uri == self.uri && ads_reveal::extract_flat_file_range(locator).is_some()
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
            let start = usize::try_from(self.base_offset).unwrap();
            let end = self.slice_end.min(self.full_bytes.len());
            Ok(
                SourceSlice::from_bytes(self.full_bytes[start..end].to_vec())
                    .with_base_offset(self.base_offset)
                    .with_total_len(self.full_bytes.len() as u64),
            )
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
            let start = usize::try_from(offset).unwrap_or(self.full_bytes.len());
            if start >= self.full_bytes.len() {
                return Ok(Some(Vec::new()));
            }
            let end = start.saturating_add(len).min(self.full_bytes.len());
            Ok(Some(self.full_bytes[start..end].to_vec()))
        }
    }

    let key = LedgerMasterKey::from_bytes([0x66u8; 32]);
    let det = card_detector();
    let mut catalog = InMemoryDetectorCatalog::new();
    catalog.insert(det.clone());
    let expected_hmac = key.compute_value_hmac(
        &det.key,
        det.normalizer_version,
        det.normalizer.normalize("4276 3800 1234 5679").as_bytes(),
    );

    // Case 1: Boundary verification on UTF-16LE slice with odd base_offset = 3 (after BOM + 1 byte).
    // Preceding char is '1' (`0x31 0x00` at bytes 4..6), which MUST trigger BoundaryBroken for BoundarySpec::Digit.
    // Without even alignment in verify_slice_span_window, `[0x00, 0x31, 0x00]` decodes to "\u{3100}\u{FFFD}"
    // and falsely reports Verified!
    let broken_text = " 14276 3800 1234 5679 end";
    let mut broken_bytes = vec![0xFF, 0xFE];
    for unit in broken_text.encode_utf16() {
        broken_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let broken_uri = "s3://bucket/odd_broken_utf16le.txt";
    let broken_char_start = broken_text[..broken_text.find("4276 3800 1234 5679").unwrap()]
        .chars()
        .count() as u64;
    let broken_start = 2 + broken_char_start * 2; // 6
    let broken_end = broken_start + 19 * 2;
    let broken_loc = Locator::file_byte_range(broken_uri, broken_start, broken_end);
    let broken_provider = OddOffsetUtf16Provider {
        uri: String::from(broken_uri),
        full_bytes: broken_bytes.clone(),
        base_offset: 3, // odd! prefix_bytes = bytes[3..6] = [0x00, 0x31, 0x00]
        slice_end: broken_bytes.len(),
    };

    let broken_reveal = OnDemandReveal::reveal_with_options(
        &RevealRequest {
            file_path: Path::new(""),
            source_uri: Some(broken_uri),
            locator: &broken_loc,
            detector_key: &det.key,
            key_id: *key.key_id(),
            expected_value_hmac: expected_hmac,
            encoding: None,
        },
        &catalog,
        &key,
        &RevealOptions {
            source_provider: Some(&broken_provider),
            ..RevealOptions::default()
        },
    );
    assert_eq!(
        broken_reveal,
        RevealOutcome::Revealed {
            value: Zeroizing::new(String::from("4276 3800 1234 5679")),
            status: SpanVerifyStatus::BoundaryBroken,
        }
    );

    // Case 2: Context window decoding on UTF-16LE slice with odd base_offset = 5.
    let ok_text = "alpha bravo card 4276 3800 1234 5679 charlie";
    let mut ok_bytes = vec![0xFF, 0xFE];
    for unit in ok_text.encode_utf16() {
        ok_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let ok_uri = "s3://bucket/odd_context_utf16le.txt";
    let ok_char_start = ok_text[..ok_text.find("4276 3800 1234 5679").unwrap()]
        .chars()
        .count() as u64;
    let ok_start = 2 + ok_char_start * 2;
    let ok_end = ok_start + 19 * 2;
    let ok_loc = Locator::file_byte_range(ok_uri, ok_start, ok_end);
    let ok_provider = OddOffsetUtf16Provider {
        uri: String::from(ok_uri),
        full_bytes: ok_bytes.clone(),
        base_offset: 5, // odd!
        slice_end: ok_bytes.len() - 3,
    };

    let mut resolve_req = ResolveLocatorRequest::new(
        Path::new(""),
        &ok_loc,
        &det.key,
        *key.key_id(),
        expected_hmac,
    );
    resolve_req.source_uri = Some(ok_uri);
    resolve_req.source_provider = Some(std::sync::Arc::new(ok_provider));
    match FlatFileLocatorResolver.resolve(&resolve_req, &catalog, &key) {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(span.matched_value.as_str(), "4276 3800 1234 5679");
            assert_eq!(
                &span.context_window[span.match_range_in_window.clone()],
                "4276 3800 1234 5679"
            );
            assert!(
                !span.context_window.contains('\u{FFFD}'),
                "odd base_offset UTF-16 context must not contain U+FFFD: {:?}",
                span.context_window.as_str()
            );
            assert!(
                span.context_window
                    .contains("bravo card 4276 3800 1234 5679"),
                "expected clean decoded UTF-16 prefix in context_window, got: {:?}",
                span.context_window.as_str()
            );
        }
        other => panic!("expected Resolved for odd base_offset UTF-16 slice, got {other:?}"),
    }
}
