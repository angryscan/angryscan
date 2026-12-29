#![allow(clippy::too_many_lines, clippy::items_after_statements)]

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ads_app::{
    AntiBombLimits, AppError, ConnectionConfig, ConnectorFactory, ConnectorListPage,
    ConnectorListRequest, ConnectorScopeOverride, CustomRuleGroupConfig, ExtractorRegistry,
    ExtractorTier, FsDiscoveryConfig, InMemoryKeystoreBackend, JobConfig, ObjectFilter,
    ObjectPageRequest, ObjectStatus, ReadPlan, ResumeScanOptions, ScanLifecycleState,
    ScanLoadProfile, ScanMeta, ScanProfileConfig, ScanSource, ScanSpecSource, Severity,
    StartScanOptions, TrustConfig, UserDictionaryConfig, UserRegexConfig, UserSignatureConfig,
    Workspace, WorkspaceOpenOptions, WorkspaceStore, prepare_scan_from_job, resume_scan,
    start_scan,
};
use ads_config::{CONFIG_SCHEMA_VERSION, ReadPlanSetting, UserSigBoundarySetting};
use ads_extract::{
    AttemptEmitter, ExtractContext, ExtractError, ExtractEvent, ExtractInput, ExtractOutcome,
    ExtractorCapabilities, FormatExtractor, ProbeInfo, ProbeMatch,
};
use ads_flow::{DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent, OpenedObject};
use ads_mask::MaskConfig;
use ads_pack::{ADSPACK_MAGIC, compute_pack_key_id};
use ads_plugin::ADS_CONNECTOR_CAP_BYTE_READ;
use ads_plugin_runtime::{
    ConnectorCapabilities, ConnectorDiscoverContext, ConnectorObjectMeta, ConnectorOpError,
    ConnectorOpenOptions, ConnectorRecordBatch, ConnectorRuntimeBackend, ConnectorRuntimeHandle,
    ConnectorWriteRequest, ConnectorWriteResult, PluginConnectorAdapter,
};
use ads_types::SourceFingerprint;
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
            "strategy" => "PreserveFormat",
            "keep_first" => 2,
            "keep_last" => 2,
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

fn setup_workspace_with_packs(
    dir: &Path,
    sk: &SigningKey,
    packs: &[(&str, &str, Vec<ciborium::Value>)],
) -> WorkspaceStore {
    let store = WorkspaceStore::portable(dir);
    store.init_dirs().expect("init dirs");
    store
        .save_trust(&TrustConfig {
            schema_version: CONFIG_SCHEMA_VERSION,
            use_builtin_keys: false,
            trusted_pubkeys: vec![hex::encode(sk.verifying_key().as_bytes())],
        })
        .expect("save trust");
    for (file_name, pack_id, detectors) in packs {
        let bytes = build_signed_pack(sk, pack_id, detectors);
        fs::write(store.paths().packs_dir().join(file_name), bytes).expect("write pack");
    }
    store
}

fn open_ws(dir: &Path) -> Workspace {
    let mut opts = WorkspaceOpenOptions::portable(dir);
    opts.init_dirs = true;
    opts.keystore_backend = Some(Box::new(InMemoryKeystoreBackend::new()));
    Workspace::open(opts).expect("open workspace")
}

/// Deterministic barrier extractor that pauses the worker after reading the 1st `.txt` file
/// until the test calls `session.pause()` and releases the channel.
struct BarrierTextExtractor {
    seen: AtomicUsize,
    first_started_tx: crossbeam_channel::Sender<()>,
    release_rx: crossbeam_channel::Receiver<()>,
}

impl BarrierTextExtractor {
    fn new() -> (
        Arc<Self>,
        crossbeam_channel::Receiver<()>,
        crossbeam_channel::Sender<()>,
    ) {
        let (first_started_tx, first_started_rx) = crossbeam_channel::bounded(1);
        let (release_tx, release_rx) = crossbeam_channel::bounded(1);
        let ext = Arc::new(Self {
            seen: AtomicUsize::new(0),
            first_started_tx,
            release_rx,
        });
        (ext, first_started_rx, release_tx)
    }
}

impl FormatExtractor for BarrierTextExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        let mut caps =
            ExtractorCapabilities::new("test.barrier.text", "text", ExtractorTier::BuiltinFast);
        caps.priority = 1;
        caps
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if info.effective_extension() == Some("txt") {
            ProbeMatch::ContainerSpecialized
        } else {
            ProbeMatch::None
        }
    }

    fn extract(
        &self,
        input: &mut ExtractInput<'_>,
        _ctx: &ExtractContext<'_>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError> {
        let mut buf = Vec::new();
        input.read_to_end(&mut buf)?;
        let text = String::from_utf8_lossy(&buf);
        emitter.emit(ExtractEvent::TextChunk {
            text: Cow::Borrowed(&text),
            locator_segments: Vec::new(),
            base_offset: Some(0),
            encoding: Some(String::from("utf-8")),
            offset_map: None,
        })?;
        if self.seen.fetch_add(1, Ordering::SeqCst) == 0 {
            let _ = self.first_started_tx.send(());
            let _ = self.release_rx.recv();
        }
        Ok(ExtractOutcome::Completed {
            estimated: false,
            encoding: Some(String::from("utf-8")),
            detected_format: Some(String::from("text")),
        })
    }
}

// ---------------------------------------------------------------------------
// 1. Rule groups + file dictionaries + scan_spec.json inlining + resume_scan
// ---------------------------------------------------------------------------

#[test]
fn rule_groups_inlined_into_scan_spec_and_survive_group_and_workspace_mutation_on_resume() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let sk = SigningKey::from_bytes(&[11u8; 32]);
    let store = setup_workspace_with_packs(
        &ws_dir,
        &sk,
        &[(
            "alpha.adspack",
            "pack-alpha",
            vec![test_cbor_detector("alpha.token", "ALPHA_[0-9]{4}", "high")],
        )],
    );

    // Create external dictionary file inside workspace config_dir
    let dict_dir = store.paths().config_dir().join("dicts");
    fs::create_dir_all(&dict_dir).expect("create dicts dir");
    let dict_file = dict_dir.join("hr_terms.txt");
    fs::write(
        &dict_file,
        "# HR keywords\nTOP_SECRET_PAYROLL\nBOARD_BONUS_2026\n",
    )
    .expect("write dict");

    // Save rule group `rules/corp-hr.toml`
    let group = CustomRuleGroupConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("corp-hr"),
        name: Some(String::from("Corp HR")),
        description: None,
        signatures: Vec::new(),
        regexes: vec![UserRegexConfig {
            key: String::from("corp.emp_id"),
            pattern: String::from("EMP-[0-9]{6}"),
            severity: Severity::High,
            boundary_mode: UserSigBoundarySetting::WholeWord,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
            enabled: true,
        }],
        dictionaries: vec![UserDictionaryConfig {
            key: String::from("corp.hr_terms"),
            entries: None,
            path: Some(String::from("dicts/hr_terms.txt")),
            severity: Severity::Medium,
            boundary_mode: UserSigBoundarySetting::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
            enabled: true,
        }],
    };
    store.save_rule_group(&group).expect("save corp-hr group");

    // Attach `corp-hr` to default profile
    let profile = ScanProfileConfig {
        enabled_rule_groups: vec![String::from("corp-hr")],
        ..ScanProfileConfig::default()
    };
    store.save_profile(&profile).expect("save default profile");

    let ws = open_ws(&ws_dir);

    // Prepare 2 files and pause after first via a slow custom/fs setup, or pause via session
    let data_dir = tmp.path().join("corpus");
    fs::create_dir_all(&data_dir).expect("create corpus");
    let f1 = data_dir.join("a_first.txt");
    let f2 = data_dir.join("b_second.txt");
    fs::write(&f1, "Employee EMP-123456 on file").expect("write f1");
    fs::write(&f2, "Confidential TOP_SECRET_PAYROLL sheet").expect("write f2");

    // Deterministic pause after the 1st file using BarrierTextExtractor
    let (barrier_ext, first_started_rx, release_tx) = BarrierTextExtractor::new();
    let mut reg = ExtractorRegistry::with_builtin_extractors();
    reg.register(barrier_ext as Arc<dyn FormatExtractor>);

    let session = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir.clone()]),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            extractor_registry: Some(Arc::new(reg)),
            ..StartScanOptions::default()
        },
    )
    .expect("start scan");
    let scan_ulid = session.scan_ulid().expect("scan ulid").to_owned();
    first_started_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("1st file must start extracting");
    session.pause();
    release_tx.send(()).expect("release worker");
    let outcome = session.wait().expect("wait paused");
    assert!(
        matches!(outcome.final_state, ScanLifecycleState::Paused { .. }),
        "expected Paused, got {:?}",
        outcome.final_state
    );

    // Inspect scan_spec.json: rules expanded, file dictionary materialized, enabled_rule_groups empty!
    let spec = ws
        .store()
        .load_scan_spec(&scan_ulid)
        .expect("load scan_spec");
    assert!(
        spec.profile_snapshot.enabled_rule_groups.is_empty(),
        "enabled_rule_groups must be cleared in scan_spec.json"
    );
    assert!(
        spec.profile_snapshot
            .user_regexes
            .iter()
            .any(|r| r.key == "corp.emp_id"),
        "corp.emp_id must be inlined into profile_snapshot.user_regexes"
    );
    let inlined_dict = spec
        .profile_snapshot
        .user_dictionaries
        .iter()
        .find(|d| d.key == "corp.hr_terms")
        .expect("corp.hr_terms must be inlined into profile_snapshot.user_dictionaries");
    assert_eq!(
        inlined_dict.path, None,
        "file dictionary path must be cleared"
    );
    assert_eq!(
        inlined_dict.entries.as_deref(),
        Some(
            &[
                String::from("TOP_SECRET_PAYROLL"),
                String::from("BOARD_BONUS_2026")
            ][..]
        )
    );

    // Now mutate the workspace aggressively:
    // 1. Delete `rules/corp-hr.toml` (detaching from profile) and delete the external dictionary file!
    ws.store()
        .delete_rule_group("corp-hr", true)
        .expect("delete rule group");
    fs::remove_file(&dict_file).expect("remove external dict file");

    // 2. Add a brand new pack to workspace and reload packs + change global profile!
    let beta_bytes = build_signed_pack(
        &sk,
        "pack-beta",
        &[test_cbor_detector("beta.token", "BETA_[0-9]{4}", "low")],
    );
    fs::write(ws.paths().packs_dir().join("beta.adspack"), beta_bytes).expect("write beta pack");
    let new_profile = ScanProfileConfig {
        min_severity: Some(Severity::Critical),
        ..ScanProfileConfig::default()
    };
    ws.store()
        .save_profile(&new_profile)
        .expect("save mutated profile");
    ws.reload_plan(None, Some(new_profile))
        .expect("reload mutated workspace");

    // Resume the paused scan: MUST rebuild per-scan plan from scan_spec.json and succeed!
    let resumed = resume_scan(&ws, &scan_ulid, ResumeScanOptions::default())
        .expect("resume_scan must succeed despite deleted rule group, deleted dict file, and mutated workspace");
    let final_outcome = resumed.wait().expect("wait resumed");
    assert_eq!(final_outcome.final_state, ScanLifecycleState::Completed);
    assert_eq!(final_outcome.summary.affected_objects, 2);
    assert_eq!(final_outcome.summary.total_occurrences, 2);
}

#[test]
fn rule_group_key_collisions_rejected_including_disabled_rules_and_missing_group() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let sk = SigningKey::from_bytes(&[12u8; 32]);
    let store = setup_workspace_with_packs(
        &ws_dir,
        &sk,
        &[(
            "alpha.adspack",
            "pack-alpha",
            vec![test_cbor_detector("alpha.token", "ALPHA_[0-9]{4}", "high")],
        )],
    );

    // 1. Missing rule group -> error
    let missing_profile = ScanProfileConfig {
        enabled_rule_groups: vec![String::from("does-not-exist")],
        ..ScanProfileConfig::default()
    };
    store.save_profile(&missing_profile).expect("save profile");
    let err = Workspace::open(WorkspaceOpenOptions {
        keystore_backend: Some(Box::new(InMemoryKeystoreBackend::new())),
        ..WorkspaceOpenOptions::portable(&ws_dir)
    })
    .expect_err("missing rule group must fail");
    assert!(
        matches!(err, AppError::Config(_) | AppError::InvalidInput(_)),
        "unexpected error: {err:?}"
    );

    // 2. Disabled rule in active group colliding with `.adspack` detector key -> InvalidInput
    let pack_collide_group = CustomRuleGroupConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("g-pack-collide"),
        name: None,
        description: None,
        signatures: vec![UserSignatureConfig {
            key: String::from("alpha.token"),
            literal: String::from("SOME_LITERAL"),
            severity: Severity::High,
            boundary_mode: UserSigBoundarySetting::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
            enabled: false, // disabled rule MUST still fail collision check!
        }],
        regexes: Vec::new(),
        dictionaries: Vec::new(),
    };
    store
        .save_rule_group(&pack_collide_group)
        .expect("save g-pack-collide");
    store
        .save_profile(&ScanProfileConfig {
            enabled_rule_groups: vec![String::from("g-pack-collide")],
            ..ScanProfileConfig::default()
        })
        .expect("save profile");
    let err = Workspace::open(WorkspaceOpenOptions {
        keystore_backend: Some(Box::new(InMemoryKeystoreBackend::new())),
        ..WorkspaceOpenOptions::portable(&ws_dir)
    })
    .expect_err("disabled rule colliding with pack detector must fail");
    assert!(
        matches!(err, AppError::InvalidInput(_)),
        "expected InvalidInput, got {err:?}"
    );

    // 3. Disabled rule in active group colliding with inline profile rule -> InvalidInput
    let inline_collide_group = CustomRuleGroupConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("g-inline-collide"),
        name: None,
        description: None,
        signatures: Vec::new(),
        regexes: vec![UserRegexConfig {
            key: String::from("custom.dup"),
            pattern: String::from("FOO_[0-9]{1,6}"),
            severity: Severity::Medium,
            boundary_mode: UserSigBoundarySetting::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
            enabled: false,
        }],
        dictionaries: Vec::new(),
    };
    store
        .save_rule_group(&inline_collide_group)
        .expect("save g-inline-collide");
    store
        .save_profile(&ScanProfileConfig {
            user_signatures: vec![UserSignatureConfig {
                key: String::from("custom.dup"),
                literal: String::from("BAR"),
                severity: Severity::High,
                boundary_mode: UserSigBoundarySetting::Substring,
                case_insensitive: false,
                mask_default: MaskConfig::redact('*'),
                enabled: true,
            }],
            enabled_rule_groups: vec![String::from("g-inline-collide")],
            ..ScanProfileConfig::default()
        })
        .expect("save profile");
    let err = Workspace::open(WorkspaceOpenOptions {
        keystore_backend: Some(Box::new(InMemoryKeystoreBackend::new())),
        ..WorkspaceOpenOptions::portable(&ws_dir)
    })
    .expect_err("disabled rule colliding with inline rule must fail");
    assert!(
        matches!(err, AppError::InvalidInput(_)),
        "expected InvalidInput, got {err:?}"
    );

    // 4. Disabled file-backed dictionary with nonexistent path must NOT fail,
    //    and min_severity filters expanded rules from enabled_rule_groups.
    let disabled_dict_group = CustomRuleGroupConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("g-disabled-dict"),
        name: None,
        description: None,
        signatures: vec![UserSignatureConfig {
            key: String::from("custom.low_sig"),
            literal: String::from("LOW_SIG_ONLY"),
            severity: Severity::Low,
            boundary_mode: UserSigBoundarySetting::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
            enabled: true,
        }],
        regexes: vec![UserRegexConfig {
            key: String::from("custom.high_rx"),
            pattern: String::from("HIGH_[0-9]{4}"),
            severity: Severity::High,
            boundary_mode: UserSigBoundarySetting::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
            enabled: true,
        }],
        dictionaries: vec![UserDictionaryConfig {
            key: String::from("custom.disabled_dict"),
            entries: None,
            path: Some(String::from("dicts/nonexistent.txt")),
            severity: Severity::Low,
            boundary_mode: UserSigBoundarySetting::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
            enabled: false,
        }],
    };
    store
        .save_rule_group(&disabled_dict_group)
        .expect("save g-disabled-dict");
    store
        .save_profile(&ScanProfileConfig {
            min_severity: Some(Severity::High),
            enabled_rule_groups: vec![String::from("g-disabled-dict")],
            ..ScanProfileConfig::default()
        })
        .expect("save profile");
    let ws = open_ws(&ws_dir);
    assert_eq!(ws.plan().user_dictionaries().len(), 0);
    // Low-severity signature from group is filtered out by min_severity = High; high regex remains
    assert_eq!(ws.plan().user_signatures().len(), 0);
    assert_eq!(ws.plan().user_regexes().len(), 1);
    assert_eq!(ws.plan().user_regexes()[0].rule.key, "custom.high_rx");
}

// ---------------------------------------------------------------------------
// 2. Per-scan StartScanOptions: display_name, disabled_packs, ocr_enabled, load_profile
// ---------------------------------------------------------------------------

#[test]
fn start_scan_display_name_validation_and_persistence() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let sk = SigningKey::from_bytes(&[13u8; 32]);
    let _store = setup_workspace_with_packs(
        &ws_dir,
        &sk,
        &[(
            "alpha.adspack",
            "pack-alpha",
            vec![test_cbor_detector("alpha.token", "ALPHA_[0-9]{4}", "high")],
        )],
    );
    let ws = open_ws(&ws_dir);
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir");
    fs::write(data_dir.join("sample.txt"), "ALPHA_1234").expect("write");

    // Valid display_name
    let outcome = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir.clone()]),
        StartScanOptions {
            display_name: Some(String::from("Аудит HR")),
            ..StartScanOptions::default()
        },
    )
    .expect("start scan")
    .wait()
    .expect("wait");
    let ulid = outcome.scan_ulid.expect("ulid");
    let meta = ScanMeta::read(outcome.scan_dir.as_ref().expect("scan_dir")).expect("meta");
    assert_eq!(meta.display_name.as_deref(), Some("Аудит HR"));
    let index_entry = ws
        .store()
        .get_scan(&ulid)
        .expect("get_scan")
        .expect("entry");
    assert_eq!(index_entry.display_name.as_deref(), Some("Аудит HR"));

    // Invalid display_names: empty/whitespace, NUL, control char, > 256 bytes
    for bad in [
        String::new(),
        String::from("   "),
        String::from("bad\0name"),
        String::from("bad\nname"),
        "a".repeat(257),
    ] {
        let err = start_scan(
            &ws,
            ScanSource::fs_paths(vec![data_dir.clone()]),
            StartScanOptions {
                display_name: Some(bad),
                ..StartScanOptions::default()
            },
        )
        .expect_err("invalid display_name must fail");
        assert!(
            matches!(err, AppError::InvalidInput(_)),
            "expected InvalidInput, got {err:?}"
        );
    }
}

#[test]
fn start_scan_disabled_packs_isolated_per_scan_and_preserved_on_resume() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let sk = SigningKey::from_bytes(&[14u8; 32]);
    let _store = setup_workspace_with_packs(
        &ws_dir,
        &sk,
        &[
            (
                "alpha.adspack",
                "pack-alpha",
                vec![test_cbor_detector("alpha.token", "ALPHA_[0-9]{4}", "high")],
            ),
            (
                "beta.adspack",
                "pack-beta",
                vec![test_cbor_detector("beta.token", "BETA_[0-9]{4}", "high")],
            ),
        ],
    );
    let ws = open_ws(&ws_dir);
    assert_eq!(ws.plan().detector_count(), 2);

    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir");
    fs::write(data_dir.join("both.txt"), "ALPHA_1111 BETA_2222").expect("write");

    let outcome = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir.clone()]),
        StartScanOptions {
            disabled_packs: vec![String::from("pack-beta")],
            ..StartScanOptions::default()
        },
    )
    .expect("start scan")
    .wait()
    .expect("wait");
    let ulid = outcome.scan_ulid.expect("ulid");

    // Only alpha.token should match (1 occurrence, not 2)
    assert_eq!(outcome.summary.total_occurrences, 1);
    // Workspace itself was NOT mutated
    assert_eq!(ws.plan().detector_count(), 2);

    // ScanSpec records disabled_packs and only active packs_snapshot
    let spec = ws.store().load_scan_spec(&ulid).expect("load scan_spec");
    assert_eq!(spec.disabled_packs, vec![String::from("pack-beta")]);
    assert_eq!(spec.packs_snapshot.len(), 1);
    assert_eq!(spec.packs_snapshot[0].id, "pack-alpha");

    // Deterministic pause + resume with disabled_packs: still disables pack-beta after resume!
    let data_dir2 = tmp.path().join("data_pause");
    fs::create_dir_all(&data_dir2).expect("mkdir");
    fs::write(data_dir2.join("a.txt"), "ALPHA_1111 BETA_2222").expect("write a");
    fs::write(data_dir2.join("b.txt"), "ALPHA_3333 BETA_4444").expect("write b");

    let (barrier_ext, first_started_rx, release_tx) = BarrierTextExtractor::new();
    let mut reg = ExtractorRegistry::with_builtin_extractors();
    reg.register(barrier_ext as Arc<dyn FormatExtractor>);

    let paused_session = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir2]),
        StartScanOptions {
            disabled_packs: vec![String::from("pack-beta")],
            io_threads: Some(1),
            cpu_threads: Some(1),
            extractor_registry: Some(Arc::new(reg)),
            ..StartScanOptions::default()
        },
    )
    .expect("start paused scan");
    let paused_ulid = paused_session.scan_ulid().expect("paused ulid").to_owned();
    first_started_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("1st file started");
    paused_session.pause();
    release_tx.send(()).expect("release worker");
    let paused_out = paused_session.wait().expect("wait paused");
    assert!(
        matches!(paused_out.final_state, ScanLifecycleState::Paused { .. }),
        "expected Paused, got {:?}",
        paused_out.final_state
    );

    let resumed_out = resume_scan(
        &ws,
        &paused_ulid,
        ResumeScanOptions {
            load_profile: Some(ScanLoadProfile::Background),
            ..ResumeScanOptions::default()
        },
    )
    .expect("resume disabled_packs scan")
    .wait()
    .expect("wait resumed");
    assert_eq!(resumed_out.final_state, ScanLifecycleState::Completed);
    // Only ALPHA_1111 and ALPHA_3333 should match (2 occurrences, never BETA_*)
    assert_eq!(resumed_out.summary.total_occurrences, 2);
}

struct CountingOcrExtractor {
    calls: Arc<AtomicUsize>,
}

impl FormatExtractor for CountingOcrExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        let mut caps = ExtractorCapabilities::new("test.ocr", "text", ExtractorTier::BuiltinFast);
        caps.priority = 1;
        caps.supports_ocr = true;
        caps
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if info.effective_extension() == Some("txt") {
            ProbeMatch::ContainerSpecialized
        } else {
            ProbeMatch::None
        }
    }

    fn extract(
        &self,
        input: &mut ExtractInput<'_>,
        _ctx: &ExtractContext<'_>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut buf = Vec::new();
        input.read_to_end(&mut buf)?;
        let text = String::from_utf8_lossy(&buf);
        emitter.emit(ExtractEvent::TextChunk {
            text: Cow::Borrowed(&text),
            locator_segments: Vec::new(),
            base_offset: Some(0),
            encoding: Some(String::from("utf-8")),
            offset_map: None,
        })?;
        Ok(ExtractOutcome::Completed {
            estimated: false,
            encoding: Some(String::from("utf-8")),
            detected_format: Some(String::from("text")),
        })
    }
}

#[test]
fn start_scan_ocr_enabled_toggle_and_missing_ocr_plugin_error() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let sk = SigningKey::from_bytes(&[15u8; 32]);
    let _store = setup_workspace_with_packs(
        &ws_dir,
        &sk,
        &[(
            "alpha.adspack",
            "pack-alpha",
            vec![test_cbor_detector("alpha.token", "ALPHA_[0-9]{4}", "high")],
        )],
    );

    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir");
    fs::write(data_dir.join("doc.txt"), "ALPHA_9999").expect("write");

    // 1. Workspace WITHOUT OCR extractor: ocr_enabled = Some(true) -> PluginNotFound
    let ws_no_ocr = open_ws(&ws_dir);
    let err = start_scan(
        &ws_no_ocr,
        ScanSource::fs_paths(vec![data_dir.clone()]),
        StartScanOptions {
            ocr_enabled: Some(true),
            ..StartScanOptions::default()
        },
    )
    .expect_err("ocr_enabled=true without OCR extractor must return PluginNotFound");
    assert!(
        matches!(err, AppError::PluginNotFound { .. }),
        "expected PluginNotFound, got {err:?}"
    );

    // 2. Workspace WITH OCR extractor:
    let ocr_calls = Arc::new(AtomicUsize::new(0));
    let mut reg = ExtractorRegistry::with_builtin_extractors();
    reg.register(Arc::new(CountingOcrExtractor {
        calls: Arc::clone(&ocr_calls),
    }));
    let mut opts = WorkspaceOpenOptions::portable(&ws_dir);
    opts.init_dirs = true;
    opts.keystore_backend = Some(Box::new(InMemoryKeystoreBackend::new()));
    opts.extractor_registry = Some(Arc::new(reg));
    let ws_with_ocr = Workspace::open(opts).expect("open ws with ocr");

    // 2a. ocr_enabled = Some(false) excludes the OCR extractor
    let out_off = start_scan(
        &ws_with_ocr,
        ScanSource::fs_paths(vec![data_dir.clone()]),
        StartScanOptions {
            ocr_enabled: Some(false),
            ..StartScanOptions::default()
        },
    )
    .expect("start ocr=false")
    .wait()
    .expect("wait");
    assert_eq!(ocr_calls.load(Ordering::SeqCst), 0);
    let spec_off = ws_with_ocr
        .store()
        .load_scan_spec(out_off.scan_ulid.as_deref().unwrap())
        .expect("spec");
    assert_eq!(spec_off.ocr_enabled, Some(false));

    // 2b. ocr_enabled = Some(true) uses the OCR extractor
    let out_on = start_scan(
        &ws_with_ocr,
        ScanSource::fs_paths(vec![data_dir]),
        StartScanOptions {
            ocr_enabled: Some(true),
            ..StartScanOptions::default()
        },
    )
    .expect("start ocr=true")
    .wait()
    .expect("wait");
    assert_eq!(ocr_calls.load(Ordering::SeqCst), 1);
    let spec_on = ws_with_ocr
        .store()
        .load_scan_spec(out_on.scan_ulid.as_deref().unwrap())
        .expect("spec");
    assert_eq!(spec_on.ocr_enabled, Some(true));

    // 2c. ResumeScanOptions.ocr_enabled overrides scan_spec.ocr_enabled
    let data_dir_resume = tmp.path().join("data_ocr_resume");
    fs::create_dir_all(&data_dir_resume).expect("mkdir");
    fs::write(data_dir_resume.join("r1.txt"), "ALPHA_1111").expect("write r1");
    fs::write(data_dir_resume.join("r2.txt"), "ALPHA_2222").expect("write r2");

    let (barrier_ext, first_started_rx, release_tx) = BarrierTextExtractor::new();
    let mut pause_reg = ExtractorRegistry::with_builtin_extractors();
    pause_reg.register(barrier_ext as Arc<dyn FormatExtractor>);
    let paused = start_scan(
        &ws_with_ocr,
        ScanSource::fs_paths(vec![data_dir_resume]),
        StartScanOptions {
            ocr_enabled: Some(false),
            io_threads: Some(1),
            cpu_threads: Some(1),
            extractor_registry: Some(Arc::new(pause_reg)),
            ..StartScanOptions::default()
        },
    )
    .expect("start paused ocr=false");
    let paused_ulid = paused.scan_ulid().expect("ulid").to_owned();
    first_started_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("1st file started");
    paused.pause();
    release_tx.send(()).expect("release");
    let paused_out = paused.wait().expect("wait paused");
    assert!(matches!(
        paused_out.final_state,
        ScanLifecycleState::Paused { .. }
    ));

    // Resume with ocr_enabled = Some(true) overrides scan_spec.ocr_enabled = Some(false)
    let before_calls = ocr_calls.load(Ordering::SeqCst);
    let resumed_out = resume_scan(
        &ws_with_ocr,
        &paused_ulid,
        ResumeScanOptions {
            ocr_enabled: Some(true),
            ..ResumeScanOptions::default()
        },
    )
    .expect("resume with ocr_enabled=true")
    .wait()
    .expect("wait resumed");
    assert_eq!(resumed_out.final_state, ScanLifecycleState::Completed);
    assert!(
        ocr_calls.load(Ordering::SeqCst) > before_calls,
        "resume_scan with ocr_enabled=Some(true) must override scan_spec.ocr_enabled=Some(false)"
    );
}

#[test]
fn start_scan_load_profile_persisted_in_scan_spec() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let sk = SigningKey::from_bytes(&[16u8; 32]);
    let _store = setup_workspace_with_packs(
        &ws_dir,
        &sk,
        &[(
            "alpha.adspack",
            "pack-alpha",
            vec![test_cbor_detector("alpha.token", "ALPHA_[0-9]{4}", "high")],
        )],
    );
    let ws = open_ws(&ws_dir);
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir");
    fs::write(data_dir.join("a.txt"), "ALPHA_1234").expect("write");

    for lp in [ScanLoadProfile::Background, ScanLoadProfile::Max] {
        let outcome = start_scan(
            &ws,
            ScanSource::fs_paths(vec![data_dir.clone()]),
            StartScanOptions {
                load_profile: Some(lp),
                ..StartScanOptions::default()
            },
        )
        .expect("start scan")
        .wait()
        .expect("wait");
        let spec = ws
            .store()
            .load_scan_spec(outcome.scan_ulid.as_deref().unwrap())
            .expect("load spec");
        assert_eq!(spec.load_profile, Some(lp));
    }
}

// ---------------------------------------------------------------------------
// 3. JobConfig -> (ScanSource, StartScanOptions) helper
// ---------------------------------------------------------------------------

#[test]
fn prepare_scan_from_job_applies_connector_fs_and_extended_fields() {
    let conn_job = JobConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("hr-s3-audit"),
        name: Some(String::from("HR S3 Audit")),
        connection_id: Some(String::from("s3-prod")),
        selected_roots: vec![String::from("bucket/hr/")],
        read_plan: Some(ReadPlanSetting::FastScan),
        ocr: Some(false),
        archive_max_depth: Some(7),
        disabled_packs: vec![String::from("pack-beta")],
        load_profile: Some(ScanLoadProfile::Background),
        export_format: Some(String::from("jsonl")),
        export_out: Some(PathBuf::from("/tmp/out.jsonl")),
        ..JobConfig::default()
    };

    let custom_limits = AntiBombLimits {
        max_depth: 16,
        max_expanded_bytes: 123_456,
        ..AntiBombLimits::default()
    };
    let (source, opts) = prepare_scan_from_job(
        &conn_job,
        StartScanOptions {
            anti_bomb_limits: Some(custom_limits),
            ..StartScanOptions::default()
        },
    )
    .expect("prepare connector job");

    match source {
        ScanSource::Connector {
            connection_id,
            scope_override,
        } => {
            assert_eq!(connection_id, "s3-prod");
            assert_eq!(
                scope_override,
                Some(ConnectorScopeOverride {
                    selected_roots: vec![String::from("bucket/hr/")]
                })
            );
        }
        other => panic!("expected Connector, got {other:?}"),
    }
    assert_eq!(opts.job_id.as_deref(), Some("hr-s3-audit"));
    assert_eq!(opts.display_name.as_deref(), Some("HR S3 Audit"));
    assert!(matches!(opts.read_plan, Some(ReadPlan::FastScan { .. })));
    assert_eq!(opts.ocr_enabled, Some(false));
    let limits = opts.anti_bomb_limits.expect("anti_bomb_limits");
    assert_eq!(limits.max_depth, 7);
    assert_eq!(limits.max_expanded_bytes, 123_456);
    assert_eq!(opts.disabled_packs, vec![String::from("pack-beta")]);
    assert_eq!(opts.load_profile, Some(ScanLoadProfile::Background));
    assert_eq!(opts.export_format.as_deref(), Some("jsonl"));
    assert_eq!(
        opts.export_out.as_deref(),
        Some(Path::new("/tmp/out.jsonl"))
    );

    // Explicit base_options display_name takes precedence over job.name
    let (_, opts_override) = prepare_scan_from_job(
        &conn_job,
        StartScanOptions {
            display_name: Some(String::from("Manual Override")),
            ocr_enabled: Some(true),
            load_profile: Some(ScanLoadProfile::Max),
            ..StartScanOptions::default()
        },
    )
    .expect("prepare with overrides");
    assert_eq!(
        opts_override.display_name.as_deref(),
        Some("Manual Override")
    );
    assert_eq!(opts_override.ocr_enabled, Some(true));
    assert_eq!(opts_override.load_profile, Some(ScanLoadProfile::Max));

    // FS job
    let fs_job = JobConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("fs-audit"),
        targets: vec![PathBuf::from("/data/hr")],
        include_globs: vec![String::from("*.txt")],
        exclude_globs: vec![String::from("*.tmp")],
        max_file_size_bytes: Some(1024 * 1024),
        follow_symlinks: true,
        ..JobConfig::default()
    };
    let (fs_source, _) =
        prepare_scan_from_job(&fs_job, StartScanOptions::default()).expect("prepare fs job");
    match fs_source {
        ScanSource::Fs(cfg) => {
            assert_eq!(cfg.roots, vec![PathBuf::from("/data/hr")]);
            assert_eq!(cfg.include_globs, vec![String::from("*.txt")]);
            assert_eq!(cfg.exclude_globs, vec![String::from("*.tmp")]);
            assert_eq!(cfg.max_file_size, Some(1024 * 1024));
            assert!(cfg.follow_symlinks);
        }
        other => panic!("expected Fs, got {other:?}"),
    }

    // Invalid job (both targets and connection_id) -> error
    let bad_job = JobConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("bad"),
        targets: vec![PathBuf::from("/data")],
        connection_id: Some(String::from("s3-prod")),
        ..JobConfig::default()
    };
    assert!(prepare_scan_from_job(&bad_job, StartScanOptions::default()).is_err());

    // Invalid non-path connection_id values rejected via ads_config::validate_safe_id
    for bad_conn in ["foo..bar", "a:b", " leading"] {
        let j = JobConfig {
            schema_version: CONFIG_SCHEMA_VERSION,
            id: String::from("bad-conn"),
            connection_id: Some(String::from(bad_conn)),
            ..JobConfig::default()
        };
        assert!(
            prepare_scan_from_job(&j, StartScanOptions::default()).is_err(),
            "connection_id '{bad_conn}' must be rejected"
        );
    }

    // Invalid disabled_packs entry ending with `.toml` rejected via ads_config::validate_safe_id
    let bad_pack_job = JobConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("bad-pack"),
        targets: vec![PathBuf::from("/data")],
        disabled_packs: vec![String::from("pack.toml")],
        ..JobConfig::default()
    };
    assert!(prepare_scan_from_job(&bad_pack_job, StartScanOptions::default()).is_err());
}

// ---------------------------------------------------------------------------
// 4. retry_errored_from_scan: Fs + Connector + negative tests
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn retry_errored_from_scan_fs_rescans_strictly_errored_uris_and_respects_glob_rules() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let sk = SigningKey::from_bytes(&[17u8; 32]);
    let _store = setup_workspace_with_packs(
        &ws_dir,
        &sk,
        &[(
            "alpha.adspack",
            "pack-alpha",
            vec![test_cbor_detector("alpha.token", "ALPHA_[0-9]{4}", "high")],
        )],
    );
    let ws = open_ws(&ws_dir);

    let data_dir = tmp.path().join("corpus");
    let sub_dir = data_dir.join("locked_dir");
    fs::create_dir_all(&sub_dir).expect("mkdir");

    let clean1 = data_dir.join("clean1.txt");
    let clean2 = data_dir.join("clean2.txt");
    let err1 = data_dir.join("err1.txt");
    let err2 = data_dir.join("err2.txt");
    let err3 = data_dir.join("err3.txt");
    let sub_ok = sub_dir.join("inside_ok.txt");
    let sub_excluded = sub_dir.join("inside_skip.ignore");

    fs::write(&clean1, "nothing sensitive here 1").expect("write");
    fs::write(&clean2, "nothing sensitive here 2").expect("write");
    fs::write(&err1, "ALPHA_1001").expect("write");
    fs::write(&err2, "ALPHA_1002").expect("write");
    fs::write(&err3, "ALPHA_1003").expect("write");
    fs::write(&sub_ok, "ALPHA_1004").expect("write");
    fs::write(&sub_excluded, "ALPHA_9999").expect("write");

    // Lock the 3 files and the subdirectory so scan_1 records them as Errored
    for p in [&err1, &err2, &err3] {
        fs::set_permissions(p, fs::Permissions::from_mode(0o000)).expect("chmod 000");
    }
    fs::set_permissions(&sub_dir, fs::Permissions::from_mode(0o000)).expect("chmod dir 000");

    let fs_cfg = FsDiscoveryConfig::new(vec![data_dir.clone()])
        .with_exclude_globs(vec![String::from("*.ignore")]);
    let scan1 = start_scan(&ws, ScanSource::Fs(fs_cfg), StartScanOptions::default())
        .expect("start scan 1")
        .wait()
        .expect("wait scan 1");
    let scan1_ulid = scan1.scan_ulid.expect("scan1 ulid");

    // Restore permissions BEFORE assertions so TempDir cleanup always succeeds
    for p in [&err1, &err2, &err3] {
        fs::set_permissions(p, fs::Permissions::from_mode(0o644)).expect("chmod 644");
    }
    fs::set_permissions(&sub_dir, fs::Permissions::from_mode(0o755)).expect("chmod dir 755");

    // If running as root (uid == 0), chmod 000 doesn't cause EACCES; skip gracefully if root.
    if scan1.errored_objects == 0 {
        return;
    }
    assert_eq!(scan1.errored_objects, 4); // 3 files + 1 directory
    assert_eq!(scan1.summary.clean_objects, 2);

    // Also add an exclude_glob in scan_1's scan_spec.json that matches err1.txt to prove
    // file URIs bypass exclude_globs on retry while directory URIs preserve exclude_globs!
    let mut spec1 = ws.store().load_scan_spec(&scan1_ulid).expect("load spec1");
    if let ScanSpecSource::Fs {
        ref mut exclude_globs,
        ..
    } = spec1.source
    {
        exclude_globs.push(String::from("err1.txt"));
    }
    ws.store()
        .save_scan_spec(&scan1_ulid, &spec1)
        .expect("save modified spec1");

    let retry = start_scan(
        &ws,
        ScanSource::RetryErrored,
        StartScanOptions {
            retry_errored_from_scan: Some(scan1_ulid.clone()),
            ..StartScanOptions::default()
        },
    )
    .expect("start retry")
    .wait()
    .expect("wait retry");

    let retry_ulid = retry.scan_ulid.expect("retry ulid");
    assert_eq!(retry.final_state, ScanLifecycleState::Completed);
    // 3 errored files (including err1.txt bypassing exclude_globs!) + 1 non-excluded file in locked_dir
    // = 4 affected objects; clean1/clean2 NOT rescanned; inside_skip.ignore STILL excluded!
    assert_eq!(retry.summary.affected_objects, 4);
    assert_eq!(retry.summary.clean_objects, 0);
    assert_eq!(retry.errored_objects, 0);

    let retry_meta =
        ScanMeta::read(retry.scan_dir.as_ref().expect("retry_dir")).expect("retry meta");
    assert_eq!(
        retry_meta.retry_of_scan_ulid.as_deref(),
        Some(scan1_ulid.as_str())
    );
    let retry_index = ws
        .store()
        .get_scan(&retry_ulid)
        .expect("get_scan")
        .expect("index entry");
    assert_eq!(
        retry_index.retry_of_scan_ulid.as_deref(),
        Some(scan1_ulid.as_str())
    );

    // Pause + resume of mixed FS retry scan must still keep file URIs bypassing exclude_globs
    // (including err1.txt) while preserving exclude_globs (*.ignore) for locked_dir!
    let (barrier_ext, first_started_rx, release_tx) = BarrierTextExtractor::new();
    let mut pause_reg = ExtractorRegistry::with_builtin_extractors();
    pause_reg.register(barrier_ext as Arc<dyn FormatExtractor>);

    let retry2_session = start_scan(
        &ws,
        ScanSource::RetryErrored,
        StartScanOptions {
            retry_errored_from_scan: Some(scan1_ulid.clone()),
            io_threads: Some(1),
            cpu_threads: Some(1),
            extractor_registry: Some(Arc::new(pause_reg)),
            ..StartScanOptions::default()
        },
    )
    .expect("start paused fs retry");
    let paused_retry_ulid = retry2_session.scan_ulid().expect("retry2 ulid").to_owned();
    first_started_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("1st file in fs retry started");
    retry2_session.pause();
    release_tx.send(()).expect("release worker");
    let retry2_paused = retry2_session.wait().expect("wait paused fs retry");
    assert!(
        matches!(retry2_paused.final_state, ScanLifecycleState::Paused { .. }),
        "expected Paused, got {:?}",
        retry2_paused.final_state
    );

    let retry2_resumed = resume_scan(&ws, &paused_retry_ulid, ResumeScanOptions::default())
        .expect("resume mixed fs retry")
        .wait()
        .expect("wait resumed mixed fs retry");
    assert_eq!(retry2_resumed.final_state, ScanLifecycleState::Completed);
    assert_eq!(retry2_resumed.summary.affected_objects, 4);
    assert_eq!(retry2_resumed.summary.clean_objects, 0);
    assert_eq!(retry2_resumed.errored_objects, 0);

    let opened_retry2 = ws
        .scan_view()
        .open_scan(&paused_retry_ulid)
        .expect("open retry2");
    let affected_retry2 = opened_retry2.query_objects(&ObjectPageRequest {
        filter: ObjectFilter {
            statuses: vec![ObjectStatus::Affected],
            ..ObjectFilter::default()
        },
        limit: 10,
        ..ObjectPageRequest::default()
    });
    assert!(
        affected_retry2
            .rows
            .iter()
            .any(|r| r.uri.ends_with("err1.txt")),
        "err1.txt (matching exclude_globs) must still be scanned after resuming mixed FS retry"
    );
    assert!(
        affected_retry2
            .rows
            .iter()
            .all(|r| !r.uri.ends_with("inside_skip.ignore")),
        "inside_skip.ignore inside locked_dir must remain excluded after resuming mixed FS retry"
    );
}

// Mock connector backend for retry_errored_from_scan testing
struct MockRetryConnectorBackend {
    caps: ConnectorCapabilities,
    fail_open_initially: AtomicBool,
    resolve_fail_uri: String,
    objects: Vec<(String, String, Vec<u8>)>,
    opened_keys: Arc<Mutex<Vec<String>>>,
    discover_calls: Arc<AtomicUsize>,
}

struct RetryByteHandle {
    data: Vec<u8>,
    pos: usize,
}

impl ConnectorRuntimeHandle for RetryByteHandle {
    fn get_object_meta(&mut self) -> Result<ConnectorObjectMeta, ConnectorOpError> {
        Ok(ConnectorObjectMeta {
            total_len: Some(self.data.len() as u64),
            mtime_ns: Some(1_000_000),
            supports_random_access: false,
            etag_or_inode: Some(String::from("\"etag-retry\"")),
            content_type: Some(String::from("text/plain")),
        })
    }

    fn read_bytes(&mut self, buf: &mut [u8]) -> Result<usize, ConnectorOpError> {
        let rem = self.data.len().saturating_sub(self.pos);
        let n = rem.min(buf.len());
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }

    fn read_bytes_at(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize, ConnectorOpError> {
        Err(ConnectorOpError::Unsupported(String::from("no ra")))
    }

    fn next_row_batch(&mut self) -> Result<Option<ConnectorRecordBatch>, ConnectorOpError> {
        Err(ConnectorOpError::Unsupported(String::from("no records")))
    }
}

impl ConnectorRuntimeBackend for MockRetryConnectorBackend {
    fn capabilities(&self) -> &ConnectorCapabilities {
        &self.caps
    }

    fn test_connection(
        &self,
        _cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<String, ConnectorOpError> {
        Ok(String::from("ok"))
    }

    fn discover(
        &self,
        _ctx: &ConnectorDiscoverContext,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), ConnectorOpError> {
        self.discover_calls.fetch_add(1, Ordering::SeqCst);
        for (uri, key, bytes) in &self.objects {
            if cancel() {
                return Err(ConnectorOpError::Cancelled);
            }
            let obj = DiscoveredObject {
                source_id: String::new(),
                uri: uri.clone(),
                opaque_key: key.clone(),
                file_name: Some(key.clone()),
                extension: Some(String::from("txt")),
                mime_hint: Some(String::from("text/plain")),
                total_bytes: bytes.len() as u64,
                source_fingerprint: Some(SourceFingerprint {
                    size_bytes: bytes.len() as u64,
                    mtime_ns: Some(1_000_000),
                    etag_or_inode: Some(String::from("\"etag-retry\"")),
                    content_sha256: None,
                }),
            };
            if !emit(DiscoveryEvent::Object(obj)) {
                return Ok(());
            }
        }
        Ok(())
    }

    fn open_object(
        &self,
        opaque_key: &str,
        _opts: &ConnectorOpenOptions,
    ) -> Result<Box<dyn ConnectorRuntimeHandle>, ConnectorOpError> {
        self.opened_keys.lock().unwrap().push(opaque_key.to_owned());
        if self.fail_open_initially.load(Ordering::SeqCst) && opaque_key != "clean.txt" {
            return Err(ConnectorOpError::Io(String::from(
                "transient remote timeout",
            )));
        }
        let data = self
            .objects
            .iter()
            .find(|(_, k, _)| k == opaque_key)
            .map(|(_, _, b)| b.clone())
            .ok_or_else(|| ConnectorOpError::NotFound(opaque_key.to_owned()))?;
        Ok(Box::new(RetryByteHandle { data, pos: 0 }))
    }

    fn fetch_locator_slice(
        &self,
        _uri: &str,
        _segments_json: &[u8],
    ) -> Result<Option<Vec<u8>>, ConnectorOpError> {
        Ok(None)
    }

    fn write_object(
        &self,
        _req: &ConnectorWriteRequest,
        _reader: &mut (dyn Read + Send),
        _cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<ConnectorWriteResult, ConnectorOpError> {
        Err(ConnectorOpError::Unsupported(String::from("no write")))
    }

    fn resolve_uri_to_key(&self, uri: &str) -> Result<String, ConnectorOpError> {
        if uri == self.resolve_fail_uri {
            return Err(ConnectorOpError::NotFound(String::from(
                "remote object disappeared",
            )));
        }
        self.objects
            .iter()
            .find(|(u, _, _)| u == uri)
            .map(|(_, k, _)| k.clone())
            .ok_or_else(|| ConnectorOpError::NotFound(uri.to_owned()))
    }

    fn list_children(
        &self,
        _req: &ConnectorListRequest,
        _cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<ConnectorListPage, ConnectorOpError> {
        Err(ConnectorOpError::Unsupported(String::from("no list")))
    }
}

struct MockRetryConnectorFactory {
    backend: Arc<MockRetryConnectorBackend>,
}

impl ConnectorFactory for MockRetryConnectorFactory {
    fn open(
        &self,
        plugin_id: &str,
        connection_id: &str,
        _runtime_config_json: &[u8],
    ) -> Result<Arc<PluginConnectorAdapter>, AppError> {
        Ok(Arc::new(PluginConnectorAdapter::new(
            format!("{plugin_id}:{connection_id}"),
            Arc::clone(&self.backend) as Arc<dyn ConnectorRuntimeBackend>,
        )))
    }
}

#[test]
fn retry_errored_from_scan_connector_uses_resolve_uri_to_key_and_open_object_v2() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let sk = SigningKey::from_bytes(&[18u8; 32]);
    let store = setup_workspace_with_packs(
        &ws_dir,
        &sk,
        &[(
            "alpha.adspack",
            "pack-alpha",
            vec![test_cbor_detector("alpha.token", "ALPHA_[0-9]{4}", "high")],
        )],
    );

    let conn = ConnectionConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("s3-retry-test"),
        name: None,
        plugin_id: String::from("org.angryscan.mock-s3"),
        description: None,
        config: BTreeMap::new(),
        secrets: BTreeMap::new(),
    };
    store.save_connection(&conn).expect("save connection");

    let backend = Arc::new(MockRetryConnectorBackend {
        caps: ConnectorCapabilities {
            cap_flags: ADS_CONNECTOR_CAP_BYTE_READ,
            max_concurrent_opens: 4,
            uri_schemes: vec![String::from("s3")],
        },
        fail_open_initially: AtomicBool::new(true),
        resolve_fail_uri: String::from("s3://bucket/dir/gone.txt"),
        objects: vec![
            (
                String::from("s3://bucket/dir/clean.txt"),
                String::from("clean.txt"),
                b"nothing here".to_vec(),
            ),
            (
                String::from("s3://bucket/dir/gone.txt"),
                String::from("gone.txt"),
                b"ALPHA_0001".to_vec(),
            ),
            (
                String::from("s3://bucket/dir/ok1.txt"),
                String::from("ok1.txt"),
                b"ALPHA_2001".to_vec(),
            ),
            (
                String::from("s3://bucket/dir/ok2.txt"),
                String::from("ok2.txt"),
                b"ALPHA_2002".to_vec(),
            ),
        ],
        opened_keys: Arc::new(Mutex::new(Vec::new())),
        discover_calls: Arc::new(AtomicUsize::new(0)),
    });

    let mut factories: BTreeMap<String, Arc<dyn ConnectorFactory>> = BTreeMap::new();
    factories.insert(
        String::from("org.angryscan.mock-s3"),
        Arc::new(MockRetryConnectorFactory {
            backend: Arc::clone(&backend),
        }),
    );

    let mut opts = WorkspaceOpenOptions::portable(&ws_dir);
    opts.init_dirs = true;
    opts.keystore_backend = Some(Box::new(InMemoryKeystoreBackend::new()));
    opts.connector_factories = factories;
    let ws = Workspace::open(opts).expect("open ws");

    // 1. Initial scan: clean.txt succeeds, 3 others error on open_object
    let scan1 = start_scan(
        &ws,
        ScanSource::Connector {
            connection_id: String::from("s3-retry-test"),
            scope_override: None,
        },
        StartScanOptions::default(),
    )
    .expect("start connector scan 1")
    .wait()
    .expect("wait scan 1");
    let scan1_ulid = scan1.scan_ulid.expect("scan1 ulid");
    assert_eq!(scan1.errored_objects, 3);
    assert_eq!(scan1.summary.clean_objects, 1);

    // 2. Flip backend so open_object succeeds, clear opened_keys log, and run retry
    backend.fail_open_initially.store(false, Ordering::SeqCst);
    backend.opened_keys.lock().unwrap().clear();

    let retry = start_scan(
        &ws,
        ScanSource::RetryErrored,
        StartScanOptions {
            retry_errored_from_scan: Some(scan1_ulid.clone()),
            ..StartScanOptions::default()
        },
    )
    .expect("start connector retry")
    .wait()
    .expect("wait retry");

    let retry_ulid = retry.scan_ulid.expect("retry ulid");
    assert_eq!(retry.final_state, ScanLifecycleState::Completed);
    // 1 failed on resolve_uri_to_key (emitted as Error), 2 succeeded with findings!
    assert_eq!(retry.errored_objects, 1);
    assert_eq!(retry.summary.affected_objects, 2);
    assert_eq!(retry.summary.clean_objects, 0);

    // Only ok1.txt and ok2.txt were opened (never clean.txt, never gone.txt)
    let mut opened = backend.opened_keys.lock().unwrap().clone();
    opened.sort();
    assert_eq!(
        opened,
        vec![String::from("ok1.txt"), String::from("ok2.txt")]
    );

    let retry_meta =
        ScanMeta::read(retry.scan_dir.as_ref().expect("retry_dir")).expect("retry meta");
    assert_eq!(
        retry_meta.retry_of_scan_ulid.as_deref(),
        Some(scan1_ulid.as_str())
    );

    // Verify the errored URI in retry is strictly the one that failed resolve_uri_to_key
    let opened_retry = ws.scan_view().open_scan(&retry_ulid).expect("open retry");
    let err_page = opened_retry.query_objects(&ObjectPageRequest {
        filter: ObjectFilter {
            statuses: vec![ObjectStatus::Errored],
            ..ObjectFilter::default()
        },
        limit: 10,
        ..ObjectPageRequest::default()
    });
    assert_eq!(err_page.rows.len(), 1);
    assert_eq!(err_page.rows[0].uri, "s3://bucket/dir/gone.txt");

    // Verify Affected rows preserved parent total_bytes and expected URIs
    let affected_page = opened_retry.query_objects(&ObjectPageRequest {
        filter: ObjectFilter {
            statuses: vec![ObjectStatus::Affected],
            ..ObjectFilter::default()
        },
        limit: 10,
        ..ObjectPageRequest::default()
    });
    assert_eq!(affected_page.rows.len(), 2);
    for row in &affected_page.rows {
        assert_eq!(row.size, b"ALPHA_2001".len() as u64);
    }

    // Pause + resume of connector retry scan must reconstruct TargetedConnectorDataSource
    // without calling full connector `discover` or opening `clean.txt`!
    let (barrier_ext, first_started_rx, release_tx) = BarrierTextExtractor::new();
    let mut pause_reg = ExtractorRegistry::with_builtin_extractors();
    pause_reg.register(barrier_ext as Arc<dyn FormatExtractor>);

    backend.discover_calls.store(0, Ordering::SeqCst);
    backend.opened_keys.lock().unwrap().clear();

    let retry2_session = start_scan(
        &ws,
        ScanSource::RetryErrored,
        StartScanOptions {
            retry_errored_from_scan: Some(scan1_ulid),
            io_threads: Some(1),
            cpu_threads: Some(1),
            extractor_registry: Some(Arc::new(pause_reg)),
            ..StartScanOptions::default()
        },
    )
    .expect("start paused connector retry");
    let paused_retry_ulid = retry2_session.scan_ulid().expect("retry2 ulid").to_owned();
    first_started_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("1st object in connector retry started");
    retry2_session.pause();
    release_tx.send(()).expect("release worker");
    let retry2_paused = retry2_session.wait().expect("wait paused connector retry");
    assert!(
        matches!(retry2_paused.final_state, ScanLifecycleState::Paused { .. }),
        "expected Paused, got {:?}",
        retry2_paused.final_state
    );

    backend.discover_calls.store(0, Ordering::SeqCst);
    backend.opened_keys.lock().unwrap().clear();

    let retry2_resumed = resume_scan(&ws, &paused_retry_ulid, ResumeScanOptions::default())
        .expect("resume connector retry")
        .wait()
        .expect("wait resumed connector retry");
    assert_eq!(retry2_resumed.final_state, ScanLifecycleState::Completed);
    assert_eq!(
        backend.discover_calls.load(Ordering::SeqCst),
        0,
        "resuming connector retry must use TargetedConnectorDataSource, never full discover()"
    );
    assert!(
        backend
            .opened_keys
            .lock()
            .unwrap()
            .iter()
            .all(|k| k != "clean.txt"),
        "resuming connector retry must never open clean.txt"
    );
    assert_eq!(retry2_resumed.summary.affected_objects, 2);
    assert_eq!(retry2_resumed.summary.clean_objects, 0);
    assert_eq!(retry2_resumed.errored_objects, 1);
}

#[test]
fn retry_errored_from_scan_rejects_stdin_zero_errors_and_source_conflict() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let sk = SigningKey::from_bytes(&[19u8; 32]);
    let _store = setup_workspace_with_packs(
        &ws_dir,
        &sk,
        &[(
            "alpha.adspack",
            "pack-alpha",
            vec![test_cbor_detector("alpha.token", "ALPHA_[0-9]{4}", "high")],
        )],
    );
    let ws = open_ws(&ws_dir);

    // 1. Stdin scan -> retry rejected with InvalidInput
    let stdin_scan = start_scan(
        &ws,
        ScanSource::Reader(Box::new(std::io::Cursor::new(b"ALPHA_1234".to_vec()))),
        StartScanOptions::default(),
    )
    .expect("start stdin")
    .wait()
    .expect("wait stdin");
    let stdin_ulid = stdin_scan.scan_ulid.expect("stdin ulid");
    let err = start_scan(
        &ws,
        ScanSource::RetryErrored,
        StartScanOptions {
            retry_errored_from_scan: Some(stdin_ulid),
            ..StartScanOptions::default()
        },
    )
    .expect_err("retry of stdin scan must fail");
    assert!(
        matches!(err, AppError::InvalidInput(_)),
        "expected InvalidInput, got {err:?}"
    );

    // 2. Clean FS scan (0 Errored objects) -> retry rejected with InvalidInput
    let data_dir = tmp.path().join("clean_dir");
    fs::create_dir_all(&data_dir).expect("mkdir");
    fs::write(data_dir.join("ok.txt"), "ALPHA_1234").expect("write");
    let clean_scan = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir.clone()]),
        StartScanOptions::default(),
    )
    .expect("start clean")
    .wait()
    .expect("wait clean");
    let clean_ulid = clean_scan.scan_ulid.expect("clean ulid");
    let err = start_scan(
        &ws,
        ScanSource::RetryErrored,
        StartScanOptions {
            retry_errored_from_scan: Some(clean_ulid.clone()),
            ..StartScanOptions::default()
        },
    )
    .expect_err("retry with 0 errored objects must fail");
    assert!(
        matches!(err, AppError::InvalidInput(_)),
        "expected InvalidInput, got {err:?}"
    );

    // 3. Conflict: retry_errored_from_scan + manual ScanSource::Fs -> InvalidInput
    let err = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir]),
        StartScanOptions {
            retry_errored_from_scan: Some(clean_ulid),
            ..StartScanOptions::default()
        },
    )
    .expect_err("retry_errored_from_scan + manual ScanSource::Fs must fail");
    assert!(
        matches!(err, AppError::InvalidInput(_)),
        "expected InvalidInput, got {err:?}"
    );

    // 4. ScanSource::RetryErrored without retry_errored_from_scan -> InvalidInput
    let err = start_scan(&ws, ScanSource::RetryErrored, StartScanOptions::default())
        .expect_err("ScanSource::RetryErrored without retry_errored_from_scan must fail");
    assert!(
        matches!(err, AppError::InvalidInput(_)),
        "expected InvalidInput, got {err:?}"
    );

    // 5. Custom source parent scan -> retry rejected with InvalidInput
    struct DummyErrorSource;
    impl DataSource for DummyErrorSource {
        fn source_id(&self) -> &'static str {
            "dummy"
        }
        fn discover(
            &self,
            _cancel: &dyn Fn() -> bool,
            emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            let _ = emit(DiscoveryEvent::Error {
                uri: String::from("dummy://item1"),
                source_id: String::from("dummy"),
                bytes: 10,
                error_kind: ads_sink::ErrorKind::Io,
                message: String::from("boom"),
            });
            Ok(())
        }
        fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            Err(DataSourceError::Io(String::from("nope")))
        }
    }
    let custom_scan = start_scan(
        &ws,
        ScanSource::Custom {
            source: Box::new(DummyErrorSource),
            targets: vec![String::from("dummy://root")],
        },
        StartScanOptions::default(),
    )
    .expect("start custom")
    .wait()
    .expect("wait custom");
    let custom_ulid = custom_scan.scan_ulid.expect("custom ulid");
    let err = start_scan(
        &ws,
        ScanSource::RetryErrored,
        StartScanOptions {
            retry_errored_from_scan: Some(custom_ulid),
            ..StartScanOptions::default()
        },
    )
    .expect_err("retry of Custom source must fail");
    assert!(
        matches!(err, AppError::InvalidInput(_)),
        "expected InvalidInput, got {err:?}"
    );
}

#[test]
fn resume_scan_applies_explicit_ocr_enabled_with_custom_extractor_registry() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws_ocr_explicit_reg");
    let sk = SigningKey::from_bytes(&[21u8; 32]);
    let _store = setup_workspace_with_packs(
        &ws_dir,
        &sk,
        &[(
            "alpha.adspack",
            "pack-alpha",
            vec![test_cbor_detector("alpha.token", "ALPHA_[0-9]{4}", "high")],
        )],
    );
    let ws = open_ws(&ws_dir);

    let data_dir = tmp.path().join("corpus");
    fs::create_dir_all(&data_dir).expect("mkdir");
    fs::write(data_dir.join("a_1.txt"), "ALPHA_1111").expect("write a_1");
    fs::write(data_dir.join("b_2.txt"), "ALPHA_2222").expect("write b_2");

    // Start & pause scan after 1st file.
    let (barrier_ext, first_started_rx, release_tx) = BarrierTextExtractor::new();
    let mut pause_reg = ExtractorRegistry::with_builtin_extractors();
    pause_reg.register(barrier_ext as Arc<dyn FormatExtractor>);
    let paused = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir.clone()]),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            extractor_registry: Some(Arc::new(pause_reg)),
            ..StartScanOptions::default()
        },
    )
    .expect("start paused");
    let paused_ulid = paused.scan_ulid().expect("ulid").to_owned();
    first_started_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("1st file started");
    paused.pause();
    release_tx.send(()).expect("release");
    let paused_out = paused.wait().expect("wait paused");
    assert!(matches!(
        paused_out.final_state,
        ScanLifecycleState::Paused { .. }
    ));

    // 1. Resume with explicit registry that has NO OCR extractor + ocr_enabled = Some(true) -> PluginNotFound
    let reg_no_ocr = Arc::new(ExtractorRegistry::with_builtin_extractors());
    let err = resume_scan(
        &ws,
        &paused_ulid,
        ResumeScanOptions {
            extractor_registry: Some(reg_no_ocr),
            ocr_enabled: Some(true),
            ..ResumeScanOptions::default()
        },
    )
    .expect_err("explicit extractor_registry without OCR + ocr_enabled=Some(true) must fail");
    assert!(
        matches!(err, AppError::PluginNotFound { .. }),
        "expected PluginNotFound, got {err:?}"
    );

    // 2. Resume with explicit registry that HAS an OCR extractor + ocr_enabled = Some(false) -> OCR NOT called!
    let ocr_calls = Arc::new(AtomicUsize::new(0));
    let mut reg_with_ocr = ExtractorRegistry::with_builtin_extractors();
    reg_with_ocr.register(Arc::new(CountingOcrExtractor {
        calls: Arc::clone(&ocr_calls),
    }));
    let resumed_off = resume_scan(
        &ws,
        &paused_ulid,
        ResumeScanOptions {
            extractor_registry: Some(Arc::new(reg_with_ocr)),
            ocr_enabled: Some(false),
            ..ResumeScanOptions::default()
        },
    )
    .expect("resume with explicit registry + ocr_enabled=Some(false)")
    .wait()
    .expect("wait resumed");
    assert_eq!(resumed_off.final_state, ScanLifecycleState::Completed);
    assert_eq!(
        ocr_calls.load(Ordering::SeqCst),
        0,
        "explicit ocr_enabled=Some(false) must strip OCR extractors from explicit extractor_registry"
    );

    // 3. Another paused scan: resume with explicit registry that HAS an OCR extractor + ocr_enabled = Some(true) -> OCR IS called!
    let (barrier_ext2, first_started_rx2, release_tx2) = BarrierTextExtractor::new();
    let mut pause_reg2 = ExtractorRegistry::with_builtin_extractors();
    pause_reg2.register(barrier_ext2 as Arc<dyn FormatExtractor>);
    let paused2 = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir]),
        StartScanOptions {
            ocr_enabled: Some(false),
            io_threads: Some(1),
            cpu_threads: Some(1),
            extractor_registry: Some(Arc::new(pause_reg2)),
            ..StartScanOptions::default()
        },
    )
    .expect("start paused2");
    let second_ulid = paused2.scan_ulid().expect("ulid2").to_owned();
    first_started_rx2
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("1st file started");
    paused2.pause();
    release_tx2.send(()).expect("release2");
    let second_paused_out = paused2.wait().expect("wait paused2");
    assert!(matches!(
        second_paused_out.final_state,
        ScanLifecycleState::Paused { .. }
    ));

    let ocr_calls2 = Arc::new(AtomicUsize::new(0));
    let mut reg_with_ocr2 = ExtractorRegistry::with_builtin_extractors();
    reg_with_ocr2.register(Arc::new(CountingOcrExtractor {
        calls: Arc::clone(&ocr_calls2),
    }));
    let resumed_on = resume_scan(
        &ws,
        &second_ulid,
        ResumeScanOptions {
            extractor_registry: Some(Arc::new(reg_with_ocr2)),
            ocr_enabled: Some(true),
            ..ResumeScanOptions::default()
        },
    )
    .expect("resume with explicit registry + ocr_enabled=Some(true)")
    .wait()
    .expect("wait resumed2");
    assert_eq!(resumed_on.final_state, ScanLifecycleState::Completed);
    assert!(
        ocr_calls2.load(Ordering::SeqCst) >= 1,
        "explicit ocr_enabled=Some(true) with explicit OCR registry must run OCR extractor"
    );

    // 4. Caller control: explicit registry WITH OCR + ocr_enabled = None on a scan whose
    //    spec.ocr_enabled == Some(false) must NOT strip the caller's explicit OCR extractor.
    let (barrier_ext3, first_started_rx3, release_tx3) = BarrierTextExtractor::new();
    let mut pause_reg3 = ExtractorRegistry::with_builtin_extractors();
    pause_reg3.register(barrier_ext3 as Arc<dyn FormatExtractor>);
    let paused3 = start_scan(
        &ws,
        ScanSource::fs_paths(vec![tmp.path().join("corpus")]),
        StartScanOptions {
            ocr_enabled: Some(false),
            io_threads: Some(1),
            cpu_threads: Some(1),
            extractor_registry: Some(Arc::new(pause_reg3)),
            ..StartScanOptions::default()
        },
    )
    .expect("start paused3");
    let third_ulid = paused3.scan_ulid().expect("ulid3").to_owned();
    first_started_rx3
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("1st file started");
    paused3.pause();
    release_tx3.send(()).expect("release3");
    let third_paused_out = paused3.wait().expect("wait paused3");
    assert!(matches!(
        third_paused_out.final_state,
        ScanLifecycleState::Paused { .. }
    ));

    let ocr_calls3 = Arc::new(AtomicUsize::new(0));
    let mut reg_with_ocr3 = ExtractorRegistry::with_builtin_extractors();
    reg_with_ocr3.register(Arc::new(CountingOcrExtractor {
        calls: Arc::clone(&ocr_calls3),
    }));
    let resumed_caller_control = resume_scan(
        &ws,
        &third_ulid,
        ResumeScanOptions {
            extractor_registry: Some(Arc::new(reg_with_ocr3)),
            ocr_enabled: None,
            ..ResumeScanOptions::default()
        },
    )
    .expect("resume with explicit registry + ocr_enabled=None")
    .wait()
    .expect("wait resumed3");
    assert_eq!(
        resumed_caller_control.final_state,
        ScanLifecycleState::Completed
    );
    assert!(
        ocr_calls3.load(Ordering::SeqCst) >= 1,
        "explicit extractor_registry with ocr_enabled=None must preserve caller's OCR extractor even when spec.ocr_enabled=Some(false)"
    );
}

#[test]
fn resume_scan_with_all_packs_disabled_preserves_zero_packs_when_new_pack_added() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws_zero_packs_resume");
    let sk = SigningKey::from_bytes(&[22u8; 32]);
    let store = setup_workspace_with_packs(
        &ws_dir,
        &sk,
        &[(
            "alpha.adspack",
            "pack-alpha",
            vec![test_cbor_detector("alpha.token", "ALPHA_[0-9]{4}", "high")],
        )],
    );
    // Add a user signature so the scan has an active rule even with all packs disabled.
    store
        .save_profile(&ScanProfileConfig {
            user_signatures: vec![UserSignatureConfig {
                key: String::from("custom.secret"),
                literal: String::from("MY_SECRET_TOKEN"),
                severity: Severity::High,
                boundary_mode: UserSigBoundarySetting::Substring,
                case_insensitive: false,
                mask_default: MaskConfig::redact('*'),
                enabled: true,
            }],
            ..ScanProfileConfig::default()
        })
        .expect("save profile with user signature");

    let ws = open_ws(&ws_dir);

    let data_dir = tmp.path().join("corpus");
    fs::create_dir_all(&data_dir).expect("mkdir");
    fs::write(
        data_dir.join("a_1.txt"),
        "MY_SECRET_TOKEN ALPHA_1111 BETA_1111",
    )
    .expect("write a_1");
    fs::write(
        data_dir.join("b_2.txt"),
        "MY_SECRET_TOKEN ALPHA_2222 BETA_2222",
    )
    .expect("write b_2");

    let (barrier_ext, first_started_rx, release_tx) = BarrierTextExtractor::new();
    let mut pause_reg = ExtractorRegistry::with_builtin_extractors();
    pause_reg.register(barrier_ext as Arc<dyn FormatExtractor>);

    let paused = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir]),
        StartScanOptions {
            disabled_packs: vec![String::from("pack-alpha")],
            io_threads: Some(1),
            cpu_threads: Some(1),
            extractor_registry: Some(Arc::new(pause_reg)),
            ..StartScanOptions::default()
        },
    )
    .expect("start scan with all packs disabled");
    let paused_ulid = paused.scan_ulid().expect("ulid").to_owned();
    first_started_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("1st file started");
    paused.pause();
    release_tx.send(()).expect("release");
    let paused_out = paused.wait().expect("wait paused");
    assert!(matches!(
        paused_out.final_state,
        ScanLifecycleState::Paused { .. }
    ));

    let pre_fp = ws
        .scan_view()
        .open_scan(&paused_ulid)
        .expect("open paused")
        .meta()
        .plan_fingerprint;

    // Add a brand new .adspack to workspace and reload plan before resume_scan!
    let beta_bytes = build_signed_pack(
        &sk,
        "pack-beta",
        &[test_cbor_detector("beta.token", "BETA_[0-9]{4}", "high")],
    );
    fs::write(ws.paths().packs_dir().join("beta.adspack"), beta_bytes).expect("write beta pack");
    ws.reload_plan(None, None).expect("reload plan with beta");

    // Resume MUST keep 0 active packs, preserve the exact plan_fingerprint, and only match user rule!
    let resumed_out = resume_scan(&ws, &paused_ulid, ResumeScanOptions::default())
        .expect("resume_scan must preserve 0 active packs despite new pack in workspace")
        .wait()
        .expect("wait resumed");
    assert_eq!(resumed_out.final_state, ScanLifecycleState::Completed);
    let post_fp = ws
        .scan_view()
        .open_scan(&paused_ulid)
        .expect("open resumed")
        .meta()
        .plan_fingerprint;
    assert_eq!(post_fp, pre_fp);
    assert_eq!(
        resumed_out.summary.total_occurrences, 2,
        "only custom.secret should match across both files, never pack-alpha or pack-beta"
    );
}

#[test]
fn legacy_scan_spec_without_packs_snapshot_and_with_disabled_pack_keeps_active_pack_on_resume() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws_legacy_disabled_pack");
    let sk = SigningKey::from_bytes(&[23u8; 32]);
    let _store = setup_workspace_with_packs(
        &ws_dir,
        &sk,
        &[
            (
                "alpha.adspack",
                "pack-alpha",
                vec![test_cbor_detector("alpha.token", "ALPHA_[0-9]{4}", "high")],
            ),
            (
                "beta.adspack",
                "pack-beta",
                vec![test_cbor_detector("beta.token", "BETA_[0-9]{4}", "high")],
            ),
        ],
    );
    let ws = open_ws(&ws_dir);

    let data_dir = tmp.path().join("corpus");
    fs::create_dir_all(&data_dir).expect("mkdir");
    fs::write(data_dir.join("a_1.txt"), "ALPHA_1111 BETA_1111").expect("write a_1");
    fs::write(data_dir.join("b_2.txt"), "ALPHA_2222 BETA_2222").expect("write b_2");

    let (barrier_ext, first_started_rx, release_tx) = BarrierTextExtractor::new();
    let mut pause_reg = ExtractorRegistry::with_builtin_extractors();
    pause_reg.register(barrier_ext as Arc<dyn FormatExtractor>);

    let paused = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir]),
        StartScanOptions {
            disabled_packs: vec![String::from("pack-alpha")],
            io_threads: Some(1),
            cpu_threads: Some(1),
            extractor_registry: Some(Arc::new(pause_reg)),
            ..StartScanOptions::default()
        },
    )
    .expect("start scan with pack-alpha disabled");
    let paused_ulid = paused.scan_ulid().expect("ulid").to_owned();
    first_started_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("1st file started");
    paused.pause();
    release_tx.send(()).expect("release");
    let paused_out = paused.wait().expect("wait paused");
    assert!(matches!(
        paused_out.final_state,
        ScanLifecycleState::Paused { .. }
    ));

    // Simulate a legacy scan_spec.json that predates `packs_snapshot` (empty `packs_snapshot`,
    // non-empty `disabled_packs`, while `pack-beta` detectors are present in `detector_manifest`).
    let mut spec = ws.store().load_scan_spec(&paused_ulid).expect("load spec");
    spec.packs_snapshot.clear();
    ws.store()
        .save_scan_spec(&paused_ulid, &spec)
        .expect("save legacy spec");

    let resumed = resume_scan(&ws, &paused_ulid, ResumeScanOptions::default())
        .expect("legacy spec with active pack in detector_manifest must resume cleanly")
        .wait()
        .expect("wait resumed");
    assert_eq!(resumed.final_state, ScanLifecycleState::Completed);
    assert_eq!(
        resumed.summary.total_occurrences, 2,
        "pack-beta must remain active across both files"
    );
}

#[test]
fn retry_errored_with_all_packs_disabled_preserves_zero_packs_when_new_pack_added() {
    struct FailOnceExtractor {
        should_fail: Arc<AtomicBool>,
    }

    impl FormatExtractor for FailOnceExtractor {
        fn capabilities(&self) -> ExtractorCapabilities {
            let mut caps =
                ExtractorCapabilities::new("test.fail_once", "text", ExtractorTier::BuiltinFast);
            caps.priority = 1;
            caps
        }

        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info.effective_extension() == Some("txt") {
                ProbeMatch::ContainerSpecialized
            } else {
                ProbeMatch::None
            }
        }

        fn extract(
            &self,
            input: &mut ExtractInput<'_>,
            _ctx: &ExtractContext<'_>,
            emitter: &mut AttemptEmitter<'_>,
        ) -> Result<ExtractOutcome, ExtractError> {
            if self.should_fail.load(Ordering::SeqCst) {
                return Err(ExtractError::Io(String::from("transient error")));
            }
            let mut buf = Vec::new();
            input.read_to_end(&mut buf)?;
            let text = String::from_utf8_lossy(&buf);
            emitter.emit(ExtractEvent::TextChunk {
                text: Cow::Borrowed(&text),
                locator_segments: Vec::new(),
                base_offset: Some(0),
                encoding: Some(String::from("utf-8")),
                offset_map: None,
            })?;
            Ok(ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: Some(String::from("text")),
            })
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws_retry_zero_packs");
    let sk = SigningKey::from_bytes(&[24u8; 32]);
    let store = setup_workspace_with_packs(
        &ws_dir,
        &sk,
        &[(
            "alpha.adspack",
            "pack-alpha",
            vec![test_cbor_detector("alpha.token", "ALPHA_[0-9]{4}", "high")],
        )],
    );
    store
        .save_profile(&ScanProfileConfig {
            user_signatures: vec![UserSignatureConfig {
                key: String::from("custom.secret"),
                literal: String::from("MY_SECRET_TOKEN"),
                severity: Severity::High,
                boundary_mode: UserSigBoundarySetting::Substring,
                case_insensitive: false,
                mask_default: MaskConfig::redact('*'),
                enabled: true,
            }],
            ..ScanProfileConfig::default()
        })
        .expect("save profile");
    let ws = open_ws(&ws_dir);

    let data_dir = tmp.path().join("corpus");
    fs::create_dir_all(&data_dir).expect("mkdir");
    fs::write(
        data_dir.join("doc.txt"),
        "MY_SECRET_TOKEN ALPHA_1111 BETA_1111",
    )
    .expect("write");

    let should_fail = Arc::new(AtomicBool::new(true));
    let mut reg = ExtractorRegistry::with_builtin_extractors();
    reg.register(Arc::new(FailOnceExtractor {
        should_fail: Arc::clone(&should_fail),
    }));

    let parent = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir]),
        StartScanOptions {
            disabled_packs: vec![String::from("pack-alpha")],
            io_threads: Some(1),
            cpu_threads: Some(1),
            extractor_registry: Some(Arc::new(reg)),
            ..StartScanOptions::default()
        },
    )
    .expect("start parent scan")
    .wait()
    .expect("wait parent");
    let parent_ulid = parent.scan_ulid.expect("parent ulid");
    assert_eq!(parent.errored_objects, 1);

    // Add a brand new .adspack to workspace and reload before RetryErrored!
    let beta_bytes = build_signed_pack(
        &sk,
        "pack-beta",
        &[test_cbor_detector("beta.token", "BETA_[0-9]{4}", "high")],
    );
    fs::write(ws.paths().packs_dir().join("beta.adspack"), beta_bytes).expect("write beta pack");
    ws.reload_plan(None, None).expect("reload plan with beta");

    should_fail.store(false, Ordering::SeqCst);
    let mut ok_reg = ExtractorRegistry::with_builtin_extractors();
    ok_reg.register(Arc::new(FailOnceExtractor {
        should_fail: Arc::clone(&should_fail),
    }));
    let retry_out = start_scan(
        &ws,
        ScanSource::RetryErrored,
        StartScanOptions {
            retry_errored_from_scan: Some(parent_ulid),
            io_threads: Some(1),
            cpu_threads: Some(1),
            extractor_registry: Some(Arc::new(ok_reg)),
            ..StartScanOptions::default()
        },
    )
    .expect("start retry scan")
    .wait()
    .expect("wait retry");
    assert_eq!(retry_out.final_state, ScanLifecycleState::Completed);
    assert_eq!(
        retry_out.summary.total_occurrences, 1,
        "RetryErrored with 0 active packs must only match custom.secret, never newly added pack-beta"
    );
}
