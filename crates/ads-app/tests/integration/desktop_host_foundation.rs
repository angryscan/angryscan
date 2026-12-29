#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, mpsc};

use ads_app::{
    AllowlistConfig, AllowlistValueEntry, AppError, AppErrorCode, ConnectionConfig,
    ConnectionService, ConnectorFactory, InMemoryKeystoreBackend, JobConfig, KeyLookup, KeySource,
    ObjectFilter, ObjectPageRequest, ReadPlan, ResumeScanOptions, RevealContextOptions,
    ScanLifecycleState, ScanProfileConfig, ScanSource, Severity, StartScanOptions, TrustConfig,
    Workspace, WorkspaceOpenOptions, WorkspaceStore, prepare_scan_from_job, resume_scan,
    start_scan,
};
use ads_config::{
    CONFIG_SCHEMA_VERSION, ConfigError, KeyProviderSetting, MemoryProfileSetting,
    SCAN_SPEC_SCHEMA_VERSION, ScanSpec, ScanSpecSource, ScanTrigger, SecretRef, WorkspaceConfig,
    encode_hex_32,
};
use ads_flow::{DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent, OpenedObject};
use ads_pack::{ADSPACK_MAGIC, compute_pack_key_id};
use ads_plugin_runtime::PluginConnectorAdapter;
use ads_store::ScanStore;
use ads_types::SourceFingerprint;
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tempfile::TempDir;

fn test_cbor_detector(key: &str, category: &str, pattern: &str, severity: &str) -> ciborium::Value {
    cbor!({
        "key" => key,
        "version" => "1.0.0",
        "severity" => severity,
        "category" => category,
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

fn setup_workspace_with_default_pack(ws_dir: &Path, sk: &SigningKey) -> WorkspaceStore {
    let store = WorkspaceStore::portable(ws_dir);
    store.init_dirs().expect("init dirs");
    store
        .save_trust(&TrustConfig {
            schema_version: CONFIG_SCHEMA_VERSION,
            use_builtin_keys: false,
            trusted_pubkeys: vec![hex::encode(sk.verifying_key().as_bytes())],
        })
        .expect("save trust");

    let pack_bytes = build_signed_pack(
        sk,
        "pack-foundation",
        &[
            test_cbor_detector("test.pii.medium", "pii", "MED-[0-9]{4}", "medium"),
            test_cbor_detector("test.secret.high", "secret", "HIGH-[0-9]{4}", "high"),
        ],
    );
    fs::write(
        store.paths().packs_dir().join("foundation.adspack"),
        &pack_bytes,
    )
    .expect("write pack");
    store
}

struct GateDataSource {
    started_tx: std::sync::Mutex<Option<mpsc::Sender<()>>>,
    release_rx: std::sync::Mutex<Option<mpsc::Receiver<()>>>,
    payload: Vec<u8>,
}

impl DataSource for GateDataSource {
    fn source_id(&self) -> &'static str {
        "gate-test"
    }

    fn discover(
        &self,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        if let Some(tx) = self.started_tx.lock().expect("lock started_tx").take() {
            let _ = tx.send(());
        }
        if let Some(rx) = self.release_rx.lock().expect("lock release_rx").take() {
            let _ = rx.recv();
        }
        if cancel() {
            return Err(DataSourceError::Cancelled);
        }
        let obj = DiscoveredObject {
            uri: String::from("gate://in-flight.txt"),
            source_id: String::from("gate-test"),
            file_name: Some(String::from("in-flight.txt")),
            extension: Some(String::from("txt")),
            mime_hint: Some(String::from("text/plain")),
            total_bytes: self.payload.len() as u64,
            source_fingerprint: Some(SourceFingerprint::default()),
            opaque_key: String::from("in-flight.txt"),
        };
        let _ = emit(DiscoveryEvent::Object(obj));
        Ok(())
    }

    fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        Ok(OpenedObject::RandomAccess(Arc::new(self.payload.clone())))
    }
}

#[test]
fn open_locked_unlock_scan_lock_during_active_session_lifecycle() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let sk = SigningKey::from_bytes(&[41u8; 32]);
    let store = setup_workspace_with_default_pack(&ws_dir, &sk);

    let cfg = WorkspaceConfig {
        locale: String::from("en"),
        key_provider: KeyProviderSetting::Passphrase { meta_path: None },
        ..WorkspaceConfig::default()
    };
    store.save_config(&cfg).expect("save passphrase config");

    let initial = ads_app::open_workspace_key(&store, Some("correct-passphrase"), None)
        .expect("initialize passphrase key_meta");
    let expected_key_id = *initial.master_key.key_id();

    let ws = Workspace::open_locked(WorkspaceOpenOptions::portable(&ws_dir)).expect("open_locked");
    assert!(!ws.is_unlocked());
    assert!(ws.key_registry().lookup_key(&expected_key_id).is_none());

    let dummy_file = tmp.path().join("sample.txt");
    fs::write(&dummy_file, "HIGH-1234").expect("write dummy");

    let start_err = start_scan(
        &ws,
        ScanSource::fs_paths(vec![dummy_file]),
        StartScanOptions::default(),
    )
    .expect_err("start_scan while locked");
    assert_eq!(start_err.code(), AppErrorCode::PassphraseRequired);
    assert!(matches!(
        start_err,
        AppError::Config(ConfigError::MissingPassphrase)
    ));

    let resume_err = resume_scan(
        &ws,
        "01JTESTLOCKED0000000000001",
        ResumeScanOptions::default(),
    )
    .expect_err("resume_scan while locked");
    assert_eq!(resume_err.code(), AppErrorCode::PassphraseRequired);
    assert!(matches!(
        resume_err,
        AppError::Config(ConfigError::MissingPassphrase)
    ));

    let vault_err = ws
        .try_secret_vault()
        .expect_err("try_secret_vault while locked");
    assert_eq!(vault_err.code(), AppErrorCode::PassphraseRequired);
    assert!(matches!(
        vault_err,
        AppError::Config(ConfigError::MissingPassphrase)
    ));

    let plan_before = ws.plan();
    let state_before = ws.plan_state();

    let wrong_err = ws
        .unlock_keys(Some("wrong-passphrase"), None)
        .expect_err("wrong passphrase");
    assert_eq!(wrong_err.code(), AppErrorCode::WrongPassphrase);
    assert!(!ws.is_unlocked());

    let key_source = ws
        .unlock_keys(Some("correct-passphrase"), None)
        .expect("unlock with correct passphrase");
    assert_eq!(key_source, KeySource::ExplicitPassphrase);
    assert!(ws.is_unlocked());
    assert!(ws.key_registry().lookup_key(&expected_key_id).is_some());
    assert!(Arc::ptr_eq(&plan_before, &ws.plan()));
    assert!(Arc::ptr_eq(&state_before, &ws.plan_state()));

    // Start a scan and call lock_keys() while the ScanSession is actively running.
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let gate_source = GateDataSource {
        started_tx: std::sync::Mutex::new(Some(started_tx)),
        release_rx: std::sync::Mutex::new(Some(release_rx)),
        payload: b"MED-1001 HIGH-2002".to_vec(),
    };
    let session = start_scan(
        &ws,
        ScanSource::Custom {
            source: Box::new(gate_source),
            targets: vec![String::from("gate://in-flight.txt")],
        },
        StartScanOptions::default(),
    )
    .expect("start gated scan");

    started_rx
        .recv()
        .expect("coordinator entered discover while in-flight");

    ws.lock_keys().expect("lock_keys while scan is running");
    assert!(!ws.is_unlocked());
    assert!(ws.key_registry().lookup_key(&expected_key_id).is_none());
    ws.lock_keys().expect("second lock_keys is idempotent");

    release_tx.send(()).expect("release gated scan");
    let outcome = session.wait().expect("wait active scan after lock_keys");
    assert_eq!(outcome.final_state, ScanLifecycleState::Completed);
    assert_eq!(outcome.summary.affected_objects, 1);
    assert_eq!(outcome.summary.total_occurrences, 2);
}

#[test]
fn lock_keys_rejects_auto_and_key_file_workspaces_preserving_unlocked_state() {
    let tmp = TempDir::new().expect("tempdir");

    // 1. Auto workspace
    let auto_dir = tmp.path().join("ws_auto");
    let mut auto_opts = WorkspaceOpenOptions::portable(&auto_dir);
    auto_opts.init_dirs = true;
    auto_opts.keystore_backend = Some(Box::new(InMemoryKeystoreBackend::new()));
    let ws_auto = Workspace::open(auto_opts).expect("open auto workspace");
    assert!(ws_auto.is_unlocked());
    let auto_key_id = ws_auto.active_key_id_opt().expect("auto key_id");

    let err_auto = ws_auto.lock_keys().expect_err("lock_keys on Auto");
    assert!(matches!(err_auto, AppError::InvalidInput(_)));
    assert!(ws_auto.is_unlocked());
    assert!(ws_auto.key_registry().lookup_key(&auto_key_id).is_some());

    // 2. KeyFile workspace
    let kf_dir = tmp.path().join("ws_keyfile");
    let kf_store = WorkspaceStore::portable(&kf_dir);
    kf_store.init_dirs().expect("init keyfile dirs");
    let key_file_path = tmp.path().join("master.key");
    fs::write(&key_file_path, encode_hex_32(&[0x5Au8; 32])).expect("write key file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_file_path, fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 key file");
    }
    kf_store
        .save_config(&WorkspaceConfig {
            key_provider: KeyProviderSetting::KeyFile {
                path: key_file_path,
            },
            ..WorkspaceConfig::default()
        })
        .expect("save keyfile config");
    let ws_kf =
        Workspace::open(WorkspaceOpenOptions::portable(&kf_dir)).expect("open keyfile workspace");
    assert!(ws_kf.is_unlocked());
    let kf_key_id = ws_kf.active_key_id_opt().expect("keyfile key_id");

    let err_kf = ws_kf.lock_keys().expect_err("lock_keys on KeyFile");
    assert!(matches!(err_kf, AppError::InvalidInput(_)));
    assert!(ws_kf.is_unlocked());
    assert!(ws_kf.key_registry().lookup_key(&kf_key_id).is_some());
}

#[test]
fn reload_config_updates_config_and_localizer_and_preserves_locale_override() {
    let tmp = TempDir::new().expect("tempdir");
    let sk = SigningKey::from_bytes(&[42u8; 32]);

    // 1. Without locale_override: config + localizer both update atomically without reloading packs.
    let ws_dir = tmp.path().join("ws_no_override");
    let store = setup_workspace_with_default_pack(&ws_dir, &sk);
    store
        .save_config(&WorkspaceConfig {
            locale: String::from("ru"),
            memory_profile: MemoryProfileSetting::Balanced,
            ..WorkspaceConfig::default()
        })
        .expect("save initial config");

    let mut opts = WorkspaceOpenOptions::portable(&ws_dir);
    opts.keystore_backend = Some(Box::new(InMemoryKeystoreBackend::new()));
    let ws = Workspace::open(opts).expect("open workspace");
    assert_eq!(ws.config().locale, "ru");
    assert_eq!(ws.localizer().locale(), "ru");
    assert_eq!(ws.config().memory_profile, MemoryProfileSetting::Balanced);
    let state_before = ws.plan_state();

    store
        .save_config(&WorkspaceConfig {
            locale: String::from("en"),
            memory_profile: MemoryProfileSetting::Quiet,
            ..WorkspaceConfig::default()
        })
        .expect("save updated config");
    let reloaded = ws.reload_config().expect("reload_config");
    assert_eq!(reloaded.locale, "en");
    assert_eq!(reloaded.memory_profile, MemoryProfileSetting::Quiet);
    assert_eq!(ws.config().locale, "en");
    assert_eq!(ws.config().memory_profile, MemoryProfileSetting::Quiet);
    assert_eq!(ws.localizer().locale(), "en");
    assert!(Arc::ptr_eq(&state_before, &ws.plan_state()));

    // 2. With locale_override: both unlock_keys() and reload_config() preserve locale_override.
    let ov_dir = tmp.path().join("ws_override");
    let ov_store = setup_workspace_with_default_pack(&ov_dir, &sk);
    ov_store
        .save_config(&WorkspaceConfig {
            locale: String::from("en"),
            memory_profile: MemoryProfileSetting::Balanced,
            key_provider: KeyProviderSetting::Passphrase { meta_path: None },
            ..WorkspaceConfig::default()
        })
        .expect("save passphrase config");
    ads_app::open_workspace_key(&ov_store, Some("override-pass"), None).expect("init key");

    let mut ov_opts = WorkspaceOpenOptions::portable(&ov_dir);
    ov_opts.locale_override = Some(String::from("ru"));
    let ws_ov = Workspace::open_locked(ov_opts).expect("open_locked with override");
    let ov_state_before = ws_ov.plan_state();
    assert_eq!(ws_ov.localizer().locale(), "ru");

    ws_ov
        .unlock_keys(Some("override-pass"), None)
        .expect("unlock_keys preserves locale_override");
    assert_eq!(ws_ov.localizer().locale(), "ru");
    assert!(Arc::ptr_eq(&ov_state_before, &ws_ov.plan_state()));

    ov_store
        .save_config(&WorkspaceConfig {
            locale: String::from("en"),
            memory_profile: MemoryProfileSetting::Quiet,
            key_provider: KeyProviderSetting::Passphrase { meta_path: None },
            ..WorkspaceConfig::default()
        })
        .expect("save updated passphrase config");
    ws_ov
        .reload_config()
        .expect("reload_config preserves locale_override");
    assert_eq!(ws_ov.config().memory_profile, MemoryProfileSetting::Quiet);
    assert_eq!(ws_ov.localizer().locale(), "ru");
    assert!(Arc::ptr_eq(&ov_state_before, &ws_ov.plan_state()));
}

#[test]
fn per_scan_profile_selector_job_profile_and_retry_precedence() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let sk = SigningKey::from_bytes(&[43u8; 32]);
    let store = setup_workspace_with_default_pack(&ws_dir, &sk);

    let default_profile = ScanProfileConfig::default();
    let strict_profile = ScanProfileConfig {
        id: String::from("strict"),
        min_severity: Some(Severity::High),
        ..ScanProfileConfig::default()
    };
    store
        .save_profile(&default_profile)
        .expect("save default profile");
    store
        .save_profile(&strict_profile)
        .expect("save strict profile");

    let mut opts = WorkspaceOpenOptions::portable(&ws_dir);
    opts.keystore_backend = Some(Box::new(InMemoryKeystoreBackend::new()));
    let ws = Workspace::open(opts).expect("open workspace");
    assert_eq!(ws.active_profile().id, "default");
    let ws_fp = ws.plan_fingerprint();

    let corpus_dir = tmp.path().join("corpus");
    fs::create_dir_all(&corpus_dir).expect("mkdir corpus");
    let doc_path = corpus_dir.join("doc.txt");
    fs::write(&doc_path, "MED-1111\nHIGH-2222\n").expect("write doc");

    // 1. start_scan with profile_selector = Some("strict") applies strict without mutating workspace.active_profile().
    let strict_outcome = start_scan(
        &ws,
        ScanSource::fs_paths(vec![doc_path.clone()]),
        StartScanOptions {
            profile_selector: Some(String::from("strict")),
            ..StartScanOptions::default()
        },
    )
    .expect("start strict scan")
    .wait()
    .expect("wait strict scan");
    assert_eq!(strict_outcome.final_state, ScanLifecycleState::Completed);
    assert_eq!(strict_outcome.summary.total_occurrences, 1);
    assert_eq!(ws.active_profile().id, "default");
    assert_eq!(ws.plan_fingerprint(), ws_fp);

    let strict_ulid = strict_outcome.scan_ulid.expect("strict ulid");
    let strict_store =
        ScanStore::open_readonly(store.paths().scan_dir(&strict_ulid).unwrap()).expect("open");
    let strict_meta = strict_store.meta();
    assert_eq!(strict_meta.scan_profile, "strict");
    assert_ne!(strict_meta.plan_fingerprint, ws_fp);

    // Baseline scan without profile_selector uses workspace default profile (finds both MED and HIGH).
    let default_outcome = start_scan(
        &ws,
        ScanSource::fs_paths(vec![doc_path.clone()]),
        StartScanOptions::default(),
    )
    .expect("start default scan")
    .wait()
    .expect("wait default scan");
    assert_eq!(default_outcome.summary.total_occurrences, 2);

    // 2. prepare_scan_from_job transfers job.profile into StartScanOptions.profile_selector,
    //    while preserving an explicit caller profile_selector override.
    let job = JobConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("strict_job"),
        targets: vec![doc_path],
        profile: Some(String::from("strict")),
        ..JobConfig::default()
    };
    let (_src, opts_from_job) =
        prepare_scan_from_job(&job, StartScanOptions::default()).expect("prepare from job");
    assert_eq!(opts_from_job.profile_selector.as_deref(), Some("strict"));

    let (_src_ov, opts_override) = prepare_scan_from_job(
        &job,
        StartScanOptions {
            profile_selector: Some(String::from("default")),
            ..StartScanOptions::default()
        },
    )
    .expect("prepare from job with override");
    assert_eq!(opts_override.profile_selector.as_deref(), Some("default"));

    // 3. retry_errored_from_scan + profile_selector: parent_spec.profile_snapshot takes precedence.
    let missing_file = tmp.path().join("initially_missing.txt");
    let parent_outcome = start_scan(
        &ws,
        ScanSource::fs_paths(vec![missing_file.clone()]),
        StartScanOptions {
            profile_selector: Some(String::from("strict")),
            ..StartScanOptions::default()
        },
    )
    .expect("start parent scan with missing file")
    .wait()
    .expect("wait parent scan");
    assert_eq!(parent_outcome.errored_objects, 1);
    let parent_ulid = parent_outcome.scan_ulid.expect("parent ulid");
    let parent_meta = ScanStore::open_readonly(store.paths().scan_dir(&parent_ulid).unwrap())
        .expect("open parent")
        .meta();
    assert_eq!(parent_meta.scan_profile, "strict");

    // Materialize the file with both MED and HIGH tokens, then retry while passing profile_selector = Some("default").
    fs::write(&missing_file, "MED-3333\nHIGH-4444\n").expect("create retried file");
    let retry_outcome = start_scan(
        &ws,
        ScanSource::RetryErrored,
        StartScanOptions {
            retry_errored_from_scan: Some(parent_ulid),
            profile_selector: Some(String::from("default")),
            ..StartScanOptions::default()
        },
    )
    .expect("start retry scan")
    .wait()
    .expect("wait retry scan");
    assert_eq!(retry_outcome.final_state, ScanLifecycleState::Completed);
    assert_eq!(
        retry_outcome.summary.total_occurrences, 1,
        "parent_spec.profile_snapshot (strict) must take precedence over profile_selector"
    );
    let retry_ulid = retry_outcome.scan_ulid.expect("retry ulid");
    let retry_meta = ScanStore::open_readonly(store.paths().scan_dir(&retry_ulid).unwrap())
        .expect("open retry")
        .meta();
    assert_eq!(retry_meta.scan_profile, "strict");
    assert_eq!(retry_meta.plan_fingerprint, parent_meta.plan_fingerprint);
}

#[test]
fn opened_scan_object_findings_with_canonical_indices_matches_scan_view() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let sk = SigningKey::from_bytes(&[44u8; 32]);
    let store = setup_workspace_with_default_pack(&ws_dir, &sk);

    let mut opts = WorkspaceOpenOptions::portable(&ws_dir);
    opts.keystore_backend = Some(Box::new(InMemoryKeystoreBackend::new()));
    let ws = Workspace::open(opts).expect("open workspace");

    let doc_path = tmp.path().join("allowlist_doc.txt");
    fs::write(&doc_path, "MED-1111\nMED-2222\nHIGH-3333\n").expect("write doc");

    let outcome = start_scan(
        &ws,
        ScanSource::fs_paths(vec![doc_path]),
        StartScanOptions::default(),
    )
    .expect("start scan")
    .wait()
    .expect("wait scan");
    let scan_ulid = outcome.scan_ulid.expect("scan_ulid");

    let view = ws.scan_view();
    let opened = view.open_scan(&scan_ulid).expect("open scan");
    let page = opened.query_objects(&ObjectPageRequest {
        filter: ObjectFilter::default(),
        limit: 10,
        ..ObjectPageRequest::default()
    });
    assert_eq!(page.rows.len(), 1);
    let obj_id = page.rows[0].object_id;

    let all_before = opened
        .object_findings_with_canonical_indices(obj_id, true)
        .expect("read all findings");
    assert_eq!(all_before.len(), 3);

    // Suppress the middle finding (index 1) in allowlist.toml.
    let suppressed = &all_before[1].1;
    let key_id_hex = encode_hex_32(&opened.meta().key_id);
    let hmac_hex = encode_hex_32(&suppressed.value_hmac.0);
    store
        .save_allowlist(&AllowlistConfig {
            schema_version: CONFIG_SCHEMA_VERSION,
            ignored_paths: Vec::new(),
            ignored_values: vec![AllowlistValueEntry {
                value_hmac_hex: hmac_hex,
                key_id_hex,
                detector_key: Some(suppressed.detector_key.clone()),
                note: Some(String::from("test suppression")),
                created_at_ns: 1,
            }],
        })
        .expect("save allowlist");

    let opened_filtered = opened
        .object_findings_with_canonical_indices(obj_id, false)
        .expect("opened filtered");
    let view_filtered = view
        .object_findings_with_canonical_indices(&scan_ulid, obj_id, false)
        .expect("view filtered");
    assert_eq!(opened_filtered, view_filtered);
    let filtered_indices: Vec<usize> = opened_filtered.iter().map(|(idx, _)| *idx).collect();
    assert_eq!(filtered_indices, vec![0, 2]);

    let opened_unfiltered = opened
        .object_findings_with_canonical_indices(obj_id, true)
        .expect("opened unfiltered");
    let view_unfiltered = view
        .object_findings_with_canonical_indices(&scan_ulid, obj_id, true)
        .expect("view unfiltered");
    assert_eq!(opened_unfiltered, view_unfiltered);
    let unfiltered_indices: Vec<usize> = opened_unfiltered.iter().map(|(idx, _)| *idx).collect();
    assert_eq!(unfiltered_indices, vec![0, 1, 2]);
}

struct RemoteUriDataSource {
    uri: String,
    payload: Vec<u8>,
}

impl DataSource for RemoteUriDataSource {
    fn source_id(&self) -> &'static str {
        "remote-uri-test"
    }

    fn discover(
        &self,
        _cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        let obj = DiscoveredObject {
            uri: self.uri.clone(),
            source_id: String::from("remote-uri-test"),
            file_name: Some(String::from("secret.txt")),
            extension: Some(String::from("txt")),
            mime_hint: Some(String::from("text/plain")),
            total_bytes: self.payload.len() as u64,
            source_fingerprint: Some(SourceFingerprint::default()),
            opaque_key: String::from("secret.txt"),
        };
        let _ = emit(DiscoveryEvent::Object(obj));
        Ok(())
    }

    fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        Ok(OpenedObject::RandomAccess(Arc::new(self.payload.clone())))
    }
}

struct UnexpectedOpenConnectorFactory;

impl ConnectorFactory for UnexpectedOpenConnectorFactory {
    fn open(
        &self,
        _plugin_id: &str,
        _connection_id: &str,
        _runtime_config_json: &[u8],
    ) -> Result<Arc<PluginConnectorAdapter>, AppError> {
        Err(AppError::InvalidInput(String::from(
            "connector factory open should not be called while workspace vault is locked",
        )))
    }
}

#[test]
fn reveal_with_vault_connector_on_locked_passphrase_workspace_returns_passphrase_required() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws_locked_vault_connector");
    let sk = SigningKey::from_bytes(&[45u8; 32]);
    let store = setup_workspace_with_default_pack(&ws_dir, &sk);

    store
        .save_config(&WorkspaceConfig {
            locale: String::from("en"),
            key_provider: KeyProviderSetting::Passphrase { meta_path: None },
            ..WorkspaceConfig::default()
        })
        .expect("save passphrase config");

    ads_app::open_workspace_key(&store, Some("vault-pass"), None)
        .expect("initialize passphrase key_meta");

    let mut secrets = BTreeMap::new();
    secrets.insert(
        String::from("token"),
        SecretRef::Vault {
            key: String::from("connector_api_token"),
        },
    );
    let conn = ConnectionConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("conn-vault"),
        name: None,
        description: None,
        plugin_id: String::from("org.angryscan.vault-mock"),
        config: BTreeMap::new(),
        secrets,
    };
    ConnectionService::new(&store)
        .create(&conn)
        .expect("create vault connection");

    let mut open_opts = WorkspaceOpenOptions::portable(&ws_dir);
    open_opts.passphrase = Some(String::from("vault-pass").into());
    open_opts.connector_factories.insert(
        String::from("org.angryscan.vault-mock"),
        Arc::new(UnexpectedOpenConnectorFactory),
    );
    let ws = Workspace::open(open_opts).expect("open unlocked passphrase workspace");

    let outcome = start_scan(
        &ws,
        ScanSource::Custom {
            source: Box::new(RemoteUriDataSource {
                uri: String::from("s3://corp-bucket/secret.txt"),
                payload: b"HIGH-7777".to_vec(),
            }),
            targets: vec![String::from("s3://corp-bucket/secret.txt")],
        },
        StartScanOptions::default(),
    )
    .expect("start remote scan")
    .wait()
    .expect("wait remote scan");
    let scan_ulid = outcome.scan_ulid.expect("scan_ulid");

    let spec = ScanSpec {
        schema_version: SCAN_SPEC_SCHEMA_VERSION,
        source: ScanSpecSource::Connector {
            plugin_id: String::from("org.angryscan.vault-mock"),
            connection_id: String::from("conn-vault"),
            config_redacted: serde_json::json!({ "bucket": "corp-bucket" }),
            scope_override: None,
            exclude_globs: Vec::new(),
        },
        profile_snapshot: ws.active_profile(),
        packs_snapshot: Vec::new(),
        untrusted_packs_allowed: false,
        read_plan: ReadPlan::Full,
        include_raw_values: false,
        store_context_radius: None,
        object_stall_timeout_secs: None,
        distinct_spill_threshold_bytes: 1024,
        job_id: None,
        trigger: ScanTrigger::Manual,
        disabled_packs: Vec::new(),
        ocr_enabled: None,
        load_profile: None,
    };
    ws.store()
        .save_scan_spec(&scan_ulid, &spec)
        .expect("save connector scan_spec.json");

    let scan_store = ScanStore::open_readonly(ws.paths().scan_dir(&scan_ulid).unwrap()).unwrap();
    let finding = scan_store
        .read_object_findings(1)
        .expect("read findings")
        .into_iter()
        .next()
        .expect("at least one finding");

    // Lock keys and verify open_scan_connector propagates PassphraseRequired rather than CredentialRequired.
    ws.lock_keys().expect("lock_keys");
    assert!(!ws.is_unlocked());

    let reveal_err = ws
        .reveal_service()
        .reveal_finding_in_scan(&scan_ulid, 1, &finding, &RevealContextOptions::default())
        .expect_err("reveal with vault connector while locked must fail");
    assert_eq!(
        reveal_err.code(),
        AppErrorCode::PassphraseRequired,
        "expected PassphraseRequired, got: {reveal_err:?}"
    );
    assert!(
        matches!(reveal_err, AppError::Config(ConfigError::MissingPassphrase)),
        "expected AppError::Config(ConfigError::MissingPassphrase), got: {reveal_err:?}"
    );
}
