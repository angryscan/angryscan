#![allow(clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use ads_app::{
    AppError, AppErrorCode, ConfigError, InMemoryKeystoreBackend, SafeAppError, ScanEvent,
    ScanLifecycleState, ScanOutputTarget, ScanOverview, ScanProgressSnapshot, ScanSource,
    ScanSummary, ScanTraySummary, SecretVaultError, StartScanOptions, StreamExportFormat,
    TrustConfig, Workspace, WorkspaceOpenOptions, WorkspaceStore, start_scan,
};
use ads_flow::{DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent, OpenedObject};
use ads_pack::{ADSPACK_MAGIC, compute_pack_key_id};
use ads_sink::{ActiveObjectProgress, CountBytes, DiscoveryStats};
use ads_types::SourceFingerprint;
use ciborium::cbor;
use crossbeam_channel::{Receiver, Sender, bounded};
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tempfile::TempDir;

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn cbor_detector(
    key: &str,
    version: &str,
    pattern: &str,
    boundary_left: &str,
    boundary_right: &str,
    severity: &str,
    normalizer: &str,
) -> ciborium::Value {
    cbor!({
        "key" => key,
        "version" => version,
        "severity" => severity,
        "category" => "pii",
        "pattern" => pattern,
        "capabilities_required" => [],
        "max_match_bytes" => null,
        "boundary" => { "left" => boundary_left, "right" => boundary_right },
        "normalizer" => normalizer,
        "normalizer_version" => 1,
        "validators" => [],
        "scoring" => {
            "prior" => -2.0,
            "report_threshold" => 0.5,
            "high_recall_threshold" => 0.35,
            "pattern_llr" => 3.5,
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
) -> Vec<u8> {
    let locales: BTreeMap<&str, &str> = BTreeMap::new();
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

fn make_card_detector() -> ciborium::Value {
    cbor_detector(
        "global.payment.card",
        "1.0.0",
        r"\d{16}",
        "Digit",
        "Digit",
        "critical",
        "DigitsOnly",
    )
}

fn make_inn_detector() -> ciborium::Value {
    cbor_detector(
        "test.inn",
        "1.0.0",
        r"\d{12}",
        "Digit",
        "Digit",
        "high",
        "DigitsOnly",
    )
}

fn setup_workspace(ws_dir: &Path, seed: u8) -> Workspace {
    let sk = signing_key(seed);
    let store = WorkspaceStore::portable(ws_dir);
    store.init_dirs().expect("init workspace dirs");
    store
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: vec![hex::encode(sk.verifying_key().as_bytes())],
        })
        .expect("save trust");

    let pack_bytes = build_signed_pack_bytes(
        &sk,
        "pack.events.test",
        "1.0.0",
        &[make_inn_detector(), make_card_detector()],
    );
    fs::write(
        store.paths().packs_dir().join("events_test.adspack"),
        pack_bytes,
    )
    .expect("write pack");

    let mut opts = WorkspaceOpenOptions::portable(ws_dir);
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace")
}

struct FailingSecretSource {
    error_message: String,
}

impl DataSource for FailingSecretSource {
    fn source_id(&self) -> &'static str {
        "failing_secret_source"
    }

    fn discover(
        &self,
        _cancel: &dyn Fn() -> bool,
        _emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        Err(DataSourceError::Io(self.error_message.clone()))
    }

    fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        Err(DataSourceError::Io(self.error_message.clone()))
    }
}

struct DelayedMemorySource {
    uri: String,
    file_name: String,
    content: Vec<u8>,
    started_tx: Sender<()>,
    release_rx: Receiver<()>,
}

impl DataSource for DelayedMemorySource {
    fn source_id(&self) -> &'static str {
        "fs"
    }

    fn discover(
        &self,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        let obj = DiscoveredObject {
            uri: self.uri.clone(),
            source_id: String::from("fs"),
            file_name: Some(self.file_name.clone()),
            extension: Some(String::from("txt")),
            mime_hint: Some(String::from("text/plain")),
            total_bytes: self.content.len() as u64,
            source_fingerprint: Some(SourceFingerprint {
                size_bytes: self.content.len() as u64,
                mtime_ns: Some(1_700_000_000_000_000_000),
                etag_or_inode: None,
                content_sha256: None,
            }),
            opaque_key: self.uri.clone(),
        };
        let _ = emit(DiscoveryEvent::Object(obj));
        let _ = self.started_tx.send(());

        loop {
            if cancel() {
                return Err(DataSourceError::Cancelled);
            }
            match self.release_rx.recv_timeout(Duration::from_millis(5)) {
                Ok(()) | Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
            }
        }
        Ok(())
    }

    fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        Ok(OpenedObject::RandomAccess(Arc::new(self.content.clone())))
    }
}

#[test]
fn scan_event_all_7_variants_and_real_scan_overview_json_round_trip() {
    let cases = [
        (
            ScanEvent::Started {
                scan_ulid: Some(String::from("01JTESTEVENT00000000000001")),
                epoch: 1,
            },
            "started",
        ),
        (
            ScanEvent::ProgressTick {
                snapshot: ScanProgressSnapshot::default(),
                bytes_per_sec: 0.0,
                files_per_sec: 0.0,
                eta_secs: None,
            },
            "progress_tick",
        ),
        (
            ScanEvent::IndexUpdated {
                generation: 4,
                objects_indexed: 12,
                findings_indexed: 34,
            },
            "index_updated",
        ),
        (
            ScanEvent::Paused {
                scan_ulid: Some(String::from("01JTESTEVENT00000000000001")),
                epoch: 2,
            },
            "paused",
        ),
        (
            ScanEvent::Completed {
                scan_ulid: Some(String::from("01JTESTEVENT00000000000001")),
                summary: ScanSummary::default(),
            },
            "completed",
        ),
        (ScanEvent::Cancelled { scan_ulid: None }, "cancelled"),
        (
            ScanEvent::Failed {
                scan_ulid: Some(String::from("01JTESTEVENT00000000000001")),
                error: String::from("fatal I/O error"),
            },
            "failed",
        ),
    ];

    assert_eq!(cases.len(), 7);
    for (event, expected_tag) in cases {
        let json_val = serde_json::to_value(&event).expect("serialize ScanEvent");
        assert_eq!(
            json_val.get("type").and_then(serde_json::Value::as_str),
            Some(expected_tag),
            "unexpected snake_case type tag for {event:?}"
        );
        let decoded: ScanEvent = serde_json::from_value(json_val).expect("deserialize ScanEvent");
        assert_eq!(decoded, event);
    }

    // Real completed scan -> ScanOverview serde_json round-trip.
    let tmp = TempDir::new().expect("tempdir");
    let ws = setup_workspace(&tmp.path().join("ws_overview"), 51);
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir data");
    fs::write(
        data_dir.join("sample.txt"),
        "inn=770708389312 card=4111111111111111\n",
    )
    .expect("write sample");

    let outcome = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir]),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start scan")
    .wait()
    .expect("wait scan");
    assert_eq!(outcome.final_state, ScanLifecycleState::Completed);

    let ulid = outcome.scan_ulid.expect("scan_ulid");
    let opened = ws.scan_view().open_scan(&ulid).expect("open_scan");
    let overview = opened.overview();
    assert_eq!(overview.meta.status, ScanLifecycleState::Completed);
    assert_eq!(overview.summary.affected_objects, 1);

    let json = serde_json::to_string(&overview).expect("serialize ScanOverview");
    let round_tripped: ScanOverview =
        serde_json::from_str(&json).expect("deserialize ScanOverview");
    assert_eq!(round_tripped, overview);
}

#[test]
fn scan_event_failed_from_real_session_sanitizes_secrets_and_pem() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = setup_workspace(&tmp.path().join("ws_failed_sanitize"), 52);

    let pem_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ";
    let secret_error = format!(
        "request failed: Authorization: Bearer tok_123 \
         endpoint=https://u:p@host/api payload={{\"api_key\":\"secret_42\"}} \
         -----BEGIN PRIVATE KEY-----\n{pem_body}\n-----END PRIVATE KEY-----"
    );

    let session = start_scan(
        &ws,
        ScanSource::Custom {
            source: Box::new(FailingSecretSource {
                error_message: secret_error,
            }),
            targets: vec![String::from("https://u:p@host/api")],
        },
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            event_tick_interval: Duration::from_millis(20),
            ..StartScanOptions::default()
        },
    )
    .expect("start failing scan");

    let rx = session.subscribe_events();
    let mut failed_error: Option<String> = None;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(ev) = rx.recv_timeout(Duration::from_millis(50))
            && let ScanEvent::Failed { error, .. } = ev
        {
            failed_error = Some(error);
            break;
        }
    }

    let err_text = failed_error.expect("subscriber must receive ScanEvent::Failed");
    assert!(
        !err_text.contains("tok_123"),
        "Bearer token leaked in ScanEvent::Failed: {err_text}"
    );
    assert!(
        !err_text.contains("u:p@"),
        "URL credentials leaked in ScanEvent::Failed: {err_text}"
    );
    assert!(
        !err_text.contains("secret_42"),
        "JSON api_key leaked in ScanEvent::Failed: {err_text}"
    );
    assert!(
        !err_text.contains(pem_body),
        "PEM key body leaked in ScanEvent::Failed: {err_text}"
    );
    assert!(
        err_text.contains("[REDACTED]"),
        "expected [REDACTED] marker in ScanEvent::Failed: {err_text}"
    );
    assert!(
        err_text.contains("[REDACTED_PEM]"),
        "expected [REDACTED_PEM] marker in ScanEvent::Failed: {err_text}"
    );
    assert_eq!(session.tray_summary().state, ScanLifecycleState::Failed);

    let res = session.wait();
    assert!(res.is_err(), "failing source must return Err from wait()");
}

fn all_29_app_error_cases() -> Vec<(AppError, AppErrorCode, &'static str)> {
    vec![
        (
            AppError::Config(ConfigError::InvalidConfig {
                reason: String::from("bad config"),
            }),
            AppErrorCode::Config,
            "config",
        ),
        (
            AppError::Config(ConfigError::MissingPassphrase),
            AppErrorCode::PassphraseRequired,
            "passphrase_required",
        ),
        (
            AppError::Sink(ads_sink::SinkError::Closed),
            AppErrorCode::Sink,
            "sink",
        ),
        (
            AppError::Sink(ads_sink::SinkError::ScanAlreadyActive {
                scan_ulid: String::from("01JTESTSCAN000000000000099"),
            }),
            AppErrorCode::ScanAlreadyActive,
            "scan_already_active",
        ),
        (
            AppError::Detect(ads_detect::DetectError::PlanMismatch {
                expected_plan_id: 1,
                actual_plan_id: 2,
            }),
            AppErrorCode::Detect,
            "detect",
        ),
        (
            AppError::Pipeline(ads_flow::PipelineError::Cancelled),
            AppErrorCode::Pipeline,
            "pipeline",
        ),
        (
            AppError::DataSource(DataSourceError::Cancelled),
            AppErrorCode::DataSource,
            "data_source",
        ),
        (
            AppError::Key(ads_reveal::KeyProviderError::ExplicitKeyUnavailable {
                path: PathBuf::from("/tmp/missing.key"),
            }),
            AppErrorCode::Key,
            "key",
        ),
        (
            AppError::Key(ads_reveal::KeyProviderError::WrongPassphrase),
            AppErrorCode::WrongPassphrase,
            "wrong_passphrase",
        ),
        (
            AppError::Vault(SecretVaultError::AuthenticationFailed),
            AppErrorCode::Vault,
            "vault",
        ),
        (
            AppError::Plugin(ads_plugin::PluginError::InvalidManifest(String::from(
                "bad",
            ))),
            AppErrorCode::Plugin,
            "plugin",
        ),
        (
            AppError::Bundle(ads_plugin::BundleError::InvalidRegistrySignature),
            AppErrorCode::Bundle,
            "bundle",
        ),
        (
            AppError::Tuf(ads_plugin::tuf::TufError::NotFound(String::from(
                "root.json",
            ))),
            AppErrorCode::Tuf,
            "tuf",
        ),
        (
            AppError::UnsupportedTransport(String::from("ftp")),
            AppErrorCode::UnsupportedTransport,
            "unsupported_transport",
        ),
        (
            AppError::Export(ads_export::ExportError::InvalidFormat(String::from("xml"))),
            AppErrorCode::Export,
            "export",
        ),
        (
            AppError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout")),
            AppErrorCode::Io,
            "io",
        ),
        (
            AppError::CredentialRequired {
                reference: String::from("vault:db_password"),
                reason: String::from("missing"),
            },
            AppErrorCode::CredentialRequired,
            "credential_required",
        ),
        (
            AppError::PlaintextSecretRejected {
                field: String::from("secrets.api_token"),
                reason: String::from("must use SecretRef"),
            },
            AppErrorCode::PlaintextSecretRejected,
            "plaintext_secret_rejected",
        ),
        (
            AppError::ConnectionNotFound {
                id: String::from("prod-pg"),
            },
            AppErrorCode::ConnectionNotFound,
            "connection_not_found",
        ),
        (
            AppError::PluginNotFound {
                id: String::from("pg-conn"),
            },
            AppErrorCode::PluginNotFound,
            "plugin_not_found",
        ),
        (
            AppError::SecretNotFound {
                key: String::from("api_token"),
            },
            AppErrorCode::SecretNotFound,
            "secret_not_found",
        ),
        (
            AppError::ConnectorNotInstalled {
                connection_id: String::from("prod-pg"),
                plugin_id: String::from("pg-conn"),
            },
            AppErrorCode::ConnectorNotInstalled,
            "connector_not_installed",
        ),
        (
            AppError::InvalidFileUri {
                uri: String::from("file:///etc/secret/creds.txt"),
                reason: String::from("not allowed"),
            },
            AppErrorCode::InvalidFileUri,
            "invalid_file_uri",
        ),
        (
            AppError::ScanNotFound {
                scan_ulid: String::from("01JTESTSCAN000000000000001"),
            },
            AppErrorCode::ScanNotFound,
            "scan_not_found",
        ),
        (
            AppError::ObjectNotFound {
                scan_ulid: String::from("01JTESTSCAN000000000000001"),
                object_id: 42,
            },
            AppErrorCode::ObjectNotFound,
            "object_not_found",
        ),
        (
            AppError::InvalidInput(String::from("bad arg")),
            AppErrorCode::InvalidInput,
            "invalid_input",
        ),
        (
            AppError::MaskOutputCollision {
                first: PathBuf::from("/var/private/A.txt"),
                second: PathBuf::from("/var/private/a.txt"),
                normalized_key: String::from("a.txt"),
            },
            AppErrorCode::MaskOutputCollision,
            "mask_output_collision",
        ),
        (
            AppError::MaskPathTraversal {
                path: PathBuf::from("/etc/shadow"),
                reason: String::from("escapes output directory"),
            },
            AppErrorCode::MaskPathTraversal,
            "mask_path_traversal",
        ),
        (
            AppError::CoordinatorPanicked,
            AppErrorCode::CoordinatorPanicked,
            "coordinator_panicked",
        ),
    ]
}

#[test]
fn safe_app_error_all_29_codes_allowlist_and_sanitization() {
    let allowed_detail_keys: BTreeSet<&str> = [
        "scan_ulid",
        "object_id",
        "plugin_id",
        "connection_id",
        "field",
        "secret_key",
        "reference",
    ]
    .into_iter()
    .collect();

    let cases = all_29_app_error_cases();
    assert_eq!(cases.len(), 29);

    for (err, expected_code, expected_json) in cases {
        assert_eq!(err.code(), expected_code);
        let serialized_code = serde_json::to_string(&expected_code).expect("serialize code");
        assert_eq!(serialized_code, format!("\"{expected_json}\""));
        let decoded_code: AppErrorCode =
            serde_json::from_str(&serialized_code).expect("deserialize code");
        assert_eq!(decoded_code, expected_code);

        let safe = err.to_safe_error();
        assert_eq!(safe.code, expected_code);
        for key in safe.details.keys() {
            assert!(
                allowed_detail_keys.contains(key.as_str()),
                "detail key '{key}' is outside allowlist for {expected_code:?}"
            );
        }

        let safe_json = serde_json::to_string(&safe).expect("serialize SafeAppError");
        let round_trip: SafeAppError =
            serde_json::from_str(&safe_json).expect("deserialize SafeAppError");
        assert_eq!(round_trip, safe);
    }

    // 1. PlaintextSecretRejected sanitization (both top-level and ConfigError).
    let plaintext = AppError::PlaintextSecretRejected {
        field: String::from("db.password"),
        reason: String::from("found Authorization: Bearer raw_tok_999 in field"),
    }
    .to_safe_error();
    assert_eq!(plaintext.code, AppErrorCode::PlaintextSecretRejected);
    assert_eq!(
        plaintext.details.get("field").map(String::as_str),
        Some("db.password")
    );
    assert!(!plaintext.message.contains("raw_tok_999"));
    assert!(plaintext.message.contains("[REDACTED]"));

    let cfg_plaintext = AppError::Config(ConfigError::PlaintextSecretRejected {
        field: String::from("secrets.api_key"),
        reason: String::from("must use typed SecretRef"),
    })
    .to_safe_error();
    assert_eq!(cfg_plaintext.code, AppErrorCode::PlaintextSecretRejected);
    assert_eq!(
        cfg_plaintext.details.get("field").map(String::as_str),
        Some("secrets.api_key")
    );

    // 2. CredentialRequired with file:/etc/secret redacts filesystem path in both details and message.
    let cred_file = AppError::CredentialRequired {
        reference: String::from("file:/etc/secret"),
        reason: String::from("Authorization: Bearer cred_tok_77"),
    }
    .to_safe_error();
    assert_eq!(cred_file.code, AppErrorCode::CredentialRequired);
    assert_eq!(
        cred_file.details.get("reference").map(String::as_str),
        Some("file:[REDACTED_PATH]")
    );
    assert!(!cred_file.message.contains("/etc/secret"));
    assert!(!cred_file.message.contains("cred_tok_77"));

    // 3. Vault(SecretVaultError::AuthenticationFailed).
    let vault_safe = AppError::Vault(SecretVaultError::AuthenticationFailed).to_safe_error();
    assert_eq!(vault_safe.code, AppErrorCode::Vault);
    assert!(vault_safe.details.is_empty());
    assert_ne!(vault_safe.message, "");

    // 4. Real TOML parse error with `password = "s3cr3t"` on the offending line.
    let raw_toml_err = toml::from_str::<toml::Value>("password = \"s3cr3t\" [unclosed")
        .expect_err("invalid toml must fail");
    let raw_toml_msg = raw_toml_err.to_string();
    assert!(
        raw_toml_msg.contains("s3cr3t"),
        "precondition failed: raw TOML parse error did not contain secret: {raw_toml_msg}"
    );
    let toml_safe = AppError::Config(ConfigError::TomlParse {
        path: Some(PathBuf::from("/etc/angryscan/config.toml")),
        message: raw_toml_msg,
    })
    .to_safe_error();
    assert_eq!(toml_safe.code, AppErrorCode::Config);
    assert!(toml_safe.details.is_empty());
    assert!(
        !toml_safe.message.contains("s3cr3t"),
        "TOML password leaked in SafeAppError: {}",
        toml_safe.message
    );
    assert!(
        toml_safe.message.contains("[REDACTED]"),
        "expected [REDACTED] marker in sanitized TOML error: {}",
        toml_safe.message
    );

    // 5. DataSource error with Bearer, https://u:p@host, JSON "api_key", and PEM.
    let pem_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ";
    let ds_safe = AppError::DataSource(DataSourceError::Io(format!(
        "Authorization: Bearer ds_tok_1 https://u:p@host/api {{\"api_key\":\"ds_secret_2\"}} \
         -----BEGIN PRIVATE KEY-----\n{pem_body}\n-----END PRIVATE KEY-----"
    )))
    .to_safe_error();
    assert_eq!(ds_safe.code, AppErrorCode::DataSource);
    assert!(ds_safe.details.is_empty());
    assert!(!ds_safe.message.contains("ds_tok_1"));
    assert!(!ds_safe.message.contains("u:p@"));
    assert!(!ds_safe.message.contains("ds_secret_2"));
    assert!(!ds_safe.message.contains(pem_body));
    assert!(ds_safe.message.contains("[REDACTED]"));
    assert!(ds_safe.message.contains("[REDACTED_PEM]"));

    // 6. InvalidFileUri, MaskOutputCollision, MaskPathTraversal must not expose FS paths in details.
    let invalid_uri = AppError::InvalidFileUri {
        uri: String::from("file:///home/corp/secret.txt"),
        reason: String::from("bad uri"),
    }
    .to_safe_error();
    assert!(invalid_uri.details.is_empty());

    let collision = AppError::MaskOutputCollision {
        first: PathBuf::from("/home/corp/Out.txt"),
        second: PathBuf::from("/home/corp/out.txt"),
        normalized_key: String::from("out.txt"),
    }
    .to_safe_error();
    assert!(collision.details.is_empty());

    let traversal = AppError::MaskPathTraversal {
        path: PathBuf::from("/etc/secret"),
        reason: String::from("escapes root"),
    }
    .to_safe_error();
    assert!(traversal.details.is_empty());
}

#[test]
fn scan_tray_summary_privacy_nan_inf_streaming_and_elapsed_freeze() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = setup_workspace(&tmp.path().join("ws_tray"), 53);

    let secret_card = "4111111111111111";
    let sensitive_uri = format!("file:///home/corp/payroll_ivanov_{secret_card}.xlsx");
    let content = format!("employee=ivanov card={secret_card}\n");

    let (started_tx, started_rx) = bounded::<()>(1);
    let (release_tx, release_rx) = bounded::<()>(1);

    let session = start_scan(
        &ws,
        ScanSource::Custom {
            source: Box::new(DelayedMemorySource {
                uri: sensitive_uri.clone(),
                file_name: format!("payroll_ivanov_{secret_card}.xlsx"),
                content: content.into_bytes(),
                started_tx,
                release_rx,
            }),
            targets: vec![sensitive_uri],
        },
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            event_tick_interval: Duration::from_millis(20),
            ..StartScanOptions::default()
        },
    )
    .expect("start delayed scan");

    started_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("source must start discovery");

    let rx = session.subscribe_events();

    // Active tray summary while Running.
    let active_tray = session.tray_summary();
    assert!(active_tray.scan_ulid.is_some());
    assert_eq!(active_tray.state, ScanLifecycleState::Running);
    assert!(active_tray.weighted_progress_pct.is_finite());
    assert!((0.0..=100.0).contains(&active_tray.weighted_progress_pct));

    let active_json = serde_json::to_string(&active_tray).expect("serialize active tray");
    for forbidden in [
        "/home/corp",
        "payroll_ivanov",
        secret_card,
        "file://",
        "value_hmac",
    ] {
        assert!(
            !active_json.contains(forbidden),
            "active ScanTraySummary JSON leaked '{forbidden}': {active_json}"
        );
    }

    // Release gate and wait for observer to emit Completed.
    release_tx.send(()).expect("release source");
    let mut saw_completed = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(ev) = rx.recv_timeout(Duration::from_millis(50))
            && matches!(ev, ScanEvent::Completed { .. })
        {
            saw_completed = true;
            break;
        }
    }
    assert!(
        saw_completed,
        "observer must emit Completed within deadline"
    );

    let completed_tray = session.tray_summary();
    assert!(completed_tray.scan_ulid.is_some());
    assert_eq!(completed_tray.state, ScanLifecycleState::Completed);
    assert!(completed_tray.weighted_progress_pct.is_finite());
    assert!((0.0..=100.0).contains(&completed_tray.weighted_progress_pct));
    assert!(completed_tray.affected_objects >= 1);
    assert!(completed_tray.total_findings >= 1);

    let completed_json = serde_json::to_string(&completed_tray).expect("serialize completed tray");
    for forbidden in [
        "/home/corp",
        "payroll_ivanov",
        secret_card,
        "file://",
        "value_hmac",
    ] {
        assert!(
            !completed_json.contains(forbidden),
            "completed ScanTraySummary JSON leaked '{forbidden}': {completed_json}"
        );
    }
    let decoded_tray: ScanTraySummary =
        serde_json::from_str(&completed_json).expect("deserialize ScanTraySummary");
    assert_eq!(decoded_tray, completed_tray);

    // Verify elapsed_ms stays frozen after terminal event.
    let frozen = session.tray_summary().elapsed_ms;
    thread::sleep(Duration::from_millis(30));
    assert_eq!(
        session.tray_summary().elapsed_ms,
        frozen,
        "tray_summary().elapsed_ms must remain frozen after Completed"
    );

    let outcome = session.wait().expect("wait completed scan");
    assert_eq!(outcome.final_state, ScanLifecycleState::Completed);

    // Verify NaN / +Inf / -Inf handling in ScanTraySummary::from_snapshot.
    for non_finite in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let snap = ScanProgressSnapshot {
            byte_progress_ratio: non_finite,
            ..ScanProgressSnapshot::default()
        };
        let summary = ScanTraySummary::from_snapshot(
            Some(String::from("01JTESTTRAY000000000000001")),
            ScanLifecycleState::Running,
            &snap,
            0,
            0,
            123,
        );
        assert_eq!(summary.weighted_progress_pct, 0.0);
        let json = serde_json::to_string(&summary).expect("serialize non-finite fallback");
        let rt: ScanTraySummary = serde_json::from_str(&json).expect("deserialize fallback");
        assert_eq!(rt, summary);
    }

    // Verify ScanOutputTarget::Streaming -> scan_ulid == None, affected_objects == 0, total_findings == 0.
    let stream_dir = tmp.path().join("stream_data");
    fs::create_dir_all(&stream_dir).expect("mkdir stream_data");
    fs::write(stream_dir.join("doc.txt"), format!("card={secret_card}\n"))
        .expect("write stream doc");

    let stream_session = start_scan(
        &ws,
        ScanSource::fs_paths(vec![stream_dir]),
        StartScanOptions {
            output: ScanOutputTarget::Streaming {
                format: StreamExportFormat::Jsonl,
                writer: Box::new(Vec::new()),
                excel_bom: false,
                tool_version: None,
                include_value_hmac: false,
            },
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start streaming scan");

    let stream_rx = stream_session.subscribe_events();
    let mut stream_completed = false;
    let stream_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < stream_deadline {
        if let Ok(ev) = stream_rx.recv_timeout(Duration::from_millis(50))
            && matches!(ev, ScanEvent::Completed { .. })
        {
            stream_completed = true;
            break;
        }
    }
    assert!(stream_completed, "streaming scan must emit Completed");

    let stream_tray = stream_session.tray_summary();
    assert_eq!(stream_tray.scan_ulid, None);
    assert_eq!(stream_tray.affected_objects, 0);
    assert_eq!(stream_tray.total_findings, 0);
    assert_eq!(stream_tray.state, ScanLifecycleState::Completed);

    let stream_outcome = stream_session.wait().expect("wait streaming scan");
    assert_eq!(stream_outcome.final_state, ScanLifecycleState::Completed);
}

#[test]
fn scan_tray_summary_from_snapshot_counters_clamping_active_privacy_and_cancelled_state() {
    // 1. Finite ratio clamping: below 0, in range, above 1.
    for (ratio, expected_pct) in [
        (-0.25_f64, 0.0_f64),
        (0.425_f64, 42.5_f64),
        (1.5_f64, 100.0_f64),
    ] {
        let snap = ScanProgressSnapshot {
            byte_progress_ratio: ratio,
            ..ScanProgressSnapshot::default()
        };
        let summary = ScanTraySummary::from_snapshot(
            Some(String::from("01JTESTCLAMP00000000000001")),
            ScanLifecycleState::Running,
            &snap,
            0,
            0,
            10,
        );
        assert!(
            (summary.weighted_progress_pct - expected_pct).abs() < 1e-9,
            "ratio {ratio} mapped to {}, expected {expected_pct}",
            summary.weighted_progress_pct
        );
    }

    // 2. Full counter transfer, saturating skipped_objects, and non-empty active_objects privacy.
    let snap = ScanProgressSnapshot {
        stats: DiscoveryStats {
            discovered_total: CountBytes::new(100, 10_000),
            selected_for_scan: CountBytes::new(80, 8_000),
            skipped_pre_scan: CountBytes::new(u64::MAX - 2, 1_000),
            completed_scanned: CountBytes::new(50, 5_000),
            skipped_during_scan: CountBytes::new(10, 500),
            errored_during_scan: CountBytes::new(3, 300),
            discovery_finished: true,
        },
        active_objects: vec![
            ActiveObjectProgress {
                object_id: 1,
                uri: String::from("file:///home/corp/payroll_ivanov_4111111111111111.xlsx"),
                scanned_bytes: 512,
                total_bytes: 1024,
                structural_progress: None,
                preliminary_hits: 2,
            },
            ActiveObjectProgress {
                object_id: 2,
                uri: String::from("postgres://u:p@db.corp:5432/hr"),
                scanned_bytes: 128,
                total_bytes: 256,
                structural_progress: None,
                preliminary_hits: 1,
            },
        ],
        byte_progress_ratio: 0.625,
    };

    let summary = ScanTraySummary::from_snapshot(
        Some(String::from("01JTESTCOUNTERS00000000001")),
        ScanLifecycleState::Resumed { epoch: 2 },
        &snap,
        7,
        19,
        456,
    );
    assert_eq!(summary.state, ScanLifecycleState::Resumed { epoch: 2 });
    assert!((summary.weighted_progress_pct - 62.5).abs() < 1e-9);
    assert!(summary.discovery_finished);
    assert_eq!(summary.discovered_objects, 100);
    assert_eq!(summary.selected_objects, 80);
    assert_eq!(summary.scanned_objects, 50);
    assert_eq!(summary.affected_objects, 7);
    assert_eq!(summary.skipped_objects, u64::MAX);
    assert_eq!(summary.errored_objects, 3);
    assert_eq!(summary.active_objects_count, 2);
    assert_eq!(summary.total_findings, 19);
    assert_eq!(summary.elapsed_ms, 456);

    let json = serde_json::to_string(&summary).expect("serialize ScanTraySummary");
    for forbidden in [
        "/home/corp",
        "payroll_ivanov",
        "4111111111111111",
        "file://",
        "postgres://",
        "db.corp",
        "value_hmac",
    ] {
        assert!(
            !json.contains(forbidden),
            "ScanTraySummary JSON leaked '{forbidden}' from active_objects: {json}"
        );
    }

    // 3. Live ScanSession::tray_summary() transitions to Cancelled on cooperative cancel.
    let tmp = TempDir::new().expect("tempdir");
    let ws = setup_workspace(&tmp.path().join("ws_tray_cancel"), 54);
    let (started_tx, started_rx) = bounded::<()>(1);
    let (_release_tx, release_rx) = bounded::<()>(1);
    let session = start_scan(
        &ws,
        ScanSource::Custom {
            source: Box::new(DelayedMemorySource {
                uri: String::from("file:///home/corp/cancel_target.txt"),
                file_name: String::from("cancel_target.txt"),
                content: b"inn=770708389312\n".to_vec(),
                started_tx,
                release_rx,
            }),
            targets: vec![String::from("file:///home/corp/cancel_target.txt")],
        },
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            event_tick_interval: Duration::from_millis(20),
            ..StartScanOptions::default()
        },
    )
    .expect("start cancellable scan");

    started_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("source must start");
    let rx = session.subscribe_events();
    session.cancel();

    let mut saw_cancelled = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(ev) = rx.recv_timeout(Duration::from_millis(50))
            && matches!(ev, ScanEvent::Cancelled { .. })
        {
            saw_cancelled = true;
            break;
        }
    }
    assert!(
        saw_cancelled,
        "observer must emit Cancelled within deadline"
    );
    assert_eq!(session.tray_summary().state, ScanLifecycleState::Cancelled);
    assert!(session.wait().is_err());
}
