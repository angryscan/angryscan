#![allow(clippy::too_many_lines, clippy::items_after_statements)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Cursor, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use ads_app::{
    AppError, ExportError, ExportFormat, ExportFormatSelector, ExportScanOptions, ExporterRegistry,
    ExtractorRegistry, FindingBatch, FindingRecord, InMemoryKeystoreBackend, ObjectScanSummary,
    ObjectStatus, PluginLoadWarning, PluginService, PostScanExportOptions, PostScanExporter,
    ResumeScanOptions, ScanLifecycleState, ScanOutputTarget, ScanSource, Severity,
    StartScanOptions, StreamingSinkOptions, Workspace, WorkspaceOpenOptions, WorkspaceStore,
    resume_scan, start_scan,
};
use ads_config::{
    CONFIG_SCHEMA_VERSION, ExtractorTierSetting, IsolationOverride, KeyProviderSetting,
    PluginStateConfig, WorkspaceConfig,
};
use ads_extract::ProbeInfo;
use ads_flow::{
    DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent, OpenedObject, SequentialReader,
};
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_plugin::{BundleError, PluginError};
use ads_plugin_runtime::current_native_target_triple;
use ads_sink::{ResultSink, TelemetryTracker};
use ads_store::ScanStore;
use ads_types::{
    DetectorId, FindingFlags, Hmac256, Locator, LocatorSegment, MaskedPreview, Normalizer,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn build_signed_bundle(
    signing_key: &SigningKey,
    index_json: &[u8],
    artifacts: &[(&str, &[u8])],
) -> Vec<u8> {
    let sig = signing_key.sign(index_json);
    let mut builder = tar::Builder::new(Vec::new());

    let mut append = |path: &str, data: &[u8]| {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, path, Cursor::new(data))
            .expect("append tar entry");
    };

    append("index.json", index_json);
    append("index.sig", &sig.to_bytes());
    for (name, bytes) in artifacts {
        append(&format!("artifacts/{name}"), bytes);
    }

    builder.into_inner().expect("finish tar")
}

fn build_pdfium_test_bundle(signing_key: &SigningKey) -> Vec<u8> {
    let target = current_native_target_triple();
    let pdf_main = b"fake-pdfium-so-binary";
    let pdf_lib = b"fake-libpdfium-companion-bytes";
    let pdf_manifest = br#"
id = "ads-extractor-pdfium"
version = "1.0.0"
kind = "extractor"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = ["extractor:pdf"]
isolation = "out-of-process"
description = "PDFium complex PDF extractor"

[extractor]
format_name = "pdf"
extensions = ["pdf"]
supports_reveal_resolve = true
"#;
    let pdf_schema = serde_json::to_vec(&json!({
        "type": "object",
        "properties": {
            "max_pages": { "type": "integer", "minimum": 1, "maximum": 10000 },
            "render_annotations": { "type": "boolean" },
            "api_token": { "type": "string", "minLength": 4, "x-ads-widget": "secret" }
        },
        "additionalProperties": false
    }))
    .expect("schema json");

    let index = json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": [
            {
                "id": "ads-extractor-pdfium",
                "version": "1.0.0",
                "kind": "extractor",
                "abi": "native-c-abi",
                "target_triple": target,
                "filename": "libads_extractor_pdfium.so",
                "sha256_hex": sha256_hex(pdf_main),
                "size_bytes": pdf_main.len(),
                "requires_core": ">=0.1.0",
                "companions": [
                    {
                        "filename": "libpdfium.so",
                        "sha256_hex": sha256_hex(pdf_lib),
                        "size_bytes": pdf_lib.len()
                    },
                    {
                        "filename": "pdfium.manifest.toml",
                        "sha256_hex": sha256_hex(pdf_manifest),
                        "size_bytes": pdf_manifest.len(),
                        "install_relpath": "manifest.toml"
                    },
                    {
                        "filename": "pdfium.config.schema.json",
                        "sha256_hex": sha256_hex(&pdf_schema),
                        "size_bytes": pdf_schema.len(),
                        "install_relpath": "config.schema.json"
                    }
                ]
            }
        ]
    });
    let index_bytes = serde_json::to_vec(&index).expect("serialize index");

    build_signed_bundle(
        signing_key,
        &index_bytes,
        &[
            ("libads_extractor_pdfium.so", pdf_main),
            ("libpdfium.so", pdf_lib),
            ("pdfium.manifest.toml", pdf_manifest),
            ("pdfium.config.schema.json", &pdf_schema),
        ],
    )
}

#[test]
fn plugin_service_lifecycle_works_without_master_key_or_adspack() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_root = tmp.path().join("ws");
    let store = WorkspaceStore::portable(&ws_root);
    store.init_dirs().expect("init_dirs");
    // Passphrase mode configured without any passphrase or .adspack: PluginService must still work.
    store
        .save_config(&WorkspaceConfig {
            key_provider: KeyProviderSetting::Passphrase { meta_path: None },
            ..WorkspaceConfig::default()
        })
        .expect("save config");

    let svc = PluginService::new(&store);
    let sk = SigningKey::from_bytes(&[0x55u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let bundle_path = tmp.path().join("pdfium.adsbundle");
    fs::write(&bundle_path, build_pdfium_test_bundle(&sk)).expect("write bundle");

    // Verify fails without trusted key
    let err = svc
        .verify_bundle(&bundle_path, &[], false)
        .expect_err("untrusted bundle must fail");
    assert!(matches!(
        err,
        AppError::Bundle(BundleError::InvalidRegistrySignature)
    ));

    // Verify with --pubkey without --trust succeeds and does NOT persist key
    let report = svc
        .verify_bundle(&bundle_path, std::slice::from_ref(&pk_hex), false)
        .expect("verify with extra pubkey");
    assert_eq!(report.modules.len(), 1);
    assert_eq!(report.modules[0].id, "ads-extractor-pdfium");
    assert_eq!(
        svc.trust_list().expect("trust_list").trusted_pubkeys,
        Vec::<String>::new()
    );

    // Tampered bundle with trust_extra = true MUST NOT persist the key
    let bad_bundle_path = tmp.path().join("bad.adsbundle");
    let mut bad_bytes = fs::read(&bundle_path).expect("read bundle");
    let tail_idx = bad_bytes.len() - 1;
    bad_bytes[tail_idx] ^= 0xFF;
    fs::write(&bad_bundle_path, bad_bytes).expect("write bad bundle");
    let alt_signing_key = SigningKey::from_bytes(&[0x66u8; 32]);
    let alt_pubkey_hex = hex::encode(alt_signing_key.verifying_key().to_bytes());
    let _ = svc
        .verify_bundle(
            &bad_bundle_path,
            std::slice::from_ref(&alt_pubkey_hex),
            true,
        )
        .expect_err("tampered bundle must fail");
    assert_eq!(
        svc.trust_list().expect("trust_list").trusted_pubkeys,
        Vec::<String>::new()
    );

    // Install with --pubkey and --trust persists key and installs module
    let installed = svc
        .install_bundle(&bundle_path, std::slice::from_ref(&pk_hex), true)
        .expect("install bundle");
    assert_eq!(installed.installed_modules.len(), 1);
    assert_eq!(
        svc.trust_list().expect("trust_list").trusted_pubkeys,
        vec![pk_hex.clone()]
    );

    // List and info
    let list = svc.list().expect("list plugins");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, "ads-extractor-pdfium");
    assert!(!list[0].enabled);

    let info = svc.info("ads-extractor-pdfium").expect("info");
    assert_eq!(info.version.as_deref(), Some("1.0.0"));
    assert_eq!(info.companions.len(), 3);

    // Enable / disable
    assert!(svc.enable("ads-extractor-pdfium").expect("enable"));
    assert!(svc.info("ads-extractor-pdfium").expect("info").enabled);
    assert!(svc.disable("ads-extractor-pdfium").expect("disable"));
    assert!(!svc.info("ads-extractor-pdfium").expect("info").enabled);

    // Config validated against ConfigSchema
    let mut valid_updates = serde_json::Map::new();
    valid_updates.insert(String::from("max_pages"), json!(250));
    valid_updates.insert(String::from("render_annotations"), json!(true));
    let saved = svc
        .set_config("ads-extractor-pdfium", &valid_updates)
        .expect("valid config");
    assert_eq!(saved["max_pages"], json!(250));
    assert_eq!(
        svc.get_config("ads-extractor-pdfium").expect("get config")["max_pages"],
        json!(250)
    );

    let mut invalid_updates = serde_json::Map::new();
    invalid_updates.insert(String::from("max_pages"), json!(0));
    let cfg_err = svc
        .set_config("ads-extractor-pdfium", &invalid_updates)
        .expect_err("max_pages=0 violates minimum: 1");
    assert!(matches!(
        cfg_err,
        AppError::Plugin(PluginError::ConfigValidationFailed(_))
    ));

    // F2: schema-marked secret field rejects plaintext without leaking it, accepts SecretRef
    let mut plaintext_secret = serde_json::Map::new();
    plaintext_secret.insert(
        String::from("api_token"),
        json!("super-secret-plaintext-value"),
    );
    let secret_err = svc
        .set_config("ads-extractor-pdfium", &plaintext_secret)
        .expect_err("plaintext secret in x-ads-widget: secret field must be rejected");
    assert!(matches!(
        secret_err,
        AppError::PlaintextSecretRejected { .. }
    ));
    assert!(
        !secret_err
            .to_string()
            .contains("super-secret-plaintext-value"),
        "error message must never leak plaintext secret"
    );

    let mut typed_secret = serde_json::Map::new();
    typed_secret.insert(String::from("api_token"), json!("vault:pdfium_token"));
    let saved_with_ref = svc
        .set_config("ads-extractor-pdfium", &typed_secret)
        .expect("typed SecretRef must be accepted");
    assert_eq!(saved_with_ref["api_token"], json!("vault:pdfium_token"));

    // F5: Removing trust key makes module untrusted; both enable() and in-process isolation MUST fail
    assert!(svc.trust_remove(&pk_hex).expect("remove trust"));
    let enable_untrusted_err = svc
        .enable("ads-extractor-pdfium")
        .expect_err("enable on untrusted module must fail with InvalidRegistrySignature");
    assert!(matches!(
        enable_untrusted_err,
        AppError::Bundle(BundleError::InvalidRegistrySignature)
    ));
    let iso_err = svc
        .set_isolation_override("ads-extractor-pdfium", IsolationOverride::InProcess)
        .expect_err("Untrusted module must not be downgraded to in-process");
    assert!(matches!(
        iso_err,
        AppError::Plugin(PluginError::IsolationPolicyViolation(_))
    ));
}

#[test]
fn workspace_open_detects_tampered_companion_and_warns_on_unknown_state_ids() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_root = tmp.path().join("ws");
    let store = WorkspaceStore::portable(&ws_root);
    store.init_dirs().expect("init_dirs");

    let svc = PluginService::new(&store);
    let sk = SigningKey::from_bytes(&[0x77u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let bundle_path = tmp.path().join("pdfium.adsbundle");
    fs::write(&bundle_path, build_pdfium_test_bundle(&sk)).expect("write bundle");
    svc.install_bundle(&bundle_path, &[pk_hex], true)
        .expect("install");
    svc.enable("ads-extractor-pdfium").expect("enable");

    // Tamper companion libpdfium.so on disk
    let companion_path = store
        .paths()
        .plugins_modules_dir()
        .join("ads-extractor-pdfium")
        .join("libpdfium.so");
    fs::write(&companion_path, b"TAMPERED-COMPANION").expect("tamper companion");

    let mut opts = WorkspaceOpenOptions::portable(&ws_root);
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    let err = Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect_err("tampered companion must fail Workspace::open");
    assert!(
        matches!(
            err,
            AppError::Bundle(BundleError::ArtifactDigestMismatch { .. })
        ),
        "expected ArtifactDigestMismatch, got: {err:?}"
    );

    // Disable pdfium, add unknown IDs and disable builtin.pdf.fast -> Workspace::open succeeds with warnings
    let mut iso = BTreeMap::new();
    iso.insert(String::from("deleted-plugin"), IsolationOverride::Auto);
    let mut tiers = BTreeMap::new();
    tiers.insert(
        String::from("unknown.extractor"),
        ExtractorTierSetting::BuiltinFast,
    );
    store
        .save_plugin_state(&PluginStateConfig {
            schema_version: CONFIG_SCHEMA_VERSION,
            enabled: vec![String::from("deleted-plugin")],
            isolation_overrides: iso,
            disabled_extractors: vec![
                String::from("builtin.pdf.fast"),
                String::from("missing.extractor"),
            ],
            extractor_tier_overrides: tiers,
        })
        .expect("save state");

    let mut opts2 = WorkspaceOpenOptions::portable(&ws_root);
    opts2.pack_discovery.env_packs_dir_override = Some(None);
    opts2.pack_discovery.binary_packs_dir_override = Some(None);
    let ws = Workspace::open_with_keystore(opts2, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace with unknown state IDs");

    assert!(ws.plugin_warnings().iter().any(|w| matches!(
        w,
        PluginLoadWarning::UnknownEnabledPlugin { plugin_id } if plugin_id == "deleted-plugin"
    )));
    assert!(ws.plugin_warnings().iter().any(|w| matches!(
        w,
        PluginLoadWarning::UnknownDisabledExtractor { extractor_id } if extractor_id == "missing.extractor"
    )));
    assert!(ws.plugin_warnings().iter().any(|w| matches!(
        w,
        PluginLoadWarning::UnknownExtractorTierOverride { extractor_id } if extractor_id == "unknown.extractor"
    )));

    // builtin.pdf.fast must be disabled in the workspace extractor registry
    let pdf_probe = ProbeInfo {
        head: b"%PDF-1.7\n",
        tail: None,
        file_name: Some("doc.pdf"),
        extension: Some("pdf"),
        mime_hint: Some("application/pdf"),
        total_len: Some(9),
    };
    let reg = ws
        .extractor_registry()
        .expect("workspace extractor registry");
    let chain = reg.escalation_chain(&pdf_probe);
    assert!(
        !chain
            .iter()
            .any(|c| c.capabilities.id == "builtin.pdf.fast"),
        "builtin.pdf.fast must be disabled"
    );

    // Explicit WorkspaceOpenOptions::extractor_registry / exporter_registry must keep priority
    let custom_extractors = Arc::new(ExtractorRegistry::new());
    let custom_exporters = Arc::new(ExporterRegistry::empty());
    let mut opts3 = WorkspaceOpenOptions::portable(&ws_root);
    opts3.extractor_registry = Some(Arc::clone(&custom_extractors));
    opts3.exporter_registry = Some(Arc::clone(&custom_exporters));
    opts3.pack_discovery.env_packs_dir_override = Some(None);
    opts3.pack_discovery.binary_packs_dir_override = Some(None);
    let ws3 = Workspace::open_with_keystore(opts3, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open with explicit DI registries");
    assert_eq!(ws3.extractor_registry().expect("ext").len(), 0);
    assert_eq!(
        ws3.exporter_registry().available_formats(),
        Vec::<String>::new()
    );
}

struct CancellablePluginExporter;

impl PostScanExporter for CancellablePluginExporter {
    #[allow(clippy::unnecessary_literal_bound)]
    fn format_id(&self) -> &str {
        "mock-parquet"
    }

    fn supports_streaming(&self) -> bool {
        false
    }

    fn export_post_scan(
        &self,
        _store: &ScanStore,
        writer: &mut dyn Write,
        options: &PostScanExportOptions<'_>,
    ) -> Result<(), ExportError> {
        if options
            .cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
        {
            return Err(ExportError::Io(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "cancelled",
            )));
        }
        writer.write_all(b"PARQUET-OK")?;
        Ok(())
    }
}

#[test]
fn export_service_forwards_cancel_and_streaming_sink_options() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_root = tmp.path().join("ws");
    let target_dir = tmp.path().join("input");
    fs::create_dir_all(&target_dir).expect("create input");
    fs::write(target_dir.join("note.txt"), "hello world").expect("write note");

    let mut reg = ExporterRegistry::with_builtin_exporters();
    reg.register(Arc::new(CancellablePluginExporter));

    let mut opts = WorkspaceOpenOptions::portable(&ws_root);
    opts.init_dirs = true;
    opts.exporter_registry = Some(Arc::new(reg));
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    let ws = Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open ws");

    // Run a store-backed scan with auto-export on Completed
    let auto_out = tmp.path().join("auto.parquet");
    let scan_opts = StartScanOptions {
        output: ScanOutputTarget::Store,
        export_format: Some(String::from("mock-parquet")),
        export_out: Some(auto_out.clone()),
        export_include_value_hmac: true,
        ..StartScanOptions::default()
    };
    let session =
        start_scan(&ws, ScanSource::fs_paths(vec![target_dir]), scan_opts).expect("start scan");
    let outcome = session.wait().expect("wait scan");
    assert_eq!(outcome.final_state, ScanLifecycleState::Completed);
    assert_eq!(
        fs::read(&auto_out).expect("auto export file"),
        b"PARQUET-OK"
    );

    // ExportScanOptions.cancel interrupts plugin export
    let scan_ulid = outcome.scan_ulid.expect("scan_ulid");
    let cancel_flag = Arc::new(AtomicBool::new(true));
    let export_opts = ExportScanOptions {
        format_selector: Some(ExportFormatSelector::Plugin(String::from("mock-parquet"))),
        cancel: Some(cancel_flag),
        ..ExportScanOptions::default()
    };
    let cancel_out = tmp.path().join("cancelled.parquet");
    let err = ws
        .export_service()
        .export_scan_to_path(&scan_ulid, &cancel_out, &export_opts)
        .expect_err("cancelled export must fail");
    assert!(matches!(err, AppError::Export(ExportError::Io(_))));
    assert!(!cancel_out.exists());

    // F4: create_streaming_sink_for_format_with_options forwards include_value_hmac (true vs false)
    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);
    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let sample_batch = || FindingBatch {
        findings: vec![FindingRecord {
            object_id: 1,
            detector_id: DetectorId::new(1).expect("nonzero detector_id"),
            severity: Severity::High,
            flags: FindingFlags::default(),
            value_hmac: Hmac256([0xab; 32]),
            masked_preview: MaskedPreview::from(String::from("SEC***")),
            locator: Locator::new(
                "file:///tmp/sample.txt",
                vec![LocatorSegment::FileByteRange { start: 0, end: 10 }],
            ),
            confidence_bp: 10_000,
            detector_key: String::from("test.token"),
            normalizer: Normalizer::Raw,
            normalizer_version: 1,
            raw_value: None,
            sanitized_context: None,
        }],
        object_summaries: vec![ObjectScanSummary {
            object_id: 1,
            uri: String::from("file:///tmp/sample.txt"),
            status: ObjectStatus::Affected,
            total_bytes: 10,
            scanned_bytes: 10,
            detector_ids: vec![DetectorId::new(1).expect("nonzero detector_id")],
            distinct_value_count: 1,
            occurrence_count: 1,
            error_message: None,
            format: Some(String::from("text")),
            source_id: Some(String::from("fs")),
            max_severity: Some(Severity::High),
            encoding: Some(String::from("utf-8")),
            source_fingerprint: None,
            skip_reason: None,
            error_kind: None,
            object_flags: ads_types::ObjectFlags::default(),
            estimated: false,
        }],
        ..FindingBatch::default()
    };

    let expected_hmac = hex::encode([0xab; 32]);
    for include_hmac in [false, true] {
        let buf = SharedBuf::default();
        let gov = Arc::new(MemoryGovernor::from_system(MemoryProfile::Quiet));
        let telem = Arc::new(TelemetryTracker::new());
        let sink_opts = StreamingSinkOptions {
            include_value_hmac: include_hmac,
            ..StreamingSinkOptions::default()
        };
        let sink = ws
            .export_service()
            .create_streaming_sink_for_format_with_options(
                ExportFormat::Jsonl,
                Box::new(buf.clone()),
                gov,
                telem,
                &sink_opts,
            )
            .expect("create_streaming_sink_for_format_with_options");
        let mut writer = sink.open_worker_writer(0).expect("open worker writer");
        writer.emit_batch(sample_batch()).expect("emit batch");
        writer.flush().expect("flush");
        drop(writer);
        let _ = sink.finalize().expect("finalize streaming sink");

        let rendered = String::from_utf8(buf.0.lock().unwrap().clone()).expect("utf8 jsonl");
        let parsed: Value = serde_json::from_str(rendered.trim()).expect("valid jsonl line");
        if include_hmac {
            assert_eq!(parsed["value_hmac"], json!(expected_hmac));
        } else {
            assert!(
                parsed.get("value_hmac").is_none(),
                "value_hmac must be omitted when include_value_hmac=false: {rendered}"
            );
        }
    }

    struct MemSeqReader(Cursor<Vec<u8>>);
    impl io::Read for MemSeqReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }
    impl SequentialReader for MemSeqReader {
        fn known_len(&self) -> Option<u64> {
            Some(self.0.get_ref().len() as u64)
        }
    }

    // F3 + F4: Deterministic Paused scan skips auto-export; resume_scan with export_format runs it on Completed
    struct DeterministicPauseSource {
        entered_tx: Mutex<Option<mpsc::Sender<()>>>,
        release_rx: Mutex<mpsc::Receiver<()>>,
    }
    impl DataSource for DeterministicPauseSource {
        fn source_id(&self) -> &'static str {
            "deterministic-pause-source"
        }
        fn discover(
            &self,
            cancel: &dyn Fn() -> bool,
            emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
                uri: String::from("file:///virtual/item1.txt"),
                source_id: String::from("virtual"),
                file_name: Some(String::from("item1.txt")),
                extension: Some(String::from("txt")),
                mime_hint: Some(String::from("text/plain")),
                total_bytes: 5,
                source_fingerprint: None,
                opaque_key: String::from("item1"),
            }));
            if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            let rx = self.release_rx.lock().unwrap();
            let _ = rx.recv_timeout(Duration::from_secs(5));
            if cancel() {
                return Ok(());
            }
            let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
                uri: String::from("file:///virtual/item2.txt"),
                source_id: String::from("virtual"),
                file_name: Some(String::from("item2.txt")),
                extension: Some(String::from("txt")),
                mime_hint: Some(String::from("text/plain")),
                total_bytes: 5,
                source_fingerprint: None,
                opaque_key: String::from("item2"),
            }));
            Ok(())
        }
        fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            Ok(OpenedObject::Sequential(Box::new(MemSeqReader(
                Cursor::new(b"hello".to_vec()),
            ))))
        }
    }

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let paused_out = tmp.path().join("paused.parquet");
    let pause_opts = StartScanOptions {
        output: ScanOutputTarget::Store,
        export_format: Some(String::from("mock-parquet")),
        export_out: Some(paused_out.clone()),
        ..StartScanOptions::default()
    };
    let pause_session = start_scan(
        &ws,
        ScanSource::Custom {
            source: Box::new(DeterministicPauseSource {
                entered_tx: Mutex::new(Some(entered_tx)),
                release_rx: Mutex::new(release_rx),
            }),
            targets: vec![String::from("virtual://pause")],
        },
        pause_opts,
    )
    .expect("start pause scan");
    entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("source entered discovery");
    pause_session.pause();
    let _ = release_tx.send(());
    let pause_outcome = pause_session.wait().expect("wait paused scan");
    assert!(
        matches!(pause_outcome.final_state, ScanLifecycleState::Paused { .. }),
        "expected deterministic Paused state, got {:?}",
        pause_outcome.final_state
    );
    assert!(
        !paused_out.exists(),
        "auto-export must not run when scan ends in Paused"
    );

    // F3: resume_scan honors export_format / export_out on Completed
    struct InstantSource;
    impl DataSource for InstantSource {
        fn source_id(&self) -> &'static str {
            "instant-source"
        }
        fn discover(
            &self,
            _cancel: &dyn Fn() -> bool,
            emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
                uri: String::from("file:///virtual/item2.txt"),
                source_id: String::from("virtual"),
                file_name: Some(String::from("item2.txt")),
                extension: Some(String::from("txt")),
                mime_hint: Some(String::from("text/plain")),
                total_bytes: 5,
                source_fingerprint: None,
                opaque_key: String::from("item2"),
            }));
            Ok(())
        }
        fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            Ok(OpenedObject::Sequential(Box::new(MemSeqReader(
                Cursor::new(b"hello".to_vec()),
            ))))
        }
    }

    let resumed_out = tmp.path().join("resumed.parquet");
    let paused_ulid = pause_outcome.scan_ulid.expect("paused scan_ulid");
    let resume_opts = ResumeScanOptions {
        custom_source: Some(Box::new(InstantSource)),
        export_format: Some(String::from("mock-parquet")),
        export_out: Some(resumed_out.clone()),
        export_include_value_hmac: true,
        ..ResumeScanOptions::default()
    };
    let resumed_outcome = resume_scan(&ws, &paused_ulid, resume_opts)
        .expect("resume scan")
        .wait()
        .expect("wait resumed scan");
    assert_eq!(resumed_outcome.final_state, ScanLifecycleState::Completed);
    assert_eq!(
        fs::read(&resumed_out).expect("resumed auto export file"),
        b"PARQUET-OK"
    );
}

#[test]
fn autoload_rejects_mismatched_manifest_id_and_ignores_unsigned_disk_manifest() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_root = tmp.path().join("ws");
    let store = WorkspaceStore::portable(&ws_root);
    store.init_dirs().expect("init_dirs");

    let sk = SigningKey::from_bytes(&[0x88u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let target = current_native_target_triple();
    let main_bin = b"fake-binary";
    let mismatched_manifest = br#"
id = "different-plugin-id"
version = "1.0.0"
kind = "extractor"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = ["extractor:pdf"]
"#;
    let index = json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": [{
            "id": "ads-extractor-pdfium",
            "version": "1.0.0",
            "kind": "extractor",
            "abi": "native-c-abi",
            "target_triple": target,
            "filename": "libads_extractor_pdfium.so",
            "sha256_hex": sha256_hex(main_bin),
            "size_bytes": main_bin.len(),
            "requires_core": ">=0.1.0",
            "companions": [{
                "filename": "pdfium.manifest.toml",
                "sha256_hex": sha256_hex(mismatched_manifest),
                "size_bytes": mismatched_manifest.len(),
                "install_relpath": "manifest.toml"
            }]
        }]
    });
    let index_bytes = serde_json::to_vec(&index).expect("index json");
    let bundle_bytes = build_signed_bundle(
        &sk,
        &index_bytes,
        &[
            ("libads_extractor_pdfium.so", main_bin),
            ("pdfium.manifest.toml", mismatched_manifest),
        ],
    );
    let bundle_path = tmp.path().join("mismatch.adsbundle");
    fs::write(&bundle_path, bundle_bytes).expect("write bundle");

    let svc = PluginService::new(&store);
    svc.install_bundle(&bundle_path, std::slice::from_ref(&pk_hex), true)
        .expect("install");

    // enable() must reject signed manifest.toml whose id mismatches bundle-index.json
    let enable_err = svc
        .enable("ads-extractor-pdfium")
        .expect_err("enable must reject signed manifest.toml with mismatched id");
    assert!(
        matches!(
            enable_err,
            AppError::Plugin(PluginError::InvalidManifest(_))
        ),
        "expected InvalidManifest from enable, got {enable_err:?}"
    );

    // Manually enabling in plugins/state.toml must still be rejected by autoload during Workspace::open
    store
        .save_plugin_state(&PluginStateConfig {
            schema_version: CONFIG_SCHEMA_VERSION,
            enabled: vec![String::from("ads-extractor-pdfium")],
            ..PluginStateConfig::default()
        })
        .expect("force enable in state.toml");

    let mut opts = WorkspaceOpenOptions::portable(&ws_root);
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    let err = Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect_err("manifest id mismatch must fail Workspace::open");
    assert!(
        matches!(err, AppError::Plugin(PluginError::InvalidManifest(_))),
        "expected InvalidManifest, got {err:?}"
    );

    // Disable mismatched plugin before testing bundle WITHOUT manifest.toml companion
    svc.disable("ads-extractor-pdfium").expect("disable");

    // Bundle WITHOUT manifest.toml companion, signed as native-c-abi
    let no_manifest_index = json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": [{
            "id": "ads-extractor-no-manifest",
            "version": "2.0.0",
            "kind": "extractor",
            "abi": "native-c-abi",
            "target_triple": target,
            "filename": "libads_extractor_no_manifest.so",
            "sha256_hex": sha256_hex(main_bin),
            "size_bytes": main_bin.len(),
            "requires_core": ">=0.1.0",
            "companions": []
        }]
    });
    let no_manifest_index_bytes = serde_json::to_vec(&no_manifest_index).expect("index json");
    let no_manifest_bundle = build_signed_bundle(
        &sk,
        &no_manifest_index_bytes,
        &[("libads_extractor_no_manifest.so", main_bin)],
    );
    let no_manifest_path = tmp.path().join("no_manifest.adsbundle");
    fs::write(&no_manifest_path, no_manifest_bundle).expect("write bundle");
    svc.install_bundle(&no_manifest_path, std::slice::from_ref(&pk_hex), false)
        .expect("install no-manifest bundle");

    // Plant an unsigned manifest.toml on disk with foreign id and abi = "wasm-wit"
    let planted_manifest = br#"
id = "foreign-evil-id"
version = "9.9.9"
kind = "extractor"
abi = "wasm-wit"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = ["extractor:evil"]
description = "Unsigned planted manifest"
"#;
    fs::write(
        store
            .paths()
            .plugins_modules_dir()
            .join("ads-extractor-no-manifest")
            .join("manifest.toml"),
        planted_manifest,
    )
    .expect("plant unsigned manifest.toml");

    // 1. info() ignores unsigned disk manifest.toml when verified == true
    let info = svc.info("ads-extractor-no-manifest").expect("info");
    assert!(info.verified);
    assert_eq!(info.version.as_deref(), Some("2.0.0"));
    assert_eq!(info.abi.as_deref(), Some("native-c-abi"));
    assert_eq!(info.description, None);

    // 2. enable() ignores unsigned disk manifest.toml
    assert!(svc.enable("ads-extractor-no-manifest").expect("enable"));

    // 3. autoload (Workspace::open) ignores unsigned disk manifest.toml
    let mut open_opts = WorkspaceOpenOptions::portable(&ws_root);
    open_opts.extractor_registry = Some(Arc::new(ExtractorRegistry::new()));
    open_opts.pack_discovery.env_packs_dir_override = Some(None);
    open_opts.pack_discovery.binary_packs_dir_override = Some(None);
    let _ws = Workspace::open_with_keystore(open_opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("autoload must ignore unsigned disk manifest.toml");

    // 4. set_isolation_override() ignores unsigned disk manifest.toml (even when untrusted)
    svc.set_isolation_override("ads-extractor-no-manifest", IsolationOverride::OutOfProcess)
        .expect("out-of-process allowed for trusted native plugin");
    assert!(svc.trust_remove(&pk_hex).expect("remove trust key"));
    let iso_err = svc
        .set_isolation_override("ads-extractor-no-manifest", IsolationOverride::InProcess)
        .expect_err("untrusted module must ignore planted abi=wasm-wit and reject in-process");
    assert!(
        matches!(
            iso_err,
            AppError::Plugin(PluginError::IsolationPolicyViolation(_))
        ),
        "expected IsolationPolicyViolation, got {iso_err:?}"
    );
}

#[test]
fn enable_rejects_incompatible_core_and_set_config_rejects_tampered_schema() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_root = tmp.path().join("ws");
    let store = WorkspaceStore::portable(&ws_root);
    store.init_dirs().expect("init_dirs");

    let sk = SigningKey::from_bytes(&[0x99u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let target = current_native_target_triple();
    let main_bin = b"fake-binary";

    // 1. Incompatible requires_core must be rejected by enable()
    let incompat_index = json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": [{
            "id": "ads-extractor-future",
            "version": "1.0.0",
            "kind": "extractor",
            "abi": "native-c-abi",
            "target_triple": target,
            "filename": "libads_extractor_future.so",
            "sha256_hex": sha256_hex(main_bin),
            "size_bytes": main_bin.len(),
            "requires_core": ">=99.0.0",
            "companions": []
        }]
    });
    let incompat_bytes = build_signed_bundle(
        &sk,
        &serde_json::to_vec(&incompat_index).expect("index"),
        &[("libads_extractor_future.so", main_bin)],
    );
    let incompat_path = tmp.path().join("future.adsbundle");
    fs::write(&incompat_path, incompat_bytes).expect("write bundle");

    let svc = PluginService::new(&store);
    svc.install_bundle(&incompat_path, std::slice::from_ref(&pk_hex), true)
        .expect("install future bundle");
    let core_err = svc
        .enable("ads-extractor-future")
        .expect_err("enable must reject incompatible requires_core");
    assert!(
        matches!(
            core_err,
            AppError::Plugin(PluginError::IncompatibleCoreVersion { .. })
        ),
        "expected IncompatibleCoreVersion, got {core_err:?}"
    );

    // 2. Tampering config.schema.json on disk must be rejected by set_config()
    let pdfium_path = tmp.path().join("pdfium.adsbundle");
    fs::write(&pdfium_path, build_pdfium_test_bundle(&sk)).expect("write pdfium bundle");
    svc.install_bundle(&pdfium_path, &[], false)
        .expect("install pdfium bundle");

    let schema_path = store
        .paths()
        .plugins_modules_dir()
        .join("ads-extractor-pdfium")
        .join("config.schema.json");
    // Attacker overwrites schema to remove x-ads-widget: secret
    fs::write(
        &schema_path,
        br#"{"type":"object","properties":{"api_token":{"type":"string"}}}"#,
    )
    .expect("tamper config.schema.json");

    let mut updates = serde_json::Map::new();
    updates.insert(String::from("api_token"), json!("plaintext-bypass"));
    let tamper_err = svc
        .set_config("ads-extractor-pdfium", &updates)
        .expect_err("set_config must reject tampered config.schema.json");
    assert!(
        matches!(
            tamper_err,
            AppError::Bundle(BundleError::ArtifactDigestMismatch { .. })
        ),
        "expected ArtifactDigestMismatch, got {tamper_err:?}"
    );
}

#[test]
fn start_scan_validates_auto_export_options_before_running_pipeline() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_root = tmp.path().join("ws");
    let target_dir = tmp.path().join("input");
    fs::create_dir_all(&target_dir).expect("create input");
    fs::write(target_dir.join("note.txt"), "hello world").expect("write note");

    let mut opts = WorkspaceOpenOptions::portable(&ws_root);
    opts.init_dirs = true;
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    let ws = Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open ws");

    // 1. Unknown export_format must fail before starting scan
    let err_unknown = start_scan(
        &ws,
        ScanSource::fs_paths(vec![target_dir.clone()]),
        StartScanOptions {
            output: ScanOutputTarget::Store,
            export_format: Some(String::from("no-such-format")),
            export_out: Some(tmp.path().join("out.bin")),
            ..StartScanOptions::default()
        },
    )
    .expect_err("unknown export_format must fail before scan");
    assert!(
        matches!(
            err_unknown,
            AppError::Export(ExportError::UnsupportedExportFormat { .. })
        ),
        "expected UnsupportedExportFormat, got {err_unknown:?}"
    );

    // 2. export_out without export_format must fail before starting scan
    let err_no_fmt = start_scan(
        &ws,
        ScanSource::fs_paths(vec![target_dir.clone()]),
        StartScanOptions {
            output: ScanOutputTarget::Store,
            export_format: None,
            export_out: Some(tmp.path().join("orphan.jsonl")),
            ..StartScanOptions::default()
        },
    )
    .expect_err("export_out without export_format must fail");
    assert!(
        matches!(err_no_fmt, AppError::InvalidInput(_)),
        "expected InvalidInput, got {err_no_fmt:?}"
    );

    // 3. export_format without export_out must fail before starting scan
    let err_no_out = start_scan(
        &ws,
        ScanSource::fs_paths(vec![target_dir.clone()]),
        StartScanOptions {
            output: ScanOutputTarget::Store,
            export_format: Some(String::from("jsonl")),
            export_out: None,
            ..StartScanOptions::default()
        },
    )
    .expect_err("export_format without export_out must fail");
    assert!(
        matches!(err_no_out, AppError::InvalidInput(_)),
        "expected InvalidInput, got {err_no_out:?}"
    );

    // 4. Streaming-only output with auto-export must fail before starting scan
    let err_no_store = start_scan(
        &ws,
        ScanSource::fs_paths(vec![target_dir]),
        StartScanOptions {
            output: ScanOutputTarget::Streaming {
                format: ads_app::StreamExportFormat::Jsonl,
                writer: Box::new(Vec::new()),
                excel_bom: false,
                tool_version: None,
                include_value_hmac: false,
            },
            export_format: Some(String::from("jsonl")),
            export_out: Some(tmp.path().join("stream_auto.jsonl")),
            ..StartScanOptions::default()
        },
    )
    .expect_err("auto-export without ScanStore must fail");
    assert!(
        matches!(err_no_store, AppError::InvalidInput(_)),
        "expected InvalidInput, got {err_no_store:?}"
    );

    // Confirm no scan was created in scans/index.json by any of the rejected starts
    assert!(
        ws.store().list_scans().expect("list_scans").is_empty(),
        "rejected start_scan must not create a ScanStore entry"
    );
}

fn build_analyzer_test_bundle(
    signing_key: &SigningKey,
    plugin_id: &str,
    estimated_rss_mib: Option<u32>,
    large_companion_bytes: Option<&[u8]>,
) -> Vec<u8> {
    let target = current_native_target_triple();
    let main_so = b"fake-analyzer-so-binary";
    let rss_line = estimated_rss_mib
        .map(|v| format!("estimated_rss_mib = {v}\n"))
        .unwrap_or_default();
    let manifest_toml = format!(
        r#"
id = "{plugin_id}"
version = "1.0.0"
kind = "analyzer"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = ["analyzer:ner"]
isolation = "auto"
description = "Test ONNX NER analyzer"

[analyzer]
target_detectors = ["ru.full_name"]
max_chunk_bytes = 8192
max_batch_chunks = 4
supports_field_names = true
{rss_line}"#
    );
    let schema_json = serde_json::to_vec(&json!({
        "type": "object",
        "properties": {
            "org_mode": { "type": "string", "enum": ["boost", "standalone", "off"] }
        },
        "additionalProperties": false
    }))
    .expect("schema json");

    let mut companions = vec![
        json!({
            "filename": "manifest.toml",
            "sha256_hex": sha256_hex(manifest_toml.as_bytes()),
            "size_bytes": manifest_toml.len()
        }),
        json!({
            "filename": "config.schema.json",
            "sha256_hex": sha256_hex(&schema_json),
            "size_bytes": schema_json.len()
        }),
    ];
    let mut artifacts: Vec<(&str, &[u8])> = vec![
        ("libads_analyzer_test.so", main_so),
        ("manifest.toml", manifest_toml.as_bytes()),
        ("config.schema.json", &schema_json),
    ];
    if let Some(model_bytes) = large_companion_bytes {
        companions.push(json!({
            "filename": "model.int8.onnx",
            "sha256_hex": sha256_hex(model_bytes),
            "size_bytes": model_bytes.len()
        }));
        artifacts.push(("model.int8.onnx", model_bytes));
    }

    let index = json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": [
            {
                "id": plugin_id,
                "version": "1.0.0",
                "kind": "analyzer",
                "abi": "native-c-abi",
                "target_triple": target,
                "filename": "libads_analyzer_test.so",
                "sha256_hex": sha256_hex(main_so),
                "size_bytes": main_so.len(),
                "requires_core": ">=0.1.0",
                "companions": companions
            }
        ]
    });
    let index_bytes = serde_json::to_vec(&index).expect("index json");
    build_signed_bundle(signing_key, &index_bytes, &artifacts)
}

#[test]
fn analyzer_autoload_respects_memory_budget_disable_analyzers_lazy_4mib_and_preflight_tamper() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_root = tmp.path().join("ws");
    let store = WorkspaceStore::portable(&ws_root);
    store.init_dirs().expect("init dirs");

    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let big_model = vec![0xCDu8; 4 * 1024 * 1024 + 128];

    // Install two analyzers:
    // 1) 320 MiB with >4 MiB companion
    // 2) omitted estimated_rss_mib (defaults to 256 MiB)
    let bundle_320 = build_analyzer_test_bundle(
        &signing_key,
        "ads-analyzer-onnx-ner",
        Some(320),
        Some(&big_model),
    );
    let bundle_320_path = tmp.path().join("ner_320.adsbundle");
    fs::write(&bundle_320_path, &bundle_320).expect("write bundle_320");

    let bundle_default =
        build_analyzer_test_bundle(&signing_key, "ads-analyzer-z-default-rss", None, None);
    let bundle_default_path = tmp.path().join("ner_default.adsbundle");
    fs::write(&bundle_default_path, &bundle_default).expect("write bundle_default");

    let svc = PluginService::new(&store);
    svc.install_bundle(&bundle_320_path, std::slice::from_ref(&pubkey_hex), true)
        .expect("install 320");
    svc.install_bundle(
        &bundle_default_path,
        std::slice::from_ref(&pubkey_hex),
        true,
    )
    .expect("install default");
    svc.enable("ads-analyzer-onnx-ner").expect("enable 320");
    svc.enable("ads-analyzer-z-default-rss")
        .expect("enable default");

    // 1. Quiet under cgroup memory.max = 854 MiB -> total_budget_mib = 128 -> analyzer_budget_mib = 64
    let gov_quiet_cgroup = Arc::new(MemoryGovernor::new(
        MemoryProfile::Quiet,
        854 * 1024 * 1024,
        Some(854 * 1024 * 1024),
        4,
    ));
    assert_eq!(
        (gov_quiet_cgroup.plan().total_budget_bytes / (1024 * 1024)) / 2,
        64
    );
    let ws_cgroup = Workspace::open(WorkspaceOpenOptions {
        mode: ads_app::WorkspaceMode::Portable {
            root: ws_root.clone(),
        },
        keystore_backend: Some(Box::new(InMemoryKeystoreBackend::new())),
        memory_profile_override: Some(MemoryProfile::Quiet),
        governor_override: Some(gov_quiet_cgroup),
        ..WorkspaceOpenOptions::default()
    })
    .expect("open quiet cgroup");
    assert!(ws_cgroup.analyzer_backends().is_empty());
    assert!(ws_cgroup.plugin_warnings().contains(
        &PluginLoadWarning::AnalyzerSkippedMemoryBudget {
            plugin_id: String::from("ads-analyzer-onnx-ner"),
            estimated_rss_mib: 320,
            budget_mib: 64,
        }
    ));
    assert!(ws_cgroup.plugin_warnings().contains(
        &PluginLoadWarning::AnalyzerSkippedMemoryBudget {
            plugin_id: String::from("ads-analyzer-z-default-rss"),
            estimated_rss_mib: 256,
            budget_mib: 64,
        }
    ));

    // 2. Quiet on 8 GiB RAM -> total_budget_mib = 256 -> analyzer_budget_mib = 128
    let gov_quiet_8g = Arc::new(MemoryGovernor::new(
        MemoryProfile::Quiet,
        8 * 1024 * 1024 * 1024,
        None,
        4,
    ));
    assert_eq!(
        (gov_quiet_8g.plan().total_budget_bytes / (1024 * 1024)) / 2,
        128
    );
    let ws_quiet = Workspace::open(WorkspaceOpenOptions {
        mode: ads_app::WorkspaceMode::Portable {
            root: ws_root.clone(),
        },
        keystore_backend: Some(Box::new(InMemoryKeystoreBackend::new())),
        memory_profile_override: Some(MemoryProfile::Quiet),
        governor_override: Some(gov_quiet_8g),
        ..WorkspaceOpenOptions::default()
    })
    .expect("open quiet 8g");
    assert!(ws_quiet.analyzer_backends().is_empty());
    assert!(
        ws_quiet
            .plugin_warnings()
            .contains(&PluginLoadWarning::AnalyzerSkippedMemoryBudget {
                plugin_id: String::from("ads-analyzer-onnx-ner"),
                estimated_rss_mib: 320,
                budget_mib: 128,
            })
    );

    // 3. Balanced on 8 GiB RAM -> total_budget_mib = 1024 -> analyzer_budget_mib = 512.
    //    First analyzer (320 <= 512) loads lazily; second (320 + 256 = 576 > 512) is skipped!
    //    Tamper the >4 MiB model BEFORE Workspace::open to prove lazy verification does NOT
    //    read/hash >4 MiB companions during Workspace::open.
    let model_path = store
        .paths()
        .plugins_modules_dir()
        .join("ads-analyzer-onnx-ner")
        .join("model.int8.onnx");
    let mut tampered = big_model;
    tampered[0] ^= 0xFF;
    fs::write(&model_path, &tampered).expect("tamper model");

    let gov_balanced_8g = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        8 * 1024 * 1024 * 1024,
        None,
        4,
    ));
    assert_eq!(
        (gov_balanced_8g.plan().total_budget_bytes / (1024 * 1024)) / 2,
        512
    );
    let ws_balanced = Workspace::open(WorkspaceOpenOptions {
        mode: ads_app::WorkspaceMode::Portable {
            root: ws_root.clone(),
        },
        keystore_backend: Some(Box::new(InMemoryKeystoreBackend::new())),
        memory_profile_override: Some(MemoryProfile::Balanced),
        governor_override: Some(Arc::clone(&gov_balanced_8g)),
        ..WorkspaceOpenOptions::default()
    })
    .expect("open balanced must succeed lazily without hashing >4 MiB companion");
    assert_eq!(ws_balanced.analyzer_backends().len(), 1);
    assert_eq!(
        ws_balanced.analyzer_backends()[0].backend_id(),
        "ads-analyzer-onnx-ner"
    );
    assert!(ws_balanced.plugin_warnings().contains(
        &PluginLoadWarning::AnalyzerSkippedMemoryBudget {
            plugin_id: String::from("ads-analyzer-z-default-rss"),
            estimated_rss_mib: 256,
            budget_mib: 512,
        }
    ));

    // 4. Starting a scan runs ScanPipeline::run preflight -> ensure_initialized() catches tampered >4 MiB model!
    let target_dir = tmp.path().join("scan_target");
    fs::create_dir_all(&target_dir).expect("target dir");
    fs::write(target_dir.join("doc.txt"), "Иван Петров").expect("write doc");
    let session = start_scan(
        &ws_balanced,
        ScanSource::fs_paths(vec![target_dir]),
        StartScanOptions {
            output: ScanOutputTarget::Store,
            ..StartScanOptions::default()
        },
    )
    .expect("spawn session");
    let err = session
        .wait()
        .expect_err("tampered >4 MiB model must fail preflight in ScanPipeline::run");
    assert!(
        matches!(
            err,
            AppError::Pipeline(ads_flow::PipelineError::AnalyzerPreflightFailed { .. })
        ),
        "expected AnalyzerPreflightFailed, got {err:?}"
    );

    // 5. disable_analyzers = true (`--no-analyzers`) skips all analyzers with 0 warnings.
    let ws_no_analyzers = Workspace::open(WorkspaceOpenOptions {
        mode: ads_app::WorkspaceMode::Portable { root: ws_root },
        keystore_backend: Some(Box::new(InMemoryKeystoreBackend::new())),
        disable_analyzers: true,
        memory_profile_override: Some(MemoryProfile::Balanced),
        governor_override: Some(gov_balanced_8g),
        ..WorkspaceOpenOptions::default()
    })
    .expect("open with disable_analyzers");
    assert!(ws_no_analyzers.analyzer_backends().is_empty());
    assert_eq!(ws_no_analyzers.plugin_warnings(), Vec::new());
}

fn build_connector_test_bundle(
    signing_key: &SigningKey,
    plugin_id: &str,
    isolation: &str,
    extra_companions: &[(&str, &str, &[u8])],
) -> Vec<u8> {
    let target = current_native_target_triple();
    // Deliberately non-ELF bytes: if `Workspace::open` attempted `dlopen`, it would fail.
    let main_bytes = b"fake-non-elf-connector-cdylib-bytes";
    let manifest_toml = format!(
        r#"
id = "{plugin_id}"
version = "1.4.0"
kind = "connector"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = ["connector:s3"]
isolation = "{isolation}"
description = "S3 object storage connector"

[connector]
category = "file_object"
uri_schemes = ["s3", "s3a"]
supports_write_back = true
supports_random_access = true
"#
    );
    let schema_bytes = serde_json::to_vec(&json!({
        "type": "object",
        "properties": {
            "host": {
                "type": "string",
                "title": "Endpoint Host",
                "x-ads-i18n-key": "field-host"
            },
            "bucket": {
                "type": "string",
                "title": "Bucket Name",
                "x-ads-i18n-key": "field-bucket"
            },
            "access_secret": {
                "type": "string",
                "x-ads-widget": "secret",
                "x-ads-i18n-key": "field-secret"
            }
        },
        "required": ["host", "bucket"],
        "additionalProperties": false
    }))
    .expect("schema json");

    let mut companions_json = vec![
        json!({
            "filename": "connector.manifest.toml",
            "sha256_hex": sha256_hex(manifest_toml.as_bytes()),
            "size_bytes": manifest_toml.len(),
            "install_relpath": "manifest.toml"
        }),
        json!({
            "filename": "connector.config.schema.json",
            "sha256_hex": sha256_hex(&schema_bytes),
            "size_bytes": schema_bytes.len(),
            "install_relpath": "config.schema.json"
        }),
    ];
    let mut artifacts: Vec<(&str, &[u8])> = vec![
        ("libads_connector_s3.so", main_bytes),
        ("connector.manifest.toml", manifest_toml.as_bytes()),
        ("connector.config.schema.json", &schema_bytes),
    ];
    for (artifact_name, install_relpath, bytes) in extra_companions {
        companions_json.push(json!({
            "filename": artifact_name,
            "sha256_hex": sha256_hex(bytes),
            "size_bytes": bytes.len(),
            "install_relpath": install_relpath
        }));
        artifacts.push((artifact_name, bytes));
    }

    let index = json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": [
            {
                "id": plugin_id,
                "version": "1.4.0",
                "kind": "connector",
                "abi": "native-c-abi",
                "target_triple": target,
                "filename": "libads_connector_s3.so",
                "sha256_hex": sha256_hex(main_bytes),
                "size_bytes": main_bytes.len(),
                "requires_core": ">=0.1.0",
                "companions": companions_json
            }
        ]
    });
    let index_bytes = serde_json::to_vec(&index).expect("serialize index");
    build_signed_bundle(signing_key, &index_bytes, &artifacts)
}

#[test]
fn connector_autoload_trusted_registers_lazily_without_dlopen_or_global_config() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_root = tmp.path().join("ws");
    let store = WorkspaceStore::portable(&ws_root);
    store.init_dirs().expect("init_dirs");

    let sk = SigningKey::from_bytes(&[0x61u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let bundle_path = tmp.path().join("s3-connector.adsbundle");
    fs::write(
        &bundle_path,
        build_connector_test_bundle(&sk, "ads-connector-s3", "auto", &[]),
    )
    .expect("write bundle");

    let svc = PluginService::new(&store);
    svc.install_bundle(&bundle_path, std::slice::from_ref(&pk_hex), true)
        .expect("install connector");
    svc.enable("ads-connector-s3").expect("enable connector");

    // No plugins/config/ads-connector-s3.toml exists even though schema requires `host` & `bucket`.
    // Artifact is non-ELF bytes, so `Workspace::open` proves 0 `dlopen` calls.
    let mut opts = WorkspaceOpenOptions::portable(&ws_root);
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    let ws = Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("Workspace::open must succeed for trusted connector without global config");

    assert!(
        ws.plugin_warnings().is_empty(),
        "got {:?}",
        ws.plugin_warnings()
    );
    let reg = ws.connector_registry();
    assert!(reg.has_plugin("ads-connector-s3"));
    assert!(!reg.is_blocked("ads-connector-s3"));
    assert_eq!(reg.list_ids(), vec![String::from("ads-connector-s3")]);
    let meta = reg
        .get_metadata("ads-connector-s3")
        .expect("connector metadata");
    assert_eq!(meta.category, ads_plugin::ConnectorCategory::FileObject);
    assert_eq!(meta.uri_schemes, vec!["s3", "s3a"]);
    assert!(meta.supports_write_back);
}

#[test]
fn connector_autoload_out_of_process_blocks_isolation_without_failing_open() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_root = tmp.path().join("ws");
    let store = WorkspaceStore::portable(&ws_root);
    store.init_dirs().expect("init_dirs");

    let sk = SigningKey::from_bytes(&[0x62u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let bundle_path = tmp.path().join("s3-oop.adsbundle");
    fs::write(
        &bundle_path,
        build_connector_test_bundle(&sk, "ads-connector-oop", "out-of-process", &[]),
    )
    .expect("write bundle");

    let svc = PluginService::new(&store);
    svc.install_bundle(&bundle_path, std::slice::from_ref(&pk_hex), true)
        .expect("install oop connector");
    svc.enable("ads-connector-oop")
        .expect("enable oop connector");

    let mut opts = WorkspaceOpenOptions::portable(&ws_root);
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    let ws = Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("Workspace::open must succeed with BlockedIsolation warning");

    assert!(
        ws.plugin_warnings()
            .contains(&PluginLoadWarning::UnsupportedConnectorIsolation {
                plugin_id: String::from("ads-connector-oop"),
            }),
        "expected UnsupportedConnectorIsolation, got {:?}",
        ws.plugin_warnings()
    );
    assert!(ws.connector_registry().has_plugin("ads-connector-oop"));
    assert!(ws.connector_registry().is_blocked("ads-connector-oop"));

    let conn: ads_app::ConnectionConfig = serde_json::from_value(json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "id": "oop-s3",
        "plugin_id": "ads-connector-oop",
        "config": { "host": "s3.internal", "bucket": "data" },
        "secrets": {}
    }))
    .expect("connection config");
    ws.connections().create(&conn).expect("create connection");

    let err = ws
        .connector_registry()
        .open_connection(&ws.connections(), "oop-s3", &ads_app::SecretResolver::new())
        .expect_err("blocked connector must return IsolationPolicyViolation");
    assert!(
        matches!(
            err,
            AppError::Plugin(PluginError::IsolationPolicyViolation(_))
        ),
        "expected IsolationPolicyViolation, got {err:?}"
    );
}

#[test]
fn connector_autoload_untrusted_in_process_override_fails_fast() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_root = tmp.path().join("ws");
    let store = WorkspaceStore::portable(&ws_root);
    store.init_dirs().expect("init_dirs");

    let sk = SigningKey::from_bytes(&[0x63u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let bundle_path = tmp.path().join("s3-untrusted.adsbundle");
    fs::write(
        &bundle_path,
        build_connector_test_bundle(&sk, "ads-connector-untrusted", "auto", &[]),
    )
    .expect("write bundle");

    let svc = PluginService::new(&store);
    svc.install_bundle(&bundle_path, std::slice::from_ref(&pk_hex), true)
        .expect("install connector");
    svc.enable("ads-connector-untrusted").expect("enable");

    // Remove trust key -> module is now Untrusted, then force IsolationOverride::InProcess in state.toml.
    assert!(svc.trust_remove(&pk_hex).expect("remove trust key"));
    let mut iso_overrides = BTreeMap::new();
    iso_overrides.insert(
        String::from("ads-connector-untrusted"),
        IsolationOverride::InProcess,
    );
    store
        .save_plugin_state(&PluginStateConfig {
            enabled: vec![String::from("ads-connector-untrusted")],
            isolation_overrides: iso_overrides,
            ..PluginStateConfig::default()
        })
        .expect("save state");

    let mut opts = WorkspaceOpenOptions::portable(&ws_root);
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    let err = Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect_err("Untrusted + InProcess must fail fast in Workspace::open");
    assert!(
        matches!(
            err,
            AppError::Plugin(PluginError::IsolationPolicyViolation(_))
        ),
        "expected IsolationPolicyViolation, got {err:?}"
    );
}

#[test]
fn connector_open_connection_re_verifies_small_files_sha256_before_dlopen() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_root = tmp.path().join("ws");
    let store = WorkspaceStore::portable(&ws_root);
    store.init_dirs().expect("init_dirs");

    let sk = SigningKey::from_bytes(&[0x64u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let bundle_path = tmp.path().join("s3-tamper.adsbundle");
    fs::write(
        &bundle_path,
        build_connector_test_bundle(&sk, "ads-connector-tamper", "auto", &[]),
    )
    .expect("write bundle");

    let svc = PluginService::new(&store);
    svc.install_bundle(&bundle_path, std::slice::from_ref(&pk_hex), true)
        .expect("install connector");
    svc.enable("ads-connector-tamper").expect("enable");

    let mut opts = WorkspaceOpenOptions::portable(&ws_root);
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    let ws = Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("Workspace::open succeeds before tampering");

    let conn: ads_app::ConnectionConfig = serde_json::from_value(json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "id": "tamper-conn",
        "plugin_id": "ads-connector-tamper",
        "config": { "host": "s3.internal", "bucket": "data" },
        "secrets": {}
    }))
    .expect("connection config");
    ws.connections().create(&conn).expect("create connection");

    // Tamper with the small (<= 4 MiB) library binary on disk AFTER Workspace::open!
    let lib_path = store
        .paths()
        .plugins_modules_dir()
        .join("ads-connector-tamper")
        .join("libads_connector_s3.so");
    fs::write(&lib_path, b"tampered-connector-binary-after-open!").expect("tamper lib");

    let err = ws
        .connector_registry()
        .open_connection(
            &ws.connections(),
            "tamper-conn",
            &ads_app::SecretResolver::new(),
        )
        .expect_err("runtime SHA-256 re-verification must reject tampered <= 4 MiB file");
    assert!(
        matches!(
            err,
            AppError::Bundle(BundleError::ArtifactDigestMismatch { .. })
        ),
        "expected ArtifactDigestMismatch, got {err:?}"
    );
}

#[test]
fn connector_registry_re_verifies_small_companion_and_rejects_post_open_tampering() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_root = tmp.path().join("ws");
    let store = WorkspaceStore::portable(&ws_root);
    store.init_dirs().expect("init_dirs");

    let sk = SigningKey::from_bytes(&[0x67u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let helper_bytes = b"small-companion-helper-bytes-under-4mib";
    let bundle_path = tmp.path().join("s3-comp-tamper.adsbundle");
    fs::write(
        &bundle_path,
        build_connector_test_bundle(
            &sk,
            "ads-connector-comp-tamper",
            "auto",
            &[("helper.bin", "helper.bin", helper_bytes)],
        ),
    )
    .expect("write bundle");

    let svc = PluginService::new(&store);
    svc.install_bundle(&bundle_path, std::slice::from_ref(&pk_hex), true)
        .expect("install connector");
    svc.enable("ads-connector-comp-tamper").expect("enable");

    let mut opts = WorkspaceOpenOptions::portable(&ws_root);
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    let ws = Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("Workspace::open succeeds before companion tampering");

    let conn: ads_app::ConnectionConfig = serde_json::from_value(json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "id": "comp-tamper-conn",
        "plugin_id": "ads-connector-comp-tamper",
        "config": { "host": "s3.internal", "bucket": "data" },
        "secrets": {}
    }))
    .expect("connection config");
    ws.connections().create(&conn).expect("create connection");

    // Tamper with a small (<= 4 MiB) companion file on disk AFTER Workspace::open!
    let comp_path = store
        .paths()
        .plugins_modules_dir()
        .join("ads-connector-comp-tamper")
        .join("helper.bin");
    fs::write(&comp_path, b"tampered-small-companion-after-open!").expect("tamper companion");

    let err = ws
        .connector_registry()
        .open_connection(
            &ws.connections(),
            "comp-tamper-conn",
            &ads_app::SecretResolver::new(),
        )
        .expect_err("runtime SHA-256 re-verification must reject tampered <= 4 MiB companion");
    assert!(
        matches!(
            err,
            AppError::Bundle(BundleError::ArtifactDigestMismatch { .. })
        ),
        "expected ArtifactDigestMismatch, got {err:?}"
    );
}

#[test]
fn workspace_open_options_connector_factories_injects_mock_and_resolves_secrets() {
    use ads_plugin_runtime::{
        ConnectorCapabilities, ConnectorDiscoverContext, ConnectorOpError, ConnectorOpenOptions,
        ConnectorRuntimeBackend, ConnectorRuntimeHandle, ConnectorWriteRequest,
        ConnectorWriteResult, PluginConnectorAdapter,
    };

    struct MockBackend {
        caps: ConnectorCapabilities,
    }

    impl ConnectorRuntimeBackend for MockBackend {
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
            _cancel: &dyn Fn() -> bool,
            _emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), ConnectorOpError> {
            Ok(())
        }
        fn open_object(
            &self,
            _opaque_key: &str,
            _opts: &ConnectorOpenOptions,
        ) -> Result<Box<dyn ConnectorRuntimeHandle>, ConnectorOpError> {
            Err(ConnectorOpError::Unsupported(String::from("mock")))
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
            _reader: &mut (dyn io::Read + Send),
            _cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
        ) -> Result<ConnectorWriteResult, ConnectorOpError> {
            Err(ConnectorOpError::Unsupported(String::from("mock")))
        }
        fn resolve_uri_to_key(&self, uri: &str) -> Result<String, ConnectorOpError> {
            Ok(uri.to_owned())
        }
    }

    struct MockFactory {
        seen_runtime_json: Arc<Mutex<Option<String>>>,
        schema: Arc<ads_plugin::ConfigSchema>,
    }

    impl ads_app::ConnectorFactory for MockFactory {
        fn open(
            &self,
            plugin_id: &str,
            connection_id: &str,
            runtime_config_json: &[u8],
        ) -> Result<Arc<PluginConnectorAdapter>, AppError> {
            let text = String::from_utf8(runtime_config_json.to_vec())
                .map_err(|e| AppError::InvalidInput(e.to_string()))?;
            *self.seen_runtime_json.lock().expect("lock") = Some(text);
            let backend = Arc::new(MockBackend {
                caps: ConnectorCapabilities {
                    cap_flags: ads_plugin::ADS_CONNECTOR_CAP_TEST_CONNECTION,
                    max_concurrent_opens: 4,
                    uri_schemes: vec![String::from("mock")],
                },
            });
            Ok(Arc::new(PluginConnectorAdapter::new(
                format!("{plugin_id}:{connection_id}"),
                backend,
            )))
        }

        fn metadata(&self) -> Option<ads_plugin::ConnectorManifestMetadata> {
            Some(ads_plugin::ConnectorManifestMetadata {
                category: ads_plugin::ConnectorCategory::FileObject,
                uri_schemes: vec![String::from("mock")],
                supports_write_back: false,
                supports_cursor_resume: false,
                supports_random_access: false,
                supports_test_connection: true,
            })
        }

        fn config_schema(&self) -> Option<Arc<ads_plugin::ConfigSchema>> {
            Some(Arc::clone(&self.schema))
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let ws_root = tmp.path().join("ws");
    let store = WorkspaceStore::portable(&ws_root);
    store.init_dirs().expect("init_dirs");

    let seen_runtime_json = Arc::new(Mutex::new(None));
    let schema = Arc::new(
        ads_plugin::ConfigSchema::from_value(json!({
            "type": "object",
            "properties": {
                "host": { "type": "string" },
                "auth": {
                    "type": "object",
                    "properties": {
                        "token": { "type": "string", "x-ads-widget": "secret" }
                    },
                    "required": ["token"]
                }
            },
            "required": ["host", "auth"]
        }))
        .expect("schema"),
    );

    let factory = Arc::new(MockFactory {
        seen_runtime_json: Arc::clone(&seen_runtime_json),
        schema,
    });

    let mut opts = WorkspaceOpenOptions::portable(&ws_root);
    opts.connector_factories
        .insert(String::from("mock-connector"), factory);
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    let ws = Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace with mock factory");

    ws.try_secret_vault()
        .expect("secret vault")
        .set("mock_tok", "top-secret-token-value")
        .expect("set secret");

    let conn: ads_app::ConnectionConfig = serde_json::from_value(json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "id": "mock-conn",
        "plugin_id": "mock-connector",
        "config": { "host": "mock.internal" },
        "secrets": { "auth.token": "vault:mock_tok" }
    }))
    .expect("conn");
    ws.connections().create(&conn).expect("create conn");

    let resolver =
        ads_app::SecretResolver::new().with_vault(ws.try_secret_vault().expect("secret vault"));
    let opened = ws
        .connector_registry()
        .open_connection(&ws.connections(), "mock-conn", &resolver)
        .expect("open mock connection");

    assert_eq!(opened.plugin_id, "mock-connector");
    assert_eq!(opened.connection_id, "mock-conn");
    assert_eq!(
        opened.config_redacted,
        json!({
            "host": "mock.internal",
            "auth": { "token": "[REDACTED]" }
        })
    );
    assert!(opened.connector_meta.is_some());
    assert_eq!(
        opened
            .adapter
            .test_connection(None)
            .expect("test_connection"),
        "ok"
    );

    let captured = seen_runtime_json
        .lock()
        .expect("lock")
        .clone()
        .expect("factory received runtime JSON");
    let captured_val: Value = serde_json::from_str(&captured).expect("valid JSON");
    assert_eq!(captured_val["auth"]["token"], "top-secret-token-value");

    // Uninstalled connector plugin returns ConnectorNotInstalled
    let missing_conn: ads_app::ConnectionConfig = serde_json::from_value(json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "id": "missing-conn",
        "plugin_id": "nonexistent-connector",
        "config": {},
        "secrets": {}
    }))
    .expect("missing conn");
    ws.connections()
        .create(&missing_conn)
        .expect("create missing conn");
    let err = ws
        .connector_registry()
        .open_connection(&ws.connections(), "missing-conn", &resolver)
        .expect_err("uninstalled plugin must fail");
    assert!(
        matches!(err, AppError::ConnectorNotInstalled { .. }),
        "expected ConnectorNotInstalled, got {err:?}"
    );
}

#[test]
fn plugin_service_ui_fields_loads_localized_descriptors_lazily_with_large_companion() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_root = tmp.path().join("ws");
    let store = WorkspaceStore::portable(&ws_root);
    store.init_dirs().expect("init_dirs");

    let sk = SigningKey::from_bytes(&[0x65u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let ru_ftl = b"field-host = \xd0\xa5\xd0\xbe\xd1\x81\xd1\x82 \xd1\x81\xd0\xb5\xd1\x80\xd0\xb2\xd0\xb5\xd1\x80\xd0\xb0\n    .description = \xd0\x90\xd0\xb4\xd1\x80\xd0\xb5\xd1\x81 \xd0\xbf\xd0\xbe\xd0\xb4\xd0\xba\xd0\xbb\xd1\x8e\xd1\x87\xd0\xb5\xd0\xbd\xd0\xb8\xd1\x8f\nfield-bucket = \xd0\x91\xd0\xb0\xd0\xba\xd0\xb5\xd1\x82\nfield-secret = \xd0\xa1\xd0\xb5\xd0\xba\xd1\x80\xd0\xb5\xd1\x82\xd0\xbd\xd1\x8b\xd0\xb9 \xd0\xba\xd0\xbb\xd1\x8e\xd1\x87\n";
    let en_ftl = b"field-host = Server Host\n    .description = Connection endpoint\nfield-bucket = Bucket\nfield-secret = Secret Key\n";
    // Large (> 4 MiB) companion blob to prove ui_fields uses lazy verification without hashing it.
    let large_companion = vec![0x42u8; 4 * 1024 * 1024 + 65_536];

    let bundle_path = tmp.path().join("s3-ui.adsbundle");
    fs::write(
        &bundle_path,
        build_connector_test_bundle(
            &sk,
            "ads-connector-ui",
            "auto",
            &[
                ("ru.ftl", "locales/ru.ftl", ru_ftl),
                ("en.ftl", "locales/en.ftl", en_ftl),
                (
                    "large-model.bin",
                    "models/large-model.bin",
                    &large_companion,
                ),
            ],
        ),
    )
    .expect("write bundle");

    let svc = PluginService::new(&store);
    svc.install_bundle(&bundle_path, std::slice::from_ref(&pk_hex), true)
        .expect("install bundle");

    // Mutate bytes of the > 4 MiB companion (same length) after install:
    // if `ui_fields` hashed the > 4 MiB companion, it would fail with ArtifactDigestMismatch.
    let large_path = store
        .paths()
        .plugins_modules_dir()
        .join("ads-connector-ui")
        .join("models")
        .join("large-model.bin");
    let mut modified = large_companion;
    modified[0] ^= 0xFF;
    fs::write(&large_path, &modified).expect("modify >4MiB companion");

    let fields = svc
        .ui_fields("ads-connector-ui", "ru")
        .expect("ui_fields must succeed lazily without hashing >4MiB companion");
    assert_eq!(fields.len(), 3);

    let host_field = fields.iter().find(|f| f.key == "host").expect("host field");
    assert_eq!(host_field.label, "Хост сервера");
    assert_eq!(host_field.description.as_deref(), Some("Адрес подключения"));
    assert!(host_field.required);

    let secret_field = fields
        .iter()
        .find(|f| f.key == "access_secret")
        .expect("access_secret field");
    assert_eq!(secret_field.label, "Секретный ключ");
    assert_eq!(secret_field.widget, ads_plugin::UiWidget::Secret);
    assert!(!secret_field.required);

    // Must serialize cleanly to JSON.
    let serialized = serde_json::to_value(&fields).expect("serialize UiFieldDescriptor");
    assert!(serialized.is_array());
}
