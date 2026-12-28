#![allow(clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ads_app::{
    AppError, ConnectionConfig, ConnectionService, ConnectorFactory, ConnectorRegistry,
    DetectorProfileStatus, FsDiscoveryConfig, InMemoryKeystoreBackend, ObjectPageRequest,
    OpenedScan, PackSourceKind, PluginKind, PluginService, ScanProfileConfig, ScanSession,
    ScanSource, ScanView, SecretResolver, SecretVaultService, Severity, StartScanOptions,
    TrustConfig, Workspace, WorkspaceConfig, WorkspaceOpenOptions, WorkspaceStore,
    evaluate_detector_status, open_workspace_key, start_scan,
};
use ads_config::{CONFIG_SCHEMA_VERSION, KeyProviderSetting};
use ads_flow::{DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent, OpenedObject};
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_pack::{ADSPACK_MAGIC, compute_pack_key_id};
use ads_plugin::{ADS_CONNECTOR_CAP_BYTE_READ, BundleError, PluginAbi, PluginError};
use ads_plugin_runtime::{
    ConnectorCapabilities, ConnectorDiscoverContext, ConnectorOpError, ConnectorOpenOptions,
    ConnectorRuntimeBackend, ConnectorRuntimeHandle, ConnectorWriteRequest, ConnectorWriteResult,
    PluginConnectorAdapter, current_native_target_triple,
};
use ads_types::SourceFingerprint;
use ciborium::cbor;
use crossbeam_channel::{Receiver, bounded};
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use serde_json::json;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn cbor_detector(
    key: &str,
    category: &str,
    jurisdiction: &str,
    severity: &str,
    pattern: &str,
) -> ciborium::Value {
    cbor!({
        "key" => key,
        "version" => "1.0.0",
        "severity" => severity,
        "category" => category,
        "jurisdiction" => jurisdiction,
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

#[allow(clippy::too_many_arguments)]
fn build_signed_plugin_bundle(
    sk: &SigningKey,
    plugin_id: &str,
    kind: PluginKind,
    abi: PluginAbi,
    target_triple: &str,
    manifest_toml: &str,
    schema_json: Option<&[u8]>,
    extra_companions: &[(&str, &str, &[u8])],
) -> Vec<u8> {
    let artifact_filename = match abi {
        PluginAbi::WasmWit => format!("{plugin_id}.wasm"),
        PluginAbi::NativeCAbi => format!("lib{plugin_id}.so"),
    };
    let artifact_bytes = b"stub-plugin-artifact-payload";

    let mut companions_meta = vec![json!({
        "filename": "manifest.toml",
        "install_relpath": "manifest.toml",
        "sha256_hex": sha256_hex(manifest_toml.as_bytes()),
        "size_bytes": manifest_toml.len(),
    })];
    let mut tar_entries: Vec<(String, Vec<u8>)> = vec![
        (
            format!("artifacts/{artifact_filename}"),
            artifact_bytes.to_vec(),
        ),
        (
            String::from("artifacts/manifest.toml"),
            manifest_toml.as_bytes().to_vec(),
        ),
    ];

    if let Some(schema) = schema_json {
        companions_meta.push(json!({
            "filename": "config.schema.json",
            "install_relpath": "config.schema.json",
            "sha256_hex": sha256_hex(schema),
            "size_bytes": schema.len(),
        }));
        tar_entries.push((
            String::from("artifacts/config.schema.json"),
            schema.to_vec(),
        ));
    }

    for (filename, install_relpath, bytes) in extra_companions {
        companions_meta.push(json!({
            "filename": filename,
            "install_relpath": install_relpath,
            "sha256_hex": sha256_hex(bytes),
            "size_bytes": bytes.len(),
        }));
        tar_entries.push((format!("artifacts/{filename}"), (*bytes).to_vec()));
    }

    let index_json = serde_json::to_vec(&json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": [{
            "id": plugin_id,
            "version": "1.2.3",
            "kind": kind.as_str(),
            "abi": abi.as_str(),
            "target_triple": target_triple,
            "filename": artifact_filename,
            "sha256_hex": sha256_hex(artifact_bytes),
            "size_bytes": artifact_bytes.len(),
            "requires_core": ">=0.1.0",
            "companions": companions_meta
        }]
    }))
    .expect("index json");
    let sig = sk.sign(&index_json);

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
    append("index.json", &index_json);
    append("index.sig", &sig.to_bytes());
    for (path, bytes) in &tar_entries {
        append(path, bytes);
    }
    builder.into_inner().expect("finish tar")
}

// ---------------------------------------------------------------------------
// 1. Workspace::detector_catalog & evaluate_detector_status
// ---------------------------------------------------------------------------

#[test]
fn detector_catalog_localized_profile_independent_and_status_matches_compiled_plan() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let store = WorkspaceStore::portable(&ws_dir);
    store.init_dirs().expect("init_dirs");

    let sk = signing_key(91);
    store
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: vec![hex::encode(sk.verifying_key().as_bytes())],
        })
        .expect("save trust");

    let mut locales = BTreeMap::new();
    locales.insert(
        "ru",
        "detector-ru-inn-12-name = ИНН (12 цифр)\n\
         detector-ru-inn-12-description = Индивидуальный номер налогоплательщика\n\
         detector-global-payment-card-name = Банковская карта\n\
         detector-global-payment-card-description = Номер платёжной карты\n",
    );
    locales.insert(
        "en",
        "detector-ru-inn-12-name = Russian INN\n\
         detector-ru-inn-12-description = 12-digit taxpayer ID\n\
         detector-global-payment-card-name = Payment Card\n\
         detector-global-payment-card-description = Payment card PAN\n",
    );

    let pack_bytes = build_signed_pack_bytes(
        &sk,
        "pack.catalog.test",
        "1.0.0",
        &[
            cbor_detector("us.ssn", "pii", "US", "high", r"\d{3}-\d{2}-\d{4}"),
            cbor_detector("ru.inn_12", "pii", "RU", "medium", r"\d{12}"),
            cbor_detector(
                "global.payment.card",
                "financial",
                "GLOBAL",
                "critical",
                r"\d{4}-\d{4}-\d{4}-\d{4}",
            ),
            cbor_detector("dev.debug_note", "misc", "GLOBAL", "low", r"DEBUG-[0-9]{4}"),
        ],
        &locales,
    );
    fs::write(
        store.paths().packs_dir().join("catalog_test.adspack"),
        pack_bytes,
    )
    .expect("write pack");

    let mut opts = WorkspaceOpenOptions::portable(&ws_dir);
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    opts.locale_override = Some(String::from("en"));
    let ws = Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace");

    let cat_ru = ws.detector_catalog(Some("ru"));
    let cat_en = ws.detector_catalog(Some("en"));

    let keys_ru: Vec<&str> = cat_ru.iter().map(|e| e.key.as_str()).collect();
    assert_eq!(
        keys_ru,
        vec![
            "dev.debug_note",
            "global.payment.card",
            "ru.inn_12",
            "us.ssn"
        ],
        "detector_catalog must be sorted by key ASC"
    );

    let inn_ru = cat_ru
        .iter()
        .find(|e| e.key == "ru.inn_12")
        .expect("ru.inn_12");
    assert_eq!(inn_ru.display_name, "ИНН (12 цифр)");
    assert_eq!(
        inn_ru.description.as_deref(),
        Some("Индивидуальный номер налогоплательщика")
    );
    assert_eq!(inn_ru.pack_id, "pack.catalog.test");
    assert_eq!(inn_ru.source_kind, PackSourceKind::External);

    let card_en = cat_en
        .iter()
        .find(|e| e.key == "global.payment.card")
        .expect("global.payment.card");
    assert_eq!(card_en.display_name, "Payment Card");
    assert_eq!(card_en.description.as_deref(), Some("Payment card PAN"));

    // Untranslated detector falls back to canonical key and description == None.
    let debug_en = cat_en
        .iter()
        .find(|e| e.key == "dev.debug_note")
        .expect("dev.debug_note");
    assert_eq!(debug_en.display_name, "dev.debug_note");
    assert_eq!(debug_en.description, None);

    // Define profiles exercising all 5 DetectorProfileStatus variants.
    let profiles = vec![
        ScanProfileConfig {
            id: String::from("p-all"),
            ..ScanProfileConfig::default()
        },
        ScanProfileConfig {
            id: String::from("p-enabled-det"),
            enabled_detectors: vec![String::from("ru.inn_12"), String::from("us.ssn")],
            ..ScanProfileConfig::default()
        },
        ScanProfileConfig {
            id: String::from("p-disabled-det"),
            disabled_detectors: vec![String::from("dev.debug_note")],
            ..ScanProfileConfig::default()
        },
        ScanProfileConfig {
            id: String::from("p-enabled-cat"),
            enabled_categories: vec![String::from("pii")],
            ..ScanProfileConfig::default()
        },
        ScanProfileConfig {
            id: String::from("p-disabled-cat"),
            disabled_categories: vec![String::from("financial"), String::from("misc")],
            ..ScanProfileConfig::default()
        },
        ScanProfileConfig {
            id: String::from("p-jurisdiction"),
            enabled_jurisdictions: vec![String::from("RU"), String::from("GLOBAL")],
            ..ScanProfileConfig::default()
        },
        ScanProfileConfig {
            id: String::from("p-min-severity"),
            min_severity: Some(Severity::High),
            ..ScanProfileConfig::default()
        },
    ];

    let mut observed_statuses = BTreeSet::new();
    for profile in &profiles {
        store.save_profile(profile).expect("save profile");
        let state = ws
            .reload_profile(&profile.id)
            .expect("reload profile into workspace");

        // Catalog stays complete and profile-independent after switching profiles.
        let cat_now = ws.detector_catalog(Some("en"));
        assert_eq!(cat_now.len(), 4);

        let evaluated_enabled: BTreeSet<String> = cat_now
            .iter()
            .filter_map(|entry| {
                let st = evaluate_detector_status(entry, profile);
                observed_statuses.insert(format!("{st:?}"));
                (st == DetectorProfileStatus::Enabled).then(|| entry.key.clone())
            })
            .collect();

        let compiled_active: BTreeSet<String> = state
            .plan
            .detectors()
            .iter()
            .map(|resolved| resolved.detector.key.clone())
            .collect();

        assert_eq!(
            evaluated_enabled, compiled_active,
            "evaluate_detector_status must exactly match DetectionPlan active detectors for profile '{}'",
            profile.id
        );
    }

    // Verify specific variant assignments on individual profiles.
    let by_key = |k: &str| cat_en.iter().find(|e| e.key == k).expect("entry");
    assert_eq!(
        evaluate_detector_status(by_key("ru.inn_12"), &profiles[0]),
        DetectorProfileStatus::Enabled
    );
    assert_eq!(
        evaluate_detector_status(by_key("global.payment.card"), &profiles[1]),
        DetectorProfileStatus::DisabledByDetector
    );
    assert_eq!(
        evaluate_detector_status(by_key("dev.debug_note"), &profiles[2]),
        DetectorProfileStatus::DisabledByDetector
    );
    assert_eq!(
        evaluate_detector_status(by_key("global.payment.card"), &profiles[3]),
        DetectorProfileStatus::DisabledByCategory
    );
    assert_eq!(
        evaluate_detector_status(by_key("global.payment.card"), &profiles[4]),
        DetectorProfileStatus::DisabledByCategory
    );
    assert_eq!(
        evaluate_detector_status(by_key("us.ssn"), &profiles[5]),
        DetectorProfileStatus::DisabledByJurisdiction
    );
    assert_eq!(
        evaluate_detector_status(by_key("ru.inn_12"), &profiles[6]),
        DetectorProfileStatus::DisabledByMinSeverity
    );
    assert_eq!(observed_statuses.len(), 5);
}

// ---------------------------------------------------------------------------
// 2. PluginService::ui_form_spec
// ---------------------------------------------------------------------------

#[test]
fn plugin_service_ui_form_spec_lazy_sanitized_plaintext_stripped_symlink_rejected_and_connector_empty()
 {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let store = WorkspaceStore::portable(&ws_dir);
    store.init_dirs().expect("init_dirs");

    let sk = signing_key(92);
    let pk_hex = hex::encode(sk.verifying_key().as_bytes());
    let svc = PluginService::new(&store);

    // 2a. Non-connector plugin with config.schema.json, locales/ru.ftl, and a > 4 MiB companion.
    let extractor_manifest = r#"
id = "demo-extractor-ui"
version = "1.2.3"
kind = "extractor"
abi = "wasm-wit"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = []
description = "Fallback manifest description"
"#;
    let schema = serde_json::to_vec(&json!({
        "type": "object",
        "properties": {
            "endpoint": {
                "type": "string",
                "x-ads-i18n-key": "field-endpoint"
            },
            "auth": {
                "type": "object",
                "properties": {
                    "api_key": {
                        "type": "string",
                        "x-ads-widget": "secret",
                        "x-ads-i18n-key": "field-api-key"
                    }
                }
            }
        }
    }))
    .expect("schema json");
    let ru_ftl = b"plugin-name = \xd0\x94\xd0\xb5\xd0\xbc\xd0\xbe-\xd1\x8d\xd0\xba\xd1\x81\xd1\x82\xd1\x80\xd0\xb0\xd0\xba\xd1\x82\xd0\xbe\xd1\x80\nplugin-description = \xd0\x9e\xd0\xbf\xd0\xb8\xd1\x81\xd0\xb0\xd0\xbd\xd0\xb8\xd0\xb5 \xd0\xbf\xd0\xbb\xd0\xb0\xd0\xb3\xd0\xb8\xd0\xbd\xd0\xb0\nfield-endpoint = \xd0\x90\xd0\xb4\xd1\x80\xd0\xb5\xd1\x81 \xd1\x81\xd0\xb5\xd1\x80\xd0\xb2\xd0\xb5\xd1\x80\xd0\xb0\nfield-api-key = API-\xd0\xba\xd0\xbb\xd1\x8e\xd1\x87\n";
    let large_companion = vec![0u8; 5 * 1024 * 1024];

    let bundle_path = tmp.path().join("demo-extractor-ui.adsbundle");
    fs::write(
        &bundle_path,
        build_signed_plugin_bundle(
            &sk,
            "demo-extractor-ui",
            PluginKind::Extractor,
            PluginAbi::WasmWit,
            "wasm32-wasip2",
            extractor_manifest,
            Some(&schema),
            &[
                ("ru.ftl", "locales/ru.ftl", ru_ftl),
                ("weights.bin", "models/weights.bin", &large_companion),
            ],
        ),
    )
    .expect("write bundle");
    svc.install_bundle(&bundle_path, std::slice::from_ref(&pk_hex), true)
        .expect("install extractor bundle");

    // Mutate bytes (same size) of > 4 MiB companion to prove ui_form_spec uses lazy verification.
    let large_path = store
        .paths()
        .plugins_modules_dir()
        .join("demo-extractor-ui")
        .join("models")
        .join("weights.bin");
    let mut mutated = large_companion;
    mutated[0] = 0xAA;
    fs::write(&large_path, &mutated).expect("mutate >4MiB companion");

    // Case 1: Vault SecretRef preserved, non-secret URI sanitized, localized ru strings present.
    let cfg_path = store
        .paths()
        .plugin_config_path("demo-extractor-ui")
        .expect("plugin config path");
    fs::write(
        &cfg_path,
        "endpoint = \"https://svc:topsecret@api.internal/v1\"\n\n[auth]\napi_key = \"vault:my_key\"\n",
    )
    .expect("write config with vault ref");

    let spec_ru = svc
        .ui_form_spec("demo-extractor-ui", "ru")
        .expect("ui_form_spec ru");
    assert_eq!(spec_ru.display_name, "Демо-экстрактор");
    assert_eq!(spec_ru.description.as_deref(), Some("Описание плагина"));
    assert_eq!(spec_ru.plaintext_secret_fields, Vec::<String>::new());
    assert_eq!(spec_ru.current_config["auth"]["api_key"], "vault:my_key");
    let endpoint_str = spec_ru.current_config["endpoint"]
        .as_str()
        .expect("endpoint string");
    assert!(!endpoint_str.contains("topsecret"));
    assert!(endpoint_str.contains("api.internal/v1"));
    assert!(
        spec_ru
            .fields
            .iter()
            .any(|f| f.key == "endpoint" && f.label == "Адрес сервера")
    );

    // Fallback when requested locale has no FTL translation: display_name -> id, description -> manifest.
    let spec_fallback = svc
        .ui_form_spec("demo-extractor-ui", "de")
        .expect("ui_form_spec fallback");
    assert_eq!(spec_fallback.display_name, "demo-extractor-ui");
    assert_eq!(
        spec_fallback.description.as_deref(),
        Some("Fallback manifest description")
    );

    // Case 2: Manually injected plaintext secret is REMOVED (not replaced with "[REDACTED]")
    // and its dot-path is reported in `plaintext_secret_fields`.
    fs::write(
        &cfg_path,
        "endpoint = \"https://api.internal/v1\"\n\n[auth]\napi_key = \"raw-leaked-secret\"\n",
    )
    .expect("write config with plaintext secret");

    let spec_plain = svc
        .ui_form_spec("demo-extractor-ui", "ru")
        .expect("ui_form_spec with plaintext secret");
    assert_eq!(
        spec_plain.plaintext_secret_fields,
        vec![String::from("auth.api_key")]
    );
    let serialized = serde_json::to_string(&spec_plain.current_config).expect("serialize config");
    assert!(!serialized.contains("raw-leaked-secret"));
    assert!(!serialized.contains("[REDACTED]"));
    assert!(
        spec_plain
            .current_config
            .get("auth")
            .and_then(|v| v.get("api_key"))
            .is_none(),
        "plaintext secret field must be removed from current_config, got: {}",
        spec_plain.current_config
    );

    // Case 3 (unix): symlink at plugins/config/<id>.toml rejected with UnsafeBundlePath.
    #[cfg(unix)]
    {
        let external_file = tmp.path().join("outside.toml");
        fs::write(&external_file, "endpoint = \"https://evil.example\"\n").expect("write outside");
        fs::remove_file(&cfg_path).expect("remove config file");
        std::os::unix::fs::symlink(&external_file, &cfg_path).expect("create symlink");

        let err = svc
            .ui_form_spec("demo-extractor-ui", "ru")
            .expect_err("symlinked plugin config must be rejected");
        assert!(
            matches!(err, AppError::Bundle(BundleError::UnsafeBundlePath(_))),
            "expected BundleError::UnsafeBundlePath, got: {err:?}"
        );
    }

    // Case 4: Installed PluginKind::Connector returns current_config == {} and empty
    // plaintext_secret_fields even when plugins/config/<id>.toml exists on disk.
    let connector_manifest = r#"
id = "demo-connector-ui"
version = "1.2.3"
kind = "connector"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = []
isolation = "auto"

[connector]
category = "file_object"
uri_schemes = ["s3"]
supports_write_back = false
"#;
    let conn_bundle_path = tmp.path().join("demo-connector-ui.adsbundle");
    fs::write(
        &conn_bundle_path,
        build_signed_plugin_bundle(
            &sk,
            "demo-connector-ui",
            PluginKind::Connector,
            PluginAbi::NativeCAbi,
            current_native_target_triple(),
            connector_manifest,
            Some(&schema),
            &[],
        ),
    )
    .expect("write connector bundle");
    svc.install_bundle(&conn_bundle_path, std::slice::from_ref(&pk_hex), true)
        .expect("install connector bundle");

    let conn_cfg_path = store
        .paths()
        .plugin_config_path("demo-connector-ui")
        .expect("connector config path");
    fs::write(
        &conn_cfg_path,
        "endpoint = \"https://should-be-ignored\"\n\n[auth]\napi_key = \"raw-secret\"\n",
    )
    .expect("write ignored connector plugin config");

    let conn_spec = svc
        .ui_form_spec("demo-connector-ui", "en")
        .expect("ui_form_spec for connector");
    assert_eq!(conn_spec.kind, PluginKind::Connector);
    assert_eq!(conn_spec.current_config, json!({}));
    assert_eq!(conn_spec.plaintext_secret_fields, Vec::<String>::new());
}

// ---------------------------------------------------------------------------
// 3. ConnectionService::test_connection_keyless & test_connection_with_registry
// ---------------------------------------------------------------------------

struct TestConnBackend {
    caps: ConnectorCapabilities,
    result: Result<String, String>,
}

impl ConnectorRuntimeBackend for TestConnBackend {
    fn capabilities(&self) -> &ConnectorCapabilities {
        &self.caps
    }

    fn test_connection(
        &self,
        _cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<String, ConnectorOpError> {
        match &self.result {
            Ok(detail) => Ok(detail.clone()),
            Err(msg) => Err(ConnectorOpError::Io(msg.clone())),
        }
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
        opaque_key: &str,
        _opts: &ConnectorOpenOptions,
    ) -> Result<Box<dyn ConnectorRuntimeHandle>, ConnectorOpError> {
        Err(ConnectorOpError::NotFound(opaque_key.to_owned()))
    }

    fn write_object(
        &self,
        _req: &ConnectorWriteRequest,
        _reader: &mut (dyn Read + Send),
        _cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<ConnectorWriteResult, ConnectorOpError> {
        Err(ConnectorOpError::Unsupported(String::from("read-only")))
    }

    fn fetch_locator_slice(
        &self,
        _uri: &str,
        _segments_json: &[u8],
    ) -> Result<Option<Vec<u8>>, ConnectorOpError> {
        Ok(None)
    }

    fn resolve_uri_to_key(&self, uri: &str) -> Result<String, ConnectorOpError> {
        Ok(uri.to_owned())
    }
}

struct TestConnFactory {
    result: Result<String, String>,
}

impl ConnectorFactory for TestConnFactory {
    fn open(
        &self,
        plugin_id: &str,
        connection_id: &str,
        _runtime_config_json: &[u8],
    ) -> Result<Arc<PluginConnectorAdapter>, AppError> {
        let backend = Arc::new(TestConnBackend {
            caps: ConnectorCapabilities {
                cap_flags: ADS_CONNECTOR_CAP_BYTE_READ,
                max_concurrent_opens: 1,
                uri_schemes: vec![String::from("https")],
            },
            result: self.result.clone(),
        });
        Ok(Arc::new(PluginConnectorAdapter::new(
            format!("{plugin_id}:{connection_id}"),
            backend,
        )))
    }
}

#[test]
fn connection_service_test_connection_keyless_and_with_registry() {
    // 3a. Keyless workspace WITHOUT any .adspack files.
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws-keyless");
    let store = WorkspaceStore::portable(&ws_dir);
    store.init_dirs().expect("init_dirs");
    store
        .save_config(&WorkspaceConfig {
            key_provider: KeyProviderSetting::Passphrase { meta_path: None },
            ..WorkspaceConfig::default()
        })
        .expect("save passphrase config");

    let conn_svc = ConnectionService::new(&store);

    // Missing connection_id -> ConnectionNotFound.
    let missing_err = conn_svc
        .test_connection_keyless("does-not-exist", None, None)
        .expect_err("missing connection must fail");
    assert!(matches!(missing_err, AppError::ConnectionNotFound { .. }));

    // Missing plugin_id -> ConnectorNotInstalled.
    let missing_plugin_conn: ConnectionConfig = serde_json::from_value(json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "id": "conn-missing-plugin",
        "plugin_id": "org.angryscan.absent",
        "config": { "host": "db.internal" },
        "secrets": {}
    }))
    .expect("conn json");
    conn_svc
        .create(&missing_plugin_conn)
        .expect("create conn-missing-plugin");
    let not_installed_err = conn_svc
        .test_connection_keyless("conn-missing-plugin", None, None)
        .expect_err("missing plugin must fail");
    assert!(matches!(
        not_installed_err,
        AppError::ConnectorNotInstalled { .. }
    ));

    // Blocked connector (out-of-process) with Vault SecretRef and Passphrase provider WITHOUT
    // passphrase: `!is_blocked` check MUST happen BEFORE `open_workspace_key`, so we get
    // `IsolationPolicyViolation` instead of a missing-passphrase key provider error.
    let sk = signing_key(93);
    let pk_hex = hex::encode(sk.verifying_key().as_bytes());
    let oop_manifest = r#"
id = "blocked-oop-connector"
version = "1.2.3"
kind = "connector"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = []
isolation = "out-of-process"

[connector]
category = "file_object"
uri_schemes = ["s3"]
supports_write_back = false
"#;
    let oop_bundle_path = tmp.path().join("blocked-oop-connector.adsbundle");
    fs::write(
        &oop_bundle_path,
        build_signed_plugin_bundle(
            &sk,
            "blocked-oop-connector",
            PluginKind::Connector,
            PluginAbi::NativeCAbi,
            current_native_target_triple(),
            oop_manifest,
            None,
            &[],
        ),
    )
    .expect("write oop bundle");
    let plugin_svc = PluginService::new(&store);
    plugin_svc
        .install_bundle(&oop_bundle_path, std::slice::from_ref(&pk_hex), true)
        .expect("install oop connector");
    plugin_svc
        .enable("blocked-oop-connector")
        .expect("enable oop connector");

    let blocked_conn: ConnectionConfig = serde_json::from_value(json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "id": "conn-blocked",
        "plugin_id": "blocked-oop-connector",
        "config": { "host": "s3.internal" },
        "secrets": { "secret_key": "vault:s3_secret" }
    }))
    .expect("blocked conn json");
    conn_svc
        .create(&blocked_conn)
        .expect("create blocked connection");

    let blocked_err = conn_svc
        .test_connection_keyless("conn-blocked", None, None)
        .expect_err("blocked connector must fail before vault unlock");
    assert!(
        matches!(
            blocked_err,
            AppError::Plugin(PluginError::IsolationPolicyViolation(_))
        ),
        "expected IsolationPolicyViolation (not missing passphrase error), got: {blocked_err:?}"
    );

    // 3b. test_connection_with_registry with InMemoryKeystoreBackend + SecretRef::Vault + mock factory.
    let ws_reg_dir = tmp.path().join("ws-registry");
    let reg_store = WorkspaceStore::portable(&ws_reg_dir);
    reg_store.init_dirs().expect("init_dirs");
    let keystore = InMemoryKeystoreBackend::new();
    let key_handle = open_workspace_key(&reg_store, None, Some(&keystore)).expect("open key");
    let vault = SecretVaultService::from_key_handle(&reg_store, &key_handle);
    vault
        .set("api_token", "vault-resolved-token")
        .expect("set vault secret");
    let resolver = SecretResolver::new().with_vault(vault);

    let reg_svc = ConnectionService::new(&reg_store);
    let ok_conn: ConnectionConfig = serde_json::from_value(json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "id": "mock-ok",
        "plugin_id": "org.angryscan.mock-ok",
        "config": { "endpoint": "https://host/path" },
        "secrets": { "token": "vault:api_token" }
    }))
    .expect("ok conn");
    let err_conn: ConnectionConfig = serde_json::from_value(json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "id": "mock-err",
        "plugin_id": "org.angryscan.mock-err",
        "config": { "endpoint": "https://host/path" },
        "secrets": { "token": "vault:api_token" }
    }))
    .expect("err conn");
    let absent_plugin_conn: ConnectionConfig = serde_json::from_value(json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "id": "mock-no-plugin",
        "plugin_id": "org.angryscan.unregistered",
        "config": {},
        "secrets": {}
    }))
    .expect("absent plugin conn");
    reg_svc.create(&ok_conn).expect("create ok_conn");
    reg_svc.create(&err_conn).expect("create err_conn");
    reg_svc
        .create(&absent_plugin_conn)
        .expect("create absent_plugin_conn");

    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let mut registry = ConnectorRegistry::new(governor);
    registry.register_factory(
        "org.angryscan.mock-ok",
        Arc::new(TestConnFactory {
            result: Ok(String::from(
                "connected to https://user:secret@host/path with Authorization: Bearer tok_123",
            )),
        }),
    );
    registry.register_factory(
        "org.angryscan.mock-err",
        Arc::new(TestConnFactory {
            result: Err(String::from(
                "handshake failed for https://user:secret@host/path",
            )),
        }),
    );

    let ok_report = reg_svc
        .test_connection_with_registry("mock-ok", &registry, &resolver)
        .expect("ok test_connection_with_registry");
    assert!(ok_report.ok);
    assert_eq!(ok_report.connection_id, "mock-ok");
    assert_eq!(ok_report.plugin_id, "org.angryscan.mock-ok");
    assert!(ok_report.error.is_none());
    let detail = ok_report.detail.as_deref().expect("sanitized detail");
    assert!(!detail.contains("secret"), "detail leaked secret: {detail}");
    assert!(
        !detail.contains("tok_123"),
        "detail leaked bearer token: {detail}"
    );
    assert!(detail.contains("https://host/path"));

    let err_report = reg_svc
        .test_connection_with_registry("mock-err", &registry, &resolver)
        .expect("err test_connection_with_registry returns Ok(report)");
    assert!(!err_report.ok);
    assert!(err_report.detail.is_none());
    let err_msg = err_report.error.as_deref().expect("sanitized error");
    assert!(
        !err_msg.contains("secret"),
        "error leaked secret: {err_msg}"
    );
    assert!(err_msg.contains("https://host/path"));

    assert!(matches!(
        reg_svc.test_connection_with_registry("no-such-conn", &registry, &resolver),
        Err(AppError::ConnectionNotFound { .. })
    ));
    assert!(matches!(
        reg_svc.test_connection_with_registry("mock-no-plugin", &registry, &resolver),
        Err(AppError::ConnectorNotInstalled { .. })
    ));
}

// ---------------------------------------------------------------------------
// 4. Compile-time Send + Sync and concurrent read + hot-reload stress test
// ---------------------------------------------------------------------------

struct GatedMemorySource {
    first_batch: Vec<(PathBuf, Vec<u8>)>,
    second_batch: Vec<(PathBuf, Vec<u8>)>,
    release_rx: Receiver<()>,
}

impl GatedMemorySource {
    fn make_object(path: &Path, bytes: &[u8]) -> DiscoveredObject {
        DiscoveredObject {
            uri: format!("file://{}", path.to_string_lossy()),
            source_id: String::from("fs"),
            file_name: path.file_name().map(|n| n.to_string_lossy().into_owned()),
            extension: path.extension().map(|e| e.to_string_lossy().into_owned()),
            mime_hint: None,
            total_bytes: bytes.len() as u64,
            source_fingerprint: Some(SourceFingerprint {
                size_bytes: bytes.len() as u64,
                mtime_ns: Some(1_700_000_000_000_000_000),
                etag_or_inode: None,
                content_sha256: None,
            }),
            opaque_key: path.to_string_lossy().into_owned(),
        }
    }
}

impl DataSource for GatedMemorySource {
    fn source_id(&self) -> &'static str {
        "fs"
    }

    fn discover(
        &self,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        std::thread::sleep(Duration::from_millis(60));
        for (path, bytes) in &self.first_batch {
            if cancel() {
                return Err(DataSourceError::Cancelled);
            }
            if !emit(DiscoveryEvent::Object(Self::make_object(path, bytes))) {
                return Ok(());
            }
        }
        loop {
            if cancel() {
                return Err(DataSourceError::Cancelled);
            }
            match self.release_rx.recv_timeout(Duration::from_millis(5)) {
                Ok(()) | Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
            }
        }
        for (path, bytes) in &self.second_batch {
            if cancel() {
                return Err(DataSourceError::Cancelled);
            }
            if !emit(DiscoveryEvent::Object(Self::make_object(path, bytes))) {
                return Ok(());
            }
        }
        Ok(())
    }

    fn open(&self, object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        let path = PathBuf::from(&object.opaque_key);
        let bytes = self
            .first_batch
            .iter()
            .chain(self.second_batch.iter())
            .find(|(p, _)| p == &path)
            .map(|(_, b)| b.clone())
            .ok_or_else(|| DataSourceError::Io(String::from("missing test object")))?;
        Ok(OpenedObject::RandomAccess(Arc::new(bytes)))
    }
}

#[test]
fn workspace_session_and_opened_scan_are_send_sync_and_safe_under_concurrent_hot_reload() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Workspace>();
    assert_send_sync::<ScanSession>();
    assert_send_sync::<OpenedScan>();

    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let store = WorkspaceStore::portable(&ws_dir);
    store.init_dirs().expect("init_dirs");

    let sk = signing_key(94);
    store
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: vec![hex::encode(sk.verifying_key().as_bytes())],
        })
        .expect("save trust");

    let empty_locales = BTreeMap::new();
    let pack_bytes = build_signed_pack_bytes(
        &sk,
        "pack.concurrent.test",
        "1.0.0",
        &[
            cbor_detector("ru.inn_12", "pii", "RU", "high", r"\d{12}"),
            cbor_detector(
                "global.payment.card",
                "financial",
                "GLOBAL",
                "critical",
                r"\d{4}-\d{4}-\d{4}-\d{4}",
            ),
        ],
        &empty_locales,
    );
    fs::write(
        store.paths().packs_dir().join("concurrent.adspack"),
        pack_bytes,
    )
    .expect("write pack");

    store
        .save_profile(&ScanProfileConfig::default())
        .expect("save default");
    let strict_profile = ScanProfileConfig {
        id: String::from("strict"),
        min_severity: Some(Severity::Critical),
        ..ScanProfileConfig::default()
    };
    store.save_profile(&strict_profile).expect("save strict");

    let mut opts = WorkspaceOpenOptions::portable(&ws_dir);
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    let ws = Arc::new(
        Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
            .expect("open workspace"),
    );

    // 1. Run a quick completed scan so we also have a finalized OpenedScan.
    let done_corpus = tmp.path().join("done_corpus");
    fs::create_dir_all(&done_corpus).expect("create done_corpus");
    fs::write(
        done_corpus.join("sample.txt"),
        "inn=770708389312 card=4276-3800-1234-5679\n",
    )
    .expect("write sample.txt");

    let done_session = start_scan(
        &ws,
        ScanSource::Fs(FsDiscoveryConfig {
            roots: vec![done_corpus],
            ..FsDiscoveryConfig::default()
        }),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start completed scan");
    let done_ulid = done_session.scan_ulid().expect("done scan_ulid").to_owned();
    let _done_outcome = done_session.wait().expect("wait completed scan");
    let completed_opened = Arc::new(
        ScanView::new(ws.store())
            .open_scan(&done_ulid)
            .expect("open completed scan"),
    );

    // 2. Start a gated live scan session.
    let (release_tx, release_rx) = bounded::<()>(1);
    let live_source = GatedMemorySource {
        first_batch: vec![(
            tmp.path().join("live").join("a.txt"),
            b"inn=770708389312\n".to_vec(),
        )],
        second_batch: vec![(
            tmp.path().join("live").join("b.txt"),
            b"card=4276-3800-1234-5679\n".to_vec(),
        )],
        release_rx,
    };
    let live_session = start_scan(
        &ws,
        ScanSource::Custom {
            source: Box::new(live_source),
            targets: vec![tmp.path().join("live").to_string_lossy().into_owned()],
        },
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            event_tick_interval: Duration::from_millis(15),
            ..StartScanOptions::default()
        },
    )
    .expect("start live scan");
    let live_opened = Arc::new(live_session.live_scan().expect("live OpenedScan"));

    let session_ref = &live_session;
    std::thread::scope(|scope| {
        // Thread 1: repeatedly queries completed + live OpenedScan objects and treemaps.
        let completed_q = Arc::clone(&completed_opened);
        let live_q = Arc::clone(&live_opened);
        scope.spawn(move || {
            for _ in 0..25 {
                let page = completed_q.query_objects(&ObjectPageRequest::default());
                assert_eq!(page.total_matches, 1);
                let tm = completed_q.query_treemap(None, 3, None);
                assert_ne!(tm.nodes.len(), 0);

                let _live_page = live_q.query_objects(&ObjectPageRequest::default());
                let _live_tm = live_q.query_treemap(None, 3, None);
            }
        });

        // Thread 2: repeatedly polls session.tray_summary and workspace.detector_catalog.
        let ws_cat = Arc::clone(&ws);
        scope.spawn(move || {
            for _ in 0..25 {
                let tray = session_ref.tray_summary();
                assert!(tray.elapsed_ms < 60_000);
                let catalog = ws_cat.detector_catalog(Some("en"));
                assert_eq!(catalog.len(), 2);
                assert_eq!(catalog[0].key, "global.payment.card");
                assert_eq!(catalog[1].key, "ru.inn_12");
            }
        });

        // Thread 3: repeatedly hot-reloads profiles.
        let ws_prof = Arc::clone(&ws);
        scope.spawn(move || {
            for i in 0..16 {
                let selector = if i % 2 == 0 { "strict" } else { "default" };
                let state = ws_prof
                    .reload_profile(selector)
                    .expect("concurrent reload_profile");
                let expected = if selector == "strict" { 1 } else { 2 };
                assert_eq!(state.plan.detector_count(), expected);
            }
        });

        // Thread 4: repeatedly hot-reloads packs.
        let ws_packs = Arc::clone(&ws);
        scope.spawn(move || {
            for _ in 0..10 {
                let state = ws_packs.reload_packs().expect("concurrent reload_packs");
                assert!(
                    state.plan.detector_count() == 1 || state.plan.detector_count() == 2,
                    "unexpected detector count: {}",
                    state.plan.detector_count()
                );
            }
        });
    });

    let _ = release_tx.send(());
    let live_outcome = live_session.wait().expect("wait live scan");
    assert_eq!(
        live_outcome.summary.affected_objects + live_outcome.summary.clean_objects,
        2
    );
}
