#![allow(clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ads_app::{
    AppError, AppErrorCode, ConnectionConfig, ConnectionService, ConnectorChildEntry,
    ConnectorChildKind, ConnectorFactory, ConnectorHasChildrenHint, ConnectorListPage,
    ConnectorListRequest, ConnectorRegistry, ConnectorScopeOverride, DetectionPlan,
    DetectorProfileStatus, InMemoryKeystoreBackend, InstalledPackInfo, JobConfig, PackSourceKind,
    PluginService, ReadPlan, ResumeScanOptions, SCAN_SPEC_SCHEMA_VERSION, ScanIndexEntry,
    ScanLifecycleState, ScanMeta, ScanOutputTarget, ScanProfileConfig, ScanSource, ScanSpec,
    ScanSpecSource, ScanTrigger, SecretResolver, Severity, StartScanOptions, TrustConfig,
    UserDictionaryConfig, UserRegexConfig, UserRuleKind, UserRuleStatusInput, UserSignatureConfig,
    Workspace, WorkspaceConfig, WorkspaceOpenOptions, WorkspaceStore, evaluate_user_rule_status,
    plan_options_for_sources_in_dir, resume_scan, start_scan,
};
use ads_config::{CONFIG_SCHEMA_VERSION, KeyProviderSetting, ScanIndex, UserSigBoundarySetting};
use ads_flow::{DiscoveredObject, DiscoveryEvent};
use ads_mask::MaskConfig;
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_pack::{ADSPACK_MAGIC, compute_pack_key_id};
use ads_plugin::{
    ADS_CONNECTOR_CAP_BYTE_READ, ADS_CONNECTOR_CAP_LIST_CHILDREN, ADS_CONNECTOR_CAP_MULTI_ROOT,
    PluginError,
};
use ads_plugin_runtime::{
    ConnectorCapabilities, ConnectorDiscoverContext, ConnectorObjectMeta, ConnectorOpError,
    ConnectorOpenOptions, ConnectorRecordBatch, ConnectorRuntimeBackend, ConnectorRuntimeHandle,
    ConnectorWriteRequest, ConnectorWriteResult, PluginConnectorAdapter,
};
use ads_store::{ActiveAnalyzerMeta, ActiveEngineMeta};
use ads_types::SourceFingerprint;
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use serde_json::json;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

// ---------------------------------------------------------------------------
// Mock Connector Backend & Factory for v1.5 list_children & scope_override
// ---------------------------------------------------------------------------

struct MockV15Backend {
    caps: ConnectorCapabilities,
    list_calls: Arc<AtomicUsize>,
    discover_roots_seen: Arc<Mutex<Vec<Vec<String>>>>,
    list_page: ConnectorListPage,
    pause_after_first: Arc<AtomicBool>,
    objects: Vec<(String, String, Vec<u8>)>,
}

impl MockV15Backend {
    fn new(caps: ConnectorCapabilities) -> Self {
        Self {
            caps,
            list_calls: Arc::new(AtomicUsize::new(0)),
            discover_roots_seen: Arc::new(Mutex::new(Vec::new())),
            list_page: ConnectorListPage {
                entries: vec![
                    ConnectorChildEntry {
                        kind: ConnectorChildKind::Prefix,
                        has_children_hint: ConnectorHasChildrenHint::True,
                        item_count_hint: Some(12),
                        size_bytes: None,
                        opaque_key: String::from("corp/hr/2026/"),
                        display_name: String::from("2026"),
                    },
                    ConnectorChildEntry {
                        kind: ConnectorChildKind::File,
                        has_children_hint: ConnectorHasChildrenHint::False,
                        item_count_hint: None,
                        size_bytes: Some(42),
                        opaque_key: String::from("corp/hr/readme.txt"),
                        display_name: String::from("readme.txt"),
                    },
                ],
                next_cursor: Some(String::from("cursor-page-2")),
                truncated: true,
            },
            pause_after_first: Arc::new(AtomicBool::new(false)),
            objects: vec![
                (
                    String::from("s3://bucket/corp/hr/a.txt"),
                    String::from("corp/hr/a.txt"),
                    b"SECRET_MARKER_ALPHA".to_vec(),
                ),
                (
                    String::from("s3://bucket/corp/hr/b.txt"),
                    String::from("corp/hr/b.txt"),
                    b"SECRET_MARKER_BETA".to_vec(),
                ),
            ],
        }
    }
}

struct SimpleByteHandle {
    data: Vec<u8>,
    pos: usize,
}

impl ConnectorRuntimeHandle for SimpleByteHandle {
    fn get_object_meta(&mut self) -> Result<ConnectorObjectMeta, ConnectorOpError> {
        Ok(ConnectorObjectMeta {
            total_len: Some(self.data.len() as u64),
            mtime_ns: Some(1_000_000),
            supports_random_access: false,
            etag_or_inode: Some(String::from("\"etag-1\"")),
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

impl ConnectorRuntimeBackend for MockV15Backend {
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
        ctx: &ConnectorDiscoverContext,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), ConnectorOpError> {
        self.discover_roots_seen
            .lock()
            .unwrap()
            .push(ctx.selected_roots.clone());
        for (idx, (uri, key, bytes)) in self.objects.iter().enumerate() {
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
                    etag_or_inode: Some(String::from("\"etag-1\"")),
                    content_sha256: None,
                }),
            };
            if !emit(DiscoveryEvent::Object(obj)) {
                return Ok(());
            }
            if idx == 0 && self.pause_after_first.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
        Ok(())
    }

    fn open_object(
        &self,
        opaque_key: &str,
        _opts: &ConnectorOpenOptions,
    ) -> Result<Box<dyn ConnectorRuntimeHandle>, ConnectorOpError> {
        let data = self
            .objects
            .iter()
            .find(|(_, k, _)| k == opaque_key)
            .map(|(_, _, b)| b.clone())
            .ok_or_else(|| ConnectorOpError::NotFound(opaque_key.to_owned()))?;
        Ok(Box::new(SimpleByteHandle { data, pos: 0 }))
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
        Ok(uri.to_owned())
    }

    fn list_children(
        &self,
        _req: &ConnectorListRequest,
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<ConnectorListPage, ConnectorOpError> {
        self.list_calls.fetch_add(1, Ordering::SeqCst);
        if cancel.is_some_and(|c| c()) {
            return Err(ConnectorOpError::Cancelled);
        }
        Ok(self.list_page.clone())
    }
}

struct MockV15Factory {
    backend: Arc<MockV15Backend>,
}

impl ConnectorFactory for MockV15Factory {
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

#[allow(clippy::needless_pass_by_value)]
fn make_conn(id: &str, plugin_id: &str, config: serde_json::Value) -> ConnectionConfig {
    serde_json::from_value(json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "id": id,
        "plugin_id": plugin_id,
        "config": config,
        "secrets": {}
    }))
    .expect("valid ConnectionConfig")
}

// ---------------------------------------------------------------------------
// 1. ConnectionService::list_children_keyless & list_children_with_registry
// ---------------------------------------------------------------------------

#[test]
fn list_children_with_registry_returns_page_checks_capability_and_parent_bounds() {
    let tmp = TempDir::new().expect("tempdir");
    let store = WorkspaceStore::portable(tmp.path().join("ws"));
    store.init_dirs().expect("init_dirs");
    let svc = ConnectionService::new(&store);

    let conn = make_conn(
        "s3-hr",
        "ads-connector-s3",
        json!({ "bucket": "corp-bucket", "prefix": "corp/hr" }),
    );
    svc.create(&conn).expect("create conn");

    let gov = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let mut registry = ConnectorRegistry::new(gov);
    let backend = Arc::new(MockV15Backend::new(ConnectorCapabilities {
        cap_flags: ADS_CONNECTOR_CAP_BYTE_READ | ADS_CONNECTOR_CAP_LIST_CHILDREN,
        max_concurrent_opens: 2,
        uri_schemes: vec![String::from("s3")],
    }));
    registry.register_factory(
        "ads-connector-s3",
        Arc::new(MockV15Factory {
            backend: Arc::clone(&backend),
        }),
    );

    let resolver = SecretResolver::new();
    let req = ConnectorListRequest {
        parent_key: Some(String::from("corp/hr/2026")),
        prefix_filter: None,
        cursor: None,
        page_size: 50,
    };
    let page = svc
        .list_children_with_registry("s3-hr", &req, &registry, &resolver, None)
        .expect("list_children ok");
    assert_eq!(page.entries.len(), 2);
    assert_eq!(page.next_cursor.as_deref(), Some("cursor-page-2"));
    assert!(page.truncated);
    assert_eq!(backend.list_calls.load(Ordering::SeqCst), 1);

    // parent_key outside connection prefix must be rejected without calling backend
    for bad_parent in [
        "corp/hr2/secret",
        r#" {"bucket":"other-bucket","host":"169.254.169.254"}"#,
        "\t{\"database\":\"other_db\"}",
        r#"{"bucket":"corp-bucket","prefix":"corp/hr"} "#,
    ] {
        let escape_req = ConnectorListRequest {
            parent_key: Some(String::from(bad_parent)),
            ..ConnectorListRequest::default()
        };
        let err = svc
            .list_children_with_registry("s3-hr", &escape_req, &registry, &resolver, None)
            .expect_err(&format!("bad parent_key {bad_parent:?} must fail"));
        assert!(matches!(err, AppError::InvalidInput(_)));
    }
    assert_eq!(backend.list_calls.load(Ordering::SeqCst), 1);

    // v1.4 connector without CAP_LIST_CHILDREN must fail cleanly
    let mut reg_v14 = ConnectorRegistry::new(Arc::new(MemoryGovernor::from_system(
        MemoryProfile::Balanced,
    )));
    let v14_backend = Arc::new(MockV15Backend::new(ConnectorCapabilities {
        cap_flags: ADS_CONNECTOR_CAP_BYTE_READ,
        max_concurrent_opens: 1,
        uri_schemes: vec![String::from("s3")],
    }));
    reg_v14.register_factory(
        "ads-connector-s3",
        Arc::new(MockV15Factory {
            backend: Arc::clone(&v14_backend),
        }),
    );
    let err = svc
        .list_children_with_registry(
            "s3-hr",
            &ConnectorListRequest::default(),
            &reg_v14,
            &resolver,
            None,
        )
        .expect_err("v1.4 connector without CAP_LIST_CHILDREN must fail");
    assert!(matches!(err, AppError::InvalidInput(_)));
    assert_eq!(v14_backend.list_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn list_children_keyless_checks_blocked_before_passphrase_and_requires_passphrase_for_vault() {
    let tmp = TempDir::new().expect("tempdir");
    let store = WorkspaceStore::portable(tmp.path().join("ws"));
    store.init_dirs().expect("init_dirs");

    // Configure Passphrase key provider so opening vault without passphrase yields PassphraseRequired.
    let ws_cfg = WorkspaceConfig {
        key_provider: KeyProviderSetting::Passphrase { meta_path: None },
        ..WorkspaceConfig::default()
    };
    store.save_config(&ws_cfg).expect("save config");

    // Connection with Vault secret referencing an uninstalled connector -> ConnectorNotInstalled BEFORE passphrase!
    let conn_vault: ConnectionConfig = serde_json::from_value(json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "id": "s3-vault",
        "plugin_id": "ads-connector-s3",
        "config": { "bucket": "b", "prefix": "corp" },
        "secrets": { "secret_key": "vault:s3_secret" }
    }))
    .expect("valid conn");
    let svc = ConnectionService::new(&store);
    svc.create(&conn_vault).expect("create conn");

    // Plugin not installed -> ConnectorNotInstalled (not PassphraseRequired)
    let err = svc
        .list_children_keyless(
            "s3-vault",
            &ConnectorListRequest::default(),
            None,
            None,
            None,
        )
        .expect_err("missing plugin must fail before passphrase");
    assert_eq!(err.code(), AppErrorCode::ConnectorNotInstalled);

    // Install a dummy unsigned/blocked connector module in plugins/modules + enable it in state.toml
    // so autoload_workspace_connectors_keyless marks it as BlockedIsolation (or test with fake bundle).
    // Also verify: if we create a signed native connector bundle with isolation override out-of-process,
    // it becomes BlockedIsolation and fails with IsolationPolicyViolation BEFORE PassphraseRequired!
    let sk = SigningKey::from_bytes(&[9u8; 32]);
    let pubkey_hex = hex::encode(sk.verifying_key().as_bytes());
    let plugin_svc = PluginService::new(&store);
    plugin_svc.trust_add(&pubkey_hex).expect("trust_add");

    let mod_dir = store.paths().plugins_modules_dir().join("ads-connector-s3");
    std::fs::create_dir_all(&mod_dir).expect("mkdir");
    let fake_lib = b"not-a-real-so-never-dlopened";
    let lib_name = "libads_connector_s3.so";
    std::fs::write(mod_dir.join(lib_name), fake_lib).expect("write lib");
    let lib_sha = hex::encode(Sha256::digest(fake_lib));
    let manifest_toml = r#"
id = "ads-connector-s3"
version = "1.0.0"
kind = "connector"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = []
isolation = "out-of-process"
"#;
    std::fs::write(mod_dir.join("manifest.toml"), manifest_toml).expect("write manifest");
    let manifest_sha = hex::encode(Sha256::digest(manifest_toml.as_bytes()));
    let target_triple = ads_plugin_runtime::current_native_target_triple();
    let index_json = serde_json::to_vec(&json!({
        "schema_version": 1,
        "generated_at": "2026-01-01T00:00:00Z",
        "modules": [{
            "id": "ads-connector-s3",
            "version": "1.0.0",
            "kind": "connector",
            "abi": "native-c-abi",
            "target_triple": target_triple,
            "filename": lib_name,
            "size_bytes": fake_lib.len(),
            "sha256_hex": lib_sha,
            "requires_core": ">=0.1.0",
            "companions": [{
                "filename": "manifest.toml",
                "install_relpath": "manifest.toml",
                "size_bytes": manifest_toml.len(),
                "sha256_hex": manifest_sha
            }]
        }]
    }))
    .expect("index json");
    let sig = sk.sign(&index_json);
    std::fs::write(mod_dir.join("bundle-index.json"), &index_json).expect("write index");
    std::fs::write(mod_dir.join("bundle-index.sig"), sig.to_bytes()).expect("write sig");

    let mut state = store.load_plugin_state().expect("load state");
    state.enabled.push(String::from("ads-connector-s3"));
    store.save_plugin_state(&state).expect("save state");

    // Because manifest sets isolation = "out-of-process", connector is BlockedIsolation.
    // list_children_keyless MUST return IsolationPolicyViolation BEFORE requesting Passphrase!
    let err = svc
        .list_children_keyless(
            "s3-vault",
            &ConnectorListRequest::default(),
            None,
            None,
            None,
        )
        .expect_err("blocked plugin must fail before passphrase");
    assert!(
        matches!(
            err,
            AppError::Plugin(PluginError::IsolationPolicyViolation(_))
        ),
        "expected IsolationPolicyViolation before PassphraseRequired, got: {err:?}"
    );

    // Now switch manifest isolation to "auto" (so connector is Ready, not blocked).
    // Calling list_children_keyless without passphrase MUST return AppErrorCode::PassphraseRequired
    // WITHOUT attempting to dlopen or make any network call!
    let auto_manifest = r#"
id = "ads-connector-s3"
version = "1.0.0"
kind = "connector"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = []
isolation = "auto"
"#;
    std::fs::write(mod_dir.join("manifest.toml"), auto_manifest).expect("write auto manifest");
    let auto_manifest_sha = hex::encode(Sha256::digest(auto_manifest.as_bytes()));
    let auto_index_json = serde_json::to_vec(&json!({
        "schema_version": 1,
        "generated_at": "2026-01-01T00:00:01Z",
        "modules": [{
            "id": "ads-connector-s3",
            "version": "1.0.0",
            "kind": "connector",
            "abi": "native-c-abi",
            "target_triple": target_triple,
            "filename": lib_name,
            "size_bytes": fake_lib.len(),
            "sha256_hex": lib_sha,
            "requires_core": ">=0.1.0",
            "companions": [{
                "filename": "manifest.toml",
                "install_relpath": "manifest.toml",
                "size_bytes": auto_manifest.len(),
                "sha256_hex": auto_manifest_sha
            }]
        }]
    }))
    .expect("auto index json");
    let auto_sig = sk.sign(&auto_index_json);
    std::fs::write(mod_dir.join("bundle-index.json"), &auto_index_json).expect("write index");
    std::fs::write(mod_dir.join("bundle-index.sig"), auto_sig.to_bytes()).expect("write sig");

    let err = svc
        .list_children_keyless(
            "s3-vault",
            &ConnectorListRequest::default(),
            None,
            None,
            None,
        )
        .expect_err(
            "ready connector with vault secret + missing passphrase must require passphrase",
        );
    assert_eq!(err.code(), AppErrorCode::PassphraseRequired);
}

// ---------------------------------------------------------------------------
// 2. ConnectorScopeOverride in ScanSource::Connector (subsumption, resume, 10 connectors)
// ---------------------------------------------------------------------------

#[test]
fn connector_scope_override_subsumes_persists_resumes_and_does_not_mutate_connection_toml() {
    let tmp = TempDir::new().expect("tempdir");
    let store = WorkspaceStore::portable(tmp.path().join("ws"));
    store.init_dirs().expect("init_dirs");

    let conn = make_conn(
        "s3-corp",
        "ads-connector-s3",
        json!({ "bucket": "corp-bkt", "prefix": "corp" }),
    );
    ConnectionService::new(&store)
        .create(&conn)
        .expect("create conn");
    let conn_path = store.paths().connections_dir().join("s3-corp.toml");
    let conn_toml_before = std::fs::read_to_string(&conn_path).expect("read conn toml");

    let backend = Arc::new(MockV15Backend::new(ConnectorCapabilities {
        cap_flags: ADS_CONNECTOR_CAP_BYTE_READ | ADS_CONNECTOR_CAP_MULTI_ROOT,
        max_concurrent_opens: 2,
        uri_schemes: vec![String::from("s3")],
    }));

    let mut open_opts = WorkspaceOpenOptions::portable(tmp.path().join("ws"));
    open_opts.keystore_backend = Some(Box::new(InMemoryKeystoreBackend::new()));
    open_opts.connector_factories.insert(
        String::from("ads-connector-s3"),
        Arc::new(MockV15Factory {
            backend: Arc::clone(&backend),
        }),
    );
    let ws = Workspace::open(open_opts).expect("open workspace");

    let scope = ConnectorScopeOverride {
        selected_roots: vec![
            String::from("corp/hr/"),
            String::from("corp/hr/2026/"),
            String::from("corp/hr2/"),
        ],
    };
    let session = start_scan(
        &ws,
        ScanSource::Connector {
            connection_id: String::from("s3-corp"),
            scope_override: Some(scope),
        },
        StartScanOptions {
            output: ScanOutputTarget::Store,
            ..StartScanOptions::default()
        },
    )
    .expect("start_scan");
    let outcome = session.wait().expect("wait");
    let scan_ulid = outcome.scan_ulid.expect("scan_ulid");

    // 1. Subsumption: ["corp/hr/", "corp/hr/2026/", "corp/hr2/"] -> ["corp/hr/", "corp/hr2/"]
    let expected_roots = vec![String::from("corp/hr/"), String::from("corp/hr2/")];
    {
        let seen = backend.discover_roots_seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0], expected_roots);
    }

    // 2. Saved in scan_spec.json
    let spec = ws
        .store()
        .load_scan_spec(&scan_ulid)
        .expect("load_scan_spec");
    match &spec.source {
        ScanSpecSource::Connector { scope_override, .. } => {
            assert_eq!(
                scope_override.as_ref().map(|s| s.selected_roots.as_slice()),
                Some(expected_roots.as_slice())
            );
        }
        other => panic!("expected Connector spec, got {other:?}"),
    }

    // 3. connections/<id>.toml was NOT mutated
    let conn_toml_after = std::fs::read_to_string(&conn_path).expect("read conn toml after");
    assert_eq!(conn_toml_before, conn_toml_after);

    // 4. Simulate Paused state in meta.json so resume_scan exercises Connector scope restoration
    let meta_path = ws.paths().scan_dir(&scan_ulid).unwrap().join("meta.json");
    let mut meta: ScanMeta =
        serde_json::from_slice(&std::fs::read(&meta_path).unwrap()).expect("read meta");
    meta.status = ScanLifecycleState::Paused { epoch: 0 };
    std::fs::write(&meta_path, serde_json::to_vec_pretty(&meta).unwrap()).expect("write paused");

    let resumed = resume_scan(&ws, &scan_ulid, ResumeScanOptions::default()).expect("resume_scan");
    let _ = resumed.wait().expect("resume wait");

    let seen = backend.discover_roots_seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[1], expected_roots);
}

#[test]
fn connector_scope_override_fails_closed_without_multi_root_and_enforces_all_10_connectors() {
    let tmp = TempDir::new().expect("tempdir");
    let store = WorkspaceStore::portable(tmp.path().join("ws"));
    store.init_dirs().expect("init_dirs");
    let svc = ConnectionService::new(&store);

    // Register all 10 connector profiles
    let conns = vec![
        make_conn(
            "c-smb",
            "ads-connector-smb",
            json!({ "share": "files", "base_path": "/Corp/HR" }),
        ),
        make_conn(
            "c-s3",
            "ads-connector-s3",
            json!({ "bucket": "bkt", "prefix": "corp/hr" }),
        ),
        make_conn(
            "c-webdav",
            "ads-connector-webdav",
            json!({ "base_url": "https://dav.internal", "root_path": "/docs/hr" }),
        ),
        make_conn(
            "c-pg",
            "ads-connector-postgres",
            json!({ "database": "prod", "schemas": ["public", "hr"], "include_tables": ["employees"] }),
        ),
        make_conn(
            "c-mssql",
            "ads-connector-mssql",
            json!({ "database": "erp", "schemas": ["dbo"], "include_tables": ["payroll"] }),
        ),
        make_conn(
            "c-ch",
            "ads-connector-clickhouse",
            json!({ "databases": ["analytics"], "include_tables": ["events"] }),
        ),
        make_conn(
            "c-mongo",
            "ads-connector-mongodb",
            json!({ "databases": ["crm"], "include_collections": ["leads"] }),
        ),
        make_conn(
            "c-mysql",
            "ads-connector-mysql",
            json!({ "database": "shop", "include_tables": ["orders"] }),
        ),
        make_conn(
            "c-hive",
            "ads-connector-hive",
            json!({ "database": "lake", "include_tables": ["users"] }),
        ),
        make_conn(
            "c-http",
            "ads-connector-http",
            json!({ "seed_urls": ["https://intranet.local"] }),
        ),
    ];
    for c in &conns {
        svc.create(c).expect("create conn");
    }

    let mut open_opts = WorkspaceOpenOptions::portable(tmp.path().join("ws"));
    open_opts.keystore_backend = Some(Box::new(InMemoryKeystoreBackend::new()));
    let multi_backend = Arc::new(MockV15Backend::new(ConnectorCapabilities {
        cap_flags: ADS_CONNECTOR_CAP_BYTE_READ | ADS_CONNECTOR_CAP_MULTI_ROOT,
        max_concurrent_opens: 2,
        uri_schemes: vec![String::from("s3")],
    }));
    let no_multi_backend = Arc::new(MockV15Backend::new(ConnectorCapabilities {
        cap_flags: ADS_CONNECTOR_CAP_BYTE_READ,
        max_concurrent_opens: 2,
        uri_schemes: vec![String::from("http")],
    }));
    for pid in [
        "ads-connector-smb",
        "ads-connector-s3",
        "ads-connector-webdav",
        "ads-connector-postgres",
        "ads-connector-mssql",
        "ads-connector-clickhouse",
        "ads-connector-mongodb",
        "ads-connector-mysql",
        "ads-connector-hive",
    ] {
        open_opts.connector_factories.insert(
            pid.to_owned(),
            Arc::new(MockV15Factory {
                backend: Arc::clone(&multi_backend),
            }),
        );
    }
    open_opts.connector_factories.insert(
        String::from("ads-connector-http"),
        Arc::new(MockV15Factory {
            backend: Arc::clone(&no_multi_backend),
        }),
    );
    let ws = Workspace::open(open_opts).expect("open workspace");

    let try_scope = |conn_id: &str, roots: &[&str]| -> Result<(), AppError> {
        let session = start_scan(
            &ws,
            ScanSource::Connector {
                connection_id: conn_id.to_owned(),
                scope_override: Some(ConnectorScopeOverride {
                    selected_roots: roots.iter().map(|s| (*s).to_owned()).collect(),
                }),
            },
            StartScanOptions {
                output: ScanOutputTarget::Store,
                ..StartScanOptions::default()
            },
        )?;
        let _ = session.wait()?;
        Ok(())
    };

    // Valid narrowing cases
    assert!(try_scope("c-smb", &["/corp/hr/2026"]).is_ok()); // case-insensitive SMB
    assert!(try_scope("c-s3", &["corp/hr/a"]).is_ok());
    assert!(try_scope("c-webdav", &["/docs/hr/sub"]).is_ok());
    assert!(
        try_scope(
            "c-pg",
            &[r#"{"database":"prod","schema":"hr","table":"employees"}"#]
        )
        .is_ok()
    );
    assert!(try_scope("c-pg", &["prod.hr.employees"]).is_ok());
    assert!(
        try_scope(
            "c-mssql",
            &[r#"{"database":"erp","schema":"dbo","table":"payroll"}"#]
        )
        .is_ok()
    );
    assert!(try_scope("c-ch", &[r#"{"database":"analytics","table":"events"}"#]).is_ok());
    assert!(try_scope("c-mongo", &[r#"{"database":"crm","collection":"leads"}"#]).is_ok());
    assert!(try_scope("c-mysql", &[r#"{"database":"shop","table":"orders"}"#]).is_ok());
    assert!(try_scope("c-hive", &[r#"{"database":"lake","table":"users"}"#]).is_ok());

    // Invalid escape / SSRF / override / JSON traversal / non-string / alias confusion / !CAP_MULTI_ROOT cases
    let bad_cases: &[(&str, &[&str])] = &[
        ("c-smb", &["/corp/hr2/secret"]),
        ("c-smb", &["/corp/hr/../finance"]),
        ("c-smb", &[r#"{"path":"/corp/hr/../finance"}"#]),
        ("c-smb", &[r#"{"path":"/corp/hr/..\\finance"}"#]),
        ("c-smb", &[r#"{"share":123,"path":"/corp/hr"}"#]),
        ("c-smb", &[r#"{"path":"/corp/hr","base_path":"/finance"}"#]),
        ("c-s3", &["corp/hr2"]),
        ("c-s3", &["finance/"]),
        ("c-s3", &[r#"{"prefix":"corp/hr/%2e%2e/finance"}"#]),
        ("c-s3", &[r#"{"prefix":"corp/hr/a/../../finance"}"#]),
        ("c-s3", &[r#"{"bucket":["other"],"prefix":"corp/hr"}"#]),
        ("c-s3", &[r#"{"prefix":"corp/hr/a","path":"finance/"}"#]),
        ("c-s3", &[r#"{"path":"//evil/share"}"#]),
        ("c-s3", &[r#"{"path":"C:\\Windows"}"#]),
        (
            "c-s3",
            &[r#" {"bucket":"other-bucket","host":"169.254.169.254"}"#],
        ),
        ("c-s3", &[r#"{"bucket":"bkt","prefix":"corp/hr"} "#]),
        ("c-pg", &["\t{\"database\":\"other_db\"}"]),
        ("c-webdav", &["https://evil.host/x"]),
        ("c-webdav", &["/docs/finance"]),
        ("c-webdav", &[r#"{"path":"/docs/hr","root_path":"/other"}"#]),
        (
            "c-pg",
            &[r#"{"database":"prod","schema":"secret_schema","table":"employees"}"#],
        ),
        (
            "c-pg",
            &[r#"{"database":"other_db","schema":"hr","table":"employees"}"#],
        ),
        (
            "c-pg",
            &[r#"{"database":"prod","schema":"hr","table":"other_table"}"#],
        ),
        (
            "c-pg",
            &[r#"{"database":"prod","schema":"hr","endpoint":"https://evil"}"#],
        ),
        (
            "c-pg",
            &[r#"{"database":"prod","schema":"hr","nested":[{"endpoint":"https://evil.host"}]}"#],
        ),
        (
            "c-pg",
            &[r#"{"database":["other_db"],"schema":"hr","table":"employees"}"#],
        ),
        (
            "c-pg",
            &[r#"{"database":"prod","schema":"hr","table":["other_table"]}"#],
        ),
        ("c-pg", &["other_db.hr.employees"]),
        (
            "c-mssql",
            &[r#"{"database":"erp","schema":"sys","table":"payroll"}"#],
        ),
        ("c-ch", &[r#"{"database":"system","table":"events"}"#]),
        ("c-mongo", &[r#"{"database":"admin","collection":"leads"}"#]),
        ("c-mongo", &[r#"{"database":"crm","collection":"secrets"}"#]),
        (
            "c-mongo",
            &[r#"{"database":"crm","table":"leads","collection":"secrets"}"#],
        ),
        ("c-mysql", &[r#"{"database":"mysql","table":"orders"}"#]),
        ("c-hive", &[r#"{"database":"other_lake","table":"users"}"#]),
        ("c-http", &["/page"]),
    ];

    for (conn_id, roots) in bad_cases {
        let err = try_scope(conn_id, roots)
            .expect_err(&format!("expected failure for {conn_id} with {roots:?}"));
        assert!(
            matches!(err, AppError::InvalidInput(_)),
            "expected InvalidInput for {conn_id} {roots:?}, got {err:?}"
        );
    }

    // F6: Non-HTTP connector (ads-connector-s3 v1.4) WITHOUT CAP_MULTI_ROOT must fail closed
    // inside apply_selected_roots_to_adapter (not statically by plugin_id).
    let mut v14_opts = WorkspaceOpenOptions::portable(tmp.path().join("ws"));
    v14_opts.keystore_backend = Some(Box::new(InMemoryKeystoreBackend::new()));
    v14_opts.connector_factories.insert(
        String::from("ads-connector-s3"),
        Arc::new(MockV15Factory {
            backend: Arc::clone(&no_multi_backend),
        }),
    );
    let ws_v14 = Workspace::open(v14_opts).expect("open v14 workspace");
    let v14_err = start_scan(
        &ws_v14,
        ScanSource::Connector {
            connection_id: String::from("c-s3"),
            scope_override: Some(ConnectorScopeOverride {
                selected_roots: vec![String::from("corp/hr/a")],
            }),
        },
        StartScanOptions {
            output: ScanOutputTarget::Store,
            ..StartScanOptions::default()
        },
    )
    .expect_err("non-HTTP v1.4 connector without CAP_MULTI_ROOT must fail closed");
    assert!(
        matches!(v14_err, AppError::InvalidInput(_)),
        "expected InvalidInput for v1.4 !CAP_MULTI_ROOT, got {v14_err:?}"
    );
}

// ---------------------------------------------------------------------------
// 3. Resilient PluginService::dependents(id)
// ---------------------------------------------------------------------------

#[test]
fn plugin_dependents_finds_connections_jobs_scans_and_handles_corrupt_symlink_oversized() {
    let tmp = TempDir::new().expect("tempdir");
    let store = WorkspaceStore::portable(tmp.path().join("ws"));
    store.init_dirs().expect("init_dirs");

    // 1. Connections: one matching, one unrelated, one corrupt with a secret, one > 4 MiB, one symlink
    let conn_match = make_conn("conn-s3", "ads-connector-s3", json!({ "bucket": "b" }));
    let conn_other = make_conn(
        "conn-pg",
        "ads-connector-postgres",
        json!({ "database": "d" }),
    );
    ConnectionService::new(&store)
        .create(&conn_match)
        .expect("create match");
    ConnectionService::new(&store)
        .create(&conn_other)
        .expect("create other");

    // Corrupt TOML with embedded secret-like URL and invalid SecretRef path
    std::fs::write(
        store.paths().connections_dir().join("broken.toml"),
        "invalid = [ toml postgres://user:SUPER_SECRET_PASS_999@host:5432/db",
    )
    .expect("write broken");
    std::fs::write(
        store.paths().connections_dir().join("bad-secret-ref.toml"),
        "schema_version = 1\nid = \"bad-ref\"\nplugin_id = \"ads-connector-s3\"\n[secrets]\napi_key = \"badscheme:/home/alice/SECRET_TOKEN_XYZ\"\n",
    )
    .expect("write bad-secret-ref");

    // Oversized > 4 MiB file
    let oversized_path = store.paths().connections_dir().join("huge.toml");
    let oversized = vec![b' '; 4 * 1024 * 1024 + 64];
    std::fs::write(&oversized_path, &oversized).expect("write oversized");

    // Symlink in connections/
    #[cfg(unix)]
    {
        let target = tmp.path().join("outside.toml");
        std::fs::write(
            &target,
            "schema_version = 1\nid = \"ext\"\nplugin_id = \"ads-connector-s3\"\n",
        )
        .expect("write symlink target");
        std::os::unix::fs::symlink(
            &target,
            store.paths().connections_dir().join("sym-conn.toml"),
        )
        .expect("symlink");
    }

    // 2. Jobs:
    // - job referencing workspace connection "conn-s3"
    // - job referencing external connection `.toml` file
    // - job referencing exporter format for "ads-exporter-pdf"
    let ext_conn_path = tmp.path().join("external-conn.toml");
    let ext_conn = make_conn("ext-s3", "ads-connector-s3", json!({ "bucket": "ext" }));
    std::fs::write(&ext_conn_path, toml::to_string_pretty(&ext_conn).unwrap())
        .expect("write ext conn");

    let job1 = JobConfig {
        id: String::from("job-ws-conn"),
        connection_id: Some(String::from("conn-s3")),
        ..JobConfig::default()
    };
    let job2 = JobConfig {
        id: String::from("job-ext-conn"),
        connection_id: Some(ext_conn_path.to_string_lossy().into_owned()),
        ..JobConfig::default()
    };
    let job3 = JobConfig {
        id: String::from("job-exporter"),
        targets: vec![PathBuf::from("/tmp")],
        export_format: Some(String::from("pdf")),
        ..JobConfig::default()
    };
    store.save_job(&job1).expect("save job1");
    store.save_job(&job2).expect("save job2");
    store.save_job(&job3).expect("save job3");

    // 3. Scans:
    // - Paused scan with ScanSpecSource::Connector { plugin_id: "ads-connector-s3" }
    // - Running scan with active_analyzers = ["ads-analyzer-ner"] & active_engines = ["ads-engine-vs"]
    // - Completed scan with "ads-connector-s3" (must NOT be in active_or_paused_scan_ulids!)
    // - Paused scan with corrupt scan_spec.json (must NOT fail, must add diagnostic!)
    let mk_meta =
        |ulid: &str, status: ScanLifecycleState, analyzers: Vec<&str>, engines: Vec<&str>| {
            ScanMeta {
                schema_version: 1,
                scan_ulid: ulid.to_owned(),
                started_at_ns: 1,
                finished_at_ns: None,
                status,
                epoch: 0,
                key_id: [0u8; 32],
                plan_fingerprint: [0u8; 32],
                read_plan: ReadPlan::Full,
                scan_profile: String::from("default"),
                include_raw_values: false,
                detector_manifest: Vec::new(),
                distinct_spill_threshold_bytes: 1024,
                untrusted_packs_allowed: false,
                untrusted_pack_ids: Vec::new(),
                targets: Vec::new(),
                job_id: None,
                trigger: ScanTrigger::Manual,
                active_analyzers: analyzers
                    .into_iter()
                    .map(|pid| ActiveAnalyzerMeta {
                        plugin_id: pid.to_owned(),
                        version: String::from("1.0.0"),
                        config_sha256: String::from("00"),
                        companion_digest_sha256: String::from("00"),
                    })
                    .collect(),
                active_engines: engines
                    .into_iter()
                    .map(|pid| ActiveEngineMeta {
                        plugin_id: pid.to_owned(),
                        version: String::from("1.0.0"),
                        backend_id: String::from("vs"),
                        rules_claimed: 1,
                        som_rules: 0,
                        end_only_rules: 0,
                        fallback_rules: 0,
                    })
                    .collect(),
                display_name: None,
                retry_of_scan_ulid: None,
            }
        };

    let ulid_paused = "01JDEP00000000000000000001";
    let ulid_running = "01JDEP00000000000000000002";
    let ulid_completed = "01JDEP00000000000000000003";
    let ulid_corrupt_spec = "01JDEP00000000000000000004";
    let ulid_missing_meta = "01JDEP00000000000000000005";

    for (ulid, status, analyzers, engines) in [
        (
            ulid_paused,
            ScanLifecycleState::Paused { epoch: 0 },
            vec![],
            vec![],
        ),
        (
            ulid_running,
            ScanLifecycleState::Running,
            vec!["ads-analyzer-ner"],
            vec!["ads-engine-vs"],
        ),
        (
            ulid_completed,
            ScanLifecycleState::Completed,
            vec![],
            vec![],
        ),
        (
            ulid_corrupt_spec,
            ScanLifecycleState::Paused { epoch: 0 },
            vec![],
            vec![],
        ),
    ] {
        let dir = store.paths().scan_dir(ulid).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        let meta = mk_meta(ulid, status, analyzers, engines);
        std::fs::write(dir.join("meta.json"), serde_json::to_vec(&meta).unwrap()).unwrap();
    }

    // Active scan in index.json whose meta.json is missing, but scan_spec.json exists
    std::fs::create_dir_all(store.paths().scan_dir(ulid_missing_meta).unwrap()).unwrap();

    // Symlinked scan directory in scans/ must not be followed
    #[cfg(unix)]
    {
        let ext_scan_dir = tmp.path().join("outside-scan");
        std::fs::create_dir_all(&ext_scan_dir).unwrap();
        std::os::unix::fs::symlink(
            &ext_scan_dir,
            store.paths().scans_dir().join("01JDEP00000000000000000099"),
        )
        .expect("symlink scan dir");
    }

    let mk_conn_spec = |pid: &str| ScanSpec {
        schema_version: SCAN_SPEC_SCHEMA_VERSION,
        source: ScanSpecSource::Connector {
            plugin_id: pid.to_owned(),
            connection_id: String::from("conn-s3"),
            config_redacted: json!({}),
            scope_override: None,
            exclude_globs: Vec::new(),
        },
        profile_snapshot: ScanProfileConfig::default(),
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

    store
        .save_scan_spec(ulid_paused, &mk_conn_spec("ads-connector-s3"))
        .expect("save paused spec");
    store
        .save_scan_spec(ulid_missing_meta, &mk_conn_spec("ads-connector-s3"))
        .expect("save missing-meta spec");
    store
        .save_scan_spec(ulid_completed, &mk_conn_spec("ads-connector-s3"))
        .expect("save completed spec");
    std::fs::write(
        store
            .paths()
            .scan_dir(ulid_corrupt_spec)
            .unwrap()
            .join("scan_spec.json"),
        "{not valid json postgres://admin:LEAKED_PASS_777@db/app",
    )
    .expect("write corrupt spec");

    // Also write scans/index.json
    let index = ScanIndex {
        schema_version: 1,
        entries: vec![
            ScanIndexEntry {
                scan_ulid: ulid_paused.to_owned(),
                started_at_ns: 1,
                finished_at_ns: None,
                status: ScanLifecycleState::Paused { epoch: 0 },
                epoch: 0,
                scan_profile: String::from("default"),
                read_plan: ReadPlan::Full,
                untrusted_packs_allowed: false,
                untrusted_pack_ids: Vec::new(),
                include_raw_values: false,
                targets: Vec::new(),
                display_name: None,
                retry_of_scan_ulid: None,
            },
            ScanIndexEntry {
                scan_ulid: ulid_running.to_owned(),
                started_at_ns: 2,
                finished_at_ns: None,
                status: ScanLifecycleState::Running,
                epoch: 0,
                scan_profile: String::from("default"),
                read_plan: ReadPlan::Full,
                untrusted_packs_allowed: false,
                untrusted_pack_ids: Vec::new(),
                include_raw_values: false,
                targets: Vec::new(),
                display_name: None,
                retry_of_scan_ulid: None,
            },
            ScanIndexEntry {
                scan_ulid: ulid_completed.to_owned(),
                started_at_ns: 3,
                finished_at_ns: Some(4),
                status: ScanLifecycleState::Completed,
                epoch: 0,
                scan_profile: String::from("default"),
                read_plan: ReadPlan::Full,
                untrusted_packs_allowed: false,
                untrusted_pack_ids: Vec::new(),
                include_raw_values: false,
                targets: Vec::new(),
                display_name: None,
                retry_of_scan_ulid: None,
            },
            ScanIndexEntry {
                scan_ulid: ulid_corrupt_spec.to_owned(),
                started_at_ns: 5,
                finished_at_ns: None,
                status: ScanLifecycleState::Paused { epoch: 0 },
                epoch: 0,
                scan_profile: String::from("default"),
                read_plan: ReadPlan::Full,
                untrusted_packs_allowed: false,
                untrusted_pack_ids: Vec::new(),
                include_raw_values: false,
                targets: Vec::new(),
                display_name: None,
                retry_of_scan_ulid: None,
            },
            ScanIndexEntry {
                scan_ulid: ulid_missing_meta.to_owned(),
                started_at_ns: 6,
                finished_at_ns: None,
                status: ScanLifecycleState::Running,
                epoch: 0,
                scan_profile: String::from("default"),
                read_plan: ReadPlan::Full,
                untrusted_packs_allowed: false,
                untrusted_pack_ids: Vec::new(),
                include_raw_values: false,
                targets: Vec::new(),
                display_name: None,
                retry_of_scan_ulid: None,
            },
        ],
    };
    std::fs::write(
        store.paths().scan_index_file(),
        serde_json::to_vec(&index).unwrap(),
    )
    .expect("write index");

    let plugin_svc = PluginService::new(&store);
    let rep_s3 = plugin_svc
        .dependents("ads-connector-s3")
        .expect("dependents s3");
    assert_eq!(rep_s3.connection_ids, vec!["conn-s3"]);
    assert_eq!(rep_s3.job_ids, vec!["job-ext-conn", "job-ws-conn"]);
    assert_eq!(
        rep_s3.active_or_paused_scan_ulids,
        vec![ulid_paused, ulid_missing_meta]
    );
    assert!(
        !rep_s3.diagnostics.is_empty(),
        "corrupt/symlink/oversized files must produce diagnostics"
    );
    for d in &rep_s3.diagnostics {
        assert!(!d.contains("SUPER_SECRET_PASS_999"), "secret leaked: {d}");
        assert!(!d.contains("LEAKED_PASS_777"), "secret leaked: {d}");
        assert!(!d.contains("SECRET_TOKEN_XYZ"), "secret ref leaked: {d}");
    }

    let rep_exp = plugin_svc
        .dependents("ads-exporter-pdf")
        .expect("dependents exporter");
    assert_eq!(rep_exp.job_ids, vec!["job-exporter"]);
    let rep_exp_plain = plugin_svc
        .dependents("pdf")
        .expect("dependents plain exporter id");
    assert_eq!(rep_exp_plain.job_ids, vec!["job-exporter"]);

    let rep_an = plugin_svc
        .dependents("ads-analyzer-ner")
        .expect("dependents analyzer");
    assert_eq!(rep_an.active_or_paused_scan_ulids, vec![ulid_running]);

    let rep_eng = plugin_svc
        .dependents("ads-engine-vs")
        .expect("dependents engine");
    assert_eq!(rep_eng.active_or_paused_scan_ulids, vec![ulid_running]);
}

#[test]
fn plugin_dependents_rejects_traversal_scan_ulid_in_index_and_non_exporter_manifest() {
    let tmp = TempDir::new().expect("tempdir");
    let store = WorkspaceStore::portable(tmp.path().join("ws"));
    store.init_dirs().expect("init_dirs");

    // F13: Place a fake active scan directory outside `scans/` and reference it via traversal in scans/index.json.
    let outside_dir = tmp.path().join("outside");
    std::fs::create_dir_all(&outside_dir).expect("mkdir outside");
    let outside_spec = ScanSpec {
        schema_version: SCAN_SPEC_SCHEMA_VERSION,
        source: ScanSpecSource::Connector {
            plugin_id: String::from("ads-connector-s3"),
            connection_id: String::from("conn-s3"),
            config_redacted: json!({}),
            scope_override: None,
            exclude_globs: Vec::new(),
        },
        profile_snapshot: ScanProfileConfig::default(),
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
    std::fs::write(
        outside_dir.join(ads_config::SCAN_SPEC_FILE_NAME),
        serde_json::to_vec(&outside_spec).unwrap(),
    )
    .expect("write outside scan_spec");

    let index = ScanIndex {
        schema_version: 1,
        entries: vec![ScanIndexEntry {
            scan_ulid: String::from("../../outside"),
            started_at_ns: 1,
            finished_at_ns: None,
            status: ScanLifecycleState::Running,
            epoch: 0,
            scan_profile: String::from("default"),
            read_plan: ReadPlan::Full,
            untrusted_packs_allowed: false,
            untrusted_pack_ids: Vec::new(),
            include_raw_values: false,
            targets: Vec::new(),
            display_name: None,
            retry_of_scan_ulid: None,
        }],
    };
    std::fs::write(
        store.paths().scan_index_file(),
        serde_json::to_vec(&index).unwrap(),
    )
    .expect("write index");

    let plugin_svc = PluginService::new(&store);
    let rep_s3 = plugin_svc
        .dependents("ads-connector-s3")
        .expect("dependents s3");
    assert!(
        rep_s3.active_or_paused_scan_ulids.is_empty(),
        "traversal scan_ulid in index.json must be skipped, got {:?}",
        rep_s3.active_or_paused_scan_ulids
    );
    assert!(
        rep_s3
            .diagnostics
            .iter()
            .any(|d| d.contains("scans/index.json")),
        "invalid scan_ulid must record a diagnostic, got {:?}",
        rep_s3.diagnostics
    );

    // F16: Installed non-exporter plugin with id `ads-exporter-pdf` must NOT match job export_format="pdf".
    let job = JobConfig {
        id: String::from("job-pdf"),
        targets: vec![PathBuf::from("/tmp")],
        export_format: Some(String::from("pdf")),
        ..JobConfig::default()
    };
    store.save_job(&job).expect("save job-pdf");

    let mod_dir = store.paths().plugins_modules_dir().join("ads-exporter-pdf");
    std::fs::create_dir_all(&mod_dir).expect("mkdir mod_dir");
    std::fs::write(
        mod_dir.join("manifest.toml"),
        r#"
id = "ads-exporter-pdf"
version = "1.0.0"
kind = "analyzer"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = []
"#,
    )
    .expect("write non-exporter manifest");

    let rep_non_exp = plugin_svc
        .dependents("ads-exporter-pdf")
        .expect("dependents non-exporter");
    assert!(
        rep_non_exp.job_ids.is_empty(),
        "installed non-exporter plugin must not fall back to exporter format matching, got {:?}",
        rep_non_exp.job_ids
    );
}

// ---------------------------------------------------------------------------
// 4. Localized Pack Inspector: Workspace::list_packs(locale)
// ---------------------------------------------------------------------------

fn build_signed_pack_for_test(
    sk: &SigningKey,
    pack_id: &str,
    version: &str,
    locales: &BTreeMap<&str, &str>,
) -> Vec<u8> {
    let det = cbor!({
        "key" => format!("{pack_id}.tok"),
        "version" => "1.0.0",
        "severity" => "high",
        "category" => "pii",
        "jurisdiction" => "RU",
        "tags" => [],
        "pattern" => "TOK_[0-9]{4}",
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
    .expect("det cbor");

    let payload = cbor!({
        "pack_id" => pack_id,
        "pack_version" => version,
        "min_engine_abi" => 1,
        "detectors" => [det],
        "dictionaries" => { "bin_tables" => {}, "fst_sets" => {} },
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

#[test]
fn workspace_list_packs_localizes_metadata_and_sorts_deterministically() {
    let tmp = TempDir::new().expect("tempdir");
    let store = WorkspaceStore::portable(tmp.path());
    store.init_dirs().expect("init dirs");

    let sk = SigningKey::from_bytes(&[11u8; 32]);
    let expected_key_id_hex = hex::encode(compute_pack_key_id(sk.verifying_key().as_bytes()));
    store
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: vec![hex::encode(sk.verifying_key().as_bytes())],
        })
        .expect("save trust");

    let mut locales_a = BTreeMap::new();
    locales_a.insert(
        "en",
        "pack-name = Core RU\npack-description = Russian PII pack\npack-publisher = AngryScan\n",
    );
    locales_a.insert(
        "ru",
        "pack-name = Базовый РФ\npack-description = Набор детекторов РФ\npack-publisher = AngryScan Team\n",
    );
    let bytes_a = build_signed_pack_for_test(&sk, "pack-a", "1.2.0", &locales_a);
    let path_a = store.paths().packs_dir().join("a.adspack");
    std::fs::write(&path_a, &bytes_a).expect("write a");

    let bytes_b = build_signed_pack_for_test(&sk, "pack-b", "2.0.0", &BTreeMap::new());
    let path_b = store.paths().packs_dir().join("b.adspack");
    std::fs::write(&path_b, &bytes_b).expect("write b");

    let mut opts = WorkspaceOpenOptions::portable(tmp.path());
    opts.locale_override = Some(String::from("en"));
    opts.keystore_backend = Some(Box::new(InMemoryKeystoreBackend::new()));
    let ws = Workspace::open(opts).expect("open workspace");

    let packs_ru: Vec<InstalledPackInfo> = ws.list_packs(Some("ru"));
    assert_eq!(packs_ru.len(), 2);

    assert_eq!(packs_ru[0].pack_id, "pack-a");
    assert_eq!(packs_ru[0].version, "1.2.0");
    assert_eq!(packs_ru[0].key_id_hex, expected_key_id_hex);
    assert_eq!(packs_ru[0].key_id_hex.len(), 64);
    assert_eq!(packs_ru[0].display_name.as_deref(), Some("Базовый РФ"));
    assert_eq!(
        packs_ru[0].description.as_deref(),
        Some("Набор детекторов РФ")
    );
    assert_eq!(packs_ru[0].publisher.as_deref(), Some("AngryScan Team"));
    assert_eq!(packs_ru[0].file_path, path_a);
    assert_eq!(packs_ru[0].size_bytes, bytes_a.len() as u64);
    assert_eq!(packs_ru[0].source_kind, PackSourceKind::External);
    assert!(packs_ru[0].trusted);
    assert_eq!(packs_ru[0].detector_count, 1);

    assert_eq!(packs_ru[1].pack_id, "pack-b");
    assert_eq!(packs_ru[1].version, "2.0.0");
    assert_eq!(packs_ru[1].display_name, None);
    assert_eq!(packs_ru[1].description, None);
    assert_eq!(packs_ru[1].publisher, None);
    assert_eq!(packs_ru[1].file_path, path_b);
    assert_eq!(packs_ru[1].size_bytes, bytes_b.len() as u64);
    assert!(packs_ru[1].trusted);
    assert_eq!(packs_ru[1].detector_count, 1);
}

// ---------------------------------------------------------------------------
// 5. evaluate_user_rule_status matrix equivalence with DetectionPlan
// ---------------------------------------------------------------------------

#[test]
fn evaluate_user_rule_status_is_equivalent_to_compiled_detection_plan() {
    let caps = BTreeSet::new();

    for rule_enabled in [true, false] {
        for disabled_cat in [
            None,
            Some("user_signature"),
            Some("user_regex"),
            Some("user_dictionary"),
            Some("pii"),
        ] {
            for min_sev in [
                None,
                Some(Severity::Low),
                Some(Severity::High),
                Some(Severity::Critical),
            ] {
                for det_filter_mode in 0..5 {
                    let sig = UserSignatureConfig {
                        key: String::from("user.sig_1"),
                        literal: String::from("SIG_LITERAL"),
                        severity: Severity::Medium,
                        boundary_mode: UserSigBoundarySetting::Substring,
                        case_insensitive: false,
                        mask_default: MaskConfig::redact('*'),
                        enabled: rule_enabled,
                    };
                    let rx = UserRegexConfig {
                        key: String::from("user.rx_1"),
                        pattern: String::from("RX_[0-9]{4}"),
                        severity: Severity::High,
                        boundary_mode: UserSigBoundarySetting::Substring,
                        case_insensitive: false,
                        mask_default: MaskConfig::redact('*'),
                        enabled: rule_enabled,
                    };
                    let dict = UserDictionaryConfig {
                        key: String::from("user.dict_1"),
                        entries: Some(vec![String::from("DICT_WORD")]),
                        path: None,
                        severity: Severity::Low,
                        boundary_mode: UserSigBoundarySetting::Substring,
                        case_insensitive: false,
                        mask_default: MaskConfig::redact('*'),
                        enabled: rule_enabled,
                    };

                    let mut profile = ScanProfileConfig {
                        min_severity: min_sev,
                        disabled_categories: disabled_cat.into_iter().map(str::to_owned).collect(),
                        user_signatures: vec![sig.clone()],
                        user_regexes: vec![rx.clone()],
                        user_dictionaries: vec![dict.clone()],
                        ..ScanProfileConfig::default()
                    };
                    match det_filter_mode {
                        1 => {
                            profile.disabled_detectors = vec![
                                String::from("user.sig_1"),
                                String::from("user.rx_1"),
                                String::from("user.dict_1"),
                            ];
                        }
                        2 => {
                            profile.enabled_detectors = vec![String::from("only.some.pack.det")];
                        }
                        3 => {
                            profile.enabled_detectors = vec![String::from("user.sig_1")];
                            profile.enabled_categories = vec![String::from("pii")];
                        }
                        4 => {
                            profile.enabled_jurisdictions = vec![String::from("RU")];
                        }
                        _ => {}
                    }

                    let plan_opts = plan_options_for_sources_in_dir(&profile, None, &[], &caps)
                        .expect("plan_options");
                    let plan =
                        DetectionPlan::from_sources_with_options(Vec::new(), &caps, &plan_opts)
                            .expect("compile plan");

                    let inputs = [
                        UserRuleStatusInput::from_signature(&sig),
                        UserRuleStatusInput::from_regex(&rx),
                        UserRuleStatusInput::from_dictionary(&dict),
                    ];
                    for input in &inputs {
                        let status = evaluate_user_rule_status(input, &profile);
                        let in_plan = plan.find_detector(&input.key).is_some();
                        assert_eq!(
                            status == DetectorProfileStatus::Enabled,
                            in_plan,
                            "mismatch for {:?} (enabled={rule_enabled}, disabled_cat={disabled_cat:?}, min_sev={min_sev:?}, det_filter_mode={det_filter_mode}): status={status:?}, in_plan={in_plan}",
                            input.kind
                        );
                    }
                }
            }
        }
    }

    // Spot-check specific disable reasons
    let disabled_rule = UserRuleStatusInput {
        kind: UserRuleKind::Signature,
        key: String::from("u.s"),
        severity: Severity::Critical,
        enabled: false,
    };
    assert_eq!(
        evaluate_user_rule_status(&disabled_rule, &ScanProfileConfig::default()),
        DetectorProfileStatus::DisabledByRuleFlag
    );
}
