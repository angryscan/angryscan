#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::io::Read;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ads_app::{
    AppError, ConnectionConfig, ContextDisplayMode, DEFAULT_MAX_REMOTE_STAGE_BYTES, ExportFormat,
    ExportScanOptions, InMemoryKeystoreBackend, MaskMode, MaskObjectDisposition, MaskOutcome,
    MaskRequestOptions, MaskWarning, ReadPlan, RevealContextOptions, RevealContextOutcome,
    SCAN_SPEC_SCHEMA_VERSION, ScanOutputTarget, ScanProfileConfig, ScanSource, ScanSpec,
    ScanSpecSource, ScanTrigger, Severity, StartScanOptions, Workspace, WorkspaceOpenOptions,
    start_scan,
};
use ads_config::{UserSigBoundarySetting, UserSignatureConfig};
use ads_extract::OwnedRecordField;
use ads_flow::{DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent, OpenedObject};
use ads_mask::MaskConfig;
use ads_plugin::{
    ADS_CONNECTOR_CAP_BYTE_READ, ADS_CONNECTOR_CAP_RANDOM_ACCESS, ADS_CONNECTOR_CAP_RECORD_STREAM,
    ADS_CONNECTOR_CAP_WRITE_BACK, ConnectorCategory, ConnectorManifestMetadata,
};
use ads_plugin_runtime::{
    ConnectorCapabilities, ConnectorDiscoverContext, ConnectorObjectMeta, ConnectorOpError,
    ConnectorOpenMode, ConnectorOpenOptions, ConnectorRecordBatch, ConnectorRuntimeBackend,
    ConnectorRuntimeHandle, ConnectorWriteRequest, ConnectorWriteResult, PluginConnectorAdapter,
};
use ads_sink::ResultSink;
use ads_store::{ScanStore, WalRecord, replay_wal_readonly};
use ads_types::{LocatorSegment, SourceFingerprint};
use serde_json::json;
use tempfile::TempDir;

#[derive(Clone)]
struct MockRemoteObject {
    uri: String,
    opaque_key: String,
    bytes: Vec<u8>,
    etag: Option<String>,
    mtime_ns: Option<i64>,
    content_type: Option<String>,
}

#[derive(Clone)]
enum MockWriteBehavior {
    Success {
        new_etag: Option<String>,
        new_mtime_ns: Option<i64>,
        backup_uri_suffix: Option<String>,
    },
    PermissionDenied,
    PreconditionFailed,
    Locked,
    AlreadyExists,
}

impl Default for MockWriteBehavior {
    fn default() -> Self {
        Self::Success {
            new_etag: Some(String::from("\"etag-v2\"")),
            new_mtime_ns: Some(2_000_000_000),
            backup_uri_suffix: None,
        }
    }
}

struct MockConnectorBackend {
    caps: ConnectorCapabilities,
    objects: Mutex<BTreeMap<String, MockRemoteObject>>,
    uri_to_key: Mutex<BTreeMap<String, String>>,
    tabular_rows: Mutex<BTreeMap<String, Vec<Vec<OwnedRecordField>>>>,
    locator_slices: Mutex<BTreeMap<String, Vec<u8>>>,
    downloaded_bytes: Arc<AtomicU64>,
    open_object_calls: Arc<AtomicUsize>,
    write_behavior: Mutex<MockWriteBehavior>,
    written_requests: Mutex<Vec<(ConnectorWriteRequest, Vec<u8>)>>,
}

impl MockConnectorBackend {
    fn new(caps: ConnectorCapabilities) -> Self {
        Self {
            caps,
            objects: Mutex::new(BTreeMap::new()),
            uri_to_key: Mutex::new(BTreeMap::new()),
            tabular_rows: Mutex::new(BTreeMap::new()),
            locator_slices: Mutex::new(BTreeMap::new()),
            downloaded_bytes: Arc::new(AtomicU64::new(0)),
            open_object_calls: Arc::new(AtomicUsize::new(0)),
            write_behavior: Mutex::new(MockWriteBehavior::default()),
            written_requests: Mutex::new(Vec::new()),
        }
    }

    fn insert_object(&self, obj: MockRemoteObject) {
        self.uri_to_key
            .lock()
            .unwrap()
            .insert(obj.uri.clone(), obj.opaque_key.clone());
        self.objects
            .lock()
            .unwrap()
            .insert(obj.opaque_key.clone(), obj);
    }

    fn insert_tabular_table(
        &self,
        uri: &str,
        opaque_key: &str,
        rows: Vec<Vec<OwnedRecordField>>,
        locator_slice_bytes: Vec<u8>,
    ) {
        self.uri_to_key
            .lock()
            .unwrap()
            .insert(uri.to_owned(), opaque_key.to_owned());
        self.objects.lock().unwrap().insert(
            opaque_key.to_owned(),
            MockRemoteObject {
                uri: uri.to_owned(),
                opaque_key: opaque_key.to_owned(),
                bytes: Vec::new(),
                etag: None,
                mtime_ns: None,
                content_type: None,
            },
        );
        self.tabular_rows
            .lock()
            .unwrap()
            .insert(opaque_key.to_owned(), rows);
        self.locator_slices
            .lock()
            .unwrap()
            .insert(uri.to_owned(), locator_slice_bytes);
    }

    fn reset_counters(&self) {
        self.downloaded_bytes.store(0, Ordering::SeqCst);
        self.open_object_calls.store(0, Ordering::SeqCst);
    }
}

struct MockByteHandle {
    data: Vec<u8>,
    pos: usize,
    meta: ConnectorObjectMeta,
    downloaded_bytes: Arc<AtomicU64>,
}

impl ConnectorRuntimeHandle for MockByteHandle {
    fn get_object_meta(&mut self) -> Result<ConnectorObjectMeta, ConnectorOpError> {
        Ok(self.meta.clone())
    }

    fn read_bytes(&mut self, buf: &mut [u8]) -> Result<usize, ConnectorOpError> {
        let remaining = self.data.len().saturating_sub(self.pos);
        let n = remaining.min(buf.len());
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        self.downloaded_bytes.fetch_add(n as u64, Ordering::SeqCst);
        Ok(n)
    }

    fn read_bytes_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ConnectorOpError> {
        let off = usize::try_from(offset).unwrap_or(self.data.len());
        if off >= self.data.len() {
            return Ok(0);
        }
        let n = (self.data.len() - off).min(buf.len());
        buf[..n].copy_from_slice(&self.data[off..off + n]);
        self.downloaded_bytes.fetch_add(n as u64, Ordering::SeqCst);
        Ok(n)
    }

    fn next_row_batch(&mut self) -> Result<Option<ConnectorRecordBatch>, ConnectorOpError> {
        Err(ConnectorOpError::Unsupported(String::from(
            "byte handle does not support record stream",
        )))
    }
}

struct MockRecordHandle {
    rows: Option<Vec<Vec<OwnedRecordField>>>,
}

impl ConnectorRuntimeHandle for MockRecordHandle {
    fn get_object_meta(&mut self) -> Result<ConnectorObjectMeta, ConnectorOpError> {
        Ok(ConnectorObjectMeta::default())
    }

    fn read_bytes(&mut self, _buf: &mut [u8]) -> Result<usize, ConnectorOpError> {
        Err(ConnectorOpError::Unsupported(String::from(
            "record handle does not support byte read",
        )))
    }

    fn read_bytes_at(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize, ConnectorOpError> {
        Err(ConnectorOpError::Unsupported(String::from(
            "record handle does not support random access",
        )))
    }

    fn next_row_batch(&mut self) -> Result<Option<ConnectorRecordBatch>, ConnectorOpError> {
        Ok(self
            .rows
            .take()
            .map(|rows| ConnectorRecordBatch { rows, cursor: None }))
    }
}

impl ConnectorRuntimeBackend for MockConnectorBackend {
    fn capabilities(&self) -> &ConnectorCapabilities {
        &self.caps
    }

    fn supports_fetch_locator_slice(&self) -> bool {
        !self.locator_slices.lock().unwrap().is_empty()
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
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), ConnectorOpError> {
        let objects: Vec<MockRemoteObject> =
            self.objects.lock().unwrap().values().cloned().collect();
        for obj in objects {
            let name_hint = ads_reveal::uri_name_hint_path(&obj.uri);
            let file_name = name_hint
                .file_name()
                .and_then(|s| s.to_str())
                .map(str::to_owned);
            let extension = name_hint
                .extension()
                .and_then(|s| s.to_str())
                .map(str::to_ascii_lowercase);
            let discovered = DiscoveredObject {
                source_id: String::new(),
                uri: obj.uri.clone(),
                opaque_key: obj.opaque_key.clone(),
                file_name,
                extension,
                mime_hint: obj.content_type.clone(),
                total_bytes: obj.bytes.len() as u64,
                source_fingerprint: Some(SourceFingerprint {
                    size_bytes: obj.bytes.len() as u64,
                    mtime_ns: obj.mtime_ns,
                    etag_or_inode: obj.etag.clone(),
                    content_sha256: None,
                }),
            };
            if !emit(DiscoveryEvent::Object(discovered)) {
                break;
            }
        }
        Ok(())
    }

    fn open_object(
        &self,
        opaque_key: &str,
        opts: &ConnectorOpenOptions,
    ) -> Result<Box<dyn ConnectorRuntimeHandle>, ConnectorOpError> {
        self.open_object_calls.fetch_add(1, Ordering::SeqCst);
        if opts.mode == ConnectorOpenMode::RecordStream {
            let rows = self
                .tabular_rows
                .lock()
                .unwrap()
                .get(opaque_key)
                .cloned()
                .ok_or_else(|| ConnectorOpError::NotFound(opaque_key.to_owned()))?;
            return Ok(Box::new(MockRecordHandle { rows: Some(rows) }));
        }
        let obj = self
            .objects
            .lock()
            .unwrap()
            .get(opaque_key)
            .cloned()
            .ok_or_else(|| ConnectorOpError::NotFound(opaque_key.to_owned()))?;
        let meta = ConnectorObjectMeta {
            total_len: Some(obj.bytes.len() as u64),
            mtime_ns: obj.mtime_ns,
            supports_random_access: self.caps.supports_random_access(),
            etag_or_inode: obj.etag,
            content_type: obj.content_type,
        };
        Ok(Box::new(MockByteHandle {
            data: obj.bytes,
            pos: 0,
            meta,
            downloaded_bytes: Arc::clone(&self.downloaded_bytes),
        }))
    }

    fn fetch_locator_slice(
        &self,
        uri: &str,
        _segments_json: &[u8],
    ) -> Result<Option<Vec<u8>>, ConnectorOpError> {
        Ok(self.locator_slices.lock().unwrap().get(uri).cloned())
    }

    fn write_object(
        &self,
        req: &ConnectorWriteRequest,
        reader: &mut (dyn Read + Send),
        _cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<ConnectorWriteResult, ConnectorOpError> {
        let mut buf = Vec::new();
        reader
            .read_to_end(&mut buf)
            .map_err(|e| ConnectorOpError::Io(e.to_string()))?;
        let behavior = self.write_behavior.lock().unwrap().clone();
        match behavior {
            MockWriteBehavior::Success {
                new_etag,
                new_mtime_ns,
                backup_uri_suffix,
            } => {
                let mut objects = self.objects.lock().unwrap();
                let obj = objects
                    .get_mut(&req.opaque_key)
                    .ok_or_else(|| ConnectorOpError::NotFound(req.opaque_key.clone()))?;
                let backup_uri = if req.create_backup_copy {
                    let ext = req
                        .backup_ext
                        .as_deref()
                        .or(backup_uri_suffix.as_deref())
                        .unwrap_or(".bak");
                    Some(format!("{}{ext}", obj.uri))
                } else {
                    None
                };
                obj.bytes.clone_from(&buf);
                obj.etag.clone_from(&new_etag);
                obj.mtime_ns = new_mtime_ns;
                self.written_requests
                    .lock()
                    .unwrap()
                    .push((req.clone(), buf.clone()));
                Ok(ConnectorWriteResult {
                    new_size_bytes: buf.len() as u64,
                    new_etag,
                    new_etag_truncated: false,
                    new_mtime_ns,
                    new_sha256: req.content_sha256,
                    backup_uri,
                })
            }
            MockWriteBehavior::PermissionDenied => {
                Err(ConnectorOpError::PermissionDenied(String::from("denied")))
            }
            MockWriteBehavior::PreconditionFailed => Err(ConnectorOpError::PreconditionFailed(
                String::from("etag mismatch"),
            )),
            MockWriteBehavior::Locked => Err(ConnectorOpError::Locked(String::from("locked"))),
            MockWriteBehavior::AlreadyExists => Err(ConnectorOpError::AlreadyExists(String::from(
                "backup already exists",
            ))),
        }
    }

    fn resolve_uri_to_key(&self, uri: &str) -> Result<String, ConnectorOpError> {
        let map = self.uri_to_key.lock().unwrap();
        if let Some(key) = map.get(uri) {
            return Ok(key.clone());
        }
        let base = uri.split(['?', '#']).next().unwrap_or(uri);
        for (stored_uri, key) in map.iter() {
            if stored_uri.split(['?', '#']).next().unwrap_or(stored_uri) == base {
                return Ok(key.clone());
            }
        }
        Err(ConnectorOpError::NotFound(uri.to_owned()))
    }
}

struct MockConnectorFactory {
    backend: Arc<MockConnectorBackend>,
    meta: ConnectorManifestMetadata,
    open_count: Arc<AtomicUsize>,
}

impl ads_app::ConnectorFactory for MockConnectorFactory {
    fn open(
        &self,
        plugin_id: &str,
        connection_id: &str,
        _runtime_config_json: &[u8],
    ) -> Result<Arc<PluginConnectorAdapter>, AppError> {
        self.open_count.fetch_add(1, Ordering::SeqCst);
        Ok(Arc::new(PluginConnectorAdapter::new(
            format!("{plugin_id}:{connection_id}"),
            Arc::clone(&self.backend) as Arc<dyn ConnectorRuntimeBackend>,
        )))
    }

    fn metadata(&self) -> Option<ConnectorManifestMetadata> {
        Some(self.meta.clone())
    }
}

struct ArcAdapterDataSource(Arc<PluginConnectorAdapter>);

impl DataSource for ArcAdapterDataSource {
    fn source_id(&self) -> &str {
        self.0.source_id()
    }

    fn discover(
        &self,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        self.0.discover(cancel, emit)
    }

    fn open(&self, object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        self.0.open(object)
    }
}

fn open_workspace_with_token_sig_and_factories(
    ws_dir: &std::path::Path,
    factories: BTreeMap<String, Arc<dyn ads_app::ConnectorFactory>>,
) -> Workspace {
    let mut profile = ScanProfileConfig::default();
    profile.user_signatures.push(UserSignatureConfig {
        key: String::from("sig.token"),
        literal: String::from("TOK_SECRET_12345"),
        severity: Severity::High,
        boundary_mode: UserSigBoundarySetting::WholeWord,
        case_insensitive: false,
        mask_default: MaskConfig::keep_first(4, '*'),
        enabled: true,
    });
    let store = ads_app::WorkspaceStore::portable(ws_dir);
    store.init_dirs().expect("init_dirs");
    store.save_profile(&profile).expect("save_profile");

    let mut opts = WorkspaceOpenOptions::portable(ws_dir);
    opts.init_dirs = true;
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    opts.connector_factories = factories;
    Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace")
}

fn register_connection(ws: &Workspace, id: &str, plugin_id: &str) {
    ws.connections()
        .save(&ConnectionConfig {
            schema_version: 1,
            id: id.to_owned(),
            name: None,
            plugin_id: plugin_id.to_owned(),
            description: None,
            config: BTreeMap::new(),
            secrets: BTreeMap::new(),
        })
        .expect("save connection");
}

fn run_connector_scan(
    ws: &Workspace,
    plugin_id: &str,
    connection_id: &str,
    adapter: Arc<PluginConnectorAdapter>,
) -> String {
    let source = ScanSource::Custom {
        source: Box::new(ArcAdapterDataSource(adapter)),
        targets: vec![format!("{plugin_id}://{connection_id}")],
    };
    let opts = StartScanOptions {
        output: ScanOutputTarget::Store,
        ..StartScanOptions::default()
    };
    let outcome = start_scan(ws, source, opts)
        .expect("start_scan")
        .wait()
        .expect("wait scan");
    let scan_ulid = outcome.scan_ulid.expect("scan_ulid");

    let spec = ScanSpec {
        schema_version: SCAN_SPEC_SCHEMA_VERSION,
        source: ScanSpecSource::Connector {
            plugin_id: plugin_id.to_owned(),
            connection_id: connection_id.to_owned(),
            config_redacted: json!({}),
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
        distinct_spill_threshold_bytes: 1_048_576,
        job_id: None,
        trigger: ScanTrigger::Manual,
        disabled_packs: Vec::new(),
        ocr_enabled: None,
        load_profile: None,
    };
    ws.store()
        .save_scan_spec(&scan_ulid, &spec)
        .expect("save connector scan_spec.json");
    scan_ulid
}

#[test]
fn reveal_and_export_open_connector_once_per_batch_for_csv_and_tabular_db_record() {
    let tmp = TempDir::new().expect("tempdir");

    // 1. FileObject connector with remote CSV (2 findings in same CSV).
    let csv_uri = "s3://corp-bucket/reports/secrets.csv";
    let csv_bytes = b"id,secret\n1,TOK_SECRET_12345\n2,TOK_SECRET_12345\n".to_vec();
    let s3_backend = Arc::new(MockConnectorBackend::new(ConnectorCapabilities {
        cap_flags: ADS_CONNECTOR_CAP_BYTE_READ | ADS_CONNECTOR_CAP_RANDOM_ACCESS,
        max_concurrent_opens: 4,
        uri_schemes: vec![String::from("s3")],
    }));
    s3_backend.insert_object(MockRemoteObject {
        uri: csv_uri.to_owned(),
        opaque_key: String::from("reports/secrets.csv"),
        bytes: csv_bytes,
        etag: Some(String::from("\"etag-csv-1\"")),
        mtime_ns: Some(1_700_000_000),
        content_type: Some(String::from("text/csv")),
    });
    let s3_open_count = Arc::new(AtomicUsize::new(0));
    let s3_factory = Arc::new(MockConnectorFactory {
        backend: Arc::clone(&s3_backend),
        meta: ConnectorManifestMetadata {
            category: ConnectorCategory::FileObject,
            uri_schemes: vec![String::from("s3")],
            supports_write_back: false,
            supports_cursor_resume: false,
            supports_random_access: true,
            supports_test_connection: true,
        },
        open_count: Arc::clone(&s3_open_count),
    });

    // 2. Tabular connector with DbRecord finding.
    let db_uri = "postgres://db.internal/app/users";
    let db_backend = Arc::new(MockConnectorBackend::new(ConnectorCapabilities {
        cap_flags: ADS_CONNECTOR_CAP_RECORD_STREAM,
        max_concurrent_opens: 2,
        uri_schemes: vec![String::from("postgres")],
    }));
    db_backend.insert_tabular_table(
        db_uri,
        "public.users",
        vec![vec![OwnedRecordField {
            name: String::from("api_key"),
            value: String::from("prefix TOK_SECRET_12345 suffix"),
            locator_segments: vec![LocatorSegment::DbRecord {
                schema: Some(String::from("public")),
                table: String::from("users"),
                row_locator: String::from("id=7"),
                column: String::from("api_key"),
                byte_range: None,
            }],
            offset_map: None,
        }]],
        b"prefix TOK_SECRET_12345 suffix".to_vec(),
    );
    let db_open_count = Arc::new(AtomicUsize::new(0));
    let db_factory = Arc::new(MockConnectorFactory {
        backend: Arc::clone(&db_backend),
        meta: ConnectorManifestMetadata {
            category: ConnectorCategory::Tabular,
            uri_schemes: vec![String::from("postgres")],
            supports_write_back: false,
            supports_cursor_resume: false,
            supports_random_access: false,
            supports_test_connection: true,
        },
        open_count: Arc::clone(&db_open_count),
    });

    let mut factories: BTreeMap<String, Arc<dyn ads_app::ConnectorFactory>> = BTreeMap::new();
    factories.insert(String::from("s3-mock"), s3_factory);
    factories.insert(String::from("pg-mock"), db_factory);

    let ws = open_workspace_with_token_sig_and_factories(&tmp.path().join("ws"), factories);
    register_connection(&ws, "s3-conn", "s3-mock");
    register_connection(&ws, "pg-conn", "pg-mock");

    // Scan S3 CSV.
    let s3_adapter = Arc::new(PluginConnectorAdapter::new(
        "s3-mock:s3-conn",
        Arc::clone(&s3_backend) as Arc<dyn ConnectorRuntimeBackend>,
    ));
    let s3_scan = run_connector_scan(&ws, "s3-mock", "s3-conn", s3_adapter);
    assert_eq!(s3_open_count.load(Ordering::SeqCst), 0);

    // Reveal batch of 2 findings in S3 CSV without explicit source_provider -> connector opened ONCE.
    let store = ScanStore::open_readonly(ws.paths().scan_dir(&s3_scan).unwrap()).unwrap();
    let findings = store.read_object_findings(1).expect("read csv findings");
    assert_eq!(findings.len(), 2, "expected 2 findings in remote CSV");
    let refs: Vec<&_> = findings.iter().collect();
    let reveal_opts = RevealContextOptions {
        mode: ContextDisplayMode::Raw,
        ..RevealContextOptions::default()
    };
    let outcomes = ws
        .reveal_service()
        .reveal_findings_in_scan(&s3_scan, 1, &refs, &reveal_opts)
        .expect("reveal_findings_in_scan");
    assert_eq!(
        s3_open_count.load(Ordering::SeqCst),
        1,
        "connector must be opened strictly once per reveal batch"
    );
    assert_eq!(outcomes.len(), 2);
    for outcome in &outcomes {
        match outcome {
            RevealContextOutcome::Revealed { matched_value, .. } => {
                assert_eq!(
                    matched_value.as_deref().map(String::as_str),
                    Some("TOK_SECRET_12345")
                );
            }
            other => panic!("expected Revealed for remote CSV, got {other:?}"),
        }
    }

    // Export S3 CSV scan with reveal_on_export = true -> connector opened ONCE for export.
    let export_path = tmp.path().join("s3_export.jsonl");
    let export_opts = ExportScanOptions {
        format: ExportFormat::Jsonl,
        include_raw_values: true,
        reveal_on_export: true,
        ..ExportScanOptions::default()
    };
    ws.export_service()
        .export_scan_to_path(&s3_scan, &export_path, &export_opts)
        .expect("export_scan_to_path");
    assert_eq!(
        s3_open_count.load(Ordering::SeqCst),
        2,
        "connector must be opened strictly once for export_scan_to_path"
    );
    let exported = std::fs::read_to_string(&export_path).expect("read export");
    assert!(
        exported.contains("TOK_SECRET_12345"),
        "expected revealed raw value in export: {exported}"
    );

    // Scan Tabular DB and reveal + export without explicit source_provider.
    let db_adapter = Arc::new(PluginConnectorAdapter::new(
        "pg-mock:pg-conn",
        Arc::clone(&db_backend) as Arc<dyn ConnectorRuntimeBackend>,
    ));
    let db_scan = run_connector_scan(&ws, "pg-mock", "pg-conn", db_adapter);
    let db_store = ScanStore::open_readonly(ws.paths().scan_dir(&db_scan).unwrap()).unwrap();
    let db_findings = db_store.read_object_findings(1).expect("read db findings");
    assert_eq!(db_findings.len(), 1);

    let db_reveal = ws
        .reveal_service()
        .reveal_by_finding_index(&db_scan, 1, 0, &reveal_opts)
        .expect("reveal_by_finding_index for DbRecord");
    assert_eq!(db_open_count.load(Ordering::SeqCst), 1);
    match db_reveal {
        RevealContextOutcome::Revealed { matched_value, .. } => {
            assert_eq!(
                matched_value.as_deref().map(String::as_str),
                Some("TOK_SECRET_12345")
            );
        }
        other => panic!("expected Revealed for tabular DbRecord, got {other:?}"),
    }

    let db_export_path = tmp.path().join("db_export.jsonl");
    ws.export_service()
        .export_scan_to_path(&db_scan, &db_export_path, &export_opts)
        .expect("export tabular scan");
    assert_eq!(db_open_count.load(Ordering::SeqCst), 2);
    let db_exported = std::fs::read_to_string(&db_export_path).expect("read db export");
    assert!(
        db_exported.contains("TOK_SECRET_12345"),
        "expected revealed DbRecord value in export: {db_exported}"
    );
}

#[test]
fn mask_service_tabular_connector_returns_unsupported_source_for_all_modes() {
    let tmp = TempDir::new().expect("tempdir");
    let db_uri = "postgres://db.internal/app/users";
    let db_backend = Arc::new(MockConnectorBackend::new(ConnectorCapabilities {
        cap_flags: ADS_CONNECTOR_CAP_RECORD_STREAM,
        max_concurrent_opens: 2,
        uri_schemes: vec![String::from("postgres")],
    }));
    db_backend.insert_tabular_table(
        db_uri,
        "public.users",
        vec![vec![OwnedRecordField {
            name: String::from("api_key"),
            value: String::from("TOK_SECRET_12345"),
            locator_segments: vec![LocatorSegment::DbRecord {
                schema: Some(String::from("public")),
                table: String::from("users"),
                row_locator: String::from("id=1"),
                column: String::from("api_key"),
                byte_range: None,
            }],
            offset_map: None,
        }]],
        b"TOK_SECRET_12345".to_vec(),
    );
    let open_count = Arc::new(AtomicUsize::new(0));
    let mut factories: BTreeMap<String, Arc<dyn ads_app::ConnectorFactory>> = BTreeMap::new();
    factories.insert(
        String::from("pg-mock"),
        Arc::new(MockConnectorFactory {
            backend: Arc::clone(&db_backend),
            meta: ConnectorManifestMetadata {
                category: ConnectorCategory::Tabular,
                uri_schemes: vec![String::from("postgres")],
                supports_write_back: false,
                supports_cursor_resume: false,
                supports_random_access: false,
                supports_test_connection: true,
            },
            open_count: Arc::clone(&open_count),
        }),
    );

    let ws = open_workspace_with_token_sig_and_factories(&tmp.path().join("ws"), factories);
    register_connection(&ws, "pg-conn", "pg-mock");
    let adapter = Arc::new(PluginConnectorAdapter::new(
        "pg-mock:pg-conn",
        Arc::clone(&db_backend) as Arc<dyn ConnectorRuntimeBackend>,
    ));
    let scan_ulid = run_connector_scan(&ws, "pg-mock", "pg-conn", adapter);

    for mode in [
        MaskMode::DryRun,
        MaskMode::Out {
            path: tmp.path().join("out_tab"),
            force: false,
        },
        MaskMode::InPlace {
            backup_ext: None,
            fallback_out: None,
        },
    ] {
        let report = ws
            .mask_service()
            .mask_scan(&scan_ulid, &MaskRequestOptions::new(mode))
            .expect("mask_scan tabular");
        assert_eq!(report.unsupported_sources, 1);
        assert_eq!(report.masked_objects, 0);
        assert!(matches!(
            report.objects[0].disposition,
            MaskObjectDisposition::UnsupportedSource { .. }
        ));
    }
}

#[test]
fn mask_service_zero_download_preflight_for_pdf_and_stage_limit() {
    let tmp = TempDir::new().expect("tempdir");
    let backend = Arc::new(MockConnectorBackend::new(ConnectorCapabilities {
        cap_flags: ADS_CONNECTOR_CAP_BYTE_READ | ADS_CONNECTOR_CAP_WRITE_BACK,
        max_concurrent_opens: 4,
        uri_schemes: vec![String::from("s3")],
    }));
    // Object 1: .json file (unsupported by MaskDispatcher -> 0 downloaded bytes)
    backend.insert_object(MockRemoteObject {
        uri: String::from("s3://bucket/docs/contract.json"),
        opaque_key: String::from("docs/contract.json"),
        bytes: br#"{"token":"TOK_SECRET_12345"}"#.to_vec(),
        etag: Some(String::from("\"etag-json\"")),
        mtime_ns: Some(1_000),
        content_type: Some(String::from("application/json")),
    });
    // Object 2: .txt file larger than custom max_remote_stage_bytes -> 0 downloaded bytes
    let big_txt = format!("header {} {}", "A".repeat(128), "TOK_SECRET_12345");
    backend.insert_object(MockRemoteObject {
        uri: String::from("s3://bucket/logs/large.txt"),
        opaque_key: String::from("logs/large.txt"),
        bytes: big_txt.into_bytes(),
        etag: Some(String::from("\"etag-txt\"")),
        mtime_ns: Some(1_000),
        content_type: Some(String::from("text/plain")),
    });

    let open_count = Arc::new(AtomicUsize::new(0));
    let mut factories: BTreeMap<String, Arc<dyn ads_app::ConnectorFactory>> = BTreeMap::new();
    factories.insert(
        String::from("s3-mock"),
        Arc::new(MockConnectorFactory {
            backend: Arc::clone(&backend),
            meta: ConnectorManifestMetadata {
                category: ConnectorCategory::FileObject,
                uri_schemes: vec![String::from("s3")],
                supports_write_back: true,
                supports_cursor_resume: false,
                supports_random_access: false,
                supports_test_connection: true,
            },
            open_count: Arc::clone(&open_count),
        }),
    );

    let ws = open_workspace_with_token_sig_and_factories(&tmp.path().join("ws"), factories);
    register_connection(&ws, "s3-conn", "s3-mock");
    let adapter = Arc::new(PluginConnectorAdapter::new(
        "s3-mock:s3-conn",
        Arc::clone(&backend) as Arc<dyn ConnectorRuntimeBackend>,
    ));
    let scan_ulid = run_connector_scan(&ws, "s3-mock", "s3-conn", adapter);
    backend.reset_counters();

    assert_eq!(DEFAULT_MAX_REMOTE_STAGE_BYTES, 512 * 1024 * 1024);

    let mut opts = MaskRequestOptions::new(MaskMode::DryRun);
    opts.max_remote_stage_bytes = Some(64);
    let report = ws
        .mask_service()
        .mask_scan(&scan_ulid, &opts)
        .expect("mask_scan preflight");

    assert_eq!(
        backend.downloaded_bytes.load(Ordering::SeqCst),
        0,
        "preflight must reject both .pdf and oversized .txt at 0 downloaded bytes"
    );
    assert_eq!(
        backend.open_object_calls.load(Ordering::SeqCst),
        0,
        "preflight must not even call open_object"
    );

    let json_res = report
        .objects
        .iter()
        .find(|o| o.source_uri.contains("contract.json"))
        .expect("json result");
    assert_eq!(
        json_res.disposition,
        MaskObjectDisposition::Processed(MaskOutcome::UnsupportedLocator)
    );

    // Also verify a .pdf object recorded in ScanStore (even with a flat FileByteRange locator)
    // is rejected by MaskDispatcher::can_handle at 0 downloaded bytes.
    let pdf_scan_ulid = String::from("01TESTREMOTEPDFPREFLIGHT00");
    let pdf_store_cfg = ads_store::ScanStoreConfig {
        scan_ulid: Some(pdf_scan_ulid.clone()),
        started_at_ns: 1,
        key_id: ws.active_key_id_opt().expect("active key"),
        plan_fingerprint: ws.plan_fingerprint(),
        read_plan: ReadPlan::Full,
        scan_profile: ws.active_profile().id,
        include_raw_values: false,
        distinct_spill_threshold_bytes: 1_048_576,
        detector_manifest: Vec::new(),
        untrusted_packs_allowed: false,
        untrusted_pack_ids: Vec::new(),
        targets: vec![String::from("s3-mock://s3-conn")],
        job_id: None,
        trigger: ScanTrigger::Manual,
        active_analyzers: Vec::new(),
        active_engines: Vec::new(),
        display_name: None,
        retry_of_scan_ulid: None,
    };
    let pdf_store = ScanStore::create(
        ws.paths().data_dir(),
        pdf_store_cfg,
        Arc::clone(ws.governor()),
    )
    .expect("create pdf store");
    let mut pdf_writer = pdf_store.open_worker_writer(0).expect("open writer");
    let mut pdf_summary = ads_sink::ObjectScanSummary::new(
        1,
        "s3://bucket/docs/contract.pdf",
        ads_sink::ObjectStatus::Affected,
    );
    pdf_summary.total_bytes = 24;
    pdf_summary.occurrence_count = 1;
    pdf_summary.distinct_value_count = 1;
    let pdf_finding = ads_sink::FindingRecord {
        object_id: 1,
        detector_id: ads_types::DetectorId(0),
        detector_key: String::from("sig.token"),
        severity: Severity::High,
        confidence_bp: 10_000,
        value_hmac: ads_types::Hmac256([0x11; 32]),
        masked_preview: ads_types::MaskedPreview::from("TOK_************"),
        raw_value: None,
        locator: ads_types::Locator::file_byte_range("s3://bucket/docs/contract.pdf", 0, 16),
        flags: ads_types::FindingFlags::EMPTY,
        normalizer: ads_types::Normalizer::Raw,
        normalizer_version: ads_types::NORMALIZER_VERSION_V1,
        sanitized_context: None,
    };
    pdf_writer
        .emit_batch(ads_sink::FindingBatch::new(
            vec![pdf_finding],
            vec![pdf_summary],
            Vec::new(),
        ))
        .expect("emit pdf batch");
    pdf_writer.flush().expect("flush");
    pdf_store
        .record_state_transition(ads_sink::ScanLifecycleState::Completed)
        .expect("complete");
    pdf_store.finalize().expect("finalize");
    drop(pdf_store);
    ws.store()
        .save_scan_spec(
            &pdf_scan_ulid,
            &ScanSpec {
                schema_version: SCAN_SPEC_SCHEMA_VERSION,
                source: ScanSpecSource::Connector {
                    plugin_id: String::from("s3-mock"),
                    connection_id: String::from("s3-conn"),
                    config_redacted: json!({}),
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
                distinct_spill_threshold_bytes: 1_048_576,
                job_id: None,
                trigger: ScanTrigger::Manual,
                disabled_packs: Vec::new(),
                ocr_enabled: None,
                load_profile: None,
            },
        )
        .expect("save pdf scan_spec");

    let pdf_report = ws
        .mask_service()
        .mask_scan(&pdf_scan_ulid, &MaskRequestOptions::new(MaskMode::DryRun))
        .expect("mask_scan pdf");
    assert_eq!(backend.downloaded_bytes.load(Ordering::SeqCst), 0);
    assert_eq!(backend.open_object_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        pdf_report.objects[0].disposition,
        MaskObjectDisposition::Processed(MaskOutcome::UnsupportedLocator)
    );

    let txt_res = report
        .objects
        .iter()
        .find(|o| o.source_uri.contains("large.txt"))
        .expect("txt result");
    assert!(matches!(
        txt_res.disposition,
        MaskObjectDisposition::Processed(MaskOutcome::IoError(_))
    ));
}

#[test]
fn mask_service_remote_dry_run_out_and_in_place_success_with_wal_and_cleanup() {
    let tmp = TempDir::new().expect("tempdir");
    let uri = "s3://corp-bucket/dir/report.csv?versionId=42#top";
    let csv_bytes = b"id,secret\n1,TOK_SECRET_12345\n".to_vec();
    let backend = Arc::new(MockConnectorBackend::new(ConnectorCapabilities {
        cap_flags: ADS_CONNECTOR_CAP_BYTE_READ | ADS_CONNECTOR_CAP_WRITE_BACK,
        max_concurrent_opens: 4,
        uri_schemes: vec![String::from("s3")],
    }));
    backend.insert_object(MockRemoteObject {
        uri: uri.to_owned(),
        opaque_key: String::from("dir/report.csv"),
        bytes: csv_bytes.clone(),
        etag: Some(String::from("\"etag-v1\"")),
        mtime_ns: Some(1_000_000),
        content_type: Some(String::from("text/csv")),
    });

    let open_count = Arc::new(AtomicUsize::new(0));
    let mut factories: BTreeMap<String, Arc<dyn ads_app::ConnectorFactory>> = BTreeMap::new();
    factories.insert(
        String::from("s3-mock"),
        Arc::new(MockConnectorFactory {
            backend: Arc::clone(&backend),
            meta: ConnectorManifestMetadata {
                category: ConnectorCategory::FileObject,
                uri_schemes: vec![String::from("s3")],
                supports_write_back: true,
                supports_cursor_resume: false,
                supports_random_access: false,
                supports_test_connection: true,
            },
            open_count: Arc::clone(&open_count),
        }),
    );

    let ws = open_workspace_with_token_sig_and_factories(&tmp.path().join("ws"), factories);
    register_connection(&ws, "s3-conn", "s3-mock");
    let adapter = Arc::new(PluginConnectorAdapter::new(
        "s3-mock:s3-conn",
        Arc::clone(&backend) as Arc<dyn ConnectorRuntimeBackend>,
    ));
    let scan_ulid = run_connector_scan(&ws, "s3-mock", "s3-conn", adapter);

    // 1. DryRun: 0 writes, 0 WAL events.
    let dry_report = ws
        .mask_service()
        .mask_scan(&scan_ulid, &MaskRequestOptions::new(MaskMode::DryRun))
        .expect("dry run");
    assert_eq!(dry_report.masked_objects, 1);
    assert_eq!(dry_report.total_replaced, 1);
    assert_eq!(dry_report.remediation_events_recorded, 0);
    assert!(backend.written_requests.lock().unwrap().is_empty());

    // 2. Out: deterministic traversal-safe path without ?query/#frag.
    let out_dir = tmp.path().join("masked_out");
    let out_report = ws
        .mask_service()
        .mask_scan(
            &scan_ulid,
            &MaskRequestOptions::new(MaskMode::Out {
                path: out_dir.clone(),
                force: false,
            }),
        )
        .expect("out mode");
    assert_eq!(out_report.masked_objects, 1);
    assert_eq!(out_report.remediation_events_recorded, 0);
    let expected_out = out_dir
        .join("s3_corp-bucket")
        .join("dir")
        .join("report.csv");
    assert_eq!(
        out_report.objects[0].output_path.as_deref(),
        Some(expected_out.as_path())
    );
    let out_text = std::fs::read_to_string(&expected_out).expect("read out file");
    assert!(out_text.contains("TOK_************"));
    assert!(!out_text.contains("TOK_SECRET_12345"));

    // 3. InPlace with backup_ext: remote write-back + remote new_fingerprint in WAL + BackupContainsRawPii + stage cleaned.
    let in_place_report = ws
        .mask_service()
        .mask_scan(
            &scan_ulid,
            &MaskRequestOptions::new(MaskMode::InPlace {
                backup_ext: Some(String::from(".bak")),
                fallback_out: None,
            }),
        )
        .expect("in_place mode");
    assert_eq!(in_place_report.masked_objects, 1);
    assert_eq!(in_place_report.remediation_events_recorded, 1);
    assert!(in_place_report.objects[0].remediation_recorded);
    assert!(in_place_report.objects[0].output_path.is_none());

    match &in_place_report.objects[0].disposition {
        MaskObjectDisposition::Processed(MaskOutcome::Masked {
            new_fingerprint,
            warnings,
            ..
        }) => {
            assert_eq!(
                new_fingerprint.etag_or_inode.as_deref(),
                Some("\"etag-v2\"")
            );
            assert_eq!(new_fingerprint.mtime_ns, Some(2_000_000_000));
            assert!(warnings.iter().any(|w| matches!(
                w,
                MaskWarning::BackupContainsRawPii { backup_path }
                    if backup_path.to_string_lossy().ends_with(".bak")
            )));
        }
        other => panic!("expected Masked outcome, got {other:?}"),
    }

    // Verify WAL contains RemediationEvent with remote new_fingerprint.
    let scan_dir = ws.paths().scan_dir(&scan_ulid).unwrap();
    let wal_replay = replay_wal_readonly(&scan_dir.join("ledger").join("wal.seg")).unwrap();
    let rem_fps: Vec<_> = wal_replay
        .records
        .iter()
        .filter_map(|r| match r {
            WalRecord::RemediationEvent {
                new_fingerprint, ..
            } => Some(new_fingerprint),
            _ => None,
        })
        .collect();
    assert_eq!(rem_fps.len(), 1);
    assert_eq!(rem_fps[0].etag_or_inode.as_deref(), Some("\"etag-v2\""));

    // Verify mask-stage directory has no leftover run-* directories.
    let stage_dir = ws.paths().mask_stage_dir();
    if stage_dir.exists() {
        let leftover: Vec<_> = std::fs::read_dir(&stage_dir)
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert!(
            leftover.is_empty(),
            "RemoteStageGuard must clean up run-* dirs, found {leftover:?}"
        );
    }
}

#[test]
fn mask_service_remote_in_place_errors_and_fallback_out() {
    let tmp = TempDir::new().expect("tempdir");
    let uri = "s3://corp-bucket/data/secret.txt?version=7#top";
    let txt_bytes = b"token: TOK_SECRET_12345\n".to_vec();
    let backend = Arc::new(MockConnectorBackend::new(ConnectorCapabilities {
        cap_flags: ADS_CONNECTOR_CAP_BYTE_READ | ADS_CONNECTOR_CAP_WRITE_BACK,
        max_concurrent_opens: 4,
        uri_schemes: vec![String::from("s3")],
    }));
    backend.insert_object(MockRemoteObject {
        uri: uri.to_owned(),
        opaque_key: String::from("data/secret.txt"),
        bytes: txt_bytes,
        etag: Some(String::from("\"etag-1\"")),
        mtime_ns: Some(1_000),
        content_type: Some(String::from("text/plain")),
    });

    let open_count = Arc::new(AtomicUsize::new(0));
    let mut factories: BTreeMap<String, Arc<dyn ads_app::ConnectorFactory>> = BTreeMap::new();
    factories.insert(
        String::from("s3-mock"),
        Arc::new(MockConnectorFactory {
            backend: Arc::clone(&backend),
            meta: ConnectorManifestMetadata {
                category: ConnectorCategory::FileObject,
                uri_schemes: vec![String::from("s3")],
                supports_write_back: true,
                supports_cursor_resume: false,
                supports_random_access: false,
                supports_test_connection: true,
            },
            open_count: Arc::clone(&open_count),
        }),
    );

    let ws = open_workspace_with_token_sig_and_factories(&tmp.path().join("ws"), factories);
    register_connection(&ws, "s3-conn", "s3-mock");
    let adapter = Arc::new(PluginConnectorAdapter::new(
        "s3-mock:s3-conn",
        Arc::clone(&backend) as Arc<dyn ConnectorRuntimeBackend>,
    ));
    let scan_ulid = run_connector_scan(&ws, "s3-mock", "s3-conn", adapter);

    // PreconditionFailed -> AbortedSourceModified
    *backend.write_behavior.lock().unwrap() = MockWriteBehavior::PreconditionFailed;
    let r = ws
        .mask_service()
        .mask_object_in_scan(
            &scan_ulid,
            1,
            &MaskRequestOptions::new(MaskMode::InPlace {
                backup_ext: None,
                fallback_out: None,
            }),
        )
        .unwrap();
    assert_eq!(
        r.disposition,
        MaskObjectDisposition::Processed(MaskOutcome::AbortedSourceModified)
    );
    assert!(!r.remediation_recorded);

    // Locked -> AbortedFileLocked
    *backend.write_behavior.lock().unwrap() = MockWriteBehavior::Locked;
    let r = ws
        .mask_service()
        .mask_object_in_scan(
            &scan_ulid,
            1,
            &MaskRequestOptions::new(MaskMode::InPlace {
                backup_ext: None,
                fallback_out: None,
            }),
        )
        .unwrap();
    assert_eq!(
        r.disposition,
        MaskObjectDisposition::Processed(MaskOutcome::AbortedFileLocked)
    );

    // AlreadyExists -> AbortedBackupExists (also verify query/fragment stripped in backup_path)
    *backend.write_behavior.lock().unwrap() = MockWriteBehavior::AlreadyExists;
    let r = ws
        .mask_service()
        .mask_object_in_scan(
            &scan_ulid,
            1,
            &MaskRequestOptions::new(MaskMode::InPlace {
                backup_ext: Some(String::from(".bak")),
                fallback_out: None,
            }),
        )
        .unwrap();
    assert_eq!(
        r.disposition,
        MaskObjectDisposition::Processed(MaskOutcome::AbortedBackupExists {
            backup_path: std::path::PathBuf::from("s3://corp-bucket/data/secret.txt.bak"),
        })
    );

    // Invalid backup_ext -> AbortedInvalidOptions at 0 downloaded bytes
    backend.reset_counters();
    for bad_ext in ["", "../escape", "a/b", "a:b", "a\0b"] {
        let r = ws
            .mask_service()
            .mask_object_in_scan(
                &scan_ulid,
                1,
                &MaskRequestOptions::new(MaskMode::InPlace {
                    backup_ext: Some(bad_ext.to_owned()),
                    fallback_out: None,
                }),
            )
            .unwrap();
        assert!(
            matches!(
                r.disposition,
                MaskObjectDisposition::Processed(MaskOutcome::AbortedInvalidOptions(_))
            ),
            "expected AbortedInvalidOptions for backup_ext={bad_ext:?}, got {:?}",
            r.disposition
        );
    }
    assert_eq!(backend.downloaded_bytes.load(Ordering::SeqCst), 0);
    assert_eq!(backend.open_object_calls.load(Ordering::SeqCst), 0);

    // PermissionDenied without fallback_out -> AbortedReadOnly
    *backend.write_behavior.lock().unwrap() = MockWriteBehavior::PermissionDenied;
    let r = ws
        .mask_service()
        .mask_object_in_scan(
            &scan_ulid,
            1,
            &MaskRequestOptions::new(MaskMode::InPlace {
                backup_ext: None,
                fallback_out: None,
            }),
        )
        .unwrap();
    assert_eq!(
        r.disposition,
        MaskObjectDisposition::Processed(MaskOutcome::AbortedReadOnly)
    );

    // PermissionDenied with fallback_out -> Masked + remediation_recorded=false + FallbackWrittenLocally
    let fallback_dir = tmp.path().join("fallback_s3");
    let r = ws
        .mask_service()
        .mask_object_in_scan(
            &scan_ulid,
            1,
            &MaskRequestOptions::new(MaskMode::InPlace {
                backup_ext: None,
                fallback_out: Some(fallback_dir.clone()),
            }),
        )
        .unwrap();
    assert!(!r.remediation_recorded);
    let expected_dest = fallback_dir
        .join("s3_corp-bucket")
        .join("data")
        .join("secret.txt");
    assert_eq!(r.output_path.as_deref(), Some(expected_dest.as_path()));
    match r.disposition {
        MaskObjectDisposition::Processed(MaskOutcome::Masked { warnings, .. }) => {
            assert!(warnings.contains(&MaskWarning::FallbackWrittenLocally {
                output_path: expected_dest.clone(),
            }));
        }
        other => panic!("expected Masked with FallbackWrittenLocally, got {other:?}"),
    }
    let fallback_content = std::fs::read_to_string(&expected_dest).expect("read fallback file");
    assert!(fallback_content.contains("TOK_************"));
    assert!(!fallback_content.contains("TOK_SECRET_12345"));

    // Repeating PermissionDenied with same --fallback-out must not clobber existing file.
    let r_clobber = ws
        .mask_service()
        .mask_object_in_scan(
            &scan_ulid,
            1,
            &MaskRequestOptions::new(MaskMode::InPlace {
                backup_ext: None,
                fallback_out: Some(fallback_dir),
            }),
        )
        .unwrap();
    assert_eq!(
        r_clobber.disposition,
        MaskObjectDisposition::Processed(MaskOutcome::AbortedOutputExists {
            output_path: expected_dest,
        })
    );
}

#[test]
fn mask_service_http_without_write_back_zero_download_or_fallback_out() {
    let tmp = TempDir::new().expect("tempdir");
    let uri = "https://files.example.com/public/leaked.txt?sig=secret";
    let backend = Arc::new(MockConnectorBackend::new(ConnectorCapabilities {
        cap_flags: ADS_CONNECTOR_CAP_BYTE_READ,
        max_concurrent_opens: 4,
        uri_schemes: vec![String::from("https")],
    }));
    backend.insert_object(MockRemoteObject {
        uri: uri.to_owned(),
        opaque_key: String::from("public/leaked.txt"),
        bytes: b"key=TOK_SECRET_12345\n".to_vec(),
        etag: Some(String::from("\"http-1\"")),
        mtime_ns: Some(1_000),
        content_type: Some(String::from("text/plain")),
    });

    let open_count = Arc::new(AtomicUsize::new(0));
    let mut factories: BTreeMap<String, Arc<dyn ads_app::ConnectorFactory>> = BTreeMap::new();
    factories.insert(
        String::from("http-mock"),
        Arc::new(MockConnectorFactory {
            backend: Arc::clone(&backend),
            meta: ConnectorManifestMetadata {
                category: ConnectorCategory::FileObject,
                uri_schemes: vec![String::from("https")],
                supports_write_back: false,
                supports_cursor_resume: false,
                supports_random_access: false,
                supports_test_connection: true,
            },
            open_count: Arc::clone(&open_count),
        }),
    );

    let ws = open_workspace_with_token_sig_and_factories(&tmp.path().join("ws"), factories);
    register_connection(&ws, "http-conn", "http-mock");
    let adapter = Arc::new(PluginConnectorAdapter::new(
        "http-mock:http-conn",
        Arc::clone(&backend) as Arc<dyn ConnectorRuntimeBackend>,
    ));
    let scan_ulid = run_connector_scan(&ws, "http-mock", "http-conn", adapter);
    backend.reset_counters();

    // Without fallback_out -> UnsupportedSource at 0 downloaded bytes.
    let report = ws
        .mask_service()
        .mask_scan(
            &scan_ulid,
            &MaskRequestOptions::new(MaskMode::InPlace {
                backup_ext: None,
                fallback_out: None,
            }),
        )
        .expect("http in_place without fallback");
    assert_eq!(report.unsupported_sources, 1);
    assert_eq!(backend.downloaded_bytes.load(Ordering::SeqCst), 0);
    assert_eq!(backend.open_object_calls.load(Ordering::SeqCst), 0);

    // With fallback_out -> local masked file + FallbackWrittenLocally + remediation_recorded=false.
    let fallback_dir = tmp.path().join("fallback_http");
    let report = ws
        .mask_service()
        .mask_scan(
            &scan_ulid,
            &MaskRequestOptions::new(MaskMode::InPlace {
                backup_ext: None,
                fallback_out: Some(fallback_dir.clone()),
            }),
        )
        .expect("http in_place with fallback");
    assert_eq!(report.masked_objects, 1);
    assert_eq!(report.remediation_events_recorded, 0);
    let expected_dest = fallback_dir
        .join("https_files.example.com")
        .join("public")
        .join("leaked.txt");
    assert_eq!(
        report.objects[0].output_path.as_deref(),
        Some(expected_dest.as_path())
    );
    match &report.objects[0].disposition {
        MaskObjectDisposition::Processed(MaskOutcome::Masked { warnings, .. }) => {
            assert!(warnings.contains(&MaskWarning::FallbackWrittenLocally {
                output_path: expected_dest.clone(),
            }));
        }
        other => panic!("expected Masked with FallbackWrittenLocally, got {other:?}"),
    }
    let text = std::fs::read_to_string(&expected_dest).expect("read http fallback");
    assert!(text.contains("TOK_************"));
}

#[test]
fn mask_service_remote_out_map_detects_case_insensitive_and_query_collisions() {
    let tmp = TempDir::new().expect("tempdir");
    let backend = Arc::new(MockConnectorBackend::new(ConnectorCapabilities {
        cap_flags: ADS_CONNECTOR_CAP_BYTE_READ,
        max_concurrent_opens: 4,
        uri_schemes: vec![String::from("s3")],
    }));
    backend.insert_object(MockRemoteObject {
        uri: String::from("s3://bucket/Reports/Data.txt?v=1"),
        opaque_key: String::from("k1"),
        bytes: b"TOK_SECRET_12345\n".to_vec(),
        etag: None,
        mtime_ns: None,
        content_type: None,
    });
    backend.insert_object(MockRemoteObject {
        uri: String::from("s3://bucket/reports/data.txt?v=2"),
        opaque_key: String::from("k2"),
        bytes: b"TOK_SECRET_12345\n".to_vec(),
        etag: None,
        mtime_ns: None,
        content_type: None,
    });

    let mut factories: BTreeMap<String, Arc<dyn ads_app::ConnectorFactory>> = BTreeMap::new();
    factories.insert(
        String::from("s3-mock"),
        Arc::new(MockConnectorFactory {
            backend: Arc::clone(&backend),
            meta: ConnectorManifestMetadata {
                category: ConnectorCategory::FileObject,
                uri_schemes: vec![String::from("s3")],
                supports_write_back: false,
                supports_cursor_resume: false,
                supports_random_access: false,
                supports_test_connection: true,
            },
            open_count: Arc::new(AtomicUsize::new(0)),
        }),
    );

    let ws = open_workspace_with_token_sig_and_factories(&tmp.path().join("ws"), factories);
    register_connection(&ws, "s3-conn", "s3-mock");
    let adapter = Arc::new(PluginConnectorAdapter::new(
        "s3-mock:s3-conn",
        Arc::clone(&backend) as Arc<dyn ConnectorRuntimeBackend>,
    ));
    let scan_ulid = run_connector_scan(&ws, "s3-mock", "s3-conn", adapter);
    backend.reset_counters();

    let err = ws
        .mask_service()
        .mask_scan(
            &scan_ulid,
            &MaskRequestOptions::new(MaskMode::Out {
                path: tmp.path().join("out_collide"),
                force: false,
            }),
        )
        .expect_err("case-insensitive remote collision must fail before download");
    assert!(
        matches!(err, AppError::MaskOutputCollision { .. }),
        "expected MaskOutputCollision, got {err:?}"
    );
    assert_eq!(backend.downloaded_bytes.load(Ordering::SeqCst), 0);
}

#[test]
fn mask_service_skips_remote_path_planning_for_stdin_tabular_and_unsupported_files() {
    let tmp = TempDir::new().expect("tempdir");

    // 1. Tabular connector with authority-only URI (no path) + FileObject with colliding .json files.
    let tab_backend = Arc::new(MockConnectorBackend::new(ConnectorCapabilities {
        cap_flags: ADS_CONNECTOR_CAP_RECORD_STREAM,
        max_concurrent_opens: 2,
        uri_schemes: vec![String::from("postgres")],
    }));
    tab_backend.insert_tabular_table(
        "postgres://db.internal",
        "public.users",
        vec![vec![OwnedRecordField {
            name: String::from("api_key"),
            value: String::from("TOK_SECRET_12345"),
            locator_segments: vec![LocatorSegment::DbRecord {
                schema: Some(String::from("public")),
                table: String::from("users"),
                row_locator: String::from("id=1"),
                column: String::from("api_key"),
                byte_range: None,
            }],
            offset_map: None,
        }]],
        b"TOK_SECRET_12345".to_vec(),
    );

    let s3_backend = Arc::new(MockConnectorBackend::new(ConnectorCapabilities {
        cap_flags: ADS_CONNECTOR_CAP_BYTE_READ,
        max_concurrent_opens: 4,
        uri_schemes: vec![String::from("s3")],
    }));
    s3_backend.insert_object(MockRemoteObject {
        uri: String::from("s3://bucket/docs/A.json"),
        opaque_key: String::from("k1"),
        bytes: br#"{"token":"TOK_SECRET_12345"}"#.to_vec(),
        etag: None,
        mtime_ns: None,
        content_type: Some(String::from("application/json")),
    });
    s3_backend.insert_object(MockRemoteObject {
        uri: String::from("s3://bucket/docs/a.json"),
        opaque_key: String::from("k2"),
        bytes: br#"{"token":"TOK_SECRET_12345"}"#.to_vec(),
        etag: None,
        mtime_ns: None,
        content_type: Some(String::from("application/json")),
    });

    let tab_open_count = Arc::new(AtomicUsize::new(0));
    let s3_open_count = Arc::new(AtomicUsize::new(0));
    let mut factories: BTreeMap<String, Arc<dyn ads_app::ConnectorFactory>> = BTreeMap::new();
    factories.insert(
        String::from("pg-mock"),
        Arc::new(MockConnectorFactory {
            backend: Arc::clone(&tab_backend),
            meta: ConnectorManifestMetadata {
                category: ConnectorCategory::Tabular,
                uri_schemes: vec![String::from("postgres")],
                supports_write_back: false,
                supports_cursor_resume: false,
                supports_random_access: false,
                supports_test_connection: true,
            },
            open_count: Arc::clone(&tab_open_count),
        }),
    );
    factories.insert(
        String::from("s3-mock"),
        Arc::new(MockConnectorFactory {
            backend: Arc::clone(&s3_backend),
            meta: ConnectorManifestMetadata {
                category: ConnectorCategory::FileObject,
                uri_schemes: vec![String::from("s3")],
                supports_write_back: false,
                supports_cursor_resume: false,
                supports_random_access: false,
                supports_test_connection: true,
            },
            open_count: Arc::clone(&s3_open_count),
        }),
    );

    let ws = open_workspace_with_token_sig_and_factories(&tmp.path().join("ws"), factories);
    register_connection(&ws, "pg-conn", "pg-mock");
    register_connection(&ws, "s3-conn", "s3-mock");

    // 1a. Stdin scan -> Out and InPlace { fallback_out: Some(..) } return UnsupportedSource, not MaskPathTraversal.
    let stdin_outcome = start_scan(
        &ws,
        ScanSource::Reader(Box::new(std::io::Cursor::new(
            b"TOK_SECRET_12345\n".to_vec(),
        ))),
        StartScanOptions {
            output: ScanOutputTarget::Store,
            ..StartScanOptions::default()
        },
    )
    .expect("start stdin scan")
    .wait()
    .expect("wait stdin scan");
    let stdin_scan = stdin_outcome.scan_ulid.expect("stdin scan_ulid");

    for mode in [
        MaskMode::Out {
            path: tmp.path().join("out_stdin"),
            force: false,
        },
        MaskMode::InPlace {
            backup_ext: None,
            fallback_out: Some(tmp.path().join("fb_stdin")),
        },
    ] {
        let rep = ws
            .mask_service()
            .mask_scan(&stdin_scan, &MaskRequestOptions::new(mode.clone()))
            .expect("stdin mask_scan must not fail with MaskPathTraversal");
        assert_eq!(rep.unsupported_sources, 1);
        let single = ws
            .mask_service()
            .mask_object_in_scan(&stdin_scan, 1, &MaskRequestOptions::new(mode))
            .expect("stdin mask_object_in_scan must not fail with MaskPathTraversal");
        assert!(matches!(
            single.disposition,
            MaskObjectDisposition::UnsupportedSource { .. }
        ));
    }

    // 1b. Tabular scan with authority-only URI -> UnsupportedSource, 0 connector opens.
    let tab_adapter = Arc::new(PluginConnectorAdapter::new(
        "pg-mock:pg-conn",
        Arc::clone(&tab_backend) as Arc<dyn ConnectorRuntimeBackend>,
    ));
    let tab_scan = run_connector_scan(&ws, "pg-mock", "pg-conn", tab_adapter);
    let tab_rep = ws
        .mask_service()
        .mask_scan(
            &tab_scan,
            &MaskRequestOptions::new(MaskMode::Out {
                path: tmp.path().join("out_tab"),
                force: false,
            }),
        )
        .expect("tabular Out must return UnsupportedSource, not MaskPathTraversal");
    assert_eq!(tab_rep.unsupported_sources, 1);
    assert_eq!(tab_open_count.load(Ordering::SeqCst), 0);

    // 1c. Two case-colliding .json objects rejected by can_handle -> UnsupportedLocator (not MaskOutputCollision).
    let s3_adapter = Arc::new(PluginConnectorAdapter::new(
        "s3-mock:s3-conn",
        Arc::clone(&s3_backend) as Arc<dyn ConnectorRuntimeBackend>,
    ));
    let s3_scan = run_connector_scan(&ws, "s3-mock", "s3-conn", s3_adapter);
    s3_backend.reset_counters();
    let json_rep = ws
        .mask_service()
        .mask_scan(
            &s3_scan,
            &MaskRequestOptions::new(MaskMode::Out {
                path: tmp.path().join("out_json"),
                force: false,
            }),
        )
        .expect("unsupported colliding .json files must not trigger MaskOutputCollision");
    assert_eq!(json_rep.aborted_objects, 2);
    assert_eq!(s3_backend.downloaded_bytes.load(Ordering::SeqCst), 0);

    // 1d. Filtered-out NoMatches on FileObject does not open connector.
    s3_open_count.store(0, Ordering::SeqCst);
    let mut filter_opts = MaskRequestOptions::new(MaskMode::DryRun);
    filter_opts.detector_keys = vec![String::from("nonexistent.detector")];
    let nomatch_rep = ws
        .mask_service()
        .mask_scan(&s3_scan, &filter_opts)
        .expect("filtered mask_scan");
    assert_eq!(nomatch_rep.no_match_objects, 2);
    assert_eq!(
        s3_open_count.load(Ordering::SeqCst),
        0,
        "NoMatches must not open connector"
    );
}

#[test]
fn mask_service_enforces_streaming_download_cap_when_size_is_underreported() {
    struct UnknownLenBackend {
        inner: MockConnectorBackend,
    }
    impl ConnectorRuntimeBackend for UnknownLenBackend {
        fn capabilities(&self) -> &ConnectorCapabilities {
            self.inner.capabilities()
        }
        fn test_connection(
            &self,
            cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
        ) -> Result<String, ConnectorOpError> {
            self.inner.test_connection(cancel)
        }
        fn discover(
            &self,
            ctx: &ConnectorDiscoverContext,
            cancel: &dyn Fn() -> bool,
            emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), ConnectorOpError> {
            self.inner.discover(ctx, cancel, emit)
        }
        fn open_object(
            &self,
            opaque_key: &str,
            _opts: &ConnectorOpenOptions,
        ) -> Result<Box<dyn ConnectorRuntimeHandle>, ConnectorOpError> {
            let obj = self
                .inner
                .objects
                .lock()
                .unwrap()
                .get(opaque_key)
                .cloned()
                .ok_or_else(|| ConnectorOpError::NotFound(opaque_key.to_owned()))?;
            Ok(Box::new(MockByteHandle {
                data: obj.bytes,
                pos: 0,
                meta: ConnectorObjectMeta {
                    total_len: None,
                    mtime_ns: obj.mtime_ns,
                    supports_random_access: false,
                    etag_or_inode: obj.etag,
                    content_type: obj.content_type,
                },
                downloaded_bytes: Arc::clone(&self.inner.downloaded_bytes),
            }))
        }
        fn fetch_locator_slice(
            &self,
            uri: &str,
            segments_json: &[u8],
        ) -> Result<Option<Vec<u8>>, ConnectorOpError> {
            self.inner.fetch_locator_slice(uri, segments_json)
        }
        fn write_object(
            &self,
            req: &ConnectorWriteRequest,
            reader: &mut (dyn Read + Send),
            cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
        ) -> Result<ConnectorWriteResult, ConnectorOpError> {
            self.inner.write_object(req, reader, cancel)
        }
        fn resolve_uri_to_key(&self, uri: &str) -> Result<String, ConnectorOpError> {
            self.inner.resolve_uri_to_key(uri)
        }
    }

    struct UnknownLenFactory {
        backend: Arc<UnknownLenBackend>,
    }
    impl ads_app::ConnectorFactory for UnknownLenFactory {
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
        fn metadata(&self) -> Option<ConnectorManifestMetadata> {
            Some(ConnectorManifestMetadata {
                category: ConnectorCategory::FileObject,
                uri_schemes: vec![String::from("s3")],
                supports_write_back: false,
                supports_cursor_resume: false,
                supports_random_access: false,
                supports_test_connection: true,
            })
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let inner = MockConnectorBackend::new(ConnectorCapabilities {
        cap_flags: ADS_CONNECTOR_CAP_BYTE_READ,
        max_concurrent_opens: 2,
        uri_schemes: vec![String::from("s3")],
    });
    // Actual payload is 1024 bytes, but we record summary.total_bytes = 16 and total_len = None.
    let payload = format!("{} TOK_SECRET_12345", "X".repeat(1000)).into_bytes();
    inner.insert_object(MockRemoteObject {
        uri: String::from("s3://bucket/stream.txt"),
        opaque_key: String::from("stream.txt"),
        bytes: payload,
        etag: None,
        mtime_ns: None,
        content_type: Some(String::from("text/plain")),
    });
    let backend = Arc::new(UnknownLenBackend { inner });
    let mut factories: BTreeMap<String, Arc<dyn ads_app::ConnectorFactory>> = BTreeMap::new();
    factories.insert(
        String::from("s3-mock"),
        Arc::new(UnknownLenFactory {
            backend: Arc::clone(&backend),
        }),
    );

    let ws = open_workspace_with_token_sig_and_factories(&tmp.path().join("ws"), factories);
    register_connection(&ws, "s3-conn", "s3-mock");

    let scan_ulid = String::from("01TESTSTREAMCAP00000000000");
    let store = ScanStore::create(
        ws.paths().data_dir(),
        ads_store::ScanStoreConfig {
            scan_ulid: Some(scan_ulid.clone()),
            started_at_ns: 1,
            key_id: ws.active_key_id_opt().expect("active key"),
            plan_fingerprint: ws.plan_fingerprint(),
            read_plan: ReadPlan::Full,
            scan_profile: ws.active_profile().id,
            include_raw_values: false,
            distinct_spill_threshold_bytes: 1_048_576,
            detector_manifest: Vec::new(),
            untrusted_packs_allowed: false,
            untrusted_pack_ids: Vec::new(),
            targets: vec![String::from("s3-mock://s3-conn")],
            job_id: None,
            trigger: ScanTrigger::Manual,
            active_analyzers: Vec::new(),
            active_engines: Vec::new(),
            display_name: None,
            retry_of_scan_ulid: None,
        },
        Arc::clone(ws.governor()),
    )
    .expect("create store");
    let mut writer = store.open_worker_writer(0).expect("writer");
    let mut summary = ads_sink::ObjectScanSummary::new(
        1,
        "s3://bucket/stream.txt",
        ads_sink::ObjectStatus::Affected,
    );
    summary.total_bytes = 16; // Underreported!
    summary.occurrence_count = 1;
    summary.distinct_value_count = 1;
    let finding = ads_sink::FindingRecord {
        object_id: 1,
        detector_id: ads_types::DetectorId(0),
        detector_key: String::from("sig.token"),
        severity: Severity::High,
        confidence_bp: 10_000,
        value_hmac: ads_types::Hmac256([0x11; 32]),
        masked_preview: ads_types::MaskedPreview::from("TOK_************"),
        raw_value: None,
        locator: ads_types::Locator::file_byte_range("s3://bucket/stream.txt", 1001, 1017),
        flags: ads_types::FindingFlags::EMPTY,
        normalizer: ads_types::Normalizer::Raw,
        normalizer_version: ads_types::NORMALIZER_VERSION_V1,
        sanitized_context: None,
    };
    writer
        .emit_batch(ads_sink::FindingBatch::new(
            vec![finding],
            vec![summary],
            Vec::new(),
        ))
        .expect("emit");
    writer.flush().expect("flush");
    store
        .record_state_transition(ads_sink::ScanLifecycleState::Completed)
        .expect("complete");
    store.finalize().expect("finalize");
    drop(store);
    ws.store()
        .save_scan_spec(
            &scan_ulid,
            &ScanSpec {
                schema_version: SCAN_SPEC_SCHEMA_VERSION,
                source: ScanSpecSource::Connector {
                    plugin_id: String::from("s3-mock"),
                    connection_id: String::from("s3-conn"),
                    config_redacted: json!({}),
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
                distinct_spill_threshold_bytes: 1_048_576,
                job_id: None,
                trigger: ScanTrigger::Manual,
                disabled_packs: Vec::new(),
                ocr_enabled: None,
                load_profile: None,
            },
        )
        .expect("save spec");

    let mut opts = MaskRequestOptions::new(MaskMode::DryRun);
    opts.max_remote_stage_bytes = Some(64);
    let res = ws
        .mask_service()
        .mask_object_in_scan(&scan_ulid, 1, &opts)
        .expect("mask_object_in_scan");
    assert!(matches!(
        res.disposition,
        MaskObjectDisposition::Processed(MaskOutcome::IoError(ref msg))
            if msg.contains("max_remote_stage_bytes")
    ));
    assert_eq!(
        backend.inner.downloaded_bytes.load(Ordering::SeqCst),
        65,
        "Read::take(limit + 1) must cap download at 65 bytes"
    );
}

#[test]
fn export_service_opens_connector_even_when_unrelated_workspace_provider_is_registered() {
    struct UnrelatedProvider;
    impl ads_app::SourceLocatorProvider for UnrelatedProvider {
        fn provider_name(&self) -> &'static str {
            "unrelated-custom"
        }
        fn supports(&self, uri: &str, _locator: &ads_types::Locator) -> bool {
            uri.starts_with("custom://")
        }
        fn read_locator_slice(
            &self,
            _uri: &str,
            _locator: &ads_types::Locator,
            _context_bytes: usize,
        ) -> Result<ads_app::SourceSlice, ads_app::SourceProviderError> {
            Err(ads_app::SourceProviderError::UnsupportedLocator)
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let backend = Arc::new(MockConnectorBackend::new(ConnectorCapabilities {
        cap_flags: ADS_CONNECTOR_CAP_BYTE_READ | ADS_CONNECTOR_CAP_RANDOM_ACCESS,
        max_concurrent_opens: 2,
        uri_schemes: vec![String::from("s3")],
    }));
    backend.insert_object(MockRemoteObject {
        uri: String::from("s3://corp-bucket/notes.txt"),
        opaque_key: String::from("notes.txt"),
        bytes: b"secret=TOK_SECRET_12345\n".to_vec(),
        etag: Some(String::from("\"e1\"")),
        mtime_ns: Some(1_000),
        content_type: Some(String::from("text/plain")),
    });
    let open_count = Arc::new(AtomicUsize::new(0));
    let factory = Arc::new(MockConnectorFactory {
        backend: Arc::clone(&backend),
        meta: ConnectorManifestMetadata {
            category: ConnectorCategory::FileObject,
            uri_schemes: vec![String::from("s3")],
            supports_write_back: false,
            supports_cursor_resume: false,
            supports_random_access: true,
            supports_test_connection: true,
        },
        open_count: Arc::clone(&open_count),
    });

    let ws_dir = tmp.path().join("ws");
    let mut profile = ScanProfileConfig::default();
    profile.user_signatures.push(UserSignatureConfig {
        key: String::from("sig.token"),
        literal: String::from("TOK_SECRET_12345"),
        severity: Severity::High,
        boundary_mode: UserSigBoundarySetting::WholeWord,
        case_insensitive: false,
        mask_default: MaskConfig::keep_first(4, '*'),
        enabled: true,
    });
    let store = ads_app::WorkspaceStore::portable(&ws_dir);
    store.init_dirs().expect("init_dirs");
    store.save_profile(&profile).expect("save_profile");

    let mut opts = WorkspaceOpenOptions::portable(&ws_dir);
    opts.init_dirs = true;
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    opts.source_locator_providers
        .push(Arc::new(UnrelatedProvider));
    opts.connector_factories
        .insert(String::from("s3-mock"), factory);
    let ws = Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace");
    register_connection(&ws, "s3-conn", "s3-mock");

    let adapter = Arc::new(PluginConnectorAdapter::new(
        "s3-mock:s3-conn",
        Arc::clone(&backend) as Arc<dyn ConnectorRuntimeBackend>,
    ));
    let scan_ulid = run_connector_scan(&ws, "s3-mock", "s3-conn", adapter);

    let out_path = tmp.path().join("mixed_export.jsonl");
    ws.export_service()
        .export_scan_to_path(
            &scan_ulid,
            &out_path,
            &ExportScanOptions {
                format: ExportFormat::Jsonl,
                include_raw_values: true,
                reveal_on_export: true,
                ..ExportScanOptions::default()
            },
        )
        .expect("export with unrelated workspace provider");
    assert_eq!(open_count.load(Ordering::SeqCst), 1);
    let text = std::fs::read_to_string(&out_path).expect("read export");
    assert!(
        text.contains("TOK_SECRET_12345"),
        "expected revealed raw value in export: {text}"
    );
}

#[test]
fn scan_source_connector_full_cycle_sanitizes_spec_pauses_and_resumes_with_plugin_mismatch_check() {
    use ads_app::{ResumeScanOptions, ScanLifecycleState, resume_scan};
    use ads_config::CONFIG_SCHEMA_VERSION;
    use std::sync::mpsc;

    struct PausableFactory {
        backend: Arc<MockConnectorBackend>,
        meta: ConnectorManifestMetadata,
        schema: Arc<ads_plugin::ConfigSchema>,
        pause_on_second_discover: Arc<AtomicBool>,
        entered_second_tx: Mutex<Option<mpsc::Sender<()>>>,
        release_second_rx: Mutex<Option<mpsc::Receiver<()>>>,
    }

    struct PausableBackend {
        inner: Arc<MockConnectorBackend>,
        pause_on_second_discover: Arc<AtomicBool>,
        entered_second_tx: Arc<Mutex<Option<mpsc::Sender<()>>>>,
        release_second_rx: Arc<Mutex<Option<mpsc::Receiver<()>>>>,
    }

    impl ConnectorRuntimeBackend for PausableBackend {
        fn capabilities(&self) -> &ConnectorCapabilities {
            self.inner.capabilities()
        }
        fn test_connection(
            &self,
            cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
        ) -> Result<String, ConnectorOpError> {
            self.inner.test_connection(cancel)
        }
        fn discover(
            &self,
            ctx: &ConnectorDiscoverContext,
            cancel: &dyn Fn() -> bool,
            emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), ConnectorOpError> {
            let mut count = 0usize;
            self.inner.discover(ctx, cancel, &mut |ev| {
                count += 1;
                if count == 2 && self.pause_on_second_discover.swap(false, Ordering::SeqCst) {
                    if let Some(tx) = self.entered_second_tx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = self.release_second_rx.lock().unwrap().take() {
                        let _ = rx.recv_timeout(std::time::Duration::from_secs(5));
                    }
                }
                emit(ev)
            })
        }
        fn open_object(
            &self,
            opaque_key: &str,
            opts: &ConnectorOpenOptions,
        ) -> Result<Box<dyn ConnectorRuntimeHandle>, ConnectorOpError> {
            self.inner.open_object(opaque_key, opts)
        }
        fn fetch_locator_slice(
            &self,
            uri: &str,
            segments_json: &[u8],
        ) -> Result<Option<Vec<u8>>, ConnectorOpError> {
            self.inner.fetch_locator_slice(uri, segments_json)
        }
        fn write_object(
            &self,
            req: &ConnectorWriteRequest,
            reader: &mut (dyn Read + Send),
            cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
        ) -> Result<ConnectorWriteResult, ConnectorOpError> {
            self.inner.write_object(req, reader, cancel)
        }
        fn resolve_uri_to_key(&self, uri: &str) -> Result<String, ConnectorOpError> {
            self.inner.resolve_uri_to_key(uri)
        }
    }

    impl ads_app::ConnectorFactory for PausableFactory {
        fn open(
            &self,
            plugin_id: &str,
            connection_id: &str,
            _runtime_config_json: &[u8],
        ) -> Result<Arc<PluginConnectorAdapter>, AppError> {
            let backend = Arc::new(PausableBackend {
                inner: Arc::clone(&self.backend),
                pause_on_second_discover: Arc::clone(&self.pause_on_second_discover),
                entered_second_tx: Arc::new(Mutex::new(
                    self.entered_second_tx.lock().unwrap().take(),
                )),
                release_second_rx: Arc::new(Mutex::new(
                    self.release_second_rx.lock().unwrap().take(),
                )),
            });
            Ok(Arc::new(PluginConnectorAdapter::new(
                format!("{plugin_id}:{connection_id}"),
                backend,
            )))
        }
        fn metadata(&self) -> Option<ConnectorManifestMetadata> {
            Some(self.meta.clone())
        }
        fn config_schema(&self) -> Option<Arc<ads_plugin::ConfigSchema>> {
            Some(Arc::clone(&self.schema))
        }
    }

    use std::sync::atomic::AtomicBool;

    let tmp = TempDir::new().expect("tempdir");
    let backend = Arc::new(MockConnectorBackend::new(ConnectorCapabilities {
        cap_flags: ADS_CONNECTOR_CAP_BYTE_READ | ADS_CONNECTOR_CAP_RANDOM_ACCESS,
        max_concurrent_opens: 2,
        uri_schemes: vec![String::from("s3")],
    }));
    backend.insert_object(MockRemoteObject {
        uri: String::from("s3://corp-bucket/01_first.txt"),
        opaque_key: String::from("01_first.txt"),
        bytes: b"first=TOK_CONN_RESUME_1\n".to_vec(),
        etag: Some(String::from("\"e1\"")),
        mtime_ns: Some(1_000),
        content_type: Some(String::from("text/plain")),
    });
    backend.insert_object(MockRemoteObject {
        uri: String::from("s3://corp-bucket/02_second.txt"),
        opaque_key: String::from("02_second.txt"),
        bytes: b"second=TOK_CONN_RESUME_2\n".to_vec(),
        etag: Some(String::from("\"e2\"")),
        mtime_ns: Some(2_000),
        content_type: Some(String::from("text/plain")),
    });

    let schema = Arc::new(
        ads_plugin::ConfigSchema::from_value(json!({
            "type": "object",
            "properties": {
                "endpoint": { "type": "string" },
                "auth": {
                    "type": "object",
                    "properties": {
                        "secret_key": { "type": "string", "x-ads-widget": "secret" }
                    },
                    "required": ["secret_key"]
                }
            },
            "required": ["endpoint", "auth"]
        }))
        .expect("schema"),
    );

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let factory = Arc::new(PausableFactory {
        backend: Arc::clone(&backend),
        meta: ConnectorManifestMetadata {
            category: ConnectorCategory::FileObject,
            uri_schemes: vec![String::from("s3")],
            supports_write_back: false,
            supports_cursor_resume: false,
            supports_random_access: true,
            supports_test_connection: true,
        },
        schema,
        pause_on_second_discover: Arc::new(AtomicBool::new(true)),
        entered_second_tx: Mutex::new(Some(entered_tx)),
        release_second_rx: Mutex::new(Some(release_rx)),
    });

    let ws_dir = tmp.path().join("ws");
    let mut profile = ScanProfileConfig::default();
    profile.user_signatures.push(UserSignatureConfig {
        key: String::from("sig.conn_tok1"),
        literal: String::from("TOK_CONN_RESUME_1"),
        severity: Severity::High,
        boundary_mode: UserSigBoundarySetting::WholeWord,
        case_insensitive: false,
        mask_default: MaskConfig::keep_first(4, '*'),
        enabled: true,
    });
    profile.user_signatures.push(UserSignatureConfig {
        key: String::from("sig.conn_tok2"),
        literal: String::from("TOK_CONN_RESUME_2"),
        severity: Severity::High,
        boundary_mode: UserSigBoundarySetting::WholeWord,
        case_insensitive: false,
        mask_default: MaskConfig::keep_first(4, '*'),
        enabled: true,
    });
    let store = ads_app::WorkspaceStore::portable(&ws_dir);
    store.init_dirs().expect("init_dirs");
    store.save_profile(&profile).expect("save_profile");

    let mut opts = WorkspaceOpenOptions::portable(&ws_dir);
    opts.init_dirs = true;
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    opts.connector_factories
        .insert(String::from("s3-resume-mock"), factory);
    let ws = Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace");

    ws.try_secret_vault()
        .expect("secret vault")
        .set("s3_resume_key", "vault-super-secret-999")
        .expect("set vault secret");
    let conn: ConnectionConfig = serde_json::from_value(json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "id": "s3-resume-conn",
        "plugin_id": "s3-resume-mock",
        "config": { "endpoint": "https://s3.internal/bucket" },
        "secrets": { "auth.secret_key": "vault:s3_resume_key" }
    }))
    .expect("connection config");
    ws.connections().create(&conn).expect("create connection");

    // 1. Start scan via ScanSource::Connector and pause after 1st object is discovered.
    let session = start_scan(
        &ws,
        ScanSource::Connector {
            connection_id: String::from("s3-resume-conn"),
            scope_override: None,
        },
        StartScanOptions {
            output: ScanOutputTarget::Store,
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start connector scan");
    let scan_ulid = session.scan_ulid().expect("scan_ulid").to_owned();

    entered_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("connector reached 2nd object discovery");
    session.pause();
    let _ = release_tx.send(());
    let paused_outcome = session.wait().expect("wait paused scan");
    assert!(
        matches!(
            paused_outcome.final_state,
            ScanLifecycleState::Paused { .. }
        ),
        "expected Paused state, got {:?}",
        paused_outcome.final_state
    );

    // 2. Verify scan_spec.json persisted ScanSpecSource::Connector without leaking vault secret.
    let spec_path = ws
        .store()
        .paths()
        .scan_spec_file(&scan_ulid)
        .expect("scan_spec_file path");
    let raw_spec = std::fs::read_to_string(&spec_path).expect("read scan_spec.json");
    assert!(
        !raw_spec.contains("vault-super-secret-999"),
        "scan_spec.json leaked vault secret: {raw_spec}"
    );
    let loaded_spec = ScanSpec::read(&spec_path).expect("parse scan_spec.json");
    assert_eq!(
        loaded_spec.source,
        ScanSpecSource::Connector {
            plugin_id: String::from("s3-resume-mock"),
            connection_id: String::from("s3-resume-conn"),
            config_redacted: json!({
                "endpoint": "https://s3.internal/bucket",
                "auth": { "secret_key": "[REDACTED]" }
            }),
            scope_override: None,
            exclude_globs: Vec::new(),
        }
    );

    // 3. Mismatched conn.plugin_id must fail resume cleanly.
    let mut tampered_conn = conn.clone();
    tampered_conn.plugin_id = String::from("other-connector-plugin");
    ws.connections()
        .save(&tampered_conn)
        .expect("save mismatched plugin_id");
    let mismatch_err = resume_scan(&ws, &scan_ulid, ResumeScanOptions::default())
        .expect_err("resume must fail when connection plugin_id changed");
    assert!(
        matches!(mismatch_err, AppError::InvalidInput(_)),
        "expected InvalidInput on plugin_id mismatch, got {mismatch_err:?}"
    );
    assert!(mismatch_err.to_string().contains("s3-resume-mock"));

    // 4. Restore conn.plugin_id and resume without custom_source -> completes both objects!
    ws.connections().save(&conn).expect("restore connection");
    let resumed_session = resume_scan(
        &ws,
        &scan_ulid,
        ResumeScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..ResumeScanOptions::default()
        },
    )
    .expect("resume connector scan");
    let final_outcome = resumed_session.wait().expect("wait resumed scan");
    assert_eq!(final_outcome.final_state, ScanLifecycleState::Completed);
    assert_eq!(final_outcome.summary.affected_objects, 2);
    assert_eq!(final_outcome.summary.total_occurrences, 2);
}

#[cfg(unix)]
#[test]
fn real_cdylib_connector_v1_4_end_to_end_scan_resume_reveal_and_mask() {
    use ads_app::{PluginService, ResumeScanOptions, ScanLifecycleState, resume_scan};
    use ads_config::CONFIG_SCHEMA_VERSION;
    use ads_plugin_runtime::current_native_target_triple;
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};
    use std::io::Cursor;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    const E2E_CONNECTOR_C: &str = r#"
#define _POSIX_C_SOURCE 200809L
#include "ads_plugin.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

typedef struct {
    char data_dir[1024];
} e2e_state_t;

typedef struct {
    char key[256];
    uint8_t* data;
    size_t len;
    size_t pos;
    uint32_t mode;
} e2e_handle_t;

static void extract_json_str(const uint8_t* json, size_t len, const char* key, char* out, size_t cap) {
    out[0] = '\0';
    if (!json || len == 0 || len >= 4096) return;
    char buf[4096];
    memcpy(buf, json, len);
    buf[len] = '\0';
    char needle[128];
    snprintf(needle, sizeof(needle), "\"%s\":\"", key);
    const char* p = strstr(buf, needle);
    if (!p) return;
    p += strlen(needle);
    const char* end = strchr(p, '"');
    if (!end) return;
    size_t n = (size_t)(end - p);
    if (n >= cap) n = cap - 1;
    memcpy(out, p, n);
    out[n] = '\0';
}

static ads_status_t c_init(
    const ads_host_api_v1_t* host,
    const uint8_t* cfg_json,
    size_t cfg_len,
    void** out_state
) {
    (void)host;
    e2e_state_t* st = (e2e_state_t*)calloc(1, sizeof(e2e_state_t));
    if (!st) return ADS_ERR_RESOURCE_LIMIT;
    extract_json_str(cfg_json, cfg_len, "data_dir", st->data_dir, sizeof(st->data_dir));
    if (st->data_dir[0] != '\0') {
        char marker[1200];
        snprintf(marker, sizeof(marker), "%s/dlopen_init.marker", st->data_dir);
        FILE* f = fopen(marker, "wb");
        if (f) {
            fputs("loaded", f);
            fclose(f);
        }
    }
    *out_state = st;
    return ADS_OK;
}

static void c_shutdown(void* state) {
    free(state);
}

static ads_status_t c_get_caps(void* state, ads_connector_capabilities_v1_4_t* out_caps) {
    (void)state;
    out_caps->struct_size = ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE;
    out_caps->cap_flags = ADS_CONNECTOR_CAP_BYTE_READ
        | ADS_CONNECTOR_CAP_RANDOM_ACCESS
        | ADS_CONNECTOR_CAP_WRITE_BACK
        | ADS_CONNECTOR_CAP_TEST_CONNECTION;
    out_caps->max_concurrent_opens = 4;
    out_caps->reserved = 0;
    out_caps->uri_schemes_utf8 = "mockcdylib";
    out_caps->uri_schemes_len = 10;
    return ADS_OK;
}

static ads_status_t c_test_connection(
    void* state,
    const ads_host_api_v1_t* host,
    void* cancel_ctx,
    uint8_t (*check_cancelled)(void*),
    ads_mutable_slice_v1_t* out_detail
) {
    (void)state; (void)host; (void)cancel_ctx; (void)check_cancelled;
    const char* msg = "cdylib-v14-ok";
    size_t len = strlen(msg);
    if (out_detail->cap < len) {
        out_detail->len = len;
        return ADS_ERR_BUFFER_TOO_SMALL;
    }
    memcpy(out_detail->ptr, msg, len);
    out_detail->len = len;
    return ADS_OK;
}

static uint64_t file_size_in_dir(const char* dir, const char* name) {
    char p[1200];
    snprintf(p, sizeof(p), "%s/%s", dir, name);
    struct stat st;
    if (stat(p, &st) == 0) return (uint64_t)st.st_size;
    return 0;
}

static ads_status_t c_discover_v2(
    void* state,
    const ads_host_api_v1_t* host,
    const ads_connector_discover_ctx_v1_4_t* ctx,
    const ads_discover_callbacks_v1_t* cb
) {
    (void)host; (void)ctx;
    e2e_state_t* st = (e2e_state_t*)state;
    const char* names[2] = { "alpha.txt", "beta.txt" };
    const char* uris[2] = { "mockcdylib://bucket/alpha.txt", "mockcdylib://bucket/beta.txt" };
    const char* etags[2] = { "etag-alpha-v1", "etag-beta-v1" };

    for (int i = 0; i < 2; i++) {
        if (i == 1) {
            char pause_flag[1200];
            char waiting_flag[1200];
            snprintf(pause_flag, sizeof(pause_flag), "%s/pause_before_beta", st->data_dir);
            snprintf(waiting_flag, sizeof(waiting_flag), "%s/beta_waiting", st->data_dir);
            struct stat pst;
            if (stat(pause_flag, &pst) == 0) {
                FILE* wf = fopen(waiting_flag, "wb");
                if (wf) { fputs("waiting", wf); fclose(wf); }
                for (int tries = 0; tries < 500; tries++) {
                    if (stat(pause_flag, &pst) != 0) break;
                    struct timespec ts = { 0, 10 * 1000 * 1000L };
                    nanosleep(&ts, NULL);
                }
            }
        }
        if (cb->check_cancelled && cb->check_cancelled(cb->ctx)) {
            return ADS_ERR_CANCELLED;
        }
        ads_discovered_object_v1_t obj;
        memset(&obj, 0, sizeof(obj));
        obj.struct_size = sizeof(obj);
        obj.has_mtime_ns = 1;
        obj.mtime_ns = 1700000000 + i;
        obj.total_bytes = file_size_in_dir(st->data_dir, names[i]);
        obj.uri_utf8 = uris[i];
        obj.uri_len = strlen(uris[i]);
        obj.source_id_utf8 = "e2e-cdylib";
        obj.source_id_len = 10;
        obj.file_name_utf8 = names[i];
        obj.file_name_len = strlen(names[i]);
        obj.extension_utf8 = "txt";
        obj.extension_len = 3;
        obj.opaque_key_utf8 = names[i];
        obj.opaque_key_len = strlen(names[i]);
        obj.etag_or_inode_utf8 = etags[i];
        obj.etag_or_inode_len = strlen(etags[i]);

        ads_status_t rc = cb->on_object(cb->ctx, &obj);
        if (rc != ADS_OK) return rc;
    }
    return ADS_OK;
}

static ads_status_t c_open_v2(
    void* state,
    const ads_host_api_v1_t* host,
    const char* opaque_key,
    size_t opaque_key_len,
    const ads_connector_open_opts_v1_4_t* opts,
    void** out_handle
) {
    (void)host;
    e2e_state_t* st = (e2e_state_t*)state;
    e2e_handle_t* h = (e2e_handle_t*)calloc(1, sizeof(e2e_handle_t));
    if (!h) return ADS_ERR_RESOURCE_LIMIT;
    size_t klen = opaque_key_len < sizeof(h->key) - 1 ? opaque_key_len : sizeof(h->key) - 1;
    memcpy(h->key, opaque_key, klen);
    h->key[klen] = '\0';
    h->mode = opts->mode;

    char p[1200];
    snprintf(p, sizeof(p), "%s/%s", st->data_dir, h->key);
    FILE* f = fopen(p, "rb");
    if (!f) {
        free(h);
        return ADS_ERR_NOT_FOUND;
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz > 0) {
        h->data = (uint8_t*)malloc((size_t)sz);
        if (!h->data) {
            fclose(f);
            free(h);
            return ADS_ERR_RESOURCE_LIMIT;
        }
        h->len = fread(h->data, 1, (size_t)sz, f);
    }
    fclose(f);
    *out_handle = h;
    return ADS_OK;
}

static void c_close(void* state, void* handle) {
    (void)state;
    e2e_handle_t* h = (e2e_handle_t*)handle;
    if (h) {
        free(h->data);
        free(h);
    }
}

static ads_status_t c_get_meta(void* state, void* handle, ads_connector_object_meta_v1_4_t* out_meta) {
    (void)state;
    e2e_handle_t* h = (e2e_handle_t*)handle;
    out_meta->struct_size = ADS_CONNECTOR_OBJECT_META_V1_4_STRUCT_SIZE;
    out_meta->has_total_len = 1;
    out_meta->has_mtime_ns = 1;
    out_meta->supports_random_access = (h->mode == ADS_CONNECTOR_OPEN_RANDOM_ACCESS) ? 1 : 0;
    out_meta->reserved = 0;
    out_meta->total_len = (uint64_t)h->len;
    out_meta->mtime_ns = 1700000000;
    const char* etag = (strcmp(h->key, "alpha.txt") == 0) ? "etag-alpha-v1" : "etag-beta-v1";
    out_meta->etag_or_inode_utf8 = etag;
    out_meta->etag_or_inode_len = strlen(etag);
    out_meta->content_type_utf8 = "text/plain";
    out_meta->content_type_len = 10;
    return ADS_OK;
}

static ads_status_t c_read_bytes(void* state, void* handle, uint8_t* out_buf, size_t max_bytes, size_t* out_read) {
    (void)state;
    e2e_handle_t* h = (e2e_handle_t*)handle;
    if (h->pos >= h->len) {
        *out_read = 0;
        return ADS_OK;
    }
    size_t avail = h->len - h->pos;
    size_t n = avail < max_bytes ? avail : max_bytes;
    memcpy(out_buf, h->data + h->pos, n);
    h->pos += n;
    *out_read = n;
    return ADS_OK;
}

static ads_status_t c_read_bytes_at(void* state, void* handle, uint64_t offset, uint8_t* out_buf, size_t max_bytes, size_t* out_read) {
    (void)state;
    e2e_handle_t* h = (e2e_handle_t*)handle;
    if (offset >= h->len) {
        *out_read = 0;
        return ADS_OK;
    }
    size_t avail = h->len - (size_t)offset;
    size_t n = avail < max_bytes ? avail : max_bytes;
    memcpy(out_buf, h->data + (size_t)offset, n);
    *out_read = n;
    return ADS_OK;
}

static ads_status_t c_write_object(
    void* state,
    const ads_host_api_v1_t* host,
    const ads_connector_write_req_v1_4_t* req,
    ads_connector_write_result_v1_4_t* out_res
) {
    (void)host;
    e2e_state_t* st = (e2e_state_t*)state;
    char key[256];
    size_t klen = req->opaque_key_len < sizeof(key) - 1 ? req->opaque_key_len : sizeof(key) - 1;
    memcpy(key, req->opaque_key_utf8, klen);
    key[klen] = '\0';

    if (strcmp(key, "beta.txt") == 0) {
        return ADS_ERR_PERMISSION_DENIED;
    }

    char p[1200];
    snprintf(p, sizeof(p), "%s/%s", st->data_dir, key);
    FILE* f = fopen(p, "wb");
    if (!f) return ADS_ERR_IO;
    uint8_t chunk[256];
    uint64_t total = 0;
    for (;;) {
        size_t n = 0;
        ads_status_t rc = req->read(req->reader_ctx, chunk, sizeof(chunk), &n);
        if (rc != ADS_OK) {
            fclose(f);
            return rc;
        }
        if (n == 0) break;
        fwrite(chunk, 1, n, f);
        total += n;
    }
    fclose(f);

    out_res->struct_size = ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE;
    out_res->has_new_mtime_ns = 1;
    out_res->new_mtime_ns = 1700000999;
    out_res->has_new_sha256 = 0;
    out_res->new_size_bytes = total;
    const char* etag = "etag-alpha-v2";
    memcpy(out_res->new_etag_buf.ptr, etag, strlen(etag));
    out_res->new_etag_buf.len = strlen(etag);
    out_res->new_etag_truncated = 0;
    out_res->backup_uri_buf.len = 0;
    return ADS_OK;
}

static ads_status_t c_resolve_uri(
    void* state,
    const char* uri,
    size_t uri_len,
    ads_mutable_slice_v1_t* out_key
) {
    (void)state;
    const char* prefix = "mockcdylib://bucket/";
    size_t plen = strlen(prefix);
    if (uri_len > plen && memcmp(uri, prefix, plen) == 0) {
        size_t klen = uri_len - plen;
        if (out_key->cap < klen) {
            out_key->len = klen;
            return ADS_ERR_BUFFER_TOO_SMALL;
        }
        memcpy(out_key->ptr, uri + plen, klen);
        out_key->len = klen;
        return ADS_OK;
    }
    return ADS_ERR_NOT_FOUND;
}

static const ads_connector_ops_v1_t E2E_OPS = {
    .struct_size = ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE,
    .discover = NULL,
    .open_object = NULL,
    .next_row_batch = NULL,
    .close_object = c_close,
    .fetch_locator_slice = NULL,
    .get_capabilities = c_get_caps,
    .test_connection = c_test_connection,
    .discover_v2 = c_discover_v2,
    .open_object_v2 = c_open_v2,
    .get_object_meta = c_get_meta,
    .read_bytes = c_read_bytes,
    .read_bytes_at = c_read_bytes_at,
    .next_row_batch_v2 = NULL,
    .write_object = c_write_object,
    .resolve_uri_to_key = c_resolve_uri,
};

ads_status_t ads_plugin_entry_v1(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_CONNECTOR;
    out_desc->flags = ADS_ABI_MINOR_V1_4;
    out_desc->id_utf8 = "ads-connector-e2e-v14";
    out_desc->version_utf8 = "1.4.0";
    out_desc->init = c_init;
    out_desc->shutdown = c_shutdown;
    out_desc->ops = &E2E_OPS;
    return ADS_OK;
}
"#;

    let tmp = TempDir::new().expect("tempdir");
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("repo root");
    let include_dir = repo_root.join("spec").join("c");

    let src_path = tmp.path().join("e2e_connector.c");
    std::fs::write(&src_path, E2E_CONNECTOR_C).expect("write C source");
    let lib_ext = if cfg!(target_os = "macos") {
        "dylib"
    } else {
        "so"
    };
    let lib_name = format!("libads_connector_e2e_v14.{lib_ext}");
    let lib_path = tmp.path().join(&lib_name);

    let cc_out = Command::new("cc")
        .args(["-std=c11", "-Wall", "-Wextra", "-shared", "-fPIC", "-I"])
        .arg(&include_dir)
        .arg(&src_path)
        .arg("-o")
        .arg(&lib_path)
        .output()
        .expect("invoke cc");
    assert!(
        cc_out.status.success(),
        "cc failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&cc_out.stdout),
        String::from_utf8_lossy(&cc_out.stderr)
    );
    let lib_bytes = std::fs::read(&lib_path).expect("read compiled cdylib");

    let manifest = br#"
id = "ads-connector-e2e-v14"
version = "1.4.0"
kind = "connector"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = ["connector:mockcdylib"]
isolation = "auto"
description = "Real cdylib v1.4 e2e test connector"

[connector]
category = "file_object"
uri_schemes = ["mockcdylib"]
supports_write_back = true
supports_cursor_resume = false
supports_random_access = true
supports_test_connection = true
"#;
    let schema = serde_json::to_vec(&json!({
        "type": "object",
        "properties": {
            "data_dir": { "type": "string" }
        },
        "required": ["data_dir"],
        "additionalProperties": false
    }))
    .expect("schema json");

    let sha256_hex = |b: &[u8]| hex::encode(Sha256::digest(b));
    let index = json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": [{
            "id": "ads-connector-e2e-v14",
            "version": "1.4.0",
            "kind": "connector",
            "abi": "native-c-abi",
            "target_triple": current_native_target_triple(),
            "filename": lib_name,
            "sha256_hex": sha256_hex(&lib_bytes),
            "size_bytes": lib_bytes.len(),
            "requires_core": ">=0.1.0",
            "companions": [
                {
                    "filename": "e2e.manifest.toml",
                    "sha256_hex": sha256_hex(manifest),
                    "size_bytes": manifest.len(),
                    "install_relpath": "manifest.toml"
                },
                {
                    "filename": "e2e.config.schema.json",
                    "sha256_hex": sha256_hex(&schema),
                    "size_bytes": schema.len(),
                    "install_relpath": "config.schema.json"
                }
            ]
        }]
    });
    let index_bytes = serde_json::to_vec(&index).expect("index bytes");
    let sk = SigningKey::from_bytes(&[0x71u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let sig = sk.sign(&index_bytes);

    let mut tar_builder = tar::Builder::new(Vec::new());
    let mut append = |path: &str, data: &[u8]| {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(data.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        tar_builder
            .append_data(&mut hdr, path, Cursor::new(data))
            .expect("append tar");
    };
    append("index.json", &index_bytes);
    append("index.sig", &sig.to_bytes());
    append(&format!("artifacts/{lib_name}"), &lib_bytes);
    append("artifacts/e2e.manifest.toml", manifest);
    append("artifacts/e2e.config.schema.json", &schema);
    let bundle_bytes = tar_builder.into_inner().expect("finish tar");
    let bundle_path = tmp.path().join("e2e-connector.adsbundle");
    std::fs::write(&bundle_path, bundle_bytes).expect("write bundle");

    // Prepare remote data directory
    let data_dir = tmp.path().join("remote_bucket");
    std::fs::create_dir_all(&data_dir).expect("mkdir data_dir");
    std::fs::write(
        data_dir.join("alpha.txt"),
        b"hello TOK_CDYLIB_ALPHA_1 world\n",
    )
    .expect("write alpha");
    std::fs::write(
        data_dir.join("beta.txt"),
        b"hello TOK_CDYLIB_BETA_2 world\n",
    )
    .expect("write beta");
    let dlopen_marker = data_dir.join("dlopen_init.marker");

    // Setup workspace, install & enable connector (NO plugins/config/<id>.toml!)
    let ws_dir = tmp.path().join("ws");
    let store = ads_app::WorkspaceStore::portable(&ws_dir);
    store.init_dirs().expect("init_dirs");
    let mut profile = ScanProfileConfig::default();
    profile.user_signatures.push(UserSignatureConfig {
        key: String::from("sig.cdylib_alpha"),
        literal: String::from("TOK_CDYLIB_ALPHA_1"),
        severity: Severity::High,
        boundary_mode: UserSigBoundarySetting::WholeWord,
        case_insensitive: false,
        mask_default: MaskConfig::keep_first(4, '*'),
        enabled: true,
    });
    profile.user_signatures.push(UserSignatureConfig {
        key: String::from("sig.cdylib_beta"),
        literal: String::from("TOK_CDYLIB_BETA_2"),
        severity: Severity::High,
        boundary_mode: UserSigBoundarySetting::WholeWord,
        case_insensitive: false,
        mask_default: MaskConfig::keep_first(4, '*'),
        enabled: true,
    });
    store.save_profile(&profile).expect("save_profile");

    let plugin_svc = PluginService::new(&store);
    plugin_svc
        .install_bundle(&bundle_path, std::slice::from_ref(&pk_hex), true)
        .expect("install cdylib connector");
    plugin_svc
        .enable("ads-connector-e2e-v14")
        .expect("enable cdylib connector");

    // 1. Workspace::open succeeds WITHOUT plugins/config/ and with ZERO dlopen!
    let mut opts = WorkspaceOpenOptions::portable(&ws_dir);
    opts.init_dirs = true;
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    let ws = Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("Workspace::open with real cdylib connector");
    assert!(
        !dlopen_marker.exists(),
        "Workspace::open must NOT dlopen connector plugins eagerly"
    );

    let conn: ConnectionConfig = serde_json::from_value(json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "id": "cdylib-conn",
        "plugin_id": "ads-connector-e2e-v14",
        "config": { "data_dir": data_dir.to_string_lossy() },
        "secrets": {}
    }))
    .expect("connection config");
    ws.connections().create(&conn).expect("create connection");

    // 2. open_connection + test_connection triggers dlopen and succeeds.
    let opened = ws
        .connector_registry()
        .open_connection(
            &ws.connections(),
            "cdylib-conn",
            &ads_app::SecretResolver::new(),
        )
        .expect("open real cdylib connection");
    assert!(
        dlopen_marker.exists(),
        "open_connection must dlopen and init connector"
    );
    assert_eq!(
        opened
            .adapter
            .test_connection(None)
            .expect("test_connection"),
        "cdylib-v14-ok"
    );
    drop(opened);

    // 3. Scan via ScanSource::Connector with deterministic pause -> resume using real cdylib!
    let pause_flag = data_dir.join("pause_before_beta");
    let waiting_flag = data_dir.join("beta_waiting");
    std::fs::write(&pause_flag, b"1").expect("create pause_before_beta");

    let session = start_scan(
        &ws,
        ScanSource::Connector {
            connection_id: String::from("cdylib-conn"),
            scope_override: None,
        },
        StartScanOptions {
            output: ScanOutputTarget::Store,
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start cdylib scan");
    let scan_ulid = session.scan_ulid().expect("scan_ulid").to_owned();

    for _ in 0..500 {
        if waiting_flag.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(
        waiting_flag.exists(),
        "cdylib discover_v2 did not reach beta_waiting barrier"
    );
    session.pause();
    let _ = std::fs::remove_file(&pause_flag);
    let paused_outcome = session.wait().expect("wait paused cdylib scan");
    assert!(
        matches!(
            paused_outcome.final_state,
            ScanLifecycleState::Paused { .. }
        ),
        "expected Paused state from real cdylib scan, got {:?}",
        paused_outcome.final_state
    );

    let outcome = resume_scan(
        &ws,
        &scan_ulid,
        ResumeScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..ResumeScanOptions::default()
        },
    )
    .expect("resume cdylib scan")
    .wait()
    .expect("wait resumed cdylib scan");
    assert_eq!(outcome.final_state, ScanLifecycleState::Completed);
    assert_eq!(outcome.summary.affected_objects, 2);
    assert_eq!(outcome.summary.total_occurrences, 2);

    // 4. Reveal via real cdylib read_bytes_at!
    let scan_store =
        ScanStore::open_readonly(ws.paths().scan_dir(&scan_ulid).expect("scan_dir")).expect("open");
    let objs = scan_store.query_objects(&ads_app::ObjectPageRequest {
        limit: 100,
        ..ads_app::ObjectPageRequest::default()
    });
    assert_eq!(objs.rows.len(), 2);
    let alpha_row = objs
        .rows
        .iter()
        .find(|o| o.uri.ends_with("alpha.txt"))
        .expect("alpha row");
    let alpha_findings = scan_store
        .read_object_findings(alpha_row.object_id)
        .expect("alpha findings");
    assert_eq!(alpha_findings.len(), 1);

    let revealed = ws
        .reveal_service()
        .reveal_finding_in_scan(
            &scan_ulid,
            alpha_row.object_id,
            &alpha_findings[0],
            &RevealContextOptions {
                mode: ContextDisplayMode::Raw,
                ..RevealContextOptions::default()
            },
        )
        .expect("reveal via real cdylib");
    match revealed {
        RevealContextOutcome::Revealed { matched_value, .. } => {
            assert_eq!(
                matched_value.as_deref().map(String::as_str),
                Some("TOK_CDYLIB_ALPHA_1")
            );
        }
        other => panic!("expected Revealed from real cdylib, got {other:?}"),
    }

    // 5. Mask InPlace with fallback_out:
    //    - alpha.txt succeeds via write_object (remote file updated + RemediationEvent recorded)
    //    - beta.txt returns ADS_ERR_PERMISSION_DENIED -> FallbackWrittenLocally into fallback_dir!
    let fallback_dir: PathBuf = tmp.path().join("fallback_out");
    let mask_report = ws
        .mask_service()
        .mask_scan(
            &scan_ulid,
            &MaskRequestOptions::new(MaskMode::InPlace {
                backup_ext: None,
                fallback_out: Some(fallback_dir.clone()),
            }),
        )
        .expect("mask_scan via real cdylib");
    assert_eq!(mask_report.masked_objects, 2);
    assert_eq!(mask_report.remediation_events_recorded, 1);

    let alpha_after = std::fs::read_to_string(data_dir.join("alpha.txt")).expect("read alpha");
    assert!(
        !alpha_after.contains("TOK_CDYLIB_ALPHA_1"),
        "alpha.txt must be masked in-place via write_object: {alpha_after}"
    );
    assert!(alpha_after.contains("TOK_**************"));

    let beta_res = mask_report
        .objects
        .iter()
        .find(|o| o.source_uri.ends_with("beta.txt"))
        .expect("beta mask result");
    assert!(!beta_res.remediation_recorded);
    let fallback_path = beta_res
        .output_path
        .as_ref()
        .expect("beta fallback output_path");
    assert!(fallback_path.starts_with(&fallback_dir));
    let beta_fallback_text = std::fs::read_to_string(fallback_path).expect("read beta fallback");
    assert!(!beta_fallback_text.contains("TOK_CDYLIB_BETA_2"));
    assert!(beta_fallback_text.contains("TOK_*************"));
}

#[cfg(unix)]
#[test]
fn real_cdylib_connector_v1_4_record_stream_source_checkpoint_pause_and_resume() {
    use ads_app::{PluginService, ResumeScanOptions, ScanLifecycleState, resume_scan};
    use ads_config::CONFIG_SCHEMA_VERSION;
    use ads_plugin_runtime::current_native_target_triple;
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};
    use std::io::Cursor;
    use std::path::Path;
    use std::process::Command;

    const TABULAR_CDYLIB_C: &str = r#"
#define _POSIX_C_SOURCE 200809L
#include "ads_plugin.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

typedef struct {
    char data_dir[1024];
} tab_state_t;

typedef struct {
    char data_dir[1024];
    size_t batch_idx;
    char cursor_buf[64];
    ads_locator_segment_v1_2_t loc_seg;
    ads_record_field_v1_2_t field;
    ads_record_row_v1_4_t row;
} tab_handle_t;

static void extract_json_str(const uint8_t* json, size_t len, const char* key, char* out, size_t cap) {
    out[0] = '\0';
    if (!json || len == 0 || len >= 4096) return;
    char buf[4096];
    memcpy(buf, json, len);
    buf[len] = '\0';
    char needle[128];
    snprintf(needle, sizeof(needle), "\"%s\":\"", key);
    const char* p = strstr(buf, needle);
    if (!p) return;
    p += strlen(needle);
    const char* end = strchr(p, '"');
    if (!end) return;
    size_t n = (size_t)(end - p);
    if (n >= cap) n = cap - 1;
    memcpy(out, p, n);
    out[n] = '\0';
}

static ads_status_t t_init(
    const ads_host_api_v1_t* host,
    const uint8_t* cfg_json,
    size_t cfg_len,
    void** out_state
) {
    (void)host;
    tab_state_t* st = (tab_state_t*)calloc(1, sizeof(tab_state_t));
    if (!st) return ADS_ERR_RESOURCE_LIMIT;
    extract_json_str(cfg_json, cfg_len, "data_dir", st->data_dir, sizeof(st->data_dir));
    *out_state = st;
    return ADS_OK;
}

static void t_shutdown(void* state) { free(state); }

static ads_status_t t_get_caps(void* state, ads_connector_capabilities_v1_4_t* out_caps) {
    (void)state;
    out_caps->struct_size = ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE;
    out_caps->cap_flags = ADS_CONNECTOR_CAP_RECORD_STREAM
        | ADS_CONNECTOR_CAP_CURSOR_RESUME
        | ADS_CONNECTOR_CAP_TEST_CONNECTION;
    out_caps->max_concurrent_opens = 2;
    out_caps->reserved = 0;
    out_caps->uri_schemes_utf8 = "mocktab";
    out_caps->uri_schemes_len = 7;
    return ADS_OK;
}

static ads_status_t t_test_connection(
    void* state,
    const ads_host_api_v1_t* host,
    void* cancel_ctx,
    uint8_t (*check_cancelled)(void*),
    ads_mutable_slice_v1_t* out_detail
) {
    (void)state; (void)host; (void)cancel_ctx; (void)check_cancelled;
    const char* msg = "tab-ok";
    size_t len = strlen(msg);
    if (out_detail->cap < len) { out_detail->len = len; return ADS_ERR_BUFFER_TOO_SMALL; }
    memcpy(out_detail->ptr, msg, len);
    out_detail->len = len;
    return ADS_OK;
}

static ads_status_t t_discover_v2(
    void* state,
    const ads_host_api_v1_t* host,
    const ads_connector_discover_ctx_v1_4_t* ctx,
    const ads_discover_callbacks_v1_t* cb
) {
    (void)state; (void)host; (void)ctx;
    ads_discovered_object_v1_t obj;
    memset(&obj, 0, sizeof(obj));
    obj.struct_size = sizeof(obj);
    obj.has_mtime_ns = 1;
    obj.mtime_ns = 1700000001;
    obj.total_bytes = 64;
    obj.uri_utf8 = "mocktab://db/public.users";
    obj.uri_len = strlen(obj.uri_utf8);
    obj.source_id_utf8 = "tab-cdylib";
    obj.source_id_len = 10;
    obj.file_name_utf8 = "public.users";
    obj.file_name_len = 12;
    obj.opaque_key_utf8 = "public.users";
    obj.opaque_key_len = 12;
    obj.etag_or_inode_utf8 = "tab-etag-1";
    obj.etag_or_inode_len = 10;
    return cb->on_object(cb->ctx, &obj);
}

static ads_status_t t_open_v2(
    void* state,
    const ads_host_api_v1_t* host,
    const char* opaque_key,
    size_t opaque_key_len,
    const ads_connector_open_opts_v1_4_t* opts,
    void** out_handle
) {
    (void)host; (void)opaque_key; (void)opaque_key_len;
    tab_state_t* st = (tab_state_t*)state;
    tab_handle_t* h = (tab_handle_t*)calloc(1, sizeof(tab_handle_t));
    if (!h) return ADS_ERR_RESOURCE_LIMIT;
    memcpy(h->data_dir, st->data_dir, sizeof(h->data_dir));
    if (opts->resume_cursor_utf8 && opts->resume_cursor_len == 8 &&
        memcmp(opts->resume_cursor_utf8, "cursor-1", 8) == 0) {
        h->batch_idx = 1;
        char marker[1200];
        snprintf(marker, sizeof(marker), "%s/resumed_cursor_1.marker", h->data_dir);
        FILE* f = fopen(marker, "wb");
        if (f) { fputs("cursor-1", f); fclose(f); }
    }
    *out_handle = h;
    return ADS_OK;
}

static void t_close(void* state, void* handle) {
    (void)state;
    free(handle);
}

static ads_status_t t_get_meta(void* state, void* handle, ads_connector_object_meta_v1_4_t* out_meta) {
    (void)state; (void)handle;
    out_meta->struct_size = ADS_CONNECTOR_OBJECT_META_V1_4_STRUCT_SIZE;
    out_meta->has_total_len = 1;
    out_meta->total_len = 64;
    out_meta->has_mtime_ns = 1;
    out_meta->mtime_ns = 1700000001;
    out_meta->supports_random_access = 0;
    out_meta->reserved = 0;
    out_meta->etag_or_inode_utf8 = "tab-etag-1";
    out_meta->etag_or_inode_len = 10;
    return ADS_OK;
}

static ads_status_t t_next_row_batch_v2(
    void* state,
    void* handle,
    const ads_record_row_v1_4_t** out_rows,
    size_t* out_row_count,
    const char** out_cursor_utf8,
    size_t* out_cursor_len
) {
    (void)state;
    tab_handle_t* h = (tab_handle_t*)handle;
    if (h->batch_idx >= 2) {
        *out_rows = NULL;
        *out_row_count = 0;
        *out_cursor_utf8 = NULL;
        *out_cursor_len = 0;
        return ADS_OK;
    }

    if (h->batch_idx == 0) {
        char pause_flag[1200];
        char ready_flag[1200];
        snprintf(pause_flag, sizeof(pause_flag), "%s/pause_on_batch1", h->data_dir);
        snprintf(ready_flag, sizeof(ready_flag), "%s/batch1_waiting", h->data_dir);
        struct stat pst;
        if (stat(pause_flag, &pst) == 0) {
            FILE* wf = fopen(ready_flag, "wb");
            if (wf) { fputs("waiting", wf); fclose(wf); }
            for (int tries = 0; tries < 500; tries++) {
                if (stat(pause_flag, &pst) != 0) break;
                struct timespec ts = { 0, 10 * 1000 * 1000L };
                nanosleep(&ts, NULL);
            }
        }
    }

    h->batch_idx++;
    snprintf(h->cursor_buf, sizeof(h->cursor_buf), "cursor-%zu", h->batch_idx);

    memset(&h->loc_seg, 0, sizeof(h->loc_seg));
    h->loc_seg.struct_size = ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE;
    h->loc_seg.kind = ADS_LOCATOR_DB_RECORD;
    h->loc_seg.schema_utf8 = "public";
    h->loc_seg.schema_len = 6;
    h->loc_seg.primary_utf8 = "users";
    h->loc_seg.primary_len = 5;
    h->loc_seg.secondary_utf8 = (h->batch_idx == 1) ? "id=1" : "id=2";
    h->loc_seg.secondary_len = 4;
    h->loc_seg.column_utf8 = "secret";
    h->loc_seg.column_len = 6;

    memset(&h->field, 0, sizeof(h->field));
    h->field.struct_size = ADS_RECORD_FIELD_V1_2_STRUCT_SIZE;
    h->field.name_utf8 = "secret";
    h->field.name_len = 6;
    h->field.value_utf8 = (h->batch_idx == 1) ? "TOK_TAB_ROW_1" : "TOK_TAB_ROW_2";
    h->field.value_len = strlen(h->field.value_utf8);
    h->field.locator_segments = &h->loc_seg;
    h->field.locator_segment_count = 1;

    h->row.struct_size = ADS_RECORD_ROW_V1_4_STRUCT_SIZE;
    h->row.reserved = 0;
    h->row.fields = &h->field;
    h->row.field_count = 1;

    *out_rows = &h->row;
    *out_row_count = 1;
    *out_cursor_utf8 = h->cursor_buf;
    *out_cursor_len = strlen(h->cursor_buf);
    return ADS_OK;
}

static ads_status_t t_resolve_uri(
    void* state,
    const char* uri,
    size_t uri_len,
    ads_mutable_slice_v1_t* out_key
) {
    (void)state; (void)uri; (void)uri_len;
    const char* k = "public.users";
    size_t klen = strlen(k);
    if (out_key->cap < klen) { out_key->len = klen; return ADS_ERR_BUFFER_TOO_SMALL; }
    memcpy(out_key->ptr, k, klen);
    out_key->len = klen;
    return ADS_OK;
}

static const ads_connector_ops_v1_t TAB_OPS = {
    .struct_size = ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE,
    .discover = NULL,
    .open_object = NULL,
    .next_row_batch = NULL,
    .close_object = t_close,
    .fetch_locator_slice = NULL,
    .get_capabilities = t_get_caps,
    .test_connection = t_test_connection,
    .discover_v2 = t_discover_v2,
    .open_object_v2 = t_open_v2,
    .get_object_meta = t_get_meta,
    .read_bytes = NULL,
    .read_bytes_at = NULL,
    .next_row_batch_v2 = t_next_row_batch_v2,
    .write_object = NULL,
    .resolve_uri_to_key = t_resolve_uri,
};

ads_status_t ads_plugin_entry_v1(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_CONNECTOR;
    out_desc->flags = ADS_ABI_MINOR_V1_4;
    out_desc->id_utf8 = "ads-connector-tab-v14";
    out_desc->version_utf8 = "1.4.0";
    out_desc->init = t_init;
    out_desc->shutdown = t_shutdown;
    out_desc->ops = &TAB_OPS;
    return ADS_OK;
}
"#;

    let tmp = TempDir::new().expect("tempdir");
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("repo root");
    let include_dir = repo_root.join("spec").join("c");

    let src_path = tmp.path().join("tab_connector.c");
    std::fs::write(&src_path, TABULAR_CDYLIB_C).expect("write C source");
    let lib_ext = if cfg!(target_os = "macos") {
        "dylib"
    } else {
        "so"
    };
    let lib_name = format!("libads_connector_tab_v14.{lib_ext}");
    let lib_path = tmp.path().join(&lib_name);
    let cc_out = Command::new("cc")
        .args(["-std=c11", "-Wall", "-Wextra", "-shared", "-fPIC", "-I"])
        .arg(&include_dir)
        .arg(&src_path)
        .arg("-o")
        .arg(&lib_path)
        .output()
        .expect("invoke cc");
    assert!(
        cc_out.status.success(),
        "cc failed: {}",
        String::from_utf8_lossy(&cc_out.stderr)
    );
    let lib_bytes = std::fs::read(&lib_path).expect("read cdylib");

    let manifest = br#"
id = "ads-connector-tab-v14"
version = "1.4.0"
kind = "connector"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = ["connector:mocktab"]
isolation = "auto"

[connector]
category = "tabular"
uri_schemes = ["mocktab"]
supports_cursor_resume = true
supports_test_connection = true
"#;
    let schema = serde_json::to_vec(&json!({
        "type": "object",
        "properties": { "data_dir": { "type": "string" } },
        "required": ["data_dir"],
        "additionalProperties": false
    }))
    .expect("schema");

    let sha256_hex = |b: &[u8]| hex::encode(Sha256::digest(b));
    let index = json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": [{
            "id": "ads-connector-tab-v14",
            "version": "1.4.0",
            "kind": "connector",
            "abi": "native-c-abi",
            "target_triple": current_native_target_triple(),
            "filename": lib_name,
            "sha256_hex": sha256_hex(&lib_bytes),
            "size_bytes": lib_bytes.len(),
            "requires_core": ">=0.1.0",
            "companions": [
                {
                    "filename": "tab.manifest.toml",
                    "sha256_hex": sha256_hex(manifest),
                    "size_bytes": manifest.len(),
                    "install_relpath": "manifest.toml"
                },
                {
                    "filename": "tab.config.schema.json",
                    "sha256_hex": sha256_hex(&schema),
                    "size_bytes": schema.len(),
                    "install_relpath": "config.schema.json"
                }
            ]
        }]
    });
    let index_bytes = serde_json::to_vec(&index).expect("index bytes");
    let sk = SigningKey::from_bytes(&[0x72u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let sig = sk.sign(&index_bytes);

    let mut tar_builder = tar::Builder::new(Vec::new());
    let mut append = |path: &str, data: &[u8]| {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(data.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        tar_builder
            .append_data(&mut hdr, path, Cursor::new(data))
            .expect("append tar");
    };
    append("index.json", &index_bytes);
    append("index.sig", &sig.to_bytes());
    append(&format!("artifacts/{lib_name}"), &lib_bytes);
    append("artifacts/tab.manifest.toml", manifest);
    append("artifacts/tab.config.schema.json", &schema);
    let bundle_path = tmp.path().join("tab-connector.adsbundle");
    std::fs::write(&bundle_path, tar_builder.into_inner().unwrap()).expect("write bundle");

    let data_dir = tmp.path().join("tab_state");
    std::fs::create_dir_all(&data_dir).expect("mkdir data_dir");

    let ws_dir = tmp.path().join("ws");
    let store = ads_app::WorkspaceStore::portable(&ws_dir);
    store.init_dirs().expect("init_dirs");
    let mut profile = ScanProfileConfig::default();
    profile.user_signatures.push(UserSignatureConfig {
        key: String::from("sig.tab_row1"),
        literal: String::from("TOK_TAB_ROW_1"),
        severity: Severity::High,
        boundary_mode: UserSigBoundarySetting::WholeWord,
        case_insensitive: false,
        mask_default: MaskConfig::keep_first(4, '*'),
        enabled: true,
    });
    profile.user_signatures.push(UserSignatureConfig {
        key: String::from("sig.tab_row2"),
        literal: String::from("TOK_TAB_ROW_2"),
        severity: Severity::High,
        boundary_mode: UserSigBoundarySetting::WholeWord,
        case_insensitive: false,
        mask_default: MaskConfig::keep_first(4, '*'),
        enabled: true,
    });
    store.save_profile(&profile).expect("save_profile");

    let plugin_svc = PluginService::new(&store);
    plugin_svc
        .install_bundle(&bundle_path, std::slice::from_ref(&pk_hex), true)
        .expect("install tab connector");
    plugin_svc
        .enable("ads-connector-tab-v14")
        .expect("enable tab connector");

    let mut opts = WorkspaceOpenOptions::portable(&ws_dir);
    opts.init_dirs = true;
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    let ws = Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace");

    let conn: ConnectionConfig = serde_json::from_value(json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "id": "tab-conn",
        "plugin_id": "ads-connector-tab-v14",
        "config": { "data_dir": data_dir.to_string_lossy() },
        "secrets": {}
    }))
    .expect("tab conn");
    ws.connections().create(&conn).expect("create tab conn");

    // Pause right before batch 1 returns so ScanPipeline commits SourceCheckpoint("cursor-1")!
    let pause_flag = data_dir.join("pause_on_batch1");
    let waiting_flag = data_dir.join("batch1_waiting");
    let resumed_marker = data_dir.join("resumed_cursor_1.marker");
    std::fs::write(&pause_flag, b"1").expect("create pause_on_batch1");

    let session = start_scan(
        &ws,
        ScanSource::Connector {
            connection_id: String::from("tab-conn"),
            scope_override: None,
        },
        StartScanOptions {
            output: ScanOutputTarget::Store,
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start tabular cdylib scan");
    let scan_ulid = session.scan_ulid().expect("scan_ulid").to_owned();

    for _ in 0..500 {
        if waiting_flag.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(
        waiting_flag.exists(),
        "cdylib next_row_batch_v2 did not reach batch1_waiting barrier"
    );
    session.pause();
    let _ = std::fs::remove_file(&pause_flag);
    let paused = session.wait().expect("wait paused tabular scan");
    assert!(
        matches!(paused.final_state, ScanLifecycleState::Paused { .. }),
        "expected Paused after batch 1, got {:?}",
        paused.final_state
    );
    assert!(!resumed_marker.exists());

    // Resume must pass SourceCheckpoint cursor "cursor-1" to open_object_v2 and process batch 2!
    let resumed = resume_scan(
        &ws,
        &scan_ulid,
        ResumeScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..ResumeScanOptions::default()
        },
    )
    .expect("resume tabular cdylib scan")
    .wait()
    .expect("wait resumed tabular scan");
    assert_eq!(resumed.final_state, ScanLifecycleState::Completed);
    assert!(
        resumed_marker.exists(),
        "resume_scan must pass SourceCheckpoint cursor 'cursor-1' to cdylib open_object_v2"
    );
    assert_eq!(resumed.summary.affected_objects, 1);
    assert_eq!(resumed.summary.total_occurrences, 2);
}
