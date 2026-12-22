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
        key_id: *ws.active_key_id(),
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
            key_id: *ws.active_key_id(),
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
