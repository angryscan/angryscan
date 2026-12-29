use std::collections::BTreeMap;
use std::io::{self, Cursor, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;

use ads_flow::{
    DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent, OpenObjectOptions, OpenedObject,
    RandomAccessSource,
};
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_plugin::{
    ADS_CONNECTOR_CAP_BYTE_READ, ADS_CONNECTOR_CAP_RANDOM_ACCESS, ADS_ERR_CANCELLED,
    ADS_ERR_UNSUPPORTED, NativeTrustOrigin, PluginAbi, PluginError, PluginKind,
    RegistryModuleEntry,
};
use ads_plugin_runtime::{
    ConnectorCapabilities, ConnectorChildKind, ConnectorDiscoverContext, ConnectorHasChildrenHint,
    ConnectorListRequest, ConnectorObjectMeta, ConnectorOpError, ConnectorOpenOptions,
    ConnectorRecordBatch, ConnectorRuntimeBackend, ConnectorRuntimeHandle, ConnectorWriteRequest,
    ConnectorWriteResult, NativeConnectorInstance, PluginConnectorAdapter,
    RemoteObjectWriteBackend, VerifiedInstalledModule, validate_and_normalize_selected_roots,
};
use ads_reveal::{SourceLocatorProvider, SourceProviderError};
use ads_types::{Locator, LocatorSegment, ReadPlan};
use tempfile::TempDir;

use crate::c_fixtures::{
    connector_v1_1_cdylib_path, connector_v1_4_bad_caps_cdylib_path,
    connector_v1_4_full_cdylib_path, connector_v1_4_missing_req_cdylib_path,
    connector_v1_5_full_cdylib_path,
};

fn test_governor() -> Arc<MemoryGovernor> {
    Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        2 * 1024 * 1024 * 1024,
        None,
        4,
    ))
}

fn load_full_connector(cfg_json: &str) -> Arc<NativeConnectorInstance> {
    let dir = TempDir::new().expect("tempdir");
    let inst = NativeConnectorInstance::load_from_path(
        connector_v1_4_full_cdylib_path(),
        dir.path(),
        cfg_json.as_bytes(),
        test_governor(),
    )
    .expect("load full v1.4 connector");
    Arc::new(inst)
}

fn sample_discovered_object(key: &str) -> DiscoveredObject {
    DiscoveredObject {
        uri: format!("mock://{key}"),
        source_id: String::from("mock-src"),
        file_name: Some(String::from("alpha.txt")),
        extension: Some(String::from("txt")),
        mime_hint: Some(String::from("text/plain")),
        total_bytes: 26,
        source_fingerprint: None,
        opaque_key: key.to_owned(),
    }
}

#[test]
fn cancelled_status_is_18_not_15() {
    assert_eq!(ADS_ERR_CANCELLED, 18);
    assert_eq!(ADS_ERR_UNSUPPORTED, 15);
    assert_eq!(
        ConnectorOpError::from_status(ADS_ERR_CANCELLED, "op"),
        ConnectorOpError::Cancelled
    );
    assert!(matches!(
        ConnectorOpError::from_status(ADS_ERR_UNSUPPORTED, "op"),
        ConnectorOpError::Unsupported(_)
    ));
}

#[test]
fn rejects_v1_1_connector_before_init_with_abi_too_old() {
    let dir = TempDir::new().expect("tempdir");
    let err = NativeConnectorInstance::load_from_path(
        connector_v1_1_cdylib_path(),
        dir.path(),
        b"{}",
        test_governor(),
    )
    .expect_err("v1.1 connector must be rejected before init()");
    assert!(
        matches!(err, PluginError::ConnectorAbiTooOld { .. }),
        "expected ConnectorAbiTooOld, got {err:?}"
    );
}

#[test]
fn rejects_v1_4_missing_required_callback_before_init() {
    let dir = TempDir::new().expect("tempdir");
    let err = NativeConnectorInstance::load_from_path(
        connector_v1_4_missing_req_cdylib_path(),
        dir.path(),
        b"{}",
        test_governor(),
    )
    .expect_err("v1.4 connector missing discover_v2 must be rejected before init()");
    assert!(
        matches!(err, PluginError::InvalidDescriptor(_)),
        "expected InvalidDescriptor, got {err:?}"
    );
}

#[test]
fn rejects_v1_4_missing_cap_gated_callback() {
    let dir = TempDir::new().expect("tempdir");
    let err = NativeConnectorInstance::load_from_path(
        connector_v1_4_bad_caps_cdylib_path(),
        dir.path(),
        b"{}",
        test_governor(),
    )
    .expect_err("v1.4 connector with WRITE_BACK cap but NULL write_object must fail");
    assert!(
        matches!(err, PluginError::InvalidDescriptor(_)),
        "expected InvalidDescriptor, got {err:?}"
    );
}

#[test]
fn discover_v2_and_record_stream_with_cursor_resume() {
    let backend = load_full_connector("{}");
    let adapter = PluginConnectorAdapter::new("mock-src", backend);

    let mut events = Vec::new();
    adapter
        .discover(&|| false, &mut |ev| {
            events.push(ev);
            true
        })
        .expect("discover_v2");
    assert_eq!(events.len(), 3);
    assert!(
        matches!(&events[0], DiscoveryEvent::Object(o) if o.uri == "mock://bucket/alpha.txt"
        && o.source_fingerprint.as_ref().and_then(|f| f.etag_or_inode.as_deref()) == Some("etag-alpha"))
    );
    assert!(matches!(
        &events[1],
        DiscoveryEvent::SkippedPreScan { bytes: 512, .. }
    ));
    assert!(matches!(
        &events[2],
        DiscoveryEvent::Error { uri, source_id, .. }
            if uri == "mock://bucket/denied.txt" && source_id == "mock-src"
    ));

    // Early exit when emit returns false must return Ok(()) without error
    let mut early = 0usize;
    adapter
        .discover(&|| false, &mut |_| {
            early += 1;
            false
        })
        .expect("early exit on emit=false must succeed");
    assert_eq!(early, 1);

    let obj = sample_discovered_object("users");
    let opened = adapter
        .open_with_options(&obj, &OpenObjectOptions::default())
        .expect("open record stream");
    let OpenedObject::RecordStream(mut reader) = opened else {
        panic!("expected RecordStream");
    };
    assert_eq!(reader.checkpoint_cursor(), None);

    let b1 = reader
        .next_row_batch()
        .expect("batch 1")
        .expect("some batch 1");
    assert_eq!(b1.len(), 1);
    assert_eq!(b1[0][0].name, "email");
    assert_eq!(b1[0][0].value, "alice@example.com");
    assert_eq!(reader.checkpoint_cursor().as_deref(), Some("cursor-1"));

    let b2 = reader
        .next_row_batch()
        .expect("batch 2")
        .expect("some batch 2");
    assert_eq!(b2[0][0].value, "bob@example.com");
    assert_eq!(reader.checkpoint_cursor().as_deref(), Some("cursor-2"));

    assert!(reader.next_row_batch().expect("eof").is_none());

    // Resume from cursor-1 -> starts at bob@example.com
    let resumed = adapter
        .open_with_options(
            &obj,
            &OpenObjectOptions {
                resume_cursor: Some(String::from("cursor-1")),
                read_plan: ReadPlan::Full,
                cancel: None,
            },
        )
        .expect("resume from cursor-1");
    let OpenedObject::RecordStream(mut resumed_reader) = resumed else {
        panic!("expected RecordStream");
    };
    let resumed_batch = resumed_reader
        .next_row_batch()
        .expect("resumed batch")
        .expect("some resumed batch");
    assert_eq!(resumed_batch[0][0].value, "bob@example.com");
    assert_eq!(
        resumed_reader.checkpoint_cursor().as_deref(),
        Some("cursor-2")
    );

    // Invalid cursor -> DataSourceError::CursorInvalid
    let err = adapter
        .open_with_options(
            &obj,
            &OpenObjectOptions {
                resume_cursor: Some(String::from("bad_cursor")),
                read_plan: ReadPlan::Full,
                cancel: None,
            },
        )
        .expect_err("bad_cursor must fail");
    assert!(
        matches!(err, DataSourceError::CursorInvalid(_)),
        "expected CursorInvalid, got {err:?}"
    );
}

#[test]
fn random_access_concurrent_reads_and_sequential_reader() {
    let ra_backend = load_full_connector(r#"{"scenario":"byte_only"}"#);
    let ra_adapter = PluginConnectorAdapter::new("mock-ra", ra_backend);
    let obj = sample_discovered_object("bucket/alpha.txt");

    let opened = ra_adapter
        .open_with_options(&obj, &OpenObjectOptions::default())
        .expect("open random access");
    let OpenedObject::RandomAccess(ra) = opened else {
        panic!("expected RandomAccess");
    };
    assert_eq!(ra.len(), 26);

    let handles: Vec<_> = (0..4)
        .map(|i| {
            let ra = Arc::clone(&ra);
            thread::spawn(move || {
                let mut buf = [0u8; 5];
                let off = (i * 5) as u64;
                let n = ra.read_at(off, &mut buf).expect("concurrent read_at");
                assert_eq!(n, 5);
                let expected = &b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"[i * 5..i * 5 + 5];
                assert_eq!(&buf, expected);
            })
        })
        .collect();
    for h in handles {
        h.join().expect("thread join");
    }

    let seq_backend = load_full_connector(r#"{"scenario":"seq_only"}"#);
    let seq_adapter = PluginConnectorAdapter::new("mock-seq", seq_backend);
    let opened_seq = seq_adapter
        .open_with_options(&obj, &OpenObjectOptions::default())
        .expect("open sequential");
    let OpenedObject::Sequential(mut seq) = opened_seq else {
        panic!("expected Sequential");
    };
    assert_eq!(seq.known_len(), Some(26));
    let mut out = Vec::new();
    seq.read_to_end(&mut out).expect("read_to_end");
    assert_eq!(out, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ");
}

#[test]
fn pinned_heap_cancel_ctx_and_panic_safety() {
    let backend = load_full_connector("{}");
    let adapter = PluginConnectorAdapter::new("mock-src", backend);
    let obj = sample_discovered_object("users");

    // 1. Pre-cancelled open_object_v2
    let pre_cancel = Arc::new(|| true);
    let err = adapter
        .open_with_options(
            &obj,
            &OpenObjectOptions {
                resume_cursor: None,
                read_plan: ReadPlan::Full,
                cancel: Some(pre_cancel),
            },
        )
        .expect_err("pre-cancelled open must fail");
    assert_eq!(err, DataSourceError::Cancelled);

    // 2. Heap-pinned cancel_ctx survives open_object_v2 return and cancels mid-stream
    let flag = Arc::new(AtomicBool::new(false));
    let flag_clone = Arc::clone(&flag);
    let opened = adapter
        .open_with_options(
            &obj,
            &OpenObjectOptions {
                resume_cursor: None,
                read_plan: ReadPlan::Full,
                cancel: Some(Arc::new(move || flag_clone.load(Ordering::SeqCst))),
            },
        )
        .expect("open before cancel");
    let OpenedObject::RecordStream(mut reader) = opened else {
        panic!("expected RecordStream");
    };
    let _ = reader.next_row_batch().expect("first batch ok");
    flag.store(true, Ordering::SeqCst);
    let err = reader
        .next_row_batch()
        .expect_err("second batch must see heap cancel_ctx");
    assert_eq!(err, DataSourceError::Cancelled);

    // 3. Panic inside cancel callback is caught by catch_unwind and treated as cancelled (1)
    let panicking_cancel = Arc::new(|| -> bool { panic!("boom in cancel") });
    let err = adapter
        .open_with_options(
            &obj,
            &OpenObjectOptions {
                resume_cursor: None,
                read_plan: ReadPlan::Full,
                cancel: Some(panicking_cancel),
            },
        )
        .expect_err("panicking cancel must map to Cancelled");
    assert_eq!(err, DataSourceError::Cancelled);

    // 4. Sequential read_bytes sees heap cancel_ctx after open returns
    let seq_backend = load_full_connector(r#"{"scenario":"seq_only"}"#);
    let seq_adapter = PluginConnectorAdapter::new("mock-seq", seq_backend);
    let seq_flag = Arc::new(AtomicBool::new(false));
    let seq_flag_clone = Arc::clone(&seq_flag);
    let OpenedObject::Sequential(mut seq) = seq_adapter
        .open_with_options(
            &obj,
            &OpenObjectOptions {
                resume_cursor: None,
                read_plan: ReadPlan::Full,
                cancel: Some(Arc::new(move || seq_flag_clone.load(Ordering::SeqCst))),
            },
        )
        .expect("open seq")
    else {
        panic!("expected Sequential");
    };
    let mut small = [0u8; 4];
    assert_eq!(seq.read(&mut small).expect("first read"), 4);
    assert_eq!(&small, b"ABCD");
    seq_flag.store(true, Ordering::SeqCst);
    let read_err = seq
        .read(&mut small)
        .expect_err("read after cancel must error");
    assert_eq!(read_err.kind(), std::io::ErrorKind::Interrupted);
}

#[test]
fn source_locator_provider_and_resolve_uri_retry_and_cap() {
    let backend = load_full_connector("{}");
    let adapter = PluginConnectorAdapter::new("mock-src", backend);

    let db_loc = Locator {
        source_uri: String::from("mock://db/users"),
        segments: vec![LocatorSegment::DbRecord {
            schema: Some(String::from("public")),
            table: String::from("users"),
            row_locator: String::from("id=101"),
            column: String::from("email"),
            byte_range: None,
        }],
    };

    assert!(adapter.supports("mock://db/users", &db_loc));
    assert!(!adapter.supports("s3://bucket/key", &db_loc));

    let slice = adapter
        .read_locator_slice("mock://db/users", &db_loc, 16)
        .expect("fetch_locator_slice");
    assert_eq!(&*slice.bytes, b"alice@example.com");

    assert!(matches!(
        adapter.read_locator_slice("s3://bucket/key", &db_loc, 16),
        Err(SourceProviderError::UnsupportedLocator)
    ));

    // read_at, content_len, open_sequential
    let bytes = adapter
        .read_at("mock://bucket/alpha.txt", 3, 4)
        .expect("read_at")
        .expect("some bytes");
    assert_eq!(bytes, b"DEFG");
    assert!(
        adapter
            .read_at("s3://bucket/alpha.txt", 0, 4)
            .expect("foreign scheme")
            .is_none()
    );

    assert_eq!(
        adapter
            .content_len("mock://bucket/alpha.txt")
            .expect("content_len"),
        Some(26)
    );
    assert_eq!(
        adapter
            .content_len("s3://bucket/alpha.txt")
            .expect("foreign"),
        None
    );

    let mut seq = adapter
        .open_sequential("mock://bucket/alpha.txt")
        .expect("open_sequential")
        .expect("some reader");
    let mut all = Vec::new();
    seq.read_to_end(&mut all).expect("read_to_end");
    assert_eq!(all, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    assert!(
        adapter
            .open_sequential("s3://bucket/alpha.txt")
            .expect("foreign")
            .is_none()
    );

    assert_eq!(
        adapter
            .read_at("mock://bucket/alpha.txt", 0, 0)
            .expect("zero-len"),
        Some(Vec::new())
    );
    assert_eq!(
        adapter
            .read_at("mock://unsupported_ra", 0, 4)
            .expect("unsupported maps to None"),
        None
    );

    // resolve_uri_to_key retry + cap
    let large_key = adapter
        .resolve_uri_to_key("mock://large")
        .expect("retry succeeds for 5000-byte key");
    assert_eq!(large_key.len(), 5000);
    assert!(large_key.bytes().all(|b| b == b'K'));

    let huge_err = adapter
        .resolve_uri_to_key("mock://huge")
        .expect_err("10 MiB key must be rejected by cap");
    assert!(matches!(huge_err, ConnectorOpError::ResourceLimit(_)));
}

#[test]
fn test_connection_retry_cap_and_cancel() {
    let normal = PluginConnectorAdapter::new("mock", load_full_connector("{}"));
    assert_eq!(normal.test_connection(None).expect("ok"), "connected-ok");
    assert_eq!(
        normal.test_connection(Some(&|| true)),
        Err(ConnectorOpError::Cancelled)
    );
    assert_eq!(
        normal.test_connection(Some(&|| panic!("cancel panic"))),
        Err(ConnectorOpError::Cancelled)
    );

    let large = PluginConnectorAdapter::new(
        "mock",
        load_full_connector(r#"{"scenario":"test_conn_large"}"#),
    );
    let detail = large.test_connection(None).expect("retry succeeds");
    assert_eq!(detail.len(), 5000);

    let huge = PluginConnectorAdapter::new(
        "mock",
        load_full_connector(r#"{"scenario":"test_conn_huge"}"#),
    );
    let err = huge
        .test_connection(None)
        .expect_err("huge detail must fail cap");
    assert!(matches!(err, ConnectorOpError::ResourceLimit(_)));
}

#[test]
fn write_object_streaming_etag_truncation_backup_retry_and_error_codes() {
    type ErrPred = fn(&ConnectorOpError) -> bool;
    let adapter = PluginConnectorAdapter::new("mock", load_full_connector("{}"));

    // Atomic open_for_meta_and_read
    let (meta, mut reader) = adapter
        .open_for_meta_and_read("bucket/alpha.txt", None)
        .expect("open_for_meta_and_read");
    assert_eq!(meta.total_len, Some(26));
    assert_eq!(meta.etag_or_inode.as_deref(), Some("etag-bucket/alpha.txt"));
    assert_eq!(meta.content_type.as_deref(), Some("text/plain"));
    let mut read_buf = Vec::new();
    reader.read_to_end(&mut read_buf).expect("read");
    assert_eq!(read_buf, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ");

    // Normal write with backup
    let payload = b"masked payload bytes 12345";
    let mut cursor = Cursor::new(payload.to_vec());
    let req = ConnectorWriteRequest {
        opaque_key: String::from("bucket/alpha.txt"),
        total_bytes: payload.len() as u64,
        expected_etag: Some(String::from("etag-bucket/alpha.txt")),
        expected_mtime_ns: Some(1_700_000_123),
        expected_size_bytes: Some(26),
        content_sha256: None,
        content_type: Some(String::from("text/plain")),
        create_backup_copy: true,
        backup_ext: Some(String::from(".bak")),
    };
    let res = RemoteObjectWriteBackend::write_object(&adapter, &req, &mut cursor, None)
        .expect("write_object");
    assert_eq!(res.new_size_bytes, payload.len() as u64);
    assert_eq!(res.new_etag.as_deref(), Some("new-etag-42"));
    assert!(!res.new_etag_truncated);
    assert_eq!(res.new_mtime_ns, Some(1_700_000_999));
    assert_eq!(res.new_sha256, Some([0xAB; 32]));
    assert_eq!(
        res.backup_uri.as_deref(),
        Some("mock://bucket/alpha.txt.bak")
    );

    // Truncated ETag
    let mut cursor2 = Cursor::new(b"abc".to_vec());
    let trunc_req = ConnectorWriteRequest {
        opaque_key: String::from("truncate_etag"),
        total_bytes: 3,
        ..ConnectorWriteRequest::default()
    };
    let trunc_out = adapter
        .write_object(&trunc_req, &mut cursor2, None)
        .expect("truncate_etag");
    assert!(trunc_out.new_etag_truncated);
    assert_eq!(trunc_out.new_etag.as_deref().map(str::len), Some(4096));

    // Pre-mutation backup_uri_buf resize retry
    let mut cursor3 = Cursor::new(b"backup-data".to_vec());
    let backup_req = ConnectorWriteRequest {
        opaque_key: String::from("large_backup"),
        total_bytes: 11,
        create_backup_copy: true,
        ..ConnectorWriteRequest::default()
    };
    let backup_out = adapter
        .write_object(&backup_req, &mut cursor3, None)
        .expect("large_backup retry");
    assert_eq!(backup_out.backup_uri.as_deref().map(str::len), Some(5000));

    // Cancellation & panic safety in write_object
    let mut cursor4 = Cursor::new(b"cancel-me".to_vec());
    assert_eq!(
        adapter.write_object(&req, &mut cursor4, Some(&|| true)),
        Err(ConnectorOpError::Cancelled)
    );
    let mut cursor5 = Cursor::new(b"panic-me".to_vec());
    assert_eq!(
        adapter.write_object(&req, &mut cursor5, Some(&|| panic!("write cancel panic"))),
        Err(ConnectorOpError::Cancelled)
    );

    // Error status codes 16..=23 mapping
    let expected: &[(u32, ErrPred)] = &[
        (16, |e| matches!(e, ConnectorOpError::PreconditionFailed(_))),
        (17, |e| matches!(e, ConnectorOpError::PermissionDenied(_))),
        (18, |e| matches!(e, ConnectorOpError::Cancelled)),
        (19, |e| matches!(e, ConnectorOpError::NotFound(_))),
        (20, |e| matches!(e, ConnectorOpError::AuthFailed(_))),
        (21, |e| matches!(e, ConnectorOpError::Locked(_))),
        (22, |e| matches!(e, ConnectorOpError::AlreadyExists(_))),
        (23, |e| matches!(e, ConnectorOpError::CursorInvalid(_))),
    ];
    for &(code, check) in expected {
        let mut c = Cursor::new(b"x".to_vec());
        let r = ConnectorWriteRequest {
            opaque_key: format!("err_{code}"),
            total_bytes: 1,
            ..ConnectorWriteRequest::default()
        };
        let err = adapter
            .write_object(&r, &mut c, None)
            .expect_err("expected mapped error");
        assert!(check(&err), "status {code} mapped unexpectedly to {err:?}");
    }
}

#[test]
fn drop_order_close_object_before_shutdown_and_dlclose() {
    let dir = TempDir::new().expect("tempdir");
    let trace_path = dir.path().join("teardown.trace");
    let cfg = format!(
        r#"{{"trace_path":"{}","scenario":"seq_only"}}"#,
        trace_path.display()
    );

    let inst = NativeConnectorInstance::load_from_path(
        connector_v1_4_full_cdylib_path(),
        dir.path(),
        cfg.as_bytes(),
        test_governor(),
    )
    .expect("load connector");
    let mut handle = inst
        .open_object("bucket/alpha.txt", &ConnectorOpenOptions::default())
        .expect("open handle");

    // Drop NativeConnectorInstance BEFORE handle — handle keeps LoadedNativePlugin alive!
    drop(inst);

    let mut buf = [0u8; 4];
    let n = handle
        .read_bytes(&mut buf)
        .expect("read still works while handle holds Arc");
    assert_eq!(&buf[..n], b"ABCD");

    // Now drop handle -> must run close_object FIRST, then shutdown, then dlclose.
    drop(handle);

    let trace = std::fs::read_to_string(&trace_path).expect("read trace");
    assert_eq!(trace, "close_object\nshutdown\n");
}

#[test]
fn mock_connector_backend_works_without_cdylib() {
    struct MockHandle(Vec<u8>, usize);
    impl ConnectorRuntimeHandle for MockHandle {
        fn get_object_meta(&mut self) -> Result<ConnectorObjectMeta, ConnectorOpError> {
            Ok(ConnectorObjectMeta {
                total_len: Some(self.0.len() as u64),
                mtime_ns: None,
                supports_random_access: true,
                etag_or_inode: Some(String::from("mock-etag")),
                content_type: Some(String::from("text/plain")),
            })
        }
        fn read_bytes(&mut self, buf: &mut [u8]) -> Result<usize, ConnectorOpError> {
            let rem = &self.0[self.1..];
            let n = rem.len().min(buf.len());
            buf[..n].copy_from_slice(&rem[..n]);
            self.1 += n;
            Ok(n)
        }
        fn read_bytes_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ConnectorOpError> {
            let off = usize::try_from(offset).unwrap_or(self.0.len());
            if off >= self.0.len() {
                return Ok(0);
            }
            let rem = &self.0[off..];
            let n = rem.len().min(buf.len());
            buf[..n].copy_from_slice(&rem[..n]);
            Ok(n)
        }
        fn next_row_batch(&mut self) -> Result<Option<ConnectorRecordBatch>, ConnectorOpError> {
            Ok(None)
        }
    }

    struct MockBackend(ConnectorCapabilities);
    impl ConnectorRuntimeBackend for MockBackend {
        fn capabilities(&self) -> &ConnectorCapabilities {
            &self.0
        }
        fn test_connection(
            &self,
            _cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
        ) -> Result<String, ConnectorOpError> {
            Ok(String::from("mock-ok"))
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
            Ok(Box::new(MockHandle(b"hello-mock".to_vec(), 0)))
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
            Err(ConnectorOpError::Unsupported(String::from("read-only")))
        }
        fn resolve_uri_to_key(&self, uri: &str) -> Result<String, ConnectorOpError> {
            uri.strip_prefix("mem://")
                .map(str::to_owned)
                .ok_or_else(|| ConnectorOpError::NotFound(uri.to_owned()))
        }
    }

    let caps = ConnectorCapabilities {
        cap_flags: ADS_CONNECTOR_CAP_BYTE_READ | ADS_CONNECTOR_CAP_RANDOM_ACCESS,
        max_concurrent_opens: 2,
        uri_schemes: vec![String::from("mem")],
    };
    let adapter = PluginConnectorAdapter::new("mem-src", Arc::new(MockBackend(caps)));
    assert_eq!(adapter.test_connection(None).expect("ok"), "mock-ok");
    let bytes = adapter
        .read_at("mem://obj1", 6, 4)
        .expect("read_at")
        .expect("some");
    assert_eq!(bytes, b"mock");
}

#[test]
fn empty_record_batch_with_cursor_advances_without_terminating() {
    let backend = load_full_connector("{}");
    let adapter = PluginConnectorAdapter::new("mock-src", backend);
    let obj = sample_discovered_object("empty_page");

    // next_row_batch sees empty page + cursor-empty, then bob@example.com + cursor-2, then EOF
    let OpenedObject::RecordStream(mut reader) = adapter
        .open_with_options(&obj, &OpenObjectOptions::default())
        .expect("open empty_page")
    else {
        panic!("expected RecordStream");
    };
    let b1 = reader
        .next_row_batch()
        .expect("empty batch ok")
        .expect("empty batch with cursor must not be None");
    assert_eq!(b1.len(), 0);
    assert_eq!(reader.checkpoint_cursor().as_deref(), Some("cursor-empty"));

    let b2 = reader
        .next_row_batch()
        .expect("second batch ok")
        .expect("second batch present");
    assert_eq!(b2.len(), 1);
    assert_eq!(b2[0][0].value, "bob@example.com");
    assert_eq!(reader.checkpoint_cursor().as_deref(), Some("cursor-2"));
    assert!(reader.next_row_batch().expect("eof").is_none());

    // next_batch skips empty page automatically and yields bob@example.com
    let OpenedObject::RecordStream(mut reader2) = adapter
        .open_with_options(&obj, &OpenObjectOptions::default())
        .expect("open empty_page 2")
    else {
        panic!("expected RecordStream");
    };
    let row = reader2
        .next_batch()
        .expect("next_batch ok")
        .expect("row after empty page");
    assert_eq!(row[0].value, "bob@example.com");
    assert_eq!(reader2.checkpoint_cursor().as_deref(), Some("cursor-2"));
}

#[test]
fn write_object_forbids_retry_after_read_or_without_backup_and_catches_read_cancel_panic() {
    struct CountingEmptyReader(Arc<AtomicUsize>);
    impl Read for CountingEmptyReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(0)
        }
    }

    let adapter = PluginConnectorAdapter::new("mock", load_full_connector("{}"));

    // 1. Even for a 0-byte payload, BUFFER_TOO_SMALL after read() must NOT retry
    let reads = Arc::new(AtomicUsize::new(0));
    let mut reader = CountingEmptyReader(Arc::clone(&reads));
    let req = ConnectorWriteRequest {
        opaque_key: String::from("err_after_read"),
        total_bytes: 0,
        create_backup_copy: true,
        ..ConnectorWriteRequest::default()
    };
    let err = adapter
        .write_object(&req, &mut reader, None)
        .expect_err("BUFFER_TOO_SMALL after read() must fail");
    assert!(matches!(err, ConnectorOpError::Io(_)), "got {err:?}");
    assert_eq!(
        reads.load(Ordering::SeqCst),
        1,
        "must not retry after read()"
    );

    // 2. BUFFER_TOO_SMALL when create_backup_copy == false must NOT retry
    let mut cursor = Cursor::new(b"data".to_vec());
    let no_backup_req = ConnectorWriteRequest {
        opaque_key: String::from("large_backup"),
        total_bytes: 4,
        create_backup_copy: false,
        ..ConnectorWriteRequest::default()
    };
    let err2 = adapter
        .write_object(&no_backup_req, &mut cursor, None)
        .expect_err("retry without create_backup_copy must fail");
    assert!(matches!(err2, ConnectorOpError::Io(_)), "got {err2:?}");

    // 3. Panic inside cancel callback during write_reader_read_cb maps to Cancelled (not Io 255)
    let mut cursor2 = Cursor::new(b"payload".to_vec());
    let cancel_read_req = ConnectorWriteRequest {
        opaque_key: String::from("cancel_during_read"),
        total_bytes: 7,
        ..ConnectorWriteRequest::default()
    };
    assert_eq!(
        adapter.write_object(
            &cancel_read_req,
            &mut cursor2,
            Some(&|| panic!("panic inside read cancel")),
        ),
        Err(ConnectorOpError::Cancelled)
    );
}

#[test]
fn load_verified_rejects_untrusted_connector() {
    let dir = TempDir::new().expect("tempdir");
    let artifact_path = connector_v1_4_full_cdylib_path().to_path_buf();
    let module = RegistryModuleEntry {
        id: String::from("test.connector.v14"),
        kind: PluginKind::Connector,
        abi: PluginAbi::NativeCAbi,
        version: "1.4.0".parse().expect("semver"),
        filename: String::from("libtest_connector_v1_4_full.so"),
        target_triple: ads_plugin_runtime::current_native_target_triple().to_owned(),
        sha256_hex: "0".repeat(64),
        size_bytes: 1,
        requires_core: ">=0.1.0".parse().expect("version req"),
        companions: Vec::new(),
    };
    let untrusted = VerifiedInstalledModule {
        module: module.clone(),
        module_dir: dir.path().to_path_buf(),
        artifact_path: artifact_path.clone(),
        trust_origin: NativeTrustOrigin::Untrusted,
        companion_paths: BTreeMap::new(),
    };
    let err = NativeConnectorInstance::load_verified(&untrusted, b"{}", test_governor())
        .expect_err("untrusted connector must be rejected");
    assert!(
        matches!(err, PluginError::IsolationPolicyViolation(_)),
        "expected IsolationPolicyViolation, got {err:?}"
    );

    let trusted = VerifiedInstalledModule {
        module,
        module_dir: dir.path().to_path_buf(),
        artifact_path,
        trust_origin: NativeTrustOrigin::OfficialRelease,
        companion_paths: BTreeMap::new(),
    };
    let inst = NativeConnectorInstance::load_verified(&trusted, b"{}", test_governor())
        .expect("OfficialRelease connector must load");
    assert_eq!(inst.capabilities().uri_schemes, vec!["mock", "mocks"]);
}

#[test]
fn open_with_options_falls_back_from_random_access_to_sequential() {
    let backend = load_full_connector(r#"{"scenario":"byte_only"}"#);
    let adapter = PluginConnectorAdapter::new("mock-ra", backend);
    let obj = sample_discovered_object("no_ra_obj");

    let opened = adapter
        .open_with_options(&obj, &OpenObjectOptions::default())
        .expect("fallback to sequential");
    let OpenedObject::Sequential(mut seq) = opened else {
        panic!("expected Sequential fallback when meta.supports_random_access == false");
    };
    assert_eq!(seq.known_len(), Some(26));
    let mut buf = Vec::new();
    seq.read_to_end(&mut buf).expect("read");
    assert_eq!(buf, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ");
}

#[test]
fn write_reader_cb_zeroes_buf_and_out_read_and_returns_ads_err_io() {
    struct FailingReader;
    impl Read for FailingReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("disk boom"))
        }
    }

    struct OverflowingReader;
    impl Read for OverflowingReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            Ok(buf.len() + 1)
        }
    }

    struct AssertZeroedReader;
    impl Read for AssertZeroedReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            assert!(
                buf.iter().all(|&b| b == 0),
                "write_reader_read_cb must zero-initialize out_buf before creating &mut [u8]"
            );
            Ok(0)
        }
    }

    let adapter = PluginConnectorAdapter::new("mock", load_full_connector("{}"));

    // 1. Failing reader -> C receives ADS_ERR_IO (11) with *out_read == 0
    let mut failing = FailingReader;
    let req_err = ConnectorWriteRequest {
        opaque_key: String::from("check_read_io_err"),
        total_bytes: 16,
        ..ConnectorWriteRequest::default()
    };
    let err = adapter
        .write_object(&req_err, &mut failing, None)
        .expect_err("failing reader must fail");
    assert!(
        matches!(&err, ConnectorOpError::Io(msg) if msg.contains("disk boom")),
        "expected Io(disk boom), got {err:?}"
    );

    // 2. Reader returning n > max_bytes -> C receives ADS_ERR_IO (11) with *out_read == 0
    let mut overflowing = OverflowingReader;
    let err2 = adapter
        .write_object(&req_err, &mut overflowing, None)
        .expect_err("n > max_bytes must fail");
    assert!(
        matches!(&err2, ConnectorOpError::Io(msg) if msg.contains("max_bytes")),
        "expected Io(max_bytes), got {err2:?}"
    );

    // 3. Uninitialized (0xCC-filled) C buffer is zeroed before Read::read observes it
    let mut assert_zeroed = AssertZeroedReader;
    let req_zero = ConnectorWriteRequest {
        opaque_key: String::from("check_read_buf_zeroed"),
        total_bytes: 0,
        ..ConnectorWriteRequest::default()
    };
    adapter
        .write_object(&req_zero, &mut assert_zeroed, None)
        .expect("zero-initialized buffer check must pass");
}

#[test]
fn discover_rejects_truncated_object_struct_size() {
    let backend = load_full_connector(r#"{"scenario":"truncated_discover_obj"}"#);
    let err = backend
        .discover(&ConnectorDiscoverContext::default(), &|| false, &mut |_| {
            true
        })
        .expect_err("truncated AdsDiscoveredObjectV1 must be rejected");
    assert!(
        matches!(err, ConnectorOpError::InvalidArgument(_)),
        "expected InvalidArgument, got {err:?}"
    );
}

#[test]
fn write_object_preserves_some_empty_etag_and_handles_utf8_truncated_tail() {
    let adapter = PluginConnectorAdapter::new("mock", load_full_connector("{}"));

    // F4: Some("") passes non-NULL pointer with len == 0; None passes NULL with len == 0
    let mut c1 = Cursor::new(Vec::new());
    let empty_etag_req = ConnectorWriteRequest {
        opaque_key: String::from("check_empty_etag"),
        total_bytes: 0,
        expected_etag: Some(String::new()),
        ..ConnectorWriteRequest::default()
    };
    let r1 = adapter
        .write_object(&empty_etag_req, &mut c1, None)
        .expect("Some(\"\") must pass non-NULL pointer");
    assert_eq!(r1.new_etag.as_deref(), Some("empty-etag-ok"));

    let mut c2 = Cursor::new(Vec::new());
    let none_etag_req = ConnectorWriteRequest {
        opaque_key: String::from("check_none_etag"),
        total_bytes: 0,
        expected_etag: None,
        ..ConnectorWriteRequest::default()
    };
    let r2 = adapter
        .write_object(&none_etag_req, &mut c2, None)
        .expect("None must pass NULL pointer");
    assert_eq!(r2.new_etag.as_deref(), Some("none-etag-ok"));

    // F3: Truncated UTF-8 tail at end drops incomplete trailing bytes instead of failing post-commit
    let mut c3 = Cursor::new(b"ok".to_vec());
    let utf8_trunc_req = ConnectorWriteRequest {
        opaque_key: String::from("truncate_etag_utf8"),
        total_bytes: 2,
        ..ConnectorWriteRequest::default()
    };
    let r3 = adapter
        .write_object(&utf8_trunc_req, &mut c3, None)
        .expect("truncated UTF-8 tail must trim incomplete trailing codepoint");
    assert!(r3.new_etag_truncated);
    assert_eq!(r3.new_etag.as_deref(), Some("etag-"));

    // F3: Invalid UTF-8 byte in the middle is still rejected
    let mut c4 = Cursor::new(b"ok".to_vec());
    let invalid_mid_req = ConnectorWriteRequest {
        opaque_key: String::from("invalid_etag_mid"),
        total_bytes: 2,
        ..ConnectorWriteRequest::default()
    };
    let err = adapter
        .write_object(&invalid_mid_req, &mut c4, None)
        .expect_err("invalid byte in middle of new_etag must fail");
    assert!(
        matches!(err, ConnectorOpError::InvalidArgument(_)),
        "expected InvalidArgument, got {err:?}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn file_object_connector_without_fetch_locator_slice_resolves_file_byte_range_and_supports() {
    use ads_mask::MaskConfig;
    use ads_reveal::{
        InMemoryDetectorCatalog, LedgerMasterKey, ResolveLocatorRequest, ResolveOutcome,
        SpanVerifyStatus, UserSigBoundary, UserSignatureSpec, resolve_with_source_provider,
    };
    use ads_types::NORMALIZER_VERSION_V1;
    use std::path::Path;

    struct RaFileHandle {
        data: Vec<u8>,
        max_chunk: usize,
    }
    impl ConnectorRuntimeHandle for RaFileHandle {
        fn get_object_meta(&mut self) -> Result<ConnectorObjectMeta, ConnectorOpError> {
            Ok(ConnectorObjectMeta {
                total_len: Some(self.data.len() as u64),
                mtime_ns: None,
                supports_random_access: true,
                etag_or_inode: None,
                content_type: Some(String::from("text/plain")),
            })
        }
        fn read_bytes(&mut self, _buf: &mut [u8]) -> Result<usize, ConnectorOpError> {
            Ok(0)
        }
        fn read_bytes_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ConnectorOpError> {
            let off = usize::try_from(offset).unwrap_or(self.data.len());
            if off >= self.data.len() {
                return Ok(0);
            }
            let rem = &self.data[off..];
            let n = rem.len().min(buf.len()).min(self.max_chunk);
            buf[..n].copy_from_slice(&rem[..n]);
            Ok(n)
        }
        fn next_row_batch(&mut self) -> Result<Option<ConnectorRecordBatch>, ConnectorOpError> {
            Ok(None)
        }
    }

    struct FileObjectBackend {
        caps: ConnectorCapabilities,
        data: Vec<u8>,
        max_chunk: usize,
    }
    impl ConnectorRuntimeBackend for FileObjectBackend {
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
            Ok(Box::new(RaFileHandle {
                data: self.data.clone(),
                max_chunk: self.max_chunk,
            }))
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
            Err(ConnectorOpError::Unsupported(String::from("ro")))
        }
        fn resolve_uri_to_key(&self, uri: &str) -> Result<String, ConnectorOpError> {
            uri.strip_prefix("s3://")
                .map(str::to_owned)
                .ok_or_else(|| ConnectorOpError::NotFound(uri.to_owned()))
        }
    }

    let payload = b"prefix padding before SECRET-TOKEN-9999 trailing context bytes".to_vec();
    let start = 22u64;
    let end = 39u64;
    assert_eq!(&payload[22..39], b"SECRET-TOKEN-9999");

    let file_loc = Locator {
        source_uri: String::from("s3://bucket/doc.txt"),
        segments: vec![LocatorSegment::FileByteRange { start, end }],
    };
    let db_loc = Locator {
        source_uri: String::from("s3://bucket/doc.txt"),
        segments: vec![LocatorSegment::DbRecord {
            schema: None,
            table: String::from("t"),
            row_locator: String::from("1"),
            column: String::from("c"),
            byte_range: None,
        }],
    };

    // Seq-only connector without fetch_locator_slice or RANDOM_ACCESS must NOT promise FileByteRange
    let seq_adapter = PluginConnectorAdapter::new(
        "s3-seq",
        Arc::new(FileObjectBackend {
            caps: ConnectorCapabilities {
                cap_flags: ADS_CONNECTOR_CAP_BYTE_READ,
                max_concurrent_opens: 2,
                uri_schemes: vec![String::from("s3")],
            },
            data: payload.clone(),
            max_chunk: 64,
        }),
    );
    assert!(!seq_adapter.supports("s3://bucket/doc.txt", &file_loc));
    assert!(matches!(
        seq_adapter.read_locator_slice("s3://bucket/doc.txt", &file_loc, 8),
        Err(SourceProviderError::UnsupportedLocator)
    ));

    // RandomAccess file_object connector without fetch_locator_slice (returning 3-byte short reads!)
    let ra_adapter = PluginConnectorAdapter::new(
        "s3-ra",
        Arc::new(FileObjectBackend {
            caps: ConnectorCapabilities {
                cap_flags: ADS_CONNECTOR_CAP_BYTE_READ | ADS_CONNECTOR_CAP_RANDOM_ACCESS,
                max_concurrent_opens: 2,
                uri_schemes: vec![String::from("s3")],
            },
            data: payload.clone(),
            max_chunk: 3,
        }),
    );
    assert!(ra_adapter.supports("s3://bucket/doc.txt", &file_loc));
    assert!(!ra_adapter.supports("s3://bucket/doc.txt", &db_loc));

    // F14: read_at loops over 3-byte short reads to return all 10 bytes
    let partial_read = ra_adapter
        .read_at("s3://bucket/doc.txt", 22, 10)
        .expect("read_at")
        .expect("some");
    assert_eq!(partial_read, b"SECRET-TOK");

    // F11: read_locator_slice computes window with context_bytes, base_offset, and total_len
    let slice = ra_adapter
        .read_locator_slice("s3://bucket/doc.txt", &file_loc, 7)
        .expect("read_locator_slice via random access");
    assert_eq!(slice.base_offset, 15);
    assert_eq!(slice.total_len, Some(payload.len() as u64));
    assert_eq!(&*slice.bytes, &payload[15..46]);

    // F11 end-to-end via resolve_with_source_provider
    let mut catalog = InMemoryDetectorCatalog::new();
    catalog.insert_user_signature(UserSignatureSpec {
        key: String::from("user.secret_token"),
        literal: String::from("SECRET-TOKEN-9999"),
        boundary_mode: UserSigBoundary::WholeWord,
        case_insensitive: false,
        mask_default: MaskConfig::default(),
    });
    let key = LedgerMasterKey::from_bytes([0x42; 32]);
    let hmac = key.compute_value_hmac(
        "user.secret_token",
        NORMALIZER_VERSION_V1,
        b"SECRET-TOKEN-9999",
    );
    let mut req = ResolveLocatorRequest::new(
        Path::new("unused"),
        &file_loc,
        "user.secret_token",
        *key.key_id(),
        hmac,
    );
    req.context_radius_chars = 8;
    let outcome = resolve_with_source_provider(
        Some(&ra_adapter),
        "s3://bucket/doc.txt",
        &req,
        &catalog,
        &key,
    );
    match outcome {
        ResolveOutcome::Resolved(span) => {
            assert_eq!(span.status, SpanVerifyStatus::Verified);
            assert_eq!(&*span.matched_value, "SECRET-TOKEN-9999");
        }
        other => panic!("expected ResolveOutcome::Resolved, got {other:?}"),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn adapter_unsupported_maps_to_none_ra_fallback_and_fast_scan_max_bytes() {
    use ads_plugin_runtime::ConnectorOpenMode;
    use std::sync::Mutex;

    struct DummyHandle {
        data: Vec<u8>,
        pos: usize,
        unsupported_meta: bool,
    }
    impl ConnectorRuntimeHandle for DummyHandle {
        fn get_object_meta(&mut self) -> Result<ConnectorObjectMeta, ConnectorOpError> {
            if self.unsupported_meta {
                return Err(ConnectorOpError::Unsupported(String::from("no meta")));
            }
            Ok(ConnectorObjectMeta {
                total_len: Some(self.data.len() as u64),
                mtime_ns: None,
                supports_random_access: false,
                etag_or_inode: None,
                content_type: None,
            })
        }
        fn read_bytes(&mut self, buf: &mut [u8]) -> Result<usize, ConnectorOpError> {
            let rem = &self.data[self.pos..];
            let n = rem.len().min(buf.len());
            buf[..n].copy_from_slice(&rem[..n]);
            self.pos += n;
            Ok(n)
        }
        fn read_bytes_at(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize, ConnectorOpError> {
            Err(ConnectorOpError::Unsupported(String::from("no ra")))
        }
        fn next_row_batch(&mut self) -> Result<Option<ConnectorRecordBatch>, ConnectorOpError> {
            Ok(None)
        }
    }

    struct FallbackBackend {
        caps: ConnectorCapabilities,
        recorded_opts: Mutex<Vec<(ConnectorOpenMode, u64)>>,
        unsupported_all_opens: bool,
        unsupported_meta: bool,
    }
    impl ConnectorRuntimeBackend for FallbackBackend {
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
            opts: &ConnectorOpenOptions,
        ) -> Result<Box<dyn ConnectorRuntimeHandle>, ConnectorOpError> {
            self.recorded_opts
                .lock()
                .unwrap()
                .push((opts.mode, opts.fast_scan_max_bytes));
            if self.unsupported_all_opens || opts.mode == ConnectorOpenMode::RandomAccess {
                return Err(ConnectorOpError::Unsupported(String::from(
                    "ra unsupported",
                )));
            }
            Ok(Box::new(DummyHandle {
                data: b"seq-fallback".to_vec(),
                pos: 0,
                unsupported_meta: self.unsupported_meta,
            }))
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
            Err(ConnectorOpError::Unsupported(String::from("ro")))
        }
        fn resolve_uri_to_key(&self, uri: &str) -> Result<String, ConnectorOpError> {
            Ok(uri.to_owned())
        }
    }

    let caps = ConnectorCapabilities {
        cap_flags: ADS_CONNECTOR_CAP_BYTE_READ | ADS_CONNECTOR_CAP_RANDOM_ACCESS,
        max_concurrent_opens: 2,
        uri_schemes: vec![String::from("mem")],
    };

    // F12: open_object(RandomAccess) -> Unsupported falls back to BYTE_READ & propagates fast_scan_max_bytes
    let backend = Arc::new(FallbackBackend {
        caps: caps.clone(),
        recorded_opts: Mutex::new(Vec::new()),
        unsupported_all_opens: false,
        unsupported_meta: false,
    });
    let adapter = PluginConnectorAdapter::new(
        "mem",
        Arc::clone(&backend) as Arc<dyn ConnectorRuntimeBackend>,
    );
    let obj = sample_discovered_object("k1");
    let opened = adapter
        .open_with_options(
            &obj,
            &OpenObjectOptions {
                resume_cursor: None,
                read_plan: ReadPlan::FastScan {
                    seed: 7,
                    num_windows: 4,
                    window_size: 1024,
                },
                cancel: None,
            },
        )
        .expect("RandomAccess Unsupported must fall back to BYTE_READ");
    let OpenedObject::Sequential(mut seq) = opened else {
        panic!("expected Sequential");
    };
    let mut out = Vec::new();
    seq.read_to_end(&mut out).expect("read");
    assert_eq!(out, b"seq-fallback");
    assert_eq!(
        *backend.recorded_opts.lock().unwrap(),
        vec![
            (ConnectorOpenMode::RandomAccess, 4096),
            (ConnectorOpenMode::Read, 4096),
        ]
    );

    // F2: Unsupported from open_object or get_object_meta maps to Ok(None) in content_len and open_sequential
    let unsup_open = PluginConnectorAdapter::new(
        "mem",
        Arc::new(FallbackBackend {
            caps: caps.clone(),
            recorded_opts: Mutex::new(Vec::new()),
            unsupported_all_opens: true,
            unsupported_meta: false,
        }),
    );
    assert_eq!(unsup_open.content_len("mem://k1").expect("ok"), None);
    assert!(
        unsup_open
            .open_sequential("mem://k1")
            .expect("ok")
            .is_none()
    );

    let unsup_meta = PluginConnectorAdapter::new(
        "mem",
        Arc::new(FallbackBackend {
            caps: ConnectorCapabilities {
                cap_flags: ADS_CONNECTOR_CAP_BYTE_READ,
                max_concurrent_opens: 2,
                uri_schemes: vec![String::from("mem")],
            },
            recorded_opts: Mutex::new(Vec::new()),
            unsupported_all_opens: false,
            unsupported_meta: true,
        }),
    );
    assert_eq!(unsup_meta.content_len("mem://k1").expect("ok"), None);
    assert!(
        unsup_meta
            .open_sequential("mem://k1")
            .expect("ok")
            .is_none()
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn record_batch_reader_delays_cursor_until_buffered_batch_drained() {
    use ads_extract::OwnedRecordField;
    use ads_plugin::ADS_CONNECTOR_CAP_RECORD_STREAM;
    use std::collections::VecDeque;

    struct MultiRowHandle {
        batches: VecDeque<ConnectorRecordBatch>,
    }
    impl ConnectorRuntimeHandle for MultiRowHandle {
        fn get_object_meta(&mut self) -> Result<ConnectorObjectMeta, ConnectorOpError> {
            Ok(ConnectorObjectMeta::default())
        }
        fn read_bytes(&mut self, _buf: &mut [u8]) -> Result<usize, ConnectorOpError> {
            Ok(0)
        }
        fn read_bytes_at(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize, ConnectorOpError> {
            Ok(0)
        }
        fn next_row_batch(&mut self) -> Result<Option<ConnectorRecordBatch>, ConnectorOpError> {
            Ok(self.batches.pop_front())
        }
    }

    struct MultiRowBackend;
    impl ConnectorRuntimeBackend for MultiRowBackend {
        fn capabilities(&self) -> &ConnectorCapabilities {
            static CAPS: std::sync::OnceLock<ConnectorCapabilities> = std::sync::OnceLock::new();
            CAPS.get_or_init(|| ConnectorCapabilities {
                cap_flags: ADS_CONNECTOR_CAP_RECORD_STREAM,
                max_concurrent_opens: 1,
                uri_schemes: vec![String::from("db")],
            })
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
            let row = |val: &str| {
                vec![OwnedRecordField {
                    name: String::from("v"),
                    value: val.to_owned(),
                    locator_segments: Vec::new(),
                    offset_map: None,
                }]
            };
            let mut batches = VecDeque::new();
            batches.push_back(ConnectorRecordBatch {
                rows: vec![row("r1"), row("r2"), row("r3")],
                cursor: Some(String::from("cursor-after-3")),
            });
            batches.push_back(ConnectorRecordBatch {
                rows: vec![row("r4"), row("r5")],
                cursor: Some(String::from("cursor-after-5")),
            });
            Ok(Box::new(MultiRowHandle { batches }))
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
            Err(ConnectorOpError::Unsupported(String::from("ro")))
        }
        fn resolve_uri_to_key(&self, uri: &str) -> Result<String, ConnectorOpError> {
            Ok(uri.to_owned())
        }
    }

    let adapter = PluginConnectorAdapter::new("db", Arc::new(MultiRowBackend));
    let OpenedObject::RecordStream(mut reader) = adapter
        .open_with_options(
            &sample_discovered_object("t"),
            &OpenObjectOptions::default(),
        )
        .expect("open record stream")
    else {
        panic!("expected RecordStream");
    };

    assert_eq!(reader.checkpoint_cursor(), None);
    assert_eq!(reader.next_batch().unwrap().unwrap()[0].value, "r1");
    assert_eq!(
        reader.checkpoint_cursor(),
        None,
        "mid-batch 1 must not advance cursor"
    );
    assert_eq!(reader.next_batch().unwrap().unwrap()[0].value, "r2");
    assert_eq!(
        reader.checkpoint_cursor(),
        None,
        "mid-batch 1 must not advance cursor"
    );
    assert_eq!(reader.next_batch().unwrap().unwrap()[0].value, "r3");
    assert_eq!(
        reader.checkpoint_cursor().as_deref(),
        Some("cursor-after-3"),
        "draining last row of batch 1 must advance cursor"
    );

    assert_eq!(reader.next_batch().unwrap().unwrap()[0].value, "r4");
    assert_eq!(
        reader.checkpoint_cursor().as_deref(),
        Some("cursor-after-3"),
        "mid-batch 2 must keep batch 1 cursor"
    );
    assert_eq!(reader.next_batch().unwrap().unwrap()[0].value, "r5");
    assert_eq!(
        reader.checkpoint_cursor().as_deref(),
        Some("cursor-after-5"),
        "draining last row of batch 2 must advance cursor"
    );
    assert!(reader.next_batch().unwrap().is_none());
    assert_eq!(
        reader.checkpoint_cursor().as_deref(),
        Some("cursor-after-5")
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn sdk_random_access_connector_prefers_random_access_over_fetch_locator_slice_and_rejects_db_record()
 {
    use std::sync::atomic::AtomicUsize;

    struct RaHandle {
        data: Vec<u8>,
        handle_supports_ra: bool,
    }
    impl ConnectorRuntimeHandle for RaHandle {
        fn get_object_meta(&mut self) -> Result<ConnectorObjectMeta, ConnectorOpError> {
            Ok(ConnectorObjectMeta {
                total_len: Some(self.data.len() as u64),
                mtime_ns: None,
                supports_random_access: self.handle_supports_ra,
                etag_or_inode: None,
                content_type: Some(String::from("text/plain")),
            })
        }
        fn read_bytes(&mut self, _buf: &mut [u8]) -> Result<usize, ConnectorOpError> {
            Ok(0)
        }
        fn read_bytes_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ConnectorOpError> {
            let off = usize::try_from(offset).unwrap_or(self.data.len());
            if off >= self.data.len() {
                return Ok(0);
            }
            let n = (self.data.len() - off).min(buf.len());
            buf[..n].copy_from_slice(&self.data[off..off + n]);
            Ok(n)
        }
        fn next_row_batch(&mut self) -> Result<Option<ConnectorRecordBatch>, ConnectorOpError> {
            Ok(None)
        }
    }

    struct SdkFileObjectBackend {
        caps: ConnectorCapabilities,
        data: Vec<u8>,
        handle_supports_ra: bool,
        fetch_calls: Arc<AtomicUsize>,
    }
    impl ConnectorRuntimeBackend for SdkFileObjectBackend {
        fn capabilities(&self) -> &ConnectorCapabilities {
            &self.caps
        }
        fn supports_fetch_locator_slice(&self) -> bool {
            // Mirrors SDK plugins that export a stub `fetch_locator_slice` symbol.
            true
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
            Ok(Box::new(RaHandle {
                data: self.data.clone(),
                handle_supports_ra: self.handle_supports_ra,
            }))
        }
        fn fetch_locator_slice(
            &self,
            _uri: &str,
            _segments_json: &[u8],
        ) -> Result<Option<Vec<u8>>, ConnectorOpError> {
            self.fetch_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Some(b"fallback-slice".to_vec()))
        }
        fn write_object(
            &self,
            _req: &ConnectorWriteRequest,
            _reader: &mut (dyn Read + Send),
            _cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
        ) -> Result<ConnectorWriteResult, ConnectorOpError> {
            Err(ConnectorOpError::Unsupported(String::from("ro")))
        }
        fn resolve_uri_to_key(&self, uri: &str) -> Result<String, ConnectorOpError> {
            uri.strip_prefix("s3://")
                .map(str::to_owned)
                .ok_or_else(|| ConnectorOpError::NotFound(uri.to_owned()))
        }
    }

    let file_loc = Locator {
        source_uri: String::from("s3://bucket/doc.txt"),
        segments: vec![LocatorSegment::FileByteRange { start: 4, end: 10 }],
    };
    let db_loc = Locator {
        source_uri: String::from("s3://bucket/doc.txt"),
        segments: vec![LocatorSegment::DbRecord {
            schema: None,
            table: String::from("t"),
            row_locator: String::from("1"),
            column: String::from("c"),
            byte_range: None,
        }],
    };

    let fetch_calls = Arc::new(AtomicUsize::new(0));
    let adapter = PluginConnectorAdapter::new(
        "sdk-s3",
        Arc::new(SdkFileObjectBackend {
            caps: ConnectorCapabilities {
                cap_flags: ADS_CONNECTOR_CAP_BYTE_READ | ADS_CONNECTOR_CAP_RANDOM_ACCESS,
                max_concurrent_opens: 2,
                uri_schemes: vec![String::from("s3")],
            },
            data: b"0123SECRET6789".to_vec(),
            handle_supports_ra: true,
            fetch_calls: Arc::clone(&fetch_calls),
        }),
    );

    assert!(adapter.supports("s3://bucket/doc.txt", &file_loc));
    assert!(
        !adapter.supports("s3://bucket/doc.txt", &db_loc),
        "file_object connector without RECORD_STREAM must not claim DbRecord locators"
    );
    assert!(
        matches!(
            adapter.read_locator_slice("s3://bucket/doc.txt", &db_loc, 2),
            Err(SourceProviderError::UnsupportedLocator)
        ),
        "direct read_locator_slice on DbRecord without RECORD_STREAM must return UnsupportedLocator"
    );
    assert_eq!(
        fetch_calls.load(Ordering::SeqCst),
        0,
        "DbRecord without RECORD_STREAM must not invoke fetch_locator_slice"
    );

    let slice = adapter
        .read_locator_slice("s3://bucket/doc.txt", &file_loc, 2)
        .expect("random access slice");
    assert_eq!(
        fetch_calls.load(Ordering::SeqCst),
        0,
        "read_locator_slice must prefer random access and avoid calling fetch_locator_slice"
    );
    assert_eq!(slice.base_offset, 2);
    assert_eq!(&*slice.bytes, b"23SECRET67");

    // When random access reports UnsupportedLocator on the handle, fall back to fetch_locator_slice.
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let fallback_adapter = PluginConnectorAdapter::new(
        "sdk-s3-fallback",
        Arc::new(SdkFileObjectBackend {
            caps: ConnectorCapabilities {
                cap_flags: ADS_CONNECTOR_CAP_BYTE_READ | ADS_CONNECTOR_CAP_RANDOM_ACCESS,
                max_concurrent_opens: 2,
                uri_schemes: vec![String::from("s3")],
            },
            data: b"0123SECRET6789".to_vec(),
            handle_supports_ra: false,
            fetch_calls: Arc::clone(&fallback_calls),
        }),
    );
    let fallback_slice = fallback_adapter
        .read_locator_slice("s3://bucket/doc.txt", &file_loc, 2)
        .expect("fallback fetch_locator_slice");
    assert_eq!(fallback_calls.load(Ordering::SeqCst), 1);
    assert_eq!(&*fallback_slice.bytes, b"fallback-slice");
}

// ---------------------------------------------------------------------------
// Connector ABI v1.5 Integration Tests
// ---------------------------------------------------------------------------

fn load_v15_connector(cfg_json: &str) -> Arc<NativeConnectorInstance> {
    let dir = TempDir::new().expect("tempdir");
    let inst = NativeConnectorInstance::load_from_path(
        connector_v1_5_full_cdylib_path(),
        dir.path(),
        cfg_json.as_bytes(),
        test_governor(),
    )
    .expect("load full v1.5 connector");
    Arc::new(inst)
}

#[test]
fn v1_4_connector_loaded_via_v1_5_validator_fails_closed_for_v1_5_features() {
    let backend = load_full_connector("{}");
    assert!(!backend.capabilities().supports_list_children());
    assert!(!backend.capabilities().supports_multi_root());

    // list_children on v1.4 plugin returns Unsupported
    let err = backend
        .list_children(&ConnectorListRequest::default(), None)
        .expect_err("v1.4 plugin must reject list_children");
    assert!(
        matches!(err, ConnectorOpError::Unsupported(_)),
        "expected Unsupported, got {err:?}"
    );

    // discover with non-empty selected_roots on v1.4 plugin fails closed with Unsupported
    let ctx = ConnectorDiscoverContext {
        selected_roots: vec![String::from("hr/")],
        ..ConnectorDiscoverContext::default()
    };
    let err = backend
        .discover(&ctx, &|| false, &mut |_| true)
        .expect_err("v1.4 plugin without CAP_MULTI_ROOT must fail closed");
    assert!(
        matches!(err, ConnectorOpError::Unsupported(_)),
        "expected Unsupported, got {err:?}"
    );
}

#[test]
fn v1_5_connector_list_children_pagination_cancel_and_limits() {
    let backend = load_v15_connector("{}");
    assert!(backend.capabilities().supports_list_children());
    assert!(backend.capabilities().supports_multi_root());

    let adapter = PluginConnectorAdapter::new("mock15", backend);

    // Page 1 (page_size = 0 normalizes to 200)
    let page1 = adapter
        .list_children(&ConnectorListRequest::default(), None)
        .expect("list_children page 1");
    assert_eq!(page1.entries.len(), 2);
    assert_eq!(page1.entries[0].kind, ConnectorChildKind::Dir);
    assert_eq!(
        page1.entries[0].has_children_hint,
        ConnectorHasChildrenHint::True
    );
    assert_eq!(page1.entries[0].item_count_hint, Some(10));
    assert_eq!(page1.entries[0].opaque_key, "hr/");
    assert_eq!(page1.entries[1].opaque_key, "finance/");
    assert_eq!(page1.next_cursor.as_deref(), Some("page2"));
    assert!(page1.truncated);

    // Page 2 via cursor
    let page2 = adapter
        .list_children(
            &ConnectorListRequest {
                cursor: page1.next_cursor,
                ..ConnectorListRequest::default()
            },
            None,
        )
        .expect("list_children page 2");
    assert_eq!(page2.entries.len(), 1);
    assert_eq!(page2.entries[0].kind, ConnectorChildKind::File);
    assert_eq!(
        page2.entries[0].has_children_hint,
        ConnectorHasChildrenHint::False
    );
    assert_eq!(page2.entries[0].size_bytes, Some(1234));
    assert_eq!(page2.entries[0].opaque_key, "notes.txt");
    assert!(!page2.truncated);
    assert!(page2.next_cursor.is_none());

    // Cancellation before FFI call
    let cancel_flag = AtomicBool::new(true);
    let cancel_fn = || cancel_flag.load(Ordering::SeqCst);
    let err = adapter
        .list_children(&ConnectorListRequest::default(), Some(&cancel_fn))
        .expect_err("cancelled list_children must fail");
    assert_eq!(err, ConnectorOpError::Cancelled);

    // Mid-call cancellation via BorrowedCancelCtx inside the C plugin
    let cancel_calls = AtomicUsize::new(0);
    let mid_cancel = || cancel_calls.fetch_add(1, Ordering::SeqCst) >= 1;
    let err = adapter
        .list_children(&ConnectorListRequest::default(), Some(&mid_cancel))
        .expect_err("mid-call BorrowedCancelCtx cancellation must fail");
    assert_eq!(err, ConnectorOpError::Cancelled);
    assert!(cancel_calls.load(Ordering::SeqCst) >= 2);

    // Overflow protection: plugin emits 2 entries + next_cursor="page2" while page_size=1;
    // host must cap at 1 entry, set truncated=true, and drop next_cursor to avoid skipping entry #2.
    let overflow_page = adapter
        .list_children(
            &ConnectorListRequest {
                page_size: 1,
                ..ConnectorListRequest::default()
            },
            None,
        )
        .expect("overflow page");
    assert_eq!(overflow_page.entries.len(), 1);
    assert!(overflow_page.truncated);
    assert!(
        overflow_page.next_cursor.is_none(),
        "overflowed page must drop next_cursor to prevent skipping dropped entries"
    );

    // page_size = 1500 -> InvalidArgument
    let err = adapter
        .list_children(
            &ConnectorListRequest {
                page_size: 1500,
                ..ConnectorListRequest::default()
            },
            None,
        )
        .expect_err("page_size > 1000 must fail");
    assert!(matches!(err, ConnectorOpError::InvalidArgument(_)));

    // cursor > 4 KiB -> InvalidArgument
    let err = adapter
        .list_children(
            &ConnectorListRequest {
                cursor: Some("x".repeat(4097)),
                ..ConnectorListRequest::default()
            },
            None,
        )
        .expect_err("cursor > 4096 must fail");
    assert!(matches!(err, ConnectorOpError::InvalidArgument(_)));

    // Traversal in parent_key -> InvalidArgument
    let err = adapter
        .list_children(
            &ConnectorListRequest {
                parent_key: Some(String::from("../etc")),
                ..ConnectorListRequest::default()
            },
            None,
        )
        .expect_err("traversal parent_key must fail");
    assert!(matches!(err, ConnectorOpError::InvalidArgument(_)));
}

#[test]
#[allow(clippy::too_many_lines)]
fn v1_5_connector_selected_roots_fail_closed_subsumption_and_traversal_rejection() {
    // 1. Fail-closed when plugin does not advertise CAP_MULTI_ROOT
    let no_multi = load_v15_connector(r#"{"no_multi_root":true}"#);
    assert!(!no_multi.capabilities().supports_multi_root());
    let ctx = ConnectorDiscoverContext {
        selected_roots: vec![String::from("hr/")],
        ..ConnectorDiscoverContext::default()
    };
    let err = no_multi
        .discover(&ctx, &|| false, &mut |_| true)
        .expect_err("must fail closed without CAP_MULTI_ROOT");
    assert!(matches!(err, ConnectorOpError::Unsupported(_)));

    // 2. Subsumption: ["hr/", "hr/2026/"] -> ["hr/"] passed to plugin
    let backend = load_v15_connector("{}");
    let mut captured_keys = Vec::new();
    let ctx_subsume = ConnectorDiscoverContext {
        selected_roots: vec![String::from("hr/"), String::from("hr/2026/")],
        ..ConnectorDiscoverContext::default()
    };
    backend
        .discover(&ctx_subsume, &|| false, &mut |ev| {
            if let DiscoveryEvent::Object(o) = ev {
                captured_keys.push(o.opaque_key);
            }
            true
        })
        .expect("discover with subsumed roots");
    assert_eq!(captured_keys, vec![r#"["hr/"]"#]);

    // 3. Segment boundary: ["corp/hr", "corp/hr2"] MUST preserve both
    captured_keys.clear();
    let ctx_boundary = ConnectorDiscoverContext {
        selected_roots: vec![String::from("corp/hr"), String::from("corp/hr2")],
        ..ConnectorDiscoverContext::default()
    };
    backend
        .discover(&ctx_boundary, &|| false, &mut |ev| {
            if let DiscoveryEvent::Object(o) = ev {
                captured_keys.push(o.opaque_key);
            }
            true
        })
        .expect("discover with sibling prefix roots");
    assert_eq!(captured_keys, vec![r#"["corp/hr","corp/hr2"]"#]);

    // 4. Child-before-parent subsumption and DB JSON keys preserved
    let norm = validate_and_normalize_selected_roots(&[
        String::from("hr/2026/q1"),
        String::from("hr/"),
        String::from(r#"{"schema":"public","table":"users"}"#),
    ])
    .expect("valid roots");
    assert_eq!(
        norm,
        vec![
            String::from("hr/"),
            String::from(r#"{"schema":"public","table":"users"}"#),
        ]
    );

    // 5. Reject traversal, backslash, percent-encoding, multi-layer encoding, fake JSON prefix,
    //    URI schemes, NUL/CRLF, drive/UNC
    let bad_roots = [
        "",
        "../finance",
        r"..\finance",
        "hr/../secret",
        "%2e%2e/x",
        "%2E%2E/x",
        "%252e%252e/x",
        "%25%32%35%25%33%32%25%33%35%25%33%32%25%36%35%25%32%35%25%33%32%25%33%35%25%33%32%25%36%35/x",
        "{GUID}/../secret",
        "{https://evil.host/x",
        r"{C:\Windows",
        "hr%2fsecret",
        "hr%5csecret",
        "https://evil.host/x",
        "http://evil.host/x",
        "file:///etc/passwd",
        "smb://server/share",
        "hr/\0bad",
        "hr/\r\nbad",
        r#"{"schema":"hr\u0000x"}"#,
        r#"{"table":"t\n1"}"#,
        r#"{"k\r":"v"}"#,
        r"C:\Windows\System32",
        "C:/Windows/System32",
        r"\\server\share",
        "//server/share",
        r#" {"bucket":"other-bucket","host":"169.254.169.254"}"#,
        "\t{\"database\":\"other_db\"}",
        r#"{"database":"prod"} "#,
        // Round 1 audit regressions:
        "   ",
        "\t  ",
        "hr//secret",
        "a/b//c",
        "/C:/Windows/System32",
        "///D:/secret",
        " C:/Windows/System32",
        "\tC:/Windows",
        "hr/%ff/bad",
        "hr/%c0%af/bad",
        // Duplicate JSON keys (top-level & nested)
        r#"{"schema":"a\u0000","schema":"safe"}"#,
        r#"{"schema":"public","nested":{"k":"1","k":"2"}}"#,
        // Forbidden JSON keys (case-insensitive)
        r#"{"endpoint":"internal"}"#,
        r#"{"HOST":"169.254.169.254"}"#,
        r#"{"Password":"secret"}"#,
        r#"{"dsn":"pg"}"#,
        r#"{"nested":{"Credentials":"x"}}"#,
        r#"{"api_key":"abc"}"#,
        // URI scheme in JSON string value or key
        r#"{"schema":"https://evil.host/x"}"#,
        r#"{"items":["smb://server/share"]}"#,
        r#"{"https://evil.host/x":"v"}"#,
        // Percent-encoded JSON object smuggling
        "%7B%22host%22%3A%22evil%22%7D",
        "%257B%2522schema%2522%253A%2522public%2522%257D",
    ];
    for bad in bad_roots {
        let err = validate_and_normalize_selected_roots(&[String::from(bad)])
            .expect_err(&format!("expected rejection for bad root: {bad:?}"));
        assert!(
            matches!(err, ConnectorOpError::InvalidArgument(_)),
            "expected InvalidArgument for {bad:?}, got {err:?}"
        );
    }

    // Excessive nested percent-encoding (> 16 iterations) must be rejected
    let mut deeply_encoded = String::from("a");
    for _ in 0..17 {
        deeply_encoded = deeply_encoded.replace('%', "%25");
        if deeply_encoded == "a" {
            deeply_encoded = String::from("%61");
        }
    }
    assert!(matches!(
        validate_and_normalize_selected_roots(&[deeply_encoded]),
        Err(ConnectorOpError::InvalidArgument(_))
    ));

    // Non-JSON folder name starting with '{' (e.g. {GUID}) is still accepted as a path
    let guid_norm = validate_and_normalize_selected_roots(&[String::from("{GUID}/docs")])
        .expect("non-JSON {GUID} path must be accepted");
    assert_eq!(guid_norm, vec![String::from("{GUID}/docs")]);

    // Whitespace-only parent_key must be rejected in validate_and_normalize_list_request
    let ws_req = ConnectorListRequest {
        parent_key: Some(String::from("   ")),
        ..ConnectorListRequest::default()
    };
    assert!(matches!(
        ads_plugin_runtime::validate_and_normalize_list_request(&ws_req),
        Err(ConnectorOpError::InvalidArgument(_))
    ));

    // 6. Reject > 256 roots and > 64 KiB serialized JSON
    let too_many: Vec<String> = (0..257).map(|i| format!("dir_{i}/")).collect();
    assert!(matches!(
        validate_and_normalize_selected_roots(&too_many),
        Err(ConnectorOpError::InvalidArgument(_))
    ));
    let huge_roots = vec!["a".repeat(65 * 1024)];
    assert!(matches!(
        validate_and_normalize_selected_roots(&huge_roots),
        Err(ConnectorOpError::InvalidArgument(_))
    ));
}

#[test]
#[allow(clippy::too_many_lines)]
fn plugin_connector_adapter_enforces_v1_5_guards_for_non_native_backends() {
    use ads_plugin::{ADS_CONNECTOR_CAP_LIST_CHILDREN, ADS_CONNECTOR_CAP_MULTI_ROOT};
    use ads_plugin_runtime::ConnectorListPage;
    use std::sync::Mutex;

    struct RecordingMockBackend {
        caps: ConnectorCapabilities,
        seen_roots: Mutex<Vec<Vec<String>>>,
        seen_page_sizes: Mutex<Vec<u32>>,
    }

    impl ConnectorRuntimeBackend for RecordingMockBackend {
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
            _cancel: &dyn Fn() -> bool,
            _emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), ConnectorOpError> {
            self.seen_roots
                .lock()
                .unwrap()
                .push(ctx.selected_roots.clone());
            Ok(())
        }
        fn open_object(
            &self,
            _opaque_key: &str,
            _opts: &ConnectorOpenOptions,
        ) -> Result<Box<dyn ConnectorRuntimeHandle>, ConnectorOpError> {
            Err(ConnectorOpError::Unsupported(String::from("unused")))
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
            Err(ConnectorOpError::Unsupported(String::from("unused")))
        }
        fn resolve_uri_to_key(&self, _uri: &str) -> Result<String, ConnectorOpError> {
            Err(ConnectorOpError::Unsupported(String::from("unused")))
        }
        fn list_children(
            &self,
            req: &ConnectorListRequest,
            _cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
        ) -> Result<ConnectorListPage, ConnectorOpError> {
            self.seen_page_sizes.lock().unwrap().push(req.page_size);
            Ok(ConnectorListPage::default())
        }
    }

    // Without CAP_MULTI_ROOT / CAP_LIST_CHILDREN: adapter fails closed before calling backend
    let restricted = Arc::new(RecordingMockBackend {
        caps: ConnectorCapabilities {
            cap_flags: ADS_CONNECTOR_CAP_BYTE_READ,
            max_concurrent_opens: 1,
            uri_schemes: vec![String::from("mock")],
        },
        seen_roots: Mutex::new(Vec::new()),
        seen_page_sizes: Mutex::new(Vec::new()),
    });
    let restricted_adapter = PluginConnectorAdapter::new("mock", Arc::clone(&restricted) as _)
        .with_discover_context(ConnectorDiscoverContext {
            selected_roots: vec![String::from("hr/")],
            ..ConnectorDiscoverContext::default()
        });
    assert!(
        restricted_adapter
            .discover(&|| false, &mut |_| true)
            .is_err(),
        "adapter must fail closed when backend lacks CAP_MULTI_ROOT"
    );
    assert!(restricted.seen_roots.lock().unwrap().is_empty());
    assert!(matches!(
        restricted_adapter.list_children(&ConnectorListRequest::default(), None),
        Err(ConnectorOpError::Unsupported(_))
    ));
    assert!(restricted.seen_page_sizes.lock().unwrap().is_empty());

    // With capabilities: adapter normalizes selected_roots and validates/normalizes list_children
    let capable = Arc::new(RecordingMockBackend {
        caps: ConnectorCapabilities {
            cap_flags: ADS_CONNECTOR_CAP_BYTE_READ
                | ADS_CONNECTOR_CAP_LIST_CHILDREN
                | ADS_CONNECTOR_CAP_MULTI_ROOT,
            max_concurrent_opens: 1,
            uri_schemes: vec![String::from("mock")],
        },
        seen_roots: Mutex::new(Vec::new()),
        seen_page_sizes: Mutex::new(Vec::new()),
    });
    let capable_adapter = PluginConnectorAdapter::new("mock", Arc::clone(&capable) as _)
        .with_discover_context(ConnectorDiscoverContext {
            selected_roots: vec![String::from("hr/"), String::from("hr/2026/")],
            ..ConnectorDiscoverContext::default()
        });
    capable_adapter
        .discover(&|| false, &mut |_| true)
        .expect("discover with normalized roots");
    assert_eq!(
        *capable.seen_roots.lock().unwrap(),
        vec![vec![String::from("hr/")]]
    );

    capable_adapter
        .list_children(&ConnectorListRequest::default(), None)
        .expect("list_children with page_size=0 normalized to 200");
    assert_eq!(*capable.seen_page_sizes.lock().unwrap(), vec![200]);

    assert!(matches!(
        capable_adapter.list_children(
            &ConnectorListRequest {
                page_size: 1500,
                ..ConnectorListRequest::default()
            },
            None,
        ),
        Err(ConnectorOpError::InvalidArgument(_))
    ));
    assert!(matches!(
        capable_adapter.list_children(
            &ConnectorListRequest {
                parent_key: Some(String::from("{GUID}/../secret")),
                ..ConnectorListRequest::default()
            },
            None,
        ),
        Err(ConnectorOpError::InvalidArgument(_))
    ));
    for ws_json in [
        r#" {"bucket":"other-bucket","host":"169.254.169.254"}"#,
        "\t{\"database\":\"other_db\"}",
        r#"{"database":"prod"} "#,
    ] {
        assert!(
            matches!(
                capable_adapter.list_children(
                    &ConnectorListRequest {
                        parent_key: Some(String::from(ws_json)),
                        ..ConnectorListRequest::default()
                    },
                    None,
                ),
                Err(ConnectorOpError::InvalidArgument(_))
            ),
            "whitespace-padded JSON parent_key must be rejected: {ws_json:?}"
        );
    }
}
