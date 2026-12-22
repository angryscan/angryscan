use std::collections::BTreeMap;
use std::io::{self, Cursor, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;

use ads_flow::source::OpenObjectOptions;
use ads_flow::{
    DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent, OpenedObject, RandomAccessSource,
};
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_plugin::{
    ADS_CONNECTOR_CAP_BYTE_READ, ADS_CONNECTOR_CAP_RANDOM_ACCESS, ADS_ERR_CANCELLED,
    ADS_ERR_UNSUPPORTED, NativeTrustOrigin, PluginAbi, PluginError, PluginKind,
    RegistryModuleEntry,
};
use ads_plugin_runtime::{
    ConnectorCapabilities, ConnectorDiscoverContext, ConnectorObjectMeta, ConnectorOpError,
    ConnectorOpenOptions, ConnectorRecordBatch, ConnectorRuntimeBackend, ConnectorRuntimeHandle,
    ConnectorWriteRequest, ConnectorWriteResult, NativeConnectorInstance, PluginConnectorAdapter,
    RemoteObjectWriteBackend, VerifiedInstalledModule,
};
use ads_reveal::{SourceLocatorProvider, SourceProviderError};
use ads_types::{Locator, LocatorSegment, ReadPlan};
use tempfile::TempDir;

use crate::c_fixtures::{
    connector_v1_1_cdylib_path, connector_v1_4_bad_caps_cdylib_path,
    connector_v1_4_full_cdylib_path, connector_v1_4_missing_req_cdylib_path,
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
