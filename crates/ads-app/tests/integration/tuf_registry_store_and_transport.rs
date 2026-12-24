use std::collections::BTreeMap;
use std::path::Path;

use ads_app::{
    AppError, PluginRegistryConfig, TufMetadataStore, WorkspacePaths, open_tuf_transport,
    resolve_registry_candidates, try_registry_candidates,
};
use ads_plugin::tuf::builder::{
    RoleKeys, build_root_metadata, build_snapshot_metadata, build_targets_metadata,
    build_timestamp_metadata, sign_metadata, target_file_meta_from_bytes, write_static_repo,
};
use ads_plugin::tuf::{FileTufTransport, TufError};
use ed25519_dalek::SigningKey;
use tempfile::TempDir;

const TEST_NOW_UNIX: u64 = 1_800_000_000;
const TEST_EXPIRES_UNIX: u64 = 1_900_000_000;

fn make_signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn build_test_tuf_repo(repo_dir: &Path, version: u64, bundle_bytes: &[u8]) -> Vec<u8> {
    let root_key = make_signing_key(1);
    let ts_key = make_signing_key(2);
    let snap_key = make_signing_key(3);
    let targets_key = make_signing_key(4);

    let root_meta = build_root_metadata(
        1,
        TEST_EXPIRES_UNIX,
        true,
        RoleKeys {
            keys: &[&root_key],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&ts_key],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&snap_key],
            threshold: 1,
        },
        RoleKeys {
            keys: &[&targets_key],
            threshold: 1,
        },
    )
    .expect("build root");
    let root_bytes = sign_metadata(root_meta, &[&root_key]).expect("sign root");

    let mut targets_map = BTreeMap::new();
    targets_map.insert(
        String::from("demo-plugin-1.0.0.adsbundle"),
        target_file_meta_from_bytes(bundle_bytes, None),
    );
    let targets_meta = build_targets_metadata(version, TEST_EXPIRES_UNIX, targets_map);
    let targets_bytes = sign_metadata(targets_meta, &[&targets_key]).expect("sign targets");

    let snap_meta = build_snapshot_metadata(version, TEST_EXPIRES_UNIX, version, &targets_bytes);
    let snap_bytes = sign_metadata(snap_meta, &[&snap_key]).expect("sign snapshot");

    let ts_meta = build_timestamp_metadata(version, TEST_EXPIRES_UNIX, version, &snap_bytes);
    let ts_bytes = sign_metadata(ts_meta, &[&ts_key]).expect("sign timestamp");

    write_static_repo(
        repo_dir,
        true,
        &[(1, &root_bytes)],
        &ts_bytes,
        version,
        &snap_bytes,
        version,
        &targets_bytes,
        &[("demo-plugin-1.0.0.adsbundle", bundle_bytes)],
    )
    .expect("write static repo");

    root_bytes
}

fn path_to_file_url(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    if raw.starts_with('/') {
        format!("file://{raw}")
    } else {
        format!("file:///{raw}")
    }
}

#[test]
fn tuf_metadata_store_bootstrap_refresh_generation_switch_and_rollback_safety() {
    let ws_dir = TempDir::new().expect("ws tempdir");
    let repo_v1_dir = TempDir::new().expect("repo v1 tempdir");
    let repo_v2_dir = TempDir::new().expect("repo v2 tempdir");

    let paths = WorkspacePaths::portable(ws_dir.path());
    let store = TufMetadataStore::new(&paths);

    // Uninitialized store returns None without creating directories eagerly.
    assert!(!store.is_initialized().expect("is_initialized"));
    assert!(store.load_client().expect("load empty").is_none());
    assert!(store.load_cached_bundle().expect("bundle empty").is_none());
    assert!(
        store
            .load_cached_targets()
            .expect("targets empty")
            .is_none()
    );

    // Build v1 and v2 static repos sharing the same root key.
    let root_bytes = build_test_tuf_repo(repo_v1_dir.path(), 1, b"bundle-v1-payload");
    let _ = build_test_tuf_repo(repo_v2_dir.path(), 2, b"bundle-v2-payload");

    // Reject invalid bootstrap root without touching disk.
    assert!(store.save_bootstrap_root(b"not-json").is_err());
    assert!(!store.is_initialized().expect("still uninitialized"));

    // Save bootstrap root.json (gen-0000000000000001).
    store
        .save_bootstrap_root(&root_bytes)
        .expect("save bootstrap root");
    assert!(store.is_initialized().expect("initialized after bootstrap"));
    assert!(paths.plugins_registry_lock_file().is_file());
    assert!(store.tuf_dir().join("gen-0000000000000001").is_dir());

    let boot_client = store
        .load_client()
        .expect("load bootstrap client")
        .expect("bootstrap client present");
    assert_eq!(boot_client.root().version, 1);
    assert!(boot_client.targets().is_none());
    assert!(
        store
            .load_cached_bundle()
            .expect("no full bundle yet")
            .is_none()
    );

    // Refresh against v2 repo -> switches to gen-0000000000000002 and cleans gen-0000000000000001.
    let transport_v2 = FileTufTransport::new(repo_v2_dir.path());
    let bundle_v2 = store
        .refresh_and_commit(&transport_v2, TEST_NOW_UNIX)
        .expect("refresh v2");
    assert_eq!(bundle_v2.timestamp.version, 2);
    assert_eq!(bundle_v2.targets.version, 2);
    assert!(
        !store.tuf_dir().join("gen-0000000000000001").exists(),
        "old generation must be removed after successful commit"
    );
    assert!(store.tuf_dir().join("gen-0000000000000002").is_dir());

    let loaded_bundle = store
        .load_cached_bundle()
        .expect("load cached bundle")
        .expect("full bundle present");
    assert_eq!(loaded_bundle.targets.version, 2);
    assert!(
        store
            .load_cached_targets()
            .expect("load cached targets")
            .expect("targets present")
            .targets
            .contains_key("demo-plugin-1.0.0.adsbundle")
    );

    // Rollback attempt against v1 repo MUST fail and preserve gen-0000000000000002 intact!
    let transport_v1 = FileTufTransport::new(repo_v1_dir.path());
    let err = store
        .refresh_and_commit(&transport_v1, TEST_NOW_UNIX)
        .expect_err("rollback from v2 to v1 must fail");
    assert!(
        matches!(err, AppError::Tuf(TufError::RollbackDetected { .. })),
        "expected RollbackDetected, got: {err}"
    );
    assert!(store.tuf_dir().join("gen-0000000000000002").is_dir());
    let still_v2 = store
        .load_cached_bundle()
        .expect("reload after failed refresh")
        .expect("bundle still present");
    assert_eq!(still_v2.targets.version, 2);
}

#[test]
fn tuf_metadata_store_save_metadata_raw_lock_serialization_and_hardening() {
    use ads_plugin::tuf::TufMetadataRaw;
    use fs4::fs_std::FileExt;
    use std::fs::{self, OpenOptions};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    let ws_dir = TempDir::new().expect("ws tempdir");
    let repo_dir = TempDir::new().expect("repo tempdir");
    let paths = WorkspacePaths::portable(ws_dir.path());
    let store = TufMetadataStore::new(&paths);

    let root_bytes = build_test_tuf_repo(repo_dir.path(), 1, b"bundle-v1");
    let raw_v1 = TufMetadataRaw {
        root: root_bytes,
        timestamp: fs::read(repo_dir.path().join("metadata/timestamp.json")).expect("ts"),
        snapshot: fs::read(repo_dir.path().join("metadata/1.snapshot.json")).expect("snap"),
        targets: fs::read(repo_dir.path().join("metadata/1.targets.json")).expect("targets"),
    };

    // Valid save_metadata_raw commits full 4-role generation.
    store
        .save_metadata_raw(&raw_v1)
        .expect("save_metadata_raw v1");
    let loaded = store
        .load_cached_bundle()
        .expect("load bundle")
        .expect("bundle present");
    assert_eq!(loaded.targets.version, 1);

    // Invalid chain is rejected before touching disk; active generation stays intact.
    let mut bad_raw = raw_v1;
    bad_raw.targets = b"{\"corrupted\":true}".to_vec();
    assert!(store.save_metadata_raw(&bad_raw).is_err());
    let still_v1 = store
        .load_cached_bundle()
        .expect("reload after failed save_metadata_raw")
        .expect("bundle still present");
    assert_eq!(still_v1.targets.version, 1);

    // Cross-process / cross-thread serialization via .registry.lock:
    // holding exclusive lock blocks load_client() until the lock is released.
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(store.lock_path())
        .expect("open .registry.lock");
    FileExt::lock_exclusive(&lock_file).expect("acquire exclusive lock");

    let store_clone = store.clone();
    let (tx, rx) = mpsc::channel();
    let reader = thread::spawn(move || {
        let res = store_clone.load_client().expect("load_client");
        tx.send(res.is_some()).expect("send");
    });

    assert!(
        rx.recv_timeout(Duration::from_millis(50)).is_err(),
        "load_client must wait while exclusive .registry.lock is held"
    );
    FileExt::unlock(&lock_file).expect("release exclusive lock");
    drop(lock_file);
    assert!(
        rx.recv_timeout(Duration::from_secs(2))
            .expect("reader must complete after unlock")
    );
    reader.join().expect("join reader");

    // Overflow guard: generation_num == u64::MAX must fail cleanly without looping.
    let overflow_ptr = serde_json::json!({
        "schema_version": 1,
        "generation": format!("gen-{:016}", u64::MAX),
        "generation_num": u64::MAX,
        "has_full_metadata": false,
    });
    fs::write(
        store.tuf_dir().join("current.json"),
        serde_json::to_vec(&overflow_ptr).expect("json"),
    )
    .expect("write overflow current.json");
    let overflow_err = store
        .save_bootstrap_root(&still_v1.raw.root)
        .expect_err("u64::MAX generation_num must fail with overflow");
    assert!(matches!(
        overflow_err,
        AppError::Tuf(TufError::InvalidMetadata { .. })
    ));

    // Symlinked generation directory must be rejected by load_client.
    #[cfg(unix)]
    {
        let external_dir = TempDir::new().expect("external dir");
        fs::write(external_dir.path().join("root.json"), &still_v1.raw.root)
            .expect("write external root.json");
        let symlink_gen = store.tuf_dir().join("gen-symlink");
        std::os::unix::fs::symlink(external_dir.path(), &symlink_gen).expect("symlink gen dir");
        let sym_ptr = serde_json::json!({
            "schema_version": 1,
            "generation": "gen-symlink",
            "generation_num": 10,
            "has_full_metadata": false,
        });
        fs::write(
            store.tuf_dir().join("current.json"),
            serde_json::to_vec(&sym_ptr).expect("json"),
        )
        .expect("write symlink pointer");
        let sym_err = store
            .load_client()
            .expect_err("symlinked generation dir must be rejected");
        assert!(
            matches!(sym_err, AppError::Tuf(TufError::InvalidMetadata { .. })),
            "expected InvalidMetadata for symlinked generation, got: {sym_err:?}"
        );
    }
}

#[test]
fn open_tuf_transport_file_mirror_and_candidate_fallback_work() {
    let missing_dir = TempDir::new().expect("missing tempdir");
    let missing_path = missing_dir.path().join("does-not-exist");
    let good_repo_dir = TempDir::new().expect("good repo tempdir");
    let _ = build_test_tuf_repo(good_repo_dir.path(), 1, b"bundle-payload");

    let missing_url = path_to_file_url(&missing_path);
    let good_url = path_to_file_url(good_repo_dir.path());

    // Direct file:// transport works regardless of online-registry feature.
    let direct = open_tuf_transport(&good_url, false).expect("open file:// transport");
    let ts_bytes = direct
        .fetch_metadata("metadata/timestamp.json", 256 * 1024)
        .expect("fetch timestamp.json via file://");
    assert_ne!(ts_bytes.len(), 0);

    // Fallback from unavailable default_url to working mirror.
    let cfg = PluginRegistryConfig {
        default_url: Some(missing_url),
        mirrors: vec![good_url.clone()],
        allow_insecure_http: false,
        ..PluginRegistryConfig::default()
    };
    let candidates = resolve_registry_candidates(None, &cfg).expect("resolve candidates");
    assert_eq!(candidates.len(), 2);

    let (used_url, fetched) = try_registry_candidates(&candidates, false, |_url, transport| {
        Ok(transport.fetch_metadata("metadata/timestamp.json", 256 * 1024)?)
    })
    .expect("fallback to second mirror must succeed");
    assert_eq!(used_url, good_url);
    assert_eq!(fetched, ts_bytes);
}

#[cfg(not(feature = "online-registry"))]
#[test]
fn open_tuf_transport_rejects_http_and_https_when_online_registry_disabled() {
    let err_https = open_tuf_transport("https://example.invalid/repo", false)
        .err()
        .expect("https must fail when online-registry is disabled");
    assert!(
        matches!(err_https, AppError::UnsupportedTransport(_)),
        "expected UnsupportedTransport for https, got: {err_https}"
    );
    assert!(
        err_https.to_string().contains("online-registry"),
        "error message should mention online-registry: {err_https}"
    );

    let err_http = open_tuf_transport("http://example.invalid/repo", true)
        .err()
        .expect("http must fail when online-registry is disabled");
    assert!(
        matches!(err_http, AppError::UnsupportedTransport(_)),
        "expected UnsupportedTransport for http, got: {err_http}"
    );
}

#[cfg(feature = "online-registry")]
mod online_http_tests {
    use std::fmt::Write as _;
    use std::fs;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;

    use ads_app::HttpTufTransport;
    use ads_plugin::tuf::TufTransport;

    use super::*;

    struct LocalHttpServer {
        base_url: String,
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl LocalHttpServer {
        fn start<F>(handler: F) -> Self
        where
            F: Fn(&str) -> (u16, Vec<(String, String)>, Vec<u8>) + Send + Sync + 'static,
        {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            let addr = listener.local_addr().expect("local_addr");
            listener.set_nonblocking(true).expect("set_nonblocking");
            let stop = Arc::new(AtomicBool::new(false));
            let stop_flag = Arc::clone(&stop);
            let handler = Arc::new(handler);

            let handle = thread::spawn(move || {
                while !stop_flag.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                            let mut request_line = String::new();
                            if reader.read_line(&mut request_line).is_ok() {
                                // Drain request headers
                                let mut line = String::new();
                                while let Ok(n) = reader.read_line(&mut line) {
                                    if n == 0 || line == "\r\n" || line == "\n" {
                                        break;
                                    }
                                    line.clear();
                                }
                                let path = request_line.split_whitespace().nth(1).unwrap_or("/");
                                let (status, headers, body) = handler(path);
                                let reason = match status {
                                    200 => "OK",
                                    302 => "Found",
                                    404 => "Not Found",
                                    _ => "Error",
                                };
                                let mut resp = format!(
                                    "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                                    body.len()
                                );
                                for (k, v) in headers {
                                    let _ = write!(resp, "{k}: {v}\r\n");
                                }
                                resp.push_str("\r\n");
                                let _ = stream.write_all(resp.as_bytes());
                                let _ = stream.write_all(&body);
                                let _ = stream.flush();
                            }
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });

            Self {
                base_url: format!("http://{addr}"),
                stop,
                handle: Some(handle),
            }
        }
    }

    impl Drop for LocalHttpServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    #[test]
    fn http_tuf_transport_rejects_insecure_http_and_bad_urls_before_network() {
        assert!(
            HttpTufTransport::new("http://example.invalid/repo", false).is_err(),
            "http:// must be rejected when allow_insecure_http = false"
        );
        assert!(
            HttpTufTransport::new("https://user:pass@example.invalid/repo", false).is_err(),
            "embedded credentials must be rejected"
        );
        assert!(
            HttpTufTransport::new("https://example.invalid:0/repo", false).is_err(),
            "port 0 must be rejected"
        );
        assert!(
            HttpTufTransport::new("https://example.invalid:99999/repo", false).is_err(),
            "port > 65535 must be rejected"
        );
        assert!(
            HttpTufTransport::new("https://a:b:8080/repo", false).is_err(),
            "malformed host with extra ':' must be rejected"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn http_tuf_transport_loopback_200_404_size_limit_and_redirect_policies() {
        let server = LocalHttpServer::start(|path| match path {
            "/metadata/ok.json" => (200, vec![], b"{\"ok\":true}".to_vec()),
            "/targets/big.adsbundle" => (200, vec![], vec![b'X'; 4096]),
            "/metadata/missing.json" => (404, vec![], b"not found".to_vec()),
            "/metadata/redir-1.json" => (
                302,
                vec![(String::from("Location"), String::from("redir-2.json"))],
                vec![],
            ),
            "/metadata/redir-2.json" | "/metadata/loop-5.json" => (
                302,
                vec![(String::from("Location"), String::from("/metadata/ok.json"))],
                vec![],
            ),
            "/metadata/loop-0.json" => (
                302,
                vec![(
                    String::from("Location"),
                    String::from("/metadata/loop-1.json"),
                )],
                vec![],
            ),
            "/metadata/loop-1.json" => (
                302,
                vec![(
                    String::from("Location"),
                    String::from("/metadata/loop-2.json"),
                )],
                vec![],
            ),
            "/metadata/loop-2.json" => (
                302,
                vec![(
                    String::from("Location"),
                    String::from("/metadata/loop-3.json"),
                )],
                vec![],
            ),
            "/metadata/loop-3.json" => (
                302,
                vec![(
                    String::from("Location"),
                    String::from("/metadata/loop-4.json"),
                )],
                vec![],
            ),
            "/metadata/loop-4.json" => (
                302,
                vec![(
                    String::from("Location"),
                    String::from("/metadata/loop-5.json"),
                )],
                vec![],
            ),
            "/metadata/redir-ftp.json" => (
                302,
                vec![(
                    String::from("Location"),
                    String::from("ftp://example.invalid/evil.json"),
                )],
                vec![],
            ),
            "/metadata/redir-file.json" => (
                302,
                vec![(String::from("Location"), String::from("file:///etc/passwd"))],
                vec![],
            ),
            _ => (404, vec![], vec![]),
        });

        let transport = HttpTufTransport::new(&server.base_url, true)
            .expect("create loopback HttpTufTransport");

        // 200 OK metadata
        let ok_bytes = transport
            .fetch_metadata("metadata/ok.json", 1024)
            .expect("200 OK metadata");
        assert_eq!(ok_bytes, b"{\"ok\":true}");

        // 404 -> TufError::NotFound
        let not_found = transport
            .fetch_metadata("metadata/missing.json", 1024)
            .expect_err("404 must return NotFound");
        assert!(matches!(not_found, TufError::NotFound(_)));

        // Exceeding max_bytes -> TufError::SizeLimitExceeded (metadata and target streaming)
        let too_big_meta = transport
            .fetch_metadata("targets/big.adsbundle", 1024)
            .expect_err("oversized metadata must fail");
        assert!(matches!(
            too_big_meta,
            TufError::SizeLimitExceeded {
                max_bytes: 1024,
                ..
            }
        ));

        let mut sink = Vec::new();
        let too_big_target = transport
            .fetch_target_to_writer("targets/big.adsbundle", 1024, &mut sink)
            .expect_err("oversized target stream must fail");
        assert!(matches!(
            too_big_target,
            TufError::SizeLimitExceeded {
                max_bytes: 1024,
                ..
            }
        ));

        let mut ok_sink = Vec::new();
        let streamed = transport
            .fetch_target_to_writer("targets/big.adsbundle", 4096, &mut ok_sink)
            .expect("exact-limit target stream must succeed");
        assert_eq!(streamed, 4096);
        assert_eq!(ok_sink.len(), 4096);

        // 2-hop relative redirect succeeds
        let redirected = transport
            .fetch_metadata("metadata/redir-1.json", 1024)
            .expect("2-hop redirect must succeed");
        assert_eq!(redirected, b"{\"ok\":true}");

        // 6-hop redirect (> 5) fails
        let too_many = transport
            .fetch_metadata("metadata/loop-0.json", 1024)
            .expect_err(">5 redirects must fail");
        assert!(matches!(too_many, TufError::Transport(_)));

        // Redirect to ftp:// or file:// fails
        let ftp_redir = transport
            .fetch_metadata("metadata/redir-ftp.json", 1024)
            .expect_err("ftp:// redirect must fail");
        assert!(matches!(ftp_redir, TufError::Transport(_)));

        let file_redir = transport
            .fetch_metadata("metadata/redir-file.json", 1024)
            .expect_err("file:// redirect must fail");
        assert!(matches!(file_redir, TufError::Transport(_)));

        // Mirror fallback: failing loopback HTTP (404) -> working local file:// mirror
        let good_repo = TempDir::new().expect("good repo");
        let _ = build_test_tuf_repo(good_repo.path(), 1, b"bundle");
        let file_url = path_to_file_url(good_repo.path());
        let cfg = PluginRegistryConfig {
            default_url: Some(server.base_url.clone()),
            mirrors: vec![file_url.clone()],
            allow_insecure_http: true,
            ..PluginRegistryConfig::default()
        };
        let candidates = resolve_registry_candidates(None, &cfg).expect("resolve candidates");
        let (used_url, ts_bytes) = try_registry_candidates(&candidates, true, |_url, t| {
            Ok(t.fetch_metadata("metadata/timestamp.json", 256 * 1024)?)
        })
        .expect("fallback from HTTP 404 to file:// mirror must succeed");
        assert_eq!(used_url, file_url);
        assert_ne!(ts_bytes.len(), 0);

        // Verify full TUF refresh via loopback HTTP server serving real static repo files
        let repo_root = good_repo.path().to_path_buf();
        let tuf_http_server = LocalHttpServer::start(move |path| {
            let rel = path.trim_start_matches('/');
            let candidate = repo_root.join(rel);
            match fs::read(&candidate) {
                Ok(bytes) => (200, vec![], bytes),
                Err(_) => (404, vec![], vec![]),
            }
        });
        let ws_dir = TempDir::new().expect("ws");
        let store = TufMetadataStore::new(&WorkspacePaths::portable(ws_dir.path()));
        let root_bytes =
            fs::read(good_repo.path().join("metadata/1.root.json")).expect("read 1.root.json");
        store
            .save_bootstrap_root(&root_bytes)
            .expect("bootstrap root");
        let http_transport = open_tuf_transport(&tuf_http_server.base_url, true)
            .expect("open loopback http transport");
        let refreshed = store
            .refresh_and_commit(http_transport.as_ref(), TEST_NOW_UNIX)
            .expect("TUF refresh over HTTP loopback must succeed");
        assert_eq!(refreshed.targets.version, 1);
    }
}
