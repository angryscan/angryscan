use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use ads_extract::{
    AttemptEmitter, ExtractContext, ExtractError, ExtractEvent, ExtractInput, ExtractSink,
    ExtractorTier, FormatExtractor, ProbeInfo, ProbeMatch,
};
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_plugin::{
    BundleError, ExtractorManifestMetadata, PluginError, PluginKind, PluginState, PluginSupervisor,
    RegistryTrustStore,
};
use ads_plugin_runtime::{
    DeferredDigestCache, ExtractorLaunchMode, ExtractorRuntimeBackend,
    LAZY_COMPANION_THRESHOLD_BYTES, LazyExtractorBackend, LazyVerifiedInstalledModule,
    OutOfProcessPoolConfig, PluginExtractorAdapter, RuntimeExtractContext, RuntimeExtractOutcome,
    RuntimeExtractorSink, RuntimeExtractorSource, RuntimeProbeInfo, RuntimeProbeMatch,
    current_native_target_triple, verify_installed_module_dir_lazy,
};
use ads_sink::ErrorKind;
use ads_types::LocatorSegment;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

use crate::c_fixtures;
use crate::native_out_of_process::plugin_host_bin_path;

fn governor() -> Arc<MemoryGovernor> {
    Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced))
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn build_lazy_extractor_module_dir(
    plugin_id: &str,
    companion_size: usize,
) -> (tempfile::TempDir, LazyVerifiedInstalledModule, PathBuf) {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let mod_dir = tmp.path().join(plugin_id);
    fs::create_dir_all(&mod_dir).expect("mkdir module_dir");

    let src_lib = c_fixtures::extractor_cdylib_path();
    let lib_bytes = fs::read(src_lib).expect("read extractor cdylib");
    let lib_ext = if cfg!(target_os = "macos") {
        "dylib"
    } else if cfg!(windows) {
        "dll"
    } else {
        "so"
    };
    let lib_name = format!("libads_extractor_ocr.{lib_ext}");
    fs::write(mod_dir.join(&lib_name), &lib_bytes).expect("write lib");

    let companion_name = "ocr_model.bin";
    let companion_bytes = vec![0xABu8; companion_size];
    let companion_path = mod_dir.join(companion_name);
    fs::write(&companion_path, &companion_bytes).expect("write >4MiB companion");

    let target = current_native_target_triple();
    let index = serde_json::json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": [{
            "id": plugin_id,
            "version": "1.0.0",
            "kind": "extractor",
            "abi": "native-c-abi",
            "target_triple": target,
            "filename": lib_name,
            "sha256_hex": sha256_hex(&lib_bytes),
            "size_bytes": lib_bytes.len(),
            "requires_core": ">=0.1.0",
            "companions": [{
                "filename": companion_name,
                "sha256_hex": sha256_hex(&companion_bytes),
                "size_bytes": companion_bytes.len()
            }]
        }]
    });
    let index_bytes = serde_json::to_vec(&index).expect("serialize index");
    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let sig = signing_key.sign(&index_bytes);

    fs::write(mod_dir.join("bundle-index.json"), &index_bytes).expect("write index");
    fs::write(mod_dir.join("bundle-index.sig"), sig.to_bytes()).expect("write sig");

    let mut trust = RegistryTrustStore::empty();
    trust
        .add_official_pubkey(&signing_key.verifying_key().to_bytes())
        .expect("add official pubkey");
    let lazy = verify_installed_module_dir_lazy(&mod_dir, plugin_id, target, &trust)
        .expect("lazy verify module dir");
    (tmp, lazy, companion_path)
}

struct SliceSource<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SliceSource<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
}

impl RuntimeExtractorSource for SliceSource<'_> {
    fn total_len(&self) -> Option<u64> {
        Some(self.data.len() as u64)
    }
    fn is_random_access(&self) -> bool {
        true
    }
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, PluginError> {
        let avail = &self.data[self.pos..];
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        self.pos += n;
        Ok(n)
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, PluginError> {
        let off = usize::try_from(offset).unwrap_or(usize::MAX);
        if off >= self.data.len() {
            return Ok(0);
        }
        let avail = &self.data[off..];
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        Ok(n)
    }
}

#[derive(Default)]
struct CollectSink {
    chunks: Vec<String>,
}

impl RuntimeExtractorSink<'static> for CollectSink {
    fn emit_chunk(
        &mut self,
        text: &str,
        _base_offset: Option<u64>,
        _encoding: Option<&str>,
        _offset_map: Option<&ads_plugin_runtime::RuntimeOffsetMap>,
    ) -> Result<(), PluginError> {
        self.chunks.push(text.to_owned());
        Ok(())
    }
    fn push_locator(&mut self, _segment: LocatorSegment) -> Result<(), PluginError> {
        Ok(())
    }
    fn pop_locator(&mut self) {}
    fn open_child_stream(
        &mut self,
        _entry_path: &str,
        _known_len: Option<u64>,
        _locator: Option<LocatorSegment>,
        _mime_hint: Option<&str>,
    ) -> Result<Box<dyn ads_plugin_runtime::RuntimeChildStream>, PluginError> {
        Err(PluginError::PluginInvocationFailed {
            status: 1,
            message: String::from("unused"),
        })
    }
    fn emit_record_batch(
        &mut self,
        _fields: &[ads_plugin_runtime::RuntimeRecordField],
    ) -> Result<(), PluginError> {
        Ok(())
    }
    fn emit_progress(
        &mut self,
        _progress: &ads_plugin_runtime::RuntimeProgressInfo,
    ) -> Result<(), PluginError> {
        Ok(())
    }
    fn escalate(&mut self, _reason_code: u32, _detail: &str) -> Result<(), PluginError> {
        Ok(())
    }
    fn skip(&mut self, _reason_code: u32) -> Result<(), PluginError> {
        Ok(())
    }
    fn is_cancelled(&self) -> bool {
        false
    }
}

struct NoopExtractSink;
impl ExtractSink for NoopExtractSink {
    fn on_event(&mut self, _event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        Ok(())
    }
}

fn ocr_metadata() -> ExtractorManifestMetadata {
    ExtractorManifestMetadata {
        format_name: String::from("ocr"),
        additional_formats: vec![
            String::from("png"),
            String::from("jpeg"),
            String::from("pdf"),
        ],
        extensions: vec![
            String::from("png"),
            String::from("jpg"),
            String::from("tiff"),
            String::from("bmp"),
            String::from("webp"),
            String::from("pdf"),
        ],
        mime_types: vec![String::from("image/png"), String::from("application/pdf")],
        priority: Some(200),
        supports_ocr: true,
        lazy_init: true,
        supports_reveal_resolve: true,
        max_oop_workers: Some(1),
        ..ExtractorManifestMetadata::default()
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn lazy_extractor_ocr_host_probe_zero_hash_zero_spawn_and_strict_magic() {
    let companion_size = usize::try_from(LAZY_COMPANION_THRESHOLD_BYTES).unwrap() + 64 * 1024;
    let (_tmp, lazy, _comp_path) =
        build_lazy_extractor_module_dir("ads-extractor-ocr", companion_size);
    assert_eq!(lazy.deferred_files().len(), 1);

    let gov = governor();
    let sup = Arc::new(Mutex::new(PluginSupervisor::new(
        String::from("ads-extractor-ocr"),
        PluginKind::Extractor,
        Arc::clone(&gov),
        3,
    )));
    // Deliberately bogus host binary path: proves construction + probe NEVER spawn ads-plugin-host!
    let oop_cfg = OutOfProcessPoolConfig {
        max_oop_workers: 1,
        host_binary_override: Some(PathBuf::from("/nonexistent/ads-plugin-host")),
        ..OutOfProcessPoolConfig::default()
    };

    let backend = Arc::new(
        LazyExtractorBackend::new(
            lazy,
            ocr_metadata(),
            ExtractorLaunchMode::NativeOutOfProcess(oop_cfg),
            String::from("{}"),
            b"{}".to_vec(),
            gov,
            sup,
        )
        .with_digest_cache(Arc::new(DeferredDigestCache::new())),
    );

    assert!(!backend.is_initialized());
    assert_eq!(backend.verify_attempts(), 0);
    assert!(backend.uses_host_side_probe());

    let caps = backend
        .extractor_capabilities(None)
        .expect("capabilities without init")
        .expect("caps present");
    assert_eq!(caps.format_name, "ocr");
    assert!(caps.supports_ocr);
    assert!(caps.supports_reveal_resolve);
    assert!(!backend.is_initialized());
    assert_eq!(backend.verify_attempts(), 0);

    let adapter = PluginExtractorAdapter::new(
        "ads-extractor-ocr",
        ExtractorTier::PluginNative,
        caps,
        Arc::clone(&backend) as Arc<dyn ExtractorRuntimeBackend>,
    )
    .with_extensions(["png", "jpg", "pdf"])
    .with_mime_types(["image/png", "application/pdf"]);

    // Negative cases: plain text, HTML with %PDF-1.4, fake .png with text -> ProbeMatch::None
    assert_eq!(
        adapter.probe(&ProbeInfo::new(b"plain text file").with_file_name("notes.txt")),
        ProbeMatch::None
    );
    assert_eq!(
        adapter.probe(&ProbeInfo::new(b"hello %PDF-1.4 world").with_file_name("notes.txt")),
        ProbeMatch::None
    );
    assert_eq!(
        adapter.probe(&ProbeInfo::new(b"<html>%PDF-1.4</html>").with_file_name("page.html")),
        ProbeMatch::None
    );
    assert_eq!(
        adapter.probe(
            &ProbeInfo::new(b"not actually a png image")
                .with_file_name("broken.png")
                .with_mime_hint("image/png")
        ),
        ProbeMatch::None
    );
    // Invalid BMP DIB header size (99) -> None
    let mut bad_bmp = vec![0u8; 24];
    bad_bmp[0..2].copy_from_slice(b"BM");
    bad_bmp[14..18].copy_from_slice(&99u32.to_le_bytes());
    assert_eq!(
        adapter.probe(&ProbeInfo::new(&bad_bmp).with_file_name("bad.bmp")),
        ProbeMatch::None
    );
    // Conflicting non-PDF extension at offset > 0 -> None
    assert_eq!(
        adapter.probe(&ProbeInfo::new(b"\x00\x01\x02\x03%PDF-1.4\n").with_file_name("blob.dat")),
        ProbeMatch::None
    );

    // Positive cases: PNG, TIFF (all 4), JPEG, BMP (valid DIB), WebP, safe PDF
    assert_eq!(
        adapter.probe(&ProbeInfo::new(b"\x89PNG\r\n\x1a\nrest").with_file_name("attachment.bin")),
        ProbeMatch::Magic
    );
    for tiff in [
        b"II*\0rest".as_slice(),
        b"MM\0*rest".as_slice(),
        b"II+\0rest".as_slice(),
        b"MM\0+rest".as_slice(),
    ] {
        assert_eq!(adapter.probe(&ProbeInfo::new(tiff)), ProbeMatch::Magic);
    }
    assert_eq!(
        adapter.probe(&ProbeInfo::new(b"\xFF\xD8\xFF\xE0rest")),
        ProbeMatch::Magic
    );
    for dib in [12u32, 40, 52, 56, 108, 124] {
        let mut bmp = vec![0u8; 20];
        bmp[0..2].copy_from_slice(b"BM");
        bmp[14..18].copy_from_slice(&dib.to_le_bytes());
        assert_eq!(adapter.probe(&ProbeInfo::new(&bmp)), ProbeMatch::Magic);
    }
    assert_eq!(
        adapter.probe(&ProbeInfo::new(b"RIFF\x24\x00\x00\x00WEBPVP8 ")),
        ProbeMatch::Magic
    );
    assert_eq!(
        adapter.probe(&ProbeInfo::new(b"%PDF-1.7\n")),
        ProbeMatch::Magic
    );
    assert_eq!(
        adapter.probe(&ProbeInfo::new(b"  \r\n%PDF-1.4\n").with_file_name("unnamed.bin")),
        ProbeMatch::Magic
    );

    // Still zero hashes and zero spawns!
    assert!(!backend.is_initialized());
    assert_eq!(backend.verify_attempts(), 0);
}

#[test]
fn lazy_extractor_non_ocr_probes_by_extension_and_mime_without_ipc() {
    let companion_size = usize::try_from(LAZY_COMPANION_THRESHOLD_BYTES).unwrap() + 64 * 1024;
    let (_tmp, lazy, _comp_path) =
        build_lazy_extractor_module_dir("ads-extractor-custom", companion_size);

    let gov = governor();
    let sup = Arc::new(Mutex::new(PluginSupervisor::new(
        String::from("ads-extractor-custom"),
        PluginKind::Extractor,
        Arc::clone(&gov),
        3,
    )));
    let meta = ExtractorManifestMetadata {
        format_name: String::from("customfmt"),
        extensions: vec![String::from("cfmt")],
        mime_types: vec![String::from("application/x-customfmt")],
        supports_ocr: false,
        lazy_init: true,
        ..ExtractorManifestMetadata::default()
    };
    let oop_cfg = OutOfProcessPoolConfig {
        host_binary_override: Some(PathBuf::from("/nonexistent/ads-plugin-host")),
        ..OutOfProcessPoolConfig::default()
    };
    let backend = Arc::new(LazyExtractorBackend::new(
        lazy,
        meta,
        ExtractorLaunchMode::NativeOutOfProcess(oop_cfg),
        String::from("{}"),
        b"{}".to_vec(),
        gov,
        sup,
    ));

    let ext_score = backend
        .probe(
            &RuntimeProbeInfo {
                head: b"arbitrary".to_vec(),
                file_name: Some(String::from("file.cfmt")),
                ..RuntimeProbeInfo::default()
            },
            None,
        )
        .expect("probe by ext");
    assert!(ext_score.supported);
    assert_eq!(ext_score.probe_match, RuntimeProbeMatch::ExtensionOnly);

    let mime_score = backend
        .probe(
            &RuntimeProbeInfo {
                head: b"arbitrary".to_vec(),
                mime_hint: Some(String::from("application/x-customfmt")),
                ..RuntimeProbeInfo::default()
            },
            None,
        )
        .expect("probe by mime");
    assert!(mime_score.supported);
    assert_eq!(mime_score.probe_match, RuntimeProbeMatch::ExtensionOnly);

    let none_score = backend
        .probe(
            &RuntimeProbeInfo {
                head: b"arbitrary".to_vec(),
                file_name: Some(String::from("file.txt")),
                ..RuntimeProbeInfo::default()
            },
            None,
        )
        .expect("probe non-matching");
    assert!(!none_score.supported);
    assert_eq!(none_score.probe_match, RuntimeProbeMatch::None);

    assert!(!backend.is_initialized());
    assert_eq!(backend.verify_attempts(), 0);
}

#[test]
fn lazy_extractor_probe_does_not_block_during_active_long_ocr_on_single_worker() {
    let companion_size = usize::try_from(LAZY_COMPANION_THRESHOLD_BYTES).unwrap() + 64 * 1024;
    let (_tmp, lazy, _comp_path) =
        build_lazy_extractor_module_dir("ads-extractor-ocr", companion_size);

    let gov = governor();
    let sup = Arc::new(Mutex::new(PluginSupervisor::new(
        String::from("ads-extractor-ocr"),
        PluginKind::Extractor,
        Arc::clone(&gov),
        3,
    )));
    let oop_cfg = OutOfProcessPoolConfig {
        effective_cpu_threads: 4,
        max_oop_workers: 1,
        frame_deadline: Duration::from_secs(5),
        host_binary_override: Some(plugin_host_bin_path()),
        ..OutOfProcessPoolConfig::default()
    };
    let backend = Arc::new(
        LazyExtractorBackend::new(
            lazy,
            ocr_metadata(),
            ExtractorLaunchMode::NativeOutOfProcess(oop_cfg),
            String::from("{}"),
            b"{}".to_vec(),
            gov,
            sup,
        )
        .with_digest_cache(Arc::new(DeferredDigestCache::new())),
    );

    // Warm up initialization so thread 1 enters the 400ms OOP extract immediately.
    let _ = backend.ensure_initialized().expect("init succeeds");
    assert!(backend.is_initialized());
    assert_eq!(backend.verify_attempts(), 1);
    assert_eq!(backend.verify_stats().map(|s| s.hashed_files), Some(1));

    let barrier = Arc::new(Barrier::new(2));
    let b1 = Arc::clone(&backend);
    let bar1 = Arc::clone(&barrier);
    let t1 = thread::spawn(move || {
        bar1.wait();
        let mut src = SliceSource::new(b"\x89PNG\r\n\x1a\npayload");
        let mut sink = CollectSink::default();
        let ctx = RuntimeExtractContext {
            file_name: Some(String::from("slow_ocr_400ms")),
            ..RuntimeExtractContext::default()
        };
        let out = b1
            .extract_stream(&mut src, &ctx, &mut sink, None)
            .expect("slow ocr extract succeeds");
        assert!(matches!(out, RuntimeExtractOutcome::Completed { .. }));
        assert_eq!(sink.chunks, vec![String::from("ocr-slow-ok")]);
    });

    barrier.wait();
    // Give thread 1 a moment to occupy the single OOP worker.
    thread::sleep(Duration::from_millis(50));

    let start = Instant::now();
    let txt_score = backend
        .probe(
            &RuntimeProbeInfo {
                head: b"hello plain text".to_vec(),
                file_name: Some(String::from("doc.txt")),
                ..RuntimeProbeInfo::default()
            },
            None,
        )
        .expect("probe txt");
    let png_score = backend
        .probe(
            &RuntimeProbeInfo {
                head: b"\x89PNG\r\n\x1a\nimg".to_vec(),
                file_name: Some(String::from("scan.png")),
                ..RuntimeProbeInfo::default()
            },
            None,
        )
        .expect("probe png");
    let probe_elapsed = start.elapsed();

    assert!(!txt_score.supported);
    assert!(png_score.supported);
    assert_eq!(png_score.probe_match, RuntimeProbeMatch::Magic);
    assert!(
        probe_elapsed < Duration::from_millis(100),
        "host-side probe must not wait for 400ms OCR worker, took {probe_elapsed:?}"
    );

    t1.join().expect("thread 1 join");
}

#[test]
#[allow(clippy::too_many_lines)]
fn lazy_extractor_tampered_companion_trips_shared_supervisor_stops_rehashing_and_preserves_magic_probe()
 {
    let companion_size = usize::try_from(LAZY_COMPANION_THRESHOLD_BYTES).unwrap() + 64 * 1024;
    let (_tmp, lazy, comp_path) =
        build_lazy_extractor_module_dir("ads-extractor-ocr", companion_size);

    // Tamper the >4 MiB companion AFTER installation / lazy verification.
    let mut tampered = fs::read(&comp_path).expect("read companion");
    tampered[0] ^= 0xFF;
    fs::write(&comp_path, &tampered).expect("write tampered companion");

    let gov = governor();
    let sup = Arc::new(Mutex::new(PluginSupervisor::new(
        String::from("ads-extractor-ocr"),
        PluginKind::Extractor,
        Arc::clone(&gov),
        3,
    )));
    let oop_cfg = OutOfProcessPoolConfig {
        max_oop_workers: 1,
        host_binary_override: Some(plugin_host_bin_path()),
        ..OutOfProcessPoolConfig::default()
    };
    let backend = Arc::new(
        LazyExtractorBackend::new(
            lazy,
            ocr_metadata(),
            ExtractorLaunchMode::NativeOutOfProcess(oop_cfg),
            String::from("{}"),
            b"{}".to_vec(),
            Arc::clone(&gov),
            Arc::clone(&sup),
        )
        .with_digest_cache(Arc::new(DeferredDigestCache::new())),
    );
    let caps = backend.capabilities().clone();
    let adapter = PluginExtractorAdapter::new(
        "ads-extractor-ocr",
        ExtractorTier::PluginNative,
        caps,
        Arc::clone(&backend) as Arc<dyn ExtractorRuntimeBackend>,
    )
    .with_extensions(["png"])
    .with_mime_types(["image/png"]);

    // 1st direct call: typed PluginError::Bundle(BundleError::ArtifactDigestMismatch { .. })
    let mut src = SliceSource::new(b"\x89PNG\r\n\x1a\ndata");
    let mut sink = CollectSink::default();
    let err1 = backend
        .extract_stream(&mut src, &RuntimeExtractContext::default(), &mut sink, None)
        .expect_err("tampered companion must fail");
    assert!(
        matches!(
            err1,
            PluginError::Bundle(BundleError::ArtifactDigestMismatch { .. })
        ),
        "expected typed BundleError::ArtifactDigestMismatch, got {err1:?}"
    );
    assert_eq!(backend.verify_attempts(), 1);
    assert_eq!(sup.lock().unwrap().fault_summary().fault_count, 1);
    assert!(!backend.is_disabled_faulted());

    // 2nd & 3rd calls via PluginExtractorAdapter::extract -> ExtractError::Aborted(ErrorKind::PluginError)
    let ctx = ExtractContext::new(Arc::clone(&gov));
    for expected_faults in 2..=3 {
        let mut noop = NoopExtractSink;
        let mut emitter = AttemptEmitter::new(&mut noop, None);
        let mut input = ExtractInput::from_slice(b"\x89PNG\r\n\x1a\ndata");
        let err = adapter
            .extract(&mut input, &ctx, &mut emitter)
            .expect_err("adapter extract must fail on tampered companion");
        assert_eq!(err, ExtractError::Aborted(ErrorKind::PluginError));
        assert_eq!(backend.verify_attempts(), expected_faults);
        assert_eq!(
            sup.lock().unwrap().fault_summary().fault_count,
            expected_faults
        );
    }

    // Shared supervisor is now DisabledFaulted!
    assert_eq!(sup.lock().unwrap().state(), PluginState::DisabledFaulted);
    assert!(backend.is_disabled_faulted());
    let summary = backend
        .runtime_fault_summary()
        .expect("fault summary when DisabledFaulted");
    assert!(summary.disabled_faulted);
    assert_eq!(summary.fault_count, 3);
    assert!(
        summary
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("ocr_model.bin")),
        "expected companion filename in last_error, got {:?}",
        summary.last_error
    );

    // 4th call MUST fast-fail without re-hashing the >4 MiB companion!
    let mut noop = NoopExtractSink;
    let mut emitter = AttemptEmitter::new(&mut noop, None);
    let mut input = ExtractInput::from_slice(b"\x89PNG\r\n\x1a\ndata");
    let err4 = adapter
        .extract(&mut input, &ctx, &mut emitter)
        .expect_err("4th call must fail fast");
    assert_eq!(err4, ExtractError::Aborted(ErrorKind::PluginError));
    assert_eq!(
        backend.verify_attempts(),
        3,
        "must NOT re-hash >4 MiB companion once DisabledFaulted"
    );

    // In DisabledFaulted, PluginExtractorAdapter::probe on unnamed "attachment.bin" with PNG magic
    // MUST still return ProbeMatch::Magic (never degrading to silent BinaryUnsupported)!
    assert_eq!(
        adapter.probe(&ProbeInfo::new(b"\x89PNG\r\n\x1a\nimg").with_file_name("attachment.bin")),
        ProbeMatch::Magic
    );
    // And fake .png with plain text STILL returns ProbeMatch::None!
    assert_eq!(
        adapter.probe(&ProbeInfo::new(b"not a png").with_file_name("fake.png")),
        ProbeMatch::None
    );
}

#[test]
fn lazy_extractor_oop_ipc_faults_share_supervisor_with_no_split_brain_and_block_cached_calls() {
    let companion_size = usize::try_from(LAZY_COMPANION_THRESHOLD_BYTES).unwrap() + 64 * 1024;
    let (_tmp, lazy, _comp_path) =
        build_lazy_extractor_module_dir("ads-extractor-ocr", companion_size);

    let gov = governor();
    let sup = Arc::new(Mutex::new(PluginSupervisor::new(
        String::from("ads-extractor-ocr"),
        PluginKind::Extractor,
        Arc::clone(&gov),
        3,
    )));
    let oop_cfg = OutOfProcessPoolConfig {
        effective_cpu_threads: 1,
        max_oop_workers: 1,
        frame_deadline: Duration::from_millis(150),
        init_deadline: Some(Duration::from_secs(2)),
        host_binary_override: Some(plugin_host_bin_path()),
        ..OutOfProcessPoolConfig::default()
    };
    let backend = Arc::new(
        LazyExtractorBackend::new(
            lazy,
            ocr_metadata(),
            ExtractorLaunchMode::NativeOutOfProcess(oop_cfg),
            String::from("{}"),
            b"{}".to_vec(),
            gov,
            Arc::clone(&sup),
        )
        .with_digest_cache(Arc::new(DeferredDigestCache::new())),
    );

    // Initialize and cache the OOP pool.
    let _ = backend.ensure_initialized().expect("init succeeds");
    assert!(backend.is_initialized());

    // 3 IPC timeouts directly via resolve_locator_text (simulating Reveal bypassing AttemptObserver)
    // must record directly onto the shared `sup` (no split-brain!).
    let slow_segs = vec![LocatorSegment::JsonPath {
        path: String::from("$.sleep:450"),
    }];
    for expected in 1..=3u64 {
        let mut src = SliceSource::new(b"\x89PNG\r\n\x1a\npayload");
        let err = backend
            .resolve_locator_text(&mut src, &slow_segs, None)
            .expect_err("slow resolve must time out");
        assert!(
            matches!(err, PluginError::Ipc(_)),
            "expected IPC timeout, got {err:?}"
        );
        let summary = sup.lock().unwrap().fault_summary();
        assert_eq!(summary.fault_count, expected);
    }

    // Shared supervisor is now DisabledFaulted with IPC timeout preserved in last_error!
    assert_eq!(sup.lock().unwrap().state(), PluginState::DisabledFaulted);
    assert!(backend.is_disabled_faulted());
    let summary = backend
        .runtime_fault_summary()
        .expect("fault summary present");
    assert!(summary.disabled_faulted);
    assert_eq!(summary.fault_count, 3);
    assert!(
        summary
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("deadline") || e.contains("elapsed")),
        "expected IPC deadline diagnostic in last_error, got {:?}",
        summary.last_error
    );

    // Subsequent call on the ALREADY-initialized cached backend must be bypassed immediately!
    let mut src = SliceSource::new(b"\x89PNG\r\n\x1a\npayload");
    let mut sink = CollectSink::default();
    let bypassed_err = backend
        .extract_stream(&mut src, &RuntimeExtractContext::default(), &mut sink, None)
        .expect_err("cached backend must be bypassed once shared supervisor is DisabledFaulted");
    assert!(
        matches!(
            bypassed_err,
            PluginError::PluginInvocationFailed { ref message, .. }
                if message.contains("DisabledFaulted")
        ),
        "expected DisabledFaulted bypass error, got {bypassed_err:?}"
    );
    // Fault count must NOT grow on bypassed calls.
    assert_eq!(sup.lock().unwrap().fault_summary().fault_count, 3);
}

#[test]
fn lazy_extractor_oop_init_failure_counts_once_per_attempt_and_trips_after_3() {
    let companion_size = usize::try_from(LAZY_COMPANION_THRESHOLD_BYTES).unwrap() + 64 * 1024;
    let (_tmp, lazy, _comp_path) =
        build_lazy_extractor_module_dir("ads-extractor-ocr", companion_size);

    let gov = governor();
    let sup = Arc::new(Mutex::new(PluginSupervisor::new(
        String::from("ads-extractor-ocr"),
        PluginKind::Extractor,
        Arc::clone(&gov),
        3,
    )));
    let oop_cfg = OutOfProcessPoolConfig {
        effective_cpu_threads: 1,
        max_oop_workers: 1,
        frame_deadline: Duration::from_secs(2),
        host_binary_override: Some(plugin_host_bin_path()),
        ..OutOfProcessPoolConfig::default()
    };
    let backend = Arc::new(
        LazyExtractorBackend::new(
            lazy,
            ocr_metadata(),
            ExtractorLaunchMode::NativeOutOfProcess(oop_cfg),
            String::from(r#"{"init_fail":1}"#),
            br#"{"init_fail":1}"#.to_vec(),
            Arc::clone(&gov),
            Arc::clone(&sup),
        )
        .with_digest_cache(Arc::new(DeferredDigestCache::new())),
    );
    let adapter = PluginExtractorAdapter::new(
        "ads-extractor-ocr",
        ExtractorTier::PluginNative,
        backend.capabilities().clone(),
        Arc::clone(&backend) as Arc<dyn ExtractorRuntimeBackend>,
    );
    let ctx = ExtractContext::new(gov);

    // Every `ads_plugin_init` failure must be counted EXACTLY ONCE (not double-counted by
    // `OutOfProcessPool::checkout_worker` + `LazyExtractorBackend`).
    for expected in 1..=3u64 {
        let mut noop = NoopExtractSink;
        let mut emitter = AttemptEmitter::new(&mut noop, None);
        let mut input = ExtractInput::from_slice(b"\x89PNG\r\n\x1a\npayload");
        let err = adapter
            .extract(&mut input, &ctx, &mut emitter)
            .expect_err("init_fail must return PluginError");
        assert_eq!(err, ExtractError::Aborted(ErrorKind::PluginError));

        let summary = sup.lock().unwrap().fault_summary();
        assert_eq!(
            summary.fault_count, expected,
            "fault_count must be exactly {expected} after attempt {expected}"
        );
        if expected < 3 {
            assert_eq!(sup.lock().unwrap().state(), PluginState::Active);
        } else {
            assert_eq!(sup.lock().unwrap().state(), PluginState::DisabledFaulted);
            assert!(summary.disabled_faulted);
        }
    }

    // 4th attempt is bypassed without incrementing fault_count past 3.
    let mut noop = NoopExtractSink;
    let mut emitter = AttemptEmitter::new(&mut noop, None);
    let mut input = ExtractInput::from_slice(b"\x89PNG\r\n\x1a\npayload");
    let err4 = adapter
        .extract(&mut input, &ctx, &mut emitter)
        .expect_err("bypassed attempt must fail");
    assert_eq!(err4, ExtractError::Aborted(ErrorKind::PluginError));
    assert_eq!(sup.lock().unwrap().fault_summary().fault_count, 3);
}

struct FailingSink;
impl ExtractSink for FailingSink {
    fn on_event(&mut self, _event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        Err(ExtractError::Sink(ads_sink::SinkError::Io(String::from(
            "downstream sink failed",
        ))))
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn lazy_extractor_host_sink_errors_and_queue_cancel_do_not_fault_healthy_plugin() {
    use std::sync::atomic::AtomicBool;

    let companion_size = usize::try_from(LAZY_COMPANION_THRESHOLD_BYTES).unwrap() + 64 * 1024;
    let (_tmp, lazy, _comp_path) =
        build_lazy_extractor_module_dir("ads-extractor-ocr", companion_size);

    let gov = governor();
    let sup = Arc::new(Mutex::new(PluginSupervisor::new(
        String::from("ads-extractor-ocr"),
        PluginKind::Extractor,
        Arc::clone(&gov),
        3,
    )));
    let oop_cfg = OutOfProcessPoolConfig {
        effective_cpu_threads: 1,
        max_oop_workers: 1,
        frame_deadline: Duration::from_secs(5),
        host_binary_override: Some(plugin_host_bin_path()),
        ..OutOfProcessPoolConfig::default()
    };
    let backend = Arc::new(
        LazyExtractorBackend::new(
            lazy,
            ocr_metadata(),
            ExtractorLaunchMode::NativeOutOfProcess(oop_cfg),
            String::from("{}"),
            b"{}".to_vec(),
            Arc::clone(&gov),
            Arc::clone(&sup),
        )
        .with_digest_cache(Arc::new(DeferredDigestCache::new())),
    );
    let adapter = Arc::new(PluginExtractorAdapter::new(
        "ads-extractor-ocr",
        ExtractorTier::PluginNative,
        backend.capabilities().clone(),
        Arc::clone(&backend) as Arc<dyn ExtractorRuntimeBackend>,
    ));

    // 1. Four host-side Sink errors must NOT record any plugin fault on the shared supervisor.
    let ctx = ExtractContext::new(Arc::clone(&gov));
    for _ in 0..4 {
        let mut failing = FailingSink;
        let mut emitter = AttemptEmitter::new(&mut failing, None);
        let mut input = ExtractInput::from_slice(b"valid-utf8-payload");
        let err = adapter
            .extract(&mut input, &ctx, &mut emitter)
            .expect_err("host sink error must propagate");
        assert!(
            matches!(err, ExtractError::Sink(_)),
            "expected ExtractError::Sink, got {err:?}"
        );
    }
    assert_eq!(sup.lock().unwrap().fault_summary().fault_count, 0);
    assert_eq!(sup.lock().unwrap().state(), PluginState::Active);

    // 2. Occupy the single OOP worker and cancel 4 queued calls: must return Cancelled and record 0 faults.
    let barrier = Arc::new(Barrier::new(2));
    let b1 = Arc::clone(&backend);
    let bar1 = Arc::clone(&barrier);
    let t1 = thread::spawn(move || {
        bar1.wait();
        let mut src = SliceSource::new(b"\x89PNG\r\n\x1a\npayload");
        let mut sink = CollectSink::default();
        let rt_ctx = RuntimeExtractContext {
            file_name: Some(String::from("slow_ocr_400ms")),
            ..RuntimeExtractContext::default()
        };
        let out = b1
            .extract_stream(&mut src, &rt_ctx, &mut sink, None)
            .expect("slow worker call succeeds");
        assert!(matches!(out, RuntimeExtractOutcome::Completed { .. }));
    });
    barrier.wait();
    thread::sleep(Duration::from_millis(50));

    for _ in 0..4 {
        let flag = AtomicBool::new(true);
        let cancel_ctx = ExtractContext::new(Arc::clone(&gov)).with_cancel_flag(&flag);
        let mut noop = NoopExtractSink;
        let mut emitter = AttemptEmitter::new(&mut noop, None);
        let mut input = ExtractInput::from_slice(b"\x89PNG\r\n\x1a\npayload");
        let err = adapter
            .extract(&mut input, &cancel_ctx, &mut emitter)
            .expect_err("queued cancel must return Cancelled");
        assert_eq!(err, ExtractError::Cancelled);
    }
    t1.join().expect("slow worker join");

    assert_eq!(sup.lock().unwrap().fault_summary().fault_count, 0);
    assert_eq!(sup.lock().unwrap().state(), PluginState::Active);

    // 3. Direct OOP pool queue-cancel returns ADS_ERR_CANCELLED (not ADS_ERR_RESOURCE_LIMIT = 12).
    let flag = AtomicBool::new(true);
    let mut src = SliceSource::new(b"\x89PNG\r\n\x1a\npayload");
    let mut sink = CollectSink::default();
    let direct_err = backend
        .extract_stream(
            &mut src,
            &RuntimeExtractContext::default(),
            &mut sink,
            Some(&flag),
        )
        .expect_err("direct cancelled call must fail with ADS_ERR_CANCELLED");
    assert!(
        matches!(
            direct_err,
            PluginError::PluginInvocationFailed {
                status: ads_plugin::ADS_ERR_CANCELLED,
                ..
            }
        ),
        "expected ADS_ERR_CANCELLED, got {direct_err:?}"
    );
    assert_eq!(sup.lock().unwrap().fault_summary().fault_count, 0);
}
