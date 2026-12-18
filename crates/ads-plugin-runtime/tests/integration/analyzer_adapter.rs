use std::fs;
use std::io::Cursor;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use ads_detect::{AnalyzerBackend, RecordField};
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_plugin::{
    ADS_SPAN_SIGNAL_BOOST_ONLY, AnalyzerManifestMetadata, BundleError, PluginError, PluginKind,
    PluginState, RegistryTrustStore,
};
use ads_types::PluginFaultSummary;
use ads_plugin_runtime::oop::protocol::RpcAnalyzeBatchResp;
use ads_plugin_runtime::{
    AnalyzerLaunchMode, AnalyzerRuntimeBackend, DeferredDigestCache,
    LAZY_COMPANION_THRESHOLD_BYTES, NativeInProcessRuntime, OutOfProcessPool,
    OutOfProcessPoolConfig, PluginAnalyzerAdapter, PluginAnalyzerBackend, PluginAnalyzerConfig,
    RuntimeChunkInput, RuntimeSpanFinding, WasmSandbox, WasmSandboxConfig,
    current_native_target_triple, verify_installed_module_dir_lazy,
};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

use crate::c_fixtures;
use crate::wasm_fixtures;

fn governor() -> Arc<MemoryGovernor> {
    Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced))
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

// ---------------------------------------------------------------------------
// 1. Signal flags end-to-end: NativeInProcess, NativeOutOfProcess, CBOR compat, WasmSandbox
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::too_many_lines)]
fn signal_flags_in_process_and_oop_and_reserved_rejection() {
    let lib_path = c_fixtures::analyzer_cdylib_path().to_path_buf();
    let module_dir = lib_path.parent().unwrap().to_path_buf();

    // --- NativeInProcess ---
    let plugin = NativeInProcessRuntime::load_from_path(
        &lib_path,
        &module_dir,
        PluginKind::Analyzer,
        b"{}",
        governor(),
    )
    .expect("load analyzer in-process");

    let findings = plugin
        .analyze_batch(&[
            RuntimeChunkInput {
                chunk_id: 1,
                data: b"SECRET".to_vec(),
                field_name: None,
            },
            RuntimeChunkInput {
                chunk_id: 2,
                data: b"BOOST!".to_vec(),
                field_name: None,
            },
            RuntimeChunkInput {
                chunk_id: 3,
                data: b"UNKBIT".to_vec(),
                field_name: None,
            },
            RuntimeChunkInput {
                chunk_id: 4,
                data: b"BOSTUK".to_vec(),
                field_name: None,
            },
        ])
        .expect("analyze_batch in-process");
    assert_eq!(findings.len(), 4);
    assert_eq!(findings[0].signal_flags, 0);
    assert_eq!(findings[1].signal_flags, ADS_SPAN_SIGNAL_BOOST_ONLY);
    // Unknown bit (1 << 7) ignored -> 0.
    assert_eq!(findings[2].signal_flags, 0);
    // BOOST_ONLY | (1 << 7) -> BOOST_ONLY.
    assert_eq!(findings[3].signal_flags, ADS_SPAN_SIGNAL_BOOST_ONLY);

    // Non-zero reserved[4] MUST be rejected at ABI boundary.
    let err = plugin
        .analyze_batch(&[RuntimeChunkInput {
            chunk_id: 5,
            data: b"BADRES".to_vec(),
            field_name: None,
        }])
        .expect_err("non-zero reserved[4] must fail");
    assert!(
        matches!(err, PluginError::PluginInvocationFailed { .. }),
        "unexpected error for non-zero reserved[4]: {err:?}"
    );

    // --- NativeOutOfProcess ---
    let oop_cfg = OutOfProcessPoolConfig {
        effective_cpu_threads: 8,
        max_oop_workers: 4,
        child_memory_limit_bytes: Some(256 * 1024 * 1024),
        child_cpu_limit_secs: Some(60),
        host_binary_override: Some(crate::native_out_of_process::plugin_host_bin_path()),
        ..OutOfProcessPoolConfig::default()
    };
    let pool = OutOfProcessPool::new(
        "test.analyzer.oop",
        PluginKind::Analyzer,
        lib_path.clone(),
        module_dir.clone(),
        b"{}".to_vec(),
        governor(),
        oop_cfg,
    )
    .expect("create OOP analyzer pool");
    // Analyzer OOP invariant: single worker & no RLIMIT_AS, while RLIMIT_CPU is preserved.
    assert_eq!(pool.pool_size(), 1);
    assert_eq!(pool.child_memory_limit_bytes(), None);
    assert_eq!(pool.child_cpu_limit_secs(), Some(60));

    let adapter = PluginAnalyzerAdapter::from_backend(
        "test.analyzer.oop",
        AnalyzerManifestMetadata {
            target_detectors: vec![
                String::from("custom.secret"),
                String::from("ru.address"),
                String::from("ru.full_name"),
            ],
            ..AnalyzerManifestMetadata::default()
        },
        PluginAnalyzerConfig::default(),
        governor(),
        Arc::new(PluginAnalyzerBackend::OutOfProcess(Arc::new(pool))),
    );

    let out_boost = adapter.analyze_text("BOOST!");
    assert_eq!(out_boost.signals.len(), 1);
    assert_eq!(out_boost.signals[0].detector_key, "ru.address");
    assert!(out_boost.signals[0].boost_only);

    let out_unk = adapter.analyze_text("UNKBIT");
    assert_eq!(out_unk.signals.len(), 1);
    assert_eq!(out_unk.signals[0].detector_key, "ru.full_name");
    assert!(!out_unk.signals[0].boost_only);

    let out_both = adapter.analyze_text("BOSTUK");
    assert_eq!(out_both.signals.len(), 1);
    assert!(out_both.signals[0].boost_only);

    let out_bad_res = adapter.analyze_text("BADRES");
    assert_eq!(out_bad_res.signals.len(), 0);
    assert!(out_bad_res.fault.is_some());

    // Regression F3: after a single transient OOP fault, the next healthy call MUST return
    // `fault: None` (not leak cumulative backend fault_count onto healthy batches).
    let out_recovered = adapter.analyze_text("BOOST!");
    assert_eq!(out_recovered.signals.len(), 1);
    assert!(out_recovered.signals[0].boost_only);
    assert!(
        out_recovered.fault.is_none(),
        "healthy call after transient OOP fault must not report a fault: {:?}",
        out_recovered.fault
    );
}

#[test]
fn rpc_analyze_batch_resp_cbor_backward_compat_without_signal_flags() {
    // Simulate an older OOP worker encoding RpcAnalyzeBatchResp without `signal_flags`.
    #[derive(serde::Serialize)]
    struct LegacySpanFinding {
        chunk_id: u64,
        detector_key: String,
        start: u32,
        end: u32,
        confidence_bp: u16,
        external_llr: Option<f64>,
    }
    #[derive(serde::Serialize)]
    struct LegacyResp {
        findings: Vec<LegacySpanFinding>,
    }

    let legacy = LegacyResp {
        findings: vec![LegacySpanFinding {
            chunk_id: 9,
            detector_key: String::from("ru.full_name"),
            start: 0,
            end: 5,
            confidence_bp: 9000,
            external_llr: Some(2.0),
        }],
    };
    let mut bytes = Vec::new();
    ciborium::into_writer(&legacy, &mut bytes).expect("encode legacy CBOR");
    let decoded: RpcAnalyzeBatchResp =
        ciborium::from_reader(Cursor::new(&bytes)).expect("decode into RpcAnalyzeBatchResp");
    assert_eq!(decoded.findings.len(), 1);
    assert_eq!(decoded.findings[0].signal_flags, 0);
}

#[test]
fn wasm_analyzer_v1_2_defaults_signal_flags_to_zero_boost_only_false() {
    let wasm_bytes = wasm_fixtures::analyzer_wasm_bytes();
    let sandbox = WasmSandbox::from_bytes(
        "test.wasm.analyzer",
        PluginKind::Analyzer,
        wasm_bytes,
        governor(),
        WasmSandboxConfig::default(),
    )
    .expect("instantiate wasm analyzer");
    let raw = sandbox
        .analyze_batch(
            &[RuntimeChunkInput {
                chunk_id: 1,
                data: b"contact SECRET here".to_vec(),
                field_name: None,
            }],
            None,
        )
        .expect("wasm analyze_batch");
    for f in &raw {
        assert_eq!(f.signal_flags, 0);
    }

    let adapter = PluginAnalyzerAdapter::from_backend(
        "test.wasm.analyzer",
        AnalyzerManifestMetadata {
            target_detectors: vec![String::from("custom.secret")],
            ..AnalyzerManifestMetadata::default()
        },
        PluginAnalyzerConfig::default(),
        governor(),
        Arc::new(PluginAnalyzerBackend::Wasm(Arc::new(sandbox))),
    );
    let out = adapter.analyze_text("contact SECRET here");
    assert_eq!(out.signals.len(), 1);
    assert_eq!(out.signals[0].detector_key, "custom.secret");
    assert!(!out.signals[0].boost_only);
}

// ---------------------------------------------------------------------------
// 2. Lazy OnceLock initialization, >4 MiB companion fstat cache, tamper detection
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::too_many_lines)]
fn lazy_once_lock_init_defers_over_4mib_companions_caches_fstat_and_detects_tamper() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let module_dir = tmp.path().join("ads-analyzer-onnx-ner");
    fs::create_dir_all(&module_dir).expect("mkdir module_dir");

    let target = current_native_target_triple();
    let lib_src = c_fixtures::analyzer_cdylib_path();
    let lib_bytes = fs::read(lib_src).expect("read c fixture cdylib");
    let lib_name = lib_src
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("libanalyzer.so");
    fs::write(module_dir.join(lib_name), &lib_bytes).expect("write cdylib");

    // Small manifest (<= 4 MiB) + two > 4 MiB companions (libonnxruntime.so, model.int8.onnx).
    let manifest_bytes = b"id = \"ads-analyzer-onnx-ner\"\nkind = \"analyzer\"\n";
    let large_len = usize::try_from(LAZY_COMPANION_THRESHOLD_BYTES).unwrap() + 64 * 1024;
    let ort_bytes = vec![0xAAu8; large_len];
    let model_bytes = vec![0x55u8; large_len];

    fs::write(module_dir.join("manifest.toml"), manifest_bytes).expect("write manifest");
    fs::write(module_dir.join("libonnxruntime.so"), &ort_bytes).expect("write ort");
    fs::write(module_dir.join("model.int8.onnx"), &model_bytes).expect("write model");

    let sk = SigningKey::from_bytes(&[19u8; 32]);
    let index = serde_json::json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": [
            {
                "id": "ads-analyzer-onnx-ner",
                "version": "1.0.0",
                "kind": "analyzer",
                "abi": "native-c-abi",
                "target_triple": target,
                "filename": lib_name,
                "sha256_hex": sha256_hex(&lib_bytes),
                "size_bytes": lib_bytes.len(),
                "requires_core": ">=0.1.0",
                "companions": [
                    {
                        "filename": "manifest.toml",
                        "sha256_hex": sha256_hex(manifest_bytes),
                        "size_bytes": manifest_bytes.len()
                    },
                    {
                        "filename": "libonnxruntime.so",
                        "sha256_hex": sha256_hex(&ort_bytes),
                        "size_bytes": ort_bytes.len()
                    },
                    {
                        "filename": "model.int8.onnx",
                        "sha256_hex": sha256_hex(&model_bytes),
                        "size_bytes": model_bytes.len()
                    }
                ]
            }
        ]
    });
    let index_bytes = serde_json::to_vec(&index).expect("serialize index");
    let sig = sk.sign(&index_bytes);
    fs::write(module_dir.join("bundle-index.json"), &index_bytes).expect("write index");
    fs::write(module_dir.join("bundle-index.sig"), sig.to_bytes()).expect("write sig");

    let mut trust_store = RegistryTrustStore::empty();
    trust_store
        .add_official_pubkey(&sk.verifying_key().to_bytes())
        .expect("add pubkey");

    // Step 1: Lazy verification during Workspace::open defers the two >4 MiB companions
    // without reading/hashing them.
    let lazy = verify_installed_module_dir_lazy(
        &module_dir,
        "ads-analyzer-onnx-ner",
        target,
        &trust_store,
    )
    .expect("lazy verify must succeed");
    assert_eq!(lazy.deferred_files().len(), 2);

    let cache = Arc::new(DeferredDigestCache::new());
    let adapter = PluginAnalyzerAdapter::from_lazy_verified_with_cache(
        lazy.clone(),
        AnalyzerManifestMetadata {
            target_detectors: vec![String::from("custom.secret")],
            ..AnalyzerManifestMetadata::default()
        },
        AnalyzerLaunchMode::NativeInProcess,
        b"{}".to_vec(),
        governor(),
        PluginAnalyzerConfig::default(),
        Some(Arc::clone(&cache)),
    );
    assert!(
        !adapter.is_initialized(),
        "adapter must NOT initialize during Workspace::open"
    );
    assert!(cache.is_empty(), "cache must remain empty before preflight");

    // Step 2: First ensure_initialized() hashes both >4 MiB files and loads the cdylib.
    adapter
        .ensure_initialized()
        .expect("preflight ensure_initialized must succeed");
    assert!(adapter.is_initialized());
    let stats1 = adapter
        .deferred_verify_stats()
        .expect("verify stats recorded");
    assert_eq!(stats1.hashed_files, 2);
    assert_eq!(stats1.cache_hits, 0);

    let out = adapter.analyze_text("SECRET");
    assert_eq!(out.signals.len(), 1);
    assert_eq!(out.signals[0].detector_key, "custom.secret");

    // Step 3: Re-verifying untouched files hits the (dev, ino, size, mtime_ns, ctime_ns) cache.
    let (_verified, stats2) = lazy
        .verify_deferred_files_with_cache(&cache)
        .expect("cached preflight must succeed");
    assert_eq!(stats2.hashed_files, 0);
    assert_eq!(stats2.cache_hits, 2);

    // Step 3b (F2): Lazy OOP preflight eagerly warms up the worker and executes `init()` during
    // `ensure_initialized()` (not deferred to first `analyze_batch`).
    let oop_cfg = OutOfProcessPoolConfig {
        host_binary_override: Some(crate::native_out_of_process::plugin_host_bin_path()),
        ..OutOfProcessPoolConfig::default()
    };
    let adapter_oop_ok = PluginAnalyzerAdapter::from_lazy_verified_with_cache(
        lazy.clone(),
        AnalyzerManifestMetadata {
            target_detectors: vec![String::from("custom.secret")],
            ..AnalyzerManifestMetadata::default()
        },
        AnalyzerLaunchMode::NativeOutOfProcess(oop_cfg.clone()),
        b"{}".to_vec(),
        governor(),
        PluginAnalyzerConfig::default(),
        Some(Arc::clone(&cache)),
    );
    adapter_oop_ok
        .ensure_initialized()
        .expect("lazy OOP preflight with valid config must succeed");
    assert_eq!(adapter_oop_ok.analyze_text("SECRET").signals.len(), 1);

    let adapter_oop_bad_init = PluginAnalyzerAdapter::from_lazy_verified_with_cache(
        lazy.clone(),
        AnalyzerManifestMetadata {
            target_detectors: vec![String::from("custom.secret")],
            ..AnalyzerManifestMetadata::default()
        },
        AnalyzerLaunchMode::NativeOutOfProcess(oop_cfg),
        br#"{"FAIL_INIT":true}"#.to_vec(),
        governor(),
        PluginAnalyzerConfig::default(),
        Some(Arc::clone(&cache)),
    );
    adapter_oop_bad_init
        .ensure_initialized()
        .expect_err("lazy OOP ensure_initialized must fail eagerly when worker init() fails");

    // Step 4 (F6): Atomically replacing model.int8.onnx via temp file + rename (new inode)
    // guarantees deterministic cache invalidation regardless of kernel timer granularity,
    // and returns ArtifactDigestMismatch BEFORE init().
    let mut tampered = model_bytes;
    tampered[0] ^= 0xFF;
    let tmp_tamper = module_dir.join("model.int8.onnx.tmp");
    fs::write(&tmp_tamper, &tampered).expect("write tampered model tmp");
    fs::rename(&tmp_tamper, module_dir.join("model.int8.onnx")).expect("atomic replace model");

    let tamper_err = lazy
        .verify_deferred_files_with_cache(&cache)
        .expect_err("tampered >4 MiB companion must fail");
    assert!(
        matches!(tamper_err, BundleError::ArtifactDigestMismatch { ref filename, .. } if filename == "model.int8.onnx"),
        "expected ArtifactDigestMismatch for model.int8.onnx, got {tamper_err:?}"
    );

    // And a new lazy adapter over the tampered directory MUST fail ensure_initialized() before init.
    let lazy_tampered = verify_installed_module_dir_lazy(
        &module_dir,
        "ads-analyzer-onnx-ner",
        target,
        &trust_store,
    )
    .expect("lazy open still defers >4 MiB check");
    let adapter_tampered = PluginAnalyzerAdapter::from_lazy_verified_with_cache(
        lazy_tampered,
        AnalyzerManifestMetadata {
            target_detectors: vec![String::from("custom.secret")],
            ..AnalyzerManifestMetadata::default()
        },
        AnalyzerLaunchMode::NativeInProcess,
        b"{}".to_vec(),
        governor(),
        PluginAnalyzerConfig::default(),
        Some(cache),
    );
    let init_err = adapter_tampered
        .ensure_initialized()
        .expect_err("tampered companion must block ensure_initialized");
    assert!(
        init_err.contains("model.int8.onnx"),
        "expected model.int8.onnx in error, got: {init_err}"
    );
}

// ---------------------------------------------------------------------------
// 3. 8 concurrent threads with semaphore=1 do not trigger false DisabledFaulted
// ---------------------------------------------------------------------------

struct SlowConcurrencyTrackingBackend {
    sleep_per_call: Duration,
    in_flight: AtomicUsize,
    peak_in_flight: AtomicUsize,
    calls: AtomicUsize,
}

impl AnalyzerRuntimeBackend for SlowConcurrencyTrackingBackend {
    fn analyze_batch(
        &self,
        chunks: &[RuntimeChunkInput],
        _cancel: Option<&AtomicBool>,
    ) -> Result<Vec<RuntimeSpanFinding>, PluginError> {
        let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_in_flight.fetch_max(cur, Ordering::SeqCst);
        self.calls.fetch_add(1, Ordering::SeqCst);
        thread::sleep(self.sleep_per_call);
        self.in_flight.fetch_sub(1, Ordering::SeqCst);

        Ok(chunks
            .iter()
            .map(|c| RuntimeSpanFinding {
                chunk_id: c.chunk_id,
                detector_key: String::from("ru.full_name"),
                start: 0,
                end: u32::try_from(c.data.len()).unwrap_or(0),
                confidence_bp: 9000,
                external_llr: Some(2.0),
                signal_flags: 0,
            })
            .collect())
    }
}

#[test]
fn eight_threads_under_semaphore_one_never_trigger_false_supervisor_timeout() {
    let mock = Arc::new(SlowConcurrencyTrackingBackend {
        sleep_per_call: Duration::from_millis(25),
        in_flight: AtomicUsize::new(0),
        peak_in_flight: AtomicUsize::new(0),
        calls: AtomicUsize::new(0),
    });

    // 8 threads * 25ms = 200ms total queue time, which exceeds call_timeout (100ms),
    // yet each individual inference is 25ms < 100ms because the semaphore is acquired BEFORE timing.
    let adapter = Arc::new(PluginAnalyzerAdapter::from_backend(
        "mock.slow.ner",
        AnalyzerManifestMetadata {
            target_detectors: vec![String::from("ru.full_name")],
            ..AnalyzerManifestMetadata::default()
        },
        PluginAnalyzerConfig {
            max_concurrent_inferences: 1,
            max_consecutive_faults: 3,
            call_timeout: Some(Duration::from_millis(100)),
        },
        governor(),
        Arc::clone(&mock) as Arc<dyn AnalyzerRuntimeBackend>,
    ));
    assert_eq!(adapter.max_concurrent_inferences(), 1);

    let mut handles = Vec::new();
    for _ in 0..8 {
        let a = Arc::clone(&adapter);
        handles.push(thread::spawn(move || a.analyze_text("Иван Петров")));
    }

    for h in handles {
        let out = h.join().expect("worker thread panicked");
        assert!(out.fault.is_none(), "unexpected fault: {:?}", out.fault);
        assert_eq!(out.signals.len(), 1);
    }

    assert_eq!(mock.calls.load(Ordering::SeqCst), 8);
    assert_eq!(
        mock.peak_in_flight.load(Ordering::SeqCst),
        1,
        "semaphore must cap concurrent inferences at 1"
    );
    assert_eq!(adapter.supervisor_state(), PluginState::Active);
    assert_eq!(adapter.fault_summary().fault_count, 0);
}

// ---------------------------------------------------------------------------
// 4. Hostile plugin sanitization + 3 real faults -> DisabledFaulted
// ---------------------------------------------------------------------------

struct HostileBackend {
    mode: AtomicUsize, // 0 = hostile spans, 1 = error
    calls: AtomicUsize,
}

impl AnalyzerRuntimeBackend for HostileBackend {
    fn analyze_batch(
        &self,
        chunks: &[RuntimeChunkInput],
        _cancel: Option<&AtomicBool>,
    ) -> Result<Vec<RuntimeSpanFinding>, PluginError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.mode.load(Ordering::SeqCst) == 1 {
            return Err(PluginError::PluginInvocationFailed {
                status: 12,
                message: String::from("simulated RPC timeout"),
            });
        }
        let cid = chunks[0].chunk_id;
        Ok(vec![
            // 1. start == end -> dropped_out_of_bounds
            RuntimeSpanFinding {
                chunk_id: cid,
                detector_key: String::from("ru.full_name"),
                start: 2,
                end: 2,
                confidence_bp: 9000,
                external_llr: Some(1.0),
                signal_flags: 0,
            },
            // 2. end > len -> dropped_out_of_bounds
            RuntimeSpanFinding {
                chunk_id: cid,
                detector_key: String::from("ru.full_name"),
                start: 0,
                end: 999,
                confidence_bp: 9000,
                external_llr: Some(1.0),
                signal_flags: 0,
            },
            // 3. Invalid UTF-8 boundary inside Cyrillic "Иван" (2 bytes per char) -> dropped_invalid_utf8
            RuntimeSpanFinding {
                chunk_id: cid,
                detector_key: String::from("ru.full_name"),
                start: 1,
                end: 3,
                confidence_bp: 9000,
                external_llr: Some(1.0),
                signal_flags: 0,
            },
            // 4. NaN LLR -> dropped_non_finite_llr
            RuntimeSpanFinding {
                chunk_id: cid,
                detector_key: String::from("ru.full_name"),
                start: 0,
                end: 8,
                confidence_bp: 9000,
                external_llr: Some(f64::NAN),
                signal_flags: 0,
            },
            // 5. +Inf LLR -> dropped_non_finite_llr
            RuntimeSpanFinding {
                chunk_id: cid,
                detector_key: String::from("ru.full_name"),
                start: 0,
                end: 8,
                confidence_bp: 9000,
                external_llr: Some(f64::INFINITY),
                signal_flags: 0,
            },
            // 6. Untargeted detector outside target_detectors -> dropped_untargeted_detector
            RuntimeSpanFinding {
                chunk_id: cid,
                detector_key: String::from("secret.aws_key"),
                start: 0,
                end: 8,
                confidence_bp: 9500,
                external_llr: Some(5.0),
                signal_flags: 0,
            },
            // 7. Valid span with +42.0 LLR -> clamped to +12.0, boost_only = false
            RuntimeSpanFinding {
                chunk_id: cid,
                detector_key: String::from("ru.full_name"),
                start: 0,
                end: 8,
                confidence_bp: 12_000, // clamped to 10_000
                external_llr: Some(42.0),
                signal_flags: 1 << 7, // unknown bit ignored
            },
            // 8. Valid span with -99.0 LLR -> clamped to -12.0, boost_only = true
            RuntimeSpanFinding {
                chunk_id: cid,
                detector_key: String::from("ru.full_name"),
                start: 0,
                end: 8,
                confidence_bp: 8800,
                external_llr: Some(-99.0),
                signal_flags: ADS_SPAN_SIGNAL_BOOST_ONLY | (1 << 5),
            },
        ])
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn hostile_plugin_sanitization_counters_clamping_and_disabled_faulted() {
    let hostile = Arc::new(HostileBackend {
        mode: AtomicUsize::new(0),
        calls: AtomicUsize::new(0),
    });
    let adapter = PluginAnalyzerAdapter::from_backend(
        "hostile.ner",
        AnalyzerManifestMetadata {
            target_detectors: vec![String::from("ru.full_name")],
            ..AnalyzerManifestMetadata::default()
        },
        PluginAnalyzerConfig::default(),
        governor(),
        Arc::clone(&hostile) as Arc<dyn AnalyzerRuntimeBackend>,
    );

    let out = adapter.analyze_text("Иван"); // 8 UTF-8 bytes
    assert!(out.fault.is_none());
    assert_eq!(out.signals.len(), 2);
    assert!((out.signals[0].external_llr - 12.0).abs() < f64::EPSILON);
    assert_eq!(out.signals[0].confidence_bp, 10_000);
    assert!(!out.signals[0].boost_only);
    assert!((out.signals[1].external_llr - (-12.0)).abs() < f64::EPSILON);
    assert!(out.signals[1].boost_only);

    let stats = adapter.sanitization_stats();
    assert_eq!(stats.dropped_out_of_bounds, 2);
    assert_eq!(stats.dropped_invalid_utf8, 1);
    assert_eq!(stats.dropped_non_finite_llr, 2);
    assert_eq!(stats.dropped_untargeted_detector, 1);

    // Trigger 3 consecutive real failures -> DisabledFaulted with PluginFaultSummary.
    hostile.mode.store(1, Ordering::SeqCst);
    for expected_faults in 1..=3u64 {
        let res = adapter.analyze_text("Иван");
        assert_eq!(res.signals.len(), 0);
        let summary = res.fault.expect("fault summary expected");
        assert_eq!(summary.plugin_id, "hostile.ner");
        assert_eq!(summary.fault_count, expected_faults);
        assert_eq!(summary.disabled_faulted, expected_faults == 3);
    }
    assert_eq!(adapter.supervisor_state(), PluginState::DisabledFaulted);

    // 4th call MUST bypass the backend completely.
    let calls_before = hostile.calls.load(Ordering::SeqCst);
    let bypassed = adapter.analyze_text("Иван");
    assert_eq!(bypassed.signals.len(), 0);
    assert!(bypassed.fault.as_ref().is_some_and(|f| f.disabled_faulted));
    assert_eq!(hostile.calls.load(Ordering::SeqCst), calls_before);
}

// ---------------------------------------------------------------------------
// 5. Record batching with field_name and max_batch_chunks / max_chunk_bytes
// ---------------------------------------------------------------------------

type RecordedBatches = Vec<Vec<(Option<String>, usize)>>;

struct RecordingBatchBackend {
    batches: Mutex<RecordedBatches>,
}

impl AnalyzerRuntimeBackend for RecordingBatchBackend {
    fn analyze_batch(
        &self,
        chunks: &[RuntimeChunkInput],
        _cancel: Option<&AtomicBool>,
    ) -> Result<Vec<RuntimeSpanFinding>, PluginError> {
        let recorded: Vec<(Option<String>, usize)> = chunks
            .iter()
            .map(|c| (c.field_name.clone(), c.data.len()))
            .collect();
        self.batches.lock().unwrap().push(recorded);

        let mut out = Vec::new();
        for c in chunks {
            let s = std::str::from_utf8(&c.data).expect("chunk must be valid UTF-8");
            if let Some(pos) = s.find("Иван") {
                out.push(RuntimeSpanFinding {
                    chunk_id: c.chunk_id,
                    detector_key: String::from("ru.full_name"),
                    start: u32::try_from(pos).unwrap(),
                    end: u32::try_from(pos + "Иван".len()).unwrap(),
                    confidence_bp: 9100,
                    external_llr: Some(3.0),
                    signal_flags: 0,
                });
            }
        }
        Ok(out)
    }
}

#[test]
fn analyze_record_batches_by_max_batch_chunks_and_max_chunk_bytes_with_field_names() {
    let recorder = Arc::new(RecordingBatchBackend {
        batches: Mutex::new(Vec::new()),
    });

    // max_batch_chunks = 2, max_chunk_bytes = 1024, supports_field_names = true.
    let adapter = PluginAnalyzerAdapter::from_backend(
        "batch.ner",
        AnalyzerManifestMetadata {
            target_detectors: vec![String::from("ru.full_name")],
            max_batch_chunks: 2,
            max_chunk_bytes: 1024,
            supports_field_names: true,
            estimated_rss_mib: Some(320),
            ort_abi_version: None,
        },
        PluginAnalyzerConfig::default(),
        governor(),
        Arc::clone(&recorder) as Arc<dyn AnalyzerRuntimeBackend>,
    );

    // Field 0: >1024 bytes of Cyrillic ('а' = 2 bytes * 520 = 1040 bytes) + "Иван" at offset 1040.
    let mut long_field = "а".repeat(520);
    let expected_offset_in_f0 = long_field.len();
    long_field.push_str("Иван");

    let out = adapter.analyze_record(&[
        RecordField {
            name: "full_name",
            value: &long_field,
        },
        RecordField {
            name: "comment",
            value: "Привет, Иван!",
        },
        RecordField {
            name: "notes",
            value: "Без совпадений",
        },
    ]);
    assert!(out.fault.is_none());

    // Field 0 splits into 2 chunks (<= 1024 B each), Field 1 = 1 chunk, Field 2 = 1 chunk => 4 chunks total.
    // With max_batch_chunks = 2 => 2 batches of 2 chunks each!
    let batches = recorder.batches.lock().unwrap().clone();
    assert_eq!(batches.len(), 2);
    assert_eq!(batches[0].len(), 2);
    assert_eq!(batches[1].len(), 2);
    assert_eq!(batches[0][0].0.as_deref(), Some("full_name"));
    assert_eq!(batches[0][1].0.as_deref(), Some("full_name"));
    assert_eq!(batches[1][0].0.as_deref(), Some("comment"));
    assert_eq!(batches[1][1].0.as_deref(), Some("notes"));
    assert!(batches[0][0].1 <= 1024);
    assert!(batches[0][1].1 <= 1024);

    // Offsets must be remapped to the full field value coordinates!
    assert_eq!(out.signals.len(), 2);
    assert_eq!(out.signals[0].field_index, Some(0));
    assert_eq!(out.signals[0].start, expected_offset_in_f0);
    assert_eq!(out.signals[0].end, expected_offset_in_f0 + "Иван".len());
    assert_eq!(
        &long_field[out.signals[0].start..out.signals[0].end],
        "Иван"
    );

    let f1 = "Привет, Иван!";
    let expected_f1_start = f1.find("Иван").unwrap();
    assert_eq!(out.signals[1].field_index, Some(1));
    assert_eq!(out.signals[1].start, expected_f1_start);
    assert_eq!(out.signals[1].end, expected_f1_start + "Иван".len());

    // When supports_field_names == false, field_name MUST be None.
    let recorder_no_fields = Arc::new(RecordingBatchBackend {
        batches: Mutex::new(Vec::new()),
    });
    let adapter_no_fields = PluginAnalyzerAdapter::from_backend(
        "batch.nofields",
        AnalyzerManifestMetadata {
            target_detectors: vec![String::from("ru.full_name")],
            max_batch_chunks: 4,
            max_chunk_bytes: 1024,
            supports_field_names: false,
            estimated_rss_mib: None,
            ort_abi_version: None,
        },
        PluginAnalyzerConfig::default(),
        governor(),
        Arc::clone(&recorder_no_fields) as Arc<dyn AnalyzerRuntimeBackend>,
    );
    let _ = adapter_no_fields.analyze_record(&[RecordField {
        name: "full_name",
        value: "Иван",
    }]);
    let nf_batches = recorder_no_fields.batches.lock().unwrap().clone();
    assert_eq!(nf_batches.len(), 1);
    assert_eq!(nf_batches[0][0].0, None);
}

#[test]
fn plugin_analyzer_adapter_works_through_dyn_ads_detect_analyzer_backend() {
    let lib_path = c_fixtures::analyzer_cdylib_path().to_path_buf();
    let module_dir = lib_path.parent().unwrap().to_path_buf();
    let plugin = NativeInProcessRuntime::load_from_path(
        &lib_path,
        &module_dir,
        PluginKind::Analyzer,
        b"{}",
        governor(),
    )
    .expect("load analyzer in-process");

    let backend: Arc<dyn AnalyzerBackend> = Arc::new(PluginAnalyzerAdapter::from_backend(
        "dyn.analyzer.test",
        AnalyzerManifestMetadata {
            target_detectors: vec![
                String::from("custom.secret"),
                String::from("ru.address"),
            ],
            ..AnalyzerManifestMetadata::default()
        },
        PluginAnalyzerConfig::default(),
        governor(),
        Arc::new(PluginAnalyzerBackend::NativeInProcess(Arc::new(plugin))),
    ));

    assert_eq!(backend.backend_id(), "dyn.analyzer.test");
    backend
        .ensure_initialized()
        .expect("dyn AnalyzerBackend ensure_initialized must succeed");

    let text_out = backend.analyze_text("BOOST!");
    assert!(text_out.fault.is_none());
    assert_eq!(text_out.signals.len(), 1);
    assert_eq!(text_out.signals[0].detector_key, "ru.address");
    assert!(text_out.signals[0].boost_only);
    assert_eq!(text_out.signals[0].field_index, None);

    let rec_out = backend.analyze_record(&[
        RecordField {
            name: "col_a",
            value: "SECRET",
        },
        RecordField {
            name: "col_b",
            value: "BOOST!",
        },
    ]);
    assert!(rec_out.fault.is_none());
    assert_eq!(rec_out.signals.len(), 2);
    assert_eq!(rec_out.signals[0].field_index, Some(0));
    assert!(!rec_out.signals[0].boost_only);
    assert_eq!(rec_out.signals[1].field_index, Some(1));
    assert!(rec_out.signals[1].boost_only);
}

// ---------------------------------------------------------------------------
// 6. Regression tests: OOP semaphore cap, post-acquire DisabledFaulted re-check,
//    non-analyzer kind rejection before load+init, and backend fault propagation
// ---------------------------------------------------------------------------

fn make_signed_lazy_module(
    dir: &std::path::Path,
    module_id: &str,
    kind: &str,
    artifact_name: &str,
    artifact_bytes: &[u8],
) -> ads_plugin_runtime::LazyVerifiedInstalledModule {
    let module_dir = dir.join(module_id);
    fs::create_dir_all(&module_dir).expect("mkdir module_dir");
    fs::write(module_dir.join(artifact_name), artifact_bytes).expect("write artifact");

    let target = current_native_target_triple();
    let sk = SigningKey::from_bytes(&[23u8; 32]);
    let index = serde_json::json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": [
            {
                "id": module_id,
                "version": "1.0.0",
                "kind": kind,
                "abi": "native-c-abi",
                "target_triple": target,
                "filename": artifact_name,
                "sha256_hex": sha256_hex(artifact_bytes),
                "size_bytes": artifact_bytes.len(),
                "requires_core": ">=0.1.0",
                "companions": []
            }
        ]
    });
    let index_bytes = serde_json::to_vec(&index).expect("serialize index");
    let sig = sk.sign(&index_bytes);
    fs::write(module_dir.join("bundle-index.json"), &index_bytes).expect("write index");
    fs::write(module_dir.join("bundle-index.sig"), sig.to_bytes()).expect("write sig");

    let mut trust_store = RegistryTrustStore::empty();
    trust_store
        .add_official_pubkey(&sk.verifying_key().to_bytes())
        .expect("add pubkey");

    verify_installed_module_dir_lazy(&module_dir, module_id, target, &trust_store)
        .expect("lazy verify must succeed")
}

#[test]
fn oop_lazy_adapter_caps_semaphore_permits_to_one_even_when_config_requests_two() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let lazy = make_signed_lazy_module(
        tmp.path(),
        "ads-analyzer-oop-cap",
        "analyzer",
        "libdummy.so",
        b"dummy-binary",
    );

    let cfg_two = PluginAnalyzerConfig {
        max_concurrent_inferences: 2,
        ..PluginAnalyzerConfig::default()
    };

    let adapter_oop = PluginAnalyzerAdapter::from_lazy_verified_with_cache(
        lazy.clone(),
        AnalyzerManifestMetadata::default(),
        AnalyzerLaunchMode::NativeOutOfProcess(OutOfProcessPoolConfig::default()),
        br#"{"max_concurrent_inferences": 2}"#.to_vec(),
        governor(),
        cfg_two.clone(),
        None,
    );
    assert_eq!(
        adapter_oop.max_concurrent_inferences(),
        1,
        "NativeOutOfProcess has 1 worker and must cap semaphore permits to 1"
    );

    // Sanity check: NativeInProcess still honors max_concurrent_inferences = 2.
    let adapter_in_proc = PluginAnalyzerAdapter::from_lazy_verified_with_cache(
        lazy,
        AnalyzerManifestMetadata::default(),
        AnalyzerLaunchMode::NativeInProcess,
        br#"{"max_concurrent_inferences": 2}"#.to_vec(),
        governor(),
        cfg_two,
        None,
    );
    assert_eq!(adapter_in_proc.max_concurrent_inferences(), 2);
}

struct BlockingFaultingBackend {
    calls: AtomicUsize,
    entered: (Mutex<bool>, Condvar),
    release: (Mutex<bool>, Condvar),
}

impl AnalyzerRuntimeBackend for BlockingFaultingBackend {
    fn analyze_batch(
        &self,
        _chunks: &[RuntimeChunkInput],
        _cancel: Option<&AtomicBool>,
    ) -> Result<Vec<RuntimeSpanFinding>, PluginError> {
        let call_num = self.calls.fetch_add(1, Ordering::SeqCst);
        if call_num == 0 {
            {
                let mut entered = self.entered.0.lock().unwrap();
                *entered = true;
                self.entered.1.notify_all();
            }
            let mut released = self.release.0.lock().unwrap();
            while !*released {
                released = self.release.1.wait(released).unwrap();
            }
        }
        Err(PluginError::PluginInvocationFailed {
            status: 9,
            message: String::from("fatal inference fault"),
        })
    }
}

#[test]
fn queued_thread_rechecks_disabled_faulted_after_acquiring_semaphore_permit() {
    let backend = Arc::new(BlockingFaultingBackend {
        calls: AtomicUsize::new(0),
        entered: (Mutex::new(false), Condvar::new()),
        release: (Mutex::new(false), Condvar::new()),
    });

    let adapter = Arc::new(PluginAnalyzerAdapter::from_backend(
        "queued.fault.ner",
        AnalyzerManifestMetadata {
            target_detectors: vec![String::from("ru.full_name")],
            ..AnalyzerManifestMetadata::default()
        },
        PluginAnalyzerConfig {
            max_concurrent_inferences: 1,
            max_consecutive_faults: 1,
            call_timeout: None,
        },
        governor(),
        Arc::clone(&backend) as Arc<dyn AnalyzerRuntimeBackend>,
    ));

    let a1 = Arc::clone(&adapter);
    let t1 = thread::spawn(move || a1.analyze_text("Иван Петров"));

    // Wait until thread 1 holds the single semaphore permit inside analyze_batch.
    {
        let mut entered = backend.entered.0.lock().unwrap();
        while !*entered {
            entered = backend.entered.1.wait(entered).unwrap();
        }
    }

    // Spawn thread 2 while adapter is still Active; it passes the pre-semaphore check
    // and blocks waiting on semaphore.acquire().
    let a2 = Arc::clone(&adapter);
    let t2 = thread::spawn(move || a2.analyze_text("Анна Сидорова"));
    thread::sleep(Duration::from_millis(30));

    // Release thread 1 so it returns an error and trips supervisor to DisabledFaulted.
    {
        let mut released = backend.release.0.lock().unwrap();
        *released = true;
        backend.release.1.notify_all();
    }

    let out1 = t1.join().expect("t1 panicked");
    let out2 = t2.join().expect("t2 panicked");

    assert!(out1.fault.as_ref().is_some_and(|f| f.disabled_faulted));
    assert!(out2.fault.as_ref().is_some_and(|f| f.disabled_faulted));
    assert_eq!(
        backend.calls.load(Ordering::SeqCst),
        1,
        "thread 2 must not invoke analyze_batch after thread 1 tripped DisabledFaulted"
    );
}

#[test]
fn lazy_verified_adapter_rejects_non_analyzer_plugin_kind_before_load_and_init() {
    let tmp = tempfile::tempdir().expect("tempdir");
    // Use invalid binary bytes so any attempt to dlopen/load would fail with a loader error
    // instead of UnsupportedPluginKind.
    let lazy = make_signed_lazy_module(
        tmp.path(),
        "ads-validator-wrong-kind",
        "validator",
        "libvalidator.so",
        b"not-an-elf-binary",
    );

    let adapter = PluginAnalyzerAdapter::from_lazy_verified_with_cache(
        lazy,
        AnalyzerManifestMetadata::default(),
        AnalyzerLaunchMode::NativeInProcess,
        b"{}".to_vec(),
        governor(),
        PluginAnalyzerConfig::default(),
        None,
    );

    let err = adapter
        .ensure_initialized()
        .expect_err("non-analyzer plugin kind must be rejected before load+init");
    let expected = PluginError::UnsupportedPluginKind(PluginKind::Validator).to_string();
    assert_eq!(err, expected);
}

struct PreFaultedBackend {
    summary: Option<PluginFaultSummary>,
}

impl AnalyzerRuntimeBackend for PreFaultedBackend {
    fn is_disabled_faulted(&self) -> bool {
        true
    }

    fn runtime_fault_summary(&self) -> Option<PluginFaultSummary> {
        self.summary.clone()
    }

    fn analyze_batch(
        &self,
        _chunks: &[RuntimeChunkInput],
        _cancel: Option<&AtomicBool>,
    ) -> Result<Vec<RuntimeSpanFinding>, PluginError> {
        unreachable!("disabled backend must not be called")
    }
}

#[test]
fn supervisor_state_and_fault_summary_reflect_disabled_underlying_backend() {
    let backend_summary = PluginFaultSummary {
        plugin_id: String::from("underlying.faulted.ner"),
        fault_count: 3,
        disabled_faulted: true,
        last_error: Some(String::from("worker crashed 3 times")),
    };
    let adapter = PluginAnalyzerAdapter::from_backend(
        "underlying.faulted.ner",
        AnalyzerManifestMetadata::default(),
        PluginAnalyzerConfig::default(),
        governor(),
        Arc::new(PreFaultedBackend {
            summary: Some(backend_summary.clone()),
        }),
    );

    // Local adapter supervisor has 0 faults, yet underlying backend is DisabledFaulted.
    assert_eq!(adapter.supervisor_state(), PluginState::DisabledFaulted);
    let summary = adapter.fault_summary();
    assert!(summary.disabled_faulted);
    assert_eq!(summary.fault_count, 3);
    assert_eq!(summary.last_error, backend_summary.last_error);

    // Even when backend.runtime_fault_summary() is None, disabled_faulted must still be true.
    let adapter_no_summary = PluginAnalyzerAdapter::from_backend(
        "underlying.faulted.nosummary",
        AnalyzerManifestMetadata::default(),
        PluginAnalyzerConfig::default(),
        governor(),
        Arc::new(PreFaultedBackend { summary: None }),
    );
    assert_eq!(
        adapter_no_summary.supervisor_state(),
        PluginState::DisabledFaulted
    );
    assert!(adapter_no_summary.fault_summary().disabled_faulted);

    // When backend.is_disabled_faulted() is true but runtime_fault_summary() reports
    // disabled_faulted = false, both fault_summary() and analyze_text() (check_disabled_fault)
    // must normalize disabled_faulted = true.
    let inconsistent_summary = PluginFaultSummary {
        plugin_id: String::from("underlying.faulted.inconsistent"),
        fault_count: 2,
        disabled_faulted: false,
        last_error: Some(String::from("inconsistent summary")),
    };
    let adapter_inconsistent = PluginAnalyzerAdapter::from_backend(
        "underlying.faulted.inconsistent",
        AnalyzerManifestMetadata::default(),
        PluginAnalyzerConfig::default(),
        governor(),
        Arc::new(PreFaultedBackend {
            summary: Some(inconsistent_summary),
        }),
    );
    assert!(adapter_inconsistent.fault_summary().disabled_faulted);
    let out = adapter_inconsistent.analyze_text("hello world");
    assert!(
        out.fault.as_ref().is_some_and(|f| f.disabled_faulted),
        "check_disabled_fault must guarantee disabled_faulted = true"
    );
}

#[test]
fn lazy_verified_adapter_checks_kind_before_deferred_file_verification_and_exposes_fingerprint_meta()
{
    let tmp = tempfile::tempdir().expect("tempdir");
    // Build a >4 MiB fake artifact for a non-analyzer kind so it becomes a deferred file.
    let big_bytes = vec![0xABu8; 4 * 1024 * 1024 + 64];
    let lazy = make_signed_lazy_module(
        tmp.path(),
        "ads-validator-big-wrong-kind",
        "validator",
        "libvalidator_big.so",
        &big_bytes,
    );
    assert_eq!(
        lazy.deferred_files().len(),
        1,
        "artifact > 4 MiB must be deferred"
    );
    // Tamper the deferred >4 MiB file on disk: if kind check ran AFTER verify_deferred_files,
    // ensure_initialized would fail with ArtifactDigestMismatch instead of UnsupportedPluginKind.
    let artifact_path = lazy.module_dir().join("libvalidator_big.so");
    let mut tampered = big_bytes;
    tampered[0] ^= 0xFF;
    std::fs::write(&artifact_path, &tampered).expect("tamper deferred file");

    let cache = Arc::new(DeferredDigestCache::new());
    let adapter_a = PluginAnalyzerAdapter::from_lazy_verified_with_cache(
        lazy.clone(),
        AnalyzerManifestMetadata::default(),
        AnalyzerLaunchMode::NativeInProcess,
        br#"{"b":2,"a":1}"#.to_vec(),
        governor(),
        PluginAnalyzerConfig::default(),
        Some(Arc::clone(&cache)),
    );
    let adapter_b = PluginAnalyzerAdapter::from_lazy_verified_with_cache(
        lazy,
        AnalyzerManifestMetadata::default(),
        AnalyzerLaunchMode::NativeInProcess,
        br#"{"a":1,"b":2}"#.to_vec(),
        governor(),
        PluginAnalyzerConfig::default(),
        Some(Arc::clone(&cache)),
    );

    // fingerprint_meta is available lazily without reading the >4 MiB file and is canonical over JSON key order.
    let meta_a = AnalyzerBackend::fingerprint_meta(&adapter_a).expect("fingerprint_meta");
    let meta_b = AnalyzerBackend::fingerprint_meta(&adapter_b).expect("fingerprint_meta");
    assert_eq!(meta_a, meta_b);
    assert_eq!(meta_a.plugin_id, "ads-validator-big-wrong-kind");
    assert_eq!(meta_a.config_sha256.len(), 64);
    assert_eq!(meta_a.companion_digest_sha256.len(), 64);
    assert!(!adapter_a.is_initialized());
    assert!(cache.is_empty());

    let err = adapter_a
        .ensure_initialized()
        .expect_err("wrong kind must fail before hashing >4 MiB file");
    assert_eq!(
        err,
        PluginError::UnsupportedPluginKind(PluginKind::Validator).to_string()
    );
    assert!(
        cache.is_empty(),
        "deferred verification must not have run for wrong plugin kind"
    );
}
