use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_plugin::{ADS_ERR_RESOURCE_LIMIT, PluginError, PluginKind, PluginState};
use ads_plugin_runtime::{
    OutOfProcessPool, OutOfProcessPoolConfig, RuntimeChildStream, RuntimeExportDistinct,
    RuntimeExportFinding, RuntimeExportObject, RuntimeExportObjectStatus, RuntimeExportSink,
    RuntimeExtractContext, RuntimeExtractOutcome, RuntimeExtractorSink, RuntimeExtractorSource,
    RuntimeOffsetMap, RuntimeProbeInfo, RuntimeProbeMatch, RuntimeProgressInfo, RuntimeRecordField,
    effective_pool_size,
};
use ads_types::LocatorSegment;
use ads_validate::Verdict;

use crate::c_fixtures;

pub(crate) fn plugin_host_bin_path() -> PathBuf {
    use std::sync::OnceLock;
    static HOST_BIN: OnceLock<PathBuf> = OnceLock::new();
    HOST_BIN
        .get_or_init(|| {
            if let Some(p) = std::env::var_os("CARGO_BIN_EXE_ads-plugin-host")
                && !p.is_empty()
            {
                let path = PathBuf::from(p);
                if path.is_file() {
                    return path;
                }
            }
            let name = if cfg!(windows) {
                "ads-plugin-host.exe"
            } else {
                "ads-plugin-host"
            };
            let workspace_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .expect("crates")
                .parent()
                .expect("workspace root");
            let target_dir = std::env::var_os("CARGO_TARGET_DIR")
                .filter(|v| !v.is_empty())
                .map_or_else(|| workspace_root.join("target"), PathBuf::from);
            let active_profile = if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            };
            let mut profile_dir = target_dir.join(active_profile);
            if let Ok(exe) = std::env::current_exe() {
                if let Some(deps_dir) = exe.parent()
                    && deps_dir.file_name().is_some_and(|n| n == "deps")
                    && let Some(dir) = deps_dir.parent()
                {
                    profile_dir = dir.to_path_buf();
                } else {
                    for ancestor in exe.ancestors().skip(1) {
                        if ancestor.parent() == Some(target_dir.as_path()) {
                            profile_dir = ancestor.to_path_buf();
                            break;
                        }
                        if ancestor.file_name().is_some_and(|n| n == "target") {
                            break;
                        }
                    }
                }
            }
            let candidate = profile_dir.join(name);
            if candidate.is_file() {
                return candidate;
            }
            let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
            let mut cmd = std::process::Command::new(cargo);
            cmd.args([
                "build",
                "--offline",
                "-p",
                "ads-plugin-host",
                "--bin",
                "ads-plugin-host",
            ])
            .current_dir(workspace_root);
            if !cfg!(debug_assertions) {
                cmd.arg("--release");
            }
            let status = cmd.status().expect("build ads-plugin-host");
            assert!(status.success(), "cargo build --bin ads-plugin-host failed");
            let built = profile_dir.join(name);
            if built.is_file() {
                return built;
            }
            target_dir.join(active_profile).join(name)
        })
        .clone()
}

struct MemSource {
    data: Vec<u8>,
    pos: usize,
}

impl MemSource {
    fn new(data: impl Into<Vec<u8>>) -> Self {
        Self {
            data: data.into(),
            pos: 0,
        }
    }
}

impl RuntimeExtractorSource for MemSource {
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

type RecordedChildren = Arc<Mutex<Vec<(String, Option<String>, Vec<u8>)>>>;

#[derive(Default)]
struct RecordingSink {
    chunks: Vec<(String, Option<RuntimeOffsetMap>)>,
    locators: Vec<LocatorSegment>,
    records: Vec<Vec<RuntimeRecordField>>,
    children: RecordedChildren,
    progress: Vec<RuntimeProgressInfo>,
}

struct RecordingChild {
    entry_path: String,
    mime_hint: Option<String>,
    buf: Vec<u8>,
    out: RecordedChildren,
}

impl RuntimeChildStream for RecordingChild {
    fn write(&mut self, data: &[u8]) -> Result<(), PluginError> {
        self.buf.extend_from_slice(data);
        Ok(())
    }

    fn finish(self: Box<Self>) -> Result<(), PluginError> {
        self.out
            .lock()
            .unwrap()
            .push((self.entry_path, self.mime_hint, self.buf));
        Ok(())
    }

    fn abort(self: Box<Self>) {}
}

impl RuntimeExtractorSink<'static> for RecordingSink {
    fn emit_chunk(
        &mut self,
        text: &str,
        _base_offset: Option<u64>,
        _encoding: Option<&str>,
        offset_map: Option<&RuntimeOffsetMap>,
    ) -> Result<(), PluginError> {
        self.chunks.push((text.to_owned(), offset_map.cloned()));
        Ok(())
    }

    fn push_locator(&mut self, segment: LocatorSegment) -> Result<(), PluginError> {
        self.locators.push(segment);
        Ok(())
    }

    fn pop_locator(&mut self) {}

    fn open_child_stream(
        &mut self,
        entry_path: &str,
        _known_len: Option<u64>,
        _locator: Option<LocatorSegment>,
        mime_hint: Option<&str>,
    ) -> Result<Box<dyn RuntimeChildStream>, PluginError> {
        Ok(Box::new(RecordingChild {
            entry_path: entry_path.to_owned(),
            mime_hint: mime_hint.map(str::to_owned),
            buf: Vec::new(),
            out: Arc::clone(&self.children),
        }))
    }

    fn emit_record_batch(&mut self, fields: &[RuntimeRecordField]) -> Result<(), PluginError> {
        self.records.push(fields.to_vec());
        Ok(())
    }

    fn emit_progress(&mut self, progress: &RuntimeProgressInfo) -> Result<(), PluginError> {
        self.progress.push(progress.clone());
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

struct VecExportSink {
    out: Arc<Mutex<Vec<u8>>>,
}

impl RuntimeExportSink for VecExportSink {
    fn write(&mut self, data: &[u8]) -> Result<(), PluginError> {
        self.out.lock().unwrap().extend_from_slice(data);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), PluginError> {
        Ok(())
    }

    fn is_cancelled(&self) -> bool {
        false
    }
}

#[test]
fn effective_pool_size_respects_memory_profile_and_cpu_threads() {
    assert_eq!(effective_pool_size(8, 4, MemoryProfile::Balanced), 4);
    assert_eq!(effective_pool_size(2, 4, MemoryProfile::Balanced), 2);
    assert_eq!(effective_pool_size(8, 4, MemoryProfile::Quiet), 1);
    assert_eq!(
        effective_pool_size(
            8,
            4,
            MemoryProfile::EmbeddedUdf {
                explicit_budget_bytes: None
            }
        ),
        1
    );
}

#[test]
fn oop_pool_parallel_v1_2_extraction_and_reveal() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let cfg = OutOfProcessPoolConfig {
        effective_cpu_threads: 4,
        max_oop_workers: 2,
        host_binary_override: Some(plugin_host_bin_path()),
        ..OutOfProcessPoolConfig::default()
    };

    let pool = Arc::new(
        OutOfProcessPool::new(
            "test.extractor.oop",
            PluginKind::Extractor,
            c_fixtures::extractor_cdylib_path().to_path_buf(),
            tmp.path().to_path_buf(),
            b"{}".to_vec(),
            governor,
            cfg,
        )
        .expect("create oop pool"),
    );

    let caps = pool
        .extractor_capabilities(None)
        .expect("get_capabilities")
        .expect("v1.2 caps");
    assert_eq!(caps.format_name, "testfmt");
    assert_eq!(caps.supported_formats, vec!["testfmt", "altfmt"]);

    let score = pool
        .probe(
            &RuntimeProbeInfo {
                head: b"TESTFMT:oop".to_vec(),
                ..RuntimeProbeInfo::default()
            },
            None,
        )
        .expect("probe");
    assert!(score.supported);
    assert_eq!(score.probe_match, RuntimeProbeMatch::Magic);

    // Parallel extraction across 4 threads sharing 2 workers
    let mut handles = Vec::new();
    for idx in 0..4 {
        let p = Arc::clone(&pool);
        handles.push(thread::spawn(move || {
            let payload = format!("TESTFMT:worker-{idx}");
            let mut source = MemSource::new(payload.as_bytes().to_vec());
            let mut sink = RecordingSink::default();
            let outcome = p
                .extract_stream(
                    &mut source,
                    &RuntimeExtractContext::default(),
                    &mut sink,
                    None,
                )
                .expect("oop extract_stream_v2");
            assert_eq!(
                outcome,
                RuntimeExtractOutcome::Completed {
                    estimated: false,
                    encoding: Some(String::from("utf-8")),
                    detected_format: Some(String::from("altfmt")),
                }
            );
            assert_eq!(sink.chunks.len(), 1);
            assert_eq!(sink.chunks[0].0, payload);
            assert!(matches!(
                sink.chunks[0].1,
                Some(RuntimeOffsetMap::Identity { .. })
            ));
            assert_eq!(sink.children.lock().unwrap().len(), 1);
            assert_eq!(sink.progress.len(), 1);
        }));
    }
    for h in handles {
        h.join().expect("thread panicked");
    }

    // Reveal over OOP
    let mut rev_src = MemSource::new(b"TESTFMT".to_vec());
    let resolved = pool
        .resolve_locator_text(&mut rev_src, &[], None)
        .expect("resolve_locator_text")
        .expect("resolved");
    assert_eq!(resolved.text, "resolved-leaf");
    assert_eq!(
        resolved.row_locator.as_deref(),
        Some("rg=12:row=5000000000")
    );

    let resolved_children = Arc::new(Mutex::new(Vec::new()));
    let child_stream = Box::new(RecordingChild {
        entry_path: String::from("dir/item.txt"),
        mime_hint: None,
        buf: Vec::new(),
        out: Arc::clone(&resolved_children),
    });
    pool.resolve_archive_entry(&mut rev_src, "dir/item.txt", child_stream, None)
        .expect("resolve_archive_entry");
    assert_eq!(
        resolved_children.lock().unwrap()[0].2,
        b"entry:dir/item.txt"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn oop_pool_exporter_v1_2_finish_and_abort() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let cfg = OutOfProcessPoolConfig {
        effective_cpu_threads: 1,
        max_oop_workers: 1,
        host_binary_override: Some(plugin_host_bin_path()),
        ..OutOfProcessPoolConfig::default()
    };

    let pool = OutOfProcessPool::new(
        "test.exporter.oop",
        PluginKind::Exporter,
        c_fixtures::exporter_cdylib_path().to_path_buf(),
        tmp.path().to_path_buf(),
        b"{}".to_vec(),
        governor,
        cfg,
    )
    .expect("create exporter pool");

    let out_buf = Arc::new(Mutex::new(Vec::new()));
    let mut sess = pool
        .begin_export(
            b"{}",
            Box::new(VecExportSink {
                out: Arc::clone(&out_buf),
            }),
            None,
        )
        .expect("oop begin_export_v2");
    sess.write_object(&RuntimeExportObject {
        status: RuntimeExportObjectStatus::Clean,
        object_id: 9,
        source_uri: String::from("file:///clean.txt"),
        format: Some(String::from("text")),
        total_bytes: 50,
        finding_count: 0,
        scanned_bytes: 50,
        distinct_value_count: 0,
        skip_reason: None,
        error_message: None,
    })
    .expect("oop write_object_v2");
    sess.write_finding(&RuntimeExportFinding {
        severity: 2,
        confidence_bp: 8500,
        object_id: 9,
        source_uri: String::from("file:///clean.txt"),
        format: None,
        detector_key: String::from("ru.snils"),
        detector_name: String::from("SNILS"),
        category: String::from("pii"),
        jurisdiction: None,
        masked_preview: String::from("***"),
        locator: String::from("0..5"),
        sanitized_context: None,
        raw_value: None,
        reveal_status: 0,
        value_hmac: Some(String::from("cafebabe")),
    })
    .expect("oop write_finding_v2");
    sess.write_distinct(&RuntimeExportDistinct {
        severity: 2,
        total_count: 3,
        affected_object_count: 1,
        detector_key: String::from("ru.snils"),
        detector_name: String::from("SNILS"),
        category: String::from("pii"),
        masked_preview: String::from("***"),
        raw_value: None,
        reveal_status: 0,
        value_hmac: Some(String::from("cafebabe")),
    })
    .expect("oop write_distinct_v2");
    sess.finish().expect("oop finish_export");

    assert_eq!(
        String::from_utf8(out_buf.lock().unwrap().clone()).unwrap(),
        "OBJ:9:2\nFIND:ru.snils:cafebabe\nDIST:3:cafebabe\nDONE\n"
    );

    let abort_buf = Arc::new(Mutex::new(Vec::new()));
    let cancel = AtomicBool::new(false);
    let abort_sess = pool
        .begin_export(
            b"{}",
            Box::new(VecExportSink {
                out: Arc::clone(&abort_buf),
            }),
            Some(&cancel),
        )
        .expect("oop begin_export_v2 for abort");
    // Even after cancel is set, abort() must still invoke abort_export on the plugin
    // and leave the worker clean for subsequent sessions!
    cancel.store(true, Ordering::SeqCst);
    abort_sess.abort();
    assert_eq!(
        String::from_utf8(abort_buf.lock().unwrap().clone()).unwrap(),
        "ABORTED\n"
    );

    // Worker must be reusable for a fresh export session immediately after abort.
    let reuse_buf = Arc::new(Mutex::new(Vec::new()));
    let reuse_sess = pool
        .begin_export(
            b"{}",
            Box::new(VecExportSink {
                out: Arc::clone(&reuse_buf),
            }),
            None,
        )
        .expect("worker must be reusable after cancelled abort");
    reuse_sess.finish().expect("finish reused export");
    assert_eq!(
        String::from_utf8(reuse_buf.lock().unwrap().clone()).unwrap(),
        "DONE\n"
    );
}

#[test]
fn oop_pool_queue_wait_does_not_trigger_false_timeout_and_heartbeat_resets_deadline() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let cfg = OutOfProcessPoolConfig {
        effective_cpu_threads: 1,
        max_oop_workers: 1, // Single worker forces queuing!
        frame_deadline: Duration::from_millis(250),
        host_binary_override: Some(plugin_host_bin_path()),
        ..OutOfProcessPoolConfig::default()
    };

    let pool = Arc::new(
        OutOfProcessPool::new(
            "test.extractor.queue",
            PluginKind::Extractor,
            c_fixtures::extractor_cdylib_path().to_path_buf(),
            tmp.path().to_path_buf(),
            b"{}".to_vec(),
            governor,
            cfg,
        )
        .expect("create pool"),
    );

    // 3 concurrent calls each taking 120ms -> total ~360ms > 250ms deadline,
    // but deadline starts strictly upon worker checkout, so 0 false timeouts!
    let mut handles = Vec::new();
    for _ in 0..3 {
        let p = Arc::clone(&pool);
        handles.push(thread::spawn(move || {
            let mut src = MemSource::new(b"TESTFMT".to_vec());
            let mut sink = RecordingSink::default();
            let ctx = RuntimeExtractContext {
                file_name: Some(String::from("sleep_then_ok")),
                ..RuntimeExtractContext::default()
            };
            p.extract_stream(&mut src, &ctx, &mut sink, None)
                .expect("queued call must not false-timeout");
            assert_eq!(sink.chunks[0].0, "queue-ok");
        }));
    }
    for h in handles {
        h.join().expect("thread join");
    }

    // Active heartbeat test: 4 steps x 40ms = 160ms with 110ms deadline succeeds!
    let hb_cfg = OutOfProcessPoolConfig {
        effective_cpu_threads: 1,
        max_oop_workers: 1,
        frame_deadline: Duration::from_millis(110),
        host_binary_override: Some(plugin_host_bin_path()),
        ..OutOfProcessPoolConfig::default()
    };
    let hb_pool = OutOfProcessPool::new(
        "test.extractor.hb",
        PluginKind::Extractor,
        c_fixtures::extractor_cdylib_path().to_path_buf(),
        tmp.path().to_path_buf(),
        b"{}".to_vec(),
        Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced)),
        hb_cfg,
    )
    .expect("create hb pool");

    let mut src = MemSource::new(b"TESTFMT".to_vec());
    let mut sink = RecordingSink::default();
    let ctx = RuntimeExtractContext {
        file_name: Some(String::from("slow_heartbeat")),
        ..RuntimeExtractContext::default()
    };
    hb_pool
        .extract_stream(&mut src, &ctx, &mut sink, None)
        .expect("heartbeat callbacks must reset active deadline");
    assert_eq!(sink.progress.len(), 4);
    assert_eq!(sink.chunks[0].0, "heartbeat-ok");
}

#[test]
fn oop_pool_hang_and_crash_disable_after_3_faults_while_cancel_does_not_penalize() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let cfg = OutOfProcessPoolConfig {
        effective_cpu_threads: 1,
        max_oop_workers: 1,
        frame_deadline: Duration::from_millis(150),
        host_binary_override: Some(plugin_host_bin_path()),
        ..OutOfProcessPoolConfig::default()
    };

    let pool = Arc::new(
        OutOfProcessPool::new(
            "test.extractor.faults",
            PluginKind::Extractor,
            c_fixtures::extractor_cdylib_path().to_path_buf(),
            tmp.path().to_path_buf(),
            b"{}".to_vec(),
            governor,
            cfg,
        )
        .expect("create fault pool"),
    );

    // 1. Cancel/Pause must interrupt WITHOUT penalizing PluginSupervisor!
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel);
    let stopper = thread::spawn(move || {
        thread::sleep(Duration::from_millis(40));
        cancel_trigger.store(true, Ordering::SeqCst);
    });
    let mut src = MemSource::new(b"TESTFMT".to_vec());
    let mut sink = RecordingSink::default();
    let hang_ctx = RuntimeExtractContext {
        file_name: Some(String::from("hang")),
        ..RuntimeExtractContext::default()
    };
    let _ = pool.extract_stream(&mut src, &hang_ctx, &mut sink, Some(&cancel));
    stopper.join().expect("stopper join");
    assert_eq!(
        pool.fault_summary().fault_count,
        0,
        "Cancel/Pause must not increment supervisor fault_count"
    );
    assert_eq!(pool.supervisor_state(), PluginState::Active);

    // 2. Three consecutive real faults (1 hang timeout + 2 crashes/abort()) -> DisabledFaulted!
    let crash_ctx = RuntimeExtractContext {
        file_name: Some(String::from("crash")),
        ..RuntimeExtractContext::default()
    };
    let err1 = pool.extract_stream(&mut src, &hang_ctx, &mut sink, None);
    assert!(err1.is_err(), "hang must return error");
    assert_eq!(pool.fault_summary().fault_count, 1);
    assert_eq!(pool.supervisor_state(), PluginState::Active);

    let err2 = pool.extract_stream(&mut src, &crash_ctx, &mut sink, None);
    assert!(err2.is_err(), "first crash must return error");
    assert_eq!(pool.fault_summary().fault_count, 2);
    assert_eq!(pool.supervisor_state(), PluginState::Active);

    let err3 = pool.extract_stream(&mut src, &crash_ctx, &mut sink, None);
    assert!(err3.is_err(), "second crash (3rd fault) must return error");
    assert_eq!(pool.fault_summary().fault_count, 3);
    assert_eq!(pool.supervisor_state(), PluginState::DisabledFaulted);
    assert!(pool.fault_summary().disabled_faulted);

    // Subsequent call must fail fast without incrementing fault_count further.
    let err4 = pool.extract_stream(&mut src, &RuntimeExtractContext::default(), &mut sink, None);
    assert!(err4.is_err());
    assert_eq!(pool.fault_summary().fault_count, 3);
}

#[test]
fn oop_pool_validate_batch_and_invalid_verdict_byte() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let cfg = OutOfProcessPoolConfig {
        effective_cpu_threads: 1,
        max_oop_workers: 1,
        host_binary_override: Some(plugin_host_bin_path()),
        ..OutOfProcessPoolConfig::default()
    };
    let pool = OutOfProcessPool::new(
        "test.validator.oop",
        PluginKind::Validator,
        c_fixtures::validator_cdylib_path().to_path_buf(),
        tmp.path().to_path_buf(),
        b"{}".to_vec(),
        governor,
        cfg,
    )
    .expect("create validator pool");

    let verdicts = pool
        .validate_batch("ru.inn", &[b"OK:123", b"BAD:456"], None)
        .expect("valid validate_batch");
    assert_eq!(verdicts, vec![Verdict::Pass, Verdict::Fail]);

    let err = pool
        .validate_batch("ru.inn", &[b"BAD_VERDICT"], None)
        .expect_err("invalid verdict byte 99 must fail");
    assert!(
        err.to_string().contains("invalid verdict") || err.to_string().contains("99"),
        "unexpected error: {err}"
    );
}

#[test]
fn oop_pool_propagates_max_frame_payload_bytes_and_handles_oversized_response() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let cfg = OutOfProcessPoolConfig {
        effective_cpu_threads: 1,
        max_oop_workers: 1,
        max_frame_payload_bytes: 16 * 1024, // 16 KiB limit; $.large returns ~80 KiB
        frame_deadline: Duration::from_secs(2),
        host_binary_override: Some(plugin_host_bin_path()),
        ..OutOfProcessPoolConfig::default()
    };
    let pool = OutOfProcessPool::new(
        "test.extractor.max_frame",
        PluginKind::Extractor,
        c_fixtures::extractor_cdylib_path().to_path_buf(),
        tmp.path().to_path_buf(),
        b"{}".to_vec(),
        governor,
        cfg,
    )
    .expect("create extractor pool");

    let mut src = MemSource::new(b"TESTFMT".to_vec());
    let large_segs = [LocatorSegment::JsonPath {
        path: String::from("$.large"),
    }];
    let err = pool
        .resolve_locator_text(&mut src, &large_segs, None)
        .expect_err("80 KiB response must fail against 16 KiB max_frame_payload_bytes");
    assert!(
        matches!(
            err,
            PluginError::PluginInvocationFailed {
                status: ADS_ERR_RESOURCE_LIMIT,
                ..
            }
        ),
        "expected ADS_ERR_RESOURCE_LIMIT, got {err:?}"
    );

    // Worker must still be healthy and handle a subsequent normal response.
    let resolved = pool
        .resolve_locator_text(&mut src, &[], None)
        .expect("worker must remain healthy after OversizedFrame error")
        .expect("resolved text");
    assert_eq!(resolved.text, "resolved-leaf");
}

#[test]
fn register_oop_validator_dispatches_and_trips_disabled_faulted() {
    use ads_plugin::{PluginSupervisor, PluginValidatorDispatcher};
    use ads_plugin_runtime::register_oop_validator;
    use ads_validate::CustomValidator;

    let tmp = tempfile::TempDir::new().expect("tempdir");
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Quiet));
    let cfg = OutOfProcessPoolConfig {
        effective_cpu_threads: 1,
        max_oop_workers: 1,
        memory_profile: MemoryProfile::Quiet,
        frame_deadline: Duration::from_secs(2),
        host_binary_override: Some(plugin_host_bin_path()),
        ..OutOfProcessPoolConfig::default()
    };
    let pool = Arc::new(
        OutOfProcessPool::new(
            "test.validator",
            PluginKind::Validator,
            c_fixtures::validator_cdylib_path().to_path_buf(),
            tmp.path().to_path_buf(),
            b"{}".to_vec(),
            Arc::clone(&governor),
            cfg,
        )
        .expect("create validator oop pool"),
    );

    let mut dispatcher = PluginValidatorDispatcher::new();
    let supervisor =
        PluginSupervisor::with_default_threshold("test.validator", PluginKind::Validator, governor);
    register_oop_validator(&mut dispatcher, pool, supervisor, 0);

    assert!(dispatcher.handles_plugin("test.validator"));
    let mut out = [Verdict::Unknown; 2];
    dispatcher.validate_batch(
        "test.validator",
        "ru.inn",
        &[b"OK:123", b"NO:456"],
        &mut out,
    );
    assert_eq!(out, [Verdict::Pass, Verdict::Fail]);

    // 3 consecutive faults must trip DisabledFaulted with fail-open Verdict::Unknown.
    for _ in 0..3 {
        let mut bad = [Verdict::Fail; 1];
        dispatcher.validate_batch("test.validator", "ru.inn", &[b"BAD_VERDICT"], &mut bad);
        assert_eq!(bad, [Verdict::Unknown]);
    }
    let summary = dispatcher
        .fault_summary("test.validator")
        .expect("fault summary");
    assert!(summary.disabled_faulted);
    assert_eq!(summary.fault_count, 3);
}

#[test]
fn oop_pool_max_oop_workers_one_spawns_at_most_one_worker_for_four_parallel_files() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let cfg = OutOfProcessPoolConfig {
        effective_cpu_threads: 8,
        max_oop_workers: 1,
        host_binary_override: Some(plugin_host_bin_path()),
        ..OutOfProcessPoolConfig::default()
    };
    let pool = Arc::new(
        OutOfProcessPool::new(
            "test.extractor.single-worker",
            PluginKind::Extractor,
            c_fixtures::extractor_cdylib_path().to_path_buf(),
            tmp.path().to_path_buf(),
            b"{}".to_vec(),
            governor,
            cfg,
        )
        .expect("create single-worker pool"),
    );
    assert_eq!(pool.pool_size(), 1);
    assert_eq!(pool.spawned_worker_count(), 0);

    let mut handles = Vec::new();
    for idx in 0..4 {
        let p = Arc::clone(&pool);
        handles.push(thread::spawn(move || {
            let mut src = MemSource::new(format!("payload-{idx}").into_bytes());
            let mut sink = RecordingSink::default();
            let ctx = RuntimeExtractContext {
                file_name: Some(String::from("sleep_then_ok")),
                ..RuntimeExtractContext::default()
            };
            let out = p
                .extract_stream(&mut src, &ctx, &mut sink, None)
                .expect("parallel extract must succeed");
            assert!(matches!(out, RuntimeExtractOutcome::Completed { .. }));
            assert_eq!(sink.chunks.len(), 1);
            assert_eq!(sink.chunks[0].0, "queue-ok");
        }));
    }
    for h in handles {
        h.join().expect("worker thread join");
    }
    assert!(
        pool.spawned_worker_count() <= 1,
        "expected <= 1 spawned worker, got {}",
        pool.spawned_worker_count()
    );
    assert_eq!(pool.spawned_worker_count(), 1);
}

#[test]
fn oop_pool_configurable_deadlines_allow_over_5s_init_and_resolve_locator_text() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let cfg = OutOfProcessPoolConfig {
        effective_cpu_threads: 2,
        max_oop_workers: 1,
        frame_deadline: Duration::from_secs(12),
        init_deadline: None, // inherits frame_deadline = 12s
        host_binary_override: Some(plugin_host_bin_path()),
        ..OutOfProcessPoolConfig::default()
    };
    let pool = OutOfProcessPool::new(
        "test.extractor.long-deadline",
        PluginKind::Extractor,
        c_fixtures::extractor_cdylib_path().to_path_buf(),
        tmp.path().to_path_buf(),
        br#"{"init_sleep_ms":5200}"#.to_vec(),
        governor,
        cfg,
    )
    .expect("create pool");
    assert_eq!(pool.frame_deadline(), Duration::from_secs(12));
    assert_eq!(pool.init_deadline(), Duration::from_secs(12));

    // Init takes 5200ms (> 5000ms legacy default) and must succeed under 12s inherited init_deadline.
    pool.warmup()
        .expect("init > 5000ms must succeed when frame_deadline = 12s and init_deadline = None");

    // ResolveLocatorText takes 5200ms (> 5000ms legacy default) and must succeed under 12s frame_deadline.
    let mut src = MemSource::new(b"TESTFMT payload");
    let segs = vec![LocatorSegment::JsonPath {
        path: String::from("$.sleep:5200"),
    }];
    let resolved = pool
        .resolve_locator_text(&mut src, &segs, None)
        .expect("resolve_locator_text > 5000ms must succeed under 12s frame_deadline")
        .expect("resolved text");
    assert_eq!(resolved.text, "resolved-leaf");
    assert_eq!(pool.fault_summary().fault_count, 0);
}

#[test]
fn oop_pool_separate_init_deadline_succeeds_and_kills_on_exceed() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));

    // 1. init_deadline > frame_deadline: Init (450ms) succeeds under init_deadline=2s even though frame_deadline=200ms,
    //    while active RPC exceeding frame_deadline (500ms > 200ms) kills worker and increments supervisor fault count.
    let cfg_ok_init = OutOfProcessPoolConfig {
        effective_cpu_threads: 1,
        max_oop_workers: 1,
        frame_deadline: Duration::from_millis(200),
        init_deadline: Some(Duration::from_secs(2)),
        host_binary_override: Some(plugin_host_bin_path()),
        ..OutOfProcessPoolConfig::default()
    };
    let pool_ok_init = OutOfProcessPool::new(
        "test.extractor.separate-init",
        PluginKind::Extractor,
        c_fixtures::extractor_cdylib_path().to_path_buf(),
        tmp.path().to_path_buf(),
        br#"{"init_sleep_ms":450}"#.to_vec(),
        Arc::clone(&governor),
        cfg_ok_init,
    )
    .expect("create pool");
    assert_eq!(pool_ok_init.frame_deadline(), Duration::from_millis(200));
    assert_eq!(pool_ok_init.init_deadline(), Duration::from_secs(2));
    pool_ok_init
        .warmup()
        .expect("init 450ms must succeed when init_deadline=2s > frame_deadline=200ms");

    let mut src = MemSource::new(b"TESTFMT payload");
    let slow_segs = vec![LocatorSegment::JsonPath {
        path: String::from("$.sleep:500"),
    }];
    let err = pool_ok_init
        .resolve_locator_text(&mut src, &slow_segs, None)
        .expect_err("RPC exceeding frame_deadline=200ms must time out and kill worker");
    assert!(
        matches!(err, PluginError::Ipc(_)),
        "expected IPC timeout error, got {err:?}"
    );
    assert_eq!(pool_ok_init.fault_summary().fault_count, 1);

    // 2. Init exceeding init_deadline (800ms > 150ms) even when frame_deadline=2s kills worker and increments fault count.
    let cfg_slow_init = OutOfProcessPoolConfig {
        effective_cpu_threads: 1,
        max_oop_workers: 1,
        frame_deadline: Duration::from_secs(2),
        init_deadline: Some(Duration::from_millis(150)),
        host_binary_override: Some(plugin_host_bin_path()),
        ..OutOfProcessPoolConfig::default()
    };
    let pool_slow_init = OutOfProcessPool::new(
        "test.extractor.init-timeout",
        PluginKind::Extractor,
        c_fixtures::extractor_cdylib_path().to_path_buf(),
        tmp.path().to_path_buf(),
        br#"{"init_sleep_ms":800}"#.to_vec(),
        governor,
        cfg_slow_init,
    )
    .expect("create pool");
    let init_err = pool_slow_init
        .warmup()
        .expect_err("init exceeding init_deadline=150ms must time out");
    assert!(
        matches!(init_err, PluginError::Ipc(_)),
        "expected IPC timeout on init, got {init_err:?}"
    );
    assert_eq!(pool_slow_init.fault_summary().fault_count, 1);
}

#[test]
#[allow(clippy::too_many_lines)]
fn oop_cooperative_shm_cancel_via_sink_and_cancel_signal_preserves_live_worker() {
    struct DelayedCancelSink {
        flag: Arc<AtomicBool>,
        inner: RecordingSink,
    }

    impl RuntimeExtractorSink<'static> for DelayedCancelSink {
        fn emit_chunk(
            &mut self,
            text: &str,
            base_offset: Option<u64>,
            encoding: Option<&str>,
            offset_map: Option<&RuntimeOffsetMap>,
        ) -> Result<(), PluginError> {
            self.inner
                .emit_chunk(text, base_offset, encoding, offset_map)
        }
        fn push_locator(&mut self, segment: LocatorSegment) -> Result<(), PluginError> {
            self.inner.push_locator(segment)
        }
        fn pop_locator(&mut self) {
            self.inner.pop_locator();
        }
        fn open_child_stream(
            &mut self,
            entry_path: &str,
            known_len: Option<u64>,
            locator: Option<LocatorSegment>,
            mime_hint: Option<&str>,
        ) -> Result<Box<dyn RuntimeChildStream>, PluginError> {
            self.inner
                .open_child_stream(entry_path, known_len, locator, mime_hint)
        }
        fn emit_record_batch(&mut self, fields: &[RuntimeRecordField]) -> Result<(), PluginError> {
            self.inner.emit_record_batch(fields)
        }
        fn emit_progress(&mut self, progress: &RuntimeProgressInfo) -> Result<(), PluginError> {
            self.inner.emit_progress(progress)
        }
        fn escalate(&mut self, reason_code: u32, detail: &str) -> Result<(), PluginError> {
            self.inner.escalate(reason_code, detail)
        }
        fn skip(&mut self, reason_code: u32) -> Result<(), PluginError> {
            self.inner.skip(reason_code)
        }
        fn is_cancelled(&self) -> bool {
            self.flag.load(Ordering::Acquire)
        }
    }

    let tmp = tempfile::TempDir::new().expect("tempdir");
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let cfg = OutOfProcessPoolConfig {
        effective_cpu_threads: 1,
        max_oop_workers: 1,
        frame_deadline: Duration::from_secs(5),
        host_binary_override: Some(plugin_host_bin_path()),
        ..OutOfProcessPoolConfig::default()
    };
    let pool = OutOfProcessPool::new(
        "test.extractor.shm_cancel",
        PluginKind::Extractor,
        c_fixtures::extractor_cdylib_path().to_path_buf(),
        tmp.path().to_path_buf(),
        b"{}".to_vec(),
        governor,
        cfg,
    )
    .expect("create pool");

    // 1. Cancellation strictly via `sink.is_cancelled()` (`cancel = None`) on 25ms `wait_for_bytes` wakeup.
    let sink_cancel = Arc::new(AtomicBool::new(false));
    let sink_trigger = Arc::clone(&sink_cancel);
    let t1 = thread::spawn(move || {
        thread::sleep(Duration::from_millis(45));
        sink_trigger.store(true, Ordering::Release);
    });
    let mut src = MemSource::new(b"TESTFMT".to_vec());
    let mut sink = DelayedCancelSink {
        flag: Arc::clone(&sink_cancel),
        inner: RecordingSink::default(),
    };
    let cancel_ctx = RuntimeExtractContext {
        file_name: Some(String::from("cancel_wait")),
        ..RuntimeExtractContext::default()
    };
    let out1 = pool
        .extract_stream(&mut src, &cancel_ctx, &mut sink, None)
        .expect("cooperative cancel_wait returns Skipped without SIGKILL");
    t1.join().expect("join t1");
    assert!(matches!(out1, RuntimeExtractOutcome::Skipped { .. }));
    assert_eq!(pool.spawned_worker_count(), 1);
    assert_eq!(pool.fault_summary().fault_count, 0);

    // 2. Cancellation via `CancelSignal` (`Some(&cancel)`) also preserves the same worker (`spawned == 1`).
    let ext_cancel = Arc::new(AtomicBool::new(false));
    let ext_trigger = Arc::clone(&ext_cancel);
    let t2 = thread::spawn(move || {
        thread::sleep(Duration::from_millis(45));
        ext_trigger.store(true, Ordering::Release);
    });
    let mut plain_sink = RecordingSink::default();
    let out2 = pool
        .extract_stream(&mut src, &cancel_ctx, &mut plain_sink, Some(&ext_cancel))
        .expect("cooperative cancel_wait via AtomicBool returns Skipped without SIGKILL");
    t2.join().expect("join t2");
    assert!(matches!(out2, RuntimeExtractOutcome::Skipped { .. }));
    assert_eq!(pool.spawned_worker_count(), 1);
    assert_eq!(pool.fault_summary().fault_count, 0);

    // 3. Subsequent uncancelled call resets `ShmHeader::call_cancelled` to 0 and completes normally on the same worker.
    let mut ok_src = MemSource::new(b"TESTFMT:reused".to_vec());
    let mut ok_sink = RecordingSink::default();
    let out3 = pool
        .extract_stream(
            &mut ok_src,
            &RuntimeExtractContext::default(),
            &mut ok_sink,
            None,
        )
        .expect("subsequent call must not observe stale call_cancelled");
    assert!(matches!(out3, RuntimeExtractOutcome::Completed { .. }));
    assert_eq!(ok_sink.chunks[0].0, "TESTFMT:reused");
    assert_eq!(pool.spawned_worker_count(), 1);
}

#[derive(Default)]
struct BarrierOrderSink {
    events: Arc<Mutex<Vec<String>>>,
    cancelled: Arc<AtomicBool>,
}

struct BarrierOrderChild {
    entry_path: String,
    buf: Vec<u8>,
    events: Arc<Mutex<Vec<String>>>,
}

impl RuntimeChildStream for BarrierOrderChild {
    fn write(&mut self, data: &[u8]) -> Result<(), PluginError> {
        self.buf.extend_from_slice(data);
        Ok(())
    }

    fn finish(self: Box<Self>) -> Result<(), PluginError> {
        let payload = String::from_utf8_lossy(&self.buf);
        self.events
            .lock()
            .unwrap()
            .push(format!("child:{}:{payload}", self.entry_path));
        Ok(())
    }

    fn abort(self: Box<Self>) {}
}

impl RuntimeExtractorSink<'static> for BarrierOrderSink {
    fn emit_chunk(
        &mut self,
        text: &str,
        _base_offset: Option<u64>,
        _encoding: Option<&str>,
        _offset_map: Option<&RuntimeOffsetMap>,
    ) -> Result<(), PluginError> {
        self.events.lock().unwrap().push(format!("chunk:{text}"));
        Ok(())
    }

    fn push_locator(&mut self, segment: LocatorSegment) -> Result<(), PluginError> {
        let tag = match segment {
            LocatorSegment::DocumentPage { page } => format!("push_page:{page}"),
            other => format!("push:{other:?}"),
        };
        self.events.lock().unwrap().push(tag);
        Ok(())
    }

    fn pop_locator(&mut self) {
        self.events.lock().unwrap().push(String::from("pop"));
    }

    fn open_child_stream(
        &mut self,
        entry_path: &str,
        _known_len: Option<u64>,
        _locator: Option<LocatorSegment>,
        _mime_hint: Option<&str>,
    ) -> Result<Box<dyn RuntimeChildStream>, PluginError> {
        Ok(Box::new(BarrierOrderChild {
            entry_path: entry_path.to_owned(),
            buf: Vec::new(),
            events: Arc::clone(&self.events),
        }))
    }

    fn emit_record_batch(&mut self, fields: &[RuntimeRecordField]) -> Result<(), PluginError> {
        let joined = fields
            .iter()
            .map(|f| format!("{}={}", f.name, f.value))
            .collect::<Vec<_>>()
            .join(",");
        self.events.lock().unwrap().push(format!("rec:{joined}"));
        Ok(())
    }

    fn emit_progress(&mut self, progress: &RuntimeProgressInfo) -> Result<(), PluginError> {
        self.events
            .lock()
            .unwrap()
            .push(format!("prog:{:?}", progress.current));
        Ok(())
    }

    fn escalate(&mut self, reason_code: u32, detail: &str) -> Result<(), PluginError> {
        self.events
            .lock()
            .unwrap()
            .push(format!("escalate:{reason_code}:{detail}"));
        Ok(())
    }

    fn skip(&mut self, reason_code: u32) -> Result<(), PluginError> {
        self.events
            .lock()
            .unwrap()
            .push(format!("skip:{reason_code}"));
        Ok(())
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn oop_record_batching_respects_flush_barriers_max_frame_boundary_escalate_skip_and_cancel() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let cfg = OutOfProcessPoolConfig {
        effective_cpu_threads: 1,
        max_oop_workers: 1,
        max_frame_payload_bytes: 4096,
        frame_deadline: Duration::from_millis(1500),
        host_binary_override: Some(plugin_host_bin_path()),
        ..OutOfProcessPoolConfig::default()
    };

    let pool = OutOfProcessPool::new(
        "test.extractor.perf14",
        PluginKind::Extractor,
        c_fixtures::extractor_cdylib_path().to_path_buf(),
        tmp.path().to_path_buf(),
        b"{}".to_vec(),
        governor,
        cfg,
    )
    .expect("create extractor pool");

    // 1. Mandatory flush barriers: push_locator, pop_locator, emit_chunk, open_child_stream, emit_progress, completion.
    let mut src = MemSource::new(b"TESTFMT".to_vec());
    let mut sink = BarrierOrderSink::default();
    let out = pool
        .extract_stream(
            &mut src,
            &RuntimeExtractContext {
                file_name: Some(String::from("perf14_barriers")),
                ..RuntimeExtractContext::default()
            },
            &mut sink,
            None,
        )
        .expect("perf14_barriers");
    assert!(matches!(out, RuntimeExtractOutcome::Completed { .. }));
    assert_eq!(
        *sink.events.lock().unwrap(),
        vec![
            "rec:col=row0_root",
            "push_page:7",
            "rec:col=row1_p7",
            "rec:col=row2_p7",
            "pop",
            "rec:col=row3_before_chunk",
            "chunk:MID_CHUNK",
            "rec:col=row4_before_child",
            "child:c.txt:hi",
            "rec:col=row5_before_prog",
            "prog:5",
            "rec:col=row6_tail",
        ]
    );

    // 2. Flush barrier before escalate.
    let mut esc_sink = BarrierOrderSink::default();
    let esc_out = pool
        .extract_stream(
            &mut src,
            &RuntimeExtractContext {
                file_name: Some(String::from("perf14_escalate")),
                ..RuntimeExtractContext::default()
            },
            &mut esc_sink,
            None,
        )
        .expect("perf14_escalate");
    assert!(matches!(esc_out, RuntimeExtractOutcome::Escalate { .. }));
    let esc_events = esc_sink.events.lock().unwrap().clone();
    assert_eq!(esc_events.len(), 6);
    for ev in &esc_events[..5] {
        assert_eq!(ev, "rec:col=before_escalate");
    }
    assert!(esc_events[5].starts_with("escalate:"));

    // 3. Flush barrier before skip.
    let mut skip_sink = BarrierOrderSink::default();
    let skip_out = pool
        .extract_stream(
            &mut src,
            &RuntimeExtractContext {
                file_name: Some(String::from("perf14_skip")),
                ..RuntimeExtractContext::default()
            },
            &mut skip_sink,
            None,
        )
        .expect("perf14_skip");
    assert!(matches!(skip_out, RuntimeExtractOutcome::Skipped { .. }));
    let skip_events = skip_sink.events.lock().unwrap().clone();
    assert_eq!(skip_events.len(), 4);
    for ev in &skip_events[..3] {
        assert_eq!(ev, "rec:col=before_skip");
    }
    assert!(skip_events[3].starts_with("skip:"));

    // 4. Tight `max_frame_payload_bytes = 4096` boundary across 200 rows (~43 KiB total).
    let mut many_sink = RecordingSink::default();
    let many_out = pool
        .extract_stream(
            &mut src,
            &RuntimeExtractContext {
                file_name: Some(String::from("perf14_many_rows")),
                ..RuntimeExtractContext::default()
            },
            &mut many_sink,
            None,
        )
        .expect("perf14_many_rows within 4096B max_frame_payload_bytes");
    assert!(matches!(many_out, RuntimeExtractOutcome::Completed { .. }));
    assert_eq!(many_sink.records.len(), 200);
    for (idx, rec) in many_sink.records.iter().enumerate() {
        assert_eq!(rec.len(), 1);
        assert_eq!(rec[0].name, "payload_col");
        assert!(
            rec[0].value.starts_with(&format!("row={idx:03}:")),
            "unexpected row {idx}: {}",
            rec[0].value
        );
    }

    // 5. On cancellation, buffered rows in RpcSinkProxy must be dropped + zeroized WITHOUT flushing!
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel_flag);
    let canceller = thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        cancel_trigger.store(true, Ordering::Release);
    });
    let mut cancel_sink = BarrierOrderSink {
        events: Arc::new(Mutex::new(Vec::new())),
        cancelled: cancel_flag,
    };
    let cancel_out = pool
        .extract_stream(
            &mut src,
            &RuntimeExtractContext {
                file_name: Some(String::from("perf14_cancel_buffered")),
                ..RuntimeExtractContext::default()
            },
            &mut cancel_sink,
            None,
        )
        .expect("perf14_cancel_buffered cooperative exit");
    canceller.join().expect("join canceller");
    assert!(matches!(cancel_out, RuntimeExtractOutcome::Skipped { .. }));
    assert!(
        cancel_sink.events.lock().unwrap().is_empty(),
        "buffered rows must never be flushed after cancellation"
    );
    assert_eq!(pool.spawned_worker_count(), 1);
    assert_eq!(pool.fault_summary().fault_count, 0);
}

#[test]
#[allow(clippy::too_many_lines)]
fn oop_export_batching_respects_max_frame_boundary_and_drops_without_flush_on_abort_and_drop() {
    use std::fmt::Write as _;

    let tmp = tempfile::TempDir::new().expect("tempdir");
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let cfg = OutOfProcessPoolConfig {
        effective_cpu_threads: 1,
        max_oop_workers: 1,
        max_frame_payload_bytes: 4096,
        frame_deadline: Duration::from_millis(1500),
        host_binary_override: Some(plugin_host_bin_path()),
        ..OutOfProcessPoolConfig::default()
    };

    let pool = OutOfProcessPool::new(
        "test.exporter.perf17",
        PluginKind::Exporter,
        c_fixtures::exporter_cdylib_path().to_path_buf(),
        tmp.path().to_path_buf(),
        b"{}".to_vec(),
        governor,
        cfg,
    )
    .expect("create exporter pool");

    // 1. Interleaved Object / Finding / Distinct batching under tight 4096B max_frame_payload_bytes,
    // including an item larger than `max_frame_payload_bytes / 2` (2048B) to exercise pre-item flush.
    let out_buf = Arc::new(Mutex::new(Vec::new()));
    let mut sess = pool
        .begin_export(
            b"{}",
            Box::new(VecExportSink {
                out: Arc::clone(&out_buf),
            }),
            None,
        )
        .expect("begin export batching test");

    let mut expected = String::new();
    for i in 0_u64..90 {
        match i % 3 {
            0 => {
                let padding = if i == 30 {
                    "x".repeat(2300)
                } else {
                    String::from("small")
                };
                sess.write_object(&RuntimeExportObject {
                    status: RuntimeExportObjectStatus::Clean,
                    object_id: i,
                    source_uri: format!("file:///doc_{i}_{padding}.txt"),
                    format: Some(String::from("text")),
                    total_bytes: 128,
                    finding_count: 1,
                    scanned_bytes: 128,
                    distinct_value_count: 1,
                    skip_reason: None,
                    error_message: None,
                })
                .expect("write_object");
                let _ = writeln!(expected, "OBJ:{i}:2");
            }
            1 => {
                let hmac = format!("hmac_{i:03}");
                sess.write_finding(&RuntimeExportFinding {
                    severity: 2,
                    confidence_bp: 9000,
                    object_id: i,
                    source_uri: format!("file:///doc_{i}.txt"),
                    format: Some(String::from("text")),
                    detector_key: String::from("ru.inn"),
                    detector_name: String::from("INN"),
                    category: String::from("pii"),
                    jurisdiction: Some(String::from("RU")),
                    masked_preview: String::from("***"),
                    locator: String::from("0..10"),
                    sanitized_context: Some(String::from("ctx")),
                    raw_value: Some(format!("secret-raw-{i}")),
                    reveal_status: 1,
                    value_hmac: Some(hmac.clone()),
                })
                .expect("write_finding");
                let _ = writeln!(expected, "FIND:ru.inn:{hmac}");
            }
            _ => {
                let hmac = format!("dhmac_{i:03}");
                sess.write_distinct(&RuntimeExportDistinct {
                    severity: 2,
                    total_count: i,
                    affected_object_count: 1,
                    detector_key: String::from("ru.inn"),
                    detector_name: String::from("INN"),
                    category: String::from("pii"),
                    masked_preview: String::from("***"),
                    raw_value: Some(format!("secret-distinct-{i}")),
                    reveal_status: 1,
                    value_hmac: Some(hmac.clone()),
                })
                .expect("write_distinct");
                let _ = writeln!(expected, "DIST:{i}:{hmac}");
            }
        }
    }
    sess.finish().expect("finish batched export");
    expected.push_str("DONE\n");
    assert_eq!(
        String::from_utf8(out_buf.lock().unwrap().clone()).unwrap(),
        expected
    );

    // 2. `abort()` must drop and zeroize buffered items WITHOUT flushing them to the plugin!
    let abort_buf = Arc::new(Mutex::new(Vec::new()));
    let mut abort_sess = pool
        .begin_export(
            b"{}",
            Box::new(VecExportSink {
                out: Arc::clone(&abort_buf),
            }),
            None,
        )
        .expect("begin export for abort");
    abort_sess
        .write_finding(&RuntimeExportFinding {
            severity: 3,
            confidence_bp: 9500,
            object_id: 42,
            source_uri: String::from("file:///secret.txt"),
            format: None,
            detector_key: String::from("ru.snils"),
            detector_name: String::from("SNILS"),
            category: String::from("pii"),
            jurisdiction: None,
            masked_preview: String::from("***"),
            locator: String::from("0..11"),
            sanitized_context: None,
            raw_value: Some(String::from("TOP_SECRET_ABORT")),
            reveal_status: 1,
            value_hmac: Some(String::from("unflushed_abort")),
        })
        .expect("buffer finding before abort");
    abort_sess.abort();
    assert_eq!(
        String::from_utf8(abort_buf.lock().unwrap().clone()).unwrap(),
        "ABORTED\n"
    );

    // 3. Implicit `Drop` without `finish()` must also drop and zeroize buffered items WITHOUT flushing!
    let drop_buf = Arc::new(Mutex::new(Vec::new()));
    {
        let mut drop_sess = pool
            .begin_export(
                b"{}",
                Box::new(VecExportSink {
                    out: Arc::clone(&drop_buf),
                }),
                None,
            )
            .expect("begin export for drop");
        drop_sess
            .write_distinct(&RuntimeExportDistinct {
                severity: 3,
                total_count: 7,
                affected_object_count: 2,
                detector_key: String::from("ru.snils"),
                detector_name: String::from("SNILS"),
                category: String::from("pii"),
                masked_preview: String::from("***"),
                raw_value: Some(String::from("TOP_SECRET_DROP")),
                reveal_status: 1,
                value_hmac: Some(String::from("unflushed_drop")),
            })
            .expect("buffer distinct before drop");
    }
    assert_eq!(
        String::from_utf8(drop_buf.lock().unwrap().clone()).unwrap(),
        "ABORTED\n"
    );
    assert_eq!(pool.spawned_worker_count(), 1);
    assert_eq!(pool.fault_summary().fault_count, 0);
}
