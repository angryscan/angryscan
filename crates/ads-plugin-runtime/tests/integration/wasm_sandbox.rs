use std::sync::{Arc, Mutex};
use std::time::Duration;

use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_plugin::{
    PluginError, PluginKind, PluginState, PluginSupervisor, PluginValidatorDispatcher,
};
use ads_plugin_runtime::{
    RuntimeChildStream, RuntimeExtractContext, RuntimeExtractOutcome, RuntimeExtractorSink,
    RuntimeExtractorSource, RuntimeOffsetMap, RuntimeProgressInfo, RuntimeRecordField, WasmSandbox,
    WasmSandboxConfig, register_wasm_validator,
};
use ads_types::LocatorSegment;
use ads_validate::{CustomValidator, Verdict};

use crate::wasm_fixtures;

struct MemSource(Vec<u8>);

impl RuntimeExtractorSource for MemSource {
    fn total_len(&self) -> Option<u64> {
        Some(self.0.len() as u64)
    }
    fn is_random_access(&self) -> bool {
        true
    }
    fn read(&mut self, _buf: &mut [u8]) -> Result<usize, PluginError> {
        Ok(0)
    }
    fn read_at(&mut self, _offset: u64, _buf: &mut [u8]) -> Result<usize, PluginError> {
        Ok(0)
    }
}

type RecordedChildren = Arc<Mutex<Vec<(String, Option<String>, Vec<u8>)>>>;

#[derive(Default)]
struct RecordingSink {
    chunks: Vec<String>,
    children: RecordedChildren,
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
        _offset_map: Option<&RuntimeOffsetMap>,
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
    fn emit_record_batch(&mut self, _fields: &[RuntimeRecordField]) -> Result<(), PluginError> {
        Ok(())
    }
    fn emit_progress(&mut self, _progress: &RuntimeProgressInfo) -> Result<(), PluginError> {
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

#[test]
fn wasm_sandbox_extracts_text_and_streaming_child_stream() {
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let sandbox = WasmSandbox::from_bytes(
        "test.wasm.extractor",
        PluginKind::Extractor,
        wasm_fixtures::extractor_wasm_bytes(),
        governor,
        WasmSandboxConfig::default(),
    )
    .expect("compile wasm extractor component");

    let caps = sandbox.extractor_capabilities(None).expect("capabilities");
    assert_eq!(caps.format_name, "wasmfmt");
    assert!(caps.is_container);
    assert!(caps.supports_reveal_resolve);

    let mut source = MemSource(b"hello".to_vec());
    let mut sink = RecordingSink::default();
    let outcome = sandbox
        .extract_stream(
            &mut source,
            &RuntimeExtractContext::default(),
            &mut sink,
            None,
        )
        .expect("wasm extract_stream");

    assert_eq!(
        outcome,
        RuntimeExtractOutcome::Completed {
            estimated: false,
            encoding: Some(String::from("utf-8")),
            detected_format: Some(String::from("wasmfmt")),
        }
    );
    assert_eq!(sink.chunks, vec!["wasm-extracted-text"]);
    let children = sink.children.lock().unwrap();
    assert_eq!(children.len(), 1);
    assert_eq!(children[0].0, "inner.txt");
    assert_eq!(children[0].1.as_deref(), Some("text/plain"));
    assert_eq!(children[0].2, b"wasm-child-bytes");
}

#[test]
fn wasm_sandbox_interrupts_infinite_loop_and_memory_limit_leading_to_disabled_faulted() {
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let cfg = WasmSandboxConfig {
        call_deadline: Duration::from_millis(80),
        epoch_tick_interval: Duration::from_millis(10),
        max_memory_bytes: 4 * 1024 * 1024, // 4 MiB cap (OOM test requests +32 MiB)
        ..WasmSandboxConfig::default()
    };

    let sandbox = WasmSandbox::from_bytes(
        "test.wasm.faulty",
        PluginKind::Extractor,
        wasm_fixtures::extractor_wasm_bytes(),
        governor,
        cfg,
    )
    .expect("compile wasm extractor component");

    let mut source = MemSource(Vec::new());
    let mut sink = RecordingSink::default();

    // Fault 1: infinite loop interrupted by epoch_interruption
    let hang_ctx = RuntimeExtractContext {
        file_name: Some(String::from("hang")),
        ..RuntimeExtractContext::default()
    };
    assert!(
        sandbox
            .extract_stream(&mut source, &hang_ctx, &mut sink, None)
            .is_err()
    );
    assert_eq!(sandbox.fault_summary().fault_count, 1);
    assert_eq!(sandbox.supervisor_state(), PluginState::Active);

    // Fault 2: excessive memory.grow rejected by StoreLimits
    let oom_ctx = RuntimeExtractContext {
        file_name: Some(String::from("oom")),
        ..RuntimeExtractContext::default()
    };
    assert!(
        sandbox
            .extract_stream(&mut source, &oom_ctx, &mut sink, None)
            .is_err()
    );
    assert_eq!(sandbox.fault_summary().fault_count, 2);
    assert_eq!(sandbox.supervisor_state(), PluginState::Active);

    // Fault 3: another epoch timeout -> DisabledFaulted!
    assert!(
        sandbox
            .extract_stream(&mut source, &hang_ctx, &mut sink, None)
            .is_err()
    );
    assert_eq!(sandbox.fault_summary().fault_count, 3);
    assert_eq!(sandbox.supervisor_state(), PluginState::DisabledFaulted);
    assert!(sandbox.fault_summary().disabled_faulted);
}

#[test]
fn wasm_validator_integrates_with_plugin_validator_dispatcher() {
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let cfg = WasmSandboxConfig {
        call_deadline: Duration::from_millis(80),
        epoch_tick_interval: Duration::from_millis(10),
        max_memory_bytes: 4 * 1024 * 1024,
        ..WasmSandboxConfig::default()
    };

    let sandbox = Arc::new(
        WasmSandbox::from_bytes(
            "val.wasm",
            PluginKind::Validator,
            wasm_fixtures::validator_wasm_bytes(),
            Arc::clone(&governor),
            cfg,
        )
        .expect("compile wasm validator"),
    );

    let supervisor = PluginSupervisor::with_default_threshold(
        "val.wasm",
        PluginKind::Validator,
        Arc::clone(&governor),
    );
    let mut dispatcher = PluginValidatorDispatcher::new();
    register_wasm_validator(&mut dispatcher, Arc::clone(&sandbox), supervisor, 64 * 1024);

    let mut verdicts = [Verdict::Pass; 2];
    dispatcher.validate_batch(
        "unknown.plugin",
        "ru.inn",
        &[b"OK:1", b"BAD:2"],
        &mut verdicts,
    );
    assert_eq!(verdicts, [Verdict::Unknown, Verdict::Unknown]);

    dispatcher.validate_batch("val.wasm", "ru.inn", &[b"OK:1", b"BAD:2"], &mut verdicts);
    assert_eq!(verdicts, [Verdict::Pass, Verdict::Fail]);

    // Trigger 3 consecutive faults via HANG/OOM -> fail-open Verdict::Unknown + DisabledFaulted
    for _ in 0..3 {
        let mut out = [Verdict::Pass; 1];
        dispatcher.validate_batch("val.wasm", "ru.inn", &[b"OOM"], &mut out);
        assert_eq!(out, [Verdict::Unknown]);
    }
    let summary = dispatcher.fault_summary("val.wasm").expect("fault summary");
    assert!(summary.disabled_faulted);
    assert_eq!(summary.fault_count, 3);
}

#[test]
fn wasm_sandbox_cancel_does_not_abort_concurrent_sibling_calls() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let cfg = WasmSandboxConfig {
        call_deadline: Duration::from_millis(500),
        epoch_tick_interval: Duration::from_millis(10),
        max_memory_bytes: 4 * 1024 * 1024,
        ..WasmSandboxConfig::default()
    };
    let sandbox = Arc::new(
        WasmSandbox::from_bytes(
            "val.wasm.concurrent",
            PluginKind::Validator,
            wasm_fixtures::validator_wasm_bytes(),
            governor,
            cfg,
        )
        .expect("compile wasm validator"),
    );

    let cancel = Arc::new(AtomicBool::new(false));
    let s1 = Arc::clone(&sandbox);
    let c1 = Arc::clone(&cancel);
    let hang_handle = thread::spawn(move || {
        let _ = s1.validate_batch("ru.inn", &[b"HANG"], Some(&c1));
    });

    // Trigger cancellation on the hanging call while running concurrent valid calls.
    thread::sleep(Duration::from_millis(20));
    cancel.store(true, Ordering::SeqCst);

    for _ in 0..8 {
        let v = sandbox
            .validate_batch("ru.inn", &[b"OK:123", b"NO:456"], None)
            .expect("sibling call must not be aborted by another call's cancel");
        assert_eq!(v, vec![Verdict::Pass, Verdict::Fail]);
    }

    hang_handle.join().expect("hang thread join");
    assert_eq!(
        sandbox.fault_summary().fault_count,
        0,
        "cancelled call must not record supervisor fault"
    );
}

struct FailingSink;

impl RuntimeExtractorSink<'static> for FailingSink {
    fn emit_chunk(
        &mut self,
        _text: &str,
        _base_offset: Option<u64>,
        _encoding: Option<&str>,
        _offset_map: Option<&RuntimeOffsetMap>,
    ) -> Result<(), PluginError> {
        Err(PluginError::Io(std::io::Error::other("host sink error")))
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
    ) -> Result<Box<dyn RuntimeChildStream>, PluginError> {
        Err(PluginError::Io(std::io::Error::other(
            "host child open error",
        )))
    }
    fn emit_record_batch(&mut self, _fields: &[RuntimeRecordField]) -> Result<(), PluginError> {
        Ok(())
    }
    fn emit_progress(&mut self, _progress: &RuntimeProgressInfo) -> Result<(), PluginError> {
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

#[test]
fn wasm_sandbox_resolve_archive_entry_not_found_does_not_fault_supervisor() {
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let sandbox = WasmSandbox::from_bytes(
        "test.wasm.archive_not_found",
        PluginKind::Extractor,
        wasm_fixtures::extractor_wasm_bytes(),
        governor,
        WasmSandboxConfig::default(),
    )
    .expect("compile wasm extractor");

    let mut source = MemSource(b"archive".to_vec());
    let out = Arc::new(Mutex::new(Vec::new()));
    for _ in 0..4 {
        let child = Box::new(RecordingChild {
            entry_path: String::from("missing.txt"),
            mime_hint: None,
            buf: Vec::new(),
            out: Arc::clone(&out),
        });
        assert!(
            sandbox
                .resolve_archive_entry(&mut source, "missing.txt", child, None)
                .is_err()
        );
    }
    assert_eq!(sandbox.fault_summary().fault_count, 0);
    assert_eq!(sandbox.supervisor_state(), PluginState::Active);
    assert!(sandbox.extractor_capabilities(None).is_ok());
}

#[test]
fn wasm_sandbox_host_sink_errors_do_not_fault_supervisor() {
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let sandbox = WasmSandbox::from_bytes(
        "test.wasm.sink_err",
        PluginKind::Extractor,
        wasm_fixtures::extractor_wasm_bytes(),
        governor,
        WasmSandboxConfig::default(),
    )
    .expect("compile wasm extractor");

    let mut source = MemSource(b"hello".to_vec());
    let mut failing_sink = FailingSink;
    for _ in 0..4 {
        assert!(
            sandbox
                .extract_stream(
                    &mut source,
                    &RuntimeExtractContext::default(),
                    &mut failing_sink,
                    None
                )
                .is_err()
        );
    }
    assert_eq!(sandbox.fault_summary().fault_count, 0);
    assert_eq!(sandbox.supervisor_state(), PluginState::Active);

    // Subsequent call with a healthy sink must succeed.
    let mut ok_sink = RecordingSink::default();
    sandbox
        .extract_stream(
            &mut source,
            &RuntimeExtractContext::default(),
            &mut ok_sink,
            None,
        )
        .expect("healthy sink call must succeed after host sink errors");
    assert_eq!(ok_sink.chunks, vec!["wasm-extracted-text"]);
}

#[test]
fn wasm_sandbox_validate_batch_length_mismatch_records_fault() {
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let sandbox = WasmSandbox::from_bytes(
        "test.wasm.val_len_mismatch",
        PluginKind::Validator,
        wasm_fixtures::validator_wasm_bytes(),
        governor,
        WasmSandboxConfig::default(),
    )
    .expect("compile wasm validator");

    for expected_faults in 1..=3 {
        let err = sandbox
            .validate_batch("ru.inn", &[b"SHORT_VERDICTS", b"OK:123"], None)
            .expect_err("mismatched verdict count must fail");
        assert!(
            err.to_string().contains("verdict count mismatch"),
            "unexpected error: {err}"
        );
        assert_eq!(sandbox.fault_summary().fault_count, expected_faults);
    }
    assert_eq!(sandbox.supervisor_state(), PluginState::DisabledFaulted);
}

#[test]
fn wasm_sandbox_duplicate_child_id_records_fault() {
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let sandbox = WasmSandbox::from_bytes(
        "test.wasm.dup_child",
        PluginKind::Extractor,
        wasm_fixtures::extractor_wasm_bytes(),
        governor,
        WasmSandboxConfig::default(),
    )
    .expect("compile wasm extractor");

    let mut source = MemSource(b"hello".to_vec());
    let mut sink = RecordingSink::default();
    let ctx = RuntimeExtractContext {
        file_name: Some(String::from("dup_child")),
        ..RuntimeExtractContext::default()
    };
    let err = sandbox
        .extract_stream(&mut source, &ctx, &mut sink, None)
        .expect_err("duplicate child_id must fail");
    assert!(
        err.to_string().contains("duplicate WASM child_id"),
        "unexpected error: {err}"
    );
    assert_eq!(sandbox.fault_summary().fault_count, 1);
    assert_eq!(sandbox.supervisor_state(), PluginState::Active);
}
