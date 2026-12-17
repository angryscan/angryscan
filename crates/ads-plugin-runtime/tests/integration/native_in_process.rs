use std::sync::{Arc, Mutex};

use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_plugin::{PluginError, PluginKind};
use ads_plugin_runtime::{
    NativeInProcessRuntime, RuntimeChildStream, RuntimeChunkInput, RuntimeExportDistinct,
    RuntimeExportFinding, RuntimeExportObject, RuntimeExportObjectStatus, RuntimeExportSink,
    RuntimeExtractContext, RuntimeExtractOutcome, RuntimeExtractorSink, RuntimeExtractorSource,
    RuntimeOffsetMap, RuntimeProbeInfo, RuntimeProbeMatch, RuntimeProgressInfo, RuntimeRecordField,
};
use ads_types::LocatorSegment;
use ads_validate::Verdict;

use crate::c_fixtures;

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
#[allow(clippy::too_many_lines)]
fn native_in_process_extractor_v1_2_and_raii_shutdown() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let marker_path = tmp.path().join("shutdown.marker");
    let module_dir = tmp.path().join("mod_dir");
    std::fs::create_dir_all(&module_dir).expect("create module dir");

    let cfg = serde_json::json!({
        "shutdown_marker": marker_path.to_str().unwrap(),
    });
    let cfg_bytes = serde_json::to_vec(&cfg).unwrap();
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));

    {
        let plugin = NativeInProcessRuntime::load_from_path(
            c_fixtures::extractor_cdylib_path(),
            &module_dir,
            PluginKind::Extractor,
            &cfg_bytes,
            Arc::clone(&governor),
        )
        .expect("load native extractor");

        let caps = plugin
            .extractor_capabilities()
            .expect("get_capabilities")
            .expect("v1.2 capabilities present");
        assert_eq!(caps.format_name, "testfmt");
        assert_eq!(caps.supported_formats, vec!["testfmt", "altfmt"]);
        assert!(caps.is_container);
        assert!(caps.requires_random_access);
        assert!(caps.supports_reveal_resolve);

        let score = plugin
            .probe(&RuntimeProbeInfo {
                head: b"TESTFMT:hello".to_vec(),
                ..RuntimeProbeInfo::default()
            })
            .expect("probe");
        assert!(score.supported);
        assert_eq!(score.probe_match, RuntimeProbeMatch::Magic);
        assert_eq!(score.confidence, 95);

        let mut source = MemSource::new(b"TESTFMT:payload-body".to_vec());
        let mut sink = RecordingSink::default();
        let outcome = plugin
            .extract_stream(&mut source, &RuntimeExtractContext::default(), &mut sink)
            .expect("extract_stream_v2");

        assert_eq!(
            outcome,
            RuntimeExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: Some(String::from("altfmt")),
            }
        );
        assert_eq!(sink.chunks.len(), 1);
        assert_eq!(sink.chunks[0].0, "TESTFMT:payload-body");
        assert!(matches!(
            sink.chunks[0].1,
            Some(RuntimeOffsetMap::Identity {
                raw_start: 0,
                len: 20
            })
        ));
        assert!(matches!(
            sink.locators.first(),
            Some(LocatorSegment::DbRecord { row_locator, .. }) if row_locator == "rg=12:row=5000000000"
        ));
        assert_eq!(sink.records.len(), 1);
        assert_eq!(sink.records[0][0].name, "module_dir");
        assert_eq!(sink.records[0][0].value, module_dir.to_str().unwrap());

        let children = sink.children.lock().unwrap();
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].0, "inner/note.txt");
        assert_eq!(children[0].1.as_deref(), Some("text/plain"));
        assert_eq!(children[0].2, b"child-secret-payload");

        assert_eq!(sink.progress.len(), 1);
        assert_eq!(sink.progress[0].structural_unit.as_deref(), Some("rows"));

        // DocumentPage > u32::MAX must return ADS_ERR_INVALID_ARGUMENT (status 1)
        let mut overflow_src = MemSource::new(b"TESTFMT".to_vec());
        let mut overflow_sink = RecordingSink::default();
        let overflow_ctx = RuntimeExtractContext {
            file_name: Some(String::from("overflow_page")),
            ..RuntimeExtractContext::default()
        };
        let err = plugin
            .extract_stream(&mut overflow_src, &overflow_ctx, &mut overflow_sink)
            .expect_err("DocumentPage > u32::MAX must fail");
        assert!(matches!(
            err,
            PluginError::PluginInvocationFailed { status: 1, .. }
        ));

        // Reveal: resolve_locator_text
        let mut rev_src = MemSource::new(b"TESTFMT".to_vec());
        let resolved = plugin
            .resolve_locator_text(&mut rev_src, &sink.locators)
            .expect("resolve_locator_text")
            .expect("resolved text");
        assert_eq!(resolved.text, "resolved-leaf");
        assert_eq!(
            resolved.row_locator.as_deref(),
            Some("rg=12:row=5000000000")
        );

        // Reveal: resolve_archive_entry
        let resolved_children = Arc::new(Mutex::new(Vec::new()));
        let child_stream = Box::new(RecordingChild {
            entry_path: String::from("a/b.txt"),
            mime_hint: None,
            buf: Vec::new(),
            out: Arc::clone(&resolved_children),
        });
        plugin
            .resolve_archive_entry(&mut rev_src, "a/b.txt", child_stream)
            .expect("resolve_archive_entry");
        assert_eq!(resolved_children.lock().unwrap()[0].2, b"entry:a/b.txt");

        assert!(
            !marker_path.exists(),
            "shutdown must not run before plugin is dropped"
        );
    }

    // RAII Drop must have called shutdown(state) strictly before dlclose!
    let marker = std::fs::read_to_string(&marker_path).expect("shutdown marker written on Drop");
    assert_eq!(marker, format!("shutdown-ok|{}", module_dir.display()));
}

#[test]
#[allow(clippy::too_many_lines)]
fn native_in_process_exporter_validator_and_analyzer_ops() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));

    // Validator
    let val = NativeInProcessRuntime::load_from_path(
        c_fixtures::validator_cdylib_path(),
        tmp.path(),
        PluginKind::Validator,
        b"{}",
        Arc::clone(&governor),
    )
    .expect("load validator");
    let verdicts = val
        .validate_batch("ru.inn", &[b"OK:123", b"BAD:456"])
        .expect("validate_batch");
    assert_eq!(verdicts, vec![Verdict::Pass, Verdict::Fail]);

    // Analyzer
    let ana = NativeInProcessRuntime::load_from_path(
        c_fixtures::analyzer_cdylib_path(),
        tmp.path(),
        PluginKind::Analyzer,
        b"{}",
        Arc::clone(&governor),
    )
    .expect("load analyzer");
    let findings = ana
        .analyze_batch(&[RuntimeChunkInput {
            chunk_id: 42,
            data: b"SECRET_VALUE".to_vec(),
            field_name: Some(String::from("body")),
        }])
        .expect("analyze_batch");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].chunk_id, 42);
    assert_eq!(findings[0].detector_key, "custom.secret");
    assert_eq!(findings[0].external_llr, Some(2.5));

    // Exporter v1.2 (finish + abort)
    let exp = NativeInProcessRuntime::load_from_path(
        c_fixtures::exporter_cdylib_path(),
        tmp.path(),
        PluginKind::Exporter,
        b"{}",
        Arc::clone(&governor),
    )
    .expect("load exporter");
    assert_eq!(exp.exporter_format_id().as_deref(), Some("testfmt-exp"));

    let out_buf = Arc::new(Mutex::new(Vec::new()));
    let mut sess = exp
        .begin_export(
            b"{}",
            Box::new(VecExportSink {
                out: Arc::clone(&out_buf),
            }),
        )
        .expect("begin_export_v2");
    sess.write_object(&RuntimeExportObject {
        status: RuntimeExportObjectStatus::Affected,
        object_id: 7,
        source_uri: String::from("file:///a.txt"),
        format: Some(String::from("text")),
        total_bytes: 100,
        finding_count: 1,
        scanned_bytes: 100,
        distinct_value_count: 1,
        skip_reason: None,
        error_message: None,
    })
    .expect("write_object_v2");
    sess.write_finding(&RuntimeExportFinding {
        severity: 3,
        confidence_bp: 9000,
        object_id: 7,
        source_uri: String::from("file:///a.txt"),
        format: Some(String::from("text")),
        detector_key: String::from("ru.inn"),
        detector_name: String::from("INN"),
        category: String::from("pii"),
        jurisdiction: Some(String::from("RU")),
        masked_preview: String::from("***"),
        locator: String::from("0..10"),
        sanitized_context: None,
        raw_value: None,
        reveal_status: 0,
        value_hmac: Some(String::from("deadbeef")),
    })
    .expect("write_finding_v2");
    sess.write_distinct(&RuntimeExportDistinct {
        severity: 3,
        total_count: 2,
        affected_object_count: 1,
        detector_key: String::from("ru.inn"),
        detector_name: String::from("INN"),
        category: String::from("pii"),
        masked_preview: String::from("***"),
        raw_value: None,
        reveal_status: 0,
        value_hmac: Some(String::from("deadbeef")),
    })
    .expect("write_distinct_v2");
    sess.finish().expect("finish_export");

    let text = String::from_utf8(out_buf.lock().unwrap().clone()).unwrap();
    assert_eq!(
        text,
        "OBJ:7:1\nFIND:ru.inn:deadbeef\nDIST:2:deadbeef\nDONE\n"
    );

    // Abort path
    let abort_buf = Arc::new(Mutex::new(Vec::new()));
    let abort_sess = exp
        .begin_export(
            b"{}",
            Box::new(VecExportSink {
                out: Arc::clone(&abort_buf),
            }),
        )
        .expect("begin_export_v2 for abort");
    abort_sess.abort();
    assert_eq!(
        String::from_utf8(abort_buf.lock().unwrap().clone()).unwrap(),
        "ABORTED\n"
    );
}

#[test]
fn native_in_process_resolve_locator_text_resizes_buffer_above_64kib() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let plugin = NativeInProcessRuntime::load_from_path(
        c_fixtures::extractor_cdylib_path(),
        tmp.path(),
        PluginKind::Extractor,
        b"{}",
        governor,
    )
    .expect("load native extractor");

    let mut source = MemSource::new(b"TESTFMT".to_vec());
    let segs = [LocatorSegment::JsonPath {
        path: String::from("$.large"),
    }];
    let resolved = plugin
        .resolve_locator_text(&mut source, &segs)
        .expect("resolve_locator_text must resize on ADS_ERR_BUFFER_TOO_SMALL")
        .expect("resolved large payload");
    assert_eq!(resolved.text.len(), 80 * 1024);
    assert!(resolved.text.bytes().all(|b| b == b'A'));
    assert_eq!(resolved.format.as_deref(), Some("testfmt"));
}
