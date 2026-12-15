use std::fmt::Write as _;
use std::io::{Cursor, Read};
use std::sync::Arc;

use ads_extract::{
    ExtractContext, ExtractError, ExtractEvent, ExtractInput, ExtractRouteOutcome, ExtractSink,
    ExtractorRegistry, PROBE_HEAD_MAX_BYTES, ProbeInfo,
};
use ads_flow::{
    DataSource, DataSourceError, DiscoveryEvent, OpenedObject, PrefixLimitedReader,
    ReplaySequentialReader, StdinDataSource,
};
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_types::ReadPlan;

#[derive(Default)]
struct RecordingSink {
    text_chunks: usize,
    record_batches: usize,
    fields_seen: usize,
}

impl ExtractSink for RecordingSink {
    fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        match event {
            ExtractEvent::TextChunk { .. } => self.text_chunks += 1,
            ExtractEvent::RecordBatch { fields } => {
                self.record_batches += 1;
                self.fields_seen += fields.len();
            }
            ExtractEvent::ChildStream { .. } | ExtractEvent::Progress { .. } => {}
        }
        Ok(())
    }
}

fn build_json_payload(records: usize) -> Vec<u8> {
    let mut s = String::from("[");
    for i in 0..records {
        if i > 0 {
            s.push(',');
        }
        let _ = write!(
            s,
            r#"{{"id":{i},"email":"user{i}@example.com","note":"record payload {i:04}"}}"#
        );
    }
    s.push(']');
    s.into_bytes()
}

#[test]
fn stdin_data_source_is_single_use_and_reports_canonical_metadata() {
    let source = StdinDataSource::from_reader(Cursor::new(b"{}".to_vec()));
    assert_eq!(source.source_id(), "stdin");

    let mut discovered = Vec::new();
    source
        .discover(&|| false, &mut |ev| {
            discovered.push(ev);
            true
        })
        .expect("discover stdin");

    assert_eq!(discovered.len(), 1);
    let DiscoveryEvent::Object(obj) = &discovered[0] else {
        panic!("expected DiscoveryEvent::Object");
    };
    assert_eq!(obj.uri, "stdin://-");
    assert_eq!(obj.source_id, "stdin");
    assert_eq!(obj.total_bytes, 0);

    let opened = source.open(obj).expect("first open succeeds");
    assert!(matches!(opened, OpenedObject::Sequential(_)));

    let err = source.open(obj).expect_err("second open must fail");
    assert!(matches!(err, DataSourceError::Io(_)));
}

#[test]
fn stdin_json_full_scan_with_replay_head_and_registry() {
    let payload = build_json_payload(250);
    assert!(payload.len() > PROBE_HEAD_MAX_BYTES);

    let source = StdinDataSource::from_reader(Cursor::new(payload));
    let mut objs = Vec::new();
    source
        .discover(&|| false, &mut |ev| {
            if let DiscoveryEvent::Object(o) = ev {
                objs.push(o);
            }
            true
        })
        .unwrap();
    let obj = &objs[0];

    let OpenedObject::Sequential(seq_reader) = source.open(obj).unwrap() else {
        panic!("expected Sequential");
    };

    let mut replay =
        ReplaySequentialReader::probe(seq_reader, PROBE_HEAD_MAX_BYTES).expect("probe head");
    assert!(replay.head().len() <= PROBE_HEAD_MAX_BYTES);
    assert_ne!(replay.head(), b"");

    let head = replay.head().to_vec();
    let probe = ProbeInfo::new(&head);
    let mut input = ExtractInput::from_sequential(&mut replay, None);
    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        256 * 1024 * 1024,
        None,
        2,
    ));
    let ctx = ExtractContext::new(governor).with_read_plan(ReadPlan::Full);
    let registry = ExtractorRegistry::with_builtin_extractors();
    let mut sink = RecordingSink::default();

    let outcome = registry
        .extract_with_escalation(&probe, &mut input, &ctx, &mut sink)
        .expect("extract json from stdin");

    match outcome {
        ExtractRouteOutcome::Completed {
            format, estimated, ..
        } => {
            assert_eq!(format, "json");
            assert!(!estimated);
        }
        other @ ExtractRouteOutcome::Skipped(_) => panic!("unexpected outcome: {other:?}"),
    }
    assert_eq!(sink.fields_seen, 750);
}

#[test]
fn stdin_json_fast_scan_prefix_limit_and_estimated() {
    let payload = build_json_payload(500);
    assert!(payload.len() > 24 * 1024);

    let source = StdinDataSource::from_reader(Cursor::new(payload));
    let mut objs = Vec::new();
    source
        .discover(&|| false, &mut |ev| {
            if let DiscoveryEvent::Object(o) = ev {
                objs.push(o);
            }
            true
        })
        .unwrap();
    let obj = &objs[0];

    let OpenedObject::Sequential(seq_reader) = source.open(obj).unwrap() else {
        panic!("expected Sequential");
    };

    let fast_plan = ReadPlan::FastScan {
        seed: 42,
        num_windows: 2,
        window_size: 8192,
    };
    let mut replay =
        ReplaySequentialReader::probe(seq_reader, PROBE_HEAD_MAX_BYTES).expect("probe head");
    assert!(replay.head().len() <= PROBE_HEAD_MAX_BYTES);

    let head = replay.head().to_vec();
    let probe = ProbeInfo::new(&head);
    let mut input = ExtractInput::from_sequential(&mut replay, None);
    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        256 * 1024 * 1024,
        None,
        2,
    ));
    let ctx = ExtractContext::new(governor).with_read_plan(fast_plan);
    let registry = ExtractorRegistry::with_builtin_extractors();
    let mut sink = RecordingSink::default();

    let outcome = registry
        .extract_with_escalation(&probe, &mut input, &ctx, &mut sink)
        .expect("extract fast_scan json from stdin");

    match outcome {
        ExtractRouteOutcome::Completed {
            format, estimated, ..
        } => {
            assert_eq!(format, "json");
            assert!(
                estimated,
                "FastScan on large stdin stream must be estimated"
            );
        }
        other @ ExtractRouteOutcome::Skipped(_) => panic!("unexpected outcome: {other:?}"),
    }
    assert!(sink.fields_seen > 0);
    assert!(sink.fields_seen < 1500);
}

#[test]
fn prefix_limited_reader_with_stdin_enforces_cap_and_estimated() {
    let plan = ReadPlan::FastScan {
        seed: 1,
        num_windows: 1,
        window_size: 100,
    };

    // Stream shorter than cap -> estimated() == false
    let src_short = StdinDataSource::from_reader(Cursor::new(vec![b'x'; 80]));
    let mut short_objs = Vec::new();
    src_short
        .discover(&|| false, &mut |ev| {
            if let DiscoveryEvent::Object(o) = ev {
                short_objs.push(o);
            }
            true
        })
        .unwrap();
    let OpenedObject::Sequential(short_seq) = src_short.open(&short_objs[0]).unwrap() else {
        panic!("expected Sequential");
    };
    let mut short = PrefixLimitedReader::from_read_plan(short_seq, plan).unwrap();
    let mut out = Vec::new();
    short.read_to_end(&mut out).unwrap();
    assert_eq!(out.len(), 80);
    assert_eq!(short.bytes_read(), 80);
    assert!(!short.estimated().unwrap());

    // Stream longer than cap -> capped at 100 bytes and estimated() == true
    let src_long = StdinDataSource::from_reader(Cursor::new(vec![b'y'; 250]));
    let mut long_objs = Vec::new();
    src_long
        .discover(&|| false, &mut |ev| {
            if let DiscoveryEvent::Object(o) = ev {
                long_objs.push(o);
            }
            true
        })
        .unwrap();
    let OpenedObject::Sequential(long_seq) = src_long.open(&long_objs[0]).unwrap() else {
        panic!("expected Sequential");
    };
    let mut long = PrefixLimitedReader::from_read_plan(long_seq, plan).unwrap();
    let mut out2 = Vec::new();
    long.read_to_end(&mut out2).unwrap();
    assert_eq!(out2.len(), 100);
    assert_eq!(long.bytes_read(), 100);
    assert!(long.estimated().unwrap());

    // F7 regression: stream exactly equal to cap (100 == 100) -> estimated() == false
    let src_exact = StdinDataSource::from_reader(Cursor::new(vec![b'z'; 100]));
    let mut exact_objs = Vec::new();
    src_exact
        .discover(&|| false, &mut |ev| {
            if let DiscoveryEvent::Object(o) = ev {
                exact_objs.push(o);
            }
            true
        })
        .unwrap();
    let OpenedObject::Sequential(exact_seq) = src_exact.open(&exact_objs[0]).unwrap() else {
        panic!("expected Sequential");
    };
    let mut exact = PrefixLimitedReader::from_read_plan(exact_seq, plan).unwrap();
    let mut out3 = Vec::new();
    exact.read_to_end(&mut out3).unwrap();
    assert_eq!(out3.len(), 100);
    assert_eq!(exact.bytes_read(), 100);
    assert!(!exact.estimated().unwrap());
}
