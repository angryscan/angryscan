#![allow(clippy::too_many_lines)]

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ads_app::{
    AppError, ContextDisplayMode, DEFAULT_DISTINCT_REVEAL_MAX_FALLBACK, DEFAULT_REVEAL_BATCH_CAP,
    InMemoryKeystoreBackend, MAX_DISTINCT_REVEAL_FALLBACK, MAX_REVEAL_BATCH_CAP,
    RevealContextOptions, RevealContextOutcome, RevealContextService, ScanSource,
    SourceLocatorProvider, SourceProviderError, SourceSlice, SpanVerifyStatus, StartScanOptions,
    TrustConfig, Workspace, WorkspaceOpenOptions, WorkspaceStore, start_scan,
};
use ads_extract::ZipWriter;
use ads_flow::{DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent, OpenedObject};
use ads_pack::{ADSPACK_MAGIC, compute_pack_key_id};
use ads_reveal::REVEAL_CANCELLED_MESSAGE;
use ads_store::ScanStore;
use ads_types::{Locator, SourceFingerprint};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tempfile::TempDir;

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn build_email_pack_bytes(sk: &SigningKey) -> Vec<u8> {
    let det = cbor!({
        "key" => "global.contact.email",
        "version" => "1.0.0",
        "severity" => "high",
        "category" => "pii",
        "pattern" => r"[a-zA-Z0-9._%+-]{1,32}@[a-zA-Z0-9.-]{1,32}\.[a-zA-Z]{2,8}",
        "capabilities_required" => [],
        "max_match_bytes" => null,
        "boundary" => { "left" => "Alnum", "right" => "Alnum" },
        "normalizer" => "AsciiLower",
        "normalizer_version" => 1,
        "validators" => [],
        "scoring" => {
            "prior" => -1.0,
            "report_threshold" => 0.5,
            "high_recall_threshold" => 0.35,
            "pattern_llr" => 4.0,
            "field_weights" => {},
            "context_weights" => {},
            "left_ctx" => 32,
            "right_ctx" => 32
        },
        "mask_default" => {
            "strategy" => "PreserveFormat",
            "keep_first" => 2,
            "keep_last" => 2,
            "mask_char" => '*'
        }
    })
    .expect("detector cbor");

    let locales: BTreeMap<&str, &str> = BTreeMap::new();
    let payload = cbor!({
        "pack_id" => "test-batch-reveal",
        "pack_version" => "1.0.0",
        "min_engine_abi" => 1,
        "detectors" => [det],
        "dictionaries" => {
            "bin_tables" => {},
            "fst_sets" => {}
        },
        "locales" => locales
    })
    .expect("payload cbor");

    let mut cbor_bytes = Vec::new();
    ciborium::into_writer(&payload, &mut cbor_bytes).expect("encode cbor");
    let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);

    let key_id = compute_pack_key_id(sk.verifying_key().as_bytes());
    let mut header = Vec::with_capacity(64);
    header.extend_from_slice(ADSPACK_MAGIC);
    header.extend_from_slice(&64u32.to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes());
    header.extend_from_slice(&key_id);
    header.extend_from_slice(&(cbor_bytes.len() as u64).to_le_bytes());
    header.extend_from_slice(&(compressed.len() as u64).to_le_bytes());

    let mut signed_msg = Vec::with_capacity(header.len() + compressed.len());
    signed_msg.extend_from_slice(&header);
    signed_msg.extend_from_slice(&compressed);
    let sig = sk.sign(&signed_msg);

    let mut out = Vec::with_capacity(header.len() + 64 + compressed.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&sig.to_bytes());
    out.extend_from_slice(&compressed);
    out
}

fn open_test_workspace(
    ws_root: &Path,
    providers: Vec<Arc<dyn SourceLocatorProvider>>,
) -> Workspace {
    let sk = signing_key(0x73);
    let store = WorkspaceStore::portable(ws_root);
    store.init_dirs().expect("init portable");
    let pack_bytes = build_email_pack_bytes(&sk);
    fs::write(store.paths().packs_dir().join("test.adspack"), &pack_bytes).expect("write pack");

    store
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: vec![hex::encode(sk.verifying_key().as_bytes())],
        })
        .expect("save trust");

    let mut opts = WorkspaceOpenOptions::portable(ws_root);
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    opts.keystore_backend = Some(Box::new(InMemoryKeystoreBackend::new()));
    opts.disable_engines = true;
    opts.disable_analyzers = true;
    opts.disable_validators = true;
    opts.source_locator_providers = providers;
    Workspace::open(opts).expect("open workspace")
}

fn build_xlsx_bytes(emails: &[String]) -> Vec<u8> {
    use std::fmt::Write as _;

    let mut sst = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>email</t></si>"#,
    );
    for email in emails {
        sst.push_str("<si><t>");
        sst.push_str(email);
        sst.push_str("</t></si>");
    }
    sst.push_str("</sst>");

    let mut sheet = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row>"#,
    );
    for (idx, _) in emails.iter().enumerate() {
        let row = idx + 2;
        let sst_idx = idx + 1;
        let _ = write!(
            sheet,
            r#"<row r="{row}"><c r="A{row}" t="s"><v>{sst_idx}</v></c></row>"#
        );
    }
    sheet.push_str("</sheetData></worksheet>");

    let workbook = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>"#;

    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    writer
        .write_stored_bytes("xl/workbook.xml", None, workbook.as_bytes())
        .expect("workbook");
    writer
        .write_stored_bytes("xl/sharedStrings.xml", None, sst.as_bytes())
        .expect("sst");
    writer
        .write_stored_bytes("xl/worksheets/sheet1.xml", None, sheet.as_bytes())
        .expect("sheet");
    writer.finish().expect("finish zip").into_inner()
}

struct InMemoryRemoteSource {
    items: Vec<(String, Vec<u8>)>,
}

impl DataSource for InMemoryRemoteSource {
    fn source_id(&self) -> &'static str {
        "in-memory-remote"
    }

    fn discover(
        &self,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        for (idx, (uri, bytes)) in self.items.iter().enumerate() {
            if cancel() {
                return Err(DataSourceError::Cancelled);
            }
            let name_hint = ads_reveal::uri_name_hint_path(uri);
            let file_name = name_hint
                .file_name()
                .map(|n| n.to_string_lossy().into_owned());
            let extension = name_hint
                .extension()
                .map(|e| e.to_string_lossy().into_owned());
            let obj = DiscoveredObject {
                uri: uri.clone(),
                source_id: String::from("in-memory-remote"),
                file_name,
                extension,
                mime_hint: None,
                total_bytes: bytes.len() as u64,
                source_fingerprint: Some(SourceFingerprint {
                    size_bytes: bytes.len() as u64,
                    mtime_ns: Some(1_700_000_000_000_000_000),
                    etag_or_inode: Some(format!("etag-{idx}")),
                    content_sha256: None,
                }),
                opaque_key: format!("obj-{idx}"),
            };
            if !emit(DiscoveryEvent::Object(obj)) {
                return Ok(());
            }
        }
        Ok(())
    }

    fn open(&self, obj: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        let bytes = self
            .items
            .iter()
            .find(|(uri, _)| uri == &obj.uri)
            .map(|(_, b)| b.clone())
            .ok_or_else(|| DataSourceError::Io(format!("missing {}", obj.uri)))?;
        Ok(OpenedObject::RandomAccess(Arc::new(bytes)))
    }
}

struct CountingRemoteProvider {
    objects: Mutex<BTreeMap<String, Result<Vec<u8>, String>>>,
    open_count: AtomicUsize,
    per_uri_opens: Mutex<BTreeMap<String, usize>>,
}

impl CountingRemoteProvider {
    fn new(entries: Vec<(String, Result<Vec<u8>, String>)>) -> Self {
        Self {
            objects: Mutex::new(entries.into_iter().collect()),
            open_count: AtomicUsize::new(0),
            per_uri_opens: Mutex::new(BTreeMap::new()),
        }
    }

    fn record_open(&self, uri: &str) {
        self.open_count.fetch_add(1, Ordering::SeqCst);
        *self
            .per_uri_opens
            .lock()
            .unwrap()
            .entry(uri.to_owned())
            .or_insert(0) += 1;
    }

    fn opens_for(&self, uri: &str) -> usize {
        self.per_uri_opens
            .lock()
            .unwrap()
            .get(uri)
            .copied()
            .unwrap_or(0)
    }
}

impl SourceLocatorProvider for CountingRemoteProvider {
    #[allow(clippy::unnecessary_literal_bound)]
    fn provider_name(&self) -> &str {
        "counting-remote-provider"
    }

    fn supports(&self, uri: &str, _locator: &Locator) -> bool {
        self.objects.lock().unwrap().contains_key(uri)
    }

    fn read_locator_slice(
        &self,
        uri: &str,
        locator: &Locator,
        context_bytes: usize,
    ) -> Result<SourceSlice, SourceProviderError> {
        self.record_open(uri);
        let guard = self.objects.lock().unwrap();
        let entry = guard
            .get(uri)
            .ok_or(SourceProviderError::UnsupportedLocator)?;
        let bytes = match entry {
            Ok(b) => b.clone(),
            Err(msg) => return Err(SourceProviderError::Io(msg.clone())),
        };
        drop(guard);

        let Some((raw_start, raw_end)) = ads_reveal::extract_flat_file_range(locator) else {
            return Err(SourceProviderError::UnsupportedLocator);
        };
        let total = bytes.len() as u64;
        let pad = context_bytes as u64;
        let start = usize::try_from(raw_start.saturating_sub(pad).min(total)).unwrap_or(0);
        let end = usize::try_from(raw_end.saturating_add(pad).min(total)).unwrap_or(bytes.len());
        Ok(SourceSlice::from_bytes(bytes[start..end].to_vec())
            .with_base_offset(start as u64)
            .with_total_len(total))
    }

    fn open_sequential(
        &self,
        uri: &str,
    ) -> Result<Option<Box<dyn Read + Send>>, SourceProviderError> {
        let guard = self.objects.lock().unwrap();
        let Some(entry) = guard.get(uri) else {
            return Ok(None);
        };
        self.record_open(uri);
        match entry {
            Ok(bytes) => Ok(Some(Box::new(Cursor::new(bytes.clone())))),
            Err(msg) => Err(SourceProviderError::Io(msg.clone())),
        }
    }
}

#[test]
fn reveal_context_service_is_copy_and_key_registry_clear_disables_reveal() {
    fn assert_copy<T: Copy>() {}
    assert_copy::<RevealContextService<'_>>();

    let tmp = TempDir::new().expect("tempdir");
    let ws = open_test_workspace(&tmp.path().join("ws"), Vec::new());

    let sample = tmp.path().join("sample.txt");
    fs::write(&sample, "contact alice@clear-test.example today").expect("write sample");

    let handle = start_scan(
        &ws,
        ScanSource::Fs(ads_app::FsDiscoveryConfig::new(vec![sample.clone()])),
        StartScanOptions::default(),
    )
    .expect("start scan");
    let outcome = handle.wait().expect("wait scan");
    let scan_ulid = outcome.scan_ulid.expect("scan_ulid");

    let store = ScanStore::open_readonly(ws.paths().scan_dir(&scan_ulid).unwrap()).unwrap();
    let findings = store.read_object_findings(1).expect("read findings");
    assert_eq!(findings.len(), 1);

    let svc = ws.reveal_service();
    let opts = RevealContextOptions {
        mode: ContextDisplayMode::Raw,
        ..RevealContextOptions::default()
    };
    let before_clear = svc
        .reveal_finding_in_scan(&scan_ulid, 1, &findings[0], &opts)
        .expect("reveal before clear");
    assert!(matches!(
        before_clear,
        RevealContextOutcome::Revealed {
            status: SpanVerifyStatus::Verified,
            ..
        }
    ));

    // Clear all keys in WorkspaceKeyRegistry -> subsequent reveal returns KeyUnavailable.
    ws.key_registry().clear();
    assert!(
        !ws.key_registry()
            .contains(&ws.active_key_id_opt().expect("active key"))
    );

    let after_clear = svc
        .reveal_finding_in_scan(&scan_ulid, 1, &findings[0], &opts)
        .expect("reveal after clear");
    assert_eq!(after_clear, RevealContextOutcome::KeyUnavailable);
}

#[test]
fn reveal_findings_in_scan_xlsx_20_opens_once_enforces_batch_cap_and_cancels() {
    assert_eq!(DEFAULT_REVEAL_BATCH_CAP, 50);
    assert_eq!(MAX_REVEAL_BATCH_CAP, 50);

    let tmp = TempDir::new().expect("tempdir");
    let emails: Vec<String> = (0..20)
        .map(|i| format!("row{i:02}@xlsx-batch.example"))
        .collect();
    let xlsx_bytes = build_xlsx_bytes(&emails);
    let uri = "s3://corp-bucket/exports/batch20.xlsx";

    let provider = Arc::new(CountingRemoteProvider::new(vec![(
        uri.to_owned(),
        Ok(xlsx_bytes.clone()),
    )]));
    let ws = open_test_workspace(
        &tmp.path().join("ws"),
        vec![Arc::clone(&provider) as Arc<dyn SourceLocatorProvider>],
    );

    let handle = start_scan(
        &ws,
        ScanSource::Custom {
            source: Box::new(InMemoryRemoteSource {
                items: vec![(uri.to_owned(), xlsx_bytes)],
            }),
            targets: vec![uri.to_owned()],
        },
        StartScanOptions::default(),
    )
    .expect("start scan");
    let scan_ulid = handle.wait().expect("wait scan").scan_ulid.expect("ulid");

    let store = ScanStore::open_readonly(ws.paths().scan_dir(&scan_ulid).unwrap()).unwrap();
    let findings = store.read_object_findings(1).expect("read xlsx findings");
    assert_eq!(findings.len(), 20, "expected 20 findings in xlsx");

    let target_refs: Vec<&_> = findings.iter().collect();
    let svc = ws.reveal_service();

    // 1. Batch reveal of 20 findings in XLSX opens remote source strictly ONCE.
    let raw_opts = RevealContextOptions {
        mode: ContextDisplayMode::Raw,
        ..RevealContextOptions::default()
    };
    let outcomes = svc
        .reveal_findings_in_scan(&scan_ulid, 1, &target_refs, &raw_opts)
        .expect("reveal_findings_in_scan");
    assert_eq!(
        provider.open_count.load(Ordering::SeqCst),
        1,
        "remote XLSX must be opened strictly once for all 20 findings"
    );
    assert_eq!(outcomes.len(), 20);
    for (idx, outcome) in outcomes.iter().enumerate() {
        match outcome {
            RevealContextOutcome::Revealed {
                matched_value,
                status,
                ..
            } => {
                assert_eq!(*status, SpanVerifyStatus::Verified, "finding {idx}");
                assert_eq!(
                    matched_value.as_deref().map(String::as_str),
                    Some(emails[idx].as_str())
                );
            }
            other => panic!("finding {idx}: expected Revealed, got {other:?}"),
        }
    }

    // 2. Batch cap enforcement: > max_batch (and > 50 even if max_batch = 100) returns InvalidInput.
    let capped_opts = RevealContextOptions {
        max_batch: 5,
        ..RevealContextOptions::default()
    };
    let cap_err = svc
        .reveal_findings_in_scan(&scan_ulid, 1, &target_refs[..6], &capped_opts)
        .expect_err("batch > max_batch must fail");
    assert!(matches!(cap_err, AppError::InvalidInput(_)));

    let mut over_50 = Vec::with_capacity(51);
    for i in 0..51 {
        over_50.push(&findings[i % findings.len()]);
    }
    let clamped_opts = RevealContextOptions {
        max_batch: 100, // clamped to MAX_REVEAL_BATCH_CAP (50)
        ..RevealContextOptions::default()
    };
    let clamp_err = svc
        .reveal_findings_in_scan(&scan_ulid, 1, &over_50, &clamped_opts)
        .expect_err("batch > 50 must fail even when max_batch=100");
    assert!(matches!(clamp_err, AppError::InvalidInput(_)));

    // 3a. Pre-cancellation aborts before opening the source.
    let pre_cancel_cb = || true;
    let pre_cancel_opts = RevealContextOptions {
        mode: ContextDisplayMode::Raw,
        cancel: Some(&pre_cancel_cb),
        ..RevealContextOptions::default()
    };
    let pre_cancelled = svc
        .reveal_findings_in_scan(&scan_ulid, 1, &target_refs, &pre_cancel_opts)
        .expect("pre-cancelled batch returns Ok");
    assert_eq!(
        provider.open_count.load(Ordering::SeqCst),
        1,
        "pre-cancelled batch must not open source again"
    );
    assert_eq!(pre_cancelled.len(), 20);
    assert!(pre_cancelled.iter().all(|o| {
        matches!(o, RevealContextOutcome::IoError(msg) if msg == REVEAL_CANCELLED_MESSAGE)
    }));

    // 3b. Mid-batch cancellation opens source once, resolves prefix, and cancels suffix.
    let calls = Cell::new(0usize);
    let cancel_cb = || {
        let c = calls.get();
        calls.set(c + 1);
        c >= 250
    };
    let cancel_opts = RevealContextOptions {
        mode: ContextDisplayMode::Raw,
        cancel: Some(&cancel_cb),
        ..RevealContextOptions::default()
    };
    let cancelled = svc
        .reveal_findings_in_scan(&scan_ulid, 1, &target_refs, &cancel_opts)
        .expect("mid-batch cancelled returns Ok");
    assert_eq!(
        provider.open_count.load(Ordering::SeqCst),
        2,
        "mid-batch cancel must open source strictly once"
    );
    assert_eq!(cancelled.len(), 20);
    let first_cancelled_idx = cancelled
        .iter()
        .position(
            |o| matches!(o, RevealContextOutcome::IoError(msg) if msg == REVEAL_CANCELLED_MESSAGE),
        )
        .expect("mid-batch cancel must cancel trailing items");
    assert!(
        first_cancelled_idx > 0,
        "mid-batch cancel must resolve at least one item before cancelling"
    );
    assert!(
        cancelled[..first_cancelled_idx]
            .iter()
            .all(|o| matches!(o, RevealContextOutcome::Revealed { .. })),
        "prefix before cancellation must be Revealed"
    );
    assert!(
        cancelled[first_cancelled_idx..].iter().all(|o| {
            matches!(o, RevealContextOutcome::IoError(msg) if msg == REVEAL_CANCELLED_MESSAGE)
        }),
        "suffix from cancellation point onward must be cancelled"
    );
}

#[test]
fn reveal_distinct_value_hmac_handles_io_fallback_value_changed_key_unavailable_cancel_and_clamp() {
    assert_eq!(DEFAULT_DISTINCT_REVEAL_MAX_FALLBACK, 5);
    assert_eq!(MAX_DISTINCT_REVEAL_FALLBACK, 20);

    let tmp = TempDir::new().expect("tempdir");

    // 1. Deleted/IoError first file with credentials in URI -> falls back to 2nd file,
    //    sanitizes resolved_uri and skipped_reasons.
    let uri_1 = "https://alice:SuperSecretPass1@files.corp.example/deleted.txt?token=tok_leak_1";
    let uri_2 = "https://bob:AnotherSecret2@files.corp.example/live.txt?token=tok_leak_2";
    let uri_3 = "https://carol:ThirdSecret3@files.corp.example/backup.txt?token=tok_leak_3";
    let shared_body = b"owner shared.person@distinct.example here".to_vec();

    let provider = Arc::new(CountingRemoteProvider::new(vec![
        (uri_1.to_owned(), Ok(shared_body.clone())),
        (uri_2.to_owned(), Ok(shared_body.clone())),
        (uri_3.to_owned(), Ok(shared_body.clone())),
    ]));
    let ws = open_test_workspace(
        &tmp.path().join("ws_distinct"),
        vec![Arc::clone(&provider) as Arc<dyn SourceLocatorProvider>],
    );

    let handle = start_scan(
        &ws,
        ScanSource::Custom {
            source: Box::new(InMemoryRemoteSource {
                items: vec![
                    (uri_1.to_owned(), shared_body.clone()),
                    (uri_2.to_owned(), shared_body.clone()),
                    (uri_3.to_owned(), shared_body.clone()),
                ],
            }),
            targets: vec![String::from("https://files.corp.example")],
        },
        StartScanOptions::default(),
    )
    .expect("start scan");
    let scan_ulid = handle.wait().expect("wait scan").scan_ulid.expect("ulid");

    let store = ScanStore::open_readonly(ws.paths().scan_dir(&scan_ulid).unwrap()).unwrap();
    let f1 = store.read_object_findings(1).expect("read findings 1");
    assert_eq!(f1.len(), 1);
    let target_hmac = f1[0].value_hmac;

    // Inspect deterministic candidate order from the distinct index, then mark candidate[0]
    // as deleted/failing so fallback deterministically moves to candidate[1].
    let candidates = store
        .lookup_objects_by_value_hmac(&target_hmac)
        .expect("lookup candidates");
    assert_eq!(candidates.len(), 3);
    let first_cand = &candidates[0];
    let second_cand = &candidates[1];
    let third_cand = &candidates[2];
    {
        let mut map = provider.objects.lock().unwrap();
        map.insert(
            first_cand.uri.clone(),
            Err(format!(
                "404 not found fetching {uri_1} password=inline_secret"
            )),
        );
        map.insert(second_cand.uri.clone(), Ok(shared_body.clone()));
        map.insert(third_cand.uri.clone(), Ok(shared_body.clone()));
    }

    let svc = ws.reveal_service();
    let raw_opts = RevealContextOptions {
        mode: ContextDisplayMode::Raw,
        ..RevealContextOptions::default()
    };

    let res = svc
        .reveal_distinct_value_hmac(&scan_ulid, target_hmac, 0, &raw_opts, &|| false)
        .expect("reveal_distinct_value_hmac");
    assert_eq!(res.fallback_attempts, 1);
    assert_eq!(res.resolved_object_id, Some(second_cand.object_id));
    assert_eq!(res.skipped_reasons.len(), 1);
    assert_eq!(res.skipped_reasons[0].object_id, first_cand.object_id);
    let resolved_uri = res.resolved_uri.as_deref().expect("resolved_uri");
    assert!(
        !resolved_uri.contains("SuperSecretPass1")
            && !resolved_uri.contains("AnotherSecret2")
            && !resolved_uri.contains("ThirdSecret3")
            && !resolved_uri.contains("tok_leak_"),
        "resolved_uri must be sanitized: {resolved_uri}"
    );
    assert!(
        !res.skipped_reasons[0].uri.contains("SuperSecretPass1")
            && !res.skipped_reasons[0].uri.contains("AnotherSecret2")
            && !res.skipped_reasons[0].uri.contains("ThirdSecret3")
            && !res.skipped_reasons[0].uri.contains("tok_leak_"),
        "skipped uri must be sanitized: {}",
        res.skipped_reasons[0].uri
    );
    assert!(
        !res.skipped_reasons[0].reason.contains("SuperSecretPass1")
            && !res.skipped_reasons[0].reason.contains("AnotherSecret2")
            && !res.skipped_reasons[0].reason.contains("ThirdSecret3")
            && !res.skipped_reasons[0].reason.contains("inline_secret"),
        "skipped reason must be sanitized: {}",
        res.skipped_reasons[0].reason
    );
    match &res.outcome {
        RevealContextOutcome::Revealed {
            matched_value,
            status,
            ..
        } => {
            assert_eq!(*status, SpanVerifyStatus::Verified);
            assert_eq!(
                matched_value.as_deref().map(String::as_str),
                Some("shared.person@distinct.example")
            );
        }
        other => panic!("expected Revealed, got {other:?}"),
    }

    // 2. First candidate modified (ValueChanged) -> falls back to 2nd candidate.
    {
        let mut map = provider.objects.lock().unwrap();
        map.insert(
            first_cand.uri.clone(),
            Ok(b"owner mutated.other@distinct.example here".to_vec()),
        );
    }
    let res_vc = svc
        .reveal_distinct_value_hmac(&scan_ulid, target_hmac, 5, &raw_opts, &|| false)
        .expect("reveal_distinct_value_hmac value_changed fallback");
    assert_eq!(res_vc.fallback_attempts, 1);
    assert_eq!(res_vc.resolved_object_id, Some(second_cand.object_id));
    assert!(
        res_vc.skipped_reasons[0].reason.contains("ValueChanged"),
        "expected ValueChanged in skipped reason, got {:?}",
        res_vc.skipped_reasons[0]
    );

    // 3. Cancel immediately -> returns cancelled without touching any files.
    let opens_before_cancel = provider.open_count.load(Ordering::SeqCst);
    let res_cancel = svc
        .reveal_distinct_value_hmac(&scan_ulid, target_hmac, 5, &raw_opts, &|| true)
        .expect("cancelled reveal_distinct_value_hmac");
    assert_eq!(
        res_cancel.outcome,
        RevealContextOutcome::IoError(String::from(REVEAL_CANCELLED_MESSAGE))
    );
    assert_eq!(res_cancel.fallback_attempts, 0);
    assert_eq!(
        provider.open_count.load(Ordering::SeqCst),
        opens_before_cancel
    );

    // 4. KeyUnavailable -> exits IMMEDIATELY on 1st file without touching 2nd or 3rd files.
    let opens_2_before = provider.opens_for(&second_cand.uri);
    let opens_3_before = provider.opens_for(&third_cand.uri);
    ws.key_registry().clear();
    let res_no_key = svc
        .reveal_distinct_value_hmac(&scan_ulid, target_hmac, 5, &raw_opts, &|| false)
        .expect("key unavailable reveal_distinct_value_hmac");
    assert_eq!(res_no_key.outcome, RevealContextOutcome::KeyUnavailable);
    assert_eq!(res_no_key.fallback_attempts, 0);
    assert_eq!(res_no_key.skipped_reasons.len(), 0);
    assert_eq!(provider.opens_for(&second_cand.uri), opens_2_before);
    assert_eq!(provider.opens_for(&third_cand.uri), opens_3_before);

    // 5. max_fallback_files clamp (0 -> 5, 100 -> 20) over 25 failing candidate files.
    let failing_items: Vec<(String, Vec<u8>)> = (0..25)
        .map(|i| {
            (
                format!("s3://clamp-bucket/f{i:02}.txt"),
                shared_body.clone(),
            )
        })
        .collect();
    let failing_provider = Arc::new(CountingRemoteProvider::new(
        failing_items
            .iter()
            .map(|(u, _)| (u.clone(), Err(String::from("deleted"))))
            .collect(),
    ));
    let ws_clamp = open_test_workspace(
        &tmp.path().join("ws_clamp"),
        vec![Arc::clone(&failing_provider) as Arc<dyn SourceLocatorProvider>],
    );
    let clamp_scan = start_scan(
        &ws_clamp,
        ScanSource::Custom {
            source: Box::new(InMemoryRemoteSource {
                items: failing_items,
            }),
            targets: vec![String::from("s3://clamp-bucket")],
        },
        StartScanOptions::default(),
    )
    .expect("start clamp scan")
    .wait()
    .expect("wait clamp scan")
    .scan_ulid
    .expect("clamp scan ulid");

    let clamp_store =
        ScanStore::open_readonly(ws_clamp.paths().scan_dir(&clamp_scan).unwrap()).unwrap();
    let clamp_hmac = clamp_store.read_object_findings(1).unwrap()[0].value_hmac;
    let clamp_svc = ws_clamp.reveal_service();

    let res_zero = clamp_svc
        .reveal_distinct_value_hmac(&clamp_scan, clamp_hmac, 0, &raw_opts, &|| false)
        .expect("max_fallback=0");
    assert_eq!(
        res_zero.fallback_attempts, DEFAULT_DISTINCT_REVEAL_MAX_FALLBACK,
        "max_fallback_files=0 must default to 5"
    );

    let res_hundred = clamp_svc
        .reveal_distinct_value_hmac(&clamp_scan, clamp_hmac, 100, &raw_opts, &|| false)
        .expect("max_fallback=100");
    assert_eq!(
        res_hundred.fallback_attempts, MAX_DISTINCT_REVEAL_FALLBACK,
        "max_fallback_files=100 must clamp to 20"
    );
}

#[test]
fn reveal_distinct_value_hmac_caches_connector_open_error_across_candidates() {
    use ads_app::{ConnectionConfig, ConnectionService, ConnectorFactory};
    use ads_config::{
        CONFIG_SCHEMA_VERSION, SCAN_SPEC_SCHEMA_VERSION, ScanProfileConfig, ScanSpec,
        ScanSpecSource,
    };
    use ads_plugin_runtime::PluginConnectorAdapter;
    use ads_sink::ScanTrigger;
    use ads_types::ReadPlan;

    struct CountingFailingFactory {
        open_calls: Arc<AtomicUsize>,
    }

    impl ConnectorFactory for CountingFailingFactory {
        fn open(
            &self,
            _plugin_id: &str,
            _connection_id: &str,
            _runtime_config_json: &[u8],
        ) -> Result<Arc<PluginConnectorAdapter>, AppError> {
            self.open_calls.fetch_add(1, Ordering::SeqCst);
            Err(AppError::InvalidInput(String::from(
                "connector plugin blocked or unavailable",
            )))
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let ws_root = tmp.path().join("ws_cached_err");
    let shared_body = b"owner cached.error@distinct.example here".to_vec();
    let items: Vec<(String, Vec<u8>)> = (0..5)
        .map(|i| (format!("s3://err-bucket/f{i:02}.txt"), shared_body.clone()))
        .collect();

    let open_calls = Arc::new(AtomicUsize::new(0));
    let store = WorkspaceStore::portable(&ws_root);
    store.init_dirs().expect("init_dirs");
    let sk = signing_key(99);
    fs::write(
        store.paths().packs_dir().join("email.adspack"),
        build_email_pack_bytes(&sk),
    )
    .expect("write pack");
    store
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: vec![hex::encode(sk.verifying_key().as_bytes())],
        })
        .expect("save trust");
    let conn = ConnectionConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id: String::from("conn-err"),
        plugin_id: String::from("ads-connector-s3"),
        ..ConnectionConfig::default()
    };
    ConnectionService::new(&store)
        .create(&conn)
        .expect("create conn");

    let mut open_opts = WorkspaceOpenOptions::portable(&ws_root);
    open_opts.keystore_backend = Some(Box::new(InMemoryKeystoreBackend::new()));
    open_opts.connector_factories.insert(
        String::from("ads-connector-s3"),
        Arc::new(CountingFailingFactory {
            open_calls: Arc::clone(&open_calls),
        }),
    );
    let ws = Workspace::open(open_opts).expect("open workspace");

    let scan_ulid = start_scan(
        &ws,
        ScanSource::Custom {
            source: Box::new(InMemoryRemoteSource { items }),
            targets: vec![String::from("s3://err-bucket")],
        },
        StartScanOptions::default(),
    )
    .expect("start scan")
    .wait()
    .expect("wait scan")
    .scan_ulid
    .expect("scan_ulid");

    // Persist a connector ScanSpec so reveal_distinct_value_hmac invokes open_scan_source_provider.
    let spec = ScanSpec {
        schema_version: SCAN_SPEC_SCHEMA_VERSION,
        source: ScanSpecSource::Connector {
            plugin_id: String::from("ads-connector-s3"),
            connection_id: String::from("conn-err"),
            config_redacted: serde_json::json!({}),
            scope_override: None,
            exclude_globs: Vec::new(),
        },
        profile_snapshot: ScanProfileConfig::default(),
        packs_snapshot: Vec::new(),
        untrusted_packs_allowed: false,
        read_plan: ReadPlan::Full,
        include_raw_values: false,
        store_context_radius: None,
        object_stall_timeout_secs: None,
        distinct_spill_threshold_bytes: 1024,
        job_id: None,
        trigger: ScanTrigger::Manual,
        disabled_packs: Vec::new(),
        ocr_enabled: None,
        load_profile: None,
    };
    ws.store()
        .save_scan_spec(&scan_ulid, &spec)
        .expect("save scan spec");

    let scan_store = ScanStore::open_readonly(ws.paths().scan_dir(&scan_ulid).unwrap()).unwrap();
    let target_hmac = scan_store.read_object_findings(1).unwrap()[0].value_hmac;

    let res = ws
        .reveal_service()
        .reveal_distinct_value_hmac(
            &scan_ulid,
            target_hmac,
            5,
            &RevealContextOptions {
                mode: ContextDisplayMode::Raw,
                ..RevealContextOptions::default()
            },
            &|| false,
        )
        .expect("reveal_distinct_value_hmac");
    assert_eq!(res.fallback_attempts, 5);
    assert_eq!(
        open_calls.load(Ordering::SeqCst),
        1,
        "connector open error must be cached after the first failure"
    );
}

#[test]
fn reveal_distinct_value_hmac_falls_back_to_second_occurrence_in_same_file() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = open_test_workspace(&tmp.path().join("ws_same_file"), Vec::new());

    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir data");
    let file_path = data_dir.join("dup_email.txt");
    let email = "repeat.user@samefile.example";
    fs::write(&file_path, format!("first={email}\nsecond={email}\n")).expect("write dup_email.txt");

    let scan_ulid = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir]),
        StartScanOptions::default(),
    )
    .expect("start scan")
    .wait()
    .expect("wait scan")
    .scan_ulid
    .expect("scan_ulid");

    let store = ScanStore::open_readonly(ws.paths().scan_dir(&scan_ulid).unwrap()).unwrap();
    let findings = store.read_object_findings(1).expect("read findings");
    assert_eq!(findings.len(), 2, "expected two occurrences in same file");
    let target_hmac = findings[0].value_hmac;
    assert_eq!(findings[1].value_hmac, target_hmac);

    // Corrupt only the FIRST occurrence in place (same byte length so second occurrence offset stays valid).
    let overwritten = "XXXXXXXXXXXXXXXXXXXXXXXXXXXX";
    assert_eq!(overwritten.len(), email.len());
    fs::write(&file_path, format!("first={overwritten}\nsecond={email}\n"))
        .expect("modify first occurrence");

    let res = ws
        .reveal_service()
        .reveal_distinct_value_hmac(
            &scan_ulid,
            target_hmac,
            5,
            &RevealContextOptions {
                mode: ContextDisplayMode::Raw,
                ..RevealContextOptions::default()
            },
            &|| false,
        )
        .expect("reveal_distinct_value_hmac");

    assert_eq!(res.resolved_object_id, Some(1));
    assert_eq!(res.fallback_attempts, 0);
    assert_eq!(res.skipped_reasons.len(), 0);
    match res.outcome {
        RevealContextOutcome::Revealed {
            matched_value,
            status,
            ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert_eq!(matched_value.as_deref().map(String::as_str), Some(email));
        }
        other => panic!("expected Verified reveal from second occurrence, got {other:?}"),
    }
}
