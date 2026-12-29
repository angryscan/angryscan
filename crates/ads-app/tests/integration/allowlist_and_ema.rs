#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ads_app::{
    AllowlistConfig, AllowlistValueEntry, DiffOptions, DistinctPageRequest, EMA_ALPHA,
    ExportFormat, ExportFormatSelector, ExportGroupBy, ExportScanOptions, ExportService,
    ExporterRegistry, InMemoryKeystoreBackend, MaskMode, MaskObjectDisposition, MaskOutcome,
    MaskRequestOptions, MaskService, ResumeScanOptions, ScanEvent, ScanLifecycleState,
    ScanProgressSnapshot, ScanRegistry, ScanSource, ScanSpecSource, ScanTraySummary,
    StartScanOptions, TrustConfig, Workspace, WorkspaceOpenOptions, WorkspaceStore, resume_scan,
    start_scan,
};
use ads_config::{ConnectionConfig, encode_hex_32};
use ads_extract::source::RandomAccessSource;
use ads_extract::zip::ZipArchive;
use ads_flow::{DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent, OpenedObject};
use ads_pack::{ADSPACK_MAGIC, compute_pack_key_id};
use ads_plugin_runtime::{
    ConnectorCapabilities, ConnectorDiscoverContext, ConnectorOpError, ConnectorOpenOptions,
    ConnectorRuntimeBackend, ConnectorRuntimeHandle, ConnectorWriteRequest, ConnectorWriteResult,
    ExporterRuntimeBackend, ExporterRuntimeSession, PluginConnectorAdapter, PluginExporterAdapter,
    RuntimeExportDistinct, RuntimeExportFinding, RuntimeExportObject, RuntimeExportObjectStatus,
    RuntimeExportSink,
};
use ads_store::{ScanStore, ValueDiffStatus};
use ads_types::SourceFingerprint;
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tempfile::TempDir;

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn cbor_detector(
    key: &str,
    version: &str,
    pattern: &str,
    severity: &str,
    normalizer: &str,
) -> ciborium::Value {
    cbor!({
        "key" => key,
        "version" => version,
        "severity" => severity,
        "category" => "pii",
        "pattern" => pattern,
        "capabilities_required" => [],
        "max_match_bytes" => null,
        "boundary" => { "left" => "Digit", "right" => "Digit" },
        "normalizer" => normalizer,
        "normalizer_version" => 1,
        "validators" => [],
        "scoring" => {
            "prior" => -2.0,
            "report_threshold" => 0.5,
            "high_recall_threshold" => 0.35,
            "pattern_llr" => 3.5,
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
    .expect("detector cbor")
}

fn build_signed_pack_bytes(
    sk: &SigningKey,
    pack_id: &str,
    pack_version: &str,
    detectors: &[ciborium::Value],
) -> Vec<u8> {
    let locales: BTreeMap<&str, &str> = BTreeMap::new();
    let payload = cbor!({
        "pack_id" => pack_id,
        "pack_version" => pack_version,
        "min_engine_abi" => 1,
        "detectors" => detectors,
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

fn setup_workspace(ws_dir: &Path, seed: u8) -> Workspace {
    let sk = signing_key(seed);
    let store = WorkspaceStore::portable(ws_dir);
    store.init_dirs().expect("init workspace dirs");
    store
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: vec![hex::encode(sk.verifying_key().as_bytes())],
        })
        .expect("save trust");

    let phone_det = cbor_detector("ru.phone", "1.0.0", r"\+7\d{10}", "high", "DigitsOnly");
    let inn_det = cbor_detector("test.inn", "1.0.0", r"\d{12}", "high", "DigitsOnly");
    let pack_bytes =
        build_signed_pack_bytes(&sk, "pack.allowlist.test", "1.0.0", &[phone_det, inn_det]);
    fs::write(
        store.paths().packs_dir().join("allowlist_test.adspack"),
        pack_bytes,
    )
    .expect("write pack");

    let mut opts = WorkspaceOpenOptions::portable(ws_dir);
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace")
}

fn extract_xml_text(segment: &str, tag: &str) -> Option<String> {
    let open_prefix = format!("<{tag}");
    let start_tag = segment.find(&open_prefix)?;
    let after_open = &segment[start_tag + open_prefix.len()..];
    let gt = after_open.find('>')?;
    let body = &after_open[gt + 1..];
    let close_tag = format!("</{tag}>");
    let end = body.find(&close_tag)?;
    Some(body[..end].to_owned())
}

fn parse_shared_strings(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(si_start) = rest.find("<si>") {
        let after = &rest[si_start + 4..];
        let Some(si_end) = after.find("</si>") else {
            break;
        };
        let si_body = &after[..si_end];
        let mut text = String::new();
        let mut t_rest = si_body;
        while let Some(t_pos) = t_rest.find("<t") {
            let after_t = &t_rest[t_pos + 2..];
            let Some(gt) = after_t.find('>') else {
                break;
            };
            let body = &after_t[gt + 1..];
            let Some(end) = body.find("</t>") else {
                break;
            };
            text.push_str(&body[..end]);
            t_rest = &body[end + 4..];
        }
        out.push(text);
        rest = &after[si_end + 5..];
    }
    out
}

fn read_xlsx_sheet_rows(path: &Path, sheet_entry: &str) -> Vec<Vec<String>> {
    let bytes = fs::read(path).expect("read xlsx");
    let src: Arc<dyn RandomAccessSource> = Arc::new(bytes);
    let archive = ZipArchive::open(src).expect("open xlsx zip");

    let mut shared_strings = Vec::new();
    let mut sheet_xml = String::new();
    for meta in archive.entries() {
        if meta.name == "xl/sharedStrings.xml" {
            let mut reader = archive.open_entry_reader(meta).expect("open sharedStrings");
            let mut xml = String::new();
            reader.read_to_string(&mut xml).expect("read sharedStrings");
            shared_strings = parse_shared_strings(&xml);
        } else if meta.name == sheet_entry {
            let mut reader = archive.open_entry_reader(meta).expect("open sheet");
            reader.read_to_string(&mut sheet_xml).expect("read sheet");
        }
    }
    assert!(
        !sheet_xml.is_empty(),
        "worksheet '{sheet_entry}' not found in {}",
        path.display()
    );

    let mut rows = Vec::new();
    let mut rest = sheet_xml.as_str();
    while let Some(row_pos) = rest.find("<row ") {
        let after_row = &rest[row_pos..];
        let Some(row_gt) = after_row.find('>') else {
            break;
        };
        let body = &after_row[row_gt + 1..];
        let Some(row_end) = body.find("</row>") else {
            break;
        };
        let row_body = &body[..row_end];
        let mut cells = Vec::new();
        let mut c_rest = row_body;
        while let Some(c_pos) = c_rest.find("<c ") {
            let after_c = &c_rest[c_pos..];
            let Some(c_gt) = after_c.find('>') else {
                break;
            };
            let c_header = &after_c[..c_gt];
            if c_header.ends_with('/') {
                cells.push(String::new());
                c_rest = &after_c[c_gt + 1..];
                continue;
            }
            let c_after = &after_c[c_gt + 1..];
            let Some(c_end) = c_after.find("</c>") else {
                break;
            };
            let c_body = &c_after[..c_end];
            let val = if c_header.contains("t=\"s\"") {
                extract_xml_text(c_body, "v")
                    .and_then(|idx| idx.parse::<usize>().ok())
                    .and_then(|idx| shared_strings.get(idx).cloned())
                    .unwrap_or_default()
            } else if c_header.contains("t=\"inlineStr\"") {
                extract_xml_text(c_body, "t").unwrap_or_default()
            } else {
                extract_xml_text(c_body, "v")
                    .or_else(|| extract_xml_text(c_body, "t"))
                    .unwrap_or_default()
            };
            cells.push(val);
            c_rest = &c_after[c_end + 4..];
        }
        rows.push(cells);
        rest = &body[row_end + 6..];
    }
    rows
}

fn read_xlsx_xml_corpus(path: &Path) -> String {
    let bytes = fs::read(path).expect("read xlsx");
    let src: Arc<dyn RandomAccessSource> = Arc::new(bytes);
    let archive = ZipArchive::open(src).expect("open xlsx zip");
    let mut combined = String::new();
    for meta in archive.entries() {
        if meta.name.starts_with("xl/worksheets/sheet") || meta.name == "xl/sharedStrings.xml" {
            let mut reader = archive.open_entry_reader(meta).expect("open zip entry");
            let mut xml = String::new();
            reader.read_to_string(&mut xml).expect("read xml");
            combined.push_str(&xml);
            combined.push('\n');
        }
    }
    combined
}

#[test]
fn hybrid_allowlist_paths_and_values_end_to_end_isolation_and_reversibility() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_a = setup_workspace(&tmp.path().join("ws_a"), 71);
    let ws_b = setup_workspace(&tmp.path().join("ws_b"), 71);

    let corpus = tmp.path().join("corpus");
    let fixtures_dir = corpus.join("fixtures");
    fs::create_dir_all(&fixtures_dir).expect("mkdir fixtures");
    fs::write(
        corpus.join("prod.txt"),
        "phone=+79991234567 inn=770708389312\n",
    )
    .expect("write prod.txt");
    fs::write(
        fixtures_dir.join("fixture.txt"),
        "phone=+79990001122 inn=500100732259\n",
    )
    .expect("write fixture.txt");

    // 1. Baseline scan on clean workspace (no allowlist) to obtain plan_fingerprint and phone HMAC.
    let baseline = start_scan(
        &ws_a,
        ScanSource::fs_paths(vec![corpus.clone()]),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start baseline scan")
    .wait()
    .expect("wait baseline scan");
    assert_eq!(baseline.final_state, ScanLifecycleState::Completed);
    let baseline_ulid = baseline.scan_ulid.expect("baseline ulid");
    let baseline_open = ws_a
        .scan_view()
        .open_scan(&baseline_ulid)
        .expect("open baseline");
    let baseline_fp = baseline_open.meta().plan_fingerprint;
    let key_id_a = baseline_open.meta().key_id;

    let distinct_all = baseline_open
        .query_distinct_values(&DistinctPageRequest {
            limit: 20,
            ..DistinctPageRequest::default()
        })
        .expect("distinct baseline");
    let phone_row = distinct_all
        .items
        .iter()
        .find(|r| r.detector_key == "ru.phone" && r.masked_preview.as_str().contains("67"))
        .expect("prod ru.phone distinct row");
    let hm_phone = phone_row.value_hmac;

    // 2. Configure hybrid allowlist.toml in ws_a:
    //    - ignored_paths = ["**/fixtures/**"]
    //    - ignored_values = [(hm_phone, key_id_A, Some("ru.phone"))]
    let allowlist = AllowlistConfig {
        ignored_paths: vec![String::from("**/fixtures/**")],
        ignored_values: vec![AllowlistValueEntry {
            value_hmac_hex: encode_hex_32(hm_phone.as_bytes()),
            key_id_hex: encode_hex_32(&key_id_a),
            detector_key: Some(String::from("ru.phone")),
            note: Some(String::from("test phone")),
            created_at_ns: 1,
        }],
        ..AllowlistConfig::default()
    };
    ws_a.store()
        .save_allowlist(&allowlist)
        .expect("save allowlist in ws_a");
    assert_eq!(ws_a.allowlist().expect("ws_a allowlist"), allowlist);

    // 3. Scan with ignore_allowlist = false:
    //    - fixtures/ MUST be skipped at scan-time
    //    - plan_fingerprint MUST remain identical (no incremental breakage!)
    //    - scan_spec.json MUST persist merged exclude_globs for resume_scan
    //    - ScanStore MUST still persist hm_phone (ads-flow does NOT drop ignored_values!)
    let filtered_outcome = start_scan(
        &ws_a,
        ScanSource::fs_paths(vec![corpus.clone()]),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start allowlisted scan")
    .wait()
    .expect("wait allowlisted scan");
    assert_eq!(filtered_outcome.final_state, ScanLifecycleState::Completed);
    let scan_a_ulid = filtered_outcome.scan_ulid.expect("scan_a ulid");

    let spec = ws_a
        .store()
        .load_scan_spec(&scan_a_ulid)
        .expect("load scan_spec.json");
    match spec.source {
        ScanSpecSource::Fs { exclude_globs, .. } => {
            assert!(
                exclude_globs.iter().any(|g| g == "**/fixtures/**"),
                "expected merged allowlist glob in scan_spec.json, got {exclude_globs:?}"
            );
        }
        other => panic!("expected Fs scan_spec source, got {other:?}"),
    }

    let opened_a = ws_a
        .scan_view()
        .open_scan(&scan_a_ulid)
        .expect("open scan_a");
    assert_eq!(
        opened_a.meta().plan_fingerprint,
        baseline_fp,
        "allowlist.toml must NOT change plan_fingerprint"
    );

    let objects_a = opened_a.query_objects(&ads_app::ObjectPageRequest {
        limit: 50,
        ..ads_app::ObjectPageRequest::default()
    });
    assert_eq!(
        objects_a.rows.len(),
        1,
        "fixtures/ must be excluded at scan-time"
    );
    assert!(objects_a.rows[0].uri.ends_with("prod.txt"));
    let prod_obj_id = objects_a.rows[0].object_id;

    // Verify raw ScanStore STILL contains both ru.phone and test.inn (0 drops in ads-flow).
    let raw_store = ScanStore::open_readonly(ws_a.scan_dir(&scan_a_ulid).expect("scan_dir"))
        .expect("open raw ScanStore");
    let raw_findings = raw_store
        .read_object_findings(prod_obj_id)
        .expect("read raw findings");
    assert_eq!(
        raw_findings.len(),
        2,
        "ads-flow must NOT drop ignored_values during scanning"
    );

    // 4. Scan with ignore_allowlist = true scans fixtures/ as well.
    let unfiltered_outcome = start_scan(
        &ws_a,
        ScanSource::fs_paths(vec![corpus.clone()]),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ignore_allowlist: true,
            ..StartScanOptions::default()
        },
    )
    .expect("start ignore_allowlist scan")
    .wait()
    .expect("wait ignore_allowlist scan");
    let unfiltered_ulid = unfiltered_outcome.scan_ulid.expect("unfiltered ulid");
    let unfiltered_objs = ws_a
        .scan_view()
        .open_scan(&unfiltered_ulid)
        .expect("open unfiltered")
        .query_objects(&ads_app::ObjectPageRequest {
            limit: 50,
            ..ads_app::ObjectPageRequest::default()
        });
    assert_eq!(
        unfiltered_objs.rows.len(),
        2,
        "ignore_allowlist = true must scan fixtures/"
    );

    // 5. Post-scan suppression in OpenedScan & ScanView:
    //    - object_findings suppresses ru.phone, keeps test.inn
    //    - object_findings_with_allowlist(_, true) returns both
    let suppressed_findings = opened_a
        .object_findings(prod_obj_id)
        .expect("opened_a.object_findings");
    assert_eq!(suppressed_findings.len(), 1);
    assert_eq!(suppressed_findings[0].detector_key, "test.inn");

    let view_suppressed = ws_a
        .scan_view()
        .object_findings(&scan_a_ulid, prod_obj_id)
        .expect("scan_view.object_findings");
    assert_eq!(view_suppressed.len(), 1);
    assert_eq!(view_suppressed[0].detector_key, "test.inn");

    let bypassed_findings = opened_a
        .object_findings_with_allowlist(prod_obj_id, true)
        .expect("object_findings_with_allowlist(true)");
    assert_eq!(bypassed_findings.len(), 2);

    //    - query_distinct_values suppresses ru.phone & recounts total_matched
    let distinct_suppressed = opened_a
        .query_distinct_values(&DistinctPageRequest {
            limit: 10,
            ..DistinctPageRequest::default()
        })
        .expect("distinct suppressed");
    assert_eq!(distinct_suppressed.total_matched, 1);
    assert_eq!(distinct_suppressed.items.len(), 1);
    assert_eq!(distinct_suppressed.items[0].detector_key, "test.inn");

    let distinct_bypassed = opened_a
        .query_distinct_values(&DistinctPageRequest {
            limit: 10,
            ignore_allowlist: true,
            ..DistinctPageRequest::default()
        })
        .expect("distinct bypassed");
    assert_eq!(distinct_bypassed.total_matched, 2);
    assert_eq!(distinct_bypassed.items.len(), 2);

    // 6. Post-scan suppression in MaskService (dry_run + mask_scan):
    let mask_svc = MaskService::new(&ws_a);
    let dry_suppressed = mask_svc
        .dry_run_scan(&scan_a_ulid, &MaskRequestOptions::new(MaskMode::DryRun))
        .expect("dry_run_scan suppressed");
    assert_eq!(dry_suppressed.total_planned_replacements, 1);

    let mut dry_bypass_opts = MaskRequestOptions::new(MaskMode::DryRun);
    dry_bypass_opts.ignore_allowlist = true;
    let dry_bypassed = mask_svc
        .dry_run_scan(&scan_a_ulid, &dry_bypass_opts)
        .expect("dry_run_scan bypassed");
    assert_eq!(dry_bypassed.total_planned_replacements, 2);

    let out_suppressed = tmp.path().join("masked_suppressed");
    let mask_suppressed_report = mask_svc
        .mask_scan(
            &scan_a_ulid,
            &MaskRequestOptions::new(MaskMode::Out {
                path: out_suppressed.clone(),
                force: true,
            }),
        )
        .expect("mask_scan suppressed");
    assert_eq!(mask_suppressed_report.total_replaced, 1);
    assert!(matches!(
        mask_suppressed_report.objects[0].disposition,
        MaskObjectDisposition::Processed(MaskOutcome::Masked {
            replaced_count: 1,
            ..
        })
    ));
    let masked_path = mask_suppressed_report.objects[0]
        .output_path
        .as_ref()
        .expect("output_path");
    let masked_text = fs::read_to_string(masked_path).expect("read masked_suppressed");
    assert!(
        masked_text.contains("+79991234567"),
        "suppressed phone must remain unmasked when ignore_allowlist = false: {masked_text}"
    );
    assert!(
        !masked_text.contains("770708389312"),
        "non-suppressed inn must be masked: {masked_text}"
    );

    let out_bypassed = tmp.path().join("masked_bypassed");
    let mut mask_bypass_opts = MaskRequestOptions::new(MaskMode::Out {
        path: out_bypassed.clone(),
        force: true,
    });
    mask_bypass_opts.ignore_allowlist = true;
    let mask_bypassed_report = mask_svc
        .mask_scan(&scan_a_ulid, &mask_bypass_opts)
        .expect("mask_scan bypassed");
    assert_eq!(mask_bypassed_report.total_replaced, 2);

    // 7. Post-scan suppression in ExportService across ALL formats (jsonl, csv, sarif, html, xlsx)
    //    and both Occurrence & Value groupings:
    let export_svc = ExportService::new(&ws_a);
    for group_by in [ExportGroupBy::Occurrence, ExportGroupBy::Value] {
        let mut jsonl_suppressed = Vec::new();
        export_svc
            .export_scan_to_writer(
                &scan_a_ulid,
                &mut jsonl_suppressed,
                &ExportScanOptions {
                    format: ExportFormat::Jsonl,
                    group_by,
                    ..ExportScanOptions::default()
                },
            )
            .expect("export jsonl suppressed");
        let jsonl_str = String::from_utf8(jsonl_suppressed).expect("utf8 jsonl");
        assert_eq!(
            jsonl_str.lines().count(),
            1,
            "jsonl {group_by:?} suppressed"
        );
        assert!(!jsonl_str.contains("ru.phone"));
        assert!(jsonl_str.contains("test.inn"));

        let mut jsonl_bypassed = Vec::new();
        export_svc
            .export_scan_to_writer(
                &scan_a_ulid,
                &mut jsonl_bypassed,
                &ExportScanOptions {
                    format: ExportFormat::Jsonl,
                    group_by,
                    ignore_allowlist: true,
                    ..ExportScanOptions::default()
                },
            )
            .expect("export jsonl bypassed");
        let jsonl_all_str = String::from_utf8(jsonl_bypassed).expect("utf8 jsonl bypassed");
        assert_eq!(
            jsonl_all_str.lines().count(),
            2,
            "jsonl {group_by:?} bypassed"
        );
        assert!(jsonl_all_str.contains("ru.phone"));

        let mut csv_suppressed = Vec::new();
        export_svc
            .export_scan_to_writer(
                &scan_a_ulid,
                &mut csv_suppressed,
                &ExportScanOptions {
                    format: ExportFormat::Csv,
                    group_by,
                    ..ExportScanOptions::default()
                },
            )
            .expect("export csv suppressed");
        let csv_str = String::from_utf8(csv_suppressed).expect("utf8 csv");
        assert_eq!(
            csv_str.lines().count(),
            2,
            "csv {group_by:?} header + 1 row"
        );
        assert!(!csv_str.contains("ru.phone"));
    }

    let mut sarif_suppressed = Vec::new();
    export_svc
        .export_scan_to_writer(
            &scan_a_ulid,
            &mut sarif_suppressed,
            &ExportScanOptions {
                format: ExportFormat::Sarif,
                ..ExportScanOptions::default()
            },
        )
        .expect("export sarif suppressed");
    let sarif_json: serde_json::Value =
        serde_json::from_slice(&sarif_suppressed).expect("parse sarif");
    let sarif_results = sarif_json["runs"][0]["results"]
        .as_array()
        .expect("sarif results array");
    assert_eq!(sarif_results.len(), 1);
    assert_eq!(sarif_results[0]["ruleId"].as_str(), Some("test.inn"));

    let mut sarif_bypassed = Vec::new();
    export_svc
        .export_scan_to_writer(
            &scan_a_ulid,
            &mut sarif_bypassed,
            &ExportScanOptions {
                format: ExportFormat::Sarif,
                ignore_allowlist: true,
                ..ExportScanOptions::default()
            },
        )
        .expect("export sarif bypassed");
    let sarif_all_json: serde_json::Value =
        serde_json::from_slice(&sarif_bypassed).expect("parse sarif bypassed");
    let sarif_all_results = sarif_all_json["runs"][0]["results"]
        .as_array()
        .expect("sarif bypassed results array");
    assert_eq!(sarif_all_results.len(), 2);

    let mut html_suppressed = Vec::new();
    export_svc
        .export_scan_to_writer(
            &scan_a_ulid,
            &mut html_suppressed,
            &ExportScanOptions {
                format: ExportFormat::Html,
                ..ExportScanOptions::default()
            },
        )
        .expect("export html suppressed");
    let html_str = String::from_utf8(html_suppressed).expect("utf8 html");
    assert!(!html_str.contains("ru.phone"));
    assert!(html_str.contains("test.inn"));

    let mut html_bypassed = Vec::new();
    export_svc
        .export_scan_to_writer(
            &scan_a_ulid,
            &mut html_bypassed,
            &ExportScanOptions {
                format: ExportFormat::Html,
                ignore_allowlist: true,
                ..ExportScanOptions::default()
            },
        )
        .expect("export html bypassed");
    let html_all_str = String::from_utf8(html_bypassed).expect("utf8 html bypassed");
    assert!(html_all_str.contains("ru.phone"));
    assert!(html_all_str.contains("test.inn"));

    let xlsx_suppressed_path = tmp.path().join("suppressed.xlsx");
    export_svc
        .export_scan_to_path(
            &scan_a_ulid,
            &xlsx_suppressed_path,
            &ExportScanOptions {
                format: ExportFormat::Xlsx,
                ..ExportScanOptions::default()
            },
        )
        .expect("export xlsx suppressed");
    let xlsx_bypassed_path = tmp.path().join("bypassed.xlsx");
    export_svc
        .export_scan_to_path(
            &scan_a_ulid,
            &xlsx_bypassed_path,
            &ExportScanOptions {
                format: ExportFormat::Xlsx,
                ignore_allowlist: true,
                ..ExportScanOptions::default()
            },
        )
        .expect("export xlsx bypassed");
    let xlsx_suppressed_xml = read_xlsx_xml_corpus(&xlsx_suppressed_path);
    let xlsx_bypassed_xml = read_xlsx_xml_corpus(&xlsx_bypassed_path);
    assert!(
        !xlsx_suppressed_xml.contains("ru.phone"),
        "suppressed xlsx must omit ru.phone"
    );
    assert!(
        xlsx_suppressed_xml.contains("test.inn"),
        "suppressed xlsx must retain test.inn"
    );
    assert!(
        xlsx_bypassed_xml.contains("ru.phone") && xlsx_bypassed_xml.contains("test.inn"),
        "bypassed xlsx must contain both ru.phone and test.inn"
    );

    // 7b. ScanView::diff_scans vs diff_scans_with_allowlist:
    let diff_suppressed = ws_a
        .scan_view()
        .diff_scans(&baseline_ulid, &scan_a_ulid, DiffOptions::default())
        .expect("diff_scans suppressed");
    match diff_suppressed.value_diff {
        ValueDiffStatus::Available(vd) => {
            assert!(
                !vd.persisting_leaks
                    .iter()
                    .any(|e| e.value_hmac == hm_phone && e.detector_key == "ru.phone"),
                "diff_scans must suppress allowlisted hm_phone"
            );
            assert!(
                vd.persisting_leaks
                    .iter()
                    .any(|e| e.detector_key == "test.inn"),
                "diff_scans must retain non-allowlisted test.inn"
            );
        }
        other @ ValueDiffStatus::UnavailableKeyMismatch { .. } => {
            panic!("expected Available value_diff, got {other:?}")
        }
    }
    let diff_bypassed = ws_a
        .scan_view()
        .diff_scans_with_allowlist(&baseline_ulid, &scan_a_ulid, DiffOptions::default(), true)
        .expect("diff_scans_with_allowlist(true)");
    match diff_bypassed.value_diff {
        ValueDiffStatus::Available(vd) => {
            assert!(
                vd.persisting_leaks
                    .iter()
                    .any(|e| e.value_hmac == hm_phone && e.detector_key == "ru.phone"),
                "diff_scans_with_allowlist(true) must include hm_phone"
            );
        }
        other @ ValueDiffStatus::UnavailableKeyMismatch { .. } => {
            panic!("expected Available value_diff, got {other:?}")
        }
    }

    // 7c. MaskService selective finding_indices / excluded_finding_indices stability:
    //     indices always refer to all_findings in ScanStore even when an entry is allowlisted.
    let inn_idx = raw_findings
        .iter()
        .position(|f| f.detector_key == "test.inn")
        .expect("inn_idx");
    let phone_idx = raw_findings
        .iter()
        .position(|f| f.detector_key == "ru.phone")
        .expect("phone_idx");
    let mut selective_inn_opts = MaskRequestOptions::new(MaskMode::DryRun);
    selective_inn_opts.finding_indices = vec![inn_idx];
    selective_inn_opts
        .expected_value_hmacs
        .insert(inn_idx, raw_findings[inn_idx].value_hmac);
    let selective_inn_dry = mask_svc
        .dry_run_object(&scan_a_ulid, prod_obj_id, &selective_inn_opts)
        .expect("selective inn dry_run");
    assert_eq!(selective_inn_dry.planned_replacements, 1);

    let mut selective_phone_opts = MaskRequestOptions::new(MaskMode::DryRun);
    selective_phone_opts.finding_indices = vec![phone_idx];
    selective_phone_opts
        .expected_value_hmacs
        .insert(phone_idx, raw_findings[phone_idx].value_hmac);
    let selective_phone_suppressed = mask_svc
        .dry_run_object(&scan_a_ulid, prod_obj_id, &selective_phone_opts)
        .expect("selective phone suppressed dry_run");
    assert_eq!(selective_phone_suppressed.planned_replacements, 0);
    selective_phone_opts.ignore_allowlist = true;
    let selective_phone_bypassed = mask_svc
        .dry_run_object(&scan_a_ulid, prod_obj_id, &selective_phone_opts)
        .expect("selective phone bypassed dry_run");
    assert_eq!(selective_phone_bypassed.planned_replacements, 1);

    // Verify excluded_finding_indices stability when a suppressed finding (ru.phone) sits
    // before a non-suppressed finding (test.inn) in all_findings:
    assert!(
        phone_idx < inn_idx,
        "expected suppressed ru.phone (idx {phone_idx}) before test.inn (idx {inn_idx})"
    );
    let mut excl_inn_opts = MaskRequestOptions::new(MaskMode::DryRun);
    excl_inn_opts.excluded_finding_indices = vec![inn_idx];
    excl_inn_opts
        .expected_value_hmacs
        .insert(inn_idx, raw_findings[inn_idx].value_hmac);
    let excl_inn_suppressed = mask_svc
        .dry_run_object(&scan_a_ulid, prod_obj_id, &excl_inn_opts)
        .expect("excluded inn suppressed dry_run");
    assert_eq!(
        excl_inn_suppressed.planned_replacements, 0,
        "excluding inn_idx while phone_idx is allowlisted must leave 0 replacements"
    );
    let out_excl_inn = tmp.path().join("masked_excl_inn");
    let mut excl_inn_mask_opts = MaskRequestOptions::new(MaskMode::Out {
        path: out_excl_inn,
        force: true,
    });
    excl_inn_mask_opts.excluded_finding_indices = vec![inn_idx];
    excl_inn_mask_opts
        .expected_value_hmacs
        .insert(inn_idx, raw_findings[inn_idx].value_hmac);
    let excl_inn_mask_res = mask_svc
        .mask_object_in_scan(&scan_a_ulid, prod_obj_id, &excl_inn_mask_opts)
        .expect("mask_object_in_scan excluded inn");
    assert_eq!(
        excl_inn_mask_res.disposition,
        MaskObjectDisposition::NoMatches
    );

    excl_inn_opts.ignore_allowlist = true;
    let excl_inn_bypassed = mask_svc
        .dry_run_object(&scan_a_ulid, prod_obj_id, &excl_inn_opts)
        .expect("excluded inn bypassed dry_run");
    assert_eq!(
        excl_inn_bypassed.planned_replacements, 1,
        "excluding inn_idx with ignore_allowlist=true must leave only ru.phone"
    );

    let mut excl_phone_opts = MaskRequestOptions::new(MaskMode::DryRun);
    excl_phone_opts.excluded_finding_indices = vec![phone_idx];
    excl_phone_opts
        .expected_value_hmacs
        .insert(phone_idx, raw_findings[phone_idx].value_hmac);
    let excl_phone_suppressed = mask_svc
        .dry_run_object(&scan_a_ulid, prod_obj_id, &excl_phone_opts)
        .expect("excluded phone suppressed dry_run");
    assert_eq!(
        excl_phone_suppressed.planned_replacements, 1,
        "excluding phone_idx must still keep test.inn"
    );

    // 7d. detector_key isolation on the SAME hm_phone:
    //     Some("other.det") must NOT suppress ru.phone, whereas wildcard None MUST suppress it.
    ws_a.store()
        .save_allowlist(&AllowlistConfig {
            ignored_values: vec![AllowlistValueEntry {
                value_hmac_hex: encode_hex_32(hm_phone.as_bytes()),
                key_id_hex: encode_hex_32(&key_id_a),
                detector_key: Some(String::from("other.det")),
                note: None,
                created_at_ns: 2,
            }],
            ..AllowlistConfig::default()
        })
        .expect("save mismatched detector_key allowlist");
    assert_eq!(
        opened_a
            .object_findings(prod_obj_id)
            .expect("findings with other.det")
            .len(),
        2,
        "entry with detector_key=other.det must NOT suppress ru.phone"
    );
    ws_a.store()
        .save_allowlist(&AllowlistConfig {
            ignored_values: vec![AllowlistValueEntry {
                value_hmac_hex: encode_hex_32(hm_phone.as_bytes()),
                key_id_hex: encode_hex_32(&key_id_a),
                detector_key: None,
                note: None,
                created_at_ns: 3,
            }],
            ..AllowlistConfig::default()
        })
        .expect("save wildcard detector_key allowlist");
    assert_eq!(
        opened_a
            .object_findings(prod_obj_id)
            .expect("findings with wildcard detector_key")
            .len(),
        1,
        "wildcard detector_key=None must suppress ru.phone"
    );
    // Restore original allowlist for steps 8-9.
    ws_a.store()
        .save_allowlist(&allowlist)
        .expect("restore allowlist");

    // 8. key_id isolation: ws_b has a different master key (key_id_B != key_id_A).
    //    Saving ws_a's allowlist entry (scoped to key_id_A) into ws_b MUST NOT suppress ws_b's scan!
    ws_b.store()
        .save_allowlist(&AllowlistConfig {
            ignored_values: allowlist.ignored_values.clone(),
            ..AllowlistConfig::default()
        })
        .expect("save key_id_A allowlist into ws_b");
    let scan_b = start_scan(
        &ws_b,
        ScanSource::fs_paths(vec![corpus.join("prod.txt")]),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start scan_b")
    .wait()
    .expect("wait scan_b");
    let other_ws_ulid = scan_b.scan_ulid.expect("scan_b ulid");
    let opened_b = ws_b
        .scan_view()
        .open_scan(&other_ws_ulid)
        .expect("open scan_b");
    assert_ne!(opened_b.meta().key_id, key_id_a);
    let distinct_b = opened_b
        .query_distinct_values(&DistinctPageRequest {
            limit: 10,
            ..DistinctPageRequest::default()
        })
        .expect("distinct_b");
    assert_eq!(
        distinct_b.total_matched, 2,
        "allowlist entry scoped to key_id_A must NOT suppress scan with key_id_B"
    );

    // 9. Removing the entry from allowlist.toml immediately restores the finding
    //    on already-opened OpenedScan, ExportService, and MaskService without re-scanning!
    assert!(
        ws_a.store()
            .remove_allowlist_value(
                &encode_hex_32(hm_phone.as_bytes()),
                &encode_hex_32(&key_id_a),
                Some("ru.phone"),
            )
            .expect("remove allowlist value")
    );
    assert_eq!(
        opened_a
            .object_findings(prod_obj_id)
            .expect("findings after remove")
            .len(),
        2
    );
    assert_eq!(
        opened_a
            .query_distinct_values(&DistinctPageRequest {
                limit: 10,
                ..DistinctPageRequest::default()
            })
            .expect("distinct after remove")
            .total_matched,
        2
    );
    let dry_after_remove = mask_svc
        .dry_run_scan(&scan_a_ulid, &MaskRequestOptions::new(MaskMode::DryRun))
        .expect("dry_run after remove");
    assert_eq!(dry_after_remove.total_planned_replacements, 2);
}

struct RecordingConnectorBackend {
    caps: ConnectorCapabilities,
    recorded_excludes: Arc<Mutex<Vec<Vec<String>>>>,
}

impl ConnectorRuntimeBackend for RecordingConnectorBackend {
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
        self.recorded_excludes
            .lock()
            .expect("lock")
            .push(ctx.exclude_globs.clone());
        Ok(())
    }

    fn open_object(
        &self,
        _opaque_key: &str,
        _opts: &ConnectorOpenOptions,
    ) -> Result<Box<dyn ConnectorRuntimeHandle>, ConnectorOpError> {
        Err(ConnectorOpError::NotFound(String::from("no objects")))
    }

    fn fetch_locator_slice(
        &self,
        _opaque_key: &str,
        _locator_json: &[u8],
    ) -> Result<Option<Vec<u8>>, ConnectorOpError> {
        Ok(None)
    }

    fn resolve_uri_to_key(&self, uri: &str) -> Result<String, ConnectorOpError> {
        Ok(uri.to_owned())
    }

    fn write_object(
        &self,
        _req: &ConnectorWriteRequest,
        _reader: &mut (dyn std::io::Read + Send),
        _cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<ConnectorWriteResult, ConnectorOpError> {
        Err(ConnectorOpError::Unsupported(String::from("read-only")))
    }
}

struct RecordingConnectorFactory {
    recorded_excludes: Arc<Mutex<Vec<Vec<String>>>>,
}

impl ads_app::ConnectorFactory for RecordingConnectorFactory {
    fn open(
        &self,
        plugin_id: &str,
        _connection_id: &str,
        _config_json: &[u8],
    ) -> Result<Arc<PluginConnectorAdapter>, ads_app::AppError> {
        Ok(Arc::new(PluginConnectorAdapter::new(
            plugin_id,
            Arc::new(RecordingConnectorBackend {
                caps: ConnectorCapabilities::default(),
                recorded_excludes: Arc::clone(&self.recorded_excludes),
            }),
        )))
    }
}

#[test]
fn connector_source_receives_allowlist_ignored_paths_unless_ignored() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws_conn");
    let sk = signing_key(72);
    let store = WorkspaceStore::portable(&ws_dir);
    store.init_dirs().expect("init dirs");
    store
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: vec![hex::encode(sk.verifying_key().as_bytes())],
        })
        .expect("save trust");
    store
        .add_allowlist_path("**/fixtures/**")
        .expect("add allowlist path");
    store
        .save_connection(&ConnectionConfig {
            schema_version: 1,
            id: String::from("mock-conn"),
            plugin_id: String::from("org.test.mock"),
            name: None,
            description: None,
            config: BTreeMap::new(),
            secrets: BTreeMap::new(),
        })
        .expect("save connection");

    let recorded = Arc::new(Mutex::new(Vec::new()));
    let mut opts = WorkspaceOpenOptions::portable(&ws_dir);
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    opts.connector_factories.insert(
        String::from("org.test.mock"),
        Arc::new(RecordingConnectorFactory {
            recorded_excludes: Arc::clone(&recorded),
        }),
    );
    let ws = Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open ws");

    // ignore_allowlist = false => ConnectorDiscoverContext.exclude_globs gets "**/fixtures/**"
    // AND scan_spec.json persists exclude_globs for resume_scan.
    let conn_outcome = start_scan(
        &ws,
        ScanSource::Connector {
            connection_id: String::from("mock-conn"),
            scope_override: None,
        },
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start conn scan 1")
    .wait()
    .expect("wait conn scan 1");
    let conn_ulid = conn_outcome.scan_ulid.expect("conn scan ulid");
    let persisted_spec = ws
        .store()
        .load_scan_spec(&conn_ulid)
        .expect("load connector scan_spec");
    match persisted_spec.source {
        ScanSpecSource::Connector { exclude_globs, .. } => {
            assert_eq!(exclude_globs, vec![String::from("**/fixtures/**")]);
        }
        other => panic!("expected Connector scan_spec source, got {other:?}"),
    }

    // Mark the scan Paused in meta.json to verify resume_scan restores exclude_globs from scan_spec.json
    // even if allowlist.toml is later cleared!
    ws.store()
        .remove_allowlist_path("**/fixtures/**")
        .expect("remove allowlist path before resume");
    let conn_scan_dir = ws.scan_dir(&conn_ulid).expect("conn scan dir");
    let mut conn_meta = ads_store::ScanMeta::read(&conn_scan_dir).expect("read conn meta");
    conn_meta.status = ScanLifecycleState::Paused { epoch: 0 };
    ads_store::ScanMeta::write_atomic(&conn_scan_dir, &conn_meta).expect("write paused meta");
    resume_scan(
        &ws,
        &conn_ulid,
        ResumeScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..ResumeScanOptions::default()
        },
    )
    .expect("resume conn scan")
    .wait()
    .expect("wait resumed conn scan");

    // Re-add allowlist path and verify ignore_allowlist = true => empty exclude_globs
    ws.store()
        .add_allowlist_path("**/fixtures/**")
        .expect("re-add allowlist path");
    start_scan(
        &ws,
        ScanSource::Connector {
            connection_id: String::from("mock-conn"),
            scope_override: None,
        },
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ignore_allowlist: true,
            ..StartScanOptions::default()
        },
    )
    .expect("start conn scan 2")
    .wait()
    .expect("wait conn scan 2");

    let calls = recorded.lock().expect("lock").clone();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[0], vec![String::from("**/fixtures/**")]);
    assert_eq!(
        calls[1],
        vec![String::from("**/fixtures/**")],
        "resume_scan must restore Connector exclude_globs from scan_spec.json"
    );
    assert_eq!(calls[2], Vec::<String>::new());
}

type RecordedExportObjects = Arc<Mutex<Vec<(String, RuntimeExportObjectStatus, u64, u64)>>>;

struct RecordingExporterBackend {
    objects: RecordedExportObjects,
    findings: Arc<Mutex<Vec<String>>>,
    distinct: Arc<Mutex<Vec<String>>>,
}

struct RecordingExporterSession {
    objects: RecordedExportObjects,
    findings: Arc<Mutex<Vec<String>>>,
    distinct: Arc<Mutex<Vec<String>>>,
}

impl ExporterRuntimeSession for RecordingExporterSession {
    fn write_object(&mut self, obj: &RuntimeExportObject) -> Result<(), ads_plugin::PluginError> {
        self.objects.lock().unwrap().push((
            obj.source_uri.clone(),
            obj.status,
            obj.finding_count,
            obj.distinct_value_count,
        ));
        Ok(())
    }

    fn write_finding(
        &mut self,
        finding: &RuntimeExportFinding,
    ) -> Result<(), ads_plugin::PluginError> {
        self.findings
            .lock()
            .unwrap()
            .push(finding.detector_key.clone());
        Ok(())
    }

    fn write_distinct(
        &mut self,
        distinct: &RuntimeExportDistinct,
    ) -> Result<(), ads_plugin::PluginError> {
        self.distinct
            .lock()
            .unwrap()
            .push(distinct.detector_key.clone());
        Ok(())
    }

    fn finish(self: Box<Self>) -> Result<(), ads_plugin::PluginError> {
        Ok(())
    }

    fn abort(self: Box<Self>) {}
}

impl ExporterRuntimeBackend for RecordingExporterBackend {
    fn begin_export<'a>(
        &self,
        _meta_json: &[u8],
        _sink: Box<dyn RuntimeExportSink + 'a>,
        _cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Box<dyn ExporterRuntimeSession + 'a>, ads_plugin::PluginError> {
        Ok(Box::new(RecordingExporterSession {
            objects: Arc::clone(&self.objects),
            findings: Arc::clone(&self.findings),
            distinct: Arc::clone(&self.distinct),
        }))
    }
}

#[test]
fn plugin_exporter_adapter_respects_allowlist_suppression() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws_plugin_exp");
    let sk = signing_key(74);
    let store = WorkspaceStore::portable(&ws_dir);
    store.init_dirs().expect("init dirs");
    store
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: vec![hex::encode(sk.verifying_key().as_bytes())],
        })
        .expect("save trust");
    let phone_det = cbor_detector("ru.phone", "1.0.0", r"\+7\d{10}", "high", "DigitsOnly");
    let inn_det = cbor_detector("test.inn", "1.0.0", r"\d{12}", "high", "DigitsOnly");
    let pack_bytes =
        build_signed_pack_bytes(&sk, "pack.pluginexp.test", "1.0.0", &[phone_det, inn_det]);
    fs::write(
        store.paths().packs_dir().join("pluginexp_test.adspack"),
        pack_bytes,
    )
    .expect("write pack");

    let objects_log = Arc::new(Mutex::new(Vec::new()));
    let findings_log = Arc::new(Mutex::new(Vec::new()));
    let distinct_log = Arc::new(Mutex::new(Vec::new()));
    let mut registry = ExporterRegistry::with_builtin_exporters();
    registry.register(Arc::new(PluginExporterAdapter::new(
        "mockfmt",
        true,
        Arc::new(RecordingExporterBackend {
            objects: Arc::clone(&objects_log),
            findings: Arc::clone(&findings_log),
            distinct: Arc::clone(&distinct_log),
        }),
    )));

    let mut opts = WorkspaceOpenOptions::portable(&ws_dir);
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    opts.exporter_registry = Some(Arc::new(registry));
    let ws = Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open ws");

    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir data");
    fs::write(
        data_dir.join("doc.txt"),
        "phone=+79991234567 inn=770708389312\n",
    )
    .expect("write doc");
    fs::write(data_dir.join("phone_only.txt"), "phone=+79991234567\n").expect("write phone_only");

    let outcome = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir]),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start scan")
    .wait()
    .expect("wait scan");
    let ulid = outcome.scan_ulid.expect("ulid");
    let opened = ws.scan_view().open_scan(&ulid).expect("open scan");
    let key_id = opened.meta().key_id;
    let phone_hmac = opened
        .query_distinct_values(&DistinctPageRequest {
            limit: 10,
            ..DistinctPageRequest::default()
        })
        .expect("distinct")
        .items
        .into_iter()
        .find(|f| f.detector_key == "ru.phone")
        .expect("phone finding")
        .value_hmac;

    ws.store()
        .save_allowlist(&AllowlistConfig {
            ignored_values: vec![AllowlistValueEntry {
                value_hmac_hex: encode_hex_32(phone_hmac.as_bytes()),
                key_id_hex: encode_hex_32(&key_id),
                detector_key: Some(String::from("ru.phone")),
                note: None,
                created_at_ns: 1,
            }],
            ..AllowlistConfig::default()
        })
        .expect("save allowlist");

    let export_svc = ExportService::new(&ws);
    export_svc
        .export_scan_to_writer(
            &ulid,
            Vec::new(),
            &ExportScanOptions {
                format_selector: Some(ExportFormatSelector::parse_or_plugin("mockfmt")),
                ..ExportScanOptions::default()
            },
        )
        .expect("export via plugin suppressed");
    assert_eq!(
        *findings_log.lock().unwrap(),
        vec![String::from("test.inn")]
    );
    assert_eq!(
        *distinct_log.lock().unwrap(),
        vec![String::from("test.inn")]
    );
    {
        let objs = objects_log.lock().unwrap();
        let doc_obj = objs
            .iter()
            .find(|(uri, ..)| uri.ends_with("doc.txt"))
            .expect("doc.txt object");
        assert_eq!(
            (doc_obj.1, doc_obj.2, doc_obj.3),
            (RuntimeExportObjectStatus::Affected, 1, 1),
            "partially suppressed doc.txt must report reduced counts"
        );
        let phone_only_obj = objs
            .iter()
            .find(|(uri, ..)| uri.ends_with("phone_only.txt"))
            .expect("phone_only.txt object");
        assert_eq!(
            (phone_only_obj.1, phone_only_obj.2, phone_only_obj.3),
            (RuntimeExportObjectStatus::Clean, 0, 0),
            "fully suppressed phone_only.txt must report Clean, 0, 0"
        );
    }

    objects_log.lock().unwrap().clear();
    findings_log.lock().unwrap().clear();
    distinct_log.lock().unwrap().clear();
    export_svc
        .export_scan_to_writer(
            &ulid,
            Vec::new(),
            &ExportScanOptions {
                format_selector: Some(ExportFormatSelector::parse_or_plugin("mockfmt")),
                ignore_allowlist: true,
                ..ExportScanOptions::default()
            },
        )
        .expect("export via plugin bypassed");
    assert_eq!(findings_log.lock().unwrap().len(), 3);
    assert_eq!(distinct_log.lock().unwrap().len(), 2);
    {
        let objs = objects_log.lock().unwrap();
        let doc_obj = objs
            .iter()
            .find(|(uri, ..)| uri.ends_with("doc.txt"))
            .expect("doc.txt object bypassed");
        assert_eq!(
            (doc_obj.1, doc_obj.2, doc_obj.3),
            (RuntimeExportObjectStatus::Affected, 2, 2)
        );
        let phone_only_obj = objs
            .iter()
            .find(|(uri, ..)| uri.ends_with("phone_only.txt"))
            .expect("phone_only.txt object bypassed");
        assert_eq!(
            (phone_only_obj.1, phone_only_obj.2, phone_only_obj.3),
            (RuntimeExportObjectStatus::Affected, 1, 1)
        );
    }
}

#[test]
fn allowlist_escaped_glob_metacharacters_and_backslash_separators_fs_scan() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = setup_workspace(&tmp.path().join("ws_escaped_globs"), 76);

    let corpus = tmp.path().join("corpus");
    let dir = corpus.join("dir");
    let dir_sub = dir.join("sub");
    let sub = corpus.join("sub");
    fs::create_dir_all(&dir_sub).expect("mkdir dir/sub");
    fs::create_dir_all(&sub).expect("mkdir sub");

    // File with literal '[' in its name -> MUST be excluded by `foo\[bar.txt`
    fs::write(corpus.join("foo[bar.txt"), "phone=+79991234567\n").expect("write foo[bar.txt");
    // File `dir/a.txt` -> MUST NOT be excluded by `dir\{a,b\}.txt` (literal braces, not alternation!)
    fs::write(dir.join("a.txt"), "phone=+79991234567\n").expect("write dir/a.txt");
    // File with literal braces `dir{a,b}.txt` -> MUST be excluded by `dir\{a,b\}.txt`
    fs::write(corpus.join("dir{a,b}.txt"), "phone=+79991234567\n").expect("write dir{a,b}.txt");
    // File `sub/skip.txt` -> MUST be excluded by Windows-style separator `sub\skip.txt`
    fs::write(sub.join("skip.txt"), "phone=+79991234567\n").expect("write sub/skip.txt");
    // Files for character classes `foo[-az].txt` and `foo[]a].txt`:
    // `foo-.txt`, `fooa.txt`, `foo].txt` MUST be excluded; `foob.txt` MUST be scanned.
    fs::write(corpus.join("foo-.txt"), "phone=+79991234567\n").expect("write foo-.txt");
    fs::write(corpus.join("fooa.txt"), "phone=+79991234567\n").expect("write fooa.txt");
    fs::write(corpus.join("foo].txt"), "phone=+79991234567\n").expect("write foo].txt");
    fs::write(corpus.join("foob.txt"), "phone=+79991234567\n").expect("write foob.txt");
    // `dir\sub\*.tmp` normalizes to `dir/sub\*.tmp` (escaped literal `*`, NOT a wildcard):
    // `dir/sub/keep.tmp` MUST be scanned; `dir/sub*.tmp` (on Unix) MUST be excluded.
    fs::write(dir_sub.join("keep.tmp"), "phone=+79991234567\n").expect("write dir/sub/keep.tmp");
    #[cfg(unix)]
    fs::write(dir.join("sub*.tmp"), "phone=+79991234567\n").expect("write dir/sub*.tmp");

    ws.store()
        .add_allowlist_path(r"foo\[bar.txt")
        .expect("add foo\\[bar.txt");
    ws.store()
        .add_allowlist_path(r"dir\{a,b\}.txt")
        .expect("add dir\\{a,b\\}.txt");
    ws.store()
        .add_allowlist_path(r"sub\skip.txt")
        .expect("add sub\\skip.txt");
    ws.store()
        .add_allowlist_path("foo[-az].txt")
        .expect("add foo[-az].txt");
    ws.store()
        .add_allowlist_path("foo[]a].txt")
        .expect("add foo[]a].txt");
    ws.store()
        .add_allowlist_path(r"dir\sub\*.tmp")
        .expect("add dir\\sub\\*.tmp");

    let outcome = start_scan(
        &ws,
        ScanSource::fs_paths(vec![corpus]),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start_scan with escaped allowlist globs must not fail")
    .wait()
    .expect("wait scan");
    assert_eq!(outcome.final_state, ScanLifecycleState::Completed);

    let ulid = outcome.scan_ulid.expect("ulid");
    let opened = ws.scan_view().open_scan(&ulid).expect("open scan");
    let objects = opened.query_objects(&ads_app::ObjectPageRequest {
        limit: 50,
        ..ads_app::ObjectPageRequest::default()
    });
    let mut scanned: Vec<&str> = objects.rows.iter().map(|r| r.uri.as_str()).collect();
    scanned.sort_unstable();
    assert_eq!(
        scanned.len(),
        3,
        "only dir/a.txt, dir/sub/keep.tmp, and foob.txt should be scanned; got: {scanned:?}"
    );
    assert!(
        scanned.iter().any(|u| u.ends_with("dir/a.txt")),
        "expected dir/a.txt in {scanned:?}"
    );
    assert!(
        scanned.iter().any(|u| u.ends_with("dir/sub/keep.tmp")),
        "expected dir/sub/keep.tmp in {scanned:?}"
    );
    assert!(
        scanned.iter().any(|u| u.ends_with("foob.txt")),
        "expected foob.txt in {scanned:?}"
    );
    for row in &objects.rows {
        assert_eq!(row.finding_count, 1, "PII in {} must be detected", row.uri);
    }
}

#[test]
fn html_and_xlsx_suppression_hides_fully_suppressed_object_and_adjusts_kpis() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = setup_workspace(&tmp.path().join("ws_html_xlsx_kpi"), 75);

    let corpus = tmp.path().join("corpus");
    fs::create_dir_all(&corpus).expect("mkdir corpus");
    fs::write(
        corpus.join("mixed.txt"),
        "phone=+79991234567 inn=770708389312\n",
    )
    .expect("write mixed.txt");
    fs::write(corpus.join("phone_only.txt"), "phone=+79991234567\n").expect("write phone_only.txt");

    let outcome = start_scan(
        &ws,
        ScanSource::fs_paths(vec![corpus]),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start scan")
    .wait()
    .expect("wait scan");
    let ulid = outcome.scan_ulid.expect("ulid");
    let opened = ws.scan_view().open_scan(&ulid).expect("open scan");
    let key_id = opened.meta().key_id;
    let hm_phone = opened
        .query_distinct_values(&DistinctPageRequest {
            limit: 10,
            ..DistinctPageRequest::default()
        })
        .expect("distinct")
        .items
        .into_iter()
        .find(|r| r.detector_key == "ru.phone")
        .expect("ru.phone distinct")
        .value_hmac;

    ws.store()
        .save_allowlist(&AllowlistConfig {
            ignored_values: vec![AllowlistValueEntry {
                value_hmac_hex: encode_hex_32(hm_phone.as_bytes()),
                key_id_hex: encode_hex_32(&key_id),
                detector_key: Some(String::from("ru.phone")),
                note: None,
                created_at_ns: 1,
            }],
            ..AllowlistConfig::default()
        })
        .expect("save allowlist");

    let export_svc = ExportService::new(&ws);

    // HTML: phone_only.txt must be omitted completely; KPIs reflect 1 affected, 1 clean, 1 finding, 1 distinct.
    let mut html_bytes = Vec::new();
    export_svc
        .export_scan_to_writer(
            &ulid,
            &mut html_bytes,
            &ExportScanOptions {
                format: ExportFormat::Html,
                ..ExportScanOptions::default()
            },
        )
        .expect("export html");
    let html = String::from_utf8(html_bytes).expect("utf8 html");
    assert!(
        !html.contains("phone_only.txt"),
        "fully-suppressed object must be omitted from HTML Affected Objects"
    );
    assert!(html.contains("mixed.txt"));
    let l = ws.localizer();
    for (key, expected) in [
        ("report-kpi-affected-objects", "1"),
        ("report-kpi-clean-objects", "1"),
        ("report-kpi-total-findings", "1"),
        ("report-kpi-distinct-values", "1"),
    ] {
        let label = l.t(key);
        let card = format!(
            "<div class=\"card\"><div class=\"k\">{label}</div><div class=\"v\">{expected}</div></div>"
        );
        assert!(
            html.contains(&card),
            "expected exact HTML KPI card '{card}' for {key} in: {html}"
        );
    }

    // XLSX: phone_only.txt must be omitted from Affected Objects & Findings; Summary rows match exact <label, value>.
    let xlsx_path = tmp.path().join("kpi_suppressed.xlsx");
    export_svc
        .export_scan_to_path(
            &ulid,
            &xlsx_path,
            &ExportScanOptions {
                format: ExportFormat::Xlsx,
                ..ExportScanOptions::default()
            },
        )
        .expect("export xlsx");
    let xlsx_xml = read_xlsx_xml_corpus(&xlsx_path);
    assert!(
        !xlsx_xml.contains("phone_only.txt"),
        "fully-suppressed object must be omitted from XLSX Affected Objects"
    );
    assert!(xlsx_xml.contains("mixed.txt"));
    assert!(!xlsx_xml.contains("ru.phone"));
    assert!(xlsx_xml.contains("test.inn"));

    let summary_rows = read_xlsx_sheet_rows(&xlsx_path, "xl/worksheets/sheet1.xml");
    let summary_kv: BTreeMap<String, String> = summary_rows
        .into_iter()
        .filter_map(|r| (r.len() >= 2).then(|| (r[0].clone(), r[1].clone())))
        .collect();
    for (key, expected) in [
        ("report-kpi-affected-objects", "1"),
        ("report-kpi-clean-objects", "1"),
        ("report-kpi-total-findings", "1"),
        ("report-kpi-distinct-values", "1"),
    ] {
        let label = l.t(key);
        assert_eq!(
            summary_kv.get(&label).map(String::as_str),
            Some(expected),
            "XLSX Summary row mismatch for '{label}': {summary_kv:?}"
        );
    }
}

struct MultiFileDelayedSource {
    files: Vec<(String, Vec<u8>)>,
    delay_per_file: Duration,
}

impl DataSource for MultiFileDelayedSource {
    fn source_id(&self) -> &'static str {
        "fs"
    }

    fn discover(
        &self,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        for (idx, (uri, bytes)) in self.files.iter().enumerate() {
            if cancel() {
                return Err(DataSourceError::Cancelled);
            }
            let obj = DiscoveredObject {
                uri: uri.clone(),
                source_id: String::from("fs"),
                file_name: Some(format!("doc_{idx}.txt")),
                extension: Some(String::from("txt")),
                mime_hint: Some(String::from("text/plain")),
                total_bytes: bytes.len() as u64,
                source_fingerprint: Some(SourceFingerprint {
                    size_bytes: bytes.len() as u64,
                    mtime_ns: Some(1_700_000_000_000_000_000),
                    etag_or_inode: None,
                    content_sha256: None,
                }),
                opaque_key: idx.to_string(),
            };
            if !emit(DiscoveryEvent::Object(obj)) {
                return Ok(());
            }
            std::thread::sleep(self.delay_per_file);
        }
        Ok(())
    }

    fn open(&self, object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        let idx: usize = object
            .opaque_key
            .parse()
            .map_err(|_| DataSourceError::Io(String::from("bad key")))?;
        Ok(OpenedObject::RandomAccess(Arc::new(
            self.files[idx].1.clone(),
        )))
    }
}

#[test]
fn scan_session_ema_telemetry_progress_tick_tray_summary_clamping_and_privacy() {
    assert!((EMA_ALPHA - 0.25).abs() < f64::EPSILON);

    let tmp = TempDir::new().expect("tempdir");
    let ws = setup_workspace(&tmp.path().join("ws_ema"), 73);

    let secret_phone = "+79991234567";
    let payload = format!(
        "contact phone={secret_phone} padding={}\n",
        "x".repeat(4096)
    );
    let files = (0..6)
        .map(|i| {
            (
                format!("file:///home/corp/secret_dir/payroll_{i}_{secret_phone}.txt"),
                payload.as_bytes().to_vec(),
            )
        })
        .collect();

    let session = start_scan(
        &ws,
        ScanSource::Custom {
            source: Box::new(MultiFileDelayedSource {
                files,
                delay_per_file: Duration::from_millis(25),
            }),
            targets: vec![String::from("file:///home/corp/secret_dir")],
        },
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            event_tick_interval: Duration::from_millis(20),
            ..StartScanOptions::default()
        },
    )
    .expect("start ema scan");

    let rx = session.subscribe_events();
    let mut ticks = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(ScanEvent::ProgressTick {
                bytes_per_sec,
                files_per_sec,
                eta_secs,
                ..
            }) => {
                assert!(bytes_per_sec.is_finite() && bytes_per_sec >= 0.0);
                assert!(files_per_sec.is_finite() && files_per_sec >= 0.0);
                if let Some(eta) = eta_secs {
                    assert!(eta.is_finite() && eta >= 0.0);
                }
                ticks.push((bytes_per_sec, files_per_sec, eta_secs));
            }
            Ok(ScanEvent::Completed { .. }) => break,
            Ok(_) | Err(_) => {}
        }
    }
    assert!(
        !ticks.is_empty(),
        "expected at least one ProgressTick event with EMA telemetry"
    );

    let tray = session.tray_summary();
    assert!(tray.bytes_per_sec.is_finite() && tray.bytes_per_sec >= 0.0);
    assert!(tray.files_per_sec.is_finite() && tray.files_per_sec >= 0.0);
    if let Some(eta) = tray.eta_secs {
        assert!(eta.is_finite() && eta >= 0.0);
    }

    let tray_json = serde_json::to_string(&tray).expect("serialize ScanTraySummary");
    for forbidden in [
        "/home/corp",
        "secret_dir",
        "payroll_",
        secret_phone,
        "NaN",
        "Infinity",
        "value_hmac",
    ] {
        assert!(
            !tray_json.contains(forbidden),
            "ScanTraySummary JSON leaked '{forbidden}': {tray_json}"
        );
    }
    let round_trip: ScanTraySummary =
        serde_json::from_str(&tray_json).expect("deserialize ScanTraySummary");
    assert_eq!(round_trip, tray);

    let outcome = session.wait().expect("wait ema scan");
    assert_eq!(outcome.final_state, ScanLifecycleState::Completed);

    // Explicit clamp of NaN / +Inf / -Inf / negative values in ScanTraySummary::from_snapshot_with_throughput.
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -42.0] {
        let clamped = ScanTraySummary::from_snapshot_with_throughput(
            Some(String::from("01JTESTEMA0000000000000001")),
            ScanLifecycleState::Running,
            &ScanProgressSnapshot::default(),
            0,
            0,
            100,
            bad,
            bad,
            Some(bad),
        );
        assert_eq!(clamped.bytes_per_sec, 0.0);
        assert_eq!(clamped.files_per_sec, 0.0);
        assert_eq!(clamped.eta_secs, None);
        let json = serde_json::to_string(&clamped).expect("serialize clamped tray");
        let parsed: ScanTraySummary = serde_json::from_str(&json).expect("parse clamped tray");
        assert_eq!(parsed, clamped);
    }

    // Legacy JSON without EMA fields deserializes cleanly via #[serde(default)].
    let legacy_tick_json = serde_json::json!({
        "type": "progress_tick",
        "stats": ScanProgressSnapshot::default().stats,
        "active_objects": [],
        "byte_progress_ratio": 0.5
    });
    let parsed_tick: ScanEvent =
        serde_json::from_value(legacy_tick_json).expect("deserialize legacy ProgressTick");
    assert!(matches!(
        parsed_tick,
        ScanEvent::ProgressTick {
            bytes_per_sec,
            files_per_sec,
            eta_secs: None,
            ..
        } if bytes_per_sec == 0.0 && files_per_sec == 0.0
    ));
}
