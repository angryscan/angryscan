use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_sink::{
    ErrorKind, FindingBatch, FindingRecord, ObjectScanSummary, ObjectStatus, ResultSink, SkipReason,
};
use ads_store::{
    CooccurrenceMatrix, DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES, DetectorFormatHeatmap,
    DetectorManifestEntry, DiffOptions, FacetCounts, ObjectFilter, ObjectPageRequest, ObjectSort,
    ScanStore, ScanStoreConfig, TreemapResult, ValueDiffStatus, diff_scans,
    diff_scans_with_options,
};
use ads_types::{
    DetectorId, FindingFlags, Hmac256, Locator, MaskedPreview, Normalizer, ReadPlan, Severity,
    compute_key_id,
};
use tempfile::TempDir;

const MIB: u64 = 1024 * 1024;

fn make_governor(budget_mib: u64) -> Arc<MemoryGovernor> {
    let bytes = budget_mib * MIB;
    Arc::new(MemoryGovernor::new(
        MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: Some(bytes),
        },
        bytes,
        None,
        4,
    ))
}

fn make_detectors() -> Vec<DetectorManifestEntry> {
    vec![
        DetectorManifestEntry {
            detector_id: DetectorId(0),
            key: String::from("card.pan"),
            category: String::from("financial"),
            severity: Severity::Critical,
            jurisdiction: Some(String::from("global")),
            normalizer: Normalizer::DigitsOnly,
            normalizer_version: 1,
        },
        DetectorManifestEntry {
            detector_id: DetectorId(1),
            key: String::from("ru.passport"),
            category: String::from("pii"),
            severity: Severity::High,
            jurisdiction: Some(String::from("ru")),
            normalizer: Normalizer::DigitsOnly,
            normalizer_version: 1,
        },
        DetectorManifestEntry {
            detector_id: DetectorId(2),
            key: String::from("ru.inn.12"),
            category: String::from("pii"),
            severity: Severity::Medium,
            jurisdiction: Some(String::from("ru")),
            normalizer: Normalizer::DigitsOnly,
            normalizer_version: 1,
        },
        DetectorManifestEntry {
            detector_id: DetectorId(65_000),
            key: String::from("secret.aws_key"),
            category: String::from("secret"),
            severity: Severity::Low,
            jurisdiction: None,
            normalizer: Normalizer::AsciiLower,
            normalizer_version: 1,
        },
    ]
}

fn make_config(key_byte: u8, detector_manifest: Vec<DetectorManifestEntry>) -> ScanStoreConfig {
    ScanStoreConfig {
        scan_ulid: None,
        started_at_ns: 1_700_000_000_000,
        key_id: compute_key_id(&[key_byte; 32]),
        plan_fingerprint: [0x22; 32],
        read_plan: ReadPlan::Full,
        scan_profile: String::from("default"),
        include_raw_values: false,
        distinct_spill_threshold_bytes: DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES,
        detector_manifest,
        untrusted_packs_allowed: false,
        untrusted_pack_ids: Vec::new(),
        targets: Vec::new(),
        job_id: None,
        trigger: ads_store::ScanTrigger::default(),
        active_analyzers: Vec::new(),
        active_engines: Vec::new(),
        display_name: None,
        retry_of_scan_ulid: None,
    }
}

fn make_finding(
    object_id: u64,
    uri: &str,
    detector_id: u16,
    severity: Severity,
    hmac_byte: u8,
) -> FindingRecord {
    let detector_key = match detector_id {
        0 => "card.pan",
        1 => "ru.passport",
        2 => "ru.inn.12",
        _ => "secret.aws_key",
    };
    FindingRecord {
        object_id,
        detector_id: DetectorId(detector_id),
        severity,
        flags: FindingFlags::EMPTY,
        value_hmac: Hmac256([hmac_byte; 32]),
        masked_preview: MaskedPreview::new(format!("****{hmac_byte:02x}")),
        locator: Locator::file_byte_range(uri.to_string(), 0, 12),
        confidence_bp: 9500,
        detector_key: String::from(detector_key),
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: 1,
        raw_value: None,
        sanitized_context: None,
    }
}

struct ObjectSpec<'a> {
    object_id: u64,
    uri: &'a str,
    status: ObjectStatus,
    size: u64,
    format: Option<&'a str>,
    source: Option<&'a str>,
    detectors: &'a [(u16, Severity, u8, u64)], // (det_id, sev, hmac_byte, occ_count)
    error_kind: Option<ErrorKind>,
    skip_reason: Option<SkipReason>,
}

fn emit_objects(store: &ScanStore, specs: &[ObjectSpec<'_>]) {
    let mut writer = store.open_worker_writer(0).expect("open writer");
    for spec in specs {
        let mut findings = Vec::new();
        let mut detector_ids = Vec::new();
        let mut total_occ = 0u64;
        let mut max_sev: Option<Severity> = None;
        let mut distinct_tags = BTreeSet::new();

        for &(det_id, sev, tag, occ_count) in spec.detectors {
            detector_ids.push(DetectorId(det_id));
            max_sev = Some(max_sev.map_or(sev, |cur| cur.max(sev)));
            total_occ += occ_count;
            distinct_tags.insert((det_id, tag));
            for _ in 0..occ_count {
                findings.push(make_finding(spec.object_id, spec.uri, det_id, sev, tag));
            }
        }

        let mut summary = ObjectScanSummary::new(spec.object_id, spec.uri, spec.status);
        summary.total_bytes = spec.size;
        summary.scanned_bytes = spec.size;
        summary.detector_ids = detector_ids;
        summary.distinct_value_count = distinct_tags.len() as u64;
        summary.occurrence_count = total_occ;
        summary.format = spec.format.map(String::from);
        summary.source_id = spec.source.map(String::from);
        summary.max_severity = max_sev;
        summary.error_kind = spec.error_kind;
        summary.skip_reason.clone_from(&spec.skip_reason);

        writer
            .emit_batch(FindingBatch {
                findings,
                object_summaries: vec![summary],
                plugin_faults: Vec::new(),
                batch_bytes: Some(spec.size),
            })
            .expect("emit batch");
    }
    writer.flush().expect("flush");
}

fn build_fixture_store(root: &TempDir) -> ScanStore {
    let store = ScanStore::create(
        root.path(),
        make_config(0x42, make_detectors()),
        make_governor(256),
    )
    .expect("create store");

    let specs = vec![
        // 1: finance csv, card.pan + ru.passport, Critical, 5 findings
        ObjectSpec {
            object_id: 10,
            uri: "file:///corp/finance/q1/cards.csv",
            status: ObjectStatus::Affected,
            size: 4096,
            format: Some("csv"),
            source: Some("fs_main"),
            detectors: &[
                (0, Severity::Critical, 0xA1, 3),
                (1, Severity::High, 0xB1, 2),
            ],
            error_kind: None,
            skip_reason: None,
        },
        // 2: finance pdf, ru.passport + ru.inn.12, High, 3 findings
        ObjectSpec {
            object_id: 20,
            uri: "file:///corp/finance/q2/report.pdf",
            status: ObjectStatus::Affected,
            size: 8192,
            format: Some("pdf"),
            source: Some("fs_main"),
            detectors: &[(1, Severity::High, 0xB1, 1), (2, Severity::Medium, 0xC1, 2)],
            error_kind: None,
            skip_reason: None,
        },
        // 3: finance csv, Clean (excluded from LiveObjectIndex, counted in DirRegistry)
        ObjectSpec {
            object_id: 30,
            uri: "file:///corp/finance/q1/empty.csv",
            status: ObjectStatus::Clean,
            size: 512,
            format: Some("csv"),
            source: Some("fs_main"),
            detectors: &[],
            error_kind: None,
            skip_reason: None,
        },
        // 4: hr pdf, card.pan + secret.aws_key, Critical, 2 findings
        ObjectSpec {
            object_id: 40,
            uri: "file:///corp/hr/candidates.pdf",
            status: ObjectStatus::Affected,
            size: 2048,
            format: Some("pdf"),
            source: Some("s3_hr"),
            detectors: &[
                (0, Severity::Critical, 0xA2, 1),
                (65_000, Severity::Low, 0xD1, 1),
            ],
            error_kind: None,
            skip_reason: None,
        },
        // 5: hr json, secret.aws_key only, Low, 4 findings
        ObjectSpec {
            object_id: 50,
            uri: "file:///corp/hr/config.json",
            status: ObjectStatus::Affected,
            size: 1024,
            format: Some("json"),
            source: Some("s3_hr"),
            detectors: &[(65_000, Severity::Low, 0xD2, 4)],
            error_kind: None,
            skip_reason: None,
        },
        // 6: finance pdf, Skipped
        ObjectSpec {
            object_id: 60,
            uri: "file:///corp/finance/q2/locked.pdf",
            status: ObjectStatus::Skipped,
            size: 16_384,
            format: Some("pdf"),
            source: Some("fs_main"),
            detectors: &[],
            error_kind: None,
            skip_reason: Some(SkipReason::Encrypted),
        },
        // 7: engineering txt, Errored (StallTimeout with partial finding)
        ObjectSpec {
            object_id: 70,
            uri: "file:///corp/eng/dump.txt",
            status: ObjectStatus::Errored,
            size: 32_768,
            format: Some("txt"),
            source: Some("fs_main"),
            detectors: &[(2, Severity::Medium, 0xC2, 1)],
            error_kind: Some(ErrorKind::StallTimeout),
            skip_reason: None,
        },
    ];

    emit_objects(&store, &specs);
    let _summary = store.finalize().expect("finalize");
    store
}

#[allow(clippy::too_many_lines)]
#[test]
fn query_objects_filters_sorts_anchors_and_computes_disjunctive_facets() {
    let root = TempDir::new().expect("tempdir");
    let store = build_fixture_store(&root);

    // 1. All indexed objects (6 indexed, 1 Clean excluded) sorted by FindingsDesc
    let all_resp = store.query_objects(&ObjectPageRequest {
        filter: ObjectFilter::default(),
        sort: ObjectSort::FindingsDesc,
        offset: 0,
        limit: 10,
        anchor_object_id: None,
        include_facets: true,
    });
    assert_eq!(all_resp.total_matches, 6);
    assert_eq!(all_resp.rows.len(), 6);
    assert_eq!(
        all_resp
            .rows
            .iter()
            .map(|r| r.object_id)
            .collect::<Vec<_>>(),
        vec![10, 50, 20, 40, 70, 60]
    );

    let facets: &FacetCounts = all_resp.facets.as_ref().expect("facets present");
    assert_eq!(facets.by_status.get(&ObjectStatus::Affected), Some(&4));
    assert_eq!(facets.by_status.get(&ObjectStatus::Skipped), Some(&1));
    assert_eq!(facets.by_status.get(&ObjectStatus::Errored), Some(&1));
    assert_eq!(facets.by_format.get("pdf"), Some(&3));
    assert_eq!(facets.by_format.get("csv"), Some(&1));
    assert_eq!(facets.by_format.get("json"), Some(&1));
    assert_eq!(facets.by_format.get("txt"), Some(&1));
    assert_eq!(facets.by_detector.get(&DetectorId(0)), Some(&2));
    assert_eq!(facets.by_detector.get(&DetectorId(1)), Some(&2));
    assert_eq!(facets.by_detector.get(&DetectorId(65_000)), Some(&2));
    assert_eq!(facets.by_category.get("financial"), Some(&2));
    assert_eq!(facets.by_category.get("pii"), Some(&3)); // obj 10, 20, 70
    assert_eq!(facets.by_category.get("secret"), Some(&2));
    assert_eq!(facets.by_max_severity.get(&Severity::Critical), Some(&2));
    assert_eq!(facets.by_max_severity.get(&Severity::High), Some(&1));
    assert_eq!(facets.by_max_severity.get(&Severity::Medium), Some(&1));
    assert_eq!(facets.by_max_severity.get(&Severity::Low), Some(&1));

    // 2. Disjunctive facets test:
    // Filter: format = ["csv"], status = [Affected].
    // Only object 10 matches both!
    // But `by_format` facet excludes the `formats` filter, keeping `status = [Affected]`:
    //   csv -> 1 (obj 10), pdf -> 2 (obj 20, 40), json -> 1 (obj 50)!
    // And `by_status` facet excludes the `statuses` filter, keeping `format = ["csv"]`:
    //   Affected -> 1 (obj 10), Skipped/Errored -> absent (0).
    let disj = store.query_objects(&ObjectPageRequest {
        filter: ObjectFilter {
            formats: vec![String::from("csv")],
            statuses: vec![ObjectStatus::Affected],
            ..ObjectFilter::default()
        },
        sort: ObjectSort::ObjectIdAsc,
        offset: 0,
        limit: 10,
        anchor_object_id: None,
        include_facets: true,
    });
    assert_eq!(disj.total_matches, 1);
    assert_eq!(disj.rows[0].object_id, 10);
    let disj_facets = disj.facets.as_ref().expect("facets");
    assert_eq!(disj_facets.by_format.get("csv"), Some(&1));
    assert_eq!(disj_facets.by_format.get("pdf"), Some(&2));
    assert_eq!(disj_facets.by_format.get("json"), Some(&1));
    assert_eq!(disj_facets.by_format.get("txt"), None);
    assert_eq!(disj_facets.by_status.get(&ObjectStatus::Affected), Some(&1));
    assert_eq!(disj_facets.by_status.get(&ObjectStatus::Skipped), None);

    // 3. Detector AND vs OR + category + dir_path subtree + uri_substring
    let det_or = store.query_objects(&ObjectPageRequest {
        filter: ObjectFilter {
            detectors: vec![DetectorId(0), DetectorId(1)],
            detector_match_all: false,
            ..ObjectFilter::default()
        },
        sort: ObjectSort::ObjectIdAsc,
        offset: 0,
        limit: 10,
        anchor_object_id: None,
        include_facets: false,
    });
    assert_eq!(
        det_or.rows.iter().map(|r| r.object_id).collect::<Vec<_>>(),
        vec![10, 20, 40]
    );

    let det_and = store.query_objects(&ObjectPageRequest {
        filter: ObjectFilter {
            detectors: vec![DetectorId(0), DetectorId(1)],
            detector_match_all: true,
            ..ObjectFilter::default()
        },
        sort: ObjectSort::ObjectIdAsc,
        offset: 0,
        limit: 10,
        anchor_object_id: None,
        include_facets: false,
    });
    assert_eq!(
        det_and.rows.iter().map(|r| r.object_id).collect::<Vec<_>>(),
        vec![10]
    );

    let dir_sub = store.query_objects(&ObjectPageRequest {
        filter: ObjectFilter {
            dir_path: Some(String::from("/corp/finance")),
            ..ObjectFilter::default()
        },
        sort: ObjectSort::SizeDesc,
        offset: 0,
        limit: 10,
        anchor_object_id: None,
        include_facets: false,
    });
    assert_eq!(
        dir_sub.rows.iter().map(|r| r.object_id).collect::<Vec<_>>(),
        vec![60, 20, 10]
    );

    let uri_sub = store.query_objects(&ObjectPageRequest {
        filter: ObjectFilter {
            uri_substring: Some(String::from("report")),
            ..ObjectFilter::default()
        },
        sort: ObjectSort::ObjectIdAsc,
        offset: 0,
        limit: 10,
        anchor_object_id: None,
        include_facets: false,
    });
    assert_eq!(
        uri_sub.rows.iter().map(|r| r.object_id).collect::<Vec<_>>(),
        vec![20]
    );

    // 4. Sorting variants & anchor_object_id pagination
    let by_findings_asc = store.query_objects(&ObjectPageRequest {
        filter: ObjectFilter::default(),
        sort: ObjectSort::FindingsAsc,
        offset: 0,
        limit: 10,
        anchor_object_id: None,
        include_facets: false,
    });
    assert_eq!(
        by_findings_asc
            .rows
            .iter()
            .map(|r| r.object_id)
            .collect::<Vec<_>>(),
        vec![60, 70, 40, 20, 50, 10]
    );

    let by_size_asc = store.query_objects(&ObjectPageRequest {
        filter: ObjectFilter::default(),
        sort: ObjectSort::SizeAsc,
        offset: 0,
        limit: 10,
        anchor_object_id: None,
        include_facets: false,
    });
    assert_eq!(
        by_size_asc
            .rows
            .iter()
            .map(|r| r.object_id)
            .collect::<Vec<_>>(),
        vec![50, 40, 10, 20, 60, 70]
    );

    let by_uri_desc = store.query_objects(&ObjectPageRequest {
        filter: ObjectFilter::default(),
        sort: ObjectSort::UriDesc,
        offset: 0,
        limit: 10,
        anchor_object_id: None,
        include_facets: false,
    });
    assert_eq!(
        by_uri_desc
            .rows
            .iter()
            .map(|r| r.object_id)
            .collect::<Vec<_>>(),
        vec![50, 40, 20, 60, 10, 70]
    );

    let by_uri = store.query_objects(&ObjectPageRequest {
        filter: ObjectFilter::default(),
        sort: ObjectSort::UriAsc,
        offset: 0,
        limit: 10,
        anchor_object_id: None,
        include_facets: false,
    });
    let uri_order: Vec<u64> = by_uri.rows.iter().map(|r| r.object_id).collect();
    assert_eq!(uri_order, vec![70, 10, 60, 20, 40, 50]);

    // Anchor at object 60 (index 2 in UriAsc), limit 2 -> [60, 20]
    let anchored = store.query_objects(&ObjectPageRequest {
        filter: ObjectFilter::default(),
        sort: ObjectSort::UriAsc,
        offset: 0,
        limit: 2,
        anchor_object_id: Some(60),
        include_facets: false,
    });
    assert_eq!(anchored.anchor_index, Some(2));
    assert_eq!(anchored.offset, 2);
    assert_eq!(
        anchored
            .rows
            .iter()
            .map(|r| r.object_id)
            .collect::<Vec<_>>(),
        vec![60, 20]
    );

    // Anchor missing -> falls back to offset
    let missing_anchor = store.query_objects(&ObjectPageRequest {
        filter: ObjectFilter {
            statuses: vec![ObjectStatus::Affected],
            ..ObjectFilter::default()
        },
        sort: ObjectSort::SeverityDesc,
        offset: 1,
        limit: 2,
        anchor_object_id: Some(60), // Skipped, excluded by filter
        include_facets: false,
    });
    assert_eq!(missing_anchor.anchor_index, None);
    assert_eq!(missing_anchor.offset, 1);
    assert_eq!(
        missing_anchor
            .rows
            .iter()
            .map(|r| r.object_id)
            .collect::<Vec<_>>(),
        vec![40, 20]
    );

    // 5. Additional filter axes: categories, max_severities, sources, dir_id, nonexistent filters
    let cat_src = store.query_objects(&ObjectPageRequest {
        filter: ObjectFilter {
            categories: vec![String::from("secret")],
            sources: vec![String::from("s3_hr")],
            max_severities: vec![Severity::Critical],
            ..ObjectFilter::default()
        },
        sort: ObjectSort::ObjectIdAsc,
        offset: 0,
        limit: 10,
        anchor_object_id: None,
        include_facets: false,
    });
    assert_eq!(
        cat_src.rows.iter().map(|r| r.object_id).collect::<Vec<_>>(),
        vec![40]
    );

    let snap = store.live_index_snapshot();
    let hr_dir_id = snap.dir_registry.find_by_path("/corp/hr").expect("hr dir");
    let by_dir_id = store.query_objects(&ObjectPageRequest {
        filter: ObjectFilter {
            dir_id: Some(hr_dir_id),
            ..ObjectFilter::default()
        },
        sort: ObjectSort::ObjectIdAsc,
        offset: 0,
        limit: 10,
        anchor_object_id: None,
        include_facets: false,
    });
    assert_eq!(
        by_dir_id
            .rows
            .iter()
            .map(|r| r.object_id)
            .collect::<Vec<_>>(),
        vec![40, 50]
    );

    let nonexistent_dir = store.query_objects(&ObjectPageRequest {
        filter: ObjectFilter {
            dir_path: Some(String::from("/does/not/exist")),
            ..ObjectFilter::default()
        },
        sort: ObjectSort::ObjectIdAsc,
        offset: 0,
        limit: 10,
        anchor_object_id: None,
        include_facets: true,
    });
    assert_eq!(nonexistent_dir.total_matches, 0);
    assert_eq!(nonexistent_dir.rows.len(), 0);
}

#[test]
fn treemap_heatmap_cooccurrence_and_hmac_lookup_work_including_readonly() {
    let root = TempDir::new().expect("tempdir");
    let store = build_fixture_store(&root);
    let scan_dir = store.scan_dir().to_path_buf();
    store.close();

    let ro = ScanStore::open_readonly(&scan_dir).expect("open readonly");

    // 1. Treemap without filter (uses DirRegistry precomputed counters, including Clean!)
    let tm_all: TreemapResult = ro.query_treemap(None, 3, None);
    let root_node = tm_all.nodes.iter().find(|n| n.dir_id == 0).expect("root");
    assert_eq!(root_node.subtree.total_objects, 7);
    assert_eq!(root_node.subtree.clean_objects, 1);
    assert_eq!(root_node.subtree.affected_objects, 4);
    assert_eq!(root_node.subtree.total_findings, 15);

    let snap = ro.live_index_snapshot();
    let finance_id = snap
        .dir_registry
        .find_by_path("/corp/finance")
        .expect("finance");
    let finance_node = tm_all
        .nodes
        .iter()
        .find(|n| n.dir_id == finance_id)
        .expect("finance node");
    assert_eq!(finance_node.subtree.total_objects, 4); // 10, 20, 30(clean), 60(skipped)
    assert_eq!(finance_node.subtree.clean_objects, 1);
    assert_eq!(finance_node.subtree.total_findings, 8);

    // Treemap WITH filter (formats = ["pdf"])
    let pdf_filter = ObjectFilter {
        formats: vec![String::from("pdf")],
        ..ObjectFilter::default()
    };
    let tm_pdf = ro.query_treemap(Some(finance_id), 2, Some(&pdf_filter));
    let fin_pdf = tm_pdf
        .nodes
        .iter()
        .find(|n| n.dir_id == finance_id)
        .expect("finance filtered");
    assert_eq!(fin_pdf.subtree.total_objects, 2); // obj 20 + obj 60
    assert_eq!(fin_pdf.subtree.affected_objects, 1);
    assert_eq!(fin_pdf.subtree.skipped_objects, 1);
    assert_eq!(fin_pdf.subtree.total_findings, 3);

    // 2. Heatmap detector x format (no zero cells!)
    let heatmap: DetectorFormatHeatmap = ro.query_detector_format_heatmap(None);
    assert!(heatmap.cells.iter().all(|c| c.object_count > 0));
    let mut cell_map: BTreeMap<(u16, String), u64> = BTreeMap::new();
    for cell in &heatmap.cells {
        cell_map.insert((cell.detector_id.0, cell.format.clone()), cell.object_count);
    }
    assert_eq!(cell_map.get(&(0, String::from("csv"))), Some(&1)); // obj 10
    assert_eq!(cell_map.get(&(0, String::from("pdf"))), Some(&1)); // obj 40
    assert_eq!(cell_map.get(&(1, String::from("csv"))), Some(&1)); // obj 10
    assert_eq!(cell_map.get(&(1, String::from("pdf"))), Some(&1)); // obj 20
    assert_eq!(cell_map.get(&(65_000, String::from("pdf"))), Some(&1)); // obj 40
    assert_eq!(cell_map.get(&(65_000, String::from("json"))), Some(&1)); // obj 50
    assert_eq!(cell_map.get(&(0, String::from("json"))), None);

    // 3. Detector intersection: card.pan (0) & ru.passport (1)
    let inter = ro.query_detector_intersection(&[DetectorId(0), DetectorId(1)], None);
    assert_eq!(inter.object_count, 1);
    assert_eq!(inter.sample_object_ids, vec![10]);

    // Co-occurrence matrix top_k
    let cooc: CooccurrenceMatrix = ro.query_cooccurrence_matrix(None, 5);
    assert!(
        !cooc.pairs.is_empty(),
        "expected non-empty cooccurrence pairs"
    );
    assert!(cooc.pairs.iter().any(|p| {
        p.detector_a == DetectorId(0) && p.detector_b == DetectorId(1) && p.object_count == 1
    }));

    // 4. Lookup objects by value_hmac (0xB1 appears in obj 10 and obj 20!)
    let rows = ro
        .lookup_objects_by_value_hmac(&Hmac256([0xB1; 32]))
        .expect("lookup hmac");
    assert_eq!(rows.len(), 2);
    let ids: BTreeSet<u64> = rows.iter().map(|r| r.object_id).collect();
    assert_eq!(ids, BTreeSet::from([10, 20]));

    let missing_rows = ro
        .lookup_objects_by_value_hmac(&Hmac256([0xFF; 32]))
        .expect("lookup missing");
    assert_eq!(missing_rows.len(), 0);
}

fn build_run_compressed_bitmap_bytes(inclusive_max: u32) -> Vec<u8> {
    const SERIAL_COOKIE: u32 = 12_347;
    let total_elems = u64::from(inclusive_max) + 1;
    let num_containers = usize::try_from(total_elems.div_ceil(65_536)).expect("containers");
    assert!((4..=65_536).contains(&num_containers));

    let header_cookie = SERIAL_COOKIE | (u32::try_from(num_containers - 1).expect("u16") << 16);
    let bitset_len = num_containers.div_ceil(8);
    let mut bitset = vec![0xFFu8; bitset_len];
    let rem_bits = num_containers % 8;
    if rem_bits != 0 {
        bitset[bitset_len - 1] = (1u8 << rem_bits) - 1;
    }

    let data_start = 4 + bitset_len + num_containers * 4 + num_containers * 4;
    let mut out = Vec::with_capacity(data_start + num_containers * 6);
    out.extend_from_slice(&header_cookie.to_le_bytes());
    out.extend_from_slice(&bitset);

    let mut cards = Vec::with_capacity(num_containers);
    for key in 0..num_containers {
        let remaining = total_elems - (key as u64) * 65_536;
        let card_minus_1 = u16::try_from(remaining.min(65_536) - 1).expect("card_minus_1");
        cards.push(card_minus_1);
        out.extend_from_slice(&(u16::try_from(key).expect("key")).to_le_bytes());
        out.extend_from_slice(&card_minus_1.to_le_bytes());
    }
    for i in 0..num_containers {
        let offset = u32::try_from(data_start + i * 6).expect("offset");
        out.extend_from_slice(&offset.to_le_bytes());
    }
    for card_minus_1 in cards {
        out.extend_from_slice(&1u16.to_le_bytes()); // num_runs = 1
        out.extend_from_slice(&0u16.to_le_bytes()); // run start = 0
        out.extend_from_slice(&card_minus_1.to_le_bytes()); // run length - 1
    }
    out
}

fn write_crafted_distinct_segment(
    distinct_dir: &std::path::Path,
    value_hmac: &Hmac256,
    entries: &[(u16, u64, &[u8])],
) {
    use std::io::Write as _;

    let partition = ads_store::distinct_partition(value_hmac);
    let seg_path = distinct_dir.join(format!("p{partition:02}.seg"));
    let mut data = Vec::new();
    let mut offsets = Vec::with_capacity(entries.len());

    for &(det_id, cardinality, bmp_bytes) in entries {
        offsets.push(28u64 + data.len() as u64);
        let det_key = b"card.pan";
        let preview = b"****aa";

        data.extend_from_slice(&value_hmac.0);
        data.extend_from_slice(&det_id.to_le_bytes());
        data.extend_from_slice(&Severity::Critical.as_u16().to_le_bytes());
        data.extend_from_slice(&cardinality.to_le_bytes());
        data.extend_from_slice(&cardinality.to_le_bytes());
        data.extend_from_slice(&u32::try_from(det_key.len()).expect("u32").to_le_bytes());
        data.extend_from_slice(&u32::try_from(preview.len()).expect("u32").to_le_bytes());
        data.extend_from_slice(&u32::try_from(bmp_bytes.len()).expect("u32").to_le_bytes());
        data.extend_from_slice(det_key);
        data.extend_from_slice(preview);
        data.extend_from_slice(bmp_bytes);
    }

    let index_offset = 28u64 + data.len() as u64;
    let entry_count = entries.len() as u64;
    let mut file = std::fs::File::create(&seg_path).expect("create crafted distinct seg");
    let mut header = [0u8; 28];
    header[0..8].copy_from_slice(b"ADSDSP01");
    header[8] = u8::try_from(partition).expect("partition u8");
    header[12..20].copy_from_slice(&entry_count.to_le_bytes());
    header[20..28].copy_from_slice(&index_offset.to_le_bytes());
    file.write_all(&header).expect("write header");
    file.write_all(&data).expect("write data");
    for off in offsets {
        file.write_all(&off.to_le_bytes()).expect("write offset");
    }
    file.sync_all().expect("sync crafted seg");
}

#[test]
fn lookup_objects_by_value_hmac_bounds_capacity_and_iteration_to_snapshot_total_rows() {
    let root = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        root.path(),
        make_config(0x42, make_detectors()),
        make_governor(64),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let specs: Vec<ObjectSpec<'_>> = (0..5u64)
        .map(|i| ObjectSpec {
            object_id: i + 1,
            uri: match i {
                0 => "file:///small/obj_0.txt",
                1 => "file:///small/obj_1.txt",
                2 => "file:///small/obj_2.txt",
                3 => "file:///small/obj_3.txt",
                _ => "file:///small/obj_4.txt",
            },
            status: ObjectStatus::Affected,
            size: 128,
            format: Some("txt"),
            source: Some("fs"),
            detectors: &[(0, Severity::Critical, 0xAA, 1)],
            error_kind: None,
            skip_reason: None,
        })
        .collect();
    emit_objects(&store, &specs);
    store.finalize().expect("finalize");
    store.close();
    drop(store);

    let huge_bmp_bytes = build_run_compressed_bitmap_bytes(10_000_000);
    assert!(huge_bmp_bytes.len() < 4096);
    let parsed_bmp =
        roaring::RoaringBitmap::deserialize_from(huge_bmp_bytes.as_slice()).expect("valid roaring");
    assert_eq!(parsed_bmp.len(), 10_000_001);

    let distinct_dir = scan_dir.join("distinct");
    let hmac_single = Hmac256([0xAA; 32]);
    write_crafted_distinct_segment(
        &distinct_dir,
        &hmac_single,
        &[(0, 10_000_001, &huge_bmp_bytes)],
    );

    // Also exercise the multi-entry union branch (`distinct_entries.len() > 1`) in another partition.
    let mut hmac_multi_bytes = [0xAB; 32];
    hmac_multi_bytes[0] = (hmac_single.0[0] & 0x3F) ^ 1;
    let hmac_multi = Hmac256(hmac_multi_bytes);
    write_crafted_distinct_segment(
        &distinct_dir,
        &hmac_multi,
        &[
            (0, 10_000_001, &huge_bmp_bytes),
            (1, 10_000_001, &huge_bmp_bytes),
        ],
    );

    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    let total_rows = ro.live_index_snapshot().total_rows;
    assert_eq!(total_rows, 5);

    for hmac in [&hmac_single, &hmac_multi] {
        let start = Instant::now();
        let rows = ro
            .lookup_objects_by_value_hmac(hmac)
            .expect("lookup bounded by snapshot.total_rows");
        let elapsed = start.elapsed();

        assert!(
            elapsed < Duration::from_millis(100),
            "lookup took {elapsed:?}, expected bounded fast completion without full bitmap scan"
        );
        assert_eq!(rows.len(), 5);
        assert!(rows.iter().all(|r| r.row_id < total_rows));
        let row_ids: Vec<u32> = rows.iter().map(|r| r.row_id).collect();
        assert_eq!(row_ids, vec![0, 1, 2, 3, 4]);
    }
}

#[allow(clippy::too_many_lines)]
#[test]
fn diff_scans_computes_path_and_value_diff_for_matching_key_and_rejects_key_mismatch() {
    let base_dir = TempDir::new().expect("base dir");
    let target_same_dir = TempDir::new().expect("target same dir");
    let target_other_dir = TempDir::new().expect("target other dir");

    let detectors = make_detectors();

    // Base scan (key 0x42):
    // - /a/persisting.txt: Affected (hmac 0x11 x2, hmac 0x22 x1 -> 3 findings)
    // - /a/remediated.txt: Affected (hmac 0x33 x2 -> 2 findings)
    // - /a/unchanged_clean.txt: Clean
    // - /a/err.txt: Errored
    let base = ScanStore::create(
        base_dir.path(),
        make_config(0x42, detectors.clone()),
        make_governor(64),
    )
    .expect("create base");
    emit_objects(
        &base,
        &[
            ObjectSpec {
                object_id: 1,
                uri: "file:///a/persisting.txt",
                status: ObjectStatus::Affected,
                size: 100,
                format: Some("txt"),
                source: None,
                detectors: &[
                    (0, Severity::Critical, 0x11, 2),
                    (1, Severity::High, 0x22, 1),
                ],
                error_kind: None,
                skip_reason: None,
            },
            ObjectSpec {
                object_id: 2,
                uri: "file:///a/remediated.txt",
                status: ObjectStatus::Affected,
                size: 200,
                format: Some("txt"),
                source: None,
                detectors: &[(1, Severity::High, 0x33, 2)],
                error_kind: None,
                skip_reason: None,
            },
            ObjectSpec {
                object_id: 3,
                uri: "file:///a/unchanged_clean.txt",
                status: ObjectStatus::Clean,
                size: 50,
                format: Some("txt"),
                source: None,
                detectors: &[],
                error_kind: None,
                skip_reason: None,
            },
            ObjectSpec {
                object_id: 4,
                uri: "file:///a/err.txt",
                status: ObjectStatus::Errored,
                size: 50,
                format: Some("txt"),
                source: None,
                detectors: &[],
                error_kind: Some(ErrorKind::Io),
                skip_reason: None,
            },
        ],
    );
    base.finalize().expect("finalize base");

    // Target scan with SAME key (0x42):
    // - /a/persisting.txt: Affected (hmac 0x11 x5; hmac 0x22 removed -> 5 findings, delta +2)
    // - /a/remediated.txt: Clean (now remediated!)
    // - /a/new_leak.txt: Affected (hmac 0x44 x3 -> 3 findings)
    // - /a/err.txt: Errored
    let target_same = ScanStore::create(
        target_same_dir.path(),
        make_config(0x42, detectors.clone()),
        make_governor(64),
    )
    .expect("create target same");
    emit_objects(
        &target_same,
        &[
            ObjectSpec {
                object_id: 1,
                uri: "file:///a/persisting.txt",
                status: ObjectStatus::Affected,
                size: 120,
                format: Some("txt"),
                source: None,
                detectors: &[(0, Severity::Critical, 0x11, 5)],
                error_kind: None,
                skip_reason: None,
            },
            ObjectSpec {
                object_id: 2,
                uri: "file:///a/remediated.txt",
                status: ObjectStatus::Clean,
                size: 200,
                format: Some("txt"),
                source: None,
                detectors: &[],
                error_kind: None,
                skip_reason: None,
            },
            ObjectSpec {
                object_id: 3,
                uri: "file:///a/new_leak.txt",
                status: ObjectStatus::Affected,
                size: 300,
                format: Some("txt"),
                source: None,
                detectors: &[(2, Severity::Medium, 0x44, 3)],
                error_kind: None,
                skip_reason: None,
            },
            ObjectSpec {
                object_id: 4,
                uri: "file:///a/err.txt",
                status: ObjectStatus::Errored,
                size: 50,
                format: Some("txt"),
                source: None,
                detectors: &[],
                error_kind: Some(ErrorKind::Io),
                skip_reason: None,
            },
        ],
    );
    target_same.finalize().expect("finalize target same");

    let diff_same = diff_scans(&base, &target_same).expect("diff same key");
    assert_eq!(diff_same.path_diff.added_paths.len(), 1);
    assert_eq!(
        diff_same.path_diff.added_paths[0].uri,
        "file:///a/new_leak.txt"
    );
    assert_eq!(diff_same.path_diff.removed_paths.len(), 1);
    assert_eq!(
        diff_same.path_diff.removed_paths[0].uri,
        "file:///a/remediated.txt"
    );
    assert_eq!(diff_same.path_diff.persisting_paths.len(), 1);
    assert_eq!(
        diff_same.path_diff.persisting_paths[0].uri,
        "file:///a/persisting.txt"
    );
    assert_eq!(diff_same.path_diff.persisting_paths[0].base_findings, 3);
    assert_eq!(diff_same.path_diff.persisting_paths[0].target_findings, 5);
    assert_eq!(diff_same.path_diff.persisting_paths[0].delta_findings, 2);

    match &diff_same.value_diff {
        ValueDiffStatus::Available(vdiff) => {
            assert_eq!(vdiff.new_leaks.len(), 1);
            assert_eq!(vdiff.new_leaks[0].value_hmac, Hmac256([0x44; 32]));
            assert_eq!(vdiff.new_leaks[0].total_count, 3);

            assert_eq!(vdiff.persisting_leaks.len(), 1);
            assert_eq!(vdiff.persisting_leaks[0].value_hmac, Hmac256([0x11; 32]));
            assert_eq!(vdiff.persisting_leaks[0].base_count, 2);
            assert_eq!(vdiff.persisting_leaks[0].target_count, 5);
            assert_eq!(vdiff.persisting_leaks[0].delta_count, 3);

            assert_eq!(vdiff.remediated_leaks.len(), 2);
            let rem_tags: BTreeSet<[u8; 32]> = vdiff
                .remediated_leaks
                .iter()
                .map(|l| l.value_hmac.0)
                .collect();
            assert_eq!(rem_tags, BTreeSet::from([[0x22; 32], [0x33; 32]]));
        }
        other @ ValueDiffStatus::UnavailableKeyMismatch { .. } => {
            panic!("expected ValueDiffStatus::Available, got {other:?}")
        }
    }

    // Optional inclusion of Errored/Skipped paths
    let diff_with_err = diff_scans_with_options(
        &base,
        &target_same,
        &DiffOptions {
            include_errored: true,
            include_skipped: true,
        },
    )
    .expect("diff with errored");
    assert_eq!(diff_with_err.path_diff.persisting_paths.len(), 2);

    // Target scan with DIFFERENT key (0x99):
    let target_other = ScanStore::create(
        target_other_dir.path(),
        make_config(0x99, detectors),
        make_governor(64),
    )
    .expect("create target other");
    emit_objects(
        &target_other,
        &[ObjectSpec {
            object_id: 1,
            uri: "file:///a/new_leak.txt",
            status: ObjectStatus::Affected,
            size: 300,
            format: Some("txt"),
            source: None,
            detectors: &[(2, Severity::Medium, 0x77, 1)],
            error_kind: None,
            skip_reason: None,
        }],
    );
    target_other.finalize().expect("finalize target other");

    let diff_mismatch = diff_scans(&base, &target_other).expect("diff mismatch");
    assert_eq!(diff_mismatch.path_diff.added_paths.len(), 1);
    assert_eq!(diff_mismatch.path_diff.removed_paths.len(), 2);
    assert_eq!(
        diff_mismatch.value_diff,
        ValueDiffStatus::UnavailableKeyMismatch {
            base_key_id: base.meta().key_id,
            target_key_id: target_other.meta().key_id,
        }
    );
}

#[allow(clippy::too_many_lines)]
#[test]
fn diff_scans_bucket_merge_matches_by_detector_key_across_detector_id_inversion_and_shift() {
    let base_dir = TempDir::new().expect("base dir");
    let target_dir = TempDir::new().expect("target dir");

    let base_manifest = vec![
        DetectorManifestEntry {
            detector_id: DetectorId(0),
            key: String::from("a.det"),
            category: String::from("pii"),
            severity: Severity::High,
            jurisdiction: None,
            normalizer: Normalizer::DigitsOnly,
            normalizer_version: 1,
        },
        DetectorManifestEntry {
            detector_id: DetectorId(1),
            key: String::from("b.det"),
            category: String::from("pii"),
            severity: Severity::Critical,
            jurisdiction: None,
            normalizer: Normalizer::DigitsOnly,
            normalizer_version: 1,
        },
        DetectorManifestEntry {
            detector_id: DetectorId(2),
            key: String::from("c.det"),
            category: String::from("secret"),
            severity: Severity::Medium,
            jurisdiction: None,
            normalizer: Normalizer::AsciiLower,
            normalizer_version: 1,
        },
    ];

    let target_manifest = vec![
        DetectorManifestEntry {
            detector_id: DetectorId(0),
            key: String::from("b.det"),
            category: String::from("pii"),
            severity: Severity::Critical,
            jurisdiction: None,
            normalizer: Normalizer::DigitsOnly,
            normalizer_version: 1,
        },
        DetectorManifestEntry {
            detector_id: DetectorId(7),
            key: String::from("a.det"),
            category: String::from("pii"),
            severity: Severity::High,
            jurisdiction: None,
            normalizer: Normalizer::DigitsOnly,
            normalizer_version: 1,
        },
        DetectorManifestEntry {
            detector_id: DetectorId(3),
            key: String::from("d.det"),
            category: String::from("secret"),
            severity: Severity::Low,
            jurisdiction: None,
            normalizer: Normalizer::AsciiLower,
            normalizer_version: 1,
        },
    ];

    let shared_hmac = Hmac256([0x55; 32]);
    let remediated_hmac = Hmac256([0x66; 32]);
    let new_hmac = Hmac256([0x77; 32]);

    let make_raw_finding = |object_id: u64,
                            uri: &str,
                            detector_id: u16,
                            severity: Severity,
                            value_hmac: Hmac256,
                            detector_key: &str| FindingRecord {
        object_id,
        detector_id: DetectorId(detector_id),
        severity,
        flags: FindingFlags::EMPTY,
        value_hmac,
        masked_preview: MaskedPreview::new("****55"),
        locator: Locator::file_byte_range(uri.to_string(), 0, 8),
        confidence_bp: 9500,
        detector_key: String::from(detector_key),
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: 1,
        raw_value: None,
        sanitized_context: None,
    };

    let base = ScanStore::create(
        base_dir.path(),
        make_config(0x42, base_manifest),
        make_governor(64),
    )
    .expect("create base");
    {
        let mut writer = base.open_worker_writer(0).expect("base writer");
        let mut s1 = ObjectScanSummary::new(1, "file:///shared.txt", ObjectStatus::Affected);
        s1.total_bytes = 128;
        s1.scanned_bytes = 128;
        s1.detector_ids = vec![DetectorId(0), DetectorId(1)];
        s1.distinct_value_count = 2;
        s1.occurrence_count = 3;
        s1.max_severity = Some(Severity::Critical);

        let mut s2 = ObjectScanSummary::new(2, "file:///only_base.txt", ObjectStatus::Affected);
        s2.total_bytes = 64;
        s2.scanned_bytes = 64;
        s2.detector_ids = vec![DetectorId(2)];
        s2.distinct_value_count = 1;
        s2.occurrence_count = 1;
        s2.max_severity = Some(Severity::Medium);

        // Leave FindingRecord.detector_key empty to verify resolution via detector_manifest.
        writer
            .emit_batch(FindingBatch::new(
                vec![
                    make_raw_finding(1, "file:///shared.txt", 0, Severity::High, shared_hmac, ""),
                    make_raw_finding(1, "file:///shared.txt", 0, Severity::High, shared_hmac, ""),
                    make_raw_finding(
                        1,
                        "file:///shared.txt",
                        1,
                        Severity::Critical,
                        shared_hmac,
                        "",
                    ),
                    make_raw_finding(
                        2,
                        "file:///only_base.txt",
                        2,
                        Severity::Medium,
                        remediated_hmac,
                        "",
                    ),
                ],
                vec![s1, s2],
                Vec::new(),
            ))
            .expect("emit base");
        writer.flush().expect("flush base");
    }
    base.finalize().expect("finalize base");

    let target = ScanStore::create(
        target_dir.path(),
        make_config(0x42, target_manifest),
        make_governor(64),
    )
    .expect("create target");
    {
        let mut writer = target.open_worker_writer(0).expect("target writer");
        let mut s1 = ObjectScanSummary::new(10, "file:///shared.txt", ObjectStatus::Affected);
        s1.total_bytes = 128;
        s1.scanned_bytes = 128;
        s1.detector_ids = vec![DetectorId(0), DetectorId(7)];
        s1.distinct_value_count = 2;
        s1.occurrence_count = 4;
        s1.max_severity = Some(Severity::Critical);

        let mut s2 = ObjectScanSummary::new(20, "file:///only_target.txt", ObjectStatus::Affected);
        s2.total_bytes = 64;
        s2.scanned_bytes = 64;
        s2.detector_ids = vec![DetectorId(3)];
        s2.distinct_value_count = 1;
        s2.occurrence_count = 2;
        s2.max_severity = Some(Severity::Low);

        writer
            .emit_batch(FindingBatch::new(
                vec![
                    make_raw_finding(
                        10,
                        "file:///shared.txt",
                        0,
                        Severity::Critical,
                        shared_hmac,
                        "",
                    ),
                    make_raw_finding(10, "file:///shared.txt", 7, Severity::High, shared_hmac, ""),
                    make_raw_finding(10, "file:///shared.txt", 7, Severity::High, shared_hmac, ""),
                    make_raw_finding(10, "file:///shared.txt", 7, Severity::High, shared_hmac, ""),
                    make_raw_finding(
                        20,
                        "file:///only_target.txt",
                        3,
                        Severity::Low,
                        new_hmac,
                        "d.det",
                    ),
                    make_raw_finding(
                        20,
                        "file:///only_target.txt",
                        3,
                        Severity::Low,
                        new_hmac,
                        "d.det",
                    ),
                ],
                vec![s1, s2],
                Vec::new(),
            ))
            .expect("emit target");
        writer.flush().expect("flush target");
    }
    target.finalize().expect("finalize target");

    let diff = diff_scans(&base, &target).expect("diff scans");
    let ValueDiffStatus::Available(vdiff) = diff.value_diff else {
        panic!("expected ValueDiffStatus::Available");
    };

    assert_eq!(vdiff.persisting_leaks.len(), 2);
    assert_eq!(vdiff.new_leaks.len(), 1);
    assert_eq!(vdiff.remediated_leaks.len(), 1);

    let persisting_by_key: BTreeMap<&str, &ads_store::PersistingLeakEntry> = vdiff
        .persisting_leaks
        .iter()
        .map(|e| (e.detector_key.as_str(), e))
        .collect();
    let a = persisting_by_key.get("a.det").expect("a.det persisting");
    assert_eq!(a.value_hmac, shared_hmac);
    assert_eq!(a.detector_id, DetectorId(7));
    assert_eq!(a.base_count, 2);
    assert_eq!(a.target_count, 3);
    assert_eq!(a.delta_count, 1);

    let b = persisting_by_key.get("b.det").expect("b.det persisting");
    assert_eq!(b.value_hmac, shared_hmac);
    assert_eq!(b.detector_id, DetectorId(0));
    assert_eq!(b.base_count, 1);
    assert_eq!(b.target_count, 1);
    assert_eq!(b.delta_count, 0);

    assert_eq!(vdiff.remediated_leaks[0].value_hmac, remediated_hmac);
    assert_eq!(vdiff.remediated_leaks[0].detector_key, "c.det");
    assert_eq!(vdiff.new_leaks[0].value_hmac, new_hmac);
    assert_eq!(vdiff.new_leaks[0].detector_key, "d.det");
}

fn measure_median<F: FnMut()>(mut op: F) -> Duration {
    op();
    let mut samples = Vec::with_capacity(21);
    for _ in 0..21 {
        let start = Instant::now();
        op();
        samples.push(start.elapsed());
    }
    samples.sort_unstable();
    samples[samples.len() / 2]
}

fn populate_100k_store(store: &ScanStore) {
    let formats = ["txt", "csv", "json", "pdf", "xlsx"];
    let sources = ["fs_eu", "fs_us", "s3_prod", "smb_archive"];
    let dirs = [
        "file:///corp/finance/2025/q1",
        "file:///corp/finance/2025/q2",
        "file:///corp/hr/payroll/eu",
        "file:///corp/hr/candidates/us",
        "file:///corp/eng/logs/prod",
        "file:///corp/eng/backups/db",
        "file:///corp/legal/contracts/nda",
        "file:///corp/sales/crm/exports",
    ];
    let det_combos: &[&[(u16, Severity)]] = &[
        &[(0, Severity::Critical)],
        &[(1, Severity::High)],
        &[(2, Severity::Medium)],
        &[(65_000, Severity::Low)],
        &[(0, Severity::Critical), (1, Severity::High)],
        &[(1, Severity::High), (2, Severity::Medium)],
        &[(0, Severity::Critical), (65_000, Severity::Low)],
    ];

    let total_objects = 100_000usize;
    let mut writer = store.open_worker_writer(0).expect("writer");
    let mut batch_objs = Vec::with_capacity(1024);

    for i in 0..total_objects {
        let obj_id = (i as u64) + 1;
        let dir = dirs[i % dirs.len()];
        let fmt = formats[i % formats.len()];
        let src = sources[i % sources.len()];
        let combo = det_combos[i % det_combos.len()];

        let status = match i % 20 {
            18 => ObjectStatus::Skipped,
            19 => ObjectStatus::Errored,
            _ => ObjectStatus::Affected,
        };

        let mut summary = ObjectScanSummary::new(obj_id, format!("{dir}/obj_{i:06}.{fmt}"), status);
        summary.total_bytes = ((i % 4096) as u64 + 1) * 128;
        summary.scanned_bytes = summary.total_bytes;
        summary.format = Some(String::from(fmt));
        summary.source_id = Some(String::from(src));

        if status == ObjectStatus::Affected {
            let mut max_sev: Option<Severity> = None;
            for &(d, sev) in combo {
                summary.detector_ids.push(DetectorId(d));
                max_sev = Some(max_sev.map_or(sev, |cur| cur.max(sev)));
            }
            summary.max_severity = max_sev;
            summary.occurrence_count = ((i % 7) as u64) + 1;
            summary.distinct_value_count = combo.len() as u64;
        } else if status == ObjectStatus::Skipped {
            summary.skip_reason = Some(SkipReason::Encrypted);
        } else {
            summary.error_kind = Some(ErrorKind::StallTimeout);
        }

        batch_objs.push(summary);
        if batch_objs.len() == 1024 {
            writer
                .emit_batch(FindingBatch {
                    findings: Vec::new(),
                    object_summaries: std::mem::take(&mut batch_objs),
                    plugin_faults: Vec::new(),
                    batch_bytes: None,
                })
                .expect("emit batch");
        }
    }
    if !batch_objs.is_empty() {
        writer
            .emit_batch(FindingBatch {
                findings: Vec::new(),
                object_summaries: batch_objs,
                plugin_faults: Vec::new(),
                batch_bytes: None,
            })
            .expect("emit tail");
    }
    writer.flush().expect("flush");
    store.publish_live_snapshot();
}

#[allow(clippy::too_many_lines)]
#[test]
#[ignore = "release performance benchmark: run with `cargo test -p ads-store --release -- --ignored`"]
fn stage_a_analytics_100k_objects_under_5ms_in_release() {
    let root = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        root.path(),
        make_config(0x42, make_detectors()),
        make_governor(512),
    )
    .expect("create 100k store");
    populate_100k_store(&store);

    let snap = store.live_index_snapshot();
    assert_eq!(snap.total_rows, 100_000);
    assert_eq!(snap.segment_count(), 2);

    let req = ObjectPageRequest {
        filter: ObjectFilter {
            formats: vec![String::from("pdf"), String::from("csv")],
            severities: vec![Severity::Critical, Severity::High],
            dir_path: Some(String::from("/corp/finance")),
            ..ObjectFilter::default()
        },
        sort: ObjectSort::FindingsDesc,
        offset: 0,
        limit: 50,
        anchor_object_id: Some(50_001),
        include_facets: true,
    };

    let q_median = measure_median(|| {
        let resp = store.query_objects(&req);
        assert!(resp.total_matches > 0);
        assert!(resp.facets.is_some());
    });

    // Unfiltered worst-case: all 100k objects match, with anchor + disjunctive facets.
    let req_all_100k = ObjectPageRequest {
        filter: ObjectFilter::default(),
        sort: ObjectSort::FindingsDesc,
        offset: 0,
        limit: 50,
        anchor_object_id: Some(50_001),
        include_facets: true,
    };
    let q_all_median = measure_median(|| {
        let resp = store.query_objects(&req_all_100k);
        assert_eq!(resp.total_matches, 100_000);
        assert_eq!(resp.rows.len(), 50);
        assert!(resp.anchor_index.is_some());
        assert!(resp.facets.is_some());
    });

    let req_uri_100k = ObjectPageRequest {
        filter: ObjectFilter::default(),
        sort: ObjectSort::UriAsc,
        offset: 500,
        limit: 50,
        anchor_object_id: None,
        include_facets: false,
    };
    let q_uri_median = measure_median(|| {
        let resp = store.query_objects(&req_uri_100k);
        assert_eq!(resp.total_matches, 100_000);
        assert_eq!(resp.rows.len(), 50);
    });

    let tm_filter = ObjectFilter {
        statuses: vec![ObjectStatus::Affected],
        formats: vec![String::from("pdf")],
        ..ObjectFilter::default()
    };
    let tm_median = measure_median(|| {
        let tm = store.query_treemap(None, 4, Some(&tm_filter));
        assert!(!tm.nodes.is_empty(), "expected non-empty treemap");
    });

    let hm_median = measure_median(|| {
        let hm = store.query_detector_format_heatmap(Some(&tm_filter));
        assert!(!hm.cells.is_empty(), "expected non-empty heatmap");
    });

    let inter_median = measure_median(|| {
        let inter = store.query_detector_intersection(&[DetectorId(0), DetectorId(1)], None);
        assert!(inter.object_count > 0);
    });

    let cooc_median = measure_median(|| {
        let cooc = store.query_cooccurrence_matrix(None, 10);
        assert!(!cooc.pairs.is_empty(), "expected non-empty cooccurrence");
    });

    eprintln!(
        "Stage A 100k medians: query_filtered={q_median:?}, query_all_100k={q_all_median:?}, query_uri_100k={q_uri_median:?}, treemap={tm_median:?}, heatmap={hm_median:?}, intersection={inter_median:?}, cooccurrence={cooc_median:?}"
    );

    let budget = Duration::from_millis(5);
    assert!(
        q_median < budget,
        "query_objects filtered median {q_median:?} >= 5ms"
    );
    assert!(
        q_all_median < budget,
        "query_objects all-100k median {q_all_median:?} >= 5ms"
    );
    assert!(
        q_uri_median < budget,
        "query_objects uri-100k median {q_uri_median:?} >= 5ms"
    );
    assert!(
        tm_median < budget,
        "query_treemap median {tm_median:?} >= 5ms"
    );
    assert!(
        hm_median < budget,
        "query_detector_format_heatmap median {hm_median:?} >= 5ms"
    );
    assert!(
        inter_median < budget,
        "query_detector_intersection median {inter_median:?} >= 5ms"
    );
    assert!(
        cooc_median < budget,
        "query_cooccurrence_matrix median {cooc_median:?} >= 5ms"
    );
}
