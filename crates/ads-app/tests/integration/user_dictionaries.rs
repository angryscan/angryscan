#![allow(clippy::too_many_lines)]

use std::collections::BTreeSet;
use std::fs;

use ads_app::{
    ContextDisplayMode, InMemoryKeystoreBackend, MaskConfig, MaskMode, MaskObjectDisposition,
    MaskOutcome, MaskRequestOptions, ObjectPageRequest, ResumeScanOptions, RevealContextOptions,
    RevealContextOutcome, ScanOutputTarget, ScanProfileConfig, ScanSource, Severity,
    SpanVerifyStatus, StartScanOptions, StreamExportFormat, UserDictionaryConfig, Workspace,
    WorkspaceOpenOptions, compute_profile_plan_fingerprint, detector_manifest_from_plan,
    plan_options_for_sources_in_dir, plan_options_from_profile, resume_scan, start_scan,
};
use ads_config::{UserRegexConfig, UserSigBoundarySetting, UserSignatureConfig};
use ads_detect::DetectionPlan;
use ads_store::ScanStore;
use tempfile::TempDir;

fn open_ws_with_profile(ws_dir: &std::path::Path, profile: &ScanProfileConfig) -> Workspace {
    let store = ads_app::WorkspaceStore::portable(ws_dir);
    store.init_dirs().expect("init_dirs");
    store.save_profile(profile).expect("save profile");
    let mut opts = WorkspaceOpenOptions::portable(ws_dir);
    opts.profile_selector = Some(profile.id.clone());
    opts.keystore_backend = Some(Box::new(InMemoryKeystoreBackend::new()));
    Workspace::open(opts).expect("open workspace")
}

#[test]
fn plan_fingerprint_invalidation_and_excluded_dictionary_skip_disk() {
    let dir = TempDir::new().expect("tempdir");
    let ws_dir = dir.path().join("ws");
    let dict_dir = ws_dir.join("dictionaries");
    fs::create_dir_all(&dict_dir).expect("create dict dir");
    let dict_path = dict_dir.join("projects.txt");
    fs::write(&dict_path, "Проект Альфа\nSecretCode-42\n").expect("write dict");

    // 1. Excluded dictionaries (disabled_categories or min_severity) MUST NOT read disk.
    let excluded_by_cat = ScanProfileConfig {
        id: String::from("excluded-cat"),
        disabled_categories: vec![String::from("user_dictionary")],
        user_dictionaries: vec![UserDictionaryConfig {
            key: String::from("user.dict.missing"),
            entries: None,
            path: Some(String::from("dictionaries/nonexistent_file.txt")),
            severity: Severity::Critical,
            boundary_mode: UserSigBoundarySetting::WholeWord,
            case_insensitive: true,
            mask_default: MaskConfig::redact('*'),
            enabled: true,
        }],
        ..ScanProfileConfig::default()
    };
    let opts_cat =
        plan_options_for_sources_in_dir(&excluded_by_cat, Some(&ws_dir), &[], &BTreeSet::new())
            .expect("disabled_categories must skip disk read");
    assert_eq!(opts_cat.user_dictionaries.len(), 0);

    let excluded_by_sev = ScanProfileConfig {
        id: String::from("excluded-sev"),
        min_severity: Some(Severity::High),
        user_dictionaries: vec![UserDictionaryConfig {
            key: String::from("user.dict.low_missing"),
            entries: None,
            path: Some(String::from("dictionaries/nonexistent_file.txt")),
            severity: Severity::Low,
            boundary_mode: UserSigBoundarySetting::WholeWord,
            case_insensitive: true,
            mask_default: MaskConfig::redact('*'),
            enabled: true,
        }],
        ..ScanProfileConfig::default()
    };
    let opts_sev =
        plan_options_for_sources_in_dir(&excluded_by_sev, Some(&ws_dir), &[], &BTreeSet::new())
            .expect("min_severity must skip disk read");
    assert_eq!(opts_sev.user_dictionaries.len(), 0);

    // 2. Empty user_dictionaries matches baseline m2-5a fingerprint bit-for-bit.
    let base_profile = ScanProfileConfig::default();
    let base_opts =
        plan_options_for_sources_in_dir(&base_profile, Some(&ws_dir), &[], &BTreeSet::new())
            .expect("base opts");
    let base_plan =
        DetectionPlan::from_sources_with_options(Vec::new(), &BTreeSet::new(), &base_opts)
            .expect("base plan");
    let base_fp = compute_profile_plan_fingerprint(&base_plan, &base_opts, &base_profile);
    let legacy_opts = plan_options_from_profile(&base_profile);
    assert_eq!(
        base_fp,
        compute_profile_plan_fingerprint(&base_plan, &legacy_opts, &base_profile),
        "empty user_dictionaries must preserve exact baseline fingerprint"
    );

    // 2b. plan_options_from_profile must NOT silently drop invalid inline dictionaries.
    let invalid_inline_profile = ScanProfileConfig {
        id: String::from("invalid-inline"),
        user_dictionaries: vec![UserDictionaryConfig {
            key: String::from("user.dict.empty_inline"),
            entries: Some(Vec::new()),
            path: None,
            severity: Severity::High,
            boundary_mode: UserSigBoundarySetting::WholeWord,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
            enabled: true,
        }],
        ..ScanProfileConfig::default()
    };
    let invalid_opts = plan_options_from_profile(&invalid_inline_profile);
    assert_eq!(invalid_opts.user_dictionaries.len(), 1);
    assert!(
        DetectionPlan::from_sources_with_options(Vec::new(), &BTreeSet::new(), &invalid_opts)
            .is_err(),
        "invalid inline dictionary must fail DetectionPlan validation rather than being silently dropped"
    );

    // 2c. Opening workspace with init_dirs = false still resolves file-backed dictionaries.
    let store = ads_app::WorkspaceStore::portable(&ws_dir);
    store.init_dirs().expect("init_dirs");
    let no_init_profile = ScanProfileConfig {
        id: String::from("no-init-dict"),
        user_dictionaries: vec![UserDictionaryConfig {
            key: String::from("user.dict.projects"),
            entries: None,
            path: Some(String::from("dictionaries/projects.txt")),
            severity: Severity::High,
            boundary_mode: UserSigBoundarySetting::WholeWord,
            case_insensitive: true,
            mask_default: MaskConfig::redact('*'),
            enabled: true,
        }],
        ..ScanProfileConfig::default()
    };
    store.save_profile(&no_init_profile).expect("save profile");
    let mut no_init_opts = WorkspaceOpenOptions::portable(&ws_dir);
    no_init_opts.init_dirs = false;
    no_init_opts.profile_selector = Some(String::from("no-init-dict"));
    no_init_opts.keystore_backend = Some(Box::new(InMemoryKeystoreBackend::new()));
    let ws_no_init = Workspace::open(no_init_opts).expect("open workspace with init_dirs=false");
    assert_eq!(ws_no_init.plan().user_dictionaries().len(), 1);

    // 3. Modifying a word in the dictionary file invalidates plan_fingerprint and --resume.
    let profile = ScanProfileConfig {
        id: String::from("dict-fp"),
        user_dictionaries: vec![UserDictionaryConfig {
            key: String::from("user.dict.projects"),
            entries: None,
            path: Some(String::from("dictionaries/projects.txt")),
            severity: Severity::High,
            boundary_mode: UserSigBoundarySetting::WholeWord,
            case_insensitive: true,
            mask_default: MaskConfig::redact('*'),
            enabled: true,
        }],
        ..ScanProfileConfig::default()
    };

    let ws = open_ws_with_profile(&ws_dir, &profile);
    let fp1 = ws.plan_fingerprint();
    assert_ne!(
        fp1, base_fp,
        "active user_dictionary must change fingerprint"
    );

    // Verify detector_manifest contains category = "user_dictionary".
    let manifest = detector_manifest_from_plan(&ws.plan());
    let dict_entry = manifest
        .iter()
        .find(|e| e.key == "user.dict.projects")
        .expect("manifest entry for user dictionary");
    assert_eq!(dict_entry.category, "user_dictionary");
    assert_eq!(dict_entry.severity, Severity::High);

    // Run a scan to create a resumable scan store.
    let target_dir = dir.path().join("targets");
    fs::create_dir_all(&target_dir).expect("create targets");
    fs::write(target_dir.join("note.txt"), "Код: Проект Альфа\n").expect("write note.txt");
    let session = start_scan(
        &ws,
        ScanSource::fs_paths(vec![target_dir]),
        StartScanOptions::default(),
    )
    .expect("start scan");
    let scan_ulid = session.scan_ulid().expect("scan_ulid").to_owned();
    let _outcome = session.wait().expect("wait scan");

    // Mutate dictionary file on disk and reload workspace plan.
    fs::write(&dict_path, "Проект Альфа\nSecretCode-42\nПроект Бета\n").expect("update dict");
    let reloaded = ws.reload_packs().expect("reload_packs");
    let fp2 = reloaded.plan_fingerprint;
    assert_ne!(
        fp1, fp2,
        "adding a word to the dictionary file must invalidate plan_fingerprint"
    );

    // scan_spec.json materialized the file dictionary inline (path == None) so resume_scan
    // uses the snapshot rather than the mutated disk file; removing scan_spec.json falls back
    // to the live workspace plan and fails due to plan_fingerprint mismatch.
    let spec = ws
        .store()
        .load_scan_spec(&scan_ulid)
        .expect("load scan_spec");
    assert_eq!(spec.profile_snapshot.user_dictionaries.len(), 1);
    assert_eq!(spec.profile_snapshot.user_dictionaries[0].path, None);
    assert!(spec.profile_snapshot.user_dictionaries[0].entries.is_some());

    fs::remove_file(ws.paths().scan_spec_file(&scan_ulid).expect("spec path"))
        .expect("remove scan_spec for legacy fallback check");
    let resume_res = resume_scan(&ws, &scan_ulid, ResumeScanOptions::default());
    let resume_err = resume_res.expect_err("legacy resume must fail after dictionary change");
    let err_msg = resume_err.to_string().to_ascii_lowercase();
    assert!(
        err_msg.contains("fingerprint") || err_msg.contains("plan"),
        "expected plan_fingerprint mismatch error on resume, got: {resume_err}"
    );
}

#[test]
fn user_dictionary_end_to_end_scan_stream_export_reveal_and_mask() {
    let dir = TempDir::new().expect("tempdir");
    let ws_dir = dir.path().join("ws");
    let dict_dir = ws_dir.join("dictionaries");
    fs::create_dir_all(&dict_dir).expect("create dict dir");
    fs::write(
        dict_dir.join("terms.txt"),
        "\u{FEFF}# Internal project names\r\nПроект Альфа\r\nSecretCode-42\n",
    )
    .expect("write terms.txt");

    let profile = ScanProfileConfig {
        id: String::from("e2e-dict"),
        user_dictionaries: vec![UserDictionaryConfig {
            key: String::from("user.dict.internal"),
            entries: None,
            path: Some(String::from("dictionaries/terms.txt")),
            severity: Severity::High,
            boundary_mode: UserSigBoundarySetting::WholeWord,
            case_insensitive: true,
            mask_default: MaskConfig::redact('*'),
            enabled: true,
        }],
        ..ScanProfileConfig::default()
    };
    let ws = open_ws_with_profile(&ws_dir, &profile);

    let targets_dir = dir.path().join("data");
    fs::create_dir_all(&targets_dir).expect("create data dir");
    let txt_path = targets_dir.join("doc.txt");
    let csv_path = targets_dir.join("table.csv");
    let json_path = targets_dir.join("payload.json");
    fs::write(&txt_path, "Отчёт по ПРОЕКТ АЛЬФА и secretcode-42 готов.\n").expect("write txt");
    fs::write(&csv_path, "id,project,code\n1,Проект Альфа,SecretCode-42\n").expect("write csv");
    fs::write(
        &json_path,
        r#"{"title":"ПРОЕКТ АЛЬФА","token":"secretcode-42"}"#,
    )
    .expect("write json");

    // 1. Streaming JSONL export scan
    let jsonl_out = dir.path().join("stream.jsonl");
    let jsonl_file = fs::File::create(&jsonl_out).expect("create jsonl");
    let session_jsonl = start_scan(
        &ws,
        ScanSource::fs_paths(vec![targets_dir.clone()]),
        StartScanOptions {
            output: ScanOutputTarget::Streaming {
                format: StreamExportFormat::Jsonl,
                writer: Box::new(jsonl_file),
                excel_bom: false,
                tool_version: None,
                include_value_hmac: false,
            },
            ..StartScanOptions::default()
        },
    )
    .expect("start jsonl scan");
    let jsonl_outcome = session_jsonl.wait().expect("wait jsonl scan");
    assert!(jsonl_outcome.summary.total_occurrences >= 6);
    let jsonl_content = fs::read_to_string(&jsonl_out).expect("read jsonl");
    assert!(
        jsonl_content.contains("\"category\":\"user_dictionary\""),
        "JSONL stream must include category = user_dictionary: {jsonl_content}"
    );
    assert!(jsonl_content.contains("user.dict.internal"));

    // 2. Streaming SARIF export scan
    let sarif_out = dir.path().join("stream.sarif");
    let sarif_file = fs::File::create(&sarif_out).expect("create sarif");
    let session_sarif = start_scan(
        &ws,
        ScanSource::fs_paths(vec![targets_dir.clone()]),
        StartScanOptions {
            output: ScanOutputTarget::Streaming {
                format: StreamExportFormat::Sarif,
                writer: Box::new(sarif_file),
                excel_bom: false,
                tool_version: Some(String::from("0.1.0-test")),
                include_value_hmac: false,
            },
            ..StartScanOptions::default()
        },
    )
    .expect("start sarif scan");
    let _ = session_sarif.wait().expect("wait sarif scan");
    let sarif_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&sarif_out).expect("read sarif"))
            .expect("parse sarif");
    let rules = sarif_json["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .expect("sarif rules array");
    assert!(
        rules.iter().any(|r| {
            r["id"] == "user.dict.internal" && r["properties"]["category"] == "user_dictionary"
        }),
        "SARIF tool.driver.rules must include user_dictionary rule: {rules:?}"
    );

    // 3. Persistent scan -> On-Demand Reveal (txt, csv, json) -> Transactional Mask (txt, csv)
    let session = start_scan(
        &ws,
        ScanSource::fs_paths(vec![targets_dir]),
        StartScanOptions::default(),
    )
    .expect("start persistent scan");
    let scan_ulid = session.scan_ulid().expect("scan_ulid").to_owned();
    let outcome = session.wait().expect("wait persistent scan");
    assert_eq!(outcome.summary.total_occurrences, 6);

    let scan_dir = ws.paths().scan_dir(&scan_ulid).expect("scan_dir");
    let store = ScanStore::open_readonly(&scan_dir).expect("open store");
    let page = store.query_objects(&ObjectPageRequest {
        limit: 100,
        ..ObjectPageRequest::default()
    });
    let reveal_svc = ws.reveal_service();
    let reveal_opts = RevealContextOptions {
        mode: ContextDisplayMode::MaskAllFindings,
        ..RevealContextOptions::default()
    };

    let mut revealed_count = 0usize;
    let mut csv_obj_id = None;
    let mut txt_obj_id = None;
    for obj in &page.rows {
        let findings = store.read_object_findings(obj.object_id).expect("findings");
        if obj.uri.ends_with("table.csv") {
            csv_obj_id = Some(obj.object_id);
        }
        if obj.uri.ends_with("doc.txt") {
            txt_obj_id = Some(obj.object_id);
        }
        for finding in &findings {
            let res = reveal_svc
                .reveal_finding_in_scan(&scan_ulid, obj.object_id, finding, &reveal_opts)
                .expect("reveal");
            match res {
                RevealContextOutcome::Revealed { status, .. } => {
                    assert_eq!(status, SpanVerifyStatus::Verified);
                    revealed_count += 1;
                }
                other => panic!("expected Revealed for {}, got {other:?}", obj.uri),
            }
        }
    }
    assert_eq!(
        revealed_count, 6,
        "all 6 findings across txt/csv/json must reveal"
    );

    // 4. Transactional Mask (--out) on txt and csv objects
    let mask_svc = ws.mask_service();
    let masked_txt = dir.path().join("masked_doc.txt");
    let txt_res = mask_svc
        .mask_object_in_scan(
            &scan_ulid,
            txt_obj_id.expect("txt object"),
            &MaskRequestOptions::new(MaskMode::Out {
                path: masked_txt.clone(),
                force: true,
            }),
        )
        .expect("mask txt");
    assert!(matches!(
        txt_res.disposition,
        MaskObjectDisposition::Processed(MaskOutcome::Masked {
            replaced_count: 2,
            ..
        })
    ));
    let masked_txt_str = fs::read_to_string(&masked_txt).expect("read masked txt");
    assert!(!masked_txt_str.contains("ПРОЕКТ АЛЬФА"));
    assert!(!masked_txt_str.contains("secretcode-42"));

    let masked_csv = dir.path().join("masked_table.csv");
    let csv_res = mask_svc
        .mask_object_in_scan(
            &scan_ulid,
            csv_obj_id.expect("csv object"),
            &MaskRequestOptions::new(MaskMode::Out {
                path: masked_csv.clone(),
                force: true,
            }),
        )
        .expect("mask csv");
    assert!(matches!(
        csv_res.disposition,
        MaskObjectDisposition::Processed(MaskOutcome::Masked {
            replaced_count: 2,
            ..
        })
    ));
    let masked_csv_str = fs::read_to_string(&masked_csv).expect("read masked csv");
    assert!(!masked_csv_str.contains("Проект Альфа"));
    assert!(!masked_csv_str.contains("SecretCode-42"));
    assert!(masked_csv_str.starts_with("id,project,code\n1,"));

    // 5. Negative check on live file modification before Mask -> AbortedSourceModified
    fs::write(&txt_path, "Отчёт по ПРОЕКТ АЛЬФАХ и secretcode-42 готов.\n")
        .expect("break boundary");
    let aborted = mask_svc
        .mask_object_in_scan(
            &scan_ulid,
            txt_obj_id.expect("txt object"),
            &MaskRequestOptions::new(MaskMode::DryRun),
        )
        .expect("dry run mask");
    assert!(
        matches!(
            aborted.disposition,
            MaskObjectDisposition::Processed(MaskOutcome::AbortedSourceModified)
        ),
        "expected AbortedSourceModified after boundary break, got {:?}",
        aborted.disposition
    );
}

#[test]
fn disabled_user_rules_are_excluded_from_plan_scan_disk_and_fingerprint() {
    let dir = TempDir::new().expect("tempdir");
    let ws_dir = dir.path().join("ws");

    let base_profile = ScanProfileConfig {
        id: String::from("base-profile"),
        ..ScanProfileConfig::default()
    };
    let disabled_profile = ScanProfileConfig {
        id: String::from("disabled-rules-profile"),
        user_signatures: vec![UserSignatureConfig {
            key: String::from("user.sig.disabled"),
            literal: String::from("DISABLED-SIG-TOKEN"),
            severity: Severity::Critical,
            boundary_mode: UserSigBoundarySetting::WholeWord,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
            enabled: false,
        }],
        user_regexes: vec![UserRegexConfig {
            key: String::from("user.regex.disabled"),
            pattern: String::from(r"DISREG-[0-9]{4}"),
            severity: Severity::High,
            boundary_mode: UserSigBoundarySetting::WholeWord,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
            enabled: false,
        }],
        user_dictionaries: vec![
            UserDictionaryConfig {
                key: String::from("user.dict.disabled_inline"),
                entries: Some(vec![String::from("DISABLED-DICT-TERM")]),
                path: None,
                severity: Severity::High,
                boundary_mode: UserSigBoundarySetting::WholeWord,
                case_insensitive: false,
                mask_default: MaskConfig::redact('*'),
                enabled: false,
            },
            UserDictionaryConfig {
                key: String::from("user.dict.disabled_missing_file"),
                entries: None,
                path: Some(String::from("dictionaries/does_not_exist.txt")),
                severity: Severity::Critical,
                boundary_mode: UserSigBoundarySetting::WholeWord,
                case_insensitive: true,
                mask_default: MaskConfig::redact('*'),
                enabled: false,
            },
        ],
        ..ScanProfileConfig::default()
    };

    // 1. plan_options_from_profile excludes all disabled rules.
    let from_profile_opts = plan_options_from_profile(&disabled_profile);
    assert_eq!(from_profile_opts.user_signatures.len(), 0);
    assert_eq!(from_profile_opts.user_regexes.len(), 0);
    assert_eq!(from_profile_opts.user_dictionaries.len(), 0);

    // 2. plan_options_for_sources_in_dir skips disabled file-backed dictionary BEFORE disk read.
    let base_opts =
        plan_options_for_sources_in_dir(&base_profile, Some(&ws_dir), &[], &BTreeSet::new())
            .expect("base opts");
    let disabled_opts =
        plan_options_for_sources_in_dir(&disabled_profile, Some(&ws_dir), &[], &BTreeSet::new())
            .expect("disabled file-backed dict must not touch disk");
    assert_eq!(disabled_opts.user_signatures.len(), 0);
    assert_eq!(disabled_opts.user_regexes.len(), 0);
    assert_eq!(disabled_opts.user_dictionaries.len(), 0);

    // 3. DetectionPlan and plan_fingerprint are identical to baseline profile without disabled rules.
    let base_plan =
        DetectionPlan::from_sources_with_options(Vec::new(), &BTreeSet::new(), &base_opts)
            .expect("base plan");
    let disabled_plan =
        DetectionPlan::from_sources_with_options(Vec::new(), &BTreeSet::new(), &disabled_opts)
            .expect("disabled plan");
    assert_eq!(disabled_plan.user_signatures().len(), 0);
    assert_eq!(disabled_plan.user_regexes().len(), 0);
    assert_eq!(disabled_plan.user_dictionaries().len(), 0);

    let base_fp = compute_profile_plan_fingerprint(&base_plan, &base_opts, &base_profile);
    let disabled_fp =
        compute_profile_plan_fingerprint(&disabled_plan, &disabled_opts, &disabled_profile);
    assert_eq!(
        base_fp, disabled_fp,
        "disabled user rules must not affect plan_fingerprint"
    );

    // 4. End-to-end scan produces zero findings for disabled rules.
    let data_dir = dir.path().join("data");
    fs::create_dir_all(&data_dir).expect("create data dir");
    let sample = data_dir.join("sample.txt");
    fs::write(
        &sample,
        "DISABLED-SIG-TOKEN DISREG-1234 DISABLED-DICT-TERM\n",
    )
    .expect("write sample");

    let ws = open_ws_with_profile(&ws_dir, &disabled_profile);
    let session = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir]),
        StartScanOptions::default(),
    )
    .expect("start_scan");
    let outcome = session.wait().expect("wait");
    assert_eq!(
        outcome.summary.affected_objects, 0,
        "disabled user rules must not fire during scan"
    );
}
